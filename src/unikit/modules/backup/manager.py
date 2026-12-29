"""Lightweight JSON package/dotfile backup and Timeshift/Snapper detection (Task 4.4)."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import platform
import re
import shutil
import tempfile
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner, sanitize_preview
from unikit.core.dbus_client import PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import CancellationToken, ProgressEvent
from unikit.modules.apps import AppFilter, AppManager

BACKUP_SCHEMA_VERSION = 1
DEFAULT_DOTFILE_CANDIDATES: tuple[str, ...] = (
    "~/.bashrc",
    "~/.zshrc",
    "~/.gitconfig",
    "~/.config/unikit/config.toml",
)
SUPPORTED_PACKAGE_SOURCES: tuple[str, ...] = ("apt", "flatpak", "snap")
ALLOWED_SNAPSHOT_TOOLS: frozenset[str] = frozenset({"timeshift", "snapper"})
RSYNC_LOW_SPACE_BYTES = 30 * 1024**3
RSYNC_LOW_SPACE_PERCENT = 20.0
_DEVICE_UUID_RE = re.compile(r"\A[0-9A-Fa-f-]{4,64}\Z")


class BackupError(RuntimeError):
    """Base exception for UniKit backup and restore errors."""


class BackupValidationError(BackupError, ValueError):
    """Raised when a backup bundle or dotfile path fails schema or safety validation."""


@dataclass(frozen=True, slots=True)
class DotfileRecord:
    """Metadata-only reference for a user dotfile (never embeds file contents or secrets)."""

    relative_path: str
    size_bytes: int
    sha256: str
    exists: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize this dotfile record to a JSON-friendly dictionary."""
        return {
            "relative_path": self.relative_path,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "exists": self.exists,
        }


@dataclass(frozen=True, slots=True)
class SnapshotToolStatus:
    """Availability status for system snapshot tools (Timeshift / Snapper)."""

    tool: str
    available: bool
    binary_path: str | None
    summary: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize snapshot tool availability to a JSON-friendly dictionary."""
        return {
            "tool": self.tool,
            "available": self.available,
            "binary_path": self.binary_path,
            "summary": self.summary,
        }


@dataclass(frozen=True, slots=True)
class SnapshotReadiness:
    """Filesystem-aware Ubuntu readiness check for Timeshift and Snapper."""

    root_fstype: str
    root_subvolume: str | None
    has_ubuntu_btrfs_layout: bool
    timeshift_installed: bool
    snapper_installed: bool
    btrfs_assistant_installed: bool
    recommended_tool: str
    recommended_mode: str
    warnings: tuple[str, ...]
    tips: tuple[str, ...]
    summary: str
    root_free_bytes: int | None = None
    timeshift_configured: bool = False
    snapper_configured: bool = False
    any_snapshot_configured: bool = False
    timeshift_target_mount: str | None = None
    timeshift_target_free_bytes: int | None = None
    timeshift_rsync_space_safe: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize snapshot readiness to a JSON-friendly dictionary."""
        return {
            "root_fstype": self.root_fstype,
            "root_subvolume": self.root_subvolume,
            "has_ubuntu_btrfs_layout": self.has_ubuntu_btrfs_layout,
            "timeshift_installed": self.timeshift_installed,
            "snapper_installed": self.snapper_installed,
            "btrfs_assistant_installed": self.btrfs_assistant_installed,
            "recommended_tool": self.recommended_tool,
            "recommended_mode": self.recommended_mode,
            "warnings": list(self.warnings),
            "tips": list(self.tips),
            "summary": self.summary,
            "root_free_bytes": self.root_free_bytes,
            "timeshift_configured": self.timeshift_configured,
            "snapper_configured": self.snapper_configured,
            "any_snapshot_configured": self.any_snapshot_configured,
            "timeshift_target_mount": self.timeshift_target_mount,
            "timeshift_target_free_bytes": self.timeshift_target_free_bytes,
            "timeshift_rsync_space_safe": self.timeshift_rsync_space_safe,
        }


def _validate_relative_dotfile_path(raw: Any) -> str:
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise BackupValidationError("Dotfile relative path must be a non-empty string.")
    rel = Path(raw)
    if rel.is_absolute() or ".." in rel.parts:
        raise BackupValidationError(
            f"Dotfile path must be relative to HOME without '..': {sanitize_preview(raw)!r}"
        )
    return raw


@dataclass(frozen=True, slots=True)
class BackupBundle:
    """Validated JSON export of installed applications and dotfile metadata."""

    schema_version: int
    created_at: str
    hostname: str
    packages: dict[str, tuple[str, ...]]
    dotfiles: tuple[DotfileRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this bundle into a plain JSON-serializable dictionary."""
        return {
            "schema_version": self.schema_version,
            "created_at": self.created_at,
            "hostname": self.hostname,
            "packages": {src: list(pkgs) for src, pkgs in self.packages.items()},
            "dotfiles": [record.to_dict() for record in self.dotfiles],
        }

    @classmethod
    def from_dict(cls, data: Any) -> BackupBundle:
        """Validate raw JSON payload and construct a BackupBundle."""
        if not isinstance(data, dict):
            raise BackupValidationError("Backup bundle root must be a JSON object.")

        version = data.get("schema_version")
        if isinstance(version, bool) or version != BACKUP_SCHEMA_VERSION:
            raise BackupValidationError(
                f"Unsupported backup schema_version: {version!r}. "
                f"Expected {BACKUP_SCHEMA_VERSION}."
            )

        created_at = data.get("created_at")
        hostname = data.get("hostname")
        if not isinstance(created_at, str) or not isinstance(hostname, str):
            raise BackupValidationError("Fields 'created_at' and 'hostname' must be strings.")

        raw_packages = data.get("packages")
        if not isinstance(raw_packages, dict):
            raise BackupValidationError("Field 'packages' must be an object mapping sources to lists.")

        packages: dict[str, tuple[str, ...]] = {}
        for source in SUPPORTED_PACKAGE_SOURCES:
            entries = raw_packages.get(source, [])
            if not isinstance(entries, list) or not all(isinstance(p, str) for p in entries):
                raise BackupValidationError(
                    f"Package list for '{source}' must be an array of strings."
                )
            packages[source] = tuple(sorted(set(entries)))

        unknown_sources = sorted(set(raw_packages) - set(SUPPORTED_PACKAGE_SOURCES))
        if unknown_sources:
            raise BackupValidationError(
                f"Unsupported package source(s) in backup bundle: {', '.join(unknown_sources)}."
            )

        raw_dotfiles = data.get("dotfiles", [])
        if not isinstance(raw_dotfiles, list):
            raise BackupValidationError("Field 'dotfiles' must be an array of dotfile records.")

        dotfiles: list[DotfileRecord] = []
        for entry in raw_dotfiles:
            if not isinstance(entry, dict):
                raise BackupValidationError("Each dotfile record must be a JSON object.")
            rel_path = _validate_relative_dotfile_path(entry.get("relative_path"))
            size_bytes = entry.get("size_bytes", 0)
            sha256 = entry.get("sha256", "")
            exists = entry.get("exists", False)
            if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
                raise BackupValidationError("Dotfile 'size_bytes' must be a non-negative integer.")
            if not isinstance(sha256, str):
                raise BackupValidationError("Dotfile 'sha256' must be a string.")
            if not isinstance(exists, bool):
                raise BackupValidationError("Dotfile 'exists' must be a boolean.")
            dotfiles.append(
                DotfileRecord(
                    relative_path=rel_path,
                    size_bytes=size_bytes,
                    sha256=sha256,
                    exists=exists,
                )
            )

        return cls(
            schema_version=version,
            created_at=created_at,
            hostname=hostname,
            packages=packages,
            dotfiles=tuple(dotfiles),
        )


@dataclass(frozen=True, slots=True)
class RestorePlan:
    """Computed restore diff comparing a backup bundle against installed packages."""

    bundle_path: Path
    packages_to_install: dict[str, tuple[str, ...]]
    dotfiles_referenced: tuple[str, ...]
    warnings: tuple[str, ...]
    dry_run: bool = True


def _check_cancelled(token: CancellationToken | None, operation: str) -> None:
    if token is not None and token.is_cancelled:
        raise asyncio.CancelledError(f"Backup {operation} cancelled by user.")


def _validate_dotfile_pattern(pattern: str, home_dir: Path) -> tuple[str, Path]:
    if not isinstance(pattern, str) or not pattern.startswith("~/") or "\x00" in pattern:
        raise BackupValidationError(
            f"Dotfile path must start with '~/': {sanitize_preview(pattern)!r}"
        )
    rel_str = pattern[2:]
    rel_path = _validate_relative_dotfile_path(rel_str)
    home_root = home_dir.resolve()
    candidate = (home_root / rel_path).resolve()
    if candidate == home_root or not candidate.is_relative_to(home_root):
        raise BackupValidationError(
            f"Dotfile path escapes home directory: {sanitize_preview(pattern)!r}"
        )
    return rel_path, candidate


def _hash_file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65_536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _atomic_write_json(target: Path, payload: dict[str, Any]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(rendered)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                os.remove(tmp_path)
        raise


class BackupManager:
    """Exports/inspects/restores JSON app & dotfile metadata backups and detects snapshot tools."""

    def __init__(
        self,
        *,
        engine: UniKitEngine | None = None,
        apps: AppManager | None = None,
        runner: CommandRunner | None = None,
        daemon_client: PrivilegedDaemonClient | None = None,
        home_dir: Path | None = None,
        backups_dir: Path | None = None,
        disk_usage_fn: Callable[[str | Path], Any] = shutil.disk_usage,
        timeshift_config_path: Path = Path("/etc/timeshift/timeshift.json"),
        snapper_root_config_path: Path = Path("/etc/snapper/configs/root"),
    ) -> None:
        self.engine = engine or UniKitEngine()
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._apps = apps or AppManager(engine=self.engine, runner=self._runner)
        self._daemon_client = daemon_client
        self._home_dir = home_dir or Path.home()
        self._backups_dir = backups_dir
        self._disk_usage = disk_usage_fn
        self._timeshift_config_path = timeshift_config_path
        self._snapper_root_config_path = snapper_root_config_path

    def _read_timeshift_config_sync(self) -> tuple[bool, str | None, bool]:
        """Return (configured, backup_device_uuid, is_btrfs_mode) from timeshift.json."""
        try:
            if not self._timeshift_config_path.is_file():
                return False, None, False
            data = json.loads(self._timeshift_config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError):
            return False, None, False
        if not isinstance(data, dict):
            return False, None, False
        uuid = str(data.get("backup_device_uuid", "") or "").strip()
        if not uuid or not _DEVICE_UUID_RE.match(uuid):
            return False, None, False
        btrfs_raw = str(data.get("btrfs_mode", "false") or "false").strip().lower()
        return True, uuid, btrfs_raw == "true"

    def _is_snapper_configured_sync(self) -> bool:
        try:
            if not self._snapper_root_config_path.is_file():
                return False
            text = self._snapper_root_config_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        return "SUBVOLUME=" in text or bool(text.strip())

    async def detect_snapshot_tools(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> list[SnapshotToolStatus]:
        """Detect read-only availability of Timeshift and Snapper snapshot tools."""
        _check_cancelled(token, "snapshot tool detection")
        results: list[SnapshotToolStatus] = []
        descriptions = (
            ("timeshift", "Timeshift system restore snapshots"),
            ("snapper", "Snapper Btrfs/LVM snapshots"),
        )
        for tool, label in descriptions:
            _check_cancelled(token, "snapshot tool detection")
            binary_path = self._runner.which(tool)
            available = binary_path is not None
            summary = (
                f"{label} is installed and ready ({binary_path})."
                if available
                else f"{label} is not installed."
            )
            results.append(
                SnapshotToolStatus(
                    tool=tool,
                    available=available,
                    binary_path=binary_path,
                    summary=summary,
                )
            )
        return results

    async def inspect_snapshot_readiness(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> SnapshotReadiness:
        """Inspect root filesystem (ext4 vs Btrfs @/@home) and snapshot tool compatibility."""
        _check_cancelled(token, "snapshot readiness inspection")

        root_fstype = "unknown"
        root_subvol: str | None = None
        if self._runner.which("findmnt") is not None:
            mnt_res = await self._runner.run(
                ["findmnt", "-no", "FSTYPE,OPTIONS", "/"],
                token=token,
            )
            if mnt_res.returncode == 0 and mnt_res.stdout.strip():
                parts = mnt_res.stdout.strip().split(maxsplit=1)
                root_fstype = parts[0].strip().lower()
                if len(parts) > 1:
                    for opt in parts[1].split(","):
                        if opt.startswith("subvol="):
                            root_subvol = opt.partition("=")[2].strip()
                            break

        is_btrfs = root_fstype == "btrfs"
        has_ubuntu_btrfs = is_btrfs and root_subvol in {"@", "/@"}

        timeshift_installed = self._runner.which("timeshift") is not None
        snapper_installed = self._runner.which("snapper") is not None
        btrfs_assistant_installed = self._runner.which("btrfs-assistant") is not None
        ts_cfg_ok, ts_uuid, ts_btrfs_mode = (
            await asyncio.to_thread(self._read_timeshift_config_sync)
            if timeshift_installed
            else (False, None, False)
        )
        timeshift_configured = timeshift_installed and ts_cfg_ok
        snapper_configured = snapper_installed and await asyncio.to_thread(
            self._is_snapper_configured_sync
        )
        any_snapshot_configured = timeshift_configured or snapper_configured

        root_free_bytes: int | None = None
        root_total_bytes: int | None = None
        try:
            usage = await asyncio.to_thread(self._disk_usage, "/")
            root_free_bytes = int(usage.free)
            root_total_bytes = int(usage.total)
        except OSError:
            root_free_bytes = None
            root_total_bytes = None

        timeshift_target_mount: str | None = None
        timeshift_target_free_bytes: int | None = None
        timeshift_target_total_bytes: int | None = None
        timeshift_rsync_space_safe = True

        if timeshift_configured and ts_uuid:
            root_uuid: str | None = None
            if self._runner.which("findmnt") is not None:
                ru_res = await self._runner.run(["findmnt", "-no", "UUID", "/"], token=token)
                if ru_res.returncode == 0 and ru_res.stdout.strip():
                    root_uuid = ru_res.stdout.strip().splitlines()[0].strip()

            if root_uuid and root_uuid.lower() == ts_uuid.lower():
                timeshift_target_mount = "/"
                timeshift_target_free_bytes = root_free_bytes
                timeshift_target_total_bytes = root_total_bytes
            elif self._runner.which("findmnt") is not None:
                tgt_res = await self._runner.run(
                    ["findmnt", "-no", "TARGET", f"UUID={ts_uuid}"],
                    token=token,
                )
                if tgt_res.returncode == 0 and tgt_res.stdout.strip():
                    timeshift_target_mount = tgt_res.stdout.strip().splitlines()[0].strip()
                    try:
                        t_usage = await asyncio.to_thread(
                            self._disk_usage, timeshift_target_mount
                        )
                        timeshift_target_free_bytes = int(t_usage.free)
                        timeshift_target_total_bytes = int(t_usage.total)
                    except OSError:
                        timeshift_target_free_bytes = None
                        timeshift_target_total_bytes = None

        warnings: list[str] = []
        if is_btrfs and has_ubuntu_btrfs:
            recommended_tool = "timeshift"
            recommended_mode = "Timeshift (BTRFS mode) or Snapper + Btrfs Assistant"
        elif is_btrfs:
            recommended_tool = "snapper"
            recommended_mode = "Snapper + Btrfs Assistant (flat/custom Btrfs layout)"
            warnings.append(
                "Root is Btrfs without standard Ubuntu '@' subvolume layout; Timeshift BTRFS mode "
                "requires '@' and '@home' subvolumes (use Snapper or Timeshift RSYNC mode)."
            )
        else:
            recommended_tool = "timeshift"
            recommended_mode = f"Timeshift (RSYNC mode — compatible with {root_fstype})"
            warnings.append(
                f"Root filesystem is '{root_fstype}' (not Btrfs). Snapper cannot take native "
                "snapshots on standard ext4/xfs partitions — use Timeshift (RSYNC mode)."
            )

        # Evaluate real RSYNC free space on the configured Timeshift target (or '/' if unconfigured).
        if timeshift_configured and not ts_btrfs_mode:
            if timeshift_target_mount is None:
                warnings.append(
                    "Timeshift backup device is not currently mounted — connect your external "
                    "backup drive before creating or restoring a snapshot."
                )
            elif timeshift_target_free_bytes is not None:
                free_gib = timeshift_target_free_bytes / (1024**3)
                free_pct = (
                    (timeshift_target_free_bytes / timeshift_target_total_bytes) * 100.0
                    if timeshift_target_total_bytes and timeshift_target_total_bytes > 0
                    else 100.0
                )
                if (
                    timeshift_target_free_bytes < RSYNC_LOW_SPACE_BYTES
                    or free_pct < RSYNC_LOW_SPACE_PERCENT
                ):
                    timeshift_rsync_space_safe = False
                    if timeshift_target_mount == "/":
                        warnings.append(
                            f"LOW DISK SPACE FOR TIMESHIFT RSYNC: Timeshift targets '/' which only "
                            f"has {free_gib:.1f} GiB ({free_pct:.0f}%) free (< 30 GiB / 20%). "
                            "Creating an RSYNC snapshot here risks filling '/' to 0 B and breaking "
                            "boot — point Timeshift to an external ext4 drive or free space first."
                        )
                    else:
                        warnings.append(
                            f"LOW DISK SPACE ON TIMESHIFT TARGET: '{timeshift_target_mount}' only "
                            f"has {free_gib:.1f} GiB ({free_pct:.0f}%) free (< 30 GiB / 20%). "
                            "Free space on the backup drive before creating another RSYNC snapshot."
                        )
        elif not is_btrfs and root_free_bytes is not None:
            free_gib = root_free_bytes / (1024**3)
            free_pct = (
                (root_free_bytes / root_total_bytes) * 100.0
                if root_total_bytes and root_total_bytes > 0
                else 100.0
            )
            if root_free_bytes < RSYNC_LOW_SPACE_BYTES or free_pct < RSYNC_LOW_SPACE_PERCENT:
                timeshift_rsync_space_safe = False
                warnings.append(
                    f"Root '/' has only {free_gib:.1f} GiB ({free_pct:.0f}%) free (< 30 GiB / 20%). "
                    "Do NOT store Timeshift RSYNC snapshots onto '/' itself (risk of filling '/' "
                    "to 0 B) — configure Timeshift to save snapshots on an external ext4 drive."
                )

        if timeshift_installed and snapper_installed:
            warnings.append(
                "Both Timeshift and Snapper are installed. Do not schedule both Timeshift BTRFS "
                "and Snapper on the same root subvolume simultaneously."
            )

        tips = (
            (
                "On Ubuntu GNOME Wayland, launch Timeshift or Btrfs Assistant from the Application "
                "Launcher (PolicyKit), never via 'sudo timeshift-gtk'."
            ),
            (
                "Keep personal /home files excluded from system snapshots so OS rollbacks never "
                "overwrite your documents."
            ),
        )

        subvol_note = f" (subvol={root_subvol})" if root_subvol else ""
        summary = (
            f"Root filesystem: {root_fstype}{subvol_note} | Recommended: {recommended_mode}"
        )

        return SnapshotReadiness(
            root_fstype=root_fstype,
            root_subvolume=root_subvol,
            has_ubuntu_btrfs_layout=has_ubuntu_btrfs,
            timeshift_installed=timeshift_installed,
            snapper_installed=snapper_installed,
            btrfs_assistant_installed=btrfs_assistant_installed,
            recommended_tool=recommended_tool,
            recommended_mode=recommended_mode,
            warnings=tuple(warnings),
            tips=tips,
            summary=summary,
            root_free_bytes=root_free_bytes,
            timeshift_configured=timeshift_configured,
            snapper_configured=snapper_configured,
            any_snapshot_configured=any_snapshot_configured,
            timeshift_target_mount=timeshift_target_mount,
            timeshift_target_free_bytes=timeshift_target_free_bytes,
            timeshift_rsync_space_safe=timeshift_rsync_space_safe,
        )

    def install_snapshot_tool_job(
        self,
        tool: str,
        *,
        allow_non_btrfs: bool = False,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Install Timeshift or Snapper (+ Btrfs Assistant) safely via org.unikit.Daemon."""
        if not isinstance(tool, str) or tool not in ALLOWED_SNAPSHOT_TOOLS:
            allowed = ", ".join(sorted(ALLOWED_SNAPSHOT_TOOLS))
            raise BackupValidationError(
                f"Unsupported snapshot tool {sanitize_preview(tool)!r}. Expected one of: {allowed}."
            )
        if not isinstance(allow_non_btrfs, bool):
            raise BackupValidationError("Parameter 'allow_non_btrfs' must be a boolean.")
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run
        repair_action = "install-timeshift" if tool == "timeshift" else "install-snapper"

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            readiness = await self.inspect_snapshot_readiness(token=cancel_token)
            if (
                tool == "snapper"
                and readiness.root_fstype != "btrfs"
                and not allow_non_btrfs
                and not effective_dry_run
            ):
                raise BackupValidationError(
                    f"Refusing to install Snapper on '{readiness.root_fstype}' root filesystem: "
                    "Snapper requires Btrfs (or thin-provisioned LVM). Install Timeshift (RSYNC "
                    "mode) instead, or explicitly enable allow_non_btrfs if you have a secondary "
                    "Btrfs drive."
                )

            if effective_dry_run:
                plan_msg = (
                    "Dry run: would install 'timeshift' (+ rsync) via APT. "
                    f"Detected root filesystem: {readiness.root_fstype} ({readiness.recommended_mode})."
                    if tool == "timeshift"
                    else "Dry run: would install 'snapper', 'btrfs-progs', and 'btrfs-assistant' via APT. "
                    f"Detected root filesystem: {readiness.root_fstype}."
                )
                yield ProgressEvent(
                    job_id=job_id,
                    message=plan_msg,
                    percent=95.0,
                    payload={
                        "action": repair_action,
                        "tool": tool,
                        "root_fstype": readiness.root_fstype,
                        "dry_run": True,
                    },
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    f"Installing {tool.title()} via APT "
                    "(enter administrator password if prompted; may take 1-2 minutes)..."
                ),
                percent=None,
            )
            if self._daemon_client is not None:
                response = await self._daemon_client.run_system_repair(
                    repair_action, dry_run=False, token=cancel_token
                )
            else:
                async with PrivilegedDaemonClient() as client:
                    response = await client.run_system_repair(
                        repair_action, dry_run=False, token=cancel_token
                    )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={
                    "action": repair_action,
                    "tool": tool,
                    "ok": response.ok,
                    "dry_run": False,
                    "details": response.details,
                },
            )

        return self.engine.run_job(
            action="backup.install_snapshot_tool",
            target=tool,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def _collect_dotfile_records_sync(
        self,
        patterns: Sequence[str],
        token: CancellationToken | None,
    ) -> tuple[DotfileRecord, ...]:
        records: list[DotfileRecord] = []
        for pattern in patterns:
            _check_cancelled(token, "dotfile scan")
            rel_path, resolved = _validate_dotfile_pattern(pattern, self._home_dir)
            if not resolved.exists() or not resolved.is_file() or resolved.is_symlink():
                records.append(
                    DotfileRecord(relative_path=rel_path, size_bytes=0, sha256="", exists=False)
                )
                continue
            try:
                size_bytes = max(0, resolved.stat().st_size)
                sha256 = _hash_file_sha256(resolved)
                records.append(
                    DotfileRecord(
                        relative_path=rel_path,
                        size_bytes=size_bytes,
                        sha256=sha256,
                        exists=True,
                    )
                )
            except OSError:
                records.append(
                    DotfileRecord(relative_path=rel_path, size_bytes=0, sha256="", exists=False)
                )
        return tuple(records)

    def _default_output_path(self) -> Path:
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        base_dir = (
            self._backups_dir
            if self._backups_dir is not None
            else self.engine.config.resolved_backups_dir()
        )
        return base_dir / f"unikit-backup-{stamp}.json"

    def export_bundle_job(
        self,
        output_path: Path | None = None,
        *,
        dotfile_patterns: Sequence[str] | None = None,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Export installed APT/Flatpak/Snap lists and dotfile metadata to JSON."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run
        target_path = Path(output_path) if output_path is not None else self._default_output_path()
        patterns = tuple(
            DEFAULT_DOTFILE_CANDIDATES if dotfile_patterns is None else dotfile_patterns
        )

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            _check_cancelled(cancel_token, "export")
            installed = await self._apps.list_apps(
                app_filter=AppFilter(sources=frozenset(SUPPORTED_PACKAGE_SOURCES)),
                manually_installed_only=True,
                token=cancel_token,
            )
            grouped: dict[str, set[str]] = {src: set() for src in SUPPORTED_PACKAGE_SOURCES}
            for app in installed:
                if app.source in grouped:
                    grouped[app.source].add(app.id)
            packages = {src: tuple(sorted(grouped[src])) for src in SUPPORTED_PACKAGE_SOURCES}

            dotfiles = await asyncio.to_thread(
                self._collect_dotfile_records_sync,
                patterns,
                cancel_token,
            )
            bundle = BackupBundle(
                schema_version=BACKUP_SCHEMA_VERSION,
                created_at=datetime.now(UTC).isoformat(),
                hostname=platform.node() or "unknown-host",
                packages=packages,
                dotfiles=dotfiles,
            )
            package_counts = {src: len(pkgs) for src, pkgs in packages.items()}

            if not effective_dry_run:
                _check_cancelled(cancel_token, "export")
                await asyncio.to_thread(_atomic_write_json, target_path, bundle.to_dict())

            msg = (
                f"Dry run: prepared backup bundle for {target_path.name}."
                if effective_dry_run
                else f"Exported backup bundle to {target_path}."
            )
            yield ProgressEvent(
                job_id=job_id,
                message=msg,
                percent=95.0,
                payload={
                    "output_path": str(target_path),
                    "dry_run": effective_dry_run,
                    "package_counts": package_counts,
                    "dotfile_count": len(dotfiles),
                    "bundle": bundle.to_dict(),
                },
            )

        return self.engine.run_job(
            action="backup.export",
            target=str(target_path),
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def _inspect_bundle_sync(self, bundle_path: Path) -> BackupBundle:
        if not bundle_path.exists():
            raise FileNotFoundError(f"Backup bundle not found: {bundle_path}")
        try:
            raw_text = bundle_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise BackupValidationError(
                f"Backup bundle is not valid UTF-8: {exc}"
            ) from exc
        try:
            payload = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise BackupValidationError(f"Invalid backup JSON: {exc}") from exc
        return BackupBundle.from_dict(payload)

    async def inspect_bundle(
        self,
        bundle_path: Path,
        *,
        token: CancellationToken | None = None,
    ) -> BackupBundle:
        """Load and strictly validate a JSON backup bundle without modifying the system."""
        _check_cancelled(token, "bundle inspection")
        return await asyncio.to_thread(self._inspect_bundle_sync, Path(bundle_path))

    def restore_bundle_job(
        self,
        bundle_path: Path,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Compute missing packages from a bundle; dry-run previews, real installs APT via D-Bus."""
        path = Path(bundle_path)

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            bundle = await self.inspect_bundle(path, token=cancel_token)
            current_apps = await self._apps.list_apps(
                app_filter=AppFilter(sources=frozenset(SUPPORTED_PACKAGE_SOURCES)),
                manually_installed_only=False,
                token=cancel_token,
            )
            current_by_source: dict[str, set[str]] = {src: set() for src in SUPPORTED_PACKAGE_SOURCES}
            for app in current_apps:
                if app.source in current_by_source:
                    current_by_source[app.source].add(app.id)

            missing = {
                src: tuple(pkg for pkg in bundle.packages[src] if pkg not in current_by_source[src])
                for src in SUPPORTED_PACKAGE_SOURCES
            }
            warnings: list[str] = []
            if bundle.dotfiles:
                warnings.append(
                    "Dotfile entries store metadata hashes only and must be restored manually."
                )
            if missing["flatpak"] or missing["snap"]:
                warnings.append(
                    "Missing Flatpak and Snap apps are listed for review; install them via "
                    "GNOME Software or the Applications page."
                )

            plan = RestorePlan(
                bundle_path=path,
                packages_to_install=missing,
                dotfiles_referenced=tuple(d.relative_path for d in bundle.dotfiles),
                warnings=tuple(warnings),
                dry_run=dry_run,
            )

            if dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        f"Dry run: {len(missing['apt'])} APT, {len(missing['flatpak'])} Flatpak, "
                        f"and {len(missing['snap'])} Snap app(s) missing."
                    ),
                    percent=95.0,
                    payload={
                        "bundle_path": str(path),
                        "dry_run": True,
                        "packages_to_install": {k: list(v) for k, v in plan.packages_to_install.items()},
                        "dotfiles_referenced": list(plan.dotfiles_referenced),
                        "warnings": list(plan.warnings),
                    },
                )
                return

            apt_to_install = plan.packages_to_install["apt"]
            if apt_to_install:
                _check_cancelled(cancel_token, "restore")
                if self._daemon_client is not None:
                    await self._daemon_client.manage_packages(
                        "install",
                        apt_to_install,
                        dry_run=False,
                        token=cancel_token,
                    )
                else:
                    async with PrivilegedDaemonClient() as client:
                        await client.manage_packages(
                            "install",
                            apt_to_install,
                            dry_run=False,
                            token=cancel_token,
                        )

            yield ProgressEvent(
                job_id=job_id,
                message=f"Restore completed ({len(apt_to_install)} APT package(s) requested).",
                percent=95.0,
                payload={
                    "bundle_path": str(path),
                    "dry_run": False,
                    "packages_to_install": {k: list(v) for k, v in plan.packages_to_install.items()},
                    "dotfiles_referenced": list(plan.dotfiles_referenced),
                    "warnings": list(plan.warnings),
                },
            )

        return self.engine.run_job(
            action="backup.restore",
            target=str(path),
            worker=worker,
            dry_run=dry_run,
            token=token,
        )
