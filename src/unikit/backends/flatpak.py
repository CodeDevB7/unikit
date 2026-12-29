"""Flatpak backend supporting app listing, unused runtime detection, and dry-run removal.

Executes `flatpak` safely via `AsyncSubprocessRunner` (never `shell=True`, never `sudo`/`pkexec`).
"""

from __future__ import annotations

import asyncio
import fnmatch
import re
from dataclasses import dataclass
from typing import Any

from unikit.backends._exec import (
    AsyncSubprocessRunner,
    CommandRunner,
    parse_size_to_bytes,
    sanitize_preview,
)
from unikit.backends.base import CleanCandidate, InstalledApp, PackageBackend
from unikit.core.events import CancellationToken

FLATPAK_APP_ID_RE = re.compile(
    r"\A[A-Za-z0-9_][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_][A-Za-z0-9_-]*)+\Z"
)
MAX_FLATPAK_ID_LENGTH = 255
FLATHUB_REPO_URL = "https://dl.flathub.org/repo/flathub.flatpakrepo"


@dataclass(frozen=True, slots=True)
class _ExtensionPoint:
    """Extension point declared in Flatpak runtime or application metadata."""

    ext_id: str
    versions: frozenset[str]
    subdirectories: bool
    parent_branch: str | None


class FlatpakBackendError(RuntimeError):
    """Base exception for Flatpak backend errors."""


class FlatpakUnavailableError(FlatpakBackendError):
    """Raised when the `flatpak` command is not installed on the system."""


class FlatpakValidationError(FlatpakBackendError, ValueError):
    """Raised when a Flatpak application ID or parameter fails validation."""


class FlatpakAppNotFoundError(FlatpakBackendError, KeyError):
    """Raised when a requested Flatpak application is not currently installed."""


@dataclass(frozen=True, slots=True)
class FlatpakRuntime:
    """Installed Flatpak runtime or extension reported as unused by Flatpak."""

    ref: str
    app_id: str
    name: str
    branch: str
    version: str
    size_bytes: int
    installation: str = "system"

    def to_clean_candidate(self) -> CleanCandidate:
        """Convert this unused runtime into a Safe Cleaner candidate."""
        label = self.name or self.app_id
        branch_info = f" (branch {self.branch})" if self.branch else ""
        return CleanCandidate(
            id=f"flatpak-runtime:{self.ref}",
            category="flatpak-unused-runtime",
            path=f"flatpak://{self.ref}",
            size_bytes=self.size_bytes,
            impact_note=(
                f"Unused Flatpak runtime or extension '{label}'{branch_info} no longer needed "
                "by any installed application. Safe to remove."
            ),
            requires_admin=(self.installation == "system"),
        )


@dataclass(frozen=True, slots=True)
class FlatpakRemovalPlan:
    """Dry-run or completed removal plan for a Flatpak application."""

    app_id: str
    name: str
    version: str
    size_bytes: int
    delete_data: bool
    installation: str
    warnings: tuple[str, ...] = ()
    dry_run: bool = True


@dataclass(frozen=True, slots=True)
class _InstalledFlatpakEntry:
    app: InstalledApp
    installation: str


def validate_flatpak_app_id(app_id: Any) -> str:
    """Validate a reverse-DNS Flatpak application ID."""
    if (
        not isinstance(app_id, str)
        or len(app_id) > MAX_FLATPAK_ID_LENGTH
        or not FLATPAK_APP_ID_RE.match(app_id)
    ):
        raise FlatpakValidationError(
            f"Invalid Flatpak application ID: {sanitize_preview(app_id)!r}"
        )
    return app_id


def _check_cancelled(token: CancellationToken | None, operation: str) -> None:
    if token is not None and token.is_cancelled:
        raise asyncio.CancelledError(f"Flatpak {operation} cancelled by user.")


def _normalize_ref(ref: str) -> str:
    cleaned = ref.strip()
    for prefix in ("runtime/", "app/"):
        if cleaned.startswith(prefix):
            return cleaned[len(prefix) :]
    return cleaned


def _installation_flag(installation: str) -> str:
    return "--user" if installation == "user" else "--system"


def _parse_app_runtime_table(
    stdout: str,
) -> tuple[set[tuple[str, str]], list[tuple[str, str]]]:
    """Parse `flatpak list --app --columns=application,runtime,installation`."""
    used_runtimes: set[tuple[str, str]] = set()
    installed_apps: list[tuple[str, str]] = []
    for line in stdout.splitlines():
        if not line.strip():
            continue
        cols = [col.strip() for col in line.split("\t")]
        if len(cols) < 2:
            continue
        app_id = cols[0]
        runtime_ref = _normalize_ref(cols[1])
        installation = cols[2].lower() if len(cols) >= 3 and cols[2] else "system"
        if app_id:
            installed_apps.append((app_id, installation))
        if runtime_ref:
            used_runtimes.add((runtime_ref, installation))
    return used_runtimes, installed_apps


def _parse_pinned_patterns(stdout: str) -> list[str]:
    """Parse `flatpak pin` output into ref glob patterns."""
    patterns: list[str] = []
    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped or stripped.lower().startswith("no pinned"):
            continue
        patterns.append(stripped)
    return patterns


def _is_pinned(rt: FlatpakRuntime, patterns: list[str]) -> bool:
    short_ref = _normalize_ref(rt.ref)
    full_ref = rt.ref if rt.ref.startswith("runtime/") else f"runtime/{short_ref}"
    for pattern in patterns:
        if fnmatch.fnmatchcase(short_ref, pattern) or fnmatch.fnmatchcase(full_ref, pattern):
            return True
    return False


def _parse_metadata_extensions(
    metadata: str,
    *,
    parent_branch: str | None,
) -> tuple[list[_ExtensionPoint], str | None]:
    """Extract `[Extension ...]` points and optional `[ExtensionOf] ref` from Flatpak metadata."""
    extensions: list[_ExtensionPoint] = []
    extension_of_ref: str | None = None

    current_section: str | None = None
    current_ext_id: str | None = None
    current_versions: set[str] = set()
    current_subdirs = False

    def _flush_extension() -> None:
        nonlocal current_ext_id, current_versions, current_subdirs
        if current_ext_id is not None:
            extensions.append(
                _ExtensionPoint(
                    ext_id=current_ext_id,
                    versions=frozenset(current_versions),
                    subdirectories=current_subdirs,
                    parent_branch=parent_branch,
                )
            )
        current_ext_id = None
        current_versions = set()
        current_subdirs = False

    for raw_line in metadata.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            _flush_extension()
            current_section = line[1:-1].strip()
            if current_section.startswith("Extension "):
                ext_id = current_section[len("Extension ") :].strip()
                if ext_id:
                    current_ext_id = ext_id
            continue
        if "=" not in line:
            continue
        key, val = (part.strip() for part in line.split("=", 1))
        if current_ext_id is not None:
            if key == "version" and val:
                current_versions.add(val)
            elif key == "versions" and val:
                for token in val.split(";"):
                    if token.strip():
                        current_versions.add(token.strip())
            elif key == "subdirectories":
                current_subdirs = val.lower() == "true"
        elif current_section == "ExtensionOf" and key == "ref" and val:
            extension_of_ref = _normalize_ref(val)

    _flush_extension()
    return extensions, extension_of_ref


def _extension_matches(ext: _ExtensionPoint, rt: FlatpakRuntime) -> bool:
    if rt.app_id != ext.ext_id and not rt.app_id.startswith(f"{ext.ext_id}."):
        return False
    if ext.versions:
        return rt.branch in ext.versions
    if ext.subdirectories:
        return True
    if ext.parent_branch:
        return rt.branch == ext.parent_branch or rt.branch.startswith(f"{ext.parent_branch}-")
    return True


def _parse_runtime_table(stdout: str) -> list[FlatpakRuntime]:
    """Parse tab-separated `flatpak list --runtime --columns=...` output."""
    runtimes: list[FlatpakRuntime] = []
    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        cols = [col.strip() for col in line.split("\t")]
        if len(cols) < 6:
            continue
        ref = cols[0]
        app_id = cols[1]
        name = cols[2] or app_id
        branch = cols[3]
        version = cols[4]
        size_bytes = parse_size_to_bytes(cols[5])
        installation = cols[6].lower() if len(cols) >= 7 and cols[6] else "system"
        runtimes.append(
            FlatpakRuntime(
                ref=ref,
                app_id=app_id,
                name=name,
                branch=branch,
                version=version,
                size_bytes=size_bytes,
                installation=installation,
            )
        )
    return runtimes


class FlatpakBackend(PackageBackend):
    """Async, cancellable Flatpak package backend."""

    source_name = "flatpak"

    def __init__(
        self,
        *,
        runner: CommandRunner | None = None,
        binary: str = "flatpak",
    ) -> None:
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._binary = binary

    async def is_available(self) -> bool:
        """Return True when the `flatpak` binary is available on PATH."""
        return self._runner.which(self._binary) is not None

    def _require_binary(self) -> None:
        if self._runner.which(self._binary) is None:
            raise FlatpakUnavailableError(
                "Flatpak is not installed or not available on PATH."
            )

    async def _list_installed_entries(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> list[_InstalledFlatpakEntry]:
        _check_cancelled(token, "application listing")
        self._require_binary()
        argv = [
            self._binary,
            "list",
            "--app",
            "--columns=application,name,version,size,description,installation",
        ]
        result = await self._runner.run(argv, token=token)
        if result.returncode != 0:
            detail = result.stderr.strip() or f"exit code {result.returncode}"
            raise FlatpakBackendError(f"Failed to list Flatpak applications: {detail}")

        entries: list[_InstalledFlatpakEntry] = []
        for line in result.stdout.splitlines():
            _check_cancelled(token, "application listing")
            if not line.strip():
                continue
            cols = [col.strip() for col in line.split("\t")]
            if len(cols) < 4:
                continue
            app_id = cols[0]
            if not app_id:
                continue
            name = cols[1] or app_id
            version = cols[2]
            size_bytes = parse_size_to_bytes(cols[3])
            summary = cols[4] if len(cols) >= 5 else ""
            installation = cols[5].lower() if len(cols) >= 6 and cols[5] else "system"
            entries.append(
                _InstalledFlatpakEntry(
                    app=InstalledApp(
                        id=app_id,
                        name=name,
                        source=self.source_name,
                        version=version,
                        size_bytes=size_bytes,
                        summary=summary,
                    ),
                    installation=installation,
                )
            )
        entries.sort(key=lambda entry: entry.app.id)
        return entries

    async def list_installed(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> list[InstalledApp]:
        """List installed Flatpak applications with sizes and descriptions."""
        entries = await self._list_installed_entries(token=token)
        return [entry.app for entry in entries]

    async def _read_metadata(
        self,
        ref: str,
        installation: str,
        *,
        token: CancellationToken | None = None,
    ) -> str:
        result = await self._runner.run(
            [self._binary, "info", _installation_flag(installation), "--show-metadata", ref],
            token=token,
        )
        return result.stdout if result.returncode == 0 else ""

    async def list_unused_runtimes(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> list[FlatpakRuntime]:
        """Detect unused Flatpak runtimes and extensions using read-only metadata inspection."""
        _check_cancelled(token, "unused runtime scan")
        self._require_binary()

        runtime_result = await self._runner.run(
            [
                self._binary,
                "list",
                "--runtime",
                "--columns=ref,application,name,branch,version,size,installation",
            ],
            token=token,
        )
        if runtime_result.returncode != 0:
            detail = runtime_result.stderr.strip() or f"exit code {runtime_result.returncode}"
            raise FlatpakBackendError(f"Failed to inspect Flatpak runtimes: {detail}")

        installed_runtimes = _parse_runtime_table(runtime_result.stdout)
        if not installed_runtimes:
            return []

        _check_cancelled(token, "unused runtime scan")
        app_result = await self._runner.run(
            [
                self._binary,
                "list",
                "--app",
                "--columns=application,runtime,installation",
            ],
            token=token,
        )
        if app_result.returncode != 0:
            detail = app_result.stderr.strip() or f"exit code {app_result.returncode}"
            raise FlatpakBackendError(f"Failed to inspect Flatpak applications: {detail}")

        used_runtime_keys, installed_apps = _parse_app_runtime_table(app_result.stdout)

        # Read pinned patterns per installation present in installed runtimes.
        pinned_by_inst: dict[str, list[str]] = {}
        for inst in sorted({rt.installation for rt in installed_runtimes}):
            _check_cancelled(token, "unused runtime scan")
            pin_res = await self._runner.run(
                [self._binary, "pin", _installation_flag(inst)],
                token=token,
            )
            pinned_by_inst[inst] = (
                _parse_pinned_patterns(pin_res.stdout) if pin_res.returncode == 0 else []
            )

        active_keys: set[tuple[str, str]] = set()
        active_short_refs: set[tuple[str, str]] = set(used_runtime_keys)
        active_app_ids: set[tuple[str, str]] = set(installed_apps)

        for rt in installed_runtimes:
            short_ref = _normalize_ref(rt.ref)
            if (short_ref, rt.installation) in used_runtime_keys or _is_pinned(
                rt, pinned_by_inst.get(rt.installation, [])
            ):
                active_keys.add((rt.ref, rt.installation))
                active_short_refs.add((short_ref, rt.installation))

        # Collect declared extension points from active runtimes and installed apps.
        extensions_by_inst: dict[str, list[_ExtensionPoint]] = {}
        for rt in installed_runtimes:
            if (rt.ref, rt.installation) not in active_keys:
                continue
            _check_cancelled(token, "unused runtime scan")
            meta = await self._read_metadata(rt.ref, rt.installation, token=token)
            if meta:
                exts, _ = _parse_metadata_extensions(meta, parent_branch=rt.branch)
                extensions_by_inst.setdefault(rt.installation, []).extend(exts)

        for app_id, inst in installed_apps:
            _check_cancelled(token, "unused runtime scan")
            meta = await self._read_metadata(app_id, inst, token=token)
            if meta:
                exts, _ = _parse_metadata_extensions(meta, parent_branch=None)
                extensions_by_inst.setdefault(inst, []).extend(exts)

        # Mark runtimes matched by active extension points or declaring ExtensionOf an active ref.
        for rt in installed_runtimes:
            key = (rt.ref, rt.installation)
            if key in active_keys:
                continue
            inst_exts = extensions_by_inst.get(rt.installation, [])
            if any(_extension_matches(ext, rt) for ext in inst_exts):
                active_keys.add(key)
                active_short_refs.add((_normalize_ref(rt.ref), rt.installation))
                continue
            _check_cancelled(token, "unused runtime scan")
            meta = await self._read_metadata(rt.ref, rt.installation, token=token)
            if meta:
                _, ext_of = _parse_metadata_extensions(meta, parent_branch=rt.branch)
                if ext_of is not None and (
                    (ext_of, rt.installation) in active_short_refs
                    or (ext_of.split("/", 1)[0], rt.installation) in active_app_ids
                ):
                    active_keys.add(key)
                    active_short_refs.add((_normalize_ref(rt.ref), rt.installation))

        unused = [rt for rt in installed_runtimes if (rt.ref, rt.installation) not in active_keys]
        unused.sort(key=lambda rt: (-rt.size_bytes, rt.ref))
        return unused

    async def scan_unused_runtimes(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> list[CleanCandidate]:
        """Return unused Flatpak runtimes as Safe Cleaner candidates."""
        runtimes = await self.list_unused_runtimes(token=token)
        return [rt.to_clean_candidate() for rt in runtimes]

    async def plan_removal(
        self,
        app_id: str,
        *,
        delete_data: bool = False,
        token: CancellationToken | None = None,
    ) -> FlatpakRemovalPlan:
        """Build a removal preview for an installed Flatpak application."""
        valid_id = validate_flatpak_app_id(app_id)
        if not isinstance(delete_data, bool):
            raise FlatpakValidationError("Parameter 'delete_data' must be a boolean.")
        _check_cancelled(token, "removal preview")

        entries = await self._list_installed_entries(token=token)
        entry = next((item for item in entries if item.app.id == valid_id), None)
        if entry is None:
            raise FlatpakAppNotFoundError(
                f"Flatpak application '{valid_id}' is not installed."
            )

        warnings: list[str] = []
        if delete_data:
            warnings.append(
                f"Deleting app data will permanently remove sandbox data under "
                f"~/.var/app/{valid_id}."
            )

        return FlatpakRemovalPlan(
            app_id=entry.app.id,
            name=entry.app.name,
            version=entry.app.version,
            size_bytes=entry.app.size_bytes,
            delete_data=delete_data,
            installation=entry.installation,
            warnings=tuple(warnings),
            dry_run=True,
        )

    async def uninstall(
        self,
        app_id: str,
        *,
        delete_data: bool = False,
        dry_run: bool = True,
        token: CancellationToken | None = None,
    ) -> FlatpakRemovalPlan:
        """Preview (dry_run=True) or uninstall a Flatpak application."""
        if not isinstance(dry_run, bool):
            raise FlatpakValidationError("Parameter 'dry_run' must be a boolean.")

        plan = await self.plan_removal(app_id, delete_data=delete_data, token=token)
        if dry_run:
            return plan

        _check_cancelled(token, "uninstall")
        argv = [self._binary, "uninstall", "--noninteractive", "-y"]
        if delete_data:
            argv.append("--delete-data")
        argv.extend(["--", plan.app_id])

        result = await self._runner.run(argv, token=token)
        if result.returncode != 0:
            detail = result.stderr.strip() or f"exit code {result.returncode}"
            raise FlatpakBackendError(
                f"Failed to uninstall Flatpak application '{plan.app_id}': {detail}"
            )

        return FlatpakRemovalPlan(
            app_id=plan.app_id,
            name=plan.name,
            version=plan.version,
            size_bytes=plan.size_bytes,
            delete_data=plan.delete_data,
            installation=plan.installation,
            warnings=plan.warnings,
            dry_run=False,
        )
