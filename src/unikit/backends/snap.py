"""Snap backend supporting app listing, disabled old revision detection, and D-Bus cleanup.

Sizes are read directly from `<snaps_dir>/<name>_<rev>.snap`. Real mutations
(`dry_run=False`) always delegate to `org.unikit.Daemon` via `PrivilegedDaemonClient`.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner, sanitize_preview
from unikit.backends.base import CleanCandidate, InstalledApp, PackageBackend
from unikit.core.dbus_client import DaemonResponse, PrivilegedDaemonClient
from unikit.core.events import CancellationToken

SNAP_NAME_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?\Z")
SNAP_REV_RE = re.compile(r"\A[0-9]+\Z")
DEFAULT_SNAPS_DIR = Path("/var/lib/snapd/snaps")
CORE_SNAP_NAMES: frozenset[str] = frozenset({"snapd", "bare"})
NOSNAP_PREF_PATH = Path("/etc/apt/preferences.d/99-unikit-nosnap.pref")
FIREFOX_HUNSPELL_MOUNT = r"var-snap-firefox-common-host\x2dhunspell.mount"
_SNAP_CONTENT_PREFIXES: tuple[str, ...] = (
    "ffmpeg-",
    "gnome-",
    "gtk-",
    "kf5-",
    "kf6-",
    "kde-",
    "mesa-",
    "icon-theme",
    "snapd-desktop-integration",
)


def render_nosnap_pref() -> str:
    """Render the APT preference file preventing automatic snapd re-installation."""
    return (
        "# Managed by UniKit — delete this file (or use Re-enable Snap) to allow snapd again\n"
        "Package: snapd\n"
        "Pin: release a=*\n"
        "Pin-Priority: -10\n"
    )


def classify_snap_tier(snap_name: str) -> int:
    """Order snaps for clean removal: 0=apps, 1=desktop/content, 2=base/core, 3=snapd."""
    if snap_name == "snapd":
        return 3
    if snap_name == "bare" or snap_name.startswith("core"):
        return 2
    if snap_name.startswith(_SNAP_CONTENT_PREFIXES):
        return 1
    return 0


def sort_snaps_for_removal(snap_names: Sequence[str]) -> list[str]:
    """Return validated, deduplicated Snap names ordered safely for dependency removal."""
    seen: set[str] = set()
    valid: list[str] = []
    for name in snap_names:
        cleaned = name.strip()
        if cleaned and SNAP_NAME_RE.match(cleaned) and cleaned not in seen:
            seen.add(cleaned)
            valid.append(cleaned)
    valid.sort(key=lambda item: (classify_snap_tier(item), item))
    return valid


class SnapBackendError(RuntimeError):
    """Base exception for Snap backend errors."""


class SnapUnavailableError(SnapBackendError):
    """Raised when the `snap` command is not installed on the system."""


class SnapValidationError(SnapBackendError, ValueError):
    """Raised when a Snap name or parameter fails validation."""


class SnapPackageNotFoundError(SnapBackendError, KeyError):
    """Raised when a requested Snap package is not currently installed."""


@dataclass(frozen=True, slots=True)
class SnapRevision:
    """Installed Snap revision entry (active or disabled old revision)."""

    name: str
    version: str
    revision: str
    size_bytes: int
    tracking: str
    publisher: str
    notes: tuple[str, ...]
    disabled: bool
    snap_file: Path

    def to_clean_candidate(self) -> CleanCandidate:
        """Convert a disabled old Snap revision into a Safe Cleaner candidate."""
        return CleanCandidate(
            id=f"snap-revision:{self.name}:{self.revision}",
            category="snap-old-revision",
            path=str(self.snap_file),
            size_bytes=self.size_bytes,
            impact_note=(
                f"Disabled old Snap revision (rev {self.revision}, {self.version}) kept for "
                "rollback. Safe to remove to reclaim disk space."
            ),
            requires_admin=True,
        )


@dataclass(frozen=True, slots=True)
class SnapRemovalPlan:
    """Dry-run preview plan for removing a Snap package."""

    snap_name: str
    active_version: str
    revisions_to_remove: tuple[str, ...]
    freed_bytes: int
    purge: bool
    warnings: tuple[str, ...] = ()
    dry_run: bool = True


@dataclass(frozen=True, slots=True)
class SnapCleanPlan:
    """Dry-run preview plan for removing disabled old Snap revisions."""

    revisions: tuple[SnapRevision, ...]
    total_freed_bytes: int
    dry_run: bool = True


def validate_snap_name(name: Any) -> str:
    """Validate a Snap package name against Snapcraft naming rules."""
    if not isinstance(name, str) or not SNAP_NAME_RE.match(name):
        raise SnapValidationError(f"Invalid Snap package name: {sanitize_preview(name)!r}")
    return name


def _check_cancelled(token: CancellationToken | None, operation: str) -> None:
    if token is not None and token.is_cancelled:
        raise asyncio.CancelledError(f"Snap {operation} cancelled by user.")


def _stat_snap_size(snap_file: Path) -> int:
    try:
        return max(0, snap_file.stat().st_size)
    except OSError:
        return 0


def _is_core_snap(name: str) -> bool:
    return name in CORE_SNAP_NAMES or name.startswith("core")


class SnapBackend(PackageBackend):
    """Async, cancellable Snap backend delegating privileged mutations to the D-Bus daemon."""

    source_name = "snap"

    def __init__(
        self,
        *,
        runner: CommandRunner | None = None,
        snaps_dir: Path = DEFAULT_SNAPS_DIR,
        daemon_client: PrivilegedDaemonClient | None = None,
        binary: str = "snap",
    ) -> None:
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._snaps_dir = snaps_dir
        self._daemon_client = daemon_client
        self._binary = binary

    async def is_available(self) -> bool:
        """Return True when the `snap` binary is available on PATH."""
        return self._runner.which(self._binary) is not None

    def _require_binary(self) -> None:
        if self._runner.which(self._binary) is None:
            raise SnapUnavailableError("Snap is not installed or not available on PATH.")

    async def _list_all_revisions(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> list[SnapRevision]:
        _check_cancelled(token, "package listing")
        self._require_binary()
        result = await self._runner.run([self._binary, "list", "--all"], token=token)
        if result.returncode != 0:
            detail = result.stderr.strip() or f"exit code {result.returncode}"
            raise SnapBackendError(f"Failed to list Snap packages: {detail}")

        revisions: list[SnapRevision] = []
        for line in result.stdout.splitlines():
            _check_cancelled(token, "package listing")
            parts = line.split()
            if len(parts) < 6:
                continue
            if parts[0] == "Name" and parts[2] == "Rev":
                continue

            name, version, rev, tracking, publisher, raw_notes = parts[:6]
            if not SNAP_NAME_RE.match(name) or not SNAP_REV_RE.match(rev):
                continue

            notes = tuple(
                token_str.strip()
                for token_str in raw_notes.split(",")
                if token_str.strip() and token_str.strip() != "-"
            )
            disabled = "disabled" in notes
            snap_file = self._snaps_dir / f"{name}_{rev}.snap"
            size_bytes = await asyncio.to_thread(_stat_snap_size, snap_file)
            revisions.append(
                SnapRevision(
                    name=name,
                    version=version,
                    revision=rev,
                    size_bytes=size_bytes,
                    tracking=tracking,
                    publisher=publisher,
                    notes=notes,
                    disabled=disabled,
                    snap_file=snap_file,
                )
            )
        return revisions

    async def list_installed(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> list[InstalledApp]:
        """List active installed Snap packages with sizes from local .snap files."""
        revisions = await self._list_all_revisions(token=token)
        apps = [
            InstalledApp(
                id=rev.name,
                name=rev.name,
                source=self.source_name,
                version=rev.version,
                size_bytes=rev.size_bytes,
                summary=f"Track: {rev.tracking} | Publisher: {rev.publisher}",
            )
            for rev in revisions
            if not rev.disabled
        ]
        apps.sort(key=lambda app: app.id)
        return apps

    async def list_disabled_revisions(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> list[SnapRevision]:
        """Detect disabled old Snap revisions kept for rollback."""
        revisions = await self._list_all_revisions(token=token)
        disabled = [rev for rev in revisions if rev.disabled]
        disabled.sort(key=lambda rev: (-rev.size_bytes, rev.name, rev.revision))
        return disabled

    async def scan_disabled_revisions(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> list[CleanCandidate]:
        """Return disabled old Snap revisions as Safe Cleaner candidates."""
        disabled = await self.list_disabled_revisions(token=token)
        return [rev.to_clean_candidate() for rev in disabled]

    async def plan_removal(
        self,
        snap_name: str,
        *,
        purge: bool = False,
        token: CancellationToken | None = None,
    ) -> SnapRemovalPlan:
        """Build a dry-run preview plan for removing an installed Snap package."""
        valid_name = validate_snap_name(snap_name)
        if not isinstance(purge, bool):
            raise SnapValidationError("Parameter 'purge' must be a boolean.")
        _check_cancelled(token, "removal preview")

        all_revisions = await self._list_all_revisions(token=token)
        matches = [rev for rev in all_revisions if rev.name == valid_name]
        if not matches:
            raise SnapPackageNotFoundError(f"Snap package '{valid_name}' is not installed.")

        active = next((rev for rev in matches if not rev.disabled), matches[0])
        warnings: list[str] = []
        if _is_core_snap(valid_name):
            warnings.append(
                "Removing core or base Snap packages may break other installed Snap applications."
            )
        if purge:
            warnings.append(
                "Purge mode removes the Snap without saving an automatic data snapshot."
            )

        return SnapRemovalPlan(
            snap_name=valid_name,
            active_version=active.version,
            revisions_to_remove=tuple(sorted(rev.revision for rev in matches)),
            freed_bytes=sum(rev.size_bytes for rev in matches),
            purge=purge,
            warnings=tuple(warnings),
            dry_run=True,
        )

    async def uninstall(
        self,
        snap_name: str,
        *,
        purge: bool = False,
        dry_run: bool = True,
        token: CancellationToken | None = None,
    ) -> SnapRemovalPlan | DaemonResponse:
        """Preview (dry_run=True) or uninstall/purge a Snap via org.unikit.Daemon."""
        if not isinstance(dry_run, bool):
            raise SnapValidationError("Parameter 'dry_run' must be a boolean.")

        plan = await self.plan_removal(snap_name, purge=purge, token=token)
        if dry_run:
            return plan

        _check_cancelled(token, "uninstall")
        operation = "purge" if purge else "remove"
        if self._daemon_client is not None:
            return await self._daemon_client.manage_packages(
                operation,
                (plan.snap_name,),
                dry_run=False,
                token=token,
            )

        async with PrivilegedDaemonClient() as client:
            return await client.manage_packages(
                operation,
                (plan.snap_name,),
                dry_run=False,
                token=token,
            )

    async def clean_disabled_revisions(
        self,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
    ) -> SnapCleanPlan | DaemonResponse:
        """Preview (dry_run=True) or clean disabled old Snap revisions via org.unikit.Daemon."""
        if not isinstance(dry_run, bool):
            raise SnapValidationError("Parameter 'dry_run' must be a boolean.")

        revisions = tuple(await self.list_disabled_revisions(token=token))
        if dry_run:
            return SnapCleanPlan(
                revisions=revisions,
                total_freed_bytes=sum(rev.size_bytes for rev in revisions),
                dry_run=True,
            )

        _check_cancelled(token, "disabled revision cleanup")
        if self._daemon_client is not None:
            return await self._daemon_client.clean_system_target(
                "snap-old-revisions",
                dry_run=False,
                token=token,
            )

        async with PrivilegedDaemonClient() as client:
            return await client.clean_system_target(
                "snap-old-revisions",
                dry_run=False,
                token=token,
            )
