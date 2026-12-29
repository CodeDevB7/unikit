"""3-stage Safe Cleaner Engine: Scan -> Preview -> Execute (Task 2.3)."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from unikit.backends._exec import (
    AsyncSubprocessRunner,
    CommandRunner,
    sanitize_preview,
)
from unikit.backends.apt import AptBackend, AptBackendError
from unikit.backends.base import CleanCandidate
from unikit.backends.flatpak import FlatpakBackend, FlatpakBackendError
from unikit.backends.snap import SnapBackend, SnapBackendError
from unikit.backends.snapshots import (
    INCOMPLETE_SNAPSHOT_MIN_AGE_SECONDS,
    find_incomplete_snapper_snapshots,
    find_incomplete_timeshift_snapshots,
)
from unikit.core.config import get_xdg_paths
from unikit.core.dbus_client import PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import CancellationToken, ProgressEvent

logger = logging.getLogger(__name__)

DAEMON_CATEGORY_TARGETS: dict[str, str] = {
    "apt-orphan": "apt-autoremove",
    "apt-cache": "apt-cache",
    "snap-old-revision": "snap-old-revisions",
    "journald-logs": "journald-vacuum",
    "timeshift-broken-snapshot": "timeshift-broken-snapshots",
    "snapper-broken-snapshot": "snapper-broken-snapshots",
}

BROWSER_CACHE_SUBDIRS: dict[str, tuple[str, str]] = {
    "firefox": ("Mozilla Firefox", "mozilla/firefox"),
    "google-chrome": ("Google Chrome", "google-chrome"),
    "chromium": ("Chromium", "chromium"),
    "brave": ("Brave", "BraveSoftware"),
}

# Sandboxed Snap and Flatpak browser cache paths relative to the user's HOME directory.
BROWSER_SANDBOX_CACHE_TARGETS: tuple[tuple[str, str, str], ...] = (
    ("firefox-snap", "Mozilla Firefox (Snap)", "snap/firefox/common/.cache/mozilla/firefox"),
    (
        "firefox-flatpak",
        "Mozilla Firefox (Flatpak)",
        ".var/app/org.mozilla.firefox/cache/mozilla/firefox",
    ),
    (
        "google-chrome-snap",
        "Google Chrome (Snap)",
        "snap/google-chrome/common/.cache/google-chrome",
    ),
    (
        "google-chrome-flatpak",
        "Google Chrome (Flatpak)",
        ".var/app/com.google.Chrome/cache/google-chrome",
    ),
    ("chromium-snap", "Chromium (Snap)", "snap/chromium/common/.cache/chromium"),
    (
        "chromium-flatpak",
        "Chromium (Flatpak)",
        ".var/app/org.chromium.Chromium/cache/chromium",
    ),
    ("brave-snap", "Brave (Snap)", "snap/brave/common/.cache/BraveSoftware"),
    (
        "brave-flatpak",
        "Brave (Flatpak)",
        ".var/app/com.brave.Browser/cache/BraveSoftware",
    ),
)

USER_TRASH_CATEGORIES: frozenset[str] = frozenset({"user-thumbnails", "browser-cache"})
JOURNAL_VACUUM_RETENTION_DAYS = 7


class CleanerError(RuntimeError):
    """Base exception for Safe Cleaner errors."""


class CleanerValidationError(CleanerError, ValueError):
    """Raised when cleanup selection IDs or options fail validation."""


@dataclass(frozen=True, slots=True)
class CleanerPreview:
    """Stage-2 preview summary before any cleanup action runs."""

    candidates: tuple[CleanCandidate, ...]
    total_bytes: int
    requires_admin: bool
    category_totals: dict[str, int]


def _check_cancelled(token: CancellationToken | None, operation: str) -> None:
    if token is not None and token.is_cancelled:
        raise asyncio.CancelledError(f"Safe Cleaner {operation} cancelled by user.")


def _dir_size_bytes(path: Path, token: CancellationToken | None, *, glob_pattern: str = "*") -> int:
    _check_cancelled(token, "size scan")
    if not path.is_dir():
        return 0

    if glob_pattern != "*":
        total = 0
        try:
            for item in path.glob(glob_pattern):
                _check_cancelled(token, "size scan")
                try:
                    if item.is_file() and not item.is_symlink():
                        total += max(0, item.stat().st_size)
                except OSError:
                    continue
        except OSError:
            return 0
        return total

    total = 0
    stack: list[Path] = [path]
    while stack:
        _check_cancelled(token, "size scan")
        current = stack.pop()
        try:
            entries = list(current.iterdir())
        except OSError:
            continue
        for entry in entries:
            _check_cancelled(token, "size scan")
            try:
                if entry.is_symlink():
                    continue
                if entry.is_file():
                    total += max(0, entry.stat().st_size)
                elif entry.is_dir():
                    stack.append(entry)
            except OSError:
                continue
    return total


def _archived_journal_size_bytes(
    journal_dir: Path,
    token: CancellationToken | None,
    *,
    retention_days: int = JOURNAL_VACUUM_RETENTION_DAYS,
) -> int:
    """Measure only archived journald files (*@*.journal*) older than retention_days.

    Active journals (system.journal, user-*.journal) and logs newer than 7 days
    are never removed by `journalctl --vacuum-time=7d`, so excluding them avoids
    phantom items that cannot be cleaned.
    """
    _check_cancelled(token, "journal scan")
    if not journal_dir.is_dir():
        return 0

    cutoff = time.time() - (retention_days * 86_400)
    total = 0
    stack: list[Path] = [journal_dir]
    while stack:
        _check_cancelled(token, "journal scan")
        current = stack.pop()
        try:
            entries = list(current.iterdir())
        except OSError:
            continue
        for entry in entries:
            _check_cancelled(token, "journal scan")
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir():
                    stack.append(entry)
                elif entry.is_file() and "@" in entry.name and ".journal" in entry.name:
                    st = entry.stat()
                    if st.st_mtime < cutoff:
                        total += max(0, st.st_size)
            except OSError:
                continue
    return total


class SafeCleaner:
    """Mandatory 3-stage Safe Cleaner (Scan -> Preview -> Execute)."""

    def __init__(
        self,
        *,
        engine: UniKitEngine | None = None,
        apt: AptBackend | None = None,
        flatpak: FlatpakBackend | None = None,
        snap: SnapBackend | None = None,
        daemon_client: PrivilegedDaemonClient | None = None,
        runner: CommandRunner | None = None,
        apt_cache_dir: Path = Path("/var/cache/apt/archives"),
        journal_dir: Path = Path("/var/log/journal"),
        timeshift_root: Path = Path("/timeshift"),
        snapper_root: Path = Path("/.snapshots"),
        proc_root: Path = Path("/proc"),
        mountinfo_path: Path = Path("/proc/self/mountinfo"),
        snapshot_min_age_seconds: int = INCOMPLETE_SNAPSHOT_MIN_AGE_SECONDS,
        cache_dir: Path | None = None,
        home_dir: Path | None = None,
        gio_binary: str = "gio",
        flatpak_binary: str = "flatpak",
        journalctl_binary: str = "journalctl",
    ) -> None:
        self.engine = engine or UniKitEngine()
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._apt = apt or AptBackend()
        self._flatpak = flatpak or FlatpakBackend(runner=self._runner, binary=flatpak_binary)
        self._snap = snap or SnapBackend(runner=self._runner)
        self._daemon_client = daemon_client
        self._apt_cache_dir = apt_cache_dir
        self._journal_dir = journal_dir
        self._timeshift_root = timeshift_root
        self._snapper_root = snapper_root
        self._proc_root = proc_root
        self._mountinfo_path = mountinfo_path
        self._snapshot_min_age_seconds = snapshot_min_age_seconds
        self._cache_dir = cache_dir if cache_dir is not None else get_xdg_paths().cache_dir.parent
        self._home_dir = (
            home_dir
            if home_dir is not None
            else (cache_dir.parent if cache_dir is not None else Path.home())
        )
        self._gio_binary = gio_binary
        self._flatpak_binary = flatpak_binary
        self._journalctl_binary = journalctl_binary

    def _iter_browser_cache_targets(self) -> list[tuple[str, str, Path]]:
        targets: list[tuple[str, str, Path]] = [
            (f"browser-cache:{key}", f"{label} (APT)", self._cache_dir / rel_path)
            for key, (label, rel_path) in BROWSER_CACHE_SUBDIRS.items()
        ]
        for key, label, rel_path in BROWSER_SANDBOX_CACHE_TARGETS:
            targets.append((f"browser-cache:{key}", label, self._home_dir / rel_path))
        return targets

    def _allowed_user_trash_paths(self) -> set[Path]:
        allowed = {(self._cache_dir / "thumbnails").resolve()}
        for _, _, target_path in self._iter_browser_cache_targets():
            allowed.add(target_path.resolve())
        return allowed

    async def _scan_journald(self, token: CancellationToken | None) -> CleanCandidate | None:
        _check_cancelled(token, "journal scan")
        size_bytes = await asyncio.to_thread(
            _archived_journal_size_bytes,
            self._journal_dir,
            token,
        )
        if size_bytes <= 0:
            return None
        return CleanCandidate(
            id="journald:system-logs",
            category="journald-logs",
            path=str(self._journal_dir),
            size_bytes=size_bytes,
            impact_note=(
                f"Archived system journal logs older than {JOURNAL_VACUUM_RETENTION_DAYS} days "
                "will be vacuumed (active and recent logs are kept)."
            ),
            requires_admin=True,
        )

    async def _scan_broken_snapshots(
        self, token: CancellationToken | None
    ) -> list[CleanCandidate]:
        _check_cancelled(token, "broken snapshot scan")
        found_candidates: list[CleanCandidate] = []

        ts_items, ts_skip = await asyncio.to_thread(
            find_incomplete_timeshift_snapshots,
            timeshift_root=self._timeshift_root,
            proc_root=self._proc_root,
            mountinfo_path=self._mountinfo_path,
            min_age_seconds=self._snapshot_min_age_seconds,
        )
        if ts_skip:
            logger.info("Skipping Timeshift broken snapshot scan: %s", ts_skip)
        elif ts_items:
            names = ", ".join(item.snapshot_id for item in ts_items[:4])
            if len(ts_items) > 4:
                names += f", +{len(ts_items) - 4} more"
            found_candidates.append(
                CleanCandidate(
                    id="timeshift-broken:incomplete-snapshots",
                    category="timeshift-broken-snapshot",
                    path=str(self._timeshift_root / "snapshots"),
                    size_bytes=sum(item.size_bytes for item in ts_items),
                    impact_note=(
                        f"{len(ts_items)} incomplete/cancelled Timeshift snapshot(s) ({names}) "
                        "missing info.json and untagged. Valid restore points are never touched."
                    ),
                    requires_admin=True,
                )
            )

        sn_items, sn_skip = await asyncio.to_thread(
            find_incomplete_snapper_snapshots,
            snapshots_root=self._snapper_root,
            proc_root=self._proc_root,
            mountinfo_path=self._mountinfo_path,
            min_age_seconds=self._snapshot_min_age_seconds,
        )
        if sn_skip:
            logger.info("Skipping Snapper broken snapshot scan: %s", sn_skip)
        elif sn_items:
            names = ", ".join(item.snapshot_id for item in sn_items[:4])
            if len(sn_items) > 4:
                names += f", +{len(sn_items) - 4} more"
            found_candidates.append(
                CleanCandidate(
                    id="snapper-broken:incomplete-snapshots",
                    category="snapper-broken-snapshot",
                    path=str(self._snapper_root),
                    size_bytes=sum(item.size_bytes for item in sn_items),
                    impact_note=(
                        f"{len(sn_items)} incomplete/orphaned Snapper snapshot(s) ({names}) "
                        "missing info.xml and not active. Valid restore points are never touched."
                    ),
                    requires_admin=True,
                )
            )

        return found_candidates

    async def scan(
        self,
        *,
        include_browser_cache: bool | None = None,
        token: CancellationToken | None = None,
    ) -> list[CleanCandidate]:
        """Stage 1: Scan cleanable system and user-space items without modifying anything."""
        _check_cancelled(token, "scan")
        effective_browser = (
            self.engine.config.enable_browser_cache_clean
            if include_browser_cache is None
            else include_browser_cache
        )
        candidates: list[CleanCandidate] = []

        # 1. APT orphan dependencies.
        try:
            if await self._apt.is_available():
                orphans = await self._apt.list_orphans(token=token)
                candidates.extend(orphan.to_clean_candidate() for orphan in orphans)
        except AptBackendError as exc:
            logger.warning("Skipping APT orphan scan: %s", exc)

        # 2. APT downloaded package archive cache.
        apt_cache_bytes = await asyncio.to_thread(
            _dir_size_bytes,
            self._apt_cache_dir,
            token,
            glob_pattern="*.deb",
        )
        if apt_cache_bytes > 0:
            candidates.append(
                CleanCandidate(
                    id="apt-cache:archives",
                    category="apt-cache",
                    path=str(self._apt_cache_dir),
                    size_bytes=apt_cache_bytes,
                    impact_note=(
                        "Cached .deb installer files already installed. Safe to clear; "
                        "packages can be re-downloaded if needed."
                    ),
                    requires_admin=True,
                )
            )

        # 3. Disabled old Snap revisions.
        try:
            if await self._snap.is_available():
                candidates.extend(await self._snap.scan_disabled_revisions(token=token))
        except SnapBackendError as exc:
            logger.warning("Skipping Snap disabled revision scan: %s", exc)

        # 4. Unused Flatpak runtimes.
        try:
            if await self._flatpak.is_available():
                candidates.extend(await self._flatpak.scan_unused_runtimes(token=token))
        except FlatpakBackendError as exc:
            logger.warning("Skipping Flatpak unused runtime scan: %s", exc)

        # 5. systemd-journald logs.
        journal_candidate = await self._scan_journald(token)
        if journal_candidate is not None:
            candidates.append(journal_candidate)

        # 5b. Incomplete / interrupted Timeshift and Snapper snapshots (never valid restore points).
        candidates.extend(await self._scan_broken_snapshots(token))

        # 6. User thumbnail cache (Trash-first).
        thumbs_dir = self._cache_dir / "thumbnails"
        thumbs_bytes = await asyncio.to_thread(_dir_size_bytes, thumbs_dir, token)
        if thumbs_bytes > 0:
            candidates.append(
                CleanCandidate(
                    id="user-thumbnails:cache",
                    category="user-thumbnails",
                    path=str(thumbs_dir),
                    size_bytes=thumbs_bytes,
                    impact_note=(
                        "Cached file manager thumbnails will be moved to Trash and "
                        "regenerated automatically when needed."
                    ),
                    requires_admin=False,
                )
            )

        # 7. Opt-in browser caches across APT, Snap, and Flatpak (Trash-first).
        if effective_browser:
            seen_browser_paths: set[Path] = set()
            for candidate_id, label, browser_dir in self._iter_browser_cache_targets():
                resolved_dir = browser_dir.resolve()
                if resolved_dir in seen_browser_paths:
                    continue
                seen_browser_paths.add(resolved_dir)
                browser_bytes = await asyncio.to_thread(_dir_size_bytes, browser_dir, token)
                if browser_bytes > 0:
                    candidates.append(
                        CleanCandidate(
                            id=candidate_id,
                            category="browser-cache",
                            path=str(browser_dir),
                            size_bytes=browser_bytes,
                            impact_note=(
                                f"Cached web assets for {label} (bookmarks and passwords "
                                "are kept). Moved to Trash."
                            ),
                            requires_admin=False,
                        )
                    )

        candidates.sort(key=lambda item: (-item.size_bytes, item.id))
        return candidates

    def preview(
        self,
        candidates: Sequence[CleanCandidate],
        *,
        selected_ids: Sequence[str] | None = None,
    ) -> CleanerPreview:
        """Stage 2: Compute total reclaimed space, admin requirement, and category totals."""
        by_id = {item.id: item for item in candidates}
        if selected_ids is None:
            chosen = tuple(candidates)
        else:
            ordered: list[CleanCandidate] = []
            seen: set[str] = set()
            for raw_id in selected_ids:
                if raw_id not in by_id:
                    raise CleanerValidationError(
                        f"Unknown cleanup candidate ID: {sanitize_preview(raw_id)!r}"
                    )
                if raw_id not in seen:
                    seen.add(raw_id)
                    ordered.append(by_id[raw_id])
            chosen = tuple(ordered)

        category_totals: dict[str, int] = {}
        total_bytes = 0
        for item in chosen:
            total_bytes += item.size_bytes
            category_totals[item.category] = category_totals.get(item.category, 0) + item.size_bytes

        return CleanerPreview(
            candidates=chosen,
            total_bytes=total_bytes,
            requires_admin=any(item.requires_admin for item in chosen),
            category_totals=category_totals,
        )

    async def _clean_daemon_target(
        self,
        target: str,
        token: CancellationToken | None,
    ) -> None:
        if self._daemon_client is not None:
            await self._daemon_client.clean_system_target(target, dry_run=False, token=token)
            return
        async with PrivilegedDaemonClient() as client:
            await client.clean_system_target(target, dry_run=False, token=token)

    def execute_job(
        self,
        candidates: Sequence[CleanCandidate],
        selected_ids: Sequence[str],
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Stage 3: Execute selected cleanup items via UniKitEngine with dry-run & audit log."""
        if not selected_ids:
            raise CleanerValidationError("Select at least one cleanup item.")
        preview = self.preview(candidates, selected_ids=selected_ids)
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            cleaned_ids = [item.id for item in preview.candidates]
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=f"Dry run: previewed {len(cleaned_ids)} cleanup item(s).",
                    percent=90.0,
                    payload={
                        "cleaned_ids": cleaned_ids,
                        "freed_bytes": preview.total_bytes,
                        "requires_admin": preview.requires_admin,
                        "dry_run": True,
                    },
                )
                return

            daemon_targets: list[str] = []
            seen_targets: set[str] = set()
            has_flatpak_unused = False
            user_trash_paths: list[Path] = []
            allowed_trash_paths = self._allowed_user_trash_paths()

            for item in preview.candidates:
                if item.category in DAEMON_CATEGORY_TARGETS:
                    daemon_target = DAEMON_CATEGORY_TARGETS[item.category]
                    if daemon_target not in seen_targets:
                        seen_targets.add(daemon_target)
                        daemon_targets.append(daemon_target)
                elif item.category == "flatpak-unused-runtime":
                    has_flatpak_unused = True
                elif item.category in USER_TRASH_CATEGORIES:
                    resolved = Path(item.path).resolve()
                    if resolved not in allowed_trash_paths:
                        raise CleanerValidationError(
                            f"Refusing to trash path outside allowed cache directories: "
                            f"{sanitize_preview(item.path)!r}"
                        )
                    user_trash_paths.append(resolved)

            total_steps = len(daemon_targets) + int(has_flatpak_unused) + len(user_trash_paths)
            done = 0
            yield ProgressEvent(
                job_id=job_id,
                message=f"Starting cleanup for {len(cleaned_ids)} selected item(s)...",
                percent=5.0,
            )

            for daemon_target in daemon_targets:
                _check_cancelled(cancel_token, "cleanup")
                await self._clean_daemon_target(daemon_target, cancel_token)
                done += 1
                yield ProgressEvent(
                    job_id=job_id,
                    message=f"Cleaned system target '{daemon_target}'.",
                    percent=round((done / total_steps) * 90.0, 1) if total_steps else 90.0,
                    payload={"daemon_target": daemon_target},
                )

            if has_flatpak_unused:
                _check_cancelled(cancel_token, "cleanup")
                if self._runner.which(self._flatpak_binary) is None:
                    raise CleanerError("Flatpak is not installed or not available on PATH.")
                result = await self._runner.run(
                    [self._flatpak_binary, "uninstall", "--unused", "--noninteractive", "-y"],
                    token=cancel_token,
                )
                if result.returncode != 0:
                    detail = result.stderr.strip() or f"exit code {result.returncode}"
                    raise CleanerError(f"Failed to remove unused Flatpak runtimes: {detail}")
                done += 1
                yield ProgressEvent(
                    job_id=job_id,
                    message="Removed unused Flatpak runtimes.",
                    percent=round((done / total_steps) * 90.0, 1) if total_steps else 90.0,
                )

            if user_trash_paths:
                if self._runner.which(self._gio_binary) is None:
                    raise CleanerError(
                        "The 'gio' command is required to move cache directories safely to Trash."
                    )
                for path in user_trash_paths:
                    _check_cancelled(cancel_token, "cleanup")
                    result = await self._runner.run(
                        [self._gio_binary, "trash", "--", str(path)],
                        token=cancel_token,
                    )
                    if result.returncode != 0:
                        detail = result.stderr.strip() or f"exit code {result.returncode}"
                        raise CleanerError(f"Failed to move '{path.name}' to Trash: {detail}")
                    done += 1
                    yield ProgressEvent(
                        job_id=job_id,
                        message=f"Moved '{path.name}' cache to Trash.",
                        percent=round((done / total_steps) * 90.0, 1) if total_steps else 90.0,
                        payload={"path": str(path)},
                    )

            yield ProgressEvent(
                job_id=job_id,
                message=f"Cleanup completed for {len(cleaned_ids)} item(s).",
                percent=95.0,
                payload={
                    "cleaned_ids": cleaned_ids,
                    "freed_bytes": preview.total_bytes,
                    "dry_run": False,
                },
            )

        return self.engine.run_job(
            action="cleaner.execute",
            target=f"{len(preview.candidates)} item(s)",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )
