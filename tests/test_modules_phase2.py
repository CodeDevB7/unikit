"""Isolated unit tests for Phase 2 modules (Apps, Cleaner, Doctor) and CLI MVP."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Sequence
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from unikit.backends._exec import CommandResult
from unikit.backends.apt import AptBackend, AptOrphanPackage
from unikit.backends.base import CleanCandidate, InstalledApp
from unikit.backends.flatpak import FlatpakBackend
from unikit.backends.snap import SnapBackend
from unikit.core.audit import AuditLogger
from unikit.core.config import UniKitConfig
from unikit.core.dbus_client import DaemonResponse, PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import CancellationToken, JobStatus
from unikit.interfaces.cli import CliServices, run_cli
from unikit.modules.apps import (
    AppFilter,
    AppLeftoverNotFoundError,
    AppManager,
    AppValidationError,
    load_app_leftovers,
)
from unikit.modules.cleaner import CleanerValidationError, SafeCleaner
from unikit.modules.troubleshooter import (
    CheckSeverity,
    DoctorValidationError,
    SystemDoctor,
)


class _FakeRunner:
    """In-memory CommandRunner recording invoked argv sequences."""

    def __init__(
        self,
        *,
        binaries: set[str] | None = None,
        handler: Callable[[tuple[str, ...]], CommandResult] | None = None,
    ) -> None:
        self.binaries = (
            binaries
            if binaries is not None
            else {"gio", "flatpak", "snap", "journalctl", "dpkg", "apt-get", "lspci", "vainfo"}
        )
        self.handler = handler
        self.calls: list[tuple[str, ...]] = []

    def which(self, binary: str) -> str | None:
        return f"/usr/bin/{binary}" if binary in self.binaries else None

    async def run(
        self,
        argv: Sequence[str],
        *,
        token: CancellationToken | None = None,
        timeout_seconds: float = 30.0,
    ) -> CommandResult:
        if token is not None and token.is_cancelled:
            raise asyncio.CancelledError("Cancelled in fake runner.")
        key = tuple(argv)
        self.calls.append(key)
        if self.handler is None:
            return CommandResult(returncode=0, stdout="", stderr="")
        return self.handler(key)


def _make_engine(tmp_path: Path, *, default_dry_run: bool = False) -> tuple[UniKitEngine, AuditLogger]:
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    engine = UniKitEngine(
        audit_logger=audit,
        config=UniKitConfig(default_dry_run=default_dry_run),
    )
    return engine, audit


def _mock_backend(
    apps: list[InstalledApp],
    *,
    available: bool = True,
    spec: type = FlatpakBackend,
) -> AsyncMock:
    backend = AsyncMock(spec=spec)
    backend.is_available.return_value = available
    backend.list_installed.return_value = apps
    return backend


# --- A. Task 2.2: AppManager ---


def test_app_manager_aggregates_filters_and_skips_unavailable_backends(tmp_path: Path) -> None:
    engine, _ = _make_engine(tmp_path)
    apt = _mock_backend(
        [InstalledApp("vlc", "VLC Media Player", "apt", "3.0.21", 45_000_000, "Player")],
        spec=AptBackend,
    )
    flatpak = _mock_backend(
        [InstalledApp("com.obsproject.Studio", "OBS Studio", "flatpak", "30.2", 512_000_000, "Stream")],
        spec=FlatpakBackend,
    )
    snap = _mock_backend([], available=False, spec=SnapBackend)
    appimage = AsyncMock()
    appimage.is_available.return_value = True
    appimage.list_installed.return_value = [
        InstalledApp("obsidian", "Obsidian", "appimage", "1.6", 120_000_000, "Markdown notes")
    ]

    manager = AppManager(
        engine=engine,
        apt=apt,
        flatpak=flatpak,
        snap=snap,
        appimage=appimage,
        home_dir=tmp_path,
    )

    all_apps = asyncio.run(manager.list_apps(app_filter=AppFilter(sort_by="size", descending=True)))
    assert [app.id for app in all_apps] == ["com.obsproject.Studio", "obsidian", "vlc"]
    snap.list_installed.assert_not_called()

    filtered = asyncio.run(
        manager.list_apps(app_filter=AppFilter(query="obs", sources=frozenset({"flatpak"})))
    )
    assert [app.id for app in filtered] == ["com.obsproject.Studio"]

    with pytest.raises(AppValidationError):
        asyncio.run(manager.list_apps(app_filter=AppFilter(sort_by="invalid")))
    with pytest.raises(AppValidationError):
        asyncio.run(manager.list_apps(app_filter=AppFilter(sources=frozenset({"rpm"}))))


def test_app_manager_deep_clean_preview_and_trash_first_execution(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    ff_profile = fake_home / ".mozilla" / "firefox"
    ff_cache = fake_home / ".cache" / "mozilla" / "firefox"
    ff_profile.mkdir(parents=True)
    ff_cache.mkdir(parents=True)
    (ff_profile / "places.sqlite").write_bytes(b"a" * 3000)
    (ff_cache / "cache.bin").write_bytes(b"b" * 1500)

    rules = load_app_leftovers()
    assert "firefox" in rules

    engine, audit = _make_engine(tmp_path)
    runner = _FakeRunner()
    manager = AppManager(engine=engine, runner=runner, home_dir=fake_home)

    # Alias resolves Flatpak reverse-DNS ID to curated key "firefox".
    preview = asyncio.run(manager.preview_deep_clean("org.mozilla.firefox"))
    assert preview.app_key == "firefox"
    assert preview.trash_first is True
    assert preview.total_bytes == 4500
    assert "bookmarks" in preview.warning.lower()

    with pytest.raises(AppLeftoverNotFoundError):
        asyncio.run(manager.preview_deep_clean("unknown-app-id"))

    # Rejects arbitrary path outside preview.
    async def _run_invalid():
        return [
            ev
            async for ev in manager.execute_deep_clean_job(
                "firefox",
                selected_paths=[tmp_path / "outside.txt"],
                dry_run=True,
            )
        ]

    with pytest.raises(AppValidationError, match="not in the curated"):
        asyncio.run(_run_invalid())

    # Dry run does not invoke gio trash and records audit entry.
    async def _run_dry():
        return [ev async for ev in manager.execute_deep_clean_job("firefox", dry_run=True)]

    dry_events = asyncio.run(_run_dry())
    assert dry_events[-1].status == JobStatus.COMPLETED
    assert runner.calls == []

    # Real deep-clean moves curated items to Trash via `gio trash --`.
    async def _run_real():
        return [
            ev
            async for ev in manager.execute_deep_clean_job(
                "firefox",
                selected_paths=[ff_cache],
                dry_run=False,
            )
        ]

    real_events = asyncio.run(_run_real())
    assert real_events[-1].status == JobStatus.COMPLETED
    assert runner.calls == [("gio", "trash", "--", str(ff_cache.resolve()))]

    records = audit.read_recent()
    assert [(r["action"], r["status"], r["dry_run"]) for r in records] == [
        ("apps.deep_clean", "failed", True),
        ("apps.deep_clean", "completed", True),
        ("apps.deep_clean", "completed", False),
    ]


def test_app_manager_deep_clean_aliases_and_clean_error_message(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    (fake_home / ".config" / "google-chrome").mkdir(parents=True)
    (fake_home / ".config" / "google-chrome" / "Local State").write_bytes(b"x" * 128)
    (fake_home / ".config" / "BraveSoftware" / "Brave-Browser").mkdir(parents=True)

    engine, _ = _make_engine(tmp_path)
    manager = AppManager(engine=engine, runner=_FakeRunner(), home_dir=fake_home)

    for raw_id, expected_key in (
        ("google-chrome-stable", "google-chrome"),
        ("com.google.Chrome", "google-chrome"),
        ("brave-browser", "brave"),
        ("com.brave.Browser", "brave"),
        ("chromium-browser", "chromium"),
        ("com.obsproject.Studio", "obs-studio"),
        ("net.lutris.Lutris", "lutris"),
        ("com.discordapp.Discord", "discord"),
    ):
        preview = asyncio.run(manager.preview_deep_clean(raw_id))
        assert preview.app_key == expected_key

    with pytest.raises(AppLeftoverNotFoundError) as exc_info:
        asyncio.run(manager.preview_deep_clean("chrony"))
    msg = str(exc_info.value)
    assert not msg.startswith(("'", '"'))
    assert "Uninstall..." in msg
    assert "Google Chrome" in msg


def test_app_manager_unified_uninstall_preview_protection_and_execution(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from unittest.mock import MagicMock

    from unikit.backends.appimage import AppImageRemovalPlan
    from unikit.backends.apt import AptRemovalPlan
    from unikit.backends.flatpak import FlatpakRemovalPlan
    from unikit.backends.snap import SnapRemovalPlan
    from unikit.core.dbus_client import DaemonResponse

    engine, _ = _make_engine(tmp_path)
    apt = _mock_backend([], spec=AptBackend)
    flatpak = _mock_backend([], spec=FlatpakBackend)
    snap = _mock_backend([], spec=SnapBackend)
    appimage = AsyncMock()
    appimage.is_available.return_value = True

    apt.plan_removal.side_effect = lambda pkgs, **kw: (
        AptRemovalPlan(
            requested_packages=tuple(pkgs),
            packages_to_remove=("libmutter-14-0", "gnome-shell", "ubuntu-desktop"),
            purge=kw.get("purge", False),
            freed_bytes=50_000_000,
        )
        if pkgs == ["libmutter-14-0"]
        else AptRemovalPlan(
            requested_packages=tuple(pkgs),
            packages_to_remove=("google-chrome-stable",),
            purge=kw.get("purge", False),
            freed_bytes=480_000_000,
        )
    )
    apt.uninstall.return_value = DaemonResponse(
        ok=True,
        action="daemon.manage_packages",
        message="Purged google-chrome-stable.",
    )
    flatpak.plan_removal.return_value = FlatpakRemovalPlan(
        app_id="org.videolan.VLC",
        name="VLC",
        version="3.0",
        size_bytes=120_000_000,
        delete_data=True,
        installation="system",
    )
    snap.plan_removal.return_value = SnapRemovalPlan(
        snap_name="firefox",
        active_version="135.0",
        revisions_to_remove=("5500",),
        freed_bytes=250_000_000,
        purge=False,
    )
    snap.uninstall.return_value = DaemonResponse(
        ok=True,
        action="daemon.manage_packages",
        message="Removed Snap firefox.",
    )
    appimage.plan_removal.return_value = AppImageRemovalPlan(
        app_id="obsidian",
        name="Obsidian",
        paths_to_trash=(tmp_path / "Obsidian.AppImage",),
        freed_bytes=100_000_000,
    )

    manager = AppManager(
        engine=engine,
        apt=apt,
        flatpak=flatpak,
        snap=snap,
        appimage=appimage,
        home_dir=tmp_path,
    )

    # 1. Cascading removal of protected Ubuntu/GNOME packages is flagged & blocked before daemon.
    blocked_prev = asyncio.run(manager.preview_uninstall("apt", "libmutter-14-0"))
    assert "gnome-shell" in blocked_prev.blocked_packages
    assert "ubuntu-desktop" in blocked_prev.blocked_packages

    async def _run_blocked():
        return [ev async for ev in manager.uninstall_app_job("apt", "libmutter-14-0", dry_run=False)]

    with pytest.raises(AppValidationError, match="protected Ubuntu/system"):
        asyncio.run(_run_blocked())
    apt.uninstall.assert_not_called()

    # 2. Normal APT dry-run & real purge delegate cleanly.
    async def _run_job(source: str, app_id: str, *, purge: bool = False, dry_run: bool = True):
        return [
            ev
            async for ev in manager.uninstall_app_job(
                source, app_id, purge=purge, dry_run=dry_run
            )
        ]

    dry_evs = asyncio.run(_run_job("apt", "google-chrome-stable", purge=True, dry_run=True))
    assert dry_evs[-1].status == JobStatus.COMPLETED
    apt.uninstall.assert_not_called()

    real_evs = asyncio.run(_run_job("apt", "google-chrome-stable", purge=True, dry_run=False))
    assert real_evs[-1].status == JobStatus.COMPLETED
    apt.uninstall.assert_awaited_once()

    # 3. Flatpak, Snap, and AppImage uninstall paths work cleanly.
    assert asyncio.run(_run_job("flatpak", "org.videolan.VLC", purge=True, dry_run=False))[-1].status == JobStatus.COMPLETED
    flatpak.uninstall.assert_awaited_once()
    assert asyncio.run(_run_job("snap", "firefox", dry_run=False))[-1].status == JobStatus.COMPLETED
    snap.uninstall.assert_awaited_once()
    assert asyncio.run(_run_job("appimage", "obsidian", dry_run=False))[-1].status == JobStatus.COMPLETED
    appimage.uninstall.assert_awaited_once()

    # 4. CLI `unikit apps uninstall apt google-chrome-stable --dry-run --json` works.
    services = CliServices(
        engine=engine,
        apps=manager,
        cleaner=MagicMock(),
        doctor=MagicMock(),
    )
    rc = run_cli(
        ["apps", "uninstall", "apt", "google-chrome-stable", "--dry-run", "--json"],
        services=services,
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["dry_run"] is True
    assert payload["app_id"] == "google-chrome-stable"


def test_app_manager_early_protected_block_friendly_resolver_and_system_filter(
    tmp_path: Path,
) -> None:
    from unikit.backends.apt import AptBackendError, AptValidationError

    engine, _ = _make_engine(tmp_path)
    apt = _mock_backend(
        [
            InstalledApp("google-chrome-stable", "Google Chrome", "apt", "159", 400_000_000, ""),
            InstalledApp("obs-studio", "OBS Studio", "apt", "32", 200_000_000, ""),
            InstalledApp("libsystemd0", "libsystemd0", "apt", "259", 1_200_000, ""),
            InstalledApp("systemd", "systemd", "apt", "259", 11_000_000, ""),
            InstalledApp("gnome-shell", "gnome-shell", "apt", "46.0", 15_000_000, ""),
            InstalledApp("bash", "bash", "apt", "5.3", 1_500_000, ""),
        ],
        spec=AptBackend,
    )
    flatpak = _mock_backend(
        [InstalledApp("com.obsproject.Studio", "OBS Studio", "flatpak", "32", 500_000_000, "")],
        spec=FlatpakBackend,
    )
    snap = _mock_backend([], available=False, spec=SnapBackend)
    appimage = AsyncMock()
    appimage.is_available.return_value = False

    def _plan(pkgs, **_kw):
        if pkgs == ["libsystemd0"]:
            raise AptBackendError(
                "Unable to resolve removal dependencies for 'libsystemd0': "
                "E:Error, pkgProblemResolver::Resolve generated breaks, this may be caused by held packages."
            )
        raise AptValidationError("Package 'not-installed' is not installed.")

    apt.plan_removal.side_effect = _plan
    manager = AppManager(
        engine=engine,
        apt=apt,
        flatpak=flatpak,
        snap=snap,
        appimage=appimage,
        home_dir=tmp_path,
    )

    # 1. hide_system_libraries=True hides APT libs/core packages while preserving user apps & Flatpaks.
    clean_list = asyncio.run(
        manager.list_apps(app_filter=AppFilter(hide_system_libraries=True))
    )
    assert sorted(a.id for a in clean_list) == [
        "com.obsproject.Studio",
        "google-chrome-stable",
        "obs-studio",
    ]

    # 2. Protected package 'systemd' blocks immediately BEFORE calling apt.plan_removal.
    sysd_prev = asyncio.run(manager.preview_uninstall("apt", "systemd"))
    assert sysd_prev.blocked_packages == ("systemd",)
    assert "protected core Ubuntu/Linux system package" in sysd_prev.warnings[0]
    apt.plan_removal.assert_not_called()

    # 3. Resolver break on vital library ('libsystemd0') translates to friendly blocked preview.
    lib_prev = asyncio.run(manager.preview_uninstall("apt", "libsystemd0"))
    assert lib_prev.blocked_packages == ("libsystemd0",)
    assert "pkgProblemResolver" not in lib_prev.warnings[0]
    assert "break the operating system" in lib_prev.warnings[0]

    # 4. Validation errors (e.g. non-existent package) still raise AptValidationError cleanly.
    with pytest.raises(AptValidationError):
        asyncio.run(manager.preview_uninstall("apt", "not-installed"))


# --- B. Task 2.3: SafeCleaner ---


def test_safe_cleaner_three_stage_flow_and_opt_in_browser_cache(tmp_path: Path) -> None:
    apt_cache = tmp_path / "apt-archives"
    journal_dir = tmp_path / "journal"
    cache_dir = tmp_path / "cache"
    thumbs_dir = cache_dir / "thumbnails"
    firefox_cache = cache_dir / "mozilla" / "firefox"
    apt_cache.mkdir()
    journal_dir.mkdir()
    thumbs_dir.mkdir(parents=True)
    firefox_cache.mkdir(parents=True)

    (apt_cache / "foo.deb").write_bytes(b"1" * 1000)
    # Active journal from today must be ignored; only archived journals > 7d are reclaimable.
    (journal_dir / "system.journal").write_bytes(b"9" * 8000)
    old_journal = journal_dir / "system@0001-0001.journal"
    old_journal.write_bytes(b"2" * 2000)
    import os
    import time

    ten_days_ago = time.time() - (10 * 86_400)
    os.utime(old_journal, (ten_days_ago, ten_days_ago))
    (thumbs_dir / "thumb.png").write_bytes(b"3" * 500)
    (firefox_cache / "entries.bin").write_bytes(b"4" * 4000)

    apt = AsyncMock(spec=AptBackend)
    apt.is_available.return_value = True
    apt.list_orphans.return_value = [
        AptOrphanPackage("libold1", "1.0", 1500, "Unused lib"),
    ]
    snap = AsyncMock(spec=SnapBackend)
    snap.is_available.return_value = True
    snap.scan_disabled_revisions.return_value = [
        CleanCandidate("snap-revision:firefox:100", "snap-old-revision", "/snap/f", 3000, "old", True)
    ]
    flatpak = AsyncMock(spec=FlatpakBackend)
    flatpak.is_available.return_value = True
    flatpak.scan_unused_runtimes.return_value = [
        CleanCandidate(
            "flatpak-runtime:org.kde.Platform//6.6",
            "flatpak-unused-runtime",
            "flatpak://org.kde.Platform//6.6",
            5000,
            "unused runtime",
            True,
        )
    ]

    daemon_client = AsyncMock(spec=PrivilegedDaemonClient)
    daemon_client.clean_system_target.return_value = DaemonResponse(
        ok=True, action="daemon.clean_system_target", message="Cleaned."
    )
    runner = _FakeRunner()
    engine, audit = _make_engine(tmp_path)

    cleaner = SafeCleaner(
        engine=engine,
        apt=apt,
        flatpak=flatpak,
        snap=snap,
        daemon_client=daemon_client,
        runner=runner,
        apt_cache_dir=apt_cache,
        journal_dir=journal_dir,
        cache_dir=cache_dir,
    )

    # Browser cache excluded by default.
    default_scan = asyncio.run(cleaner.scan())
    default_ids = {item.id for item in default_scan}
    assert "apt-orphan:libold1" in default_ids
    assert "apt-cache:archives" in default_ids
    assert "snap-revision:firefox:100" in default_ids
    assert "flatpak-runtime:org.kde.Platform//6.6" in default_ids
    assert "journald:system-logs" in default_ids
    assert "user-thumbnails:cache" in default_ids
    assert "browser-cache:firefox" not in default_ids

    # Opt-in browser cache included when requested.
    opt_in_scan = asyncio.run(cleaner.scan(include_browser_cache=True))
    assert any(item.id == "browser-cache:firefox" for item in opt_in_scan)

    # Stage 2 preview validates unknown IDs and aggregates bytes.
    with pytest.raises(CleanerValidationError):
        cleaner.preview(opt_in_scan, selected_ids=["does-not-exist"])

    preview = cleaner.preview(opt_in_scan)
    assert preview.requires_admin is True
    assert preview.total_bytes == 17_000
    assert preview.category_totals["browser-cache"] == 4000

    # Stage 3 dry-run executes nothing.
    async def _run_dry():
        return [
            ev
            async for ev in cleaner.execute_job(
                opt_in_scan,
                [item.id for item in opt_in_scan],
                dry_run=True,
            )
        ]

    dry_events = asyncio.run(_run_dry())
    assert dry_events[-1].status == JobStatus.COMPLETED
    daemon_client.clean_system_target.assert_not_called()
    assert runner.calls == []

    # Stage 3 real execution routes daemon targets, flatpak unused, and user gio trash.
    async def _run_real():
        return [
            ev
            async for ev in cleaner.execute_job(
                opt_in_scan,
                [item.id for item in opt_in_scan],
                dry_run=False,
            )
        ]

    real_events = asyncio.run(_run_real())
    assert real_events[-1].status == JobStatus.COMPLETED

    called_targets = {call.args[0] for call in daemon_client.clean_system_target.await_args_list}
    assert called_targets == {
        "apt-autoremove",
        "apt-cache",
        "snap-old-revisions",
        "journald-vacuum",
    }
    assert ("flatpak", "uninstall", "--unused", "--noninteractive", "-y") in runner.calls
    assert ("gio", "trash", "--", str(thumbs_dir.resolve())) in runner.calls
    assert ("gio", "trash", "--", str(firefox_cache.resolve())) in runner.calls
    assert len(audit.read_recent()) == 2


def test_safe_cleaner_ignores_active_and_recent_journald_files(tmp_path: Path) -> None:
    journal_dir = tmp_path / "journal" / "machine-id"
    journal_dir.mkdir(parents=True)
    # Active journals and archived journals newer than 7 days cannot be vacuumed by --vacuum-time=7d.
    (journal_dir / "system.journal").write_bytes(b"a" * 16_000)
    (journal_dir / "user-1000.journal").write_bytes(b"b" * 8_000)
    (journal_dir / "system@recent.journal").write_bytes(b"c" * 4_000)

    apt = AsyncMock(spec=AptBackend)
    apt.is_available.return_value = False
    snap = AsyncMock(spec=SnapBackend)
    snap.is_available.return_value = False
    flatpak = AsyncMock(spec=FlatpakBackend)
    flatpak.is_available.return_value = False

    engine, _ = _make_engine(tmp_path)
    cleaner = SafeCleaner(
        engine=engine,
        apt=apt,
        flatpak=flatpak,
        snap=snap,
        runner=_FakeRunner(),
        apt_cache_dir=tmp_path / "no-apt",
        journal_dir=tmp_path / "journal",
        cache_dir=tmp_path / "no-cache",
    )
    items = asyncio.run(cleaner.scan())
    assert not any(item.id == "journald:system-logs" for item in items)


def test_safe_cleaner_detects_and_delegates_broken_timeshift_snapshots(tmp_path: Path) -> None:
    import os
    import time

    old_ts = time.time() - 3600
    ts_root = tmp_path / "timeshift"
    snaps = ts_root / "snapshots"
    snaps.mkdir(parents=True)

    # Valid restore point with info.json must NEVER be flagged.
    valid_snap = snaps / "2026-12-26_12-00-00"
    valid_snap.mkdir()
    (valid_snap / "info.json").write_text('{"created": "1766725200"}', encoding="utf-8")
    (valid_snap / "payload.bin").write_bytes(b"v" * 20_000)
    os.utime(valid_snap / "info.json", (old_ts, old_ts))
    os.utime(valid_snap / "payload.bin", (old_ts, old_ts))
    os.utime(valid_snap, (old_ts, old_ts))

    # Cancelled/incomplete snapshot missing info.json.
    broken_snap = snaps / "2026-12-27_09-58-32"
    broken_snap.mkdir()
    (broken_snap / "rsync-log").write_bytes(b"b" * 12_345)
    os.utime(broken_snap / "rsync-log", (old_ts, old_ts))
    os.utime(broken_snap, (old_ts, old_ts))

    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    mountinfo = tmp_path / "mountinfo"
    mountinfo.write_text("25 1 259:5 / / rw,relatime - ext4 /dev/nvme0n1p5 rw\n", encoding="utf-8")

    apt = AsyncMock(spec=AptBackend)
    apt.is_available.return_value = False
    snap = AsyncMock(spec=SnapBackend)
    snap.is_available.return_value = False
    flatpak = AsyncMock(spec=FlatpakBackend)
    flatpak.is_available.return_value = False
    daemon = AsyncMock()
    daemon.clean_system_target = AsyncMock(return_value=DaemonResponse(True, "ok", "cleaned", False))

    engine, _ = _make_engine(tmp_path)
    cleaner = SafeCleaner(
        engine=engine,
        apt=apt,
        flatpak=flatpak,
        snap=snap,
        daemon_client=daemon,
        runner=_FakeRunner(),
        apt_cache_dir=tmp_path / "no-apt",
        journal_dir=tmp_path / "no-journal",
        timeshift_root=ts_root,
        snapper_root=tmp_path / "no-snapper",
        proc_root=proc_root,
        mountinfo_path=mountinfo,
        cache_dir=tmp_path / "no-cache",
    )

    items = asyncio.run(cleaner.scan())
    ts_items = [item for item in items if item.category == "timeshift-broken-snapshot"]
    assert len(ts_items) == 1
    assert ts_items[0].id == "timeshift-broken:incomplete-snapshots"
    assert ts_items[0].size_bytes == 12_345
    assert "2026-12-27_09-58-32" in ts_items[0].impact_note
    assert "2026-12-26_12-00-00" not in ts_items[0].impact_note

    async def _exec() -> None:
        _ = [ev async for ev in cleaner.execute_job(items, [ts_items[0].id], dry_run=False)]

    asyncio.run(_exec())
    daemon.clean_system_target.assert_awaited_once()
    assert daemon.clean_system_target.await_args.args == ("timeshift-broken-snapshots",)


def test_safe_cleaner_scan_isolates_flatpak_backend_error(tmp_path: Path) -> None:
    from unikit.backends.flatpak import FlatpakBackendError

    thumbs_dir = tmp_path / "cache" / "thumbnails"
    thumbs_dir.mkdir(parents=True)
    (thumbs_dir / "t.png").write_bytes(b"z" * 1024)

    apt = AsyncMock(spec=AptBackend)
    apt.is_available = AsyncMock(return_value=False)
    snap = AsyncMock(spec=SnapBackend)
    snap.is_available = AsyncMock(return_value=False)
    flatpak = AsyncMock(spec=FlatpakBackend)
    flatpak.is_available = AsyncMock(return_value=True)
    flatpak.scan_unused_runtimes = AsyncMock(
        side_effect=FlatpakBackendError("simulated flatpak error")
    )

    engine, _ = _make_engine(tmp_path)
    cleaner = SafeCleaner(
        engine=engine,
        apt=apt,
        flatpak=flatpak,
        snap=snap,
        runner=_FakeRunner(binaries=set()),
        apt_cache_dir=tmp_path / "missing_apt",
        journal_dir=tmp_path / "missing_journal",
        cache_dir=tmp_path / "cache",
    )

    candidates = asyncio.run(cleaner.scan())
    assert [item.id for item in candidates] == ["user-thumbnails:cache"]


def test_safe_cleaner_scans_and_trashes_apt_snap_and_flatpak_browser_caches(
    tmp_path: Path,
) -> None:
    home_dir = tmp_path / "home"
    cache_dir = home_dir / ".cache"

    # APT, Snap, and Flatpak caches across Firefox, Chrome, Chromium, and Brave.
    apt_chrome = cache_dir / "google-chrome"
    snap_firefox = home_dir / "snap" / "firefox" / "common" / ".cache" / "mozilla" / "firefox"
    flatpak_chromium = (
        home_dir / ".var" / "app" / "org.chromium.Chromium" / "cache" / "chromium"
    )
    snap_brave = home_dir / "snap" / "brave" / "common" / ".cache" / "BraveSoftware"
    flatpak_brave = home_dir / ".var" / "app" / "com.brave.Browser" / "cache" / "BraveSoftware"

    for directory, size in (
        (apt_chrome, 1000),
        (snap_firefox, 5000),
        (flatpak_chromium, 3000),
        (snap_brave, 2000),
        (flatpak_brave, 4000),
    ):
        directory.mkdir(parents=True)
        (directory / "cache.bin").write_bytes(b"c" * size)

    apt = AsyncMock(spec=AptBackend)
    apt.is_available = AsyncMock(return_value=False)
    snap = AsyncMock(spec=SnapBackend)
    snap.is_available = AsyncMock(return_value=False)
    flatpak = AsyncMock(spec=FlatpakBackend)
    flatpak.is_available = AsyncMock(return_value=False)

    runner = _FakeRunner()
    engine, _ = _make_engine(tmp_path)
    cleaner = SafeCleaner(
        engine=engine,
        apt=apt,
        flatpak=flatpak,
        snap=snap,
        runner=runner,
        apt_cache_dir=tmp_path / "missing_apt",
        journal_dir=tmp_path / "missing_journal",
        cache_dir=cache_dir,
        home_dir=home_dir,
    )

    # Default scan excludes all browser caches.
    assert asyncio.run(cleaner.scan()) == []

    # Opt-in scan finds APT, Snap, and Flatpak browser caches.
    scanned = asyncio.run(cleaner.scan(include_browser_cache=True))
    found_ids = {item.id for item in scanned}
    assert found_ids == {
        "browser-cache:google-chrome",
        "browser-cache:firefox-snap",
        "browser-cache:chromium-flatpak",
        "browser-cache:brave-snap",
        "browser-cache:brave-flatpak",
    }

    # Executing real cleanup moves each allowed cache directory to Trash via gio trash --.
    async def _run_clean():
        return [
            ev
            async for ev in cleaner.execute_job(
                scanned,
                [item.id for item in scanned],
                dry_run=False,
            )
        ]

    events = asyncio.run(_run_clean())
    assert events[-1].status == JobStatus.COMPLETED
    for expected_dir in (apt_chrome, snap_firefox, flatpak_chromium, snap_brave, flatpak_brave):
        assert ("gio", "trash", "--", str(expected_dir.resolve())) in runner.calls


# --- C. Task 2.4: SystemDoctor ---


def test_system_doctor_checks_healthy_and_degraded_states(tmp_path: Path) -> None:
    sys_mods = tmp_path / "sys_module"
    (sys_mods / "i915").mkdir(parents=True)
    lock_file = tmp_path / "dpkg.lock"
    lock_file.write_text("", encoding="utf-8")

    # 1. Healthy state.
    def _ok_runner(argv: tuple[str, ...]) -> CommandResult:
        if argv[0] == "lspci":
            return CommandResult(0, "00:02.0 VGA compatible controller: Intel Iris Xe\n", "")
        if argv[0] == "vainfo":
            return CommandResult(0, "VAProfileH264High : VAEntrypointVLD\n", "")
        return CommandResult(0, "", "")

    engine, _ = _make_engine(tmp_path)
    healthy_doctor = SystemDoctor(
        engine=engine,
        runner=_FakeRunner(handler=_ok_runner),
        lock_paths=(lock_file,),
        disk_paths=(Path("/"),),
        sys_modules_dir=sys_mods,
        lock_checker=lambda _p: False,
        disk_usage_fn=lambda _p: SimpleNamespace(total=100 * 1024**3, free=60 * 1024**3),
        efi_microsoft_path=tmp_path / "no-efi",
    )
    ok_report = asyncio.run(healthy_doctor.run_checks())
    assert ok_report.overall_status == CheckSeverity.OK
    assert len(ok_report.checks) == 8

    # 2. Degraded state: dpkg error, held lock, low disk, missing vainfo.
    def _bad_runner(argv: tuple[str, ...]) -> CommandResult:
        if argv[:2] == ("dpkg", "--audit"):
            return CommandResult(0, "vlc: half-configured\n", "")
        if argv[0] == "lspci":
            return CommandResult(0, "00:02.0 VGA compatible controller: Intel\n", "")
        return CommandResult(0, "", "")

    degraded_doctor = SystemDoctor(
        engine=engine,
        runner=_FakeRunner(
            binaries={"dpkg", "apt-get", "lspci"},  # vainfo absent
            handler=_bad_runner,
        ),
        lock_paths=(lock_file,),
        disk_paths=(Path("/"),),
        sys_modules_dir=sys_mods,
        lock_checker=lambda _p: True,
        disk_usage_fn=lambda _p: SimpleNamespace(total=100 * 1024**3, free=5 * 1024**3),
    )
    bad_report = asyncio.run(degraded_doctor.run_checks())
    assert bad_report.overall_status == CheckSeverity.ERROR
    by_id = {check.id: check for check in bad_report.checks}
    assert by_id["dpkg-apt-health"].fix_action == "dpkg-configure"
    assert by_id["apt-lock-files"].severity == CheckSeverity.WARNING
    assert by_id["disk-space"].severity == CheckSeverity.ERROR
    assert by_id["vaapi-status"].severity == CheckSeverity.WARNING


def test_system_doctor_dual_boot_wifi_nvidia_sleep_and_audio_restart(tmp_path: Path) -> None:
    """Verify Wi-Fi missing-driver check, NVIDIA sleep check, dual-boot clock, and audio fix."""
    sys_mods = tmp_path / "sys_modules"
    (sys_mods / "nvidia").mkdir(parents=True)
    win_efi = tmp_path / "EFI" / "Microsoft"
    win_efi.mkdir(parents=True)

    lspci_broken_wifi = (
        "0000:00:14.3 Network controller [0280]: Intel Ice Lake CNVi WiFi [8086:34f0]\n"
        "\tKernel modules: iwlwifi\n"
    )
    audio_calls: list[tuple[str, ...]] = []

    def _handler(argv: tuple[str, ...]) -> CommandResult:
        if argv[0] == "lspci":
            return CommandResult(0, lspci_broken_wifi, "")
        if argv[:2] == ("rfkill", "list"):
            return CommandResult(
                0, "0: phy0: Wireless LAN\n\tSoft blocked: no\n\tHard blocked: no\n", ""
            )
        if argv[:2] == ("systemctl", "is-enabled"):
            return CommandResult(1, "disabled\n", "")
        if argv[:2] == ("timedatectl", "status"):
            return CommandResult(0, "NTP service: active\nRTC in local TZ: no\n", "")
        if argv[:3] == ("/usr/bin/systemctl", "--user", "restart"):
            audio_calls.append(argv)
            return CommandResult(0, "", "")
        return CommandResult(0, "", "")

    engine, _ = _make_engine(tmp_path)
    runner = _FakeRunner(
        binaries={"dpkg", "apt-get", "lspci", "rfkill", "systemctl", "timedatectl", "vainfo"},
        handler=_handler,
    )
    doctor = SystemDoctor(
        engine=engine,
        runner=runner,
        lock_paths=(),
        disk_paths=(Path("/"),),
        sys_modules_dir=sys_mods,
        disk_usage_fn=lambda _p: SimpleNamespace(total=100 * 1024**3, free=60 * 1024**3),
        efi_microsoft_path=win_efi,
    )
    report = asyncio.run(doctor.run_checks())
    by_id = {c.id: c for c in report.checks}

    assert by_id["wifi-adapter"].severity == CheckSeverity.ERROR
    assert by_id["wifi-adapter"].fix_action == "wifi-reset"
    assert by_id["nvidia-sleep"].severity == CheckSeverity.WARNING
    assert by_id["nvidia-sleep"].fix_action == "nvidia-sleep-enable"
    assert by_id["dual-boot-clock"].severity == CheckSeverity.WARNING

    # Non-root audio-restart runs systemctl --user without needing a daemon client.
    async def _run_audio_fix() -> list[object]:
        return [ev async for ev in doctor.apply_fix_job("audio-restart", dry_run=False)]

    events = asyncio.run(_run_audio_fix())
    assert any(ev.payload.get("ok") is True for ev in events)
    assert audio_calls == [("/usr/bin/systemctl", "--user", "restart", "pipewire", "wireplumber")]


def test_upower_battery_telemetry_parsing_and_power_status(tmp_path: Path) -> None:
    """Verify read-only UPower battery telemetry parsing (percentage, Watts, health %, cycles)."""
    from unikit.backends.power_lenovo import LenovoPowerBackend, parse_upower_battery

    sample = (
        "  native-path:          BAT0\n"
        "  model:                L19D3PF5\n"
        "  battery\n"
        "    present:             yes\n"
        "    state:               pending-charge\n"
        "    energy:              24.12 Wh\n"
        "    energy-full:         40.52 Wh\n"
        "    energy-full-design:  45.73 Wh\n"
        "    energy-rate:         0 W\n"
        "    charge-cycles:       259\n"
        "    percentage:          60%\n"
        "    capacity:            88.607%\n"
    )
    parsed = parse_upower_battery(sample)
    assert parsed is not None
    assert parsed.percentage == 60.0
    assert parsed.state == "pending-charge"
    assert parsed.energy_rate_watts == 0.0
    assert parsed.health_percent == 88.6
    assert parsed.charge_cycles == 259
    assert parsed.model == "L19D3PF5"

    def _upower_handler(argv: tuple[str, ...]) -> CommandResult:
        if argv == ("upower", "-e"):
            return CommandResult(0, "/org/freedesktop/UPower/devices/battery_BAT0\n", "")
        if argv[:2] == ("upower", "-i"):
            return CommandResult(0, sample, "")
        return CommandResult(0, "", "")

    backend = LenovoPowerBackend(
        sysfs_root=tmp_path,
        runner=_FakeRunner(binaries={"upower"}, handler=_upower_handler),
    )
    status = asyncio.run(backend.read_status())
    assert status.battery_telemetry is not None
    assert status.battery_telemetry.percentage == 60.0
    assert status.battery_telemetry.health_percent == 88.6


def test_system_doctor_detects_write_locks_via_proc_locks(tmp_path: Path) -> None:
    import os

    from unikit.modules.troubleshooter.doctor import _is_lock_held_in_proc_locks

    lock_file = tmp_path / "lock-frontend"
    lock_file.write_bytes(b"")
    st = lock_file.stat()
    maj_hex = f"{os.major(st.st_dev):02x}"
    min_hex = f"{os.minor(st.st_dev):02x}"

    proc_locks = tmp_path / "locks"
    proc_locks.write_text(
        f"1: POSIX  ADVISORY  READ  1000 {maj_hex}:{min_hex}:{st.st_ino} 0 EOF\n"
        f"2: -> POSIX ADVISORY WRITE 1001 {maj_hex}:{min_hex}:{st.st_ino} 0 EOF\n",
        encoding="utf-8",
    )
    assert _is_lock_held_in_proc_locks(lock_file, proc_locks_path=proc_locks) is False

    proc_locks.write_text(
        f"1: POSIX  ADVISORY  WRITE 2222 {maj_hex}:{min_hex}:{st.st_ino} 0 EOF\n",
        encoding="utf-8",
    )
    assert _is_lock_held_in_proc_locks(lock_file, proc_locks_path=proc_locks) is True


def test_system_doctor_uses_apt_simulate_check_and_avoids_lock_false_positive(
    tmp_path: Path,
) -> None:
    engine, _ = _make_engine(tmp_path)
    lock_file = tmp_path / "dpkg.lock"
    lock_file.write_text("", encoding="utf-8")

    def _make_doctor(runner: _FakeRunner) -> SystemDoctor:
        return SystemDoctor(
            engine=engine,
            runner=runner,
            lock_paths=(lock_file,),
            disk_paths=(),
            sys_modules_dir=tmp_path / "missing_sys_module",
            lock_checker=lambda _p: False,
        )

    # 1. Clean non-root `apt-get -s check` + clean `dpkg --audit`.
    clean_runner = _FakeRunner(
        binaries={"dpkg", "apt-get"},
        handler=lambda _argv: CommandResult(0, "", ""),
    )
    clean_report = asyncio.run(_make_doctor(clean_runner).run_checks())
    assert ("apt-get", "-s", "check") in clean_runner.calls
    assert ("apt-get", "check") not in clean_runner.calls
    clean_check = next(c for c in clean_report.checks if c.id == "dpkg-apt-health")
    assert clean_check.severity == CheckSeverity.OK
    assert clean_check.fix_action is None

    # 2. Permission/lock error must NOT be reported as broken dependencies.
    lock_err_runner = _FakeRunner(
        binaries={"dpkg", "apt-get"},
        handler=lambda argv: (
            CommandResult(
                100,
                "",
                "E: Could not open lock file /var/lib/dpkg/lock-frontend - "
                "open (13: Permission denied)\n",
            )
            if argv[:3] == ("apt-get", "-s", "check")
            else CommandResult(0, "", "")
        ),
    )
    lock_report = asyncio.run(_make_doctor(lock_err_runner).run_checks())
    lock_check = next(c for c in lock_report.checks if c.id == "dpkg-apt-health")
    assert lock_check.severity == CheckSeverity.WARNING
    assert lock_check.fix_action is None
    assert "broken or unmet" not in lock_check.summary.lower()

    # 3. Genuine broken/unmet dependencies remain ERROR with apt-fix-broken.
    broken_runner = _FakeRunner(
        binaries={"dpkg", "apt-get"},
        handler=lambda argv: (
            CommandResult(
                100,
                "The following packages have unmet dependencies:\n foo : Depends: bar\n",
                "E: Unmet dependencies. Try 'apt --fix-broken install'.\n",
            )
            if argv[:3] == ("apt-get", "-s", "check")
            else CommandResult(0, "", "")
        ),
    )
    broken_report = asyncio.run(_make_doctor(broken_runner).run_checks())
    broken_check = next(c for c in broken_report.checks if c.id == "dpkg-apt-health")
    assert broken_check.severity == CheckSeverity.ERROR
    assert broken_check.fix_action == "apt-fix-broken"
    assert "broken or unmet" in broken_check.summary.lower()


def test_system_doctor_apply_fix_validates_and_delegates_to_daemon(tmp_path: Path) -> None:
    engine, audit = _make_engine(tmp_path)
    daemon_client = AsyncMock(spec=PrivilegedDaemonClient)
    daemon_client.run_system_repair.return_value = DaemonResponse(
        ok=True, action="daemon.run_system_repair", message="Repair complete."
    )
    doctor = SystemDoctor(engine=engine, daemon_client=daemon_client)

    with pytest.raises(DoctorValidationError):
        doctor.apply_fix_job("rm -rf /")

    async def _run_dry():
        return [ev async for ev in doctor.apply_fix_job("dpkg-configure", dry_run=True)]

    dry_events = asyncio.run(_run_dry())
    assert dry_events[-1].status == JobStatus.COMPLETED
    daemon_client.run_system_repair.assert_not_called()

    async def _run_real():
        return [ev async for ev in doctor.apply_fix_job("apt-fix-broken", dry_run=False)]

    real_events = asyncio.run(_run_real())
    assert real_events[-1].status == JobStatus.COMPLETED
    daemon_client.run_system_repair.assert_awaited_once()
    call_args, call_kwargs = daemon_client.run_system_repair.await_args
    assert call_args == ("apt-fix-broken",)
    assert call_kwargs["dry_run"] is False
    assert isinstance(call_kwargs["token"], CancellationToken)
    assert [(r["action"], r["dry_run"]) for r in audit.read_recent()] == [
        ("doctor.fix", True),
        ("doctor.fix", False),
    ]


# --- D. Task 2.5: Thin English CLI ---


def test_cli_apps_clean_doctor_and_backup_json_outputs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake_home = tmp_path / "home"
    ff_dir = fake_home / ".mozilla" / "firefox"
    ff_dir.mkdir(parents=True)
    (ff_dir / "prefs.js").write_bytes(b"p" * 2048)

    engine, _ = _make_engine(tmp_path)
    apt = _mock_backend(
        [InstalledApp("vlc", "VLC", "apt", "3.0.21", 40_000_000, "Player")],
        spec=AptBackend,
    )
    flatpak = _mock_backend(
        [InstalledApp("com.obsproject.Studio", "OBS Studio", "flatpak", "30.2", 500_000_000, "OBS")],
        spec=FlatpakBackend,
    )
    snap = _mock_backend([], available=False, spec=SnapBackend)
    appimage = AsyncMock()
    appimage.is_available.return_value = False

    apps = AppManager(
        engine=engine,
        apt=apt,
        flatpak=flatpak,
        snap=snap,
        appimage=appimage,
        home_dir=fake_home,
        runner=_FakeRunner(),
    )

    thumbs_dir = tmp_path / "cache" / "thumbnails"
    thumbs_dir.mkdir(parents=True)
    (thumbs_dir / "img.png").write_bytes(b"t" * 1024)
    cleaner = SafeCleaner(
        engine=engine,
        apt=apt,
        flatpak=flatpak,
        snap=snap,
        runner=_FakeRunner(),
        apt_cache_dir=tmp_path / "no-apt-cache",
        journal_dir=tmp_path / "no-journal",
        cache_dir=tmp_path / "cache",
    )
    apt.list_orphans.return_value = []
    flatpak.scan_unused_runtimes.return_value = []

    doctor = SystemDoctor(
        engine=engine,
        runner=_FakeRunner(
            handler=lambda argv: CommandResult(
                0,
                "VAProfileH264High : VAEntrypointVLD\n"
                if argv[0] == "vainfo"
                else ("00:02.0 VGA compatible controller: Intel\n" if argv[0] == "lspci" else ""),
                "",
            )
        ),
        lock_paths=(),
        disk_paths=(Path("/"),),
        sys_modules_dir=tmp_path / "no-mods",
        disk_usage_fn=lambda _p: SimpleNamespace(total=100 * 1024**3, free=80 * 1024**3),
    )

    services = CliServices(engine=engine, apps=apps, cleaner=cleaner, doctor=doctor)

    # apps list --json
    assert run_cli(["apps", "list", "--source", "flatpak", "--search", "obs", "--json"], services=services) == 0
    apps_data = json.loads(capsys.readouterr().out)
    assert apps_data["ok"] is True
    assert apps_data["count"] == 1
    assert apps_data["apps"][0]["id"] == "com.obsproject.Studio"

    # apps deep-clean --dry-run --json
    assert run_cli(["apps", "deep-clean", "firefox", "--dry-run", "--json"], services=services) == 0
    dc_data = json.loads(capsys.readouterr().out)
    assert dc_data["dry_run"] is True
    assert dc_data["freed_bytes"] == 2048

    # clean scan --json
    assert run_cli(["clean", "scan", "--json"], services=services) == 0
    scan_data = json.loads(capsys.readouterr().out)
    assert scan_data["total_bytes"] == 1024

    # clean run without --all or --id fails cleanly
    assert run_cli(["clean", "run", "--json"], services=services) == 1
    err_data = json.loads(capsys.readouterr().out)
    assert err_data["ok"] is False

    # clean run --all --dry-run --json
    assert run_cli(["clean", "run", "--all", "--dry-run", "--json"], services=services) == 0
    run_data = json.loads(capsys.readouterr().out)
    assert run_data["dry_run"] is True
    assert run_data["freed_bytes"] == 1024

    # doctor --json and --fix --dry-run --json
    assert run_cli(["doctor", "--json"], services=services) == 0
    doc_data = json.loads(capsys.readouterr().out)
    assert doc_data["ok"] is True
    assert len(doc_data["checks"]) == 8

    assert run_cli(["doctor", "--fix", "dpkg-configure", "--dry-run", "--json"], services=services) == 0
    fix_data = json.loads(capsys.readouterr().out)
    assert fix_data["dry_run"] is True
    assert fix_data["fix_action"] == "dpkg-configure"

    # backup snapshots --json (upgraded from stub in Task 4.4)
    assert run_cli(["backup", "snapshots", "--json"], services=services) == 0
    backup_data = json.loads(capsys.readouterr().out)
    assert backup_data["ok"] is True
    assert len(backup_data["snapshots"]) == 2
