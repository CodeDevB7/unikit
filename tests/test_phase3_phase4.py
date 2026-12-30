"""Headless isolated unit tests for Phase 3 (TUI) and Phase 4 (Backup + GTK 4 GUI)."""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from unikit.backends._exec import CommandResult
from unikit.backends.apt import AptBackend
from unikit.backends.base import CleanCandidate, InstalledApp
from unikit.backends.flatpak import FlatpakBackend
from unikit.backends.snap import SnapBackend
from unikit.core.audit import AuditLogger
from unikit.core.config import ConfigManager, UniKitConfig, get_xdg_paths
from unikit.core.dbus_client import DaemonResponse, PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import JobStatus, ProgressEvent
from unikit.interfaces.cli import CliServices, run_cli
from unikit.interfaces.gui import (
    GNOME_TOOL_COMMANDS,
    SIDEBAR_PAGES,
    SOURCE_BADGES,
    CleanerWizardState,
    GnomeToolLauncher,
    GuiController,
)
from unikit.interfaces.gui.app import main as gui_main
from unikit.interfaces.tui import TUI_TABS, TuiController, launch_tui
from unikit.modules.apps import AppManager
from unikit.modules.backup import (
    BACKUP_SCHEMA_VERSION,
    BackupBundle,
    BackupManager,
    BackupValidationError,
)
from unikit.modules.cleaner import SafeCleaner
from unikit.modules.troubleshooter import CheckSeverity, SystemDoctor


class _FakeRunner:
    def __init__(
        self,
        binaries: set[str] | None = None,
        responses: dict[tuple[str, ...], CommandResult] | None = None,
    ) -> None:
        self.binaries = (
            binaries
            if binaries is not None
            else {"timeshift", "gio", "dpkg", "apt-get", "lspci", "vainfo"}
        )
        self.responses = responses or {}
        self.calls: list[tuple[str, ...]] = []

    def which(self, binary: str) -> str | None:
        return f"/usr/bin/{binary}" if binary in self.binaries else None

    async def run(self, argv, *, token=None, timeout_seconds: float = 30.0) -> CommandResult:
        del token, timeout_seconds
        key = tuple(argv)
        self.calls.append(key)
        if key in self.responses:
            return self.responses[key]
        if argv[0] == "lspci":
            return CommandResult(0, "00:02.0 VGA compatible controller: Intel\n", "")
        if argv[0] == "vainfo":
            return CommandResult(0, "VAProfileH264High : VAEntrypointVLD\n", "")
        return CommandResult(0, "", "")


def _make_services(tmp_path: Path) -> tuple[CliServices, AuditLogger, AsyncMock, _FakeRunner]:
    xdg = get_xdg_paths(
        env={
            "XDG_CONFIG_HOME": str(tmp_path / "xdg_config"),
            "XDG_DATA_HOME": str(tmp_path / "xdg_data"),
            "XDG_CACHE_HOME": str(tmp_path / "xdg_cache"),
            "XDG_STATE_HOME": str(tmp_path / "xdg_state"),
        },
        home=tmp_path / "home",
    )
    audit = AuditLogger(log_path=xdg.audit_log_file)
    engine = UniKitEngine(
        audit_logger=audit,
        config=UniKitConfig(),
        config_manager=ConfigManager(paths=xdg),
    )
    runner = _FakeRunner()
    fake_home = tmp_path / "home"
    (fake_home / ".bashrc").parent.mkdir(parents=True, exist_ok=True)
    (fake_home / ".bashrc").write_text("export EXAMPLE_SECRET=top-secret\n", encoding="utf-8")

    ff_cache = fake_home / ".cache" / "mozilla" / "firefox"
    ff_cache.mkdir(parents=True)
    (ff_cache / "cache.bin").write_bytes(b"c" * 512)

    apt = AsyncMock(spec=AptBackend)
    apt.is_available.return_value = True
    apt.list_installed.return_value = [
        InstalledApp("vlc", "VLC", "apt", "3.0.21", 40_000_000, "Player")
    ]
    apt.list_orphans.return_value = []

    flatpak = AsyncMock(spec=FlatpakBackend)
    flatpak.is_available.return_value = True
    flatpak.list_installed.return_value = [
        InstalledApp("com.obsproject.Studio", "OBS Studio", "flatpak", "30.2", 500_000_000, "OBS")
    ]
    flatpak.scan_unused_runtimes.return_value = []

    snap = AsyncMock(spec=SnapBackend)
    snap.is_available.return_value = False
    snap.list_installed.return_value = []
    snap.scan_disabled_revisions.return_value = []

    appimage = AsyncMock()
    appimage.is_available.return_value = False
    appimage.list_installed.return_value = []

    daemon_client = AsyncMock(spec=PrivilegedDaemonClient)
    daemon_client.manage_packages.return_value = DaemonResponse(
        ok=True, action="daemon.manage_packages", message="Installed."
    )
    daemon_client.run_system_repair.return_value = DaemonResponse(
        ok=True, action="daemon.run_system_repair", message="Repaired."
    )

    apps = AppManager(
        engine=engine,
        apt=apt,
        flatpak=flatpak,
        snap=snap,
        appimage=appimage,
        runner=runner,
        home_dir=fake_home,
    )

    thumbs = tmp_path / "cache" / "thumbnails"
    thumbs.mkdir(parents=True)
    (thumbs / "t.png").write_bytes(b"t" * 1024)
    cleaner = SafeCleaner(
        engine=engine,
        apt=apt,
        flatpak=flatpak,
        snap=snap,
        daemon_client=daemon_client,
        runner=runner,
        apt_cache_dir=tmp_path / "no-apt-cache",
        journal_dir=tmp_path / "no-journal",
        cache_dir=tmp_path / "cache",
    )
    sys_mods = tmp_path / "sys-mods"
    (sys_mods / "i915").mkdir(parents=True)
    doctor = SystemDoctor(
        engine=engine,
        runner=runner,
        daemon_client=daemon_client,
        lock_paths=(),
        disk_paths=(Path("/"),),
        sys_modules_dir=sys_mods,
        disk_usage_fn=lambda _p: SimpleNamespace(total=100 * 1024**3, free=75 * 1024**3),
    )
    backup = BackupManager(
        engine=engine,
        apps=apps,
        runner=runner,
        daemon_client=daemon_client,
        home_dir=fake_home,
        backups_dir=tmp_path / "backups",
    )
    services = CliServices(
        engine=engine,
        apps=apps,
        cleaner=cleaner,
        doctor=doctor,
        backup=backup,
    )
    return services, audit, daemon_client, runner


# --- A. Task 4.4: BackupManager & CLI backup ---


def test_backup_detects_snapshot_tools_and_exports_metadata_only_json(tmp_path: Path) -> None:
    services, audit, _, _ = _make_services(tmp_path)
    assert services.backup is not None

    # Only timeshift present in fake runner binaries.
    tools = asyncio.run(services.backup.detect_snapshot_tools())
    by_tool = {t.tool: t for t in tools}
    assert by_tool["timeshift"].available is True
    assert by_tool["snapper"].available is False

    out_file = tmp_path / "exports" / "backup.json"

    async def _export(dry_run: bool) -> list[ProgressEvent]:
        return [
            ev
            async for ev in services.backup.export_bundle_job(
                out_file,
                dotfile_patterns=("~/.bashrc", "~/.missing-rc"),
                dry_run=dry_run,
            )
        ]

    # Dry run does not write file.
    dry_events = asyncio.run(_export(True))
    assert dry_events[-1].status == JobStatus.COMPLETED
    assert not out_file.exists()

    # Real export writes valid atomic JSON without embedding secret file contents.
    real_events = asyncio.run(_export(False))
    assert real_events[-1].status == JobStatus.COMPLETED
    assert out_file.exists()
    raw_text = out_file.read_text(encoding="utf-8")
    assert "top-secret" not in raw_text

    bundle = asyncio.run(services.backup.inspect_bundle(out_file))
    assert bundle.schema_version == BACKUP_SCHEMA_VERSION
    assert bundle.packages["apt"] == ("vlc",)
    assert bundle.packages["flatpak"] == ("com.obsproject.Studio",)
    assert bundle.packages["snap"] == ()
    expected_sha = hashlib.sha256(
        (tmp_path / "home" / ".bashrc").read_bytes()
    ).hexdigest()
    assert bundle.dotfiles[0].sha256 == expected_sha
    assert bundle.dotfiles[1].exists is False
    assert [(r["action"], r["dry_run"]) for r in audit.read_recent()] == [
        ("backup.export", True),
        ("backup.export", False),
    ]


def test_backup_rejects_traversal_and_bad_schema_and_restores_via_daemon(tmp_path: Path) -> None:
    services, _, daemon_client, _ = _make_services(tmp_path)
    assert services.backup is not None

    # Rejects dotfile escaping HOME.
    async def _bad_export():
        return [
            ev
            async for ev in services.backup.export_bundle_job(
                tmp_path / "bad.json",
                dotfile_patterns=("~/../../etc/passwd",),
                dry_run=True,
            )
        ]

    with pytest.raises(BackupValidationError):
        asyncio.run(_bad_export())

    # Rejects malformed schema.
    with pytest.raises(BackupValidationError):
        BackupBundle.from_dict({"schema_version": 99})
    with pytest.raises(BackupValidationError):
        BackupBundle.from_dict(
            {
                "schema_version": 1,
                "created_at": "2026-01-01T00:00:00Z",
                "hostname": "test",
                "packages": {"apt": []},
                "dotfiles": [{"relative_path": "../secret", "size_bytes": 1, "sha256": "x"}],
            }
        )

    # Restore diff detects missing package "gimp" and skips already-installed "vlc".
    bundle_file = tmp_path / "restore.json"
    bundle_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "created_at": "2026-01-01T00:00:00Z",
                "hostname": "old-pc",
                "packages": {"apt": ["gimp", "vlc"], "flatpak": ["org.blender.Blender"], "snap": []},
                "dotfiles": [{"relative_path": ".bashrc", "size_bytes": 10, "sha256": "abc", "exists": True}],
            }
        ),
        encoding="utf-8",
    )

    async def _restore(dry_run: bool) -> list[ProgressEvent]:
        return [
            ev
            async for ev in services.backup.restore_bundle_job(bundle_file, dry_run=dry_run)
        ]

    dry_events = asyncio.run(_restore(True))
    assert dry_events[-2].payload["packages_to_install"]["apt"] == ["gimp"]
    daemon_client.manage_packages.assert_not_called()

    real_events = asyncio.run(_restore(False))
    assert real_events[-1].status == JobStatus.COMPLETED
    daemon_client.manage_packages.assert_awaited_once()
    assert daemon_client.manage_packages.await_args.args == ("install", ("gimp",))


def test_cli_backup_export_inspect_and_snapshots_json(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    services, _, _, _ = _make_services(tmp_path)
    target = tmp_path / "cli-backup.json"

    assert run_cli(["backup", "snapshots", "--json"], services=services) == 0
    snap_data = json.loads(capsys.readouterr().out)
    assert snap_data["ok"] is True
    assert len(snap_data["snapshots"]) == 2

    assert run_cli(["backup", "export", "--output", str(target), "--dry-run", "--json"], services=services) == 0
    dry_data = json.loads(capsys.readouterr().out)
    assert dry_data["dry_run"] is True
    assert not target.exists()

    assert run_cli(["backup", "export", "--output", str(target), "--json"], services=services) == 0
    exp_data = json.loads(capsys.readouterr().out)
    assert exp_data["ok"] is True
    assert target.exists()

    assert run_cli(["backup", "inspect", str(target), "--json"], services=services) == 0
    insp_data = json.loads(capsys.readouterr().out)
    assert insp_data["bundle"]["packages"]["apt"] == ["vlc"]


# --- B. Task 3.1: TUI Controller & graceful lazy import ---


def test_tui_controller_consumes_progress_events_and_handles_missing_textual(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert [tab_id for tab_id, _ in TUI_TABS] == [
        "dashboard",
        "apps",
        "cleaner",
        "doctor",
        "backup",
    ]
    services, _, _, _ = _make_services(tmp_path)
    controller = TuiController(services=services)
    assert controller.cancel_current() is False

    seen: list[ProgressEvent] = []

    async def _run() -> None:
        dash = await controller.load_dashboard()
        assert dash["doctor"].overall_status == CheckSeverity.OK
        assert len(dash["snapshots"]) == 2

        apps = await controller.load_apps(query="obs")
        assert [a.id for a in apps] == ["com.obsproject.Studio"]

        preview = await controller.scan_cleaner()
        assert preview.total_bytes == 1024
        ids = [item.id for item in preview.candidates]
        await controller.run_cleaner(ids, dry_run=True, on_event=seen.append)
        await controller.run_doctor(on_event=seen.append)
        await controller.apply_doctor_fix("dpkg-configure", dry_run=True, on_event=seen.append)
        await controller.export_backup(tmp_path / "tui.json", dry_run=True, on_event=seen.append)

    asyncio.run(_run())
    assert len(seen) > 0
    assert len(controller.progress_events) == len(seen)

    with patch.dict("sys.modules", {"textual": None, "textual.app": None}):
        code = launch_tui(services=services)
    assert code == 1
    assert "unikit[tui]" in capsys.readouterr().err


# --- C. Tasks 4.1-4.3: GUI Controller, GNOME Launcher, Wizard State & Lazy GTK 4 ---


def test_gnome_tool_launcher_enforces_whitelist_and_binary_presence() -> None:
    spawned: list[tuple[str, ...]] = []
    launcher = GnomeToolLauncher(
        which_fn=lambda name: f"/usr/bin/{name}"
        if name in {"gnome-system-monitor", "gnome-control-center"}
        else None,
        spawn_fn=lambda argv: spawned.append(argv),
    )

    assert launcher.is_available("system-monitor") is True
    assert launcher.is_available("software") is False
    assert launcher.is_available("evil-shell") is False

    assert launcher.launch("system-monitor") == ("gnome-system-monitor",)
    assert launcher.launch("network-settings") == GNOME_TOOL_COMMANDS["network-settings"]
    assert spawned == [("gnome-system-monitor",), ("gnome-control-center", "network")]

    with pytest.raises(ValueError, match="Unknown Ubuntu GNOME tool"):
        launcher.launch("sh -c id")
    with pytest.raises(FileNotFoundError, match="gnome-software"):
        launcher.launch("software")

    # Verify seamless fallback from GNOME Software to Ubuntu App Center (snap-store).
    fallback_spawned: list[tuple[str, ...]] = []
    fallback_launcher = GnomeToolLauncher(
        which_fn=lambda name: f"/usr/bin/{name}" if name == "snap-store" else None,
        spawn_fn=lambda argv: fallback_spawned.append(argv),
    )
    assert fallback_launcher.is_available("software") is True
    assert fallback_launcher.launch("software") == ("snap-store",)
    assert fallback_spawned == [("snap-store",)]

    # Verify Ubuntu 26.04 LTS Resources (`resources`) fallback when gnome-system-monitor is absent.
    res_spawned: list[tuple[str, ...]] = []
    res_launcher = GnomeToolLauncher(
        which_fn=lambda name: f"/usr/bin/{name}" if name == "resources" else None,
        spawn_fn=lambda argv: res_spawned.append(argv),
    )
    assert res_launcher.is_available("system-monitor") is True
    assert res_launcher.launch("system-monitor") == ("resources",)
    assert res_spawned == [("resources",)]


def test_gui_controller_wizard_state_and_missing_gtk4_fallback(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert len(SIDEBAR_PAGES) == 10
    assert any(page.id == "updates" for page in SIDEBAR_PAGES)
    assert {"apt", "flatpak", "snap", "appimage"} == set(SOURCE_BADGES)

    services, audit, _, runner = _make_services(tmp_path)
    spawned: list[tuple[str, ...]] = []
    launcher = GnomeToolLauncher(
        which_fn=lambda name: f"/usr/bin/{name}",
        spawn_fn=lambda argv: spawned.append(argv),
    )
    gui = GuiController(services=services, launcher=launcher)

    # Cleaner wizard transitions: 1 -> 2 -> 3 -> reset (1).
    wizard = CleanerWizardState()
    assert wizard.stage == 1
    sample_item = CleanCandidate("user-thumbnails:cache", "user-thumbnails", "/tmp/t", 2048, "note")
    wizard.set_scan_results([sample_item])
    assert wizard.stage == 2
    wizard.build_preview(services.cleaner, [sample_item.id])
    assert wizard.stage == 3
    wizard.reset()
    assert wizard.stage == 1

    async def _run() -> None:
        dash = await gui.load_dashboard()
        assert dash["report"].overall_status == CheckSeverity.OK
        assert dash["tools"]["software"] is True
        gui.launch_gnome_tool("software")
        assert spawned == [("gnome-software",)]

        await gui.apply_quick_fix("dpkg-configure", dry_run=True)

        apps = await gui.list_apps(source="apt")
        assert [app.id for app in apps] == ["vlc"]

        preview = await gui.preview_deep_clean("firefox")
        assert preview.app_key == "firefox"
        await gui.run_deep_clean("firefox", dry_run=True)

        candidates = await gui.scan_cleaner()
        gui.preview_cleaner([c.id for c in candidates])
        await gui.execute_cleaner(dry_run=True)

        snaps = await gui.detect_snapshots()
        assert len(snaps) == 2
        await gui.export_backup(tmp_path / "gui-backup.json", dry_run=True)

        new_cfg = UniKitConfig(default_dry_run=True, enable_browser_cache_clean=True)
        await gui.save_config(new_cfg, dry_run=False)
        assert gui.get_config().default_dry_run is True

    asyncio.run(_run())
    assert ("lspci",) in runner.calls
    assert ("vainfo",) in runner.calls
    assert len(audit.read_recent()) >= 4

    with patch.dict("sys.modules", {"gi": None}):
        code = gui_main(controller=gui)
    assert code == 1
    assert "gir1.2-gtk-4.0" in capsys.readouterr().err


def test_snapshot_readiness_ext4_vs_btrfs_and_guarded_installer(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    daemon = AsyncMock(spec=PrivilegedDaemonClient)
    daemon.run_system_repair.return_value = DaemonResponse(
        ok=True,
        action="daemon.run_system_repair",
        message="Installed snapshot tool.",
        dry_run=False,
        details={"packages": ["timeshift", "rsync"]},
    )

    # 1. ext4 root: recommends Timeshift (RSYNC) and blocks Snapper unless allow_non_btrfs=True.
    ext4_runner = _FakeRunner(
        binaries={"findmnt"},
        responses={("findmnt", "-no", "FSTYPE,OPTIONS", "/"): CommandResult(0, "ext4 rw,relatime\n", "")},
    )
    engine = UniKitEngine(
        config=UniKitConfig(default_dry_run=False),
        audit_logger=AuditLogger(log_path=tmp_path / "audit-ext4.jsonl"),
    )
    mgr_ext4 = BackupManager(
        engine=engine,
        runner=ext4_runner,
        daemon_client=daemon,
        disk_usage_fn=lambda _p: type("Usage", (), {"total": 59 * 1024**3, "used": 38 * 1024**3, "free": 21 * 1024**3})(),
    )
    ext4_ready = asyncio.run(mgr_ext4.inspect_snapshot_readiness())
    assert ext4_ready.root_fstype == "ext4"
    assert ext4_ready.recommended_tool == "timeshift"
    assert any("Snapper" in w for w in ext4_ready.warnings)
    assert any("30 GiB" in w for w in ext4_ready.warnings)

    launcher = GnomeToolLauncher(
        which_fn=lambda b: f"/usr/bin/{b}" if b in {"timeshift-launcher", "btrfs-assistant"} else None,
        spawn_fn=lambda argv: argv,
    )
    assert launcher.launch("timeshift") == ("timeshift-launcher",)
    assert launcher.launch("btrfs-assistant") == ("btrfs-assistant",)

    async def _run_ext4() -> None:
        with pytest.raises(BackupValidationError, match="Requires Btrfs|requires Btrfs"):
            _ = [ev async for ev in mgr_ext4.install_snapshot_tool_job("snapper", dry_run=False)]
        daemon.run_system_repair.assert_not_awaited()

        ts_events = [ev async for ev in mgr_ext4.install_snapshot_tool_job("timeshift", dry_run=False)]
        assert any(ev.percent is None for ev in ts_events)
        assert daemon.run_system_repair.await_args.args == ("install-timeshift",)

    asyncio.run(_run_ext4())

    # 2. Btrfs with Ubuntu '@' subvolume layout vs flat Btrfs.
    btrfs_at_runner = _FakeRunner(
        binaries={"findmnt", "timeshift", "snapper"},
        responses={
            ("findmnt", "-no", "FSTYPE,OPTIONS", "/"): CommandResult(
                0, "btrfs rw,relatime,subvol=/@\n", ""
            )
        },
    )
    mgr_btrfs = BackupManager(engine=engine, runner=btrfs_at_runner, daemon_client=daemon)
    btrfs_ready = asyncio.run(mgr_btrfs.inspect_snapshot_readiness())
    assert btrfs_ready.has_ubuntu_btrfs_layout is True
    assert btrfs_ready.recommended_tool == "timeshift"
    assert any("simultaneously" in w for w in btrfs_ready.warnings)

    btrfs_flat_runner = _FakeRunner(
        binaries={"findmnt"},
        responses={
            ("findmnt", "-no", "FSTYPE,OPTIONS", "/"): CommandResult(0, "btrfs rw,relatime\n", "")
        },
    )
    mgr_flat = BackupManager(engine=engine, runner=btrfs_flat_runner, daemon_client=daemon)
    flat_ready = asyncio.run(mgr_flat.inspect_snapshot_readiness())
    assert flat_ready.has_ubuntu_btrfs_layout is False
    assert flat_ready.recommended_tool == "snapper"

    # 3. CLI and GuiController wiring for snapshot readiness and dry-run install.
    services, _, _, _ = _make_services(tmp_path)
    services.backup = mgr_ext4
    assert run_cli(["backup", "snapshots", "--json"], services=services) == 0
    snap_out = json.loads(capsys.readouterr().out)
    assert snap_out["readiness"]["root_fstype"] == "ext4"

    assert run_cli(
        ["backup", "install-snapshot", "timeshift", "--dry-run", "--json"], services=services
    ) == 0
    assert json.loads(capsys.readouterr().out)["action"] == "install-timeshift"

    gui = GuiController(services=services)
    assert asyncio.run(gui.load_snapshot_readiness()).root_fstype == "ext4"
    dry_ev = asyncio.run(gui.install_snapshot_tool("timeshift", dry_run=True))
    assert any(ev.payload.get("dry_run") is True for ev in dry_ev)

