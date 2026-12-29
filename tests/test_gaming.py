"""Isolated unit tests for the Ubuntu Gaming module, CLI, and GUI controller."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from unikit.backends._exec import CommandResult
from unikit.core.audit import AuditLogger
from unikit.core.config import UniKitConfig
from unikit.core.dbus_client import DaemonResponse, PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import CancellationToken
from unikit.interfaces.cli.commands import CliServices, run_cli
from unikit.interfaces.gui import SIDEBAR_PAGES, GuiController
from unikit.modules.apps import AppManager
from unikit.modules.cleaner import SafeCleaner
from unikit.modules.gaming import (
    LUTRIS_FLATPAK_ID,
    STEAM_FLATPAK_ID,
    STEAM_NVIDIA_LAUNCH_OPTION,
    GamingManager,
    GamingValidationError,
)
from unikit.modules.troubleshooter import SystemDoctor


class _FakeRunner:
    def __init__(
        self,
        *,
        available: set[str] | None = None,
        handler: Callable[[tuple[str, ...]], CommandResult] | None = None,
    ) -> None:
        self._available = (
            available
            if available is not None
            else {"dpkg", "dpkg-query", "apt-cache", "flatpak", "snap"}
        )
        self._handler = handler
        self.calls: list[tuple[str, ...]] = []

    def which(self, binary: str) -> str | None:
        return f"/usr/bin/{binary}" if binary in self._available else None

    async def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        token: CancellationToken | None = None,
        timeout_seconds: float | None = None,
    ) -> CommandResult:
        del env, token, timeout_seconds
        key = tuple(argv)
        self.calls.append(key)
        if self._handler is not None:
            return self._handler(key)
        return CommandResult(0, "", "")


def _make_engine(tmp_path: Path) -> UniKitEngine:
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    return UniKitEngine(config=UniKitConfig(default_dry_run=False), audit_logger=audit)


def test_gaming_inspect_status_flags_ubuntu_pitfalls(tmp_path: Path) -> None:
    dpkg_out = (
        "libvulkan1\tamd64\tinstall ok installed\n"
        "mesa-vulkan-drivers\tamd64\tinstall ok installed\n"
        "nvidia-driver-580\tamd64\tinstall ok installed\n"
        "lutris\tamd64\tinstall ok installed\n"
        "wine\tamd64\tinstall ok installed\n"
        "gamemode\tamd64\tinstall ok installed\n"
    )

    def _respond(argv: tuple[str, ...]) -> CommandResult:
        if argv == ("dpkg", "--print-foreign-architectures"):
            return CommandResult(0, "", "")
        if argv[:2] == ("apt-cache", "policy"):
            return CommandResult(0, "steam-installer:\n  Installed: (none)\n  Candidate: (none)\n", "")
        if argv[0] == "dpkg-query":
            return CommandResult(0, dpkg_out, "")
        if argv == ("flatpak", "remotes", "--columns=name"):
            return CommandResult(0, "flathub\n", "")
        if argv == ("flatpak", "list", "--app", "--columns=application"):
            return CommandResult(0, f"{STEAM_FLATPAK_ID}\n", "")
        if argv == ("snap", "list", "steam"):
            return CommandResult(0, "Name  Version\nsteam 1.0\n", "")
        return CommandResult(0, "", "")

    manager = GamingManager(engine=_make_engine(tmp_path), runner=_FakeRunner(handler=_respond))
    status = asyncio.run(manager.inspect_status())

    assert status.i386_enabled is False
    assert status.multiverse_enabled is False
    assert status.flathub_configured is True
    assert status.vulkan_64_installed is True
    assert status.vulkan_32_installed is False
    assert status.libgl_32_installed is False
    assert status.nvidia_driver_series == "580"
    assert status.nvidia_32bit_gl_installed is False
    assert status.steam_flatpak_installed is True
    assert status.steam_snap_installed is True
    assert status.steam_devices_installed is False
    assert status.lutris_apt_installed is True
    assert status.wine32_installed is False
    assert status.gamemode_installed is True
    assert status.mangohud_installed is False

    joined_warnings = "\n".join(status.warnings)
    assert "Snap Steam" in joined_warnings
    assert "i386" in joined_warnings
    assert "multiverse" in joined_warnings
    assert "libvulkan1:i386" in joined_warnings
    assert "libnvidia-gl-580:i386" in joined_warnings
    assert "wine32:i386" in joined_warnings
    assert "steam-devices" in joined_warnings
    assert "Mixed Native APT and Flatpak" in joined_warnings
    assert any("NTFS" in tip for tip in status.tips)


def test_gaming_install_jobs_validate_flathub_and_delegate_to_daemon(tmp_path: Path) -> None:
    def _no_flathub(argv: tuple[str, ...]) -> CommandResult:
        if argv == ("flatpak", "remotes", "--columns=name"):
            return CommandResult(0, "", "")
        return CommandResult(0, "", "")

    daemon = AsyncMock(spec=PrivilegedDaemonClient)
    daemon.run_system_repair.return_value = DaemonResponse(
        ok=True,
        action="daemon.run_system_repair",
        message="Installed gaming packages.",
        dry_run=False,
        details={"packages": ["steam-installer"]},
    )
    engine = _make_engine(tmp_path)
    manager = GamingManager(
        engine=engine,
        runner=_FakeRunner(handler=_no_flathub),
        daemon_client=daemon,
    )

    with pytest.raises(GamingValidationError, match="Invalid Steam installation method"):
        manager.install_steam_job(method="snap")
    with pytest.raises(GamingValidationError, match="Invalid Lutris installation method"):
        manager.install_lutris_job(method="ppa")

    async def _run() -> None:
        # 1. Dry-run never calls daemon.
        dry_events = [ev async for ev in manager.install_steam_job(method="apt", dry_run=True)]
        assert any(ev.payload.get("dry_run") is True for ev in dry_events)
        daemon.run_system_repair.assert_not_awaited()

        # 2. Live Flatpak Steam fails preflight clearly when Flathub is missing.
        with pytest.raises(GamingValidationError, match="Flathub"):
            _ = [ev async for ev in manager.install_steam_job(method="flatpak", dry_run=False)]
        daemon.run_system_repair.assert_not_awaited()

        # 3. Live APT Steam delegates to install-steam-apt and emits busy progress first.
        steam_events = [ev async for ev in manager.install_steam_job(method="apt", dry_run=False)]
        assert any(ev.percent is None for ev in steam_events)
        assert daemon.run_system_repair.await_args.args == ("install-steam-apt",)

        # 4. Live APT Lutris delegates to install-lutris-apt.
        _ = [ev async for ev in manager.install_lutris_job(method="apt", dry_run=False)]
        assert daemon.run_system_repair.await_args.args == ("install-lutris-apt",)

        # 5. Live Gaming extras delegates to install-gaming-extras.
        _ = [ev async for ev in manager.install_gaming_extras_job(dry_run=False)]
        assert daemon.run_system_repair.await_args.args == ("install-gaming-extras",)

    asyncio.run(_run())


def test_gaming_cli_and_gui_controller_wiring(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def _ready_system(argv: tuple[str, ...]) -> CommandResult:
        if argv == ("dpkg", "--print-foreign-architectures"):
            return CommandResult(0, "i386\n", "")
        if argv[:2] == ("apt-cache", "policy"):
            return CommandResult(0, "Candidate: 1.0\n", "")
        if argv[0] == "dpkg-query":
            return CommandResult(
                0,
                (
                    "steam-installer\tamd64\tinstall ok installed\n"
                    "steam-devices\tamd64\tinstall ok installed\n"
                    "libvulkan1\tamd64\tinstall ok installed\n"
                    "libvulkan1\ti386\tinstall ok installed\n"
                    "mesa-vulkan-drivers\tamd64\tinstall ok installed\n"
                    "mesa-vulkan-drivers\ti386\tinstall ok installed\n"
                    "libgl1\ti386\tinstall ok installed\n"
                    "gamemode\tamd64\tinstall ok installed\n"
                    "mangohud\tamd64\tinstall ok installed\n"
                    "vulkan-tools\tamd64\tinstall ok installed\n"
                ),
                "",
            )
        if argv == ("flatpak", "remotes", "--columns=name"):
            return CommandResult(0, "flathub\n", "")
        if argv == ("flatpak", "list", "--app", "--columns=application"):
            return CommandResult(0, f"{LUTRIS_FLATPAK_ID}\n", "")
        if argv == ("snap", "list", "steam"):
            return CommandResult(1, "", "error: no matching snaps installed")
        return CommandResult(0, "", "")

    engine = _make_engine(tmp_path)
    gaming = GamingManager(engine=engine, runner=_FakeRunner(handler=_ready_system))
    services = CliServices(
        engine=engine,
        apps=AppManager(engine=engine),
        cleaner=SafeCleaner(engine=engine),
        doctor=SystemDoctor(engine=engine),
        gaming=gaming,
    )

    assert any(page.id == "gaming" for page in SIDEBAR_PAGES)

    assert run_cli(["gaming", "status", "--json"], services=services) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["i386_enabled"] is True
    assert payload["steam_apt_installed"] is True
    assert payload["lutris_flatpak_installed"] is True

    assert run_cli(
        ["gaming", "install-steam", "--method", "apt", "--dry-run", "--json"],
        services=services,
    ) == 0
    assert json.loads(capsys.readouterr().out)["action"] == "install-steam-apt"

    assert run_cli(
        ["gaming", "install-lutris", "--method", "flatpak", "--dry-run", "--json"],
        services=services,
    ) == 0
    assert json.loads(capsys.readouterr().out)["action"] == "install-lutris-flatpak"

    assert run_cli(["gaming", "install-extras", "--dry-run", "--json"], services=services) == 0
    assert json.loads(capsys.readouterr().out)["action"] == "install-gaming-extras"

    gui = GuiController(services=services)
    st = asyncio.run(gui.load_gaming_status())
    assert st.steam_apt_installed is True
    dry_steam = asyncio.run(gui.install_steam(method="apt", dry_run=True))
    assert any(ev.payload.get("dry_run") is True for ev in dry_steam)
    dry_lutris = asyncio.run(gui.install_lutris(method="flatpak", dry_run=True))
    assert any(ev.payload.get("dry_run") is True for ev in dry_lutris)
    dry_extras = asyncio.run(gui.install_gaming_extras(dry_run=True))
    assert any(ev.payload.get("dry_run") is True for ev in dry_extras)


def test_gaming_hybrid_gpu_prime_symlink_backup_toggle_and_reset(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    lspci_out = (
        "00:02.0 VGA compatible controller [0300]: Intel Corporation Iris Plus Graphics G1 [8086:8a56]\n"
        "\tKernel driver in use: i915\n"
        "01:00.0 3D controller [0302]: NVIDIA Corporation GP108M [GeForce MX330] [10de:1d16]\n"
        "\tKernel driver in use: nvidia\n"
    )

    def _hybrid_handler(argv: tuple[str, ...]) -> CommandResult:
        if argv == ("lspci", "-nnk"):
            return CommandResult(0, lspci_out, "")
        if argv == ("prime-select", "query"):
            return CommandResult(0, "on-demand\n", "")
        if argv == ("dpkg", "--print-foreign-architectures"):
            return CommandResult(0, "i386\n", "")
        if argv[:2] == ("apt-cache", "policy"):
            return CommandResult(0, "Candidate: 1.0\n", "")
        if argv[0] == "dpkg-query":
            return CommandResult(0, "steam-installer\tamd64\tinstall ok installed\n", "")
        return CommandResult(0, "", "")

    steam_source = tmp_path / "steam-root" / "steam.desktop"
    steam_source.parent.mkdir(parents=True)
    original_desktop = (
        "[Desktop Entry]\n"
        "Name=Steam\n"
        "Exec=/usr/games/steam %U\n"
        "PrefersNonDefaultGPU=true\n"
        "X-KDE-RunOnDiscreteGpu=true\n"
        "\n"
        "[Desktop Action Store]\n"
        "Name=Store\n"
        "Exec=/usr/games/steam steam://store\n"
    )
    steam_source.write_text(original_desktop, encoding="utf-8")

    user_desktop_dir = tmp_path / "user-apps"
    user_desktop_dir.mkdir(parents=True)
    user_steam = user_desktop_dir / "steam.desktop"
    user_steam.symlink_to(steam_source)

    sys_desktop_dir = tmp_path / "sys-apps"
    sys_desktop_dir.mkdir(parents=True)
    backups_dir = tmp_path / "backups"

    runner = _FakeRunner(
        available={
            "lspci",
            "prime-select",
            "switcherooctl",
            "dpkg",
            "dpkg-query",
            "apt-cache",
            "gio",
        },
        handler=_hybrid_handler,
    )
    engine = _make_engine(tmp_path)
    manager = GamingManager(
        engine=engine,
        runner=runner,
        user_desktop_dir=user_desktop_dir,
        system_desktop_dirs=(sys_desktop_dir,),
        backups_dir=backups_dir,
    )

    # 1. Inspect detects dual-GPU Optimus laptop, PRIME on-demand, and symlinked steam.desktop.
    st = asyncio.run(manager.inspect_status())
    assert st.hybrid_gpu is not None
    assert st.hybrid_gpu.is_hybrid_laptop is True
    assert st.hybrid_gpu.prime_mode == "on-demand"
    assert st.hybrid_gpu.switcheroo_available is True
    assert st.hybrid_gpu.igpu_vendor == "intel"
    assert st.hybrid_gpu.igpu_driver == "i915"
    assert st.hybrid_gpu.dgpu_driver == "nvidia"
    assert st.hybrid_gpu.steam_desktop_id == "steam.desktop"
    assert st.hybrid_gpu.steam_prefers_non_default_gpu is True
    assert st.hybrid_gpu.steam_kde_discrete_gpu is True
    assert st.hybrid_gpu.steam_gui_mode == "nvidia"
    assert st.hybrid_gpu.launch_option == STEAM_NVIDIA_LAUNCH_OPTION

    # Invalid mode rejected cleanly.
    with pytest.raises(GamingValidationError, match="Invalid Steam hybrid GPU mode"):
        manager.set_steam_hybrid_gpu_job("vulkan")

    async def _run_toggles() -> None:
        # 2. Dry-run leaves symlink intact and creates no backups.
        dry_ev = [ev async for ev in manager.set_steam_hybrid_gpu_job("igpu", dry_run=True)]
        assert any(ev.payload.get("dry_run") is True for ev in dry_ev)
        assert user_steam.is_symlink()
        assert not (backups_dir / "steam.desktop.symlink").exists()

        # 3. Apply Intel/AMD iGPU mode: replaces symlink with regular file, saves symlink+file backup,
        #    and never mutates Valve's original target file inside ~/.steam/.
        igpu_ev = [ev async for ev in manager.set_steam_hybrid_gpu_job("igpu", dry_run=False)]
        assert any(ev.payload.get("ok") is True for ev in igpu_ev)
        assert not user_steam.is_symlink()
        assert (backups_dir / "steam.desktop.symlink").read_text(encoding="utf-8") == str(
            steam_source
        )
        assert steam_source.read_text(encoding="utf-8") == original_desktop
        updated = user_steam.read_text(encoding="utf-8")
        assert "PrefersNonDefaultGPU=false" in updated
        assert "X-KDE-RunOnDiscreteGpu=false" in updated
        assert "[Desktop Action Store]" in updated

        after_igpu = await manager.inspect_hybrid_gpu_status()
        assert after_igpu.steam_gui_mode == "igpu"
        assert after_igpu.steam_prefers_non_default_gpu is False
        assert after_igpu.steam_kde_discrete_gpu is False
        assert after_igpu.steam_has_backup is True

        # 4. Switch to NVIDIA dGPU mode: flips keys to true without clobbering original backup.
        nv_ev = [ev async for ev in manager.set_steam_hybrid_gpu_job("nvidia", dry_run=False)]
        assert any(ev.payload.get("ok") is True for ev in nv_ev)
        after_nv = await manager.inspect_hybrid_gpu_status()
        assert after_nv.steam_gui_mode == "nvidia"
        assert after_nv.steam_prefers_non_default_gpu is True
        assert (backups_dir / "steam.desktop.symlink").exists()

        # 5. Reset restores exact original symlink and cleans up backup metadata.
        reset_ev = [ev async for ev in manager.reset_steam_hybrid_gpu_job(dry_run=False)]
        assert any(ev.payload.get("restored_via") == "symlink-backup" for ev in reset_ev)
        assert user_steam.is_symlink()
        assert user_steam.resolve() == steam_source.resolve()
        assert not (backups_dir / "steam.desktop.symlink").exists()

    asyncio.run(_run_toggles())

    # 6. CLI & GuiController wiring for steam-gpu subcommand.
    services = CliServices(
        engine=engine,
        apps=AppManager(engine=engine),
        cleaner=SafeCleaner(engine=engine),
        doctor=SystemDoctor(engine=engine),
        gaming=manager,
    )
    assert run_cli(["gaming", "steam-gpu", "igpu", "--dry-run", "--json"], services=services) == 0
    assert json.loads(capsys.readouterr().out)["mode"] == "igpu"

    assert run_cli(["gaming", "steam-gpu", "reset", "--dry-run", "--json"], services=services) == 0
    assert json.loads(capsys.readouterr().out)["action"] == "gaming.reset_steam_gpu_mode"

    gui = GuiController(services=services)
    gui_set = asyncio.run(gui.set_steam_hybrid_gpu("igpu", dry_run=True))
    assert any(ev.payload.get("mode") == "igpu" for ev in gui_set)
    gui_reset = asyncio.run(gui.reset_steam_hybrid_gpu(dry_run=True))
    assert any(ev.payload.get("action") == "gaming.reset_steam_gpu_mode" for ev in gui_reset)


def test_gaming_hybrid_gpu_reset_uses_trash_when_overriding_system_desktop(tmp_path: Path) -> None:
    trashed: list[tuple[str, ...]] = []

    def _handler(argv: tuple[str, ...]) -> CommandResult:
        if argv[0] == "gio":
            trashed.append(argv)
            Path(argv[-1]).unlink(missing_ok=True)
            return CommandResult(0, "", "")
        return CommandResult(0, "", "")

    sys_dir = tmp_path / "sys-apps"
    sys_dir.mkdir(parents=True)
    (sys_dir / "steam.desktop").write_text(
        "[Desktop Entry]\nName=Steam\nExec=/usr/games/steam %U\n",
        encoding="utf-8",
    )
    user_dir = tmp_path / "user-apps"
    user_dir.mkdir(parents=True)

    engine = _make_engine(tmp_path)
    manager = GamingManager(
        engine=engine,
        runner=_FakeRunner(available={"gio"}, handler=_handler),
        user_desktop_dir=user_dir,
        system_desktop_dirs=(sys_dir,),
        backups_dir=tmp_path / "backups",
    )

    async def _run() -> None:
        _ = [ev async for ev in manager.set_steam_hybrid_gpu_job("igpu", dry_run=False)]
        override = user_dir / "steam.desktop"
        assert override.is_file()
        assert "PrefersNonDefaultGPU=false" in override.read_text(encoding="utf-8")

        reset_ev = [ev async for ev in manager.reset_steam_hybrid_gpu_job(dry_run=False)]
        assert any(ev.payload.get("restored_via") == "trash-override" for ev in reset_ev)
        assert not override.exists()

    asyncio.run(_run())
    assert trashed == [("gio", "trash", "--", str(user_dir / "steam.desktop"))]
