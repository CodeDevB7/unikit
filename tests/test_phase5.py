"""Isolated headless unit tests for Phase 5 (GPU, Media/Browser, Lenovo Power, Sandbox)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Sequence
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from unikit.backends._exec import CommandResult
from unikit.backends.audio_mic import (
    CLEAN_MIC_CONF_FILENAME,
    CLEAN_MIC_NODE_NAME,
    LEGACY_CLEAN_MIC_CONF_FILENAME,
    AudioMicBackend,
    AudioMicValidationError,
    render_clean_mic_conf,
)
from unikit.backends.base import ChargingMode, NvidiaDriverFlavor, PerformanceProfile
from unikit.backends.gpu_hw import GpuHardwareBackend, GpuValidationError
from unikit.backends.media_accel import (
    CHROMIUM_FAMILY_VAAPI_FLAGS,
    FIREFOX_USER_JS_START,
    MediaAccelBackend,
    MediaValidationError,
)
from unikit.backends.power_lenovo import (
    IDEAPAD_CONSERVATION_PATH,
    IDEAPAD_RAPID_CHARGE_PATH,
    PLATFORM_PROFILE_CHOICES_PATH,
    PLATFORM_PROFILE_PATH,
    THINKPAD_END_THRESHOLD_PATH,
    THINKPAD_START_THRESHOLD_PATH,
    LenovoPowerBackend,
    PowerBackendError,
    PowerValidationError,
    render_systemd_persistence_unit,
    validate_thinkpad_thresholds,
)
from unikit.core.audit import AuditLogger
from unikit.core.config import UniKitConfig
from unikit.core.dbus_client import DaemonResponse, PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import JobStatus
from unikit.interfaces.cli import CliServices, run_cli
from unikit.interfaces.gui import GuiController
from unikit.modules.apps import AppManager, SandboxPermissionManager, SandboxValidationError
from unikit.modules.cleaner import SafeCleaner
from unikit.modules.gpu import GpuMediaManager
from unikit.modules.power import PowerManager
from unikit.modules.troubleshooter import SystemDoctor


class _FakeRunner:
    def __init__(
        self,
        *,
        binaries: set[str] | None = None,
        handler: Callable[[tuple[str, ...]], CommandResult] | None = None,
    ) -> None:
        self.binaries = (
            binaries
            if binaries is not None
            else {
                "lspci",
                "mokutil",
                "ubuntu-drivers",
                "switcherooctl",
                "vainfo",
                "dpkg-query",
                "flatpak",
                "snap",
                "gio",
                "powerprofilesctl",
            }
        )
        self.handler = handler
        self.calls: list[tuple[str, ...]] = []

    def which(self, binary: str) -> str | None:
        return f"/usr/bin/{binary}" if binary in self.binaries else None

    async def run(
        self,
        argv: Sequence[str],
        *,
        token=None,
        timeout_seconds: float = 30.0,
    ) -> CommandResult:
        key = tuple(argv)
        self.calls.append(key)
        if self.handler is not None:
            return self.handler(key)
        return CommandResult(0, "", "")


def _make_engine(tmp_path: Path) -> tuple[UniKitEngine, AuditLogger]:
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    return UniKitEngine(audit_logger=audit, config=UniKitConfig()), audit


# --- A. Tasks 5.1 & 5.2: GPU Detection, Secure Boot, Offload, Driver Switcher ---


def test_gpu_detection_secure_boot_and_driver_recommendations(tmp_path: Path) -> None:
    lspci_rtx = (
        "00:02.0 VGA compatible controller [0300]: Intel Corporation Iris Xe Graphics\n"
        "\tKernel driver in use: i915\n"
        "01:00.0 3D controller [0302]: NVIDIA Corporation GeForce RTX 4060 Laptop GPU\n"
        "\tKernel driver in use: nvidia\n"
    )
    ubuntu_drivers_out = (
        "driver   : nvidia-driver-550-open - third-party non-free recommended\n"
        "driver   : nvidia-driver-535 - third-party non-free\n"
    )

    def _handler(argv: tuple[str, ...]) -> CommandResult:
        if argv[:2] == ("lspci", "-nnk"):
            return CommandResult(0, lspci_rtx, "")
        if argv[:2] == ("mokutil", "--sb-state"):
            return CommandResult(0, "SecureBoot enabled\n", "")
        if argv[:2] == ("ubuntu-drivers", "devices"):
            return CommandResult(0, ubuntu_drivers_out, "")
        return CommandResult(0, "", "")

    backend = GpuHardwareBackend(
        runner=_FakeRunner(handler=_handler),
        user_desktop_dir=tmp_path / "apps",
        backups_dir=tmp_path / "backups",
        session_type="wayland",
    )
    gpus = asyncio.run(backend.detect_gpus())
    assert [(g.vendor, g.kernel_driver) for g in gpus] == [("intel", "i915"), ("nvidia", "nvidia")]

    sb = asyncio.run(backend.check_secure_boot())
    assert sb.enabled is True
    assert "MOK" in sb.mok_notice

    tools = asyncio.run(backend.detect_offload_tools())
    assert tools.switcheroo_available is True
    assert tools.wayland_session is True

    rec = asyncio.run(backend.inspect_driver_options())
    assert rec.recommended_flavor == NvidiaDriverFlavor.NVIDIA_OPEN
    assert "nvidia-driver-550-open" in rec.ubuntu_drivers_packages
    assert rec.reboot_required is True

    # Legacy Pascal GPU recommends classic proprietary flavor.
    lspci_pascal = (
        "01:00.0 VGA compatible controller [0300]: NVIDIA Corporation GeForce GTX 1060\n"
        "\tKernel driver in use: nouveau\n"
    )
    pascal_backend = GpuHardwareBackend(
        runner=_FakeRunner(
            handler=lambda argv: CommandResult(0, lspci_pascal if argv[0] == "lspci" else "", "")
        ),
        user_desktop_dir=tmp_path / "apps2",
        backups_dir=tmp_path / "backups2",
    )
    pascal_rec = asyncio.run(pascal_backend.inspect_driver_options())
    assert pascal_rec.recommended_flavor == NvidiaDriverFlavor.NVIDIA_PROPRIETARY


def test_gpu_lspci_ignores_following_non_gpu_devices_and_detects_active_nvidia_driver(
    tmp_path: Path,
) -> None:
    # Real-world lspci -nnk layout where non-GPU devices follow GPUs (e.g. intel-spi, nvme).
    lspci_out = (
        "00:02.0 VGA compatible controller [0300]: Intel Corporation Iris Plus Graphics G1\n"
        "\tSubsystem: Lenovo Device [17aa:3fb5]\n"
        "\tKernel driver in use: i915\n"
        "00:1f.5 Serial bus controller [0c80]: Intel SPI controller\n"
        "\tKernel driver in use: intel-spi\n"
        "01:00.0 3D controller [0302]: NVIDIA Corporation GP108M [GeForce MX330]\n"
        "\tSubsystem: Lenovo Device [17aa:3f91]\n"
        "\tKernel driver in use: nvidia\n"
        "02:00.0 Non-Volatile memory controller [0108]: NVMe SSD\n"
        "\tKernel driver in use: nvme\n"
    )
    sys_mods = tmp_path / "sys_module"
    (sys_mods / "nvidia").mkdir(parents=True)
    (sys_mods / "nvidia" / "version").write_text("580.196.07\n", encoding="utf-8")

    def _handler(argv: tuple[str, ...]) -> CommandResult:
        if argv[:2] == ("lspci", "-nnk"):
            return CommandResult(0, lspci_out, "")
        if argv[0] == "dpkg-query":
            return CommandResult(
                0,
                "bash\tinstall ok installed\n"
                "nvidia-driver-580\tinstall ok installed\n",
                "",
            )
        return CommandResult(0, "", "")

    backend = GpuHardwareBackend(
        runner=_FakeRunner(handler=_handler),
        sys_modules_dir=sys_mods,
        user_desktop_dir=tmp_path / "apps",
        backups_dir=tmp_path / "backups",
    )
    gpus = asyncio.run(backend.detect_gpus())
    assert [(g.vendor, g.kernel_driver) for g in gpus] == [
        ("intel", "i915"),
        ("nvidia", "nvidia"),
    ]

    active = asyncio.run(backend.detect_active_nvidia_driver(gpus=gpus))
    assert active.has_nvidia_gpu is True
    assert active.kernel_driver == "nvidia"
    assert active.active_flavor == "nvidia-proprietary"
    assert active.driver_version == "580.196.07"
    assert active.installed_package == "nvidia-driver-580"
    assert "nvidia-driver-580" in active.summary
    assert "580.196.07" in active.summary

    # Open kernel module package reports nvidia-open.
    open_backend = GpuHardwareBackend(
        runner=_FakeRunner(
            handler=lambda argv: (
                CommandResult(0, lspci_out, "")
                if argv[:2] == ("lspci", "-nnk")
                else CommandResult(0, "nvidia-driver-570-open\tinstall ok installed\n", "")
                if argv[0] == "dpkg-query"
                else CommandResult(0, "", "")
            )
        ),
        sys_modules_dir=sys_mods,
        user_desktop_dir=tmp_path / "apps2",
        backups_dir=tmp_path / "backups2",
    )
    active_open = asyncio.run(open_backend.detect_active_nvidia_driver())
    assert active_open.active_flavor == "nvidia-open"
    assert "NVIDIA Open" in active_open.summary


def test_power_profile_parses_power_saver_from_powerprofilesctl(tmp_path: Path) -> None:
    runner = _FakeRunner(
        handler=lambda argv: (
            CommandResult(0, "power-saver\n", "")
            if argv[:2] == ("powerprofilesctl", "get")
            else CommandResult(0, "", "")
        )
    )
    backend = LenovoPowerBackend(sysfs_root=tmp_path, runner=runner)
    status = asyncio.run(backend.read_status())
    assert status.current_profile == PerformanceProfile.LOW_POWER


def test_gpu_per_app_offload_backup_and_reset_and_driver_switch_job(tmp_path: Path) -> None:
    sys_dir = tmp_path / "sys_apps"
    user_dir = tmp_path / "user_apps"
    backups_dir = tmp_path / "backups"
    sys_dir.mkdir()
    user_dir.mkdir()
    (sys_dir / "blender.desktop").write_text(
        "[Desktop Entry]\nName=Blender\nExec=blender %f\n",
        encoding="utf-8",
    )

    runner = _FakeRunner()
    backend = GpuHardwareBackend(
        runner=runner,
        system_desktop_dirs=(sys_dir,),
        user_desktop_dir=user_dir,
        backups_dir=backups_dir,
    )

    with pytest.raises(GpuValidationError):
        asyncio.run(backend.enable_app_offload("../evil.desktop"))

    # Dry run does not write override file.
    dry_res = asyncio.run(backend.enable_app_offload("blender.desktop", dry_run=True))
    assert dry_res.dry_run is True
    assert not (user_dir / "blender.desktop").exists()

    # Apply offload creates local override with PrefersNonDefaultGPU=true and optional NVIDIA env.
    res = asyncio.run(
        backend.enable_app_offload("blender.desktop", use_nvidia_env=True, dry_run=False)
    )
    assert res.applied is True
    content = (user_dir / "blender.desktop").read_text(encoding="utf-8")
    assert "PrefersNonDefaultGPU=true" in content
    assert "__NV_PRIME_RENDER_OFFLOAD=1" in content

    # Reset with no pre-existing backup moves override to Trash via `gio trash --`.
    asyncio.run(backend.reset_app_offload("blender.desktop", dry_run=False))
    assert ("gio", "trash", "--", str(user_dir / "blender.desktop")) in runner.calls

    # Driver switch job delegates to daemon client and includes reboot notice.
    engine, audit = _make_engine(tmp_path)
    daemon_client = AsyncMock(spec=PrivilegedDaemonClient)
    daemon_client.set_gpu_driver.return_value = DaemonResponse(
        ok=True, action="daemon.set_gpu_driver", message="Switched driver."
    )
    manager = GpuMediaManager(engine=engine, gpu_backend=backend, daemon_client=daemon_client)

    async def _switch(dry_run: bool):
        return [ev async for ev in manager.switch_driver_job("nvidia-open", dry_run=dry_run)]

    dry_ev = asyncio.run(_switch(True))
    assert dry_ev[-2].payload["reboot_required"] is True
    daemon_client.set_gpu_driver.assert_not_called()

    real_ev = asyncio.run(_switch(False))
    assert real_ev[-1].status == JobStatus.COMPLETED
    daemon_client.set_gpu_driver.assert_awaited_once()
    assert daemon_client.set_gpu_driver.await_args.args == ("nvidia-open",)
    assert len(audit.read_recent()) == 2


# --- B. Task 5.3: Media & Browser VA-API Acceleration ---


def test_media_accel_status_and_browser_configure_backup_reset(tmp_path: Path) -> None:
    lspci_out = (
        "00:02.0 VGA compatible controller: Intel Corporation Iris Xe Graphics\n"
        "\tKernel driver in use: i915\n"
        "01:00.0 3D controller: NVIDIA Corporation RTX 4050\n"
        "\tKernel driver in use: nvidia\n"
    )

    def _handler(argv: tuple[str, ...]) -> CommandResult:
        if argv[0] == "lspci":
            return CommandResult(0, lspci_out, "")
        if argv[0] == "vainfo":
            return CommandResult(
                0,
                "vainfo: Driver version: Intel iHD driver for Intel(R) Gen Graphics - 26.1.2 ()\n"
                "VAProfileH264High : VAEntrypointVLD\n",
                "",
            )
        if argv[0] == "dpkg-query":
            pkg = argv[-1]
            if pkg in {"obs-studio", "intel-media-va-driver-non-free"}:
                return CommandResult(0, "install ok installed", "")
            return CommandResult(1, "", "no packages found")
        if argv[:2] == ("flatpak", "list"):
            return CommandResult(0, "com.obsproject.Studio\n", "")
        return CommandResult(0, "", "")

    home_dir = tmp_path / "home"
    ff_profile = home_dir / ".mozilla" / "firefox" / "abc.default-release"
    ff_profile.mkdir(parents=True)
    user_js = ff_profile / "user.js"
    user_js.write_text('user_pref("browser.startup.page", 1);\n', encoding="utf-8")

    sys_apps = tmp_path / "sys_apps"
    user_apps = tmp_path / "user_apps"
    backups = tmp_path / "backups"
    sys_apps.mkdir()
    user_apps.mkdir()
    (sys_apps / "google-chrome.desktop").write_text(
        "[Desktop Entry]\nName=Google Chrome\nExec=/usr/bin/google-chrome-stable %U\n",
        encoding="utf-8",
    )

    runner = _FakeRunner(handler=_handler)
    gpu = GpuHardwareBackend(runner=runner, user_desktop_dir=user_apps, backups_dir=backups)
    media = MediaAccelBackend(
        runner=runner,
        gpu_backend=gpu,
        home_dir=home_dir,
        system_desktop_dirs=(sys_apps,),
        user_desktop_dir=user_apps,
        backups_dir=backups,
        user_groups_fn=lambda: {"video"},  # missing "render"
    )

    status = asyncio.run(media.inspect_status())
    assert status.recommended_intel_driver == "intel-media-va-driver-non-free"
    assert status.nvidia_vaapi_recommended is True
    assert status.vainfo_ok is True
    assert status.vaapi_driver_version == "Intel iHD driver for Intel(R) Gen Graphics - 26.1.2"
    assert status.installed_intel_vaapi_packages == ("intel-media-va-driver-non-free",)
    assert status.nvidia_vaapi_installed is False
    assert status.ubuntu_codecs_installed is False
    assert status.missing_groups == ("render",)
    assert status.obs_apt_installed is True
    assert status.obs_flatpak_installed is True
    assert status.obs_flatpak_vaapi_intel_installed is False

    with pytest.raises(MediaValidationError):
        asyncio.run(media.configure_browser("safari"))

    # Firefox configure creates backup & appends marked block; reset restores original user.js.
    ff_res = asyncio.run(media.configure_browser("firefox", dry_run=False))
    assert ff_res.applied is True
    assert FIREFOX_USER_JS_START in user_js.read_text(encoding="utf-8")
    assert (backups / "firefox-user.js.bak").exists()

    asyncio.run(media.reset_browser("firefox", dry_run=False))
    restored = user_js.read_text(encoding="utf-8")
    assert FIREFOX_USER_JS_START not in restored
    assert "browser.startup.page" in restored

    # Chrome configure writes local .desktop override with VA-API flags; reset moves it to Trash.
    chrome_res = asyncio.run(media.configure_browser("google-chrome", dry_run=False))
    assert chrome_res.applied is True
    chrome_desktop = user_apps / "google-chrome.desktop"
    chrome_text = chrome_desktop.read_text(encoding="utf-8")
    for flag in CHROMIUM_FAMILY_VAAPI_FLAGS:
        assert flag in chrome_text

    asyncio.run(media.reset_browser("google-chrome", dry_run=False))
    assert ("gio", "trash", "--", str(chrome_desktop)) in runner.calls


def test_browser_gpu_accel_status_detects_snap_firefox_and_chromium_states(tmp_path: Path) -> None:
    home = tmp_path / "home"
    snap_ff_base = home / "snap" / "firefox" / "common" / ".mozilla" / "firefox"
    snap_ff_prof = snap_ff_base / "xyz123.default"
    snap_ff_prof.mkdir(parents=True)
    (snap_ff_base / "profiles.ini").write_text(
        "[Profile0]\nName=default\nPath=xyz123.default\nDefault=1\n",
        encoding="utf-8",
    )
    sys_apps = tmp_path / "sys_apps"
    sys_apps.mkdir()
    (sys_apps / "google-chrome.desktop").write_text(
        "[Desktop Entry]\nName=Google Chrome\nExec=/usr/bin/google-chrome-stable %U\n",
        encoding="utf-8",
    )
    (sys_apps / "brave-browser.desktop").write_text(
        "[Desktop Entry]\nName=Brave\nExec=/usr/bin/brave-browser --disable-gpu %U\n",
        encoding="utf-8",
    )
    user_apps = tmp_path / "user_apps"
    user_apps.mkdir()

    media = MediaAccelBackend(
        runner=_FakeRunner(binaries=set()),
        home_dir=home,
        system_desktop_dirs=(sys_apps,),
        user_desktop_dir=user_apps,
        backups_dir=tmp_path / "bak",
    )

    # Initial: Snap Firefox = default, Chrome = default, Chromium = not-installed, Brave = disabled.
    initial = {b.browser: b for b in asyncio.run(media.inspect_browsers(vainfo_ok=True))}
    assert initial["firefox"].installed is True
    assert initial["firefox"].packaging == "snap"
    assert initial["firefox"].status == "default"
    assert initial["google-chrome"].status == "default"
    assert initial["chromium"].installed is False
    assert initial["chromium"].status == "not-installed"
    assert initial["brave"].status == "disabled"

    # Configure Snap Firefox and Chrome -> both switch to enabled!
    asyncio.run(media.configure_browser("firefox", dry_run=False))
    asyncio.run(media.configure_browser("google-chrome", dry_run=False))
    after = {b.browser: b for b in asyncio.run(media.inspect_browsers(vainfo_ok=True))}
    assert after["firefox"].status == "enabled"
    assert after["firefox"].vaapi_configured is True
    assert after["google-chrome"].status == "enabled"
    assert after["google-chrome"].vaapi_configured is True
    assert after["google-chrome"].wayland_configured is True

    # Disabled via Firefox pref is detected as disabled.
    (snap_ff_prof / "user.js").write_text(
        'user_pref("gfx.webrender.force-disabled", true);\n',
        encoding="utf-8",
    )
    disabled_ff = {b.browser: b for b in asyncio.run(media.inspect_browsers(vainfo_ok=True))}
    assert disabled_ff["firefox"].status == "disabled"


# --- C. Task 5.4: Lenovo Power & Battery ---


def _write_sysfs(root: Path, rel_path: str, content: str) -> None:
    target = root / rel_path.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def test_lenovo_power_ideapad_thinkpad_and_generic_autodetect(tmp_path: Path) -> None:
    # 1. IdeaPad with conservation active.
    ideapad_root = tmp_path / "ideapad"
    _write_sysfs(ideapad_root, PLATFORM_PROFILE_PATH, "balanced\n")
    _write_sysfs(ideapad_root, PLATFORM_PROFILE_CHOICES_PATH, "low-power balanced performance\n")
    _write_sysfs(ideapad_root, IDEAPAD_CONSERVATION_PATH, "1\n")
    _write_sysfs(ideapad_root, IDEAPAD_RAPID_CHARGE_PATH, "0\n")

    idea = LenovoPowerBackend(sysfs_root=ideapad_root, runner=_FakeRunner(binaries=set()))
    assert asyncio.run(idea.is_supported()) is True
    idea_status = asyncio.run(idea.read_status())
    assert idea_status.vendor_family == "ideapad"
    assert idea_status.battery_controls_supported is True
    assert idea_status.current_profile == PerformanceProfile.BALANCED
    assert idea_status.current_charging_mode == ChargingMode.CONSERVATION
    assert set(idea_status.supported_charging_modes) == {
        ChargingMode.NORMAL,
        ChargingMode.CONSERVATION,
        ChargingMode.RAPID,
    }

    # 2. ThinkPad with custom thresholds.
    tp_root = tmp_path / "thinkpad"
    _write_sysfs(tp_root, THINKPAD_START_THRESHOLD_PATH, "60\n")
    _write_sysfs(tp_root, THINKPAD_END_THRESHOLD_PATH, "80\n")
    tp = LenovoPowerBackend(sysfs_root=tp_root, runner=_FakeRunner(binaries=set()))
    tp_status = asyncio.run(tp.read_status())
    assert tp_status.vendor_family == "thinkpad"
    assert tp_status.thinkpad_thresholds is not None
    assert (tp_status.thinkpad_thresholds.start_percent, tp_status.thinkpad_thresholds.end_percent) == (
        60,
        80,
    )

    with pytest.raises(PowerValidationError):
        validate_thinkpad_thresholds(80, 60)
    with pytest.raises(PowerValidationError):
        validate_thinkpad_thresholds(True, 80)  # type: ignore[arg-type]

    # 3. Generic laptop hides battery controls gracefully and blocks charging mutations.
    generic = LenovoPowerBackend(sysfs_root=tmp_path / "empty", runner=_FakeRunner(binaries=set()))
    assert asyncio.run(generic.is_supported()) is False
    gen_status = asyncio.run(generic.read_status())
    assert gen_status.battery_controls_supported is False
    assert gen_status.supported_charging_modes == ()

    engine, _ = _make_engine(tmp_path)
    gen_mgr = PowerManager(engine=engine, backend=generic)

    async def _try_charge():
        return [ev async for ev in gen_mgr.set_charging_mode_job("conservation", dry_run=True)]

    with pytest.raises(PowerBackendError, match="not supported"):
        asyncio.run(_try_charge())

    # 4. Systemd persistence unit renderer + daemon delegation for IdeaPad.
    unit = render_systemd_persistence_unit(ChargingMode.CONSERVATION)
    assert "conservation_mode" in unit
    assert "rapid_charge" in unit

    daemon_client = AsyncMock(spec=PrivilegedDaemonClient)
    daemon_client.set_power_profile.return_value = DaemonResponse(
        ok=True, action="daemon.set_power_profile", message="Profile updated."
    )
    daemon_client.set_battery_charging_mode.return_value = DaemonResponse(
        ok=True, action="daemon.set_battery_charging_mode", message="Charging updated."
    )
    idea_mgr = PowerManager(engine=engine, backend=idea, daemon_client=daemon_client)

    async def _apply_power():
        evs = [ev async for ev in idea_mgr.set_performance_profile_job("performance", dry_run=False)]
        evs += [
            ev
            async for ev in idea_mgr.set_charging_mode_job("rapid", persist=True, dry_run=False)
        ]
        return evs

    asyncio.run(_apply_power())
    assert daemon_client.set_power_profile.await_args.args == ("performance",)
    assert daemon_client.set_battery_charging_mode.await_args.args == ("rapid",)
    assert daemon_client.set_battery_charging_mode.await_args.kwargs["persist"] is True


# --- D. Task 5.5: Sandbox Permissions ---


def test_sandbox_permissions_flatpak_and_snap(tmp_path: Path) -> None:
    fp_info = "[Context]\nshared=network;\nsockets=wayland;\nfilesystems=home;\n"
    snap_conn = (
        "Interface   Plug             Slot       Notes\n"
        "network     firefox:network  :network   -\n"
        "camera      firefox:camera   -          -\n"
    )

    def _handler(argv: tuple[str, ...]) -> CommandResult:
        if argv[:3] == ("flatpak", "info", "--show-permissions"):
            return CommandResult(0, fp_info, "")
        if argv[:3] == ("flatpak", "override", "--user") and "--show" in argv:
            return CommandResult(0, "[Context]\nfilesystems=!home;\n", "")
        if argv[:2] == ("snap", "connections"):
            return CommandResult(0, snap_conn, "")
        return CommandResult(0, "", "")

    engine, _ = _make_engine(tmp_path)
    runner = _FakeRunner(handler=_handler)
    sandbox = SandboxPermissionManager(engine=engine, runner=runner)

    fp_perms = asyncio.run(sandbox.list_permissions("flatpak", "org.videolan.VLC"))
    by_id = {p.id: p.enabled for p in fp_perms}
    assert by_id["network"] is True
    assert by_id["wayland"] is True
    assert by_id["home-files"] is False  # overridden off via !home

    snap_perms = asyncio.run(sandbox.list_permissions("snap", "firefox"))
    assert {p.id: p.enabled for p in snap_perms} == {"network": True, "camera": False}

    with pytest.raises(SandboxValidationError):
        sandbox.toggle_permission_job("flatpak", "org.videolan.VLC", "shell-exec", enabled=True)

    async def _grant_fp():
        return [
            ev
            async for ev in sandbox.toggle_permission_job(
                "flatpak", "org.videolan.VLC", "gpu", enabled=True, dry_run=False
            )
        ]

    events = asyncio.run(_grant_fp())
    assert events[-1].status == JobStatus.COMPLETED
    assert (
        "flatpak",
        "override",
        "--user",
        "--device=dri",
        "--",
        "org.videolan.VLC",
    ) in runner.calls


# --- E. CLI & GUI Controller Wiring ---


def test_cli_and_gui_controller_phase5_integration(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    engine, _ = _make_engine(tmp_path)
    runner = _FakeRunner(
        handler=lambda argv: CommandResult(
            0,
            (
                "00:02.0 VGA compatible controller: Intel Iris Xe\n\tKernel driver in use: i915\n"
                if argv[0] == "lspci"
                else (
                    "[Context]\nshared=network;\n"
                    if argv[:3] == ("flatpak", "info", "--show-permissions")
                    else ""
                )
            ),
            "",
        )
    )
    sys_apps = tmp_path / "sys_apps"
    sys_apps.mkdir()
    (sys_apps / "blender.desktop").write_text(
        "[Desktop Entry]\nName=Blender\nExec=blender %f\n",
        encoding="utf-8",
    )
    gpu_backend = GpuHardwareBackend(
        runner=runner,
        system_desktop_dirs=(sys_apps,),
        user_desktop_dir=tmp_path / "uapps",
        backups_dir=tmp_path / "bk",
    )
    media_backend = MediaAccelBackend(
        runner=runner,
        gpu_backend=gpu_backend,
        home_dir=tmp_path / "home",
        user_desktop_dir=tmp_path / "uapps",
        backups_dir=tmp_path / "bk",
        user_groups_fn=lambda: {"video", "render"},
    )
    gpu_mgr = GpuMediaManager(engine=engine, gpu_backend=gpu_backend, media_backend=media_backend)
    power_mgr = PowerManager(
        engine=engine,
        backend=LenovoPowerBackend(sysfs_root=tmp_path / "empty", runner=runner),
    )
    sandbox_mgr = SandboxPermissionManager(engine=engine, runner=runner)

    services = CliServices(
        engine=engine,
        apps=AppManager(engine=engine, runner=runner, home_dir=tmp_path / "home"),
        cleaner=SafeCleaner(engine=engine, runner=runner, cache_dir=tmp_path / "cache"),
        doctor=SystemDoctor(engine=engine, runner=runner, lock_paths=()),
        gpu=gpu_mgr,
        power=power_mgr,
        sandbox=sandbox_mgr,
    )

    assert run_cli(["gpu", "status", "--json"], services=services) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    assert run_cli(["gpu", "driver", "nvidia-open", "--dry-run", "--json"], services=services) == 0
    assert json.loads(capsys.readouterr().out)["reboot_required"] is True

    assert run_cli(["power", "status", "--json"], services=services) == 0
    assert json.loads(capsys.readouterr().out)["battery_controls_supported"] is False

    assert run_cli(["power", "profile", "balanced", "--dry-run", "--json"], services=services) == 0
    assert json.loads(capsys.readouterr().out)["dry_run"] is True

    assert (
        run_cli(
            [
                "apps",
                "permissions",
                "flatpak",
                "org.videolan.VLC",
                "--grant",
                "gpu",
                "--dry-run",
                "--json",
            ],
            services=services,
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["dry_run"] is True

    gui = GuiController(services=services)
    assert asyncio.run(gui.load_gpu_media())["media_status"].recommended_intel_driver is not None
    assert asyncio.run(gui.install_media_preset("intel-modern", dry_run=True))[-1].status == JobStatus.COMPLETED
    assert asyncio.run(gui.apply_app_offload("blender.desktop", dry_run=True))[-1].status == JobStatus.COMPLETED
    assert asyncio.run(gui.reset_app_offload("blender.desktop", dry_run=True))[-1].status == JobStatus.COMPLETED
    assert asyncio.run(gui.load_power()).vendor_family == "generic"
    assert len(asyncio.run(gui.list_sandbox_permissions("flatpak", "org.videolan.VLC"))) == 6


# --- F. PipeWire WebRTC Clean Mic DSP (User-Space Audio) ---


def test_audio_mic_backend_render_inspect_enable_and_trash_revert(tmp_path: Path) -> None:
    pci_mic = "alsa_input.pci-0000_00_1f.3.analog-stereo"
    usb_mic = "alsa_input.usb-Generic_USB_Mic-00.mono-fallback"

    # Strict validation rejects shell metacharacters, monitor sources, bad channel, invalid gain.
    with pytest.raises(AudioMicValidationError):
        render_clean_mic_conf("alsa_input.bad;id")
    with pytest.raises(AudioMicValidationError):
        render_clean_mic_conf("alsa_output.pci-0000_00_1f.3.analog-stereo.monitor")
    with pytest.raises(AudioMicValidationError):
        render_clean_mic_conf(pci_mic, channel_mode="stereo")

    fl_conf = render_clean_mic_conf(pci_mic, channel_mode="fl")
    assert "Managed by UniKit" in fl_conf
    assert "libpipewire-module-echo-cancel" in fl_conf
    assert "aec/libspa-aec-webrtc" in fl_conf
    assert "monitor.mode  = true" in fl_conf
    assert "audio.position    = [ FL ]" in fl_conf
    assert "stream.dont-remix = true" in fl_conf
    assert f'target.object     = "{pci_mic}"' in fl_conf

    fr_conf = render_clean_mic_conf(pci_mic, channel_mode="fr")
    assert "audio.position    = [ FR ]" in fr_conf
    assert "stream.dont-remix = true" in fr_conf

    auto_conf = render_clean_mic_conf(pci_mic, channel_mode="auto")
    assert "audio.position    = [ MONO ]" in auto_conf
    assert "stream.dont-remix" not in auto_conf

    conf_dir = tmp_path / "pipewire.conf.d"
    conf_dir.mkdir(parents=True)
    legacy_file = conf_dir / LEGACY_CLEAN_MIC_CONF_FILENAME
    legacy_file.write_text(fl_conf, encoding="utf-8")

    state = {
        "clean_active": False,
        "default_source": pci_mic,
        "raw_volume": 62,
        "post_restart_polls": 0,
        "default_set_attempts": 0,
        "revert_default_attempts": 0,
    }

    def _handler(argv: tuple[str, ...]) -> CommandResult:
        if argv[:3] == ("pactl", "list", "short"):
            rows = []
            # Simulate real WirePlumber race: right after restart, poll #1 lacks ALSA sources.
            if state["post_restart_polls"] == 1:
                state["post_restart_polls"] += 1
                if state["clean_active"]:
                    rows.append(
                        f"39\t{CLEAN_MIC_NODE_NAME}\tPipeWire\tfloat32le 1ch 48000Hz\tRUNNING"
                    )
                return CommandResult(0, "\n".join(rows) + "\n", "")
            rows.extend(
                [
                    f"10\t{usb_mic}\tPipeWire\ts16le 1ch 48000Hz\tSUSPENDED",
                    f"67\t{pci_mic}\tPipeWire\ts32le 2ch 48000Hz\tRUNNING",
                ]
            )
            if state["clean_active"]:
                state["post_restart_polls"] += 1
                rows.append(
                    f"39\t{CLEAN_MIC_NODE_NAME}\tPipeWire\tfloat32le 1ch 48000Hz\tRUNNING"
                )
            return CommandResult(0, "\n".join(rows) + "\n", "")
        if argv[:2] == ("pactl", "get-default-source"):
            return CommandResult(0, state["default_source"] + "\n", "")
        if argv[:2] == ("pactl", "get-source-volume") and argv[2] == pci_mic:
            pct = state["raw_volume"]
            return CommandResult(
                0,
                f"Volume: front-left: 40000 /  {pct}% / -12.00 dB,   "
                f"front-right: 40000 /  {pct}% / -12.00 dB\n",
                "",
            )
        if argv[:2] == ("pactl", "set-source-volume") and argv[2] == pci_mic:
            state["raw_volume"] = int(argv[3].rstrip("%"))
            return CommandResult(0, "", "")
        if argv[0].endswith("systemctl") and "restart" in argv:
            has_conf = (conf_dir / CLEAN_MIC_CONF_FILENAME).is_file() or legacy_file.is_file()
            state["clean_active"] = has_conf
            state["post_restart_polls"] = 1
            return CommandResult(0, "", "")
        if argv[:2] == ("pactl", "set-default-source"):
            if argv[2] == CLEAN_MIC_NODE_NAME:
                state["default_set_attempts"] += 1
                if state["default_set_attempts"] >= 2:
                    state["default_source"] = argv[2]
            else:
                state["revert_default_attempts"] += 1
                if state["revert_default_attempts"] >= 2:
                    state["default_source"] = argv[2]
            return CommandResult(0, "", "")
        if argv[0].endswith("gio") and argv[1:3] == ("trash", "--"):
            Path(argv[3]).unlink(missing_ok=True)
            return CommandResult(0, "", "")
        return CommandResult(0, "", "")

    runner = _FakeRunner(
        binaries={"pactl", "systemctl", "gio"},
        handler=_handler,
    )
    backend = AudioMicBackend(
        runner=runner,
        config_dir=conf_dir,
        settle_attempts=4,
        settle_interval=0.0,
    )

    initial = asyncio.run(backend.inspect_status())
    assert initial.pactl_available is True
    assert initial.recommended_source == pci_mic
    assert initial.config_present is True
    assert initial.active is False

    with pytest.raises(AudioMicValidationError):
        asyncio.run(backend.enable_clean_mic(hw_gain_percent=5, dry_run=True))

    # Dry-run previews without modifying files.
    dry = asyncio.run(backend.enable_clean_mic(channel_mode="fl", hw_gain_percent=28, dry_run=True))
    assert dry["dry_run"] is True
    assert not (conf_dir / CLEAN_MIC_CONF_FILENAME).exists()
    assert legacy_file.exists()

    # Live enable snapshots pre-DSP raw volume (62%), trashes legacy, writes conf, sets 28%.
    applied = asyncio.run(
        backend.enable_clean_mic(channel_mode="fr", hw_gain_percent=28, dry_run=False)
    )
    assert applied["ok"] is True
    assert applied["node_active"] is True
    assert applied["is_default_source"] is True
    assert state["default_set_attempts"] == 2
    assert state["raw_volume"] == 28
    assert not legacy_file.exists()
    managed = conf_dir / CLEAN_MIC_CONF_FILENAME
    assert managed.name == "10-unikit-clean-mic.conf"
    assert managed.is_file()
    managed_text = managed.read_text(encoding="utf-8")
    assert "audio.position    = [ FR ]" in managed_text
    assert "# unikit.prev_hw_gain = 62" in managed_text
    assert ("/usr/bin/gio", "trash", "--", str(legacy_file)) in runner.calls
    assert ("pactl", "set-source-volume", pci_mic, "28%") in runner.calls
    assert ("pactl", "set-default-source", CLEAN_MIC_NODE_NAME) in runner.calls
    assert ("pactl", "set-source-volume", CLEAN_MIC_NODE_NAME, "100%") in runner.calls

    after = asyncio.run(backend.inspect_status())
    assert after.active is True
    assert after.is_default_source is True
    assert after.configured_channel == "fr"

    # Live disable moves managed conf to Trash, restarts PipeWire, waits for ALSA mic,
    # explicitly restores default hardware mic (with retry) AND restores pre-DSP 62% gain!
    reverted = asyncio.run(backend.disable_clean_mic(dry_run=False))
    assert reverted["ok"] is True
    assert reverted["default_restored"] is True
    assert reverted["restored_source"] == pci_mic
    assert reverted["restored_hw_gain"] == 62
    assert reverted["node_still_active"] is False
    assert state["raw_volume"] == 62
    assert state["default_source"] == pci_mic
    assert state["revert_default_attempts"] == 2
    assert not managed.exists()
    assert ("/usr/bin/gio", "trash", "--", str(managed)) in runner.calls
    assert ("pactl", "set-source-volume", pci_mic, "62%") in runner.calls
    assert ("pactl", "set-default-source", pci_mic) in runner.calls
    final = asyncio.run(backend.inspect_status())
    assert final.active is False
    assert final.config_present is False

    # Stale node in memory (config already gone, but clean_mic_source still loaded) reverts cleanly.
    state["clean_active"] = True
    state["default_source"] = CLEAN_MIC_NODE_NAME
    state["raw_volume"] = 28
    stale_reverted = asyncio.run(backend.disable_clean_mic(dry_run=False))
    assert stale_reverted["ok"] is True
    assert stale_reverted["node_still_active"] is False
    assert stale_reverted["restored_hw_gain"] == 50
    assert state["raw_volume"] == 50
    assert state["default_source"] == pci_mic


def test_cli_and_gui_controller_clean_mic_dsp(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pci_mic = "alsa_input.pci-0000_00_1f.3.analog-stereo"
    engine, _ = _make_engine(tmp_path)
    runner = _FakeRunner(
        binaries={"lspci", "pactl", "systemctl", "gio"},
        handler=lambda argv: CommandResult(
            0,
            (
                f"67\t{pci_mic}\tPipeWire\ts32le 2ch 48000Hz\tRUNNING\n"
                if argv[:3] == ("pactl", "list", "short")
                else (pci_mic + "\n" if argv[:2] == ("pactl", "get-default-source") else "")
            ),
            "",
        ),
    )
    gpu_backend = GpuHardwareBackend(
        runner=runner,
        user_desktop_dir=tmp_path / "uapps",
        backups_dir=tmp_path / "bk",
    )
    media_backend = MediaAccelBackend(
        runner=runner,
        gpu_backend=gpu_backend,
        home_dir=tmp_path / "home",
        user_desktop_dir=tmp_path / "uapps",
        backups_dir=tmp_path / "bk",
        user_groups_fn=lambda: {"video", "render"},
    )
    audio_backend = AudioMicBackend(
        runner=runner,
        config_dir=tmp_path / "pipewire.conf.d",
        settle_attempts=1,
        settle_interval=0.0,
    )
    gpu_mgr = GpuMediaManager(
        engine=engine,
        gpu_backend=gpu_backend,
        media_backend=media_backend,
        audio_backend=audio_backend,
    )
    services = CliServices(
        engine=engine,
        apps=AppManager(engine=engine, runner=runner, home_dir=tmp_path / "home"),
        cleaner=SafeCleaner(engine=engine, runner=runner, cache_dir=tmp_path / "cache"),
        doctor=SystemDoctor(engine=engine, runner=runner, lock_paths=()),
        gpu=gpu_mgr,
    )

    assert run_cli(["gpu", "mic", "status", "--json"], services=services) == 0
    mic_status = json.loads(capsys.readouterr().out)
    assert mic_status["recommended_source"] == pci_mic
    assert mic_status["active"] is False

    assert (
        run_cli(
            ["gpu", "mic", "enable", "--channel", "fl", "--hw-gain", "28", "--dry-run", "--json"],
            services=services,
        )
        == 0
    )
    enable_out = json.loads(capsys.readouterr().out)
    assert enable_out["dry_run"] is True
    assert enable_out["source_name"] == pci_mic

    assert run_cli(["gpu", "mic", "disable", "--dry-run", "--json"], services=services) == 0
    assert json.loads(capsys.readouterr().out)["dry_run"] is True

    gui = GuiController(services=services)
    overview = asyncio.run(gui.load_gpu_media())
    assert overview["mic_status"].recommended_source == pci_mic
    assert (
        asyncio.run(gui.enable_clean_mic(channel_mode="fl", hw_gain_percent=28, dry_run=True))[
            -1
        ].status
        == JobStatus.COMPLETED
    )
    assert asyncio.run(gui.disable_clean_mic(dry_run=True))[-1].status == JobStatus.COMPLETED
