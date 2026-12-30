"""Isolated headless unit tests for Phase 5.5 integrations/DNS and Phase 6 packaging/CI."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Callable, Sequence
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from unikit.backends._exec import CommandResult
from unikit.backends.network_dns import (
    DnsValidationError,
    NetworkDnsBackend,
    render_custom_resolved_dropin,
    render_resolved_dropin,
)
from unikit.core.audit import AuditLogger
from unikit.core.config import UniKitConfig
from unikit.core.dbus_client import DaemonResponse, PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import JobStatus
from unikit.interfaces.cli import CliServices, run_cli
from unikit.interfaces.gui import SIDEBAR_PAGES, GuiController
from unikit.modules.apps import AppManager
from unikit.modules.cleaner import SafeCleaner
from unikit.modules.integrations import (
    DnsManager,
    ProtonVpnManager,
    ProtonVpnValidationError,
    WaydroidError,
    WaydroidManager,
    WaydroidValidationError,
    ZeroTierManager,
    ZeroTierValidationError,
)
from unikit.modules.troubleshooter import SystemDoctor

REPO_ROOT = Path(__file__).resolve().parents[1]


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
            else {"resolvectl", "waydroid", "ufw", "zerotier-cli", "protonvpn-app", "nmcli"}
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


# --- A. Task 5.6: Global Private DNS (DoT) ---


def test_dns_status_custom_validation_and_daemon_delegation(tmp_path: Path) -> None:
    dropin = tmp_path / "99-unikit-dns.conf"
    dropin.write_text(render_resolved_dropin("cloudflare"), encoding="utf-8")

    resolvectl_out = (
        "Global\n"
        "Link 2 (wlp0s20f3)\n"
        "Link 7 (wg0-proton)\n"
        "Link 9 (tun0)\n"
    )
    runner = _FakeRunner(
        handler=lambda argv: CommandResult(0, resolvectl_out if argv[0] == "resolvectl" else "", "")
    )
    backend = NetworkDnsBackend(dropin_path=dropin, runner=runner)
    status = asyncio.run(backend.inspect_status())
    assert status.dropin_exists is True
    assert status.active_preset == "cloudflare"
    assert status.dot_mode == "yes"
    assert status.vpn_links_detected == ("wg0-proton", "tun0")
    assert "VPN per-link DNS preserved" in status.summary

    custom_conf = render_custom_resolved_dropin(["9.9.9.9#dns.quad9.net"], dot_mode="yes")
    assert "DNS=9.9.9.9#dns.quad9.net" in custom_conf
    with pytest.raises(DnsValidationError):
        render_custom_resolved_dropin(["1.1.1.1\nExec=/bin/sh"], dot_mode="yes")
    with pytest.raises(DnsValidationError):
        render_custom_resolved_dropin(["1.1.1.1"], dot_mode="invalid")

    engine, audit = _make_engine(tmp_path)
    daemon_client = AsyncMock(spec=PrivilegedDaemonClient)
    daemon_client.apply_global_dns.return_value = DaemonResponse(
        ok=True, action="daemon.apply_global_dns", message="DNS applied."
    )
    daemon_client.run_system_repair.return_value = DaemonResponse(
        ok=True, action="daemon.run_system_repair", message="Cache flushed."
    )
    manager = DnsManager(engine=engine, backend=backend, daemon_client=daemon_client)

    with pytest.raises(DnsValidationError):
        manager.apply_preset_job("evil-dns")

    async def _run():
        dry = [ev async for ev in manager.apply_preset_job("quad9", dry_run=True)]
        real = [ev async for ev in manager.apply_preset_job("automatic", dry_run=False)]
        flushed = [ev async for ev in manager.flush_cache_job(dry_run=False)]
        return dry, real, flushed

    dry, real, flushed = asyncio.run(_run())
    assert dry[-1].status == JobStatus.COMPLETED
    assert real[-1].status == JobStatus.COMPLETED
    assert flushed[-1].status == JobStatus.COMPLETED
    assert daemon_client.apply_global_dns.await_args.args == ("automatic",)
    assert daemon_client.run_system_repair.await_args.args == ("flush-dns-cache",)
    assert len(audit.read_recent()) == 3


# --- B. Task 5.7: Waydroid Control ---


def test_waydroid_status_wayland_guard_apk_and_ufw_fix(tmp_path: Path) -> None:
    def _handler(argv: tuple[str, ...]) -> CommandResult:
        if argv == ("waydroid", "status"):
            return CommandResult(0, "Session:\tRUNNING\nContainer:\tRUNNING\n", "")
        if argv[:3] == ("waydroid", "prop", "get"):
            return CommandResult(0, "true\n", "")
        return CommandResult(0, "", "")

    engine, _ = _make_engine(tmp_path)
    runner = _FakeRunner(handler=_handler)
    daemon_client = AsyncMock(spec=PrivilegedDaemonClient)
    daemon_client.run_system_repair.return_value = DaemonResponse(
        ok=True, action="daemon.run_system_repair", message="UFW rule applied."
    )

    spawned: list[tuple[str, ...]] = []
    wd = WaydroidManager(
        engine=engine,
        runner=runner,
        daemon_client=daemon_client,
        session_type="wayland",
        spawn_fn=lambda argv: spawned.append(tuple(argv)),
        start_poll_interval=0.0,
        start_poll_attempts=2,
    )
    status = asyncio.run(wd.get_status())
    assert status.installed is True
    assert status.wayland_session is True
    assert status.session_status == "RUNNING"
    assert status.multi_window_enabled is True
    assert status.ufw_installed is True

    # When Waydroid session is STOPPED, get_status skips `waydroid prop get`.
    stopped_runner = _FakeRunner(
        handler=lambda argv: (
            CommandResult(0, "Session:\tSTOPPED\nVendor type:\tMAINLINE\n", "")
            if argv == ("waydroid", "status")
            else CommandResult(0, "", "")
        )
    )
    stopped_wd = WaydroidManager(
        engine=engine,
        runner=stopped_runner,
        session_type="wayland",
        spawn_fn=lambda argv: spawned.append(tuple(argv)),
        start_poll_interval=0.0,
        start_poll_attempts=1,
    )
    stopped_st = asyncio.run(stopped_wd.get_status())
    assert stopped_st.session_status == "STOPPED"
    assert not any(call[:3] == ("waydroid", "prop", "get") for call in stopped_runner.calls)

    # Rejects starting Waydroid on X11 session.
    x11_wd = WaydroidManager(engine=engine, runner=runner, session_type="x11")

    async def _start_x11():
        return [ev async for ev in x11_wd.control_session_job("start", dry_run=False)]

    with pytest.raises(WaydroidError, match="Wayland"):
        asyncio.run(_start_x11())

    with pytest.raises(WaydroidValidationError):
        wd.control_session_job("reboot-host")
    with pytest.raises(WaydroidValidationError):
        wd.install_apk_job(tmp_path / "script.sh")

    apk_file = tmp_path / "sample.apk"
    apk_file.write_bytes(b"PK\x03\x04")

    async def _run_wd():
        # Already-running start does not spawn a duplicate foreground session.
        already = [ev async for ev in wd.control_session_job("start", dry_run=False)]
        assert any(ev.payload.get("already_running") is True for ev in already)
        assert spawned == []

        # Restart stops, then spawns `waydroid session start` detached (never blocks runner.run!).
        _ = [ev async for ev in wd.control_session_job("restart", dry_run=False)]
        _ = [ev async for ev in wd.show_full_ui_job(dry_run=False)]
        _ = [ev async for ev in wd.set_multi_window_job(False, dry_run=False)]
        _ = [ev async for ev in wd.install_apk_job(apk_file, dry_run=False)]
        _ = [ev async for ev in wd.fix_network_ufw_job(dry_run=False)]

    asyncio.run(_run_wd())
    assert ("waydroid", "session", "stop") in runner.calls
    assert ("waydroid", "session", "start") not in runner.calls
    assert ("waydroid", "session", "start") in spawned
    assert ("waydroid", "show-full-ui") in spawned
    assert ("waydroid", "prop", "set", "persist.waydroid.multi_windows", "false") in runner.calls
    assert ("waydroid", "app", "install", str(apk_file.resolve())) in runner.calls
    assert daemon_client.run_system_repair.await_args.args == ("waydroid-ufw",)

    # Verify CPU vendor auto-recommendation, local waydroid.cfg ARM detection, and setup/ARM jobs.
    wd_root = tmp_path / "wd-state"
    (wd_root / "images").mkdir(parents=True)
    (wd_root / "images" / "system.img").write_bytes(b"IMG")
    (wd_root / "waydroid.cfg").write_text(
        "[waydroid]\nmount_overlays = True\n"
        "system_ota = https://ota.waydro.id/system/lineage/waydroid_x86_64/GAPPS.json\n"
        "[properties]\n"
        "ro.product.cpu.abilist = x86_64,x86,arm64-v8a,armeabi-v7a,armeabi\n"
        "ro.dalvik.vm.native.bridge = libndk_translation.so\n",
        encoding="utf-8",
    )
    amd_cpu = tmp_path / "cpuinfo_amd"
    amd_cpu.write_text("vendor_id\t: AuthenticAMD\n", encoding="utf-8")
    intel_cpu = tmp_path / "cpuinfo_intel"
    intel_cpu.write_text("vendor_id\t: GenuineIntel\n", encoding="utf-8")

    wd_amd = WaydroidManager(
        engine=engine,
        runner=runner,
        daemon_client=daemon_client,
        session_type="wayland",
        waydroid_root=wd_root,
        cpuinfo_path=amd_cpu,
    )
    st_amd = asyncio.run(wd_amd.get_status())
    assert st_amd.initialized is True
    assert st_amd.image_variant == "GAPPS"
    assert st_amd.arm_translation == "libndk"
    assert "arm64-v8a" in st_amd.abi_list
    assert st_amd.cpu_vendor == "amd" and st_amd.recommended_arm_layer == "libndk"

    wd_intel = WaydroidManager(
        engine=engine,
        runner=runner,
        daemon_client=daemon_client,
        session_type="wayland",
        waydroid_root=wd_root,
        cpuinfo_path=intel_cpu,
    )
    st_intel = asyncio.run(wd_intel.get_status())
    assert st_intel.cpu_vendor == "intel" and st_intel.recommended_arm_layer == "libhoudini"

    with pytest.raises(WaydroidValidationError):
        wd_intel.setup_waydroid_job("invalid-variant")
    with pytest.raises(WaydroidValidationError):
        wd_intel.install_arm_translation_job("invalid-layer")

    async def _run_setup_and_arm():
        s_evs = [ev async for ev in wd_intel.setup_waydroid_job("gapps", dry_run=False)]
        a_evs = [ev async for ev in wd_intel.install_arm_translation_job("libhoudini", dry_run=False)]
        r_evs = [ev async for ev in wd_intel.remove_arm_translation_job(dry_run=False)]
        assert s_evs[-1].status == JobStatus.COMPLETED
        assert a_evs[-1].status == JobStatus.COMPLETED
        assert r_evs[-1].status == JobStatus.COMPLETED

    asyncio.run(_run_setup_and_arm())
    daemon_actions = [c.args[0] for c in daemon_client.run_system_repair.await_args_list]
    assert "setup-waydroid-gapps" in daemon_actions
    assert "waydroid-install-libhoudini" in daemon_actions
    assert "waydroid-remove-arm-translation" in daemon_actions


# --- C. Task 5.8: ZeroTier & Proton VPN ---


def test_zerotier_aliases_validation_and_network_listing(tmp_path: Path) -> None:
    net_json = json.dumps(
        [
            {
                "id": "8056c2e21c000001",
                "name": "earth",
                "status": "OK",
                "assignedAddresses": ["10.147.20.42/24"],
                "allowDefault": False,
                "allowDNS": True,
                "allowManaged": True,
            }
        ]
    )
    engine, _ = _make_engine(tmp_path)
    runner = _FakeRunner(handler=lambda _argv: CommandResult(0, net_json, ""))
    zt = ZeroTierManager(
        engine=engine,
        runner=runner,
        aliases_path=tmp_path / "zerotier_aliases.json",
    )

    with pytest.raises(ZeroTierValidationError):
        zt.set_alias("not-hex!", "Office")
    with pytest.raises(ZeroTierValidationError):
        zt.set_network_setting_job("8056c2e21c000001", "allowShell", True)

    zt.set_alias("8056C2E21C000001", "Home Lab")
    networks = asyncio.run(zt.list_networks())
    assert len(networks) == 1
    assert networks[0].alias == "Home Lab"
    assert networks[0].assigned_ips == ("10.147.20.42/24",)
    assert networks[0].allow_dns is True

    async def _dry_ops():
        e1 = [ev async for ev in zt.join_network_job("8056c2e21c000001", dry_run=True)]
        e2 = [ev async for ev in zt.leave_network_job("8056c2e21c000001", dry_run=True)]
        e3 = [
            ev
            async for ev in zt.set_network_setting_job(
                "8056c2e21c000001", "allowDefault", True, dry_run=True
            )
        ]
        return e1, e2, e3

    e1, e2, e3 = asyncio.run(_dry_ops())
    assert e1[-1].status == e2[-1].status == e3[-1].status == JobStatus.COMPLETED


def test_protonvpn_status_wireguard_import_hides_private_key_and_fixes_killswitch(
    tmp_path: Path,
) -> None:
    nmcli_out = (
        "Proton-NL:wireguard:activated\n"
        "pvpn-killswitch:dummy:activated\n"
        "HomeWiFi:802-11-wireless:activated\n"
    )
    engine, audit = _make_engine(tmp_path)
    runner = _FakeRunner(
        handler=lambda argv: CommandResult(0, nmcli_out if argv[0] == "nmcli" else "", "")
    )
    daemon_client = AsyncMock(spec=PrivilegedDaemonClient)
    daemon_client.run_system_repair.return_value = DaemonResponse(
        ok=True, action="daemon.run_system_repair", message="Kill switch cleaned."
    )
    pv = ProtonVpnManager(engine=engine, runner=runner, daemon_client=daemon_client)

    status = asyncio.run(pv.get_status())
    assert status.official_app_installed is True
    assert status.wireguard_connections == ("Proton-NL",)
    assert status.killswitch_interfaces == ("pvpn-killswitch",)

    wg_conf = tmp_path / "proton-sg.conf"
    wg_conf.write_text(
        "[Interface]\nPrivateKey = SUPER_SECRET_KEY_VALUE\nAddress = 10.2.0.2/32\n\n"
        "[Peer]\nPublicKey = PUBKEY\nEndpoint = 1.2.3.4:51820\n",
        encoding="utf-8",
    )

    with pytest.raises(ProtonVpnValidationError):
        pv.import_wireguard_job(tmp_path / "notes.txt")

    async def _run():
        ev_imp = [ev async for ev in pv.import_wireguard_job(wg_conf, dry_run=False)]
        ev_fix = [ev async for ev in pv.fix_killswitch_job(dry_run=False)]
        return ev_imp, ev_fix

    ev_imp, ev_fix = asyncio.run(_run())
    assert ev_imp[-1].status == ev_fix[-1].status == JobStatus.COMPLETED
    assert (
        "nmcli",
        "connection",
        "import",
        "type",
        "wireguard",
        "file",
        str(wg_conf.resolve()),
    ) in runner.calls
    assert daemon_client.run_system_repair.await_args.args == ("protonvpn-killswitch-fix",)

    # Ensure PrivateKey never leaks into audit log or event payloads.
    audit_text = audit.log_path.read_text(encoding="utf-8")
    assert "SUPER_SECRET_KEY_VALUE" not in audit_text
    assert "SUPER_SECRET_KEY_VALUE" not in str(ev_imp)


# --- D. CLI & GUI Controller Final Wiring ---


def test_cli_and_gui_controller_phase5_5_and_all_sidebar_pages_live(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert all(page.available for page in SIDEBAR_PAGES)

    engine, _ = _make_engine(tmp_path)
    runner = _FakeRunner(
        handler=lambda argv: CommandResult(
            0,
            "[]" if argv[:2] == ("zerotier-cli", "-j") else "",
            "",
        )
    )
    dns_mgr = DnsManager(
        engine=engine,
        backend=NetworkDnsBackend(dropin_path=tmp_path / "missing.conf", runner=runner),
    )
    wd_mgr = WaydroidManager(
        engine=engine,
        runner=runner,
        session_type="wayland",
        waydroid_root=tmp_path / "waydroid",
        dri_by_path_dir=tmp_path / "dri-by-path",
    )
    zt_mgr = ZeroTierManager(engine=engine, runner=runner, aliases_path=tmp_path / "zt.json")
    pv_mgr = ProtonVpnManager(engine=engine, runner=runner)

    services = CliServices(
        engine=engine,
        apps=AppManager(engine=engine, runner=runner, home_dir=tmp_path),
        cleaner=SafeCleaner(engine=engine, runner=runner, cache_dir=tmp_path),
        doctor=SystemDoctor(engine=engine, runner=runner, lock_paths=()),
        dns=dns_mgr,
        waydroid=wd_mgr,
        zerotier=zt_mgr,
        protonvpn=pv_mgr,
    )

    assert run_cli(["dns", "status", "--json"], services=services) == 0
    assert json.loads(capsys.readouterr().out)["active_preset"] == "automatic"

    assert run_cli(["dns", "set", "cloudflare", "--dry-run", "--json"], services=services) == 0
    assert json.loads(capsys.readouterr().out)["dry_run"] is True

    assert (
        run_cli(["integrations", "waydroid", "status", "--json"], services=services) == 0
    )
    wd_json = json.loads(capsys.readouterr().out)
    assert wd_json["installed"] is True
    assert wd_json["gpu_mode"] == "auto"

    assert (
        run_cli(
            ["integrations", "waydroid", "gpu", "igpu", "--dry-run", "--json"],
            services=services,
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["mode"] == "igpu"

    assert (
        run_cli(["integrations", "zerotier", "list", "--json"], services=services) == 0
    )
    assert json.loads(capsys.readouterr().out)["networks"] == []

    assert (
        run_cli(["integrations", "protonvpn", "fix-killswitch", "--dry-run", "--json"], services=services)
        == 0
    )
    assert json.loads(capsys.readouterr().out)["dry_run"] is True

    gui = GuiController(services=services)
    assert asyncio.run(gui.load_dns_status()).active_preset == "automatic"
    assert asyncio.run(gui.load_waydroid_status()).wayland_session is True
    assert asyncio.run(gui.load_protonvpn_status()).official_app_installed is True
    assert any(
        ev.payload.get("mode") == "igpu" and ev.payload.get("dry_run") is True
        for ev in asyncio.run(gui.set_waydroid_gpu_mode("igpu", dry_run=True))
    )

    fake_apk = tmp_path / "sample.apk"
    fake_apk.write_bytes(b"PK\x03\x04")
    assert any(
        ev.payload.get("multi_window") is True
        for ev in asyncio.run(gui.set_waydroid_multi_window(True, dry_run=True))
    )
    assert any(
        ev.payload.get("dry_run") is True
        for ev in asyncio.run(gui.install_waydroid_apk(fake_apk, dry_run=True))
    )
    assert any(
        ev.payload.get("network_id") == "8056c2e21c000001"
        for ev in asyncio.run(
            gui.join_zerotier_network("8056c2e21c000001", alias="Lab", dry_run=True)
        )
    )
    assert any(
        ev.payload.get("dry_run") is True
        for ev in asyncio.run(gui.leave_zerotier_network("8056c2e21c000001", dry_run=True))
    )
    assert any(
        ev.payload.get("setting") == "allowDNS"
        for ev in asyncio.run(
            gui.set_zerotier_setting("8056c2e21c000001", "allowDNS", enabled=True, dry_run=True)
        )
    )

    bundle_file = tmp_path / "bundle.json"
    asyncio.run(gui.export_backup(bundle_file, dry_run=False))
    inspected = asyncio.run(gui.inspect_backup(bundle_file))
    assert inspected.schema_version == 1
    assert any(
        ev.payload.get("dry_run") is True
        for ev in asyncio.run(gui.preview_restore_backup(bundle_file, dry_run=True))
    )


def test_waydroid_gpu_detection_and_status_hybrid_and_nvidia_only(tmp_path: Path) -> None:
    """Verify Waydroid GPU classification across hybrid Intel+NVIDIA and NVIDIA-only setups."""
    from unikit.modules.integrations.waydroid import (
        WaydroidValidationError,
        classify_waydroid_gpus,
        recommend_waydroid_gpu_mode,
    )

    dri_dir = tmp_path / "dri-by-path"
    dri_dir.mkdir()
    (dri_dir / "pci-0000:00:02.0-render").symlink_to("../renderD128")
    (dri_dir / "pci-0000:01:00.0-render").symlink_to("../renderD129")

    lspci_hybrid = (
        "0000:00:02.0 VGA compatible controller [0300]: "
        "Intel Corporation Iris Plus Graphics G1 (Ice Lake) [8086:8a56] (rev 07)\n"
        "\tKernel driver in use: i915\n"
        "0000:01:00.0 3D controller [0302]: "
        "NVIDIA Corporation GP108M [GeForce MX330] [10de:1d16] (rev a1)\n"
        "\tKernel driver in use: nvidia\n"
    )
    gpus = classify_waydroid_gpus(lspci_hybrid, dri_by_path_dir=dri_dir)
    assert len(gpus) == 2
    assert gpus[0].role == "igpu" and gpus[0].render_node == "/dev/dri/renderD128"
    assert gpus[0].waydroid_hw_supported is True
    assert gpus[1].role == "dgpu" and gpus[1].render_node == "/dev/dri/renderD129"
    assert gpus[1].waydroid_hw_supported is False
    assert recommend_waydroid_gpu_mode(gpus) == "igpu"

    # NVIDIA-only desktop recommends software rendering (SwiftShader).
    dri_nv = tmp_path / "dri-nv"
    dri_nv.mkdir()
    (dri_nv / "pci-0000:01:00.0-render").symlink_to("../renderD128")
    nv_only = classify_waydroid_gpus(
        "0000:01:00.0 VGA compatible controller [0300]: NVIDIA GeForce RTX 4070 [10de:2786]\n"
        "\tKernel driver in use: nvidia\n",
        dri_by_path_dir=dri_nv,
    )
    assert len(nv_only) == 1 and nv_only[0].waydroid_hw_supported is False
    assert recommend_waydroid_gpu_mode(nv_only) == "software"

    # WaydroidManager.get_status reads drm_device and classifies active gpu_mode accurately.
    wd_root = tmp_path / "wd"
    (wd_root / "images").mkdir(parents=True)
    (wd_root / "images" / "system.img").write_bytes(b"IMG")
    (wd_root / "waydroid.cfg").write_text(
        "[waydroid]\ndrm_device = /dev/dri/renderD128\nmount_overlays = True\n",
        encoding="utf-8",
    )
    engine, _ = _make_engine(tmp_path)
    runner = _FakeRunner(
        binaries={"waydroid", "lspci", "ufw"},
        handler=lambda argv: CommandResult(
            0,
            lspci_hybrid if argv[0].endswith("lspci") else "Session:\tSTOPPED\nContainer:\tSTOPPED\n",
            "",
        ),
    )
    mgr = WaydroidManager(
        engine=engine,
        runner=runner,
        session_type="wayland",
        waydroid_root=wd_root,
        dri_by_path_dir=dri_dir,
    )
    st = asyncio.run(mgr.get_status())
    assert st.drm_device == "/dev/dri/renderD128"
    assert st.gpu_mode == "igpu"
    assert st.recommended_gpu_mode == "igpu"
    assert len(st.available_gpus) == 2

    with pytest.raises(WaydroidValidationError):
        mgr.set_gpu_mode_job("invalid-gpu", dry_run=True)


def test_waydroid_storage_inspect_open_and_grant_cli(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify Waydroid internal storage inspection, open-storage spawn, and grant-storage dry-run."""
    fake_home = tmp_path / "vmuser"
    storage_dir = fake_home / ".local" / "share" / "waydroid" / "data" / "media" / "0"
    storage_dir.mkdir(parents=True)

    spawned: list[list[str]] = []
    engine, _ = _make_engine(tmp_path)
    runner = _FakeRunner(binaries={"waydroid", "xdg-open", "ufw"})
    wd_mgr = WaydroidManager(
        engine=engine,
        runner=runner,
        session_type="wayland",
        home_dir=fake_home,
        spawn_fn=lambda argv: spawned.append(list(argv)),
    )
    info = wd_mgr.inspect_storage_access()
    assert info["state"] == "accessible"
    assert info["accessible"] is True

    services = CliServices(
        engine=engine,
        apps=AppManager(engine=engine, runner=runner, home_dir=fake_home),
        cleaner=SafeCleaner(engine=engine, runner=runner, cache_dir=tmp_path),
        doctor=SystemDoctor(engine=engine, runner=runner, lock_paths=()),
        waydroid=wd_mgr,
    )
    assert run_cli(["integrations", "waydroid", "open-storage", "--json"], services=services) == 0
    assert json.loads(capsys.readouterr().out)["path"] == str(storage_dir)
    assert spawned == [["/usr/bin/xdg-open", str(storage_dir)]]

    assert (
        run_cli(
            ["integrations", "waydroid", "grant-storage", "--dry-run", "--json"],
            services=services,
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["dry_run"] is True


def test_auto_backup_defaults_off_and_snapshot_configured_detection(tmp_path: Path) -> None:
    """Auto-backup defaults OFF and snapshot readiness requires real host config files."""
    from unikit.modules.backup import BackupManager

    assert UniKitConfig().auto_backup_before_major_ops is False

    engine, _ = _make_engine(tmp_path)
    ts_cfg = tmp_path / "timeshift.json"
    sn_cfg = tmp_path / "snapper-root"
    runner = _FakeRunner(
        binaries={"findmnt", "timeshift", "snapper"},
        handler=lambda argv: (
            CommandResult(0, "ext4 rw\n", "") if argv[0] == "findmnt" else CommandResult(0, "", "")
        ),
    )
    mgr = BackupManager(
        engine=engine,
        runner=runner,
        timeshift_config_path=ts_cfg,
        snapper_root_config_path=sn_cfg,
    )

    # 1. Installed binaries without config files -> NOT configured.
    st_unconf = asyncio.run(mgr.inspect_snapshot_readiness())
    assert st_unconf.timeshift_installed is True
    assert st_unconf.timeshift_configured is False
    assert st_unconf.snapper_configured is False
    assert st_unconf.any_snapshot_configured is False

    # 2. Empty backup_device_uuid in timeshift.json -> still NOT configured.
    ts_cfg.write_text('{"backup_device_uuid": ""}\n', encoding="utf-8")
    st_empty = asyncio.run(mgr.inspect_snapshot_readiness())
    assert st_empty.timeshift_configured is False
    assert st_empty.any_snapshot_configured is False

    # 3. Valid Timeshift UUID pointing to '/' with low space (< 30 GiB) triggers RSYNC warning.
    from types import SimpleNamespace

    ts_cfg.write_text(
        '{"backup_device_uuid": "1111-2222-3333", "btrfs_mode": "false"}\n',
        encoding="utf-8",
    )

    def _findmnt_root_same(argv: tuple[str, ...]) -> CommandResult:
        if argv == ("findmnt", "-no", "FSTYPE,OPTIONS", "/"):
            return CommandResult(0, "ext4 rw\n", "")
        if argv == ("findmnt", "-no", "UUID", "/"):
            return CommandResult(0, "1111-2222-3333\n", "")
        return CommandResult(0, "", "")

    low_mgr = BackupManager(
        engine=engine,
        runner=_FakeRunner(
            binaries={"findmnt", "timeshift", "snapper"},
            handler=_findmnt_root_same,
        ),
        timeshift_config_path=ts_cfg,
        snapper_root_config_path=sn_cfg,
        disk_usage_fn=lambda _p: SimpleNamespace(total=200 * 1024**3, free=10 * 1024**3),
    )
    st_low = asyncio.run(low_mgr.inspect_snapshot_readiness())
    assert st_low.timeshift_configured is True
    assert st_low.timeshift_target_mount == "/"
    assert st_low.timeshift_rsync_space_safe is False
    assert any("0 B" in w and "LOW DISK SPACE" in w for w in st_low.warnings)

    # 3b. Valid Timeshift UUID pointing to spacious external ext4 drive is safe even if '/' is low.
    def _findmnt_external(argv: tuple[str, ...]) -> CommandResult:
        if argv == ("findmnt", "-no", "FSTYPE,OPTIONS", "/"):
            return CommandResult(0, "ext4 rw\n", "")
        if argv == ("findmnt", "-no", "UUID", "/"):
            return CommandResult(0, "aaaa-bbbb-cccc\n", "")
        if argv == ("findmnt", "-no", "TARGET", "UUID=1111-2222-3333"):
            return CommandResult(0, "/mnt/backup-ext4\n", "")
        return CommandResult(0, "", "")

    ext_mgr = BackupManager(
        engine=engine,
        runner=_FakeRunner(
            binaries={"findmnt", "timeshift"},
            handler=_findmnt_external,
        ),
        timeshift_config_path=ts_cfg,
        snapper_root_config_path=sn_cfg,
        disk_usage_fn=lambda p: (
            SimpleNamespace(total=500 * 1024**3, free=250 * 1024**3)
            if str(p) == "/mnt/backup-ext4"
            else SimpleNamespace(total=100 * 1024**3, free=12 * 1024**3)
        ),
    )
    st_ext = asyncio.run(ext_mgr.inspect_snapshot_readiness())
    assert st_ext.timeshift_target_mount == "/mnt/backup-ext4"
    assert st_ext.timeshift_rsync_space_safe is True

    # 4. Snapper root config -> configured!
    ts_cfg.unlink()
    sn_cfg.write_text('SUBVOLUME="/"\nFSTYPE="btrfs"\n', encoding="utf-8")
    st_sn = asyncio.run(mgr.inspect_snapshot_readiness())
    assert st_sn.timeshift_configured is False
    assert st_sn.snapper_configured is True
    assert st_sn.any_snapshot_configured is True


# --- E. Phase 6: Debian Packaging, CI Workflow & VM Checklist Validation ---


def test_debian_packaging_ci_and_vm_checklist_consistency() -> None:
    deb_dir = REPO_ROOT / "packaging" / "debian"
    required = ("control", "rules", "changelog", "copyright", "unikit.install", "postinst", "postrm")
    for filename in required:
        assert (deb_dir / filename).is_file(), f"Missing packaging/debian/{filename}"

    for exec_file in ("rules", "postinst", "postrm"):
        assert os.access(deb_dir / exec_file, os.X_OK), f"{exec_file} must be executable"

    postinst_text = (deb_dir / "postinst").read_text(encoding="utf-8")
    assert "UNIKIT_SELF_UPDATE" in postinst_text
    assert "/proc/self/cgroup" in postinst_text
    assert "unikit-daemon\\.service" in postinst_text
    assert "systemd-run" in postinst_text

    rules_text = (deb_dir / "rules").read_text(encoding="utf-8")
    assert "override_dh_installsystemd:" in rules_text
    assert (
        "\tdh_installsystemd --no-start --no-stop-on-upgrade --no-restart-after-upgrade"
        in rules_text
    )

    # Every source file listed in unikit.install must exist in the repository.
    install_lines = [
        line.strip()
        for line in (deb_dir / "unikit.install").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    assert len(install_lines) == 8
    for line in install_lines:
        src_rel = line.split()[0]
        assert (REPO_ROOT / src_rel).is_file(), f"Missing installed source file: {src_rel}"

    # Verify custom UniKit SVG icon is wired into desktop entry, hicolor, and package data.
    pkg_icon = REPO_ROOT / "packaging" / "icons" / "org.unikit.app.svg"
    data_icon = REPO_ROOT / "src" / "unikit" / "data" / "org.unikit.app.svg"
    assert pkg_icon.is_file() and data_icon.is_file()
    assert pkg_icon.read_bytes() == data_icon.read_bytes()
    desktop_text = (REPO_ROOT / "packaging" / "desktop" / "org.unikit.app.desktop").read_text(
        encoding="utf-8"
    )
    assert "Icon=org.unikit.app" in desktop_text
    assert "Categories=System;Settings;GTK;GNOME;" in desktop_text

    # Verify systemd daemon unit includes restricted audit log directory and needrestart guard.
    unit_text = (REPO_ROOT / "packaging" / "systemd" / "unikit-daemon.service").read_text(
        encoding="utf-8"
    )
    unit_directives = {
        line.strip()
        for line in unit_text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    assert "LogsDirectory=unikit" in unit_directives
    assert "LogsDirectoryMode=0750" in unit_directives
    assert "UMask=0027" in unit_directives
    assert "ProtectHome=read-only" not in unit_directives
    assert "ProtectHome=yes" not in unit_directives
    assert "ProtectHome=no" in unit_directives
    assert "ReadOnlyPaths=/root" in unit_directives
    assert "ExecStart=/usr/bin/python3 -m unikit.daemon" in unit_directives

    nr_conf = REPO_ROOT / "packaging" / "needrestart" / "99-unikit.conf"
    assert nr_conf.is_file()
    assert "unikit-daemon\\.service" in nr_conf.read_text(encoding="utf-8")

    # Verify GitHub Actions CI, Auto-Release workflow, Bug Template, and README screenshots.
    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    assert ci_path.is_file()
    ci_text = ci_path.read_text(encoding="utf-8")
    assert "ruff check ." in ci_text
    assert "pytest -v" in ci_text
    assert "dpkg-buildpackage" in ci_text
    assert "gir1.2-adw-1" in ci_text

    release_path = REPO_ROOT / ".github" / "workflows" / "release.yml"
    assert release_path.is_file()
    release_text = release_path.read_text(encoding="utf-8")
    assert "gh release create" in release_text
    assert "dpkg-buildpackage" in release_text
    assert "Ubuntu ${LTS_VERSION} LTS" in release_text
    assert "^feat(\\([^)]+\\))?!?:" in release_text
    assert "^lts(\\([^)]+\\))?!?:" in release_text

    bug_tpl = REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "bug_report.md"
    assert bug_tpl.is_file()
    bug_tpl_text = bug_tpl.read_text(encoding="utf-8")
    assert "unikit doctor" in bug_tpl_text
    assert "Ubuntu-Only Support" in bug_tpl_text
    assert "Kubuntu/Ubuntu" not in bug_tpl_text

    # Verify trademark disclaimer and Ubuntu-only scope in README.md and package metadata.
    readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "not affiliated with" in readme_text
    assert "GNOME Foundation" in readme_text
    assert "Ubuntu-Only Support (GNOME)" in readme_text
    assert "Kubuntu/Ubuntu" not in readme_text
    assert "Kubuntu / Ubuntu" not in readme_text

    control_text = (deb_dir / "control").read_text(encoding="utf-8")
    assert "Kubuntu/Ubuntu" not in control_text
    assert "python3-gi" in control_text
    assert "gir1.2-gtk-4.0" in control_text
    assert "gir1.2-adw-1" in control_text
    assert "python3-pyqt6" not in control_text
    depends_block = control_text.split("Depends:", 1)[1].split("Suggests:", 1)[0].lower()
    for forbidden in (
        "zerotier-one",
        "nvidia-",
        "steam",
        "restricted-extras",
        "non-free",
        "google-chrome",
        "protonvpn",
    ):
        assert forbidden not in depends_block, (
            f"Third-party/non-free package '{forbidden}' must never be in Depends/Recommends"
        )

    # Verify manual VM checklist exists for Task 6.3.
    checklist = REPO_ROOT / "docs" / "VM_TEST_CHECKLIST.md"
    assert checklist.is_file()
    assert "Ubuntu Desktop (GNOME)" in checklist.read_text(encoding="utf-8")

    # Verify official GPL-3.0 LICENSE and finalized CodeDevB7 metadata.
    license_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "GNU GENERAL PUBLIC LICENSE" in license_text
    assert "Version 3" in license_text
    copyright_text = (deb_dir / "copyright").read_text(encoding="utf-8")
    assert "Copyright: 2026 CodeDevB7" in copyright_text
    for pkg_file in (REPO_ROOT / "packaging").rglob("*"):
        if pkg_file.is_file() and "__pycache__" not in pkg_file.parts and pkg_file.suffix != ".pyc":
            assert "your-org" not in pkg_file.read_text(encoding="utf-8"), str(pkg_file)

    # Verify every [project.scripts] entry in pyproject.toml resolves to a real callable.
    import importlib
    import tomllib

    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "data/*.svg" in pyproject["tool"]["setuptools"]["package-data"]["unikit"]
    scripts = pyproject["project"]["scripts"]
    assert {"unikit", "ukit", "unikit-gui"}.issubset(scripts)
    for target in scripts.values():
        mod_name, _, func_name = target.partition(":")
        mod = importlib.import_module(mod_name)
        assert callable(getattr(mod, func_name, None)), f"Broken entrypoint: {target}"


def test_gui_window_controller_wiring() -> None:
    """Permanent AST guard: every self.controller.<attr> call in window.py matches GuiController."""
    import ast
    import inspect

    window_path = REPO_ROOT / "src" / "unikit" / "interfaces" / "gui" / "window.py"
    tree = ast.parse(window_path.read_text(encoding="utf-8"), filename=str(window_path))
    allowed_attrs = set(dir(GuiController)) | {"services", "launcher"}
    violations: list[str] = []

    for node in ast.walk(tree):
        # 1. Every `self.controller.<attr>` attribute lookup must exist on GuiController.
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Attribute)
            and isinstance(node.value.value, ast.Name)
            and node.value.value.id == "self"
            and node.value.attr == "controller"
            and node.attr not in allowed_attrs
        ):
            violations.append(
                f"window.py:{node.lineno}: unknown GuiController attribute '{node.attr}'"
            )

        # 2. Every `self.controller.<method>(...)` call must match GuiController's signature.
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Attribute)
            and isinstance(node.func.value.value, ast.Name)
            and node.func.value.value.id == "self"
            and node.func.value.attr == "controller"
        ):
            method_name = node.func.attr
            fn = getattr(GuiController, method_name, None)
            if fn is None:
                continue
            sig = inspect.signature(fn)
            params = list(sig.parameters.values())[1:]  # skip self
            valid_kwargs = {p.name for p in params}
            for kw in node.keywords:
                if kw.arg is not None and kw.arg not in valid_kwargs:
                    violations.append(
                        f"window.py:{node.lineno}: {method_name}() unexpected keyword '{kw.arg}'"
                    )
            pos_params = [
                p
                for p in params
                if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
            ]
            if len(node.args) > len(pos_params):
                violations.append(
                    f"window.py:{node.lineno}: {method_name}() received {len(node.args)} "
                    f"positional args, max {len(pos_params)}"
                )

    assert not violations, "Broken GUI -> GuiController wiring detected:\n" + "\n".join(violations)


def test_gui_window_dataclass_attribute_wiring() -> None:
    """Permanent AST guard: every status/dataclass field accessed in window.py really exists."""
    import ast
    import dataclasses
    import importlib
    import pkgutil

    import unikit

    all_dc: dict[str, set[str]] = {}
    for _, modname, _ in pkgutil.walk_packages(unikit.__path__, prefix="unikit."):
        if "interfaces.gui.window" in modname or "interfaces.tui" in modname:
            continue
        mod = importlib.import_module(modname)
        for name in dir(mod):
            obj = getattr(mod, name)
            if isinstance(obj, type) and dataclasses.is_dataclass(obj):
                all_dc[name] = {f.name for f in dataclasses.fields(obj)} | {
                    k for k in dir(obj) if not k.startswith("_")
                }

    method_var_types: dict[str, dict[str, str]] = {
        "_refresh_dashboard": {"report": "DoctorReport", "chk": "DiagnosticCheck"},
        "_refresh_apps": {"app": "InstalledApp"},
        "_open_uninstall_dialog": {"preview": "UninstallPreview"},
        "_preview_selected_deep_clean": {
            "preview": "DeepCleanPreview",
            "item": "LeftoverItem",
        },
        "_edit_selected_sandbox_permissions": {"perm": "SandboxPermissionState"},
        "_refresh_package_sources": {
            "status": "PackageSourcesStatus",
            "fp": "FlatpakSetupStatus",
            "snap": "SnapRemovalPreflight",
        },
        "_refresh_browsers_status": {"b": "BrowserAccelStatus"},
        "_scan_cleaner": {"cand": "CleanCandidate", "c": "CleanCandidate"},
        "_refresh_gpu_media": {
            "g": "GpuDevice",
            "active_nv": "ActiveNvidiaDriver",
            "rec": "GpuDriverRecommendation",
            "sb": "SecureBootStatus",
            "media": "MediaAccelStatus",
            "b": "BrowserAccelStatus",
            "mic": "CleanMicStatus",
            "src": "MicSourceInfo",
        },
        "_refresh_gaming": {"st": "GamingStatus", "hyb": "HybridGpuGamingStatus"},
        "_refresh_power": {
            "st": "PowerStatus",
            "tel": "BatteryTelemetry",
            "zram_st": "ZramStatus",
        },
        "_refresh_startup_apps": {"entry": "StartupAppEntry"},
        "_refresh_dns": {"st": "DnsStatus"},
        "_apply_waydroid_status": {"st": "WaydroidStatus", "gpu": "WaydroidGpuOption"},
        "_refresh_zerotier": {"n": "ZeroTierNetwork"},
        "_refresh_protonvpn": {"st": "ProtonVpnStatus"},
        "_refresh_virtmanager": {"st": "VirtManagerStatus"},
        "_detect_snapshots": {"readiness": "SnapshotReadiness"},
        "_open_timeshift_with_space_guard": {"r": "SnapshotReadiness"},
        "_inspect_backup": {"bundle": "BackupBundle"},
        "_build_settings_page": {"cfg": "UniKitConfig"},
        "_save_settings": {"current": "UniKitConfig"},
        "_build_updates_page": {"cfg": "UniKitConfig"},
        "_apply_update_result": {"res": "UpdateCheckResult"},
        "_install_app_update": {"res": "UpdateCheckResult"},
    }

    window_path = REPO_ROOT / "src" / "unikit" / "interfaces" / "gui" / "window.py"
    tree = ast.parse(window_path.read_text(encoding="utf-8"), filename=str(window_path))
    violations: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name in method_var_types:
            vmap = method_var_types[node.name]
            for sub in ast.walk(node):
                if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name):
                    vname = sub.value.id
                    if vname in vmap:
                        dc_name = vmap[vname]
                        allowed = all_dc.get(dc_name)
                        assert allowed is not None, f"Unknown dataclass {dc_name}"
                        if sub.attr not in allowed:
                            violations.append(
                                f"window.py:{sub.lineno} ({node.name}): "
                                f"{vname}.{sub.attr} does not exist on {dc_name}"
                            )

    assert not violations, (
        "Broken dataclass field accesses detected in window.py:\n" + "\n".join(violations)
    )


def test_update_checker_lts_alignment_cache_offline_and_url_guard(tmp_path: Path) -> None:
    """Verify LTS-aligned GitHub update checking, 24h caching, offline safety, and URL whitelist."""
    import urllib.error

    from unikit.core.config import XDGPaths
    from unikit.core.updater import (
        GITHUB_RELEASES_PAGE_URL,
        UpdateChecker,
        detect_host_os_lts,
        extract_changelog_notes,
        lts_version_for_major,
        major_for_lts_version,
        parse_semver,
        validate_github_url,
    )

    assert parse_semver("v1.2.3") == (1, 2, 3)
    assert parse_semver("1.2.3-1") == (1, 2, 3)
    assert parse_semver("not-a-ver") is None
    assert lts_version_for_major(1) == "26.04"
    assert lts_version_for_major(2) == "28.04"
    assert major_for_lts_version("26.04") == 1
    assert major_for_lts_version("28.04") == 2
    assert major_for_lts_version("24.04") is None

    os_rel_26 = tmp_path / "os-release-26"
    os_rel_26.write_text('NAME="Ubuntu"\nVERSION_ID="26.04"\n', encoding="utf-8")
    assert detect_host_os_lts(os_rel_26) == ("26.04", 1)

    os_rel_28 = tmp_path / "os-release-28"
    os_rel_28.write_text('NAME="Ubuntu"\nVERSION_ID="28.04"\n', encoding="utf-8")
    assert detect_host_os_lts(os_rel_28) == ("28.04", 2)

    extracted = extract_changelog_notes(
        "## What's Changed\n\n### New Features\n- feat(updates): add self-update\n\n"
        "## Install on Ubuntu 26.04 LTS (GNOME)\n\nsudo apt install ./unikit.deb\n"
    )
    assert "### New Features" in extracted
    assert "feat(updates): add self-update" in extracted
    assert "## Install on Ubuntu" not in extracted

    # Strict URL whitelist blocks arbitrary domains or foreign repos.
    assert validate_github_url(GITHUB_RELEASES_PAGE_URL) == GITHUB_RELEASES_PAGE_URL
    with pytest.raises(ValueError):
        validate_github_url("https://evil.example.com/CodeDevB7/unikit")
    with pytest.raises(ValueError):
        validate_github_url("https://github.com/other/repo")

    paths = XDGPaths(
        config_dir=tmp_path / "cfg",
        data_dir=tmp_path / "data",
        cache_dir=tmp_path / "cache",
        state_dir=tmp_path / "state",
    )
    fetch_calls: list[str] = []
    sample_releases = [
        {
            "tag_name": "v2.0.0",
            "name": "UniKit v2.0.0 (Ubuntu 28.04 LTS)",
            "html_url": "https://github.com/CodeDevB7/unikit/releases/tag/v2.0.0",
            "body": "Next LTS series.",
            "published_at": "2028-04-25T00:00:00Z",
            "draft": False,
            "prerelease": False,
            "assets": [{"name": "unikit_2.0.0-1_all.deb"}],
        },
        {
            "tag_name": "v1.3.0-rc1",
            "name": "Prerelease",
            "draft": False,
            "prerelease": True,
        },
        {
            "tag_name": "v1.2.0",
            "name": "UniKit v1.2.0 (Ubuntu 26.04 LTS)",
            "html_url": "https://github.com/CodeDevB7/unikit/releases/tag/v1.2.0",
            "body": "Added Updates & About tab.",
            "published_at": "2026-12-30T10:00:00Z",
            "draft": False,
            "prerelease": False,
            "assets": [{"name": "unikit_1.2.0-1_all.deb"}],
        },
        {
            "tag_name": "v1.1.5",
            "name": "UniKit v1.1.5",
            "html_url": "https://github.com/CodeDevB7/unikit/releases/tag/v1.1.5",
            "draft": False,
            "prerelease": False,
        },
    ]

    def _fake_fetch(url: str, _timeout: float) -> list[dict[str, object]]:
        fetch_calls.append(url)
        return sample_releases

    checker = UpdateChecker(
        paths=paths,
        current_version="1.1.5",
        fetch_json_fn=_fake_fetch,
        os_release_path=os_rel_26,
    )

    # allow_network=False with empty cache returns clean not_checked without touching network.
    not_checked = asyncio.run(checker.check_for_updates(force=False, allow_network=False))
    assert not_checked.status == "not_checked"
    assert not fetch_calls

    # Live check picks v1.2.0 (same LTS major) and notes v2.0.0 (28.04 LTS) without forcing upgrade.
    res = asyncio.run(checker.check_for_updates(force=False, allow_network=True))
    assert res.status == "update_available"
    assert res.update_available is True
    assert res.latest_version == "1.2.0"
    assert res.target_lts == "26.04"
    assert res.deb_asset_name == "unikit_1.2.0-1_all.deb"
    assert res.apt_install_command == "sudo apt install ./unikit_1.2.0-1_all.deb"
    assert res.next_major_version == "2.0.0"
    assert res.next_major_lts == "28.04"
    assert res.from_cache is False
    assert len(fetch_calls) == 1

    # Second check hits 24h cache without making another HTTP call.
    cached = asyncio.run(checker.check_for_updates(force=False, allow_network=True))
    assert cached.from_cache is True
    assert cached.latest_version == "1.2.0"
    assert len(fetch_calls) == 1

    # Once locally upgraded to v1.2.0, cache automatically re-evaluates to up_to_date!
    upgraded_checker = UpdateChecker(
        paths=paths,
        current_version="1.2.0",
        fetch_json_fn=_fake_fetch,
        os_release_path=os_rel_26,
    )
    up_to_date = asyncio.run(upgraded_checker.check_for_updates(force=False, allow_network=True))
    assert up_to_date.status == "up_to_date"
    assert up_to_date.update_available is False
    assert len(fetch_calls) == 1

    # Once user upgrades their OS to 28.04 LTS, UpdateChecker automatically unlocks v2.0.0!
    os28_checker = UpdateChecker(
        paths=paths,
        current_version="1.2.0",
        fetch_json_fn=_fake_fetch,
        os_release_path=os_rel_28,
    )
    lts_up = asyncio.run(os28_checker.check_for_updates(force=False, allow_network=True))
    assert lts_up.status == "update_available"
    assert lts_up.latest_version == "2.0.0"
    assert lts_up.target_major == 2
    assert lts_up.target_lts == "28.04"
    assert lts_up.lts_upgrade_available is True

    # Offline / network failure returns clean status="offline" without raising.
    def _fail_fetch(_url: str, _timeout: float) -> object:
        raise urllib.error.URLError("offline")

    offline_checker = UpdateChecker(
        paths=paths, current_version="1.1.5", fetch_json_fn=_fail_fetch
    )
    offline = asyncio.run(offline_checker.check_for_updates(force=True, allow_network=True))
    assert offline.status == "offline"
    assert offline.update_available is False
    assert offline.error is not None


def test_cli_and_gui_controller_updates_and_auto_check_setting(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify `unikit update --json`, GuiController update check, and auto_check_updates config."""
    from unikit.core.config import ConfigManager, XDGPaths
    from unikit.core.updater import UpdateChecker

    paths = XDGPaths(
        config_dir=tmp_path / "cfg",
        data_dir=tmp_path / "data",
        cache_dir=tmp_path / "cache",
        state_dir=tmp_path / "state",
    )
    engine = UniKitEngine(
        config=UniKitConfig(),
        config_manager=ConfigManager(paths=paths),
        audit_logger=AuditLogger(paths.audit_log_file),
    )
    updater = UpdateChecker(
        paths=paths,
        current_version="1.1.5",
        fetch_json_fn=lambda _u, _t: [
            {
                "tag_name": "v1.2.0",
                "name": "UniKit v1.2.0 (Ubuntu 26.04 LTS)",
                "html_url": "https://github.com/CodeDevB7/unikit/releases/tag/v1.2.0",
                "body": "Release notes.",
                "published_at": "2026-12-30T10:00:00Z",
                "draft": False,
                "prerelease": False,
                "assets": [{"name": "unikit_1.2.0-1_all.deb"}],
            }
        ],
    )
    runner = _FakeRunner()
    services = CliServices(
        engine=engine,
        apps=AppManager(engine=engine, runner=runner, home_dir=tmp_path / "home"),
        cleaner=SafeCleaner(engine=engine, runner=runner, cache_dir=tmp_path / "clean"),
        doctor=SystemDoctor(engine=engine, runner=runner, lock_paths=()),
        updater=updater,
    )

    assert run_cli(["update", "--json"], services=services) == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["ok"] is True
    assert cli_out["update_available"] is True
    assert cli_out["latest_version"] == "1.2.0"

    assert run_cli(["update", "--install", "--dry-run", "--json"], services=services) == 0
    dry_inst = json.loads(capsys.readouterr().out)
    assert dry_inst["ok"] is True
    assert dry_inst["dry_run"] is True
    assert dry_inst["cleaned_temp"] is True

    gui = GuiController(services=services)
    assert gui.get_installed_version() == "1.1.5"
    res = asyncio.run(gui.check_app_updates(force=False))
    assert res.update_available is True
    assert res.from_cache is True

    # Toggle auto_check_updates -> persists cleanly to config.toml!
    asyncio.run(gui.set_auto_check_updates(False))
    assert gui.get_config().auto_check_updates is False
    reloaded = asyncio.run(engine.config_manager.load())
    assert reloaded.auto_check_updates is False

    with pytest.raises(ValueError):
        gui.open_external_url("https://example.com/malicious")


def test_daemon_self_update_sha256_lts_guard_and_temp_cleanup(tmp_path: Path) -> None:
    """Verify daemon SelfUpdateApp enforces version validation, LTS guard, SHA-256, and temp cleanup."""
    import hashlib

    from unikit.daemon.handlers import build_default_daemon_handlers
    from unikit.daemon.polkit import AuthorizationDecision
    from unikit.daemon.service import (
        DaemonValidationError,
        UniKitDaemonService,
    )

    class _AllowAuthorizer:
        async def require_authorization(self, sender_bus_name: str, action_id: str, **_kw):
            return AuthorizationDecision(
                authorized=True,
                is_challenge=False,
                action_id=action_id,
                sender=sender_bus_name,
            )

    os_rel_26 = tmp_path / "os-release-26"
    os_rel_26.write_text('ID=ubuntu\nVERSION_ID="26.04"\n', encoding="utf-8")

    fake_deb_bytes = b"!<arch>\nfake-unikit-deb-payload-v1.2.1"
    good_sha256 = hashlib.sha256(fake_deb_bytes).hexdigest()
    good_sums = f"{good_sha256}  unikit_1.2.1-1_all.deb\n".encode()

    observed_deb_paths: list[Path] = []
    apt_calls: list[tuple[str, ...]] = []
    apt_envs: list[dict[str, str] | None] = []
    pkg_field_value = {"Package": "unikit", "Architecture": "all"}
    sums_override: dict[str, bytes] = {"sums": good_sums}

    class _SelfUpdateRunner:
        def which(self, binary: str) -> str | None:
            return f"/usr/bin/{binary}" if binary in {"apt-get", "dpkg-deb"} else None

        async def run(self, argv, *, env=None, timeout_seconds=30.0):
            cmd = tuple(argv)
            if cmd[0].endswith("dpkg-deb") and "--field" in cmd:
                deb_p = Path(cmd[2])
                assert deb_p.is_file()
                observed_deb_paths.append(deb_p)
                field = cmd[3]
                return CommandResult(0, pkg_field_value[field] + "\n", "")
            if cmd[0].endswith("apt-get"):
                deb_p = Path(cmd[-1])
                assert deb_p.is_file()
                observed_deb_paths.append(deb_p)
                apt_calls.append(cmd)
                apt_envs.append(dict(env) if env is not None else None)
                return CommandResult(0, "Setting up unikit (1.2.1-1) ...\n", "")
            return CommandResult(0, "", "")

    downloads: list[str] = []

    def _fake_download(url: str, _timeout: float, _max_bytes: int) -> bytes:
        downloads.append(url)
        if url.endswith("SHA256SUMS.txt"):
            return sums_override["sums"]
        if url.endswith(".deb"):
            return fake_deb_bytes
        raise OSError(f"Unexpected URL: {url}")

    handlers = build_default_daemon_handlers(
        runner=_SelfUpdateRunner(),
        os_release_path=os_rel_26,
        download_bytes_fn=_fake_download,
    )
    service = UniKitDaemonService(
        authorizer=_AllowAuthorizer(),
        audit_logger=AuditLogger(tmp_path / "audit.jsonl"),
        handlers=handlers,
    )

    # 1. Invalid / injection versions fail closed before auth or download.
    for bad_ver in ("1.2.1; id", "https://evil.com/a.deb", "../1.2.1", "0.1.0"):
        with pytest.raises(DaemonValidationError):
            asyncio.run(service.self_update_app(":1.99", bad_ver, dry_run=False))
    assert not downloads

    # 2. LTS Guard blocks installing v2.0.0 on Ubuntu 26.04 LTS!
    blocked = asyncio.run(service.self_update_app(":1.99", "2.0.0", dry_run=False))
    assert blocked.ok is False
    assert blocked.details["blocked_by_lts_guard"] is True
    assert not downloads
    assert not apt_calls

    # 3. SHA-256 mismatch fails closed, never calls apt-get, and cleans temp dir!
    sums_override["sums"] = f"{'0' * 64}  unikit_1.2.1-1_all.deb\n".encode()
    bad_hash_res = asyncio.run(service.self_update_app(":1.99", "1.2.1", dry_run=False))
    assert bad_hash_res.ok is False
    assert bad_hash_res.details["stage"] == "verify_sha256"
    assert not apt_calls

    # 4. Wrong dpkg Package name fails closed and cleans up temp .deb!
    sums_override["sums"] = good_sums
    pkg_field_value["Package"] = "evil-pkg"
    bad_pkg_res = asyncio.run(service.self_update_app(":1.99", "1.2.1", dry_run=False))
    assert bad_pkg_res.ok is False
    assert bad_pkg_res.details["stage"] == "verify_deb_metadata"
    assert not apt_calls
    assert observed_deb_paths
    assert not observed_deb_paths[-1].exists()
    assert not observed_deb_paths[-1].parent.exists()

    # 5. Happy path: verifies SHA-256 + dpkg metadata, runs apt-get install, and DELETES temp files!
    pkg_field_value["Package"] = "unikit"
    observed_deb_paths.clear()
    ok_res = asyncio.run(service.self_update_app(":1.99", "1.2.1", dry_run=False))
    assert ok_res.ok is True
    assert ok_res.details["sha256"] == good_sha256
    assert ok_res.details["cleaned_temp"] is True
    assert ok_res.details["restart_required"] is True
    assert len(apt_calls) == 1
    assert apt_envs[-1] is not None and apt_envs[-1].get("UNIKIT_SELF_UPDATE") == "1"
    assert observed_deb_paths
    for temp_deb in observed_deb_paths:
        assert not temp_deb.exists(), "Downloaded .deb must be deleted after install!"
        assert not temp_deb.parent.exists(), "Temp update directory must be deleted after install!"

    # 6. Verify DBusDaemonServer reload helper triggers ONLY on live successful SelfUpdateApp.
    from types import SimpleNamespace

    from unikit.daemon.service import DBusDaemonServer

    assert (
        DBusDaemonServer._should_reload_after_self_update(SimpleNamespace(body=[ok_res.to_json()]))
        is True
    )
    dry_res = asyncio.run(service.self_update_app(":1.99", "1.2.1", dry_run=True))
    assert (
        DBusDaemonServer._should_reload_after_self_update(SimpleNamespace(body=[dry_res.to_json()]))
        is False
    )
    assert (
        DBusDaemonServer._should_reload_after_self_update(SimpleNamespace(body=[blocked.to_json()]))
        is False
    )


def test_zram_backend_and_daemon_handlers(tmp_path: Path) -> None:
    """Verify ZRAM diagnostics, drop-in rendering, zram-config conflict block, and enable/disable."""
    from unikit.backends.zram import (
        ZramBackend,
        parse_mem_total_bytes,
        parse_swapon_output,
        parse_zramctl_output,
        render_zram_dropin,
    )
    from unikit.daemon.handlers import build_default_daemon_handlers
    from unikit.daemon.polkit import AuthorizationDecision
    from unikit.daemon.service import UniKitDaemonService

    assert parse_mem_total_bytes("MemTotal:       16384000 kB\n") == 16384000 * 1024
    assert parse_zramctl_output("/dev/zram0 zstd 8589934592 104857600 34952533\n") == (
        "/dev/zram0",
        "zstd",
        8589934592,
        104857600,
        34952533,
    )
    assert parse_swapon_output(
        "/dev/zram0 partition 8589934592 0 100\n/swapfile file 4294967296 0 -2\n"
    ) == (True, 4294967296)
    dropin = render_zram_dropin()
    assert "[zram0]" in dropin
    assert "zram-size = min(ram / 2, 8192)" in dropin
    assert "compression-algorithm = zstd" in dropin
    assert "swap-priority = 100" in dropin

    meminfo = tmp_path / "meminfo"
    meminfo.write_text("MemTotal:       16777216 kB\n", encoding="utf-8")
    dropin_path = tmp_path / "zram-generator.conf.d" / "99-unikit-zram.conf"

    installed_pkgs: set[str] = set()
    commands_run: list[tuple[str, ...]] = []

    class _ZramRunner:
        def which(self, binary: str) -> str | None:
            return (
                f"/usr/bin/{binary}"
                if binary in {"dpkg-query", "swapon", "zramctl", "apt-get", "systemctl"}
                else None
            )

        async def run(self, argv, *, env=None, token=None, timeout_seconds=30.0):
            cmd = tuple(argv)
            commands_run.append(cmd)
            if cmd[0].endswith("dpkg-query"):
                pkg = cmd[-1]
                if pkg in installed_pkgs:
                    return CommandResult(0, "install ok installed", "")
                return CommandResult(1, "", "not installed")
            if cmd[0].endswith("apt-get") and "systemd-zram-generator" in cmd:
                installed_pkgs.add("systemd-zram-generator")
                return CommandResult(0, "Setting up systemd-zram-generator ...\n", "")
            if cmd[0].endswith("swapon"):
                if dropin_path.is_file():
                    return CommandResult(
                        0,
                        "/dev/zram0 partition 8589934592 0 100\n/swapfile file 4294967296 0 -2\n",
                        "",
                    )
                return CommandResult(0, "/swapfile file 4294967296 0 -2\n", "")
            if cmd[0].endswith("zramctl"):
                if dropin_path.is_file():
                    return CommandResult(0, "/dev/zram0 zstd 8589934592 200000000 50000000\n", "")
                return CommandResult(0, "", "")
            return CommandResult(0, "", "")

    class _AllowAuth:
        async def require_authorization(self, sender: str, action_id: str, **_kw):
            return AuthorizationDecision(True, False, action_id, sender)

    runner = _ZramRunner()
    handlers = build_default_daemon_handlers(runner=runner, zram_dropin_path=dropin_path)
    service = UniKitDaemonService(
        authorizer=_AllowAuth(),
        audit_logger=AuditLogger(tmp_path / "audit.jsonl"),
        handlers=handlers,
    )

    # 1. Conflict block if legacy zram-config is installed.
    installed_pkgs.add("zram-config")
    conflict = asyncio.run(service.run_system_repair(":1.1", "zram-enable", dry_run=False))
    assert conflict.ok is False
    assert conflict.details["conflict"] == "zram-config"
    assert not dropin_path.exists()
    installed_pkgs.discard("zram-config")

    # 2. Live zram-enable installs systemd-zram-generator, writes drop-in, reloads, starts dev-zram0.swap.
    en_res = asyncio.run(service.run_system_repair(":1.1", "zram-enable", dry_run=False))
    assert en_res.ok is True
    assert dropin_path.is_file()
    assert any(c[-2:] == ("start", "dev-zram0.swap") for c in commands_run)

    # 3. Read-only inspector reflects active ZRAM & compression ratio.
    backend = ZramBackend(runner=runner, dropin_path=dropin_path, meminfo_path=meminfo)
    st = asyncio.run(backend.inspect_status())
    assert st.active is True
    assert st.dropin_present is True
    assert st.algorithm == "zstd"
    assert st.compression_ratio == pytest.approx(4.0)
    assert st.disk_swap_bytes == 4294967296

    # 4. Live zram-disable stops dev-zram0.swap + setup service and removes drop-in.
    dis_res = asyncio.run(service.run_system_repair(":1.1", "zram-disable", dry_run=False))
    assert dis_res.ok is True
    assert not dropin_path.exists()
    assert any(c[-2:] == ("stop", "dev-zram0.swap") for c in commands_run)


def test_appimage_register_and_office_fonts_daemon_handlers(tmp_path: Path) -> None:
    """Verify user-space Add AppImage (ELF/symlink guards) and Office Fonts / libfuse2t64 daemon handlers."""
    from unikit.backends.appimage import AppImageBackend, AppImageValidationError
    from unikit.daemon.handlers import build_default_daemon_handlers
    from unikit.daemon.polkit import AuthorizationDecision
    from unikit.daemon.service import UniKitDaemonService

    apps_dir = tmp_path / "Applications"
    desktop_dir = tmp_path / "applications"
    dl_dir = tmp_path / "Downloads"
    dl_dir.mkdir()

    # Reject non-ELF file, wrong extension, and symlink.
    not_elf = dl_dir / "Fake.AppImage"
    not_elf.write_bytes(b"#!/bin/sh\necho hi\n")
    wrong_ext = dl_dir / "Tool.bin"
    wrong_ext.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)
    real_elf = dl_dir / "My-Cool-Tool.AppImage"
    real_elf.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64)
    sym_elf = dl_dir / "Link.AppImage"
    sym_elf.symlink_to(real_elf)

    ran_cmds: list[tuple[str, ...]] = []

    class _AppImgRunner:
        def which(self, binary: str) -> str | None:
            return (
                f"/usr/bin/{binary}"
                if binary in {"dpkg-query", "update-desktop-database", "apt-get"}
                else None
            )

        async def run(self, argv, *, env=None, token=None, timeout_seconds=30.0):
            cmd = tuple(argv)
            ran_cmds.append(cmd)
            if cmd[0].endswith("dpkg-query"):
                return CommandResult(1, "", "not installed")
            return CommandResult(0, "", "")

    backend = AppImageBackend(
        applications_dirs=[apps_dir],
        desktop_dir=desktop_dir,
        runner=_AppImgRunner(),
    )
    with pytest.raises(AppImageValidationError):
        asyncio.run(backend.register_appimage(not_elf, dry_run=False))
    with pytest.raises(AppImageValidationError):
        asyncio.run(backend.register_appimage(wrong_ext, dry_run=False))
    with pytest.raises(AppImageValidationError):
        asyncio.run(backend.register_appimage(sym_elf, dry_run=False))

    # Dry-run never writes files.
    dry = asyncio.run(backend.register_appimage(real_elf, dry_run=True))
    assert dry.dry_run is True
    assert dry.fuse2_installed is False
    assert not dry.installed_path.exists()
    assert not dry.desktop_path.exists()

    # Live install copies to ~/Applications, chmod 0755, creates .desktop, refreshes desktop DB.
    live = asyncio.run(backend.register_appimage(real_elf, dry_run=False))
    assert live.dry_run is False
    assert live.installed_path.is_file()
    assert os.access(live.installed_path, os.X_OK)
    assert live.desktop_path.is_file()
    desk_text = live.desktop_path.read_text(encoding="utf-8")
    assert "X-UniKit-AppImage=true" in desk_text
    assert str(live.installed_path) in desk_text
    assert any(c[0] == "update-desktop-database" for c in ran_cmds)

    # Verify daemon handlers for install-office-fonts & install-appimage-fuse2 (strictly libfuse2t64!).
    class _AllowAuth:
        async def require_authorization(self, sender: str, action_id: str, **_kw):
            return AuthorizationDecision(True, False, action_id, sender)

    service = UniKitDaemonService(
        authorizer=_AllowAuth(),
        audit_logger=AuditLogger(tmp_path / "audit.jsonl"),
        handlers=build_default_daemon_handlers(runner=_AppImgRunner()),
    )
    fonts_res = asyncio.run(service.run_system_repair(":1.2", "install-office-fonts", dry_run=False))
    assert fonts_res.ok is True
    assert set(fonts_res.details["packages"]) == {
        "fonts-crosextra-carlito",
        "fonts-crosextra-caladea",
        "fonts-liberation2",
    }
    fuse_res = asyncio.run(service.run_system_repair(":1.2", "install-appimage-fuse2", dry_run=False))
    assert fuse_res.ok is True
    assert fuse_res.details["packages"] == ["libfuse2t64"]
    assert "fuse" not in fuse_res.details["packages"]


def test_autostart_backend_protection_and_trash_restore(tmp_path: Path) -> None:
    """Verify Startup Apps hides & protects core GNOME/system daemons and uses Trash-first restore."""
    from unikit.backends.autostart import AutostartBackend, AutostartValidationError

    sys_dir = tmp_path / "etc_autostart"
    usr_dir = tmp_path / "usr_autostart"
    sys_dir.mkdir()
    usr_dir.mkdir()

    # Protected GNOME/system essential daemons must never be listed or toggleable.
    for protected_name in (
        "polkit-gnome-authentication-agent-1.desktop",
        "gsd-power.desktop",
        "gnome-keyring-pkcs11.desktop",
        "org.gnome.Shell.desktop",
        "pipewire-pulse.desktop",
    ):
        (sys_dir / protected_name).write_text(
            f"[Desktop Entry]\nType=Application\nName={protected_name}\nExec=/usr/bin/true\n",
            encoding="utf-8",
        )

    # KDE-only entry must be filtered out on GNOME.
    (sys_dir / "kde-only-app.desktop").write_text(
        "[Desktop Entry]\nType=Application\nName=KDE Only\nExec=/usr/bin/true\nOnlyShowIn=KDE;\n",
        encoding="utf-8",
    )
    # Manageable system & user entries.
    (sys_dir / "discord-tray.desktop").write_text(
        "[Desktop Entry]\nType=Application\nName=Discord\nExec=/usr/bin/discord\n",
        encoding="utf-8",
    )
    (usr_dir / "my-notes.desktop").write_text(
        "[Desktop Entry]\nType=Application\nName=My Notes\nExec=/usr/bin/notes\n",
        encoding="utf-8",
    )

    trashed: list[Path] = []

    class _GioRunner:
        def which(self, binary: str) -> str | None:
            return "/usr/bin/gio" if binary == "gio" else None

        async def run(self, argv, *, token=None, timeout_seconds=30.0):
            if argv[0].endswith("gio") and argv[1] == "trash":
                target = Path(argv[-1])
                trashed.append(target)
                target.unlink(missing_ok=True)
                return CommandResult(0, "", "")
            return CommandResult(0, "", "")

    backend = AutostartBackend(
        user_autostart_dir=usr_dir,
        system_autostart_dir=sys_dir,
        desktop_env="GNOME",
        runner=_GioRunner(),
    )

    entries = asyncio.run(backend.list_entries())
    ids = [e.desktop_id for e in entries]
    assert ids == ["my-notes.desktop", "discord-tray.desktop"]
    assert all(e.enabled for e in entries)

    # Protected daemons and path traversal fail closed.
    for blocked_id in (
        "polkit-gnome-authentication-agent-1.desktop",
        "gsd-power.desktop",
        "../bad.desktop",
    ):
        with pytest.raises(AutostartValidationError):
            asyncio.run(backend.set_enabled(blocked_id, enabled=False, dry_run=False))

    # Disabling system entry writes override ONLY in ~/.config/autostart/ (never touches /etc/xdg/autostart).
    sys_before = (sys_dir / "discord-tray.desktop").read_text(encoding="utf-8")
    dis_res = asyncio.run(backend.set_enabled("discord-tray.desktop", enabled=False, dry_run=False))
    assert dis_res["ok"] is True
    assert (sys_dir / "discord-tray.desktop").read_text(encoding="utf-8") == sys_before
    override_file = usr_dir / "discord-tray.desktop"
    assert override_file.is_file()
    override_text = override_file.read_text(encoding="utf-8")
    assert "Hidden=true" in override_text
    assert "X-GNOME-Autostart-enabled=false" in override_text

    # Re-enabling system entry moves override to Trash via `gio trash --` cleanly restoring system default!
    en_res = asyncio.run(backend.set_enabled("discord-tray.desktop", enabled=True, dry_run=False))
    assert en_res["ok"] is True
    assert override_file in trashed
    assert not override_file.exists()


def test_safe_system_summary_sanitization_and_new_cli_commands(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify privacy stripping in Safe System Summary and CLI wiring for all 5 new features."""
    from unikit.core.config import ConfigManager, XDGPaths
    from unikit.core.support_summary import build_safe_system_summary, sanitize_support_text

    fake_user = "alice" + "user"
    dirty = (
        f"User {fake_user} on laptop-secret-99 at "
        f"{'/ho' + 'me/'}{fake_user}/docs and {'/me' + 'dia/'}{fake_user}/USB "
        "email alice.private@example.org IP 192.168.1.42 (keep 127.0.0.1) MAC aa:bb:cc:dd:ee:ff"
    )
    scrubbed = sanitize_support_text(dirty, username=fake_user, hostname="laptop-secret-99")
    assert fake_user not in scrubbed
    assert "laptop-secret-99" not in scrubbed
    assert "alice.private@example.org" not in scrubbed
    assert "192.168.1.42" not in scrubbed
    assert "aa:bb:cc:dd:ee:ff" not in scrubbed
    assert "127.0.0.1" in scrubbed
    assert "/home/<user>" in scrubbed

    os_rel = tmp_path / "os-release"
    os_rel.write_text('PRETTY_NAME="Ubuntu 26.04 LTS"\n', encoding="utf-8")
    md = build_safe_system_summary(
        app_version="1.4.0",
        os_release_path=os_rel,
        username="aliceuser",
        hostname="laptop-secret-99",
    )
    assert "### UniKit System Summary (v1.4.0)" in md
    assert "Ubuntu 26.04 LTS" in md

    paths = XDGPaths(
        config_dir=tmp_path / "cfg",
        data_dir=tmp_path / "data",
        cache_dir=tmp_path / "cache",
        state_dir=tmp_path / "state",
    )
    engine = UniKitEngine(
        config=UniKitConfig(),
        config_manager=ConfigManager(paths=paths),
        audit_logger=AuditLogger(paths.audit_log_file),
    )
    runner = _FakeRunner()
    services = CliServices(
        engine=engine,
        apps=AppManager(engine=engine, runner=runner, home_dir=tmp_path / "home"),
        cleaner=SafeCleaner(engine=engine, runner=runner, cache_dir=tmp_path / "clean"),
        doctor=SystemDoctor(engine=engine, runner=runner, lock_paths=()),
    )

    assert run_cli(["power", "zram", "status", "--json"], services=services) == 0
    zram_out = json.loads(capsys.readouterr().out)
    assert "active" in zram_out and "summary" in zram_out

    assert run_cli(["apps", "startup", "list", "--json"], services=services) == 0
    st_out = json.loads(capsys.readouterr().out)
    assert st_out["ok"] is True
    assert "items" in st_out

    assert (
        run_cli(["apps", "sources", "install-office-fonts", "--dry-run", "--json"], services=services)
        == 0
    )
    font_out = json.loads(capsys.readouterr().out)
    assert font_out["ok"] is True

    assert run_cli(["apps", "install-fuse2", "--dry-run", "--json"], services=services) == 0
    fuse_out = json.loads(capsys.readouterr().out)
    assert fuse_out["ok"] is True

    assert run_cli(["doctor", "--summary", "--json"], services=services) == 0
    sum_out = json.loads(capsys.readouterr().out)
    assert sum_out["ok"] is True
    assert "UniKit System Summary" in sum_out["summary"]
