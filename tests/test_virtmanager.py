"""Isolated unit tests for the Ubuntu Virt-Manager (QEMU/KVM + libvirt) integration."""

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
from unikit.daemon.handlers import build_default_daemon_handlers
from unikit.daemon.service import ALLOWED_REPAIR_ACTIONS, CURRENT_CALLER_USER
from unikit.interfaces.cli.commands import CliServices, run_cli
from unikit.interfaces.gui import GnomeToolLauncher, GuiController
from unikit.modules.apps import AppManager
from unikit.modules.cleaner import SafeCleaner
from unikit.modules.integrations import VirtManagerController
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
            else {"dpkg-query", "systemctl", "virsh", "ufw", "virt-manager"}
        )
        self._handler = handler
        self.calls: list[tuple[str, ...]] = []

    def which(self, binary: str) -> str | None:
        if binary not in self._available:
            return None
        if binary in {"ufw", "usermod"}:
            return f"/usr/sbin/{binary}"
        return f"/usr/bin/{binary}"

    async def run(
        self,
        argv: Sequence[str],
        *,
        token: CancellationToken | None = None,
        env: Mapping[str, str] | None = None,
        timeout_seconds: float | None = None,
    ) -> CommandResult:
        del token, env, timeout_seconds
        cmd = tuple(argv)
        self.calls.append(cmd)
        if self._handler is not None:
            return self._handler(cmd)
        return CommandResult(0, "", "")


def _make_engine(tmp_path: Path) -> UniKitEngine:
    return UniKitEngine(
        config=UniKitConfig(default_dry_run=False),
        audit_logger=AuditLogger(log_path=tmp_path / "audit.jsonl"),
    )


def test_virtmanager_inspect_status_flags_ubuntu_pitfalls(tmp_path: Path) -> None:
    cpuinfo = tmp_path / "cpuinfo"
    cpuinfo.write_text("processor\t: 0\nflags\t\t: fpu vme vmx sse\n", encoding="utf-8")
    dev_kvm = tmp_path / "kvm"
    dev_kvm.write_text("", encoding="utf-8")

    def _incomplete_host(argv: tuple[str, ...]) -> CommandResult:
        if argv[0] == "dpkg-query":
            return CommandResult(
                0,
                (
                    "virt-manager\tinstall ok installed\n"
                    "qemu-system-x86\tinstall ok installed\n"
                    "ovmf\tinstall ok installed\n"
                ),
                "",
            )
        if argv[:2] == ("systemctl", "is-active"):
            return CommandResult(3, "inactive\n", "")
        if argv[:3] == ("virsh", "--connect", "qemu:///system"):
            return CommandResult(1, "", "error: failed to connect to the hypervisor")
        if argv == ("ufw", "status"):
            return CommandResult(0, "Status: active\n", "")
        return CommandResult(0, "", "")

    engine = _make_engine(tmp_path)
    ctrl = VirtManagerController(
        engine=engine,
        runner=_FakeRunner(handler=_incomplete_host),
        cpuinfo_path=cpuinfo,
        dev_kvm_path=dev_kvm,
        images_dir=tmp_path,
        groups_fn=lambda: {"sudo", "video"},
        disk_usage_fn=lambda _p: type("U", (), {"free": 18 * 1024**3})(),
    )

    st = asyncio.run(ctrl.inspect_status())
    assert st.cpu_virt_supported is True
    assert st.cpu_virt_extension == "VT-x (Intel)"
    assert st.kvm_usable is True
    assert st.virt_manager_installed is True
    assert st.libvirt_daemon_installed is False
    assert st.swtpm_installed is False
    assert st.ufw_active is True
    assert any("libvirt-daemon-system" in w for w in st.warnings)
    assert any("swtpm" in w for w in st.warnings)
    assert any("25" in w or "18.0 GiB" in w for w in st.warnings)


def test_virtmanager_daemon_setup_network_and_groups(tmp_path: Path) -> None:
    assert {
        "setup-virt-manager",
        "virt-manager-fix-network",
        "virt-manager-fix-groups",
    }.issubset(ALLOWED_REPAIR_ACTIONS)

    def _daemon_respond(argv: tuple[str, ...]) -> CommandResult:
        if argv[:2] == ("/usr/bin/apt-cache", "policy"):
            return CommandResult(0, "Candidate: 1.0\n", "")
        if argv[:3] == ("/usr/bin/apt-get", "-y", "install"):
            return CommandResult(
                0,
                "0 upgraded, 12 newly installed, 0 to remove and 0 not upgraded.\n",
                "",
            )
        if argv == ("/usr/bin/virsh", "--connect", "qemu:///system", "net-info", "default"):
            return CommandResult(0, "Name:           default\nActive:         no\nAutostart:      no\n", "")
        if argv == ("/usr/sbin/ufw", "status"):
            return CommandResult(0, "Status: active\n", "")
        return CommandResult(0, "", "")

    runner = _FakeRunner(
        available={"apt-get", "apt-cache", "systemctl", "virsh", "ufw", "usermod"},
        handler=_daemon_respond,
    )
    handlers = build_default_daemon_handlers(
        runner=runner,
        caller_username="alice",
    )
    assert handlers.run_system_repair is not None

    # 1. Dry-run setup touches nothing.
    dry_setup = asyncio.run(handlers.run_system_repair("setup-virt-manager", True))
    assert dry_setup.ok is True and dry_setup.dry_run is True
    assert "qemu-system-x86" in dry_setup.details["packages"]
    assert "libvirt-daemon-system" in dry_setup.details["packages"]
    assert "ovmf" in dry_setup.details["packages"]
    assert "swtpm" in dry_setup.details["packages"]
    assert "swtpm-tools" in dry_setup.details["packages"]
    # Never installs dropped qemu-kvm or conflicting standalone dnsmasq.
    assert "qemu-kvm" not in dry_setup.details["packages"]
    assert "dnsmasq" not in dry_setup.details["packages"]
    assert not any(call[0] == "/usr/bin/apt-get" for call in runner.calls)

    # 2. Live setup installs stack, enables libvirtd, starts/autostarts default net,
    #    allows virbr0 in UFW, and adds alice to libvirt,kvm.
    runner.calls.clear()
    live_setup = asyncio.run(handlers.run_system_repair("setup-virt-manager", False))
    assert live_setup.ok is True
    assert live_setup.details["changed"] is True
    assert ("/usr/bin/systemctl", "enable", "--now", "libvirtd") in runner.calls
    assert ("/usr/bin/virsh", "--connect", "qemu:///system", "net-start", "default") in runner.calls
    assert (
        "/usr/bin/virsh",
        "--connect",
        "qemu:///system",
        "net-autostart",
        "default",
    ) in runner.calls
    assert ("/usr/sbin/ufw", "route", "allow", "in", "on", "virbr0") in runner.calls
    assert ("/usr/sbin/usermod", "-aG", "libvirt,kvm", "alice") in runner.calls

    # 3. Fix groups uses ContextVar when caller_username override is omitted and rejects root.
    handlers_ctx = build_default_daemon_handlers(runner=runner)
    assert handlers_ctx.run_system_repair is not None
    tok = CURRENT_CALLER_USER.set("root")
    try:
        root_fail = asyncio.run(handlers_ctx.run_system_repair("virt-manager-fix-groups", False))
        assert root_fail.ok is False
    finally:
        CURRENT_CALLER_USER.reset(tok)

    tok2 = CURRENT_CALLER_USER.set("bob")
    try:
        runner.calls.clear()
        bob_ok = asyncio.run(handlers_ctx.run_system_repair("virt-manager-fix-groups", False))
        assert bob_ok.ok is True
        assert ("/usr/sbin/usermod", "-aG", "libvirt,kvm", "bob") in runner.calls
    finally:
        CURRENT_CALLER_USER.reset(tok2)


def test_virtmanager_cli_gui_controller_and_launcher(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cpuinfo = tmp_path / "cpuinfo"
    cpuinfo.write_text("flags : svm\n", encoding="utf-8")
    dev_kvm = tmp_path / "kvm"
    dev_kvm.write_text("", encoding="utf-8")

    def _ready_host(argv: tuple[str, ...]) -> CommandResult:
        if argv[0] == "dpkg-query":
            return CommandResult(
                0,
                (
                    "virt-manager\tinstall ok installed\n"
                    "libvirt-daemon-system\tinstall ok installed\n"
                    "qemu-system-x86\tinstall ok installed\n"
                    "ovmf\tinstall ok installed\n"
                    "swtpm\tinstall ok installed\n"
                    "swtpm-tools\tinstall ok installed\n"
                ),
                "",
            )
        if argv[:2] == ("systemctl", "is-active"):
            return CommandResult(0, "active\n", "")
        if argv == ("virsh", "--connect", "qemu:///system", "net-info", "default"):
            return CommandResult(0, "Name: default\nActive: yes\nAutostart: yes\n", "")
        if argv == ("virsh", "--connect", "qemu:///system", "list", "--all"):
            return CommandResult(0, " Id   Name        State\n--------------------------\n -    ubuntu-vm   shut off\n", "")
        return CommandResult(0, "", "")

    daemon = AsyncMock(spec=PrivilegedDaemonClient)
    daemon.run_system_repair = AsyncMock(
        return_value=DaemonResponse(True, "daemon.run_system_repair", "ok", False)
    )
    engine = _make_engine(tmp_path)
    vm_ctrl = VirtManagerController(
        engine=engine,
        runner=_FakeRunner(handler=_ready_host),
        daemon_client=daemon,
        cpuinfo_path=cpuinfo,
        dev_kvm_path=dev_kvm,
        images_dir=tmp_path,
        groups_fn=lambda: {"libvirt", "kvm"},
        disk_usage_fn=lambda _p: type("U", (), {"free": 80 * 1024**3})(),
    )
    services = CliServices(
        engine=engine,
        apps=AppManager(engine=engine),
        cleaner=SafeCleaner(engine=engine),
        doctor=SystemDoctor(engine=engine),
        virtmanager=vm_ctrl,
    )

    assert run_cli(["integrations", "virt-manager", "status", "--json"], services=services) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["cpu_virt_extension"] == "AMD-V (AMD)"
    assert payload["default_network_active"] is True
    assert payload["vms"] == [{"id": "-", "name": "ubuntu-vm", "state": "shut off"}]

    for sub in ("setup", "fix-network", "fix-groups"):
        assert (
            run_cli(
                ["integrations", "virt-manager", sub, "--dry-run", "--json"],
                services=services,
            )
            == 0
        )
        assert json.loads(capsys.readouterr().out)["dry_run"] is True

    gui = GuiController(services=services)
    st = asyncio.run(gui.load_virtmanager_status())
    assert st.default_network_active is True
    asyncio.run(gui.setup_virtmanager(dry_run=False))
    assert daemon.run_system_repair.await_args.args == ("setup-virt-manager",)
    asyncio.run(gui.fix_virtmanager_network(dry_run=False))
    assert daemon.run_system_repair.await_args.args == ("virt-manager-fix-network",)
    asyncio.run(gui.fix_virtmanager_groups(dry_run=False))
    assert daemon.run_system_repair.await_args.args == ("virt-manager-fix-groups",)

    launcher = GnomeToolLauncher(
        which_fn=lambda b: f"/usr/bin/{b}" if b == "virt-manager" else None,
        spawn_fn=lambda argv: argv,
    )
    assert launcher.launch("virt-manager") == ("virt-manager",)
