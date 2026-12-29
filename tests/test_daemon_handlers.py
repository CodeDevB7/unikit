"""Isolated unit tests for real privileged daemon action handlers."""

from __future__ import annotations

import asyncio
import os
import stat
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from unikit.backends._exec import CommandResult
from unikit.backends.power_lenovo import (
    IDEAPAD_CONSERVATION_PATH,
    IDEAPAD_RAPID_CHARGE_PATH,
    PLATFORM_PROFILE_PATH,
    THINKPAD_END_THRESHOLD_PATH,
    THINKPAD_START_THRESHOLD_PATH,
)
from unikit.core.audit import AuditLogger
from unikit.daemon.handlers import MEDIA_PRESET_PACKAGES, build_default_daemon_handlers
from unikit.daemon.polkit import PolicyKitAuthorizer
from unikit.daemon.service import UniKitDaemonService


class _FakeDaemonRunner:
    """In-memory runner recording commands and env without spawning host processes."""

    def __init__(
        self,
        *,
        available: set[str] | None = None,
        handler: Callable[[tuple[str, ...]], CommandResult] | None = None,
    ) -> None:
        self._available = (
            available
            if available is not None
            else {
                "dpkg-query",
                "snap",
                "ubuntu-drivers",
                "powerprofilesctl",
                "systemctl",
                "ufw",
                "nmcli",
                "resolvectl",
                "apt-get",
                "dpkg",
                "journalctl",
            }
        )
        self._handler = handler
        self.calls: list[tuple[tuple[str, ...], dict[str, str]]] = []

    def which(self, binary: str) -> str | None:
        return f"/usr/bin/{binary}" if binary in self._available else None

    async def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        timeout_seconds: float = 300.0,
    ) -> CommandResult:
        del timeout_seconds
        cmd_tuple = tuple(argv)
        self.calls.append((cmd_tuple, dict(env or {})))
        if self._handler is not None:
            return self._handler(cmd_tuple)
        return CommandResult(0, "", "")


def _make_handlers(
    tmp_path: Path,
    runner: _FakeDaemonRunner,
):
    return build_default_daemon_handlers(
        runner=runner,
        sysfs_root=tmp_path / "sysfs",
        dns_dropin_path=tmp_path / "resolved.conf.d" / "99-unikit-dns.conf",
        systemd_unit_dir=tmp_path / "systemd",
        nosnap_pref_path=tmp_path / "preferences.d" / "99-unikit-nosnap.pref",
        apt_root=tmp_path / "apt_root",
    )


def _sysfs_node(tmp_path: Path, whitelisted: str, initial: str = "0\n") -> Path:
    path = tmp_path / "sysfs" / whitelisted.lstrip("/")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(initial, encoding="utf-8")
    return path


def test_manage_packages_apt_and_snap_fallback(tmp_path: Path) -> None:
    def _respond(argv: tuple[str, ...]) -> CommandResult:
        if argv[0] == "/usr/bin/dpkg-query" and argv[-1] == "firefox":
            return CommandResult(1, "", "no packages found")
        if argv[:2] == ("/usr/bin/snap", "list") and argv[-1] == "firefox":
            return CommandResult(0, "Name Version\nfirefox 135\n", "")
        if argv[0] == "/usr/bin/dpkg-query" and argv[-1] == "vlc":
            return CommandResult(0, "install ok installed", "")
        return CommandResult(0, "ok", "")

    runner = _FakeDaemonRunner(handler=_respond)
    handlers = _make_handlers(tmp_path, runner)
    assert handlers.manage_packages is not None

    dry = asyncio.run(handlers.manage_packages("install", ("vlc",), True))
    assert dry.ok is True and dry.dry_run is True
    assert not any(argv[0] == "/usr/bin/apt-get" for argv, _ in runner.calls)

    res_apt = asyncio.run(handlers.manage_packages("remove", ("vlc",), False))
    assert res_apt.ok is True
    apt_call, apt_env = next(
        c for c in runner.calls if c[0] == ("/usr/bin/apt-get", "-y", "remove", "--", "vlc")
    )
    assert apt_call == ("/usr/bin/apt-get", "-y", "remove", "--", "vlc")
    assert apt_env["LC_ALL"] == "C"
    assert apt_env["DEBIAN_FRONTEND"] == "noninteractive"
    assert any(
        argv == ("/usr/bin/apt-get", "-s", "-y", "remove", "--", "vlc")
        for argv, _ in runner.calls
    )

    res_snap = asyncio.run(handlers.manage_packages("purge", ("firefox",), False))
    assert res_snap.ok is True
    snap_call, snap_env = next(c for c in runner.calls if c[0][:2] == ("/usr/bin/snap", "remove"))
    assert snap_call == ("/usr/bin/snap", "remove", "--purge", "firefox")
    assert snap_env["DEBIAN_FRONTEND"] == "noninteractive"

    res_auto = asyncio.run(handlers.manage_packages("autoremove", (), False))
    assert res_auto.ok is True
    assert any(argv == ("/usr/bin/apt-get", "-y", "autoremove") for argv, _ in runner.calls)


def test_clean_system_target_all_targets_and_snap_disabled_revisions(tmp_path: Path) -> None:
    snap_out = (
        "Name       Version  Rev   Tracking       Publisher   Notes\n"
        "firefox    135.0    5500  latest/stable  mozilla**   disabled\n"
        "firefox    136.0    5600  latest/stable  mozilla**   -\n"
        "BAD_NAME!  1.0      10    latest/stable  pub         disabled\n"
        "vlc        3.0.21   3777  latest/stable  videolan**  disabled,held\n"
    )
    runner = _FakeDaemonRunner(
        handler=lambda argv: CommandResult(
            0, snap_out if argv == ("/usr/bin/snap", "list", "--all") else "", ""
        )
    )
    handlers = _make_handlers(tmp_path, runner)
    assert handlers.clean_system_target is not None

    dry_snap = asyncio.run(handlers.clean_system_target("snap-old-revisions", True))
    assert dry_snap.ok is True and dry_snap.dry_run is True
    assert dry_snap.details["disabled_revisions"] == ["firefox:5500", "vlc:3777"]
    assert not any(argv[:2] == ("/usr/bin/snap", "remove") for argv, _ in runner.calls)

    real_snap = asyncio.run(handlers.clean_system_target("snap-old-revisions", False))
    assert real_snap.ok is True
    assert real_snap.details["removed"] == ["firefox:5500", "vlc:3777"]
    assert any(
        argv == ("/usr/bin/snap", "remove", "firefox", "--revision=5500")
        for argv, _ in runner.calls
    )
    assert not any("BAD_NAME!" in " ".join(argv) for argv, _ in runner.calls)

    for target, expected in (
        ("apt-cache", ("/usr/bin/apt-get", "-y", "clean")),
        ("apt-autoremove", ("/usr/bin/apt-get", "-y", "autoremove")),
        ("journald-vacuum", ("/usr/bin/journalctl", "--vacuum-time=7d")),
    ):
        res = asyncio.run(handlers.clean_system_target(target, False))
        assert res.ok is True
        assert any(argv == expected for argv, _ in runner.calls)


def test_set_gpu_driver_open_proprietary_and_nouveau(tmp_path: Path) -> None:
    drivers_out = (
        "== /sys/devices/pci0000:00/0000:00:01.0 ==\n"
        "driver   : nvidia-driver-550 - third-party non-free\n"
        "driver   : nvidia-driver-570-open - third-party non-free recommended\n"
        "driver   : nvidia-driver-550-server - third-party non-free\n"
        "driver   : xserver-xorg-video-nouveau - distro free builtin\n"
    )
    dpkg_out = "bash\nnvidia-driver-570-open\nnvidia-dkms-570-open\ncurl\n"

    def _respond(argv: tuple[str, ...]) -> CommandResult:
        if argv == ("/usr/bin/ubuntu-drivers", "devices"):
            return CommandResult(0, drivers_out, "")
        if argv[0] == "/usr/bin/dpkg-query":
            return CommandResult(0, dpkg_out, "")
        return CommandResult(0, "", "")

    runner = _FakeDaemonRunner(handler=_respond)
    handlers = _make_handlers(tmp_path, runner)
    assert handlers.set_gpu_driver is not None

    dry_open = asyncio.run(handlers.set_gpu_driver("nvidia-open", True))
    assert dry_open.ok is True and dry_open.dry_run is True
    assert dry_open.details["package"] == "nvidia-driver-570-open"
    assert dry_open.details["reboot_required"] is True
    assert not any(argv[0] == "/usr/bin/apt-get" for argv, _ in runner.calls)

    res_prop = asyncio.run(handlers.set_gpu_driver("nvidia-proprietary", False))
    assert res_prop.ok is True
    assert res_prop.details["package"] == "nvidia-driver-550"
    assert res_prop.details["reboot_required"] is True
    assert any(
        argv == ("/usr/bin/apt-get", "-y", "install", "--", "nvidia-driver-550")
        for argv, _ in runner.calls
    )

    res_nouveau = asyncio.run(handlers.set_gpu_driver("nouveau", False))
    assert res_nouveau.ok is True
    assert res_nouveau.details["reboot_required"] is True
    assert any(
        argv
        == (
            "/usr/bin/apt-get",
            "-y",
            "purge",
            "--",
            "nvidia-dkms-570-open",
            "nvidia-driver-570-open",
        )
        for argv, _ in runner.calls
    )
    assert any(
        argv == ("/usr/bin/apt-get", "-y", "install", "--", "xserver-xorg-video-nouveau")
        for argv, _ in runner.calls
    )


@pytest.mark.parametrize("preset", sorted(MEDIA_PRESET_PACKAGES))
def test_install_media_preset_dry_run_and_real(tmp_path: Path, preset: str) -> None:
    runner = _FakeDaemonRunner()
    handlers = _make_handlers(tmp_path, runner)
    assert handlers.install_media_preset is not None

    expected_argv = ("/usr/bin/apt-get", "-y", "install", "--", *MEDIA_PRESET_PACKAGES[preset])
    dry = asyncio.run(handlers.install_media_preset(preset, True))
    assert dry.ok is True and dry.dry_run is True
    assert not any(argv[0] == "/usr/bin/apt-get" for argv, _ in runner.calls)

    real = asyncio.run(handlers.install_media_preset(preset, False))
    assert real.ok is True
    assert any(argv == ("/usr/bin/apt-get", "-y", "update") for argv, _ in runner.calls)
    assert any(
        argv == expected_argv
        and env
        == {
            "LC_ALL": "C",
            "DEBIAN_FRONTEND": "noninteractive",
            "NEEDRESTART_SUSPEND": "1",
        }
        for argv, env in runner.calls
    )


def test_daemon_protects_essential_ubuntu_packages_and_installs_ubuntu_codecs(
    tmp_path: Path,
) -> None:
    def _respond(argv: tuple[str, ...]) -> CommandResult:
        if argv == ("/usr/bin/apt-get", "-s", "-y", "autoremove"):
            return CommandResult(
                0,
                "Remv libfoo [1.0]\nRemv gnome-shell [46.0]\nRemv gdm3 [46.0]\n",
                "",
            )
        if argv == ("/usr/bin/apt-get", "-s", "-y", "remove", "--", "some-plugin"):
            return CommandResult(0, "Remv some-plugin [1.0]\nRemv ubuntu-desktop [1.539]\n", "")
        if argv == ("/usr/bin/apt-cache", "policy", "--", "ubuntu-restricted-extras"):
            return CommandResult(0, "ubuntu-restricted-extras:\n  Candidate: 68build1\n", "")
        return CommandResult(0, "", "")

    runner = _FakeDaemonRunner(
        available={"apt-cache", "apt-get", "dpkg-query"},
        handler=_respond,
    )
    handlers = _make_handlers(tmp_path, runner)
    assert handlers.manage_packages is not None
    assert handlers.clean_system_target is not None
    assert handlers.install_media_preset is not None

    # 1. Direct removal of protected package is blocked immediately without invoking apt-get.
    direct_block = asyncio.run(handlers.manage_packages("purge", ("gnome-shell",), False))
    assert direct_block.ok is False
    assert "gnome-shell" in direct_block.details["blocked_packages"]
    assert not any(argv[0] == "/usr/bin/apt-get" for argv, _ in runner.calls)

    # 2. Cascading removal detected by apt-get -s aborts before real remove runs.
    cascade_block = asyncio.run(handlers.manage_packages("remove", ("some-plugin",), False))
    assert cascade_block.ok is False
    assert "ubuntu-desktop" in cascade_block.details["blocked_packages"]
    assert not any(
        argv == ("/usr/bin/apt-get", "-y", "remove", "--", "some-plugin")
        for argv, _ in runner.calls
    )

    # 3. apt-autoremove aborts when simulation detects gnome-shell/gdm3 removal.
    runner.calls.clear()
    auto_block = asyncio.run(handlers.clean_system_target("apt-autoremove", False))
    assert auto_block.ok is False
    assert {"gnome-shell", "gdm3"}.issubset(set(auto_block.details["blocked_packages"]))
    assert not any(
        argv == ("/usr/bin/apt-get", "-y", "autoremove") for argv, _ in runner.calls
    )

    # 4. On Ubuntu GNOME, ubuntu-codecs installs ubuntu-restricted-extras directly.
    runner.calls.clear()
    codecs_res = asyncio.run(handlers.install_media_preset("ubuntu-codecs", False))
    assert codecs_res.ok is True
    assert codecs_res.details["packages"] == ["ubuntu-restricted-extras"]
    assert any(
        argv == ("/usr/bin/apt-get", "-y", "install", "--", "ubuntu-restricted-extras")
        for argv, _ in runner.calls
    )


def test_set_power_profile_sysfs_and_powerprofilesctl_fallback(tmp_path: Path) -> None:
    runner = _FakeDaemonRunner()
    handlers = _make_handlers(tmp_path, runner)
    assert handlers.set_power_profile is not None

    # Fallback when platform_profile sysfs node does not exist.
    res_fb = asyncio.run(handlers.set_power_profile("low-power"))
    assert res_fb.ok is True
    assert res_fb.details["backend"] == "powerprofilesctl"
    assert runner.calls == [(("/usr/bin/powerprofilesctl", "set", "power-saver"), {"LC_ALL": "C"})]

    # Direct write when platform_profile exists.
    profile_node = _sysfs_node(tmp_path, PLATFORM_PROFILE_PATH, "balanced\n")
    res_sysfs = asyncio.run(handlers.set_power_profile("performance"))
    assert res_sysfs.ok is True
    assert res_sysfs.details["backend"] == "sysfs"
    assert profile_node.read_text(encoding="utf-8") == "performance\n"


def test_set_battery_charging_mode_ideapad_thinkpad_and_generic(tmp_path: Path) -> None:
    runner = _FakeDaemonRunner()
    handlers = _make_handlers(tmp_path, runner)
    assert handlers.set_battery_charging_mode is not None

    # Generic hardware with no Lenovo sysfs nodes.
    generic_res = asyncio.run(handlers.set_battery_charging_mode("conservation", False))
    assert generic_res.ok is False

    # IdeaPad mutual exclusivity + systemd persistence creation & removal.
    cons = _sysfs_node(tmp_path, IDEAPAD_CONSERVATION_PATH, "0\n")
    rapid = _sysfs_node(tmp_path, IDEAPAD_RAPID_CHARGE_PATH, "1\n")
    unit_file = tmp_path / "systemd" / "unikit-battery-mode.service"

    res_cons = asyncio.run(handlers.set_battery_charging_mode("conservation", True))
    assert res_cons.ok is True
    assert cons.read_text(encoding="utf-8") == "1\n"
    assert rapid.read_text(encoding="utf-8") == "0\n"
    assert unit_file.is_file()
    assert any(
        argv == ("/usr/bin/systemctl", "enable", "unikit-battery-mode.service")
        for argv, _ in runner.calls
    )

    res_rapid = asyncio.run(handlers.set_battery_charging_mode("rapid", False))
    assert res_rapid.ok is True
    assert cons.read_text(encoding="utf-8") == "0\n"
    assert rapid.read_text(encoding="utf-8") == "1\n"
    assert not unit_file.exists()

    # ThinkPad thresholds (fresh tmp subdirectory).
    tp_root = tmp_path / "tp"
    tp_handlers = _make_handlers(tp_root, runner)
    assert tp_handlers.set_battery_charging_mode is not None
    tp_start = _sysfs_node(tp_root, THINKPAD_START_THRESHOLD_PATH, "0\n")
    tp_end = _sysfs_node(tp_root, THINKPAD_END_THRESHOLD_PATH, "100\n")

    assert asyncio.run(tp_handlers.set_battery_charging_mode("rapid", False)).ok is False
    assert asyncio.run(tp_handlers.set_battery_charging_mode("conservation", False)).ok is True
    assert tp_start.read_text(encoding="utf-8") == "55\n"
    assert tp_end.read_text(encoding="utf-8") == "60\n"
    assert asyncio.run(tp_handlers.set_battery_charging_mode("normal", False)).ok is True
    assert tp_start.read_text(encoding="utf-8") == "0\n"
    assert tp_end.read_text(encoding="utf-8") == "100\n"


def test_apply_global_dns_and_automatic_restore(tmp_path: Path) -> None:
    runner = _FakeDaemonRunner()
    handlers = _make_handlers(tmp_path, runner)
    dropin = tmp_path / "resolved.conf.d" / "99-unikit-dns.conf"
    assert handlers.apply_global_dns is not None

    dry = asyncio.run(handlers.apply_global_dns("cloudflare", True))
    assert dry.ok is True and dry.dry_run is True
    assert not dropin.exists()

    # Even under daemon UMask=0027, directory must be 0755 and drop-in 0644.
    old_umask = os.umask(0o027)
    try:
        applied = asyncio.run(handlers.apply_global_dns("cloudflare", False))
    finally:
        os.umask(old_umask)
    assert applied.ok is True
    assert stat.S_IMODE(dropin.parent.stat().st_mode) == 0o755
    assert stat.S_IMODE(dropin.stat().st_mode) == 0o644
    content = dropin.read_text(encoding="utf-8")
    assert "1.1.1.1#cloudflare-dns.com" in content
    assert "DNSOverTLS=yes" in content
    assert any(
        argv == ("/usr/bin/systemctl", "restart", "systemd-resolved")
        for argv, _ in runner.calls
    )

    # Also verify pre-existing 0750 directory is healed to 0755 on reset.
    os.chmod(dropin.parent, 0o750)
    reset = asyncio.run(handlers.apply_global_dns("automatic", False))
    assert reset.ok is True
    assert not dropin.exists()
    assert stat.S_IMODE(dropin.parent.stat().st_mode) == 0o755


def test_run_system_repair_all_actions(tmp_path: Path) -> None:
    nmcli_out = (
        "pvpn-killswitch:dummy\n"
        "pvpn-ipv6leak-protection:dummy\n"
        "HomeWiFi:802-11-wireless\n"
    )
    runner = _FakeDaemonRunner(
        handler=lambda argv: CommandResult(
            0, nmcli_out if argv[0] == "/usr/bin/nmcli" and "show" in argv else "", ""
        )
    )
    handlers = _make_handlers(tmp_path, runner)
    assert handlers.run_system_repair is not None

    for action, expected in (
        ("dpkg-configure", ("/usr/bin/dpkg", "--configure", "-a")),
        ("apt-fix-broken", ("/usr/bin/apt-get", "-y", "--fix-broken", "install")),
        ("flush-dns-cache", ("/usr/bin/resolvectl", "flush-caches")),
    ):
        res = asyncio.run(handlers.run_system_repair(action, False))
        assert res.ok is True
        assert any(argv == expected for argv, _ in runner.calls)

    ufw_res = asyncio.run(handlers.run_system_repair("waydroid-ufw", False))
    assert ufw_res.ok is True
    assert any(
        argv == ("/usr/sbin/ufw", "allow", "in", "on", "waydroid0")
        for argv, _ in runner.calls
    )

    pvpn_dry = asyncio.run(handlers.run_system_repair("protonvpn-killswitch-fix", True))
    assert pvpn_dry.ok is True and pvpn_dry.dry_run is True
    assert pvpn_dry.details["connections"] == ["pvpn-killswitch", "pvpn-ipv6leak-protection"]
    assert not any("delete" in argv for argv, _ in runner.calls)

    pvpn_res = asyncio.run(handlers.run_system_repair("protonvpn-killswitch-fix", False))
    assert pvpn_res.ok is True
    assert pvpn_res.details["removed"] == ["pvpn-killswitch", "pvpn-ipv6leak-protection"]
    assert not any(argv[-1] == "HomeWiFi" for argv, _ in runner.calls)


def test_daemon_service_end_to_end_with_default_handlers_and_audit(tmp_path: Path) -> None:
    runner = _FakeDaemonRunner()
    authorizer = AsyncMock(spec=PolicyKitAuthorizer)
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl")
    service = UniKitDaemonService(
        authorizer=authorizer,
        audit_logger=audit,
        handlers=_make_handlers(tmp_path, runner),
    )

    result = asyncio.run(service.apply_global_dns(":1.42", "quad9", dry_run=False))
    assert result.ok is True
    assert (tmp_path / "resolved.conf.d" / "99-unikit-dns.conf").is_file()
    authorizer.require_authorization.assert_awaited_once()
    audit_text = audit.log_path.read_text(encoding="utf-8")
    assert "daemon.apply_global_dns" in audit_text
    assert "completed" in audit_text


def test_daemon_setup_flatpak_and_reversible_snap_removal(tmp_path: Path) -> None:
    snap_list_out = (
        "Name                        Version  Rev  Tracking       Publisher  Notes\n"
        "bare                        1.0      5    latest/stable  canonical  base\n"
        "core24                      2026     10   latest/stable  canonical  base\n"
        "firefox                     136.0    100  latest/stable  mozilla    -\n"
        "gnome-42-2204               0        20   latest/stable  canonical  -\n"
        "snapd                       2.78     30   latest/stable  canonical  snapd\n"
    )

    def _respond(argv: tuple[str, ...]) -> CommandResult:
        if argv == ("/usr/bin/snap", "list"):
            return CommandResult(0, snap_list_out, "")
        if argv[0] == "/usr/bin/dpkg-query":
            return CommandResult(0, "install ok installed", "")
        if argv[:2] == ("/usr/bin/apt-cache", "show"):
            return CommandResult(0, "Package: gnome-software-plugin-flatpak\n", "")
        return CommandResult(0, "", "")

    runner = _FakeDaemonRunner(
        available={
            "apt-cache",
            "apt-get",
            "dpkg-query",
            "flatpak",
            "snap",
            "systemctl",
        },
        handler=_respond,
    )
    handlers = _make_handlers(tmp_path, runner)
    assert handlers.run_system_repair is not None

    # 1. setup-flatpak installs flatpak + gnome-software + gnome-software-plugin-flatpak + Flathub.
    fp_res = asyncio.run(handlers.run_system_repair("setup-flatpak", False))
    assert fp_res.ok is True
    assert any(
        argv
        == (
            "/usr/bin/apt-get",
            "-y",
            "install",
            "--",
            "flatpak",
            "gnome-software",
            "gnome-software-plugin-flatpak",
        )
        for argv, _ in runner.calls
    )
    assert any(
        argv[:5] == ("/usr/bin/flatpak", "remote-add", "--if-not-exists", "--system", "flathub")
        for argv, _ in runner.calls
    )

    # 2. remove-snap stops Firefox hunspell mount, removes snaps in tier order, purges snapd, writes 0755/0644 pin.
    runner.calls.clear()
    nosnap_pref = tmp_path / "preferences.d" / "99-unikit-nosnap.pref"
    old_umask = os.umask(0o027)
    try:
        rm_res = asyncio.run(handlers.run_system_repair("remove-snap", False))
    finally:
        os.umask(old_umask)
    assert rm_res.ok is True
    assert rm_res.details["reboot_required"] is True
    snap_rm_order = [
        argv[3]
        for argv, _ in runner.calls
        if argv[:3] == ("/usr/bin/snap", "remove", "--purge")
    ]
    assert snap_rm_order == ["firefox", "gnome-42-2204", "bare", "core24", "snapd"]
    assert any(
        argv[0] == "/usr/bin/systemctl" and "hunspell" in argv[-1]
        for argv, _ in runner.calls
    )
    assert any(
        argv == ("/usr/bin/apt-get", "-y", "purge", "--", "snapd", "gnome-software-plugin-snap")
        for argv, _ in runner.calls
    )
    assert nosnap_pref.is_file()
    assert "Pin-Priority: -10" in nosnap_pref.read_text(encoding="utf-8")
    assert stat.S_IMODE(nosnap_pref.parent.stat().st_mode) == 0o755
    assert stat.S_IMODE(nosnap_pref.stat().st_mode) == 0o644

    # 3. restore-snap deletes pin and reinstalls snapd + gnome-software-plugin-snap.
    runner.calls.clear()
    rest_res = asyncio.run(handlers.run_system_repair("restore-snap", False))
    assert rest_res.ok is True
    assert not nosnap_pref.exists()
    assert any(
        argv == ("/usr/bin/apt-get", "-y", "install", "--", "snapd", "gnome-software-plugin-snap")
        for argv, _ in runner.calls
    )
    assert any(
        argv == ("/usr/bin/systemctl", "enable", "--now", "snapd.socket")
        for argv, _ in runner.calls
    )


def test_daemon_gaming_steam_lutris_and_extras_handlers(tmp_path: Path) -> None:
    state = {"i386": False, "multiverse": False, "flathub": True}

    def _respond(argv: tuple[str, ...]) -> CommandResult:
        if argv == ("/usr/bin/dpkg", "--print-foreign-architectures"):
            return CommandResult(0, "i386\n" if state["i386"] else "", "")
        if argv == ("/usr/bin/dpkg", "--add-architecture", "i386"):
            state["i386"] = True
            return CommandResult(0, "", "")
        if argv == ("/usr/bin/add-apt-repository", "-y", "multiverse"):
            state["multiverse"] = True
            return CommandResult(0, "", "")
        if argv[:3] == ("/usr/bin/apt-cache", "policy", "--"):
            pkg = argv[3]
            if pkg == "mangohud:i386":
                return CommandResult(0, "mangohud:i386:\n  Candidate: (none)\n", "")
            if pkg in {"steam-installer", "steam-devices", "lutris"} and not state["multiverse"]:
                return CommandResult(0, f"{pkg}:\n  Candidate: (none)\n", "")
            return CommandResult(0, f"{pkg}:\n  Candidate: 1.0\n", "")
        if argv == ("/usr/bin/dpkg-query", "-W", "-f=${Package}\t${Status}\n"):
            return CommandResult(0, "nvidia-driver-580\tinstall ok installed\n", "")
        if argv[:3] == ("/usr/bin/dpkg-query", "-W", "-f=${Status}"):
            return CommandResult(1, "", "not installed")
        if argv == ("/usr/bin/flatpak", "remotes", "--columns=name"):
            return CommandResult(0, "flathub\n" if state["flathub"] else "", "")
        return CommandResult(0, "", "")

    runner = _FakeDaemonRunner(
        available={
            "add-apt-repository",
            "apt-cache",
            "apt-get",
            "dpkg",
            "dpkg-query",
            "flatpak",
        },
        handler=_respond,
    )
    handlers = _make_handlers(tmp_path, runner)
    assert handlers.run_system_repair is not None

    # 1. Dry run plans i386 + multiverse + apt-get without mutating state.
    dry_steam = asyncio.run(handlers.run_system_repair("install-steam-apt", True))
    assert dry_steam.ok is True and dry_steam.dry_run is True
    assert state["i386"] is False and state["multiverse"] is False

    # 2. Live install-steam-apt enables i386 & multiverse, updates APT, installs steam + 32-bit Vulkan + NVIDIA 580 i386.
    steam_res = asyncio.run(handlers.run_system_repair("install-steam-apt", False))
    assert steam_res.ok is True
    assert any(argv == ("/usr/bin/dpkg", "--add-architecture", "i386") for argv, _ in runner.calls)
    assert any(argv == ("/usr/bin/add-apt-repository", "-y", "multiverse") for argv, _ in runner.calls)
    assert "steam-installer" in steam_res.details["packages"]
    assert "steam-devices" in steam_res.details["packages"]
    assert "libvulkan1:i386" in steam_res.details["packages"]
    assert "mesa-vulkan-drivers:i386" in steam_res.details["packages"]
    assert "libnvidia-gl-580:i386" in steam_res.details["packages"]

    # 3. Live install-lutris-apt includes wine + wine32:i386 + winetricks + 32-bit Vulkan + NVIDIA 580 i386.
    runner.calls.clear()
    lutris_res = asyncio.run(handlers.run_system_repair("install-lutris-apt", False))
    assert lutris_res.ok is True
    assert "lutris" in lutris_res.details["packages"]
    assert "wine32:i386" in lutris_res.details["packages"]
    assert "winetricks" in lutris_res.details["packages"]
    assert "libnvidia-gl-580:i386" in lutris_res.details["packages"]

    # 4. Live install-steam-flatpak installs steam-devices via APT + com.valvesoftware.Steam via Flatpak.
    runner.calls.clear()
    fp_steam = asyncio.run(handlers.run_system_repair("install-steam-flatpak", False))
    assert fp_steam.ok is True
    assert any(
        argv == ("/usr/bin/apt-get", "-y", "install", "--", "steam-devices")
        for argv, _ in runner.calls
    )
    assert any(
        argv
        == (
            "/usr/bin/flatpak",
            "install",
            "--noninteractive",
            "-y",
            "--system",
            "flathub",
            "com.valvesoftware.Steam",
        )
        for argv, _ in runner.calls
    )

    # 5. Live install-lutris-flatpak installs net.lutris.Lutris via Flatpak, and rejects if Flathub absent.
    runner.calls.clear()
    fp_lutris = asyncio.run(handlers.run_system_repair("install-lutris-flatpak", False))
    assert fp_lutris.ok is True
    assert any(argv[-1] == "net.lutris.Lutris" for argv, _ in runner.calls)

    state["flathub"] = False
    fp_fail = asyncio.run(handlers.run_system_repair("install-lutris-flatpak", False))
    assert fp_fail.ok is False and "Flathub" in fp_fail.message

    # 6. install-gaming-extras skips unavailable mangohud:i386 cleanly while installing available packages.
    runner.calls.clear()
    extras_res = asyncio.run(handlers.run_system_repair("install-gaming-extras", False))
    assert extras_res.ok is True
    assert "gamemode" in extras_res.details["packages"]
    assert "libgamemode0:i386" in extras_res.details["packages"]
    assert "mangohud" in extras_res.details["packages"]
    assert "mangohud:i386" not in extras_res.details["packages"]

    # 7. Steam install message includes first-launch ~500 MB download guidance.
    assert "500 MB" in steam_res.message

    # 8. install-timeshift and install-snapper install official Ubuntu snapshot packages.
    runner.calls.clear()
    ts_res = asyncio.run(handlers.run_system_repair("install-timeshift", False))
    assert ts_res.ok is True
    assert "timeshift" in ts_res.details["packages"]
    assert "Wayland" in ts_res.message

    runner.calls.clear()
    sp_res = asyncio.run(handlers.run_system_repair("install-snapper", False))
    assert sp_res.ok is True
    assert {"snapper", "btrfs-progs", "btrfs-assistant"}.issubset(set(sp_res.details["packages"]))


def test_daemon_browser_apt_and_flatpak_installers(tmp_path: Path) -> None:
    flathub_enabled = {"ok": True}

    def _respond(argv: tuple[str, ...]) -> CommandResult:
        if argv[0] == "/usr/bin/curl":
            out_idx = argv.index("-o") + 1
            Path(argv[out_idx]).write_bytes(b"FAKE-PGP-KEY")
            return CommandResult(0, "", "")
        if argv == ("/usr/bin/flatpak", "remotes", "--columns=name"):
            return CommandResult(0, "flathub\n" if flathub_enabled["ok"] else "", "")
        return CommandResult(0, "", "")

    runner = _FakeDaemonRunner(
        available={"apt-get", "curl", "flatpak"},
        handler=_respond,
    )
    handlers = _make_handlers(tmp_path, runner)
    assert handlers.run_system_repair is not None
    apt_root = tmp_path / "apt_root"

    # Pre-create legacy .list files to verify duplicate cleanup.
    sources_dir = apt_root / "etc" / "apt" / "sources.list.d"
    sources_dir.mkdir(parents=True)
    legacy_chrome = sources_dir / "google-chrome.list"
    legacy_chrome.write_text("deb https://dl.google.com/linux/chrome/deb/ stable main\n", encoding="utf-8")

    # 1. Dry run writes nothing and invokes nothing.
    dry_ff = asyncio.run(handlers.run_system_repair("install-browser-firefox-apt", True))
    assert dry_ff.ok is True and dry_ff.dry_run is True
    assert not (sources_dir / "mozilla.sources").exists()

    # 2. Firefox Mozilla APT creates keyring (0644), mozilla.sources (amd64), and Pin-Priority 1000.
    old_umask = os.umask(0o027)
    try:
        ff_res = asyncio.run(handlers.run_system_repair("install-browser-firefox-apt", False))
    finally:
        os.umask(old_umask)
    assert ff_res.ok is True
    mozilla_src = sources_dir / "mozilla.sources"
    mozilla_pref = apt_root / "etc" / "apt" / "preferences.d" / "99-unikit-mozilla.pref"
    mozilla_key = apt_root / "etc" / "apt" / "keyrings" / "packages.mozilla.org.asc"
    assert mozilla_src.is_file() and mozilla_pref.is_file() and mozilla_key.is_file()
    assert "Suites: mozilla" in mozilla_src.read_text(encoding="utf-8")
    assert "Architectures: amd64" in mozilla_src.read_text(encoding="utf-8")
    assert "Pin-Priority: 1000" in mozilla_pref.read_text(encoding="utf-8")
    assert stat.S_IMODE(mozilla_key.stat().st_mode) == 0o644
    assert stat.S_IMODE(mozilla_src.stat().st_mode) == 0o644
    assert any(
        argv == ("/usr/bin/apt-get", "-y", "install", "--", "firefox")
        for argv, _ in runner.calls
    )

    # 3. Google Chrome removes legacy .list, disables repo_add_once, and installs google-chrome-stable.
    runner.calls.clear()
    ch_res = asyncio.run(handlers.run_system_repair("install-browser-chrome-apt", False))
    assert ch_res.ok is True
    assert not legacy_chrome.exists()
    assert (sources_dir / "google-chrome.sources").is_file()
    assert 'repo_add_once="false"' in (apt_root / "etc" / "default" / "google-chrome").read_text(
        encoding="utf-8"
    )
    assert any(
        argv == ("/usr/bin/apt-get", "-y", "install", "--", "google-chrome-stable")
        for argv, _ in runner.calls
    )

    # 4. Brave APT writes brave-browser-release.sources with Architectures: amd64.
    runner.calls.clear()
    br_res = asyncio.run(handlers.run_system_repair("install-browser-brave-apt", False))
    assert br_res.ok is True
    assert "Architectures: amd64" in (sources_dir / "brave-browser-release.sources").read_text(
        encoding="utf-8"
    )
    assert any(
        argv == ("/usr/bin/apt-get", "-y", "install", "--", "brave-browser")
        for argv, _ in runner.calls
    )

    # 5. Chromium Flatpak installs org.chromium.Chromium from Flathub and errors if Flathub absent.
    runner.calls.clear()
    cr_res = asyncio.run(handlers.run_system_repair("install-browser-chromium-flatpak", False))
    assert cr_res.ok is True
    assert any(argv[-1] == "org.chromium.Chromium" for argv, _ in runner.calls)

    flathub_enabled["ok"] = False
    cr_fail = asyncio.run(handlers.run_system_repair("install-browser-chromium-flatpak", False))
    assert cr_fail.ok is False and "Flathub" in cr_fail.message


def test_daemon_broken_timeshift_and_snapper_snapshot_safety_guards(tmp_path: Path) -> None:
    import time

    now = time.time()
    old_ts = now - 3600

    # --- Timeshift layout ---
    ts_root = tmp_path / "timeshift"
    snaps = ts_root / "snapshots"
    daily = ts_root / "snapshots-daily"
    snaps.mkdir(parents=True)
    daily.mkdir(parents=True)

    valid_snap = snaps / "2026-12-26_10-00-00"
    valid_snap.mkdir()
    (valid_snap / "info.json").write_text('{"created": "1766718000"}', encoding="utf-8")
    os.utime(valid_snap / "info.json", (old_ts, old_ts))
    os.utime(valid_snap, (old_ts, old_ts))

    tagged_snap = snaps / "2026-12-26_11-00-00"
    tagged_snap.mkdir()
    os.utime(tagged_snap, (old_ts, old_ts))
    (daily / "2026-12-26_11-00-00").symlink_to(tagged_snap)

    fresh_snap = snaps / "2026-12-27_10-00-00"
    fresh_snap.mkdir()
    (fresh_snap / "rsync-log").write_text("in progress\n", encoding="utf-8")

    broken_snap = snaps / "2026-12-27_09-00-00"
    broken_snap.mkdir()
    (broken_snap / "rsync-log").write_text("aborted\n", encoding="utf-8")
    os.utime(broken_snap / "rsync-log", (old_ts, old_ts))
    os.utime(broken_snap, (old_ts, old_ts))

    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    mountinfo = tmp_path / "mountinfo"
    mountinfo.write_text(
        "25 1 259:5 / / rw,relatime - ext4 /dev/nvme0n1p5 rw\n",
        encoding="utf-8",
    )

    # 1. While timeshift process is running, daemon refuses cleanly and preserves everything.
    active_pid = proc_root / "4242"
    active_pid.mkdir()
    (active_pid / "comm").write_text("timeshift\n", encoding="utf-8")

    runner = _FakeDaemonRunner(available={"snapper", "btrfs"})
    handlers = build_default_daemon_handlers(
        runner=runner,
        timeshift_root=ts_root,
        snapper_root=tmp_path / "snapper_snaps",
        proc_root=proc_root,
        mountinfo_path=mountinfo,
    )
    assert handlers.clean_system_target is not None
    busy_res = asyncio.run(handlers.clean_system_target("timeshift-broken-snapshots", False))
    assert busy_res.ok is False
    assert "currently running" in busy_res.message.lower()
    assert broken_snap.exists()

    # Stop mock timeshift process.
    (active_pid / "comm").unlink()
    active_pid.rmdir()

    # 2. Dry run finds ONLY broken_snap.
    dry_ts = asyncio.run(handlers.clean_system_target("timeshift-broken-snapshots", True))
    assert dry_ts.ok is True and dry_ts.dry_run is True
    assert dry_ts.details["incomplete_snapshots"] == ["2026-12-27_09-00-00"]
    assert broken_snap.exists()

    # 3. Live run deletes ONLY broken_snap; valid, tagged, and fresh snapshots remain untouched.
    live_ts = asyncio.run(handlers.clean_system_target("timeshift-broken-snapshots", False))
    assert live_ts.ok is True
    assert live_ts.details["removed"] == ["2026-12-27_09-00-00"]
    assert not broken_snap.exists()
    assert valid_snap.is_dir()
    assert tagged_snap.is_dir()
    assert fresh_snap.is_dir()

    # --- Snapper Btrfs layout ---
    sn_root = tmp_path / "snapper_snaps"
    sn_root.mkdir()
    mountinfo.write_text(
        "25 1 0:26 / / rw,relatime - btrfs /dev/nvme0n1p5 rw,subvol=/.snapshots/12/snapshot\n",
        encoding="utf-8",
    )

    sn_valid = sn_root / "10"
    sn_valid.mkdir()
    (sn_valid / "info.xml").write_text("<snapshot><num>10</num></snapshot>", encoding="utf-8")
    os.utime(sn_valid / "info.xml", (old_ts, old_ts))
    os.utime(sn_valid, (old_ts, old_ts))

    sn_tracked = sn_root / "11"
    sn_tracked.mkdir()
    os.utime(sn_tracked, (old_ts, old_ts))

    sn_booted = sn_root / "12"
    sn_booted.mkdir()
    os.utime(sn_booted, (old_ts, old_ts))

    sn_orphan = sn_root / "13"
    (sn_orphan / "snapshot").mkdir(parents=True)
    os.utime(sn_orphan / "snapshot", (old_ts, old_ts))
    os.utime(sn_orphan, (old_ts, old_ts))

    btrfs_deleted: list[str] = []

    def _snapper_respond(argv: tuple[str, ...]) -> CommandResult:
        if argv == ("/usr/bin/snapper", "--no-dbus", "list", "--columns", "number"):
            return CommandResult(0, " #\n--\n 0\n10\n11*\n", "")
        if argv[:4] == ("/usr/bin/btrfs", "subvolume", "delete", "--"):
            target = Path(argv[4])
            btrfs_deleted.append(str(target))
            target.rmdir()
            return CommandResult(0, "Delete subvolume\n", "")
        return CommandResult(0, "", "")

    sn_runner = _FakeDaemonRunner(available={"snapper", "btrfs"}, handler=_snapper_respond)
    sn_handlers = build_default_daemon_handlers(
        runner=sn_runner,
        timeshift_root=ts_root,
        snapper_root=sn_root,
        proc_root=proc_root,
        mountinfo_path=mountinfo,
    )
    assert sn_handlers.clean_system_target is not None
    live_sn = asyncio.run(sn_handlers.clean_system_target("snapper-broken-snapshots", False))
    assert live_sn.ok is True
    assert live_sn.details["removed"] == ["13"]
    assert btrfs_deleted == [str(sn_orphan / "snapshot")]
    assert not sn_orphan.exists()
    assert sn_valid.is_dir() and sn_tracked.is_dir() and sn_booted.is_dir()


def test_daemon_reports_already_up_to_date_honestly(tmp_path: Path) -> None:
    apt_noop_stdout = (
        "Reading package lists...\n"
        "Building dependency tree...\n"
        "nvidia-driver-580 is already the newest version (580.196.07-0ubuntu1).\n"
        "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
    )

    def _respond(argv: tuple[str, ...]) -> CommandResult:
        if argv == ("/usr/bin/ubuntu-drivers", "devices"):
            return CommandResult(0, "driver   : nvidia-driver-580 - distro non-free recommended\n", "")
        if argv[:3] == ("/usr/bin/apt-get", "-y", "install"):
            return CommandResult(0, apt_noop_stdout, "")
        if argv == ("/usr/bin/flatpak", "remotes", "--columns=name"):
            return CommandResult(0, "flathub\n", "")
        if argv[:2] == ("/usr/bin/flatpak", "install"):
            return CommandResult(0, "Skipping: com.valvesoftware.Steam is already installed\n", "")
        if argv[:3] == ("/usr/bin/dpkg-query", "-W", "-f=${Status}"):
            return CommandResult(0, "install ok installed", "")
        return CommandResult(0, "", "")

    runner = _FakeDaemonRunner(
        available={"ubuntu-drivers", "apt-get", "flatpak", "dpkg-query", "apt-cache"},
        handler=_respond,
    )
    handlers = _make_handlers(tmp_path, runner)
    assert handlers.set_gpu_driver is not None
    assert handlers.run_system_repair is not None

    gpu_res = asyncio.run(handlers.set_gpu_driver("nvidia-proprietary", False))
    assert gpu_res.ok is True
    assert gpu_res.details["changed"] is False
    assert gpu_res.details["reboot_required"] is False
    assert "already installed and up to date" in gpu_res.message.lower()

    ts_res = asyncio.run(handlers.run_system_repair("install-timeshift", False))
    assert ts_res.ok is True
    assert ts_res.details["changed"] is False
    assert "already installed and up to date" in ts_res.message.lower()

    fp_res = asyncio.run(handlers.run_system_repair("install-steam-flatpak", False))
    assert fp_res.ok is True
    assert fp_res.details["changed"] is False
    assert "already installed" in fp_res.message.lower()


def test_with_apt_lock_timeout_injects_only_on_real_apt_get() -> None:
    """Real apt-get commands receive DPkg::Lock::Timeout; simulations & other tools stay untouched."""
    from unikit.daemon.handlers import APT_LOCK_TIMEOUT_SECONDS, with_apt_lock_timeout

    real_cmd = ["/usr/bin/apt-get", "-y", "install", "--", "gamemode", "mangohud"]
    assert with_apt_lock_timeout(real_cmd) == [
        "/usr/bin/apt-get",
        "-o",
        f"DPkg::Lock::Timeout={APT_LOCK_TIMEOUT_SECONDS}",
        "-y",
        "install",
        "--",
        "gamemode",
        "mangohud",
    ]

    sim_cmd = ["/usr/bin/apt-get", "-s", "-y", "remove", "--", "vlc"]
    assert with_apt_lock_timeout(sim_cmd) == sim_cmd

    already_set = ["/usr/bin/apt-get", "-o", "DPkg::Lock::Timeout=30", "-y", "update"]
    assert with_apt_lock_timeout(already_set) == already_set

    non_apt = ["/usr/bin/dpkg", "--configure", "-a"]
    assert with_apt_lock_timeout(non_apt) == non_apt


def test_waydroid_setup_and_arm_translation_install_switch_remove(tmp_path: Path) -> None:
    """Verify Waydroid repo setup, SHA-256 + Zip Slip guards, libhoudini <-> libndk switch & removal."""
    import hashlib
    import zipfile

    from unikit.daemon.handlers import WAYDROID_ARM_SPECS

    apt_root = tmp_path / "apt-root"
    wd_root = tmp_path / "waydroid-root"
    os_release = tmp_path / "os-release"
    os_release.write_text('NAME="Ubuntu"\nUBUNTU_CODENAME=resolute\n', encoding="utf-8")

    # Legacy .list should be cleaned up when DEB822 .sources is written.
    legacy_list = apt_root / "etc" / "apt" / "sources.list.d" / "waydroid.list"
    legacy_list.parent.mkdir(parents=True)
    legacy_list.write_text("deb https://repo.waydro.id/ noble main\n", encoding="utf-8")

    # Create synthetic prebuilt archives for libhoudini, libndk, and a malicious Zip Slip archive.
    archives_dir = tmp_path / "archives"
    archives_dir.mkdir()

    def _make_zip(name: str, entries: dict[str, bytes]) -> tuple[Path, str]:
        zp = archives_dir / name
        with zipfile.ZipFile(zp, "w") as zf:
            for rel, data in entries.items():
                zf.writestr(rel, data)
        return zp, hashlib.sha256(zp.read_bytes()).hexdigest()

    houdini_zip, houdini_sha = _make_zip(
        "houdini.zip",
        {
            "repo-abc/prebuilts/bin/houdini64": b"ELF-HOUDINI64",
            "repo-abc/prebuilts/lib64/libhoudini.so": b"ELF-LIBHOUDINI",
            "repo-abc/prebuilts/etc/binfmt_misc/arm64_exe": b"binfmt",
        },
    )
    ndk_zip, ndk_sha = _make_zip(
        "ndk.zip",
        {
            "repo-def/prebuilts/bin/ndk_translation_program_runner_binfmt_misc_arm64": b"ELF-NDK",
            "repo-def/prebuilts/lib64/libndk_translation.so": b"ELF-LIBNDK",
            "repo-def/prebuilts/etc/init/ndk_translation.rc": b"on early-init\n",
        },
    )
    evil_zip, evil_sha = _make_zip(
        "evil.zip",
        {
            "repo-evil/prebuilts/../../etc/pwned": b"BAD",
        },
    )

    test_specs = {
        "libhoudini": {**WAYDROID_ARM_SPECS["libhoudini"], "url": "https://example.test/h.zip", "sha256": houdini_sha},
        "libndk": {**WAYDROID_ARM_SPECS["libndk"], "url": "https://example.test/n.zip", "sha256": ndk_sha},
    }
    download_map: dict[str, Path] = {
        "https://example.test/h.zip": houdini_zip,
        "https://example.test/n.zip": ndk_zip,
    }

    def _respond(argv: tuple[str, ...]) -> CommandResult:
        if argv[0] == "/usr/bin/curl" and "-o" in argv:
            out_path = Path(argv[argv.index("-o") + 1])
            url = argv[-1]
            if url.endswith("waydroid.gpg"):
                out_path.write_bytes(b"FAKE-WAYDROID-GPG-KEY")
                return CommandResult(0, "", "")
            src = download_map[url]
            out_path.write_bytes(src.read_bytes())
            return CommandResult(0, "", "")
        if argv[:3] == ("/usr/bin/waydroid", "init", "-s"):
            (wd_root / "images").mkdir(parents=True, exist_ok=True)
            (wd_root / "images" / "system.img").write_bytes(b"IMG")
            (wd_root / "waydroid.cfg").write_text(
                "[waydroid]\narch = x86_64\nmount_overlays = True\n"
                "system_ota = https://ota.waydro.id/system/lineage/waydroid_x86_64/GAPPS.json\n",
                encoding="utf-8",
            )
            return CommandResult(0, "Initialized", "")
        return CommandResult(0, "", "")

    runner = _FakeDaemonRunner(
        available={"apt-get", "curl", "waydroid", "systemctl"},
        handler=_respond,
    )
    handlers = build_default_daemon_handlers(
        runner=runner,
        sysfs_root=tmp_path / "sys",
        dns_dropin_path=tmp_path / "dns.conf",
        systemd_unit_dir=tmp_path / "systemd",
        apt_root=apt_root,
        waydroid_root=wd_root,
        os_release_path=os_release,
        waydroid_arm_specs=test_specs,
    )
    assert handlers.run_system_repair is not None

    # 1. Waydroid GAPPS setup dry-run & live.
    dry_setup = asyncio.run(handlers.run_system_repair("setup-waydroid-gapps", True))
    assert dry_setup.ok is True and dry_setup.dry_run is True
    assert dry_setup.details["codename"] == "resolute"

    live_setup = asyncio.run(handlers.run_system_repair("setup-waydroid-gapps", False))
    assert live_setup.ok is True
    sources = apt_root / "etc" / "apt" / "sources.list.d" / "waydroid.sources"
    assert sources.is_file() and "Suites: resolute" in sources.read_text(encoding="utf-8")
    assert (apt_root / "usr" / "share" / "keyrings" / "waydroid.gpg").is_file()
    assert not legacy_list.exists()
    assert any(argv == ("/usr/bin/waydroid", "init", "-s", "GAPPS") for argv, _ in runner.calls)

    # Re-running setup when system.img exists preserves existing image (does not re-run init).
    runner.calls.clear()
    re_setup = asyncio.run(handlers.run_system_repair("setup-waydroid-vanilla", False))
    assert re_setup.ok is True and re_setup.details["already_initialized"] is True
    assert not any(argv[:2] == ("/usr/bin/waydroid", "init") for argv, _ in runner.calls)

    # 2. SHA-256 mismatch aborts safely before modifying Waydroid overlay or waydroid.cfg.
    download_map["https://example.test/h.zip"] = ndk_zip  # wrong digest!
    bad_sha = asyncio.run(handlers.run_system_repair("waydroid-install-libhoudini", False))
    assert bad_sha.ok is False and "checksum mismatch" in bad_sha.message.lower()
    assert not (wd_root / "overlay" / "system" / "lib64" / "libhoudini.so").exists()

    # 3. Zip Slip traversal archive is rejected safely.
    bad_specs = {
        **test_specs,
        "libhoudini": {**test_specs["libhoudini"], "sha256": evil_sha},
    }
    download_map["https://example.test/h.zip"] = evil_zip
    evil_handlers = build_default_daemon_handlers(
        runner=runner,
        apt_root=apt_root,
        waydroid_root=wd_root,
        os_release_path=os_release,
        waydroid_arm_specs=bad_specs,
    )
    assert evil_handlers.run_system_repair is not None
    evil_res = asyncio.run(evil_handlers.run_system_repair("waydroid-install-libhoudini", False))
    assert evil_res.ok is False and "traversal" in evil_res.message.lower()

    # 4. Valid libhoudini install extracts files, writes houdini.rc, updates cfg & runs upgrade -o.
    download_map["https://example.test/h.zip"] = houdini_zip
    runner.calls.clear()
    h_res = asyncio.run(handlers.run_system_repair("waydroid-install-libhoudini", False))
    assert h_res.ok is True
    assert (wd_root / "overlay" / "system" / "lib64" / "libhoudini.so").is_file()
    assert (wd_root / "overlay" / "system" / "etc" / "init" / "houdini.rc").is_file()
    cfg_text = (wd_root / "waydroid.cfg").read_text(encoding="utf-8")
    assert "ro.dalvik.vm.native.bridge = libhoudini.so" in cfg_text
    assert "arm64-v8a,armeabi-v7a" in cfg_text
    assert any(argv == ("/usr/bin/waydroid", "upgrade", "-o") for argv, _ in runner.calls)

    # 5. Switching to libndk cleanly removes libhoudini files (mutual exclusivity).
    n_res = asyncio.run(handlers.run_system_repair("waydroid-install-libndk", False))
    assert n_res.ok is True
    assert not (wd_root / "overlay" / "system" / "lib64" / "libhoudini.so").exists()
    assert not (wd_root / "overlay" / "system" / "etc" / "init" / "houdini.rc").exists()
    assert (wd_root / "overlay" / "system" / "lib64" / "libndk_translation.so").is_file()
    cfg_after = (wd_root / "waydroid.cfg").read_text(encoding="utf-8")
    assert "ro.dalvik.vm.native.bridge = libndk_translation.so" in cfg_after

    # 6. Remove ARM translation cleanly strips overlay files and [properties] bridge keys.
    rm_res = asyncio.run(handlers.run_system_repair("waydroid-remove-arm-translation", False))
    assert rm_res.ok is True
    assert not (wd_root / "overlay" / "system" / "lib64" / "libndk_translation.so").exists()
    cfg_clean = (wd_root / "waydroid.cfg").read_text(encoding="utf-8")
    assert "ro.dalvik.vm.native.bridge" not in cfg_clean
    assert "mount_overlays = True" in cfg_clean


def test_waydroid_gpu_selector_igpu_dgpu_nvidia_guard_software_and_auto(tmp_path: Path) -> None:
    """Verify Waydroid GPU selector across Intel+NVIDIA, Intel+AMD dGPU, SwiftShader, and auto."""
    wd_root = tmp_path / "waydroid-root"
    (wd_root / "images").mkdir(parents=True)
    (wd_root / "images" / "system.img").write_bytes(b"IMG")
    cfg_path = wd_root / "waydroid.cfg"
    cfg_path.write_text(
        "[waydroid]\narch = x86_64\nmount_overlays = True\n\n"
        "[properties]\nro.dalvik.vm.native.bridge = libhoudini.so\n",
        encoding="utf-8",
    )

    dri_dir = tmp_path / "dri-by-path"
    dri_dir.mkdir()
    (dri_dir / "pci-0000:00:02.0-render").symlink_to("../renderD128")
    (dri_dir / "pci-0000:01:00.0-render").symlink_to("../renderD129")

    lspci_intel_nvidia = (
        "0000:00:02.0 VGA compatible controller [0300]: "
        "Intel Corporation Iris Plus Graphics G1 (Ice Lake) [8086:8a56] (rev 07)\n"
        "\tKernel driver in use: i915\n"
        "0000:01:00.0 3D controller [0302]: "
        "NVIDIA Corporation GP108M [GeForce MX330] [10de:1d16] (rev a1)\n"
        "\tKernel driver in use: nvidia\n"
    )
    lspci_intel_amd = (
        "0000:00:02.0 VGA compatible controller [0300]: "
        "Intel Corporation UHD Graphics 770 [8086:4680] (rev 0c)\n"
        "\tKernel driver in use: i915\n"
        "0000:01:00.0 VGA compatible controller [0300]: "
        "Advanced Micro Devices, Inc. [AMD/ATI] Navi 32 [Radeon RX 7700 XT] [1002:747e] (rev c8)\n"
        "\tKernel driver in use: amdgpu\n"
    )

    active_lspci = {"stdout": lspci_intel_nvidia}

    def _respond(argv: tuple[str, ...]) -> CommandResult:
        if argv[0].endswith("lspci"):
            return CommandResult(0, active_lspci["stdout"], "")
        return CommandResult(0, "", "")

    runner = _FakeDaemonRunner(
        available={"lspci", "waydroid", "systemctl"},
        handler=_respond,
    )
    handlers = build_default_daemon_handlers(
        runner=runner,
        waydroid_root=wd_root,
        dri_by_path_dir=dri_dir,
    )
    assert handlers.run_system_repair is not None

    # 1. Intel + NVIDIA hybrid: pin Intel iGPU (/dev/dri/renderD128) cleanly and preserve ARM props.
    igpu_res = asyncio.run(handlers.run_system_repair("waydroid-gpu-igpu", False))
    assert igpu_res.ok is True
    assert igpu_res.details["drm_device"] == "/dev/dri/renderD128"
    cfg_text = cfg_path.read_text(encoding="utf-8")
    assert "drm_device = /dev/dri/renderD128" in cfg_text
    assert "ro.dalvik.vm.native.bridge = libhoudini.so" in cfg_text
    assert "ro.hardware.egl" not in cfg_text
    assert any(argv == ("/usr/bin/waydroid", "upgrade", "-o") for argv, _ in runner.calls)

    # 2. Intel + NVIDIA hybrid: selecting discrete proprietary NVIDIA MUST fail closed.
    nv_dgpu_res = asyncio.run(handlers.run_system_repair("waydroid-gpu-dgpu", False))
    assert nv_dgpu_res.ok is False
    assert "proprietary" in nv_dgpu_res.message.lower()
    assert "nvidia" in nv_dgpu_res.message.lower()
    assert "drm_device = /dev/dri/renderD128" in cfg_path.read_text(encoding="utf-8")

    # 3. Intel + AMD Radeon dGPU: selecting discrete AMD GPU (amdgpu) succeeds and binds renderD129.
    active_lspci["stdout"] = lspci_intel_amd
    amd_dgpu_res = asyncio.run(handlers.run_system_repair("waydroid-gpu-dgpu", False))
    assert amd_dgpu_res.ok is True
    assert amd_dgpu_res.details["drm_device"] == "/dev/dri/renderD129"
    assert "drm_device = /dev/dri/renderD129" in cfg_path.read_text(encoding="utf-8")

    # 4. Software rendering (SwiftShader) clears drm_device and sets swiftshader/default props.
    sw_res = asyncio.run(handlers.run_system_repair("waydroid-gpu-software", False))
    assert sw_res.ok is True
    assert sw_res.details["software_rendering"] is True
    cfg_sw = cfg_path.read_text(encoding="utf-8")
    assert "drm_device" not in cfg_sw
    assert "ro.hardware.gralloc = default" in cfg_sw
    assert "ro.hardware.egl = swiftshader" in cfg_sw
    assert "ro.dalvik.vm.native.bridge = libhoudini.so" in cfg_sw

    # 5. Reset to automatic clears both drm_device and software-render overrides.
    auto_res = asyncio.run(handlers.run_system_repair("waydroid-gpu-auto", False))
    assert auto_res.ok is True
    cfg_auto = cfg_path.read_text(encoding="utf-8")
    assert "drm_device" not in cfg_auto
    assert "ro.hardware.gralloc" not in cfg_auto
    assert "ro.hardware.egl" not in cfg_auto
    assert "ro.dalvik.vm.native.bridge = libhoudini.so" in cfg_auto


def test_daemon_wifi_reset_bluetooth_restart_and_nvidia_sleep(tmp_path: Path) -> None:
    """Verify whitelisted wifi-reset, bluetooth-restart, and nvidia-sleep-enable daemon handlers."""
    lspci_wifi = (
        "0000:00:14.3 Network controller [0280]: Intel Corporation Ice Lake CNVi WiFi [8086:34f0]\n"
        "\tKernel modules: iwlwifi\n"
    )

    def _respond(argv: tuple[str, ...]) -> CommandResult:
        if argv[0].endswith("lspci"):
            return CommandResult(0, lspci_wifi, "")
        if argv[:2] == ("/usr/bin/systemctl", "list-unit-files"):
            return CommandResult(0, f"{argv[2]} disabled\n", "")
        return CommandResult(0, "", "")

    runner = _FakeDaemonRunner(
        available={"lspci", "rfkill", "modprobe", "systemctl"},
        handler=_respond,
    )
    handlers = build_default_daemon_handlers(runner=runner, sysfs_root=tmp_path)
    assert handlers.run_system_repair is not None

    # 1. wifi-reset detects iwlwifi even after failed probe, unblocks rfkill, reloads & restarts NM.
    wifi_res = asyncio.run(handlers.run_system_repair("wifi-reset", False))
    assert wifi_res.ok is True
    assert wifi_res.details["detected_wifi_drivers"] == ["iwlwifi"]
    assert ("/usr/bin/rfkill", "unblock", "wifi") in [c[0] for c in runner.calls]
    assert ("/usr/bin/modprobe", "-r", "iwlmvm") in [c[0] for c in runner.calls]
    assert ("/usr/bin/modprobe", "iwlwifi") in [c[0] for c in runner.calls]
    assert ("/usr/bin/systemctl", "restart", "NetworkManager") in [c[0] for c in runner.calls]

    # 2. bluetooth-restart unblocks bluetooth and restarts bluetooth.service.
    runner.calls.clear()
    bt_res = asyncio.run(handlers.run_system_repair("bluetooth-restart", False))
    assert bt_res.ok is True
    assert ("/usr/bin/rfkill", "unblock", "bluetooth") in [c[0] for c in runner.calls]
    assert ("/usr/bin/systemctl", "restart", "bluetooth.service") in [c[0] for c in runner.calls]

    # 3. nvidia-sleep-enable enables official NVIDIA suspend/hibernate/resume systemd services.
    runner.calls.clear()
    nv_res = asyncio.run(handlers.run_system_repair("nvidia-sleep-enable", False))
    assert nv_res.ok is True
    assert any(
        argv[:2] == ("/usr/bin/systemctl", "enable")
        and "nvidia-suspend.service" in argv
        and "nvidia-resume.service" in argv
        for argv, _ in runner.calls
    )


def test_waydroid_grant_storage_access_daemon_handler(tmp_path: Path) -> None:
    """Verify safe POSIX ACL grant on ~/.local/share/waydroid/data/media/0 via daemon."""
    fake_home = tmp_path / "home" / "vmuser"
    storage_dir = fake_home / ".local" / "share" / "waydroid" / "data" / "media" / "0"
    storage_dir.mkdir(parents=True)

    runner = _FakeDaemonRunner(available={"setfacl"})
    handlers = build_default_daemon_handlers(
        runner=runner,
        caller_username="vmuser",
        caller_home_dir=fake_home,
    )
    assert handlers.run_system_repair is not None

    dry_res = asyncio.run(handlers.run_system_repair("waydroid-grant-storage-access", True))
    assert dry_res.ok is True and dry_res.dry_run is True
    assert str(storage_dir) in dry_res.message

    live_res = asyncio.run(handlers.run_system_repair("waydroid-grant-storage-access", False))
    assert live_res.ok is True
    cmds = [argv for argv, _ in runner.calls]
    assert ("/usr/bin/setfacl", "-m", "u:vmuser:rx", "--", str(storage_dir.parent)) in cmds
    assert ("/usr/bin/setfacl", "-R", "-m", "u:vmuser:rwx", "--", str(storage_dir)) in cmds
    assert ("/usr/bin/setfacl", "-R", "-d", "-m", "u:vmuser:rwx", "--", str(storage_dir)) in cmds




