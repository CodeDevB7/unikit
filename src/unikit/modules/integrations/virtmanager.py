"""Virt-Manager (QEMU/KVM + libvirt) setup, diagnostics, and network/group fixes for Ubuntu."""

from __future__ import annotations

import asyncio
import grp
import os
import pwd
import re
import shutil
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner
from unikit.core.dbus_client import PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import CancellationToken, ProgressEvent

VM_LOW_SPACE_BYTES = 25 * 1024**3
_VIRSH_VM_LINE_RE = re.compile(r"\A\s*([^\s]+)\s+(.+?)\s{2,}(.+?)\s*\Z")


class VirtManagerError(RuntimeError):
    """Base exception for Virt-Manager / KVM operations."""


@dataclass(frozen=True, slots=True)
class VirtManagerStatus:
    """Read-only Ubuntu KVM / libvirt / Virt-Manager readiness snapshot."""

    cpu_virt_supported: bool
    cpu_virt_extension: str
    dev_kvm_exists: bool
    kvm_usable: bool
    virt_manager_installed: bool
    libvirt_daemon_installed: bool
    qemu_installed: bool
    ovmf_installed: bool
    swtpm_installed: bool
    libvirtd_active: bool
    default_network_defined: bool
    default_network_active: bool
    default_network_autostart: bool
    user_in_libvirt_group: bool
    user_in_kvm_group: bool
    ufw_active: bool
    images_free_bytes: int | None
    vms: tuple[dict[str, str], ...]
    warnings: tuple[str, ...]
    tips: tuple[str, ...]
    summary: str


def _check_cancelled(token: CancellationToken | None, operation: str) -> None:
    if token is not None and token.is_cancelled:
        raise asyncio.CancelledError(f"Virt-Manager {operation} cancelled by user.")


def _parse_cpu_virt(cpuinfo_text: str) -> tuple[bool, str]:
    for line in cpuinfo_text.splitlines():
        if not line.lower().startswith("flags"):
            continue
        flags = set(line.partition(":")[2].split())
        if "vmx" in flags:
            return True, "VT-x (Intel)"
        if "svm" in flags:
            return True, "AMD-V (AMD)"
    return False, "none"


def _parse_virsh_list(stdout: str) -> list[dict[str, str]]:
    vms: list[dict[str, str]] = []
    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("Id") or set(stripped) <= {"-", " "}:
            continue
        match = _VIRSH_VM_LINE_RE.match(line)
        if not match:
            continue
        vms.append(
            {
                "id": match.group(1).strip(),
                "name": match.group(2).strip(),
                "state": match.group(3).strip(),
            }
        )
    return vms


def _parse_virsh_net_info(stdout: str) -> tuple[bool, bool]:
    active = False
    autostart = False
    for line in stdout.splitlines():
        key, sep, val = line.partition(":")
        if not sep:
            continue
        k = key.strip().lower()
        v = val.strip().lower()
        if k == "active":
            active = v == "yes"
        elif k == "autostart":
            autostart = v == "yes"
    return active, autostart


def _current_user_groups() -> set[str]:
    names: set[str] = set()
    try:
        user = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        user = ""
    for gid in os.getgroups():
        try:
            names.add(grp.getgrgid(gid).gr_name)
        except KeyError:
            continue
    if user:
        for entry in grp.getgrall():
            if user in entry.gr_mem:
                names.add(entry.gr_name)
    return names


class VirtManagerController:
    """Inspects Ubuntu KVM/libvirt readiness and delegates setup/fixes to the daemon."""

    def __init__(
        self,
        *,
        engine: UniKitEngine | None = None,
        runner: CommandRunner | None = None,
        daemon_client: PrivilegedDaemonClient | None = None,
        cpuinfo_path: Path = Path("/proc/cpuinfo"),
        dev_kvm_path: Path = Path("/dev/kvm"),
        images_dir: Path = Path("/var/lib/libvirt/images"),
        groups_fn: Callable[[], set[str]] | None = None,
        disk_usage_fn: Callable[[str | Path], Any] = shutil.disk_usage,
    ) -> None:
        self.engine = engine or UniKitEngine()
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._daemon_client = daemon_client
        self._cpuinfo_path = cpuinfo_path
        self._dev_kvm_path = dev_kvm_path
        self._images_dir = images_dir
        self._groups_fn = groups_fn or _current_user_groups
        self._disk_usage = disk_usage_fn

    async def _list_installed_dpkg_names(
        self, *, token: CancellationToken | None = None
    ) -> set[str]:
        if self._runner.which("dpkg-query") is None:
            return set()
        res = await self._runner.run(
            ["dpkg-query", "-W", "-f=${Package}\t${Status}\n"],
            token=token,
        )
        if res.returncode != 0:
            return set()
        installed: set[str] = set()
        for line in res.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) >= 2 and "install ok installed" in parts[1]:
                installed.add(parts[0].strip())
        return installed

    async def inspect_status(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> VirtManagerStatus:
        """Inspect CPU VT-x/AMD-V, /dev/kvm, packages, libvirtd, default network, and groups."""
        _check_cancelled(token, "status inspection")

        def _read_hw_sync() -> tuple[bool, str, bool, set[str], int | None]:
            cpu_supported = False
            cpu_ext = "none"
            if self._cpuinfo_path.is_file():
                try:
                    raw = self._cpuinfo_path.read_text(encoding="utf-8", errors="replace")
                    cpu_supported, cpu_ext = _parse_cpu_virt(raw)
                except OSError:
                    pass
            kvm_dev = self._dev_kvm_path.exists()
            user_groups = self._groups_fn()
            free_bytes: int | None = None
            target_dir = self._images_dir if self._images_dir.exists() else Path("/")
            try:
                free_bytes = int(self._disk_usage(target_dir).free)
            except OSError:
                free_bytes = None
            return cpu_supported, cpu_ext, kvm_dev, user_groups, free_bytes

        cpu_supported, cpu_ext, dev_kvm_exists, user_groups, images_free_bytes = (
            await asyncio.to_thread(_read_hw_sync)
        )
        kvm_usable = cpu_supported and dev_kvm_exists

        installed_pkgs = await self._list_installed_dpkg_names(token=token)
        virt_manager_installed = (
            "virt-manager" in installed_pkgs or self._runner.which("virt-manager") is not None
        )
        libvirt_daemon_installed = "libvirt-daemon-system" in installed_pkgs
        qemu_installed = bool(
            {"qemu-system-x86", "qemu-kvm"} & installed_pkgs
            or self._runner.which("qemu-system-x86_64") is not None
        )
        ovmf_installed = "ovmf" in installed_pkgs
        swtpm_installed = "swtpm" in installed_pkgs and "swtpm-tools" in installed_pkgs

        libvirtd_active = False
        if self._runner.which("systemctl") is not None:
            for unit in ("libvirtd.service", "libvirtd.socket"):
                res = await self._runner.run(["systemctl", "is-active", unit], token=token)
                if res.returncode == 0 and res.stdout.strip() == "active":
                    libvirtd_active = True
                    break

        in_libvirt = "libvirt" in user_groups
        in_kvm = "kvm" in user_groups

        default_net_defined = False
        default_net_active = False
        default_net_autostart = False
        vms: list[dict[str, str]] = []
        # Only query qemu:///system when libvirtd is active and the user has group access,
        # so read-only status checks never trigger an interactive PolicyKit prompt.
        if (
            self._runner.which("virsh") is not None
            and libvirtd_active
            and (in_libvirt or os.geteuid() == 0)
        ):
            net_res = await self._runner.run(
                ["virsh", "--connect", "qemu:///system", "net-info", "default"],
                token=token,
                timeout_seconds=10.0,
            )
            if net_res.returncode == 0:
                default_net_defined = True
                default_net_active, default_net_autostart = _parse_virsh_net_info(net_res.stdout)

            vm_res = await self._runner.run(
                ["virsh", "--connect", "qemu:///system", "list", "--all"],
                token=token,
                timeout_seconds=10.0,
            )
            if vm_res.returncode == 0:
                vms = _parse_virsh_list(vm_res.stdout)

        ufw_active = False
        if self._runner.which("ufw") is not None:
            ufw_res = await self._runner.run(["ufw", "status"], token=token, timeout_seconds=10.0)
            if ufw_res.returncode == 0 and "status: active" in ufw_res.stdout.lower():
                ufw_active = True

        warnings: list[str] = []
        if not cpu_supported:
            warnings.append(
                "CPU hardware virtualization (Intel VT-x / AMD-V) was not detected. "
                "VMs will fall back to slow software emulation unless enabled in BIOS/UEFI."
            )
        elif not dev_kvm_exists:
            warnings.append(
                f"CPU supports {cpu_ext}, but /dev/kvm is missing. Enable Intel VT-x / AMD-V "
                "in your BIOS/UEFI firmware settings."
            )
        if virt_manager_installed and not libvirt_daemon_installed:
            warnings.append(
                "virt-manager is installed without 'libvirt-daemon-system'. Local QEMU/KVM "
                "connections will fail until the full libvirt stack is installed."
            )
        if libvirt_daemon_installed and not libvirtd_active:
            warnings.append(
                "The libvirtd service is not running. Use 'Fix Default Network & Service' "
                "to enable and start libvirtd."
            )
        if libvirt_daemon_installed and (not in_libvirt or not in_kvm):
            missing = [g for g, ok in (("libvirt", in_libvirt), ("kvm", in_kvm)) if not ok]
            warnings.append(
                f"Your user is not in the {', '.join(missing)} group(s). Run 'Add User to "
                "libvirt & kvm Groups' and log out/in to avoid repeated password prompts."
            )
        if libvirtd_active and in_libvirt and (not default_net_active or not default_net_autostart):
            warnings.append(
                "Libvirt 'default' NAT network (virbr0) is inactive or not set to autostart. "
                "VMs may fail to start or lack internet until you run 'Fix Default Network'."
            )
        if virt_manager_installed and (not ovmf_installed or not swtpm_installed):
            warnings.append(
                "UEFI (ovmf) or TPM 2.0 (swtpm + swtpm-tools) is missing; Windows 11 and "
                "modern UEFI VMs require both."
            )
        if images_free_bytes is not None and images_free_bytes < VM_LOW_SPACE_BYTES:
            free_gib = images_free_bytes / (1024**3)
            warnings.append(
                f"Only {free_gib:.1f} GiB free for VM storage (/var/lib/libvirt/images). "
                "Keep VM disk images compact or create a storage pool on a larger partition."
            )

        tips = (
            (
                "Never install the standalone 'dnsmasq' package on Ubuntu (it conflicts with "
                "systemd-resolved); UniKit uses 'dnsmasq-base' via libvirt-daemon-system."
            ),
            (
                "For Windows 11 VMs, select UEFI (OVMF) + TPM 2.0 (swtpm) and attach the "
                "official VirtIO guest drivers ISO for fast storage and display."
            ),
        )

        stack_ready = (
            virt_manager_installed
            and libvirt_daemon_installed
            and qemu_installed
            and ovmf_installed
            and swtpm_installed
        )
        summary = (
            f"KVM: {'ready (' + cpu_ext + ')' if kvm_usable else 'unavailable'} | "
            f"Stack: {'installed' if stack_ready else 'incomplete'} | "
            f"libvirtd: {'active' if libvirtd_active else 'inactive'} | "
            f"default net: {'active' if default_net_active else 'inactive'}"
        )

        return VirtManagerStatus(
            cpu_virt_supported=cpu_supported,
            cpu_virt_extension=cpu_ext,
            dev_kvm_exists=dev_kvm_exists,
            kvm_usable=kvm_usable,
            virt_manager_installed=virt_manager_installed,
            libvirt_daemon_installed=libvirt_daemon_installed,
            qemu_installed=qemu_installed,
            ovmf_installed=ovmf_installed,
            swtpm_installed=swtpm_installed,
            libvirtd_active=libvirtd_active,
            default_network_defined=default_net_defined,
            default_network_active=default_net_active,
            default_network_autostart=default_net_autostart,
            user_in_libvirt_group=in_libvirt,
            user_in_kvm_group=in_kvm,
            ufw_active=ufw_active,
            images_free_bytes=images_free_bytes,
            vms=tuple(vms),
            warnings=tuple(warnings),
            tips=tips,
            summary=summary,
        )

    async def _call_daemon_repair(
        self,
        repair_action: str,
        *,
        dry_run: bool,
        token: CancellationToken,
    ) -> object:
        if self._daemon_client is not None:
            return await self._daemon_client.run_system_repair(
                repair_action, dry_run=dry_run, token=token
            )
        async with PrivilegedDaemonClient() as client:
            return await client.run_system_repair(repair_action, dry_run=dry_run, token=token)

    def setup_stack_job(
        self,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Install & configure Ubuntu Virt-Manager, QEMU/KVM, libvirt, OVMF, swtpm & default net."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        "Dry run: would install virt-manager, libvirt-daemon-system, "
                        "qemu-system-x86, ovmf, swtpm, swtpm-tools, enable libvirtd, "
                        "start/autostart 'default' NAT network, and add your user to libvirt & kvm."
                    ),
                    percent=95.0,
                    payload={"action": "setup-virt-manager", "dry_run": True, "ok": True},
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    "Installing Virt-Manager, QEMU/KVM, libvirt, OVMF, and swtpm "
                    "(enter administrator password if prompted; may take 1-3 minutes)..."
                ),
                percent=None,
            )
            response = await self._call_daemon_repair(
                "setup-virt-manager", dry_run=False, token=cancel_token
            )
            yield ProgressEvent(
                job_id=job_id,
                message=getattr(response, "message", "Virt-Manager setup finished."),
                percent=95.0,
                payload={
                    "action": "setup-virt-manager",
                    "ok": getattr(response, "ok", True),
                    "dry_run": False,
                    "details": getattr(response, "details", {}),
                },
            )

        return self.engine.run_job(
            action="virtmanager.setup",
            target="virt-manager",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def fix_network_job(
        self,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Enable libvirtd, start/autostart 'default' NAT network (virbr0), and add UFW rules."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        "Dry run: would enable/start libvirtd, define/start/autostart libvirt "
                        "'default' network (virbr0), and allow virbr0 traffic in UFW if active."
                    ),
                    percent=95.0,
                    payload={"action": "virt-manager-fix-network", "dry_run": True, "ok": True},
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message="Configuring libvirtd, default NAT network (virbr0), and UFW rules...",
                percent=None,
            )
            response = await self._call_daemon_repair(
                "virt-manager-fix-network", dry_run=False, token=cancel_token
            )
            yield ProgressEvent(
                job_id=job_id,
                message=getattr(response, "message", "Virt-Manager network fix completed."),
                percent=95.0,
                payload={
                    "action": "virt-manager-fix-network",
                    "ok": getattr(response, "ok", True),
                    "dry_run": False,
                    "details": getattr(response, "details", {}),
                },
            )

        return self.engine.run_job(
            action="virtmanager.fix_network",
            target="virbr0",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def fix_user_groups_job(
        self,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Add the authenticated calling user to the 'libvirt' and 'kvm' groups via daemon."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        "Dry run: would add your desktop user account to the 'libvirt' and "
                        "'kvm' groups (requires logging out and back in to take effect)."
                    ),
                    percent=95.0,
                    payload={"action": "virt-manager-fix-groups", "dry_run": True, "ok": True},
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message="Adding your user account to 'libvirt' and 'kvm' groups...",
                percent=None,
            )
            response = await self._call_daemon_repair(
                "virt-manager-fix-groups", dry_run=False, token=cancel_token
            )
            yield ProgressEvent(
                job_id=job_id,
                message=getattr(response, "message", "User groups updated."),
                percent=95.0,
                payload={
                    "action": "virt-manager-fix-groups",
                    "ok": getattr(response, "ok", True),
                    "dry_run": False,
                    "details": getattr(response, "details", {}),
                },
            )

        return self.engine.run_job(
            action="virtmanager.fix_groups",
            target="libvirt,kvm",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )


__all__ = [
    "VM_LOW_SPACE_BYTES",
    "VirtManagerController",
    "VirtManagerError",
    "VirtManagerStatus",
]
