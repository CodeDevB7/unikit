"""Read-only ZRAM memory compression diagnostics & drop-in renderer (systemd-zram-generator).

Uses the official /etc/systemd/zram-generator.conf.d/99-unikit-zram.conf drop-in path
so existing disk swapfiles and /etc/fstab are never touched. Privileged installation and
service activation are performed strictly by org.unikit.Daemon.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner
from unikit.core.events import CancellationToken

ZRAM_DROPIN_PATH = Path("/etc/systemd/zram-generator.conf.d/99-unikit-zram.conf")
ZRAM_DEFAULT_SIZE_EXPR = "min(ram / 2, 8192)"
ZRAM_DEFAULT_ALGO = "zstd"
ZRAM_DEFAULT_PRIORITY = 100


@dataclass(frozen=True, slots=True)
class ZramStatus:
    """Read-only snapshot of host RAM, ZRAM compression, disk swap, and package readiness."""

    generator_installed: bool
    legacy_zram_config_installed: bool
    dropin_present: bool
    active: bool
    device_name: str
    algorithm: str
    disksize_bytes: int
    orig_data_bytes: int
    compr_data_bytes: int
    mem_total_bytes: int
    disk_swap_bytes: int
    summary: str

    @property
    def compression_ratio(self) -> float | None:
        if self.orig_data_bytes > 0 and self.compr_data_bytes > 0:
            return self.orig_data_bytes / self.compr_data_bytes
        return None


def render_zram_dropin(
    *,
    size_expr: str = ZRAM_DEFAULT_SIZE_EXPR,
    algorithm: str = ZRAM_DEFAULT_ALGO,
    swap_priority: int = ZRAM_DEFAULT_PRIORITY,
) -> str:
    """Render a safe systemd-zram-generator drop-in configuration."""
    return (
        "# Managed by UniKit — ZRAM Memory Compression (systemd-zram-generator)\n"
        "# Safe drop-in; does not modify /etc/fstab or existing disk swapfiles.\n"
        "[zram0]\n"
        f"zram-size = {size_expr}\n"
        f"compression-algorithm = {algorithm}\n"
        f"swap-priority = {int(swap_priority)}\n"
    )


def parse_mem_total_bytes(meminfo_text: str) -> int:
    """Parse MemTotal (kB) from /proc/meminfo into bytes."""
    for line in meminfo_text.splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1]) * 1024
    return 0


def parse_zramctl_output(stdout: str) -> tuple[str, str, int, int, int] | None:
    """Parse `zramctl --bytes --noheadings --output NAME,ALGORITHM,DISKSIZE,DATA,COMPR`."""
    for line in stdout.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        name = parts[0].strip()
        algo = parts[1].strip()
        try:
            disksize = int(parts[2])
            orig_data = int(parts[3])
            compr_data = int(parts[4])
        except ValueError:
            continue
        if disksize > 0:
            return name, algo, disksize, orig_data, compr_data
    return None


def parse_swapon_output(stdout: str) -> tuple[bool, int]:
    """Parse `swapon --show=NAME,TYPE,SIZE,USED,PRIO --noheadings --bytes` -> (zram_active, disk_swap_bytes)."""
    zram_active = False
    disk_swap_bytes = 0
    for line in stdout.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        name = parts[0].strip()
        size_val = int(parts[2]) if parts[2].isdigit() else 0
        if "zram" in name:
            zram_active = True
        else:
            disk_swap_bytes += size_val
    return zram_active, disk_swap_bytes


class ZramBackend:
    """Read-only inspector for systemd-zram-generator memory compression."""

    def __init__(
        self,
        *,
        runner: CommandRunner | None = None,
        dropin_path: Path = ZRAM_DROPIN_PATH,
        meminfo_path: Path = Path("/proc/meminfo"),
    ) -> None:
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._dropin_path = dropin_path
        self._meminfo_path = meminfo_path

    async def _is_pkg_installed(
        self, pkg: str, *, token: CancellationToken | None
    ) -> bool:
        if self._runner.which("dpkg-query") is None:
            return False
        res = await self._runner.run(
            ["dpkg-query", "-W", "-f=${Status}", "--", pkg],
            token=token,
            timeout_seconds=10.0,
        )
        return res.returncode == 0 and "install ok installed" in res.stdout

    def _read_mem_total(self) -> int:
        try:
            return parse_mem_total_bytes(
                self._meminfo_path.read_text(encoding="utf-8", errors="replace")
            )
        except OSError:
            return 0

    async def inspect_status(self, *, token: CancellationToken | None = None) -> ZramStatus:
        """Inspect ZRAM package status, active compressed swap devices, and RAM size."""
        gen_installed = await self._is_pkg_installed("systemd-zram-generator", token=token)
        legacy_installed = await self._is_pkg_installed("zram-config", token=token)
        dropin_present = await asyncio.to_thread(self._dropin_path.is_file)
        mem_total = await asyncio.to_thread(self._read_mem_total)

        zram_swap_active = False
        disk_swap_bytes = 0
        if self._runner.which("swapon") is not None:
            sw_res = await self._runner.run(
                ["swapon", "--show=NAME,TYPE,SIZE,USED,PRIO", "--noheadings", "--bytes"],
                token=token,
                timeout_seconds=10.0,
            )
            if sw_res.returncode == 0:
                zram_swap_active, disk_swap_bytes = parse_swapon_output(sw_res.stdout)

        dev_name = ""
        algo = ""
        disksize = 0
        orig_data = 0
        compr_data = 0
        if self._runner.which("zramctl") is not None:
            zc_res = await self._runner.run(
                [
                    "zramctl",
                    "--bytes",
                    "--noheadings",
                    "--output",
                    "NAME,ALGORITHM,DISKSIZE,DATA,COMPR",
                ],
                token=token,
                timeout_seconds=10.0,
            )
            if zc_res.returncode == 0:
                parsed = parse_zramctl_output(zc_res.stdout)
                if parsed is not None:
                    dev_name, algo, disksize, orig_data, compr_data = parsed

        active = zram_swap_active or disksize > 0
        ram_gib = mem_total / (1024**3) if mem_total else 0.0

        if legacy_installed and not dropin_present:
            summary = (
                "Legacy 'zram-config' package is installed (remove zram-config first to avoid "
                "conflicts before enabling systemd-zram-generator)."
            )
        elif active:
            size_gib = disksize / (1024**3) if disksize else 0.0
            algo_label = algo or ZRAM_DEFAULT_ALGO
            ratio_part = ""
            if orig_data > 0 and compr_data > 0:
                ratio_part = f" | Ratio: {orig_data / compr_data:.1f}x"
            managed_tag = "managed by UniKit" if dropin_present else "active"
            summary = (
                f"ACTIVE ({managed_tag}) — {size_gib:.1f} GiB ({algo_label}){ratio_part} | "
                f"Host RAM: {ram_gib:.1f} GiB"
            )
        elif dropin_present:
            summary = (
                f"Configured ({self._dropin_path.name}), not active yet — click Enable ZRAM "
                "or reboot to activate."
            )
        else:
            summary = (
                f"Not enabled (Host RAM: {ram_gib:.1f} GiB). Enabling ZRAM (zstd) helps prevent "
                "out-of-memory freezes like Windows Memory Compression."
            )

        return ZramStatus(
            generator_installed=gen_installed,
            legacy_zram_config_installed=legacy_installed,
            dropin_present=dropin_present,
            active=active,
            device_name=dev_name,
            algorithm=algo,
            disksize_bytes=disksize,
            orig_data_bytes=orig_data,
            compr_data_bytes=compr_data,
            mem_total_bytes=mem_total,
            disk_swap_bytes=disk_swap_bytes,
            summary=summary,
        )


__all__ = [
    "ZRAM_DEFAULT_ALGO",
    "ZRAM_DEFAULT_PRIORITY",
    "ZRAM_DEFAULT_SIZE_EXPR",
    "ZRAM_DROPIN_PATH",
    "ZramBackend",
    "ZramStatus",
    "parse_mem_total_bytes",
    "parse_swapon_output",
    "parse_zramctl_output",
    "render_zram_dropin",
]
