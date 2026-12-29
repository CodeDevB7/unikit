"""GPU hardware detection, NVIDIA driver switcher, Secure Boot MOK check, and Wayland offload."""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
import shutil
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner, sanitize_preview
from unikit.backends.base import NvidiaDriverFlavor
from unikit.core.config import get_xdg_paths
from unikit.core.events import CancellationToken

DESKTOP_ID_RE = re.compile(r"\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\.desktop\Z")
NVIDIA_OPEN_SERIES_RE = re.compile(
    r"(?:rtx\s*[2-5]\d{3}|gtx\s*16\d{2}|ada|blackwell)",
    re.IGNORECASE,
)
NVIDIA_LEGACY_SERIES_RE = re.compile(
    r"(?:gtx\s*(?:9\d{2}|10\d{2})|gt\s*10\d{2}|mx\s*[1-3]\d{2}|quadro\s*[mp]\d+)",
    re.IGNORECASE,
)
_PCI_DISPLAY_RE = re.compile(
    r"\A([0-9a-fA-F:.]+)\s+(?:VGA compatible controller|3D controller|Display controller)"
    r"[^:]*:\s*(.+)\Z"
)
_NVIDIA_DRIVER_PKG_RE = re.compile(r"nvidia-driver-[0-9]+(?:-open|-server|-server-open)?")
_EXACT_NVIDIA_DRIVER_PKG_RE = re.compile(
    r"\Anvidia-driver-[0-9]+(?:-open|-server|-server-open)?\Z"
)
_VENDOR_KERNEL_MODULES: dict[str, tuple[str, ...]] = {
    "intel": ("i915", "xe"),
    "nvidia": ("nvidia", "nouveau"),
    "amd": ("amdgpu", "radeon"),
}

DEFAULT_SYSTEM_DESKTOP_DIRS: tuple[Path, ...] = (
    Path("/usr/share/applications"),
    Path("/var/lib/flatpak/exports/share/applications"),
    Path("/var/lib/snapd/desktop/applications"),
)


class GpuBackendError(RuntimeError):
    """Base exception for GPU hardware and offload errors."""


class GpuValidationError(GpuBackendError, ValueError):
    """Raised when a desktop ID or GPU driver option fails validation."""


@dataclass(frozen=True, slots=True)
class GpuDevice:
    """Detected graphics adapter and its active kernel driver."""

    pci_slot: str
    vendor: str
    model: str
    kernel_driver: str


@dataclass(frozen=True, slots=True)
class SecureBootStatus:
    """UEFI Secure Boot state and user-facing MOK enrollment guidance."""

    enabled: bool
    mok_notice: str


@dataclass(frozen=True, slots=True)
class OffloadToolStatus:
    """Availability of Wayland per-app offload and system GPU profile tools."""

    switcheroo_available: bool
    envycontrol_available: bool
    supergfxctl_available: bool
    wayland_session: bool


@dataclass(frozen=True, slots=True)
class ActiveNvidiaDriver:
    """Currently active NVIDIA GPU kernel driver, module version, and installed package."""

    has_nvidia_gpu: bool
    kernel_driver: str
    active_flavor: str
    driver_version: str
    installed_package: str
    summary: str


@dataclass(frozen=True, slots=True)
class GpuDriverRecommendation:
    """Recommended NVIDIA driver flavor based on hardware and ubuntu-drivers."""

    recommended_flavor: NvidiaDriverFlavor
    ubuntu_drivers_packages: tuple[str, ...]
    reason: str
    secure_boot: SecureBootStatus
    reboot_required: bool = True


@dataclass(frozen=True, slots=True)
class DesktopOffloadResult:
    """Result of enabling or resetting a local Wayland GPU offload `.desktop` override."""

    desktop_id: str
    target_path: Path
    backup_path: Path | None
    applied: bool
    dry_run: bool


def validate_desktop_id(desktop_id: Any) -> str:
    """Validate a `.desktop` filename against path traversal and shell characters."""
    if not isinstance(desktop_id, str) or not DESKTOP_ID_RE.match(desktop_id):
        raise GpuValidationError(
            f"Invalid desktop entry ID: {sanitize_preview(desktop_id)!r}"
        )
    return desktop_id


def _check_cancelled(token: CancellationToken | None, operation: str) -> None:
    if token is not None and token.is_cancelled:
        raise asyncio.CancelledError(f"GPU {operation} cancelled by user.")


def _classify_vendor(text: str) -> str:
    lowered = text.lower()
    if "nvidia" in lowered:
        return "nvidia"
    if "intel" in lowered:
        return "intel"
    if "amd" in lowered or "ati " in lowered or "radeon" in lowered:
        return "amd"
    return "unknown"


def _atomic_write_text(target: Path, content: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(content)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                os.remove(tmp_path)
        raise


def _transform_desktop_for_offload(content: str, *, use_nvidia_env: bool) -> str:
    lines = content.splitlines()
    out: list[str] = []
    in_desktop_entry = False
    saw_gpu_key = False
    inserted_gpu_key = False
    nv_prefix = "env __NV_PRIME_RENDER_OFFLOAD=1 __GLX_VENDOR_LIBRARY_NAME=nvidia "

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if in_desktop_entry and not saw_gpu_key:
                out.append("PrefersNonDefaultGPU=true")
                inserted_gpu_key = True
            in_desktop_entry = stripped == "[Desktop Entry]"
            out.append(line)
            continue

        if in_desktop_entry and stripped.startswith("PrefersNonDefaultGPU="):
            out.append("PrefersNonDefaultGPU=true")
            saw_gpu_key = True
            continue

        if in_desktop_entry and use_nvidia_env and stripped.startswith("Exec="):
            exec_body = line.split("=", 1)[1].lstrip()
            if "__NV_PRIME_RENDER_OFFLOAD=1" not in exec_body:
                out.append(f"Exec={nv_prefix}{exec_body}")
            else:
                out.append(line)
            continue

        out.append(line)

    if in_desktop_entry and not saw_gpu_key and not inserted_gpu_key:
        out.append("PrefersNonDefaultGPU=true")
    elif not saw_gpu_key and not inserted_gpu_key:
        out.append("[Desktop Entry]")
        out.append("PrefersNonDefaultGPU=true")

    return "\n".join(out) + "\n"


class GpuHardwareBackend:
    """Detects GPUs, Secure Boot MOK state, driver options, and manages `.desktop` GPU offload."""

    def __init__(
        self,
        *,
        runner: CommandRunner | None = None,
        system_desktop_dirs: Sequence[Path] | None = None,
        user_desktop_dir: Path | None = None,
        backups_dir: Path | None = None,
        sys_modules_dir: Path = Path("/sys/module"),
        session_type: str | None = None,
        gio_binary: str = "gio",
    ) -> None:
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._system_desktop_dirs: tuple[Path, ...] = (
            tuple(system_desktop_dirs)
            if system_desktop_dirs is not None
            else DEFAULT_SYSTEM_DESKTOP_DIRS
        )
        xdg = get_xdg_paths()
        self._user_desktop_dir = (
            user_desktop_dir if user_desktop_dir is not None else xdg.data_dir.parent / "applications"
        )
        self._backups_dir = (
            backups_dir if backups_dir is not None else xdg.backups_dir / "desktop"
        )
        self._sys_modules_dir = sys_modules_dir
        self._session_type = (
            session_type if session_type is not None else os.environ.get("XDG_SESSION_TYPE", "")
        )
        self._gio_binary = gio_binary

    async def detect_gpus(self, *, token: CancellationToken | None = None) -> list[GpuDevice]:
        """Detect installed GPUs and active kernel drivers via `lspci -nnk`."""
        _check_cancelled(token, "detection")
        if self._runner.which("lspci") is None:
            return []

        result = await self._runner.run(["lspci", "-nnk"], token=token)
        if result.returncode != 0:
            return []

        devices: list[GpuDevice] = []
        current: dict[str, str] | None = None

        def _flush() -> None:
            if current is None:
                return
            driver = current.get("driver", "")
            if not driver and self._sys_modules_dir.is_dir():
                for candidate in _VENDOR_KERNEL_MODULES.get(current["vendor"], ()):
                    if (self._sys_modules_dir / candidate).exists():
                        driver = candidate
                        break
            devices.append(
                GpuDevice(
                    pci_slot=current["slot"],
                    vendor=current["vendor"],
                    model=current["model"],
                    kernel_driver=driver,
                )
            )

        for line in result.stdout.splitlines():
            _check_cancelled(token, "detection")
            if line and not line[0].isspace():
                _flush()
                current = None
                match = _PCI_DISPLAY_RE.match(line)
                if match:
                    model = match.group(2).strip()
                    current = {
                        "slot": match.group(1),
                        "vendor": _classify_vendor(model),
                        "model": model,
                        "driver": "",
                    }
            elif current is not None and "kernel driver in use:" in line.lower():
                current["driver"] = line.split(":", 1)[1].strip()
        _flush()
        return devices

    async def detect_active_nvidia_driver(
        self,
        *,
        gpus: Sequence[GpuDevice] | None = None,
        token: CancellationToken | None = None,
    ) -> ActiveNvidiaDriver:
        """Detect the active NVIDIA kernel driver, module version, and installed APT package."""
        _check_cancelled(token, "active NVIDIA driver check")
        detected = list(gpus) if gpus is not None else await self.detect_gpus(token=token)
        nvidia_gpus = [gpu for gpu in detected if gpu.vendor == "nvidia"]
        if not nvidia_gpus:
            return ActiveNvidiaDriver(
                has_nvidia_gpu=False,
                kernel_driver="",
                active_flavor="none",
                driver_version="",
                installed_package="",
                summary="No NVIDIA discrete GPU detected.",
            )

        kernel_driver = next(
            (gpu.kernel_driver for gpu in nvidia_gpus if gpu.kernel_driver), ""
        )

        def _read_module_version() -> str:
            ver_file = self._sys_modules_dir / "nvidia" / "version"
            try:
                if ver_file.is_file():
                    return ver_file.read_text(encoding="utf-8").strip()
            except OSError:
                return ""
            return ""

        driver_version = await asyncio.to_thread(_read_module_version)

        installed_package = ""
        if self._runner.which("dpkg-query") is not None:
            pkg_res = await self._runner.run(
                ["dpkg-query", "-W", "-f=${Package}\t${Status}\n"],
                token=token,
            )
            if pkg_res.returncode == 0:
                matches: list[str] = []
                for line in pkg_res.stdout.splitlines():
                    if "\t" not in line:
                        continue
                    pkg_name, status = line.split("\t", 1)
                    if "install ok installed" in status and _EXACT_NVIDIA_DRIVER_PKG_RE.match(
                        pkg_name.strip()
                    ):
                        matches.append(pkg_name.strip())
                if matches:
                    matches.sort()
                    installed_package = matches[-1]

        if kernel_driver == "nouveau":
            active_flavor = "nouveau"
            summary = "Nouveau (open-source kernel driver)"
            if installed_package:
                summary += f" [installed package: {installed_package}, reboot may be pending]"
        elif kernel_driver == "nvidia":
            if installed_package.endswith("-open"):
                active_flavor = "nvidia-open"
                label = "NVIDIA Open"
            else:
                active_flavor = "nvidia-proprietary"
                label = "NVIDIA Proprietary"
            details: list[str] = []
            if installed_package:
                details.append(installed_package)
            if driver_version:
                details.append(f"module v{driver_version}")
            summary = f"{label} ({', '.join(details)})" if details else label
        else:
            active_flavor = "none"
            summary = "No active NVIDIA kernel driver loaded."
            if installed_package:
                summary += f" (installed package: {installed_package})"

        return ActiveNvidiaDriver(
            has_nvidia_gpu=True,
            kernel_driver=kernel_driver,
            active_flavor=active_flavor,
            driver_version=driver_version,
            installed_package=installed_package,
            summary=summary,
        )

    async def check_secure_boot(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> SecureBootStatus:
        """Check UEFI Secure Boot status via `mokutil --sb-state`."""
        _check_cancelled(token, "Secure Boot check")
        if self._runner.which("mokutil") is None:
            return SecureBootStatus(
                enabled=False,
                mok_notice="Secure Boot status could not be checked because 'mokutil' is not installed.",
            )

        result = await self._runner.run(["mokutil", "--sb-state"], token=token)
        combined = f"{result.stdout}\n{result.stderr}".lower()
        if "secureboot enabled" in combined:
            return SecureBootStatus(
                enabled=True,
                mok_notice=(
                    "Secure Boot is enabled. Installing proprietary or open NVIDIA kernel modules "
                    "may require enrolling a Machine Owner Key (MOK) on the next reboot."
                ),
            )
        return SecureBootStatus(
            enabled=False,
            mok_notice="Secure Boot is disabled. Third-party kernel drivers load without MOK setup.",
        )

    async def detect_offload_tools(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> OffloadToolStatus:
        """Check availability of Wayland GPU offload and system profile helpers."""
        _check_cancelled(token, "offload tool detection")
        return OffloadToolStatus(
            switcheroo_available=self._runner.which("switcherooctl") is not None,
            envycontrol_available=self._runner.which("envycontrol") is not None,
            supergfxctl_available=self._runner.which("supergfxctl") is not None,
            wayland_session=(self._session_type.strip().lower() == "wayland"),
        )

    async def inspect_driver_options(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> GpuDriverRecommendation:
        """Inspect GPUs, Secure Boot, and `ubuntu-drivers` to recommend an NVIDIA driver flavor."""
        _check_cancelled(token, "driver inspection")
        gpus = await self.detect_gpus(token=token)
        secure_boot = await self.check_secure_boot(token=token)

        packages: list[str] = []
        recommended_open = False
        if self._runner.which("ubuntu-drivers") is not None:
            result = await self._runner.run(["ubuntu-drivers", "devices"], token=token)
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    for match in _NVIDIA_DRIVER_PKG_RE.findall(line):
                        if match not in packages:
                            packages.append(match)
                    if "recommended" in line.lower() and "-open" in line.lower():
                        recommended_open = True

        nvidia_gpus = [gpu for gpu in gpus if gpu.vendor == "nvidia"]
        if not nvidia_gpus:
            return GpuDriverRecommendation(
                recommended_flavor=NvidiaDriverFlavor.NOUVEAU,
                ubuntu_drivers_packages=tuple(packages),
                reason="No NVIDIA discrete GPU detected; open-source Mesa/kernel drivers are used.",
                secure_boot=secure_boot,
                reboot_required=False,
            )

        models_text = " ".join(gpu.model for gpu in nvidia_gpus)
        if recommended_open or NVIDIA_OPEN_SERIES_RE.search(models_text):
            return GpuDriverRecommendation(
                recommended_flavor=NvidiaDriverFlavor.NVIDIA_OPEN,
                ubuntu_drivers_packages=tuple(packages),
                reason=(
                    "Modern NVIDIA GPU detected (Turing or newer). NVIDIA Open kernel modules "
                    "('nvidia-driver-XXX-open') are recommended on Ubuntu."
                ),
                secure_boot=secure_boot,
                reboot_required=True,
            )

        if NVIDIA_LEGACY_SERIES_RE.search(models_text):
            return GpuDriverRecommendation(
                recommended_flavor=NvidiaDriverFlavor.NVIDIA_PROPRIETARY,
                ubuntu_drivers_packages=tuple(packages),
                reason=(
                    "Older NVIDIA GPU detected (Maxwell/Pascal era). Classic proprietary "
                    "('nvidia-driver-XXX') is recommended instead of '-open'."
                ),
                secure_boot=secure_boot,
                reboot_required=True,
            )

        return GpuDriverRecommendation(
            recommended_flavor=NvidiaDriverFlavor.NVIDIA_OPEN,
            ubuntu_drivers_packages=tuple(packages),
            reason="NVIDIA GPU detected. Review available ubuntu-drivers packages before switching.",
            secure_boot=secure_boot,
            reboot_required=True,
        )

    def _find_desktop_source(self, desktop_id: str) -> Path:
        user_target = self._user_desktop_dir / desktop_id
        if user_target.is_file():
            return user_target
        for sys_dir in self._system_desktop_dirs:
            candidate = sys_dir / desktop_id
            if candidate.is_file():
                return candidate
        raise FileNotFoundError(f"Desktop entry '{desktop_id}' was not found.")

    async def enable_app_offload(
        self,
        desktop_id: str,
        *,
        use_nvidia_env: bool = False,
        dry_run: bool = True,
        token: CancellationToken | None = None,
    ) -> DesktopOffloadResult:
        """Create a local Wayland GPU offload `.desktop` override with automatic backup."""
        valid_id = validate_desktop_id(desktop_id)
        if not isinstance(use_nvidia_env, bool) or not isinstance(dry_run, bool):
            raise GpuValidationError("Parameters 'use_nvidia_env' and 'dry_run' must be booleans.")
        _check_cancelled(token, "app offload setup")

        source_path = await asyncio.to_thread(self._find_desktop_source, valid_id)
        target_path = self._user_desktop_dir / valid_id
        backup_path = self._backups_dir / f"{valid_id}.bak"

        if dry_run:
            return DesktopOffloadResult(
                desktop_id=valid_id,
                target_path=target_path,
                backup_path=backup_path if target_path.exists() else None,
                applied=False,
                dry_run=True,
            )

        def _apply() -> Path | None:
            raw = source_path.read_text(encoding="utf-8")
            updated = _transform_desktop_for_offload(raw, use_nvidia_env=use_nvidia_env)
            used_backup: Path | None = None
            if target_path.exists() and not backup_path.exists():
                backup_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(target_path, backup_path)
                used_backup = backup_path
            elif backup_path.exists():
                used_backup = backup_path
            _atomic_write_text(target_path, updated)
            return used_backup

        used_backup = await asyncio.to_thread(_apply)
        return DesktopOffloadResult(
            desktop_id=valid_id,
            target_path=target_path,
            backup_path=used_backup,
            applied=True,
            dry_run=False,
        )

    async def reset_app_offload(
        self,
        desktop_id: str,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
    ) -> DesktopOffloadResult:
        """Restore a `.desktop` backup or move the UniKit offload override to Trash."""
        valid_id = validate_desktop_id(desktop_id)
        if not isinstance(dry_run, bool):
            raise GpuValidationError("Parameter 'dry_run' must be a boolean.")
        _check_cancelled(token, "app offload reset")

        target_path = self._user_desktop_dir / valid_id
        backup_path = self._backups_dir / f"{valid_id}.bak"

        if dry_run:
            return DesktopOffloadResult(
                desktop_id=valid_id,
                target_path=target_path,
                backup_path=backup_path if backup_path.exists() else None,
                applied=False,
                dry_run=True,
            )

        if backup_path.exists():
            await asyncio.to_thread(
                lambda: _atomic_write_text(target_path, backup_path.read_text(encoding="utf-8"))
            )
            return DesktopOffloadResult(
                desktop_id=valid_id,
                target_path=target_path,
                backup_path=backup_path,
                applied=True,
                dry_run=False,
            )

        if target_path.exists():
            if self._runner.which(self._gio_binary) is None:
                raise GpuBackendError("The 'gio' command is required to move overrides to Trash.")
            result = await self._runner.run(
                [self._gio_binary, "trash", "--", str(target_path)],
                token=token,
            )
            if result.returncode != 0:
                detail = result.stderr.strip() or f"exit code {result.returncode}"
                raise GpuBackendError(f"Failed to move '{target_path.name}' to Trash: {detail}")

        return DesktopOffloadResult(
            desktop_id=valid_id,
            target_path=target_path,
            backup_path=None,
            applied=True,
            dry_run=False,
        )
