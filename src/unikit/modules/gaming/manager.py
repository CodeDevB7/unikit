"""Ubuntu Gaming Manager: Steam, Lutris, 32-bit Vulkan/GPU checks, GameMode & MangoHud."""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
import shutil
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner
from unikit.backends.gpu_hw import (
    DEFAULT_SYSTEM_DESKTOP_DIRS,
    GpuHardwareBackend,
    _atomic_write_text,
)
from unikit.core.config import get_xdg_paths
from unikit.core.dbus_client import PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import CancellationToken, ProgressEvent

INSTALL_METHODS: frozenset[str] = frozenset({"apt", "flatpak"})
STEAM_HYBRID_MODES: frozenset[str] = frozenset({"igpu", "nvidia"})
STEAM_FLATPAK_ID = "com.valvesoftware.Steam"
LUTRIS_FLATPAK_ID = "net.lutris.Lutris"
STEAM_DESKTOP_CANDIDATES: tuple[str, ...] = ("steam.desktop", f"{STEAM_FLATPAK_ID}.desktop")
STEAM_NVIDIA_LAUNCH_OPTION = "switcherooctl launch %command%"

_NVIDIA_SERIES_RE = re.compile(r"\Anvidia-driver-([0-9]+)(?:-open|-server|-server-open)?\Z")
_VALID_PRIME_MODES: frozenset[str] = frozenset({"on-demand", "nvidia", "intel"})


class GamingError(RuntimeError):
    """Base exception for Gaming setup and inspection errors."""


class GamingValidationError(GamingError, ValueError):
    """Raised when an invalid install method or failing preflight blocks a gaming action."""


@dataclass(frozen=True, slots=True)
class HybridGpuGamingStatus:
    """Live Hybrid GPU / NVIDIA PRIME (Optimus) status for dual-GPU laptops."""

    is_hybrid_laptop: bool
    igpu_model: str
    igpu_vendor: str
    igpu_driver: str
    dgpu_model: str
    dgpu_driver: str
    prime_mode: str
    switcheroo_available: bool
    steam_desktop_id: str | None
    steam_desktop_path: str | None
    steam_has_user_override: bool
    steam_has_backup: bool
    steam_prefers_non_default_gpu: bool | None
    steam_kde_discrete_gpu: bool | None
    steam_gui_mode: str
    launch_option: str
    summary: str


@dataclass(frozen=True, slots=True)
class GamingStatus:
    """Read-only Ubuntu gaming readiness snapshot for Steam, Lutris, and Vulkan."""

    i386_enabled: bool
    multiverse_enabled: bool
    flathub_configured: bool
    vulkan_64_installed: bool
    vulkan_32_installed: bool
    libgl_32_installed: bool
    nvidia_driver_series: str | None
    nvidia_32bit_gl_installed: bool | None
    wine_installed: bool
    wine32_installed: bool
    steam_apt_installed: bool
    steam_flatpak_installed: bool
    steam_snap_installed: bool
    steam_devices_installed: bool
    lutris_apt_installed: bool
    lutris_flatpak_installed: bool
    gamemode_installed: bool
    mangohud_installed: bool
    vulkan_tools_installed: bool
    warnings: tuple[str, ...]
    tips: tuple[str, ...]
    summary: str
    hybrid_gpu: HybridGpuGamingStatus | None = None


def _check_cancelled(token: CancellationToken | None, operation: str) -> None:
    if token is not None and token.is_cancelled:
        raise asyncio.CancelledError(f"Gaming {operation} cancelled by user.")


def _parse_policy_has_candidate(stdout: str) -> bool:
    for line in stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("Candidate:"):
            candidate = stripped.partition(":")[2].strip()
            return bool(candidate) and candidate.lower() != "(none)"
    return False


def _parse_desktop_bool(raw: str) -> bool | None:
    lowered = raw.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    return None


def _read_desktop_gpu_keys(content: str) -> tuple[bool | None, bool | None]:
    """Parse PrefersNonDefaultGPU and X-KDE-RunOnDiscreteGpu from [Desktop Entry]."""
    in_entry = False
    prefers_non_default: bool | None = None
    kde_discrete: bool | None = None
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_entry = stripped == "[Desktop Entry]"
            continue
        if not in_entry or stripped.startswith("#"):
            continue
        if stripped.startswith("PrefersNonDefaultGPU="):
            prefers_non_default = _parse_desktop_bool(stripped.partition("=")[2])
        elif stripped.startswith("X-KDE-RunOnDiscreteGpu="):
            kde_discrete = _parse_desktop_bool(stripped.partition("=")[2])
    return prefers_non_default, kde_discrete


def _transform_steam_desktop_gpu(content: str, *, run_on_discrete_gpu: bool) -> str:
    """Update PrefersNonDefaultGPU and X-KDE-RunOnDiscreteGpu inside [Desktop Entry]."""
    flag = "true" if run_on_discrete_gpu else "false"
    lines = content.splitlines()
    out: list[str] = []
    in_entry = False
    saw_prefers = False
    saw_kde = False
    inserted_missing = False

    def _append_missing_keys() -> None:
        nonlocal inserted_missing
        if not saw_prefers:
            out.append(f"PrefersNonDefaultGPU={flag}")
        if not saw_kde:
            out.append(f"X-KDE-RunOnDiscreteGpu={flag}")
        inserted_missing = True

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if in_entry and not inserted_missing:
                _append_missing_keys()
            in_entry = stripped == "[Desktop Entry]"
            out.append(line)
            continue

        if in_entry and stripped.startswith("PrefersNonDefaultGPU="):
            out.append(f"PrefersNonDefaultGPU={flag}")
            saw_prefers = True
            continue
        if in_entry and stripped.startswith("X-KDE-RunOnDiscreteGpu="):
            out.append(f"X-KDE-RunOnDiscreteGpu={flag}")
            saw_kde = True
            continue

        out.append(line)

    if in_entry and not inserted_missing:
        _append_missing_keys()
    elif not saw_prefers and not saw_kde and not inserted_missing:
        out.append("[Desktop Entry]")
        out.append(f"PrefersNonDefaultGPU={flag}")
        out.append(f"X-KDE-RunOnDiscreteGpu={flag}")

    return "\n".join(out) + "\n"


def _atomic_replace_symlink(target: Path, link_destination: str) -> None:
    """Atomically replace target with a symbolic link pointing to link_destination."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.parent / f".{target.name}.{os.getpid()}.symlink.tmp"
    try:
        if tmp_path.exists() or tmp_path.is_symlink():
            tmp_path.unlink()
        os.symlink(link_destination, tmp_path)
        os.replace(tmp_path, target)
    except BaseException:
        with contextlib.suppress(OSError):
            if tmp_path.is_symlink() or tmp_path.exists():
                tmp_path.unlink()
        raise


class GamingManager:
    """Inspects Ubuntu gaming readiness and delegates Steam/Lutris installs to the daemon."""

    def __init__(
        self,
        *,
        engine: UniKitEngine | None = None,
        runner: CommandRunner | None = None,
        daemon_client: PrivilegedDaemonClient | None = None,
        gpu_backend: GpuHardwareBackend | None = None,
        user_desktop_dir: Path | None = None,
        system_desktop_dirs: Sequence[Path] | None = None,
        backups_dir: Path | None = None,
        gio_binary: str = "gio",
    ) -> None:
        self.engine = engine or UniKitEngine()
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._daemon_client = daemon_client
        self._user_desktop_dir = (
            user_desktop_dir
            if user_desktop_dir is not None
            else Path.home() / ".local" / "share" / "applications"
        )
        self._system_desktop_dirs: tuple[Path, ...] = (
            tuple(system_desktop_dirs)
            if system_desktop_dirs is not None
            else DEFAULT_SYSTEM_DESKTOP_DIRS
        )
        self._backups_dir = (
            backups_dir
            if backups_dir is not None
            else get_xdg_paths().data_dir / "desktop-backups"
        )
        self._gio_binary = gio_binary
        self._gpu_backend = gpu_backend or GpuHardwareBackend(
            runner=self._runner,
            system_desktop_dirs=self._system_desktop_dirs,
            user_desktop_dir=self._user_desktop_dir,
            backups_dir=self._backups_dir,
            gio_binary=gio_binary,
        )

    async def _list_installed_dpkg_pairs(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> set[tuple[str, str]]:
        if self._runner.which("dpkg-query") is None:
            return set()
        res = await self._runner.run(
            ["dpkg-query", "-W", "-f=${Package}\t${Architecture}\t${Status}\n"],
            token=token,
        )
        if res.returncode != 0:
            return set()
        installed: set[tuple[str, str]] = set()
        for line in res.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 3 or "install ok installed" not in parts[2]:
                continue
            installed.add((parts[0].strip(), parts[1].strip()))
        return installed

    async def _has_apt_candidate(
        self,
        pkg_name: str,
        *,
        token: CancellationToken | None = None,
    ) -> bool:
        if self._runner.which("apt-cache") is None:
            return False
        res = await self._runner.run(["apt-cache", "policy", "--", pkg_name], token=token)
        return res.returncode == 0 and _parse_policy_has_candidate(res.stdout)

    async def inspect_status(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> GamingStatus:
        """Inspect multiarch i386, multiverse, Vulkan/NVIDIA 32-bit, Steam, and Lutris."""
        _check_cancelled(token, "status inspection")

        i386_enabled = False
        if self._runner.which("dpkg") is not None:
            arch_res = await self._runner.run(["dpkg", "--print-foreign-architectures"], token=token)
            i386_enabled = arch_res.returncode == 0 and "i386" in arch_res.stdout.split()

        multiverse_enabled = (
            await self._has_apt_candidate("steam-installer", token=token)
            or await self._has_apt_candidate("lutris", token=token)
        )

        installed_pairs = await self._list_installed_dpkg_pairs(token=token)
        installed_names = {pkg for pkg, _arch in installed_pairs}

        vulkan_64 = (
            ("libvulkan1", "amd64") in installed_pairs
            and ("mesa-vulkan-drivers", "amd64") in installed_pairs
        )
        vulkan_32 = (
            ("libvulkan1", "i386") in installed_pairs
            and ("mesa-vulkan-drivers", "i386") in installed_pairs
        )
        libgl_32 = ("libgl1", "i386") in installed_pairs

        nvidia_series_list = sorted(
            {
                match.group(1)
                for pkg in installed_names
                if (match := _NVIDIA_SERIES_RE.match(pkg)) is not None
            }
        )
        nvidia_series = nvidia_series_list[-1] if nvidia_series_list else None
        nvidia_32bit_gl: bool | None = None
        if nvidia_series is not None:
            nvidia_32bit_gl = (f"libnvidia-gl-{nvidia_series}", "i386") in installed_pairs

        wine_installed = "wine" in installed_names or "wine64" in installed_names
        wine32_installed = ("wine32", "i386") in installed_pairs or "wine32" in installed_names

        steam_apt = bool({"steam-installer", "steam-launcher", "steam"} & installed_names)
        steam_devices = "steam-devices" in installed_names
        lutris_apt = "lutris" in installed_names
        gamemode_installed = bool({"gamemode", "gamemode-daemon"} & installed_names)
        mangohud_installed = "mangohud" in installed_names
        vulkan_tools = "vulkan-tools" in installed_names

        flathub_configured = False
        steam_flatpak = False
        lutris_flatpak = False
        if self._runner.which("flatpak") is not None:
            rem_res = await self._runner.run(["flatpak", "remotes", "--columns=name"], token=token)
            if rem_res.returncode == 0:
                remotes = {line.strip().lower() for line in rem_res.stdout.splitlines() if line.strip()}
                flathub_configured = "flathub" in remotes

            app_res = await self._runner.run(
                ["flatpak", "list", "--app", "--columns=application"], token=token
            )
            if app_res.returncode == 0:
                apps = {line.strip() for line in app_res.stdout.splitlines() if line.strip()}
                steam_flatpak = STEAM_FLATPAK_ID in apps
                lutris_flatpak = LUTRIS_FLATPAK_ID in apps

        steam_snap = False
        if self._runner.which("snap") is not None:
            snap_res = await self._runner.run(["snap", "list", "steam"], token=token)
            steam_snap = snap_res.returncode == 0

        warnings: list[str] = []
        if steam_snap:
            warnings.append(
                "Snap Steam is installed. Snap sandboxing often breaks Proton, external drives, "
                "and game controllers on Ubuntu; prefer Native APT (steam-installer) or Flatpak Steam."
            )
        if not i386_enabled:
            warnings.append(
                "32-bit multiarch (i386) is disabled. Native Steam, Proton, and Wine require i386 "
                "(UniKit enables it automatically when installing via APT)."
            )
        if not multiverse_enabled:
            warnings.append(
                "Ubuntu's 'multiverse' repository appears disabled. Native APT steam-installer "
                "and lutris require multiverse."
            )
        if not vulkan_32 or not libgl_32:
            warnings.append(
                "32-bit Vulkan/OpenGL libraries (libvulkan1:i386, mesa-vulkan-drivers:i386, "
                "libgl1:i386) are missing; 32-bit Windows games in Steam/Lutris require them."
            )
        if nvidia_series is not None and nvidia_32bit_gl is False:
            warnings.append(
                f"32-bit NVIDIA GL/Vulkan library (libnvidia-gl-{nvidia_series}:i386) is missing; "
                "install Steam or Lutris via APT to add it automatically."
            )
        if lutris_apt and not wine32_installed:
            warnings.append(
                "Lutris (APT) is installed without wine32:i386; some 32-bit Wine game prefixes "
                "may fail to launch."
            )
        if (steam_apt or steam_flatpak) and not steam_devices:
            warnings.append(
                "steam-devices udev rules are missing; DualSense/Xbox/Switch controllers may not "
                "work properly in Steam."
            )
        if (steam_apt and lutris_flatpak) or (steam_flatpak and lutris_apt):
            warnings.append(
                "Mixed Native APT and Flatpak Steam/Lutris detected. If Flatpak Lutris or Steam "
                "cannot access shared game folders, grant folder access via Sandbox Permissions."
            )

        hybrid_gpu = await self.inspect_hybrid_gpu_status(token=token)

        tips = (
            (
                "Store Steam/Proton and Lutris game libraries on a Linux filesystem (ext4/btrfs), "
                "not NTFS or exFAT drives."
            ),
            (
                "On hybrid Intel/AMD + NVIDIA laptops, keep Steam's GUI on the iGPU to save "
                "battery while Vulkan/Proton games run on NVIDIA (or use switcherooctl for OpenGL)."
                if hybrid_gpu.is_hybrid_laptop
                else "On hybrid Intel + NVIDIA laptops, enable NVIDIA PRIME render offload in "
                "Lutris or via UniKit GPU & Media -> Per-App GPU Offload."
            ),
        )

        steam_state = (
            "APT"
            if steam_apt
            else ("Flatpak" if steam_flatpak else ("Snap (not recommended)" if steam_snap else "not installed"))
        )
        lutris_state = "APT" if lutris_apt else ("Flatpak" if lutris_flatpak else "not installed")
        summary = (
            f"Steam: {steam_state} | Lutris: {lutris_state} | "
            f"i386: {'enabled' if i386_enabled else 'disabled'} | "
            f"Vulkan 32-bit: {'ready' if vulkan_32 else 'missing'}"
        )

        return GamingStatus(
            i386_enabled=i386_enabled,
            multiverse_enabled=multiverse_enabled,
            flathub_configured=flathub_configured,
            vulkan_64_installed=vulkan_64,
            vulkan_32_installed=vulkan_32,
            libgl_32_installed=libgl_32,
            nvidia_driver_series=nvidia_series,
            nvidia_32bit_gl_installed=nvidia_32bit_gl,
            wine_installed=wine_installed,
            wine32_installed=wine32_installed,
            steam_apt_installed=steam_apt,
            steam_flatpak_installed=steam_flatpak,
            steam_snap_installed=steam_snap,
            steam_devices_installed=steam_devices,
            lutris_apt_installed=lutris_apt,
            lutris_flatpak_installed=lutris_flatpak,
            gamemode_installed=gamemode_installed,
            mangohud_installed=mangohud_installed,
            vulkan_tools_installed=vulkan_tools,
            warnings=tuple(warnings),
            tips=tips,
            summary=summary,
            hybrid_gpu=hybrid_gpu,
        )

    def _find_steam_desktop(self) -> tuple[str, Path] | None:
        for desktop_id in STEAM_DESKTOP_CANDIDATES:
            user_candidate = self._user_desktop_dir / desktop_id
            if user_candidate.is_file():
                return desktop_id, user_candidate
        for desktop_id in STEAM_DESKTOP_CANDIDATES:
            for sys_dir in self._system_desktop_dirs:
                sys_candidate = sys_dir / desktop_id
                if sys_candidate.is_file():
                    return desktop_id, sys_candidate
        return None

    async def inspect_hybrid_gpu_status(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> HybridGpuGamingStatus:
        """Inspect dual-GPU PRIME mode, active GPUs, and Steam `.desktop` GPU preference."""
        _check_cancelled(token, "hybrid GPU inspection")
        gpus = await self._gpu_backend.detect_gpus(token=token)
        igpus = [gpu for gpu in gpus if gpu.vendor in {"intel", "amd"}]
        nvidia_gpus = [gpu for gpu in gpus if gpu.vendor == "nvidia"]
        is_hybrid = bool(igpus and nvidia_gpus)

        igpu = igpus[0] if igpus else None
        dgpu = nvidia_gpus[0] if nvidia_gpus else None

        prime_mode = "unknown"
        if self._runner.which("prime-select") is not None:
            prime_res = await self._runner.run(["prime-select", "query"], token=token)
            if prime_res.returncode == 0:
                candidate = prime_res.stdout.strip().lower()
                if candidate in _VALID_PRIME_MODES:
                    prime_mode = candidate

        switcheroo_available = self._runner.which("switcherooctl") is not None

        def _inspect_desktop_sync() -> tuple[
            str | None, str | None, bool, bool, bool | None, bool | None
        ]:
            found = self._find_steam_desktop()
            if found is None:
                return None, None, False, False, None, None
            desktop_id, path = found
            user_path = self._user_desktop_dir / desktop_id
            backup_bak = self._backups_dir / f"{desktop_id}.bak"
            backup_sym = self._backups_dir / f"{desktop_id}.symlink"
            has_backup = backup_bak.exists() or backup_sym.exists()
            has_override = user_path.exists() and not user_path.is_symlink()
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return desktop_id, str(path), has_override, has_backup, None, None
            prefers, kde_flag = _read_desktop_gpu_keys(content)
            return desktop_id, str(path), has_override, has_backup, prefers, kde_flag

        (
            desktop_id,
            desktop_path,
            has_override,
            has_backup,
            prefers_non_default,
            kde_discrete,
        ) = await asyncio.to_thread(_inspect_desktop_sync)

        if desktop_id is None:
            steam_gui_mode = "not-found"
        elif prefers_non_default is True or kde_discrete is True:
            steam_gui_mode = "nvidia"
        elif prefers_non_default is False and kde_discrete is not True:
            steam_gui_mode = "igpu"
        else:
            steam_gui_mode = "default"

        if not is_hybrid:
            summary = "Single-GPU or non-NVIDIA system; Hybrid NVIDIA PRIME controls not needed."
        else:
            summary = (
                f"Hybrid GPU detected (PRIME: {prime_mode}) | "
                f"Steam GUI mode: {steam_gui_mode}"
            )

        return HybridGpuGamingStatus(
            is_hybrid_laptop=is_hybrid,
            igpu_model=igpu.model if igpu else "",
            igpu_vendor=igpu.vendor if igpu else "",
            igpu_driver=igpu.kernel_driver if igpu else "",
            dgpu_model=dgpu.model if dgpu else "",
            dgpu_driver=dgpu.kernel_driver if dgpu else "",
            prime_mode=prime_mode,
            switcheroo_available=switcheroo_available,
            steam_desktop_id=desktop_id,
            steam_desktop_path=desktop_path,
            steam_has_user_override=has_override,
            steam_has_backup=has_backup,
            steam_prefers_non_default_gpu=prefers_non_default,
            steam_kde_discrete_gpu=kde_discrete,
            steam_gui_mode=steam_gui_mode,
            launch_option=STEAM_NVIDIA_LAUNCH_OPTION,
            summary=summary,
        )

    def set_steam_hybrid_gpu_job(
        self,
        mode: str,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Configure Steam's local `.desktop` override for Intel/AMD iGPU or NVIDIA dGPU."""
        if mode not in STEAM_HYBRID_MODES:
            raise GamingValidationError(
                f"Invalid Steam hybrid GPU mode: {mode!r}. Expected 'igpu' or 'nvidia'."
            )
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run
        run_on_discrete = mode == "nvidia"

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            _check_cancelled(cancel_token, "Steam hybrid GPU update")
            found = await asyncio.to_thread(self._find_steam_desktop)
            if found is None:
                raise GamingValidationError(
                    "Steam desktop entry (steam.desktop) was not found. "
                    "Install and launch Steam once first."
                )
            desktop_id, source_path = found
            target_path = self._user_desktop_dir / desktop_id
            backup_bak = self._backups_dir / f"{desktop_id}.bak"
            backup_sym = self._backups_dir / f"{desktop_id}.symlink"
            flag_str = "true" if run_on_discrete else "false"
            mode_label = (
                "NVIDIA dGPU (entire Steam client)"
                if run_on_discrete
                else "Intel/AMD iGPU (battery saver; Vulkan/Proton games still use NVIDIA)"
            )

            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        f"Dry run: would update {target_path} with "
                        f"PrefersNonDefaultGPU={flag_str} and X-KDE-RunOnDiscreteGpu={flag_str} "
                        f"({mode_label}) after creating an automatic backup."
                    ),
                    percent=95.0,
                    payload={
                        "action": "gaming.set_steam_gpu_mode",
                        "mode": mode,
                        "desktop_id": desktop_id,
                        "target_path": str(target_path),
                        "dry_run": True,
                        "ok": True,
                    },
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=f"Creating backup and updating {desktop_id} for {mode_label}...",
                percent=40.0,
            )

            def _apply_override() -> tuple[str, bool]:
                content = source_path.read_text(encoding="utf-8", errors="replace")
                updated = _transform_steam_desktop_gpu(
                    content, run_on_discrete_gpu=run_on_discrete
                )
                created_backup = False
                if target_path.is_symlink():
                    if not backup_sym.exists():
                        _atomic_write_text(backup_sym, os.readlink(target_path))
                        created_backup = True
                    if not backup_bak.exists():
                        _atomic_write_text(backup_bak, content)
                        created_backup = True
                elif target_path.is_file() and not backup_bak.exists():
                    backup_bak.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(target_path, backup_bak)
                    created_backup = True
                _atomic_write_text(target_path, updated)
                return str(target_path), created_backup

            written_path, created_backup = await asyncio.to_thread(_apply_override)
            yield ProgressEvent(
                job_id=job_id,
                message=(
                    f"Updated {desktop_id} to run Steam GUI on {mode_label}. "
                    "Close and relaunch Steam from the Ubuntu Application Launcher to apply."
                ),
                percent=95.0,
                payload={
                    "action": "gaming.set_steam_gpu_mode",
                    "mode": mode,
                    "desktop_id": desktop_id,
                    "target_path": written_path,
                    "backup_created": created_backup,
                    "dry_run": False,
                    "ok": True,
                },
            )

        return self.engine.run_job(
            action="gaming.set_steam_gpu_mode",
            target=f"steam:{mode}",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def reset_steam_hybrid_gpu_job(
        self,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Restore Steam's backed-up `.desktop` symlink/file or move override to Trash."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            _check_cancelled(cancel_token, "Steam hybrid GPU reset")
            found = await asyncio.to_thread(self._find_steam_desktop)
            desktop_id = found[0] if found is not None else STEAM_DESKTOP_CANDIDATES[0]
            target_path = self._user_desktop_dir / desktop_id
            backup_bak = self._backups_dir / f"{desktop_id}.bak"
            backup_sym = self._backups_dir / f"{desktop_id}.symlink"

            if effective_dry_run:
                if backup_sym.exists():
                    plan = f"restore original symlink for {target_path}"
                elif backup_bak.exists():
                    plan = f"restore original backup for {target_path}"
                elif target_path.exists() and not target_path.is_symlink():
                    plan = f"move UniKit override {target_path} to Trash"
                else:
                    plan = f"no custom override found for {desktop_id}; already at default"
                yield ProgressEvent(
                    job_id=job_id,
                    message=f"Dry run: would {plan}.",
                    percent=95.0,
                    payload={
                        "action": "gaming.reset_steam_gpu_mode",
                        "desktop_id": desktop_id,
                        "target_path": str(target_path),
                        "dry_run": True,
                        "ok": True,
                    },
                )
                return

            restored_via = "already-default"
            if backup_sym.exists():
                link_dest = await asyncio.to_thread(
                    lambda: backup_sym.read_text(encoding="utf-8").strip()
                )
                if link_dest and Path(link_dest).exists():
                    def _restore_symlink() -> None:
                        _atomic_replace_symlink(target_path, link_dest)
                        with contextlib.suppress(OSError):
                            backup_sym.unlink()
                        with contextlib.suppress(OSError):
                            backup_bak.unlink()

                    await asyncio.to_thread(_restore_symlink)
                    restored_via = "symlink-backup"
                elif backup_bak.exists():
                    def _restore_bak_from_sym() -> None:
                        _atomic_write_text(target_path, backup_bak.read_text(encoding="utf-8"))
                        with contextlib.suppress(OSError):
                            backup_sym.unlink()
                        with contextlib.suppress(OSError):
                            backup_bak.unlink()

                    await asyncio.to_thread(_restore_bak_from_sym)
                    restored_via = "file-backup"
            elif backup_bak.exists():
                def _restore_bak() -> None:
                    _atomic_write_text(target_path, backup_bak.read_text(encoding="utf-8"))
                    with contextlib.suppress(OSError):
                        backup_bak.unlink()

                await asyncio.to_thread(_restore_bak)
                restored_via = "file-backup"
            elif target_path.exists() and not target_path.is_symlink():
                if self._runner.which(self._gio_binary) is None:
                    raise GamingError(
                        "The 'gio' command is required to move local desktop overrides to Trash."
                    )
                res = await self._runner.run(
                    [self._gio_binary, "trash", "--", str(target_path)],
                    token=cancel_token,
                )
                if res.returncode != 0:
                    detail = res.stderr.strip() or f"exit code {res.returncode}"
                    raise GamingError(f"Failed to move '{target_path.name}' to Trash: {detail}")
                restored_via = "trash-override"

            msg = (
                f"Steam ({desktop_id}) is already using its default desktop entry."
                if restored_via == "already-default"
                else f"Reset {desktop_id} back to its original default ({restored_via}). "
                "Close and relaunch Steam to apply."
            )
            yield ProgressEvent(
                job_id=job_id,
                message=msg,
                percent=95.0,
                payload={
                    "action": "gaming.reset_steam_gpu_mode",
                    "desktop_id": desktop_id,
                    "target_path": str(target_path),
                    "restored_via": restored_via,
                    "dry_run": False,
                    "ok": True,
                },
            )

        return self.engine.run_job(
            action="gaming.reset_steam_gpu_mode",
            target="steam:reset",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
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

    def install_steam_job(
        self,
        method: str = "apt",
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Install Steam via Native APT (steam-installer + 32-bit Vulkan) or Flatpak (Flathub)."""
        if method not in INSTALL_METHODS:
            raise GamingValidationError(
                f"Invalid Steam installation method: {method!r}. Expected 'apt' or 'flatpak'."
            )
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run
        repair_action = "install-steam-apt" if method == "apt" else "install-steam-flatpak"

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if method == "flatpak" and not effective_dry_run:
                status = await self.inspect_status(token=cancel_token)
                if not status.flathub_configured:
                    raise GamingValidationError(
                        "Flatpak or the Flathub remote is not configured. Open Applications -> "
                        "Package Sources and run 'Install & Configure Flatpak + Flathub' first."
                    )

            if effective_dry_run:
                msg = (
                    "Dry run: would enable i386/multiverse if needed and install steam-installer, "
                    "steam-devices, and 64/32-bit Vulkan/GPU libraries via APT."
                    if method == "apt"
                    else f"Dry run: would install steam-devices (controller rules) and {STEAM_FLATPAK_ID} from Flathub."
                )
                yield ProgressEvent(
                    job_id=job_id,
                    message=msg,
                    percent=95.0,
                    payload={"action": repair_action, "method": method, "dry_run": True},
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    f"Installing Steam ({method.upper()}) and 32-bit gaming libraries "
                    "(enter administrator password if prompted; may take 1-3 minutes)..."
                ),
                percent=None,
            )
            response = await self._call_daemon_repair(
                repair_action, dry_run=False, token=cancel_token
            )
            yield ProgressEvent(
                job_id=job_id,
                message=getattr(response, "message", "Steam installation finished."),
                percent=95.0,
                payload={
                    "action": repair_action,
                    "method": method,
                    "ok": getattr(response, "ok", True),
                    "dry_run": False,
                    "details": getattr(response, "details", {}),
                },
            )

        return self.engine.run_job(
            action="gaming.install_steam",
            target=f"steam:{method}",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def install_lutris_job(
        self,
        method: str = "flatpak",
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Install Lutris via Flatpak (Flathub) or Native APT (multiverse + Wine 32-bit/Vulkan)."""
        if method not in INSTALL_METHODS:
            raise GamingValidationError(
                f"Invalid Lutris installation method: {method!r}. Expected 'apt' or 'flatpak'."
            )
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run
        repair_action = "install-lutris-apt" if method == "apt" else "install-lutris-flatpak"

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if method == "flatpak" and not effective_dry_run:
                status = await self.inspect_status(token=cancel_token)
                if not status.flathub_configured:
                    raise GamingValidationError(
                        "Flatpak or the Flathub remote is not configured. Open Applications -> "
                        "Package Sources and run 'Install & Configure Flatpak + Flathub' first."
                    )

            if effective_dry_run:
                msg = (
                    "Dry run: would enable i386/multiverse if needed and install lutris, wine, "
                    "wine32:i386, winetricks, and 64/32-bit Vulkan/GPU libraries via APT."
                    if method == "apt"
                    else f"Dry run: would install {LUTRIS_FLATPAK_ID} from Flathub."
                )
                yield ProgressEvent(
                    job_id=job_id,
                    message=msg,
                    percent=95.0,
                    payload={"action": repair_action, "method": method, "dry_run": True},
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    f"Installing Lutris ({method.upper()}) and Wine/Vulkan dependencies "
                    "(enter administrator password if prompted; may take 1-3 minutes)..."
                ),
                percent=None,
            )
            response = await self._call_daemon_repair(
                repair_action, dry_run=False, token=cancel_token
            )
            yield ProgressEvent(
                job_id=job_id,
                message=getattr(response, "message", "Lutris installation finished."),
                percent=95.0,
                payload={
                    "action": repair_action,
                    "method": method,
                    "ok": getattr(response, "ok", True),
                    "dry_run": False,
                    "details": getattr(response, "details", {}),
                },
            )

        return self.engine.run_job(
            action="gaming.install_lutris",
            target=f"lutris:{method}",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def install_gaming_extras_job(
        self,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Install optional GameMode, MangoHud, and 32-bit GameMode libs via APT."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        "Dry run: would install GameMode (+ 32-bit libs), MangoHud, "
                        "and vulkan-tools via APT."
                    ),
                    percent=95.0,
                    payload={"action": "install-gaming-extras", "dry_run": True},
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    "Installing GameMode, MangoHud, and Vulkan tools "
                    "(enter administrator password if prompted; may take 1-2 minutes)..."
                ),
                percent=None,
            )
            response = await self._call_daemon_repair(
                "install-gaming-extras", dry_run=False, token=cancel_token
            )
            yield ProgressEvent(
                job_id=job_id,
                message=getattr(response, "message", "Gaming performance tools installed."),
                percent=95.0,
                payload={
                    "action": "install-gaming-extras",
                    "ok": getattr(response, "ok", True),
                    "dry_run": False,
                    "details": getattr(response, "details", {}),
                },
            )

        return self.engine.run_job(
            action="gaming.install_extras",
            target="gamemode+mangohud",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )


__all__ = [
    "INSTALL_METHODS",
    "LUTRIS_FLATPAK_ID",
    "STEAM_DESKTOP_CANDIDATES",
    "STEAM_FLATPAK_ID",
    "STEAM_HYBRID_MODES",
    "STEAM_NVIDIA_LAUNCH_OPTION",
    "GamingError",
    "GamingManager",
    "GamingStatus",
    "GamingValidationError",
    "HybridGpuGamingStatus",
]
