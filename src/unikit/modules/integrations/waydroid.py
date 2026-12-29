"""Waydroid control wrapper and UFW network quick-fix integration (Task 5.7)."""

from __future__ import annotations

import asyncio
import configparser
import os
import re
import subprocess
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner, sanitize_preview
from unikit.core.dbus_client import PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import CancellationToken, ProgressEvent

ALLOWED_SESSION_ACTIONS: frozenset[str] = frozenset({"start", "stop", "restart"})
ALLOWED_WAYDROID_VARIANTS: frozenset[str] = frozenset({"gapps", "vanilla"})
ALLOWED_ARM_LAYERS: frozenset[str] = frozenset({"libhoudini", "libndk"})
ALLOWED_GPU_MODES: frozenset[str] = frozenset({"auto", "igpu", "dgpu", "software"})
WAYDROID_UNSUPPORTED_GPU_DRIVERS: frozenset[str] = frozenset({"nvidia"})

_DRI_PCI_RENDER_RE = re.compile(
    r"\Apci-([0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F])-render\Z"
)
_RENDER_NODE_NAME_RE = re.compile(r"\ArenderD[0-9]{1,4}\Z")
_LSPCI_GPU_HEADER_RE = re.compile(
    r"^(?P<slot>(?:[0-9a-fA-F]{4}:)?[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F])\s+"
    r"(?P<cls>VGA compatible controller|3D controller|Display controller)"
    r"(?:\s*\[[0-9a-fA-F]{4}\])?:\s*(?P<desc>.+)$"
)
_AMD_APU_MARKERS: tuple[str, ...] = (
    "renoir",
    "cezanne",
    "barcelo",
    "rembrandt",
    "phoenix",
    "hawk point",
    "strix",
    "picasso",
    "raven",
    "lucien",
    "mendocino",
    "vangogh",
    "radeon graphics",
    "raphael",
    "granite ridge",
)
_AMD_DGPU_MARKERS: tuple[str, ...] = (
    "rx ",
    "navi",
    "radeon pro",
    "firepro",
    "vega 56",
    "vega 64",
    "radeon vii",
    "instinct",
)


class WaydroidError(RuntimeError):
    """Base exception for Waydroid integration errors."""


class WaydroidValidationError(WaydroidError, ValueError):
    """Raised when a Waydroid session action or APK path fails validation."""


@dataclass(frozen=True, slots=True)
class WaydroidGpuOption:
    """Detected GPU render node and its Waydroid Mesa/GBM acceleration compatibility."""

    role: str  # "igpu" or "dgpu"
    render_node: str  # e.g. "/dev/dri/renderD128"
    pci_slot: str  # normalized "0000:00:02.0"
    vendor: str  # "intel" | "amd" | "nvidia" | "other"
    model: str
    driver: str
    waydroid_hw_supported: bool
    note: str = ""


@dataclass(frozen=True, slots=True)
class WaydroidStatus:
    """Read-only status summary for Waydroid on Ubuntu GNOME Wayland."""

    installed: bool
    wayland_session: bool
    session_status: str
    container_status: str
    multi_window_enabled: bool
    ufw_installed: bool
    initialized: bool = False
    image_variant: str = "unknown"
    android_version: str = "unknown"
    arm_translation: str = "none"
    abi_list: str = ""
    cpu_vendor: str = "unknown"
    recommended_arm_layer: str = "libndk"
    mount_overlays: bool = False
    drm_device: str = ""
    gpu_mode: str = "auto"
    software_rendering: bool = False
    available_gpus: tuple[WaydroidGpuOption, ...] = ()
    recommended_gpu_mode: str = "auto"


def detect_cpu_vendor(cpuinfo_path: Path = Path("/proc/cpuinfo")) -> tuple[str, str]:
    """Return (cpu_vendor, recommended_arm_layer) based on /proc/cpuinfo."""
    if cpuinfo_path.is_file():
        text = cpuinfo_path.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            if line.lower().startswith("vendor_id"):
                val = line.split(":", 1)[1].strip()
                if "GenuineIntel" in val:
                    return "intel", "libhoudini"
                if "AuthenticAMD" in val:
                    return "amd", "libndk"
                return val.lower() or "other", "libndk"
    return "unknown", "libndk"


def _normalize_pci_slot(raw_slot: str) -> str:
    slot = raw_slot.strip().lower()
    if len(slot) == 7 and slot[2] == ":" and slot[5] == ".":
        return f"0000:{slot}"
    return slot


def scan_dri_render_nodes(dri_by_path_dir: Path = Path("/dev/dri/by-path")) -> dict[str, str]:
    """Map normalized PCI slots (0000:00:02.0) to validated /dev/dri/renderD* paths."""
    mapping: dict[str, str] = {}
    if not dri_by_path_dir.is_dir():
        return mapping
    try:
        entries = sorted(dri_by_path_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return mapping

    for entry in entries:
        match = _DRI_PCI_RENDER_RE.match(entry.name)
        if not match:
            continue
        pci_slot = match.group(1).lower()
        try:
            link_target = os.readlink(entry) if entry.is_symlink() else entry.name
        except OSError:
            continue
        node_name = Path(link_target).name
        if _RENDER_NODE_NAME_RE.match(node_name):
            mapping[pci_slot] = f"/dev/dri/{node_name}"
    return mapping


def parse_lspci_gpu_blocks(stdout: str) -> list[dict[str, str]]:
    """Parse `lspci -D -nnk` (or `lspci -nnk`) output into display controller records."""
    blocks: list[dict[str, str]] = []
    current: dict[str, str] | None = None

    for line in stdout.splitlines():
        if not line.startswith(("\t", " ")):
            match = _LSPCI_GPU_HEADER_RE.match(line.strip())
            if match:
                desc = match.group("desc").strip()
                desc_lower = desc.lower()
                if "[8086:" in desc_lower or "intel" in desc_lower:
                    vendor = "intel"
                elif "[10de:" in desc_lower or "nvidia" in desc_lower:
                    vendor = "nvidia"
                elif "[1002:" in desc_lower or "amd" in desc_lower or "radeon" in desc_lower:
                    vendor = "amd"
                else:
                    vendor = "other"
                # Strip trailing [10de:1d16] (rev a1) noise for clean display.
                clean_model = re.sub(r"\s*\(rev [0-9a-fA-F]+\)\s*$", "", desc)
                clean_model = re.sub(r"\s*\[[0-9a-fA-F]{4}:[0-9a-fA-F]{4}\]\s*$", "", clean_model)
                current = {
                    "pci_slot": _normalize_pci_slot(match.group("slot")),
                    "pci_class": match.group("cls").lower(),
                    "vendor": vendor,
                    "model": clean_model.strip() or desc,
                    "driver": "",
                }
                blocks.append(current)
            else:
                current = None
        elif current is not None:
            stripped = line.strip()
            if stripped.lower().startswith("kernel driver in use:"):
                current["driver"] = stripped.split(":", 1)[1].strip()
    return blocks


def _classify_initial_gpu_role(block: dict[str, str]) -> str:
    vendor = block["vendor"]
    pci_slot = block["pci_slot"]
    pci_class = block["pci_class"]
    model_lower = block["model"].lower()
    bus_num = pci_slot.split(":")[1] if ":" in pci_slot else ""

    if vendor == "nvidia" or "3d controller" in pci_class:
        return "dgpu"
    if vendor == "intel":
        return "igpu" if bus_num == "00" else "dgpu"
    if vendor == "amd":
        if any(marker in model_lower for marker in _AMD_DGPU_MARKERS):
            return "dgpu"
        if any(marker in model_lower for marker in _AMD_APU_MARKERS):
            return "igpu"
        return "igpu" if bus_num == "00" else "dgpu"
    return "igpu"


def classify_waydroid_gpus(
    lspci_stdout: str,
    *,
    dri_by_path_dir: Path = Path("/dev/dri/by-path"),
) -> tuple[WaydroidGpuOption, ...]:
    """Combine /dev/dri/by-path render nodes with lspci GPU metadata."""
    render_map = scan_dri_render_nodes(dri_by_path_dir)
    blocks = parse_lspci_gpu_blocks(lspci_stdout)
    matched: list[tuple[dict[str, str], str, str]] = []

    for block in blocks:
        render_node = render_map.get(block["pci_slot"])
        if not render_node:
            continue
        role = _classify_initial_gpu_role(block)
        matched.append((block, render_node, role))

    # If a dual-GPU system had both GPUs classified identically (e.g., dual AMD or dual Intel),
    # assign the lower PCI slot / APU as iGPU and the secondary GPU as dGPU.
    if len(matched) >= 2:
        roles = {item[2] for item in matched}
        if len(roles) == 1:
            sorted_idx = sorted(range(len(matched)), key=lambda i: matched[i][0]["pci_slot"])
            updated: list[tuple[dict[str, str], str, str]] = list(matched)
            first_i = sorted_idx[0]
            updated[first_i] = (updated[first_i][0], updated[first_i][1], "igpu")
            for other_i in sorted_idx[1:]:
                updated[other_i] = (updated[other_i][0], updated[other_i][1], "dgpu")
            matched = updated

    options: list[WaydroidGpuOption] = []
    for block, render_node, role in matched:
        driver = block["driver"]
        driver_lower = driver.lower()
        if not driver_lower:
            supported = False
            note = "No active kernel DRM driver detected."
        elif driver_lower in WAYDROID_UNSUPPORTED_GPU_DRIVERS:
            supported = False
            note = (
                "Proprietary NVIDIA driver does not support Waydroid Mesa/GBM "
                "hardware acceleration."
            )
        else:
            supported = True
            note = "Supported for Waydroid Mesa/GBM hardware acceleration."
        options.append(
            WaydroidGpuOption(
                role=role,
                render_node=render_node,
                pci_slot=block["pci_slot"],
                vendor=block["vendor"],
                model=block["model"],
                driver=driver or "none",
                waydroid_hw_supported=supported,
                note=note,
            )
        )

    # Order iGPU first, then dGPU, then by render node name.
    options.sort(key=lambda g: (0 if g.role == "igpu" else 1, g.render_node))
    return tuple(options)


async def detect_waydroid_gpus(
    runner: Any,
    *,
    dri_by_path_dir: Path = Path("/dev/dri/by-path"),
    token: CancellationToken | None = None,
    env: dict[str, str] | None = None,
) -> tuple[WaydroidGpuOption, ...]:
    """Detect available GPU render nodes and Waydroid HW acceleration compatibility."""
    lspci_bin = runner.which("lspci")
    if lspci_bin is None:
        return ()
    kwargs: dict[str, Any] = {"timeout_seconds": 10.0}
    if env is not None:
        kwargs["env"] = env
    if token is not None:
        kwargs["token"] = token
    res = await runner.run([lspci_bin, "-D", "-nnk"], **kwargs)
    if res.returncode != 0:
        return ()
    return classify_waydroid_gpus(res.stdout, dri_by_path_dir=dri_by_path_dir)


def recommend_waydroid_gpu_mode(gpus: Sequence[WaydroidGpuOption]) -> str:
    """Choose the safest recommended Waydroid GPU mode for the detected GPU topology."""
    if not gpus:
        return "auto"
    igpu_ok = any(g.role == "igpu" and g.waydroid_hw_supported for g in gpus)
    has_dgpu = any(g.role == "dgpu" for g in gpus)
    any_hw_ok = any(g.waydroid_hw_supported for g in gpus)

    if igpu_ok and has_dgpu:
        return "igpu"
    if not any_hw_ok:
        return "software"
    return "auto"


def _resolve_current_gpu_mode(
    *,
    drm_device: str,
    software_rendering: bool,
    gpus: Sequence[WaydroidGpuOption],
) -> str:
    if software_rendering:
        return "software"
    if not drm_device:
        return "auto"
    for gpu in gpus:
        if gpu.render_node == drm_device:
            return gpu.role
    return "custom"


def _inspect_waydroid_local_state(waydroid_root: Path) -> dict[str, Any]:
    """Inspect /var/lib/waydroid/waydroid.cfg, images, and overlay (read-only)."""
    cfg_path = waydroid_root / "waydroid.cfg"
    system_img = waydroid_root / "images" / "system.img"
    overlay_system = waydroid_root / "overlay" / "system"

    initialized = system_img.is_file()
    image_variant = "unknown"
    mount_overlays = False
    arm_translation = "none"
    abi_list = ""
    drm_device = ""
    software_rendering = False

    if cfg_path.is_file():
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read(cfg_path, encoding="utf-8")
        ota = cfg.get("waydroid", "system_ota", fallback="").upper()
        if "GAPPS" in ota:
            image_variant = "GAPPS"
        elif "VANILLA" in ota:
            image_variant = "VANILLA"
        mount_overlays = (
            cfg.get("waydroid", "mount_overlays", fallback="True").strip().lower() == "true"
        )
        drm_device = cfg.get("waydroid", "drm_device", fallback="").strip()
        bridge = cfg.get("properties", "ro.dalvik.vm.native.bridge", fallback="").strip()
        abi_list = cfg.get("properties", "ro.product.cpu.abilist", fallback="").strip()
        egl_prop = cfg.get("properties", "ro.hardware.egl", fallback="").strip().lower()
        gralloc_prop = cfg.get("properties", "ro.hardware.gralloc", fallback="").strip().lower()
        software_rendering = egl_prop == "swiftshader" or gralloc_prop == "default"
        if "libhoudini" in bridge:
            arm_translation = "libhoudini"
        elif "libndk" in bridge:
            arm_translation = "libndk"

    if arm_translation == "none" and overlay_system.is_dir():
        if (overlay_system / "lib64" / "libhoudini.so").is_file() or (
            overlay_system / "bin" / "houdini64"
        ).is_file():
            arm_translation = "libhoudini"
        elif (overlay_system / "lib64" / "libndk_translation.so").is_file() or (
            overlay_system / "etc" / "init" / "ndk_translation.rc"
        ).is_file():
            arm_translation = "libndk"

    return {
        "initialized": initialized,
        "image_variant": image_variant,
        "mount_overlays": mount_overlays,
        "arm_translation": arm_translation,
        "abi_list": abi_list,
        "drm_device": drm_device,
        "software_rendering": software_rendering,
    }


def _parse_status_field(output: str, label: str) -> str:
    prefix = f"{label.lower()}:"
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith(prefix):
            return stripped.split(":", 1)[1].strip()
    return "unknown"


def _default_detached_spawn(argv: Sequence[str]) -> Any:
    return subprocess.Popen(
        list(argv),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


class WaydroidManager:
    """Async manager for Waydroid session control, multi-window, APK install, and UFW fix."""

    def __init__(
        self,
        *,
        engine: UniKitEngine | None = None,
        runner: CommandRunner | None = None,
        daemon_client: PrivilegedDaemonClient | None = None,
        session_type: str | None = None,
        waydroid_binary: str = "waydroid",
        spawn_fn: Callable[[Sequence[str]], Any] | None = None,
        start_poll_interval: float = 0.5,
        start_poll_attempts: int = 30,
        waydroid_root: Path = Path("/var/lib/waydroid"),
        cpuinfo_path: Path = Path("/proc/cpuinfo"),
        dri_by_path_dir: Path = Path("/dev/dri/by-path"),
        home_dir: Path | None = None,
    ) -> None:
        self.engine = engine or UniKitEngine()
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._daemon_client = daemon_client
        self._session_type = (
            session_type if session_type is not None else os.environ.get("XDG_SESSION_TYPE", "")
        )
        self._waydroid_binary = waydroid_binary
        self._spawn = spawn_fn or _default_detached_spawn
        self._start_poll_interval = start_poll_interval
        self._start_poll_attempts = start_poll_attempts
        self._waydroid_root = waydroid_root
        self._cpuinfo_path = cpuinfo_path
        self._dri_by_path_dir = dri_by_path_dir
        self._home_dir = home_dir if home_dir is not None else Path.home()

    @property
    def storage_dir(self) -> Path:
        """Return the host path to Waydroid Android internal storage (/sdcard)."""
        return self._home_dir / ".local" / "share" / "waydroid" / "data" / "media" / "0"

    @property
    def user_data_root(self) -> Path:
        """Return the host Waydroid user data directory (~/.local/share/waydroid)."""
        return self._home_dir / ".local" / "share" / "waydroid"

    def inspect_storage_access(self) -> dict[str, Any]:
        """Inspect whether Android internal storage exists and is accessible by this user."""
        storage = self.storage_dir
        media_parent = storage.parent
        user_root = self.user_data_root
        if not user_root.is_dir():
            return {
                "state": "missing-root",
                "storage_path": str(storage),
                "fallback_path": None,
                "accessible": False,
            }
        # Note: if data/media is owned by 1023:1023 mode 0770, storage.is_dir() raises
        # PermissionError (or os.access returns False on media_parent).
        try:
            exists = storage.is_dir()
        except PermissionError:
            return {
                "state": "permission-denied",
                "storage_path": str(storage),
                "fallback_path": str(user_root),
                "accessible": False,
            }
        if not exists:
            if media_parent.exists() and not os.access(media_parent, os.R_OK | os.X_OK):
                return {
                    "state": "permission-denied",
                    "storage_path": str(storage),
                    "fallback_path": str(user_root),
                    "accessible": False,
                }
            return {
                "state": "uninitialized",
                "storage_path": str(storage),
                "fallback_path": str(user_root),
                "accessible": False,
            }
        can_access = os.access(storage, os.R_OK | os.W_OK | os.X_OK)
        if not can_access:
            return {
                "state": "permission-denied",
                "storage_path": str(storage),
                "fallback_path": str(user_root),
                "accessible": False,
            }
        return {
            "state": "accessible",
            "storage_path": str(storage),
            "fallback_path": str(user_root),
            "accessible": True,
        }

    def open_storage_folder(self, *, use_fallback: bool = False) -> Path:
        """Open Waydroid internal storage (or user root fallback) in Files."""
        info = self.inspect_storage_access()
        if info["accessible"]:
            target = Path(info["storage_path"])
        elif use_fallback and info["fallback_path"]:
            target = Path(info["fallback_path"])
        elif info["state"] == "permission-denied":
            raise PermissionError(
                f"Access denied to Waydroid internal storage ({info['storage_path']}). "
                "Grant safe POSIX ACL access first."
            )
        else:
            raise FileNotFoundError(
                f"Waydroid internal storage ({info['storage_path']}) does not exist yet. "
                "Start Waydroid at least once to initialize Android storage."
            )

        opener = self._runner.which("xdg-open") or self._runner.which("nautilus")
        if opener is None:
            raise FileNotFoundError("Neither 'xdg-open' nor 'nautilus' was found on PATH.")
        self._spawn([opener, str(target)])
        return target

    def grant_storage_access_job(
        self,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Grant safe POSIX ACL access on ~/.local/share/waydroid/data/media/0 via daemon."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        f"Dry run: would grant safe POSIX ACL access on '{self.storage_dir}' "
                        "so your file manager can browse/copy files without changing Android "
                        "UID 1023 ownership."
                    ),
                    percent=95.0,
                    payload={
                        "action": "waydroid-grant-storage-access",
                        "storage_path": str(self.storage_dir),
                        "ok": True,
                        "dry_run": True,
                    },
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    "Granting safe file manager access to Waydroid internal storage "
                    "(enter administrator password if prompted)..."
                ),
                percent=None,
            )
            response = await self._call_daemon_repair(
                "waydroid-grant-storage-access", dry_run=False, token=cancel_token
            )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={
                    "action": "waydroid-grant-storage-access",
                    "storage_path": str(self.storage_dir),
                    "ok": response.ok,
                    "dry_run": False,
                    "details": response.details,
                },
            )

        return self.engine.run_job(
            action="waydroid.grant_storage",
            target=str(self.storage_dir),
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    @property
    def is_wayland(self) -> bool:
        """Return True when the active desktop session uses Wayland."""
        return self._session_type.strip().lower() == "wayland"

    async def get_status(self, *, token: CancellationToken | None = None) -> WaydroidStatus:
        """Inspect Waydroid installation, Wayland requirement, container state, ARM, and GPU."""
        installed = self._runner.which(self._waydroid_binary) is not None
        ufw_installed = self._runner.which("ufw") is not None
        cpu_vendor, recommended_arm = detect_cpu_vendor(self._cpuinfo_path)
        local = _inspect_waydroid_local_state(self._waydroid_root)
        available_gpus = await detect_waydroid_gpus(
            self._runner, dri_by_path_dir=self._dri_by_path_dir, token=token
        )
        recommended_gpu_mode = recommend_waydroid_gpu_mode(available_gpus)
        gpu_mode = _resolve_current_gpu_mode(
            drm_device=local["drm_device"],
            software_rendering=local["software_rendering"],
            gpus=available_gpus,
        )
        if not installed:
            return WaydroidStatus(
                installed=False,
                wayland_session=self.is_wayland,
                session_status="not-installed",
                container_status="not-installed",
                multi_window_enabled=False,
                ufw_installed=ufw_installed,
                initialized=local["initialized"],
                image_variant=local["image_variant"],
                android_version="unknown",
                arm_translation=local["arm_translation"],
                abi_list=local["abi_list"],
                cpu_vendor=cpu_vendor,
                recommended_arm_layer=recommended_arm,
                mount_overlays=local["mount_overlays"],
                drm_device=local["drm_device"],
                gpu_mode=gpu_mode,
                software_rendering=local["software_rendering"],
                available_gpus=available_gpus,
                recommended_gpu_mode=recommended_gpu_mode,
            )

        status_res = await self._runner.run(
            [self._waydroid_binary, "status"],
            token=token,
            timeout_seconds=10.0,
        )
        session_status = _parse_status_field(status_res.stdout, "Session")
        container_status = _parse_status_field(status_res.stdout, "Container")

        multi_window = False
        android_version = "13" if local["initialized"] else "unknown"
        if session_status.lower() == "running":
            prop_res = await self._runner.run(
                [self._waydroid_binary, "prop", "get", "persist.waydroid.multi_windows"],
                token=token,
                timeout_seconds=5.0,
            )
            multi_window = prop_res.returncode == 0 and prop_res.stdout.strip().lower() == "true"
            ver_res = await self._runner.run(
                [self._waydroid_binary, "prop", "get", "ro.build.version.release"],
                token=token,
                timeout_seconds=5.0,
            )
            ver_text = ver_res.stdout.strip()
            if ver_res.returncode == 0 and ver_text.isdigit():
                android_version = ver_text

        return WaydroidStatus(
            installed=True,
            wayland_session=self.is_wayland,
            session_status=session_status,
            container_status=container_status,
            multi_window_enabled=multi_window,
            ufw_installed=ufw_installed,
            initialized=local["initialized"],
            image_variant=local["image_variant"],
            android_version=android_version,
            arm_translation=local["arm_translation"],
            abi_list=local["abi_list"],
            cpu_vendor=cpu_vendor,
            recommended_arm_layer=recommended_arm,
            mount_overlays=local["mount_overlays"],
            drm_device=local["drm_device"],
            gpu_mode=gpu_mode,
            software_rendering=local["software_rendering"],
            available_gpus=available_gpus,
            recommended_gpu_mode=recommended_gpu_mode,
        )

    async def _poll_session_running(self, token: CancellationToken | None) -> bool:
        for attempt in range(max(1, self._start_poll_attempts)):
            if token is not None and token.is_cancelled:
                raise asyncio.CancelledError("Waydroid startup check cancelled by user.")
            status_res = await self._runner.run(
                [self._waydroid_binary, "status"],
                token=token,
                timeout_seconds=5.0,
            )
            if _parse_status_field(status_res.stdout, "Session").lower() == "running":
                return True
            if attempt + 1 < self._start_poll_attempts:
                await asyncio.sleep(self._start_poll_interval)
        return False

    def control_session_job(
        self,
        action: str,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Start, stop, or restart the user Waydroid session."""
        if not isinstance(action, str) or action not in ALLOWED_SESSION_ACTIONS:
            allowed = ", ".join(sorted(ALLOWED_SESSION_ACTIONS))
            raise WaydroidValidationError(
                f"Invalid Waydroid action {sanitize_preview(action)!r}. Expected one of: {allowed}."
            )
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if action in {"start", "restart"} and not self.is_wayland:
                raise WaydroidError(
                    "Waydroid requires a Wayland session (such as Ubuntu GNOME Wayland)."
                )
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=f"Dry run: Waydroid session '{action}' validated.",
                    percent=95.0,
                    payload={"action": action, "dry_run": True},
                )
                return

            if self._runner.which(self._waydroid_binary) is None:
                raise WaydroidError("Waydroid is not installed or not available on PATH.")

            if action == "stop":
                res = await self._runner.run(
                    [self._waydroid_binary, "session", "stop"],
                    token=cancel_token,
                    timeout_seconds=20.0,
                )
                if res.returncode != 0:
                    detail = res.stderr.strip() or f"exit code {res.returncode}"
                    raise WaydroidError(f"Failed to stop Waydroid session: {detail}")
                yield ProgressEvent(
                    job_id=job_id,
                    message="Waydroid session stopped.",
                    percent=95.0,
                    payload={"action": action, "dry_run": False},
                )
                return

            if action == "restart":
                yield ProgressEvent(
                    job_id=job_id,
                    message="Stopping active Waydroid session...",
                    percent=None,
                )
                stop_res = await self._runner.run(
                    [self._waydroid_binary, "session", "stop"],
                    token=cancel_token,
                    timeout_seconds=20.0,
                )
                if stop_res.returncode != 0:
                    detail = stop_res.stderr.strip() or f"exit code {stop_res.returncode}"
                    raise WaydroidError(f"Failed to stop Waydroid session before restart: {detail}")
            else:
                # Avoid spawning a duplicate foreground session if Waydroid is already running.
                cur_res = await self._runner.run(
                    [self._waydroid_binary, "status"],
                    token=cancel_token,
                    timeout_seconds=10.0,
                )
                if _parse_status_field(cur_res.stdout, "Session").lower() == "running":
                    yield ProgressEvent(
                        job_id=job_id,
                        message="Waydroid session is already running.",
                        percent=95.0,
                        payload={"action": action, "already_running": True, "dry_run": False},
                    )
                    return

            # `waydroid session start` stays alive in the foreground until stopped; spawn detached!
            yield ProgressEvent(
                job_id=job_id,
                message="Starting Waydroid session in background...",
                percent=None,
            )
            self._spawn([self._waydroid_binary, "session", "start"])
            became_running = await self._poll_session_running(cancel_token)
            msg = (
                f"Waydroid session {action} completed."
                if became_running
                else "Waydroid session is starting in the background; click Refresh in a moment."
            )
            yield ProgressEvent(
                job_id=job_id,
                message=msg,
                percent=95.0,
                payload={"action": action, "running": became_running, "dry_run": False},
            )

        return self.engine.run_job(
            action="waydroid.session",
            target=action,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def set_multi_window_job(
        self,
        enabled: bool,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Toggle Waydroid multi-window desktop integration mode."""
        if not isinstance(enabled, bool):
            raise WaydroidValidationError("Parameter 'enabled' must be a boolean.")
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            value = "true" if enabled else "false"
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=f"Dry run: would set persist.waydroid.multi_windows={value}.",
                    percent=95.0,
                    payload={"multi_window": enabled, "dry_run": True},
                )
                return

            if self._runner.which(self._waydroid_binary) is None:
                raise WaydroidError("Waydroid is not installed or not available on PATH.")
            res = await self._runner.run(
                [self._waydroid_binary, "prop", "set", "persist.waydroid.multi_windows", value],
                token=cancel_token,
            )
            if res.returncode != 0:
                detail = res.stderr.strip() or f"exit code {res.returncode}"
                raise WaydroidError(f"Failed to update Waydroid multi-window setting: {detail}")
            yield ProgressEvent(
                job_id=job_id,
                message=f"Waydroid multi-window mode {'enabled' if enabled else 'disabled'}.",
                percent=95.0,
                payload={"multi_window": enabled, "dry_run": False},
            )

        return self.engine.run_job(
            action="waydroid.multi_window",
            target="true" if enabled else "false",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def install_apk_job(
        self,
        apk_path: Path,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Validate and install an Android APK file into Waydroid."""
        raw_str = str(apk_path)
        if "\x00" in raw_str or not raw_str.lower().endswith(".apk"):
            raise WaydroidValidationError(
                f"Expected an '.apk' file path, got: {sanitize_preview(raw_str)!r}"
            )
        resolved = Path(apk_path).expanduser().resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"APK file not found: {resolved}")

        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=f"Dry run: ready to install APK '{resolved.name}'.",
                    percent=95.0,
                    payload={"apk_path": str(resolved), "dry_run": True},
                )
                return

            if self._runner.which(self._waydroid_binary) is None:
                raise WaydroidError("Waydroid is not installed or not available on PATH.")
            res = await self._runner.run(
                [self._waydroid_binary, "app", "install", str(resolved)],
                token=cancel_token,
            )
            if res.returncode != 0:
                detail = res.stderr.strip() or f"exit code {res.returncode}"
                raise WaydroidError(f"Failed to install APK '{resolved.name}': {detail}")
            yield ProgressEvent(
                job_id=job_id,
                message=f"Installed APK '{resolved.name}' into Waydroid.",
                percent=95.0,
                payload={"apk_path": str(resolved), "dry_run": False},
            )

        return self.engine.run_job(
            action="waydroid.install_apk",
            target=resolved.name,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def fix_network_ufw_job(
        self,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Allow Waydroid traffic on `waydroid0` via org.unikit.Daemon."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message="Dry run: Waydroid UFW network fix ('waydroid0') validated.",
                    percent=95.0,
                    payload={"action": "waydroid-ufw", "dry_run": True},
                )
                return

            if self._daemon_client is not None:
                response = await self._daemon_client.run_system_repair(
                    "waydroid-ufw", dry_run=False, token=cancel_token
                )
            else:
                async with PrivilegedDaemonClient() as client:
                    response = await client.run_system_repair(
                        "waydroid-ufw", dry_run=False, token=cancel_token
                    )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={"action": "waydroid-ufw", "dry_run": False, "ok": response.ok},
            )

        return self.engine.run_job(
            action="waydroid.fix_ufw",
            target="waydroid0",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def show_full_ui_job(
        self,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Launch the full Waydroid Android UI window detached (never blocks GUI)."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            del cancel_token
            if not self.is_wayland:
                raise WaydroidError(
                    "Waydroid requires a Wayland session (such as Ubuntu GNOME Wayland)."
                )
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message="Dry run: ready to launch Waydroid Full UI.",
                    percent=95.0,
                    payload={"action": "show-full-ui", "dry_run": True},
                )
                return
            if self._runner.which(self._waydroid_binary) is None:
                raise WaydroidError("Waydroid is not installed or not available on PATH.")
            self._spawn([self._waydroid_binary, "show-full-ui"])
            yield ProgressEvent(
                job_id=job_id,
                message="Launched Waydroid Full UI window.",
                percent=95.0,
                payload={"action": "show-full-ui", "dry_run": False},
            )

        return self.engine.run_job(
            action="waydroid.show_full_ui",
            target="show-full-ui",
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
    ) -> Any:
        if self._daemon_client is not None:
            return await self._daemon_client.run_system_repair(
                repair_action, dry_run=dry_run, token=token
            )
        async with PrivilegedDaemonClient() as client:
            return await client.run_system_repair(
                repair_action, dry_run=dry_run, token=token
            )

    def setup_waydroid_job(
        self,
        variant: str = "gapps",
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Install Waydroid from official repo.waydro.id and initialize Android 13 (GAPPS/Vanilla)."""
        norm_variant = variant.strip().lower() if isinstance(variant, str) else ""
        if norm_variant not in ALLOWED_WAYDROID_VARIANTS:
            allowed = ", ".join(sorted(ALLOWED_WAYDROID_VARIANTS))
            raise WaydroidValidationError(
                f"Invalid Waydroid variant {sanitize_preview(variant)!r}. Expected one of: {allowed}."
            )
        repair_action = f"setup-waydroid-{norm_variant}"
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        f"Dry run: would configure official repo.waydro.id, install Waydroid, "
                        f"initialize Android 13 ({norm_variant.upper()}) if not yet initialized, "
                        "and enable waydroid-container.service."
                    ),
                    percent=95.0,
                    payload={
                        "action": repair_action,
                        "variant": norm_variant,
                        "ok": True,
                        "dry_run": True,
                    },
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    f"Installing and initializing Waydroid ({norm_variant.upper()}) "
                    "(enter administrator password if prompted; image download may take 3-10 minutes)..."
                ),
                percent=None,
            )
            response = await self._call_daemon_repair(
                repair_action, dry_run=False, token=cancel_token
            )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={
                    "action": repair_action,
                    "variant": norm_variant,
                    "ok": response.ok,
                    "dry_run": False,
                    "details": response.details,
                },
            )

        return self.engine.run_job(
            action="waydroid.setup",
            target=norm_variant,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def install_arm_translation_job(
        self,
        layer: str,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Install SHA-256 verified libhoudini or libndk ARM64+ARM32 overlay via daemon."""
        norm_layer = layer.strip().lower() if isinstance(layer, str) else ""
        if norm_layer not in ALLOWED_ARM_LAYERS:
            allowed = ", ".join(sorted(ALLOWED_ARM_LAYERS))
            raise WaydroidValidationError(
                f"Invalid ARM translation layer {sanitize_preview(layer)!r}. "
                f"Expected one of: {allowed}."
            )
        repair_action = f"waydroid-install-{norm_layer}"
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        f"Dry run: would download SHA-256 verified {norm_layer} (ARM64 + ARM32), "
                        "install into /var/lib/waydroid/overlay/system, update waydroid.cfg "
                        "[properties], and run 'waydroid upgrade -o'."
                    ),
                    percent=95.0,
                    payload={
                        "action": repair_action,
                        "layer": norm_layer,
                        "ok": True,
                        "dry_run": True,
                    },
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    f"Downloading & installing {norm_layer} (ARM64 + ARM32 translation) "
                    "(enter administrator password if prompted; may take 1-3 minutes)..."
                ),
                percent=None,
            )
            response = await self._call_daemon_repair(
                repair_action, dry_run=False, token=cancel_token
            )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={
                    "action": repair_action,
                    "layer": norm_layer,
                    "ok": response.ok,
                    "dry_run": False,
                    "details": response.details,
                },
            )

        return self.engine.run_job(
            action="waydroid.install_arm",
            target=norm_layer,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def remove_arm_translation_job(
        self,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Remove libhoudini/libndk overlay files and restore native x86_64 properties."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        "Dry run: would remove libhoudini/libndk overlay files, clear ARM "
                        "bridge properties in waydroid.cfg, and run 'waydroid upgrade -o'."
                    ),
                    percent=95.0,
                    payload={
                        "action": "waydroid-remove-arm-translation",
                        "ok": True,
                        "dry_run": True,
                    },
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    "Removing Waydroid ARM translation layer and restoring native x86_64 config "
                    "(enter administrator password if prompted)..."
                ),
                percent=None,
            )
            response = await self._call_daemon_repair(
                "waydroid-remove-arm-translation", dry_run=False, token=cancel_token
            )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={
                    "action": "waydroid-remove-arm-translation",
                    "ok": response.ok,
                    "dry_run": False,
                    "details": response.details,
                },
            )

        return self.engine.run_job(
            action="waydroid.remove_arm",
            target="arm-translation",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def set_gpu_mode_job(
        self,
        mode: str,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Configure which GPU (iGPU, dGPU, auto, or SwiftShader software) Waydroid uses."""
        norm_mode = mode.strip().lower() if isinstance(mode, str) else ""
        if norm_mode not in ALLOWED_GPU_MODES:
            allowed = ", ".join(sorted(ALLOWED_GPU_MODES))
            raise WaydroidValidationError(
                f"Invalid Waydroid GPU mode {sanitize_preview(mode)!r}. "
                f"Expected one of: {allowed}."
            )
        repair_action = f"waydroid-gpu-{norm_mode}"
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                gpus = await detect_waydroid_gpus(
                    self._runner, dri_by_path_dir=self._dri_by_path_dir, token=cancel_token
                )
                if norm_mode == "igpu":
                    igpu = next((g for g in gpus if g.role == "igpu"), None)
                    target_desc = (
                        f"pin drm_device={igpu.render_node} ({igpu.model}, {igpu.driver})"
                        if igpu is not None
                        else "pin integrated GPU render node (none detected on this host)"
                    )
                    msg = (
                        f"Dry run: would {target_desc}, clear software-render overrides, "
                        "and run 'waydroid upgrade -o'."
                    )
                elif norm_mode == "dgpu":
                    dgpu = next((g for g in gpus if g.role == "dgpu"), None)
                    if dgpu is not None and not dgpu.waydroid_hw_supported:
                        msg = (
                            f"Dry run warning: discrete GPU '{dgpu.model}' uses '{dgpu.driver}', "
                            "which Waydroid does not support for Mesa/GBM hardware acceleration. "
                            "Use 'igpu' on hybrid laptops or 'software' on NVIDIA-only PCs."
                        )
                    elif dgpu is not None:
                        msg = (
                            f"Dry run: would pin drm_device={dgpu.render_node} "
                            f"({dgpu.model}, {dgpu.driver}) and run 'waydroid upgrade -o'."
                        )
                    else:
                        msg = (
                            "Dry run warning: no discrete GPU render node detected on this host."
                        )
                elif norm_mode == "software":
                    msg = (
                        "Dry run: would enable SwiftShader software rendering "
                        "(ro.hardware.gralloc=default, ro.hardware.egl=swiftshader), "
                        "clear drm_device, and run 'waydroid upgrade -o'."
                    )
                else:
                    msg = (
                        "Dry run: would reset Waydroid GPU selection to Automatic "
                        "(clear drm_device and software-render overrides) and run "
                        "'waydroid upgrade -o'."
                    )
                yield ProgressEvent(
                    job_id=job_id,
                    message=msg,
                    percent=95.0,
                    payload={
                        "action": repair_action,
                        "mode": norm_mode,
                        "ok": True,
                        "dry_run": True,
                    },
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    f"Configuring Waydroid GPU mode '{norm_mode}' and regenerating container "
                    "config (enter administrator password if prompted)..."
                ),
                percent=None,
            )
            response = await self._call_daemon_repair(
                repair_action, dry_run=False, token=cancel_token
            )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={
                    "action": repair_action,
                    "mode": norm_mode,
                    "ok": response.ok,
                    "dry_run": False,
                    "details": response.details,
                },
            )

        return self.engine.run_job(
            action="waydroid.gpu",
            target=norm_mode,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )
