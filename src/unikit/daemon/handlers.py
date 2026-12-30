"""Validated privileged action handlers executed by org.unikit.Daemon.

All handlers re-validate inputs server-side against strict whitelists, invoke
binaries directly without a shell, enforce LC_ALL=C and non-interactive APT
defaults, and never accept arbitrary filesystem or sysfs paths from clients.
"""

from __future__ import annotations

import asyncio
import configparser
import contextlib
import hashlib
import hmac
import io
import os
import platform
import re
import shutil
import stat
import tempfile
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Protocol

from unikit.backends._exec import AsyncSubprocessRunner, CommandResult
from unikit.backends.apt import build_apt_get_command
from unikit.backends.base import ChargingMode
from unikit.backends.flatpak import FLATHUB_REPO_URL
from unikit.backends.network_dns import RESOLVED_DROPIN_PATH, render_resolved_dropin
from unikit.backends.power_lenovo import (
    IDEAPAD_CONSERVATION_PATH,
    IDEAPAD_RAPID_CHARGE_PATH,
    PLATFORM_PROFILE_PATH,
    THINKPAD_END_THRESHOLD_PATH,
    THINKPAD_START_THRESHOLD_PATH,
    render_systemd_persistence_unit,
    resolve_ideapad_sysfs_states,
)
from unikit.backends.snap import (
    FIREFOX_HUNSPELL_MOUNT,
    NOSNAP_PREF_PATH,
    SNAP_NAME_RE,
    SNAP_REV_RE,
    render_nosnap_pref,
    sort_snaps_for_removal,
)
from unikit.backends.snapshots import (
    INCOMPLETE_SNAPSHOT_MIN_AGE_SECONDS,
    SNAPPER_PROCESS_NAMES,
    SNAPPER_SNAPSHOT_RE,
    TIMESHIFT_PROCESS_NAMES,
    TIMESHIFT_SNAPSHOT_RE,
    find_incomplete_snapper_snapshots,
    find_incomplete_timeshift_snapshots,
    is_process_running,
)
from unikit.backends.zram import ZRAM_DROPIN_PATH, render_zram_dropin
from unikit.core.events import CancellationToken
from unikit.core.updater import (
    GITHUB_REPO,
    detect_host_os_lts,
    lts_version_for_major,
    parse_semver,
    validate_release_version,
)
from unikit.daemon.service import (
    ALLOWED_CHARGING_MODES,
    ALLOWED_CLEAN_TARGETS,
    ALLOWED_DNS_PRESETS,
    ALLOWED_GPU_DRIVERS,
    ALLOWED_MEDIA_PRESETS,
    ALLOWED_POWER_PROFILES,
    ALLOWED_REPAIR_ACTIONS,
    CURRENT_CALLER_USER,
    DaemonActionHandlers,
    DaemonActionResult,
    validate_bool,
    validate_choice,
    validate_package_name,
    validate_package_request,
)

LC_ALL_ENV: dict[str, str] = {"LC_ALL": "C"}
NONINTERACTIVE_ENV: dict[str, str] = {
    "LC_ALL": "C",
    "DEBIAN_FRONTEND": "noninteractive",
    "NEEDRESTART_SUSPEND": "1",
}
APT_LOCK_TIMEOUT_SECONDS: int = 120

MEDIA_PRESET_PACKAGES: dict[str, tuple[str, ...]] = {
    "intel-modern": ("intel-media-va-driver-non-free", "vainfo"),
    "intel-legacy": ("i965-va-driver", "vainfo"),
    "nvidia-vaapi": ("nvidia-vaapi-driver", "vainfo"),
    "ubuntu-codecs": ("ubuntu-restricted-extras",),
}

PROTECTED_SYSTEM_PACKAGES: frozenset[str] = frozenset(
    {
        "apt",
        "base-files",
        "bash",
        "coreutils",
        "dbus",
        "dbus-broker",
        "dbus-daemon",
        "dpkg",
        "gdm3",
        "gnome-control-center",
        "gnome-session",
        "gnome-settings-daemon",
        "gnome-shell",
        "grub-common",
        "grub-efi-amd64",
        "grub-pc",
        "init",
        "initramfs-tools",
        "libc6",
        "login",
        "mount",
        "mutter",
        "mutter-common",
        "nautilus",
        "network-manager",
        "policykit-1",
        "polkitd",
        "sudo",
        "systemd",
        "systemd-sysv",
        "ubuntu-desktop",
        "ubuntu-desktop-minimal",
        "ubuntu-minimal",
        "ubuntu-session",
        "ubuntu-standard",
        "util-linux",
    }
)
_APT_SIM_REMOVAL_RE = re.compile(r"^\s*(?:Remv|Purg)\s+([a-z0-9][a-z0-9+.-]*)(?::[a-z0-9-]+)?\b")

_POWER_PROFILE_CTL_MAP: dict[str, str] = {
    "low-power": "power-saver",
    "balanced": "balanced",
    "performance": "performance",
}

_BATTERY_PERSISTENCE_UNIT_NAME = "unikit-battery-mode.service"
_MAX_OUTPUT_DETAIL_LEN = 512

_NVIDIA_DRIVER_CHOICE_RE = re.compile(
    r"(?<![A-Za-z0-9-])(nvidia-driver-([0-9]+)(-open)?)(?![A-Za-z0-9-])"
)
_INSTALLED_NVIDIA_RE = re.compile(
    r"\A(?:nvidia-driver-[0-9]+(?:-open|-server|-server-open)?|nvidia-dkms-[0-9]+(?:-open)?)\Z"
)
_NVIDIA_SERIES_RE = re.compile(r"\Anvidia-driver-([0-9]+)(?:-open|-server|-server-open)?\Z")
_GAMING_APT_PKG_RE = re.compile(r"\A[a-z0-9][a-z0-9+.-]{1,127}(?::i386)?\Z")
_PVPN_CONN_RE = re.compile(r"\Apvpn-[A-Za-z0-9._-]{1,64}\Z")

_STEAM_FLATPAK_APP_ID = "com.valvesoftware.Steam"
_LUTRIS_FLATPAK_APP_ID = "net.lutris.Lutris"

_BROWSER_FLATPAK_ACTIONS: dict[str, tuple[str, str]] = {
    "install-browser-firefox-flatpak": ("Mozilla Firefox", "org.mozilla.firefox"),
    "install-browser-chrome-flatpak": ("Google Chrome", "com.google.Chrome"),
    "install-browser-brave-flatpak": ("Brave Browser", "com.brave.Browser"),
    "install-browser-chromium-flatpak": ("Chromium", "org.chromium.Chromium"),
}

# Strictly hardcoded official vendor APT repository specifications (DEB822 + Architectures: amd64).
_BROWSER_APT_SPECS: dict[str, dict[str, str]] = {
    "install-browser-firefox-apt": {
        "label": "Mozilla Firefox (Official Mozilla APT)",
        "package": "firefox",
        "key_url": "https://packages.mozilla.org/apt/repo-signing-key.gpg",
        "keyring_rel": "etc/apt/keyrings/packages.mozilla.org.asc",
        "sources_rel": "etc/apt/sources.list.d/mozilla.sources",
        "legacy_list_rel": "etc/apt/sources.list.d/mozilla.list",
        "uri": "https://packages.mozilla.org/apt",
        "suite": "mozilla",
        "component": "main",
        "pref_rel": "etc/apt/preferences.d/99-unikit-mozilla.pref",
        "pref_content": (
            "# Prefer official Mozilla APT .deb packages over Ubuntu's Snap wrapper.\n"
            "Package: *\n"
            "Pin: origin packages.mozilla.org\n"
            "Pin-Priority: 1000\n"
        ),
    },
    "install-browser-chrome-apt": {
        "label": "Google Chrome (Official Google APT)",
        "package": "google-chrome-stable",
        "key_url": "https://dl.google.com/linux/linux_signing_key.pub",
        "keyring_rel": "etc/apt/keyrings/google-chrome.asc",
        "sources_rel": "etc/apt/sources.list.d/google-chrome.sources",
        "legacy_list_rel": "etc/apt/sources.list.d/google-chrome.list",
        "uri": "https://dl.google.com/linux/chrome/deb/",
        "suite": "stable",
        "component": "main",
        "defaults_rel": "etc/default/google-chrome",
        "defaults_content": (
            "# Prevent google-chrome postinst from adding a duplicate legacy .list file.\n"
            'repo_add_once="false"\n'
            'repo_reenable_on_distupgrade="true"\n'
        ),
    },
    "install-browser-brave-apt": {
        "label": "Brave Browser (Official Brave APT)",
        "package": "brave-browser",
        "key_url": "https://brave-browser-apt-release.s3.brave.com/brave-browser-archive-keyring.gpg",
        "keyring_rel": "etc/apt/keyrings/brave-browser-archive-keyring.gpg",
        "sources_rel": "etc/apt/sources.list.d/brave-browser-release.sources",
        "legacy_list_rel": "etc/apt/sources.list.d/brave-browser-release.list",
        "uri": "https://brave-browser-apt-release.s3.brave.com/",
        "suite": "stable",
        "component": "main",
    },
}
_GAMING_BASE_VULKAN_PACKAGES: tuple[str, ...] = (
    "libvulkan1",
    "libvulkan1:i386",
    "mesa-vulkan-drivers",
    "mesa-vulkan-drivers:i386",
    "libgl1:i386",
    "vulkan-tools",
)
_GAMING_LUTRIS_WINE_PACKAGES: tuple[str, ...] = (
    "wine",
    "wine32:i386",
    "winetricks",
)
_GAMING_EXTRAS_PACKAGES: tuple[str, ...] = (
    "gamemode",
    "libgamemode0:i386",
    "libgamemodeauto0:i386",
    "mangohud",
    "mangohud:i386",
    "vulkan-tools",
)


class DaemonCommandRunner(Protocol):
    """Protocol abstracting daemon subprocess calls for isolated unit tests."""

    def which(self, binary: str) -> str | None:
        """Locate an executable on PATH without spawning a process."""

    async def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        timeout_seconds: float = 300.0,
    ) -> CommandResult:
        """Execute an argv sequence without a shell and return captured output."""


def with_apt_lock_timeout(
    argv: Sequence[str],
    *,
    timeout_seconds: int = APT_LOCK_TIMEOUT_SECONDS,
) -> list[str]:
    """Inject ``-o DPkg::Lock::Timeout=<N>`` for real (non-simulated) apt-get calls.

    This prevents transient exit-code-100 failures when Ubuntu's background
    ``unattended-upgrades`` or GNOME Software/PackageKit momentarily holds
    ``/var/lib/dpkg/lock-frontend``.
    """
    args = list(argv)
    if not args or args[0] != "/usr/bin/apt-get":
        return args
    if "-s" in args or "--simulate" in args or "--dry-run" in args:
        return args
    if any("DPkg::Lock::Timeout" in part for part in args):
        return args
    return [args[0], "-o", f"DPkg::Lock::Timeout={timeout_seconds}", *args[1:]]


class _AptLockAwareRunner(AsyncSubprocessRunner):
    """Production daemon subprocess runner with graceful APT/dpkg lock waiting."""

    async def run(
        self,
        argv: Sequence[str],
        *,
        token: CancellationToken | None = None,
        timeout_seconds: float = 300.0,
        env: Mapping[str, str] | None = None,
    ) -> CommandResult:
        adjusted = with_apt_lock_timeout(argv)
        is_real_apt = bool(adjusted) and adjusted[0] == "/usr/bin/apt-get" and "-s" not in adjusted
        effective_timeout = (
            max(timeout_seconds, float(APT_LOCK_TIMEOUT_SECONDS + 180))
            if is_real_apt
            else timeout_seconds
        )
        effective_env = (
            {**(env or {}), "NEEDRESTART_SUSPEND": "1"} if is_real_apt else env
        )
        return await super().run(
            adjusted,
            token=token,
            timeout_seconds=effective_timeout,
            env=effective_env,
        )


def _bounded(text: str, limit: int = _MAX_OUTPUT_DETAIL_LEN) -> str:
    cleaned = text.strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 3] + "..."


def _atomic_write_text(
    target: Path,
    content: str,
    *,
    mode: int = 0o644,
    dir_mode: int | None = 0o755,
) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    if dir_mode is not None:
        # Override restrictive daemon UMask (0027) so systemd-resolved and users can read drop-ins.
        os.chmod(target.parent, dir_mode)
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
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
    except BaseException:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                os.remove(tmp_path)
        raise


def _write_sysfs_value(path: Path, value: str) -> None:
    path.write_text(f"{value}\n", encoding="utf-8")


def _parse_disabled_snap_revisions(stdout: str) -> list[tuple[str, str]]:
    disabled: list[tuple[str, str]] = []
    for line in stdout.splitlines():
        parts = line.split()
        if len(parts) < 6:
            continue
        if parts[0] == "Name" and parts[2] == "Rev":
            continue
        name, rev, raw_notes = parts[0], parts[2], parts[5]
        if not SNAP_NAME_RE.match(name) or not SNAP_REV_RE.match(rev):
            continue
        notes = {item.strip() for item in raw_notes.split(",") if item.strip()}
        if "disabled" in notes:
            disabled.append((name, rev))
    return disabled


def _select_nvidia_driver_package(stdout: str, *, want_open: bool) -> str | None:
    candidates: list[tuple[bool, int, str]] = []
    seen: set[str] = set()
    for line in stdout.splitlines():
        is_recommended = "recommended" in line.lower()
        for match in _NVIDIA_DRIVER_CHOICE_RE.finditer(line):
            pkg_name = match.group(1)
            version_num = int(match.group(2))
            is_open = bool(match.group(3))
            if is_open != want_open:
                continue
            if pkg_name in seen:
                continue
            seen.add(pkg_name)
            candidates.append((is_recommended, version_num, pkg_name))
    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1], item[2]))
    return candidates[-1][2]


def _extract_pvpn_connections(stdout: str) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        conn_name = stripped.rsplit(":", 1)[0]
        if _PVPN_CONN_RE.match(conn_name) and conn_name not in seen:
            seen.add(conn_name)
            names.append(conn_name)
    return names


def _parse_apt_policy_has_candidate(stdout: str) -> bool:
    for line in stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("Candidate:"):
            candidate = stripped.partition(":")[2].strip()
            return bool(candidate) and candidate.lower() != "(none)"
    return False


def _validate_gaming_apt_package(pkg_name: str) -> str:
    if not _GAMING_APT_PKG_RE.match(pkg_name):
        raise ValueError(f"Invalid gaming APT package name: {pkg_name!r}")
    return pkg_name


def _parse_apt_simulated_removals(stdout: str) -> list[str]:
    removed: list[str] = []
    seen: set[str] = set()
    for line in stdout.splitlines():
        match = _APT_SIM_REMOVAL_RE.match(line)
        if match:
            pkg = match.group(1)
            if pkg not in seen:
                seen.add(pkg)
                removed.append(pkg)
    return removed


_APT_CHANGES_RE = re.compile(r"(\d+)\s+upgraded,\s+(\d+)\s+newly installed")
_POSIX_USERNAME_RE = re.compile(r"\A[a-z_][a-z0-9_-]{0,31}\Z")
_VIRT_MANAGER_PACKAGES: tuple[str, ...] = (
    "virt-manager",
    "libvirt-daemon-system",
    "libvirt-clients",
    "qemu-system-x86",
    "qemu-utils",
    "virtinst",
    "bridge-utils",
    "ovmf",
    "swtpm",
    "swtpm-tools",
    "cpu-checker",
    "gir1.2-spiceclientgtk-3.0",
)
_LIBVIRT_DEFAULT_NET_XML = Path("/usr/share/libvirt/networks/default.xml")

WAYDROID_SUPPORTED_CODENAMES: frozenset[str] = frozenset(
    {"focal", "jammy", "noble", "oracular", "plucky", "questing", "resolute"}
)
WAYDROID_KEY_URL = "https://repo.waydro.id/waydroid.gpg"
WAYDROID_REPO_URI = "https://repo.waydro.id/"

_HOUDINI_INIT_RC = (
    "on early-init\n"
    "    mount binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc\n\n"
    "on property:ro.enable.native.bridge.exec=1\n"
    '    exec -- /system/bin/sh -c "echo '
    "':arm_exe:M::\\\\x7f\\\\x45\\\\x4c\\\\x46\\\\x01\\\\x01\\\\x01\\\\x00\\\\x00\\\\x00"
    "\\\\x00\\\\x00\\\\x00\\\\x00\\\\x00\\\\x00\\\\x02\\\\x00\\\\x28::/system/bin/houdini:P'"
    ' > /proc/sys/fs/binfmt_misc/register"\n'
    '    exec -- /system/bin/sh -c "echo '
    "':arm_dyn:M::\\\\x7f\\\\x45\\\\x4c\\\\x46\\\\x01\\\\x01\\\\x01\\\\x00\\\\x00\\\\x00"
    "\\\\x00\\\\x00\\\\x00\\\\x00\\\\x00\\\\x00\\\\x03\\\\x00\\\\x28::/system/bin/houdini:P'"
    ' >> /proc/sys/fs/binfmt_misc/register"\n'
    '    exec -- /system/bin/sh -c "echo '
    "':arm64_exe:M::\\\\x7f\\\\x45\\\\x4c\\\\x46\\\\x02\\\\x01\\\\x01\\\\x00\\\\x00\\\\x00"
    "\\\\x00\\\\x00\\\\x00\\\\x00\\\\x00\\\\x00\\\\x02\\\\x00\\\\xb7::/system/bin/houdini64:P'"
    ' >> /proc/sys/fs/binfmt_misc/register"\n'
    '    exec -- /system/bin/sh -c "echo '
    "':arm64_dyn:M::\\\\x7f\\\\x45\\\\x4c\\\\x46\\\\x02\\\\x01\\\\x01\\\\x00\\\\x00\\\\x00"
    "\\\\x00\\\\x00\\\\x00\\\\x00\\\\x00\\\\x00\\\\x03\\\\x00\\\\xb7::/system/bin/houdini64:P'"
    ' >> /proc/sys/fs/binfmt_misc/register"\n'
)

# Pinned Android 13 ARM64 + ARM32 translation layer prebuilt archives with SHA-256 verification.
WAYDROID_ARM_SPECS: dict[str, dict[str, Any]] = {
    "libhoudini": {
        "label": "Intel libhoudini (ARM64 + ARM32)",
        "url": (
            "https://github.com/supremegamers/vendor_intel_proprietary_houdini/archive/"
            "2f8f088671182e17e67321e098e8411a3972a628.zip"
        ),
        "sha256": "2e82cdc88ddc4d418f7fb861aeebb7c49c83a91b97f57da10510b5e1146a4ed5",
        "props": {
            "ro.product.cpu.abilist": "x86_64,x86,arm64-v8a,armeabi-v7a,armeabi",
            "ro.product.cpu.abilist32": "x86,armeabi-v7a,armeabi",
            "ro.product.cpu.abilist64": "x86_64,arm64-v8a",
            "ro.dalvik.vm.native.bridge": "libhoudini.so",
            "ro.enable.native.bridge.exec": "1",
            "ro.dalvik.vm.isa.arm": "x86",
            "ro.dalvik.vm.isa.arm64": "x86_64",
        },
        "init_rc_rel": "etc/init/houdini.rc",
        "init_rc_content": _HOUDINI_INIT_RC,
    },
    "libndk": {
        "label": "Google libndk (ARM64 + ARM32)",
        "url": (
            "https://github.com/supremegamers/vendor_google_proprietary_ndk_translation-prebuilt/"
            "archive/68734c52556d3d7a6db34c603dd9276915c29f2f.zip"
        ),
        "sha256": "a142d1586c9eafb5edf62277110f2128bc03066179a6783bcaa33ee322e1cbd0",
        "props": {
            "ro.product.cpu.abilist": "x86_64,x86,arm64-v8a,armeabi-v7a,armeabi",
            "ro.product.cpu.abilist32": "x86,armeabi-v7a,armeabi",
            "ro.product.cpu.abilist64": "x86_64,arm64-v8a",
            "ro.dalvik.vm.native.bridge": "libndk_translation.so",
            "ro.enable.native.bridge.exec": "1",
            "ro.vendor.enable.native.bridge.exec": "1",
            "ro.vendor.enable.native.bridge.exec64": "1",
            "ro.ndk_translation.version": "0.2.3",
            "ro.dalvik.vm.isa.arm": "x86",
            "ro.dalvik.vm.isa.arm64": "x86_64",
        },
        "init_rc_rel": None,
        "init_rc_content": None,
    },
}

WAYDROID_ALL_ARM_PROPS: tuple[str, ...] = (
    "ro.product.cpu.abilist",
    "ro.product.cpu.abilist32",
    "ro.product.cpu.abilist64",
    "ro.dalvik.vm.native.bridge",
    "ro.enable.native.bridge.exec",
    "ro.vendor.enable.native.bridge.exec",
    "ro.vendor.enable.native.bridge.exec64",
    "ro.ndk_translation.version",
    "ro.dalvik.vm.isa.arm",
    "ro.dalvik.vm.isa.arm64",
)

_WAYDROID_ARM_OVERLAY_REL_PATHS: tuple[str, ...] = (
    "bin/arm",
    "bin/arm64",
    "bin/houdini",
    "bin/houdini64",
    "bin/ndk_translation_program_runner_binfmt_misc",
    "bin/ndk_translation_program_runner_binfmt_misc_arm64",
    "etc/binfmt_misc",
    "etc/cpuinfo.arm.txt",
    "etc/cpuinfo.arm64.txt",
    "etc/ld.config.arm.txt",
    "etc/ld.config.arm64.txt",
    "etc/init/houdini.rc",
    "etc/init/ndk_translation.rc",
    "lib/arm",
    "lib/libhoudini.so",
    "lib64/arm64",
    "lib64/libhoudini.so",
)


def _detect_ubuntu_codename(os_release_path: Path = Path("/etc/os-release")) -> str:
    """Detect Ubuntu release codename for repo.waydro.id (fallback 'noble')."""
    values: dict[str, str] = {}
    if os_release_path.is_file():
        for line in os_release_path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, _, val = stripped.partition("=")
            values[key.strip()] = val.strip().strip('"').strip("'")
    for key in ("UBUNTU_CODENAME", "VERSION_CODENAME"):
        codename = values.get(key, "").lower()
        if codename in WAYDROID_SUPPORTED_CODENAMES:
            return codename
    return "noble"


def _compute_file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _remove_waydroid_arm_overlay_files(system_dir: Path) -> list[str]:
    """Remove strictly whitelisted libhoudini/libndk files from Waydroid overlay/system."""
    removed: list[str] = []
    if not system_dir.is_dir():
        return removed
    root_resolved = system_dir.resolve()
    candidates: list[Path] = [system_dir / rel for rel in _WAYDROID_ARM_OVERLAY_REL_PATHS]
    for lib_sub in ("lib", "lib64"):
        sub_dir = system_dir / lib_sub
        if sub_dir.is_dir():
            candidates.extend(sorted(sub_dir.glob("libndk*")))

    for path in candidates:
        if not (path.exists() or path.is_symlink()):
            continue
        try:
            resolved = path.resolve(strict=False)
            resolved.relative_to(root_resolved)
        except ValueError:
            continue
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)
        removed.append(str(path.relative_to(system_dir)))
    return removed


def _safe_extract_waydroid_prebuilts(zip_path: Path, dest_system_dir: Path) -> list[str]:
    """Extract strictly '<topdir>/prebuilts/*' entries into dest_system_dir with Zip Slip checks."""
    dest_system_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_system_dir.resolve()
    extracted: list[str] = []

    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            raw_name = info.filename
            if not raw_name or raw_name.startswith("/") or "\\" in raw_name:
                raise ValueError(f"Unsafe zip entry path: {raw_name!r}")
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == stat.S_IFLNK:
                raise ValueError(f"Refusing symlink entry in archive: {raw_name!r}")

            parts = Path(raw_name).parts
            if ".." in parts:
                raise ValueError(f"Path traversal detected in archive: {raw_name!r}")
            if len(parts) < 3 or parts[1] != "prebuilts":
                continue

            rel_parts = parts[2:]
            rel_path = Path(*rel_parts)
            target = (dest_system_dir / rel_path).resolve(strict=False)
            try:
                target.relative_to(dest_resolved)
            except ValueError as exc:
                raise ValueError(f"Archive entry escapes overlay root: {raw_name!r}") from exc

            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src_f, target.open("wb") as dst_f:
                    shutil.copyfileobj(src_f, dst_f)
                extracted.append(rel_path.as_posix())

    if not extracted:
        raise ValueError("Archive did not contain any expected 'prebuilts/' files.")
    return extracted


def _apply_waydroid_overlay_perms(
    system_dir: Path,
    rel_paths: Sequence[str],
    *,
    chown_fn: Callable[[Path, int, int], None] | None = None,
) -> None:
    """Apply Android ownership/permissions (root:shell 0755 on bin/, root:root 0644/0755 else)."""
    is_root = os.geteuid() == 0
    chown = chown_fn or (lambda p, u, g: os.chown(p, u, g))
    touched_dirs: set[Path] = set()
    for rel in rel_paths:
        target = system_dir / rel
        if not target.exists() or target.is_symlink():
            continue
        is_bin = "bin" in Path(rel).parts
        gid = 2000 if is_bin else 0
        file_mode = 0o755 if is_bin else 0o644
        os.chmod(target, 0o755 if target.is_dir() else file_mode)
        if is_root or chown_fn is not None:
            with contextlib.suppress(PermissionError, OSError):
                chown(target, 0, gid)

        parent = target.parent
        while parent != system_dir and parent != parent.parent:
            if parent not in touched_dirs:
                touched_dirs.add(parent)
                p_is_bin = "bin" in parent.relative_to(system_dir).parts
                os.chmod(parent, 0o755)
                if is_root or chown_fn is not None:
                    with contextlib.suppress(PermissionError, OSError):
                        chown(parent, 0, 2000 if p_is_bin else 0)
            parent = parent.parent


_WAYDROID_DRM_DEVICE_RE = re.compile(r"\A/dev/dri/renderD[0-9]{1,4}\Z")

# Strict static whitelist of standard Linux Wi-Fi kernel driver unload/load sequences.
# Used by the `wifi-reset` recovery action; never accepts client-supplied module names.
_WIFI_DRIVER_RELOAD_MAP: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "iwlwifi": (("iwlmvm", "iwldvm", "iwlwifi"), ("iwlwifi",)),
    "rtw89_8852ae": (("rtw89_8852ae", "rtw89_pci", "rtw89_core"), ("rtw89_8852ae",)),
    "rtw89_8852be": (("rtw89_8852be", "rtw89_pci", "rtw89_core"), ("rtw89_8852be",)),
    "rtw89_8852ce": (("rtw89_8852ce", "rtw89_pci", "rtw89_core"), ("rtw89_8852ce",)),
    "rtw89_8851be": (("rtw89_8851be", "rtw89_pci", "rtw89_core"), ("rtw89_8851be",)),
    "rtw89_pci": (("rtw89_pci", "rtw89_core"), ("rtw89_pci",)),
    "rtw88_8822ce": (("rtw88_8822ce", "rtw88_pci", "rtw88_core"), ("rtw88_8822ce",)),
    "rtw88_8821ce": (("rtw88_8821ce", "rtw88_pci", "rtw88_core"), ("rtw88_8821ce",)),
    "rtw88_pci": (("rtw88_pci", "rtw88_core"), ("rtw88_pci",)),
    "ath10k_pci": (("ath10k_pci", "ath10k_core"), ("ath10k_pci",)),
    "ath11k_pci": (("ath11k_pci", "ath11k_core"), ("ath11k_pci",)),
    "ath12k": (("ath12k",), ("ath12k",)),
    "mt7921e": (("mt7921e", "mt7921_common"), ("mt7921e",)),
    "brcmfmac": (("brcmfmac",), ("brcmfmac",)),
}
_NVIDIA_SLEEP_SERVICES: tuple[str, ...] = (
    "nvidia-suspend.service",
    "nvidia-hibernate.service",
    "nvidia-resume.service",
)


def _detect_whitelisted_wifi_drivers(lspci_stdout: str) -> list[str]:
    """Return whitelisted Wi-Fi driver names present on PCI network/wireless controllers."""
    found: list[str] = []
    in_wifi_block = False
    for line in lspci_stdout.splitlines():
        if not line.startswith(("\t", " ")):
            lowered = line.lower()
            in_wifi_block = (
                "network controller" in lowered
                or "wireless" in lowered
                or "wi-fi" in lowered
                or "wifi" in lowered
            )
            continue
        if not in_wifi_block:
            continue
        stripped = line.strip()
        lowered = stripped.lower()
        if lowered.startswith(("kernel driver in use:", "kernel modules:")):
            raw_mods = stripped.split(":", 1)[1]
            for tok in raw_mods.split(","):
                mod = tok.strip()
                if mod in _WIFI_DRIVER_RELOAD_MAP and mod not in found:
                    found.append(mod)
    return found


def _update_waydroid_cfg_gpu(
    cfg_path: Path,
    *,
    drm_device: str | None,
    software_rendering: bool,
) -> None:
    """Atomically update Waydroid GPU selection in waydroid.cfg preserving all other keys."""
    if drm_device is not None and not _WAYDROID_DRM_DEVICE_RE.match(drm_device):
        raise ValueError(f"Invalid Waydroid DRM render node: {drm_device!r}")

    cfg = configparser.ConfigParser(interpolation=None)
    cfg.optionxform = str  # type: ignore[assignment]
    cfg.read(cfg_path, encoding="utf-8")
    if "waydroid" not in cfg:
        cfg["waydroid"] = {}
    if "properties" not in cfg:
        cfg["properties"] = {}

    if drm_device is None:
        cfg.remove_option("waydroid", "drm_device")
    else:
        cfg.set("waydroid", "drm_device", drm_device)

    if software_rendering:
        cfg.set("properties", "ro.hardware.gralloc", "default")
        cfg.set("properties", "ro.hardware.egl", "swiftshader")
    else:
        cfg.remove_option("properties", "ro.hardware.gralloc")
        cfg.remove_option("properties", "ro.hardware.egl")

    buf = io.StringIO()
    cfg.write(buf)
    _atomic_write_text(cfg_path, buf.getvalue(), mode=0o644, dir_mode=None)


def _update_waydroid_cfg_properties(
    cfg_path: Path,
    *,
    set_props: Mapping[str, str],
    remove_keys: Sequence[str],
) -> None:
    """Atomically update [properties] in /var/lib/waydroid/waydroid.cfg preserving [waydroid]."""
    cfg = configparser.ConfigParser(interpolation=None)
    cfg.optionxform = str  # type: ignore[assignment]
    cfg.read(cfg_path, encoding="utf-8")
    if "properties" not in cfg:
        cfg["properties"] = {}
    for key in remove_keys:
        cfg.remove_option("properties", key)
    for key, val in set_props.items():
        cfg.set("properties", key, val)
    buf = io.StringIO()
    cfg.write(buf)
    _atomic_write_text(cfg_path, buf.getvalue(), mode=0o644, dir_mode=None)


def _parse_apt_install_changes(stdout: str) -> tuple[int, int] | None:
    """Return (upgraded, newly_installed) from LC_ALL=C apt-get output, or None."""
    match = _APT_CHANGES_RE.search(stdout)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def _apt_had_no_changes(stdout: str) -> bool:
    changes = _parse_apt_install_changes(stdout)
    return changes is not None and changes == (0, 0)


def _flatpak_was_already_installed(stdout: str, stderr: str) -> bool:
    combined = f"{stdout}\n{stderr}".lower()
    return "already installed" in combined


def _running_kernel_package_name() -> str | None:
    rel = platform.release().strip()
    if rel and re.match(r"\A[0-9A-Za-z.+_-]+\Z", rel):
        return f"linux-image-{rel}"
    return None


def build_default_daemon_handlers(
    *,
    runner: DaemonCommandRunner | None = None,
    sysfs_root: Path = Path("/"),
    dns_dropin_path: Path = Path(RESOLVED_DROPIN_PATH),
    systemd_unit_dir: Path = Path("/etc/systemd/system"),
    nosnap_pref_path: Path = NOSNAP_PREF_PATH,
    apt_root: Path = Path("/"),
    timeshift_root: Path = Path("/timeshift"),
    snapper_root: Path = Path("/.snapshots"),
    proc_root: Path = Path("/proc"),
    mountinfo_path: Path = Path("/proc/self/mountinfo"),
    snapshot_min_age_seconds: int = INCOMPLETE_SNAPSHOT_MIN_AGE_SECONDS,
    caller_username: str | None = None,
    waydroid_root: Path = Path("/var/lib/waydroid"),
    os_release_path: Path = Path("/etc/os-release"),
    waydroid_arm_specs: Mapping[str, Mapping[str, Any]] | None = None,
    dri_by_path_dir: Path = Path("/dev/dri/by-path"),
    caller_home_dir: Path | None = None,
    download_bytes_fn: Callable[[str, float, int], bytes] | None = None,
    zram_dropin_path: Path = ZRAM_DROPIN_PATH,
) -> DaemonActionHandlers:
    """Create the default production DaemonActionHandlers with injectable test boundaries."""
    cmd: DaemonCommandRunner = runner or _AptLockAwareRunner()

    def _sysfs(whitelisted_path: str) -> Path:
        return sysfs_root / whitelisted_path.lstrip("/")

    async def _is_apt_installed(pkg_name: str) -> bool:
        if cmd.which("dpkg-query") is None:
            return False
        res = await cmd.run(
            ["/usr/bin/dpkg-query", "-W", "-f=${Status}", "--", pkg_name],
            env=LC_ALL_ENV,
            timeout_seconds=30.0,
        )
        return res.returncode == 0 and "install ok installed" in res.stdout

    async def _is_snap_installed(pkg_name: str) -> bool:
        if cmd.which("snap") is None:
            return False
        res = await cmd.run(
            ["/usr/bin/snap", "list", pkg_name],
            env=LC_ALL_ENV,
            timeout_seconds=30.0,
        )
        return res.returncode == 0

    async def _has_apt_candidate(pkg_name: str) -> bool:
        _validate_gaming_apt_package(pkg_name)
        if cmd.which("apt-cache") is None:
            return False
        res = await cmd.run(
            ["/usr/bin/apt-cache", "policy", "--", pkg_name],
            env=LC_ALL_ENV,
            timeout_seconds=30.0,
        )
        return res.returncode == 0 and _parse_apt_policy_has_candidate(res.stdout)

    async def _has_i386_arch() -> bool:
        if cmd.which("dpkg") is None:
            return False
        res = await cmd.run(
            ["/usr/bin/dpkg", "--print-foreign-architectures"],
            env=LC_ALL_ENV,
            timeout_seconds=15.0,
        )
        return res.returncode == 0 and "i386" in res.stdout.split()

    async def _detect_installed_nvidia_series() -> list[str]:
        if cmd.which("dpkg-query") is None:
            return []
        res = await cmd.run(
            ["/usr/bin/dpkg-query", "-W", "-f=${Package}\t${Status}\n"],
            env=LC_ALL_ENV,
            timeout_seconds=30.0,
        )
        if res.returncode != 0:
            return []
        series: set[str] = set()
        for line in res.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 2 or "install ok installed" not in parts[1]:
                continue
            match = _NVIDIA_SERIES_RE.match(parts[0].strip())
            if match:
                series.add(match.group(1))
        return sorted(series)

    async def _has_flathub_remote() -> bool:
        if cmd.which("flatpak") is None:
            return False
        res = await cmd.run(
            ["/usr/bin/flatpak", "remotes", "--columns=name"],
            env=LC_ALL_ENV,
            timeout_seconds=30.0,
        )
        if res.returncode != 0:
            return False
        remotes = {line.strip().lower() for line in res.stdout.splitlines() if line.strip()}
        return "flathub" in remotes

    async def _collect_available_gaming_packages(
        base_packages: Sequence[str],
        *,
        include_vulkan: bool = True,
        include_wine32: bool = False,
        include_nvidia_32bit: bool = True,
    ) -> list[str]:
        candidates: list[str] = list(base_packages)
        if include_vulkan:
            candidates.extend(_GAMING_BASE_VULKAN_PACKAGES)
        if include_wine32:
            candidates.extend(_GAMING_LUTRIS_WINE_PACKAGES)
        if include_nvidia_32bit:
            for series in await _detect_installed_nvidia_series():
                candidates.append(f"libnvidia-gl-{series}:i386")

        selected: list[str] = []
        seen: set[str] = set()
        for pkg in candidates:
            validated = _validate_gaming_apt_package(pkg)
            if validated in seen:
                continue
            if validated in base_packages or await _has_apt_candidate(validated):
                seen.add(validated)
                selected.append(validated)
        return selected

    async def _prepare_i386_and_multiverse(
        required_pkg: str | None,
    ) -> tuple[bool, str | None, list[list[str]]]:
        executed: list[list[str]] = []
        if not await _has_i386_arch():
            add_arch_argv = ["/usr/bin/dpkg", "--add-architecture", "i386"]
            executed.append(add_arch_argv)
            arch_res = await cmd.run(add_arch_argv, env=NONINTERACTIVE_ENV, timeout_seconds=60.0)
            if arch_res.returncode != 0:
                detail = _bounded(arch_res.stderr or arch_res.stdout) or f"exit code {arch_res.returncode}"
                return False, f"Failed to enable i386 multiarch support: {detail}", executed

        if (
            required_pkg
            and not await _has_apt_candidate(required_pkg)
            and cmd.which("add-apt-repository") is not None
        ):
            repo_argv = ["/usr/bin/add-apt-repository", "-y", "multiverse"]
            executed.append(repo_argv)
            await cmd.run(repo_argv, env=NONINTERACTIVE_ENV, timeout_seconds=120.0)

        upd_argv = ["/usr/bin/apt-get", "-y", "update"]
        executed.append(upd_argv)
        upd_res = await cmd.run(upd_argv, env=NONINTERACTIVE_ENV, timeout_seconds=180.0)
        if upd_res.returncode != 0:
            detail = _bounded(upd_res.stderr or upd_res.stdout) or f"exit code {upd_res.returncode}"
            return False, f"APT package index update failed: {detail}", executed

        if required_pkg and cmd.which("apt-cache") is not None and not await _has_apt_candidate(required_pkg):
            return (
                False,
                (
                    f"Package '{required_pkg}' has no installation candidate in APT. "
                    "Enable Ubuntu's 'multiverse' repository in Software & Updates and retry."
                ),
                executed,
            )
        return True, None, executed

    async def _check_apt_removal_safe(
        argv: Sequence[str],
        *,
        direct_packages: Sequence[str] = (),
        protect_self: bool = False,
    ) -> tuple[bool, list[str]]:
        """Simulate a destructive APT command (`-s`) and block if protected packages would be removed."""
        protected = set(PROTECTED_SYSTEM_PACKAGES)
        if protect_self:
            protected.add("unikit")
        running_kernel = _running_kernel_package_name()
        if running_kernel is not None:
            protected.add(running_kernel)

        blocked_direct = sorted({pkg.split(":", 1)[0] for pkg in direct_packages if pkg.split(":", 1)[0] in protected})
        if blocked_direct:
            return False, blocked_direct

        if not argv or argv[0] != "/usr/bin/apt-get":
            return True, []
        sim_argv = [argv[0], "-s", *argv[1:]]
        sim_res = await cmd.run(sim_argv, env=NONINTERACTIVE_ENV, timeout_seconds=120.0)
        if sim_res.returncode != 0:
            return True, []
        removed = _parse_apt_simulated_removals(sim_res.stdout)
        blocked = sorted({pkg for pkg in removed if pkg in protected})
        return (not blocked), blocked

    async def _manage_packages(
        operation: str,
        packages: tuple[str, ...],
        dry_run: bool,
    ) -> DaemonActionResult:
        op, pkgs, is_dry = validate_package_request(operation, packages, dry_run)
        manager = "apt"
        argv: list[str]
        env: dict[str, str]

        if op in {"remove", "purge"} and len(pkgs) == 1 and SNAP_NAME_RE.match(pkgs[0]):
            pkg_name = pkgs[0]
            apt_present = await _is_apt_installed(pkg_name)
            if not apt_present and await _is_snap_installed(pkg_name):
                manager = "snap"
                argv = (
                    ["/usr/bin/snap", "remove", "--purge", pkg_name]
                    if op == "purge"
                    else ["/usr/bin/snap", "remove", pkg_name]
                )
                env = dict(NONINTERACTIVE_ENV)
            else:
                argv, env = build_apt_get_command(op, pkgs)
        else:
            argv, env = build_apt_get_command(op, pkgs)

        base_details = {
            "manager": manager,
            "operation": op,
            "packages": list(pkgs),
            "command": argv,
        }
        if is_dry:
            return DaemonActionResult(
                ok=True,
                action="daemon.manage_packages",
                message=f"Dry run validated {manager} {op} command.",
                dry_run=True,
                details=base_details,
            )

        if manager == "apt" and op in {"remove", "purge", "autoremove"}:
            safe, blocked = await _check_apt_removal_safe(
                argv,
                direct_packages=pkgs,
                protect_self=(op == "autoremove"),
            )
            if not safe:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.manage_packages",
                    message=(
                        f"Blocked APT {op} to protect essential Ubuntu system "
                        f"package(s): {', '.join(blocked)}."
                    ),
                    dry_run=False,
                    details={**base_details, "blocked_packages": blocked},
                )

        res = await cmd.run(argv, env=env, timeout_seconds=600.0)
        details = {
            **base_details,
            "returncode": res.returncode,
            "stdout": _bounded(res.stdout),
            "stderr": _bounded(res.stderr),
        }
        if res.returncode != 0:
            detail = _bounded(res.stderr or res.stdout) or f"exit code {res.returncode}"
            return DaemonActionResult(
                ok=False,
                action="daemon.manage_packages",
                message=f"Package {op} failed ({manager}): {detail}",
                dry_run=False,
                details=details,
            )
        return DaemonActionResult(
            ok=True,
            action="daemon.manage_packages",
            message=f"Completed {manager} {op} for {len(pkgs)} package(s).",
            dry_run=False,
            details=details,
        )

    async def _clean_system_target(target: str, dry_run: bool) -> DaemonActionResult:
        clean_target = validate_choice(target, ALLOWED_CLEAN_TARGETS, "target")
        is_dry = validate_bool(dry_run, "dry_run")

        if clean_target == "snap-old-revisions":
            if cmd.which("snap") is None:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.clean_system_target",
                    message="Snap is not installed; no disabled revisions to clean.",
                    dry_run=is_dry,
                    details={"target": clean_target, "disabled_revisions": [], "removed": []},
                )
            list_res = await cmd.run(
                ["/usr/bin/snap", "list", "--all"],
                env=LC_ALL_ENV,
                timeout_seconds=60.0,
            )
            if list_res.returncode != 0:
                detail = _bounded(list_res.stderr) or f"exit code {list_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.clean_system_target",
                    message=f"Failed to list Snap revisions: {detail}",
                    dry_run=is_dry,
                    details={"target": clean_target, "returncode": list_res.returncode},
                )
            disabled = _parse_disabled_snap_revisions(list_res.stdout)
            formatted = [f"{name}:{rev}" for name, rev in disabled]
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.clean_system_target",
                    message=f"Dry run found {len(disabled)} disabled Snap revision(s).",
                    dry_run=True,
                    details={"target": clean_target, "disabled_revisions": formatted},
                )
            removed: list[str] = []
            errors: list[str] = []
            for name, rev in disabled:
                rm_res = await cmd.run(
                    ["/usr/bin/snap", "remove", name, f"--revision={rev}"],
                    env=NONINTERACTIVE_ENV,
                    timeout_seconds=180.0,
                )
                if rm_res.returncode == 0:
                    removed.append(f"{name}:{rev}")
                else:
                    err = _bounded(rm_res.stderr or rm_res.stdout) or f"exit code {rm_res.returncode}"
                    errors.append(f"{name}:{rev}: {err}")
            ok = not errors
            message = (
                f"Removed {len(removed)} disabled Snap revision(s)."
                if ok
                else f"Removed {len(removed)} revision(s) with {len(errors)} error(s)."
            )
            return DaemonActionResult(
                ok=ok,
                action="daemon.clean_system_target",
                message=message,
                dry_run=False,
                details={
                    "target": clean_target,
                    "disabled_revisions": formatted,
                    "removed": removed,
                    "errors": errors,
                },
            )

        if clean_target == "timeshift-broken-snapshots":
            items, skip_reason = await asyncio.to_thread(
                find_incomplete_timeshift_snapshots,
                timeshift_root=timeshift_root,
                proc_root=proc_root,
                mountinfo_path=mountinfo_path,
                min_age_seconds=snapshot_min_age_seconds,
                measure_size=False,
            )
            if skip_reason is not None:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.clean_system_target",
                    message=skip_reason,
                    dry_run=is_dry,
                    details={"target": clean_target, "skipped_reason": skip_reason},
                )
            names = [item.snapshot_id for item in items]
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.clean_system_target",
                    message=(
                        f"Dry run found {len(names)} incomplete Timeshift snapshot(s) "
                        "(valid restore points are never touched)."
                    ),
                    dry_run=True,
                    details={"target": clean_target, "incomplete_snapshots": names},
                )
            if not items:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.clean_system_target",
                    message=(
                        "No incomplete Timeshift snapshots found "
                        "(all valid restore points untouched)."
                    ),
                    dry_run=False,
                    details={"target": clean_target, "removed": []},
                )
            expected_parent = (timeshift_root / "snapshots").resolve()
            removed_ts: list[str] = []
            ts_errors: list[str] = []
            for item in items:
                if await asyncio.to_thread(
                    is_process_running, TIMESHIFT_PROCESS_NAMES, proc_root=proc_root
                ):
                    ts_errors.append(
                        f"{item.snapshot_id}: aborted because Timeshift started running."
                    )
                    break
                if (
                    item.path.is_symlink()
                    or item.path.resolve().parent != expected_parent
                    or not TIMESHIFT_SNAPSHOT_RE.match(item.path.name)
                ):
                    ts_errors.append(f"{item.snapshot_id}: failed path boundary validation.")
                    continue
                try:
                    await asyncio.to_thread(shutil.rmtree, item.path)
                    removed_ts.append(item.snapshot_id)
                except OSError as exc:
                    ts_errors.append(f"{item.snapshot_id}: {exc}")
            ok_ts = not ts_errors
            msg_ts = (
                f"Removed {len(removed_ts)} incomplete Timeshift snapshot(s) "
                "(all valid restore points preserved)."
                if ok_ts
                else f"Removed {len(removed_ts)} incomplete snapshot(s) with {len(ts_errors)} error(s)."
            )
            return DaemonActionResult(
                ok=ok_ts,
                action="daemon.clean_system_target",
                message=msg_ts,
                dry_run=False,
                details={
                    "target": clean_target,
                    "incomplete_snapshots": names,
                    "removed": removed_ts,
                    "errors": ts_errors,
                },
            )

        if clean_target == "snapper-broken-snapshots":
            known_snapper_ids: set[str] = set()
            if cmd.which("snapper") is not None:
                sn_res = await cmd.run(
                    ["/usr/bin/snapper", "--no-dbus", "list", "--columns", "number"],
                    env=LC_ALL_ENV,
                    timeout_seconds=30.0,
                )
                if sn_res.returncode != 0:
                    detail = _bounded(sn_res.stderr or sn_res.stdout) or f"exit code {sn_res.returncode}"
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.clean_system_target",
                        message=(
                            "Refusing to clean Snapper snapshots because 'snapper list' "
                            f"failed: {detail}"
                        ),
                        dry_run=is_dry,
                        details={"target": clean_target, "returncode": sn_res.returncode},
                    )
                for line in sn_res.stdout.splitlines():
                    token_id = line.strip().rstrip("*+-")
                    if SNAPPER_SNAPSHOT_RE.match(token_id):
                        known_snapper_ids.add(token_id)

            sn_items, sn_skip = await asyncio.to_thread(
                find_incomplete_snapper_snapshots,
                snapshots_root=snapper_root,
                proc_root=proc_root,
                mountinfo_path=mountinfo_path,
                known_snapper_ids=known_snapper_ids,
                min_age_seconds=snapshot_min_age_seconds,
                measure_size=False,
            )
            if sn_skip is not None:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.clean_system_target",
                    message=sn_skip,
                    dry_run=is_dry,
                    details={"target": clean_target, "skipped_reason": sn_skip},
                )
            sn_ids = [item.snapshot_id for item in sn_items]
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.clean_system_target",
                    message=(
                        f"Dry run found {len(sn_ids)} incomplete Snapper snapshot(s) "
                        "(valid and active snapshots are never touched)."
                    ),
                    dry_run=True,
                    details={"target": clean_target, "incomplete_snapshots": sn_ids},
                )
            if not sn_items:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.clean_system_target",
                    message=(
                        "No incomplete Snapper snapshots found "
                        "(all valid restore points untouched)."
                    ),
                    dry_run=False,
                    details={"target": clean_target, "removed": []},
                )
            if cmd.which("btrfs") is None:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.clean_system_target",
                    message="The 'btrfs' utility is required to remove orphaned Snapper subvolumes.",
                    dry_run=False,
                    details={"target": clean_target, "incomplete_snapshots": sn_ids},
                )
            expected_sn_parent = snapper_root.resolve()
            removed_sn: list[str] = []
            sn_errors: list[str] = []
            for item in sn_items:
                if await asyncio.to_thread(
                    is_process_running, SNAPPER_PROCESS_NAMES, proc_root=proc_root
                ):
                    sn_errors.append(f"{item.snapshot_id}: aborted because Snapper started running.")
                    break
                if (
                    item.path.is_symlink()
                    or item.path.resolve().parent != expected_sn_parent
                    or not SNAPPER_SNAPSHOT_RE.match(item.path.name)
                ):
                    sn_errors.append(f"{item.snapshot_id}: failed path boundary validation.")
                    continue
                subvol_path = item.path / "snapshot"
                if subvol_path.exists() and not subvol_path.is_symlink():
                    del_res = await cmd.run(
                        ["/usr/bin/btrfs", "subvolume", "delete", "--", str(subvol_path)],
                        env=LC_ALL_ENV,
                        timeout_seconds=120.0,
                    )
                    if del_res.returncode != 0:
                        err = _bounded(del_res.stderr or del_res.stdout) or f"exit code {del_res.returncode}"
                        sn_errors.append(f"{item.snapshot_id}: {err}")
                        continue
                try:
                    def _cleanup_empty_snapper_dir(snap_dir: Path) -> None:
                        bad_info = snap_dir / "info.xml"
                        if bad_info.exists() and not bad_info.is_symlink():
                            bad_info.unlink()
                        snap_dir.rmdir()

                    await asyncio.to_thread(_cleanup_empty_snapper_dir, item.path)
                    removed_sn.append(item.snapshot_id)
                except OSError as exc:
                    sn_errors.append(f"{item.snapshot_id}: {exc}")
            ok_sn = not sn_errors
            msg_sn = (
                f"Removed {len(removed_sn)} incomplete Snapper snapshot(s) "
                "(all valid restore points preserved)."
                if ok_sn
                else f"Removed {len(removed_sn)} incomplete snapshot(s) with {len(sn_errors)} error(s)."
            )
            return DaemonActionResult(
                ok=ok_sn,
                action="daemon.clean_system_target",
                message=msg_sn,
                dry_run=False,
                details={
                    "target": clean_target,
                    "incomplete_snapshots": sn_ids,
                    "removed": removed_sn,
                    "errors": sn_errors,
                },
            )

        target_commands: dict[str, tuple[list[str], dict[str, str]]] = {
            "apt-cache": (["/usr/bin/apt-get", "-y", "clean"], dict(NONINTERACTIVE_ENV)),
            "apt-autoremove": (["/usr/bin/apt-get", "-y", "autoremove"], dict(NONINTERACTIVE_ENV)),
            "journald-vacuum": (["/usr/bin/journalctl", "--vacuum-time=7d"], dict(LC_ALL_ENV)),
        }
        argv, env = target_commands[clean_target]
        if is_dry:
            return DaemonActionResult(
                ok=True,
                action="daemon.clean_system_target",
                message=f"Dry run validated cleanup target '{clean_target}'.",
                dry_run=True,
                details={"target": clean_target, "command": argv},
            )
        if clean_target == "apt-autoremove":
            safe, blocked = await _check_apt_removal_safe(argv, protect_self=True)
            if not safe:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.clean_system_target",
                    message=(
                        "Blocked apt-autoremove to protect essential Ubuntu "
                        f"package(s): {', '.join(blocked)}."
                    ),
                    dry_run=False,
                    details={"target": clean_target, "command": argv, "blocked_packages": blocked},
                )
        res = await cmd.run(argv, env=env, timeout_seconds=300.0)
        details = {
            "target": clean_target,
            "command": argv,
            "returncode": res.returncode,
            "stdout": _bounded(res.stdout),
            "stderr": _bounded(res.stderr),
        }
        if res.returncode != 0:
            detail = _bounded(res.stderr or res.stdout) or f"exit code {res.returncode}"
            return DaemonActionResult(
                ok=False,
                action="daemon.clean_system_target",
                message=f"Cleanup target '{clean_target}' failed: {detail}",
                dry_run=False,
                details=details,
            )
        return DaemonActionResult(
            ok=True,
            action="daemon.clean_system_target",
            message=f"Completed cleanup target '{clean_target}'.",
            dry_run=False,
            details=details,
        )

    async def _set_gpu_driver(flavor: str, dry_run: bool) -> DaemonActionResult:
        gpu_flavor = validate_choice(flavor, ALLOWED_GPU_DRIVERS, "flavor")
        is_dry = validate_bool(dry_run, "dry_run")

        if gpu_flavor in {"nvidia-open", "nvidia-proprietary"}:
            if cmd.which("ubuntu-drivers") is None:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.set_gpu_driver",
                    message="The 'ubuntu-drivers' utility is not installed.",
                    dry_run=is_dry,
                    details={"flavor": gpu_flavor, "reboot_required": False},
                )
            probe = await cmd.run(
                ["/usr/bin/ubuntu-drivers", "devices"],
                env=LC_ALL_ENV,
                timeout_seconds=60.0,
            )
            if probe.returncode != 0:
                detail = _bounded(probe.stderr or probe.stdout) or f"exit code {probe.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.set_gpu_driver",
                    message=f"Failed to query available GPU drivers: {detail}",
                    dry_run=is_dry,
                    details={"flavor": gpu_flavor, "reboot_required": False},
                )
            want_open = gpu_flavor == "nvidia-open"
            selected = _select_nvidia_driver_package(probe.stdout, want_open=want_open)
            if selected is None:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.set_gpu_driver",
                    message=f"No matching '{gpu_flavor}' package was reported by ubuntu-drivers.",
                    dry_run=is_dry,
                    details={"flavor": gpu_flavor, "reboot_required": False},
                )
            validated_pkg = validate_package_name(selected)
            argv, env = build_apt_get_command("install", (validated_pkg,))
            details = {
                "flavor": gpu_flavor,
                "package": validated_pkg,
                "command": argv,
                "reboot_required": True,
            }
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.set_gpu_driver",
                    message=(
                        f"Dry run selected '{validated_pkg}' for '{gpu_flavor}'. "
                        "A reboot is required after applying."
                    ),
                    dry_run=True,
                    details=details,
                )
            await cmd.run(
                ["/usr/bin/apt-get", "-y", "update"],
                env=NONINTERACTIVE_ENV,
                timeout_seconds=180.0,
            )
            res = await cmd.run(argv, env=env, timeout_seconds=900.0)
            details["returncode"] = res.returncode
            details["stdout"] = _bounded(res.stdout)
            details["stderr"] = _bounded(res.stderr)
            if res.returncode != 0:
                detail = _bounded(res.stderr or res.stdout) or f"exit code {res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.set_gpu_driver",
                    message=f"Failed to install GPU driver '{validated_pkg}': {detail}",
                    dry_run=False,
                    details=details,
                )
            if _apt_had_no_changes(res.stdout):
                details["changed"] = False
                details["reboot_required"] = False
                return DaemonActionResult(
                    ok=True,
                    action="daemon.set_gpu_driver",
                    message=(
                        f"GPU driver '{validated_pkg}' is already installed and up to date "
                        "(no changes needed; reboot not required)."
                    ),
                    dry_run=False,
                    details=details,
                )
            details["changed"] = True
            return DaemonActionResult(
                ok=True,
                action="daemon.set_gpu_driver",
                message=f"Installed GPU driver '{validated_pkg}'. Reboot to activate the new driver.",
                dry_run=False,
                details=details,
            )

        # Switching back to open-source Nouveau driver.
        installed_nvidia: list[str] = []
        if cmd.which("dpkg-query") is not None:
            pkg_res = await cmd.run(
                ["/usr/bin/dpkg-query", "-W", "-f=${Package}\n"],
                env=LC_ALL_ENV,
                timeout_seconds=30.0,
            )
            if pkg_res.returncode == 0:
                installed_nvidia = sorted(
                    {
                        line.strip()
                        for line in pkg_res.stdout.splitlines()
                        if _INSTALLED_NVIDIA_RE.match(line.strip())
                    }
                )
        plan_steps: list[tuple[list[str], dict[str, str]]] = []
        if installed_nvidia:
            plan_steps.append(build_apt_get_command("purge", installed_nvidia))
        plan_steps.append(build_apt_get_command("autoremove"))
        if cmd.which("apt-cache") is None or await _has_apt_candidate("xserver-xorg-video-nouveau"):
            plan_steps.append(build_apt_get_command("install", ("xserver-xorg-video-nouveau",)))
        commands = [step_argv for step_argv, _ in plan_steps]
        details = {
            "flavor": gpu_flavor,
            "nvidia_packages": installed_nvidia,
            "commands": commands,
            "reboot_required": True,
        }
        if is_dry:
            return DaemonActionResult(
                ok=True,
                action="daemon.set_gpu_driver",
                message=(
                    "Dry run planned switch to Nouveau open-source driver. "
                    "A reboot is required after applying."
                ),
                dry_run=True,
                details=details,
            )
        for step_argv, step_env in plan_steps:
            if any(tok in step_argv for tok in ("purge", "remove", "autoremove")):
                safe, blocked = await _check_apt_removal_safe(step_argv, protect_self=True)
                if not safe:
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.set_gpu_driver",
                        message=(
                            "Aborted Nouveau switch to protect essential Ubuntu "
                            f"package(s): {', '.join(blocked)}."
                        ),
                        dry_run=False,
                        details={**details, "blocked_packages": blocked},
                    )
            res = await cmd.run(step_argv, env=step_env, timeout_seconds=600.0)
            if res.returncode != 0:
                detail = _bounded(res.stderr or res.stdout) or f"exit code {res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.set_gpu_driver",
                    message=f"Failed while switching to Nouveau: {detail}",
                    dry_run=False,
                    details={
                        **details,
                        "failed_command": step_argv,
                        "returncode": res.returncode,
                    },
                )
        return DaemonActionResult(
            ok=True,
            action="daemon.set_gpu_driver",
            message="Switched to the open-source Nouveau driver. Reboot to complete the change.",
            dry_run=False,
            details=details,
        )

    async def _install_media_preset(preset: str, dry_run: bool) -> DaemonActionResult:
        media_preset = validate_choice(preset, ALLOWED_MEDIA_PRESETS, "preset")
        is_dry = validate_bool(dry_run, "dry_run")
        packages = MEDIA_PRESET_PACKAGES[media_preset]
        argv, env = build_apt_get_command("install", packages)
        details = {"preset": media_preset, "packages": list(packages), "command": argv}
        if is_dry:
            return DaemonActionResult(
                ok=True,
                action="daemon.install_media_preset",
                message=f"Dry run validated media preset '{media_preset}' ({', '.join(packages)}).",
                dry_run=True,
                details=details,
            )
        await cmd.run(
            ["/usr/bin/apt-get", "-y", "update"],
            env=NONINTERACTIVE_ENV,
            timeout_seconds=180.0,
        )
        res = await cmd.run(argv, env=env, timeout_seconds=600.0)
        details["returncode"] = res.returncode
        details["stdout"] = _bounded(res.stdout)
        details["stderr"] = _bounded(res.stderr)
        if res.returncode != 0:
            detail = _bounded(res.stderr or res.stdout) or f"exit code {res.returncode}"
            return DaemonActionResult(
                ok=False,
                action="daemon.install_media_preset",
                message=f"Failed to install media preset '{media_preset}': {detail}",
                dry_run=False,
                details=details,
            )
        if _apt_had_no_changes(res.stdout):
            details["changed"] = False
            return DaemonActionResult(
                ok=True,
                action="daemon.install_media_preset",
                message=(
                    f"Media preset '{media_preset}' ({', '.join(packages)}) is already "
                    "installed and up to date (no changes needed)."
                ),
                dry_run=False,
                details=details,
            )
        details["changed"] = True
        return DaemonActionResult(
            ok=True,
            action="daemon.install_media_preset",
            message=f"Installed media preset '{media_preset}'.",
            dry_run=False,
            details=details,
        )

    async def _set_power_profile(profile: str) -> DaemonActionResult:
        valid_profile = validate_choice(profile, ALLOWED_POWER_PROFILES, "profile")
        profile_path = _sysfs(PLATFORM_PROFILE_PATH)
        if profile_path.is_file():
            try:
                await asyncio.to_thread(_write_sysfs_value, profile_path, valid_profile)
            except OSError as exc:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.set_power_profile",
                    message=f"Failed to write ACPI platform_profile: {exc}",
                    dry_run=False,
                    details={"profile": valid_profile, "backend": "sysfs"},
                )
            return DaemonActionResult(
                ok=True,
                action="daemon.set_power_profile",
                message=f"Applied power profile '{valid_profile}' via ACPI platform_profile.",
                dry_run=False,
                details={"profile": valid_profile, "backend": "sysfs"},
            )

        if cmd.which("powerprofilesctl") is not None:
            mapped = _POWER_PROFILE_CTL_MAP[valid_profile]
            argv = ["/usr/bin/powerprofilesctl", "set", mapped]
            res = await cmd.run(argv, env=LC_ALL_ENV, timeout_seconds=30.0)
            details = {
                "profile": valid_profile,
                "backend": "powerprofilesctl",
                "command": argv,
                "returncode": res.returncode,
            }
            if res.returncode != 0:
                detail = _bounded(res.stderr or res.stdout) or f"exit code {res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.set_power_profile",
                    message=f"Failed to set power profile via powerprofilesctl: {detail}",
                    dry_run=False,
                    details=details,
                )
            return DaemonActionResult(
                ok=True,
                action="daemon.set_power_profile",
                message=f"Applied power profile '{valid_profile}' via powerprofilesctl.",
                dry_run=False,
                details=details,
            )

        return DaemonActionResult(
            ok=False,
            action="daemon.set_power_profile",
            message="Neither ACPI platform_profile nor powerprofilesctl is available.",
            dry_run=False,
            details={"profile": valid_profile},
        )

    async def _set_battery_charging_mode(mode: str, persist: bool) -> DaemonActionResult:
        valid_mode = validate_choice(mode, ALLOWED_CHARGING_MODES, "mode")
        should_persist = validate_bool(persist, "persist")
        charging_mode = ChargingMode(valid_mode)

        cons_path = _sysfs(IDEAPAD_CONSERVATION_PATH)
        rapid_path = _sysfs(IDEAPAD_RAPID_CHARGE_PATH)
        tp_start_path = _sysfs(THINKPAD_START_THRESHOLD_PATH)
        tp_end_path = _sysfs(THINKPAD_END_THRESHOLD_PATH)

        if cons_path.exists():
            if charging_mode == ChargingMode.RAPID and not rapid_path.exists():
                return DaemonActionResult(
                    ok=False,
                    action="daemon.set_battery_charging_mode",
                    message="Rapid Charge is not exposed by this Lenovo firmware.",
                    dry_run=False,
                    details={"mode": valid_mode, "vendor_family": "ideapad"},
                )
            states = resolve_ideapad_sysfs_states(charging_mode)
            writes: list[tuple[Path, str]] = [(cons_path, str(states["conservation_mode"]))]
            if rapid_path.exists():
                writes.append((rapid_path, str(states["rapid_charge"])))
            # Disable any active mode ('0') before enabling the target mode ('1').
            writes.sort(key=lambda item: item[1])

            try:
                for node_path, node_val in writes:
                    await asyncio.to_thread(_write_sysfs_value, node_path, node_val)
            except OSError as exc:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.set_battery_charging_mode",
                    message=f"Failed to update Lenovo battery charging mode: {exc}",
                    dry_run=False,
                    details={"mode": valid_mode, "vendor_family": "ideapad"},
                )

            unit_path = systemd_unit_dir / _BATTERY_PERSISTENCE_UNIT_NAME
            has_systemctl = cmd.which("systemctl") is not None
            if should_persist:
                unit_content = render_systemd_persistence_unit(charging_mode)
                await asyncio.to_thread(_atomic_write_text, unit_path, unit_content, mode=0o644)
                if has_systemctl:
                    reload_res = await cmd.run(
                        ["/usr/bin/systemctl", "daemon-reload"],
                        env=LC_ALL_ENV,
                        timeout_seconds=30.0,
                    )
                    enable_res = await cmd.run(
                        ["/usr/bin/systemctl", "enable", _BATTERY_PERSISTENCE_UNIT_NAME],
                        env=LC_ALL_ENV,
                        timeout_seconds=30.0,
                    )
                    if reload_res.returncode != 0 or enable_res.returncode != 0:
                        detail = _bounded(enable_res.stderr or reload_res.stderr)
                        return DaemonActionResult(
                            ok=False,
                            action="daemon.set_battery_charging_mode",
                            message=(
                                f"Battery mode '{valid_mode}' applied, but boot persistence "
                                f"failed: {detail}"
                            ),
                            dry_run=False,
                            details={
                                "mode": valid_mode,
                                "vendor_family": "ideapad",
                                "persist": True,
                            },
                        )
            elif unit_path.exists():
                if has_systemctl:
                    await cmd.run(
                        ["/usr/bin/systemctl", "disable", _BATTERY_PERSISTENCE_UNIT_NAME],
                        env=LC_ALL_ENV,
                        timeout_seconds=30.0,
                    )
                await asyncio.to_thread(os.remove, unit_path)
                if has_systemctl:
                    await cmd.run(
                        ["/usr/bin/systemctl", "daemon-reload"],
                        env=LC_ALL_ENV,
                        timeout_seconds=30.0,
                    )

            return DaemonActionResult(
                ok=True,
                action="daemon.set_battery_charging_mode",
                message=f"Set Lenovo IdeaPad charging mode to '{valid_mode}'.",
                dry_run=False,
                details={
                    "mode": valid_mode,
                    "vendor_family": "ideapad",
                    "states": states,
                    "persist": should_persist,
                },
            )

        if tp_start_path.exists() and tp_end_path.exists():
            if charging_mode == ChargingMode.RAPID:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.set_battery_charging_mode",
                    message="Rapid Charge mode is not supported on ThinkPad threshold firmware.",
                    dry_run=False,
                    details={"mode": valid_mode, "vendor_family": "thinkpad"},
                )
            try:
                if charging_mode == ChargingMode.NORMAL:
                    await asyncio.to_thread(_write_sysfs_value, tp_end_path, "100")
                    await asyncio.to_thread(_write_sysfs_value, tp_start_path, "0")
                    thresholds = {"start_percent": 0, "end_percent": 100}
                else:
                    # Lower start first to satisfy kernel invariant start < end.
                    await asyncio.to_thread(_write_sysfs_value, tp_start_path, "0")
                    await asyncio.to_thread(_write_sysfs_value, tp_end_path, "60")
                    await asyncio.to_thread(_write_sysfs_value, tp_start_path, "55")
                    thresholds = {"start_percent": 55, "end_percent": 60}
            except OSError as exc:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.set_battery_charging_mode",
                    message=f"Failed to update ThinkPad battery thresholds: {exc}",
                    dry_run=False,
                    details={"mode": valid_mode, "vendor_family": "thinkpad"},
                )
            return DaemonActionResult(
                ok=True,
                action="daemon.set_battery_charging_mode",
                message=f"Set ThinkPad charging mode to '{valid_mode}'.",
                dry_run=False,
                details={
                    "mode": valid_mode,
                    "vendor_family": "thinkpad",
                    "thresholds": thresholds,
                    "persist": should_persist,
                },
            )

        return DaemonActionResult(
            ok=False,
            action="daemon.set_battery_charging_mode",
            message="No supported Lenovo battery charging sysfs nodes were detected.",
            dry_run=False,
            details={"mode": valid_mode, "vendor_family": "generic"},
        )

    async def _apply_global_dns(preset_id: str, dry_run: bool) -> DaemonActionResult:
        valid_preset = validate_choice(preset_id, ALLOWED_DNS_PRESETS, "preset_id")
        is_dry = validate_bool(dry_run, "dry_run")

        if valid_preset == "automatic":
            details = {
                "preset_id": valid_preset,
                "dropin_path": str(dns_dropin_path),
                "action": "remove_dropin",
            }
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.apply_global_dns",
                    message="Dry run: would remove UniKit DNS drop-in to restore Automatic DNS.",
                    dry_run=True,
                    details=details,
                )
            if dns_dropin_path.parent.is_dir():
                await asyncio.to_thread(os.chmod, dns_dropin_path.parent, 0o755)
            if dns_dropin_path.exists():
                await asyncio.to_thread(os.remove, dns_dropin_path)
        else:
            dropin_content = render_resolved_dropin(valid_preset)
            details = {
                "preset_id": valid_preset,
                "dropin_path": str(dns_dropin_path),
                "action": "write_dropin",
                "content": dropin_content,
            }
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.apply_global_dns",
                    message=f"Dry run: DNS drop-in validated for preset '{valid_preset}'.",
                    dry_run=True,
                    details=details,
                )
            await asyncio.to_thread(_atomic_write_text, dns_dropin_path, dropin_content, mode=0o644)

        if cmd.which("systemctl") is not None:
            res = await cmd.run(
                ["/usr/bin/systemctl", "restart", "systemd-resolved"],
                env=LC_ALL_ENV,
                timeout_seconds=30.0,
            )
            details["returncode"] = res.returncode
            if res.returncode != 0:
                detail = _bounded(res.stderr or res.stdout) or f"exit code {res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.apply_global_dns",
                    message=f"DNS drop-in updated, but restarting systemd-resolved failed: {detail}",
                    dry_run=False,
                    details=details,
                )

        message = (
            "Restored Automatic/ISP DNS and restarted systemd-resolved."
            if valid_preset == "automatic"
            else f"Applied Global Private DNS preset '{valid_preset}'."
        )
        return DaemonActionResult(
            ok=True,
            action="daemon.apply_global_dns",
            message=message,
            dry_run=False,
            details=details,
        )

    async def _run_system_repair(repair_action: str, dry_run: bool) -> DaemonActionResult:
        action = validate_choice(repair_action, ALLOWED_REPAIR_ACTIONS, "repair_action")
        is_dry = validate_bool(dry_run, "dry_run")

        simple_commands: dict[str, tuple[list[str], dict[str, str], str]] = {
            "dpkg-configure": (
                ["/usr/bin/dpkg", "--configure", "-a"],
                dict(NONINTERACTIVE_ENV),
                "Configured pending dpkg packages.",
            ),
            "apt-fix-broken": (
                ["/usr/bin/apt-get", "-y", "--fix-broken", "install"],
                dict(NONINTERACTIVE_ENV),
                "Repaired broken APT dependencies.",
            ),
            "flush-dns-cache": (
                ["/usr/bin/resolvectl", "flush-caches"],
                dict(LC_ALL_ENV),
                "Flushed systemd-resolved DNS caches.",
            ),
        }

        if action in simple_commands:
            argv, env, ok_message = simple_commands[action]
            details = {"repair_action": action, "command": argv}
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=f"Dry run validated repair action '{action}'.",
                    dry_run=True,
                    details=details,
                )
            res = await cmd.run(argv, env=env, timeout_seconds=300.0)
            details["returncode"] = res.returncode
            details["stdout"] = _bounded(res.stdout)
            details["stderr"] = _bounded(res.stderr)
            if res.returncode != 0:
                detail = _bounded(res.stderr or res.stdout) or f"exit code {res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Repair action '{action}' failed: {detail}",
                    dry_run=False,
                    details=details,
                )
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=ok_message,
                dry_run=False,
                details=details,
            )

        if action == "wifi-reset":
            detected_drivers: list[str] = []
            lspci_bin = cmd.which("lspci")
            if lspci_bin is not None:
                lspci_res = await cmd.run(
                    [lspci_bin, "-D", "-nnk"],
                    env=LC_ALL_ENV,
                    timeout_seconds=15.0,
                )
                if lspci_res.returncode == 0:
                    detected_drivers = _detect_whitelisted_wifi_drivers(lspci_res.stdout)

            steps: list[list[str]] = []
            rfkill_bin = cmd.which("rfkill")
            modprobe_bin = cmd.which("modprobe")
            systemctl_bin = cmd.which("systemctl")
            if rfkill_bin is not None:
                steps.append([rfkill_bin, "unblock", "wifi"])
            if modprobe_bin is not None:
                for drv in detected_drivers:
                    unload_seq, load_seq = _WIFI_DRIVER_RELOAD_MAP[drv]
                    for umod in unload_seq:
                        steps.append([modprobe_bin, "-r", umod])
                    for lmod in load_seq:
                        steps.append([modprobe_bin, lmod])
            if systemctl_bin is not None:
                steps.append([systemctl_bin, "restart", "NetworkManager"])

            details = {
                "repair_action": action,
                "detected_wifi_drivers": detected_drivers,
                "commands": steps,
            }
            if is_dry:
                drv_desc = (
                    ", ".join(detected_drivers)
                    if detected_drivers
                    else "none (rfkill + NetworkManager only)"
                )
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        f"Dry run validated Wi-Fi reset (rfkill unblock, driver reload: "
                        f"{drv_desc}, restart NetworkManager)."
                    ),
                    dry_run=True,
                    details=details,
                )

            warnings: list[str] = []
            if rfkill_bin is not None:
                rf_res = await cmd.run(
                    [rfkill_bin, "unblock", "wifi"], env=LC_ALL_ENV, timeout_seconds=15.0
                )
                if rf_res.returncode != 0:
                    warnings.append(f"rfkill: {_bounded(rf_res.stderr or rf_res.stdout)}")

            reloaded: list[str] = []
            if modprobe_bin is not None:
                for drv in detected_drivers:
                    unload_seq, load_seq = _WIFI_DRIVER_RELOAD_MAP[drv]
                    for umod in unload_seq:
                        # Unloading optional sibling modules (e.g., iwldvm) is best-effort.
                        await cmd.run(
                            [modprobe_bin, "-r", umod], env=LC_ALL_ENV, timeout_seconds=20.0
                        )
                    for lmod in load_seq:
                        ld_res = await cmd.run(
                            [modprobe_bin, lmod], env=LC_ALL_ENV, timeout_seconds=20.0
                        )
                        if ld_res.returncode == 0:
                            reloaded.append(lmod)
                        else:
                            warnings.append(
                                f"modprobe {lmod}: {_bounded(ld_res.stderr or ld_res.stdout)}"
                            )

            if systemctl_bin is not None:
                nm_res = await cmd.run(
                    [systemctl_bin, "restart", "NetworkManager"],
                    env=LC_ALL_ENV,
                    timeout_seconds=30.0,
                )
                if nm_res.returncode != 0:
                    detail = (
                        _bounded(nm_res.stderr or nm_res.stdout)
                        or f"exit code {nm_res.returncode}"
                    )
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=f"Wi-Fi reset could not restart NetworkManager: {detail}",
                        dry_run=False,
                        details={**details, "reloaded": reloaded, "warnings": warnings},
                    )

            drv_note = (
                f"reloaded {', '.join(reloaded)}"
                if reloaded
                else "unblocked rfkill & restarted NetworkManager"
            )
            tip = (
                " If Wi-Fi is still missing after booting from Windows, disable Windows Fast "
                "Startup and perform one full reboot."
            )
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=f"Wi-Fi recovery completed ({drv_note}).{tip}",
                dry_run=False,
                details={**details, "reloaded": reloaded, "warnings": warnings},
            )

        if action == "bluetooth-restart":
            rfkill_bin = cmd.which("rfkill")
            systemctl_bin = cmd.which("systemctl")
            bt_cmds: list[list[str]] = []
            if rfkill_bin is not None:
                bt_cmds.append([rfkill_bin, "unblock", "bluetooth"])
            if systemctl_bin is not None:
                bt_cmds.append([systemctl_bin, "restart", "bluetooth.service"])
            details = {"repair_action": action, "commands": bt_cmds}
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        "Dry run validated Bluetooth recovery "
                        "(rfkill unblock + restart bluetooth.service)."
                    ),
                    dry_run=True,
                    details=details,
                )
            if systemctl_bin is None:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message="'systemctl' is required to restart bluetooth.service.",
                    dry_run=False,
                    details=details,
                )
            if rfkill_bin is not None:
                await cmd.run(
                    [rfkill_bin, "unblock", "bluetooth"], env=LC_ALL_ENV, timeout_seconds=15.0
                )
            bt_res = await cmd.run(
                [systemctl_bin, "restart", "bluetooth.service"],
                env=LC_ALL_ENV,
                timeout_seconds=30.0,
            )
            if bt_res.returncode != 0:
                detail = (
                    _bounded(bt_res.stderr or bt_res.stdout) or f"exit code {bt_res.returncode}"
                )
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Failed to restart Bluetooth service: {detail}",
                    dry_run=False,
                    details={**details, "returncode": bt_res.returncode},
                )
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message="Unblocked Bluetooth and restarted bluetooth.service.",
                dry_run=False,
                details=details,
            )

        if action == "nvidia-sleep-enable":
            systemctl_bin = cmd.which("systemctl")
            if systemctl_bin is None:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message="'systemctl' is not available.",
                    dry_run=is_dry,
                    details={"repair_action": action, "services": list(_NVIDIA_SLEEP_SERVICES)},
                )
            existing_units: list[str] = []
            for unit in _NVIDIA_SLEEP_SERVICES:
                chk = await cmd.run(
                    [systemctl_bin, "list-unit-files", unit],
                    env=LC_ALL_ENV,
                    timeout_seconds=15.0,
                )
                if chk.returncode == 0 and unit in chk.stdout:
                    existing_units.append(unit)
            if not existing_units:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=(
                        "NVIDIA sleep/resume systemd units were not found. "
                        "Install the official NVIDIA driver first."
                    ),
                    dry_run=is_dry,
                    details={"repair_action": action, "services": []},
                )
            enable_argv = [systemctl_bin, "enable", *existing_units]
            details = {
                "repair_action": action,
                "services": existing_units,
                "command": enable_argv,
            }
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=f"Dry run validated enabling {', '.join(existing_units)}.",
                    dry_run=True,
                    details=details,
                )
            en_res = await cmd.run(enable_argv, env=LC_ALL_ENV, timeout_seconds=30.0)
            if en_res.returncode != 0:
                detail = (
                    _bounded(en_res.stderr or en_res.stdout) or f"exit code {en_res.returncode}"
                )
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Failed to enable NVIDIA sleep services: {detail}",
                    dry_run=False,
                    details={**details, "returncode": en_res.returncode},
                )
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=f"Enabled NVIDIA sleep/resume services ({', '.join(existing_units)}).",
                dry_run=False,
                details=details,
            )

        if action == "install-office-fonts":
            font_pkgs = [
                "fonts-crosextra-carlito",
                "fonts-crosextra-caladea",
                "fonts-liberation2",
            ]
            install_argv = with_apt_lock_timeout(
                ["/usr/bin/apt-get", "-y", "install", "--", *font_pkgs]
            )
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        "Dry run validated installing open-source Office metric-compatible fonts "
                        "(Carlito/Calibri, Caladea/Cambria, Liberation2/Arial & Times New Roman). "
                        "Desktop UI fonts remain untouched."
                    ),
                    dry_run=True,
                    details={"repair_action": action, "packages": font_pkgs},
                )
            inst_res = await cmd.run(install_argv, env=NONINTERACTIVE_ENV, timeout_seconds=300.0)
            if inst_res.returncode != 0:
                detail = _bounded(inst_res.stderr or inst_res.stdout) or f"exit code {inst_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Office fonts installation failed: {detail}",
                    dry_run=False,
                    details={"repair_action": action, "packages": font_pkgs, "returncode": inst_res.returncode},
                )
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=(
                    "Installed Office-compatible fonts (Carlito/Calibri, Caladea/Cambria, "
                    "Liberation2/Arial & Times New Roman). Restart LibreOffice to use them."
                ),
                dry_run=False,
                details={"repair_action": action, "packages": font_pkgs},
            )

        if action == "install-appimage-fuse2":
            # Strictly install ONLY libfuse2t64 (zero conflict with fuse3 or ubuntu-desktop).
            fuse_pkgs = ["libfuse2t64"]
            install_argv = with_apt_lock_timeout(
                ["/usr/bin/apt-get", "-y", "install", "--", *fuse_pkgs]
            )
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        "Dry run validated installing libfuse2t64 (AppImage FUSE2 runtime library; "
                        "safe alongside fuse3 and Ubuntu GNOME)."
                    ),
                    dry_run=True,
                    details={"repair_action": action, "packages": fuse_pkgs},
                )
            inst_res = await cmd.run(install_argv, env=NONINTERACTIVE_ENV, timeout_seconds=240.0)
            if inst_res.returncode != 0:
                detail = _bounded(inst_res.stderr or inst_res.stdout) or f"exit code {inst_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Failed to install libfuse2t64: {detail}",
                    dry_run=False,
                    details={"repair_action": action, "packages": fuse_pkgs, "returncode": inst_res.returncode},
                )
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message="Installed libfuse2t64 cleanly for AppImage compatibility.",
                dry_run=False,
                details={"repair_action": action, "packages": fuse_pkgs},
            )

        if action == "zram-enable":
            if await _is_apt_installed("zram-config"):
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=(
                        "Legacy 'zram-config' is currently installed. Remove 'zram-config' first "
                        "to prevent conflicting ZRAM managers before enabling systemd-zram-generator."
                    ),
                    dry_run=is_dry,
                    details={"repair_action": action, "conflict": "zram-config"},
                )
            dropin_text = render_zram_dropin()
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        f"Dry run validated installing systemd-zram-generator, writing "
                        f"{zram_dropin_path} (zstd, min(ram/2, 8 GiB), priority 100), and "
                        "starting dev-zram0.swap (existing disk swap untouched)."
                    ),
                    dry_run=True,
                    details={"repair_action": action, "dropin_path": str(zram_dropin_path)},
                )
            if not await _is_apt_installed("systemd-zram-generator"):
                inst_res = await cmd.run(
                    with_apt_lock_timeout(
                        ["/usr/bin/apt-get", "-y", "install", "--", "systemd-zram-generator"]
                    ),
                    env=NONINTERACTIVE_ENV,
                    timeout_seconds=300.0,
                )
                if inst_res.returncode != 0:
                    detail = _bounded(inst_res.stderr or inst_res.stdout) or f"exit code {inst_res.returncode}"
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=f"Failed to install systemd-zram-generator: {detail}",
                        dry_run=False,
                        details={"repair_action": action, "returncode": inst_res.returncode},
                    )
            await asyncio.to_thread(_atomic_write_text, zram_dropin_path, dropin_text, mode=0o644)
            await cmd.run(
                ["/usr/bin/systemctl", "daemon-reload"],
                env=LC_ALL_ENV,
                timeout_seconds=30.0,
            )
            start_res = await cmd.run(
                ["/usr/bin/systemctl", "start", "dev-zram0.swap"],
                env=LC_ALL_ENV,
                timeout_seconds=30.0,
            )
            if start_res.returncode != 0:
                detail = _bounded(start_res.stderr or start_res.stdout) or f"exit code {start_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=(
                        f"Wrote {zram_dropin_path.name}, but activating dev-zram0.swap failed: {detail}. "
                        "A reboot may be needed if zram0 was already held by another service."
                    ),
                    dry_run=False,
                    details={"repair_action": action, "dropin_path": str(zram_dropin_path)},
                )
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=(
                    f"Enabled ZRAM memory compression (zstd, min(ram/2, 8 GiB)) via "
                    f"{zram_dropin_path.name} and activated dev-zram0.swap immediately."
                ),
                dry_run=False,
                details={"repair_action": action, "dropin_path": str(zram_dropin_path)},
            )

        if action == "zram-disable":
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        f"Dry run validated stopping dev-zram0.swap and "
                        f"removing {zram_dropin_path} (existing disk swap untouched)."
                    ),
                    dry_run=True,
                    details={"repair_action": action, "dropin_path": str(zram_dropin_path)},
                )
            stop_swap_res = await cmd.run(
                ["/usr/bin/systemctl", "stop", "dev-zram0.swap"],
                env=LC_ALL_ENV,
                timeout_seconds=60.0,
            )
            await cmd.run(
                ["/usr/bin/systemctl", "stop", "systemd-zram-setup@zram0.service"],
                env=LC_ALL_ENV,
                timeout_seconds=60.0,
            )
            await asyncio.to_thread(zram_dropin_path.unlink, missing_ok=True)
            await cmd.run(
                ["/usr/bin/systemctl", "daemon-reload"],
                env=LC_ALL_ENV,
                timeout_seconds=30.0,
            )
            if stop_swap_res.returncode != 0:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        f"Removed {zram_dropin_path.name}. ZRAM could not be deactivated "
                        "immediately (likely due to active memory pages) and will remain "
                        "disabled after your next reboot. Existing disk swap is unchanged."
                    ),
                    dry_run=False,
                    details={
                        "repair_action": action,
                        "dropin_path": str(zram_dropin_path),
                        "reboot_recommended": True,
                    },
                )
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=(
                    f"Disabled ZRAM memory compression (dev-zram0.swap stopped) and removed "
                    f"{zram_dropin_path.name}. Existing disk swap remains unchanged."
                ),
                dry_run=False,
                details={"repair_action": action, "dropin_path": str(zram_dropin_path)},
            )

        if action == "waydroid-ufw":
            if cmd.which("ufw") is None:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message="UFW is not installed; no Waydroid firewall rules required.",
                    dry_run=is_dry,
                    details={"repair_action": action, "commands": []},
                )
            ufw_commands = [
                ["/usr/sbin/ufw", "allow", "in", "on", "waydroid0"],
                ["/usr/sbin/ufw", "allow", "out", "on", "waydroid0"],
                ["/usr/sbin/ufw", "route", "allow", "in", "on", "waydroid0"],
                ["/usr/sbin/ufw", "route", "allow", "out", "on", "waydroid0"],
            ]
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message="Dry run validated Waydroid UFW rules for waydroid0.",
                    dry_run=True,
                    details={"repair_action": action, "commands": ufw_commands},
                )
            for argv in ufw_commands:
                res = await cmd.run(argv, env=LC_ALL_ENV, timeout_seconds=30.0)
                if res.returncode != 0:
                    detail = _bounded(res.stderr or res.stdout) or f"exit code {res.returncode}"
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=f"Failed to apply Waydroid UFW rule: {detail}",
                        dry_run=False,
                        details={
                            "repair_action": action,
                            "failed_command": argv,
                            "returncode": res.returncode,
                        },
                    )
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message="Allowed Waydroid traffic on interface waydroid0 in UFW.",
                dry_run=False,
                details={"repair_action": action, "commands": ufw_commands},
            )

        if action in {"setup-waydroid-vanilla", "setup-waydroid-gapps"}:
            variant = "GAPPS" if action == "setup-waydroid-gapps" else "VANILLA"
            codename = _detect_ubuntu_codename(os_release_path)
            keyring_path = apt_root / "usr/share/keyrings/waydroid.gpg"
            sources_path = apt_root / "etc/apt/sources.list.d/waydroid.sources"
            legacy_list = apt_root / "etc/apt/sources.list.d/waydroid.list"
            system_img = waydroid_root / "images" / "system.img"
            already_initialized = system_img.is_file()
            init_argv = (
                ["/usr/bin/waydroid", "init", "-s", "GAPPS"]
                if variant == "GAPPS"
                else ["/usr/bin/waydroid", "init"]
            )
            planned_cmds: list[list[str]] = [
                ["/usr/bin/curl", "--proto", "=https", "--tlsv1.2", "-fsSL", WAYDROID_KEY_URL],
                ["/usr/bin/apt-get", "-y", "update"],
                ["/usr/bin/apt-get", "-y", "install", "--", "waydroid", "ca-certificates", "curl"],
            ]
            if not already_initialized:
                planned_cmds.append(init_argv)
            planned_cmds.append(
                ["/usr/bin/systemctl", "enable", "--now", "waydroid-container.service"]
            )
            if is_dry:
                init_note = (
                    "existing Android image will be preserved"
                    if already_initialized
                    else f"initialize Android 13 ({variant}) image"
                )
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        f"Dry run: would configure official repo.waydro.id ({codename}), "
                        f"install waydroid, {init_note}, and enable waydroid-container.service."
                    ),
                    dry_run=True,
                    details={
                        "repair_action": action,
                        "variant": variant,
                        "codename": codename,
                        "already_initialized": already_initialized,
                        "commands": planned_cmds,
                    },
                )

            if cmd.which("apt-get") is None or cmd.which("curl") is None:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message="Both 'apt-get' and 'curl' are required to install Waydroid.",
                    dry_run=False,
                    details={"repair_action": action},
                )

            with tempfile.TemporaryDirectory(prefix="unikit-waydroid-key-") as tmp_dir:
                tmp_key = Path(tmp_dir) / "waydroid.gpg"
                key_res = await cmd.run(
                    [
                        "/usr/bin/curl",
                        "--proto",
                        "=https",
                        "--tlsv1.2",
                        "-fsSL",
                        "-o",
                        str(tmp_key),
                        WAYDROID_KEY_URL,
                    ],
                    env=LC_ALL_ENV,
                    timeout_seconds=60.0,
                )
                if key_res.returncode != 0 or not tmp_key.is_file() or tmp_key.stat().st_size == 0:
                    detail = _bounded(key_res.stderr or key_res.stdout) or f"exit code {key_res.returncode}"
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=f"Failed to download Waydroid signing key: {detail}",
                        dry_run=False,
                        details={"repair_action": action},
                    )
                keyring_path.parent.mkdir(parents=True, exist_ok=True)
                os.chmod(keyring_path.parent, 0o755)
                shutil.copyfile(tmp_key, keyring_path)
                os.chmod(keyring_path, 0o644)

            deb822 = (
                "Types: deb\n"
                f"URIs: {WAYDROID_REPO_URI}\n"
                f"Suites: {codename}\n"
                "Components: main\n"
                "Signed-By: /usr/share/keyrings/waydroid.gpg\n"
            )
            _atomic_write_text(sources_path, deb822, mode=0o644)
            if legacy_list.exists():
                with contextlib.suppress(OSError):
                    legacy_list.unlink()

            upd_res = await cmd.run(
                ["/usr/bin/apt-get", "-y", "update"],
                env=NONINTERACTIVE_ENV,
                timeout_seconds=180.0,
            )
            if upd_res.returncode != 0:
                detail = _bounded(upd_res.stderr or upd_res.stdout) or f"exit code {upd_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Added Waydroid repository ({codename}), but 'apt-get update' failed: {detail}",
                    dry_run=False,
                    details={"repair_action": action, "codename": codename},
                )

            inst_res = await cmd.run(
                ["/usr/bin/apt-get", "-y", "install", "--", "waydroid", "ca-certificates", "curl"],
                env=NONINTERACTIVE_ENV,
                timeout_seconds=300.0,
            )
            if inst_res.returncode != 0:
                detail = _bounded(inst_res.stderr or inst_res.stdout) or f"exit code {inst_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Failed to install Waydroid package: {detail}",
                    dry_run=False,
                    details={"repair_action": action, "returncode": inst_res.returncode},
                )

            if not already_initialized:
                init_res = await cmd.run(
                    init_argv,
                    env=NONINTERACTIVE_ENV,
                    timeout_seconds=900.0,
                )
                if init_res.returncode != 0:
                    detail = _bounded(init_res.stderr or init_res.stdout) or f"exit code {init_res.returncode}"
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=f"Waydroid installed, but image initialization ({variant}) failed: {detail}",
                        dry_run=False,
                        details={"repair_action": action, "variant": variant},
                    )

            if cmd.which("systemctl") is not None:
                await cmd.run(
                    ["/usr/bin/systemctl", "enable", "--now", "waydroid-container.service"],
                    env=LC_ALL_ENV,
                    timeout_seconds=60.0,
                )

            msg = (
                "Waydroid is installed and your existing Android image was preserved. "
                "You can now install ARM64/ARM32 translation (libhoudini or libndk)."
                if already_initialized
                else (
                    f"Installed Waydroid ({variant}) from official repo.waydro.id ({codename}) "
                    "and enabled waydroid-container.service. You can now install ARM64/ARM32 "
                    "translation (libhoudini or libndk)."
                )
            )
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=msg,
                dry_run=False,
                details={
                    "repair_action": action,
                    "variant": variant,
                    "codename": codename,
                    "already_initialized": already_initialized,
                },
            )

        if action in {"waydroid-install-libhoudini", "waydroid-install-libndk"}:
            layer = "libhoudini" if action == "waydroid-install-libhoudini" else "libndk"
            specs_map = waydroid_arm_specs if waydroid_arm_specs is not None else WAYDROID_ARM_SPECS
            spec = specs_map[layer]
            arch = platform.machine().lower()
            cfg_path = waydroid_root / "waydroid.cfg"
            system_img = waydroid_root / "images" / "system.img"
            overlay_system = waydroid_root / "overlay" / "system"

            if arch not in {"x86_64", "amd64"}:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=(
                        f"ARM translation ({layer}) is only needed on x86_64 systems "
                        f"(detected architecture: {arch})."
                    ),
                    dry_run=is_dry,
                    details={"repair_action": action, "layer": layer, "arch": arch},
                )

            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        f"Dry run: would download SHA-256 verified {spec['label']}, "
                        "replace any conflicting ARM overlay in /var/lib/waydroid/overlay/system, "
                        "update waydroid.cfg [properties] for ARM64 & ARM32 ABIs, and run "
                        "'waydroid upgrade -o'."
                    ),
                    dry_run=True,
                    details={
                        "repair_action": action,
                        "layer": layer,
                        "url": spec["url"],
                        "sha256": spec["sha256"],
                        "abis": spec["props"]["ro.product.cpu.abilist"],
                    },
                )

            if cmd.which("waydroid") is None or not cfg_path.is_file() or not system_img.is_file():
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=(
                        "Waydroid must be installed and initialized before adding ARM64/ARM32 "
                        "translation. Run 'Install / Initialize Waydroid' first."
                    ),
                    dry_run=False,
                    details={"repair_action": action, "layer": layer},
                )

            cfg_check = configparser.ConfigParser(interpolation=None)
            cfg_check.read(cfg_path, encoding="utf-8")
            mount_overlays = cfg_check.get("waydroid", "mount_overlays", fallback="True").strip()
            if mount_overlays.lower() != "true":
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=(
                        "Waydroid 'mount_overlays' is disabled in waydroid.cfg. UniKit installs "
                        "ARM translation strictly via non-destructive overlayfs so system.img "
                        "is never modified."
                    ),
                    dry_run=False,
                    details={"repair_action": action, "layer": layer},
                )

            if cmd.which("curl") is None:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message="The 'curl' binary is required to download ARM translation libraries.",
                    dry_run=False,
                    details={"repair_action": action, "layer": layer},
                )

            with tempfile.TemporaryDirectory(prefix=f"unikit-waydroid-{layer}-") as tmp_dir:
                zip_path = Path(tmp_dir) / f"{layer}.zip"
                dl_res = await cmd.run(
                    [
                        "/usr/bin/curl",
                        "--proto",
                        "=https",
                        "--tlsv1.2",
                        "-fsSL",
                        "-o",
                        str(zip_path),
                        str(spec["url"]),
                    ],
                    env=LC_ALL_ENV,
                    timeout_seconds=600.0,
                )
                if dl_res.returncode != 0 or not zip_path.is_file():
                    detail = _bounded(dl_res.stderr or dl_res.stdout) or f"exit code {dl_res.returncode}"
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=f"Failed to download {spec['label']} archive: {detail}",
                        dry_run=False,
                        details={"repair_action": action, "layer": layer},
                    )

                actual_sha256 = _compute_file_sha256(zip_path)
                expected_sha256 = str(spec["sha256"]).lower()
                if actual_sha256 != expected_sha256:
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=(
                            f"SHA-256 checksum mismatch for {spec['label']} archive "
                            "(aborted safely before modifying Waydroid)."
                        ),
                        dry_run=False,
                        details={
                            "repair_action": action,
                            "layer": layer,
                            "expected_sha256": expected_sha256,
                            "actual_sha256": actual_sha256,
                        },
                    )

                await cmd.run(
                    ["/usr/bin/waydroid", "container", "stop"],
                    env=LC_ALL_ENV,
                    timeout_seconds=30.0,
                )
                if cmd.which("systemctl") is not None:
                    await cmd.run(
                        ["/usr/bin/systemctl", "stop", "waydroid-container.service"],
                        env=LC_ALL_ENV,
                        timeout_seconds=30.0,
                    )

                _remove_waydroid_arm_overlay_files(overlay_system)

                try:
                    extracted = _safe_extract_waydroid_prebuilts(zip_path, overlay_system)
                except (ValueError, zipfile.BadZipFile, OSError) as exc:
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=f"Failed to extract {spec['label']} archive safely: {exc}",
                        dry_run=False,
                        details={"repair_action": action, "layer": layer},
                    )

                if spec.get("init_rc_rel") and spec.get("init_rc_content"):
                    rc_rel = str(spec["init_rc_rel"])
                    _atomic_write_text(
                        overlay_system / rc_rel,
                        str(spec["init_rc_content"]),
                        mode=0o644,
                        dir_mode=0o755,
                    )
                    if rc_rel not in extracted:
                        extracted.append(rc_rel)

                _apply_waydroid_overlay_perms(overlay_system, extracted)
                _update_waydroid_cfg_properties(
                    cfg_path,
                    set_props=spec["props"],
                    remove_keys=WAYDROID_ALL_ARM_PROPS,
                )

            upg_res = await cmd.run(
                ["/usr/bin/waydroid", "upgrade", "-o"],
                env=NONINTERACTIVE_ENV,
                timeout_seconds=120.0,
            )
            if cmd.which("systemctl") is not None:
                await cmd.run(
                    ["/usr/bin/systemctl", "start", "waydroid-container.service"],
                    env=LC_ALL_ENV,
                    timeout_seconds=60.0,
                )
            if upg_res.returncode != 0:
                detail = _bounded(upg_res.stderr or upg_res.stdout) or f"exit code {upg_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=(
                        f"Installed {spec['label']} files, but 'waydroid upgrade -o' failed: {detail}"
                    ),
                    dry_run=False,
                    details={"repair_action": action, "layer": layer},
                )

            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=(
                    f"Installed {spec['label']} (ARM64 + ARM32 APK support active). "
                    "Start or restart your Waydroid session to use ARM apps."
                ),
                dry_run=False,
                details={
                    "repair_action": action,
                    "layer": layer,
                    "sha256": expected_sha256,
                    "extracted_files": len(extracted),
                    "abis": spec["props"]["ro.product.cpu.abilist"],
                },
            )

        if action == "waydroid-remove-arm-translation":
            cfg_path = waydroid_root / "waydroid.cfg"
            overlay_system = waydroid_root / "overlay" / "system"
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        "Dry run: would remove libhoudini/libndk overlay files, clear ARM "
                        "bridge properties in waydroid.cfg, and run 'waydroid upgrade -o'."
                    ),
                    dry_run=True,
                    details={"repair_action": action},
                )
            if cmd.which("waydroid") is None or not cfg_path.is_file():
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message="Waydroid is not initialized; no ARM translation layer to remove.",
                    dry_run=False,
                    details={"repair_action": action},
                )

            await cmd.run(
                ["/usr/bin/waydroid", "container", "stop"],
                env=LC_ALL_ENV,
                timeout_seconds=30.0,
            )
            if cmd.which("systemctl") is not None:
                await cmd.run(
                    ["/usr/bin/systemctl", "stop", "waydroid-container.service"],
                    env=LC_ALL_ENV,
                    timeout_seconds=30.0,
                )
            removed_files = _remove_waydroid_arm_overlay_files(overlay_system)
            _update_waydroid_cfg_properties(
                cfg_path,
                set_props={},
                remove_keys=WAYDROID_ALL_ARM_PROPS,
            )
            await cmd.run(
                ["/usr/bin/waydroid", "upgrade", "-o"],
                env=NONINTERACTIVE_ENV,
                timeout_seconds=120.0,
            )
            if cmd.which("systemctl") is not None:
                await cmd.run(
                    ["/usr/bin/systemctl", "start", "waydroid-container.service"],
                    env=LC_ALL_ENV,
                    timeout_seconds=60.0,
                )
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=(
                    f"Removed Waydroid ARM translation layer ({len(removed_files)} overlay item(s) "
                    "cleaned) and restored native x86_64 properties."
                ),
                dry_run=False,
                details={"repair_action": action, "removed_files": removed_files},
            )

        if action in {
            "waydroid-gpu-auto",
            "waydroid-gpu-igpu",
            "waydroid-gpu-dgpu",
            "waydroid-gpu-software",
        }:
            from unikit.modules.integrations.waydroid import detect_waydroid_gpus

            mode = action.removeprefix("waydroid-gpu-")
            cfg_path = waydroid_root / "waydroid.cfg"
            system_img = waydroid_root / "images" / "system.img"
            gpus = await detect_waydroid_gpus(
                cmd, dri_by_path_dir=dri_by_path_dir, env=LC_ALL_ENV
            )

            target_drm: str | None = None
            target_sw = False
            selected_gpu_desc = ""

            if mode == "igpu":
                igpu = next((g for g in gpus if g.role == "igpu"), None)
                if igpu is None:
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=(
                            "No integrated GPU (Intel/AMD iGPU) render node was detected on this "
                            "system. Use 'Automatic' or 'Software Rendering' instead."
                        ),
                        dry_run=is_dry,
                        details={"repair_action": action, "mode": mode},
                    )
                if not igpu.waydroid_hw_supported:
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=(
                            f"Integrated GPU '{igpu.model}' ({igpu.driver}) cannot be used for "
                            f"Waydroid hardware acceleration: {igpu.note}"
                        ),
                        dry_run=is_dry,
                        details={
                            "repair_action": action,
                            "mode": mode,
                            "render_node": igpu.render_node,
                            "driver": igpu.driver,
                        },
                    )
                target_drm = igpu.render_node
                selected_gpu_desc = f"{igpu.model} ({igpu.driver}, {igpu.render_node})"
            elif mode == "dgpu":
                dgpu = next((g for g in gpus if g.role == "dgpu"), None)
                if dgpu is None:
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=(
                            "No discrete GPU render node was detected on this system. "
                            "Use 'Integrated GPU' or 'Automatic' instead."
                        ),
                        dry_run=is_dry,
                        details={"repair_action": action, "mode": mode},
                    )
                if not dgpu.waydroid_hw_supported:
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=(
                            f"Discrete GPU '{dgpu.model}' uses the proprietary '{dgpu.driver}' "
                            "driver, which Waydroid does not support for Mesa/GBM hardware "
                            "acceleration. Select 'Integrated GPU (Intel/AMD iGPU)' on hybrid "
                            "laptops for smooth hardware acceleration, or 'Software Rendering "
                            "(SwiftShader)' on NVIDIA-only desktops."
                        ),
                        dry_run=is_dry,
                        details={
                            "repair_action": action,
                            "mode": mode,
                            "render_node": dgpu.render_node,
                            "driver": dgpu.driver,
                            "model": dgpu.model,
                        },
                    )
                target_drm = dgpu.render_node
                selected_gpu_desc = f"{dgpu.model} ({dgpu.driver}, {dgpu.render_node})"
            elif mode == "software":
                target_drm = None
                target_sw = True
                selected_gpu_desc = "SwiftShader CPU/software rendering"
            else:
                target_drm = None
                target_sw = False
                selected_gpu_desc = "Automatic (Waydroid default GPU detection)"

            details = {
                "repair_action": action,
                "mode": mode,
                "drm_device": target_drm or "",
                "software_rendering": target_sw,
                "gpu": selected_gpu_desc,
            }
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        f"Dry run validated Waydroid GPU mode '{mode}' ({selected_gpu_desc}). "
                        "Would update waydroid.cfg and run 'waydroid upgrade -o'."
                    ),
                    dry_run=True,
                    details=details,
                )

            if cmd.which("waydroid") is None or not cfg_path.is_file() or not system_img.is_file():
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=(
                        "Waydroid must be installed and initialized before changing its GPU "
                        "configuration. Run 'Install & Initialize Waydroid' first."
                    ),
                    dry_run=False,
                    details=details,
                )

            await cmd.run(
                ["/usr/bin/waydroid", "container", "stop"],
                env=LC_ALL_ENV,
                timeout_seconds=30.0,
            )
            if cmd.which("systemctl") is not None:
                await cmd.run(
                    ["/usr/bin/systemctl", "stop", "waydroid-container.service"],
                    env=LC_ALL_ENV,
                    timeout_seconds=30.0,
                )

            _update_waydroid_cfg_gpu(
                cfg_path,
                drm_device=target_drm,
                software_rendering=target_sw,
            )

            upg_res = await cmd.run(
                ["/usr/bin/waydroid", "upgrade", "-o"],
                env=NONINTERACTIVE_ENV,
                timeout_seconds=120.0,
            )
            if cmd.which("systemctl") is not None:
                await cmd.run(
                    ["/usr/bin/systemctl", "start", "waydroid-container.service"],
                    env=LC_ALL_ENV,
                    timeout_seconds=60.0,
                )
            if upg_res.returncode != 0:
                detail = _bounded(upg_res.stderr or upg_res.stdout) or f"exit code {upg_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=(
                        f"Updated waydroid.cfg for '{mode}', but 'waydroid upgrade -o' failed: "
                        f"{detail}"
                    ),
                    dry_run=False,
                    details={**details, "returncode": upg_res.returncode},
                )

            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=(
                    f"Configured Waydroid GPU mode '{mode}' ({selected_gpu_desc}) and "
                    "regenerated container config. Start or restart your Waydroid session to "
                    "apply the GPU change."
                ),
                dry_run=False,
                details=details,
            )

        if action == "waydroid-grant-storage-access":
            import pwd

            target_user = (
                caller_username if caller_username is not None else CURRENT_CALLER_USER.get()
            )
            if not target_user or not _POSIX_USERNAME_RE.match(target_user) or target_user == "root":
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=(
                        "Could not identify the calling desktop user automatically to grant "
                        "Waydroid storage ACL access."
                    ),
                    dry_run=is_dry,
                    details={"repair_action": action},
                )
            if caller_home_dir is not None:
                user_home = caller_home_dir
            else:
                try:
                    user_home = Path(pwd.getpwnam(target_user).pw_dir)
                except KeyError:
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=f"Could not resolve home directory for user '{target_user}'.",
                        dry_run=is_dry,
                        details={"repair_action": action, "username": target_user},
                    )

            wd_user_root = user_home / ".local" / "share" / "waydroid"
            media_dir = wd_user_root / "data" / "media"
            storage_dir = media_dir / "0"

            setfacl_bin = cmd.which("setfacl")
            if setfacl_bin is None:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message="The 'setfacl' (acl) utility is required to grant safe storage access.",
                    dry_run=is_dry,
                    details={"repair_action": action, "storage_path": str(storage_dir)},
                )

            acl_cmds = [
                [setfacl_bin, "-m", f"u:{target_user}:rx", "--", str(media_dir)],
                [setfacl_bin, "-R", "-m", f"u:{target_user}:rwx", "--", str(storage_dir)],
                [setfacl_bin, "-R", "-d", "-m", f"u:{target_user}:rwx", "--", str(storage_dir)],
            ]
            details = {
                "repair_action": action,
                "username": target_user,
                "storage_path": str(storage_dir),
                "commands": acl_cmds,
            }
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        f"Dry run validated granting safe POSIX ACL access on '{storage_dir}' "
                        f"for user '{target_user}' (preserves Android UID 1023 ownership)."
                    ),
                    dry_run=True,
                    details=details,
                )

            if (
                media_dir.is_symlink()
                or storage_dir.is_symlink()
                or not storage_dir.is_dir()
            ):
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=(
                        f"Waydroid internal storage '{storage_dir}' was not found. "
                        "Start Waydroid at least once so Android initializes /sdcard."
                    ),
                    dry_run=False,
                    details=details,
                )

            # Verify storage_dir resolves strictly under wd_user_root (symlink escape guard).
            try:
                storage_dir.resolve().relative_to(wd_user_root.resolve())
            except ValueError:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=(
                        "Refused ACL update because Waydroid storage path escaped "
                        "expected directory."
                    ),
                    dry_run=False,
                    details=details,
                )

            for argv in acl_cmds:
                acl_res = await cmd.run(argv, env=LC_ALL_ENV, timeout_seconds=60.0)
                if acl_res.returncode != 0:
                    detail = (
                        _bounded(acl_res.stderr or acl_res.stdout)
                        or f"exit code {acl_res.returncode}"
                    )
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=f"Failed to grant Waydroid storage ACL access: {detail}",
                        dry_run=False,
                        details={
                            **details,
                            "failed_command": argv,
                            "returncode": acl_res.returncode,
                        },
                    )

            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=(
                    f"Granted safe file manager access to Waydroid internal storage "
                    f"({storage_dir}) for '{target_user}' while preserving Android permissions."
                ),
                dry_run=False,
                details=details,
            )

        if action == "setup-flatpak":
            packages = ["flatpak", "gnome-software", "gnome-software-plugin-flatpak"]
            install_argv, install_env = build_apt_get_command("install", packages)
            remote_argv = [
                "/usr/bin/flatpak",
                "remote-add",
                "--if-not-exists",
                "--system",
                "flathub",
                FLATHUB_REPO_URL,
            ]
            details = {
                "repair_action": action,
                "packages": packages,
                "commands": [install_argv, remote_argv],
                "flathub_url": FLATHUB_REPO_URL,
            }
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        "Dry run validated official Ubuntu Flatpak setup "
                        f"({', '.join(packages)} + Flathub)."
                    ),
                    dry_run=True,
                    details=details,
                )
            await cmd.run(
                ["/usr/bin/apt-get", "-y", "update"],
                env=NONINTERACTIVE_ENV,
                timeout_seconds=180.0,
            )
            inst_res = await cmd.run(install_argv, env=install_env, timeout_seconds=600.0)
            if inst_res.returncode != 0:
                detail = _bounded(inst_res.stderr or inst_res.stdout) or f"exit code {inst_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Failed to install Flatpak packages: {detail}",
                    dry_run=False,
                    details={**details, "returncode": inst_res.returncode},
                )
            rem_res = await cmd.run(remote_argv, env=LC_ALL_ENV, timeout_seconds=60.0)
            if rem_res.returncode != 0:
                detail = _bounded(rem_res.stderr or rem_res.stdout) or f"exit code {rem_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Flatpak installed, but adding Flathub remote failed: {detail}",
                    dry_run=False,
                    details={**details, "returncode": rem_res.returncode},
                )
            if _apt_had_no_changes(inst_res.stdout):
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        "Flatpak, GNOME Software Flatpak plugin, and Flathub are already "
                        "installed and up to date (no changes needed)."
                    ),
                    dry_run=False,
                    details={**details, "changed": False},
                )
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=(
                    "Installed Flatpak, GNOME Software Flatpak plugin, and Flathub. "
                    "Log out or reboot so Flatpak apps appear in the Ubuntu Application Launcher."
                ),
                dry_run=False,
                details={**details, "changed": True},
            )

        if action == "remove-snap":
            installed_snaps: list[str] = []
            if cmd.which("snap") is not None:
                s_res = await cmd.run(["/usr/bin/snap", "list"], env=LC_ALL_ENV, timeout_seconds=30.0)
                if s_res.returncode == 0:
                    raw_names = [
                        line.split()[0]
                        for line in s_res.stdout.splitlines()
                        if line.split() and line.split()[0] != "Name"
                    ]
                    installed_snaps = sort_snaps_for_removal(raw_names)

            purge_pkgs: list[str] = []
            for pkg in ("snapd", "gnome-software-plugin-snap"):
                if await _is_apt_installed(pkg):
                    purge_pkgs.append(pkg)

            details = {
                "repair_action": action,
                "snaps_to_remove": installed_snaps,
                "apt_packages_to_purge": purge_pkgs,
                "nosnap_pref_path": str(nosnap_pref_path),
                "reboot_required": True,
            }
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        f"Dry run planned safe removal of {len(installed_snaps)} snap(s), "
                        f"APT purge of {purge_pkgs or ['none']}, and nosnap pin (~/snap preserved)."
                    ),
                    dry_run=True,
                    details=details,
                )

            has_systemctl = cmd.which("systemctl") is not None
            if has_systemctl and "firefox" in installed_snaps:
                # Avoid read-only host-hunspell mount errors when removing Firefox Snap.
                await cmd.run(
                    ["/usr/bin/systemctl", "stop", FIREFOX_HUNSPELL_MOUNT],
                    env=LC_ALL_ENV,
                    timeout_seconds=30.0,
                )

            removed_snaps: list[str] = []
            skipped_snaps: list[str] = []
            if cmd.which("snap") is not None:
                for snap_name in installed_snaps:
                    rm_res = await cmd.run(
                        ["/usr/bin/snap", "remove", "--purge", snap_name],
                        env=NONINTERACTIVE_ENV,
                        timeout_seconds=180.0,
                    )
                    if rm_res.returncode == 0:
                        removed_snaps.append(snap_name)
                    else:
                        skipped_snaps.append(snap_name)

            if has_systemctl:
                for unit in ("snapd.service", "snapd.socket", "snapd.seeded.service"):
                    await cmd.run(
                        ["/usr/bin/systemctl", "disable", "--now", unit],
                        env=LC_ALL_ENV,
                        timeout_seconds=30.0,
                    )

            if purge_pkgs:
                purge_argv, purge_env = build_apt_get_command("purge", purge_pkgs)
                safe_purge, blocked_purge = await _check_apt_removal_safe(
                    purge_argv, direct_packages=purge_pkgs, protect_self=True
                )
                if not safe_purge:
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=(
                            "Aborted snapd purge to protect essential Ubuntu "
                            f"package(s): {', '.join(blocked_purge)}."
                        ),
                        dry_run=False,
                        details={
                            **details,
                            "removed_snaps": removed_snaps,
                            "blocked_packages": blocked_purge,
                        },
                    )
                p_res = await cmd.run(purge_argv, env=purge_env, timeout_seconds=600.0)
                if p_res.returncode != 0:
                    detail = _bounded(p_res.stderr or p_res.stdout) or f"exit code {p_res.returncode}"
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=f"Failed to purge Snap APT packages: {detail}",
                        dry_run=False,
                        details={
                            **details,
                            "removed_snaps": removed_snaps,
                            "returncode": p_res.returncode,
                        },
                    )
                auto_argv, auto_env = build_apt_get_command("autoremove")
                safe_auto, _blocked_auto = await _check_apt_removal_safe(
                    auto_argv, protect_self=True
                )
                if safe_auto:
                    await cmd.run(auto_argv, env=auto_env, timeout_seconds=300.0)

            # Write APT negative pin with 0755/0644 so snapd cannot be silently reinstalled.
            await asyncio.to_thread(
                _atomic_write_text,
                nosnap_pref_path,
                render_nosnap_pref(),
                mode=0o644,
                dir_mode=0o755,
            )
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=(
                    "Snap safely removed and blocked via 99-unikit-nosnap.pref. "
                    "User data in ~/snap was preserved; reboot recommended. "
                    "Reversible anytime via Re-enable Snap."
                ),
                dry_run=False,
                details={
                    **details,
                    "removed_snaps": removed_snaps,
                    "skipped_snaps": skipped_snaps,
                },
            )

        if action == "restore-snap":
            packages = ["snapd"]
            if await _is_apt_installed("gnome-software"):
                packages.append("gnome-software-plugin-snap")
            install_argv, install_env = build_apt_get_command("install", packages)
            details = {
                "repair_action": action,
                "nosnap_pref_path": str(nosnap_pref_path),
                "packages": packages,
                "command": install_argv,
            }
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        "Dry run validated Snap restoration (remove 99-unikit-nosnap.pref "
                        f"and install {', '.join(packages)})."
                    ),
                    dry_run=True,
                    details=details,
                )

            if nosnap_pref_path.parent.is_dir():
                await asyncio.to_thread(os.chmod, nosnap_pref_path.parent, 0o755)
            if nosnap_pref_path.exists():
                await asyncio.to_thread(os.remove, nosnap_pref_path)

            await cmd.run(
                ["/usr/bin/apt-get", "-y", "update"],
                env=NONINTERACTIVE_ENV,
                timeout_seconds=180.0,
            )
            inst_res = await cmd.run(install_argv, env=install_env, timeout_seconds=600.0)
            if inst_res.returncode != 0:
                detail = _bounded(inst_res.stderr or inst_res.stdout) or f"exit code {inst_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Removed nosnap pin, but reinstalling snapd failed: {detail}",
                    dry_run=False,
                    details={**details, "returncode": inst_res.returncode},
                )
            if cmd.which("systemctl") is not None:
                for unit in ("snapd.socket", "snapd.service"):
                    await cmd.run(
                        ["/usr/bin/systemctl", "enable", "--now", unit],
                        env=LC_ALL_ENV,
                        timeout_seconds=30.0,
                    )
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message="Re-enabled Snap, removed APT block pin, and restored snapd.",
                dry_run=False,
                details=details,
            )

        if action in {"install-steam-apt", "install-lutris-apt", "install-gaming-extras"}:
            is_steam = action == "install-steam-apt"
            is_lutris = action == "install-lutris-apt"
            required_pkg = "steam-installer" if is_steam else ("lutris" if is_lutris else None)
            i386_ready = await _has_i386_arch()
            multiverse_ready = (
                await _has_apt_candidate(required_pkg) if required_pkg is not None else True
            )

            if is_steam:
                base_pkgs = ["steam-installer"]
                if await _has_apt_candidate("steam-devices"):
                    base_pkgs.append("steam-devices")
                planned_pkgs = await _collect_available_gaming_packages(
                    base_pkgs, include_vulkan=True, include_wine32=False, include_nvidia_32bit=True
                )
                label = "Steam (Native APT)"
            elif is_lutris:
                planned_pkgs = await _collect_available_gaming_packages(
                    ["lutris"], include_vulkan=True, include_wine32=True, include_nvidia_32bit=True
                )
                label = "Lutris (Native APT)"
            else:
                planned_pkgs = [
                    pkg
                    for pkg in _GAMING_EXTRAS_PACKAGES
                    if await _has_apt_candidate(pkg)
                ]
                label = "Gaming Performance Tools (GameMode & MangoHud)"

            planned_commands: list[list[str]] = []
            if not i386_ready:
                planned_commands.append(["/usr/bin/dpkg", "--add-architecture", "i386"])
            if required_pkg and not multiverse_ready and cmd.which("add-apt-repository") is not None:
                planned_commands.append(["/usr/bin/add-apt-repository", "-y", "multiverse"])
            planned_commands.append(["/usr/bin/apt-get", "-y", "update"])
            if planned_pkgs:
                planned_commands.append(["/usr/bin/apt-get", "-y", "install", "--", *planned_pkgs])

            details = {
                "repair_action": action,
                "i386_already_enabled": i386_ready,
                "multiverse_ready": multiverse_ready,
                "packages": planned_pkgs,
                "commands": planned_commands,
            }
            if is_dry:
                pkg_text = ", ".join(planned_pkgs) if planned_pkgs else "none available"
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=f"Dry run validated {label} setup (packages: {pkg_text}).",
                    dry_run=True,
                    details=details,
                )

            ok_prep, err_msg, executed_prep = await _prepare_i386_and_multiverse(required_pkg)
            if not ok_prep:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=err_msg or f"Failed to prepare APT repositories for {label}.",
                    dry_run=False,
                    details={**details, "executed_commands": executed_prep},
                )

            # Recompute packages after i386/multiverse enablement & apt-get update so :i386 candidates resolve.
            if is_steam:
                base_pkgs = ["steam-installer"]
                if await _has_apt_candidate("steam-devices"):
                    base_pkgs.append("steam-devices")
                final_pkgs = await _collect_available_gaming_packages(
                    base_pkgs, include_vulkan=True, include_wine32=False, include_nvidia_32bit=True
                )
            elif is_lutris:
                final_pkgs = await _collect_available_gaming_packages(
                    ["lutris"], include_vulkan=True, include_wine32=True, include_nvidia_32bit=True
                )
            else:
                final_pkgs = [
                    pkg
                    for pkg in _GAMING_EXTRAS_PACKAGES
                    if await _has_apt_candidate(pkg)
                ]

            if not final_pkgs:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"No installable APT packages were found for {label}.",
                    dry_run=False,
                    details={**details, "executed_commands": executed_prep},
                )

            install_argv = ["/usr/bin/apt-get", "-y", "install", "--", *final_pkgs]
            inst_res = await cmd.run(
                install_argv,
                env=NONINTERACTIVE_ENV,
                timeout_seconds=900.0,
            )
            final_details = {
                **details,
                "packages": final_pkgs,
                "executed_commands": [*executed_prep, install_argv],
                "returncode": inst_res.returncode,
                "stdout": _bounded(inst_res.stdout),
                "stderr": _bounded(inst_res.stderr),
            }
            if inst_res.returncode != 0:
                detail = _bounded(inst_res.stderr or inst_res.stdout) or f"exit code {inst_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Failed to install {label}: {detail}",
                    dry_run=False,
                    details=final_details,
                )
            if _apt_had_no_changes(inst_res.stdout):
                final_details["changed"] = False
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        f"{label} ({', '.join(final_pkgs)}) is already installed and up to date "
                        "(no changes needed)."
                    ),
                    dry_run=False,
                    details=final_details,
                )
            final_details["changed"] = True
            extra_hint = (
                " Note: on first launch, Steam downloads ~500 MB of client files in the "
                "background — wait 1-3 minutes for the login window to appear."
                if is_steam
                else ""
            )
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=(
                    f"Installed {label} ({', '.join(final_pkgs)}). "
                    f"Launch from the Ubuntu Application Launcher to complete initial setup.{extra_hint}"
                ),
                dry_run=False,
                details=final_details,
            )

        if action in {"install-steam-flatpak", "install-lutris-flatpak"}:
            is_steam_fp = action == "install-steam-flatpak"
            app_id = _STEAM_FLATPAK_APP_ID if is_steam_fp else _LUTRIS_FLATPAK_APP_ID
            label = "Steam (Flatpak)" if is_steam_fp else "Lutris (Flatpak)"

            if not await _has_flathub_remote():
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=(
                        f"Flatpak or Flathub is not configured. Cannot install {label}. "
                        "Run Applications -> Package Sources -> Install & Configure Flatpak + Flathub first."
                    ),
                    dry_run=is_dry,
                    details={"repair_action": action, "flatpak_app_id": app_id},
                )

            install_steam_devices = (
                is_steam_fp
                and not await _is_apt_installed("steam-devices")
                and await _has_apt_candidate("steam-devices")
            )
            flatpak_argv = [
                "/usr/bin/flatpak",
                "install",
                "--noninteractive",
                "-y",
                "--system",
                "flathub",
                app_id,
            ]
            commands: list[list[str]] = []
            if install_steam_devices:
                commands.append(["/usr/bin/apt-get", "-y", "install", "--", "steam-devices"])
            commands.append(flatpak_argv)
            details = {
                "repair_action": action,
                "flatpak_app_id": app_id,
                "install_steam_devices": install_steam_devices,
                "commands": commands,
            }
            if is_dry:
                extra_note = " + steam-devices (controller rules)" if install_steam_devices else ""
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=f"Dry run validated {label} installation ({app_id}{extra_note}).",
                    dry_run=True,
                    details=details,
                )

            if install_steam_devices:
                dev_res = await cmd.run(
                    ["/usr/bin/apt-get", "-y", "install", "--", "steam-devices"],
                    env=NONINTERACTIVE_ENV,
                    timeout_seconds=300.0,
                )
                if dev_res.returncode != 0:
                    detail = _bounded(dev_res.stderr or dev_res.stdout) or f"exit code {dev_res.returncode}"
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=f"Failed to install steam-devices udev rules: {detail}",
                        dry_run=False,
                        details={**details, "returncode": dev_res.returncode},
                    )

            fp_res = await cmd.run(flatpak_argv, env=LC_ALL_ENV, timeout_seconds=900.0)
            details["returncode"] = fp_res.returncode
            details["stdout"] = _bounded(fp_res.stdout)
            details["stderr"] = _bounded(fp_res.stderr)
            if fp_res.returncode != 0:
                detail = _bounded(fp_res.stderr or fp_res.stdout) or f"exit code {fp_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Failed to install {label}: {detail}",
                    dry_run=False,
                    details=details,
                )
            if _flatpak_was_already_installed(fp_res.stdout, fp_res.stderr):
                details["changed"] = False
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        f"{label} ({app_id}) is already installed from Flathub "
                        "(no changes needed)."
                    ),
                    dry_run=False,
                    details=details,
                )
            details["changed"] = True
            extra_hint = (
                " Note: on first launch, Steam downloads ~500 MB of client files in the "
                "background — wait 1-3 minutes for the login window to appear."
                if is_steam_fp
                else ""
            )
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=(
                    f"Installed {label} ({app_id}) from Flathub. "
                    f"Log out or reboot if it does not appear immediately in the Application Launcher.{extra_hint}"
                ),
                dry_run=False,
                details=details,
            )

        if action in {"install-timeshift", "install-snapper"}:
            is_timeshift = action == "install-timeshift"
            if is_timeshift:
                packages = ["timeshift"]
                if await _has_apt_candidate("rsync"):
                    packages.append("rsync")
                label = "Timeshift"
            else:
                packages = ["snapper"]
                for extra_pkg in ("btrfs-progs", "btrfs-assistant"):
                    if await _has_apt_candidate(extra_pkg):
                        packages.append(extra_pkg)
                label = "Snapper"

            install_argv, install_env = build_apt_get_command("install", packages)
            details = {
                "repair_action": action,
                "packages": packages,
                "command": install_argv,
            }
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=f"Dry run validated {label} installation ({', '.join(packages)}).",
                    dry_run=True,
                    details=details,
                )

            await cmd.run(
                ["/usr/bin/apt-get", "-y", "update"],
                env=NONINTERACTIVE_ENV,
                timeout_seconds=180.0,
            )
            inst_res = await cmd.run(install_argv, env=install_env, timeout_seconds=600.0)
            details["returncode"] = inst_res.returncode
            details["stdout"] = _bounded(inst_res.stdout)
            details["stderr"] = _bounded(inst_res.stderr)
            if inst_res.returncode != 0:
                detail = _bounded(inst_res.stderr or inst_res.stdout) or f"exit code {inst_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Failed to install {label}: {detail}",
                    dry_run=False,
                    details=details,
                )
            if _apt_had_no_changes(inst_res.stdout):
                details["changed"] = False
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        f"{label} ({', '.join(packages)}) is already installed and up to date "
                        "(no changes needed)."
                    ),
                    dry_run=False,
                    details=details,
                )
            details["changed"] = True
            guide = (
                "Open Timeshift from the Ubuntu Application Launcher (use RSYNC mode on ext4, or "
                "BTRFS mode on Ubuntu @/@home subvolumes; never launch via 'sudo timeshift-gtk' on Wayland)."
                if is_timeshift
                else "Open Btrfs Assistant from the Ubuntu Application Launcher (or configure via 'snapper') "
                "on your Btrfs volume. Avoid running both Snapper and Timeshift BTRFS on the same root subvolume."
            )
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=f"Installed {label} ({', '.join(packages)}). {guide}",
                dry_run=False,
                details=details,
            )

        if action in _BROWSER_APT_SPECS:
            spec = _BROWSER_APT_SPECS[action]
            label = spec["label"]
            pkg = spec["package"]
            keyring_path = apt_root / spec["keyring_rel"]
            sources_path = apt_root / spec["sources_rel"]
            legacy_list_path = apt_root / spec["legacy_list_rel"]
            signed_by_display = f"/{spec['keyring_rel']}"
            deb822_content = (
                "Types: deb\n"
                f"URIs: {spec['uri']}\n"
                f"Suites: {spec['suite']}\n"
                f"Components: {spec['component']}\n"
                "Architectures: amd64\n"
                f"Signed-By: {signed_by_display}\n"
            )
            install_argv, install_env = build_apt_get_command("install", (pkg,))
            details = {
                "repair_action": action,
                "package": pkg,
                "keyring_path": str(keyring_path),
                "sources_path": str(sources_path),
                "command": install_argv,
            }
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        f"Dry run validated {label} setup (keyring, DEB822 .sources with "
                        f"Architectures: amd64, and APT install '{pkg}')."
                    ),
                    dry_run=True,
                    details=details,
                )

            if cmd.which("curl") is None:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message="The 'curl' utility is required to fetch the official repository signing key.",
                    dry_run=False,
                    details=details,
                )

            await asyncio.to_thread(keyring_path.parent.mkdir, parents=True, exist_ok=True)
            await asyncio.to_thread(os.chmod, keyring_path.parent, 0o755)
            curl_res = await cmd.run(
                [
                    "/usr/bin/curl",
                    "-fsSL",
                    "--proto",
                    "=https",
                    "--tlsv1.2",
                    "--max-time",
                    "60",
                    "-o",
                    str(keyring_path),
                    spec["key_url"],
                ],
                env=LC_ALL_ENV,
                timeout_seconds=90.0,
            )
            if curl_res.returncode != 0:
                detail = _bounded(curl_res.stderr or curl_res.stdout) or f"exit code {curl_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Failed to download official signing key for {label}: {detail}",
                    dry_run=False,
                    details={**details, "returncode": curl_res.returncode},
                )
            if keyring_path.exists():
                await asyncio.to_thread(os.chmod, keyring_path, 0o644)

            # Avoid duplicate repository warnings by removing any legacy single-line .list file.
            if legacy_list_path.exists():
                await asyncio.to_thread(os.remove, legacy_list_path)

            await asyncio.to_thread(
                _atomic_write_text, sources_path, deb822_content, mode=0o644, dir_mode=0o755
            )
            if "pref_rel" in spec:
                pref_path = apt_root / spec["pref_rel"]
                await asyncio.to_thread(
                    _atomic_write_text, pref_path, spec["pref_content"], mode=0o644, dir_mode=0o755
                )
            if "defaults_rel" in spec:
                defaults_path = apt_root / spec["defaults_rel"]
                if not defaults_path.exists():
                    await asyncio.to_thread(
                        _atomic_write_text,
                        defaults_path,
                        spec["defaults_content"],
                        mode=0o644,
                        dir_mode=0o755,
                    )

            upd_res = await cmd.run(
                ["/usr/bin/apt-get", "-y", "update"],
                env=NONINTERACTIVE_ENV,
                timeout_seconds=180.0,
            )
            if upd_res.returncode != 0:
                detail = _bounded(upd_res.stderr or upd_res.stdout) or f"exit code {upd_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Added {label} repository, but 'apt-get update' failed: {detail}",
                    dry_run=False,
                    details={**details, "returncode": upd_res.returncode},
                )

            inst_res = await cmd.run(install_argv, env=install_env, timeout_seconds=600.0)
            details["returncode"] = inst_res.returncode
            details["stdout"] = _bounded(inst_res.stdout)
            details["stderr"] = _bounded(inst_res.stderr)
            if inst_res.returncode != 0:
                detail = _bounded(inst_res.stderr or inst_res.stdout) or f"exit code {inst_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Failed to install {label}: {detail}",
                    dry_run=False,
                    details=details,
                )
            if _apt_had_no_changes(inst_res.stdout):
                details["changed"] = False
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        f"{label} ('{pkg}') is already installed and up to date "
                        "(repository verified; no changes needed)."
                    ),
                    dry_run=False,
                    details=details,
                )
            details["changed"] = True
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=(
                    f"Installed {label} ('{pkg}'). "
                    "Launch it from the Ubuntu Application Launcher (updates arrive automatically via APT)."
                ),
                dry_run=False,
                details=details,
            )

        if action in _BROWSER_FLATPAK_ACTIONS:
            label, app_id = _BROWSER_FLATPAK_ACTIONS[action]
            if not await _has_flathub_remote():
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=(
                        f"Flatpak or Flathub is not configured. Cannot install {label} (Flatpak). "
                        "Open Applications -> Package Sources and run 'Install & Configure Flatpak + Flathub' first."
                    ),
                    dry_run=is_dry,
                    details={"repair_action": action, "flatpak_app_id": app_id},
                )
            flatpak_argv = [
                "/usr/bin/flatpak",
                "install",
                "--noninteractive",
                "-y",
                "--system",
                "flathub",
                app_id,
            ]
            details = {
                "repair_action": action,
                "flatpak_app_id": app_id,
                "command": flatpak_argv,
            }
            if is_dry:
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=f"Dry run validated {label} Flatpak installation ({app_id} from Flathub).",
                    dry_run=True,
                    details=details,
                )
            fp_res = await cmd.run(flatpak_argv, env=LC_ALL_ENV, timeout_seconds=900.0)
            details["returncode"] = fp_res.returncode
            details["stdout"] = _bounded(fp_res.stdout)
            details["stderr"] = _bounded(fp_res.stderr)
            if fp_res.returncode != 0:
                detail = _bounded(fp_res.stderr or fp_res.stdout) or f"exit code {fp_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Failed to install {label} (Flatpak): {detail}",
                    dry_run=False,
                    details=details,
                )
            if _flatpak_was_already_installed(fp_res.stdout, fp_res.stderr):
                details["changed"] = False
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        f"{label} ({app_id}) is already installed from Flathub "
                        "(no changes needed)."
                    ),
                    dry_run=False,
                    details=details,
                )
            details["changed"] = True
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=(
                    f"Installed {label} ({app_id}) from Flathub. "
                    "Launch it from the Ubuntu Application Launcher (log out/in if it does not appear immediately)."
                ),
                dry_run=False,
                details=details,
            )

        if action in {"setup-virt-manager", "virt-manager-fix-network", "virt-manager-fix-groups"}:
            def _resolved_user() -> str | None:
                candidate = caller_username if caller_username is not None else CURRENT_CALLER_USER.get()
                if candidate and _POSIX_USERNAME_RE.match(candidate) and candidate != "root":
                    return candidate
                return None

            async def _ensure_libvirt_network_and_ufw() -> tuple[list[str], list[str]]:
                steps: list[str] = []
                notes: list[str] = []
                if cmd.which("systemctl") is not None:
                    sc = await cmd.run(
                        ["/usr/bin/systemctl", "enable", "--now", "libvirtd"],
                        env=LC_ALL_ENV,
                        timeout_seconds=60.0,
                    )
                    if sc.returncode == 0:
                        steps.append("systemctl enable --now libvirtd")
                    else:
                        notes.append(f"libvirtd start warning: {_bounded(sc.stderr or sc.stdout)}")

                if cmd.which("virsh") is not None:
                    info_res = await cmd.run(
                        ["/usr/bin/virsh", "--connect", "qemu:///system", "net-info", "default"],
                        env=LC_ALL_ENV,
                        timeout_seconds=30.0,
                    )
                    if info_res.returncode != 0 and _LIBVIRT_DEFAULT_NET_XML.is_file():
                        def_res = await cmd.run(
                            [
                                "/usr/bin/virsh",
                                "--connect",
                                "qemu:///system",
                                "net-define",
                                str(_LIBVIRT_DEFAULT_NET_XML),
                            ],
                            env=LC_ALL_ENV,
                            timeout_seconds=30.0,
                        )
                        if def_res.returncode == 0:
                            steps.append("virsh net-define default")
                        info_res = await cmd.run(
                            ["/usr/bin/virsh", "--connect", "qemu:///system", "net-info", "default"],
                            env=LC_ALL_ENV,
                            timeout_seconds=30.0,
                        )

                    if info_res.returncode == 0:
                        out_lower = info_res.stdout.lower()
                        if "active:         no" in out_lower or "active: no" in " ".join(
                            out_lower.split()
                        ):
                            st_res = await cmd.run(
                                [
                                    "/usr/bin/virsh",
                                    "--connect",
                                    "qemu:///system",
                                    "net-start",
                                    "default",
                                ],
                                env=LC_ALL_ENV,
                                timeout_seconds=30.0,
                            )
                            if st_res.returncode == 0:
                                steps.append("virsh net-start default")
                            else:
                                notes.append(
                                    f"net-start warning: {_bounded(st_res.stderr or st_res.stdout)}"
                                )
                        auto_res = await cmd.run(
                            [
                                "/usr/bin/virsh",
                                "--connect",
                                "qemu:///system",
                                "net-autostart",
                                "default",
                            ],
                            env=LC_ALL_ENV,
                            timeout_seconds=30.0,
                        )
                        if auto_res.returncode == 0:
                            steps.append("virsh net-autostart default")

                if cmd.which("ufw") is not None:
                    ufw_st = await cmd.run(
                        ["/usr/sbin/ufw", "status"], env=LC_ALL_ENV, timeout_seconds=20.0
                    )
                    if ufw_st.returncode == 0 and "status: active" in ufw_st.stdout.lower():
                        for ufw_args in (
                            ["/usr/sbin/ufw", "allow", "in", "on", "virbr0", "to", "any", "port", "53"],
                            [
                                "/usr/sbin/ufw",
                                "allow",
                                "in",
                                "on",
                                "virbr0",
                                "to",
                                "any",
                                "port",
                                "67",
                                "proto",
                                "udp",
                            ],
                            ["/usr/sbin/ufw", "route", "allow", "in", "on", "virbr0"],
                            ["/usr/sbin/ufw", "route", "allow", "out", "on", "virbr0"],
                        ):
                            ur = await cmd.run(ufw_args, env=LC_ALL_ENV, timeout_seconds=20.0)
                            if ur.returncode == 0:
                                steps.append(" ".join(ufw_args))
                return steps, notes

            async def _add_user_to_virt_groups(username: str) -> tuple[bool, str]:
                usermod_bin = cmd.which("usermod")
                if usermod_bin is None:
                    return False, "The 'usermod' command is not available."
                um_res = await cmd.run(
                    [usermod_bin, "-aG", "libvirt,kvm", username],
                    env=LC_ALL_ENV,
                    timeout_seconds=30.0,
                )
                if um_res.returncode != 0:
                    detail = _bounded(um_res.stderr or um_res.stdout) or f"exit code {um_res.returncode}"
                    return False, f"Failed to add '{username}' to libvirt/kvm groups: {detail}"
                return True, f"Added '{username}' to libvirt and kvm groups."

            if action == "virt-manager-fix-groups":
                target_user = _resolved_user()
                if target_user is None:
                    return DaemonActionResult(
                        ok=False,
                        action="daemon.run_system_repair",
                        message=(
                            "Could not identify calling desktop user automatically. Run "
                            "'sudo usermod -aG libvirt,kvm $USER' in a terminal and log out/in."
                        ),
                        dry_run=is_dry,
                        details={"repair_action": action},
                    )
                if is_dry:
                    return DaemonActionResult(
                        ok=True,
                        action="daemon.run_system_repair",
                        message=(
                            f"Dry run validated adding '{target_user}' to 'libvirt' and 'kvm' groups."
                        ),
                        dry_run=True,
                        details={"repair_action": action, "username": target_user},
                    )
                ok_grp, msg_grp = await _add_user_to_virt_groups(target_user)
                return DaemonActionResult(
                    ok=ok_grp,
                    action="daemon.run_system_repair",
                    message=(
                        f"{msg_grp} Log out and log back in for group membership to take effect."
                        if ok_grp
                        else msg_grp
                    ),
                    dry_run=False,
                    details={"repair_action": action, "username": target_user},
                )

            if action == "virt-manager-fix-network":
                if is_dry:
                    return DaemonActionResult(
                        ok=True,
                        action="daemon.run_system_repair",
                        message=(
                            "Dry run validated libvirtd service enable/start, 'default' NAT "
                            "network activation (virbr0), and UFW virbr0 rules (if active)."
                        ),
                        dry_run=True,
                        details={"repair_action": action},
                    )
                steps, notes = await _ensure_libvirt_network_and_ufw()
                note_suffix = f" Warnings: {'; '.join(notes)}" if notes else ""
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        "Configured libvirtd, default NAT network (virbr0), and UFW rules."
                        f"{note_suffix}"
                    ),
                    dry_run=False,
                    details={"repair_action": action, "steps": steps, "notes": notes},
                )

            # setup-virt-manager
            packages: list[str] = []
            for pkg in _VIRT_MANAGER_PACKAGES:
                if pkg in {"virt-manager", "libvirt-daemon-system", "qemu-system-x86"} or (
                    await _has_apt_candidate(pkg)
                ):
                    packages.append(pkg)
            install_argv, install_env = build_apt_get_command("install", packages)
            target_user = _resolved_user()
            details = {
                "repair_action": action,
                "packages": packages,
                "command": install_argv,
                "username": target_user,
            }
            if is_dry:
                user_note = f" + add '{target_user}' to libvirt,kvm" if target_user else ""
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        f"Dry run validated Ubuntu Virt-Manager KVM setup ({', '.join(packages)}, "
                        f"enable libvirtd, start/autostart 'default' NAT network{user_note})."
                    ),
                    dry_run=True,
                    details=details,
                )

            await cmd.run(
                ["/usr/bin/apt-get", "-y", "update"],
                env=NONINTERACTIVE_ENV,
                timeout_seconds=180.0,
            )
            inst_res = await cmd.run(install_argv, env=install_env, timeout_seconds=900.0)
            details["returncode"] = inst_res.returncode
            details["stdout"] = _bounded(inst_res.stdout)
            details["stderr"] = _bounded(inst_res.stderr)
            if inst_res.returncode != 0:
                detail = _bounded(inst_res.stderr or inst_res.stdout) or f"exit code {inst_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.run_system_repair",
                    message=f"Failed to install Virt-Manager KVM stack: {detail}",
                    dry_run=False,
                    details=details,
                )

            net_steps, net_notes = await _ensure_libvirt_network_and_ufw()
            details["network_steps"] = net_steps
            details["network_notes"] = net_notes
            grp_note = ""
            if target_user is not None:
                ok_g, msg_g = await _add_user_to_virt_groups(target_user)
                details["group_updated"] = ok_g
                grp_note = f" {msg_g}"
            else:
                grp_note = " Run 'sudo usermod -aG libvirt,kvm $USER' to grant non-root VM access."

            if _apt_had_no_changes(inst_res.stdout):
                details["changed"] = False
                return DaemonActionResult(
                    ok=True,
                    action="daemon.run_system_repair",
                    message=(
                        "Virt-Manager & KVM packages are already installed and up to date; "
                        f"verified libvirtd and default NAT network.{grp_note}"
                    ),
                    dry_run=False,
                    details=details,
                )
            details["changed"] = True
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=(
                    f"Installed Ubuntu Virt-Manager & KVM stack ({', '.join(packages)}) and "
                    f"configured libvirtd + default NAT network.{grp_note} "
                    "Log out and log back in before launching Virt-Manager."
                ),
                dry_run=False,
                details=details,
            )

        # protonvpn-killswitch-fix
        if cmd.which("nmcli") is None:
            return DaemonActionResult(
                ok=False,
                action="daemon.run_system_repair",
                message="NetworkManager CLI ('nmcli') is not available.",
                dry_run=is_dry,
                details={"repair_action": action},
            )
        list_res = await cmd.run(
            ["/usr/bin/nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"],
            env=LC_ALL_ENV,
            timeout_seconds=30.0,
        )
        if list_res.returncode != 0:
            detail = _bounded(list_res.stderr or list_res.stdout) or f"exit code {list_res.returncode}"
            return DaemonActionResult(
                ok=False,
                action="daemon.run_system_repair",
                message=f"Failed to list NetworkManager connections: {detail}",
                dry_run=is_dry,
                details={"repair_action": action, "returncode": list_res.returncode},
            )
        pvpn_conns = _extract_pvpn_connections(list_res.stdout)
        if is_dry:
            return DaemonActionResult(
                ok=True,
                action="daemon.run_system_repair",
                message=f"Dry run found {len(pvpn_conns)} lingering Proton VPN connection(s).",
                dry_run=True,
                details={"repair_action": action, "connections": pvpn_conns},
            )
        removed_conns: list[str] = []
        errors: list[str] = []
        for conn_name in pvpn_conns:
            del_res = await cmd.run(
                ["/usr/bin/nmcli", "connection", "delete", conn_name],
                env=LC_ALL_ENV,
                timeout_seconds=30.0,
            )
            if del_res.returncode == 0:
                removed_conns.append(conn_name)
            else:
                detail = _bounded(del_res.stderr or del_res.stdout) or f"exit code {del_res.returncode}"
                errors.append(f"{conn_name}: {detail}")
        ok = not errors
        message = (
            f"Removed {len(removed_conns)} lingering Proton VPN kill-switch connection(s)."
            if ok
            else f"Removed {len(removed_conns)} connection(s) with {len(errors)} error(s)."
        )
        return DaemonActionResult(
            ok=ok,
            action="daemon.run_system_repair",
            message=message,
            dry_run=False,
            details={
                "repair_action": action,
                "connections": pvpn_conns,
                "removed": removed_conns,
                "errors": errors,
            },
        )

    def _default_download_bytes(url: str, timeout_seconds: float, max_bytes: int) -> bytes:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "UniKit-Daemon/self-update"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(
                        f"Downloaded file exceeded maximum allowed size ({max_bytes} bytes)."
                    )
                chunks.append(chunk)
            return b"".join(chunks)

    _fetch_bytes = download_bytes_fn or _default_download_bytes
    _sha256_line_re = re.compile(r"\A([0-9a-fA-F]{64})\s+\*?([^\s/]+)\Z")

    async def _self_update_app(version: str, is_dry: bool) -> DaemonActionResult:
        clean_ver = validate_release_version(version)
        parsed = parse_semver(clean_ver)
        assert parsed is not None
        req_major = parsed[0]
        req_lts = lts_version_for_major(req_major)

        host_os_ver, host_lts_major = detect_host_os_lts(os_release_path)
        if host_lts_major is not None and req_major > host_lts_major:
            return DaemonActionResult(
                ok=False,
                action="daemon.self_update_app",
                message=(
                    f"Refused installing UniKit v{clean_ver} (for Ubuntu {req_lts} LTS) "
                    f"on Ubuntu {host_os_ver} LTS to prevent dependency breakage. "
                    f"Stay on v{host_lts_major}.x.x until you upgrade your OS to Ubuntu {req_lts} LTS."
                ),
                dry_run=is_dry,
                details={
                    "version": clean_ver,
                    "host_os_version": host_os_ver,
                    "host_lts_major": host_lts_major,
                    "requested_major": req_major,
                    "blocked_by_lts_guard": True,
                },
            )

        tag = f"v{clean_ver}"
        deb_name = f"unikit_{clean_ver}-1_all.deb"
        base_url = f"https://github.com/{GITHUB_REPO}/releases/download/{tag}"
        deb_url = f"{base_url}/{deb_name}"
        sums_url = f"{base_url}/SHA256SUMS.txt"

        base_details: dict[str, Any] = {
            "version": clean_ver,
            "tag": tag,
            "deb_name": deb_name,
            "deb_url": deb_url,
            "sums_url": sums_url,
            "host_os_version": host_os_ver,
            "cleaned_temp": True,
        }

        if is_dry:
            return DaemonActionResult(
                ok=True,
                action="daemon.self_update_app",
                message=(
                    f"Dry run validated self-update to UniKit {tag} ({deb_name}): "
                    "would download .deb + SHA256SUMS.txt into a private temp directory, "
                    "verify SHA-256 and dpkg metadata, install via apt-get, and delete all "
                    "downloaded temporary files automatically."
                ),
                dry_run=True,
                details=base_details,
            )

        if cmd.which("apt-get") is None or cmd.which("dpkg-deb") is None:
            return DaemonActionResult(
                ok=False,
                action="daemon.self_update_app",
                message="Both 'apt-get' and 'dpkg-deb' are required for verified self-update.",
                dry_run=False,
                details=base_details,
            )

        # Private temporary directory guarantees automatic cleanup of BOTH SHA256SUMS.txt
        # and the downloaded .deb file whether the update succeeds, fails SHA-256, or errors.
        with tempfile.TemporaryDirectory(prefix="unikit-self-update-") as tmp_dir:
            tmp_path = Path(tmp_dir)
            sums_path = tmp_path / "SHA256SUMS.txt"
            deb_path = tmp_path / deb_name

            try:
                sums_bytes = await asyncio.to_thread(_fetch_bytes, sums_url, 20.0, 64 * 1024)
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.self_update_app",
                    message=(
                        f"Failed to download SHA256SUMS.txt for UniKit {tag}: "
                        f"{_bounded(str(exc))}. Temporary files cleaned up."
                    ),
                    dry_run=False,
                    details={**base_details, "stage": "download_sha256"},
                )
            await asyncio.to_thread(sums_path.write_bytes, sums_bytes)

            expected_sha256: str | None = None
            for line in sums_bytes.decode("utf-8", errors="replace").splitlines():
                match = _sha256_line_re.match(line.strip())
                if match and match.group(2) == deb_name:
                    expected_sha256 = match.group(1).lower()
                    break
            if expected_sha256 is None:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.self_update_app",
                    message=(
                        f"SHA256SUMS.txt for UniKit {tag} did not contain a valid checksum "
                        f"entry for '{deb_name}'. Update aborted and temporary files cleaned up."
                    ),
                    dry_run=False,
                    details={**base_details, "stage": "parse_sha256"},
                )

            try:
                deb_bytes = await asyncio.to_thread(_fetch_bytes, deb_url, 120.0, 32 * 1024 * 1024)
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
                return DaemonActionResult(
                    ok=False,
                    action="daemon.self_update_app",
                    message=(
                        f"Failed to download {deb_name} for UniKit {tag}: "
                        f"{_bounded(str(exc))}. Temporary files cleaned up."
                    ),
                    dry_run=False,
                    details={**base_details, "stage": "download_deb"},
                )

            actual_sha256 = hashlib.sha256(deb_bytes).hexdigest().lower()
            if not hmac.compare_digest(actual_sha256, expected_sha256):
                return DaemonActionResult(
                    ok=False,
                    action="daemon.self_update_app",
                    message=(
                        f"SHA-256 verification FAILED for {deb_name} (expected "
                        f"{expected_sha256[:12]}..., got {actual_sha256[:12]}...). "
                        "Update aborted and temporary files deleted."
                    ),
                    dry_run=False,
                    details={
                        **base_details,
                        "stage": "verify_sha256",
                        "expected_sha256": expected_sha256,
                        "actual_sha256": actual_sha256,
                    },
                )

            await asyncio.to_thread(deb_path.write_bytes, deb_bytes)
            await asyncio.to_thread(os.chmod, tmp_path, 0o755)
            await asyncio.to_thread(os.chmod, deb_path, 0o644)

            pkg_res = await cmd.run(
                ["/usr/bin/dpkg-deb", "--field", str(deb_path), "Package"],
                env=LC_ALL_ENV,
                timeout_seconds=15.0,
            )
            arch_res = await cmd.run(
                ["/usr/bin/dpkg-deb", "--field", str(deb_path), "Architecture"],
                env=LC_ALL_ENV,
                timeout_seconds=15.0,
            )
            pkg_name = pkg_res.stdout.strip()
            pkg_arch = arch_res.stdout.strip()
            if pkg_res.returncode != 0 or pkg_name != "unikit" or pkg_arch != "all":
                return DaemonActionResult(
                    ok=False,
                    action="daemon.self_update_app",
                    message=(
                        f"Refused package '{deb_name}': unexpected dpkg metadata "
                        f"(Package={pkg_name!r}, Architecture={pkg_arch!r}). "
                        "Temporary files deleted."
                    ),
                    dry_run=False,
                    details={**base_details, "stage": "verify_deb_metadata"},
                )

            install_argv = with_apt_lock_timeout(
                ["/usr/bin/apt-get", "-y", "install", "--", str(deb_path)]
            )
            self_update_env = {**NONINTERACTIVE_ENV, "UNIKIT_SELF_UPDATE": "1"}
            inst_res = await cmd.run(
                install_argv,
                env=self_update_env,
                timeout_seconds=300.0,
            )
            if inst_res.returncode != 0:
                detail = _bounded(inst_res.stderr or inst_res.stdout) or f"exit code {inst_res.returncode}"
                return DaemonActionResult(
                    ok=False,
                    action="daemon.self_update_app",
                    message=(
                        f"APT installation of UniKit {tag} failed: {detail}. "
                        "Temporary downloaded files were cleaned up."
                    ),
                    dry_run=False,
                    details={
                        **base_details,
                        "stage": "apt_install",
                        "returncode": inst_res.returncode,
                    },
                )

        return DaemonActionResult(
            ok=True,
            action="daemon.self_update_app",
            message=(
                f"Verified SHA-256 ({actual_sha256[:12]}...), installed UniKit {tag}, "
                "and automatically removed temporary .deb and SHA256SUMS.txt files. "
                "Restart UniKit to load the new version."
            ),
            dry_run=False,
            details={
                **base_details,
                "sha256": actual_sha256,
                "restart_required": True,
                "cleaned_temp": True,
            },
        )

    return DaemonActionHandlers(
        manage_packages=_manage_packages,
        clean_system_target=_clean_system_target,
        set_gpu_driver=_set_gpu_driver,
        install_media_preset=_install_media_preset,
        set_power_profile=_set_power_profile,
        set_battery_charging_mode=_set_battery_charging_mode,
        apply_global_dns=_apply_global_dns,
        run_system_repair=_run_system_repair,
        self_update_app=_self_update_app,
    )


__all__ = [
    "APT_LOCK_TIMEOUT_SECONDS",
    "LC_ALL_ENV",
    "MEDIA_PRESET_PACKAGES",
    "NONINTERACTIVE_ENV",
    "PROTECTED_SYSTEM_PACKAGES",
    "DaemonCommandRunner",
    "build_default_daemon_handlers",
    "with_apt_lock_timeout",
]
