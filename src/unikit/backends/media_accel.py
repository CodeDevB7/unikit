"""Media & Hardware Acceleration backend (Task 5.3):
- Intel Gen 8+ (`intel-media-va-driver-non-free`) vs legacy (`i965-va-driver`)
- NVIDIA browser VA-API bridge (`nvidia-vaapi-driver`)
- `vainfo` & `video`/`render` group diagnostics
- OBS Studio APT/Flatpak VA-API/QSV verification
- Browser hardware acceleration with automatic backup & 1-click Reset:
  * Firefox (`user.js`)
  * Google Chrome (`.deb`/Flatpak via local `.desktop` override in `~/.local/share/applications/`)
  * Chromium (Snap/Flatpak/APT via local `.desktop` override)
  * Brave
"""

from __future__ import annotations

import asyncio
import configparser
import contextlib
import grp
import json
import os
import re
import shlex
import shutil
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner, sanitize_preview
from unikit.backends.gpu_hw import DEFAULT_SYSTEM_DESKTOP_DIRS, GpuHardwareBackend
from unikit.core.config import get_xdg_paths
from unikit.core.events import CancellationToken

CHROMIUM_FAMILY_VAAPI_FLAGS: tuple[str, ...] = (
    "--ozone-platform-hint=auto",
    "--enable-features=VaapiVideoDecodeLinuxGL,VaapiVideoDecoder,AcceleratedVideoDecodeLinuxGL",
)

SUPPORTED_BROWSERS: tuple[str, ...] = (
    "firefox",
    "google-chrome",
    "chromium",
    "brave",
)

ALLOWED_MEDIA_PRESETS: frozenset[str] = frozenset(
    {"intel-modern", "intel-legacy", "nvidia-vaapi", "ubuntu-codecs"}
)

BROWSER_DESKTOP_CANDIDATES: dict[str, tuple[str, ...]] = {
    "google-chrome": ("google-chrome.desktop", "com.google.Chrome.desktop"),
    "chromium": ("chromium_chromium.desktop", "chromium.desktop", "org.chromium.Chromium.desktop"),
    "brave": ("brave-browser.desktop", "com.brave.Browser.desktop"),
}

_FIREFOX_DESKTOP_CANDIDATES: tuple[str, ...] = (
    "firefox.desktop",
    "firefox_firefox.desktop",
    "org.mozilla.firefox.desktop",
)

_CHROMIUM_FLAGS_FILES: dict[str, str] = {
    "google-chrome": "chrome-flags.conf",
    "chromium": "chromium-flags.conf",
    "brave": "brave-flags.conf",
}

_CHROMIUM_LOCAL_STATE_DIRS: dict[str, tuple[str, ...]] = {
    "google-chrome": (".config/google-chrome",),
    "chromium": (".config/chromium", "snap/chromium/common/chromium"),
    "brave": (".config/BraveSoftware/Brave-Browser",),
}

_VAAPI_FEATURE_TOKENS: tuple[str, ...] = (
    "VaapiVideoDecodeLinuxGL",
    "VaapiVideoDecoder",
    "AcceleratedVideoDecodeLinuxGL",
)

_FIREFOX_BOOL_PREF_RE = re.compile(
    r'user_pref\(\s*"([^"]+)"\s*,\s*(true|false)\s*\)\s*;'
)

FIREFOX_USER_JS_START = "// >>> UniKit VA-API Hardware Acceleration Start >>>"
FIREFOX_USER_JS_END = "// <<< UniKit VA-API Hardware Acceleration End <<<"

_INTEL_LEGACY_RE = re.compile(
    r"(?:ivy\s*bridge|sandy\s*bridge|haswell|hd\s*graphics\s*(?:2\d{3}|3\d{3}|4\d{3}))",
    re.IGNORECASE,
)


class MediaAccelError(RuntimeError):
    """Base exception for media and browser hardware acceleration errors."""


class MediaValidationError(MediaAccelError, ValueError):
    """Raised when a browser name, preset ID, or profile path fails validation."""


@dataclass(frozen=True, slots=True)
class MediaAccelStatus:
    """Diagnostic summary of VA-API drivers, groups, and OBS hardware acceleration."""

    recommended_intel_driver: str | None
    nvidia_vaapi_recommended: bool
    vainfo_ok: bool
    vaapi_profiles: tuple[str, ...]
    user_groups: tuple[str, ...]
    missing_groups: tuple[str, ...]
    obs_apt_installed: bool
    obs_flatpak_installed: bool
    obs_flatpak_vaapi_intel_installed: bool
    summary: str
    vaapi_driver_version: str = ""
    installed_intel_vaapi_packages: tuple[str, ...] = ()
    nvidia_vaapi_installed: bool = False
    ubuntu_codecs_installed: bool = False


@dataclass(frozen=True, slots=True)
class BrowserAccelStatus:
    """Read-only GPU/VA-API hardware acceleration configuration status for a browser."""

    browser: str
    installed: bool
    packaging: str  # "apt" | "snap" | "flatpak" | "none"
    status: str  # "enabled" | "default" | "disabled" | "not-installed"
    vaapi_configured: bool
    wayland_configured: bool
    config_path: Path | None
    details: str
    verify_url: str


@dataclass(frozen=True, slots=True)
class BrowserAccelResult:
    """Outcome of configuring or resetting browser hardware acceleration."""

    browser: str
    target_path: Path
    backup_path: Path | None
    applied: bool
    reset: bool
    dry_run: bool
    message: str


def _check_cancelled(token: CancellationToken | None, operation: str) -> None:
    if token is not None and token.is_cancelled:
        raise asyncio.CancelledError(f"Media acceleration {operation} cancelled by user.")


def _default_user_groups() -> set[str]:
    names: set[str] = set()
    for gid in os.getgroups():
        with contextlib.suppress(KeyError):
            names.add(grp.getgrgid(gid).gr_name)
    return names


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


def _render_firefox_vaapi_block() -> str:
    return (
        f"{FIREFOX_USER_JS_START}\n"
        'user_pref("media.ffmpeg.vaapi.enabled", true);\n'
        'user_pref("gfx.webrender.all", true);\n'
        'user_pref("widget.dmabuf.force-enabled", true);\n'
        f"{FIREFOX_USER_JS_END}\n"
    )


def _parse_firefox_bool_prefs(content: str) -> dict[str, bool]:
    prefs: dict[str, bool] = {}
    for match in _FIREFOX_BOOL_PREF_RE.finditer(content):
        prefs[match.group(1)] = match.group(2) == "true"
    return prefs


def _extract_desktop_exec_tokens(desktop_content: str) -> list[str]:
    in_desktop_entry = False
    for line in desktop_content.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_desktop_entry = stripped == "[Desktop Entry]"
            continue
        if in_desktop_entry and stripped.startswith("Exec="):
            raw_exec = line.split("=", 1)[1].strip()
            try:
                return shlex.split(raw_exec)
            except ValueError:
                return raw_exec.split()
    return []


def _read_chromium_hw_accel_pref(home_dir: Path, browser: str) -> bool | None:
    for rel in _CHROMIUM_LOCAL_STATE_DIRS.get(browser, ()):
        state_file = home_dir / rel / "Local State"
        if not state_file.is_file():
            continue
        try:
            data = json.loads(state_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict):
            hw = data.get("hardware_acceleration_mode")
            if isinstance(hw, dict) and isinstance(hw.get("enabled"), bool):
                return hw["enabled"]
    return None


def _classify_desktop_packaging(filename: str, path: Path) -> str:
    path_str = str(path)
    if "/snapd/" in path_str or filename in {"firefox_firefox.desktop", "chromium_chromium.desktop"}:
        return "snap"
    if "/flatpak/" in path_str or filename.startswith(("com.", "org.")):
        return "flatpak"
    return "apt"


def _strip_firefox_block(content: str) -> str:
    pattern = re.compile(
        re.escape(FIREFOX_USER_JS_START) + r".*?" + re.escape(FIREFOX_USER_JS_END) + r"\n?",
        re.DOTALL,
    )
    return pattern.sub("", content).strip()


def _inject_chromium_flags(desktop_content: str) -> str:
    lines = desktop_content.splitlines()
    out: list[str] = []
    in_desktop_entry = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_desktop_entry = stripped == "[Desktop Entry]"
            out.append(line)
            continue
        if in_desktop_entry and stripped.startswith("Exec="):
            raw_exec = line.split("=", 1)[1].strip()
            try:
                tokens = shlex.split(raw_exec)
            except ValueError:
                tokens = raw_exec.split()
            existing = set(tokens)
            flags_to_add = [flag for flag in CHROMIUM_FAMILY_VAAPI_FLAGS if flag not in existing]
            if flags_to_add:
                insert_at = len(tokens)
                for idx, tok in enumerate(tokens):
                    if tok.startswith("%"):
                        insert_at = idx
                        break
                tokens[insert_at:insert_at] = flags_to_add
                out.append(f"Exec={shlex.join(tokens)}")
            else:
                out.append(line)
            continue
        out.append(line)
    return "\n".join(out) + "\n"


def validate_browser(browser: Any) -> str:
    """Validate that a browser identifier is supported by UniKit."""
    if not isinstance(browser, str) or browser not in SUPPORTED_BROWSERS:
        allowed = ", ".join(SUPPORTED_BROWSERS)
        raise MediaValidationError(
            f"Unsupported browser {sanitize_preview(browser)!r}. Expected one of: {allowed}."
        )
    return browser


class MediaAccelBackend:
    """Diagnostics and safe backup/reset browser VA-API setup for Intel/NVIDIA Wayland."""

    def __init__(
        self,
        *,
        runner: CommandRunner | None = None,
        gpu_backend: GpuHardwareBackend | None = None,
        home_dir: Path | None = None,
        system_desktop_dirs: Sequence[Path] | None = None,
        user_desktop_dir: Path | None = None,
        backups_dir: Path | None = None,
        user_groups_fn: Callable[[], set[str]] | None = None,
        gio_binary: str = "gio",
    ) -> None:
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._gpu_backend = gpu_backend or GpuHardwareBackend(runner=self._runner)
        self._home_dir = home_dir or Path.home()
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
            backups_dir if backups_dir is not None else xdg.backups_dir / "browsers"
        )
        self._user_groups_fn = user_groups_fn or _default_user_groups
        self._gio_binary = gio_binary

    async def inspect_status(self, *, token: CancellationToken | None = None) -> MediaAccelStatus:
        """Inspect VA-API drivers, user groups, `vainfo`, and OBS Studio Flatpak/APT setup."""
        _check_cancelled(token, "status inspection")
        gpus = await self._gpu_backend.detect_gpus(token=token)

        recommended_intel: str | None = None
        nvidia_recommended = False
        for gpu in gpus:
            if gpu.vendor == "intel":
                if _INTEL_LEGACY_RE.search(gpu.model):
                    recommended_intel = "i965-va-driver"
                else:
                    recommended_intel = "intel-media-va-driver-non-free"
            elif gpu.vendor == "nvidia":
                nvidia_recommended = True

        vaapi_profiles: list[str] = []
        vaapi_driver_version = ""
        vainfo_ok = False
        if self._runner.which("vainfo") is not None:
            res = await self._runner.run(["vainfo"], token=token)
            for line in res.stdout.splitlines():
                stripped = line.strip()
                if "VAProfile" in stripped:
                    vaapi_profiles.append(stripped)
                elif "driver version:" in stripped.lower():
                    raw_ver = stripped.split(":", 2)[-1].strip()
                    if raw_ver.endswith("()"):
                        raw_ver = raw_ver[:-2].strip()
                    vaapi_driver_version = raw_ver
            vainfo_ok = res.returncode == 0 and bool(vaapi_profiles)

        user_groups = sorted(await asyncio.to_thread(self._user_groups_fn))
        missing_groups = tuple(g for g in ("video", "render") if g not in user_groups)

        async def _dpkg_installed(pkg_name: str) -> bool:
            if self._runner.which("dpkg-query") is None:
                return False
            dpkg_res = await self._runner.run(
                ["dpkg-query", "-W", "-f=${Status}", pkg_name],
                token=token,
            )
            return dpkg_res.returncode == 0 and "install ok installed" in dpkg_res.stdout

        obs_apt = await _dpkg_installed("obs-studio")
        intel_vaapi_pkgs: list[str] = []
        for candidate_pkg in (
            "intel-media-va-driver-non-free",
            "intel-media-va-driver",
            "i965-va-driver",
        ):
            if await _dpkg_installed(candidate_pkg):
                intel_vaapi_pkgs.append(candidate_pkg)
        nvidia_vaapi_installed = await _dpkg_installed("nvidia-vaapi-driver")
        ubuntu_codecs_installed = await _dpkg_installed("ubuntu-restricted-extras")

        obs_flatpak = False
        obs_vaapi_intel = False
        if self._runner.which("flatpak") is not None:
            fp_res = await self._runner.run(
                ["flatpak", "list", "--columns=application"],
                token=token,
            )
            if fp_res.returncode == 0:
                installed_ids = {line.strip() for line in fp_res.stdout.splitlines() if line.strip()}
                obs_flatpak = "com.obsproject.Studio" in installed_ids
                obs_vaapi_intel = "org.freedesktop.Platform.VAAPI.Intel" in installed_ids

        summary_parts: list[str] = []
        summary_parts.append(
            f"VA-API active ({len(vaapi_profiles)} profile(s))"
            if vainfo_ok
            else "VA-API could not be confirmed"
        )
        if missing_groups:
            summary_parts.append(f"missing group(s): {', '.join(missing_groups)}")
        if obs_flatpak and not obs_vaapi_intel and recommended_intel is not None:
            summary_parts.append("OBS Flatpak lacks org.freedesktop.Platform.VAAPI.Intel")

        return MediaAccelStatus(
            recommended_intel_driver=recommended_intel,
            nvidia_vaapi_recommended=nvidia_recommended,
            vainfo_ok=vainfo_ok,
            vaapi_profiles=tuple(vaapi_profiles),
            user_groups=tuple(user_groups),
            missing_groups=missing_groups,
            obs_apt_installed=obs_apt,
            obs_flatpak_installed=obs_flatpak,
            obs_flatpak_vaapi_intel_installed=obs_vaapi_intel,
            summary="; ".join(summary_parts) + ".",
            vaapi_driver_version=vaapi_driver_version,
            installed_intel_vaapi_packages=tuple(intel_vaapi_pkgs),
            nvidia_vaapi_installed=nvidia_vaapi_installed,
            ubuntu_codecs_installed=ubuntu_codecs_installed,
        )

    def _pick_profile_in_base(self, base: Path) -> Path | None:
        if not base.is_dir():
            return None
        ini_path = base / "profiles.ini"
        if ini_path.is_file():
            parser = configparser.ConfigParser(interpolation=None, strict=False)
            with contextlib.suppress(configparser.Error, OSError):
                parser.read(ini_path, encoding="utf-8")
                # Prefer [Install*] Default=... first, then Default=1 profile section.
                for section in parser.sections():
                    if section.startswith("Install") and parser.has_option(section, "Default"):
                        rel = parser.get(section, "Default").strip()
                        cand = (base / rel).resolve()
                        if cand.is_dir() and cand.is_relative_to(base.resolve()):
                            return cand
                for section in parser.sections():
                    if section.startswith("Profile") and parser.get(section, "Default", fallback="") == "1":
                        rel = parser.get(section, "Path", fallback="").strip()
                        if rel:
                            cand = (base / rel).resolve()
                            if cand.is_dir() and cand.is_relative_to(base.resolve()):
                                return cand
        profiles = sorted(p for p in base.iterdir() if p.is_dir() and "default" in p.name.lower())
        return profiles[0] if profiles else None

    def _find_firefox_profile_and_packaging(
        self,
        explicit_dir: Path | None = None,
    ) -> tuple[Path | None, str]:
        home_root = self._home_dir.resolve()
        if explicit_dir is not None:
            candidate = explicit_dir.resolve()
            if not candidate.is_relative_to(home_root):
                raise MediaValidationError("Firefox profile directory must be inside HOME.")
            if not candidate.is_dir():
                raise FileNotFoundError(f"Firefox profile directory not found: {candidate}")
            return candidate, "apt"

        roots: tuple[tuple[Path, str], ...] = (
            (home_root / ".mozilla" / "firefox", "apt"),
            (home_root / "snap" / "firefox" / "common" / ".mozilla" / "firefox", "snap"),
            (home_root / ".var" / "app" / "org.mozilla.firefox" / ".mozilla" / "firefox", "flatpak"),
        )
        for base, pkg in roots:
            chosen = self._pick_profile_in_base(base)
            if chosen is not None:
                return chosen, pkg
        return None, "none"

    def _resolve_firefox_profile(self, explicit_dir: Path | None) -> Path:
        profile, _ = self._find_firefox_profile_and_packaging(explicit_dir)
        if profile is None:
            raise FileNotFoundError(
                "No Firefox profile directory found under ~/.mozilla/firefox, Snap, or Flatpak."
            )
        return profile

    def _find_browser_desktop_optional(
        self,
        candidates: Sequence[str],
    ) -> tuple[str, Path, bool] | None:
        for filename in candidates:
            user_path = self._user_desktop_dir / filename
            if user_path.is_file():
                return filename, user_path, True
        for filename in candidates:
            for sys_dir in self._system_desktop_dirs:
                sys_path = sys_dir / filename
                if sys_path.is_file():
                    return filename, sys_path, False
        return None

    def _inspect_firefox_status_sync(self, *, vainfo_ok: bool | None) -> BrowserAccelStatus:
        profile_dir, packaging = self._find_firefox_profile_and_packaging()
        desktop_match = self._find_browser_desktop_optional(_FIREFOX_DESKTOP_CANDIDATES)
        if profile_dir is None and desktop_match is None:
            return BrowserAccelStatus(
                browser="firefox",
                installed=False,
                packaging="none",
                status="not-installed",
                vaapi_configured=False,
                wayland_configured=False,
                config_path=None,
                details="Firefox is not installed.",
                verify_url="about:support",
            )
        if packaging == "none" and desktop_match is not None:
            packaging = _classify_desktop_packaging(desktop_match[0], desktop_match[1])
        if profile_dir is None:
            return BrowserAccelStatus(
                browser="firefox",
                installed=True,
                packaging=packaging,
                status="default",
                vaapi_configured=False,
                wayland_configured=False,
                config_path=None,
                details="Firefox installed, but no profile initialized yet. Launch Firefox once.",
                verify_url="about:support",
            )

        prefs: dict[str, bool] = {}
        prefs_js = profile_dir / "prefs.js"
        user_js = profile_dir / "user.js"
        if prefs_js.is_file():
            with contextlib.suppress(OSError):
                prefs.update(_parse_firefox_bool_prefs(prefs_js.read_text(encoding="utf-8", errors="replace")))
        if user_js.is_file():
            with contextlib.suppress(OSError):
                prefs.update(_parse_firefox_bool_prefs(user_js.read_text(encoding="utf-8", errors="replace")))

        vaapi_pref = prefs.get("media.ffmpeg.vaapi.enabled")
        webrender_disabled = prefs.get("gfx.webrender.force-disabled", False)
        layers_disabled = prefs.get("layers.acceleration.disabled", False)
        dmabuf_enabled = prefs.get("widget.dmabuf.force-enabled", False)

        config_path = user_js if user_js.is_file() else prefs_js
        if webrender_disabled or layers_disabled or vaapi_pref is False:
            return BrowserAccelStatus(
                browser="firefox",
                installed=True,
                packaging=packaging,
                status="disabled",
                vaapi_configured=False,
                wayland_configured=dmabuf_enabled,
                config_path=config_path,
                details="GPU/VA-API acceleration is explicitly disabled in Firefox preferences.",
                verify_url="about:support",
            )
        if vaapi_pref is True:
            sys_note = (
                " System VA-API is active."
                if vainfo_ok is True
                else (" System VA-API is not confirmed." if vainfo_ok is False else "")
            )
            return BrowserAccelStatus(
                browser="firefox",
                installed=True,
                packaging=packaging,
                status="enabled",
                vaapi_configured=True,
                wayland_configured=dmabuf_enabled,
                config_path=config_path,
                details=f"VA-API & WebRender enabled in profile ({config_path.name}).{sys_note}",
                verify_url="about:support",
            )
        return BrowserAccelStatus(
            browser="firefox",
            installed=True,
            packaging=packaging,
            status="default",
            vaapi_configured=False,
            wayland_configured=dmabuf_enabled,
            config_path=profile_dir,
            details=(
                "Using Firefox defaults (no explicit VA-API override in user.js; "
                "verify runtime decode at about:support)."
            ),
            verify_url="about:support",
        )

    def _inspect_chromium_status_sync(
        self,
        browser: str,
        *,
        vainfo_ok: bool | None,
    ) -> BrowserAccelStatus:
        desktop_match = self._find_browser_desktop_optional(BROWSER_DESKTOP_CANDIDATES[browser])
        if desktop_match is None:
            return BrowserAccelStatus(
                browser=browser,
                installed=False,
                packaging="none",
                status="not-installed",
                vaapi_configured=False,
                wayland_configured=False,
                config_path=None,
                details=f"{browser} is not installed.",
                verify_url="chrome://gpu",
            )
        filename, desktop_path, is_user_override = desktop_match
        packaging = _classify_desktop_packaging(filename, desktop_path)
        tokens: list[str] = []
        with contextlib.suppress(OSError):
            tokens.extend(_extract_desktop_exec_tokens(desktop_path.read_text(encoding="utf-8", errors="replace")))

        flags_name = _CHROMIUM_FLAGS_FILES.get(browser)
        if flags_name:
            flags_path = self._home_dir / ".config" / flags_name
            if flags_path.is_file():
                with contextlib.suppress(OSError):
                    for line in flags_path.read_text(encoding="utf-8", errors="replace").splitlines():
                        stripped = line.strip()
                        if stripped and not stripped.startswith("#"):
                            tokens.extend(stripped.split())

        joined = " ".join(tokens)
        hw_pref = _read_chromium_hw_accel_pref(self._home_dir, browser)
        has_disable_gpu = "--disable-gpu" in tokens or hw_pref is False
        has_vaapi = any(feat in joined for feat in _VAAPI_FEATURE_TOKENS)
        has_wayland = (
            "--ozone-platform-hint=auto" in tokens or "--ozone-platform=wayland" in tokens
        )

        if has_disable_gpu:
            return BrowserAccelStatus(
                browser=browser,
                installed=True,
                packaging=packaging,
                status="disabled",
                vaapi_configured=False,
                wayland_configured=has_wayland,
                config_path=desktop_path,
                details="GPU acceleration is disabled (--disable-gpu or browser setting turned off).",
                verify_url="chrome://gpu",
            )
        if has_vaapi:
            source_note = "local .desktop override" if is_user_override else "launcher/flags"
            sys_note = (
                " System VA-API is active."
                if vainfo_ok is True
                else (" System VA-API is not confirmed." if vainfo_ok is False else "")
            )
            return BrowserAccelStatus(
                browser=browser,
                installed=True,
                packaging=packaging,
                status="enabled",
                vaapi_configured=True,
                wayland_configured=has_wayland,
                config_path=desktop_path,
                details=f"VA-API decode flags active via {source_note}.{sys_note}",
                verify_url="chrome://gpu",
            )
        return BrowserAccelStatus(
            browser=browser,
            installed=True,
            packaging=packaging,
            status="default",
            vaapi_configured=False,
            wayland_configured=has_wayland,
            config_path=desktop_path,
            details=(
                "Using default launcher flags (VA-API decode flags not configured; "
                "verify runtime decode at chrome://gpu)."
            ),
            verify_url="chrome://gpu",
        )

    async def inspect_browsers(
        self,
        *,
        vainfo_ok: bool | None = None,
        token: CancellationToken | None = None,
    ) -> list[BrowserAccelStatus]:
        """Inspect GPU/VA-API acceleration configuration across supported browsers (read-only)."""
        _check_cancelled(token, "browser inspection")

        def _scan() -> list[BrowserAccelStatus]:
            results: list[BrowserAccelStatus] = [
                self._inspect_firefox_status_sync(vainfo_ok=vainfo_ok)
            ]
            for browser in ("google-chrome", "chromium", "brave"):
                results.append(self._inspect_chromium_status_sync(browser, vainfo_ok=vainfo_ok))
            return results

        return await asyncio.to_thread(_scan)

    def _find_browser_desktop(self, browser: str) -> tuple[str, Path]:
        match = self._find_browser_desktop_optional(BROWSER_DESKTOP_CANDIDATES[browser])
        if match is None:
            candidates = BROWSER_DESKTOP_CANDIDATES[browser]
            raise FileNotFoundError(
                f"No desktop launcher found for '{browser}' (checked: {', '.join(candidates)})."
            )
        return match[0], match[1]

    async def configure_browser(
        self,
        browser: str,
        *,
        firefox_profile_dir: Path | None = None,
        dry_run: bool = True,
        token: CancellationToken | None = None,
    ) -> BrowserAccelResult:
        """Enable hardware video decoding with automatic backup (Firefox user.js / local .desktop)."""
        valid_browser = validate_browser(browser)
        if not isinstance(dry_run, bool):
            raise MediaValidationError("Parameter 'dry_run' must be a boolean.")
        _check_cancelled(token, "browser setup")

        if valid_browser == "firefox":
            profile_dir = await asyncio.to_thread(
                self._resolve_firefox_profile, firefox_profile_dir
            )
            target_path = profile_dir / "user.js"
            backup_path = self._backups_dir / "firefox-user.js.bak"
            if dry_run:
                return BrowserAccelResult(
                    browser=valid_browser,
                    target_path=target_path,
                    backup_path=backup_path if target_path.exists() else None,
                    applied=False,
                    reset=False,
                    dry_run=True,
                    message="Dry run: Firefox user.js VA-API settings validated.",
                )

            def _write_firefox() -> Path | None:
                used_backup: Path | None = None
                existing = target_path.read_text(encoding="utf-8") if target_path.exists() else ""
                if target_path.exists() and not backup_path.exists():
                    backup_path.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(target_path, backup_path)
                    used_backup = backup_path
                elif backup_path.exists():
                    used_backup = backup_path
                cleaned = _strip_firefox_block(existing)
                combined = (
                    f"{cleaned}\n\n{_render_firefox_vaapi_block()}"
                    if cleaned
                    else _render_firefox_vaapi_block()
                )
                _atomic_write_text(target_path, combined)
                return used_backup

            used_backup = await asyncio.to_thread(_write_firefox)
            return BrowserAccelResult(
                browser=valid_browser,
                target_path=target_path,
                backup_path=used_backup,
                applied=True,
                reset=False,
                dry_run=False,
                message="Enabled Firefox VA-API hardware acceleration via user.js.",
            )

        desktop_name, source_path = await asyncio.to_thread(
            self._find_browser_desktop, valid_browser
        )
        target_path = self._user_desktop_dir / desktop_name
        backup_path = self._backups_dir / f"{desktop_name}.bak"
        if dry_run:
            return BrowserAccelResult(
                browser=valid_browser,
                target_path=target_path,
                backup_path=backup_path if target_path.exists() else None,
                applied=False,
                reset=False,
                dry_run=True,
                message=f"Dry run: local .desktop override ready for {valid_browser}.",
            )

        def _write_chromium() -> Path | None:
            used_backup: Path | None = None
            raw = source_path.read_text(encoding="utf-8")
            updated = _inject_chromium_flags(raw)
            if target_path.exists() and not backup_path.exists():
                backup_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(target_path, backup_path)
                used_backup = backup_path
            elif backup_path.exists():
                used_backup = backup_path
            _atomic_write_text(target_path, updated)
            return used_backup

        used_backup = await asyncio.to_thread(_write_chromium)
        return BrowserAccelResult(
            browser=valid_browser,
            target_path=target_path,
            backup_path=used_backup,
            applied=True,
            reset=False,
            dry_run=False,
            message=f"Enabled hardware acceleration for {valid_browser} via local .desktop override.",
        )

    async def reset_browser(
        self,
        browser: str,
        *,
        firefox_profile_dir: Path | None = None,
        dry_run: bool = True,
        token: CancellationToken | None = None,
    ) -> BrowserAccelResult:
        """Reset browser hardware acceleration to default by restoring backup or moving override to Trash."""
        valid_browser = validate_browser(browser)
        if not isinstance(dry_run, bool):
            raise MediaValidationError("Parameter 'dry_run' must be a boolean.")
        _check_cancelled(token, "browser reset")

        if valid_browser == "firefox":
            profile_dir = await asyncio.to_thread(
                self._resolve_firefox_profile, firefox_profile_dir
            )
            target_path = profile_dir / "user.js"
            backup_path = self._backups_dir / "firefox-user.js.bak"
        else:
            desktop_name = next(
                (
                    name
                    for name in BROWSER_DESKTOP_CANDIDATES[valid_browser]
                    if (self._user_desktop_dir / name).exists()
                    or (self._backups_dir / f"{name}.bak").exists()
                ),
                BROWSER_DESKTOP_CANDIDATES[valid_browser][0],
            )
            target_path = self._user_desktop_dir / desktop_name
            backup_path = self._backups_dir / f"{desktop_name}.bak"

        if dry_run:
            return BrowserAccelResult(
                browser=valid_browser,
                target_path=target_path,
                backup_path=backup_path if backup_path.exists() else None,
                applied=False,
                reset=True,
                dry_run=True,
                message=f"Dry run: ready to reset {valid_browser} hardware acceleration.",
            )

        if backup_path.exists():
            await asyncio.to_thread(
                lambda: _atomic_write_text(target_path, backup_path.read_text(encoding="utf-8"))
            )
            return BrowserAccelResult(
                browser=valid_browser,
                target_path=target_path,
                backup_path=backup_path,
                applied=True,
                reset=True,
                dry_run=False,
                message=f"Restored backup configuration for {valid_browser}.",
            )

        if target_path.exists():
            if valid_browser == "firefox":
                remaining = await asyncio.to_thread(
                    lambda: _strip_firefox_block(target_path.read_text(encoding="utf-8"))
                )
                if remaining:
                    await asyncio.to_thread(
                        lambda: _atomic_write_text(target_path, remaining + "\n")
                    )
                    return BrowserAccelResult(
                        browser=valid_browser,
                        target_path=target_path,
                        backup_path=None,
                        applied=True,
                        reset=True,
                        dry_run=False,
                        message="Removed UniKit hardware acceleration settings from Firefox user.js.",
                    )

            if self._runner.which(self._gio_binary) is None:
                raise MediaAccelError("The 'gio' command is required to move overrides to Trash.")
            result = await self._runner.run(
                [self._gio_binary, "trash", "--", str(target_path)],
                token=token,
            )
            if result.returncode != 0:
                detail = result.stderr.strip() or f"exit code {result.returncode}"
                raise MediaAccelError(f"Failed to move '{target_path.name}' to Trash: {detail}")

        return BrowserAccelResult(
            browser=valid_browser,
            target_path=target_path,
            backup_path=None,
            applied=True,
            reset=True,
            dry_run=False,
            message=f"Reset {valid_browser} hardware acceleration to default.",
        )
