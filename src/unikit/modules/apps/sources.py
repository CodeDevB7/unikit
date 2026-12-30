"""Ubuntu Package Source Manager: official Flatpak/Flathub setup and reversible Snap removal."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner
from unikit.backends.flatpak import FLATHUB_REPO_URL
from unikit.backends.gpu_hw import DEFAULT_SYSTEM_DESKTOP_DIRS
from unikit.backends.media_accel import BrowserAccelStatus, MediaAccelBackend
from unikit.backends.snap import (
    FIREFOX_HUNSPELL_MOUNT,
    NOSNAP_PREF_PATH,
    SNAP_NAME_RE,
    classify_snap_tier,
    render_nosnap_pref,
    sort_snaps_for_removal,
)
from unikit.core.dbus_client import PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import CancellationToken, ProgressEvent

_NON_SNAP_BROWSER_DESKTOPS: tuple[str, ...] = (
    "firefox.desktop",
    "org.mozilla.firefox.desktop",
    "google-chrome.desktop",
    "com.google.Chrome.desktop",
    "chromium.desktop",
    "org.chromium.Chromium.desktop",
    "brave-browser.desktop",
    "com.brave.Browser.desktop",
)

BROWSER_INSTALL_ACTIONS: dict[tuple[str, str], str] = {
    ("firefox", "apt"): "install-browser-firefox-apt",
    ("firefox", "flatpak"): "install-browser-firefox-flatpak",
    ("google-chrome", "apt"): "install-browser-chrome-apt",
    ("google-chrome", "flatpak"): "install-browser-chrome-flatpak",
    ("brave", "apt"): "install-browser-brave-apt",
    ("brave", "flatpak"): "install-browser-brave-flatpak",
    ("chromium", "flatpak"): "install-browser-chromium-flatpak",
}


class PackageSourceError(RuntimeError):
    """Base exception for package source setup and Snap management errors."""


class PackageSourceValidationError(PackageSourceError, ValueError):
    """Raised when a preflight safety check blocks a package source operation."""


@dataclass(frozen=True, slots=True)
class FlatpakSetupStatus:
    """Read-only status of Flatpak, GNOME Software, its Flatpak plugin, and Flathub."""

    flatpak_installed: bool
    gnome_software_installed: bool
    gnome_software_flatpak_installed: bool
    flathub_configured: bool
    ready: bool
    summary: str


@dataclass(frozen=True, slots=True)
class SnapRemovalPreflight:
    """Read-only preflight inspection before safely removing or restoring Snap."""

    snapd_installed: bool
    gnome_software_snap_installed: bool
    nosnap_pin_present: bool
    installed_snaps: tuple[str, ...]
    user_snap_apps: tuple[str, ...]
    firefox_snap_installed: bool
    has_non_snap_browser: bool
    user_snap_data_dir_exists: bool
    warnings: tuple[str, ...]
    summary: str
    snap_store_installed: bool = False


OFFICE_FONT_PACKAGES: tuple[str, ...] = (
    "fonts-crosextra-carlito",
    "fonts-crosextra-caladea",
    "fonts-liberation2",
)


@dataclass(frozen=True, slots=True)
class PackageSourcesStatus:
    """Combined Flatpak, Snap, and Office Fonts status snapshot for Ubuntu systems."""

    flatpak: FlatpakSetupStatus
    snap: SnapRemovalPreflight
    office_fonts_installed: bool = False
    missing_office_fonts: tuple[str, ...] = ()


def _check_cancelled(token: CancellationToken | None, operation: str) -> None:
    if token is not None and token.is_cancelled:
        raise asyncio.CancelledError(f"Package sources {operation} cancelled by user.")


class PackageSourceManager:
    """Manages official Ubuntu Flatpak/Flathub setup and reversible Snap removal."""

    def __init__(
        self,
        *,
        engine: UniKitEngine | None = None,
        runner: CommandRunner | None = None,
        daemon_client: PrivilegedDaemonClient | None = None,
        nosnap_pref_path: Path = NOSNAP_PREF_PATH,
        home_dir: Path | None = None,
        desktop_dirs: Sequence[Path] | None = None,
    ) -> None:
        self.engine = engine or UniKitEngine()
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._daemon_client = daemon_client
        self._nosnap_pref_path = nosnap_pref_path
        self._home_dir = home_dir or Path.home()
        if desktop_dirs is not None:
            self._desktop_dirs: tuple[Path, ...] = tuple(desktop_dirs)
        else:
            # Exclude /var/lib/snapd/desktop/applications so only non-Snap browsers count.
            self._desktop_dirs = tuple(
                d for d in DEFAULT_SYSTEM_DESKTOP_DIRS if "snapd" not in str(d)
            ) + (self._home_dir / ".local" / "share" / "applications",)

    async def _is_dpkg_installed(
        self,
        pkg_name: str,
        *,
        token: CancellationToken | None = None,
    ) -> bool:
        if self._runner.which("dpkg-query") is None:
            return False
        res = await self._runner.run(
            ["dpkg-query", "-W", "-f=${Status}", pkg_name],
            token=token,
        )
        return res.returncode == 0 and "install ok installed" in res.stdout

    def _has_non_snap_browser_sync(self) -> bool:
        for directory in self._desktop_dirs:
            if not directory.is_dir():
                continue
            for filename in _NON_SNAP_BROWSER_DESKTOPS:
                if (directory / filename).is_file():
                    return True
        return False

    async def inspect_status(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> PackageSourcesStatus:
        """Inspect Flatpak/Flathub readiness and Snap removal preflight checks (read-only)."""
        _check_cancelled(token, "status inspection")

        flatpak_installed = (
            self._runner.which("flatpak") is not None
            or await self._is_dpkg_installed("flatpak", token=token)
        )
        gnome_sw = await self._is_dpkg_installed("gnome-software", token=token)
        gnome_sw_fp = await self._is_dpkg_installed(
            "gnome-software-plugin-flatpak", token=token
        )

        flathub_configured = False
        if self._runner.which("flatpak") is not None:
            rem_res = await self._runner.run(
                ["flatpak", "remotes", "--columns=name"],
                token=token,
            )
            if rem_res.returncode == 0:
                remotes = {line.strip().lower() for line in rem_res.stdout.splitlines() if line.strip()}
                flathub_configured = "flathub" in remotes

        fp_ready = flatpak_installed and gnome_sw and gnome_sw_fp and flathub_configured
        if fp_ready:
            fp_summary = "Flatpak, GNOME Software Flatpak plugin, and Flathub are ready."
        else:
            missing: list[str] = []
            if not flatpak_installed:
                missing.append("flatpak")
            if not gnome_sw:
                missing.append("gnome-software")
            if not gnome_sw_fp:
                missing.append("gnome-software-plugin-flatpak")
            if not flathub_configured:
                missing.append("Flathub repository")
            fp_summary = f"Flatpak setup incomplete (missing: {', '.join(missing)})."

        flatpak_status = FlatpakSetupStatus(
            flatpak_installed=flatpak_installed,
            gnome_software_installed=gnome_sw,
            gnome_software_flatpak_installed=gnome_sw_fp,
            flathub_configured=flathub_configured,
            ready=fp_ready,
            summary=fp_summary,
        )

        # Snap preflight inspection.
        snapd_installed = await self._is_dpkg_installed("snapd", token=token)
        gnome_sw_snap = await self._is_dpkg_installed(
            "gnome-software-plugin-snap", token=token
        )
        nosnap_pin_present = await asyncio.to_thread(self._nosnap_pref_path.is_file)
        user_snap_dir_exists = await asyncio.to_thread((self._home_dir / "snap").is_dir)

        installed_snaps: list[str] = []
        if snapd_installed and self._runner.which("snap") is not None:
            snap_res = await self._runner.run(["snap", "list"], token=token)
            if snap_res.returncode == 0:
                for line in snap_res.stdout.splitlines():
                    parts = line.split()
                    if not parts or parts[0] == "Name":
                        continue
                    if SNAP_NAME_RE.match(parts[0]):
                        installed_snaps.append(parts[0])
        ordered_snaps = tuple(sort_snaps_for_removal(installed_snaps))
        user_snap_apps = tuple(s for s in ordered_snaps if classify_snap_tier(s) == 0)
        firefox_snap = "firefox" in ordered_snaps
        snap_store_installed = "snap-store" in ordered_snaps
        has_non_snap_browser = await asyncio.to_thread(self._has_non_snap_browser_sync)

        warnings: list[str] = []
        if snapd_installed:
            if firefox_snap and not has_non_snap_browser:
                warnings.append(
                    "CRITICAL: Firefox Snap is your only detected web browser. "
                    "Install a non-Snap browser (such as Firefox APT or Flatpak) or back up "
                    "~/snap/firefox/common/.mozilla/firefox before removing Snap."
                )
            if snap_store_installed and not gnome_sw:
                warnings.append(
                    "Ubuntu App Center (snap-store) will be removed. Install Flatpak + GNOME "
                    "Software first if you want a graphical app store after removing Snap."
                )
            if user_snap_apps:
                warnings.append(
                    f"Removing Snap will uninstall {len(user_snap_apps)} Snap application(s): "
                    f"{', '.join(user_snap_apps)}."
                )
            if user_snap_dir_exists:
                warnings.append(
                    "Your user data in ~/snap will be preserved (never deleted automatically)."
                )
            warnings.append(
                "This change is reversible anytime via 'Re-enable Snap' (removes "
                "99-unikit-nosnap.pref and reinstalls snapd)."
            )

        if not snapd_installed and nosnap_pin_present:
            snap_summary = (
                "Snap is removed and blocked from automatic re-installation "
                "(99-unikit-nosnap.pref active). Reversible via Re-enable Snap."
            )
        elif not snapd_installed:
            snap_summary = "Snap (snapd) is not installed on this system."
        else:
            snap_summary = (
                f"Snap is installed with {len(ordered_snaps)} snap package(s) "
                f"({len(user_snap_apps)} user app(s))."
            )

        snap_preflight = SnapRemovalPreflight(
            snapd_installed=snapd_installed,
            gnome_software_snap_installed=gnome_sw_snap,
            nosnap_pin_present=nosnap_pin_present,
            installed_snaps=ordered_snaps,
            user_snap_apps=user_snap_apps,
            firefox_snap_installed=firefox_snap,
            has_non_snap_browser=has_non_snap_browser,
            user_snap_data_dir_exists=user_snap_dir_exists,
            warnings=tuple(warnings),
            summary=snap_summary,
            snap_store_installed=snap_store_installed,
        )

        missing_fonts: list[str] = []
        for font_pkg in OFFICE_FONT_PACKAGES:
            if not await self._is_dpkg_installed(font_pkg, token=token):
                missing_fonts.append(font_pkg)

        return PackageSourcesStatus(
            flatpak=flatpak_status,
            snap=snap_preflight,
            office_fonts_installed=(len(missing_fonts) == 0),
            missing_office_fonts=tuple(missing_fonts),
        )

    def setup_flatpak_job(
        self,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Install Flatpak, GNOME Software Flatpak plugin, and Flathub via privileged daemon."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        "Dry run: would install flatpak, gnome-software, "
                        "gnome-software-plugin-flatpak and add Flathub remote."
                    ),
                    percent=95.0,
                    payload={
                        "action": "setup-flatpak",
                        "packages": [
                            "flatpak",
                            "gnome-software",
                            "gnome-software-plugin-flatpak",
                        ],
                        "flathub_url": FLATHUB_REPO_URL,
                        "dry_run": True,
                    },
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    "Installing Flatpak, GNOME Software Flatpak plugin, and Flathub "
                    "(enter administrator password if prompted; may take 1-2 minutes)..."
                ),
                percent=None,
            )
            if self._daemon_client is not None:
                response = await self._daemon_client.run_system_repair(
                    "setup-flatpak", dry_run=False, token=cancel_token
                )
            else:
                async with PrivilegedDaemonClient() as client:
                    response = await client.run_system_repair(
                        "setup-flatpak", dry_run=False, token=cancel_token
                    )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={
                    "action": "setup-flatpak",
                    "ok": response.ok,
                    "dry_run": False,
                    "details": response.details,
                },
            )

        return self.engine.run_job(
            action="sources.setup_flatpak",
            target="flatpak+flathub",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def remove_snap_job(
        self,
        *,
        allow_no_browser: bool = False,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Safely remove Snap in dependency order and pin APT against re-install (reversible)."""
        if not isinstance(allow_no_browser, bool):
            raise PackageSourceValidationError("Parameter 'allow_no_browser' must be a boolean.")
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            status = await self.inspect_status(token=cancel_token)
            snap = status.snap

            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        f"Dry run: would remove {len(snap.installed_snaps)} snap(s), purge "
                        "snapd + gnome-software-plugin-snap, and write 99-unikit-nosnap.pref "
                        "(~/snap preserved)."
                    ),
                    percent=95.0,
                    payload={
                        "action": "remove-snap",
                        "installed_snaps": list(snap.installed_snaps),
                        "warnings": list(snap.warnings),
                        "dry_run": True,
                    },
                )
                return

            if snap.firefox_snap_installed and not snap.has_non_snap_browser and not allow_no_browser:
                raise PackageSourceValidationError(
                    "Refusing to remove Snap because Firefox Snap is your only detected web "
                    "browser. Install a non-Snap browser (e.g. Firefox Flatpak) first, or "
                    "explicitly confirm allow_no_browser."
                )

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    "Safely removing Snap packages, purging snapd, and writing APT pin "
                    "(enter administrator password if prompted; may take 1-3 minutes)..."
                ),
                percent=None,
            )
            if self._daemon_client is not None:
                response = await self._daemon_client.run_system_repair(
                    "remove-snap", dry_run=False, token=cancel_token
                )
            else:
                async with PrivilegedDaemonClient() as client:
                    response = await client.run_system_repair(
                        "remove-snap", dry_run=False, token=cancel_token
                    )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={
                    "action": "remove-snap",
                    "ok": response.ok,
                    "dry_run": False,
                    "details": response.details,
                },
            )

        return self.engine.run_job(
            action="sources.remove_snap",
            target="snapd",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def restore_snap_job(
        self,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Reverse Snap removal by removing the APT pin and reinstalling snapd."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        "Dry run: would remove 99-unikit-nosnap.pref, reinstall snapd "
                        "(and gnome-software-plugin-snap if GNOME Software is installed), and enable snapd.socket."
                    ),
                    percent=95.0,
                    payload={"action": "restore-snap", "dry_run": True},
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    "Re-enabling Snap and restoring snapd "
                    "(enter administrator password if prompted; may take 1-2 minutes)..."
                ),
                percent=None,
            )
            if self._daemon_client is not None:
                response = await self._daemon_client.run_system_repair(
                    "restore-snap", dry_run=False, token=cancel_token
                )
            else:
                async with PrivilegedDaemonClient() as client:
                    response = await client.run_system_repair(
                        "restore-snap", dry_run=False, token=cancel_token
                    )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={
                    "action": "restore-snap",
                    "ok": response.ok,
                    "dry_run": False,
                    "details": response.details,
                },
            )

        return self.engine.run_job(
            action="sources.restore_snap",
            target="snapd",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    async def inspect_browsers(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> list[BrowserAccelStatus]:
        """Inspect installed status and packaging (APT/Snap/Flatpak) for supported web browsers."""
        _check_cancelled(token, "browser inspection")
        media = MediaAccelBackend(runner=self._runner, home_dir=self._home_dir)
        return await media.inspect_browsers(token=token)

    def install_browser_job(
        self,
        browser: str,
        method: str = "apt",
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Install or reinstall Firefox, Google Chrome, Brave, or Chromium via official repos/Flathub."""
        key = (browser, method)
        if key not in BROWSER_INSTALL_ACTIONS:
            if browser == "chromium" and method == "apt":
                raise PackageSourceValidationError(
                    "Ubuntu's APT 'chromium-browser' package is a Snap transition wrapper. "
                    "Use method='flatpak' to install non-Snap Chromium from Flathub."
                )
            allowed = ", ".join(f"{b}:{m}" for b, m in sorted(BROWSER_INSTALL_ACTIONS))
            raise PackageSourceValidationError(
                f"Unsupported browser/method combination '{browser}:{method}'. "
                f"Supported: {allowed}."
            )
        repair_action = BROWSER_INSTALL_ACTIONS[key]
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if method == "flatpak" and not effective_dry_run:
                status = await self.inspect_status(token=cancel_token)
                if not status.flatpak.flathub_configured:
                    raise PackageSourceValidationError(
                        "Flatpak or the Flathub remote is not configured. Open Applications -> "
                        "Package Sources and run 'Install & Configure Flatpak + Flathub' first."
                    )

            if effective_dry_run:
                msg = (
                    f"Dry run: would configure the official {browser} DEB822 APT repository "
                    "(Architectures: amd64) and install via APT."
                    if method == "apt"
                    else f"Dry run: would install {browser} from Flathub via Flatpak."
                )
                yield ProgressEvent(
                    job_id=job_id,
                    message=msg,
                    percent=95.0,
                    payload={
                        "action": repair_action,
                        "browser": browser,
                        "method": method,
                        "dry_run": True,
                    },
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    f"Installing {browser} ({method.upper()}) "
                    "(enter administrator password if prompted; may take 1-3 minutes)..."
                ),
                percent=None,
            )
            if self._daemon_client is not None:
                response = await self._daemon_client.run_system_repair(
                    repair_action, dry_run=False, token=cancel_token
                )
            else:
                async with PrivilegedDaemonClient() as client:
                    response = await client.run_system_repair(
                        repair_action, dry_run=False, token=cancel_token
                    )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={
                    "action": repair_action,
                    "browser": browser,
                    "method": method,
                    "ok": response.ok,
                    "dry_run": False,
                    "details": response.details,
                },
            )

        return self.engine.run_job(
            action="sources.install_browser",
            target=f"{browser}:{method}",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def install_office_fonts_job(
        self,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Install open-source metric-compatible Office fonts (Calibri/Cambria/Arial/Times) via daemon."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                msg = (
                    "Dry run: would install open-source Office-compatible fonts "
                    "(fonts-crosextra-carlito, fonts-crosextra-caladea, fonts-liberation2). "
                    "Desktop UI fonts remain untouched."
                )
                yield ProgressEvent(
                    job_id=job_id,
                    message=msg,
                    percent=95.0,
                    payload={
                        "action": "install-office-fonts",
                        "packages": list(OFFICE_FONT_PACKAGES),
                        "dry_run": True,
                        "ok": True,
                    },
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message="Installing Office-compatible fonts via PolicyKit daemon...",
                percent=None,
            )
            if self._daemon_client is not None:
                response = await self._daemon_client.run_system_repair(
                    "install-office-fonts", dry_run=False, token=cancel_token
                )
            else:
                async with PrivilegedDaemonClient() as client:
                    response = await client.run_system_repair(
                        "install-office-fonts", dry_run=False, token=cancel_token
                    )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={
                    "action": "install-office-fonts",
                    "packages": list(OFFICE_FONT_PACKAGES),
                    "ok": response.ok,
                    "dry_run": False,
                    "details": response.details,
                },
            )

        return self.engine.run_job(
            action="sources.install_office_fonts",
            target="office-fonts",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )


__all__ = [
    "BROWSER_INSTALL_ACTIONS",
    "FIREFOX_HUNSPELL_MOUNT",
    "FLATHUB_REPO_URL",
    "NOSNAP_PREF_PATH",
    "OFFICE_FONT_PACKAGES",
    "FlatpakSetupStatus",
    "PackageSourceError",
    "PackageSourceManager",
    "PackageSourceValidationError",
    "PackageSourcesStatus",
    "SnapRemovalPreflight",
    "render_nosnap_pref",
    "sort_snaps_for_removal",
]
