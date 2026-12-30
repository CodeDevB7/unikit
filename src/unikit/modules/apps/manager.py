"""Unified Application Manager and Trash-first Safe Deep-Clean module (Task 2.2)."""

from __future__ import annotations

import asyncio
import importlib.resources
import json
import platform
import re
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner, sanitize_preview
from unikit.backends.appimage import AppImageBackend, AppImageInstallResult
from unikit.backends.apt import (
    AptBackend,
    AptBackendError,
    AptUnavailableError,
    AptValidationError,
)
from unikit.backends.autostart import AutostartBackend, StartupAppEntry
from unikit.backends.base import InstalledApp
from unikit.backends.flatpak import FlatpakBackend, FlatpakUnavailableError
from unikit.backends.snap import SnapBackend, SnapUnavailableError
from unikit.core.dbus_client import DaemonResponse, PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import CancellationToken, ProgressEvent
from unikit.daemon.handlers import PROTECTED_SYSTEM_PACKAGES

VALID_SOURCES: frozenset[str] = frozenset({"apt", "flatpak", "snap", "appimage"})
VALID_SORT_FIELDS: frozenset[str] = frozenset({"name", "size", "source"})

_SYSTEM_APT_PREFIX_RE = re.compile(
    r"^(?:lib|gir1\.2-|gjs|gtk-|adwaita-|yaru-|python3?-|perl-|ruby-|node-|gcc-|g\+\+-|cpp-|clang-|"
    r"linux-|grub-|shim-|initramfs-|systemd|dbus|udev|dpkg|apt|base-|coreutils|util-linux|"
    r"fonts-|xserver-|x11-|xorg|mesa-|vulkan-|nvidia-driver-|nvidia-kernel-|nvidia-dkms-|"
    r"gnome-shell-|gnome-settings-|gnome-session-|gnome-control-|mutter|gdm3|ubuntu-|network-manager|"
    r"polkit|policykit|tracker-|evolution-data-server|nautilus-data|"
    r"intel-media-|i965-|va-driver|gstreamer|pipewire|wireplumber|pulseaudio|alsa-|"
    r"wpasupplicant|bluez|cups|avahi|chrony|bubblewrap|apparmor|ufw|openssh-|openssl|"
    r"ca-certificates|tzdata|locales|manpages|language-pack-|hunspell-|hyphen-|mythes-|"
    r"wamerican|wbritish|dictionaries-|iso-codes|shared-mime-info|media-types|"
    r"desktop-file-utils|xdg-|hicolor-|icon-theme)"
)
_SYSTEM_APT_SUFFIX_RE = re.compile(
    r"(?:-dev|-common|-data|-bin|-core|-base|-doc|-l10n|-dbg|-dbgsym|-modules|-plugins|-libs|-headers)$"
)
_SYSTEM_APT_EXACT: frozenset[str] = PROTECTED_SYSTEM_PACKAGES | frozenset(
    {
        "acpid",
        "bzip2",
        "cracklib-runtime",
        "dash",
        "diffutils",
        "dmeventd",
        "dosfstools",
        "e2fsprogs",
        "efibootmgr",
        "findutils",
        "gdisk",
        "grep",
        "gzip",
        "hostname",
        "jfsutils",
        "keyutils",
        "lvm2",
        "openoffice.org-hyphenation",
        "passwd",
        "rsync",
        "sed",
        "tar",
        "ucf",
        "xz-utils",
    }
)


def is_system_or_library_package(pkg_id: str) -> bool:
    """Return True if an APT package ID is a low-level library or core OS plumbing package."""
    base = pkg_id.split(":", 1)[0].strip().lower()
    if not base:
        return False
    if base in _SYSTEM_APT_EXACT:
        return True
    return bool(_SYSTEM_APT_PREFIX_RE.match(base) or _SYSTEM_APT_SUFFIX_RE.search(base))

_APP_ID_ALIASES: dict[str, str] = {
    "org.mozilla.firefox": "firefox",
    "firefox-esr": "firefox",
    "google-chrome-stable": "google-chrome",
    "google-chrome-beta": "google-chrome",
    "google-chrome-unstable": "google-chrome",
    "com.google.chrome": "google-chrome",
    "chromium-browser": "chromium",
    "org.chromium.chromium": "chromium",
    "brave-browser": "brave",
    "brave-browser-beta": "brave",
    "brave-browser-nightly": "brave",
    "com.brave.browser": "brave",
    "org.videolan.vlc": "vlc",
    "org.gimp.gimp": "gimp",
    "com.visualstudio.code": "code",
    "code-insiders": "code",
    "com.obsproject.studio": "obs-studio",
    "net.lutris.lutris": "lutris",
    "com.discordapp.discord": "discord",
}


class AppManagerError(RuntimeError):
    """Base exception for Unified Application Manager errors."""


class AppLeftoverNotFoundError(AppManagerError, KeyError):
    """Raised when an application has no curated Safe Deep-Clean mapping."""

    def __str__(self) -> str:
        return str(self.args[0]) if self.args else ""


class AppValidationError(AppManagerError, ValueError):
    """Raised when a filter, app ID, or deep-clean path fails validation."""


@dataclass(frozen=True, slots=True)
class AppLeftoverRule:
    """Curated mapping of user-space leftover paths for Safe Deep-Clean."""

    app_key: str
    display_name: str
    paths: tuple[str, ...]
    warning: str


@dataclass(frozen=True, slots=True)
class AppFilter:
    """Filter and sort criteria for unified application listing."""

    query: str = ""
    sources: frozenset[str] | None = None
    sort_by: str = "name"
    descending: bool = False
    hide_system_libraries: bool = False


@dataclass(frozen=True, slots=True)
class LeftoverItem:
    """Single user-space leftover file or directory resolved under HOME."""

    path: Path
    size_bytes: int
    exists: bool


@dataclass(frozen=True, slots=True)
class DeepCleanPreview:
    """Checklist preview before moving application leftover data to Trash."""

    app_key: str
    display_name: str
    warning: str
    items: tuple[LeftoverItem, ...]
    total_bytes: int
    trash_first: bool = True


@dataclass(frozen=True, slots=True)
class UninstallPreview:
    """Unified pre-uninstall preview across APT, Flatpak, Snap, and AppImage."""

    source: str
    app_id: str
    display_name: str
    items_to_remove: tuple[str, ...]
    freed_bytes: int
    purge: bool
    requires_admin: bool
    trash_first: bool = False
    warnings: tuple[str, ...] = ()
    blocked_packages: tuple[str, ...] = ()


def _check_cancelled(token: CancellationToken | None, operation: str) -> None:
    if token is not None and token.is_cancelled:
        raise asyncio.CancelledError(f"Application manager {operation} cancelled by user.")


def load_app_leftovers(leftovers_path: Path | None = None) -> dict[str, AppLeftoverRule]:
    """Load and validate the curated `app_leftovers.json` mapping."""
    if leftovers_path is not None:
        raw_text = leftovers_path.read_text(encoding="utf-8")
    else:
        data_file = importlib.resources.files("unikit.data").joinpath("app_leftovers.json")
        raw_text = data_file.read_text(encoding="utf-8")

    payload = json.loads(raw_text)
    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise AppValidationError("Unsupported app_leftovers.json schema version.")

    raw_apps = payload.get("apps")
    if not isinstance(raw_apps, dict):
        raise AppValidationError("Invalid 'apps' section in app_leftovers.json.")

    rules: dict[str, AppLeftoverRule] = {}
    for app_key, entry in raw_apps.items():
        if not isinstance(app_key, str) or not isinstance(entry, dict):
            continue
        raw_paths = entry.get("paths", [])
        if not isinstance(raw_paths, list):
            continue
        rules[app_key] = AppLeftoverRule(
            app_key=app_key,
            display_name=str(entry.get("display_name", app_key)),
            paths=tuple(str(p) for p in raw_paths if isinstance(p, str)),
            warning=str(entry.get("warning", "Removes local application settings and data.")),
        )
    return rules


def _normalize_app_key(app_id: str) -> str:
    lowered = app_id.strip().lower()
    if lowered in _APP_ID_ALIASES:
        return _APP_ID_ALIASES[lowered]
    return lowered


def _expand_under_home(raw_pattern: str, home_dir: Path) -> Path:
    if not raw_pattern.startswith("~/"):
        raise AppValidationError(
            f"Curated leftover path must start with '~/': {sanitize_preview(raw_pattern)!r}"
        )
    if "\x00" in raw_pattern:
        raise AppValidationError("Curated leftover path must not contain null bytes.")

    home_root = home_dir.resolve()
    candidate = (home_root / raw_pattern[2:]).resolve()
    if candidate == home_root or not candidate.is_relative_to(home_root):
        raise AppValidationError(
            f"Curated leftover path escapes home directory: {sanitize_preview(raw_pattern)!r}"
        )
    return candidate


def _compute_path_size(path: Path, token: CancellationToken | None) -> int:
    _check_cancelled(token, "size calculation")
    if not path.exists() or path.is_symlink():
        return 0
    if path.is_file():
        try:
            return max(0, path.stat().st_size)
        except OSError:
            return 0
    if not path.is_dir():
        return 0

    total = 0
    stack: list[Path] = [path]
    while stack:
        _check_cancelled(token, "size calculation")
        current = stack.pop()
        try:
            entries = list(current.iterdir())
        except OSError:
            continue
        for entry in entries:
            _check_cancelled(token, "size calculation")
            try:
                if entry.is_symlink():
                    continue
                if entry.is_file():
                    total += max(0, entry.stat().st_size)
                elif entry.is_dir():
                    stack.append(entry)
            except OSError:
                continue
    return total


class AppManager:
    """Aggregates APT, Flatpak, Snap, and AppImage apps and performs Trash-first deep-clean."""

    def __init__(
        self,
        *,
        engine: UniKitEngine | None = None,
        apt: AptBackend | None = None,
        flatpak: FlatpakBackend | None = None,
        snap: SnapBackend | None = None,
        appimage: AppImageBackend | None = None,
        autostart: AutostartBackend | None = None,
        daemon_client: PrivilegedDaemonClient | None = None,
        runner: CommandRunner | None = None,
        home_dir: Path | None = None,
        leftovers_path: Path | None = None,
        gio_binary: str = "gio",
    ) -> None:
        self.engine = engine or UniKitEngine()
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._apt = apt or AptBackend()
        self._flatpak = flatpak or FlatpakBackend(runner=self._runner)
        self._snap = snap or SnapBackend(runner=self._runner)
        self._appimage = appimage or AppImageBackend(runner=self._runner)
        self._autostart = autostart or AutostartBackend(runner=self._runner, desktop_env="GNOME")
        self._daemon_client = daemon_client
        self._home_dir = home_dir or Path.home()
        self._leftovers_path = leftovers_path
        self._gio_binary = gio_binary

    async def _query_backend(
        self,
        source: str,
        *,
        manually_installed_only: bool,
        token: CancellationToken | None,
    ) -> list[InstalledApp]:
        _check_cancelled(token, f"{source} listing")
        try:
            if source == "apt":
                if not await self._apt.is_available():
                    return []
                return await self._apt.list_installed(
                    manually_installed_only=manually_installed_only,
                    token=token,
                )
            if source == "flatpak":
                if not await self._flatpak.is_available():
                    return []
                return await self._flatpak.list_installed(token=token)
            if source == "snap":
                if not await self._snap.is_available():
                    return []
                return await self._snap.list_installed(token=token)
            if source == "appimage":
                if not await self._appimage.is_available():
                    return []
                return await self._appimage.list_installed(token=token)
        except (AptUnavailableError, FlatpakUnavailableError, SnapUnavailableError):
            return []
        return []

    async def list_apps(
        self,
        *,
        app_filter: AppFilter | None = None,
        manually_installed_only: bool = False,
        token: CancellationToken | None = None,
    ) -> list[InstalledApp]:
        """Aggregate installed apps across APT, Flatpak, Snap, and AppImage concurrently."""
        _check_cancelled(token, "listing")
        flt = app_filter or AppFilter()

        if flt.sort_by not in VALID_SORT_FIELDS:
            allowed = ", ".join(sorted(VALID_SORT_FIELDS))
            raise AppValidationError(
                f"Invalid sort field {sanitize_preview(flt.sort_by)!r}. Expected one of: {allowed}."
            )

        selected_sources = VALID_SOURCES if flt.sources is None else flt.sources
        invalid_sources = sorted(selected_sources - VALID_SOURCES)
        if invalid_sources:
            raise AppValidationError(
                f"Unsupported application source(s): {', '.join(invalid_sources)}."
            )

        ordered_sources = sorted(selected_sources)
        batches = await asyncio.gather(
            *(
                self._query_backend(
                    src,
                    manually_installed_only=manually_installed_only,
                    token=token,
                )
                for src in ordered_sources
            )
        )
        apps = [app for batch in batches for app in batch]

        if flt.hide_system_libraries:
            apps = [
                app
                for app in apps
                if app.source != "apt" or not is_system_or_library_package(app.id)
            ]

        query = flt.query.strip().lower()
        if query:
            apps = [
                app
                for app in apps
                if query in app.id.lower()
                or query in app.name.lower()
                or query in app.summary.lower()
            ]

        if flt.sort_by == "size":
            apps.sort(key=lambda app: (app.size_bytes, app.name.lower()), reverse=flt.descending)
        elif flt.sort_by == "source":
            apps.sort(key=lambda app: (app.source, app.name.lower()), reverse=flt.descending)
        else:
            apps.sort(key=lambda app: (app.name.lower(), app.id.lower()), reverse=flt.descending)
        return apps

    def _preview_deep_clean_sync(
        self,
        app_id: str,
        token: CancellationToken | None,
    ) -> DeepCleanPreview:
        _check_cancelled(token, "deep-clean preview")
        rules = load_app_leftovers(self._leftovers_path)
        key = _normalize_app_key(app_id)
        rule = rules.get(key)
        if rule is None:
            supported = ", ".join(
                sorted(entry.display_name for entry in rules.values())
            )
            raise AppLeftoverNotFoundError(
                f"No curated Safe Deep-Clean profile exists for '{sanitize_preview(app_id)}'.\n\n"
                "Safe Deep-Clean only cleans user-data folders for curated desktop apps "
                f"({supported}) so system packages are never touched. "
                "To remove the application itself, use 'Uninstall...'."
            )

        items: list[LeftoverItem] = []
        total_bytes = 0
        for raw_pattern in rule.paths:
            _check_cancelled(token, "deep-clean preview")
            resolved = _expand_under_home(raw_pattern, self._home_dir)
            exists = resolved.exists() and not resolved.is_symlink()
            size_bytes = _compute_path_size(resolved, token) if exists else 0
            total_bytes += size_bytes
            items.append(LeftoverItem(path=resolved, size_bytes=size_bytes, exists=exists))

        return DeepCleanPreview(
            app_key=rule.app_key,
            display_name=rule.display_name,
            warning=rule.warning,
            items=tuple(items),
            total_bytes=total_bytes,
            trash_first=True,
        )

    async def preview_deep_clean(
        self,
        app_id: str,
        *,
        token: CancellationToken | None = None,
    ) -> DeepCleanPreview:
        """Preview curated leftover files, total size, and impact warning before Trash cleanup."""
        if not isinstance(app_id, str) or not app_id.strip():
            raise AppValidationError("Application ID must be a non-empty string.")
        _check_cancelled(token, "deep-clean preview")
        return await asyncio.to_thread(self._preview_deep_clean_sync, app_id, token)

    def execute_deep_clean_job(
        self,
        app_id: str,
        *,
        selected_paths: Sequence[Path] | None = None,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Move selected curated leftover items to Trash through UniKitEngine and AuditLogger."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            preview = await self.preview_deep_clean(app_id, token=cancel_token)
            existing_items = [item for item in preview.items if item.exists]
            existing_by_path = {item.path: item for item in existing_items}

            if selected_paths is None:
                chosen = existing_items
            else:
                chosen = []
                seen: set[Path] = set()
                for raw_path in selected_paths:
                    resolved = Path(raw_path).resolve()
                    if resolved not in existing_by_path:
                        raise AppValidationError(
                            f"Path is not in the curated deep-clean preview: "
                            f"{sanitize_preview(str(raw_path))!r}"
                        )
                    if resolved not in seen:
                        seen.add(resolved)
                        chosen.append(existing_by_path[resolved])

            total_bytes = sum(item.size_bytes for item in chosen)
            if effective_dry_run:
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        f"Dry run: previewed {len(chosen)} leftover item(s) for "
                        f"{preview.display_name} to move to Trash."
                    ),
                    percent=90.0,
                    payload={
                        "app_key": preview.app_key,
                        "display_name": preview.display_name,
                        "warning": preview.warning,
                        "paths": [str(item.path) for item in chosen],
                        "freed_bytes": total_bytes,
                        "dry_run": True,
                        "trash_first": True,
                    },
                )
                return

            if chosen and self._runner.which(self._gio_binary) is None:
                raise AppManagerError(
                    "The 'gio' command is required to move leftover files safely to Trash."
                )

            trashed_paths: list[str] = []
            count = len(chosen)
            for idx, item in enumerate(chosen, start=1):
                _check_cancelled(cancel_token, "deep-clean")
                result = await self._runner.run(
                    [self._gio_binary, "trash", "--", str(item.path)],
                    token=cancel_token,
                )
                if result.returncode != 0:
                    detail = result.stderr.strip() or f"exit code {result.returncode}"
                    raise AppManagerError(
                        f"Failed to move '{item.path.name}' to Trash: {detail}"
                    )
                trashed_paths.append(str(item.path))
                percent = round((idx / count) * 90.0, 1) if count else 90.0
                yield ProgressEvent(
                    job_id=job_id,
                    message=f"Moved '{item.path.name}' to Trash.",
                    percent=percent,
                    payload={"path": str(item.path)},
                )

            yield ProgressEvent(
                job_id=job_id,
                message=f"Deep-clean moved {len(trashed_paths)} item(s) to Trash.",
                percent=95.0,
                payload={
                    "app_key": preview.app_key,
                    "display_name": preview.display_name,
                    "trashed_paths": trashed_paths,
                    "freed_bytes": total_bytes,
                    "dry_run": False,
                    "trash_first": True,
                },
            )

        return self.engine.run_job(
            action="apps.deep_clean",
            target=app_id,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    async def preview_uninstall(
        self,
        source: str,
        app_id: str,
        *,
        purge: bool = False,
        token: CancellationToken | None = None,
    ) -> UninstallPreview:
        """Build a unified, read-only uninstall preview with essential-package safeguards."""
        if source not in VALID_SOURCES:
            allowed = ", ".join(sorted(VALID_SOURCES))
            raise AppValidationError(
                f"Unsupported application source {sanitize_preview(source)!r}. "
                f"Expected one of: {allowed}."
            )
        if not isinstance(app_id, str) or not app_id.strip():
            raise AppValidationError("Application ID must be a non-empty string.")
        _check_cancelled(token, "uninstall preview")

        if source == "apt":
            base_pkg = app_id.split(":", 1)[0].strip()
            protected = set(PROTECTED_SYSTEM_PACKAGES) | {"unikit"}
            release = platform.release().strip()
            if release:
                protected.add(f"linux-image-{release}")

            if base_pkg in protected:
                return UninstallPreview(
                    source="apt",
                    app_id=app_id,
                    display_name=app_id,
                    items_to_remove=(app_id,),
                    freed_bytes=0,
                    purge=purge,
                    requires_admin=True,
                    trash_first=False,
                    warnings=(
                        (
                            f"Blocked: '{base_pkg}' is a protected core Ubuntu/Linux system "
                            "package and cannot be uninstalled."
                        ),
                    ),
                    blocked_packages=(base_pkg,),
                )

            try:
                plan = await self._apt.plan_removal([app_id], purge=purge, token=token)
            except AptValidationError:
                raise
            except AptBackendError as exc:
                err_lower = str(exc).lower()
                if any(
                    marker in err_lower
                    for marker in (
                        "pkgproblemresolver",
                        "essential",
                        "protected",
                        "held packages",
                    )
                ):
                    return UninstallPreview(
                        source="apt",
                        app_id=app_id,
                        display_name=app_id,
                        items_to_remove=(app_id,),
                        freed_bytes=0,
                        purge=purge,
                        requires_admin=True,
                        trash_first=False,
                        warnings=(
                            (
                                f"Blocked: cannot uninstall '{app_id}' because essential "
                                "Ubuntu/Linux system packages depend on it. Removing it would "
                                "break the operating system."
                            ),
                        ),
                        blocked_packages=(base_pkg,),
                    )
                raise

            blocked = tuple(
                sorted(
                    {
                        pkg.split(":", 1)[0]
                        for pkg in plan.packages_to_remove
                        if pkg.split(":", 1)[0] in protected
                    }
                )
            )
            warnings = list(plan.warnings)
            if len(plan.packages_to_remove) > 1 and not any(
                "dependent package" in w.lower() for w in warnings
            ):
                warnings.append(
                    f"Removing '{app_id}' will also remove {len(plan.packages_to_remove) - 1} "
                    "dependent package(s). Review the list carefully before proceeding."
                )
            if blocked:
                warnings.insert(
                    0,
                    "Blocked: removing this package would remove protected Ubuntu/system "
                    f"package(s): {', '.join(blocked)}.",
                )
            return UninstallPreview(
                source="apt",
                app_id=app_id,
                display_name=app_id,
                items_to_remove=plan.packages_to_remove,
                freed_bytes=plan.freed_bytes,
                purge=purge,
                requires_admin=True,
                trash_first=False,
                warnings=tuple(warnings),
                blocked_packages=blocked,
            )

        if source == "flatpak":
            plan = await self._flatpak.plan_removal(app_id, delete_data=purge, token=token)
            return UninstallPreview(
                source="flatpak",
                app_id=plan.app_id,
                display_name=plan.name,
                items_to_remove=(plan.app_id,),
                freed_bytes=plan.size_bytes,
                purge=purge,
                requires_admin=(plan.installation == "system"),
                trash_first=False,
                warnings=plan.warnings,
            )

        if source == "snap":
            plan = await self._snap.plan_removal(app_id, purge=purge, token=token)
            items = (
                tuple(f"{plan.snap_name} (rev {rev})" for rev in plan.revisions_to_remove)
                or (plan.snap_name,)
            )
            return UninstallPreview(
                source="snap",
                app_id=plan.snap_name,
                display_name=plan.snap_name,
                items_to_remove=items,
                freed_bytes=plan.freed_bytes,
                purge=purge,
                requires_admin=True,
                trash_first=False,
                warnings=plan.warnings,
            )

        plan = await self._appimage.plan_removal(app_id, token=token)
        return UninstallPreview(
            source="appimage",
            app_id=plan.app_id,
            display_name=plan.name,
            items_to_remove=tuple(str(p) for p in plan.paths_to_trash),
            freed_bytes=plan.freed_bytes,
            purge=False,
            requires_admin=False,
            trash_first=True,
            warnings=plan.warnings,
        )

    def uninstall_app_job(
        self,
        source: str,
        app_id: str,
        *,
        purge: bool = False,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Preview or uninstall an APT, Flatpak, Snap, or AppImage app through UniKitEngine."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            preview = await self.preview_uninstall(
                source, app_id, purge=purge, token=cancel_token
            )
            if preview.blocked_packages:
                raise AppValidationError(
                    "Refused to uninstall protected Ubuntu/system package(s): "
                    f"{', '.join(preview.blocked_packages)}."
                )

            base_payload = {
                "source": preview.source,
                "app_id": preview.app_id,
                "display_name": preview.display_name,
                "items_to_remove": list(preview.items_to_remove),
                "freed_bytes": preview.freed_bytes,
                "purge": preview.purge,
                "trash_first": preview.trash_first,
                "warnings": list(preview.warnings),
            }
            if effective_dry_run:
                action_word = "move to Trash" if preview.trash_first else "uninstall"
                yield ProgressEvent(
                    job_id=job_id,
                    message=(
                        f"Dry run: would {action_word} {preview.display_name} "
                        f"({preview.source.upper()}, {len(preview.items_to_remove)} item(s))."
                    ),
                    percent=95.0,
                    payload={**base_payload, "ok": True, "dry_run": True},
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message=(
                    f"Uninstalling {preview.display_name} ({preview.source.upper()})..."
                    if not preview.requires_admin
                    else (
                        f"Uninstalling {preview.display_name} ({preview.source.upper()}) "
                        "(enter administrator password if prompted)..."
                    )
                ),
                percent=None,
            )

            if source == "apt":
                outcome = await self._apt.uninstall(
                    [app_id], purge=purge, dry_run=False, token=cancel_token
                )
                ok = outcome.ok if isinstance(outcome, DaemonResponse) else True
                msg = (
                    outcome.message
                    if isinstance(outcome, DaemonResponse)
                    else f"Uninstalled APT package '{app_id}'."
                )
                details = outcome.details if isinstance(outcome, DaemonResponse) else {}
                yield ProgressEvent(
                    job_id=job_id,
                    message=msg,
                    percent=95.0,
                    payload={**base_payload, "ok": ok, "dry_run": False, "details": details},
                )
                return

            if source == "snap":
                outcome = await self._snap.uninstall(
                    app_id, purge=purge, dry_run=False, token=cancel_token
                )
                ok = outcome.ok if isinstance(outcome, DaemonResponse) else True
                msg = (
                    outcome.message
                    if isinstance(outcome, DaemonResponse)
                    else f"Uninstalled Snap '{app_id}'."
                )
                details = outcome.details if isinstance(outcome, DaemonResponse) else {}
                yield ProgressEvent(
                    job_id=job_id,
                    message=msg,
                    percent=95.0,
                    payload={**base_payload, "ok": ok, "dry_run": False, "details": details},
                )
                return

            if source == "flatpak":
                await self._flatpak.uninstall(
                    app_id, delete_data=purge, dry_run=False, token=cancel_token
                )
                yield ProgressEvent(
                    job_id=job_id,
                    message=f"Uninstalled Flatpak application '{preview.display_name}'.",
                    percent=95.0,
                    payload={**base_payload, "ok": True, "dry_run": False},
                )
                return

            await self._appimage.uninstall(app_id, dry_run=False, token=cancel_token)
            yield ProgressEvent(
                job_id=job_id,
                message=(
                    f"Moved AppImage '{preview.display_name}' and its desktop entry to Trash."
                ),
                percent=95.0,
                payload={**base_payload, "ok": True, "dry_run": False},
            )

        return self.engine.run_job(
            action="apps.uninstall",
            target=f"{source}:{app_id}",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    async def is_appimage_fuse2_installed(
        self, *, token: CancellationToken | None = None
    ) -> bool:
        """Return True if libfuse2t64/libfuse2 runtime is installed for AppImages."""
        return await self._appimage.is_fuse2_installed(token=token)

    def register_appimage_job(
        self,
        source_path: Path,
        *,
        display_name: str | None = None,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Copy an .AppImage into ~/Applications and create an Application Menu .desktop entry."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            res: AppImageInstallResult = await self._appimage.register_appimage(
                source_path,
                display_name=display_name,
                dry_run=effective_dry_run,
                token=cancel_token,
            )
            yield ProgressEvent(
                job_id=job_id,
                message=res.message,
                percent=95.0,
                payload={
                    "ok": True,
                    "dry_run": res.dry_run,
                    "app_id": res.app_id,
                    "name": res.name,
                    "installed_path": str(res.installed_path),
                    "desktop_path": str(res.desktop_path),
                    "fuse2_installed": res.fuse2_installed,
                    "message": res.message,
                },
            )

        return self.engine.run_job(
            action="apps.register_appimage",
            target=source_path.name,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    def install_appimage_fuse2_job(
        self,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Install libfuse2t64 via PolicyKit daemon (safe alongside fuse3 & GNOME)."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            if effective_dry_run:
                msg = (
                    "Dry run: would install libfuse2t64 (AppImage FUSE2 runtime library; "
                    "zero conflict with fuse3 or Ubuntu GNOME)."
                )
                yield ProgressEvent(
                    job_id=job_id,
                    message=msg,
                    percent=95.0,
                    payload={"ok": True, "dry_run": True, "action": "install-appimage-fuse2"},
                )
                return

            yield ProgressEvent(
                job_id=job_id,
                message="Installing libfuse2t64 via PolicyKit daemon...",
                percent=None,
            )
            if self._daemon_client is not None:
                response = await self._daemon_client.run_system_repair(
                    "install-appimage-fuse2", dry_run=False, token=cancel_token
                )
            else:
                async with PrivilegedDaemonClient() as client:
                    response = await client.run_system_repair(
                        "install-appimage-fuse2", dry_run=False, token=cancel_token
                    )
            yield ProgressEvent(
                job_id=job_id,
                message=response.message,
                percent=95.0,
                payload={
                    "ok": response.ok,
                    "dry_run": False,
                    "action": "install-appimage-fuse2",
                    "message": response.message,
                },
            )

        return self.engine.run_job(
            action="apps.install_fuse2",
            target="libfuse2t64",
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )

    async def list_startup_apps(
        self,
        *,
        include_protected: bool = False,
        token: CancellationToken | None = None,
    ) -> list[StartupAppEntry]:
        """List non-essential user & system FreeDesktop autostart entries."""
        return await self._autostart.list_entries(
            include_protected=include_protected, token=token
        )

    def set_startup_app_enabled_job(
        self,
        desktop_id: str,
        enabled: bool,
        *,
        dry_run: bool | None = None,
        token: CancellationToken | None = None,
    ) -> AsyncIterator[ProgressEvent]:
        """Enable or disable a startup application in ~/.config/autostart/ (zero root)."""
        effective_dry_run = self.engine.config.default_dry_run if dry_run is None else dry_run

        async def worker(
            job_id: str,
            cancel_token: CancellationToken,
        ) -> AsyncIterator[ProgressEvent]:
            res = await self._autostart.set_enabled(
                desktop_id,
                enabled=enabled,
                dry_run=effective_dry_run,
                token=cancel_token,
            )
            yield ProgressEvent(
                job_id=job_id,
                message=res["message"],
                percent=95.0,
                payload=res,
            )

        return self.engine.run_job(
            action="apps.startup_enable" if enabled else "apps.startup_disable",
            target=desktop_id,
            worker=worker,
            dry_run=effective_dry_run,
            token=token,
        )
