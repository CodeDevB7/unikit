"""User-space FreeDesktop Startup Applications manager (100% synced with GNOME & Ubuntu).

Reads /etc/xdg/autostart/*.desktop (strictly read-only) and ~/.config/autostart/*.desktop
per the FreeDesktop Autostart Specification. Disabling an entry sets `Hidden=true` and
`X-GNOME-Autostart-enabled=false` strictly inside ~/.config/autostart/ (zero root), and
re-enabling a system override moves it to Trash via `gio trash --`.

Essential desktop session daemons (polkit, gnome-shell, gsd-*, keyring, pipewire,
wireplumber, xdg-desktop-portal, accessibility) are protected and cannot be disabled.
"""

from __future__ import annotations

import asyncio
import configparser
import contextlib
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner, sanitize_preview
from unikit.core.events import CancellationToken

DESKTOP_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._@-]{0,127}\.desktop\Z")

# Core desktop/session/security/audio daemons that must NEVER be disabled by Startup Manager.
PROTECTED_AUTOSTART_PREFIXES: tuple[str, ...] = (
    "at-spi-",
    "baloo_",
    "fcitx",
    "geoclue-",
    "gmenudbusmenuproxy",
    "gnome-initial-setup-",
    "gnome-keyring-",
    "gnome-shell",
    "gpg-agent",
    "gsd-",
    "ibus",
    "im-launch",
    "kaccess",
    "kded",
    "kglobalacceld",
    "klipper",
    "krunner",
    "kwallet",
    "kwin",
    "nm-applet",
    "orca-",
    "org.freedesktop.portal",
    "org.gnome.settingsdaemon",
    "org.gnome.shell",
    "org.kde.",
    "pam_kwallet",
    "pipewire",
    "plasma",
    "polkit",
    "powerdevil",
    "pulseaudio",
    "snap-userd",
    "spice-vdagent",
    "ssh-agent",
    "user-dirs-update",
    "vboxclient",
    "vmware-user",
    "wireplumber",
    "xapp-sn-watcher",
    "xdg-desktop-portal",
    "xdg-user-dirs",
    "xembedsniproxy",
)

MANAGED_OVERRIDE_MARKER = "# Managed by UniKit — Startup Apps override"


class AutostartError(RuntimeError):
    """Base exception for Startup Applications backend errors."""


class AutostartValidationError(AutostartError, ValueError):
    """Raised when a desktop ID is invalid or refers to a protected essential desktop daemon."""


@dataclass(frozen=True, slots=True)
class StartupAppEntry:
    """Single FreeDesktop autostart application discovered in user or system XDG dirs."""

    desktop_id: str
    name: str
    comment: str
    exec_cmd: str
    scope: str  # "user" | "system"
    enabled: bool
    protected: bool
    source_path: Path
    user_override_path: Path | None = None


def validate_autostart_id(desktop_id: Any) -> str:
    """Validate a single-segment .desktop filename strictly (no path traversal)."""
    if not isinstance(desktop_id, str) or not DESKTOP_ID_RE.match(desktop_id.strip()):
        raise AutostartValidationError(
            f"Invalid startup entry ID: {sanitize_preview(desktop_id)!r}. Expected '<name>.desktop'."
        )
    return desktop_id.strip()


def is_protected_autostart(desktop_id: str) -> bool:
    """Return True if this autostart entry is an essential desktop/session daemon."""
    low = desktop_id.lower()
    return any(low.startswith(prefix) for prefix in PROTECTED_AUTOSTART_PREFIXES)


def _parse_desktop_entry(path: Path) -> dict[str, str] | None:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str  # preserve exact FreeDesktop key case
    try:
        read_ok = parser.read(path, encoding="utf-8")
    except (OSError, configparser.Error, UnicodeDecodeError):
        return None
    if not read_ok or not parser.has_section("Desktop Entry"):
        return None
    return dict(parser["Desktop Entry"])


def _matches_desktop_env(fields: dict[str, str], desktop_env: str) -> bool:
    target = desktop_env.upper()
    only_in = fields.get("OnlyShowIn", "").strip()
    if only_in:
        allowed = {tok.strip().upper() for tok in only_in.split(";") if tok.strip()}
        if target not in allowed:
            return False
    not_in = fields.get("NotShowIn", "").strip()
    if not_in:
        blocked = {tok.strip().upper() for tok in not_in.split(";") if tok.strip()}
        if target in blocked:
            return False
    return True


def _is_entry_enabled(fields: dict[str, str]) -> bool:
    if fields.get("Hidden", "").strip().lower() == "true":
        return False
    gnome_flag = fields.get("X-GNOME-Autostart-enabled", "").strip().lower()
    return gnome_flag != "false"


def _atomic_write_text(path: Path, content: str, *, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            tmp.write(content)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                os.remove(tmp_path)
        raise


def _update_desktop_toggle_lines(raw_text: str, *, enabled: bool) -> str:
    """Update Hidden= and X-GNOME-Autostart-enabled= inside [Desktop Entry] cleanly."""
    lines = raw_text.splitlines()
    out: list[str] = []
    in_entry = False
    wrote_flags = False

    def _emit_flags() -> None:
        out.append(f"Hidden={'false' if enabled else 'true'}")
        out.append(f"X-GNOME-Autostart-enabled={'true' if enabled else 'false'}")

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if in_entry and not wrote_flags:
                _emit_flags()
                wrote_flags = True
            in_entry = stripped == "[Desktop Entry]"
            out.append(line)
            continue
        if in_entry:
            key = stripped.split("=", 1)[0].strip() if "=" in stripped else ""
            if key in {"Hidden", "X-GNOME-Autostart-enabled"}:
                continue
        out.append(line)

    if in_entry and not wrote_flags:
        _emit_flags()
    elif not wrote_flags:
        out.extend(["[Desktop Entry]", f"Hidden={'false' if enabled else 'true'}"])
    return "\n".join(out) + "\n"


class AutostartBackend:
    """User-space FreeDesktop autostart inspector and safe toggle manager."""

    def __init__(
        self,
        *,
        user_autostart_dir: Path | None = None,
        system_autostart_dir: Path = Path("/etc/xdg/autostart"),
        desktop_env: str = "GNOME",
        runner: CommandRunner | None = None,
    ) -> None:
        self._user_dir = (
            user_autostart_dir
            if user_autostart_dir is not None
            else Path.home() / ".config" / "autostart"
        )
        self._system_dir = system_autostart_dir
        self._desktop_env = desktop_env
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()

    def _scan_sync(self, *, include_protected: bool) -> list[StartupAppEntry]:
        system_map: dict[str, tuple[Path, dict[str, str]]] = {}
        if self._system_dir.is_dir():
            for path in sorted(self._system_dir.glob("*.desktop")):
                if path.is_symlink() or not path.is_file():
                    continue
                if not DESKTOP_ID_RE.match(path.name):
                    continue
                fields = _parse_desktop_entry(path)
                if fields is None:
                    continue
                if not _matches_desktop_env(fields, self._desktop_env):
                    continue
                system_map[path.name] = (path, fields)

        allowed_symlink_roots = (
            Path("/usr/share/applications"),
            Path("/usr/local/share/applications"),
            Path("/var/lib/flatpak/exports/share/applications"),
            Path("/var/lib/snapd/desktop/applications"),
            self._user_dir.parent.parent / ".local" / "share" / "applications",
            Path.home() / ".local" / "share" / "applications",
        )

        user_map: dict[str, tuple[Path, dict[str, str]]] = {}
        if self._user_dir.is_dir():
            for path in sorted(self._user_dir.glob("*.desktop")):
                if not DESKTOP_ID_RE.match(path.name):
                    continue
                if path.is_symlink():
                    try:
                        resolved = path.resolve(strict=True)
                    except OSError:
                        continue
                    if (
                        not resolved.is_file()
                        or resolved.suffix != ".desktop"
                        or not any(
                            resolved.is_relative_to(root)
                            for root in allowed_symlink_roots
                        )
                    ):
                        continue
                elif not path.is_file():
                    continue
                fields = _parse_desktop_entry(path)
                if fields is None:
                    continue
                if path.name not in system_map and not _matches_desktop_env(
                    fields, self._desktop_env
                ):
                    continue
                user_map[path.name] = (path, fields)

        entries: list[StartupAppEntry] = []
        for desktop_id in sorted(set(system_map) | set(user_map)):
            protected = is_protected_autostart(desktop_id)
            if protected and not include_protected:
                continue

            sys_pair = system_map.get(desktop_id)
            usr_pair = user_map.get(desktop_id)

            if usr_pair is not None and sys_pair is not None:
                merged = {**sys_pair[1], **usr_pair[1]}
                scope = "system"
                source_path = sys_pair[0]
                override_path: Path | None = usr_pair[0]
            elif usr_pair is not None:
                merged = usr_pair[1]
                scope = "user"
                source_path = usr_pair[0]
                override_path = usr_pair[0]
            else:
                assert sys_pair is not None
                merged = sys_pair[1]
                scope = "system"
                source_path = sys_pair[0]
                override_path = None

            name = merged.get("Name", "").strip() or desktop_id.removesuffix(".desktop")
            comment = merged.get("Comment", "").strip()
            exec_cmd = merged.get("Exec", "").strip()
            if not exec_cmd:
                continue
            entries.append(
                StartupAppEntry(
                    desktop_id=desktop_id,
                    name=name,
                    comment=comment,
                    exec_cmd=exec_cmd,
                    scope=scope,
                    enabled=_is_entry_enabled(merged),
                    protected=protected,
                    source_path=source_path,
                    user_override_path=override_path,
                )
            )

        entries.sort(key=lambda item: (item.scope != "user", item.name.lower(), item.desktop_id))
        return entries

    async def list_entries(
        self,
        *,
        include_protected: bool = False,
        token: CancellationToken | None = None,
    ) -> list[StartupAppEntry]:
        """List user and non-essential system autostart entries."""
        if token is not None and token.is_cancelled:
            raise asyncio.CancelledError("Startup apps scan cancelled by user.")
        return await asyncio.to_thread(self._scan_sync, include_protected=include_protected)

    async def _trash_file(self, path: Path, *, token: CancellationToken | None) -> None:
        if not path.exists():
            return
        gio_bin = self._runner.which("gio")
        if gio_bin is not None:
            res = await self._runner.run([gio_bin, "trash", "--", str(path)], token=token)
            if res.returncode == 0 or not path.exists():
                return
        await asyncio.to_thread(path.unlink, missing_ok=True)

    async def set_enabled(
        self,
        desktop_id: str,
        *,
        enabled: bool,
        dry_run: bool = True,
        token: CancellationToken | None = None,
    ) -> dict[str, Any]:
        """Enable or disable a non-essential startup entry strictly in ~/.config/autostart/."""
        valid_id = validate_autostart_id(desktop_id)
        if not isinstance(enabled, bool):
            raise AutostartValidationError("Parameter 'enabled' must be a boolean.")
        if is_protected_autostart(valid_id):
            raise AutostartValidationError(
                f"Blocked: '{valid_id}' is a protected desktop session service and cannot be toggled."
            )

        entries = await self.list_entries(include_protected=False, token=token)
        entry = next((item for item in entries if item.desktop_id == valid_id), None)
        if entry is None:
            raise AutostartError(f"Startup entry '{valid_id}' was not found.")

        user_file = self._user_dir / valid_id
        sys_file = self._system_dir / valid_id
        verb = "enable" if enabled else "disable"

        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "desktop_id": valid_id,
                "name": entry.name,
                "enabled": enabled,
                "target_path": str(user_file),
                "message": (
                    f"Dry run: would {verb} startup app '{entry.name}' ({valid_id}) "
                    f"via user-space autostart file '{user_file}'."
                ),
            }

        if enabled and sys_file.is_file() and user_file.is_file():
            # If user_file is a UniKit override or simply disables the system entry,
            # move it to Trash to cleanly restore the system default!
            existing_text = await asyncio.to_thread(
                user_file.read_text, encoding="utf-8", errors="replace"
            )
            if MANAGED_OVERRIDE_MARKER in existing_text or "Hidden=true" in existing_text:
                await self._trash_file(user_file, token=token)
                return {
                    "ok": True,
                    "dry_run": False,
                    "desktop_id": valid_id,
                    "name": entry.name,
                    "enabled": True,
                    "target_path": str(user_file),
                    "message": (
                        f"Re-enabled startup app '{entry.name}' (moved override to Trash; "
                        "restored system default)."
                    ),
                }

        if user_file.is_file():
            base_text = await asyncio.to_thread(
                user_file.read_text, encoding="utf-8", errors="replace"
            )
            updated_text = _update_desktop_toggle_lines(base_text, enabled=enabled)
        elif sys_file.is_file():
            base_text = await asyncio.to_thread(
                sys_file.read_text, encoding="utf-8", errors="replace"
            )
            updated_text = f"{MANAGED_OVERRIDE_MARKER}\n" + _update_desktop_toggle_lines(
                base_text, enabled=enabled
            )
        else:
            raise AutostartError(f"Source desktop file for '{valid_id}' is no longer present.")

        await asyncio.to_thread(_atomic_write_text, user_file, updated_text, mode=0o644)
        return {
            "ok": True,
            "dry_run": False,
            "desktop_id": valid_id,
            "name": entry.name,
            "enabled": enabled,
            "target_path": str(user_file),
            "message": (
                f"{'Enabled' if enabled else 'Disabled'} startup app '{entry.name}' ({valid_id}) "
                "in ~/.config/autostart/ (takes effect on next login)."
            ),
        }


__all__ = [
    "DESKTOP_ID_RE",
    "PROTECTED_AUTOSTART_PREFIXES",
    "AutostartBackend",
    "AutostartError",
    "AutostartValidationError",
    "StartupAppEntry",
    "is_protected_autostart",
    "validate_autostart_id",
]
