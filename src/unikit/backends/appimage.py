"""AppImage scanner and Trash-first removal backend for ~/Applications and local .desktop files."""

from __future__ import annotations

import asyncio
import configparser
import contextlib
import hashlib
import os
import re
import shlex
import shutil
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from unikit.backends._exec import AsyncSubprocessRunner, CommandRunner, sanitize_preview
from unikit.backends.base import InstalledApp, PackageBackend
from unikit.core.config import get_xdg_paths
from unikit.core.events import CancellationToken

MAX_SCAN_DEPTH = 2
_SLUG_RE = re.compile(r"[^a-z0-9]+")
_ENV_ASSIGN_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*=.*\Z")


class AppImageBackendError(RuntimeError):
    """Base exception for AppImage backend errors."""


class AppImageValidationError(AppImageBackendError, ValueError):
    """Raised when an AppImage identifier or option fails validation."""


class AppImageNotFoundError(AppImageBackendError, KeyError):
    """Raised when a requested AppImage identifier is not found in scanned entries."""


@dataclass(frozen=True, slots=True)
class AppImageEntry:
    """Discovered AppImage executable and any associated local .desktop launchers."""

    id: str
    name: str
    path: Path
    size_bytes: int
    version: str = ""
    summary: str = ""
    desktop_files: tuple[Path, ...] = ()

    def to_installed_app(self) -> InstalledApp:
        """Convert this AppImage entry into the unified InstalledApp representation."""
        return InstalledApp(
            id=self.id,
            name=self.name,
            source="appimage",
            version=self.version or "unknown",
            size_bytes=self.size_bytes,
            summary=self.summary or str(self.path),
        )


@dataclass(frozen=True, slots=True)
class AppImageRemovalPlan:
    """Dry-run or completed Trash-first removal plan for an AppImage application."""

    app_id: str
    name: str
    paths_to_trash: tuple[Path, ...]
    freed_bytes: int
    trash_first: bool = True
    warnings: tuple[str, ...] = ()
    dry_run: bool = True


@dataclass(frozen=True, slots=True)
class AppImageInstallResult:
    """Result of registering a local .AppImage into ~/Applications and Application Menu."""

    app_id: str
    name: str
    source_path: Path
    installed_path: Path
    desktop_path: Path
    fuse2_installed: bool
    dry_run: bool
    message: str


def _check_cancelled(token: CancellationToken | None, operation: str) -> None:
    if token is not None and token.is_cancelled:
        raise asyncio.CancelledError(f"AppImage {operation} cancelled by user.")


def _slugify_stem(name: str) -> str:
    cleaned = _SLUG_RE.sub("-", name.lower()).strip("-")
    return cleaned or "appimage"


def _stat_file_size(path: Path) -> int:
    try:
        return max(0, path.stat().st_size)
    except OSError:
        return 0


def _extract_appimage_from_exec(exec_value: str) -> Path | None:
    """Extract an existing local .AppImage path from a .desktop Exec= line."""
    if not exec_value:
        return None
    try:
        tokens = shlex.split(exec_value)
    except ValueError:
        return None

    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in {"env", "/usr/bin/env"} or _ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        if tok.startswith("%"):
            idx += 1
            continue
        if tok.lower().endswith(".appimage"):
            candidate = Path(tok).expanduser()
            try:
                if candidate.is_file():
                    return candidate.resolve()
            except OSError:
                return None
        return None
    return None


def _iter_appimage_files(
    root: Path,
    *,
    max_depth: int = MAX_SCAN_DEPTH,
    token: CancellationToken | None = None,
) -> list[Path]:
    """Walk `root` up to `max_depth` without following directory symlinks."""
    if not root.is_dir():
        return []
    found: list[Path] = []
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        _check_cancelled(token, "directory scan")
        current, depth = stack.pop()
        try:
            entries = list(current.iterdir())
        except OSError:
            continue
        for entry in entries:
            _check_cancelled(token, "directory scan")
            try:
                if entry.is_symlink():
                    continue
                if entry.is_file() and entry.name.lower().endswith(".appimage"):
                    found.append(entry.resolve())
                elif entry.is_dir() and depth < max_depth:
                    stack.append((entry, depth + 1))
            except OSError:
                continue
    return found


class AppImageBackend(PackageBackend):
    """Async, cancellable AppImage scanner with Trash-first removal via `gio trash`."""

    source_name = "appimage"

    def __init__(
        self,
        *,
        applications_dirs: Sequence[Path] | None = None,
        desktop_dir: Path | None = None,
        runner: CommandRunner | None = None,
        gio_binary: str = "gio",
    ) -> None:
        self._applications_dirs: tuple[Path, ...] = (
            tuple(applications_dirs)
            if applications_dirs is not None
            else (Path.home() / "Applications",)
        )
        self._desktop_dir = (
            desktop_dir
            if desktop_dir is not None
            else get_xdg_paths().data_dir.parent / "applications"
        )
        self._runner: CommandRunner = runner or AsyncSubprocessRunner()
        self._gio_binary = gio_binary

    async def is_available(self) -> bool:
        """Return True because AppImage scanning operates entirely in user-space."""
        return True

    def _scan_appimages_sync(self, token: CancellationToken | None) -> list[AppImageEntry]:
        _check_cancelled(token, "scan")
        discovered: dict[Path, dict[str, object]] = {}

        for app_dir in self._applications_dirs:
            for appimage_path in _iter_appimage_files(app_dir, token=token):
                discovered.setdefault(
                    appimage_path,
                    {
                        "name": appimage_path.stem,
                        "version": "",
                        "summary": "",
                        "desktop_files": set(),
                    },
                )

        if self._desktop_dir.is_dir():
            try:
                desktop_entries = sorted(self._desktop_dir.glob("*.desktop"))
            except OSError:
                desktop_entries = []

            for desktop_file in desktop_entries:
                _check_cancelled(token, "desktop file scan")
                parser = configparser.ConfigParser(interpolation=None, strict=False)
                try:
                    read_ok = parser.read(desktop_file, encoding="utf-8")
                except (OSError, configparser.Error, UnicodeDecodeError):
                    continue
                if not read_ok or not parser.has_section("Desktop Entry"):
                    continue

                section = parser["Desktop Entry"]
                appimage_path = _extract_appimage_from_exec(section.get("Exec", ""))
                if appimage_path is None:
                    continue

                meta = discovered.setdefault(
                    appimage_path,
                    {
                        "name": appimage_path.stem,
                        "version": "",
                        "summary": "",
                        "desktop_files": set(),
                    },
                )
                name = section.get("Name", "").strip()
                version = section.get("X-AppImage-Version", "").strip()
                comment = section.get("Comment", "").strip()
                if name:
                    meta["name"] = name
                if version:
                    meta["version"] = version
                if comment:
                    meta["summary"] = comment
                desktop_set = meta["desktop_files"]
                if isinstance(desktop_set, set):
                    desktop_set.add(desktop_file.resolve())

        base_counts: dict[str, int] = {}
        slugs: dict[Path, str] = {}
        for path in sorted(discovered):
            slug = _slugify_stem(path.stem)
            slugs[path] = slug
            base_counts[slug] = base_counts.get(slug, 0) + 1

        entries: list[AppImageEntry] = []
        for path in sorted(discovered):
            _check_cancelled(token, "scan")
            meta = discovered[path]
            slug = slugs[path]
            if base_counts[slug] > 1:
                digest = hashlib.sha256(str(path).encode("utf-8")).hexdigest()[:6]
                entry_id = f"{slug}-{digest}"
            else:
                entry_id = slug
            desktop_set = meta["desktop_files"]
            desktop_tuple = tuple(sorted(desktop_set)) if isinstance(desktop_set, set) else ()
            entries.append(
                AppImageEntry(
                    id=entry_id,
                    name=str(meta["name"]),
                    path=path,
                    size_bytes=_stat_file_size(path),
                    version=str(meta["version"]),
                    summary=str(meta["summary"]),
                    desktop_files=desktop_tuple,
                )
            )

        entries.sort(key=lambda item: item.id)
        return entries

    async def list_appimages(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> list[AppImageEntry]:
        """Scan configured directories and local .desktop entries for AppImages."""
        _check_cancelled(token, "scan")
        return await asyncio.to_thread(self._scan_appimages_sync, token)

    async def list_installed(
        self,
        *,
        token: CancellationToken | None = None,
    ) -> list[InstalledApp]:
        """List discovered AppImage applications using the unified InstalledApp schema."""
        entries = await self.list_appimages(token=token)
        return [entry.to_installed_app() for entry in entries]

    async def plan_removal(
        self,
        app_id: str,
        *,
        token: CancellationToken | None = None,
    ) -> AppImageRemovalPlan:
        """Build a Trash-first removal preview for a scanned AppImage entry."""
        if not isinstance(app_id, str) or not app_id.strip():
            raise AppImageValidationError(
                f"Invalid AppImage identifier: {sanitize_preview(app_id)!r}"
            )
        _check_cancelled(token, "removal preview")

        entries = await self.list_appimages(token=token)
        entry = next((item for item in entries if item.id == app_id), None)
        if entry is None:
            raise AppImageNotFoundError(
                f"AppImage '{sanitize_preview(app_id)}' was not found in scanned locations."
            )

        paths_to_trash = (entry.path, *entry.desktop_files)
        freed_bytes = sum(_stat_file_size(path) for path in paths_to_trash)
        warnings = (
            "Files will be moved to Trash so you can restore them from Files if needed.",
        )

        return AppImageRemovalPlan(
            app_id=entry.id,
            name=entry.name,
            paths_to_trash=paths_to_trash,
            freed_bytes=freed_bytes,
            trash_first=True,
            warnings=warnings,
            dry_run=True,
        )

    async def uninstall(
        self,
        app_id: str,
        *,
        dry_run: bool = True,
        token: CancellationToken | None = None,
    ) -> AppImageRemovalPlan:
        """Preview (dry_run=True) or move an AppImage and its .desktop files to Trash."""
        if not isinstance(dry_run, bool):
            raise AppImageValidationError("Parameter 'dry_run' must be a boolean.")

        plan = await self.plan_removal(app_id, token=token)
        if dry_run:
            return plan

        _check_cancelled(token, "removal")
        if self._runner.which(self._gio_binary) is None:
            raise AppImageBackendError(
                "The 'gio' command is required to move files safely to Trash."
            )

        for path in plan.paths_to_trash:
            _check_cancelled(token, "removal")
            result = await self._runner.run([self._gio_binary, "trash", "--", str(path)], token=token)
            if result.returncode != 0:
                detail = result.stderr.strip() or f"exit code {result.returncode}"
                raise AppImageBackendError(
                    f"Failed to move '{path.name}' to Trash: {detail}"
                )

        return AppImageRemovalPlan(
            app_id=plan.app_id,
            name=plan.name,
            paths_to_trash=plan.paths_to_trash,
            freed_bytes=plan.freed_bytes,
            trash_first=True,
            warnings=plan.warnings,
            dry_run=False,
        )

    async def is_fuse2_installed(self, *, token: CancellationToken | None = None) -> bool:
        """Return True if libfuse2t64 (Ubuntu 24.04+/26.04) or libfuse2 is installed."""
        if self._runner.which("dpkg-query") is None:
            return True
        for pkg in ("libfuse2t64", "libfuse2"):
            res = await self._runner.run(
                ["dpkg-query", "-W", "-f=${Status}", "--", pkg],
                token=token,
                timeout_seconds=10.0,
            )
            if res.returncode == 0 and "install ok installed" in res.stdout:
                return True
        return False

    async def register_appimage(
        self,
        source_path: Path,
        *,
        display_name: str | None = None,
        dry_run: bool = True,
        token: CancellationToken | None = None,
    ) -> AppImageInstallResult:
        """Copy an .AppImage into ~/Applications, chmod +x, and add an Application Menu .desktop entry.

        Operates 100% in user-space without executing the untrusted AppImage binary.
        """
        _check_cancelled(token, "registration")
        if not isinstance(source_path, Path):
            source_path = Path(str(source_path))
        if source_path.is_symlink() or not source_path.is_file():
            raise AppImageValidationError(
                f"AppImage file not found or is a symlink: {sanitize_preview(str(source_path))!r}"
            )
        if not source_path.name.lower().endswith(".appimage"):
            raise AppImageValidationError(
                f"File '{sanitize_preview(source_path.name)}' does not have a .AppImage extension."
            )

        # Verify standard ELF executable header (read strictly 4 bytes; never execute).
        def _read_magic(path: Path) -> bytes:
            with path.open("rb") as fh:
                return fh.read(4)

        header = await asyncio.to_thread(_read_magic, source_path)
        if header != b"\x7fELF":
            raise AppImageValidationError(
                f"File '{sanitize_preview(source_path.name)}' is not a valid ELF AppImage executable."
            )

        raw_name = (
            display_name.strip()
            if isinstance(display_name, str) and display_name.strip()
            else source_path.stem.replace("-", " ").replace("_", " ").strip()
        )
        safe_name = "".join(ch for ch in raw_name if ch.isprintable() and ch not in "\r\n")[:80]
        if not safe_name:
            safe_name = "AppImage Application"
        slug = _slugify_stem(source_path.stem)

        target_dir = self._applications_dirs[0]
        dest_file = target_dir / f"{slug}.AppImage"
        desktop_file = self._desktop_dir / f"unikit-appimage-{slug}.desktop"
        fuse2_ok = await self.is_fuse2_installed(token=token)
        fuse_note = (
            ""
            if fuse2_ok
            else " Note: 'libfuse2t64' is not installed (some older AppImages require it)."
        )

        if dry_run:
            return AppImageInstallResult(
                app_id=slug,
                name=safe_name,
                source_path=source_path,
                installed_path=dest_file,
                desktop_path=desktop_file,
                fuse2_installed=fuse2_ok,
                dry_run=True,
                message=(
                    f"Dry run: would copy '{source_path.name}' to '{dest_file}' (chmod +x) "
                    f"and create Application Menu entry '{desktop_file.name}'.{fuse_note}"
                ),
            )

        def _install_sync() -> None:
            target_dir.mkdir(parents=True, exist_ok=True)
            self._desktop_dir.mkdir(parents=True, exist_ok=True)
            if source_path.resolve() != dest_file.resolve():
                tmp_bin: Path | None = None
                try:
                    with tempfile.NamedTemporaryFile(
                        dir=target_dir,
                        prefix=f".{dest_file.name}.",
                        suffix=".tmp",
                        delete=False,
                    ) as tmp:
                        tmp_bin = Path(tmp.name)
                    shutil.copy2(source_path, tmp_bin)
                    os.chmod(tmp_bin, 0o755)
                    os.replace(tmp_bin, dest_file)
                except BaseException:
                    if tmp_bin is not None:
                        with contextlib.suppress(OSError):
                            tmp_bin.unlink(missing_ok=True)
                    raise
            else:
                os.chmod(dest_file, 0o755)

            quoted_exec = f'"{dest_file}"'
            desktop_content = (
                "[Desktop Entry]\n"
                "Type=Application\n"
                f"Name={safe_name}\n"
                f"Comment=AppImage integrated by UniKit ({source_path.name})\n"
                f"Exec={quoted_exec} %U\n"
                "Icon=application-x-executable\n"
                "Terminal=false\n"
                "Categories=Utility;\n"
                "X-UniKit-AppImage=true\n"
            )
            tmp_desk: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=self._desktop_dir,
                    prefix=f".{desktop_file.name}.",
                    suffix=".tmp",
                    delete=False,
                ) as tmp_d:
                    tmp_desk = Path(tmp_d.name)
                    tmp_d.write(desktop_content)
                    tmp_d.flush()
                    os.fsync(tmp_d.fileno())
                os.chmod(tmp_desk, 0o644)
                os.replace(tmp_desk, desktop_file)
            except BaseException:
                if tmp_desk is not None:
                    with contextlib.suppress(OSError):
                        tmp_desk.unlink(missing_ok=True)
                raise

        await asyncio.to_thread(_install_sync)
        if self._runner.which("update-desktop-database") is not None:
            await self._runner.run(
                ["update-desktop-database", str(self._desktop_dir)],
                token=token,
                timeout_seconds=15.0,
            )

        return AppImageInstallResult(
            app_id=slug,
            name=safe_name,
            source_path=source_path,
            installed_path=dest_file,
            desktop_path=desktop_file,
            fuse2_installed=fuse2_ok,
            dry_run=False,
            message=(
                f"Integrated '{safe_name}' into ~/Applications and Application Menu "
                f"({desktop_file.name}).{fuse_note}"
            ),
        )
