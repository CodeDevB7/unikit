"""Isolated unit tests for Flatpak, Snap, AppImage backends and shared runner."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Sequence
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from unikit.backends._exec import AsyncSubprocessRunner, CommandResult, parse_size_to_bytes
from unikit.backends.appimage import (
    AppImageBackend,
    AppImageBackendError,
    AppImageNotFoundError,
    AppImageRemovalPlan,
    AppImageValidationError,
)
from unikit.backends.flatpak import (
    FlatpakAppNotFoundError,
    FlatpakBackend,
    FlatpakBackendError,
    FlatpakRemovalPlan,
    FlatpakUnavailableError,
    FlatpakValidationError,
)
from unikit.backends.snap import (
    SnapBackend,
    SnapBackendError,
    SnapCleanPlan,
    SnapPackageNotFoundError,
    SnapRemovalPlan,
    SnapUnavailableError,
    SnapValidationError,
)
from unikit.core.dbus_client import DaemonResponse, PrivilegedDaemonClient
from unikit.core.events import CancellationToken


class _FakeRunner:
    """In-memory mock CommandRunner recording every argv invoked."""

    def __init__(
        self,
        *,
        binaries: set[str] | None = None,
        handler: Callable[[tuple[str, ...]], CommandResult] | None = None,
    ) -> None:
        self.binaries = binaries if binaries is not None else {"flatpak", "snap", "gio"}
        self.handler = handler
        self.calls: list[tuple[str, ...]] = []

    def which(self, binary: str) -> str | None:
        return f"/usr/bin/{binary}" if binary in self.binaries else None

    async def run(
        self,
        argv: Sequence[str],
        *,
        token: CancellationToken | None = None,
        timeout_seconds: float = 30.0,
    ) -> CommandResult:
        if token is not None and token.is_cancelled:
            raise asyncio.CancelledError("Cancelled in fake runner.")
        key = tuple(argv)
        self.calls.append(key)
        if self.handler is None:
            return CommandResult(returncode=0, stdout="", stderr="")
        return self.handler(key)


# --- A. Shared runner & size parser (_exec.py) ---


def test_parse_size_to_bytes_handles_si_iec_nbsp_and_invalid_inputs() -> None:
    assert parse_size_to_bytes("0 bytes") == 0
    assert parse_size_to_bytes("512 B") == 512
    assert parse_size_to_bytes("1,234 bytes") == 1234
    assert parse_size_to_bytes("45.3\xa0MB") == 45_300_000
    assert parse_size_to_bytes("1,5 GB") == 1_500_000_000
    assert parse_size_to_bytes("256 kB") == 256_000
    assert parse_size_to_bytes("10 MiB") == 10 * 1024 * 1024
    assert parse_size_to_bytes("2 GiB") == 2 * 1024 * 1024 * 1024
    assert parse_size_to_bytes("") == 0
    assert parse_size_to_bytes("unknown") == 0
    assert parse_size_to_bytes("12 XB") == 0


def test_async_subprocess_runner_honors_pre_cancelled_token() -> None:
    runner = AsyncSubprocessRunner()
    token = CancellationToken()
    token.cancel()

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(runner.run(["true"], token=token))


# --- B. FlatpakBackend ---


def test_flatpak_unavailable_gracefully_returns_false_and_raises_on_list() -> None:
    backend = FlatpakBackend(runner=_FakeRunner(binaries=set()))
    assert asyncio.run(backend.is_available()) is False
    with pytest.raises(FlatpakUnavailableError, match="not installed"):
        asyncio.run(backend.list_installed())


def test_flatpak_list_installed_parses_tab_columns_and_sorts() -> None:
    stdout = (
        "org.videolan.VLC\tVLC\t3.0.21\t45.3\xa0MB\tMultimedia player\tsystem\n"
        "com.obsproject.Studio\tOBS Studio\t30.2.0\t512.0\xa0MB\tStreaming & recording\tuser\n"
    )
    runner = _FakeRunner(
        handler=lambda argv: CommandResult(returncode=0, stdout=stdout, stderr="")
    )
    backend = FlatpakBackend(runner=runner)

    apps = asyncio.run(backend.list_installed())
    assert [app.id for app in apps] == ["com.obsproject.Studio", "org.videolan.VLC"]
    assert all(app.source == "flatpak" for app in apps)
    assert apps[0].size_bytes == 512_000_000
    assert apps[0].summary == "Streaming & recording"
    assert apps[1].size_bytes == 45_300_000
    assert runner.calls == [
        ("flatpak", "list", "--app", "--columns=application,name,version,size,description,installation")
    ]


def test_flatpak_unused_runtimes_uses_readonly_metadata_and_preserves_active_extensions() -> None:
    runtime_list_out = (
        "org.kde.Platform/x86_64/6.6\torg.kde.Platform\tKDE Application Platform"
        "\t6.6\t\t890.0\xa0MB\tsystem\n"
        "org.freedesktop.Platform.GL.default/x86_64/22.08"
        "\torg.freedesktop.Platform.GL.default\tMesa Old\t22.08\t23.1\t320.0\xa0MB\tuser\n"
        "org.freedesktop.Platform/x86_64/26.08\torg.freedesktop.Platform\tFreedesktop Platform"
        "\t26.08\t26.08.6\t724.5\xa0MB\tsystem\n"
        "org.freedesktop.Platform.VAAPI.Intel/x86_64/26.08"
        "\torg.freedesktop.Platform.VAAPI.Intel\tIntel VAAPI\t26.08\t\t48.0\xa0MB\tsystem\n"
        "org.gtk.Gtk3theme.Breeze/x86_64/3.22\torg.gtk.Gtk3theme.Breeze\tBreeze GTK theme"
        "\t3.22\t6.8.4\t650.2\xa0kB\tsystem\n"
        "org.gnome.Platform/x86_64/46\torg.gnome.Platform\tPinned GNOME"
        "\t46\t\t600.0\xa0MB\tsystem\n"
    )
    app_list_out = "org.localsend.localsend_app\torg.freedesktop.Platform/x86_64/26.08\tsystem\n"
    fd_meta = (
        "[Runtime]\n"
        "name = org.freedesktop.Platform\n\n"
        "[Extension org.freedesktop.Platform.VAAPI.Intel]\n"
        "directory = lib/x86_64-linux-gnu/dri/intel-vaapi-driver\n\n"
        "[Extension org.gtk.Gtk3theme]\n"
        "directory = share/runtime/share/themes\n"
        "subdirectories = true\n"
    )

    def _dispatch(argv: tuple[str, ...]) -> CommandResult:
        assert "--dry-run" not in argv
        if "--runtime" in argv:
            return CommandResult(returncode=0, stdout=runtime_list_out, stderr="")
        if "--app" in argv:
            return CommandResult(returncode=0, stdout=app_list_out, stderr="")
        if argv[1] == "pin":
            if "--system" in argv:
                return CommandResult(returncode=0, stdout="runtime/org.gnome.Platform/x86_64/46\n", stderr="")
            return CommandResult(returncode=0, stdout="No pinned patterns\n", stderr="")
        if argv[1] == "info" and argv[-1] == "org.freedesktop.Platform/x86_64/26.08":
            return CommandResult(returncode=0, stdout=fd_meta, stderr="")
        return CommandResult(returncode=0, stdout="", stderr="")

    runner = _FakeRunner(handler=_dispatch)
    backend = FlatpakBackend(runner=runner)
    runtimes = asyncio.run(backend.list_unused_runtimes())
    assert [rt.app_id for rt in runtimes] == [
        "org.kde.Platform",
        "org.freedesktop.Platform.GL.default",
    ]
    assert all(
        rt.app_id
        not in {
            "org.freedesktop.Platform",
            "org.freedesktop.Platform.VAAPI.Intel",
            "org.gtk.Gtk3theme.Breeze",
            "org.gnome.Platform",
        }
        for rt in runtimes
    )
    assert all("--dry-run" not in call for call in runner.calls)

    candidates = asyncio.run(backend.scan_unused_runtimes())
    assert candidates[0].category == "flatpak-unused-runtime"
    assert candidates[0].size_bytes == 890_000_000
    assert candidates[0].requires_admin is True
    assert candidates[1].requires_admin is False

    # No installed runtimes -> returns empty list without calling list --app.
    empty_runner = _FakeRunner(
        handler=lambda _argv: CommandResult(returncode=0, stdout="", stderr="")
    )
    empty_backend = FlatpakBackend(runner=empty_runner)
    assert asyncio.run(empty_backend.list_unused_runtimes()) == []
    assert len(empty_runner.calls) == 1


def test_flatpak_plan_removal_and_uninstall_validation_and_delete_data() -> None:
    app_list = "com.obsproject.Studio\tOBS Studio\t30.2.0\t512.0 MB\tRecorder\tuser\n"
    runner = _FakeRunner(
        handler=lambda argv: CommandResult(
            returncode=0,
            stdout=app_list if "list" in argv else "",
            stderr="",
        )
    )
    backend = FlatpakBackend(runner=runner)

    for bad_id in ("", "-flag", "org.app; rm -rf /", "org.app\n", "nodots"):
        with pytest.raises(FlatpakValidationError):
            asyncio.run(backend.plan_removal(bad_id))

    with pytest.raises(FlatpakAppNotFoundError):
        asyncio.run(backend.plan_removal("org.missing.App"))

    # dry_run=True never invokes uninstall.
    plan = asyncio.run(backend.uninstall("com.obsproject.Studio", dry_run=True))
    assert isinstance(plan, FlatpakRemovalPlan)
    assert plan.dry_run is True
    assert plan.delete_data is False
    assert all("uninstall" not in call for call in runner.calls)

    # dry_run=False without delete_data omits --delete-data.
    runner.calls.clear()
    removed = asyncio.run(
        backend.uninstall("com.obsproject.Studio", delete_data=False, dry_run=False)
    )
    assert removed.dry_run is False
    assert runner.calls[-1] == (
        "flatpak",
        "uninstall",
        "--noninteractive",
        "-y",
        "--",
        "com.obsproject.Studio",
    )

    # dry_run=False with delete_data=True adds --delete-data and warning.
    removed_with_data = asyncio.run(
        backend.uninstall("com.obsproject.Studio", delete_data=True, dry_run=False)
    )
    assert any("~/.var/app/com.obsproject.Studio" in w for w in removed_with_data.warnings)
    assert runner.calls[-1] == (
        "flatpak",
        "uninstall",
        "--noninteractive",
        "-y",
        "--delete-data",
        "--",
        "com.obsproject.Studio",
    )

    # Nonzero uninstall return code raises FlatpakBackendError.
    failing_runner = _FakeRunner(
        handler=lambda argv: CommandResult(
            returncode=0 if "list" in argv else 1,
            stdout=app_list if "list" in argv else "",
            stderr="permission denied",
        )
    )
    with pytest.raises(FlatpakBackendError, match="permission denied"):
        asyncio.run(
            FlatpakBackend(runner=failing_runner).uninstall("com.obsproject.Studio", dry_run=False)
        )


# --- C. SnapBackend ---


_SAMPLE_SNAP_LIST = (
    "Name       Version    Rev   Tracking         Publisher   Notes\n"
    "firefox    131.0-1    5012  latest/stable    mozilla**   -\n"
    "firefox    130.0-1    4990  latest/stable    mozilla**   disabled\n"
    "code       1.94.0     170   latest/stable    vscode**    classic\n"
    "code       1.93.0     168   latest/stable    vscode**    disabled,classic\n"
    "core22     20240904   1621  latest/stable    canonical** base\n"
    "nofile     1.0        12    latest/stable    dev         -"
)


def _create_snap_files(snaps_dir: Path) -> None:
    snaps_dir.mkdir(parents=True, exist_ok=True)
    (snaps_dir / "firefox_5012.snap").write_bytes(b"a" * 2000)
    (snaps_dir / "firefox_4990.snap").write_bytes(b"b" * 1800)
    (snaps_dir / "code_170.snap").write_bytes(b"c" * 1000)
    (snaps_dir / "code_168.snap").write_bytes(b"d" * 900)
    (snaps_dir / "core22_1621.snap").write_bytes(b"e" * 500)
    # Intentionally omit nofile_12.snap to verify fallback size 0.


def test_snap_unavailable_raises_clean_error() -> None:
    backend = SnapBackend(runner=_FakeRunner(binaries=set()))
    assert asyncio.run(backend.is_available()) is False
    with pytest.raises(SnapUnavailableError, match="not installed"):
        asyncio.run(backend.list_installed())


def test_snap_list_installed_and_disabled_revisions_with_file_sizes(tmp_path: Path) -> None:
    snaps_dir = tmp_path / "snaps"
    _create_snap_files(snaps_dir)
    runner = _FakeRunner(
        handler=lambda _argv: CommandResult(returncode=0, stdout=_SAMPLE_SNAP_LIST, stderr="")
    )
    backend = SnapBackend(runner=runner, snaps_dir=snaps_dir)

    apps = asyncio.run(backend.list_installed())
    assert [app.id for app in apps] == ["code", "core22", "firefox", "nofile"]
    sizes = {app.id: app.size_bytes for app in apps}
    assert sizes == {"code": 1000, "core22": 500, "firefox": 2000, "nofile": 0}
    assert all(app.source == "snap" for app in apps)

    disabled = asyncio.run(backend.list_disabled_revisions())
    assert [(rev.name, rev.revision, rev.size_bytes) for rev in disabled] == [
        ("firefox", "4990", 1800),
        ("code", "168", 900),
    ]

    candidates = asyncio.run(backend.scan_disabled_revisions())
    assert [c.id for c in candidates] == ["snap-revision:firefox:4990", "snap-revision:code:168"]
    assert all(c.category == "snap-old-revision" and c.requires_admin for c in candidates)
    assert candidates[0].path == str(snaps_dir / "firefox_4990.snap")


def test_snap_plan_removal_and_dbus_delegation(tmp_path: Path) -> None:
    snaps_dir = tmp_path / "snaps"
    _create_snap_files(snaps_dir)
    runner = _FakeRunner(
        handler=lambda _argv: CommandResult(returncode=0, stdout=_SAMPLE_SNAP_LIST, stderr="")
    )
    mock_client = AsyncMock(spec=PrivilegedDaemonClient)
    mock_client.manage_packages.return_value = DaemonResponse(
        ok=True, action="daemon.manage_packages", message="Snap removed."
    )
    mock_client.clean_system_target.return_value = DaemonResponse(
        ok=True, action="daemon.clean_system_target", message="Cleaned old revisions."
    )
    backend = SnapBackend(runner=runner, snaps_dir=snaps_dir, daemon_client=mock_client)

    for bad_name in ("", "vlc; rm -rf /", "snap\n", "-bad", "UPPER"):
        with pytest.raises(SnapValidationError):
            asyncio.run(backend.plan_removal(bad_name))

    with pytest.raises(SnapPackageNotFoundError):
        asyncio.run(backend.plan_removal("missing-snap"))

    core_plan = asyncio.run(backend.plan_removal("core22", purge=True))
    assert any("core or base" in w.lower() for w in core_plan.warnings)
    assert any("Purge mode" in w for w in core_plan.warnings)

    # Dry run never calls PrivilegedDaemonClient.
    dry_remove = asyncio.run(backend.uninstall("firefox", dry_run=True))
    assert isinstance(dry_remove, SnapRemovalPlan)
    assert dry_remove.revisions_to_remove == ("4990", "5012")
    assert dry_remove.freed_bytes == 3800
    mock_client.manage_packages.assert_not_called()

    dry_clean = asyncio.run(backend.clean_disabled_revisions(dry_run=True))
    assert isinstance(dry_clean, SnapCleanPlan)
    assert dry_clean.total_freed_bytes == 2700
    mock_client.clean_system_target.assert_not_called()

    # Non-dry-run delegates strictly to D-Bus client.
    asyncio.run(backend.uninstall("firefox", purge=False, dry_run=False))
    mock_client.manage_packages.assert_awaited_once_with(
        "remove", ("firefox",), dry_run=False, token=None
    )

    mock_client.manage_packages.reset_mock()
    asyncio.run(backend.uninstall("firefox", purge=True, dry_run=False))
    mock_client.manage_packages.assert_awaited_once_with(
        "purge", ("firefox",), dry_run=False, token=None
    )

    asyncio.run(backend.clean_disabled_revisions(dry_run=False))
    mock_client.clean_system_target.assert_awaited_once_with(
        "snap-old-revisions", dry_run=False, token=None
    )

    failing_backend = SnapBackend(
        runner=_FakeRunner(
            handler=lambda _argv: CommandResult(returncode=1, stdout="", stderr="snapd offline")
        ),
        snaps_dir=snaps_dir,
    )
    with pytest.raises(SnapBackendError, match="snapd offline"):
        asyncio.run(failing_backend.list_installed())


# --- D. AppImageBackend ---


def test_appimage_scans_applications_dir_and_desktop_files(tmp_path: Path) -> None:
    apps_dir = tmp_path / "Applications"
    nested_dir = apps_dir / "tools"
    external_dir = tmp_path / "Downloads" / "My Apps"
    desktop_dir = tmp_path / "applications"
    nested_dir.mkdir(parents=True)
    external_dir.mkdir(parents=True)
    desktop_dir.mkdir(parents=True)

    direct_img = nested_dir / "Obsidian.AppImage"
    direct_img.write_bytes(b"x" * 4096)

    external_img = external_dir / "Krita Editor.AppImage"
    external_img.write_bytes(b"y" * 8192)

    desktop_file = desktop_dir / "krita.desktop"
    desktop_file.write_text(
        "\n".join(
            [
                "[Desktop Entry]",
                "Type=Application",
                "Name=Krita Studio",
                "Comment=Digital painting app",
                "X-AppImage-Version=5.2.6",
                f'Exec="{external_img}" %U',
            ]
        ),
        encoding="utf-8",
    )

    backend = AppImageBackend(
        applications_dirs=(apps_dir,),
        desktop_dir=desktop_dir,
        runner=_FakeRunner(),
    )
    entries = asyncio.run(backend.list_appimages())
    assert len(entries) == 2
    by_id = {entry.id: entry for entry in entries}
    assert "obsidian" in by_id
    assert by_id["obsidian"].size_bytes == 4096
    assert by_id["obsidian"].desktop_files == ()

    assert "krita-editor" in by_id
    krita = by_id["krita-editor"]
    assert krita.name == "Krita Studio"
    assert krita.version == "5.2.6"
    assert krita.summary == "Digital painting app"
    assert krita.size_bytes == 8192
    assert krita.desktop_files == (desktop_file.resolve(),)

    unified = asyncio.run(backend.list_installed())
    assert all(app.source == "appimage" for app in unified)


def test_appimage_dry_run_and_trash_first_removal_via_gio(tmp_path: Path) -> None:
    apps_dir = tmp_path / "Applications"
    desktop_dir = tmp_path / "applications"
    apps_dir.mkdir()
    desktop_dir.mkdir()

    img = apps_dir / "Neovim.AppImage"
    img.write_bytes(b"n" * 1000)
    desktop = desktop_dir / "neovim.desktop"
    desktop.write_text(
        f"[Desktop Entry]\nName=Neovim\nExec={img}\n",
        encoding="utf-8",
    )

    runner = _FakeRunner()
    backend = AppImageBackend(
        applications_dirs=(apps_dir,),
        desktop_dir=desktop_dir,
        runner=runner,
    )

    with pytest.raises(AppImageValidationError):
        asyncio.run(backend.plan_removal("   "))
    with pytest.raises(AppImageNotFoundError):
        asyncio.run(backend.plan_removal("/etc/passwd"))

    # Dry run returns both paths and leaves files untouched without invoking gio.
    plan = asyncio.run(backend.uninstall("neovim", dry_run=True))
    assert isinstance(plan, AppImageRemovalPlan)
    assert plan.trash_first is True
    assert plan.dry_run is True
    assert plan.paths_to_trash == (img.resolve(), desktop.resolve())
    assert plan.freed_bytes == 1000 + desktop.stat().st_size
    assert img.exists() and desktop.exists()
    assert runner.calls == []

    # Real removal invokes `gio trash -- <path>` for every file (never unlink).
    removed = asyncio.run(backend.uninstall("neovim", dry_run=False))
    assert removed.dry_run is False
    assert removed.trash_first is True
    assert runner.calls == [
        ("gio", "trash", "--", str(img.resolve())),
        ("gio", "trash", "--", str(desktop.resolve())),
    ]

    # Missing gio binary raises a clear error.
    no_gio_backend = AppImageBackend(
        applications_dirs=(apps_dir,),
        desktop_dir=desktop_dir,
        runner=_FakeRunner(binaries=set()),
    )
    with pytest.raises(AppImageBackendError, match="gio"):
        asyncio.run(no_gio_backend.uninstall("neovim", dry_run=False))

    # Nonzero gio exit raises AppImageBackendError.
    failing_gio = AppImageBackend(
        applications_dirs=(apps_dir,),
        desktop_dir=desktop_dir,
        runner=_FakeRunner(
            handler=lambda _argv: CommandResult(returncode=1, stdout="", stderr="trash full")
        ),
    )
    with pytest.raises(AppImageBackendError, match="trash full"):
        asyncio.run(failing_gio.uninstall("neovim", dry_run=False))


# --- E. Cancellation across all three backends ---


def test_all_three_backends_honor_pre_cancelled_token(tmp_path: Path) -> None:
    token = CancellationToken()
    token.cancel()
    runner = _FakeRunner()

    flatpak = FlatpakBackend(runner=runner)
    snap = SnapBackend(runner=runner, snaps_dir=tmp_path)
    appimage = AppImageBackend(
        applications_dirs=(tmp_path,),
        desktop_dir=tmp_path,
        runner=runner,
    )

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(flatpak.list_installed(token=token))
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(flatpak.list_unused_runtimes(token=token))
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(snap.list_installed(token=token))
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(snap.list_disabled_revisions(token=token))
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(appimage.list_installed(token=token))

    assert runner.calls == []
