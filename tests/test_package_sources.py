"""Isolated unit tests for Ubuntu Flatpak setup and reversible Snap removal."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Sequence
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from unikit.backends._exec import CommandResult
from unikit.core.audit import AuditLogger
from unikit.core.config import UniKitConfig
from unikit.core.dbus_client import DaemonResponse, PrivilegedDaemonClient
from unikit.core.engine import UniKitEngine
from unikit.core.events import JobStatus
from unikit.interfaces.cli import CliServices, run_cli
from unikit.interfaces.gui import GuiController
from unikit.modules.apps import (
    AppManager,
    PackageSourceManager,
    PackageSourceValidationError,
    sort_snaps_for_removal,
)
from unikit.modules.cleaner import SafeCleaner
from unikit.modules.troubleshooter import SystemDoctor


class _FakeRunner:
    def __init__(
        self,
        *,
        binaries: set[str] | None = None,
        handler: Callable[[tuple[str, ...]], CommandResult] | None = None,
    ) -> None:
        self.binaries = (
            binaries if binaries is not None else {"dpkg-query", "flatpak", "snap"}
        )
        self.handler = handler
        self.calls: list[tuple[str, ...]] = []

    def which(self, binary: str) -> str | None:
        return f"/usr/bin/{binary}" if binary in self.binaries else None

    async def run(
        self,
        argv: Sequence[str],
        *,
        token=None,
        timeout_seconds: float = 30.0,
    ) -> CommandResult:
        del token, timeout_seconds
        key = tuple(argv)
        self.calls.append(key)
        if self.handler is not None:
            return self.handler(key)
        return CommandResult(0, "", "")


def _make_engine(tmp_path: Path) -> UniKitEngine:
    return UniKitEngine(
        audit_logger=AuditLogger(log_path=tmp_path / "audit.jsonl"),
        config=UniKitConfig(),
    )


def test_sort_snaps_for_removal_enforces_dependency_order() -> None:
    ordered = sort_snaps_for_removal(
        ["snapd", "core24", "bare", "gtk-common-themes", "firefox", "vlc", "INVALID!"]
    )
    assert ordered == ["firefox", "vlc", "gtk-common-themes", "bare", "core24", "snapd"]


def test_package_sources_preflight_blocks_sole_firefox_snap_until_confirmed(tmp_path: Path) -> None:
    snap_out = (
        "Name    Version  Rev  Tracking       Publisher  Notes\n"
        "bare    1.0      5    latest/stable  canonical  base\n"
        "core24  2026     10   latest/stable  canonical  base\n"
        "firefox 136.0    100  latest/stable  mozilla    -\n"
    )

    def _respond(argv: tuple[str, ...]) -> CommandResult:
        if argv[:2] == ("snap", "list"):
            return CommandResult(0, snap_out, "")
        if argv[0] == "dpkg-query":
            pkg = argv[-1]
            if pkg in {"snapd", "gnome-software-plugin-snap"}:
                return CommandResult(0, "install ok installed", "")
            return CommandResult(1, "", "not installed")
        if argv[:2] == ("flatpak", "remotes"):
            return CommandResult(0, "", "")
        return CommandResult(0, "", "")

    home = tmp_path / "home"
    (home / "snap").mkdir(parents=True)
    desktop_dir = tmp_path / "sys_apps"
    desktop_dir.mkdir()

    daemon = AsyncMock(spec=PrivilegedDaemonClient)
    daemon.run_system_repair.return_value = DaemonResponse(
        ok=True, action="daemon.run_system_repair", message="OK"
    )
    mgr = PackageSourceManager(
        engine=_make_engine(tmp_path),
        runner=_FakeRunner(binaries={"dpkg-query", "snap"}, handler=_respond),
        daemon_client=daemon,
        nosnap_pref_path=tmp_path / "99-unikit-nosnap.pref",
        home_dir=home,
        desktop_dirs=(desktop_dir,),
    )

    status = asyncio.run(mgr.inspect_status())
    assert status.flatpak.ready is False
    assert status.snap.snapd_installed is True
    assert status.snap.firefox_snap_installed is True
    assert status.snap.has_non_snap_browser is False
    assert any("only detected web browser" in w for w in status.snap.warnings)

    # Dry-run succeeds even without replacement browser.
    async def _collect(stream):
        return [ev async for ev in stream]

    dry_rm = asyncio.run(_collect(mgr.remove_snap_job(dry_run=True)))
    assert dry_rm[-1].status == JobStatus.COMPLETED
    daemon.run_system_repair.assert_not_called()

    # Real removal is blocked by safety guardrail when Firefox Snap is the sole browser.
    with pytest.raises(PackageSourceValidationError, match="only detected web browser"):
        asyncio.run(_collect(mgr.remove_snap_job(dry_run=False)))

    # Allowed when explicitly confirmed (or when a non-Snap browser exists).
    real_rm = asyncio.run(_collect(mgr.remove_snap_job(allow_no_browser=True, dry_run=False)))
    assert real_rm[-1].status == JobStatus.COMPLETED
    assert daemon.run_system_repair.await_args.args == ("remove-snap",)

    # Setup Flatpak & Restore Snap delegate cleanly.
    fp_ev = asyncio.run(_collect(mgr.setup_flatpak_job(dry_run=False)))
    assert fp_ev[-1].status == JobStatus.COMPLETED
    assert daemon.run_system_repair.await_args.args == ("setup-flatpak",)

    rest_ev = asyncio.run(_collect(mgr.restore_snap_job(dry_run=False)))
    assert rest_ev[-1].status == JobStatus.COMPLETED
    assert daemon.run_system_repair.await_args.args == ("restore-snap",)


def test_cli_and_gui_controller_package_sources_integration(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    engine = _make_engine(tmp_path)
    runner = _FakeRunner(
        handler=lambda argv: (
            CommandResult(0, "flathub\n", "")
            if argv[:2] == ("flatpak", "remotes")
            else CommandResult(0, "install ok installed", "")
            if argv[0] == "dpkg-query"
            else CommandResult(0, "", "")
        )
    )
    sources = PackageSourceManager(
        engine=engine,
        runner=runner,
        nosnap_pref_path=tmp_path / "99-unikit-nosnap.pref",
        home_dir=tmp_path / "home",
        desktop_dirs=(tmp_path / "empty_apps",),
    )
    services = CliServices(
        engine=engine,
        apps=AppManager(engine=engine, runner=runner, home_dir=tmp_path),
        cleaner=SafeCleaner(engine=engine, runner=runner, cache_dir=tmp_path / "cache"),
        doctor=SystemDoctor(engine=engine, runner=runner, lock_paths=()),
        sources=sources,
    )

    assert run_cli(["apps", "sources", "status", "--json"], services=services) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is True
    assert data["flatpak"]["ready"] is True

    assert run_cli(["apps", "sources", "setup-flatpak", "--dry-run", "--json"], services=services) == 0
    assert json.loads(capsys.readouterr().out)["dry_run"] is True

    assert run_cli(["apps", "sources", "remove-snap", "--dry-run", "--json"], services=services) == 0
    assert json.loads(capsys.readouterr().out)["dry_run"] is True

    assert run_cli(["apps", "sources", "restore-snap", "--dry-run", "--json"], services=services) == 0
    assert json.loads(capsys.readouterr().out)["dry_run"] is True

    gui = GuiController(services=services)
    st = asyncio.run(gui.load_package_sources())
    assert st.flatpak.ready is True
    assert asyncio.run(gui.setup_flatpak(dry_run=True))[-1].status == JobStatus.COMPLETED
    assert asyncio.run(gui.remove_snap(dry_run=True))[-1].status == JobStatus.COMPLETED
    assert asyncio.run(gui.restore_snap(dry_run=True))[-1].status == JobStatus.COMPLETED

    # Browser installation validation, CLI, and GuiController wiring.
    with pytest.raises(PackageSourceValidationError, match="Snap transition wrapper"):
        sources.install_browser_job("chromium", method="apt")

    assert run_cli(["apps", "browsers", "status", "--json"], services=services) == 0
    br_data = json.loads(capsys.readouterr().out)
    assert br_data["ok"] is True
    assert len(br_data["browsers"]) == 4

    assert (
        run_cli(
            ["apps", "browsers", "install", "google-chrome", "--dry-run", "--json"],
            services=services,
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["action"] == "install-browser-chrome-apt"

    assert (
        run_cli(
            ["apps", "browsers", "install", "chromium", "--dry-run", "--json"],
            services=services,
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["action"] == "install-browser-chromium-flatpak"

    br_gui_status = asyncio.run(gui.load_browsers_install_status())
    assert br_gui_status["flathub_configured"] is True
    assert len(br_gui_status["browsers"]) == 4
    br_ev = asyncio.run(gui.install_browser("firefox", method="apt", dry_run=True))
    assert any(ev.payload.get("action") == "install-browser-firefox-apt" for ev in br_ev)

