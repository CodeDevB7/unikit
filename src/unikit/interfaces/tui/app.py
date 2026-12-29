"""Interactive Textual TUI interface backed by UniKit Async Core (Task 3.1)."""

from __future__ import annotations

import sys
from collections.abc import AsyncIterator, Callable, Sequence
from pathlib import Path
from typing import Any

from unikit.backends.base import CleanCandidate, InstalledApp
from unikit.core.events import CancellationToken, ProgressEvent
from unikit.interfaces.cli.commands import (
    CliServices,
    build_default_services,
    format_bytes,
)
from unikit.modules.apps import AppFilter
from unikit.modules.cleaner import CleanerPreview
from unikit.modules.troubleshooter import DoctorReport

TUI_TABS: tuple[tuple[str, str], ...] = (
    ("dashboard", "Dashboard"),
    ("apps", "Applications"),
    ("cleaner", "Cleaner"),
    ("doctor", "Doctor"),
    ("backup", "Backup"),
)

EventCallback = Callable[[ProgressEvent], None]


class TuiController:
    """Headless-testable thin controller consuming Core ProgressEvent streams."""

    def __init__(self, services: CliServices | None = None) -> None:
        self.services = services or build_default_services()
        self.progress_events: list[ProgressEvent] = []
        self.latest_candidates: list[CleanCandidate] = []
        self.latest_report: DoctorReport | None = None
        self._active_token: CancellationToken | None = None

    def cancel_current(self) -> bool:
        """Cancel the currently running Core job, if any."""
        if self._active_token is None:
            return False
        self._active_token.cancel()
        return True

    async def _consume(
        self,
        stream: AsyncIterator[ProgressEvent],
        token: CancellationToken,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        self._active_token = token
        collected: list[ProgressEvent] = []
        try:
            async for event in stream:
                self.progress_events.append(event)
                collected.append(event)
                if on_event is not None:
                    on_event(event)
            return collected
        finally:
            self._active_token = None

    async def load_dashboard(self) -> dict[str, Any]:
        """Gather summary health checks and snapshot tool availability."""
        report = await self.services.doctor.run_checks()
        self.latest_report = report
        snapshots = await self.services.backup.detect_snapshot_tools()
        return {"doctor": report, "snapshots": snapshots}

    async def load_apps(
        self,
        *,
        query: str = "",
        source: str | None = None,
        manual_only: bool = False,
    ) -> list[InstalledApp]:
        """List installed applications using Core AppManager filters."""
        sources = frozenset({source}) if source else None
        return await self.services.apps.list_apps(
            app_filter=AppFilter(query=query, sources=sources),
            manually_installed_only=manual_only,
        )

    async def scan_cleaner(self, *, include_browser_cache: bool = False) -> CleanerPreview:
        """Run Stage 1 & 2 of Safe Cleaner and cache the scanned candidates."""
        candidates = await self.services.cleaner.scan(
            include_browser_cache=include_browser_cache
        )
        self.latest_candidates = candidates
        return self.services.cleaner.preview(candidates)

    async def run_cleaner(
        self,
        selected_ids: Sequence[str],
        *,
        dry_run: bool = True,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Execute Stage 3 of Safe Cleaner while streaming ProgressEvents."""
        token = CancellationToken()
        stream = self.services.cleaner.execute_job(
            self.latest_candidates,
            selected_ids,
            dry_run=dry_run,
            token=token,
        )
        return await self._consume(stream, token, on_event=on_event)

    async def run_doctor(
        self,
        *,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Execute read-only System Doctor checks while streaming ProgressEvents."""
        token = CancellationToken()
        stream = self.services.doctor.run_checks_job(token=token)
        events = await self._consume(stream, token, on_event=on_event)
        return events

    async def apply_doctor_fix(
        self,
        fix_action: str,
        *,
        dry_run: bool = True,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Apply an approved Quick Fix while streaming ProgressEvents."""
        token = CancellationToken()
        stream = self.services.doctor.apply_fix_job(
            fix_action,
            dry_run=dry_run,
            token=token,
        )
        return await self._consume(stream, token, on_event=on_event)

    async def export_backup(
        self,
        output_path: Path | None = None,
        *,
        dry_run: bool = True,
        on_event: EventCallback | None = None,
    ) -> list[ProgressEvent]:
        """Export a JSON backup bundle while streaming ProgressEvents."""
        token = CancellationToken()
        stream = self.services.backup.export_bundle_job(
            output_path,
            dry_run=dry_run,
            token=token,
        )
        return await self._consume(stream, token, on_event=on_event)


def launch_tui(*, services: CliServices | None = None) -> int:
    """Launch the interactive Textual TUI (lazy-imports optional `textual` package)."""
    try:
        from textual.app import App, ComposeResult
        from textual.containers import Horizontal, Vertical
        from textual.widgets import (
            Button,
            DataTable,
            Footer,
            Header,
            Log,
            ProgressBar,
            Static,
            TabbedContent,
            TabPane,
        )
    except ImportError:
        print(
            "Textual TUI requires the optional 'tui' dependency. "
            "Install it with: pip install 'unikit[tui]'",
            file=sys.stderr,
        )
        return 1

    controller = TuiController(services=services)

    class UniKitTuiApp(App[None]):
        """UniKit interactive terminal interface powered by UniKit Async Core."""

        TITLE = "UniKit — System Management Suite"
        BINDINGS = (
            ("q", "quit", "Quit"),
            ("r", "refresh_all", "Refresh"),
            ("c", "cancel_job", "Cancel"),
        )

        def compose(self) -> ComposeResult:
            yield Header()
            with TabbedContent(initial="dashboard"):
                with TabPane("Dashboard", id="dashboard"):
                    yield Static("Press 'Refresh' (r) to load system health.", id="dash-summary")
                with TabPane("Applications", id="apps"):
                    yield DataTable(id="apps-table")
                with TabPane("Cleaner", id="cleaner"), Vertical():
                    with Horizontal():
                        yield Button("Scan System", id="btn-clean-scan")
                        yield Button("Dry-Run Clean All", id="btn-clean-dry")
                    yield DataTable(id="cleaner-table")
                with TabPane("Doctor", id="doctor"), Vertical():
                    yield Button("Run Health Checks", id="btn-doctor-run")
                    yield DataTable(id="doctor-table")
                with TabPane("Backup", id="backup"), Vertical():
                    yield Static("Snapshot tool status loading...", id="backup-status")
                    yield Button("Dry-Run Export JSON", id="btn-backup-export")
            yield ProgressBar(total=100, show_eta=False, id="job-progress")
            yield Log(id="event-log", max_lines=100)
            yield Footer()

        def _record_event(self, event: ProgressEvent) -> None:
            log = self.query_one("#event-log", Log)
            log.write_line(f"[{event.status.value.upper()}] {event.message}")
            if event.percent is not None:
                bar = self.query_one("#job-progress", ProgressBar)
                bar.update(progress=event.percent)

        async def on_mount(self) -> None:
            await self.action_refresh_all()

        async def action_refresh_all(self) -> None:
            data = await controller.load_dashboard()
            report = data["doctor"]
            snapshots = data["snapshots"]
            summary = self.query_one("#dash-summary", Static)
            summary.update(
                f"Overall health: {report.overall_status.value.upper()} "
                f"({len(report.checks)} checks)"
            )
            snap_text = "\n".join(f"- {s.tool}: {s.summary}" for s in snapshots)
            self.query_one("#backup-status", Static).update(snap_text)

            apps_table = self.query_one("#apps-table", DataTable)
            apps_table.clear(columns=True)
            apps_table.add_columns("Source", "Name", "ID", "Version", "Size")
            for app in await controller.load_apps():
                apps_table.add_row(
                    app.source.upper(), app.name, app.id, app.version, format_bytes(app.size_bytes)
                )

            doctor_table = self.query_one("#doctor-table", DataTable)
            doctor_table.clear(columns=True)
            doctor_table.add_columns("Severity", "Check", "Summary")
            for check in report.checks:
                doctor_table.add_row(check.severity.value.upper(), check.title, check.summary)

        def action_cancel_job(self) -> None:
            if controller.cancel_current():
                self.query_one("#event-log", Log).write_line("Cancellation requested.")

        async def on_button_pressed(self, event: Button.Pressed) -> None:
            btn_id = event.button.id
            if btn_id == "btn-clean-scan":
                preview = await controller.scan_cleaner()
                table = self.query_one("#cleaner-table", DataTable)
                table.clear(columns=True)
                table.add_columns("Category", "ID", "Size", "Impact")
                for item in preview.candidates:
                    table.add_row(
                        item.category, item.id, format_bytes(item.size_bytes), item.impact_note
                    )
                self.query_one("#event-log", Log).write_line(
                    f"Scan complete: {format_bytes(preview.total_bytes)} reclaimable."
                )
            elif btn_id == "btn-clean-dry":
                ids = [item.id for item in controller.latest_candidates]
                if ids:
                    await controller.run_cleaner(ids, dry_run=True, on_event=self._record_event)
            elif btn_id == "btn-doctor-run":
                await controller.run_doctor(on_event=self._record_event)
            elif btn_id == "btn-backup-export":
                await controller.export_backup(dry_run=True, on_event=self._record_event)

    UniKitTuiApp().run()
    return 0
