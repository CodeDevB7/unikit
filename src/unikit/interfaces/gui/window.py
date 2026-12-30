"""Native Ubuntu GNOME (GTK 4 / libadwaita) GUI window.

Uses lazy PyGObject (GTK 4 + Adw 1) imports and zero hardcoded color CSS so
Ubuntu Yaru Light/Dark themes and system accent colors apply natively.
"""

from __future__ import annotations

import asyncio
import gettext
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from unikit.core.config import OutputFormat, UniKitConfig
from unikit.core.events import CancellationToken, ProgressEvent
from unikit.core.updater import (
    GITHUB_ISSUES_URL,
    GITHUB_RELEASES_PAGE_URL,
    GITHUB_REPO_URL,
    lts_version_for_major,
    parse_semver,
)
from unikit.interfaces.cli.commands import format_bytes
from unikit.interfaces.gui.controller import (
    SIDEBAR_PAGES,
    SOURCE_BADGES,
    GuiController,
)
from unikit.modules.gaming import STEAM_NVIDIA_LAUNCH_OPTION

_ = gettext.gettext


def create_main_window(controller: GuiController, *, application: Any = None) -> Any:
    """Build and return the UniKit GTK 4 + libadwaita main window (native Ubuntu Yaru)."""
    import gi  # type: ignore[import-not-found]

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, Gio, GLib, Gtk, Pango  # type: ignore[import-not-found]

    def _esc(text: Any) -> str:
        """Escape dynamic text for libadwaita Pango-markup titles and subtitles."""
        return str(GLib.markup_escape_text(str(text)))

    def _clear_listbox(listbox: Gtk.ListBox) -> None:
        child = listbox.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            listbox.remove(child)
            child = nxt

    def _clear_group_rows(group: Adw.PreferencesGroup, tracked: list[Gtk.Widget]) -> None:
        for row in tracked:
            group.remove(row)
        tracked.clear()

    def _make_combo_row(
        title: str,
        items: list[tuple[str, str]],
        *,
        subtitle: str = "",
    ) -> tuple[Adw.ComboRow, list[str]]:
        labels = [label for label, _ in items]
        values = [val for _, val in items]
        row = Adw.ComboRow(title=title, use_markup=False)
        if subtitle:
            row.set_subtitle(subtitle)
        factory = Gtk.SignalListItemFactory()

        def _on_setup(_factory: Gtk.SignalListItemFactory, list_item: Gtk.ListItem) -> None:
            lbl = Gtk.Label()
            lbl.set_xalign(0.0)
            lbl.set_ellipsize(Pango.EllipsizeMode.NONE)
            lbl.set_wrap(False)
            list_item.set_child(lbl)

        def _on_bind(_factory: Gtk.SignalListItemFactory, list_item: Gtk.ListItem) -> None:
            item = list_item.get_item()
            child = list_item.get_child()
            if isinstance(child, Gtk.Label) and item is not None:
                child.set_text(item.get_string())

        factory.connect("setup", _on_setup)
        factory.connect("bind", _on_bind)
        row.set_list_factory(factory)
        row.set_model(Gtk.StringList.new(labels))
        return row, values

    def _combo_value(row: Adw.ComboRow, values: list[str], default: str = "") -> str:
        idx = int(row.get_selected())
        if 0 <= idx < len(values):
            return values[idx]
        return default

    def _set_combo_value(row: Adw.ComboRow, values: list[str], target: str) -> None:
        if target in values:
            row.set_selected(values.index(target))

    def _make_button(label: str, *, suggested: bool = False, destructive: bool = False) -> Gtk.Button:
        btn = Gtk.Button(label=label)
        btn.set_valign(Gtk.Align.CENTER)
        if suggested:
            btn.add_css_class("suggested-action")
        elif destructive:
            btn.add_css_class("destructive-action")
        return btn

    def _make_button_box(buttons: list[Gtk.Button]) -> Gtk.Box:
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        box.set_margin_top(6)
        box.set_margin_bottom(6)
        for btn in buttons:
            box.append(btn)
        return box

    def _make_info_card(text: str) -> Gtk.Label:
        lbl = Gtk.Label(label=text)
        lbl.set_wrap(True)
        lbl.set_xalign(0.0)
        lbl.set_selectable(True)
        lbl.set_margin_top(6)
        lbl.set_margin_bottom(6)
        lbl.set_margin_start(8)
        lbl.set_margin_end(8)
        return lbl

    class UniKitMainWindow(Adw.ApplicationWindow):
        """Native Ubuntu GNOME (GTK 4 / libadwaita) window for UniKit."""

        def __init__(self, ctrl: GuiController, app_ref: Any = None) -> None:
            super().__init__(
                application=app_ref,
                title=_("UniKit — System Management Suite"),
                default_width=1140,
                default_height=760,
            )
            self.set_icon_name("org.unikit.app")
            self.controller = ctrl

            self._active_token: CancellationToken | None = None
            self._active_cancellable: bool = True
            self._pulse_source_id: int | None = None
            self._loaded_pages: set[str] = set()
            self._queued_auto_refresh: Callable[[], None] | None = None
            self._closing: bool = False
            self._busy_buttons: list[Gtk.Widget] = []

            # Live page state caches
            self._selected_app: Any = None
            self._app_rows: list[Any] = []
            self._cleaner_checks: list[tuple[Gtk.CheckButton, str]] = []
            self._last_gpu_overview: dict[str, Any] | None = None
            self._last_gaming_status: Any = None
            self._last_sources_status: Any = None
            self._last_browsers_status: list[Any] | None = None
            self._last_waydroid_status: Any = None
            self._last_snapshot_readiness: Any = None
            self._last_virtmanager_status: Any = None
            self._last_update_result: Any = None
            self._startup_update_source_id: int | None = None
            self._updating_auto_check_ui: bool = False

            self.connect("close-request", self._on_close_request)

            # Outer toast overlay for subtle non-blocking feedback.
            self.toast_overlay = Adw.ToastOverlay()
            self.set_content(self.toast_overlay)

            self.split_view = Adw.NavigationSplitView()
            self.split_view.set_min_sidebar_width(210)
            self.split_view.set_max_sidebar_width(260)
            self.toast_overlay.set_child(self.split_view)

            # --- Sidebar ---
            sidebar_toolbar = Adw.ToolbarView()
            sidebar_header = Adw.HeaderBar()
            sidebar_header.set_title_widget(Adw.WindowTitle.new(_("UniKit"), _("Ubuntu GNOME")))
            sidebar_toolbar.add_top_bar(sidebar_header)

            self.sidebar_list = Gtk.ListBox()
            self.sidebar_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
            self.sidebar_list.add_css_class("navigation-sidebar")
            self._sidebar_rows: dict[str, Gtk.ListBoxRow] = {}
            for item in SIDEBAR_PAGES:
                row = Gtk.ListBoxRow()
                row._page_id = item.id  # type: ignore[attr-defined]
                row_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
                row_box.set_margin_top(8)
                row_box.set_margin_bottom(8)
                row_box.set_margin_start(8)
                row_box.set_margin_end(8)
                icon = Gtk.Image.new_from_icon_name(item.icon_name)
                label = Gtk.Label(label=_(item.title))
                label.set_xalign(0.0)
                row_box.append(icon)
                row_box.append(label)
                row.set_child(row_box)
                self.sidebar_list.append(row)
                self._sidebar_rows[item.id] = row
            self.sidebar_list.connect("row-selected", self._on_sidebar_selected)

            sidebar_scroll = Gtk.ScrolledWindow()
            sidebar_scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
            sidebar_scroll.set_child(self.sidebar_list)
            sidebar_toolbar.set_content(sidebar_scroll)

            # Global bottom-left Dry-Run Mode safety lock (always ON at startup).
            dry_footer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
            dry_footer.append(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL))
            dry_inner = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
            dry_inner.set_margin_top(8)
            dry_inner.set_margin_bottom(10)
            dry_inner.set_margin_start(12)
            dry_inner.set_margin_end(12)

            self.global_dry_run = Gtk.CheckButton(label=_("Dry-Run Mode"))
            self.global_dry_run.set_active(True)
            self.global_dry_run.set_tooltip_text(
                _(
                    "Safe preview mode (always enabled on startup). "
                    "Uncheck to apply real system changes."
                )
            )
            self.global_dry_run.connect("toggled", self._on_global_dry_run_toggled)

            self.global_dry_run_hint = Gtk.Label(
                label=_("Preview only — uncheck to apply changes")
            )
            self.global_dry_run_hint.set_xalign(0.0)
            self.global_dry_run_hint.set_wrap(True)
            self.global_dry_run_hint.add_css_class("dim-label")
            self.global_dry_run_hint.add_css_class("caption")

            dry_inner.append(self.global_dry_run)
            dry_inner.append(self.global_dry_run_hint)
            dry_footer.append(dry_inner)
            sidebar_toolbar.add_bottom_bar(dry_footer)

            self.split_view.set_sidebar(Adw.NavigationPage.new(sidebar_toolbar, _("Navigation")))

            # --- Content area ---
            content_toolbar = Adw.ToolbarView()
            self.content_header = Adw.HeaderBar()
            self.header_title = Adw.WindowTitle.new(_("Dashboard"), _("Ready"))
            self.content_header.set_title_widget(self.header_title)
            content_toolbar.add_top_bar(self.content_header)

            # Global progress bar banner (hidden when idle).
            self.progress_bar_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            self.progress_bar_box.set_margin_top(6)
            self.progress_bar_box.set_margin_bottom(6)
            self.progress_bar_box.set_margin_start(14)
            self.progress_bar_box.set_margin_end(14)
            self.progress_label = Gtk.Label(label=_("Ready"))
            self.progress_label.set_xalign(0.0)
            self.progress_label.set_hexpand(True)
            self.progress_label.set_ellipsize(3)  # Pango.EllipsizeMode.END
            self.progress_bar = Gtk.ProgressBar()
            self.progress_bar.set_valign(Gtk.Align.CENTER)
            self.progress_bar.set_size_request(180, -1)
            self.progress_cancel_btn = _make_button(_("Cancel"))
            self.progress_cancel_btn.connect("clicked", lambda _b: self._cancel_active_worker())
            self.progress_bar_box.append(self.progress_label)
            self.progress_bar_box.append(self.progress_bar)
            self.progress_bar_box.append(self.progress_cancel_btn)
            self.progress_bar_box.set_visible(False)

            self.page_stack = Gtk.Stack()
            self.page_stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
            self.page_stack.set_vexpand(True)
            self.page_stack.set_hexpand(True)

            self.page_stack.add_named(self._build_dashboard_page(), "dashboard")
            self.page_stack.add_named(self._build_apps_page(), "apps")
            self.page_stack.add_named(self._build_cleaner_page(), "cleaner")
            self.page_stack.add_named(self._build_gpu_page(), "gpu")
            self.page_stack.add_named(self._build_gaming_page(), "gaming")
            self.page_stack.add_named(self._build_power_page(), "power")
            self.page_stack.add_named(self._build_integrations_page(), "integrations")
            self.page_stack.add_named(self._build_backup_page(), "backup")
            self.page_stack.add_named(self._build_settings_page(), "settings")
            self.page_stack.add_named(self._build_updates_page(), "updates")

            content_vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
            content_vbox.append(self.progress_bar_box)
            content_vbox.append(self.page_stack)
            content_toolbar.set_content(content_vbox)

            # Bottom-right version bar (clickable -> jumps to Updates & About).
            version_footer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
            version_footer.append(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL))
            version_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            version_bar.set_margin_top(4)
            version_bar.set_margin_bottom(4)
            version_bar.set_margin_start(12)
            version_bar.set_margin_end(12)
            version_spacer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
            version_spacer.set_hexpand(True)
            version_bar.append(version_spacer)

            installed_ver = self.controller.get_installed_version()
            self.status_version_btn = Gtk.Button(label=f"v{installed_ver}")
            self.status_version_btn.add_css_class("flat")
            self.status_version_btn.add_css_class("caption")
            self.status_version_btn.set_valign(Gtk.Align.CENTER)
            self.status_version_btn.set_tooltip_text(
                _("UniKit version — click to open Updates & About")
            )
            self.status_version_btn.connect("clicked", lambda _b: self.select_page("updates"))
            version_bar.append(self.status_version_btn)
            version_footer.append(version_bar)
            content_toolbar.add_bottom_bar(version_footer)

            self.split_view.set_content(Adw.NavigationPage.new(content_toolbar, _("UniKit")))

            self.select_page("dashboard")
            GLib.idle_add(self._maybe_initial_load)
            self._startup_update_source_id = GLib.timeout_add(
                1500, self._start_silent_startup_update_check
            )

        # --- Lifecycle & Async Worker ---

        def select_page(self, page_id: str) -> None:
            """Programmatically select a sidebar page by ID."""
            row = self._sidebar_rows.get(page_id)
            if row is not None:
                self.sidebar_list.select_row(row)

        def _is_dry_run(self) -> bool:
            """Return True when the global bottom-left Dry-Run Mode safety lock is enabled."""
            return bool(self.global_dry_run.get_active())

        def _on_global_dry_run_toggled(self, _btn: Gtk.CheckButton) -> None:
            if self._is_dry_run():
                self.global_dry_run_hint.set_text(_("Preview only — uncheck to apply changes"))
                self._set_status(_("Dry-Run Mode enabled — actions will preview only."))
            else:
                self.global_dry_run_hint.set_text(_("Live mode — changes will be applied"))
                self._set_status(_("Live Mode enabled — actions will apply real changes."))

        def _maybe_initial_load(self) -> bool:
            if not self._closing and "dashboard" not in self._loaded_pages:
                self._loaded_pages.add("dashboard")
                self._trigger_auto_refresh(self._refresh_dashboard)
            return False

        def _current_sidebar_page_id(self) -> str | None:
            row = self.sidebar_list.get_selected_row()
            if row is not None:
                return str(getattr(row, "_page_id", "dashboard"))
            return None

        def _trigger_auto_refresh(self, loader: Callable[[], None]) -> None:
            """Run a tab's read-only refresh immediately, or queue latest if a task is running."""
            if self._closing:
                return
            if self._active_token is not None:
                self._queued_auto_refresh = loader
                return
            self._queued_auto_refresh = None
            loader()

        def _refresh_current_apps_tab(self) -> None:
            sub = self.apps_stack.get_visible_child_name() if hasattr(self, "apps_stack") else "installed"
            loaders: dict[str, Callable[[], None]] = {
                "installed": self._refresh_apps,
                "sources": self._refresh_package_sources,
                "browsers": self._refresh_browsers_status,
                "startup": self._refresh_startup_apps,
            }
            loader = loaders.get(sub or "installed")
            if loader is not None:
                self._trigger_auto_refresh(loader)

        def _refresh_current_integ_tab(self) -> None:
            sub = self.integ_stack.get_visible_child_name() if hasattr(self, "integ_stack") else "dns"
            loaders: dict[str, Callable[[], None]] = {
                "dns": self._refresh_dns,
                "waydroid": lambda: self._handle_waydroid_btn("refresh"),
                "zerotier": self._refresh_zerotier,
                "protonvpn": self._refresh_protonvpn,
                "virtmanager": self._refresh_virtmanager,
            }
            loader = loaders.get(sub or "dns")
            if loader is not None:
                self._trigger_auto_refresh(loader)

        def _on_apps_subtab_changed(self, *_args: Any) -> None:
            if self._current_sidebar_page_id() == "apps":
                self._refresh_current_apps_tab()

        def _on_integ_subtab_changed(self, *_args: Any) -> None:
            if self._current_sidebar_page_id() == "integrations":
                self._refresh_current_integ_tab()

        def _on_close_request(self, _win: Any) -> bool:
            self._closing = True
            self._queued_auto_refresh = None
            if self._active_token is not None:
                self._active_token.cancel()
            if self._pulse_source_id is not None:
                GLib.source_remove(self._pulse_source_id)
                self._pulse_source_id = None
            if self._startup_update_source_id is not None:
                GLib.source_remove(self._startup_update_source_id)
                self._startup_update_source_id = None
            return False

        def _on_sidebar_selected(self, _box: Gtk.ListBox, row: Gtk.ListBoxRow | None) -> None:
            if row is None:
                return
            page_id = getattr(row, "_page_id", "dashboard")
            self.page_stack.set_visible_child_name(page_id)
            for item in SIDEBAR_PAGES:
                if item.id == page_id:
                    self.header_title.set_title(_(item.title))
                    break
            if self._closing:
                return
            auto_loaders: dict[str, Callable[[], None]] = {
                "dashboard": self._refresh_dashboard,
                "apps": self._refresh_current_apps_tab,
                "gpu": self._refresh_gpu_media,
                "gaming": self._refresh_gaming,
                "power": self._refresh_power,
                "integrations": self._refresh_current_integ_tab,
                "backup": self._detect_snapshots,
                "updates": self._refresh_updates_page,
            }
            loader = auto_loaders.get(page_id)
            if loader is not None:
                self._loaded_pages.add(page_id)
                self._trigger_auto_refresh(loader)

        def _set_status(self, message: str) -> None:
            if self._closing:
                return
            self.header_title.set_subtitle(message)

        def _show_toast(self, message: str) -> None:
            if self._closing:
                return
            if hasattr(self.toast_overlay, "dismiss_all"):
                self.toast_overlay.dismiss_all()
            toast = Adw.Toast.new(message)
            toast.set_timeout(2)
            self.toast_overlay.add_toast(toast)
            self.header_title.set_subtitle(message)

        def _show_alert(self, heading: str, body: str) -> None:
            if self._closing:
                return
            dialog = Adw.AlertDialog.new(heading, body)
            dialog.add_response("ok", _("OK"))
            dialog.set_default_response("ok")
            dialog.set_close_response("ok")
            dialog.present(self)

        def _confirm_dialog(
            self,
            heading: str,
            body: str,
            on_confirmed: Callable[[], None],
            *,
            confirm_label: str = "Continue",
            destructive: bool = False,
        ) -> None:
            if self._closing:
                return
            dialog = Adw.AlertDialog.new(heading, body)
            dialog.add_response("cancel", _("Cancel"))
            dialog.add_response("confirm", _(confirm_label))
            dialog.set_close_response("cancel")
            dialog.set_default_response("cancel")
            if destructive:
                dialog.set_response_appearance("confirm", Adw.ResponseAppearance.DESTRUCTIVE)
            else:
                dialog.set_response_appearance("confirm", Adw.ResponseAppearance.SUGGESTED)

            def _on_choice(dlg: Adw.AlertDialog, result: Gio.AsyncResult) -> None:
                try:
                    response = dlg.choose_finish(result)
                except Exception:  # noqa: BLE001
                    return
                if response == "confirm":
                    on_confirmed()

            dialog.choose(self, None, _on_choice)

        def _pulse_progress(self) -> bool:
            if self._closing or self._active_token is None:
                self._pulse_source_id = None
                return False
            self.progress_bar.pulse()
            return True

        def _set_busy_ui(self, busy: bool, status_text: str = "", *, cancellable: bool = True) -> None:
            if self._closing:
                return
            self.progress_bar_box.set_visible(busy)
            if busy:
                self.progress_label.set_text(status_text or _("Working..."))
                self.header_title.set_subtitle(status_text or _("Working..."))
                self.progress_cancel_btn.set_sensitive(cancellable)
                self.progress_cancel_btn.set_tooltip_text(
                    _("Cancel the active operation")
                    if cancellable
                    else _("Cannot cancel while a privileged package/system transaction is running.")
                )
                if self._pulse_source_id is None:
                    self._pulse_source_id = GLib.timeout_add(120, self._pulse_progress)
            else:
                if self._pulse_source_id is not None:
                    GLib.source_remove(self._pulse_source_id)
                    self._pulse_source_id = None
                self.progress_bar.set_fraction(0.0)

        def _cancel_active_worker(self) -> None:
            if self._active_token is not None and self._active_cancellable:
                self._active_token.cancel()
                self.progress_label.set_text(_("Cancelling..."))

        def _start_worker(
            self,
            coro_factory: Callable[[CancellationToken, Callable[[ProgressEvent], None]], Any],
            on_success: Callable[[Any], None],
            *,
            status_text: str = "Working...",
            cancellable: bool = True,
        ) -> None:
            if self._active_token is not None:
                self._show_toast(_("Wait for the current task to finish before starting another."))
                return
            token = CancellationToken()
            self._active_token = token
            self._active_cancellable = cancellable
            self._set_busy_ui(True, status_text, cancellable=cancellable)

            def _emit_progress(event: ProgressEvent) -> None:
                def _apply() -> bool:
                    if self._closing or self._active_token is not token:
                        return False
                    self.progress_label.set_text(event.message)
                    self.header_title.set_subtitle(event.message)
                    if event.percent is not None:
                        if self._pulse_source_id is not None:
                            GLib.source_remove(self._pulse_source_id)
                            self._pulse_source_id = None
                        self.progress_bar.set_fraction(max(0.0, min(1.0, event.percent / 100.0)))
                    return False

                GLib.idle_add(_apply)

            def _thread_main() -> None:
                result: Any = None
                err: str | None = None
                cancelled = False
                try:
                    result = asyncio.run(coro_factory(token, _emit_progress))
                except asyncio.CancelledError:
                    cancelled = True
                    err = _("Operation cancelled by user.")
                except Exception as exc:  # noqa: BLE001 — display friendly GUI error
                    err = str(exc)

                def _finish() -> bool:
                    if self._active_token is token:
                        self._active_token = None
                    self._set_busy_ui(False)
                    if self._closing:
                        return False

                    def _drain_queued() -> None:
                        if (
                            not self._closing
                            and self._active_token is None
                            and self._queued_auto_refresh is not None
                        ):
                            queued = self._queued_auto_refresh
                            self._queued_auto_refresh = None
                            GLib.idle_add(lambda fn=queued: (fn(), False)[-1])

                    if err is not None:
                        if cancelled:
                            self._show_toast(err)
                        else:
                            self._set_status(err)
                            self._show_alert(_("UniKit Notice"), err)
                        _drain_queued()
                        return False
                    try:
                        on_success(result)
                    except Exception as cb_exc:  # noqa: BLE001 — prevent unhandled UI crash
                        self._show_alert(_("Unexpected UI Error"), str(cb_exc))
                    _drain_queued()
                    return False

                GLib.idle_add(_finish)

            threading.Thread(target=_thread_main, daemon=True).start()

        def _report_job_result(
            self,
            events: list[ProgressEvent],
            fallback: str,
            *,
            refresh_cb: Callable[[], None] | None = None,
            show_dialog: bool = False,
        ) -> None:
            msg = events[-2].message if len(events) >= 2 else (events[-1].message if events else fallback)
            payload = next((ev.payload for ev in reversed(events) if ev.payload), {})
            ok = bool(payload.get("ok", True))
            if not ok:
                self._set_status(msg)
                self._show_alert(_("Action Failed"), msg)
            elif show_dialog:
                self._set_status(msg)
                self._show_alert(_("Completed"), msg)
            else:
                self._show_toast(msg)
            if refresh_cb is not None:
                refresh_cb()

        # =====================================================================
        # Page 1: Dashboard
        # =====================================================================

        def _build_dashboard_page(self) -> Gtk.Widget:
            page = Adw.PreferencesPage()

            self.dash_checks_group = Adw.PreferencesGroup(
                title=_esc(_("System Health & Diagnostic Results"))
            )
            refresh_btn = _make_button(_("Refresh Health Checks"))
            refresh_btn.connect("clicked", lambda _b: self._refresh_dashboard())
            self.dash_checks_group.set_header_suffix(refresh_btn)
            self._dash_check_rows: list[Gtk.Widget] = []
            placeholder = Adw.ActionRow(
                title=_("Ready to inspect Ubuntu system health"),
                subtitle=_(
                    "Checks dpkg/APT health, lock files, disk space, GPUs, VA-API, "
                    "Wi-Fi driver/rfkill, NVIDIA sleep services, and dual-boot clock sync."
                ),
            )
            placeholder.set_subtitle_lines(0)
            self.dash_checks_group.add(placeholder)
            self._dash_check_rows.append(placeholder)
            page.add(self.dash_checks_group)

            recovery_group = Adw.PreferencesGroup(
                title=_esc(_("Quick Hardware & Service Recovery")),
                description=_esc(
                    _(
                        "One-click recovery for dual-boot Wi-Fi, PipeWire audio (no admin "
                        "password needed), and Bluetooth. Respects the bottom-left Dry-Run Mode."
                    )
                ),
            )
            recovery_btns: list[Gtk.Button] = []
            for fix_id, label in (
                ("wifi-reset", _("Reset / Reload Wi-Fi")),
                ("audio-restart", _("Restart Audio (PipeWire)")),
                ("bluetooth-restart", _("Restart Bluetooth")),
            ):
                rec_btn = _make_button(label)
                rec_btn.connect("clicked", lambda _b, act=fix_id: self._run_quick_fix(act))
                recovery_btns.append(rec_btn)
            recovery_group.add(_make_button_box(recovery_btns))
            page.add(recovery_group)

            tools_group = Adw.PreferencesGroup(
                title=_("Open Native Ubuntu Tools"),
                description=_("UniKit complements Ubuntu's built-in GNOME tools rather than replacing them."),
            )
            self._tool_buttons: dict[str, Gtk.Button] = {}
            tool_specs = (
                ("system-monitor", _("System Monitor"), _("Monitor CPU, RAM, processes, and disks")),
                ("software", _("Software / App Center"), _("Browse Ubuntu Software and Flatpak apps")),
                ("network-settings", _("Network Settings"), _("Configure Wi-Fi, Ethernet, proxies, and VPNs")),
                ("power-settings", _("Power Settings"), _("Configure Ubuntu power saving and screen blanking")),
                ("privacy-settings", _("Privacy & Security"), _("Screen lock, diagnostics, and device security")),
                ("applications-settings", _("Applications"), _("Default apps, permissions, and notifications")),
                ("firewall-settings", _("Firewall (GUFW)"), _("Manage UFW firewall profiles visually")),
            )
            for tool_id, title, subtitle in tool_specs:
                row = Adw.ActionRow(title=_esc(title), subtitle=_esc(subtitle))
                btn = _make_button(_("Open"))
                btn.connect("clicked", lambda _b, tid=tool_id: self._open_gnome_tool(tid))
                row.add_suffix(btn)
                row.set_activatable_widget(btn)
                tools_group.add(row)
                self._tool_buttons[tool_id] = btn
            page.add(tools_group)
            return page

        def _refresh_dashboard(self) -> None:
            def _done(data: dict[str, Any]) -> None:
                report = data["report"]
                tools = data["tools"]
                _clear_group_rows(self.dash_checks_group, self._dash_check_rows)
                for chk in report.checks:
                    badge = chk.severity.value.upper()
                    row = Adw.ActionRow(
                        title=_esc(f"[{badge}] {chk.title}"),
                        subtitle=_esc(chk.summary),
                    )
                    row.set_subtitle_lines(0)
                    row.set_tooltip_text(chk.summary)
                    if chk.fix_action:
                        fix_btn = _make_button(_("Fix"), suggested=True)
                        fix_btn.connect(
                            "clicked",
                            lambda _b, act=chk.fix_action: self._run_quick_fix(act),
                        )
                        row.add_suffix(fix_btn)
                    self.dash_checks_group.add(row)
                    self._dash_check_rows.append(row)
                for tid, btn in self._tool_buttons.items():
                    available = bool(tools.get(tid, False))
                    btn.set_sensitive(available)
                    btn.set_tooltip_text("" if available else _("Not installed on this system"))
                self._set_status(
                    _("Overall system health: {}").format(report.overall_status.value.upper())
                )

            self._start_worker(
                lambda token, _emit: self.controller.load_dashboard(token=token),
                _done,
                status_text=_("Running Ubuntu system health checks..."),
            )

        def _run_quick_fix(self, fix_action: str) -> None:
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.apply_quick_fix(
                    fix_action, dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Quick fix '{}' completed.").format(fix_action),
                    refresh_cb=self._refresh_dashboard,
                    show_dialog=True,
                ),
                status_text=(
                    _("Previewing quick fix '{}'...").format(fix_action)
                    if dry_run
                    else _("Running quick fix '{}'...").format(fix_action)
                ),
                cancellable=dry_run,
            )

        def _open_gnome_tool(self, tool_id: str) -> None:
            try:
                self.controller.launch_gnome_tool(tool_id)
            except (ValueError, FileNotFoundError) as exc:
                self._show_alert(_("Open Ubuntu Tool"), str(exc))

        # =====================================================================
        # Page 2: Applications (Installed Apps, Package Sources, Web Browsers)
        # =====================================================================

        def _build_apps_page(self) -> Gtk.Widget:
            outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
            self.apps_stack = Adw.ViewStack()
            stack = self.apps_stack
            switcher = Adw.ViewSwitcher()
            switcher.set_stack(stack)
            switcher.set_policy(Adw.ViewSwitcherPolicy.WIDE)
            switcher.set_halign(Gtk.Align.CENTER)
            switcher.set_margin_top(8)
            switcher.set_margin_bottom(4)
            outer.append(switcher)
            outer.append(stack)

            # --- Sub-tab 1: Installed Applications ---
            inst_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            inst_box.set_margin_top(8)
            inst_box.set_margin_bottom(12)
            inst_box.set_margin_start(16)
            inst_box.set_margin_end(16)

            filter_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            self.apps_search = Gtk.SearchEntry()
            self.apps_search.set_placeholder_text(_("Search installed applications..."))
            self.apps_search.set_hexpand(True)
            self.apps_search.connect(
                "activate", lambda _e: self._trigger_auto_refresh(self._refresh_apps)
            )

            self._source_values: list[str | None] = [None, "apt", "flatpak", "snap", "appimage"]
            self.apps_source_dd = Gtk.DropDown.new_from_strings(
                [_("All Sources"), "APT", "Flatpak", "Snap", "AppImage"]
            )
            self.apps_source_dd.connect(
                "notify::selected", lambda *_a: self._trigger_auto_refresh(self._refresh_apps)
            )

            apps_refresh_btn = _make_button(_("Refresh"))
            apps_refresh_btn.connect("clicked", lambda _b: self._refresh_apps())
            filter_row.append(self.apps_search)
            filter_row.append(self.apps_source_dd)
            filter_row.append(apps_refresh_btn)
            inst_box.append(filter_row)

            toggles_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=16)
            self.apps_manual_only = Gtk.CheckButton(label=_("Manual APT only"))
            self.apps_manual_only.set_active(True)
            self.apps_show_system = Gtk.CheckButton(label=_("Show system packages & libraries"))
            self.apps_show_system.set_active(False)
            self.apps_manual_only.connect(
                "toggled", lambda _b: self._trigger_auto_refresh(self._refresh_apps)
            )
            self.apps_show_system.connect(
                "toggled", lambda _b: self._trigger_auto_refresh(self._refresh_apps)
            )
            toggles_row.append(self.apps_manual_only)
            toggles_row.append(self.apps_show_system)
            inst_box.append(toggles_row)

            self.apps_list = Gtk.ListBox()
            self.apps_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
            self.apps_list.add_css_class("boxed-list")
            self.apps_list.connect("row-selected", self._on_app_row_selected)
            apps_scroll = Gtk.ScrolledWindow()
            apps_scroll.set_vexpand(True)
            apps_scroll.set_child(self.apps_list)
            inst_box.append(apps_scroll)

            app_actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            app_actions.set_halign(Gtk.Align.END)
            add_appimage_btn = _make_button(_("Add AppImage..."), suggested=True)
            add_appimage_btn.set_tooltip_text(
                _(
                    "Copy any downloaded .AppImage into ~/Applications, make it executable, "
                    "and add it to the Application Menu."
                )
            )
            add_appimage_btn.connect("clicked", lambda _b: self._add_appimage_dialog())
            uninstall_btn = _make_button(_("Uninstall..."), destructive=True)
            uninstall_btn.connect("clicked", lambda _b: self._uninstall_selected_app())
            sandbox_btn = _make_button(_("Sandbox Permissions..."))
            sandbox_btn.connect("clicked", lambda _b: self._edit_selected_sandbox_permissions())
            deep_clean_btn = _make_button(_("Safe Deep-Clean..."))
            deep_clean_btn.connect("clicked", lambda _b: self._preview_selected_deep_clean())
            app_actions.append(add_appimage_btn)
            app_actions.append(uninstall_btn)
            app_actions.append(sandbox_btn)
            app_actions.append(deep_clean_btn)
            inst_box.append(app_actions)
            stack.add_titled_with_icon(
                inst_box, "installed", _("Installed Apps"), "application-x-executable-symbolic"
            )

            # --- Sub-tab 2: Package Sources (Flatpak / Snap) ---
            src_page = Adw.PreferencesPage()

            fp_group = Adw.PreferencesGroup(title=_("Official Ubuntu Flatpak + Flathub Setup"))
            src_refresh_btn = _make_button(_("Refresh Sources Status"))
            src_refresh_btn.connect("clicked", lambda _b: self._refresh_package_sources())
            fp_group.set_header_suffix(src_refresh_btn)
            self.fp_status_label = _make_info_card(
                _("Checking Flatpak, GNOME Software Flatpak plugin, and Flathub status...")
            )
            fp_group.add(self.fp_status_label)
            self.fp_setup_btn = _make_button(_("Install & Configure Flatpak + Flathub"), suggested=True)
            self.fp_setup_btn.connect("clicked", lambda _b: self._setup_flatpak())
            fp_group.add(_make_button_box([self.fp_setup_btn]))
            src_page.add(fp_group)

            snap_group = Adw.PreferencesGroup(
                title=_esc(_("Snap Management (Guided Safe Removal & Restore)")),
                description=_("Preserves ~/snap user data and pins 99-unikit-nosnap.pref; 100% reversible."),
            )
            self.snap_status_label = _make_info_card(
                _("Checking installed Snaps and preflight browser/store warnings...")
            )
            snap_group.add(self.snap_status_label)
            self.snap_confirm_switch = Adw.SwitchRow(
                title=_("Confirm removing all installed Snap apps"),
                subtitle=_("User data in ~/snap is preserved."),
            )
            self.snap_allow_no_browser = Adw.SwitchRow(
                title=_("Allow removal without a non-Snap web browser"),
                subtitle=_("Not recommended — install Firefox APT/Flatpak or Chrome first."),
            )
            snap_group.add(self.snap_confirm_switch)
            snap_group.add(self.snap_allow_no_browser)
            rm_snap_btn = _make_button(_("Remove Snap Safely..."), destructive=True)
            rm_snap_btn.connect("clicked", lambda _b: self._remove_snap())
            restore_snap_btn = _make_button(_("Re-enable Snap"))
            restore_snap_btn.connect("clicked", lambda _b: self._restore_snap())
            snap_group.add(_make_button_box([rm_snap_btn, restore_snap_btn]))
            src_page.add(snap_group)

            fonts_group = Adw.PreferencesGroup(
                title=_esc(_("Office & Windows Document Fonts")),
                description=_esc(
                    _(
                        "Open-source metric-compatible fonts (Carlito ≈ Calibri, Caladea ≈ Cambria, "
                        "Liberation2 ≈ Arial & Times New Roman) for LibreOffice. Never alters GNOME UI fonts."
                    )
                ),
            )
            self.office_fonts_status_label = _make_info_card(
                _("Checking installed Office-compatible font packages...")
            )
            fonts_group.add(self.office_fonts_status_label)
            self.office_fonts_install_btn = _make_button(_("Install Office Fonts"), suggested=True)
            self.office_fonts_install_btn.connect("clicked", lambda _b: self._install_office_fonts())
            fonts_group.add(_make_button_box([self.office_fonts_install_btn]))
            src_page.add(fonts_group)

            stack.add_titled_with_icon(
                src_page, "sources", _("Package Sources"), "system-software-install-symbolic"
            )

            # --- Sub-tab 3: Web Browsers ---
            br_page = Adw.PreferencesPage()
            br_ctrl = Adw.PreferencesGroup(title=_("Official Web Browsers"))
            br_refresh = _make_button(_("Refresh Browser Status"))
            br_refresh.connect("clicked", lambda _b: self._refresh_browsers_status())
            br_ctrl.set_header_suffix(br_refresh)
            self.browser_install_status_label = _make_info_card(
                _("Checking installed packaging formats for Firefox, Google Chrome, Brave, and Chromium...")
            )
            br_ctrl.add(self.browser_install_status_label)
            br_page.add(br_ctrl)

            br_act_group = Adw.PreferencesGroup(
                title=_("Install or Reinstall Official Browser"),
                description=_("Uses official vendor DEB822 APT repos (Architectures: amd64) or Flathub."),
            )
            self.browser_install_combo, self._browser_install_targets = _make_combo_row(
                _("Browser & Format"),
                [
                    (_("Firefox — APT (Official .deb)"), "firefox:apt"),
                    (_("Firefox — Flatpak"), "firefox:flatpak"),
                    (_("Google Chrome — APT (Official .deb)"), "google-chrome:apt"),
                    (_("Google Chrome — Flatpak"), "google-chrome:flatpak"),
                    (_("Brave — APT (Official .deb)"), "brave:apt"),
                    (_("Brave — Flatpak"), "brave:flatpak"),
                    (_("Chromium — Flatpak"), "chromium:flatpak"),
                ],
            )
            br_act_group.add(self.browser_install_combo)
            self.browser_install_btn = _make_button(_("Install Browser"), suggested=True)
            self.browser_install_btn.connect("clicked", lambda _b: self._install_selected_browser())
            br_act_group.add(_make_button_box([self.browser_install_btn]))
            br_page.add(br_act_group)
            stack.add_titled_with_icon(
                br_page, "browsers", _("Web Browsers"), "web-browser-symbolic"
            )

            # --- Sub-tab 4: Startup Apps (FreeDesktop Autostart) ---
            st_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            st_box.set_margin_top(8)
            st_box.set_margin_bottom(12)
            st_box.set_margin_start(16)
            st_box.set_margin_end(16)

            st_top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            self.startup_summary_label = Gtk.Label(
                label=_(
                    "Manage apps that start when you log in (~/.config/autostart/). "
                    "Essential GNOME, audio, and security daemons are hidden and protected."
                )
            )
            self.startup_summary_label.set_xalign(0.0)
            self.startup_summary_label.set_wrap(True)
            self.startup_summary_label.set_hexpand(True)
            self.startup_summary_label.add_css_class("dim-label")
            st_refresh_btn = _make_button(_("Refresh Startup Apps"))
            st_refresh_btn.connect("clicked", lambda _b: self._refresh_startup_apps())
            st_top.append(self.startup_summary_label)
            st_top.append(st_refresh_btn)
            st_box.append(st_top)

            self.startup_list = Gtk.ListBox()
            self.startup_list.set_selection_mode(Gtk.SelectionMode.NONE)
            self.startup_list.add_css_class("boxed-list")
            st_scroll = Gtk.ScrolledWindow()
            st_scroll.set_vexpand(True)
            st_scroll.set_child(self.startup_list)
            st_box.append(st_scroll)
            stack.add_titled_with_icon(
                st_box, "startup", _("Startup Apps"), "system-run-symbolic"
            )

            stack.connect("notify::visible-child-name", self._on_apps_subtab_changed)

            return outer

        def _on_app_row_selected(self, _box: Gtk.ListBox, row: Gtk.ListBoxRow | None) -> None:
            self._selected_app = getattr(row, "_app_obj", None) if row is not None else None

        def _refresh_apps(self) -> None:
            query = self.apps_search.get_text()
            src_idx = int(self.apps_source_dd.get_selected())
            source = self._source_values[src_idx] if 0 <= src_idx < len(self._source_values) else None
            manual_only = self.apps_manual_only.get_active()
            hide_system = not self.apps_show_system.get_active()

            def _done(apps: list[Any]) -> None:
                _clear_listbox(self.apps_list)
                self._selected_app = None
                self._app_rows = list(apps)
                for app in apps:
                    badge = SOURCE_BADGES.get(app.source, app.source.upper())
                    row = Adw.ActionRow(
                        title=_esc(app.name),
                        subtitle=_esc(f"[{badge}] {app.id}  •  v{app.version or 'unknown'}"),
                    )
                    size_lbl = Gtk.Label(label=format_bytes(app.size_bytes))
                    size_lbl.add_css_class("dim-label")
                    row.add_suffix(size_lbl)
                    row._app_obj = app  # type: ignore[attr-defined]
                    self.apps_list.append(row)
                note = (
                    _('Loaded {} application(s) (system libraries hidden).').format(len(apps))
                    if hide_system
                    else _('Loaded {} application(s).').format(len(apps))
                )
                self._set_status(note)

            self._start_worker(
                lambda token, _emit: self.controller.list_apps(
                    query=query,
                    source=source,
                    manual_only=manual_only,
                    hide_system_libraries=hide_system,
                    token=token,
                ),
                _done,
                status_text=_("Loading installed applications..."),
            )

        def _uninstall_selected_app(self) -> None:
            app = self._selected_app
            if app is None:
                self._show_alert(_("Uninstall Application"), _("Select an application first."))
                return

            def _done(preview: Any) -> None:
                self._open_uninstall_dialog(preview)

            self._start_worker(
                lambda token, _emit: self.controller.preview_uninstall(
                    app.source, app.id, token=token
                ),
                _done,
                status_text=_('Building uninstall preview for {}...').format(app.id),
            )

        def _open_uninstall_dialog(self, preview: Any) -> None:
            badge = SOURCE_BADGES.get(preview.source, preview.source.upper())
            dlg = Adw.Window(
                transient_for=self,
                modal=True,
                title=_('Uninstall — {} ({})').format(preview.display_name, badge),
                default_width=620,
                default_height=520,
            )
            tv = Adw.ToolbarView()
            tv.add_top_bar(Adw.HeaderBar())
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
            box.set_margin_top(12)
            box.set_margin_bottom(12)
            box.set_margin_start(16)
            box.set_margin_end(16)

            note = (
                _("AppImage files and desktop entries will be moved to Trash.")
                if preview.trash_first
                else (
                    _("Uninstalling requires administrator authorization via PolicyKit.")
                    if preview.requires_admin
                    else _("User-scoped Flatpak will be uninstalled without root access.")
                )
            )
            box.append(
                _make_info_card(
                    f"Application: {preview.display_name} ({badge})\n"
                    f"Estimated space freed: {format_bytes(preview.freed_bytes)}\n{note}"
                )
            )

            items_lbl = Gtk.Label(label=_('Items to remove ({}):').format(len(preview.items_to_remove)))
            items_lbl.set_xalign(0.0)
            box.append(items_lbl)

            items_view = Gtk.TextView()
            items_view.set_editable(False)
            items_view.get_buffer().set_text("\n".join(str(x) for x in preview.items_to_remove))
            items_scroll = Gtk.ScrolledWindow()
            items_scroll.set_min_content_height(110)
            items_scroll.set_vexpand(True)
            items_scroll.set_child(items_view)
            box.append(items_scroll)

            if preview.warnings:
                warn_lbl = Gtk.Label(label=_("Warnings & Safety Notes:"))
                warn_lbl.set_xalign(0.0)
                box.append(warn_lbl)
                warn_view = Gtk.TextView()
                warn_view.set_editable(False)
                warn_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
                warn_view.get_buffer().set_text("\n\n".join(f"! {w}" for w in preview.warnings))
                warn_scroll = Gtk.ScrolledWindow()
                warn_scroll.set_min_content_height(100)
                warn_scroll.set_vexpand(True)
                warn_scroll.set_child(warn_view)
                box.append(warn_scroll)

            purge_check = Gtk.CheckButton()
            if preview.source == "apt":
                purge_check.set_label(_("Also purge system configuration files (apt purge)"))
                box.append(purge_check)
            elif preview.source == "flatpak":
                purge_check.set_label(_("Also delete Flatpak app user data (~/.var/app/...)"))
                box.append(purge_check)
            elif preview.source == "snap":
                purge_check.set_label(_("Also purge Snap snapshot data (--purge)"))
                box.append(purge_check)

            dry_check = Gtk.CheckButton(label=_("Dry run (preview only, do not uninstall)"))
            dry_check.set_active(self._is_dry_run())
            box.append(dry_check)

            btn_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            btn_row.set_halign(Gtk.Align.END)
            cancel_btn = _make_button(_("Cancel"))
            cancel_btn.connect("clicked", lambda _b: dlg.close())
            ok_btn = _make_button(_("Uninstall"), destructive=True)
            if preview.blocked_packages:
                ok_btn.set_sensitive(False)
                dry_check.set_sensitive(False)
                purge_check.set_sensitive(False)

            def _on_confirm(_b: Gtk.Button) -> None:
                purge = purge_check.get_active()
                dry_run = dry_check.get_active()
                dlg.close()
                self._start_worker(
                    lambda token, emit: self.controller.uninstall_app(
                        preview.source,
                        preview.app_id,
                        purge=purge,
                        dry_run=dry_run,
                        token=token,
                        on_event=emit,
                    ),
                    lambda events: self._report_job_result(
                        events,
                        _('Uninstall processed for {}.').format(preview.display_name),
                        refresh_cb=(None if dry_run else self._refresh_apps),
                        show_dialog=True,
                    ),
                    status_text=(
                        _("Previewing uninstall for {}...").format(preview.display_name)
                        if dry_run
                        else _("Uninstalling {} ({})...").format(
                            preview.display_name, preview.source.upper()
                        )
                    ),
                    cancellable=(dry_run or not preview.requires_admin),
                )

            ok_btn.connect("clicked", _on_confirm)
            btn_row.append(cancel_btn)
            btn_row.append(ok_btn)
            box.append(btn_row)
            tv.set_content(box)
            dlg.set_content(tv)
            dlg.present()

        def _preview_selected_deep_clean(self) -> None:
            app = self._selected_app
            if app is None:
                self._show_alert(_("Safe Deep-Clean"), _("Select an application first."))
                return

            def _done(preview: Any) -> None:
                dlg = Adw.Window(
                    transient_for=self,
                    modal=True,
                    title=_('Safe Deep-Clean — {}').format(preview.display_name),
                    default_width=580,
                    default_height=420,
                )
                tv = Adw.ToolbarView()
                tv.add_top_bar(Adw.HeaderBar())
                box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
                box.set_margin_top(12)
                box.set_margin_bottom(12)
                box.set_margin_start(16)
                box.set_margin_end(16)
                box.append(
                    _make_info_card(
                        f"{preview.warning}\n\n"
                        + _("Selected folders move to Trash so you can restore them from Files.")
                    )
                )

                checks: list[tuple[Gtk.CheckButton, Path]] = []
                list_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
                for item in preview.items:
                    lbl = f"{item.path}  ({format_bytes(item.size_bytes)})"
                    if not item.exists:
                        lbl += _("  [not found]")
                    cb = Gtk.CheckButton(label=lbl)
                    cb.set_active(item.exists)
                    cb.set_sensitive(item.exists)
                    list_box.append(cb)
                    checks.append((cb, item.path))
                scroll = Gtk.ScrolledWindow()
                scroll.set_vexpand(True)
                scroll.set_child(list_box)
                box.append(scroll)

                dry_cb = Gtk.CheckButton(label=_("Dry run (preview only, do not move files)"))
                dry_cb.set_active(self._is_dry_run())
                box.append(dry_cb)

                btn_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                btn_row.set_halign(Gtk.Align.END)
                cancel_btn = _make_button(_("Cancel"))
                cancel_btn.connect("clicked", lambda _b: dlg.close())
                ok_btn = _make_button(_("Move to Trash"), suggested=True)

                def _on_ok(_b: Gtk.Button) -> None:
                    selected = [p for cb, p in checks if cb.get_sensitive() and cb.get_active()]
                    dry_run = dry_cb.get_active()
                    dlg.close()
                    self._start_worker(
                        lambda token, emit: self.controller.run_deep_clean(
                            app.id,
                            selected_paths=selected,
                            dry_run=dry_run,
                            token=token,
                            on_event=emit,
                        ),
                        lambda events: self._report_job_result(
                            events, _("Safe Deep-Clean finished."), show_dialog=True
                        ),
                        status_text=_("Running Safe Deep-Clean..."),
                    )

                ok_btn.connect("clicked", _on_ok)
                btn_row.append(cancel_btn)
                btn_row.append(ok_btn)
                box.append(btn_row)
                tv.set_content(box)
                dlg.set_content(tv)
                dlg.present()

            self._start_worker(
                lambda token, _emit: self.controller.preview_deep_clean(app.id, token=token),
                _done,
                status_text=_('Inspecting leftover folders for {}...').format(app.id),
            )

        def _edit_selected_sandbox_permissions(self) -> None:
            app = self._selected_app
            if app is None:
                self._show_alert(_("Sandbox Permissions"), _("Select a Flatpak or Snap app first."))
                return
            if app.source not in {"flatpak", "snap"}:
                self._show_alert(
                    _("Sandbox Permissions"),
                    _("Sandbox permissions apply only to Flatpak and Snap applications."),
                )
                return

            def _done(permissions: list[Any]) -> None:
                if not permissions:
                    self._show_alert(
                        _("Sandbox Permissions"),
                        _('No configurable sandbox permissions found for {}.').format(app.id),
                    )
                    return
                dlg = Adw.Window(
                    transient_for=self,
                    modal=True,
                    title=_('Sandbox Permissions — {} ({})').format(app.id, app.source),
                    default_width=540,
                    default_height=420,
                )
                tv = Adw.ToolbarView()
                tv.add_top_bar(Adw.HeaderBar())
                box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
                box.set_margin_top(12)
                box.set_margin_bottom(12)
                box.set_margin_start(16)
                box.set_margin_end(16)

                checks: list[tuple[Gtk.CheckButton, str, bool]] = []
                perm_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
                for perm in permissions:
                    cb = Gtk.CheckButton(label=f"{perm.label} — {perm.description}")
                    cb.set_active(bool(perm.enabled))
                    perm_box.append(cb)
                    checks.append((cb, perm.id, bool(perm.enabled)))
                scroll = Gtk.ScrolledWindow()
                scroll.set_vexpand(True)
                scroll.set_child(perm_box)
                box.append(scroll)

                dry_cb = Gtk.CheckButton(label=_("Dry run (preview only)"))
                dry_cb.set_active(self._is_dry_run())
                box.append(dry_cb)

                btn_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                btn_row.set_halign(Gtk.Align.END)
                cancel_btn = _make_button(_("Cancel"))
                cancel_btn.connect("clicked", lambda _b: dlg.close())
                ok_btn = _make_button(_("Apply"), suggested=True)

                def _on_apply(_b: Gtk.Button) -> None:
                    changes = [
                        (pid, cb.get_active()) for cb, pid, init in checks if cb.get_active() != init
                    ]
                    dry_run = dry_cb.get_active()
                    dlg.close()
                    if not changes:
                        return

                    async def _apply_all(token: CancellationToken, emit: Any) -> list[ProgressEvent]:
                        all_events: list[ProgressEvent] = []
                        for pid, enabled in changes:
                            evs = await self.controller.toggle_sandbox_permission(
                                app.source,
                                app.id,
                                pid,
                                enabled=enabled,
                                dry_run=dry_run,
                                token=token,
                                on_event=emit,
                            )
                            all_events.extend(evs)
                        return all_events

                    self._start_worker(
                        _apply_all,
                        lambda events: self._report_job_result(
                            events,
                            _('Updated {} sandbox permission(s) for {}.').format(len(changes), app.id),
                            show_dialog=True,
                        ),
                        status_text=_("Updating sandbox permissions..."),
                    )

                ok_btn.connect("clicked", _on_apply)
                btn_row.append(cancel_btn)
                btn_row.append(ok_btn)
                box.append(btn_row)
                tv.set_content(box)
                dlg.set_content(tv)
                dlg.present()

            self._start_worker(
                lambda token, _emit: self.controller.list_sandbox_permissions(
                    app.source, app.id, token=token
                ),
                _done,
                status_text=_('Loading sandbox permissions for {}...').format(app.id),
            )

        def _refresh_package_sources(self) -> None:
            def _done(status: Any) -> None:
                self._last_sources_status = status
                fp = status.flatpak
                snap = status.snap
                self.fp_status_label.set_text(
                    f"{fp.summary}\n"
                    f"flatpak: {'installed' if fp.flatpak_installed else 'missing'} | "
                    f"gnome-software: {'installed' if fp.gnome_software_installed else 'missing'} | "
                    f"gnome-software-plugin-flatpak: {'installed' if fp.gnome_software_flatpak_installed else 'missing'} | "
                    f"Flathub: {'configured' if fp.flathub_configured else 'missing'}"
                )
                self.fp_setup_btn.set_label(
                    _("Verify / Update Flatpak & Flathub")
                    if fp.ready
                    else _("Install & Configure Flatpak + Flathub")
                )
                snap_lines = [snap.summary]
                if snap.installed_snaps:
                    snap_lines.append("Installed snaps: " + ", ".join(snap.installed_snaps))
                for w in snap.warnings:
                    snap_lines.append(f"! {w}")
                self.snap_status_label.set_text("\n".join(snap_lines))
                if status.office_fonts_installed:
                    self.office_fonts_status_label.set_text(
                        _(
                            "Status: Installed (fonts-crosextra-carlito, fonts-crosextra-caladea, "
                            "fonts-liberation2). LibreOffice documents using Calibri, Cambria, Arial, "
                            "or Times New Roman will keep accurate spacing."
                        )
                    )
                    self.office_fonts_install_btn.set_label(_("Office Fonts Installed"))
                    self.office_fonts_install_btn.set_sensitive(False)
                else:
                    missing_str = ", ".join(status.missing_office_fonts) or "office font packages"
                    self.office_fonts_status_label.set_text(
                        _(
                            "Status: Not installed (missing: {}). Click 'Install Office Fonts' "
                            "to install open-source Calibri/Cambria/Arial/Times equivalents without EULA prompts."
                        ).format(missing_str)
                    )
                    self.office_fonts_install_btn.set_label(_("Install Office Fonts"))
                    self.office_fonts_install_btn.set_sensitive(True)
                self._set_status(_("Package sources status updated."))

            self._start_worker(
                lambda token, _emit: self.controller.load_package_sources(token=token),
                _done,
                status_text=_("Inspecting Flatpak, Snap, and Office fonts status..."),
            )

        def _install_office_fonts(self) -> None:
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.install_office_fonts(
                    dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Office-compatible fonts installed."),
                    refresh_cb=self._refresh_package_sources,
                    show_dialog=True,
                ),
                status_text=(
                    _("Previewing Office fonts installation...")
                    if dry_run
                    else _("Installing open-source Office-compatible fonts...")
                ),
                cancellable=dry_run,
            )

        def _add_appimage_dialog(self) -> None:
            fd = Gtk.FileDialog(title=_("Select .AppImage File"))
            f_appimg = Gtk.FileFilter()
            f_appimg.set_name(_("AppImage Files (*.AppImage)"))
            f_appimg.add_pattern("*.AppImage")
            f_appimg.add_pattern("*.appimage")
            filters = Gio.ListStore.new(Gtk.FileFilter)
            filters.append(f_appimg)
            fd.set_filters(filters)

            def _on_picked(dialog: Gtk.FileDialog, async_res: Any) -> None:
                try:
                    gfile = dialog.open_finish(async_res)
                except Exception:  # noqa: BLE001 — user cancelled file picker
                    return
                if gfile is None or not gfile.get_path():
                    return
                chosen = Path(gfile.get_path())
                dry_run = self._is_dry_run()

                def _after_register(events: list[ProgressEvent]) -> None:
                    self._report_job_result(
                        events,
                        _("AppImage integrated."),
                        refresh_cb=self._refresh_apps,
                        show_dialog=True,
                    )
                    detail_ev = next((ev for ev in reversed(events) if ev.payload), None)
                    payload = detail_ev.payload if detail_ev else {}
                    if (
                        not dry_run
                        and payload.get("ok") is True
                        and payload.get("fuse2_installed") is False
                    ):
                        def _install_fuse2() -> None:
                            self._start_worker(
                                lambda token, emit: self.controller.install_appimage_fuse2(
                                    dry_run=False, token=token, on_event=emit
                                ),
                                lambda evs: self._report_job_result(
                                    evs,
                                    _("libfuse2t64 installed."),
                                    show_dialog=True,
                                ),
                                status_text=_("Installing libfuse2t64 for AppImage compatibility..."),
                                cancellable=False,
                            )

                        self._confirm_dialog(
                            _("Install libfuse2t64 for AppImage Compatibility?"),
                            _(
                                "Your AppImage was added to ~/Applications and the Application Menu, "
                                "but 'libfuse2t64' is not installed on this system.\n\n"
                                "Some older AppImages require libfuse2t64 to launch. Install "
                                "libfuse2t64 now via PolicyKit? (Safe alongside fuse3 and Ubuntu GNOME.)"
                            ),
                            _install_fuse2,
                            confirm_label=_("Install libfuse2t64"),
                        )

                self._start_worker(
                    lambda token, emit: self.controller.register_appimage(
                        chosen, dry_run=dry_run, token=token, on_event=emit
                    ),
                    _after_register,
                    status_text=(
                        _("Previewing AppImage integration...")
                        if dry_run
                        else _("Copying AppImage to ~/Applications and adding menu entry...")
                    ),
                    cancellable=True,
                )

            fd.open(self, None, _on_picked)

        def _refresh_startup_apps(self) -> None:
            def _done(entries: list[Any]) -> None:
                _clear_listbox(self.startup_list)
                if not entries:
                    empty_row = Adw.ActionRow(
                        title=_("No user-manageable startup applications found"),
                        subtitle=_(
                            "Essential GNOME and system daemons are intentionally hidden and protected."
                        ),
                        use_markup=False,
                    )
                    self.startup_list.append(empty_row)
                    self._set_status(_("Startup applications checked (0 entries)."))
                    return

                for entry in entries:
                    state_txt = _("Enabled") if entry.enabled else _("Disabled")
                    scope_txt = _("User") if entry.scope == "user" else _("System")
                    sub_parts = [f"[{state_txt}]", f"{scope_txt} • {entry.desktop_id}"]
                    if entry.comment:
                        sub_parts.append(entry.comment)
                    row = Adw.ActionRow(
                        title=entry.name,
                        subtitle=" — ".join(sub_parts),
                        use_markup=False,
                    )
                    row.set_subtitle_lines(2)
                    toggle_btn = _make_button(
                        _("Disable") if entry.enabled else _("Enable"),
                        suggested=(not entry.enabled),
                    )
                    target_enabled = not entry.enabled
                    toggle_btn.connect(
                        "clicked",
                        lambda _b, did=entry.desktop_id, en=target_enabled: self._toggle_startup_app(
                            did, en
                        ),
                    )
                    row.add_suffix(toggle_btn)
                    self.startup_list.append(row)
                self._set_status(_("Loaded {} startup application(s).").format(len(entries)))

            self._start_worker(
                lambda token, _emit: self.controller.load_startup_apps(token=token),
                _done,
                status_text=_("Scanning FreeDesktop startup applications..."),
            )

        def _toggle_startup_app(self, desktop_id: str, enabled: bool) -> None:
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.set_startup_app_enabled(
                    desktop_id, enabled, dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Startup application updated."),
                    refresh_cb=self._refresh_startup_apps,
                    show_dialog=dry_run,
                ),
                status_text=(
                    _("Previewing startup app change...")
                    if dry_run
                    else _("Updating startup application...")
                ),
                cancellable=True,
            )

        def _setup_flatpak(self) -> None:
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.setup_flatpak(
                    dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Flatpak & Flathub setup processed."),
                    refresh_cb=self._refresh_package_sources,
                    show_dialog=True,
                ),
                status_text=_("Setting up Flatpak + GNOME Software plugin + Flathub..."),
                cancellable=dry_run,
            )

        def _remove_snap(self) -> None:
            dry_run = self._is_dry_run()
            if not dry_run and not self.snap_confirm_switch.get_active():
                self._show_alert(
                    _("Confirmation Required"),
                    _("Enable 'Confirm removing all installed Snap apps' before removing Snap."),
                )
                return
            allow_no_browser = self.snap_allow_no_browser.get_active()
            self._start_worker(
                lambda token, emit: self.controller.remove_snap(
                    allow_no_browser=allow_no_browser,
                    dry_run=dry_run,
                    token=token,
                    on_event=emit,
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Snap removal processed."),
                    refresh_cb=self._refresh_package_sources,
                    show_dialog=True,
                ),
                status_text=_("Safely removing Snap packages and writing APT pin..."),
                cancellable=dry_run,
            )

        def _restore_snap(self) -> None:
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.restore_snap(
                    dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Snap restoration processed."),
                    refresh_cb=self._refresh_package_sources,
                    show_dialog=True,
                ),
                status_text=_("Re-enabling Snap (removing nosnap pin & installing snapd)..."),
                cancellable=dry_run,
            )

        def _refresh_browsers_status(self) -> None:
            def _done(data: dict[str, Any]) -> None:
                browsers = list(data.get("browsers", []))
                self._last_browsers_status = browsers
                flathub_ready = bool(data.get("flathub_configured", False))
                lines = [
                    f"- {b.browser}: installed ({b.packaging.upper()})"
                    if b.installed
                    else f"- {b.browser}: not installed"
                    for b in browsers
                ]
                lines.append(
                    _("Flathub remote: {}").format(_("configured") if flathub_ready else _("missing"))
                )
                self.browser_install_status_label.set_text("\n".join(lines))
                self._set_status(_("Browser status updated."))

            self._start_worker(
                lambda token, _emit: self.controller.load_browsers_install_status(token=token),
                _done,
                status_text=_("Inspecting installed web browsers..."),
            )

        def _install_selected_browser(self) -> None:
            target = _combo_value(
                self.browser_install_combo, self._browser_install_targets, "firefox:apt"
            )
            browser, method = target.split(":", 1)
            dry_run = self._is_dry_run()

            def _execute() -> None:
                self._start_worker(
                    lambda token, emit: self.controller.install_browser(
                        browser, method=method, dry_run=dry_run, token=token, on_event=emit
                    ),
                    lambda events: self._report_job_result(
                        events,
                        _('{} ({}) installation processed.').format(browser, method.upper()),
                        refresh_cb=self._refresh_browsers_status,
                        show_dialog=True,
                    ),
                    status_text=(
                        _("Previewing {} ({})...").format(browser, method.upper())
                        if dry_run
                        else _("Installing {} ({})...").format(browser, method.upper())
                    ),
                    cancellable=dry_run,
                )

            if not dry_run and self._last_browsers_status:
                existing = next(
                    (b for b in self._last_browsers_status if b.browser == browser and b.installed),
                    None,
                )
                if existing is not None:
                    self._confirm_dialog(
                        _("Browser Already Installed"),
                        _('{} is already installed via {}.\n\nContinue installing the {} package?').format(browser, existing.packaging.upper(), method.upper()),
                        _execute,
                    )
                    return
            _execute()

        # =====================================================================
        # Page 3: 3-Stage Safe Cleaner
        # =====================================================================

        def _build_cleaner_page(self) -> Gtk.Widget:
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            box.set_margin_top(12)
            box.set_margin_bottom(12)
            box.set_margin_start(16)
            box.set_margin_end(16)

            self.cleaner_stage_label = Gtk.Label(
                label=_("Stage 1 of 3: Scan for safe cleanable items")
            )
            self.cleaner_stage_label.set_xalign(0.0)
            self.cleaner_stage_label.add_css_class("heading")
            box.append(self.cleaner_stage_label)

            top_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            self.cleaner_browser_opt = Gtk.CheckButton(
                label=_("Include browser web caches (Firefox, Chrome, Chromium, Brave)")
            )
            self.cleaner_browser_opt.set_hexpand(True)
            sel_all = _make_button(_("Select All"))
            sel_all.connect("clicked", lambda _b: self._set_cleaner_checks(True))
            sel_none = _make_button(_("Select None"))
            sel_none.connect("clicked", lambda _b: self._set_cleaner_checks(False))
            scan_btn = _make_button(_("Scan System"), suggested=True)
            scan_btn.connect("clicked", lambda _b: self._scan_cleaner())
            top_row.append(self.cleaner_browser_opt)
            top_row.append(sel_all)
            top_row.append(sel_none)
            top_row.append(scan_btn)
            box.append(top_row)

            self.cleaner_list = Gtk.ListBox()
            self.cleaner_list.set_selection_mode(Gtk.SelectionMode.NONE)
            self.cleaner_list.add_css_class("boxed-list")
            scroll = Gtk.ScrolledWindow()
            scroll.set_vexpand(True)
            scroll.set_child(self.cleaner_list)
            box.append(scroll)

            bottom_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            bottom_row.set_halign(Gtk.Align.END)
            exec_btn = _make_button(_("Execute Selected"), suggested=True)
            exec_btn.connect("clicked", lambda _b: self._execute_cleaner())
            bottom_row.append(exec_btn)
            box.append(bottom_row)
            return box

        def _set_cleaner_checks(self, state: bool) -> None:
            for cb, _cid in self._cleaner_checks:
                cb.set_active(state)

        def _scan_cleaner(self) -> None:
            include_browser = self.cleaner_browser_opt.get_active()

            def _done(candidates: list[Any]) -> None:
                _clear_listbox(self.cleaner_list)
                self._cleaner_checks.clear()
                total = sum(c.size_bytes for c in candidates)
                for cand in candidates:
                    row = Adw.ActionRow(
                        title=_esc(f"[{cand.category}] {cand.id}"),
                        subtitle=_esc(cand.impact_note),
                    )
                    cb = Gtk.CheckButton()
                    cb.set_active(True)
                    cb.set_valign(Gtk.Align.CENTER)
                    row.add_prefix(cb)
                    sz = Gtk.Label(label=format_bytes(cand.size_bytes))
                    sz.add_css_class("dim-label")
                    row.add_suffix(sz)
                    self.cleaner_list.append(row)
                    self._cleaner_checks.append((cb, cand.id))
                self.cleaner_stage_label.set_text(
                    _('Stage 2 of 3: Preview {} item(s) ({} reclaimable)').format(len(candidates), format_bytes(total))
                )
                self._set_status(_('Found {} cleanable item(s).').format(len(candidates)))

            self._start_worker(
                lambda token, _emit: self.controller.scan_cleaner(
                    include_browser_cache=include_browser, token=token
                ),
                _done,
                status_text=_("Scanning safe cleanable caches and logs..."),
            )

        def _execute_cleaner(self) -> None:
            selected = [cid for cb, cid in self._cleaner_checks if cb.get_active()]
            if not selected:
                self._show_alert(_("Safe Cleaner"), _("Select at least one item to clean."))
                return
            dry_run = self._is_dry_run()
            self.controller.preview_cleaner(selected)
            self.cleaner_stage_label.set_text(
                _('Stage 3 of 3: Executing cleanup for {} item(s)...').format(len(selected))
            )
            self._start_worker(
                lambda token, emit: self.controller.execute_cleaner(
                    dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Safe Cleaner completed."),
                    refresh_cb=(None if dry_run else self._scan_cleaner),
                    show_dialog=True,
                ),
                status_text=_("Running Safe Cleaner..."),
                cancellable=dry_run,
            )

        # =====================================================================
        # Page 4: GPU & Media Acceleration
        # =====================================================================

        def _build_gpu_page(self) -> Gtk.Widget:
            page = Adw.PreferencesPage()
            top = Adw.PreferencesGroup(title=_esc(_("GPU, Drivers & Hardware Video Acceleration")))
            refresh_btn = _make_button(_("Inspect GPU & VA-API"))
            refresh_btn.connect("clicked", lambda _b: self._refresh_gpu_media())
            top.set_header_suffix(refresh_btn)
            self.gpu_status_label = _make_info_card(
                _("Click 'Inspect GPU & VA-API' to detect Intel/AMD/NVIDIA GPUs, Secure Boot MOK, and VA-API.")
            )
            top.add(self.gpu_status_label)
            page.add(top)

            drv_group = Adw.PreferencesGroup(title=_("GPU Driver Switcher (ubuntu-drivers)"))
            self.gpu_driver_combo, self._gpu_driver_vals = _make_combo_row(
                _("Driver Flavor"),
                [
                    (_("NVIDIA Open Kernel Modules (nvidia-open — Recommended GTX 16+/RTX)"), "nvidia-open"),
                    (_("NVIDIA Proprietary (nvidia-proprietary — Legacy GTX/MX)"), "nvidia-proprietary"),
                    (_("Open-Source Nouveau (nouveau)"), "nouveau"),
                ],
            )
            drv_group.add(self.gpu_driver_combo)
            self.gpu_switch_btn = _make_button(_("Switch Driver"), suggested=True)
            self.gpu_switch_btn.connect("clicked", lambda _b: self._switch_gpu_driver())
            drv_group.add(_make_button_box([self.gpu_switch_btn]))
            page.add(drv_group)

            media_group = Adw.PreferencesGroup(
                title=_esc(_("Hardware Video Acceleration (VA-API) & Codecs"))
            )
            self.media_status_label = _make_info_card(
                _("Inspecting VA-API packages, video/render groups, OBS Studio, and Ubuntu Restricted Extras...")
            )
            media_group.add(self.media_status_label)
            self.media_combo, self._media_vals = _make_combo_row(
                _("VA-API Driver Preset"),
                [
                    (_("Intel VA-API Gen 8+ (intel-media-va-driver-non-free)"), "intel-modern"),
                    (_("Intel VA-API Legacy (i965-va-driver)"), "intel-legacy"),
                    (_("NVIDIA VA-API Bridge (nvidia-vaapi-driver)"), "nvidia-vaapi"),
                ],
            )
            media_group.add(self.media_combo)
            vaapi_btn = _make_button(_("Install VA-API Driver"), suggested=True)
            vaapi_btn.connect("clicked", lambda _b: self._install_media_preset(None))
            codecs_btn = _make_button(_("Install Ubuntu Restricted Extras (Codecs)"))
            codecs_btn.connect("clicked", lambda _b: self._install_media_preset("ubuntu-codecs"))
            media_group.add(_make_button_box([vaapi_btn, codecs_btn]))
            page.add(media_group)

            br_group = Adw.PreferencesGroup(title=_("Browser Hardware Video Acceleration"))
            self.browser_accel_label = _make_info_card(_("Click 'Inspect GPU & VA-API' to check browsers."))
            br_group.add(self.browser_accel_label)
            self.browser_accel_combo, self._browser_accel_vals = _make_combo_row(
                _("Browser"),
                [
                    ("Firefox", "firefox"),
                    ("Google Chrome", "google-chrome"),
                    ("Chromium", "chromium"),
                    ("Brave", "brave"),
                ],
            )
            br_group.add(self.browser_accel_combo)
            br_en = _make_button(_("Enable VA-API"), suggested=True)
            br_en.connect("clicked", lambda _b: self._apply_browser_accel(reset=False))
            br_rst = _make_button(_("Reset to Default"))
            br_rst.connect("clicked", lambda _b: self._apply_browser_accel(reset=True))
            br_group.add(_make_button_box([br_en, br_rst]))
            page.add(br_group)

            mic_group = Adw.PreferencesGroup(
                title=_esc(_("Built-in Microphone Clean DSP (PipeWire WebRTC — User-Space)")),
                description=_esc(
                    _(
                        "Fixes muffled/phase-inverted laptop mics, DC offset, fan rumble, echo, "
                        "and keyboard clicks via ~/.config/pipewire/pipewire.conf.d/ "
                        "(zero root required; reversible via Trash)."
                    )
                ),
            )
            self.mic_status_row = Adw.ActionRow(
                title=_esc(_("Clean Mic DSP Status")),
                subtitle=_esc(_("Inspecting PipeWire ALSA microphones...")),
            )
            self.mic_status_row.set_subtitle_lines(0)
            mic_group.add(self.mic_status_row)
            self.mic_source_combo, self._mic_source_vals = _make_combo_row(
                _("Input Mic"),
                [(_("Auto-detect built-in ALSA mic"), "")],
            )
            mic_group.add(self.mic_source_combo)
            self.mic_channel_combo, self._mic_channel_vals = _make_combo_row(
                _("Capture Channel"),
                [
                    (_("FL Only — Fix Stereo Phase Inversion (Recommended)"), "fl"),
                    (_("FR Only — Right Capsule Only"), "fr"),
                    (_("Auto Mono — Keep Default Remix"), "auto"),
                ],
            )
            mic_group.add(self.mic_channel_combo)
            self.mic_gain_combo, self._mic_gain_vals = _make_combo_row(
                _("Raw Hardware Gain"),
                [
                    (_("28% Raw HW Gain (Disable Mic Boost — Recommended)"), "28"),
                    (_("50% Raw HW Gain"), "50"),
                    (_("Keep Current Hardware Gain"), "keep"),
                ],
            )
            mic_group.add(self.mic_gain_combo)
            self.mic_enable_btn = _make_button(_("Enable Clean Mic DSP"), suggested=True)
            self.mic_enable_btn.connect("clicked", lambda _b: self._enable_clean_mic())
            self.mic_disable_btn = _make_button(_("Revert to Default Mic"))
            self.mic_disable_btn.set_sensitive(False)
            self.mic_disable_btn.connect("clicked", lambda _b: self._disable_clean_mic())
            mic_group.add(_make_button_box([self.mic_enable_btn, self.mic_disable_btn]))
            page.add(mic_group)

            off_group = Adw.PreferencesGroup(
                title=_("Per-App Discrete GPU Offload (Wayland)"),
                description=_("Creates a local ~/.local/share/applications override with PrefersNonDefaultGPU=true."),
            )
            self.offload_entry = Adw.EntryRow(title=_("Desktop entry ID (e.g. blender.desktop)"))
            self.offload_nv_env = Adw.SwitchRow(title=_("Include NVIDIA PRIME env vars"))
            off_group.add(self.offload_entry)
            off_group.add(self.offload_nv_env)
            off_en = _make_button(_("Enable Offload"), suggested=True)
            off_en.connect("clicked", lambda _b: self._apply_offload(reset=False))
            off_rst = _make_button(_("Reset"))
            off_rst.connect("clicked", lambda _b: self._apply_offload(reset=True))
            off_group.add(_make_button_box([off_en, off_rst]))
            page.add(off_group)
            return page

        def _refresh_gpu_media(self) -> None:
            def _done(data: dict[str, Any]) -> None:
                self._last_gpu_overview = data
                gpus = data.get("gpus", ())
                active_nv = data.get("active_nvidia_driver")
                rec = data.get("driver_recommendation")
                sb = data.get("secure_boot")
                media = data.get("media_status")
                browsers = data.get("browser_statuses", ())

                gpus_str = (
                    ", ".join(f"{g.model} ({g.kernel_driver or 'none'})" for g in gpus)
                    or "None detected"
                )
                active_nv_text = active_nv.summary if active_nv is not None else "none"
                rec_flavor = (
                    rec.recommended_flavor.value
                    if rec is not None and rec.recommended_flavor is not None
                    else "nvidia-open"
                )
                sb_state = (
                    "enabled"
                    if (sb is not None and sb.enabled is True)
                    else ("disabled" if (sb is not None and sb.enabled is False) else "unknown")
                )
                sb_msg = sb.mok_notice if (sb is not None and sb.mok_notice) else "OK"
                media_summary = media.summary if media is not None else "unknown"
                lines = [
                    f"GPUs: {gpus_str}",
                    f"Active NVIDIA driver: {active_nv_text}",
                    f"Recommended driver: {rec_flavor}",
                    f"Secure Boot: {sb_state} — {sb_msg}",
                    f"VA-API: {media_summary}",
                ]
                self.gpu_status_label.set_text("\n".join(lines))
                _set_combo_value(self.gpu_driver_combo, self._gpu_driver_vals, rec_flavor)

                if media is not None:
                    installed_intel = ", ".join(media.installed_intel_vaapi_packages) or "none"
                    self.media_status_label.set_text(
                        f"Installed Intel VA-API: {installed_intel} "
                        f"(recommended: {media.recommended_intel_driver or 'n/a'})\n"
                        f"NVIDIA VA-API Bridge: "
                        f"{'installed' if media.nvidia_vaapi_installed else 'not installed'} | "
                        f"Ubuntu Restricted Extras: "
                        f"{'installed' if media.ubuntu_codecs_installed else 'not installed'}\n"
                        f"OBS Studio: APT={'installed' if media.obs_apt_installed else 'no'}, "
                        f"Flatpak={'installed' if media.obs_flatpak_installed else 'no'}"
                    )
                br_lines = [
                    f"- {b.browser} ({b.packaging}): {b.status.upper()} — {b.details}"
                    for b in browsers
                    if b.installed
                ] or [_("No supported browsers detected.")]
                self.browser_accel_label.set_text("\n".join(br_lines))

                mic = data.get("mic_status")
                if mic is not None:
                    default_in = mic.default_source or _("unknown")
                    self.mic_status_row.set_subtitle(
                        _esc(
                            _("Status: {}\nCurrent default input: {}").format(
                                mic.summary, default_in
                            )
                        )
                    )
                    src_labels = [_("Auto-detect built-in ALSA mic")]
                    src_vals = [""]
                    for src in mic.available_sources:
                        src_labels.append(src.name)
                        src_vals.append(src.name)
                    self._mic_source_vals = src_vals
                    self.mic_source_combo.set_model(Gtk.StringList.new(src_labels))
                    target_src = mic.configured_target or mic.recommended_source or ""
                    _set_combo_value(self.mic_source_combo, self._mic_source_vals, target_src)
                    _set_combo_value(
                        self.mic_channel_combo, self._mic_channel_vals, mic.configured_channel
                    )
                    self.mic_enable_btn.set_label(
                        _("Re-apply Clean Mic DSP") if mic.active else _("Enable Clean Mic DSP")
                    )
                    self.mic_enable_btn.set_sensitive(
                        bool(mic.pactl_available and mic.available_sources)
                    )
                    self.mic_disable_btn.set_sensitive(
                        bool(mic.config_present or mic.node_active)
                    )

                self._set_status(_("GPU and VA-API diagnostics updated."))

            self._start_worker(
                lambda token, _emit: self.controller.load_gpu_media(token=token),
                _done,
                status_text=_("Inspecting GPUs, drivers, and VA-API..."),
            )

        def _switch_gpu_driver(self) -> None:
            flavor = _combo_value(self.gpu_driver_combo, self._gpu_driver_vals, "nvidia-open")
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.switch_gpu_driver(
                    flavor, dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("GPU driver '{}' processed.").format(flavor),
                    refresh_cb=self._refresh_gpu_media,
                    show_dialog=True,
                ),
                status_text=_('Switching GPU driver to {}...').format(flavor),
                cancellable=dry_run,
            )

        def _install_media_preset(self, explicit_preset: str | None) -> None:
            preset = explicit_preset or _combo_value(self.media_combo, self._media_vals, "intel-modern")
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.install_media_preset(
                    preset, dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Media preset '{}' processed.").format(preset),
                    refresh_cb=self._refresh_gpu_media,
                    show_dialog=True,
                ),
                status_text=_("Installing media preset '{}'...").format(preset),
                cancellable=dry_run,
            )

        def _apply_browser_accel(self, *, reset: bool) -> None:
            browser = _combo_value(self.browser_accel_combo, self._browser_accel_vals, "firefox")
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: (
                    self.controller.reset_browser_accel(
                        browser, dry_run=dry_run, token=token, on_event=emit
                    )
                    if reset
                    else self.controller.configure_browser_accel(
                        browser, dry_run=dry_run, token=token, on_event=emit
                    )
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Browser acceleration updated for {}.").format(browser),
                    refresh_cb=self._refresh_gpu_media,
                    show_dialog=True,
                ),
                status_text=_("Updating VA-API config for {}...").format(browser),
            )

        def _apply_offload(self, *, reset: bool) -> None:
            desktop_id = self.offload_entry.get_text().strip()
            if not desktop_id:
                self._show_alert(_("Per-App GPU Offload"), _("Enter a .desktop file name first."))
                return
            dry_run = self._is_dry_run()
            nv_env = self.offload_nv_env.get_active()
            self._start_worker(
                lambda token, emit: (
                    self.controller.reset_app_offload(
                        desktop_id, dry_run=dry_run, token=token, on_event=emit
                    )
                    if reset
                    else self.controller.apply_app_offload(
                        desktop_id,
                        use_nvidia_env=nv_env,
                        dry_run=dry_run,
                        token=token,
                        on_event=emit,
                    )
                ),
                lambda events: self._report_job_result(
                    events, _("Per-app GPU offload updated."), show_dialog=True
                ),
                status_text=_("Updating GPU offload for {}...").format(desktop_id),
            )

        def _enable_clean_mic(self) -> None:
            dry_run = self._is_dry_run()
            src_raw = _combo_value(self.mic_source_combo, self._mic_source_vals, "")
            source_name = src_raw or None
            channel = _combo_value(self.mic_channel_combo, self._mic_channel_vals, "fl")
            gain_raw = _combo_value(self.mic_gain_combo, self._mic_gain_vals, "28")
            hw_gain: int | None = None if gain_raw == "keep" else int(gain_raw)
            self._start_worker(
                lambda token, emit: self.controller.enable_clean_mic(
                    source_name=source_name,
                    channel_mode=channel,
                    hw_gain_percent=hw_gain,
                    dry_run=dry_run,
                    token=token,
                    on_event=emit,
                ),
                lambda events: self._report_job_result(
                    events,
                    _("PipeWire WebRTC Clean Mic DSP updated."),
                    refresh_cb=self._refresh_gpu_media,
                    show_dialog=True,
                ),
                status_text=(
                    _("Previewing PipeWire WebRTC Clean Mic DSP...")
                    if dry_run
                    else _("Applying PipeWire WebRTC Clean Mic DSP and restarting PipeWire...")
                ),
                cancellable=dry_run,
            )

        def _disable_clean_mic(self) -> None:
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.disable_clean_mic(
                    dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("PipeWire Clean Mic DSP reverted to default microphone."),
                    refresh_cb=self._refresh_gpu_media,
                    show_dialog=True,
                ),
                status_text=(
                    _("Previewing PipeWire Clean Mic DSP revert...")
                    if dry_run
                    else _("Reverting PipeWire Clean Mic DSP and restarting PipeWire...")
                ),
                cancellable=dry_run,
            )

        # =====================================================================
        # Page 5: Gaming Setup (Steam, Hybrid GPU, Lutris, GameMode, MangoHud)
        # =====================================================================

        def _build_gaming_page(self) -> Gtk.Widget:
            page = Adw.PreferencesPage()
            top = Adw.PreferencesGroup(
                title=_esc(_("Ubuntu Gaming Readiness (i386, Multiverse, Vulkan & Wine)"))
            )
            refresh_btn = _make_button(_("Refresh Gaming Status"))
            refresh_btn.connect("clicked", lambda _b: self._refresh_gaming())
            top.set_header_suffix(refresh_btn)
            self.gaming_status_label = _make_info_card(
                _("Checking 32-bit multiarch, Vulkan, Steam, Lutris, GameMode, and MangoHud...")
            )
            top.add(self.gaming_status_label)
            page.add(top)

            steam_group = Adw.PreferencesGroup(title=_("Steam"))
            self.steam_combo, self._steam_vals = _make_combo_row(
                _("Steam Package Format"),
                [
                    (_("Native APT — Recommended (steam-installer + 32-bit Vulkan/GPU libs)"), "apt"),
                    (_("Flatpak — Flathub (com.valvesoftware.Steam + steam-devices)"), "flatpak"),
                ],
            )
            steam_group.add(self.steam_combo)
            steam_btn = _make_button(_("Install Steam"), suggested=True)
            steam_btn.connect("clicked", lambda _b: self._install_steam())
            steam_group.add(_make_button_box([steam_btn]))
            page.add(steam_group)

            self.hybrid_group = Adw.PreferencesGroup(
                title=_("Hybrid GPU / NVIDIA PRIME (Optimus)"),
                description=_(
                    "On dual-GPU laptops, keep Steam's UI on the Intel/AMD iGPU to save battery "
                    "while Vulkan/Proton games run on NVIDIA automatically."
                ),
            )
            self.hybrid_status_label = _make_info_card(_("Detected on dual-GPU laptops."))
            self.hybrid_group.add(self.hybrid_status_label)
            self.hybrid_combo, self._hybrid_vals = _make_combo_row(
                _("Steam GUI GPU Mode"),
                [
                    (_("Run Steam GUI on Intel/AMD iGPU (Recommended — Save Battery)"), "igpu"),
                    (_("Run Entire Steam Client on NVIDIA"), "nvidia"),
                ],
            )
            self.hybrid_group.add(self.hybrid_combo)
            hyb_apply = _make_button(_("Apply Steam GPU Mode"), suggested=True)
            hyb_apply.connect("clicked", lambda _b: self._apply_steam_gpu(reset=False))
            hyb_reset = _make_button(_("Reset to Default"))
            hyb_reset.connect("clicked", lambda _b: self._apply_steam_gpu(reset=True))
            hyb_copy = _make_button(_("Copy Steam NVIDIA Launch Option"))
            hyb_copy.connect("clicked", lambda _b: self._copy_steam_launch_option())
            self.hybrid_group.add(_make_button_box([hyb_apply, hyb_reset, hyb_copy]))
            self.hybrid_group.set_visible(False)
            page.add(self.hybrid_group)

            lutris_group = Adw.PreferencesGroup(title=_esc(_("Lutris & Performance Tools")))
            self.lutris_combo, self._lutris_vals = _make_combo_row(
                _("Lutris Package Format"),
                [
                    (_("Flatpak — Recommended upstream (Flathub net.lutris.Lutris)"), "flatpak"),
                    (_("Native APT (lutris + wine32:i386 + winetricks + 32-bit Vulkan)"), "apt"),
                ],
            )
            lutris_group.add(self.lutris_combo)
            lutris_btn = _make_button(_("Install Lutris"), suggested=True)
            lutris_btn.connect("clicked", lambda _b: self._install_lutris())
            extras_btn = _make_button(_("Install GameMode & MangoHud"))
            extras_btn.connect("clicked", lambda _b: self._install_gaming_extras())
            lutris_group.add(_make_button_box([lutris_btn, extras_btn]))
            page.add(lutris_group)
            return page

        def _refresh_gaming(self) -> None:
            def _done(st: Any) -> None:
                self._last_gaming_status = st
                lines = [
                    st.summary,
                    (f"i386 multiarch: {'enabled' if st.i386_enabled else 'disabled'} | "
                    f"multiverse: {'enabled' if st.multiverse_enabled else 'disabled'} | "
                    f"Flathub: {'configured' if st.flathub_configured else 'missing'}"),
                    (f"Vulkan 64-bit: {'yes' if st.vulkan_64_installed else 'no'} | "
                    f"Vulkan 32-bit: {'yes' if st.vulkan_32_installed else 'no'} | "
                    f"GameMode: {'yes' if st.gamemode_installed else 'no'} | "
                    f"MangoHud: {'yes' if st.mangohud_installed else 'no'}"),
                ]
                for w in st.warnings:
                    lines.append(f"! {w}")
                self.gaming_status_label.set_text("\n".join(lines))

                hyb = st.hybrid_gpu
                self.hybrid_group.set_visible(bool(hyb and hyb.is_hybrid_laptop))
                if hyb and hyb.is_hybrid_laptop:
                    self.hybrid_status_label.set_text(
                        f"PRIME Mode: {hyb.prime_mode} | "
                        f"switcherooctl: {'available' if hyb.switcheroo_available else 'missing'}\n"
                        f"iGPU: {hyb.igpu_model or 'unknown'} | "
                        f"dGPU: {hyb.dgpu_model or 'unknown'}\n"
                        f"Current Steam GUI Mode: {hyb.steam_gui_mode}\n"
                        f"Manual OpenGL Launch Option: {STEAM_NVIDIA_LAUNCH_OPTION}"
                    )
                    if hyb.steam_gui_mode in {"igpu", "nvidia"}:
                        _set_combo_value(self.hybrid_combo, self._hybrid_vals, hyb.steam_gui_mode)
                self._set_status(_("Gaming readiness status updated."))

            self._start_worker(
                lambda token, _emit: self.controller.load_gaming_status(token=token),
                _done,
                status_text=_("Inspecting Ubuntu gaming readiness..."),
            )

        def _install_steam(self) -> None:
            method = _combo_value(self.steam_combo, self._steam_vals, "apt")
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.install_steam(
                    method=method, dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _('Steam ({}) installation processed.').format(method.upper()),
                    refresh_cb=self._refresh_gaming,
                    show_dialog=True,
                ),
                status_text=_('Installing Steam ({})...').format(method.upper()),
                cancellable=dry_run,
            )

        def _install_lutris(self) -> None:
            method = _combo_value(self.lutris_combo, self._lutris_vals, "flatpak")
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.install_lutris(
                    method=method, dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _('Lutris ({}) installation processed.').format(method.upper()),
                    refresh_cb=self._refresh_gaming,
                    show_dialog=True,
                ),
                status_text=_('Installing Lutris ({})...').format(method.upper()),
                cancellable=dry_run,
            )

        def _install_gaming_extras(self) -> None:
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.install_gaming_extras(
                    dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("GameMode & MangoHud installation processed."),
                    refresh_cb=self._refresh_gaming,
                    show_dialog=True,
                ),
                status_text=_("Installing GameMode & MangoHud..."),
                cancellable=dry_run,
            )

        def _apply_steam_gpu(self, *, reset: bool) -> None:
            mode = _combo_value(self.hybrid_combo, self._hybrid_vals, "igpu")
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: (
                    self.controller.reset_steam_hybrid_gpu(
                        dry_run=dry_run, token=token, on_event=emit
                    )
                    if reset
                    else self.controller.set_steam_hybrid_gpu(
                        mode, dry_run=dry_run, token=token, on_event=emit
                    )
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Steam GPU mode updated."),
                    refresh_cb=self._refresh_gaming,
                    show_dialog=True,
                ),
                status_text=_("Updating Steam desktop GPU mode..."),
            )

        def _copy_steam_launch_option(self) -> None:
            clipboard = self.get_clipboard()
            if clipboard is not None:
                clipboard.set(STEAM_NVIDIA_LAUNCH_OPTION)
            self._show_toast(_('Copied: {}').format(STEAM_NVIDIA_LAUNCH_OPTION))

        # =====================================================================
        # Page 6: Power & Battery (Performance Profile + Lenovo Vantage Modes)
        # =====================================================================

        def _build_power_page(self) -> Gtk.Widget:
            page = Adw.PreferencesPage()
            top = Adw.PreferencesGroup(title=_esc(_("Laptop Power & Lenovo Battery Controls")))
            refresh_btn = _make_button(_("Refresh Power Status"))
            refresh_btn.connect("clicked", lambda _b: self._refresh_power())
            top.set_header_suffix(refresh_btn)
            self.power_status_label = _make_info_card(
                _("Checking thermal profile and Lenovo battery controls...")
            )
            top.add(self.power_status_label)
            page.add(top)

            prof_group = Adw.PreferencesGroup(title=_("Performance Profile"))
            self.power_profile_combo, self._power_profile_vals = _make_combo_row(
                _("Thermal / Power Profile"),
                [
                    (_("Low Power / Power Saver"), "low-power"),
                    (_("Balanced"), "balanced"),
                    (_("Performance"), "performance"),
                ],
            )
            prof_group.add(self.power_profile_combo)
            prof_btn = _make_button(_("Apply Profile"), suggested=True)
            prof_btn.connect("clicked", lambda _b: self._apply_power_profile())
            prof_group.add(_make_button_box([prof_btn]))
            page.add(prof_group)

            self.battery_group = Adw.PreferencesGroup(
                title=_esc(_("Lenovo Battery Charging Mode")),
                description=_esc(
                    _(
                        "Mutually exclusive modes for supported Lenovo IdeaPad/Legion "
                        "and ThinkPad laptops."
                    )
                ),
            )
            self.battery_mode_combo, self._battery_mode_vals = _make_combo_row(
                _("Charging Mode"),
                [
                    (_("Normal (Charge to 100%)"), "normal"),
                    (_("Conservation Mode (~60% Plugged-In Limit)"), "conservation"),
                    (_("Rapid Charge"), "rapid"),
                ],
            )
            self.battery_persist = Adw.SwitchRow(
                title=_("Persist charging mode across reboots"),
                subtitle=_("Creates unikit-battery-mode.service via PolicyKit daemon."),
            )
            self.battery_persist.set_active(
                self.controller.get_config().persist_battery_charging_mode
            )
            self.battery_group.add(self.battery_mode_combo)
            self.battery_group.add(self.battery_persist)
            dualboot_note = _make_info_card(
                _(
                    "Dual-boot tip: Lenovo charging modes sync with Windows (Lenovo Vantage) "
                    "in firmware. Turn off Persist above if you want Linux to follow changes "
                    "made in Windows (disable Windows Fast Startup for best consistency)."
                )
            )
            self.battery_group.add(dualboot_note)
            bat_btn = _make_button(_("Apply Battery Mode"), suggested=True)
            bat_btn.connect("clicked", lambda _b: self._apply_battery_mode())
            self.battery_group.add(_make_button_box([bat_btn]))
            self.battery_group.set_visible(False)
            page.add(self.battery_group)

            zram_group = Adw.PreferencesGroup(
                title=_esc(_("ZRAM Memory Compression (Anti-Freeze)")),
                description=_esc(
                    _(
                        "Uses official systemd-zram-generator (zstd, min(ram/2, 8 GiB), priority 100) "
                        "to keep your desktop responsive under heavy RAM load without modifying /etc/fstab or disk swap."
                    )
                ),
            )
            self.zram_status_label = _make_info_card(
                _("Checking ZRAM memory compression and RAM/swap status...")
            )
            zram_group.add(self.zram_status_label)
            self.zram_enable_btn = _make_button(_("Enable ZRAM"), suggested=True)
            self.zram_enable_btn.connect("clicked", lambda _b: self._set_zram_enabled(True))
            self.zram_disable_btn = _make_button(_("Disable ZRAM"))
            self.zram_disable_btn.connect("clicked", lambda _b: self._set_zram_enabled(False))
            zram_group.add(_make_button_box([self.zram_enable_btn, self.zram_disable_btn]))
            page.add(zram_group)
            return page

        def _refresh_power(self) -> None:
            def _done(pair: Any) -> None:
                st, zram_st = pair
                prof = st.current_profile.value if st.current_profile else "unknown"
                mode = (
                    st.current_charging_mode.value
                    if st.current_charging_mode
                    else ("unsupported" if not st.battery_controls_supported else "unknown")
                )
                supported_label = (
                    ", ".join(m.value for m in st.supported_charging_modes)
                    if st.supported_charging_modes
                    else "none"
                )
                lines = [
                    _("Hardware family: {}").format(st.vendor_family),
                    _("Performance profile: {}").format(prof),
                    _("Battery charging mode: {} (supported: {})").format(mode, supported_label),
                ]
                tel = getattr(st, "battery_telemetry", None)
                if tel is not None:
                    pct = f"{tel.percentage:.0f}%" if tel.percentage is not None else "unknown"
                    state_disp = tel.state.replace("-", " ").title()
                    if tel.state in {"pending-charge", "not-charging"} and mode == "conservation":
                        state_disp = _("{} — limit active").format(state_disp)
                    watts = (
                        f"{tel.energy_rate_watts:.1f} W"
                        if tel.energy_rate_watts is not None
                        else "n/a"
                    )
                    lines.append(
                        _("Battery: {} ({}) | Power draw: {}").format(pct, state_disp, watts)
                    )
                    health_bits: list[str] = []
                    if tel.health_percent is not None:
                        if tel.energy_full_wh is not None and tel.energy_full_design_wh is not None:
                            health_bits.append(
                                f"{tel.health_percent:.1f}% "
                                f"({tel.energy_full_wh:.1f} / {tel.energy_full_design_wh:.1f} Wh)"
                            )
                        else:
                            health_bits.append(f"{tel.health_percent:.1f}%")
                    if tel.charge_cycles is not None:
                        health_bits.append(_("Cycles: {}").format(tel.charge_cycles))
                    if health_bits:
                        lines.append(_("Battery health: {}").format(" | ".join(health_bits)))
                if mode == "conservation":
                    lines.append(
                        _(
                            "Note: Conservation mode limits charging around 55-60% "
                            "(or holds charge if battery is already above 60%)."
                        )
                    )
                self.power_status_label.set_text("\n".join(lines))

                profile_label_map = {
                    "low-power": _("Low Power / Power Saver"),
                    "balanced": _("Balanced"),
                    "performance": _("Performance"),
                }
                if st.available_profiles:
                    prof_vals = [p.value for p in st.available_profiles]
                    prof_labels = [profile_label_map.get(v, v) for v in prof_vals]
                    self._power_profile_vals = prof_vals
                    self.power_profile_combo.set_model(Gtk.StringList.new(prof_labels))
                if st.current_profile:
                    _set_combo_value(
                        self.power_profile_combo,
                        self._power_profile_vals,
                        st.current_profile.value,
                    )

                self.battery_group.set_visible(bool(st.battery_controls_supported))
                mode_label_map = {
                    "normal": _("Normal (Charge to 100%)"),
                    "conservation": _("Conservation Mode (~60% Plugged-In Limit)"),
                    "rapid": _("Rapid Charge"),
                }
                if st.supported_charging_modes:
                    mode_vals = [m.value for m in st.supported_charging_modes]
                    mode_labels = [mode_label_map.get(v, v) for v in mode_vals]
                    self._battery_mode_vals = mode_vals
                    self.battery_mode_combo.set_model(Gtk.StringList.new(mode_labels))
                if st.current_charging_mode:
                    _set_combo_value(
                        self.battery_mode_combo,
                        self._battery_mode_vals,
                        st.current_charging_mode.value,
                    )

                zram_lines = [zram_st.summary]
                if zram_st.disk_swap_bytes > 0:
                    zram_lines.append(
                        _("Existing disk swap: {} (preserved untouched)").format(
                            format_bytes(zram_st.disk_swap_bytes)
                        )
                    )
                self.zram_status_label.set_text("\n".join(zram_lines))
                self.zram_enable_btn.set_sensitive(not zram_st.active)
                self.zram_disable_btn.set_sensitive(
                    bool(zram_st.active or zram_st.dropin_present)
                )
                self._set_status(_("Power, battery, and ZRAM status updated."))

            async def _load_power_and_zram(token: CancellationToken, _emit: Any) -> tuple[Any, Any]:
                st = await self.controller.load_power(token=token)
                zram_st = await self.controller.load_zram_status(token=token)
                return st, zram_st

            self._start_worker(
                _load_power_and_zram,
                _done,
                status_text=_("Inspecting power profile, battery, and ZRAM status..."),
            )

        def _set_zram_enabled(self, enabled: bool) -> None:
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.set_zram_enabled(
                    enabled, dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _(
                        "ZRAM memory compression enabled."
                        if enabled
                        else "ZRAM memory compression disabled."
                    ),
                    refresh_cb=self._refresh_power,
                    show_dialog=True,
                ),
                status_text=(
                    _("Previewing ZRAM configuration...")
                    if dry_run
                    else (
                        _("Enabling ZRAM memory compression...")
                        if enabled
                        else _("Disabling ZRAM memory compression...")
                    )
                ),
                cancellable=dry_run,
            )

        def _apply_power_profile(self) -> None:
            profile = _combo_value(self.power_profile_combo, self._power_profile_vals, "balanced")
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.set_power_profile(
                    profile, dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Performance profile '{}' applied.").format(profile),
                    refresh_cb=self._refresh_power,
                ),
                status_text=_("Applying performance profile '{}'...").format(profile),
            )

        def _apply_battery_mode(self) -> None:
            mode = _combo_value(self.battery_mode_combo, self._battery_mode_vals, "conservation")
            persist = self.battery_persist.get_active()
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.set_charging_mode(
                    mode, persist=persist, dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Battery charging mode '{}' applied.").format(mode),
                    refresh_cb=self._refresh_power,
                ),
                status_text=_("Applying battery charging mode '{}'...").format(mode),
            )

        # =====================================================================
        # Page 7: Integrations & DNS (DNS, Waydroid + ARM, ZeroTier, Proton, KVM)
        # =====================================================================

        def _build_integrations_page(self) -> Gtk.Widget:
            outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)

            self.integ_stack = Adw.ViewStack()
            stack = self.integ_stack
            switcher = Adw.ViewSwitcher()
            switcher.set_stack(stack)
            switcher.set_policy(Adw.ViewSwitcherPolicy.WIDE)
            switcher.set_halign(Gtk.Align.CENTER)
            switcher.set_margin_top(8)
            switcher.set_margin_bottom(4)
            outer.append(switcher)
            outer.append(stack)

            # --- Sub-tab 1: Global Private DNS (DoT) ---
            dns_page = Adw.PreferencesPage()
            dns_group = Adw.PreferencesGroup(
                title=_("Global Private DNS (DNS-over-TLS)"),
                description=_("Writes /etc/systemd/resolved.conf.d/99-unikit-dns.conf without touching resolved.conf."),
            )
            dns_ref = _make_button(_("Refresh DNS Status"))
            dns_ref.connect("clicked", lambda _b: self._refresh_dns())
            dns_group.set_header_suffix(dns_ref)
            self.dns_status_label = _make_info_card(_("Checking systemd-resolved DNS status..."))
            dns_group.add(self.dns_status_label)
            self.dns_combo, self._dns_vals = _make_combo_row(
                _("DNS Preset"),
                [
                    (_("Automatic / ISP (Reset Drop-in)"), "automatic"),
                    (_("Cloudflare (1.1.1.1 DoT)"), "cloudflare"),
                    (_("Quad9 (9.9.9.9 DoT — Malware Blocking)"), "quad9"),
                    (_("AdGuard DNS (94.140.14.14 DoT)"), "adguard"),
                    (_("Google Public DNS (8.8.8.8 DoT)"), "google"),
                ],
            )
            dns_group.add(self.dns_combo)
            dns_apply = _make_button(_("Apply DNS Preset"), suggested=True)
            dns_apply.connect("clicked", lambda _b: self._apply_dns())
            dns_flush = _make_button(_("Flush DNS Cache"))
            dns_flush.connect("clicked", lambda _b: self._flush_dns())
            dns_group.add(_make_button_box([dns_apply, dns_flush]))
            dns_page.add(dns_group)
            stack.add_titled_with_icon(
                dns_page, "dns", _("Private DNS"), "network-server-symbolic"
            )

            # --- Sub-tab 2: Waydroid + ARM64/ARM32 ---
            wd_page = Adw.PreferencesPage()
            wd_ctrl = Adw.PreferencesGroup(title=_esc(_("Waydroid Status & Session Control")))
            wd_ref = _make_button(_("Refresh Waydroid"))
            wd_ref.connect("clicked", lambda _b: self._handle_waydroid_btn("refresh"))
            wd_ctrl.set_header_suffix(wd_ref)
            self.wd_status_label = _make_info_card(
                _("Checking Waydroid container, Wayland, and ARM64/ARM32 status...")
            )
            wd_ctrl.add(self.wd_status_label)
            wd_btns_1 = []
            for lbl, act in (
                (_("Start"), "start"),
                (_("Stop"), "stop"),
                (_("Restart"), "restart"),
                (_("Open UI"), "show-ui"),
                (_("Fix UFW"), "fix"),
            ):
                b = _make_button(lbl)
                b.connect("clicked", lambda _b, a=act: self._handle_waydroid_btn(a))
                wd_btns_1.append(b)
            wd_ctrl.add(_make_button_box(wd_btns_1))
            mw_on = _make_button(_("Enable Multi-Window"))
            mw_on.connect("clicked", lambda _b: self._toggle_waydroid_multi_window(True))
            mw_off = _make_button(_("Disable Multi-Window"))
            mw_off.connect("clicked", lambda _b: self._toggle_waydroid_multi_window(False))
            apk_btn = _make_button(_("Install APK..."), suggested=True)
            apk_btn.connect("clicked", lambda _b: self._install_waydroid_apk())
            storage_btn = _make_button(_("Open Storage Folder"))
            storage_btn.set_tooltip_text(
                _(
                    "Open Waydroid Android internal storage (~/.local/share/waydroid/data/media/0) "
                    "in Files to transfer files easily"
                )
            )
            storage_btn.connect("clicked", lambda _b: self._open_waydroid_storage())
            wd_ctrl.add(_make_button_box([mw_on, mw_off, apk_btn, storage_btn]))
            wd_page.add(wd_ctrl)

            wd_gpu = Adw.PreferencesGroup(
                title=_esc(_("GPU Hardware Acceleration (iGPU / Discrete GPU)")),
                description=_esc(
                    _(
                        "Pins drm_device or SwiftShader software rendering in waydroid.cfg "
                        "and regenerates container config via waydroid upgrade -o."
                    )
                ),
            )
            self.wd_gpu_status_label = _make_info_card(
                _("Checking available GPUs (/dev/dri/renderD*) and Waydroid drm_device...")
            )
            wd_gpu.add(self.wd_gpu_status_label)
            self.wd_gpu_combo, self._wd_gpu_vals = _make_combo_row(
                _("Target GPU Mode"),
                [
                    (
                        _("Integrated GPU — Intel/AMD iGPU (Recommended for Hybrid Laptops)"),
                        "igpu",
                    ),
                    (
                        _("Discrete GPU — AMD Radeon / Intel Arc / Nouveau dGPU"),
                        "dgpu",
                    ),
                    (_("Automatic — Waydroid Default Detection"), "auto"),
                    (
                        _("Software Rendering — SwiftShader (NVIDIA-only / Fallback)"),
                        "software",
                    ),
                ],
            )
            wd_gpu.add(self.wd_gpu_combo)
            self.wd_gpu_apply_btn = _make_button(_("Apply Waydroid GPU"), suggested=True)
            self.wd_gpu_apply_btn.connect("clicked", lambda _b: self._apply_waydroid_gpu())
            self.wd_gpu_reset_btn = _make_button(_("Reset to Automatic"))
            self.wd_gpu_reset_btn.connect("clicked", lambda _b: self._reset_waydroid_gpu())
            wd_gpu.add(_make_button_box([self.wd_gpu_apply_btn, self.wd_gpu_reset_btn]))
            wd_page.add(wd_gpu)

            wd_setup = Adw.PreferencesGroup(
                title=_esc(_("Install & Initialize Waydroid (Official Ubuntu Repo)")),
                description=_("Uses official repo.waydro.id DEB822 repository and preserves existing Android images."),
            )
            self.wd_variant_combo, self._wd_variant_vals = _make_combo_row(
                _("Android 13 Image Variant"),
                [
                    (_("Android 13 + Google Play (GAPPS — Recommended)"), "gapps"),
                    (_("Android 13 Vanilla (No Google Services)"), "vanilla"),
                ],
            )
            wd_setup.add(self.wd_variant_combo)
            self.wd_setup_btn = _make_button(_("Install & Initialize Waydroid"), suggested=True)
            self.wd_setup_btn.connect("clicked", lambda _b: self._setup_waydroid())
            wd_setup.add(_make_button_box([self.wd_setup_btn]))
            wd_page.add(wd_setup)

            wd_arm = Adw.PreferencesGroup(
                title=_esc(_("ARM64 & ARM32 APK Translation (libhoudini / libndk)")),
                description=_("SHA-256 verified non-destructive overlayfs installation; 100% reversible."),
            )
            self.wd_arm_status_label = _make_info_card(
                _("Checking CPU vendor (Intel/AMD) and active ARM translation layer...")
            )
            wd_arm.add(self.wd_arm_status_label)
            self.wd_arm_combo, self._wd_arm_vals = _make_combo_row(
                _("ARM Translation Layer"),
                [
                    (_("Intel libhoudini — ARM64 + ARM32 (Recommended for Intel)"), "libhoudini"),
                    (_("Google libndk — ARM64 + ARM32 (Recommended for AMD; Intel alt)"), "libndk"),
                ],
            )
            wd_arm.add(self.wd_arm_combo)
            self.wd_arm_install_btn = _make_button(_("Install ARM Translation"), suggested=True)
            self.wd_arm_install_btn.connect("clicked", lambda _b: self._install_waydroid_arm())
            wd_arm_rm = _make_button(_("Remove ARM Layer"), destructive=True)
            wd_arm_rm.connect("clicked", lambda _b: self._remove_waydroid_arm())
            wd_arm.add(_make_button_box([self.wd_arm_install_btn, wd_arm_rm]))
            wd_page.add(wd_arm)
            stack.add_titled_with_icon(wd_page, "waydroid", _("Waydroid"), "phone-symbolic")

            # --- Sub-tab 3: ZeroTier ---
            zt_page = Adw.PreferencesPage()
            zt_group = Adw.PreferencesGroup(title=_("ZeroTier Virtual Networks"))
            zt_ref = _make_button(_("Refresh ZeroTier"))
            zt_ref.connect("clicked", lambda _b: self._refresh_zerotier())
            zt_group.set_header_suffix(zt_ref)
            self.zt_status_label = _make_info_card(_("Checking ZeroTier virtual networks and aliases..."))
            zt_group.add(self.zt_status_label)
            self.zt_net_entry = Adw.EntryRow(title=_("16-char Hex Network ID"))
            self.zt_alias_entry = Adw.EntryRow(title=_("Friendly Alias (optional)"))
            zt_group.add(self.zt_net_entry)
            zt_group.add(self.zt_alias_entry)
            zt_join = _make_button(_("Join Network"), suggested=True)
            zt_join.connect("clicked", lambda _b: self._join_zerotier())
            zt_leave = _make_button(_("Leave Network"), destructive=True)
            zt_leave.connect("clicked", lambda _b: self._leave_zerotier())
            zt_save_alias = _make_button(_("Save Alias"))
            zt_save_alias.connect("clicked", lambda _b: self._save_zerotier_alias())
            zt_group.add(_make_button_box([zt_join, zt_leave, zt_save_alias]))
            zt_page.add(zt_group)
            stack.add_titled_with_icon(
                zt_page, "zerotier", _("ZeroTier"), "network-vpn-symbolic"
            )

            # --- Sub-tab 4: Proton VPN ---
            pv_page = Adw.PreferencesPage()
            pv_group = Adw.PreferencesGroup(
                title=_esc(_("Proton VPN & WireGuard (Ubuntu NetworkManager)")),
                description=_("Imports WireGuard .conf into NetworkManager without logging PrivateKey."),
            )
            pv_ref = _make_button(_("Refresh Proton VPN"))
            pv_ref.connect("clicked", lambda _b: self._refresh_protonvpn())
            pv_group.set_header_suffix(pv_ref)
            self.pv_status_label = _make_info_card(_("Checking Proton VPN & WireGuard status..."))
            pv_group.add(self.pv_status_label)
            pv_imp = _make_button(_("Import WireGuard .conf..."), suggested=True)
            pv_imp.connect("clicked", lambda _b: self._import_proton_wg())
            pv_fix = _make_button(_("Fix Stuck Kill-Switch"), destructive=True)
            pv_fix.connect("clicked", lambda _b: self._fix_proton_killswitch())
            pv_group.add(_make_button_box([pv_imp, pv_fix]))
            pv_page.add(pv_group)
            stack.add_titled_with_icon(
                pv_page, "protonvpn", _("Proton VPN"), "security-high-symbolic"
            )

            # --- Sub-tab 5: Virt-Manager (KVM) ---
            vm_page = Adw.PreferencesPage()
            vm_group = Adw.PreferencesGroup(
                title=_("Virt-Manager (QEMU/KVM + libvirt)"),
                description=_("Installs qemu-system-x86, libvirt-daemon-system, OVMF UEFI, and swtpm TPM 2.0."),
            )
            vm_ref = _make_button(_("Refresh KVM Status"))
            vm_ref.connect("clicked", lambda _b: self._refresh_virtmanager())
            vm_group.set_header_suffix(vm_ref)
            self.vm_status_label = _make_info_card(
                _("Checking CPU VT-x/AMD-V, /dev/kvm, libvirtd, OVMF, swtpm, and virbr0 status...")
            )
            vm_group.add(self.vm_status_label)
            self.vm_setup_btn = _make_button(_("Install Virt-Manager & KVM Stack"), suggested=True)
            self.vm_setup_btn.connect("clicked", lambda _b: self._setup_virtmanager())
            vm_net = _make_button(_("Fix Default Network & UFW"))
            vm_net.connect("clicked", lambda _b: self._fix_virtmanager_network())
            vm_grp = _make_button(_("Add User to libvirt & kvm"))
            vm_grp.connect("clicked", lambda _b: self._fix_virtmanager_groups())
            vm_open = _make_button(_("Open Virt-Manager"))
            vm_open.connect("clicked", lambda _b: self._open_gnome_tool("virt-manager"))
            vm_group.add(_make_button_box([self.vm_setup_btn, vm_net, vm_grp, vm_open]))
            vm_page.add(vm_group)
            stack.add_titled_with_icon(
                vm_page, "virtmanager", _("Virt-Manager (KVM)"), "computer-symbolic"
            )
            stack.connect("notify::visible-child-name", self._on_integ_subtab_changed)

            return outer

        def _refresh_dns(self) -> None:
            def _done(st: Any) -> None:
                self.dns_status_label.set_text(
                    f"Active preset: {st.active_preset}\n{st.summary}"
                )
                _set_combo_value(self.dns_combo, self._dns_vals, st.active_preset)
                self._set_status(_("DNS status updated."))

            self._start_worker(
                lambda token, _emit: self.controller.load_dns_status(token=token),
                _done,
                status_text=_("Inspecting systemd-resolved DNS status..."),
            )

        def _apply_dns(self) -> None:
            preset = _combo_value(self.dns_combo, self._dns_vals, "automatic")
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.apply_dns_preset(
                    preset, dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events, _("DNS preset '{}' applied.").format(preset), refresh_cb=self._refresh_dns
                ),
                status_text=_("Applying DNS preset '{}'...").format(preset),
            )

        def _flush_dns(self) -> None:
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.flush_dns_cache(
                    dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(events, _("DNS cache flushed.")),
                status_text=_("Flushing DNS cache..."),
            )

        def _apply_waydroid_status(self, st: Any) -> None:
            self._last_waydroid_status = st
            init_str = (
                f"Initialized ({st.image_variant}, Android {st.android_version})"
                if st.initialized
                else "Not initialized"
            )
            self.wd_status_label.set_text(
                f"Installed: {st.installed} | Image: {init_str} | Wayland: {st.wayland_session}\n"
                f"Session: {st.session_status} | Container: {st.container_status} | "
                f"Multi-window: {st.multi_window_enabled}"
            )
            self.wd_setup_btn.set_label(
                _("Verify / Update Waydroid")
                if (st.installed and st.initialized)
                else _("Install & Initialize Waydroid")
            )
            arm_active = st.arm_translation if st.arm_translation != "none" else "Not installed"
            abis = st.abi_list or "x86_64, x86 only (install libhoudini or libndk for ARM64/ARM32 APKs)"
            self.wd_arm_status_label.set_text(
                f"Active ARM Translation: {arm_active} | OverlayFS: {'enabled' if st.mount_overlays else 'disabled'}\n"
                f"Detected CPU: {st.cpu_vendor.upper()} (Recommended: {st.recommended_arm_layer})\n"
                f"Configured ABIs: {abis}"
            )
            target = (
                st.arm_translation
                if st.arm_translation in {"libhoudini", "libndk"}
                else st.recommended_arm_layer
            )
            _set_combo_value(self.wd_arm_combo, self._wd_arm_vals, target)
            self.wd_arm_install_btn.set_label(
                _("Reinstall / Switch ARM Layer")
                if st.arm_translation in {"libhoudini", "libndk"}
                else _("Install ARM Translation")
            )

            mode_labels = {
                "igpu": _("Integrated GPU (iGPU)"),
                "dgpu": _("Discrete GPU (dGPU)"),
                "auto": _("Automatic (Waydroid default)"),
                "software": _("Software Rendering (SwiftShader)"),
                "custom": _("Custom ({})").format(st.drm_device),
            }
            cur_mode_label = mode_labels.get(st.gpu_mode, st.gpu_mode)
            rec_mode_label = mode_labels.get(st.recommended_gpu_mode, st.recommended_gpu_mode)
            drm_display = st.drm_device or _("automatic")
            gpu_lines = [
                _("Active GPU Mode: {} | drm_device: {} | Recommended: {}").format(
                    cur_mode_label, drm_display, rec_mode_label
                )
            ]
            if st.available_gpus:
                for gpu in st.available_gpus:
                    role_tag = "iGPU" if gpu.role == "igpu" else "dGPU"
                    compat = (
                        _("HW Accel Supported")
                        if gpu.waydroid_hw_supported
                        else _("Unsupported for Waydroid HW Accel (proprietary NVIDIA)")
                    )
                    gpu_lines.append(
                        f"- [{role_tag}] {gpu.model} ({gpu.driver}, {gpu.render_node}) — {compat}"
                    )
            else:
                gpu_lines.append(_("Detected GPUs: none reported via /dev/dri/by-path."))
            gpu_lines.append(
                _(
                    "Tip: On Intel/AMD + NVIDIA hybrid laptops, pin Waydroid to Integrated GPU "
                    "(iGPU) for smooth hardware acceleration. Discrete GPU acceleration works on "
                    "AMD Radeon, Intel Arc, or Nouveau dGPUs."
                )
            )
            self.wd_gpu_status_label.set_text("\n".join(gpu_lines))
            target_gpu_mode = (
                st.gpu_mode
                if st.gpu_mode in {"igpu", "dgpu", "auto", "software"}
                else st.recommended_gpu_mode
            )
            _set_combo_value(self.wd_gpu_combo, self._wd_gpu_vals, target_gpu_mode)

            self._set_status(_("Waydroid status updated."))

        def _handle_waydroid_btn(self, action: str) -> None:
            dry_run = self._is_dry_run()
            if action == "refresh":
                self._start_worker(
                    lambda token, _emit: self.controller.load_waydroid_status(token=token),
                    self._apply_waydroid_status,
                    status_text=_("Inspecting Waydroid & ARM translation status..."),
                )
            elif action == "fix":
                self._start_worker(
                    lambda token, emit: self.controller.fix_waydroid_network(
                        dry_run=dry_run, token=token, on_event=emit
                    ),
                    lambda events: self._report_job_result(
                        events,
                        _("Waydroid UFW fix processed."),
                        refresh_cb=lambda: self._handle_waydroid_btn("refresh"),
                    ),
                    status_text=_("Applying Waydroid UFW network rules..."),
                )
            elif action == "show-ui":
                self._start_worker(
                    lambda token, emit: self.controller.open_waydroid_ui(
                        dry_run=dry_run, token=token, on_event=emit
                    ),
                    lambda events: self._report_job_result(events, _("Waydroid UI launched.")),
                    status_text=_("Launching Waydroid Full UI..."),
                )
            else:
                self._start_worker(
                    lambda token, emit: self.controller.control_waydroid(
                        action, dry_run=dry_run, token=token, on_event=emit
                    ),
                    lambda events: self._report_job_result(
                        events,
                        _("Waydroid '{}' processed.").format(action),
                        refresh_cb=lambda: self._handle_waydroid_btn("refresh"),
                    ),
                    status_text=_("Running Waydroid '{}'...").format(action),
                )

        def _toggle_waydroid_multi_window(self, enabled: bool) -> None:
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.set_waydroid_multi_window(
                    enabled, dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Waydroid multi-window updated."),
                    refresh_cb=lambda: self._handle_waydroid_btn("refresh"),
                ),
                status_text=_("Updating Waydroid multi-window..."),
            )

        def _install_waydroid_apk(self) -> None:
            file_dialog = Gtk.FileDialog()
            file_dialog.set_title(_("Select Android APK File"))

            def _on_picked(dlg: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
                try:
                    gfile = dlg.open_finish(result)
                except Exception:  # noqa: BLE001
                    return
                if gfile is None or not gfile.get_path():
                    return
                apk_path = Path(gfile.get_path())
                dry_run = self._is_dry_run()
                self._start_worker(
                    lambda token, emit: self.controller.install_waydroid_apk(
                        apk_path, dry_run=dry_run, token=token, on_event=emit
                    ),
                    lambda events: self._report_job_result(
                        events, _("APK installation processed."), show_dialog=True
                    ),
                    status_text=_('Installing {} into Waydroid...').format(apk_path.name),
                )

            file_dialog.open(self, None, _on_picked)

        def _open_waydroid_storage(self) -> None:
            info = self.controller.inspect_waydroid_storage()
            state = info["state"]
            storage_path = info["storage_path"]

            if state == "accessible":
                try:
                    opened = self.controller.open_waydroid_storage()
                    self._show_toast(_("Opened Waydroid storage folder: {}").format(opened))
                except OSError as exc:
                    self._show_alert(_("Open Waydroid Storage"), str(exc))
                return

            if state == "permission-denied":
                dry_run = self._is_dry_run()

                def _run_grant() -> None:
                    def _after_grant(events: list[ProgressEvent]) -> None:
                        self._report_job_result(
                            events,
                            _("Waydroid storage access updated."),
                            show_dialog=True,
                        )
                        detail_ev = next((ev for ev in reversed(events) if ev.payload), None)
                        payload = detail_ev.payload if detail_ev else {}
                        if payload.get("ok") is True and not payload.get("dry_run"):
                            try:
                                opened = self.controller.open_waydroid_storage()
                                self._show_toast(
                                    _("Opened Waydroid storage folder: {}").format(opened)
                                )
                            except OSError as exc:
                                self._show_alert(_("Open Waydroid Storage"), str(exc))

                    self._start_worker(
                        lambda token, emit: self.controller.grant_waydroid_storage_access(
                            dry_run=dry_run, token=token, on_event=emit
                        ),
                        _after_grant,
                        status_text=(
                            _("Previewing Waydroid storage ACL access...")
                            if dry_run
                            else _("Granting safe POSIX ACL access to Waydroid internal storage...")
                        ),
                        cancellable=dry_run,
                    )

                self._confirm_dialog(
                    _("Grant Access to Waydroid Internal Storage"),
                    _(
                        "Waydroid's Android internal storage ({}) is currently owned by "
                        "Android's media user (UID 1023), so Files cannot open it yet.\n\n"
                        "Grant safe POSIX ACL access for your user (preserves Android ownership, "
                        "no chmod 777) and open it now?"
                    ).format(storage_path),
                    _run_grant,
                    confirm_label=_("Grant Access"),
                )
                return

            if state == "uninitialized":
                self._show_alert(
                    _("Waydroid Storage Not Initialized Yet"),
                    _(
                        "Android internal storage ({}) has not been created yet.\n\n"
                        "Start Waydroid at least once to initialize /sdcard. "
                        "Opening ~/.local/share/waydroid for now."
                    ).format(storage_path),
                )
                try:
                    self.controller.open_waydroid_storage(use_fallback=True)
                except OSError as exc:
                    self._show_alert(_("Open Waydroid Storage"), str(exc))
                return

            self._show_alert(
                _("Waydroid Storage Not Found"),
                _(
                    "No Waydroid user folder (~/.local/share/waydroid) was found yet.\n\n"
                    "Install, initialize, and start Waydroid at least once first."
                ),
            )

        def _setup_waydroid(self) -> None:
            variant = _combo_value(self.wd_variant_combo, self._wd_variant_vals, "gapps")
            dry_run = self._is_dry_run()

            def _run() -> None:
                self._start_worker(
                    lambda token, emit: self.controller.setup_waydroid(
                        variant=variant, dry_run=dry_run, token=token, on_event=emit
                    ),
                    lambda events: self._report_job_result(
                        events,
                        _('Waydroid ({}) setup processed.').format(variant.upper()),
                        refresh_cb=lambda: self._handle_waydroid_btn("refresh"),
                        show_dialog=True,
                    ),
                    status_text=_('Setting up Waydroid ({})...').format(variant.upper()),
                    cancellable=dry_run,
                )

            st = self._last_waydroid_status
            if not dry_run and st is not None and st.installed and st.initialized:
                self._confirm_dialog(
                    _("Waydroid Already Installed"),
                    _("Verify/update the official Waydroid package? Existing Android images are preserved."),
                    _run,
                )
                return
            _run()

        def _install_waydroid_arm(self) -> None:
            layer = _combo_value(self.wd_arm_combo, self._wd_arm_vals, "libhoudini")
            dry_run = self._is_dry_run()

            def _run() -> None:
                self._start_worker(
                    lambda token, emit: self.controller.install_waydroid_arm(
                        layer, dry_run=dry_run, token=token, on_event=emit
                    ),
                    lambda events: self._report_job_result(
                        events,
                        _('Waydroid {} ARM64/ARM32 installation processed.').format(layer),
                        refresh_cb=lambda: self._handle_waydroid_btn("refresh"),
                        show_dialog=True,
                    ),
                    status_text=_('Downloading & installing {} (verifying SHA-256)...').format(layer),
                    cancellable=dry_run,
                )

            st = self._last_waydroid_status
            if not dry_run and st is not None and st.arm_translation in {"libhoudini", "libndk"}:
                self._confirm_dialog(
                    _("Confirm ARM Translation Change"),
                    _('Waydroid currently uses {}. Continue installing {}? The previous layer will be cleanly removed first.').format(st.arm_translation, layer),
                    _run,
                )
                return
            _run()

        def _remove_waydroid_arm(self) -> None:
            dry_run = self._is_dry_run()

            def _run() -> None:
                self._start_worker(
                    lambda token, emit: self.controller.remove_waydroid_arm(
                        dry_run=dry_run, token=token, on_event=emit
                    ),
                    lambda events: self._report_job_result(
                        events,
                        _("Waydroid ARM translation removed."),
                        refresh_cb=lambda: self._handle_waydroid_btn("refresh"),
                        show_dialog=True,
                    ),
                    status_text=_("Removing Waydroid ARM translation layer..."),
                    cancellable=dry_run,
                )

            if not dry_run:
                self._confirm_dialog(
                    _("Remove Waydroid ARM Translation"),
                    _("Remove libhoudini/libndk overlay and restore native x86_64 properties?"),
                    _run,
                    confirm_label=_("Remove"),
                    destructive=True,
                )
                return
            _run()

        def _apply_waydroid_gpu(self) -> None:
            mode = _combo_value(self.wd_gpu_combo, self._wd_gpu_vals, "auto")
            self._run_waydroid_gpu_mode(mode)

        def _reset_waydroid_gpu(self) -> None:
            self._run_waydroid_gpu_mode("auto")

        def _run_waydroid_gpu_mode(self, mode: str) -> None:
            dry_run = self._is_dry_run()
            st = self._last_waydroid_status
            if not dry_run and mode == "dgpu" and st is not None:
                dgpu = next((g for g in st.available_gpus if g.role == "dgpu"), None)
                if dgpu is not None and not dgpu.waydroid_hw_supported:
                    self._show_alert(
                        _("Discrete GPU Unsupported by Waydroid"),
                        _(
                            "Your discrete GPU ({}) uses the proprietary '{}' driver, which "
                            "Waydroid does not support for Mesa/GBM hardware acceleration.\n\n"
                            "On hybrid laptops, select 'Integrated GPU (Intel/AMD iGPU)' for "
                            "smooth hardware acceleration, or choose 'Software Rendering "
                            "(SwiftShader)' on NVIDIA-only desktops."
                        ).format(dgpu.model, dgpu.driver),
                    )
                    return
            self._start_worker(
                lambda token, emit: self.controller.set_waydroid_gpu_mode(
                    mode, dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Waydroid GPU mode '{}' updated.").format(mode),
                    refresh_cb=lambda: self._handle_waydroid_btn("refresh"),
                    show_dialog=True,
                ),
                status_text=(
                    _("Previewing Waydroid GPU mode '{}'...").format(mode)
                    if dry_run
                    else _(
                        "Configuring Waydroid GPU mode '{}' and regenerating container config..."
                    ).format(mode)
                ),
                cancellable=dry_run,
            )

        def _refresh_zerotier(self) -> None:
            def _done(nets: list[Any]) -> None:
                if not nets:
                    self.zt_status_label.set_text(_("No joined ZeroTier networks (or zerotier-cli not installed)."))
                else:
                    lines = [
                        f"- {n.network_id} ({n.alias or n.name or 'unnamed'}) | "
                        f"{n.status} | {', '.join(n.assigned_ips) or 'no IP'}"
                        for n in nets
                    ]
                    self.zt_status_label.set_text("\n".join(lines))
                self._set_status(_("ZeroTier networks updated."))

            self._start_worker(
                lambda token, _emit: self.controller.list_zerotier_networks(token=token),
                _done,
                status_text=_("Listing ZeroTier networks..."),
            )

        def _join_zerotier(self) -> None:
            nid = self.zt_net_entry.get_text().strip()
            alias = self.zt_alias_entry.get_text().strip() or None
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.join_zerotier_network(
                    nid, alias=alias, dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events, _("ZeroTier join processed."), refresh_cb=self._refresh_zerotier
                ),
                status_text=_("Joining ZeroTier network..."),
            )

        def _leave_zerotier(self) -> None:
            nid = self.zt_net_entry.get_text().strip()
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.leave_zerotier_network(
                    nid, dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events, _("ZeroTier leave processed."), refresh_cb=self._refresh_zerotier
                ),
                status_text=_("Leaving ZeroTier network..."),
            )

        def _save_zerotier_alias(self) -> None:
            try:
                self.controller.set_zerotier_alias(
                    self.zt_net_entry.get_text().strip(),
                    self.zt_alias_entry.get_text().strip(),
                )
                self._show_toast(_("ZeroTier alias saved."))
                self._refresh_zerotier()
            except Exception as exc:  # noqa: BLE001
                self._show_alert(_("ZeroTier Alias"), str(exc))

        def _refresh_protonvpn(self) -> None:
            def _done(st: Any) -> None:
                wg_list = ", ".join(st.wireguard_connections) or "none"
                ks_list = ", ".join(st.killswitch_interfaces) or "none"
                self.pv_status_label.set_text(
                    f"Official app: {'installed' if st.official_app_installed else 'not installed'} | "
                    f"nmcli: {'available' if st.nmcli_available else 'missing'}\n"
                    f"WireGuard profiles: {wg_list}\n"
                    f"Stuck kill-switch links: {ks_list}"
                )
                self._set_status(_("Proton VPN status updated."))

            self._start_worker(
                lambda token, _emit: self.controller.load_protonvpn_status(token=token),
                _done,
                status_text=_("Inspecting Proton VPN status..."),
            )

        def _import_proton_wg(self) -> None:
            fd = Gtk.FileDialog()
            fd.set_title(_("Select WireGuard .conf Profile"))

            def _on_picked(dlg: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
                try:
                    gfile = dlg.open_finish(result)
                except Exception:  # noqa: BLE001
                    return
                if gfile is None or not gfile.get_path():
                    return
                dry_run = self._is_dry_run()
                self._start_worker(
                    lambda token, emit: self.controller.import_proton_wireguard(
                        Path(gfile.get_path()), dry_run=dry_run, token=token, on_event=emit
                    ),
                    lambda events: self._report_job_result(
                        events, _("WireGuard profile import processed."), show_dialog=True
                    ),
                    status_text=_("Importing WireGuard profile into Ubuntu NetworkManager..."),
                )

            fd.open(self, None, _on_picked)

        def _fix_proton_killswitch(self) -> None:
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.fix_proton_killswitch(
                    dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Proton VPN kill-switch fix processed."),
                    refresh_cb=self._refresh_protonvpn,
                    show_dialog=True,
                ),
                status_text=_("Cleaning stuck Proton VPN kill-switch connections..."),
            )

        def _refresh_virtmanager(self) -> None:
            def _done(st: Any) -> None:
                self._last_virtmanager_status = st
                lines = [
                    st.summary,
                    (f"CPU virt: {st.cpu_virt_extension or 'none'} | /dev/kvm: {st.dev_kvm_exists} | "
                    f"virt-manager: {st.virt_manager_installed} | libvirtd: {st.libvirtd_active}"),
                    (f"UEFI (ovmf): {st.ovmf_installed} | TPM 2.0 (swtpm): {st.swtpm_installed} | "
                    f"Groups: libvirt={st.user_in_libvirt_group}, kvm={st.user_in_kvm_group}"),
                    f"Default NAT network (virbr0): active={st.default_network_active}, autostart={st.default_network_autostart}",
                ]
                for w in st.warnings:
                    lines.append(f"! {w}")
                self.vm_status_label.set_text("\n".join(lines))
                self.vm_setup_btn.set_label(
                    _("Verify / Reconfigure Virt-Manager (KVM)")
                    if (st.virt_manager_installed and st.libvirt_daemon_installed)
                    else _("Install Virt-Manager & KVM Stack")
                )
                self._set_status(_("Virt-Manager KVM status updated."))

            self._start_worker(
                lambda token, _emit: self.controller.load_virtmanager_status(token=token),
                _done,
                status_text=_("Inspecting KVM / libvirt readiness..."),
            )

        def _setup_virtmanager(self) -> None:
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.setup_virtmanager(
                    dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Virt-Manager stack setup processed."),
                    refresh_cb=self._refresh_virtmanager,
                    show_dialog=True,
                ),
                status_text=_("Installing Virt-Manager, QEMU/KVM, libvirt, OVMF & swtpm..."),
                cancellable=dry_run,
            )

        def _fix_virtmanager_network(self) -> None:
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.fix_virtmanager_network(
                    dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Virt-Manager network fix processed."),
                    refresh_cb=self._refresh_virtmanager,
                    show_dialog=True,
                ),
                status_text=_("Configuring libvirt default NAT network (virbr0)..."),
            )

        def _fix_virtmanager_groups(self) -> None:
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.fix_virtmanager_groups(
                    dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _("Added user to libvirt & kvm groups (log out/in to apply)."),
                    refresh_cb=self._refresh_virtmanager,
                    show_dialog=True,
                ),
                status_text=_("Adding current user to libvirt and kvm groups..."),
            )

        # =====================================================================
        # Page 8: Backup & Restore
        # =====================================================================

        def _build_backup_page(self) -> Gtk.Widget:
            page = Adw.PreferencesPage()
            snap_group = Adw.PreferencesGroup(title=_esc(_("System Snapshots (Timeshift & Snapper)")))
            det_btn = _make_button(_("Detect Snapshot Tools"))
            det_btn.connect("clicked", lambda _b: self._detect_snapshots())
            snap_group.set_header_suffix(det_btn)
            self.backup_snap_label = _make_info_card(
                _("Click 'Detect Snapshot Tools' to check root filesystem (ext4/Btrfs) and Timeshift/Snapper readiness.")
            )
            snap_group.add(self.backup_snap_label)
            inst_ts = _make_button(_("Install Timeshift"), suggested=True)
            inst_ts.connect("clicked", lambda _b: self._install_snapshot_tool("timeshift"))
            inst_sn = _make_button(_("Install Snapper + Btrfs Assistant"))
            inst_sn.connect("clicked", lambda _b: self._install_snapshot_tool("snapper"))
            open_ts = _make_button(_("Open Timeshift"))
            open_ts.connect("clicked", lambda _b: self._open_timeshift_with_space_guard())
            open_ba = _make_button(_("Open Btrfs Assistant"))
            open_ba.connect("clicked", lambda _b: self._open_gnome_tool("btrfs-assistant"))
            snap_group.add(_make_button_box([inst_ts, inst_sn, open_ts, open_ba]))
            page.add(snap_group)

            bundle_group = Adw.PreferencesGroup(
                title=_esc(_("Lightweight App & Dotfile Metadata Backup")),
                description=_("Exports installed APT/Flatpak/Snap lists and dotfile SHA-256 metadata (zero secret contents)."),
            )
            exp_btn = _make_button(_("Export Backup JSON..."), suggested=True)
            exp_btn.connect("clicked", lambda _b: self._export_backup())
            insp_btn = _make_button(_("Inspect Backup JSON..."))
            insp_btn.connect("clicked", lambda _b: self._inspect_backup())
            bundle_group.add(_make_button_box([exp_btn, insp_btn]))
            page.add(bundle_group)
            return page

        def _detect_snapshots(self) -> None:
            def _done(readiness: Any) -> None:
                self._last_snapshot_readiness = readiness
                lines = [readiness.summary]
                if readiness.timeshift_configured:
                    if (
                        readiness.timeshift_target_mount
                        and readiness.timeshift_target_free_bytes is not None
                    ):
                        free_gib = readiness.timeshift_target_free_bytes / (1024**3)
                        space_tag = (
                            _("OK")
                            if readiness.timeshift_rsync_space_safe
                            else _("LOW SPACE WARNING")
                        )
                        lines.append(
                            _("Timeshift target: {} ({:.1f} GiB free — {})").format(
                                readiness.timeshift_target_mount, free_gib, space_tag
                            )
                        )
                    elif readiness.timeshift_target_mount is None:
                        lines.append(_("Timeshift target: configured drive not mounted"))
                for w in readiness.warnings:
                    lines.append(f"! {w}")
                self.backup_snap_label.set_text("\n".join(lines))
                self._set_status(_("Snapshot readiness updated."))

            self._start_worker(
                lambda token, _emit: self.controller.load_snapshot_readiness(token=token),
                _done,
                status_text=_("Inspecting filesystem and snapshot tools..."),
            )

        def _open_timeshift_with_space_guard(self) -> None:
            r = self._last_snapshot_readiness
            if r is not None and not r.timeshift_rsync_space_safe:
                free_bytes = (
                    r.timeshift_target_free_bytes
                    if r.timeshift_target_free_bytes is not None
                    else r.root_free_bytes
                )
                target = r.timeshift_target_mount or "/"
                free_str = (
                    f"{free_bytes / (1024**3):.1f} GiB" if free_bytes is not None else _("low")
                )
                self._confirm_dialog(
                    _("Low Disk Space Warning — Timeshift RSYNC"),
                    _(
                        "Your Timeshift RSYNC target ({}) currently has only {} free "
                        "(< 30 GiB / 20%).\n\n"
                        "Creating a Timeshift RSYNC snapshot on a low-space ext4 root partition "
                        "can fill '/' to 0 B and prevent Ubuntu from booting.\n\n"
                        "Recommended: select an external ext4 drive in Timeshift Settings or "
                        "free up disk space first. Open Timeshift anyway?"
                    ).format(target, free_str),
                    lambda: self._open_gnome_tool("timeshift"),
                    confirm_label=_("Open Anyway"),
                    destructive=True,
                )
                return
            self._open_gnome_tool("timeshift")

        def _install_snapshot_tool(self, tool: str) -> None:
            dry_run = self._is_dry_run()
            self._start_worker(
                lambda token, emit: self.controller.install_snapshot_tool(
                    tool, dry_run=dry_run, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(
                    events,
                    _('{} installation processed.').format(tool.title()),
                    refresh_cb=self._detect_snapshots,
                    show_dialog=True,
                ),
                status_text=_('Installing {}...').format(tool),
                cancellable=dry_run,
            )

        def _export_backup(self) -> None:
            fd = Gtk.FileDialog()
            fd.set_title(_("Export UniKit Backup JSON"))
            fd.set_initial_name("unikit-backup.json")

            def _on_saved(dlg: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
                try:
                    gfile = dlg.save_finish(result)
                except Exception:  # noqa: BLE001
                    return
                if gfile is None or not gfile.get_path():
                    return
                out_path = Path(gfile.get_path())
                self._start_worker(
                    lambda token, emit: self.controller.export_backup(
                        output_path=out_path, token=token, on_event=emit
                    ),
                    lambda events: self._report_job_result(
                        events, _('Exported backup to {}.').format(out_path), show_dialog=True
                    ),
                    status_text=_("Exporting application and dotfile metadata..."),
                )

            fd.save(self, None, _on_saved)

        def _inspect_backup(self) -> None:
            fd = Gtk.FileDialog()
            fd.set_title(_("Inspect UniKit Backup JSON"))

            def _on_opened(dlg: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
                try:
                    gfile = dlg.open_finish(result)
                except Exception:  # noqa: BLE001
                    return
                if gfile is None or not gfile.get_path():
                    return
                bundle_path = Path(gfile.get_path())

                def _done(bundle: Any) -> None:
                    pkg_counts = {k: len(v) for k, v in bundle.packages.items()}
                    self._show_alert(
                        _("Backup Bundle Summary"),
                        f"Host: {bundle.hostname}\n"
                        f"Created: {bundle.created_at}\n"
                        f"Packages: {pkg_counts}\n"
                        f"Dotfiles recorded: {len(bundle.dotfiles)}",
                    )

                self._start_worker(
                    lambda token, _emit: self.controller.inspect_backup(
                        bundle_path, token=token
                    ),
                    _done,
                    status_text=_("Inspecting backup bundle..."),
                )

            fd.open(self, None, _on_opened)

        # =====================================================================
        # Page 9: Settings
        # =====================================================================

        def _build_settings_page(self) -> Gtk.Widget:
            page = Adw.PreferencesPage()
            cfg = self.controller.get_config()
            group = Adw.PreferencesGroup(
                title=_esc(_("UniKit Preferences")),
                description=_esc(_("Saved atomically to $XDG_CONFIG_HOME/unikit/config.toml.")),
            )
            self.set_dry_run = Adw.SwitchRow(
                title=_esc(_("Default CLI / Core to Dry-Run mode")),
                subtitle=_esc(
                    _(
                        "Controls CLI defaults in config.toml. "
                        "The GUI always starts in Dry-Run Mode."
                    )
                ),
            )
            self.set_dry_run.set_active(cfg.default_dry_run)
            self.set_browser_clean = Adw.SwitchRow(
                title=_esc(_("Enable opt-in browser cache cleaning by default")),
            )
            self.set_browser_clean.set_active(cfg.enable_browser_cache_clean)
            self.set_output_combo, self._set_output_vals = _make_combo_row(
                _("Default CLI Output Format"),
                [("Text (human-readable)", "text"), ("JSON", "json")],
            )
            cur_fmt = (
                cfg.default_output_format.value
                if isinstance(cfg.default_output_format, OutputFormat)
                else str(cfg.default_output_format)
            )
            _set_combo_value(self.set_output_combo, self._set_output_vals, cur_fmt)
            self.set_backup_dir = Adw.EntryRow(title=_esc(_("Custom Backup Directory (optional)")))
            if cfg.custom_backup_dir:
                self.set_backup_dir.set_text(cfg.custom_backup_dir)

            group.add(self.set_dry_run)
            group.add(self.set_browser_clean)
            group.add(self.set_output_combo)
            group.add(self.set_backup_dir)
            save_btn = _make_button(_("Save Preferences"), suggested=True)
            save_btn.connect("clicked", lambda _b: self._save_settings())
            group.add(_make_button_box([save_btn]))
            page.add(group)
            return page

        def _save_settings(self) -> None:
            current = self.controller.get_config()
            fmt_raw = _combo_value(self.set_output_combo, self._set_output_vals, "text")
            backup_dir = self.set_backup_dir.get_text().strip() or None
            new_cfg = UniKitConfig(
                schema_version=current.schema_version,
                trash_first_deep_clean=current.trash_first_deep_clean,
                enable_browser_cache_clean=self.set_browser_clean.get_active(),
                auto_backup_before_major_ops=False,
                persist_battery_charging_mode=current.persist_battery_charging_mode,
                default_dry_run=self.set_dry_run.get_active(),
                auto_check_updates=current.auto_check_updates,
                audit_log_retention_limit=current.audit_log_retention_limit,
                default_output_format=OutputFormat(fmt_raw),
                preferred_charging_mode=current.preferred_charging_mode,
                preferred_performance_profile=current.preferred_performance_profile,
                custom_backup_dir=backup_dir,
            )
            self._start_worker(
                lambda token, emit: self.controller.save_config(
                    new_cfg, token=token, on_event=emit
                ),
                lambda events: self._report_job_result(events, _("Preferences saved.")),
                status_text=_("Saving preferences..."),
            )

        # =====================================================================
        # Page 10: Updates & About
        # =====================================================================

        def _build_updates_page(self) -> Gtk.Widget:
            page = Adw.PreferencesPage()
            cfg = self.controller.get_config()
            installed_ver = self.controller.get_installed_version()
            parsed = parse_semver(installed_ver) or (1, 0, 0)
            target_lts = lts_version_for_major(parsed[0])

            upd_group = Adw.PreferencesGroup(title=_esc(_("App Version & GitHub Updates")))
            self.updates_status_label = _make_info_card(
                _(
                    "Installed version: v{ver}\n"
                    "Release series: v{major}.x.x (Ubuntu {lts} LTS — GNOME)\n"
                    "Status: Not checked yet — click 'Check for Updates Now'."
                ).format(ver=installed_ver, major=parsed[0], lts=target_lts)
            )
            upd_group.add(self.updates_status_label)

            self.updates_auto_check_switch = Adw.SwitchRow(
                title=_("Automatically check GitHub Releases on startup"),
                subtitle=_("Read-only check at most once per 24 hours; silent when offline."),
                use_markup=False,
            )
            self._updating_auto_check_ui = True
            self.updates_auto_check_switch.set_active(bool(cfg.auto_check_updates))
            self._updating_auto_check_ui = False
            self.updates_auto_check_switch.connect(
                "notify::active", self._on_auto_check_updates_toggled
            )
            upd_group.add(self.updates_auto_check_switch)

            self.updates_install_btn = _make_button(_("Download & Install Update"), suggested=True)
            self.updates_install_btn.set_sensitive(False)
            self.updates_install_btn.set_tooltip_text(
                _(
                    "Downloads the matching .deb & SHA256SUMS.txt into a private temporary folder, "
                    "verifies SHA-256 + Ubuntu LTS compatibility, installs via PolicyKit APT, and "
                    "deletes all downloaded temporary files automatically."
                )
            )
            self.updates_install_btn.connect("clicked", lambda _b: self._install_app_update())

            self.updates_check_btn = _make_button(_("Check for Updates Now"))
            self.updates_check_btn.connect(
                "clicked",
                lambda _b: self._check_updates_interactive(force=True, allow_network=True),
            )
            self.updates_open_release_btn = _make_button(_("Open Release Page"))
            self.updates_open_release_btn.connect(
                "clicked", lambda _b: self._open_latest_release_url()
            )
            self.updates_copy_apt_btn = _make_button(_("Copy APT Install Command"))
            self.updates_copy_apt_btn.connect(
                "clicked", lambda _b: self._copy_update_apt_command()
            )
            upd_group.add(
                _make_button_box([self.updates_install_btn, self.updates_check_btn])
            )
            upd_group.add(
                _make_button_box([self.updates_open_release_btn, self.updates_copy_apt_btn])
            )
            page.add(upd_group)

            notes_group = Adw.PreferencesGroup(title=_("Latest Release Notes"))
            self.updates_notes_view = Gtk.TextView()
            self.updates_notes_view.set_editable(False)
            self.updates_notes_view.set_cursor_visible(False)
            self.updates_notes_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
            self.updates_notes_view.set_top_margin(10)
            self.updates_notes_view.set_bottom_margin(10)
            self.updates_notes_view.set_left_margin(12)
            self.updates_notes_view.set_right_margin(12)
            self.updates_notes_view.get_buffer().set_text(
                _("Click 'Check for Updates Now' to view the latest GitHub release notes.")
            )
            notes_scroll = Gtk.ScrolledWindow()
            notes_scroll.set_min_content_height(170)
            notes_scroll.set_vexpand(True)
            notes_scroll.add_css_class("card")
            notes_scroll.set_child(self.updates_notes_view)
            notes_group.add(notes_scroll)
            page.add(notes_group)

            about_group = Adw.PreferencesGroup(title=_("About UniKit"))
            about_card = _make_info_card(
                _(
                    "UniKit v{ver} — Native Ubuntu GNOME System Management Suite\n"
                    "Target series: v{major}.x.x -> Ubuntu {lts} LTS (GTK 4 + libadwaita)\n"
                    "License: GPL-3.0-or-later  •  Source: {repo}"
                ).format(ver=installed_ver, major=parsed[0], lts=target_lts, repo=GITHUB_REPO_URL)
            )
            about_group.add(about_card)
            repo_btn = _make_button(_("GitHub Repository"))
            repo_btn.connect("clicked", lambda _b: self._open_github_link(GITHUB_REPO_URL))
            releases_btn = _make_button(_("All Releases"))
            releases_btn.connect(
                "clicked", lambda _b: self._open_github_link(GITHUB_RELEASES_PAGE_URL)
            )
            issues_btn = _make_button(_("Report a Bug"))
            issues_btn.connect("clicked", lambda _b: self._open_github_link(GITHUB_ISSUES_URL))
            summary_btn = _make_button(_("Copy Safe System Summary"), suggested=True)
            summary_btn.set_tooltip_text(
                _(
                    "Copies a privacy-sanitized Markdown summary (strips username, hostname, "
                    "IPs, MACs, and emails) ready to paste into a GitHub bug report."
                )
            )
            summary_btn.connect("clicked", lambda _b: self._copy_safe_system_summary())
            about_group.add(_make_button_box([repo_btn, releases_btn]))
            about_group.add(_make_button_box([issues_btn, summary_btn]))
            page.add(about_group)
            return page

        def _apply_update_result(self, res: Any) -> None:
            self._last_update_result = res
            lines = [
                f"Installed version: v{res.current_version}",
                f"Release series: v{res.target_major}.x.x (Ubuntu {res.target_lts} LTS — GNOME)",
            ]
            if res.host_os_version:
                lines.append(
                    f"Host OS: Ubuntu {res.host_os_version} LTS "
                    f"(auto-aligned to v{res.target_major}.x.x series)"
                )
            lines.append(f"Status: {res.summary}")
            if res.checked_at:
                source_tag = "cached" if res.from_cache else "live"
                lines.append(f"Last checked: {res.checked_at} ({source_tag})")
            if res.update_available:
                lines.append(f"Manual APT command: {res.apt_install_command}")
            if res.next_major_version and res.next_major_lts:
                lines.append(
                    f"Next LTS series available: v{res.next_major_version} "
                    f"(Ubuntu {res.next_major_lts} LTS) — stay on v{res.target_major}.x.x "
                    f"while running Ubuntu {res.target_lts} LTS."
                )
            self.updates_status_label.set_text("\n".join(lines))

            if res.update_available and res.latest_version:
                self.updates_install_btn.set_label(
                    _("Download & Install v{}").format(res.latest_version)
                )
                self.updates_install_btn.set_sensitive(True)
                self.status_version_btn.set_label(
                    _("Update available: v{}").format(res.latest_version)
                )
                self.status_version_btn.remove_css_class("flat")
                self.status_version_btn.add_css_class("suggested-action")
                self.status_version_btn.add_css_class("pill")
                self.status_version_btn.set_tooltip_text(
                    _("New release v{} available — click to open Updates & About").format(
                        res.latest_version
                    )
                )
            else:
                self.updates_install_btn.set_label(_("Download & Install Update"))
                self.updates_install_btn.set_sensitive(False)
                self.status_version_btn.set_label(f"v{res.current_version}")
                self.status_version_btn.remove_css_class("suggested-action")
                self.status_version_btn.remove_css_class("pill")
                self.status_version_btn.add_css_class("flat")
                self.status_version_btn.set_tooltip_text(
                    _("UniKit version — click to open Updates & About")
                )

            if res.release_notes or res.release_title:
                header = res.release_title or f"UniKit v{res.latest_version or res.current_version}"
                pub = f"Published: {res.published_at}\n" if res.published_at else ""
                body = res.release_notes or _("No release notes provided for this tag.")
                self.updates_notes_view.get_buffer().set_text(f"{header}\n{pub}\n{body}")
            elif res.status == "offline":
                self.updates_notes_view.get_buffer().set_text(
                    _(
                        "Unable to reach GitHub Releases right now (offline or rate-limited).\n"
                        "You can retry anytime by clicking 'Check for Updates Now'."
                    )
                )

        def _start_silent_startup_update_check(self) -> bool:
            self._startup_update_source_id = None
            if self._closing or not self.controller.get_config().auto_check_updates:
                return False

            def _bg_thread() -> None:
                try:
                    res = asyncio.run(
                        self.controller.check_app_updates(force=False, allow_network=True)
                    )
                except Exception:  # noqa: BLE001 — startup check must remain silent offline
                    return

                def _on_main() -> bool:
                    if not self._closing:
                        self._apply_update_result(res)
                    return False

                GLib.idle_add(_on_main)

            threading.Thread(target=_bg_thread, daemon=True).start()
            return False

        def _refresh_updates_page(self) -> None:
            allow_net = self.controller.get_config().auto_check_updates
            if (
                self._last_update_result is not None
                and self._last_update_result.status != "not_checked"
            ):
                self._apply_update_result(self._last_update_result)
                return
            self._check_updates_interactive(force=False, allow_network=allow_net)

        def _check_updates_interactive(
            self,
            *,
            force: bool = True,
            allow_network: bool = True,
        ) -> None:
            def _done(res: Any) -> None:
                self._apply_update_result(res)
                self._set_status(res.summary)

            self._start_worker(
                lambda token, _emit: self.controller.check_app_updates(
                    force=force, allow_network=allow_network, token=token
                ),
                _done,
                status_text=_("Checking GitHub Releases for UniKit updates..."),
            )

        def _on_auto_check_updates_toggled(self, row: Adw.SwitchRow, _pspec: Any) -> None:
            if self._updating_auto_check_ui or self._closing:
                return
            enabled = bool(row.get_active())
            self._start_worker(
                lambda token, _emit: self.controller.set_auto_check_updates(enabled, token=token),
                lambda _events: self._show_toast(
                    _("Automatic GitHub update check enabled (once per 24h).")
                    if enabled
                    else _("Automatic GitHub update check disabled.")
                ),
                status_text=_("Saving update preference..."),
            )

        def _open_github_link(self, url: str) -> None:
            try:
                opened = self.controller.open_external_url(url)
                self._show_toast(_("Opened {}").format(opened))
            except (OSError, ValueError) as exc:
                self._show_alert(_("Open Link"), str(exc))

        def _open_latest_release_url(self) -> None:
            url = (
                self._last_update_result.release_url
                if self._last_update_result is not None
                else GITHUB_RELEASES_PAGE_URL
            )
            self._open_github_link(url)

        def _copy_update_apt_command(self) -> None:
            cmd = (
                self._last_update_result.apt_install_command
                if self._last_update_result is not None
                else f"sudo apt install ./unikit_{self.controller.get_installed_version()}-1_all.deb"
            )
            clipboard = self.get_clipboard()
            if clipboard is not None:
                clipboard.set(cmd)
            self._show_toast(_("Copied: {}").format(cmd))

        def _copy_safe_system_summary(self) -> None:
            def _done(summary_md: str) -> None:
                clipboard = self.get_clipboard()
                if clipboard is not None:
                    clipboard.set(summary_md)
                self._set_status(_("Copied privacy-sanitized system summary to clipboard."))
                self._show_alert(
                    _("Safe System Summary Copied"),
                    _(
                        "Copied to clipboard (username, hostname, IP/MAC, and emails stripped). "
                        "Paste directly into a GitHub Issue:\n\n{}"
                    ).format(summary_md.strip()),
                )

            self._start_worker(
                lambda token, _emit: self.controller.build_safe_system_summary(token=token),
                _done,
                status_text=_("Building privacy-sanitized system summary..."),
            )

        def _install_app_update(self) -> None:
            res = self._last_update_result
            if res is None or not res.update_available or not res.latest_version:
                self._show_alert(
                    _("Install Update"),
                    _("No newer release is currently available. Click 'Check for Updates Now' first."),
                )
                return

            target_ver = str(res.latest_version)
            dry_run = self._is_dry_run()

            def _run_install() -> None:
                def _after_install(events: list[ProgressEvent]) -> None:
                    detail_ev = next((ev for ev in reversed(events) if ev.payload), None)
                    payload = detail_ev.payload if detail_ev else {}
                    ok = bool(payload.get("ok", True))
                    msg = (
                        events[-2].message
                        if len(events) >= 2
                        else (events[-1].message if events else _("Update completed."))
                    )
                    self._set_status(msg)
                    if not ok:
                        self._show_alert(_("Update Failed"), msg)
                        return
                    if dry_run:
                        self._show_alert(_("Dry-Run Preview"), msg)
                        return

                    def _do_restart() -> None:
                        try:
                            self.controller.launch_fresh_gui()
                        except OSError as exc:
                            self._show_alert(_("Restart UniKit"), str(exc))
                            return
                        self.close()

                    self._confirm_dialog(
                        _("Update Installed — Restart UniKit?"),
                        _(
                            "{msg}\n\n"
                            "Restart UniKit now to run v{ver}?"
                        ).format(msg=msg, ver=target_ver),
                        _do_restart,
                        confirm_label=_("Restart Now"),
                    )

                self._start_worker(
                    lambda token, emit: self.controller.install_app_update(
                        target_ver, dry_run=dry_run, token=token, on_event=emit
                    ),
                    _after_install,
                    status_text=(
                        _("Previewing self-update to UniKit v{}...").format(target_ver)
                        if dry_run
                        else _("Downloading, verifying SHA-256, and installing UniKit v{}...").format(
                            target_ver
                        )
                    ),
                    cancellable=dry_run,
                )

            if dry_run:
                _run_install()
                return

            self._confirm_dialog(
                _("Download & Install UniKit v{}?").format(target_ver),
                _(
                    "UniKit will download the official v{ver} .deb and SHA256SUMS.txt from "
                    "GitHub Releases via the PolicyKit daemon, verify the SHA-256 checksum and "
                    "Ubuntu {lts} LTS compatibility, install via APT, and automatically delete "
                    "all temporary downloaded files afterward."
                ).format(ver=target_ver, lts=res.target_lts),
                _run_install,
                confirm_label=_("Download & Install"),
            )

    return UniKitMainWindow(controller, application)
