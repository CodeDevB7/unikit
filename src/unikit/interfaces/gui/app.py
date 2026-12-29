"""GUI entry point for `unikit-gui` using native Ubuntu GTK 4 + libadwaita."""

from __future__ import annotations

import contextlib
import importlib.resources
import sys

from unikit.interfaces.gui.controller import GuiController
from unikit.interfaces.gui.window import create_main_window


def _register_bundled_icon_theme() -> None:
    """Register bundled SVG icon search path when running uninstalled from source."""
    with contextlib.suppress(Exception):
        from gi.repository import Gdk, Gtk  # type: ignore[import-not-found]

        display = Gdk.Display.get_default()
        if display is None:
            return
        icon_theme = Gtk.IconTheme.get_for_display(display)
        data_root = importlib.resources.files("unikit.data")
        with importlib.resources.as_file(data_root) as data_dir:
            if data_dir.is_dir():
                icon_theme.add_search_path(str(data_dir))


def main(
    argv: list[str] | None = None,
    *,
    controller: GuiController | None = None,
) -> int:
    """Launch the native Ubuntu GNOME (GTK 4 + libadwaita) GUI via PyGObject."""
    try:
        import gi  # type: ignore[import-not-found]

        gi.require_version("Gtk", "4.0")
        gi.require_version("Adw", "1")
        from gi.repository import Adw, Gio  # type: ignore[import-not-found]
    except (ImportError, ValueError):
        print(
            "UniKit GUI requires GTK 4 and libadwaita (PyGObject). On Ubuntu, install:\n"
            "  sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1",
            file=sys.stderr,
        )
        return 1

    active_controller = controller or GuiController()
    app = Adw.Application(
        application_id="org.unikit.app",
        flags=Gio.ApplicationFlags.DEFAULT_FLAGS,
    )

    def _on_activate(application: Adw.Application) -> None:
        _register_bundled_icon_theme()
        existing = application.get_active_window()
        if existing is not None:
            existing.present()
            return
        window = create_main_window(active_controller, application=application)
        window.present()

    app.connect("activate", _on_activate)
    run_args = sys.argv if argv is None else ["unikit-gui", *argv]
    return int(app.run(run_args))


if __name__ == "__main__":
    sys.exit(main())
