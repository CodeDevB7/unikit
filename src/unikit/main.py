"""Main CLI entry point for UniKit (`unikit` / `ukit`)."""

from __future__ import annotations

import sys

from unikit.interfaces.cli.commands import build_parser, run_cli

__all__ = ["build_parser", "main"]


def main(argv: list[str] | None = None) -> int:
    """Invoke the UniKit command-line interface."""
    return run_cli(argv)


if __name__ == "__main__":
    sys.exit(main())
