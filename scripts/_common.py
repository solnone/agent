"""Shared stdlib-only terminal color and stdout helpers for repo scripts."""

from __future__ import annotations

import os
import sys

ANSI_RED = "31"
ANSI_GREEN = "32"
ANSI_YELLOW = "33"
ANSI_CYAN = "36"


def supports_color() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def color(text: str, code: str) -> str:
    if not supports_color():
        return text
    return f"\033[{code}m{text}\033[0m"


def configure_stdout() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
