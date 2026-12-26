"""Shared stdlib-only terminal color and stdout helpers for repo scripts."""

from __future__ import annotations

import json
import os
import sys
from typing import Any
import urllib.error
import urllib.request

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


def http_json_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
    timeout: int = 30,
    empty_default: Any = None,
    error_cls: type[Exception] = RuntimeError,
) -> Any:
    """Send an HTTP JSON request using stdlib urllib and decode the JSON body."""
    req_headers: dict[str, str] = {"Accept": "application/json"}
    if body is not None:
        req_headers["Content-Type"] = "application/json; charset=utf-8"
    if headers:
        req_headers.update(headers)

    data = (
        json.dumps(body, ensure_ascii=False).encode("utf-8")
        if body is not None
        else None
    )
    request = urllib.request.Request(
        url, data=data, headers=req_headers, method=method
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8")
            if not raw:
                return empty_default
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace").strip()
        raise error_cls(
            f"{method} {url} failed with HTTP {exc.code} {exc.reason}: {detail}"
        ) from exc
    except urllib.error.URLError as exc:
        raise error_cls(f"{method} {url} request failed: {exc.reason}") from exc
    except json.JSONDecodeError as exc:
        raise error_cls(f"{method} {url} returned invalid JSON: {exc}") from exc
