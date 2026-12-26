#!/usr/bin/env python3
"""List configured LLM provider settings and available models from provider APIs.

Reads configuration from environment variables and an optional `.env` file
(matching `crates/infrastructure/src/config.rs`), masks API keys, displays the
current provider/model settings, and queries the provider's model listing API
(`OpenAI`, `Gemini`, or `Sidrune`).

Compatible with Windows, macOS, and Linux using Python 3 standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Sequence

try:
    from _common import (
        ANSI_CYAN,
        ANSI_GREEN,
        ANSI_RED,
        ANSI_YELLOW,
        color as _color,
        configure_stdout,
    )
except ImportError:
    from scripts._common import (  # type: ignore[no-redef]
        ANSI_CYAN,
        ANSI_GREEN,
        ANSI_RED,
        ANSI_YELLOW,
        color as _color,
        configure_stdout,
    )


DEFAULT_ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
DEFAULT_PROD_ENV_PATH = Path(__file__).resolve().parent.parent / ".env.prod"

PROVIDER_DEFAULTS = {
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "model": "gpt-6-luna",
    },
    "gemini": {
        "base_url": "https://generativelanguage.googleapis.com/v1beta",
        "model": "gemini-3.5-flash-lite",
    },
    "sidrune": {
        "base_url": "https://global.sidrune.ai/v1",
        "model": "gpt-5.4-mini",
    },
}


def _mask_secret(value: str | None) -> str:
    if not value:
        return "(not set)"
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}...{value[-4:]}"


def _strip_quotes_and_comment(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        return ""
    if raw[0] in ('"', "'") and len(raw) >= 2:
        quote = raw[0]
        end = raw.find(quote, 1)
        if end != -1:
            return raw[1:end]
    if " #" in raw:
        raw = raw.split(" #", 1)[0].rstrip()
    return raw


def load_env_file(env_path: Path) -> dict[str, str]:
    """Parse a `.env` file into a key-value dict without mutating `os.environ`."""
    parsed: dict[str, str] = {}
    if not env_path.is_file():
        return parsed
    for line in env_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[len("export ") :].strip()
        if "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip()
        if key:
            parsed[key] = _strip_quotes_and_comment(value)
    return parsed


def normalize_provider(raw: str) -> str:
    value = raw.strip().lower()
    if value in ("sidrune", "sidrune-ai", "sidrune_ai"):
        return "sidrune"
    if value in ("mock", "openai", "gemini"):
        return value
    raise ValueError(
        f"Unsupported LLM_PROVIDER '{raw}', expected mock|openai|gemini|sidrune"
    )


def load_llm_config(env_path: Path) -> dict[str, Any]:
    """Resolve LLM configuration from OS environment variables and `.env`."""
    file_env = load_env_file(env_path)

    def get_var(key: str) -> str | None:
        val = os.environ.get(key)
        if val is not None and val.strip() != "":
            return val.strip()
        val = file_env.get(key)
        if val is not None and val.strip() != "":
            return val.strip()
        return None

    active_provider = normalize_provider(get_var("LLM_PROVIDER") or "mock")
    raw_fallback = get_var("LLM_FALLBACK_PROVIDER")
    fallback_provider = normalize_provider(raw_fallback) if raw_fallback else None
    return {
        "env_file": str(env_path) if env_path.is_file() else None,
        "active_provider": active_provider,
        "fallback_provider": fallback_provider,
        "providers": {
            "openai": {
                "api_key": get_var("OPENAI_API_KEY"),
                "base_url": PROVIDER_DEFAULTS["openai"]["base_url"],
                "model": get_var("OPENAI_MODEL") or PROVIDER_DEFAULTS["openai"]["model"],
            },
            "gemini": {
                "api_key": get_var("GEMINI_API_KEY"),
                "base_url": PROVIDER_DEFAULTS["gemini"]["base_url"],
                "model": get_var("GEMINI_MODEL") or PROVIDER_DEFAULTS["gemini"]["model"],
            },
            "sidrune": {
                "api_key": get_var("SIDRUNE_API_KEY"),
                "base_url": (
                    get_var("SIDRUNE_BASE_URL")
                    or PROVIDER_DEFAULTS["sidrune"]["base_url"]
                ).rstrip("/"),
                "model": get_var("SIDRUNE_MODEL") or PROVIDER_DEFAULTS["sidrune"]["model"],
            },
        },
    }


def _http_get_json(url: str, headers: dict[str, str], timeout: int) -> Any:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "refund-agent-list-llm-models/1.0",
            **headers,
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8")
            return json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"HTTP {exc.code} {exc.reason}: {err_body}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Request failed: {exc.reason}") from exc


def fetch_openai_compatible_models(
    base_url: str, api_key: str, timeout: int
) -> list[dict[str, Any]]:
    payload = _http_get_json(
        f"{base_url.rstrip('/')}/models",
        headers={"Authorization": f"Bearer {api_key}"},
        timeout=timeout,
    )
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        items = payload.get("data") or payload.get("models") or []
    else:
        items = []

    models: list[dict[str, Any]] = []
    for item in items:
        if isinstance(item, str):
            models.append({"id": item})
        elif isinstance(item, dict):
            model_id = item.get("id") or item.get("name")
            if not model_id:
                continue
            entry: dict[str, Any] = {"id": str(model_id)}
            if item.get("owned_by"):
                entry["owned_by"] = item["owned_by"]
            models.append(entry)
    return sorted(models, key=lambda m: m["id"])


MAX_GEMINI_PAGES = 50


def fetch_gemini_models(
    base_url: str, api_key: str, timeout: int
) -> list[dict[str, Any]]:
    models: list[dict[str, Any]] = []
    page_token: str | None = None
    seen_tokens: set[str] = set()

    for _ in range(MAX_GEMINI_PAGES):
        query = {"pageSize": "1000"}
        if page_token:
            query["pageToken"] = page_token
        url = f"{base_url.rstrip('/')}/models?{urllib.parse.urlencode(query)}"
        payload = _http_get_json(
            url,
            headers={"x-goog-api-key": api_key},
            timeout=timeout,
        )
        for item in payload.get("models", []):
            raw_name = str(item.get("name", ""))
            model_id = raw_name.removeprefix("models/")
            if not model_id:
                continue
            entry: dict[str, Any] = {"id": model_id}
            if item.get("displayName"):
                entry["display_name"] = item["displayName"]
            methods = item.get("supportedGenerationMethods")
            if isinstance(methods, list) and methods:
                entry["methods"] = methods
            models.append(entry)

        next_token = payload.get("nextPageToken")
        if not next_token:
            break
        if next_token in seen_tokens:
            raise RuntimeError(
                f"Gemini models pagination loop detected (repeated pageToken: {next_token})"
            )
        seen_tokens.add(next_token)
        page_token = next_token
    else:
        raise RuntimeError(
            f"Gemini models pagination exceeded safety limit ({MAX_GEMINI_PAGES} pages)"
        )

    return sorted(models, key=lambda m: m["id"])


def fetch_provider_models(
    provider: str, cfg: dict[str, Any], timeout: int
) -> list[dict[str, Any]]:
    api_key = cfg.get("api_key")
    if not api_key:
        env_key = f"{provider.upper()}_API_KEY"
        raise RuntimeError(f"{env_key} is not set")

    if provider in ("openai", "sidrune"):
        return fetch_openai_compatible_models(cfg["base_url"], api_key, timeout)
    if provider == "gemini":
        return fetch_gemini_models(cfg["base_url"], api_key, timeout)
    raise ValueError(f"Unsupported remote provider: {provider}")


def _suggest_alternatives(configured: str, available_ids: list[str], limit: int = 5) -> list[str]:
    tokens = [tok for tok in configured.lower().replace("_", "-").split("-") if len(tok) >= 3]
    scored = [
        (sum(1 for tok in tokens if tok in model_id.lower()), model_id)
        for model_id in available_ids
    ]
    matched = [model_id for score, model_id in sorted(scored, key=lambda pair: (-pair[0], pair[1])) if score > 0]
    return (matched or available_ids)[:limit]


def _print_config_summary(config: dict[str, Any]) -> None:
    print(_color("=== Current LLM Configuration ===", ANSI_CYAN))
    print(f"Env file        : {config['env_file'] or '(none, using process env)'}")
    print(f"LLM_PROVIDER    : {_color(config['active_provider'], ANSI_GREEN)}")
    if config.get("fallback_provider"):
        print(f"LLM_FALLBACK    : {_color(config['fallback_provider'], ANSI_YELLOW)}")
    for name in ("openai", "gemini", "sidrune"):
        pcfg = config["providers"][name]
        tags = []
        if name == config["active_provider"]:
            tags.append("active")
        if name == config.get("fallback_provider"):
            tags.append("fallback")
        marker = f" ({', '.join(tags)})" if tags else ""
        print(f"\n[{name}]{marker}")
        print(f"  model         : {pcfg['model']}")
        print(f"  base_url      : {pcfg['base_url']}")
        print(f"  api_key       : {_mask_secret(pcfg['api_key'])}")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="List configured LLM provider settings and available models."
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=None,
        help=f"Path to .env file (default: {DEFAULT_ENV_PATH} if present; errors if explicitly set and missing).",
    )
    parser.add_argument(
        "--prod",
        action="store_true",
        help=f"Use production env file ({DEFAULT_PROD_ENV_PATH}); equivalent to --env-file .env.prod.",
    )
    parser.add_argument(
        "--provider",
        choices=["mock", "openai", "gemini", "sidrune"],
        help="Query a specific provider instead of the active LLM_PROVIDER.",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Query all providers that have an API key configured.",
    )
    parser.add_argument(
        "--config-only",
        action="store_true",
        help="Only show local configuration without calling provider APIs.",
    )
    parser.add_argument(
        "--filter",
        default="",
        help="Filter returned model IDs by case-insensitive substring.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=15,
        help="HTTP request timeout in seconds (default: 15).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output result as JSON.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify that each target provider's configured model exists in its available model list; exit non-zero if any is missing or unreachable.",
    )
    return parser.parse_args(argv)


def resolve_targets(args: argparse.Namespace, config: dict[str, Any]) -> list[str]:
    if args.all:
        targets = [
            name
            for name in ("openai", "gemini", "sidrune")
            if config["providers"][name]["api_key"]
        ]
        if args.check:
            for configured_provider in (
                config["active_provider"],
                config.get("fallback_provider"),
            ):
                if (
                    configured_provider
                    and configured_provider != "mock"
                    and configured_provider not in targets
                ):
                    targets.append(configured_provider)
        return targets
    if args.provider:
        return [args.provider]
    targets = [config["active_provider"]]
    fallback = config.get("fallback_provider")
    if args.check and fallback and fallback not in targets:
        targets.append(fallback)
    return targets


def query_targets(
    targets: list[str],
    config: dict[str, Any],
    *,
    timeout: int,
    filter_text: str,
    check_mode: bool,
) -> tuple[dict[str, Any], bool]:
    results: dict[str, Any] = {}
    has_error = check_mode and not targets
    filter_lower = filter_text.strip().lower()

    for name in targets:
        if name == "mock":
            results["mock"] = {
                "configured_model": "mock",
                "model_available": True,
                "models": [{"id": "mock", "note": "Local deterministic mock agent"}],
            }
            continue
        pcfg = config["providers"][name]
        try:
            all_models = fetch_provider_models(name, pcfg, timeout)
            available_ids = [m["id"] for m in all_models]
            configured = pcfg["model"]
            matched_model = next((m for m in all_models if m["id"] == configured), None)
            model_available = matched_model is not None
            unsupported_reason: str | None = None
            if (
                check_mode
                and name == "gemini"
                and matched_model is not None
                and matched_model.get("methods")
                and "generateContent" not in matched_model["methods"]
            ):
                model_available = False
                supported = ", ".join(str(x) for x in matched_model["methods"])
                unsupported_reason = (
                    f"model does not support generateContent (supported: {supported})"
                )
            filtered_models = (
                [m for m in all_models if filter_lower in m["id"].lower()]
                if filter_lower
                else all_models
            )
            entry: dict[str, Any] = {
                "configured_model": configured,
                "model_available": model_available,
                "total_available": len(all_models),
                "models": filtered_models,
            }
            if check_mode and not model_available:
                has_error = True
                if unsupported_reason:
                    entry["reason"] = unsupported_reason
                else:
                    entry["suggestions"] = _suggest_alternatives(configured, available_ids)
            results[name] = entry
        except Exception as exc:  # noqa: BLE001
            has_error = True
            results[name] = {
                "configured_model": pcfg["model"],
                "model_available": False,
                "error": str(exc),
            }
    return results, has_error


def render_json(
    config: dict[str, Any],
    results: dict[str, Any],
    *,
    check_mode: bool,
    has_error: bool,
) -> None:
    sanitized_providers = {
        name: {
            "model": pcfg["model"],
            "base_url": pcfg["base_url"],
            "api_key_configured": bool(pcfg["api_key"]),
            "api_key_masked": _mask_secret(pcfg["api_key"]),
        }
        for name, pcfg in config["providers"].items()
    }
    output: dict[str, Any] = {
        "env_file": config["env_file"],
        "active_provider": config["active_provider"],
        "fallback_provider": config.get("fallback_provider"),
        "providers": sanitized_providers,
        "models": results,
    }
    if check_mode:
        output["check_passed"] = not has_error
    print(json.dumps(output, indent=2, ensure_ascii=False))


def render_check(targets: list[str], results: dict[str, Any]) -> None:
    print(_color("\n=== Model Availability Check ===", ANSI_CYAN))
    for name in targets:
        entry = results[name]
        configured = entry["configured_model"]
        if "error" in entry:
            print(_color(f"[ERROR]   {name}: {configured} -> {entry['error']}", ANSI_RED))
        elif entry.get("model_available"):
            total = entry.get("total_available", len(entry.get("models", [])))
            print(_color(f"[OK]      {name}: {configured} (found among {total} models)", ANSI_GREEN))
        elif entry.get("reason"):
            print(_color(f"[MISSING] {name}: {configured} -> {entry['reason']}", ANSI_RED))
        else:
            suggestions = entry.get("suggestions") or []
            hint = f" | suggestions: {', '.join(suggestions)}" if suggestions else ""
            print(
                _color(
                    f"[MISSING] {name}: {configured} not found in provider model list{hint}",
                    ANSI_RED,
                )
            )


def render_table(targets: list[str], results: dict[str, Any]) -> None:
    for name in targets:
        entry = results[name]
        print(_color(f"\n=== Available Models: {name} ===", ANSI_CYAN))
        if "error" in entry:
            print(_color(f"Error: {entry['error']}", ANSI_RED))
            continue

        models = entry["models"]
        configured = entry["configured_model"]
        print(f"Total: {len(models)} (configured: {configured})")
        for m in models:
            model_id = m["id"]
            is_configured = model_id == configured
            prefix = _color("* ", ANSI_GREEN) if is_configured else "  "
            extras = []
            if m.get("display_name") and m["display_name"] != model_id:
                extras.append(m["display_name"])
            if m.get("owned_by"):
                extras.append(f"owner={m['owned_by']}")
            if is_configured:
                extras.append("configured")
            suffix = f" ({', '.join(extras)})" if extras else ""
            print(f"{prefix}{model_id}{suffix}")


def main(argv: Sequence[str] | None = None) -> int:
    configure_stdout()
    args = parse_args(argv)

    if args.prod and args.env_file is not None:
        print(
            "Configuration error: --prod and --env-file cannot be used together",
            file=sys.stderr,
        )
        return 1

    explicit_env_file = args.prod or args.env_file is not None
    env_path = DEFAULT_PROD_ENV_PATH if args.prod else (args.env_file or DEFAULT_ENV_PATH)
    if explicit_env_file and not env_path.is_file():
        print(f"Configuration error: env file not found: {env_path}", file=sys.stderr)
        return 1

    try:
        config = load_llm_config(env_path)
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    targets = resolve_targets(args, config)
    results: dict[str, Any] = {}
    has_error = args.check and not targets

    if not args.config_only:
        results, has_error = query_targets(
            targets,
            config,
            timeout=args.timeout,
            filter_text=args.filter,
            check_mode=args.check,
        )

    if args.json:
        render_json(config, results, check_mode=args.check, has_error=has_error)
        return 1 if has_error else 0

    _print_config_summary(config)

    if args.config_only:
        return 0

    if args.all and not targets:
        if args.check:
            print(
                _color(
                    "\n[ERROR]   No provider API keys are configured; model check failed.",
                    ANSI_RED,
                )
            )
            return 1
        print(
            _color(
                "\nNo provider API keys are configured; nothing to query.", ANSI_YELLOW
            )
        )
        return 0

    if args.check:
        render_check(targets, results)
    else:
        render_table(targets, results)
    return 1 if has_error else 0


if __name__ == "__main__":
    raise SystemExit(main())
