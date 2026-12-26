#!/usr/bin/env python3
"""Generate a production .env.prod file from .env.prod.example with strong random secrets.

Uses Python 3 standard library only (compatible with Windows, macOS, and Linux).
Auto-generates URL-safe hexadecimal secrets for internal credentials:
  - POSTGRES_PASSWORD (48 hex chars / 24 bytes)
  - TEMPORAL_POSTGRES_PASSWORD (48 hex chars / 24 bytes)
  - JWT_SECRET (64 hex chars / 32 bytes)
  - MFA_ENCRYPTION_KEY (64 hex chars / 32 bytes)
  - AUDIT_HMAC_KEY (64 hex chars / 32 bytes)
  - METRICS_BEARER_TOKEN (64 hex chars / 32 bytes)

Attachment storage defaults to `s3` (multi-host HA safe); pass `--storage local`
for single-host or shared NAS/NFS deployments using the `attachments_data` volume.

Refuses to overwrite an existing output file unless --force is supplied.
"""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path
from typing import Sequence

try:
    from _common import configure_stdout
except ImportError:
    from scripts._common import configure_stdout  # type: ignore[no-redef]

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_TEMPLATE = ROOT_DIR / ".env.prod.example"
DEFAULT_OUTPUT = ROOT_DIR / ".env.prod"

STORAGE_PROVIDERS: tuple[str, ...] = ("s3", "local")
DEFAULT_STORAGE_PROVIDER = "s3"

AUTO_GENERATED_BYTES: dict[str, int] = {
    "POSTGRES_PASSWORD": 24,
    "TEMPORAL_POSTGRES_PASSWORD": 24,
    "JWT_SECRET": 32,
    "MFA_ENCRYPTION_KEY": 32,
    "AUDIT_HMAC_KEY": 32,
    "METRICS_BEARER_TOKEN": 32,
}


def manual_required_keys(storage: str) -> list[str]:
    """Return human-readable external settings still required for the selected storage."""
    keys = [
        "LINE_CHANNEL_SECRET",
        "LINE_CHANNEL_ACCESS_TOKEN",
        "LLM_PROVIDER (and matching OPENAI_API_KEY / GEMINI_API_KEY / SIDRUNE_API_KEY)",
        "PAYMENT_GATEWAY_BASE_URL (must be https://) & PAYMENT_GATEWAY_API_KEY",
    ]
    if storage == "s3":
        keys.append(
            "ATTACHMENT_S3_ENDPOINT (must be https://) / BUCKET / ACCESS_KEY_ID / SECRET_ACCESS_KEY"
        )
    keys.append(
        "CORS_ALLOWED_ORIGINS & TRUSTED_PROXY_CIDRS (if fronted by a browser UI or non-loopback proxy)"
    )
    return keys


def render_env_file(
    template_text: str,
    storage: str = DEFAULT_STORAGE_PROVIDER,
) -> tuple[str, list[str]]:
    """Populate auto-generated secret keys and storage provider in the template."""
    if storage not in STORAGE_PROVIDERS:
        raise ValueError(f"Unsupported storage provider: {storage!r}")

    generated_keys: list[str] = []
    output_lines: list[str] = []
    storage_key_found = False

    for line in template_text.splitlines(keepends=True):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            output_lines.append(line)
            continue

        newline = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
        key, _, value = line.rstrip("\r\n").partition("=")
        key_clean = key.strip()

        if key_clean == "ATTACHMENT_STORAGE_PROVIDER":
            output_lines.append(f"ATTACHMENT_STORAGE_PROVIDER={storage}{newline}")
            storage_key_found = True
        elif key_clean in AUTO_GENERATED_BYTES and value.strip() == "":
            token = secrets.token_hex(AUTO_GENERATED_BYTES[key_clean])
            output_lines.append(f"{key_clean}={token}{newline}")
            generated_keys.append(key_clean)
        else:
            output_lines.append(line)

    if not storage_key_found:
        if output_lines and not output_lines[-1].endswith(("\n", "\r")):
            output_lines.append("\n")
        output_lines.append(f"ATTACHMENT_STORAGE_PROVIDER={storage}\n")

    return "".join(output_lines), generated_keys


def _print_overwrite_refusal(output: Path) -> int:
    print(
        f"Error: output file already exists: {output}\n"
        "Refusing to overwrite. Pass --force to replace it.",
        file=sys.stderr,
    )
    return 1


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Bootstrap .env.prod from .env.prod.example with cryptographically random secrets."
    )
    parser.add_argument(
        "--template",
        type=Path,
        default=DEFAULT_TEMPLATE,
        help=f"Path to env template (default: {DEFAULT_TEMPLATE})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"Path to write generated env file (default: {DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--storage",
        choices=STORAGE_PROVIDERS,
        default=DEFAULT_STORAGE_PROVIDER,
        help=(
            "Attachment storage provider to configure: 's3' (default, multi-host HA) "
            "or 'local' (single-host / shared NAS volume)."
        ),
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite output file if it already exists.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    configure_stdout()
    args = parse_args(argv)

    if not args.template.is_file():
        print(f"Error: template file not found: {args.template}", file=sys.stderr)
        return 1

    if args.output.exists() and not args.force:
        return _print_overwrite_refusal(args.output)

    template_text = args.template.read_text(encoding="utf-8")
    rendered, generated_keys = render_env_file(template_text, storage=args.storage)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        # Create atomically with mode 0600 on POSIX hosts so secrets are never world-readable.
        flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if args.force else os.O_EXCL)
        try:
            fd = os.open(args.output, flags, 0o600)
        except FileExistsError:
            return _print_overwrite_refusal(args.output)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(rendered)
    else:
        args.output.write_text(rendered, encoding="utf-8")

    print(f"Generated production env file: {args.output}")
    print(f"Attachment storage provider: {args.storage}")
    print("\nAuto-generated random secrets (do NOT commit or share):")
    for key in generated_keys:
        print(f"  - {key}")

    print("\nExternal credentials / settings still required before deployment:")
    for item in manual_required_keys(args.storage):
        print(f"  - {item}")

    if args.storage == "local":
        print(
            "\nNote (ATTACHMENT_STORAGE_PROVIDER=local):\n"
            "  - Attachments will be stored in the shared 'attachments_data' volume\n"
            "    (/var/lib/refund-agent/attachments). Ensure single-host deployment\n"
            "    or shared HA NAS/NFS with regular volume backups."
        )

    print(
        "\nNext steps:\n"
        f"  1. Edit {args.output} and fill the external values above.\n"
        f"  2. Validate: docker compose -f docker-compose.prod.yml --env-file {args.output} config\n"
        f"  3. Start:    docker compose -f docker-compose.prod.yml --env-file {args.output} up -d --build --wait"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
