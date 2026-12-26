"""Unit tests for scripts/init_prod_env.py."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import init_prod_env  # noqa: E402


class InitProdEnvTests(unittest.TestCase):
    def test_render_env_file_generates_secrets_and_sets_storage(self) -> None:
        template = (
            "# comment\n"
            "POSTGRES_PASSWORD=\n"
            "TEMPORAL_POSTGRES_PASSWORD=\n"
            "JWT_SECRET=\n"
            "MFA_ENCRYPTION_KEY=\n"
            "AUDIT_HMAC_KEY=\n"
            "METRICS_BEARER_TOKEN=\n"
            "ATTACHMENT_STORAGE_PROVIDER=s3\n"
            "CUSTOM_KEY=keep-me\n"
        )
        rendered, generated = init_prod_env.render_env_file(template, storage="local")
        self.assertEqual(
            generated,
            [
                "POSTGRES_PASSWORD",
                "TEMPORAL_POSTGRES_PASSWORD",
                "JWT_SECRET",
                "MFA_ENCRYPTION_KEY",
                "AUDIT_HMAC_KEY",
                "METRICS_BEARER_TOKEN",
            ],
        )
        self.assertIn("ATTACHMENT_STORAGE_PROVIDER=local\n", rendered)
        self.assertIn("CUSTOM_KEY=keep-me\n", rendered)
        parsed = {}
        for line in rendered.splitlines():
            if line and not line.startswith("#") and "=" in line:
                k, _, v = line.partition("=")
                parsed[k] = v
        self.assertEqual(len(parsed["POSTGRES_PASSWORD"]), 48)
        self.assertEqual(len(parsed["TEMPORAL_POSTGRES_PASSWORD"]), 48)
        self.assertEqual(len(parsed["JWT_SECRET"]), 64)
        self.assertEqual(len(parsed["MFA_ENCRYPTION_KEY"]), 64)
        self.assertEqual(len(parsed["AUDIT_HMAC_KEY"]), 64)
        self.assertEqual(len(parsed["METRICS_BEARER_TOKEN"]), 64)

    def test_render_env_file_rejects_invalid_storage(self) -> None:
        with self.assertRaisesRegex(ValueError, "Unsupported storage provider"):
            init_prod_env.render_env_file("JWT_SECRET=\n", storage="ftp")


if __name__ == "__main__":
    unittest.main()
