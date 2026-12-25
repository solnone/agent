"""Unit tests for scripts/list_llm_models.py (--check mode and fallback config)."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import init_prod_env  # noqa: E402
import list_llm_models as llm_models  # noqa: E402


class ListLlmModelsCheckTests(unittest.TestCase):
    def _write_env(self, content: str) -> Path:
        tmp = tempfile.NamedTemporaryFile(
            mode="w", suffix=".env", delete=False, encoding="utf-8"
        )
        tmp.write(content)
        tmp.close()
        path = Path(tmp.name)
        self.addCleanup(lambda: path.unlink(missing_ok=True))
        return path

    def test_load_llm_config_parses_fallback_provider(self) -> None:
        env_path = self._write_env(
            "LLM_PROVIDER=sidrune\n"
            "LLM_FALLBACK_PROVIDER=gemini\n"
            "SIDRUNE_MODEL=deepseek-v4-1-flash\n"
            "GEMINI_MODEL=gemini-3.5-flash-lite\n"
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            cfg = llm_models.load_llm_config(env_path)
        self.assertEqual(cfg["active_provider"], "sidrune")
        self.assertEqual(cfg["fallback_provider"], "gemini")
        self.assertEqual(cfg["providers"]["sidrune"]["model"], "deepseek-v4-1-flash")
        self.assertEqual(cfg["providers"]["gemini"]["model"], "gemini-3.5-flash-lite")

    def test_check_mode_passes_when_configured_model_exists(self) -> None:
        env_path = self._write_env(
            "LLM_PROVIDER=openai\n"
            "OPENAI_API_KEY=sk-test-12345678\n"
            "OPENAI_MODEL=gpt-6-luna\n"
        )
        stdout = io.StringIO()
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(
                llm_models,
                "fetch_provider_models",
                return_value=[{"id": "gpt-6-luna"}, {"id": "gpt-6.2-sol"}],
            ),
            mock.patch.object(
                sys,
                "argv",
                ["list_llm_models.py", "--env-file", str(env_path), "--check"],
            ),
            redirect_stdout(stdout),
        ):
            code = llm_models.main()

        self.assertEqual(code, 0)
        self.assertIn("[OK]", stdout.getvalue())
        self.assertIn("gpt-6-luna", stdout.getvalue())

    def test_check_mode_fails_when_configured_model_missing(self) -> None:
        env_path = self._write_env(
            "LLM_PROVIDER=openai\n"
            "OPENAI_API_KEY=sk-test-12345678\n"
            "OPENAI_MODEL=gpt-4o-deprecated\n"
        )
        stdout = io.StringIO()
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(
                llm_models,
                "fetch_provider_models",
                return_value=[{"id": "gpt-6-luna"}, {"id": "gpt-6.2-sol"}],
            ),
            mock.patch.object(
                sys,
                "argv",
                ["list_llm_models.py", "--env-file", str(env_path), "--check"],
            ),
            redirect_stdout(stdout),
        ):
            code = llm_models.main()

        self.assertEqual(code, 1)
        self.assertIn("[MISSING]", stdout.getvalue())
        self.assertIn("gpt-4o-deprecated", stdout.getvalue())

    def test_check_mode_checks_primary_and_fallback_and_outputs_json(self) -> None:
        env_path = self._write_env(
            "LLM_PROVIDER=sidrune\n"
            "LLM_FALLBACK_PROVIDER=gemini\n"
            "SIDRUNE_API_KEY=sk-sidrune-12345678\n"
            "SIDRUNE_MODEL=retired-model\n"
            "GEMINI_API_KEY=gemini-key-12345678\n"
            "GEMINI_MODEL=gemini-3.5-flash-lite\n"
        )

        def fake_fetch(provider: str, _cfg: dict, _timeout: int) -> list[dict]:
            if provider == "sidrune":
                return [{"id": "deepseek-v4-1-flash"}]
            return [{"id": "gemini-3.5-flash-lite"}]

        stdout = io.StringIO()
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(llm_models, "fetch_provider_models", side_effect=fake_fetch),
            mock.patch.object(
                sys,
                "argv",
                [
                    "list_llm_models.py",
                    "--env-file",
                    str(env_path),
                    "--check",
                    "--json",
                ],
            ),
            redirect_stdout(stdout),
        ):
            code = llm_models.main()

        self.assertEqual(code, 1)
        payload = json.loads(stdout.getvalue())
        self.assertFalse(payload["check_passed"])
        self.assertFalse(payload["models"]["sidrune"]["model_available"])
        self.assertTrue(payload["models"]["gemini"]["model_available"])

    def test_explicit_missing_env_file_returns_error(self) -> None:
        stderr = io.StringIO()
        missing_path = Path(tempfile.gettempdir()) / "nonexistent-refund-agent-test.env"
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(
                sys,
                "argv",
                ["list_llm_models.py", "--env-file", str(missing_path), "--check"],
            ),
            mock.patch.object(sys, "stderr", stderr),
        ):
            code = llm_models.main()

        self.assertEqual(code, 1)
        self.assertIn("env file not found", stderr.getvalue())

    def test_prod_flag_loads_prod_env_and_rejects_conflicting_env_file(self) -> None:
        prod_env = self._write_env(
            "LLM_PROVIDER=gemini\n"
            "GEMINI_API_KEY=gemini-prod-12345678\n"
            "GEMINI_MODEL=gemini-3.5-flash-lite\n"
        )
        stdout = io.StringIO()
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(llm_models, "DEFAULT_PROD_ENV_PATH", prod_env),
            mock.patch.object(
                llm_models,
                "fetch_provider_models",
                return_value=[{"id": "gemini-3.5-flash-lite"}],
            ),
            mock.patch.object(sys, "argv", ["list_llm_models.py", "--prod", "--check"]),
            redirect_stdout(stdout),
        ):
            code = llm_models.main()

        self.assertEqual(code, 0)
        self.assertIn("[OK]", stdout.getvalue())

        stderr = io.StringIO()
        with (
            mock.patch.object(
                sys,
                "argv",
                ["list_llm_models.py", "--prod", "--env-file", str(prod_env)],
            ),
            mock.patch.object(sys, "stderr", stderr),
        ):
            conflict_code = llm_models.main()

        self.assertEqual(conflict_code, 1)
        self.assertIn("cannot be used together", stderr.getvalue())

    def test_all_check_exits_nonzero_when_no_provider_keys_configured(self) -> None:
        env_path = self._write_env("LLM_PROVIDER=mock\n")
        stdout = io.StringIO()
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(
                sys,
                "argv",
                ["list_llm_models.py", "--env-file", str(env_path), "--all", "--check"],
            ),
            redirect_stdout(stdout),
        ):
            code = llm_models.main()

        self.assertEqual(code, 1)
        self.assertIn("No provider API keys are configured", stdout.getvalue())

        stdout_json = io.StringIO()
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(
                sys,
                "argv",
                [
                    "list_llm_models.py",
                    "--env-file",
                    str(env_path),
                    "--all",
                    "--check",
                    "--json",
                ],
            ),
            redirect_stdout(stdout_json),
        ):
            json_code = llm_models.main()

        self.assertEqual(json_code, 1)
        payload = json.loads(stdout_json.getvalue())
        self.assertFalse(payload["check_passed"])

    def test_all_check_includes_configured_provider_with_missing_key(self) -> None:
        env_path = self._write_env(
            "LLM_PROVIDER=openai\n"
            "GEMINI_API_KEY=gemini-key-12345678\n"
            "GEMINI_MODEL=gemini-3.5-flash-lite\n"
        )
        stdout = io.StringIO()
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(
                llm_models,
                "fetch_provider_models",
                side_effect=lambda provider, cfg, timeout: (
                    [{"id": "gemini-3.5-flash-lite"}]
                    if provider == "gemini"
                    else (_ for _ in ()).throw(RuntimeError("OPENAI_API_KEY is not set"))
                ),
            ),
            mock.patch.object(
                sys,
                "argv",
                ["list_llm_models.py", "--env-file", str(env_path), "--all", "--check"],
            ),
            redirect_stdout(stdout),
        ):
            code = llm_models.main()

        self.assertEqual(code, 1)
        self.assertIn("[OK]      gemini", stdout.getvalue())
        self.assertIn("OPENAI_API_KEY is not set", stdout.getvalue())

    def test_check_mode_rejects_gemini_model_without_generate_content(self) -> None:
        env_path = self._write_env(
            "LLM_PROVIDER=gemini\n"
            "GEMINI_API_KEY=gemini-key-12345678\n"
            "GEMINI_MODEL=text-embedding-004\n"
        )
        stdout = io.StringIO()
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(
                llm_models,
                "fetch_provider_models",
                return_value=[{"id": "text-embedding-004", "methods": ["embedContent"]}],
            ),
            mock.patch.object(
                sys,
                "argv",
                ["list_llm_models.py", "--env-file", str(env_path), "--check"],
            ),
            redirect_stdout(stdout),
        ):
            code = llm_models.main()

        self.assertEqual(code, 1)
        self.assertIn("[MISSING]", stdout.getvalue())
        self.assertIn("generateContent", stdout.getvalue())

    def test_fetch_gemini_models_guards_repeated_page_token(self) -> None:
        with mock.patch.object(
            llm_models,
            "_http_get_json",
            return_value={
                "models": [{"name": "models/gemini-3.5-flash-lite"}],
                "nextPageToken": "loop-token",
            },
        ):
            with self.assertRaisesRegex(RuntimeError, "pagination loop"):
                llm_models.fetch_gemini_models(
                    "https://generativelanguage.googleapis.com/v1beta",
                    "fake-key",
                    5,
                )


class InitProdEnvTests(unittest.TestCase):
    def test_render_env_file_generates_secrets_and_sets_storage(self) -> None:
        template = (
            "# comment\n"
            "POSTGRES_PASSWORD=\n"
            "JWT_SECRET=\n"
            "AUDIT_HMAC_KEY=\n"
            "METRICS_BEARER_TOKEN=\n"
            "ATTACHMENT_STORAGE_PROVIDER=s3\n"
            "CUSTOM_KEY=keep-me\n"
        )
        rendered, generated = init_prod_env.render_env_file(template, storage="local")
        self.assertEqual(
            generated,
            ["POSTGRES_PASSWORD", "JWT_SECRET", "AUDIT_HMAC_KEY", "METRICS_BEARER_TOKEN"],
        )
        self.assertIn("ATTACHMENT_STORAGE_PROVIDER=local\n", rendered)
        self.assertIn("CUSTOM_KEY=keep-me\n", rendered)
        parsed = {}
        for line in rendered.splitlines():
            if line and not line.startswith("#") and "=" in line:
                k, _, v = line.partition("=")
                parsed[k] = v
        self.assertEqual(len(parsed["POSTGRES_PASSWORD"]), 48)
        self.assertEqual(len(parsed["JWT_SECRET"]), 64)
        self.assertEqual(len(parsed["AUDIT_HMAC_KEY"]), 64)
        self.assertEqual(len(parsed["METRICS_BEARER_TOKEN"]), 64)

    def test_render_env_file_rejects_invalid_storage(self) -> None:
        with self.assertRaisesRegex(ValueError, "Unsupported storage provider"):
            init_prod_env.render_env_file("JWT_SECRET=\n", storage="ftp")


if __name__ == "__main__":
    unittest.main()
