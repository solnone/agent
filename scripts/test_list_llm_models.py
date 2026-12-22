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


if __name__ == "__main__":
    unittest.main()
