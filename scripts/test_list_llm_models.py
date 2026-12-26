"""Unit tests for scripts/list_llm_models.py (--check mode and fallback config)."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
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

    def _run_cli(
        self,
        argv: list[str],
        *,
        fetch_return: list[dict] | None = None,
        fetch_side_effect=None,
        prod_env: Path | None = None,
    ) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, {}, clear=True))
            if prod_env is not None:
                stack.enter_context(
                    mock.patch.object(llm_models, "DEFAULT_PROD_ENV_PATH", prod_env)
                )
            if fetch_side_effect is not None:
                stack.enter_context(
                    mock.patch.object(
                        llm_models, "fetch_provider_models", side_effect=fetch_side_effect
                    )
                )
            elif fetch_return is not None:
                stack.enter_context(
                    mock.patch.object(
                        llm_models, "fetch_provider_models", return_value=fetch_return
                    )
                )
            stack.enter_context(redirect_stdout(stdout))
            stack.enter_context(redirect_stderr(stderr))
            code = llm_models.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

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
        code, out, _ = self._run_cli(
            ["--env-file", str(env_path), "--check"],
            fetch_return=[{"id": "gpt-6-luna"}, {"id": "gpt-6.2-sol"}],
        )
        self.assertEqual(code, 0)
        self.assertIn("[OK]", out)
        self.assertIn("gpt-6-luna", out)

    def test_check_mode_fails_when_configured_model_missing(self) -> None:
        env_path = self._write_env(
            "LLM_PROVIDER=openai\n"
            "OPENAI_API_KEY=sk-test-12345678\n"
            "OPENAI_MODEL=gpt-4o-deprecated\n"
        )
        code, out, _ = self._run_cli(
            ["--env-file", str(env_path), "--check"],
            fetch_return=[{"id": "gpt-6-luna"}, {"id": "gpt-6.2-sol"}],
        )
        self.assertEqual(code, 1)
        self.assertIn("[MISSING]", out)
        self.assertIn("gpt-4o-deprecated", out)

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

        code, out, _ = self._run_cli(
            ["--env-file", str(env_path), "--check", "--json"],
            fetch_side_effect=fake_fetch,
        )
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertFalse(payload["check_passed"])
        self.assertFalse(payload["models"]["sidrune"]["model_available"])
        self.assertTrue(payload["models"]["gemini"]["model_available"])

    def test_explicit_missing_env_file_returns_error(self) -> None:
        missing_path = Path(tempfile.gettempdir()) / "nonexistent-refund-agent-test.env"
        code, _, err = self._run_cli(["--env-file", str(missing_path), "--check"])
        self.assertEqual(code, 1)
        self.assertIn("env file not found", err)

    def test_prod_flag_loads_prod_env_and_rejects_conflicting_env_file(self) -> None:
        prod_env = self._write_env(
            "LLM_PROVIDER=gemini\n"
            "GEMINI_API_KEY=gemini-prod-12345678\n"
            "GEMINI_MODEL=gemini-3.5-flash-lite\n"
        )
        code, out, _ = self._run_cli(
            ["--prod", "--check"],
            prod_env=prod_env,
            fetch_return=[{"id": "gemini-3.5-flash-lite"}],
        )
        self.assertEqual(code, 0)
        self.assertIn("[OK]", out)

        conflict_code, _, err = self._run_cli(
            ["--prod", "--env-file", str(prod_env)],
            prod_env=prod_env,
        )
        self.assertEqual(conflict_code, 1)
        self.assertIn("cannot be used together", err)

    def test_all_check_exits_nonzero_when_no_provider_keys_configured(self) -> None:
        env_path = self._write_env("LLM_PROVIDER=mock\n")
        code, out, _ = self._run_cli(["--env-file", str(env_path), "--all", "--check"])
        self.assertEqual(code, 1)
        self.assertIn("No provider API keys are configured", out)

        json_code, out_json, _ = self._run_cli(
            ["--env-file", str(env_path), "--all", "--check", "--json"]
        )
        self.assertEqual(json_code, 1)
        payload = json.loads(out_json)
        self.assertFalse(payload["check_passed"])

    def test_all_check_includes_configured_provider_with_missing_key(self) -> None:
        env_path = self._write_env(
            "LLM_PROVIDER=openai\n"
            "GEMINI_API_KEY=gemini-key-12345678\n"
            "GEMINI_MODEL=gemini-3.5-flash-lite\n"
        )
        code, out, _ = self._run_cli(
            ["--env-file", str(env_path), "--all", "--check"],
            fetch_side_effect=lambda provider, cfg, timeout: (
                [{"id": "gemini-3.5-flash-lite"}]
                if provider == "gemini"
                else (_ for _ in ()).throw(RuntimeError("OPENAI_API_KEY is not set"))
            ),
        )
        self.assertEqual(code, 1)
        self.assertIn("[OK]      gemini", out)
        self.assertIn("OPENAI_API_KEY is not set", out)

    def test_check_mode_rejects_gemini_model_without_generate_content(self) -> None:
        env_path = self._write_env(
            "LLM_PROVIDER=gemini\n"
            "GEMINI_API_KEY=gemini-key-12345678\n"
            "GEMINI_MODEL=text-embedding-004\n"
        )
        code, out, _ = self._run_cli(
            ["--env-file", str(env_path), "--check"],
            fetch_return=[{"id": "text-embedding-004", "methods": ["embedContent"]}],
        )
        self.assertEqual(code, 1)
        self.assertIn("[MISSING]", out)
        self.assertIn("generateContent", out)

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


if __name__ == "__main__":
    unittest.main()
