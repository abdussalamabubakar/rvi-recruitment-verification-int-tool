"""X/Twitter source routing: detection heuristics, local Grok routing, fallback."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import config
from app.db import Base, engine
from app.main import app
from app.services import x_source_signal

from app.db import engine as _shared_engine  # noqa: F401

Base.metadata.create_all(engine)

TINY_PNG = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="

FAKE_VERDICT = {
    "verdict": "unclear", "confidence": 50, "summary": "test summary",
    "reasons": [], "red_flags": [], "green_flags": [],
    "extracted": {"claims": [], "contacts": [], "links": []},
}


class _FakeResponse:
    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return {"choices": [{"message": {"content": json.dumps(FAKE_VERDICT)}}]}


class XRoutingTests(unittest.TestCase):
    def setUp(self) -> None:
        # A scratch AI-settings file per test: keys live in settings, never env.
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.settings_path = Path(self._tmp.name) / "ai_settings.json"
        patcher = patch("app.ai.settings.AI_SETTINGS_PATH", str(self.settings_path))
        patcher.start()
        self.addCleanup(patcher.stop)

    def save_settings(self, api_key: str = "sk-or-test", model: str = "z-ai/glm-4.5v", xai_api_key: str = "") -> None:
        from app.ai import settings as ai_settings
        with patch("app.ai.settings.AI_SETTINGS_PATH", str(self.settings_path)):
            ai_settings.save_ai_settings("https://openrouter.ai/api/v1", api_key, model, xai_api_key)

    def test_x_source_signal_heuristics(self) -> None:
        self.assertEqual(x_source_signal("see https://x.com/foo/status/1", None), "x")
        self.assertEqual(x_source_signal("link: https://t.co/abc", ""), "x")
        self.assertEqual(x_source_signal("this tweet is a scam", None), "x")
        self.assertEqual(x_source_signal("posted on Twitter yesterday", None), "x")
        self.assertEqual(x_source_signal("we are hiring, send your CV", None), "other")
        self.assertEqual(x_source_signal("", "@handle\nRepost\n2 Likes"), "x")
        self.assertEqual(x_source_signal("", "hello @friend and @other check this"), "ambiguous")
        self.assertEqual(x_source_signal("", ""), "other")

    def test_x_claim_routes_to_grok(self) -> None:
        self.save_settings(xai_api_key="xai-owner-key")
        calls: list[tuple[str, str]] = []

        def fake_run_verification(image_bytes, mime, note, base_url, api_key, model, **kwargs):
            calls.append((base_url, model, kwargs.get("prompt_suffix") or ""))
            return {**FAKE_VERDICT, "model": model}

        client = TestClient(app)
        with patch("app.ai.provider.run_verification", side_effect=fake_run_verification):
            response = client.post("/api/investigations/verify", json={"image": TINY_PNG, "text": "verify this https://x.com/scammer/status/999"})
        self.assertEqual(response.status_code, 202, response.text)
        case = client.get(f"/api/investigations/{response.json()['id']}").json()
        verdict = case["ai_verdicts"][0]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], "https://api.x.ai/v1")
        self.assertEqual(calls[0][1], "grok-4")
        self.assertIn("Community Note", calls[0][2])
        self.assertEqual(verdict["model"], "grok-4")
        self.assertEqual(verdict["source_platform"], "x")
        self.assertFalse(verdict["x_source_check_unavailable"])

    def test_x_claim_without_grok_key_falls_back_with_note(self) -> None:
        self.save_settings(xai_api_key="")
        calls: list[tuple[str, str]] = []

        def fake_run_verification(image_bytes, mime, note, base_url, api_key, model, **kwargs):
            calls.append((base_url, model))
            return {**FAKE_VERDICT, "model": model}

        client = TestClient(app)
        with patch("app.ai.provider.run_verification", side_effect=fake_run_verification):
            response = client.post("/api/investigations/verify", json={"image": TINY_PNG, "text": "check this tweet https://twitter.com/user/status/1"})
        self.assertEqual(response.status_code, 202, response.text)
        case = client.get(f"/api/investigations/{response.json()['id']}").json()
        verdict = case["ai_verdicts"][0]
        self.assertEqual(len(calls), 1, "no Grok attempt should be made without a key")
        self.assertEqual(calls[0][0], "https://openrouter.ai/api/v1")
        self.assertEqual(verdict["source_platform"], "x")
        self.assertTrue(verdict["x_source_check_unavailable"])

    def test_x_claim_with_failing_grok_falls_back_with_note(self) -> None:
        self.save_settings(xai_api_key="xai-owner-key")
        with patch("app.ai.provider.run_verification", side_effect=[
            RuntimeError("grok down"),
            {**FAKE_VERDICT, "model": "z-ai/glm-4.5v"},
        ]):
            client = TestClient(app)
            response = client.post("/api/investigations/verify", json={"image": TINY_PNG, "text": "look at this x.com/post"})
        case = client.get(f"/api/investigations/{response.json()['id']}").json()
        verdict = case["ai_verdicts"][0]
        self.assertEqual(verdict["model"], "z-ai/glm-4.5v")
        self.assertEqual(verdict["source_platform"], "x")
        self.assertTrue(verdict["x_source_check_unavailable"])

    def test_non_x_claim_stays_on_default_chain(self) -> None:
        self.save_settings(xai_api_key="xai-owner-key")
        calls: list[tuple[str, str]] = []

        def fake_run_verification(image_bytes, mime, note, base_url, api_key, model, **kwargs):
            calls.append((base_url, model))
            return {**FAKE_VERDICT, "model": model}

        client = TestClient(app)
        with patch("app.ai.provider.run_verification", side_effect=fake_run_verification):
            response = client.post("/api/investigations/verify", json={"image": TINY_PNG, "text": "they asked for a training fee before the contract"})
        self.assertEqual(response.status_code, 202, response.text)
        case = client.get(f"/api/investigations/{response.json()['id']}").json()
        verdict = case["ai_verdicts"][0]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], "https://openrouter.ai/api/v1")
        self.assertIsNone(verdict["source_platform"])
        self.assertFalse(verdict["x_source_check_unavailable"])

    def test_local_settings_store_xai_key(self) -> None:
        from app.ai import settings as ai_settings
        with patch("app.ai.settings.AI_SETTINGS_PATH", str(self.settings_path)):
            saved = ai_settings.save_ai_settings("https://openrouter.ai/api/v1", "sk-or-test", "z-ai/glm-4.5v", "xai-owner-key")
            self.assertEqual(saved["xai_api_key"], "xai-owner-key")
            loaded = ai_settings.load_ai_settings()
            self.assertEqual(loaded["xai_api_key"], "xai-owner-key")
            view = ai_settings.public_view()
            self.assertTrue(view["xai_configured"])
            self.assertNotIn("xai-owner-key", view["xai_api_key"], "key must be masked in the public view")
            ai_settings.save_ai_settings("", "", "", "")
            self.assertEqual(ai_settings.load_ai_settings()["xai_api_key"], "xai-owner-key")


if __name__ == "__main__":
    unittest.main()
