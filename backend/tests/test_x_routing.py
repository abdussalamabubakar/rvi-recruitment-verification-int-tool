"""X/Twitter source routing: detection heuristics, Grok routing, honest fallback."""

from __future__ import annotations

import unittest

import httpx

from environment import (
    UNCERTAIN,
    FakeModel,
    bootstrap_scratch_env,
    model_reply,
    prepare_database,
    use_fake_model,
    use_offline_network,
    use_scratch_ai_settings,
)

bootstrap_scratch_env()

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402
from app.services import x_source_signal  # noqa: E402

prepare_database()

TINY_PNG = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="


class XRoutingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        use_offline_network(self)

    def verify(self, note: str) -> tuple[dict, FakeModel]:
        response = self.client.post("/api/investigations/verify", json={"image": TINY_PNG, "text": note})
        self.assertEqual(response.status_code, 202, response.text)
        case_id = response.json()["id"]
        self.addCleanup(self.client.delete, f"/api/investigations/{case_id}")
        return self.client.get(f"/api/investigations/{case_id}").json(), self.fake

    def use_model(self, *replies) -> FakeModel:
        self.fake = use_fake_model(self, FakeModel(*replies))
        return self.fake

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
        use_scratch_ai_settings(self, xai_api_key="xai-owner-key")
        fake = self.use_model(model_reply(UNCERTAIN))
        case, _ = self.verify("verify this https://x.com/scammer/status/999")
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(fake.calls[0]["base_url"], "https://api.x.ai/v1")
        self.assertEqual(fake.calls[0]["model"], "grok-4")
        self.assertIn("Community Note", fake.calls[0]["prompt_suffix"])
        verdict = case["ai_verdicts"][0]
        self.assertEqual(verdict["model"], "grok-4")
        self.assertEqual(verdict["source_platform"], "x")
        self.assertFalse(verdict["x_source_check_unavailable"])

    def test_x_claim_without_grok_key_falls_back_with_note(self) -> None:
        use_scratch_ai_settings(self, xai_api_key="")
        fake = self.use_model(model_reply(UNCERTAIN))
        case, _ = self.verify("check this tweet https://twitter.com/user/status/1")
        self.assertEqual(len(fake.calls), 1, "no Grok attempt should be made without a key")
        self.assertEqual(fake.calls[0]["base_url"], "https://provider.example/v1")
        verdict = case["ai_verdicts"][0]
        self.assertEqual(verdict["source_platform"], "x")
        self.assertTrue(verdict["x_source_check_unavailable"])

    def test_x_claim_with_failing_grok_falls_back_with_note(self) -> None:
        use_scratch_ai_settings(self, xai_api_key="xai-owner-key")
        fake = self.use_model(httpx.ReadTimeout("grok down"), model_reply(UNCERTAIN))
        case, _ = self.verify("look at this x.com/post")
        self.assertEqual(len(fake.calls), 2)
        self.assertEqual(fake.calls[1]["base_url"], "https://provider.example/v1")
        verdict = case["ai_verdicts"][0]
        self.assertEqual(verdict["model"], "z-ai/glm-4.5v")
        self.assertEqual(verdict["source_platform"], "x")
        self.assertTrue(verdict["x_source_check_unavailable"])

    def test_non_x_claim_stays_on_default_chain(self) -> None:
        use_scratch_ai_settings(self, xai_api_key="xai-owner-key")
        fake = self.use_model(model_reply(UNCERTAIN))
        case, _ = self.verify("they asked for a training fee before the contract")
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(fake.calls[0]["base_url"], "https://provider.example/v1")
        verdict = case["ai_verdicts"][0]
        self.assertIsNone(verdict["source_platform"])
        self.assertFalse(verdict["x_source_check_unavailable"])

    def test_local_settings_store_xai_key(self) -> None:
        from app.ai import settings as ai_settings

        use_scratch_ai_settings(self)
        saved = ai_settings.save_ai_settings("https://provider.example/v1", "sk-or-test", "z-ai/glm-4.5v", "xai-owner-key")
        self.assertEqual(saved["xai_api_key"], "xai-owner-key")
        self.assertEqual(ai_settings.load_ai_settings()["xai_api_key"], "xai-owner-key")
        view = ai_settings.public_view()
        self.assertTrue(view["xai_configured"])
        self.assertNotIn("xai-owner-key", view["xai_api_key"], "key must be masked in the public view")
        ai_settings.save_ai_settings("", "", "", "")
        self.assertEqual(ai_settings.load_ai_settings()["xai_api_key"], "xai-owner-key")


if __name__ == "__main__":
    unittest.main()
