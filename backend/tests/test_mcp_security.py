"""The MCP server is a boundary: an agent reaches the app only through these tools."""

from __future__ import annotations

import base64
import inspect
import json
import unittest

from environment import (
    bootstrap_scratch_env,
    new_case,
    prepare_database,
    use_offline_network,
)

bootstrap_scratch_env()

from fastapi.testclient import TestClient  # noqa: E402

from app import mcp_server  # noqa: E402
from app.main import app  # noqa: E402
from app.services import sniff_image  # noqa: E402

prepare_database()

TINY_PNG = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="

SECRET = b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\nthis is not an image\n"


class ToolSurfaceTests(unittest.TestCase):
    def test_the_eight_tools_are_registered_and_nothing_else(self) -> None:
        names = {tool.name for tool in mcp_server.mcp._tool_manager.list_tools()}
        self.assertEqual(
            names,
            {
                "create_recruitment_investigation",
                "list_recruitment_investigations",
                "get_recruitment_investigation",
                "add_recruitment_claim",
                "record_user_observation",
                "verify_recruitment_claim",
                "get_verification_verdict",
                "delete_recruitment_investigation",
            },
        )

    def test_no_tool_reads_files_from_the_host(self) -> None:
        for tool in mcp_server.mcp._tool_manager.list_tools():
            parameters = inspect.signature(tool.fn).parameters
            with self.subTest(tool=tool.name):
                for name in parameters:
                    self.assertNotIn("path", name)
                    self.assertNotIn("file", name)
                self.assertNotIn("open(", inspect.getsource(tool.fn))

    def test_screenshots_arrive_as_bytes_the_caller_already_holds(self) -> None:
        parameters = inspect.signature(mcp_server.verify_recruitment_claim).parameters
        self.assertIn("image_base64", parameters)
        self.assertIn("never reads files from disk", inspect.getdoc(mcp_server.verify_recruitment_claim))

    def test_empty_verification_fails_without_touching_the_api(self) -> None:
        result = mcp_server.verify_recruitment_claim()
        self.assertEqual(result["error"], "nothing_to_verify")

    def test_the_api_base_must_be_loopback(self) -> None:
        source = inspect.getsource(mcp_server)
        self.assertIn('"127.0.0.1", "localhost", "::1"', source)


class VerdictSummaryTests(unittest.TestCase):
    """What an agent is told about a verdict."""

    def test_an_agent_sees_the_verdict_after_policy_and_what_policy_changed(self) -> None:
        state = {
            "runs": [{"source_outcomes": {}}],
            "ai_verdicts": [{
                "verdict": "unclear", "confidence": 100, "summary": "RVI policy adjustment: …", "risk_score": 70,
                "primary_threat": "If this is a scam: …", "next_steps": ["Do not pay"], "red_flags": ["A fee is requested"],
                "green_flags": [], "model": "m",
                "policy": {"actions": [{"action": "downgrade_verdict"}]},
            }],
        }
        summary = mcp_server._verdict_summary(state)
        self.assertEqual(summary["verdict"], "unclear")
        self.assertEqual(summary["policy"]["actions"], [{"action": "downgrade_verdict"}])
        self.assertNotIn("model_verdict", summary)

    def test_a_verdict_a_later_hard_signal_rules_out_is_not_reported_as_standing(self) -> None:
        state = {
            "runs": [{"source_outcomes": {}}],
            "signals": [{"rule_id": "hard.upfront_payment", "severity": "hard"}],
            "ai_verdicts": [{
                "verdict": "likely_legit", "confidence": 100, "summary": "This offer is completely safe.", "risk_score": 0,
                "primary_threat": "None identified", "next_steps": ["Accept the offer"], "red_flags": [], "green_flags": [],
                "model": "m", "policy": {"actions": []}, "superseded_by": "hard_signal_added_later",
            }],
        }
        summary = mcp_server._verdict_summary(state)
        self.assertIsNone(summary["verdict"])
        self.assertNotIn("risk_score", summary)
        self.assertNotIn("next_steps", summary)
        self.assertEqual(summary["superseded_by"], "hard_signal_added_later")
        self.assertEqual(summary["hard_signals"], ["hard.upfront_payment"])
        self.assertIn("no longer stands", summary["note"])
        self.assertEqual(summary["as_written"]["verdict"], "likely_legit", "what was written is kept, labelled")
        self.assertIn("not the current verdict", summary["as_written"]["warning"])

    def test_no_verdict_reports_why_and_never_a_verdict(self) -> None:
        state = {"runs": [{"source_outcomes": {"ai_text_verification": "model output rejected: extra fields"}}], "ai_verdicts": []}
        summary = mcp_server._verdict_summary(state)
        self.assertIsNone(summary["verdict"])
        self.assertIn("model output rejected", summary["note"])

    def test_json_round_trip(self) -> None:
        state = {"runs": [], "ai_verdicts": [], "link_checks": []}
        self.assertIsInstance(json.loads(json.dumps(mcp_server._verdict_summary(state))), dict)


class ScreenshotIntakeTests(unittest.TestCase):
    """A screenshot slot must not become a place to park a file."""

    def setUp(self) -> None:
        self.client = TestClient(app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        use_offline_network(self)

    def verify(self, body: dict):
        return self.client.post("/api/investigations/verify", json=body)

    def test_a_non_image_declared_as_png_is_refused(self) -> None:
        response = self.verify({"image": "data:image/png;base64," + base64.b64encode(SECRET).decode("ascii")})
        self.assertEqual(response.status_code, 422)
        self.assertNotIn("PRIVATE KEY", response.text)
        self.assertNotIn("b3BlbnNza", response.text)

    def test_an_image_is_stored_as_what_its_bytes_say_it_is(self) -> None:
        png_declared_as_jpeg = "data:image/jpeg;base64," + TINY_PNG.partition(",")[2]
        response = self.verify({"image": png_declared_as_jpeg})
        self.assertEqual(response.status_code, 202, response.text)
        created = response.json()
        self.addCleanup(self.client.delete, f"/api/investigations/{created['id']}")
        self.assertEqual(created["screenshots"][0]["mime"], "image/png")
        served = self.client.get(f"/api/screenshots/{created['screenshots'][0]['id']}/image")
        self.assertEqual(served.headers["content-type"], "image/png")

    def test_truncated_or_empty_payloads_are_refused(self) -> None:
        for image in ("data:image/png;base64,", "data:image/png;base64,!not base64!", "data:image/svg+xml;base64,PHN2Zz4="):
            with self.subTest(image=image):
                response = self.verify({"image": image})
                self.assertEqual(response.status_code, 422)

    def test_a_valid_png_is_accepted(self) -> None:
        response = self.verify({"image": TINY_PNG, "text": "Is this offer real?"})
        self.assertEqual(response.status_code, 202, response.text)
        created = response.json()
        self.addCleanup(self.client.delete, f"/api/investigations/{created['id']}")
        self.assertEqual(len(created["screenshots"]), 1)

    def test_signatures(self) -> None:
        for data, expected in (
            (b"\x89PNG\r\n\x1a\n" + b"\0" * 16, "image/png"),
            (b"\xff\xd8\xff\xe0" + b"\0" * 16, "image/jpeg"),
            (b"GIF89a" + b"\0" * 16, "image/gif"),
            (b"RIFF" + b"\0" * 4 + b"WEBP" + b"\0" * 8, "image/webp"),
            (SECRET, None),
            (b"", None),
            (b"RIFF" + b"\0" * 4 + b"WAVE" + b"\0" * 8, None),
        ):
            with self.subTest(data=data[:8]):
                self.assertEqual(sniff_image(data), expected)

    def test_a_text_case_still_records_nothing_raw(self) -> None:
        case = new_case(self, self.client, "We are hiring. Apply at https://employer.example/careers")
        self.assertEqual(case["screenshots"], [])


if __name__ == "__main__":
    unittest.main()
