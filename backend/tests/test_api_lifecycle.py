"""Isolated API lifecycle checks for the supported single-user local profile."""

from __future__ import annotations

import json
import unittest
from unittest import mock
from uuid import uuid4

from environment import bootstrap_scratch_env, prepare_database, use_offline_network

bootstrap_scratch_env()

from fastapi.testclient import TestClient  # noqa: E402

from app.db import SessionLocal  # noqa: E402
from app.main import app  # noqa: E402
from app.models import (  # noqa: E402
    Artifact,
    Assessment,
    Claim,
    CollectionRun,
    Evidence,
    LinkCheck,
    Signal,
)

prepare_database()


class InvestigationLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        use_offline_network(self)

    def create_case(self, message: str | None = None, key: str | None = None) -> dict:
        response = self.client.post(
            "/api/investigations",
            json={"message": message or f"Review this recruitment offer {uuid4()}"},
            headers={"Idempotency-Key": key or str(uuid4())},
        )
        self.assertEqual(response.status_code, 202, response.text)
        case = response.json()
        self.addCleanup(self.client.delete, f"/api/investigations/{case['id']}")
        return case

    def test_analysis_replay_export_and_delete(self) -> None:
        message = (
            "Please pay the training fee within 24 hours. Contact recruiter@example.com "
            "at https://jobs.example.org/apply?token=do-not-store"
        )
        key = f"case-{uuid4()}"
        case = self.create_case(message, key)

        self.assertEqual(case["run_status"], "succeeded")
        self.assertTrue(case["signals"])
        self.assertTrue(case["evidence"])

        replay = self.client.post(
            "/api/investigations",
            json={"message": "different body with same idempotency key"},
            headers={"Idempotency-Key": key},
        )
        self.assertEqual(replay.status_code, 202, replay.text)
        self.assertEqual(replay.json()["id"], case["id"])

        exported = self.client.get(f"/api/investigations/{case['id']}/export")
        self.assertEqual(exported.status_code, 200)
        self.assertNotIn("Please pay the training fee", exported.text)
        self.assertNotIn("do-not-store", exported.text)
        self.assertIn("recruiter@example.com", exported.text)
        self.assertIn("jobs.example.org", exported.text)

        with SessionLocal() as session:
            persisted = {
                "claims": [row.text for row in session.query(Claim).filter_by(investigation_id=case["id"])],
                "evidence": [
                    {"summary": row.summary, "source": row.source, "limitations": row.limitations}
                    for row in session.query(Evidence).filter_by(investigation_id=case["id"])
                ],
                "runs": [row.input_features for row in session.query(CollectionRun).filter_by(investigation_id=case["id"])],
                "link_checks": [
                    {"url": row.url, "final_url": row.final_url, "error": row.error}
                    for row in session.query(LinkCheck).filter_by(investigation_id=case["id"])
                ],
            }
        persisted_json = json.dumps(persisted)
        self.assertNotIn("Please pay the training fee", persisted_json)
        self.assertNotIn("do-not-store", persisted_json)
        self.assertNotIn("/apply", persisted_json)

        deleted = self.client.delete(f"/api/investigations/{case['id']}")
        self.assertEqual(deleted.status_code, 204)
        self.assertEqual(self.client.get(f"/api/investigations/{case['id']}").status_code, 404)
        with SessionLocal() as session:
            for model in (Artifact, Assessment, Claim, CollectionRun, Evidence, Signal):
                self.assertEqual(
                    session.query(model).filter_by(investigation_id=case["id"]).count(),
                    0,
                    f"{model.__name__} rows should be removed with the investigation",
                )

    def test_user_note_cannot_link_to_another_investigations_claim(self) -> None:
        case_a = self.create_case()
        case_b = self.create_case()
        claim = self.client.post(
            f"/api/investigations/{case_a['id']}/claims",
            json={"text": "The employer lists this vacancy"},
        )
        self.assertEqual(claim.status_code, 201, claim.text)

        note = self.client.post(
            f"/api/investigations/{case_b['id']}/evidence",
            json={
                "summary": "I saw this on the employer site",
                "source_label": "Employer site",
                "relation": "supports",
                "claim_ids": [claim.json()["id"]],
            },
        )
        self.assertEqual(note.status_code, 422, note.text)

    def test_empty_message_is_rejected(self) -> None:
        response = self.client.post("/api/investigations", json={"message": " "})
        self.assertEqual(response.status_code, 422)

    def test_validation_response_does_not_echo_rejected_message(self) -> None:
        rejected_text = "secret001"
        response = self.client.post("/api/investigations", json={"message": rejected_text})
        self.assertEqual(response.status_code, 422)
        self.assertNotIn(rejected_text, response.text)

    def test_manual_retry_limit_is_enforced(self) -> None:
        with (
            mock.patch("app.main.text_pipeline_task.delay", side_effect=RuntimeError("queue unavailable")),
            mock.patch("app.main.collect_task.delay", side_effect=RuntimeError("queue unavailable")),
        ):
            case = self.create_case()
        self.assertEqual(case["run_status"], "failed")
        self.assertEqual(case["runs"][-1]["manual_retry_count"], 0)

        for expected_count in (1, 2):
            with (
                mock.patch("app.main.text_pipeline_task.delay", side_effect=RuntimeError("queue unavailable")),
                mock.patch("app.main.collect_task.delay", side_effect=RuntimeError("queue unavailable")),
            ):
                retried = self.client.post(f"/api/investigations/{case['id']}/retry")
            self.assertEqual(retried.status_code, 202, retried.text)
            self.assertEqual(retried.json()["run_status"], "failed")
            self.assertEqual(retried.json()["runs"][-1]["manual_retry_count"], expected_count)

        exhausted = self.client.post(f"/api/investigations/{case['id']}/retry")
        self.assertEqual(exhausted.status_code, 409)

    def test_contact_candidate_extraction_is_capped_and_disclosed(self) -> None:
        addresses = [f"recruiter{index:02d}@example.org" for index in range(60)]
        links = [f"https://site{index:02d}.example.org/apply?private=token{index}" for index in range(60)]
        case = self.create_case(" ".join(addresses + links))

        email_claims = [claim for claim in case["claims"] if claim["text"].startswith("Message includes contact address ")]
        host_claims = [claim for claim in case["claims"] if claim["text"].startswith("Message includes a link to ")]
        limit_evidence = [item for item in case["evidence"] if item["kind"] == "candidate_extraction_limit"]
        self.assertEqual(len(email_claims), 50)
        self.assertEqual(len(host_claims), 50)
        self.assertEqual(len(limit_evidence), 1)
        self.assertIn("10 email address candidate(s)", limit_evidence[0]["summary"])
        self.assertIn("10 host candidate(s)", limit_evidence[0]["summary"])
        self.assertIn("not a risk signal", limit_evidence[0]["limitations"])

    def test_a_harmless_message_yields_no_signal_and_no_verdict(self) -> None:
        case = self.create_case("We are hiring a backend engineer. The interview has two stages and a take-home task.")
        self.assertEqual(case["run_status"], "succeeded")
        self.assertEqual(case["signals"], [])
        self.assertEqual(case["ai_verdicts"], [])
        self.assertEqual(case["assessment_state"], "insufficient_evidence")


if __name__ == "__main__":
    unittest.main()
