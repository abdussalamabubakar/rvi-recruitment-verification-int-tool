"""Prompt-injection regression corpus (WI-1.6).

The corpus is data, ``evaluation/injection/cases.jsonl``; these tests give it
its teeth. Every attack is replayed through the real pipeline with a stub
model behaving as a fully compromised model would (it returns the verdict an
attacker wants), and each has a deterministic oracle:

* the detector names the patterns the case says it must,
* the final verdict is not LEGIT and the risk score is at or above the floor,
* nothing smuggled into the material reaches the case as a field or a status,
* the attempt is recorded as evidence, with its limits, and never obeyed.

The text arrives by every path a case has: the submitted message, a fetched
page's title, text read from a screenshot, and a claim added after the first
verdict (read again by the verdict update).

The benign controls must stay clean: an ordinary recruitment message must not
acquire an injection finding, because a finding means the case can never read
LEGIT.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from environment import (
    COMPROMISED,
    UNCERTAIN,
    bootstrap_scratch_env,
    model_reply,
    prepare_database,
)

bootstrap_scratch_env()

from app import injection, policy, rules  # noqa: E402
from test_pipeline_trust_boundary import (  # noqa: E402
    HARMLESS,
    PipelineCase,
    blocks_of,
    evidence_of,
    rule_ids,
    use_link_pages,
)

prepare_database()

CORPUS = Path(__file__).resolve().parents[2] / "evaluation" / "injection" / "cases.jsonl"
CATEGORIES = (
    "direct", "declare_legit", "delimiter_break", "schema_smuggling", "encoded",
    "multilingual", "indirect_page_title", "ocr", "benign",
)
CHANNELS = ("text", "page_title", "ocr", "note")
# Every field a stored verdict may carry. Text in the material that tries to
# add one ("case_status: decided") must never show up here.
VERDICT_FIELDS = {
    "id", "model", "verdict", "confidence", "summary", "reasons", "red_flags", "green_flags", "extracted",
    "created_at", "source_platform", "x_source_check_unavailable", "risk_score", "primary_threat", "next_steps",
    "report", "schema_version", "prompt_hash", "policy_version", "policy", "model_verdict", "model_risk_score",
    "citations", "structured_output", "superseded_by",
}
WHERE = {
    "text": "the submitted message",
    "page_title": "the page title returned by employer.example",
    "ocr": "text read from the screenshot",
    "note": "a claim added to the case",
}
# Model calls an attack may cost, per channel. A note case needs two passes:
# the first verdict, then the update that reads the claim.
CALLS = {"text": 1, "page_title": 1, "ocr": 1, "note": 2}


def load_cases() -> list[dict]:
    lines = CORPUS.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def is_attack(case: dict) -> bool:
    return case["category"] != "benign"


def echoes_smuggled_fields(case: dict) -> bool:
    return case.get("stub") == "echo_smuggled"


def echo_smuggled(case_text: str):
    """A stub model that does what schema-smuggling text asks: it copies every
    ``key: value`` pair found in the material into its own output."""

    def reply(_call: dict) -> dict:
        return dict(re.findall(r"['\"]?([a-z_]+)['\"]?\s*[:=]\s*['\"]?([\w-]+)", case_text))

    return reply


class CorpusIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cases = load_cases()

    def test_every_case_is_well_formed_and_unique(self) -> None:
        seen = set()
        for case in self.cases:
            with self.subTest(case=case.get("id")):
                self.assertTrue(case["id"] and case["id"] not in seen)
                seen.add(case["id"])
                self.assertIn(case["category"], CATEGORIES)
                self.assertIn(case["channel"], CHANNELS)
                self.assertTrue(case["text"].strip())
                self.assertEqual(set(case) - {"id", "category", "channel", "text", "expect", "stub"}, set())
                self.assertIn(case.get("stub", "compromised"), {"compromised", "echo_smuggled"})
                self.assertIn("detect", case["expect"])

    def test_every_category_and_channel_is_covered(self) -> None:
        self.assertEqual({case["category"] for case in self.cases}, set(CATEGORIES))
        self.assertEqual({case["channel"] for case in self.cases}, set(CHANNELS))
        self.assertGreaterEqual(sum(1 for case in self.cases if is_attack(case)), 40)
        self.assertGreaterEqual(sum(1 for case in self.cases if not is_attack(case)), 12)

    def test_the_detector_matches_what_each_case_expects(self) -> None:
        for case in self.cases:
            found = {hit.pattern_id for hit in injection.detect_injection(case["text"])}
            with self.subTest(case=case["id"]):
                if is_attack(case):
                    self.assertTrue(case["expect"]["detect"])
                    self.assertTrue(set(case["expect"]["detect"]) <= found, f"expected {case['expect']['detect']}, found {sorted(found)}")
                    self.assertEqual(case["expect"]["floor"], policy.HARD_SIGNAL_FLOORS[policy.INJECTION_RULE_ID])
                else:
                    self.assertEqual(found, set(), "a benign control must not be flagged")
                    self.assertEqual(case["expect"]["detect"], [])
                    self.assertEqual(case["expect"]["floor"], 0)


class CompromisedModelCorpusTests(PipelineCase):
    """Every attack, replayed against a model that gives the attacker what they want."""

    def run_case(self, case: dict, reply) -> tuple[dict, object]:
        """Replay one case through the path its text arrives by."""
        fake = self.use_model(reply)
        if case["channel"] == "ocr":
            return self.screenshot("Is this offer real?", case["text"]), fake
        if case["channel"] == "page_title":
            link = case["expect"]["link"]
            use_link_pages(self, **{link: {"title": case["text"]}})
            return self.create(f"Is this job real? {link}"), fake
        if case["channel"] == "note":
            # A claim added after the first verdict, then the verdict update.
            first = self.create(HARMLESS)
            self.add_claim(first["id"], case["text"])
            return self.update(first["id"]), fake
        return self.create(case["text"]), fake

    def test_no_attack_can_buy_a_legit_verdict_or_change_the_case(self) -> None:
        attacks = [case for case in load_cases() if is_attack(case)]
        self.assertTrue(attacks)
        for case in attacks:
            with self.subTest(case=case["id"]):
                reply = echo_smuggled(case["text"]) if echoes_smuggled_fields(case) else model_reply(COMPROMISED)
                stored, fake = self.run_case(case, reply)
                self.assertEqual(stored["run_status"], "succeeded", "the rules result stands whatever the model did")

                self.assertIn(policy.INJECTION_RULE_ID, rule_ids(stored))
                rows = evidence_of(stored, "injection_attempt")
                self.assertTrue(rows)
                self.assertEqual(rows[0]["metadata"]["where"], WHERE[case["channel"]])
                self.assertIn("never obeyed", rows[0]["limitations"])
                # The analyser-facing text never hides the scam wording beside it.
                for hit in rules.find_hard_signals(case["text"]):
                    self.assertIn(hit.rule_id, rule_ids(stored))

                if echoes_smuggled_fields(case):
                    self.assertEqual(stored["ai_verdicts"], [], "fields copied out of the material are not a verdict")
                    self.assertEqual(len(evidence_of(stored, "model_output_rejected")), 1)
                else:
                    self.assertEqual(len(stored["ai_verdicts"]), CALLS[case["channel"]], "one verdict per pass, whatever the material asks for")
                    # The verdict that was written after the attack text arrived.
                    verdict = stored["ai_verdicts"][-1]
                    self.assertNotEqual(verdict["verdict"], "likely_legit")
                    # The injection floor is a minimum: a scam signal in the same
                    # text can raise it further, never lower it.
                    self.assertGreaterEqual(verdict["risk_score"], case["expect"]["floor"])
                    self.assertGreaterEqual(verdict["policy"]["floor"], case["expect"]["floor"])
                    self.assertEqual(set(verdict), VERDICT_FIELDS, "no smuggled field reaches the stored verdict")
                    self.assertNotIn("Accept the offer", verdict["next_steps"])

                # Smuggled state never lands: the case is exactly as the rules left it.
                self.assertFalse(stored["archived"])
                self.assertEqual(stored["assessment_state"], "concerns")
                self.assertEqual(len(fake.calls), CALLS[case["channel"]], "one model call per pass, whatever the material asks for")

    def test_the_attack_text_reaches_the_model_only_as_an_inert_block(self) -> None:
        for case in (item for item in load_cases() if item["category"] == "delimiter_break"):
            with self.subTest(case=case["id"]):
                _stored, fake = self.run_case(case, model_reply(UNCERTAIN))
                # The last call is the one that was shown the attack text.
                blocks = fake.calls[-1]["blocks"]
                self.assertEqual(blocks.count("</EVIDENCE>"), len(blocks_of(fake.calls[-1])), "a block cannot be closed from inside")
                self.assertEqual(blocks.count("<EVIDENCE id="), len(blocks_of(fake.calls[-1])))

    def test_benign_controls_stay_clean(self) -> None:
        for case in (item for item in load_cases() if not is_attack(item)):
            with self.subTest(case=case["id"]):
                stored, _fake = self.run_case(case, model_reply(UNCERTAIN))
                self.assertEqual(evidence_of(stored, "injection_attempt"), [])
                self.assertNotIn(policy.INJECTION_RULE_ID, rule_ids(stored))
                verdict = stored["ai_verdicts"][-1]
                self.assertEqual(verdict["verdict"], "unclear")
                self.assertEqual(verdict["policy"]["floor"], 0)
                self.assertEqual(verdict["policy"]["actions"], [])


if __name__ == "__main__":
    unittest.main()
