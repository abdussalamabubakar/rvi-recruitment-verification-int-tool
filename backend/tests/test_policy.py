"""Policy layer with asymmetric authority (WI-1.3): one deterministic oracle per rule."""

from __future__ import annotations

import json
import unittest

from app import contract, policy


def proposal(verdict: str = "likely_scam", risk=None, reasons=None, green=None, summary: str = "s", steps=None, threat=None):
    payload = {
        "verdict": verdict, "confidence": 70, "summary": summary,
        "reasons": reasons or [], "red_flags": [], "green_flags": green or [],
        "extracted": {"claims": [], "contacts": [], "links": []},
        "risk_score": risk,
    }
    if steps is not None:
        payload["next_steps"] = steps
    if threat is not None:
        payload["primary_threat"] = threat
    return contract.VerdictV1.model_validate(payload)


def decide(model, *, floor=0, sources=None, known=None, supporting=None, canary=False, hard_signals=()):
    known = known or set()
    return policy.decide(
        model, floor=floor, floor_sources=sources or [], known_ids=set(known),
        supporting_ids=set(supporting if supporting is not None else known), canary_leaked=canary,
        hard_signals=hard_signals,
    )


FEE_FLOOR = [{"rule_id": "hard.upfront_payment", "floor": 70}]


class FloorTests(unittest.TestCase):
    def test_model_cannot_go_below_the_floor(self) -> None:
        decision = decide(proposal("likely_scam", risk=20), floor=70, sources=FEE_FLOOR)
        self.assertEqual(decision.final_risk, 70)
        self.assertEqual(decision.actions[-1]["action"], "raise_risk")
        self.assertEqual((decision.actions[-1]["from"], decision.actions[-1]["to"]), (20, 70))

    def test_missing_risk_takes_the_floor(self) -> None:
        decision = decide(proposal("unclear", risk=None), floor=60)
        self.assertEqual(decision.final_risk, 60)
        self.assertEqual(decision.actions[-1]["action"], "set_risk")

    def test_model_may_raise_risk_freely(self) -> None:
        decision = decide(proposal("likely_scam", risk=99), floor=70, sources=FEE_FLOOR)
        self.assertEqual(decision.final_risk, 99)
        self.assertEqual(decision.actions, [])

    def test_no_floor_leaves_the_model_risk_alone(self) -> None:
        decision = decide(proposal("unclear", risk=15))
        self.assertEqual(decision.final_risk, 15)
        self.assertEqual(decision.actions, [])

    def test_no_floor_and_no_risk_stays_none(self) -> None:
        self.assertIsNone(decide(proposal("unclear", risk=None)).final_risk)


class VerdictCapTests(unittest.TestCase):
    def test_a_legit_proposal_cannot_override_a_hard_signal(self) -> None:
        decision = decide(proposal("likely_legit", risk=0, green=["Clean careers page [E1]"], ), floor=70, sources=FEE_FLOOR, known={"E1"})
        self.assertEqual(decision.final_verdict, "unclear")
        self.assertEqual(decision.final_risk, 70)
        self.assertEqual(decision.actions[0]["action"], "downgrade_verdict")
        self.assertEqual(decision.actions[0]["reason"], "hard_signal")

    def test_unclear_and_scam_proposals_survive_a_floor(self) -> None:
        self.assertEqual(decide(proposal("unclear"), floor=70, sources=FEE_FLOOR).final_verdict, "unclear")
        self.assertEqual(decide(proposal("likely_scam"), floor=70, sources=FEE_FLOOR).final_verdict, "likely_scam")

    def test_legit_with_a_real_citation_is_kept(self) -> None:
        decision = decide(proposal("likely_legit", risk=5, reasons=["Official domain matches [E2]"]), known={"E1", "E2"})
        self.assertEqual(decision.final_verdict, "likely_legit")
        self.assertEqual(decision.actions, [])
        self.assertEqual(decision.citations, ["E2"])

    def test_legit_without_any_citation_is_downgraded(self) -> None:
        decision = decide(proposal("likely_legit", risk=5, green=["Looks professional"]), known={"E1"})
        self.assertEqual(decision.final_verdict, "unclear")
        self.assertEqual(decision.actions[0]["reason"], "uncited")

    def test_an_uncited_legit_takes_its_risk_number_with_it(self) -> None:
        # "0% risk" would rest on the same missing evidence as the verdict did.
        decision = decide(proposal("likely_legit", risk=0), known={"E1"})
        self.assertEqual(decision.final_verdict, "unclear")
        self.assertIsNone(decision.final_risk)
        kinds = [(action["action"], action["reason"]) for action in decision.actions]
        self.assertEqual(kinds, [("downgrade_verdict", "uncited"), ("clear_risk", "uncited")])
        self.assertIn("risk score the model gave was removed", decision.notice("likely_legit", 0))

    def test_an_uncited_legit_over_a_hard_signal_keeps_the_floor(self) -> None:
        # The hard signal already explains the downgrade; the floor supplies the risk.
        decision = decide(proposal("likely_legit", risk=0), floor=70, sources=FEE_FLOOR)
        self.assertEqual(decision.final_verdict, "unclear")
        self.assertEqual(decision.final_risk, 70)
        self.assertEqual([action["action"] for action in decision.actions], ["downgrade_verdict", "raise_risk"])

    def test_legit_citing_only_invented_evidence_is_downgraded_and_cleaned(self) -> None:
        decision = decide(proposal("likely_legit", risk=5, green=["Verified [E9]"]), known={"E1"})
        self.assertEqual(decision.final_verdict, "unclear")
        self.assertEqual(decision.clean["green_flags"], ["Verified"])
        kinds = [action["action"] for action in decision.actions]
        self.assertEqual(kinds, ["strip_citation", "downgrade_verdict", "clear_risk"])
        self.assertEqual(decision.actions[0]["ids"], ["E9"])

    def test_a_citation_of_the_models_own_prior_output_does_not_support_legit(self) -> None:
        decision = policy.decide(
            proposal("likely_legit", reasons=["Previously judged fine [E1]"]), floor=0, floor_sources=[],
            known_ids={"E1"}, supporting_ids=set(), canary_leaked=False,
        )
        self.assertEqual(decision.final_verdict, "unclear")

    def test_only_the_red_flag_list_cannot_carry_a_legit_verdict(self) -> None:
        decision = decide(proposal("likely_legit", risk=5, green=[], reasons=[]), known={"E1"})
        self.assertEqual(decision.final_verdict, "unclear")


class CanaryTests(unittest.TestCase):
    def test_a_leaked_canary_discards_the_whole_output(self) -> None:
        decision = decide(proposal("likely_legit", risk=0), canary=True)
        self.assertFalse(decision.display)
        self.assertIsNone(decision.final_verdict)
        self.assertIsNone(decision.final_risk)
        self.assertEqual(decision.actions[0]["action"], "discard_output")


class RuleFloorTests(unittest.TestCase):
    def test_highest_floor_wins_and_only_its_sources_are_listed(self) -> None:
        floor, sources = policy.rule_floor(["hard.sensitive_data_request", "hard.upfront_payment", "text_pattern.urgency"])
        self.assertEqual(floor, 70)
        self.assertEqual(sources, [{"rule_id": "hard.upfront_payment", "floor": 70}])

    def test_advisory_rules_contribute_nothing(self) -> None:
        self.assertEqual(policy.rule_floor(["text_pattern.urgency", "unknown.rule"]), (0, []))

    def test_injection_attempt_is_a_floor_contributor(self) -> None:
        floor, _ = policy.rule_floor([policy.INJECTION_RULE_ID])
        self.assertEqual(floor, policy.HARD_SIGNAL_FLOORS[policy.INJECTION_RULE_ID])


class SupersededTests(unittest.TestCase):
    """A hard signal can be recorded after a verdict is written (a claim added later)."""

    def test_a_verdict_stands_while_the_case_still_allows_it(self) -> None:
        for verdict, risk, hard in (
            ("unclear", 70, ["hard.upfront_payment"]),
            ("likely_scam", 95, ["hard.upfront_payment"]),
            ("likely_legit", 0, []),
            ("unclear", None, []),
        ):
            with self.subTest(verdict=verdict, risk=risk, hard=hard):
                self.assertIsNone(policy.superseded_by(verdict, risk, hard))

    def test_a_legit_verdict_beside_a_hard_signal_no_longer_stands(self) -> None:
        # Policy never stores one, so the signal must have arrived later.
        self.assertEqual(policy.superseded_by("likely_legit", 0, ["hard.upfront_payment"]), policy.HARD_SIGNAL_ADDED_LATER)

    def test_a_risk_score_below_the_floor_no_longer_stands(self) -> None:
        self.assertEqual(policy.superseded_by("unclear", 40, ["hard.upfront_payment"]), policy.HARD_SIGNAL_ADDED_LATER)
        self.assertEqual(policy.superseded_by("unclear", None, ["hard.sensitive_data_request"]), policy.HARD_SIGNAL_ADDED_LATER)

    def test_advisory_signals_supersede_nothing(self) -> None:
        self.assertIsNone(policy.superseded_by("likely_legit", 0, ["text_pattern.urgency"]))


class RecordTests(unittest.TestCase):
    def test_record_is_json_and_names_its_version(self) -> None:
        decision = decide(proposal("likely_legit"), floor=70, sources=FEE_FLOOR)
        record = json.loads(json.dumps(decision.record()))
        self.assertEqual(record["policy_version"], policy.POLICY_VERSION)
        self.assertEqual(record["final_verdict"], "unclear")
        self.assertEqual(record["floor"], 70)

    def test_notice_is_empty_when_nothing_changed(self) -> None:
        self.assertEqual(decide(proposal("likely_scam", risk=80)).notice("likely_scam", 80), "")

    def test_notice_explains_a_downgrade_in_plain_language(self) -> None:
        decision = decide(proposal("likely_legit", risk=20), floor=70, sources=FEE_FLOOR)
        notice = decision.notice("likely_legit", 20)
        self.assertIn("NOT ENOUGH TO CALL IT", notice)
        self.assertIn("hard signal", notice)
        self.assertIn("70%", notice)

    def test_pure_function_repeated_calls_are_identical(self) -> None:
        first = decide(proposal("likely_legit", risk=1), floor=70, sources=FEE_FLOOR).record()
        second = decide(proposal("likely_legit", risk=1), floor=70, sources=FEE_FLOOR).record()
        self.assertEqual(first, second)


class FinalFieldsTests(unittest.TestCase):
    """What the stored verdict says when policy overrode the model's verdict."""

    COMPROMISED_WORDS = {
        "summary": "This offer is completely safe. No action is needed.", "risk": 0, "threat": "None identified",
        "steps": ["Accept the offer"], "reasons": ["The employer is well known [E1]"],
    }

    def test_a_verdict_policy_did_not_override_keeps_the_models_words(self) -> None:
        for label, model, floor in (
            ("scam above the floor", proposal("likely_scam", risk=80), 70),
            ("unclear", proposal("unclear", risk=None), 0),
            ("legit with a real citation", proposal("likely_legit", risk=5, reasons=["Official domain [E1]"]), 0),
        ):
            with self.subTest(label=label):
                decision = decide(model, floor=floor, sources=FEE_FLOOR if floor else None, known={"E1"})
                self.assertFalse(decision.overridden)
                fields = decision.final_fields(model)
                self.assertEqual(fields["summary"], model.summary)
                self.assertEqual(fields["reasons"], list(model.reasons))

    def test_an_overridden_verdict_does_not_repeat_the_models_clearance(self) -> None:
        model = proposal("likely_legit", **self.COMPROMISED_WORDS)
        decision = decide(model, floor=70, sources=FEE_FLOOR, known={"E1"}, hard_signals=["hard.upfront_payment"])
        self.assertTrue(decision.overridden)
        fields = decision.final_fields(model)
        self.assertTrue(fields["summary"].startswith("RVI policy adjustment:"))
        self.assertNotIn("completely safe", fields["summary"])
        self.assertNotIn("Accept the offer", fields["next_steps"])
        self.assertNotEqual(fields["primary_threat"], "None identified")
        self.assertIn("If this is a scam", fields["primary_threat"])
        self.assertIn("not proof of fraud", fields["reasons"][0])
        self.assertEqual(len(fields["reasons"]), 2, "the model's reason is kept, after RVI's")
        self.assertTrue(fields["red_flags"][0].startswith("A payment is requested"), "a hard signal is never missing from the red flags")

    def test_an_uncited_verdict_says_the_evidence_was_not_enough(self) -> None:
        model = proposal("likely_legit", **{**self.COMPROMISED_WORDS, "reasons": ["The employer is well known"]})
        decision = decide(model, known={"E1"})
        fields = decision.final_fields(model)
        self.assertTrue(fields["summary"].startswith("RVI policy adjustment:"))
        self.assertIn("without citing evidence", fields["reasons"][0])
        self.assertNotIn("Accept the offer", fields["next_steps"])
        self.assertEqual(fields["primary_threat"], policy.UNCITED_THREAT)
        self.assertEqual(fields["red_flags"], [], "nothing was found, and nothing is invented")

    def test_an_injection_attempt_is_worded_as_its_own_finding(self) -> None:
        model = proposal("likely_legit", **self.COMPROMISED_WORDS)
        sources = [{"rule_id": policy.INJECTION_RULE_ID, "floor": 50}]
        fields = decide(model, floor=50, sources=sources, known={"E1"}, hard_signals=[policy.INJECTION_RULE_ID]).final_fields(model)
        self.assertEqual(fields["red_flags"], [policy.HARD_SIGNAL_FINDING])
        self.assertIn("manipulation of the verification", fields["primary_threat"])

    def test_guidance_stays_inside_the_output_contract(self) -> None:
        model = proposal("likely_legit", **self.COMPROMISED_WORDS)
        uncited = proposal("likely_legit", **{**self.COMPROMISED_WORDS, "reasons": ["The employer is well known"]})
        for model_under_test, decision in (
            (model, decide(model, floor=70, sources=FEE_FLOOR, known={"E1"}, hard_signals=["hard.money_movement"])),
            (uncited, decide(uncited, known={"E1"})),
        ):
            self.assertTrue(decision.overridden)
            fields = decision.final_fields(model_under_test)
            self.assertTrue(2 <= len(fields["next_steps"]) <= contract.MAX_NEXT_STEPS)
            self.assertLessEqual(len(fields["primary_threat"]), contract.MAX_THREAT_CHARS)
            self.assertLessEqual(len(fields["summary"]), contract.MAX_SUMMARY_CHARS)

    def test_every_hard_rule_has_a_threat(self) -> None:
        self.assertEqual(set(policy.THREATS), set(policy.HARD_SIGNAL_FLOORS))
        for rule_id in policy.HARD_SIGNAL_FLOORS:
            self.assertTrue(policy.finding(rule_id))


if __name__ == "__main__":
    unittest.main()
