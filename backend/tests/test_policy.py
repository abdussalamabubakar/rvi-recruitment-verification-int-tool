"""Policy layer with asymmetric authority (WI-1.3): one deterministic oracle per rule."""

from __future__ import annotations

import json
import unittest

from app import contract, policy


def proposal(verdict: str = "likely_scam", risk=None, reasons=None, green=None, summary: str = "s"):
    return contract.VerdictV1.model_validate({
        "verdict": verdict, "confidence": 70, "summary": summary,
        "reasons": reasons or [], "red_flags": [], "green_flags": green or [],
        "extracted": {"claims": [], "contacts": [], "links": []},
        "risk_score": risk,
    })


def decide(model, *, floor=0, sources=None, known=None, supporting=None, canary=False):
    known = known or set()
    return policy.decide(
        model, floor=floor, floor_sources=sources or [], known_ids=set(known),
        supporting_ids=set(supporting if supporting is not None else known), canary_leaked=canary,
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


if __name__ == "__main__":
    unittest.main()
