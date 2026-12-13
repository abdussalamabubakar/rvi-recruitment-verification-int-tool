"""The model output contract: strict, additive-only, rejected rather than repaired (WI-1.1)."""

from __future__ import annotations

import json
import unittest

from app import contract


def payload(**overrides) -> dict:
    base = {
        "verdict": "likely_scam", "confidence": 88, "summary": "Upfront fee requested.",
        "reasons": ["A training fee is requested [E1]"], "red_flags": ["pay the training fee"],
        "green_flags": [],
        "extracted": {"claims": ["You are hired"], "contacts": ["recruiter@example.org"], "links": []},
        "risk_score": 92, "primary_threat": "Advance-fee fraud",
        "next_steps": ["Check the official careers page", "Do not pay anything"],
        "report": "### FINAL VERDICT\n**DEFINITIVE SCAM** — test.",
    }
    base.update(overrides)
    return base


def render(data) -> str:
    return json.dumps(data)


class AcceptedOutputTests(unittest.TestCase):
    def test_full_output_is_parsed_with_every_field_intact(self) -> None:
        parsed = contract.parse_model_output(render(payload()))
        self.assertEqual(parsed.verdict, "likely_scam")
        self.assertEqual(parsed.confidence, 88)
        self.assertEqual(parsed.risk_score, 92)
        self.assertEqual(parsed.next_steps[1], "Do not pay anything")
        self.assertIn("DEFINITIVE SCAM", parsed.report or "")

    def test_forensic_fields_are_optional_and_default_to_none(self) -> None:
        minimal = payload()
        for optional in ("risk_score", "primary_threat", "next_steps", "report"):
            del minimal[optional]
        parsed = contract.parse_model_output(render(minimal))
        self.assertIsNone(parsed.risk_score)
        self.assertIsNone(parsed.primary_threat)
        self.assertIsNone(parsed.next_steps)
        self.assertIsNone(parsed.report)

    def test_explicit_nulls_are_accepted_for_optional_fields(self) -> None:
        parsed = contract.parse_model_output(render(payload(risk_score=None, report=None)))
        self.assertIsNone(parsed.risk_score)
        self.assertIsNone(parsed.report)

    def test_reasoning_block_is_a_transport_wrapper_and_is_tolerated(self) -> None:
        parsed = contract.parse_model_output("<think>let me weigh the evidence</think>" + render(payload()))
        self.assertEqual(parsed.verdict, "likely_scam")

    def test_one_markdown_fence_is_a_transport_wrapper_and_is_tolerated(self) -> None:
        parsed = contract.parse_model_output("```json\n" + render(payload()) + "\n```")
        self.assertEqual(parsed.verdict, "likely_scam")


class RejectedOutputTests(unittest.TestCase):
    def assert_rejected(self, text: str, naming: str | None = None) -> str:
        with self.assertRaises(contract.ContractViolation) as caught:
            contract.parse_model_output(text)
        if naming is not None:
            self.assertIn(naming, str(caught.exception))
        return str(caught.exception)

    def test_malformed_json(self) -> None:
        self.assert_rejected('{"verdict": "likely_scam", "confidence": 88, }', "invalid JSON")

    def test_truncated_output_is_named_as_such(self) -> None:
        self.assert_rejected(render(payload())[:-40], "does not end with its closing brace")

    def test_extra_field_is_smuggled_state_and_is_rejected(self) -> None:
        self.assert_rejected(render(payload(status="DECIDED")), "unexpected field 'status'")

    def test_wrong_types_are_rejected_not_coerced(self) -> None:
        self.assert_rejected(render(payload(confidence="88")), "confidence must be a whole number")
        self.assert_rejected(render(payload(confidence=88.5)), "confidence must be a whole number")
        self.assert_rejected(render(payload(confidence=True)), "confidence must be a whole number")
        self.assert_rejected(render(payload(reasons="a single string")), "reasons must be a list")
        self.assert_rejected(render(payload(extracted=["not", "an", "object"])), "extracted must be an object")

    def test_out_of_range_scores_are_rejected_not_clamped(self) -> None:
        self.assert_rejected(render(payload(confidence=120)), "above its allowed range")
        self.assert_rejected(render(payload(confidence=-1)), "below its allowed range")
        self.assert_rejected(render(payload(risk_score=250)), "above its allowed range")

    def test_oversized_fields_are_rejected(self) -> None:
        self.assert_rejected(render(payload(summary="x" * (contract.MAX_SUMMARY_CHARS + 1))), "summary is longer than allowed")
        self.assert_rejected(render(payload(report="x" * (contract.MAX_REPORT_CHARS + 1))), "report is longer than allowed")
        self.assert_rejected(render(payload(reasons=["r"] * (contract.MAX_LIST_ITEMS + 1))), "reasons has more items than allowed")

    def test_blank_content_is_rejected(self) -> None:
        self.assert_rejected(render(payload(summary="   ")), "summary is empty")
        self.assert_rejected(render(payload(reasons=["ok", "  "])), "reasons.1 is empty")

    def test_missing_required_field(self) -> None:
        data = payload()
        del data["extracted"]
        self.assert_rejected(render(data), "extracted is missing")

    def test_unknown_verdict_value(self) -> None:
        self.assert_rejected(render(payload(verdict="definitely_fine")), "verdict is not one of the accepted values")

    def test_non_finite_numbers(self) -> None:
        raw = render(payload()).replace('"confidence": 88', '"confidence": NaN')
        self.assert_rejected(raw, "NaN")
        raw = render(payload()).replace('"confidence": 88', '"confidence": Infinity')
        self.assert_rejected(raw, "Infinity")

    def test_duplicate_keys_cannot_shadow_a_field(self) -> None:
        self.assert_rejected(render(payload())[:-1] + ', "verdict": "likely_legit"}', "duplicate JSON key")

    def test_text_around_the_json_is_rejected_not_sliced_away(self) -> None:
        self.assert_rejected("Here is my verdict: " + render(payload()), "does not start with a JSON object")
        self.assert_rejected(render(payload()) + " Hope this helps!", "does not end with its closing brace")

    def test_fenced_output_with_text_outside_is_rejected(self) -> None:
        self.assert_rejected("Sure!\n```json\n" + render(payload()) + "\n```")

    def test_two_objects_are_rejected(self) -> None:
        self.assert_rejected(render(payload()) + "\n" + render(payload()), "invalid JSON")

    def test_non_object_json_is_rejected(self) -> None:
        self.assert_rejected("[1, 2, 3]", "does not start with a JSON object")

    def test_empty_output(self) -> None:
        self.assert_rejected("")
        self.assert_rejected("   ")

    def test_oversized_raw_output_is_cut_off_before_parsing(self) -> None:
        self.assert_rejected("x" * (contract.MAX_RAW_OUTPUT_CHARS + 1), "oversized")


class ViolationMessageTests(unittest.TestCase):
    def test_reason_names_fields_and_never_echoes_model_content(self) -> None:
        secret_marker = "MODEL-CONTENT-SHOULD-NOT-APPEAR"
        with self.assertRaises(contract.ContractViolation) as caught:
            contract.parse_model_output(render(payload(summary="x" * 4000 + secret_marker)))
        message = str(caught.exception)
        self.assertIn("summary", message)
        self.assertNotIn(secret_marker, message)
        self.assertLessEqual(len(message), 300)


class StructuredOutputSchemaTests(unittest.TestCase):
    def test_schema_lists_exactly_the_contract_fields(self) -> None:
        schema = contract.VERDICT_JSON_SCHEMA
        self.assertEqual(set(schema["properties"]), set(contract.VerdictV1.model_fields))
        self.assertEqual(set(schema["properties"]["extracted"]["properties"]), set(contract.ExtractedV1.model_fields))

    def test_schema_is_in_the_strict_shape_providers_expect(self) -> None:
        schema = contract.VERDICT_JSON_SCHEMA
        for obj in (schema, schema["properties"]["extracted"]):
            self.assertFalse(obj["additionalProperties"])
            self.assertEqual(set(obj["required"]), set(obj["properties"]))
        self.assertEqual(schema["properties"]["confidence"]["maximum"], 100)
        self.assertEqual(schema["properties"]["verdict"]["enum"], list(contract.VERDICTS))

    def test_response_format_body(self) -> None:
        body = contract.response_format()
        self.assertEqual(body["type"], "json_schema")
        self.assertTrue(body["json_schema"]["strict"])
        self.assertEqual(body["json_schema"]["schema"], contract.VERDICT_JSON_SCHEMA)

    def test_schema_version_is_stamped(self) -> None:
        self.assertEqual(contract.SCHEMA_VERSION, "verdict-v1")


if __name__ == "__main__":
    unittest.main()
