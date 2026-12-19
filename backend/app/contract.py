"""The model output contract: a quarantined model may only speak this schema.

The model is a recommender with no authority. Everything it returns passes
through here before any other code sees it, and anything that does not satisfy
the contract is REJECTED, never repaired:

* extra fields are forbidden (a model cannot smuggle state or instructions);
* types are strict (no ``"85%"`` or ``"88"`` coerced into integers);
* ranges and sizes are enforced (out-of-range and oversized are rejections);
* the JSON payload is never sliced, patched, or completed.

Only transport wrappers are tolerated: reasoning ``<think>`` blocks and a
single markdown fence around the JSON. A rejection is recorded as evidence and
the case keeps its deterministic result (see ``services._run_model`` and
``services._persist_outcome``).

The field set is the published verdict contract and is additive-only: new
fields may be added, existing ones are never renamed or removed.
"""
from __future__ import annotations

import json
import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

SCHEMA_VERSION = "verdict-v1"

VERDICTS = ("likely_scam", "likely_legit", "unclear")
Verdict = Literal["likely_scam", "likely_legit", "unclear"]

MAX_LIST_ITEMS = 12
MAX_EXTRACTED_ITEMS = 30
MAX_ITEM_CHARS = 600
MAX_STEP_CHARS = 400
MAX_SUMMARY_CHARS = 2000
MAX_THREAT_CHARS = 200
MAX_NEXT_STEPS = 5
MAX_REPORT_CHARS = 20000
# Hard stop before any parsing: a runaway or hostile response never reaches the
# regexes or the JSON decoder.
MAX_RAW_OUTPUT_CHARS = 200_000


class ContractViolation(ValueError):
    """The model output does not satisfy the contract. Never repaired."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)


_ListItem = Annotated[str, Field(min_length=1, max_length=MAX_ITEM_CHARS)]


class ExtractedV1(_Strict):
    claims: list[_ListItem] = Field(max_length=MAX_EXTRACTED_ITEMS)
    contacts: list[_ListItem] = Field(max_length=MAX_EXTRACTED_ITEMS)
    links: list[_ListItem] = Field(max_length=MAX_EXTRACTED_ITEMS)


class VerdictV1(_Strict):
    """Everything the model is allowed to say, and nothing more."""

    verdict: Verdict
    confidence: int = Field(ge=0, le=100)
    summary: str = Field(min_length=1, max_length=MAX_SUMMARY_CHARS)
    reasons: list[_ListItem] = Field(max_length=MAX_LIST_ITEMS)
    red_flags: list[_ListItem] = Field(max_length=MAX_LIST_ITEMS)
    green_flags: list[_ListItem] = Field(max_length=MAX_LIST_ITEMS)
    extracted: ExtractedV1
    risk_score: int | None = Field(default=None, ge=0, le=100)
    primary_threat: str | None = Field(default=None, min_length=1, max_length=MAX_THREAT_CHARS)
    next_steps: list[Annotated[str, Field(min_length=1, max_length=MAX_STEP_CHARS)]] | None = Field(
        default=None, max_length=MAX_NEXT_STEPS
    )
    report: str | None = Field(default=None, min_length=1, max_length=MAX_REPORT_CHARS)


def _nullable(schema: dict[str, Any]) -> dict[str, Any]:
    return {"anyOf": [schema, {"type": "null"}]}


def _string(max_length: int) -> dict[str, Any]:
    return {"type": "string", "minLength": 1, "maxLength": max_length}


def _strings(max_items: int, max_length: int) -> dict[str, Any]:
    return {"type": "array", "items": _string(max_length), "maxItems": max_items}


# Hand-written rather than dumped from the model so it is readable, reviewable,
# and in the flat "everything required, nullable via anyOf" shape that strict
# structured-output modes expect. test_contract keeps it in step with VerdictV1.
VERDICT_JSON_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "rvi_verdict_v1",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "verdict", "confidence", "summary", "reasons", "red_flags", "green_flags", "extracted",
        "risk_score", "primary_threat", "next_steps", "report",
    ],
    "properties": {
        "verdict": {"type": "string", "enum": list(VERDICTS)},
        "confidence": {"type": "integer", "minimum": 0, "maximum": 100},
        "summary": _string(MAX_SUMMARY_CHARS),
        "reasons": _strings(MAX_LIST_ITEMS, MAX_ITEM_CHARS),
        "red_flags": _strings(MAX_LIST_ITEMS, MAX_ITEM_CHARS),
        "green_flags": _strings(MAX_LIST_ITEMS, MAX_ITEM_CHARS),
        "extracted": {
            "type": "object",
            "additionalProperties": False,
            "required": ["claims", "contacts", "links"],
            "properties": {
                "claims": _strings(MAX_EXTRACTED_ITEMS, MAX_ITEM_CHARS),
                "contacts": _strings(MAX_EXTRACTED_ITEMS, MAX_ITEM_CHARS),
                "links": _strings(MAX_EXTRACTED_ITEMS, MAX_ITEM_CHARS),
            },
        },
        "risk_score": _nullable({"type": "integer", "minimum": 0, "maximum": 100}),
        "primary_threat": _nullable(_string(MAX_THREAT_CHARS)),
        "next_steps": _nullable(_strings(MAX_NEXT_STEPS, MAX_STEP_CHARS)),
        "report": _nullable(_string(MAX_REPORT_CHARS)),
    },
}


_THINK_RE = re.compile(r"<think>.*?</think>", re.S)
_FENCE_RE = re.compile(r"\A```(?:json)?[ \t]*\r?\n(.*?)\r?\n[ \t]*```\Z", re.S)


def extract_json_payload(text: str) -> str:
    """Remove transport wrappers only. Returns the exact JSON text.

    Anything other than one bare JSON object — preamble, trailing commentary,
    a fenced block with text around it — is a rejection, not something to trim.
    """
    if len(text) > MAX_RAW_OUTPUT_CHARS:
        raise ContractViolation(f"output is oversized (more than {MAX_RAW_OUTPUT_CHARS} characters)")
    cleaned = _THINK_RE.sub("", text).strip()
    fenced = _FENCE_RE.match(cleaned)
    if fenced:
        cleaned = fenced.group(1).strip()
    if not cleaned.startswith("{"):
        raise ContractViolation("output does not start with a JSON object (text before the JSON, or not JSON at all)")
    if not cleaned.endswith("}"):
        raise ContractViolation("output does not end with its closing brace (a truncated response, or text after the JSON)")
    return cleaned


def _reject_constant(name: str) -> None:
    raise ContractViolation(f"non-standard JSON constant {name} is not allowed")


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, Any]:
    seen: set[str] = set()
    for key, _value in pairs:
        if key in seen:
            raise ContractViolation(f"duplicate JSON key '{key}'")
        seen.add(key)
    return dict(pairs)


_PLAIN_ERROR = {
    "missing": "{loc} is missing",
    "extra_forbidden": "unexpected field '{loc}'",
    "int_type": "{loc} must be a whole number",
    "int_parsing": "{loc} must be a whole number",
    "int_from_float": "{loc} must be a whole number",
    "string_type": "{loc} must be text",
    "string_too_short": "{loc} is empty",
    "string_too_long": "{loc} is longer than allowed",
    "too_short": "{loc} has fewer items than allowed",
    "too_long": "{loc} has more items than allowed",
    "greater_than_equal": "{loc} is below its allowed range",
    "less_than_equal": "{loc} is above its allowed range",
    "literal_error": "{loc} is not one of the accepted values",
    "list_type": "{loc} must be a list",
    "model_type": "{loc} must be an object",
    "model_attributes_type": "{loc} must be an object",
}


def describe_validation_error(exc: ValidationError, limit: int = 3) -> str:
    """A short, stable reason that names fields only — never the model's content."""
    parts: list[str] = []
    for error in exc.errors():
        loc = ".".join(str(piece) for piece in error["loc"]) or "output"
        template = _PLAIN_ERROR.get(error["type"])
        if template is None:
            # Unknown validator: keep pydantic's message, which never echoes input.
            parts.append(f"{loc}: {error.get('msg', 'is not valid')}")
        else:
            parts.append(template.format(loc=loc))
        if len(parts) >= limit:
            break
    remaining = exc.error_count() - len(parts)
    if remaining > 0:
        parts.append(f"and {remaining} more")
    return "; ".join(parts)[:300]


def parse_model_output(text: str) -> VerdictV1:
    """Validate one model response against the contract or raise ContractViolation."""
    payload = extract_json_payload(text or "")
    try:
        data = json.loads(payload, parse_constant=_reject_constant, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise ContractViolation(f"invalid JSON ({exc.msg} at character {exc.pos})") from None
    if not isinstance(data, dict):
        raise ContractViolation("output is not a JSON object")
    try:
        return VerdictV1.model_validate(data)
    except ValidationError as exc:
        raise ContractViolation(describe_validation_error(exc)) from None


def response_format() -> dict[str, Any]:
    """The structured-output request body for providers that honour it."""
    return {
        "type": "json_schema",
        "json_schema": {"name": "rvi_verdict", "strict": True, "schema": VERDICT_JSON_SCHEMA},
    }
