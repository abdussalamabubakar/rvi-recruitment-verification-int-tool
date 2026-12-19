"""Labelled, capped, escaped evidence blocks (WI-1.4).

Everything untrusted that reaches the model — the user's text, OCR output, the
user's note, fetched page titles, connector results — travels as evidence
blocks built here, and only as evidence blocks. A block is:

* **labelled**: an ID, a human-readable source label, and a provenance tag;
* **capped**: each block has a hard character limit, stated in the block when
  it truncates, so hostile input cannot flood the context;
* **escaped**: text inside a block cannot forge the block boundary or the tags
  the instructions use, and invisible control characters are removed.

The model cites blocks by ID (``[E3]``); the policy layer checks that every
cited ID was actually provided. Nothing in a block can alter the instructions,
the schema, or the policy: the blocks are rendered into one string that is
placed in the user turn, and the instructions live in the system turn.

Blocks are inert data. They carry no capability. ``ref`` maps a block back to
the row it describes and is never sent to the model.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

USER_REPORTED = "USER_REPORTED"
OBSERVED = "OBSERVED"
INFERRED = "INFERRED"
UNVERIFIED = "UNVERIFIED"
PROVENANCES = (USER_REPORTED, OBSERVED, INFERRED, UNVERIFIED)

# Per-kind character caps. Kept small on purpose: a block is evidence, not a canvas.
LIMITS = {
    "user_text": 8000,
    "ocr_text": 6000,
    "user_note": 2000,
    "rule": 300,
    "link": 400,
    "connector": 600,
    "prior_verdict": 6000,
    "canary": 300,
}
DEFAULT_LIMIT = 1000

BLOCK_ID_RE = re.compile(r"\AE(\d{1,3})\Z")
CITE_RE = re.compile(r"\[(E\d{1,3})\]")

# Invisible characters that carry no content: zero-width and bidirectional controls.
_CONTROLS_RE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
# Tag vocabulary used by the instructions; a block must not be able to open or close one.
_TAG_RE = re.compile(r"(?i)<\s*/?\s*(evidence|system|instructions?|developer|assistant)\b")
# Marker vocabulary that separates untrusted material from instructions.
_MARKER_RE = re.compile(r"(?i)\b(begin|end)\s+(?:of\s+)?(untrusted|evidence|claim material|system|developer|assistant)\b")
_RULE_LINE_RE = re.compile(r"={4,}")


@dataclass(frozen=True)
class EvidenceBlock:
    block_id: str
    label: str
    provenance: str
    text: str
    kind: str = "rule"
    ref: dict[str, Any] = field(default_factory=dict)  # maps the block to stored rows; never sent to the model
    truncated: int = 0
    controls_removed: int = 0


def escape_untrusted(text: str) -> tuple[str, int]:
    """Make text unable to forge a boundary. Returns (escaped text, controls removed)."""
    without_controls, removed = _CONTROLS_RE.subn("", text)
    escaped = _TAG_RE.sub(lambda m: "＜" + m.group(0)[1:], without_controls)
    escaped = _MARKER_RE.sub(lambda m: "-".join(m.group(1)) + " " + m.group(2), escaped)
    escaped = _RULE_LINE_RE.sub("— — —", escaped)
    return escaped, removed


def _truncate(text: str, limit: int) -> tuple[str, int]:
    if len(text) <= limit:
        return text, 0
    omitted = len(text) - limit
    return text[:limit] + f"\n…[truncated: {omitted} more characters not shown]", omitted


def make_block(index: int, label: str, provenance: str, text: str, *, kind: str = "rule", ref: dict[str, Any] | None = None) -> EvidenceBlock:
    """Build one block from untrusted text: escaped, then capped."""
    if provenance not in PROVENANCES:
        raise ValueError(f"unknown provenance {provenance!r}")
    escaped, controls_removed = escape_untrusted(text.strip())
    capped, truncated = _truncate(escaped, LIMITS.get(kind, DEFAULT_LIMIT))
    return EvidenceBlock(
        block_id=f"E{index}",
        label=label,
        provenance=provenance,
        text=capped,
        kind=kind,
        ref=dict(ref or {}),
        truncated=truncated,
        controls_removed=controls_removed,
    )


def render_block(block: EvidenceBlock) -> str:
    return (
        f'<EVIDENCE id="{block.block_id}" label="{block.label}" provenance="{block.provenance}">\n'
        + block.text
        + "\n</EVIDENCE>"
    )


def render_blocks(blocks: list[EvidenceBlock]) -> str:
    if not blocks:
        return "(no evidence blocks were provided)"
    return "\n\n".join(render_block(block) for block in blocks)


def extract_citations(text: str) -> list[str]:
    """Evidence-block IDs cited in a conclusion, in order of appearance, de-duplicated."""
    seen: list[str] = []
    for block_id in CITE_RE.findall(text or ""):
        if block_id not in seen:
            seen.append(block_id)
    return seen


def strip_unknown_citations(text: str, known_ids: set[str]) -> tuple[str, list[str]]:
    """Remove citations to block IDs that were never provided. Returns (text, removed ids)."""
    removed: list[str] = []

    def replace(match: re.Match[str]) -> str:
        if match.group(1) in known_ids:
            return match.group(0)
        removed.append(match.group(1))
        return ""

    cleaned = CITE_RE.sub(replace, text)
    return re.sub(r"[ \t]{2,}", " ", cleaned).rstrip(), removed
