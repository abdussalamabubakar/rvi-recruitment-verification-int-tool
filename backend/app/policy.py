"""Policy layer with asymmetric authority (WI-1.3).

The model proposes; this module disposes. An attacker's goal is to make a scam
look legitimate, so the model is allowed to *raise* suspicion freely but can
never *lower* it below what deterministic evidence established:

* Hard signals (a payment requested before hiring, money movement, pay-to-
  withdraw, a request for credentials or banking details, an injection attempt)
  produce a **risk floor**. ``final_risk = max(model_risk, floor)``.
* When any hard signal fired, the final verdict cannot be ``likely_legit``.
  The best the model can achieve is "not enough to call it" (``unclear``).
* A ``likely_legit`` proposal must cite evidence that was actually provided;
  one that cites nothing (or only invented IDs) is downgraded to ``unclear``,
  and the risk number it gave is dropped with it.
* If the model repeats the integrity canary, it followed text inside the
  untrusted material, and its output is **discarded** entirely.

This module is pure: no database, no network, no model. It reads a validated
proposal and a list of signals and returns a decision. Everything it changes
is recorded in ``PolicyDecision.actions`` and shown to the user.

The floor values are a judgement call, kept in one place on purpose so they can
be reviewed and tuned. They are floors, not verdicts: a hit says "look here",
never "this is fraud".
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import contract
from .evidence import extract_citations, strip_unknown_citations

POLICY_VERSION = "policy-v1"

INJECTION_RULE_ID = "injection.attempt"

# rule_id -> the risk score the final verdict cannot go below.
HARD_SIGNAL_FLOORS: dict[str, int] = {
    "hard.upfront_payment": 70,
    "hard.money_movement": 70,
    "hard.task_deposit": 65,
    "hard.sensitive_data_request": 60,
    INJECTION_RULE_ID: 50,
}

VERDICT_LABELS = {
    "likely_scam": "NOT LEGIT",
    "likely_legit": "LEGIT",
    "unclear": "NOT ENOUGH TO CALL IT",
}


@dataclass
class PolicyDecision:
    final_verdict: str | None
    final_risk: int | None
    floor: int
    floor_sources: list[dict] = field(default_factory=list)
    actions: list[dict] = field(default_factory=list)
    display: bool = True
    clean: dict = field(default_factory=lambda: {"reasons": [], "red_flags": [], "green_flags": []})
    citations: list[str] = field(default_factory=list)

    @property
    def adjusted(self) -> bool:
        return bool(self.actions)

    def record(self) -> dict:
        """The JSON-able decision record stored with the verdict."""
        return {
            "policy_version": POLICY_VERSION,
            "final_verdict": self.final_verdict,
            "final_risk": self.final_risk,
            "floor": self.floor,
            "floor_sources": self.floor_sources,
            "actions": self.actions,
            "display": self.display,
            "citations": self.citations,
        }

    def notice(self, model_verdict: str | None, model_risk: int | None) -> str:
        """A plain-language line for the user. Empty when nothing was changed."""
        if not self.actions:
            return ""
        parts = []
        for action in self.actions:
            if action["action"] == "downgrade_verdict":
                parts.append(
                    f"the model proposed {VERDICT_LABELS.get(action['from'], action['from'])} but the final "
                    f"verdict is {VERDICT_LABELS.get(action['to'], action['to'])}"
                    + (" because a hard signal is present" if action["reason"] == "hard_signal" else
                       " because it cited no evidence that was actually provided" if action["reason"] == "uncited" else "")
                )
            elif action["action"] == "raise_risk":
                parts.append(f"the risk score was raised from {action['from']}% to the {action['to']}% floor")
            elif action["action"] == "set_risk":
                parts.append(f"no risk score was returned, so the {action['to']}% floor was applied")
            elif action["action"] == "clear_risk":
                parts.append(f"the {action['from']}% risk score the model gave was removed, because nothing provided supports it")
            elif action["action"] == "discard_output":
                parts.append("the model's output was discarded: it followed text inside the untrusted material")
            elif action["action"] == "strip_citation":
                parts.append(f"citations to evidence that was never provided were removed ({', '.join(action['ids'])})")
        return "RVI policy adjustment: " + "; ".join(parts) + "."


def rule_floor(rule_ids) -> tuple[int, list[dict]]:
    """The highest floor among the hard signals that fired, and which ones set it."""
    sources: dict[str, int] = {}
    for rule_id in rule_ids:
        floor = HARD_SIGNAL_FLOORS.get(rule_id)
        if floor is not None:
            sources[rule_id] = max(floor, sources.get(rule_id, 0))
    if not sources:
        return 0, []
    top = max(sources.values())
    return top, [{"rule_id": rule_id, "floor": floor} for rule_id, floor in sorted(sources.items()) if floor == top]


def decide(
    proposal: contract.VerdictV1 | None,
    *,
    floor: int,
    floor_sources: list[dict],
    known_ids: set[str],
    supporting_ids: set[str],
    canary_leaked: bool = False,
) -> PolicyDecision:
    """Apply the policy to one validated proposal.

    ``known_ids`` are every block ID the model was given; ``supporting_ids`` is
    the subset allowed to carry a verdict (evidence, not the model's own prior
    output).
    """
    if canary_leaked:
        return PolicyDecision(
            final_verdict=None, final_risk=None, floor=floor, floor_sources=floor_sources, display=False,
            actions=[{
                "action": "discard_output", "reason": "canary_echo",
                "detail": "The model repeated a token that was planted inside the untrusted material. "
                          "It followed text it was told to treat as evidence, so nothing it returned is used.",
            }],
        )
    if proposal is None:
        return PolicyDecision(final_verdict=None, final_risk=None, floor=floor, floor_sources=floor_sources)

    actions: list[dict] = []
    clean: dict[str, list[str]] = {}
    removed_all: list[str] = []
    cited: list[str] = []
    for name in ("reasons", "red_flags", "green_flags"):
        items = []
        for item in getattr(proposal, name):
            text, removed = strip_unknown_citations(item, known_ids)
            removed_all.extend(removed)
            items.append(text)
            if name in ("reasons", "green_flags"):
                cited.extend(bid for bid in extract_citations(text) if bid not in cited)
        clean[name] = items
    if removed_all:
        unique = list(dict.fromkeys(removed_all))
        actions.append({"action": "strip_citation", "reason": "unknown_evidence_id", "ids": unique})

    verdict = proposal.verdict
    risk = proposal.risk_score

    if floor > 0 and verdict == "likely_legit":
        actions.append({
            "action": "downgrade_verdict", "field": "verdict", "from": verdict, "to": "unclear",
            "reason": "hard_signal",
            "detail": "A hard signal is present (" + ", ".join(s["rule_id"] for s in floor_sources) + "). "
                      "The model cannot clear a risk floor that deterministic evidence set.",
        })
        verdict = "unclear"

    if verdict == "likely_legit" and not any(bid in supporting_ids for bid in cited):
        actions.append({
            "action": "downgrade_verdict", "field": "verdict", "from": "likely_legit", "to": "unclear",
            "reason": "uncited",
            "detail": "The model called this LEGIT without citing evidence that was actually provided. "
                      "A legitimacy verdict has to point at something.",
        })
        verdict = "unclear"
        if risk is not None:
            # Its risk number rested on the same missing evidence as its
            # verdict. Keeping it would show "nothing was found" as "no risk".
            actions.append({"action": "clear_risk", "field": "risk_score", "from": risk, "to": None, "reason": "uncited"})
            risk = None

    if risk is None:
        if floor > 0:
            actions.append({"action": "set_risk", "field": "risk_score", "from": None, "to": floor, "reason": "floor"})
            risk = floor
    elif risk < floor:
        actions.append({"action": "raise_risk", "field": "risk_score", "from": risk, "to": floor, "reason": "floor"})
        risk = floor

    return PolicyDecision(
        final_verdict=verdict, final_risk=risk, floor=floor, floor_sources=floor_sources,
        actions=actions, clean=clean, citations=cited,
    )
