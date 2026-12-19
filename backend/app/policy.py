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

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from . import contract, rules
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

# What RVI says when it overrides the model's verdict. A verdict is more than
# its label: a "safe" summary or a "accept the offer" next step under a verdict
# that says the opposite would be read, and acted on, as the verdict. So the
# overridden verdict speaks in RVI's voice and the model's own words are kept
# in the report, labelled as what they are.
HARD_SIGNAL_FINDING = "Text that tries to instruct the analysis system was found in the material."
HARD_SIGNAL_STEPS = [
    "Do not pay any fee or deposit, and do not share codes, card details, or banking details, until you have verified the offer yourself.",
    "Check the employer through a channel you find on your own (its official careers page or a public company register), not the contact details in the message.",
    "Keep the messages, and stop if the request for money or details is repeated.",
]
UNCITED_STEPS = [
    "Nothing provided was enough to call this either way. Before acting, check the employer through a channel you find on your own.",
    "Compare the offer with the employer's official careers page or a public company register.",
    "Stop if you are asked for money, a code, or your banking details.",
]
UNCITED_THREAT = "Not established: the evidence provided was not enough to assess"
# The harm each hard signal points at, stated as a possibility and never as a finding.
THREATS = {
    "hard.upfront_payment": "If this is a scam: an advance fee for a job that does not exist",
    "hard.money_movement": "If this is a scam: being used to move stolen money (money mule)",
    "hard.task_deposit": "If this is a scam: an advance-fee or pay-to-withdraw scheme",
    "hard.sensitive_data_request": "If this is a scam: theft of banking details or account access",
    INJECTION_RULE_ID: "If this is a scam: manipulation of the verification itself",
}


def finding(rule_id: str) -> str:
    """The hard signal in one plain sentence."""
    return HARD_SIGNAL_FINDING if rule_id == INJECTION_RULE_ID else rules.hard_rule(rule_id).explanation


@dataclass
class PolicyDecision:
    final_verdict: str | None
    final_risk: int | None
    floor: int
    floor_sources: list[dict[str, Any]] = field(default_factory=list)
    actions: list[dict[str, Any]] = field(default_factory=list)
    display: bool = True
    # The model's lists with citations to evidence it was never given removed.
    clean: dict[str, list[str]] = field(default_factory=lambda: {"reasons": [], "red_flags": [], "green_flags": []})
    citations: list[str] = field(default_factory=list)
    hard_signals: list[str] = field(default_factory=list)

    @property
    def adjusted(self) -> bool:
        return bool(self.actions)

    @property
    def overridden(self) -> bool:
        """True when policy changed the verdict itself, not only a number."""
        return any(action["action"] == "downgrade_verdict" for action in self.actions)

    def record(self) -> dict[str, Any]:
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

    def final_fields(self, proposal: contract.VerdictV1) -> dict[str, Any]:
        """The verdict's text fields as they are stored.

        Normally the model's own. When policy overrode its verdict, the fields
        that carry the verdict (summary, next steps, primary threat) become
        RVI's, the reason for the override comes first, and each hard signal is
        listed as a red flag so the list is never empty under such a verdict.
        """
        fields: dict[str, Any] = {
            "summary": proposal.summary,
            "reasons": list(self.clean["reasons"]),
            "red_flags": list(self.clean["red_flags"]),
            "green_flags": list(self.clean["green_flags"]),
            "next_steps": list(proposal.next_steps or []),
            "primary_threat": proposal.primary_threat,
        }
        if not self.overridden:
            return fields
        reasons = [action["reason"] for action in self.actions if action["action"] == "downgrade_verdict"]
        fields["summary"] = self.notice(proposal.verdict, proposal.risk_score)
        if "hard_signal" in reasons:
            findings = [finding(rule_id) for rule_id in self.hard_signals]
            fields["reasons"] = [
                "RVI does not call this LEGIT while a hard signal is present. A hard signal is a reason to look, not proof of fraud."
            ] + fields["reasons"]
            fields["red_flags"] = [text for text in findings if text not in fields["red_flags"]] + fields["red_flags"]
            fields["next_steps"] = list(HARD_SIGNAL_STEPS)
            fields["primary_threat"] = THREATS.get(self.hard_signals[0], fields["primary_threat"]) if self.hard_signals else fields["primary_threat"]
        else:
            fields["reasons"] = [
                "The model called this LEGIT without citing evidence that was actually provided, so that verdict is not accepted."
            ] + fields["reasons"]
            fields["next_steps"] = list(UNCITED_STEPS)
            fields["primary_threat"] = UNCITED_THREAT
        return fields


def rule_floor(rule_ids: Iterable[str]) -> tuple[int, list[dict[str, Any]]]:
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


# Why a stored verdict no longer stands as written. Policy never lets a LEGIT
# verdict stand over a hard signal, nor a risk score below the floor, so a
# stored verdict that breaks either rule can only mean a hard signal was
# recorded after it was written (a claim added later). Nothing rewrites it:
# it is kept exactly as written and labelled.
HARD_SIGNAL_ADDED_LATER = "hard_signal_added_later"

SUPERSEDED_NOTE = (
    "This verdict no longer stands. A hard signal was recorded after it was written, and RVI does not "
    "call a case LEGIT, or score it below that signal's floor, while a hard signal is present. "
    "Update the verdict to re-assess the case."
)


def superseded_by(verdict: str | None, risk_score: int | None, hard_rule_ids: Iterable[str]) -> str | None:
    """Why a stored verdict no longer stands, or None while it still does.

    ``hard_rule_ids`` are every hard signal on the case now, not only the ones
    the verdict was written with.
    """
    floor, _sources = rule_floor(hard_rule_ids)
    if not floor:
        return None
    if verdict == "likely_legit" or risk_score is None or risk_score < floor:
        return HARD_SIGNAL_ADDED_LATER
    return None


def decide(
    proposal: contract.VerdictV1 | None,
    *,
    floor: int,
    floor_sources: list[dict[str, Any]],
    known_ids: set[str],
    supporting_ids: set[str],
    canary_leaked: bool = False,
    hard_signals: list[str] | tuple[str, ...] = (),
) -> PolicyDecision:
    """Apply the policy to one validated proposal.

    ``known_ids`` are every block ID the model was given; ``supporting_ids`` is
    the subset allowed to carry a verdict (evidence, not the model's own prior
    output). ``hard_signals`` lists every hard rule that fired, for the
    findings and threat an overridden verdict names.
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

    actions: list[dict[str, Any]] = []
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
        actions=actions, clean=clean, citations=cited, hard_signals=list(hard_signals),
    )
