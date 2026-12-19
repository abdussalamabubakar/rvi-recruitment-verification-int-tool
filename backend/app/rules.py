"""Hard deterministic signals: request-shaped scam patterns (WI-1.3 inputs).

The advisory text patterns in ``services.RISK_PATTERNS`` fire on a *mention*
("bank account" appears anywhere). That is fine for an observation, but it is
not something a risk floor should rest on: a legitimate offer says "salary is
paid to your bank account" and a transparent recruiter says "no application
fee".

The rules here are therefore **request-shaped**. A hard signal fires only when
the message asks for something, and never when the ask is negated in the same
clause ("no training fee", "we never ask for your password") or when the same
clause shows someone other than the recipient doing the action ("we will deposit
the funds"). Each hit feeds the policy layer's risk floor, where the model
cannot go below it.

Like every deterministic rule here, these are English-language phrase
patterns. They miss paraphrases and other languages, and they can be wrong.
A hit is a reason to look, not proof of fraud; the limitations text says so.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

MAX_SCAN_CHARS = 20_000

_COMMON_LIMITATIONS = (
    "This is an English-language request phrase pattern, not a multilingual check. "
    "It matched the wording only: quotation, hypotheticals, or a legitimate process can cause errors. "
    "It raises the risk floor and prevents a LEGIT verdict; it does not establish fraud."
)


@dataclass(frozen=True)
class HardRule:
    rule_id: str
    explanation: str
    limitations: str
    patterns: tuple[re.Pattern[str], ...]
    # When set, a match is skipped if its own clause shows someone other than
    # the recipient doing the action ("we will deposit the funds").
    other_party_subject: re.Pattern[str] | None = None


@dataclass(frozen=True)
class HardHit:
    rule_id: str
    matched: str  # short excerpt of the wording that matched, for the evidence row

    @property
    def floor_key(self) -> str:
        return self.rule_id


_NOT_A_LETTER = r"(?![\w-])"

# "cover" is deliberately absent: "the training fee is covered by the employer" is legitimate.
_PAY_VERB = r"(?:pay|paying|send|transfer|deposit|wire|purchase|buy|remit|settle|charges?|requires?|costs?|asks? for|please pay)"
_FEE_NOUN = (
    r"(?:application|training|equipment|processing|placement|onboarding|registration|security|medical|uniform|"
    r"materials?|admin|administrative|logistics?|documentation|verification|activation|clearance|commitment|"
    r"agent|agency|consultancy|recruitment|hiring|employment|equipment|software|kit|starter)\s+fees?"
)
_ASK_VERB = r"(?:send|share|provide|give|submit|reveal|disclose|forward|text|message|dm|email|whatsapp|reply with|kindly (?:send|share|provide|reply with))"
_SECRET = (
    # Not a credential: words the detector looks for.
    r"(?:bank account|account number|account details|card number|credit card|debit card|cvv|otp|"  # nosec B105
    r"one[- ]?time (?:code|password)|verification code|login code|activation code|password|pin|"
    r"social security number|national id|nin|bvn)"
)

HARD_RULES: tuple[HardRule, ...] = (
    HardRule(
        rule_id="hard.upfront_payment",
        explanation="A payment is requested as a condition of getting the job. Paying to be hired is the most reliable recruitment-scam pattern there is.",
        limitations=_COMMON_LIMITATIONS,
        patterns=(
            re.compile(r"(?i)\b" + _PAY_VERB + r"[^.!?\n;]{0,45}\b" + _FEE_NOUN + _NOT_A_LETTER),
            # "transfer" is left to the money-movement rule: "the company will
            # transfer the payment after your first month" is payroll, not a fee.
            re.compile(r"(?i)\b(?:pay|send|deposit|wire|purchase|remit|settle|cover)\b[^.!?\n;]{0,30}\b(?:the|a|an|your|their|this|that)\s+(?:fee|fees|deposit|payment|charge)" + _NOT_A_LETTER),
            re.compile(r"(?i)\bfees?\b[^.!?\n;]{0,30}\b(?:required|mandatory|compulsory|must be paid|payable|due before|needed|non-?refundable)" + _NOT_A_LETTER),
            re.compile(r"(?i)\b(?:upfront|advance|advanced|initial|first)\s+(?:payment|fee|deposit|payment of)\b"),
        ),
    ),
    HardRule(
        rule_id="hard.money_movement",
        explanation="The message asks the recipient to receive, move, or convert money. Forwarding payments for a stranger is the money-mule pattern.",
        limitations=_COMMON_LIMITATIONS,
        patterns=(
            re.compile(r"(?i)\b(?:receive|deposit|cash|process|transfer|forward|withdraw|convert)\s+(?:(?:the|this|that|a|an)\s+)?(?:money|funds?|payments?|checks?|cheques?|transfers?)\b"),
        ),
        # "We will deposit the funds on the 28th" is an employer describing its
        # own payroll; the money-mule pattern is an ask aimed at the recipient.
        other_party_subject=re.compile(
            r"(?i)\b(?:i|we|us|our|my|the company|company|the employer|employer|the firm|firm|they|he|she|it)\b[^.!?\n;,]*$"
        ),
    ),
    HardRule(
        rule_id="hard.task_deposit",
        explanation="Earnings are gated behind paying, topping up, or upgrading. Pay-to-withdraw and task-commission schemes are advance-fee fraud.",
        limitations=_COMMON_LIMITATIONS,
        patterns=(
            re.compile(r"(?i)\b(?:pay to withdraw|top[ -]?up|recharge|task commissions?|commission per task|release fee|unlock (?:your )?(?:winnings|earnings|salary|withdrawal|commission)s?|upgrade (?:your )?(?:account|level|task|membership)s?)\b"),
        ),
    ),
    HardRule(
        rule_id="hard.sensitive_data_request",
        explanation="The message asks for banking or credential details. A recruiter has no legitimate need for a one-time code, a card number, or a password.",
        limitations=_COMMON_LIMITATIONS,
        patterns=(
            re.compile(r"(?i)\b" + _ASK_VERB + r"[^.!?\n;]{0,40}\b(?:your|the)\b[^.!?\n;]{0,20}\b" + _SECRET + _NOT_A_LETTER),
            re.compile(r"(?i)\b(?:one[- ]?time code|otp|verification code|login code|activation code)\b[^.!?\n;]{0,40}\b(?:send|share|provide|text|message|reply with|dm|forward|give)\b"),
            re.compile(r"(?i)\b(?:bank account|account) (?:details|number)\b[^.!?\n;]{0,30}\b(?:send|to receive|for (?:your )?(?:payment|salary)|so that|in order to)\b"),
        ),
    ),
)

# A clause is delimited by sentence punctuation or a comma/semicolon, so
# "we do not charge fees, but you must pay a $50 training fee" is NOT negation.
_CLAUSE_BREAK_RE = re.compile(r"[.!?\n;,]")
_NEGATION_RE = re.compile(
    r"(?i)\b(?:no|not|never|without|none|free|zero|waived|waive|waiver|don't|dont|do not|doesn't|does not|"
    r"won't|will not|isn't|is not|aren't|are not|cannot|can't|must not|should not|shouldn't|refuse to)\b[^.!?\n;,]{0,40}$"
)
NEGATION_WINDOW = 60

# The person a request is aimed at. When they appear between the other party
# and the verb, the sentence is still an ask ("we need you to transfer").
_RECIPIENT_RE = re.compile(r"(?i)\b(?:you|me|yourself|myself)\b")


def clause_prefix(text: str, start: int) -> str:
    """The words before ``start`` inside its own clause."""
    boundary = _CLAUSE_BREAK_RE.search(text, max(0, start - 400), start)
    clause_start = boundary.end() if boundary is not None else 0
    return text[clause_start:start]


def is_negated(text: str, start: int) -> bool:
    """True when a negation cue precedes ``start`` within the same clause."""
    return _NEGATION_RE.search(clause_prefix(text, start)[-NEGATION_WINDOW:]) is not None


def _is_other_partys_action(text: str, start: int, subject: re.Pattern[str]) -> bool:
    """True when the same clause names someone other than the recipient as the
    one acting, without turning to the recipient on the way."""
    prefix = clause_prefix(text, start)
    found = subject.search(prefix)
    return found is not None and _RECIPIENT_RE.search(prefix, found.start()) is None


def find_hard_signals(text: str) -> list[HardHit]:
    """Request-shaped hard signals in ``text``, one hit per rule (first non-negated match)."""
    if not text or not text.strip():
        return []
    scanned = text[:MAX_SCAN_CHARS]
    hits: list[HardHit] = []
    for rule in HARD_RULES:
        for pattern in rule.patterns:
            for match in pattern.finditer(scanned):
                if is_negated(scanned, match.start()):
                    continue
                if rule.other_party_subject is not None and _is_other_partys_action(scanned, match.start(), rule.other_party_subject):
                    continue
                excerpt = re.sub(r"\s+", " ", scanned[max(0, match.start() - 20) : match.end() + 20]).strip()
                hits.append(HardHit(rule.rule_id, excerpt[:140]))
                break
            else:
                continue
            break
    return hits


def hard_rule(rule_id: str) -> HardRule:
    for rule in HARD_RULES:
        if rule.rule_id == rule_id:
            return rule
    raise KeyError(rule_id)
