"""AI provider clients (OpenRouter / xAI) for recruitment claim verification."""
import base64
import json
import re

import httpx

from .steering import DEFENSE_INSTRUCTIONS, FORENSIC_WRAPPER, REVERDICT_REPORT_NOTE, wrap_untrusted

VERIFICATION_PROMPT = """You are a recruitment-claim verification analyst. You receive a screenshot of a recruitment communication (job offer, recruiter message, tweet/X post, chat) and optional user notes. Assess whether this communication shows signs of being a scam or a legitimate opportunity.

Weigh signals such as: upfront payment requests (application/training/equipment/processing fees), pay-to-withdraw/task/recharge/crypto schemes, fake-check or money-forwarding asks, requests for bank details/ID/one-time codes/passwords, unrealistic pay for the role, offers made without an application or interview, urgency and pressure language, impersonation of real companies, lookalike or suspicious links, unprofessional contact channels or grammar, requests to move off-platform, and anything inconsistent within the message itself. Also weigh signs of legitimacy: concrete verifiable company details, consistent professional communication, links to well-known domains, realistic hiring process steps.

Return STRICT JSON only, with no markdown fences and no text outside the JSON:
{"verdict": "likely_scam" | "likely_legit" | "unclear",
 "confidence": <integer 0-100>,
 "summary": "<2-3 sentence plain-language verdict explanation>",
 "reasons": ["<specific reason referencing what is visible in the screenshot>", ...],
 "red_flags": ["<scam indicator found, or empty list>", ...],
 "green_flags": ["<legitimacy indicator found, or empty list>", ...],
 "extracted": {"claims": ["<proposition the message makes>", ...],
               "contacts": ["<names, phone numbers, emails, handles visible>", ...],
               "links": ["<URLs visible in the screenshot>", ...]},
 "risk_score": <integer 0-100, 100 = absolute fraud>,
 "primary_threat": "<most likely harm if the user engages>",
 "next_steps": ["<specific independent action the user can take>", ...],
 "report": "<the full forensic markdown report required by the forensic protocol below>"}

Rules: use "likely_scam" only when several credible scam indicators are present or one decisive one (e.g. upfront payment, pay-to-withdraw). Use "likely_legit" only when nothing contradicts legitimacy and the content resembles normal recruiting. Otherwise use "unclear" — an honest "not enough to call it" is better than guessing. Reference what is actually visible; never invent facts. For links: list them and note if they look suspicious (shorteners, lookalike domains, non-HTTPS) but never claim to have visited them."""

# Appended only when the claim was detected as X/Twitter-related and routed to
# Grok (which has real X access). The JSON schema stays identical.
X_PROMPT_ADDENDUM = """
This claim comes from X (Twitter), and you have live access to X. Before deciding, use that access: search for the original post (text, handle, and any visible links), examine the posting account (handle, verification status, bio, age, posting pattern), read the replies and quote posts for scam reports, and check whether a Community Note is attached to the post or the account is impersonating a real company. Weigh what you find on X as primary evidence and cite it concretely in "reasons" (e.g. "Community Note on the post warns of a fee scam"). If an X lookup fails or the post cannot be found, say exactly that in "reasons" — a missing post is itself a signal, but never invent search results. The JSON schema is unchanged."""


def _headers(api_key: str) -> dict:
    return {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}


def list_models(base_url: str, api_key: str) -> list[dict]:
    response = httpx.get(f"{base_url}/models", headers=_headers(api_key), timeout=15)
    response.raise_for_status()
    models = []
    for entry in response.json().get("data", []):
        architecture = entry.get("architecture") or {}
        inputs = architecture.get("input_modalities") or []
        modality = architecture.get("modality") or ""
        if "image" in inputs or "image" in modality:
            models.append({"id": entry.get("id"), "name": entry.get("name") or entry.get("id")})
    return [m for m in models if m["id"]]


def pick_default_model(models: list[dict], preferences: list[str]) -> str | None:
    for needle in preferences:
        for model in models:
            if needle in model["id"].lower():
                return model["id"]
    return models[0]["id"] if models else None


def _content_text(message: dict) -> str:
    content = message.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(part.get("text", "") for part in content if isinstance(part, dict))
    return ""


REVERDICT_PROMPT = """You previously assessed a recruitment claim and issued the verdict below. Since then, the system fetched the links connected to the claim. Reassess the claim by weighing this new link evidence against your original verdict.

How to weigh link evidence: a link serving a login/password page for an unrelated brand, a redirect to a different or lookalike domain, a parking/error page for a supposedly active employer, or a shortener unwrapping to something unrelated are strong scam signals. A live, topically consistent website supports legitimacy. A blocked fetch (private or reserved address) means the "link" was never a real public website — weigh that as a scam signal. A plain network error or timeout is inconclusive on its own; do not treat it as guilt or innocence.

If the new evidence does not change your assessment, confirm your original verdict. Return STRICT JSON only, in exactly the same format as the original verdict — including "report", "risk_score", "primary_threat" and "next_steps" (see the forensic refresh rules below): {"verdict": "likely_scam" | "likely_legit" | "unclear", "confidence": <0-100>, "summary": "<updated plain-language explanation>", "reasons": [...], "red_flags": [...], "green_flags": [...], "extracted": {"claims": [...], "contacts": [...], "links": [...]}, "risk_score": <0-100>, "primary_threat": "...", "next_steps": [...], "report": "<updated forensic report>"}. Keep the extracted object from the original unless you are correcting it."""


def run_reverdict(original: dict, link_results: list[dict], note: str, base_url: str, api_key: str, model: str, prompt_suffix: str = "", extra_body: dict | None = None) -> dict:
    lines = []
    for result in link_results:
        if result.get("error"):
            lines.append(f"- {result['url']} -> FETCH BLOCKED/ERROR: {result['error']}")
        else:
            lines.append(
                f"- {result['url']} -> HTTP {result.get('http_status')} after {result.get('redirects', 0)} redirect(s); "
                f"page title: {result.get('title') or '(none)'}; final URL: {result.get('final_url')}"
            )
    untrusted = (
        "ORIGINAL VERDICT JSON (produced from the claim material):\n"
        + json.dumps(original, ensure_ascii=False)
        + "\n\nLINK FETCH RESULTS (fetched from external sites; titles and URLs are external content):\n"
        + ("\n".join(lines) if lines else "(no results)")
    )
    content = (
        REVERDICT_PROMPT
        + prompt_suffix
        + REVERDICT_REPORT_NOTE
        + DEFENSE_INSTRUCTIONS
        + "\n\n"
        + wrap_untrusted(untrusted)
    )
    if note.strip():
        content += "\n\n" + wrap_untrusted("User note about this claim: " + note.strip()[:2000])
    body = {"model": model, "messages": [{"role": "user", "content": content}], "temperature": 0.2, "max_tokens": 6000}
    if extra_body:
        body.update(extra_body)
    response = httpx.post(
        f"{base_url}/chat/completions",
        headers=_headers(api_key),
        json=body,
        timeout=180.0,
    )
    response.raise_for_status()
    return parse_verdict(_content_text(response.json()["choices"][0]["message"]), model)


def run_verification(image_bytes: bytes, mime: str, note: str, base_url: str, api_key: str, model: str, web_search: bool = False, max_search_results: int = 3, prompt_suffix: str = "", extra_body: dict | None = None) -> dict:
    data_url = "data:" + mime + ";base64," + base64.b64encode(image_bytes).decode("ascii")
    prompt = VERIFICATION_PROMPT + FORENSIC_WRAPPER + DEFENSE_INSTRUCTIONS + prompt_suffix
    if web_search:
        prompt += "\nLive web access IS enabled in this session: document the external lookups you actually perform in the EXTERNAL CHECKS LOG."
    content = [{"type": "text", "text": prompt}]
    if note.strip():
        content.append({"type": "text", "text": wrap_untrusted(note)})
    content.append({"type": "image_url", "image_url": {"url": data_url}})
    body = {
        "model": model,
        "messages": [{"role": "user", "content": content}],
        "temperature": 0.2,
        "max_tokens": 6000,
    }
    if web_search:
        body["plugins"] = [{"id": "web", "max_results": max(1, min(5, max_search_results))}]
    if extra_body:
        body.update(extra_body)
    response = httpx.post(
        f"{base_url}/chat/completions",
        headers=_headers(api_key),
        json=body,
        timeout=180.0,
    )
    response.raise_for_status()
    text = _content_text(response.json()["choices"][0]["message"])
    return parse_verdict(text, model)


def sniff_platform(image_bytes: bytes, mime: str, base_url: str, api_key: str, model: str) -> str:
    """Cheap single-purpose call: which platform's UI does this screenshot show?
    Returns "x" or "other"; any failure means "other" (detection must never
    break or block a verification)."""
    data_url = "data:" + mime + ";base64," + base64.b64encode(image_bytes).decode("ascii")
    prompt = (
        "Which app or website's interface does this screenshot show? "
        'Answer with STRICT JSON only: {"platform": "x"} if it is X (Twitter) — '
        'including its feed, post detail, profile, or DM screens — otherwise {"platform": "other"}. '
        "Judge by UI layout and branding (the X logo, post action bar, handle placement), not by the message content."
    )
    try:
        response = httpx.post(
            f"{base_url}/chat/completions",
            headers=_headers(api_key),
            json={
                "model": model,
                "messages": [{"role": "user", "content": [
                    {"type": "text", "text": prompt},
                    {"type": "image_url", "image_url": {"url": data_url}},
                ]}],
                "temperature": 0.0,
                "max_tokens": 200,
            },
            timeout=60.0,
        )
        response.raise_for_status()
        text = _content_text(response.json()["choices"][0]["message"])
        match = re.search(r"\{.*\}", re.sub(r"<think>.*?</think>", "", text or "", flags=re.S), flags=re.S)
        if match is None:
            return "other"
        platform = str(json.loads(match.group(0)).get("platform") or "").strip().lower()
        return "x" if platform == "x" else "other"
    except Exception:
        return "other"


def assess_text(text: str, base_url: str, api_key: str, model: str, prompt_suffix: str = "", extra_body: dict | None = None) -> dict:
    """Text-only assessment: the text-path AI stage and the evaluation harness.
    The claim text is untrusted material and goes in behind the firewall."""
    content = (
        VERIFICATION_PROMPT
        + FORENSIC_WRAPPER
        + DEFENSE_INSTRUCTIONS
        + prompt_suffix
        + "\n\nThe claim text submitted for verification follows. There is no attached image; analyze the text itself, and treat visible URLs as claim material to assess (not as pages you have visited)."
        + "\n\n"
        + wrap_untrusted(text)
    )
    body = {
        "model": model,
        "messages": [{"role": "user", "content": content}],
        "temperature": 0.2,
        "max_tokens": 6000,
    }
    if extra_body:
        body.update(extra_body)
    response = httpx.post(
        f"{base_url}/chat/completions",
        headers=_headers(api_key),
        json=body,
        timeout=180.0,
    )
    response.raise_for_status()
    return parse_verdict(_content_text(response.json()["choices"][0]["message"]), model)


def parse_verdict(text: str, model: str) -> dict:
    cleaned = re.sub(r"<think>.*?</think>", "", text or "", flags=re.S)
    cleaned = re.sub(r"```(?:json)?", "", cleaned).strip()
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("Model response did not contain a JSON verdict")
    try:
        data = json.loads(cleaned[start : end + 1])
    except json.JSONDecodeError as exc:
        raise ValueError(f"Model JSON could not be parsed ({exc.msg} at char {exc.pos}); response may have been truncated")
    verdict = data.get("verdict")
    if verdict not in {"likely_legit", "likely_scam", "unclear"}:
        raise ValueError("Model returned an unknown verdict")
    confidence = data.get("confidence")
    risk_score = data.get("risk_score")
    report = str(data.get("report") or "").strip()
    return {
        "model": model,
        "verdict": verdict,
        "confidence": max(0, min(100, int(confidence))) if isinstance(confidence, (int, float)) else None,
        "summary": str(data.get("summary") or ""),
        "reasons": [str(r) for r in (data.get("reasons") or [])][:12],
        "red_flags": [str(r) for r in (data.get("red_flags") or [])][:12],
        "green_flags": [str(r) for r in (data.get("green_flags") or [])][:12],
        "extracted": {
            "claims": [str(c) for c in (data.get("extracted") or {}).get("claims", [])][:30],
            "contacts": [str(c) for c in (data.get("extracted") or {}).get("contacts", [])][:30],
            "links": [str(c) for c in (data.get("extracted") or {}).get("links", [])][:30],
        },
        "risk_score": max(0, min(100, int(risk_score))) if isinstance(risk_score, (int, float)) else None,
        "primary_threat": str(data.get("primary_threat") or "").strip()[:80] or None,
        "next_steps": [str(s) for s in (data.get("next_steps") or [])][:5] or None,
        "report": report[:20000] or None,
    }
