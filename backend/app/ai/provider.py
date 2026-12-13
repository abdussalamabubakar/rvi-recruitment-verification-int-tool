"""AI provider clients (OpenRouter / xAI) for recruitment claim verification.

The provider layer is a messenger with no judgement. It builds two turns —
instructions in the system turn, evidence blocks (and an optional screenshot)
in the user turn — asks for structured output where the provider supports it,
and returns the raw text. It never decides what the output means: validation
lives in ``contract`` and authority in ``policy``.

The API key travels only in the Authorization header. It never appears in a
prompt, a log line, or a return value.
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass

import httpx

from .. import contract
from .steering import (
    CITATION_RULES,
    DEFENSE_INSTRUCTIONS,
    FORENSIC_WRAPPER,
    VERIFICATION_PROMPT,
)

# X-sourced claims are routed to Grok, which can read X itself.
X_PROMPT_ADDENDUM = """
This claim comes from X (Twitter), and you have live access to X. Before deciding, use that access: search for the original post (text, handle, and any visible links), examine the posting account (handle, verification status, bio, age, posting pattern), read the replies and quote posts for scam reports, and check whether a Community Note is attached to the post or the account is impersonating a real company. Weigh what you find on X as primary evidence and cite it concretely in "reasons" (e.g. "Community Note on the post warns of a fee scam"). If an X lookup fails or the post cannot be found, say exactly that in "reasons" — a missing post is itself a signal, but never invent search results. The JSON schema is unchanged."""

REQUEST_TIMEOUT = 180.0
MAX_TOKENS = 6000
_TEXT_ONLY_NOTE = (
    "\n\nThe evidence for this case is supplied as text blocks. There is no attached image; "
    "treat visible URLs as claim material to assess, not as pages you have visited."
)


@dataclass(frozen=True)
class ModelReply:
    """Raw text from the provider plus how it was obtained."""

    text: str
    model: str
    structured: bool  # True when the provider enforced the output schema


def _headers(api_key: str) -> dict:
    return {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}


def instructions(prompt_suffix: str = "", *, image_attached: bool = True) -> str:
    """The whole system turn. Hashed into every verdict for reproducibility."""
    system = VERIFICATION_PROMPT + FORENSIC_WRAPPER + DEFENSE_INSTRUCTIONS + CITATION_RULES + prompt_suffix
    if not image_attached:
        system += _TEXT_ONLY_NOTE
    return system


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


def _rejects_structured_output(body: str) -> bool:
    lowered = (body or "")[:2000].lower()
    return any(marker in lowered for marker in ("response_format", "json_schema", "structured output"))


def _chat(base_url: str, api_key: str, model: str, messages: list[dict], *, extra_body: dict | None = None, structured: bool = True) -> ModelReply:
    body: dict = {"model": model, "messages": messages, "temperature": 0.2, "max_tokens": MAX_TOKENS}
    if extra_body:
        body.update(extra_body)
    if structured:
        body["response_format"] = contract.response_format()
    response = httpx.post(f"{base_url}/chat/completions", headers=_headers(api_key), json=body, timeout=REQUEST_TIMEOUT)
    if structured and response.status_code in (400, 422) and _rejects_structured_output(response.text):
        # This endpoint or model does not implement structured output. Ask once
        # more without it; the contract still validates whatever comes back.
        body = {name: value for name, value in body.items() if name != "response_format"}
        response = httpx.post(f"{base_url}/chat/completions", headers=_headers(api_key), json=body, timeout=REQUEST_TIMEOUT)
        structured = False
    response.raise_for_status()
    return ModelReply(text=_content_text(response.json()["choices"][0]["message"]), model=model, structured=structured)


def assess_text(
    blocks_text: str, base_url: str, api_key: str, model: str, *, prompt_suffix: str = "",
    extra_body: dict | None = None, structured: bool = True,
) -> ModelReply:
    """Text-only call: instructions in the system turn, evidence blocks in the user turn."""
    messages = [
        {"role": "system", "content": instructions(prompt_suffix, image_attached=False)},
        {"role": "user", "content": blocks_text},
    ]
    return _chat(base_url, api_key, model, messages, extra_body=extra_body, structured=structured)


def run_verification(
    image_bytes: bytes, mime: str, blocks_text: str, base_url: str, api_key: str, model: str, *,
    prompt_suffix: str = "", extra_body: dict | None = None, structured: bool = True,
) -> ModelReply:
    """Screenshot call: the same two turns, with the image added to the user turn."""
    data_url = "data:" + mime + ";base64," + base64.b64encode(image_bytes).decode("ascii")
    messages = [
        {"role": "system", "content": instructions(prompt_suffix, image_attached=True)},
        {"role": "user", "content": [
            {"type": "text", "text": blocks_text},
            {"type": "image_url", "image_url": {"url": data_url}},
        ]},
    ]
    return _chat(base_url, api_key, model, messages, extra_body=extra_body, structured=structured)


def complete(
    *, image: tuple[bytes, str] | None, blocks_text: str, base_url: str, api_key: str, model: str,
    prompt_suffix: str = "", extra_body: dict | None = None,
) -> ModelReply:
    """One entry point for the pipeline: image call when a screenshot exists, else text call."""
    if image is None:
        return assess_text(blocks_text, base_url, api_key, model, prompt_suffix=prompt_suffix, extra_body=extra_body)
    return run_verification(image[0], image[1], blocks_text, base_url, api_key, model, prompt_suffix=prompt_suffix, extra_body=extra_body)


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
