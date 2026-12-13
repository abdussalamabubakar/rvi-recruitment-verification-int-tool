import json
import os
from pathlib import Path

from ..config import AI_SETTINGS_PATH

DEFAULT_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_MODEL = "z-ai/glm-4.5v"
MODEL_PREFERENCES = ["glm-5v", "glm-5", "kimi-k3", "qwen3.7", "glm-4.5v", "qwen"]
MAX_IMAGE_BYTES = 8 * 1024 * 1024
ALLOWED_IMAGE_MIMES = {"image/png", "image/jpeg", "image/webp", "image/gif"}


def load_ai_settings() -> dict | None:
    try:
        raw = json.loads(Path(AI_SETTINGS_PATH).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict) or not str(raw.get("api_key") or "").strip():
        return None
    return {
        "base_url": (str(raw.get("base_url") or DEFAULT_BASE_URL)).rstrip("/") or DEFAULT_BASE_URL,
        "api_key": str(raw["api_key"]).strip(),
        "model": str(raw.get("model") or DEFAULT_MODEL).strip() or DEFAULT_MODEL,
        # Optional xAI (Grok) key — owner-entered, used only for X/Twitter claims.
        "xai_api_key": str(raw.get("xai_api_key") or "").strip(),
    }


def _clean_key(value: str, label: str) -> str:
    """A key is one token. A space or control character inside one means a
    paste went wrong, and a client that rejects the header can quote its value
    back in the error text, which would put the key on screen."""
    key = value.strip()
    if any(character.isspace() or ord(character) < 32 or ord(character) == 127 for character in key):
        raise ValueError(f"The {label} must not contain spaces or line breaks")
    return key


def save_ai_settings(base_url: str, api_key: str, model: str, xai_api_key: str = "") -> dict:
    current = load_ai_settings()
    payload = {
        "base_url": (base_url or (current or {}).get("base_url") or DEFAULT_BASE_URL).strip() or DEFAULT_BASE_URL,
        "api_key": _clean_key(api_key or (current or {}).get("api_key") or "", "API key"),
        "model": (model or (current or {}).get("model") or DEFAULT_MODEL).strip() or DEFAULT_MODEL,
        "xai_api_key": _clean_key(xai_api_key or (current or {}).get("xai_api_key") or "", "xAI key"),
    }
    path = Path(AI_SETTINGS_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload), encoding="utf-8")
    os.replace(tmp, path)
    return payload


def public_view() -> dict:
    stored = load_ai_settings()
    if stored is None:
        return {"configured": False, "base_url": DEFAULT_BASE_URL, "model": "", "api_key": "", "xai_configured": False, "xai_api_key": ""}
    key = stored["api_key"]
    masked = key[:6] + "…" + key[-4:] if len(key) > 12 else "…"
    xai_key = stored.get("xai_api_key") or ""
    xai_masked = (xai_key[:6] + "…" + xai_key[-4:]) if len(xai_key) > 12 else ("…" if xai_key else "")
    return {"configured": True, "base_url": stored["base_url"], "model": stored["model"], "api_key": masked, "xai_configured": bool(xai_key), "xai_api_key": xai_masked}
