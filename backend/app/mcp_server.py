"""Local stdio MCP adapter over the local application API."""
import os
import time
from typing import Literal
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
from mcp.server import MCPServer

mcp = MCPServer("rvi")
API_BASE = os.getenv("RECRUITMENT_API_BASE", "http://127.0.0.1:8080/api")
api_url = urlsplit(API_BASE)
if (
    api_url.scheme != "http"
    or api_url.hostname not in {"127.0.0.1", "localhost", "::1"}
    or api_url.username
    or api_url.password
    or api_url.query
    or api_url.fragment
):
    raise RuntimeError("RECRUITMENT_API_BASE must point to an unauthenticated loopback API")
API_BASE = API_BASE.rstrip("/")


@mcp.tool()
def create_recruitment_investigation(
    message: str,
    title: str = "Recruitment message review",
    idempotency_key: str | None = None,
) -> dict:
    """Create a local investigation. The raw message is not retained or sent outside the local instance."""
    try:
        response = httpx.post(
            f"{API_BASE}/investigations",
            json={"message": message, "title": title},
            headers={"Idempotency-Key": idempotency_key or str(uuid4())},
            timeout=10.0,
            trust_env=False,
        )
        response.raise_for_status()
        item = response.json()
        return {"investigation_id": item["id"], "status": item["run_status"], "egress": "local instance only"}
    except httpx.HTTPStatusError as exc:
        return {"error": "request_rejected", "status_code": exc.response.status_code}
    except httpx.HTTPError:
        return {"error": "local_api_unavailable", "api_base": API_BASE}


@mcp.tool()
def list_recruitment_investigations(offset: int = 0, limit: int = 50) -> dict:
    """List a page of recent investigations; offset is zero-based and limit is 1–100."""
    if offset < 0 or not 1 <= limit <= 100:
        return {"error": "invalid_pagination", "offset_min": 0, "limit_min": 1, "limit_max": 100}
    try:
        response = httpx.get(
            f"{API_BASE}/investigations",
            params={"offset": offset, "limit": limit},
            timeout=10.0,
            trust_env=False,
        )
        response.raise_for_status()
        return {
            "investigations": response.json(),
            "offset": offset,
            "limit": limit,
            "has_more": response.headers.get("x-has-more") == "true",
        }
    except httpx.HTTPError:
        return {"error": "local_api_unavailable", "api_base": API_BASE}


@mcp.tool()
def get_recruitment_investigation(investigation_id: str) -> dict:
    """Read status, candidate claims, and local observations for one investigation."""
    try:
        response = httpx.get(f"{API_BASE}/investigations/{investigation_id}", timeout=10.0, trust_env=False)
        if response.status_code == 404:
            return {"error": "not_found"}
        response.raise_for_status()
        return response.json()
    except httpx.HTTPError:
        return {"error": "local_api_unavailable", "api_base": API_BASE}


@mcp.tool()
def add_recruitment_claim(investigation_id: str, text: str) -> dict:
    """Record a user-supplied claim for verification in an existing investigation."""
    try:
        response = httpx.post(
            f"{API_BASE}/investigations/{investigation_id}/claims",
            json={"text": text},
            timeout=10.0,
            trust_env=False,
        )
        if response.status_code == 404:
            return {"error": "not_found"}
        response.raise_for_status()
        return response.json()
    except httpx.HTTPStatusError as exc:
        return {"error": "request_rejected", "status_code": exc.response.status_code}
    except httpx.HTTPError:
        return {"error": "local_api_unavailable", "api_base": API_BASE}


@mcp.tool()
def record_user_observation(
    investigation_id: str,
    summary: str,
    source_label: str,
    relation: Literal["supports", "contradicts", "context", "unknown"] = "context",
    claim_ids: list[str] | None = None,
) -> dict:
    """Persist a user-recorded note; this tool does not visit or verify its named source."""
    try:
        response = httpx.post(
            f"{API_BASE}/investigations/{investigation_id}/evidence",
            json={
                "summary": summary,
                "source_label": source_label,
                "relation": relation,
                "claim_ids": claim_ids or [],
            },
            timeout=10.0,
            trust_env=False,
        )
        if response.status_code == 404:
            return {"error": "not_found"}
        response.raise_for_status()
        return response.json()
    except httpx.HTTPStatusError as exc:
        return {"error": "request_rejected", "status_code": exc.response.status_code}
    except httpx.HTTPError:
        return {"error": "local_api_unavailable", "api_base": API_BASE}


@mcp.tool()
def verify_recruitment_claim(
    message: str = "",
    title: str = "Recruitment claim review",
    image_base64: str | None = None,
    wait_for_verdict: bool = False,
) -> dict:
    """Verify a recruitment claim from text and/or a screenshot. A screenshot is passed as image_base64 (a data URL or raw base64 of PNG, JPEG, WEBP, or GIF bytes); this server never reads files from disk, so pass bytes you already hold. The screenshot and text go to the model provider configured in the app's settings; everything else is stored locally. With wait_for_verdict the tool polls up to ~2 minutes and returns the verdict, which is the verdict after RVI's policy layer, not the model's raw proposal."""
    image = None
    if image_base64:
        image = image_base64 if image_base64.startswith("data:") else "data:image/png;base64," + image_base64
    if image is None and not message.strip():
        return {"error": "nothing_to_verify", "hint": "Provide message text and/or a screenshot"}
    body: dict = {"title": title, "text": message}
    if image is not None:
        body["image"] = image
    try:
        response = httpx.post(
            f"{API_BASE}/investigations/verify",
            json=body,
            headers={"Idempotency-Key": str(uuid4())},
            timeout=60.0,
            trust_env=False,
        )
        if response.status_code == 422:
            return {"error": "request_rejected", "status_code": 422}
        response.raise_for_status()
        item = response.json()
    except httpx.HTTPError:
        return {"error": "local_api_unavailable", "api_base": API_BASE}
    result: dict = {"investigation_id": item["id"], "status": item["run_status"], "egress": "local instance + configured AI provider"}
    if wait_for_verdict:
        for _ in range(40):
            time.sleep(3)
            try:
                check = httpx.get(f"{API_BASE}/investigations/{item['id']}", timeout=10.0, trust_env=False)
                check.raise_for_status()
                state = check.json()
            except httpx.HTTPError:
                continue
            result["status"] = state["run_status"]
            if state["run_status"] in {"succeeded", "failed"}:
                result.update(_verdict_summary(state))
                break
    return result


SUPERSEDED_NOTE = (
    "This verdict no longer stands. A hard signal was recorded after it was written, and RVI does not call "
    "a case LEGIT, or score it below that signal's floor, while a hard signal is present. Do not report the "
    "verdict as written. The case has to be re-assessed with Update verdict in the RVI app; no tool here does that."
)


def _verdict_summary(state: dict) -> dict:
    verdicts = state.get("ai_verdicts") or []
    if not verdicts:
        outcomes = (state.get("runs") or [{}])[-1].get("source_outcomes", {})
        return {"verdict": None, "note": "; ".join(f"{k}: {v}" for k, v in outcomes.items()) or "no verdict recorded"}
    latest = verdicts[-1]
    summary = {
        "verdict": latest["verdict"],
        "confidence": latest["confidence"],
        "summary": latest["summary"],
        "risk_score": latest["risk_score"],
        "primary_threat": latest["primary_threat"],
        "next_steps": latest["next_steps"],
        "red_flags": latest["red_flags"],
        "green_flags": latest["green_flags"],
        # What the policy layer changed, so an agent never reports the model's
        # proposal as the verdict.
        "policy": latest.get("policy"),
        "model": latest["model"],
    }
    if latest.get("superseded_by"):
        # Never hand an agent a LEGIT, or a "no risk" score, that RVI's own
        # policy no longer allows. What was written is kept, clearly labelled.
        return {
            "verdict": None,
            "superseded_by": latest["superseded_by"],
            "note": SUPERSEDED_NOTE,
            "hard_signals": [s["rule_id"] for s in state.get("signals") or [] if s.get("severity") == "hard"],
            "as_written": {**summary, "warning": "Superseded. This is not the current verdict."},
            "model": latest["model"],
        }
    return summary


@mcp.tool()
def get_verification_verdict(investigation_id: str) -> dict:
    """Return the latest AI verdict, link-check results, and run state for one investigation."""
    try:
        response = httpx.get(f"{API_BASE}/investigations/{investigation_id}", timeout=10.0, trust_env=False)
        if response.status_code == 404:
            return {"error": "not_found"}
        response.raise_for_status()
        state = response.json()
    except httpx.HTTPError:
        return {"error": "local_api_unavailable", "api_base": API_BASE}
    return {
        "investigation_id": investigation_id,
        "title": state["title"],
        "run_status": state["run_status"],
        "verdict": _verdict_summary(state),
        "link_checks": [
            {"url": c["url"], "http_status": c["http_status"], "redirects": c["redirects"], "title": c["title"], "error": c["error"]}
            for c in state.get("link_checks", [])
        ],
    }


@mcp.tool()
def delete_recruitment_investigation(investigation_id: str, confirm_permanent_deletion: bool = False) -> dict:
    """Delete one investigation. Set confirmation true only after the user explicitly asks to permanently delete it."""
    if not confirm_permanent_deletion:
        return {"deleted": False, "confirmation_required": True}
    try:
        response = httpx.delete(
            f"{API_BASE}/investigations/{investigation_id}",
            timeout=10.0,
            trust_env=False,
        )
        if response.status_code == 404:
            return {"deleted": False}
        response.raise_for_status()
        return {"deleted": True}
    except httpx.HTTPError:
        return {"error": "local_api_unavailable", "api_base": API_BASE}


if __name__ == "__main__":
    mcp.run()
