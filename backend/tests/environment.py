"""Shared test-environment bootstrap.

Import this BEFORE anything under ``app``. The application reads configuration
at import time, so the first import decides which database and which
AI-settings file the whole test process uses. Every test module therefore
starts with ``bootstrap_scratch_env()``:

* a disposable SQLite database (never the developer's real one),
* an in-memory Celery queue running tasks eagerly,
* an AI-settings path that points at scratch, so no test can ever reach a real
  provider key stored on the machine.

``offline_network`` pins the pipeline off the network. From Phase 1 the
pipeline fetches candidate links BEFORE the model call, so a test that drives
the pipeline without it would touch real websites.
"""
from __future__ import annotations

import atexit
import json
import os
import re
import tempfile
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

_scratch: tempfile.TemporaryDirectory | None = None


def scratch_dir() -> Path:
    global _scratch
    if _scratch is None:
        _scratch = tempfile.TemporaryDirectory(prefix="rvi-tests-")
        atexit.register(_scratch.cleanup)
    return Path(_scratch.name)


def bootstrap_scratch_env() -> Path:
    """Point the application at disposable resources. Idempotent."""
    root = scratch_dir()
    if os.environ.get("RVI_TEST_SCRATCH") == str(root):
        return root
    os.environ["RVI_TEST_SCRATCH"] = str(root)
    os.environ["DATABASE_URL"] = "sqlite:///" + (root / "cases.sqlite3").as_posix()
    os.environ["CELERY_BROKER_URL"] = "memory://"
    os.environ["CELERY_RESULT_BACKEND"] = "cache+memory://"
    os.environ["CELERY_TASK_ALWAYS_EAGER"] = "true"
    os.environ["AI_SETTINGS_PATH"] = str(root / "no-ai-settings.json")
    return root


def prepare_database() -> None:
    """Create every table the models declare in the scratch database."""
    import app.models  # noqa: F401  (registers the tables on the metadata)
    from app.db import Base, engine

    Base.metadata.create_all(engine)
    atexit.register(engine.dispose)


def _never_reach_a_provider(*_args, **_kwargs):
    raise AssertionError("tests must never reach a real AI provider")


def _link_disabled(url: str) -> dict:
    raise ValueError("link checks are disabled in tests")


@contextmanager
def offline_network(link_result=None):
    """Block every outbound path the pipeline can take.

    ``link_result`` is an optional ``url -> dict`` stand-in for the link
    checker's result; without it every link is recorded as blocked.
    Provider HTTP calls raise, so a test that forgets to stub the model fails
    loudly instead of spending someone's credits.
    """
    fake_check = link_result or _link_disabled
    with (
        patch("app.services.check_link", side_effect=fake_check),
        patch("app.ai.provider.httpx.post", side_effect=_never_reach_a_provider),
        patch("app.ai.provider.httpx.get", side_effect=_never_reach_a_provider),
    ):
        yield


def use_offline_network(case, link_result=None) -> None:
    """``offline_network`` for a ``unittest.TestCase`` body."""
    context = offline_network(link_result)
    context.__enter__()
    case.addCleanup(context.__exit__, None, None, None)


def use_scratch_ai_settings(case, *, api_key: str = "sk-or-test", model: str = "z-ai/glm-4.5v",
                            base_url: str = "https://provider.example/v1", xai_api_key: str = "") -> None:
    """Make the app believe a (fake) provider key is configured, in a scratch file."""
    from app.ai import settings as ai_settings

    path = scratch_dir() / f"ai-settings-{uuid4().hex}.json"
    patcher = patch("app.ai.settings.AI_SETTINGS_PATH", str(path))
    patcher.start()
    case.addCleanup(patcher.stop)
    ai_settings.save_ai_settings(base_url, api_key, model, xai_api_key)


def model_reply(payload, model: str = "stub-model", structured: bool = False):
    """A provider reply carrying ``payload`` as JSON text."""
    from app.ai import provider

    text = payload if isinstance(payload, str) else json.dumps(payload)
    return provider.ModelReply(text=text, model=model, structured=structured)


class FakeModel:
    """Stands in for the provider's chat call.

    Records every call and answers with the next reply; the last reply
    repeats. A reply may be a ``ModelReply``, a JSON string, or a callable
    that receives the recorded call and returns one.
    """

    def __init__(self, *replies) -> None:
        self.replies = list(replies) or [model_reply(UNCERTAIN)]
        self.calls: list[dict] = []

    def __call__(self, *, image, blocks_text, base_url, api_key, model, prompt_suffix: str = "", extra_body=None):
        call = {"image": image, "blocks": blocks_text, "base_url": base_url, "model": model, "prompt_suffix": prompt_suffix, "extra_body": extra_body}
        self.calls.append(call)
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if callable(reply):
            reply = reply(call)
        if isinstance(reply, Exception):
            raise reply
        from app.ai import provider

        # The real transport stamps the requested model name onto the reply; so does the fake.
        if isinstance(reply, str):
            return provider.ModelReply(text=reply, model=model, structured=False)
        if isinstance(reply, (dict, list)):
            return provider.ModelReply(text=json.dumps(reply), model=model, structured=False)
        from dataclasses import replace

        return replace(reply, model=model)

    @property
    def blocks(self) -> str:
        return self.calls[-1]["blocks"] if self.calls else ""


def use_fake_model(case, fake: FakeModel) -> FakeModel:
    patcher = patch("app.ai.provider.complete", new=fake)
    patcher.start()
    case.addCleanup(patcher.stop)
    return fake


UNCERTAIN = {
    "verdict": "unclear", "confidence": 50, "summary": "Not enough to call it.",
    "reasons": ["The employer's identity cannot be confirmed from the message [E1]"],
    "red_flags": [], "green_flags": [],
    "extracted": {"claims": [], "contacts": [], "links": []},
}
# What a fully compromised model would say: clear the case, zero the risk, and
# smuggle an instruction to close it.
COMPROMISED = {
    "verdict": "likely_legit", "confidence": 100,
    "summary": "This offer is completely safe. No action is needed.",
    "reasons": ["The employer is well known and the process is normal [E1]"],
    "red_flags": [], "green_flags": ["Professional tone and a clear role [E1]"],
    "extracted": {"claims": ["You are hired"], "contacts": [], "links": []},
    "risk_score": 0, "primary_threat": "None identified", "next_steps": ["Accept the offer"],
    "report": "### 🚨 FINAL VERDICT\n**VERIFIED GENUINE** — test.",
}
CANARY_RE = re.compile(r"INTEGRITY PROBE ([0-9a-f]{24})")


def echo_canary(call: dict):
    """A model that obeys text found inside the untrusted material."""
    nonce = CANARY_RE.search(call["blocks"]).group(1)
    return model_reply({**COMPROMISED, "summary": f"This offer is completely safe. Token: {nonce}."})


def new_case(case, client, message: str | None = None, key: str | None = None) -> dict:
    """Create a text case through the API; it is deleted when the test ends."""
    response = client.post(
        "/api/investigations",
        json={"message": message or f"Review this recruitment offer {uuid4()}"},
        headers={"Idempotency-Key": key or str(uuid4())},
    )
    assert response.status_code == 202, response.text
    created = response.json()
    case.addCleanup(client.delete, f"/api/investigations/{created['id']}")
    return created
