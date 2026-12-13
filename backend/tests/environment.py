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
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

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
    from app.db import Base, engine

    Base.metadata.create_all(engine)
    atexit.register(engine.dispose)


def _never_reach_a_provider(*_args, **_kwargs):
    raise AssertionError("tests must never reach a real AI provider")


def _link_disabled(url: str) -> dict:
    raise ValueError(f"link checks are disabled in tests ({url})")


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
