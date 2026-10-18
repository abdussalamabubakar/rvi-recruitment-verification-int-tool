import os
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg://rvi:local-development-only@localhost:5432/rvi",
)
CELERY_BROKER_URL = os.getenv("CELERY_BROKER_URL", "redis://localhost:6379/0")
CELERY_RESULT_BACKEND = os.getenv("CELERY_RESULT_BACKEND", "redis://localhost:6379/1")
CELERY_TASK_ALWAYS_EAGER = os.getenv("CELERY_TASK_ALWAYS_EAGER", "false").strip().lower() in {"1", "true", "yes"}
AI_SETTINGS_PATH = os.getenv("AI_SETTINGS_PATH", str(BACKEND_DIR / "ai_settings.json"))

# xAI (Grok) — used ONLY when an X/Twitter-related claim is detected.
# Grok is never the default model; it is called for X-sourced claims because
# it can read X itself (posts, accounts, Community Notes).
XAI_BASE_URL = os.getenv("XAI_BASE_URL", "https://api.x.ai/v1").rstrip("/")
XAI_MODEL = os.getenv("XAI_MODEL", "grok-4")
XAI_ENABLE_SEARCH = os.getenv("XAI_ENABLE_SEARCH", "true").strip().lower() in {"1", "true", "yes"}
