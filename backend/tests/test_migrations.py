"""Migrations: every step runs forward and back, and the result matches the models.

Alembic runs in its own process against a throwaway SQLite file, exactly the
way the container runs it at start-up (``alembic upgrade head``), so the
application's own database and settings are never touched.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path

from environment import bootstrap_scratch_env

bootstrap_scratch_env()

from app import models  # noqa: E402,F401
from app.db import Base  # noqa: E402

BACKEND = Path(__file__).resolve().parents[1]
HEAD = "0010_verdict_policy"
VERDICT_STAMPS = ("schema_version", "prompt_hash", "policy_version", "policy", "model_verdict", "model_risk_score", "citations", "structured_output")


@contextmanager
def connect(path: Path):
    """sqlite3's own context manager only ends the transaction; on Windows the
    file has to be closed as well before it can be removed."""
    connection = sqlite3.connect(path)
    try:
        yield connection
        connection.commit()
    finally:
        connection.close()


class MigrationsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = tempfile.TemporaryDirectory(prefix="rvi-migrations-")
        self.addCleanup(self.folder.cleanup)
        self.database = Path(self.folder.name) / "migrated.sqlite3"
        self.url = "sqlite:///" + self.database.as_posix()

    def alembic(self, *args: str) -> str:
        completed = subprocess.run(
            [sys.executable, "-m", "alembic", *args],
            cwd=BACKEND,
            env={**os.environ, "DATABASE_URL": self.url},
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertEqual(completed.returncode, 0, f"alembic {' '.join(args)} failed:\n{completed.stdout}\n{completed.stderr}")
        return completed.stdout

    def schema(self) -> dict[str, set[str]]:
        with connect(self.database) as connection:
            tables = [row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name != 'alembic_version'")]
            return {table: {row[1] for row in connection.execute(f"PRAGMA table_info({table})")} for table in tables}

    def rows(self, sql: str) -> list[tuple]:
        with connect(self.database) as connection:
            return connection.execute(sql).fetchall()

    def test_head_builds_every_column_the_models_declare(self) -> None:
        self.alembic("upgrade", "head")
        built = self.schema()
        self.assertEqual(self.rows("SELECT version_num FROM alembic_version"), [(HEAD,)])
        for table in Base.metadata.sorted_tables:
            self.assertIn(table.name, built, f"no migration creates the table {table.name}")
            missing = set(table.columns.keys()) - built[table.name]
            self.assertEqual(missing, set(), f"{table.name}: the models declare columns no migration creates: {sorted(missing)}")
        self.assertTrue(set(VERDICT_STAMPS) <= built["ai_verdicts"])

    def test_base_to_head_and_back_to_base(self) -> None:
        self.alembic("upgrade", "head")
        self.alembic("downgrade", "base")
        self.assertEqual(self.schema(), {}, "downgrading to base must leave no application tables behind")
        self.alembic("upgrade", "head")
        self.assertEqual(self.rows("SELECT version_num FROM alembic_version"), [(HEAD,)])

    def test_downgrade_keeps_existing_verdicts_and_trims_only_the_widened_column(self) -> None:
        self.alembic("upgrade", "head")
        long_threat = "T" * 200
        with connect(self.database) as connection:
            connection.execute(
                "INSERT INTO investigations (id, title, created_at, run_status, assessment_state, archived, input_kind) "
                "VALUES ('case-1', 'Review', '2026-10-01 00:00:00', 'succeeded', 'concerns', 0, 'text')"
            )
            connection.execute(
                "INSERT INTO ai_verdicts (id, investigation_id, model, verdict, summary, reasons, red_flags, green_flags, extracted, "
                "primary_threat, risk_score, policy, model_verdict, created_at) "
                "VALUES (?, 'case-1', 'm', 'unclear', 'kept', '[]', '[]', '[]', '{}', ?, 70, ?, 'likely_legit', '2026-10-02 00:00:00')",
                ("verdict-1", long_threat, json.dumps({"final_verdict": "unclear"})),
            )
        self.alembic("downgrade", "0009_forensic_report")
        schema = self.schema()
        for column in VERDICT_STAMPS:
            self.assertNotIn(column, schema["ai_verdicts"])
        self.assertEqual(
            self.rows("SELECT id, verdict, summary, risk_score, length(primary_threat) FROM ai_verdicts"),
            [("verdict-1", "unclear", "kept", 70, 80)],
        )
        self.alembic("upgrade", "head")
        row = self.rows("SELECT verdict, summary, risk_score, primary_threat, schema_version, policy FROM ai_verdicts")[0]
        self.assertEqual(row[:4], ("unclear", "kept", 70, "T" * 80))
        self.assertEqual((row[4], row[5]), (None, None), "an old verdict is not stamped as if it were new")


if __name__ == "__main__":
    unittest.main()
