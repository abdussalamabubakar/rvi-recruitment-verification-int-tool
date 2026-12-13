"""Restore a trusted custom-format PostgreSQL backup into the named Compose DB."""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATABASE_NAME = "recruitment_tool"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path, help="trusted custom-format .dump file")
    parser.add_argument(
        "--confirm-target", required=True,
        help=f"must exactly match {DATABASE_NAME!r}; restore replaces restored objects and may overwrite investigation data",
    )
    args = parser.parse_args()
    source = args.backup.resolve()
    if args.confirm_target != DATABASE_NAME:
        print(f"Refusing restore: --confirm-target must be exactly {DATABASE_NAME!r}.", file=sys.stderr)
        return 2
    if not source.is_file():
        print(f"Backup file not found: {source}", file=sys.stderr)
        return 2
    print(f"Restoring {source} into Compose database {DATABASE_NAME!r}.")
    print("Stop the API and worker first. The restore can overwrite existing investigation data.")
    command = [
        "docker", "compose", "exec", "-T", "db", "sh", "-c",
        'PGPASSWORD="$POSTGRES_PASSWORD" pg_restore --clean --if-exists --exit-on-error --single-transaction --no-owner --no-acl --username="$POSTGRES_USER" --dbname="$POSTGRES_DB"',
    ]
    try:
        with source.open("rb") as backup:
            result = subprocess.run(command, cwd=ROOT, stdin=backup, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"Database restore failed: {exc}", file=sys.stderr)
        return 1
    if result.returncode:
        print("Database restore did not complete. Inspect the Compose database logs before restarting the app.", file=sys.stderr)
        return result.returncode
    print("Restore completed. Start the API and worker and confirm the expected investigations are present.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
