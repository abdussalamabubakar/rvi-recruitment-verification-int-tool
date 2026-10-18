"""Create a non-overwriting custom-format PostgreSQL backup of the Compose DB."""
from __future__ import annotations

import argparse
import os
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="backup path (defaults to backups/recruitment-<UTC>.dump)")
    args = parser.parse_args()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    destination = (args.output or ROOT / "backups" / f"recruitment-{stamp}.dump").resolve()
    partial = destination.with_name(destination.name + ".partial")
    if destination.exists() or partial.exists():
        print("Refusing to overwrite an existing backup or partial file.", file=sys.stderr)
        return 2
    destination.parent.mkdir(parents=True, exist_ok=True)
    command = [
        "docker", "compose", "exec", "-T", "db", "sh", "-c",
        'PGPASSWORD="$POSTGRES_PASSWORD" pg_dump --format=custom --no-owner --no-acl --username="$POSTGRES_USER" "$POSTGRES_DB"',
    ]
    try:
        with partial.open("xb") as output:
            result = subprocess.run(command, cwd=ROOT, stdout=output, stderr=subprocess.PIPE, check=False)
        if result.returncode:
            partial.unlink(missing_ok=True)
            print(result.stderr.decode("utf-8", "replace").strip() or "Database backup failed.", file=sys.stderr)
            return result.returncode
        # Path.link_to was removed in Python 3.12; os.link keeps the
        # same-filesystem hard-link publish so readers never see a partial file.
        os.link(partial, destination)
        partial.unlink()
    except (OSError, subprocess.SubprocessError) as exc:
        partial.unlink(missing_ok=True)
        print(f"Database backup failed: {exc}", file=sys.stderr)
        return 1
    print(f"Backup written to {destination}")
    print("The backup is not encrypted. Store it in a protected location.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
