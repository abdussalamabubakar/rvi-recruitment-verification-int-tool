#!/usr/bin/env python3
"""Run the starter evaluation set against the local rules or the configured AI.

Modes:
    local  — the deterministic RISK_PATTERNS engine; no network, no key needed.
    ai     — one assessment per case through the same path the app uses
             (rules, one model call, then the policy layer), with the key saved
             by the app.

The results are written next to this script as results-<timestamp>.json
(Git-ignored). This starter set is small, synthetic, and English-only: the
numbers it prints are a smoke signal, not a performance claim.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
CASES_PATH = HERE / "cases.jsonl"
VALID_LABELS = {"scam", "legit", "unclear"}


def load_cases() -> list[dict]:
    cases = []
    for line in CASES_PATH.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        case = json.loads(line)
        if case["label"] not in VALID_LABELS:
            raise SystemExit(f"{case['id']}: invalid label {case['label']!r}")
        cases.append(case)
    return cases


def predict_local(text: str) -> tuple[str, list[str]]:
    sys.path.insert(0, str(HERE.parent / "backend"))
    from app.services import RISK_PATTERNS  # noqa: E402

    matched = [code for code, pattern in RISK_PATTERNS if pattern.search(text)]
    if matched:
        return "scam", matched
    return "unclear", []


def predict_ai(text: str, settings: dict) -> tuple[str, str]:
    """One case through ``assess_claim_text``: the rules, one model call, then
    the policy layer, exactly as the app would decide it without a case."""
    sys.path.insert(0, str(HERE.parent / "backend"))
    import time  # noqa: E402

    from app.services import assess_claim_text  # noqa: E402

    last_reason = "no verdict"
    for attempt in range(3):
        result = assess_claim_text(text, settings)
        if result["verdict"] is not None:
            return result["verdict"], result["summary"][:160]
        last_reason = result.get("error") or result.get("rejected") or last_reason
        if not result.get("error"):
            break  # the output broke the contract; asking again is a new sample, not a retry
        time.sleep(2 * (attempt + 1))
    raise RuntimeError(last_reason)


def verdict_to_label(verdict: str) -> str:
    return {"likely_scam": "scam", "likely_legit": "legit"}.get(verdict, "unclear")


def report(rows: list[dict], mode: str) -> None:
    correct = sum(1 for row in rows if row["predicted"] == row["label"])
    print(f"\n=== {mode.upper()} results: {correct}/{len(rows)} exact-label matches ===")
    for label in ("scam", "legit", "unclear"):
        expected = [r for r in rows if r["label"] == label]
        if not expected:
            continue
        hits = sum(1 for r in expected if r["predicted"] == label)
        print(f"  {label:<8} {hits}/{len(expected)} matched")
    mismatches = [r for r in rows if r["predicted"] != r["label"]]
    if mismatches:
        print("  Mismatches:")
        for row in mismatches:
            print(f"    {row['id']}: label={row['label']} predicted={row['predicted']}  ({row.get('detail', '')[:90]})")
    print("  This set is synthetic and tiny; treat the numbers as a smoke signal, not a benchmark.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["local", "ai"])
    args = parser.parse_args()

    cases = load_cases()
    rows: list[dict] = []
    settings = None
    if args.mode == "ai":
        sys.path.insert(0, str(HERE.parent / "backend"))
        from app.ai import settings as ai_settings  # noqa: E402

        settings = ai_settings.load_ai_settings()
        if settings is None:
            raise SystemExit("No AI key configured. Save one in the app settings (or backend/ai_settings.json) first.")

    for case in cases:
        row = {"id": case["id"], "label": case["label"]}
        try:
            if args.mode == "local":
                row["predicted"], matched = predict_local(case["text"])
                row["detail"] = "matched: " + ", ".join(matched) if matched else "no pattern matched"
                print(f"{row['id']}: {row['label']} -> {row['predicted']} ({row['detail']})")
            else:
                verdict, summary = predict_ai(case["text"], settings)
                row["predicted"] = verdict_to_label(verdict)
                row["detail"] = summary
                print(f"{row['id']}: {row['label']} -> {row['predicted']} ({summary[:90]})")
        except Exception as exc:
            row["predicted"] = "error"
            row["detail"] = f"{type(exc).__name__}: {str(exc)[:120]}"
            print(f"{row['id']}: ERROR {row['detail']}")
        rows.append(row)

    report(rows, args.mode)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = HERE / f"results-{args.mode}-{stamp}.json"
    output.write_text(json.dumps({"mode": args.mode, "rows": rows}, indent=2), encoding="utf-8")
    print(f"Saved: {output.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
