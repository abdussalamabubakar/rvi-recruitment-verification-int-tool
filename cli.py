#!/usr/bin/env python3
"""Threadline command-line client.

Thin wrapper over the local REST API — no second business-logic layer.
Examples:
    python cli.py verify --image screenshot.png --text "they asked for a fee" --wait
    python cli.py list
    python cli.py verdict <case-id>
    python cli.py show <case-id>
    python cli.py delete <case-id> --yes
"""
from __future__ import annotations

import argparse
import base64
import json
import mimetypes
import os
import sys
import time
import urllib.error
import urllib.request

DEFAULT_API = os.getenv("RVI_API", "http://127.0.0.1:8080/api")
VERDICT_TITLES = {"likely_legit": "LEGIT", "likely_scam": "NOT LEGIT", "unclear": "NOT ENOUGH TO CALL"}


def call(api: str, path: str, method: str = "GET", payload: dict | None = None, timeout: float = 60.0):
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        api.rstrip("/") + path,
        data=data,
        method=method,
        headers={"Content-Type": "application/json"} if data else {},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read()
        return response.status, json.loads(body) if body else None
    except urllib.error.HTTPError as exc:
        body = exc.read()
        try:
            return exc.code, json.loads(body)
        except ValueError:
            return exc.code, {"detail": body.decode("utf-8", "replace")[:300]}


def encode_image(path: str) -> str:
    mime = mimetypes.guess_type(path)[0] or "image/png"
    with open(path, "rb") as handle:
        data = handle.read()
    if len(data) > 8 * 1024 * 1024:
        raise SystemExit("That image is larger than the 8 MB limit.")
    return "data:" + mime + ";base64," + base64.b64encode(data).decode("ascii")


def print_verdict(case: dict) -> None:
    verdicts = case.get("ai_verdicts") or []
    print("Case       :", case["id"])
    print("Title      :", case["title"])
    print("Run status :", case["run_status"])
    if verdicts:
        latest = verdicts[-1]
        written = VERDICT_TITLES.get(latest["verdict"], latest["verdict"])
        if latest.get("superseded_by"):
            # Never print a LEGIT that a hard signal recorded later rules out.
            print("Verdict    : NO CURRENT VERDICT")
            print("             The earlier verdict said", written + ", but a hard signal was recorded after it")
            print("             was written. Update the verdict in the app to re-assess this case.")
        else:
            print("Verdict    :", written, f"({latest['confidence']}% confidence)" if latest["confidence"] is not None else "")
            print("Summary    :", latest["summary"])
            for flag in latest["red_flags"]:
                print("  RED  :", flag)
            for flag in latest["green_flags"]:
                print("  GREEN:", flag)
        print("Model      :", latest["model"])
    for check in case.get("link_checks") or []:
        state = check["error"] or f"HTTP {check['http_status']} ({check.get('title') or 'no title'})"
        print(f"Link check : {check['url']} -> {state}")


def cmd_verify(args) -> int:
    if not args.image and not (args.text and args.text.strip()):
        raise SystemExit("Provide --image and/or --text.")
    payload: dict = {"title": args.title or "Recruitment claim review", "text": args.text or ""}
    if args.image:
        payload["image"] = encode_image(args.image)
    status, case = call(args.api, "/investigations/verify", "POST", payload)
    if status != 202:
        print("Create failed:", status, case, file=sys.stderr)
        return 1
    print("Created case:", case["id"], "status:", case["run_status"])
    if not args.wait:
        return 0
    for _ in range(60):
        time.sleep(3)
        status, case = call(args.api, "/investigations/" + case["id"])
        if status == 200 and case["run_status"] in {"succeeded", "failed"}:
            break
    else:
        print("Timed out waiting for the verdict; check the case in the UI.", file=sys.stderr)
        return 1
    print()
    print_verdict(case)
    return 0 if case["run_status"] == "succeeded" else 1


def cmd_list(args) -> int:
    status, items = call(args.api, f"/investigations?offset={args.offset}&limit={args.limit}&archived={str(args.archived).lower()}")
    if status != 200:
        print("List failed:", status, items, file=sys.stderr)
        return 1
    for item in items:
        verdict = (item.get("ai_verdicts") or [{}])[-1]
        label = "SUPERSEDED" if verdict.get("superseded_by") else VERDICT_TITLES.get(verdict.get("verdict", ""), item["run_status"].upper())
        print(f"{item['id']}  {label:<16} {item['title']}")
    return 0


def cmd_show(args) -> int:
    status, case = call(args.api, "/investigations/" + args.case_id)
    if status != 200:
        print("Read failed:", status, case, file=sys.stderr)
        return 1
    print(json.dumps(case, indent=2, default=str))
    return 0


def cmd_verdict(args) -> int:
    status, case = call(args.api, "/investigations/" + args.case_id)
    if status != 200:
        print("Read failed:", status, case, file=sys.stderr)
        return 1
    print_verdict(case)
    return 0


def cmd_delete(args) -> int:
    if not args.yes:
        answer = input(f"Permanently delete {args.case_id}? type 'yes' to confirm: ")
        if answer.strip().lower() != "yes":
            print("Cancelled.")
            return 1
    status, _ = call(args.api, "/investigations/" + args.case_id, "DELETE")
    print("Deleted." if status == 204 else f"Delete failed: {status}")
    return 0 if status == 204 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--api", default=DEFAULT_API, help=f"local API base (default {DEFAULT_API})")
    sub = parser.add_subparsers(dest="command", required=True)

    verify = sub.add_parser("verify", help="verify a claim from a screenshot and/or text")
    verify.add_argument("--image", help="path to a screenshot (PNG/JPG/WEBP/GIF, max 8 MB)")
    verify.add_argument("--text", default="", help="optional message text or context")
    verify.add_argument("--title", default=None, help="optional case label")
    verify.add_argument("--wait", action="store_true", help="poll until the verdict is ready (up to ~3 minutes)")
    verify.set_defaults(func=cmd_verify)

    listing = sub.add_parser("list", help="list recent investigations")
    listing.add_argument("--archived", action="store_true", help="list archived cases instead")
    listing.add_argument("--offset", type=int, default=0)
    listing.add_argument("--limit", type=int, default=50)
    listing.set_defaults(func=cmd_list)

    show = sub.add_parser("show", help="print the full case record as JSON")
    show.add_argument("case_id")
    show.set_defaults(func=cmd_show)

    verdict = sub.add_parser("verdict", help="print the latest verdict and link checks for a case")
    verdict.add_argument("case_id")
    verdict.set_defaults(func=cmd_verdict)

    delete = sub.add_parser("delete", help="permanently delete a case")
    delete.add_argument("case_id")
    delete.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    delete.set_defaults(func=cmd_delete)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
