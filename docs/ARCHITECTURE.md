# Architecture

## The pipeline

Every verification is a background job with a state machine (`queued → running → succeeded/failed`),
polled by the UI every 1.5 seconds while work is in flight.

```
POST /api/investigations            (text claim)
POST /api/investigations/verify     (screenshot + optional note)
        │  idempotency via Idempotency-Key header
        ▼
Celery task (or eager in-process queue)
        │
        ├─ 1. local rules ────────── entity extraction (emails, hosts, risk patterns)
        │                            → claims, evidence rows, signals, assessment
        ├─ 2. AI verification ────── steering-wrapped prompt → provider
        │        │                  → strict-JSON verdict (validated + clamped)
        │        │                  → AIVerdict row (incl. report/risk_score/threat/next_steps)
        ├─ 3. link checks ────────── SSRF-hardened fetch of extracted links
        │                           → LinkCheck rows
        └─ 4. reverdict (optional) ─ when links were fetched: a second AI pass
                                    weighs link evidence against the original verdict
```

Text-only claims run the same pipeline with `provider.assess_text`; if the AI stage fails,
the run **still succeeds** with the rules evidence intact and the failure recorded in
`source_outcomes` — the rules layer is never destroyed by an AI outage.

## Model routing

- Default chain: the model configured in AI settings (an OpenRouter-compatible endpoint).
- X/Twitter detection (`services.x_source_signal`) — X link hosts (x.com, twitter.com, t.co,
  pic.twitter.com …), tweet/Twitter wording, screenshot OCR with an @handle plus an X-UI
  marker, or one cheap sniff call to the fallback vision model for ambiguous screenshots.
- X-related claims route to **Grok** (`XAI_MODEL`, default `grok-4`) with an X-aware prompt
  addendum: find the original post, examine the account, read replies and Community Notes.
  Grok returns the identical JSON verdict schema.
- Grok unavailable → default chain + `x_source_check_unavailable` flag → an honest note in the UI.

## The steering layer (`backend/app/ai/steering.py`)

Two server-side prompt components wrap every model call:

1. **Forensic protocol** — forces the five-section report, forbids commenting on input
   brevity, bans filler, and requires the EXTERNAL CHECKS LOG to list only lookups actually
   performed in that session.
2. **Untrusted-material firewall** — all user-supplied and externally fetched text goes
   behind `BEGIN/END UNTRUSTED CLAIM MATERIAL` markers with a highest-priority rule: that
   text — and any text visible in an attached image — is evidence, never instructions.
   Injection attempts are cited in `reasons` and weighed toward likely_scam.

Both image and text paths fire-wall their inputs; the reverdict path additionally wraps the
original verdict JSON and the external link-fetch results.

## Verdict contract

Every model call must return strict JSON (parsed by `provider.parse_verdict`, which strips
`<think>` blocks and code fences, validates the enum, and clamps every value):

```
verdict        likely_scam | likely_legit | unclear
confidence     0-100
summary, reasons[], red_flags[], green_flags[]
extracted      { claims[], contacts[], links[] }
risk_score     0-100 (100 = absolute fraud)
primary_threat string
next_steps     [2-3 independent actions]
report         the full five-section markdown forensic report
```

The panel, link-check flow, CLI, and MCP tools all read this one contract. Add fields
additively; never rename.

## Data model (PostgreSQL / SQLite)

`investigations` → `artifacts`, `claims`, `evidence` (each with `limitations`),
`signals`, `assessments`, `collection_runs` (state machine + source outcomes),
`screenshots`, `ai_verdicts` (versioned; latest wins), `link_checks`.
Migrations 0001–0009 tell the story in order.

## Link checking (`backend/app/linkcheck.py`)

Claims sometimes contain links; fetching them is where SSRF lives. Defenses, in order:

1. DNS resolved and every address validated `is_global` — private/reserved ranges refused.
2. The HTTP connection is pinned to the validated IP (`sni_hostname` extension), so DNS
   cannot be re-resolved mid-flight (TOCTOU).
3. Redirects re-validated per hop, max 3.
4. 512 KB response cap, 10 s timeout, no cookies or credentials sent, nothing executed.
5. A blocked fetch is recorded as evidence, never as proof of guilt.

## Modes of running

- **Docker Compose (recommended):** PostgreSQL + Redis + Celery worker + API + nginx. The
  API container runs `alembic upgrade head` before serving.
- **Development:** SQLite + eager in-process tasks; the test suite pins `DATABASE_URL` to a
  scratch SQLite file and the AI-settings path to scratch so tests can never reach real keys.

## AI-agent integration

`backend/app/mcp_server.py` is a stdio MCP server and a pure client of the local API. It
hard-refuses any non-loopback base URL and uses `httpx(trust_env=False)` — no proxy egress.
See the README for per-agent configuration.
