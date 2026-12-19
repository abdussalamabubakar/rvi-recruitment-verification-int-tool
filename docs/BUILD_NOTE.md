# Build note — RVI Open-Source Edition (steering document)

**Purpose of this repo, ranked:**
1. **Portfolio** — showcase the owner's engineering skill and thinking: real architecture, honest product design, tested code, clean docs.
2. **A real tool** — someone clones this, adds his own OpenRouter API key, and runs a private recruitment-verification system on his own machine.

**Rule:** when in doubt, re-read this file. Where code and this note conflict, this note wins.

## What this fork IS
- The complete **local single-user** RVI: forensic verdict engine (risk score, primary threat, structured report), a trust boundary in application code (the model proposes; a strict output contract, labelled evidence blocks, a deterministic injection detector and a policy layer decide what may stand), X/Twitter detection with routing to Grok (user's own xAI key, optional), the untrusted-material prompt firewall, SSRF-hardened link checking, offline OCR fallback, evidence with limitations, Alembic migrations, Celery+Redis or eager local queue, MCP server for AI-agent integration, CLI, Docker Compose stack, landing page, evaluation harness, continuous integration.

## What this fork is NOT
- No sign-up / login / OTP / passwords (single user, no auth at all).
- No Flutterwave, no payments, no packages, no subscription gating, no rate limits.
- No multi-user ownership, no DEPLOYMENT_MODE switch, no hosted/Azure kit, no SMTP.
- No organizations, memberships or roles. RVI is self-hosted and single-user, not a tenant product.

## Honesty invariants (non-negotiable)
- Never claim "detects all scams". The brand line: **a strong first read, never a guarantee.**
- Every verdict ships with reasons, red flags, what supports it, and what was NOT checked.
- No fabricated web-search logs, no fake statistics, no testimonials.

## Secrets & privacy (hard rules)
- No owner data in this repo: no personal Gmail, no app passwords, no rvitool.tech / cloudapp URLs, no Azure IP, no pricing values, no private business docs, no `.env` with real values, no database dumps, no logs.
- `.env.example` documents variables with empty values only.
- Tests point `AI_SETTINGS_PATH` at scratch and must never reach a real API key.

## Out of scope (do not add)
- Analytics/telemetry of any kind, hosted deployment kits, payment integrations, accounts and multi-tenancy (see above).
- New product features outside the engineering scope the owner adopted for this edition. The private product this fork came from is not the measure: it is retired.
