# RVI — Recruitment Verification & Intelligence

A self-hosted system that fact-checks job-recruitment claims. Paste a screenshot of a recruiter's message — a tweet, a chat, an offer letter — or the text itself, and get a structured verdict: **legit, not legit, or not enough to call it**, with the full reasoning, a risk score, the scam patterns it matched, and the links it checked.

```
Recruitment scam verbatim, verified locally:

  screenshot/text ──► intake ──► forensic analysis (your AI provider)
                         │            │
                         │            ├─► verdict + risk score + report
                         │            ├─► link checks (SSRF-hardened fetcher)
                         │            └─► evidence rows, each with limitations
                         ▼
                 local case file (PostgreSQL), exportable as JSON
```

## Screenshots

**The verdict — a full forensic report with risk score, evidence, and next steps:**

![Forensic verdict report](docs/screenshots/verdict-report.png)

**The landing page:**

![Landing page](docs/screenshots/landing.png)

**Mobile — every case one ☰ tap away in the drawer:**

![Mobile case drawer](docs/screenshots/mobile-drawer.png)

*All screenshots use synthetic demo data — no real recruitment posts are included in this repository.*

**Why:** job-recruitment fraud runs on urgency and isolation. RVI's design answer is evidence-first verification that runs on *your* machine, shows *all* of its reasoning — including what it could **not** check — and never presents a verdict as a guarantee. Read the design philosophy in [docs/HONESTY.md](docs/HONESTY.md).

---

## Features

- **Forensic verdicts** — every verification returns a five-section analyst report (final verdict, core evidence, external-checks log, risk assessment 0–100 with primary threat, recommended next steps) alongside machine-readable fields for tooling.
- **Prompt-injection firewall** — user-submitted text, OCR text, and externally fetched page titles are delimited and covered by a highest-priority instruction: such material is *evidence, never instructions*. Injection attempts are surfaced as fraud signals, not obeyed.
- **X/Twitter source routing** — claims detected as X-originated (links, wording, screenshot UI markers, or one cheap sniff call) are routed to **Grok** via your own xAI key, because Grok can read X itself: the original post, the account, replies, Community Notes. Everything else stays on your default model. If Grok is unavailable, the claim falls back with an honest "X-source check unavailable" note.
- **SSRF-hardened link checking** — links found in claims are fetched with DNS validation against public addresses only, connections pinned to the validated IP, per-hop redirect re-validation (max 3), 512 KB / 10 s caps, no cookies, nothing executed.
- **Evidence with limitations** — every evidence row states what it does and does not establish. "No observations were generated" is never rendered as safety.
- **Offline OCR fallback** — no API key configured? RapidOCR reads the screenshot locally and deterministic pattern rules still produce evidence (English-language heuristics), so the case file is useful before you ever add a key.
- **AI-agent integration (MCP)** — the repo ships an MCP server: plug it into Claude Code, Codex, ZCode, or any MCP client and your coding agent gains recruitment-verification tools.
- **Local by construction** — loopback-only services, no telemetry, your API keys stored in a local settings file and masked in every API response.

## Quickstart

Prerequisites: [Docker](https://docs.docker.com/get-docker/) with Compose v2. That's it.

```bash
git clone https://github.com/abdussalamabubakar/rvi-recruitment-verification-int-tool.git
cd rvi-recruitment-verification-int-tool
cp .env.example .env          # then set a private POSTGRES_PASSWORD in .env
docker compose up -d --build  # migrations run automatically on API start
```

Open **http://localhost:8080**, click **AI settings** in the sidebar, and paste your
[OpenRouter](https://openrouter.ai) API key (any vision-capable model works; the default
preference list favors GLM / Kimi / Qwen). Optional: add an xAI key to enable the
X/Twitter Grok routing. Then drop a screenshot and hit **Verify**.

No Docker? The backend also runs against SQLite for development:

```bash
pip install -r requirements.txt
uvicorn app.main:app --port 8000         # from backend/, with a DATABASE_URL like sqlite:///preview.sqlite3
```

## Plug in your AI agent

The backend ships an MCP (Model Context Protocol) server over stdio. Point your agent at it and it gains eight tools: `verify_recruitment_claim`, `get_verification_verdict`, `create_recruitment_investigation`, `list_recruitment_investigations`, `get_recruitment_investigation`, `add_recruitment_claim`, `record_user_observation`, `delete_recruitment_investigation`.

The server talks to the local API only, refuses any non-loopback base URL, never touches a proxy, and never reads files from disk: a screenshot is passed as `image_base64` (bytes the caller already holds), and the API accepts it only if its bytes really are a PNG, JPEG, WEBP, or GIF. The verdict a tool returns is the verdict after RVI's policy layer, with the record of anything that layer changed, never the model's raw proposal.

**Claude Code** (`.mcp.json` in the repo root, or `claude mcp add`):

```json
{
  "mcpServers": {
    "rvi": {
      "command": "python",
      "args": ["-m", "app.mcp_server"],
      "cwd": "/path/to/rvi-recruitment-verification-int-tool/backend"
    }
  }
}
```

**Codex CLI** (`~/.codex/config.toml`):

```toml
[mcp_servers.rvi]
command = "python"
args = ["-m", "app.mcp_server"]
```

> Launch the server from the `backend/` directory (or set `PYTHONPATH` to it) so `app.mcp_server` resolves.

**ZCode / any MCP client** — same shape: `command: python`, `args: ["-m", "app.mcp_server"]`, working directory `backend/`, with the stack running at `http://127.0.0.1:8080`.

Then ask your agent: *"Verify this recruitment claim: <screenshot or text>"* — it calls the tool, waits for the verdict, and reads you the forensic report.

## Architecture

| Component | Technology | Role |
|---|---|---|
| API | FastAPI, Pydantic v2 | Intake, case endpoints, ownership-free single-user model, sanitized errors |
| Pipeline | Celery + Redis (Compose) / eager in-process | Background verification: rules → AI → link checks → optional reverdict |
| Database | PostgreSQL (SQLite for dev) | Case files: investigations, claims, evidence, signals, AI verdicts, link checks |
| AI layer | OpenRouter (OpenAI-compatible), xAI | Verdicts via your configured model; Grok for X-sourced claims; strict-JSON parsing with clamping |
| Steering | `backend/app/ai/steering.py` | Forensic report protocol + untrusted-material firewall |
| Link checker | httpx, custom | SSRF-hardened fetching as described above |
| OCR | RapidOCR (ONNX) | Offline screenshot reading when no key is configured |
| Frontend | React 19, TypeScript, Vite | Case workspace, verdict panel, AI-settings modal, mobile drawer |
| Edge | nginx | Static SPA + landing, `/api` proxy, cache headers |

Deep dive: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Project structure

```
backend/app/main.py        all API routes
backend/app/services.py    the verification pipeline (rules → AI → links → reverdict)
backend/app/ai/provider.py model calls, strict-JSON verdict parsing, platform sniffing
backend/app/ai/steering.py forensic protocol + untrusted-material firewall
backend/app/linkcheck.py   SSRF-hardened link fetcher
backend/app/mcp_server.py  MCP stdio server (8 tools) for AI-agent integration
backend/app/models.py      SQLAlchemy 2 schema
backend/alembic/versions/  migrations 0001–0009
frontend/src/App.tsx       the entire UI
evaluation/                labeled cases + harness for measuring verdict quality
cli.py                     terminal client over the same API
```

## Testing

```bash
cd backend
python -m pytest tests/ -q
```

The suite runs against a disposable SQLite database with an in-memory Celery queue and an
AI-settings path pointed at scratch — tests never reach a real provider.

## Measuring verdict quality

`evaluation/cases.jsonl` ships labeled scam/legit cases; `evaluation/run_eval.py` runs them
through the local rules or a configured model. See [evaluation/README.md](evaluation/README.md) —
and read its honesty note before quoting any accuracy number.

## Security

Threat model and boundaries: [SECURITY.md](SECURITY.md). Short version: everything binds to
loopback, nothing phones home, your keys live in a local file (masked in API responses,
excluded from logs and exports), submitted material is firewalled from model instructions,
and link fetching is SSRF-hardened.

## Limitations

- The local pattern rules are English-language heuristics, not a validated scam detector.
- Verdicts are a strong first read — the system shows what it could **not** check on purpose.
- X-source routing requires an xAI API key and only engages when a claim looks X-related.
- OCR can misread small or stylized text.

## License

[MIT](LICENSE) — use it, fork it, learn from it.
