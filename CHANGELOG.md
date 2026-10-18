# Changelog

## 1.0.0 — 2026-10-18

First open-source release of RVI — Recruitment Verification & Intelligence.

- Forensic AI verdicts: five-section report, risk score 0-100, primary threat,
  recommended next steps; strict-JSON contract with validated, clamped fields.
- X/Twitter source detection and routing to Grok (own xAI key), with honest
  fallback and an "X-source check unavailable" note.
- Untrusted-material prompt firewall with injection-as-evidence handling.
- SSRF-hardened link checking and an evidence-aware reverdict pass.
- Offline OCR fallback with deterministic pattern rules.
- MCP stdio server for Claude Code / Codex / ZCode integration.
- React 19 single-file UI with mobile case drawer; static landing page.
- Docker Compose stack; SQLite dev mode; 23-test backend suite.
