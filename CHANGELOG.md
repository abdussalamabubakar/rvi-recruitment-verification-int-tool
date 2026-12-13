# Changelog

## Unreleased

Engineering hardening, phase 1: the trust boundary moves into application
code. In short: the model proposes, and RVI decides what of it may stand.

- Tests share one scratch-environment bootstrap (disposable SQLite database,
  eager task queue, scratch settings file) and an offline guard, so no test can
  reach a real provider key or the network.
- Model output must satisfy a strict, versioned contract (`verdict-v1`).
  Malformed, extra-field, mistyped, out-of-range, or oversized output is
  rejected, not repaired. Structured output is requested from the provider,
  with one compatible fallback for models that do not offer it.
- Deterministic prompt-injection detector: fixed instruction-shaped phrase
  patterns across several languages and encodings, plus an integrity probe
  planted inside untrusted material. A hit is recorded as evidence and raises
  the risk floor; it is never obeyed.
- Everything untrusted that reaches the model (submitted text, OCR output,
  notes, fetched page titles) travels as a labelled, size-capped, escaped
  evidence block with an ID the model can cite.
- Policy layer with asymmetric authority: hard signals set a floor on the risk
  score and rule out a LEGIT verdict; a LEGIT verdict must cite evidence that
  was actually provided; every adjustment is stored and explained.
- A LEGIT verdict that is downgraded for citing no real evidence takes its
  risk number with it: a "0% risk" that rests on nothing is not shown.
- When policy overrides the model's verdict, the verdict's own fields (summary,
  next steps, primary threat, red flags) say what RVI found instead of
  repeating a "completely safe, accept the offer" the policy rejected. The
  model's own words stay in the report, labelled as not accepted.
- Each verdict records what produced it: schema version, prompt hash,
  policy version, the model's own proposal before policy, and the map of
  evidence blocks it was given. Migration `0010_verdict_policy` adds the
  columns; verdicts written before it are left unstamped.
- Hard rules: an employer describing its own payroll ("we will deposit the
  funds") no longer trips the money-movement signal, and "forward this
  payment" is now caught.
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
