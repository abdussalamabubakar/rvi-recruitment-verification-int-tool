# Starter evaluation set

A small, synthetic, English-only set of recruitment claims with labels (`scam`,
`legit`, `unclear`) in `cases.jsonl`, plus `run_eval.py` to measure how the
engine performs against them.

This is a **smoke test, not a benchmark**. The cases were written by the
project author, are deliberately stereotyped, and are far easier than real
recruitment messages. Do not publish or quote the numbers as performance
claims — per the project charter, measured claims require a properly sourced,
consented evaluation set.

## Run it

Local deterministic rules only (no network, no API key):

    py evaluation/run_eval.py local

Text-only AI assessment (requires the OpenRouter-compatible key saved in the
app's AI settings; each case is one model call):

    py evaluation/run_eval.py ai

Results print to the terminal and are saved as `results-<mode>-<timestamp>.json`
(Git-ignored).

`ai` mode reports the verdict **after policy**: each case goes through the same
path the app uses without a case (the fixed rules, one model call, then the
policy layer). A case that carries a hard signal therefore cannot come back LEGIT,
whatever the model answers. The number is RVI's decision, not the model's alone.

## The other set

`injection/` is not an accuracy set. It holds labelled prompt-injection attacks
and benign controls, and the test suite replays every attack against a stub
model that behaves as a compromised one. It measures whether the trust boundary
holds, not how right the verdicts are. See `injection/README.md`.

## Growing the set

Add lines to `cases.jsonl` with a unique `id`, a `label` (`scam`, `legit`, or
`unclear`), an optional `note`, and the `text`. Prefer real-shaped cases over
stereotypes, include legitimate hard cases (staffing agencies, third-party
platforms, international offers) and unknowns. Keep personal data out: write
synthetic names and details.
