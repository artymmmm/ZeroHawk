---
description: Stage 5 — dynamic validation of candidates
---

Launch stage 4 of the pipeline. Arguments: $ARGUMENTS — the path to `runs/...` and optionally a finding ID (F-NNN).

Read `RUN_DIR/findings.jsonl`. First check the provider subscription limits (ARCHITECTURE.md §5.1): rolling ≥ 80% — report `resetsAt` and suggest continuing later. If an F-NNN is given — validate only it; otherwise everything in status `candidate`. Before each launch, make sure the sandbox from `target.json` is available (`lab/sandbox.sh up <run> <image>`; for `manual` — ask the human). Launch one subagent `triage` per finding, up to 3 in parallel. Report: how many `reproduced` / `not-reproduced`, artifacts, next step — `/exploit`.
