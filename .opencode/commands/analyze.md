---
description: Stage 3 — static audit of audit targets, candidates
---

Launch stage 3 of the pipeline. Run: $ARGUMENTS — the path to `runs/...` and optionally a target ID (T-NNN).

Read `RUN_DIR/targets.jsonl`. First check the provider subscription limits (ARCHITECTURE.md §5.1): rolling ≥ 80% — report `resetsAt` and suggest continuing later or on a free model. If a T-NNN is given — audit only it; otherwise all targets of status without candidates. Launch one subagent `analyst` per target, up to 4 in parallel, passing RUN_DIR and the target row. Cross-check the resulting `findings.jsonl`: IDs with no gaps or duplicates, every row has a card `findings/F-NNN.md`. Report: new IDs with CWE and confidence, the total number of candidates in the run.
