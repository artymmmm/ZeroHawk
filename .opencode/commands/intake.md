---
description: Stage 0 — target profile and run plan
---

Launch stage 0 of the pipeline for the target: $ARGUMENTS.

Determine RUN_DIR: if the argument contains an existing run directory inside `runs/` — use it; otherwise create `runs/<slug>-<yyyymmdd>`. Launch the subagent `intake`, passing it RUN_DIR and the path to materials. After its report, read `RUN_DIR/target.json` and report: the hunting mode, the sandbox requirement (what the human must prepare if `manual`), which pipeline stages are available and which are skipped.
