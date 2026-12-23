---
description: Stage 2 — selecting audit targets
---

Launch stage 1 of the pipeline. Arguments: $ARGUMENTS — the ID of an existing run (`runs/...`) or "<run> <path to materials>" if intake has not been done yet.

If `RUN_DIR/target.json` does not exist — first launch the subagent `intake` and report the result. Then launch the subagent `scout` with RUN_DIR. After its report, show a summary of `targets.jsonl`: how many targets, total volume, top by risk.
