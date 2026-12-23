---
description: Stage 12 — patches and vulnerability variant hunting
---

Launch stage 9 of the pipeline. Arguments: $ARGUMENTS — the path to `runs/...` and optionally a finding ID (F-NNN).

Read `RUN_DIR/findings.jsonl`. If an F-NNN is given — only it; otherwise everything that passed the CVE bar (`reproduced` with a confirmed `exploitdev_status` impact class, without a patch). For `binary-first` mode a patch is impossible — the subagent `patcher` will write out the root cause and a recommendation. After each patcher run — a mandatory subagent `fixverify` (independent read-only verification, the "Cross-cutting methods (borrowed)" methodology in `kb/craft.md`): record the verdict into `patches/<ID>.md` and `journal.md`; `not-remediated` → the finding goes back to the patcher, `inconclusive` → report to the human. Report: patches, fixverify verdicts, new vulnerability variant IDs (those go next to `/validate`).
