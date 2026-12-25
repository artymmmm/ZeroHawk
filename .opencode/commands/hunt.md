---
description: Full pipeline hunt run against a target (stages 0–16)
---

Launch the full vulnerability hunting pipeline for the target: $ARGUMENTS.

You are the orchestrator. Follow `ARCHITECTURE.md` and `kb/pipeline-contract.md` (canonical step numbering and critic-stage rules; the contract wins on divergence), keep state on disk, and spawn each stage as a subagent owning one module of work (they have fresh context — pass everything needed in the prompt: RUN_DIR, ID, path to materials).

1. Create `RUN_DIR = runs/<slug>-<yyyymmdd>` (slug — a short target name).
2. Stage 0: subagent `intake` with the path to materials. Check `target.json`: if the mode is `manual` or materials are scarce — stop and report what is needed from the human.
3. Step 1 — Tool lane (YOURSELF, no subagents): `bash lab/run_lane.sh <path-to-materials> RUN_DIR` (inside `cvehunt-static`; host fallback — `python3 scripts/tool_prepass.py <path-to-materials> RUN_DIR`) → raw reports + `tools/status.jsonl`. Append a "Tool lane" section to `RUN_DIR/kb.md`: per-tool statuses, counters, top files. A tool that failed to install is an honest `not-installed` (unknown coverage, NOT "clean"); the pipeline does not block; do not start tool installation mid-run.
4. Stage 2: subagent `scout`. Check `targets.jsonl` — not empty, no duplicates.
5. Stage 3: one audit target at a time — subagent `analyst`, up to 4 in parallel. Collect reports, check `findings.jsonl` for ID conflicts and duplicate `dedup_key`.
6. Step 4 — Consolidation: first YOURSELF the mechanics — `python3 scripts/consolidate_tools.py RUN_DIR` → `tools/candidates.jsonl`. Then ONE subagent `consolidator` — judgment on each row (file F-9NN / variant / drop), verdict `tools/consolidation.md`. Check its appends in `findings.jsonl` (F-901..F-999 block, no duplicate `dedup_key`) — the registry must be consolidated before the gate.
7. Stage 5: one finding in status `candidate` at a time (in screen-priority order) — subagent `triage`, up to 3 in parallel.
8. Stage 6 (orchestrator gate, do it yourself over the `reproduced` cards): build the exploitdev queue and cut it by drowning-maintainers weight, escalation potential, liveness. Screen out anything without a plausible path to a confirmable impact class → status `screened-out`; keep candidates with potential for any impact class (memory-corruption/code-execution/authorization/control-plane/smuggling/integrity/disclosure/availability) with margin (an availability primitive may hide a corruption sibling). If the product has its own role/permission model, flag candidates for permission-model differential testing. Re-read the analysts' excluded notes — look for underestimated escalation legs. Analyst-candidate matches with tool findings at `no`/`unknown` independence are one line of evidence, not corroboration. There is no CVSS bar here. `deferred` is not deleted. Long runs: rolling screening on each analyst's drain + a final re-screen on stage closure.
9. Stage 7: one candidate at a time — subagent `exploitdev`, up to 2 in parallel. This is the most expensive stage; if there are more than ~10 candidates, first report the funnel and ask for the human's go-ahead. Output — an impact class or `not-exploitable` with independent verification (wrong 0-day); `evidence/<ID>-exploitdev.json` is merged into the registry by the orchestrator.
10. Stage 8: assemble drafts of private reports (`/report` → `reports/F-NNN-report.md`, immediately in github-advisory form) for findings with a confirmed impact class, and immediately run the individual critics of wave 1: one subagent `critic` per draft, up to 3 in parallel. `revise` is not re-run — the orchestrator verifies each required change against the current body bytes, applies the verified ones and closes the band; `reject` is recorded with a revival condition.
11. Stage 10: one common critic 1 over all wave-1 bodies + report requirements + the KEEP/DROP/MERGE mandate → `critic/common-critic-1.md`. Immediately after it, stage 11 (CVE bar): cut findings with an honest CVSS < 5.0 and non-security ones into `deferred` (the card lives on).
12. Stage 12: per finding after the bar — subagent `patcher`, minimal patch + RED-GREEN (for `binary-first` — root cause and recommendation only, no patch).
13. Stage 13: after each patch — a mandatory separate subagent `fixverify` + stand (independent read-only verification): container RED/GREEN, md5 restore, health; verdict `remediated`/`not-remediated`/`inconclusive` — into `patches/<ID>.md` and `journal.md`; `not-remediated` → back to the patcher, `inconclusive` → report to the human.
14. Stage 14: rebuild the advisory bodies per the verdicts of steps 12/13 (edits only in the texts; diff fences are reassembled verbatim from the last mutation of the wave).
15. Stage 15: individual critics of wave 2 — one run per report against the advisory form.
16. Stage 16: common critic 2 — final KEEP/DROP/MERGE table and form objections on the final bodies → `critic/common-critic-2.md` → joint decision with the human.
17. Assemble `REPORT.md`: funnel by status, table of confirmed findings (ID, CWE, impact, patch), spend per `journal.md`, run limitations. Do not include `not-reproduced` and `screened-out` in the report as findings — only as statistics.
18. Send nothing externally. At the end report: how many findings were confirmed, which passed the critic and the CVE bar, what requires human review.

Maintain `journal.md` after each stage: stage, number of agents, steps, outcome. If a subagent fails — restart it once, then log it and continue with the rest.
