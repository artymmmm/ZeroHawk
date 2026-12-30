---
description: Stage 7, draft of a private report for a confirmed finding (NO patch)
---

Prepare a draft private report per `vulnerability-disclosure.md`. Arguments: $ARGUMENTS, the path to `runs/...` and a finding ID (F-NNN) or "all" for everything in status `reproduced` with a confirmed impact class (`exploitdev_status`) or `patched`.

For each finding:

1. Re-check against the latest available version of the target (master/release): is it already patched; if so, flag it in the card and skip with an explanation.
2. Assemble the package: root cause, minimal PoC/exploit from `evidence/`, impact (impact class and conditions), the patch from `patches/`, tested versions and stand configuration.
3. Composition is delegated to the `reporter` agent (model per `.opencode/opencode.jsonc`: deepseek-flash#high): pass the gated card, evidence paths, the findings.jsonl row, the kb.md §10 policy digest and the template; the orchestrator supplies inputs, adjudicates the draft and owns the file afterwards.
4. Determine the route: the vendor's channel (SECURITY.md / PSIRT / VDP / bug bounty), CNA per the registry, and if necessary the FSB/FSTEC BDU in parallel with the vendor. If the vendor publishes a security process page, consult it before drafting (mandatory; the digest lives in `kb.md` §10, the per-vendor dossier in operator-local notes): the private channel it mandates (a private security advisory, never a public issue, no details before the patch), PoC handling for vendor testing, process/timelines (response, patch → reporter confirmation → credit), embargo terms, CVE route; record deviations / what to check with the human.
5. Further down the pipeline: the individual critic of wave 1 (step 9 `/critic`), then common critic 1 (step 10), the CVE bar (step 11), patch (step 12 `/patch`), fixverify (step 13) and the final passes 14–16 (`kb/pipeline-contract.md` §1). The critic gate is single-pass: `revise` is not re-run, the orchestrator applies verified edits and closes the band. The patch section in the draft on the first pass is a placeholder. Only the human sends.

Send nothing. Save the drafts to `RUN_DIR/reports/F-NNN-report.md` (create the `reports/` directory); at the end, list what requires human review before sending.
