---
description: 'Stages 7/8/12/13 — maintainer gate: the critic (individual and common) accepts or rejects reports (up to the patch budget)'
---

Launch the pipeline's critic stage. Arguments: $ARGUMENTS — the path to `runs/...` and a mode:

- a finding ID (F-NNN) or "all" — individual runs: wave 1 over drafts (step 9), wave 2 over advisory bodies (step 15);
- "common 1" / "common 2" — the common critic: step 8 (after wave 1) / step 13 (final, after wave 2).

Individual run: for each draft `reports/F-NNN-report.md` launch one subagent `critic` (contract and model — `.opencode/agents/critic.md`; fresh context, the critic took no part in the card, the PoC or the draft). On the first pass the draft has NO patch section (a placeholder) — that is the normal "draft → critic → patch" order: do not reject for a missing fix. Trial rights: the critic may test the PoC/patch on the stand (pristine-restore-first, restore-at-end; container trials strictly one at a time). Verdicts:

- `accept` — the finding moves further down the pipeline (after the CVE bar — stage 9 `/patch` and fixverify, step 10), then the final draft goes to the human;
- `revise` — a list of required changes; single-pass: no re-run, the orchestrator verifies each change against the current body bytes, applies only the verified ones, rejects the wrong ones with a recorded reason (`kb/pipeline-contract.md` §2–3);
- `reject` — do not send: the reason and revival condition go into the card and the journal (the card is not deleted).

Common run: one subagent `critic` per wave; it receives ONLY the report bodies, the report requirements (`kb/report-template.md` + the reporting policy from `RUN_DIR/kb.md`) and the KEEP/DROP/MERGE mandate — without `findings.jsonl`, cards, sidecars, individual critic verdicts or the journal. The result is a recommendation (`critic/common-critic-1.md` at step 10, `critic/common-critic-2.md` at step 16), not auto-application; the final decision is made jointly with the human. Immediately after step 10 — the CVE bar (step 11): cut findings with an honest CVSS < 5.0 and non-security ones into `deferred`.

If the vendor publishes a security process page (security wiki, SECURITY.md, PSIRT/VDP), the critic MUST check the draft's conformance with it: the private advisory channel it mandates (a private GitHub Security Advisory where applicable — never a public issue), PoC handling for vendor testing, process/timelines (response, patch, fix confirmation, credit), embargo terms, CVE route, affected versions within the supported lines. The per-vendor dossier (exact terms, wiki digest) lives in the run's `kb.md` (§10) and operator-local notes — never in this contract. Non-conformance is a mandatory change (revise).

The critic writes the review to `critic/F-NNN-critic.md` (the common one — to `critic/common-critic-N.md`); the orchestrator records the verdict into `findings.jsonl` (the `critic` field) and the card. Send nothing. Report the accept/revise/reject summary (or the KEEP/DROP/MERGE table) and what requires a human decision.
