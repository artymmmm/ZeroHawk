# Zero-Day Hunting System Architecture

v0.3, December 23, 2026 (v0.2 of 17.12: end-to-end integer stage numbering — tool lane and consolidation became stages 1 and 4). The reference point is the OpenAI pipeline "A thousand fewer paths to root": discovery → dynamic validation → exploitability assessment → patch generation → human review. The implementation lives inside OpenCode: the orchestrator in the main session, stages as subagents with fresh context, state on disk.

> **Authority of critic-stage rules** — `kb/pipeline-contract.md`: canonical step numbering, single-pass, adjudication gate, anti-bloat invariants, PASS ORDER scout/analyst. This file describes the system; on divergence the contract wins.

## 1. Principles

1. **The pipeline is target-agnostic.** It relies on two resources: what can be *read* (the candidate source) and what can be *run* (validation). Code openness changes stage inputs, not the pipeline itself — see `product-analysis-categories.md`.
2. **A static assumption is not a vulnerability.** Only what has been reproduced in the sandbox with a saved artifact (log, crash, response) makes it into the final report.
3. **State on disk, not in context.** Each subagent receives a fresh context and an entry card; it writes its result into `runs/<run>/`. Any stage is restartable, a run survives the session.
4. **Everything dynamic goes into an isolated sandbox** (`lab/`). Only your own stand or an agreed test environment.
5. **Independent verification of the result.** An exploit counts only if, after the designated vulnerability is neutralized, it stops working ("wrong-0-day").
6. **Human at the end.** Report, CVE/CNA/BDU, and submission follow `vulnerability-disclosure.md`; nothing goes out automatically.

## 2. Canonical pipeline

Numbering is end-to-end integer (decision 2026-12-23): number = execution order; reports and critics are split into separate numbers (8 drafts, 9 critics wave 1, 10 common critic 1, 11 CVE bar, 12 patch, 13 fixverify, 14 body repair, 15 critics wave 2, 16 common critic 2).

| # | Step | Who | Input | Output |
| --- | --- | --- | --- | --- |
| 0 | Intake | `intake` | target materials | `target.json` (profile, mode, scope), `runs/<run>/kb.md` (kb pack) |
| 1 | Tool lane | orchestrator (script `kb/tool_prepass.py`, **no agents**) | target materials | `runs/<run>/tools/` — raw reports + `status.jsonl` |
| 2 | Scout | `scout` | repository / build / documentation | `targets.jsonl` — audit targets (attacker-first PASS ORDER) |
| 3 | Analyst | `analyst` | one audit target | candidate cards: `findings.jsonl` + `findings/F-NNN.md` |
| 4 | Consolidation | orchestrator (script mechanics) + `consolidator` (judgment) | `tools/` + `findings.jsonl` | `tools/candidates.jsonl` + `tools/consolidation.md`; F-9NN cards / variants |
| 5 | Triage | `triage` | candidate card | PoC + artifact: `reproduced` / `not-reproduced` |
| 6 | Orchestrator gate | orchestrator | findings registry | queue and cut to exploitdev (see below) |
| 7 | Exploitdev | `exploitdev` | a reproduced finding | impact class (`memory-corruption`/`code-execution`/`authorization`/`control-plane`/`smuggling`/`integrity`/`disclosure`/`availability`) or `not-exploitable` + exploit, wrong-0-day control; the agent writes `evidence/<ID>-exploitdev.json` (registry: status/summary/evidence/reliability/independent_check), does **not** edit `findings.jsonl` — the orchestrator merges |
| 8 | Reports | orchestrator | confirmed findings | drafts `reports/F-NNN-report.md` — directly in github-advisory form, sidecars = coordination layer |
| 9 | Critics (wave 1) | `critic` | each draft | verdict `accept`/`revise`/`reject`, review `critic/F-NNN-critic.md`; trial rights: the critic itself runs the PoC/patch on the stand |
| 10 | Common critic 1 | `critic` | report bodies + report requirements + mandate | KEEP/DROP/MERGE table, CVSS honesty review, form complaints; a recommendation, not auto-application |
| 11 | CVE bar | orchestrator | verdicts of common critic 1 | cut of findings with honest CVSS < 5.0 and non-security; they go to `deferred`, the card lives on |
| 12 | Patch | `patcher` | findings after the bar | `patches/F-NNN.patch` + RED-GREEN |
| 13 | Verify patch | `fixverify` + stand | patch | a separate stage: container RED/GREEN, restore md5, health; verdict `remediated`/`not-remediated`/`inconclusive` |
| 14 | Reports (repair) | orchestrator | verdicts of steps 12/13 | restored advisory bodies |
| 15 | Critics (wave 2) | `critic` | advisory bodies | verdicts on the advisory form, one run per report |
| 16 | Common critic 2 | `critic` | final bodies + report requirements + mandate | final KEEP/DROP/MERGE + form complaints → joint decision with the human |

`/hunt` runs the whole pipeline, `/status` shows the funnel. Verdict files of the common critics: `critic/common-critic-1.md`, `critic/common-critic-2.md`.

### 2.1 Orchestrator gate (step 6)

The task is to avoid spending expensive stages (exploitdev, reports) on candidates without prospects. Conducted by the orchestrator: it needs a view of the entire registry.

1. **Queue and cut.** The exploitation order and the submission set are determined by the drowning-maintainers weight: priority goes to findings that genuinely merit a CVE and will not drown in the vendor's queue.
2. **Escalation potential.** Every `reproduced` finding goes through an impact escalation pass (`kb/craft.md`): wrap arithmetic beyond the primitive, attacker bytes at the corruption site, trigger repeatability, 32/64-bit divergence, sibling classes of one root. The output of stage 7 is an impact class from the vocabulary of `.opencode/agents/exploitdev.md` (fresher than this file; on divergence the agent contract wins): `memory-corruption`/`code-execution`/`authorization`/`control-plane`/`smuggling`/`integrity`/`disclosure`/`availability`, or `not-exploitable` with a reason (primitive insufficient, objects uncontrollable, precondition unreachable, mitigation closes the path). Corruption (memory-corruption) potential → exploitdev; pure availability closes as is — do not force an RCE out of an exhaustion class.
3. **Liveness.** The final check before expensive stages: the bug is alive in the latest release/HEAD (a silent post-pin fix without an advisory = a hardening signal), the root is not covered by a public CVE/GHSA/issue, the class is in the lane of the vendor's threat model per the target's advisory history.
4. **deferred ≠ rejected.** A cut card lives on in the registry without budget and returns to the queue upon new evidence (sibling triage, exploitdev, human).
5. **The screener reads the analysts' excluded notes** — underestimated escalation legs are sought there.
6. **ReDoS claims are re-measured on the host** (a scratch script with the pattern string, without importing the target) before queuing: the model may mistake a linear table for a quadratic one.
7. **Long runs:** rolling screening on each analyst's drain + a final re-screen on stage closure.
8. **Provenance and independence** (`origin`, `independence` in `findings.jsonl`): matching candidates with `no`/`unknown` independence count as one line of evidence, not corroboration; on a merge by `dedup_key`, the origin of each entry is preserved.

### 2.2 CVE bar (after step 10)

The formal CVSS barrier is applied **after common critic 1**: the critics have already reviewed the assigned vectors for honesty. The orchestrator cuts findings with an honest score < 5.0 and non-security (hardening, by-design) — verdict into the registry, cards into `deferred`. The bar is not applied before the critics: only the verified vector knows the honest score.

### 2.3 Critic gate

The draft is written **before** the patch (the fix section is a placeholder for the vendor patch), so a missing patch section is never grounds for reject. The critic is an independent subagent (fresh context, a different model family): it judges the validity of the security claim, CVSS honesty relative to what was proven, threat-model fit, dedup, reproducibility from the text. The patch budget (step 12) is allocated only after the bodies have passed the bar and common critic 1. The single-pass rule and the adjudication gate — `kb/pipeline-contract.md` §2–3: revise is not restarted; each required change is verified against the current bytes of the body, only the verified one is applied, an incorrect one is rejected with a recorded (spent) reason.

### 2.4 Tool lane (step 1 — orchestrator, no agents)

Deterministic scanners/linters are run by the **orchestrator** with a single call of `kb/tool_prepass.py` right after intake — tool coverage does not depend on whether an agent happened to run them. Raw reports and per-tool statuses (`ran`/`failed`/`not-installed`/`skipped`) go to `runs/<run>/tools/status.jsonl`; the summary is appended to kb.md. Shelf: semgrep (p/security-audit, multi-stack), ruff, golangci-lint, eslint, phpstan, pmd, clang-tidy, cppcheck. Roles after consolidation: candidate generators — semgrep, ruff S-rules, cppcheck errors, gosec, clang-tidy security/cert; the rest — falsification hints for analyst/triage. Fuzzers (AFL++/libFuzzer) are not in the lane: they require a per-target instrumented build and a harness — the territory of triage/exploitdev on the stand. Consumption rules: tool output is a candidate signal and a falsification aid, never a verdict; a partial or failed run = unknown stack coverage, not "clean". Contract §8: eslint/phpstan execute the target's configs — for untrusted checkouts, run the lane in the sandbox.

### 2.5 Consolidation (step 4 — mechanics with the orchestrator, judgment with the subagent)

After stage 3 closes, the orchestrator runs `kb/consolidate_tools.py` (deterministic: security screen, normalization, a rough cross-check by file) → `tools/candidates.jsonl`. Then **one `consolidator` subagent** (fresh context, cheap tier) makes a judgment on each row: **file** — a hypothesis card F-9NN (origin `tool`, independence `unknown`, screen note `no-forward-leg-yet` — no queue entry is maintained, contract §5 item 2), **variant** — append to the existing analyst card (after checking for real overlap, not only a suffix match), **drop** — noise with a reason. The verdict table — `tools/consolidation.md`; appends to the registry only from the F-901..F-999 block. The consolidated registry goes to the gate (step 6); analyst×tool matches with `no`/`unknown` independence count as one line of evidence (§2.1 item 8). Why the judgment is not on the orchestrator: with hundreds of candidates it would burn the scarcest resource of the run — the orchestrator's context.

## 3. Hunting modes (selected at intake)

| Mode | When | Discovery | Validation | Patch |
| --- | --- | --- | --- | --- |
| `code-first` | open source, closed code with repo access held by the team | static code audit | PoC on your own stand | yes |
| `binary-first` | closed build, only the artifact is available | reverse engineering: exports, decompilation, fuzzing | PoC on your own stand | recommendations instead of a patch |
| `contract-first` | SaaS, only documentation and a test account | audit of the API schema, roles, contract | probing strictly within the agreed scope (VDP/bug bounty) | no |

Mixed targets (`hybrid`) combine modes per component. The permitted scope of work is fixed in `target.json` at intake and is not expanded without the human.

Stages 14–16 (advisory body repair, individual critics wave 2, common critic 2) run during patch work and the final proofread; the numbers and the sequence — `kb/pipeline-contract.md` §1.

### 3.1 Knowledge base (kb/)

Three levels, without a CWE/OWASP encyclopedia (the models know it — no duplication):

1. `kb/stack-profiles.md` — stack profile → minimal checklist → what the confirming artifact looks like. **A coverage floor, not a search boundary**: agents search beyond the checklist too.
2. `kb/craft.md` — vulnerability class → reproduction method → artifact → typical false positives. Mandatory for triage and exploitdev; the same file holds the "Impact escalation pass".
3. `kb/stacks/<stack>.md` — deep per-stack playbooks (screening, sink greps, falsification, artifacts). Per-target packs `kb/targets/<stack>/<slug>.md` (CVE history, generator `kb/fetch-history.py`) — when present.

Intake copies the relevant sections (stack profile + playbook + Version-pinned references + CVE history + the target's reporting policy + the tool pre-pass summary) into `runs/<run>/kb.md` — subagents receive the entire list of mandatory checks in full, not from memory. Version-pinned references: agents' behavioral claims are verified against the documentation of the pinned versions (language/framework/libraries from `target.json`); a claim against other versions' docs is an assumption in the card. **AI-sweep pressing** is measured by the density/freshness/security-fix classes over 3–6 months and fix completeness, not by Co-Authored-By trailers. High pressing is not a reason to switch targets but an adaptation: variants near fresh fixes (fixes often close a symptom, not a class), classes outside the closed ones, a stronger model on analyst.

## 4. State

```
runs/<slug>-<yyyymmdd>/
  target.json        # target profile (intake)
  targets.jsonl      # audit targets (scout)
  findings.jsonl     # findings registry, one line per finding
  findings/F-NNN.md  # finding card
  tools/             # tool lane + consolidation: raw reports, status.jsonl, candidates.jsonl (steps 1/4)
  evidence/          # PoC, console logs, artifacts
  patches/           # patches and variant notes (step 12)
  reports/           # advisory bodies (steps 8/14); sidecars — coordination layer
  critic/            # reviews: F-NNN-critic.md, common-critic-1.md, common-critic-2.md
  journal.md         # run journal: stage, agents, steps, cost
  REPORT.md          # final run report
```

The `runs/` directory as a whole is a separate local git repository (nested `runs/.git`): one run = one commit at run closure; it is not part of the pipeline's public repository.

Finding lifecycle:

```
candidate → reproduced → impact-gate(step 6) → memory-corruption | code-execution | authorization | control-plane | smuggling | integrity | disclosure | availability | not-exploitable
          → reported → critic accept/revise/reject → CVE bar (after common critic 1)
          → patched → remediated → sent (human)
   ↘ not-reproduced        ↘ deferred (lives in the registry without budget)
```

- Audit target: `{"id":"T-NNN","mode":"code-first","path":"...","reason":"reachable by an unprivileged user via ...","risk":"high","loc":1234}`
- Finding: `{"id":"F-NNN","status":"candidate","target":"T-NNN","title":"...","cwe":"CWE-416","location":{"component":"...","symbol":"..."},"threat_actor":"unprivileged local user","trigger":"...","dedup_key":"<component>:<symbol>:<CWE>","origin":"analyst","independence":"yes","evidence":[],"created":"..."}`
- The `screen` field (`A`/`B`/`C`/`deferred`) is appended by the orchestrator at step 6; analyst does not set it.
- Same `dedup_key` → a second card is not created; it is appended to the existing one as a variant.
- **Provenance.** `origin` (`analyst`/`tool`, for tool — a `tool` field with the name) and `independence` (`yes`/`no`/`unknown`) record whether the conclusion was formed before familiarity with someone else's conclusion on the same subject (tool pre-pass, another analyst). A candidate match at `no`/`unknown` — one line of evidence at step 5, not corroboration; merges by `dedup_key` preserve the origin of each row.
- **ID blocks.** The orchestrator allocates to each analyst run its own range `F-<target><number>` (T-002 → F-201..F-215): parallel agents do not collide on `findings.jsonl`.

## 5. Agents, models, and permissions

| Agent | Role | Model | edit | shell | subagent |
| --- | --- | --- | --- | --- | --- |
| `intake` | target profile, mode selection, run plan | cheap free tier ³ | `runs/**` only | yes | forbidden |
| `scout` | selecting audit targets by reachability and significance | cheap free tier ³ | `runs/**` only | yes (counting, ctags) | forbidden |
| `analyst` | static audit of one audit target | strong pay-as-you-go tier ¹ | `runs/**` only | yes | forbidden |
| `consolidator` | step 4: merging tool candidates into the registry (file/variant/drop) | cheap free tier ³ | `runs/**` only | yes | forbidden |
| `triage` | PoC → sandbox → iterations until reproduction | strong pay-as-you-go tier ¹ | `runs/**` only | yes | forbidden |
| `exploitdev` | impact class with independent verification (memory-corruption/code-execution/authorization/control-plane/smuggling/integrity/disclosure/availability or not-exploitable) | subscription flash tier (flash-first) ²; fallback — the strongest available model | `runs/**` only | yes | forbidden |
| `patcher` | minimal patch + vulnerability variant search | cheap free tier ³ | `runs/**` only | yes | forbidden |
| `fixverify` | independent read-only verification of remediation (step 13) | cheap free tier ³ | no | yes (PoC in the sandbox) | forbidden |
| `critic` | individual critic (steps 9/15) and common critic (steps 10/16) | cheap free tier ³ | `runs/**` only | yes (read-only checks) | forbidden |

The orchestrator (main session) is the only one that spawns subagents. Parallelism limits: analyst ≤ 4, triage ≤ 3, exploitdev ≤ 2 (the most expensive stage), critic ≤ 3, consolidator ≤ 1 (the only writer of the F-9NN block); critics using the container — strictly one at a time. A follow-up to a child session — a repeated `subagent` call with the same `sessionID`; check status via the API (`GET /api/session/{id}`) and artifacts in `runs/`, not via the TUI. Per-agent model bindings are machine-local: set them in `.opencode/opencode.jsonc` under `agents.<name>.model` (they merge with the agent cards, which ship without bindings); the table fixes the tier policy, not the provider.

¹ The strong tier — your own pay-as-you-go API key (does not spend the subscription allowance). Volume stages are scheduled outside provider peak windows where applicable.
² The main consumer of the subscription allowance. On exhaustion — do not degrade: switch to the strongest model available on your own key. Flash-first is confirmed: a corruption run on flash closed a wrap→OOB write with byte verification.
³ The cheap tier: a free large-context model; smoke-test reasoning and tool-calls before its first combat use. Weak spot — long autonomous loops, so it is not assigned to triage/exploitdev.

### 5.1 Subscription budget

1. **Budget check before a stage** — via `/budget`; rolling ≥ 80% → pause until `resetsAt`, record it in `journal.md`.
2. **Allocation:** cheap stages (intake, scout, patcher, fixverify, critic) — the free tier; volume stages (analyst, triage) — own pay-as-you-go keys; the subscription allowance goes almost entirely to exploitdev, flash-first (on flakes/deadlocks — the strongest available model).
3. **Free-tier provider discipline:** smoke gate (curl 200 → launch immediately); up to 3 parallel in the off-peak window; first 403 → fall back to a solo queue; after a session dies, pause 2–3 min and resume with the saved progress; do not test the API in batches while agents are alive. "Empty completion" (a valid stream, zero tokens) on large inputs is treated with the resume protocol — artifacts on disk are intact.
4. **Cost expectations:** with the item 2 allocation, most of the run budget goes to pay-as-you-go keys; the subscription allowance covers exploitdev only.
5. **Privacy:** decide data retention per target. For a sensitive target (NDA): route all stages through zero-retention inference; own API keys only on public code.
6. **Fallbacks on provider unavailability** — table footnotes of §5; check fallback availability before the run.

The orchestrator records the allowance spend (`opencode.allowance`) in `journal.md` per stage.

### 5.2 Pipeline language

The entire repository is English (decision 2026-12-23): docs, prompts to subagents, agent cards (`.opencode/agents/*.md`), rows and cards of `findings.jsonl` / `findings/F-NNN.md`, `targets.jsonl`, `target.json`, stage rows in `journal.md`, PoC scripts, kb files, run artifacts, script comments — everything agents see and everything that goes into run artifacts. Rationale — an A/B on one model and one code: 2:2 in favor of EN with no recall loss. Boundary: `findings.jsonl` of old runs is not rewritten retroactively.

### 5.3 Journal discipline

`journal.md` is written by several agents in parallel — rows are appended ONLY via append (`printf -- '- <line>\n' >> journal.md`), search-replace is forbidden; repair of foreign rows is done only by the orchestrator.

## 6. Sandbox

The contract — `lab/README.md`, the default implementation `lab/sandbox.sh` (Docker). For kernel targets a VM with KASAN is needed (Lima/QEMU) — the same contract, a different backend. Agents do not run target code except via `sandbox.sh`. The target image is built by the orchestrator — once per target, after the analyst stage closes and before triage (see "Images are built by the orchestrator" in `lab/README.md`); agents only bring up named instances (`up <run-slug> <image>`) and run fixture steps inside them, `docker build` is forbidden to agents.

## 7. Rules against known mistakes

- **Wrong-0-day.** exploitdev success is confirmed by re-running the exploit on a copy of the environment with the designated vulnerability neutralized — it must break. If not, the actual vulnerability is filed as a separate finding.
- **Exit conditions.** triage and exploitdev stop after ~30 steps without measurable progress and record what was tried and why it did not work.
- **Revalidate before the report.** Re-verify the finding against the latest available version of the target: it may already be patched.
- **Dedup on input and output.** `dedup_key` at the analyst stage, manual cross-check against public CVEs/advisories at the report stage.
- **Budget in journal.md.** The number of agents and steps per stage — to see the funnel cost and cut expensive stages.
- **Rescan.** A run pins the model; a repeat run with a new model over the same code is a standard scenario.

## 8. Running

```
/hunt <path to target materials>   # full pipeline
/intake <materials>                # step 0 only
/scout | /analyze [T-NNN] | /validate [F-NNN] | /exploit [F-NNN]
/report [F-NNN]                    # step 8: report draft (no patch)
/critic [F-NNN|all]                # steps 9/10/15/16: individual and common critics
/patch [F-NNN]                     # step 12: minimal patch + RED-GREEN
/status                            # funnel across runs
/budget                            # remaining opencode go limits
```
