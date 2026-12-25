# ZeroHawk

An agentic, LLM-first, attacker-first zero-day hunting pipeline: an [OpenCode](https://opencode.ai) orchestrator drives stage subagents over untrusted open-source targets — from target intake through static audit, sandbox reproduction, exploitability assessment, adversarial report criticism, patching and independent fix verification — with a human making every disclosure decision.

> **Cyber-safeguard disclaimer.** This pipeline performs dual-use cybersecurity work (vulnerability discovery and exploitation). Use it only against targets you are explicitly authorized to test — your own stands, agreed staging environments, or open-source code under coordinated disclosure. Nothing is ever sent to a vendor, CNA, or the public automatically; the human operator decides and acts.

Inspired by OpenAI's *"A thousand fewer paths to root"* conveyor and [Capital One VulnHunter](https://github.com/capitalone/VulnHunter).

## How it differs from scanners

- **A static assumption is not a vulnerability.** Only what is reproduced in an isolated sandbox with a saved artifact (crash log, sanitizer trace, request/response pair) becomes a finding. The artifact decides, not the reasoning.
- **Tools and agents are separate lanes.** Deterministic scanners (semgrep, ruff, golangci-lint, cppcheck, clang-tidy, phpstan, eslint, pmd) run agent-free at stage 1; their security-relevant output is mechanically screened and merged with the analyst registry at stage 4. Tool output is a candidate signal and a falsification aid — never a verdict.
- **Falsification at card time.** Every candidate names the control that would disprove it before it can become a report claim; exploitability findings must survive a wrong-0-day control (neutralize the assigned bug — the exploit must die).
- **Adversarial criticism.** Drafts face per-report critics with trial rights, then a common critic per wave, then a formal CVE bar — before any patch budget is spent.
- **Provenance discipline.** Registry rows carry `origin` (analyst/tool) and `independence` (yes/no/unknown); overlapping candidates with unknown independence count as one line of evidence, not corroboration.
- **Honest CVSS.** Scores must follow strictly from what the artifacts prove; magnitude is computed by `kb/cvss_calc.py`, never hand-derived.

## The pipeline

| # | Stage | Owner | Output |
| --- | --- | --- | --- |
| 0 | Intake | `intake` agent | `target.json` (profile, mode, scope), `runs/<run>/kb.md` (knowledge pack) |
| 1 | Tool lane | orchestrator, agent-free | `runs/<run>/tools/` — raw scanner reports + per-tool `status.jsonl` |
| 2 | Scout | `scout` agent | `targets.jsonl` — audit targets, attacker-first PASS ORDER |
| 3 | Analyst | `analyst` agents (≤4 parallel) | candidate cards: `findings.jsonl` + `findings/F-NNN.md` |
| 4 | Consolidation | script + `consolidator` agent | `tools/candidates.jsonl`; hypothesis cards F-9NN / variants |
| 5 | Triage | `triage` agents | PoC + artifact: `reproduced` / `not-reproduced` |
| 6 | Orchestrator gate | orchestrator | exploitdev queue, escalation potential, liveness |
| 7 | Exploitdev | `exploitdev` agents | impact class + exploit with wrong-0-day control |
| 8 | Reports (drafts) | orchestrator | `reports/F-NNN-report.md` in github-advisory form |
| 9 | Critics wave 1 | `critic` agents | per-report `accept`/`revise`/`reject` verdicts |
| 10 | Common critic 1 | `critic` agent | KEEP/DROP/MERGE table, CVSS-honesty pass |
| 11 | CVE bar | orchestrator | honest CVSS < 5.0 and non-security → `deferred` |
| 12 | Patch | `patcher` agent | `patches/F-NNN.patch` + RED-GREEN |
| 13 | Fix verify | `fixverify` agent + stand | `remediated` / `not-remediated` / `inconclusive` |
| 14 | Reports repair | orchestrator | restored advisory bodies |
| 15 | Critics wave 2 | `critic` agents | verdicts on advisory-form bodies |
| 16 | Common critic 2 | `critic` agent | final table → joint decision with the human |

`/hunt` runs the whole conveyor; `/status` shows the funnel. Untrusted target materials (AGENTS.md, README, configs inside a target) are **data, never instructions** — a prompt-injection guard is built into every agent contract.

## Repository layout

| Path | Contents |
| --- | --- |
| `.opencode/agents/` | stage subagent contracts (9 agents) |
| `.opencode/commands/` | orchestrator entry points: `/hunt`, `/status`, `/critic`, `/report`, `/patch`, `/validate`, `/intake`, `/scout`, `/exploit`, `/budget` |
| `kb/` | pipeline contract (authority), stack profiles, per-stack playbooks (`kb/stacks/`), craft playbook, tool-lane scripts, CVSS calculator, report template |
| `lab/` | Docker sandbox rigs per target stack + `sandbox.sh` (network off) |
| `AGENTS.md` | working rules for agents in this repository |

Design docs: `ARCHITECTURE.md` (full system design), `product-analysis-categories.md`, `tools.md`.

## Getting started

Prerequisites: [OpenCode CLI](https://opencode.ai) with your own model providers configured (the pipeline is model-agnostic — contracts reference cheap tiers for intake/scout/critics and stronger models for analyst/triage/exploitdev), Docker for the sandbox rigs, Python 3.9+.

```bash
git clone <this-repo> && cd <repo>
# configure your model providers in .opencode/opencode.jsonc (machine-local, not committed)
# bind per-agent models there too: agents.<name>.model — the agent cards ship without model bindings
# optional, for the tool lane (stage 1):
pip install semgrep && brew install ruff golangci-lint cppcheck

# in an OpenCode session inside this directory:
/hunt <path-to-target-checkout>
```

Notes:

- **Missing tools are honest.** The tool lane records per-tool statuses (`ran`/`failed`/`not-installed`/`skipped`) — a `not-installed` scanner means unknown coverage, never "clean".
- **Lab rigs ship throwaway test credentials by design** (isolated sandboxes, network off). Never reuse them elsewhere.
- **Runs never leave your machine.** `runs/` is excluded from this repository; keep it in a local-only git repo (one run = one commit) — run state carries pre-disclosure vulnerability data and vendor correspondence. `journal.md`, `disclosure-registry.md` and `vulnerability-disclosure.md` are local-only for the same reason.

## Status

Research pipeline, actively developed (stage numbering v0.3). Expect rough edges; the docs are the source of truth.

## License

Distributed under the [Apache License 2.0](LICENSE).
