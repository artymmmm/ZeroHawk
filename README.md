# ZeroHawk

An agentic, LLM-first, attacker-first zero-day hunting pipeline: an [OpenCode](https://opencode.ai) orchestrator drives stage subagents over untrusted open-source targets — from target intake through static audit, sandbox reproduction, exploitability assessment, adversarial report criticism, patching and independent fix verification — with a human making every disclosure decision.

> **Cyber-safeguard disclaimer.** This pipeline performs dual-use cybersecurity work (vulnerability discovery and exploitation). Use it only against targets you are explicitly authorized to test — your own stands, agreed staging environments, or open-source code under coordinated disclosure. Nothing is ever sent to a vendor, CNA, or the public automatically; the human operator decides and acts.

Inspired by OpenAI's *"A thousand fewer paths to root"* conveyor and [Capital One VulnHunter](https://github.com/capitalone/VulnHunter).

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
| `.opencode/commands/` | orchestrator entry points: `/hunt`, `/status`, `/critic`, `/report`, `/patch`, `/validate`, `/intake`, `/scout`, `/exploit` |
| `kb/` | pipeline contract (authority), stack profiles, per-stack playbooks (`kb/stacks/`), craft playbook, product classification, tool-lane scripts, CVSS calculator, report template |
| `lab/` | Docker sandbox rigs per target stack + `sandbox.sh` (network off) |
| `AGENTS.md` | working rules for agents in this repository |

Design docs: `ARCHITECTURE.md` (full system design).

## Getting started

Prerequisites: [OpenCode CLI](https://opencode.ai) with your own model providers configured (the pipeline is model-agnostic — contracts reference cheap tiers for intake/scout/critics and stronger models for analyst/triage/exploitdev), Docker for the sandbox rigs, Python 3.9+.

```bash
git clone https://github.com/artymmmm/ZeroHawk.git && cd ZeroHawk
# configure your model providers in .opencode/opencode.jsonc (machine-local, not committed)
# bind per-agent models there too: agents.<name>.model — the agent cards ship without model bindings
# optional, for the tool lane (stage 1):
bash kb/bootstrap_tools.sh   # installs all 8 lane tools on this host; --check previews
# container alternative (nothing lands on the host): lab/Dockerfile.static + lab/run_lane.sh

# in an OpenCode session inside this directory:
/hunt <path-to-target-checkout>
```

## License

Distributed under the [Apache License 2.0](LICENSE).
