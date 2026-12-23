# Non-AI tools in the pipeline

Classic tools save subscription quota: they burn CPU, not tokens. Roles: deterministic breadth (fuzzing, static analysis), observability (sanitizers), variant scale (requests). AI agents sit on top: triage, judgment, exploit, patch.

| Stage | Tool | Role in the pipeline | Target modes |
| --- | --- | --- | --- |
| 0–1 | `ctags`, `cscope`, Doxygen, joern | code map for scout | code-first |
| 0–1 | `osv-scanner`, `trivy`, `npm audit` | known dependency bugs — quick wins before AI | all |
| 0–1 | OpenAPI/Swagger parsers | map of endpoints and roles | contract-first |
| 3 | `cppcheck`, `clang-tidy`, `clang --analyze`, Coverity, Infer | pre-pass before analyst: output is hints, not findings | code-first |
| 3 | CodeQL, Semgrep | hybrid: the agent writes the query, the engine finds all occurrences | code-first |
| 3 | Ghidra/IDA headless, decompilers | pseudocode for the agent instead of sources | binary-first |
| 3 | BinDiff, Diaphora | binary version diff → silently patched bugs | binary-first |
| 4 | ASAN/UBSAN/MSAN, Valgrind, `MALLOC_PERTURB_` | hypothesis → crash with a trace: artifact for findings | all |
| 4 | `gdb`/`lldb`, rr (record-replay), watchpoints | PoC debugging, races, flakes | all |
| 4 | AFL++/libFuzzer/honggfuzz | coverage-guided fuzzing; the harness is written by the triage agent | code-first; AFL++ QEMU/frida — binary-first |
| 4 | Target's OSS-Fuzz assets (if the project is in oss-fuzz) | ready-made harness + seed corpus + regression set instead of a custom harness; **TSAN build of their harness** — a race detector oss-fuzz lacks; zones uncovered by the harness (e.g. NULL arguments to readers) — priority for analyst; public oss-fuzz issues — dedup at report | code-first |
| 4 | boofuzz, Peach, syzkaller | protocols; kernel (syscalls) | contract-first; kernel |
| 6 | pwntools, pwndbg/GEF, ROPgadget/ropper, one_gadget | exploit routine — fewer agent steps | all |
| 9 | `git bisect`, regression tests, patch fuzzing | root cause; the patch does not break valid files | code-first |
| 7 | NVD/OSV API, CVSS calculators | dedup, vector for the report | all |

## Embedding rules

1. **Cheap pre-pass before expensive agents.** Before analyst: cppcheck/semgrep over the audit targets; if a harness exists — 30–60 min of fuzzing. Agents get tool output plus judgment on it.
2. **A tool does not create a finding.** Only what the agent verified for reachability and what passed triage in the sandbox with an artifact lands in `findings.jsonl`.
3. **Sanitizers are the bridge.** Target builds in the sandbox always carry ASAN/UBSAN; sanitizer output is the primary artifact in `evidence/`.
4. **CodeQL/Semgrep are the variant-analysis mechanism.** The patcher expresses the root-cause pattern as a query; the engine enumerates all occurrences; the agent triages the list.
5. **Binary-first is the same pipeline through decompilation:** Ghidra headless prepares pseudocode, then proceed as code-first; version diffing is a separate trigger for analyst.
