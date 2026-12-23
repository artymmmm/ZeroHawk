# Verification craft by vulnerability class

Purpose: for each class — how to search (heuristics), how to reproduce (method), which artifact goes into `evidence/`, and typical false positives. Models know the definitions; this file is the confirmation practice. Triage and exploitdev must consult this file.

| Class | Search heuristic | Reproduction method | Artifact | False positives |
| --- | --- | --- | --- | --- |
| OOB read/write (CWE-125/787) | length from a file without comparison to the receiver size; index from a record field | crafted file: length field at the boundary, adjacent padding fields | ASAN trace (read/write of size N in function M) | read inside an allocated pool; a "theoretically large" counter truncated by a validator before the mem-op |
| UAF / double free (416/415) | free + repeated free on error paths; pointer outliving its owner; cleanup functions called twice | scenario with an early parser exit; closing a handle after an error | ASAN trace with the alloc/free/access triple | free(NULL); pointer zeroed right after free |
| Integer overflow → alloc/copy (190/680) | count*size in realloc/calloc; truncation on a cast to WORD/DWORD | two fields whose product overflows the type before the mem-op | crash + minimal input where the product exceeds SIZE_MAX for the target type | overflow truncated BEFORE use; values unreachable from the format |
| Race (362/367) | global state, two paths capturing the same resource; TOCTOU on a file/check | hold the resource between check and use; if needed, a stress loop in 3 threads | reproducible (even 1-of-N) crash/tsan trace | race in debug code; state unreachable by a single actor |
| Null deref (476) | error return without a check; field filled optionally | input triggering an early exit from initialization | SIGSEGV on NULL crash + input | NULL checked a layer above (wrapper) |
| Format string (134) | printf-family with data as the first argument | input containing %n/%s | crash on %n or pointer output | localized templates with no user data |
| Path traversal / zip-slip (22) | path concatenation + name from data | archive/filename with ../ in the name | file outside the target directory (ls before/after) | names sanitized before joining |
| Command/SQL/template injection (78/89/1336) | exec/query with data concatenation | classic polyglot payload from the stack checklist | output with executed payload (sleep/echo marker) | escaping higher in the stack; parameterized queries |
| Authz / IDOR (639/862) | object-by-ID without an owner check; role checked in the UI, not on the server | request someone else's ID under session B; for permission-model differential — the same exploit under the most restrictive role that still reaches the primitive | request/response pair for two roles; denied legitimate route (403) vs allowed vulnerable route (200) | identically public objects; check in middleware |
| Deserialization (502) | unserialize of types from an untrusted stream | payload with a gadget from target dependencies | RCE method or crash in the gadget | formats without code execution (JSON without typed gadgets) |
| SSRF (918) | URL from request → outbound connection | URL pointing at your listener in the isolated stand network | listener log: inbound request from the target server | URL validated by an allowlist |
| Info leak / OOB read as disclosure (200) | read past the boundary that reaches output/response | read + output of uninitialized memory | leak dump with a marker (fill memory with a marker before the call) | garbage not crossing a trust boundary |
| Alloc/decompression bomb (400) | counter from header → allocation without a limit | file with minimal size and maximal claimed volume | time/memory before and after (measured in the sandbox) | limits that exist higher in the stack |
| Crypto misuse (327/330) | nonce from counter/time; comparison via ==/memcmp | nonce prediction; timing measurement of the oracle | prediction script or timing graph | random nonces from CSPRNG |

Consumption rules:

1. Triage picks the class row from the finding card and arrives at the artifact in column 4; no artifact — `not-reproduced`.
2. Exploitdev does not invent the success criterion anew — it takes column 4 and amplifies to an impact class (`memory-corruption`/`code-execution`/`authorization`/`control-plane`/`smuggling`/`integrity`/`disclosure`/`availability`).
3. The analyst frames the candidate directly for the reproduction method: a card without "how I would reproduce this" is not created.
4. **The table is not a closed list of classes.** Meet a class outside the table — formulate the confirmation method yourself, by the same principle: heuristic → reproduction → artifact → false positives. New and non-standard classes are as welcome as the standard ones.

## Cross-cutting methods (borrowed)

Selected 2026-12-14 from capitalone/VulnHunter (Apache-2.0, free to reuse) and Google OSS-Fuzz practice. Mandatory at the matching stages.

1. **Attacker-first: forward, not backward.** Search runs from actor-reachable entry points (file format, API, argv) **forward** to dangerous operations, not from sinks backward. Sink backtracking is a supporting technique for enumeration completeness, but the trigger path in the card is always built forward from the entry. Backward taint without a reachable entry is not a candidate.
2. **Candidate falsification.** Before creating a card — an active attempt to **disprove** yourself: which assumptions may be false, which control higher in the stack cuts the path, is the value reachable from the format, is the path debug-only. A candidate is what survived falsification; the card records why falsification did NOT succeed. Drop findings resting on unverified assumptions.
3. **Capability filter.** State not "vulnerable code" but what the actor gets: primitive (OOB write of N bytes, UAF on object X) → impact (code execution? disclosure? DoS?). A primitive without a path is not a candidate; an impact without a primitive is not a candidate.
4. **RED-GREEN patch discipline.** Exploit demo → failing security test on the PoC (**RED**) → minimal patch (**GREEN**) → test green, PoC blocked, regression tests still pass. The test stays in the patch artifacts.
5. **Independent remediation verification.** The patch is verified by a separate read-only agent (`fixverify`), not the patch author: the PoC must break on the patched copy, regressions must be absent.
6. **Ground-truth calibration.** Any funnel change (new model, prompt, prompt language) is measured on a corpus of known bugs before a live run: pre-fix commit + known PoC, F-901 pattern (libxls xls_getCSS). On-duty corpus: libxls 34c7cc6, wavpack fix commits Jun–Dec 2026.
7. **Reuse of the target's OSS-Fuzz assets.** Project in oss-fuzz → harness, dictionary, seed corpus and regression set are reused in triage instead of a custom harness; **TSAN build of their harness** — a race detector that oss-fuzz lacks; harness gaps (NULL arguments to readers, uncovered modes such as .wvc) — priority analyst zones; public oss-fuzz issues — dedupe at report.

### Impact escalation pass (pipeline-wide, added 2026-12-14 after the wavpack F-202 lesson)

After a finding reproduces, the orchestrator runs an explicit escalation assessment before patching/reporting. Checklist:

1. **Wrap/overflow arithmetic downstream**: re-read everything that happens AFTER the wrap — hunt for alloc-size vs copy-size disagreement pairs (small alloc + big copy = corruption primitive).
2. **Attacker-controlled bytes**: does attacker data sit at the corruption site? Content control is what separates reportable corruption from noise.
3. **Repeatability**: can the trigger fire often enough (repeated API calls, batch flows) to build a stable primitive?
4. **Word-size divergence**: a uint32 wrap that is mere DoS on 64-bit can be a heap OOB write on 32-bit; a matrix of real 32-bit consumers multiplies impact.
5. **One-root-many-impacts**: enumerate sibling paths of the same root cause (read-path vs modify-path) — a DoS root often hides a corruption sibling (wavpack F-416/F-401 pattern: one uncapped item_count yielded both a CPU bomb and an int32 overflow).
6. **Permission-model differential**: the same exploit under the most restrictive role that still reaches the primitive; record denied legitimate route vs allowed vulnerable route. No-op if the product has no role model.
7. **Honesty rule**: exhaustion without a corruption primitive stays a DoS report. Forcing an RCE narrative onto availability bugs burns maintainer credibility for the whole report.

Outcome: findings with escalation potential go to stage 6 (exploitdev) with an impact class; pure availability findings close as-is.

### Vendor documentation & threat-acknowledgement check (report defense)

Run at card time and again before report submission — anywhere a "documented practice / admin misconfiguration / not-a-vuln" rejection is plausible (installer/upgrade endpoints, default-config classes, deployment-state preconditions):

1. **Shipped docs at the pin** (README, INSTALL*, config-dist/templates, script header comments): does the vendor's own documentation require or steer users into the vulnerable flow? Quote verbatim with file + step. Shipped docs are version-pinned with the target and beat online docs (which are often bot-gated); consult online documentation only if reachable, never as a substitute.
2. **Threat acknowledgement in the vendor's own code**: named controls, security comments, dedicated mitigations for the same threat class. A partial mitigation is the strongest report argument — the class is acknowledged, the specific legs are under-covered. State precisely which legs the control covers and which it misses.
3. **Honest pricing**: deployment-state preconditions (fresh/uninitialized windows, default credentials) go into AC, not into silence — state them, reproduce them on the stand, let AC carry the cost. Assumptions about "typical deployments" are labelled ceilings, never base score.

### Upstream struct-filler falsification

When a card claims "sink X receives raw attacker data in field F", falsify **who fills F**, not only how X consumes it. A wrapper layer between the attacker source and the sink (archive-info builders, param cleaners, ORM hydration) routinely normalizes or rejects before the sink runs. Locate the struct's producer, read it, and cite lines proving it does not sanitize. Sink-side line-cites without producer-side reading are an unverified assumption dressed as fact.

### Stateless-token gates (F-601 patch precedent)

- A gate of the shape `isset(x) && hash_equals($_COOKIE[t], $_POST[x])` accepts the empty pair: `isset()` is true for `""` and `hash_equals('','')` is true. Fixverify must test the empty-value shape, not only the absent field — the author's GREEN battery stopped at absent and missed it.
- A per-request token echoed in the same response binds nothing without server-side install state: any self-consistent pair passes — harvested from one render, or invented blind with no GET at all. State the ceiling in the patch ledger, not just in diff comments.
- Report-side consequence: when the suggested patch's binding is decorative, ship the report without the diff (fix-direction prose only) — a vendor-applied decorative gate reads as "fixed" while the primitive survives untouched.

### Reproducibility-from-text nits (F-601 wave-2 critic, archival)

- Every request the chain depends on gets its own numbered PoC step — a sesskey or login token that travels via an unshown GET breaks "validate from the text alone".
- Name crypto/format claims from the artifact, not from the docs: the DB proof prefix showed `$6$` (sha512crypt), the prose said "bcrypt" — check `left(password,6)`-style evidence fields before naming the algorithm.
- Quote the shipped install documentation verbatim with file + step (kb rule "shipped docs at the pin") — a paraphrase leaves the vendor's "proper configuration" rejection only half-preempted.
- State the writable-docroot precondition behind "any PHP web server": config.php is written INTO the web root by the web user.
