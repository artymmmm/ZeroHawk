# C/C++ stack playbook — stage-by-stage instructions

Operational instructions for hunting C/C++ targets: file-format parsers and
codecs, compression/archive libraries, network protocol daemons, text-format
libraries (JSON/XML/YAML/TOML/CSV), and binary formats (fonts, media
containers). The quick checklist lives in `kb/stack-profiles.md` § C/C++;
this playbook is the deep version: screening, entry-point maps, sink greps,
falsification patterns, sanitizer/fuzzing sandbox contracts. Intake copies
BOTH the stack-profiles checklist and this playbook into `runs/<run>/kb.md`.

This is the stack where the pipeline's core discipline was forged: corruption
evidence with attacker bytes at the site, wrong-0-day controls, and the
impact escalation pass (`kb/craft.md`).

## 0. Target shapes and screening

Four shapes, ranked by expected yield for CVSS 3.1 >= 8.0:

1. **File-format parser / codec library** (image, media container, archive,
   document, font formats) — highest yield: attacker-controlled
   lengths/offsets/counters hit memory directly, and a hostile file is the
   whole threat model.
2. **Network protocol daemon / message parser** — pre-auth parse surface;
   reassembly and fragment paths are where bounds go missing.
3. **Text-format library** (JSON/XML/YAML/TOML/CSV/INI) — entity expansion,
   deep nesting, numeric-field-as-size, UTF handling.
4. **Compression/decompression** — bombs, stream re-sync after corruption,
   name handling on extraction.

Screening rules (before spending a run):

- **Bug bounty check**: SECURITY.md pointing to HackerOne/Bugcrowd/huntr →
  skip (findings belong to the BB program).
- **Bot saturation check**: oss-fuzz presence is NOT a skip signal here
  (unlike script stacks) — it is asset reuse (§5). Note which harnesses
  exist and read their coverage gaps; `.github/workflows/` with
  codeql/semgrep → demote (generic patterns get picked fast).
- **Pressing metrics**: commits/6mo, security-ish commit fraction (grep
  `overflow|oob|uaf|use-after-free|double-free|heap|buffer|integer|truncat|cast|sanitiz|fuzz|crash|segfault|vuln|hardening`),
  same-day freshness, release cadence.
- **History**: `scripts/fetch-history.py <product>` + OSV; parser CVE density in
  the target's class (same format family) is the best predictor; check KEV.
- **Build reality**: does the project document a sanitizer or fuzzing build?
  If yes, triage reuses it; if no, the harness is written by triage (§5).

## 1. Pinning and "fixed at pin"

Pin by **release tag** (the artifact users actually run is the distro/vendor
build of a tag), and record in `target.json`: `version_pinned`, the exact
configure/cmake/meson line used, CC/CFLAGS, and the commit sha of the tag.
Known-fixed verification is by **commit ancestry**: is the fix commit an
ancestor of the pin? A fix merged to master only (not in any release) means
the released pin is live. Do NOT re-find what the pinned NEWS/ChangeLog
already fixes; hunt the same class in neighboring modules and the
read-path vs modify-path siblings.

## 2. Entry-point → class map

| entry point | where to hunt |
|---|---|
| CLI/library parses an untrusted file | parser loop → bounds, integer arithmetic, lifetime sinks (§3) |
| decompress / extract path | decompression bombs, path traversal on extraction names, stream re-sync |
| network message parser | length-prefix trust, fragment reassembly, header-count loops |
| codec init from container metadata | fields trusted as sizes/counts/rates without bounds |
| config parse | numeric fields used as allocation sizes, logging with non-literal format |
| plugin/codec loader | dlopen paths, unchecked version/ABI assumptions |

## 3. Sink idioms and greps (the bot-blind layer)

Pre-pass greps over the tree (a grep hit is a candidate, not a finding —
confirm by reading the data path from the entry point):

- Copy families: `memcpy|memmove|strcpy|strncpy|strcat|sprintf|vsprintf|gets|alloca`
- Allocation from input: `malloc\(|calloc\(|realloc\(|alloca` where the size
  derives from a read field; size arithmetic `count \*|len \*|size \*|\+ 1`
- Indexing by input: buffer indexing by a parsed `[idx]|[off]|[pos]|[num]`
  in parser loops (manual review of the bounds check ABOVE the use)
- Integer handling: mixed signed/unsigned comparisons; casts
  `(int)|(unsigned)|(size_t)` applied to parsed sizes; `short|uint16` size
  fields widened late
- Lifetime: `free\(` uses far from allocation; `realloc\(` result written
  back over the original pointer; error-path frees followed by use
- Format strings: `printf\(|syslog\(|err\(|errx\(` with a non-literal first
  or format argument
- TOCTOU: `stat\(` followed by `open\(|fopen\(` on the same path

C-specific semantics that scanners miss (verify by reading, on the pinned
build):

- `count * element_size` wraps silently in 32-bit arithmetic; the same code
  is safe when the size travels through 64-bit `size_t`. The 32-bit build is
  the artifact for such claims (word-size divergence, `kb/craft.md`).
- `strncpy` does not NUL-terminate; `snprintf` truncation can change
  re-parse semantics.
- A signed length accepted by one check and used as an unsigned size by
  another — one comparison away from a negative-size allocation.
- `realloc(p, 0)` frees and returns NULL: the "error" path is a UAF.
- `atoi`/`atol` on attacker numbers: overflow is UB, silent wrap otherwise.
- Structure padding/alignment shifts offset math between builds — verify
  offsets on the pinned build, not the analyst's machine.

## 4. Falsification patterns (typical non-findings — check before filing)

- `#ifdef DEBUG` / test-only / example-only code paths absent from release
  builds (verify against the recorded configure line, not the repo default).
- The sink is reachable only from a fuzz harness, not from any real entry
  point.
- A size check exists upstream but on a DIFFERENT variable than the one used
  downstream — read the actual data path; conversely, a check that looks
  wrong may guard a copy that is separately bounded.
- Allocation failure assumed unreachable — only valid if the size is
  attacker-independent.
- Stack-exhaustion DoS on 64-bit with no realistic 32-bit consumer —
  availability at best; check the escalation pass before calling it.
- The parser rejects the malformed case earlier than the sink (order of
  checks — read the real order, not the function order).
- Crashes reproducible only under sanitizer flags users never enable.

## 5. Sandbox and artifact contracts per class

Sandbox: build from the pinned tag with the project's own build system
(autotools/cmake/meson). Default build: ASAN+UBSAN, `-O1 -g
-fno-omit-frame-pointer`; MSAN for uninitialized-read claims; TSAN for race
claims; a 32-bit build when the word-size divergence matters. Note:
`gcc:latest` lacks autoconf-archive/gettext — autotools targets build in
`cvehunt-toolbox` (`lab/Dockerfile`). Run PoCs as `nobody`; network stays
`CVE_SANDBOX_NET=none` unless the target is a network daemon (then a
loopback listener proves server-side reach).

| class | artifact standard |
|---|---|
| stack corruption | ASAN stack-frame report + attacker bytes present at the corruption site + the exact input file |
| heap OOB / UAF / double-free | ASAN report with the alloc / free (or out-of-bounds) / use stack trio |
| integer overflow → alloc bomb | input file + measured allocation or RSS ceiling at a small input |
| uninit read / infoleak | MSAN trace + uninitialized bytes visible in output |
| format string | output artifact showing the effect (`%n` crash, leaked pointers) |
| race | TSAN report with both stacks + repeatability (N of M runs hit it) |
| availability (CPU bomb) | timing table: input size × wall time, asymptotic behavior |
| protocol parser | replay script + server log showing the parse path taken |

Fuzzing contract: triage writes the harness when the project has none
(coverage-guided, AFL++ or libFuzzer); a project in oss-fuzz lends its
harness, dictionary, seed corpus and regression set — reuse them, plus a
TSAN build of their harness. Their public issues are dedupe material at
report time; their uncovered input modes are priority analyst zones. A fuzz
crash follows the same rule as everything else: an artifact decides, not the
crash count — reproduce on the pinned build with a deterministic input.

## 6. Stage deltas vs script-stack runs

- **Intake**: pin = release tag + recorded build line; history by CVE class
  density in the format family; copy stack-profiles § C/C++ + this playbook
  into kb.md.
- **Scout**: slices by parser/codec module and entry point; LoC band
  unchanged.
- **Analyst**: sink greps (§3) + the falsification list is mandatory per
  card; every corruption candidate gets the impact escalation pass
  (`kb/craft.md`): wrap arithmetic downstream, attacker bytes at the site,
  32/64-bit divergence, sibling paths.
- **Triage**: sanitizer build is the norm, not the exception; harness-first
  for parsers; inputs mutate by structure (header fields, size fields), not
  by random bytes.
- **Exploitdev**: corruption claims close with byte verification (attacker
  bytes at the corruption site); availability claims need the asymptotic
  timing evidence; word-size divergence is decided by real 32-bit consumers,
  not by the analyst's build.
- **Patcher**: minimal bounds/arith fix in the project's own style; the
  regression test (RED-GREEN) goes into the patch artifacts; check the fix
  closes both read-path and modify-path siblings.
- **Report**: private advisory through the project's documented channel
  (GitHub Security Advisory, GitLab, or a distro security list where the
  project routes through one); CNA: GitHub CNA typical, some ecosystems
  reserve their own CVEs; affected versions = release lines (upstream often
  backports fixes to several).
- **Fixverify**: the PoC must die on the patched build; verify the patch
  also closes the sibling paths, not just the reported trigger.
