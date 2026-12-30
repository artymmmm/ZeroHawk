# Disclosure report template (v2.2, 2026-12-30)

v2.2: Scoring default flips to CVSS 4.0 (user decision); 3.1 only when the
vendor's policy or thread requires it. Thresholds stay numeric (bar >=6.0)
on the body's convention; existing lanes keep their recorded convention.

v2.1: Severity section = vector + `scripts/cvss_calc.py`-computed base (hand-math
breakdowns dropped per user decision; verify with `--verify` before send).
The vector is CVSS 4.0 by default; 3.1 only when the vendor's own scoring or
policy requires it; the tool auto-detects the prefix (for 4.0 it prints base
+ severity). When the vendor has a v4 PR convention, follow it (e.g. GLPI:
unauth PR:N, simplified interface/Self-Service PR:L, standard interface PR:H).

Replaces the earlier envelope+card layout. The unit of disclosure is one GitHub
private security advisory per finding (GitHub is a CNA: the maintainer publishes the
advisory and GitHub assigns the CVE). Reference structure: `runs/pypdf-*/disclosure/`.

## 1. Structure = the advisory form, 1:1

The authoritative field list is the vendor's "Report a vulnerability" form. GitHub
(private advisory) form fields (paste-order):
- Title (required)
- Summary (short: impact + severity as clear as possible)
- Details (all details; pointing to the incriminated source code is helpful)
- Proof of concept (complete instructions, incl. specific configuration details)
- Impact (what kind of vulnerability, who is impacted)
- Affected products: Ecosystem / Package name / Affected versions / Patched versions
- Severity: severity select + Vector string + calculator
- Weaknesses: CWE
- "I used AI assistance to find or write up this report" checkbox

Body heading map:

```
# GitHub private vulnerability report: <product> — <one-line issue>
## Title             -> Title
## Summary           -> Summary  (impact + severity in plain words, one paragraph)
## Details           -> Details
     root-cause prose opens the section directly (no "### Root cause" heading)
     **Version and fix status.** / **Execution conditions.** / **Related records.**
       survive only as bold leads, not subheadings
     (an inline suggested fix may go in Details if the reporter includes one;
      it is NOT a required form field and there is no mandatory fix/patch section)
## Proof of concept  -> Proof of concept
     environment, seeded actors, numbered requests with observed outcomes;
     verification-replay results close the section as observed stand results
## Impact            -> Impact
## Affected products -> Ecosystem / Package name / Affected versions / Patched versions
## Severity (suggestion, subject to your calculator) -> Severity select + Vector string + computed base score
## Weaknesses        -> CWE selector
## AI assistance     -> the form's "I used AI assistance" checkbox
```

Each fact appears exactly once. Every score is stated as the vector plus the base
score computed by `scripts/cvss_calc.py` (spec-correct, round up to one decimal): no
hand-multiplied breakdowns in the body; the maintainer re-derives with their own
calculator if they wish. Vector prefix follows the contract default `CVSS:4.0/...`
or `CVSS:3.1/...` when the vendor requires it (the tool auto-detects; for v4 use
the vendor's PR convention from the run kb.md when one exists). The AI-assistance disclosure block stays verbatim in every report.

## 2. Attachments: none by default

Default assumption: **files cannot be attached**. The body must be self-contained:
payloads, request/response outcomes, and the patch diff go inline in the text. Never
write "see the attached file" unless the human explicitly opted into attachments for
that run.

When the human opts in: every artifact name cited in the body must exist in
`evidence/` under the run, attachment names = evidence filenames minus the `F-NNN-`
prefix, manifests open with "**Attached with this advisory:**", and directories are
flattened or zipped before upload.

## 3. Size escalation

Patch or PoC driver over ~10 KB / ~300 lines, or touching more than 5 files: stop and
tell the human before writing the body. A large patch ships as a separate commit to a
private branch (`security/<topic>`) in the maintainer-created private fork, which
only exists after they accept the report and send the invite; until then the advisory
text is the only channel. The body says the full patch is available and names the
branch. Never paste a partial fix for a multi-file patch.

## 4. Voice

Write like a person: plain sentences, varied rhythm, occasional first person
("I reproduced this on the pinned stand"). Do not open most sentences with "I";
prefer the system or the observation as the subject. No marketing cadence, no hedge
stacks, no bullet fragmentation where prose reads better.

## 5. Style bans (vendor-facing prose)

- No "it's not X, it's Y" contrast rhetoric. State what is. A substantive honesty
  note ("the stopgap, not an upstream fix") says the fact once, plainly.
- No meta-claims: "not claimed", "out of scope", "not scored", "recorded, not
  claimed", "merged, not scored up", "honestly scored as". If we don't claim it,
  the reader won't invent it. Facts about what was tested and observed stay:
  controls returning 404, formats not exercised, a lane that only authenticates
  statically; all stated as observations, once, where the reader needs them.
- No pipeline jargon: card, sidecar, pass, stage, RED/GREEN, green line, scoreboard
  idioms, fixverify/patcher/analyst role names. Real artifact filenames are fine
  when attachments are opted in (§2).
- No bold emphasis (`**...**`) anywhere in the body (2026-12-19 rule): headings carry
  the structure, tables and prose stay plain. Outcomes in evidence tables state the
  plain value (404, 200) and the explanation in the same cell.
- No em-dash asides ("X — aside — Y"): use parentheses for short asides and a
  separate sentence (or a colon) for cause/result. Do not use " — " as a
  separator inside prose or table cells; split the sentence instead.
- No unicode arrows (→, ⇒): write "->" in plain ASCII.
- `scripts/lint_report.py` enforces the style rules above.
  `scripts/lint_report.py` enforces both.
- No hunt-stage jargon either (2026-12-19 rule, after "Legs"/"leg 1..5" leaked into
  three shipped drafts): leg/legs/Per-leg, falsifier/falsification record, drain(ed),
  triage, wave, gate, verdict vocabulary (reproduced / not-reproduced / PROVEN /
  KILLED / candidate), attacker-label tokens (attacker_guest, attacker_account).
  Write the standard words instead: leg -> step / request pair / test; falsifier ->
  counter-test / negative control; verdict -> observed result; attacker_guest ->
  "an unauthenticated guest"; triage -> verification. Sanctioned by this template
  and exempt: stand, pinned, seeded (§1, §4 use them). Proper nouns from the
  executed run (seeded page names such as `F302.LegB`) stay verbatim: they are
  identifiers the transcripts reference, not vocabulary. `scripts/lint_report.py`
  enforces the list.
- Fences (diffs, payloads) are verbatim; prose hygiene never edits inside a fence.

## 6. Honesty invariants (unchanged from v1)

1. One advisory per distinct root/class; do not merge classes into a batch.
2. CVSS is a draft: present the vector with the `scripts/cvss_calc.py`-computed base as a
   suggestion; the maintainer owns the final vector. Verify before sending:
   `python3 scripts/cvss_calc.py "<vector>" --verify <score in body>` must PASS.
3. Dedup honesty: name related/prior records explicitly.
4. Vendor-facing text is EN regardless of the pipeline language policy.
5. Embargo window comes from the target's security policy (a project wiki may set:
   72h response, patch-first, PoC-in-advisory, credit, release + 60 days).
6. Do not attach multi-GB binaries; attach or inline generators/transcripts.

## 7. Cover note (optional, for email/wiki-based targets)

```
To: <maintainer> (security contact / private report)
Subject: Security report: <product> <pinned version> — <N> issue(s)

<product> at <pinned commit/version> has <N> confirmed issue(s): <one line each>.
Full details, PoC and a stopgap patch are in the attached private advisory
(<GHSA draft link> or inline below). Happy to coordinate: <contact>.
```

## 8. Post-write gate

After writing a report, before it goes out:

1. `python3 scripts/lint_report.py <report.md>`: must report 0 violations.
2. Run the unslop skill scanners on the text:
   `python3 .opencode/skills/unslop/scripts/banned_phrase_scan.py < report.md`
   `python3 .opencode/skills/unslop/scripts/structure_scan.py < report.md`;
   both must be clean.
3. External duplicate check (mandatory, 2026-12-19 rule after F-101 shipped as a
   draft duplicating CVE-2026-61689): web-search the product + surface class against
   CVE/NVD/GHSA/advisory databases (e.g. "xwiki <endpoint or component> CVE",
   the CWE id, the action names). The critic records: nearest prior records, why
   this is not one of them (different class/resource/fixed range); or, if it is
   one of them, the report does not go out and the finding is marked duplicate.
   Do not rely on the run kb for this: its sweep sources may lack the advisory
   databases, and stealth-hardened fixes carry no security marker in the commit
   message (XWIKI-24061 shipped as "Allow configuring the allowed query types").
