#!/usr/bin/env python3
"""Lint vendor-facing advisory bodies for banned report language (kb/report-template.md v2, section 5).

Usage: python3 scripts/lint_report.py runs/<run>/reports/F-*-report.md
Exit code 1 if any violation. Fences (diff/payload blocks) are stripped before scanning.
"""
import re
import sys

# Meta-claims and scoreboard/verdict jargon (kb/report-template.md v2 section 5)
BANNED = [
    (r"cla?ims?|claimed|claiming|disclaim", "claim-language (state the fact instead)"),
    (r"not claimed|out of scope|left out of scope|not scored|not part of the report claim",
     "meta-claim disclaimer"),
    (r"merged, not scored|harness-asserted|green line|red line|stand-proven|0x500",
     "scoreboard/verdict jargon"),
    (r"remediated-partial|proven-live-at-pin|recorded on the card|the honest no-bound claim",
     "pipeline jargon"),
    (r"archived in the advisory materials|attached with this advisory",
     "attachment promise (default is no attachments)"),
    (r"\bfixverify\b|\bsidecar\b|\bpass-\d\b|\bstage-\d\b|\bRED\b|\bGREEN\b",
     "pipeline role/stage/verdict name"),
    # Hunt-stage jargon (kb/report-template.md v2.1 section 5, 2026-12-19 rule):
    # internal verification vocabulary must not leak into vendor-facing prose.
    # Standard words: leg -> step / request pair; falsifier -> negative control;
    # triage -> verification; reproduced/not-reproduced -> observed result.
    (r"\blegs?\b|\bper-leg\b|\bLEG\b", "hunt jargon: leg (write step / request pair)"),
    (r"\bfalsifi(?:er|ed|cation)\b", "hunt jargon: falsifier (write counter-test / negative control)"),
    (r"\btriage\b|\bdrain(?:ed|ing)?\b|\bwave\b", "hunt jargon: pipeline stage word"),
    (r"\breproduced\b|\bnot-reproduced\b|\bPROVEN\b|\bKILLED\b", "hunt verdict vocabulary (state the observed result instead)"),
    (r"\battacker_(?:guest|account|view|comment|edit|script|socialeng)\b", "hunt actor label (write e.g. 'an unauthenticated guest')"),
    # Bold emphasis and em-dash asides (kb/report-template.md v2.1 section 5, 2026-12-19 rule)
    (r"\*\*[^*\n]+\*\*", "bold emphasis (headings carry the structure; body stays plain)"),
    (r"—|–", "em-dash (parentheses for short asides, or split the sentence)"),
    (r"→|⇒", "unicode arrow (write ->)"),
]

# Evidence-file citations; payloads named inside reproduction steps stay legal.
FILE_TOKEN = r"[A-Za-z0-9_-]+\.(?:txt|json|sh|log|md|html|xls|xlsx|bin)\b"
WHITELIST = {
    "f601shared.bin",   # payload name used in reproduction steps
    "f601cap.bin",      # on-disk chunk path named in a step
    "security.md",      # the vendor's own repository file (supported-lines pointer)
}


def strip_fences(text: str) -> str:
    return re.sub(r"```[\s\S]*?```", "", text)


def main(paths):
    violations = 0
    for p in paths:
        text = strip_fences(open(p, encoding="utf-8").read())
        lines = text.split("\n")
        for i, line in enumerate(lines, 1):
            for pat, why in BANNED:
                for m in re.finditer(pat, line, re.I):
                    print(f"{p}:{i}: [{why}] ...{line[max(0, m.start()-60):m.end()+60].strip()}...")
                    violations += 1
            for m in re.finditer(FILE_TOKEN, line):
                if m.group(0).lower() not in WHITELIST:
                    print(f"{p}:{i}: [file citation] ...{line[max(0, m.start()-60):m.end()+60].strip()}...")
                    violations += 1
    print(f"\n{violations} violation(s) across {len(paths)} file(s)")
    return 1 if violations else 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1:]))
