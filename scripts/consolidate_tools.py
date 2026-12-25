#!/usr/bin/env python3
"""Consolidation: merge tool-lane findings with the analyst registry. Deterministic.

This is pipeline step 4 (between analyst and triage) — see ARCHITECTURE.md §2.5.
Run by the ORCHESTRATOR after all analyst runs close, before the step-5 gate.
No subagent involved: parsing, the security-relevance screen and the cross-ref
are mechanical; only the follow-up card filing is an orchestrator decision.

Usage: python3 scripts/consolidate_tools.py <run-dir>

Reads:
  RUN_DIR/tools/*-report.*   raw reports from scripts/tool_prepass.py (step 0.5)
  RUN_DIR/findings.jsonl     analyst registry

Writes:
  RUN_DIR/tools/candidates.jsonl  security-relevant tool findings, normalized:
      {"id":"TOOL-NNN","tool","rule","file","line","message",
       "status":"new|overlap","overlap":["F-NNN",...]}

Security-relevance screen (candidate-generators only; phpstan/eslint/pmd and
non-S ruff are falsification aids and never produce candidates here):
  semgrep       every result of p/security-audit
  ruff          rule ids starting with "S" (bandit port)
  golangci-lint FromLinter gas/gosec
  cppcheck      severity=error or a known memory-safety error id
  clang-tidy    checks clang-analyzer-security* / cert-*

Follow-up (orchestrator, not this script): "new" rows worth a forward leg get
hypothesis cards F-9NN (origin "tool", independence "unknown", screen note
"no-forward-leg-yet" — they never lead the queue, contract §5 rule 2);
"overlap" rows are appended to the existing cards as variants with origin.
"""

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

CPPCHECK_SECURITY_IDS = {
    "arrayIndexOutOfBounds", "bufferAccessOutOfBounds", "doubleFree", "deallocuse",
    "memleak", "memleakOnRealloc", "outOfBounds", "uninitvar", "uninitStruct",
    "returnDanglingLifetime", "invalidFunctionArg", "negativeIndex",
}


def load_findings(run_dir):
    registry = []
    reg_file = run_dir / "findings.jsonl"
    if reg_file.exists():
        for line in reg_file.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                registry.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return registry


def overlaps_file(candidate_file, registry):
    """Findings whose location.component points at the same file (suffix match)."""
    if not candidate_file:
        return []
    hits = []
    for row in registry:
        component = (row.get("location") or {}).get("component", "")
        if component and (candidate_file.endswith(component) or component.endswith(candidate_file)):
            hits.append(row.get("id", "?"))
    return hits


# --- per-tool parsers: yield dicts {tool, rule, file, line, message} -------------

def parse_ruff(path):
    try:
        rows = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return
    for r in rows or []:
        code = r.get("code", "")
        if code.startswith("S"):  # bandit port = security rules
            yield {"tool": "ruff", "rule": code,
                   "file": r.get("filename", ""), "line": (r.get("location") or {}).get("row", 0),
                   "message": r.get("message", "")}


def parse_semgrep(path):
    try:
        data = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return
    for r in data.get("results", []) or []:
        yield {"tool": "semgrep", "rule": r.get("check_id", ""),
               "file": r.get("path", ""), "line": (r.get("start") or {}).get("line", 0),
               "message": (r.get("extra") or {}).get("message", "")}


def parse_golangci(path):
    try:
        data = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return
    for r in data.get("Issues", []) or []:
        linter = (r.get("FromLinter") or "").lower()
        if linter in ("gas", "gosec"):
            pos = r.get("Pos") or {}
            yield {"tool": "golangci-lint", "rule": linter,
                   "file": pos.get("Filename", ""), "line": pos.get("Line", 0),
                   "message": r.get("Text", "")}


def parse_cppcheck(path):
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError):
        return
    for err in root.iter("error"):
        err_id = err.get("id", "")
        if err.get("severity") == "error" or err_id in CPPCHECK_SECURITY_IDS:
            loc = err.find("location")
            yield {"tool": "cppcheck", "rule": err_id,
                   "file": loc.get("file", "") if loc is not None else "",
                   "line": int(loc.get("line", 0) or 0) if loc is not None else 0,
                   "message": err.get("msg", "")}


CLANG_TIDY_RE = re.compile(r"^(.+?):(\d+):\d+: warning: (.+?) \[([^\]]+)\]\s*$")


def parse_clang_tidy(path):
    for line in path.read_text().splitlines():
        m = CLANG_TIDY_RE.match(line.strip())
        if not m:
            continue
        check = m.group(4)
        if check.startswith("clang-analyzer-security") or check.startswith("cert-"):
            yield {"tool": "clang-tidy", "rule": check,
                   "file": m.group(1), "line": int(m.group(2)), "message": m.group(3)}


PARSERS = {
    "ruff-report.json": parse_ruff,
    "semgrep-report.json": parse_semgrep,
    "golangci-lint-report.json": parse_golangci,
    "cppcheck-report.xml": parse_cppcheck,
    "clang-tidy-report.txt": parse_clang_tidy,
}


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(1)
    run_dir = Path(sys.argv[1]).resolve()
    tools_dir = run_dir / "tools"
    if not tools_dir.is_dir():
        print("no tools/ directory — run scripts/tool_prepass.py first (step 0.5)")
        sys.exit(1)

    registry = load_findings(run_dir)
    rows, noise = [], {}
    for fname, parser in PARSERS.items():
        report = tools_dir / fname
        if not report.exists():
            continue
        count = 0
        for row in parser(report):
            count += 1
            hits = overlaps_file(row["file"], registry)
            rows.append({
                "id": f"TOOL-{len(rows) + 1:03d}",
                "tool": row["tool"], "rule": row["rule"],
                "file": row["file"], "line": row["line"], "message": row["message"][:300],
                "status": "overlap" if hits else "new",
                "overlap": hits,
            })
        if count == 0:
            noise[fname] = True

    out = tools_dir / "candidates.jsonl"
    with out.open("w") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    new = sum(1 for r in rows if r["status"] == "new")
    print(f"security-relevant tool candidates: {len(rows)} (new: {new}, overlap: {len(rows) - new})")
    print(f"written: {out}")
    if new:
        print("follow-up: file hypothesis cards F-9NN for credible 'new' rows "
              "(origin tool, independence unknown, screen note no-forward-leg-yet); "
              "append 'overlap' rows to the existing cards as variants.")


if __name__ == "__main__":
    main()
