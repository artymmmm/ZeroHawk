#!/usr/bin/env python3
"""Render the CWE class map (kb/cwe-matrix.yaml) into a kb.md section.

Intake runs this after stack detection and appends the output to
RUN_DIR/kb.md:

    python3 scripts/render_cwe_matrix.py \
        --categories web-app,lang-php,crypto-user \
        --known CWE-89,CWE-502 >> RUN_DIR/kb.md

The rendered section is the mandatory-reporting baseline (found / excluded
per row), NOT the search boundary; see kb/stack-profiles.md. "Known" classes
(from the target's CVE history / known-reports section) render as "neighbor"
priority: hunt variants next to closed fixes. Classes absent from history
render as "fresh": no recorded coverage at this pin.

Parsing: full YAML via PyYAML when installed; otherwise a constrained-subset
parser (2-level maps, single-line quoted scalars, "- id: / note:" list
items) keeps the script dependency-free.

Exit codes: 0 ok, 2 usage, 3 unknown category, 4 matrix file problem.
"""

import argparse
import sys
from pathlib import Path

DEFAULT_MATRIX = Path(__file__).resolve().parent.parent / "kb" / "cwe-matrix.yaml"


def _unquote(v):
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    return v


def _strip_comment(line):
    """Remove a trailing comment; our subset never puts # inside values."""
    out, in_q = [], None
    for ch in line:
        if in_q:
            out.append(ch)
            if ch == in_q:
                in_q = None
        elif ch in ("'", '"'):
            in_q = ch
            out.append(ch)
        elif ch == "#":
            break
        else:
            out.append(ch)
    return "".join(out).rstrip()


def _parse_subset(text):
    """Parser for the constrained YAML subset the matrix is written in."""
    root = {}
    cat = None      # current category dict
    entry = None    # current cwe list entry
    section = None  # top-level key currently being filled
    for raw in text.splitlines():
        line = _strip_comment(raw)
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        content = line.strip()
        if indent == 0:
            entry = cat = None
            key, _, val = content.partition(":")
            section = key.strip()
            root[section] = _unquote(val) if val.strip() else {}
            continue
        if section == "meta" and indent >= 2:
            k, _, v = content.partition(":")
            root["meta"][k.strip()] = _unquote(v)
            continue
        if section == "categories" and content.startswith("- id:"):
            entry = {"id": _unquote(content[len("- id:"):])}
            cat.setdefault("cwe", []).append(entry)
            continue
        if entry is not None and content.startswith("note:"):
            entry["note"] = _unquote(content[len("note:"):])
            continue
        if indent == 2:
            entry = None
            key, _, val = content.partition(":")
            cat = root["categories"][key.strip()] = _unquote(val) if val.strip() else {}
            continue
        if indent >= 4 and isinstance(cat, dict):
            k, _, v = content.partition(":")
            key = k.strip()
            if key == "cwe" and not v.strip():
                cat[key] = []  # list container for "- id:" items
            else:
                cat[key] = _unquote(v) if v.strip() else {}
            continue
        raise ValueError(f"cannot parse line: {raw!r}")
    return root


def load_matrix(path):
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        print(f"4 matrix file unreadable: {e}", file=sys.stderr)
        sys.exit(4)
    try:
        import yaml  # noqa: PLW1510 - optional dependency
        data = yaml.safe_load(text)
    except ImportError:
        try:
            data = _parse_subset(text)
        except ValueError as e:
            print(f"4 matrix parse error (subset parser): {e}", file=sys.stderr)
            sys.exit(4)
    if not isinstance(data, dict) or "categories" not in data:
        print("4 matrix has no 'categories' section", file=sys.stderr)
        sys.exit(4)
    return data


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--categories", required=True,
                    help="comma-separated category keys from the matrix")
    ap.add_argument("--known", default="",
                    help="comma-separated CWE ids known for this target "
                         "(CVE history, known-reports section)")
    ap.add_argument("--matrix", type=Path, default=DEFAULT_MATRIX,
                    help="path to cwe-matrix.yaml (default: kb/cwe-matrix.yaml)")
    ap.add_argument("--detected", default="",
                    help="free-text stack detection note from intake, quoted into the header")
    args = ap.parse_args()

    matrix = load_matrix(args.matrix)
    cats_db = matrix["categories"]

    cats = [c.strip() for c in args.categories.split(",") if c.strip()]
    if not cats:
        print("2 no categories given", file=sys.stderr)
        sys.exit(2)
    unknown = [c for c in cats if c not in cats_db]
    if unknown:
        print(f"3 unknown categories: {', '.join(unknown)}\n"
              f"valid: {', '.join(sorted(cats_db))}", file=sys.stderr)
        sys.exit(3)

    known = []
    for k in args.known.replace(",", " ").split():
        k = k.strip().upper()
        if k and k not in known:
            known.append(k)

    known_set = set(known)
    rows = []          # (priority, cat_key, cwe_id, note, label)
    seen_ids = set()
    for c in cats:
        db = cats_db[c]
        for w in db.get("cwe", []):
            wid = w["id"]
            if wid in seen_ids:
                continue
            seen_ids.add(wid)
            prio = "neighbor" if wid in known_set else "fresh"
            rows.append((0 if prio == "fresh" else 1, prio, c, wid, w.get("note", ""), db.get("label", c)))

    known_outside = [k for k in known if k not in seen_ids]

    lines = []
    lines.append("## CWE class map (mechanical render from kb/cwe-matrix.yaml)")
    det = f"; detection note: {args.detected.strip()}" if args.detected.strip() else ""
    lines.append("")
    lines.append(f"Categories for this target: `{', '.join(cats)}`{det}.")
    lines.append(f"Known classes at this pin (history / known reports): {', '.join(known) if known else 'none recorded'}.")
    lines.append("")
    lines.append("Read order: `fresh` rows first (no recorded coverage at this pin), then `neighbor` rows (class already known here — hunt variants next to closed fixes; mark `known:<issue>` on rediscovery).")
    lines.append("")
    lines.append("| Priority | CWE | Category | Note | Profile / playbook |")
    lines.append("|---|---|---|---|---|")
    for _, prio, c, wid, note, label in rows:
        db = cats_db[c]
        refs = [r for r in (db.get("profile"), db.get("playbook")) if r]
        lines.append(f"| {prio} | {wid} | {label} | {note} | {'; '.join(refs)} |")
    if known_outside:
        lines.append("")
        lines.append(f"Known but outside the map above: {', '.join(known_outside)} — treat as already-swept neighbor territory regardless of category.")
    lines.append("")
    lines.append(matrix.get("meta", {}).get("note", ""))
    lines.append("")
    lines.append("Baseline-not-boundary applies (kb/stack-profiles.md): report every row found / excluded with the reason; classes absent from this map are an equally valid search zone; the universal minimum checklist in the analyst card is unaffected.")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
