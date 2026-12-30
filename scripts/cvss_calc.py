#!/usr/bin/env python3
"""CVSS calculator/verifier for 3.1 and 4.0 (wraps the pypi `cvss` lib; pip3 install --user cvss).

Usage:
  scripts/cvss_calc.py "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
  scripts/cvss_calc.py "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
      -> base (+ subscores for 3.1)
  scripts/cvss_calc.py "<vector>" --verify 8.1
      -> PASS (exit 0) / FAIL (exit 1) — used at orchestrator gate + critic
         adjudication to check the body's vector against the claimed base.
  scripts/cvss_calc.py --selftest
      -> asserts the run-settled precedent values.

Contract notes (kb/pipeline-contract.md): bodies SHOW the vector and the
tool-computed base; this tool is the verification layer — the desk never
re-derives by hand alone. Scoring default = CVSS 4.0 (2026-12-30 contract
change: bare vectors parse as 4.0; 3.1 only when the vendor requires it).
Vendor v4 PR conventions (GLPI: unauth PR:N, simplified-interface PR:L,
standard-interface PR:H) use the same verify gate.
"""
import sys

try:
    from cvss import CVSS3, CVSS4
except ImportError:
    sys.exit("missing dep: pip3 install --user cvss")


def parse(vector: str):
    v = vector if vector.startswith("CVSS:") else "CVSS:4.0/" + vector.lstrip("/")
    try:
        return CVSS4(v) if v.startswith("CVSS:4") else CVSS3(v)
    except Exception as e:
        sys.exit(f"invalid vector for default convention CVSS 4.0 ({e}); write the full prefix, e.g. CVSS:3.1/... or CVSS:4.0/...")


def main(argv):
    if "--selftest" in argv:
        # settled precedents (F-601) + contract notes
        cases = [
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
        ]
        bad = []
        for vec, expect in cases:
            got = float(parse(vec).base_score)
            ok = abs(got - expect) < 0.05
            print(f"{'PASS' if ok else 'FAIL'} {vec} -> {got} (expect {expect})")
            if not ok:
                bad.append(vec)
        sys.exit(1 if bad else 0)

    if len(argv) < 2:
        print(__doc__)
        sys.exit(2)

    c = parse(argv[1])
    base = c.base_score
    print(f"vector: {c.vector}")
    if isinstance(c, CVSS4):
        print(f"base: {base}  severity: {c.severity}")
    else:
        print(f"base: {base}  esc={c.esc:.3f} isc={c.isc:.3f}")
        print(f"subscores: " + " ".join(f"{k}={v}" for k, v in c.metrics.items()))
    if "--verify" in argv:
        expect = float(argv[argv.index("--verify") + 1])
        ok = abs(float(base) - expect) < 0.05
        print(f"{'PASS' if ok else 'FAIL'}: base {base} vs expected {expect}")
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main(sys.argv)
