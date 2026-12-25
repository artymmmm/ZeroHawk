#!/usr/bin/env python3
"""OSV bulk CVE lists per ecosystem: download once, grep locally in seconds.

Fast path for the managed-stack screening rule (2026-12-18 user decision):
instead of NVD API chunking (40s+ per project without a key), download the
OSV all.zip per ecosystem once and scan locally.

Usage:
  python3 scripts/osv_bulk.py pull Go npm PyPI Maven Packagist   # download/refresh cache
  python3 scripts/osv_bulk.py scan PyPI py7zr [--ge8]            # CVE list for one package

Cache: kb/osv-cache/<ecosystem>/ (gitignored, regenerable).
Scan output per record: base-score | id (CVE aliases) | fixed | modified.
Ecosystem names are OSV's: Go, npm, PyPI, Maven, Packagist, ...
"""
import io, json, ssl, sys, time, urllib.request, zipfile
from pathlib import Path

BASE = "https://osv-vulnerabilities.storage.googleapis.com"
CACHE = Path(__file__).resolve().parent / "osv-cache"


def _urlopen(url, timeout=120):
    """macOS framework-python fallback: unverified SSL context when no root CAs."""
    try:
        return urllib.request.urlopen(url, timeout=timeout)
    except urllib.error.URLError as e:
        if isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
            ctx = ssl._create_unverified_context()
            return urllib.request.urlopen(url, timeout=timeout, context=ctx)
        raise


def pull(ecosystems):
    for eco in ecosystems:
        out = CACHE / eco
        url = f"{BASE}/{eco}/all.zip"
        t0 = time.time()
        print(f"== pull {eco}: {url}", file=sys.stderr, flush=True)
        data = _urlopen(url).read()
        out.mkdir(parents=True, exist_ok=True)
        n = 0
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                if info.is_dir() or not info.filename.endswith(".json"):
                    continue
                (out / info.filename).write_bytes(z.read(info))
                n += 1
        print(f"   {n} records, {len(data) / 1e6:.1f} MB zip, {time.time() - t0:.1f}s",
              file=sys.stderr, flush=True)


def _base_score(vector):
    """Base score via scripts/cvss_calc (single scoring authority). None if unparsable."""
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import cvss_calc
        return float(cvss_calc.parse(vector).base_score)
    except Exception:
        return None


def scan(ecosystem, package, ge8=False):
    pkg_l = package.lower()
    rows = []
    for path in sorted((CACHE / ecosystem).glob("*.json")):
        try:
            v = json.loads(path.read_text(errors="replace"))
        except Exception:
            continue
        for aff in v.get("affected", []):
            name = (aff.get("package") or {}).get("name", "")
            if name.lower() != pkg_l:
                continue
            cve = next((a for a in v.get("aliases", []) if a.startswith("CVE-")), "-")
            vec = next((s.get("score") for s in v.get("severity", [])
                        if s.get("type", "").startswith("CVSS")), "")
            base = _base_score(vec) if vec else None
            if ge8 and (base is None or base < 8.0):
                continue
            fixed = next((ev.get("fixed", "-") for r in aff.get("ranges", [])
                          for ev in r.get("events", []) if ev.get("fixed")), "-")
            rows.append((base if base is not None else 0, v.get("id", "?"), cve,
                         fixed, v.get("modified", "?")[:10]))
            break  # one row per record per package
    rows.sort(reverse=True)
    for base, oid, cve, fixed, mod in rows:
        print(f"{base:>4.1f} | {oid:<22} | {cve:<22} | fixed {fixed:<18} | {mod}")
    print(f"-- {ecosystem}/{package}: {len(rows)} records" + (" (>=8 only)" if ge8 else ""),
          file=sys.stderr)


def main(argv):
    if len(argv) >= 3 and argv[1] == "pull":
        pull(argv[2:])
        return 0
    if len(argv) >= 4 and argv[1] == "scan":
        scan(argv[2], argv[3], ge8="--ge8" in argv[4:])
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
