#!/usr/bin/env python3
"""Per-target knowledge pack: CVE history from NVD (+ OSV for package ecosystems).

Usage:
  scripts/fetch-history.py <product name for the NVD keyword> [--from YYYY-MM-DD] [--osv <ecosystem> <package>] > kb/targets/<slug>.md

--from enables windowed mode: NVD returns pubStartDate..pubEndDate only in
chunks <=120 days, so queries go window by window and the results are merged
(dedup by CVE id, sorted by publication date — newest first). Needed when the
keyword output hits the 200 cap and recent years drop out.

Output is markdown: a CVE table (id, CWE, year, short description, versions) + a
"what to look at" block (which classes were found before — look for the same class
in neighboring places).

Without keys, writes the NVD section only. Unauthenticated NVD is rate-limited —
on 429 it waits and retries (up to 3 times).
"""
import json
import ssl
import sys
import time
import urllib.request

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={}&resultsPerPage=200&noRejected"

def _urlopen(url: str, timeout: int = 30):
    """Open a URL; on macOS framework-Python without root certificates, fall
    back to an unverified SSL context with a warning on stderr."""
    try:
        return urllib.request.urlopen(url, timeout=timeout)
    except urllib.error.URLError as e:
        if isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
            print("<!-- SSL: certificate not verified (no root CAs) -->", file=sys.stderr)
            ctx = ssl._create_unverified_context()
            return urllib.request.urlopen(url, timeout=timeout, context=ctx)
        raise


def _fetch_url(url: str) -> list:
    for attempt in range(3):
        try:
            with _urlopen(url) as r:
                data = json.load(r)
            return data.get("vulnerabilities", [])
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < 2:
                time.sleep(10)
                continue
            print(f"<!-- NVD: HTTP {e.code} -->", file=sys.stderr)
            return []
    return []


def nvd_fetch(keyword: str) -> list:
    return _fetch_url(NVD_URL.format(urllib.request.quote(keyword)))


def nvd_fetch_windowed(keyword: str, start_iso: str) -> list:
    from datetime import date, timedelta
    start = date.fromisoformat(start_iso)
    today = date.today()
    seen = {}
    cur = start
    while cur <= today:
        end = min(cur + timedelta(days=119), today)
        url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={}"
               "&pubStartDate={}T00:00:00.000&pubEndDate={}T23:59:59.999"
               "&resultsPerPage=2000&noRejected").format(
                   urllib.request.quote(keyword), cur.isoformat(), end.isoformat())
        for v in _fetch_url(url):
            seen[v["cve"]["id"]] = v
        cur = end + timedelta(days=1)
        time.sleep(1)  # unauthenticated NVD: ~5 req/30s
    return sorted(seen.values(), key=lambda v: v["cve"].get("published", ""), reverse=True)


def cve_row(item: dict) -> dict:
    cve = item["cve"]
    cwes = []
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            if d.get("value", "").startswith("CWE-"):
                cwes.append(d["value"])
    desc = ""
    for d in cve.get("descriptions", []):
        if d["lang"] == "en":
            desc = d["value"]
            break
    refs = [r["url"] for r in cve.get("references", [])[:2]]
    return {
        "id": cve["id"],
        "cwe": ",".join(sorted(set(cwes))) or "-",
        "published": cve.get("published", "")[:4],
        "desc": desc[:160],
        "refs": refs,
    }


def main() -> None:
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    keyword = sys.argv[1]
    from_arg = sys.argv[sys.argv.index("--from") + 1] if "--from" in sys.argv else None
    items = nvd_fetch_windowed(keyword, from_arg) if from_arg else nvd_fetch(keyword)
    rows = [cve_row(v) for v in items]
    print(f"# CVE history: {keyword}\n")
    src = f"pubStartDate window from {from_arg}" if from_arg else "keyword search"
    print(f"Source: NVD {src}, {len(rows)} records. Freshness: file generation date.\n")
    if not rows:
        print("No records — either the name does not match the CPE or the history is empty (young product).")
        print("Try name synonyms, the vendor's CPE name (see the criteria field in NVD), or the organization name.\n")
        return
    print("| CVE | CWE | Year | Description | References |")
    print("| --- | --- | --- | --- | --- |")
    for r in rows:
        refs = " ".join(f"[{i+1}]({u})" for i, u in enumerate(r["refs"]))
        print(f"| {r['id']} | {r['cwe']} | {r['published']} | {r['desc']} | {refs} |")
    classes = sorted({r["cwe"] for r in rows if r["cwe"] != "-"})
    print("\n## What to look at\n")
    print("Historical classes:", ", ".join(classes) + ".")
    print("Rule: treat the listed CVEs as patched in the pinned version (verify in code), "
          "but look for the same classes in neighboring functions of the same layer — clusters "
          "of similar bugs are typical (see the craft.md formula). Plus classes the history "
          "does not cover: see the stack profile checklist in stack-profiles.md.\n")


if __name__ == "__main__":
    main()
