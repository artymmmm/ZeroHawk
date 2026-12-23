#!/usr/bin/env python3
"""Пер-таргет пакет знаний: история CVE из NVD (+ OSV для пакетных экосистем).

Использование:
  kb/fetch-history.py <имя продукта для NVD keyword> [--from YYYY-MM-DD] [--osv <ecosystem> <package>] > kb/targets/<slug>.md

--from включает оконный режим: NVD отдаёт pubStartDate..pubEndDate только
чанками <=120 дней, поэтому запросы идут по окнам и результаты склеиваются
(дедуп по CVE id, сортировка по дате публикации — новые сверху). Нужен, когда
keyword-выдача упирается в кап 200 и свежие годы выпадают.

Выход — markdown: таблица CVE (id, CWE, год, краткое описание, версии) + блок
«на что смотреть» (какие классы уже находили — там же класс ищем в соседних местах).

Без ключей пишет только NVD-секцию. NVD без ключа ограничен по rps — при 429
ждёт и повторяет (до 3 раз).
"""
import json
import ssl
import sys
import time
import urllib.request

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={}&resultsPerPage=200&noRejected"

def _urlopen(url: str, timeout: int = 30):
    """Открыть URL; на macOS framework-Python без корневых сертификатов —
    фолбэк на непроверенный SSL-контекст с предупреждением в stderr."""
    try:
        return urllib.request.urlopen(url, timeout=timeout)
    except urllib.error.URLError as e:
        if isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
            print("<!-- SSL: сертификат не проверен (нет корневых CA) -->", file=sys.stderr)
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
        time.sleep(1)  # NVD без ключа: ~5 req/30s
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
    print(f"# История CVE: {keyword}\n")
    src = f"окно pubStartDate с {from_arg}" if from_arg else "keyword search"
    print(f"Источник: NVD {src}, {len(rows)} записей. Актуальность: дата генерации файла.\n")
    if not rows:
        print("Записей нет — либо имя не совпадает с CPE, либо история пуста (молодой продукт).")
        print("Попробуй синонимы имени, CPE-имя вендора (см. поле criteria в NVD) или имя организации.\n")
        return
    print("| CVE | CWE | Год | Описание | Ссылки |")
    print("| --- | --- | --- | --- | --- |")
    for r in rows:
        refs = " ".join(f"[{i+1}]({u})" for i, u in enumerate(r["refs"]))
        print(f"| {r['id']} | {r['cwe']} | {r['published']} | {r['desc']} | {refs} |")
    classes = sorted({r["cwe"] for r in rows if r["cwe"] != "-"})
    print("\n## На что смотреть\n")
    print("Исторические классы:", ", ".join(classes) + ".")
    print("Правило: перечисленные CVE считать запатченными в pinned-версии (проверить кодом), "
          "но те же классы искать в соседних функциях того же слоя — кластеры однотипных багов "
          "типичны (см. формула craft.md). Плюс классы, которые история не покрывает: "
          "см. чек-лист профиля стека в stack-profiles.md.\n")


if __name__ == "__main__":
    main()
