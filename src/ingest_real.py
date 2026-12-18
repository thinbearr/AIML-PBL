"""Download REAL data: NVD (official API 2.0), CISA KEV and EPSS monthly snapshots.

Resumable: finished NVD windows / EPSS files are skipped on re-run. Only the fields the project needs are kept.
Usage:  python src/ingest_real.py            (optional: set NVD_API_KEY for a faster, higher rate limit)
Sources (official):
  NVD   https://services.nvd.nist.gov/rest/json/cves/2.0
  KEV   https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  EPSS  https://epss.cyentia.com/epss_scores-YYYY-MM-DD.csv.gz   (FIRST)
"""
import functools
import gzip
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_real import PTYPE, canon  # noqa: E402  (keep version ranges only for the supported products)

REAL = ROOT / "data" / "raw" / "real"


def load_dotenv(path=ROOT / ".env"):
    """Read KEY=VALUE lines from the git-ignored .env without overriding variables already set."""
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            k, sep, v = line.strip().partition("=")
            if sep and k and not k.startswith("#"):
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


load_dotenv()
UA = {"User-Agent": "academic-project-ingest/1.0 (IS353IA student project)"}
KEY = os.environ.get("NVD_API_KEY")
SLEEP = 1.5 if KEY else 6.5           # NVD public limit: 5 requests / 30 s without a key
START = date(2019, 1, 1)
LEGACY_END = date(2024, 12, 31)  # final (partial) window in pre-refresh caches
EPSS_FIRST = date(2021, 4, 14)   # EPSS was first published on 2021-04-14


def log(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)


@functools.cache
def tls_context():
    """Default certificate check, without expired certificates from the Windows store.

    Windows can keep expired CA certificates, e.g. the ISRG Root X2 cross-signed by ISRG Root X1 that expired on
    2025-09-15. OpenSSL prefers that stored copy to the valid chain NVD sends and then rejects it as expired, which
    stopped every NVD download (seen December 2026). Other platforms use the default context unchanged.
    """
    ctx = ssl.create_default_context()
    if os.name != "nt":
        return ctx
    ders, infos = ctx.get_ca_certs(binary_form=True), ctx.get_ca_certs()   # same certificates, same order
    if len(ders) != len(infos):
        return ctx
    now = time.time()
    live = [der for der, info in zip(ders, infos) if ssl.cert_time_to_seconds(info["notAfter"]) > now]
    return ssl.create_default_context(cadata=b"".join(live)) if live else ctx


def fetch(url, headers=None, tries=6, timeout=120):
    h = dict(UA, **(headers or {}))
    for k in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout,
                                        context=tls_context()) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) or (e.code == 403 and "nist.gov/" in url):          # rate limited / busy: back off
                wait = 35 * (k + 1)
                log(f"  HTTP {e.code}, waiting {wait}s")
                time.sleep(wait)
            elif e.code == 404:
                return None
            else:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            log(f"  network error {e!r}, retry {k + 1}")
            if getattr(e, "reason", None) and getattr(e.reason, "winerror", None) == 10013:
                raise
            if isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
                raise   # a certificate problem will not fix itself on retry
            time.sleep(10 * (k + 1))
    raise RuntimeError(f"giving up on {url}")


def parse_cve(c):
    """Retain non-rejected CVEs, including records without a CVSS v3 vector."""
    cv = None
    for key in ("cvssMetricV31", "cvssMetricV30"):
        ms = c.get("metrics", {}).get(key)
        if ms:
            cv = (next((x for x in ms if x.get("type") == "Primary"), ms[0]))["cvssData"]
            break
    if c.get("vulnStatus") == "Rejected":
        return None
    missing_cvss = cv is None
    if cv is None:
        cv = dict.fromkeys(("attackVector", "attackComplexity", "privilegesRequired", "userInteraction", "scope",
                            "confidentialityImpact", "integrityImpact", "availabilityImpact"), "UNKNOWN")
        cv["baseScore"] = 5.0  # display/risk fallback only; publication predictor uses training median
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    cwe = 0
    for w in c.get("weaknesses", []):
        for d in w.get("description", []):
            m = re.match(r"CWE-(\d+)$", d.get("value", ""))
            if m:
                cwe = int(m.group(1))
                break
        if cwe:
            break
    cpes = Counter()
    affected = set()

    def walk(nodes):
        for n in nodes:
            for m in n.get("cpeMatch", []):
                if m.get("vulnerable"):
                    p = m["criteria"].split(":")
                    if len(p) > 5:
                        cpes[(p[2], p[3], p[4])] += 1
                        prod = canon(p[3], p[4], p[2])
                        if prod in PTYPE:   # [product, exact version or *, start incl, start excl, end incl,
                            #                       end excl, raw NVD product (holds Windows editions)]
                            affected.add((prod, p[5], m.get("versionStartIncluding", ""),
                                          m.get("versionStartExcluding", ""), m.get("versionEndIncluding", ""),
                                          m.get("versionEndExcluding", ""), p[4]))
            walk(n.get("nodes", []))

    for conf in c.get("configurations", []):
        walk(conf.get("nodes", []))
    part, vendor, product = cpes.most_common(1)[0][0] if cpes else ("", "unknown", "unknown")
    return {"id": c["id"], "published": c["published"][:10], "desc": desc, "cvss": cv["baseScore"],
            "av": cv["attackVector"], "ac": cv["attackComplexity"], "pr": cv["privilegesRequired"],
            "ui": cv["userInteraction"], "s": cv["scope"], "c": cv["confidentialityImpact"],
            "i": cv["integrityImpact"], "a": cv["availabilityImpact"], "cwe": cwe,
            "refs": len(c.get("references", [])), "part": part, "vendor": vendor, "product": product,
            "affected": sorted(affected), "cvss_missing": missing_cvss}


def backfill_complete(end=None):
    """One-time resumable operational archive including CVEs excluded by the old CVSS-v3 filter."""
    out = REAL / "nvd/complete"
    out.mkdir(parents=True, exist_ok=True)
    for a, b in nvd_windows(START, end or datetime.now(timezone.utc).date()):
        path = out / f"{a}_{b}.jsonl"
        if not path.exists():
            save_window(path, a, b)


def atomic_write(path, data):
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def nvd_windows(start, end):
    while start <= end:
        stop = min(start + timedelta(days=89), end)
        yield start, stop
        start = stop + timedelta(days=1)


def fetch_window(a, b, modified=False):
    prefix = "lastMod" if modified else "pub"
    idx, rows = 0, []
    while True:
        q = urllib.parse.urlencode({prefix + "StartDate": f"{a}T00:00:00.000",
                                    prefix + "EndDate": f"{b}T23:59:59.999",
                                    "resultsPerPage": 2000, "startIndex": idx})
        raw = fetch("https://services.nvd.nist.gov/rest/json/cves/2.0?" + q, {"apiKey": KEY} if KEY else None)
        page = json.loads(raw)
        for v in page["vulnerabilities"]:
            c = v["cve"]
            record = parse_cve(c)
            rows.append({**(record or {"id": c["id"], "removed": True}), "modified": c["lastModified"]})
        idx += len(page["vulnerabilities"])
        time.sleep(SLEEP)
        if idx >= page["totalResults"]:
            break
        if not page["vulnerabilities"]:
            raise RuntimeError("NVD returned an incomplete page")
    return rows


def download_nvd(end=None):
    end = end or datetime.now(timezone.utc).date()
    out = REAL / "nvd"
    out.mkdir(parents=True, exist_ok=True)
    state = out / "cursor.json"
    cursor = json.loads(state.read_text()) if state.exists() else {}
    # Preserve the truncated 2024-11-30 window in existing checkouts.
    for a, b in nvd_windows(START, min(LEGACY_END, end)):
        f = out / f"{a}.jsonl"
        if not f.exists():
            save_window(f, a, b)
    if end <= LEGACY_END:
        return
    start = date.fromisoformat(cursor.get("published", str(LEGACY_END))) + timedelta(days=1)
    # On migration the oldest legacy file's download day is a conservative modification watermark.
    oldest = min(p.stat().st_mtime for p in out.glob("*.jsonl"))
    since = date.fromisoformat(cursor.get("modified", str(datetime.fromtimestamp(oldest, timezone.utc).date())))
    for a, b in nvd_windows(start, end):
        save_window(out / f"{a}.jsonl", a, b)
        cursor.update(published=str(b), modified=str(since))
        atomic_write(state, json.dumps(cursor).encode())
    changes = out / "changes"
    changes.mkdir(exist_ok=True)
    for a, b in nvd_windows(since, end):
        save_window(changes / f"{a}_{b}.jsonl", a, b, modified=True)
        cursor["modified"] = str(b)  # overlap last UTC day for late arrivals
        atomic_write(state, json.dumps(cursor).encode())


def save_window(path, a, b, modified=False):
    rows = fetch_window(a, b, modified)
    atomic_write(path, "\n".join(json.dumps(r) for r in rows).encode())
    log(f"NVD {path.name}: {len(rows)} records")


def download_receipts(end=None, start=None):
    """Archive initial NVD receipt events. Later enrichment may change every predictor."""
    end = end or datetime.now(timezone.utc).date()
    out = REAL / "receipts"
    out.mkdir(exist_ok=True)
    previous = [date.fromisoformat(p.stem.split("_")[1]) for p in out.glob("*_*.jsonl")]
    start = start or max(previous, default=LEGACY_END + timedelta(days=1))
    for a, b in nvd_windows(start, end):
        path = out / f"{a}_{b}.jsonl"
        if path.exists() and b < end:
            continue
        rows, idx = [], 0
        while True:
            q = urllib.parse.urlencode({"changeStartDate": f"{a}T00:00:00.000",
                                        "changeEndDate": f"{b}T23:59:59.999",
                                        "eventName": "New CVE Received", "startIndex": idx, "resultsPerPage": 5000})
            url = "https://services.nvd.nist.gov/rest/json/cvehistory/2.0?" + q
            page = json.loads(fetch(url, {"apiKey": KEY} if KEY else None))
            for event in page["cveChanges"]:
                change = event["change"]
                rows.append({"id": change["cveId"], "created": change["created"],
                             "fields": [[d["type"], d["newValue"]] for d in change["details"]
                                        if d.get("newValue") and d["action"] == "Added"]})
            idx += len(page["cveChanges"])
            time.sleep(SLEEP)
            if idx >= page["totalResults"]:
                break
            if not page["cveChanges"]:
                raise RuntimeError("Incomplete NVD history page")
        atomic_write(path, "\n".join(json.dumps(row) for row in rows).encode())
        log(f"Receipt events {a}..{b}: {len(rows)}")


def download_kev():
    f = REAL / "kev.json"
    if f.exists() and time.time() - f.stat().st_mtime < 86400:
        log("KEV cache is current")
        return
    raw = fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    catalog = json.loads(raw)
    if not catalog["vulnerabilities"] or not catalog["dateReleased"]:
        raise ValueError("Incomplete KEV catalog")
    atomic_write(f, raw)
    log("KEV downloaded")


def download_epss(end=None):
    end = end or datetime.now(timezone.utc).date()
    out = REAL / "epss"
    out.mkdir(parents=True, exist_ok=True)
    days = [EPSS_FIRST]
    d = date(EPSS_FIRST.year + (EPSS_FIRST.month == 12), EPSS_FIRST.month % 12 + 1, 1)
    while d <= end:
        days.append(d)
        d = date(d.year + (d.month == 12), d.month % 12 + 1, 1)
    # Daily operational snapshots complement the monthly historical series.
    for d in sorted(set(days + [end - timedelta(days=1), end])):
        f = out / f"epss_{d}.csv.gz"
        if not f.exists():
            raw = None
            urls = [f"https://{host}/epss_scores-{d}.csv.gz"
                    for host in ("epss.empiricalsecurity.com", "epss.cyentia.com")]
            urls.append(f"https://raw.githubusercontent.com/empiricalsec/epss_scores/main/{d.year}/epss_scores-{d}.csv.gz")
            for url in urls:
                try:
                    raw = fetch(url, tries=2)
                except (RuntimeError, urllib.error.HTTPError) as e:
                    log(f"EPSS {d} from {urllib.parse.urlparse(url).hostname}: {e}")
                    continue
                if raw:
                    break
            if raw is None:
                log(f"EPSS {d}: skipped (unavailable); re-run later to fill the gap")
            else:
                gzip.decompress(raw)  # check CRC before marking the snapshot complete
                atomic_write(f, raw)
                log(f"EPSS snapshot {d}: {len(raw) // 1024} KB")


@contextmanager
def refresh_lock():
    """An OS lock is released on process exit, including crashes."""
    REAL.mkdir(parents=True, exist_ok=True)
    with (REAL / "refresh.lock").open("a+b") as handle:
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError("Another real-data refresh is running") from exc
        yield


def main():
    REAL.mkdir(parents=True, exist_ok=True)
    download_nvd()
    download_receipts()
    download_kev()
    if os.environ.get("SKIP_EPSS") != "1":
        download_epss()
    log(f"ingest finished (NVD API key {'used' if KEY else 'not set'})")


if __name__ == "__main__":
    with refresh_lock():
        main()
