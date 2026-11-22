"""Turn the raw downloads (NVD + KEV + EPSS) into the real-data artifacts:
  data/raw/cves_real.parquet          one row per CVE with the project's schema (same columns as the synthetic set)
  data/raw/cve_affected_real.parquet  NVD CPE version ranges for the 40 supported products (version-aware matching)
  data/raw/real_manifest.json         source dates and counts, shown by the server and stored with the model metrics
Run after src/ingest_real.py:  python src/build_real.py
"""
import gzip
import json
import re
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import RAW, load_config, dataset  # noqa: E402
from data_synth import PRODUCTS  # noqa: E402

REAL = RAW / "real"
PTYPE = {p[0]: p[2] for p in PRODUCTS}
ALIAS = {
    ("canonical", "ubuntu_linux"): "ubuntu_linux", ("redhat", "enterprise_linux"): "rhel", ("apple", "macos"): "macos",
    ("apple", "mac_os_x"): "macos", ("apache", "http_server"): "apache_http", ("nginx", "nginx"): "nginx",
    ("f5", "nginx"): "nginx", ("microsoft", "internet_information_services"): "iis", ("microsoft", "iis"): "iis",
    ("apache", "tomcat"): "tomcat", ("microsoft", "exchange_server"): "exchange_server", ("mysql", "mysql"): "mysql",
    ("oracle", "mysql"): "mysql", ("postgresql", "postgresql"): "postgresql", ("microsoft", "sql_server"): "mssql",
    ("oracle", "database_server"): "oracle_db", ("oracle", "database"): "oracle_db", ("mongodb", "mongodb"): "mongodb",
    ("google", "chrome"): "chrome", ("mozilla", "firefox"): "firefox", ("microsoft", "edge"): "edge",
    ("microsoft", "edge_chromium"): "edge", ("openssl", "openssl"): "openssl", ("apache", "log4j"): "log4j",
    ("zlib", "zlib"): "zlib", ("haxx", "curl"): "curl", ("haxx", "libcurl"): "curl", ("gnu", "glibc"): "glibc",
    ("fortinet", "fortios"): "fortios", ("cisco", "ios"): "cisco_ios", ("cisco", "ios_xe"): "cisco_ios",
    ("paloaltonetworks", "pan-os"): "pan_os", ("juniper", "junos"): "junos", ("vmware", "esxi"): "vmware_esxi",
    ("wordpress", "wordpress"): "wordpress", ("automattic", "wordpress"): "wordpress", ("jenkins", "jenkins"): "jenkins",
    ("atlassian", "confluence_server"): "confluence", ("atlassian", "confluence_data_center"): "confluence",
    ("atlassian", "confluence"): "confluence", ("gitlab", "gitlab"): "gitlab", ("adobe", "acrobat_reader"): "adobe_reader",
    ("adobe", "acrobat_reader_dc"): "adobe_reader", ("adobe", "reader"): "adobe_reader", ("microsoft", "office"): "office",
    ("microsoft", "sharepoint_server"): "sharepoint", ("microsoft", "sharepoint_enterprise_server"): "sharepoint",
    ("citrix", "application_delivery_controller"): "citrix_adc", ("citrix", "netscaler_application_delivery_controller"): "citrix_adc",
    ("synacor", "zimbra_collaboration_suite"): "zimbra", ("zimbra", "collaboration"): "zimbra",
    ("zimbra", "zimbra_collaboration_suite"): "zimbra", ("apache", "struts"): "struts", ("php", "php"): "php",
    ("nodejs", "node.js"): "nodejs", ("nodejs", "nodejs"): "nodejs",
}
LET = {"av": {"NETWORK": "N", "ADJACENT_NETWORK": "A", "LOCAL": "L", "PHYSICAL": "P"}, "ac": {"LOW": "L", "HIGH": "H"},
       "pr": {"NONE": "N", "LOW": "L", "HIGH": "H"}, "ui": {"NONE": "N", "REQUIRED": "R"}, "s": {"UNCHANGED": "U", "CHANGED": "C"},
       "cia": {"HIGH": "H", "LOW": "L", "NONE": "N"}}


def canon(vendor, product, part):
    if vendor == "microsoft":
        if product.startswith("windows_server"):
            return "windows_server"
        if re.match(r"windows_(10|11|7|8)", product):
            return "windows_10"
    k = ALIAS.get((vendor, product))
    if k:
        return k
    return product


def ptype_of(product, part):
    if product in PTYPE:
        return PTYPE[product]
    return "os" if part == "o" else "network" if part == "h" else "app"


def read_records(live=False, operational=False, include_removed=False):
    files = sorted((REAL / "nvd").glob("*.jsonl"))
    if live or operational:
        files += sorted((REAL / "nvd/complete").glob("*.jsonl"))
        files += sorted((REAL / "nvd/changes").glob("*.jsonl"))
    records = {}
    for path in files:
        if live and not operational and path.parent.name == "nvd" and path.stem <= "2024-12-31":
            continue
        if not live and not operational and path.stem > "2024-12-31":
            continue
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                row = json.loads(line)
                old = records.get(row["id"])
                if old is None or row.get("modified", "") >= old.get("modified", ""):
                    records[row["id"]] = row
    return pd.DataFrame([r for r in records.values() if include_removed or not r.get("removed")])


def label_outcomes(df, kev_j, cfg):
    window = cfg["data"]["label_window_days"]
    release = pd.Timestamp(kev_j["dateReleased"][:10])
    df = df.loc[df.published >= pd.Timestamp(cfg["data"]["start"])].copy()
    dates = {v["cveID"]: pd.Timestamp(v["dateAdded"]) for v in kev_j["vulnerabilities"]}
    df["kev_date"] = pd.to_datetime(df.cve_id.map(dates))
    mature = df.published <= release - pd.Timedelta(days=window)
    df["label"] = ((df.kev_date - df.published).dt.days <= window).astype("Int8").where(mature)
    df.loc[~mature, "kev_date"] = pd.NaT
    return df


def features(nvd):
    # Attribute each CVE to its most frequent CPE product, except that a supported product with version ranges
    # wins: CVE-2021-44228 lists dozens of Cisco products that bundle Log4j, but the fix is "patch log4j".
    supported = [Counter(a[0] for a in lst).most_common(1)[0][0] if isinstance(lst, list) and lst else None
                 for lst in nvd.get("affected", [None] * len(nvd))]
    df = pd.DataFrame({
        "cve_id": nvd["id"], "published": pd.to_datetime(nvd["published"]),
        "product": [c if c in PTYPE or not s else s
                    for c, s in zip((canon(v, p, pt) for v, p, pt in zip(nvd.vendor, nvd["product"], nvd.part)),
                                    supported)],
        "vendor": nvd.vendor, "av": nvd.av.map(LET["av"]), "ac": nvd.ac.map(LET["ac"]), "pr": nvd.pr.map(LET["pr"]),
        "ui": nvd.ui.map(LET["ui"]), "scope": nvd.s.map(LET["s"]), "c": nvd.c.map(LET["cia"]), "i": nvd.i.map(LET["cia"]),
        "a": nvd.a.map(LET["cia"]), "cvss": nvd.cvss.astype(float), "cwe": nvd.cwe.astype(int), "n_refs": nvd.refs.astype(int),
        "description": nvd.desc,
        "cvss_missing": nvd.get("cvss_missing", False),
    })
    df["ptype"] = [ptype_of(p, pt) for p, pt in zip(df["product"], nvd.part)]
    cats = ["av", "ac", "pr", "ui", "scope", "c", "i", "a"]
    df[cats] = df[cats].fillna("unknown")
    return df


def add_epss(df, snaps, live=False):
    # EPSS at decision time: the first snapshot on or after publication, if it is at most 31 days later.
    # Later snapshots would encode exploitation that happened after the decision, so those CVEs get
    # epss_known = 0 (epss = 0). EPSS starts 2021-04-14; snapshots are monthly after that.
    dates = np.array([pd.Timestamp(s.name[5:15]) for s in snaps], dtype="datetime64[ns]")
    df["epss"] = 0.0
    df["epss_pct"] = 0.0      # percentile within the snapshot: stable across EPSS model versions (v1-v3)
    df["epss_known"] = 0
    if len(snaps):
        pub = df["published"].to_numpy(dtype="datetime64[ns]")
        which = np.searchsorted(dates, pub, side="left")
        ok = which < len(snaps)
        gap = np.full(len(df), np.inf)
        gap[ok] = (dates[which[ok]] - pub[ok]) / np.timedelta64(1, "D")
        which = np.where(gap <= 31, which, -1)
        if live:
            recent = (dates[-1] - pub) / np.timedelta64(1, "D")
            which[(recent >= 0) & (recent <= 31)] = len(snaps) - 1
        for k, s in enumerate(snaps):
            m = which == k
            if not m.any():
                continue
            t = pd.read_csv(s, comment="#", compression="gzip").set_index("cve")
            pct = t["percentile"] if "percentile" in t else t["epss"].rank(pct=True)   # early files lack it
            hit = df.loc[m, "cve_id"].map(t["epss"])
            df.loc[m, "epss"] = hit.fillna(0.0).to_numpy()
            df.loc[m, "epss_pct"] = df.loc[m, "cve_id"].map(pct).fillna(0.0).to_numpy()
            df.loc[m, "epss_known"] = hit.notna().astype(int).to_numpy()
    return df


def version_ranges(nvd, df):
    # Version ranges, kept only for CVEs that survived the filters above.
    aff = [(cid, *(list(a) + [""])[:7]) for cid, lst in zip(nvd["id"], nvd.get("affected", [[]] * len(nvd)))
           if isinstance(lst, list) for a in lst]
    aff = pd.DataFrame(aff, columns=["cve_id", "product", "version", "start_incl", "start_excl", "end_incl", "end_excl",
                                     "nvd_product"])
    # The CPE product carries the OS edition independently of its exact build or range bounds.
    windows = aff["product"].eq("windows_server")
    aff["edition"] = ""
    aff.loc[windows, "edition"] = (aff.loc[windows, "nvd_product"].str.removeprefix("windows_server")
                                    .str.strip("_").str.replace("_", " ", regex=False))
    r2 = windows & aff.version.eq("r2") & ~aff.edition.str.endswith("r2")
    aff.loc[r2, "edition"] += " r2"
    aff = aff.drop(columns="nvd_product")
    aff = aff[aff.cve_id.isin(df.cve_id)].drop_duplicates().reset_index(drop=True)
    return aff


def main():
    cfg = load_config("real")
    nvd = read_records()
    if nvd.empty:
        sys.exit("No study NVD downloads. Run python src/ingest_real.py first.")
    nvd_files = sorted(p for p in (REAL / "nvd").glob("*.jsonl") if p.stem <= "2024-12-31")
    kev_j = json.loads((REAL / "kev.json").read_text(encoding="utf-8"))
    kev_release = pd.Timestamp(kev_j["dateReleased"][:10])
    # A refresh cannot extend the published evaluation or bring daily operational snapshots into it.
    df = label_outcomes(features(nvd), kev_j, cfg).dropna(subset=["label"])
    df["label"] = df.label.astype(int)
    snaps = sorted(p for p in REAL.glob("epss/epss_*.csv.gz") if p.name[5:15] <= "2025-01-01")
    df = add_epss(df, snaps).sort_values("published").reset_index(drop=True)
    ds = dataset("real")
    out = ds.raw
    df.to_parquet(out, index=False)
    aff = version_ranges(nvd, df)
    aff.to_parquet(ds.affected, index=False)
    known_cves = df[df["product"].isin(PTYPE)]
    manifest = {
        "nvd": {"published_from": str(df.published.min().date()), "published_to": str(df.published.max().date()),
                "downloaded": pd.Timestamp(max(f.stat().st_mtime for f in nvd_files), unit="s").strftime("%Y-%m-%d"),
                "cves": int(len(df))},
        "kev": {"catalog_version": kev_j.get("catalogVersion"), "released": str(kev_release.date()),
                "entries": len(kev_j["vulnerabilities"])},
        "epss": {"snapshots": len(snaps), "dates": [s.name[5:15] for s in snaps], "first": snaps[0].name[5:15] if snaps else None,
                 "last": snaps[-1].name[5:15] if snaps else None, "known_share": round(float(df.epss_known.mean()), 4),
                 "note": "EPSS at decision time = first snapshot on or after publication, at most 31 days later; "
                         "otherwise epss_known = 0."},
        "label": f"exploited = added to CISA KEV within {cfg['data']['label_window_days']} days of publication",
        "censoring": f"only CVEs published at least 365 days before the KEV release ({kev_release.date()}) and "
                     f"on or after {cfg['data']['start']} (365-day window overlaps the KEV catalog, launched 2021-11-03)",
        "splits": {"train_end": cfg["data"]["train_end"], "val_end": cfg["data"]["val_end"]},
        "version_ranges": {"rows": int(len(aff)), "cves": int(aff.cve_id.nunique()),
                           "supported_product_cves": int(len(known_cves)),
                           "supported_with_ranges": int(known_cves.cve_id.isin(aff.cve_id).sum())},
    }
    ds.manifest.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    known = df["product"].isin(PTYPE).mean()
    print(f"wrote {out}: {len(df):,} CVEs, exploited (label=1) {df.label.sum():,} = {df.label.mean():.2%}, "
          f"{df['product'].nunique():,} products, {known:.1%} of CVEs map to the 40 enterprise products")
    print(df.groupby(df.published.dt.year).agg(n=("label", "size"), pos=("label", "sum")).to_string())
    print(f"wrote {ds.affected}: {len(aff):,} version ranges; manifest {ds.manifest}")


if __name__ == "__main__":
    main()
