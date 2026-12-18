"""Parse an uploaded inventory or scanner export into (host, product) items with the CVEs present on each.

Accepted row kinds (one CSV can mix them):
  * findings    a `cve` column (one or several ids per cell), as exported by Nessus, Qualys, OpenVAS, Defender ...
                The CVE ids are taken as verified. The patch groups them by the product the study dataset
                attributes each CVE to.
  * versioned   a product plus an installed version (a `version` column, or a version inside the product name such
                as "OpenSSL 1.1.1k"). The CVEs come from NVD CPE version ranges. Needs the real dataset.
  * assumed     a product without a usable version. Every open (test-period) CVE of the product is assumed present.
                This was the only behaviour before version matching; the report counts these rows separately.
Optional operational columns per row: effort_hours, downtime_hours, requires (a product on the same host, or "os").
"""
import csv
import io
import json
import re
from collections import defaultdict

import pandas as pd

from versions import KB, extract_version, windows_level

ALIASES = {
    "windows server": "windows_server", "win server": "windows_server", "windows 10": "windows_10", "windows 11": "windows_10",
    "windows": "windows_10", "win10": "windows_10", "ubuntu": "ubuntu_linux", "debian": "debian_linux", "red hat": "rhel",
    "redhat": "rhel", "rhel": "rhel", "centos": "rhel", "macos": "macos", "mac os": "macos", "os x": "macos",
    "linux kernel": "linux_kernel", "kernel": "linux_kernel", "android": "android", "fedora": "fedora",
    "apache http server": "apache_http", "apache httpd": "apache_http", "httpd": "apache_http", "apache": "apache_http",
    "nginx": "nginx", "iis": "iis", "internet information services": "iis", "apache tomcat": "tomcat", "tomcat": "tomcat",
    "exchange": "exchange_server", "exchange server": "exchange_server", "mysql": "mysql", "mariadb": "mysql",
    "postgres": "postgresql", "postgresql": "postgresql", "sql server": "mssql", "mssql": "mssql",
    "microsoft sql server": "mssql", "oracle database": "oracle_db", "oracle db": "oracle_db", "oracle": "oracle_db",
    "mongodb": "mongodb", "mongo": "mongodb", "google chrome": "chrome", "chrome": "chrome", "firefox": "firefox",
    "mozilla firefox": "firefox", "microsoft edge": "edge", "edge": "edge", "openssl": "openssl", "log4j": "log4j",
    "log4shell": "log4j", "zlib": "zlib", "curl": "curl", "libcurl": "curl", "glibc": "glibc", "fortios": "fortios",
    "fortigate": "fortios", "cisco ios": "cisco_ios", "ios xe": "cisco_ios", "cisco": "cisco_ios", "pan os": "pan_os",
    "pan-os": "pan_os", "palo alto": "pan_os", "junos": "junos", "juniper": "junos", "esxi": "vmware_esxi",
    "vmware esxi": "vmware_esxi", "vmware": "vmware_esxi", "wordpress": "wordpress", "jenkins": "jenkins",
    "confluence": "confluence", "atlassian confluence": "confluence", "gitlab": "gitlab", "adobe reader": "adobe_reader",
    "acrobat reader": "adobe_reader", "acrobat": "adobe_reader", "microsoft office": "office", "office": "office",
    "sharepoint": "sharepoint", "citrix adc": "citrix_adc", "citrix": "citrix_adc", "netscaler": "citrix_adc",
    "zimbra": "zimbra", "struts": "struts", "apache struts": "struts", "php": "php", "node.js": "nodejs",
    "nodejs": "nodejs", "node": "nodejs", "redis": "redis", "docker": "docker", "kubernetes": "kubernetes",
    "k8s": "kubernetes", "tensorflow": "tensorflow", "pytorch": "pytorch", "grafana": "grafana",
    "openssh": "openssh", "sudo": "sudo", "python": "python", "imagemagick": "imagemagick",
}
HEADERS = {"host": ("host", "hostname", "asset", "server", "name", "machine", "node", "asset_name", "dns_name", "ip"),
           "product": ("product", "software", "application", "app", "package", "service", "component"),
           "exposure": ("exposure", "zone", "tier", "network", "segment", "network_zone"),
           "criticality": ("criticality", "crit", "importance", "priority", "business_criticality", "asset_criticality"),
           "version": ("version", "installed_version", "product_version", "software_version", "ver"),
           "os_level": ("os_build", "build", "build_number", "kb", "kb_number", "cumulative_update"),
           "cve": ("cve", "cves", "cve_id", "cve_ids", "cve_list", "vulnerability_id", "vuln_id"),
           "effort": ("effort_hours", "effort", "patch_hours", "hours", "work_hours"),
           "downtime": ("downtime_hours", "downtime", "outage_hours", "outage"),
           "requires": ("requires", "prerequisite", "depends_on", "requires_patch"),
           "upstream_host": ("upstream_host", "upstream", "parent_host", "gateway"),
           "service_group": ("service_group", "ha_group", "cluster", "pool"),
           "mitigation": ("mitigation", "compensating_control", "control", "waf")}
# Components whose security fixes ship only in the OS update. NVD files their CVEs under the OS CPEs.
SERVICED_BY_OS = {"iis": {"windows_server", "windows_10"}}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
MAX_ROWS, MAX_HOSTS, MAX_FINDINGS = 20000, 2000, 200000


def norm_product(raw, known):
    s = re.sub(r"[^a-z0-9.\-]+", " ", str(raw).lower()).strip()
    nov = re.sub(r"\s+", " ", re.sub(r"(?<![a-z0-9])v?\d+(\.\d+)*[a-z]?(?![a-z0-9])", " ", s)).strip()
    for c in (s, nov):
        slug = c.replace(" ", "_")
        if slug in known:
            return slug
        if c in ALIASES:
            mapped = ALIASES[c]
            if mapped in known or mapped != "debian_linux":
                return mapped
            return "ubuntu_linux" if "ubuntu_linux" in known else mapped
    best = None
    for k, v in ALIASES.items():
        if re.search(r"(?<![a-z0-9])" + re.escape(k) + r"(?![a-z0-9])", nov) and (best is None or len(k) > len(best[0])):
            best = (k, v)
    if best:
        mapped = best[1]
        if mapped == "debian_linux" and mapped not in known and "ubuntu_linux" in known:
            return "ubuntu_linux"
        return mapped
    return None


def norm_exposure(v):
    s = str(v).strip().lower()
    if s in ("internet", "public", "external", "internet-facing", "internet facing", "edge", "wan", "dmz-public"):
        return "internet"
    if s in ("dmz", "perimeter", "semi", "semi-trusted"):
        return "dmz"
    return "internal"


def norm_crit(v):
    s = str(v).strip().lower()
    words = {"low": 1, "minor": 1, "medium": 3, "moderate": 3, "med": 3, "high": 4, "major": 4, "critical": 5, "crown": 5}
    if s in words:
        return words[s]
    try:
        return int(min(5, max(1, round(float(s)))))
    except (ValueError, OverflowError):
        return 3


def hours(series, label):
    """Parse an optional hours column. Blank cells mean "use the estimate"."""
    s = series.str.strip()
    out = pd.to_numeric(s.where(s != ""), errors="coerce")
    bad = s.ne("") & (out.isna() | (out < 0) | (out > 1000))
    if bad.any():
        row = int(bad.idxmax()) + 2   # +1 header, +1 one-based
        raise ValueError(f"{label} must be a number of hours between 0 and 1000 (row {row}: {series[bad.idxmax()]!r}).")
    return out


def _json_to_rows(data):
    """Translate CycloneDX, SPDX, Trivy, or Grype JSON exports into tabular inventory rows."""
    rows = []
    if isinstance(data, dict) and data.get("bomFormat") == "CycloneDX":
        host = (data.get("metadata", {}).get("component", {}) or {}).get("name") or "sbom-asset-01"
        exposure = data.get("metadata", {}).get("exposure") or "internet"
        crit = data.get("metadata", {}).get("criticality") or "4"
        comp_by_ref = {}
        for c in data.get("components", []) or []:
            ref = c.get("bom-ref") or c.get("purl") or c.get("name") or ""
            comp_by_ref[ref] = (c.get("name", ""), c.get("version", ""))
        vulns_by_ref = defaultdict(list)
        for v in data.get("vulnerabilities", []) or []:
            cid = str(v.get("id", "")).upper()
            if not CVE_RE.fullmatch(cid):
                continue
            affects = v.get("affects") or []
            if affects:
                for a in affects:
                    vulns_by_ref[a.get("ref", "")].append(cid)
            else:
                rows.append({"host": host, "product": "", "version": "", "cve": cid, "exposure": exposure, "criticality": crit})
        for ref, (name, ver) in comp_by_ref.items():
            cves = vulns_by_ref.get(ref, [])
            if cves:
                rows.append({"host": host, "product": name, "version": ver, "cve": ", ".join(cves), "exposure": exposure, "criticality": crit})
            elif name:
                rows.append({"host": host, "product": name, "version": ver, "cve": "", "exposure": exposure, "criticality": crit})
    elif isinstance(data, dict) and ("spdxVersion" in data or "packages" in data):
        host = data.get("name") or "spdx-asset-01"
        for pkg in data.get("packages", []) or []:
            name = pkg.get("name", "")
            ver = pkg.get("versionInfo", "")
            if name:
                rows.append({"host": host, "product": name, "version": ver, "cve": "", "exposure": "internal", "criticality": "3"})
    elif isinstance(data, dict) and "Results" in data:
        base_host = data.get("ArtifactName") or "trivy-target"
        for res in data.get("Results", []) or []:
            host = res.get("Target") or base_host
            for v in res.get("Vulnerabilities", []) or []:
                cid = str(v.get("VulnerabilityID", "")).upper()
                if CVE_RE.fullmatch(cid):
                    rows.append({"host": host, "product": v.get("PkgName", ""), "version": v.get("InstalledVersion", ""),
                                 "cve": cid, "exposure": "internet", "criticality": "4"})
    elif isinstance(data, dict) and "matches" in data:
        raw_target = (data.get("source") or {}).get("target")
        if isinstance(raw_target, dict):
            host = str(raw_target.get("userInput") or raw_target.get("image") or "grype-target")
        else:
            host = str(raw_target or "grype-target")
        for m in data.get("matches", []) or []:
            cid = str((m.get("vulnerability") or {}).get("id", "")).upper()
            art = m.get("artifact") or {}
            if CVE_RE.fullmatch(cid):
                rows.append({"host": host, "product": art.get("name", ""), "version": art.get("version", ""),
                             "cve": cid, "exposure": "internet", "criticality": "4"})
    else:
        raise ValueError("Unsupported JSON format. Supported: CycloneDX SBOM, SPDX, Trivy JSON, Grype JSON.")
    if not rows:
        raise ValueError("No components or CVE findings found in the uploaded JSON.")
    return pd.DataFrame(rows, dtype=str).fillna("")


def read_table(text):
    if not text.strip():
        raise ValueError("The file is empty.")
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            df = _json_to_rows(json.loads(stripped))
        except json.JSONDecodeError as exc:
            raise ValueError("Could not parse JSON upload.") from exc
    else:
        try:
            df = pd.read_csv(io.StringIO(text), dtype=str, keep_default_na=False, sep=None, engine="python")
        except (csv.Error, pd.errors.ParserError, pd.errors.EmptyDataError) as exc:
            raise ValueError("Could not read the inventory. Check the CSV headers and quoting.") from exc
    df.columns = [re.sub(r"[\s\-]+", "_", str(c).strip().lower()) for c in df.columns]
    if not df.columns.is_unique:
        raise ValueError("Give each inventory column a distinct name.")
    if len(df) > MAX_ROWS:
        raise ValueError(f"Too many rows (limit {MAX_ROWS:,}).")
    cols = {}
    for key, names in HEADERS.items():
        hit = next((n for n in names if n in df.columns), None)
        if hit:
            cols[key] = hit
    if "host" not in cols:
        raise ValueError(f"Missing a 'host' column. Found columns: {', '.join(df.columns)}. "
                         f"Accepted names for host: {', '.join(HEADERS['host'])}.")
    if "product" not in cols and "cve" not in cols:
        raise ValueError(f"Missing a 'product' or 'cve' column. Found columns: {', '.join(df.columns)}. "
                         f"Accepted names: {', '.join(HEADERS['product'] + HEADERS['cve'])}.")
    return df.reset_index(drop=True), cols


def parse(text, scored, open_cves, ranges, known):
    """Returns (items, report, cols, df). `scored` is the whole study dataset, `open_cves` the test-period CVEs
    of the supported products, `ranges` a versions.RangeIndex or None (synthetic dataset has no version data)."""
    df, cols = read_table(text)
    col = lambda key, default="": df[cols[key]].str.strip() if key in cols else pd.Series(default, index=df.index)
    t = pd.DataFrame({"host": col("host"), "raw": col("product"), "version": col("version"), "cve": col("cve"),
                      "requires_raw": col("requires"), "os_level": col("os_level"),
                      "upstream_host": col("upstream_host"), "service_group": col("service_group"),
                      "mitigation": col("mitigation", "none")})
    t["exposure"] = col("exposure").map(norm_exposure) if "exposure" in cols else "internal"
    t["criticality"] = col("criticality").map(norm_crit) if "criticality" in cols else 3
    t["effort"] = hours(col("effort"), "effort_hours")
    t["downtime"] = hours(col("downtime"), "downtime_hours")
    t = t[t.host != ""]
    notes = []
    if "exposure" not in cols:
        notes.append("No exposure column found - every host treated as internal.")
    if "criticality" not in cols:
        notes.append("No criticality column found - every host set to 3 (medium).")
    # A host keeps the first exposure / criticality it is given.
    first = t.drop_duplicates("host").set_index("host")
    t["exposure"], t["criticality"] = t.host.map(first.exposure), t.host.map(first.criticality)

    # ---- findings rows: verified CVE ids from a scanner
    product_of = scored.set_index("cve_id")["product"]
    found = t.assign(cve_id=t.cve.str.upper().map(CVE_RE.findall)).explode("cve_id").dropna(subset=["cve_id"])
    if len(found) > MAX_FINDINGS:
        raise ValueError(f"Too many findings (limit {MAX_FINDINGS:,}).")
    unknown = found[~found.cve_id.isin(product_of.index)].cve_id.value_counts()
    found = found[found.cve_id.isin(product_of.index)].assign(product=lambda d: d.cve_id.map(product_of), kind="findings")

    # ---- inventory rows without CVE ids: product name, optional version
    inv = t[(t.cve.map(lambda c: not CVE_RE.search(c))) & (t.raw != "")].copy()
    inv["product"] = inv.raw.map(lambda r: norm_product(r, known))
    unmatched = inv[inv["product"].isna()].groupby("raw").size().sort_values(ascending=False)
    mapping = (inv[inv["product"].notna()].groupby(["raw", "product"]).size().reset_index(name="rows")
               .sort_values("rows", ascending=False))
    inv = inv[inv["product"].notna()]
    inv["version"] = [v or extract_version(r) or "" for v, r in zip(inv.version, inv.raw)]
    open_by_product = open_cves.groupby("product")["cve_id"].agg(frozenset).to_dict()
    scored_ids = frozenset(scored.cve_id)
    if ranges is None and (inv.version != "").any():
        notes.append("The synthetic study dataset has no version data, so installed versions were not used. "
                     "Serve the real dataset for version-aware matching.")
    cve_sets, kinds = [], []
    windows_fallback = []
    for r in inv.itertuples():
        prod, ver = r.product, r.version
        if prod == "windows_server" and ranges is not None and ranges.has(prod) and (ver or r.os_level):
            edition, build = windows_level(r.raw, ver, r.os_level)
            # Older Server SKUs can use version labels such as 20H2.
            if not edition and not build and not r.os_level and ver and not KB.search(ver):
                edition = ver
            matches, unresolved = ranges.windows_affecting(edition, build)
            cve_sets.append(matches & scored_ids)
            if unresolved or not build:
                windows_fallback.append({"host": r.host, "edition": edition, "level": r.os_level or ver,
                                         "build": build, "uncertain_cves": len(unresolved & scored_ids),
                                         "uncertain_cve_ids": sorted(unresolved & scored_ids),
                                         "action": "Verify affected status with the vendor advisory or scanner evidence."})
            kinds.append("versioned")
        elif ranges is not None and ver and ranges.has(prod):
            cve_sets.append(ranges.affecting(prod, ver) & scored_ids)
            kinds.append("versioned")
        else:
            cve_sets.append(open_by_product.get(prod, frozenset()))
            kinds.append("assumed")
    inv["cve_ids"], inv["kind"] = cve_sets, kinds

    # ---- one item per (host, product)
    found["cve_ids"] = found.cve_id.map(lambda c: frozenset([c]))
    rows = pd.concat([found, inv], ignore_index=True)
    if rows.empty:
        raise ValueError("None of the rows named a supported product or a CVE in the study dataset. "
                         "Supported products: " + ", ".join(sorted(known)))
    if rows.host.nunique() > MAX_HOSTS:
        raise ValueError(f"Too many hosts (limit {MAX_HOSTS:,}).")
    first_value = lambda s: next((v for v in s if pd.notna(v) and v != ""), None)
    items = rows.groupby(["host", "product"], sort=False).agg(
        exposure=("exposure", "first"), criticality=("criticality", "first"),
        cve_ids=("cve_ids", lambda s: frozenset().union(*s)), kind=("kind", lambda s: ",".join(sorted(set(s)))),
        version=("version", first_value), effort=("effort", first_value), downtime=("downtime", first_value),
        requires_raw=("requires_raw", first_value), upstream_host=("upstream_host", "first"),
        service_group=("service_group", "first"), mitigation=("mitigation", "first")).reset_index()
    items["effort"] = pd.to_numeric(items["effort"])
    items["downtime"] = pd.to_numeric(items["downtime"])
    ptype = scored.drop_duplicates("product").set_index("product")["ptype"].to_dict()
    os_of = items[items["product"].map(ptype) == "os"].drop_duplicates("host").set_index("host")["product"]

    def requirement(r):
        if not r.requires_raw:
            return None
        if r.requires_raw.strip().lower() in ("os", "operating system", "operating_system"):
            return os_of.get(r.host, "os")
        return norm_product(r.requires_raw, known) or r.requires_raw.strip()

    items["requires"] = items.apply(requirement, axis=1) if len(items) else []
    originally_clean = items.cve_ids.map(len) == 0

    serviced, serviced_idx = [], []
    if ranges is not None:      # with real version data the OS patch already carries these CVEs
        for i, r in items.iterrows():
            os_product = os_of.get(r.host)
            if os_product in SERVICED_BY_OS.get(r["product"], ()):
                items.at[i, "cve_ids"] = frozenset()
                serviced_idx.append(i)
                serviced.append({"host": r.host, "product": r["product"], "patched_by": os_product})

    # A CVE present in two patches on one host (e.g. OpenSSL bundled with Node.js) is counted once, under the
    # product NVD attributes it to, else under the first patch listing it.
    attributed = scored.set_index("cve_id")["product"]
    shared = 0
    for _, idx in items.groupby("host").groups.items():
        holders = defaultdict(list)
        for i in idx:
            for c in items.at[i, "cve_ids"]:
                holders[c].append(i)
        drop = defaultdict(set)
        for c, owners in holders.items():
            if len(owners) > 1:
                shared += 1
                keep = next((i for i in owners if items.at[i, "product"] == attributed.get(c)), owners[0])
                for i in owners:
                    if i != keep:
                        drop[i].add(c)
        for i, cs in drop.items():
            items.at[i, "cve_ids"] = items.at[i, "cve_ids"] - cs

    affected = items[items.cve_ids.map(len) > 0]
    is_serviced = items.index.isin(serviced_idx)
    clean = items[originally_clean & ~is_serviced]
    absorbed = items[~originally_clean & ~is_serviced & (items.cve_ids.map(len) == 0)]
    count = lambda k: int(items.kind.str.contains(k).sum())
    report = {
        "rows": int(len(df)), "hosts": int(items.host.nunique()), "matched_rows": int(len(rows)),
        "unmatched": [{"raw": k, "rows": int(v)} for k, v in unmatched.head(25).items()],
        "unmatched_total": int(unmatched.sum()), "mapping": mapping.head(40).to_dict("records"),
        "products": int(items["product"].nunique()), "columns": dict(cols), "notes": notes,
        "exposure": items.drop_duplicates("host").exposure.value_counts().to_dict(),
        "matching": {
            "findings": count("findings"), "versioned": count("versioned"), "assumed": count("assumed"),
            "not_affected": clean[["host", "product", "version"]].head(25).fillna("").to_dict("records"),
            "not_affected_total": int(len(clean)),
            "serviced_by_os": serviced[:25], "serviced_by_os_total": len(serviced),
            "windows_build_fallback": windows_fallback[:25], "windows_build_fallback_total": len(windows_fallback),
            "shared_cves": shared,
            "covered_by_other_patch": absorbed[["host", "product"]].head(25).to_dict("records"),
            "unknown_cves": [{"cve_id": k, "rows": int(v)} for k, v in unknown.head(25).items()],
            "unknown_cves_total": int(unknown.sum())},
        "operational": {"items": int(len(affected)), "effort_given": int(affected.effort.notna().sum()),
                        "downtime_given": int(affected.downtime.notna().sum()),
                        "requires_given": int(affected.requires.notna().sum())},
    }
    if windows_fallback:
        notes.append(f"{len(windows_fallback)} Windows Server rows retained possible CVEs by edition because "
                     "the installed build or usable NVD build bounds were unavailable.")
    if report["matching"]["assumed"]:
        notes.append(f"{report['matching']['assumed']} host/product pairs had no usable version (or no NVD version "
                     "data); every open CVE of that product was assumed present. Add a version column or upload "
                     "scanner findings to avoid over-counting.")
    if report["operational"]["effort_given"] < len(affected):
        notes.append("Rows without effort_hours / downtime_hours use the configured estimates by software type.")
    if "requires" not in cols:
        notes.append("No requires column - no patch prerequisites were assumed.")
    return items, report, cols, df
