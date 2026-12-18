"""Predictor values from NVD's initial receipt, independently of today's affected-product mapping."""
import json
import math
import re

import pandas as pd

REF_PATTERNS = {
    "ref_github": re.compile(r"github\.com"),
    "ref_exploit_hint": re.compile(r"exploit-db\.com|packetstorm|gist\.github\.com|vuldb\.com|wpscan\.com|nuclei"),
    "ref_wp_plugin": re.compile(r"patchstack\.com|wordfence\.com|plugins\.trac\.wordpress\.org|wordpress\.org"),
    "ref_major_vendor": re.compile(
        r"msrc\.microsoft\.com|support\.apple\.com|oracle\.com|cisco\.com|fortiguard|paloaltonetworks|"
        r"redhat\.com|ubuntu\.com|debian\.org|mozilla\.org|adobe\.com|vmware\.com|broadcom\.com|"
        r"ivanti\.com|citrix\.com|atlassian\.com"
    ),
    "ref_kernel": re.compile(r"git\.kernel\.org|kernel\.org"),
}


def _v3_score(parts):
    changed = parts["S"] == "C"
    weight = {"N": 0, "L": .22, "H": .56}
    iss = 1 - math.prod(1 - weight[parts[k]] for k in ("C", "I", "A"))
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
    exploit = (8.22 * {"N": .85, "A": .62, "L": .55, "P": .2}[parts["AV"]]
               * {"L": .77, "H": .44}[parts["AC"]]
               * {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[parts["PR"]]
               * {"N": .85, "R": .62}[parts["UI"]])
    score = min(10., (impact + exploit) * (1.08 if changed else 1)) if impact > 0 else 0.
    return math.ceil(round(score, 5) * 10) / 10


def receipt_features(fields, median_cvss):
    values = {}
    for kind, value in fields:
        values.setdefault(kind.lower(), []).append(value)
    feature = dict.fromkeys(("av", "ac", "pr", "ui", "scope", "c", "i", "a", "vendor", "product"), "unknown")
    refs = list(set(values.get("reference", [])))
    feature.update(cvss=median_cvss, cvss_ver=0, description=next(iter(values.get("description", [])), ""),
                   n_refs=len(refs), cwe=0)
    ref_blob = " ".join(refs).lower()
    for tag, pattern in REF_PATTERNS.items():
        feature[tag] = int(bool(pattern.search(ref_blob)))
    for kind in values:
        if "cpe" in kind:
            match = re.search(r"cpe:2\.3:[aho]:([^:]+):([^:]+):", " ".join(values[kind]))
            if match:
                feature["vendor"], feature["product"] = match.groups()
                break
    for cwe in values.get("cwe", []):
        if re.fullmatch(r"CWE-\d+", cwe):
            feature["cwe"] = int(cwe[4:])
            break
    parsed = False
    for vector in values.get("cvss v3.1", []) + values.get("cvss v3", []) + values.get("cvss v3.0", []):
        parts = dict(re.findall(r"(?:^|[/\s])(AV|AC|PR|UI|S|C|I|A):([A-Z])", vector))
        if len(parts) != 8:
            continue
        try:
            score = _v3_score(parts)
        except KeyError:
            continue
        feature.update({("scope" if k == "S" else k.lower()): v for k, v in parts.items()})
        feature["cvss"] = score
        feature["cvss_ver"] = 3
        parsed = True
        break
    if not parsed:
        for vector in values.get("cvss v4.0", []):
            parts = dict(re.findall(r"(?:^|[/\s])(AV|AC|AT|PR|UI|VC|VI|VA|SC|SI|SA):([A-Z])", vector))
            if "AV" in parts and "VC" in parts:
                mapped = {
                    "AV": parts["AV"] if parts["AV"] in "NALP" else "L",
                    "AC": parts.get("AC", "L") if parts.get("AC") in ("L", "H") else "L",
                    "PR": parts.get("PR", "L") if parts.get("PR") in ("N", "L", "H") else "L",
                    "UI": "N" if parts.get("UI") == "N" else "R",
                    "S": "C" if any(parts.get(k, "N") in ("L", "H") for k in ("SC", "SI", "SA")) else "U",
                    "C": parts.get("VC", "N") if parts.get("VC") in ("H", "L", "N") else "L",
                    "I": parts.get("VI", "N") if parts.get("VI") in ("H", "L", "N") else "L",
                    "A": parts.get("VA", "N") if parts.get("VA") in ("H", "L", "N") else "L",
                }
                feature.update({("scope" if k == "S" else k.lower()): v for k, v in mapped.items()})
                feature["cvss"] = _v3_score(mapped)
                feature["cvss_ver"] = 4
                parsed = True
                break
    if not parsed:
        for vector in values.get("cvss v2", []):
            parts = dict(re.findall(r"(?:^|[/\s(])(AV|AC|Au|C|I|A):([A-Z])", vector))
            if len(parts) == 6:
                cia = {"C": "H", "P": "L", "N": "N"}
                mapped = {
                    "AV": parts["AV"] if parts["AV"] in ("N", "A", "L") else "L",
                    "AC": "L" if parts["AC"] == "L" else "H",
                    "PR": {"N": "N", "S": "L", "M": "H"}.get(parts["Au"], "L"),
                    "UI": "N",
                    "S": "U",
                    "C": cia.get(parts["C"], "L"),
                    "I": cia.get(parts["I"], "L"),
                    "A": cia.get(parts["A"], "L"),
                }
                feature.update({("scope" if k == "S" else k.lower()): v for k, v in mapped.items()})
                feature["cvss"] = _v3_score(mapped)
                feature["cvss_ver"] = 2
                break
    return feature


def attach_receipts(df, directory, median_cvss):
    by_id = {}
    for path in sorted(directory.glob("*.jsonl")):
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                event = json.loads(line)
                cid = event["id"]
                if cid not in by_id or event["created"] < by_id[cid]["created"]:
                    by_id[cid] = event
    fields, sources = [], []
    for row in df.itertuples():
        receipt = by_id.get(row.cve_id)
        available = receipt and receipt["created"][:10] <= str(row.published.date())
        fields.append(receipt_features(receipt["fields"] if available else [], median_cvss))
        sources.append(receipt["created"] if available else None)
    out = df.join(pd.DataFrame(fields, index=df.index).add_prefix("pub_"))
    out["receipt_created"] = sources
    out["publication_features"] = True
    return out


def predictors(df):
    """Overlay the publication columns for operational rows (legacy study rows have no overlay)."""
    out = df.copy()
    pub_cols = [c for c in df if c.startswith("pub_")]
    use = df.get("publication_features", df[pub_cols].notna().any(axis=1))
    use = use.eq(True)
    for col in df:
        if col.startswith("pub_"):
            base = col[4:]
            if base in df:
                out[base] = df[base].where(~use, df[col])
            else:
                out[base] = df[col].where(use)
    return out
