"""Predictor values from NVD's initial receipt, independently of today's affected-product mapping."""
import json
import math
import re

import pandas as pd


def receipt_features(fields, median_cvss):
    values = {}
    for kind, value in fields:
        values.setdefault(kind.lower(), []).append(value)
    feature = dict.fromkeys(("av", "ac", "pr", "ui", "scope", "c", "i", "a", "vendor", "product"), "unknown")
    feature.update(cvss=median_cvss, description=next(iter(values.get("description", [])), ""),
                   n_refs=len(set(values.get("reference", []))), cwe=0)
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
    for vector in values.get("cvss v3.1", []) + values.get("cvss v3", []) + values.get("cvss v3.0", []):
        parts = dict(re.findall(r"(?:^|[/\s])(AV|AC|PR|UI|S|C|I|A):([A-Z])", vector))
        if len(parts) != 8:
            continue
        changed = parts["S"] == "C"
        weight = {"N": 0, "L": .22, "H": .56}
        try:
            iss = 1 - math.prod(1 - weight[parts[k]] for k in ("C", "I", "A"))
            impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
            exploit = (8.22 * {"N": .85, "A": .62, "L": .55, "P": .2}[parts["AV"]]
                       * {"L": .77, "H": .44}[parts["AC"]]
                       * {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[parts["PR"]]
                       * {"N": .85, "R": .62}[parts["UI"]])
        except KeyError:
            continue
        score = min(10., (impact + exploit) * (1.08 if changed else 1)) if impact > 0 else 0.
        feature.update({("scope" if k == "S" else k.lower()): v for k, v in parts.items()})
        feature["cvss"] = math.ceil(round(score, 5) * 10) / 10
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
            out[col[4:]] = df[col[4:]].where(~use, df[col])
    return out
