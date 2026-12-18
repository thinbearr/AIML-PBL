"""Distribution-shift & feature-drift monitor for CVE operational scoring.

Compares incoming batches (which may be un-enriched Day-0 NVD receipts) against a reference distribution using
missingness-rate shifts and the Population Stability Index (PSI) on CVSS scores. Against the enriched training data it
detects receipts and routes them to the receipt model; against the receipt model's own 2024 receipts it monitors real
change. An absolute missingness level only counts when the reference itself is below that level.
"""
import numpy as np
import pandas as pd

CVSS_BINS = [0.0, 4.0, 5.5, 7.0, 8.0, 9.0, 10.1]


def _cvss_hist(series):
    vals = pd.to_numeric(series, errors="coerce").dropna().to_numpy(float)
    if len(vals) == 0:
        return [1.0 / (len(CVSS_BINS) - 1)] * (len(CVSS_BINS) - 1)
    counts, _ = np.histogram(np.clip(vals, 0.0, 10.0), bins=CVSS_BINS)
    probs = (counts + 1e-4) / (counts.sum() + 1e-4 * len(counts))
    return probs.tolist()


def psi(expected, actual):
    e = np.clip(np.asarray(expected, float), 1e-4, 1.0)
    a = np.clip(np.asarray(actual, float), 1e-4, 1.0)
    e = e / e.sum()
    a = a / a.sum()
    return float(np.sum((a - e) * np.log(a / e)))


def reference_profile(df):
    return {
        "n": int(len(df)),
        "vendor_unknown_rate": float((df["vendor"].fillna("unknown") == "unknown").mean()),
        "product_unknown_rate": float((df["product"].fillna("unknown") == "unknown").mean()),
        "av_unknown_rate": float((df["av"].fillna("unknown") == "unknown").mean()),
        "cwe_zero_rate": float((pd.to_numeric(df["cwe"], errors="coerce").fillna(0) == 0).mean()),
        "n_refs_mean": float(pd.to_numeric(df["n_refs"], errors="coerce").fillna(0).mean()),
        # Scores the pipeline filled in for records without a CVSS vector are not observations.
        "cvss_hist": _cvss_hist(df["cvss"][df["av"].fillna("unknown") != "unknown"]),
    }


def assess_drift(ref, batch_df):
    if batch_df is None or len(batch_df) == 0:
        return {
            "drift_detected": False,
            "severity": "none",
            "recommended_route": "legacy_model",
            "metrics": {},
            "reasons": [],
        }
    cur = reference_profile(batch_df)
    # Absolute changes: fewer missing fields than the reference is also a shift the model has not seen.
    vendor_shift = abs(cur["vendor_unknown_rate"] - ref["vendor_unknown_rate"])
    product_shift = abs(cur["product_unknown_rate"] - ref["product_unknown_rate"])
    av_shift = abs(cur["av_unknown_rate"] - ref["av_unknown_rate"])
    cwe_shift = abs(cur["cwe_zero_rate"] - ref["cwe_zero_rate"])
    cvss_psi = psi(ref["cvss_hist"], cur["cvss_hist"])

    def level(key, threshold):
        return cur[key] >= threshold > ref[key]

    reasons = []
    if vendor_shift >= 0.25 or level("vendor_unknown_rate", 0.50):
        reasons.append(
            f"Missing vendor CPE changed from {ref['vendor_unknown_rate']:.1%} to {cur['vendor_unknown_rate']:.1%}"
        )
    if product_shift >= 0.25 or level("product_unknown_rate", 0.50):
        reasons.append(
            f"Missing product CPE changed from {ref['product_unknown_rate']:.1%} to {cur['product_unknown_rate']:.1%}"
        )
    if av_shift >= 0.15 or level("av_unknown_rate", 0.20):
        reasons.append(
            f"Missing CVSS vector (AV=unknown) changed from {ref['av_unknown_rate']:.1%} to {cur['av_unknown_rate']:.1%}"
        )
    if cwe_shift >= 0.15:
        reasons.append(f"Missing CWE changed from {ref['cwe_zero_rate']:.1%} to {cur['cwe_zero_rate']:.1%}")
    if cvss_psi >= 0.20:
        reasons.append(f"CVSS score distribution PSI = {cvss_psi:.3f} (>= 0.20 threshold)")
    drift = bool(reasons)
    severity = "high" if (len(reasons) >= 2 or vendor_shift >= 0.50 or cvss_psi >= 0.25) else (
        "moderate" if drift else "low"
    )
    return {
        "drift_detected": drift,
        "severity": severity,
        "recommended_route": "receipt_model" if drift else "legacy_model",
        "metrics": {
            "n_batch": cur["n"],
            "vendor_unknown_rate": round(cur["vendor_unknown_rate"], 4),
            "vendor_unknown_ref": round(ref["vendor_unknown_rate"], 4),
            "product_unknown_rate": round(cur["product_unknown_rate"], 4),
            "av_unknown_rate": round(cur["av_unknown_rate"], 4),
            "av_unknown_ref": round(ref["av_unknown_rate"], 4),
            "cwe_zero_rate": round(cur["cwe_zero_rate"], 4),
            "cwe_zero_ref": round(ref["cwe_zero_rate"], 4),
            "n_refs_mean": round(cur["n_refs_mean"], 2),
            "cvss_psi": round(cvss_psi, 4),
        },
        "reasons": reasons,
    }
