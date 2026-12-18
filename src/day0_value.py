"""Where can publication-time data add value that EPSS cannot? Two report-only checks; nothing is selected here.

1. Before EPSS: CVEs with no EPSS score within 31 days of publication, in the frozen 2024 test year and the declared
   2025 later period. EPSS cannot rank these CVEs at all.
2. Vendor upper bound: the Day-0 receipt model with the TRUE, later-enriched NVD vendor added. It is trained on <=2023
   and scored on 2024 initial receipts, the receipt model's own validation year. Recovering the vendor from the
   description text can do no better than this.

Writes results/real/day0_value.json.  Usage: python src/day0_value.py
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.decomposition import PCA
from sklearn.metrics import average_precision_score
from sklearn.model_selection import StratifiedKFold
from xgboost import XGBClassifier

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ROOT, dataset  # noqa: E402
from model import TEXT_PCS  # noqa: E402
from publication import attach_receipts, predictors  # noqa: E402
from receipt_model import ReceiptFeaturizer, _simulate_day0_masking, load_cached_desc_vectors  # noqa: E402
from uncertainty import paired_intervals  # noqa: E402

SEEDS = (42, 1, 2)


def subgroup(frame, scores):
    """PR-AUC with and without an early EPSS score; paired intervals against EPSS where positives exist."""
    out = {}
    for name, rows in (("epss_known", frame[frame.epss_known == 1]), ("no_epss_31d", frame[frame.epss_known == 0])):
        entry = {"n": len(rows), "positives": int(rows.label.sum()), "share_of_cves": round(len(rows) / len(frame), 4),
                 "share_of_positives": round(rows.label.sum() / max(frame.label.sum(), 1), 4)}
        if 0 < rows.label.sum() < len(rows):
            res = paired_intervals(rows.label, {k: rows[k].to_numpy() for k in scores})
            entry["models"] = {k: {m: res["models"][k][m] for m in ("pr_auc", "pr_auc_ci95", "paired_ap_gap",
                                                                     "paired_ap_gap_ci95")} for k in scores}
        out[name] = entry
    return out


def before_epss(ds):
    raw = pd.read_parquet(ds.raw, columns=["cve_id", "epss_known"])
    test = pd.read_csv(ds.res / "test_predictions.csv").merge(raw, on="cve_id", how="left")
    later = pd.read_csv(ROOT / "results/publication/later_predictions.csv")
    later["epss_known"] = (later.epss > 0).astype(int)   # EPSS scores are strictly positive; 0 means no snapshot
    return {"test_2024_frozen_study": subgroup(test, ["epss", "xgboost", "xgboost_bert", "planner"]),
            "later_2025_receipts": subgroup(later, ["epss", "receipt_model_only", "receipt_planner"])}


def vendor_features(train_vendor, train_y, apply_vendor, prior=20):
    """Vendor frequency, smoothed KEV rate and KEV count, fitted on training rows only."""
    base = train_y.mean()
    grouped = pd.DataFrame({"v": train_vendor.to_numpy(), "y": train_y}).groupby("v").y
    rate = (grouped.sum() + prior * base) / (grouped.count() + prior)
    freq = train_vendor.value_counts(normalize=True)
    return np.c_[apply_vendor.map(freq).fillna(0), apply_vendor.map(rate).fillna(base),
                 apply_vendor.map(grouped.sum()).fillna(0)]


def vendor_upper_bound(ds):
    study = pd.read_parquet(ds.raw)
    pre = study[study.published.dt.year <= 2023].reset_index(drop=True)
    y_pre = pre.label.to_numpy(int)
    pre_m = _simulate_day0_masking(pre, seed=42)
    s24 = attach_receipts(study[study.published.dt.year == 2024].reset_index(drop=True),
                          ROOT / "data/raw/real/receipts", np.nan)
    s24_pub, y24 = predictors(s24), s24.label.to_numpy(int)

    emb = np.load(ds.proc / "desc_embeddings.npy", mmap_mode="r")
    pos = pd.Series(np.arange(len(ids := np.load(ds.proc / "desc_embedding_ids.npy"))), index=ids)
    v_pre = np.asarray(emb[pos.loc[pre.cve_id].to_numpy()], np.float32)
    v24 = load_cached_desc_vectors(s24_pub.description, ds)
    fz = ReceiptFeaturizer().fit(pre_m, float(pre.cvss.median()))
    pca = PCA(n_components=TEXT_PCS, random_state=42).fit(v_pre)
    m_pre = np.hstack([fz.transform(pre_m).to_numpy(np.float32), pca.transform(v_pre)])
    m_24 = np.hstack([fz.transform(s24_pub).to_numpy(np.float32), pca.transform(v24)])

    vendor_pre, vendor_24 = pre.vendor.fillna("unknown"), s24.vendor.fillna("unknown")
    oof = np.zeros((len(pre), 3))     # out-of-fold encoding so training rows do not see their own label
    for tr, te in StratifiedKFold(5, shuffle=True, random_state=0).split(vendor_pre, y_pre):
        oof[te] = vendor_features(vendor_pre.iloc[tr], y_pre[tr], vendor_pre.iloc[te])
    full_24 = vendor_features(vendor_pre, y_pre, vendor_24)

    weight = float((y_pre == 0).sum() / (y_pre == 1).sum())
    runs = []
    for seed in SEEDS:
        row = {"seed": seed}
        for key, (x_tr, x_va) in {"receipt_model": (m_pre, m_24),
                                  "receipt_model_true_vendor": (np.hstack([m_pre, oof]), np.hstack([m_24, full_24]))}.items():
            clf = XGBClassifier(n_estimators=300, max_depth=4, learning_rate=0.04, subsample=0.8, colsample_bytree=0.7,
                                scale_pos_weight=weight, eval_metric="aucpr", tree_method="hist", n_jobs=-1,
                                random_state=seed).fit(x_tr, y_pre)
            row[key] = float(average_precision_score(y24, clf.predict_proba(x_va)[:, 1]))
        runs.append(row)
        print(f"seed {seed}: receipt model {row['receipt_model']:.4f}, "
              f"with true vendor {row['receipt_model_true_vendor']:.4f}", flush=True)
    runs = pd.DataFrame(runs)
    return {"validation_year": 2024, "n": len(s24), "positives": int(y24.sum()),
            "receipt_vendor_unknown_share": round(float((s24_pub.vendor.fillna("unknown") == "unknown").mean()), 4),
            "true_vendor_known_share": round(float((vendor_24 != "unknown").mean()), 4),
            "features_added": "vendor frequency, smoothed vendor KEV rate, vendor KEV count (out-of-fold on training)",
            "runs": runs.to_dict("records"),
            "mean_pr_auc": {k: round(float(runs[k].mean()), 4) for k in ("receipt_model", "receipt_model_true_vendor")},
            "mean_gain": round(float((runs.receipt_model_true_vendor - runs.receipt_model).mean()), 4)}


def main():
    ds = dataset("real")
    result = {"purpose": __doc__.split("\n\n")[0],
              "selection": "report only; no model, feature or setting is chosen from these numbers",
              "before_epss": before_epss(ds), "vendor_upper_bound": vendor_upper_bound(ds)}
    path = ds.res / "day0_value.json"
    path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("before_epss",)}, indent=1)[:3000])
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
