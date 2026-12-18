"""Day-0 Receipt-Aware Operational Model + Drift Guard routing.

Trains on pre-2025 records (<=2023 masked to Day-0 missingness + 2024 actual initial NVD receipts)
using CVSS v3/v4/v2 vectors, Day-0 reference domain tags, TF-IDF + SVD, and CySecBERT vectors.
Model selection and EPSS stacking use strictly pre-2025 data (<=2024); 2025+ stays untouched.
"""
import hashlib
import json
import sqlite3
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.decomposition import PCA, TruncatedSVD
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss
from xgboost import XGBClassifier

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ROOT, dataset, ensure_dirs  # noqa: E402
from drift import reference_profile  # noqa: E402
from model import TEXT_PCS, stack_features  # noqa: E402
from publication import REF_PATTERNS, attach_receipts  # noqa: E402


class ReceiptFeaturizer:
    """Publication-receipt feature extractor (free of enriched vendor/product CPEs and inflated n_refs)."""

    def fit(self, df, cvss_median):
        self.cvss_median = float(cvss_median)
        cwe_s = df["cwe"].fillna(0).astype(int)
        self.top_cwe = cwe_s.value_counts().head(25).index.tolist()
        desc_s = df["description"].fillna("")
        self.tfidf = TfidfVectorizer(max_features=300, stop_words="english", ngram_range=(1, 2)).fit(desc_s)
        mat = self.tfidf.transform(desc_s)
        n_comp = min(48, max(1, mat.shape[1] - 1)) if mat.shape[1] > 1 else 1
        self.svd = TruncatedSVD(n_components=n_comp, random_state=42).fit(mat)
        self.cols = list(self.transform(df.head(5)).columns)
        return self

    def transform(self, df):
        cat_cols = ["av", "ac", "pr", "ui", "scope", "c", "i", "a"]
        cats = pd.get_dummies(df[cat_cols].fillna("unknown").astype(str), dtype=float).reset_index(drop=True)
        cvss_raw = pd.to_numeric(df["cvss"], errors="coerce").to_numpy(float)
        cvss_miss = np.isnan(cvss_raw).astype(float)
        cvss_val = np.where(np.isnan(cvss_raw), self.cvss_median, cvss_raw)
        cwe_s = pd.to_numeric(df["cwe"], errors="coerce").fillna(0).astype(int)
        desc_s = df["description"].fillna("").astype(str)
        S = self.svd.transform(self.tfidf.transform(desc_s))
        nrefs = pd.to_numeric(df["n_refs"], errors="coerce").fillna(0).to_numpy(float)
        cvss_ver = pd.to_numeric(df.get("cvss_ver", pd.Series(3, index=df.index)), errors="coerce").fillna(0).to_numpy(float)
        extra = {
            "cvss": cvss_val,
            "cvss_miss": cvss_miss,
            "cvss_ver": cvss_ver,
            "n_refs_cap": np.minimum(nrefs, 4.0),
            "desc_len": np.log1p(desc_s.str.len().to_numpy(float)),
        }
        for tag in REF_PATTERNS:
            col = df[tag] if tag in df else pd.Series(0, index=df.index)
            extra[tag] = pd.to_numeric(col, errors="coerce").fillna(0).to_numpy(float)
        for w in self.top_cwe:
            extra[f"cwe_{w}"] = (cwe_s == w).astype(float).to_numpy()
        for k in range(S.shape[1]):
            extra[f"svd_{k}"] = S[:, k]
        X = pd.concat([cats, pd.DataFrame(extra)], axis=1)
        if hasattr(self, "cols"):
            X = X.reindex(columns=self.cols, fill_value=0.0)
        return X


def load_cached_desc_vectors(descriptions, ds):
    """Look up precomputed CySecBERT vectors from study .npy and sqlite cache without requiring torch."""
    texts = descriptions.fillna("").astype(str).tolist()
    hashes = [hashlib.sha256(t.encode()).digest() for t in texts]
    need = set(hashes)
    found = {}

    db_path = ds.proc / "emb_chunks/cysecbert128.sqlite3"
    if db_path.exists():
        conn = sqlite3.connect(db_path)
        try:
            for h, blob in conn.execute("SELECT hash, vector FROM vectors"):
                if h in need:
                    found[h] = np.frombuffer(blob, np.float16).astype(np.float32)
        finally:
            conn.close()

    missing = need - set(found)
    if missing and ds.raw.exists() and (ds.proc / "desc_embeddings.npy").exists():
        study_df = pd.read_parquet(ds.raw, columns=["cve_id", "description"])
        emb = np.load(ds.proc / "desc_embeddings.npy", mmap_mode="r")
        ids = np.load(ds.proc / "desc_embedding_ids.npy")
        pos = pd.Series(np.arange(len(ids)), index=ids)
        for cid, desc in zip(study_df.cve_id, study_df.description.fillna("")):
            h = hashlib.sha256(desc.encode()).digest()
            if h in missing and h not in found and cid in pos.index:
                found[h] = np.asarray(emb[pos[cid]], np.float32)

    out = np.zeros((len(texts), 768), np.float32)
    for i, h in enumerate(hashes):
        if h in found:
            out[i] = found[h]
    return out


def score_receipt_batch(df, bundle, vectors=None):
    """Score a batch of receipt-predictor rows using the Day-0 receipt bundle."""
    from publication import predictors

    pub_df = predictors(df).copy()
    if vectors is None:
        vectors = load_cached_desc_vectors(pub_df["description"], dataset("real"))
    X = bundle["featurizer"].transform(pub_df).to_numpy(np.float32)
    Z = bundle["pca"].transform(np.asarray(vectors, np.float32))
    M = np.hstack([X, Z])
    raw = bundle["clf"].predict_proba(M)[:, 1]
    return bundle["stack"].predict_proba(stack_features(raw, df))[:, 1], raw


def _simulate_day0_masking(df, seed=42):
    """Mask enriched <=2023 records to approximate Day-0 NVD receipt missingness."""
    rng = np.random.default_rng(seed)
    out = df.copy()
    m_av = rng.random(len(out)) < 0.35
    for c in ("av", "ac", "pr", "ui", "scope", "c", "i", "a"):
        out.loc[m_av, c] = "unknown"
    out.loc[m_av, "cvss"] = np.nan
    out.loc[rng.random(len(out)) < 0.28, "cwe"] = 0
    out["n_refs"] = 2
    out["cvss_ver"] = np.where(out["cvss"].isna(), 0, 3)
    for tag in REF_PATTERNS:
        out[tag] = 0
    return out


def train_and_save():
    ds = dataset("real")
    ensure_dirs(ds)
    study = pd.read_parquet(ds.raw)
    ref_prof = reference_profile(study[study.published.dt.year <= 2023])

    pre24 = study[study.published.dt.year <= 2023].copy().reset_index(drop=True)
    y_pre24 = pre24["label"].to_numpy(int)
    pre24_m = _simulate_day0_masking(pre24, seed=42)

    s24 = study[study.published.dt.year == 2024].copy().reset_index(drop=True)
    s24 = attach_receipts(s24, ROOT / "data/raw/real/receipts", np.nan)
    from publication import predictors
    s24_pub = predictors(s24)
    y_24 = s24["label"].to_numpy(int)

    emb_study = np.load(ds.proc / "desc_embeddings.npy", mmap_mode="r")
    ids_study = np.load(ds.proc / "desc_embedding_ids.npy")
    pos_study = pd.Series(np.arange(len(ids_study)), index=ids_study)
    vecs_pre24 = np.asarray(emb_study[pos_study.loc[pre24.cve_id].to_numpy()], np.float32)
    vecs24 = load_cached_desc_vectors(s24_pub["description"], ds)

    cvss_med = float(pre24["cvss"].median())
    fz = ReceiptFeaturizer().fit(pre24_m, cvss_med)
    X_pre24 = fz.transform(pre24_m).to_numpy(np.float32)
    X_24 = fz.transform(s24_pub).to_numpy(np.float32)

    pca = PCA(n_components=TEXT_PCS, random_state=42).fit(vecs_pre24)
    M_pre24 = np.hstack([X_pre24, pca.transform(vecs_pre24)])
    M_24 = np.hstack([X_24, pca.transform(vecs24)])

    pw1 = float((y_pre24 == 0).sum() / max((y_pre24 == 1).sum(), 1))
    candidates = {
        "hgb_receipt": HistGradientBoostingClassifier(
            max_depth=4, learning_rate=0.05, max_iter=150, class_weight="balanced", random_state=42
        ),
        "xgb_receipt": XGBClassifier(
            n_estimators=300, max_depth=4, learning_rate=0.04, subsample=0.8, colsample_bytree=0.7,
            scale_pos_weight=pw1, eval_metric="aucpr", tree_method="hist", n_jobs=-1, random_state=42
        ),
    }

    val_scores = {}
    for key, est in candidates.items():
        est.fit(M_pre24, y_pre24)
        val_scores[key] = float(average_precision_score(y_24, est.predict_proba(M_24)[:, 1]))
        print(f"[receipt_model] 2024 validation AP ({key}): {val_scores[key]:.4f}", flush=True)

    best_key = max(candidates, key=lambda k: val_scores[k])

    def final_estimator(y):
        """The chosen architecture as refit on masked <=2023 + actual 2024 initial receipts (strictly pre-2025)."""
        if best_key == "hgb_receipt":
            return HistGradientBoostingClassifier(
                max_depth=4, learning_rate=0.05, max_iter=150, class_weight="balanced", random_state=42
            )
        return XGBClassifier(
            n_estimators=350, max_depth=4, learning_rate=0.04, subsample=0.8, colsample_bytree=0.7,
            scale_pos_weight=float((y == 0).sum() / max((y == 1).sum(), 1)), eval_metric="aucpr",
            tree_method="hist", n_jobs=-1, random_state=42
        )

    # The EPSS stacker must be fitted on scores from the model it is applied to. That model is refit with 2024 added,
    # so each 2024 quarter is scored by the same recipe trained on <=2023 plus the earlier 2024 quarters: forward in
    # time, like deployment. (Random folds mix weeks within 2024 and overstated the model: 2024 AP 0.077 vs 0.063.)
    quarter = s24["published"].dt.quarter.to_numpy()
    oof_24 = np.zeros(len(y_24))
    for q in (1, 2, 3, 4):
        tr, te = np.flatnonzero(quarter < q), np.flatnonzero(quarter == q)
        y_fold = np.concatenate([y_pre24, y_24[tr]])
        oof_24[te] = final_estimator(y_fold).fit(np.vstack([M_pre24, M_24[tr]]), y_fold).predict_proba(M_24[te])[:, 1]
        print(f"[receipt_model] forward 2024 scores, quarter {q}/4", flush=True)
    stacker = LogisticRegression(C=1.0, max_iter=1000).fit(stack_features(oof_24, s24), y_24)

    M_tr = np.vstack([M_pre24, M_24])
    y_tr = np.concatenate([y_pre24, y_24])
    clf = final_estimator(y_tr)
    clf.fit(M_tr, y_tr)

    bundle = {
        "key": best_key,
        "name": "HGB + CySecBERT + Receipt + EPSS" if best_key == "hgb_receipt" else "XGBoost + CySecBERT + Receipt + EPSS",
        "featurizer": fz,
        "pca": pca,
        "clf": clf,
        "stack": stacker,
        "stack_fitted_on": "2024 scores, each quarter from the final recipe trained on <=2023 plus earlier 2024 quarters",
        "reference_profile": ref_prof,
        "receipt_reference_profile": reference_profile(s24_pub),   # 2024 initial receipts, for drift monitoring
        "val_2024_ap": val_scores,
        "trained_through": "2024-12-31",
        "stack_coefficients": dict(zip(["model_logit", "epss_percentile", "epss_known"],
                                       np.round(stacker.coef_[0], 4).tolist())),
    }
    out_path = ds.proc / "receipt_model.joblib"
    joblib.dump(bundle, out_path)
    print(f"[receipt_model] saved {best_key} -> {out_path}", flush=True)
    return bundle


if __name__ == "__main__":
    from receipt_model import train_and_save as _main

    _main()
