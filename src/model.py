"""Stage 3: cost-sensitive, calibrated exploit-probability models (synopsis Sec. 5.3.1)."""
import json
import joblib
import numpy as np
import pandas as pd
from scipy import sparse  # noqa: F401
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.base import clone
from sklearn.metrics import average_precision_score, brier_score_loss
from sklearn.model_selection import StratifiedKFold
from sklearn.tree import DecisionTreeClassifier, export_text
from common import load_config, ensure_dirs, dataset
from publication import predictors

CAT = ["av", "ac", "pr", "ui", "scope", "c", "i", "a"]


def split_masks(df, cfg):
    d = cfg["data"]
    tr = df["published"] <= pd.Timestamp(d["train_end"])
    va = (df["published"] > pd.Timestamp(d["train_end"])) & (df["published"] <= pd.Timestamp(d["val_end"]))
    te = df["published"] > pd.Timestamp(d["val_end"])
    return tr, va, te


class Featurizer:
    """Only publication-time information; statistics are fitted on the training period."""

    def fit(self, df, cfg):
        m = cfg["model"]
        # EPSS at decision time (real data only): allowed as a feature because it is known when the patch decision
        # is made. Off for the synthetic study, where EPSS is a noisy copy of the hidden ground truth.
        self.use_epss = bool(m.get("epss_feature", False))
        self.cvss_median = float(df.cvss.median()) if df.cvss.notna().any() else 5.0
        self.top_cwe = df["cwe"].value_counts().head(m["top_cwe"]).index.tolist()
        self.vendor_f = df["vendor"].value_counts(normalize=True).to_dict()
        self.prod_f = df["product"].value_counts(normalize=True).to_dict()
        texts = df["description"].fillna("")
        self.tfidf = TfidfVectorizer(max_features=m["tfidf_terms"], stop_words="english")
        try:
            self.tfidf.fit(texts)
        except ValueError as exc:
            if "empty vocabulary" not in str(exc):
                raise
            self.tfidf.fit(["missingdescription"])
        self.cols = list(self.transform(df).columns)
        return self

    def transform(self, df):
        parts = [pd.get_dummies(df[CAT].astype(str), dtype=float).reset_index(drop=True)]
        extra = {"cvss": df["cvss"].fillna(getattr(self, "cvss_median", 5.0)).to_numpy(), "vendor_freq": df["vendor"].map(self.vendor_f).fillna(0).to_numpy(),
                 "product_freq": df["product"].map(self.prod_f).fillna(0).to_numpy(), "n_refs": df["n_refs"].to_numpy()}
        if getattr(self, "use_epss", False):
            extra["epss"] = df["epss"].to_numpy(float)
            extra["epss_known"] = df["epss_known"].to_numpy(float)
        for w in self.top_cwe:
            extra[f"cwe_{w}"] = (df["cwe"] == w).astype(float).to_numpy()
        T = self.tfidf.transform(df["description"]).toarray()
        for k, name in enumerate(self.tfidf.get_feature_names_out()):
            extra[f"tf_{name}"] = T[:, k]
        X = pd.concat(parts + [pd.DataFrame(extra)], axis=1)
        X = X.reset_index(drop=True)
        if hasattr(self, "cols"):
            X = X.reindex(columns=self.cols, fill_value=0.0)
        return X


def stack_features(rf_raw, df):
    """Inputs of the EPSS stacker: forest log-odds, EPSS percentile at decision time, and whether EPSS was known."""
    p = np.clip(np.asarray(rf_raw, float), 1e-4, 1 - 1e-4)
    known = df["epss_known"].to_numpy(float)
    return np.column_stack([np.log(p / (1 - p)), df["epss_pct"].to_numpy(float) * known, known])


def recall_at_k(y, score, k=100):
    idx = np.argsort(-np.asarray(score), kind="stable")[:k]
    return float(np.asarray(y)[idx].sum() / max(np.asarray(y).sum(), 1))


def best_threshold(y, p, c_fn, c_fp):
    ts = np.unique(np.quantile(p, np.linspace(0, 1, 400)))
    costs = [c_fn * ((p < t) & (y == 1)).sum() + c_fp * ((p >= t) & (y == 0)).sum() for t in ts]
    return float(ts[int(np.argmin(costs))])


def expected_cost(y, p, t, c_fn, c_fp):
    return float(c_fn * ((p < t) & (y == 1)).sum() + c_fp * ((p >= t) & (y == 0)).sum())


TEXT_PCS = 64      # CySecBERT 768-d description vectors are reduced to this many principal components
NAMES = {"logreg": "Logistic regression", "decision_tree": "Decision tree", "random_forest": "Random Forest",
         "gradient_boosting": "Gradient boosting", "xgboost": "XGBoost",
         "rf_bert": "Random Forest + CySecBERT", "xgboost_bert": "XGBoost + CySecBERT",
         "bert_logreg": "CySecBERT linear probe"}


class PlannerModel:
    """The classifier behind the planner's probability, with the text pipeline it needs.

    matrix(X_base, emb) appends the CySecBERT principal components when the model uses text; raw(X) returns the
    classifier's score. Calibration (isotonic) or the EPSS stacker is applied on top of raw()."""

    def __init__(self, key, clf, pca=None, scaler=None):
        self.key, self.clf, self.pca, self.scaler = key, clf, pca, scaler

    @property
    def uses_text(self):
        return self.pca is not None

    @property
    def name(self):
        return NAMES.get(self.key, self.key)

    def matrix(self, X_base, emb=None):
        X_base = X_base.reset_index(drop=True)
        if self.pca is None:
            return X_base
        Z = self.pca.transform(np.asarray(emb, np.float32))
        return pd.concat([X_base, pd.DataFrame(Z, columns=[f"bert_{k}" for k in range(Z.shape[1])])], axis=1)

    def raw(self, X):
        if self.scaler is not None:
            X = self.scaler.transform(X)
        return self.clf.predict_proba(X)[:, 1]


def export_models(fitted, metrics, proc):
    """Save every trained model on its own: models/<key>.joblib (a PlannerModel: classifier + scaler + text PCA) and
    models/<key>.json (its scores, features and how to use it). model.joblib keeps the full bundle the server loads."""
    out = proc / "models"
    out.mkdir(parents=True, exist_ok=True)
    planner = metrics.get("planner", {})
    for key, pm in fitted.items():
        joblib.dump(pm, out / f"{key}.joblib")
        m = metrics.get(key, {})
        card = {"key": key, "name": NAMES.get(key, key), "classifier": type(pm.clf).__name__,
                "uses_cysecbert_text": pm.uses_text, "standardised_inputs": pm.scaler is not None,
                "features": m.get("features"),
                "metrics": {k: m.get(k) for k in ("fold_a_pr_auc", "val_pr_auc", "selection_score", "pr_auc",
                                                  "recall@100", "brier_raw", "brier_calibrated")},
                "chosen_for_planner": planner.get("base_model") == key,
                "usage": "pm = joblib.load(path); X = pm.matrix(featurizer.transform(cves_df), embeddings_or_None); "
                         "p = pm.raw(X)  # featurizer = joblib.load('model.joblib')['featurizer']"}
        (out / f"{key}.json").write_text(json.dumps(card, indent=2), encoding="utf-8")
    return out


def load_embeddings(ds, cve_ids):
    """CySecBERT description vectors (src/text_embed.py) in the order of cve_ids, or None if not computed."""
    f, fid = ds.proc / "desc_embeddings.npy", ds.proc / "desc_embedding_ids.npy"
    if not f.exists():
        return None
    emb, ids = np.load(f, mmap_mode="r"), np.load(fid)
    pos = pd.Series(np.arange(len(ids)), index=ids)
    missing = ~pd.Index(cve_ids).isin(pos.index)
    if missing.any():
        raise SystemExit(f"{int(missing.sum())} CVEs have no description embedding. Re-run python src/text_embed.py")
    return np.asarray(emb[pos.loc[list(cve_ids)].to_numpy()], np.float32)


def fold_local_oof(df, y, cfg, estimator, key, embeddings=None, scaled=False):
    """Fit vocabulary, frequencies, missing-value median and PCA on each training fold only."""
    from sklearn.decomposition import PCA
    from sklearn.preprocessing import StandardScaler
    out = np.empty(len(df))
    for fit, pred in StratifiedKFold(5, shuffle=True, random_state=cfg["seed"]).split(df, y):
        fz = Featurizer().fit(df.iloc[fit], cfg)
        pca = (PCA(n_components=min(TEXT_PCS, len(fit), embeddings.shape[1]), random_state=cfg["seed"])
               .fit(embeddings[fit])) if embeddings is not None else None
        pm = PlannerModel(key, clone(estimator), pca)
        a = pm.matrix(fz.transform(df.iloc[fit]), embeddings[fit] if pca else None)
        b = pm.matrix(fz.transform(df.iloc[pred]), embeddings[pred] if pca else None)
        if key.startswith("xgboost"):
            pm.clf.set_params(scale_pos_weight=float((y[fit] == 0).sum() / max((y[fit] == 1).sum(), 1)))
        pm.scaler = StandardScaler().fit(a) if scaled else None
        pm.clf.fit(pm.scaler.transform(a) if scaled else a, y[fit])
        out[pred] = pm.raw(b)
    return out


def main(name=None):
    from sklearn.decomposition import PCA
    from sklearn.preprocessing import StandardScaler
    ds = dataset(name)
    ensure_dirs(ds)
    PROC, RES = ds.proc, ds.res
    cfg = load_config(ds.name)
    seed = cfg["seed"]
    mc = cfg["model"]
    df = pd.read_parquet(ds.raw)
    feature_df = predictors(df)
    tr, va, te = split_masks(df, cfg)
    TR, VA, TE = tr.to_numpy(), va.to_numpy(), te.to_numpy()
    fz = Featurizer().fit(feature_df[tr], cfg)
    X = fz.transform(feature_df)
    y = df["label"].to_numpy()
    ytr, yva, yte = y[TR], y[VA], y[TE]
    pos_weight = float((ytr == 0).sum() / max((ytr == 1).sum(), 1))

    # Optional deep-learning text features: CySecBERT description vectors -> PCA fitted on the training years.
    emb = load_embeddings(ds, df["cve_id"]) if mc.get("text_embeddings") else None
    text_info, pca = None, None
    if emb is not None:
        pca = PCA(n_components=TEXT_PCS, random_state=seed).fit(emb[TR])
        Xt = PlannerModel("text", None, pca).matrix(X, emb)
        text_info = {"encoder": "markusbayer/CySecBERT", "parameters": "109.5M", "pooling": "mean of last hidden states",
                     "max_tokens": 128, "dimensions": int(emb.shape[1]), "pca_components": TEXT_PCS,
                     "pca_variance_explained": round(float(pca.explained_variance_ratio_.sum()), 4)}
    else:
        Xt = None

    def xgb():
        from xgboost import XGBClassifier
        return XGBClassifier(n_estimators=500, max_depth=5, learning_rate=0.05, subsample=0.8, colsample_bytree=0.8,
                             min_child_weight=2, scale_pos_weight=pos_weight, eval_metric="aucpr",
                             tree_method="hist", n_jobs=-1, random_state=seed)

    def forest():
        return RandomForestClassifier(n_estimators=mc["rf_trees"], min_samples_leaf=mc["rf_min_leaf"],
                                      class_weight="balanced_subsample", n_jobs=-1, random_state=seed)

    # name -> (estimator, feature matrix, standardise first)
    specs = {
        "logreg": (LogisticRegression(max_iter=2000, class_weight="balanced", C=0.5), X, True),
        "decision_tree": (DecisionTreeClassifier(max_depth=mc["dt_depth"], min_samples_leaf=20,
                                                 class_weight="balanced", random_state=seed), X, False),
        "random_forest": (forest(), X, False),
        "gradient_boosting": (HistGradientBoostingClassifier(max_depth=4, learning_rate=0.06, max_iter=200,
                                                             class_weight="balanced", random_state=seed), X, False),
        "xgboost": (xgb(), X, False),
    }
    if Xt is not None:
        specs.update({"rf_bert": (forest(), Xt, False), "xgboost_bert": (xgb(), Xt, False),
                      "bert_logreg": (LogisticRegression(max_iter=3000, class_weight="balanced", C=0.05), Xt, True)})

    metrics, calibrators, probs, raws, fitted = {}, {}, {}, {}, {}
    for key, (est, M, scaled) in specs.items():
        scaler = StandardScaler().fit(M[TR]) if scaled else None
        Mx = scaler.transform(M) if scaled else M
        est.fit(Mx[TR], ytr)
        raw = est.predict_proba(Mx)[:, 1]
        iso = IsotonicRegression(out_of_bounds="clip", y_min=0, y_max=1).fit(raw[VA], yva)
        cal = np.clip(iso.predict(raw), 1e-5, 1)
        thr = best_threshold(yva, cal[VA], mc["cost_fn"], mc["cost_fp"])
        metrics[key] = {
            "pr_auc": float(average_precision_score(yte, raw[TE])), "recall@100": recall_at_k(yte, raw[TE], 100),
            "val_pr_auc": float(average_precision_score(yva, raw[VA])),
            "brier_raw": float(brier_score_loss(yte, np.clip(raw[TE], 0, 1))),
            "brier_calibrated": float(brier_score_loss(yte, cal[TE])), "threshold": thr,
            "expected_cost": expected_cost(yte, cal[TE], thr, mc["cost_fn"], mc["cost_fp"]),
            "features": int(M.shape[1]), "uses_text": M is Xt}
        calibrators[key], probs[key], raws[key] = iso, cal, raw
        fitted[key] = PlannerModel(key, est, pca if M is Xt else None, scaler)
        print(f"[model] {NAMES[key]:28s} val PR-AUC {metrics[key]['val_pr_auc']:.3f}  test PR-AUC {metrics[key]['pr_auc']:.3f}")

    # Planner model: rolling temporal validation. Besides the validation year (fold B: train <= train_end, score
    # the validation year), each candidate is refitted from scratch on the years before train_end (fold A:
    # featurizer, text PCA and model fitted on <= train_end - 1 year, scored on the final training year).
    # The choice is the best mean PR-AUC over both folds; the test year plays no part in it. A single validation
    # year let XGBoost win on 2023 and then fall back on 2024 (first real-data run), so one year is not enough.
    candidates = [k for k in specs if k != "decision_tree"]
    end_b = pd.Timestamp(cfg["data"]["train_end"])
    end_a = end_b - pd.DateOffset(years=1)
    trA = (df["published"] <= end_a).to_numpy()
    vaA = ((df["published"] > end_a) & (df["published"] <= end_b)).to_numpy()
    fzA = Featurizer().fit(feature_df[trA], cfg)
    XA = fzA.transform(feature_df)
    XtA = None
    if emb is not None:
        pcaA = PCA(n_components=TEXT_PCS, random_state=seed).fit(emb[trA])
        XtA = PlannerModel("text", None, pcaA).matrix(XA, emb)
    for key in candidates:
        est0, M0, scaled0 = specs[key]
        MA = XtA if M0 is Xt and Xt is not None else XA
        sc = StandardScaler().fit(MA[trA]) if scaled0 else None
        tf = (lambda A: sc.transform(A)) if scaled0 else (lambda A: A)
        foldA = clone(est0)
        if (mc.get("stress_selection") or ds.name == "publication") and key.startswith("xgboost"):
            foldA.set_params(scale_pos_weight=float((y[trA] == 0).sum() / (y[trA] == 1).sum()))
        foldA.fit(tf(MA[trA]), y[trA])
        rawA = foldA.predict_proba(tf(MA[vaA]))[:, 1]
        metrics[key]["fold_a_pr_auc"] = float(average_precision_score(y[vaA], rawA))
        metrics[key]["selection_score"] = (metrics[key]["fold_a_pr_auc"] + metrics[key]["val_pr_auc"]) / 2
        if mc.get("stress_selection"):
            from validation import stress_matrix
            stress_a = stress_matrix(MA[vaA], fzA.prod_f.get("unknown", 0.), seed + end_b.year)
            stress_b = stress_matrix(M0[VA], fz.prod_f.get("unknown", 0.), seed + end_b.year + 1)
            ap_a = average_precision_score(y[vaA], foldA.predict_proba(tf(stress_a))[:, 1])
            ap_b = average_precision_score(yva, fitted[key].raw(stress_b))
            metrics[key].update(stressed_a_pr_auc=float(ap_a), stressed_b_pr_auc=float(ap_b))
            metrics[key]["selection_score"] = float((2 * metrics[key]["selection_score"] + ap_a + ap_b) / 4)
        print(f"[select] {NAMES[key]:28s} {end_a.year + 1} PR-AUC {metrics[key]['fold_a_pr_auc']:.3f}  "
              f"{end_b.year + 1} PR-AUC {metrics[key]['val_pr_auc']:.3f}  mean {metrics[key]['selection_score']:.3f}")
    best = max(candidates, key=lambda k: metrics[k]["selection_score"])
    planner = fitted[best]
    est, M, scaled = specs[best]

    # Training-period CVEs get out-of-fold scores. In-sample scores are overconfident, and uploaded inventories with
    # old software versions attach training-period CVEs. Test-period scores are unchanged.
    tr_idx = np.flatnonzero(TR)
    raw_oof = fold_local_oof(feature_df[tr], ytr, cfg, est, best,
                             emb[TR] if planner.uses_text else None, scaled)
    planner_raw = raws[best].copy()
    planner_raw[TR] = raw_oof

    # Real data: stack the planner model with EPSS at decision time (3-parameter logistic model fitted on the
    # validation year; the test year stays untouched).
    stacker = None
    if mc.get("stack_epss"):
        Z = stack_features(planner_raw, df)
        stacker = LogisticRegression(C=1.0, max_iter=1000).fit(Z[VA], yva)
        p_plan = stacker.predict_proba(Z)[:, 1]
    else:
        p_plan = np.clip(calibrators[best].predict(planner_raw), 1e-5, 1)
    thr = best_threshold(yva, p_plan[VA], mc["cost_fn"], mc["cost_fp"])
    metrics["planner"] = {
        "pr_auc": float(average_precision_score(yte, p_plan[TE])), "recall@100": recall_at_k(yte, p_plan[TE], 100),
        "val_pr_auc": float(average_precision_score(yva, p_plan[VA])),
        "brier_calibrated": float(brier_score_loss(yte, p_plan[TE])), "threshold": thr,
        "expected_cost": expected_cost(yte, p_plan[TE], thr, mc["cost_fn"], mc["cost_fp"]),
        "base_model": best, "name": planner.name + (" + EPSS" if stacker else ""), "stacked_with_epss": bool(stacker),
        "train_scores": "5-fold out-of-fold; all preprocessing fitted within each fold"}
    if stacker is not None:
        metrics["planner"]["coefficients"] = dict(zip(["model_logit", "epss_percentile", "epss_known"],
                                                      np.round(stacker.coef_[0], 4).tolist()))

    for key, s in {"cvss_baseline": df["cvss"].to_numpy()[TE], "epss_baseline": df["epss"].to_numpy()[TE]}.items():
        metrics[key] = {"pr_auc": float(average_precision_score(yte, s)), "recall@100": recall_at_k(yte, s, 100)}
    metrics["_meta"] = {"n_train": int(tr.sum()), "n_val": int(va.sum()), "n_test": int(te.sum()),
                        "test_positives": int(yte.sum()), "cost_ratio_fn_fp": f"{mc['cost_fn']}:{mc['cost_fp']}",
                        "data": ds.label, "dataset": ds.name, "planner_model": metrics["planner"]["name"],
                        "model_names": NAMES, "text_model": text_info,
                        "selection": "planner base model = best mean PR-AUC over two rolling validation years",
                        "selection_years": [int(end_a.year + 1), int(end_b.year + 1)]}
    if mc.get("stress_selection"):
        metrics["_meta"]["selection"] = "mean normal and 20% missing-product PR-AUC over two rolling validation years"
    if ds.manifest and ds.manifest.exists():
        metrics["_meta"]["sources"] = json.loads(ds.manifest.read_text(encoding="utf-8"))

    # cost-ratio sensitivity (synopsis 5.3.1): threshold + expected cost for several FN:FP ratios
    sens = []
    for r in (10, 25, 50, 100, 200):
        t = best_threshold(yva, p_plan[VA], r, 1)
        sens.append({"fn_fp_ratio": r, "threshold": t, "test_expected_cost": expected_cost(yte, p_plan[TE], t, r, 1),
                     "test_flagged": int((p_plan[TE] >= t).sum())})
    pd.DataFrame(sens).to_csv(RES / "cost_sensitivity.csv", index=False)

    scored = df[["cve_id", "published", "product", "vendor", "ptype", "cvss", "epss", "label",
                 "kev_date", "cwe", "description", "c", "i", "a", "av"]].copy()
    scored["p_exploit"] = p_plan
    scored["p_decision_tree"] = probs["decision_tree"]
    scored["p_logreg"] = probs["logreg"]
    scored["p_gboost"] = probs["gradient_boosting"]
    scored["split"] = np.where(tr, "train", np.where(va, "val", "test"))
    scored.to_parquet(PROC / "scored_cves.parquet", index=False)

    rf = specs["random_forest"][0]
    imp_model = planner.clf if hasattr(planner.clf, "feature_importances_") else rf
    imp_cols = list(M.columns) if imp_model is planner.clf else list(X.columns)
    imp = pd.DataFrame({"feature": imp_cols, "importance": imp_model.feature_importances_}).sort_values(
        "importance", ascending=False)
    imp.head(25).to_csv(RES / "feature_importance.csv", index=False)
    with open(RES / "decision_tree.txt", "w", encoding="utf-8") as f:
        f.write(export_text(specs["decision_tree"][0], feature_names=list(X.columns), max_depth=4))
    # reliability curve of the planner probabilities on test (10 quantile bins)
    pt = p_plan[TE]
    bins = pd.qcut(pt, 10, duplicates="drop")
    rel = pd.DataFrame({"p": pt, "y": yte}).groupby(bins, observed=True).mean().reset_index(drop=True)
    rel.columns = ["mean_predicted", "observed_rate"]
    rel.to_csv(RES / "calibration_curve.csv", index=False)
    test_predictions = df.loc[te, ["cve_id", "label"]].copy()
    for key, raw in raws.items():
        test_predictions[key] = raw[TE]
    test_predictions["planner"] = p_plan[TE]
    test_predictions["epss"] = df.loc[te, "epss"]
    test_predictions.to_csv(RES / "test_predictions.csv", index=False)
    json.dump(metrics, open(RES / "model_metrics.json", "w"), indent=2)
    joblib.dump({"featurizer": fz, "rf": rf, "dt": specs["decision_tree"][0], "iso": calibrators[best],
                 "planner": planner, "stack": stacker, "models": fitted},
                PROC / "model.joblib")
    export_models(fitted, metrics, PROC)

    print(f"[model] planner = {metrics['planner']['name']} (chosen by rolling temporal validation)")
    print(f"[model] test-period metrics ({ds.label})")
    print(pd.DataFrame({k: v for k, v in metrics.items() if k != "_meta"}).T[
        ["pr_auc", "recall@100", "brier_calibrated"]].astype(float).round(4).to_string())


if __name__ == "__main__":
    main()
