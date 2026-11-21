"""Rolling validation diagnostics for the fixed real study."""
import argparse
import json

import joblib
import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.decomposition import PCA
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.preprocessing import StandardScaler

from common import dataset, load_config
from model import Featurizer, PlannerModel, TEXT_PCS, load_embeddings, stack_features


def stress_matrix(matrix, unknown_frequency, seed):
    stressed = matrix.copy()
    rows = np.random.default_rng(seed).choice(len(matrix), round(.2 * len(matrix)), replace=False)
    stressed.iloc[rows, stressed.columns.get_loc("product_freq")] = unknown_frequency
    stressed.iloc[rows, stressed.columns.get_loc("vendor_freq")] = 0.
    return stressed


def validation_fold(ds, cfg, bundle, year, keys, stress=False):
    """Fit preprocessing and classifiers strictly before the validation year, or reuse the saved final fit."""
    df = pd.read_parquet(ds.raw)
    df = df[df.published.dt.year <= year].reset_index(drop=True)
    train = df.published.dt.year < year
    valid = ~train
    final = year == pd.Timestamp(cfg["data"]["val_end"]).year
    fz = bundle["featurizer"] if final else Featurizer().fit(df[train], cfg)
    x = fz.transform(df)
    text = None
    if any(bundle["models"][key].uses_text for key in keys):
        emb = load_embeddings(ds, df.cve_id)
        pca = next(pm.pca for pm in bundle["models"].values() if pm.uses_text) if final else (
            PCA(n_components=TEXT_PCS, random_state=cfg["seed"]).fit(emb[train]))
        text = PlannerModel("text", None, pca).matrix(x, emb)
        del emb
    scores = {}
    for key in keys:
        template = bundle["models"][key]
        matrix = text if template.uses_text else x
        if final:
            pm = template
        else:
            est = clone(template.clf)
            if key.startswith("xgboost"):
                labels = df.loc[train, "label"]
                est.set_params(scale_pos_weight=float((labels == 0).sum() / (labels == 1).sum()))
            scaler = StandardScaler().fit(matrix[train]) if template.scaler is not None else None
            est.fit(scaler.transform(matrix[train]) if scaler else matrix[train], df.label[train])
            pm = PlannerModel(key, est, scaler=scaler)
        normal = matrix[valid]
        scores[key] = {"normal": pm.raw(normal)}
        if stress:
            altered = stress_matrix(normal, fz.prod_f.get("unknown", 0.), cfg["seed"] + year)
            scores[key]["stressed"] = pm.raw(altered)
    return df[valid], scores


def stress_experiment():
    ds, cfg = dataset("real"), load_config("real")
    bundle = joblib.load(ds.proc / "model.joblib")
    keys = [k for k in bundle["models"] if k != "decision_tree"]
    rows = {key: {} for key in keys}
    for year in (2022, 2023):
        val, predictions = validation_fold(ds, cfg, bundle, year, keys, stress=True)
        for key, pair in predictions.items():
            for condition, raw in pair.items():
                rows[key][f"{year}_{condition}"] = float(average_precision_score(val.label, raw))
    for row in rows.values():
        row["validation_mean"] = float(np.mean(list(row.values())))
    winner = max(keys, key=lambda k: rows[k]["validation_mean"])
    # Only the validation-selected model is now evaluated on the held-out year.
    df = pd.read_parquet(ds.raw)
    test = df[df.published.dt.year == 2024]
    pm = bundle["models"][winner]
    emb = load_embeddings(ds, test.cve_id) if pm.uses_text else None
    raw = pm.raw(pm.matrix(bundle["featurizer"].transform(test), emb))
    stack = LogisticRegression(C=1., max_iter=1000).fit(stack_features(predictions[winner]["normal"], val), val.label)
    p = stack.predict_proba(stack_features(raw, test))[:, 1]
    report = {"seed": cfg["seed"], "fraction": .2, "folds": rows, "selected": winner,
              "test_pr_auc": float(average_precision_score(test.label, raw)),
              "test_stacked_pr_auc": float(average_precision_score(test.label, p))}
    path = ds.res / "model_metrics.json"
    metrics = json.loads(path.read_text())
    metrics["_meta"]["stress_experiment"] = report
    path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stress", action="store_true", required=True)
    parser.parse_args()
    stress_experiment()
