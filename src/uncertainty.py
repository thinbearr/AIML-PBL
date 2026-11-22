"""Paired CVE bootstrap intervals, separate from variation across simulated inventories."""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, brier_score_loss


def inventory_intervals(runs, repeats=2000, seed=42):
    rng = np.random.default_rng(seed)
    results = []
    for budget, rows in runs.groupby("budget_frac"):
        paired = rows.pivot(index="inventory", columns="strategy", values="exposure_coverage_pct")
        gap = (paired.ml_ilp - paired.epss_ilp).to_numpy()
        means = rng.choice(gap, (repeats, len(gap)), replace=True).mean(axis=1)
        results.append({"budget_frac": float(budget), "mean_gap_points": float(gap.mean()),
                        "gap_ci95": np.quantile(means, [.025, .975]).tolist(), "inventories": len(gap)})
    return {"method": "paired bootstrap over inventory seeds, conditional on fixed CVEs and fitted model",
            "replicates": repeats, "seed": seed, "budgets": results}


def frozen_study(name="real"):
    import joblib
    from common import dataset
    from model import load_embeddings
    ds = dataset(name)
    raw = pd.read_parquet(ds.raw)
    scored = pd.read_parquet(ds.proc / "scored_cves.parquet")
    test = scored[scored.split == "test"]
    raw = raw.set_index("cve_id").loc[test.cve_id].reset_index()
    bundle = joblib.load(ds.proc / "model.joblib")
    emb = load_embeddings(ds, raw.cve_id)
    base = bundle["featurizer"].transform(raw)
    predictions = test[["cve_id", "label"]].reset_index(drop=True)
    predictions["epss"] = test.epss.to_numpy()
    predictions["planner"] = test.p_exploit.to_numpy()
    for key, pm in bundle["models"].items():
        predictions[key] = pm.raw(pm.matrix(base, emb if pm.uses_text else None))
    predictions.to_csv(ds.res / "test_predictions.csv", index=False)
    result = paired_intervals(predictions.label, {k: predictions[k].to_numpy() for k in predictions if k not in ("cve_id", "label")})
    (ds.res / "cve_uncertainty.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    result = inventory_intervals(pd.read_csv(ds.res / "backtest_runs.csv"))
    (ds.res / "inventory_uncertainty.json").write_text(json.dumps(result, indent=2), encoding="utf-8")


def paired_intervals(y, scores, reference="epss", repeats=2000, seed=42):
    y = np.asarray(y, int)
    groups = [np.flatnonzero(y == value) for value in (0, 1)]
    if any(len(g) == 0 for g in groups):
        raise ValueError("Both outcome classes are required for bootstrap intervals")
    rng = np.random.default_rng(seed)
    samples = {k: [] for k in scores}
    # Identical row resamples for every candidate, conditional on the observed class counts.
    for _ in range(repeats):
        idx = np.concatenate([rng.choice(g, len(g), replace=True) for g in groups])
        for key, score in scores.items():
            samples[key].append(average_precision_score(y[idx], np.asarray(score)[idx]))
    result = {}
    for key, score in scores.items():
        delta = np.asarray(samples[key]) - samples[reference]
        result[key] = {"pr_auc": float(average_precision_score(y, score)),
                       "brier": float(brier_score_loss(y, score)),
                       "pr_auc_ci95": np.quantile(samples[key], [.025, .975]).tolist(),
                       "paired_ap_gap": float(average_precision_score(y, score) - average_precision_score(y, scores[reference])),
                       "paired_ap_gap_ci95": np.quantile(delta, [.025, .975]).tolist()}
    return {"method": "paired stratified CVE bootstrap; conditional on observed class counts",
            "seed": seed, "replicates": repeats, "reference": reference, "n": len(y),
            "positives": int(y.sum()), "models": result,
            "limits": "Not training uncertainty or inventory uncertainty; CVEs may be correlated by vendor."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("predictions", type=Path)
    args = parser.parse_args()
    df = pd.read_csv(args.predictions)
    scores = {c: df[c].to_numpy() for c in df.columns if c not in ("cve_id", "label")}
    out = paired_intervals(df.label, scores)
    args.predictions.with_name("cve_uncertainty.json").write_text(json.dumps(out, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
