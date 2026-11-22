"""Recompute only training-row probabilities with fold-local preprocessing; keep fitted deployment model frozen."""
import json
import joblib
import numpy as np
import pandas as pd

from common import dataset, load_config
from model import fold_local_oof, load_embeddings, stack_features


def main():
    ds, cfg = dataset("real"), load_config("real")
    df = pd.read_parquet(ds.raw)
    train = df.published <= pd.Timestamp(cfg["data"]["train_end"])
    bundle = joblib.load(ds.proc / "model.joblib")
    pm = bundle["planner"]
    emb = load_embeddings(ds, df.loc[train, "cve_id"]) if pm.uses_text else None
    raw = fold_local_oof(df[train], df.loc[train, "label"].to_numpy(), cfg, pm.clf, pm.key, emb, pm.scaler is not None)
    probs = (bundle["stack"].predict_proba(stack_features(raw, df[train]))[:, 1] if bundle.get("stack") is not None
             else np.clip(bundle["iso"].predict(raw), 1e-5, 1))
    scored = pd.read_parquet(ds.proc / "scored_cves.parquet")
    mapping = pd.Series(probs, index=df.loc[train, "cve_id"])
    mask = scored.split.eq("train")
    scored.loc[mask, "p_exploit"] = scored.loc[mask, "cve_id"].map(mapping).to_numpy()
    scored.to_parquet(ds.proc / "scored_cves.parquet", index=False)
    metrics = json.loads((ds.res / "model_metrics.json").read_text())
    metrics["planner"]["train_scores"] = "5-fold out-of-fold; vocabulary, frequency, median and PCA fitted within each fold; calibration remains fitted on validation"
    (ds.res / "model_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print("Training scores corrected; fitted model and held-out scores unchanged.", flush=True)
    import simulate, evaluate
    simulate.main("real")
    evaluate.main("real")


if __name__ == "__main__":
    main()
