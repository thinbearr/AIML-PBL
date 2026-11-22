"""Refresh the operational CVE catalogue. Pass --retrain to rebuild the fixed study first."""
import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

import build_real
import ingest_real
from common import ROOT, dataset, load_config
from model import stack_features
from publication import attach_receipts, predictors
from text_embed import cached_vectors


def score_batch(df, bundle, embeddings):
    planner = bundle["planner"]
    base = bundle["featurizer"].transform(predictors(df))
    matrix = planner.matrix(base, embeddings)
    raw = planner.raw(matrix)
    scored = df.copy()
    if bundle.get("stack") is not None:
        scored["p_exploit"] = bundle["stack"].predict_proba(stack_features(raw, df))[:, 1]
    else:
        scored["p_exploit"] = np.clip(bundle["iso"].predict(raw), 1e-5, 1)
    if planner.uses_text:
        scored["text_pcs"] = list(matrix.filter(regex="^bert_").to_numpy(np.float32))
    scored["split"] = np.where(scored.label.isna(), "unlabelled", "post_study")
    return scored


def rescore():
    ds, cfg = dataset("real"), load_config("real")
    nvd = build_real.read_records(live=True)
    if not nvd.empty:
        # An NVD publication-date correction can cross the study boundary. The frozen
        # study retains ownership of its original IDs and their out-of-fold scores.
        study_ids = pd.read_parquet(ds.raw, columns=["cve_id"]).cve_id
        nvd = nvd[(nvd.published > "2024-12-31") & ~nvd.id.isin(study_ids)]
    model_path = ds.proc / "model.joblib"
    model_hash = hashlib.sha256(model_path.read_bytes()).hexdigest()
    catalog = json.loads((build_real.REAL / "kev.json").read_text(encoding="utf-8"))
    snaps = sorted(build_real.REAL.glob("epss/epss_*.csv.gz"))
    scored = pd.DataFrame()
    if not nvd.empty:
        df = build_real.label_outcomes(build_real.features(nvd), catalog, cfg)
        df = build_real.add_epss(df, snaps, live=True)
        bundle = joblib.load(model_path)
        train = pd.read_parquet(ds.raw, columns=["published", "cvss"])
        median = train.loc[train.published <= pd.Timestamp(cfg["data"]["train_end"]), "cvss"].median()
        df = attach_receipts(df, build_real.REAL / "receipts", median)
        vectors = cached_vectors(df.pub_description, ds)
        scored = pd.concat([score_batch(df.iloc[i:i + 4096], bundle, vectors[i:i + 4096])
                            for i in range(0, len(df), 4096)], ignore_index=True)
        ranges = build_real.version_ranges(nvd, df)
        cols = list(ranges.columns.drop("cve_id"))
        grouped = {cid: group[cols].to_dict("records") for cid, group in ranges.groupby("cve_id")}
        scored["affected"] = [grouped.get(cid, []) for cid in scored.cve_id]
    scored.attrs.update(model_sha256=model_hash, kev_release=catalog["dateReleased"],
                        epss_latest=snaps[-1].name[5:15] if snaps else None)
    target = ds.proc / "live_cves.parquet"
    with tempfile.NamedTemporaryFile(dir=target.parent, suffix=".tmp", delete=False) as tmp:
        path = Path(tmp.name)
    try:
        scored.to_parquet(path, index=False)
        path.replace(target)
    finally:
        path.unlink(missing_ok=True)
    print(f"Published {len(scored):,} post-study CVEs to {target}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--retrain", action="store_true")
    args = parser.parse_args()
    ingest_real.main()
    if not args.retrain and (build_real.REAL / "epss/epss_2024-12-01.csv.gz").exists():
        manifest = json.loads(dataset("real").manifest.read_text(encoding="utf-8"))
        if "2024-12-01" not in manifest["epss"].get("dates", []):
            print("The December 2024 EPSS snapshot is available. Run with --retrain to rebuild the study.")
    if args.retrain:
        subprocess.run([sys.executable, str(ROOT / "run_pipeline.py"), "--dataset", "real"], check=True)
    else:
        rescore()


if __name__ == "__main__":
    with ingest_real.refresh_lock():
        main()
