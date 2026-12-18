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
from drift import assess_drift, reference_profile
from model import stack_features
from publication import attach_receipts, predictors
from receipt_model import load_cached_desc_vectors, score_receipt_batch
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
    all_records = build_real.read_records(operational=True, include_removed=True)
    removed = all_records.loc[all_records.get("removed", pd.Series(False, index=all_records.index)).eq(True), "id"].tolist()
    nvd = all_records[~all_records.id.isin(removed)].copy()
    study_ids = pd.read_parquet(ds.raw, columns=["cve_id"]).cve_id
    corrections = build_real.features(nvd[nvd.id.isin(study_ids)])
    study = pd.read_parquet(ds.raw).set_index("cve_id")
    compare = corrections.set_index("cve_id")
    columns = [c for c in compare if c in study and c not in ("published",)]
    changed = compare[columns].astype(str).ne(study.reindex(compare.index)[columns].astype(str)).any(axis=1)
    corrections = corrections[corrections.cve_id.isin(changed.index[changed])]
    if not nvd.empty:
        # An NVD publication-date correction can cross the study boundary. The frozen
        # study retains ownership of its original IDs and their out-of-fold scores.
        nvd = nvd[~nvd.id.isin(study_ids)]
    model_path = ds.proc / "model.joblib"
    model_hash = hashlib.sha256(model_path.read_bytes()).hexdigest()
    receipt_path = ds.proc / "receipt_model.joblib"
    receipt_hash = hashlib.sha256(receipt_path.read_bytes()).hexdigest() if receipt_path.exists() else None
    catalog = json.loads((build_real.REAL / "kev.json").read_text(encoding="utf-8"))
    snaps = sorted(build_real.REAL.glob("epss/epss_*.csv.gz"))
    scored = pd.DataFrame()
    drift_report = receipt_drift = None
    model_route = "legacy_model"
    if not nvd.empty:
        df = build_real.label_outcomes(build_real.features(nvd), catalog, cfg)
        df = build_real.add_epss(df, snaps, live=True)
        bundle = joblib.load(model_path)
        train = pd.read_parquet(ds.raw, columns=["published", "cvss", "vendor", "product", "av", "cwe", "n_refs"])
        train_slice = train[train.published <= pd.Timestamp(cfg["data"]["train_end"])]
        median = train_slice["cvss"].median()
        df = attach_receipts(df, build_real.REAL / "receipts", median)
        drift_report = assess_drift(reference_profile(train_slice), predictors(df))
        if drift_report["drift_detected"] and receipt_path.exists():
            rbundle = joblib.load(receipt_path)
            rvecs = load_cached_desc_vectors(df.pub_description, ds)
            probs, _ = score_receipt_batch(df, rbundle, rvecs)
            scored = df.copy()
            scored["p_exploit"] = probs
            scored["split"] = np.where(scored.label.isna(), "unlabelled", "post_study")
            model_route = rbundle["name"]
            if "receipt_reference_profile" in rbundle:   # shift against the receipts the routed model was trained on
                receipt_drift = assess_drift(rbundle["receipt_reference_profile"], predictors(df))
        else:
            vectors = cached_vectors(df.pub_description, ds) if bundle["planner"].uses_text else None
            scored = pd.concat([score_batch(df.iloc[i:i + 4096], bundle, vectors[i:i + 4096] if vectors is not None else None)
                                for i in range(0, len(df), 4096)], ignore_index=True)
        ranges = build_real.version_ranges(nvd, df)
        cols = list(ranges.columns.drop("cve_id"))
        grouped = {cid: group[cols].to_dict("records") for cid, group in ranges.groupby("cve_id")}
        scored["affected"] = [grouped.get(cid, []) for cid in scored.cve_id]
    from datetime import datetime, timezone
    scored.attrs.update(model_sha256=model_hash, receipt_model_sha256=receipt_hash,
                        model_route=model_route, drift_report=drift_report, receipt_drift_report=receipt_drift,
                        kev_release=catalog["dateReleased"],
                        refreshed_at=datetime.now(timezone.utc).isoformat(), removed_cves=removed,
                        epss_latest=snaps[-1].name[5:15] if snaps else None)
    target = ds.proc / "live_cves.parquet"
    # Store corrections in the same atomic artifact, so readers cannot mix generations.
    scored.attrs["study_corrections"] = corrections.assign(published=lambda d: d.published.astype(str)).to_dict("records")
    old_nvd = all_records[all_records.id.isin(study_ids) & ~all_records.id.isin(removed)]
    scored.attrs["study_ranges"] = build_real.version_ranges(old_nvd, study.reset_index()).to_dict("records")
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
    parser.add_argument("--backfill-complete", action="store_true", help="recover CVEs skipped by the old CVSS-v3 filter")
    args = parser.parse_args()
    ingest_real.main()
    if args.backfill_complete:
        ingest_real.backfill_complete()
    if not args.retrain and (build_real.REAL / "epss/epss_2024-12-01.csv.gz").exists():
        manifest = json.loads(dataset("real").manifest.read_text(encoding="utf-8"))
        if "2024-12-01" not in manifest["epss"].get("dates", []):
            print("The December 2024 EPSS snapshot is available. Run with --retrain to rebuild the study.")
    if args.retrain:
        subprocess.run([sys.executable, str(ROOT / "run_pipeline.py"), "--dataset", "real"], check=True)
    else:
        rescore()


if __name__ == "__main__":
    from operations import write_status
    with ingest_real.refresh_lock():
        write_status("running")
        try:
            main()
        except Exception as exc:
            write_status("failed", error=type(exc).__name__, detail=str(exc)[:500])
            raise
        else:
            write_status("success")
