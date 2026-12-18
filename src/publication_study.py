"""Build and evaluate the declared original-receipt study without changing the deployed model."""
import argparse
import hashlib
import json
from datetime import date

import joblib
import numpy as np
import pandas as pd

import build_real
from common import ROOT, dataset, ensure_dirs, load_config
from publication import attach_receipts

PROTOCOL = ROOT / "docs/publication-study-protocol.json"


def build():
    ds = dataset("publication")
    ensure_dirs(ds)
    df = pd.read_parquet(dataset("real").raw)
    df = attach_receipts(df, build_real.REAL / "receipts", np.nan)
    manifest = {"protocol_sha256": hashlib.sha256(PROTOCOL.read_bytes()).hexdigest(),
                "cohort": "frozen real-study IDs and labels", "n": len(df),
                "receipt_available": int(df.receipt_created.notna().sum()),
                "receipt_coverage_by_year": df.groupby(df.published.dt.year).receipt_created.apply(lambda x: float(x.notna().mean())).to_dict(),
                "missing_receipt_policy": "unknown fields, empty description, fold-local CVSS median"}
    ds.manifest.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest, indent=2), flush=True)
    training = df.published <= pd.Timestamp(load_config("publication")["data"]["train_end"])
    if not df.loc[training, "receipt_created"].notna().any():
        raise RuntimeError("No original receipts in the training period. Historical publication reconstruction requires another verified archive; enriched records are not a substitute.")
    df.to_parquet(ds.raw, index=False)


def later_period():
    from refresh import score_batch
    from text_embed import cached_vectors
    from uncertainty import paired_intervals
    ds, cfg = dataset("publication"), load_config("real")
    protocol = json.loads(PROTOCOL.read_text())
    catalog = json.loads((build_real.REAL / "kev.json").read_text(encoding="utf-8"))
    last = pd.Timestamp(protocol["later_test_end"])
    if pd.Timestamp(catalog["dateReleased"][:10]) < last + pd.Timedelta(days=365):
        raise ValueError("Later test window is not fully observable yet")
    nvd = build_real.read_records(live=True)
    nvd = nvd[nvd.published.between(protocol["later_test_start"], protocol["later_test_end"])].copy()
    df = build_real.label_outcomes(build_real.features(nvd), catalog, cfg)
    # Explicitly use the historical decision-time snapshot rule, never today's EPSS.
    df = build_real.add_epss(df, sorted(build_real.REAL.glob("epss/epss_*.csv.gz")))
    df = attach_receipts(df, build_real.REAL / "receipts", np.nan)
    vectors = None
    ensure_dirs(ds)
    bundles = {"legacy_planner": joblib.load(dataset("real").proc / "model.joblib")}
    if (ds.proc / "model.joblib").exists():
        bundles["publication_planner"] = joblib.load(ds.proc / "model.joblib")
    if any(b["planner"].uses_text for b in bundles.values()):
        vectors = cached_vectors(df.pub_description, dataset("real"))
    scores = {"epss": df.epss.to_numpy()}
    for key, bundle in bundles.items():
        inputs = df.copy()
        historical = pd.read_parquet(dataset("real").raw, columns=["published", "cvss"])
        median = historical.loc[historical.published <= cfg["data"]["train_end"], "cvss"].median()
        inputs["pub_cvss"] = inputs.pub_cvss.fillna(getattr(bundle["featurizer"], "cvss_median", median))
        scores[key] = np.concatenate([score_batch(inputs.iloc[i:i+4096], bundle, vectors[i:i+4096] if vectors is not None else None).p_exploit.to_numpy()
                                      for i in range(0, len(df), 4096)])
    receipt_path = dataset("real").proc / "receipt_model.joblib"
    receipt_hash = None
    if receipt_path.exists():
        from receipt_model import load_cached_desc_vectors, score_receipt_batch
        rbundle = joblib.load(receipt_path)
        receipt_hash = hashlib.sha256(receipt_path.read_bytes()).hexdigest()
        rvecs = load_cached_desc_vectors(df.pub_description, dataset("real"))
        # receipt_planner is the deployed score (model stacked with EPSS); receipt_model_only is the model's own
        # signal before the EPSS stacker, reported so the EPSS contribution is visible.
        scores["receipt_planner"], scores["receipt_model_only"] = score_receipt_batch(df, rbundle, rvecs)
    out = paired_intervals(df.label, scores)
    out.update(protocol=protocol, kev_release=catalog["dateReleased"],
               publication_model_available="publication_planner" in bundles,
               receipt_model_available=receipt_path.exists(),
               receipt_coverage=float(df.receipt_created.notna().mean()),
               model_sha256={
                   **{k: hashlib.sha256((dataset("publication" if k.startswith("publication") else "real").proc / "model.joblib").read_bytes()).hexdigest() for k in bundles},
                   **({"receipt_planner": receipt_hash} if receipt_hash else {}),
               })
    (ds.res / "later_period.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    predictions = df[["cve_id", "label"]].assign(**scores)
    predictions.to_csv(ds.res / "later_predictions.csv", index=False)
    print(json.dumps(out, indent=2), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", action="store_true")
    parser.add_argument("--later-only", action="store_true")
    args = parser.parse_args()
    if args.download:
        import ingest_real
        ingest_real.download_receipts(start=date(2020, 11, 3), end=date(2024, 12, 31))
    if not args.later_only:
        import model, text_embed, simulate, evaluate
        build()
        text_embed.main("publication")
        model.main("publication")
        simulate.main("publication")
        evaluate.main("publication")
        from uncertainty import paired_intervals
        pred = pd.read_csv(dataset("publication").res / "test_predictions.csv")
        out = paired_intervals(pred.label, {k: pred[k].to_numpy() for k in pred if k not in ("label", "cve_id")})
        (dataset("publication").res / "cve_uncertainty.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    later_period()


if __name__ == "__main__":
    main()
