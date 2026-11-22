import os
from pathlib import Path
from types import SimpleNamespace

import yaml

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"
PROC = ROOT / "data" / "processed"
RES = ROOT / "results"

# Each dataset has its own versioned artifact set so real-data results never overwrite the synthetic study.
DATASETS = ("synthetic", "real", "publication")
LABELS = {"synthetic": "SYNTHETIC (prototype)", "real": "REAL (NVD + CISA KEV + EPSS)",
          "publication": "PUBLICATION (original NVD receipts)"}


def load_config(name=None):
    """The study configuration; for the real dataset its date splits come from the `real:` section."""
    with open(ROOT / "config.yaml", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    if (name or os.environ.get("TRIAGE_DATASET")) in ("real", "publication"):
        cfg["data"].update({k: cfg["real"][k] for k in ("train_end", "val_end")})
        cfg["data"]["start"] = cfg["real"]["observable_from"]
        cfg["model"]["epss_feature"] = cfg["real"].get("epss_feature", False)
        cfg["model"]["stack_epss"] = cfg["real"].get("stack_epss", False)
        cfg["model"]["stress_selection"] = cfg["real"].get("stress_selection", False)
        cfg["model"]["text_embeddings"] = cfg["real"].get("text_embeddings", False)
    return cfg


def dataset(name=None):
    """Resolve a dataset name (argument, then $TRIAGE_DATASET, then 'synthetic') to its artifact paths."""
    name = name or os.environ.get("TRIAGE_DATASET") or "synthetic"
    if name not in DATASETS:
        raise ValueError(f"dataset must be one of {', '.join(DATASETS)}, not {name!r}")
    sub = "" if name == "synthetic" else name   # the synthetic study keeps its original locations
    return SimpleNamespace(
        name=name, label=LABELS[name],
        raw=RAW / f"cves_{name}.parquet",
        affected=RAW / "cve_affected_real.parquet" if name in ("real", "publication") else None,
        manifest=RAW / f"{name}_manifest.json" if name in ("real", "publication") else None,
        proc=PROC / sub, res=RES / sub)


def ensure_dirs(ds=None):
    dirs = [RAW, PROC, RES] + ([ds.proc, ds.res] if ds else [])
    for d in dirs:
        d.mkdir(parents=True, exist_ok=True)
