"""Smoke test the actual HTTP routes and LFS study when the checkout contains it."""
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import joblib
from pathlib import Path

import numpy as np
import pandas as pd

from test_team import Client, stop

ROOT = Path(__file__).resolve().parents[1]
PROC = ROOT / "data/processed/real"


class RealStudyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for path in [PROC / "model.joblib", PROC / "scored_cves.parquet", PROC / "desc_embeddings.npy",
                     PROC / "desc_embedding_ids.npy", ROOT / "data/raw/cves_real.parquet",
                     ROOT / "data/raw/cve_affected_real.parquet", ROOT / "results/real/model_metrics.json"]:
            if not path.exists() or path.stat().st_size < 256:
                raise unittest.SkipTest(f"Real study artifact unavailable: {path.name}")
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        proc = subprocess.Popen([sys.executable, "-u", "server.py", "0", "--dataset", "real", "--no-browser",
                                 "--workers", "0", "--db", str(Path(tmp.name) / "db.sqlite3")],
                                cwd=ROOT, stdout=subprocess.PIPE, text=True)
        cls.addClassCleanup(stop, proc)
        for line in proc.stdout:
            if line.startswith("Demo running at "):
                cls.client = Client(line.split()[3])
                break
        else:
            raise RuntimeError("Real server exited before announcing a port")

    def test_cve_detail_with_real_text_planner(self):
        import server
        cid = "CVE-2021-44228"
        bundle = joblib.load(PROC / "model.joblib")
        pm = bundle["models"]["rf_bert"]
        raw = pd.read_parquet(ROOT / "data/raw/cves_real.parquet", filters=[("cve_id", "=", cid)]).set_index("cve_id")
        scored = pd.read_parquet(PROC / "scored_cves.parquet", filters=[("cve_id", "=", cid)])
        ids = np.load(PROC / "desc_embedding_ids.npy")
        emb = np.load(PROC / "desc_embeddings.npy", mmap_mode="r")
        train = pd.read_parquet(ROOT / "data/raw/cves_real.parquet", filters=[("published", "<=", pd.Timestamp("2022-12-31"))])
        background = train.sample(80, random_state=42)
        positions = pd.Series(np.arange(len(ids)), index=ids)
        bg = pm.matrix(bundle["featurizer"].transform(background), emb[positions.loc[background.cve_id].to_numpy()])
        groups = {"Classic features": bundle["featurizer"].cols,
                  "Description meaning (CySecBERT)": [f"bert_{i}" for i in range(pm.pca.n_components_)]}
        inv = SimpleNamespace(links=pd.DataFrame({"cve_id": [cid]}))
        with patch.multiple(server, DS=SimpleNamespace(name="real"), PLANNER=pm, MODEL=bundle, RAWDF=raw,
                            SCORED=scored, GROUPS=groups, TREE_EXPLAINER=server.TreeAttribution(pm, bg),
                            OPERATIONAL=scored, STACK_BACKGROUND=server.model_mod.stack_features(pm.raw(bg), background),
                            EMB=(emb, pd.Series(np.arange(len(ids)), index=ids))):
            detail = server.api_cve({"id": [cid]}, inv)
        self.assertEqual(detail["model_name"], pm.name)
        self.assertIn("Description meaning (CySecBERT)", {g["group"] for g in detail["contrib"]})
        self.assertAlmostEqual(detail["raw_score"], detail["shap"]["output"], places=5)

    def test_model_cve_and_versioned_upload(self):
        c = self.client
        model = c.ok("/api/model")["metrics"]
        self.assertEqual(model["_meta"]["dataset"], "real")
        self.assertTrue(model["rf_bert"]["uses_text"])
        ids = np.load(PROC / "desc_embedding_ids.npy")
        scores = pd.read_parquet(PROC / "scored_cves.parquet", columns=["cve_id", "p_exploit", "split"])
        row = scores[(scores.split == "train") & scores.cve_id.isin(ids)].iloc[0]
        idx = np.flatnonzero(ids == row.cve_id)[0]
        self.assertEqual(np.load(PROC / "desc_embeddings.npy", mmap_mode="r")[idx].shape, (768,))
        detail = c.ok("/api/cve?id=" + row.cve_id)
        self.assertEqual(detail["score_source"], "out_of_fold")
        self.assertEqual(detail["p_exploit"], row.p_exploit)
        self.assertTrue(detail["contrib"])
        explanation = detail["stack_explanation"]
        self.assertAlmostEqual(explanation["baseline"]+sum(c["delta"] for c in explanation["contrib"]), explanation["output"])
        upload = c.ok("/api/upload", {"csv": "host,software,os_build\nsrv,Windows Server 2019,KB5034127\n"})
        self.assertEqual(upload["report"]["matching"]["versioned"], 1)
        self.assertGreater(upload["report"]["instances"], 0)
        if (PROC / "live_cves.parquet").exists():
            rows = c.ok("/api/cves?split=unlabelled")["rows"]
            if rows:
                cid = rows[0]["cve_id"]
                self.assertIsNone(c.ok("/api/cve?id=" + cid)["label"])
                c.ok("/api/upload", {"csv": f"host,cve\nlive,{cid}\n"})
                self.assertIsNone(c.ok("/api/patch?id=0")["cves"][0]["kev_later"])
