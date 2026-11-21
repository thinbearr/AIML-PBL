"""Smoke test the actual HTTP routes and LFS study when the checkout contains it."""
import subprocess
import sys
import tempfile
import unittest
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
