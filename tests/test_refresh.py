import ssl
import sys
import tempfile
import time
import unittest
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from build_real import add_epss, label_outcomes
from common import load_config
from ingest_real import tls_context
from model import PlannerModel, stack_features
from refresh import score_batch
from publication import receipt_features, predictors


class RefreshTest(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "reads the Windows certificate store")
    def test_download_trust_store_drops_expired_certificates(self):
        cas = tls_context().get_ca_certs()
        self.assertTrue(cas)
        self.assertTrue(all(ssl.cert_time_to_seconds(c["notAfter"]) > time.time() for c in cas))

    def test_observability_boundaries(self):
        df = pd.DataFrame({"cve_id": list("abcd"), "published": pd.to_datetime(
            ["2020-11-02", "2020-11-03", "2025-05-01", "2025-05-02"])})
        catalog = {"dateReleased": "2026-05-01", "vulnerabilities": [
            {"cveID": "c", "dateAdded": "2026-05-01"}, {"cveID": "d", "dateAdded": "2025-05-03"}]}
        actual = label_outcomes(df, catalog, load_config("real")).set_index("cve_id")
        self.assertEqual(list(actual.index), list("bcd"))
        self.assertEqual(list(actual.label.iloc[:2]), [0, 1])
        self.assertTrue(pd.isna(actual.at["d", "label"]))
        self.assertTrue(pd.isna(actual.at["d", "kev_date"]))

    def test_latest_snapshot_respects_publication_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for day, score in [("2025-01-01", .1), ("2025-02-01", .2)]:
                path = Path(tmp) / f"epss_{day}.csv.gz"
                pd.DataFrame({"cve": ["a", "b", "c", "d"], "epss": score}).to_csv(path, index=False)
                paths.append(path)
            frame = pd.DataFrame({"cve_id": list("abcd"), "published": pd.to_datetime(
                ["2025-01-01", "2024-12-31", "2024-10-30", "2025-02-02"])})
            live = add_epss(frame.copy(), paths, live=True)
            self.assertEqual(list(live.epss_known), [1, 1, 0, 0])
            self.assertEqual(list(live.epss), [.2, .1, 0., 0.])
            self.assertEqual(list(add_epss(frame, paths).epss), [.1, .1, 0., 0.])

    def test_initial_receipt_excludes_enrichment(self):
        pub = receipt_features([("Description", "Original"), ("Reference", "url"),
                                ("CVSS V3.1", "Example CNA AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")], 6.5)
        self.assertEqual((pub["cvss"], pub["n_refs"], pub["product"]), (9.8, 1, "unknown"))
        df = pd.DataFrame({"product": ["enriched"], "pub_product": ["unknown"]})
        self.assertEqual(predictors(df)["product"][0], "unknown")
        self.assertEqual(df["product"][0], "enriched")

    def test_scoring_batch_uses_saved_stack_and_preserves_unknown(self):
        class Features:
            def transform(self, df):
                return df[["cvss"]]

        frame = pd.DataFrame({"cvss": [2., 4., 5., 9.], "epss_known": [0, 1, 1, 1],
                              "epss_pct": [0., .6, .7, .9], "label": [None, 0, 1, None]})
        y = [0, 0, 1, 1]
        x = Features().transform(frame)
        planner = PlannerModel("logreg", LogisticRegression().fit(x, y))
        z = stack_features(planner.raw(x), frame)
        stack = LogisticRegression().fit(z, y)
        scored = score_batch(frame, {"planner": planner, "stack": stack, "featurizer": Features()}, None)
        np.testing.assert_allclose(scored.p_exploit, stack.predict_proba(z)[:, 1])
        self.assertEqual(list(scored.split), ["unlabelled", "post_study", "post_study", "unlabelled"])
