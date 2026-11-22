import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from build_real import features
from common import load_config
from explain import explain_stacker
from ingest_real import parse_cve
from inventory_store import InventoryStore
from model import Featurizer, fold_local_oof
from operations import refresh_health, restore_rehearsal
from pilot import reconcile
from publication import predictors
from simulate import patch_risk
from uncertainty import paired_intervals, inventory_intervals


class ExtendedTest(unittest.TestCase):
    def test_missing_cvss_is_retained_and_rejection_is_removed(self):
        record = {"id": "CVE-2026-9999", "published": "2026-01-01", "descriptions": [{"lang": "en", "value": "Example"}]}
        parsed = parse_cve(record)
        self.assertTrue(parsed["cvss_missing"])
        df = features(pd.DataFrame([parsed]))
        self.assertEqual(len(df), 1)
        self.assertEqual(df.av.iloc[0], "unknown")
        df = df.assign(p_exploit=.1, epss=.2)
        self.assertTrue(np.isfinite(patch_risk(df, 3, 1)[1]))
        self.assertIsNone(parse_cve({**record, "vulnStatus": "Rejected"}))

    def test_missing_publication_cvss_cannot_fall_back_to_enriched_value(self):
        df = pd.DataFrame({"cvss": [9.8, 7.5], "pub_cvss": [np.nan, np.nan], "publication_features": [True, False]})
        result = predictors(df)
        self.assertTrue(pd.isna(result.cvss.iloc[0]))
        self.assertEqual(result.cvss.iloc[1], 7.5)

    def test_preprocessing_fits_only_training_folds(self):
        df = pd.DataFrame({"description": [f"vulnerability unique{i}" for i in range(50)],
                           "vendor": [f"vendor{i}" for i in range(50)], "product": "example",
                           "cvss": np.arange(50) % 10, "cwe": 1, "n_refs": 1,
                           **{c: "N" for c in ("av", "ac", "pr", "ui", "scope", "c", "i", "a")}})
        fitted = []
        original = Featurizer.fit
        def track(instance, rows, cfg):
            fitted.append(set(rows.index))
            return original(instance, rows, cfg)
        with patch.object(Featurizer, "fit", track):
            scores = fold_local_oof(df, np.array([0, 1]*25), load_config("real"), DecisionTreeClassifier(max_depth=2), "decision_tree")
        self.assertEqual(len(fitted), 5)
        self.assertTrue(all(len(ids) == 40 for ids in fitted))
        self.assertTrue(np.isfinite(scores).all())

    def test_stacker_shap_adds_to_final_probability(self):
        rng = np.random.default_rng(42)
        x = rng.normal(size=(50, 3))
        clf = LogisticRegression().fit(x, (x[:, 0]+x[:, 1] > 0).astype(int))
        result = explain_stacker(clf, x[0], x[1:10])
        self.assertAlmostEqual(result["baseline"]+sum(c["delta"] for c in result["contrib"]), result["output"])
        self.assertAlmostEqual(result["output"], clf.predict_proba(x[:1])[0, 1])

    def test_paired_intervals_and_inventory_units(self):
        y = [0, 0, 1, 1]
        out = paired_intervals(y, {"epss": [.1,.2,.3,.4], "same": [.1,.2,.3,.4]}, repeats=20)
        self.assertEqual(out["models"]["same"]["paired_ap_gap_ci95"], [0.,0.])
        runs = pd.DataFrame({"budget_frac": [.2]*4, "inventory": [0,0,1,1],
                             "strategy": ["ml_ilp", "epss_ilp"]*2, "exposure_coverage_pct": [50,40,70,60]})
        self.assertEqual(inventory_intervals(runs, repeats=20)["budgets"][0]["gap_ci95"], [10.,10.])

    def test_restore_rehearsal_preserves_users_and_recipes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = InventoryStore(root / "live.sqlite3")
            uid = store.add_user("operator", "test-password-long")
            store.create_workspace("pilot", uid)
            result = restore_rehearsal(store.path, root / "backups")
            self.assertEqual(result["rows"]["users"], 1)
            self.assertEqual(result["rows"]["members"], 1)
            self.assertFalse(result["production_database_overwritten"])
            self.assertEqual(len(store.users()), 1)

    def test_stale_and_failed_refresh_visible(self):
        with tempfile.TemporaryDirectory() as tmp:
            status = Path(tmp) / "status.json"
            status.write_text(json.dumps({"state": "failed"}))
            out = refresh_health({"refreshed_at": "2026-01-01T00:00:00+00:00"}, datetime(2026,1,4,tzinfo=timezone.utc), status)
            self.assertTrue(out["stale"])
            self.assertEqual(len(out["warnings"]), 2)

    def test_operational_corrections_preserve_study(self):
        from server import operational_catalogue
        study = pd.DataFrame({"cve_id": ["a","b"], "product": ["old","old"], "p_exploit": [.1,.2]})
        current = operational_catalogue(study, [{"cve_id":"a", "product":"corrected", "p_exploit":.9}], ["b"])
        self.assertEqual(current["product"].tolist(), ["corrected"])
        self.assertEqual(current.p_exploit.tolist(), [.1])
        self.assertEqual(study["product"].tolist(), ["old","old"])

    def test_pilot_distinguishes_measured_outcomes_and_pending(self):
        plan = {"budget_hours": 2, "downtime_hours": 1, "patches": [
            {"patch_id":0,"selected":True,"effort":1.,"downtime":.2},
            {"patch_id":1,"selected":True,"effort":1.,"downtime":.2}]}
        outcomes = pd.DataFrame({"patch_id":[0],"status":["success"],"actual_effort_hours":[3.],"actual_downtime_hours":[.5]})
        report = reconcile(plan, outcomes)
        self.assertEqual((report["reported"],report["pending"]), (1,1))
        self.assertTrue(report["effort_budget_exceeded"])
        self.assertEqual(reconcile(plan, outcomes.assign(effort=999, downtime=999))["effort_mae_hours"], 2.)
        with self.assertRaises(ValueError):
            reconcile(plan, outcomes.assign(actual_effort_hours=-1))


if __name__ == "__main__":
    unittest.main()
