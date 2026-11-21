"""PlannerModel: the classifier behind the planner's probability, with or without CySecBERT text features."""
import sys
import unittest
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.decomposition import PCA
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from model import PlannerModel, stack_features  # noqa: E402


class PlannerModelTest(unittest.TestCase):
    def setUp(self):
        rng = np.random.default_rng(0)
        self.X = pd.DataFrame(rng.normal(size=(200, 5)), columns=[f"f{k}" for k in range(5)])
        self.emb = rng.normal(size=(200, 768)).astype(np.float32)
        self.y = (self.X.f0 + self.emb[:, 0] > 0).astype(int).to_numpy()

    def test_text_features_are_appended_as_principal_components(self):
        pca = PCA(n_components=8, random_state=0).fit(self.emb)
        M = PlannerModel("xgboost_bert", None, pca).matrix(self.X, self.emb)
        self.assertEqual(list(M.columns), list(self.X.columns) + [f"bert_{k}" for k in range(8)])
        clf = LogisticRegression(max_iter=500).fit(M, self.y)
        pm = PlannerModel("xgboost_bert", clf, pca)
        self.assertTrue(pm.uses_text)
        self.assertEqual(pm.name, "XGBoost + CySecBERT")
        p = pm.raw(pm.matrix(self.X.iloc[:3], self.emb[:3]))
        self.assertEqual(p.shape, (3,))
        self.assertTrue(((p >= 0) & (p <= 1)).all())

    def test_without_text_and_with_scaler(self):
        scaler = StandardScaler().fit(self.X)
        clf = LogisticRegression(max_iter=500).fit(scaler.transform(self.X), self.y)
        pm = PlannerModel("logreg", clf, scaler=scaler)
        self.assertFalse(pm.uses_text)
        self.assertEqual(list(pm.matrix(self.X).columns), list(self.X.columns))   # no text columns added
        np.testing.assert_allclose(pm.raw(self.X), clf.predict_proba(scaler.transform(self.X))[:, 1])

    def test_validation_stress_is_reproducible_and_local(self):
        from validation import stress_matrix
        x = pd.DataFrame({"product_freq": [.2] * 25, "vendor_freq": [.3] * 25, "bert_0": range(25)})
        masked = stress_matrix(x, .01, 42)
        pd.testing.assert_frame_equal(masked, stress_matrix(x, .01, 42))
        self.assertEqual(int((masked.vendor_freq == 0).sum()), 5)
        self.assertTrue((masked.loc[masked.vendor_freq == 0, "product_freq"] == .01).all())
        self.assertEqual(list(x.bert_0), list(masked.bert_0))
        self.assertTrue((x.vendor_freq == .3).all())

    def test_tree_shap_groups_reconstruct_base_output(self):
        from explain import TreeAttribution
        from sklearn.ensemble import RandomForestClassifier
        from xgboost import XGBClassifier
        from scipy.special import expit
        x = self.X.rename(columns={"f4": "bert_0"})
        groups = {"Classic": list(x.columns[:-1]), "Description meaning (CySecBERT)": ["bert_0"]}
        for key, est in [("rf_bert", RandomForestClassifier(n_estimators=6, random_state=7)),
                         ("xgboost", XGBClassifier(n_estimators=6, random_state=7))]:
            pm = PlannerModel(key, est.fit(x, self.y))
            result = TreeAttribution(pm).explain(x.iloc[:1], groups)
            total = result["baseline"] + sum(c["delta"] for c in result["contrib"])
            self.assertAlmostEqual(total, result["output"], places=5)
            self.assertAlmostEqual(expit(total) if key == "xgboost" else total, pm.raw(x.iloc[:1])[0], places=5)
            self.assertEqual({c["group"] for c in result["contrib"]}, set(groups))

    def test_stack_features(self):
        df = pd.DataFrame({"epss_pct": [0.9, 0.2], "epss_known": [1, 0]})
        Z = stack_features([0.5, 0.01], df)
        self.assertEqual(Z.shape, (2, 3))
        self.assertAlmostEqual(Z[0, 0], 0.0)          # logit(0.5)
        self.assertEqual(Z[1, 1], 0.0)                # unknown EPSS contributes nothing


if __name__ == "__main__":
    unittest.main()
