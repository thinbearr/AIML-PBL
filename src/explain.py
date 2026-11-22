"""Grouped TreeSHAP values for the planner's base classifier."""
import numpy as np


class TreeAttribution:
    def __init__(self, pm, background=None):
        import shap
        self.is_xgb = pm.key.startswith("xgboost")
        self.booster = None
        try:
            if not self.is_xgb and background is not None:
                self.explainer = shap.TreeExplainer(pm.clf, data=background, feature_perturbation="interventional")
            else:
                self.explainer = shap.TreeExplainer(pm.clf)
        except ValueError as exc:
            # SHAP 0.49 parses a scalar intercept. XGBoost >=3.1 stores a vector
            # intercept even for binary models. Its native exact TreeSHAP handles that format.
            if not self.is_xgb or "could not convert string to float: '[" not in str(exc):
                raise
            self.booster = pm.clf.get_booster()

    def explain(self, x, groups):
        if self.booster is not None:
            from xgboost import DMatrix
            row = self.booster.predict(DMatrix(x), pred_contribs=True)[0]
            values, base = row[:-1], row[-1]
            method = "XGBoost TreeSHAP"
        else:
            result = self.explainer(x)
            if self.is_xgb:
                values, base = result.values[0], result.base_values.ravel()[0]
            else:
                values, base = result.values[0, :, 1], result.base_values[0, 1]
            method = "SHAP TreeExplainer"
        contrib = [{"group": group, "delta": float(np.sum(values[x.columns.get_indexer(cols)]))}
                   for group, cols in groups.items()]
        return {"method": method, "units": "log odds" if self.is_xgb else "probability",
                "baseline": float(base), "output": float(base + np.sum(values)),
                "contrib": sorted(contrib, key=lambda c: -abs(c["delta"]))}
