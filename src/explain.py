"""Grouped TreeSHAP values for the planner's base classifier."""
import numpy as np


def explain_stacker(stacker, inputs, background):
    """Exact interventional Shapley values of the three-input logistic stacker.

    This explains the final probability at the meta-model level. Base-tree SHAP remains
    separate: composing TreeSHAP through the nonlinear stacker would not be exact SHAP.
    """
    import math
    row = np.asarray(inputs, float).reshape(3)
    bg = np.asarray(background, float).reshape(-1, 3)
    values = {}
    for mask in range(8):
        mixed = bg.copy()
        for j in range(3):
            if mask & (1 << j):
                mixed[:, j] = row[j]
        values[mask] = float(stacker.predict_proba(mixed)[:, 1].mean())
    deltas = []
    for j in range(3):
        total = 0.0
        for mask in range(8):
            if mask & (1 << j):
                continue
            size = mask.bit_count()
            weight = math.factorial(size) * math.factorial(2-size) / math.factorial(3)
            total += weight * (values[mask | (1 << j)] - values[mask])
        deltas.append(total)
    return {"method": "Exact interventional Shapley for EPSS stacker", "units": "probability",
            "baseline": values[0], "output": values[7],
            "contrib": [{"group": g, "delta": float(d)} for g, d in zip(
                ("Base classifier log odds", "EPSS percentile", "EPSS availability"), deltas)],
            "scope": "Three stacker inputs; base-classifier feature groups are explained separately."}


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
