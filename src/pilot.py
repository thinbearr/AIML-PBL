"""Freeze a real inventory plan, then reconcile measured outcomes without inventing pilot evidence."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from common import ROOT


def reconcile(plan, outcomes):
    required = {"patch_id", "status", "actual_effort_hours", "actual_downtime_hours"}
    if not required <= set(outcomes):
        raise ValueError("Outcomes require " + ", ".join(sorted(required)))
    if outcomes.patch_id.duplicated().any():
        raise ValueError("Duplicate patch outcome")
    planned = pd.DataFrame(plan["patches"])
    selected = planned[planned.selected]
    if not set(outcomes.patch_id) <= set(selected.patch_id):
        raise ValueError("Outcomes must refer to selected patches in this frozen plan")
    if not outcomes.status.isin(["success", "failed", "skipped"]).all():
        raise ValueError("Each outcome status must be success, failed or skipped")
    for col in ("actual_effort_hours", "actual_downtime_hours"):
        values = pd.to_numeric(outcomes[col], errors="raise")
        if not np.isfinite(values).all() or (values < 0).any():
            raise ValueError("Measured hours must be finite and nonnegative")
        outcomes[col] = values
    joined = outcomes[list(required)].merge(selected, on="patch_id", validate="one_to_one")
    actual_cost = joined.actual_effort_hours + plan.get("downtime_penalty", 0) * joined.actual_downtime_hours * joined.get("criticality", 1)
    return {"evidence": "operator-reported patch outcomes; not exploitation prevention or scanner-verified closure",
            "selected": len(selected), "reported": len(joined), "pending": len(selected)-len(joined),
            "successful": int(joined.status.eq("success").sum()),
            "failed": int(joined.status.eq("failed").sum()), "skipped": int(joined.status.eq("skipped").sum()),
            "actual_effort_hours": float(joined.actual_effort_hours.sum()),
            "actual_downtime_hours": float(joined.actual_downtime_hours.sum()),
            "actual_model_cost_hours": float(actual_cost.sum()),
            "effort_mae_hours": float((joined.actual_effort_hours-joined.effort).abs().mean()) if len(joined) else None,
            "downtime_mae_hours": float((joined.actual_downtime_hours-joined.downtime).abs().mean()) if len(joined) else None,
            "effort_budget_exceeded": bool(joined.actual_effort_hours.sum() > plan["budget_hours"]),
            "model_cost_budget_exceeded": bool(actual_cost.sum() > plan["budget_hours"]),
            "downtime_budget_exceeded": bool(joined.actual_downtime_hours.sum() > plan["downtime_hours"]),
            "comparison_limit": "Only the selected strategy was executed. No causal claim against the unexecuted EPSS plan."}


def make_plan(args):
    sys.path.insert(0, str(ROOT))
    import server
    from optimize import Problem, select_ilp
    from datetime import datetime, timezone
    server.load_study("real")
    inv, recipe = server.build_upload({"csv": args.inventory.read_text(encoding="utf-8-sig"), "name": args.inventory.name})
    patches = inv.patches.copy()
    penalty = server.cfg["network"]["downtime_penalty"]
    patches["effort"] = patches.cost - penalty * patches.downtime * patches.criticality
    plans = {}
    for name, benefit in (("ml_ilp", "benefit"), ("epss_ilp", "benefit_epss")):
        problem = Problem(patches.assign(benefit=patches[benefit]), args.budget_hours, args.downtime_hours)
        selected = select_ilp(problem, server.cfg["optimize"]["ilp_time_limit"])
        if not problem.feasible(selected):
            raise ValueError("Solver returned an infeasible plan")
        plans[name] = patches.loc[selected, "patch_id"].astype(int).tolist()
    patches["selected"] = patches.patch_id.isin(plans["ml_ilp"])
    plan = {"created_at": datetime.now(timezone.utc).isoformat(), "dataset": "real", "strategy": "ml_ilp",
            "budget_hours": args.budget_hours, "downtime_hours": args.downtime_hours,
            "downtime_penalty": penalty, "budget_units": "effort hours plus criticality-weighted downtime penalty",
            "input_sha256": hashlib.sha256(args.inventory.read_bytes()).hexdigest(),
            "model_sha256": hashlib.sha256((server.DS.proc / "model.joblib").read_bytes()).hexdigest(),
            "catalogue_sha256": hashlib.sha256((server.DS.proc / "live_cves.parquet").read_bytes()).hexdigest(),
            "matching_report": inv.report, "plans": plans,
            "patches": json.loads(patches.to_json(orient="records")),
            "scope": "Recommended plan only; this command performs no patch installation."}
    args.output.mkdir(parents=True, exist_ok=True)
    target = args.output / "plan.json"
    if target.exists():
        raise ValueError("Use a new pilot directory; an existing frozen plan cannot be overwritten")
    target.write_text(json.dumps(plan, indent=2), encoding="utf-8")
    selected = patches.loc[patches.selected, ["patch_id", "host", "product", "effort", "downtime"]].copy()
    for col in ("status", "actual_effort_hours", "actual_downtime_hours", "notes"):
        selected[col] = ""
    selected.to_csv(args.output / "outcomes.csv", index=False)
    print(f"Frozen plan: {target}; fill outcomes.csv with measured results, then use pilot.py report.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    plan = sub.add_parser("plan")
    plan.add_argument("inventory", type=Path)
    plan.add_argument("--output", type=Path, required=True)
    plan.add_argument("--budget-hours", type=float, required=True)
    plan.add_argument("--downtime-hours", type=float, required=True)
    report = sub.add_parser("report")
    report.add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.command == "plan":
        if not np.isfinite([args.budget_hours, args.downtime_hours]).all() or min(args.budget_hours, args.downtime_hours) < 0:
            parser.error("Budgets must be finite and nonnegative")
        make_plan(args)
    else:
        plan = json.loads((args.directory / "plan.json").read_text(encoding="utf-8"))
        outcomes = pd.read_csv(args.directory / "outcomes.csv").dropna(subset=["status"])
        result = reconcile(plan, outcomes)
        (args.directory / "pilot_results.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
