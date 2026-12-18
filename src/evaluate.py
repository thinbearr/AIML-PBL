"""Stage 5: backtest of all six strategies at 10/20/30% of total patch cost over many inventories.

Time-machine logic: the exploit model was trained on CVEs published up to the train/val cut-off;
the inventories contain only the later (test-period) CVEs; the selected patches are scored on which of
those CVEs were added to KEV within 12 months (label == 1).
"""
import time
import numpy as np
import pandas as pd
from common import load_config, ensure_dirs, dataset
from simulate import build_inventory, load_scored, mitigation_factor
from optimize import (Problem, select_random, select_by_score, select_greedy, select_ilp, enforce_constraints,
                      select_nsga2, pick_from_front, build_ext, ext_benefit)

# epss_ilp: the same ILP and risk model with EPSS in place of our exploit probability. Against ml_ilp it isolates
# the model; against epss_sorted it isolates the optimizer.
STRATS = ["random", "cvss_sorted", "epss_sorted", "epss_ilp", "ml_greedy", "ml_ilp", "ml_nsga2"]


def score_selection(x, patches, links):
    """coverage_pct counts later-exploited host-CVE instances (a cumulative update closing many KEV CVEs counts many
    times); exposure_coverage_pct counts host/product patches holding at least one, so each fix counts once."""
    total_exploited = int(links["label"].sum())
    chosen = patches["patch_id"].to_numpy()[x]
    sel = links[links["patch_id"].isin(chosen)]
    exposed = links.loc[links["label"] == 1, "patch_id"].unique()
    return {"benefit": float(patches["benefit"].to_numpy()[x].sum()),
            "residual_risk": float(patches["benefit"].sum() - patches["benefit"].to_numpy()[x].sum()),
            "cost": float(patches["cost"].to_numpy()[x].sum()),
            "exploited_covered": int(sel["label"].sum()),
            "coverage_pct": 100.0 * sel["label"].sum() / max(total_exploited, 1),
            "exposure_coverage_pct": 100.0 * np.isin(exposed, chosen).sum() / max(len(exposed), 1)}


def run_strategies(patches, links, frac, cfg, front=None, seed=0):
    oc = cfg["optimize"]
    T, D = patches["cost"].sum(), patches["downtime"].sum()
    pb = Problem(patches, frac * T, oc["downtime_fraction"] * D)
    out = {}
    t = time.time(); out["random"] = (select_random(pb, seed), time.time() - t)
    t = time.time(); out["cvss_sorted"] = (select_by_score(pb, patches["max_cvss"].to_numpy()), time.time() - t)
    t = time.time(); out["epss_sorted"] = (select_by_score(pb, patches["sum_epss"].to_numpy()), time.time() - t)
    epb = Problem(patches.assign(benefit=patches["benefit_epss"]), frac * T, oc["downtime_fraction"] * D)
    t = time.time(); out["epss_ilp"] = (select_ilp(epb, oc["ilp_time_limit"]), time.time() - t)
    t = time.time(); out["ml_greedy"] = (select_greedy(pb), time.time() - t)
    t = time.time(); out["ml_ilp"] = (select_ilp(pb, oc["ilp_time_limit"]), time.time() - t)
    if front is not None:
        out["ml_nsga2"] = (pick_from_front(front[0], pb.budget), front[1])
    return pb, out


def run_extended(cves, cfg, RES):
    """Attack-path extension: linear solvers (greedy/ILP) vs NSGA-II on the non-linear objective."""
    oc = cfg["optimize"]
    rows = []
    for k in range(cfg["evaluation"]["ext_inventories"]):
        seed = cfg["seed"] + k
        hosts, patches, links = build_inventory(cves, cfg, seed)
        T, D = patches["cost"].sum(), patches["downtime"].sum()
        pb = Problem(patches, 0.2 * T, oc["downtime_fraction"] * D)
        ext = build_ext(patches, hosts, oc["attack_path_gamma"])
        sels = {"ml_greedy": select_greedy(pb), "ml_ilp": select_ilp(pb, oc["ilp_time_limit"])}
        pb.set_ext(ext)
        t = time.time()
        fr = select_nsga2(pb, oc["nsga_pop"], oc["nsga_gens"], seed=seed)
        sels["ml_nsga2_ext"] = pick_from_front(fr, pb.budget)
        for name, x in sels.items():
            assert pb.feasible(x)
            m = score_selection(x, patches, links)
            rows.append({"inventory": k, "strategy": name, "ext_benefit": float(ext_benefit(x, ext)[0]),
                         "ext_total": float(ext_benefit(np.ones(len(x), bool), ext)[0]),
                         "linear_benefit": m["benefit"], "coverage_pct": m["coverage_pct"]})
        print(f"[ext] inventory {k + 1}/{cfg['evaluation']['ext_inventories']}")
    df = pd.DataFrame(rows)
    df["ext_pct"] = 100 * df["ext_benefit"] / df["ext_total"]
    df.to_csv(RES / "extended_runs.csv", index=False)
    df.groupby("strategy").agg(ext_pct_mean=("ext_pct", "mean"), ext_pct_std=("ext_pct", "std"),
                               coverage_mean=("coverage_pct", "mean"), coverage_std=("coverage_pct", "std")
                               ).reset_index().to_csv(RES / "extended_summary.csv", index=False)


def run_robustness(cves, cfg, RES):
    """Planner sees noisy cost estimates; plan is judged against the true costs/budget."""
    oc = cfg["optimize"]
    rows = []
    for k in range(cfg["evaluation"]["robust_inventories"]):
        seed = cfg["seed"] + 100 + k
        hosts, patches, links = build_inventory(cves, cfg, seed)
        T, D = patches["cost"].sum(), patches["downtime"].sum()
        true_pb = Problem(patches, 0.2 * T, oc["downtime_fraction"] * D)
        ref = patches["benefit"].to_numpy()[select_ilp(true_pb, oc["ilp_time_limit"])].sum()
        for sg in cfg["evaluation"]["robust_sigmas"]:
            rng = np.random.default_rng(seed * 7 + int(sg * 100))
            noisy = patches.copy()
            noisy["cost"] = patches["cost"] * rng.lognormal(0, sg, len(patches)) if sg else patches["cost"]
            npb = Problem(noisy, 0.2 * T, oc["downtime_fraction"] * D)
            for name, x in (("ml_greedy", select_greedy(npb)), ("ml_ilp", select_ilp(npb, oc["ilp_time_limit"]))):
                m = score_selection(x, patches, links)
                over = max(0.0, patches["cost"].to_numpy()[x].sum() - 0.2 * T) / (0.2 * T) * 100
                rows.append({"inventory": k, "sigma": sg, "strategy": name, "coverage_pct": m["coverage_pct"],
                             "benefit_vs_ref_pct": 100 * m["benefit"] / ref, "budget_overshoot_pct": over})
        print(f"[robust] inventory {k + 1}/{cfg['evaluation']['robust_inventories']}")
    df = pd.DataFrame(rows)
    df.to_csv(RES / "robust_runs.csv", index=False)
    df.groupby(["sigma", "strategy"]).agg(coverage=("coverage_pct", "mean"), coverage_std=("coverage_pct", "std"),
                                          benefit_vs_ref=("benefit_vs_ref_pct", "mean"),
                                          overshoot=("budget_overshoot_pct", "mean")).reset_index().to_csv(
        RES / "robust_summary.csv", index=False)


def sensitivity_cases(patches, cfg):
    """Change one exposure multiplier or all base efforts while keeping hosts, CVEs and prerequisites paired."""
    yield "baseline", 1., patches
    network = cfg["network"]
    for factor in (.5, 1.5):
        for zone in network["exposure_weight"]:
            changed = patches.copy()
            mask = changed.exposure == zone
            changed.loc[mask, ["benefit", "benefit_epss"]] *= factor
            yield zone, factor, changed
        base_hours = patches.ptype.map(network["base_effort_hours"]).to_numpy()
        yield "base_effort_hours", factor, patches.assign(cost=patches.cost + (factor - 1) * base_hours)


def run_sensitivity(cves, cfg, res):
    oc = cfg["optimize"]
    rows = []
    for k in range(cfg["evaluation"]["n_inventories"]):
        _, patches, links = build_inventory(cves, cfg, cfg["seed"] + k)
        exposed = links.loc[links.label == 1, "patch_id"].unique()
        if not len(exposed):
            continue
        budget, downtime = .2 * patches.cost.sum(), oc["downtime_fraction"] * patches.downtime.sum()
        for parameter, factor, changed in sensitivity_cases(patches, cfg):
            coverage = []
            for benefit in ("benefit", "benefit_epss"):
                pb = Problem(changed.assign(benefit=changed[benefit]), budget, downtime)
                x = select_ilp(pb, oc["ilp_time_limit"])
                if not pb.feasible(x):
                    raise ValueError("Infeasible sensitivity plan")
                coverage.append(100 * np.isin(exposed, changed.loc[x, "patch_id"]).mean())
            rows.append({"inventory": k, "parameter": parameter, "factor": factor, "ml_ilp": coverage[0],
                         "epss_ilp": coverage[1], "gap_points": coverage[0] - coverage[1]})
        print(f"[sensitivity] {k + 1} inventories")
    summary = pd.DataFrame(rows).groupby(["parameter", "factor"], sort=False).agg(
        inventories=("inventory", "size"), ml_ilp=("ml_ilp", "mean"), epss_ilp=("epss_ilp", "mean"),
        gap_points=("gap_points", "mean")).reset_index()
    baseline = summary[summary.parameter == "baseline"].iloc[0]
    summary["ml_change_points"] = summary.ml_ilp - baseline.ml_ilp
    summary["gap_change_points"] = summary.gap_points - baseline.gap_points
    summary.to_csv(res / "sensitivity_summary.csv", index=False)
    return summary


# Hand-picked planner constants: the default first, then the values tried.
# batch_rest 1.0 counts every patch's downtime in full, i.e. no batching saving.
CONSTANTS = {"batch_rest": (0.15, 0.0, 0.3, 0.5, 1.0),    # downtime share of a batched host's shorter patches
             "batch_rest_dt10": (0.15, 0.0, 0.3, 0.5, 1.0),   # the same with a 10% downtime limit, so downtime binds
             "ha_share": (0.5, 0.0, 0.75),                 # share of an HA group allowed offline (0 -> one host)
             "mitigation_strength": (1.0, 0.5, 1.5),       # scales each control's reduction in MITIGATION_WEIGHTS
             "hop": (0.5, 0.0, 0.25, 0.75)}                # attack-path attenuation per upstream hop


def synthetic_groups_and_controls(hosts, seed):
    """Neither the simulator nor the sample inventories have HA groups or compensating controls, so the constants
    check assigns them at random: about 40% of each exposure tier's hosts in groups of 2-4, and one control on
    about 30% of internet and DMZ hosts."""
    rng = np.random.default_rng(seed)
    group = np.full(len(hosts), "", dtype=object)
    for tier, idx in hosts.groupby("exposure").indices.items():
        idx = rng.permutation(idx)[:int(round(0.4 * len(idx)))]
        k = 0
        while len(idx) - k >= 2:
            size = min(int(rng.integers(2, 5)), len(idx) - k)
            group[idx[k:k + size]] = f"{tier}-{k}"
            k += size
    control = np.full(len(hosts), "none", dtype=object)
    edge = np.flatnonzero(hosts["exposure"].isin(["internet", "dmz"]).to_numpy())
    edge = edge[rng.random(len(edge)) < 0.3]
    control[edge] = rng.choice(["waf", "segmented", "mfa", "edr", "allowlist"], len(edge))
    return dict(zip(hosts["host"], group)), dict(zip(hosts["host"], control))


def run_constants(cves, cfg, res):
    """Vary one hand-picked planner constant at a time on the backtest inventories (20% budget).

    batch_rest (also with a 10% downtime limit) and ha_share switch that constraint on for both ML + ILP and EPSS + ILP (ILP picks refilled by
    enforce_constraints, as in the planner); mitigation_strength rescales both benefits on controlled hosts; hop
    reruns the attack-path experiment (ILP vs NSGA-II on the attack-path objective). `overlap` is the Jaccard
    similarity of the ML plan (NSGA-II for hop) with the plan at the default value.
    """
    oc = cfg["optimize"]
    rows = []
    for k in range(cfg["evaluation"]["n_inventories"]):
        seed = cfg["seed"] + k
        hosts, patches, links = build_inventory(cves, cfg, seed)
        exposed = links.loc[links.label == 1, "patch_id"].unique()
        group, control = synthetic_groups_and_controls(hosts, seed + 500)
        patches = patches.assign(service_group=patches["host"].map(group), mitigation=patches["host"].map(control))
        budget, dt_limit = 0.2 * patches["cost"].sum(), oc["downtime_fraction"] * patches["downtime"].sum()

        def cover(x):
            return 100 * np.isin(exposed, patches["patch_id"].to_numpy()[x]).mean() if len(exposed) else np.nan

        def planned(df, dt=None, **kw):
            out = {}
            for name, ben in (("ml", "benefit"), ("epss", "benefit_epss")):
                pb = Problem(df.assign(benefit=df[ben]), budget, dt_limit if dt is None else dt, **kw)
                out[name] = enforce_constraints(pb, select_ilp(pb, oc["ilp_time_limit"]))
                assert pb.feasible(out[name]), "infeasible constants plan"
            ml_ben = df["benefit"].to_numpy()
            return {"ml_cov": cover(out["ml"]), "epss_cov": cover(out["epss"]),
                    "risk_pct": 100 * ml_ben[out["ml"]].sum() / ml_ben.sum()}, out["ml"]

        for parameter, values in CONSTANTS.items():
            ref = None
            for value in values:
                if parameter == "hop":
                    pb = Problem(patches, budget, dt_limit)
                    x_ilp = select_ilp(pb, oc["ilp_time_limit"])
                    ext = build_ext(patches, hosts, oc["attack_path_gamma"], hop=value)
                    pb.set_ext(ext)
                    x = pick_from_front(select_nsga2(pb, oc["nsga_pop"], oc["nsga_gens"], seed=seed), pb.budget)
                    total = float(ext_benefit(np.ones(len(x), bool), ext)[0])
                    m = {"ml_cov": cover(x_ilp), "nsga_cov": cover(x),
                         "ext_ilp_pct": 100 * float(ext_benefit(x_ilp, ext)[0]) / total,
                         "ext_nsga_pct": 100 * float(ext_benefit(x, ext)[0]) / total}
                    m["ext_advantage"] = m["ext_nsga_pct"] - m["ext_ilp_pct"]
                elif parameter == "mitigation_strength":
                    f = patches["mitigation"].map(lambda c: mitigation_factor(c, value)).to_numpy()
                    m, x = planned(patches.assign(benefit=patches["benefit"] * f,
                                                  benefit_epss=patches["benefit_epss"] * f))
                elif parameter.startswith("batch_rest"):
                    dt = 0.10 * patches["downtime"].sum() if parameter == "batch_rest_dt10" else None
                    m, x = planned(patches, dt, batch_downtime=True, batch_rest=value)
                else:
                    m, x = planned(patches, ha_groups=True, ha_share=value)
                ref = x if ref is None else ref
                m["overlap"] = (x & ref).sum() / max((x | ref).sum(), 1)
                rows.append({"inventory": k, "parameter": parameter, "value": value, "default": value == values[0],
                             **m})
        print(f"[constants] inventory {k + 1}/{cfg['evaluation']['n_inventories']}")
    df = pd.DataFrame(rows)
    df["gap_points"] = df["ml_cov"] - df["epss_cov"]
    df.to_csv(res / "constants_runs.csv", index=False)
    g = df.groupby(["parameter", "value"], sort=False)
    summary = g.mean(numeric_only=True).drop(columns="inventory")
    summary.insert(0, "inventories", g.size())
    for col in ("gap_points", "ext_advantage"):   # normal-approximation 95% half-width over paired inventories
        summary[col + "_ci95"] = 1.96 * g[col].sem()
        summary[col + "_negative"] = g[col].apply(lambda v: (v < 0).sum() if v.notna().any() else np.nan)
    summary = summary.reset_index()
    summary.to_csv(res / "constants_sensitivity.csv", index=False)
    return summary


def main(name=None):
    ds = dataset(name)
    ensure_dirs(ds)
    RES = ds.res
    cfg = load_config(ds.name)
    oc = cfg["optimize"]
    cves = load_scored(ds.name)
    rows = []
    n_inv = cfg["evaluation"]["n_inventories"]
    for k in range(n_inv):
        seed = cfg["seed"] + k
        hosts, patches, links = build_inventory(cves, cfg, seed)
        T, D = patches["cost"].sum(), patches["downtime"].sum()
        # one NSGA-II run per inventory -> Pareto front; budgets are read off the same front
        pb_max = Problem(patches, max(oc["budget_fracs"]) * T, oc["downtime_fraction"] * D)
        t = time.time()
        front = (select_nsga2(pb_max, oc["nsga_pop"], oc["nsga_gens"], seed=seed), None)
        front = (front[0], time.time() - t)
        for frac in oc["budget_fracs"]:
            pb, sel = run_strategies(patches, links, frac, cfg, front, seed)
            ilp_b = patches["benefit"].to_numpy()[sel["ml_ilp"][0]].sum()
            for name, (x, rt) in sel.items():
                assert pb.feasible(x), f"{name} infeasible"
                m = score_selection(x, patches, links)
                m.update(inventory=k, n_hosts=len(hosts), n_patches=len(patches), budget_frac=frac,
                         strategy=name, runtime_s=rt, opt_gap_pct=100 * (ilp_b - m["benefit"]) / ilp_b)
                rows.append(m)
        print(f"[eval] inventory {k + 1}/{n_inv} done ({len(hosts)} hosts, {len(patches)} patches)")
    res = pd.DataFrame(rows)
    res.to_csv(RES / "backtest_runs.csv", index=False)
    summ = res.groupby(["budget_frac", "strategy"]).agg(
        coverage_mean=("coverage_pct", "mean"), coverage_std=("coverage_pct", "std"),
        exposure_mean=("exposure_coverage_pct", "mean"), exposure_std=("exposure_coverage_pct", "std"),
        residual_mean=("residual_risk", "mean"), residual_std=("residual_risk", "std"),
        gap_mean=("opt_gap_pct", "mean"), runtime_mean=("runtime_s", "mean")).reset_index()
    summ["strategy"] = pd.Categorical(summ["strategy"], STRATS, ordered=True)
    summ = summ.sort_values(["budget_frac", "strategy"])
    summ.to_csv(RES / "backtest_summary.csv", index=False)

    # curves + Pareto front on the first inventory (used by the dashboard)
    hosts, patches, links = build_inventory(cves, cfg, cfg["seed"])
    T, D = patches["cost"].sum(), patches["downtime"].sum()
    pb_max = Problem(patches, 0.4 * T, oc["downtime_fraction"] * D)
    front = select_nsga2(pb_max, oc["nsga_pop"], oc["nsga_gens"], seed=cfg["seed"])
    pd.DataFrame({"cost": front[2], "risk_reduction": front[1], "cost_pct": 100 * front[2] / T}).to_csv(
        RES / "pareto_front.csv", index=False)
    curve = []
    for frac in np.linspace(0.02, 0.4, 20):
        pb, sel = run_strategies(patches, links, frac, cfg, (front, 0.0), cfg["seed"])
        for name, (x, _) in sel.items():
            m = score_selection(x, patches, links)
            curve.append({"budget_pct": 100 * frac, "strategy": name, "coverage_pct": m["coverage_pct"],
                          "exposure_coverage_pct": m["exposure_coverage_pct"],
                          "risk_reduction": m["benefit"], "residual_risk": m["residual_risk"]})
    pd.DataFrame(curve).to_csv(RES / "budget_curves.csv", index=False)

    run_extended(cves, cfg, RES)
    run_robustness(cves, cfg, RES)
    if ds.name == "real":
        run_sensitivity(cves, cfg, RES)
        run_constants(cves, cfg, RES)
    pd.set_option("display.width", 200)
    print("\n[eval] mean over", n_inv, "inventories (coverage % of later-KEV CVEs;", ds.label + ")")
    print(summ.round(2).to_string(index=False))


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", choices=["real", "synthetic"])
    parser.add_argument("--sensitivity-only", action="store_true")
    parser.add_argument("--extended-only", action="store_true", help="rerun only the attack-path experiment")
    parser.add_argument("--constants-only", action="store_true", help="rerun only the planner-constants check")
    args = parser.parse_args()
    if args.sensitivity_only:
        ds = dataset(args.dataset or "real")
        run_sensitivity(load_scored(ds.name), load_config(ds.name), ds.res)
    elif args.constants_only:
        ds = dataset(args.dataset or "real")
        print(run_constants(load_scored(ds.name), load_config(ds.name), ds.res).round(3).to_string(index=False))
    elif args.extended_only:
        ds = dataset(args.dataset)
        run_extended(load_scored(ds.name), load_config(ds.name), ds.res)
    else:
        main(args.dataset)
