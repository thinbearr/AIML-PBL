"""Demo and planning server for the project (standard library HTTP + project deps).

Local use:   python server.py                         -> http://127.0.0.1:8000, one workspace per browser
Real data:   python server.py --dataset real          (after python run_pipeline.py --dataset real)
Team use:    python server.py --team --host 0.0.0.0 --certfile cert.pem --keyfile key.pem --backup-dir backups
             (create accounts first with python manage.py add-user NAME)
Run python server.py --help for every option.
"""
import argparse
import hashlib
import json
import logging
import mimetypes
import os
import sqlite3
import ssl
import sys
import threading
import time
import webbrowser
from collections import OrderedDict, defaultdict
from concurrent.futures import Future
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs
from uuid import uuid4

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "web"
sys.path.insert(0, str(ROOT / "src"))
from common import dataset, load_config  # noqa: E402
import model as model_mod  # noqa: E402,F401  (needed to unpickle the featurizer)
from drift import assess_drift, reference_profile
from explain import TreeAttribution, explain_stacker
from publication import predictors
from operations import refresh_health
import planner_worker  # noqa: E402
from data_synth import PRODUCTS  # noqa: E402
from inventory_import import parse as parse_inventory  # noqa: E402
from inventory_store import AuthError, Forbidden, InventoryChanged, InventoryStore  # noqa: E402
from jobs import Busy, Jobs, SolverPool  # noqa: E402
from optimize import Problem, build_ext, ext_benefit, pick_from_front  # noqa: E402
from simulate import IMPACT, build_from_items, build_inventory  # noqa: E402
from versions import RangeIndex  # noqa: E402

STRATS = ["random", "cvss_sorted", "epss_sorted", "epss_ilp", "ml_greedy", "ml_ilp", "ml_nsga2"]
POOLED = {"epss_ilp", "ml_ilp", "ml_nsga2"}          # slow solvers run in the worker processes
KNOWN = {p[0] for p in PRODUCTS}
ROLE_RANK = {"viewer": 0, "editor": 1, "owner": 2}

# Study data, filled by load_study(). Kept out of import time so solver worker processes (which re-import the
# main module on Windows) stay small.
DS = cfg = SCORED = OPEN_CVES = OPEN_CVES_ALL = ALL_KNOWN = RAWDF = MODEL = MODEL_METRICS = XBG = GROUPS = RANGES = PLANNER = EMB = None
LIVE_INFO = None
DRIFT_INFO = None
RECEIPT_DRIFT_INFO = None   # shift against the receipt model's own 2024 receipts
OPERATIONAL = None
TREE_EXPLAINER = None
STACK_BACKGROUND = None
BASE_RAW = 0.0
POOL = SolverPool(0)


def load_study(name=None):
    global DS, cfg, SCORED, OPEN_CVES, OPEN_CVES_ALL, ALL_KNOWN, RAWDF, MODEL, MODEL_METRICS, XBG, BASE_RAW, GROUPS, RANGES, PLANNER, EMB
    global TREE_EXPLAINER, LIVE_INFO, DRIFT_INFO, RECEIPT_DRIFT_INFO, OPERATIONAL, STACK_BACKGROUND
    LIVE_INFO = None
    DRIFT_INFO = RECEIPT_DRIFT_INFO = None
    DS = dataset(name)
    cfg = load_config(DS.name)
    needed = [DS.proc / "scored_cves.parquet", DS.proc / "model.joblib", DS.res / "model_metrics.json", DS.raw]
    missing = [str(p.relative_to(ROOT)) for p in needed if not p.exists()]
    if missing:
        sys.exit(f"The {DS.name} study artifacts are missing ({', '.join(missing)}). "
                 f"Run: python run_pipeline.py --dataset {DS.name}")
    SCORED = pd.read_parquet(DS.proc / "scored_cves.parquet")
    RAWDF = pd.read_parquet(DS.raw).set_index("cve_id")
    MODEL = joblib.load(DS.proc / "model.joblib")
    MODEL_METRICS = json.loads((DS.res / "model_metrics.json").read_text(encoding="utf-8"))
    # The model behind the planner's probability (artifacts from before model selection: the forest).
    PLANNER = MODEL.get("planner") or model_mod.PlannerModel("random_forest", MODEL["rf"])
    EMB = None
    if PLANNER.uses_text:   # CySecBERT description vectors, memory-mapped; looked up by CVE id
        ids = np.load(DS.proc / "desc_embedding_ids.npy")
        EMB = (np.load(DS.proc / "desc_embeddings.npy", mmap_mode="r"), pd.Series(np.arange(len(ids)), index=ids))
    affected = pd.read_parquet(DS.affected) if DS.affected and DS.affected.exists() else None
    corrections, removed = [], []
    live_path = DS.proc / "live_cves.parquet"
    if DS.name == "real" and live_path.exists():
        live = pd.read_parquet(live_path)
        if live.attrs.get("model_sha256") != hashlib.sha256((DS.proc / "model.joblib").read_bytes()).hexdigest():
            raise RuntimeError("Live scores belong to a different model. Run python src/refresh.py.")
        corrections, removed = live.attrs.get("study_corrections", []), live.attrs.get("removed_cves", [])
        if "study_ranges" in live.attrs:
            affected = pd.DataFrame(live.attrs["study_ranges"])
        LIVE_INFO = {k: live.attrs.get(k) for k in ("model_sha256", "receipt_model_sha256", "model_route", "kev_release", "epss_latest", "refreshed_at")}
        LIVE_INFO.update(cves=len(live), unlabelled=int(live.label.isna().sum()) if len(live) else 0,
                         corrected_study_cves=len(corrections), withdrawn_cves=len(removed))
        DRIFT_INFO = live.attrs.get("drift_report")
        RECEIPT_DRIFT_INFO = live.attrs.get("receipt_drift_report")
        live.attrs.clear()
        if len(live):
            ranges = [{"cve_id": cid, **entry} for cid, entries in zip(live.cve_id, live.pop("affected"))
                      for entry in entries]
            if ranges:
                affected = pd.concat([affected, pd.DataFrame(ranges)], ignore_index=True)
            if DRIFT_INFO is None and DS.name == "real":
                train_rows = RAWDF[RAWDF.published <= pd.Timestamp(cfg["data"]["train_end"])]
                DRIFT_INFO = assess_drift(reference_profile(train_rows), predictors(live))
            RAWDF = pd.concat([RAWDF, live.set_index("cve_id")])
            SCORED = pd.concat([SCORED, live.reindex(columns=SCORED.columns)], ignore_index=True)
    OPERATIONAL = operational_catalogue(SCORED, corrections, removed)
    OPEN_CVES = OPERATIONAL[OPERATIONAL.split.isin(["test", "post_study", "unlabelled"]) &
                            OPERATIONAL["product"].isin(KNOWN)].reset_index(drop=True)
    OPEN_CVES_ALL = OPERATIONAL[OPERATIONAL.split.isin(["test", "post_study", "unlabelled"]) &
                                (OPERATIONAL["product"] != "unknown")].reset_index(drop=True)
    ALL_KNOWN = (set(OPERATIONAL["product"].dropna().unique()) - {"unknown"}) | KNOWN
    train_ids = SCORED.loc[SCORED.split == "train", "cve_id"].sample(80, random_state=cfg["seed"])
    XBG = planner_matrix(list(train_ids))
    BASE_RAW = float(PLANNER.raw(XBG).mean())  # average model score of a typical CVE
    STACK_BACKGROUND = (model_mod.stack_features(PLANNER.raw(XBG), RAWDF.loc[list(train_ids)])
                        if MODEL.get("stack") is not None else None)
    cols = list(XBG.columns)
    GROUPS = {
        "CVSS vector (AV/AC/PR/UI/S)": [c for c in cols if c.split("_")[0] in ("av", "ac", "pr", "ui", "scope")],
        "Impact (C/I/A)": [c for c in cols if c.split("_")[0] in ("c", "i", "a")],
        "CVSS base score": ["cvss"],
        "Weakness type (CWE)": [c for c in cols if c.startswith("cwe_")],
        "Vendor / product popularity": ["vendor_freq", "product_freq"],
        "Reference count": ["n_refs"],
        "Description wording": [c for c in cols if c.startswith("tf_")],
        "Description meaning (CySecBERT)": [c for c in cols if c.startswith("bert_")],
        "EPSS inside the model": [c for c in cols if c in ("epss", "epss_known")],
    }
    GROUPS = {g: c for g, c in GROUPS.items() if c}
    TREE_EXPLAINER = (TreeAttribution(PLANNER, XBG) if PLANNER.key in
                      {"xgboost", "xgboost_bert", "random_forest", "rf_bert"} else None)
    RANGES = RangeIndex(affected) if affected is not None else None


def operational_catalogue(scored, corrections, removed):
    """Apply current matching metadata without altering frozen scores or evaluation rows."""
    current = scored[~scored.cve_id.isin(removed)].copy().set_index("cve_id")
    if corrections:
        updates = pd.DataFrame(corrections).set_index("cve_id")
        fields = [c for c in ("product", "vendor", "ptype", "description", "cvss", "cwe", "av", "c", "i", "a") if c in updates]
        current.update(updates[fields])
    return current.reset_index()


def planner_matrix(cve_ids):
    """Feature rows for the planner's model: publication-time features, plus CySecBERT components if it uses text."""
    x = MODEL["featurizer"].transform(predictors(RAWDF.loc[cve_ids].reset_index()))
    if PLANNER.uses_text and "text_pcs" in RAWDF and len(cve_ids) == 1:
        pcs = RAWDF.at[cve_ids[0], "text_pcs"]
        if isinstance(pcs, (list, np.ndarray)):
            return pd.concat([x, pd.DataFrame([pcs], columns=[f"bert_{i}" for i in range(len(pcs))])], axis=1)
    emb = None
    if EMB is not None:
        vectors, pos = EMB
        emb = np.asarray(vectors[pos.loc[cve_ids].to_numpy()], np.float32)
    return PLANNER.matrix(x, emb)


def provenance():
    return {"name": DS.name, "label": DS.label, "sources": MODEL_METRICS["_meta"].get("sources"),
            "version_matching": RANGES is not None, "live": LIVE_INFO}


class Inv:
    """One inventory (simulated or uploaded) + derived arrays."""

    def __init__(self, hosts, patches, links, seed):
        self.hosts, self.patches, self.links, self.seed = hosts.reset_index(drop=True), patches, links, seed
        self.T, self.D = float(patches.cost.sum()), float(patches.downtime.sum())
        self.total_risk = float(patches.benefit.sum())
        self.unobservable = int(links.label.isna().sum())
        self.total_exploited = int(links.label.sum())
        self.exposed = links.loc[links.label == 1, "patch_id"].unique()   # patches holding a later-KEV CVE
        self.top = links.sort_values("risk", ascending=False).drop_duplicates("patch_id").set_index("patch_id")
        self.hosts["initial_risk"] = self.hosts["host"].map(patches.groupby("host").benefit.sum()).fillna(0.0)
        self.ext = build_ext(patches, self.hosts, cfg["optimize"]["attack_path_gamma"])
        self.ext_total = float(ext_benefit(np.ones(len(patches), bool), self.ext)[0])
        self.cache = OrderedDict()     # solver key -> Future, shared by concurrent identical requests
        self.solver_lock = threading.Lock()
        self.source, self.name, self.report = "synthetic", None, None
        self.topology_source = (str(hosts["topology_source"].iloc[0])
                                if "topology_source" in hosts and len(hosts) else "simulated")
        self.layout = self._layout()

    def arrays(self, deps):
        p = self.patches
        return {"benefit": p.benefit.to_numpy(float), "cost": p.cost.to_numpy(float),
                "downtime": p.downtime.to_numpy(float),
                "requires": p.requires.to_numpy(int) if deps else np.full(len(p), -1),
                "max_cvss": p.max_cvss.to_numpy(float), "sum_epss": p.sum_epss.to_numpy(float),
                "benefit_epss": p.benefit_epss.to_numpy(float),
                "host": p.host.to_numpy(),
                "service_group": p.service_group.fillna("").to_numpy() if "service_group" in p else np.full(len(p), "")}

    def _layout(self):
        h = self.hosts
        rng = np.random.default_rng(self.seed)
        band = {"internet": 0.10, "dmz": 0.48, "internal": 0.86}
        xs = np.zeros(len(h))
        inet = np.flatnonzero(h.exposure == "internet")
        xs[inet] = (np.arange(len(inet)) + 0.5) / max(len(inet), 1)
        for tier in ("dmz", "internal"):
            for i in np.flatnonzero(h.exposure == tier):
                p = h.parent[i]
                xs[i] = (xs[p] if p >= 0 else rng.random()) + rng.normal(0, 0.035 if tier == "dmz" else 0.05)
        xs = np.clip(xs, 0.01, 0.99)
        ys = np.array([band[e] for e in h.exposure]) + rng.normal(0, 0.045, len(h))
        return np.column_stack([xs, np.clip(ys, 0.02, 0.98)])


def make_inventory(seed, n_hosts=None):
    hosts, patches, links = build_inventory(OPEN_CVES, cfg, seed, n_hosts)
    return Inv(hosts, patches, links, seed)


def build_upload(body):
    text, name = body.get("csv", ""), body.get("name", "upload.csv")
    if not isinstance(text, str) or not isinstance(name, str):
        raise ValueError("csv and name must be strings.")
    open_pool = OPEN_CVES_ALL if OPEN_CVES_ALL is not None else OPEN_CVES
    known_pool = ALL_KNOWN if ALL_KNOWN is not None else KNOWN
    items, report, cols, df = parse_inventory(text, OPERATIONAL, open_pool, RANGES, known_pool)
    hosts, patches, links, dropped = build_from_items(OPERATIONAL, cfg, items, cfg["seed"])
    inv = Inv(hosts, patches, links, cfg["seed"])
    inv.source, inv.name, inv.report = "upload", name, report
    report.update({"cves": int(links.cve_id.nunique()), "instances": int(len(links)), "patches": int(len(patches)),
                   "total_cost": float(patches.cost.sum()), "dropped_requirements": dropped[:25],
                   "topology_source": inv.topology_source,
                   "dataset": DS.name,
                   "top_hosts": inv.hosts.sort_values("initial_risk", ascending=False).head(8)[
                       ["host", "exposure", "criticality", "initial_risk"]].round(2).to_dict("records")})
    if dropped:
        report["notes"].append(f"{len(dropped)} prerequisites named a product that is not a patch on the same host "
                               "and were ignored.")
    # Keep only the inventory columns used for matching and reporting.
    if text.lstrip().startswith(("{", "[")):
        return inv, {"csv": df.to_csv(index=False), "name": name}
    return inv, {"csv": df[list(dict.fromkeys(cols.values()))].to_csv(index=False), "name": name}


# ---------------------------------------------------------------- planning
def opt_flags(q):
    return (
        choice(q, "batch_dt", "0", ("0", "1")) == "1",
        number(q1(q, "robust_sigma", "0"), "robust_sigma", 0, 0.5),
        choice(q, "ha_groups", "0", ("0", "1")) == "1",
        choice(q, "obj3", "0", ("0", "1")) == "1",
    )


def solve(inv, strategy, pct, dt_frac, deps, ext, flags=(False, 0.0, False, False)):
    key = (strategy, pct, dt_frac, deps, ext, flags)
    return cached(inv, key, lambda: solve_uncached(inv, *key))


def cached(inv, key, compute):
    """One computation per key and inventory; concurrent requests for the same key wait for the first."""
    with inv.solver_lock:
        fut = inv.cache.get(key)
        owner = fut is None
        if owner:
            fut = inv.cache[key] = Future()
            if len(inv.cache) > 96:
                inv.cache.popitem(last=False)
        inv.cache.move_to_end(key)
    if owner:
        try:
            fut.set_result(compute())
        except BaseException as exc:
            with inv.solver_lock:
                if inv.cache.get(key) is fut:
                    del inv.cache[key]
            fut.set_exception(exc)
    return fut.result()


def solve_uncached(inv, strategy, pct, dt_frac, deps, ext, flags=(False, 0.0, False, False)):
    oc = cfg["optimize"]
    batch_dt, robust_sigma, ha_groups, obj3 = flags
    args = (inv.arrays(deps), pct / 100 * inv.T, dt_frac * inv.D, strategy,
            inv.ext if (ext and strategy == "ml_nsga2") else None, cfg["seed"], oc["nsga_pop"], oc["nsga_gens"], 20,
            batch_dt, robust_sigma, ha_groups, obj3)
    if strategy in POOLED:
        return POOL.run(planner_worker.solve, *args)
    return planner_worker.solve(*args)


def q1(q, k, d):
    return q.get(k, [d])[0]


def number(value, name, minimum, maximum, cast=float):
    try:
        if isinstance(value, bool) or (cast is int and isinstance(value, float) and not value.is_integer()):
            raise ValueError
        n = cast(value)
        if minimum <= n <= maximum:
            return n
    except (TypeError, ValueError, OverflowError):
        pass
    raise ValueError(f"{name} must be {'an integer' if cast is int else 'a number'} between {minimum} and {maximum}.")


def choice(q, name, default, allowed):
    value = q1(q, name, default)
    if value not in allowed:
        raise ValueError(f"{name} must be one of {', '.join(allowed)}.")
    return value


def params(q):
    return (choice(q, "strategy", "ml_ilp", STRATS), number(q1(q, "pct", "20"), "pct", 0, 100),
            number(q1(q, "dt", "25"), "dt", 0, 100) / 100,
            choice(q, "deps", "1", ("0", "1")) == "1", choice(q, "ext", "0", ("0", "1")) == "1")


def summarize(inv, x, strategy, rt, flags=(False, 0.0, False, False)):
    sel = inv.patches[x]
    lk = inv.links[inv.links.patch_id.isin(sel.patch_id)]
    batch_dt, robust_sigma, ha_groups, _ = flags
    cost_used = float(sel.cost.sum())
    dt_used = float(sel.downtime.sum())
    raw_dt = dt_used
    if batch_dt or robust_sigma > 0 or ha_groups:
        pb = Problem(inv.patches, inv.T, inv.D, batch_downtime=batch_dt, robust_sigma=robust_sigma, ha_groups=ha_groups)
        ec, edt, _ = pb.eval_constraints(x[None, :])
        cost_used, dt_used = float(ec[0]), float(edt[0])
    return {"strategy": strategy, "runtime_s": rt, "n_selected": int(x.sum()), "cost_used": cost_used,
            "downtime_used": dt_used, "raw_downtime_used": raw_dt,
            "risk_removed_pct": 100 * float(sel.benefit.sum()) / inv.total_risk if inv.total_risk else 0.0,
            "ext_removed_pct": 100 * float(ext_benefit(x, inv.ext)[0]) / inv.ext_total if inv.ext_total else 0.0,
            "hosts_touched": int(sel.host.nunique()), "exploited_covered": int(lk.label.sum()),
            "coverage_pct": 100 * float(lk.label.sum()) / max(inv.total_exploited, 1),
            "exposure_coverage_pct": 100 * float(np.isin(inv.exposed, sel.patch_id).sum()) / max(len(inv.exposed), 1),
            "unobservable": inv.unobservable, "unobservable_selected": int(lk.label.isna().sum()),
            "exposures_total": int(len(inv.exposed))}


def api_plan(q, inv):
    strategy, pct, dt, deps, ext = params(q)
    flags = opt_flags(q)
    x, rt = solve(inv, strategy, pct, dt, deps, ext, flags)
    sel = inv.patches[x]
    unknown_per = inv.links[inv.links.label.isna()].groupby("patch_id").size()
    exp_per = inv.links[inv.links.label == 1].groupby("patch_id").size()
    rows = []
    for r in sel.sort_values("benefit", ascending=False).itertuples():
        top = inv.top.loc[r.patch_id]
        rows.append({"patch_id": int(r.patch_id), "host": r.host, "product": r.product, "ptype": r.ptype,
                     "exposure": r.exposure, "criticality": int(r.criticality), "n_cves": int(r.n_cves),
                     "benefit": round(r.benefit, 3), "cost": round(r.cost, 2), "downtime": r.downtime,
                     "requires": int(r.requires), "top_cve": top.cve_id, "top_p": round(float(top.p_exploit), 3),
                     "ratio": round(r.benefit / r.cost, 3), "exploited": int(exp_per.get(r.patch_id, 0)),
                     "unobservable": int(unknown_per.get(r.patch_id, 0)),
                     "service_group": getattr(r, "service_group", ""),
                     "mitigation": getattr(r, "mitigation", "none"),
                     "effort_source": getattr(r, "effort_source", "estimate")})
    patched = set(sel.host)
    resid = inv.patches.assign(sel=x).loc[lambda d: ~d.sel].groupby("host").benefit.sum()
    hosts = [{"i": i, "host": h.host, "exposure": h.exposure, "crit": int(h.criticality), "parent": int(h.parent),
              "x": float(inv.layout[i][0]), "y": float(inv.layout[i][1]), "initial": float(h.initial_risk),
              "residual": float(resid.get(h.host, 0.0)), "patched": h.host in patched}
             for i, h in enumerate(inv.hosts.itertuples())]
    return {**summarize(inv, x, strategy, rt, flags), "inventory_id": inv.inventory_id, "pct": pct,
            "budget": pct / 100 * inv.T, "total_cost": inv.T, "total_exploited": inv.total_exploited,
            "topology_source": inv.topology_source, "batch_dt": flags[0], "robust_sigma": flags[1],
            "ha_groups": flags[2], "obj3": flags[3], "plan": rows, "hosts": hosts,
            "tradeoffs": plan_tradeoffs(inv, strategy, pct, dt, deps, ext, flags, x)}


def plan_tradeoffs(inv, strategy, pct, dt_frac, deps, ext, flags, chosen):
    """With 3 objectives on, the other in-budget NSGA-II plans that give up risk for less downtime."""
    if not flags[3] or strategy != "ml_nsga2":
        return []
    oc = cfg["optimize"]
    plans = cached(inv, ("tradeoffs", pct, dt_frac, deps, ext, flags), lambda: POOL.run(
        planner_worker.tradeoffs, inv.arrays(deps), pct / 100 * inv.T, dt_frac * inv.D, inv.ext if ext else None,
        cfg["seed"], oc["nsga_pop"], oc["nsga_gens"], *flags[:3]))
    keys = ("n_selected", "cost_used", "downtime_used", "risk_removed_pct", "ext_removed_pct")
    rows = []
    for x in plans:
        s = summarize(inv, x, strategy, 0.0, flags)
        rows.append({**{k: s[k] for k in keys}, "shown": bool((x == chosen).all())})
    return rows


def api_strategies(q, inv):
    _, pct, dt, deps, ext = params(q)
    flags = opt_flags(q)
    summaries = []
    for strategy in STRATS:
        selected, runtime = solve(inv, strategy, pct, dt, deps, ext, flags)
        summaries.append(summarize(inv, selected, strategy, runtime, flags))
    return summaries


SWEEP_STRATS = ["random", "cvss_sorted", "epss_sorted", "epss_ilp", "ml_ilp"]


def api_sweep(q, inv):
    """Every method on the same inventory at several patch-hour budgets, scored against what was exploited later."""
    _, _, dt, deps, _ = params(q)
    rows = []
    for pct in (5, 10, 15, 20, 25, 30, 35, 40):
        for strategy in SWEEP_STRATS:
            selected, runtime = solve(inv, strategy, pct, dt, deps, False)
            r = summarize(inv, selected, strategy, runtime)
            rows.append({"strategy": strategy, "pct": pct, "hours": r["cost_used"], "n_selected": r["n_selected"],
                         "exposure_coverage_pct": r["exposure_coverage_pct"], "exploited_covered": r["exploited_covered"],
                         "risk_removed_pct": r["risk_removed_pct"]})
    return {"rows": rows, "total_hours": float(inv.T), "exposures_total": int(len(inv.exposed)),
            "total_exploited": int(inv.total_exploited), "unobservable": int(inv.unobservable), "patches": int(len(inv.patches))}


ORDER_MODELS = [("cvss", "Highest CVSS (usual practice)"), ("epss", "EPSS score"), ("p_logreg", "Logistic regression"),
                ("p_decision_tree", "Decision tree"), ("p_gboost", "Gradient boosting"), ("p_exploit", "Our model")]


def api_orders(q, inv):
    """Each scorer's ranking of the CVEs in this inventory, and what really happened to the ones it put first."""
    n = number(q1(q, "n", "10"), "n", 3, 50, int)
    ids = inv.links.cve_id.unique()
    df = SCORED[SCORED.cve_id.isin(ids)][["cve_id", "product", "published", "label", "kev_date", "cvss", "epss", "p_logreg", "p_decision_tree", "p_gboost", "p_exploit"]].drop_duplicates("cve_id")
    known = df[df.label.notna()]
    df = known          # only CVEs whose outcome is known can be judged
    out = []
    for col, name in ORDER_MODELS:
        d = df.sort_values([col, "cve_id"], ascending=[False, True])
        top = d.head(n)
        rows = []
        for r in top.itertuples():
            days = int((r.kev_date - r.published).days) if pd.notna(r.kev_date) and pd.notna(r.published) else None
            rows.append({"cve_id": r.cve_id, "product": r.product, "score": float(getattr(r, col)),
                         "label": int(r.label) if pd.notna(r.label) else None, "days": days if pd.notna(r.label) and r.label == 1 else None})
        hits = [i + 1 for i, r in enumerate(d.itertuples()) if pd.notna(r.label) and r.label == 1]
        out.append({"key": col, "name": name, "top": rows, "hits_in_top": int(sum(1 for r in rows if r["label"] == 1)),
                    "first_hit_rank": hits[0] if hits else None})
    return {"n": n, "n_cves": int(len(df)), "n_known": int(len(known)), "n_exploited": int((known.label == 1).sum()), "models": out}


class RecordMissing(Exception):
    pass


def api_patch(q, inv):
    try:
        pid = int(q1(q, "id", "0"))
    except ValueError:
        raise ValueError("id must be an integer.") from None
    rows = inv.patches[inv.patches.patch_id == pid]
    if rows.empty:
        raise RecordMissing("Patch not found in this inventory.")
    r = rows.iloc[0]
    lk = inv.links[inv.links.patch_id == pid].sort_values("risk", ascending=False)
    meta = SCORED.set_index("cve_id")
    cves = [{"cve_id": c.cve_id, "p_exploit": round(float(c.p_exploit), 3), "cvss": float(c.cvss),
             "epss": round(float(c.epss), 3), "risk": round(float(c.risk), 3), "kev_later": int(c.label) if pd.notna(c.label) else None,
             "desc": str(meta.loc[c.cve_id, "description"]) if c.cve_id in meta.index else ""}
            for c in lk.head(25).itertuples()]
    req = None
    if r.requires >= 0:
        rr = inv.patches[inv.patches.patch_id == r.requires].iloc[0]
        req = {"patch_id": int(rr.patch_id), "product": rr["product"]}   # rr.product is Series.product(), not the column
    top = meta.loc[cves[0]["cve_id"]]
    nc = cfg["network"]
    return {"patch": {k: (v.item() if hasattr(v, "item") else v) for k, v in r.to_dict().items()},
            "n_total_cves": int(len(lk)), "cves": cves, "requires": req,
            "formula": {"p_mean": float(lk.p_exploit.mean()), "sum_risk": float(lk.risk.sum()),
                        "benefit": float(r.benefit), "aggregation": "criticality x exposure x (1 - prod(1 - p x impact))",
                        "top_impact": sum(IMPACT[top[k]] for k in ("c", "i", "a")) / 1.68,
                        "exposure_weight": nc["exposure_weight"][r.exposure],
                        "base_hours": nc["base_effort_hours"].get(r.ptype, nc["base_effort_hours"]["app"]),
                        "downtime_penalty": nc["downtime_penalty"]}}


def api_replay(q, inv):
    """Both selections come from one inventory snapshot under the same constraints."""
    _, pct, dt, deps, _ = params(q)
    plans = []
    for strategy, rank in (("cvss_sorted", "max_cvss"), ("ml_ilp", "benefit")):
        x, rt = solve(inv, strategy, pct, dt, deps, False)
        selected = inv.patches[x].sort_values([rank, "patch_id"], ascending=[False, True])
        rows = selected[["patch_id", "host", "product", "cost", "benefit", "max_cvss", "requires"]]
        plans.append({**summarize(inv, x, strategy, rt), "patches": rows.to_dict("records")})
    return {"inventory_id": inv.inventory_id, "budget": pct / 100 * inv.T, "pct": pct,
            "total_exploited": inv.total_exploited, "unobservable": inv.unobservable, "deps": deps, "plans": plans}


def api_host(q, inv):
    hid = q1(q, "host", "H000")
    rows = inv.hosts[inv.hosts.host == hid]
    if rows.empty:
        raise RecordMissing("Host not found in this inventory.")
    h = rows.iloc[0]
    ps = inv.patches[inv.patches.host == hid]
    return {"host": hid, "exposure": h.exposure, "criticality": int(h.criticality),
            "parent": (inv.hosts.host[h.parent] if h.parent >= 0 else None),
            "children": int((inv.hosts.parent == h.name).sum()),
            "patches": [{"patch_id": int(p.patch_id), "product": p.product, "benefit": round(p.benefit, 2),
                         "cost": round(p.cost, 2), "n_cves": int(p.n_cves), "requires": int(p.requires)}
                        for p in ps.sort_values("benefit", ascending=False).itertuples()]}


# ---------------------------------------------------------------- CVEs / model
def api_cves(q):
    df = SCORED
    s = choice(q, "split", "test", ("all", "train", "val", "test", "post_study", "unlabelled"))
    if s != "all":
        df = df[df.split == s]
    qq = q1(q, "q", "").strip().lower()
    if qq:
        df = df[df.cve_id.str.contains(qq, case=False, regex=False) | df["product"].str.contains(qq, case=False, regex=False)]
    sort = choice(q, "sort", "p_exploit", ("p_exploit", "cvss", "epss", "published"))
    df = df.sort_values(sort, ascending=False)
    page, size = number(q1(q, "page", "0"), "page", 0, 2**31 - 1, int), 20
    sub = df.iloc[page * size:(page + 1) * size]
    return {"total": int(len(df)), "page": page, "rows": [
        {"cve_id": r.cve_id, "product": r.product, "published": str(r.published.date()), "cvss": float(r.cvss),
         "epss": round(float(r.epss), 3), "p_exploit": round(float(r.p_exploit), 4), "label": int(r.label) if pd.notna(r.label) else None,
         "split": r.split} for r in sub.itertuples()]}


def api_cve(q, inv):
    cid = q1(q, "id", "")
    matches = np.flatnonzero(SCORED.cve_id.to_numpy() == cid)
    if not len(matches):
        raise RecordMissing("CVE not found in the study dataset.")
    r = SCORED.iloc[int(matches[0])]
    x = planner_matrix([cid])
    raw_full = float(PLANNER.raw(x)[0])
    full = float(r.p_exploit)
    stacked = None
    stack_explanation = None
    if MODEL.get("stack") is not None:   # real data: the planner's probability combines the model with EPSS
        row = RAWDF.loc[[cid]]
        stacked = {"epss_percentile": float(row.epss_pct.iloc[0]), "epss_known": bool(row.epss_known.iloc[0])}
        stack_explanation = explain_stacker(MODEL["stack"], model_mod.stack_features([raw_full], row), STACK_BACKGROUND)
        stack_explanation.update(stored_probability=full, stored_score_difference=full-stack_explanation["output"],
                                 score_source="full fitted model; stored training probabilities are out-of-fold")
    shap = TREE_EXPLAINER.explain(x, GROUPS) if TREE_EXPLAINER is not None else None
    if shap:
        contrib = shap["contrib"]
    else:
        contrib = []
        for g, cols in GROUPS.items():  # marginalise one feature group over 80 real CVEs (isotonic is a step function)
            xo = pd.concat([x] * len(XBG), ignore_index=True)
            xo[cols] = XBG[cols].to_numpy()
            contrib.append({"group": g, "delta": raw_full - float(PLANNER.raw(xo).mean())})
        contrib.sort(key=lambda c: -abs(c["delta"]))
    inv_rows = inv.links[inv.links.cve_id == cid]
    return {"cve_id": cid, "product": r["product"], "vendor": r.vendor, "type": r.ptype,
            "published": str(r.published.date()), "cvss": float(r.cvss), "epss": round(float(r.epss), 3),
            "p_exploit": full, "score_source": "out_of_fold" if r.split == "train" else "stored", "description": r.description, "cwe": int(r.cwe), "split": r.split,
            "label": int(r.label) if pd.notna(r.label) else None, "kev_date": (str(pd.Timestamp(r.kev_date).date()) if pd.notna(r.kev_date) else None),
            "av": r.av, "impact": f"C:{r.c} I:{r.i} A:{r.a}", "raw_score": raw_full, "baseline_raw": BASE_RAW,
            "contrib": contrib, "shap": shap, "stack_explanation": stack_explanation,
            "instances": int(len(inv_rows)), "stacked_with_epss": stacked,
            "operational_status": "active" if cid in set(OPERATIONAL.cve_id) else "withdrawn",
            "cvss_missing": bool(RAWDF.loc[cid].get("cvss_missing", False) == True),
            "model_name": PLANNER.name,
            "rank_pct": float((SCORED.p_exploit >= full).mean() * 100), "dataset": DS.name}


def api_threshold(q):
    ratio = number(q1(q, "ratio", "50"), "ratio", 0, 1000000)
    va, te = SCORED[SCORED.split == "val"], SCORED[SCORED.split == "test"]
    ts = np.unique(np.quantile(va.p_exploit, np.linspace(0, 1, 400)))
    cost = [ratio * ((va.p_exploit < t) & (va.label == 1)).sum() + ((va.p_exploit >= t) & (va.label == 0)).sum()
            for t in ts]
    t = float(ts[int(np.argmin(cost))])
    p, y = te.p_exploit.to_numpy(), te.label.to_numpy()
    tp, fn = int(((p >= t) & (y == 1)).sum()), int(((p < t) & (y == 1)).sum())
    fp, tn = int(((p >= t) & (y == 0)).sum()), int(((p < t) & (y == 0)).sum())
    return {"ratio": ratio, "threshold": t, "tp": tp, "fn": fn, "fp": fp, "tn": tn,
            "recall": tp / max(tp + fn, 1), "precision": tp / max(tp + fp, 1), "expected_cost": ratio * fn + fp,
            "naive_cost": ratio * (tp + fn)}


def model_artifacts():
    """The files that make up the trained pipeline, with their real size on disk."""
    items = [(DS.proc / "model.joblib", "classifiers (forest, XGBoost, ...), calibrator, EPSS stacker, PCA"),
             (DS.proc / "text_encoder", "CySecBERT encoder weights + tokenizer"),
             (DS.proc / "desc_embeddings.npy", "CySecBERT vector for every CVE description"),
             (DS.proc / "scored_cves.parquet", "every CVE with its planner probability")]
    out = []
    for path, what in items:
        if path.is_dir():
            size = sum(f.stat().st_size for f in path.rglob("*") if f.is_file())
        elif path.exists():
            size = path.stat().st_size
        else:
            continue
        out.append({"path": path.relative_to(ROOT).as_posix() + ("/" if path.is_dir() else ""), "what": what,
                    "mb": round(size / 1e6, 1)})
    return out


def api_model(_):
    res = DS.res
    def evidence(path):
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
    return {"metrics": MODEL_METRICS, "dataset": provenance(), "artifacts": model_artifacts(),
            "uncertainty": evidence(res / "cve_uncertainty.json"),
            "inventory_uncertainty": evidence(res / "inventory_uncertainty.json"),
            "later_period": evidence(ROOT / "results/publication/later_period.json") if DS.name == "real" else None,
            "day0_value": evidence(res / "day0_value.json") if DS.name == "real" else None,
            "drift": DRIFT_INFO if DS.name == "real" else None,
            "receipt_drift": RECEIPT_DRIFT_INFO if DS.name == "real" else None,
            "importance": pd.read_csv(res / "feature_importance.csv").head(15).to_dict("records"),
            "calibration": pd.read_csv(res / "calibration_curve.csv").to_dict("records"),
            "sensitivity": pd.read_csv(res / "cost_sensitivity.csv").to_dict("records"),
            "tree": (res / "decision_tree.txt").read_text(encoding="utf-8")}


def api_data(_):
    df = SCORED[SCORED.split.isin(["train", "val", "test"])].copy()
    df["year"] = df.published.dt.year
    by_year = df.groupby("year").agg(n=("label", "size"), pos=("label", "sum")).reset_index()
    by_year["rate"] = 100 * by_year.pos / by_year.n
    bins = pd.cut(df.cvss, [0, 4, 7, 9, 10.01], labels=["Low (<4)", "Medium (4-7)", "High (7-9)", "Critical (9+)"])
    cv = df.groupby(bins, observed=True).agg(n=("label", "size"), pos=("label", "sum")).reset_index()
    cv["rate"] = 100 * cv.pos / cv.n
    cv["share"] = 100 * cv.n / len(df)
    sp = df.groupby("split").agg(n=("label", "size"), pos=("label", "sum")).reindex(["train", "val", "test"])
    d = cfg["data"]
    sources = MODEL_METRICS["_meta"].get("sources") or {}
    sample = df[df.split == "test"].sort_values("p_exploit", ascending=False).head(8)
    return {"total": int(len(df)), "positives": int(df.label.sum()), "rate": float(100 * df.label.mean()),
            "dataset": provenance(),
            "splits": [{"split": k, "n": int(v.n), "pos": int(v.pos),
                        "range": {"train": f"≤ {d['train_end']}", "val": f"{d['train_end']} → {d['val_end']}",
                                  "test": f"> {d['val_end']}"}[k]} for k, v in sp.iterrows()],
            "by_year": by_year.round(2).to_dict("records"), "by_cvss": cv.round(2).to_dict("records"),
            "download_date": (sources.get("kev") or {}).get("released", d["download_date"]),
            "label_window": d["label_window_days"],
            "sample": [{"cve_id": r.cve_id, "product": r.product, "cvss": float(r.cvss), "epss": round(float(r.epss), 3),
                        "p_exploit": round(float(r.p_exploit), 3), "label": int(r.label)} for r in sample.itertuples()],
            "features": ["CVSS vector (one-hot)", f"Top-{cfg['model']['top_cwe']} CWE categories",
                         "Vendor / product frequency", f"TF-IDF description terms ({cfg['model']['tfidf_terms']})",
                         "Reference count"]}


def api_compare(_):
    res = DS.res
    return {"curves": pd.read_csv(res / "budget_curves.csv").to_dict("records"),
            "summary": pd.read_csv(res / "backtest_summary.csv").to_dict("records"),
            "n_inventories": int(pd.read_csv(res / "backtest_runs.csv").inventory.nunique()), "dataset": DS.name}


_IMPACT = {}


def api_impact(_):
    """Test-year ranking evidence: exploited CVEs found as each ranked list is worked through."""
    if DS.name in _IMPACT:
        return _IMPACT[DS.name]
    pred = pd.read_csv(DS.res / "test_predictions.csv")
    pred = pred.merge(SCORED[["cve_id", "cvss"]].drop_duplicates("cve_id"), on="cve_id", how="left")
    y = pred["label"].to_numpy().astype(int)
    n, pos = len(y), int(y.sum())
    ks = sorted(set(list(range(0, 501, 25)) + list(range(500, 3001, 100))))
    rng = np.random.default_rng(0)
    cols = {"planner": "planner", "epss": "epss", "cvss": "cvss"}
    series = {}
    for name, col in cols.items():
        order = np.argsort(-pred[col].fillna(0).to_numpy(), kind="stable")
        cum = np.cumsum(y[order])
        series[name] = [[k, int(cum[k - 1]) if k else 0] for k in ks]
    table = {name: {f"top{k}": int(np.cumsum(y[np.argsort(-pred[col].fillna(0).to_numpy(), kind="stable")])[k - 1]) for k in (100, 500, 1000)} for name, col in cols.items()}
    from sklearn.metrics import precision_recall_curve
    pr = {}
    for name, col in cols.items():
        pre, rec, _ = precision_recall_curve(y, pred[col].fillna(0).to_numpy())
        pts, last = [], -1.0
        for r_, p_ in zip(rec[::-1], pre[::-1]):          # ascending recall, thinned to ~50 points
            if r_ - last >= 0.02 or (r_ >= 1.0 and last < 1.0):
                pts.append([round(float(r_), 4), round(float(p_), 5)]); last = r_
        pr[name] = pts
    cal = pd.read_csv(DS.res / "calibration_curve.csv")
    out = {"pr": pr, "n": n, "positives": pos, "ks": ks, "series": series, "table": table,
           "random": [[k, pos * k / n] for k in ks], "calibration": cal.to_dict("records")}
    _IMPACT[DS.name] = out
    return out


def api_whatif(_):
    summary, constants = DS.res / "sensitivity_summary.csv", DS.res / "constants_sensitivity.csv"
    return {"sensitivity": pd.read_csv(summary).to_dict("records") if summary.exists() else [],
            "constants": (pd.read_csv(constants).astype(object).where(lambda d: d.notna(), None).to_dict("records")
                          if constants.exists() else []),
            "extended": pd.read_csv(DS.res / "extended_summary.csv").to_dict("records"),
            "robust": pd.read_csv(DS.res / "robust_summary.csv").to_dict("records"),
            "gamma": cfg["optimize"]["attack_path_gamma"], "dataset": DS.name}


def api_pareto(q, inv):
    pop = number(q1(q, "pop", "60"), "pop", 2, 120, int)
    gens = number(q1(q, "gens", "60"), "gens", 1, 150, int)
    pct = number(q1(q, "pct", "20"), "pct", 0, 40)
    ext = choice(q, "ext", "0", ("0", "1")) == "1"
    flags = opt_flags(q)
    snaps, fr, rt = POOL.run(planner_worker.pareto, inv.arrays(True), 0.4 * inv.T,
                             cfg["optimize"]["downtime_fraction"] * inv.D, pop, gens, inv.ext if ext else None,
                             cfg["seed"], inv.T, *flags)
    xb = pick_from_front(fr, pct / 100 * inv.T)
    P = inv.patches
    ilp_x = solve(inv, "ml_ilp", pct, cfg["optimize"]["downtime_fraction"], True, False, flags)[0]
    if ext:
        got, ilp = float(ext_benefit(xb, inv.ext)[0]), float(ext_benefit(ilp_x, inv.ext)[0])
        total = float(ext_benefit(np.ones(len(xb), bool), inv.ext)[0])
    else:
        got, ilp, total = float(P.benefit.to_numpy()[xb].sum()), float(P.benefit.to_numpy()[ilp_x].sum()), inv.total_risk
    return {"snapshots": snaps, "runtime_s": rt, "selected": got, "ilp": ilp, "gap_pct": 100 * (ilp - got) / ilp if ilp else None,
            "selected_cost_pct": float(100 * P.cost.to_numpy()[xb].sum() / inv.T),
            "total": total, "pct": pct, "ext": ext, "pop": pop, "gens": gens, "obj3": flags[3]}


def api_waves(q, inv):
    """Phased maintenance schedule: Wave 1 (Emergency), Wave 2 (Maintenance), Wave 3 (Backlog)."""
    _, _, dt, deps, ext = params(q)
    flags = opt_flags(q)
    waves = POOL.run(planner_worker.waves, inv.arrays(deps), dt, deps, inv.ext if ext else None,
                     cfg["seed"], flags[0], flags[1], flags[2])
    out = []
    for w in waves:
        sel = inv.patches[w["mask"]].sort_values("benefit", ascending=False)
        patches = []
        for r in sel.itertuples():
            top = inv.top.loc[r.patch_id]
            cmd = (f"Apply the Windows security update that fixes {top.cve_id} on {r.host}" if "windows" in r.product
                   else f"Upgrade {r.product} on {r.host} to a release that fixes {top.cve_id}")
            patches.append({
                "patch_id": int(r.patch_id), "host": r.host, "product": r.product, "ptype": r.ptype,
                "exposure": r.exposure, "cost": round(float(r.cost), 2), "downtime": float(r.downtime),
                "benefit": round(float(r.benefit), 3), "top_cve": top.cve_id, "top_p": round(float(top.p_exploit), 3),
                "action": cmd,
            })
        out.append({
            "wave": w["wave"], "label": w["label"], "budget_frac": w["budget_frac"],
            "n_selected": w["n_selected"], "cost_used": round(w["cost_used"], 2),
            "downtime_used": round(w["downtime_used"], 2),
            "risk_removed_pct": round(100 * w["benefit"] / inv.total_risk, 1) if inv.total_risk else 0.0,
            "patches": patches,
        })
    return {"inventory_id": inv.inventory_id, "total_cost": inv.T, "waves": out}


def api_meta(_, inv):
    mm = MODEL_METRICS["_meta"]
    return {"inventory_id": inv.inventory_id, "source": inv.source, "name": inv.name, "report": inv.report,
            "seed": inv.seed, "hosts": len(inv.hosts), "patches": len(inv.patches), "total_cost": inv.T,
            "total_risk": inv.total_risk, "total_exploited": inv.total_exploited,
            "topology_source": inv.topology_source,
            "dependencies": int((inv.patches.requires >= 0).sum()), "model": mm, "dataset": DS.name,
            "downtime_default": cfg["optimize"]["downtime_fraction"] * 100,
            "weights": cfg["network"]["exposure_weight"], "cost_ratio": cfg["model"]["cost_fn"],
            "gamma": cfg["optimize"]["attack_path_gamma"]}


def api_sample_sbom(_):
    """Realistic Trivy JSON container scan sample using real CVEs in the served catalogue."""
    pool = OPEN_CVES_ALL if OPEN_CVES_ALL is not None else OPEN_CVES
    targets = ["nginx", "openssl", "curl", "nodejs", "linux_kernel", "redis"]
    vulns = []
    for prod in targets:
        sub = pool[pool["product"] == prod]
        if sub.empty:
            continue
        for r in sub.sort_values("p_exploit", ascending=False).head(4).itertuples():
            vulns.append({
                "VulnerabilityID": r.cve_id,
                "PkgName": prod,
                "InstalledVersion": "1.0.0",
                "Severity": "CRITICAL" if r.cvss >= 9 else "HIGH" if r.cvss >= 7 else "MEDIUM",
                "Title": str(r.description)[:100],
            })
    if not vulns:
        for r in pool.head(8).itertuples():
            vulns.append({"VulnerabilityID": r.cve_id, "PkgName": r.product, "InstalledVersion": "1.0"})
    doc = {"SchemaVersion": 2, "ArtifactName": "api-gateway-prod:2026.11",
           "Results": [{"Target": "api-gateway-prod", "Vulnerabilities": vulns}]}
    return {"name": "trivy_scan_api_gateway.json", "json": json.dumps(doc, indent=2), "dataset": DS.name}


def api_sample_findings(_):
    """A small scanner-style export (host, cve, exposure, criticality, effort_hours) built from the served dataset,
    so the findings import can be tried on either study. Deterministic. Ends with one id the dataset does not know."""
    rng = np.random.default_rng(cfg["seed"])
    pool = OPEN_CVES.sort_values("cve_id")
    hosts = [("web-01", "internet", 4), ("web-02", "internet", 3), ("vpn-01", "internet", 5), ("app-01", "dmz", 5),
             ("app-02", "dmz", 4), ("db-01", "internal", 5), ("ws-01", "internal", 2), ("ws-02", "internal", 2)]
    products = sorted(pool["product"].unique())
    rows = []
    for host, exposure, crit in hosts:
        for prod in rng.choice(products, 3, replace=False):
            cands = pool[pool["product"] == prod]
            for cid in rng.choice(cands.cve_id.to_numpy(), min(len(cands), int(rng.integers(1, 4))), replace=False):
                rows.append((host, cid, exposure, crit, "" if rng.random() < 0.5 else f"{rng.integers(1, 9)}"))
    rows.append(("ws-02", "CVE-2099-0001", "internal", 2, ""))
    lines = ["host,cve,exposure,criticality,effort_hours"] + [",".join(map(str, r)) for r in rows]
    return {"name": "sample_findings.csv", "csv": "\n".join(lines) + "\n", "dataset": DS.name}


STUDY_ROUTES = {"/api/cves": api_cves, "/api/threshold": api_threshold, "/api/model": api_model, "/api/impact": api_impact,
                "/api/data": api_data, "/api/compare": api_compare, "/api/whatif": api_whatif,
                "/api/sample_findings": api_sample_findings, "/api/sample_sbom": api_sample_sbom}
INVENTORY_ROUTES = {"/api/meta": api_meta, "/api/plan": api_plan, "/api/strategies": api_strategies,
                    "/api/patch": api_patch, "/api/host": api_host, "/api/cve": api_cve,
                    "/api/pareto": api_pareto, "/api/sweep": api_sweep, "/api/orders": api_orders,
                    "/api/replay": api_replay, "/api/waves": api_waves}
JOB_KINDS = {"plan": api_plan, "strategies": api_strategies, "pareto": api_pareto, "replay": api_replay}


class Inventories:
    def __init__(self, database):
        self.store = InventoryStore(database)
        self.cache = OrderedDict()
        self.lock = threading.Lock()
        # A saved recipe is evaluated against the loaded scores and simulation/matching rules.
        digest = hashlib.sha256(DS.name.encode())
        for path in (DS.proc / "scored_cves.parquet", ROOT / "config.yaml", ROOT / "src/simulate.py",
                     ROOT / "src/inventory_import.py", ROOT / "src/versions.py", Path(__file__)):
            digest.update(path.read_bytes())
        if DS.affected and DS.affected.exists():
            digest.update(DS.affected.read_bytes())
        live_path = DS.proc / "live_cves.parquet"
        if DS.name == "real" and live_path.exists():
            digest.update(live_path.read_bytes())
        self.generation = digest.hexdigest()
        self.default = make_inventory(cfg["seed"])
        self.default.inventory_id = self.public_id("default")

    def public_id(self, revision):
        return hashlib.sha256((self.generation + revision).encode()).hexdigest()[:32]

    def remember(self, revision, inv):
        inv.inventory_id = self.public_id(revision)
        with self.lock:
            self.cache[revision] = inv
            self.cache.move_to_end(revision)
            if len(self.cache) > 8:
                self.cache.popitem(last=False)
        return inv

    def get(self, workspace, revision):
        if revision == "default":
            return self.default
        with self.lock:
            if revision in self.cache:
                self.cache.move_to_end(revision)
                return self.cache[revision]
        recipe = self.store.recipe(workspace, revision)
        inv = build_upload(recipe)[0] if "csv" in recipe else make_inventory(**recipe)
        return self.remember(revision, inv)

    def replace(self, workspace, previous, path, body):
        if path == "/api/upload":
            inv, recipe = build_upload(body)
        else:
            seed = number(body.get("seed", cfg["seed"]), "seed", 0, 2**32 - 1, int)
            hosts = body.get("hosts")
            if hosts not in (None, ""):
                hosts = number(hosts, "hosts", 1, cfg["network"]["n_hosts_max"], int)
            recipe = {"seed": seed, "n_hosts": hosts or None}
            inv = make_inventory(**recipe)
        revision = uuid4().hex
        self.store.replace(workspace, previous, revision, recipe)
        self.remember(revision, inv)
        meta = api_meta({}, inv)
        return {"report": inv.report, "meta": meta} if path == "/api/upload" else meta


class Throttle:
    """At most `limit` failed sign-ins per (client, username) in `window` seconds."""

    def __init__(self, limit=5, window=300):
        self.limit, self.window = limit, window
        self.failures = defaultdict(list)
        self.lock = threading.Lock()

    def check(self, key):
        with self.lock:
            now = time.time()
            self.failures[key] = [t for t in self.failures[key] if now - t < self.window]
            if len(self.failures[key]) >= self.limit:
                raise RequestError(429, "Too many failed sign-in attempts. Wait a few minutes.", {"Retry-After": "300"})

    def fail(self, key):
        with self.lock:
            self.failures[key].append(time.time())

    def clear(self, key):
        with self.lock:
            self.failures.pop(key, None)


class Ctx:
    """Who is asking and which workspace they act on."""

    def __init__(self, workspace, role, user=None, session=None):
        self.workspace, self.role, self.user, self.session = workspace, role, user, session

    def need(self, role):
        if self.workspace is None:
            raise Forbidden("You are not a member of any workspace. Create one or ask an owner to add you.")
        if ROLE_RANK[self.role] < ROLE_RANK[role]:
            raise Forbidden(f"This action needs the {role} role in this workspace (you are a {self.role}).")


class Handler(BaseHTTPRequestHandler):
    timeout = 60            # idle connections are closed instead of holding a thread forever
    protocol_version = "HTTP/1.0"

    def setup(self):
        if isinstance(self.request, ssl.SSLSocket):   # TLS handshake in the worker thread, not the accept loop
            self.request.settimeout(self.timeout)
            self.request.do_handshake()
        super().setup()

    def _send(self, code, body, ctype, headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        if self.server.tls:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        for cookie in getattr(self, "cookies", []):
            self.send_header("Set-Cookie", cookie)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def json(self, status, data, headers=None):
        self._send(status, json.dumps(data, allow_nan=False).encode(), "application/json", headers)

    def set_cookie(self, name, value, max_age=None):
        parts = [f"{name}={value}", "Path=/api", "HttpOnly", "SameSite=Strict"]
        if max_age is not None:
            parts.append(f"Max-Age={max_age}")
        if self.server.tls:
            parts.append("Secure")
        self.cookies = getattr(self, "cookies", []) + ["; ".join(parts)]

    def cookie(self, name):
        jar = SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        return jar[name].value if name in jar else None

    def context(self):
        store = self.server.inventories.store
        if not self.server.team:
            old = self.cookie("triage_workspace")
            token, _ = store.current(old)
            if token != old:
                self.set_cookie("triage_workspace", token, 31536000)
            return Ctx(token, "owner")
        token = self.cookie("triage_session")
        s = store.session(token)
        return Ctx(s["workspace"], s["role"], s, token)

    def read_body(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n < 0:
            raise ValueError("Content-Length must be positive.")
        if n > 8_000_000:
            raise RequestError(413, "Request exceeds the 8 MB limit.")
        # Requiring JSON also blocks cross-site form posts (a browser cannot send it without a CORS preflight).
        if self.headers.get_content_type() != "application/json":
            raise RequestError(415, "Send the request body as application/json.")
        body = json.loads(self.rfile.read(n) or b"{}")
        if not isinstance(body, dict):
            raise ValueError("Send a JSON object.")
        return body

    # ------------------------------------------------------------ routing
    def serve_api(self, path, query):
        inventories = self.server.inventories
        store = inventories.store
        get, post = self.command == "GET", self.command == "POST"
        if path == "/api/health" and get:
            store.check()
            return {"status": "ok", "storage": "sqlite", "dataset": DS.name, "dataset_label": DS.label,
                    "scored_cves": len(SCORED), "live": LIVE_INFO, "drift": DRIFT_INFO, "receipt_drift": RECEIPT_DRIFT_INFO,
                    "version_matching": RANGES is not None,
                    "refresh": refresh_health(LIVE_INFO) if DS.name == "real" else None,
                    "mode": "team" if self.server.team else "local", "tls": self.server.tls,
                    "solver_workers": POOL.workers}
        if path in ("/api/session", "/api/login", "/api/logout") or path.startswith("/api/workspaces"):
            return self.serve_account(path, query, get, post)
        if get and path in STUDY_ROUTES:
            if self.server.team:
                self.context()          # study pages are private in team mode too
            return STUDY_ROUTES[path](query)
        if path == "/api/proof" and post:
            body = self.read_body()
            ctx = self.context()
            ctx.need("editor")
            inv, _ = build_upload(body)       # scored on its own; the workspace inventory is left untouched
            return {"name": inv.name, "report": inv.report, "sweep": api_sweep({}, inv), "orders": api_orders({"n": ["10"]}, inv)}
        if path in ("/api/upload", "/api/inventory"):
            if post:
                body = self.read_body()
            elif path == "/api/inventory":
                # Compatibility with the original demo's GET /api/inventory clients (local mode only).
                if self.server.team:
                    raise RequestError(405, "Use POST to replace the inventory.", {"Allow": "POST"})
                body = {key: values[0] for key, values in query.items()}
            else:
                raise RequestError(405, "Use POST to upload an inventory.", {"Allow": "POST"})
            ctx = self.context()
            ctx.need("editor")
            revision = store.revision(ctx.workspace)
            expected = body.get("inventory_id")
            if expected is not None and expected != inventories.public_id(revision):
                raise InventoryChanged
            return inventories.replace(ctx.workspace, revision, path, body)
        if path == "/api/jobs":
            return self.serve_jobs(query, get, post)
        if path in INVENTORY_ROUTES and get:
            ctx = self.context()
            ctx.need("viewer")
            return INVENTORY_ROUTES[path](query, self.inventory(ctx, q1(query, "inventory_id", None)))
        if path in STUDY_ROUTES or path in INVENTORY_ROUTES or path == "/api/health":
            raise RequestError(405, "Use GET to read this resource.", {"Allow": "GET"})
        raise RecordMissing("API endpoint not found.")

    def inventory(self, ctx, expected):
        inventories = self.server.inventories
        revision = inventories.store.revision(ctx.workspace)
        if expected is not None and expected != inventories.public_id(revision):
            raise InventoryChanged
        return inventories.get(ctx.workspace, revision)

    def serve_jobs(self, query, get, post):
        """POST {kind, inventory_id?, ...plan params} -> 202 job; GET ?id= -> status and, when done, result."""
        ctx = self.context()
        ctx.need("viewer")
        jobs = self.server.jobs
        if get:
            try:
                return jobs.get(ctx.workspace, q1(query, "id", ""))
            except KeyError:
                raise RecordMissing("Job not found (finished jobs are kept for 15 minutes).") from None
        if not post:
            raise RequestError(405, "Use POST to start a job or GET to read one.", {"Allow": "GET, POST"})
        body = self.read_body()
        kind = body.get("kind")
        if kind not in JOB_KINDS:
            raise ValueError(f"kind must be one of {', '.join(JOB_KINDS)}.")
        q = {k: [str(v)] for k, v in body.items() if k not in ("kind", "inventory_id")}
        if kind in ("plan", "strategies", "replay"):
            params(q)                         # validate now so bad input fails with 400, not a failed job
        inv = self.inventory(ctx, body.get("inventory_id"))
        job = jobs.submit(ctx.workspace, kind, lambda: JOB_KINDS[kind](q, inv), describe_error)
        self.status = 202
        return job

    def serve_account(self, path, query, get, post):
        store = self.server.inventories.store
        if path == "/api/session" and get:
            if not self.server.team:
                return {"team": False}
            try:
                s = store.session(self.cookie("triage_session"))
            except AuthError:
                return {"team": True, "user": None}
            return {"team": True, "user": s["username"], "role": s["role"],
                    "workspace": {"id": s["workspace"], "name": s["workspace_name"]} if s["workspace"] else None,
                    "workspaces": store.workspaces(s["user_id"])}
        if not self.server.team:
            raise RecordMissing("Accounts are only used in team mode (start the server with --team).")
        if path == "/api/login" and post:
            body = self.read_body()
            username, password = body.get("username"), body.get("password")
            if not isinstance(username, str) or not isinstance(password, str):
                raise ValueError("Send a username and password.")
            key = (self.client_address[0], username.lower())
            self.server.throttle.check(key)
            try:
                token = store.login(username, password)
            except AuthError:
                self.server.throttle.fail(key)
                raise
            self.server.throttle.clear(key)
            self.set_cookie("triage_session", token)
            s = store.session(token)
            return {"user": s["username"], "role": s["role"], "workspaces": store.workspaces(s["user_id"])}
        if path == "/api/logout" and post:
            store.logout(self.cookie("triage_session"))
            self.set_cookie("triage_session", "", 0)
            return {"ok": True}
        ctx = self.context()          # everything below needs a session
        uid = ctx.user["user_id"]
        if path == "/api/workspaces":
            if get:
                return store.workspaces(uid)
            if post:
                ws = store.create_workspace(self.read_body().get("name"), uid)
                store.select_workspace(ctx.session, uid, ws)
                return {"id": ws, "workspaces": store.workspaces(uid)}
        if path == "/api/workspaces/select" and post:
            store.select_workspace(ctx.session, uid, self.read_body().get("workspace"))
            return {"ok": True}
        if path == "/api/workspaces/members/reset-password" and post:
            ctx.need("owner")
            body = self.read_body()
            username, password = body.get("username"), body.get("password")
            if not isinstance(username, str) or not isinstance(password, str):
                raise ValueError("Send a username and a new password.")
            store.reset_member_password(ctx.session, ctx.workspace, username, password)
            return {"ok": True}
        if path == "/api/workspaces/members":
            ctx.need("viewer")
            if get:
                return store.members(ctx.workspace)
            if post:
                ctx.need("owner")
                body = self.read_body()
                username, role = body.get("username"), body.get("role")
                if not isinstance(username, str) or not isinstance(role, str):
                    raise ValueError("Send a username and a role.")
                store.set_member(ctx.workspace, username, role)
                return store.members(ctx.workspace)
        raise RequestError(405, "Method not allowed for this resource.")

    # ------------------------------------------------------------ HTTP verbs
    def do_GET(self):
        u = urlparse(self.path)
        if u.path.startswith("/api/"):
            self.handle_api(u)
            return
        rel = "index.html" if u.path in ("/", "") else u.path.lstrip("/")
        f = (WEB / rel).resolve()
        if WEB.resolve() not in f.parents or not f.is_file():
            self._send(404, b"not found", "text/plain")
            return
        ct = mimetypes.guess_type(f.name)[0] or "application/octet-stream"
        self._send(200, f.read_bytes(), ct + ("; charset=utf-8" if ct.startswith(("text", "application/javascript")) else ""))

    def do_POST(self):
        self.handle_api(urlparse(self.path))

    def handle_api(self, u):
        self.status = 200
        try:
            out = self.serve_api(u.path, parse_qs(u.query, max_num_fields=40))
            self.json(self.status, out)
        except RequestError as exc:
            self.json(exc.code, {"error": str(exc)}, exc.headers)
        except AuthError as exc:
            self.json(401, {"error": str(exc), "login": True})
        except Forbidden as exc:
            self.json(403, {"error": str(exc)})
        except Busy as exc:
            self.json(503, {"error": str(exc)}, {"Retry-After": "5"})
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
        except Exception as exc:  # noqa: BLE001
            code, message = error_response(exc, u.path)
            self.json(code, {"error": message})

    def log_message(self, *a):
        pass


def error_response(exc, path=""):
    if isinstance(exc, ValueError):
        return 400, str(exc)
    if isinstance(exc, RecordMissing):
        return 404, str(exc)
    if isinstance(exc, InventoryChanged):
        return 409, "The inventory changed. Refresh the page to load the current inventory."
    if isinstance(exc, sqlite3.Error):
        logging.exception("Inventory database unavailable")
        return 503, "Inventory storage is unavailable."
    logging.error("Error handling %s", path, exc_info=exc)
    return 500, "The server could not complete this request."


def describe_error(exc):
    return error_response(exc, "job")[1]


class RequestError(Exception):
    def __init__(self, code, message, headers=None):
        super().__init__(message)
        self.code, self.headers = code, headers


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # HTTPServer sets SO_REUSEADDR, which on Windows lets a second server silently bind a port that is
    # already in use; requests are then split between the two. Claim the port exclusively instead.
    allow_reuse_address = sys.platform != "win32"

    def server_bind(self):
        if sys.platform == "win32":
            import socket
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ssl.SSLError, ConnectionError, TimeoutError, OSError)):
            return            # failed TLS handshakes, port scans and dropped clients are routine
        super().handle_error(request, client_address)


def backup_loop(store, directory, hours, keep, stop):
    while True:
        try:
            print(f"Backup written: {store.backup(directory, keep)}", flush=True)
        except (OSError, sqlite3.Error):
            logging.exception("Backup failed")
        if stop.wait(hours * 3600):
            return


def main(argv=None):
    global POOL
    parser = argparse.ArgumentParser(description="Serve the vulnerability prioritization study and planner.")
    parser.add_argument("port", nargs="?", type=int, default=8000)
    parser.add_argument("--host", default="127.0.0.1", help="interface to listen on (0.0.0.0 for every interface)")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--reload-on-refresh", action="store_true", help="exit with code 75 after a new live catalogue; use serve.py to restart")
    parser.add_argument("--dataset", choices=("synthetic", "real"), default=os.environ.get("TRIAGE_DATASET"),
                        help="study artifacts to serve (default: $TRIAGE_DATASET or synthetic)")
    parser.add_argument("--db", default=os.environ.get("TRIAGE_DB_PATH", str(ROOT / "data/local/workspaces.sqlite3")),
                        help="SQLite database (default: $TRIAGE_DB_PATH or data/local/workspaces.sqlite3)")
    parser.add_argument("--team", action="store_true", default=os.environ.get("TRIAGE_TEAM") == "1",
                        help="require sign-in; workspaces are shared through member roles")
    parser.add_argument("--certfile", help="PEM certificate chain: serve HTTPS")
    parser.add_argument("--keyfile", help="PEM private key for --certfile")
    parser.add_argument("--insecure-http", action="store_true",
                        help="allow --team without HTTPS on a non-loopback address (not recommended)")
    parser.add_argument("--workers", type=int, default=int(os.environ.get("TRIAGE_WORKERS", min(2, os.cpu_count() or 1))),
                        help="solver worker processes for ILP / NSGA-II (0 = run in the request thread)")
    parser.add_argument("--backup-dir", help="write SQLite backups here at startup and every --backup-hours")
    parser.add_argument("--backup-hours", type=float, default=24.0)
    parser.add_argument("--backup-keep", type=int, default=14)
    args = parser.parse_args(argv)
    if not 0 <= args.port <= 65535:
        parser.error("port must be between 0 and 65535")
    if bool(args.certfile) != bool(args.keyfile):
        parser.error("--certfile and --keyfile go together")
    if args.workers < 0 or args.backup_hours <= 0 or args.backup_keep < 1:
        parser.error("--workers must be >= 0, --backup-hours > 0 and --backup-keep >= 1")
    loopback = args.host in ("127.0.0.1", "localhost", "::1")
    if args.team and not args.certfile and not loopback and not args.insecure_http:
        parser.error("--team on a network address needs --certfile/--keyfile (passwords and session cookies "
                     "would cross the network in clear text). Pass --insecure-http to override.")

    load_study(args.dataset)
    try:
        srv = Server((args.host, args.port), Handler)
    except OSError as e:
        sys.exit(f"Port {args.port} is already in use ({e}). Stop the other server or pass a different port.")
    srv.tls, srv.team = bool(args.certfile), args.team
    if srv.tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(args.certfile, args.keyfile)
        srv.socket = context.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    srv.inventories = Inventories(Path(args.db))
    srv.throttle = Throttle()
    srv.jobs = Jobs(srv.inventories.store)
    POOL = SolverPool(args.workers)
    stop = threading.Event()
    reloaded = threading.Event()
    if args.reload_on_refresh and DS.name == "real":
        path = DS.proc / "live_cves.parquet"
        stamp = path.stat().st_mtime_ns if path.exists() else None
        def watch_catalogue():
            while not stop.wait(10):
                current = path.stat().st_mtime_ns if path.exists() else None
                if current is not None and current != stamp:
                    reloaded.set()
                    srv.shutdown()
                    return
        threading.Thread(target=watch_catalogue, daemon=True).start()
    if args.backup_dir:
        threading.Thread(target=backup_loop, args=(srv.inventories.store, args.backup_dir, args.backup_hours,
                                                   args.backup_keep, stop), daemon=True).start()
    if args.team and not srv.inventories.store.users():
        print("Team mode: no accounts yet. Create one with  python manage.py add-user NAME", flush=True)
    # 127.0.0.1, not "localhost": localhost resolves to ::1 first and may reach a different app on that port.
    scheme = "https" if srv.tls else "http"
    url = f"{scheme}://{'127.0.0.1' if args.host in ('127.0.0.1', '0.0.0.0') else args.host}:{srv.server_port}"
    print(f"Demo running at {url}  (Ctrl+C to stop)  dataset={DS.name} mode={'team' if args.team else 'local'}",
          flush=True)
    if not args.no_browser:
        webbrowser.open(url)
    with srv:
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            POOL.shutdown()
    return 75 if reloaded.is_set() else 0


if __name__ == "__main__":
    sys.exit(main())
