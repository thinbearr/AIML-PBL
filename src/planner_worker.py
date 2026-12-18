"""Solver entry points that run in worker processes (see jobs.py).

Kept free of server imports: on Windows each worker process re-imports this module, and it must not load the
study dataset. Inputs are plain arrays and dicts so they pickle cheaply.
"""
import time

import numpy as np
import pandas as pd

from optimize import (
    Problem,
    enforce_constraints,
    pick_from_front,
    select_by_score,
    select_greedy,
    select_ilp,
    select_multi_wave,
    select_nsga2,
    select_random,
)


def _problem(arrays, budget, downtime_limit, batch_dt=False, robust_sigma=0.0, ha_groups=False):
    return Problem(
        pd.DataFrame(arrays),
        budget,
        downtime_limit,
        batch_downtime=batch_dt,
        robust_sigma=robust_sigma,
        ha_groups=ha_groups,
    )


def solve(arrays, budget, downtime_limit, strategy, ext, seed, nsga_pop, nsga_gens, ilp_time_limit,
          batch_dt=False, robust_sigma=0.0, ha_groups=False, obj3=False):
    """Returns (selection mask, runtime seconds)."""
    pb = _problem(arrays, budget, downtime_limit, batch_dt=batch_dt, robust_sigma=robust_sigma, ha_groups=ha_groups)
    t = time.time()
    if strategy == "random":
        x = select_random(pb, seed)
    elif strategy == "cvss_sorted":
        x = select_by_score(pb, arrays["max_cvss"])
    elif strategy == "epss_sorted":
        x = select_by_score(pb, arrays["sum_epss"])
    elif strategy == "ml_greedy":
        x = select_greedy(pb)
    elif strategy == "ml_ilp":
        x = enforce_constraints(pb, select_ilp(pb, ilp_time_limit))
    elif strategy == "epss_ilp":       # same optimizer and risk model, EPSS instead of our exploit probability
        epb = _problem({**arrays, "benefit": arrays["benefit_epss"]}, budget, downtime_limit,
                       batch_dt=batch_dt, robust_sigma=robust_sigma, ha_groups=ha_groups)
        x = enforce_constraints(epb, select_ilp(epb, ilp_time_limit))
    elif strategy == "ml_nsga2":
        if ext is not None:
            pb.set_ext(ext)
        x = pick_from_front(select_nsga2(pb, nsga_pop, nsga_gens, seed=seed, objectives=3 if obj3 else 2), pb.budget)
    else:
        raise ValueError(f"unknown strategy {strategy}")
    return x, time.time() - t


def pareto(arrays, cap, downtime_limit, pop, gens, ext, seed, total_cost,
           batch_dt=False, robust_sigma=0.0, ha_groups=False, obj3=False):
    """NSGA-II front with progress snapshots every 4 generations. Returns (snapshots, front, runtime)."""
    pb = _problem(arrays, cap, downtime_limit, batch_dt=batch_dt, robust_sigma=robust_sigma, ha_groups=ha_groups)
    if ext is not None:
        pb.set_ext(ext)
    snaps = []

    def cb(g, fr):
        if g % 4 == 0 or g == gens - 1:
            snaps.append({"gen": g + 1, "cost_pct": (100 * fr[2] / total_cost).round(2).tolist(),
                          "risk": fr[1].round(2).tolist()})

    t = time.time()
    front = select_nsga2(pb, pop, gens, seed=seed, callback=cb, objectives=3 if obj3 else 2)
    return snaps, front, time.time() - t


def waves(arrays, dt_frac, deps, ext, seed, batch_dt=True, robust_sigma=0.0, ha_groups=True):
    """Compute Wave 1 / 2 / 3 phased rollout schedule."""
    df = pd.DataFrame(arrays)
    return select_multi_wave(
        df,
        wave_fracs=(0.10, 0.20, 0.35),
        dt_frac=dt_frac,
        deps=deps,
        batch_downtime=batch_dt,
        robust_sigma=robust_sigma,
        ha_groups=ha_groups,
        ext=ext,
        seed=seed,
    )


def ping():
    return np.__version__
