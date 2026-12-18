"""Stage 4b: patch selection - Random/CVSS/EPSS rankings, Greedy, ILP, Multi-Objective NSGA-II & Multi-Wave.

Common problem (synopsis Sec. 5.3.3): choose binary x_i to maximise sum(benefit_i x_i)
subject to  sum(cost_i x_i) <= budget,  sum(downtime_i x_i) <= downtime_limit,
and dependencies x_i <= x_req(i).
Extensions:
  - Multi-hop transitive attack-path propagation across upstream hosts (non-linear)
  - Host-level reboot downtime consolidation (non-linear)
  - High-availability (HA) service-group concurrency limits (non-linear across hosts)
  - Chance-constrained robust cost constraint (non-linear SOCP form)
  - 3-objective NSGA-II (risk, cost, downtime) & multi-wave rollout scheduling
"""
import numpy as np
from scipy import sparse
from scipy.optimize import milp, LinearConstraint, Bounds


def build_ext(patches, hosts, gamma, hop=0.5):
    """Multi-hop attack-path extension.

    Residual risk of host h is weighted by (1 + gamma * pf_eff_h), where pf_eff_h
    accumulates upstream unpatched risk fraction along the parent chain with a `hop`x
    per-hop attenuation (0.5 by default). Patching an internet gateway lowers risk on both DMZ and
    transitive internal hosts behind it — a non-linear product of decisions.
    """
    hidx = {h: i for i, h in enumerate(hosts["host"])}
    A = sparse.csr_matrix((patches["benefit"].to_numpy(float),
                           (np.arange(len(patches)), patches["host"].map(hidx).to_numpy())),
                          shape=(len(patches), len(hosts)))
    par = hosts["parent"].to_numpy(int)
    n_hosts = len(hosts)
    depth = np.zeros(n_hosts, dtype=int)
    for i in range(n_hosts):
        cur, seen, steps = par[i], {i}, 0
        while cur >= 0 and cur not in seen:
            seen.add(cur)
            steps += 1
            cur = int(par[cur])
        depth[i] = steps
    levels = [np.flatnonzero(depth == d) for d in range(1, int(depth.max()) + 1) if (depth == d).any()] if n_hosts else []
    return {"A": A, "init": np.asarray(A.sum(axis=0)).ravel(),
            "parent": par, "levels": levels, "gamma": float(gamma), "hop": float(hop)}


def ext_risk(X, ext):
    X = np.atleast_2d(X).astype(float)
    res = ext["init"] - X @ ext["A"]
    par = ext["parent"]
    pi = ext["init"]
    pf = np.zeros_like(res)
    for nodes in ext.get("levels", ()):
        p = par[nodes]
        safe_pi = np.where(pi[p] > 0, pi[p], 1.0)
        direct = np.where(pi[p] > 0, res[:, p] / safe_pi, 0.0)
        pf[:, nodes] = np.minimum(2.0, direct + ext.get("hop", 0.5) * pf[:, p])
    if not ext.get("levels") and len(par):
        ps = np.maximum(par, 0)
        safe_pi = np.where(pi[ps] > 0, pi[ps], 1.0)
        pf = np.where((par >= 0) & (pi[ps] > 0), res[:, ps] / safe_pi, 0.0)
    return (res * (1.0 + ext["gamma"] * pf)).sum(1)


def ext_benefit(X, ext):
    X = np.atleast_2d(X)
    return ext_risk(np.zeros((1, X.shape[1])), ext)[0] - ext_risk(X, ext)


class Problem:
    def __init__(self, patches, budget, downtime_limit, batch_downtime=False, robust_sigma=0.0, ha_groups=False,
                 batch_rest=0.15, ha_share=0.5):
        self.benefit = patches["benefit"].to_numpy(float)
        self.cost = patches["cost"].to_numpy(float)
        self.dt = patches["downtime"].to_numpy(float)
        self.req = patches["requires"].to_numpy(int)
        self.budget, self.dt_limit = float(budget), float(downtime_limit)
        self.n = len(patches)
        self.ext = None
        self.batch_downtime = bool(batch_downtime)
        self.batch_rest = float(batch_rest)    # share of a batched host's shorter patches' downtime still counted
        self.robust_sigma = float(robust_sigma or 0.0)
        self.ha_groups = bool(ha_groups)
        self.host_groups = []
        self.ha_constraints = []
        if "host" in patches and self.n:
            host_codes = patches["host"].astype("category").cat.codes.to_numpy(int)
            n_hosts = int(host_codes.max()) + 1
            self.host_code = host_codes
            self.H_dt = sparse.csr_matrix(
                (self.dt, (np.arange(self.n), host_codes)), shape=(self.n, n_hosts)
            )
            self.host_patches = [np.flatnonzero(host_codes == h) for h in range(n_hosts)]
            # Patches sorted by host, plus each host's first position, for vectorised per-host max/sum.
            self._hord = np.argsort(host_codes, kind="stable")
            self._hstart = np.r_[0, np.flatnonzero(np.diff(host_codes[self._hord])) + 1]
            if "service_group" in patches:
                sg = patches["service_group"].fillna("").astype(str).to_numpy()
                host_sg = {}
                for h_idx in range(n_hosts):
                    p_idx = self.host_patches[h_idx]
                    g_name = sg[p_idx[0]].strip() if len(p_idx) else ""
                    if g_name:
                        host_sg.setdefault(g_name, []).append(h_idx)
                for g_name, h_list in host_sg.items():
                    if len(h_list) > 1:
                        limit = max(1, int(len(h_list) * ha_share))   # 0.5: at most half of a group offline
                        self.ha_constraints.append((g_name, np.array(h_list, dtype=int), limit))
        else:
            self.H_dt = None
            self.host_patches = []

    def set_ext(self, ext):
        """Switch the objective to attack-path-aware risk (non-linear, so ILP no longer applies)."""
        self.ext = ext
        self.ext_base = float(ext_risk(np.zeros((1, self.n)), ext)[0])

    def eval_constraints(self, X):
        """Return (eff_cost, eff_dt, ha_excess) arrays for population matrix X (k, n)."""
        X = np.atleast_2d(X).astype(float)
        raw_cost = X @ self.cost
        if self.robust_sigma > 0:
            var_cost = X @ (self.cost ** 2)
            eff_cost = raw_cost + 1.645 * self.robust_sigma * np.sqrt(np.maximum(0.0, var_cost))
        else:
            eff_cost = raw_cost
        if self.batch_downtime and self.host_patches:
            # One reboot per host: the longest patch counts fully, the others add batch_rest (15%) of their downtime.
            sub = X[:, self._hord] * self.dt[self._hord]
            mx = np.maximum.reduceat(sub, self._hstart, axis=1)
            sm = np.add.reduceat(sub, self._hstart, axis=1)
            eff_dt = (mx + self.batch_rest * np.maximum(0.0, sm - mx)).sum(axis=1)
        else:
            eff_dt = X @ self.dt
        ha_excess = np.zeros(len(X), float)
        if self.ha_groups and self.ha_constraints and self.H_dt is not None:
            host_down = (X @ self.H_dt) > 1e-9
            for _, h_arr, limit in self.ha_constraints:
                down_cnt = host_down[:, h_arr].sum(axis=1)
                ha_excess += np.maximum(0, down_cnt - limit) / max(limit, 1)
        return eff_cost, eff_dt, ha_excess

    def feasible(self, x):
        x = np.asarray(x, bool)
        dep_ok = all(x[self.req[i]] for i in np.flatnonzero(x & (self.req >= 0)))
        if not dep_ok:
            return False
        ec, edt, ha = self.eval_constraints(x[None, :])
        return bool(ec[0] <= self.budget + 1e-9 and edt[0] <= self.dt_limit + 1e-9 and ha[0] <= 1e-9)

    @property
    def nonlinear(self):
        """True when batch downtime, the robust budget or HA limits are active."""
        return self.batch_downtime or self.robust_sigma > 0 or (self.ha_groups and bool(self.ha_constraints))


def _fill_nonlinear(pb, order):
    """fill_by_order under batch downtime / robust budget / HA limits.

    Keeps running totals (cost, sum of squared cost, per-host downtime max and sum, hosts offline per HA group),
    so each candidate is checked in constant time instead of re-evaluating the whole selection.
    """
    x = np.zeros(pb.n, bool)
    hc = pb.host_code if pb.host_patches else np.arange(pb.n)   # no host column: each patch is its own host
    n_hosts = int(hc.max()) + 1 if pb.n else 0
    h_max, h_sum, h_down = np.zeros(n_hosts), np.zeros(n_hosts), np.zeros(n_hosts, bool)
    group_of, limits = np.full(n_hosts, -1), []
    if pb.ha_groups:
        for g, (_, h_arr, limit) in enumerate(pb.ha_constraints):
            group_of[h_arr] = g
            limits.append(limit)
    g_cnt = np.zeros(len(limits), int)
    cost = cost2 = dt_total = 0.0
    z = 1.645 * pb.robust_sigma

    def host_term(mx, sm):
        return mx + pb.batch_rest * (sm - mx) if pb.batch_downtime else sm

    for i in order:
        if x[i]:
            continue
        r = pb.req[i]
        need = [i] if (r < 0 or x[r]) else [r, i]
        nc = cost + sum(pb.cost[k] for k in need)
        nc2 = cost2 + sum(pb.cost[k] ** 2 for k in need)
        if nc + z * np.sqrt(nc2) > pb.budget + 1e-9:
            continue
        new_max, new_sum = {}, {}
        for k in need:
            h = hc[k]
            new_max[h] = max(new_max.get(h, h_max[h]), pb.dt[k])
            new_sum[h] = new_sum.get(h, h_sum[h]) + pb.dt[k]
        nd = dt_total + sum(host_term(new_max[h], new_sum[h]) - host_term(h_max[h], h_sum[h]) for h in new_max)
        if nd > pb.dt_limit + 1e-9:
            continue
        went_down = [h for h in new_max if not h_down[h] and new_sum[h] > 1e-9 and group_of[h] >= 0]
        if any(g_cnt[group_of[h]] + 1 > limits[group_of[h]] for h in went_down):
            continue
        x[need] = True
        cost, cost2, dt_total = nc, nc2, nd
        for h in new_max:
            h_max[h], h_sum[h] = new_max[h], new_sum[h]
            h_down[h] = h_down[h] or new_sum[h] > 1e-9
        for h in went_down:
            g_cnt[group_of[h]] += 1
    return x


def fill_by_order(pb, order):
    """Walk patches in `order`, adding each (plus its unmet prerequisite) while the limits allow."""
    if pb.nonlinear:
        return _fill_nonlinear(pb, order)
    x = np.zeros(pb.n, bool)
    c = d = 0.0
    for i in order:
        if x[i]:
            continue
        r = pb.req[i]
        need = [i] if (r < 0 or x[r]) else [r, i]
        nc = sum(pb.cost[k] for k in need)
        nd = sum(pb.dt[k] for k in need)
        if c + nc <= pb.budget + 1e-9 and d + nd <= pb.dt_limit + 1e-9:
            x[need] = True
            c += nc
            d += nd
    return x


def enforce_constraints(pb, x, benefit=None):
    """Make a linear-model selection (e.g. ILP) respect the non-linear limits.

    The ILP sees only linear cost and downtime. Its picks are kept first (best benefit/cost first), then any other
    patch that still fits is added - batching can free downtime for more patches.
    """
    if not pb.nonlinear:
        return x
    ben = pb.benefit if benefit is None else np.asarray(benefit, float)
    ratio = ben / np.maximum(pb.cost, 1e-9)
    return fill_by_order(pb, np.lexsort((-ratio, ~np.asarray(x, bool))))


def select_random(pb, seed=0):
    return fill_by_order(pb, np.random.default_rng(seed).permutation(pb.n))


def select_by_score(pb, score):
    return fill_by_order(pb, np.argsort(-np.asarray(score), kind="stable"))


def select_greedy(pb):
    return fill_by_order(pb, np.argsort(-(pb.benefit / np.maximum(pb.cost, 1e-9)), kind="stable"))


def select_ilp(pb, time_limit=30):
    n = pb.n
    dep = np.flatnonzero(pb.req >= 0)
    rows = [pb.cost, pb.dt]
    A = sparse.vstack([sparse.csr_matrix(np.vstack(rows)),
                       sparse.csr_matrix((np.r_[np.ones(len(dep)), -np.ones(len(dep))],
                                          (np.r_[np.arange(len(dep)), np.arange(len(dep))], np.r_[dep, pb.req[dep]])),
                                         shape=(len(dep), n))]).tocsr()
    ub = np.r_[pb.budget, pb.dt_limit, np.zeros(len(dep))]
    res = milp(-pb.benefit, constraints=LinearConstraint(A, -np.inf, ub), integrality=np.ones(n),
               bounds=Bounds(0, 1), options={"time_limit": time_limit, "mip_rel_gap": 1e-5})
    return np.round(res.x).astype(bool) if res.x is not None else np.zeros(n, bool)


# ----------------------------- NSGA-II ---------------------------------
def _repair(X, req):
    has = req >= 0
    Xt = X.T  # view; ufunc.at handles several dependents sharing one prerequisite
    np.logical_or.at(Xt, req[has], Xt[has])  # selecting a dependent patch forces its prerequisite
    return X


def _objectives(X, pb, objectives=2):
    ben = (pb.ext_base - ext_risk(X, pb.ext)) if pb.ext is not None else X @ pb.benefit
    cost, dt, ha = pb.eval_constraints(X)
    cv = (np.maximum(0, cost - pb.budget) / (pb.budget or 1.0)
          + np.maximum(0, dt - pb.dt_limit) / (pb.dt_limit or 1.0)
          + ha)
    if objectives >= 3:
        return np.column_stack([-ben, cost, dt]), cv
    return np.column_stack([-ben, cost]), cv


def _dominates(F, cv):
    """Constraint-domination matrix D[i,j] = i dominates j."""
    fi, fj = F[:, None, :], F[None, :, :]
    pareto = (fi <= fj).all(2) & (fi < fj).any(2)
    feas = cv <= 0
    ci, cj = cv[:, None], cv[None, :]
    return np.where(feas[:, None] & feas[None, :], pareto,
                    np.where(feas[:, None] & ~feas[None, :], True,
                             np.where(~feas[:, None] & feas[None, :], False, ci < cj)))


def _sort_and_crowd(F, cv):
    n = len(F)
    D = _dominates(F, cv)
    dom_count = D.sum(0).astype(int)
    rank = np.full(n, -1)
    crowd = np.zeros(n)
    r, remaining = 0, np.ones(n, bool)
    while remaining.any():
        front = np.flatnonzero(remaining & (dom_count == 0))
        rank[front] = r
        for k in range(F.shape[1]):
            o = front[np.argsort(F[front, k])]
            span = F[o[-1], k] - F[o[0], k]
            crowd[o[0]] = crowd[o[-1]] = np.inf
            if span > 0 and len(o) > 2:
                crowd[o[1:-1]] += (F[o[2:], k] - F[o[:-2], k]) / span
        remaining[front] = False
        dom_count = dom_count - D[front].sum(0)
        dom_count[front] = -1
        r += 1
    return rank, crowd


def _fill_to(X, targets, pb, order):
    """Lamarckian step: top up each child with best benefit/cost patches until it reaches its target cost.

    Raw downtime is used here even when batching is on: it is an upper bound on batched downtime, so the top-up never
    breaks the downtime limit. Robust-budget and HA violations are left to the constraint ranking in _objectives.
    """
    for k in range(len(X)):
        x = X[k]
        rem = targets[k] - pb.cost[x].sum()
        if rem <= 0:
            continue
        drem = pb.dt_limit - pb.dt[x].sum()
        ok = ~x & ((pb.req < 0) | x[np.maximum(pb.req, 0)])
        cand = order[ok[order]]
        if len(cand) == 0:
            continue
        add = cand[(np.cumsum(pb.cost[cand]) <= rem) & (np.cumsum(pb.dt[cand]) <= drem)]
        x[add] = True
    return X


def select_nsga2(pb, pop=100, gens=150, seed=0, callback=None, cost_cap=None, objectives=2, return_dt=False):
    """Returns (front_X, front_benefit, front_cost) — or 4-tuple with front_dt if return_dt=True."""
    rng = np.random.default_rng(seed)
    n = pb.n
    cap = cost_cap or pb.budget
    ratio = pb.benefit / np.maximum(pb.cost, 1e-9)
    rorder = np.argsort(-ratio, kind="stable")
    P = np.zeros((pop, n), bool)
    base = Problem.__new__(Problem)
    base.__dict__.update(pb.__dict__)
    for k in range(pop):
        base.budget = cap * (k + 1) / pop
        noisy = ratio * rng.lognormal(0, 0.6, n)
        P[k] = fill_by_order(base, np.argsort(-noisy))
    P = _repair(P, pb.req)
    F, cv = _objectives(P, pb, objectives=objectives)
    p_mut = 2.0 / max(n, 1)
    for g in range(gens):
        rank, crowd = _sort_and_crowd(F, cv)
        a, b = rng.integers(0, pop, (2, pop))
        win = np.where((rank[a] < rank[b]) | ((rank[a] == rank[b]) & (crowd[a] >= crowd[b])), a, b)
        par = P[win]
        mate = par[rng.permutation(pop)]
        mask = rng.random((pop, n)) < 0.5
        child = np.where(mask, par, mate)
        child ^= rng.random((pop, n)) < p_mut
        child = _repair(child, pb.req)
        child = _fill_to(child, np.minimum(par @ pb.cost, cap), pb, rorder)
        child = _repair(child, pb.req)
        Q = np.vstack([P, child])
        FQ, cvQ = _objectives(Q, pb, objectives=objectives)
        rank, crowd = _sort_and_crowd(FQ, cvQ)
        order = np.lexsort((-crowd, rank))[:pop]
        P, F, cv = Q[order], FQ[order], cvQ[order]
        if callback:
            callback(g, _front(P, F, cv, pb if return_dt else None))
    return _front(P, F, cv, pb if return_dt else None)


def _front(P, F, cv, pb=None):
    ok = np.flatnonzero(cv <= 0)
    if len(ok) == 0:
        empty = (P[:0], np.array([]), np.array([]))
        return (*empty, np.array([])) if pb is not None else empty
    rank, _ = _sort_and_crowd(F[ok], cv[ok])
    nd = ok[rank == 0]
    o = nd[np.argsort(F[nd, 1])]
    if pb is not None:
        _, dt, _ = pb.eval_constraints(P[o])
        return P[o], -F[o, 0], F[o, 1], dt
    return P[o], -F[o, 0], F[o, 1]


def pick_from_front(front, budget):
    X, ben, cost = front[:3]
    ok = np.flatnonzero(cost <= budget + 1e-9)
    if len(ok) == 0:
        return np.zeros(X.shape[1], bool)
    return X[ok[np.argmax(ben[ok])]]


def select_multi_wave(patches, hosts=None, wave_fracs=(0.10, 0.20, 0.35), dt_frac=0.25,
                      deps=True, batch_downtime=True, robust_sigma=0.0, ha_groups=True, ext=None, seed=0):
    """Partition candidate patches into phased rollout waves (Emergency, Maintenance, Backlog)."""
    n = len(patches)
    total_cost = float(patches["cost"].sum())
    total_dt = float(patches["downtime"].sum())
    already = np.zeros(n, bool)
    waves = []
    req_orig = patches["requires"].to_numpy(int) if deps else np.full(n, -1)
    for idx, frac in enumerate(wave_fracs, 1):
        sub_p = patches.copy()
        # Any patch already completed in an earlier wave has 0 marginal benefit/cost and satisfied prerequisite.
        sub_p.loc[already, "benefit"] = 0.0
        sub_p.loc[already, "cost"] = 0.0
        sub_p.loc[already, "downtime"] = 0.0
        req_w = np.where(already | (req_orig < 0) | np.isin(req_orig, np.flatnonzero(already)), -1, req_orig)
        sub_p["requires"] = req_w
        pb = Problem(sub_p, frac * total_cost, dt_frac * total_dt,
                     batch_downtime=batch_downtime, robust_sigma=robust_sigma, ha_groups=ha_groups)
        if ext is not None or batch_downtime or robust_sigma > 0 or (ha_groups and pb.ha_constraints):
            if ext is not None:
                pb.set_ext(ext)
            fr = select_nsga2(pb, pop=60, gens=60, seed=seed + idx, objectives=3)
            x = pick_from_front(fr, pb.budget)
        else:
            x = select_ilp(pb)
        picked = x & ~already
        already |= picked
        ec, edt, _ = pb.eval_constraints(picked[None, :])
        waves.append({
            "wave": idx,
            "label": {1: "Wave 1 · Emergency (Immediate)", 2: "Wave 2 · Maintenance Window", 3: "Wave 3 · Scheduled Backlog"}.get(idx, f"Wave {idx}"),
            "budget_frac": float(frac),
            "mask": picked,
            "n_selected": int(picked.sum()),
            "cost_used": float(ec[0]),
            "downtime_used": float(edt[0]),
            "benefit": float(patches["benefit"].to_numpy()[picked].sum()),
        })
    return waves
