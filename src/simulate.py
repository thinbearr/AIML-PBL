"""Stage 4a: network simulator, risk and cost model (synopsis Sec. 5.3.2).

risk(CVE, host)  = p_exploit x impact(C,I,A) x criticality x exposure_weight       (shown per CVE)
patch benefit    = criticality x exposure_weight x (1 - prod(1 - p_exploit x impact)) over the patch's CVEs,
                   i.e. the chance that at least one of them is exploited with impact. A sum would let a cumulative
                   update closing 1,800 low-probability CVEs outrank a patch for one CVE that is being exploited.
patch cost       = base effort hours (by software type) + downtime penalty x criticality
A patch = update product P on host H; it fixes all CVEs of P present on H.
"""
import numpy as np
import pandas as pd
from common import load_config, ensure_dirs, dataset

IMPACT = {"H": 0.56, "L": 0.22, "N": 0.0, "unknown": 0.56}
MITIGATION_WEIGHTS = {
    "": 1.0,
    "none": 1.0,
    "waf": 0.50,
    "segmented": 0.60,
    "mfa": 0.70,
    "edr": 0.75,
    "allowlist": 0.55,
}


def mitigation_factor(raw, strength=1.0):
    """Multiplicative exposure attenuation from compensating controls (floored at 0.25).

    `strength` scales each control's reduction (1 - weight); 1.0 uses MITIGATION_WEIGHTS as they are.
    """
    if raw is None or (isinstance(raw, float) and np.isnan(raw)):
        return 1.0
    factor = 1.0
    for token in str(raw).lower().replace(";", ",").replace("+", ",").split(","):
        key = token.strip().replace("-", "_")
        if key in MITIGATION_WEIGHTS:
            w = MITIGATION_WEIGHTS[key]
            factor *= w if strength == 1.0 else max(0.0, 1.0 - strength * (1.0 - w))
    return float(max(0.25, factor))


def patch_risk(sub, crit, ew):
    """(per-CVE risk, patch benefit, patch benefit using EPSS instead of the model) for one host's CVEs of a product."""
    impact = (sum(sub[c].map(IMPACT) for c in ("c", "i", "a")) / 1.68).to_numpy()
    scale = crit * ew

    def union(prob):
        q = np.clip(prob * impact, 0.0, 1.0 - 1e-12)
        return float(scale * -np.expm1(np.log1p(-q).sum()))

    p = sub["p_exploit"].to_numpy(float)
    return p * impact * scale, union(p), union(sub["epss"].to_numpy(float))


def load_scored(name=None):
    """The "open" CVEs at the backtest cutoff, limited to the enterprise products the simulator models."""
    from data_synth import PRODUCTS
    df = pd.read_parquet(dataset(name).proc / "scored_cves.parquet")
    keep = (df["split"] == "test") & df["product"].isin([p[0] for p in PRODUCTS])
    return df[keep].reset_index(drop=True)


def build_inventory(cves, cfg, seed, n_hosts=None):
    """Returns (hosts, patches, patch_cves) for one random inventory."""
    nc = cfg["network"]
    rng = np.random.default_rng(seed)
    n_hosts = int(n_hosts) if n_hosts else int(rng.integers(nc["n_hosts_min"], nc["n_hosts_max"] + 1))
    ex_names = list(nc["exposure_probs"])
    exposure = rng.choice(ex_names, n_hosts, p=list(nc["exposure_probs"].values()))
    crit = rng.integers(1, 6, n_hosts)
    hosts = pd.DataFrame({"host": [f"H{k:03d}" for k in range(n_hosts)], "exposure": exposure, "criticality": crit})
    # illustrative topology: internal hosts sit behind a DMZ host, DMZ hosts behind an internet-facing host
    inet, dmz = np.flatnonzero(exposure == "internet"), np.flatnonzero(exposure == "dmz")
    parent = np.full(n_hosts, -1)
    for i in range(n_hosts):
        pool = dmz if exposure[i] == "internal" else inet if exposure[i] == "dmz" else []
        if len(pool):
            parent[i] = int(rng.choice(pool))
    hosts["parent"] = parent

    by_prod = {pn: g for pn, g in cves.groupby("product")}
    ptype = cves.drop_duplicates("product").set_index("product")["ptype"].to_dict()
    pop = cves["product"].value_counts()
    os_prods = [p for p in by_prod if ptype[p] == "os"]
    other = [p for p in by_prod if ptype[p] != "os"]
    w = pop[other].to_numpy(float)
    w = w / w.sum()

    rows, links = [], []
    pid = 0
    lo, hi = nc["products_per_host"]
    af_lo, af_hi = nc["affected_fraction"]
    for h in hosts.itertuples():
        chosen = [rng.choice(os_prods)] + list(rng.choice(other, int(rng.integers(lo, hi + 1)) - 1, replace=False, p=w))
        os_pid = None
        for prod in chosen:
            g = by_prod[prod]
            frac = rng.uniform(af_lo, af_hi)
            sub = g[rng.random(len(g)) < frac]
            if sub.empty:
                continue
            ew = nc["exposure_weight"][h.exposure]
            risk, benefit, benefit_epss = patch_risk(sub, h.criticality, ew)
            t = ptype[prod]
            cost = nc["base_effort_hours"][t] + nc["downtime_penalty"] * nc["downtime_hours"][t] * h.criticality
            requires = -1
            if t == "os":
                os_pid = pid
            elif os_pid is not None and rng.random() < nc["dependency_prob"]:
                requires = os_pid
            rows.append({"patch_id": pid, "host": h.host, "product": prod, "ptype": t,
                         "benefit": benefit, "benefit_epss": benefit_epss, "cost": float(cost),
                         "downtime": float(nc["downtime_hours"][t]), "requires": requires,
                         "exposure": h.exposure, "criticality": int(h.criticality), "n_cves": len(sub)})
            links.append(pd.DataFrame({"patch_id": pid, "cve_id": sub["cve_id"].to_numpy(), "risk": risk,
                                       "cvss": sub["cvss"].to_numpy(), "epss": sub["epss"].to_numpy(),
                                       "p_exploit": sub["p_exploit"].to_numpy(), "label": sub["label"].to_numpy()}))
            pid += 1
    patches = pd.DataFrame(rows)
    patch_cves = pd.concat(links, ignore_index=True)
    agg = patch_cves.groupby("patch_id").agg(max_cvss=("cvss", "max"), sum_epss=("epss", "sum"))
    patches = patches.join(agg, on="patch_id")
    return hosts, patches, patch_cves


def build_from_items(cves, cfg, items, seed):
    """Build an inventory from uploaded rows. `items` has one row per (host, product) with columns
    host, exposure, criticality, product, cve_ids (the CVEs present on that host, already resolved by version
    or scanner findings), and optional effort, downtime (hours; NaN = use the config estimate) and requires
    (a product on the same host that must be patched first; None = no prerequisite).
    Rows with no CVEs produce no patch. Returns (hosts, patches, patch_cves, dropped_requirements)."""
    nc = cfg["network"]
    rng = np.random.default_rng(seed)
    first = items.drop_duplicates("host").reset_index(drop=True)
    hosts = pd.DataFrame({"host": first["host"], "exposure": first["exposure"],
                          "criticality": first["criticality"].astype(int)})
    hosts["service_group"] = first["service_group"].fillna("").astype(str) if "service_group" in first else ""
    hosts["mitigation"] = first["mitigation"].fillna("none").astype(str) if "mitigation" in first else "none"
    hmap = {h: i for i, h in enumerate(hosts["host"])}
    has_given_topo = "upstream_host" in first and first["upstream_host"].fillna("").astype(str).str.strip().ne("").any()
    parent = np.full(len(hosts), -1)
    if has_given_topo:
        for i, up in enumerate(first["upstream_host"].fillna("").astype(str).str.strip()):
            p = hmap.get(up, -1)
            if p >= 0 and p != i:
                # Reject edges that create a cycle back to i.
                cur, seen = p, {i}
                while cur >= 0 and cur not in seen:
                    seen.add(cur)
                    cur = int(parent[cur])
                if cur < 0:
                    parent[i] = p
        hosts["topology_source"] = "given"
    else:
        exposure = hosts["exposure"].to_numpy()
        inet, dmz = np.flatnonzero(exposure == "internet"), np.flatnonzero(exposure == "dmz")
        for i in range(len(hosts)):
            pool = dmz if exposure[i] == "internal" else inet if exposure[i] == "dmz" else []
            if len(pool):
                parent[i] = int(rng.choice(pool))
        hosts["topology_source"] = "simulated"
    hosts["parent"] = parent
    ptype = cves.drop_duplicates("product").set_index("product")["ptype"].to_dict()
    byid = cves.set_index("cve_id")
    rows, links, dropped = [], [], []
    live = items[items["cve_ids"].map(len) > 0]
    for h in hosts.itertuples():
        mine = live[live.host == h.host]
        pid_of = {prod: len(rows) + k for k, prod in enumerate(mine["product"])}   # products are unique per host
        for it in mine.itertuples():
            sub = byid.loc[sorted(it.cve_ids)].reset_index()
            ew = nc["exposure_weight"][h.exposure] * mitigation_factor(h.mitigation)
            risk, benefit, benefit_epss = patch_risk(sub, h.criticality, ew)
            t = ptype.get(it.product, "app")
            effort = it.effort if pd.notna(it.effort) else nc["base_effort_hours"].get(t, nc["base_effort_hours"]["app"])
            down = it.downtime if pd.notna(it.downtime) else nc["downtime_hours"].get(t, nc["downtime_hours"]["app"])
            requires = -1
            if it.requires:
                if it.requires in pid_of and it.requires != it.product:
                    requires = pid_of[it.requires]
                else:
                    dropped.append({"host": h.host, "product": it.product, "requires": it.requires})
            pid = len(rows)
            rows.append({"patch_id": pid, "host": h.host, "product": it.product, "ptype": t,
                         "benefit": benefit, "benefit_epss": benefit_epss, "cost": float(effort + nc["downtime_penalty"] * down * h.criticality),
                         "downtime": float(down), "requires": requires, "exposure": h.exposure,
                         "criticality": int(h.criticality), "n_cves": len(sub),
                         "service_group": h.service_group, "mitigation": h.mitigation,
                         "effort_source": "given" if pd.notna(it.effort) else "estimate"})
            links.append(pd.DataFrame({"patch_id": pid, "cve_id": sub["cve_id"].to_numpy(), "risk": risk,
                                       "cvss": sub["cvss"].to_numpy(), "epss": sub["epss"].to_numpy(),
                                       "p_exploit": sub["p_exploit"].to_numpy(), "label": sub["label"].to_numpy()}))
    if not rows:
        raise ValueError("None of the uploaded software is affected by a CVE in the study dataset.")
    patches = pd.DataFrame(rows)
    patch_cves = pd.concat(links, ignore_index=True)
    agg = patch_cves.groupby("patch_id").agg(max_cvss=("cvss", "max"), sum_epss=("epss", "sum"))
    return hosts, patches.join(agg, on="patch_id"), patch_cves, dropped


def main(name=None):
    ds = dataset(name)
    ensure_dirs(ds)
    PROC = ds.proc
    cfg = load_config(ds.name)
    hosts, patches, links = build_inventory(load_scored(ds.name), cfg, cfg["seed"])
    hosts = hosts.merge(patches.groupby("host")["benefit"].sum().rename("host_risk"), on="host", how="left").fillna(0)
    hosts.to_csv(PROC / "hosts.csv", index=False)
    patches.to_csv(PROC / "patches.csv", index=False)
    links.to_parquet(PROC / "patch_cves.parquet", index=False)
    print(f"[sim] {len(hosts)} hosts, {len(patches)} candidate patches, total cost {patches.cost.sum():.0f}h, "
          f"total risk {patches.benefit.sum():.1f}, {int((patches.requires >= 0).sum())} with dependencies")


if __name__ == "__main__":
    main()
