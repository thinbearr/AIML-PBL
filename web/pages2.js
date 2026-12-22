/* Pages 6-11: network, planner, optimizer lab, evidence, extensions, roadmap. */
const expTag = e => `<span class="tag ${e === "internet" ? "bad" : e === "dmz" ? "amb" : ""}">${e}</span>`;
/* ============================== 7. PATCH PLANNER ============================== */
PAGES.planner.render = async v => {
  v._plannerDispose?.();
  document.querySelector(".print-plan")?.remove();
  v.innerHTML = head({ page:"planner", kick: "Step 8 · The live planner", title: "Give it a budget, get a justified patch list", lede: "Choose a patching budget, a strategy and the real-world limits. The planner returns the exact patches for the next maintenance window, with the reason for each one.",
    explain: { what: "Controls on the left; on the right, the selected patches, what they cost, how much modelled risk they remove, and how every strategy compares at the same budget.", why: "This is the deliverable an IT manager needs: a ranked list for the next window and a clear view of how much risk each extra hour buys.", say: "Start at 20 %. Drag the budget and watch the bars move. Flip 'Hindsight' to reveal which strategy actually protected against later-exploited CVEs. Open a patch row to show its reasoning." } }) +
    `<div class="grid g31 plan-grid"><aside><div class="card" id="pl-ctl" style="position:sticky;top:calc(var(--chrome-h,112px) + 14px)">
      <label class="f" for="pct">Patching budget <span class="val"><span id="v-pct">${budgetPercent(ST.pct)}</span>% of total effort</span></label><input type="range" step="any" id="pct" min="0" max="40" value="${ST.pct}">
      <details class="plan-options" id="pl-strategies"><summary><span>Strategy</span><b id="pl-strategy-name">${esc(STRAT[ST.strategy].name)}</b></summary><div id="strat">${Object.entries(STRAT).map(([k, s]) => `<button aria-pressed="${k === ST.strategy}" class="opt ${k === ST.strategy ? "on" : ""}" data-s="${k}"><i class="dot" style="background:${s.color}"></i><span class="strategy-copy"><b>${s.name}</b><span>${s.desc}</span></span></button>`).join("")}</div></details>
      <details class="plan-options" id="pl-constraints"><summary><span>Constraints and hindsight</span></summary>
      <label class="f" for="dt">Downtime window <span class="val"><span id="v-dt">${ST.dt}</span>% of total</span></label><input type="range" id="dt" min="5" max="60" value="${ST.dt}">
      <button aria-pressed="${ST.deps}" class="toggle ${ST.deps ? "on" : ""}" id="t-deps"><span>Respect dependencies<small>App patches need the host OS patch first</small></span><span class="sw"></span></button>
      <button aria-pressed="${ST.ext}" class="toggle ${ST.ext ? "on" : ""}" id="t-ext"><span>Attack-path objective<small>Applies to NSGA-II · multi-hop downstream blast radius</small></span><span class="sw"></span></button>
      <button aria-pressed="${ST.batchDt}" class="toggle ${ST.batchDt ? "on" : ""}" id="t-batch"><span>Host reboot batching<small>Consolidate downtime per host reboot window</small></span><span class="sw"></span></button>
      <button aria-pressed="${ST.haGroups}" class="toggle ${ST.haGroups ? "on" : ""}" id="t-ha"><span>HA cluster limits<small>Keep ≥50% of each service_group online</small></span><span class="sw"></span></button>
      <button aria-pressed="${ST.robustSigma > 0}" class="toggle ${ST.robustSigma > 0 ? "on" : ""}" id="t-rob"><span>Robust budget guard<small>Chance-constrained σ=0.2 effort buffer (NSGA-II)</small></span><span class="sw"></span></button>
      <button aria-pressed="${ST.obj3}" class="toggle ${ST.obj3 ? "on" : ""}" id="t-obj3"><span>3-objective NSGA-II<small>Balance risk, effort &amp; downtime simultaneously</small></span><span class="sw"></span></button>
      <button aria-pressed="${ST.hindsight}" class="toggle ${ST.hindsight ? "on" : ""}" id="t-hind"><span>Hindsight (reveal later KEV)<small>Backtest outcomes, hidden by default</small></span><span class="sw"></span></button></details></div></aside>
    <div><div id="pl-status" class="plan-status" role="status">Calculating plan…</div><section class="bf" id="pl-fill" aria-label="What the budget buys"></section><div id="pl-main" style="position:relative"></div></div></div>`;
  const planner = $("#pl-main",v);
  writePlannerQuery();
  let budgetGesture = false, printSettings = null;
  let seq = 0, filter = "", request, refreshTimer, previousComparison = null, lastPlan = null;
  let fillScene = null;
  const tableState = {}, status = $("#pl-status",v);
  const unregister=onPageLeave(()=>v._plannerDispose?.());
  v._plannerDispose=()=>{fillScene?.dispose();request?.abort();clearTimeout(refreshTimer);++seq;unregister();v._plannerDispose=null;};
  let exps = new Set(["internet", "dmz", "internal"]);
  const rerender = () => { if(lastPlan) drawMain(); };
  const refresh = async () => {
    if (!planner.isConnected) return;
    clearTimeout(refreshTimer);
    request?.abort();
    const controller = request = new AbortController();
    const my = ++seq, params = planParams();
    setBusy(planner, true); planner.setAttribute("aria-busy","true");
    for(const button of $$("#print-plan,#csv,#playbook,#waves-btn",planner))button.disabled=true;
    status.textContent = `Calculating ${STRAT[params.strategy].name} at ${budgetPercent(params.pct)}%…${lastPlan ? ` Showing the completed ${budgetPercent(lastPlan.pct)}% plan.` : ""}`;
    const current = () => my === seq && planner.isConnected;
    let solved=false;
    try {
      const plan = await api("/api/plan", params, "GET", controller.signal);
      if (!current()) return;
      const prior = lastPlan;
      lastPlan = ST.plan = plan; ST.strategies = null;
      printSettings = {...params, hindsight:ST.hindsight};
      drawMain(); fillScene?.show(plan);
      const oldIds = new Set(prior?.plan.map(r=>r.patch_id)), newIds = new Set(plan.plan.map(r=>r.patch_id));
      const added = plan.plan.filter(r=>!oldIds.has(r.patch_id)), removed = prior?.plan.filter(r=>!newIds.has(r.patch_id)) || [];
      status.textContent = prior ? `${budgetPercent(plan.pct)}% plan · ${added.length} added · ${removed.length} removed · ${plan.n_selected} selected` : `${budgetPercent(plan.pct)}% plan · ${plan.n_selected} patches selected`;
      solved=true;setBusy(planner,false); planner.setAttribute("aria-busy","false");
      const st = await api("/api/strategies",params,"GET",controller.signal);
      if (!current()) return;
      ST.strategies = st;
      drawCompare(previousComparison);
      previousComparison = st;
      const pf = $("#pl-figs",planner);
      if (pf) { const before = capturePlanMotion(pf); pf.innerHTML=planFigs(); animatePlanMotion(pf,before); }
    } catch (e) {
      if (current() && e.name !== "AbortError") {
        status.textContent = solved?`Plan updated. Strategy comparison could not be loaded: ${e.message}`:`Could not update plan: ${e.message}${lastPlan ? `. Showing the completed ${budgetPercent(lastPlan.pct)}% plan.` : ""}`;
        const retry=document.createElement("button");retry.className="btn ghost sm";retry.textContent="Retry";retry.onclick=refresh;status.append(" ",retry);
        setBusy(planner,false); planner.setAttribute("aria-busy","false");
      }
    }
  };
  /* Headline figures; redrawn when the strategy comparison arrives so the CVSS-sorted reference appears. */
  const planFigs = () => {
    const p = ST.plan;
    const dtSaved = p.raw_downtime_used != null && p.raw_downtime_used > p.downtime_used ? ` (saved ${nf(p.raw_downtime_used - p.downtime_used, 1)} h via batching)` : "";
    const cmpRow = k => (ST.strategies || []).find(s => s.strategy === k);
    const hindValue = p.unobservable && !p.exposures_total ? null : p.exposure_coverage_pct;
    return figs([
      fig({ kind: "plan", hero: true, label: "Modelled risk removed", value: pc(p.risk_removed_pct, 1), num: p.risk_removed_pct, better: "up",
        vs: p.strategy !== "cvss_sorted" && cmpRow("cvss_sorted") ? [{ v: cmpRow("cvss_sorted").risk_removed_pct, label: "CVSS-sorted", mode: "pts" }] : [],
        meter: { v: p.risk_removed_pct, ticks: cmpRow("cvss_sorted") && p.strategy !== "cvss_sorted" ? [{ v: cmpRow("cvss_sorted").risk_removed_pct, label: "CVSS-sorted" }] : [] },
        sub: ST.ext ? `attack-path-aware: <b>${pc(p.ext_removed_pct, 1)}</b>` : `${esc(STRAT[p.strategy].name)} at ${budgetPercent(p.pct)}% of the hours` }),
      fig({ kind: "hind", label: "Later-exploited covered", muted: !ST.hindsight, value: !ST.hindsight ? "Hidden" : hindValue == null ? "Not yet observable" : pc(hindValue, 1), num: ST.hindsight ? hindValue : undefined,
        better: ST.hindsight ? "up" : null, vs: ST.hindsight && hindValue != null && p.strategy !== "cvss_sorted" && cmpRow("cvss_sorted") ? [{ v: cmpRow("cvss_sorted").exposure_coverage_pct, label: "CVSS-sorted", mode: "pts" }] : [],
        sub: ST.hindsight ? `of <b>${nf(p.exposures_total)}</b> exposures · ${nf(p.exploited_covered)} of ${nf(p.total_exploited)} host–CVE pairs (${pc(p.coverage_pct, 1)})` : "switch on Hindsight to check against later CISA KEV additions",
        note: `Share of host/product exposures to a CVE that CISA later added to KEV which this plan patches; each fix counts once.${p.unobservable ? ` ${nf(p.unobservable)} host–CVE pairs in this inventory (${nf(p.unobservable_selected ?? 0)} of them in this plan) are CVEs still inside their 365-day window, so their outcome is not known yet and they are left out.` : ""}` }),
      fig({ kind: "count", label: "Patches selected", value: nf(p.n_selected), of: `of ${nf(ST.meta.patches)}`, sub: `${nf(p.hosts_touched)} hosts touched` }),
      fig({ kind: "cost", label: "Effort used", value: nf(p.cost_used), unit: "h", of: `of ${nf(p.budget)} h`, meter: { v: p.cost_used, max: p.budget, unit: " h", scale: false },
        sub: `downtime ${nf(p.downtime_used, 1)} h${dtSaved}${p.robust_sigma > 0 ? ` · robust σ=${p.robust_sigma}` : ""}` }),
      fig({ kind: "cost", label: "Solve time", value: nf(p.runtime_s, 2), unit: "s", sub: `${esc(STRAT[p.strategy].name)} · topology ${esc(p.topology_source || "simulated")}` })], "tight");
  };
  const drawMain = () => {
    const before = capturePlanMotion(planner);
    const priorCompare=$("#cmp-body",planner);
    const p = ST.plan;
    const to = p.tradeoffs || [];
    const tradeoffCard = to.length > 1 ? `<div class="card mt"><div class="head"><div class="grow"><h3>Risk vs downtime within this budget</h3><div class="sub">3-objective NSGA-II kept these plans because none is beaten on both risk removed and downtime. The plan above removes the most risk; the others give up some risk for less downtime.</div></div></div>
      <div class="tw" tabindex="0" role="region" aria-label="Scrollable data table"><table><thead><tr><th class="num">Modelled risk removed</th>${ST.ext ? '<th class="num">Attack-path-aware</th>' : ""}<th class="num">Downtime</th><th class="num">Effort</th><th class="num">Patches</th><th></th></tr></thead><tbody>${to.map(t => `<tr${t.shown ? ' style="font-weight:500"' : ""}><td class="num">${pc(t.risk_removed_pct, 1)}</td>${ST.ext ? `<td class="num">${pc(t.ext_removed_pct, 1)}</td>` : ""}<td class="num">${nf(t.downtime_used, 1)} h</td><td class="num">${nf(t.cost_used)} h</td><td class="num">${nf(t.n_selected)}</td><td>${t.shown ? '<span class="tag good">shown above</span>' : ""}</td></tr>`).join("")}</tbody></table></div></div>`
      : p.obj3 && p.strategy !== "ml_nsga2" ? `<p class="small mut mt">3-objective mode applies to ML + NSGA-II; ${esc(STRAT[p.strategy].name)} ignores it.</p>` : "";
    $("#pl-main").innerHTML = `<div id="pl-figs">${planFigs()}</div>
    ${tradeoffCard}
    <div class="card mt" id="cmpcard"><div class="head"><div class="grow"><h3>How every strategy does at this budget</h3><div class="sub">Same inventory, same ${budgetPercent(p.pct)}% budget. Computing the full set (NSGA-II included) takes a moment the first time.</div></div></div><div id="cmp-body"><div class="skel" style="width:70%"></div></div></div>
    <div class="card mt"><div class="head"><div class="grow"><h3>Recommended patches</h3><div class="sub">Sorted by benefit. Click a row for the reasoning behind it.</div></div><div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn ghost sm" id="waves-btn">Generate 3-wave schedule</button><button class="btn ghost sm" id="playbook" ${p.plan.length ? "" : "disabled"}>Remediation JSON</button><button class="btn ghost sm" id="print-plan">Print plan</button><button class="btn ghost sm" id="csv" ${p.plan.length ? "" : "disabled"}>Download CSV</button></div></div>
    <div style="display:flex;gap:12px;flex-wrap:wrap;margin-bottom:12px"><div style="flex:1;min-width:200px"><input type="text" id="pl-q" aria-label="Filter by host or product" placeholder="Filter by host or product…" value="${esc(filter)}"></div><div class="chips" id="pl-ex">${["internet", "dmz", "internal"].map(e => `<button aria-pressed="${exps.has(e)}" class="chip ${exps.has(e) ? "on" : ""}" data-e="${e}">${e}</button>`).join("")}</div></div><div id="pl-table"></div><div id="waves-out" class="mt"></div></div>`;
    if(priorCompare && previousComparison && !ST.strategies){
      $("#cmp-body",planner).replaceWith(priorCompare);
      priorCompare.querySelector(".previous-comparison")?.remove();
      priorCompare.insertAdjacentHTML("afterbegin",'<p class="small mut previous-comparison">Previous completed comparison. Updating for the new budget…</p>');
    }
    drawTable();
    animatePlanMotion(planner,before);
    if (printSettings) renderPrintPlan(p,printSettings);
    $("#print-plan").onclick = () => window.print();
    $("#pl-q").oninput = debounce(e => { filter = $("#pl-q").value.toLowerCase(); drawTable(); }, 150);
    $$("#pl-ex .chip").forEach(c => c.onclick = () => { exps.has(c.dataset.e) ? exps.delete(c.dataset.e) : exps.add(c.dataset.e); press(c, !c.classList.contains("on")); drawTable(); });
    $("#csv").onclick = () => { if (!p.plan.length) return; const cols = Object.keys(p.plan[0]); const csv = [cols.join(",")].concat(p.plan.map(r => cols.map(k => JSON.stringify(r[k])).join(","))).join("\n"); const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" })); a.download = "patch_plan.csv"; a.click(); setTimeout(()=>URL.revokeObjectURL(a.href),1000); };
    $("#playbook").onclick = () => { if (!p.plan.length) return; const pbDoc = { generated_at: new Date().toISOString(), strategy: p.strategy, budget_pct: p.pct, topology_source: p.topology_source, actions: p.plan.map(r => ({ host: r.host, product: r.product, top_cve: r.top_cve, p_exploit: r.top_p, requires_patch_id: r.requires >= 0 ? r.requires : null, action: r.product.includes("windows") ? `Apply the Windows security update that fixes ${r.top_cve} on ${r.host}` : `Upgrade ${r.product} on ${r.host} to a release that fixes ${r.top_cve}` })) }; const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([JSON.stringify(pbDoc, null, 2)], { type: "application/json" })); a.download = "remediation_playbook.json"; a.click(); setTimeout(()=>URL.revokeObjectURL(a.href),1000); };
    $("#waves-btn").onclick = async () => {
      const box = $("#waves-out"), btn = $("#waves-btn");
      btn.disabled = true; btn.textContent = "Scheduling waves…";
      try {
        const w = await api("/api/waves", printSettings);
        if (!box.isConnected) return;
        box.innerHTML = `<h3>Three-wave rollout schedule</h3><p class="sub">Each wave gets its own share of the total patch hours and picks only patches not done in an earlier wave. Risk added is the share of the initial modelled risk that the wave removes.</p>
          <div class="grid g3 mt">${w.waves.map(wv => `<div class="card flat"><div class="kick" style="margin-bottom:4px">Own budget: ${nf(wv.budget_frac * 100, 0)}% of total hours</div><h4>${esc(wv.label)}</h4>
            ${figs([fig({ kind: "plan", label: "Risk added", value: "+" + nf(wv.risk_removed_pct, 1), unit: "%", note: "" }), fig({ kind: "cost", label: "Effort", value: nf(wv.cost_used, 1), unit: "h", sub: `downtime ${nf(wv.downtime_used, 1)} h`, note: "" })], "tight")}
            <p class="small" style="margin:10px 0 0"><b>${wv.n_selected}</b> patches</p>
            <ol class="wave-list">${wv.patches.map(pt => `<li><b class="mono">${esc(pt.host)}</b> · ${esc(pt.product)}${pt.ptype ? ` <span class="tag src">${esc(pt.ptype)}</span>` : ""} <span class="mono small cve">${esc(pt.top_cve)}</span>${pt.action ? `<small>${esc(pt.action)}</small>` : ""}</li>`).join("")}</ol></div>`).join("")}</div>`;
      } catch (e) { toast("Wave error: " + e.message); }
      finally { btn.disabled = false; btn.textContent = "Regenerate 3-wave schedule"; }
    };
    if (ST.strategies) drawCompare();
  };
  const drawTable = () => {
    const rows = ST.plan.plan.filter(r => exps.has(r.exposure) && (!filter || (r.host + " " + r.product).toLowerCase().includes(filter)));
    table($("#pl-table"), rows, [
      { k: "patch_id", label: "#", num: 1 }, { k: "host", label: "Host" }, { k: "product", label: "Product", fmt: (v, r) => `${esc(v)}${r.ptype ? ` <span class="tag src">${esc(r.ptype)}</span>` : ""}${r.requires >= 0 ? ' <span class="tag">dep</span>' : ""}` },
      { k: "exposure", label: "Exposure", fmt: expTag }, { k: "criticality", label: "Crit", num: 1 }, { k: "n_cves", label: "CVEs", num: 1 },
      { k: "benefit", label: "Benefit", num: 1, fmt: v => `<b>${nf(v, 2)}</b>` }, { k: "cost", label: "Cost h", num: 1, fmt: (v, r) => `${nf(v, 1)}${r.effort_source && r.effort_source !== "estimate" ? ` <span class="tag good" title="effort from the uploaded inventory">${esc(r.effort_source)}</span>` : ""}` }, { k: "ratio", label: "Benefit/cost", num: 1, fmt: v => nf(v, 2) },
      { k: "top_p", label: "Riskiest CVE", fmt: (v, r) => `<span class="mono small cve">${r.top_cve}</span><br><span class="mut small">p = ${nf(v, 2)}</span>` },
      { k: "exploited", label: "Hindsight", num: 1, fmt: (v,r) => ST.hindsight ? (r.unobservable ? `${v} later KEV · ${r.unobservable} not yet observable` : v ? `<span class="tag bad">${v} later KEV</span>` : '<span class="mut">–</span>') : '<span class="mut">·</span>' }],
      { sortKey: "benefit", pageSize: 10, key:"patch_id", state:tableState, onRow: openPatch, empty: ST.plan.plan.length ? "No patches match the filter." : "No patches selected at this budget." });
  };
  const drawCompare = previous => {
    const c = $("#cmp-body"); if (!c) return; const st = ST.strategies;
    const rows = k => st.map(s => ({ label: STRAT[s.strategy].name, value: s[k], color: STRAT[s.strategy].color, hi: s.strategy === ST.strategy }));
    const by = k => st.find(s => s.strategy === k), cov = k => by(k) && by(k).exposure_coverage_pct;
    const verdict = ST.hindsight && cov("ml_ilp") != null && cov("cvss_sorted") != null ? (() => {
      const m = cov("ml_ilp"), cv = cov("cvss_sorted"), ep = cov("epss_ilp"), pt = x => nf(x, 1);
      const vs = (name, o) => o == null ? "" : `<tr><td>${name}</td><td class="num">${pt(o)}%</td><td class="num"><b>${m - o >= 0 ? "+" : "−"}${pt(Math.abs(m - o))} points</b></td></tr>`;
      return `<div class="callout" style="margin-bottom:18px"><b>Does our model help on this inventory?</b> With the same patch hours, ML + ILP fixes <mark>${pt(m)}%</mark> of the exposures to CVEs that were really exploited later, against ${pt(cv)}% for CVSS-sorted${ep == null ? "" : ` and ${pt(ep)}% for EPSS + ILP`}.
      <table tabindex="0" class="tbl" style="margin-top:8px"><thead><tr><th>Compared with</th><th class="num">Later-exploited exposures fixed</th><th class="num">Our model's advantage</th></tr></thead><tbody>${vs("CVSS-sorted (today's practice)", cv)}${vs("EPSS + ILP (no model)", ep)}${vs("EPSS-sorted", cov("epss_sorted"))}${vs("Random", cov("random"))}</tbody></table></div>`;
    })() : "";
    c.innerHTML = verdict + `<div class="grid ${ST.hindsight || ST.ext ? "g2" : ""}" style="gap:26px"><div><h3 style="font-size:18px">Modelled risk removed</h3><div id="cb1"></div></div>
      ${ST.hindsight ? `<div><h3 style="font-size:18px">Exposures to later-exploited CVEs patched <span class="tag amb">hindsight</span></h3><div id="cb2"></div></div>` : ""}${ST.ext ? `<div><h3 style="font-size:18px">Attack-path-aware risk removed</h3><div id="cb3"></div></div>` : ""}</div>
      <p class="small mut" style="margin:10px 0 0">${ST.hindsight ? `Hindsight on: the right-hand chart is the backtest metric. Of all host and product exposures to a CVE that later entered KEV, it shows the share this plan fixes. Labels come from ${REAL() ? "the real CISA KEV catalog" : "the synthetic study"}.` : "The model's own view of risk. Turn on Hindsight to check it against what attackers actually exploited."}</p>`;
    const comparisonChart = (id,key) => {
      const host = $(id);
      if (previous) host._barWidths = new Map(previous.map(s=>[STRAT[s.strategy].name, s[key]+"%"]));
      BarChart(host,{max:100,fmt:v=>pc(v,1),rows:rows(key)});
    };
    comparisonChart("#cb1","risk_removed_pct");
    if (ST.hindsight) comparisonChart("#cb2","exposure_coverage_pct");
    if (ST.ext) comparisonChart("#cb3","ext_removed_pct");
  };
  const openPatch = async (r,origin) => {
    openDrawer(`Patch #${r.patch_id} · ${r.exposure}`, `${r.product} on ${r.host}`, `<div class="skel" style="width:60%"></div>`);
    const drawerBody = $("#db"), pending = drawerBody.firstElementChild, plan = ST.plan;
    let d;
    try { d = await api("/api/patch", {id:r.patch_id,inventory_id:plan.inventory_id}); }
    catch (error) { if (pending.isConnected) drawerBody.textContent = error.message; return; }
    const p = d.patch;
    if (!pending.isConnected || !$("#drawer").classList.contains("open")) return;
    const path = plannerLink("network",{...printSettings,hindsight:Number(printSettings.hindsight),host:r.host,patch:r.patch_id});
    drawerBody.innerHTML = `<a class="btn ghost" data-follow-patch href="${esc(path)}">Follow this patch on the map</a>
      <p class="callout mt">${STRAT[plan.strategy].name} selected this patch in the ${nf(plan.pct)}% budget plan. It covers ${d.n_total_cves} CVEs for ${nf(p.cost,1)} hours, with ${nf(r.ratio,2)} units of modelled benefit per hour.</p>
      ${d.requires ? `<p class="callout mt">${ic("lock", 15)} <b>Prerequisite:</b> patch #${d.requires.patch_id} (${esc(d.requires.product)}) must also be in the plan; with dependencies on, the planner never selects this patch without it.</p>` : ""}
      ${r.mitigation || r.service_group ? `<p class="small mut mt">${r.mitigation ? `Mitigation in place: <b>${esc(r.mitigation)}</b>` : ""}${r.mitigation && r.service_group ? " · " : ""}${r.service_group ? `service group <b>${esc(r.service_group)}</b>` : ""}</p>` : ""}
      <div style="margin:14px 0 16px">${figs([
        fig({ kind: "plan", label: "Benefit", value: nf(p.benefit, 2), sub: p.benefit_epss != null ? `with EPSS in place of our model: ${nf(p.benefit_epss, 2)}` : "", note: "" }),
        fig({ kind: "cost", label: "Cost", value: nf(p.cost, 1), unit: "h", sub: `downtime ${nf(p.downtime, 1)} h`, note: "" }),
        fig({ kind: "ref", label: "Software type", value: esc(p.ptype || "–"), sub: `exposure ${esc(p.exposure)} · criticality ${p.criticality}`, note: "" })], "tight")}</div>
      <div class="formula" style="font-size:15px">benefit = <em>${p.criticality}</em> × <em>${ST.meta.weights[p.exposure]}</em> × (1 − Π(1 − p_exploit × impact))<br>= <b>${nf(d.formula.benefit ?? d.formula.sum_risk, 2)}</b>: the chance at least one of ${d.n_total_cves} CVEs is exploited (mean p ${nf(d.formula.p_mean, 3)})<br>cost = ${nf(p.cost, 1)} h = effort${d.formula.base_hours != null ? ` ${nf(d.formula.base_hours, 1)} h` : ""} + downtime penalty${d.formula.downtime_penalty != null ? ` ${nf(d.formula.downtime_penalty, 1)}` : ""} × downtime ${nf(p.downtime ?? 0, 1)} h × criticality ${p.criticality}${d.formula.aggregation ? `<br><span class="mut">rule: ${esc(d.formula.aggregation)}</span>` : ""}</div>
      <h3 class="mt">Highest-risk CVEs removed</h3><div class="tw" tabindex="0" role="region" aria-label="Scrollable data table" style="max-height:340px"><table><thead><tr><th>CVE</th><th class="num">p</th><th class="num">CVSS</th><th class="num">EPSS</th><th class="num">risk</th>${ST.hindsight ? "<th>KEV later</th>" : ""}</tr></thead><tbody>${d.cves.map(c => `<tr><td class="mono small">${c.cve_id}</td><td class="num"><b>${nf(c.p_exploit, 2)}</b></td><td class="num">${nf(c.cvss, 1)}</td><td class="num">${nf(c.epss, 2)}</td><td class="num">${nf(c.risk, 2)}</td>${ST.hindsight ? `<td>${c.kev_later == null ? "Not yet observable" : c.kev_later ? '<span class="tag bad">yes</span>' : '<span class="mut">–</span>'}</td>` : ""}</tr>`).join("")}</tbody></table></div>`;
    drawerBody.querySelector("[data-follow-patch]").onclick = () => {
      rememberSelection(r.host,r.patch_id,$("#drawer-title"));
    };
  };
  const changed = (deferred = false) => {
    ++seq;
    request?.abort(); clearTimeout(refreshTimer);
    setBusy(planner,true); planner.setAttribute("aria-busy","true");
    status.textContent = `Calculating ${budgetPercent(ST.pct)}% plan…${lastPlan ? ` Showing completed ${budgetPercent(lastPlan.pct)}% plan.` : ""}`;
    for(const button of $$("#print-plan,#csv,#playbook,#waves-btn",planner))button.disabled=true;
    document.querySelector(".print-plan")?.remove();
    writePlannerQuery(!deferred || !budgetGesture); fillScene?.budget(ST.pct);
    if (deferred) { budgetGesture = true; refreshTimer = setTimeout(refresh,180); }
    else refresh();
  };
  for (const [id,prop] of [["pct","pct"],["dt","dt"]]) {
    const input = $("#"+id);
    input.oninput = () => {
      ST[prop] = prop === "pct" ? +Number(input.value).toFixed(2) : +input.value;
      $("#v-"+id).textContent = budgetPercent(ST[prop]);
      changed(true);
    };
    input.onchange = () => { budgetGesture = false; };
  }
  fillScene = Scenes.fill($("#pl-fill",v), { onPatch: r => openPatch(r),
    onBudget: (pct, done) => { const input = $("#pct"); if (+input.value !== pct) { input.value = pct; input.dispatchEvent(new Event("input")); } if (done) input.dispatchEvent(new Event("change")); } });
  $$("#strat .opt").forEach(o => o.onclick = () => { ST.strategy = o.dataset.s; $$("#strat .opt").forEach(x => press(x,x === o)); $("#pl-strategy-name").textContent=STRAT[ST.strategy].name; $("#pl-strategies").open=false; $("#pl-strategies summary").focus({preventScroll:true}); changed(); });
  for (const [id,prop] of [["deps","deps"],["ext","ext"],["batch","batchDt"],["ha","haGroups"],["rob","robustSigma"],["obj3","obj3"]]) {
    $("#t-"+id).onclick = e => {
      ST[prop] = prop === "robustSigma" ? (ST[prop] ? 0 : .2) : !ST[prop];
      press(e.currentTarget,Boolean(ST[prop])); changed();
    };
  }
  $("#t-hind").onclick = e => {
    ST.hindsight = !ST.hindsight; press(e.currentTarget, ST.hindsight); writePlannerQuery(true);
    if (printSettings) printSettings.hindsight = ST.hindsight;
    if (!planner.classList.contains("busy")) rerender();
  };
  refresh();
};

/* ============================== 8. OPTIMIZER LAB ============================== */
PAGES.pareto.render = async v => {
  v.innerHTML = head({ page:"pareto", kick: "Step 9 · Optimizer lab", title: "Why a genetic algorithm when ILP is exact?", lede: "For the basic budget problem, ILP already finds the best plan. NSGA-II adds two things: the whole trade-off between cost and risk in a single run, and support for objectives that ILP cannot express.",
    explain: { what: "NSGA-II evolving a population of patch sets. Each generation the Pareto front — the best achievable risk reduction for every cost — moves up and fills out. The dashed line is the exact ILP optimum at your chosen budget.", why: "Managers ask 'what do I get for 10 more hours?'. The front answers that for every budget at once. And once risk depends on attack paths, ILP cannot follow but the GA can.", say: "Press Run and narrate the front climbing. Compare the final marker with the ILP line (gap ≈ 1–3 %). Then switch on the attack-path objective: ILP's line is no longer the optimum." } }) +
    `<div class="grid g31 lab-first"><aside><div class="card"><label class="f" for="o-pct">Budget to read off <span class="val"><span id="o-pct-v">${budgetPercent(ST.pct)}</span>%</span></label><input type="range" step="any" id="o-pct" min="0" max="40" value="${ST.pct}">
    <label class="f" for="o-pop">Population <span class="val" id="o-pop-v">60</span></label><input type="range" id="o-pop" min="20" max="120" step="10" value="60">
    <label class="f" for="o-gen">Generations <span class="val" id="o-gen-v">60</span></label><input type="range" id="o-gen" min="20" max="150" step="10" value="60">
    <button aria-pressed="false" class="toggle" id="o-ext"><span>Attack-path objective<small>Non-linear, so ILP cannot solve it exactly</small></span><span class="sw"></span></button>
    <button class="btn amb" id="o-run" style="width:100%;justify-content:center;margin-top:10px">${ic("play", 13)} Run NSGA-II</button><div id="o-status" class="small mut" style="margin-top:10px"></div></div>
    <div class="card mt flat"><h3>How NSGA-II works here</h3><p class="small">The purple curve is the Pareto front: plans that no other plan beats on both hours and risk.</p><ol class="small" style="color:var(--ink2);padding-left:18px;margin:0"><li>A chromosome is a yes/no vector over all candidate patches.</li><li>Two objectives: maximise risk removed, minimise effort.</li><li>Constraints (budget, downtime, dependencies) are enforced by repair + constraint-domination.</li><li>Selection by rank and crowding keeps the front spread out.</li></ol></div></aside>
    <div><div class="card"><div class="head"><div class="grow"><h3>Pareto front: effort vs modelled risk removed</h3><div class="sub" id="o-sub">Evolving a first front on the current network…</div></div></div><div id="o-chart"></div>
    <div class="fx-player" id="o-player" hidden><button type="button" class="iconbtn" id="o-play" aria-label="Pause replay">${playIcon}</button><input type="range" id="o-scrub" min="0" max="0" value="0" aria-label="Generation shown"><output id="o-gen-out" for="o-scrub"></output></div></div>
    <div class="mt" id="o-kpis"></div></div></div>`;
  let ext = false;
  const upd = id => { $(`#${id}`).oninput = () => { const m = { "o-pct": "o-pct-v", "o-pop": "o-pop-v", "o-gen": "o-gen-v" }; $("#" + m[id]).textContent = id === "o-pct" ? budgetPercent(+$("#" + id).value) : $("#" + id).value; }; };
  ["o-pct", "o-pop", "o-gen"].forEach(upd);
  $("#o-ext").onclick = e => { ext = !ext; press(e.currentTarget, ext); };

  LineChart($("#o-chart"), { height: 440, xlabel: "Effort (% of total patch cost)", ylabel: "Modelled risk removed", xmax: 40, ymax: ST.meta.total_risk, series: [{ name: "front", color: "var(--acc)", pts: [[0, 0]] }], legend: false });
  let replay = null;
  let paretoRequest;
  onPageLeave(()=>{clearTimeout(replay?.timer);paretoRequest?.abort();});   // generation player for the latest run: play/pause plus a scrubber over the saved snapshots
  $("#o-run").onclick = async () => {
    const pct = +$("#o-pct").value, btn = $("#o-run"); btn.disabled = true; btn.textContent = "Evolving…"; $("#o-chart").closest(".card").classList.add("working"); $("#o-status").textContent = "Running NSGA-II on the server…";
    clearTimeout(replay?.timer); replay = null;
    try {
      paretoRequest=new AbortController();
      const ask = { pct, pop: $("#o-pop").value, gens: $("#o-gen").value, ext: ext ? 1 : 0, inventory_id: ST.meta.inventory_id }, key = JSON.stringify(ask);
      // coming back to the page replays the last run instead of solving it again
      const d = ST.pareto?.key === key ? ST.pareto.d : await api("/api/pareto", ask, "GET", paretoRequest.signal);
      ST.pareto = { key, d };
      if (!btn.isConnected) return;
      $("#o-chart").closest(".card").classList.remove("working");
      const n = d.snapshots.length, total = d.total, player = $("#o-player"), scrub = $("#o-scrub"), playBtn = $("#o-play");
      const run = replay = { timer: 0, playing: false, finished: false };
      const draw = i => { const s = d.snapshots[i], last = i === n - 1;
        LineChart($("#o-chart"), { height: 440, xlabel: "Effort (% of total patch cost)", ylabel: ext ? "Attack-path-aware risk removed" : "Modelled risk removed", xmax: 40, ymax: total, legend: false,
          scatter: d.snapshots.slice(0,i).flatMap(prev=>prev.cost_pct.map((c,k)=>[c,prev.risk[k]])).filter(([x,y])=>s.cost_pct.some((c,k)=>c<=x && s.risk[k]>=y && (c<x || s.risk[k]>y))),
          series: [{ name: "Pareto front", color: STRAT.ml_nsga2.color, dots: true, width: 2.6, pts: s.cost_pct.map((c, k) => [c, s.risk[k]]) }],
          hlines: last ? [{ y: d.ilp, label: `ILP (linear) at ${budgetPercent(pct)}% budget: ${nf(d.ilp, 0)}`, color: STRAT.ml_ilp.color }] : [], marks: last ? [{ x: d.selected_cost_pct ?? (s.cost_pct[s.risk.findIndex(r => Math.abs(r-d.selected)<.006)] || 0), y: d.selected, label: `NSGA-II: ${nf(d.selected, 0)}`, color: STRAT.ml_nsga2.color }] : [] });
        $("#o-sub").textContent = `Generation ${s.gen} of ${d.gens} · ${s.risk.length} non-dominated solutions`;
        scrub.value = i; $("#o-gen-out").textContent = `Gen ${s.gen} / ${d.gens}`; scrub.setAttribute("aria-valuetext", `Generation ${s.gen} of ${d.gens}`);
        if (last && !run.finished) { run.finished = true; finish(); } };
      const setPlaying = on => { run.playing = on; playBtn.setAttribute("aria-label", on ? "Pause replay" : "Play replay"); if (!on) clearTimeout(run.timer); };
      let i = matchMedia("(prefers-reduced-motion: reduce)").matches ? n - 1 : 0;
      const step = () => { if (!btn.isConnected || replay !== run || !run.playing) return; draw(i); if (i < n - 1) { i++; run.timer = setTimeout(step, 70); } else setPlaying(false); };
      scrub.max = n - 1; player.hidden = false;
      scrub.oninput = () => { setPlaying(false); i = +scrub.value; draw(i); };
      playBtn.onclick = () => { if(Motion.reduced()){i=n-1;draw(i);setPlaying(false);return;} if (run.playing) { setPlaying(false); return; } if (i >= n - 1) i = 0; setPlaying(true); step(); };
      const gap = d.gap_pct === null ? "N/A" : nf(Math.abs(d.gap_pct), 2) + "%";
      const finish = () => { $("#o-kpis").innerHTML = figs([
          fig({ kind: "plan", label: `NSGA-II risk removed at ${budgetPercent(pct)}%`, value: nf(d.selected, 1), better: "up", vs: d.ilp ? [{ v: d.ilp, label: ext ? "ILP's linear plan" : "ILP optimum", d: 1 }] : [],
            sub: ext ? "attack-path-aware objective" : "modelled risk units", note: "Risk removed by the genetic solution at the selected budget." }),
          fig({ kind: "plan", label: d.gap_pct < 0 ? "Beats ILP by" : "Gap to ILP", value: gap, better: d.gap_pct === null ? null : d.gap_pct < 0 ? "up" : "down",
            sub: d.gap_pct === null ? "ILP removed zero risk at this budget" : ext ? "ILP optimises the linear objective only" : "target: within 2–5 %" }),
          fig({ kind: "cost", label: "Runtime", value: nf(d.runtime_s, 1), unit: "s", sub: `population ${d.pop} × ${d.gens} generations` })]);
        $("#o-status").textContent = (ext ? "Attack-path objective: ILP's linear plan is no longer optimal, so NSGA-II can exceed it." : "Done.") + " Drag the generation slider to replay the search."; btn.disabled = false; btn.innerHTML = `${ic("play", 13)} Run again`;
        window.FX?.stamp($("#o-chart").closest(".card"), d.gap_pct < 0 ? "Beats ILP" : `Gap ${gap}`, d.gap_pct < 0 ? "good" : "ink"); };
      if (Motion.reduced()) {draw(n-1);setPlaying(false);} else {setPlaying(true);step();}
    } catch (e) { if(btn.isConnected && e.name!=="AbortError"){$("#o-chart").closest(".card").classList.remove("working");toast("Error: " + e.message); btn.disabled = false; btn.textContent = "Run NSGA-II";} }
  };
  $("#o-run").click();   // the page opens on a front that evolves, not on empty axes
};

/* ============================== 9. BACKTEST EVIDENCE ============================== */
PAGES.evidence.render = async (v, token) => {
  const [cmp, mod, whatif] = await Promise.all([api("/api/compare"), api("/api/model"), api("/api/whatif")]);
  const order = ["random", "cvss_sorted", "epss_sorted", "epss_ilp", "ml_greedy", "ml_ilp", "ml_nsga2"].filter(s => cmp.summary.some(r => r.strategy === s)), M = mod.metrics, n = cmp.n_inventories;
  const at = (s, b) => cmp.summary.find(r => r.strategy === s && Math.abs(r.budget_frac - b) < 1e-6);
  const budgets = [0.1, 0.2, 0.3];
  // Two coverage measures: per fix (host/product exposure, each counts once) and per host-CVE instance.
  const hasExposure = cmp.summary.some(r => r.exposure_mean != null);
  let metric = hasExposure ? "exposure" : "coverage";
  const atM = (s, b) => { const r = at(s, b); return metric === "exposure" ? { ...r, coverage_mean: r.exposure_mean, coverage_std: r.exposure_std } : r; };
  const metricLabel = () => metric === "exposure" ? "exposures to later-exploited CVEs patched" : "later-exploited host–CVE instances covered";
  const finding = (s, b) => `<b>${STRAT[s].name}</b> ${metric === "exposure" ? "patches" : "covers"} <mark>${pc(atM(s, b).coverage_mean, 1)}</mark> of ${metric === "exposure" ? "exposures to later-exploited CVEs" : "later-exploited host–CVE instances"} at a ${b * 100}% budget.`;
  const planner = M.planner || M.random_forest, plannerName = M.planner ? `The planner's model (${M.planner.name})` : "Random Forest";
  if (token !== _routeToken) return;
  v.innerHTML = head({ page:"evidence", kick: "Backtest results", title: "Which strategy covers the most later-exploited CVEs?", lede: "At each patch budget, the same strategies are tested against later KEV labels across independently simulated inventories. Whiskers show variation between networks." }) +
    `<div class="figband" id="e-figs"></div><div class="card"><div class="head"><div class="grow"><h3>Coverage of later-exploited CVEs</h3><div class="sub">Mean ± std over ${n} inventories · ${REAL() ? "real 2024 CVEs and CISA KEV labels on simulated networks" : "synthetic study"}</div></div>${hasExposure ? `<div class="seg" id="e-m"><button aria-pressed="true" class="on" data-m="exposure" title="Each host/product fix counts once">Per fix</button><button aria-pressed="false" data-m="coverage" title="Each later-exploited CVE on each host counts once">Per CVE instance</button></div>` : ""}<div class="seg" id="e-b">${budgets.map((b, i) => `<button aria-pressed="${b === 0.2}" class="${b === 0.2 ? "on" : ""}" data-b="${b}">${b * 100}% budget</button>`).join("")}</div></div>
    <p id="e-finding" class="finding"></p><div class="grid g2" style="gap:30px"><div><h3 style="font-size:18px" id="e-cov-h">% covered</h3><div id="e-cov"></div></div><div><h3 style="font-size:18px">Residual modelled risk (lower is better)</h3><div id="e-res"></div></div></div>
    <div class="grid g2 mt" style="gap:30px"><div><h3 style="font-size:18px">Optimality gap vs ILP (% of risk removed)</h3><div id="e-gap"></div></div><div><h3 style="font-size:18px">Runtime per solve (seconds)</h3><div id="e-rt"></div></div></div></div>
    <div class="grid g2 mt"><div class="card"><h3>Coverage as the budget grows</h3><p class="sub">First inventory, budget swept from 2 % to 40 %. Inspect the curve or open its data table.</p><div id="e-c1"></div></div><div class="card"><div class="head"><div class="grow"><h3 id="e-c2-h">Modelled risk removed as the budget grows</h3><p class="sub" id="e-c2-s">Share of the initial modelled risk removed. Higher is better.</p></div><div class="seg" id="e-c2-m"><button aria-pressed="true" class="on" data-k="risk_reduction">Removed %</button><button aria-pressed="false" data-k="residual_risk">Risk left</button></div></div><div id="e-c2"></div></div></div>
    <section class="card mt"><h3>Success criteria</h3><ul id="criteria"></ul></section><div class="callout mt" id="e-honest"></div>`;
  const honest = b => {
    const v = s => atM(s, b).coverage_mean, has = s => order.includes(s), pt = x => nf(x, 1);
    const parts = [`<b>How to read this (${b * 100}% budget, ${metricLabel()}).</b>`];
    if (has("epss_ilp") && has("epss_sorted")) parts.push(`The optimizer does most of the work: the same ILP and risk model with EPSS covers ${pt(v("epss_ilp"))}% versus ${pt(v("epss_sorted"))}% when patches are sorted by EPSS.`);
    if (has("epss_ilp")) { const d = v("ml_ilp") - v("epss_ilp");
      parts.push(`Swapping EPSS for our model inside the same ILP ${Math.abs(d) < 0.5 ? "makes no material difference" : d > 0 ? `adds ${pt(d)} points` : `loses ${pt(-d)} points`} (${pt(v("ml_ilp"))}% vs ${pt(v("epss_ilp"))}%). That is the like-for-like model comparison.`); }
    parts.push(`CVSS-sorted covers ${pt(v("cvss_sorted"))}%, random ${pt(v("random"))}%. Greedy reaches ${pt(v("ml_greedy"))}% and NSGA-II ${pt(v("ml_nsga2"))}% against ILP's ${pt(v("ml_ilp"))}%.`);
    parts.push(REAL() ? "Hosts, costs and topology are simulated; all inventories draw on the same test-year CVEs, so the spread shows stability across network layouts, not across years." : "These are synthetic records: they show the pipeline works, not real-world performance.");
    return parts.join(" ");
  };
  const draw = b => {
    const winner = order.reduce((a,s)=>atM(s,b).coverage_mean > atM(a,b).coverage_mean ? s : a);
    const ml = order.filter(s => s.startsWith("ml_"));
    const extended = k => whatif.extended.find(r=>r.strategy===k).ext_pct_mean;
    const checks = [
      [planner.pr_auc > M.cvss_baseline.pr_auc && planner["recall@100"] > M.cvss_baseline["recall@100"], `${plannerName} exceeds CVSS-only on PR-AUC and recall@100.`],
      [ml.every(s=>atM(s,b).coverage_mean > atM("cvss_sorted",b).coverage_mean),"All ML strategies cover more later-exploited CVEs than CVSS-sorted at this budget."],
      ...(order.includes("epss_ilp") ? [[atM("ml_ilp",b).coverage_mean >= atM("epss_ilp",b).coverage_mean, "ML + ILP matches or beats EPSS + ILP (same optimizer, EPSS in place of our model)."]] : []),
      [at("ml_nsga2",b).gap_mean <= 5 && extended("ml_nsga2_ext") >= extended("ml_greedy"),"NSGA-II falls within 5% of ILP on linear risk and matches or exceeds Greedy on extended risk."],
      [n>=20 && order.every(s=>Number.isFinite(atM(s,b).coverage_std)), "Coverage includes a mean and standard deviation across at least 20 inventories."]
    ];
    $("#e-finding").innerHTML = finding(winner, b);
    const cv = s => order.includes(s) ? atM(s, b).coverage_mean : null;
    $("#e-figs").innerHTML = figs([
      fig({ kind: "hind", hero: true, label: `ML + ILP at a ${b * 100}% budget`, value: pc(cv("ml_ilp"), 1), num: cv("ml_ilp"), better: "up",
        vs: [cv("epss_ilp") != null && { v: cv("epss_ilp"), label: "EPSS + ILP", mode: "pts" }, { v: cv("cvss_sorted"), label: "CVSS-sorted", mode: "pts" }],
        meter: { v: cv("ml_ilp"), ticks: [{ v: cv("cvss_sorted"), label: "CVSS-sorted" }] }, sub: metricLabel(), note: "" }),
      fig({ kind: "plan", label: "NSGA-II gap to ILP", value: pc(at("ml_nsga2", b).gap_mean, 2), better: "down", sub: `Greedy ${pc(at("ml_greedy", b).gap_mean, 2)} · linear objective, mean of ${n}`, note: "" }),
      fig({ kind: "cost", label: "ILP solve time", value: nf(at("ml_ilp", b).runtime_mean, 2), unit: "s", sub: `NSGA-II ${nf(at("ml_nsga2", b).runtime_mean, 1)} s · Greedy ${nf(at("ml_greedy", b).runtime_mean, 3)} s`, note: "" }),
      fig({ kind: "count", label: "Inventories replayed", value: nf(n), sub: REAL() ? "simulated networks on real 2024 CVEs and KEV labels" : "synthetic study", note: "" })]);
    $("#e-cov-h").textContent = metric === "exposure" ? "% of exposures patched (each fix once)" : "% of later-KEV host–CVE instances covered";
    $("#e-honest").innerHTML = honest(b);
    $("#criteria").innerHTML=checks.map(([ok,label])=>`<li><b>${ok?"✓":"✗"}</b> ${label}</li>`).join("");
    const rows = k => order.map(s => { const r = at(s, b); return { label: STRAT[s].name + (k==="coverage" && s===winner ? " · highest" : ""), value: r[k + "_mean"] ?? r[k], err: r[k + "_std"], color: STRAT[s].color, hi: k === "coverage" && s===winner }; });
    coverageGroups($("#e-cov"), budgets, order, atM, b);
    BarChart($("#e-res"), { fmt: v => nf(v, 0), rows: rows("residual") });
    BarChart($("#e-gap"), { fmt: v => pc(v, 2), rows: ["ml_greedy", "ml_ilp", "ml_nsga2"].map(s => ({ label: STRAT[s].name, value: at(s, b).gap_mean, color: STRAT[s].color })) });
    BarChart($("#e-rt"), { fmt: v => nf(v, 2) + " s", rows: ["ml_greedy", "ml_ilp", "ml_nsga2"].map(s => ({ label: STRAT[s].name, value: at(s, b).runtime_mean, color: STRAT[s].color })) });
  };
  let budget = 0.2;
  if (mod.later_period) {
    const later = mod.later_period, ml = later.models.legacy_planner, rp = later.models.receipt_planner,
      ro = later.models.receipt_model_only, ep = later.models.epss;
    const ci = m => `[${m.pr_auc_ci95.map(x => nf(x, 3)).join(", ")}]`;
    v.insertAdjacentHTML("beforeend", `<section class="card mt"><h3>Later-period check with publication-time inputs</h3><p>${esc(later.protocol.later_test_start)} to ${esc(later.protocol.later_test_end)}: ${nf(later.n)} CVEs, ${nf(later.positives)} added to KEV within 365 days, scored from their initial NVD records.</p><p>The frozen 2024 planner scores PR-AUC <b>${nf(ml.pr_auc, 3)}</b> here versus EPSS <b>${nf(ep.pr_auc, 3)}</b>: it was trained on enriched records, and initial records lack fields NVD adds later (references, vendor/product, analyst CVSS).</p>${rp ? `<p>The receipt-aware model (trained on data up to 2024, after this collapse was seen) scores <b>${nf(rp.pr_auc, 3)}</b> ${ci(rp)} once stacked with EPSS, against EPSS ${nf(ep.pr_auc, 3)} (paired gap ${rp.paired_ap_gap >= 0 ? "+" : ""}${nf(rp.paired_ap_gap, 3)}, 95% interval [${rp.paired_ap_gap_ci95.map(x => nf(x, 3)).join(", ")}]${rp.paired_ap_gap_ci95[0] <= 0 && rp.paired_ap_gap_ci95[1] >= 0 ? ", which includes zero" : ""}).${ro ? ` On its own, before the EPSS stacker, it scores <b>${nf(ro.pr_auc, 3)}</b> ${ci(ro)}: almost all of the stacked score comes from EPSS.` : ""} It removes the collapse; it does not beat EPSS.</p>` : `<p>Paired gap: ${nf(ml.paired_ap_gap, 3)}; 95% CVE-bootstrap interval [${ml.paired_ap_gap_ci95.map(x=>nf(x,3)).join(", ")}].</p>`}</section>`);
  }
  if (mod.day0_value) {
    const d = mod.day0_value, t = d.before_epss.test_2024_frozen_study.no_epss_31d,
      l = d.before_epss.later_2025_receipts.no_epss_31d, vb = d.vendor_upper_bound, xm = t.models && t.models.xgboost;
    v.insertAdjacentHTML("beforeend", `<section class="card mt"><h3>Where the model can add value: before EPSS arrives</h3><p>In the 2024 test year, <b>${nf(100 * t.share_of_cves, 1)}%</b> of CVEs (${nf(t.n)}, including ${nf(t.positives)} later exploited) had no EPSS score within 31 days, so EPSS cannot rank them.${xm ? ` The model alone ranks them at PR-AUC <b>${nf(xm.pr_auc, 3)}</b> [${xm.pr_auc_ci95.map(x => nf(x, 3)).join(", ")}], against ${nf(t.positives / t.n, 3)} for chance; few positives, and the 2024 inputs include later NVD enrichment.` : ""}</p><p>In 2025 only <b>${nf(100 * l.share_of_cves, 1)}%</b> of new CVEs lacked EPSS after 31 days and ${nf(l.positives)} of them were exploited: the gap has almost closed.</p><p>Giving the publication-day model the <i>true</i> vendor raises its 2024 validation PR-AUC only from ${nf(vb.mean_pr_auc.receipt_model, 3)} to ${nf(vb.mean_pr_auc.receipt_model_true_vendor, 3)}, so recovering vendors from descriptions was not built. Report only; nothing was selected from these numbers.</p></section>`);
  }
  if (mod.uncertainty && mod.inventory_uncertainty) {
    const p = mod.uncertainty.models.planner;
    v.insertAdjacentHTML("beforeend", `<section class="card mt"><h3>Two separate sources of uncertainty</h3><p>2024 planner PR-AUC 95% interval: [${p.pr_auc_ci95.map(x=>nf(x,3)).join(", ")}]. Paired PR-AUC gap versus EPSS: [${p.paired_ap_gap_ci95.map(x=>nf(x,3)).join(", ")}]. These resample CVEs with fixed class counts.</p><p>Inventory intervals hold CVEs and the model fixed: ${mod.inventory_uncertainty.budgets.map(r=>`${nf(100*r.budget_frac,0)}% budget: ${nf(r.mean_gap_points,1)} points [${r.gap_ci95.map(x=>nf(x,1)).join(", ")}]`).join("; ")}. Neither measures uncertainty from retraining or future distribution shifts.</p></section>`);
  }
  v.insertAdjacentHTML("beforeend", `<section class="card mt"><div class="head"><div class="grow"><h3>Replay every method on the loaded inventory</h3>
    <div class="sub">The results above average ${n} simulated networks. This runs the same five methods on the inventory loaded now (${ST.meta.source === "upload" ? `uploaded: ${esc(ST.meta.name || "inventory")}` : "the simulated network"}, ${nf(ST.meta.hosts)} hosts) at budgets from 5% to 40%, and shows what each scorer ranks first. Only CVEs whose outcome is already known are scored.</div></div>
    <button class="btn" id="ev-inv-go">${ic("play", 13)} Run the replay</button></div><div id="ev-inv-out"></div></section>`);
  $("#ev-inv-go").onclick = async () => {
    const go = $("#ev-inv-go"), out = $("#ev-inv-out"), inventory_id = ST.meta.inventory_id;
    go.disabled = true; out.innerHTML = `<div class="skel" style="width:60%;margin:10px 0"></div><p class="mut small">Solving 40 plans on this inventory…</p>`;
    try {
      const [sw, ord] = await Promise.all([api("/api/sweep", { inventory_id, dt: ST.dt, deps: ST.deps ? 1 : 0 }), api("/api/orders", { inventory_id, n: 10 })]);
      if (!out.isConnected) return;
      renderProof(out, sw, ord, "ev");
      if (sw.unobservable) out.insertAdjacentHTML("afterbegin", `<p class="small mut mt">${nf(sw.unobservable)} host–CVE pairs on this inventory have no known outcome yet (CVEs still inside their 365-day window) and are left out of the coverage numbers.</p>`);
      go.innerHTML = `${ic("play", 13)} Run again`;
    } catch (e) { out.innerHTML = `<p class="callout">Could not run the replay: ${esc(e.message)}</p>`; }
    finally { go.disabled = false; }
  };
  $$("#e-b button").forEach(bt => bt.onclick = () => { $$("#e-b button").forEach(x => press(x,x === bt)); budget = +bt.dataset.b; draw(budget); });
  $$("#e-m button").forEach(bt => bt.onclick = () => { $$("#e-m button").forEach(x => press(x,x === bt)); metric = bt.dataset.m; draw(budget); drawCurves(); });
  draw(budget);
  const ser = k => order.map((s,i) => ({ dash:["2 5","7 4","","4 3","2 4","","9 4"][i], name: STRAT[s].name, color: STRAT[s].color, width: s.startsWith("ml") ? 2.8 : 1.8, pts: cmp.curves.filter(r => r.strategy === s).map(r => [r.budget_pct, typeof k === "function" ? k(r) : r[k]]) }));
  const drawCurves = () => LineChart($("#e-c1"), { series: ser(metric === "exposure" && cmp.curves.some(r => r.exposure_coverage_pct != null) ? "exposure_coverage_pct" : "coverage_pct"), xlabel: "Budget (% of total patch cost)", ylabel: "% covered", xmax: 40, ymax: 100, xfmt: v => nf(v, 0), yfmt: v => nf(v, 0) });
  drawCurves();
  const drawRisk = k => { const removed = k === "risk_reduction";
    $("#e-c2-h").textContent = removed ? "Modelled risk removed as the budget grows" : "Risk left as the budget grows";
    $("#e-c2-s").textContent = removed ? "Share of the first inventory's total modelled risk removed (risk removed ÷ (removed + left)). Higher is better." : "Residual modelled risk. The lower the curve, the better.";
    LineChart($("#e-c2"), removed ? { series: ser(r => 100 * r.risk_reduction / (r.risk_reduction + r.residual_risk)), xlabel: "Budget (% of total patch cost)", ylabel: "Risk removed (%)", xmax: 40, ymax: 100, xfmt: v => nf(v, 0), yfmt: v => nf(v, 0) }
      : { series: ser("residual_risk"), xlabel: "Budget (% of total patch cost)", ylabel: "Residual risk", xmax: 40, xfmt: v => nf(v, 0) }); };
  drawRisk("risk_reduction");
  $$("#e-c2-m button").forEach(bt => bt.onclick = () => { $$("#e-c2-m button").forEach(x => press(x, x === bt)); drawRisk(bt.dataset.k); });
};

/* ============================== 10. EXTENSIONS ============================== */
PAGES.extend.render = async (v, token) => {
  const w = await api("/api/whatif"), ex = w.extended, rb = w.robust, g = w.gamma;
  const E = s => ex.find(r => r.strategy === s);
  if (token !== _routeToken) return;
  v.innerHTML = head({ page:"extend", kick: "Step 11 · Extensions", title: "Beyond the linear problem: attack paths and noisy costs", lede: "Two extensions from the synopsis: attack-path risk (patching a gateway also protects the hosts behind it) and robustness to errors in the cost estimates.",
    explain: { what: "Left: a non-linear objective where gateway patches reduce downstream risk. Right: what happens when the planner's cost estimates are wrong by 10–40 %.", why: "Real networks are not a sum of independent hosts, and real cost estimates are noisy. Showing both turns the GA from a curiosity into a justified choice.", say: "Draw the three-tier chain on the left, then show the bars: when risk depends on combinations of patches the linear ILP plan is no longer optimal, and NSGA-II edges past it (by a modest margin — say so)." } }) +
    `<div class="grid g2"><div class="card"><h3>Attack-path risk</h3><p class="sub">An attacker reaches internal hosts through the internet-facing and DMZ hosts in front of them.</p>
    <svg viewBox="0 0 520 130" width="100%"><g font-family="var(--sans)"><a class="tier-link" href="#/network?tier=internet" aria-label="Inspect internet hosts"><rect x="10" y="40" width="130" height="50" rx="10" fill="var(--surface2)" stroke="var(--bad)"/><text x="75" y="62" text-anchor="middle" style="fill:var(--ink);font-weight:500">Internet host</text><text x="75" y="80" text-anchor="middle">gateway</text></a>
    <a class="tier-link" href="#/network?tier=dmz" aria-label="Inspect dmz hosts"><rect x="195" y="40" width="130" height="50" rx="10" fill="var(--surface2)" stroke="var(--acc2)"/><text x="260" y="62" text-anchor="middle" style="fill:var(--ink);font-weight:500">DMZ host</text><text x="260" y="80" text-anchor="middle">pivot point</text></a>
    <a class="tier-link" href="#/network?tier=internal" aria-label="Inspect internal hosts"><rect x="380" y="40" width="130" height="50" rx="10" fill="var(--surface2)" stroke="var(--acc)"/><text x="445" y="62" text-anchor="middle" style="fill:var(--ink);font-weight:500">Internal host</text><text x="445" y="80" text-anchor="middle">crown jewels</text></a>
    <path d="M142 65h50M327 65h50" stroke="var(--ink2)" stroke-width="2"/><path d="M186 59l6 6-6 6M371 59l6 6-6 6" stroke="var(--ink2)" stroke-width="2" fill="none"/></g></svg>
    <div class="formula mt" style="font-size:15px">R(x) = Σ<sub>h</sub> residual<sub>h</sub>(x) · (1 + <em>γ</em> · pf<sub>h</sub>(x))<br>pf<sub>h</sub> = unpatched share of the upstream gateway's risk · γ = <b>${g}</b></div>
    <p class="small mut" style="margin:10px 0 0">Because pf depends on <i>which gateway patches were chosen</i>, the objective multiplies decisions together. It is no longer linear, so ILP can no longer return the exact optimum.</p></div>
    <div class="card"><h3>Attack-path-aware risk removed (20 % budget)</h3><p class="sub">Mean ± std over ${ex.length ? 20 : 0} inventories, all plans scored on the <b>attack-path</b> objective.</p><div id="x-ext"></div>
    <div class="callout acc small mt">NSGA-II optimises the attack-path objective directly; Greedy and ILP only see the linear benefit. Here NSGA-II removes <b>${nf(E("ml_nsga2_ext").ext_pct_mean - E("ml_ilp").ext_pct_mean, 2)}</b> points more than ILP and <b>${nf(E("ml_nsga2_ext").ext_pct_mean - E("ml_greedy").ext_pct_mean, 2)}</b> more than Greedy. The edge is <b>modest</b> because with γ = ${g} the linear benefit is already a good proxy. A stronger coupling between hosts would widen it (Phase 3).</div></div></div>
    <div class="grid g2 mt"><div class="card"><h3>Robustness to cost-estimate noise</h3><p class="sub">The planner sees costs multiplied by log-normal noise (σ); the plan is judged against true costs and the true budget.</p><div id="x-rb"></div></div>
    <div class="card"><h3>Budget overshoot</h3><p class="sub">How far the real effort exceeds the budget because the estimates were wrong.</p><div id="x-ov"></div><div id="x-bref"></div><p class="small mut" style="margin:10px 0 0">Optimal plans sit exactly on the budget line, so any estimate error becomes an overshoot. In practice, keep a contingency margin (Phase 3: chance-constrained planning).</p></div></div>`;
  if (w.sensitivity?.length) {
    v.insertAdjacentHTML("beforeend", `<section class="card mt"><h3>Exposure and patch effort sensitivity</h3>
      <p class="sub">Exposure coverage on paired networks with the original 20% hour budget. The change columns are points against the unchanged baseline row.</p><div id="sensitivity-table"></div></section>`);
    table($("#sensitivity-table"), w.sensitivity, [
      {k:"parameter", label:"Assumption", fmt:esc}, {k:"factor", label:"Multiplier", num:1},
      {k:"ml_ilp", label:"ML + ILP", fmt:v=>pc(v,1)}, {k:"epss_ilp", label:"EPSS + ILP", fmt:v=>pc(v,1)},
      {k:"gap_points", label:"Gap (points)", fmt:v=>nf(v,1)},
      {k:"ml_change_points", label:"ML change", fmt:v=>v == null ? "–" : `${v > 0 ? "+" : v < 0 ? "−" : ""}${nf(Math.abs(v),1)}`},
      {k:"gap_change_points", label:"Gap change", fmt:v=>v == null ? "–" : `${v > 0 ? "+" : v < 0 ? "−" : ""}${nf(Math.abs(v),1)}`}
    ], {pageSize:9});
  }
  if (w.constants?.length) {
    const C = w.constants, label = { batch_rest: "Batching, 25% downtime", batch_rest_dt10: "Batching, 10% downtime", ha_share: "HA share offline", mitigation_strength: "Mitigation strength", hop: "Hop attenuation" };
    const ci = (v, h) => v == null ? "–" : `${v > 0 ? "+" : ""}${nf(v, 2)} ±${nf(h, 2)}`;
    v.insertAdjacentHTML("beforeend", `<section class="card mt"><h3>Hand-picked planner constants</h3>
      <p class="sub">One constant changed at a time on the same 20 inventories at a 20% hour budget; the first value of each is the default. HA groups and compensating controls are assigned at random (no inventory data has them). ML − EPSS gap: ML + ILP minus EPSS + ILP later-exploited exposure coverage, in points (paired mean, 95% interval); "EPSS ahead" counts inventories where EPSS + ILP covered more. NSGA-II − ILP: attack-path risk removed, in points. Overlap: share of the plan kept from the default value. Per-strategy results are in the second table.</p>
      <div class="tw" tabindex="0" role="region" aria-label="Scrollable data table"><table><thead><tr><th>Constant</th><th class="num">Value</th><th class="num">ML − EPSS gap</th><th class="num">EPSS ahead</th><th class="num">NSGA-II − ILP</th><th class="num">Overlap</th></tr></thead><tbody>${C.map((r, i) => `<tr${r.default ? ' style="font-weight:500"' : ""}><td style="white-space:nowrap">${i && C[i - 1].parameter === r.parameter ? "" : esc(label[r.parameter] || r.parameter)}</td><td class="num">${nf(r.value, 2)}</td><td class="num">${ci(r.gap_points, r.gap_points_ci95)}</td><td class="num">${r.gap_points_negative == null ? "–" : `${r.gap_points_negative} of ${r.inventories}`}</td><td class="num">${ci(r.ext_advantage, r.ext_advantage_ci95)}</td><td class="num">${pc(100 * r.overlap, 0)}</td></tr>`).join("")}</tbody></table></div>
      <p class="small mut mt">At the default 25% downtime limit the hour budget binds first, so the batching share changes no plan. With a 10% limit EPSS + ILP leads whatever the share, slightly even without batching (share 1.0).</p>
      <h4 class="mt">Per-strategy results for each value</h4>
      <div class="tw" tabindex="0" role="region" aria-label="Scrollable data table"><table><thead><tr><th>Constant</th><th class="num">Value</th><th class="num">ML + ILP covered</th><th class="num">EPSS + ILP covered</th><th class="num">NSGA-II covered</th><th class="num">Modelled risk removed</th><th class="num">Attack-path: ILP</th><th class="num">Attack-path: NSGA-II</th><th class="num">NSGA-II behind ILP</th></tr></thead><tbody>${C.map((r, i) => `<tr${r.default ? ' style="font-weight:500"' : ""}><td style="white-space:nowrap">${i && C[i - 1].parameter === r.parameter ? "" : esc(label[r.parameter] || r.parameter)}</td><td class="num">${nf(r.value, 2)}</td><td class="num">${r.ml_cov == null ? "–" : pc(r.ml_cov, 1)}</td><td class="num">${r.epss_cov == null ? "–" : pc(r.epss_cov, 1)}</td><td class="num">${r.nsga_cov == null ? "–" : pc(r.nsga_cov, 1)}</td><td class="num">${r.risk_pct == null ? "–" : pc(r.risk_pct, 1)}</td><td class="num">${r.ext_ilp_pct == null ? "–" : pc(r.ext_ilp_pct, 1)}</td><td class="num">${r.ext_nsga_pct == null ? "–" : pc(r.ext_nsga_pct, 1)}</td><td class="num">${r.ext_advantage_negative == null ? "–" : `${r.ext_advantage_negative} of ${r.inventories}`}</td></tr>`).join("")}</tbody></table></div></section>`);
  }
  BarChart($("#x-ext"), { max: 100, fmt: v => pc(v, 1), rows: [["ml_greedy", "ML + Greedy (linear)"], ["ml_ilp", "ML + ILP (linear)"], ["ml_nsga2_ext", "NSGA-II (attack-path)"]].map(([k, l]) => ({ label: l, value: E(k).ext_pct_mean, err: E(k).ext_pct_std, color: k === "ml_nsga2_ext" ? STRAT.ml_nsga2.color : STRAT[k].color, hi: k === "ml_nsga2_ext" })) });
  const ser = (k, s, c) => ({ dash:s==="Greedy"?"6 4":"", name: s, color: c, dots: 1, pts: rb.filter(r => r.strategy === (s === "Greedy" ? "ml_greedy" : "ml_ilp")).map(r => [r.sigma * 100, r[k]]) });
  LineChart($("#x-rb"), { series: [ser("coverage", "Greedy", STRAT.ml_greedy.color), ser("coverage", "ILP", STRAT.ml_ilp.color)], xlabel: "Cost-estimate noise σ (%)", ylabel: "% later-KEV covered", xmax: 40, xfmt: v => nf(v, 0), yfmt: v => nf(v, 1), ymin: 0 });
  LineChart($("#x-ov"), { series: [ser("overshoot", "Greedy", STRAT.ml_greedy.color), ser("overshoot", "ILP", STRAT.ml_ilp.color)], xlabel: "Cost-estimate noise σ (%)", ylabel: "Budget overshoot (%)", xmax: 40, xfmt: v => nf(v, 0), yfmt: v => nf(v, 1) });
  const sigmas = [...new Set(rb.map(r => r.sigma))].sort((a, b) => a - b), bref = (s, k) => rb.find(r => r.sigma === s && r.strategy === k)?.benefit_vs_ref;
  if (sigmas.some(s => bref(s, "ml_ilp") != null)) $("#x-bref").innerHTML = `<h4 class="mt">Modelled benefit kept, against the plan made with true costs</h4><div class="tw" tabindex="0" role="region" aria-label="Scrollable data table" style="max-height:none"><table><thead><tr><th class="num">Noise σ</th><th class="num">ML + Greedy</th><th class="num">ML + ILP</th></tr></thead><tbody>${sigmas.map(s => `<tr><td class="num">${nf(s * 100, 0)}%</td><td class="num">${bref(s, "ml_greedy") == null ? "–" : pc(bref(s, "ml_greedy"), 1)}</td><td class="num">${bref(s, "ml_ilp") == null ? "–" : pc(bref(s, "ml_ilp"), 1)}</td></tr>`).join("")}</tbody></table></div>`;
};

/* ============================== 11. LIMITS & ROADMAP ============================== */
PAGES.roadmap.render = async (v, token) => {
  const ph = (n, name, items) => `<div><h3>${n}: ${name}</h3><ul>${items.map(([d, t]) => `<li class="${d}">${d === "next" ? "Next: " : ""}${t}</li>`).join("")}</ul></div>`;
  v.innerHTML = head({ page:"roadmap", kick: "Step 12 · Limits & roadmap", title: "Methods & limitations", lede: REAL() ? "The model, simulator and optimizers are evaluated on <mark>real</mark> NVD, CISA KEV and EPSS records.<sup>1</sup> Hosts, patch costs and network topology are still simulated.<sup>2</sup>" : "This view serves the <mark>synthetic</mark> study.<sup>1</sup> The real NVD, CISA KEV and EPSS evaluation is served with python server.py --dataset real.<sup>2</sup>",
    explain: { what: "A three-phase view of the build, an explicit list of what is simulated, and what we do not claim.", why: "Examiners reward clear scoping and an honest account of limitations far more than inflated claims.", say: "Close with the 'what we do not claim' card, then the Phase 3 list as the plan for the remaining weeks." } }) +
    `<section class="ev" id="ev"></section><section class="ph3" aria-label="Project phases">${ph("Phase 1", "Foundations", [["done", "Data schema, labels, time-based split, censoring"], ["done", "Baseline models + calibrated Random Forest"], ["done", "Simulator, risk and cost formulas"], ["done", "Greedy, ILP and NSGA-II with constraints"]])}
    ${ph("Phase 2", "This demo", [["done", "20-inventory time-machine backtest vs Random / CVSS / EPSS"], ["done", "Attack-path extension (non-linear) and cost-noise robustness"], ["done", "Cost-ratio sensitivity, calibration, per-CVE explanations"], ["done", "Interactive offline demo with section-by-section navigation"], ["done", "Gradient-boosting model alongside DT / RF"]])}
    ${ph("Phase 3", "Real data and deployment", [["done", "Real NVD + CISA KEV + EPSS downloads, KEV-observability filter, retraining and every result re-run"], ["done", "Selected classifier + EPSS stacking and a paired EPSS + ILP baseline"], ["done", "Version-aware matching with NVD CPE ranges, scanner-findings import, measured effort and prerequisites"], ["done", "Team mode: sign-in, workspace roles, HTTPS, backups, background solver workers"], ["done", "Incremental refresh and scoring for CVEs after 2024"], ["done", "Grouped TreeSHAP explanations for forest and XGBoost planners"], ["done", "Sensitivity analysis over exposure weights and effort-hour assumptions"], ["next", "Final report and presentation"]])}</section>
    <div class="grid g3"><div class="card"><h3>Simulated in this evaluation</h3><ol style="margin:0;padding-left:18px;color:var(--ink2)">${REAL() ? "" : "<li>The CVE corpus, KEV labels and EPSS scores (real schema)</li>"}<li>The network inventory and every patch cost (unless an uploaded inventory supplies them)</li><li>The attack topology (internet → DMZ → internal)</li></ol></div>
    <aside class="footnotes"><h3>Method notes</h3><ol><li>${REAL() ? "Records come from NVD, the CISA KEV catalog and EPSS; the label uses a 365-day window after publication, and only CVEs whose window overlaps the KEV catalog are kept." : "The synthetic KEV label uses a 365-day window after publication."}</li><li>KEV records observed exploitation. A missing entry cannot establish that a CVE was never exploited.</li></ol></aside>
    <div class="card"><h3>What we do not claim</h3><ol style="margin:0;padding-left:18px;color:var(--ink2)"><li>${REAL() ? "No production results: real-data numbers come from one test year on simulated networks" : "No real-world accuracy numbers: this view serves the synthetic data"}</li><li>No new algorithm: DT, RF, isotonic calibration, ILP and NSGA-II are all existing methods; the contribution is the combination and the backtest</li><li>ILP is optimal on the basic problem; the GA's value is the Pareto front and non-linear objectives</li><li>No scanning of real networks, no automatic patching, no zero-day prediction</li></ol></div></div>`;
  const [data, model] = await Promise.all([api("/api/data"), api("/api/model")]);
  if (token === _routeToken) Scenes.timeline($("#ev"), data, model);
};
