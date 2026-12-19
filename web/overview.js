PAGES.home.render = async (v, token) => {
  const cmp = await api("/api/compare");
  const rows = cmp.summary.filter(r => Math.abs(r.budget_frac - .2) < 1e-6);
  const coverage = key => { const r = rows.find(r => r.strategy === key); return r ? (r.exposure_mean ?? r.coverage_mean) : null; };
  const ratio = nf(coverage("ml_ilp") / coverage("cvss_sorted"), 1);
  if (token !== _routeToken) return;
  v.innerHTML = `
    <header class="opening"><div><div class="kick">01 · The problem</div>
    <h1 class="title">Which patches<br>come first?</h1>
    <p class="lede">Cost-sensitive, exploit-aware vulnerability prioritization under a limited budget of patch hours.</p>
    <a class="btn" href="#/planner">Open patch planner</a> <a class="textlink" href="#/evidence">Read the evidence</a></div>${coverMap()}</header>
    <div class="figband">${figs([
      fig({ kind: "hind", hero: true, href: "#/evidence", label: "Coverage advantage", value: ratio, unit: "×", better: "up",
        sub: `ML + ILP patches ${pc(coverage("ml_ilp"), 1)} of exposures to later-exploited CVEs; CVSS-sorted patches ${pc(coverage("cvss_sorted"), 1)}`, note: "" }),
      fig({ kind: "ref", href: "#/planner", label: "Patch budget", value: "20", unit: "%", sub: "share of the total patch effort", note: "" }),
      fig({ kind: "count", href: "#/evidence", label: "Study population", value: nf(cmp.n_inventories), sub: "simulated network inventories, each replayed with every strategy", note: "" })])}</div>
    <div class="results-layout"><section class="card overview-result"><div class="figure-label">FIG. 1 <span>/</span> BACKTEST EVIDENCE</div>
      <h2>Coverage of later-exploited CVEs</h2><div class="sub">Share of exposures patched at a fixed 20% budget · ${REAL() ? "real NVD / KEV / EPSS data" : "synthetic study"}</div><div id="h-bars"></div>
      <p class="caption">Each strategy faces the same patch-hour limit. Coverage is measured against subsequent KEV labels.</p></section>
      <aside class="marginal"><div class="figure-label">Margin note 01</div><h3>Why cost matters</h3><p>A CVE score estimates the likelihood of exploitation. A patch decision also depends on host exposure, business impact and the hours needed to apply it.</p><a class="textlink" href="#/network">Explore network risk</a></aside></div>
    <h2 class="mt2">Study design</h2><div class="flow"><a class="step" href="#/model"><b>Predict</b><span>Estimate each CVE’s exploit probability.</span></a><a class="step" href="#/network"><b>Translate</b><span>Calculate risk and patch cost for each host.</span></a><a class="step" href="#/planner"><b>Optimize</b><span>Select patches within the available hours.</span></a><a class="step" href="#/evidence"><b>Backtest</b><span>Compare plans with later exploitation.</span></a></div>`;
  bindAtlas($(".atlas", v), ST.meta.weights);
  BarChart($("#h-bars"), {max:100, fmt:x=>pc(x,1), rows:["random","cvss_sorted","epss_sorted","epss_ilp","ml_ilp"].filter(k=>coverage(k)!=null).map(k=>({label:STRAT[k].name,value:coverage(k),color:STRAT[k].color,hi:k==="ml_ilp"}))});
};
