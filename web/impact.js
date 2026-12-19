/* Model impact: saved test-year and backtest results. */
PAGES.impact.render = async (v, token) => {
  const [mod, cmp, imp] = await Promise.all([api("/api/model"), api("/api/compare"), REAL()?api("/api/impact"):null]);
  const M = mod.metrics, P = M.planner || M.random_forest, E = M.epss_baseline, C = M.cvss_baseline, B = M[P.base_model] || null;
  const ex = (s, b) => { const r = cmp.summary.find(r => r.strategy === s && Math.abs(r.budget_frac - b) < 1e-6); return r ? { ...r, coverage_mean: r.exposure_mean ?? r.coverage_mean, coverage_std: r.exposure_std ?? r.coverage_std } : null; };
  const budgets = [0.1, 0.2, 0.3], strategies = ["cvss_sorted", "epss_ilp", "ml_ilp"].filter(s => ex(s, 0.2));
  const gain = b => ex("ml_ilp", b).coverage_mean - ex("epss_ilp", b).coverage_mean;
  if(token!==_routeToken)return;
  if(!imp){
    const count=M._meta.test_positives;
    v.innerHTML=head({page:"impact",title:"Model impact on the synthetic study",lede:"Compare the selected model, EPSS and CVSS using the synthetic test-year scores and simulated patch plans."})+
      `<div class="figband">${figs([
        fig({kind:"model",label:"Planner PR-AUC",value:nf(P.pr_auc,3),vs:[{v:E.pr_auc,label:"EPSS alone"}],better:"up",note:""}),
        fig({kind:"count",label:"Positive test labels",value:nf(count),sub:`of ${nf(M._meta.n_test)} synthetic CVEs`,note:""}),
        fig({kind:"hind",label:"Exposures patched at 20%",value:pc(ex("ml_ilp",.2).coverage_mean),vs:[{v:ex("epss_ilp",.2).coverage_mean,label:"EPSS + ILP",mode:"pts"}],better:"up",note:""})
      ])}</div><div class="grid g2"><section class="card"><h3>Test ranking quality</h3><div id="i-pr"></div></section><section class="card"><h3>Positive labels in the first 100 predictions</h3><div id="i-top"></div></section></div>
      <section class="card mt"><h3>Coverage under each budget</h3><p class="sub">Mean over ${nf(cmp.n_inventories)} simulated inventories.</p><div id="i-cov"></div></section>
      <section class="card mt"><h3>Calibration</h3><div id="i-cal"></div></section>
      <section class="card mt"><h3>Discovery and precision–recall curves</h3><p>The synthetic study has saved aggregate metrics. Its per-CVE test prediction export is unavailable, so the complete curves cannot be displayed.</p><a class="btn ghost" href="#/cves">Explore individual CVEs</a></section>`;
    const scorers=[["Planner",P,SCORER.model],["EPSS alone",E,SCORER.epss],["CVSS alone",C,SCORER.cvss]];
    BarChart($("#i-pr"),{fmt:v=>nf(v,3),rows:scorers.map(([label,score,color])=>({label,value:score.pr_auc,color}))});
    BarChart($("#i-top"),{max:count,fmt:v=>nf(v),rows:scorers.map(([label,score,color])=>({label,value:Math.round(score["recall@100"]*count),color}))});
    coverageGroups($("#i-cov"),budgets,strategies,ex,.2);
    const top=niceMax(Math.max(...mod.calibration.map(row=>Math.max(row.mean_predicted,row.observed_rate))));
    LineChart($("#i-cal"),{height:260,xlabel:"Mean predicted probability",ylabel:"Observed rate",xmax:top,ymax:top,series:[{name:"Perfect calibration",color:"var(--mut)",dash:"5 4",pts:[[0,0],[top,top]]},{name:"Planner",color:SCORER.model,dots:true,pts:mod.calibration.map(row=>[row.mean_predicted,row.observed_rate])}]});
    return;
  }
  const found = (name, k) => imp.table?.[name]?.["top" + k] ?? imp.series[name].find(p => p[0] === k)[1];
  const study=REAL()?"2024 test year":"synthetic test year";
  const winner=Object.entries(M._meta.model_names||{}).filter(([key])=>M[key]?.pr_auc!=null).length;
  const K = 500, pm = found("planner", K), em = found("epss", K), cm = found("cvss", K);
  const sgn = x => (x >= 0 ? "+" : "−") + nf(Math.abs(x), 1);
  if (token !== _routeToken) return;
  v.innerHTML = head({ page:"impact", title: "Is our model actually better?", lede: "Same CVEs, same later outcomes, with and without our model. Every number is read from the saved evaluation, and nothing here was tuned on the test year." }) + `
    <div class="figband">${figs([
      fig({ kind: "model", hero: true, label: `Exploited CVEs found in the top ${K}`, value: nf(pm), of: `of ${imp.positives}`, better: "up",
        vs: [{ v: em, label: "EPSS alone", d: 0 }, { v: cm, label: "CVSS alone", d: 0 }], sub: `a random list of ${K} would hold about ${nf(imp.positives * K / imp.n, 1)}`, note: "" }),
      fig({ kind: "model", label: "Ranking quality (PR-AUC)", value: nf(P.pr_auc, 3), better: "up", vs: [{ v: E.pr_auc, label: "EPSS alone" }, { v: C.pr_auc, label: "CVSS alone" }],
        meter: { v: P.pr_auc, max: 1, unit: "", ticks: [{ v: E.pr_auc, label: "EPSS" }] }, note: "" }),
      fig({ kind: "hind", label: "Exposures patched at a 20% budget", value: pc(ex("ml_ilp", 0.2).coverage_mean, 1), better: "up",
        vs: [{ v: ex("cvss_sorted", 0.2).coverage_mean, label: "CVSS-sorted", mode: "pts" }, { v: ex("epss_ilp", 0.2).coverage_mean, label: "EPSS + ILP", mode: "pts" }],
        meter: { v: ex("ml_ilp", 0.2).coverage_mean, ticks: [{ v: ex("cvss_sorted", 0.2).coverage_mean, label: "CVSS-sorted" }] }, sub: `mean of ${cmp.n_inventories} simulated networks, scored on later KEV additions`, note: "" })])}</div>
    <div class="grid g2 mt" style="gap:30px">
      <section class="card"><h3>Exploited CVEs found by rank</h3><p class="sub">Work down each ranked list of the ${nf(imp.n)} CVEs in the ${study}. The higher the line, the more of the ${imp.positives} positive labels the ranking retrieves.</p><div id="i-gain"></div>
        <p class="caption">After ${K} CVEs: our model found <b>${pm}</b>, EPSS ${em}, CVSS ${cm}. A good ranking puts the dangerous ones first, so a team that can only review a few hundred CVEs misses fewer.</p></section>
      <section class="card"><h3>Ranking quality</h3><p class="sub">PR-AUC on the ${study} (higher is better). Only ${nf(100 * imp.positives / imp.n, 1)}% of CVEs are exploited, so a random ranking scores about ${nf(imp.positives / imp.n, 3)}.</p><div id="i-pr"></div>
        <p class="caption">CVSS measures severity, not likelihood of attack, so it barely beats random. EPSS and our model both predict likelihood; ours adds the CVE's own details.</p></section>
    </div>
    <div class="grid g2 mt" style="gap:30px">
      <section class="card"><h3>Our model against every other model</h3><p class="sub">Same ${study}, same PR-AUC. The model-selection rule chose among candidates on earlier validation years. ${winner} fitted candidate models are shown alongside the planner and public baselines.</p><div id="i-all"></div>
        <p class="caption">The chart shows every available candidate’s held-out PR-AUC. The selected planner follows the validation results.</p></section>
      <section class="card"><h3>How many alerts are real?</h3><p class="sub">Precision against recall: as you catch more of the exploited CVEs (right), how many of your alerts are actually real (up)?</p><div id="i-pr-curve"></div>
        <p class="caption">A line that stays high for longer means fewer wasted alerts for the same coverage. The curves show the trade-off at each threshold for all three scorers.</p></section>
    </div>
    <div class="grid g2 mt" style="gap:30px">
      <section class="card"><h3>Can the probabilities be trusted?</h3><p class="sub">When the model says a CVE has a given chance of being exploited, how often does it really happen? Dots on the dashed line indicate agreement between predicted and observed probabilities.</p><div id="i-cal"></div>
        <p class="caption">The distance from the diagonal shows the calibration error in each probability bin.</p></section>
      <section class="card"><h3>What the model looks at</h3><p class="sub">The clues that influence its score most. This is why it ranks differently from CVSS.</p><div id="i-fi"></div>
        <p class="caption">It weighs how much damage an attack does, how much is written about the CVE, which vendor it concerns, and words such as "unauthenticated" in the description.</p></section>
    </div>
    <section class="card mt"><h3>Ranking and patch selection</h3><p class="sub">Share of exposures to later-exploited CVEs that each plan patches, mean over ${cmp.n_inventories} simulated networks, at three patch-hour budgets.</p><div id="i-cov"></div>
      <p class="caption">${strategies.map(s => ({ cvss_sorted: "C = CVSS-sorted (today's practice)", epss_ilp: "P = EPSS + the same optimiser (no model)", ml_ilp: "I = our model + the same optimiser" }[s])).join(" · ")}</p></section>
    <section class="card mt"><h3>Metrics side by side</h3>
      <div class="tw" tabindex="0" role="region" aria-label="Scrollable data table"><table class="tbl"><thead><tr><th>Metric (${study})</th><th class="num">Our model</th><th class="num">EPSS alone</th><th class="num">CVSS alone</th></tr></thead><tbody>
      <tr><td>PR-AUC (higher is better)</td><td class="num"><b>${nf(P.pr_auc, 3)}</b></td><td class="num">${nf(E.pr_auc, 3)}</td><td class="num">${nf(C.pr_auc, 3)}</td></tr>
      <tr><td>Exploited CVEs in the top 100</td><td class="num"><b>${found("planner", 100)}</b></td><td class="num">${found("epss", 100)}</td><td class="num">${found("cvss", 100)}</td></tr>
      <tr><td>Exploited CVEs in the top 500</td><td class="num"><b>${found("planner", 500)}</b></td><td class="num">${found("epss", 500)}</td><td class="num">${found("cvss", 500)}</td></tr>
      <tr><td>Exploited CVEs in the top 1000</td><td class="num"><b>${found("planner", 1000)}</b></td><td class="num">${found("epss", 1000)}</td><td class="num">${found("cvss", 1000)}</td></tr>
      <tr><td>Exposures patched at 10% budget (same optimiser)</td><td class="num"><b>${nf(ex("ml_ilp", 0.1).coverage_mean, 1)}%</b></td><td class="num">${nf(ex("epss_ilp", 0.1).coverage_mean, 1)}%</td><td class="num">${nf(ex("cvss_sorted", 0.1).coverage_mean, 1)}% (sorted)</td></tr>
      <tr><td>Exposures patched at 20% budget (same optimiser)</td><td class="num"><b>${nf(ex("ml_ilp", 0.2).coverage_mean, 1)}%</b></td><td class="num">${nf(ex("epss_ilp", 0.2).coverage_mean, 1)}%</td><td class="num">${nf(ex("cvss_sorted", 0.2).coverage_mean, 1)}% (sorted)</td></tr>
      <tr><td>Exposures patched at 30% budget (same optimiser)</td><td class="num"><b>${nf(ex("ml_ilp", 0.3).coverage_mean, 1)}%</b></td><td class="num">${nf(ex("epss_ilp", 0.3).coverage_mean, 1)}%</td><td class="num">${nf(ex("cvss_sorted", 0.3).coverage_mean, 1)}% (sorted)</td></tr>
      </tbody></table></div>
      <p class="caption">Gain of the model over EPSS inside the same optimiser: ${sgn(gain(0.1))} points at 10%, ${sgn(gain(0.2))} at 20%, ${sgn(gain(0.3))} at 30%.</p></section>
    <section class="card mt"><h3>How the planner combines scoring and optimization</h3><ol class="plain">
      <li><b>It reads the CVE itself.</b> ${esc(P.name||"The selected classifier")} uses vulnerability features to estimate exploitation probability.</li>
      ${P.stacked_with_epss?'<li><b>EPSS stacking.</b> A logistic stacker combines the model score with the EPSS percentile at decision time.</li>':'<li><b>EPSS baseline.</b> The synthetic study keeps EPSS as a separate comparison.</li>'}
      <li><b>It prices mistakes.</b> A missed exploited CVE is treated as ${nf(ST.meta.cost_ratio)} times worse than a false alarm, and probabilities are calibrated so they can be combined into the chance that at least one CVE of a patch is exploited.</li>
      <li><b>The optimiser spends hours well.</b> Patches are chosen by risk removed per hour, with downtime and prerequisite limits, which is where most of the gain over sorting comes from.</li></ol></section>
    <div class="callout mt"><b>Paired comparison.</b> At 10%, 20% and 30% budgets, the coverage differences for ML + ILP against EPSS + ILP are ${sgn(gain(0.1))}, ${sgn(gain(0.2))} and ${sgn(gain(0.3))} percentage points. ${REAL()?"The ranking gap to EPSS is uncertain on one held-out test year. Inventories and patch costs are simulated.":"The synthetic study measures performance on generated records and simulated inventories."}</div>`;
  LineChart($("#i-gain"), { height: 270, xlabel: "CVEs reviewed, highest score first", ylabel: "Exploited CVEs found", xfmt: x => nf(x), yfmt: y => nf(y), xmax: 3000, ymax: imp.positives, series: [
    { name: "Our model", color: SCORER.model, pts: imp.series.planner }, { name: "EPSS alone", color: SCORER.epss, pts: imp.series.epss },
    { name: "CVSS alone", color: SCORER.cvss, pts: imp.series.cvss }, { name: "Random", color: SCORER.random, pts: imp.random }] });
  BarChart($("#i-pr"), { max: Math.max(0.4, P.pr_auc * 1.2), fmt: x => nf(x, 3), rows: [
    { label: `Our model (${P.name || "planner"})`, value: P.pr_auc, color: SCORER.model, hi: true },
    ...(B && B !== P ? [{ label: "Base model only", value: B.pr_auc, color: SCORER.base }] : []),
    { label: "EPSS alone", value: E.pr_auc, color: SCORER.epss }, { label: "CVSS alone", value: C.pr_auc, color: SCORER.cvss }] });
  coverageGroups($("#i-cov"), budgets, strategies, ex, 0.2);
  const names = { ...(M._meta.model_names || {}), planner: "Our model (" + (P.name || "planner") + ")", epss_baseline: "EPSS alone", cvss_baseline: "CVSS alone" };
  BarChart($("#i-all"), { max: Math.max(...Object.keys(names).map(k=>M[k]?.pr_auc||0))*1.08, fmt: x => nf(x, 3), rows: Object.keys(names).filter(k => M[k] && M[k].pr_auc != null).map(k => ({ label: names[k], value: M[k].pr_auc, color: k === "planner" ? SCORER.model : k === "epss_baseline" ? SCORER.epss : k === "cvss_baseline" ? SCORER.cvss : k === P.base_model ? SCORER.base : SCORER.other, hi: k === "planner" })).sort((a, b) => b.value - a.value) });
  LineChart($("#i-pr-curve"), { height: 250, xlabel: "Share of exploited CVEs caught (recall)", ylabel: "Share of alerts that are real (precision)", xmax: 1, ymax: 1, xfmt: x => nf(x * 100) + "%", yfmt: y => nf(y * 100) + "%", series: [
    { name: "Our model", color: SCORER.model, pts: imp.pr.planner }, { name: "EPSS alone", color: SCORER.epss, pts: imp.pr.epss }, { name: "CVSS alone", color: SCORER.cvss, pts: imp.pr.cvss }] });
  const cal = mod.calibration, cmx = Math.max(...cal.map(r => Math.max(r.mean_predicted, r.observed_rate))), top = niceMax(cmx);
  LineChart($("#i-cal"), { height: 250, xlabel: "Chance the model predicted", ylabel: "How often it really happened", xmax: top, ymax: top, xfmt: x => nf(x * 100, 1) + "%", yfmt: y => nf(y * 100, 1) + "%", series: [
    { name: "Perfect calibration", color: "var(--mut)", dash: "5 4", pts: [[0, 0], [top, top]] }, { name: "Our model", color: SCORER.model, dots: 1, pts: cal.map(r => [r.mean_predicted, r.observed_rate]) }] });
  const plain = f => { const m = /^(c|i|a)_(H|L|N)$/.exec(f); if (m) return `${{ H: "High", L: "Low", N: "No" }[m[2]]} ${{ c: "confidentiality", i: "integrity", a: "availability" }[m[1]]} impact`;
    if (f === "n_refs") return "Number of references"; if (f.startsWith("tf_")) return "Word: " + f.slice(3); if (f.startsWith("cwe_")) return "Weakness type CWE-" + f.slice(4); return f.replaceAll("_", " "); };
  BarChart($("#i-fi"), { fmt: x => nf(x, 3), rows: mod.importance.slice(0, 10).map(r => ({ label: plain(r.feature), value: r.importance, color: SCORER.model })) });
};
