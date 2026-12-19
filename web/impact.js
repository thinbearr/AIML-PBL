/* Model impact: what the risk model changes, read from the saved 2024 test-year and backtest results. */
PAGES.impact.render = async (v, token) => {
  const [mod, cmp, imp] = await Promise.all([api("/api/model"), api("/api/compare"), api("/api/impact")]);
  const M = mod.metrics, P = M.planner || M.random_forest, E = M.epss_baseline, C = M.cvss_baseline, B = M[P.base_model] || null;
  const ex = (s, b) => { const r = cmp.summary.find(r => r.strategy === s && Math.abs(r.budget_frac - b) < 1e-6); return r ? { ...r, coverage_mean: r.exposure_mean ?? r.coverage_mean, coverage_std: r.exposure_std ?? r.coverage_std } : null; };
  const budgets = [0.1, 0.2, 0.3], strategies = ["cvss_sorted", "epss_ilp", "ml_ilp"].filter(s => ex(s, 0.2));
  const gain = b => ex("ml_ilp", b).coverage_mean - ex("epss_ilp", b).coverage_mean;
  const found = (name, k) => imp.table?.[name]?.["top" + k] ?? imp.series[name].find(p => p[0] === k)[1];
  const K = 500, pm = found("planner", K), em = found("epss", K), cm = found("cvss", K);
  const sgn = x => (x >= 0 ? "+" : "−") + nf(Math.abs(x), 1);
  if (token !== _routeToken) return;
  v.innerHTML = head({ title: "Is our model actually better?", lede: "Same CVEs, same later outcomes, with and without our model. Every number is read from the saved evaluation, and nothing here was tuned on the test year." }) + `
    <div class="figband">${figs([
      fig({ kind: "model", hero: true, label: `Exploited CVEs found in the top ${K}`, value: nf(pm), of: `of ${imp.positives}`, better: "up",
        vs: [{ v: em, label: "EPSS alone", d: 0 }, { v: cm, label: "CVSS alone", d: 0 }], sub: `a random list of ${K} would hold about ${nf(imp.positives * K / imp.n, 1)}`, note: "" }),
      fig({ kind: "model", label: "Ranking quality (PR-AUC)", value: nf(P.pr_auc, 3), better: "up", vs: [{ v: E.pr_auc, label: "EPSS alone" }, { v: C.pr_auc, label: "CVSS alone" }],
        meter: { v: P.pr_auc, max: 1, unit: "", ticks: [{ v: E.pr_auc, label: "EPSS" }] }, note: "" }),
      fig({ kind: "hind", label: "Exposures patched at a 20% budget", value: pc(ex("ml_ilp", 0.2).coverage_mean, 1), better: "up",
        vs: [{ v: ex("cvss_sorted", 0.2).coverage_mean, label: "CVSS-sorted", mode: "pts" }, { v: ex("epss_ilp", 0.2).coverage_mean, label: "EPSS + ILP", mode: "pts" }],
        meter: { v: ex("ml_ilp", 0.2).coverage_mean, ticks: [{ v: ex("cvss_sorted", 0.2).coverage_mean, label: "CVSS-sorted" }] }, sub: `mean of ${cmp.n_inventories} simulated networks, scored on later KEV additions`, note: "" })])}</div>
    <div class="grid g2 mt" style="gap:30px">
      <section class="card"><h3>1 · Finds exploited CVEs earlier</h3><p class="sub">Work down each ranked list of the ${nf(imp.n)} CVEs published in 2024. The higher the line, the more of the ${imp.positives} CVEs that attackers really exploited were found.</p><div id="i-gain"></div>
        <p class="caption">After ${K} CVEs: our model found <b>${pm}</b>, EPSS ${em}, CVSS ${cm}. A good ranking puts the dangerous ones first, so a team that can only review a few hundred CVEs misses fewer.</p></section>
      <section class="card"><h3>2 · Higher ranking quality</h3><p class="sub">PR-AUC on the 2024 test year (higher is better). Only ${nf(100 * imp.positives / imp.n, 1)}% of CVEs are exploited, so a random ranking scores about ${nf(imp.positives / imp.n, 3)}.</p><div id="i-pr"></div>
        <p class="caption">CVSS measures severity, not likelihood of attack, so it barely beats random. EPSS and our model both predict likelihood; ours adds the CVE's own details.</p></section>
    </div>
    <div class="grid g2 mt" style="gap:30px">
      <section class="card"><h3>Our model against every other model</h3><p class="sub">Same 2024 test year, same score (PR-AUC, higher is better). We trained eight different models and kept the one that did best on earlier years, not on this one.</p><div id="i-all"></div>
        <p class="caption">The simple models (logistic regression, decision tree) barely beat guessing. Boosted trees do far better, and adding the EPSS signal on top gives the best result.</p></section>
      <section class="card"><h3>How many alerts are real?</h3><p class="sub">Precision against recall: as you catch more of the exploited CVEs (right), how many of your alerts are actually real (up)?</p><div id="i-pr-curve"></div>
        <p class="caption">A line that stays high for longer means fewer wasted alerts for the same coverage. Our model's line sits far above CVSS and roughly level with EPSS, a little higher where fewer exploited CVEs are caught.</p></section>
    </div>
    <div class="grid g2 mt" style="gap:30px">
      <section class="card"><h3>Can the probabilities be trusted?</h3><p class="sub">When the model says a CVE has a given chance of being exploited, how often does it really happen? Dots on the dashed line mean the model is honest about its own confidence.</p><div id="i-cal"></div>
        <p class="caption">The model is close to honest for low and medium risk. For the very highest scores it is a little too confident.</p></section>
      <section class="card"><h3>What the model looks at</h3><p class="sub">The clues that influence its score most. This is why it ranks differently from CVSS.</p><div id="i-fi"></div>
        <p class="caption">It weighs how much damage an attack does, how much is written about the CVE, which vendor it concerns, and words such as "unauthenticated" in the description.</p></section>
    </div>
    <section class="card mt"><h3>3 · Better ranking becomes better patching</h3><p class="sub">Share of exposures to later-exploited CVEs that each plan patches, mean over ${cmp.n_inventories} simulated networks, at three patch-hour budgets.</p><div id="i-cov"></div>
      <p class="caption">${strategies.map(s => ({ cvss_sorted: "C = CVSS-sorted (today's practice)", epss_ilp: "P = EPSS + the same optimiser (no model)", ml_ilp: "I = our model + the same optimiser" }[s])).join(" · ")}</p></section>
    <section class="card mt"><h3>Metrics side by side</h3>
      <div class="tw"><table class="tbl"><thead><tr><th>Metric (2024 test year)</th><th class="num">Our model</th><th class="num">EPSS alone</th><th class="num">CVSS alone</th></tr></thead><tbody>
      <tr><td>PR-AUC (higher is better)</td><td class="num"><b>${nf(P.pr_auc, 3)}</b></td><td class="num">${nf(E.pr_auc, 3)}</td><td class="num">${nf(C.pr_auc, 3)}</td></tr>
      <tr><td>Exploited CVEs in the top 100</td><td class="num"><b>${found("planner", 100)}</b></td><td class="num">${found("epss", 100)}</td><td class="num">${found("cvss", 100)}</td></tr>
      <tr><td>Exploited CVEs in the top 500</td><td class="num"><b>${found("planner", 500)}</b></td><td class="num">${found("epss", 500)}</td><td class="num">${found("cvss", 500)}</td></tr>
      <tr><td>Exploited CVEs in the top 1000</td><td class="num"><b>${found("planner", 1000)}</b></td><td class="num">${found("epss", 1000)}</td><td class="num">${found("cvss", 1000)}</td></tr>
      <tr><td>Exposures patched at 10% budget (same optimiser)</td><td class="num"><b>${nf(ex("ml_ilp", 0.1).coverage_mean, 1)}%</b></td><td class="num">${nf(ex("epss_ilp", 0.1).coverage_mean, 1)}%</td><td class="num">${nf(ex("cvss_sorted", 0.1).coverage_mean, 1)}% (sorted)</td></tr>
      <tr><td>Exposures patched at 20% budget (same optimiser)</td><td class="num"><b>${nf(ex("ml_ilp", 0.2).coverage_mean, 1)}%</b></td><td class="num">${nf(ex("epss_ilp", 0.2).coverage_mean, 1)}%</td><td class="num">${nf(ex("cvss_sorted", 0.2).coverage_mean, 1)}% (sorted)</td></tr>
      <tr><td>Exposures patched at 30% budget (same optimiser)</td><td class="num"><b>${nf(ex("ml_ilp", 0.3).coverage_mean, 1)}%</b></td><td class="num">${nf(ex("epss_ilp", 0.3).coverage_mean, 1)}%</td><td class="num">${nf(ex("cvss_sorted", 0.3).coverage_mean, 1)}% (sorted)</td></tr>
      </tbody></table></div>
      <p class="caption">Gain of the model over EPSS inside the same optimiser: ${sgn(gain(0.1))} points at 10%, ${sgn(gain(0.2))} at 20%, ${sgn(gain(0.3))} at 30%.</p></section>
    <section class="card mt"><h3>Why it ranks better</h3><ol class="plain">
      <li><b>It reads the CVE itself.</b> A gradient-boosted model (XGBoost) learns from the attack vector, privileges needed, weakness type, vendor, references and description wording, which CVSS ignores.</li>
      <li><b>It adds EPSS instead of copying it.</b> A small logistic stacker combines our score with the EPSS percentile, so each covers the other's blind spots.</li>
      <li><b>It prices mistakes.</b> A missed exploited CVE is treated as 50 times worse than a false alarm, and probabilities are calibrated so they can be combined into the chance that at least one CVE of a patch is exploited.</li>
      <li><b>The optimiser spends hours well.</b> Patches are chosen by risk removed per hour, with downtime and prerequisite limits, which is where most of the gain over sorting comes from.</li></ol></section>
    <div class="callout mt"><b>Reading it honestly.</b> The model helps most when patch time is tight (${sgn(gain(0.1))} and ${sgn(gain(0.2))} points over EPSS at 10% and 20%); at a 30% budget EPSS plus the optimiser is slightly ahead (${sgn(gain(0.3))}). Against CVSS, today's common practice, the gain is large at every budget. The ranking gap to EPSS is not statistically clear on a single test year, and inventories and patch costs are simulated.</div>`;
  LineChart($("#i-gain"), { height: 270, xlabel: "CVEs reviewed, highest score first", ylabel: "Exploited CVEs found", xfmt: x => nf(x), yfmt: y => nf(y), xmax: 3000, ymax: imp.positives, series: [
    { name: "Our model", color: SCORER.model, pts: imp.series.planner }, { name: "EPSS alone", color: SCORER.epss, pts: imp.series.epss },
    { name: "CVSS alone", color: SCORER.cvss, pts: imp.series.cvss }, { name: "Random", color: SCORER.random, pts: imp.random }] });
  BarChart($("#i-pr"), { max: Math.max(0.4, P.pr_auc * 1.2), fmt: x => nf(x, 3), rows: [
    { label: `Our model (${P.name || "planner"})`, value: P.pr_auc, color: SCORER.model, hi: true },
    ...(B && B !== P ? [{ label: "Base model only", value: B.pr_auc, color: SCORER.base }] : []),
    { label: "EPSS alone", value: E.pr_auc, color: SCORER.epss }, { label: "CVSS alone", value: C.pr_auc, color: SCORER.cvss }] });
  coverageGroups($("#i-cov"), budgets, strategies, ex, 0.2);
  const names = { ...(M._meta.model_names || {}), planner: "Our model (" + (P.name || "planner") + ")", epss_baseline: "EPSS alone", cvss_baseline: "CVSS alone" };
  BarChart($("#i-all"), { max: Math.max(0.4, P.pr_auc * 1.2), fmt: x => nf(x, 3), rows: Object.keys(names).filter(k => M[k] && M[k].pr_auc != null).map(k => ({ label: names[k], value: M[k].pr_auc, color: k === "planner" ? SCORER.model : k === "epss_baseline" ? SCORER.epss : k === "cvss_baseline" ? SCORER.cvss : k === P.base_model ? SCORER.base : SCORER.other, hi: k === "planner" })).sort((a, b) => b.value - a.value) });
  LineChart($("#i-pr-curve"), { height: 250, xlabel: "Share of exploited CVEs caught (recall)", ylabel: "Share of alerts that are real (precision)", xmax: 1, ymax: 1, xfmt: x => nf(x * 100) + "%", yfmt: y => nf(y * 100) + "%", series: [
    { name: "Our model", color: SCORER.model, pts: imp.pr.planner }, { name: "EPSS alone", color: SCORER.epss, pts: imp.pr.epss }, { name: "CVSS alone", color: SCORER.cvss, pts: imp.pr.cvss }] });
  const cal = mod.calibration, cmx = Math.max(...cal.map(r => Math.max(r.mean_predicted, r.observed_rate))), top = niceMax(cmx);
  LineChart($("#i-cal"), { height: 250, xlabel: "Chance the model predicted", ylabel: "How often it really happened", xmax: top, ymax: top, xfmt: x => nf(x * 100, 1) + "%", yfmt: y => nf(y * 100, 1) + "%", series: [
    { name: "Perfectly honest", color: "var(--mut)", dash: "5 4", pts: [[0, 0], [top, top]] }, { name: "Our model", color: SCORER.model, dots: 1, pts: cal.map(r => [r.mean_predicted, r.observed_rate]) }] });
  const plain = f => { const m = /^(c|i|a)_(H|L|N)$/.exec(f); if (m) return `${{ H: "High", L: "Low", N: "No" }[m[2]]} ${{ c: "confidentiality", i: "integrity", a: "availability" }[m[1]]} impact`;
    if (f === "n_refs") return "Number of references"; if (f.startsWith("tf_")) return "Word: " + f.slice(3); if (f.startsWith("cwe_")) return "Weakness type CWE-" + f.slice(4); return f.replaceAll("_", " "); };
  BarChart($("#i-fi"), { fmt: x => nf(x, 3), rows: mod.importance.slice(0, 10).map(r => ({ label: plain(r.feature), value: r.importance, color: SCORER.model })) });
};
