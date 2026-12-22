/* Story pages 1-5. (pages2.js holds 6-11.) */
const NAV = [
  { id: "intro", n: 1, nav: "Overview", part: "about" },
  { id: "model", n: 2, nav: "Risk model", part: "about" },
  { id: "network", n: 3, nav: "Network & risk", short: "Network", part: "about" },
  { id: "pareto", n: 4, nav: "Optimizer lab", short: "Optimizers", part: "about" },
  { id: "roadmap", n: 5, nav: "Limits & roadmap", short: "Limits", part: "about" },
  { id: "tool", n: 0, nav: "Use the tool", short: "Planner tool", part: "tool", virtual: true },
  { id: "upload", n: 1, nav: "Upload inventory", part: "tool" },
  { id: "planner", n: 2, nav: "Results & ranking", part: "tool" },
  { id: "impact", n: 3, nav: "Model impact", part: "tool" },
  { id: "proof", n: 4, nav: "Prove it (older year)", part: "tool" },
  { id: "evidence", n: 5, nav: "Backtest evidence", part: "tool" },
  { id: "pipeline", n: "A1", nav: "How it works", hidden: true, part: "about" },
  { id: "data", n: "A2", nav: "Data & labels", hidden: true, part: "about" },
  { id: "cves", n: "A3", nav: "Explain a CVE", hidden: true, part: "about" },
  { id: "extend", n: "A4", nav: "Extensions", hidden: true, part: "about" },
  { id: "replay", n: "A5", nav: "Strategy replay", hidden: true, part: "tool" },
  { id: "status", n: "A6", nav: "System status", hidden: true, part: "tool" },
];
const PAGES = {};
NAV.forEach(p => PAGES[p.id] = p);
const fmtP = v => (v == null ? "–" : nf(v, 3));

/* ============================== 2. HOW IT WORKS ============================== */
const STAGES = () => [
  REAL() ? { id: "data", t: "1 · Data", f: "src/ingest_real.py · build_real.py", out: "data/raw/cves_real.parquet", st: "done",
    what: "Downloads NVD (CVSS v3, CWE, CPE products and version ranges, descriptions), the CISA KEV catalog and EPSS history, and joins them into one CVE table.",
    bullets: ["Label = 1 if added to CISA KEV within 365 days of publication.", "Only CVEs whose 365-day window overlaps the KEV catalog (launched 2021-11-03) and that are 12+ months old at the KEV download are kept.", "EPSS is taken from the first snapshot at most 31 days after publication, i.e. what was known at decision time."] }
  : { id: "data", t: "1 · Data", f: "src/data_synth.py", out: "data/raw/cves_synthetic.parquet", st: "synthetic",
    what: "Builds the CVE table: CVSS v3 vector, CWE, vendor/product, description, reference count, publish date, KEV date and an EPSS value.",
    bullets: ["Label = 1 if added to CISA KEV within 365 days of publication.", "Censoring: only CVEs published ≥ 12 months before the download date are kept.", "A synthetic generator with the real schema; the real study is served with  python server.py --dataset real."] },
  { id: "model", t: "2 · Risk model", f: "src/model.py", out: "data/processed/scored_cves.parquet", st: "done",
    what: REAL() ? "Compares classifiers with and without CySecBERT by rolling validation. The selected classifier is combined with EPSS by a logistic stacker fitted on the validation year."
      : "Trains Logistic Regression, Decision Tree, Random Forest and Gradient Boosting on features known at publication time, then calibrates the probabilities.",
    bullets: ["class_weight balanced for the rare exploited class; threshold chosen to minimise 50·FN + 1·FP.",
      REAL() ? "Stacker (3 parameters) fitted on the validation year → the planner's p_exploit; training-year CVEs get out-of-fold scores." : "Isotonic regression fitted on the validation period → p_exploit behaves like a probability.",
      "Metrics: PR-AUC, recall@100, Brier score, expected cost. Accuracy is not used, because exploited CVEs are so rare."] },
  { id: "sim", t: "3 · Simulator", f: "src/simulate.py", out: "patches.csv · hosts.csv", st: "done",
    what: "Generates 200–500 hosts, each with exposure (internet / DMZ / internal), criticality 1–5 and real products. A patch = update product P on host H.",
    bullets: ["patch benefit = criticality × exposure weight × P(at least one of its CVEs is exploited), each CVE weighted by impact.", "cost = base effort hours (by software type) + downtime penalty × criticality.", "App patches may require the host's OS patch first (dependency)."] },
  { id: "opt", t: "4 · Optimizers", f: "src/optimize.py", out: "selected patch sets · Pareto front", st: "done",
    what: "Random, CVSS-sorted, EPSS-sorted, EPSS + ILP, ML + Greedy, ML + ILP (exact), ML + NSGA-II (genetic, two objectives).",
    bullets: ["Constraints: budget, downtime window, dependencies.", "NSGA-II returns the whole cost-vs-risk Pareto front in one run.", "Extension: attack-path risk makes the objective non-linear. ILP no longer applies, but NSGA-II still does."] },
  { id: "eval", t: "5 · Backtest", f: "src/evaluate.py", out: "results/*.csv", st: "done",
    what: "Runs every strategy at 10 / 20 / 30 % of total patch cost on 20 random inventories and scores them on CVEs exploited afterwards.",
    bullets: ["Primary metrics: % of exposures to later-KEV CVEs patched, and % of host–CVE instances. Also residual risk, optimality gap vs ILP, runtime.", "Results are reported as mean ± standard deviation.", "Extra runs: attack-path objective and cost-estimate noise."] },
  { id: "dash", t: "6 · This demo", f: "server.py + web/", out: "http://localhost:8000", st: "done",
    what: "Offline web app that reads the precomputed files and calls the optimizers live, so the whole chain can be shown and explained.",
    bullets: ["Runs on a laptop with no internet and no GPU.", "Every number you see comes from the pipeline files. Nothing is hard-coded.", "Uploads accept inventories with versions or scanner findings; team mode adds sign-in and shared workspaces."] },
];
PAGES.pipeline.render = v => {
  v.innerHTML = head({ page:"pipeline", kick: "Step 2 · How it works", title: "Six scripts, one pipeline", lede: "Each stage reads the file the previous stage wrote, so every piece can be tested and explained on its own.",
    explain: { what: "The architecture of the whole project as a left-to-right flow. Click any stage to see its inputs, outputs and design decisions.", why: "A modular chain let us swap the synthetic data for real NVD/KEV/EPSS data, or ILP for NSGA-II, without touching anything else.", say: "Walk left to right. Stress that the model output (p_exploit) is the only thing the network stage needs — that is the interface between ML and optimization." } }) +
    `<div class="card"><svg viewBox="0 0 1120 190" width="100%" id="arch"></svg><p class="caption">Each stage passes its output to the next. Select a stage to inspect its inputs and decisions.</p></div><div class="card mt" id="stage-detail"></div>
    <div class="grid g2 mt"><div class="card"><h3>Data-integrity rules</h3><p class="sub">These rules keep information from the future out of the evaluation.</p>
      <div class="chips" style="gap:8px"><span class="tag acc">Censoring</span><span class="small">only CVEs older than 12 months at download</span></div>
      <div class="chips mt" style="gap:8px"><span class="tag acc">No leakage</span><span class="small">features use publication-date info only</span></div>
      <div class="chips mt" style="gap:8px"><span class="tag acc">EPSS fairness</span><span class="small">${REAL() ? "EPSS only as known ≤ 31 days after publication; the stacker is fitted on the validation year, never the test year" : "baseline uses EPSS as of the cutoff, never as a feature"}</span></div>
      <div class="chips mt" style="gap:8px"><span class="tag acc">Time split</span><span class="small">train → validation → test by date, never random</span></div></div>
    <div class="card"><h3>Reproducibility</h3><p class="sub">Everything driven by <span class="mono">config.yaml</span>.</p><ul style="margin:0;padding-left:18px;color:var(--ink2)"><li>Fixed random seeds, one-command run: <span class="mono">python run_pipeline.py</span></li><li>All assumptions (exposure weights, effort hours, cost ratio) in one file</li><li>Runs offline on a standard laptop</li></ul></div></div>`;
  const svg = $("#arch"), STAGE_LIST = STAGES();
  let selected = "model";
  function layoutStages() {
    trackChartWidth(svg, layoutStages);
    const bw = 164, gap = 24, columns = svg.clientWidth < 540 ? 2 : svg.clientWidth < 900 ? 3 : 6;
    svg.replaceChildren();
    svg.setAttribute("viewBox", `0 0 ${columns*(bw+gap)-12} ${Math.ceil(STAGE_LIST.length/columns)*176}`);
    STAGE_LIST.forEach((s, i) => {
      const x = 6 + i % columns * (bw + gap), row = S("g",{transform:`translate(0 ${Math.floor(i/columns)*176})`},svg);
      const g = S("g", { class: "stage", "data-id": s.id,role:"button",tabindex:0 }, row);
      S("rect", { x, y: 18, width: bw, height: 120, rx: 10, fill: "var(--surface2)", stroke: "var(--line2)", "stroke-width": 1.2 }, g);
      S("text", { x: x + 14, y: 44, style: "fill:var(--acc);font:400 12px var(--mono)" }, g).textContent = "Stage " + s.t.split(" · ")[0];
      S("text", { x: x + 14, y: 68, style: "fill:var(--ink);font:500 15px var(--sans)" }, g).textContent = s.t.split(" · ")[1];
      S("text", { x: x + 14, y: 90, style: "fill:var(--mut);font:500 10.5px var(--mono)" }, g).textContent = s.f.length > 22 ? s.f.slice(0, 21) + "…" : s.f;
      S("text", { x: x + 14, y: 112, style: "fill:var(--ink2);font:11px var(--sans)" }, g).textContent = s.out.length > 26 ? s.out.slice(0, 25) + "…" : s.out;
      if ((i + 1) % columns !== 0) { S("path", { d: `M${x + bw + 3} 78 h${gap - 8}`, stroke: "var(--acc)", "stroke-width": 2, fill: "none" }, row); S("path", { d: `M${x + bw + gap - 8} 72 l6 6 -6 6`, stroke: "var(--acc)", "stroke-width": 2, fill: "none" }, row); }
      S("text", { x: x + bw / 2, y: 164, "text-anchor": "middle", style: `font:400 12px var(--sans);fill:${s.st === "synthetic" ? "var(--acc2)" : "var(--good)"}` }, row).textContent = s.st === "synthetic" ? "Synthetic in prototype" : "Implemented";
      g.onkeydown=e=>{if(e.key==="Enter" || e.key===" "){e.preventDefault();showStage(s.id);}};
      g.addEventListener("click", () => showStage(s.id));
    });
    showStage(selected);
  }
  function showStage(id) {
    selected = id;
    const s = STAGE_LIST.find(x => x.id === id);
    $$(".stage").forEach(e => e.classList.toggle("on", e.dataset.id === id));
    $("#stage-detail").innerHTML = `<div class="head"><div class="grow"><h2>${esc(s.t)}</h2><div class="sub mono">${esc(s.f)} → ${esc(s.out)}</div></div><span class="tag ${s.st === "synthetic" ? "amb" : "good"}">${s.st === "synthetic" ? "synthetic data" : "implemented"}</span></div><p style="color:var(--ink2);margin-top:0">${esc(s.what)}</p><ul style="color:var(--ink2);margin:0;padding-left:18px">${s.bullets.map(b => `<li>${esc(b)}</li>`).join("")}</ul>`;
  }
  layoutStages();
  traceCve(svg.closest(".card"), svg);
  const strip = document.createElement("section"); strip.className = "strip-sec"; v.append(strip); Ambient.strip(strip);
};

/* ============================== 3. DATA & LABELS ============================== */
PAGES.data.render = async (v, token) => {
  const d = await api("/api/data");
  const cols = { train: "var(--ink)", val: "var(--mut)", test: "var(--ink2)" };
  if (token !== _routeToken) return;
  v.innerHTML = head({ page:"data", kick: "Step 3 · Data & labels", title: "What the model learns from, and what it must never see", lede: REAL() ? "The historical study uses NVD records that may include later enrichment. The outcome is whether CISA added a CVE to KEV within a year. Live scoring uses a separate receipt-aware model." : "The generated records use the study schema and a synthetic exploitation label.",
    explain: { what: "The CVE corpus, how it is split by date into train / validation / test, and how rare the positive (exploited) class is.", why: "KEV positives are rare, so high accuracy alone tells us little. A random split would mix future observations into training. Time-based splitting mimics real deployment.", say: "Point at the timeline: the test period starts after both training and validation end. Then show that CVSS bands barely separate exploited from non-exploited CVEs." } }) +
    `${figs([
      fig({ kind: "count", label: "CVEs in corpus", value: nf(d.total), sub: `after 12-month censoring${d.download_date ? ` · labels as of ${esc(d.download_date)}` : ""}` }),
      fig({ kind: "count", label: "Exploited (label = 1)", value: nf(d.positives), of: `of ${nf(d.total)}`, sub: "added to CISA KEV within 365 days" }),
      fig({ kind: "count", label: "Positive rate", value: pc(d.rate, 2), sub: `about <b>1 in ${nf(100 / d.rate)}</b> CVEs, so accuracy alone says little` }),
      fig({ kind: "ref", label: "Label window", value: d.label_window + " d", sub: "publication date → KEV date" })])}
    <div class="card mt"><div class="head"><div class="grow"><h3>Time-based split</h3><div class="sub">Older CVEs train the model, a later period tunes it and calibrates probabilities, the latest period is the held-out test.</div></div></div>
    <div class="timeline">${d.splits.map(s => `<div style="flex:${s.n};background:${cols[s.split]}">${({ train: "Train", val: "Validation", test: "Test" })[s.split] || esc(s.split)} · ${nf(s.n)}</div>`).join("")}</div>
    <div style="display:flex;margin-top:8px">${d.splits.map(s => `<div style="flex:${s.n};font-size:12px;color:var(--mut)">${s.range} · <b style="color:var(--ink2)">${s.pos}</b> exploited</div>`).join("")}</div><p class="caption">Split widths reflect the number of CVEs in each publication period.</p></div>
    <div class="grid g2 mt"><div class="card"><h3>Exploit rate by CVSS band</h3><p class="sub">If CVSS were a good guide, the high bands would stand far above the rest.</p><div id="d-cvss"></div></div>
    <div class="card"><h3>Exploited CVEs by publication year</h3><p class="sub">Positives per year (older CVEs have had more time to be added to KEV, so follow-up time is limited to one year).</p><div id="d-year"></div></div></div>
    <div class="grid g21 mt"><div class="card"><h3>Highest-scored CVEs in the test period</h3><p class="sub">A glimpse of the table the model produces (<span class="mono">scored_cves.parquet</span>). Label column is hindsight.</p><div id="d-sample"></div></div>
    <div class="card"><h3>Features used</h3><p class="sub">All available on the publication date.</p><ul style="margin:0 0 14px;padding-left:18px;color:var(--ink2)">${d.features.map(f => `<li>${esc(f)}</li>`).join("")}</ul><h3>Never used as a feature</h3><p class="small" style="color:var(--ink2);margin:0">${REAL() ? "KEV status (it is the label), and any EPSS score published more than 31 days after the CVE. The stacker combines the selected classifier with the decision-time EPSS percentile." : "EPSS (competing baseline) and KEV status (it is the label)."}</p></div></div>
    ${sourcesCard(d.dataset)}`;
  ColChart($("#d-cvss"), { cols: d.by_cvss.map((r, i) => ({ label: r.cvss, value: r.rate, color: ["var(--mut)", "var(--mut)", "var(--acc2)", "var(--bad)"][i], note: `${nf(r.n)} CVEs (${nf(r.share, 1)}%) · ${r.pos} exploited` })), vfmt: v => nf(v, 1) + "%", yfmt: v => nf(v, 1) + "%" });
  ColChart($("#d-year"), { cols: d.by_year.map(r => ({ label: r.year, value: r.pos, color: "var(--bad)", note: `${r.n} CVEs · ${nf(r.rate, 2)}% exploited` })), vfmt: v => nf(v, 0), yfmt: v => nf(v, 0) });
  table($("#d-sample"), d.sample, [{ k: "cve_id", label: "CVE" }, { k: "product", label: "Product" }, { k: "cvss", label: "CVSS", num: 1 }, { k: "epss", label: "EPSS", num: 1 }, { k: "p_exploit", label: "p_exploit", num: 1, fmt: v => `<b style="color:var(--acc)">${nf(v, 3)}</b>` },
    { k: "label", label: "Exploited later?", fmt: v => ST.hindsight ? (v ? '<span class="tag bad">yes</span>' : '<span class="tag">no</span>') : '<span class="mut">hidden</span>' }], { pageSize: 8, sortKey: "p_exploit", onRow: r => { location.hash = "#/cves"; } });
};

/* ============================== 4. EXPLOIT MODEL ============================== */
PAGES.model.render = async (v, token) => {
  const m = await api("/api/model"), M = m.metrics;
  const meta = M._meta, top = M.planner ? "planner" : "random_forest", pm = M[top];
  const modelNames = meta.model_names || { random_forest: "Random Forest", gradient_boosting: "Gradient boosting", logreg: "Logistic regression", decision_tree: "Decision tree" };
  const names = { planner: `${pm.name || "Planner"} (planner)`, ...modelNames, cvss_baseline: "CVSS only", epss_baseline: "EPSS alone" };
  const colors = k => k === "planner" ? SCORER.model : k === "cvss_baseline" ? SCORER.cvss : k === "epss_baseline" ? SCORER.epss : k === (pm.base_model || "random_forest") ? SCORER.base : SCORER.other;
  const bars = k => Object.keys(names).filter(n => M[n] && M[n][k] != null).map(n => ({ label: names[n], value: M[n][k], color: colors(n), hi: n === top }));
  const stacked = !!pm.stacked_with_epss, baseKey = pm.base_model || "random_forest", base = M[baseKey] || M.random_forest, baseName = modelNames[baseKey] || "Random Forest";
  const rf = base, tm = meta.text_model;
  const score = k => M[k].selection_score ?? M[k].val_pr_auc ?? -1;
  const selRows = Object.keys(modelNames).filter(k => M[k] && M[k].val_pr_auc != null).sort((a, b) => score(b) - score(a));
  const years = meta.selection_years || [];
  const testBest = selRows.filter(k => M[k].selection_score != null).reduce((a, k) => !a || M[k].pr_auc > M[a].pr_auc ? k : a, null);
  const chosenHow = years.length === 2 ? `the best mean PR-AUC over the ${years[0]} and ${years[1]} validation years` : "the best validation-year PR-AUC";
  if (token !== _routeToken) return;
  v.innerHTML = head({ page:"model", kick: "Step 4 · Exploit-probability model", title: "From a CVE record to a calibrated probability", lede: "Cost-sensitive tree models predict P(exploited within a year). A missed exploited CVE is far more expensive than a false alarm, and the probabilities are calibrated so they can be multiplied into risk.",
    explain: { what: "Test-period performance of every model against the CVSS-only and EPSS baselines, calibration, feature importances and a live cost-ratio slider.", why: "Accuracy would reward predicting 'never exploited'. PR-AUC and recall@100 measure what a patch team needs: are the exploited CVEs near the top of the list?", say: stacked ? "Walk the model-selection table: each candidate is judged across two rolling validation years, the winner is stacked with EPSS, and only then is the untouched test year scored. Finish on the cost-ratio slider." : "Show RF beating CVSS. Then be upfront: EPSS wins here because it carries richer signals — the synopsis predicts exactly that. Finish on the cost-ratio slider." } }) +
    `<section class="sb" id="m-build" aria-label="How one CVE gets its score"></section><h2>How well it ranks</h2>${figs([
      fig({ kind: "model", hero: true, label: "Planner model PR-AUC", value: nf(pm.pr_auc, 3), better: "up",
        vs: stacked ? [{ v: M.epss_baseline.pr_auc, label: "EPSS alone" }, { v: base.pr_auc, label: `${esc(baseName)} alone` }] : [{ v: M.cvss_baseline.pr_auc, label: "CVSS only" }],
        meter: { v: pm.pr_auc, max: 1, unit: "", ticks: [{ v: M.epss_baseline.pr_auc, label: "EPSS" }] }, sub: `test year · ${esc(pm.name || "planner")}` }),
      fig({ kind: "model", label: "Planner recall@100", value: pc(pm["recall@100"] * 100, 1), better: "up",
        vs: [{ v: (stacked ? M.epss_baseline : M.cvss_baseline)["recall@100"] * 100, label: stacked ? "EPSS alone" : "CVSS only", mode: "pts" }],
        meter: { v: pm["recall@100"] * 100, ticks: [{ v: M.epss_baseline["recall@100"] * 100, label: "EPSS" }] }, sub: `${Math.round(pm["recall@100"] * meta.test_positives)} of ${meta.test_positives} exploited CVEs in the top 100` }),
      fig({ kind: "model", label: "Brier (calibrated)", value: nf(pm.brier_calibrated, 4), better: "down",
        vs: [{ v: base.brier_calibrated, label: `${esc(baseName)} alone`, d: 4 }], sub: "mean squared error of the probability" }),
      fig({ kind: "count", label: "Test set", value: nf(meta.n_test), sub: `<b>${meta.test_positives}</b> later exploited · train ${nf(meta.n_train)} · validation ${nf(meta.n_val)}` })])}
    <div class="grid g2 mt"><div class="card"><h3>PR-AUC (higher is better)</h3><p class="sub">Area under the precision–recall curve · test period</p><div id="m-pr"></div></div><div class="card"><h3>Recall @ top-100</h3><p class="sub">Share of all exploited CVEs found in the model's 100 highest-ranked CVEs</p><div id="m-rc"></div></div></div>
    <div class="callout mt">${stacked
      ? `<b>${esc(baseName)}</b> had ${chosenHow}, so it is the planner's base model. On its own it scores ${nf(base.pr_auc, 3)} on the test year versus EPSS's ${nf(M.epss_baseline.pr_auc, 3)}: EPSS sees exploit chatter and telemetry that NVD fields cannot. The two make different mistakes, so the planner uses a <b>stack</b> of both, fitted on the validation year: <b>${nf(pm.pr_auc, 3)}</b> on the untouched test year. EPSS enters only as it was known within 31 days of publication. Stacker weights: ${Object.entries(pm.coefficients || {}).map(([k, w]) => `${esc(k.replace(/_/g, " "))} ${nf(w, 2)}`).join(" · ")}.`
      : `<b>${esc(baseName)}</b> had ${chosenHow}, so the planner uses it. EPSS ranks higher than our models here. That is expected and reported as-is: EPSS uses signals (exploit chatter, telemetry) that NVD fields cannot provide, so it is a <b>competing baseline, never a feature</b> in this study.`}</div>
    <div class="grid g2 mt"><div class="card"><h3>Model selection</h3><p class="sub">${years.length === 2 ? `Rolling temporal validation: each model is fitted on the years before ${years[0]} and scored on ${years[0]}, then fitted up to ${years[0]} and scored on ${years[1]}. Ranked by the mean.` : "Chosen on the validation year."} The test year is scored only afterwards.</p><div class="tw" tabindex="0" role="region" aria-label="Scrollable data table" style="max-height:none"><table><thead><tr><th>Model</th>${years.length === 2 ? `<th class="num">${years[0]}</th><th class="num">${years[1]}</th><th class="num">Mean</th>` : `<th class="num">Val</th>`}<th class="num">Test</th></tr></thead><tbody>${selRows.map(k => `<tr${k === baseKey ? ' class="sel"' : ""}><td>${esc(modelNames[k])}${k === baseKey ? ' <span class="tag acc">chosen</span>' : ""}<div class="small mut">${M[k].features ?? ""} features</div></td>${years.length === 2 ? `<td class="num">${M[k].fold_a_pr_auc != null ? nf(M[k].fold_a_pr_auc, 3) : "–"}</td><td class="num">${nf(M[k].val_pr_auc, 3)}</td><td class="num"><b>${M[k].selection_score != null ? nf(M[k].selection_score, 3) : "–"}</b></td>` : `<td class="num"><b>${nf(M[k].val_pr_auc, 3)}</b></td>`}<td class="num">${nf(M[k].pr_auc, 3)}</td></tr>`).join("")}</tbody></table></div>
      ${testBest && testBest !== baseKey ? `<p class="small" style="color:var(--ink2);margin:10px 0 0">Best on the test year: <b>${esc(modelNames[testBest])}</b> (${nf(M[testBest].pr_auc, 3)}). It is not used, because choosing by test results would make the test score meaningless.${REAL() && testBest.includes("bert") ? " Its edge comes from the 2024 data: about 1 in 5 CVEs published in 2024 has no product data in NVD (its enrichment backlog), and the CySecBERT description features still name the product." : ""}</p>` : ""}</div>
    <div class="card"><h3>${tm ? "Deep-learning text encoder" : "Model artifacts"}</h3>${tm ? `<p class="sub">Each CVE description is read by <b>CySecBERT</b>, a ${esc(tm.parameters)}-parameter BERT pretrained on cybersecurity text.</p><ul class="small" style="color:var(--ink2);margin:0 0 12px;padding-left:18px"><li>${tm.dimensions}-number meaning vector per description (${esc(tm.pooling)}, first ${tm.max_tokens} tokens)</li><li>reduced to ${tm.pca_components} principal components (${nf(tm.pca_variance_explained * 100, 1)}% of the variance), fitted on the training years</li><li>combined with the CVSS, CWE, vendor and keyword features</li></ul>` : `<p class="sub">Files that make up the trained pipeline.</p>`}
      <div class="tw" tabindex="0" role="region" aria-label="Scrollable data table" style="max-height:none"><table><tbody>${(m.artifacts || []).map(a => `<tr><td><span class="mono small" style="word-break:break-all">${esc(a.path)}</span><div class="small mut">${esc(a.what)}</div></td><td class="num" style="white-space:nowrap"><b>${nf(a.mb, 1)} MB</b></td></tr>`).join("")}<tr><td><b>Total</b></td><td class="num" style="white-space:nowrap"><b>${nf((m.artifacts || []).reduce((t, a) => t + a.mb, 0), 1)} MB</b></td></tr></tbody></table></div></div></div>
    <div class="grid g2 mt"><div class="card"><h3>Cost-sensitive threshold</h3><p class="sub">Choose the cut-off that minimises <span class="mono">FN×cost + FP×1</span> on the validation set, then judge it on the test set.</p>
      <label class="f" for="ratio">Cost of a missed exploit vs a false alarm <span class="val" id="r-val">50 : 1</span></label><input type="range" id="ratio" min="0" max="100" value="68"><div id="thr" style="margin-top:14px"></div></div>
    <div class="card"><h3>Calibration (test)</h3><p class="sub">Predicted probability vs observed rate. On the diagonal = trustworthy as a risk value.</p><div id="m-cal"></div><p class="small mut" style="margin:8px 0 0">${stacked ? `Planner probabilities (${esc(pm.name || "planner")}): Brier <b>${nf(pm.brier_calibrated, 4)}</b> vs <b>${nf(rf.brier_calibrated, 4)}</b> for ${esc(baseName)} alone.` : `Brier score ${nf(rf.brier_raw, 4)} (raw scores) → <b>${nf(pm.brier_calibrated, 4)}</b> after isotonic calibration.`}</p></div></div>
    <div class="grid g2 mt"><div class="card"><h3>What the ${M.planner ? esc(baseName) : "Random Forest"} relies on</h3><p class="sub">Feature importance (top 12; <span class="mono">bert_k</span> = CySecBERT meaning component k)</p><div id="m-fi"></div></div>
    <div class="card"><h3>The interpretable Decision Tree</h3><p class="sub">Top four levels: readable rules an analyst can challenge.</p><pre tabindex="0" style="max-height:360px;overflow:auto;font:15px/1.5 var(--mono);background:var(--surface2);padding:12px;border-radius:1px;margin:0">${esc(m.tree)}</pre></div></div>`;
  /* Three real examples: the strongest hit, a hit with a lower CVSS score, and a top CVSS score that was not exploited. */
  Promise.all([api("/api/data"), api("/api/cves", { sort: "cvss", split: "test" })]).then(([d, top]) => {
    if (token !== _routeToken) return;
    const hits = d.sample.filter(c => c.label === 1), modest = [...hits].sort((a, b) => a.cvss - b.cvss)[0];
    const quiet = top.rows.filter(c => c.label === 0).sort((a, b) => (a.product === "unknown") - (b.product === "unknown") || a.p_exploit - b.p_exploit)[0];
    const ex = [hits[0] && [hits[0], "exploited"], modest && modest !== hits[0] && [modest, "exploited"], quiet && [quiet, "not exploited"]].filter(Boolean);
    Scenes.builder($("#m-build"), (ex.length ? ex : d.sample.slice(0, 3).map(c => [c, "sample"])).map(([c, w]) => ({ id: c.cve_id, why: `CVSS ${nf(c.cvss, 1)}, ${w}` })), new URLSearchParams(location.hash.split("?")[1]).get("cve"));
  }).catch(e => { if (token === _routeToken) $("#m-build")?.remove(); });
  BarChart($("#m-pr"), { max: Math.max(...bars("pr_auc").map(b => b.value)) * 1.15, fmt: v => nf(v, 3), rows: bars("pr_auc") });
  BarChart($("#m-rc"), { max: Math.max(...bars("recall@100").map(b => b.value)) * 1.15, fmt: v => pc(v * 100, 1), rows: bars("recall@100") });
  const calibrationTest = m.metrics._meta.calibration_experiment;
  if (calibrationTest) {
    const note = document.createElement("p");
    note.className = "caption";
    note.textContent = `Calibration history selected on ${calibrationTest.validation_year}: ${calibrationTest.selected.replaceAll("_", " ")}. Test Brier: recent year ${nf(calibrationTest.policies.recent_year.test_brier, 6)}, pooled years ${nf(calibrationTest.policies.pooled_years.test_brier, 6)}.`;
    $("#m-cal").after(note);
  }
  if (m.drift) {
    const route = m.dataset?.live?.model_route || m.drift.recommended_route, rd = m.receipt_drift, d = rd || m.drift,
      dm = d.metrics || {}, ref = r => r == null ? "" : `reference ${pc(r * 100, 1)}`;
    v.insertAdjacentHTML("beforeend", `<section class="card mt">
      <div class="head"><div class="grow"><h3>Operational Drift Guard</h3><div class="sub">${rd
        ? `New NVD records arrive without vendor/product, so they are routed to ${esc(route)}. The figures compare them with the 2024 publication-day records that model was trained on.`
        : "Compares incoming un-enriched Day-0 NVD receipts against the historical training distribution."}</div></div>
      <span class="tag ${d.drift_detected ? "bad" : "good"}">${d.drift_detected ? `Shift ${esc(d.severity)}` : rd ? "No shift vs training receipts" : "Nominal"}</span></div>
      ${driftFigs(d, route)}
      ${(d.reasons || []).length ? `<ul class="small" style="color:var(--ink2);margin:12px 0 0;padding-left:18px">${d.reasons.map(r => `<li>${esc(r)}</li>`).join("")}</ul>` : ""}
      <p class="small" style="margin:10px 0 0"><a class="textlink" href="#/status">Full drift reports and data freshness on the Status page →</a></p></section>`);
  }
  const sens = m.sensitivity || [];
  if (sens.length) $("#thr").insertAdjacentHTML("afterend", `<h3 class="mt">Every cost ratio, judged on the test year</h3>
    <p class="sub">The threshold is always chosen on validation data. Flagged = CVEs above the threshold in the test year; expected cost = missed exploits × ratio + false alarms.</p>
    <div class="tw" tabindex="0" role="region" aria-label="Scrollable data table" style="max-height:none"><table><thead><tr><th class="num">Miss : false alarm</th><th class="num">Threshold</th><th class="num">Flagged (test)</th><th class="num">Expected cost</th></tr></thead>
    <tbody>${sens.map(r => `<tr${String(meta.cost_ratio_fn_fp || "").startsWith(r.fn_fp_ratio + ":") ? ' class="sel"' : ""}><td class="num">${r.fn_fp_ratio} : 1${String(meta.cost_ratio_fn_fp || "").startsWith(r.fn_fp_ratio + ":") ? ' <span class="tag acc">study setting</span>' : ""}</td><td class="num">${nf(r.threshold, 4)}</td><td class="num">${nf(r.test_flagged)}</td><td class="num">${nf(r.test_expected_cost)}</td></tr>`).join("")}</tbody></table></div>`);
  const calX = meta.calibration_experiment, stressX = meta.stress_experiment;
  if (calX || stressX) {
    const pol = calX ? Object.entries(calX.policies || {}) : [], foldKeys = stressX ? Object.keys(Object.values(stressX.folds || {})[0] || {}).filter(k => k !== "validation_mean") : [];
    v.insertAdjacentHTML("beforeend", `<section class="card mt"><h3>How the remaining settings were chosen</h3>
      <p class="sub">Each choice below was made on validation years only. Test-year columns are shown for comparison and were never used to choose.</p>
      <div class="grid g2">${calX ? `<div><h4 style="margin:0 0 6px">Calibration history (chosen on ${calX.validation_year})</h4><div class="tw" tabindex="0" role="region" aria-label="Scrollable data table" style="max-height:none"><table><thead><tr><th>Policy</th><th class="num">Validation Brier ↓</th><th class="num">Test Brier ↓</th><th class="num">Test PR-AUC ↑</th></tr></thead>
        <tbody>${pol.map(([k, p]) => `<tr${k === calX.selected ? ' class="sel"' : ""}><td>${esc(k.replaceAll("_", " "))}${k === calX.selected ? ' <span class="tag acc">chosen</span>' : ""}</td><td class="num"><b>${nf(p.validation_brier, 5)}</b></td><td class="num">${nf(p.test_brier, 5)}</td><td class="num">${p.test_pr_auc != null ? nf(p.test_pr_auc, 3) : "–"}</td></tr>`).join("")}</tbody></table></div></div>` : ""}
      ${stressX ? `<div><h4 style="margin:0 0 6px">Missing-product stress test (${nf(stressX.fraction * 100)}% of products hidden)</h4><div class="tw" tabindex="0" role="region" aria-label="Scrollable data table" style="max-height:none"><table><thead><tr><th>Model</th>${foldKeys.map(k => `<th class="num">${esc(k.replace("_", " "))}</th>`).join("")}<th class="num">Mean</th></tr></thead>
        <tbody>${Object.entries(stressX.folds).sort((a, b) => b[1].validation_mean - a[1].validation_mean).map(([k, f]) => `<tr${k === stressX.selected ? ' class="sel"' : ""}><td>${esc(modelNames[k] || k)}${k === stressX.selected ? ' <span class="tag acc">would pick</span>' : ""}</td>${foldKeys.map(c => `<td class="num">${nf(f[c], 3)}</td>`).join("")}<td class="num"><b>${nf(f.validation_mean, 3)}</b></td></tr>`).join("")}</tbody></table></div>
        <p class="small mut" style="margin:8px 0 0">Report only: the deployed rule is unchanged until the team adopts it. The stressed rule would also pick ${esc(modelNames[stressX.selected] || stressX.selected)} (test PR-AUC ${nf(stressX.test_pr_auc, 3)} alone, ${nf(stressX.test_stacked_pr_auc, 3)} stacked with EPSS).</p></div>` : ""}</div>
      ${meta.follow_up_evidence?.historical_features ? `<p class="callout small mt">${esc(meta.follow_up_evidence.historical_features)}</p>` : ""}</section>`);
  }
  const cal = m.calibration, mx = Math.max(...cal.map(r => r.mean_predicted));
  LineChart($("#m-cal"), { height: 260, xlabel: "Mean predicted probability", ylabel: "Observed rate", xfmt: v => nf(v, 2), yfmt: v => nf(v, 2), xmax: niceMax(Math.max(mx, ...cal.map(r => r.observed_rate))), ymax: niceMax(Math.max(mx, ...cal.map(r => r.observed_rate))),
    series: [{ name: "Perfect calibration", color: "var(--mut)", dash: "5 4", pts: [[0, 0], [niceMax(mx), niceMax(mx)]] }, { name: pm.name || "Planner", color: SCORER.model, dots: 1, pts: cal.map(r => [r.mean_predicted, r.observed_rate]) }] });
  BarChart($("#m-fi"), { fmt: v => nf(v, 3), rows: m.importance.slice(0, 12).map(r => ({ label: r.feature.replace(/^(tf_|cwe_)/, m => m === "tf_" ? "word: " : "CWE-"), value: r.importance, color: "var(--acc)" })) });
  let thresholdRequest, thresholdTimer, thresholdVersion=0;
  const ratioInput=$("#ratio");
  onPageLeave(()=>{clearTimeout(thresholdTimer);thresholdRequest?.abort();++thresholdVersion;});
  const upd = async () => {
    if(!ratioInput.isConnected)return;
    thresholdRequest?.abort();thresholdRequest=new AbortController();const version=++thresholdVersion;
    const ratio = Math.round(Math.pow(10, +$("#ratio").value / 40)); $("#r-val").textContent = `${ratio} : 1`;
    let t;
    try{t=await api("/api/threshold",{ratio},"GET",thresholdRequest.signal);}
    catch(error){if(version===thresholdVersion&&ratioInput.isConnected&&error.name!=="AbortError")$("#thr").textContent=error.message;return;}
    if (!ratioInput.isConnected || version!==thresholdVersion) return;
    $("#thr").innerHTML = `<div class="matrix"><div class="h"></div><div class="h">Predicted exploited</div><div class="h">Predicted safe</div>
      <div class="h">Actually exploited</div><div class="c good"><b>${t.tp}</b>caught (TP)</div><div class="c bad"><b>${t.fn}</b>missed (FN)</div>
      <div class="h">Not exploited</div><div class="c"><b>${nf(t.fp)}</b>false alarms (FP)</div><div class="c"><b>${nf(t.tn)}</b>correctly ignored</div></div>
      <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:14px"><div><div class="mono" style="font-size:19px;color:var(--acc)">${pc(t.recall * 100, 0)}</div><div class="small mut">recall</div></div><div><div class="mono" style="font-size:19px">${pc(t.precision * 100, 1)}</div><div class="small mut">precision</div></div><div><div class="mono" style="font-size:19px;color:var(--acc2)">${nf(t.expected_cost)}</div><div class="small mut">expected cost (vs ${nf(t.naive_cost)} flagging nothing)</div></div></div>
      <p class="small mut" style="margin:10px 0 0">Threshold p ≥ <b class="mono">${nf(t.threshold, 4)}</b>. Raise the ratio and the model flags more CVEs, trading precision for recall.</p>`;
  };
  ratioInput.oninput=()=>{++thresholdVersion;thresholdRequest?.abort();clearTimeout(thresholdTimer);thresholdTimer=setTimeout(upd,120);};upd();
};

/* ============================== 5. EXPLAIN A CVE ============================== */
PAGES.cves.render = async (v,token) => {
  v.innerHTML = head({ page:"cves", kick: "Step 5 · Explainability", title: "Why did this CVE get this score?", lede: "Pick any CVE. The page shows the probability, how it ranks, and which groups of features pushed it up or down.",
    explain: { what: "Search CVEs by ID or product to see the planner score, CVSS and EPSS. TreeSHAP groups the tree model's contributions by feature family. Other planners use group occlusion.", why: "Analysts will not act on a black-box number. This also shows why a CVSS-9.8 CVE can rank below a CVSS-7 one that is network-reachable and easy to exploit.", say: "Pick a high p_exploit CVE with a modest CVSS score — that is the story." } }) +
    `<div class="grid g12"><div class="card"><div class="head"><div class="grow"><input type="text" id="c-q" aria-label="Search CVE ID or product" placeholder="Search CVE id or product…"></div></div>
    <div class="chips" style="margin-bottom:12px" id="c-sort"><button class="chip on" aria-pressed="true" data-s="p_exploit">Highest model risk</button><button class="chip" aria-pressed="false" data-s="cvss">Highest CVSS</button><button class="chip" aria-pressed="false" data-s="epss">Highest EPSS</button></div><div id="c-list"></div></div><div id="c-detail"></div></div>`;
  let sort="p_exploit",page=0,selected=null,listRequest,detailRequest,timer,listVersion=0,detailVersion=0;
  const field=$("#c-q",v),list=$("#c-list",v),detail=$("#c-detail",v);
  const live=()=>field.isConnected&&token===_routeToken;
  onPageLeave(()=>{clearTimeout(timer);listRequest?.abort();detailRequest?.abort();++listVersion;++detailVersion;});
  const load=async()=>{
    if(!live())return;
    listRequest?.abort();listRequest=new AbortController();const ticket=++listVersion;
    let d;
    try{d=await api("/api/cves",{q:field.value,sort,page,split:field.value||REAL()?"all":"test"},"GET",listRequest.signal);}
    catch(error){if(live()&&ticket===listVersion&&error.name!=="AbortError")list.textContent=error.message;return;}
    if(!live()||ticket!==listVersion)return;
    $("#c-list").innerHTML = `<div class="tw" tabindex="0" role="region" aria-label="Scrollable data table" style="max-height:540px"><table><thead><tr><th>CVE</th><th>Product</th><th class="num">CVSS</th><th class="num">EPSS</th><th class="num">p_exploit</th></tr></thead><tbody>${d.rows.map(r => `<tr tabindex="0" class="click ${r.cve_id === selected ? "sel" : ""}" data-id="${r.cve_id}"><td class="mono">${r.cve_id}</td><td>${esc(r.product)}</td><td class="num">${nf(r.cvss, 1)}</td><td class="num">${nf(r.epss, 2)}</td><td class="num"><b style="color:var(--acc)">${nf(r.p_exploit, 3)}</b></td></tr>`).join("")}</tbody></table></div>
    <div class="pager"><span>${nf(d.total)} CVEs</span><button class="btn ghost sm" id="c-prev" aria-label="Previous CVE page" ${page === 0 ? "disabled" : ""}>‹</button><span>${page + 1}</span><button class="btn ghost sm" id="c-next" aria-label="Next CVE page" ${(page + 1) * 20 >= d.total ? "disabled" : ""}>›</button></div>`;
    $$("#c-list tr.click").forEach(tr => tr.onclick = () => select(tr.dataset.id));
    $("#c-prev").onclick = () => { page--; load(); }; $("#c-next").onclick = () => { page++; load(); };
    if(d.rows.length && !d.rows.some(r=>r.cve_id===selected)) select(d.rows[0].cve_id);
    else if(!d.rows.length){selected=null;detail.textContent="No vulnerabilities match this search.";}
    return d;
  };
  const select = async id => {
    selected = id; $$("#c-list tr.click").forEach(tr => tr.classList.toggle("sel", tr.dataset.id === id));
    detailRequest?.abort();detailRequest=new AbortController();const ticket=++detailVersion;
    detail.innerHTML='<div class="card" role="status">Loading CVE details…</div>';
    let c;
    try{c=await api("/api/cve",{id,inventory_id:ST.meta.inventory_id},"GET",detailRequest.signal);}
    catch(error){if(live()&&ticket===detailVersion&&error.name!=="AbortError")detail.textContent=error.message;return;}
    if(!live()||selected!==id||ticket!==detailVersion)return;
    const mx=Math.max(...c.contrib.map(x=>Math.abs(x.delta)),1e-6);
    $("#c-detail").innerHTML = `<div class="card"><div class="head"><div class="grow"><div class="kick" style="margin-bottom:4px">${esc(c.product)} · ${esc(c.vendor)}</div><h2 class="mono" style="font-size:20px">${c.cve_id}</h2><div class="sub">Published ${c.published} · CWE-${c.cwe} · AV:${c.av} · ${c.impact}</div></div></div>
      <p style="color:var(--ink2);margin-top:0">${esc(c.description)}</p>
      ${c.operational_status && c.operational_status !== "active" ? `<p class="callout small"><span class="tag warn">${esc(c.operational_status)}</span> This CVE is marked ${esc(c.operational_status)} in the live catalogue.</p>` : ""}
      ${figs([
        fig({ kind: "model", label: "Model p_exploit", value: nf(c.p_exploit, 3), meter: { v: c.p_exploit, max: 1, unit: "", scale: false },
          sub: `top <b>${nf(c.rank_pct, 1)}%</b> of all CVEs${c.raw_score != null ? ` · ${esc(c.model_name || "base model")} alone ${nf(c.raw_score, 3)} (average ${nf(c.baseline_raw, 3)})` : ""}`, note: "" }),
        fig({ kind: "input", label: "CVSS base score", value: c.cvss_missing ? "none" : nf(c.cvss, 1), of: c.cvss_missing ? "" : "/ 10", sub: c.cvss_missing ? "NVD has not scored it yet" : "severity, not likelihood", note: "" }),
        fig({ kind: "input", label: "EPSS (baseline)", ...(c.stacked_with_epss && !c.stacked_with_epss.epss_known ? { value: "None" } : { value: nf(c.epss, 2), meter: { v: c.epss, max: 1, unit: "", scale: false } }), sub: c.stacked_with_epss ? (c.stacked_with_epss.epss_known ? `percentile ${nf(c.stacked_with_epss.epss_percentile * 100, 1)} at decision time` : "no EPSS within 31 days of publication") : "public exploit predictor", note: "" })], "tight")}
      <h3 class="mt">What drove the score</h3><p class="sub">${c.score_source === "out_of_fold" ? "The displayed probability is out-of-fold. This explanation describes the final fitted classifier. " : ""}${c.shap ? `${esc(c.shap.method)} explains ${esc(c.model_name)} in ${esc(c.shap.units)}. Baseline ${nf(c.shap.baseline, 3)} plus all contributions equals ${nf(c.shap.output, 3)} before calibration.` : "Group occlusion measures the change in the base classifier's probability when a group is replaced with training examples."} Rightward bars raise the score. Leftward bars lower it.</p>
      <div id="c-contrib">${c.contrib.map(x => `<div style="display:grid;grid-template-columns:200px 1fr 70px;gap:10px;align-items:center;padding:4px 0"><span style="font-size:15px">${esc(x.group)}</span><div style="position:relative;height:12px;background:var(--bg2);border-radius:0"><div style="position:absolute;top:0;bottom:0;border-radius:0;${x.delta >= 0 ? `left:50%;width:${Math.abs(x.delta) / mx * 50}%;background:var(--bad)` : `right:50%;width:${Math.abs(x.delta) / mx * 50}%;background:var(--ink2)`}"></div><div style="position:absolute;left:50%;top:-2px;bottom:-2px;width:1px;background:var(--line2)"></div></div><span class="mono small" style="text-align:right;color:${x.delta >= 0 ? "var(--bad)" : "var(--ink2)"}">${x.delta >= 0 ? "+" : ""}${nf(x.delta, 3)}</span></div>`).join("")}</div>
      <p class="caption">Signed differences from the observed model score, grouped by feature family.</p>${c.stacked_with_epss ? `<div class="callout mt small">The planner's p_exploit combines this base score with EPSS: ${c.stacked_with_epss.epss_known ? `EPSS percentile at decision time <b>${nf(c.stacked_with_epss.epss_percentile * 100, 1)}</b>` : "no EPSS score existed within 31 days of publication"}.</div>` : ""}<div class="callout acc mt small">Appears on <b>${c.instances}</b> host${c.instances === 1 ? "" : "s"} in the current ${ST.meta.source === "upload" ? "uploaded inventory" : "simulated network"}.</div>
      <div class="callout mt small" id="c-hind">${ST.hindsight ? (c.label == null ? "Not yet observable" : c.label ? `<b>Hindsight:</b> this CVE <b>was added to KEV</b> on ${c.kev_date}.` : `<b>Hindsight:</b> not added to KEV within the label window.`) : `Outcome hidden until you choose to see it. <a href="#" id="c-rev">Reveal</a>`}</div></div>`;
    const rv = $("#c-rev"); if (rv) rv.onclick = e => { e.preventDefault(); ST.hindsight = true; select(id); };
    if (c.stack_explanation) {
      const s = c.stack_explanation;
      $("#c-detail .card").insertAdjacentHTML("beforeend", `<h3>Final probability: EPSS stacker</h3><p class="sub">Exact Shapley contributions for the three stacker inputs. Baseline ${nf(s.baseline,5)} plus contributions equals ${nf(s.output,5)}. Stored probability ${nf(s.stored_probability ?? s.output,5)} (difference ${nf(s.stored_score_difference,5)}).</p><ul>${s.contrib.map(x=>`<li>${esc(x.group)}: ${x.delta>=0?"+":""}${nf(x.delta,5)}</li>`).join("")}</ul>`);
    }
  };
  field.oninput=()=>{page=0;++listVersion;++detailVersion;listRequest?.abort();detailRequest?.abort();clearTimeout(timer);timer=setTimeout(load,180);};
  $$("#c-sort .chip").forEach(ch => ch.onclick = () => { sort = ch.dataset.s; page = 0; clearTimeout(timer); $$("#c-sort .chip").forEach(x => press(x,x===ch)); load(); });
  await load();
};

/* Data provenance, shown on the data page. */
/* Drift Guard tiles: share of incoming records missing a field, against the reference the model was trained on. */
function driftFigs(d, route, extra = false) {
  const dm = d.metrics || {}, pct = x => (x || 0) * 100;
  const rate = (label, k, note) => dm[k + "_rate"] == null ? "" : fig({ kind: "watch", label, value: pc(pct(dm[k + "_rate"]), 1),
    vs: dm[k + "_ref"] != null ? [{ v: pct(dm[k + "_ref"]), label: "training reference", mode: "pts" }] : [],
    meter: { v: pct(dm[k + "_rate"]), ticks: dm[k + "_ref"] != null ? [{ v: pct(dm[k + "_ref"]), label: "reference" }] : [] }, note });
  return figs([
    rate("Missing CVSS vector", "av_unknown", "Share of incoming records whose CVSS attack vector is unknown. The tick is the share in the records the routed model was trained on; a move either way is a shift."),
    rate("Missing CWE", "cwe_zero", "Share of incoming records without a CWE weakness class, against the training reference."),
    extra && rate("Missing vendor", "vendor_unknown", "Share of incoming records without a vendor in the CPE data. New NVD receipts usually have none until NVD enriches them."),
    extra && rate("Missing product", "product_unknown", "Share of incoming records without a product in the CPE data."),
    fig({ kind: "watch", label: "CVSS PSI", value: nf(dm.cvss_psi || 0, 3), better: "down", meter: { v: dm.cvss_psi || 0, max: .3, unit: "", ticks: [{ v: .1, label: "watch 0.10" }, { v: .2, label: "alarm 0.20", alarm: true }] },
      note: "Population stability index of the observed CVSS scores versus the training reference. Below 0.10 is usually read as stable; 0.20 or more raises the alarm." }),
    extra && dm.n_refs_mean != null && fig({ kind: "watch", label: "References per CVE", value: nf(dm.n_refs_mean, 2), sub: "mean number of reference links on incoming records" }),
    fig({ kind: "count", label: "Live CVEs guarded", value: nf(dm.n_batch || 0), sub: `scored by <b>${esc(route || "the frozen model")}</b>` })]);
}
function sourcesCard(ds) {
  const src = ds?.sources;
  if (!src) return `<div class="callout mt"><b>Synthetic data.</b> A generator with the real schema, so the pipeline can be shown offline. The real study (NVD, CISA KEV and EPSS downloads) is served with <span class="mono">python server.py --dataset real</span>.</div>`;
  const rows = [["NVD (CVE records, CVSS, CPE)", `${nf(src.nvd.cves)} CVEs published ${src.nvd.published_from} → ${src.nvd.published_to}; downloaded ${src.nvd.downloaded}`],
    ["CISA KEV (label)", `catalog ${esc(src.kev.catalog_version)} (released ${src.kev.released}), ${nf(src.kev.entries)} entries`],
    ["EPSS (FIRST)", `${src.epss.snapshots} snapshots ${src.epss.first} → ${src.epss.last}; known at decision time for ${nf(src.epss.known_share * 100, 1)}% of CVEs`],
    ["NVD version ranges", `${nf(src.version_ranges.rows)} ranges covering ${nf(src.version_ranges.supported_with_ranges ?? src.version_ranges.cves)} of ${nf(src.version_ranges.supported_product_cves ?? src.version_ranges.cves)} CVEs of the supported products (version-aware uploads)`],
    ...(src.splits ? [["Time split", `train ≤ ${esc(src.splits.train_end)} · validation ≤ ${esc(src.splits.val_end)} · test after`]] : [])];
  return `<div class="card mt"><h3>Data sources</h3><p class="sub">${esc(src.label)}. ${esc(src.censoring)}.</p><div class="tw" tabindex="0" role="region" aria-label="Scrollable data table" style="max-height:none"><table><tbody>${rows.map(([k, v]) => `<tr><td><b>${k}</b></td><td>${v}</td></tr>`).join("")}</tbody></table></div></div>`;
}
