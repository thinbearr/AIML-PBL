/* Story pages 1-5. (pages2.js holds 6-11.) */
const NAV = [
  { id: "home", n: 1, nav: "The problem", part: "about" },
  { id: "model", n: 2, nav: "Risk model", part: "about" },
  { id: "network", n: 3, nav: "Network & risk", part: "about" },
  { id: "pareto", n: 4, nav: "Optimizer lab", part: "about" },
  { id: "roadmap", n: 5, nav: "Limits & roadmap", part: "about" },
  { id: "tool", n: 0, nav: "Use the tool", part: "tool", virtual: true },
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
      "Metrics: PR-AUC, recall@100, Brier score, expected cost — never accuracy."] },
  { id: "sim", t: "3 · Simulator", f: "src/simulate.py", out: "patches.csv · hosts.csv", st: "done",
    what: "Generates 200–500 hosts, each with exposure (internet / DMZ / internal), criticality 1–5 and real products. A patch = update product P on host H.",
    bullets: ["patch benefit = criticality × exposure weight × P(at least one of its CVEs is exploited), each CVE weighted by impact.", "cost = base effort hours (by software type) + downtime penalty × criticality.", "App patches may require the host's OS patch first (dependency)."] },
  { id: "opt", t: "4 · Optimizers", f: "src/optimize.py", out: "selected patch sets · Pareto front", st: "done",
    what: "Random, CVSS-sorted, EPSS-sorted, EPSS + ILP, ML + Greedy, ML + ILP (exact), ML + NSGA-II (genetic, two objectives).",
    bullets: ["Constraints: budget, downtime window, dependencies.", "NSGA-II returns the whole cost-vs-risk Pareto front in one run.", "Extension: attack-path risk makes the objective non-linear — ILP no longer applies, NSGA-II still does."] },
  { id: "eval", t: "5 · Backtest", f: "src/evaluate.py", out: "results/*.csv", st: "done",
    what: "Runs every strategy at 10 / 20 / 30 % of total patch cost on 20 random inventories and scores them on CVEs exploited afterwards.",
    bullets: ["Primary metrics: % of exposures to later-KEV CVEs patched, and % of host–CVE instances. Also residual risk, optimality gap vs ILP, runtime.", "Results are reported as mean ± standard deviation.", "Extra runs: attack-path objective and cost-estimate noise."] },
  { id: "dash", t: "6 · This demo", f: "server.py + web/", out: "http://localhost:8000", st: "done",
    what: "Offline web app that reads the precomputed files and calls the optimizers live, so the whole chain can be shown and explained.",
    bullets: ["Runs on a laptop with no internet and no GPU.", "Every number you see comes from the pipeline files — nothing is hard-coded.", "Uploads accept inventories with versions or scanner findings; team mode adds sign-in and shared workspaces."] },
];
PAGES.pipeline.render = v => {
  v.innerHTML = head({ kick: "Step 2 · How it works", title: "Six scripts, one pipeline", lede: "Each stage reads the file the previous stage wrote, so every piece can be tested and explained on its own.",
    explain: { what: "The architecture of the whole project as a left-to-right flow. Click any stage to see its inputs, outputs and design decisions.", why: "A modular chain let us swap the synthetic data for real NVD/KEV/EPSS data, or ILP for NSGA-II, without touching anything else.", say: "Walk left to right. Stress that the model output (p_exploit) is the only thing the network stage needs — that is the interface between ML and optimization." } }) +
    `<div class="card"><svg viewBox="0 0 1120 190" width="100%" id="arch"></svg><p class="caption">Each stage passes its output to the next. Select a stage to inspect its inputs and decisions.</p></div><div class="card mt" id="stage-detail"></div>
    <div class="grid g2 mt"><div class="card"><h3>Data-integrity rules</h3><p class="sub">These keep the evaluation honest — and are the first thing an examiner will probe.</p>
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
      S("rect", { x, y: 18, width: bw, height: 120, rx: 1, fill: "var(--surface2)", stroke: "var(--line2)", "stroke-width": 1.2 }, g);
      S("text", { x: x + 14, y: 44, style: "fill:var(--acc);font:600 11px var(--mono);letter-spacing:.1em" }, g).textContent = s.t.split(" · ")[0].padStart(2, "0") + " STAGE";
      S("text", { x: x + 14, y: 68, style: "fill:var(--ink);font:600 15px var(--serif)" }, g).textContent = s.t.split(" · ")[1];
      S("text", { x: x + 14, y: 90, style: "fill:var(--mut);font:500 10.5px var(--mono)" }, g).textContent = s.f;
      S("text", { x: x + 14, y: 112, style: "fill:var(--ink2);font:11px var(--sans)" }, g).textContent = s.out.length > 26 ? s.out.slice(0, 25) + "…" : s.out;
      if ((i + 1) % columns !== 0) { S("path", { d: `M${x + bw + 3} 78 h${gap - 8}`, stroke: "var(--acc)", "stroke-width": 2, fill: "none" }, row); S("path", { d: `M${x + bw + gap - 8} 72 l6 6 -6 6`, stroke: "var(--acc)", "stroke-width": 2, fill: "none" }, row); }
      S("text", { x: x + bw / 2, y: 164, "text-anchor": "middle", style: `font:600 10px var(--sans);letter-spacing:.12em;fill:${s.st === "synthetic" ? "var(--acc2)" : "var(--good)"}` }, row).textContent = s.st === "synthetic" ? "SYNTHETIC IN PROTOTYPE" : "IMPLEMENTED";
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
};

/* ============================== 3. DATA & LABELS ============================== */
PAGES.data.render = async (v, token) => {
  const d = await api("/api/data");
  const cols = { train: "var(--ink)", val: "var(--mut)", test: "var(--ink2)" };
  if (token !== _routeToken) return;
  v.innerHTML = head({ kick: "Step 3 · Data & labels", title: "What the model learns from — and what it must never see", lede: "Features come from the vulnerability record at publication time. The label comes later: did CISA add it to the Known Exploited Vulnerabilities catalog within a year?",
    explain: { what: "The CVE corpus, how it is split by date into train / validation / test, and how rare the positive (exploited) class is.", why: "KEV positives are rare, so high accuracy alone tells us little. A random split would mix future observations into training. Time-based splitting mimics real deployment.", say: "Point at the timeline: the test period starts after both training and validation end. Then show that CVSS bands barely separate exploited from non-exploited CVEs." } }) +
    `<div class="grid g4">${kpi("CVEs in corpus", nf(d.total), "after 12-month censoring")}${kpi("Exploited (label = 1)", nf(d.positives), "KEV within 365 days", "amb")}${kpi("Positive rate", pc(d.rate, 2), "severe class imbalance", "acc")}${kpi("Label window", d.label_window + " d", "publication → KEV date")}</div>
    <div class="card mt"><div class="head"><div class="grow"><h3>Time-based split</h3><div class="sub">Older CVEs train the model, a later period tunes it and calibrates probabilities, the latest period is the held-out test.</div></div></div>
    <div class="timeline">${d.splits.map(s => `<div style="flex:${s.n};background:${cols[s.split]}">${s.split.toUpperCase()} · ${nf(s.n)}</div>`).join("")}</div>
    <div style="display:flex;margin-top:8px">${d.splits.map(s => `<div style="flex:${s.n};font-size:12px;color:var(--mut)">${s.range} · <b style="color:var(--ink2)">${s.pos}</b> exploited</div>`).join("")}</div><p class="caption">Split widths reflect the number of CVEs in each publication period.</p></div>
    <div class="grid g2 mt"><div class="card"><h3>Exploit rate by CVSS band</h3><p class="sub">If CVSS were a good guide, the high bands would stand far above the rest.</p><div id="d-cvss"></div></div>
    <div class="card"><h3>Exploited CVEs by publication year</h3><p class="sub">Positives per year (older years had longer to be added to KEV — hence censoring).</p><div id="d-year"></div></div></div>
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
  const colors = k => k === "planner" ? "var(--acc)" : k.includes("bert") ? "var(--vio)" : k.includes("xgboost") ? "var(--sky)" : k === "cvss_baseline" ? "var(--ink2)" : k === "epss_baseline" ? "var(--ink)" : "var(--acc2)";
  const bars = k => Object.keys(names).filter(n => M[n] && M[n][k] != null).map(n => ({ label: names[n], value: M[n][k], color: colors(n), hi: n === top }));
  const stacked = !!pm.stacked_with_epss, baseKey = pm.base_model || "random_forest", base = M[baseKey] || M.random_forest, baseName = modelNames[baseKey] || "Random Forest";
  const rf = base, tm = meta.text_model;
  const score = k => M[k].selection_score ?? M[k].val_pr_auc ?? -1;
  const selRows = Object.keys(modelNames).filter(k => M[k] && M[k].val_pr_auc != null).sort((a, b) => score(b) - score(a));
  const years = meta.selection_years || [];
  const testBest = selRows.filter(k => M[k].selection_score != null).reduce((a, k) => !a || M[k].pr_auc > M[a].pr_auc ? k : a, null);
  const chosenHow = years.length === 2 ? `the best mean PR-AUC over the ${years[0]} and ${years[1]} validation years` : "the best validation-year PR-AUC";
  if (token !== _routeToken) return;
  v.innerHTML = head({ kick: "Step 4 · Exploit-probability model", title: "From a CVE record to a calibrated probability", lede: "Cost-sensitive tree models predict P(exploited within a year). A missed exploited CVE is far more expensive than a false alarm — and the probabilities are calibrated so they can be multiplied into risk.",
    explain: { what: "Test-period performance of every model against the CVSS-only and EPSS baselines, calibration, feature importances and a live cost-ratio slider.", why: "Accuracy would reward predicting 'never exploited'. PR-AUC and recall@100 measure what a patch team needs: are the exploited CVEs near the top of the list?", say: stacked ? "Walk the model-selection table: each candidate is judged across two rolling validation years, the winner is stacked with EPSS, and only then is the untouched test year scored. Finish on the cost-ratio slider." : "Show RF beating CVSS. Then be upfront: EPSS wins here because it carries richer signals — the synopsis predicts exactly that. Finish on the cost-ratio slider." } }) +
    `<div class="grid g4">${kpi("Planner model PR-AUC", nf(pm.pr_auc, 3), stacked ? `${esc(baseName)} alone ${nf(base.pr_auc, 3)} · EPSS ${nf(M.epss_baseline.pr_auc, 3)}` : `CVSS-only: ${nf(M.cvss_baseline.pr_auc, 3)}`, "acc")}${kpi("Planner recall@100", pc(pm["recall@100"] * 100, 1), stacked ? `EPSS alone: ${pc(M.epss_baseline["recall@100"] * 100, 1)}` : `CVSS-only: ${pc(M.cvss_baseline["recall@100"] * 100, 1)}`, "acc")}${kpi("Brier (calibrated)", nf(pm.brier_calibrated, 4), `${esc(baseName)} alone: ${nf(base.brier_calibrated, 4)}`)}${kpi("Test set", nf(meta.n_test), `${meta.test_positives} later exploited`, "amb")}</div>
    <div class="grid g2 mt"><div class="card"><h3>PR-AUC (higher is better)</h3><p class="sub">Area under the precision–recall curve · test period</p><div id="m-pr"></div></div><div class="card"><h3>Recall @ top-100</h3><p class="sub">Share of all exploited CVEs found in the model's 100 highest-ranked CVEs</p><div id="m-rc"></div></div></div>
    <div class="callout mt">${stacked
      ? `<b>${esc(baseName)}</b> had ${chosenHow}, so it is the planner's base model. On its own it scores ${nf(base.pr_auc, 3)} on the test year versus EPSS's ${nf(M.epss_baseline.pr_auc, 3)}: EPSS sees exploit chatter and telemetry that NVD fields cannot. The two make different mistakes, so the planner uses a <b>stack</b> of both, fitted on the validation year: <b>${nf(pm.pr_auc, 3)}</b> on the untouched test year. EPSS enters only as it was known within 31 days of publication. Stacker weights: ${Object.entries(pm.coefficients || {}).map(([k, w]) => `${esc(k.replace(/_/g, " "))} ${nf(w, 2)}`).join(" · ")}.`
      : `<b>${esc(baseName)}</b> had ${chosenHow}, so the planner uses it. EPSS ranks higher than our models here. That is expected and reported as-is: EPSS uses signals (exploit chatter, telemetry) that NVD fields cannot provide, so it is a <b>competing baseline, never a feature</b> in this study.`}</div>
    <div class="grid g2 mt"><div class="card"><h3>Model selection</h3><p class="sub">${years.length === 2 ? `Rolling temporal validation: each model is fitted on the years before ${years[0]} and scored on ${years[0]}, then fitted up to ${years[0]} and scored on ${years[1]}. Ranked by the mean.` : "Chosen on the validation year."} The test year is scored only afterwards.</p><div class="tw" style="max-height:none"><table><thead><tr><th>Model</th>${years.length === 2 ? `<th class="num">${years[0]}</th><th class="num">${years[1]}</th><th class="num">Mean</th>` : `<th class="num">Val</th>`}<th class="num">Test</th></tr></thead><tbody>${selRows.map(k => `<tr${k === baseKey ? ' class="sel"' : ""}><td>${esc(modelNames[k])}${k === baseKey ? ' <span class="tag acc">chosen</span>' : ""}<div class="small mut">${M[k].features ?? ""} features</div></td>${years.length === 2 ? `<td class="num">${M[k].fold_a_pr_auc != null ? nf(M[k].fold_a_pr_auc, 3) : "–"}</td><td class="num">${nf(M[k].val_pr_auc, 3)}</td><td class="num"><b>${M[k].selection_score != null ? nf(M[k].selection_score, 3) : "–"}</b></td>` : `<td class="num"><b>${nf(M[k].val_pr_auc, 3)}</b></td>`}<td class="num">${nf(M[k].pr_auc, 3)}</td></tr>`).join("")}</tbody></table></div>
      ${testBest && testBest !== baseKey ? `<p class="small" style="color:var(--ink2);margin:10px 0 0">Best on the test year: <b>${esc(modelNames[testBest])}</b> (${nf(M[testBest].pr_auc, 3)}). It is not used, because choosing by test results would make the test score meaningless.${REAL() && testBest.includes("bert") ? " Its edge comes from the 2024 data: about 1 in 5 CVEs published in 2024 has no product data in NVD (its enrichment backlog), and the CySecBERT description features still name the product." : ""}</p>` : ""}</div>
    <div class="card"><h3>${tm ? "Deep-learning text encoder" : "Model artifacts"}</h3>${tm ? `<p class="sub">Each CVE description is read by <b>CySecBERT</b>, a ${esc(tm.parameters)}-parameter BERT pretrained on cybersecurity text.</p><ul class="small" style="color:var(--ink2);margin:0 0 12px;padding-left:18px"><li>${tm.dimensions}-number meaning vector per description (${esc(tm.pooling)}, first ${tm.max_tokens} tokens)</li><li>reduced to ${tm.pca_components} principal components (${nf(tm.pca_variance_explained * 100, 1)}% of the variance), fitted on the training years</li><li>combined with the CVSS, CWE, vendor and keyword features</li></ul>` : `<p class="sub">Files that make up the trained pipeline.</p>`}
      <div class="tw" style="max-height:none"><table><tbody>${(m.artifacts || []).map(a => `<tr><td><span class="mono small" style="word-break:break-all">${esc(a.path)}</span><div class="small mut">${esc(a.what)}</div></td><td class="num" style="white-space:nowrap"><b>${nf(a.mb, 1)} MB</b></td></tr>`).join("")}<tr><td><b>Total</b></td><td class="num" style="white-space:nowrap"><b>${nf((m.artifacts || []).reduce((t, a) => t + a.mb, 0), 1)} MB</b></td></tr></tbody></table></div></div></div>
    <div class="grid g2 mt"><div class="card"><h3>Cost-sensitive threshold</h3><p class="sub">Choose the cut-off that minimises <span class="mono">FN×cost + FP×1</span> on the validation set, then judge it on the test set.</p>
      <label class="f" for="ratio">Cost of a missed exploit vs a false alarm <span class="val" id="r-val">50 : 1</span></label><input type="range" id="ratio" min="0" max="100" value="68"><div id="thr" style="margin-top:14px"></div></div>
    <div class="card"><h3>Calibration (test)</h3><p class="sub">Predicted probability vs observed rate. On the diagonal = trustworthy as a risk value.</p><div id="m-cal"></div><p class="small mut" style="margin:8px 0 0">${stacked ? `Planner probabilities (${esc(pm.name || "planner")}): Brier <b>${nf(pm.brier_calibrated, 4)}</b> vs <b>${nf(rf.brier_calibrated, 4)}</b> for ${esc(baseName)} alone.` : `Brier score ${nf(rf.brier_raw, 4)} (raw scores) → <b>${nf(pm.brier_calibrated, 4)}</b> after isotonic calibration.`}</p></div></div>
    <div class="grid g2 mt"><div class="card"><h3>What the ${M.planner ? esc(baseName) : "Random Forest"} relies on</h3><p class="sub">Feature importance (top 12; <span class="mono">bert_k</span> = CySecBERT meaning component k)</p><div id="m-fi"></div></div>
    <div class="card"><h3>The interpretable Decision Tree</h3><p class="sub">Top four levels — readable rules an analyst can challenge.</p><pre style="max-height:360px;overflow:auto;font:15px/1.5 var(--mono);background:var(--surface2);padding:12px;border-radius:1px;margin:0">${esc(m.tree)}</pre></div></div>`;
  BarChart($("#m-pr"), { max: Math.max(...bars("pr_auc").map(b => b.value)) * 1.15, fmt: v => nf(v, 3), rows: bars("pr_auc") });
  BarChart($("#m-rc"), { max: Math.max(...bars("recall@100").map(b => b.value)) * 1.15, fmt: v => pc(v * 100, 1), rows: bars("recall@100") });
  const stress = m.metrics._meta.stress_experiment;
  if (stress) {
    const note = document.createElement("p");
    note.className = "caption";
    note.textContent = `The optional 20% missing-product experiment selected ${stress.selected} (validation mean ${nf(stress.folds[stress.selected].validation_mean, 3)}, stacked test PR-AUC ${nf(stress.test_stacked_pr_auc, 3)}). The experiment followed the observed 2024 gap.`;
    v.appendChild(note);
  }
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
      <div class="grid g4">${kpi("Missing CVSS vector", pc((dm.av_unknown_rate || 0) * 100, 1), ref(dm.av_unknown_ref), d.drift_detected ? "amb" : "")}
      ${kpi("Missing CWE", pc((dm.cwe_zero_rate || 0) * 100, 1), ref(dm.cwe_zero_ref))}
      ${kpi("CVSS PSI", nf(dm.cvss_psi || 0, 3), "observed scores only · alarm ≥ 0.200")}
      ${kpi("Live CVEs guarded", nf(dm.n_batch || 0), `route: ${esc(route)}`, "acc")}</div>
      ${(d.reasons || []).length ? `<ul class="small" style="color:var(--ink2);margin:12px 0 0;padding-left:18px">${d.reasons.map(r => `<li>${esc(r)}</li>`).join("")}</ul>` : ""}</section>`);
  }
  const cal = m.calibration, mx = Math.max(...cal.map(r => r.mean_predicted));
  LineChart($("#m-cal"), { height: 260, xlabel: "Mean predicted probability", ylabel: "Observed rate", xfmt: v => nf(v, 2), yfmt: v => nf(v, 2), xmax: niceMax(Math.max(mx, ...cal.map(r => r.observed_rate))), ymax: niceMax(Math.max(mx, ...cal.map(r => r.observed_rate))),
    series: [{ name: "Perfect calibration", color: "var(--mut)", dash: "5 4", pts: [[0, 0], [niceMax(mx), niceMax(mx)]] }, { name: pm.name || "Planner", color: "var(--acc)", dots: 1, pts: cal.map(r => [r.mean_predicted, r.observed_rate]) }] });
  BarChart($("#m-fi"), { fmt: v => nf(v, 3), rows: m.importance.slice(0, 12).map(r => ({ label: r.feature.replace(/^(tf_|cwe_)/, m => m === "tf_" ? "word: " : "CWE-"), value: r.importance, color: "var(--acc)" })) });
  const upd = async () => {
    const ratio = Math.round(Math.pow(10, +$("#ratio").value / 40)); $("#r-val").textContent = `${ratio} : 1`;
    const t = await api("/api/threshold", { ratio });
    if (!$("#thr")) return;
    $("#thr").innerHTML = `<div class="matrix"><div class="h"></div><div class="h">Predicted exploited</div><div class="h">Predicted safe</div>
      <div class="h">Actually exploited</div><div class="c good"><b>${t.tp}</b>caught (TP)</div><div class="c bad"><b>${t.fn}</b>missed (FN)</div>
      <div class="h">Not exploited</div><div class="c"><b>${nf(t.fp)}</b>false alarms (FP)</div><div class="c"><b>${nf(t.tn)}</b>correctly ignored</div></div>
      <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:14px"><div><div class="mono" style="font-size:19px;color:var(--acc)">${pc(t.recall * 100, 0)}</div><div class="small mut">recall</div></div><div><div class="mono" style="font-size:19px">${pc(t.precision * 100, 1)}</div><div class="small mut">precision</div></div><div><div class="mono" style="font-size:19px;color:var(--acc2)">${nf(t.expected_cost)}</div><div class="small mut">expected cost (vs ${nf(t.naive_cost)} flagging nothing)</div></div></div>
      <p class="small mut" style="margin:10px 0 0">Threshold p ≥ <b class="mono">${nf(t.threshold, 4)}</b>. Raise the ratio and the model flags more CVEs, trading precision for recall.</p>`;
  };
  $("#ratio").oninput = debounce(upd, 120); upd();
};

/* ============================== 5. EXPLAIN A CVE ============================== */
PAGES.cves.render = async v => {
  v.innerHTML = head({ kick: "Step 5 · Explainability", title: "Why did this CVE get this score?", lede: "Pick any CVE. The page shows the probability, how it ranks, and which groups of features pushed it up or down.",
    explain: { what: "Search CVEs by ID or product to see the planner score, CVSS and EPSS. TreeSHAP groups the tree model's contributions by feature family. Other planners use group occlusion.", why: "Analysts will not act on a black-box number. This also shows why a CVSS-9.8 CVE can rank below a CVSS-7 one that is network-reachable and easy to exploit.", say: "Pick a high p_exploit CVE with a modest CVSS score — that is the story." } }) +
    `<div class="grid g12"><div class="card"><div class="head"><div class="grow"><input type="text" id="c-q" aria-label="Search CVE ID or product" placeholder="Search CVE id or product…"></div></div>
    <div class="chips" style="margin-bottom:12px" id="c-sort"><button class="chip on" data-s="p_exploit">Highest model risk</button><button class="chip" data-s="cvss">Highest CVSS</button><button class="chip" data-s="epss">Highest EPSS</button></div><div id="c-list"></div></div><div id="c-detail"></div></div>`;
  let sort = "p_exploit", page = 0, selected = null;
  const load = async () => {
    const d = await api("/api/cves", { q: $("#c-q").value, sort, page, split: $("#c-q").value || REAL() ? "all" : "test" });
    if (!$("#c-list")) return d;
    $("#c-list").innerHTML = `<div class="tw" style="max-height:540px"><table><thead><tr><th>CVE</th><th>Product</th><th class="num">CVSS</th><th class="num">EPSS</th><th class="num">p_exploit</th></tr></thead><tbody>${d.rows.map(r => `<tr tabindex="0" class="click ${r.cve_id === selected ? "sel" : ""}" data-id="${r.cve_id}"><td class="mono">${r.cve_id}</td><td>${esc(r.product)}</td><td class="num">${nf(r.cvss, 1)}</td><td class="num">${nf(r.epss, 2)}</td><td class="num"><b style="color:var(--acc)">${nf(r.p_exploit, 3)}</b></td></tr>`).join("")}</tbody></table></div>
    <div class="pager"><span>${nf(d.total)} CVEs</span><button class="btn ghost sm" id="c-prev" ${page === 0 ? "disabled" : ""}>‹</button><span>${page + 1}</span><button class="btn ghost sm" id="c-next" ${(page + 1) * 20 >= d.total ? "disabled" : ""}>›</button></div>`;
    $$("#c-list tr.click").forEach(tr => tr.onclick = () => select(tr.dataset.id));
    $("#c-prev").onclick = () => { page--; load(); }; $("#c-next").onclick = () => { page++; load(); };
    return d;
  };
  const select = async id => {
    selected = id; $$("#c-list tr.click").forEach(tr => tr.classList.toggle("sel", tr.dataset.id === id));
    const c = await api("/api/cve", { id, inventory_id: ST.meta.inventory_id }), mx = Math.max(...c.contrib.map(x => Math.abs(x.delta)), 1e-6);
    if (!$("#c-detail") || selected !== id) return;
    $("#c-detail").innerHTML = `<div class="card"><div class="head"><div class="grow"><div class="kick" style="margin-bottom:4px">${esc(c.product)} · ${esc(c.vendor)}</div><h2 class="mono" style="font-size:20px">${c.cve_id}</h2><div class="sub">Published ${c.published} · CWE-${c.cwe} · AV:${c.av} · ${c.impact}</div></div></div>
      <p style="color:var(--ink2);margin-top:0">${esc(c.description)}</p>
      <div class="grid g3"><div class="card flat kpi acc"><div class="v"><mark>${nf(c.p_exploit, 3)}</mark></div><div class="l">model p_exploit</div><div class="s">top ${nf(c.rank_pct, 1)}% of all CVEs</div></div><div class="card flat kpi"><div class="v">${nf(c.cvss, 1)}</div><div class="l">CVSS base score</div></div><div class="card flat kpi"><div class="v">${nf(c.epss, 2)}</div><div class="l">EPSS (baseline)</div></div></div>
      <h3 class="mt">What drove the score</h3><p class="sub">${c.score_source === "out_of_fold" ? "The displayed probability is out-of-fold. This explanation describes the final fitted classifier. " : ""}${c.shap ? `${esc(c.shap.method)} explains ${esc(c.model_name)} in ${esc(c.shap.units)}. Baseline ${nf(c.shap.baseline, 3)} plus all contributions equals ${nf(c.shap.output, 3)} before calibration.` : "Group occlusion measures the change in the base classifier's probability when a group is replaced with training examples."} Rightward bars raise the score. Leftward bars lower it.</p>
      <div id="c-contrib">${c.contrib.map(x => `<div style="display:grid;grid-template-columns:200px 1fr 70px;gap:10px;align-items:center;padding:4px 0"><span style="font-size:15px">${esc(x.group)}</span><div style="position:relative;height:12px;background:var(--bg2);border-radius:0"><div style="position:absolute;top:0;bottom:0;border-radius:0;${x.delta >= 0 ? `left:50%;width:${Math.abs(x.delta) / mx * 50}%;background:var(--bad)` : `right:50%;width:${Math.abs(x.delta) / mx * 50}%;background:var(--ink2)`}"></div><div style="position:absolute;left:50%;top:-2px;bottom:-2px;width:1px;background:var(--line2)"></div></div><span class="mono small" style="text-align:right;color:${x.delta >= 0 ? "var(--bad)" : "var(--ink2)"}">${x.delta >= 0 ? "+" : ""}${nf(x.delta, 3)}</span></div>`).join("")}</div>
      <p class="caption">Signed differences from the observed model score, grouped by feature family.</p>${c.stacked_with_epss ? `<div class="callout mt small">The planner's p_exploit combines this base score with EPSS: ${c.stacked_with_epss.epss_known ? `EPSS percentile at decision time <b>${nf(c.stacked_with_epss.epss_percentile * 100, 1)}</b>` : "no EPSS score existed within 31 days of publication"}.</div>` : ""}<div class="callout acc mt small">Appears on <b>${c.instances}</b> host${c.instances === 1 ? "" : "s"} in the current ${ST.meta.source === "upload" ? "uploaded inventory" : "simulated network"}.</div>
      <div class="callout mt small" id="c-hind">${ST.hindsight ? (c.label == null ? "Not yet observable" : c.label ? `<b>Hindsight:</b> this CVE <b>was added to KEV</b> on ${c.kev_date}.` : `<b>Hindsight:</b> not added to KEV within the label window.`) : `Outcome hidden (backtest honesty). <a href="#" id="c-rev">Reveal</a>`}</div></div>`;
    const rv = $("#c-rev"); if (rv) rv.onclick = e => { e.preventDefault(); ST.hindsight = true; select(id); };
    if (c.stack_explanation) {
      const s = c.stack_explanation;
      $("#c-detail .card").insertAdjacentHTML("beforeend", `<h3>Final probability: EPSS stacker</h3><p class="sub">Exact Shapley contributions for the three stacker inputs. Baseline ${nf(s.baseline,5)} plus contributions equals ${nf(s.output,5)}. Stored score difference: ${nf(s.stored_score_difference,5)}.</p><ul>${s.contrib.map(x=>`<li>${esc(x.group)}: ${x.delta>=0?"+":""}${nf(x.delta,5)}</li>`).join("")}</ul>`);
    }
  };
  $("#c-q").oninput = debounce(() => { page = 0; load(); }, 250);
  $$("#c-sort .chip").forEach(ch => ch.onclick = () => { sort = ch.dataset.s; page = 0; $$("#c-sort .chip").forEach(x => x.classList.toggle("on", x === ch)); load(); });
  const d = await load(); if (d.rows[0]) select(d.rows[0].cve_id);
};

/* Data provenance, shown on the data page. */
function sourcesCard(ds) {
  const src = ds?.sources;
  if (!src) return `<div class="callout mt"><b>Synthetic data.</b> A generator with the real schema, so the pipeline can be shown offline. The real study (NVD, CISA KEV and EPSS downloads) is served with <span class="mono">python server.py --dataset real</span>.</div>`;
  const rows = [["NVD (CVE records, CVSS, CPE)", `${nf(src.nvd.cves)} CVEs published ${src.nvd.published_from} → ${src.nvd.published_to}; downloaded ${src.nvd.downloaded}`],
    ["CISA KEV (label)", `catalog ${esc(src.kev.catalog_version)} (released ${src.kev.released}), ${nf(src.kev.entries)} entries`],
    ["EPSS (FIRST)", `${src.epss.snapshots} snapshots ${src.epss.first} → ${src.epss.last}; known at decision time for ${nf(src.epss.known_share * 100, 1)}% of CVEs`],
    ["NVD version ranges", `${nf(src.version_ranges.rows)} ranges for the 40 supported products (version-aware uploads)`]];
  return `<div class="card mt"><h3>Data sources</h3><p class="sub">${esc(src.label)}. ${esc(src.censoring)}.</p><div class="tw" style="max-height:none"><table><tbody>${rows.map(([k, v]) => `<tr><td><b>${k}</b></td><td>${v}</td></tr>`).join("")}</tbody></table></div></div>`;
}
