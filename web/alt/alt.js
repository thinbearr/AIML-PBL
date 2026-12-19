/* Signal Path: live data, the six-module architecture board and the scroll engine. No framework, no build step.
   Every number comes from the same JSON API the classic site uses. */
const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const nf = (v, d = 0) => v == null || !Number.isFinite(+v) ? "–" : Number(v).toLocaleString("en-US", { minimumFractionDigits: d, maximumFractionDigits: d });
const clamp = (v, a = 0, b = 1) => Math.min(b, Math.max(a, v));
const REDUCED = matchMedia("(prefers-reduced-motion: reduce)").matches;
window.SIGNAL = { hp: 0 };   // hero scroll progress, read by hero.js

async function api(path, q = {}) {
  const u = new URL(path, location.origin);
  for (const k in q) u.searchParams.set(k, q[k]);
  const r = await fetch(u), j = await r.json();
  if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
  return j;
}
const STRAT = {
  random: ["Random", "var(--bar)", "blind picks"], cvss_sorted: ["CVSS-sorted", "var(--bar)", "today's common practice"],
  epss_sorted: ["EPSS-sorted", "var(--bar)", "public predictor, no optimizer"], epss_ilp: ["EPSS + ILP", "var(--bar2)", "fair baseline: same optimizer"],
  ml_greedy: ["ML + Greedy", "var(--bar)", "our model, benefit ÷ cost"], ml_ilp: ["ML + ILP", "var(--sig)", "our model, exact optimum"],
  ml_nsga2: ["ML + NSGA-II", "var(--bar)", "our model, genetic search"],
};
const ORDER = ["random", "cvss_sorted", "epss_sorted", "epss_ilp", "ml_greedy", "ml_ilp", "ml_nsga2"];
const MODEL_NAMES = { logreg: "Logistic regression", decision_tree: "Decision tree", random_forest: "Random forest", gradient_boosting: "Gradient boosting",
  xgboost: "XGBoost", rf_bert: "RF + CySecBERT", xgboost_bert: "XGBoost + CySecBERT", bert_logreg: "CySecBERT probe" };

/* ---------- small helpers ---------- */
function splitWords(el) {
  let i = 0;
  const wrap = node => [...node.childNodes].map(n => {
    if (n.nodeType === 3) return n.textContent.split(/(\s+)/).map(t => /^\s+$/.test(t) || !t ? t : `<span class="w"><span style="--wi:${i++}">${esc(t)}</span></span>`).join("");
    return `<${n.tagName.toLowerCase()}>${wrap(n)}</${n.tagName.toLowerCase()}>`;
  }).join("");
  el.setAttribute("aria-label", el.textContent);
  el.innerHTML = wrap(el);
  $$(".w", el).forEach(w => w.setAttribute("aria-hidden", "true"));
}
function countUp(el) {
  if (el.dataset.done) return; el.dataset.done = 1;
  const to = +el.dataset.to, d = +(el.dataset.d || 0), suf = el.dataset.suf || "";
  if (!Number.isFinite(to)) return;
  if (REDUCED) { el.textContent = nf(to, d) + suf; return; }
  const t0 = performance.now(), dur = 600;
  const tick = t => { const k = clamp((t - t0) / dur), e = 1 - Math.pow(1 - k, 4); el.textContent = nf(to * e, d) + suf; if (k < 1) requestAnimationFrame(tick); };
  requestAnimationFrame(tick);
}
const num = (v, d = 0, suf = "") => `<span data-to="${v}" data-d="${d}" data-suf="${suf}">${nf(0, d)}${suf}</span>`;
const pi = (i, html, cls = "") => `<div class="pi ${cls}" style="--i:${i}">${html}</div>`;
const feature = f => {
  const V = { av: ["Attack vector", { N: "network", A: "adjacent", L: "local", P: "physical" }], ac: ["Attack complexity", { L: "low", H: "high" }],
    pr: ["Privileges required", { N: "none", L: "low", H: "high" }], ui: ["User interaction", { N: "none", R: "required" }], s: ["Scope", { U: "unchanged", C: "changed" }],
    c: ["Confidentiality impact", { H: "high", L: "low", N: "none" }], i: ["Integrity impact", { H: "high", L: "low", N: "none" }], a: ["Availability impact", { H: "high", L: "low", N: "none" }] };
  const [k, v] = f.split("_");
  if (V[k] && V[k][1][v]) return `${V[k][0]}: ${V[k][1][v]}`;
  if (f.startsWith("tf_")) return `Description word “${f.slice(3)}”`;
  if (f.startsWith("cwe_")) return `CWE-${f.slice(4)}`;
  return { n_refs: "Number of references", vendor_freq: "Vendor frequency", product_freq: "Product frequency", epss: "EPSS score" }[f] || f.replace(/_/g, " ");
};

/* ---------- the six modules ---------- */
function buildSteps(D) {
  const m = D.model?.metrics || {}, meta = D.meta?.model || {}, src = meta.sources || {}, data = D.data || {};
  const splits = data.splits || [], tm = meta.text_model || {};
  const live = D.health?.live || {}, rd = D.health?.receipt_drift || D.health?.drift;
  const strat = Object.fromEntries((D.strategies || []).map(s => [s.strategy, s]));
  const sum20 = Object.fromEntries((D.compare?.summary || []).filter(r => Math.abs(r.budget_frac - .2) < 1e-9).map(r => [r.strategy, r]));
  const imp = (D.model?.importance || []).slice(0, 6), impMax = Math.max(...imp.map(x => x.importance), 1e-9);
  const cand = Object.keys(MODEL_NAMES).filter(k => m[k]?.selection_score != null).sort((a, b) => m[b].selection_score - m[a].selection_score);
  const scoreMax = Math.max(...cand.map(k => m[k].selection_score), 1e-9);
  const P = D.patch, pr = D.patchRow, w = D.meta?.weights || {};
  const g = pr ? clamp(pr.benefit / (pr.criticality * (w[pr.exposure] || 1))) : 0;
  const rate = data.total ? data.positives / data.total : 0;

  return [
    { chip: "Sources", kicker: "Module 01 · Ingest", title: "Three public feeds, one label",
      body: `Every CVE published by NVD from ${esc(src.nvd?.published_from || "2020-11")} to ${esc(src.nvd?.published_to || "2024-12")} is joined with CISA's Known Exploited Vulnerabilities catalog and FIRST's EPSS scores.`,
      rule: `A CVE counts as <b>exploited</b> if CISA adds it to KEV within <b>${nf(data.label_window || 365)} days</b> of publication.`,
      panel: `<div class="panel-grid">
        ${pi(0, `<div class="cell src" style="--c:var(--bar2)"><span class="tag">NVD</span><div class="big">${num(src.nvd?.cves ?? data.total)}</div><p class="sub">CVE records with CVSS, CWE, vendor, product, references and description</p></div>`, "span-4")}
        ${pi(1, `<div class="cell src" style="--c:var(--kev);--c2:var(--kev)"><span class="tag">CISA KEV</span><div class="big">${num(src.kev?.entries)}</div><p class="sub">confirmed exploited vulnerabilities, catalog ${esc(src.kev?.catalog_version || "")}</p></div>`, "span-4")}
        ${pi(2, `<div class="cell src" style="--c:var(--bar2)"><span class="tag">EPSS</span><div class="big">${num(src.epss?.snapshots)}<small>snapshots</small></div><p class="sub">daily exploit-prediction scores, ${esc(src.epss?.first || "")} → ${esc(src.epss?.last || "")}</p></div>`, "span-4")}
        ${pi(3, `<div class="cell"><h4>Split by time, never shuffled</h4><div class="timeline">${splits.map((s, k) => `<div class="tl-${esc(s.split)}" style="--n:${s.n};--k:${k}">${esc(s.split)} · ${nf(s.n)}</div>`).join("")}</div>
          <p class="sub">${splits.map(s => `${esc(s.split)} ${esc(s.range)}: ${nf(s.pos)} exploited`).join(" · ")}</p></div>`, "span-7")}
        ${pi(4, `<div class="cell"><h4>How rare is exploitation?</h4><div class="big kev">1 in ${nf(rate ? 1 / rate : 0)}</div>
          <div class="dots" aria-hidden="true">${Array.from({ length: 200 }, (_, k) => `<i class="${k === 137 ? "kev" : ""}" style="--p:0"></i>`).join("")}</div>
          <p class="sub">${nf(data.positives)} of ${nf(data.total)} CVEs (${nf(rate * 100, 2)}%) were later exploited.</p></div>`, "span-5")}
      </div>` },

    { chip: "Features", kicker: "Module 02 · Featurize", title: "Only what is known on publication day",
      body: `Each CVE becomes a numeric vector the moment it appears. Anything learned later is kept out of the inputs, or the model would be grading itself with the answers.`,
      rule: `EPSS counts only if it was published <b>within 31 days</b>. KEV status is the <b>label</b>, never an input.`,
      panel: `<div class="panel-grid">
        ${pi(0, `<div class="cell"><h4>Inputs</h4><div class="tags">${[...(data.features || []), tm.encoder ? `CySecBERT text · ${nf(tm.dimensions)}→${nf(tm.pca_components)} dims` : "", "EPSS (≤ 31 days)"].filter(Boolean).map((t, k) =>
          `<span class="ftag" style="--k:${k};--dx:${(k % 2 ? 1 : -1) * (40 + k * 12)}px;--dy:${30 + k * 6}px">${esc(t)}</span>`).join("")}
          <span class="ftag no" style="--k:8;--dx:60px;--dy:40px">KEV status (that's the label)</span><span class="ftag no" style="--k:9;--dx:-50px;--dy:50px">EPSS after day 31</span></div>
          <p class="sub">${nf(m.xgboost?.features || 146)} numbers per CVE.</p></div>`, "span-7")}
        ${pi(1, `<div class="cell"><h4>What the chosen model leans on most</h4><div class="bars">${imp.map((x, k) =>
          `<div class="brow" style="--c:var(--bar2);--w:${x.importance / impMax * 100};--k:${k}"><span class="nm" title="${esc(x.feature)}">${esc(feature(x.feature))}</span><span class="tr"><i></i></span><span class="vv">${nf(x.importance, 3)}</span></div>`).join("")}</div>
          <p class="sub">XGBoost gain importance, top ${imp.length} of ${nf(m.xgboost?.features || 146)}.</p></div>`, "span-5")}
      </div>` },

    { chip: "Model", kicker: "Module 03 · Predict", title: "Pick the model on the past, test it on the future",
      body: `Eight candidate models compete on rolling validation (${(meta.selection_years || [2022, 2023]).join(" and ")}). The winner is stacked with EPSS and calibrated, so its output is a real probability: the chance this CVE is exploited within a year.`,
      rule: `The 2024 test score is <b>never</b> used to choose a model, threshold or setting.`,
      panel: `<div class="panel-grid">
        ${pi(0, `<div class="cell"><h4>Validation score (mean PR-AUC, ${(meta.selection_years || []).join(" + ")})</h4><div class="bars">${cand.map((k, i) =>
          `<div class="brow ${k === (meta.stress_experiment?.selected || "xgboost") ? "hi" : ""}" style="--c:${k === (meta.stress_experiment?.selected || "xgboost") ? "var(--sig)" : "var(--bar)"};--w:${m[k].selection_score / scoreMax * 100};--k:${i}"><span class="nm">${esc(MODEL_NAMES[k])}</span><span class="tr"><i></i></span><span class="vv">${nf(m[k].selection_score, 3)}</span></div>`).join("")}</div></div>`, "span-6")}
        ${pi(1, `<div class="cell"><h4>The deployed pipeline</h4><div class="stack">
          <div class="blk">${esc(MODEL_NAMES[m.planner?.base_model] || "XGBoost")}<b>${nf(m[m.planner?.base_model || "xgboost"]?.features || 146)}</b>inputs</div><span class="arrow">→</span>
          <div class="blk">+ EPSS<b>stack</b>logistic</div><span class="arrow">→</span>
          <div class="blk hot">P(exploit)<b>calibrated</b>on ${esc(meta.calibration_experiment?.validation_year || 2023)}</div></div>
          <h4 style="margin-top:20px">2024 test · PR-AUC (higher is better)</h4><div class="bars">${[["Our model", m.planner?.pr_auc, "var(--sig)", 1], ["EPSS alone", m.epss_baseline?.pr_auc, "var(--bar2)"], ["XGBoost alone", m.xgboost?.pr_auc, "var(--bar)"], ["CVSS alone", m.cvss_baseline?.pr_auc, "var(--bar)"]].map(([n, v, c, hi], k) =>
            `<div class="brow ${hi ? "hi" : ""}" style="--c:${c};--w:${(v || 0) / Math.max(m.planner?.pr_auc || 1, m.epss_baseline?.pr_auc || 0) * 100};--k:${k + 4}"><span class="nm">${esc(n)}</span><span class="tr"><i></i></span><span class="vv">${nf(v, 3)}</span></div>`).join("")}</div>
          <p class="sub">${nf(meta.n_test)} test CVEs, ${nf(meta.test_positives)} exploited. Recall in the top 100: ${nf((m.planner?.["recall@100"] || 0) * 100, 1)}% vs EPSS ${nf((m.epss_baseline?.["recall@100"] || 0) * 100, 1)}%.</p></div>`, "span-6")}
      </div>` },

    { chip: "Patch risk", kicker: "Module 04 · Aggregate", title: "From one CVE to one patch",
      body: `A patch usually fixes many CVEs on one host. Its value is the chance that at least one of them gets exploited, weighted by how important the host is and how exposed it sits.`,
      rule: `benefit = criticality × exposure × <b>(1 − Π(1 − p × impact))</b>`,
      panel: pr ? `<div class="panel-grid">
        ${pi(0, `<div class="cell"><h4>A real patch from the current plan</h4><div class="big" style="font-size:clamp(24px,2.4vw,36px)">${esc(pr.product)} <small>on ${esc(pr.host)}</small></div>
          <p class="sub">${nf(pr.n_cves)} CVEs · ${esc(pr.exposure)} host (weight ${nf(w[pr.exposure], 2)}) · criticality ${nf(pr.criticality)} · ${nf(pr.cost, 1)} h of work</p>
          <div class="formula" style="margin-top:14px"><span class="t">${nf(pr.criticality)}</span> × <span class="t">${nf(w[pr.exposure], 2)}</span> × <span class="t on">${nf(g, 3)}</span> = <b class="sig">${nf(pr.benefit, 2)}</b></div>
          <h4 style="margin-top:16px">Its ${nf(Math.min(25, P?.cves?.length || 0))} riskiest CVEs · brightness = p(exploit)</h4>
          <div class="dots" aria-hidden="true">${(P?.cves || []).slice(0, 25).map(c => `<i style="--p:${c.p_exploit}" title="${esc(c.cve_id)} p=${nf(c.p_exploit, 3)}"></i>`).join("")}</div></div>`, "span-7")}
        ${pi(1, `<div class="cell"><h4>Chance at least one is exploited</h4><div class="gauge" style="--g:${g};--len:283"><svg viewBox="0 0 200 110" aria-hidden="true"><path class="g-bg" d="M10 100 A90 90 0 0 1 190 100"/><path class="g-fg" d="M10 100 A90 90 0 0 1 190 100"/></svg>
          <div class="g-val"><div class="big">${num(g * 100, 1, "%")}</div></div></div>
          <p class="sub">Many small chances add up: ${nf(pr.n_cves)} CVEs with a highest single p of ${nf(pr.top_p, 2)} combine into ${nf(g * 100, 1)}%.</p></div>`, "span-5")}
      </div>` : `<p class="sub">The plan could not be loaded.</p>` },

    { chip: "Optimizer", kicker: "Module 05 · Optimize", title: "Spend the hours where the risk is",
      body: `With ${nf(D.meta?.patches)} candidate patches and a budget of 20% of the total effort, the planner chooses the set that removes the most modelled risk. ILP solves it exactly; NSGA-II also handles non-linear extras like attack paths and downtime.`,
      rule: `Prerequisites are respected: a patch is never picked <b>without the patch it depends on</b>.`,
      panel: `<div class="panel-grid">
        ${pi(0, `<div class="cell"><h4>Real patches from the 20% plan. The chosen ones move into the budget</h4><div class="knap" id="knap"><div class="pool"><span class="knap-label">Candidates</span></div><div class="bin"><span class="knap-label">20% budget</span><div class="bin-fill" style="--fill:0"></div></div></div></div>`, "span-7")}
        ${pi(1, `<div class="cell"><h4>Modelled risk removed at 20%</h4><div class="bars">${ORDER.filter(k => strat[k]).map((k, i) =>
          `<div class="brow ${k === "ml_ilp" ? "hi" : ""}" style="--c:${STRAT[k][1]};--w:${strat[k].risk_removed_pct};--k:${i}"><span class="nm">${STRAT[k][0]}</span><span class="tr"><i></i></span><span class="vv">${nf(strat[k].risk_removed_pct, 1)}%</span></div>`).join("")}</div>
          <p class="sub">ML + ILP picks ${nf(strat.ml_ilp?.n_selected)} patches in ${nf(strat.ml_ilp?.runtime_s, 2)} s. Modelled risk is the model's own estimate; the next section checks against reality.</p></div>`, "span-5")}
      </div>`, after: el => buildKnap($("#knap", el), D) },

    { chip: "Watch", kicker: "Module 06 · Monitor", title: "New CVEs every day. Is the world still the same?",
      body: `A daily refresh downloads new NVD records, KEV additions and EPSS scores and re-scores everything. A drift guard compares new records with the data the model learned from and routes them to the model that matches.`,
      rule: `Live records are scored by <b>${esc(live.model_route || "the receipt-aware model")}</b>.`,
      panel: `<div class="panel-grid">
        ${pi(0, `<div class="cell"><h4>Live catalogue</h4><div class="big">${num(live.cves)}<small>CVEs scored</small></div>
          <p class="sub">${nf(live.unlabelled)} still inside their 365-day window, so their outcome is not known yet. ${nf(live.withdrawn_cves)} rejected or withdrawn are kept out of plans.</p></div>`, "span-6")}
        ${pi(1, `<div class="cell"><h4>Drift guard</h4><div class="status" style="color:${!rd ? "var(--mut)" : !rd.drift_detected ? "#4cc38a" : rd.severity === "high" ? "#e5484d" : "var(--warn)"}"><i></i>${!rd ? "Not run" : rd.drift_detected ? `Shift: ${esc(rd.severity)}` : "No shift"}</div>
          <p class="sub">${(rd?.reasons || []).slice(0, 2).map(esc).join("<br>") || "New records look like the training data."}</p></div>`, "span-6")}
        ${pi(2, `<div class="cell"><h4>Feeds</h4><div class="feed">
          <div><span>CISA KEV release</span><span>${esc((live.kev_release || "").slice(0, 10) || "–")}</span></div>
          <div><span>Latest EPSS</span><span>${esc(live.epss_latest || "–")}</span></div>
          <div><span>Last refresh</span><span>${live.refreshed_at ? esc(new Date(live.refreshed_at).toLocaleString()) : "–"}</span></div>
          <div><span>Metadata corrections to study CVEs</span><span>${nf(live.corrected_study_cves)}</span></div></div></div>`, "span-12")}
      </div>` },
  ];
}

/* knapsack illustration: real patches. Those ML + ILP chose at 20% move into the budget bin as you scroll; patches it
   did not choose (taken from the random plan) stay behind. */
function buildKnap(host, D) {
  if (!host) return;
  const chosen = (D.plan?.plan || []).slice().sort((a, b) => b.ratio - a.ratio).filter((_, i) => i % 9 === 0).slice(0, 18);
  const inPlan = new Set((D.plan?.plan || []).map(r => r.patch_id));
  const skipped = (D.randomPlan?.plan || []).filter(r => !inPlan.has(r.patch_id)).slice(0, 12);
  const all = [...chosen.map(r => ({ r, in: true })), ...skipped.map(r => ({ r, in: false }))];
  const bmax = Math.max(...all.map(x => x.r.benefit), 1e-9);
  all.forEach((x, i) => { const s = (i * 7) % all.length; x.slot = s; });   // shuffled pool order
  host.insertAdjacentHTML("beforeend", all.map((x, i) => `<span class="pk" data-i="${i}" title="${esc(x.r.product)} on ${esc(x.r.host)} · benefit ${nf(x.r.benefit, 2)} · ${nf(x.r.cost, 1)} h${x.in ? "" : " · not chosen"}"
    style="--c:${x.in ? "var(--sig)" : "var(--bar)"};width:6.4%;height:${8 + 12 * x.r.benefit / bmax}%"></span>`).join(""));
  host.insertAdjacentHTML("afterend", `<p class="sub knap-key"><i style="--c:var(--sig)"></i>Chosen by ML + ILP <i style="--c:var(--bar)"></i>Not chosen · block height = benefit</p>`);
  host._items = all;
  host._place = sp => {
    const els = $$(".pk", host); let moved = 0;
    els.forEach((el, i) => {
      const x = all[i], j = chosen.indexOf(x.r), go = x.in && sp > 0.08 + j / chosen.length * 0.8;
      if (go) { moved++; const c = j % 6, row = Math.floor(j / 6); el.style.left = `${53 + c * 7.6}%`; el.style.top = `${88 - (row + 1) * 26}%`; el.style.opacity = 1; }
      else { const c = x.slot % 6, row = Math.floor(x.slot / 6); el.style.left = `${2 + c * 7.6}%`; el.style.top = `${14 + row * 16}%`; el.style.opacity = x.in || sp < .9 ? .9 : .35; }
    });
    $(".bin-fill", host).style.setProperty("--fill", Math.round(moved / Math.max(chosen.length, 1) * 85));
  };
  host._place(0);
}

/* ---------- architecture board: build + scroll ---------- */
let STEPS = [], current = -1, flat = false;
function renderArch(D) {
  STEPS = buildSteps(D);
  $("#chips").innerHTML = STEPS.map((s, i) => `<li><button class="chip" data-i="${i}" aria-label="Module ${i + 1}: ${esc(s.chip)}"><span class="chip-node">${String(i + 1).padStart(2, "0")}</span><span class="chip-name">${esc(s.chip)}</span></button></li>`).join("");
  $("#steps").innerHTML = STEPS.map((s, i) => `<article class="step" data-i="${i}" aria-labelledby="step-h-${i}">
    <div class="step-copy"><p class="kicker">${esc(s.kicker)}</p><h3 id="step-h-${i}">${s.title}</h3><p>${s.body}</p><p class="rule">${s.rule}</p></div>
    <div class="step-panel">${s.panel}</div></article>`).join("");
  $$(".step").forEach((el, i) => STEPS[i].after?.(el));
  $$(".chip").forEach(b => b.onclick = () => {
    const i = +b.dataset.i, el = $$(".step")[i];
    if (flat) { el.scrollIntoView({ behavior: REDUCED ? "auto" : "smooth", block: "start" }); return; }
    const a = $("#arch"), total = a.offsetHeight - innerHeight;
    scrollTo({ top: a.offsetTop + (i + 0.35) / STEPS.length * total, behavior: REDUCED ? "auto" : "smooth" });
  });
  layout();
}
function drawWires() {
  const rail = $(".arch-rail"), svg = $("#wires"), r = rail.getBoundingClientRect();
  if (!r.width) return;
  svg.setAttribute("viewBox", `0 0 ${r.width} ${r.height}`);
  const pts = $$(".chip-node").map(n => { const b = n.getBoundingClientRect(); return [b.left - r.left + b.width / 2, b.top - r.top + b.height / 2, b.width / 2 + 8]; });
  svg.innerHTML = pts.slice(0, -1).map(([x, y, h], i) => {
    const [x2, y2, h2] = pts[i + 1], a = x + h, b = x2 - h2, mid = (a + b) / 2;
    const d = `M${a} ${y} C${mid} ${y - 16}, ${mid} ${y2 + 16}, ${b} ${y2}`;
    return `<path class="wire-base" d="${d}"/><path class="wire-lit" data-w="${i}" d="${d}"/>`;
  }).join("");
  $$(".wire-lit", svg).forEach(p => { const L = p.getTotalLength(); p.style.strokeDasharray = `${L} ${L}`; p.style.strokeDashoffset = L; p._L = L; });
}
function setStep(i) {
  if (i === current) return;
  current = i;
  $$(".step").forEach((el, k) => el.classList.toggle("on", k === i));
  $$(".chip").forEach((c, k) => { c.classList.toggle("on", k === i); c.classList.toggle("done", k < i); c.setAttribute("aria-current", k === i ? "step" : "false"); });
  if (i >= 0) $$("[data-to]", $$(".step")[i]).forEach(countUp);
}
function layout() {
  flat = matchMedia("(max-width:900px)").matches;
  const a = $("#arch");
  a.style.height = flat ? "" : `${STEPS.length * 115 + 40}vh`;
  if (flat) { current = -2; $$(".step").forEach(el => el.classList.remove("on")); }
  drawWires(); onScroll();
}
function scrub(el, sp) {
  el.style.setProperty("--sp", sp.toFixed(3));
  $("#knap", el)?._place?.(sp);
}

let ticking = false;
function onScroll() {
  ticking = false;
  const vh = innerHeight, doc = document.documentElement;
  doc.style.setProperty("--page", clamp(scrollY / Math.max(1, doc.scrollHeight - vh)).toFixed(4));
  const hero = $("#hero"), hr = hero.getBoundingClientRect();
  const hp = clamp(-hr.top / Math.max(1, hr.height - vh));
  hero.style.setProperty("--hp", hp.toFixed(3)); window.SIGNAL.hp = hp;
  const a = $("#arch"), ar = a.getBoundingClientRect(), n = STEPS.length;
  if (!n) return;
  if (!flat) {
    const p = clamp(-ar.top / Math.max(1, ar.height - vh)), f = p * n, i = Math.min(n - 1, Math.floor(f));
    setStep(ar.top > vh * .5 ? -1 : i);
    const el = $$(".step")[i]; if (el) scrub(el, REDUCED ? 1 : clamp((f - i) * 1.25));
    $$(".step").forEach((s, k) => { if (k < i) s.style.setProperty("--sp", 1); });
    $$(".wire-lit").forEach(w => { const k = +w.dataset.w; w.style.strokeDashoffset = w._L * (1 - clamp((f - k - .55) * 2.2)); });
  } else {
    let active = -1;
    $$(".step").forEach((el, k) => {
      const r = el.getBoundingClientRect();
      if (r.top < vh * .82 && !el.classList.contains("seen")) { el.classList.add("seen"); $$("[data-to]", el).forEach(countUp); }
      const panel = $(".step-panel", el).getBoundingClientRect();
      scrub(el, REDUCED ? 1 : clamp((vh * .95 - panel.top) / (panel.height * .9 + 1)));
      if (r.top < vh * .5) active = k;
    });
    $$(".chip").forEach((c, k) => { c.classList.toggle("on", k === active); c.classList.toggle("done", k < active); });
    $$(".wire-lit").forEach(w => { const k = +w.dataset.w; w.style.strokeDashoffset = k < active ? 0 : w._L; });
  }
  $$(".bar-nav a").forEach(l => { const s = $(l.getAttribute("href")); if (!s) return; const r = s.getBoundingClientRect(); l.classList.toggle("on", r.top < vh * .4 && r.bottom > vh * .4); });
}
addEventListener("scroll", () => { if (!ticking) { ticking = true; requestAnimationFrame(onScroll); } }, { passive: true });
let rz; addEventListener("resize", () => { clearTimeout(rz); rz = setTimeout(layout, 120); });

/* ---------- results: race + discovery curve ---------- */
function renderProof(D) {
  const rows = (D.compare?.summary || []).filter(r => Math.abs(r.budget_frac - .2) < 1e-9);
  const by = Object.fromEntries(rows.map(r => [r.strategy, r]));
  const max = Math.ceil(Math.max(...rows.map(r => r.exposure_mean), 10) / 10) * 10 + 10;
  $("#race").innerHTML = ORDER.filter(k => by[k]).map((k, i) => `<div class="lane ${k === "ml_ilp" ? "hi" : ""}"><span class="nm">${STRAT[k][0]}<small>${STRAT[k][2]}</small></span>
    <span class="tr"><i style="--c:${STRAT[k][1]};--k:${i}" data-w="${by[k].exposure_mean / max * 100}"></i></span><span class="vv">${num(by[k].exposure_mean, 1, "%")}</span></div>`).join("")
    + `<p class="note" style="margin:4px 0 0">Bars on a 0–${max}% scale · mean over ${nf(D.compare?.n_inventories)} networks · higher is better</p>`;
  const ml = by.ml_ilp, ep = by.epss_ilp, cv = by.cvss_sorted;
  if (ml && ep && cv) $("#race-note").innerHTML = `ML + ILP fixes <b>${nf(ml.exposure_mean, 1)}%</b> of the dangerous exposures: <b>${nf(ml.exposure_mean - ep.exposure_mean, 1)} points</b> more than the same optimizer driven by EPSS (the fair comparison), and <b>${nf(ml.exposure_mean - cv.exposure_mean, 1)} points</b> more than patching by CVSS. ± over networks: ${nf(ml.exposure_std, 1)} vs ${nf(ep.exposure_std, 1)}.`;
  // discovery curve
  const I = D.impact; if (!I) return;
  const ks = I.ks, W = 800, H = 340, L = 56, R = 120, T = 16, B = 40, xmax = ks[ks.length - 1], ymax = Math.ceil((I.positives || 150) / 50) * 50;
  const x = v => L + v / xmax * (W - L - R), y = v => H - B - v / ymax * (H - T - B);
  const series = [["Our model", I.series.planner, "var(--sig)"], ["EPSS alone", I.series.epss, "var(--bar2)"], ["CVSS alone", I.series.cvss, "#5b6475"]];
  const rnd = (I.random || []).map(([k, v]) => [k, v]);
  $("#curve-n").textContent = `${nf(I.n)} CVEs, ${nf(I.positives)} later exploited`;
  const grid = Array.from({ length: ymax / 50 + 1 }, (_, k) => k * 50).map(v => `<line class="grid" x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}"/><text x="${L - 10}" y="${y(v) + 4}" text-anchor="end">${nf(v)}</text>`).join("")
    + [0, .25, .5, .75, 1].map(t => `<text x="${x(t * xmax)}" y="${H - B + 22}" text-anchor="middle">${nf(t * xmax)}</text>`).join("");
  const path = pts => pts.map(([a, b], i) => `${i ? "L" : "M"}${x(a).toFixed(1)} ${y(b).toFixed(1)}`).join("");
  $("#curve").innerHTML = grid + `<line class="ax" x1="${L}" x2="${W - R}" y1="${H - B}" y2="${H - B}"/>`
    + (rnd.length ? `<path d="${path(rnd)}" fill="none" stroke="#4a5163" stroke-width="1.5" stroke-dasharray="4 5"/>` : "")
    + series.map(([n, v, c]) => `<path class="ln" d="${path(v)}" stroke="${c}"/><text class="end" x="${x(xmax) + 8}" y="${y(v[v.length - 1][1]) + 4}">${esc(n)} · ${nf(v[v.length - 1][1])}</text>`).join("")
    + `<text x="${(L + W - R) / 2}" y="${H - 4}" text-anchor="middle">CVEs reviewed, highest score first</text><line class="hover-line" id="hv" y1="${T}" y2="${H - B}" x1="-10" x2="-10"/>`;
  $$("#curve .ln").forEach(p => p.style.setProperty("--len", p.getTotalLength()));
  $("#curve-legend").innerHTML = series.map(([n, , c]) => `<span><i style="background:${c}"></i>${n}</span>`).join("") + `<span><i style="background:#4a5163"></i>Random</span>`;
  const svg = $("#curve"), wrap = $(".curve-wrap"); wrap.style.position = "relative";
  const tip = document.createElement("div"); tip.className = "tip"; tip.hidden = true; wrap.append(tip);
  svg.onpointermove = e => {
    const b = svg.getBoundingClientRect(), sx = (e.clientX - b.left) / b.width * W;
    if (sx < L || sx > W - R) { tip.hidden = true; return; }
    const val = (sx - L) / (W - L - R) * xmax; let i = 0; while (i < ks.length - 1 && ks[i + 1] <= val) i++;
    $("#hv").setAttribute("x1", x(ks[i])); $("#hv").setAttribute("x2", x(ks[i])); $("#hv").classList.add("on");
    tip.hidden = false; tip.innerHTML = `top ${nf(ks[i])}<br>${series.map(([n, v]) => `${n}: <b>${nf(v[i]?.[1])}</b>`).join("<br>")}`;
    tip.style.left = `${(x(ks[i]) / W) * b.width + svg.offsetLeft}px`; tip.style.top = `${e.clientY - wrap.getBoundingClientRect().top}px`;
  };
  svg.onpointerleave = () => { tip.hidden = true; $("#hv").classList.remove("on"); };
}

/* ---------- try it: live re-planning ---------- */
function renderTry(D) {
  const out = $("#try-out"), input = $("#budget");
  const draw = list => {
    const by = Object.fromEntries(list.map(s => [s.strategy, s]));
    out.innerHTML = ORDER.filter(k => by[k]).map(k => `<div class="lane ${k === "ml_ilp" ? "hi" : ""}"><span class="nm">${STRAT[k][0]}</span><span class="tr"><i style="--c:${STRAT[k][1]};width:${by[k].risk_removed_pct}%"></i></span><span class="vv">${nf(by[k].risk_removed_pct, 1)}%</span></div>`).join("")
      + `<p class="meta">Modelled risk removed (0–100%). ML + ILP: ${nf(by.ml_ilp?.n_selected)} patches, ${nf(by.ml_ilp?.cost_used, 0)} h, solved in ${nf(by.ml_ilp?.runtime_s, 2)} s · inventory of ${nf(D.meta?.hosts)} hosts and ${nf(D.meta?.patches)} patches.</p>`;
  };
  if (D.strategies) draw(D.strategies);
  let t, seq = 0;
  input.oninput = () => {
    $("#budget-out").textContent = `${input.value}%`;
    clearTimeout(t); t = setTimeout(async () => {
      const my = ++seq; out.classList.add("busy");
      try { const list = await api("/api/strategies", { pct: input.value }); if (my === seq) draw(list); }
      catch (e) { out.insertAdjacentHTML("beforeend", `<p class="meta kev">Could not re-plan: ${esc(e.message)}</p>`); }
      finally { if (my === seq) out.classList.remove("busy"); }
    }, 260);
  };
}

/* ---------- limits ---------- */
function renderLimits(D) {
  const lp = D.model?.later_period?.models || {}, meta = D.meta?.model || {};
  const items = [
    ["The 2024 test year chose nothing", `Models, thresholds and settings were chosen on ${(meta.selection_years || [2022, 2023]).join(" and ")} validation. 2024 was scored once, afterwards.`],
    ["The historical study is not fully publication-time", "Frozen NVD records can include enrichment added after publication. Live CVEs are scored from their first NVD receipt by a separate receipt-aware model."],
    lp.legacy_planner && lp.epss ? ["The frozen model fails on receipt-only 2025 data", `On Jan–Oct 2025 CVEs scored from original NVD receipts, the frozen planner reached PR-AUC ${nf(lp.legacy_planner.pr_auc, 3)} against EPSS ${nf(lp.epss.pr_auc, 3)}. That is why live records are routed to the receipt model.`] : null,
    ["The networks are simulated", "The backtest runs real CVEs and real software on 20 generated inventories. A pilot on a real organisation's data has not been done yet."],
    ["Modelled risk is not exploitation", "\u201CRisk removed\u201D is the model's own estimate. \u201CDangerous exposures fixed\u201D is the check against CISA KEV."],
    ["KEV is a floor, not the truth", "KEV lists exploitation CISA has confirmed. A CVE missing from KEV may still be exploited."],
  ].filter(Boolean);
  $("#limit-list").innerHTML = items.map(([b, s], i) => `<li class="reveal" style="transition-delay:${Math.min(i, 5) * 50}ms"><b>${esc(b)}</b><span>${esc(s)}</span></li>`).join("");
}

/* ---------- boot ---------- */
async function boot() {
  $$(".split").forEach(splitWords);
  const names = ["meta", "data", "model", "health", "compare", "impact", "strategies", "plan", "randomPlan"];
  const res = await Promise.allSettled([api("/api/meta"), api("/api/data"), api("/api/model"), api("/api/health"), api("/api/compare"), api("/api/impact"),
    api("/api/strategies", { pct: 20 }), api("/api/plan", { strategy: "ml_ilp", pct: 20 }), api("/api/plan", { strategy: "random", pct: 20 })]);
  const D = Object.fromEntries(names.map((n, i) => [n, res[i].status === "fulfilled" ? res[i].value : null]));
  const failed = names.filter((n, i) => res[i].status === "rejected");
  // an interesting example patch: several CVEs, a combined chance that is neither tiny nor saturated
  const w = D.meta?.weights || {};
  D.patchRow = (D.plan?.plan || []).find(r => r.n_cves >= 4 && r.n_cves <= 80 && (x => x > .25 && x < .92)(r.benefit / (r.criticality * (w[r.exposure] || 1)))) || D.plan?.plan?.[0];
  if (D.patchRow) try { D.patch = await api("/api/patch", { id: D.patchRow.patch_id, inventory_id: D.plan.inventory_id }); } catch { D.patch = null; }

  const h = D.health, live = h?.live, rf = h?.refresh;
  const tone = !h ? "bad" : h.status !== "ok" || rf?.stale || rf?.state === "failed" ? "bad" : (rf?.warnings || []).length || (h.receipt_drift || h.drift)?.drift_detected ? "warn" : "good";
  $("#live-pill").dataset.tone = tone;
  $("#live-text").textContent = !h ? "Server offline" : live?.refreshed_at ? `Live · ${Math.max(0, Math.round((Date.now() - new Date(live.refreshed_at)) / 36e5))} h ago` : "Live";
  [["#hs-live", live?.cves], ["#hs-study", D.data?.total], ["#hs-pos", D.data?.positives]].forEach(([s, v]) => { const el = $(s); if (v != null) { el.dataset.to = v; countUp(el); } });

  renderArch(D); renderProof(D); renderTry(D); renderLimits(D);
  $("#foot-meta").textContent = [D.meta?.model?.data, D.meta?.model?.sources?.kev?.catalog_version && `KEV ${D.meta.model.sources.kev.catalog_version}`,
    live?.model_sha256 && `model ${live.model_sha256.slice(0, 12)}`, failed.length && `unavailable: ${failed.join(", ")}`].filter(Boolean).join(" · ");

  const io = new IntersectionObserver(es => es.forEach(e => { if (!e.isIntersecting) return; e.target.classList.add("in"); io.unobserve(e.target);
    $$("[data-to]", e.target).forEach(countUp);
    $$("[data-w]", e.target).forEach(i => i.style.width = i.dataset.w + "%"); }), { threshold: .2 });
  $$(".reveal, .split").forEach(el => io.observe(el));
  $$(".hero .split").forEach(el => requestAnimationFrame(() => el.classList.add("in")));
}
boot();
