/* Overview (#/intro): the scroll story. Hero ranking, the model architecture (story-model.js), the exposure relief (atlas.js),
   backtest results, a live budget slider and the limits. Every number comes from the same JSON API as the other pages.
   Scroll work runs only while the story is on screen: route() calls Story.leave() before another page is drawn. */
const MODEL_NAMES = { logreg: "Logistic regression", decision_tree: "Decision tree", random_forest: "Random forest", gradient_boosting: "Gradient boosting",
  xgboost: "XGBoost", rf_bert: "RF + CySecBERT", xgboost_bert: "XGBoost + CySecBERT", bert_logreg: "CySecBERT probe" };

window.Story = (() => {
  const clamp = (v, a = 0, b = 1) => Math.min(b, Math.max(a, v));
  /* Story charts stress one comparison: our plan in the accent, the fair baseline in light grey, the rest in dark grey. */
  const TONE = { ml_ilp: "var(--acc)", epss_ilp: "var(--bar-2)" }, tone = k => TONE[k] || "var(--bar-1)";
  const NOTE = { random: "blind picks", cvss_sorted: "today's common practice", epss_sorted: "public predictor, no optimizer", epss_ilp: "fair baseline: same optimizer",
    ml_greedy: "our model, benefit ÷ cost", ml_ilp: "our model, exact optimum", ml_nsga2: "our model, genetic search" };
  const ORDER = ["random", "cvss_sorted", "epss_sorted", "epss_ilp", "ml_greedy", "ml_ilp", "ml_nsga2"];
  let root = null, io = null, hero = null, relief = null, words = [], queued = false;

  /* ---------- helpers ---------- */
  function splitHeadline(el) {
    const text = el.textContent;
    el.setAttribute("aria-label", text);
    el.innerHTML = text.split(/\s+/).map((w, i) => `<span class="w" aria-hidden="true"><span style="--wi:${i}">${esc(w)}</span></span>`).join(" ");
  }
  function countUp(el) {
    if (el.dataset.done) return; el.dataset.done = 1;
    const to = +el.dataset.to, d = +(el.dataset.d || 0), suf = el.dataset.suf || "";
    if (!Number.isFinite(to)) return;
    if (Motion.reduced()) { el.textContent = nf(to, d) + suf; return; }
    const t0 = performance.now();
    const tick = t => { const k = clamp((t - t0) / 600), e = 1 - Math.pow(1 - k, 4); el.textContent = nf(to * e, d) + suf; if (k < 1) requestAnimationFrame(tick); };
    requestAnimationFrame(tick);
  }
  const num = (v, d = 0, suf = "") => `<span data-to="${v}" data-d="${d}" data-suf="${suf}">${nf(0, d)}${suf}</span>`;
  const pageTop = el => el.getBoundingClientRect().top + scrollY;
  const jump = id => { const el = $("#" + id); if (el) scrollTo({ top: pageTop(el), behavior: Motion.reduced() ? "auto" : "smooth" }); };

  /* ---------- scroll ---------- */
  function update() {
    queued = false;
    if (!root?.isConnected) return;
    const vh = innerHeight, box = $("#s-hero", root), r = box.getBoundingClientRect(), hp = clamp(-r.top / Math.max(1, r.height - vh));
    box.style.setProperty("--hp", hp.toFixed(3));
    if (r.bottom > 0) hero?.update(hp);
    window.Arch?.update();
    const tops = words.map(w => w.getBoundingClientRect().top);
    words.forEach((w, i) => w.classList.toggle("lit", tops[i] < vh * .62));
    const ex = $("#s-exposure", root)?.getBoundingClientRect();
    if (ex && relief && ex.top < vh && ex.bottom > 0) relief.turn(clamp((vh - ex.top) / (vh + ex.height)));
  }
  const queue = () => { if (root && !queued) { queued = true; requestAnimationFrame(update); } };
  addEventListener("scroll", queue, { passive: true });
  addEventListener("resize", () => { hero?.resize(); queue(); });

  /* ---------- results: figures, race, discovery curve ---------- */
  function renderResults(D) {
    const rows = (D.compare?.summary || []).filter(r => Math.abs(r.budget_frac - .2) < 1e-9), by = Object.fromEntries(rows.map(r => [r.strategy, r]));
    const fixed = k => by[k]?.exposure_mean ?? by[k]?.coverage_mean, std = k => by[k]?.exposure_std ?? by[k]?.coverage_std;
    if (!rows.length) { $("#race").innerHTML = `<p class="note">The backtest results could not be loaded.</p>`; return; }
    const ml = fixed("ml_ilp"), ep = fixed("epss_ilp"), cv = fixed("cvss_sorted"), M = D.model?.metrics || {}, now = (D.strategies || []).find(s => s.strategy === "ml_ilp"), cvNow = (D.strategies || []).find(s => s.strategy === "cvss_sorted");
    $("#s-figs").innerHTML = figs([
      fig({ kind: "hind", href: "#/evidence", label: "Dangerous exposures fixed", value: nf(ml, 1), num: ml, unit: "%", better: "up", note: "",
        vs: [ep != null && { v: ep, label: "EPSS + ILP", mode: "pts" }, cv != null && { v: cv, label: "CVSS-sorted", mode: "pts" }], sub: `ML + ILP at a 20% budget, mean of ${nf(D.compare.n_inventories)} networks` }),
      M.planner?.pr_auc != null && fig({ kind: "model", href: "#/model", label: "Ranking quality, PR-AUC", value: nf(M.planner.pr_auc, 3), num: M.planner.pr_auc, better: "up", note: "",
        vs: [M.epss_baseline?.pr_auc != null && { v: M.epss_baseline.pr_auc, label: "EPSS alone", d: 3 }], sub: "held-out test year" }),
      now && fig({ kind: "plan", href: "#/planner", label: "Modelled risk removed now", value: nf(now.risk_removed_pct, 1), num: now.risk_removed_pct, unit: "%", better: "up", note: "",
        vs: [cvNow && { v: cvNow.risk_removed_pct, label: "CVSS-sorted", mode: "pts" }], sub: `loaded network, ${nf(now.n_selected)} patches in ${nf(now.cost_used, 0)} h` })], "s-tiles");
    const max = Math.min(100, Math.ceil(Math.max(...rows.map(r => fixed(r.strategy)), 10) / 10) * 10 + 10);
    $("#race").innerHTML = ORDER.filter(k => by[k]).map((k, i) => `<div class="lane ${k === "ml_ilp" ? "hi" : ""}"><span class="nm">${STRAT[k].name}<small>${NOTE[k]}</small></span>
      <span class="tr"><i style="--c:${tone(k)};--k:${i}" data-w="${fixed(k) / max * 100}"></i></span><span class="vv">${num(fixed(k), 1, "%")}</span></div>`).join("")
      + `<p class="note" style="margin:4px 0 0">Bars on a 0–${max}% scale · mean over ${nf(D.compare.n_inventories)} networks · higher is better</p>`;
    if (ml != null && ep != null && cv != null) $("#race-note").innerHTML = `ML + ILP fixes <b>${nf(ml, 1)}%</b> of the dangerous exposures: <b>${nf(Math.abs(ml - ep), 1)} points</b> ${ml >= ep ? "more" : "fewer"} than the same optimizer driven by EPSS (the fair comparison), and <b>${nf(Math.abs(ml - cv), 1)} points</b> ${ml >= cv ? "more" : "fewer"} than patching by CVSS. ± over networks: ${nf(std("ml_ilp"), 1)} vs ${nf(std("epss_ilp"), 1)}.`;

    const I = D.impact, wrap = $(".curve-wrap", root);
    if (!I?.series?.planner) { wrap.hidden = true; return; }
    const ks = I.ks, narrow = innerWidth < 700;   // phones: a smaller drawing keeps the axis text readable; the legend then carries the end values
    const W = narrow ? 400 : 800, H = narrow ? 300 : 340, L = narrow ? 40 : 56, R = narrow ? 12 : 120, T = 16, B = 44, xmax = ks[ks.length - 1], ymax = Math.ceil((I.positives || 150) / 50) * 50;
    const x = v => L + v / xmax * (W - L - R), y = v => H - B - v / ymax * (H - T - B);
    const series = [["Our model", I.series.planner, "var(--acc)"], ["EPSS alone", I.series.epss, "var(--bar-2)"], ["CVSS alone", I.series.cvss, "var(--bar-3)"]].filter(s => s[1]);
    const rnd = I.random || [];
    $("#curve-n").textContent = `${nf(I.n)} CVEs, ${nf(I.positives)} later exploited`;
    const grid = Array.from({ length: ymax / 50 + 1 }, (_, k) => k * 50).map(v => `<line class="grid" x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}"/><text x="${L - 10}" y="${y(v) + 4}" text-anchor="end">${nf(v)}</text>`).join("")
      + (narrow ? [0, .5, 1] : [0, .25, .5, .75, 1]).map(t => `<text x="${x(t * xmax)}" y="${H - B + 18}" text-anchor="${narrow && t === 1 ? "end" : "middle"}">${nf(t * xmax)}</text>`).join("");
    const path = pts => pts.map(([a, b], i) => `${i ? "L" : "M"}${x(a).toFixed(1)} ${y(b).toFixed(1)}`).join("");
    $("#curve").innerHTML = grid + `<line class="ax" x1="${L}" x2="${W - R}" y1="${H - B}" y2="${H - B}"/>`
      + (rnd.length ? `<path d="${path(rnd)}" fill="none" style="stroke:var(--bar-3)" stroke-width="1.5" stroke-dasharray="4 5"/>` : "")
      + series.map(([n, v, c]) => `<path class="ln" d="${path(v)}" style="stroke:${c}"/>${narrow ? "" : `<text class="end" x="${x(xmax) + 8}" y="${y(v[v.length - 1][1]) + 4}">${esc(n)} · ${nf(v[v.length - 1][1])}</text>`}`).join("")
      + `<text x="${(L + W - R) / 2}" y="${H - 4}" text-anchor="middle">CVEs reviewed, highest score first</text><line class="hover-line" id="hv" y1="${T}" y2="${H - B}" x1="-10" x2="-10"/>`;
    $("#curve").setAttribute("viewBox", `0 0 ${W} ${H}`);
    $$("#curve .ln").forEach(p => p.style.setProperty("--len", p.getTotalLength()));
    $("#curve-legend").innerHTML = series.map(([n, v, c]) => `<span><i style="background:${c}"></i>${n}${narrow ? ` · ${nf(v[v.length - 1][1])}` : ""}</span>`).join("") + (rnd.length ? `<span><i class="dash"></i>Random</span>` : "");
    const svg = $("#curve"), tip = document.createElement("div"); wrap.style.position = "relative"; tip.className = "tip"; tip.hidden = true; wrap.append(tip);
    svg.onpointermove = e => {
      const b = svg.getBoundingClientRect(), sx = (e.clientX - b.left) / b.width * W;
      if (sx < L || sx > W - R) { tip.hidden = true; return; }
      const val = (sx - L) / (W - L - R) * xmax; let i = 0; while (i < ks.length - 1 && ks[i + 1] <= val) i++;
      $("#hv").setAttribute("x1", x(ks[i])); $("#hv").setAttribute("x2", x(ks[i])); $("#hv").classList.add("on");
      tip.hidden = false; tip.innerHTML = `top ${nf(ks[i])}<br>${series.map(([n, v]) => `${n}: <b>${nf(v[i]?.[1])}</b>`).join("<br>")}`;
      tip.style.left = `${(x(ks[i]) / W) * b.width + svg.getBoundingClientRect().left - wrap.getBoundingClientRect().left}px`; tip.style.top = `${e.clientY - wrap.getBoundingClientRect().top}px`;
    };
    svg.onpointerleave = () => { tip.hidden = true; $("#hv").classList.remove("on"); };
  }

  /* ---------- try it: live re-planning on the loaded inventory ---------- */
  const planQuery = pct => ({ pct, inventory_id: ST.meta.inventory_id });
  function renderTry(D) {
    const out = $("#try-out"), input = $("#s-budget");
    const draw = list => {
      const by = Object.fromEntries(list.map(s => [s.strategy, s]));
      out.innerHTML = ORDER.filter(k => by[k]).map(k => `<div class="lane ${k === "ml_ilp" ? "hi" : ""}"><span class="nm">${STRAT[k].name}</span><span class="tr"><i style="--c:${tone(k)};width:${by[k].risk_removed_pct}%"></i></span><span class="vv">${nf(by[k].risk_removed_pct, 1)}%</span></div>`).join("")
        + `<p class="meta">Modelled risk removed (0–100%). ML + ILP: ${nf(by.ml_ilp?.n_selected)} patches, ${nf(by.ml_ilp?.cost_used, 0)} h, solved in ${nf(by.ml_ilp?.runtime_s, 2)} s · ${ST.meta.source === "upload" ? "your inventory" : "network"} of ${nf(ST.meta.hosts)} hosts and ${nf(ST.meta.patches)} patches</p>`;
    };
    if (D.strategies) draw(D.strategies); else out.innerHTML = `<p class="meta">The planners could not be reached. Move the slider to try again.</p>`;
    let timer, seq = 0;
    input.oninput = () => {
      $("#s-budget-out").textContent = `${input.value}%`;
      clearTimeout(timer); timer = setTimeout(async () => {
        const mine = ++seq; out.classList.add("busy");
        try { const list = await api("/api/strategies", planQuery(input.value)); if (mine === seq && out.isConnected) draw(list); }
        catch (e) { if (mine === seq && out.isConnected) { $(".try-err", out)?.remove(); out.insertAdjacentHTML("beforeend", `<p class="meta try-err">Could not re-plan: ${esc(e.message)}</p>`); } }
        finally { if (mine === seq) out.classList.remove("busy"); }
      }, 260);
    };
    $("#s-open-planner").onclick = () => { ST.pct = +input.value; ST.plan = null; ST.strategies = null; };   // carry the chosen budget into the planner
  }

  function renderLimits(D) {
    const lp = D.model?.later_period?.models || {}, meta = D.model?.metrics?._meta || {};
    const items = (REAL() ? [
      ["The 2024 test year chose nothing", `Models, thresholds and settings were chosen on ${(meta.selection_years || [2022, 2023]).join(" and ")} validation. 2024 was kept out of those choices.`],
      ["The historical study is not fully publication-time", "Frozen NVD records can include enrichment added after publication. Live CVEs are scored from their first NVD receipt by a separate receipt-aware model."],
      lp.legacy_planner && lp.epss && ["The frozen model fails on receipt-only 2025 data", `On Jan–Oct 2025 CVEs scored from original NVD receipts, the frozen planner reached PR-AUC ${nf(lp.legacy_planner.pr_auc, 3)} against EPSS ${nf(lp.epss.pr_auc, 3)}. That is why live records are routed to the receipt model.`],
      ["The networks are simulated", `The backtest runs real CVEs and real software on ${nf(D.compare?.n_inventories || 20)} generated inventories. A pilot on a real organisation's data has not been done yet.`],
      ["Modelled risk is not exploitation", "“Risk removed” is the model's own estimate. “Dangerous exposures fixed” is the check against CISA KEV."],
      ["KEV is a floor, not the truth", "KEV lists exploitation CISA has confirmed. A CVE missing from KEV may still be exploited."],
    ] : [
      ["This is the synthetic study", "CVE records, KEV labels and EPSS scores are generated with the real schema. Nothing here measures real-world accuracy."],
      ["The networks are simulated", `Strategies are compared on ${nf(D.compare?.n_inventories || 20)} generated inventories.`],
      ["Modelled risk is not exploitation", "“Risk removed” is the model's own estimate, not an observed outcome."],
    ]).filter(Boolean);
    $("#limit-list").innerHTML = items.map(([b, s], i) => `<li class="reveal" style="transition-delay:${Math.min(i, 5) * 50}ms"><b>${esc(b)}</b><span>${esc(s)}</span></li>`).join("");
  }

  const MORE = [["model", "Every metric, interval and candidate behind the probability, and a CVE explained feature by feature."],
    ["network", "Each host on a map you can turn, with a before and after view and a replayed breach."],
    ["pareto", "Greedy, the exact solver and the genetic search on the same budget."],
    ["upload", "Bring a CSV or an SBOM and get a justified patch list for your own hosts."],
    ["status", "How fresh the live data is and whether new CVEs still look like the training data."]];

  const html = () => `<div class="story">
  <section class="s-hero" id="s-hero"><div class="hero-stage">
    <canvas id="hero-canvas" aria-hidden="true"></canvas><div class="hero-axis" id="hero-axis" aria-hidden="true"></div>
    <div class="hero-copy">
      <h1 class="display split">Thousands of new CVEs. Which patch first?</h1>
      <p class="lede">A model reads each vulnerability on the day NVD publishes it and estimates the chance attackers exploit it within a year. An optimizer then spends a fixed number of patch hours where that risk is highest.</p>
      <div class="s-actions"><a class="cta" href="#/tool?s=planner">Open the planner</a>${REAL() ? `<button type="button" class="cta quiet" data-jump="s-arch">See how the model works</button>` : `<a class="cta quiet" href="#/model">See how the model works</a>`}</div>
      <dl class="hero-stats">
        <div id="hs-live-box"><dt>CVEs scored live</dt><dd id="hs-live">–</dd></div>
        <div><dt>CVEs in the study</dt><dd id="hs-study">–</dd></div>
        <div><dt>Later exploited (${REAL() ? "CISA KEV" : "synthetic labels"})</dt><dd id="hs-pos">–</dd></div>
      </dl>
    </div>
    <p class="hero-caption" id="hero-caption"></p>
    <div class="hero-legend" id="hero-legend" aria-hidden="true"><span><i class="c-cve"></i>A CVE from the test year</span><span><i class="c-kev"></i>Later exploited</span></div>
  </div></section>

  <section class="s-abstract" aria-label="Abstract"><p id="s-abstract"></p></section>

  ${REAL() ? `<section class="arch" id="s-arch" aria-label="The model architecture, step by step"><div class="arch-stage">
    <div class="arch-left"><div class="arch-copy" id="arch-copy" aria-live="polite"></div><nav class="arch-index" id="arch-index" aria-label="Architecture steps"></nav></div>
    <div class="arch-view"><svg id="arch-svg" viewBox="-80 -170 4180 1340" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Model architecture: CVE record, featurizer, CySecBERT text encoder, candidate models, XGBoost, EPSS stacker, patch planner and the live route"></svg></div>
  </div></section>` : "" /* the diagram is the real study's model; the synthetic one has no text encoder, stacker or live route */}

  <section class="s-exposure" id="s-exposure"><div class="s-exposure-stage">
    <div class="reveal"><h2 class="display">The same CVE is worth more on an exposed host</h2>
      <p class="lede">Before the optimizer spends an hour, each probability is multiplied by how critical the host is and how easily an attacker can reach it. Pick a tier, or drag the relief to turn it.</p>
      <ul class="s-weights">${ATLAS_TIERS.slice().reverse().map(t => `<li><span>${t.name}</span><b>× ${nf(ST.meta.weights?.[t.id], 2)}</b></li>`).join("")}</ul>
      <p class="note"><a href="#/network">Open the host risk map</a></p></div>
    ${coverMap()}
  </div></section>

  <section class="s-proof" id="s-results">
    <header class="sec-head reveal"><h2 class="display">Same patch budget, more of the dangerous exposures fixed</h2>
      <p class="lede">Simulated networks running ${REAL() ? "real software and CVEs from the 2024 test year" : "software and CVEs from the synthetic study"}. Every strategy gets 20% of the patch hours. A dangerous exposure is a host running a CVE that was later ${REAL() ? "confirmed by CISA as exploited" : "labelled as exploited"}.</p></header>
    <div class="s-figs reveal" id="s-figs"></div>
    <div class="race reveal" id="race" role="group" aria-label="Share of dangerous exposures fixed by each strategy"></div>
    <p class="note reveal" id="race-note"></p>
    <div class="curve-wrap reveal"><div class="curve-head"><h3>Exploited CVEs found as you work down each ranking</h3><p>Test year · <span id="curve-n"></span></p></div>
      <svg class="curve" id="curve" viewBox="0 0 800 340" role="img" aria-label="Exploited CVEs found against CVEs reviewed, for our model, EPSS and CVSS"></svg><div class="curve-legend" id="curve-legend"></div></div>
  </section>

  <section class="s-try" id="s-try">
    <header class="sec-head reveal"><h2 class="display">Drag the budget and every strategy re-plans</h2><p class="lede">Each change runs the planners on the server against the loaded network.</p></header>
    <div class="console reveal"><div class="console-ctl"><label for="s-budget">Patch budget, share of total effort</label><output id="s-budget-out" for="s-budget">20%</output>
      <input id="s-budget" type="range" min="2" max="60" step="1" value="20"><div class="ticks" aria-hidden="true"><span>2%</span><span>60%</span></div></div>
      <div class="console-out" id="try-out" aria-live="polite"></div>
      <a class="cta" id="s-open-planner" href="#/tool?s=planner">Open this budget in the planner</a></div>
  </section>

  <section class="s-limits" id="s-limits"><header class="sec-head reveal"><h2 class="display">What this does not claim</h2></header><ol class="limit-list" id="limit-list"></ol></section>

  <section class="s-more" id="s-more"><header class="sec-head reveal"><h2 class="display">Go deeper</h2></header>
    <ul class="s-links">${MORE.map(([id, line]) => `<li><a href="#/${id}"><b>${esc(PAGES[id].nav)}</b><span>${line}</span><i aria-hidden="true">→</i></a></li>`).join("")}</ul></section>
  <footer class="s-foot"><p>The Triage Bulletin. Applied Machine Learning project, IS353IA, RV College of Engineering.</p><p class="mono" id="foot-meta"></p></footer>
</div>`;

  function leave() {
    io?.disconnect(); hero?.dispose(); window.Arch?.reset();
    io = hero = relief = root = null; words = [];
  }

  async function render(view, token) {
    leave();
    view.innerHTML = html();
    const mine = root = $(".story", view), here = () => mine === root && mine.isConnected && token === _routeToken;
    $$(".split", mine).forEach(splitHeadline);
    mine.addEventListener("click", e => { const b = e.target.closest("[data-jump]"); if (b) jump(b.dataset.jump); });
    relief = bindAtlas($(".atlas", mine), ST.meta.weights);
    io = new IntersectionObserver(es => es.forEach(e => {
      if (!e.isIntersecting) return;
      e.target.classList.add("in"); io?.unobserve(e.target);
      $$("[data-to]", e.target).forEach(countUp);
      $$("[data-w]", e.target).forEach(i => i.style.width = i.dataset.w + "%");
    }), { threshold: .15 });
    requestAnimationFrame(() => $$(".s-hero .split", mine).forEach(el => el.classList.add("in")));

    $$(".sec-head.reveal, .s-exposure .reveal", mine).forEach(el => io.observe(el));   // headings do not wait for the planners

    const names = ["data", "model", "health", "compare", "impact", "strategies", "plan", "randomPlan"];
    const res = await Promise.allSettled([api("/api/data"), api("/api/model"), api("/api/health"), api("/api/compare"), REAL() ? api("/api/impact") : null,
      api("/api/strategies", planQuery(20)), api("/api/plan", { strategy: "ml_ilp", ...planQuery(20) }), api("/api/plan", { strategy: "random", ...planQuery(20) })]);
    if (!here()) return;
    const D = Object.fromEntries(names.map((n, i) => [n, res[i].status === "fulfilled" ? res[i].value : null]));
    const failed = names.filter((n, i) => res[i].status === "rejected");
    D.meta = ST.meta;
    // an example patch that reads well: several CVEs and a combined chance that is neither tiny nor saturated
    const w = ST.meta.weights || {}, chance = r => r.benefit / (r.criticality * (w[r.exposure] || 1));
    D.patchRow = (D.plan?.plan || []).find(r => r.n_cves >= 4 && r.n_cves <= 80 && chance(r) > .25 && chance(r) < .92) || D.plan?.plan?.[0];

    const live = D.health?.live, total = D.data?.total, pos = D.data?.positives;
    if (!live) $("#hs-live-box").remove();
    [["#hs-live", live?.cves], ["#hs-study", total], ["#hs-pos", pos]].forEach(([s, v]) => { const el = $(s); if (el && v != null) { el.dataset.to = v; countUp(el); } });
    const abstract = $("#s-abstract");
    abstract.textContent = total && pos ? `Of the ${nf(total)} CVEs in this study, ${nf(pos)} were later exploited. That is ${nf(pos / total * 100, 1)}%. A severity score alone does not say which ones, and no team has the hours to patch everything.`
      : "Few published CVEs are ever exploited. A severity score alone does not say which ones, and no team has the hours to patch everything.";
    words = Motion.splitWords(abstract, "lw");
    if (Motion.reduced()) { words.forEach(x => x.classList.add("lit")); words = []; }

    renderResults(D); renderTry(D); renderLimits(D);
    $("#foot-meta").textContent = [ST.meta.model?.data, ST.meta.model?.sources?.kev?.catalog_version && `KEV ${ST.meta.model.sources.kev.catalog_version}`,
      live?.model_sha256 && `model ${live.model_sha256.slice(0, 12)}`, failed.length && `unavailable: ${failed.join(", ")}`].filter(Boolean).join(" · ");
    $$(".reveal:not(.in)", mine).forEach(el => io.observe(el));
    if (REAL()) await window.Arch?.build(D);
    if (!here()) return;
    update();
    if (!D.impact?.series?.planner) { $("#hero-legend").remove(); $("#hero-canvas").remove(); mine.classList.add("no-scene"); return; }
    try {
      const scene = await import("/story-hero.js");
      if (!here()) return;
      hero = scene.mountHero($("#hero-canvas"), $("#hero-axis"), $("#hero-caption"), D.impact);
      update();
    } catch (e) { console.warn("Hero scene unavailable:", e.message); $("#hero-legend")?.remove(); mine.classList.add("no-scene"); }
  }
  new MutationObserver(() => { hero?.theme(); }).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  return { render, leave, jump, clamp };
})();
PAGES.intro.render = Story.render;
