/* Signal Path: live data, the hero and results sections and the scroll engine (the model diagram is in signal-arch.js). No framework, no build step.
   Every number comes from the same JSON API the full app uses. */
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

/* ---------- scroll ---------- */
let ticking = false;
function onScroll() {
  ticking = false;
  const vh = innerHeight, doc = document.documentElement;
  doc.style.setProperty("--page", clamp(scrollY / Math.max(1, doc.scrollHeight - vh)).toFixed(4));
  const hero = $("#hero"), hr = hero.getBoundingClientRect();
  const hp = clamp(-hr.top / Math.max(1, hr.height - vh));
  hero.style.setProperty("--hp", hp.toFixed(3)); window.SIGNAL.hp = hp;
  window.Arch?.update();
  $$(".bar-nav a").forEach(l => { const s = $(l.getAttribute("href")); if (!s) return; const r = s.getBoundingClientRect(); l.classList.toggle("on", r.top < vh * .4 && r.bottom > vh * .4); });
}
addEventListener("scroll", () => { if (!ticking) { ticking = true; requestAnimationFrame(onScroll); } }, { passive: true });
addEventListener("resize", () => { if (!ticking) { ticking = true; requestAnimationFrame(onScroll); } });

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

  const h = D.health, live = h?.live, rf = h?.refresh;
  const tone = !h ? "bad" : h.status !== "ok" || rf?.stale || rf?.state === "failed" ? "bad" : (rf?.warnings || []).length || (h.receipt_drift || h.drift)?.drift_detected ? "warn" : "good";
  $("#live-pill").dataset.tone = tone;
  $("#live-text").textContent = !h ? "Server offline" : live?.refreshed_at ? `Live · ${Math.max(0, Math.round((Date.now() - new Date(live.refreshed_at)) / 36e5))} h ago` : "Live";
  [["#hs-live", live?.cves], ["#hs-study", D.data?.total], ["#hs-pos", D.data?.positives]].forEach(([s, v]) => { const el = $(s); if (v != null) { el.dataset.to = v; countUp(el); } });

  await window.Arch?.build(D); renderProof(D); renderTry(D); renderLimits(D); onScroll();
  $("#foot-meta").textContent = [D.meta?.model?.data, D.meta?.model?.sources?.kev?.catalog_version && `KEV ${D.meta.model.sources.kev.catalog_version}`,
    live?.model_sha256 && `model ${live.model_sha256.slice(0, 12)}`, failed.length && `unavailable: ${failed.join(", ")}`].filter(Boolean).join(" · ");

  const io = new IntersectionObserver(es => es.forEach(e => { if (!e.isIntersecting) return; e.target.classList.add("in"); io.unobserve(e.target);
    $$("[data-to]", e.target).forEach(countUp);
    $$("[data-w]", e.target).forEach(i => i.style.width = i.dataset.w + "%"); }), { threshold: .2 });
  $$(".reveal, .split").forEach(el => io.observe(el));
  $$(".hero .split").forEach(el => requestAnimationFrame(() => el.classList.add("in")));
}
boot();
