/* Core: state, API, shell, router, drawer, toast, guided demo engine. */
const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const ST = { meta: null, plan: null, strategies: null, pct: 20, strategy: "ml_ilp", dt: 25, deps: true, ext: false,
  batchDt: false, robustSigma: 0, haGroups: false, obj3: false, hindsight: false, notes: false, tour: null };
/* Each strategy keeps one colour everywhere (tokens in shell.css). */
const STRAT = {
  random: { name: "Random", color: "var(--s-random)", desc: "Lower bound. Picks patches blindly until the budget is spent." },
  cvss_sorted: { name: "CVSS-sorted", color: "var(--s-cvss)", desc: "What most teams do today: highest CVSS severity first." },
  epss_sorted: { name: "EPSS-sorted", color: "var(--s-epss-sorted)", desc: "Public exploit predictor: patches ranked by total EPSS, ignoring cost." },
  epss_ilp: { name: "EPSS + ILP", color: "var(--s-epss)", desc: "Same optimizer and risk model with EPSS in place of our model: the fair model-vs-model baseline." },
  ml_greedy: { name: "ML + Greedy", color: "var(--s-greedy)", desc: "Our risk model; ranks patches by benefit ÷ cost." },
  ml_ilp: { name: "ML + ILP", color: "var(--s-ilp)", desc: "Our risk model; exact optimum for the linear budget problem." },
  ml_nsga2: { name: "ML + NSGA-II", color: "var(--s-nsga)", desc: "Our risk model; genetic search, handles non-linear extensions." },
};
/* Scorers compared on the model pages: our model, EPSS, CVSS and chance use the same colours as their strategies. */
const SCORER = { model: "var(--s-ilp)", epss: "var(--s-epss)", cvss: "var(--s-cvss)", random: "var(--s-random)", base: "var(--s-nsga)", other: "var(--s-random)" };
const ICON = {
  home: "M3 11l9-8 9 8v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z",
  flow: "M4 6h6v4H4zM14 14h6v4h-6zM10 8h4a2 2 0 0 1 2 2v4",
  db: "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6",
  brain: "M9 4a3 3 0 0 0-3 3 3 3 0 0 0-2 5 3 3 0 0 0 3 5 3 3 0 0 0 5 1V5a3 3 0 0 0-3-1zM15 4a3 3 0 0 1 3 3 3 3 0 0 1 2 5 3 3 0 0 1-3 5 3 3 0 0 1-5 1",
  bug: "M8 8h8v8a4 4 0 0 1-8 0zM9 4l1.5 2M15 4l-1.5 2M4 10h4M16 10h4M4 16h4M16 16h4",
  net: "M12 4a2 2 0 1 0 0 .01zM5 19a2 2 0 1 0 0 .01zM19 19a2 2 0 1 0 0 .01zM12 6v6M12 12l-6 5M12 12l6 5",
  plan: "M9 11l3 3 8-8M4 12v7h14",
  gene: "M6 3c0 6 12 6 12 12M18 3c0 6-12 6-12 12M6 21c0-2 2-3 4-4M18 21c0-2-2-3-4-4",
  check: "M4 19V9M10 19V5M16 19v-7M22 19H2",
  bolt: "M13 2L4 14h7l-1 8 9-12h-7z",
  road: "M5 21V4M5 5h12l-2 4 2 4H5",
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM16 16l4.5 4.5",
  sun: "M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6l1.4 1.4M17 17l1.4 1.4M5.6 18.4L7 17M17 7l1.4-1.4M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z",
  moon: "M20 14.5A8 8 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5z",
  play: "M7 4l13 8-13 8z", note: "M5 4h14v16H5zM8 9h8M8 13h8M8 17h5", db2: "M12 4v16M4 12h16",
  clock: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2", pulse: "M3 12h4l2-6 4 12 2-6h6",
  eye: "M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z",
  lock: "M6 11h12v9H6zM8 11V8a4 4 0 0 1 8 0v3", server: "M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01",
  ruler: "M3 17L17 3l4 4L7 21zM7 13l2 2M10 10l2 2M13 7l2 2",
};
const ic = (k, s = 18) => `<svg width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${ICON[k]}"/></svg>`;

const bulletinMark = '<img src="/bulletin-mark.svg" width="24" height="24" alt="">';

async function api(path, params = {}, method = "GET", signal) {
  const u = new URL(path, location.origin);
  const options = {method, signal};
  if (method === "POST") {
    options.headers = {"Content-Type": "application/json"};
    options.body = JSON.stringify(params);
  } else {
    for (const k in params) u.searchParams.set(k, params[k]);
  }
  const r = await fetch(u, options), j = await r.json();
  if (r.status === 401 && j.login && typeof showSignIn === "function") showSignIn(path === "/api/login" ? "" : j.error);
  if (!r.ok) throw new Error(j.error || `Request failed (HTTP ${r.status})`);
  return j;
}
/* The served study: "real" (NVD + CISA KEV + EPSS) or "synthetic". Page copy follows it. */
const REAL = () => ST.meta?.dataset === "real";
const budgetPercent = value => Number(value.toFixed(2)).toString();
const planParams = () => ({ strategy: ST.strategy, pct: ST.pct, dt: ST.dt, deps: ST.deps ? 1 : 0, ext: ST.ext ? 1 : 0,
  batch_dt: ST.batchDt ? 1 : 0, robust_sigma: ST.robustSigma, ha_groups: ST.haGroups ? 1 : 0, obj3: ST.obj3 ? 1 : 0,
  inventory_id:ST.meta.inventory_id });
const plannerKeys = {pct:"pct", strategy:"strategy", dt:"dt", deps:"deps", ext:"ext",
  batch_dt:"batchDt", robust_sigma:"robustSigma", ha_groups:"haGroups", obj3:"obj3", hindsight:"hindsight"};
function plannerQuery() {
  const qs = new URLSearchParams();
  for (const [key, prop] of Object.entries(plannerKeys)) qs.set(key, typeof ST[prop] === "boolean" ? Number(ST[prop]) : ST[prop]);
  return qs;
}
function readPlannerQuery(qs) {
  for (const [key, prop] of Object.entries(plannerKeys)) {
    if (!qs.has(key)) continue;
    const value = qs.get(key), number = Number(value);
    if (prop === "strategy") { if (Object.hasOwn(STRAT, value)) ST[prop] = value; }
    else if (typeof ST[prop] === "boolean") { if (value === "0" || value === "1") ST[prop] = value === "1"; }
    else if (Number.isFinite(number) && value.trim() !== "") {
      if (prop === "pct") ST.pct = Math.min(40, Math.max(5, +number.toFixed(2)));
      if (prop === "dt") ST.dt = Math.min(60, Math.max(5, Math.round(number)));
      if (prop === "robustSigma") ST.robustSigma = number === .2 ? .2 : 0;
    }
  }
}
function writePlannerQuery(push = false) {
  const [path, rest = ""] = location.hash.split("?");
  const qs = new URLSearchParams(rest);
  for (const [key, value] of plannerQuery()) qs.set(key, value);
  if (path === "#/tool" && push) qs.set("s","planner");
  const next = path + "?" + qs.toString();
  if (next !== location.hash) history[push ? "pushState" : "replaceState"](null, "", next);
}
const plannerLink = (path, params = {}) => {
  const qs = plannerQuery();
  for (const [key, value] of Object.entries(params)) qs.set(key, value);
  return "#/" + path + "?" + qs.toString();
};
const debounce = (f, ms = 250) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => f(...a), ms); }; };
const pc = (v, d = 1) => nf(v, d) + "%";
function toast(msg) { const t = $("#toast"); t.textContent = msg; t.classList.add("on"); clearTimeout(t._t); t._t = setTimeout(() => t.classList.remove("on"), 2600); }

/* ---------- shared UI blocks ---------- */
function head(p) {
  const page = PAGES[window.HEADPAGE || location.hash.slice(2).split("?")[0]] || PAGES.intro;
  const notes = {
    model:["Calibration","A calibrated probability can be compared with the observed exploitation rate."],
    network:["Exposure","The exposure weight represents a host’s position in the simulated network."],
    planner:["Patch hours","The budget limits the combined effort of the selected patches."],
    pareto:["Pareto front","A plan is non-dominated if no alternative costs less or the same and removes at least as much risk, with one strict improvement."],
    evidence:["Coverage","The share of later-exploited host–CVE instances covered by a plan."],
    upload:["Unit of observation","One inventory row links a host to an installed software product."],
    roadmap:["Scope", REAL() ? "This evaluation uses real NVD, CISA KEV and EPSS records; hosts and patch costs are simulated." : "The current evaluation uses synthetic CVE and KEV records."]
  };
  const note = notes[page.id];
  return `<header class="sectionhead">
    <div><h1 class="title">${p.title}</h1><p class="lede">${p.lede}</p></div>
    ${note ? `<aside class="definition"><b>${note[0]}</b>${note[1]}</aside>` : ""}
  </header>`;
}
const metricNotes = {
  "CVEs in corpus":"Each record represents one vulnerability with a complete observation window.",
  "Exploited (label = 1)":"These vulnerabilities entered the study’s KEV records within one year of publication.",
  "Positive rate":"Divide the number of positive labels by the number of eligible vulnerabilities.",
  "Label window":"Every record gets this much follow-up time before its outcome is evaluated.",
  "RF PR-AUC":"Summarizes how well the forest retrieves later-exploited CVEs as the decision threshold varies.",
  "RF recall@100":"Of all positive test cases, this share appeared in the forest’s 100 highest-scored records.",
  "Brier (calibrated)":"The mean squared difference between the calibrated probability and the observed zero-or-one outcome. Smaller values indicate lower error.",
  "Test set":"These later records were held out when fitting and calibrating the model.",
  "Patches selected":"Each selected patch updates a single product on one host. Open a recommended patch to inspect its benefit and cost.",
  "Effort used":"The sum of hour costs for the selected patches. Dependencies and downtime limits can leave some budget unused.",
  "Modelled risk removed":"The share of initial network risk removed by the selected patches under the linear risk calculation.",
  "Later-exploited covered":"The share of host/product exposures to a later-exploited CVE that the plan patches; each fix counts once. The hindsight switch reveals the measured outcome.",
  "Planner model PR-AUC":"Summarizes how well the planner's probability retrieves later-exploited CVEs as the threshold varies (test year).",
  "Planner recall@100":"Of all positive test cases, this share appeared among the 100 highest-scored records.",
  "Data sources":"Where the vulnerability records, exploitation labels and EPSS scores come from, and when they were downloaded.",
  "Solve time":"Elapsed time for the selected strategy to compute this plan.",
  "Runtime":"Elapsed time for this optimizer run at the chosen population size and generation count.",
  "Hosts":"Distinct hosts retained in the matched inventory. Each can have several installed products.",
  "Products matched":"Distinct product names recognized after normalizing the uploaded software names.",
  "Open CVEs attached":"Distinct vulnerabilities associated with matched products. One CVE can affect several hosts.",
  "Candidate patches":"Each candidate combines a host and a product, and covers that product’s open CVEs on that host.",
  "Gap to ILP":"The relative shortfall of the selected genetic solution against the exact linear benchmark.",
  "Beats ILP by":"The improvement over the linear solver’s plan when scored on the extended objective."
};
/* ---------- figures (stat tiles) ----------
   Every number on the site is one of these kinds, and each kind has its own colour, icon and tag, so a model score
   never looks like a patch count:
     model  how well the model ranks / predicts        plan   what a patch plan achieves (modelled)
     hind   checked against later real exploitation    cost   hours, seconds, effort
     watch  monitoring of live data (drift, freshness)  count  sizes of data sets and inventories
     ref    a fixed setting or reference value       input  a public score of one CVE (CVSS, EPSS) */
const FIG_KIND = {
  model: ["brain", "Model quality"], plan: ["plan", "Plan outcome"], hind: ["eye", "Hindsight check"],
  cost: ["clock", "Effort and time"], watch: ["pulse", "Live monitoring"], count: ["db", "Volume"], ref: ["ruler", "Setting"], input: ["bug", "Public score"],
};
/* A signed difference against a named reference. Colour = direction × whether up is good; the arrow and words carry it too. */
function figDelta(v, ref, { label, better, mode = "abs", d = 3 } = {}) {
  if (!Number.isFinite(+v) || !Number.isFinite(+ref)) return "";
  const diff = v - ref, eps = Math.max(Math.abs(ref), 1e-9) * 1e-6;
  const dir = Math.abs(diff) <= eps ? 0 : Math.sign(diff);
  const tone = !dir ? "flat" : !better ? "neutral" : (dir > 0) === (better === "up") ? "good" : "bad";
  const mag = mode === "pts" ? `${nf(Math.abs(diff), 1)} pts` : mode === "rel" ? `${nf(Math.abs(diff) / Math.abs(ref || 1) * 100, 0)}%`
    : mode === "x" ? `${nf(v / ref, 1)}×` : nf(Math.abs(diff), d);
  const refText = mode === "pts" ? pc(ref, 1) : mode === "x" ? "" : nf(ref, d);
  const word = !dir ? "same as" : mode === "x" ? "of" : dir > 0 ? (mode === "rel" ? "more than" : "above") : (mode === "rel" ? "less than" : "below");
  const arrow = !dir ? "=" : dir > 0 ? "▲" : "▼";
  return `<span class="fig-delta ${tone}"><span class="ar" aria-hidden="true">${arrow}</span>${dir ? (mode === "x" ? mag : `${dir > 0 ? "+" : "−"}${mag}`) : ""}<span class="vs">${word} ${label}${refText ? " " + refText : ""}</span></span>`;
}
/* fig({ label, value, unit, of, kind, better:"up"|"down", vs:[{v, label, mode, d}], num, meter:{v, max, ticks:[{v,label,alarm}]},
        sub, note, hero, muted, href, cls, extra }) */
function fig(o) {
  const kind = FIG_KIND[o.kind] ? o.kind : "count", [icon, tag] = FIG_KIND[kind];
  let value = o.value ?? "–", unit = o.unit || "";
  if (!unit && typeof value === "string") { const m = /^([−+-]?[\d,]*\.?\d+)\s?(%|h|s|d|×|pts)$/.exec(value.trim()); if (m) [value, unit] = [m[1], m[2]]; }
  const num = o.num ?? (typeof o.value === "number" ? o.value : parseFloat(String(value).replace(/,/g, "")));
  const deltas = (o.vs || []).filter(Boolean).map(c => figDelta(num, c.v, { better: o.better, ...c })).join("");
  const dirText = o.better === "up" ? "↑ higher is better" : o.better === "down" ? "↓ lower is better" : "";
  let meter = "";
  if (o.meter && Number.isFinite(+o.meter.v)) {
    const max = o.meter.max || 100, at = x => Math.max(0, Math.min(100, x / max * 100)), ticks = (o.meter.ticks || []).filter(t => Number.isFinite(+t.v));
    const range = `0 to ${nf(max)}${o.meter.unit ?? unit}`;
    meter = `<div class="fig-meter" role="img" aria-label="${esc(o.label)}: ${esc(value)}${esc(unit)} on a scale of ${esc(range)}${ticks.map(t => `; ${esc(t.label)} at ${nf(t.v, max > 2 ? 1 : 3)}`).join("")}"><i style="width:${at(o.meter.v)}%"></i>${ticks.map(t => `<b class="${t.alarm ? "alarm" : ""}" style="left:${at(t.v)}%"></b>`).join("")}</div>`;
    if (o.meter.scale !== false) meter += ticks.length
      ? `<div class="fig-scale ticked" aria-hidden="true">${ticks.map(t => { const x = at(t.v); return `<span class="tk${t.alarm ? " alarm" : ""}${x < 18 ? " l" : x > 82 ? " r" : ""}" style="left:${x}%">${esc(t.label)}</span>`; }).join("")}</div>`
      : `<div class="fig-scale" aria-hidden="true"><span>0</span><span>${nf(max)}${esc(o.meter.unit ?? unit)}</span></div>`;
  }
  const note = o.note ?? metricNotes[o.label];
  const head = `<div class="fig-head"><span class="fig-kind">${ic(icon, 14)}${tag}</span>${note ? `<span class="fig-info" aria-hidden="true">i</span>` : ""}</div>`;
  const cls = `fig k-${kind}${o.hero ? " hero" : ""}${o.muted ? " muted" : ""}${o.cls ? " " + o.cls : ""}`;
  const isNum = /^[−+-]?[\d,]*\.?\d+$/.test(String(value));
  const face = `<div class="fig-in">${head}<div class="fig-label">${o.label}</div>${dirText ? `<div class="fig-dir">${dirText}</div>` : ""}
    <div class="fig-value">${o.muted ? ic("lock", 18) : ""}<span class="${isNum ? "n count" : "n"}">${value}</span>${unit ? `<span class="u">${unit}</span>` : ""}${o.of ? `<span class="of">${o.of}</span>` : ""}</div>
    ${deltas}${meter}${o.sub ? `<p class="fig-sub">${o.sub}</p>` : ""}${o.extra || ""}</div>`;
  if (o.href) return `<a class="${cls}" href="${o.href}">${face}</a>`;
  if (!note) return `<div class="${cls}">${face}</div>`;
  return `<details class="${cls}"><summary>${face}</summary><p class="metric-note">${note}</p></details>`;
}
const figs = (items, cls = "") => `<div class="figs ${cls}">${items.filter(Boolean).join("")}</div>`;
/* Older call style, kept so nothing that still uses it breaks. */
function kpi(label, value, sub = "", cls = "", extra = "") {
  return fig({ label, value, sub, extra, kind: cls === "acc" ? "plan" : "count" });
}
function press(button, selected) {
  button.classList.toggle("on", selected);
  button.setAttribute("aria-pressed", selected);
}

let overlayTrigger, drawerMarker, drawerFlight;
function enterOverlay(focusTarget) {
  overlayTrigger = document.activeElement;
  document.querySelector(".app").inert = true;
  focusTarget.focus();
}
function flyDrawer(closing) {
  const drawer = $("#drawer");
  if (!drawerMarker?.isConnected || Motion.reduced()) return null;
  const start = drawerMarker.getBoundingClientRect(), end = drawer.getBoundingClientRect();
  if (!start.width || !end.width) return null;
  const marker = {transform:`translate(${start.left-end.left}px,${start.top-end.top}px) scale(${start.width/end.width},${start.height/end.height})`,opacity:.45};
  const sheet = {transform:"none",opacity:1};
  return drawer.animate(closing ? [sheet,marker] : [marker,sheet], {
    duration:closing ? 270 : 390,easing:"cubic-bezier(.2,.75,.22,1)"
  });
}
function openDrawer(kick, title, html, origin=null) {
  drawerFlight?.cancel();
  drawerMarker = origin;
  $("#drawer").classList.toggle("from-marker",Boolean(origin));
  $("#dk").textContent = kick; $("#drawer-title").textContent = title; $("#db").innerHTML = html;
  $("#drawer").classList.add("open"); $("#scrim").classList.add("on");
  enterOverlay($("#dx"));
  if (origin) overlayTrigger = origin;
  drawerFlight = flyDrawer(false);
}
function closeDrawer(instant=false) {
  drawerFlight?.cancel();
  drawerFlight=null;
  if (instant!==true && drawerMarker) {
    drawerFlight=flyDrawer(true);
    if (drawerFlight) { drawerFlight.onfinish=()=>closeDrawer(true); return; }
  }
  drawerMarker=null;
  $("#drawer").classList.remove("from-marker");
  $("#drawer").classList.remove("open");
  $("#scrim").classList.remove("on");
  $("#modal").classList.remove("on");
  document.querySelector(".app").inert = false;
  if (overlayTrigger?.isConnected) overlayTrigger.focus({preventScroll:true});
  overlayTrigger = null;
}
function table(host, rows, cols, o = {}) {
  /* cols: {k,label,num,fmt,sort}; o:{pageSize,onRow,selKey,sortKey,desc,empty} */
  let sortKey = o.state?.sortKey || o.sortKey || cols[0].k, desc = o.state?.desc ?? o.desc ?? true, page = o.state?.page || 0; const size = o.pageSize || 12;
  const draw = () => {
    const c = cols.find(c => c.k === sortKey) || cols[0];
    const sorted = [...rows].sort((a, b) => { const x = a[sortKey], y = b[sortKey]; return (typeof x === "string" ? x.localeCompare(y) : x - y) * (desc ? -1 : 1); });
    const pages = Math.max(1, Math.ceil(sorted.length / size)); page = Math.min(page, pages - 1);
    const part = sorted.slice(page * size, page * size + size);
    if (o.state) Object.assign(o.state,{sortKey,desc,page});
    host.innerHTML = `<div class="tw stack"><table><thead><tr>${cols.map(c => `<th class="${c.num ? "num" : ""} ${c.k === sortKey ? "sorted" : ""}" aria-sort="${c.k === sortKey ? (desc ? "descending" : "ascending") : "none"}" data-k="${c.k}"><button class="sort-btn">${c.label}${c.k === sortKey ? (desc ? " ↓" : " ↑") : ""}</button></th>`).join("")}</tr></thead>
    <tbody>${part.length ? part.map((r, i) => `<tr ${o.onRow ? 'tabindex="0"' : ""} class="${o.onRow ? "click" : ""} ${o.selKey && r[o.selKey.k] === o.selKey.v ? "sel" : ""}" data-i="${rows.indexOf(r)}"${o.key ? ` data-row-key="${esc(r[o.key])}"` : ""}>${cols.map(c => `<td class="${c.num ? "num" : ""}" data-l="${esc(c.label)}">${c.fmt ? c.fmt(r[c.k], r) : esc(r[c.k])}</td>`).join("")}</tr>`).join("") : `<tr><td colspan="${cols.length}" class="mut">${o.empty || "No rows"}</td></tr>`}</tbody></table></div>
    <div class="pager"><span>${sorted.length} rows</span><button class="btn ghost sm" data-p="-1" ${page === 0 ? "disabled" : ""}>‹ Prev</button><span>${page + 1} / ${pages}</span><button class="btn ghost sm" data-p="1" ${page >= pages - 1 ? "disabled" : ""}>Next ›</button></div>`;
    $$("th", host).forEach(th => th.onclick = () => { const k = th.dataset.k; if (k === sortKey) desc = !desc; else { sortKey = k; desc = true; } const focus = th.contains(document.activeElement); draw(); if (focus) host.querySelector(`[data-k="${k}"] button`).focus(); });
    $$("[data-p]", host).forEach(b => b.onclick = () => { page += +b.dataset.p; draw(); });
    if (o.onRow) $$("tbody tr.click", host).forEach(tr => tr.onclick = () => o.onRow(rows[+tr.dataset.i],tr));
  };
  draw();
}
function setBusy(el, on) { el && el.classList.toggle("busy", on); }

/* ---------- shell ---------- */
/* One header for every page: main pages as links, appendices under More. The tool page adds a row for its own sections. */
const pageHref = p => p.part === "tool" && !p.hidden ? `#/tool${p.virtual ? "" : "?s=" + p.id}` : `#/${p.id}`;
function buildNav(part) {
  ST.part = part;
  $("#side").innerHTML = part !== "tool" ? "" : `<div class="strip" id="navscroll">${NAV.filter(p => p.part === "tool" && !p.hidden && !p.virtual)
    .map(p => `<a class="nav" data-id="${p.id}" href="${pageHref(p)}">${p.nav}</a>`).join("")}<span class="nav-ink" id="navink" aria-hidden="true"></span></div>`;
}
function setTheme(mode) {
  document.documentElement.dataset.theme = mode;
  const b = $("#theme"), next = mode === "dark" ? "light" : "dark";
  b.innerHTML = ic(mode === "dark" ? "sun" : "moon", 18);
  b.title = `Switch to the ${next} theme`; b.setAttribute("aria-label", b.title);
  b.onclick = () => { setTheme(next); try { localStorage.setItem("bulletin-mode", next); } catch {} };
}
function buildShell() {
  const link = p => `<a class="pnav" data-page="${p.id}" href="${pageHref(p)}">${p.short || p.nav}</a>`;
  $("#top").innerHTML = `<a class="wordmark" href="#/intro" title="Back to the overview">${bulletinMark}The Triage Bulletin</a>
    <nav class="strip primary" aria-label="Pages">${NAV.filter(p => !p.hidden && (p.part === "about" || p.virtual)).map(link).join("")}</nav>
    <details class="morenav"><summary class="pnav">More</summary><div class="dd">${NAV.filter(p => p.hidden).map(link).join("")}<button class="pnav glossary-link" type="button">Glossary</button></div></details>
    <span class="grow"></span>
    <div class="tools"><button type="button" class="pill fx-search" aria-label="Search pages, hosts and CVEs" aria-keyshortcuts="Control+K">${ic("search", 18)}<span>Search</span><kbd>${/Mac|iPhone/.test(navigator.platform) ? "⌘" : "Ctrl"} K</kbd></button>
      <button type="button" class="pill" id="invpill" title="Generate a new network inventory"></button>
      <a class="pill" id="datapill" href="#/status"><i class="pill-dot" aria-hidden="true"></i><span class="long" id="datapill-t">Connecting</span></a>
      <span class="themes"><button type="button" class="pill" id="theme"></button></span></div>`;
  buildNav(ST.part || "about");
  setTheme(document.documentElement.dataset.theme === "light" ? "light" : "dark");
  $(".fx-search").onclick = () => window.FX?.openPalette();
  $(".glossary-link").onclick = () => { $(".morenav").open = false; $(".morenav > summary").focus(); openGlossary(); };
  document.addEventListener("click", e => {
    const more = $(".morenav"); if (more?.open && !more.contains(e.target)) more.open = false;
    // a link to the page you are already on changes no hash, so take the reader back to its top
    const a = e.target.closest('a[href="#/intro"]'); if (a && document.body.classList.contains("is-story")) { e.preventDefault(); scrollTo({ top: 0, behavior: Motion.reduced() ? "auto" : "smooth" }); }
  });
  $("#skip").onclick = e => { e.preventDefault(); $("#view").focus(); };
  $("#invpill").setAttribute("aria-label", "Generate a network inventory");
  $("#invpill").onclick = openInventoryModal;
  $("#dx").onclick = closeDrawer; $("#scrim").onclick = closeDrawer;
  document.addEventListener("keydown", e => {
    if (e.target.matches("tr.click") && ["Enter", " "].includes(e.key)) {
      e.preventDefault(); e.target.click();
    }
    if (e.key === "Escape" && ($(".drawer.open") || $(".modal.on"))) closeDrawer();
    const dialog = $(".drawer.open") || $(".modal.on");
    if (dialog && e.key === "Tab") {
      const stops = $$('a[href],button,input,select,textarea,summary,[tabindex="0"]', dialog)
        .filter(el => !el.disabled && el.getClientRects().length && getComputedStyle(el).visibility === "visible");
      const first = stops[0], last = stops.at(-1);
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last?.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first?.focus(); }
    }
  });
}
function updatePill() {
  const m = ST.meta;
  const real = m.dataset === "real";
  $("#datapill-t").textContent = real ? "Real data" : "Synthetic data";
  $("#datapill").title = `${m.model?.data || ""}${m.model?.data ? "\n" : ""}Open the system status page`;
  $("#invpill").innerHTML = m.source === "upload"
    ? `${ic("net", 18)}<span class="long">Uploaded: ${esc(m.name)} · ${nf(m.hosts)} hosts</span>`
    : `${ic("net", 18)}<span class="long">${nf(m.hosts)} hosts · ${nf(m.patches)} patches</span>`;
  $("#invpill").title = `${m.source === "upload" ? `Uploaded inventory ${m.name}` : "Simulated network"}: ${nf(m.hosts)} hosts, ${nf(m.patches)} patches. Generate a new one`;
}
function openInventoryModal() {
  const m = $("#modal");
  m.innerHTML = `<h2 id="inventory-title">New network inventory</h2><p class="sub">Generates a fresh random network (hosts, exposure, criticality, installed products, dependencies) from the same CVE pool. Every optimizer re-runs on it.</p>
  <label class="f" for="m-seed">Random seed</label><input type="number" id="m-seed" value="${Math.floor(Math.random() * 900 + 100)}">
  <label class="f" for="m-hosts">Number of hosts (200–500)</label><input type="number" id="m-hosts" value="300" min="200" max="500">
  <div style="display:flex;gap:10px;margin-top:20px"><button class="btn" id="m-go">Generate</button><button class="btn ghost" id="m-x">Cancel</button></div>`;
  m.classList.add("on"); $("#scrim").classList.add("on");
  enterOverlay($("#m-seed"));
  $("#m-x").onclick = closeDrawer;
  $("#m-go").onclick = async () => {
    $("#m-go").disabled = true; $("#m-go").textContent = "Generating…";
    try { ST.meta = await api("/api/inventory", { seed: $("#m-seed").value, hosts: $("#m-hosts").value, inventory_id: ST.meta.inventory_id }, "POST"); ST.plan = null; ST.strategies = null; updatePill(); closeDrawer(); toast(`New inventory: ${ST.meta.hosts} hosts, ${ST.meta.patches} patches`); route(true); }
    catch (e) { toast("Error: " + e.message); closeDrawer(); }
  };
}

/* ---------- router ---------- */
let _routeToken = 0;
const pageDisposers = new Set();
function onPageLeave(dispose) { pageDisposers.add(dispose); return () => pageDisposers.delete(dispose); }
function leavePage() {
  for (const dispose of pageDisposers) dispose();
  pageDisposers.clear();
}
async function route(force) {
  if (!ST.meta) return;
  const id = (location.hash.replace(/^#\//, "") || "intro").split("?")[0];
  if (id === "home") { location.replace("#/intro"); return; }
  if (["upload", "planner", "proof", "impact", "evidence"].includes(id)) {
    const qs = new URLSearchParams(location.hash.split("?")[1]); qs.set("s", id);
    location.replace("#/tool?" + qs); return;
  }
  const query = new URLSearchParams(location.hash.split("?")[1]);
  if (id === "tool" || id === "network" || id === "replay") readPlannerQuery(query);
  if (id === "tool") writePlannerQuery();
  const page = PAGES[id] || PAGES.intro, tok = ++_routeToken;
  TT.hide();
  const section = page.id === "tool" ? "tool" : "about";
  if (section !== ST.part) buildNav(section);
  $$(".pnav[data-page]").forEach(n => { const on = n.dataset.page === page.id; n.classList.toggle("on", on); on ? n.setAttribute("aria-current", "page") : n.removeAttribute("aria-current"); });
  $(".morenav").open = false;
  $(".morenav > summary").classList.toggle("on", !!page.hidden);
  $$(".nav[data-id]").forEach(n => n.classList.toggle("on", n.dataset.id === page.id)); closeDrawer(true);
  window.Motion?.navInk();
  const v = $("#view");
  let rendered;
  // Replace immediately so navigation remains responsive while the page loads.
  const draw = () => {
    leavePage();
    window.Story?.leave();
    document.querySelector(".print-plan")?.remove();
    document.body.classList.toggle("is-story", page.id === "intro");
    v.innerHTML = `<div class="card"><div class="skel" style="width:40%;margin-bottom:12px"></div><div class="skel" style="width:80%;margin-bottom:8px"></div><div class="skel" style="width:65%"></div></div>`;
    if (!force) scrollTo({ top: 0 });
    rendered = Promise.resolve().then(() => page.render(v, tok)).catch(e => {
      if (tok === _routeToken) v.innerHTML = `<div class="card"><h2>Something went wrong</h2><p class="mut">${esc(e.message)}</p></div>`;
      console.error(e);
    });
    return rendered;
  };
  await draw();
  if (tok !== _routeToken) return;
  if (page.hidden) {
    $("#view .sectionhead")?.insertAdjacentHTML("afterend", '<div class="pagelinks"><a class="btn ghost sm" href="#/planner">Return to planner</a></div>');
  }
  if (page.id === "evidence") $("#view .sectionhead")?.insertAdjacentHTML("afterend", '<div class="pagelinks"><a class="btn" href="#/replay">Replay two strategies on this inventory</a></div>');
  if (page.id === "planner") {
    $("#view .sectionhead")?.insertAdjacentHTML("afterend", `<div class="pagelinks">${["network","replay","upload","pareto","evidence"].map(id=>`<a class="btn ghost sm" href="#/${id}">${PAGES[id].nav}</a>`).join("")}</div>`);
  }
  window.Motion?.after(v, page);
}
window.addEventListener("hashchange", () => route());

/* ---------- boot ---------- */
async function boot() {
  buildShell();
  let session = { team: false };
  try { session = await api("/api/session"); } catch {}
  ST.session = session;
  if (session.team && !session.user) { showSignIn(); return; }
  if (session.team) accountMenu(session);
  if (session.team && !session.workspace) {
    $("#view").innerHTML = `<div class="card"><h2>No workspace yet</h2><p>Create one with the workspace menu above, or ask an owner to add you to theirs.</p></div>`;
    return;
  }
  try { ST.meta = await api("/api/meta"); ST.dt = Math.round(ST.meta.downtime_default); updatePill(); }
  catch (e) { if (signInShown) return; $("#view").innerHTML = `<div class="card"><h2>Server not reachable</h2><p>${esc(e.message)}</p></div>`; return; }
  route();
  const checkFreshness = async () => {
    try {
      const health = await api("/api/health");
      ST.health = health;
      /* The data pill doubles as a health light: green fresh, amber drift or warnings, red stale or failed refresh. */
      const rf = health.refresh, dr = health.receipt_drift || health.drift;
      const tone = health.status !== "ok" || rf?.stale || rf?.state === "failed" ? "bad" : (rf?.warnings || []).length || dr?.drift_detected ? "warn" : "good";
      const pill = $("#datapill");
      if (pill) { pill.dataset.health = tone; pill.setAttribute("aria-label", `${$("#datapill-t").textContent}. System status: ${{ good: "healthy", warn: "check the status page", bad: "needs attention" }[tone]}`); }
      let banner = document.querySelector("#refresh-warning");
      const warnings = health.refresh?.warnings || [];
      if (!warnings.length) { banner?.remove(); return; }
      if (!banner) { banner = document.createElement("div"); banner.id = "refresh-warning"; banner.className = "card"; banner.setAttribute("role", "status"); document.body.prepend(banner); }
      banner.textContent = warnings.join(" ");
    } catch {}
  };
  checkFreshness();
  window.clearInterval(window.refreshHealthTimer);
  window.refreshHealthTimer = window.setInterval(checkFreshness, 60000);
}
