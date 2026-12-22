/* The main visual of a page: the strategy race (Overview), the score builder (Risk model), the budget fill (Planner) and the
   evidence timeline (Limits). Each one draws numbers from the API; motion shows a change of state and then stops.
   Uses $, $$, esc, api, ic, onPageLeave (app.js), nf, TT (charts.js) and Motion. Styles are in scenes.css. */
window.Scenes = (() => {
  const signed = (v, d = 1) => (v < 0 ? "−" : "+") + nf(Math.abs(v), d);
  const ease = t => 1 - Math.pow(1 - t, 3);

  /* Runs step(0..1) once. Reduced motion jumps to the end. Returns a function that stops it. */
  function tween(ms, step, done) {
    if (Motion.reduced()) { step(1); done?.(); return () => {}; }
    let frame = 0, start = 0;
    const tick = now => { start ||= now; const t = Math.min(1, (now - start) / ms); step(ease(t)); if (t < 1) frame = requestAnimationFrame(tick); else done?.(); };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }
  function whenSeen(el, run) {
    const io = new IntersectionObserver(es => { if (es.some(e => e.isIntersecting)) { io.disconnect(); run(); } }, { rootMargin: "100000px 0px 0px 0px", threshold: .25 });
    io.observe(el); onPageLeave(() => io.disconnect());
  }

  /* ---------- the race: every strategy at each backtested budget ---------- */
  function race(host, compare, { order, notes }) {
    const budgets = [...new Set((compare?.summary || []).map(r => r.budget_frac))].sort((a, b) => a - b);
    if (!budgets.length) { host.innerHTML = '<p class="note">The backtest results could not be loaded.</p>'; return; }
    const at = b => Object.fromEntries(compare.summary.filter(r => r.budget_frac === b).map(r => [r.strategy, { v: r.exposure_mean ?? r.coverage_mean, sd: r.exposure_std ?? r.coverage_std }]));
    const table = new Map(budgets.map(b => [b, at(b)])), names = order.filter(k => budgets.every(b => table.get(b)[k]));
    const max = Math.ceil(Math.max(...budgets.flatMap(b => names.map(k => table.get(b)[k].v))) / 10) * 10, main = budgets.includes(.2) ? .2 : budgets[0];
    const pct = b => nf(b * 100, 0);
    host.innerHTML = `<div class="rc-top"><div class="rc-lead"><p>Lead over patching by CVSS, <span data-b></span>% budget</p><div class="rc-big" data-big>${signed(0)}</div>
        <p>points more of the dangerous exposures fixed</p></div>
      <div class="rc-side"><p class="rc-verdict" data-verdict aria-live="polite"></p>
        <div class="rc-ctl"><div class="seg" role="group" aria-label="Patch budget">${budgets.map(b => `<button type="button" data-go="${b}" aria-pressed="false">${pct(b)}%</button>`).join("")}</div>
          <button type="button" class="btn ghost sm" data-play>${ic("play", 13)} Raise the budget</button></div></div></div>
      <div class="rc-lanes" style="--n:${names.length}" role="group" aria-label="Share of dangerous exposures fixed by each strategy">
        <div class="rc-grid" aria-hidden="true">${Array.from({ length: Math.floor(max / 20) + 1 }, (_, i) => i * 20).map(v => `<span style="left:${v / max * 100}%">${v}%</span>`).join("")}</div>
        ${names.map(k => `<div class="rc-lane ${k}" data-k="${k}"><span class="nm">${STRAT[k].name}<small>${notes[k]}</small></span><span class="tr"><i></i></span><b class="vv">0.0%</b></div>`).join("")}</div>
      <p class="note">Mean over ${nf(compare.n_inventories)} simulated networks, at the ${budgets.length} budgets the backtest ran. Higher is better.</p>`;
    const lanes = Object.fromEntries($$(".rc-lane", host).map(el => [el.dataset.k, { el, bar: $("i", el), text: $(".vv", el), v: 0 }]));
    const big = $("[data-big]", host), verdict = $("[data-verdict]", host), play = $("[data-play]", host);
    let lead = 0, stop = () => {}, timer = 0;
    function show(b, ms = 900) {
      stop();
      const now = table.get(b), from = Object.fromEntries(names.map(k => [k, lanes[k].v])), lead0 = lead, lead1 = now.ml_ilp.v - now.cvss_sorted.v;
      [...names].sort((x, y) => now[y].v - now[x].v).forEach((k, i) => lanes[k].el.style.setProperty("--row", i));
      $$("[data-go]", host).forEach(btn => press(btn, +btn.dataset.go === b));
      $("[data-b]", host).textContent = pct(b);
      const gap = now.ml_ilp.v - now.epss_ilp.v;
      verdict.innerHTML = `With ${pct(b)}% of the patch hours, ML + ILP fixes <b>${nf(now.ml_ilp.v, 1)}%</b> of the dangerous exposures (± ${nf(now.ml_ilp.sd, 1)}). The same optimizer driven by EPSS, the fair comparison, fixes <b>${nf(now.epss_ilp.v, 1)}%</b>${gap >= 0 ? `: ${nf(gap, 1)} points less.` : `, so here <b>EPSS is ahead by ${nf(-gap, 1)} points</b>.`}`;
      stop = tween(ms, t => {
        for (const k of names) {
          const lane = lanes[k]; lane.v = from[k] + (now[k].v - from[k]) * t;
          lane.bar.style.transform = `scaleX(${(lane.v / max).toFixed(4)})`; lane.text.textContent = nf(lane.v, 1) + "%";
        }
        lead = lead0 + (lead1 - lead0) * t; big.textContent = signed(lead);
      });
    }
    function run(list) {   // one pass through the budgets, then it stops
      clearTimeout(timer);
      const [b, ...rest] = list; show(b);
      if (rest.length) timer = setTimeout(() => run(rest), Motion.reduced() ? 0 : 1700);
    }
    $$("[data-go]", host).forEach(b => b.onclick = () => { clearTimeout(timer); show(+b.dataset.go); });
    play.onclick = () => run(budgets);
    show(main, 1); stop(); names.forEach(k => { lanes[k].v = 0; lanes[k].bar.style.transform = "scaleX(0)"; }); lead = 0;
    whenSeen($(".rc-lanes", host), () => run(Motion.reduced() ? [main] : budgets.filter(b => b <= main)));
    onPageLeave(() => { stop(); clearTimeout(timer); });
  }

  /* ---------- the score builder: one CVE's probability, added up factor by factor ---------- */
  function builder(host, examples, asked) {
    host.innerHTML = `<form class="sb-ask"><label for="sb-id">Take any CVE apart</label><div class="sb-field"><input type="text" id="sb-id" placeholder="CVE-2024-3400" spellcheck="false" autocomplete="off"><button class="btn">Show its score</button></div>
        <div class="sb-ex">${examples.map(e => `<button type="button" class="chip" data-id="${esc(e.id)}"><b>${esc(e.id)}</b> ${esc(e.why)}</button>`).join("")}</div><p class="sb-msg" role="status"></p></form>
      <div class="sb-out" aria-live="polite"></div>`;
    const input = $("#sb-id", host), out = $(".sb-out", host), msg = $(".sb-msg", host), field = $(".sb-field", host);
    let ticket = 0, request, stops = [], timers = [];
    const halt = () => { stops.forEach(f => f()); timers.forEach(clearTimeout); stops = []; timers = []; };
    onPageLeave(() => { ++ticket; request?.abort(); halt(); });
    const detail = c => ({ "CVSS base score": c.cvss_missing ? "not scored yet" : nf(c.cvss, 1), "CVSS vector (AV/AC/PR/UI/S)": `attack vector ${c.av}`, "Weakness type (CWE)": `CWE-${c.cwe}`,
      "Vendor / product popularity": c.product, "Impact (C/I/A)": c.impact });
    async function explain(id) {
      const mine = ++ticket; request?.abort(); request = new AbortController();
      id = id.trim().toUpperCase(); input.value = id;
      $$(".chip", host).forEach(b => press(b, b.dataset.id === id));
      if (!/^CVE-\d{4}-\d{4,}$/.test(id)) { msg.textContent = "Type a full CVE id, for example CVE-2024-3400."; return; }
      msg.textContent = "Reading the record…"; field.classList.add("working");
      let c;
      try { c = await api("/api/cve", { id, inventory_id: ST.meta.inventory_id }, "GET", request.signal); }
      catch (e) { if (mine === ticket) field.classList.remove("working"); if (mine === ticket && e.name !== "AbortError") msg.textContent = `No score for ${id}. ${e.message}`; return; }
      if (mine !== ticket || !out.isConnected) return;
      field.classList.remove("working"); msg.textContent = ""; halt(); draw(c);
    }
    function draw(c) {
      const adds = Boolean(c.shap), hint = detail(c), base = adds ? c.shap.baseline : 0, list = (adds ? c.shap : c).contrib;
      let total = base; const rows = list.map(r => { const a = adds ? total : 0, b = a + r.delta; total = b; return { ...r, a, b }; });
      const all = [0, base, ...rows.flatMap(r => [r.a, r.b])], lo = Math.min(...all), span = Math.max(...all) - lo || 1, x = v => (v - lo) / span * 100;
      const bar = (a, b, cls) => `<span class="sb-track"><em style="left:${x(0)}%"></em><i class="${cls}" style="left:${x(Math.min(a, b))}%;width:${Math.max(.5, Math.abs(b - a) / span * 100)}%;transform-origin:${b >= a ? "left" : "right"}"></i></span>`;
      const p = c.p_exploit, avg = c.stack_explanation?.baseline, epss = c.stacked_with_epss;
      out.innerHTML = `<div class="sb-rec"><b>${esc(c.cve_id)}</b> ${esc(c.product)}, published ${esc(c.published)}<p>${esc((c.description || "").split("\n")[0])}</p></div>
        <ol class="sb-rows">${adds ? `<li class="sb-row base"><span>Average CVE</span>${bar(0, base, "avg")}<b>${nf(base, 2)}</b></li>` : ""}
          ${rows.map(r => `<li class="sb-row"><span>${esc(r.group.replace(/ \(.*\)/, ""))}${hint[r.group] ? `<small>${esc(hint[r.group])}</small>` : ""}</span>${bar(r.a, r.b, r.delta >= 0 ? "up" : "down")}<b>${signed(r.delta, 2)}</b></li>`).join("")}
          <li class="sb-cap">${adds ? `Each bar starts where the last one ended. Red raises the score, blue lowers it. Units: ${esc(c.shap.units)}, from ${esc(c.shap.method)}.` : "How far the base model's probability moves when each group is hidden. These changes do not add up to the final figure."}</li></ol>
        <div class="sb-sum"><p class="sb-stage">${adds ? "Score so far, in log-odds" : "Chance of exploitation within a year"}</p><div class="sb-big">${adds ? nf(base, 2) : "0.0%"}</div>
          <div class="sb-meter"><i></i>${avg != null ? `<em style="left:${avg * 100}%"></em>` : ""}</div><p class="sb-scale"><span>${avg != null ? `average CVE ${nf(avg * 100, 1)}%` : "0%"}</span><span>100%</span></p>
          <p class="sb-epss">${epss ? epss.epss_known ? `Blended with EPSS: higher than ${nf(epss.epss_percentile * 100, 1)}% of CVEs at publication.` : "No EPSS score within 31 days, so the record alone decides." : ""}</p>
          <p class="sb-real ${c.label ? "hit" : ""}">${c.label == null ? "Its one-year follow-up is still open." : c.label ? `What happened: ${REAL() ? "CISA confirmed exploitation" : "labelled as exploited (synthetic)"} on ${esc(c.kev_date)}.` : `What happened: not ${REAL() ? "added to CISA KEV" : "labelled as exploited (synthetic)"} within a year.`}</p></div>`;
      Effects.scramble($(".sb-rec b", out), c.cve_id);
      const els = $$(".sb-row", out), big = $(".sb-big", out), stage = $(".sb-stage", out), meter = $(".sb-meter i", out), sum = $(".sb-sum", out), step = Motion.reduced() ? 0 : 230;
      const finish = () => {
        stage.textContent = "Chance of exploitation within a year"; sum.classList.add("done");
        stops.push(tween(700, t => { big.textContent = nf(p * 100 * t, 1) + "%"; meter.style.transform = `scaleX(${p * t})`; }));
      };
      if (!step) { els.forEach(e => e.classList.add("in")); finish(); return; }
      const run = adds ? [base, ...rows.map(r => r.b)] : [];
      els.forEach((el, i) => timers.push(setTimeout(() => {
        el.classList.add("in");
        if (adds && i) stops.push(tween(step, t => { big.textContent = nf(run[i - 1] + (run[i] - run[i - 1]) * t, 2); }));
      }, 120 + i * step)));
      timers.push(setTimeout(finish, 120 + els.length * step + 260));
    }
    $("form", host).onsubmit = e => { e.preventDefault(); explain(input.value); };
    $$(".chip", host).forEach(b => b.onclick = () => explain(b.dataset.id));
    if (asked || examples[0]) explain(asked || examples[0].id);
  }

  /* ---------- the budget fill: every selected patch as a block, laid along the hours ---------- */
  const TIERS = [["internet", "Internet-facing"], ["dmz", "DMZ"], ["internal", "Internal"]];
  function fill(host, { max = 40, onBudget, onPatch }) {
    host.innerHTML = `<div class="bf-head"><h3>What the hours buy</h3><p>Each block is a patch. Its width is its hours, its height is the risk it removes per hour. Drag the line to change the budget.</p>
        <div class="bf-key">${TIERS.map(([k, n]) => `<span><i class="${k}"></i>${n}</span>`).join("")}</div></div>
      <div class="bf-stage"><canvas role="img"></canvas><button type="button" class="bf-line" aria-hidden="true" tabindex="-1"><span></span></button></div>
      <div class="bf-axis" aria-hidden="true">${[0, .25, .5, .75, 1].map(t => `<span style="left:${t * 100}%">${nf(max * t)}%</span>`).join("")}</div>`;
    const stage = $(".bf-stage", host), canvas = $("canvas", host), line = $(".bf-line", host), tag = $("span", line), ctx = canvas.getContext("2d");
    let W = 0, H = 0, plan = null, blocks = new Map(), pct = ST.pct, colours = {}, top = 1, stop = () => {}, hover = null;
    const readColours = () => { const s = getComputedStyle(host); colours = Object.fromEntries(["internet", "dmz", "internal", "off", "ink"].map(k => [k, s.getPropertyValue("--bf-" + k).trim()])); };
    const X = hours => plan ? hours / (plan.total_cost * max / 100) * W : 0;
    function draw() {
      if (!W) return;
      ctx.clearRect(0, 0, W, H);
      const limit = pct / max * W;
      ctx.globalAlpha = .45; ctx.fillStyle = colours.off; ctx.fillRect(limit, 0, W - limit, H); ctx.globalAlpha = 1;   // hours this budget does not have
      for (const b of blocks.values()) {
        const x = X(b.x), w = Math.max(.6, X(b.w) - (X(b.w) > 3 ? .7 : 0)), h = b.h * (H - 6);
        ctx.fillStyle = x >= limit ? colours.off : colours[b.r.exposure] || colours.internal;
        ctx.fillRect(x, H - h, w, h);
      }
      if (hover && blocks.has(hover)) { const b = blocks.get(hover), h = b.h * (H - 6); ctx.strokeStyle = colours.ink; ctx.lineWidth = 1.5; ctx.strokeRect(X(b.x), H - h, Math.max(2, X(b.w)), h); }
    }
    function budget(next) {
      pct = next; line.style.transform = `translateX(${pct / max * W}px)`;
      tag.textContent = `${budgetPercent(pct)}%${plan ? ` · ${nf(plan.total_cost * pct / 100)} h` : ""}`; line.classList.toggle("flip", pct / max > .8);
      draw();
    }
    function show(p) {
      stop(); plan = p; hover = null; TT.hide();
      const sorted = [...p.plan].sort((a, b) => b.ratio - a.ratio); top = Math.max(...sorted.map(r => r.ratio), 1e-9);
      const old = blocks, next = new Map(); let x = 0;
      for (const r of sorted) { next.set(r.patch_id, { r, to: { x, w: r.cost, h: Math.sqrt(r.ratio / top) } }); x += r.cost; }
      for (const [id, b] of old) if (!next.has(id)) next.set(id, { r: b.r, to: { x: b.x, w: b.w, h: 0 }, gone: 1 });
      for (const [id, b] of next) { const a = old.get(id); b.from = a ? { x: a.x, w: a.w, h: a.h } : { x: b.to.x, w: b.to.w, h: 0 }; Object.assign(b, b.from); }
      blocks = next;
      canvas.setAttribute("aria-label", `${nf(p.n_selected)} patches fill ${nf(p.cost_used)} of ${nf(p.budget)} hours and remove ${nf(p.risk_removed_pct, 1)}% of the modelled risk. The table below lists them.`);
      budget(p.pct);
      stop = tween(520, t => { for (const b of blocks.values()) for (const k of ["x", "w", "h"]) b[k] = b.from[k] + (b.to[k] - b.from[k]) * t; draw(); }, () => { for (const [id, b] of blocks) if (b.gone) blocks.delete(id); draw(); });
    }
    function find(e) {
      const x = e.clientX - canvas.getBoundingClientRect().left;
      let best = null, near = 5;
      for (const [id, b] of blocks) { const a = X(b.x), z = a + X(b.w), d = x < a ? a - x : x > z ? x - z : 0; if (d < near) { near = d; best = id; if (!d) break; } }
      return best;
    }
    canvas.onpointermove = e => {
      const id = find(e); if (id !== hover) { hover = id; draw(); }
      if (!id) { TT.hide(); return; }
      const r = blocks.get(id).r; TT.show(`<b>${esc(r.product)}</b> on ${esc(r.host)}<br>${nf(r.cost, 1)} h · benefit ${nf(r.benefit, 2)}<br>${esc(r.top_cve)}`, e.clientX, e.clientY);
    };
    canvas.onpointerleave = () => { hover = null; TT.hide(); draw(); };
    canvas.onclick = e => { const id = find(e); if (id) { TT.hide(); onPatch(blocks.get(id).r); } };
    line.onpointerdown = e => { line.setPointerCapture(e.pointerId); line.classList.add("held"); };
    line.onpointermove = e => { if (!line.classList.contains("held")) return; const r = stage.getBoundingClientRect(); onBudget(Math.min(max, Math.max(0, Math.round((e.clientX - r.left) / r.width * max * 2) / 2)), false); };
    line.onlostpointercapture = () => { if (line.classList.contains("held")) { line.classList.remove("held"); onBudget(pct, true); } };
    const resize = new ResizeObserver(() => {
      W = stage.clientWidth; H = stage.clientHeight; const s = Math.min(2, devicePixelRatio || 1);
      canvas.width = Math.round(W * s); canvas.height = Math.round(H * s); ctx.setTransform(s, 0, 0, s, 0, 0); budget(pct);
    });
    const theme = new MutationObserver(() => { readColours(); draw(); });
    readColours(); resize.observe(stage); theme.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    return { show, budget, dispose() { stop(); resize.disconnect(); theme.disconnect(); TT.hide(); } };
  }

  /* ---------- the evidence timeline: which months each claim rests on ---------- */
  function timeline(host, data, model) {
    const src = data.dataset?.sources || {}, live = data.dataset?.live, later = model?.later_period, split = Object.fromEntries((data.splits || []).map(s => [s.split, s]));
    const dates = s => (s?.range.match(/\d{4}-\d{2}-\d{2}/g) || []), day = 864e5, iso = t => new Date(t).toISOString().slice(0, 10);
    const [trainEnd] = dates(split.train), valEnd = dates(split.val)[1]; if (!trainEnd || !valEnd) return;
    const years = (data.by_year || []).map(r => +r.year).filter(Boolean), start = src.nvd?.published_from || `${years.length ? Math.min(...years) : +trainEnd.slice(0, 4) - 1}-01-01`, end = src.nvd?.published_to || `${years.length ? Math.max(...years) : +valEnd.slice(0, 4) + 1}-12-31`;
    const bands = [
      { cls: "learn", name: "Learn", a: start, b: trainEnd, n: split.train, say: "The models see these outcomes." },
      { cls: "choose", name: "Choose", a: trainEnd, b: valEnd, n: split.val, say: `Picks the model${model?.metrics?.planner?.stacked_with_epss ? " and fits the EPSS blend" : ""}. Selection also uses the last training year.` },
      { cls: "test", name: "Test", a: valEnd, b: end, n: split.test, say: "The headline results. Kept out of every choice of model or setting." }];
    const rules = later?.protocol;
    if (rules?.later_test_start) bands.push({ cls: "later", name: "Report only", a: rules.later_test_start, b: rules.later_test_end, n: { n: later.n, pos: later.positives }, say: "Scored from first publication records. The frozen model fails here, so new CVEs take the receipt route." });
    if (live?.refreshed_at) bands.push({ cls: "open", name: "Still open", a: iso(Date.parse(live.refreshed_at) - 365 * day), b: live.refreshed_at.slice(0, 10), say: "Scored daily. Less than a year old, so nobody knows yet which will be exploited." });
    const month = t => new Date(t).toLocaleDateString("en-GB", { month: "short", year: "numeric" }); let last = Date.parse(bands[0].a);
    host.innerHTML = `<h2>What each result rests on</h2><ol class="tl">${bands.map(b => {
      const a = Date.parse(b.a), z = Date.parse(b.b), gap = Math.max(0, (a - last) / day); last = z;
      return `${gap > 20 ? `<li class="tl-gap" style="flex-grow:${gap}" aria-hidden="true"></li>` : ""}<li class="tl-band ${b.cls}" style="flex-grow:${(z - a) / day}"><h3>${b.name}</h3><p class="tl-when">${month(a + (b.cls === "learn" ? 0 : day))} to ${month(z)}</p>
        ${b.n ? `<p class="tl-n"><b>${nf(b.n.n)}</b> CVEs, <em>${nf(b.n.pos)}</em> exploited</p>` : ""}<p>${b.say}</p></li>`;
    }).join("")}</ol>`;
  }
  return { race, builder, fill, timeline };
})();
