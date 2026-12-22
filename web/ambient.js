/* Ambient effects: the opening screen (gradient mesh, glass cards, circular text, changing headline, pointer trail), the floating
   patches, the two picture galleries, light that follows the pointer on dark sections, and glass and glow on controls.
   Loops run only while they are on screen and stop with "Pause animations" (More menu) or prefers-reduced-motion.
   Uses $, $$, esc, onPageLeave (app.js), nf (charts.js) and Motion. Styles are in ambient.css. */
window.Ambient = (() => {
  const root = document.documentElement, KEY = "bulletin-loops", still = () => Motion.reduced();
  const playing = () => root.dataset.loops !== "off" && !still() && !document.hidden;
  const clamp = (v, a = 0, b = 1) => Math.min(b, Math.max(a, v));
  try { if (localStorage.getItem(KEY) === "off") root.dataset.loops = "off"; } catch {}

  /* ---------- one switch for every loop ---------- */
  function bindSwitch(button) {
    const label = () => { button.textContent = root.dataset.loops === "off" ? "Play animations" : "Pause animations"; };
    label();
    button.onclick = () => {
      const off = root.dataset.loops !== "off"; root.dataset.loops = off ? "off" : "on"; label();
      try { localStorage.setItem(KEY, off ? "off" : "on"); } catch {}
      root.dispatchEvent(new Event("loops"));
    };
  }
  /* Marks elements .away while they are off screen; ambient.css pauses their loops. */
  function watch(...els) {
    const io = new IntersectionObserver(es => es.forEach(e => e.target.classList.toggle("away", !e.isIntersecting)), { rootMargin: "80px" });
    els.filter(Boolean).forEach(e => { e.classList.add("loop", "away"); io.observe(e); }); onPageLeave(() => io.disconnect());
  }

  /* ---------- opening screen ---------- */
  function hero(story) {
    const stage = $(".hero-stage", story), line = $(".hero-copy .display>span:last-child", story), scroll = $(".hero-scroll", story);
    const mesh = document.createElement("div"); mesh.className = "mesh"; mesh.setAttribute("aria-hidden", "true"); mesh.innerHTML = "<i></i><i></i><i></i>"; stage.prepend(mesh);
    const text = "Scroll to rank the CVEs · ";
    scroll.innerHTML = `<svg viewBox="0 0 120 120"><defs><path id="hs-ring" d="M60 60m-46 0a46 46 0 1 1 92 0a46 46 0 1 1-92 0"/></defs><g class="ring"><text textLength="284"><textPath href="#hs-ring">${text.repeat(2)}</textPath></text></g><path class="arrow" d="M60 44v32m-11-11 11 11 11-11"/></svg>`;
    watch(stage);
    trail(stage);
    morph(line, ["Which patch first?", "Which host first?", "Which fix first?"], stage);
  }
  /* The second line of the headline melts from one question to the next. The heading's accessible name stays the original one. */
  function morph(line, words, stage) {
    let timer = 0, frame = 0, at = 0;
    const done = () => { cancelAnimationFrame(frame); clearTimeout(timer); };
    const later = () => { clearTimeout(timer); timer = setTimeout(step, 4600); };
    function rest() { line.classList.remove("morphing"); $$(".mo", line).forEach(e => e.remove()); if (at) { const w = document.createElement("span"); w.className = "mo set"; w.textContent = words[at]; line.append(w); } line.classList.toggle("swapped", at > 0); }
    function step() {
      if (!line.isConnected) return;
      if (!playing() || stage.classList.contains("away")) { if (root.dataset.loops === "off" && at) { at = 0; rest(); } later(); return; }
      const next = (at + 1) % words.length, a = document.createElement("span"), b = document.createElement("span"); let t0 = 0;
      a.className = b.className = "mo"; a.textContent = words[at]; b.textContent = words[next];
      $$(".mo", line).forEach(e => e.remove()); line.append(a, b); line.classList.add("morphing", "swapped");
      const show = (el, f) => { el.style.filter = f >= 1 ? "" : `blur(${Math.min(2.6 / Math.max(f, .02) - 2.6, 40).toFixed(2)}px)`; el.style.opacity = Math.pow(f, .4).toFixed(3); };
      const tick = now => { t0 ||= now; const f = clamp((now - t0) / 1000); show(a, 1 - f); show(b, f); if (f < 1) frame = requestAnimationFrame(tick); else { at = next; rest(); later(); } };
      frame = requestAnimationFrame(tick);
    }
    if (!still()) later();
    onPageLeave(done);
  }
  /* Points shed by the pointer over the opening screen. The canvas is only drawn while some are left. */
  function trail(stage) {
    const c = document.createElement("canvas"), g = c.getContext("2d"); c.className = "trail"; c.setAttribute("aria-hidden", "true"); stage.append(c);
    let bits = [], frame = 0, last = null, W = 0, H = 0, ink = [];
    const size = new ResizeObserver(() => { W = stage.clientWidth; H = stage.clientHeight; const s = Math.min(2, devicePixelRatio || 1); c.width = W * s; c.height = H * s; g.setTransform(s, 0, 0, s, 0, 0); }); size.observe(stage);
    const tick = now => {
      frame = 0; g.clearRect(0, 0, W, H); bits = bits.filter(b => now - b.t < 750);
      for (const b of bits) { const k = (now - b.t) / 750; g.globalAlpha = (1 - k) * .75; g.fillStyle = ink[b.c]; g.beginPath(); g.arc(b.x + b.vx * k, b.y + b.vy * k, b.r * (1 - k * .6), 0, 7); g.fill(); }
      if (bits.length) frame = requestAnimationFrame(tick);
    };
    stage.addEventListener("pointermove", e => {
      if (e.pointerType !== "mouse" || !playing()) return;
      const r = stage.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top;
      if (last && Math.hypot(x - last.x, y - last.y) < 9) return;
      if (!bits.length) { const s = getComputedStyle(root); ink = ["--cloud", "--acc", "--bad"].map(n => s.getPropertyValue(n).trim()); }
      last = { x, y };
      for (let i = 0; i < 2 && bits.length < 90; i++) bits.push({ x, y, vx: (Math.random() - .5) * 46, vy: (Math.random() - .3) * 46, r: 1.4 + Math.random() * 1.8, t: performance.now(), c: Math.random() < .08 ? 2 : i });
      if (!frame) frame = requestAnimationFrame(tick);
    }, { passive: true });
    onPageLeave(() => { size.disconnect(); cancelAnimationFrame(frame); });
  }
  /* Two glass cards beside the globe: a CVE and the patch that removes it, both from the current plan and test year. */
  function glassCards(story, D) {
    const plot = $(".hero-plot", story), cve = (D.data?.sample || []).find(c => c.label === 1), patch = D.patchRow; if (!plot || !cve || !patch) return;
    const box = document.createElement("div"); box.className = "hero-cards"; box.setAttribute("aria-hidden", "true");
    box.innerHTML = `<div class="glass one"><small>Exploited in the test year</small><b>${esc(cve.cve_id)}</b><span>${esc(cve.product)} · our model said <em>${nf(cve.p_exploit * 100, 1)}%</em></span></div>
      <div class="glass two"><small>In the current plan</small><b>Patch ${esc(patch.product)} on ${esc(patch.host)}</b><span>${nf(patch.n_cves)} CVEs gone in ${nf(patch.cost, 1)} h</span></div>`;
    plot.after(box); watch(box);
  }

  /* ---------- floating patches beside the budget console ---------- */
  function cubes(story, D) {
    const head = $(".s-try .sec-head", story), seen = new Set();
    const top = [...(D.plan?.plan || [])].sort((a, b) => b.benefit - a.benefit || b.cost - a.cost).filter(r => { const h = "h" + Math.round(r.cost); if (seen.has(r.product) || seen.has(h)) return false; seen.add(r.product).add(h); return true; }).slice(0, 3); if (top.length < 3) return;
    const most = Math.max(...top.map(r => r.cost)), box = document.createElement("div"); box.className = "cubes"; box.setAttribute("aria-hidden", "true");
    box.innerHTML = top.map((r, i) => `<div style="--z:${Math.round(56 + 50 * Math.cbrt(r.cost / most))}px;--i:${i}"><div class="cube">${["f", "b", "l", "r", "t", "u"].map(f => `<i class="${f}">${f === "f" ? `${nf(r.cost, 0)} h` : ""}</i>`).join("")}</div><p>${esc(r.product)}<br>${esc(r.host)}</p></div>`).join("");
    head.append(box); watch(box);
  }

  /* ---------- pictures bend like water for a moment when the pointer arrives ---------- */
  let filter = null, busy = 0;
  function distort(img) {
    if (!playing()) return;
    if (!filter) {
      const s = document.createElement("div"); s.style.cssText = "position:absolute;width:0;height:0;overflow:hidden"; s.setAttribute("aria-hidden", "true");
      s.innerHTML = '<svg><filter id="bend" x="-5%" y="-5%" width="110%" height="110%"><feTurbulence type="fractalNoise" baseFrequency=".011 .026" numOctaves="2" seed="4" result="n"/><feDisplacementMap in="SourceGraphic" in2="n" scale="0" xChannelSelector="R" yChannelSelector="G"/></filter></svg>';
      document.body.append(s); filter = $("feDisplacementMap", s);
    }
    const mine = ++busy, t0 = performance.now(); $$(".bending").forEach(e => e.classList.remove("bending")); img.classList.add("bending");
    const tick = now => {
      if (mine !== busy) return; const k = clamp((now - t0) / 900);
      filter.setAttribute("scale", (Math.sin(Math.PI * k) * (1 - k) * 45).toFixed(1));
      if (k < 1 && img.isConnected) requestAnimationFrame(tick); else img.classList.remove("bending");
    };
    requestAnimationFrame(tick);
  }
  document.addEventListener("pointerover", e => { const shot = e.target.closest?.(".shot"); if (shot && e.pointerType === "mouse" && !shot.contains(e.relatedTarget)) distort($("img", shot)); });
  const shot = (name, href, title, extra = "") => `<a class="shot" href="${href}" ${extra}><img src="/previews/${name}.jpg" width="800" height="500" loading="lazy" decoding="async" draggable="false" alt=""><span>${esc(title)}</span></a>`;

  /* ---------- rotating gallery of the pages ---------- */
  function ring(host) {
    const pages = [["model", "#/model"], ["network", "#/network"], ["optimizers", "#/pareto"], ["planner", "#/planner"], ["cves", "#/cves"], ["data", "#/data"], ["limits", "#/roadmap"], ["status", "#/status"]];
    host.innerHTML = `<div class="ring-stage"><div class="ring-turn">${pages.map(([n, h], i) => `<div style="--a:${i * 360 / pages.length}deg">${shot(n, h, PAGES[h.slice(2)]?.nav || n)}</div>`).join("")}</div></div>
      <div class="ring-ctl"><button type="button" class="iconbtn" data-d="-1" aria-label="Previous page">‹</button><button type="button" class="iconbtn" data-d="1" aria-label="Next page">›</button></div>`;
    if (still()) { host.classList.add("flat"); return; }
    const turn = $(".ring-turn", host), stage = $(".ring-stage", host), step = 360 / pages.length;
    let angle = 0, goal = null, drag = null, frame = 0, last = 0, hold = false, on = false;
    const draw = () => { turn.style.setProperty("--turn", angle.toFixed(2) + "deg"); };
    const tick = now => {
      frame = 0; if (!turn.isConnected) return; const dt = Math.min(.05, (now - last) / 1000); last = now;
      if (goal !== null) { angle += (goal - angle) * Math.min(1, dt * 7); if (Math.abs(goal - angle) < .05) { angle = goal; goal = null; } }
      else if (!drag && !hold && playing()) angle -= dt * 7;
      draw(); if (on && (goal !== null || (!drag && !hold && playing()))) wake();
    };
    const wake = () => { if (!frame) { frame = requestAnimationFrame(tick); } };
    const go = () => { last = performance.now(); wake(); };
    const io = new IntersectionObserver(es => { on = es.at(-1).isIntersecting; if (on) go(); }); io.observe(host);
    root.addEventListener("loops", go);
    onPageLeave(() => { io.disconnect(); cancelAnimationFrame(frame); root.removeEventListener("loops", go); });
    $$("[data-d]", host).forEach(b => b.onclick = () => { hold = true; goal = Math.round(((goal ?? angle) - b.dataset.d * step) / step) * step; go(); });
    host.onpointerenter = () => { hold = true; }; host.onpointerleave = () => { hold = false; go(); };
    host.addEventListener("focusin", e => { const i = [...turn.children].findIndex(d => d.contains(e.target)); if (i >= 0) { hold = true; const want = -i * step; goal = angle + ((want - angle) % 360 + 540) % 360 - 180; go(); } });
    host.addEventListener("focusout", () => { hold = false; go(); });
    stage.onpointerdown = e => { if (e.button === 0) drag = { x: e.clientX, angle, moved: 0 }; };
    addEventListener("pointermove", move); addEventListener("pointerup", up); onPageLeave(() => { removeEventListener("pointermove", move); removeEventListener("pointerup", up); });
    function move(e) { if (!drag) return; drag.moved = Math.max(drag.moved, Math.abs(e.clientX - drag.x)); goal = null; angle = drag.angle + (e.clientX - drag.x) * .22; draw(); }
    function up() { if (!drag) return; const d = drag; drag = null; if (d.moved > 6) { stage.addEventListener("click", e => { e.preventDefault(); e.stopPropagation(); }, { capture: true, once: true }); setTimeout(() => stage.dispatchEvent(new Event("click")), 0); } go(); }
    draw();
  }

  /* ---------- endless strip of what the pipeline produces ---------- */
  function strip(host) {
    const pics = [["calibration", "#/model", "Probabilities that match what happened"], ["score", "#/model", "A score, factor by factor"], ["curve", "#/intro", "Exploited CVEs found first"], ["relief", "#/intro", "Exposure weights"],
      ["map", "#/network", "Risk on every host"], ["hours", "#/planner", "Patches along the hours"], ["front", "#/pareto", "Every trade-off at once"], ["race", "#/intro", "The backtest"]];
    const row = tab => pics.map(([n, h, t]) => `<li>${shot(n, h, t, tab ? "" : 'tabindex="-1"')}</li>`).join("");
    host.innerHTML = `<h2>What the pipeline produces</h2><div class="strip-view"><div class="strip-row"><ul>${row(1)}</ul><ul aria-hidden="true">${row(0)}</ul></div></div>`;
    watch(host);
  }

  /* ---------- light that follows the pointer on the dark sections ---------- */
  document.addEventListener("pointermove", e => {
    if (e.pointerType !== "mouse" || still()) return;
    const night = e.target.closest?.(".night"); $$(".glow.on").forEach(g => { if (g.parentElement !== night) g.classList.remove("on"); });
    if (!night) return;
    let glow = night.querySelector(":scope>.glow"); if (!glow) { glow = document.createElement("div"); glow.className = "glow"; glow.setAttribute("aria-hidden", "true"); night.append(glow); }
    const r = night.getBoundingClientRect(); glow.classList.add("on"); glow.style.transform = `translate(${(e.clientX - r.left).toFixed(0)}px,${(e.clientY - r.top).toFixed(0)}px)`;
  }, { passive: true });

  /* ---------- the edge under the dark results changes shape as it passes; the header turns to glass once the page moves ---------- */
  let seam = null;
  function attach(story) { const proof = $("#s-results", story); seam = document.createElementNS("http://www.w3.org/2000/svg", "svg"); seam.setAttribute("class", "seam"); seam.setAttribute("viewBox", "0 0 1440 100"); seam.setAttribute("preserveAspectRatio", "none"); seam.setAttribute("aria-hidden", "true"); seam.innerHTML = "<path/>"; proof.append(seam); onScroll(); }
  function onScroll() {
    $("#chrome")?.classList.toggle("glassy", scrollY > 8);
    if (!seam?.isConnected) return; const r = seam.getBoundingClientRect(); if (r.top > innerHeight || r.bottom < 0) return;
    const k = still() ? .5 : clamp(1 - r.top / innerHeight), a = 70 * Math.sin(k * Math.PI), w = (k - .5) * 50;
    seam.firstChild.setAttribute("d", `M0 100V${(100 - a * .5).toFixed(1)}C${240 + w} ${(100 - a * 1.35).toFixed(1)} ${480 - w} ${(100 + a * .1).toFixed(1)} 760 ${(100 - a * .55).toFixed(1)}S${1230 + w} ${(100 - a * 1.2).toFixed(1)} 1440 ${(100 - a * .3).toFixed(1)}V100Z`);
  }
  let queued = false; addEventListener("scroll", () => { if (!queued) { queued = true; requestAnimationFrame(() => { queued = false; onScroll(); }); } }, { passive: true });

  function story(rootEl, D) { glassCards(rootEl, D); cubes(rootEl, D); ring($("#s-ring", rootEl)); attach(rootEl); watch($(".rc-big", rootEl)); }
  return { bindSwitch, hero, story, strip, playing };
})();
/* Play and pause: one icon whose shape changes. */
const playIcon = '<svg class="pp" viewBox="0 0 14 14" width="14" height="14" aria-hidden="true"><path/></svg>';
