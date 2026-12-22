/* Pointer and scroll effects shared by the pages. Every one is tied to something the reader is doing (pointing, pressing,
   scrolling, changing a CVE) and settles when they stop; the marquee is the single loop and has a pause button.
   Mouse effects need a mouse; with prefers-reduced-motion nothing here moves and all content is shown.
   Uses $, $$, esc, onPageLeave (app.js), nf (charts.js) and Motion. Styles are in effects.css. */
window.Effects = (() => {
  const mouse = matchMedia("(hover:hover) and (pointer:fine)"), still = () => Motion.reduced();
  const clamp = (v, a = 0, b = 1) => Math.min(b, Math.max(a, v));

  /* ---------- magnetic buttons and links, card tilt: one listener for the document ---------- */
  const PULL = ".cta,.pnav,.breach-btn,#o-run,.sb-field .btn,.wordmark", TILT = ".figs:not(.figband .figs)>.fig";
  let pulled = null, tilted = null;
  function release(el) { el.classList.remove("pulling"); el.style.translate = ""; }
  function flatten(el) { el.classList.remove("tilting"); el.style.transform = ""; }
  document.addEventListener("pointermove", e => {
    if (e.pointerType !== "mouse" || !mouse.matches || still()) return;
    const el = e.target.closest?.(PULL) || null, card = e.target.closest?.(TILT) || null;
    if (pulled?.el !== el) {
      if (pulled) release(pulled.el);
      pulled = el && { el, box: el.getBoundingClientRect() };   // measured before it moves
      el?.classList.add("pulling");
    }
    if (pulled) {
      const { box } = pulled, reach = el.matches(".cta,.btn") ? .24 : .16;
      el.style.translate = `${((e.clientX - box.left - box.width / 2) * reach).toFixed(1)}px ${((e.clientY - box.top - box.height / 2) * reach).toFixed(1)}px`;
    }
    if (tilted?.el !== card) {
      if (tilted) flatten(tilted.el);
      tilted = card && { el: card, box: card.getBoundingClientRect() };
      card?.classList.add("tilting");
    }
    if (tilted) {
      const { box } = tilted, x = clamp((e.clientX - box.left) / box.width) - .5, y = clamp((e.clientY - box.top) / box.height) - .5;
      card.style.transform = `perspective(900px) rotateX(${(-y * 7).toFixed(2)}deg) rotateY(${(x * 7).toFixed(2)}deg)`;
    }
  }, { passive: true });
  const drop = () => { if (pulled) release(pulled.el); if (tilted) flatten(tilted.el); pulled = tilted = null; };
  document.documentElement.addEventListener("pointerleave", drop);
  addEventListener("scroll", drop, { passive: true });   // the measured boxes are stale once the page moves

  /* ---------- a ripple from the point that was pressed ---------- */
  document.addEventListener("pointerdown", e => {
    const b = e.target.closest?.(".btn,.cta,.chip"); if (!b || b.disabled || still()) return;
    const r = b.getBoundingClientRect(), s = document.createElement("span");
    s.className = "ripple"; s.setAttribute("aria-hidden", "true");
    s.style.cssText = `left:${e.clientX - r.left}px;top:${e.clientY - r.top}px;--d:${Math.hypot(r.width, r.height) * 2}px`;
    s.onanimationend = () => s.remove(); b.append(s);
  }, { passive: true });

  /* ---------- the menu highlight slides to the link under the pointer, then back to the current page ---------- */
  function navPill(over) {
    const strip = $(".strip.primary"); if (!strip) return;
    let pill = $(".nav-pill", strip);
    if (!pill) {
      pill = document.createElement("span"); pill.className = "nav-pill"; pill.setAttribute("aria-hidden", "true"); strip.prepend(pill);
      strip.addEventListener("pointerover", e => { const a = e.target.closest(".pnav"); if (a && e.pointerType === "mouse") navPill(a); });
      strip.addEventListener("pointerleave", () => navPill());
    }
    const to = over || $(".pnav.on", strip);
    pill.style.opacity = to ? 1 : 0; if (!to) return;
    pill.classList.toggle("over", Boolean(over && !over.classList.contains("on")));
    pill.style.transform = `translateX(${to.offsetLeft}px)`; pill.style.width = to.offsetWidth + "px";
  }

  /* ---------- a CVE id settles into place, letter by letter ---------- */
  function scramble(el, text) {
    if (still()) { el.textContent = text; return; }
    const digits = "0123456789", t0 = performance.now(); el.setAttribute("aria-label", text);
    const tick = now => {
      if (!el.isConnected) return;
      const done = Math.floor((now - t0) / 34);
      el.textContent = [...text].map((c, i) => i < done || !/\d/.test(c) ? c : digits[Math.floor(Math.random() * 10)]).join("");
      if (done < text.length) requestAnimationFrame(tick); else { el.textContent = text; el.removeAttribute("aria-label"); }
    };
    requestAnimationFrame(tick);
  }

  /* ---------- spotlight: how rare exploited CVEs are. The field looks uniform until the light falls on it. ---------- */
  function spotlight(host, total, positives) {
    const per = total > 50000 ? 20 : 5, count = Math.round(total / per), hits = Math.round(positives / per);
    if (!hits || !count) { host.remove(); return; }
    host.innerHTML = `<div class="sp-stage"><canvas role="img" aria-label="${nf(count)} dots, each standing for ${per} CVEs. ${nf(hits)} of them were exploited."></canvas></div>
      <p class="sp-cap">Each dot is ${per} CVEs. <b data-found></b> <button type="button" class="btn ghost sm" aria-pressed="false">Show them all</button></p>`;
    const stage = $(".sp-stage", host), canvas = $("canvas", host), found = $("[data-found]", host), all = $("button", host), ctx = canvas.getContext("2d");
    let seed = 11; const rand = () => (seed = seed * 16807 % 2147483647) / 2147483647;
    const red = new Set(); while (red.size < hits) red.add(Math.floor(rand() * count));
    let W = 0, H = 0, cell = 0, cols = 0, plain, truth, light = null, aim = null, frame = 0, open = still(), sweep = 0, mine = false; const lit = new Set();
    const pos = i => [(i % cols + .5) * cell, (Math.floor(i / cols) + .5) * cell];
    function layer(reveal) {
      const c = document.createElement("canvas"), g = c.getContext("2d"), s = canvas.width / W, css = getComputedStyle(host);
      c.width = canvas.width; c.height = canvas.height; g.scale(s, s);
      const dot = css.getPropertyValue("--dot"), bad = css.getPropertyValue("--bad"), r = Math.max(.8, cell * .19);
      g.fillStyle = dot; g.globalAlpha = reveal ? .5 : .75; g.beginPath();
      for (let i = 0; i < count; i++) { if (reveal && red.has(i)) continue; const [x, y] = pos(i); g.moveTo(x + r, y); g.arc(x, y, r, 0, 7); }
      g.fill();
      if (reveal) { g.globalAlpha = 1; g.fillStyle = bad; g.beginPath(); for (const i of red) { const [x, y] = pos(i), q = Math.max(3, cell * .46); g.moveTo(x + q, y); g.arc(x, y, q, 0, 7); } g.fill(); }
      return c;
    }
    const R = () => clamp(W * .17, 56, 100);
    function draw() {
      if (!W) return;
      ctx.setTransform(1, 0, 0, 1, 0, 0); ctx.clearRect(0, 0, canvas.width, canvas.height);
      const s = canvas.width / W;
      ctx.drawImage(open ? truth : plain, 0, 0);
      if (!open && light) {
        ctx.save(); ctx.beginPath(); ctx.arc(light.x * s, light.y * s, R() * s, 0, 7); ctx.clip();
        ctx.fillStyle = getComputedStyle(host).getPropertyValue("--surface"); ctx.fillRect(0, 0, canvas.width, canvas.height); ctx.drawImage(truth, 0, 0); ctx.restore();
        ctx.strokeStyle = getComputedStyle(host).getPropertyValue("--acc"); ctx.lineWidth = 1.5 * s; ctx.beginPath(); ctx.arc(light.x * s, light.y * s, R() * s, 0, 7); ctx.stroke();
        if (mine) for (const i of red) { const [x, y] = pos(i); if (Math.hypot(x - light.x, y - light.y) < R()) lit.add(i); }
      }
      found.textContent = open ? `${nf(hits)} of ${nf(count)} dots were exploited.` : lit.size === hits ? `You found all ${nf(hits)}.` : lit.size ? `You have found ${nf(lit.size)} of ${nf(hits)} exploited dots.` : "Move the light to find the exploited ones.";
    }
    function tick(now) {
      frame = 0; if (!canvas.isConnected) return;
      if (sweep) {   // one pass of the light, so the reader sees what it does
        const t = clamp((now - sweep) / 2400); aim = { x: W * (.12 + .76 * t), y: H * (.5 + .3 * Math.sin(t * 5)) };
        if (t === 1) sweep = 0;
      }
      if (!aim) return;
      light ||= { ...aim }; light.x += (aim.x - light.x) * .2; light.y += (aim.y - light.y) * .2; draw();
      if (sweep || Math.hypot(aim.x - light.x, aim.y - light.y) > .4) wake();
    }
    const wake = () => { if (!frame) frame = requestAnimationFrame(tick); };
    canvas.onpointermove = canvas.onpointerdown = e => { if (open) return; const r = canvas.getBoundingClientRect(); sweep = 0; mine = true; aim = { x: e.clientX - r.left, y: e.clientY - r.top }; wake(); };
    all.onclick = () => { open = !open; sweep = 0; press(all, open); all.textContent = open ? "Hide them again" : "Show them all"; draw(); };
    if (open) { press(all, true); all.textContent = "Hide them again"; }
    const build = () => {
      W = stage.clientWidth; H = stage.clientHeight; if (!W) return;
      cell = Math.sqrt(W * H / count); cols = Math.ceil(W / cell); while (Math.ceil(count / cols) * cell > H) { cell *= .995; cols = Math.floor(W / cell); }
      const s = Math.min(2, devicePixelRatio || 1); canvas.width = Math.round(W * s); canvas.height = Math.round(H * s); plain = layer(false); truth = layer(true); draw();
    };
    const size = new ResizeObserver(build), theme = new MutationObserver(build), seen = new IntersectionObserver(es => {
      if (es.some(x => x.isIntersecting)) { seen.disconnect(); if (!open && !aim) { sweep = performance.now(); wake(); } }
    }, { threshold: .5 });
    size.observe(stage); theme.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] }); seen.observe(stage);
    onPageLeave(() => { size.disconnect(); theme.disconnect(); seen.disconnect(); cancelAnimationFrame(frame); });
  }

  /* ---------- marquee: exploited CVEs and the chance the model gave them ---------- */
  function marquee(host, rows) {
    const hits = rows.filter(r => r.label === 1);
    if (hits.length < 5) { host.remove(); return; }
    const items = tab => hits.map(r => `<li><a href="#/model?cve=${esc(r.cve_id)}"${tab ? "" : ' tabindex="-1"'}><b>${esc(r.cve_id)}</b> ${esc(r.product)} <em>${nf(r.p_exploit * 100, 1)}%</em></a></li>`).join("");
    host.innerHTML = `<p>Exploited CVEs our model scored highest</p><div class="mq-view"><ul class="mq-row" style="--s:${hits.length * 5}s"><li><ul>${items(true)}</ul></li><li aria-hidden="true"><ul>${items(false)}</ul></li></ul></div>
      <button type="button" class="iconbtn" aria-label="Pause the list" aria-pressed="false">${playIcon}</button>`;
    const button = $("button", host);
    button.onclick = () => { const stop = host.classList.toggle("paused"); button.setAttribute("aria-pressed", stop); button.setAttribute("aria-label", stop ? "Play the list" : "Pause the list"); };
    const io = new IntersectionObserver(es => host.classList.toggle("away", !es.at(-1).isIntersecting)); io.observe(host); onPageLeave(() => io.disconnect());
  }

  /* ---------- scroll-driven sections of the Overview: story.js calls scroll() once per frame ---------- */
  let story = null;
  function attach(root) {
    story = { proof: $("#s-results", root), limits: $("#s-limits", root), list: $("#limit-list", root), box: $(".console", root), shift: 0 };
    measure();
  }
  /* The limits run sideways while the section is pinned. On phones, short screens and with reduced motion they stay a list. */
  function measure() {
    if (!story) return;
    const { limits, list } = story, on = innerWidth > 900 && innerHeight >= 560 && !still() && list.childElementCount > 3;
    limits.classList.toggle("sideways", on); limits.style.height = ""; list.style.transform = "";
    story.shift = on ? Math.max(0, list.scrollWidth - list.clientWidth) : 0;
    if (story.shift) limits.style.height = `${innerHeight + story.shift}px`;
  }
  function scroll() {
    if (!story?.proof.isConnected) return;
    const vh = innerHeight, a = story.proof.getBoundingClientRect(), b = story.limits.getBoundingClientRect(), c = story.box.parentElement.getBoundingClientRect(), off = still();
    if (a.top < vh && a.bottom > 0) story.proof.style.setProperty("--open", off ? 1 : clamp((vh - a.top) / (vh * .75)).toFixed(3));
    if (c.top < vh && c.bottom > 0) story.box.style.setProperty("--flat", off ? 1 : clamp((vh - c.top) / (vh * .8)).toFixed(3));
    if (story.shift && b.top < vh && b.bottom > 0) story.list.style.transform = `translate3d(${-clamp(-b.top / Math.max(1, b.height - vh)) * story.shift}px,0,0)`;
  }
  return { navPill, scramble, spotlight, marquee, attach, measure, scroll, leave() { story = null; drop(); } };
})();
