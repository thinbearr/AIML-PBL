/* Motion layer: headline and scroll reveals, count-up numbers, reading progress, nav underline.
   Everything here is decoration. With prefers-reduced-motion the page renders fully and statically. */
window.Motion = (() => {
  const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
  const REVEAL = [".sectionhead .lede", ".sectionhead .definition", ".card", ".flow .step", ".view > h2", ".finding", ".callout", ".phase",
    ".footnotes", ".pagelinks", "#criteria li"].join(",");
  let io;

  /* Split the text of an element into word spans, keeping inline markup (<b>, <mark>, <br>) intact. */
  function splitWords(root, cls) {
    const words = [];
    const walk = node => {
      for (const child of [...node.childNodes]) {
        if (child.nodeType === 3) {
          const frag = document.createDocumentFragment();
          for (const part of child.textContent.split(/(\s+)/)) {
            if (!part) continue;
            if (/^\s+$/.test(part)) { frag.append(part); continue; }
            const s = document.createElement("span"); s.className = cls; s.textContent = part; frag.append(s); words.push(s);
          }
          child.replaceWith(frag);
        } else if (child.nodeType === 1 && !child.matches("svg, .tag, mark")) walk(child);
        else if (child.nodeType === 1 && child.matches("mark")) { child.classList.add(cls); words.push(child); }
      }
    };
    walk(root);
    return words;
  }

  /* Page headline: each word rises out of a mask, one after another. */
  function headline(view) {
    for (const h of view.querySelectorAll("h1.title")) {
      splitWords(h, "hw").forEach((w, i) => {
        const mask = document.createElement("span"); mask.className = "hw-mask";
        w.replaceWith(mask); mask.append(w); w.style.setProperty("--i", i);
      });
      h.classList.add("split");
    }
  }

  /* Numbers count up the first time they scroll into view. */
  const counted = new WeakSet();
  function countUp(root) {
    for (const el of root.querySelectorAll(".v mark, .v:not(:has(*)), .count")) {
      if (counted.has(el)) continue; counted.add(el);
      const original = el.textContent, m = /^([\d,]+(?:\.\d+)?)(.*)$/.exec(original.trim());
      if (!m) continue;
      const end = Number(m[1].replaceAll(",", "")), dec = (m[1].split(".")[1] || "").length, t0 = performance.now();
      let written = original;
      const tick = t => {
        if (!el.isConnected || el.textContent !== written) return;   // page code replaced the value: stop
        const f = Math.min(1, (t - t0) / 600), e = 1 - Math.pow(1 - f, 3);
        written = el.textContent = f === 1 ? original : nf(end * e, dec) + m[2];
        if (f < 1) requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    }
  }

  /* Charts draw their ink when their figure is revealed, not when the page loads below the fold. */
  function redraw(root) {
    for (const el of root.querySelectorAll(".ink-stroke, .ink-bar")) { el.style.animation = "none"; void el.getBoundingClientRect(); el.style.animation = ""; }
  }

  function reveal(view) {
    io?.disconnect();
    const els = [...new Set(view.querySelectorAll(REVEAL))];
    els.forEach(el => el.classList.add("rv"));
    io = new IntersectionObserver(entries => {
      const shown = entries.filter(e => e.isIntersecting).map(e => e.target)
        .sort((a, b) => { const p = a.getBoundingClientRect(), q = b.getBoundingClientRect(); return p.top - q.top || p.left - q.left; });
      shown.forEach((el, i) => {
        el.style.transitionDelay = `${Math.min(i, 5) * 40}ms`;
        el.classList.add("in"); io.unobserve(el);
        countUp(el); redraw(el);
        setTimeout(() => { el.style.transitionDelay = ""; }, 900);
      });
    }, { rootMargin: "0px 0px -6% 0px", threshold: 0.04 });
    els.forEach(el => io.observe(el));
  }

  function onScroll() {
    const max = document.documentElement.scrollHeight - innerHeight;
    const bar = document.getElementById("progress"); if (bar) bar.style.transform = `scaleX(${max > 0 ? Math.min(1, scrollY / max) : 0})`;
  }
  let ticking = false;
  const queue = () => { if (!ticking) { ticking = true; requestAnimationFrame(() => { ticking = false; onScroll(); }); } };
  addEventListener("scroll", queue, { passive: true });
  addEventListener("resize", () => { queue(); navInk(); chromeHeight(); });

  function chromeHeight() {
    const c = document.getElementById("chrome"), t = document.getElementById("top");
    if (c) document.documentElement.style.setProperty("--chrome-h", c.offsetHeight + "px");
    if (t) document.documentElement.style.setProperty("--top-h", t.offsetHeight + "px");
  }

  /* Keep the current link visible in a strip that scrolls sideways, and fade the edges that hide more links. */
  function keepVisible(strip) {
    const on = strip.querySelector(".on");
    if (on && (on.offsetLeft < strip.scrollLeft || on.offsetLeft + on.offsetWidth > strip.scrollLeft + strip.clientWidth))
      strip.scrollTo({ left: Math.max(0, on.offsetLeft - 24), behavior: reduced() ? "auto" : "smooth" });
    edges(strip);
  }
  function edges(strip) {
    strip.classList.toggle("more-left", strip.scrollLeft > 2);
    strip.classList.toggle("more-right", strip.scrollLeft + strip.clientWidth < strip.scrollWidth - 2);
  }
  /* The rule under the tool's section nav slides to the active section. */
  function navInk() {
    const ink = document.getElementById("navink"), strip = document.getElementById("navscroll"), on = strip?.querySelector(".nav.on");
    if (ink) {
      ink.style.opacity = on ? 1 : 0;
      if (on) { const pad = parseFloat(getComputedStyle(on).paddingLeft) || 0; ink.style.width = `${on.offsetWidth - pad * 2}px`; ink.style.transform = `translateX(${on.offsetLeft + pad}px)`; }
    }
    document.querySelectorAll(".strip").forEach(keepVisible);
  }
  document.addEventListener("scroll", e => { if (e.target.classList?.contains("strip")) edges(e.target); }, true);

  function after(view) {
    chromeHeight(); navInk();
    if (reduced()) { onScroll(); return; }
    headline(view); reveal(view); onScroll();
  }
  return { after, navInk, splitWords, countUp, reduced, onScroll: queue };
})();
