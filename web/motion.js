/* Motion layer: page turns, headline and scroll reveals, count-up numbers, reading progress, nav underline.
   Everything here is decoration. It moves only opacity and transforms, and never hides something already on screen. With prefers-reduced-motion the page renders fully and statically. */
window.Motion = (() => {
  const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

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

  /* A page turn, from the side the new page sits on in the menu. */
  let current = null;
  function turn(view, id) {
    const at = x => NAV.findIndex(p => p.id === x), back = at(id) < at(current), first = current === null, same = current === id;
    current = id;
    if (first || same || reduced() || !view.animate) return;
    // A cover slides off the new page. The page itself stays still: moving it makes the browser draw its whole height at once.
    document.querySelectorAll(".turn").forEach(e => e.remove());
    const edge = back ? "M0 0C50 8 76 18 56 30S6 44 32 56 82 70 64 82 20 94 0 100Z" : "M90 0C40 8 14 18 34 30S84 44 58 56 8 70 26 82 70 94 90 100Z";
    const wave = `<svg viewBox="0 0 90 100" preserveAspectRatio="none"><path d="${edge}"/></svg>`;
    for (const [name, duration, sway] of [["turn tide", 680, 1.5], ["turn", 560, .7]]) {   // the blue tide trails the page-coloured cover
      const cover = document.createElement("div"); cover.className = name + (back ? " back" : ""); cover.setAttribute("aria-hidden", "true"); cover.innerHTML = wave; document.body.append(cover);
      const easing = "cubic-bezier(.6,0,.15,1)";
      cover.firstChild.animate([{ transform: "scaleX(.2)" }, { transform: `scale(${sway},1.35)`, offset: .55 }, { transform: "scale(.6,1.1)" }], { duration, easing: "ease-in-out", fill: "both" });
      cover.animate([{ transform: "none" }, { transform: `translateX(calc(${back ? "-100% - 160px" : "100% + 160px"}))` }], { duration, easing }).onfinish = () => cover.remove();
    }
  }
  /* Page headline: each word rises out of a mask, one after another. */
  function headline(h) {
    splitWords(h, "hw").forEach((w, i) => {
      const mask = document.createElement("span"); mask.className = "hw-mask";
      w.replaceWith(mask); mask.append(w); w.style.setProperty("--i", i);
    });
    h.classList.add("split");
  }
  /* Numbers count up the first time they scroll into view. */
  const counted = new WeakSet();
  function countUp(root) {
    if (reduced()) return;
    for (const el of root.querySelectorAll(".count")) {
      if (counted.has(el)) continue; counted.add(el);
      const original = el.textContent, m = /^([\d,]+(?:\.\d+)?)$/.exec(original.trim());
      if (!m) continue;
      const end = Number(m[1].replaceAll(",", "")), dec = (m[1].split(".")[1] || "").length, t0 = performance.now();
      let written = original;
      const tick = t => {
        if (!el.isConnected || el.textContent !== written) return;   // page code replaced the value: stop
        const f = Math.max(0, Math.min(1, (t - t0) / 600)), e = 1 - Math.pow(1 - f, 3);
        written = el.textContent = f === 1 ? original : nf(end * e, dec);
        if (f < 1) requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    }
  }
  /* Blocks below the fold rise in as they are reached (anything already scrolled past counts as reached). Blocks already visible are left alone unless the page has only just appeared. */
  const REVEAL = ".sectionhead .lede,.sectionhead .definition,.card,.figs,.flow .step,.view > h2,.finding,.callout,.phase,.footnotes,.pagelinks,#criteria li";
  let io;
  function reveal(view, fresh) {
    io?.disconnect();
    io = new IntersectionObserver(entries => {
      const shown = entries.filter(e => e.isIntersecting).map(e => e.target)
        .sort((a, b) => { const p = a.getBoundingClientRect(), q = b.getBoundingClientRect(); return p.top - q.top || p.left - q.left; });
      shown.forEach((el, i) => {
        el.style.transitionDelay = `${Math.min(i, 5) * 40}ms`;
        el.classList.add("in"); io.unobserve(el); countUp(el);
        setTimeout(() => { el.style.transitionDelay = ""; el.classList.remove("rv", "in"); }, 900);
      });
    }, { rootMargin: "100000px 0px -6% 0px", threshold: .04 });
    const all = [...view.querySelectorAll(REVEAL)].filter(el => !el.parentElement.closest(REVEAL) && !el.closest(".drawer"));
    const below = fresh ? all : all.filter(el => el.getBoundingClientRect().top > innerHeight);   // read every position before writing any class
    below.forEach(el => el.classList.add("rv"));
    below.forEach(el => io.observe(el));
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
    window.Effects?.navPill();
    const ink = document.getElementById("navink"), strip = document.getElementById("navscroll"), on = strip?.querySelector(".nav.on");
    if (ink) {
      ink.style.opacity = on ? 1 : 0;
      if (on) { const pad = parseFloat(getComputedStyle(on).paddingLeft) || 0; ink.style.width = `${on.offsetWidth - pad * 2}px`; ink.style.transform = `translateX(${on.offsetLeft + pad}px)`; }
    }
    document.querySelectorAll(".strip").forEach(keepVisible);
  }
  document.addEventListener("scroll", e => { if (e.target.classList?.contains("strip")) edges(e.target); }, true);

  function after(view, fresh) {
    chromeHeight(); navInk(); onScroll();
    if (reduced() || document.body.classList.contains("is-story")) return;
    if (fresh) view.querySelectorAll("h1.title").forEach(headline);
    reveal(view, fresh);
  }
  return { after, turn, navInk, splitWords, countUp, reduced, onScroll: queue };
})();
