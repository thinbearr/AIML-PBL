/* Shared reading progress, navigation and reduced-motion helpers.
   Everything here is decoration. With prefers-reduced-motion the page renders fully and statically. */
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
    onScroll();
  }
  return { after, navInk, splitWords, reduced, onScroll: queue };
})();
