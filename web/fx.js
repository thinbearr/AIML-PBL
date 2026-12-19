/* Page transitions, result tags and the Ctrl+K command palette. With prefers-reduced-motion the page stays still. */
window.FX = (() => {
  const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
  const root = document.documentElement;

  /* ---------------- page turns (View Transitions API) ---------------- */
  const order = id => NAV.findIndex(p => p.id === id);
  let current = null;
  async function pageTurn(id, update) {
    const previous = current;
    current = id;
    if (!document.startViewTransition || reduced() || previous === null || previous === id) { await update(); return; }
    root.dataset.turn = order(id) >= order(previous) ? "forward" : "back";
    const transition = document.startViewTransition(update);
    transition.ready.catch(() => {});                                        // a quicker second click skips this animation; the page still changes
    transition.finished.catch(() => {}).finally(() => { if (current === id) delete root.dataset.turn; });
    try { await transition.updateCallbackDone; } catch (e) { console.error(e); }
  }

  /* ---------------- result tags ---------------- */
  /* A short verdict under the thing it judges ("Contained", "Patch", "Gap 2%"). Replaces the previous one. */
  function stamp(host, text, kind = "bad") {
    if (!host?.isConnected) return null;
    host.querySelector(":scope > .fx-tag")?.remove();
    const mark = document.createElement("span");
    mark.className = `fx-tag ${kind}`; mark.textContent = text;
    host.append(mark);
    return mark;
  }

  /* ---------------- command palette ---------------- */
  let palette, input, list, items = [], active = 0, hostCache = null, cveTicket = 0, lastFocus = null;
  const isTyping = el => el?.closest?.("input,textarea,select,[contenteditable=true]");
  function buildPalette() {
    palette = document.createElement("div");
    palette.className = "fx-palette";
    palette.innerHTML = `<div class="fx-pal-box" role="dialog" aria-modal="true" aria-label="Go to a section, host or CVE">
      <div class="fx-pal-field"><input type="text" role="combobox" aria-expanded="true" aria-controls="fx-pal-list" aria-autocomplete="list" placeholder="Page, host such as H012, or CVE id" spellcheck="false"></div>
      <ul id="fx-pal-list" role="listbox"></ul>
      <footer><span>↑ ↓ move</span><span>Enter open</span><span>Esc close</span></footer></div>`;
    document.body.append(palette);
    input = palette.querySelector("input"); list = palette.querySelector("ul");
    palette.addEventListener("pointerdown", e => { if (e.target === palette) closePalette(); });
    input.addEventListener("input", refresh);
    input.addEventListener("keydown", e => {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); move(e.key === "ArrowDown" ? 1 : -1); }
      else if (e.key === "Enter") { e.preventDefault(); choose(items[active]); }
      else if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closePalette(); }
      else if (e.key === "Tab") e.preventDefault();
    });
    list.addEventListener("click", e => { const li = e.target.closest("li[data-i]"); if (li) choose(items[+li.dataset.i]); });
    list.addEventListener("pointermove", e => { const li = e.target.closest("li[data-i]"); if (li && +li.dataset.i !== active) { active = +li.dataset.i; paint(); } });
  }
  function actions() {
    const dark = root.dataset.theme === "dark";
    return [
      {kind: "Action", label: `Switch to the ${dark ? "light" : "dark"} theme`, run: () => document.getElementById("theme")?.click()},
      {kind: "Action", label: "Generate a new network inventory", run: () => document.getElementById("invpill")?.click()},
      {kind: "Action", label: "Simulate a breach on the network map", run: () => { location.hash = "#/network?breach=1"; }},
      {kind: "Action", label: "Trace a CVE through the pipeline", run: () => { location.hash = "#/pipeline?trace=1"; }},
    ];
  }
  function sections() {
    return NAV.map(p => ({kind: p.part === "tool" && !p.hidden ? "Tool" : "Page", label: p.nav, run: () => { location.hash = "#/" + p.id; }}));
  }
  async function hosts() {
    if (ST.plan?.hosts) return ST.plan.hosts;
    if (!hostCache) hostCache = api("/api/plan", planParams()).then(p => p.hosts).catch(() => []);
    return hostCache;
  }
  const score = (text, q) => {
    text = text.toLowerCase();
    if (text.startsWith(q)) return 3;
    if (text.split(/[\s·(),]+/).some(w => w.startsWith(q))) return 2;
    return text.includes(q) ? 1 : 0;
  };
  async function refresh() {
    const q = input.value.trim().toLowerCase(), ticket = ++cveTicket;
    let pool = [...sections(), ...actions()];
    if (!q) { items = pool.slice(0, 14); active = 0; paint(); return; }
    const hostRows = (await hosts()).map(h => ({kind: "Host", label: h.host, meta: `${h.exposure} · risk ${nf(h.initial, 1)}`, run: () => { location.hash = `#/network?host=${encodeURIComponent(h.host)}`; }}));
    if (ticket !== cveTicket) return;
    pool = [...pool, ...hostRows];
    items = pool.map(it => [it, score(it.label + " " + (it.meta || ""), q)]).filter(([, s]) => s).sort((a, b) => b[1] - a[1]).map(([it]) => it).slice(0, 12);
    active = 0; paint();
    if (q.length >= 3) {
      try {
        const d = await api("/api/cves", {q, sort: "p_exploit", split: "test"});   // the CVE page lists the test split
        if (ticket !== cveTicket || !palette.classList.contains("on")) return;
        const cves = d.rows.slice(0, 6).map(r => ({kind: "CVE", label: r.cve_id, meta: `${r.product} · p ${nf(r.p_exploit, 3)}`, run: () => openCve(r.cve_id)}));
        items = [...items.slice(0, 12 - Math.min(6, cves.length)), ...cves];
        paint();
      } catch {}
    }
  }
  function openCve(id) {
    location.hash = "#/cves";
    const deadline = performance.now() + 4000;
    const fill = () => {
      const field = document.getElementById("c-q");
      if (field && !document.querySelector("#view .skel")) { field.value = id; field.dispatchEvent(new Event("input")); return; }
      if (performance.now() < deadline) requestAnimationFrame(fill);
    };
    requestAnimationFrame(fill);
  }
  function paint() {
    list.innerHTML = items.length ? items.map((it, i) => `<li role="option" id="fx-opt-${i}" data-i="${i}" aria-selected="${i === active}"><span class="fx-kind">${esc(it.kind)}</span><b>${esc(it.label)}</b>${it.meta ? `<span class="fx-meta">${esc(it.meta)}</span>` : ""}</li>`).join("")
      : `<li class="fx-empty">Nothing matches. Try a host like H012, a product, or a CVE id.</li>`;
    input.setAttribute("aria-activedescendant", items.length ? `fx-opt-${active}` : "");
    list.querySelector('[aria-selected="true"]')?.scrollIntoView({block: "nearest"});
  }
  function move(step) { if (!items.length) return; active = (active + step + items.length) % items.length; paint(); }
  function choose(item) { if (!item) return; closePalette(); item.run(); }
  function openPalette() {
    if (!palette) buildPalette();
    if (palette.classList.contains("on")) return;
    lastFocus = document.activeElement;
    hostCache = null;
    document.querySelector(".app").inert = true;
    palette.classList.add("on");
    input.value = ""; refresh();
    input.focus();
  }
  function closePalette() {
    if (!palette?.classList.contains("on")) return;
    palette.classList.remove("on");
    if (!document.getElementById("drawer").classList.contains("open") && !document.getElementById("modal").classList.contains("on"))
      document.querySelector(".app").inert = false;
    if (lastFocus?.isConnected) lastFocus.focus({preventScroll: true});
  }
  document.addEventListener("keydown", e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); palette?.classList.contains("on") ? closePalette() : openPalette(); }
    else if (e.key === "/" && !isTyping(e.target) && !e.ctrlKey && !e.metaKey) { e.preventDefault(); openPalette(); }
  });

  return {pageTurn, stamp, reduced, openPalette};
})();
