/* "Use the tool": upload, results, model impact and backtest evidence as one page that scrolls top to bottom. */
const TOOL_SECTIONS = ["upload", "planner", "impact", "proof", "evidence"];
window.HEADPAGE = null;

PAGES.tool.render = async (v, token) => {
  v.innerHTML = TOOL_SECTIONS.map(id => `<section class="toolsec" id="sec-${id}"></section>`).join("");
  for (const id of TOOL_SECTIONS) {
    window.HEADPAGE = id;
    try { await PAGES[id].render($("#sec-" + id), token); } catch (e) { console.error(e); }
    if (token !== _routeToken) break;
  }
  window.HEADPAGE = null;
  const want = new URLSearchParams((location.hash.split("?")[1]) || "").get("s");
  if (want && $("#sec-" + want) && token === _routeToken) $("#sec-" + want).scrollIntoView({ behavior: "instant", block: "start" });
  if (token === _routeToken) toolSpy();
};

/* Re-run the results section after a new inventory is loaded (the other sections do not depend on it). */
window.refreshToolPlanner = async () => {
  const host = $("#sec-planner"); if (!host) return;
  ST.plan = null; ST.strategies = null;
  window.HEADPAGE = "planner";
  try { await PAGES.planner.render(host, _routeToken) } finally { window.HEADPAGE = null; }
};

let _spy;
function toolSpy() {
  if (_spy) removeEventListener("scroll", _spy);
  const mark = () => {
    if (!$("#sec-upload")) return;
    let cur = TOOL_SECTIONS[0];
    for (const id of TOOL_SECTIONS) { const el = $("#sec-" + id); if (el && el.getBoundingClientRect().top < innerHeight * 0.35) cur = id; }
    $$(".nav[data-id]").forEach(n => n.classList.toggle("on", n.dataset.id === cur));
    window.Motion?.navInk();
  };
  _spy = mark; addEventListener("scroll", _spy, { passive: true }); mark();
}

/* Links to a section scroll when the tool page is already open. */
document.addEventListener("click", e => {
  const a = e.target.closest("a[href^='#/']"); if (!a || !$("#sec-upload")) return;
  const m = /^#\/(upload|planner|proof|impact|evidence)$/.exec(a.getAttribute("href")) || /^#\/tool\?s=(\w+)$/.exec(a.getAttribute("href"));
  if (!m || !$("#sec-" + m[1])) return;
  e.preventDefault(); history.pushState(null, "", plannerLink("tool",{s:m[1]}));
  $("#sec-" + m[1]).scrollIntoView({ behavior: Motion.reduced() ? "instant" : "smooth", block: "start" });
});
