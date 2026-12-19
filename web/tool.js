/* "Use the tool": upload, results, model impact and backtest evidence as one page that scrolls top to bottom. */
const TOOL_SECTIONS = ["upload", "planner", "impact", "proof", "evidence"];

PAGES.tool.render = async (v, token) => {
  v.innerHTML = TOOL_SECTIONS.map(id => `<section class="toolsec" id="sec-${id}"></section>`).join("");
  for (const id of TOOL_SECTIONS) {
    try { await PAGES[id].render($("#sec-" + id), token); }
    catch (e) {
      if(token!==_routeToken||e.name==="AbortError")return;
      $("#sec-"+id).innerHTML=`<div class="card" role="alert"><h2>Could not load ${esc(PAGES[id].nav)}</h2><p>${esc(e.message)}</p><button class="btn ghost" data-retry>Retry</button></div>`;
      $("#sec-"+id+" [data-retry]").onclick=()=>route(true);
    }
    if (token !== _routeToken) break;
  }
  const want = new URLSearchParams((location.hash.split("?")[1]) || "").get("s");
  if (want && $("#sec-" + want) && token === _routeToken) $("#sec-" + want).scrollIntoView({ behavior: "instant", block: "start" });
  if (token === _routeToken) toolSpy();
};

/* Re-run the results section after a new inventory is loaded (the other sections do not depend on it). */
window.refreshToolPlanner = async () => {
  const host = $("#sec-planner"); if (!host) return;
  ST.plan = null; ST.strategies = null;
  await PAGES.planner.render(host,_routeToken);
};

function toolSpy() {
  let frame=0,current=null;
  const mark=()=>{
    frame=0;
    let next=TOOL_SECTIONS[0];
    for(const id of TOOL_SECTIONS){const el=$("#sec-"+id);if(el&&el.getBoundingClientRect().top<innerHeight*.35)next=id;}
    if(next===current)return;
    current=next;
    $$(".nav[data-id]").forEach(n=>{const on=n.dataset.id===current;n.classList.toggle("on",on);if(on)n.setAttribute("aria-current","location");else n.removeAttribute("aria-current");});
    window.Motion?.navInk();
  };
  const queue=()=>{if(!frame)frame=requestAnimationFrame(mark);};
  addEventListener("scroll",queue,{passive:true});
  onPageLeave(()=>{removeEventListener("scroll",queue);cancelAnimationFrame(frame);});
  mark();
}
/* Links to a section scroll when the tool page is already open. */
document.addEventListener("click", e => {
  const a = e.target.closest("a[href^='#/']"); if (!a || !$("#sec-upload")) return;
  const m = /^#\/(upload|planner|proof|impact|evidence)$/.exec(a.getAttribute("href")) || /^#\/tool\?s=(\w+)$/.exec(a.getAttribute("href"));
  if (!m || !$("#sec-" + m[1])) return;
  e.preventDefault(); history.pushState(null, "", plannerLink("tool",{s:m[1]}));
  $("#sec-" + m[1]).scrollIntoView({ behavior: Motion.reduced() ? "instant" : "smooth", block: "start" });
});
