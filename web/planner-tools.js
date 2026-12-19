/* Plain-language reference and the printable plan are shared UI features. */
function openGlossary() {
  const definitions = [
    ["CVSS","Common Vulnerability Scoring System. A severity score describing the technical impact and conditions of a vulnerability."],
    ["EPSS","Exploit Prediction Scoring System. A public estimate of the chance a vulnerability will be exploited in the next 30 days."],
    ["KEV","Known Exploited Vulnerabilities. CISA’s catalog of vulnerabilities with evidence of exploitation."],
    ["ILP","Integer linear programming. An optimization technique that chooses discrete actions under linear limits, such as a patch-hour budget."],
    ["PR-AUC","Area under the precision–recall curve. Measures how well a ranking retrieves positive cases as its threshold changes."],
    ["NSGA-II","Non-dominated Sorting Genetic Algorithm II. A search method that evolves candidate plans to explore trade-offs between competing objectives."]
  ];
  openDrawer("Reference","Glossary",'<dl class="glossary">'+definitions.map(([term,definition])=>'<dt>'+esc(term)+'</dt><dd>'+esc(definition)+'</dd>').join("")+'</dl>');
}
function renderPrintPlan(plan, settings) {
  document.querySelector(".print-plan")?.remove();
  const sheet = document.createElement("section");
  sheet.className = "print-plan";
  const status = value => value ? "On" : "Off";
  sheet.innerHTML = `<h1>Maintenance patch plan</h1><p>Generated ${esc(new Date().toLocaleString())} · ${REAL()?"Real study":"Synthetic study"} · ${esc(ST.meta.source || "Current inventory")}</p>
    <h2>Plan settings</h2><p>${esc(STRAT[plan.strategy].name)} · Budget ${budgetPercent(plan.pct)}% (${nf(plan.budget,1)} h) · Downtime window ${settings.dt}%</p>
    <p>Dependencies ${status(settings.deps)} · Attack paths ${status(settings.ext)} · Reboot batching ${status(settings.batch_dt)} · HA limits ${status(settings.ha_groups)} · Robust budget ${status(settings.robust_sigma)} · Three objectives ${status(settings.obj3)} · Hindsight ${status(settings.hindsight)}</p>
    <h2>Plan totals</h2><p>${nf(plan.n_selected)} patches · ${nf(plan.hosts_touched)} hosts · ${nf(plan.cost_used,1)} h used · ${nf(plan.downtime_used,1)} h downtime · ${pc(plan.risk_removed_pct)} modelled risk removed${settings.ext?" · "+pc(plan.ext_removed_pct)+" attack-path-aware risk removed":""}</p>
    <h2>Recommended patches</h2><p>Modelled benefit and estimated costs. Follow recorded prerequisites before dependent patches.</p>
    <table><thead><tr><th>Patch</th><th>Host / product</th><th>Top CVE</th><th>Hours</th><th>Benefit</th><th>Requires</th></tr></thead><tbody>${[...plan.plan].sort((a,b)=>b.benefit-a.benefit).map(row=>`<tr><td>${esc(row.patch_id)}</td><td>${esc(row.host)}<br>${esc(row.product)}</td><td>${esc(row.top_cve)}</td><td>${nf(row.cost,1)}</td><td>${nf(row.benefit,2)}</td><td>${row.requires>=0?esc(row.requires):"—"}</td></tr>`).join("")}</tbody></table>`;
  document.body.append(sheet);
}

/* Capture all geometry before changing the DOM, then animate the new positions. */
function capturePlanMotion(root) {
  if (Motion.reduced()) return null;
  const rows = new Map($$("[data-row-key]",root).map(row=>[row.dataset.rowKey,{rect:row.getBoundingClientRect(),html:row.innerHTML}]));
  const figs = new Map($$(".fig",root).map(fig=>[fig.querySelector(".fig-label")?.textContent,{
    value:fig.querySelector(".fig-value")?.textContent,
    width:parseFloat(fig.querySelector(".fig-meter i")?.style.width || 0)
  }]));
  return {rows,figs};
}
function animatePlanMotion(root, before) {
  if (!before || Motion.reduced()) return;
  const visible = r => r.bottom > 0 && r.top < innerHeight;
  const rows = $$("[data-row-key]",root).map(row=>({row,rect:row.getBoundingClientRect(),old:before.rows.get(row.dataset.rowKey)}));
  const current = new Set(rows.map(x=>x.row.dataset.rowKey));
  const options = {duration:280,easing:"cubic-bezier(.2,.8,.2,1)"};
  for (const {row,rect,old} of rows) {
    if (!visible(rect)) continue;
    const dy = old ? old.rect.top-rect.top : 10;
    if (Math.abs(dy)>1 || !old) row.animate([{transform:`translateY(${dy}px)`,opacity:old?1:.25},{transform:"none",opacity:1}],options);
  }
  for (const [id,old] of before.rows) {
    if (current.has(id) || !visible(old.rect) || old.rect.width===0) continue;
    const ghost = document.createElement("table");
    ghost.className="leaving-patch"; ghost.setAttribute("aria-hidden","true");
    ghost.style.cssText=`left:${old.rect.left}px;top:${old.rect.top}px;width:${old.rect.width}px;height:${old.rect.height}px`;
    ghost.innerHTML=`<tbody><tr>${old.html}</tr></tbody>`;
    document.body.append(ghost);
    const animation=ghost.animate([{opacity:1,transform:"none"},{opacity:0,transform:"translateY(-12px)"}],options);
    animation.onfinish=()=>ghost.remove();
  }
  for (const fig of $$(".fig",root)) {
    const old=before.figs.get(fig.querySelector(".fig-label")?.textContent);
    if (!old) continue;
    const value=fig.querySelector(".fig-value"), meter=fig.querySelector(".fig-meter i");
    if (value && old.value!==value.textContent) value.animate([{opacity:.15,transform:"translateY(6px)"},{opacity:1,transform:"none"}],options);
    if (meter) {
      const end=parseFloat(meter.style.width);
      if (end>0 && end!==old.width) meter.animate([{transform:`scaleX(${old.width/end})`},{transform:"scaleX(1)"}],options);
    }
  }
}

let selectionTravel;
function rememberSelection(host, patchId, element) {
  selectionTravel = {host,patchId,rect:element.getBoundingClientRect(),text:element.textContent};
}
async function followSelection(host, patchId, marker) {
  const travel = selectionTravel; selectionTravel = null;
  if (!travel || travel.host!==host || travel.patchId!==patchId || !marker || Motion.reduced()) return;
  const target = marker.getBoundingClientRect();
  if (!target.width || !target.height) return;
  const label = document.createElement("span");
  label.className="selection-flight"; label.textContent=travel.text; label.setAttribute("aria-hidden","true");
  label.style.left=travel.rect.left+"px"; label.style.top=travel.rect.top+"px";
  document.body.append(label);
  const toX=target.left+target.width/2-travel.rect.left, toY=target.top+target.height/2-travel.rect.top;
  const animation=label.animate([{transform:"none",opacity:1},{transform:`translate(${toX}px,${toY}px) scale(.15)`,opacity:.25}],{duration:420,easing:"cubic-bezier(.2,.8,.2,1)"});
  try { await animation.finished; } catch {} finally { label.remove(); }
}
