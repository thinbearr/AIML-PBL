/* The Overview follows the same API-backed CVE through each stage of the decision. */
window.Arch=(()=>{
  let observer,controller;
  const number=(value,digits=0)=>value==null?"Unavailable":nf(value,digits);
  const percent=value=>value==null?"Unavailable":pc(value*100,1);
  const fact=(name,value)=>`<div><dt>${esc(name)}</dt><dd>${esc(value)}</dd></div>`;
  const facts=items=>`<dl class="arch-facts">${items.map(([k,v])=>fact(k,v)).join("")}</dl>`;
  const bar=(name,value,max,color="var(--acc)")=>`<div class="arch-bar"><span>${esc(name)}</span><div class="arch-track"><i style="width:${Math.min(100,Math.abs(value)/Math.max(max,1e-9)*100)}%;background:${color}"></i></div><b>${nf(value,3)}</b></div>`;
  const contrib=explanation=>{
    if(!explanation?.contrib?.length)return '<p class="mut">An explanation is unavailable for this record.</p>';
    const max=Math.max(...explanation.contrib.map(c=>Math.abs(c.delta)),1e-9);
    return `<p class="small">${esc(explanation.method)} · ${esc(explanation.units)}</p>
      ${facts([["Baseline",number(explanation.baseline,3)],["Output",number(explanation.output,3)]])}
      <div class="arch-bars">${explanation.contrib.map(c=>bar(c.group,c.delta,max,c.delta<0?"var(--bar-2)":"var(--bad)")).join("")}</div>`;
  };
  function reset(){observer?.disconnect();controller?.abort();observer=controller=null;}
  async function build(D,root){
    reset();
    const request=controller=new AbortController(),copy=root.querySelector("#arch-copy"),index=root.querySelector("#arch-index");
    if(!copy||!index)return;
    const patch=D.patchRow, metrics=D.model?.metrics||{},meta=metrics._meta||{},text=meta.text_model||{};
    let cve=null;
    if(patch?.top_cve)try{
      cve=await api("/api/cve",{id:patch.top_cve,inventory_id:D.plan.inventory_id},"GET",request.signal);
    }catch(error){if(error.name==="AbortError")return;}
    if(!root.isConnected||request.signal.aborted)return;
    const model=metrics.planner, base=metrics[model?.base_model], frozen=cve&&cve.split!=="live"&&cve.model_name==="XGBoost";
    const selection=Object.entries(MODEL_NAMES).filter(([key])=>metrics[key]?.selection_score!=null).sort(([a],[b])=>metrics[b].selection_score-metrics[a].selection_score);
    const max=Math.max(...selection.map(([key])=>metrics[key].selection_score),1e-9);
    const live=D.health?.live,later=D.model?.later_period?.models,drift=D.health?.receipt_drift;
    const identity=cve?.cve_id||patch?.top_cve||"Example unavailable";
    const weight=patch?D.meta.weights?.[patch.exposure]:null;
    const target=patch?plannerLink("network",{pct:D.plan.pct,strategy:D.plan.strategy,dt:Math.round(D.meta.downtime_default),deps:1,ext:0,batch_dt:0,robust_sigma:0,ha_groups:0,obj3:0,host:patch.host,patch:patch.patch_id}):"";
    const steps=[
      ["Source record","Read the vulnerability",
        cve?`The catalogue supplies ${esc(identity)}, published ${esc(cve.published)}. The historical benchmark may include later NVD enrichment. KEV is the outcome label and is excluded from the model’s inputs.`:"The detail record could not be loaded.",
        cve?`<div class="arch-record"><b class="mono">${esc(identity)}</b><p>${esc(cve.description||"No description available.")}</p>${facts([["Product",cve.product],["CVSS",cve.cvss_missing?"Missing":number(cve.cvss,1)],["Attack vector",cve.av],["CWE",cve.cwe],["EPSS",percent(cve.epss)],["Outcome",cve.label==null?"Follow-up open":cve.label?"Later KEV":"No later KEV label"]])}</div>`:""],
      ["Feature encoding","Turn the record into model inputs",
        "The featurizer encodes the severity vector, weakness, vendor and product frequencies, reference count and description wording. Vocabulary and other fitted preprocessing come from the training data.",
        `<div class="arch-flow"><div><b>Vulnerability record</b><span>Severity · weakness · product · text</span></div><div aria-hidden="true">↓</div><div><b>${number(base?.features)} features</b><span>Frozen benchmark’s selected base model</span></div></div>`],
      ["Text encoding","Read the description",
        "CySecBERT encodes security text for candidate models and the live receipt model. The frozen benchmark selected plain XGBoost through temporal validation.",
        `<div class="arch-flow"><div><b>CySecBERT</b><span>${esc(text.parameters||"")} parameters</span></div><div aria-hidden="true">↓</div><div><b>${number(text.dimensions)} dimensions</b><span>Mean of last hidden states</span></div><div aria-hidden="true">↓</div><div><b>${number(text.pca_components)} components</b><span>${percent(text.pca_variance_explained)} variance retained by PCA</span></div></div>`],
      ["Model selection","Compare candidates using earlier years",
        `The historical planner was selected by mean validation PR-AUC on ${esc((meta.selection_years||[]).join(" and ")||"the rolling validation years")}. The held-out test year was reserved for evaluation.`,
        `<div class="arch-bars">${selection.map(([key,name])=>bar(name,metrics[key].selection_score,max,key===model?.base_model?"var(--acc)":"var(--bar-2)")).join("")}</div><p class="small">Selected model: <b>${esc(model?.name||"Unavailable")}</b></p>`],
      ["Base classifier","Explain the example score",
        cve?`The API returned ${esc(cve.model_name||"the fitted classifier")} for ${esc(identity)}. Feature-group contributions describe the fitted classifier; stored training-period scores use out-of-fold predictions.`:"The classifier detail is unavailable.",
        contrib(cve?.shap)],
      ["Exploit probability","Combine the score with EPSS",
        "The calibrated estimate reflects the model score and the EPSS information available within the decision window. The stacker’s contribution units are probability.",
        `${facts([["Base model score",number(cve?.raw_score,3)],["EPSS percentile",number(cve?.stacked_with_epss?.epss_percentile,3)],["P(exploit)",percent(cve?.p_exploit)]])}${contrib(cve?.stack_explanation)}`],
      ["Host and cost","Calculate the patch’s benefit",
        patch?`This record is the riskiest CVE reported for patch #${esc(patch.patch_id)} on ${esc(patch.host)}. The patch covers a product’s vulnerabilities together. Benefit weights the combined exploitation probability and impact by host criticality and exposure.`:"No selected patch is available in this inventory.",
        patch?facts([["Host",patch.host],["Product",patch.product],["CVEs covered",number(patch.n_cves)],["Exposure",patch.exposure],["Exposure weight",number(weight,2)],["Criticality",number(patch.criticality)],["Modelled benefit",number(patch.benefit,2)],["Estimated cost",number(patch.cost,1)+" h"]]):""],
      ["Live scoring","Check the publication-record route",
        "The live catalogue uses its receipt-aware route when records differ from enriched historical data. Later-period scores report the distribution-shift experiment separately from the frozen benchmark.",
        `${facts([["Live records",number(live?.cves)],["Drift",drift?.severity||"Unavailable"],["Live route",live?.model_route||"Unavailable"],["Receipt planner PR-AUC",number(later?.receipt_planner?.pr_auc,3)],["EPSS PR-AUC",number(later?.epss?.pr_auc,3)],["Frozen planner PR-AUC",number(later?.legacy_planner?.pr_auc,3)]])}`],
      ["Patch decision","Choose patches within the budget",
        patch?`The returned ${esc(STRAT[D.plan.strategy].name)} plan includes patch #${esc(patch.patch_id)} at a ${budgetPercent(D.plan.pct)}% budget. ${esc(identity)} is one of the CVEs this patch addresses. The result is a modelled recommendation for the loaded inventory.`:"The solver did not return an example patch.",
        patch?`<div class="arch-decision"><span class="tag good">Selected</span><h3>${esc(patch.product)} on ${esc(patch.host)}</h3><p class="mono">${esc(identity)}</p>${facts([["Plan patches",number(D.plan.n_selected)],["Hours used",number(D.plan.cost_used,1)+" h"],["Risk removed",pc(D.plan.risk_removed_pct)],["Required patch",patch.requires>=0?"#"+patch.requires:"None recorded"]])}<a class="btn" href="${esc(target)}">Inspect this patch on the map</a></div>`:""]
    ];
    const heading=`<div class="arch-identity"><span>Example in the current plan</span><b class="mono">${esc(identity)}</b>${patch?`<span>${esc(patch.product)} · ${esc(patch.host)}</span>`:""}${cve?`<span>${frozen?"Frozen study score":esc(cve.model_name||"API score")}</span>`:""}</div>`;
    copy.innerHTML=heading+steps.map(([name,title,description,visual],i)=>`<article class="ac-step" id="arch-step-${i+1}" data-i="${i}"><header><span class="ac-n">Step ${i+1} of ${steps.length} · ${esc(name)}</span><h3>${esc(title)}</h3><p>${description}</p></header><div class="arch-visual">${visual}</div></article>`).join("");
    index.innerHTML=steps.map(([name],i)=>`<button type="button" data-i="${i}" aria-label="Step ${i+1}: ${esc(name)}"><span>${i+1}</span>${esc(name)}</button>`).join("");
    const buttons=[...index.querySelectorAll("button")];
    function activate(i){for(const b of buttons){const active=Number(b.dataset.i)===i;b.classList.toggle("on",active);if(active)b.setAttribute("aria-current","step");else b.removeAttribute("aria-current");}}
    buttons.forEach((b,i)=>b.onclick=()=>{copy.querySelector("#arch-step-"+(i+1)).scrollIntoView({block:"start",behavior:Motion.reduced()?"instant":"smooth"});activate(i);});
    observer=new IntersectionObserver(entries=>{
      const visible=entries.filter(e=>e.isIntersecting).sort((a,b)=>a.boundingClientRect.top-b.boundingClientRect.top);
      if(visible.length)activate(Number(visible[0].target.dataset.i));
    },{rootMargin:"-18% 0px -55% 0px"});
    copy.querySelectorAll(".ac-step").forEach(step=>observer.observe(step));activate(0);
  }
  return {build,reset};
})();
