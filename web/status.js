/* System status: everything /api/health reports, the loaded inventory's settings, both drift reports,
   and background optimizer jobs (/api/jobs). */
const when = iso => { if (!iso) return "–"; const d = new Date(iso); return isNaN(d) ? esc(iso) : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }); };
const ago = hours => hours == null ? "unknown" : hours < 1 ? `${Math.round(hours * 60)} min ago` : hours < 48 ? `${nf(hours, 1)} h ago` : `${nf(hours / 24, 1)} days ago`;
const kv = rows => `<dl class="kv">${rows.filter(Boolean).map(([k, v, cls]) => `<dt>${k}</dt><dd${cls ? ` class="${cls}"` : ""}>${v}</dd>`).join("")}</dl>`;
const health = (tone, text) => `<span class="health ${tone}">${text}</span>`;
ST.jobs = ST.jobs || [];

PAGES.status.render = async (v, token) => {
  const [h, meta] = await Promise.all([api("/api/health"), api("/api/meta")]);
  ST.health = h;
  if (token !== _routeToken) return;
  const live = h.live || null, rf = h.refresh || null, rd = h.receipt_drift, fd = h.drift, m = meta;
  const route = live?.model_route || rd?.recommended_route || fd?.recommended_route;
  const refreshTone = !rf ? "off" : rf.stale || rf.state === "failed" ? "bad" : (rf.warnings || []).length ? "warn" : "good";
  const driftTone = d => !d ? "off" : !d.drift_detected ? "good" : d.severity === "high" ? "bad" : "warn";
  const sev = d => !d ? "not run" : d.drift_detected ? `shift ${esc(d.severity || "")}` : "no shift";
  const followUp = live && live.cves ? 100 * live.unlabelled / live.cves : null;
  v.innerHTML = head({ page:"status", title: "System status", lede: "What the server is running, how fresh the live data is, whether new CVEs still look like the data the model learned from, and the optimizer jobs started from this browser." }) + `
    <div class="figband">${figs([
      fig({ kind: "watch", label: "Service", value: h.status === "ok" ? "Online" : esc(h.status), sub: `${esc(h.storage)} storage · ${esc(h.mode)} mode · ${h.tls ? "HTTPS" : "plain HTTP"}`, note: "" }),
      rf ? fig({ kind: "watch", label: "Live catalogue age", value: rf.catalogue_age_hours == null ? "–" : nf(rf.catalogue_age_hours, 1), unit: rf.catalogue_age_hours == null ? "" : "h", better: "down",
        meter: rf.catalogue_age_hours == null ? null : { v: rf.catalogue_age_hours, max: 72, unit: " h", ticks: [{ v: 48, label: "stale at 48 h", alarm: true }] },
        sub: rf.last_success ? `last successful refresh ${when(rf.last_success)}` : "no refresh recorded", note: "Hours since the live CVE catalogue was last rebuilt by src/refresh.py. After 48 hours it is flagged as stale." })
        : fig({ kind: "watch", label: "Live catalogue", value: "Off", muted: true, sub: "the synthetic study has no live data", note: "" }),
      fig({ kind: "count", label: live ? "Live CVEs scored" : "CVEs scored", value: nf(live?.cves ?? h.scored_cves), sub: live ? `${nf(h.scored_cves)} CVEs in all, study included` : esc(h.dataset_label), note: "" }),
      fig({ kind: "watch", label: "New CVEs vs training data", value: rd || fd ? (rd || fd).drift_detected ? "Shift" : "Stable" : "–", sub: rd || fd ? `${sev(rd || fd)} · routed to <b>${esc(route || "the frozen model")}</b>` : "drift guard not run", note: "" })])}</div>

    <div class="statusgrid">
      <section class="card"><div class="head"><div class="grow"><h3>Server</h3></div>${health(h.status === "ok" ? "good" : "bad", h.status === "ok" ? "Healthy" : esc(h.status))}</div>
        ${kv([["Dataset", esc(h.dataset_label || h.dataset)], ["Storage", esc(h.storage)], ["Mode", h.mode === "team" ? "team (sign-in, shared workspaces)" : "local (single user)"],
          ["Transport", h.tls ? "HTTPS (TLS on)" : "plain HTTP"], ["Solver workers", `${nf(h.solver_workers)} process${h.solver_workers === 1 ? "" : "es"}`],
          ["Version matching", h.version_matching ? health("good", "NVD version ranges loaded") : health("off", "not available")],
          ST.session?.team && ["Signed in", `${esc(ST.session.user)}${ST.session.role ? ` · ${esc(ST.session.role)}` : ""}${ST.session.workspace?.name ? ` · ${esc(ST.session.workspace.name)}` : ""}`]])}</section>

      <section class="card"><div class="head"><div class="grow"><h3>Live data refresh</h3></div>${health(refreshTone, !rf ? "Not used" : rf.stale ? "Stale" : rf.state === "failed" ? "Last run failed" : "Fresh")}</div>
        ${rf ? kv([["State", esc(rf.state)], ["Last success", when(rf.last_success)], ["Catalogue built", `${when(live?.refreshed_at)} (${ago(rf.catalogue_age_hours)})`],
          ["CISA KEV release", when(live?.kev_release)], ["Latest EPSS", esc(live?.epss_latest || "–")],
          ["Warnings", (rf.warnings || []).length ? rf.warnings.map(w => `<span class="tag warn">${esc(w)}</span>`).join(" ") : "none"]])
          : `<p class="sub">The synthetic study is fixed; nothing is refreshed.</p>`}
        <p class="small mut" style="margin:12px 0 0">Refresh by hand with <span class="mono">python src/refresh.py</span>; the server reloads the new catalogue by itself.</p></section>

      ${live ? `<section class="card"><h3>Live CVE catalogue</h3>
        ${kv([["CVEs scored", nf(live.cves)], ["Outcome still open", `${nf(live.unlabelled)}${followUp != null ? ` (${nf(followUp, 1)}%)` : ""} inside their 365-day follow-up window`],
          ["Withdrawn", `${nf(live.withdrawn_cves)} rejected or withdrawn CVEs kept out of plans`], ["Corrected study CVEs", `${nf(live.corrected_study_cves)} with newer NVD metadata (the frozen study is not rewritten)`],
          ["Scoring route", esc(live.model_route || "–")],
          ["Frozen model", `<span class="mono" title="${esc(live.model_sha256)}">${esc((live.model_sha256 || "").slice(0, 16))}…</span>`],
          ["Receipt model", live.receipt_model_sha256 ? `<span class="mono" title="${esc(live.receipt_model_sha256)}">${esc(live.receipt_model_sha256.slice(0, 16))}…</span>` : "–"]])}
        ${followUp != null ? `<div class="fig-meter" style="--k:var(--k-count);margin-top:14px" role="img" aria-label="${nf(followUp, 1)}% of live CVEs still inside the follow-up window"><i style="width:${followUp}%"></i></div><div class="fig-scale"><span>outcome open ${nf(followUp, 0)}%</span><span>known ${nf(100 - followUp, 0)}%</span></div>` : ""}</section>` : ""}

      <section class="card"><h3>Loaded inventory</h3>
        ${kv([["Source", m.source === "upload" ? `uploaded · ${esc(m.name || "")}` : `simulated (seed ${m.seed})`], ["Inventory id", esc(m.inventory_id), "mono"],
          ["Hosts", nf(m.hosts)], ["Candidate patches", `${nf(m.patches)} · ${nf(m.dependencies)} need another patch first`],
          ["Effort to patch everything", `${nf(m.total_cost)} h`], ["Initial modelled risk", nf(m.total_risk, 1)],
          ["Later-exploited host–CVE pairs", nf(m.total_exploited)], ["Attack paths", m.topology_source === "given" ? "from the uploaded upstream_host column" : "simulated tiers"]])}
        <h4 class="mt" style="margin-bottom:6px">Planner settings (config.yaml)</h4>
        ${kv([["Exposure weights", Object.entries(m.weights || {}).map(([k, w]) => `${esc(k)} ${nf(w, 1)}`).join(" · ")], ["Default downtime window", `${nf(m.downtime_default)}% of total downtime`],
          ["Missed exploit : false alarm", `${nf(m.cost_ratio)} : 1`], ["Attack-path γ", nf(m.gamma, 1)]])}</section>
    </div>

    ${[["Against the 2024 publication-day records", "What the receipt model was trained on. This is the check that matters for live scoring.", rd],
       ["Against the enriched study data", "What the frozen 2024 model was trained on. New records always differ from it (NVD enriches them later), which is why live CVEs are routed to the receipt model.", fd]]
      .filter(x => x[2]).map(([t, sub, d]) => `<section class="card mt"><div class="head"><div class="grow"><h3>Drift guard: ${t}</h3><div class="sub">${sub}</div></div>${health(driftTone(d), sev(d))}</div>
        ${driftFigs(d, route, true)}
        ${(d.reasons || []).length ? `<ul class="small" style="color:var(--ink2);margin:12px 0 0;padding-left:18px">${d.reasons.map(r => `<li>${esc(r)}</li>`).join("")}</ul>` : `<p class="small mut" style="margin:12px 0 0">No field moved past its alarm level.</p>`}</section>`).join("")}

    <section class="card mt"><div class="head"><div class="grow"><h3>Background optimizer jobs</h3><div class="sub">Long solves can run on the server while you keep working. A job uses the planner settings you chose (budget ${budgetPercent(ST.pct)}%, ${esc(STRAT[ST.strategy].name)}, downtime ${ST.dt}%). Finished jobs are kept for 15 minutes.</div></div></div>
      <div class="sec-actions"><label class="f" for="job-kind" style="margin:0">Job</label>
        <select id="job-kind"><option value="plan">Patch plan</option><option value="strategies">All strategies at this budget</option><option value="pareto">NSGA-II Pareto front</option><option value="replay">CVSS vs model replay</option></select>
        <button class="btn" id="job-go">${ic("play", 13)} Start job</button></div>
      <div class="jobs" id="jobs"></div></section>`;
  drawJobs();
  $("#job-go").onclick = startJob;
};

function jobSummary(j) {
  const r = j.result;
  if (j.status === "failed") return `<span class="tag bad">${esc(j.error || "failed")}</span>`;
  if (!r) return "";
  if (j.kind === "plan") return `${nf(r.n_selected)} patches · ${pc(r.risk_removed_pct, 1)} modelled risk removed · ${nf(r.cost_used)} h · solved in ${nf(r.runtime_s, 2)} s`;
  if (j.kind === "strategies") return r.map(s => `${esc(STRAT[s.strategy]?.name || s.strategy)} ${pc(s.risk_removed_pct, 1)}`).join(" · ");
  if (j.kind === "pareto") return `${nf(r.snapshots?.at(-1)?.risk.length ?? 0)} plans on the front · ${nf(r.selected, 1)} risk removed at ${budgetPercent(r.pct)}% (ILP ${nf(r.ilp, 1)}) · ${nf(r.runtime_s, 1)} s`;
  if (j.kind === "replay") return r.plans.map(p => `${esc(STRAT[p.strategy]?.name || p.strategy)}: ${nf(p.n_selected)} patches, ${pc(p.risk_removed_pct, 1)} risk removed`).join(" · ");
  return "done";
}
function drawJobs() {
  const box = $("#jobs"); if (!box) return;
  const names = { plan: "Patch plan", strategies: "All strategies", pareto: "Pareto front", replay: "CVSS vs model replay" };
  const tone = s => ({ done: "good", failed: "bad", running: "warn", queued: "off" }[s] || "off");
  const took = j => j.finished && j.started ? ` · ran ${nf(j.finished - j.started, 1)} s` : "";
  box.innerHTML = ST.jobs.length ? ST.jobs.map(j => `<div class="job">${health(tone(j.status), esc(j.status))}<b>${names[j.kind] || esc(j.kind)} <span class="mut small" style="font-weight:400">· ${esc(j.label || "")}</span></b>
      <span class="mono small mut">${esc(j.id.slice(0, 8))}</span><small>${j.created ? `started ${new Date(j.created * 1000).toLocaleTimeString()}${took(j)}` : ""}${j.status === "done" || j.status === "failed" ? ` · ${jobSummary(j)}` : ""}</small></div>`).join("")
    : `<p class="small mut" style="margin:0">No jobs started from this browser yet.</p>`;
}
async function startJob() {
  const kind = $("#job-kind").value, go = $("#job-go");
  const params = { kind, ...planParams(), ...(kind === "pareto" ? { pop: 60, gens: 60 } : {}) };
  go.disabled = true;
  try {
    const j = await api("/api/jobs", params, "POST");
    j.label = `${budgetPercent(ST.pct)}% budget${kind === "plan" ? ` · ${STRAT[ST.strategy].name}` : ""}`;
    ST.jobs.unshift(j); ST.jobs.splice(8); drawJobs();
    pollJob(j);
  } catch (e) { toast("Could not start the job: " + e.message); }
  finally { go.disabled = false; }
}
async function pollJob(job) {
  while (job.status === "queued" || job.status === "running") {
    await new Promise(r => setTimeout(r, 800));
    try { Object.assign(job, await api("/api/jobs", { id: job.id })); }
    catch (e) { job.status = "failed"; job.error = e.message; }
    drawJobs();
  }
  if (job.status === "done") toast(`Job finished: ${job.label}`);
}
