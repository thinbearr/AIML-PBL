/* Proof on the loaded inventory: every method replayed on the same hosts and patch hours, scored against what attackers really exploited later. */
const PROOF_NAMES = {
  ml_ilp: "Our model", epss_ilp: "EPSS + same planner", epss_sorted: "EPSS score only", cvss_sorted: "Highest CVSS first (usual practice)", random: "Random order" };
const PROOF_COLORS = Object.fromEntries(["ml_ilp", "epss_ilp", "epss_sorted", "cvss_sorted", "random"].map(k => [k, STRAT[k].color]));

function renderProof(out, sw, ord, px = "pf") {
  const at = (s, pct) => sw.rows.find(r => r.strategy === s && r.pct === pct);
    const order = ["ml_ilp", "epss_ilp", "epss_sorted", "cvss_sorted", "random"];
    const N = sw.exposures_total;
    if (!N) {
      out.innerHTML = `<div class="callout mt">None of the CVEs in this inventory were later added to the CISA exploited list, so there is nothing to score here. Use the sample inventory, or one with CVEs from 2022 to 2024, to see the comparison.</div>`;
      return;
    }
    const B = 20, mine = at("ml_ilp", B), usual = at("cvss_sorted", B);
    const fixed = r => Math.round(r.exposure_coverage_pct / 100 * N);
    const ranked = order.map(s => ({ s, v: at(s, B).exposure_coverage_pct })).sort((a, b) => b.v - a.v);
    const place = ranked.findIndex(r => r.s === "ml_ilp") + 1;
    const wins = [10, 20, 30].filter(p => order.every(s => at("ml_ilp", p).exposure_coverage_pct >= at(s, p).exposure_coverage_pct - 1e-9)).length;
    const verdict = place === 1
      ? `With ${B}% of the patch hours, our model fixes <mark>${fixed(mine)} of the ${N}</mark> dangerous exposures (${nf(mine.exposure_coverage_pct, 1)}%). Fixing the highest CVSS first, which most teams do, fixes ${fixed(usual)} (${nf(usual.exposure_coverage_pct, 1)}%).`
      : `With ${B}% of the patch hours, our model fixes ${fixed(mine)} of the ${N} dangerous exposures (${nf(mine.exposure_coverage_pct, 1)}%), ranking ${place} of 5 on this inventory. Highest CVSS first fixes ${fixed(usual)} (${nf(usual.exposure_coverage_pct, 1)}%).`;
    const row = (s, p) => `<td class="num">${s === "ml_ilp" ? "<b>" : ""}${nf(at(s, p).exposure_coverage_pct, 1)}%${s === "ml_ilp" ? "</b>" : ""}</td>`;
    out.innerHTML = `
      <div class="callout mt"><b>The result.</b> ${verdict}${N < 100 ? ` This is a small inventory (${N} dangerous exposures), so treat it as an illustration, not a statistic.` : ""}</div>
      <div class="grid g2 mt" style="gap:30px">
        <section class="card"><h3>Dangerous exposures fixed, as you spend more hours</h3><p class="sub">A dangerous exposure is a host running software with a CVE that was later exploited in the real world. Higher is better; a line that rises early means the first patches matter most.</p><div id="${px}-line"></div>
          <p class="caption">Of ${N} dangerous exposures in this inventory, our model has fixed ${fixed(at("ml_ilp", 10))} after 10% of the hours and ${fixed(at("ml_ilp", 20))} after 20%.</p></section>
        <section class="card"><h3>At ${B}% of the hours: how many were fixed</h3><p class="sub">Same hosts, same hours, only the order of patching differs.</p><div id="${px}-bars"></div>
          <p class="caption">Out of ${N} dangerous exposures. The gap between the top bar and the CVSS bar is the number of real attack paths our model closes that the usual approach leaves open.</p></section>
      </div>
      <section class="card mt"><h3>The same comparison in numbers</h3>
        <table tabindex="0" class="tbl"><thead><tr><th>Method</th><th class="num">10% of hours</th><th class="num">20% of hours</th><th class="num">30% of hours</th><th class="num">Fixed at 20% (of ${N})</th></tr></thead><tbody>
        ${order.map(s => `<tr${s === "ml_ilp" ? ' class="hi"' : ""}><td>${PROOF_NAMES[s]}</td>${row(s, 10)}${row(s, 20)}${row(s, 30)}<td class="num">${fixed(at(s, 20))}</td></tr>`).join("")}</tbody></table>
        <p class="caption">${wins === 3 ? "Our model is on top at all three budgets on this inventory." : `Our model is on top at ${wins} of the 3 budgets shown; the table shows the others plainly.`} Patch hours are a share of the effort needed to fix everything (${nf(sw.total_hours)} hours, ${sw.patches} patches).</p></section>`;
    const outcome = r => r.label === 1 ? `<span class="tag bad">✓ exploited${r.days != null ? ` after ${r.days} d` : ""}</span>` : r.label === 0 ? `<span class="tag">✗ never exploited</span>` : `<span class="tag">too recent</span>`;
    const top = ord.models.map(m => ({ ...m, hits: m.hits_in_top })), most = Math.max(...top.map(m => m.hits));
    out.insertAdjacentHTML("beforeend", `<section class="card mt"><h3>What each model put first, and what really happened</h3>
      <p class="sub">Every model ranks the ${nf(ord.n_cves)} CVEs in this inventory whose outcome is known (very recent CVEs are left out because nobody can judge them yet). Below is the top 10 each one chose, in order. Outcomes are hidden so you can judge the lists yourself; press Reveal to see which CVEs were really added to the CISA exploited list.</p>
      <button class="btn" id="${px}-reveal" style="margin:6px 0 12px">Reveal what really happened</button><div class="tw pf-hide" tabindex="0" role="region" aria-label="Scrollable ranking table" id="${px}-rank" style="max-height:none;overflow-x:auto"><table tabindex="0" class="tbl"><thead><tr><th></th>${top.map(m => `<th${m.key === "p_exploit" ? ' class="hi"' : ""}>${m.name}</th>`).join("")}</tr></thead><tbody>
      <tr class="reveal-only"><td><b>Really exploited, out of its top 10</b></td>${top.map(m => `<td${m.key === "p_exploit" ? ' class="hi"' : ""}><b>${m.hits} of ${m.top.length}</b></td>`).join("")}</tr>
      <tr class="reveal-only"><td>First exploited CVE appears at rank</td>${top.map(m => `<td>${m.first_hit_rank ?? "none"}</td>`).join("")}</tr>
      ${Array.from({ length: ord.n }, (_, i) => `<tr><td class="mut">#${i + 1}</td>${top.map(m => { const r = m.top[i]; return r ? `<td${m.key === "p_exploit" ? ' class="hi"' : ""}><code>${esc(r.cve_id)}</code><br><span class="mut small">${esc(String(r.product || "").replaceAll("_", " "))}</span><span class="reveal-only"><br>${outcome(r)}</span></td>` : "<td></td>"; }).join("")}</tr>`).join("")}
      </tbody></table></div>
      <p class="caption reveal-only">${top.find(m => m.key === "p_exploit").hits >= most ? "Our model puts the most truly exploited CVEs in its top 10 on this inventory." : "On this inventory another model has more exploited CVEs in its top 10; the table shows it plainly."} Out of these ${nf(ord.n_known)} CVEs, ${nf(ord.n_exploited)} were really exploited, so a random top 10 would hold about ${nf(10 * ord.n_exploited / ord.n_known, 1)}.</p></section>`);
    const rb = $("#" + px + "-reveal"); rb.onclick = () => { const box = $("#" + px + "-rank"), on = box.classList.toggle("pf-hide"); rb.textContent = on ? "Reveal what really happened" : "Hide outcomes"; out.querySelectorAll(".caption.reveal-only").forEach(c => c.style.display = on ? "none" : ""); };
    out.querySelectorAll(".caption.reveal-only").forEach(c => c.style.display = "none");
    LineChart($("#" + px + "-line"), { height: 270, xlabel: "Patch hours spent (% of fixing everything)", ylabel: "Dangerous exposures fixed (%)", xfmt: x => nf(x) + "%", yfmt: y => nf(y) + "%", xmax: 40, ymax: 100,
      series: order.map(s => ({ name: PROOF_NAMES[s], color: PROOF_COLORS[s], pts: [[0, 0], ...sw.rows.filter(r => r.strategy === s).map(r => [r.pct, r.exposure_coverage_pct])] })) });
    BarChart($("#" + px + "-bars"), { max: Math.max(...ranked.map(r => fixed(at(r.s, B)))) * 1.15 || 1, fmt: x => nf(x), rows: order.map(s => ({ label: PROOF_NAMES[s], value: fixed(at(s, B)), color: PROOF_COLORS[s], hi: s === "ml_ilp" })) });

  }

PAGES.proof.render = async (v, token) => {
  v.innerHTML = head({ page:"proof", title: "Prove it on an older year", lede: "A current inventory cannot be graded, because nobody knows yet which of its CVEs will be exploited. So upload an inventory of older vulnerabilities (2023 or 2024). We replay it with every method and check each one against what really happened." }) + `
    <div class="card mt"><div class="drop" id="pf-drop" role="button" tabindex="0"><b>⇪ Drop an older-year inventory CSV here, or click to browse</b><span>Hosts with CVEs from 2023 to 2024 · this does not change the inventory you loaded above</span><input type="file" id="pf-file" accept=".csv,text/csv" hidden></div>
      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:14px"><button class="btn" id="pf-sample">Use sample 2024 Q1 inventory</button><a class="btn ghost" href="/sample_proof_inventory.csv" download="inventory_q1_2024.csv">↓ Sample CSV</a></div></div>
    <div id="pf-out"></div>`;
  const out = $("#pf-out");
  let version=0,request;
  onPageLeave(()=>{request?.abort();++version;});
  const run = async (csv, name) => {
    if(!out.isConnected)return;request?.abort();request=new AbortController();const ticket=++version;
    out.innerHTML = `<div class="card mt"><div class="skel" style="width:60%;margin-bottom:10px"></div><div class="skel" style="width:80%"></div><p class="mut small">Replaying every method on ${esc(name)}, about 15 seconds…</p></div>`;
    try { const j = await api("/api/proof", { csv, name }, "POST",request.signal); if (out.isConnected&&ticket===version) renderProof(out, j.sweep, j.orders); }
    catch (e) { if(out.isConnected&&ticket===version&&e.name!=="AbortError")out.innerHTML = `<div class="callout mt">Could not read this file: ${esc(e.message)}. It needs a host column and a cve (or software) column.</div>`; }
  };
  const drop = $("#pf-drop"), file = $("#pf-file");
  drop.onclick = e => { if (e.target !== file) file.click(); };
  drop.onkeydown = e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); file.click(); } };
  file.onchange = async () => { if (file.files[0]) run(await file.files[0].text(), file.files[0].name); };
  ["dragenter", "dragover"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", async e => { const f = e.dataTransfer.files[0]; if (f) run(await f.text(), f.name); });
  $("#pf-sample").onclick = async () => run(await (await fetch("/sample_proof_inventory.csv")).text(), "inventory_q1_2024.csv");
};
