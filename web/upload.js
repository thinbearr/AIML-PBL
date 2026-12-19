/* Step 7: upload an inventory or a scanner export and run the pipeline on it. */
PAGES.upload.render = async v => {
  const real = REAL();
  v.innerHTML = head({ page:"upload", kick: "Step 7 · Bring your own network", title: "Upload an inventory. Watch the pipeline run on it.",
    lede: "Drop in a CSV of hosts and their software (with versions, if you have them) or a vulnerability-scanner export. The site matches it to the CVE data, scores every CVE and builds the patch problem for your network.",
    explain: { what: "A file upload that turns an asset list or scanner findings into the same structures the simulator creates: hosts with exposure and criticality, candidate patches with benefit and cost, and dependencies.",
      why: "This is the real-implementation moment: everything downstream — planner, optimizers, network view, Pareto lab — now runs on <i>your</i> data, not a generated network.",
      say: "Upload the sample inventory, then the sample scanner export. Point out the log: versions are checked against NVD ranges, scanner CVEs are taken as-is, and anything unknown is reported instead of silently dropped." } }) +
    `<div class="grid g21"><div><div class="card"><div class="drop" id="drop" role="button" tabindex="0"><b>⇪ Drop an inventory CSV or SBOM / scanner JSON here, or click to browse</b><span>CSV, Trivy JSON, CycloneDX / SPDX SBOM, or Grype JSON · 8 MB request limit · saved for this workspace</span><input type="file" id="file" accept=".csv,text/csv,.txt,.json,application/json" hidden></div>
      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:14px">
        <button class="btn" id="usesample">Use sample inventory</button><button class="btn" id="usefindings">Use sample scanner export</button><button class="btn" id="usesbom">Use sample SBOM (Trivy)</button>
        <a class="btn ghost" href="/sample_inventory.csv" download="sample_inventory.csv">↓ Inventory CSV</a><button class="btn ghost" id="dlfindings">↓ Scanner CSV</button><button class="btn ghost" id="dlsbom">↓ SBOM JSON</button>
        <button class="btn ghost" id="reset">Reset to simulated network</button></div></div>
      <div class="card mt"><h3>Lab notebook</h3><p class="sub">What the server does with your file, step by step.</p><div class="term" id="term"><div class="entry">Awaiting inventory file</div></div></div></div>
    <div style="display:grid;gap:18px;align-content:start"><div class="card"><h3>Accepted inputs &amp; columns</h3><p class="sub">Upload CSV (with flexible headers) or <b>Trivy / CycloneDX / SPDX / Grype JSON</b>. Use <b>host</b> plus <b>software</b> or <b>cve</b>; the rest are optional.</p><div class="tw" tabindex="0" role="region" aria-label="Scrollable data table" style="max-height:none"><table><tbody>
      <tr><td class="mono">host</td><td>hostname, asset, server, ip …</td></tr>
      <tr><td class="mono">software</td><td>product, application, package … (e.g. "Apache HTTP Server 2.4.51", "linux_kernel", "redis")</td></tr>
      <tr><td class="mono">version</td><td>installed version, or inside the software name <span class="mut">(optional)</span></td></tr>
      <tr><td class="mono">cve</td><td>scanner findings, one or several ids per cell <span class="mut">(optional)</span></td></tr>
      <tr><td class="mono">exposure</td><td>internet / dmz / internal <span class="mut">(optional)</span></td></tr>
      <tr><td class="mono">criticality</td><td>1–5 or low / medium / high / critical <span class="mut">(optional)</span></td></tr>
      <tr><td class="mono">effort_hours · downtime_hours</td><td>measured patch effort <span class="mut">(optional; else estimated by software type)</span></td></tr>
      <tr><td class="mono">requires</td><td>a product on the same host to patch first, or <span class="mono">os</span> <span class="mut">(optional)</span></td></tr>
      <tr><td class="mono">upstream_host</td><td>real attack-graph upstream gateway host <span class="mut">(optional)</span></td></tr>
      <tr><td class="mono">service_group · mitigation</td><td>HA cluster pool; compensating controls (<span class="mono">waf</span>, <span class="mono">segmented</span>, <span class="mono">mfa</span>) <span class="mut">(optional)</span></td></tr></tbody></table></div></div>
      <div class="card"><h3>How CVEs are attached</h3><ol class="small" style="color:var(--ink2);padding-left:18px;margin:0">
        <li><b>Scanner findings</b> — the listed CVE ids, grouped into one patch per host and product.</li>
        <li><b>Software with a version</b> — ${real ? "CVEs whose NVD version range contains that version." : "<span class='mut'>needs the real study; the synthetic data has no version ranges.</span>"}</li>
        <li><b>Software without a version</b> — every open CVE of the product is <i>assumed</i> present; the report counts these separately.</li></ol>
        <p class="small" style="color:var(--ink2);margin:10px 0 0">Patch benefit = criticality × exposure × P(at least one of its CVEs is exploited). A CVE shared by two products on a host is counted once${real ? "; IIS on Windows is patched by the Windows update" : ""}.</p>
        <p class="small mut" style="margin:10px 0 0">${real ? "Windows Server accepts os_build or kb alongside the edition. Hindsight uses CISA KEV. CVEs with less than 365 days of follow-up are marked not yet observable." : "Hindsight outcomes come from the synthetic KEV labels, so they are only meaningful for the synthetic network."}</p></div></div></div>
    <div id="up-result"></div>`;
  const term = $("#term"), result = $("#up-result");
  const log = async lines => {
    term.innerHTML = "";
    for (const [cls, text] of lines) {
      const entry = document.createElement("div"), time = document.createElement("time");
      entry.className = "entry " + cls;
      time.textContent = new Date().toLocaleTimeString("en-GB");
      entry.append(time, document.createTextNode(text)); term.appendChild(entry);
    }
    term.scrollTop = term.scrollHeight;
  };
  const list = (rows, f, max = 4) => rows.slice(0, max).map(f).join(", ") + (rows.length > max ? " …" : "");
  const show = async (r,refresh=false) => {
    const rp = r.report, ex = rp.exposure || {}, m = rp.matching || {}, op = rp.operational || {};
    const lines = [["cmd", `Analyse ${r.meta.name || "inventory"}  (${nf(rp.rows)} rows)`],
      ["ok", `✓ columns → ${Object.entries(rp.columns).map(([k, c]) => `${k}=${c}`).join("  ")}`],
      ...rp.notes.map(n => ["warn", `✗ ${n}`]),
      ["ok", `✓ ${rp.hosts} hosts · internet ${ex.internet || 0} · dmz ${ex.dmz || 0} · internal ${ex.internal || 0}`],
      ["ok", `✓ ${rp.products} products: ${m.findings || 0} from scanner findings, ${m.versioned || 0} version-matched, ${m.assumed || 0} assumed (no version)`]];
    if (rp.unmatched_total) lines.push(["warn", `✗ skipped ${rp.unmatched_total} rows with unrecognised software: ${list(rp.unmatched, u => u.raw)}`]);
    if (m.unknown_cves_total) lines.push(["warn", `✗ ${m.unknown_cves_total} CVE ids are not in the study dataset: ${list(m.unknown_cves, u => u.cve_id)}`]);
    if (m.not_affected_total) lines.push(["ok", `✓ ${m.not_affected_total} installed versions have no known CVE: ${list(m.not_affected, x => `${x.product} ${x.version || ""} on ${x.host}`)}`]);
    if (m.serviced_by_os_total) {
      const pairs = Object.entries(m.serviced_by_os.reduce((acc, x) => { const k = `${x.product} → ${x.patched_by}`; acc[k] = (acc[k] || 0) + 1; return acc; }, {}));
      lines.push(["ok", `✓ ${m.serviced_by_os_total} components are patched by their host's OS update (${pairs.map(([k, n]) => n > 1 ? `${k} ×${n}` : k).join(", ")})`]);
    }
    if (m.shared_cves) lines.push(["ok", `✓ ${m.shared_cves} CVEs shared by two products on one host, counted once`]);
    lines.push(["ok", `✓ ${nf(rp.cves)} distinct CVEs · ${nf(rp.instances)} host–CVE instances, each scored by the ${real ? "planner model with EPSS" : "calibrated model"}`],
      ["ok", `✓ built ${rp.patches} candidate patches · ${nf(rp.total_cost)} h total effort · measured effort on ${op.effort_given || 0} of ${op.items || rp.patches}`],
      ["ok", `✓ attack-path topology: ${rp.topology_source === "given" ? "uploaded upstream_host graph" : "illustrative tiered simulator"}`]);
    if ((rp.dropped_requirements || []).length) lines.push(["warn", `✗ ignored ${rp.dropped_requirements.length} prerequisites that name no patch on the same host`]);
    lines.push(["ok", "✓ planner, network view and optimizers now use this inventory"]);
    await log(lines);
    if(refresh)window.refreshToolPlanner?.();
    const howRows = [["Scanner findings", m.findings || 0, "CVE ids taken as-is"], ["Version-matched", m.versioned || 0, real ? "NVD CPE version ranges" : "—"],
      ["Assumed (no version)", m.assumed || 0, "all open CVEs of the product"], ["No known CVE", m.not_affected_total || 0, "installed version not affected"],
      ["Patched by the OS update", m.serviced_by_os_total || 0, "e.g. IIS on Windows"]];
    result.innerHTML = `<div class="mt">${figs([
      fig({ kind: "count", label: "Hosts", value: nf(rp.hosts), sub: `${nf(rp.matched_rows)} rows matched` }),
      fig({ kind: "count", label: "Products matched", value: nf(rp.products), sub: rp.unmatched_total ? `<span class="tag warn">${nf(rp.unmatched_total)} rows skipped</span>` : "all rows matched" }),
      fig({ kind: "count", label: "Open CVEs attached", value: nf(rp.cves), sub: `${nf(rp.instances)} host–CVE instances` }),
      fig({ kind: "count", label: "Candidate patches", value: nf(rp.patches), sub: `${nf(rp.total_cost)} h to apply them all` })])}</div>
      <div class="grid g2 mt"><div class="card"><h3>How CVEs were attached</h3><p class="sub">Host/product pairs by evidence type</p><div class="tw" tabindex="0" role="region" aria-label="Scrollable data table" style="max-height:none"><table><thead><tr><th>Evidence</th><th class="num">Pairs</th><th>Meaning</th></tr></thead><tbody>${howRows.map(([a, b, c]) => `<tr><td>${a}</td><td class="num"><b>${b}</b></td><td class="mut">${c}</td></tr>`).join("")}</tbody></table></div>
        ${m.unknown_cves?.length ? `<h3 class="mt">CVE ids not in the dataset</h3><div class="chips">${m.unknown_cves.map(u => `<span class="tag bad">✗ ${esc(u.cve_id)} ×${u.rows}</span>`).join("")}</div>` : ""}
        ${rp.mapping.length ? `<h3 class="mt">How your software names were matched</h3><div class="tw" tabindex="0" role="region" aria-label="Scrollable data table" style="max-height:260px"><table><thead><tr><th>You wrote</th><th>Matched to</th><th class="num">Rows</th></tr></thead><tbody>${rp.mapping.map(x => `<tr><td>${esc(x.raw)}</td><td class="mono" style="color:var(--acc)">✓ ${esc(x.product)}</td><td class="num">${x.rows}</td></tr>`).join("")}</tbody></table></div>` : ""}
        ${rp.unmatched.length ? `<h3 class="mt">Not recognised</h3><div class="chips">${rp.unmatched.map(u => `<span class="tag bad">✗ ${esc(u.raw)} ×${u.rows}</span>`).join("")}</div>` : ""}</div>
      <div class="card"><h3>Riskiest hosts before any patching</h3><p class="sub">Sum of patch benefits on the host: criticality × exposure × P(at least one CVE of each product is exploited).</p><div class="tw" tabindex="0" role="region" aria-label="Scrollable data table" style="max-height:300px"><table><thead><tr><th>Host</th><th>Exposure</th><th class="num">Crit</th><th class="num">Risk</th></tr></thead><tbody>${rp.top_hosts.map(h => `<tr><td class="mono">${esc(h.host)}</td><td>${expTag(h.exposure)}</td><td class="num">${h.criticality}</td><td class="num"><b>${nf(h.initial_risk, 2)}</b></td></tr>`).join("")}</tbody></table></div>
      <div style="display:flex;gap:10px;margin-top:16px;flex-wrap:wrap"><a class="btn" href="#/planner">Open the patch planner →</a><a class="btn ghost" href="#/network">See your network</a></div></div></div>`;
  };
  let busy=false;
  const setUploading=on=>{
    busy=on;
    for(const id of ["usesample","usefindings","usesbom","reset","file"]){const el=$("#"+id,v);if(el)el.disabled=on;}
    $("#drop",v)?.setAttribute("aria-disabled",String(on));
  };
  const send = async (text, name) => {
    if(busy||!result.isConnected)return;
    setUploading(true);
    result.innerHTML = "";
    await log([["cmd", `Upload ${name}  (${nf(text.length)} bytes)`], ["ok", "parsing, matching software and CVE ids"]]);
    try {
      const j = await api("/api/upload", {csv: text, name, inventory_id: ST.meta.inventory_id}, "POST");
      ST.meta = j.meta; ST.plan = null; ST.strategies = null; updatePill(); toast(`Loaded ${j.report.hosts} hosts, ${j.report.patches} patches`);
      if (result.isConnected) await show(j,true);else route(true);
    } catch (e) { if(result.isConnected) await log([["cmd", `Upload ${name}`], ["err", `✗ ${e.message}`], ["warn", "Note · the file needs a host column plus a software or cve column"]]); }
    finally {if(result.isConnected)setUploading(false);}
  };
  const findings = () => api("/api/sample_findings");
  const sbomSample = () => api("/api/sample_sbom");
  const pick = async f => { if (f&&!busy) send(await f.text(),f.name); };
  const drop = $("#drop"), file = $("#file");
  drop.onkeydown = e => { if (!busy&&(e.key === "Enter" || e.key === " ")) {e.preventDefault(); file.click();} };
  drop.onclick = e => { if (!busy&&e.target !== file) file.click(); }; file.onchange = () => pick(file.files[0]);
  ["dragenter", "dragover"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", e => pick(e.dataTransfer.files[0]));
  $("#usesample").onclick = async () => send(await (await fetch("/sample_inventory.csv")).text(), "sample_inventory.csv");
  $("#usefindings").onclick = async () => { try { const f = await findings(); send(f.csv, f.name); } catch (e) { toast(e.message); } };
  $("#usesbom").onclick = async () => { try { const f = await sbomSample(); send(f.json, f.name); } catch (e) { toast(e.message); } };
  $("#dlfindings").onclick = async () => {
    try { const f = await findings(), a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([f.csv], { type: "text/csv" })); a.download = f.name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    } catch (e) { toast(e.message); }
  };
  $("#dlsbom").onclick = async () => {
    try { const f = await sbomSample(), a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([f.json], { type: "application/json" })); a.download = f.name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    } catch (e) { toast(e.message); }
  };
  $("#reset").onclick = async () => {
    if(busy)return;setUploading(true);
    try {
      ST.meta = await api("/api/inventory", {inventory_id: ST.meta.inventory_id}, "POST"); ST.plan = null; ST.strategies = null; updatePill(); result.innerHTML = "";
      await log([["cmd", "Reset"], ["ok", `✓ back to the simulated network (${ST.meta.hosts} hosts)`]]); toast("Reset to simulated network");
      if(result.isConnected)window.refreshToolPlanner?.();else route(true);
    } catch (e) { toast(e.message); } finally {if(result.isConnected)setUploading(false);}
  };
  if (ST.meta.source === "upload" && ST.meta.report) show({ report: ST.meta.report, meta: ST.meta });
};
