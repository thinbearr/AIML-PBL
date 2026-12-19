/* The model architecture on the Overview, pinned. The diagram is the real pipeline (src/model.py, src/receipt_model.py):
   as you scroll, the camera travels from block to block and each block opens on live numbers from the API.
   story.js picks one exploited CVE from the current plan and passes it in as D.cve, with the patch that fixes it as D.patchRow.
   Uses $, $$, esc (app.js), nf (charts.js), Motion, and MODEL_NAMES (story.js). story.js calls build, update and reset;
   phones and reduced motion get the cards in story-trace.js instead. */
(() => {
  const clamp = (v, a = 0, b = 1) => Math.min(b, Math.max(a, v));
  const NW = 520, NH = 340;                                     // every block has the same size, so the camera framing is constant
  const POS = { cve: [0, 300], feat: [700, 20], bert: [700, 580], cand: [1400, 300], xgb: [2100, 300], stack: [2800, 300], plan: [3500, 300], live: [2450, 900] };
  const STAGES = ["cve", "feat", "bert", "cand", "xgb", "stack", "plan", "live", "all"];
  const WORLD = [-80, -170, 4180, 1340];
  const VH_PER_STAGE = 170;
  const WIRES = [
    { to: "feat", d: "M520 440 C610 440 610 190 700 190" },
    { to: "bert", d: "M520 500 C610 500 610 750 700 750" },
    { to: "cand", d: "M1220 190 C1310 190 1310 440 1400 440", label: ["146 features", 1232, 172] },
    { to: "cand", d: "M1220 750 C1310 750 1310 500 1400 500", side: 1, label: ["64 text components", 1232, 784] },
    { to: "xgb", d: "M1920 470 L2100 470", label: ["selected", 1936, 456] },
    { to: "stack", d: "M2620 440 L2800 440", label: ["log-odds", 2636, 426] },
    { to: "stack", d: "M260 300 V-80 H2960 V300", label: ["EPSS percentile at publication (within 31 days)", 1240, -94] },
    { to: "plan", d: "M3320 470 L3500 470", label: ["P(exploit)", 3336, 456] },
    { to: "live", d: "M260 640 V1070 H2450", label: ["new NVD records, every day", 900, 1056] },
    { to: "live", d: "M2970 1070 H3760 V640", build: 1, label: ["live scores", 3040, 1056] },
  ];

  const T = (x, y, s, cls = "t", at = 0, extra = "") => `<text x="${x}" y="${y}" class="a ${cls}" style="--at:${at}" ${extra}>${s}</text>`;
  const wrap = (s, n) => { const out = []; let line = ""; for (const w of String(s).split(/\s+/)) { if ((line + " " + w).trim().length > n) { out.push(line); line = w; } else line = (line + " " + w).trim(); } if (line) out.push(line); return out; };
  const logit = p => { p = clamp(p, 1e-4, 1 - 1e-4); return Math.log(p / (1 - p)); };
  const frame = (k, title, tag, body, big) => {
    const [x, y] = POS[k];
    return `<g class="node future" data-k="${k}" transform="translate(${x} ${y})">
      <rect class="n-box" width="${NW}" height="${NH}" rx="14"/>
      <path class="n-head" d="M0 14a14 14 0 0 1 14-14h${NW - 28}a14 14 0 0 1 14 14v30h-${NW}z"/>
      <text class="n-title" x="20" y="29">${esc(title)}</text><text class="n-tag" x="${NW - 20}" y="28" text-anchor="end">${esc(tag)}</text>
      <g class="n-body">${body}</g>
      <text class="big-label" x="${NW / 2}" y="${NH / 2 + 22}" text-anchor="middle">${esc(big)}</text></g>`;
  };

  /* ---------- the blocks ---------- */
  function blocks(D, C) {
    const m = D.model?.metrics || {}, meta = m._meta || {}, tm = meta.text_model || {}, live = D.health?.live || {};
    const rd = D.health?.receipt_drift || D.health?.drift, lp = D.model?.later_period?.models || {}, unc = D.model?.uncertainty?.models || {};
    const nFeat = m.xgboost?.features || 146, coef = m.planner?.coefficients || {};
    const out = {};

    /* 1 · the input record */
    const desc = wrap(C?.description?.split("\n")[0] || "", 78).slice(0, 3);
    if (desc.length === 3) desc[2] = desc[2].replace(/\W*\w*$/, "") + " …";
    out.cve = frame("cve", "One CVE record", "input", C ? `
      ${T(20, 82, esc(C.cve_id), "tb t20", .02)}${T(500, 82, `published ${esc(C.published)}`, "tm", .02, 'text-anchor="end"')}
      ${desc.map((l, i) => T(20, 110 + i * 18, esc(l), "t", .1 + i * .04)).join("")}
      ${T(20, 182, `CVSS ${nf(C.cvss, 1)} · attack vector ${esc(C.av)} · ${esc(C.impact)}`, "tm", .3)}
      ${T(20, 204, `CWE-${esc(C.cwe)} · ${esc(C.vendor)} / ${esc(C.product)}`, "tm", .38)}
      ${C.stacked_with_epss?.epss_known ? T(20, 226, `EPSS percentile at publication ${nf(C.stacked_with_epss.epss_percentile, 3)}`, "tm", .46) : T(20, 226, "No EPSS score within 31 days", "tm", .46)}
      <line class="a n-rule" style="--at:.55" x1="20" x2="500" y1="248" y2="248"/>
      ${C.label === 1 ? T(20, 276, `Label: added to CISA KEV on ${esc(C.kev_date)}`, "tk", .62) : T(20, 276, "Label: not in CISA KEV within 365 days", "tm", .62)}
      ${T(20, 298, "Hidden from the model. It is what the model has to predict.", "ts", .7)}` : T(20, 90, "The example CVE could not be loaded.", "t", 0), "Input");

    /* 2 · featurizer: the 146 columns, grouped (counts from config.yaml; drawn as one block if they stop adding up) */
    let groups = [["CVSS vector and impact, one-hot", 22], ["CVSS base score", 1], ["Weakness type, top 20 CWEs", 20], ["Vendor and product frequency", 2], ["Reference count", 1], ["Description words, TF-IDF", 100]];
    if (groups.reduce((s, g) => s + g[1], 0) !== nFeat) groups = [["All inputs", nFeat]];
    let y = 74, idx = 0, cells = "", labels = "";
    for (const [name, n] of groups) {
      labels += T(20, y + 7, esc(name), "t", .05 + idx / nFeat * .55) + T(232, y + 7, nf(n), "tm", .05 + idx / nFeat * .55, 'text-anchor="end"');
      for (let k = 0; k < n; k++) {
        const col = k % 27, row = Math.floor(k / 27);
        cells += `<rect class="a cell" style="--at:${(.05 + idx / nFeat * .6).toFixed(3)}" x="${250 + col * 9}" y="${y + row * 10 - 2}" width="7" height="7" rx="1.5"/>`;
        idx++;
      }
      y += Math.ceil(n / 27) * 10 + 14;
    }
    out.feat = frame("feat", "Featurizer", `${nf(nFeat)} numbers per CVE`, `${labels}${cells}
      ${T(20, 300, "EPSS is not one of these. It joins later, in the stacker.", "ts", .75)}
      ${T(20, 318, "Vocabulary, frequencies and medians are fitted on training years only.", "ts", .8)}`, "Featurizer");

    /* 3 · CySecBERT branch */
    const words = (C?.description || "").split(/\s+/).slice(0, 9);
    let wx = 20, chips = "";
    words.forEach((w, i) => { const wd = Math.min(14 + w.length * 6.6, 120); if (wx + wd > 500) return; chips += `<g class="a" style="--at:${.02 + i * .03}"><rect class="chip" x="${wx}" y="62" width="${wd}" height="22" rx="4"/><text class="tm" x="${wx + 7}" y="77">${esc(w)}</text></g>`; wx += wd + 6; });
    const layers = Array.from({ length: 12 }, (_, i) => `<rect class="a layer" style="--at:${(.25 + i * .03).toFixed(2)}" x="${20 + i * 19}" y="128" width="14" height="96" rx="3"/>`).join("");
    const usesText = Object.keys(MODEL_NAMES).filter(k => m[k]?.uses_text).length;
    out.bert = frame("bert", "CySecBERT text encoder", `${esc(tm.parameters || "109.5M")} parameters`, `${chips}
      ${T(20, 110, `WordPiece tokens, at most ${nf(tm.max_tokens || 128)}`, "ts", .18)}
      ${layers}${T(20, 244, "12 transformer layers", "ts", .55)}
      ${T(270, 138, "mean of the last hidden states", "ts", .6)}
      <rect class="g vec" style="--at:.62" x="270" y="148" width="200" height="14" rx="3"/>${T(478, 160, nf(tm.dimensions || 768), "tm", .62)}
      ${T(270, 192, "PCA, fitted on training years", "ts", .72)}
      <rect class="g vec hi" style="--at:.75" x="270" y="202" width="${(200 * (tm.pca_components || 64) / (tm.dimensions || 768)).toFixed(1)}" height="14" rx="3"/>
      ${T(300, 214, `${nf(tm.pca_components || 64)} numbers · ${nf((tm.pca_variance_explained || 0) * 100, 1)}% kept`, "tm", .75)}
      ${T(20, 284, `Read by ${usesText} candidate models and by the live receipt model.`, "t", .85)}
      ${T(20, 304, "The frozen 2024 winner, plain XGBoost, does not use it.", "ts", .9)}`, "CySecBERT");

    /* 4 · candidates */
    const cand = Object.keys(MODEL_NAMES).filter(k => m[k]?.selection_score != null).sort((a, b) => m[b].selection_score - m[a].selection_score);
    const best = m.planner?.base_model || cand[0], smax = Math.max(...cand.map(k => m[k].selection_score), 1e-9);
    out.cand = frame("cand", `${cand.length} candidates compete`, `chosen on ${(meta.selection_years || [2022, 2023]).join(" + ")}`, cand.map((k, i) => {
      const yy = 80 + i * 28, at = (.08 + i * .07).toFixed(2), win = k === best;
      return `${T(20, yy + 11, esc(MODEL_NAMES[k]), win ? "tb t13" : "t", at)}<rect class="track" x="200" y="${yy}" width="240" height="12" rx="3"/>
        <rect class="g ${win ? "swin" : "sb"}" style="--at:${at}" x="200" y="${yy}" width="${(240 * m[k].selection_score / smax).toFixed(1)}" height="12" rx="3"/>
        ${T(500, yy + 11, nf(m[k].selection_score, 3), win ? "tm tb" : "tm", at, 'text-anchor="end"')}`;
    }).join("") + `
      ${T(20, 292, "Mean PR-AUC over two rolling validation years. The decision tree is", "ts", .7)}
      ${T(20, 310, "trained for explanation but left out of the selection.", "ts", .7)}`, "Candidates");

    /* 5 · XGBoost: 500 trees + TreeSHAP for the example */
    const trees = Array.from({ length: 500 }, (_, i) => `<rect class="a tree" style="--at:${(i / 500 * .45).toFixed(3)}" x="${20 + (i % 20) * 8.5}" y="${66 + Math.floor(i / 20) * 8.5}" width="6" height="6" rx="1"/>`).join("");
    const sh = C?.shap, short = { "Reference count": "References", "CVSS base score": "CVSS score", "Impact (C/I/A)": "Impact C/I/A", "Vendor / product popularity": "Vendor, product", "CVSS vector (AV/AC/PR/UI/S)": "CVSS vector", "Weakness type (CWE)": "Weakness (CWE)", "Description wording": "Wording", "Description meaning (CySecBERT)": "Text meaning", "EPSS inside the model": "EPSS" };
    let wf = "";
    if (sh) {
      const rows = sh.contrib.slice(0, 7); let run = sh.baseline; const pts = [run];
      rows.forEach(r => { run += r.delta; pts.push(run); });
      const lo = Math.min(0, ...pts, sh.output), hi = Math.max(...pts, sh.output), X = v => 312 + (v - lo) / (hi - lo || 1) * 136;   // clear of the labels and the number column
      wf += T(215, 74, `Why ${esc(C.cve_id)} got its score`, "ts", .45) + T(215, 90, "TreeSHAP, in log-odds", "ts", .45);
      wf += `<line class="a n-rule" style="--at:.45" x1="${X(0)}" x2="${X(0)}" y1="98" y2="${110 + (rows.length + 1) * 22}"/>`;
      wf += T(215, 116, "Average CVE", "t", .5) + `<rect class="a sb" style="--at:.5" x="${Math.min(X(0), X(sh.baseline))}" y="106" width="${Math.abs(X(sh.baseline) - X(0)).toFixed(1)}" height="12" rx="2"/>` + T(500, 116, nf(sh.baseline, 2), "tm", .5, 'text-anchor="end"');
      let acc = sh.baseline;
      rows.forEach((r, i) => {
        const yy = 128 + i * 22, a0 = X(acc), a1 = X(acc + r.delta), at = (.52 + i * .05).toFixed(2); acc += r.delta;
        wf += T(215, yy + 10, esc(short[r.group] || r.group), "t", at) + `<rect class="a ${r.delta >= 0 ? "pos" : "neg"}" style="--at:${at}" x="${Math.min(a0, a1).toFixed(1)}" y="${yy}" width="${Math.max(1.5, Math.abs(a1 - a0)).toFixed(1)}" height="12" rx="2"/>`
          + T(500, yy + 10, (r.delta >= 0 ? "+" : "−") + nf(Math.abs(r.delta), 2), "tm", at, 'text-anchor="end"');
      });
      const yo = 128 + rows.length * 22 + 6;
      wf += T(215, yo + 10, "Model output", "tb t12", .9) + `<circle class="a dot-win" style="--at:.9" cx="${X(sh.output)}" cy="${yo + 6}" r="5"/>` + T(500, yo + 10, nf(sh.output, 2), "tm tb", .9, 'text-anchor="end"');
    }
    out.xgb = frame("xgb", "XGBoost", "500 trees · depth 5 · rate 0.05", `${trees}
      ${T(20, 300, "500 shallow trees, each one", "ts", .4)}${T(20, 316, "correcting the ones before it", "ts", .4)}${wf}`, "XGBoost");

    /* 6 · EPSS stacker */
    const se = C?.stack_explanation, p = C?.p_exploit, z = C ? logit(C.raw_score) : 0;
    const sx = v => 24 + (v + 8) / 16 * 250, sy = v => 296 - v * 110;
    const curve = Array.from({ length: 65 }, (_, i) => { const v = -8 + i / 4; return `${i ? "L" : "M"}${sx(v).toFixed(1)} ${sy(1 / (1 + Math.exp(-v))).toFixed(1)}`; }).join("");
    const names = { "Base classifier log odds": "XGBoost log-odds", "EPSS percentile": "EPSS percentile", "EPSS availability": "EPSS known" };
    out.stack = frame("stack", "EPSS stacker", "logistic regression · fitted on 2023", `
      ${T(20, 80, `p = σ(b + ${nf(coef.model_logit, 3)}·z + ${nf(coef.epss_percentile, 3)}·e ${(coef.epss_known ?? 0) < 0 ? "−" : "+"} ${nf(Math.abs(coef.epss_known ?? 0), 3)}·k)`, "tm t13 tb", .05)}
      ${T(20, 102, "z XGBoost log-odds · e EPSS percentile · k EPSS known", "ts", .1)}
      ${C ? [["z", nf(z, 2)], ["e", C.stacked_with_epss?.epss_known ? nf(C.stacked_with_epss.epss_percentile, 3) : "none"], ["k", C.stacked_with_epss?.epss_known ? "1" : "0"]].map(([k, v], i) =>
        `<g class="a" style="--at:${.18 + i * .06}"><rect class="chip" x="${20 + i * 92}" y="118" width="84" height="26" rx="5"/><text class="tm" x="${30 + i * 92}" y="135">${k} = <tspan class="tb">${v}</tspan></text></g>`).join("") : ""}
      <line class="n-rule" x1="24" x2="274" y1="296" y2="296"/><line class="n-rule" x1="24" x2="274" y1="186" y2="186"/>
      <path class="a sig-curve" style="--at:.35" d="${curve}"/>
      ${T(24, 318, "σ: any score in, a probability out", "ts", .35)}
      ${p != null ? `<circle class="a dot-win" style="--at:.6" cx="${sx(clamp(logit(p), -8, 8))}" cy="${sy(p)}" r="6"/>` : ""}
      ${se ? T(300, 160, "Where the probability comes from", "ts", .45) + [["Average CVE", se.baseline, 0], ...se.contrib.map(c => [names[c.group] || c.group, c.delta, 1])].map(([n, v, sign], i) =>
        T(300, 186 + i * 22, esc(n), "t", (.5 + i * .06).toFixed(2)) + T(500, 186 + i * 22, (sign ? (v >= 0 ? "+" : "−") : "") + nf(Math.abs(v), 3), "tm", (.5 + i * .06).toFixed(2), 'text-anchor="end"')).join("")
        + `<line class="a n-rule" style="--at:.8" x1="300" x2="500" y1="${186 + (se.contrib.length + 1) * 22 - 14}" y2="${186 + (se.contrib.length + 1) * 22 - 14}"/>`
        + T(300, 186 + (se.contrib.length + 1) * 22 + 4, "P(exploit)", "tb t13", .85) + `<text x="500" y="${186 + (se.contrib.length + 1) * 22 + 4}" class="a tm tb t13 sigtxt" style="--at:.85" text-anchor="end" data-count="${p}" data-d="3">0.000</text>` : ""}`, "EPSS stacker");

    /* 7 · patch planner */
    const pr = D.patchRow, w = D.meta?.weights || {}, st = Object.fromEntries((D.strategies || []).map(s => [s.strategy, s])).ml_ilp;
    const g = pr ? clamp(pr.benefit / (pr.criticality * (w[pr.exposure] || 1))) : 0;
    out.plan = frame("plan", "Patch planner", "integer linear program", `
      ${T(20, 80, "benefit = criticality × exposure × P(at least one CVE exploited)", "tm", .02)}
      ${pr ? T(20, 106, `${esc(pr.product)} on ${esc(pr.host)} · ${nf(pr.n_cves)} CVEs${C && pr.top_cve === C.cve_id ? `, ${esc(C.cve_id)} among them` : ""} · ${nf(pr.cost, 1)} h`, "t", .1)
        + T(20, 128, `${nf(pr.criticality)} × ${nf(w[pr.exposure], 2)} × ${nf(g, 3)} = `, "tm", .15) + `<text x="${20 + (`${nf(pr.criticality)} × ${nf(w[pr.exposure], 2)} × ${nf(g, 3)} = `).length * 6.6}" y="128" class="a tm tb sigtxt" style="--at:.15" data-count="${pr.benefit}" data-d="2">0.00</text>` : ""}
      <rect class="pool" x="20" y="146" width="220" height="150" rx="8"/><rect class="bin" x="280" y="146" width="220" height="150" rx="8"/>
      <rect class="bin-fill" x="281" y="295" width="218" height="0"/>
      ${T(30, 164, "Candidate patches", "ts", 0)}${T(290, 164, "20% of patch hours", "ts", 0)}
      <g class="knap"></g>
      ${st ? T(20, 320, `ML + ILP at 20%: ${nf(st.n_selected)} patches, ${nf(st.risk_removed_pct, 1)}% of modelled risk removed`, "ts", .85) : ""}`, "Planner");

    /* 8 · live route */
    const later = [["EPSS alone", lp.epss?.pr_auc, "sb2"], ["Receipt route (live)", lp.receipt_planner?.pr_auc, "swin"], ["Frozen 2024 model", lp.legacy_planner?.pr_auc, "sb"]];
    const lmax = Math.max(...later.map(r => r[1] || 0), 1e-9);
    out.live = frame("live", "Live route", "daily refresh", `
      <text x="20" y="94" class="a tb t28" style="--at:.02" data-count="${live.cves || 0}" data-d="0">0</text>${T(180, 92, "CVEs scored live", "ts", .02)}
      <circle class="a" style="--at:.15;fill:${!rd ? "var(--mut)" : rd.drift_detected ? "var(--st-warn)" : "var(--st-good)"}" cx="25" cy="126" r="5"/>
      ${T(38, 130, !rd ? "Drift guard not run" : rd.drift_detected ? `Drift guard: ${esc(rd.severity)} shift` : "Drift guard: no shift", "t", .15)}
      ${T(20, 150, esc((rd?.reasons || [])[0] || ""), "ts", .2)}
      ${T(20, 176, `Routed to ${esc(live.model_route || "the receipt-aware model")}`, "tm", .3)}
      ${T(20, 206, "Jan to Oct 2025, scored from first NVD records · PR-AUC", "ts", .4)}
      ${later.map(([n, v, c], i) => { const yy = 218 + i * 26, at = (.45 + i * .08).toFixed(2); return T(20, yy + 11, esc(n), c === "swin" ? "tb t13" : "t", at) + `<rect class="track" x="190" y="${yy}" width="250" height="12" rx="3"/><rect class="g ${c}" style="--at:${at}" x="190" y="${yy}" width="${(250 * (v || 0) / lmax).toFixed(1)}" height="12" rx="3"/>` + T(500, yy + 11, nf(v, 3), "tm", at, 'text-anchor="end"'); }).join("")}
      ${T(20, 318, "The frozen model fails on day-0 records. The receipt route nearly matches EPSS.", "ts", .8)}`, "Live route");

    return { svg: Object.values(out).join(""), cand, best, groups, usesText, later, unc };
  }

  /* ---------- the copy column ---------- */
  function copy(D, C, B) {
    const m = D.model?.metrics || {}, meta = m._meta || {}, tm = meta.text_model || {}, live = D.health?.live || {};
    const train = (D.data?.splits || []).find(s => s.split === "train"), sh = C?.shap, unc = B.unc;
    const top3 = sh ? sh.contrib.filter(c => c.delta > 0).slice(0, 3).map(c => c.group.toLowerCase().replace(/ \(.*\)/, "")) : [];
    const ci = k => unc[k]?.pr_auc_ci95 ? ` (95% interval ${nf(unc[k].pr_auc_ci95[0], 3)}–${nf(unc[k].pr_auc_ci95[1], 3)})` : "";
    return [
      ["It starts with one new CVE", C ? `NVD publishes a record: a description, a CVSS vector, a weakness type, the affected product. Follow one all the way to a patch: <b>${esc(C.cve_id)}</b>, a ${esc(C.product)} vulnerability published ${esc(C.published)}.${C.label === 1 ? " We chose it because CISA later confirmed it was exploited." : ""}` : "NVD publishes a record: a description, a CVSS vector, a weakness type, the affected product.",
        "Whether CISA later lists the CVE in KEV is the answer, never an input. Historical records can include details NVD added after publication."],
      [`Turn the record into ${nf(m.xgboost?.features || 146)} numbers`, "The featurizer one-hot encodes the CVSS vector, keeps the base score, flags the 20 most common weakness types, measures how common the vendor and product are, counts references and weighs 100 description words with TF-IDF.",
        `Vocabulary, frequencies and medians come from the training years${train ? ` (${esc(train.range)})` : ""} only.`],
      ["Read the description with a security language model", `CySecBERT, a BERT model trained on security text, reads up to ${nf(tm.max_tokens || 128)} tokens of the description and returns ${nf(tm.dimensions || 768)} numbers. PCA keeps ${nf(tm.pca_components || 64)} of them, ${nf((tm.pca_variance_explained || 0) * 100, 1)}% of the variance.`,
        `Text is tested, not assumed: ${B.usesText} candidates use it, and so does the live model.`],
      [`${B.cand.length} models compete and the past picks the winner`, `Each candidate is scored on two years it did not train on, ${(meta.selection_years || [2022, 2023]).join(" and ")}. ${esc(MODEL_NAMES[B.best] || B.best)} has the best mean PR-AUC, <b>${nf(m[B.best]?.selection_score, 3)}</b>.`,
        "The 2024 test year is never used to choose a model, a threshold or a setting."],
      ["500 small trees add up to one score", sh ? `XGBoost sums 500 shallow trees, each correcting the ones before. For ${esc(C.cve_id)}, ${top3.join(", ")} push the log-odds from ${nf(sh.baseline, 2)} to <b>${nf(sh.output, 2)}</b>.` : "XGBoost sums 500 shallow trees, each correcting the ones before.",
        "The explanation is exact TreeSHAP on the stored model, grouped by feature family."],
      ["Blend in EPSS, get a probability", `A three-input logistic regression combines the XGBoost log-odds with the EPSS percentile at publication. It was fitted on the ${esc(meta.calibration_experiment?.validation_year || 2023)} validation year, so its output is a probability${C ? `: <b>${nf(C.p_exploit * 100, 1)}%</b> for ${esc(C.cve_id)}` : ""}.${C && !C.stacked_with_epss?.epss_known ? " This CVE had no EPSS score within 31 days." : ""}`,
        `2024 test PR-AUC: ${nf(m.planner?.pr_auc, 3)} for this stack${ci("planner")}, ${nf(m.epss_baseline?.pr_auc, 3)} for EPSS alone${ci("epss")}.`],
      ["From CVE risk to a patch plan", "A patch fixes many CVEs on one host. Its benefit is the chance that at least one gets exploited, weighted by how critical and how exposed the host is. An integer linear program picks the patches that remove the most risk inside the hour budget." + (C && D.patchRow?.top_cve === C.cve_id ? ` <b>${esc(C.cve_id)}</b> gets fixed on host ${esc(D.patchRow.host)}.` : ""),
        "A patch is never picked without the patch it depends on."],
      ["New CVEs take a different route", `A daily refresh scores <b>${nf(live.cves)}</b> CVEs. A drift guard compares new records with the training data. First-day NVD records look different from the enriched history, so they go to a receipt-aware model that also reads CySecBERT text.`,
        `Jan–Oct 2025, scored from first NVD records, PR-AUC: receipt route ${nf(B.later[1][1], 3)}, EPSS ${nf(B.later[0][1], 3)}, frozen model ${nf(B.later[2][1], 3)}.`],
      ["That is the whole model", `Two branches read the record, ${B.cand.length} candidates compete, ${esc(MODEL_NAMES[B.best] || B.best)} wins, EPSS is blended in and an optimizer spends the hours. Next: why the host matters, then how the plans did against what really happened.`,
        `<button type="button" class="ac-link" data-jump="s-results">Skip to the results</button>`],
    ];
  }

  /* ---------- build ---------- */
  let svg, nodes = {}, wires = [], knap = [], built = false, cur = -2;
  function reset() { built = false; svg = null; nodes = {}; wires = []; knap = []; cur = -2; }
  function build(D) {
    reset();
    const C = D.cve || null;
    svg = $("#arch-svg"); if (!svg) return;
    const B = blocks(D, C);
    svg.innerHTML = WIRES.map((w, i) => `<path class="wire" d="${w.d}"/><path class="wire-lit${w.side ? " side" : ""}" data-w="${i}" d="${w.d}"/>${w.label ? `<text class="w-label" data-w="${i}" x="${w.label[1]}" y="${w.label[2]}">${esc(w.label[0])}</text>` : ""}`).join("")
      + B.svg + `<circle class="packet" r="7" cx="-999" cy="-999"/>`;
    $$(".node", svg).forEach(n => nodes[n.dataset.k] = n);
    wires = $$(".wire-lit", svg).map(p => { const L = p.getTotalLength(); p.style.strokeDasharray = `${L} ${L}`; p.style.strokeDashoffset = L; return { el: p, L, ...WIRES[+p.dataset.w], lab: $(`.w-label[data-w="${p.dataset.w}"]`, svg) }; });
    buildKnap(D);
    const steps = copy(D, C, B);
    $("#arch-copy").innerHTML = steps.map(([h, p, r], i) => `<article class="ac-step" data-i="${i}"><p class="ac-n">${String(i + 1).padStart(2, "0")} / ${String(steps.length).padStart(2, "0")}</p><h3>${esc(h)}</h3><p>${p}</p><p class="rule">${r}</p></article>`).join("");
    $("#arch-index").innerHTML = STAGES.map((k, i) => `<button type="button" data-i="${i}" aria-label="Go to step ${i + 1}: ${esc(steps[i][0])}">${String(i + 1).padStart(2, "0")}</button>`).join("");
    $$("#arch-index button").forEach(b => b.onclick = () => {
      const a = $("#s-arch"), total = a.offsetHeight - innerHeight;
      scrollTo({ top: a.getBoundingClientRect().top + scrollY + (+b.dataset.i + (b.dataset.i === "0" ? .55 : .7)) / STAGES.length * total, behavior: Motion.reduced() ? "auto" : "smooth" });
    });
    $("#s-arch").style.height = `${STAGES.length * VH_PER_STAGE}vh`;
    built = true; update();
  }

  /* chosen patches (from the ML + ILP plan) drop into the budget; patches it skipped (taken from the random plan) stay */
  function buildKnap(D) {
    const g = $(".knap", svg); if (!g) return;
    const plan = (D.plan?.plan || []).slice().sort((a, b) => b.ratio - a.ratio).filter((_, i) => i % 9 === 0).slice(0, 18);
    const inPlan = new Set((D.plan?.plan || []).map(r => r.patch_id));
    const skip = (D.randomPlan?.plan || []).filter(r => !inPlan.has(r.patch_id)).slice(0, 9);
    const all = [...plan.map(r => ({ r, in: 1 })), ...skip.map(r => ({ r, in: 0 }))], bmax = Math.max(...all.map(x => x.r.benefit), 1e-9);
    all.forEach((x, i) => { x.slot = (i * 7) % all.length; x.h = 10 + 18 * x.r.benefit / bmax; x.j = x.in ? plan.indexOf(x.r) : -1; });
    g.innerHTML = all.map((x, i) => `<rect class="${x.in ? "pk in" : "pk"}" data-i="${i}" width="22" height="${x.h.toFixed(1)}" rx="3"><title>${esc(x.r.product)} on ${esc(x.r.host)} · benefit ${nf(x.r.benefit, 2)}</title></rect>`).join("");
    knap = all.map((x, i) => ({ ...x, el: $(`rect[data-i="${i}"]`, g) }));
    knap.n = plan.length;
  }
  function placeKnap(b) {
    let moved = 0;
    knap.forEach(x => {
      const go = x.in && b > .25 + x.j / Math.max(knap.n, 1) * .55;
      let X, Y;
      if (go) { moved++; X = 290 + (x.j % 7) * 29; Y = 290 - (Math.floor(x.j / 7) + 1) * 34 + (30 - x.h); }
      else { X = 30 + (x.slot % 7) * 29; Y = 169 + Math.floor(x.slot / 7) * 31 + (30 - x.h); }
      x.el.setAttribute("transform", `translate(${X} ${Y})`);
      x.el.style.opacity = !x.in && b > .9 ? .45 : 1;
    });
    const f = $(".bin-fill", svg); if (f) { const h = moved / Math.max(knap.n, 1) * 120; f.setAttribute("y", 295 - h); f.setAttribute("height", h); }
  }

  /* ---------- scroll: camera, wires, blocks ---------- */
  const rectOf = k => k === "all" ? WORLD : [POS[k][0] - 28, POS[k][1] - 28, NW + 56, NH + 56];
  const ease = t => t < .5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
  function camera(a, b, t) {
    const ca = [a[0] + a[2] / 2, a[1] + a[3] / 2], cb = [b[0] + b[2] / 2, b[1] + b[3] / 2];
    const far = a[2] > 2000 || b[2] > 2000, dolly = far ? 1 : 1 + .55 * Math.sin(Math.PI * t);
    const w = (a[2] + (b[2] - a[2]) * t) * dolly, h = (a[3] + (b[3] - a[3]) * t) * dolly;
    const cx = ca[0] + (cb[0] - ca[0]) * t, cy = ca[1] + (cb[1] - ca[1]) * t;
    return [cx - w / 2, cy - h / 2, w, h];
  }
  function update() {
    if (!built || !svg.isConnected) return;
    const a = $("#s-arch"), r = a.getBoundingClientRect(), vh = innerHeight, n = STAGES.length;
    const p = clamp(-r.top / Math.max(1, r.height - vh)), f = Math.min(n - 1e-6, p * n), i = Math.floor(f), s = f - i;
    const t = Motion.reduced() ? 1 : ease(clamp(s / .3)), b = Motion.reduced() ? 1 : clamp((s - .22) / .62);
    const from = rectOf(i === 0 ? "all" : STAGES[i - 1]), to = rectOf(STAGES[i]), vb = camera(from, to, t);
    svg.setAttribute("viewBox", vb.map(v => v.toFixed(1)).join(" "));
    svg.classList.toggle("far", vb[2] > 1700);
    // blocks
    STAGES.forEach((k, si) => {
      const el = nodes[k]; if (!el) return;
      const done = si < i || STAGES[i] === "all", on = si === i && !done;
      const bb = done ? 1 : on ? b : 0;
      el.classList.toggle("future", !done && !on); el.classList.toggle("on", on); el.classList.toggle("done", done);
      if (el._b !== bb) {
        el._b = bb; el.style.setProperty("--b", bb.toFixed(3));
        $$("[data-count]", el).forEach(c => { const v = +c.dataset.count, d = +c.dataset.d, at = parseFloat(c.style.getPropertyValue("--at")) || 0; c.textContent = nf(v * clamp((bb - at) / Math.max(.05, .95 - at)), d); });
        if (k === "plan") placeKnap(bb);
      }
    });
    // wires: drawn while the camera travels into their target (or while it opens, for build wires)
    let packet = null;
    wires.forEach(w => {
      const si = STAGES.indexOf(w.to), k = si < i || STAGES[i] === "all" ? 1 : si === i ? (w.build ? b : t) : 0;
      w.el.style.strokeDashoffset = (w.L * (1 - k)).toFixed(1);
      if (w.lab) w.lab.classList.toggle("on", k > .6);
      if (si === i && k > 0 && k < 1 && !packet) packet = w.el.getPointAtLength(w.L * k);
    });
    const pk = $(".packet", svg);
    pk.setAttribute("cx", packet ? packet.x : -999); pk.setAttribute("cy", packet ? packet.y : -999);
    // copy
    const showCopy = r.top < vh * .5 && r.bottom > vh * .5 ? i : -1;
    if (showCopy !== cur) {
      cur = showCopy;
      $$(".ac-step").forEach(el => el.classList.toggle("on", +el.dataset.i === cur));
      $$("#arch-index button").forEach(el => { el.classList.toggle("on", +el.dataset.i === cur); el.setAttribute("aria-current", +el.dataset.i === cur ? "step" : "false"); });
    }
  }
  window.Arch = { build, update, reset };
})();
