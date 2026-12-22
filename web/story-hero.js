/* Hero scene: a 3D cloud of the test-year CVEs that sorts itself into the model's ranking as you scroll.
   Red points are the CVEs later confirmed as exploited: every one of them, each placed at the rank where the model found it,
   read from /api/impact (the same discovery curve as the results chart). Blue points are a sample of the rest, split between
   the model's top-K list and everything below it in proportion to the real counts.
   The perspective is computed here and drawn on a 2D canvas, so the Overview needs neither three.js nor WebGL.
   It draws only when the scroll position, pointer, size or theme changes. */
const CAMERA = 11, TAN = Math.tan(21 * Math.PI / 180);   // camera distance and half field of view, in scene units
const nf = v => Number(v).toLocaleString("en-US");
const css = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const clamp = v => Math.min(1, Math.max(0, v)), smooth = t => t * t * (3 - 2 * t);

export function mountHero(canvas, axisEl, capEl, I) {
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("Canvas unavailable");
  const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

  /* ---- the data: real ranks of the exploited CVEs ---- */
  const curve = I.series.planner, [K, foundK] = curve[curve.length - 1];   // list length shown, exploited CVEs inside it
  const N = I.n, POS = I.positives, beyond = Math.max(0, POS - foundK), kevRanks = [];
  for (let j = 1, s = 1; j <= foundK; j++) {
    while (s < curve.length - 1 && curve[s][1] < j) s++;
    const [k0, f0] = curve[s - 1], [k1, f1] = curve[s];
    kevRanks.push(f1 > f0 ? k0 + (j - f0) / (f1 - f0) * (k1 - k0) : k1);
  }
  const OTHER = Math.min(innerWidth < 700 ? 1100 : 2200, Math.max(0, N - POS)), COUNT = OTHER + POS;
  const otherInList = Math.round(OTHER * Math.max(0, K - foundK) / Math.max(1, N - POS));
  const rand = (() => { let s = 7; return () => (s = (s * 16807) % 2147483647) / 2147483647; })();   // stable layout

  /* An even outer shell gives the cloud a silhouette. Placement before sorting carries no rank information. */
  const shellCount = Math.ceil(OTHER * .72), goldenAngle = Math.PI * (3 - Math.sqrt(5));
  const from = new Float32Array(COUNT * 3), to = new Float32Array(COUNT * 2), seed = new Float32Array(COUNT), jitter = new Float32Array(COUNT * 2);
  for (let i = 0; i < COUNT; i++) {
    const shell = i < shellCount;
    const r = shell ? 3.2 : 3.2 * Math.cbrt(rand()), th = shell ? i * goldenAngle : rand() * Math.PI * 2;
    const ph = Math.acos(shell ? 1 - 2 * (i + .5) / shellCount : 2 * rand() - 1);
    from.set([r * Math.sin(ph) * Math.cos(th), r * Math.cos(ph), r * Math.sin(ph) * Math.sin(th)], i * 3);
    seed[i] = rand(); jitter[i * 2] = rand(); jitter[i * 2 + 1] = rand();
  }

  /* end: the ranked list (rank 1 on the left) and, apart from it, everything the model ranked lower */
  let W = 0, H = 0, unit = 1, fit = 1, wide = true, L = null, last = 0, dots = null, line = "", accent = "", alarm = "";
  const stage = canvas.parentElement, plot = stage.querySelector(".hero-plot");
  let centerX = 0, centerY = 0, radius = 0, rankY = 0;
  function layout() {
    const narrow = W / H < 1;
    L = narrow ? { x0: -1.9, x1: 1.9, y: 1.5, band: .22, bx: 0, by: -1.5, rx: 1.6, ry: 1.25 }
      : { x0: -5.4, x1: 1.4, y: -.2, band: .28, bx: 3.9, by: -.2, rx: 1.45, ry: 1.25 };
    const xr = k => L.x0 + k / K * (L.x1 - L.x0);
    for (let i = 0; i < COUNT; i++) {
      const u = jitter[i * 2], w = jitter[i * 2 + 1], rank = i >= OTHER ? kevRanks[i - OTHER] : i < otherInList ? w * K : undefined;
      const a = w * Math.PI * 2, rr = Math.sqrt(u);
      to.set(rank !== undefined ? [xr(rank), L.y + (u - .5) * 2 * L.band] : [L.bx + Math.cos(a) * rr * L.rx, L.by + Math.sin(a) * rr * L.ry], i * 2);
    }
    const ay = L.y - L.band - .22, ticks = [0, K / 3, 2 * K / 3, K];
    L.axis = { y: ay, x: ticks.map(xr) };
    L.labels = [...ticks.map(k => [xr(k), ay - .12, k === 0 ? "rank 1" : nf(Math.round(k)), ""]),
      [(L.x0 + L.x1) / 2, L.y + L.band + .12, `Model's top ${nf(K)} · <b>${nf(foundK)}</b> of ${nf(POS)} exploited`, "grp"],
      [L.bx, L.by + L.ry + .14, `The other ${nf(N - K)} · <b>${nf(beyond)}</b> exploited`, "grp"]];
    axisEl.innerHTML = L.labels.map(([, , s, c]) => `<span class="${c}">${s}</span>`).join("");
  }
  capEl.innerHTML = `Sorted by the model's score, <b>${nf(foundK)} of the ${nf(POS)}</b> exploited CVEs in the test year sit in its first ${nf(K)}: the top ${(K / N * 100).toFixed(1)}% of the list`;

  /* ---- drawing ---- */
  function guides(alpha) {
    if (!radius || alpha <= 0) return;
    ctx.save();
    ctx.translate(centerX, centerY);
    ctx.strokeStyle = accent;
    ctx.lineWidth = .9;
    ctx.globalAlpha = alpha * .24;
    ctx.beginPath();
    ctx.arc(0, 0, radius * 1.04, 0, Math.PI * 2);
    ctx.stroke();
    ctx.beginPath();
    for (let i = 0; i < 120; i++) {
      const x = Math.cos(i * Math.PI / 60), y = Math.sin(i * Math.PI / 60);
      const r = radius * 1.09, length = i % 10 ? 2 : 8;
      ctx.moveTo(x * r, y * r);
      ctx.lineTo(x * (r + length), y * (r + length));
    }
    ctx.stroke();
    ctx.globalAlpha = alpha * .4;
    ctx.beginPath();
    ctx.ellipse(0, 0, radius * 1.23, radius * .33, -.43, 0, Math.PI * 2);
    ctx.stroke();
    ctx.restore();
  }
  const nearX = new Float32Array(COUNT), nearY = new Float32Array(COUNT); let near = [], cursor = null;   // points around the pointer, linked to each other
  let yaw = 0, tilt = 0, aimX = 0, aimY = 0, gather = reduced() ? 1 : 0, born = 0, frame = 0;
  function draw(p) {
    last = p;
    if (!W || document.hidden) return;
    // Give the headline and totals time to fade before points cross into the text column.
    const travel = clamp((p - .25) / .75), e = smooth(travel), g = 1 - Math.pow(1 - gather, 3);
    const s = radius / 3.2 * (1 - e) + fit * unit * e;
    const dotScale = (wide ? 1 : .75) * (1 - .3 * (1 - e) * clamp((120 - radius) / 60));
    const gx = centerX + (W / 2 - centerX) * e, gy = centerY + (rankY - centerY) * e;
    const turn = yaw + p * .9, cy = Math.cos(turn), sy = Math.sin(turn), cx = Math.cos(tilt), sx = Math.sin(tilt), spread = .55 + .45 * g;
    ctx.clearRect(0, 0, W, H);
    guides(g * clamp(1 - p * 3)); near = [];
    for (let i = 0; i < COUNT; i++) {
      const kev = i >= OTHER, k = smooth(clamp(travel * 1.4 - seed[i] * .4));
      const ax = from[i * 3] * spread, ay = from[i * 3 + 1] * spread, az = from[i * 3 + 2] * spread;
      const rx = ax * cy + az * sy, rz = az * cy - ax * sy, ry = ay * cx - rz * sx, rzz = ay * sx + rz * cx;
      const x = rx + (to[i * 2] - rx) * k, y = ry + (to[i * 2 + 1] - ry) * k, z = rzz * (1 - k);
      const persp = CAMERA / (CAMERA - z * .65), px = gx + x * s * persp, py = gy - y * s * persp;
      const size = (kev ? 6 : 3.2) * persp * dotScale;
      if (px < -8 || py < -8 || px > W + 8 || py > H + 8) continue;
      if (cursor && p < .2 && z > -.6 && Math.hypot(px - cursor.x, py - cursor.y) < 110) { nearX[i] = px; nearY[i] = py; near.push(i); }
      const depth = clamp((z + 3.2) / 6.4);                                   // nearer points are stronger, which is what reads as depth
      if (kev && depth > .68 && p < .4) {
        ctx.globalAlpha = .13 * g * (1 - p / .4);
        ctx.drawImage(dots.attack, px - size * 1.25, py - size * 1.25, size * 2.5, size * 2.5);
      }
      ctx.globalAlpha = ((kev ? .58 : .18) + (kev ? .42 : .72) * depth) * (1 - k) * g + .92 * k;
      ctx.drawImage(kev ? dots.attack : dots.other, px - size / 2, py - size / 2, size, size);
    }
    if (near.length) {
      ctx.lineWidth = 1;
      for (let a = 0; a < near.length; a++) for (let b = a + 1; b < near.length; b++) {
        const i = near[a], j = near[b], d = Math.hypot(nearX[i] - nearX[j], nearY[i] - nearY[j]);
        if (d > 34) continue;
        const fade = 1 - Math.hypot((nearX[i] + nearX[j]) / 2 - cursor.x, (nearY[i] + nearY[j]) / 2 - cursor.y) / 110;
        ctx.globalAlpha = Math.max(0, fade * (1 - d / 34) * 1.3); ctx.strokeStyle = i >= OTHER || j >= OTHER ? alarm : accent;
        ctx.beginPath(); ctx.moveTo(nearX[i], nearY[i]); ctx.lineTo(nearX[j], nearY[j]); ctx.stroke();
      }
    }
    ctx.globalAlpha = clamp((p - .6) / .4) * .8;
    if (ctx.globalAlpha > 0) {
      const X = x => gx + x * s, Y = y => gy - y * s;
      ctx.strokeStyle = line; ctx.lineWidth = 1; ctx.beginPath();
      ctx.moveTo(X(L.x0), Y(L.axis.y)); ctx.lineTo(X(L.x1), Y(L.axis.y));
      for (const x of L.axis.x) { ctx.moveTo(X(x), Y(L.axis.y)); ctx.lineTo(X(x), Y(L.axis.y - .08)); }
      ctx.stroke();
    }
    ctx.globalAlpha = 1;
    if (p > .45) L.labels.forEach(([x, y], k) => {
      axisEl.children[k].style.left = `${gx + x * s}px`; axisEl.children[k].style.top = `${gy - y * s}px`;
    });
  }

  /* One short gathering when the page opens, then movement only while the pointer turns the cloud. */
  function tick(now) {
    frame = 0;
    if (!canvas.isConnected || document.hidden) return;
    if (gather < 1) { born ||= now; gather = Math.min(1, (now - born) / 900); }
    yaw += (aimX * .45 - yaw) * .09; tilt += (aimY * .22 - tilt) * .09;
    stage.style.setProperty("--ax", (yaw / .45).toFixed(3)); stage.style.setProperty("--ay", (tilt / .22).toFixed(3));   // the grid behind moves the other way
    draw(last);
    if (gather < 1 || Math.abs(aimX * .45 - yaw) + Math.abs(aimY * .22 - tilt) > .002) wake();
  }
  const wake = () => { if (!frame) frame = requestAnimationFrame(tick); };
  const aim = e => {
    if (e.pointerType !== "mouse" || reduced() || last > .9) return;
    const r = stage.getBoundingClientRect(); aimX = (e.clientX - r.left) / r.width * 2 - 1; aimY = (e.clientY - r.top) / r.height * 2 - 1; cursor = { x: e.clientX - r.left, y: e.clientY - r.top }; wake();
  };
  const rest = () => { aimX = aimY = 0; cursor = null; wake(); };
  stage.addEventListener("pointermove", aim); stage.addEventListener("pointerleave", rest);

  function resize() {
    if (!canvas.clientWidth || !canvas.clientHeight) return;
    W = canvas.clientWidth; H = canvas.clientHeight; wide = W > 900;
    centerX = plot.offsetLeft + plot.offsetWidth / 2;
    centerY = plot.offsetTop + plot.offsetHeight / 2;
    radius = Math.min(plot.offsetWidth * .425, plot.offsetHeight * .42);
    const scale = Math.min(devicePixelRatio || 1, 2);
    canvas.width = Math.round(W * scale); canvas.height = Math.round(H * scale); ctx.setTransform(scale, 0, 0, scale, 0, 0);
    unit = H / 2 / (TAN * CAMERA);
    layout();
    const across = W / unit * .92 / (W / H < 1 ? 4.4 : 11.4);
    fit = H < 400 ? Math.min(across, 2.2) : Math.min(1, across);              // a short canvas (reduced motion) may enlarge the sorted view
    rankY = H / 2 + .1 * unit;
    if (!reduced()) {
      const overhang = Math.max(0, H - innerHeight);
      stage.style.setProperty("--overhang", overhang + "px");
      const top = capEl.offsetTop + capEl.offsetHeight + 32, bottom = H - 68;
      // Keep the sorted points and their labels clear of both caption and legend.
      const above = Math.max(L.y + L.band + .12, L.by + L.ry + .14), below = Math.max(-L.axis.y, L.ry - L.by);
      fit = Math.max(0, Math.min(fit, (bottom - top) / ((above + below) * unit)));
      rankY = top + (bottom - top - (above + below) * unit * fit) / 2 + above * unit * fit;
    }
    draw(last);
  }
  function theme() {
    const dot = colour => {
      const c = document.createElement("canvas"); c.width = c.height = 24;
      const g = c.getContext("2d"); g.fillStyle = colour; g.beginPath(); g.arc(12, 12, 11, 0, Math.PI * 2); g.fill(); return c;
    };
    accent = css("--acc"); alarm = css("--bad");
    dots = { other: dot(css("--cloud")), attack: dot(css("--bad")) }; line = css("--mut");
    draw(last);
  }
  theme(); resize(); if (gather < 1) wake();
  const observer = new ResizeObserver(resize);
  observer.observe(plot);
  observer.observe(canvas);
  return {
    update(p) { if (p !== last) draw(p); }, resize, theme,
    dispose() {
      observer.disconnect(); cancelAnimationFrame(frame); stage.removeEventListener("pointermove", aim); stage.removeEventListener("pointerleave", rest);
      canvas.width = canvas.height = 0;
    }
  };
}
