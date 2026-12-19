/* Hero scene: a 3D cloud of the test-year CVEs that sorts itself into the model's ranking as you scroll.
   Red points are the CVEs later confirmed as exploited: every one of them, each placed at the rank where the model found it,
   read from /api/impact (the same discovery curve as the results chart). Grey points are a sample of the rest, split between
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
  const GREY = Math.min(innerWidth < 700 ? 1100 : 2200, Math.max(0, N - POS)), COUNT = GREY + POS;
  const greyInList = Math.round(GREY * Math.max(0, K - foundK) / Math.max(1, N - POS));
  const rand = (() => { let s = 7; return () => (s = (s * 16807) % 2147483647) / 2147483647; })();   // stable layout

  /* start: an unsorted cloud beside the copy */
  const from = new Float32Array(COUNT * 3), to = new Float32Array(COUNT * 2), seed = new Float32Array(COUNT), jitter = new Float32Array(COUNT * 2);
  for (let i = 0; i < COUNT; i++) {
    const r = 3.2 * Math.cbrt(rand()), th = rand() * Math.PI * 2, ph = Math.acos(2 * rand() - 1);
    from.set([r * Math.sin(ph) * Math.cos(th), r * Math.sin(ph) * Math.sin(th) * .85, r * Math.cos(ph)], i * 3);
    seed[i] = rand(); jitter[i * 2] = rand(); jitter[i * 2 + 1] = rand();
  }

  /* end: the ranked list (rank 1 on the left) and, apart from it, everything the model ranked lower */
  let W = 0, H = 0, unit = 1, fit = 1, wide = true, L = null, last = 0, dots = null, line = "";
  function layout() {
    const narrow = W / H < 1;
    L = narrow ? { x0: -1.9, x1: 1.9, y: 1.5, band: .22, bx: 0, by: -1.5, rx: 1.6, ry: 1.25 }
      : { x0: -5.4, x1: 1.4, y: -.2, band: .28, bx: 3.9, by: -.2, rx: 1.45, ry: 1.25 };
    const xr = k => L.x0 + k / K * (L.x1 - L.x0);
    for (let i = 0; i < COUNT; i++) {
      const u = jitter[i * 2], w = jitter[i * 2 + 1], rank = i >= GREY ? kevRanks[i - GREY] : i < greyInList ? w * K : undefined;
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
  let yaw = 0, tilt = 0, aimX = 0, aimY = 0, gather = reduced() ? 1 : 0, born = 0, frame = 0;
  function draw(p) {
    last = p;
    if (!W || document.hidden) return;
    const e = smooth(p), startS = wide ? 1 : .3, g = 1 - Math.pow(1 - gather, 3);
    const s = startS + (fit - startS) * e, gx = (wide ? 3.9 : 0) * (1 - e), gy = (wide ? 0 : -3.25) * (1 - e) - .1 * e;
    const turn = yaw + p * .9, cy = Math.cos(turn), sy = Math.sin(turn), cx = Math.cos(tilt), sx = Math.sin(tilt), spread = .55 + .45 * g;
    ctx.clearRect(0, 0, W, H);
    for (let i = 0; i < COUNT; i++) {
      const kev = i >= GREY, k = smooth(clamp(p * 1.4 - seed[i] * .4));
      const ax = from[i * 3] * spread, ay = from[i * 3 + 1] * spread, az = from[i * 3 + 2] * spread;
      const rx = ax * cy + az * sy, rz = az * cy - ax * sy, ry = ay * cx - rz * sx, rzz = ay * sx + rz * cx;
      const x = rx + (to[i * 2] - rx) * k, y = ry + (to[i * 2 + 1] - ry) * k, z = rzz * (1 - k);
      const persp = CAMERA / (CAMERA - z * s), px = W / 2 + (x * s + gx) * unit * persp, py = H / 2 - (y * s + gy) * unit * persp;
      const size = (kev ? 6 : 3.2) * (.8 + .2 * e) * persp * (wide ? 1 : .8);
      if (px < -8 || py < -8 || px > W + 8 || py > H + 8) continue;
      const depth = clamp((z + 3.2) / 6.4);                                   // nearer points are stronger, which is what reads as depth
      ctx.globalAlpha = ((kev ? .55 : .3) + (kev ? .45 : .6) * depth) * (1 - k) * g + .92 * k;
      ctx.drawImage(kev ? dots.attack : dots.other, px - size / 2, py - size / 2, size, size);
    }
    ctx.globalAlpha = clamp((p - .6) / .4) * .8;
    if (ctx.globalAlpha > 0) {
      const X = x => W / 2 + (x * s + gx) * unit, Y = y => H / 2 - (y * s + gy) * unit;
      ctx.strokeStyle = line; ctx.lineWidth = 1; ctx.beginPath();
      ctx.moveTo(X(L.x0), Y(L.axis.y)); ctx.lineTo(X(L.x1), Y(L.axis.y));
      for (const x of L.axis.x) { ctx.moveTo(X(x), Y(L.axis.y)); ctx.lineTo(X(x), Y(L.axis.y - .08)); }
      ctx.stroke();
    }
    ctx.globalAlpha = 1;
    if (p > .45) L.labels.forEach(([x, y], k) => {
      axisEl.children[k].style.left = `${W / 2 + (x * s + gx) * unit}px`; axisEl.children[k].style.top = `${H / 2 - (y * s + gy) * unit}px`;
    });
  }

  /* One short gathering when the page opens, then movement only while the pointer turns the cloud. */
  function tick(now) {
    frame = 0;
    if (!canvas.isConnected || document.hidden) return;
    if (gather < 1) { born ||= now; gather = Math.min(1, (now - born) / 900); }
    yaw += (aimX * .45 - yaw) * .09; tilt += (aimY * .22 - tilt) * .09;
    draw(last);
    if (gather < 1 || Math.abs(aimX * .45 - yaw) + Math.abs(aimY * .22 - tilt) > .002) wake();
  }
  const wake = () => { if (!frame) frame = requestAnimationFrame(tick); };
  const stage = canvas.parentElement;
  const aim = e => {
    if (e.pointerType !== "mouse" || reduced() || last > .9) return;
    const r = stage.getBoundingClientRect(); aimX = (e.clientX - r.left) / r.width * 2 - 1; aimY = (e.clientY - r.top) / r.height * 2 - 1; wake();
  };
  const rest = () => { aimX = aimY = 0; wake(); };
  stage.addEventListener("pointermove", aim); stage.addEventListener("pointerleave", rest);

  function resize() {
    if (!canvas.clientWidth || !canvas.clientHeight) return;
    W = canvas.clientWidth; H = canvas.clientHeight; wide = W > 900;
    const scale = Math.min(devicePixelRatio || 1, 2);
    canvas.width = Math.round(W * scale); canvas.height = Math.round(H * scale); ctx.setTransform(scale, 0, 0, scale, 0, 0);
    unit = H / 2 / (TAN * CAMERA);
    layout();
    const across = W / unit * .92 / (W / H < 1 ? 4.4 : 11.4);
    fit = H < 400 ? Math.min(across, 2.2) : Math.min(1, across);              // a short canvas (reduced motion) may enlarge the sorted view
    draw(last);
  }
  function theme() {
    const dot = colour => {
      const c = document.createElement("canvas"); c.width = c.height = 24;
      const g = c.getContext("2d"); g.fillStyle = colour; g.beginPath(); g.arc(12, 12, 11, 0, Math.PI * 2); g.fill(); return c;
    };
    dots = { other: dot(css("--dot")), attack: dot(css("--bad")) }; line = css("--mut");
    draw(last);
  }
  theme(); resize(); if (gather < 1) wake();
  return {
    update(p) { if (p !== last) draw(p); }, resize, theme,
    dispose() {
      cancelAnimationFrame(frame); stage.removeEventListener("pointermove", aim); stage.removeEventListener("pointerleave", rest);
      canvas.width = canvas.height = 0;
    }
  };
}
