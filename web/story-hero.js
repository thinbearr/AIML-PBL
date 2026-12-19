/* Hero scene (three.js r170, vendored). Scrolling sorts the test-year CVEs into the model's ranking.
   Coral points are the CVEs later confirmed as exploited: every one of them, each placed at the rank where the
   model found it, read from /api/impact (the same discovery curve as the results chart). Grey points are a sample of
   the rest, split between the model's top-K list and everything below it in proportion to the real counts.
   It draws only when the scroll position, size or theme changes. The page is complete without WebGL. */
import * as THREE from "/vendor/three.module.min.js";

const nf = v => Number(v).toLocaleString("en-US");
const css = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

export function mountHero(canvas, axisEl, capEl, I) {
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true });
  renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
  const scene = new THREE.Scene(), camera = new THREE.PerspectiveCamera(42, 1, .1, 100), group = new THREE.Group();
  camera.position.set(0, 0, 11); scene.add(group);

  /* ---- the data: real ranks of the exploited CVEs ---- */
  const curve = I.series.planner, K = curve[curve.length - 1][0], foundK = curve[curve.length - 1][1];   // list length shown, exploited CVEs inside it
  const N = I.n, POS = I.positives, beyond = Math.max(0, POS - foundK), kevRanks = [];                    // rank of the j-th exploited CVE found
  for (let j = 1, s = 1; j <= foundK; j++) {
    while (s < curve.length - 1 && curve[s][1] < j) s++;
    const [k0, f0] = curve[s - 1], [k1, f1] = curve[s];
    kevRanks.push(f1 > f0 ? k0 + (j - f0) / (f1 - f0) * (k1 - k0) : k1);
  }
  const GREY = innerWidth < 700 ? 1200 : 2200, COUNT = GREY + POS, isKev = i => i >= GREY;
  const greyInList = Math.round(GREY * Math.max(0, K - foundK) / Math.max(1, N - POS));
  const rand = (() => { let s = 7; return () => (s = (s * 16807) % 2147483647) / 2147483647; })();   // stable layout

  /* start: an unsorted cloud on the right of the copy */
  const posA = new Float32Array(COUNT * 3), posB = new Float32Array(COUNT * 3), col = new Float32Array(COUNT * 3), size = new Float32Array(COUNT), seed = new Float32Array(COUNT), jitter = new Float32Array(COUNT * 2);
  for (let i = 0; i < COUNT; i++) {
    const r = 3.2 * Math.cbrt(rand()), th = rand() * Math.PI * 2, ph = Math.acos(2 * rand() - 1);
    posA.set([r * Math.sin(ph) * Math.cos(th) * 1.05, r * Math.sin(ph) * Math.sin(th) * .85, r * Math.cos(ph) * .6], i * 3);
    size[i] = isKev(i) ? 6 : 3.2; seed[i] = rand();
    jitter[i * 2] = rand(); jitter[i * 2 + 1] = rand();
  }
  const geo = new THREE.BufferGeometry();
  for (const [name, data, n] of [["position", posA, 3], ["aB", posB, 3], ["aColor", col, 3], ["aSize", size, 1], ["aSeed", seed, 1]]) geo.setAttribute(name, new THREE.BufferAttribute(data, n));
  const mat = new THREE.ShaderMaterial({
    transparent: true, depthWrite: false,
    uniforms: { uP: { value: 0 }, uPx: { value: renderer.getPixelRatio() }, uS: { value: 1 } },
    vertexShader: `attribute vec3 aB; attribute vec3 aColor; attribute float aSize; attribute float aSeed;
      uniform float uP; uniform float uPx; uniform float uS; varying vec3 vC;
      void main(){
        float k = smoothstep(0.0, 1.0, clamp(uP * 1.4 - aSeed * 0.4, 0.0, 1.0));
        vec4 mv = modelViewMatrix * vec4(mix(position, aB, k), 1.0);
        gl_PointSize = aSize * uPx * uS * (11.0 / -mv.z);
        gl_Position = projectionMatrix * mv; vC = aColor;
      }`,
    fragmentShader: `varying vec3 vC;
      void main(){ float d = length(gl_PointCoord - .5); if (d > .5) discard; gl_FragColor = vec4(vC, smoothstep(.5, .38, d) * .9); }`,
  });
  const points = new THREE.Points(geo, mat), lgeo = new THREE.BufferGeometry(), lmat = new THREE.LineBasicMaterial({ transparent: true, opacity: 0 });
  points.frustumCulled = false;   // the sorted layout is wider than the bounding box of the starting cloud
  group.add(points, new THREE.LineSegments(lgeo, lmat));

  /* end: the ranked list (rank 1 on the left) and, apart from it, everything the model ranked lower */
  let W = 0, H = 0, fit = 1, L = null, last = 0;
  function layout() {
    const narrow = W / H < 1;
    L = narrow ? { x0: -1.9, x1: 1.9, y: 1.7, band: .22, bx: 0, by: -1.3, rx: 1.6, ry: 1.25 }
      : { x0: -5.4, x1: 1.4, y: -.2, band: .28, bx: 3.9, by: -.2, rx: 1.45, ry: 1.25 };
    const xr = k => L.x0 + k / K * (L.x1 - L.x0);
    const disc = (u, w) => { const a = w * Math.PI * 2, rr = Math.sqrt(u); return [L.bx + Math.cos(a) * rr * L.rx, L.by + Math.sin(a) * rr * L.ry]; };
    for (let i = 0; i < COUNT; i++) {
      const u = jitter[i * 2], w = jitter[i * 2 + 1], rank = isKev(i) ? kevRanks[i - GREY] : i < greyInList ? w * K : undefined;
      const [x, y] = rank !== undefined ? [xr(rank), L.y + (u - .5) * 2 * L.band] : disc(u, w);
      posB.set([x, y, isKev(i) ? .05 : 0], i * 3);
    }
    geo.attributes.aB.needsUpdate = true;
    const ay = L.y - L.band - .22, t = [0, K / 3, 2 * K / 3, K];   // axis under the ranked list
    lgeo.setAttribute("position", new THREE.Float32BufferAttribute([L.x0, ay, 0, L.x1, ay, 0, ...t.flatMap(k => [xr(k), ay, 0, xr(k), ay - .08, 0])], 3));
    L.labels = [...t.map(k => [xr(k), ay - .12, k === 0 ? "rank 1" : nf(Math.round(k)), ""]),
      [(L.x0 + L.x1) / 2, L.y + L.band + .12, `Model's top ${nf(K)} · <b>${nf(foundK)}</b> of ${nf(POS)} exploited`, "grp"],
      [L.bx, L.by + L.ry + .14, `The other ${nf(N - K)} · <b>${nf(beyond)}</b> exploited`, "grp"]];
    axisEl.innerHTML = L.labels.map(([, , s, c]) => `<span class="${c}">${s}</span>`).join("");
  }
  capEl.innerHTML = `Sorted by the model's score, <b>${nf(foundK)} of the ${nf(POS)}</b> exploited CVEs in the test year sit in its first ${nf(K)}: the top ${(K / N * 100).toFixed(1)}% of the list`;

  const v = new THREE.Vector3();
  function draw(p) {
    last = p;
    const wide = W > 900, e = p * p * (3 - 2 * p), startS = wide ? 1 : .62;
    mat.uniforms.uP.value = p; mat.uniforms.uS.value = .8 + .2 * e;
    lmat.opacity = Math.max(0, (p - .6) / .4) * .8;
    group.position.set((wide ? 3.9 : 0) * (1 - e), (wide ? 0 : -1.8) * (1 - e) - .1 * e, 0);
    group.scale.setScalar(startS + (fit - startS) * e);
    group.updateMatrixWorld();
    renderer.render(scene, camera);
    if (p > .45) L.labels.forEach(([x, y], k) => {
      v.set(x, y, 0); group.localToWorld(v); v.project(camera);
      axisEl.children[k].style.left = `${(v.x + 1) / 2 * W}px`; axisEl.children[k].style.top = `${(1 - v.y) / 2 * H}px`;
    });
  }
  function resize() {
    if (!canvas.clientWidth || !canvas.clientHeight) return;
    W = canvas.clientWidth; H = canvas.clientHeight;
    renderer.setSize(W, H, false); camera.aspect = W / H; camera.updateProjectionMatrix();
    layout();
    const visW = 2 * 11 * Math.tan(THREE.MathUtils.degToRad(21)) * camera.aspect;
    fit = Math.min(1, visW * .92 / (W / H < 1 ? 4.4 : 11.4));
    draw(last);
  }
  function theme() {
    const grey = new THREE.Color(css("--dot")).convertLinearToSRGB(), coral = new THREE.Color(css("--bad")).convertLinearToSRGB();   // the shader writes sRGB values directly
    for (let i = 0; i < COUNT; i++) { const c = isKev(i) ? coral : grey; col.set([c.r, c.g, c.b], i * 3); }
    geo.attributes.aColor.needsUpdate = true; lmat.color.set(css("--mut"));
    if (W) draw(last);
  }
  theme(); resize();
  return {
    update(p) { if (p !== last) draw(p); }, resize, theme,
    dispose() { geo.dispose(); lgeo.dispose(); mat.dispose(); lmat.dispose(); renderer.dispose(); renderer.forceContextLoss(); }
  };
}
