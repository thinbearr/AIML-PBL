/* Hero scene (three.js r170, vendored). Scrolling sorts the 2024 test CVEs into the model's ranking.
   Coral points are the CVEs CISA later confirmed as exploited: every one of them, each placed at the rank where the
   model found it, read from /api/impact (the same discovery curve as the Results chart). Grey points are a sample of
   the rest, split between the model's top-K list and everything below it in proportion to the real counts.
   The scene is drawn only when the scroll position changes. The page is complete without WebGL. */
import * as THREE from "/vendor/three.module.min.js";

const canvas = document.getElementById("hero-canvas");
const axisEl = document.getElementById("hero-axis"), capEl = document.getElementById("hero-caption");
let renderer;
try { renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true }); }
catch { canvas.remove(); throw new Error("WebGL unavailable; the hero stays text only."); }
renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
const scene = new THREE.Scene(), camera = new THREE.PerspectiveCamera(42, 1, .1, 100);
camera.position.set(0, 0, 11);
const group = new THREE.Group(); scene.add(group);
const nf = v => Number(v).toLocaleString("en-US");

/* ---- the data: real ranks of the exploited CVEs ---- */
let I = null;
try { const r = await fetch("/api/impact"); if (r.ok) I = await r.json(); } catch { I = null; }
const curve = I?.series?.planner || [];
const K = curve.length ? curve[curve.length - 1][0] : 3000;         // length of the ranked list shown
const foundK = curve.length ? curve[curve.length - 1][1] : 0;       // exploited CVEs inside it
const N = I?.n || 39629, POS = I?.positives || 149, beyond = Math.max(0, POS - foundK);
const kevRanks = [];                                                // rank of the j-th exploited CVE found
for (let j = 1, s = 1; j <= foundK; j++) {
  while (s < curve.length - 1 && curve[s][1] < j) s++;
  const [k0, f0] = curve[s - 1], [k1, f1] = curve[s];
  kevRanks.push(f1 > f0 ? k0 + (j - f0) / (f1 - f0) * (k1 - k0) : k1);
}

const GREY = innerWidth < 700 ? 1200 : 2200;
const greyInList = Math.round(GREY * Math.max(0, K - foundK) / Math.max(1, N - POS));
const COUNT = GREY + POS;
const isKev = i => i >= GREY;
const rand = (() => { let s = 7; return () => (s = (s * 16807) % 2147483647) / 2147483647; })();   // stable layout

/* start: an unsorted cloud on the right of the copy */
const posA = new Float32Array(COUNT * 3), posB = new Float32Array(COUNT * 3), col = new Float32Array(COUNT * 3), size = new Float32Array(COUNT), seed = new Float32Array(COUNT);
const grey = new THREE.Color("#8a91a3"), coral = new THREE.Color("#ff6b5a");
const jitter = new Float32Array(COUNT * 2);
for (let i = 0; i < COUNT; i++) {
  const r = 3.2 * Math.cbrt(rand()), th = rand() * Math.PI * 2, ph = Math.acos(2 * rand() - 1);
  posA.set([r * Math.sin(ph) * Math.cos(th) * 1.2, r * Math.sin(ph) * Math.sin(th) * .85, r * Math.cos(ph) * .6], i * 3);
  const c = isKev(i) ? coral : grey;
  col.set([c.r, c.g, c.b], i * 3);
  size[i] = isKev(i) ? 6 : 3.2; seed[i] = rand();
  jitter[i * 2] = rand(); jitter[i * 2 + 1] = rand();
}

const geo = new THREE.BufferGeometry();
geo.setAttribute("position", new THREE.BufferAttribute(posA, 3));
geo.setAttribute("aB", new THREE.BufferAttribute(posB, 3));
geo.setAttribute("aColor", new THREE.BufferAttribute(col, 3));
geo.setAttribute("aSize", new THREE.BufferAttribute(size, 1));
geo.setAttribute("aSeed", new THREE.BufferAttribute(seed, 1));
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
group.add(new THREE.Points(geo, mat));
const lgeo = new THREE.BufferGeometry();
const lmat = new THREE.LineBasicMaterial({ color: 0x7a8296, transparent: true, opacity: 0 });
group.add(new THREE.LineSegments(lgeo, lmat));

/* end: the ranked list (rank 1 on the left) and, apart from it, everything the model ranked lower */
let W = 0, H = 0, fit = 1, L = null;
function layout() {
  const narrow = W / H < 1;
  L = narrow
    ? { x0: -1.9, x1: 1.9, y: 1.7, band: .22, bx: 0, by: -1.3, rx: 1.6, ry: 1.25 }
    : { x0: -5.4, x1: 1.4, y: -.2, band: .28, bx: 3.9, by: -.2, rx: 1.45, ry: 1.25 };
  const xr = k => L.x0 + k / K * (L.x1 - L.x0);
  const disc = (u, w) => { const a = w * Math.PI * 2, rr = Math.sqrt(u); return [L.bx + Math.cos(a) * rr * L.rx, L.by + Math.sin(a) * rr * L.ry]; };
  let g = 0;
  for (let i = 0; i < COUNT; i++) {
    const u = jitter[i * 2], w = jitter[i * 2 + 1];
    let x, y;
    if (isKev(i)) {
      const j = i - GREY;
      if (j < kevRanks.length) { x = xr(kevRanks[j]); y = L.y + (u - .5) * 2 * L.band; } else [x, y] = disc(u, w);
    } else if (g++ < greyInList) { x = xr(w * K); y = L.y + (u - .5) * 2 * L.band; }
    else [x, y] = disc(u, w);
    posB.set([x, y, isKev(i) ? .05 : 0], i * 3);
  }
  geo.attributes.aB.needsUpdate = true;
  const ay = L.y - L.band - .22, t = [0, K / 3, 2 * K / 3, K];   // axis under the ranked list
  lgeo.setAttribute("position", new THREE.Float32BufferAttribute([L.x0, ay, 0, L.x1, ay, 0, ...t.flatMap(k => [xr(k), ay, 0, xr(k), ay - .08, 0])], 3));
  L.ticks = t.map(k => [xr(k), ay - .12, k === 0 ? "rank 1" : nf(Math.round(k))]);
  L.groups = [[(L.x0 + L.x1) / 2, L.y + L.band + .12, `Model's top ${nf(K)} · <b>${nf(foundK)}</b> of ${nf(POS)} exploited`],
              [L.bx, L.by + L.ry + .14, `The other ${nf(N - K)} · <b>${nf(beyond)}</b> exploited`]];
  axisEl.innerHTML = I ? [...L.ticks.map(([, , s]) => `<span>${s}</span>`), ...L.groups.map(([, , s]) => `<span class="grp">${s}</span>`)].join("") : "";
}

if (I && capEl) capEl.innerHTML = `Sorted by the model's score, <b>${nf(foundK)} of the ${nf(POS)}</b> CVEs exploited in 2024 sit in its first ${nf(K)}: the top ${(K / N * 100).toFixed(1)}% of the list`;

const v = new THREE.Vector3();
function place(el, x, y) {
  v.set(x, y, 0); group.localToWorld(v); v.project(camera);
  el.style.left = `${(v.x + 1) / 2 * W}px`; el.style.top = `${(1 - v.y) / 2 * H}px`;
}
let last = -1;
function draw() {
  const p = window.SIGNAL?.hp ?? 0, wide = W > 900, e = p * p * (3 - 2 * p);
  mat.uniforms.uP.value = p;
  lmat.opacity = Math.max(0, (p - .6) / .4) * .8;
  const startX = wide ? 3.2 : 0, startY = wide ? 0 : -1.8, startS = wide ? 1 : .62;
  group.position.set(startX * (1 - e), startY * (1 - e) - .1 * e, 0);
  group.scale.setScalar(startS + (fit - startS) * e);
  group.updateMatrixWorld();
  mat.uniforms.uS.value = .8 + .2 * e;
  renderer.render(scene, camera);
  if (L && p > .45) [...L.ticks, ...L.groups].forEach(([x, y], k) => axisEl.children[k] && place(axisEl.children[k], x, y));
  last = p;
}
function resize() {
  W = canvas.clientWidth; H = canvas.clientHeight;
  renderer.setSize(W, H, false); camera.aspect = W / H; camera.updateProjectionMatrix();
  mat.uniforms.uPx.value = renderer.getPixelRatio();
  layout();
  const visW = 2 * 11 * Math.tan(THREE.MathUtils.degToRad(21)) * camera.aspect;
  fit = Math.min(1, visW * .92 / (W / H < 1 ? 4.4 : 11.4));
  draw();
}
addEventListener("resize", resize);
addEventListener("scroll", () => requestAnimationFrame(() => { if ((window.SIGNAL?.hp ?? 0) !== last) draw(); }), { passive: true });
resize();
