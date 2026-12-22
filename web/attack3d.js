/* 3D towers: the same hosts as the atlas, stacked by exposure tier. Tower height and colour show
   modelled risk; the before/after slider morphs heights; parent links are drawn as arcs between tiers.
   Loaded on demand (ES module) from breach.js. Three.js r170 is vendored in /vendor for offline use. */
import * as THREE from "/vendor/three.module.min.js";

let source = document.documentElement;   // the map frame has its own colours, so read them from there
const token = name => new THREE.Color(getComputedStyle(source).getPropertyValue(name).trim());
const C = {};
function readTheme() {
  for (const [k, name] of [["ink", "--map-ink"], ["plate", "--map-t2"], ["edge", "--map-line2"], ["link", "--map-ink2"], ["outline", "--map"], ["low", "--map-low"], ["bad", "--bad"], ["good", "--acc"]]) C[k] = token(name);
}
const TIERS = [{id: "internet", y: 4.2, name: "Internet"}, {id: "dmz", y: 2.1, name: "DMZ"}, {id: "internal", y: 0, name: "Internal"}];
const W = 10, D = 5.4;

function hash(i) {
  let x = Math.imul(i + 1, 2654435761) >>> 0;
  x ^= x >>> 15; x = Math.imul(x, 2246822507) >>> 0; x ^= x >>> 13;
  return (x >>> 0) / 4294967296;
}
function label(text) {
  const c = document.createElement("canvas");
  c.width = 256; c.height = 64;
  const g = c.getContext("2d");
  g.font = "500 30px 'IBM Plex Mono', Consolas, monospace";
  g.fillStyle = "#ffffff"; g.textBaseline = "middle";
  g.fillText(text, 4, 34);
  const texture = new THREE.CanvasTexture(c);
  texture.colorSpace = THREE.SRGBColorSpace;
  const sprite = new THREE.Sprite(new THREE.SpriteMaterial({map: texture, transparent: true, depthWrite: false}));
  sprite.scale.set(2, .5, 1);
  sprite.center.set(0, .5);
  return sprite;
}

export function mountTowers(stage, hosts, opts) {
  source = stage; readTheme();
  const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
  const canvas = document.createElement("canvas");
  canvas.className = "attack-3d";
  canvas.tabIndex = 0;
  canvas.setAttribute("role", "group");
  canvas.setAttribute("aria-label", "3D tower view of host risk by exposure tier. Drag or use the arrow keys to orbit. Click a tower to inspect its host.");
  const hint = document.createElement("span");
  hint.className = "attack-3d-hint";
  hint.textContent = "Drag to orbit · click a tower to inspect";
  const context = canvas.getContext("webgl2",{antialias:true,alpha:true});
  if (!context) throw new Error("WebGL2 unavailable");
  const renderer = new THREE.WebGLRenderer({canvas,context,antialias:true,alpha:true});
  canvas.style.display=hint.style.display="none";
  stage.append(canvas, hint);
  renderer.setPixelRatio(Math.min(devicePixelRatio || 1, 2));
  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(33, 850 / 418, .1, 200);
  scene.add(new THREE.HemisphereLight(0xffffff, 0x3a4044, 2.1));
  const sun = new THREE.DirectionalLight(0xffffff, 1.7);
  sun.position.set(-6, 11, 8);
  scene.add(sun);

  /* tier plates */
  const plates = new Map(), themed = [];   // themed: [material, colour key], recoloured when the theme changes
  for (const t of TIERS) {
    const group = new THREE.Group();
    const slab = new THREE.Mesh(new THREE.BoxGeometry(W, .08, D), new THREE.MeshLambertMaterial({color: C.plate, transparent: true, opacity: .9}));
    slab.position.y = t.y - .04;
    const edges = new THREE.LineSegments(new THREE.EdgesGeometry(slab.geometry), new THREE.LineBasicMaterial({color: C.edge}));
    edges.position.copy(slab.position);
    const pts = [];
    for (let x = -W / 2 + .5; x < W / 2; x += .5) pts.push(x, t.y + .002, -D / 2, x, t.y + .002, D / 2);
    for (let z = -D / 2 + .5; z < D / 2; z += .5) pts.push(-W / 2, t.y + .002, z, W / 2, t.y + .002, z);
    const gridGeometry = new THREE.BufferGeometry();
    gridGeometry.setAttribute("position", new THREE.Float32BufferAttribute(pts, 3));
    const grid = new THREE.LineSegments(gridGeometry, new THREE.LineBasicMaterial({color: C.edge, transparent: true, opacity: .22}));
    const name = label(t.name);
    name.position.set(-W / 2 - .1, t.y + .35, D / 2 + .2);
    name.material.color.copy(C.ink);
    themed.push([slab.material, "plate"], [edges.material, "edge"], [grid.material, "edge"], [name.material, "ink"]);
    group.add(slab, edges, grid, name);
    scene.add(group);
    plates.set(t.id, group);
  }

  /* towers: one instanced mesh for the faces, one back-face hull for the ink outline */
  const box = new THREE.BoxGeometry(1, 1, 1).translate(0, .5, 0);
  const towers = new THREE.InstancedMesh(box, new THREE.MeshLambertMaterial({color: 0xffffff}), hosts.length);
  const hull = new THREE.InstancedMesh(box, new THREE.MeshBasicMaterial({color: 0xffffff, side: THREE.BackSide}), hosts.length);
  scene.add(hull, towers);
  const scale = Math.max(...hosts.map(h => h.initial), 1e-3);
  const tierY = Object.fromEntries(TIERS.map(t => [t.id, t.y]));
  const state = hosts.map((h, k) => ({
    h, k, x: (h.x - .5) * (W - .9), z: (hash(h.i) - .5) * (D - .9), y: tierY[h.exposure] ?? 0,
    w: .11 + h.crit * .028, height: .06, target: .06
  }));
  const byId = new Map(state.map(s => [s.h.i, s]));
  let wipe = opts.wipe ?? 100, tiers = opts.tiers ? new Set(opts.tiers) : new Set(TIERS.map(t => t.id)), selected = opts.selected ?? null;
  const breached = new Set();
  const visible = s => tiers.has(s.h.exposure);

  const m = new THREE.Matrix4(), q = new THREE.Quaternion(), v = new THREE.Vector3(), sc = new THREE.Vector3(), color = new THREE.Color();
  function risk(h) { const t = wipe / 100; return h.initial + (h.residual - h.initial) * t; }
  function targets() { for (const s of state) s.target = .06 + 1.05 * Math.sqrt(Math.min(1, risk(s.h) / scale)); }
  function paint() {
    for (const s of state) {
      const on = visible(s);
      v.set(s.x, s.y, s.z); sc.set(on ? s.w : 0, on ? s.height : 0, on ? s.w : 0);
      towers.setMatrixAt(s.k, m.compose(v, q, sc));
      v.set(s.x, s.y - .02, s.z); sc.set(on ? s.w + .045 : 0, on ? s.height + .04 : 0, on ? s.w + .045 : 0);
      hull.setMatrixAt(s.k, m.compose(v, q, sc));
      if (breached.has(s.h.i)) color.copy(C.bad);
      else {
        const f = Math.sqrt(Math.min(1, Math.max(0, risk(s.h) / scale)));
        color.copy(C.low).lerp(C.bad, f);
      }
      towers.setColorAt(s.k, color);
      color.copy(breached.has(s.h.i) ? C.bad : s.h.patched && wipe >= 50 ? C.good : C.outline);
      hull.setColorAt(s.k, color);
    }
    towers.instanceMatrix.needsUpdate = hull.instanceMatrix.needsUpdate = true;
    towers.instanceColor.needsUpdate = hull.instanceColor.needsUpdate = true;
  }
  const top = s => new THREE.Vector3(s.x, s.y + s.height, s.z);

  /* parent links as arcs between tiers */
  const linkMaterial = new THREE.LineBasicMaterial({color: C.link, transparent: true, opacity: .32});
  const focusMaterial = new THREE.LineBasicMaterial({color: C.ink, transparent: true, opacity: .95});
  themed.push([linkMaterial, "link"], [focusMaterial, "ink"]);
  let links = null, focus = null;
  function arc(a, b, out, lift = .45) {
    const curve = new THREE.QuadraticBezierCurve3(a, new THREE.Vector3((a.x + b.x) / 2, Math.max(a.y, b.y) + lift, (a.z + b.z) / 2), b);
    const p = curve.getPoints(12);
    for (let i = 0; i < p.length - 1; i++) out.push(p[i].x, p[i].y, p[i].z, p[i + 1].x, p[i + 1].y, p[i + 1].z);
  }
  function segments(filter, material) {
    const pts = [];
    for (const s of state) {
      const parent = byId.get(s.h.parent);
      if (!parent || !visible(s) || !visible(parent) || !filter(s, parent)) continue;
      arc(new THREE.Vector3(parent.x, parent.y + .01, parent.z), new THREE.Vector3(s.x, s.y + .01, s.z), pts);
    }
    const g = new THREE.BufferGeometry();
    g.setAttribute("position", new THREE.Float32BufferAttribute(pts, 3));
    return new THREE.LineSegments(g, material);
  }
  function rebuildLinks() {
    if (links) { scene.remove(links); links.geometry.dispose(); }
    links = segments(() => true, linkMaterial);
    scene.add(links);
    rebuildFocus();
  }
  const ring = new THREE.Mesh(new THREE.RingGeometry(.2, .27, 40), new THREE.MeshBasicMaterial({color: C.ink, side: THREE.DoubleSide}));
  ring.rotation.x = -Math.PI / 2;
  scene.add(ring);
  function rebuildFocus() {
    if (focus) { scene.remove(focus); focus.geometry.dispose(); }
    focus = segments((s, parent) => s.h.i === selected || parent.h.i === selected, focusMaterial);
    scene.add(focus);
  }

  /* breach sparks */
  const sparks = new THREE.InstancedMesh(new THREE.SphereGeometry(.07, 12, 8), new THREE.MeshBasicMaterial({color: 0xffffff}), hosts.length + 4);
  sparks.count = 0;
  scene.add(sparks);
  themed.push([ring.material, "ink"]);

  /* camera orbit */
  let yaw = -.5, pitch = .4, radius = 18, drag = null, frame = 0, shown = false, onScreen = true, destroyed = false;
  const target = new THREE.Vector3(0, 2.3, 0);
  function placeCamera() {
    camera.position.set(target.x + radius * Math.cos(pitch) * Math.sin(yaw), target.y + radius * Math.sin(pitch), target.z + radius * Math.cos(pitch) * Math.cos(yaw));
    camera.lookAt(target);
  }
  function resize() {
    const width = canvas.clientWidth || stage.clientWidth;
    if (!width) return;
    const height=canvas.clientHeight || Math.round(width*418/850);
    renderer.setSize(width, height, false);
    camera.aspect = width / height;
    radius = width < 560 ? 22 : 18;
    camera.updateProjectionMatrix(); start();
  }
  const resizer = new ResizeObserver(resize);
  resizer.observe(stage);
  const watcher = new IntersectionObserver(e => { onScreen = e[0].isIntersecting; if (onScreen) start(); else {cancelAnimationFrame(frame);frame=0;} });
  watcher.observe(canvas);

  const raycaster = new THREE.Raycaster(), ndc = new THREE.Vector2();
  function pick(e) {
    const r = canvas.getBoundingClientRect();
    ndc.set((e.clientX - r.left) / r.width * 2 - 1, -(e.clientY - r.top) / r.height * 2 + 1);
    raycaster.setFromCamera(ndc, camera);
    const hit = raycaster.intersectObject(towers).find(x => visible(state[x.instanceId]));
    return hit ? state[hit.instanceId] : null;
  }
  canvas.addEventListener("pointerdown", e => {
    if (e.button !== 0) return;
    drag = {id: e.pointerId, x: e.clientX, y: e.clientY, yaw, pitch, moved: 0};
    canvas.setPointerCapture(e.pointerId);
  });
  canvas.addEventListener("pointermove", e => {
    if (drag?.id === e.pointerId) {
      drag.moved = Math.max(drag.moved, Math.abs(e.clientX - drag.x) + Math.abs(e.clientY - drag.y));
      yaw = drag.yaw - (e.clientX - drag.x) * .008;
      pitch = Math.max(.12, Math.min(1.35, drag.pitch + (e.clientY - drag.y) * .006));
      TT.hide(); start();
      return;
    }
    if (e.pointerType !== "mouse") return;
    const s = pick(e);
    canvas.style.cursor = s ? "pointer" : "";
    if (s) TT.show(`<b>${esc(s.h.host)}</b> · ${esc(s.h.exposure)}<br>Before ${nf(s.h.initial, 2)} · After ${nf(s.h.residual, 2)}`, e.clientX, e.clientY);
    else TT.hide();
  });
  canvas.addEventListener("pointerup", e => {
    if (drag?.id !== e.pointerId) return;
    const click = drag.moved < 5;
    drag = null;
    if (!click) return;
    const s = pick(e);
    if (s) opts.onInspect(s.h, canvas);
  });
  canvas.addEventListener("lostpointercapture", () => { drag = null; });
  canvas.addEventListener("pointerleave", () => TT.hide());
  canvas.addEventListener("keydown", e => {
    const turns = {ArrowLeft: [-.18, 0], ArrowRight: [.18, 0], ArrowUp: [0, .1], ArrowDown: [0, -.1]}[e.key];
    if (!turns) return;
    e.preventDefault();
    yaw += turns[0]; pitch = Math.max(.12, Math.min(1.35, pitch + turns[1])); start();
  });

  let last = performance.now(), spin = reduced() ? 0 : 1.7;
  yaw -= spin;
  function renderNow() {
    if (destroyed || !shown || !onScreen || document.hidden) return;
    paint();
    const sel = byId.get(selected);
    ring.visible = Boolean(sel && visible(sel));
    if (ring.visible) ring.position.copy(top(sel)).add(new THREE.Vector3(0,.02,0));
    placeCamera();
    renderer.render(scene,camera);
  }
  function loop(now) {
    frame=0;
    if (!canvas.isConnected) { destroy(); return; }
    if (!shown || !onScreen || document.hidden) return;
    const dt = Math.min(.05,(now-last)/1000); last=now;
    let moving=false;
    if (spin > .004) { const step = drag ? spin : spin * Math.min(1, dt * 3.2); spin -= step; yaw += step; moving = true; }
    for (const s of state) {
      const difference=s.target-s.height;
      if (Math.abs(difference)<.002 || reduced()) s.height=s.target;
      else {s.height+=difference*Math.min(1,dt*10);moving=true;}
    }
    renderNow();
    if (moving) frame=requestAnimationFrame(loop);
  }
  function start() {
    if (!frame && shown && onScreen && !document.hidden && !destroyed) {
      last=performance.now()-16;frame=requestAnimationFrame(loop);
    }
  }
  document.addEventListener("visibilitychange",start);
  const retheme = new MutationObserver(() => {
    readTheme(); for (const [material,key] of themed) material.color.copy(C[key]); start();
  });
  retheme.observe(document.documentElement,{attributes:true,attributeFilter:["data-theme"]});
  function destroy() {
    if (destroyed) return;
    destroyed=true;cancelAnimationFrame(frame);frame=0;
    resizer.disconnect();watcher.disconnect();retheme.disconnect();
    document.removeEventListener("visibilitychange",start);
    const geometries=new Set(), materials=new Set(), textures=new Set();
    scene.traverse(object=>{
      if (object.geometry) geometries.add(object.geometry);
      for (const material of [].concat(object.material || [])) {
        materials.add(material);if(material.map) textures.add(material.map);
      }
      if(object.isInstancedMesh) object.dispose();
    });
    geometries.forEach(g=>g.dispose());materials.forEach(m=>m.dispose());textures.forEach(t=>t.dispose());
    renderer.dispose(); renderer.forceContextLoss();canvas.remove();hint.remove();
  }

  targets(); rebuildLinks(); paint(); resize();

  /* breach replay renderer (same interface as the 2D overlay) */
  function frameBreach(run, t) {
    let n = 0;
    breached.clear();
    for (const e of run.events) {
      if (t < e.t0) continue;
      const end = byId.get(e.to);
      if (!end || !visible(end)) continue;
      const from = e.from === null ? null : byId.get(e.from);
      if (e.from !== null && (!from || !visible(from))) continue;
      const b = top(end), a = from ? top(from) : new THREE.Vector3(end.x + .6, end.y + 2.4, end.z);
      const f = Math.min(1, (t - e.t0) / (e.t1 - e.t0)), k = Math.min(f, e.ok ? 1 : .72);
      if (f < 1 || (!e.ok && t - e.t1 < .6)) {
        v.lerpVectors(a, b, k); v.y += Math.sin(Math.PI * k) * .7;
        const size = f < 1 ? 1 : 1 - (t - e.t1) / .6;
        sc.setScalar(size);
        sparks.setMatrixAt(n, m.compose(v, q, sc));
        sparks.setColorAt(n, color.copy(f < 1 ? C.bad : C.good));
        n++;
      }
      if (e.ok && f >= 1) breached.add(e.to);
    }
    sparks.count = n;
    sparks.instanceMatrix.needsUpdate = true;
    if (sparks.instanceColor) sparks.instanceColor.needsUpdate = true;
  }

  let cameraRun=null, cameraPath=[];
  function follow(run,t) {
    if (cameraRun!==run) {
      cameraRun=run;
      const byEnd=new Map(run.events.map(e=>[e.to,e]));
      let event=run.events.reduce((best,e)=>{
        const height=byId.get(e.to)?.y ?? 0, prior=best ? byId.get(best.to)?.y ?? 0 : Infinity;
        return height<prior || (height===prior && e.t1>(best?.t1||0)) ? e : best;
      },null);
      cameraPath=[];
      const seen=new Set();
      while(event&&!seen.has(event.to)) {seen.add(event.to);cameraPath.unshift(event);event=byEnd.get(event.from);}
    }
    if (!cameraPath.length) return;
    const overview=new THREE.Vector3(0,2.3,0);
    const step=cameraPath.find(e=>t<e.t1)||cameraPath.at(-1);
    const end=byId.get(step.to), from=byId.get(step.from);
    if(!end) return;
    const focus=top(end), origin=from?top(from):new THREE.Vector3(end.x,end.y+1.5,end.z);
    const progress=Math.max(0,Math.min(1,(t-step.t0)/(step.t1-step.t0)));
    const ease=progress*progress*(3-2*progress);
    target.lerpVectors(origin,focus,reduced()?1:ease);
    const ending=Math.max(0,Math.min(1,(t-(run.end-.55))/.55));
    const wide=canvas.clientWidth>=560, nearRadius=wide?10:12, farRadius=wide?18:22;
    target.lerp(overview,ending);radius=nearRadius+(farRadius-nearRadius)*ending;pitch=.36+.04*ending;
    yaw=-.65+.2*(end.x/W);
  }
  function cinematicFrame(run,t) {
    spin = 0;
    cancelAnimationFrame(frame);frame=0;
    for (const s of state) s.height=s.target;
    frameBreach(run,t);
    follow(run,t);
    renderNow();
  }
  return {
    canvas, destroy,
    show(on) {
      shown = on;
      canvas.style.display = hint.style.display = on ? "" : "none";
      if (on) { resize(); start(); } else {cancelAnimationFrame(frame);frame=0;TT.hide();}
    },
    rotate(angle) { yaw += angle; start(); },
    scrub(value) { wipe = value; targets(); start(); },
    select(id) { selected = id; rebuildFocus(); start(); },
    update(next) { for (const h of next) { const s = byId.get(h.i); if (s) s.h = h; } targets(); start(); },
    filter(next) {
      tiers = new Set(next);
      for (const [id, group] of plates) group.visible = tiers.has(id);
      rebuildLinks();start();
    },
    frame: cinematicFrame,
    settle(run) { cinematicFrame(run,run.end); },
    clearBreach() { breached.clear(); sparks.count=0; target.set(0,2.3,0); radius=canvas.clientWidth<560?22:18; start(); }
  };
}
