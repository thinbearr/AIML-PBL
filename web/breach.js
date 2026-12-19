/* Network lab add-ons: the 2D atlas / 3D towers switch and the breach replay.
   The breach replay is illustrative, not a measured attack. An attacker enters through internet-facing
   hosts and moves to downstream hosts along the simulator's parent links. Whether a step succeeds is
   a fixed per-host draw compared with that host's modelled risk (before patching, or residual after the
   plan). The draws are the same in both runs, so any difference comes only from the patch plan. */
const Breach = (() => {
  // Deterministic per-host uniform draw in [0,1); the salt separates the timing draw from the success draw.
  const draw = (i, salt) => {
    let x = Math.imul((i + 1) ^ salt, 2654435761) >>> 0;
    x ^= x >>> 16; x = Math.imul(x, 2246822507) >>> 0; x ^= x >>> 13; x = Math.imul(x, 3266489909) >>> 0; x ^= x >>> 16;
    return (x >>> 0) / 4294967296;
  };
  function simulate(hosts, phase) {
    const scale = Math.max(...hosts.map(h => h.initial), 1e-3);
    const children = new Map();
    for (const h of hosts) if (h.parent >= 0) { if (!children.has(h.parent)) children.set(h.parent, []); children.get(h.parent).push(h); }
    const risk = h => phase === "after" ? h.residual : h.initial;
    const succeeds = h => draw(h.i, 0x5bd1) < .92 * Math.sqrt(Math.min(1, risk(h) / scale));
    const events = [], reached = new Set();
    const visit = (h, from, t0) => {
      const t1 = t0 + .55 + draw(h.i, 0x9e37) * .35, ok = succeeds(h);
      events.push({from, to: h.i, t0, t1, ok});
      if (!ok) return;
      reached.add(h.i);
      for (const c of children.get(h.i) || []) visit(c, h.i, t1 + .08 + draw(c.i, 0x1f3) * .25);
    };
    hosts.filter(h => h.exposure === "internet").forEach(h => visit(h, null, draw(h.i, 0x77) * .9));
    const end = Math.max(0, ...events.map(e => e.t1)) + .4;
    return {events, reached, end, phase};
  }

  /* SVG overlay on the 2D atlas. */
  function overlay2D(svg, map) {
    const ns = "http://www.w3.org/2000/svg";
    const layer = document.createElementNS(ns, "g");
    layer.setAttribute("class", "breach-layer");
    layer.setAttribute("aria-hidden", "true");
    svg.append(layer);
    const marked = new Set();
    const el = (tag, attrs) => { const n = document.createElementNS(ns, tag); for (const k in attrs) n.setAttribute(k, attrs[k]); layer.append(n); return n; };
    return {
      frame(run, t) {
        layer.replaceChildren();
        for (const e of run.events) {
          if (t < e.t0) continue;
          const end = map.position(e.to);
          if (!end) continue;
          // Entry attempts arrive from outside the outer (internet) shelf, along the line from the map centre.
          const out = Math.hypot(end[0] - 425, end[1] - 244) || 1;
          const start = e.from === null ? [end[0] + (end[0] - 425) / out * 70, end[1] + (end[1] - 244) / out * 45] : map.position(e.from);
          if (!start) continue;
          const f = Math.min(1, (t - e.t0) / (e.t1 - e.t0));
          const stop = e.ok ? 1 : .72;   // a blocked step fizzles short of the host
          const k = Math.min(f, stop), lift = -26 * Math.sin(Math.PI * k);
          const x = start[0] + (end[0] - start[0]) * k, y = start[1] + (end[1] - start[1]) * k + lift;
          if (f < 1) {
            el("path", {class: "trail", d: `M${start[0].toFixed(1)} ${start[1].toFixed(1)} Q${((start[0] + x) / 2).toFixed(1)} ${(Math.min(start[1], y) - 14).toFixed(1)} ${x.toFixed(1)} ${y.toFixed(1)}`});
            el("circle", {class: "spark", cx: x.toFixed(1), cy: y.toFixed(1), r: 2.6});
          } else if (!e.ok && t - e.t1 < .7) {
            const o = (1 - (t - e.t1) / .7).toFixed(2), cx = x.toFixed(1), cy = y.toFixed(1);
            el("path", {class: "blocked", d: `M${cx - 4} ${cy - 4}l8 8m0 -8l-8 8`, opacity: o});
          }
          if (e.ok && f >= 1 && !marked.has(e.to)) { marked.add(e.to); map.marker(e.to)?.classList.add("breached"); }
        }
      },
      clear() {
        layer.replaceChildren();
        for (const id of marked) map.marker(id)?.classList.remove("breached");
        marked.clear();
      },
      settle(run) {   // reduced motion: show the outcome without the journey
        this.clear();
        for (const id of run.reached) { marked.add(id); map.marker(id)?.classList.add("breached"); }
      },
      destroy() { this.clear(); layer.remove(); }
    };
  }
  return {simulate, overlay2D};
})();

/* Wraps the 2D risk map so the network page drives either view through one interface. */
function withAttackViews(map, root, hosts, onInspect) {
  const svg = root.querySelector("#n-svg"), tools = root.querySelector(".map-tools");
  const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
  let current=hosts, mode="2d", view3d=null, loading=null, wipe=100, tiers=null, selected=null;
  let replay=null, frame=0, visible=true, disposed=false, modeRevision=0, autoTimer=0;
  const overlay=Breach.overlay2D(svg,map);
  const stage=document.createElement("div");
  stage.className="map-stage";svg.before(stage);stage.append(svg);
  const transport=document.createElement("div");
  transport.className="breach-transport";transport.hidden=true;
  transport.innerHTML=`<button class="btn ghost sm" type="button" data-play>Play</button><label for="breach-scrub">Replay progress</label><input type="range" id="breach-scrub" min="0" max="1000" value="0" aria-label="Breach replay progress"><button class="btn ghost sm" type="button" data-skip>Skip to comparison</button>`;
  const readout=document.createElement("div");readout.className="breach-readout";
  readout.innerHTML='<span>See how an illustrative attack spreads through the current inventory before and after the selected patches.</span>';
  const announcer=document.createElement("span");announcer.className="sr-only";announcer.setAttribute("role","status");
  const note=document.createElement("p");note.className="breach-note";
  note.textContent="Illustrative replay. Each step uses a fixed draw and the host’s modelled risk. Both runs use the same draws.";
  root.querySelector(".map-key").before(transport,readout,note,announcer);
  tools.insertAdjacentHTML("beforeend",`<div class="fx-map-actions">
    <div class="seg" role="group" aria-label="Map view"><button type="button" data-view="2d" aria-pressed="true">Atlas</button><button type="button" data-view="3d" aria-pressed="false">3D towers</button></div>
    <button type="button" class="btn sm breach-btn">Simulate breach</button></div>`);
  const viewButtons=tools.querySelectorAll("[data-view]"), breachButton=tools.querySelector(".breach-btn");
  const play=transport.querySelector("[data-play]"), skip=transport.querySelector("[data-skip]"), scrub=transport.querySelector("input");
  const wipeInput=root.querySelector("#risk-wipe");
  const setWipe=value=>{if(+wipeInput.value!==value){wipeInput.value=value;wipeInput.dispatchEvent(new Event("input"));}};
  const watch=new IntersectionObserver(entries=>{
    visible=entries[0].isIntersecting;
    if(visible) schedule();else{cancelAnimationFrame(frame);frame=0;}
  });watch.observe(stage);
  function visibilityChange(){if(document.hidden){cancelAnimationFrame(frame);frame=0;}else schedule();}
  document.addEventListener("visibilitychange",visibilityChange);

  async function show3D() {
    if(!loading) loading=import("/attack3d.js").then(m=>{
      if(disposed || !stage.isConnected) return null;
      view3d=m.mountTowers(stage,current,{onInspect,wipe,tiers,selected});
      return view3d;
    }).catch(error=>{loading=null;throw error;});
    return loading;
  }
  async function setMode(next) {
    const ticket=++modeRevision;
    if(next===mode){viewButtons.forEach(b=>press(b,b.dataset.view===mode));return;}
    if(next==="3d") {
      try {
        viewButtons[1].disabled=true;
        const scene=await show3D();
        if(!scene || disposed || ticket!==modeRevision)return;
        svg.style.display="none";scene.show(true);
      } catch(error) {
        if(!disposed && ticket===modeRevision) toast("3D unavailable. The atlas is still available.");
        return;
      } finally {viewButtons[1].disabled=false;}
    }else{view3d?.show(false);svg.style.display="";}
    mode=next;viewButtons.forEach(b=>press(b,b.dataset.view===mode));
    if(replay){replay.phase=null;drawReplay();}
  }
  viewButtons.forEach(b=>b.onclick=()=>setMode(b.dataset.view));

  function stop() {
    cancelAnimationFrame(frame);frame=0;
    if(replay)replay.playing=false;
    play.textContent="Play";
  }
  function clear() {
    stop();replay=null;transport.hidden=true;overlay.clear();view3d?.clearBreach();
    readout.innerHTML='<span>See how an illustrative attack spreads through the current inventory before and after the selected patches.</span>';
    delete readout.dataset.content;
  }
  function drawReplay() {
    if(!replay || disposed)return;
    const {before,after,time,duration}=replay, beforeEnd=before.end+.65;
    const phase=time<beforeEnd?"before":"after", sim=phase==="before"?before:after;
    const t=Math.min(sim.end,phase==="before"?time:time-beforeEnd);
    const renderer=mode==="3d"?view3d:overlay;
    if(phase!==replay.phase || t<replay.lastTime){
      overlay.clear();view3d?.clearBreach();
      replay.phase=phase;setWipe(phase==="before"?0:100);
      announcer.textContent=phase==="before"?"Before patching":"After patching";
    }
    if(t>=sim.end)renderer.settle(sim);else renderer.frame(sim,t);
    replay.lastTime=t;
    scrub.value=Math.round(time/duration*1000);
    const finished=time>=duration;
    scrub.setAttribute("aria-valuetext",finished?"Before and after comparison":`${phase} patching, ${Math.round(t/sim.end*100)}% complete`);
    const count=sim.events.filter(e=>e.ok&&e.t1<=t).length;
    const active=sim.events.filter(e=>e.t0<=t&&t<e.t1).at(-1);
    const tier=active?current.find(h=>h.i===active.to)?.exposure:null;
    const stageName=tier==="dmz"?"DMZ":tier==="internet"?"Internet":tier==="internal"?"Internal":"";
    const label=finished?"Comparison":`${phase==="before"?"Before patching":"After plan"}${stageName?" · "+stageName:""}`;
    const beforeCount=phase==="before"?count:before.reached.size,afterCount=phase==="after"?count:0;
    const content=`<span class="breach-phase">${label}</span><span class="before">Before patching <b>${beforeCount}</b> of ${current.length} hosts reached</span><span class="after">After plan <b>${phase==="before"?"—":afterCount}</b> hosts reached</span>`;
    if(readout.dataset.content!==content){readout.dataset.content=content;readout.innerHTML=content;}
    if(finished){stop();breachButton.textContent="Replay breach";announcer.textContent=`Comparison: ${before.reached.size} hosts reached before patching and ${after.reached.size} after.`;}
  }
  function tick(now) {
    frame=0;
    if(!replay?.playing||disposed||document.hidden||!visible)return;
    const elapsed=Math.min(.05,(now-replay.lastTick)/1000);
    replay.lastTick=now;replay.time=Math.min(replay.duration,replay.time+elapsed*1.25);
    drawReplay();if(replay.playing)schedule(false);
  }
  function schedule(reset=true) {
    if(frame||!replay?.playing||disposed||document.hidden||!visible)return;
    if(reset)replay.lastTick=performance.now();
    frame=requestAnimationFrame(tick);
  }
  function start() {
    if(!replay)return;
    if(reduced()){replay.time=replay.duration;drawReplay();return;}
    if(replay.time>=replay.duration){replay.time=0;replay.phase=null;}
    replay.playing=true;play.textContent="Pause";
    drawReplay();schedule();
  }
  function breach() {
    clear();
    const before=Breach.simulate(current,"before"),after=Breach.simulate(current,"after");
    replay={before,after,duration:before.end+.65+after.end,time:0,phase:null,lastTime:0,playing:false};
    transport.hidden=false;
    if(reduced()){replay.time=replay.duration;drawReplay();}
    else start();
  }
  breachButton.onclick=breach;
  play.onclick=()=>replay?.playing?stop():start();
  skip.onclick=()=>{if(replay){stop();replay.time=replay.duration;drawReplay();}};
  scrub.oninput=()=>{if(replay){stop();replay.time=replay.duration*Number(scrub.value)/1000;drawReplay();}};
  if(new URLSearchParams(location.hash.split("?")[1]).has("breach")){
    requestAnimationFrame(()=>{if(disposed)return;stage.scrollIntoView({block:"center",behavior:reduced()?"instant":"smooth"});autoTimer=setTimeout(breach,300);});
  }
  function destroy() {
    disposed=true;modeRevision++;clearTimeout(autoTimer);stop();watch.disconnect();
    document.removeEventListener("visibilitychange",visibilityChange);
    view3d?.destroy();overlay.destroy();map.destroy?.();
  }
  onPageLeave(destroy);
  return {
    rotate(angle){mode==="3d"?view3d?.rotate(angle):map.rotate(angle);},
    scrub(value){wipe=value;map.scrub(value);view3d?.scrub(value);},
    select(id){selected=id;map.select(id);view3d?.select(id);},
    update(next,added){clear();current=next;map.update(next,added);view3d?.update(next);},
    marker(id){return mode==="3d"&&view3d?view3d.canvas:map.marker(id);},
    filter(next){tiers=new Set(next);map.filter(next);view3d?.filter(tiers);if(replay){replay.phase=null;drawReplay();}}
  };
}
