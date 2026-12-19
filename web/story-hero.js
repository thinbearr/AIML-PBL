/* Scroll-driven ranking diagram. All observed positives appear; the remaining points
   sample the test set proportionally. Rank positions are reconstructed from the API's discovery curve. */
export function mountHero(canvas, axis, caption, impact) {
  const ctx=canvas.getContext("2d");
  if(!ctx)throw new Error("Canvas unavailable");
  const curve=impact.series.planner, [limit,found]=curve.at(-1);
  const total=impact.n, positives=impact.positives;
  const greyCount=Math.min(900,Math.max(0,total-positives));
  const greyTop=Math.round(greyCount*Math.max(0,limit-found)/Math.max(1,total-positives));
  const points=[];
  let seed=7;
  const random=()=>{seed=seed*16807%2147483647;return seed/2147483647;};
  for(let i=0;i<greyCount;i++)points.push({attack:false,rank:i<greyTop?random()*limit:null,jitter:random(),slot:random()});
  for(let i=1,step=1;i<=positives;i++){
    let rank=null;
    if(i<=found){
      while(step<curve.length-1&&curve[step][1]<i)step++;
      const [a,b]=curve[step-1],[c,d]=curve[step];
      rank=d>b?a+(i-b)/(d-b)*(c-a):c;
    }
    points.push({attack:true,rank,jitter:random(),slot:random()});
  }
  // The unsorted rectangle is a stable permutation of these same points.
  points.sort((a,b)=>a.slot-b.slot);
  const number=value=>Number(value).toLocaleString("en-US");
  caption.innerHTML=`The model’s first <b>${number(limit)}</b> ranked CVEs contain <b>${number(found)} of ${number(positives)}</b> later-exploited vulnerabilities in the test year.`;
  axis.innerHTML=`<span class="grp top-group">Top ${number(limit)} · ${number(found)} exploited</span><span class="grp other-group">Remaining ${number(total-limit)} · ${number(positives-found)} exploited</span><span class="rank-first">Rank 1</span><span class="rank-last">${number(limit)}</span>`;
  let width=0,height=0,progress=-1,theme,scale=1,positions=[],layout;
  function configure(){
    const narrow=width<901;
    const start=narrow?{x:20,y:height*.73,w:width-40,h:height*.16}:{x:width*.6,y:height*.23,w:width*.35,h:height*.52};
    const top=narrow?{x:28,y:height*.44,w:width-56,h:height*.09}:{x:width*.09,y:height*.47,w:width*.56,h:height*.15};
    const rest=narrow?{x:28,y:height*.68,w:width-56,h:height*.15}:{x:width*.73,y:height*.43,w:width*.2,h:height*.22};
    const columns=Math.max(1,Math.ceil(Math.sqrt(points.length*start.w/start.h))),rows=Math.ceil(points.length/columns);
    positions=points.map((point,i)=>({
      x:start.x+(i%columns+.5)*start.w/columns,y:start.y+(Math.floor(i/columns)+.5)*start.h/rows,
      endX:point.rank===null?rest.x+point.jitter*rest.w:top.x+point.rank/Math.max(1,limit)*top.w,
      endY:point.rank===null?rest.y+point.slot*rest.h:top.y+point.slot*top.h,attack:point.attack
    }));
    layout={top,rest};
    const placements=[[top.x+top.w/2,top.y-13],[rest.x+rest.w/2,rest.y-13],[top.x,top.y+top.h+10],[top.x+top.w,top.y+top.h+10]];
    placements.forEach(([x,y],i)=>{axis.children[i].style.left=x+"px";axis.children[i].style.top=y+"px";});
  }
  function draw(value){
    if(!width||!height||document.hidden)return;
    progress=value;
    const t=value*value*(3-2*value);
    ctx.clearRect(0,0,width,height);
    for(const attack of [false,true]){
      ctx.fillStyle=attack?theme.attack:theme.grey;
      const size=attack?3.5:2.4;
      ctx.beginPath();
      for(const p of positions){
        if(p.attack!==attack)continue;
        const x=p.x+(p.endX-p.x)*t,y=p.y+(p.endY-p.y)*t;
        ctx.rect(x-size/2,y-size/2,size,size);
      }
      ctx.fill();
    }
    if(value>.6){
      ctx.strokeStyle=theme.line;ctx.globalAlpha=Math.min(1,(value-.6)*2.5);
      for(const r of [layout.top,layout.rest]){ctx.strokeRect(r.x-5,r.y-5,r.w+10,r.h+10);}
      ctx.globalAlpha=1;
    }
  }
  function readTheme(){
    const style=getComputedStyle(document.documentElement);
    theme={grey:style.getPropertyValue("--dot"),attack:style.getPropertyValue("--bad"),line:style.getPropertyValue("--map-line2")};
  }
  function resize(){
    width=canvas.clientWidth;height=canvas.clientHeight;
    if(!width||!height)return;
    scale=Math.min(2,devicePixelRatio||1);canvas.width=Math.round(width*scale);canvas.height=Math.round(height*scale);
    ctx.setTransform(scale,0,0,scale,0,0);configure();draw(Math.max(0,progress));
  }
  readTheme();resize();
  return {
    update(value){if(value!==progress)draw(value);},
    resize,
    theme(){readTheme();draw(Math.max(0,progress));},
    dispose(){canvas.width=canvas.height=0;positions=[];}
  };
}
