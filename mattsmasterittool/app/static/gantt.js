/* Offline interactive Gantt (SVG, no libraries): tree grid + bars, zoom day/week/month, critical path, FS dependency arrows, baseline ghosts, milestones, gates, today line, hover. */
(function(){var el=document.getElementById('gantt');if(!el)return;var zoom='week',showBase=true,data=null;var NS='http://www.w3.org/2000/svg';
function D(s){return s?new Date(s+'T00:00:00'):null}function days(a,b){return Math.round((b-a)/864e5)}
function mk(t,a,txt){var e=document.createElementNS(NS,t);for(var k in a)e.setAttribute(k,a[k]);if(txt!=null)e.textContent=txt;return e}
function draw(){if(!data)return;var T=data.tasks.filter(function(t){return t.start&&t.finish});if(!T.length){el.innerHTML='<p class="muted">Add tasks with dates to see the chart.</p>';return}
var lo=new Date(Math.min.apply(null,T.map(function(t){return D(t.start)}).concat(T.filter(function(t){return t.base&&t.base.start}).map(function(t){return D(t.base.start)})))),hi=new Date(Math.max.apply(null,T.map(function(t){return D(t.finish)}).concat(T.filter(function(t){return t.base&&t.base.finish}).map(function(t){return D(t.base.finish)}))));
lo.setDate(lo.getDate()-3);hi.setDate(hi.getDate()+7);var px={day:28,week:9,month:3.2}[zoom],L=330,RH=26,W=L+days(lo,hi)*px+20,H=40+RH*T.length;
var s=mk('svg',{width:W,height:H,viewBox:'0 0 '+W+' '+H,'class':'gsvg',role:'img','aria-label':'Gantt chart'});var X=function(d){return L+days(lo,d)*px};
var defs=mk('defs',{});var m=mk('marker',{id:'arr',viewBox:'0 0 8 8',refX:7,refY:4,markerWidth:7,markerHeight:7,orient:'auto'});m.appendChild(mk('path',{d:'M0,0 L8,4 L0,8 z','class':'g-arr-h'}));defs.appendChild(m);s.appendChild(defs);
var d=new Date(lo);d.setDate(1);while(d<=hi){var x=X(d);if(x>=L){s.appendChild(mk('line',{x1:x,x2:x,y1:20,y2:H,'class':'g-grid'}));s.appendChild(mk('text',{x:x+3,y:14,'class':'g-lbl'},d.toLocaleString(undefined,{month:'short',year:'numeric'})))}d.setMonth(d.getMonth()+1)}
var tx=X(D(data.today));if(tx>L){s.appendChild(mk('line',{x1:tx,x2:tx,y1:18,y2:H,'class':'g-today'}));s.appendChild(mk('text',{x:tx+3,y:H-4,'class':'g-today-t'},'today'))}
var pos={};T.forEach(function(t,i){var y=28+i*RH;pos[t.id]={y:y+RH/2-3,x1:X(D(t.start)),x2:X(D(t.finish))+px,ms:t.type!=='task'};
var g=mk('g',{'class':'g-row'+(t.critical?' crit':'')+(t.summary?' sum':''),tabindex:0});g.appendChild(mk('rect',{x:0,y:y-2,width:W,height:RH,'class':'g-band'+(i%2?' odd':'')}));
g.appendChild(mk('text',{x:6+t.depth*12,y:y+14,'class':'g-name'+(t.summary?' b':'')},(t.wbs+' '+t.name).slice(0,44-t.depth*2)));
if(showBase&&t.base&&t.base.start&&t.base.finish&&!t.summary){g.appendChild(mk('rect',{x:X(D(t.base.start)),y:y+16,width:Math.max(X(D(t.base.finish))+px-X(D(t.base.start)),3),height:5,rx:2,'class':'g-base'}))}
if(t.type==='milestone'||t.type==='gate'){var cx=X(D(t.finish))+px/2,cy=y+9;g.appendChild(t.type==='milestone'?mk('path',{d:'M'+cx+','+(cy-7)+' l7,7 l-7,7 l-7,-7 z','class':'g-ms'+(t.critical?' crit':'')}):mk('path',{d:'M'+(cx-4)+','+(cy-7)+' v15 M'+(cx-4)+','+(cy-7)+' h10 l-3,4 l3,4 h-10','class':'g-gate'+(t.status==='Done'?' done':'')}))}
else{var x1=X(D(t.start)),w=Math.max(X(D(t.finish))+px-x1,4);g.appendChild(mk('rect',{x:x1,y:y+3,width:w,height:t.summary?8:13,rx:3,'class':'g-bar'+(t.critical?' crit':'')+(t.summary?' sum':'')+(t.status==='Blocked'?' blk':'')}));
if(!t.summary)g.appendChild(mk('rect',{x:x1,y:y+3,width:w*(t.pct||0)/100,height:13,rx:3,'class':'g-pct'}))}
g.appendChild(mk('title',{},t.wbs+' '+t.name+'\n'+t.start+' → '+t.finish+' · '+(t.pct||0)+'% · '+t.status+(t.critical?' · CRITICAL PATH':'')+(t.float!=null?' · float '+t.float+' d':'')+(t.owner?' · '+t.owner:'')));s.appendChild(g)});
data.deps.forEach(function(dp){var a=pos[dp.pred],b=pos[dp.succ];if(!a||!b)return;var sx=a.x2+(a.ms?2:0),ex=b.x1-2,mx=Math.max(sx+8,Math.min(ex-6,sx+8));s.appendChild(mk('path',{d:'M'+sx+','+a.y+' H'+mx+' V'+b.y+' H'+ex,'class':'g-arr','marker-end':'url(#arr)'}))});
el.innerHTML='';el.appendChild(s);el.dataset.ready='1'}
fetch(el.dataset.src,{headers:{'Accept':'application/json'}}).then(function(r){return r.json()}).then(function(j){data=j;draw()}).catch(function(){el.innerHTML='<p class="muted">Could not load the chart.</p>'});
document.querySelectorAll('#gzoom a').forEach(function(a){a.addEventListener('click',function(e){e.preventDefault();zoom=a.dataset.z;document.querySelectorAll('#gzoom a').forEach(function(b){b.classList.toggle('on',b===a)});draw()})});
var cb=document.getElementById('gbase');if(cb)cb.addEventListener('change',function(){showBase=cb.checked;draw()});})();