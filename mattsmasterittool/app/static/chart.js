(function(){
var el=document.getElementById('mchart');if(!el)return;
var svg=el.querySelector('.mc-svg'),tip=el.querySelector('.mc-tip'),note=el.querySelector('.mc-note'),sr=el.querySelector('.mc-sr'),aid=el.getAttribute('data-asset');
var COL={cpu:'#2563eb',mem:'#16a34a',disk:'#ca8a04'},LBL={cpu:'CPU',mem:'Memory',disk:'Disk'},W=640,H=220,L=40,R=12,T=12,B=28,data=null,range='24h',NS='http://www.w3.org/2000/svg';
function on(k){var c=el.querySelector('[data-series='+k+']');return !c||c.checked}
function tms(s){return Date.parse(String(s).replace(' ','T')+'Z')}
function fmt(ms,long){var d=new Date(ms),p=function(n){return(n<10?'0':'')+n};var hm=p(d.getUTCHours())+':'+p(d.getUTCMinutes());return long||range==='7d'||range==='30d'?(d.getUTCMonth()+1)+'/'+d.getUTCDate()+(long?' '+hm:''):hm}
function draw(){var pts=(data&&data.points)||[],h='<title>CPU, memory and disk history for last '+range+'</title>';svg.innerHTML='';svg.setAttribute('role','img');svg.setAttribute('aria-label','CPU, memory and disk history for last '+range);
 var x0=tms(data?data.start:0),x1=tms(data?data.end:1);if(!(x1>x0))x1=x0+1;
 var X=function(t){return L+(t-x0)/(x1-x0)*(W-L-R)},Y=function(v){return T+(100-v)/100*(H-T-B)};
 for(var g=0;g<=100;g+=25){h+='<line x1="'+L+'" x2="'+(W-R)+'" y1="'+Y(g)+'" y2="'+Y(g)+'" stroke="currentColor" opacity="'+(g?0.12:0.3)+'"/><text x="'+(L-6)+'" y="'+(Y(g)+4)+'" text-anchor="end" fill="currentColor" opacity=".7">'+g+'%</text>'}
 for(var i=0;i<=4;i++){var t=x0+(x1-x0)*i/4;h+='<text x="'+X(t)+'" y="'+(H-8)+'" text-anchor="'+(i===0?'start':i===4?'end':'middle')+'" fill="currentColor" opacity=".7">'+fmt(t)+'</text>'}
 ['cpu','mem','disk'].forEach(function(k){if(!on(k))return;var d='',pen=false;pts.forEach(function(p){if(p[k]==null){pen=false;return}d+=(pen?'L':'M')+X(tms(p.t)).toFixed(1)+','+Y(Math.max(0,Math.min(100,p[k]))).toFixed(1);pen=true});
  if(d)h+='<path d="'+d+'" fill="none" stroke="'+COL[k]+'" stroke-width="2" stroke-linejoin="round" class="mc-line mc-line-'+k+'"/>'});
 h+='<line class="mc-x" y1="'+T+'" y2="'+(H-B)+'" stroke="currentColor" opacity="0" stroke-dasharray="3 3"/><rect class="mc-hit" x="'+L+'" y="'+T+'" width="'+(W-L-R)+'" height="'+(H-T-B)+'" fill="transparent"/>';
 svg.innerHTML=h;
 if(sr){if(!pts.length){sr.textContent='No metric samples in the last '+range+'.'}else{var last=pts[pts.length-1],parts=[];['cpu','mem','disk'].forEach(function(k){if(!on(k))return;var vals=pts.map(function(p){return p[k]}).filter(function(v){return v!=null});if(!vals.length)return;var mn=Math.min.apply(null,vals),mx=Math.max.apply(null,vals),cur=last[k];parts.push(LBL[k]+': latest '+(cur==null?'none':(+cur).toFixed(1)+'%')+', min '+mn.toFixed(1)+'%, max '+mx.toFixed(1)+'%')});sr.textContent='Metric summary for last '+range+' ('+pts.length+' samples): '+(parts.join('; ')||'no active series')+'.'}}
 if(!pts.length){var tx=document.createElementNS(NS,'text');tx.setAttribute('x',W/2);tx.setAttribute('y',H/2);tx.setAttribute('text-anchor','middle');tx.setAttribute('fill','currentColor');tx.setAttribute('opacity','.6');tx.textContent='No samples in this range';svg.appendChild(tx)}
 var hit=svg.querySelector('.mc-hit'),xl=svg.querySelector('.mc-x');
 function move(ev){if(!pts.length)return;var b=svg.getBoundingClientRect(),sx=(ev.clientX-b.left)*W/b.width,t=x0+(sx-L)/(W-L-R)*(x1-x0),best=null,bd=1/0;
  pts.forEach(function(p){var dd=Math.abs(tms(p.t)-t);if(dd<bd){bd=dd;best=p}});if(!best)return;var px=X(tms(best.t));xl.setAttribute('x1',px);xl.setAttribute('x2',px);xl.setAttribute('opacity','.6');
  var s='<b>'+fmt(tms(best.t),true)+(data.bucket_s?' (avg '+Math.round(data.bucket_s/60)+' min)':'')+'</b>';['cpu','mem','disk'].forEach(function(k){if(on(k))s+='<br><span class="mc-'+k+'">●</span> '+LBL[k]+': '+(best[k]==null?'—':(+best[k]).toFixed(1)+'%')});
  tip.innerHTML=s;tip.hidden=false;var left=px/W*b.width+12;if(left>b.width-150)left=px/W*b.width-150;tip.style.left=left+'px';tip.style.top='8px'}
 hit.addEventListener('mousemove',move);hit.addEventListener('mouseleave',function(){tip.hidden=true;xl.setAttribute('opacity','0')})}
function load(r){range=r;el.querySelectorAll('[data-range]').forEach(function(b){var a=b.getAttribute('data-range')===r;b.classList.toggle('sec',!a);b.setAttribute('aria-pressed',a?'true':'false')});note.textContent='Loading history…';
 fetch('/api/assets/'+aid+'/metrics?range='+encodeURIComponent(r),{cache:'no-store',credentials:'same-origin'}).then(function(x){if(!x.ok)throw new Error(x.status);return x.json()}).then(function(d){data=d;draw();
  note.textContent=d.points.length+' point(s) · last '+r+(d.bucket_s?' · '+Math.round(d.bucket_s/60)+'-minute averages':' · raw samples')+' · hover for exact values'}).catch(function(e){note.textContent='Could not load history ('+e.message+')'})}
el.querySelectorAll('[data-range]').forEach(function(b){b.addEventListener('click',function(){load(b.getAttribute('data-range'))})});
el.querySelectorAll('[data-series]').forEach(function(c){c.addEventListener('change',draw)});
window.mmitChartLoad=load;load('24h');})();