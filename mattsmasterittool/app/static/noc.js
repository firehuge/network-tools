(function(){
var root=document.documentElement,TK='mmit.noc.theme',RK='mmit.noc.rotate';
var D=JSON.parse(document.getElementById('nb-data').textContent||'{}');
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
function pct(v){return v==null?'—':Math.round(v)+'%'}
function show(v){['ov','tp'].forEach(function(k){document.getElementById('nb-'+k).classList.toggle('on',k===v);var t=document.getElementById('nb-t-'+k);t.classList.toggle('on',k===v);t.setAttribute('aria-selected',k===v?'true':'false')});if(v==='tp')topo()}
document.querySelectorAll('.nb-tabs button').forEach(function(b){b.addEventListener('click',function(){show(b.getAttribute('data-view'))})});
var th=document.getElementById('nb-theme');function setTheme(t){root.setAttribute('data-noc-theme',t);th.textContent=t==='dark'?'Light':'Dark';try{localStorage.setItem(TK,t)}catch(e){}}
th.addEventListener('click',function(){setTheme(root.getAttribute('data-noc-theme')==='dark'?'light':'dark')});
try{setTheme(localStorage.getItem(TK)==='light'?'light':'dark')}catch(e){setTheme('dark')}
document.getElementById('nb-fs').addEventListener('click',function(){if(document.fullscreenElement)document.exitFullscreen();else if(root.requestFullscreen)root.requestFullscreen().catch(function(){})});
var rot=document.getElementById('nb-rotate'),rtimer=null;function armRot(){if(rtimer)clearInterval(rtimer);rtimer=null;try{localStorage.setItem(RK,rot.checked?'1':'0')}catch(e){}if(rot.checked)rtimer=setInterval(function(){if(!arPaused())show(document.getElementById('nb-ov').classList.contains('on')?'tp':'ov')},20000)}
rot.addEventListener('change',armRot);try{rot.checked=localStorage.getItem(RK)==='1'}catch(e){}armRot();
function cls(s){s=String(s||'').toLowerCase();return s==='up'?'up':s==='warning'||s==='warn'?'warn':s==='down'?'down':s==='external'?'ext':'stale'}
function topo(){var svg=document.getElementById('nb-svg'),t=D.topo||{nodes:[],edges:[]},N=t.nodes||[],W=1000,H=600,cx=W/2,cy=H/2,r=Math.min(W,H)/2-70,pos={},h='';
 if(!N.length){svg.innerHTML='<text x="500" y="300" text-anchor="middle" fill="currentColor" opacity=".6">No monitored devices yet</text>';return}
 N.forEach(function(n,i){var a=2*Math.PI*i/N.length-Math.PI/2;pos[n.id]=[cx+r*Math.cos(a),cy+r*Math.sin(a)]});
 (t.edges||[]).forEach(function(e){var a=pos[e.s],b=pos[e.t];if(a&&b)h+='<line x1="'+a[0]+'" y1="'+a[1]+'" x2="'+b[0]+'" y2="'+b[1]+'" stroke="var(--line)" stroke-width="2"/>'});
 N.forEach(function(n){var p=pos[n.id],c=cls(n.status),col={up:'var(--up)',warn:'var(--warn)',down:'var(--down)',ext:'var(--acc)',stale:'var(--stale)'}[c];
  var lbl='<text x="'+p[0]+'" y="'+(p[1]+28)+'" text-anchor="middle" font-size="12" fill="currentColor">'+esc(String(n.name).slice(0,22))+'</text>';
  var dot='<circle cx="'+p[0]+'" cy="'+p[1]+'" r="'+(c==='down'?13:10)+'" fill="'+col+'" stroke="var(--bg)" stroke-width="3"><title>'+esc(n.name)+' — '+esc(n.status)+'</title></circle>';
  h+=typeof n.id==='number'?'<a href="/assets/'+n.id+'">'+dot+lbl+'</a>':dot+lbl});
 svg.style.color='var(--fg)';svg.innerHTML='<title>Network topology overview ('+N.length+' nodes)</title>'+h}
function render(){var k=D.k||{};document.querySelectorAll('[data-k]').forEach(function(b){var key=b.getAttribute('data-k');b.textContent=key==='open_n'?D.open_n:k[key]});
 var bad=(D.bad||[]).map(function(r){var s=String(r.status).toLowerCase();return '<tr class="s-'+s+'"><td><a href="/assets/'+r.id+'">'+esc(r.hostname)+'</a> <span class="nb-muted">'+esc(r.ip)+'</span></td><td><span class="nb-pill s-'+s+'">'+esc(r.status)+'</span></td><td>'+pct(r.cpu)+'</td><td>'+pct(r.mem)+'</td><td>'+pct(r.disk)+'</td><td class="nb-muted">'+esc(r.last_seen||'never')+'</td></tr>'}).join('');
 document.getElementById('nb-bad').innerHTML=bad||'<tr><td colspan="6" class="nb-ok">All monitored devices are healthy.</td></tr>';
 var al=(D.alerts||[]).map(function(a){return '<li class="sev-'+esc(a.severity)+'"><span class="nb-pill sev-'+esc(a.severity)+'">'+esc(a.kind)+'</span> '+esc(a.message)+' <span class="nb-muted">'+esc(a.ts)+(a.state==='acked'?' · acknowledged':'')+'</span></li>'}).join('');
 document.getElementById('nb-al').innerHTML=al||'<li class="nb-ok">No open alerts.</li>';
 document.getElementById('nb-upd').textContent='Updated '+D.as_of;if(document.getElementById('nb-tp').classList.contains('on'))topo()}
function pull(){fetch('/noc/data.json',{cache:'no-store',credentials:'same-origin'}).then(function(r){if(!r.ok)throw new Error(r.status);return r.json()}).then(function(d){D=d;render()}).catch(function(){var u=document.getElementById('nb-upd');u.textContent='Refresh failed · retrying'})}
function arPaused(){try{var v=localStorage.getItem('mmit.autorefresh.paused');if(v==='1')return true;if(v==='0')return false}catch(e){}try{return !!(window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches)}catch(e){return false}}
var pb=document.getElementById('nb-pause');function syncPause(){if(!pb)return;var p=arPaused();pb.setAttribute('aria-pressed',p?'true':'false');pb.textContent=p?'Resume':'Pause'}
if(pb){pb.addEventListener('click',function(){var np=!arPaused();try{localStorage.setItem('mmit.autorefresh.paused',np?'1':'0')}catch(e){}syncPause()});syncPause()}
setInterval(function(){if(!arPaused())pull()},30000);window.mmitNocPull=pull;})();