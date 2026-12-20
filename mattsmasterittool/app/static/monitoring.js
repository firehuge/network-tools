(function(){
var KEY='mmit.monitoring.refresh',sel=document.getElementById('mon-refresh'),upd=document.getElementById('mon-upd');
var last=Date.now(),timer=null,typing=false,busy=false;
function boxes(){return Array.prototype.slice.call(document.querySelectorAll('.mon-c'))}
function nsel(){return boxes().filter(function(c){return c.checked}).length}
function syncSel(){var s=document.getElementById('mon-sel');if(s)s.textContent=nsel()+' selected'}
function bindAll(){var a=document.getElementById('mon-all');if(a)a.addEventListener('change',function(){boxes().forEach(function(c){c.checked=a.checked});syncSel()})}
document.addEventListener('change',function(e){if(e.target.classList&&e.target.classList.contains('mon-c'))syncSel()});
var qi=document.querySelector('#mon-search input[name=q]');
function watchSearch(){qi=document.querySelector('#mon-search input[name=q]');if(!qi)return;var v0=qi.value;qi.addEventListener('focus',function(){typing=true});qi.addEventListener('blur',function(){typing=qi.value!==v0})}
function paused(){return nsel()>0||typing||!!(window.mmitAutoRefresh&&window.mmitAutoRefresh.isPaused())}
function ago(){var s=Math.round((Date.now()-last)/1000);if(!upd)return;var p=paused()&&+sel.value?' · paused':'';upd.textContent=(s<5?'Updated just now':'Updated '+(s<60?s+'s':Math.floor(s/60)+'m')+' ago')+p}
function refresh(){if(busy||paused()||document.hidden)return;busy=true;
 fetch(location.href,{headers:{'X-Requested-With':'mmit-refresh'},cache:'no-store',credentials:'same-origin'}).then(function(r){if(!r.ok)throw new Error(r.status);return r.text()}).then(function(t){
  if(paused())return;var tp=document.createElement('template');tp.innerHTML=t;var n=tp.content.getElementById('mon-live'),o=document.getElementById('mon-live');
  if(n&&o){var v=sel.value;o.innerHTML=n.innerHTML;sel=document.getElementById('mon-refresh');upd=document.getElementById('mon-upd');sel.value=v;bindSel();bindAll();watchSearch();syncSel();if(window.mmitAutoRefresh)window.mmitAutoRefresh.sync();last=Date.now();ago()}
 }).catch(function(){}).then(function(){busy=false})}
function arm(){if(timer)clearInterval(timer);timer=null;var s=+sel.value;try{localStorage.setItem(KEY,String(s))}catch(e){}if(s)timer=setInterval(refresh,s*1000)}
function bindSel(){sel.addEventListener('change',arm)}
try{var v=localStorage.getItem(KEY);if(v==='30'||v==='60'||v==='0')sel.value=v}catch(e){}
bindSel();bindAll();watchSearch();syncSel();arm();setInterval(ago,1000);
document.addEventListener('mmit:autorefresh',ago);window.mmitMonRefresh=refresh;})();