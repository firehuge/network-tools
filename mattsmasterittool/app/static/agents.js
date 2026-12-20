/* MMIT Add Agent wizard (offline, no external code): live command preview, token generate / reuse, Copy with plain-HTTP fallback,
   live "agent connected" polling. Progressive enhancement: without JS the form posts to /monitoring/agents/new. */
(function(){
'use strict';
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}
var URL_RE=/^https?:\/\/(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9.\-]*[A-Za-z0-9])?)(:\d{1,5})?(\/[A-Za-z0-9._~\/\-]*)?$/;
function copyText(t,btn){
  function done(ok){if(!btn)return;var o=btn.getAttribute('data-label')||btn.textContent;btn.setAttribute('data-label',o);btn.textContent=ok?'Copied ✔':'Press Ctrl+C';btn.title=ok?'Copied to clipboard':'Select and copy';setTimeout(function(){btn.textContent=o},1600)}
  function fallback(){var ta=document.createElement('textarea');ta.value=t;ta.setAttribute('readonly','');ta.style.position='fixed';ta.style.top='-1000px';document.body.appendChild(ta);ta.select();var ok=false;try{ok=document.execCommand('copy')}catch(e){}document.body.removeChild(ta);done(ok)}
  if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(t).then(function(){done(true)},fallback)}else fallback();
}
window.mmitCopy=copyText;
document.addEventListener('click',function(e){var b=e.target.closest&&e.target.closest('[data-copy]');if(!b)return;e.preventDefault();var pre=b.parentElement.querySelector('pre');if(pre)copyText(pre.innerText,b)});
function cmdHtml(list){return list.map(function(c){return '<h3>'+esc(c.title)+'</h3><div class="cmdbox"><button type="button" class="btn sm sec cpy" data-copy>📋 Copy</button><pre>'+esc(c.cmd)+'</pre></div>'}).join('')}
// ---- live status (wizard and the no-JS command page)
var timer=null;
function poll(url){
  var live=document.getElementById('live');if(!live)return;live.hidden=false;
  var title=document.getElementById('live-title'),list=document.getElementById('live-list'),spin=live.querySelector('.spin');
  function tick(){fetch(url,{credentials:'same-origin',cache:'no-store'}).then(function(r){return r.ok?r.json():null}).then(function(s){
    if(!s)return;var a=s.agents||[];
    if(a.length){var g=a[a.length-1];title.innerHTML=(s.max_uses>1?esc(s.uses)+' of '+esc(s.max_uses)+' enrolled · ':'')+'✅ '+esc(g.hostname)+' connected — agent '+esc(g.version||'?');
      list.innerHTML=a.map(function(x){return '<div>'+(x.asset_url?'<a href="'+esc(x.asset_url)+'">'+esc(x.hostname)+'</a>':esc(x.hostname))+' · '+esc(x.os)+' · first seen '+esc(x.first_seen)+'</div>'}).join('');live.className='live ok'}
    else{title.textContent=s.state==='active'?'Waiting for agent…':'Token '+s.state+': no agent enrolled'}
    if(s.done||s.state!=='active'){if(spin)spin.style.display='none';clearInterval(timer);timer=null}
  }).catch(function(){})}
  if(timer)clearInterval(timer);tick();timer=setInterval(function(){if(!(window.mmitAutoRefresh&&window.mmitAutoRefresh.isPaused()))tick()},5000);
}
var page=document.getElementById('live');if(page&&page.getAttribute('data-status'))poll(page.getAttribute('data-status'));
// ---- wizard
var f=document.getElementById('wizard');if(!f)return;
var T={};try{T=JSON.parse(document.getElementById('agent-tpl').textContent)}catch(e){}
var saved=document.getElementById('base-saved').textContent.trim(),ov=document.getElementById('base_override'),be=document.getElementById('base-err');
var cmds=document.getElementById('cmds'),gen=document.getElementById('gen'),again=document.getElementById('again'),ge=document.getElementById('gen-err');
var mode='new',existing=null,generated=false;
function val(n){var el=f.querySelector('[name='+n+']:checked')||f.querySelector('[name='+n+']');return el?el.value:''}
function base(){var o=ov.value.trim().replace(/\/+$/,'');return o||saved}
function preview(){
  if(generated)return;
  var o=ov.value.trim();be.hidden=!o||URL_RE.test(o.replace(/\/+$/,''));
  var b=base(),https=b.indexOf('https://')===0;var hw=document.getElementById('http-warn');if(hw)hw.hidden=https;
  f.querySelectorAll('input[name=tls]').forEach(function(r){var lab=r.closest('label');var off=!https||(r.value==='pin'&&!T[val('platform')+'|pin']);if(r.value!=='system'){r.disabled=off;lab.classList.toggle('dis',off)}});
  var tls=https?val('tls'):'system';if(!T[val('platform')+'|'+tls])tls='system';
  var tok=mode==='existing'&&existing?existing:'enr_••••••••';
  var list=(T[val('platform')+'|'+tls]||[]).map(function(c){return{title:c[0],cmd:c[1].split('__BASE__').join(b).split('__TOKEN__').join(tok)}});
  cmds.innerHTML=cmdHtml(list);document.getElementById('preview').className=mode==='existing'&&existing?'':'preview';
  gen.textContent=mode==='existing'?'Use this token':'Generate install command';gen.disabled=(!!o&&!be.hidden)||(mode==='existing'&&!existing);
}
f.addEventListener('input',preview);f.addEventListener('change',preview);
f.querySelectorAll('.tabs a').forEach(function(a){a.addEventListener('click',function(e){e.preventDefault();mode=a.getAttribute('data-tab');
  f.querySelectorAll('.tabs a').forEach(function(x){x.classList.toggle('on',x===a)});f.querySelectorAll('[data-pane]').forEach(function(p){p.hidden=p.getAttribute('data-pane')!==mode});preview()})});
document.getElementById('check-token').addEventListener('click',function(){
  var t=document.getElementById('existing_token').value.trim(),st=document.getElementById('tok-status');existing=null;
  fetch('/monitoring/agents/token-check',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({token:t})}).then(function(r){return r.json()}).then(function(j){
    if(j.ok){existing=t;st.innerHTML='<span class="pill green">active</span> token #'+esc(j.eid)+' · '+esc(j.uses)+' of '+esc(j.max_uses)+' used · expires '+esc(j.expires);f.setAttribute('data-eid',j.eid);f.setAttribute('data-status',j.status_url)}
    else st.innerHTML='<span class="pill red">'+esc(j.state||'invalid')+'</span> '+esc(j.error);preview()})});
f.addEventListener('submit',function(e){
  e.preventDefault();ge.hidden=true;
  if(mode==='existing'){if(!existing)return;generated=true;var b=base();preview();
    // render with the reused token and poll its status
    var tls=b.indexOf('https://')===0?val('tls'):'system';var list=(T[val('platform')+'|'+tls]||T[val('platform')+'|system']).map(function(c){return{title:c[0],cmd:c[1].split('__BASE__').join(b).split('__TOKEN__').join(existing)}});
    cmds.innerHTML=cmdHtml(list);document.getElementById('preview-hint').textContent='Command for your existing token.';document.getElementById('preview').className='';gen.hidden=true;again.hidden=false;poll(f.getAttribute('data-status'));return}
  var body={};new FormData(f).forEach(function(v,k){body[k]=v});if(body.any_platform)body.platform='any';delete body.any_platform;
  gen.disabled=true;gen.textContent='Generating…';
  fetch('/monitoring/agents/generate',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}).then(function(r){return r.json().then(function(j){return{ok:r.ok,j:j}})}).then(function(x){
    if(!x.ok){ge.textContent=(x.j&&x.j.detail)||'Could not generate the command';ge.hidden=false;gen.disabled=false;gen.textContent='Generate install command';return}
    generated=true;var j=x.j;cmds.innerHTML=cmdHtml(j.commands);document.getElementById('preview').className='';
    document.getElementById('preview-hint').innerHTML='⚠️ One-time token <b>#'+esc(j.eid)+'</b>: valid '+esc(j.hours)+' h for '+esc(j.max_uses)+' machine(s). It is shown only once; do not paste it into chat or tickets.';
    gen.hidden=true;again.hidden=false;poll(j.status_url)}).catch(function(){ge.textContent='Network error';ge.hidden=false;gen.disabled=false});
});
again.addEventListener('click',function(){generated=false;existing=null;if(timer){clearInterval(timer);timer=null}document.getElementById('live').hidden=true;gen.hidden=false;again.hidden=true;
  document.getElementById('preview-hint').innerHTML='Preview: the token is created only when you click <b>Generate install command</b>.';document.getElementById('tok-status').textContent='';preview()});
preview();
})();
