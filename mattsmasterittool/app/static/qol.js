/* MMIT Enterprise UX & QoL: jobs & notifications drawer + offline completion toasts. No external code. */
(function(){
'use strict';
var btn,dr,body,badge,last=null,known={},untrap=null;
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}
function li(x){return '<li><a href="'+esc(x.href||'#')+'"><span class="t">'+esc(x.title)+'</span><span class="s">'+esc(x.sub||'')+'</span></a></li>'}
function pill(st,run){var s=(st||'').toLowerCase();var c=run?'yellow':/fail|error/.test(s)?'red':/done|ok|success|complete|pass/.test(s)?'green':'grey';return '<span class="pill '+c+'">'+esc(st||'-')+'</span>'}
function render(j){var h='';
 h+='<h4>Pending approvals <span class="n">'+j.approvals.length+'</span></h4>'+(j.approvals.length?'<ul>'+j.approvals.map(li).join('')+'</ul>':'<p class="muted">Nothing waiting on you.</p>');
 h+='<h4>Notifications <span class="n">'+j.notifications.length+'</span></h4>'+(j.notifications.length?'<ul>'+j.notifications.map(li).join('')+'</ul>':'<p class="muted">No new notifications.</p>');
 h+='<h4>Recent jobs <span class="n">'+j.jobs.length+'</span></h4>'+(j.jobs.length?'<ul class="jobs">'+j.jobs.map(function(x){return '<li><a href="'+esc(x.href||'#')+'"><span class="t">'+esc(x.kind)+': '+esc(x.title)+'</span><span class="s">'+pill(x.status,x.running)+' '+esc(x.ts||'')+'</span></a></li>'}).join('')+'</ul>':'<p class="muted">No recent background jobs.</p>');
 body.innerHTML=h}
function toast(m){var t=document.getElementById('toasts');if(!t)return;var d=document.createElement('div');d.className='toast';d.textContent=m;t.appendChild(d);setTimeout(function(){d.classList.add('out')},4500);setTimeout(function(){d.remove()},5200)}
function load(){return fetch('/api/activity/drawer',{headers:{'Accept':'application/json'}}).then(function(r){return r.ok?r.json():null}).then(function(j){if(!j)return;last=j;
  badge.hidden=!j.badge;badge.textContent=j.badge>99?'99+':j.badge;
  var run={};try{run=JSON.parse(sessionStorage.getItem('mmit.running')||'{}')}catch(e){}
  j.jobs.forEach(function(x){if(run[x.id]&&!x.running)toast(x.kind+' finished: '+x.title+' ('+x.status+')');});
  var now={};j.jobs.forEach(function(x){if(x.running)now[x.id]=1});try{sessionStorage.setItem('mmit.running',JSON.stringify(now))}catch(e){}
  if(!dr.hidden)render(j)}).catch(function(){})}
function openD(){dr.hidden=false;btn.setAttribute('aria-expanded','true');if(window.mmitTrapFocus)untrap=window.mmitTrapFocus(dr,closeD);var cb=dr.querySelector('[data-close]');if(cb)cb.focus();if(last)render(last);load().then(function(){fetch('/api/activity/seen',{method:'POST',credentials:'same-origin',headers:{'X-CSRF-Token':(window.mmitCsrf&&mmitCsrf())||''}}).then(function(){badge.hidden=!(last&&last.approvals.length);badge.textContent=last?last.approvals.length:0}).catch(function(){})})}
function closeD(){dr.hidden=true;btn.setAttribute('aria-expanded','false');if(untrap){var u=untrap;untrap=null;u()}}
document.addEventListener('DOMContentLoaded',function(){btn=document.getElementById('actbtn');dr=document.getElementById('actdrawer');if(!btn||!dr)return;body=document.getElementById('actbody');badge=document.getElementById('actbadge');
 btn.addEventListener('click',function(e){e.stopPropagation();dr.hidden?openD():closeD()});
 dr.querySelector('[data-close]').addEventListener('click',closeD);
 document.addEventListener('keydown',function(e){if(e.key==='Escape'&&!dr.hidden)closeD()});
 document.addEventListener('click',function(e){if(!dr.hidden&&!dr.contains(e.target)&&e.target!==btn)closeD()});
 load();setInterval(function(){if(!document.hidden&&!(window.mmitAutoRefresh&&window.mmitAutoRefresh.isPaused()))load()},30000)});
})();
