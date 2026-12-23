/* MMIT shell script (served from /static, offline). Command palette (Ctrl-K / Cmd-K), pinned + recent pages,
   table density toggle, per-column filters (table[data-colfilter]) and export menus. No external code. */
(function(){
'use strict';
var LS={get:function(k,d){try{return JSON.parse(localStorage.getItem('mmit.'+k))||d}catch(e){return d}},set:function(k,v){try{localStorage.setItem('mmit.'+k,JSON.stringify(v))}catch(e){}}};
function items(){var el=document.getElementById('palette-data');if(!el)return[];try{return JSON.parse(el.textContent)}catch(e){return[]}}
function esc(s){return String(s).replace(/[&<>"]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}
function score(it,q){var l=it.l.toLowerCase(),s=(it.s+' '+it.g).toLowerCase(),all=l+' '+s;if(!q)return 1;
 if(l.indexOf(q)===0)return 100-l.length/100;var i=l.indexOf(q);if(i>0)return 80-i;if(s.indexOf(q)>=0)return 40;
 // B-70: labels and hubs are shorter, so match when every query word appears somewhere in label + section + hub
 if(q.split(/\s+/).every(function(w){return w&&all.indexOf(w)>=0;}))return 35;
 var j=0;for(var k=0;k<l.length&&j<q.length;k++)if(l[k]===q[j])j++;return j===q.length?20:0}
var all=[],byH={},open=false,bg,inp,ul,sel=0,rows=[],untrap=null;
window.mmitTrapFocus=function(dialog,onClose){var prev=document.activeElement;var SEL='a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])';function focusables(){return [].slice.call(dialog.querySelectorAll(SEL)).filter(function(el){return el.offsetParent!==null&&!el.hidden})}function onKey(e){if(e.key==='Escape'){e.preventDefault();if(onClose)onClose();return}if(e.key!=='Tab')return;var f=focusables();if(!f.length){e.preventDefault();return}var first=f[0],last=f[f.length-1];if(e.shiftKey){if(document.activeElement===first||!dialog.contains(document.activeElement)){e.preventDefault();last.focus()}}else{if(document.activeElement===last||!dialog.contains(document.activeElement)){e.preventDefault();first.focus()}}}dialog.addEventListener('keydown',onKey);if(!dialog.contains(document.activeElement)){var f0=focusables();if(f0.length){try{f0[0].focus()}catch(e){}}else{if(!dialog.hasAttribute('tabindex'))dialog.setAttribute('tabindex','-1');try{dialog.focus()}catch(e){}}}return function(){dialog.removeEventListener('keydown',onKey);if(prev&&typeof prev.focus==='function'&&document.contains(prev)){try{prev.focus()}catch(e){}}}};
function recordVisit(){var p=location.pathname,it=byH[p];if(!it)return;var r=LS.get('recent',[]).filter(function(h){return h!==p});r.unshift(p);LS.set('recent',r.slice(0,6))}
window.mmitPins=window.mmitPins||[];
function pins(){return window.mmitPins.filter(function(h){return byH[h]})}
function syncStar(){var b=document.getElementById('pinpage');if(!b)return;var on=window.mmitPins.indexOf(location.pathname)>=0;b.textContent=on?'★':'☆';b.setAttribute('aria-pressed',on?'true':'false');b.title=on?'Unpin this page':'Pin this page to the sidebar'}
/* pinned favorites persist per user on the server (SQLite ui_prefs) via a CSRF-protected API */
window.mmitTogglePin=function(h){var on=window.mmitPins.indexOf(h)<0;window.mmitPins=on?window.mmitPins.concat([h]):window.mmitPins.filter(function(x){return x!==h});renderPinned();syncStar();
 return fetch('/api/ui/pins',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-CSRF-Token':(window.mmitCsrf&&mmitCsrf())||''},body:JSON.stringify({href:h,pinned:on})}).then(function(r){return r.json()}).then(function(j){if(j&&j.pins){window.mmitPins=j.pins.map(function(p){return p.h});renderPinned();syncStar()}}).catch(function(){})};
var live={q:'',res:[]},liveT=0;
function liveFetch(qq){clearTimeout(liveT);if(qq.length<2){live={q:qq,res:[]};return}liveT=setTimeout(function(){fetch('/api/search/quick?q='+encodeURIComponent(qq),{headers:{'Accept':'application/json'}}).then(function(r){return r.ok?r.json():{results:[]}}).then(function(j){if(!open||inp.value.trim()!==qq)return;live={q:qq,res:(j.results||[]).map(function(x){return{h:x.href,l:x.title,s:x.type,g:x.sub,rec:true}})};build()}).catch(function(){})},180)}
function renderPinned(){var box=document.getElementById('pinned');if(!box)return;var P=pins();box.hidden=!P.length;
 box.innerHTML=P.length?'<span class="subh">Pinned</span>'+P.map(function(h){var it=byH[h];return '<a href="'+esc(h)+'"'+(h===location.pathname?' class="on"':'')+'>'+esc(it.l)+'</a>'}).join(''):''}
function build(){var q=inp.value.trim().toLowerCase(),out=[],P=pins();
 if(!q){if(P.length)out.push({hd:'Pinned'});P.forEach(function(h){out.push(byH[h])});
  var R=LS.get('recent',[]).filter(function(h){return byH[h]&&P.indexOf(h)<0});if(R.length)out.push({hd:'Recent'});R.forEach(function(h){out.push(byH[h])});
  out.push({hd:'All pages'});all.forEach(function(it){out.push(it)})}
 else{all.map(function(it){return[score(it,q),it]}).filter(function(x){return x[0]>0}).sort(function(a,b){return b[0]-a[0]}).slice(0,40).forEach(function(x){out.push(x[1])});
  var lr=live.q===inp.value.trim()?live.res:[];out.push({hd:lr.length?'Records ('+lr.length+')':'Records'});lr.forEach(function(x){out.push(x)});out.push({h:'/search?q='+encodeURIComponent(inp.value.trim()),l:'Search devices, tickets, changes and KB for "'+inp.value.trim()+'"',s:'Global search',g:'',search:true})}
 rows=out;var n=0;sel=Math.min(sel,Math.max(0,out.filter(function(x){return!x.hd}).length-1));
 ul.innerHTML=out.map(function(it){if(it.hd)return '<li class="hd" role="presentation">'+esc(it.hd)+'</li>';var i=n++;var pinned=P.indexOf(it.h)>=0;
  return '<li role="option" data-i="'+i+'" data-h="'+esc(it.h)+'"'+(it.rec?' data-rec="1"':'')+(i===sel?' class="sel" aria-selected="true"':' aria-selected="false"')+'><span>'+esc(it.l)+'</span><span class="s">'+esc(it.g?it.s+' › '+it.g:it.s)+'</span>'+(it.search||it.rec?'':'<span class="pin'+(pinned?' on':'')+'" role="presentation" title="'+(pinned?'Unpin':'Pin to sidebar')+'">'+(pinned?'★':'☆')+'</span>')+'</li>'}).join('');
 var s=ul.querySelector('li.sel');if(s&&s.scrollIntoView)s.scrollIntoView({block:'nearest'})}
function go(h){if(h){close();location.href=h}}
function show(){if(open)return;open=true;bg=document.createElement('div');bg.className='pal-bg';bg.setAttribute('role','dialog');bg.setAttribute('aria-modal','true');bg.setAttribute('aria-labelledby','pal-title');
 bg.innerHTML='<div class="pal"><h2 id="pal-title" class="sr-only">Jump to a page</h2><input type="search" placeholder="Jump to a page, or type to search records…" aria-label="Jump to a page" autocomplete="off"><ul role="listbox" tabindex="0" aria-label="Pages and actions"></ul><div class="ft"><span>↑↓ move</span><span>Enter open</span><span>☆ pin</span><span>Esc close</span></div></div>';
 document.body.appendChild(bg);inp=bg.querySelector('input');ul=bg.querySelector('ul');sel=0;build();untrap=window.mmitTrapFocus(bg,close);inp.focus();
 inp.addEventListener('input',function(){sel=0;build();liveFetch(inp.value.trim())});
 bg.addEventListener('mousedown',function(e){if(e.target===bg)close()});
 ul.addEventListener('click',function(e){var li=e.target.closest('li[data-h]');if(!li)return;var h=li.getAttribute('data-h');
  if(e.target.closest('.pin')){window.mmitTogglePin(h).then(function(){if(open){build();inp.focus()}});build();inp.focus();return}go(h)});
 inp.addEventListener('keydown',function(e){var cnt=ul.querySelectorAll('li[data-h]').length;
  if(e.key==='ArrowDown'){e.preventDefault();sel=(sel+1)%Math.max(cnt,1);build()}else if(e.key==='ArrowUp'){e.preventDefault();sel=(sel-1+cnt)%Math.max(cnt,1);build()}
  else if(e.key==='Enter'){e.preventDefault();var li=ul.querySelector('li.sel');if(li)go(li.getAttribute('data-h'))}else if(e.key==='Escape'){e.preventDefault();close()}})}
function close(){if(!open)return;open=false;if(untrap){var u=untrap;untrap=null;u()}if(bg)bg.remove();bg=null}
window.mmitPalette={open:show,close:close,items:function(){return all.slice()}};
document.addEventListener('keydown',function(e){if((e.ctrlKey||e.metaKey)&&!e.altKey&&(e.key==='k'||e.key==='K')){if(!all.length)return;e.preventDefault();open?close():show();return}
 if(e.key==='/'&&!open&&all.length&&!(window.mmitShortcuts&&window.mmitShortcuts.isDisabled&&window.mmitShortcuts.isDisabled())&&!/INPUT|TEXTAREA|SELECT/.test((document.activeElement||{}).tagName||'')&&!(document.activeElement||{}).isContentEditable){e.preventDefault();show()}});
document.addEventListener('click',function(e){var b=e.target.closest('[data-palette-open]');if(b){e.preventDefault();show()}
 document.querySelectorAll('details.rel[open],details.xmenu[open]').forEach(function(d){if(!d.contains(e.target))d.removeAttribute('open')})});
/* density: Comfortable / Compact, saved per browser */
function density(){var d=LS.get('density','comfortable');document.body.classList.toggle('compact',d==='compact');
 document.querySelectorAll('.density button').forEach(function(b){b.classList.toggle('on',b.dataset.d===d)})}
document.addEventListener('click',function(e){var b=e.target.closest('.density button');if(b){LS.set('density',b.dataset.d);density()}});
/* Universal client-side table tools: per-column filter (contains; =exact; !=not), click-to-sort, and formula-safe CSV export */
function csvCell(v){var s=(v==null?'':String(v)).replace(/\s+/g,' ').trim();if(/^[=+\-@\t\r]/.test(s))s="'"+s;return /[",\n\r]/.test(s)?'"'+s.replace(/"/g,'""')+'"':s}
function parseSortVal(s){var t=(s||'').replace(/\s+/g,' ').trim();if(!t||t==='—'||t==='-')return[2,''];
 var num=t.replace(/^[\$€£]/,'').replace(/,/g,'').replace(/%$/,'');if(/^-?\d+(\.\d+)?$/.test(num))return[0,parseFloat(num)];
 var iso=t.match(/^(\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?)/);if(iso)return[1,iso[1]];
 return[1,t.toLowerCase()]}
function exportTableCsv(t,head,body){var cells=[].slice.call(head.cells),cols=[];
 cells.forEach(function(c,i){var lab=(c.textContent||'').replace(/[▲▼↑↓⇅]/g,'').trim();if(lab&&!/^(actions?|select)$/i.test(lab)&&!c.hasAttribute('data-noexport'))cols.push([i,lab])});
 if(!cols.length)return;
 var lines=[cols.map(function(x){return csvCell(x[1])}).join(',')];
 body.forEach(function(r){if(r.classList.contains('lt-hide'))return;lines.push(cols.map(function(x){return csvCell(r.cells[x[0]]?r.cells[x[0]].innerText:'')}).join(','))});
 var blob=new Blob(['\ufeff'+lines.join('\r\n')+'\r\n'],{type:'text/csv;charset=utf-8'});
 var slug=(location.pathname.replace(/[^a-z0-9]+/gi,'-').replace(/^-|-$/g,'')||'mmit-table');
 var a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=slug+'-'+new Date().toISOString().slice(0,10)+'.csv';
 document.body.appendChild(a);a.click();setTimeout(function(){URL.revokeObjectURL(a.href);a.remove()},500)}
window.mmitExportTableCsv=exportTableCsv;
function colfilter(t,auto){if(t.dataset.tblEnhanced)return;if(t.hasAttribute('data-no-tabletools')||t.closest('.lv'))return;
 var head=t.tHead?t.tHead.rows[0]:t.rows[0];if(!head||!head.querySelector('th')||t.querySelector('tr.cf'))return;
 var cells=[].slice.call(head.cells);if(cells.length<2)return;
 var body=[].slice.call(t.rows).filter(function(r){return r!==head&&r.cells.length===cells.length&&!r.querySelector('th')});
 if(auto&&body.length<2)return;
 t.dataset.tblEnhanced='1';
 var tr=document.createElement('tr');tr.className='cf noprint'+(auto&&!t.hasAttribute('data-colfilter')?' lt-hide':'');
 cells.forEach(function(c,i){var th=document.createElement('th');var lab=(c.textContent||'').replace(/[▲▼↑↓⇅]/g,'').trim();
  if(lab&&!/^(actions?|select)$/i.test(lab)&&!c.hasAttribute('data-nofilter')){
   var inp=document.createElement('input');inp.type='search';inp.placeholder='filter';inp.setAttribute('aria-label','Filter '+lab);inp.dataset.col=i;th.appendChild(inp);
   if(!c.querySelector('a,input,select,button')&&!c.hasAttribute('data-nosort')){c.classList.add('mmit-sort');c.tabIndex=0;c.setAttribute('aria-sort','none');
    var doSort=function(){var dir=c.getAttribute('aria-sort')==='ascending'?'descending':'ascending';
     cells.forEach(function(x){if(x.classList.contains('mmit-sort'))x.setAttribute('aria-sort','none')});c.setAttribute('aria-sort',dir);
     var parent=body[0]?body[0].parentNode:t;
     body.sort(function(a,b){var va=parseSortVal(a.cells[i]?a.cells[i].innerText:''),vb=parseSortVal(b.cells[i]?b.cells[i].innerText:'');
      var cmp=va[0]!==vb[0]?va[0]-vb[0]:(va[0]===0?va[1]-vb[1]:String(va[1]).localeCompare(String(vb[1]),undefined,{numeric:true}));
      return dir==='ascending'?cmp:-cmp});
     body.forEach(function(r){parent.appendChild(r)})};
    c.addEventListener('click',doSort);c.addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();doSort()}})}}
  tr.appendChild(th)});
 head.parentNode.insertBefore(tr,head.nextSibling);
 var bar=document.createElement('div');bar.className='tbl-tools noprint';
 var cnt=document.querySelector(t.dataset.colfilter||'#none');
 var badge=document.createElement('span');badge.className='muted small tbl-cnt';
 var fbtn=document.createElement('button');fbtn.type='button';fbtn.className='btn sec sm';fbtn.textContent=tr.classList.contains('lt-hide')?'Filter columns':'Hide filters';
 var cbtn=document.createElement('button');cbtn.type='button';cbtn.className='btn sec sm lt-hide';cbtn.textContent='Clear';
 var ebtn=document.createElement('button');ebtn.type='button';ebtn.className='btn sec sm';ebtn.textContent='Export CSV';
 bar.appendChild(badge);bar.appendChild(fbtn);bar.appendChild(cbtn);bar.appendChild(ebtn);
 t.parentNode.insertBefore(bar,t);
 function apply(){var f=[].slice.call(tr.querySelectorAll('input')).filter(function(i){return i.value.trim()}).map(function(i){return[+i.dataset.col,i.value.trim().toLowerCase()]});var k=0;
  body.forEach(function(r){var m=f.every(function(x){var v=(r.cells[x[0]].innerText||'').trim().toLowerCase(),q=x[1];if(q.indexOf('!=')===0)return v!==q.slice(2);if(q[0]==='=')return v===q.slice(1);return v.indexOf(q)>=0});
   r.classList.toggle('lt-hide',!m);k+=m});
  var txt=(f.length?k+' of ':'')+body.length+' rows';
  badge.textContent=txt;cbtn.classList.toggle('lt-hide',!f.length);
  if(cnt)cnt.textContent=txt+(f.length?' (Filtering this page only)':'')}
 fbtn.addEventListener('click',function(){var hide=tr.classList.toggle('lt-hide');fbtn.textContent=hide?'Filter columns':'Hide filters';if(!hide){var first=tr.querySelector('input');if(first)first.focus()}});
 cbtn.addEventListener('click',function(){tr.querySelectorAll('input').forEach(function(i){i.value=''});apply()});
 ebtn.addEventListener('click',function(){exportTableCsv(t,head,body)});
 tr.addEventListener('input',apply);apply()}
document.addEventListener('DOMContentLoaded',function(){try{window.mmitPins=JSON.parse((document.getElementById('pins-data')||{}).textContent||'[]')}catch(e){window.mmitPins=[]}all=items();all.forEach(function(it){byH[it.h]=it});recordVisit();renderPinned();syncStar();var pb=document.getElementById('pinpage');if(pb)pb.addEventListener('click',function(){if(byH[location.pathname])window.mmitTogglePin(location.pathname)});density();
 document.querySelectorAll('table[data-colfilter]').forEach(function(t){colfilter(t,false)});
 document.querySelectorAll('table').forEach(function(t){colfilter(t,true)});
 var k=document.querySelectorAll('[data-palette-open] kbd,.gsearch .kbd');if(/Mac|iPhone|iPad/.test(navigator.platform||''))k.forEach(function(x){x.textContent='⌘ K'})});

/* WCAG 2.2.2: global auto-refresh pause/resume controller (respects prefers-reduced-motion) */
(function(){
 var AR_KEY='mmit.autorefresh.paused';
 function reducedMotion(){try{return !!(window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches)}catch(e){return false}}
 function isPaused(){try{var v=localStorage.getItem(AR_KEY);if(v==='1')return true;if(v==='0')return false}catch(e){}return reducedMotion()}
 function syncAutoRefresh(){var p=isPaused();document.querySelectorAll('[data-toggle-autorefresh]').forEach(function(b){b.setAttribute('aria-pressed',p?'true':'false');var lblOn=b.getAttribute('data-label-on')||'Auto-refresh: On';var lblP=b.getAttribute('data-label-paused')||'Auto-refresh: Paused';b.textContent=p?lblP:lblOn})}
 function setPaused(v){var p=!!v;try{localStorage.setItem(AR_KEY,p?'1':'0')}catch(e){}syncAutoRefresh();try{document.dispatchEvent(new CustomEvent('mmit:autorefresh',{detail:{paused:p}}))}catch(e){}return p}
 window.mmitAutoRefresh={isPaused:isPaused,setPaused:setPaused,toggle:function(){return setPaused(!isPaused())},sync:syncAutoRefresh};
 document.addEventListener('click',function(e){var b=e.target.closest('[data-toggle-autorefresh]');if(b){e.preventDefault();window.mmitAutoRefresh.toggle()}});
 document.addEventListener('DOMContentLoaded',syncAutoRefresh);
})();
/* WCAG 1.3.1: preserve ARIA table semantics on responsive stacked tables (.stack) */
window.mmitApplyStackRoles=function(t){if(!t)return;t.setAttribute('role','table');[].forEach.call(t.querySelectorAll('thead,tbody,tfoot'),function(g){g.setAttribute('role','rowgroup')});[].forEach.call(t.rows,function(r){r.setAttribute('role','row');[].forEach.call(r.cells,function(c){c.setAttribute('role',c.tagName==='TH'?'columnheader':'cell')})})};
})();
