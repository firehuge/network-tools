/* MMIT global keyboard shortcuts (offline, no external code). Ignored while typing in inputs, textareas, selects or
   contenteditable, when Ctrl/Alt/Meta is held, or when single-key shortcuts are disabled (WCAG 2.1.4).
   g m = Monitoring, g a = Alerts, g h = Home, j / k = next / previous table row on /monitoring and /alerts (Enter opens it), ? = this help. */
(function(){'use strict';
var DIS_KEY='mmit.shortcuts.disabled';
var pending=null,ptimer=null,help=null,untrap=null;
var GO={m:'/monitoring',a:'/alerts',h:'/'};
function isDisabled(){try{return localStorage.getItem(DIS_KEY)==='1'}catch(e){return false}}
function syncToggles(){var d=isDisabled();document.querySelectorAll('[data-toggle-shortcuts]').forEach(function(b){b.setAttribute('aria-pressed',d?'true':'false');var lblOn=b.getAttribute('data-label-on')||'Single-key shortcuts: On';var lblOff=b.getAttribute('data-label-off')||'Single-key shortcuts: Off';b.textContent=d?lblOff:lblOn})}
function setDisabled(v){var d=!!v;pending=null;if(ptimer){clearTimeout(ptimer);ptimer=null}try{localStorage.setItem(DIS_KEY,d?'1':'0')}catch(e){}syncToggles();try{document.dispatchEvent(new CustomEvent('mmit:shortcuts',{detail:{disabled:d}}))}catch(e){}return d}
function toggleDisabled(){return setDisabled(!isDisabled())}
function typing(e){var t=e.target||{};var n=(t.tagName||'').toUpperCase();return n==='INPUT'||n==='TEXTAREA'||n==='SELECT'||t.isContentEditable}
function rows(){var sel=location.pathname==='/monitoring'?'table.mon tbody tr[data-asset]':location.pathname==='/alerts'?'tbody tr[data-alert]':null;
 return sel?[].slice.call(document.querySelectorAll(sel)).filter(function(r){return r.offsetParent!==null}):[]}
function move(d){var R=rows();if(!R.length)return;var i=R.findIndex(function(r){return r.classList.contains('kb-sel')});
 if(i>=0)R[i].classList.remove('kb-sel');i=i<0?(d>0?0:R.length-1):Math.max(0,Math.min(R.length-1,i+d));R[i].classList.add('kb-sel');R[i].setAttribute('aria-selected','true');
 if(R[i].scrollIntoView)R[i].scrollIntoView({block:'nearest'})}
function openSel(){var r=document.querySelector('tr.kb-sel');if(!r)return false;var a=r.querySelector('td a[href]');if(a){location.href=a.getAttribute('href');return true}return false}
function closeHelp(){if(untrap){var u=untrap;untrap=null;u()}if(help){help.remove();help=null}}
function showHelp(){if(help){closeHelp();return}help=document.createElement('div');help.className='kb-bg';help.setAttribute('role','dialog');help.setAttribute('aria-modal','true');help.setAttribute('aria-labelledby','kb-help-title');help.id='kb-help';
 var L=[['g then a','Go to Alerts'],['g then h','Go to Home'],['g then m','Go to Monitoring'],['j / k','Next / previous row (Monitoring, Alerts)'],['Enter','Open the selected row'],['Ctrl K or /','Jump to a page'],['?','Show or hide this help'],['Esc','Close']];
 var dis=isDisabled();
 help.innerHTML='<div class="kb-help"><h2 id="kb-help-title">Keyboard shortcuts</h2><table class="keep" aria-label="Keyboard shortcuts"><thead><tr><th scope="col">Key</th><th scope="col">Action</th></tr></thead><tbody>'+L.map(function(x){return '<tr><td><kbd>'+x[0]+'</kbd></td><td>'+x[1]+'</td></tr>'}).join('')+'</tbody></table><p class="muted small">Single-key shortcuts are off while typing in a field, or can be disabled below (Ctrl+K still works).</p><div class="kb-actions"><button type="button" class="btn sm sec" data-toggle-shortcuts aria-pressed="'+(dis?'true':'false')+'">'+(dis?'Single-key shortcuts: Off':'Single-key shortcuts: On')+'</button><button type="button" class="btn sm sec" data-kb-close>Close</button></div></div>';
 document.body.appendChild(help);if(window.mmitTrapFocus)untrap=window.mmitTrapFocus(help,closeHelp);help.addEventListener('mousedown',function(e){if(e.target===help||e.target.closest('[data-kb-close]'))closeHelp()});var b=help.querySelector('[data-kb-close]');if(b)b.focus()}
document.addEventListener('click',function(e){var b=e.target.closest('[data-toggle-shortcuts]');if(b){e.preventDefault();toggleDisabled()}});
document.addEventListener('DOMContentLoaded',syncToggles);
document.addEventListener('keydown',function(e){
 if(e.key==='Escape'&&help){e.preventDefault();closeHelp();return}
 if(e.ctrlKey||e.metaKey||e.altKey||typing(e)||e.defaultPrevented)return;
 if(isDisabled())return;
 if(document.querySelector('.pal-bg'))return;
 var k=e.key;
 if(pending==='g'){pending=null;clearTimeout(ptimer);var to=GO[k];if(to){e.preventDefault();location.href=to}return}
 if(k==='g'){pending='g';ptimer=setTimeout(function(){pending=null},1200);return}
 if(k==='?'){e.preventDefault();showHelp();return}
 if(k==='j'){e.preventDefault();move(1);return}
 if(k==='k'){e.preventDefault();move(-1);return}
 if(k==='Enter'&&document.querySelector('tr.kb-sel')&&document.activeElement===document.body){if(openSel())e.preventDefault()}
});
window.mmitShortcuts={help:showHelp,close:closeHelp,isDisabled:isDisabled,setDisabled:setDisabled,toggle:toggleDisabled};
})();
