(function(){
var all=document.getElementById('al-all'),sel=document.getElementById('al-sel');
function cbs(){return Array.prototype.slice.call(document.querySelectorAll('.al-cb'))}
function upd(){var n=cbs().filter(function(c){return c.checked}).length;if(sel)sel.textContent=n+' selected'}
if(all)all.addEventListener('change',function(){cbs().forEach(function(c){c.checked=all.checked});upd()});
document.addEventListener('change',function(e){if(e.target.classList&&e.target.classList.contains('al-cb'))upd()});
document.addEventListener('toggle',function(e){var d=e.target;if(d.classList&&d.classList.contains('al-more')&&d.open){document.querySelectorAll('.al-more[open]').forEach(function(o){if(o!==d)o.open=false})}},true);
upd();})();