/* MMIT page actions without inline event handlers (served from /static; no eval, no external code).
   The Content-Security-Policy forbids onclick=/onchange=/... attributes and javascript: links, so templates use data attributes:
     data-confirm="Question?"        form submit or click is cancelled unless the user confirms
     data-autosubmit                 a changed <select>/<input> submits its form
     data-print                      click prints the page
     data-on<event>="actionName"     click | change | submit | input | toggle | error run MMIT_ACTIONS[actionName] (or window[actionName])
     data-args='["$this","x"]'       JSON arguments; "$this" becomes the element, "$event" the event
   An action returning false cancels the default action. */
(function(){
'use strict';
var A=window.MMIT_ACTIONS=window.MMIT_ACTIONS||{};
function byId(i){return document.getElementById(i)}
function all(sel,root){return [].slice.call((root||document).querySelectorAll(sel))}
function setAll(sel,on,root){all(sel,root).forEach(function(c){c.checked=on})}
A.toggleNav=function(){document.body.classList.toggle('navopen')};
A.checkAll=function(ev,sel){setAll(sel,this.checked)};
A.checkAllInForm=function(ev,sel){setAll(sel,this.checked,this.closest('form'))};
A.copyElementText=function(ev,id){navigator.clipboard.writeText(byId(id).innerText)};
A.copyLink=function(){var u=location.href,b=this;if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(u).then(function(){b.textContent='Copied'},function(){var i=b.parentElement&&b.parentElement.querySelector('.lv-copy-fallback');if(i){i.value=u;i.hidden=false;i.select()}})}else{var i=b.parentElement&&b.parentElement.querySelector('.lv-copy-fallback');if(i){i.value=u;i.hidden=false;i.select()}b.textContent='Copied'}};
A.openDetails=function(ev,id){byId(id).open=true};
A.joinChecked=function(ev,sel,target,sep){byId(target).value=all(sel).map(function(x){return x.value}).join(sep)};
A.joinCheckedInForm=function(ev,sel,field,sep){this.form[field].value=all(sel,this.form).map(function(x){return x.value}).join(sep)};
A.gotoValue=function(){if(this.value)location.href=this.value};
A.setAction=function(ev,prefix,field,suffix){this.action=prefix+this[field].value+suffix};
A.noSubmit=function(){return false};
A.hideSelf=function(){this.style.display='none'};
A.expandCard=function(){if(this.open)this.closest('.card').style.gridColumn='1/-1'};
A.filterOptionsTwoAhead=function(){var q=this.value.toLowerCase(),sel=this.nextElementSibling.nextElementSibling;
  for(var i=0;i<sel.options.length;i++){var o=sel.options[i];o.hidden=!o.text.toLowerCase().includes(q)}};
A.promptConfirm=function(ev,msg){var c=prompt(msg);if(!c)return false;this.confirm.value=c};
A.togglePassword=function(ev,id){var p=byId(id);p.type=p.type==='password'?'text':'password'};
A.showIfChecked=function(ev,id){byId(id).style.display=this.checked?'':'none'};
A.printPage=function(){window.print();return false};
A.setGalleryTheme=function(ev,mode){var m=mode==='dark'?'dark':(mode==='light'?'light':'system');document.documentElement.setAttribute('data-theme',m);all('[data-gallery-theme]').forEach(function(b){b.setAttribute('aria-pressed',b.getAttribute('data-gallery-theme')===m?'true':'false')});return false};
A.openDialog=function(ev,id){var d=byId(id);if(d&&typeof d.showModal==='function'){d._opener=this;d.showModal()}return false};
A.closeDialog=function(ev,id){var d=byId(id);if(d&&typeof d.close==='function'){d.close();if(d._opener&&typeof d._opener.focus==='function'){d._opener.focus()}}return false};
A.resetFieldsSubmit=function(ev,pairs){var f=this.form;pairs.forEach(function(p){f[p[0]].value=p[1]});f.submit()};
A.dcimPrefill=function(){var o=this;if(!o.value)return;var m=JSON.parse(o.value),f=byId('placeform');
  f.kind.value=m.kind;if(m.u_size)f.u_size.value=m.u_size;f.power_w.value=m.power_w;f.ports.value=m.ports;
  if(f.face&&m.depth=='half')f.face.value='front';if(!f.label.value&&!f.asset_id.value)f.label.value=m.manufacturer+' '+m.model};
function run(el,name,ev){
  var args=[];try{args=JSON.parse(el.getAttribute('data-args')||'[]')}catch(e){args=[]}
  args=args.map(function(a){return a==='$this'?el:a==='$event'?ev:a});
  var fn=A[name]||window[name];if(typeof fn!=='function')return;
  var needsEvent=A[name]!==undefined;   /* built-ins take (event, ...args); page functions keep their own signature */
  return fn.apply(el,needsEvent?[ev].concat(args):args);
}
['click','change','submit','input'].forEach(function(t){
  document.addEventListener(t,function(ev){
    var el=ev.target&&ev.target.closest?ev.target.closest('[data-on'+t+']'):null;
    if(el){var r=run(el,el.getAttribute('data-on'+t),ev);if(r===false)ev.preventDefault()}
  },false);
});
['toggle','error'].forEach(function(t){   /* these do not bubble: capture on the document */
  document.addEventListener(t,function(ev){
    var el=ev.target&&ev.target.getAttribute&&ev.target.hasAttribute('data-on'+t)?ev.target:null;
    if(el)run(el,el.getAttribute('data-on'+t),ev);
  },true);
});
document.addEventListener('submit',function(ev){
  var f=ev.target;if(f&&f.hasAttribute&&f.hasAttribute('data-confirm')&&!confirm(f.getAttribute('data-confirm')))ev.preventDefault()},true);
document.addEventListener('click',function(ev){
  var el=ev.target&&ev.target.closest?ev.target.closest('[data-confirm]'):null;
  if(el&&el.tagName!=='FORM'&&!confirm(el.getAttribute('data-confirm'))){ev.preventDefault();ev.stopPropagation()}
  var p=ev.target&&ev.target.closest?ev.target.closest('[data-print]'):null;if(p){ev.preventDefault();window.print()}
},true);
document.addEventListener('change',function(ev){
  var el=ev.target&&ev.target.hasAttribute&&ev.target.hasAttribute('data-autosubmit')?ev.target:null;
  if(el&&el.form)el.form.submit()},false);
/* image load failures (mfa QR) */
})();

/* Dynamic layout/color values applied via CSSOM (no inline style="..." attributes, compatible with style-src-attr 'none'). */
(function(){
  function applyDynamicStyles(root){
    var r = root || document;
    r.querySelectorAll('[data-w]').forEach(function(e){ e.style.width = e.getAttribute('data-w'); });
    r.querySelectorAll('[data-h]').forEach(function(e){ e.style.height = e.getAttribute('data-h'); });
    r.querySelectorAll('[data-pl]').forEach(function(e){ e.style.paddingLeft = e.getAttribute('data-pl'); });
    r.querySelectorAll('[data-color]').forEach(function(e){ e.style.color = e.getAttribute('data-color'); });
    r.querySelectorAll('[data-grid-row]').forEach(function(e){ e.style.gridRow = e.getAttribute('data-grid-row'); });
    r.querySelectorAll('[data-grid-rows]').forEach(function(e){ e.style.gridTemplateRows = e.getAttribute('data-grid-rows'); });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', function(){ applyDynamicStyles(document); });
  else applyDynamicStyles(document);
  window.mmitApplyDynamicStyles = applyDynamicStyles;
})();
