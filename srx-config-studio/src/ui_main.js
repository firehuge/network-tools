/* ---------- start screen ---------- */
function viewStart() {
  let h = '<h2>SRX Config Studio</h2>';
  if (MSG) h += '<div class="banner ' + MSG.kind + '">' + esc(MSG.text) + '</div>';
  h += '<div id="drop"><p><b>Drop a Juniper SRX configuration here</b></p><p><button class="primary" id="btnPick">Choose file…</button> <button id="btnSample">Load sample</button></p><p class="small muted">Accepts <code>show configuration | display set</code> output or a curly-brace configuration (juniper.conf, backups, .gz).</p></div>';
  h += '<div class="card" style="margin-top:12px"><h3 style="margin-top:0">Or paste the configuration</h3><textarea id="pasteArea" rows="8" placeholder="Paste show configuration output here"></textarea><div class="toolbar" style="margin-top:6px"><button id="btnPaste">Load pasted text</button></div></div>';
  h += '<div class="card"><p class="small">Everything stays in this browser. Nothing is uploaded or saved. Password hashes, keys, SNMP communities and other recognized secrets are hidden on screen by default; $9$ values are obfuscated rather than strongly encrypted and can be reversed.</p></div>';
  h += '<div class="card"><p class="small"><b>Public Beta.</b> Tested with sample configs, not yet loaded on a real SRX. The Excel export was checked with openpyxl and LibreOffice, not Microsoft Excel. VPN and DHCP are view-only pages; change those settings with the raw-text editor.</p><p class="small muted">Independent tool, not affiliated with or endorsed by Juniper Networks. <a href="https://github.com/firehuge/network-tools/tree/main/srx-config-studio" target="_blank" rel="noopener noreferrer">Get the latest version</a></p></div>';
  return h;
}

function renderNav() {
  const nav = $('#nav');
  if (!S.tree) { nav.innerHTML = '<div class="grp">Start</div><a class="active">Load a configuration</a>'; return; }
  let h = '';
  for (const [grp, items] of NAV) {
    if (grp) h += '<div class="grp">' + esc(grp) + '</div>';
    for (const [id, label] of items) {
      let cnt = '';
      if (id === 'changes' && DIFF.commands.length) cnt = '<span class="cnt">' + DIFF.commands.length + '</span>';
      if (id === 'validate') { const v = validate(); const e = v.filter(i => i.level === 'error').length; if (e) cnt = '<span class="cnt" style="color:var(--err)">' + e + '</span>'; }
      h += '<a data-view="' + id + '" class="' + (S.view === id ? 'active' : '') + '">' + esc(label) + cnt + '</a>';
    }
  }
  nav.innerHTML = h;
}
function render() {
  renderNav();
  const m = $('#main');
  $('#btnUndo').disabled = !S.undo.length;
  $('#btnRedo').disabled = !S.redo.length;
  $('#btnReveal').textContent = S.reveal ? 'Hide secrets' : 'Reveal secrets';
  if (!S.tree) { m.innerHTML = viewStart(); $('#fileinfo').textContent = ''; bindStart(); return; }
  $('#fileinfo').textContent = S.fileName + (isDirty() ? ' · unsaved changes' : '');
  let h = MSG ? '<div class="banner ' + MSG.kind + '">' + esc(MSG.text) + '</div>' : '';
  MSG = null;
  const V = {
    dashboard: viewDashboard, secpol: viewSecPol, nat: viewNat, addresses: viewAddresses, addrsets: viewAddrSets,
    apps: () => viewApps(false), appsets: () => viewApps(true), schedulers: viewSchedulers, interfaces: viewInterfaces,
    zones: viewZones, routes: viewRoutes, routing: viewRouting, dhcp: viewDhcp, vpn: viewVpn, device: viewDevice,
    users: viewUsers, screens: viewScreens, groups: viewGroups, other: viewOther, raw: viewRaw, changes: viewChanges,
    validate: viewValidate, export: viewExport, search: viewSearch,
  };
  try { h += (V[S.view] || viewDashboard)(); } catch (e) { h += '<div class="banner err">This view could not be drawn: ' + esc(e.message) + '</div>'; console.error(e); }
  m.innerHTML = h;
  maskRendered(m);
  maskRendered($('#nav'));
}

function bindStart() {
  const drop = $('#drop');
  $('#btnPick').onclick = () => $('#file').click();
  $('#btnSample').onclick = () => loadText(SAMPLE_CONFIG, 'sample-srx300.conf (built-in sample)');
  $('#btnPaste').onclick = () => loadText($('#pasteArea').value, 'pasted text');
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add('over'); };
  drop.ondragleave = () => drop.classList.remove('over');
  drop.ondrop = async (e) => { e.preventDefault(); drop.classList.remove('over'); const f = e.dataTransfer.files[0]; if (f) { try { loadText(await readFileSmart(f), f.name); } catch (err) { showMessage(err.message, 'err'); } } };
}

async function handleFile(f) { try { loadText(await readFileSmart(f), f.name); } catch (err) { showMessage(err.message, 'err'); } }

/* ---------- global events ---------- */
$('#btnOpen').onclick = () => $('#file').click();
$('#file').onchange = (e) => { const f = e.target.files[0]; if (f) handleFile(f); e.target.value = ''; };
$('#btnUndo').onclick = undo;
$('#btnRedo').onclick = redo;
$('#btnReveal').onclick = () => {
  if (!S.reveal && !S.revealWarned) { S.revealWarned = true; alert('Secrets will be shown on screen. Junos $9$ values are obfuscated, not strongly encrypted, and can be reversed. Exports keep the real values unless you choose the redacted copy.'); }
  S.reveal = !S.reveal; render();
};
$('#btnTheme').onclick = () => { const d = document.documentElement.getAttribute('data-theme') === 'dark'; document.documentElement.setAttribute('data-theme', d ? 'light' : 'dark'); $('#btnTheme').textContent = d ? 'Dark mode' : 'Light mode'; };
document.addEventListener('dragover', (e) => e.preventDefault());
document.addEventListener('drop', (e) => { e.preventDefault(); if (S.tree && e.dataTransfer.files[0]) { if (!isDirty() || confirm('Discard unsaved changes and load this file?')) handleFile(e.dataTransfer.files[0]); } });
window.addEventListener('beforeunload', (e) => { if (S.tree && isDirty()) { e.preventDefault(); e.returnValue = ''; } });
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && !e.shiftKey && e.key.toLowerCase() === 'z' && S.tree && !$('#dlg').open) { e.preventDefault(); undo(); }
  if ((e.ctrlKey || e.metaKey) && (e.key.toLowerCase() === 'y' || (e.shiftKey && e.key.toLowerCase() === 'z')) && S.tree && !$('#dlg').open) { e.preventDefault(); redo(); }
});

document.addEventListener('click', (e) => {
  const v = e.target.closest('[data-view]');
  if (v) { e.preventDefault(); S.view = v.getAttribute('data-view'); render(); return; }
  const so = e.target.closest('[data-sort]');
  if (so) { const id = so.getAttribute('data-sort'), col = +so.getAttribute('data-col'); const cur = S.sort[id]; S.sort[id] = cur && cur.col === col ? (cur.dir > 0 ? { col, dir: -1 } : null) : { col, dir: 1 }; if (!S.sort[id]) delete S.sort[id]; render(); return; }
  const pg = e.target.closest('[data-page]');
  if (pg) { S.pages = S.pages || {}; const id = pg.getAttribute('data-page'); S.pages[id] = Math.max(0, (S.pages[id] || 0) + (+pg.getAttribute('data-d'))); render(); return; }
  const b = e.target.closest('[data-act]');
  if (!b) return;
  const act = b.getAttribute('data-act'), id = b.hasAttribute('data-id') ? +b.getAttribute('data-id') : null;
  const A = {
    'edit-hostname': editHostname,
    'pol-edit': () => editPolicy(id), 'pol-clone': () => clonePolicy(id), 'pol-up': () => movePolicy(id, -1), 'pol-down': () => movePolicy(id, 1),
    'pol-toggle': () => toggleNode(id, 'enable/disable rule'), 'pol-del': () => { if (confirm('Delete this rule?')) deleteNode(id, 'delete rule'); }, 'pol-add': addPolicy,
    'nat-up': () => movePolicy(id, -1), 'nat-down': () => movePolicy(id, 1), 'nat-toggle': () => toggleNode(id, 'enable/disable NAT rule'), 'nat-del': () => { if (confirm('Delete this NAT rule?')) deleteNode(id, 'delete NAT rule'); },
    'addr-add': () => addressDialog(null), 'addr-edit': () => addressDialog(id), 'addr-rename': () => renameObject(id, S.view === 'addrsets' ? 'address set' : 'address'), 'addr-del': () => deleteObject(id, 'address'),
    'set-add': () => setDialog(null), 'set-edit': () => setDialog(id),
    'app-add': () => appDialog(null, b.getAttribute('data-set') === '1'), 'app-edit': () => appDialog(id), 'app-rename': () => renameObject(id, 'application'), 'app-del': () => deleteObject(id, 'application'),
    'route-add': () => routeDialog(null), 'route-edit': () => routeDialog(id), 'route-del': () => { if (confirm('Delete this route?')) deleteNode(id, 'delete route'); },
    'if-desc': () => editIfDesc(id), 'if-ip': () => editIfIp(id), 'if-addip': () => addIfIp(id),
    'zone-hit': () => editZoneHit(id), 'zone-if': () => editZoneIf(id),
    'edit-dns': () => editListSetting('DNS servers', ['system'], 'name-server', 'DNS server'),
    'edit-ntp': () => editListSetting('NTP servers', ['system', 'ntp'], 'server', 'NTP server'),
    'edit-syslog': () => editListSetting('Syslog hosts', ['system', 'syslog'], 'host', 'syslog host'),
    'raw-edit': () => rawEdit(id), 'raw-edit-root': () => rawEdit(null),
    'csv-rules': exportCsvRules, 'xlsx': exportXlsx,
    'exp-changes': () => confirmIssues(() => { const sc = E.selfCheck(S.orig, S.tree, DIFF.commands); if (!sc.ok) { alert('Change export blocked: ' + sc.reason); return; } download(baseName() + '-changes.set', '# SRX Config Studio v' + VERSION + ' change commands\n# Load with: configure exclusive; load set terminal; paste; Ctrl+D; show | compare; commit check; commit confirmed 5; commit\n' + DIFF.commands.join('\n') + '\n'); }),
    'copy-changes': () => { const ta = document.createElement('textarea'); ta.value = DIFF.commands.join('\n'); document.body.appendChild(ta); ta.select(); try { document.execCommand('copy'); } catch (err) {} ta.remove(); },
    'exp-full-set': () => confirmIssues(() => download(baseName() + '-full.set', E.serSet(S.tree))),
    'exp-full-curly': () => confirmIssues(() => download(baseName() + '-full.conf', E.serCurly(S.tree))),
    'exp-redacted': () => download(baseName() + '-REDACTED-not-loadable.conf', '# REDACTED COPY FOR SHARING - NOT LOADABLE\n' + E.serCurly(redactTree(S.tree))),
    'plat': () => {
      const txt = $('#platPaste').value;
      const p = {};
      let m = /^Model:\s*(\S+)/mi.exec(txt); if (m) p.model = m[1].toUpperCase();
      m = /Chassis\s+(\S+)\s+(\S+)/i.exec(txt); if (m) { p.serial = m[1]; if (!p.model) p.model = m[2].toUpperCase(); }
      m = /^Junos:\s*(.+)$/mi.exec(txt); if (m) p.junos = m[1].trim();
      S.platform = p; render();
    },
  };
  if (A[act]) A[act]();
});

document.addEventListener('input', (e) => {
  const f = e.target.closest('[data-filter]');
  if (f) { const id = f.getAttribute('data-filter'); S.filters[id] = f.value; const pos = f.selectionStart; render(); const nf = $('[data-filter="' + id + '"]'); if (nf) { nf.focus(); nf.setSelectionRange(pos, pos); } return; }
  if (e.target.id === 'rawSearch') { S.rawSearch = e.target.value; const pos = e.target.selectionStart; render(); const n = $('#rawSearch'); n.focus(); n.setSelectionRange(pos, pos); }
  if (e.target.id === 'globalSearch') { S.search = e.target.value; const pos = e.target.selectionStart; render(); const n = $('#globalSearch'); n.focus(); n.setSelectionRange(pos, pos); }
});
document.addEventListener('change', (e) => { if (e.target.id === 'rawFmt') { S.rawFmt = e.target.value; render(); } });

/* tooltips for object resolution */
const tip = $('#tip');
document.addEventListener('mouseover', (e) => { const o = e.target.closest('[data-tip]'); if (!o) return; tip.textContent = maskText(o.getAttribute('data-tip')); tip.style.display = 'block'; const r = o.getBoundingClientRect(); tip.style.left = Math.min(r.left, window.innerWidth - 500) + 'px'; tip.style.top = (r.bottom + 4) + 'px'; });
document.addEventListener('mouseout', (e) => { if (e.target.closest('[data-tip]')) tip.style.display = 'none'; });

window.SRXStudio = { S, loadText, DIFF: () => DIFF, buildRulesWorkbook, validate, E };
render();
