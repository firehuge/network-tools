/* ---------- dialogs ---------- */
function openDialog(html, after) { const d = $('#dlg'); d.innerHTML = html; if (!d.open) d.showModal(); if (after) after(); }
function closeDialog() { const d = $('#dlg'); if (d.open) d.close(); }
function dialogButtons(okLabel) { return '<div class="toolbar" style="margin-top:10px;justify-content:flex-end"><button id="dlgCancel">Cancel</button> <button class="primary" id="dlgOk">' + esc(okLabel || 'Apply') + '</button></div><div id="dlgErr" class="unres small"></div>'; }
function splitList(s) { return String(s || '').split(/[\s,]+/).map(x => x.trim()).filter(Boolean); }

/* ---------- policy editing ---------- */
function policyContext(id) {
  const rows = M.policyRows(S.tree);
  return rows.find(p => p.node.id === id);
}
function zonePairList() {
  const pols = M.path(S.tree, ['security', 'policies']);
  return pols ? M.zonePairs(pols) : [];
}
function policyForm(p, isNew) {
  const pairs = zonePairList();
  const zones = M.childrenNamed(M.path(S.tree, ['security', 'zones']), 'security-zone').map(z => M.nm(z));
  const pairOpts = pairs.map((zp, i) => '<option value="' + i + '">' + esc(zp.global ? 'global' : zp.from + ' → ' + zp.to) + '</option>').join('');
  const v = (x) => esc(x == null ? '' : x);
  return '<h3>' + (isNew ? 'Add security rule' : 'Edit security rule') + '</h3><div class="formgrid">' +
    (isNew ? '<label>Zone pair</label><div><select id="fPair">' + pairOpts + '</select> <span class="small muted">or new pair:</span> <input type="text" id="fNewFrom" list="zoneList" placeholder="from zone" style="width:120px"> → <input type="text" id="fNewTo" list="zoneList" placeholder="to zone" style="width:120px"><datalist id="zoneList">' + zones.map(z => '<option value="' + esc(z) + '">').join('') + '</datalist></div>' : '<label>Zone pair</label><div>' + esc(p.global ? 'global' : p.from + ' → ' + p.to) + '</div>') +
    '<label>Name</label><input type="text" id="fName" value="' + v(p && p.name) + '">' +
    '<label>Source addresses</label><textarea id="fSrc" rows="2">' + v(p ? p.src.join('\n') : 'any') + '</textarea>' +
    '<label>Destination addresses</label><textarea id="fDst" rows="2">' + v(p ? p.dst.join('\n') : 'any') + '</textarea>' +
    '<label>Applications</label><textarea id="fApp" rows="2">' + v(p ? p.app.join('\n') : 'any') + '</textarea>' +
    '<label>Action</label><select id="fAction">' + ['permit', 'deny', 'reject'].map(a => '<option' + (p && p.action === a ? ' selected' : '') + '>' + a + '</option>').join('') + (p && p.action && !['permit', 'deny', 'reject'].includes(p.action) ? '<option selected>' + esc(p.action) + '</option>' : '') + '</select>' +
    '<label>Logging</label><div><label><input type="checkbox" id="fLogInit"' + (p && p.logs.some(l => /session-init/.test(l)) ? ' checked' : '') + '> session-init</label> <label><input type="checkbox" id="fLogClose"' + (p && p.logs.some(l => /session-close/.test(l)) ? ' checked' : '') + '> session-close</label></div>' +
    '<label>Scheduler</label><input type="text" id="fSched" value="' + v(p && p.sched) + '">' +
    '<label>Description</label><input type="text" id="fDesc" value="' + v(p && p.desc) + '">' +
    '<label>Enabled</label><div><input type="checkbox" id="fEnabled"' + (!p || !p.node.i ? ' checked' : '') + '></div>' +
    '</div><p class="small muted">One name per line. Other match and action options are kept as they are; use the raw editor to change them.</p>' + dialogButtons(isNew ? 'Add' : 'Save');
}
function replaceListLeaves(match, name, values) {
  const list = match.c;
  const idxs = list.map((c, i) => (!c.cm && kw(c) === name ? i : -1)).filter(i => i >= 0);
  const existing = idxs.map(i => list[i]);
  const keep = existing.filter(c => values.includes(M.vals(c).join(' ')));
  const want = values.slice();
  const result = [];
  for (const val of want) {
    const ex = existing.find(c => M.vals(c).join(' ') === val && !result.includes(c));
    result.push(ex || mkLeaf([name, val]));
  }
  if (!idxs.length) { for (const r of result) list.push(r); return; }
  const first = idxs[0];
  for (let k = idxs.length - 1; k >= 0; k--) list.splice(idxs[k], 1);
  list.splice(first, 0, ...result);
}
function applyPolicyForm(pol) {
  const name = $('#fName').value.trim();
  if (!name) throw new Error('Enter a rule name.');
  if (!/^[A-Za-z0-9][\w\-\/.]*$/.test(name)) throw new Error('Rule names may contain letters, numbers, hyphens, underscores, slashes and periods, and must start with a letter or number.');
  if (pol.k[1] && pol.k[1].v !== name) pol.k[1] = E.T(name, false);
  else if (!pol.k[1]) pol.k.push(E.T(name, false));
  if (!pol.b) { pol.b = true; pol.c = []; }
  const match = ensureBlock(pol, 'match');
  replaceListLeaves(match, 'source-address', splitList($('#fSrc').value));
  replaceListLeaves(match, 'destination-address', splitList($('#fDst').value));
  replaceListLeaves(match, 'application', splitList($('#fApp').value));
  const action = $('#fAction').value;
  let then = M.child(pol, 'then');
  if (['permit', 'deny', 'reject'].includes(action)) {
    if (!then) { then = mkBlock(['then']); pol.c.push(then); }
    if (!then.b) { if (M.vals(then)[0] !== action) then.k = [E.T('then', false), E.T(action, false)]; }
    else {
      const acts = kids(then).filter(c => !c.cm && ['permit', 'deny', 'reject', 'tunnel'].includes(kw(c)));
      if (!(acts.length === 1 && kw(acts[0]) === action)) {
        const idx = then.c.findIndex(c => !c.cm && ['permit', 'deny', 'reject', 'tunnel'].includes(kw(c)));
        then.c = then.c.filter(c => c.cm || !['permit', 'deny', 'reject'].includes(kw(c)) || (kw(c) === 'permit' && c.b));
        const stillPermitBlock = then.c.find(c => !c.cm && kw(c) === 'permit' && c.b);
        if (!(action === 'permit' && stillPermitBlock)) then.c.splice(idx < 0 ? 0 : Math.min(idx, then.c.length), 0, mkLeaf([action]));
      }
    }
  }
  // logging
  const wantInit = $('#fLogInit').checked, wantClose = $('#fLogClose').checked;
  then = M.child(pol, 'then');
  if (then && then.b) {
    let log = M.child(then, 'log');
    const setLog = (what, on) => {
      log = M.child(then, 'log');
      const has = log && (log.b ? kids(log).some(c => kw(c) === what) : M.vals(log).includes(what));
      if (on && !has) {
        if (!log) { then.c.push(mkLeaf(['log', what])); }
        else if (!log.b) { const vals = M.vals(log); log.b = true; log.c = vals.map(v => mkLeaf([v])); log.k = [E.T('log', false)]; log.c.push(mkLeaf([what])); }
        else log.c.push(mkLeaf([what]));
      } else if (!on && has) {
        if (!log.b) { const rest = M.vals(log).filter(v => v !== what); if (!rest.length) then.c.splice(then.c.indexOf(log), 1); else log.k = [E.T('log', false), ...rest.map(v => E.T(v, false))]; }
        else { log.c = log.c.filter(c => kw(c) !== what); if (!log.c.length) then.c.splice(then.c.indexOf(log), 1); }
      }
    };
    setLog('session-init', wantInit); setLog('session-close', wantClose);
  } else if (then && !then.b && (wantInit || wantClose)) {
    const act = M.vals(then)[0];
    then.b = true; then.c = [mkLeaf([act])]; then.k = [E.T('then', false)];
    if (wantInit) then.c.push(mkLeaf(['log', 'session-init']));
    if (wantClose) then.c.push(mkLeaf(['log', 'session-close']));
  }
  setLeaf(pol, 'scheduler-name', $('#fSched').value.trim());
  setLeaf(pol, 'description', $('#fDesc').value.trim() ? $('#fDesc').value : null);
  if ($('#fDesc').value.trim()) { const d = kids(pol).find(c => kw(c) === 'description'); if (d) d.k[1] = E.T($('#fDesc').value, /\s/.test($('#fDesc').value)); }
  pol.i = !$('#fEnabled').checked;
}
function editPolicy(id) {
  const p = policyContext(id);
  if (!p) return;
  openDialog(policyForm(p, false), () => {
    $('#dlgCancel').onclick = closeDialog;
    $('#dlgOk').onclick = () => {
      try { commit('edit rule', () => { applyPolicyForm(findById(S.tree.children, id)); }); closeDialog(); }
      catch (e) { $('#dlgErr').textContent = e.message; }
    };
  });
}
function addPolicy() {
  openDialog(policyForm(null, true), () => {
    $('#dlgCancel').onclick = closeDialog;
    $('#dlgOk').onclick = () => {
      try {
        const nf = $('#fNewFrom').value.trim(), nt = $('#fNewTo').value.trim();
        const pairs = zonePairList();
        commit('add rule', (tree) => {
          let sec = M.path(tree, ['security']); if (!sec) { sec = mkBlock(['security']); tree.children.push(sec); }
          let pols = M.child(sec, 'policies'); if (!pols) { pols = mkBlock(['policies']); sec.c.push(pols); }
          let target = null;
          if (nf && nt) {
            const zp = M.zonePairs(pols).find(z => z.from === nf && z.to === nt);
            if (zp) target = zp.node;
            else {
              const fz = kids(pols).find(c => !c.cm && kw(c) === 'from-zone' && c.k.length === 2 && M.nm(c) === nf);
              if (fz) { target = mkBlock(['to-zone', nt]); fz.c.push(target); }
              else { target = mkBlock(['from-zone', nf, 'to-zone', nt]); pols.c.push(target); }
            }
          } else {
            const idx = +$('#fPair').value;
            const zp = M.zonePairs(pols)[idx];
            if (!zp) throw new Error('Choose a zone pair or enter a new one.');
            target = zp.node;
          }
          const pol = mkBlock(['policy', 'new-rule']);
          target.c.push(pol);
          applyPolicyForm(pol);
        });
        closeDialog();
      } catch (e) { $('#dlgErr').textContent = e.message; }
    };
  });
}
function clonePolicy(id) {
  commit('clone rule', () => {
    const list = parentListOf(S.tree.children, id);
    const i = list.findIndex(n => n.id === id);
    const cp = E.cloneNode(list[i]);
    const reId = (n) => { n.id = E.node([], false).id; if (n.c) n.c.forEach(reId); };
    reId(cp);
    cp.k[1] = E.T(cp.k[1].v + '-copy', false);
    list.splice(i + 1, 0, cp);
  });
}
function movePolicy(id, dir) {
  commit('reorder rule', () => {
    const list = parentListOf(S.tree.children, id);
    const i = list.findIndex(n => n.id === id);
    let j = i + dir;
    while (j >= 0 && j < list.length && (list[j].cm || kw(list[j]) !== kw(list[i]))) j += dir;
    if (j < 0 || j >= list.length) return false;
    const [x] = list.splice(i, 1);
    list.splice(j, 0, x);
  });
}
function toggleNode(id, label) { commit(label || 'enable/disable', () => { const n = findById(S.tree.children, id); n.i = !n.i; }); }
function deleteNode(id, label) { commit(label || 'delete', () => { const list = parentListOf(S.tree.children, id); list.splice(list.findIndex(n => n.id === id), 1); }); }

/* ---------- objects ---------- */
function bookNode(tree, book) {
  let sec = M.path(tree, ['security']); if (!sec) { sec = mkBlock(['security']); tree.children.push(sec); }
  if (book === 'global') { let g = M.child(sec, 'address-book'); if (!g) { g = mkBlock(['address-book', 'global']); sec.c.push(g); } return g; }
  const zones = ensureBlock(sec, 'zones');
  let z = M.childrenNamed(zones, 'security-zone').find(x => M.nm(x) === book);
  if (!z) { z = mkBlock(['security-zone', book]); zones.c.push(z); }
  return ensureBlock(z, 'address-book');
}
function addressDialog(id) {
  const a = id ? findById(S.tree.children, id) : null;
  const books = M.addressBooks(S.tree).map(b => b.name);
  if (!books.includes('global')) books.unshift('global');
  const cur = a ? (a.b ? '' : M.vals(a).slice(1).join(' ')) : '';
  openDialog('<h3>' + (a ? 'Edit address' : 'Add address') + '</h3><div class="formgrid">' +
    (a ? '' : '<label>Address book</label><select id="fBook">' + books.map(b => '<option>' + esc(b) + '</option>').join('') + '</select>') +
    '<label>Name</label><input type="text" id="fName" value="' + esc(a ? M.nm(a) : '') + '"' + (a ? ' disabled' : '') + '>' +
    '<label>Value</label><input type="text" id="fVal" value="' + esc(cur) + '" placeholder="192.0.2.0/25, range-address A to B, dns-name host.example.com">' +
    '</div>' + (a && a.b ? '<p class="small muted">This address uses a block form. Saving replaces it with a one-line value.</p>' : '') + dialogButtons(), () => {
    $('#dlgCancel').onclick = closeDialog;
    $('#dlgOk').onclick = () => {
      try {
        const val = $('#fVal').value.trim();
        if (!val) throw new Error('Enter a value.');
        const words = splitList(val);
        if (a) commit('edit address', () => { const n = findById(S.tree.children, id); n.b = false; n.c = null; n.k = [n.k[0], n.k[1], ...words.map(w => E.T(w, false))]; });
        else {
          const name = $('#fName').value.trim();
          if (!name) throw new Error('Enter a name.');
          const book = $('#fBook').value;
          commit('add address', (tree) => { bookNode(tree, book).c.push(mkLeaf(['address', name, ...words])); });
        }
        closeDialog();
      } catch (e) { $('#dlgErr').textContent = e.message; }
    };
  });
}
function setDialog(id) {
  const s = id ? findById(S.tree.children, id) : null;
  const books = M.addressBooks(S.tree).map(b => b.name);
  if (!books.includes('global')) books.unshift('global');
  const mem = s ? setMembers(s).map(m => m.name).join('\n') : '';
  openDialog('<h3>' + (s ? 'Edit address set' : 'Add address set') + '</h3><div class="formgrid">' +
    (s ? '' : '<label>Address book</label><select id="fBook">' + books.map(b => '<option>' + esc(b) + '</option>').join('') + '</select>') +
    '<label>Name</label><input type="text" id="fName" value="' + esc(s ? M.nm(s) : '') + '"' + (s ? ' disabled' : '') + '>' +
    '<label>Members</label><textarea id="fMem" rows="5">' + esc(mem) + '</textarea></div><p class="small muted">One address or address-set name per line.</p>' + dialogButtons(), () => {
    $('#dlgCancel').onclick = closeDialog;
    $('#dlgOk').onclick = () => {
      try {
        const members = splitList($('#fMem').value);
        const entries = allAddressEntries();
        commit(s ? 'edit address set' : 'add address set', (tree) => {
          let node = s ? findById(tree.children, id) : null;
          if (!node) { const name = $('#fName').value.trim(); if (!name) throw new Error('Enter a name.'); node = mkBlock(['address-set', name]); bookNode(tree, $('#fBook').value).c.push(node); }
          if (!node.b) { node.b = true; node.c = []; }
          const isSet = (nm) => entries.some(e => e.kind === 'set' && e.name === nm);
          const existing = node.c.filter(c => !c.cm && (kw(c) === 'address' || kw(c) === 'address-set'));
          const others = node.c.filter(c => c.cm || !['address', 'address-set'].includes(kw(c)));
          node.c = others.concat(members.map(m => existing.find(e => M.vals(e).join(' ') === m) || mkLeaf([isSet(m) ? 'address-set' : 'address', m])));
        });
        closeDialog();
      } catch (e) { $('#dlgErr').textContent = e.message; }
    };
  });
}
function referencesTo(name, defNode) {
  return usedBy(name).filter(u => true);
}
function renameObject(id, kind) {
  const n = findById(S.tree.children, id);
  const old = M.nm(n);
  openDialog('<h3>Rename ' + esc(kind) + '</h3><div class="formgrid"><label>Current name</label><div>' + esc(old) + '</div><label>New name</label><input type="text" id="fName" value="' + esc(old) + '"></div><p class="small muted">References to this name in policies, sets and NAT are updated too.</p>' + dialogButtons('Rename'), () => {
    $('#dlgCancel').onclick = closeDialog;
    $('#dlgOk').onclick = () => {
      const nn = $('#fName').value.trim();
      if (!nn || nn === old) return closeDialog();
      commit('rename ' + kind, () => {
        const node = findById(S.tree.children, id);
        node.k[1] = E.T(nn, false);
        renameRefs(S.tree, old, nn, kind, node);
      });
      closeDialog();
    };
  });
}
function renameRefs(tree, old, nn, kind, defNode) {
  const refKw = kind === 'application' || kind === 'application set' ? ['application', 'application-set'] : ['address', 'address-set', 'source-address', 'destination-address', 'destination-address-name', 'source-address-name'];
  (function w(ch, parents) {
    for (const c of ch) {
      if (c.cm || c === defNode) { if (c.c) w(c.c, parents.concat([c])); continue; }
      if (refKw.includes(kw(c))) {
        const inBook = parents.some(p => kw(p) === 'address-book' || kw(p) === 'applications');
        const isDef = inBook && M.nm(c) === old && c.b === false && parents[parents.length - 1] && ['address-book'].includes(kw(parents[parents.length - 1])) && kw(c) === 'address' && c.k.length > 2;
        if (!isDef) c.k = c.k.map((t, i) => i > 0 && t.v === old ? E.T(nn, t.q) : t);
      }
      if (c.c) w(c.c, parents.concat([c]));
    }
  })(tree.children, []);
}
function deleteObject(id, kind) {
  const n = findById(S.tree.children, id);
  const name = M.nm(n);
  const uses = usedBy(name);
  if (uses.length) {
    openDialog('<h3>Cannot delete ' + esc(name) + '</h3><p>It is still used in ' + uses.length + ' place(s):</p><ul>' + uses.slice(0, 15).map(u => '<li>' + esc(u) + '</li>').join('') + '</ul><p>Remove those references first.</p><div class="toolbar"><button id="dlgCancel">Close</button></div>', () => { $('#dlgCancel').onclick = closeDialog; });
    return;
  }
  deleteNode(id, 'delete ' + kind);
}
function appDialog(id, isSet) {
  const a = id ? findById(S.tree.children, id) : null;
  if (a) isSet = kw(a) === 'application-set';
  const body = a ? subtreeText(a) : (isSet ? 'application-set NEW-SET {\n    application junos-http;\n}' : 'application NEW-APP {\n    protocol tcp;\n    destination-port 443;\n}');
  openDialog('<h3>' + (a ? 'Edit ' : 'Add ') + (isSet ? 'application set' : 'application') + '</h3><textarea id="fRaw" rows="10">' + esc(body) + '</textarea>' + dialogButtons(), () => {
    $('#dlgCancel').onclick = closeDialog;
    $('#dlgOk').onclick = () => {
      try {
        const parsed = parseFragment($('#fRaw').value);
        if (parsed.length !== 1 || !['application', 'application-set'].includes(kw(parsed[0]))) throw new Error('Enter one application or application-set statement.');
        commit(a ? 'edit application' : 'add application', (tree) => {
          if (a) { const list = parentListOf(tree.children, id); const i = list.findIndex(n => n.id === id); parsed[0].id = id; list[i] = parsed[0]; }
          else { let apps = M.path(tree, ['applications']); if (!apps) { apps = mkBlock(['applications']); tree.children.push(apps); } apps.c.push(parsed[0]); }
        });
        closeDialog();
      } catch (e) { $('#dlgErr').textContent = e.message; }
    };
  });
}
function parseFragment(text) {
  const r = E.parseCurly(text);
  if (r.errors.length) throw new Error(r.errors.map(e => e.msg).join('; '));
  if (!r.tree.children.length) throw new Error('Nothing to apply.');
  return r.tree.children;
}

/* ---------- routes ---------- */
function routeDialog(id) {
  const r = id ? findById(S.tree.children, id) : null;
  let dest = r ? M.nm(r) : '', nh = '';
  if (r) nh = r.b ? (M.leafVal(r, 'next-hop') || '') : (M.vals(r)[1] === 'next-hop' ? M.vals(r)[2] : M.vals(r).slice(1).join(' '));
  const ris = ['inet.0 (default)'].concat(kids(M.path(S.tree, ['routing-instances'])).filter(c => !c.cm).map(pathStr));
  openDialog('<h3>' + (r ? 'Edit static route' : 'Add static route') + '</h3><div class="formgrid">' +
    (r ? '' : '<label>Routing instance</label><select id="fRi">' + ris.map(x => '<option>' + esc(x) + '</option>').join('') + '</select>') +
    '<label>Destination</label><input type="text" id="fDest" value="' + esc(dest) + '" placeholder="198.51.100.0/24">' +
    '<label>Next hop</label><input type="text" id="fNh" value="' + esc(nh) + '" placeholder="192.0.2.1, st0.0, discard, reject"></div>' + dialogButtons(), () => {
    $('#dlgCancel').onclick = closeDialog;
    $('#dlgOk').onclick = () => {
      try {
        const d = $('#fDest').value.trim(), n = $('#fNh').value.trim();
        if (!validPrefix(d)) throw new Error('Destination must be an IP prefix such as 198.51.100.0/24.');
        if (!n) throw new Error('Enter a next hop.');
        if (/^[\d.]+$/.test(n) && !validIp(n)) throw new Error('Next hop is not a valid IP address.');
        commit(r ? 'edit route' : 'add route', (tree) => {
          if (r) {
            const node = findById(tree.children, id);
            node.k[1] = E.T(d, false);
            if (!node.b) node.k = [E.T('route', false), E.T(d, false), ...(/^\d|^[0-9a-f]*:/i.test(n) || /^(discard|reject)$/.test(n) ? (/^(discard|reject)$/.test(n) ? [E.T(n, false)] : [E.T('next-hop', false), E.T(n, false)]) : [E.T('next-hop', false), E.T(n, false)])];
            else if (/^(discard|reject)$/.test(n)) { node.c = node.c.filter(c => kw(c) !== 'next-hop'); if (!node.c.some(c => kw(c) === n)) node.c.push(mkLeaf([n])); }
            else setLeaf(node, 'next-hop', n);
          } else {
            const ri = $('#fRi').value;
            let ro;
            if (ri === 'inet.0 (default)') { ro = M.path(tree, ['routing-options']); if (!ro) { ro = mkBlock(['routing-options']); tree.children.push(ro); } }
            else { const inst = kids(M.path(tree, ['routing-instances'])).find(c => pathStr(c) === ri); ro = ensureBlock(inst, 'routing-options'); }
            const st = ensureBlock(ro, 'static');
            const words = /^(discard|reject)$/.test(n) ? ['route', d, n] : ['route', d, 'next-hop', n];
            st.c.push(mkLeaf(words));
          }
        });
        closeDialog();
      } catch (e) { $('#dlgErr').textContent = e.message; }
    };
  });
}

/* ---------- interfaces, zones, system ---------- */
function simplePrompt(title, label, value, onOk, hint) {
  openDialog('<h3>' + esc(title) + '</h3><div class="formgrid"><label>' + esc(label) + '</label><input type="text" id="fVal" value="' + esc(value || '') + '"></div>' + (hint ? '<p class="small muted">' + esc(hint) + '</p>' : '') + dialogButtons(), () => {
    $('#dlgCancel').onclick = closeDialog;
    $('#fVal').focus();
    $('#dlgOk').onclick = () => { try { onOk($('#fVal').value); closeDialog(); } catch (e) { $('#dlgErr').textContent = e.message; } };
  });
}
function editIfDesc(id) {
  const n = findById(S.tree.children, id);
  simplePrompt('Edit description', 'Description', M.leafVal(n, 'description') || '', (v) => {
    commit('edit description', () => { const x = findById(S.tree.children, id); if (!x.b) { x.b = true; x.c = []; } setLeaf(x, 'description', v.trim() ? v : null); const d = kids(x).find(c => kw(c) === 'description'); if (d && /\s/.test(v)) d.k[1] = E.T(v, true); });
  });
}
function editIfIp(id) {
  const n = findById(S.tree.children, id);
  simplePrompt('Edit interface address', 'Address', M.vals(n)[0] || '', (v) => {
    v = v.trim();
    if (!validPrefix(v)) throw new Error('Enter an address with prefix, such as 192.0.2.1/25.');
    commit('edit interface address', () => { const x = findById(S.tree.children, id); x.k[1] = E.T(v, false); });
  });
}
function addIfIp(unitId) {
  simplePrompt('Add interface address', 'Address', '', (v) => {
    v = v.trim();
    if (!validPrefix(v)) throw new Error('Enter an address with prefix, such as 192.0.2.1/25.');
    commit('add interface address', () => {
      const u = findById(S.tree.children, unitId);
      if (!u.b) { u.b = true; u.c = []; }
      let fam = M.childrenNamed(u, 'family')[0];
      if (!fam) { fam = mkBlock(['family', 'inet']); u.c.push(fam); }
      let target = fam;
      if (fam.k.length === 1) { target = kids(fam).find(c => !c.cm) || null; if (!target) { target = mkBlock(['inet']); fam.c.push(target); } }
      target.c.push(mkLeaf(['address', v]));
    });
  });
}
function editZoneHit(id) {
  const z = findById(S.tree.children, id);
  const cur = hitList(z).filter(x => x.startsWith('system-services ')).map(x => x.split(' ')[1]).join(', ');
  simplePrompt('Host inbound system services for zone ' + (M.nm(z) || ''), 'System services', cur, (v) => {
    const list = splitList(v);
    commit('edit host-inbound-traffic', () => {
      const zz = findById(S.tree.children, id);
      if (!zz.b) { zz.b = true; zz.c = []; }
      const hit = ensureBlock(zz, 'host-inbound-traffic');
      const existing = hit.c.filter(c => !c.cm && kw(c) === 'system-services');
      const others = hit.c.filter(c => c.cm || kw(c) !== 'system-services');
      const out = [];
      for (const s of list) {
        const ex = existing.find(e => e.b ? kids(e).some(k => pathStr(k) === s) : M.vals(e).includes(s));
        if (ex && ex.b) { const kk = kids(ex).find(k => pathStr(k) === s); out.push(kk); }
        else if (ex) out.push(mkLeaf(['system-services', s]));
        else out.push(mkLeaf(['system-services', s]));
      }
      hit.c = others.concat(out);
    });
  }, 'Comma-separated, for example: ping, ssh, https. Protocol settings are kept.');
}
function editZoneIf(id) {
  const z = findById(S.tree.children, id);
  const ifc = kids(z).find(c => !c.cm && kw(c) === 'interfaces');
  const names = ifc ? (ifc.b ? kids(ifc).filter(c => !c.cm).map(pathStr) : M.vals(ifc)) : [];
  openDialog('<h3>Interfaces in zone ' + esc(M.nm(z) || '') + '</h3><textarea id="fMem" rows="6">' + esc(names.join('\n')) + '</textarea><p class="small muted">One interface unit per line, for example irb.10. Interface-level host-inbound settings on interfaces that stay in the zone are kept.</p>' + dialogButtons(), () => {
    $('#dlgCancel').onclick = closeDialog;
    $('#dlgOk').onclick = () => {
      const want = splitList($('#fMem').value);
      commit('edit zone interfaces', () => {
        const zz = findById(S.tree.children, id);
        let ic = kids(zz).find(c => !c.cm && kw(c) === 'interfaces');
        if (!ic) { ic = mkBlock(['interfaces']); zz.c.push(ic); }
        if (!ic.b) { const vs = M.vals(ic); ic.b = true; ic.c = vs.map(v => mkLeaf([v])); ic.k = [E.T('interfaces', false)]; }
        const existing = ic.c.filter(c => !c.cm);
        ic.c = want.map(w => existing.find(e => pathStr(e) === w) || mkLeaf([w]));
      });
      closeDialog();
    };
  });
}
function editHostname() {
  const sys = M.path(S.tree, ['system']);
  simplePrompt('Edit hostname', 'Hostname', (sys && M.leafVal(sys, 'host-name')) || '', (v) => {
    commit('edit hostname', (tree) => { let s = M.path(tree, ['system']); if (!s) { s = mkBlock(['system']); tree.children.unshift(s); } setLeaf(s, 'host-name', v.trim()); });
  });
}
function editListSetting(title, pathNames, leafName, label) {
  let parent = S.tree;
  for (const pn of pathNames) parent = M.child(parent, pn);
  const cur = parent ? M.leafVals(parent, leafName) : [];
  openDialog('<h3>' + esc(title) + '</h3><textarea id="fMem" rows="5">' + esc(cur.join('\n')) + '</textarea><p class="small muted">One ' + esc(label) + ' per line. Existing entries keep their options.</p>' + dialogButtons(), () => {
    $('#dlgCancel').onclick = closeDialog;
    $('#dlgOk').onclick = () => {
      const want = splitList($('#fMem').value);
      if (leafName !== 'host' ) for (const w of want) if (!validIp(w)) { $('#dlgErr').textContent = w + ' is not a valid IP address.'; return; }
      commit('edit ' + title, (tree) => {
        let p = tree;
        for (const pn of pathNames) p = ensureBlock(p, pn);
        const existing = p.c.filter(c => !c.cm && kw(c) === leafName);
        const keep = [];
        for (const w of want) {
          const ex = existing.find(e => (e.b ? pathStr(e) === leafName + ' ' + w || M.nm(e) === w : M.vals(e)[0] === w));
          keep.push(ex || mkLeaf([leafName, w]));
        }
        const first = p.c.findIndex(c => !c.cm && kw(c) === leafName);
        p.c = p.c.filter(c => c.cm || kw(c) !== leafName);
        p.c.splice(first < 0 ? p.c.length : first, 0, ...keep);
      });
      closeDialog();
    };
  });
}

/* ---------- raw editor ---------- */
function rawEdit(id) {
  const n = id == null ? null : findById(S.tree.children, id);
  const text = n ? subtreeText(n) : E.serCurly(S.tree);
  openDialog('<h3>Raw editor' + (n ? ': ' + esc(pathStr(n)) : ' (whole configuration)') + '</h3><textarea id="fRaw" rows="18" spellcheck="false">' + esc(text) + '</textarea><p class="small muted">Curly-brace syntax. Secrets are shown here so they can be edited.</p>' + dialogButtons(), () => {
    $('#dlgCancel').onclick = closeDialog;
    $('#dlgOk').onclick = () => {
      try {
        const txt = $('#fRaw').value;
        const r = E.parseCurly(txt);
        if (r.errors.length) throw new Error(r.errors.map(e => (e.line ? 'Line ' + e.line + ': ' : '') + e.msg).join('; '));
        commit('raw edit', () => {
          if (!n) { S.tree.children = r.tree.children; return; }
          if (r.tree.children.length !== 1) throw new Error('Edit exactly one statement here, or use "Edit whole configuration".');
          const list = parentListOf(S.tree.children, id);
          const i = list.findIndex(x => x.id === id);
          const nn = r.tree.children[0];
          nn.id = id;
          list[i] = nn;
        });
        closeDialog();
      } catch (e) { $('#dlgErr').textContent = e.message; }
    };
  });
}
