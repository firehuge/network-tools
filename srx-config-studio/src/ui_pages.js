function chgTag(n) { return changed(n) ? ' <span class="tag chg">changed</span>' : ''; }
function rowCls(n, extra) { return (changed(n) ? 'changed ' : '') + (n && n.i ? 'inactive ' : '') + (extra || ''); }

function viewDashboard() {
  const t = S.tree;
  const hn = hostname();
  const ver = junosVersion();
  const groups = groupList();
  const cluster = !!(M.path(t, ['chassis', 'cluster'])) || groups.some(g => /^node[01]$/.test(g.name)) || appliedGroups().some(a => a.ref === '${node}');
  const pr = M.policyRows(t), nr = M.natRows(t);
  const addrs = allAddressEntries();
  const zones = M.childrenNamed(M.path(t, ['security', 'zones']), 'security-zone');
  const ifs = kids(M.path(t, ['interfaces'])).filter(c => !c.cm);
  const issues = validate();
  let h = '<h2>Dashboard</h2>';
  h += '<div class="banner warn">A configuration file does not contain the serial number, licences, or live state (interfaces up/down, sessions, VPN status). Those need operational commands such as <code>show version</code>, <code>show chassis hardware</code> and <code>show system license</code>. You can paste that output below to fill in platform info for display only.</div>';
  h += '<div class="card"><div class="kv">';
  const kv = (k, v) => { h += '<div>' + esc(k) + '</div><div>' + v + '</div>'; };
  kv('Hostname', hn ? esc(hn.name) + (hn.inherited ? ' <span class="tag inh">inherited from group ' + esc(hn.group) + '</span>' : '') + ' <button class="small" data-act="edit-hostname">Edit</button>' : '<span class="muted">not set</span>');
  kv('Junos version', ver ? esc(ver) : '<span class="muted">not in file</span>');
  let model = '<span class="muted">not in the configuration file</span>';
  if (S.platform && S.platform.model) model = esc(S.platform.model) + ' <span class="tag">from pasted output</span>';
  else if (ver && /X49|X51|X53/.test(ver)) model = 'SRX (branch SRX1xx/2xx/3xx/550 family) <span class="tag">inferred from Junos version string, not confirmed</span>';
  else if (ifs.some(i => /^fxp0$/.test(pathStr(i))) && ifs.some(i => /^irb$/.test(pathStr(i)))) model = 'SRX with fxp0 and irb (typical of SRX300 line / SRX550) <span class="tag">inferred from interfaces, not confirmed</span>';
  kv('Model', model);
  if (S.platform && S.platform.serial) kv('Serial number', esc(S.platform.serial) + ' <span class="tag">from pasted output</span>');
  kv('Chassis cluster', cluster ? 'Yes: ' + esc([groups.some(g => g.name === 'node0') ? 'node0 group' : '', groups.some(g => g.name === 'node1') ? 'node1 group' : '', M.path(t, ['chassis', 'cluster']) ? 'chassis cluster stanza' : ''].filter(Boolean).join(', ') || 'node groups referenced') : 'No cluster configuration found');
  kv('Input format', S.format === 'set' ? 'set commands (display set)' : 'curly-brace configuration');
  kv('Last commit line', t.meta.lastCommit ? esc(t.meta.lastCommit) : '<span class="muted">not present</span>');
  kv('Security policies', pr.length + ' (' + pr.filter(p => p.global).length + ' global, ' + pr.filter(p => p.inactive).length + ' disabled)');
  kv('NAT rules', nr.length);
  kv('Address objects / sets', addrs.filter(a => a.kind === 'address').length + ' / ' + addrs.filter(a => a.kind === 'set').length);
  kv('Zones', zones.length);
  kv('Interfaces', ifs.length);
  kv('Groups', groups.length + (appliedGroups().length ? ', applied: ' + appliedGroups().map(a => esc(a.ref)).join(', ') : ''));
  const dp = M.child(M.path(t, ['security', 'policies']) || { c: [] }, 'default-policy');
  kv('Default policy', dp ? esc(kids(dp).map(pathStr).join(', ') || M.vals(dp).join(', ')) : 'not configured (Junos default is deny-all on SRX)');
  kv('Changes', DIFF.commands.length ? DIFF.commands.length + ' change command' + (DIFF.commands.length === 1 ? '' : 's') + ' pending · <a href="#" data-view="changes">view</a>' : 'none');
  h += '</div></div>';
  const ls = t.children.filter(n => !n.cm && (kw(n) === 'logical-systems' || kw(n) === 'tenants'));
  if (ls.length) h += '<div class="banner warn">This configuration contains ' + ls.map(n => esc(pathStr(n))).join(' and ') + '. Logical systems and tenants are preserved unchanged in every export, but they are not shown in the GUI views.</div>';
  const rg = resolvedGroups();
  if (rg.some(r => r.missing)) h += '<div class="banner warn">Some apply-groups references could not be resolved: ' + rg.filter(r => r.missing).map(r => esc(r.ref)).join(', ') + '. Inherited settings from them are not shown.</div>';
  if (S.parseErrors.length) h += '<div class="banner err"><b>Parse problems:</b><ul>' + S.parseErrors.map(e => '<li>Line ' + e.line + ': ' + esc(e.msg) + '</li>').join('') + '</ul></div>';
  if (S.parseWarnings.length) h += '<div class="banner warn"><b>Notes while reading:</b><ul>' + S.parseWarnings.slice(0, 20).map(e => '<li>' + (e.line ? 'Line ' + e.line + ': ' : '') + esc(e.msg) + '</li>').join('') + '</ul></div>';
  h += '<div class="card"><b>Validation:</b> ' + issues.filter(i => i.level === 'error').length + ' error(s), ' + issues.filter(i => i.level === 'warning').length + ' warning(s). <a href="#" data-view="validate">Open validation</a></div>';
  h += '<div class="card"><h3 style="margin-top:0">Optional: platform info from operational output</h3><p class="small muted">Paste the output of <code>show version</code> and/or <code>show chassis hardware</code>. It is only used for display and never added to the configuration.</p><textarea id="platPaste" rows="4" placeholder="show version / show chassis hardware output"></textarea><div class="toolbar" style="margin-top:6px"><button data-act="plat">Read platform info</button></div></div>';
  return h;
}

function policyActionsHtml(p) {
  const id = p.node.id;
  return '<span class="row-actions"><button data-act="pol-edit" data-id="' + id + '">Edit</button> <button data-act="pol-clone" data-id="' + id + '">Clone</button> <button data-act="pol-up" data-id="' + id + '" title="Move up">↑</button> <button data-act="pol-down" data-id="' + id + '" title="Move down">↓</button> <button data-act="pol-toggle" data-id="' + id + '">' + (p.node.i ? 'Enable' : 'Disable') + '</button> <button data-act="pol-del" data-id="' + id + '">Delete</button></span>';
}
function actionHtml(a) { if (!a) return '<span class="unres">no action</span>'; const cls = /^permit/.test(a) ? 'allow' : 'deny'; return '<span class="tag ' + cls + '">' + esc(a) + '</span>'; }

function viewSecPol() {
  const rows = M.policyRows(S.tree).map(p => Object.assign(p, { _cls: rowCls(p.node, p.inactive && !p.node.i ? 'inactive' : ''), _id: p.node.id }));
  const cols = [
    { title: '#', text: p => p.order, html: p => p.order },
    { title: 'From zone', text: p => p.from, html: p => esc(p.from) },
    { title: 'To zone', text: p => p.to, html: p => esc(p.to) },
    { title: 'Name', text: p => p.name, html: p => '<b>' + esc(p.name) + '</b>' + (p.global ? ' <span class="tag">global</span>' : '') + chgTag(p.node) + (p.node.a ? '<div class="small muted">/* ' + esc(p.node.a) + ' */</div>' : '') },
    { title: 'Source address', text: p => p.src.join(' '), html: p => addrListHtml(p.src, p.global ? null : p.from, p.global ? null : p.to) },
    { title: 'Destination address', text: p => p.dst.join(' '), html: p => addrListHtml(p.dst, p.global ? null : p.from, p.global ? null : p.to) },
    { title: 'Application', text: p => p.app.join(' '), html: p => appListHtml(p.app) },
    { title: 'Action', text: p => p.action || '', html: p => actionHtml(p.action) },
    { title: 'Log', text: p => p.logs.join(' '), html: p => esc(p.logs.join(', ')) },
    { title: 'Options', text: p => [p.sched ? 'scheduler ' + p.sched : '', ...p.extras, ...(p.global ? ['from ' + p.mfrom.join(','), 'to ' + p.mto.join(',')] : [])].join(' '), html: p => esc([p.sched ? 'scheduler ' + p.sched : '', ...p.extras, ...(p.global ? ['match from-zone ' + (p.mfrom.join(', ') || '-'), 'match to-zone ' + (p.mto.join(', ') || '-')] : [])].filter(Boolean).join('; ')) },
    { title: 'Description', text: p => p.desc || '', html: p => esc(p.desc || '') },
    { title: 'State', text: p => p.inactive ? 'disabled' : 'enabled', html: p => p.inactive ? 'disabled' : 'enabled' },
    { title: '', text: () => '', html: p => policyActionsHtml(p) },
  ];
  let h = '<h2>Security Policies</h2><p class="small muted">Rules are listed in evaluation order: zone-pair policies first, then global policies. Hover or click an object name to see its value. Drag is not needed: use ↑ ↓ to reorder within a zone pair.</p>';
  h += '<div class="toolbar"><button class="primary" data-act="pol-add">Add rule</button> <button data-act="csv-rules">Export rule table (CSV)</button> <button data-act="xlsx">Export rules to Excel</button></div>';
  h += tableHtml('secpol', cols, rows);
  return h;
}

function viewNat() {
  const rows = M.natRows(S.tree).map((r, i) => Object.assign(r, { n: i + 1, _cls: rowCls(r.node), _id: r.node.id }));
  const cols = [
    { title: '#', text: r => r.n, html: r => r.n },
    { title: 'Type', text: r => r.kind, html: r => esc(r.kind) },
    { title: 'Rule set', text: r => r.ruleSet, html: r => esc(r.ruleSet) + '<div class="small muted">from ' + esc(r.from || '-') + ' · to ' + esc(r.to || '-') + '</div>' },
    { title: 'Rule', text: r => r.name, html: r => '<b>' + esc(r.name) + '</b>' + chgTag(r.node) },
    { title: 'Match', text: r => r.match.join(' '), html: r => esc(r.match.join('; ')) },
    { title: 'Action', text: r => r.then.join(' '), html: r => esc(r.then.join('; ')) },
    { title: 'State', text: r => r.inactive ? 'disabled' : 'enabled', html: r => r.inactive ? 'disabled' : 'enabled' },
    { title: '', text: () => '', html: r => '<span class="row-actions"><button data-act="nat-up" data-id="' + r.node.id + '">↑</button> <button data-act="nat-down" data-id="' + r.node.id + '">↓</button> <button data-act="nat-toggle" data-id="' + r.node.id + '">' + (r.node.i ? 'Enable' : 'Disable') + '</button> <button data-act="raw-edit" data-id="' + r.node.id + '">Edit raw</button> <button data-act="nat-del" data-id="' + r.node.id + '">Delete</button></span>' },
  ];
  let h = '<h2>NAT</h2><p class="small muted">Source, destination and static NAT rules, in rule-set order.</p>';
  h += tableHtml('nat', cols, rows);
  const pa = M.path(S.tree, ['security', 'nat', 'proxy-arp']);
  const pn = M.path(S.tree, ['security', 'nat', 'proxy-ndp']);
  h += '<h3>Proxy ARP / NDP</h3>';
  h += pa || pn ? '<pre>' + (pa ? subtreeHtml(pa) : '') + (pn ? '\n' + subtreeHtml(pn) : '') + '</pre>' : '<p class="muted">None configured.</p>';
  const nat = M.path(S.tree, ['security', 'nat']);
  if (nat) {
    const pools = [];
    for (const k of ['source', 'destination']) { const kn = M.child(nat, k); for (const p of M.childrenNamed(kn, 'pool')) pools.push({ kind: k, p }); }
    if (pools.length) { h += '<h3>NAT pools</h3><pre>' + pools.map(x => esc(x.kind) + ' ' + subtreeHtml(x.p)).join('\n') + '</pre>'; }
  }
  return h;
}

/* used-by */
let USE_CACHE = { rev: -1, map: null };
function usedBy(name) {
  if (USE_CACHE.rev !== TREE_REV || !USE_CACHE.map) { USE_CACHE = { rev: TREE_REV, map: buildUseIndex() }; }
  return USE_CACHE.map.get(name) || [];
}
function buildUseIndex() {
  const map = new Map();
  (function w(ch, path) {
    for (const n of ch) {
      if (n.cm) continue;
      const p = path.concat([pathStr(n)]);
      if (!n.b) {
        const vs = M.vals(n);
        for (const v of new Set(vs)) {
          if (!(kw(n) === 'address' && M.nm(n) === v && p.some(x => x === 'address-book')) && !(M.nm(n) === v && ['application', 'application-set', 'address-set'].includes(kw(n)) && !['address', 'application', 'application-set'].includes(kw(n)))) {
            if (!map.has(v)) map.set(v, []);
            map.get(v).push(p.join(' > '));
          }
        }
      }
      if (n.c) w(n.c, p);
    }
  })(S.tree.children, []);
  return map;
}
function usedByUncached(name) {
  const uses = [];
  (function w(ch, path) {
    for (const n of ch) {
      if (n.cm) continue;
      const p = path.concat([pathStr(n)]);
      if (!n.b) {
        const vs = M.vals(n);
        if (vs.includes(name) && !(kw(n) === 'address' && M.nm(n) === name && p.some(x => x === 'address-book')) && !(M.nm(n) === name && ['application', 'application-set', 'address-set'].includes(kw(n)) && !['address', 'application', 'application-set'].includes(kw(n)))) {
          uses.push(p.join(' > '));
        }
      }
      if (n.c) w(n.c, p);
    }
  })(S.tree.children, []);
  return uses;
}

function viewAddresses() {
  const rows = allAddressEntries().filter(a => a.kind === 'address').map(a => Object.assign(a, { _cls: rowCls(a.node), used: usedBy(a.name) }));
  const cols = [
    { title: 'Address book', text: a => a.book, html: a => esc(a.book) + (a.zone ? ' <span class="tag">zone</span>' : ' <span class="tag">global</span>') },
    { title: 'Name', text: a => a.name, html: a => '<b>' + esc(a.name) + '</b>' + chgTag(a.node) },
    { title: 'Value', text: a => a.value, html: a => esc(a.value) },
    { title: 'Used by', text: a => a.used.length, html: a => a.used.length ? '<span class="obj" data-tip="' + esc(a.used.join('\n')) + '">' + a.used.length + ' reference' + (a.used.length === 1 ? '' : 's') + '</span>' : '<span class="muted">unused</span>' },
    { title: '', text: () => '', html: a => '<span class="row-actions"><button data-act="addr-edit" data-id="' + a.node.id + '">Edit</button> <button data-act="addr-rename" data-id="' + a.node.id + '">Rename</button> <button data-act="addr-del" data-id="' + a.node.id + '">Delete</button></span>' },
  ];
  return '<h2>Addresses</h2><div class="toolbar"><button class="primary" data-act="addr-add">Add address</button></div>' + tableHtml('addresses', cols, rows);
}
function viewAddrSets() {
  const rows = allAddressEntries().filter(a => a.kind === 'set').map(a => Object.assign(a, { _cls: rowCls(a.node), used: usedBy(a.name), members: setMembers(a.node) }));
  const cols = [
    { title: 'Address book', text: a => a.book, html: a => esc(a.book) },
    { title: 'Name', text: a => a.name, html: a => '<b>' + esc(a.name) + '</b>' + chgTag(a.node) },
    { title: 'Members', text: a => a.members.map(m => m.name).join(' '), html: a => a.members.map(m => objHtml(m.name, resolveAddress(m.name, a.zone, null)) + (m.type === 'address-set' ? ' <span class="tag">set</span>' : '')).join('<br>') },
    { title: 'Resolved', text: a => resolveAddress(a.name, a.zone, null).text, html: a => esc(resolveAddress(a.name, a.zone, null).text) },
    { title: 'Used by', text: a => a.used.length, html: a => a.used.length ? '<span class="obj" data-tip="' + esc(a.used.join('\n')) + '">' + a.used.length + '</span>' : '<span class="muted">unused</span>' },
    { title: '', text: () => '', html: a => '<span class="row-actions"><button data-act="set-edit" data-id="' + a.node.id + '">Edit</button> <button data-act="addr-rename" data-id="' + a.node.id + '">Rename</button> <button data-act="addr-del" data-id="' + a.node.id + '">Delete</button></span>' },
  ];
  return '<h2>Address Sets</h2><div class="toolbar"><button class="primary" data-act="set-add">Add address set</button></div>' + tableHtml('addrsets', cols, rows);
}
function viewApps(sets) {
  const defs = appDefs().filter(d => kw(d) === (sets ? 'application-set' : 'application'));
  const rows = defs.map(d => ({ node: d, name: M.nm(d), value: sets ? kids(d).filter(c => !c.cm).map(c => M.vals(c).join(' ')).join(', ') : appValue(d), used: usedBy(M.nm(d)), _cls: rowCls(d) }));
  const cols = [
    { title: 'Name', text: r => r.name, html: r => '<b>' + esc(r.name) + '</b>' + chgTag(r.node) },
    { title: sets ? 'Members' : 'Protocol / ports', text: r => r.value, html: r => esc(r.value) + (sets ? '<div class="small muted">' + esc(resolveApp(r.name).text) + '</div>' : '') },
    { title: 'Used by', text: r => r.used.length, html: r => r.used.length ? '<span class="obj" data-tip="' + esc(r.used.join('\n')) + '">' + r.used.length + '</span>' : '<span class="muted">unused</span>' },
    { title: '', text: () => '', html: r => '<span class="row-actions"><button data-act="app-edit" data-id="' + r.node.id + '">Edit</button> <button data-act="app-rename" data-id="' + r.node.id + '">Rename</button> <button data-act="app-del" data-id="' + r.node.id + '">Delete</button></span>' },
  ];
  let h = '<h2>' + (sets ? 'Application Sets' : 'Applications') + '</h2><div class="toolbar"><button class="primary" data-act="app-add" data-set="' + (sets ? 1 : 0) + '">Add ' + (sets ? 'application set' : 'application') + '</button></div>' + tableHtml(sets ? 'appsets' : 'apps', cols, rows);
  if (!sets) {
    const used = new Set();
    for (const p of M.policyRows(S.tree)) for (const a of p.app) if (/^junos-/.test(a)) used.add(a);
    if (used.size) h += '<h3>Predefined applications referenced by policies</h3><p>' + [...used].map(a => '<span class="tag">predefined</span> ' + objHtml(a, resolveApp(a))).join('<br>') + '</p>';
  }
  return h;
}
function viewSchedulers() {
  const s = M.path(S.tree, ['schedulers']);
  const rows = M.childrenNamed(s, 'scheduler').map(n => ({ node: n, name: M.nm(n), used: usedBy(M.nm(n)), _cls: rowCls(n) }));
  const cols = [
    { title: 'Name', text: r => r.name, html: r => '<b>' + esc(r.name) + '</b>' + chgTag(r.node) },
    { title: 'Definition', text: r => subtreeText(r.node), html: r => '<pre>' + subtreeHtml(r.node) + '</pre>' },
    { title: 'Used by', text: r => r.used.length, html: r => r.used.length },
    { title: '', text: () => '', html: r => '<button data-act="raw-edit" data-id="' + r.node.id + '">Edit raw</button>' },
  ];
  return '<h2>Schedulers</h2>' + tableHtml('sched', cols, rows);
}
