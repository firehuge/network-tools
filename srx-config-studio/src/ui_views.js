/* ---------- generic helpers ---------- */
function subtreeText(n, d) {
  d = d || 0; const pad = '    '.repeat(d);
  if (n.cm) return pad + n.text;
  const pre = (n.i ? 'inactive: ' : '') + (n.p ? 'protect: ' : '');
  if (n.b) return pad + pre + pathStr(n) + ' {' + (n.a ? '  /* ' + n.a + ' */' : '') + '\n' + kids(n).map(c => subtreeText(c, d + 1)).join('\n') + '\n' + pad + '}';
  return pad + pre + pathStr(n) + ';' + (n.a ? '  /* ' + n.a + ' */' : '');
}
function subtreeHtml(n) { return esc(maskText(subtreeText(n))); }
const MODELED_TOP = new Set(['version', 'system', 'interfaces', 'security', 'applications', 'schedulers', 'routing-options', 'protocols', 'routing-instances', 'access', 'vlans', 'snmp', 'groups', 'apply-groups']);

function hostname() {
  const sys = M.path(S.tree, ['system']);
  const h = sys && M.leafVal(sys, 'host-name');
  if (h) return { name: h, inherited: false };
  for (const g of groupList()) {
    const gs = M.child(g.node, 'system');
    const gh = gs && M.leafVal(gs, 'host-name');
    if (gh) return { name: gh, inherited: true, group: g.name };
  }
  return null;
}
function junosVersion() { const v = S.tree.children.find(n => !n.cm && kw(n) === 'version'); return v ? (v.b ? kids(v).map(c => pathStr(c)).join(' ') : M.vals(v).join(' ')) : null; }

/* ---------- groups ---------- */
function groupList() {
  const g = S.tree.children.find(n => !n.cm && kw(n) === 'groups');
  if (!g) return [];
  return kids(g).filter(c => !c.cm).map(c => ({ name: pathStr(c), node: c }));
}
function wildcardMatch(pattern, name) {
  if (pattern === name) return true;
  if (!/[*?\[<]/.test(pattern)) return false;
  const p = pattern.replace(/^<|>$/g, '');
  const re = '^' + p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$';
  try { return new RegExp(re).test(name); } catch (e) { return false; }
}
function appliedGroups() {
  const out = [];
  for (const n of S.tree.children) {
    if (n.cm) continue;
    if (kw(n) === 'apply-groups') {
      if (n.b) for (const c of kids(n)) out.push({ ref: pathStr(c), node: n }); else for (const v of M.vals(n)) out.push({ ref: v, node: n });
    }
  }
  return out;
}
function resolvedGroups() {
  const groups = groupList();
  const res = [];
  for (const a of appliedGroups()) {
    let ref = a.ref;
    const nodeVar = /^\$\{node\}$/.test(ref);
    const matches = groups.filter(g => nodeVar ? /^node[01]$/.test(g.name) : wildcardMatch(ref, g.name));
    res.push({ ref, nodeVar, matches, missing: !matches.length });
  }
  return res;
}
function inheritedFrom(pathNames) {
  // statements found at pathNames inside applied groups
  const out = [];
  for (const rg of resolvedGroups()) for (const g of rg.matches) {
    let cur = g.node;
    let ok = true;
    for (const pn of pathNames) { const nx = kids(cur).find(c => !c.cm && pathStr(c) === pn); if (!nx) { ok = false; break; } cur = nx; }
    if (ok) for (const c of kids(cur)) if (!c.cm) out.push({ group: g.name, node: c, nodeVar: rg.nodeVar });
  }
  return out;
}

/* ---------- object resolution ---------- */
function zoneOfAddressBook() {}
let ADDR_CACHE = { rev: -1, list: null, idx: null };
function allAddressEntries() {
  if (ADDR_CACHE.rev === TREE_REV && ADDR_CACHE.list) return ADDR_CACHE.list;
  const out = allAddressEntriesUncached();
  const idx = new Map();
  for (const e of out) { const k = e.book + '\u0000' + e.name; if (!idx.has(k)) idx.set(k, e); if (!idx.has('\u0001' + e.name)) idx.set('\u0001' + e.name, e); }
  ADDR_CACHE = { rev: TREE_REV, list: out, idx };
  return out;
}
function allAddressEntriesUncached() {
  const out = [];
  for (const b of M.addressBooks(S.tree)) {
    for (const a of kids(b.node)) {
      if (a.cm) continue;
      if (kw(a) === 'address') out.push({ kind: 'address', book: b.name, zone: b.zone, name: M.nm(a), node: a, value: M.addressValue(a) });
      if (kw(a) === 'address-set') out.push({ kind: 'set', book: b.name, zone: b.zone, name: M.nm(a), node: a });
    }
  }
  return out;
}
function setMembers(setNode) {
  const out = [];
  for (const c of kids(setNode)) {
    if (c.cm) continue;
    if (kw(c) === 'address' || kw(c) === 'address-set') out.push({ type: kw(c), name: M.vals(c).join(' ') });
  }
  if (!setNode.b) return out;
  return out;
}
function visibleBooks(fromZone, toZone) {
  // address books visible to a policy: global + attached books of the zones
  const books = ['global'];
  const zones = M.path(S.tree, ['security', 'zones']);
  for (const z of [fromZone, toZone]) {
    if (!z) continue;
    const zn = M.childrenNamed(zones, 'security-zone').find(x => M.nm(x) === z);
    if (!zn) continue;
    const att = M.child(zn, 'address-book') ? null : null;
    const ab = kids(zn).find(c => !c.cm && kw(c) === 'address-book');
    if (ab && !ab.b && M.vals(ab).length) books.push(M.vals(ab)[0]);
    else if (ab) books.push(z);
  }
  return books;
}
function resolveAddress(name, fromZone, toZone, depth, seen) {
  depth = depth || 0; seen = seen || new Set();
  if (name === 'any') return { text: 'any', kind: 'any' };
  if (name === 'any-ipv4' || name === 'any-ipv6') return { text: name, kind: 'any' };
  if (/^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(name) || /^[0-9a-f:]+\/\d+$/i.test(name) && name.includes(':')) return { text: name, kind: 'literal' };
  const entries = allAddressEntries();
  const books = visibleBooks(fromZone, toZone);
  let found = null;
  for (const b of books) { found = ADDR_CACHE.idx.get(b + '\u0000' + name); if (found) break; }
  if (!found) {
    const elsewhere = ADDR_CACHE.idx.get('\u0001' + name);
    return { text: elsewhere ? 'unresolved in this zone (defined in address book ' + elsewhere.book + ')' : 'unresolved', kind: 'unresolved' };
  }
  if (found.kind === 'address') return { text: found.value || '(no value)', kind: 'address', entry: found };
  if (depth > 8 || seen.has(found.book + '/' + name)) return { text: 'nested too deeply or loop', kind: 'unresolved' };
  const path = new Set(seen); path.add(found.book + '/' + name);
  const members = setMembers(found.node).map(m => ({ name: m.name, res: resolveAddress(m.name, fromZone, toZone, depth + 1, path) }));
  return { text: members.map(m => m.name + ' = ' + m.res.text).join('; ') || '(empty set)', kind: 'set', entry: found, members };
}
// Unknown predefined applications are shown without protocol or port details.
const PREDEF = {
  'junos-http': 'tcp/80', 'junos-https': 'tcp/443', 'junos-ssh': 'tcp/22', 'junos-telnet': 'tcp/23', 'junos-ftp': 'tcp/21',
  'junos-smtp': 'tcp/25', 'junos-dns-udp': 'udp/53', 'junos-dns-tcp': 'tcp/53', 'junos-ntp': 'udp/123', 'junos-syslog': 'udp/514',
  'junos-icmp-all': 'icmp', 'junos-icmp-ping': 'icmp echo-request', 'junos-ping': 'icmp', 'junos-bgp': 'tcp/179', 'junos-ldap': 'tcp/389',
  'junos-smb': 'tcp/139, tcp/445', 'junos-ike': 'udp/500', 'junos-dhcp-client': 'udp/68', 'junos-dhcp-server': 'udp/67', 'junos-pop3': 'tcp/110',
  'junos-imap': 'tcp/143', 'junos-imaps': 'tcp/993', 'junos-tftp': 'udp/69', 'junos-radius': 'udp/1812', 'junos-tacacs': 'tcp/49',
  'junos-gre': 'gre', 'junos-ospf': 'ospf', 'junos-lpr': 'tcp/515', 'junos-nntp': 'tcp/119', 'junos-pptp': 'tcp/1723',
  'junos-rtsp': 'tcp/554', 'junos-sqlnet-v2': 'tcp/1521', 'junos-sip': 'udp/5060 tcp/5060', 'junos-sccp': 'tcp/2000', 'junos-talk': 'udp/517, tcp/517',
  'junos-sql-monitor': 'udp/1434', 'junos-msn': 'tcp/1863', 'junos-aol': 'tcp/5190-5193', 'junos-finger': 'tcp/79', 'junos-gopher': 'tcp/70',
  'junos-who': 'udp/513', 'junos-x-windows': 'tcp/6000-6063', 'junos-icmp6-all': 'icmpv6', 'junos-nfsd-tcp': 'tcp/2049', 'junos-nfsd-udp': 'udp/2049',
  'junos-netbios-session': 'tcp/139',
};
function appDefs() {
  const apps = M.path(S.tree, ['applications']);
  return apps ? kids(apps).filter(c => !c.cm) : [];
}
function appValue(a) {
  if (!a.b) return M.vals(a).join(' ') || '(defined, no details)';
  const parts = [];
  for (const c of kids(a)) {
    if (c.cm) continue;
    if (kw(c) === 'term') parts.push('term ' + M.nm(c) + ': ' + (c.b ? kids(c).filter(k => !k.cm).map(pathStr).join(', ') : M.vals(c).slice(1).join(' ')));
    else parts.push(pathStr(c));
  }
  return parts.join('; ');
}
function appPretty(a) {
  return appValue(a).replace(/(^|[\s;,:])protocol ([\w-]+)[;,]? destination-port ([\w-]+)/g, '$1$2/$3');
}
/* One object per line, set members indented under the set name. */
function objLines(name, res, indent) {
  const pad = '    '.repeat(indent || 0);
  if (res.members && res.members.length) return [pad + name + ':'].concat(...res.members.map(m => objLines(m.name, m.res, (indent || 0) + 1)));
  if (res.kind === 'any' || res.kind === 'literal') return [pad + name];
  return [pad + name + ' (' + res.text.replace(/ \(predefined\)$/, '') + ')'];
}
function resolveApp(name, depth, seen) {
  depth = depth || 0; seen = seen || new Set();
  if (name === 'any') return { text: 'any', kind: 'any' };
  const defs = appDefs();
  const a = defs.find(d => kw(d) === 'application' && M.nm(d) === name);
  if (a) return { text: appPretty(a), kind: 'app' };
  const s = defs.find(d => kw(d) === 'application-set' && M.nm(d) === name);
  if (s) {
    if (depth > 8 || seen.has(name)) return { text: 'nested too deeply or loop', kind: 'unresolved' };
    const path = new Set(seen); path.add(name);
    const mem = [];
    for (const c of kids(s)) { if (c.cm) continue; if (kw(c) === 'application' || kw(c) === 'application-set') mem.push(M.vals(c).join(' ')); }
    const members = mem.map(m => ({ name: m, res: resolveApp(m, depth + 1, path) }));
    return { text: members.map(m => m.name + ' = ' + m.res.text).join('; ') || '(empty set)', kind: 'set', members };
  }
  if (/^junos-/.test(name)) return PREDEF[name] ? { text: PREDEF[name] + ' (predefined)', kind: 'predef' } : { text: 'predefined junos-* application (details not in this tool)', kind: 'predef-unknown' };
  return { text: 'unresolved', kind: 'unresolved' };
}
function objHtml(name, res) {
  const cls = res.kind === 'unresolved' ? 'unres' : 'obj';
  return '<span class="' + cls + '" data-tip="' + esc(name + ': ' + res.text) + '">' + esc(name) + '</span>';
}
function addrListHtml(list, from, to) {
  if (!list.length) return '<span class="muted">(none)</span>';
  return list.map(n => objHtml(n, resolveAddress(n, from, to))).join('<br>');
}
function appListHtml(list) {
  if (!list.length) return '<span class="muted">(none)</span>';
  return list.map(n => objHtml(n, resolveApp(n))).join('<br>');
}

/* ---------- tables ---------- */
function tableHtml(id, cols, rows, opts) {
  opts = opts || {};
  const f = (S.filters[id] || '').toLowerCase();
  let data = rows.map((r, i) => ({ r, i }));
  if (f) data = data.filter(x => cols.some(c => String(c.text ? c.text(x.r) : '').toLowerCase().includes(f)));
  const so = S.sort[id];
  if (so) {
    const c = cols[so.col];
    data.sort((a, b) => { const va = String(c.text(a.r)), vb = String(c.text(b.r)); const na = parseFloat(va), nb = parseFloat(vb); const cmp = (!isNaN(na) && !isNaN(nb) && /^\d/.test(va) && /^\d/.test(vb)) ? na - nb : va.localeCompare(vb); return so.dir * cmp; });
  }
  const lim = opts.limit || 500;
  const page = S.pages && S.pages[id] || 0;
  const slice = data.slice(page * lim, page * lim + lim);
  let h = '<div class="toolbar"><input type="search" placeholder="Filter…" data-filter="' + id + '" value="' + esc(S.filters[id] || '') + '"> <span class="muted small">' + data.length + ' row' + (data.length === 1 ? '' : 's') + (data.length !== rows.length ? ' of ' + rows.length : '') + '</span>';
  if (data.length > lim) h += ' <button data-page="' + id + '" data-d="-1"' + (page === 0 ? ' disabled' : '') + '>Previous</button> <span class="small">page ' + (page + 1) + ' of ' + Math.ceil(data.length / lim) + '</span> <button data-page="' + id + '" data-d="1"' + ((page + 1) * lim >= data.length ? ' disabled' : '') + '>Next</button>';
  if (opts.extra) h += opts.extra;
  h += '</div><div class="tblwrap"><table id="tbl-' + id + '"><thead><tr>' + cols.map((c, ci) => '<th data-sort="' + id + '" data-col="' + ci + '">' + esc(c.title) + (so && so.col === ci ? (so.dir > 0 ? ' ▲' : ' ▼') : '') + '</th>').join('') + '</tr></thead><tbody>';
  for (const x of slice) {
    const cls = (x.r._cls || '');
    h += '<tr class="' + cls + '"' + (x.r._id != null ? ' data-rowid="' + x.r._id + '"' : '') + '>' + cols.map(c => '<td>' + c.html(x.r) + '</td>').join('') + '</tr>';
  }
  if (!slice.length) h += '<tr><td colspan="' + cols.length + '" class="muted">No rows.</td></tr>';
  h += '</tbody></table></div>';
  return h;
}
