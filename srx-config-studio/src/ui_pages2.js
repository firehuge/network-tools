function zoneMembership() {
  const map = new Map();
  const zones = M.path(S.tree, ['security', 'zones']);
  for (const z of kids(zones).filter(c => !c.cm && (kw(c) === 'security-zone' || kw(c) === 'functional-zone'))) {
    const ifc = kids(z).find(c => !c.cm && kw(c) === 'interfaces');
    if (!ifc) continue;
    const names = ifc.b ? kids(ifc).filter(c => !c.cm).map(pathStr) : M.vals(ifc);
    for (const n of names) { if (!map.has(n)) map.set(n, []); map.get(n).push({ zone: M.nm(z) || kw(z), node: z }); }
  }
  return map;
}
function viewInterfaces() {
  const ifs = M.path(S.tree, ['interfaces']);
  const zm = zoneMembership();
  const rows = [];
  for (const i of kids(ifs).filter(c => !c.cm)) {
    const units = M.childrenNamed(i, 'unit');
    const base = { ifn: pathStr(i), node: i, desc: M.leafVal(i, 'description'), disabled: kids(i).some(c => kw(c) === 'disable') };
    if (!units.length) rows.push(Object.assign({ unit: '', ips: [], vlan: '', zone: (zm.get(pathStr(i)) || []).map(z => z.zone).join(', '), unode: null }, base, { _cls: rowCls(i) }));
    for (const u of units) {
      const ips = [];
      for (const fam of M.childrenNamed(u, 'family')) {
        const fams = fam.k.length > 1 ? [fam] : kids(fam).filter(c => !c.cm);
        for (const f of fams) {
          const fname = fam.k.length > 1 ? fam.k[1].v : kw(f);
          const target = fam.k.length > 1 ? fam : f;
          for (const a of kids(target).filter(c => !c.cm && kw(c) === 'address')) ips.push({ fam: fname, addr: M.vals(a).join(' '), node: a });
          if (kids(target).some(c => kw(c) === 'dhcp')) ips.push({ fam: fname, addr: 'dhcp', node: null });
          const v = kids(target).find(c => kw(c) === 'vlan');
          if (v) ips.push({ fam: '', addr: 'vlan members: ' + (v.b ? kids(v).map(x => M.vals(x).join(' ') || pathStr(x)).join(', ') : M.vals(v).join(' ')), node: null });
        }
      }
      const uname = pathStr(i) + '.' + M.nm(u);
      rows.push(Object.assign({ unit: M.nm(u), unode: u, udesc: M.leafVal(u, 'description'), ips, vlan: M.leafVal(u, 'vlan-id') || '', zone: (zm.get(uname) || []).map(z => z.zone).join(', ') }, base, { _cls: rowCls(u) || rowCls(i) }));
    }
  }
  const cols = [
    { title: 'Interface', text: r => r.ifn, html: r => '<b>' + esc(r.ifn) + '</b>' + (r.disabled ? ' <span class="tag deny">disabled</span>' : '') + chgTag(r.node) },
    { title: 'Unit', text: r => r.unit, html: r => esc(r.unit) + (r.unode ? chgTag(r.unode) : '') },
    { title: 'Description', text: r => r.udesc || r.desc || '', html: r => esc([r.desc, r.udesc].filter(Boolean).join(' / ')) + ' <button class="small" data-act="if-desc" data-id="' + (r.unode || r.node).id + '">Edit</button>' },
    { title: 'VLAN', text: r => r.vlan, html: r => esc(r.vlan) },
    { title: 'Addresses / members', text: r => r.ips.map(x => x.addr).join(' '), html: r => r.ips.map(x => esc(x.fam + ' ' + x.addr) + (x.node ? ' <button class="small" data-act="if-ip" data-id="' + x.node.id + '">Edit</button>' : '')).join('<br>') + (r.unode ? ' <button class="small" data-act="if-addip" data-id="' + r.unode.id + '">Add IP</button>' : '') },
    { title: 'Zone', text: r => r.zone, html: r => esc(r.zone) },
    { title: '', text: () => '', html: r => '<button data-act="raw-edit" data-id="' + r.node.id + '">Edit raw</button>' },
  ];
  let h = '<h2>Interfaces</h2>' + tableHtml('interfaces', cols, rows);
  const inh = inheritedFrom(['interfaces']);
  if (inh.length) h += '<h3>Inherited from groups (read-only)</h3>' + inh.map(x => '<div class="small"><span class="tag inh">group ' + esc(x.group) + '</span></div><pre>' + subtreeHtml(x.node) + '</pre>').join('');
  const vl = M.path(S.tree, ['vlans']);
  if (vl) h += '<h3>VLANs</h3><pre>' + subtreeHtml(vl) + '</pre>';
  return h;
}

function hitList(n) {
  const out = [];
  const hit = kids(n).find(c => !c.cm && kw(c) === 'host-inbound-traffic');
  if (hit) for (const c of kids(hit)) {
    if (c.cm) continue;
    if (c.b) for (const x of kids(c)) out.push(kw(c) + ' ' + pathStr(x));
    else out.push(pathStr(c));
  }
  return out;
}
function viewZones() {
  const zones = M.path(S.tree, ['security', 'zones']);
  const rows = kids(zones).filter(c => !c.cm).map(z => {
    const ifc = kids(z).find(c => !c.cm && kw(c) === 'interfaces');
    const names = ifc ? (ifc.b ? kids(ifc).filter(c => !c.cm).map(pathStr) : M.vals(ifc)) : [];
    const ifHits = [];
    if (ifc && ifc.b) for (const x of kids(ifc)) if (x.b) for (const hh of hitList(x)) ifHits.push(pathStr(x) + ': ' + hh);
    return { node: z, name: M.nm(z) || kw(z), ifs: names, hit: hitList(z), ifHits, screen: M.leafVal(z, 'screen'), _cls: rowCls(z) };
  });
  const cols = [
    { title: 'Zone', text: r => r.name, html: r => '<b>' + esc(r.name) + '</b>' + chgTag(r.node) },
    { title: 'Interfaces', text: r => r.ifs.join(' '), html: r => esc(r.ifs.join(', ')) },
    { title: 'Host inbound traffic', text: r => r.hit.join(' '), html: r => esc(r.hit.join(', ')) + (r.ifHits.length ? '<div class="small muted">' + esc(r.ifHits.join('; ')) + '</div>' : '') + ' <button class="small" data-act="zone-hit" data-id="' + r.node.id + '">Edit</button>' },
    { title: 'Screen', text: r => r.screen || '', html: r => esc(r.screen || '') },
    { title: '', text: () => '', html: r => '<button data-act="zone-if" data-id="' + r.node.id + '">Interfaces…</button> <button data-act="raw-edit" data-id="' + r.node.id + '">Edit raw</button>' },
  ];
  return '<h2>Zones</h2>' + tableHtml('zones', cols, rows);
}

function routeRows() {
  const rows = [];
  const collect = (ro, ri) => {
    const st = M.child(ro, 'static');
    for (const r of M.childrenNamed(st, 'route')) {
      let nh = [];
      if (!r.b) nh = M.vals(r).slice(1);
      else for (const c of kids(r)) if (!c.cm) nh.push(pathStr(c) + (c.b ? ' { ' + kids(c).map(pathStr).join('; ') + ' }' : ''));
      rows.push({ ri, node: r, dest: M.nm(r), nh: nh.join('; '), _cls: rowCls(r) });
    }
  };
  const ro = M.path(S.tree, ['routing-options']);
  if (ro) collect(ro, 'inet.0 (default)');
  for (const ri of kids(M.path(S.tree, ['routing-instances'])).filter(c => !c.cm)) { const r2 = M.child(ri, 'routing-options'); if (r2) collect(r2, pathStr(ri)); }
  return rows;
}
function viewRoutes() {
  const rows = routeRows();
  const cols = [
    { title: 'Routing instance', text: r => r.ri, html: r => esc(r.ri) },
    { title: 'Destination', text: r => r.dest, html: r => '<b>' + esc(r.dest) + '</b>' + chgTag(r.node) + (r.node.i ? ' <span class="tag">inactive</span>' : '') },
    { title: 'Next hop / action', text: r => r.nh, html: r => esc(r.nh) },
    { title: '', text: () => '', html: r => '<span class="row-actions"><button data-act="route-edit" data-id="' + r.node.id + '">Edit</button> <button data-act="route-del" data-id="' + r.node.id + '">Delete</button></span>' },
  ];
  return '<h2>Static Routes</h2><div class="toolbar"><button class="primary" data-act="route-add">Add static route</button></div>' + tableHtml('routes', cols, rows);
}
function viewRouting() {
  let h = '<h2>BGP / OSPF / Routing Instances</h2>';
  const pr = M.path(S.tree, ['protocols']);
  for (const p of ['bgp', 'ospf', 'ospf3', 'rip', 'isis']) {
    const n = M.child(pr, p);
    if (!n) continue;
    h += '<h3>' + p.toUpperCase() + '</h3>';
    if (p === 'bgp') {
      const rows = [];
      for (const g of M.childrenNamed(n, 'group')) for (const nb of M.childrenNamed(g, 'neighbor')) rows.push({ g: M.nm(g), type: M.leafVal(g, 'type') || '', peer: M.leafVal(g, 'peer-as') || M.leafVal(n, 'peer-as') || '', nb: M.nm(nb), desc: M.leafVal(nb, 'description') || '', las: M.leafVal(n, 'local-as') || '', _cls: rowCls(nb) });
      h += tableHtml('bgp', [
        { title: 'Group', text: r => r.g, html: r => esc(r.g) }, { title: 'Type', text: r => r.type, html: r => esc(r.type) },
        { title: 'Neighbor', text: r => r.nb, html: r => esc(r.nb) }, { title: 'Peer AS', text: r => r.peer, html: r => esc(r.peer) },
        { title: 'Description', text: r => r.desc, html: r => esc(r.desc) }], rows);
    }
    h += '<details><summary>Full ' + p + ' configuration</summary><pre>' + subtreeHtml(n) + '</pre></details>';
  }
  const ris = M.path(S.tree, ['routing-instances']);
  h += '<h3>Routing instances</h3>';
  if (ris) h += tableHtml('ri', [{ title: 'Instance', text: r => pathStr(r), html: r => '<b>' + esc(pathStr(r)) + '</b>' }, { title: 'Type', text: r => M.leafVal(r, 'instance-type') || '', html: r => esc(M.leafVal(r, 'instance-type') || '') }, { title: 'Interfaces', text: r => M.leafVals(r, 'interface').join(' '), html: r => esc(M.leafVals(r, 'interface').join(', ')) }, { title: '', text: () => '', html: r => '<button data-act="raw-edit" data-id="' + r.id + '">Edit raw</button>' }], kids(ris).filter(c => !c.cm));
  else h += '<p class="muted">None.</p>';
  const ro = M.path(S.tree, ['routing-options']);
  if (ro) h += '<h3>Routing options</h3><pre>' + subtreeHtml(ro) + '</pre>';
  return h;
}
function viewDhcp() {
  let h = '<h2>DHCP</h2><p class="small muted">View only. To change DHCP settings, use the raw-text editor on Raw Config or Other Config.</p>';
  const aa = M.path(S.tree, ['access', 'address-assignment']);
  const ls = M.path(S.tree, ['system', 'services', 'dhcp-local-server']);
  const legacy = M.path(S.tree, ['system', 'services', 'dhcp']);
  if (ls) h += '<h3>DHCP local server</h3><pre>' + subtreeHtml(ls) + '</pre>';
  if (aa) h += '<h3>Address assignment pools</h3><pre>' + subtreeHtml(aa) + '</pre>';
  if (legacy) h += '<h3>Legacy DHCP server</h3><pre>' + subtreeHtml(legacy) + '</pre>';
  if (!aa && !ls && !legacy) h += '<p class="muted">No DHCP configuration.</p>';
  return h;
}
function viewVpn() {
  let h = '<h2>VPN (IKE / IPsec)</h2><p class="small muted">View only. To change VPN settings, use Edit raw on a VPN or the raw-text editor on Raw Config or Other Config.</p>';
  const ike = M.path(S.tree, ['security', 'ike']), ipsec = M.path(S.tree, ['security', 'ipsec']);
  const sect = (title, nodes) => { h += '<h3>' + title + '</h3>' + (nodes.length ? '<pre>' + nodes.map(subtreeHtml).join('\n') + '</pre>' : '<p class="muted">None.</p>'); };
  sect('IKE proposals', M.childrenNamed(ike, 'proposal'));
  sect('IKE policies', M.childrenNamed(ike, 'policy'));
  sect('IKE gateways', M.childrenNamed(ike, 'gateway'));
  sect('IPsec proposals', M.childrenNamed(ipsec, 'proposal'));
  sect('IPsec policies', M.childrenNamed(ipsec, 'policy'));
  const vpns = M.childrenNamed(ipsec, 'vpn');
  h += '<h3>IPsec VPNs</h3>';
  if (vpns.length) h += tableHtml('vpn', [
    { title: 'VPN', text: v => M.nm(v), html: v => '<b>' + esc(M.nm(v)) + '</b>' + (v.i ? ' <span class="tag">inactive</span>' : '') },
    { title: 'Gateway', text: v => { const i = M.child(v, 'ike'); return (i && M.leafVal(i, 'gateway')) || ''; }, html: v => { const i = M.child(v, 'ike'); return esc((i && M.leafVal(i, 'gateway')) || ''); } },
    { title: 'IPsec policy', text: v => { const i = M.child(v, 'ike'); return (i && M.leafVal(i, 'ipsec-policy')) || ''; }, html: v => { const i = M.child(v, 'ike'); return esc((i && M.leafVal(i, 'ipsec-policy')) || ''); } },
    { title: 'Bind interface (st0)', text: v => M.leafVal(v, 'bind-interface') || '', html: v => esc(M.leafVal(v, 'bind-interface') || '') },
    { title: 'Traffic selectors', text: v => M.childrenNamed(v, 'traffic-selector').map(pathStr).join(' '), html: v => M.childrenNamed(v, 'traffic-selector').map(ts => esc(M.nm(ts) + ': ' + kids(ts).map(pathStr).join(', '))).join('<br>') },
    { title: '', text: () => '', html: v => '<button data-act="raw-edit" data-id="' + v.id + '">Edit raw</button>' }], vpns);
  else h += '<p class="muted">None.</p>';
  return h;
}
function viewDevice() {
  const sys = M.path(S.tree, ['system']);
  let h = '<h2>Device</h2><div class="toolbar"><button data-act="edit-hostname">Edit hostname</button> <button data-act="edit-dns">Edit DNS servers</button> <button data-act="edit-ntp">Edit NTP servers</button> <button data-act="edit-syslog">Add syslog host</button></div>';
  const part = (title, n) => '<h3>' + title + '</h3>' + (n ? '<pre>' + subtreeHtml(n) + '</pre>' : '<p class="muted">Not configured.</p>');
  if (sys) {
    h += part('System', { cm: false, k: sys.k, b: true, i: sys.i, p: sys.p, a: null, c: kids(sys).filter(c => !['login'].includes(kw(c))) });
  }
  const inh = inheritedFrom(['system']);
  if (inh.length) h += '<h3>Inherited system settings (read-only)</h3>' + inh.map(x => '<div><span class="tag inh">group ' + esc(x.group) + (x.nodeVar ? ' (${node})' : '') + '</span> <a href="#" data-view="groups">open groups</a></div><pre>' + subtreeHtml(x.node) + '</pre>').join('');
  h += part('SNMP', M.path(S.tree, ['snmp']));
  return h;
}
function viewUsers() {
  const login = M.path(S.tree, ['system', 'login']);
  const users = M.childrenNamed(login, 'user').map(u => ({ node: u, name: M.nm(u), cls: M.leafVal(u, 'class') || '', uid: M.leafVal(u, 'uid') || '', _cls: rowCls(u) }));
  let h = '<h2>Users &amp; Login Classes</h2>' + tableHtml('users', [
    { title: 'User', text: r => r.name, html: r => '<b>' + esc(r.name) + '</b>' + chgTag(r.node) },
    { title: 'Class', text: r => r.cls, html: r => esc(r.cls) }, { title: 'UID', text: r => r.uid, html: r => esc(r.uid) },
    { title: 'Authentication', text: () => '', html: r => { const a = M.child(r.node, 'authentication'); return a ? subtreeHtml(a).replace(/\n/g, '<br>') : ''; } },
    { title: '', text: () => '', html: r => '<button data-act="raw-edit" data-id="' + r.node.id + '">Edit raw</button>' }], users);
  const classes = M.childrenNamed(login, 'class');
  h += '<h3>Login classes</h3>' + (classes.length ? '<pre>' + classes.map(subtreeHtml).join('\n') + '</pre>' : '<p class="muted">No custom classes.</p>');
  const ra = M.path(S.tree, ['system', 'root-authentication']);
  h += '<h3>Root authentication</h3>' + (ra ? '<pre>' + subtreeHtml(ra) + '</pre>' : '<p class="muted">Not configured.</p>');
  return h;
}
function viewScreens() {
  const s = M.path(S.tree, ['security', 'screen']);
  return '<h2>Screens</h2>' + (s ? '<pre>' + subtreeHtml(s) + '</pre>' : '<p class="muted">No screens configured.</p>');
}
function viewGroups() {
  const groups = groupList();
  let h = '<h2>Groups</h2><p class="small muted">Configuration inherited from groups is shown as inherited and read-only in the other views. Groups are exported exactly as they are in the file; inherited statements are never copied into the main configuration.</p>';
  const rg = resolvedGroups();
  h += '<h3>apply-groups</h3>' + (rg.length ? '<ul>' + rg.map(r => '<li>' + esc(r.ref) + (r.nodeVar ? ' (resolves to node0 or node1 depending on the cluster node)' : '') + ': ' + (r.missing ? '<span class="unres">no matching group in this file</span>' : 'matches ' + r.matches.map(m => esc(m.name)).join(', ')) + '</li>').join('') + '</ul>' : '<p class="muted">No top-level apply-groups.</p>');
  const nested = [];
  (function w(ch, p) { for (const n of ch) { if (n.cm) continue; const q = p.concat([pathStr(n)]); if ((kw(n) === 'apply-groups' || kw(n) === 'apply-groups-except') && p.length) nested.push(q.join(' > ')); if (n.c) w(n.c, q); } })(S.tree.children, []);
  if (nested.length) h += '<div class="banner warn">apply-groups or apply-groups-except is also used inside the hierarchy: ' + nested.map(esc).join('; ') + '. Inheritance at those levels is preserved but not expanded in the views.</div>';
  for (const g of groups) h += '<h3 id="grp-' + esc(g.name) + '">group ' + esc(g.name) + '</h3><pre>' + subtreeHtml(g.node) + '</pre><button data-act="raw-edit" data-id="' + g.node.id + '">Edit raw</button>';
  if (!groups.length) h += '<p class="muted">No groups.</p>';
  return h;
}
function treeHtml(children, depth) {
  let h = '';
  for (const n of children) {
    if (n.cm) { h += '<div class="leaf muted">' + esc(n.text) + chgTag(n) + '</div>'; continue; }
    const flags = (n.i ? '<span class="tag">inactive</span> ' : '') + (n.p ? '<span class="tag">protect</span> ' : '') + chgTag(n);
    const btn = ' <button class="small" data-act="raw-edit" data-id="' + n.id + '">edit</button>';
    if (n.b) h += '<details' + (depth < 1 ? ' open' : '') + '><summary>' + flags + esc((n.i ? 'inactive: ' : '') + pathStr(n)) + btn + '</summary>' + treeHtml(kids(n), depth + 1) + '</details>';
    else h += '<div class="leaf">' + flags + stmtHtml(n) + ';' + btn + '</div>';
  }
  return h;
}
function viewOther() {
  const others = S.tree.children.filter(n => n.cm || !MODELED_TOP.has(kw(n)));
  let h = '<h2>Other Config</h2><p class="small muted">Top-level sections that the GUI views do not model. They stay in the configuration tree and are exported unchanged. Use the raw editor to change them.</p>';
  if (!others.length) h += '<p class="muted">Every top-level section appears in a view.</p>';
  for (const n of others) h += '<div class="card"><pre>' + subtreeHtml(n) + '</pre>' + (n.cm ? '' : '<button data-act="raw-edit" data-id="' + n.id + '">Edit raw</button>') + '</div>';
  h += '<h3>Full tree</h3><div class="tree card">' + treeHtml(S.tree.children, 0) + '</div>';
  return h;
}
function viewRaw() {
  const fmt = S.rawFmt || S.format;
  const text = fmt === 'set' ? E.serSet(S.tree) : E.serCurly(S.tree);
  const q = S.rawSearch || '';
  let body = esc(maskText(text));
  let count = 0;
  if (q) {
    const re = new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi');
    body = body.replace(re, m => { count++; return '<mark>' + m + '</mark>'; });
  }
  return '<h2>Raw Config</h2><div class="toolbar"><select id="rawFmt"><option value="curly"' + (fmt !== 'set' ? ' selected' : '') + '>Curly-brace</option><option value="set"' + (fmt === 'set' ? ' selected' : '') + '>Set</option></select> <input type="search" id="rawSearch" placeholder="Search…" value="' + esc(q) + '"> <span class="muted small">' + (q ? count + ' match' + (count === 1 ? '' : 'es') : '') + '</span> <button data-act="raw-edit-root">Edit whole configuration</button></div><pre id="rawpre">' + body + '</pre>';
}
function searchAll(q) {
  const out = [];
  const ql = q.toLowerCase();
  (function w(ch, p) {
    for (const n of ch) {
      const txt = n.cm ? n.text : subtreeText(n).split('\n')[0];
      const qp = p.concat([n.cm ? '' : pathStr(n)]);
      if (maskText(txt + ' ' + (n.a || '')).toLowerCase().includes(ql)) out.push({ path: qp.filter(Boolean).join(' > '), text: n.cm ? n.text : (n.b ? (n.i ? 'inactive: ' : '') + pathStr(n) + ' { … }' : subtreeText(n)), node: n });
      if (n.c && out.length < 2000) w(n.c, qp);
    }
  })(S.tree.children, []);
  return out;
}
function viewSearch() {
  const q = S.search || '';
  let h = '<h2>Search</h2><div class="toolbar"><input type="search" id="globalSearch" placeholder="Search the whole configuration" value="' + esc(q) + '" style="min-width:320px"></div>';
  if (q) {
    const res = searchAll(q);
    h += '<p class="muted small">' + res.length + ' match' + (res.length === 1 ? '' : 'es') + '</p><div class="tblwrap"><table><thead><tr><th>Path</th><th>Statement</th><th></th></tr></thead><tbody>' + res.slice(0, 500).map(r => '<tr><td class="small">' + esc(r.path) + '</td><td><code>' + esc(maskText(r.text)) + '</code></td><td>' + (r.node.cm ? '' : '<button data-act="raw-edit" data-id="' + r.node.id + '">Edit raw</button>') + '</td></tr>').join('') + '</tbody></table></div>';
  }
  return h;
}
