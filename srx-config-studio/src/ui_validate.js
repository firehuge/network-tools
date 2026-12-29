function validIp(s) {
  if (s.includes(':')) return /^[0-9a-f:.]+$/i.test(s) && (s.match(/:/g) || []).length >= 2;
  const p = s.split('.');
  return p.length === 4 && p.every(x => /^\d{1,3}$/.test(x) && +x <= 255);
}
function validPrefix(s) {
  const i = s.lastIndexOf('/');
  if (i < 0) return validIp(s);
  const ip = s.slice(0, i), l = s.slice(i + 1);
  if (!/^\d{1,3}$/.test(l)) return false;
  return validIp(ip) && +l <= (ip.includes(':') ? 128 : 32);
}
function ipToInt(ip) { const p = ip.split('.').map(Number); return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]; }
function validName(s) { return /^[A-Za-z0-9_][A-Za-z0-9_.\-\/]*$/.test(s) && s.length <= 63; }

function validate() {
  const out = [];
  const add = (level, where, msg) => out.push({ level, where, msg });
  const t = S.tree;
  const zones = M.childrenNamed(M.path(t, ['security', 'zones']), 'security-zone').map(z => M.nm(z));
  const zoneSet = new Set(zones.concat(['any', 'junos-host']));
  // duplicate zones
  const seenZ = new Set(); for (const z of zones) { if (seenZ.has(z)) add('error', 'zones', 'Duplicate zone name ' + z); seenZ.add(z); }
  // interface in multiple zones
  for (const [ifn, zs] of zoneMembership()) if (zs.length > 1) add('error', 'zones', 'Interface ' + ifn + ' is in more than one zone: ' + zs.map(z => z.zone).join(', '));
  // address duplicates per book and values
  for (const b of M.addressBooks(t)) {
    const seen = new Set();
    for (const a of kids(b.node)) {
      if (a.cm || !['address', 'address-set'].includes(kw(a))) continue;
      const key = kw(a) + ' ' + M.nm(a);
      if (seen.has(M.nm(a))) add('error', 'address book ' + b.name, 'Duplicate name ' + M.nm(a));
      seen.add(M.nm(a));
      if (!validName(M.nm(a))) add('warning', 'address book ' + b.name, 'Unusual name "' + M.nm(a) + '" (Junos names start with a letter, number or underscore and are limited in length)');
      if (kw(a) === 'address') {
        const v = M.addressValue(a);
        const first = v.split(' ')[0];
        if (/^[\d.]+(\/\d+)?$/.test(first) && !validPrefix(first)) add('error', 'address ' + M.nm(a), 'Invalid IP address or prefix: ' + first);
        if (/^\d+\.\d+\.\d+\.\d+\/\d+$/.test(first) && validPrefix(first)) {
          const [ip, l] = first.split('/'); const mask = +l === 0 ? 0 : (~0 << (32 - +l)) >>> 0;
          if (((ipToInt(ip) & mask) >>> 0) !== ipToInt(ip)) add('warning', 'address ' + M.nm(a), first + ' has host bits set beyond the prefix length');
        }
      }
      if (kw(a) === 'address-set') for (const m of setMembers(a)) {
        const r = resolveAddress(m.name, b.zone, null);
        if (r.kind === 'unresolved') add('error', 'address-set ' + M.nm(a), 'Member ' + m.name + ' is not defined in address book ' + b.name);
      }
    }
  }
  // applications
  const defs = appDefs();
  const seenA = new Set();
  for (const d of defs) {
    const n = M.nm(d);
    if (seenA.has(kw(d) + n)) add('error', 'applications', 'Duplicate ' + kw(d) + ' ' + n);
    seenA.add(kw(d) + n);
    const checkPorts = (txt) => { const m = /(?:source-port|destination-port) (\S+)/.exec(txt); if (m) { const mm = /^(\d+)(?:-(\d+))?;?$/.exec(m[1]); if (!mm || +mm[1] > 65535 || (mm[2] && (+mm[2] > 65535 || +mm[2] < +mm[1]))) add('error', 'application ' + n, 'Invalid port: ' + m[1]); } };
    if (kw(d) === 'application') { checkPorts(subtreeText(d).replace(/\n/g, ' ')); for (const c of kids(d)) checkPorts(pathStr(c)); }
    if (kw(d) === 'application-set') for (const c of kids(d)) if (!c.cm && ['application', 'application-set'].includes(kw(c))) { const r = resolveApp(M.vals(c).join(' ')); if (r.kind === 'unresolved') add('error', 'application-set ' + n, 'Member ' + M.vals(c).join(' ') + ' is not defined'); }
  }
  // policies
  const rows = M.policyRows(t);
  const byPair = new Map();
  for (const p of rows) {
    const where = (p.global ? 'global policy ' : p.from + ' > ' + p.to + ' policy ') + p.name;
    const pk = p.from + '|' + p.to;
    if (!byPair.has(pk)) byPair.set(pk, new Set());
    if (byPair.get(pk).has(p.name)) add('error', where, 'Duplicate policy name in this zone pair');
    byPair.get(pk).add(p.name);
    if (!validName(p.name)) add('warning', where, 'Unusual policy name');
    if (!p.action) add('error', where, 'Policy has no action (permit, deny, reject or tunnel)');
    if (!p.global) {
      if (!zoneSet.has(p.from)) add('error', where, 'From zone ' + p.from + ' is not defined');
      if (!zoneSet.has(p.to)) add('error', where, 'To zone ' + p.to + ' is not defined');
    }
    for (const a of p.src) { const r = resolveAddress(a, p.global ? null : p.from, p.global ? null : p.to); if (r.kind === 'unresolved') add('error', where, 'Source address ' + a + ' is ' + r.text); }
    for (const a of p.dst) { const r = resolveAddress(a, p.global ? null : p.from, p.global ? null : p.to); if (r.kind === 'unresolved') add('error', where, 'Destination address ' + a + ' is ' + r.text); }
    for (const a of p.app) { const r = resolveApp(a); if (r.kind === 'unresolved') add('error', where, 'Application ' + a + ' is not defined'); }
    if (p.sched) { const s = M.childrenNamed(M.path(t, ['schedulers']), 'scheduler').some(x => M.nm(x) === p.sched); if (!s) add('error', where, 'Scheduler ' + p.sched + ' is not defined'); }
    if (!p.src.length || !p.dst.length || !p.app.length) add('warning', where, 'Policy is missing source-address, destination-address or application (commit would fail)');
  }
  // shadowing (conservative: earlier active rule with any/any/any, or identical match, in same pair)
  const groupsP = new Map();
  for (const p of rows) { const k = p.from + '|' + p.to; if (!groupsP.has(k)) groupsP.set(k, []); groupsP.get(k).push(p); }
  const isAny = (l) => l.length === 1 && /^any$/.test(l[0]);
  const setCache = new Map();
  const asSet = (l) => { let x = setCache.get(l); if (!x) { x = new Set(l); setCache.set(l, x); } return x; };
  const includesAll = (a, b) => isAny(a) || (a.length >= b.length && b.every(x => asSet(a).has(x)));
  for (const [k, list] of groupsP) {
    for (let j = 1; j < list.length; j++) {
      const b = list[j]; if (b.inactive) continue;
      for (let i = 0; i < j; i++) {
        const a = list[i]; if (a.inactive) continue;
        if (includesAll(a.src, b.src) && includesAll(a.dst, b.dst) && includesAll(a.app, b.app) && (!a.sched || a.sched === b.sched) && !a.extras.some(x => /dynamic-application|source-identity|url-category/.test(x))) {
          add('warning', k.replace('|', ' > ') + ' policy ' + b.name, 'May be shadowed by earlier policy ' + a.name + ' (same or wider source, destination and application). Check before relying on this.');
          break;
        }
      }
    }
  }
  // routes
  for (const r of routeRows()) {
    if (!validPrefix(r.dest)) add('error', 'static route ' + r.dest, 'Invalid destination prefix');
    for (const nh of r.nh.split('; ')) { const m = /^next-hop (\S+)/.exec(nh); if (m && /^[\d.]+$/.test(m[1]) && !validIp(m[1])) add('error', 'static route ' + r.dest, 'Invalid next hop ' + m[1]); }
  }
  // interface addresses
  (function w(ch) { for (const n of ch) { if (n.cm) continue; if (kw(n) === 'address' && n.k.length > 1 && /^[\d.]+\//.test(n.k[1].v) && !validPrefix(n.k[1].v)) add('error', 'interface address', 'Invalid address ' + n.k[1].v); if (n.c) w(n.c); } })((M.path(t, ['interfaces']) || { c: [] }).c || []);
  // NAT rule duplicates
  const natSeen = new Set();
  for (const r of M.natRows(t)) { const k = r.kind + '/' + r.ruleSet + '/' + r.name; if (natSeen.has(k)) add('error', 'NAT ' + k, 'Duplicate NAT rule name'); natSeen.add(k); }
  return out;
}
function viewValidate() {
  const v = validate();
  let h = '<h2>Validation</h2><p class="small muted">Checks run on the current configuration, including your edits. Errors should be fixed before loading; warnings are advisory. Shadowing checks are conservative and may not catch every case.</p>';
  if (!v.length) return h + '<div class="banner ok">No problems found.</div>';
  h += '<div class="tblwrap"><table><thead><tr><th>Level</th><th>Where</th><th>Problem</th></tr></thead><tbody>' + v.map(i => '<tr><td>' + (i.level === 'error' ? '<span class="tag deny">error</span>' : '<span class="tag">warning</span>') + '</td><td>' + esc(i.where) + '</td><td>' + esc(i.msg) + '</td></tr>').join('') + '</tbody></table></div>';
  return h;
}

/* ---------- changes ---------- */
function lineDiff(a, b) {
  const A = a.split('\n'), B = b.split('\n');
  // trim common prefix/suffix then LCS on the middle (bounded)
  let s = 0; while (s < A.length && s < B.length && A[s] === B[s]) s++;
  let ea = A.length, eb = B.length; while (ea > s && eb > s && A[ea - 1] === B[eb - 1]) { ea--; eb--; }
  const out = [];
  for (let i = 0; i < s; i++) out.push([' ', A[i]]);
  const ma = A.slice(s, ea), mb = B.slice(s, eb);
  if (ma.length * mb.length > 4000000) { for (const l of ma) out.push(['-', l]); for (const l of mb) out.push(['+', l]); }
  else {
    const n = ma.length, m = mb.length;
    const dp = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
    for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = ma[i] === mb[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    let i = 0, j = 0;
    while (i < n && j < m) {
      if (ma[i] === mb[j]) { out.push([' ', ma[i]]); i++; j++; }
      else if (dp[i + 1][j] >= dp[i][j + 1]) out.push(['-', ma[i++]]); else out.push(['+', mb[j++]]);
    }
    while (i < n) out.push(['-', ma[i++]]);
    while (j < m) out.push(['+', mb[j++]]);
  }
  for (let i = ea; i < A.length; i++) out.push([' ', A[i]]);
  return out;
}
function viewChanges() {
  let h = '<h2>Changes</h2>';
  if (!DIFF.commands.length && E.serCurly(S.orig) === E.serCurly(S.tree)) return h + '<p class="muted">No changes. The configuration is the same as when it was loaded.</p>';
  const sc = E.selfCheck(S.orig, S.tree, DIFF.commands);
  h += sc.ok ? '<div class="banner ok">Self-check passed: applying the change commands to the loaded configuration reproduces the edited configuration.</div>' : '<div class="banner err">Self-check failed: ' + esc(maskText(sc.reason)) + ' Change-command export is blocked; the full-configuration exports are still available.</div>';
  h += '<h3>Junos change commands (' + DIFF.commands.length + ')</h3><pre>' + esc(maskText(DIFF.commands.join('\n'))) + '</pre>';
  if (DIFF.notes.length) h += '<div class="banner warn">' + DIFF.notes.map(x => esc(maskText(x))).join('<br>') + '</div>';
  const d = lineDiff(E.serCurly(S.orig), E.serCurly(S.tree));
  h += '<h3>Before / after (curly-brace)</h3><pre>' + d.filter((x, i) => x[0] !== ' ' || d.slice(Math.max(0, i - 2), i + 3).some(y => y[0] !== ' ')).map(x => '<span class="' + (x[0] === '+' ? 'diff-add' : x[0] === '-' ? 'diff-del' : 'muted') + '">' + x[0] + ' ' + esc(maskText(x[1])) + '</span>').join('\n') + '</pre>';
  return h;
}

/* ---------- export ---------- */
function download(name, content, type) {
  const blob = content instanceof Blob ? content : new Blob([content], { type: type || 'text/plain' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = name;
  document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}
function baseName() { const hn = hostname(); return ((hn && hn.name) || 'srx').replace(/[^\w.-]/g, '_'); }
function redactTree(tree) {
  const c = E.cloneTree(tree);
  const R = '<REDACTED>';
  const values = secretsOf([tree], null);
  // Include secrets from the originally loaded file when exporting the current configuration.
  if (tree === S.tree && S.orig) for (const v of secretsOf([S.orig], null)) values.add(v);
  const re = compileSecrets(values);
  const clean = s => scrubPatterns(re ? String(s).replace(re, () => R) : String(s), R);
  secretWalk(c.children, {}, (n, idx) => {
    if (n.cm) n.text = clean(n.text);
    else n.k = n.k.map((t, i) => idx.has(i) ? E.T(R, false) : E.T(clean(t.v), t.q));
    if (n.a) n.a = clean(n.a);
  });
  if (c.meta) {
    if (c.meta.lastCommit) c.meta.lastCommit = clean(c.meta.lastCommit);
    c.meta.prompts = [];
  }
  return c;
}
function viewExport() {
  const sc = E.selfCheck(S.orig, S.tree, DIFF.commands);
  const v = validate();
  const errs = v.filter(i => i.level === 'error').length;
  let h = '<h2>Export</h2>';
  h += '<p>' + (DIFF.commands.length ? DIFF.commands.length + ' change command(s) pending.' : 'No changes.') + ' ' + (errs ? '<span class="unres">' + errs + ' validation error(s)</span> · ' : '') + '<a href="#" data-view="validate">validation</a></p>';
  h += sc.ok ? '<div class="banner ok">Self-check passed: the change commands reproduce the edited configuration when applied to the loaded one.</div>' : '<div class="banner err">Self-check failed: ' + esc(maskText(sc.reason)) + ' The change-command export is blocked.</div>';
  h += '<div class="card"><h3 style="margin-top:0">1. Changes only (recommended for a live device)</h3><p class="small muted">Junos configuration-mode commands (set, delete, rename, insert, activate, deactivate, annotate) that turn the loaded configuration into the edited one.</p><pre id="cmdPreview">' + (DIFF.commands.length ? esc(maskText(DIFF.commands.join('\n'))) : '(no changes)') + '</pre><div class="toolbar" style="margin-top:6px"><button class="primary" data-act="exp-changes"' + (sc.ok && DIFF.commands.length ? '' : ' disabled') + '>Download change commands</button> <button data-act="copy-changes"' + (sc.ok && DIFF.commands.length ? '' : ' disabled') + '>Copy</button></div>';
  h += '<details><summary>Loading steps</summary><pre>' + esc(`Operational mode:
  show configuration | display set | save /var/tmp/before-changes.set     (backup copy)
  request system configuration rescue save                              (optional rescue copy)
  configure exclusive

Configuration mode:
  load set terminal
  <paste the change commands>
  <Ctrl+D>
  show | compare
  commit check
  commit confirmed 5
  <check that the device still works as expected>
  commit`) + '</pre><p class="small muted"><code>commit confirmed 5</code> rolls back automatically after 5 minutes unless you confirm with <code>commit</code>. Review <code>show | compare</code> before committing.</p></details></div>';
  h += '<div class="card"><h3 style="margin-top:0">2. Full configuration</h3><div class="toolbar"><button data-act="exp-full-set">Download full config (set)</button> <button data-act="exp-full-curly">Download full config (curly-brace)</button></div><div class="banner warn"><b>Careful:</b> loading a full configuration with <code>load override</code> replaces the entire candidate configuration. Anything on the device that is not in this file is removed. Prefer the change commands for edits.</div><details><summary>Loading steps for a full file</summary><pre>' + esc(`Save the file to the device, for example /var/tmp/new.conf, then:
  configure exclusive
  load override /var/tmp/new.conf        (curly-brace file)
    or
  load set /var/tmp/new.set              (set file; merges the set commands)
  show | compare
  commit check
  commit confirmed 5
  commit`) + '</pre></details></div>';
  h += '<div class="card"><h3 style="margin-top:0">3. Redacted copy for sharing</h3><p class="small muted">Replaces recognized password hashes, pre-shared keys, SNMP communities, RADIUS/TACACS+ secrets, SSH keys, private keys and $9$ values with &lt;REDACTED&gt;. Review the file before sharing it. <b>Not loadable</b> on a device. Note: Junos $9$ values are obfuscated, not strongly encrypted, and can be reversed, so treat any unredacted export as sensitive.</p><div class="toolbar"><button data-act="exp-redacted">Download redacted copy</button></div></div>';
  h += '<div class="card"><h3 style="margin-top:0">4. Rules for readers</h3><div class="toolbar"><button data-act="xlsx">Export rules to Excel (.xlsx)</button> <button data-act="csv-rules">Export rule table (CSV)</button></div></div>';
  h += '<p class="small muted">Default exports keep the real secret values so the configuration works.</p>';
  return h;
}
function confirmIssues(then) {
  const v = validate();
  const errs = v.filter(i => i.level === 'error');
  if (!errs.length) return then();
  openDialog('<h3>Validation errors</h3><p>There are ' + errs.length + ' validation error(s). You can export anyway, but the device may reject the configuration.</p><ul>' + errs.slice(0, 10).map(e => '<li>' + esc(e.where) + ': ' + esc(e.msg) + '</li>').join('') + '</ul><div class="toolbar"><button class="primary" id="dlgAnyway">Export anyway</button> <button id="dlgCancel">Cancel</button></div>', () => {
    $('#dlgAnyway').onclick = () => { closeDialog(); then(); };
    $('#dlgCancel').onclick = closeDialog;
  });
}
