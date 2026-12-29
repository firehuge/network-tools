/* SRX Config Studio engine: parse, tree, serialize, diff, apply, groups, validation. Pure functions, no DOM. */
(function (root) {
'use strict';

let NEXT_ID = 1;
function node(toks, block) {
  return { id: NEXT_ID++, k: toks, b: !!block, c: block ? [] : null, i: false, p: false, a: null, cm: false };
}
function commentNode(text) { const n = node([], false); n.cm = true; n.text = text; return n; }
function cloneNode(n) {
  const m = { id: n.id, k: n.k.map(t => ({ v: t.v, q: t.q })), b: n.b, c: n.c ? n.c.map(cloneNode) : null, i: n.i, p: n.p, a: n.a, cm: n.cm };
  if (n.cm) m.text = n.text;
  if (n.tr) m.tr = n.tr;
  if (n.secret) m.secret = true;
  return m;
}
function cloneTree(t) { return { children: t.children.map(cloneNode), meta: Object.assign({}, t.meta) }; }
const kv = (t) => t.v;
const keyOf = (n) => n.cm ? '\u0000comment' : n.k.map(kv).join('\u0001');
const label = (n) => n.cm ? n.text : n.k.map(fmtTok).join(' ');

/* ---------- quoting ---------- */
function needsQuote(v) {
  if (v === '') return true;
  return /[\s;{}\[\]"#]|\/\*/.test(v);
}
function fmtTok(t) {
  if (t.q || needsQuote(t.v)) return '"' + t.v.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  return t.v;
}
function T(v, q) { return { v: v, q: !!q }; }

/* ---------- format detection ---------- */
function detectFormat(text) {
  const s = text.replace(/^\uFEFF/, '');
  const t = s.trim();
  if (!t) return { format: 'empty' };
  if (/^[\[{]\s*"?configuration"?\s*:/.test(t) || (/^[\[{]/.test(t) && /"configuration"/.test(t.slice(0, 400)))) return { format: 'json' };
  if (/^</.test(t) && /<(configuration|rpc-reply|configuration-information)\b/.test(t.slice(0, 2000))) return { format: 'xml' };
  if (/^</.test(t)) return { format: 'xml' };
  const lines = s.split(/\r\n|\r|\n/);
  let setN = 0, braceN = 0, semiN = 0;
  for (const l of lines) {
    if (/^\s*(set|deactivate|activate|protect|annotate)\s/.test(l)) setN++;
    if (/\{\s*$/.test(l) || /^\s*}\s*$/.test(l)) braceN++;
    if (/;\s*(\/\*.*\*\/|##.*)?\s*$/.test(l)) semiN++;
  }
  if (setN > 0 && setN >= braceN) return { format: 'set' };
  if (braceN > 0 || semiN > 0) return { format: 'curly' };
  if (setN > 0) return { format: 'set' };
  return { format: 'unknown' };
}

/* ---------- set format ---------- */
function tokenizeSet(line, errs, ln) {
  const out = []; let i = 0; const n = line.length;
  while (i < n) {
    while (i < n && /\s/.test(line[i])) i++;
    if (i >= n) break;
    if (line[i] === '"') {
      let j = i + 1, v = '', closed = false;
      while (j < n) {
        const ch = line[j];
        if (ch === '\\' && j + 1 < n) { v += line[j + 1]; j += 2; continue; }
        if (ch === '"') { closed = true; break; }
        v += ch; j++;
      }
      if (!closed) errs.push({ line: ln, msg: 'Unterminated quoted string' });
      out.push(T(v, true)); i = j + 1;
      if (i < n && !/\s/.test(line[i])) { // text glued after closing quote
        let k = i; while (k < n && !/\s/.test(line[k])) k++;
        out[out.length - 1].v += line.slice(i, k); i = k;
      }
    } else {
      let j = i; while (j < n && !/\s/.test(line[j])) j++;
      out.push(T(line.slice(i, j), false)); i = j;
    }
  }
  return out;
}

const PROMPT_RE = /^\s*[\w.\-]+@[\w.\-]+[>#]\s*(show|configure|exit|edit)?/;

// display set groups address-book entries under one "address" container.
// Give each entry its own node, as in the equivalent curly-brace configuration.
function normalizeSetAddresses(children, context) {
  for (const n of children || []) {
    if (n.cm || !n.b || !n.k.length) continue;
    const k = n.k[0].v;
    let next = '';
    let book = false;
    if (k === 'address-book') {
      if (context === 'zone') {
        if (n.k.length === 1) book = true;
        else if (n.c && n.c.length) book = true;
      } else if (context === 'security') {
        next = n.k.length === 1 ? 'books' : '';
        if (n.k.length > 1) book = true;
      }
    } else if (context === 'books') {
      book = true;
    }
    if (k === 'security') next = 'security';
    else if (k === 'security-zone' || k === 'functional-zone') next = 'zone';

    if (book) {
      const entries = [];
      for (const e of n.c) {
        if (e.cm || e.k.length !== 1 || e.k[0].v !== 'address' || !e.b || !e.c.length) {
          entries.push(e);
          continue;
        }
        let first = true;
        for (const a of e.c) {
          if (a.cm) { entries.push(a); continue; }
          let m;
          if (a.b) {
            m = node([e.k[0], a.k[0]], true);
            m.c = a.k.length > 1 ? [node(a.k.slice(1), false)].concat(a.c) : a.c;
          } else {
            m = node([e.k[0]].concat(a.k), false);
          }
          m.i = !!(e.i || a.i);
          m.p = !!(e.p || a.p);
          m.a = a.a || (first ? e.a : null);
          first = false;
          entries.push(m);
        }
      }
      n.c = entries;
      continue;
    }
    normalizeSetAddresses(n.c, next);
  }
}

function parseSet(text) {
  const errs = [], warns = [];
  const meta = { format: 'set', version: null, lastCommit: null, prompts: [] };
  let lines = text.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n').split('\n');
  // join wrapped lines: a non-empty line that does not start a command continues the previous one
  const logical = [];
  const CMD = /^\s*(set|deactivate|activate|protect|annotate|delete|insert|rename|wildcard|copy|edit|top|up|exit)\b/;
  for (let idx = 0; idx < lines.length; idx++) {
    const l = lines[idx];
    if (!l.trim()) { logical.push({ s: '', ln: idx + 1 }); continue; }
    const isStart = CMD.test(l) || /^\s*#/.test(l) || /^\s*\/\*/.test(l) || PROMPT_RE.test(l) || /^\s*\[edit/.test(l);
    if (!isStart && logical.length && logical[logical.length - 1].s.trim() && CMD.test(logical[logical.length - 1].s)) {
      const prev = logical[logical.length - 1];
      const q = (prev.s.match(/(?<!\\)"/g) || []).length;
      prev.s = prev.s + (q % 2 === 1 && !/\s$/.test(prev.s) && !/^\s/.test(l) ? '' : ' ') + l.trim();
      warns.push({ line: idx + 1, msg: 'Joined a wrapped line to the line above' });
      continue;
    }
    logical.push({ s: l, ln: idx + 1 });
  }
  const root = { children: [] };
  const deferred = []; // deactivate/activate/protect/annotate applied after build
  let pendingAnn = null;
  for (const { s, ln } of logical) {
    const line = s.trim();
    if (!line) continue;
    if (/^##/.test(line) && /last (commit|changed)/i.test(line)) { meta.lastCommit = line.replace(/^##\s*/, ''); continue; }
    if (/^\[edit/.test(line)) continue;
    if (PROMPT_RE.test(line)) { meta.prompts.push(line); continue; }
    if (/^#/.test(line)) { const c = commentNode(line); root.children.push(c); continue; }
    if (/^\/\*/.test(line)) {
      const m = /^\/\*([\s\S]*?)\*\/\s*$/.exec(line);
      if (m) { pendingAnn = m[1].trim(); continue; }
    }
    const toks = tokenizeSet(line, errs, ln);
    if (!toks.length) continue;
    const cmd = toks[0].v;
    const rest = toks.slice(1);
    if (cmd === 'set') {
      if (!rest.length) { errs.push({ line: ln, msg: 'Empty set command' }); continue; }
      const leaf = insertTokens(root, rest);
      if (pendingAnn !== null) { leaf.a = pendingAnn; pendingAnn = null; }
    } else if (cmd === 'deactivate' || cmd === 'activate' || cmd === 'protect' || cmd === 'annotate') {
      deferred.push({ cmd, rest, ln, ann: pendingAnn }); pendingAnn = null;
    } else {
      errs.push({ line: ln, msg: 'Unsupported line in set format: ' + cmd });
      const c = commentNode('# UNPARSED: ' + line); root.children.push(c);
    }
  }
  root.children = reshape(root.children, '');
  normalizeSetAddresses(root.children, '');
  for (const d of deferred) {
    const target = findPath(root, d.rest);
    if (!target) { warns.push({ line: d.ln, msg: d.cmd + ' refers to a statement that is not in the file: ' + d.rest.map(fmtTok).join(' ') }); continue; }
    if (d.cmd === 'deactivate') target.i = true;
    else if (d.cmd === 'activate') target.i = false;
    else if (d.cmd === 'protect') target.p = true;
    else if (d.cmd === 'annotate') {
      const last = d.rest.length ? null : null;
      // annotate <path> "comment"
      const annTok = d.rest[d.rest.length - 1];
      const tgt = findPath(root, d.rest.slice(0, -1));
      if (tgt && annTok) tgt.a = annTok.v.replace(/^\/\*\s*|\s*\*\/$/g, '');
    }
  }
  return { tree: { children: root.children, meta }, errors: errs, warnings: warns };
}

function childByTokens(parent, toks, from) {
  // find child whose tokens equal toks[from..]
  for (const ch of parent.children) {
    if (ch.cm) continue;
    if (ch.k.length && from + ch.k.length <= toks.length) {
      let ok = true;
      for (let j = 0; j < ch.k.length; j++) if (ch.k[j].v !== toks[from + j].v) { ok = false; break; }
      if (ok) return ch;
    }
  }
  return null;
}

function insertPath(root, toks, ln, errs) {
  let cur = root; let pos = 0;
  while (pos < toks.length) {
    const ch = childByTokens(cur, toks, pos);
    if (ch) {
      pos += ch.k.length;
      if (pos >= toks.length) return ch;
      if (!ch.b) { ch.b = true; ch.c = []; }
      cur = { k: ch.k, get children() { return ch.c; } };
      continue;
    }
    const arity = stmtArity(cur, toks, pos);
    if (pos + arity >= toks.length) {
      const lf = node(toks.slice(pos).map(t => T(t.v, t.q)), false);
      cur.children.push(lf);
      return lf;
    }
    const ct = node(toks.slice(pos, pos + arity).map(t => T(t.v, t.q)), true);
    cur.children.push(ct);
    pos += arity;
    cur = { k: ct.k, get children() { return ct.c; } };
  }
  return cur;
}

/* How many tokens form the statement that starts at toks[pos], given its parent.
   Junos "display set" flattens the hierarchy, so the split between a container and its
   identifier is inferred from the parent keyword and a few naming rules. */
const TWO = new Set(['user','class','group','unit','policy','rule','rule-set','pool','security-zone','application','application-set','scheduler','proposal','gateway','vpn','policy-statement','term','community','filter','client','logical-system','tenant','ids-option','from-zone','to-zone','stream','file','neighbor','area','address-set','profile','view','routing-instance','instance','server','host','nat-rule','ca-profile','rule-sets','utm-policy','idp-policy','zone-set','vlan','members?','traffic-selector','prefix-list','as-path','condition','syslog-host?','script','policy-options?','dhcp-attributes?','interface-range','access-profile','realm','domain','tunnel-inspection?','dynamic-application?','forwarding-class','scheduler-map','drop-profile','rewrite-rule','classifier','code-point-aliases','loss-priority?','virtual-channel','virtual-channel-group','fragmentation-map','policer','three-color-policer','security-zone?','screen','address-book','routing-options?','redundancy-group','node','ipsec-policy?','ike-policy?','proposal-set?','manual-sa?','sa','proxy-identity?','snmp-community?','trap-group','target-address','usm','vacm','access','authentication-order?']);
// parents whose children are named by their first token (the name is the keyword)
const NAME_IS_KEYWORD_PARENT = new Set(['interfaces','groups','vlans','routing-instances','logical-systems','tenants']);

function parentKw(parent) { return parent && parent.k && parent.k.length ? parent.k[0].v : ''; }

function stmtArity(parent, toks, pos) {
  const kw = toks[pos].v;
  const pk = parentKw(parent);
  const remaining = toks.length - pos;
  if (remaining <= 1) return 1;
  if (pk === 'groups') return 1; // group name
  if (pk === 'interfaces' && !parent.k.length ? false : false) {}
  if (pk === 'interfaces') {
    // interface name, unless this is inside a unit (family etc.)
    if (parent.k.length === 1 && !/^(family|unit)$/.test(kw)) return 1;
  }
  if (pk === 'vlans' && parent.k.length === 1) return 1;
  if (pk === 'routing-instances' && parent.k.length === 1) return 1;
  if ((pk === 'logical-systems' || pk === 'tenants') && parent.k.length === 1) return 1;
  if (kw === 'vlans' && pk === '') return 1;
  if (TWO.has(kw)) {
    // keyword + identifier, but only if an identifier exists before the end
    return 2;
  }
  if (kw === 'route' && (pk === 'static')) return 2;
  if (kw === 'address' && (pk === 'address-book' || pk === 'global' || pk === '')) {
    // address-book address NAME value  -> leaf; handled by remaining
  }
  if (kw === 'interface' && remaining >= 3) {
    // e.g. zone interfaces ge-0/0/0.0 ... ; dhcp interface; can be container with identifier
    return 2;
  }
  return 1;
}


/* set format: insert one token per level, then reshape into statements */
function insertTokens(root, toks) {
  let cur = root; let last = null;
  for (let i = 0; i < toks.length; i++) {
    const v = toks[i].v;
    let ch = cur.children.find(c => !c.cm && c.k.length === 1 && c.k[0].v === v && (c.b || i === toks.length - 1 || true));
    if (!ch) {
      ch = node([T(v, toks[i].q)], true);
      cur.children.push(ch);
    } else if (toks[i].q) ch.k[0].q = true;
    if (!ch.b) { ch.b = true; ch.c = []; }
    last = ch;
    cur = { children: ch.c };
  }
  if (last && last.c.length === 0) { last.b = false; last.c = null; }
  return last;
}

// Keywords that take one identifier (name) and then contain sub-statements.
const NAMED = new Set(['user','class','group','unit','policy','rule','rule-set','pool','security-zone','application','application-set','scheduler','proposal','gateway','vpn','policy-statement','term','community','filter','client','logical-system','tenant','ids-option','from-zone','to-zone','stream','file','neighbor','area','address-set','traffic-selector','prefix-list','routing-instance','interface','route','redundancy-group','trap-group','profile','vlan']);
// Parents whose child statements are named by a bare name token (interfaces ge-0/0/0, groups node0, vlans X, routing-instances X)
const NAMED_LEAF_PARENTS = new Set(['match', 'source-nat', 'destination-nat', 'static-nat', 'dynamic-application']);
const BARE_NAME_PARENTS = new Set(['interfaces','groups','vlans','routing-instances','logical-systems','tenants']);
// Keywords that are containers even when they hold a single bare value
const CONTAINER_WORDS = new Set(['system','security','interfaces','protocols','routing-options','groups','vlans','access','applications','schedulers','firewall','forwarding-options','event-options','chassis','snmp','routing-instances','policy-options','services','zones','policies','nat','ike','ipsec','then','match','login','syslog','ntp','bridge-domains']);

function reshape(children, parentKw) {
  const out = [];
  for (const n of children) {
    if (n.cm) { out.push(n); continue; }
    const kw = n.k[0].v;
    const kids = n.c || [];
    if (!kids.length) { n.b = false; n.c = null; out.push(n); continue; }
    const allLeafKids = kids.every(c => !c.cm && !(c.c && c.c.length));
    if (BARE_NAME_PARENTS.has(parentKw)) {
      n.c = reshape(kids, kw);
      out.push(n); continue;
    }
    if (NAMED.has(kw) && !NAMED_LEAF_PARENTS.has(parentKw) && !(kw === 'address-set' && parentKw === 'address-set')) {
      // each child is an identifier
      for (const id of kids) {
        if (id.cm) { out.push(id); continue; }
        const m = node([n.k[0], id.k[0]].concat(id.k.slice(1)), true);
        m.i = id.i; m.p = id.p; m.a = id.a;
        const idk = id.c || [];
        if (!idk.length) {
          // "proposal standard;" style: named item without children is a leaf statement
          m.b = false; m.c = null;
          if (n.i) m.i = true;
        } else {
          m.c = reshape(idk, id.k[0].v);
        }
        out.push(m);
      }
      // flags on the keyword level are unusual; keep if set
      continue;
    }
    if (allLeafKids && !CONTAINER_WORDS.has(kw)) {
      for (const v of kids) {
        const lf = node([n.k[0]].concat(v.k), false);
        lf.i = v.i; lf.p = v.p; lf.a = v.a;
        out.push(lf);
      }
      // if the keyword itself was deactivated, apply to each
      if (n.i) for (const o of out.slice(-kids.length)) o.i = true;
      continue;
    }
    n.c = reshape(kids, kw);
    out.push(n);
  }
  return out;
}

function findPath(root, toks) {
  let cur = root; let pos = 0; let found = null;
  while (pos < toks.length) {
    if (!cur.children) return null;
    const ch = childByTokens(cur, toks, pos);
    if (!ch) return null;
    pos += ch.k.length;
    found = ch; cur = { children: ch.c || [] };
  }
  return found;
}

root.SRXEngine = { NAMED_SET: NAMED, CONTAINER_SET: CONTAINER_WORDS, NAMED_LEAF_PARENTS, reshape, detectFormat, parseSet, node, commentNode, cloneTree, cloneNode, fmtTok, T, keyOf, label, needsQuote, findPath, childByTokens };
})(typeof window !== 'undefined' ? window : globalThis);
;(function (root) {
'use strict';
const E = root.SRXEngine;
const { node, commentNode, fmtTok, T } = E;

/* ---------- curly brace format ---------- */
function lexCurly(text, errs) {
  const s = text.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  const toks = []; let i = 0; const n = s.length; let line = 1;
  while (i < n) {
    const ch = s[i];
    if (ch === '\n') { line++; i++; continue; }
    if (/\s/.test(ch)) { i++; continue; }
    if (ch === '/' && s[i + 1] === '*') {
      const end = s.indexOf('*/', i + 2);
      const body = end < 0 ? s.slice(i + 2) : s.slice(i + 2, end);
      if (end < 0) errs.push({ line, msg: 'Unterminated /* comment' });
      toks.push({ t: 'comment', v: body.trim(), line, block: true });
      const seg = s.slice(i, end < 0 ? n : end + 2); line += (seg.match(/\n/g) || []).length;
      i = end < 0 ? n : end + 2; continue;
    }
    if (ch === '#') {
      let j = s.indexOf('\n', i); if (j < 0) j = n;
      toks.push({ t: 'comment', v: s.slice(i, j).trim(), line, block: false });
      i = j; continue;
    }
    if (ch === '{' || ch === '}' || ch === ';' || ch === '[' || ch === ']') { toks.push({ t: ch, line }); i++; continue; }
    if (ch === '"') {
      let j = i + 1, v = '', closed = false;
      while (j < n) {
        const c = s[j];
        if (c === '\\' && j + 1 < n) { v += s[j + 1]; j += 2; continue; }
        if (c === '"') { closed = true; break; }
        if (c === '\n') line++;
        v += c; j++;
      }
      if (!closed) errs.push({ line, msg: 'Unterminated quoted string' });
      toks.push({ t: 'word', v, q: true, line });
      i = j + 1; continue;
    }
    let j = i;
    while (j < n && !/[\s{};\[\]"]/.test(s[j]) && !(s[j] === '/' && s[j + 1] === '*')) j++;
    if (j === i) j = i + 1;
    toks.push({ t: 'word', v: s.slice(i, j), q: false, line });
    i = j;
  }
  return toks;
}

function parseCurly(text) {
  const errs = [], warns = [];
  const meta = { format: 'curly', version: null, lastCommit: null, prompts: [] };
  const toks = lexCurly(text, errs);
  const root = { children: [] };
  const stack = [root];
  let stmt = []; // words
  let flags = { i: false, p: false };
  let list = null;
  let pendingAnn = null;
  let started = false;
  const top = () => { const t = stack[stack.length - 1]; return t.c && !t.children ? { get children() { return t.c; } } : t; };
  const mkTok = (w) => T(w.v, w.q);

  function finishLeaf(line) {
    if (!stmt.length) return;
    if (list !== null) { /* handled */ }
    const lists = stmt.filter(x => x.list);
    if (lists.length) {
      const li = stmt.findIndex(x => x.list);
      const vals = stmt[li].list;
      if (!vals.length) {
        const lf = node(stmt.filter(x => !x.list).map(mkTok), false);
        applyFlags(lf); top().children.push(lf);
      }
      for (const v of vals) {
        const words = [...stmt.slice(0, li), v, ...stmt.slice(li + 1).filter(x => !x.list)];
        const lf = node(words.map(mkTok), false);
        applyFlags(lf); top().children.push(lf);
      }
    } else {
      const lf = node(stmt.map(mkTok), false);
      applyFlags(lf); top().children.push(lf);
    }
    stmt = []; flags = { i: false, p: false };
  }
  function applyFlags(nd) {
    if (flags.i) nd.i = true;
    if (flags.p) nd.p = true;
    if (pendingAnn !== null) { nd.a = pendingAnn; pendingAnn = null; }
  }

  for (let k = 0; k < toks.length; k++) {
    const tk = toks[k];
    if (tk.t === 'comment') {
      if (!tk.block && /^##/.test(tk.v) && /last (commit|changed)/i.test(tk.v) && !started) { meta.lastCommit = tk.v.replace(/^##\s*/, ''); continue; }
      if (!tk.block && /^##\s*SECRET-DATA\s*$/.test(tk.v)) {
        // Junos marks secrets with ## SECRET-DATA in display output; keep as annotation marker
        const prev = top().children[top().children.length - 1];
        if (prev && !stmt.length) { prev.secret = true; continue; }
      }
      if (tk.block) {
        // annotation if it precedes a statement on its own; if statement already has words, attach later
        if (!stmt.length) {
          if (pendingAnn !== null) { const c = commentNode('/* ' + pendingAnn + ' */'); top().children.push(c); }
          pendingAnn = tk.v;
        } else {
          stmt.push({ v: '/*' + tk.v + '*/', q: false, inlineComment: true });
        }
        continue;
      }
      // # comment
      if (!stmt.length) { const c = commentNode(tk.v); if (pendingAnn !== null) { c.a = pendingAnn; pendingAnn = null; } top().children.push(c); }
      else stmt.push({ v: tk.v, q: false, inlineComment: true });
      continue;
    }
    if (tk.t === 'word') {
      started = true;
      if (!stmt.length && !list) {
        const m = /^(inactive|protect|replace|insert|delete|activate):(.*)$/.exec(tk.v);
        if (m && !tk.q) {
          if (m[1] === 'inactive') flags.i = true;
          else if (m[1] === 'protect') flags.p = true;
          else warns.push({ line: tk.line, msg: 'Statement tag "' + m[1] + ':" kept as text' });
          if (m[1] === 'inactive' || m[1] === 'protect') {
            if (!m[2]) continue;
            stmt.push({ v: m[2], q: false }); continue;
          }
        }
      }
      if (/^[\w.\-]+@[\w.\-]+[>#]$/.test(tk.v) && !tk.q && stack.length === 1 && !stmt.length && top().children.length === 0) {
        // prompt at start: skip rest of line
        meta.prompts.push(tk.v);
        while (k + 1 < toks.length && toks[k + 1].line === tk.line) k++;
        continue;
      }
      if (list) list.push(tk); else stmt.push(tk);
      continue;
    }
    if (tk.t === '[') { list = []; continue; }
    if (tk.t === ']') { if (list) { stmt.push({ list }); list = null; } continue; }
    if (tk.t === '{') {
      started = true;
      const ct = node(stmt.filter(x => !x.list).map(mkTok), true);
      applyFlags(ct);
      top().children.push(ct);
      stack.push(ct);
      stmt = []; flags = { i: false, p: false };
      continue;
    }
    if (tk.t === '}') {
      if (stmt.length) { warns.push({ line: tk.line, msg: 'Missing ";" before "}" (line ' + tk.line + '); statement kept' }); finishLeaf(tk.line); }
      if (stack.length > 1) stack.pop(); else errs.push({ line: tk.line, msg: 'Unmatched "}" at line ' + tk.line });
      if (pendingAnn !== null) { top().children.push(commentNode('/* ' + pendingAnn + ' */')); pendingAnn = null; }
      continue;
    }
    if (tk.t === ';') { finishLeaf(tk.line); continue; }
  }
  if (stmt.length) { warns.push({ line: 0, msg: 'Last statement has no ";"; kept' }); finishLeaf(0); }
  if (stack.length > 1) errs.push({ line: 0, msg: 'Missing "}" at end of file (' + (stack.length - 1) + ' unclosed)' });
  if (pendingAnn !== null) root.children.push(commentNode('/* ' + pendingAnn + ' */'));
  return { tree: { children: root.children, meta }, errors: errs, warnings: warns };
}

/* ---------- serialization ---------- */
function serSet(tree, opts) {
  opts = opts || {};
  const out = [];
  const walk = (children, path, inheritedInactive) => {
    for (const n of children) {
      if (n.cm) { if (opts.comments !== false && path.length === 0) out.push(n.text); continue; }
      const p2 = path.concat(n.k);
      const str = p2.map(fmtTok).join(' ');
      if (n.a && opts.comments !== false) out.push('annotate ' + str + ' "' + n.a.replace(/"/g, '\\"') + '"');
      if (n.b) {
        if (!n.c.length) out.push('set ' + str);
        if (n.i) out.push('deactivate ' + str);
        if (n.p) out.push('protect ' + str);
        walk(n.c, p2, false);
      } else {
        out.push('set ' + str);
        if (n.i) out.push('deactivate ' + str);
        if (n.p) out.push('protect ' + str);
      }
    }
  };
  walk(tree.children, [], false);
  return out.join('\n') + '\n';
}

function annText(a) { return '/* ' + a.replace(/\*\//g, '* /') + ' */'; }

function serCurly(tree, opts) {
  opts = opts || {};
  const out = [];
  const ind = (d) => '    '.repeat(d);
  const walk = (children, d) => {
    for (const n of children) {
      if (n.cm) { if (opts.comments !== false) out.push(ind(d) + n.text); continue; }
      if (n.a && opts.comments !== false) out.push(ind(d) + annText(n.a));
      const pre = (n.i ? 'inactive: ' : '') + (n.p ? 'protect: ' : '');
      const head = n.k.map(fmtTok).join(' ');
      if (n.b) {
        out.push(ind(d) + pre + head + ' {');
        walk(n.c, d + 1);
        out.push(ind(d) + '}');
      } else {
        out.push(ind(d) + pre + head + ';');
      }
    }
  };
  walk(tree.children, 0);
  return out.join('\n') + '\n';
}

/* canonical form for equivalence: ignores comments, annotations, quote style, SECRET-DATA markers */
function canon(children, depth) {
  const res = [];
  for (const n of children) {
    if (n.cm) continue;
    const o = { k: n.k.map(t => t.v), i: !!n.i, p: !!n.p };
    if (n.b) o.c = canon(n.c);
    res.push(o);
  }
  return res;
}
function canonStr(tree) { return JSON.stringify(canon(tree.children)); }

/* canonical set lines: structure-independent comparison of content */
function flatLines(tree) {
  const out = [];
  const walk = (children, path) => {
    for (const n of children) {
      if (n.cm) continue;
      const p2 = path.concat(n.k.map(t => t.v));
      if (n.b) {
        if (!n.c.length) out.push('set ' + p2.join('\u0001'));
        if (n.i) out.push('deactivate ' + p2.join('\u0001'));
        walk(n.c, p2);
      } else {
        out.push('set ' + p2.join('\u0001'));
        if (n.i) out.push('deactivate ' + p2.join('\u0001'));
      }
    }
  };
  walk(tree.children, []);
  return out;
}

function parse(text) {
  const d = E.detectFormat(text);
  if (d.format === 'set') return Object.assign(E.parseSet(text), { format: 'set' });
  if (d.format === 'curly') return Object.assign(parseCurly(text), { format: 'curly' });
  return { format: d.format, tree: null, errors: [], warnings: [] };
}

Object.assign(E, { parseCurly, parse, serSet, serCurly, canon, canonStr, flatLines });
})(typeof window !== 'undefined' ? window : globalThis);
;(function (root) {
'use strict';
const E = root.SRXEngine;
const { fmtTok } = E;
const kids = (n) => n.c || [];
const key = (n) => n.cm ? '\u0000cm\u0000' + n.text : n.k.map(t => t.v).join('\u0001');

/* Ordered lists: reordering matters and uses "insert". */
function isOrderedParent(pathKeys) {
  // pathKeys: array of node key strings from root to the parent
  const p = pathKeys.map(k => k.split('\u0001')[0]);
  const last = p[p.length - 1];
  if (last === 'policy' ) return false;
  const s = p.join(' ');
  if (/\bpolicies\b/.test(s) && (last === 'to-zone' || last === 'global' || last === 'policy-set' || (last === 'from-zone' && pathKeys[pathKeys.length - 1].split('\u0001').includes('to-zone')))) return true;
  if (/\bnat\b/.test(s) && last === 'rule-set') return true;
  if (last === 'filter' && /firewall/.test(s)) return true;
  if (last === 'policy-statement') return true;
  if (last === 'rule-set' && /application-firewall|idp|utm/.test(s)) return true;
  return false;
}

function subtreeLines(n, path, out) {
  if (n.cm) return;
  const p2 = path.concat([n]);
  const str = p2.map(x => x.k.map(fmtTok).join(' ')).join(' ');
  if (n.a) out.push('annotate ' + str + ' "' + n.a.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"');
  if (n.b) {
    if (!kids(n).length) out.push('set ' + str);
    for (const c of kids(n)) subtreeLines(c, p2, out);
    if (n.i) out.push('deactivate ' + str);
    if (n.p) out.push('protect ' + str);
  } else {
    out.push('set ' + str);
    if (n.i) out.push('deactivate ' + str);
    if (n.p) out.push('protect ' + str);
  }
}

function sameFlags(a, b, str, out) {
  if (!!a.i !== !!b.i) out.push((b.i ? 'deactivate ' : 'activate ') + str);
  if ((a.a || null) !== (b.a || null)) out.push('annotate ' + str + ' "' + (b.a ? b.a.replace(/"/g, '\\"') : '') + '"');
}

function lcsPairs(a, b) {
  const n = a.length, m = b.length;
  const dp = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
  const pairs = []; let i = 0, j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) { pairs.push([i, j]); i++; j++; }
    else if (dp[i + 1][j] >= dp[i][j + 1]) i++; else j++;
  }
  return pairs;
}

function diffChildren(oldC, newC, pathNodes, pathKeys, out, notes) {
  const pathStr = pathNodes.map(x => x.k.map(fmtTok).join(' ')).join(' ');
  // match by key, occurrence order
  const oldMap = new Map();
  oldC.forEach((n, idx) => { const k = key(n); if (!oldMap.has(k)) oldMap.set(k, []); oldMap.get(k).push(idx); });
  const matchOld = new Array(newC.length).fill(-1);
  const usedOld = new Set();
  newC.forEach((n, j) => {
    const arr = oldMap.get(key(n));
    if (arr && arr.length) { const i = arr.shift(); matchOld[j] = i; usedOld.add(i); }
  });
  // renames: unmatched old container and unmatched new container with same keyword and identical content except name
  const renames = [];
  const unmatchedOld = oldC.map((n, i) => i).filter(i => !usedOld.has(i));
  const unmatchedNew = newC.map((n, j) => j).filter(j => matchOld[j] < 0);
  const takenNew = new Set();
  for (const i of unmatchedOld) {
    const o = oldC[i];
    if (o.cm || !o.b || o.k.length < 2) continue;
    for (const j of unmatchedNew) {
      if (takenNew.has(j)) continue;
      const m = newC[j];
      if (m.cm || !m.b || m.k.length !== o.k.length) continue;
      let same = true;
      for (let t = 0; t < o.k.length - 1; t++) if (o.k[t].v !== m.k[t].v) same = false;
      if (!same || o.k[o.k.length - 1].v === m.k[m.k.length - 1].v) continue;
      const co = JSON.stringify(E.canon(kids(o))), cn = JSON.stringify(E.canon(kids(m)));
      if (co !== cn || !!o.i !== !!m.i) continue;
      renames.push([i, j]); takenNew.add(j); usedOld.add(i); matchOld[j] = i;
      break;
    }
  }
  const renamedOld = new Set(renames.map(r => r[0]));
  // deletes
  oldC.forEach((o, i) => {
    if (usedOld.has(i) || o.cm) return;
    const str = pathStr ? pathStr + ' ' + o.k.map(fmtTok).join(' ') : o.k.map(fmtTok).join(' ');
    out.push('delete ' + str);
  });
  // renames
  for (const [i, j] of renames) {
    const o = oldC[i], m = newC[j];
    const base = pathStr ? pathStr + ' ' : '';
    out.push('rename ' + base + o.k.map(fmtTok).join(' ') + ' to ' + fmtTok(m.k[m.k.length - 1]));
    if ((o.a || null) !== (m.a || null)) {
      const str = base + m.k.map(fmtTok).join(' ');
      out.push('annotate ' + str + ' "' + (m.a ? m.a.replace(/"/g, '\\"') : '') + '"');
    }
  }
  // additions and modifications, in new order
  newC.forEach((m, j) => {
    const i = matchOld[j];
    const str = (pathStr ? pathStr + ' ' : '') + (m.cm ? '' : m.k.map(fmtTok).join(' '));
    if (i < 0) {
      if (m.cm) { notes.push('Comment added or changed: comments are kept in full exports only: ' + m.text); return; }
      subtreeLines(m, pathNodes, out);
      return;
    }
    if (renamedOld.has(i)) return;
    const o = oldC[i];
    if (m.cm) return;
    if (o.b && m.b) {
      diffChildren(kids(o), kids(m), pathNodes.concat([m]), pathKeys.concat([key(m)]), out, notes);
      // children added inside; flags
      sameFlags(o, m, str, out);
    } else if (!o.b && !m.b) {
      sameFlags(o, m, str, out);
    } else {
      // leaf became block or vice versa: replace
      out.push('delete ' + str);
      subtreeLines(m, pathNodes, out);
    }
  });
  oldC.forEach(o => { if (o.cm && !newC.some(m => m.cm && m.text === o.text)) notes.push('Comment removed: ' + o.text); });

  // ordering
  if (isOrderedParent(pathKeys)) {
    // simulate current order: surviving old items in old order (renamed keep position), new items appended
    const survivors = [];
    oldC.forEach((o, i) => {
      if (!usedOld.has(i) || o.cm) return;
      const j = matchOld.indexOf(i);
      survivors.push(key(newC[j]));
    });
    const added = newC.filter((m, j) => matchOld[j] < 0 && !m.cm).map(key);
    let cur = survivors.concat(added);
    const target = newC.filter(m => !m.cm).map(key);
    const nameOf = (k) => k.split('\u0001').map(v => fmtTok({ v, q: E.needsQuote(v) })).join(' ');
    for (let t = 0; t < target.length; t++) {
      if (cur[t] === target[t]) continue;
      const want = target[t];
      const at = cur.indexOf(want);
      if (at < 0) continue;
      cur.splice(at, 1);
      cur.splice(t, 0, want);
      const anchor = cur[t + 1];
      const base = pathStr ? pathStr + ' ' : '';
      if (anchor !== undefined) out.push('insert ' + base + nameOf(want) + ' before ' + nameOf(anchor));
      else if (t > 0) out.push('insert ' + base + nameOf(want) + ' after ' + nameOf(cur[t - 1]));
    }
  }
}

function diffTrees(orig, edited) {
  const out = [], notes = [];
  diffChildren(orig.children, edited.children, [], [], out, notes);
  return { commands: out, notes };
}

Object.assign(E, { diffTrees, isOrderedParent });
})(typeof window !== 'undefined' ? window : globalThis);
;(function (root) {
'use strict';
const E = root.SRXEngine;
const kw = (n) => n && !n.cm && n.k.length ? n.k[0].v : '';
const nm = (n) => n && n.k.length > 1 ? n.k[1].v : '';
const vals = (n) => n.k.slice(1).map(t => t.v);
const kids = (n) => (n && n.c) || [];
const isC = (n) => n && !n.cm;

function top(tree, name) { return tree.children.filter(n => isC(n) && kw(n) === name); }
function child(n, name) { return kids(n).find(c => isC(c) && kw(c) === name) || null; }
function childrenNamed(n, name) { return kids(n).filter(c => isC(c) && kw(c) === name); }
function path(tree, names) {
  let list = tree.children; let cur = null;
  for (const name of names) {
    cur = list.find(c => isC(c) && kw(c) === name) || null;
    if (!cur) return null;
    list = kids(cur);
  }
  return cur;
}
function leafVals(n, name) {
  // values of leaf statements "name v..." and bare children of container "name { v; }"
  const out = [];
  for (const c of kids(n)) {
    if (!isC(c) || kw(c) !== name) continue;
    if (c.b) { for (const cc of kids(c)) if (isC(cc)) out.push(cc.k.join ? cc.k.map(t => t.v).join(' ') : ''); }
    else out.push(...vals(c));
  }
  return out;
}
function leafVal(n, name) { const v = leafVals(n, name); return v.length ? v[0] : null; }

/* ---------- security policies ---------- */
function zonePairs(pols) {
  // returns [{from, to, node, global, inactive}] where node holds policy children
  const out = [];
  for (const c of kids(pols)) {
    if (!isC(c)) continue;
    const k = c.k.map(t => t.v);
    if (k[0] === 'global') { out.push({ from: 'any (global)', to: 'any (global)', node: c, global: true }); continue; }
    if (k[0] === 'from-zone' && k.length === 4 && k[2] === 'to-zone') { out.push({ from: k[1], to: k[3], node: c, global: false }); continue; }
    if (k[0] === 'from-zone' && k.length === 2) {
      for (const t of kids(c)) {
        if (!isC(t)) continue;
        const tk = t.k.map(x => x.v);
        if (tk[0] === 'to-zone') out.push({ from: k[1], to: tk[1], node: t, global: false, fromNode: c });
      }
      continue;
    }
    if (k[0] === 'policy-set') { out.push({ from: 'policy-set ' + k[1], to: '', node: c, global: false, policySet: true }); }
  }
  return out;
}

function actionOf(pol) {
  const then = child(pol, 'then');
  if (!then) {
    const t = kids(pol).find(c => isC(c) && kw(c) === 'then');
    return null;
  }
  if (!then.b) return then.k[1] ? then.k[1].v : null;
  for (const c of kids(then)) {
    if (!isC(c)) continue;
    const k = kw(c);
    if (['permit', 'deny', 'reject'].includes(k)) {
      if (k === 'reject' && c.k.length > 1) return 'reject ' + c.k.slice(1).map(t => t.v).join(' ');
      return k;
    }
    if (k === 'tunnel') return 'tunnel ' + c.k.slice(1).map(t => t.v).join(' ');
  }
  return null;
}

function policyRows(tree) {
  const rows = [];
  const pols = path(tree, ['security', 'policies']);
  if (!pols) return rows;
  let order = 0;
  for (const zp of zonePairs(pols)) {
    for (const p of kids(zp.node)) {
      if (!isC(p) || kw(p) !== 'policy') continue;
      order++;
      const match = child(p, 'match');
      const then = child(p, 'then');
      const get = (name) => match ? leafVals(match, name) : [];
      const logs = [];
      const extras = [];
      if (then && then.b) {
        for (const c of kids(then)) {
          if (!isC(c)) continue;
          const k = kw(c);
          if (k === 'log') {
            if (c.b) for (const l of kids(c)) logs.push(kw(l) + (l.k.length > 1 ? ' ' + vals(l).join(' ') : ''));
            else logs.push(vals(c).join(' ') || 'log');
          } else if (!['permit', 'deny', 'reject', 'tunnel'].includes(k)) {
            extras.push(c.k.map(t => t.v).join(' ') + (c.b ? ' { ' + kids(c).map(x => x.k.map(t => t.v).join(' ')).join('; ') + ' }' : ''));
          } else if (k === 'permit' && c.b) {
            for (const x of kids(c)) extras.push('permit ' + x.k.map(t => t.v).join(' ') + (x.b ? ' { ' + kids(x).map(y => y.k.map(t => t.v).join(' ')).join('; ') + ' }' : ''));
          }
        }
      } else if (then) {
        // nothing
      }
      for (const c of kids(p)) {
        if (!isC(c)) continue;
        if (['match', 'then', 'description'].includes(kw(c))) continue;
        extras.push(c.k.map(t => t.v).join(' ') + (c.b ? ' { ' + kids(c).map(x => x.k.map(t => t.v).join(' ')).join('; ') + ' }' : ''));
      }
      const otherMatch = [];
      if (match && match.b) for (const c of kids(match)) {
        if (isC(c) && !['source-address', 'destination-address', 'application', 'from-zone', 'to-zone'].includes(kw(c))) otherMatch.push(c.k.map(t => t.v).join(' '));
      }
      rows.push({
        order, node: p, parent: zp.node, global: zp.global,
        name: nm(p), from: zp.from, to: zp.to,
        src: get('source-address'), dst: get('destination-address'), app: get('application'),
        mfrom: get('from-zone'), mto: get('to-zone'),
        action: actionOf(p), logs, sched: leafVal(p, 'scheduler-name'),
        desc: leafVal(p, 'description'), inactive: !!p.i || !!zp.node.i,
        extras: extras.concat(otherMatch.map(x => 'match ' + x)),
        unparsed: !match,
      });
    }
  }
  return rows;
}

/* ---------- NAT ---------- */
function natRows(tree) {
  const out = [];
  const nat = path(tree, ['security', 'nat']);
  if (!nat) return out;
  for (const kind of ['source', 'destination', 'static']) {
    const kn = child(nat, kind);
    if (!kn) continue;
    for (const rs of childrenNamed(kn, 'rule-set')) {
      const from = [], to = [];
      for (const c of kids(rs)) {
        if (!isC(c)) continue;
        if (kw(c) === 'from') from.push(c.b ? kids(c).map(x => x.k.map(t => t.v).join(' ')).join(', ') : vals(c).join(' '));
        if (kw(c) === 'to') to.push(c.b ? kids(c).map(x => x.k.map(t => t.v).join(' ')).join(', ') : vals(c).join(' '));
      }
      for (const r of childrenNamed(rs, 'rule')) {
        const m = child(r, 'match'), th = child(r, 'then');
        const ml = m ? kids(m).filter(isC).map(x => x.k.map(t => t.v).join(' ') + (x.b ? ' { ' + kids(x).map(y => y.k.map(t => t.v).join(' ')).join('; ') + ' }' : '')) : [];
        const tl = th ? (th.b ? kids(th).filter(isC).map(x => x.k.map(t => t.v).join(' ') + (x.b ? ' { ' + kids(x).map(y => y.k.map(t => t.v).join(' ')).join('; ') + ' }' : '')) : [vals(th).join(' ')]) : [];
        out.push({ kind, ruleSet: nm(rs), rsNode: rs, node: r, name: nm(r), from: from.join('; '), to: to.join('; '), match: ml, then: tl, desc: leafVal(r, 'description'), inactive: !!r.i || !!rs.i });
      }
    }
  }
  return out;
}

/* ---------- addresses ---------- */
function addressBooks(tree) {
  const books = [];
  const sec = path(tree, ['security']);
  const gab = sec && child(sec, 'address-book');
  if (gab) {
    // curly configs nest the global book: address-book { global { ... } }
    const g = (gab.c || []).find(c => !c.cm && c.b && kw(c) === 'global');
    books.push({ name: 'global', node: g || gab, zone: null });
  }
  const zones = sec && child(sec, 'zones');
  for (const z of childrenNamed(zones, 'security-zone')) {
    const ab = child(z, 'address-book');
    if (ab) books.push({ name: nm(z), node: ab, zone: nm(z) });
  }
  return books;
}
function addressValue(a) {
  if (!a.b) return a.k.slice(2).map(t => t.v).join(' ');
  return kids(a).filter(isC).map(c => c.k.map(t => t.v).join(' ')).join('; ');
}

E.model = { kw, nm, vals, kids, top, child, childrenNamed, path, leafVals, leafVal, zonePairs, policyRows, natRows, addressBooks, addressValue, actionOf };
})(typeof window !== 'undefined' ? window : globalThis);
;(function (root) {
'use strict';
const E = root.SRXEngine;
const { node, T, fmtTok } = E;

function tokenizeCmd(line) {
  const out = []; let i = 0; const n = line.length;
  while (i < n) {
    while (i < n && /\s/.test(line[i])) i++;
    if (i >= n) break;
    if (line[i] === '"') {
      let j = i + 1, v = '';
      while (j < n) {
        if (line[j] === '\\' && j + 1 < n) { v += line[j + 1]; j += 2; continue; }
        if (line[j] === '"') break;
        v += line[j]; j++;
      }
      out.push(v); i = j + 1;
    } else { let j = i; while (j < n && !/\s/.test(line[j])) j++; out.push(line.slice(i, j)); i = j; }
  }
  return out;
}

function expandTree(children) {
  const out = [];
  const flags = new Map();
  for (const n of children) {
    if (n.cm) { out.push(n); continue; }
    let head = null, cur = null;
    for (const t of n.k) {
      const nd = node([T(t.v, t.q)], true);
      if (!head) head = nd; else cur.c.push(nd);
      cur = nd;
    }
    if (!head) continue;
    if (n.b) {
      const sub = expandTree(n.c);
      cur.c = sub.out;
      for (const [k, v] of sub.flags) flags.set(n.k.map(t => t.v).join('\u0001') + '\u0002' + k, v);
    } else { head.b = false; head.c = null; if (cur !== head) { cur.b = false; cur.c = null; } }
    flags.set(n.k.map(t => t.v).join('\u0001'), { i: n.i, p: n.p, a: n.a, secret: n.secret });
    // store flags keyed by full path later
    head._fk = n.k.map(t => t.v).join('\u0001');
    out.push(head);
  }
  return { out, flags };
}

// Simpler robust approach: keep flags by path of original tokens.
function collectFlags(children, prefix, map) {
  for (const n of children) {
    if (n.cm) continue;
    const p = prefix + n.k.map(t => t.v).join('\u0001') + '\u0003';
    if (n.i || n.p || n.a || n.secret) map.set(p, { i: n.i, p: n.p, a: n.a, secret: n.secret });
    if (n.b) collectFlags(n.c, p, map);
  }
}
function applyFlagsMap(children, prefix, map) {
  for (const n of children) {
    if (n.cm) continue;
    const p = prefix + n.k.map(t => t.v).join('\u0001') + '\u0003';
    const f = map.get(p);
    if (f) { if (f.i) n.i = true; if (f.p) n.p = true; if (f.a && !n.a) n.a = f.a; if (f.secret) n.secret = true; }
    if (n.b) applyFlagsMap(n.c, p, map);
  }
}
function expandSimple(children) {
  const out = [];
  for (const n of children) {
    if (n.cm) { out.push(n); continue; }
    let head = null, cur = null;
    for (const t of n.k) {
      const nd = node([T(t.v, t.q)], true);
      if (!head) head = nd; else cur.c.push(nd);
      cur = nd;
    }
    if (n.b) cur.c = expandSimple(n.c);
    else { cur.b = false; cur.c = null; }
    out.push(head);
  }
  return out;
}

function matchChild(children, words, pos) {
  let best = null;
  for (const ch of children) {
    if (ch.cm || !ch.k.length) continue;
    const L = ch.k.length;
    if (pos + L <= words.length) {
      let ok = true;
      for (let j = 0; j < L; j++) if (ch.k[j].v !== words[pos + j]) { ok = false; break; }
      if (ok && (!best || L > best.k.length)) best = ch;
    }
  }
  return best;
}
function locateNode(holder, words) {
  let cur = holder, pos = 0, parent = null;
  while (pos < words.length) {
    const ch = matchChild(cur.c || [], words, pos);
    if (!ch) return { parent: null, node: null };
    parent = cur; pos += ch.k.length; cur = ch;
  }
  return { parent, node: cur };
}


function isBareParentNode(parent) {
  const pk = parent.k && parent.k.length ? parent.k[0].v : '';
  return parent.k && parent.k.length === 1 && ['interfaces', 'groups', 'vlans', 'routing-instances', 'logical-systems', 'tenants'].includes(pk);
}
function setOnShaped(holder, words) {
  let cur = holder; let pos = 0;
  while (pos < words.length) {
    const list = cur.c;
    // existing child whose tokens match
    let ch = matchChild(list, words, pos);
    if (ch && pos + ch.k.length <= words.length) {
      pos += ch.k.length;
      if (pos >= words.length) { if (!ch.b && false) {} return; }
      if (!ch.b) { ch.b = true; ch.c = []; }
      cur = ch; continue;
    }
    const remaining = words.length - pos;
    const w0 = words[pos];
    const pk = cur.k && cur.k.length ? cur.k[0].v : '';
    const named = E.NAMED_SET && E.NAMED_SET.has(w0) && !isBareParentNode(cur) && !(E.NAMED_LEAF_PARENTS && E.NAMED_LEAF_PARENTS.has(pk));
    if (named && remaining >= 2) {
      // named item: look for existing [kw, name]
      const ex = list.find(c => !c.cm && c.k.length === 2 && c.k[0].v === w0 && c.k[1].v === words[pos + 1]);
      if (ex) {
        pos += 2;
        if (pos >= words.length) return;
        if (!ex.b) { ex.b = true; ex.c = []; }
        cur = ex; continue;
      }
      if (remaining === 2) { list.push(node([T(w0, false), T(words[pos + 1], E.needsQuote(words[pos + 1]))], false)); return; }
      const ct = node([T(w0, false), T(words[pos + 1], E.needsQuote(words[pos + 1]))], true);
      list.push(ct); pos += 2; cur = ct; continue;
    }
    // existing container with this keyword (single token)
    const exk = list.find(c => !c.cm && c.b && c.k.length === 1 && c.k[0].v === w0);
    if (exk && remaining > 1) { pos += 1; cur = exk; continue; }
    if (remaining === 1) {
      if (!list.some(c => !c.cm && c.k.length === 1 && c.k[0].v === w0)) list.push(node([T(w0, E.needsQuote(w0))], false));
      return;
    }
    // leaf or container?
    const containerish = (E.CONTAINER_SET && E.CONTAINER_SET.has(w0)) || isBareParentNode(cur) || list.some(c => !c.cm && c.k[0] && c.k[0].v === w0 && c.b);
    if (containerish && !list.some(c => !c.cm && !c.b && c.k[0] && c.k[0].v === w0)) {
      const ct = node([T(w0, false)], true);
      list.push(ct); pos += 1; cur = ct; continue;
    }
    // leaf with values: replace existing single-valued leaf with same keyword and same arity if it is not a list
    const valsTok = words.slice(pos).map(v => T(v, E.needsQuote(v)));
    const same = list.filter(c => !c.cm && !c.b && c.k.length && c.k[0].v === w0);
    if (same.some(c => c.k.map(t => t.v).join('\u0001') === words.slice(pos).join('\u0001'))) return;
    const LISTY = ['name-server', 'address', 'application', 'source-address', 'destination-address', 'interface', 'system-services', 'protocols', 'server', 'next-hop', 'apply-groups', 'dns-name', 'source-port', 'destination-port', 'community', 'member', 'route-filter'];
    if (same.length === 1 && same[0].k.length === valsTok.length && !LISTY.includes(w0) && same[0].k.slice(0, -1).map(t => t.v).join('\u0001') === words.slice(pos, words.length - 1).join('\u0001')) {
      same[0].k = valsTok; return;
    }
    list.push(node(valsTok, false));
    return;
  }
}

function applyCommands(tree, commands) {
  const work = E.cloneTree(tree);
  const holder = { c: work.children, b: true, k: [] };
  const errors = [];
  for (const cmd of commands) {
    const tk = tokenizeCmd(cmd);
    if (!tk.length) continue;
    const op = tk[0], rest = tk.slice(1);
    try {
      if (op === 'set') {
        setOnShaped(holder, rest);
      } else if (op === 'delete') {
        const { parent, node: nd } = locateNode(holder, rest);
        if (!nd) throw new Error('delete target not found');
        if (!nd.b && nd.k.length === 1) {
          parent.c = parent.c.filter(c => c.cm || !(c.k.length && c.k[0].v === nd.k[0].v));
        } else parent.c.splice(parent.c.indexOf(nd), 1);
      } else if (op === 'rename') {
        const ti = rest.lastIndexOf('to');
        if (ti < 0) throw new Error('rename syntax');
        const src = rest.slice(0, ti), dst = rest.slice(ti + 1);
        const { node: nd } = locateNode(holder, src);
        if (!nd) throw new Error('rename target not found');
        const keep = nd.k.slice(0, nd.k.length - dst.length);
        nd.k = keep.concat(dst.map(v => T(v, E.needsQuote(v))));
      } else if (op === 'insert') {
        let rel = rest.indexOf('before'), kind = 'before';
        if (rel < 0) { rel = rest.indexOf('after'); kind = 'after'; }
        if (rel < 0) throw new Error('insert syntax');
        const left = rest.slice(0, rel), right = rest.slice(rel + 1);
        const ident1 = left.slice(left.length - right.length);
        const pth = left.slice(0, left.length - right.length);
        const parent = pth.length ? locateNode(holder, pth).node : holder;
        if (!parent) throw new Error('insert parent not found');
        const a = matchChild(parent.c, ident1, 0), b = matchChild(parent.c, right, 0);
        if (!a || !b || a.k.length !== ident1.length || b.k.length !== right.length) throw new Error('insert element not found');
        parent.c.splice(parent.c.indexOf(a), 1);
        const j = parent.c.indexOf(b);
        parent.c.splice(kind === 'before' ? j : j + 1, 0, a);
      } else if (op === 'deactivate' || op === 'activate') {
        const { node: nd } = locateNode(holder, rest);
        if (!nd) throw new Error(op + ' target not found');
        nd.i = op === 'deactivate';
      } else if (op === 'annotate') {
        const m = /\s"((?:[^"\\]|\\.)*)"\s*$/.exec(cmd);
        if (!m) throw new Error('annotate syntax');
        const target = tokenizeCmd(cmd.slice(0, m.index)).slice(1);
        const { node: nd } = locateNode(holder, target);
        if (!nd) throw new Error('annotate target not found');
        const txt = m[1].replace(/\\"/g, '"');
        nd.a = txt || null;
      } else throw new Error('unsupported command ' + op);
    } catch (e) { errors.push({ cmd, msg: e.message }); }
  }
  work.children = holder.c;
  return { tree: work, errors };
}

function orderedSeqs(tree) {
  const res = [];
  const walk = (children, keys) => {
    if (E.isOrderedParent(keys) && keys.length) {
      res.push(keys.join('/') + ': ' + children.filter(n => !n.cm).map(n => n.k.map(t => t.v).join(' ')).join(' | '));
    }
    for (const n of children) if (n.b) walk(n.c, keys.concat([n.k.map(t => t.v).join('\u0001')]));
  };
  walk(tree.children, []);
  return res;
}

function selfCheck(orig, edited, commands) {
  const r = applyCommands(orig, commands);
  if (r.errors.length) return { ok: false, reason: 'A command could not be applied: ' + r.errors[0].cmd + ' (' + r.errors[0].msg + ')' };
  const a = E.flatLines(r.tree).slice().sort(), b = E.flatLines(edited).slice().sort();
  if (JSON.stringify(a) !== JSON.stringify(b)) {
    const sa = new Set(a), sb = new Set(b);
    return { ok: false, reason: 'Applying the change commands does not reproduce the edited configuration (' + a.filter(x => !sb.has(x)).length + ' extra, ' + b.filter(x => !sa.has(x)).length + ' missing statements).' };
  }
  const oa = orderedSeqs(r.tree), ob = orderedSeqs(edited);
  if (JSON.stringify(oa) !== JSON.stringify(ob)) return { ok: false, reason: 'Applying the change commands gives a different rule order than the edited configuration.' };
  const ia = E.flatLines(r.tree).filter(x => x.startsWith('deactivate')).sort();
  return { ok: true };
}

Object.assign(E, { applyCommands, selfCheck, tokenizeCmd, orderedSeqs });
})(typeof window !== 'undefined' ? window : globalThis);
