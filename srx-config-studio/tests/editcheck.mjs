import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { E, here, inputFiles, tempDir } from './helper.mjs';
const tmp = tempDir();
for (const file of inputFiles()) {
const r = E.parse(fs.readFileSync(file, 'utf8'));
const orig = r.tree;
const K = n => n.k.map(t => t.v);
function find(children, pred) { for (const n of children) { if (!n.cm && pred(K(n), n)) return n; if (n.c) { const f = find(n.c, pred); if (f) return f; } } return null; }
function parentOf(children, target) { for (const n of children) { if (n === target) return children; if (n.c) { const f = parentOf(n.c, target); if (f) return f; } } return null; }
const results = [];
function trial(name, fn) {
  const ed = E.cloneTree(orig);
  try { const ok = fn(ed); if (ok === false) { results.push({ name, skip: true }); return; } } catch (e) { results.push({ name, error: String(e) }); return; }
  const d = E.diffTrees(orig, ed);
  fs.writeFileSync(path.join(tmp, 'sim_orig.conf'), E.serCurly(orig));
  fs.writeFileSync(path.join(tmp, 'sim_edit.conf'), E.serCurly(ed));
  fs.writeFileSync(path.join(tmp, 'sim_cmds.txt'), d.commands.join('\n') + '\n');
  let res;
  try { res = execFileSync('python3', [path.join(here, 'simapply.py'), path.join(tmp, 'sim_orig.conf'), path.join(tmp, 'sim_cmds.txt'), path.join(tmp, 'sim_edit.conf')], { encoding: 'utf8' }).trim(); }
  catch (e) { res = 'SIMERROR ' + (e.stderr || e.message).slice(0, 300); }
  results.push({ name, cmds: d.commands.length, res, sample: d.commands.slice(0, 6) });
}
const polParent = (t) => { const p = find(t.children, k => k[0] === 'policies'); if (!p) return null; const has = c => (c.c || []).some(x => K(x)[0] === 'policy'); const stack = [...(p.c || [])]; while (stack.length) { const c = stack.shift(); if (c.b && has(c)) return c; if (c.c) stack.push(...c.c); } return p; };
trial('disable rule', ed => { const tz = polParent(ed); const pol = tz.c.find(c => K(c)[0] === 'policy'); if (!pol) return false; pol.i = !pol.i; });
trial('delete rule', ed => { const tz = polParent(ed); const i = tz.c.findIndex(c => K(c)[0] === 'policy'); if (i < 0) return false; tz.c.splice(i, 1); });
trial('reorder rules', ed => { const p = find(ed.children, k => k[0] === 'policies'); if (!p) return false; const tz = (p.c || []).find(c => c.b && c.c.filter(x => K(x)[0] === 'policy').length >= 2); if (!tz) return false; const idx = tz.c.map((c, i) => K(c)[0] === 'policy' ? i : -1).filter(i => i >= 0); const a = idx[0], b = idx[idx.length - 1]; const tmp = tz.c[a]; tz.c[a] = tz.c[b]; tz.c[b] = tmp; });
trial('add rule at top', ed => { const tz = polParent(ed); const src = tz.c.find(c => K(c)[0] === 'policy'); if (!src) return false; const cp = E.cloneNode(src); cp.k = [cp.k[0], { v: 'new-rule-x', q: false }]; tz.c.unshift(cp); });
trial('rename rule', ed => { const tz = polParent(ed); const pol = tz.c.find(c => K(c)[0] === 'policy'); if (!pol) return false; pol.k[1] = { v: pol.k[1].v + '-renamed', q: false }; });
trial('change hostname', ed => { const h = find(ed.children, k => k[0] === 'host-name'); if (!h) return false; h.k[1] = { v: 'NEW-HOST', q: false }; });
trial('delete one name-server', ed => { const sys = find(ed.children, k => k[0] === 'system'); if (!sys) return false; const ns = sys.c.filter(c => K(c)[0] === 'name-server'); if (ns.length < 2) return false; sys.c.splice(sys.c.indexOf(ns[0]), 1); });
trial('change description with special chars', ed => { const pol = find(ed.children, (k, n) => k[0] === 'policy' && n.b); if (!pol) return false; pol.c.push({ id: 999999, k: [{ v: 'description', q: false }, { v: 'a "quoted" <b>&; {x} =1+1', q: true }], b: false, c: null, i: false, p: false, a: null, cm: false }); });
trial('add static route', ed => { let ro = find(ed.children, k => k[0] === 'routing-options'); if (!ro) return false; let st = (ro.c || []).find(c => K(c)[0] === 'static'); if (!st) { st = { id: 1, k: [{ v: 'static', q: false }], b: true, c: [], i: false, p: false, a: null, cm: false }; ro.c.push(st); } st.c.push({ id: 2, k: [{ v: 'route', q: false }, { v: '198.51.100.0/24', q: false }], b: true, c: [{ id: 3, k: [{ v: 'next-hop', q: false }, { v: '192.0.2.1', q: false }], b: false, c: null, i: false, p: false, a: null, cm: false }], i: false, p: false, a: null, cm: false }); });
for (const x of results) {
  assert(!x.error, x.name + ': ' + x.error);
  if (!x.skip) assert(['OK exact', 'OK same statements and order', 'OK same content and rule order'].includes(x.res), path.basename(file) + ' / ' + x.name + ': ' + x.res);
}
console.log('ok simulated edits', path.basename(file), results.filter(x => !x.skip).length, 'checked,', results.filter(x => x.skip).length, 'skipped');
}
