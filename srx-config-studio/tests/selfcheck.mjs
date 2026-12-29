import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { E, inputFiles } from './helper.mjs';
const kw=(n,w)=>!n.cm&&n.k.length&&n.k[0].v===w;
for (const f of inputFiles()) {
  const parsed = E.parse(fs.readFileSync(f,'utf8'));
  assert(parsed.tree, 'could not parse ' + path.basename(f));
  assert.deepEqual(parsed.errors, []);
  const t = parsed.tree;
  const res = [];
  const run = (name, fn) => { const ed = E.cloneTree(t); if (fn(ed) === false) { res.push(name + ':skip'); return; } const d = E.diffTrees(t, ed); const sc = E.selfCheck(t, ed, d.commands); res.push(name + ':' + (sc.ok ? 'ok' : 'FAIL ' + sc.reason)); };
  const policies = (tr) => { const out = []; (function w(ch, inPol) { for (const n of ch) { if (n.cm) continue; const ip = inPol || (kw(n, 'security')); if (inPol && kw(n, 'policy') && n.b) out.push(n); if (n.c) w(n.c, ip); } })(tr.children, false); return out; };
  const parents = (tr) => { const out = []; (function w(ch) { for (const n of ch) { if (n.cm) continue; if (n.b && n.c.filter(c => kw(c, 'policy')).length >= 1 && n.k.some(()=>true)) { const ps = n.c.filter(c => kw(c,'policy')); if (ps.length) out.push(n); } if (n.c) w(n.c); } })(tr.children); return out; };
  run('unedited', () => {});
  run('disable', ed => { const p = policies(ed)[0]; if (!p) return false; p.i = !p.i; });
  run('delete', ed => { const p = policies(ed)[0]; if (!p) return false; const par = parents(ed).find(x => x.c.includes(p)); par.c.splice(par.c.indexOf(p), 1); });
  run('reorder', ed => { const par = parents(ed).find(x => x.c.filter(c => kw(c,'policy')).length >= 2); if (!par) return false; const idx = par.c.map((c,i)=>kw(c,'policy')?i:-1).filter(i=>i>=0); const a=idx[0], b=idx[idx.length-1]; [par.c[a], par.c[b]] = [par.c[b], par.c[a]]; });
  run('addTop', ed => { const par = parents(ed)[0]; if (!par) return false; const src = par.c.find(c => kw(c,'policy')); const cp = E.cloneNode(src); cp.k = [cp.k[0], { v: 'zz-new-rule', q: false }]; par.c.unshift(cp); });
  run('rename', ed => { const p = policies(ed)[0]; if (!p) return false; p.k[1] = { v: p.k[1].v + '-r2', q: false }; });
  run('hostname', ed => { const sys = ed.children.find(n => kw(n,'system')); const h = sys && sys.c.find(n => kw(n,'host-name')); if (!h) return false; h.k[1] = { v: 'NEW-HOST', q: false }; });
  run('delNameServer', ed => { const sys = ed.children.find(n => kw(n,'system')); const ns = sys ? sys.c.filter(n => kw(n,'name-server')) : []; if (ns.length < 2) return false; sys.c.splice(sys.c.indexOf(ns[0]), 1); });
  assert(!res.some(x => x.includes(':FAIL')), res.join('  '));
  console.log('ok change commands', path.basename(f), res.join('  '));
}
