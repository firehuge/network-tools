// IPv4 set math over IR address names, so emitters can decide whether one rule's match covers another's
// (NAT rule vs security policy) without guessing. Unresolvable names (FQDN, geo, IPv6) yield null.

export const ip2n = (ip) => { const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(String(ip || "").trim()); return m && [m[1], m[2], m[3], m[4]].every((o) => +o <= 255) ? ((+m[1] << 24) >>> 0) + (+m[2] << 16) + (+m[3] << 8) + +m[4] : null; };
export const n2ip = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
export const prefixToMask = (p) => n2ip(p === 0 ? 0 : (0xffffffff << (32 - p)) >>> 0);
export function cidrRange(c) { const [ip, p = "32"] = String(c).split("/"); const a = ip2n(ip); const pl = Number(p); if (a === null || !(pl >= 0 && pl <= 32)) return null; const size = 2 ** (32 - pl); const s = a - (a % size); return [s, s + size - 1]; }
export const ANY = [[0, 0xffffffff]];

// name -> [[start, end], ...] or null; "any"/"all" -> ANY
export function expand(ctx, names, extra = [], depth = 0) {
  if (!names || !names.length) return ANY;
  const out = [];
  for (const n of names) {
    if (n === "any" || n === "all") return ANY;
    const r = one(ctx, n, extra, depth); if (!r) return null; out.push(...r);
  }
  return merge(out);
}
function one(ctx, n, extra, depth) {
  if (depth > 10) return null;
  if (/^[\d.]+(\/\d+)?$/.test(n)) { const r = cidrRange(n.includes("/") ? n : `${n}/32`); return r ? [r] : null; }
  const pools = [ctx, ...extra];
  for (const c of pools) {
    const a = (c.addresses || []).find((x) => x.name === n);
    if (a) {
      if (a.type === "ip-netmask") { const r = cidrRange(a.value); return r ? [r] : null; }
      if (a.type === "ip-range") { const [s, e] = String(a.value).split("-").map(ip2n); return s !== null && e !== null && e >= s ? [[s, e]] : null; }
      return null;
    }
    const g = (c.addressGroups || []).find((x) => x.name === n);
    if (g) {
      if (g.dynamicFilter) return null;
      const out = []; for (const m of g.members) { const r = one(ctx, m, extra, depth + 1); if (!r) return null; out.push(...r); }
      if (!g.exclude || !g.exclude.length) return out;
      // exclusion group: members minus excluded ranges
      const ex = []; for (const m of g.exclude) { const r = one(ctx, m, extra, depth + 1); if (!r) return null; ex.push(...r); }
      return subtract(merge(out), merge(ex));
    }
  }
  return null;
}
function subtract(a, b) {
  let cur = a;
  for (const [x, y] of b) { const nx = []; for (const [s, e] of cur) { if (y < s || x > e) { nx.push([s, e]); continue; } if (x > s) nx.push([s, x - 1]); if (y < e) nx.push([y + 1, e]); } cur = nx; }
  return cur;
}
export function merge(rs) {
  const s = rs.slice().sort((a, b) => a[0] - b[0]); const out = [];
  for (const r of s) { const last = out[out.length - 1]; if (last && r[0] <= last[1] + 1) last[1] = Math.max(last[1], r[1]); else out.push([r[0], r[1]]); }
  return out;
}
// every range of b inside the union a
export const covers = (a, b) => !!a && !!b && b.every(([s, e]) => a.some(([x, y]) => s >= x && e <= y));
export const overlaps = (a, b) => !!a && !!b && a.some(([s, e]) => b.some(([x, y]) => s <= y && x <= e));
export const isAny = (r) => !!r && r.length === 1 && r[0][0] === 0 && r[0][1] === 0xffffffff;
// single host or contiguous range -> "a.b.c.d" / "a-b"; else null
export function asSpan(r) { if (!r || r.length !== 1) return null; const [s, e] = r[0]; return s === e ? n2ip(s) : `${n2ip(s)}-${n2ip(e)}`; }
