// Target-name helpers: sanitize to a vendor's naming rules and keep names unique per namespace.

// Returns a namer: name(ns, source) -> stable unique target name. Records renames for the report.
export function makeNamer({ maxLen = 63, clean = (s) => s, reserved = [] } = {}) {
  const taken = new Map(); // ns -> Set
  const memo = new Map();  // ns|source -> target
  return function name(ns, source, len = maxLen) {
    const key = `${ns}|${source}`;
    if (memo.has(key)) return memo.get(key);
    const set = taken.get(ns) || new Set(reserved.map((r) => r.toLowerCase())); taken.set(ns, set);
    let base = clean(String(source)).slice(0, len); let n = base; let i = 2;
    while (set.has(n.toLowerCase())) { const suf = `_${i++}`; n = base.slice(0, len - suf.length) + suf; }
    set.add(n.toLowerCase()); memo.set(key, n);
    return n;
  };
}
