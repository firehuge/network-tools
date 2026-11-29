// Small dependency-free XML reader (no DOMParser, so it runs in Node tests and the offline page alike).
// Produces { tag, attrs, children, text } nodes. Handles attributes, CDATA, comments, PIs, DOCTYPE and the five
// predefined entities plus numeric character references. Good enough for vendor config exports; not a validator.

const ENT = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
export const xmlDecode = (s) => s.replace(/&(#x[0-9a-f]+|#\d+|\w+);/gi, (m, e) => (e[0] === "#" ? String.fromCodePoint(e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : Number(e.slice(1))) : ENT[e] ?? m));

export function parseXml(text) {
  const root = { tag: "#root", attrs: {}, children: [], text: "" };
  const stack = [root]; let i = 0; const n = text.length;
  while (i < n) {
    const lt = text.indexOf("<", i);
    if (lt === -1) { stack[stack.length - 1].text += xmlDecode(text.slice(i)); break; }
    if (lt > i) stack[stack.length - 1].text += xmlDecode(text.slice(i, lt));
    if (text.startsWith("<!--", lt)) { const e = text.indexOf("-->", lt + 4); i = e === -1 ? n : e + 3; continue; }
    if (text.startsWith("<![CDATA[", lt)) { const e = text.indexOf("]]>", lt + 9); stack[stack.length - 1].text += text.slice(lt + 9, e === -1 ? n : e); i = e === -1 ? n : e + 3; continue; }
    if (text[lt + 1] === "?" || text[lt + 1] === "!") { const e = text.indexOf(">", lt); i = e === -1 ? n : e + 1; continue; }
    const gt = findTagEnd(text, lt);
    const raw = text.slice(lt + 1, gt);
    if (raw[0] === "/") {
      const tag = raw.slice(1).trim();
      // tolerate stray closers: pop to the matching open tag if there is one
      const at = stack.map((x) => x.tag).lastIndexOf(tag);
      if (at > 0) stack.length = at;
      i = gt + 1; continue;
    }
    const selfClose = raw.endsWith("/");
    const body = selfClose ? raw.slice(0, -1) : raw;
    const m = body.match(/^\s*([^\s/>]+)/); const tag = m ? m[1] : "";
    const attrs = {};
    for (const a of body.slice(m ? m[0].length : 0).matchAll(/([^\s=]+)\s*=\s*("([^"]*)"|'([^']*)')/g)) attrs[a[1]] = xmlDecode(a[3] ?? a[4] ?? "");
    const node = { tag, attrs, children: [], text: "" };
    stack[stack.length - 1].children.push(node);
    if (!selfClose) stack.push(node);
    i = gt + 1;
  }
  return root;
}
function findTagEnd(text, lt) {
  let q = null;
  for (let j = lt + 1; j < text.length; j++) {
    const c = text[j];
    if (q) { if (c === q) q = null; } else if (c === '"' || c === "'") q = c; else if (c === ">") return j;
  }
  return text.length;
}

// Navigation helpers. All return safe empties so parsers can chain without null checks.
export const kids = (n, tag) => (n ? n.children.filter((c) => tag === undefined || c.tag === tag) : []);
export const kid = (n, tag) => (n ? n.children.find((c) => c.tag === tag) || null : null);
export function at(n, path) { let cur = n; for (const t of path.split("/").filter(Boolean)) { cur = kid(cur, t); if (!cur) return null; } return cur; }
export const txt = (n, path, d = null) => { const x = path ? at(n, path) : n; const t = x ? x.text.trim() : ""; return t === "" ? d : t; };
export const entries = (n, path) => kids(path ? at(n, path) : n, "entry");
export const ename = (e) => e.attrs.name;
// <x><member>a</member><member>b</member></x> -> [a, b]; a bare <x>a</x> -> [a]
export function members(n, path) { const x = path ? at(n, path) : n; if (!x) return []; const m = kids(x, "member").map((c) => c.text.trim()); return m.length ? m : x.text.trim() ? [x.text.trim()] : []; }
export const yes = (n, path) => txt(n, path) === "yes";
