// Generic FortiOS CLI backup tokenizer: config / edit / set / unset / next / end -> nested tree.
// Handles quoted strings with escapes and multi-line quoted values (certificates, comments).
// Vendor semantics live in fortigate.js; this file only builds the tree.

export function tokenizeLine(line) {
  const out = []; let i = 0;
  while (i < line.length) {
    const c = line[i];
    if (c === " " || c === "\t") { i++; continue; }
    if (c === '"') {
      let s = ""; i++;
      while (i < line.length && line[i] !== '"') { if (line[i] === "\\" && i + 1 < line.length) i++; s += line[i++]; }
      i++; out.push(s); continue;
    }
    let s = ""; while (i < line.length && line[i] !== " " && line[i] !== "\t") s += line[i++];
    out.push(s);
  }
  return out;
}

// Join physical lines whose quotes are unbalanced so a multi-line value becomes one logical line.
function logicalLines(text) {
  const raw = text.replace(/\r\n?/g, "\n").split("\n");
  const out = []; let buf = null; let start = 0;
  raw.forEach((l, idx) => {
    if (buf === null) { buf = l; start = idx + 1; } else buf += "\n" + l;
    const quotes = (buf.replace(/\\./g, "").match(/"/g) || []).length;
    if (quotes % 2 === 0) { out.push({ text: buf, line: start }); buf = null; }
  });
  if (buf !== null) out.push({ text: buf, line: start });
  return out;
}

export function parseFortiTree(text) {
  const root = { type: "root", children: [], header: null };
  const stack = [root];
  for (const { text: l, line } of logicalLines(text)) {
    const t = l.trim();
    if (!t) continue;
    if (t.startsWith("#")) { if (!root.header && t.startsWith("#config-version=")) root.header = t.slice(1); continue; }
    const tok = tokenizeLine(t);
    const top = stack[stack.length - 1];
    switch (tok[0]) {
      case "config": { const n = { type: "config", path: tok.slice(1).join(" "), children: [], settings: {}, line }; top.children.push(n); stack.push(n); break; }
      case "edit": { const n = { type: "edit", key: tok[1], children: [], settings: {}, line }; top.children.push(n); stack.push(n); break; }
      case "set": top.settings[tok[1]] = tok.slice(2); break;
      case "unset": top.settings[tok[1]] = null; break;
      case "next": case "end": if (stack.length > 1) stack.pop(); break;
      default: (root.unknown ||= []).push({ line, text: t });
    }
  }
  return root;
}

export const findConfig = (node, path) => node.children.find((c) => c.type === "config" && c.path === path);
