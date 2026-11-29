// PAN-OS "set" lines -> XML config tree, so converted output can be loaded with the XML API
// (type=config action=set) or "load config partial". Pure string work; used by the lab harness and tests.

// Which tokens open a list of named entries, keyed by the parent node name ("<entry>" children use the list name + "/entry").
const LISTS = {
  "": ["devices"], "devices/entry": ["vsys", "template", "device-group"], config: ["devices"],
  interface: ["ethernet", "aggregate-ethernet"], loopback: ["units"], tunnel: ["units", "ipsec"], layer3: ["units", "ip"], "units/entry": ["ip"],
  network: ["virtual-router"], dhcp: ["interface"], profiles: ["interface-management-profile"], ip: ["static-route"],
  protocol: ["redist-profile"], bgp: ["peer-group", "redist-rules"], "peer-group/entry": ["peer"],
  ike: ["gateway"], "crypto-profiles": ["ike-crypto-profiles", "ipsec-crypto-profiles"], "auto-key": ["proxy-id", "ike-gateway"],
  server: ["reserved"], "log-settings": ["syslog", "profiles"], "syslog/entry": ["server"], "profiles/entry": ["match-list"],
  security: ["rules"], nat: ["rules"], "default-security-rules": ["rules"],
  scope: ["zone", "address", "address-group", "service", "service-group", "schedule"],
};
// Valueless keywords that end a line (presence containers / choices).
const FLAGS = new Set(["discard", "dynamic", "layer3", "any", "redist", "no-redist"]);
const VSYS_LIKE = new Set(["vsys/entry", "device-group/entry"]);

export function tokenize(line) {
  const out = []; let i = 0;
  while (i < line.length) {
    const c = line[i];
    if (c === " ") { i++; continue; }
    if (c === "[") { const arr = []; i++; for (;;) { while (line[i] === " ") i++; if (line[i] === "]" || i >= line.length) { i++; break; } const [tok, ni] = word(line, i); arr.push(tok); i = ni; } out.push(arr); continue; }
    const [tok, ni] = word(line, i); out.push(tok); i = ni;
  }
  return out;
}
function word(line, i) {
  if (line[i] === '"') { let s = ""; i++; while (i < line.length && line[i] !== '"') { if (line[i] === "\\") i++; s += line[i++]; } return [s, i + 1]; }
  let s = ""; while (i < line.length && line[i] !== " " && line[i] !== "]") s += line[i++]; return [s, i];
}

// Tree node: { tag, name?, children: Map(key -> node), text?, members? }
const node = (tag, name) => ({ tag, name, children: new Map() });
function child(n, tag, name) { const k = name === undefined ? tag : `${tag}\u0000${name}`; if (!n.children.has(k)) n.children.set(k, node(tag, name)); return n.children.get(k); }

// Firewall lines get the device / vsys1 prefix that the CLI adds implicitly.
function implicitPrefix(tokens, target) {
  if (target === "panorama") return ["devices", "localhost.localdomain"];
  const t = tokens[0];
  if (t === "deviceconfig" || t === "network" || t === "vsys") return ["devices", "localhost.localdomain"];
  if (t === "shared") return [];
  return ["devices", "localhost.localdomain", "vsys", "vsys1"];
}

export function setLinesToTree(text, target = "firewall") {
  const root = node("config");
  for (const raw of text.split("\n")) {
    const line = raw.trim(); if (!line.startsWith("set ")) continue;
    let toks = tokenize(line.slice(4));
    toks = [...implicitPrefix(toks, target), ...toks];
    let cur = root; const stack = [""];
    for (let i = 0; i < toks.length; i++) {
      const t = toks[i]; const parentKey = stack[stack.length - 1]; const isLast = i === toks.length - 1;
      if (Array.isArray(t)) { cur.members = t; break; }
      const listsHere = [...(LISTS[parentKey] || []), ...(VSYS_LIKE.has(parentKey) ? LISTS.scope : [])];
      if (listsHere.includes(t) && !isLast && !Array.isArray(toks[i + 1])) { // "x [ a b ]" is a member list even where x can hold entries (vsys import virtual-router)
        const name = toks[++i]; cur = child(child(cur, t), "entry", name); stack.push(`${t}/entry`); continue;
      }
      if (isLast) { child(cur, t); break; }
      const next = toks[i + 1];
      const flag = FLAGS.has(next) && (next !== "any" || t === "protocol"); // "protocol any" (proxy ID) is a choice; "service any" (NAT) is a value
      if (i + 1 === toks.length - 1 && !Array.isArray(next) && !flag) { child(cur, t).text = next; break; }
      cur = child(cur, t); stack.push(t);
    }
  }
  return root;
}

const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");
export function toXml(n) {
  const attrs = n.name !== undefined ? ` name="${esc(n.name)}"` : "";
  let inner = "";
  if (n.members) inner += n.members.map((m) => `<member>${esc(m)}</member>`).join("");
  if (n.text !== undefined) inner += esc(n.text);
  for (const c of n.children.values()) inner += toXml(c);
  return `<${n.tag}${attrs}>${inner}</${n.tag}>`;
}
export const innerXml = (n) => [...n.children.values()].map(toXml).join("");
// Find a node by tag/name path, e.g. ["devices", "localhost.localdomain"].
export function find(root, path) {
  let cur = root;
  for (let i = 0; i < path.length; i += 2) {
    const list = cur.children.get(path[i]); if (!list) return null;
    cur = path[i + 1] === undefined ? list : list.children.get(`entry\u0000${path[i + 1]}`); if (!cur) return null;
  }
  return cur;
}
