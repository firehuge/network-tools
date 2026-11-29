// Juniper SRX (Junos) source parser: `show configuration | display set` or the curly-brace config (converted to set lines).
// Model notes (Junos docs): zones are security zones; policies are per zone pair (then global); policy addresses match
// post-destination-NAT (real) addresses, so destinations behind destination/static NAT are rewritten to the pre-NAT
// address the PAN-OS / FortiOS model expects; source NAT runs after the policy. Secrets ($9$, ascii-text) are never read.
import { emptyIR, emptyContext } from "../core/ir.js";
import * as A from "../core/addrmath.js";

export const id = "srx";
export const label = "Juniper SRX (Junos set or curly config)";

export function detect(text) {
  if (/^set security (zones|policies|nat|address-book) /m.test(text)) return true;
  return /^\s*security \{/m.test(text) && /\bsecurity-zone \S+ \{/.test(text);
}

// ---------- input: set lines (tokens) ----------
function tokenize(line) {
  const out = []; const re = /"((?:[^"\\]|\\.)*)"|(\S+)/g; let m;
  while ((m = re.exec(line))) out.push(m[1] !== undefined ? m[1] : m[2]);
  return out;
}
// curly config -> set lines. Handles nesting, [ lists ], "quoted strings", comments and inactive: / protect: prefixes
// (inactive statements also produce a `deactivate` line, as `display set` does).
export function curlyToSet(text) {
  const src = text.replace(/\r\n?/g, "\n").replace(/\/\*[\s\S]*?\*\//g, " ").split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
  const toks = []; const re = /"((?:[^"\\]|\\.)*)"|([{};\[\]])|([^\s{};\[\]"]+)/g; let m;
  while ((m = re.exec(src))) toks.push(m[1] !== undefined ? { q: m[1] } : m[2] ? { p: m[2] } : { w: m[3] });
  const lines = []; const path = []; let stmt = []; let off = false; let list = null;
  const val = (t) => (t.q !== undefined ? (/[\s;{}]/.test(t.q) || t.q === "" ? `"${t.q}"` : t.q) : t.w);
  const flat = (xs) => xs.map((x) => (x && x.list ? x.list.join(" ") : x)).join(" ");
  const emit = (kw, words) => lines.push(`${kw} ${words}`.replace(/\s+/g, " ").trim());
  for (const t of toks) {
    if (t.p === "[") { list = []; continue; }
    if (t.p === "]") { stmt.push({ list }); list = null; continue; }
    if (list) { list.push(val(t)); continue; }
    if (t.p === "{") { if (off) emit("deactivate", `${path.map(flat).join(" ")} ${flat(stmt)}`); path.push(stmt); stmt = []; off = false; continue; }
    if (t.p === "}") { path.pop(); stmt = []; off = false; continue; }
    if (t.p === ";") {
      const base = path.map(flat).join(" "); const li = stmt.findIndex((x) => x && x.list);
      if (li >= 0) for (const v of stmt[li].list) emit("set", `${base} ${flat([...stmt.slice(0, li), v, ...stmt.slice(li + 1)])}`);
      else emit("set", `${base} ${flat(stmt)}`);
      if (off) emit("deactivate", `${base} ${flat(stmt)}`);
      stmt = []; off = false; continue;
    }
    let w = val(t);
    const pm = /^(inactive|protect):(.*)$/.exec(w);
    if (pm) { if (pm[1] === "inactive") off = true; if (!pm[2]) continue; w = pm[2]; }
    stmt.push(w);
  }
  return lines;
}

const ENC = { "aes-128-cbc": "aes128", "aes-192-cbc": "aes192", "aes-256-cbc": "aes256", "aes-128-gcm": "aes128gcm", "aes-256-gcm": "aes256gcm", "3des-cbc": "3des", "des-cbc": "des" };
const HASH = { sha1: "sha1", "sha-256": "sha256", "sha-384": "sha384", "sha-512": "sha512", md5: "md5", "hmac-sha1-96": "sha1", "hmac-sha-256-128": "sha256", "hmac-sha-256-96": "sha256", "hmac-sha-384": "sha384", "hmac-sha-512": "sha512", "hmac-md5-96": "md5" };
// predefined Junos applications (junos-defaults); anything else is reported
const PREDEF = {
  "junos-http": ["tcp", "80"], "junos-https": ["tcp", "443"], "junos-ssh": ["tcp", "22"], "junos-telnet": ["tcp", "23"], "junos-ftp": ["tcp", "21"], "junos-smtp": ["tcp", "25"],
  "junos-smtps": ["tcp", "465"], "junos-pop3": ["tcp", "110"], "junos-imap": ["tcp", "143"], "junos-imaps": ["tcp", "993"], "junos-dns-udp": ["udp", "53"], "junos-dns-tcp": ["tcp", "53"],
  "junos-ntp": ["udp", "123"], "junos-syslog": ["udp", "514"], "junos-snmp-agentx": ["tcp", "705"], "junos-ike": ["udp", "500"], "junos-ike-nat": ["udp", "4500"], "junos-bgp": ["tcp", "179"],
  "junos-ldap": ["tcp", "389"], "junos-ms-sql": ["tcp", "1433"], "junos-radius": ["udp", "1812"], "junos-radacct": ["udp", "1813"], "junos-tftp": ["udp", "69"], "junos-rdp": ["tcp", "3389"],
  "junos-smb": ["tcp", "445"], "junos-sqlnet-v2": ["tcp", "1521"], "junos-mysql": ["tcp", "3306"], "junos-nfs": ["udp", "2049"], "junos-dhcp-relay": ["udp", "67"], "junos-dhcp-client": ["udp", "68"],
  "junos-ping": ["icmp", 8], "junos-icmp-ping": ["icmp", 8], "junos-icmp-all": ["icmp", null], "junos-pingv6": ["unsupported", "ICMPv6"], "junos-gre": ["ip", 47], "junos-ospf": ["ip", 89],
};
const DAYS = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"];
const SVC_MAP = { ping: "ping", ssh: "ssh", https: "https", http: "http", "web-management": "https", snmp: "snmp", telnet: "telnet" };

export function parse(text) {
  const isSet = /^\s*(set|deactivate) /m.test(text);
  const raw = isSet ? text.replace(/\r\n?/g, "\n").split("\n").map((l) => l.trim()).filter((l) => /^(set|deactivate) /.test(l)) : curlyToSet(text);
  // a block that is set once but has no children in curly form still yields its own set line; that is harmless
  const ir = emptyIR({ vendor: "srx", format: isSet ? "set" : "curly", version: null });
  const ctx = emptyContext("default", "single"); ir.contexts.push(ctx);
  const X = { srx: {} };
  const finding = (section, ref, message, severity = "warning") => ir.findings.push({ severity, section, context: ctx.name, ref, message, sourceLine: null });
  const S = [], deact = [];
  for (const l of raw) { const t = tokenize(l); if (t[0] === "set") S.push(t.slice(1)); else deact.push(t.slice(1)); }
  const isInactive = (t) => deact.some((d) => d.every((x, i) => t[i] === x));
  const at = (...prefix) => S.filter((t) => prefix.every((p, i) => p === null || t[i] === p)).map((t) => t.slice(prefix.length)).filter(() => true);
  const atRaw = (...prefix) => S.filter((t) => prefix.every((p, i) => p === null || t[i] === p));
  const first = (...prefix) => (at(...prefix)[0] || [])[0] || null;
  if (S.some((t) => t[0] === "groups") || S.some((t) => t[0] === "apply-groups")) finding("system", "groups", "configuration groups are not expanded: export with `show configuration | display inheritance | display set`", "warning");
  ir.source.version = first("version");

  // ---------- system ----------
  const host = first("system", "host-name"); if (host) { ctx.system.push({ key: "hostname", value: host, vendorExt: X }); ir.source.hostname = host; }
  const tz = first("system", "time-zone"); if (tz) ctx.system.push({ key: "timezone", value: tz, vendorExt: X });
  const ns = at("system", "name-server").map((t) => t[0]); if (ns.length) ctx.system.push({ key: "dns", servers: ns, domain: first("system", "domain-name"), vendorExt: X });
  const ntp = [...new Set(at("system", "ntp", "server").map((t) => t[0]))]; if (ntp.length) ctx.system.push({ key: "ntp", sync: "enable", type: "custom", servers: ntp, vendorExt: X });
  for (const h of new Set(at("system", "syslog", "host").map((t) => t[0]))) ctx.logging.push({ key: "syslog", server: h, port: at("system", "syslog", "host", h, "port").map((t) => t[0])[0] || "514", mode: "udp", facility: at("system", "syslog", "host", h, "facility-override").map((t) => t[0])[0] || null, vendorExt: X });
  for (const st of new Set(at("security", "log", "stream").map((t) => t[0]))) { const h = at("security", "log", "stream", st, "host").map((t) => t[0])[0]; if (h && !ctx.logging.some((l) => l.server === h)) ctx.logging.push({ key: "syslog", server: h, port: at("security", "log", "stream", st, "host", h, "port").map((t) => t[0])[0] || "514", mode: "udp", facility: null, vendorExt: { srx: { stream: st } } }); }
  for (const u of new Set(at("system", "login", "user").map((t) => t[0]))) ctx.users.push({ kind: "local-user", name: u, vendorExt: X });
  const svcs = [...new Set(at("system", "services").map((t) => t[0]))]; if (svcs.length) ctx.management.push({ key: "admin-services", value: svcs.join(","), vendorExt: X });
  if (S.some((t) => t[0] === "chassis" && t[1] === "cluster")) { ctx.ha.push({ key: "chassis-cluster", value: "SRX chassis cluster (reth interfaces)", vendorExt: X }); finding("ha", "chassis cluster", "chassis cluster: HA is not converted; reth interfaces become plain interfaces"); }

  // ---------- interfaces ----------
  // Junos logical units: unit 0 without vlan-id -> the physical port itself; units with vlan-id -> VLAN subinterface; lo0/st0 units -> loopback/tunnel
  const ifName = new Map(); // "ge-0/0/1.0" -> model name
  const phys = [...new Set(at("interfaces").map((t) => t[0]))];
  const add = (o) => { ctx.interfaces.push({ alias: "", description: "", status: "up", mode: "static", ip: null, secondary: [], allowaccess: [], vlanId: null, parent: null, members: [], mtu: null, remoteIp: null, vendorExt: X, ...o }); return o.name; };
  const aeMembers = new Map();
  for (const p of phys) { const ae = at("interfaces", p, "gigether-options", "802.3ad").map((t) => t[0])[0] || at("interfaces", p, "ether-options", "802.3ad").map((t) => t[0])[0]; if (ae) { if (!aeMembers.has(ae)) aeMembers.set(ae, []); aeMembers.get(ae).push(p); } }
  for (const p of phys) {
    const I = (...k) => at("interfaces", p, ...k);
    const units = [...new Set(I("unit").map((t) => t[0]))];
    const kind = /^lo\d/.test(p) ? "loopback" : /^st\d/.test(p) ? "tunnel" : /^(ae|reth)\d/.test(p) ? "aggregate" : /^(irb|vlan)$/.test(p) ? "irb" : "physical";
    const desc = (I("description")[0] || [])[0] || "";
    const down = I("disable").length > 0;
    const unitIp = (u) => { const a = I("unit", u, "family", "inet", "address").map((t) => t[0]); return a; };
    const dhcp = (u) => I("unit", u, "family", "inet", "dhcp").length > 0 || I("unit", u, "family", "inet", "dhcp-client").length > 0;
    if (kind === "irb") { for (const u of units) finding("interfaces", `${p}.${u}`, "irb / switching interfaces are not converted: rebuild the VLAN interface on the target"); continue; }
    if (kind === "loopback" || kind === "tunnel") {
      for (const u of units) { const a = unitIp(u); const n = `${p}.${u}`; ifName.set(n, n); add({ name: n, kind, ip: a[0] || null, secondary: a.slice(1).map((x) => ({ ip: x, allowaccess: [] })), description: (I("unit", u, "description")[0] || [])[0] || "", status: down || I("unit", u, "disable").length ? "down" : "up" }); }
      continue;
    }
    const tagged = I("vlan-tagging").length > 0 || I("flexible-vlan-tagging").length > 0;
    const members = kind === "aggregate" ? aeMembers.get(p) || [] : [];
    const u0 = !tagged && units.includes("0") ? "0" : null;
    const a0 = u0 ? unitIp("0") : [];
    add({ name: p, kind, description: desc, status: down ? "down" : "up", ip: a0[0] || null, secondary: a0.slice(1).map((x) => ({ ip: x, allowaccess: [] })), mode: u0 && dhcp("0") ? "dhcp" : "static", members, mtu: Number((I("mtu")[0] || [])[0]) || null });
    if (u0) ifName.set(`${p}.0`, p);
    for (const u of units) {
      if (u === u0) continue;
      const vid = Number((I("unit", u, "vlan-id")[0] || [])[0]) || null; const a = unitIp(u); const n = `${p}.${u}`;
      if (!vid && !tagged && u !== "0") finding("interfaces", n, "logical unit without vlan-id: modelled as a VLAN subinterface");
      ifName.set(n, n); add({ name: n, kind: "vlan", parent: p, vlanId: vid || Number(u), ip: a[0] || null, secondary: a.slice(1).map((x) => ({ ip: x, allowaccess: [] })), mode: dhcp(u) ? "dhcp" : "static", description: (I("unit", u, "description")[0] || [])[0] || "" });
    }
  }
  const IF = (n) => (n ? ifName.get(n) || ifName.get(`${n}.0`) || n : n);
  // routing instances (virtual routers)
  const ris = [...new Set(at("routing-instances").map((t) => t[0]))];
  const riOf = new Map(); for (const r of ris) for (const t of at("routing-instances", r, "interface")) riOf.set(IF(t[0]), r);
  ctx.virtualRouters.push({ name: "default", interfaces: ctx.interfaces.filter((i) => !riOf.has(i.name)).map((i) => i.name), vendorExt: X });
  for (const r of ris) { const ty = first("routing-instances", r, "instance-type"); if (ty && !/virtual-router|vrf/.test(ty)) { finding("virtualRouters", r, `routing-instance type ${ty}: not converted`); continue; } ctx.virtualRouters.push({ name: r, interfaces: [...riOf].filter(([, v]) => v === r).map(([k]) => k), vendorExt: { srx: { type: ty } } }); }

  // ---------- zones ----------
  const zones = [...new Set(at("security", "zones", "security-zone").map((t) => t[0]))];
  for (const z of zones) {
    const Z = (...k) => at("security", "zones", "security-zone", z, ...k);
    const ifs = [...new Set(Z("interfaces").map((t) => IF(t[0])))];
    const zsvc = Z("host-inbound-traffic", "system-services").map((t) => t[0]);
    for (const n of ifs) {
      const it = ctx.interfaces.find((i) => i.name === n); if (!it) continue;
      const raw = [...zsvc, ...at("security", "zones", "security-zone", z, "interfaces").filter((t) => IF(t[0]) === n && t[1] === "host-inbound-traffic" && t[2] === "system-services").map((t) => t[3])];
      const acc = raw.includes("all") ? ["ping", "ssh", "https"] : raw.map((s) => SVC_MAP[s]).filter(Boolean);
      it.allowaccess = [...new Set([...it.allowaccess, ...acc])];
    }
    ctx.zones.push({ name: z, interfaces: ifs, intrazone: "deny", description: (Z("description")[0] || [])[0] || "", mode: "layer3", vendorExt: X });
  }
  if (S.some((t) => t[0] === "security" && t[1] === "zones" && t[2] === "functional-zone")) finding("zones", "functional-zone management", "functional-zone management: out-of-band management is not converted", "info");

  // ---------- address books ----------
  // books: global + per zone (legacy zone address-book) + named books attached to zones. Name clashes with different
  // values are renamed <name>_<zone>; lookups resolve in the zone's book first, then global.
  const books = new Map(); // book -> { zones: [], entries: Map(name -> def) }
  const book = (b) => { if (!books.has(b)) books.set(b, { zones: [], addr: new Map(), sets: new Map() }); return books.get(b); };
  const readBook = (b, rows) => {
    const B = book(b);
    for (const t of rows) {
      if (t[0] === "address" && t[1]) {
        const n = t[1], r = t.slice(2); let d = B.addr.get(n) || { description: "" };
        if (r[0] === "description") d.description = r[1];
        else if (r[0] === "dns-name") { d.type = "fqdn"; d.value = r[1]; }
        else if (r[0] === "range-address") { d.type = "ip-range"; d.value = `${r[1]}-${r[3]}`; }
        else if (r[0] === "wildcard-address") { const [ip, mask] = r[1].split("/"); const inv = /^\d+\.\d+\.\d+\.\d+$/.test(mask || "") ? mask.split(".").map((o) => 255 - Number(o)).join(".") : mask; d.type = "wildcard"; d.value = `${ip}/${inv}`; } // Junos masks mark the bits that must match; the IR (Cisco/PAN-OS) stores the inverse
        else if (r[0] && /^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(r[0])) { d.type = "ip-netmask"; d.value = r[0].includes("/") ? r[0] : `${r[0]}/32`; }
        else if (r[0] && r[0].includes(":")) { d.type = "unsupported"; d.value = r[0]; d.v6 = true; }
        B.addr.set(n, d);
      } else if (t[0] === "address-set" && t[1]) {
        const s = B.sets.get(t[1]) || { members: [], description: "" };
        if (t[2] === "address" || t[2] === "address-set") s.members.push(t[3]); else if (t[2] === "description") s.description = t[3];
        B.sets.set(t[1], s);
      } else if (t[0] === "attach" && t[1] === "zone") B.zones.push(t[2]);
    }
  };
  readBook("global", at("security", "address-book", "global"));
  for (const b of new Set(at("security", "address-book").map((t) => t[0]))) if (b !== "global") readBook(b, at("security", "address-book", b));
  for (const z of zones) { const rows = at("security", "zones", "security-zone", z, "address-book"); if (rows.length) { readBook(`zone:${z}`, rows); book(`zone:${z}`).zones.push(z); } }
  const irName = new Map(); // `${book}\u0000${name}` -> model name
  const used = new Map(); // model name -> value signature
  for (const [b, B] of books) {
    const tag = b === "global" ? "" : B.zones[0] || b.replace(/^zone:/, "");
    for (const [n, d] of B.addr) {
      const sig = `a:${d.type}:${d.value}`; let m = n;
      if (used.has(m) && used.get(m) !== sig) m = `${n}_${tag}`;
      irName.set(`${b}\u0000${n}`, m);
      if (!used.has(m)) { used.set(m, sig); ctx.addresses.push({ name: m, type: d.type || "unsupported", value: d.value || "", description: d.description || "", vendorExt: { srx: { book: b, ...(d.v6 ? { ipv6: true } : {}) } } }); if (d.v6) finding("addresses", m, "IPv6 address: not converted"); }
    }
  }
  const resolve = (zonesCtx, n) => {
    if (n === "any" || n === "any-ipv4") return "any";
    if (n === "any-ipv6") return null;
    for (const [b, B] of books) if (b !== "global" && zonesCtx.some((z) => B.zones.includes(z)) && (B.addr.has(n) || B.sets.has(n))) return irName.get(`${b}\u0000${n}`) || n;
    const g = books.get("global"); if (g && (g.addr.has(n) || g.sets.has(n))) return irName.get(`global\u0000${n}`) || n;
    for (const [b, B] of books) if (B.addr.has(n) || B.sets.has(n)) return irName.get(`${b}\u0000${n}`) || n;
    return n;
  };
  for (const [b, B] of books) {
    const zs = b === "global" ? [] : B.zones;
    for (const [n, s] of B.sets) {
      let m = n; const sig = `g:${s.members.join(",")}`;
      if (used.has(m) && used.get(m) !== sig) m = `${n}_${zs[0] || b}`;
      irName.set(`${b}\u0000${n}`, m);
    }
  }
  for (const [b, B] of books) {
    const zs = b === "global" ? [] : B.zones;
    for (const [n, s] of B.sets) { const m = irName.get(`${b}\u0000${n}`); if (ctx.addressGroups.some((g) => g.name === m)) continue; used.set(m, "g"); ctx.addressGroups.push({ name: m, members: s.members.map((x) => resolve(zs, x)), exclude: [], description: s.description, vendorExt: { srx: { book: b } } }); }
  }
  const addrNames = new Set(ctx.addresses.map((a) => a.name));
  const inline = (cidr) => { const c = cidr.includes("/") ? cidr : `${cidr}/32`; if (c === "0.0.0.0/0") return "any";
    const ex = ctx.addresses.find((a) => a.type === "ip-netmask" && a.value === c && (a.vendorExt.srx || {}).book === "global") || ctx.addresses.find((a) => a.type === "ip-netmask" && a.value === c && !(a.vendorExt.srx || {}).pool); if (ex) return ex.name; const n = c.endsWith("/32") ? `H-${c.split("/")[0]}` : `N-${c.replace("/", "-")}`; if (!addrNames.has(n)) { addrNames.add(n); ctx.addresses.push({ name: n, type: "ip-netmask", value: c, description: "", vendorExt: { srx: { derived: true } } }); } return n; };

  // ---------- applications ----------
  const svcNames = new Set();
  const portRange = (p) => (p == null ? null : String(p).replace(/^(\d+)-(\d+)$/, "$1-$2"));
  const mkSvc = (name, proto, dst, srcp, extra = {}) => {
    if (svcNames.has(name)) return name; svcNames.add(name);
    const base = { name, description: "", category: "", tcp: [], udp: [], sctp: [], vendorExt: X, ...extra };
    if (proto === "tcp" || proto === "udp" || proto === "sctp") { base.protocol = "ports"; base[proto].push({ dst: dst || "1-65535", src: srcp || null }); }
    else if (proto === "icmp") { base.protocol = "icmp"; base.icmpType = dst == null ? null : Number(dst); base.icmpCode = null; }
    else if (/^\d+$/.test(String(proto))) { base.protocol = "ip"; base.ipProtocol = Number(proto); }
    else { base.protocol = "unsupported"; base.reason = String(proto); }
    ctx.services.push(base); return name;
  };
  const appNames = [...new Set(at("applications", "application").map((t) => t[0]))];
  const PN = { tcp: "tcp", udp: "udp", icmp: "icmp", sctp: "sctp", gre: 47, esp: 50, ah: 51, ospf: 89, pim: 103, igmp: 2 };
  for (const a of appNames) {
    const Ap = (...k) => at("applications", "application", a, ...k);
    const terms = [...new Set(Ap("term").map((t) => t[0]))];
    const one = (rows) => { const g = (k) => (rows.find((t) => t[0] === k) || [])[1]; return { proto: g("protocol"), dst: g("destination-port"), src: g("source-port"), icmp: g("icmp-type"), timeout: g("inactivity-timeout"), alg: g("application-protocol") }; };
    const defs = terms.length ? terms.map((tn) => one(Ap("term", tn))) : [one(Ap())];
    const desc = (Ap("description")[0] || [])[0] || "";
    const pnum = (p) => (PN[p] !== undefined ? PN[p] : /^\d+$/.test(p || "") ? Number(p) : p);
    const PORTS = { http: "80", https: "443", ssh: "22", telnet: "23", ftp: "21", smtp: "25", domain: "53", ntp: "123", snmp: "161", syslog: "514", ldap: "389", bgp: "179" };
    const port = (p) => (p == null ? null : PORTS[p] || portRange(p));
    if (defs.length === 1) {
      const d = defs[0]; const pr = pnum(d.proto);
      const name = mkSvc(a, pr, pr === "icmp" ? d.icmp : port(d.dst), port(d.src), { description: desc });
      const so = ctx.services.find((s) => s.name === name); if (d.timeout) so.vendorExt = { srx: { inactivityTimeout: d.timeout } }; if (d.alg) finding("services", a, `application-protocol ${d.alg} (ALG): the target's own ALG handling applies`, "info");
    } else if (defs.every((d) => ["tcp", "udp", "sctp"].includes(d.proto))) {
      svcNames.add(a); const s = { name: a, description: desc, category: "", tcp: [], udp: [], sctp: [], protocol: "ports", vendorExt: X };
      for (const d of defs) s[d.proto].push({ dst: port(d.dst) || "1-65535", src: port(d.src) });
      ctx.services.push(s);
    } else {
      const members = defs.map((d, i) => { const pr = pnum(d.proto); return mkSvc(`${a}-t${i + 1}`, pr, pr === "icmp" ? d.icmp : port(d.dst), port(d.src)); });
      ctx.serviceGroups.push({ name: a, members, description: `${desc} (multi-term application)`.trim(), vendorExt: X });
    }
  }
  const predef = (n) => {
    if (svcNames.has(n) || ctx.serviceGroups.some((g) => g.name === n)) return n;
    const p = PREDEF[n];
    if (!p) return null;
    if (p[0] === "unsupported") return mkSvc(n, "unsupported", null, null, { reason: p[1] });
    return mkSvc(n, p[0] === "ip" ? p[1] : p[0], p[0] === "icmp" ? p[1] : p[0] === "ip" ? null : p[1], null, { vendorExt: { srx: { predefined: true } } });
  };
  for (const s of new Set(at("applications", "application-set").map((t) => t[0]))) {
    const members = at("applications", "application-set", s).filter((t) => t[0] === "application" || t[0] === "application-set").map((t) => t[1]);
    ctx.serviceGroups.push({ name: s, members: members.map((m) => predef(m) || m), description: "", vendorExt: X });
  }
  const svcRef = (n) => { if (n === "any") return "any"; const r = predef(n); if (r) return r; finding("services", n, "predefined Junos application not in the FCT table: create the service manually"); return mkSvc(n, "unsupported", null, null, { reason: "unknown predefined Junos application" }); };

  // ---------- schedulers ----------
  for (const s of new Set(at("schedulers", "scheduler").map((t) => t[0]))) {
    const R = at("schedulers", "scheduler", s);
    const sd = (R.find((t) => t[0] === "start-date") || [])[1], ed = (R.find((t) => t[0] === "start-date") || [])[3];
    if (sd && ed) { const f = (x) => { const [d, tm] = x.split("."); return `${tm.slice(0, 5)} ${d.replace(/-/g, "/")}`; }; ctx.schedules.push({ name: s, type: "onetime", start: f(sd), end: f(ed), vendorExt: X }); continue; }
    const win = new Map(); // "start-end" -> days
    const dayRows = (d) => R.filter((t) => t[0] === d);
    for (const d of DAYS) {
      const rows = dayRows(d).length ? dayRows(d) : dayRows("daily");
      if (rows.some((t) => t[1] === "exclude")) continue;
      const st = rows.filter((t) => t[1] === "start-time");
      for (const t of st) { const k = `${t[2].slice(0, 5)}-${t[4].slice(0, 5)}`; if (!win.has(k)) win.set(k, []); win.get(k).push(d); }
      if (rows.some((t) => t[1] === "all-day")) { const k = "00:00-23:59"; if (!win.has(k)) win.set(k, []); win.get(k).push(d); }
    }
    const ws = [...win];
    if (ws.length === 1) ctx.schedules.push({ name: s, type: "recurring", days: ws[0][1], start: ws[0][0].split("-")[0], end: ws[0][0].split("-")[1], vendorExt: X });
    else if (ws.length > 1) { ws.forEach(([k, days], i) => ctx.schedules.push({ name: `${s}-${i + 1}`, type: "recurring", days, start: k.split("-")[0], end: k.split("-")[1], derived: s, vendorExt: X })); ctx.schedules.push({ name: s, type: "group", members: ws.map((_, i) => `${s}-${i + 1}`), vendorExt: { srx: { splitWindows: true } } }); }
    else finding("schedules", s, "scheduler without a usable window: not converted");
  }

  // ---------- routes ----------
  const table = [];
  const zoneOfIf = (n) => (ctx.zones.find((z) => z.interfaces.includes(n)) || {}).name || null;
  for (const it of ctx.interfaces) if (it.ip && zoneOfIf(it.name)) { const r = A.cidrRange(it.ip); if (r) table.push({ r, len: Number(it.ip.split("/")[1]), ifn: it.name, vr: riOf.get(it.name) || "default" }); }
  const connectedIf = (ip, vr) => { const n = A.ip2n(ip); let best = null; for (const t of table) if (t.vr === vr && n >= t.r[0] && n <= t.r[1] && (!best || t.len > best.len)) best = t; return best ? best.ifn : null; };
  let rn = 0;
  const readRoutes = (rows, vr) => {
    const dests = [...new Set(rows.filter((t) => t[0] === "route").map((t) => t[1]))];
    for (const d of dests) {
      const R = rows.filter((t) => t[0] === "route" && t[1] === d).map((t) => t.slice(2));
      const pref = Number((R.find((t) => t[0] === "preference") || [])[1]) || 5;
      const hops = R.filter((t) => t[0] === "next-hop").map((t) => t[1]);
      const q = R.filter((t) => t[0] === "qualified-next-hop"); const qh = [...new Set(q.map((t) => t[1]))];
      const base = { vr, destination: d.includes("/") ? d : `${d}/32`, priority: 0, enabled: !isInactive(["routing-options", "static", "route", d]), comment: "", vendorExt: X };
      if (R.some((t) => t[0] === "discard" || t[0] === "reject")) { ctx.routes.push({ name: `route-${++rn}`, gateway: null, interface: null, distance: pref, blackhole: true, ...base }); continue; }
      for (const h of hops) { const ifn = /^\d/.test(h) ? connectedIf(h, vr) : IF(h); ctx.routes.push({ name: `route-${++rn}`, gateway: /^\d/.test(h) ? h : null, interface: ifn, distance: pref, blackhole: false, ...base }); }
      for (const h of qh) { const qp = Number((q.find((t) => t[1] === h && t[2] === "preference") || [])[3]) || pref; ctx.routes.push({ name: `route-${++rn}`, gateway: /^\d/.test(h) ? h : null, interface: /^\d/.test(h) ? connectedIf(h, vr) : IF(h), distance: qp, blackhole: false, ...base }); }
    }
  };
  readRoutes(at("routing-options", "static"), "default");
  for (const r of ris) readRoutes(at("routing-instances", r, "routing-options", "static"), r);
  // route lookup for egress zones (default instance)
  const rtab = [...table.filter((t) => t.vr === "default").map((t) => ({ r: t.r, len: t.len, ifn: t.ifn }))];
  for (const r of ctx.routes) if (r.vr === "default" && !r.blackhole && r.interface) { const rr = A.cidrRange(r.destination); if (rr) rtab.push({ r: rr, len: Number(r.destination.split("/")[1]), ifn: r.interface }); }
  const lookupZone = (span) => { let best = null; for (const t of rtab) if (span[0] >= t.r[0] && span[1] <= t.r[1] && (!best || t.len > best.len)) best = t; return best ? zoneOfIf(best.ifn) : null; };
  const egressZones = (names) => { const sp = A.expand(ctx, names); if (!sp || A.isAny(sp)) return null; const out = new Set(); for (const s of sp) { const z = lookupZone(s); if (!z) return null; out.add(z); } return [...out]; };

  // ---------- BGP ----------
  const asn = first("routing-options", "autonomous-system");
  const groups = [...new Set(at("protocols", "bgp", "group").map((t) => t[0]))];
  if (groups.length) {
    const b = { kind: "bgp", name: "bgp", as: asn, routerId: first("routing-options", "router-id"), neighbors: [], networks: [], redistribute: [], vendorExt: X };
    for (const g of groups) {
      const G = (...k) => at("protocols", "bgp", "group", g, ...k);
      const gAs = (G("peer-as")[0] || [])[0]; const la = (G("local-address")[0] || [])[0] || null; const mh = G("multihop").length > 0;
      for (const n of new Set(G("neighbor").map((t) => t[0]))) { const nAs = (G("neighbor", n, "peer-as")[0] || [])[0] || gAs; b.neighbors.push({ ip: n, remoteAs: nAs, description: (G("neighbor", n, "description")[0] || [])[0] || "", multihop: mh, updateSource: la ? IF(la) : null }); }
      for (const ex of G("export").map((t) => t[0])) {
        const P = at("policy-options", "policy-statement", ex);
        for (const t of P) { const i = t.indexOf("route-filter"); if (i >= 0 && t[i + 1]) b.networks.push(t[i + 1]); const j = t.indexOf("protocol"); if (j >= 0 && t[j - 1] === "from" && ["static", "direct", "connected"].includes(t[j + 1])) b.redistribute.push({ source: t[j + 1] === "direct" ? "connected" : t[j + 1], routeMap: ex }); }
      }
    }
    b.networks = [...new Set(b.networks)]; ctx.dynamicRouting.push(b);
  }
  for (const p of ["ospf", "ospf3", "rip", "isis"]) if (at("protocols", p).length) ctx.dynamicRouting.push({ kind: p, name: p, unsupported: true, vendorExt: X });

  // ---------- VPN ----------
  const ikeProp = (n) => { const P = (k) => (at("security", "ike", "proposal", n, k)[0] || [])[0]; return { enc: P("encryption-algorithm"), auth: P("authentication-algorithm"), dh: P("dh-group"), life: Number(P("lifetime-seconds")) || 28800, method: P("authentication-method") }; };
  const espProp = (n) => { const P = (k) => (at("security", "ipsec", "proposal", n, k)[0] || [])[0]; return { enc: P("encryption-algorithm"), auth: P("authentication-algorithm"), life: Number(P("lifetime-seconds")) || 3600 }; };
  const word = (enc, auth, esp) => { const e = ENC[enc]; if (!e) return `unsupported:${enc}`; if (/gcm/.test(e)) return esp ? e : `${e}-${HASH[auth] || "sha256"}`; return `${e}-${HASH[auth] || "sha1"}`; };
  const STD_IKE = { standard: [["aes128-sha1", "2"], ["3des-sha1", "2"]], compatible: [["3des-sha1", "2"], ["des-sha1", "2"]], "suiteb-gcm-128": [["aes128gcm-sha256", "19"]], "suiteb-gcm-256": [["aes256gcm-sha384", "20"]] };
  const policyVpns = new Set();
  for (const v of new Set(at("security", "ipsec", "vpn").map((t) => t[0]))) {
    const V = (...k) => at("security", "ipsec", "vpn", v, ...k);
    const gw = (V("ike", "gateway")[0] || [])[0]; const ipol = (V("ike", "ipsec-policy")[0] || [])[0];
    const bind = (V("bind-interface")[0] || [])[0];
    const G = (...k) => at("security", "ike", "gateway", gw, ...k);
    if (!gw || !G().length) { ctx.vpn.push({ kind: "unsupported", name: v, reason: "IPsec VPN without an IKE gateway (manual key?)", vendorExt: X }); continue; }
    if (!bind) { policyVpns.add(v); ctx.vpn.push({ kind: "unsupported", name: v, reason: "policy-based VPN (then permit tunnel ipsec-vpn): rebuild as a route-based tunnel (st0 + routes)", vendorExt: X }); continue; }
    const ikePolicy = (G("ike-policy")[0] || [])[0]; const IP = (...k) => at("security", "ike", "policy", ikePolicy, ...k);
    const pnames = IP("proposals").map((t) => t[0]); const pset = (IP("proposal-set")[0] || [])[0];
    let props = [], dh = [], life = 28800, method = null;
    for (const pn of pnames) { const p = ikeProp(pn); props.push(word(p.enc, p.auth)); if (p.dh) dh.push(p.dh.replace(/^group/, "")); life = p.life; method = p.method; }
    if (!pnames.length && pset && STD_IKE[pset]) { props = STD_IKE[pset].map((x) => x[0]); dh = STD_IKE[pset].map((x) => x[1]); }
    const ver = (G("version")[0] || [])[0]; const addr = (G("address")[0] || [])[0]; const dyn = G("dynamic").length > 0;
    const lid = G("local-identity")[0] || []; const rid = G("remote-identity")[0] || [];
    const ext = (G("external-interface")[0] || [])[0];
    ctx.vpn.push({ kind: "ike-gateway", name: v, interface: IF(ext), localIp: (G("local-address")[0] || [])[0] || null, remoteGw: addr || null, type: dyn || !addr ? "dynamic" : "static",
      ikeVersion: ver === "v2-only" ? "2" : "1", ikeVersionRaw: ver || "v1-only", mode: ((IP("mode")[0] || [])[0]) === "aggressive" ? "aggressive" : "main", proposals: props, dhGroups: [...new Set(dh)], lifetime: life,
      localId: lid[1] || null, peerId: rid[1] || null, authmethod: method && /rsa|ecdsa|signature/.test(method) ? "signature" : "psk", hasPsk: IP("pre-shared-key").length > 0,
      natTraversal: G("no-nat-traversal").length ? "disable" : "enable", dpd: G("dead-peer-detection").length ? "on-idle" : "on-demand", passive: G("passive").length > 0, tunnelInterface: IF(bind), profileName: null,
      vendorExt: { srx: { ikeGateway: gw, ikePolicy, proposalSet: pset || null } } });
    const IPP = (...k) => at("security", "ipsec", "policy", ipol, ...k);
    const epn = IPP("proposals").map((t) => t[0]); const eps = (IPP("proposal-set")[0] || [])[0];
    let esp = epn.map((n) => { const p = espProp(n); return word(p.enc, p.auth, true); }); const elife = epn.length ? espProp(epn[0]).life : 3600;
    if (!esp.length && eps === "standard") esp = ["3des-sha1", "aes128-sha1"];
    const pfs = (IPP("perfect-forward-secrecy", "keys")[0] || [])[0];
    const sels = [];
    for (const ts of new Set(V("traffic-selector").map((t) => t[0]))) sels.push({ name: `${v}-${ts}`, local: (V("traffic-selector", ts, "local-ip")[0] || [])[0], remote: (V("traffic-selector", ts, "remote-ip")[0] || [])[0] });
    const pl = (V("ike", "proxy-identity", "local")[0] || [])[0], pr = (V("ike", "proxy-identity", "remote")[0] || [])[0];
    if (!sels.length && (pl || pr)) sels.push({ name: `${v}-p2`, local: pl || "0.0.0.0/0", remote: pr || "0.0.0.0/0" });
    if (!sels.length) sels.push({ name: `${v}-p2`, local: "0.0.0.0/0", remote: "0.0.0.0/0" });
    for (const s of sels) ctx.vpn.push({ kind: "ipsec-tunnel", name: s.name, phase1: v, proposals: esp, pfs: !!pfs, dhGroups: pfs ? [pfs.replace(/^group/, "")] : [], lifetime: elife, local: s.local, remote: s.remote, protocol: null, autoNegotiate: V("establish-tunnels", "immediately").length > 0 || true, tunnel: IF(bind), vendorExt: X });
  }
  for (const g of new Set(at("security", "ike", "gateway").map((t) => t[0]))) if (!ctx.vpn.some((x) => x.vendorExt && x.vendorExt.srx && x.vendorExt.srx.ikeGateway === g) && ![...policyVpns].some((v) => (at("security", "ipsec", "vpn", v, "ike", "gateway")[0] || [])[0] === g)) finding("vpn", g, "IKE gateway not used by any IPsec VPN: not converted", "info");

  // ---------- NAT ----------
  const nat = [];
  const pools = new Map(); // source pools
  for (const p of new Set(at("security", "nat", "source", "pool").map((t) => t[0]))) {
    const P = at("security", "nat", "source", "pool", p);
    const addrs = P.filter((t) => t[0] === "address").map((t) => (t[2] === "to" ? `${t[1].split("/")[0]}-${t[3].split("/")[0]}` : t[1]));
    const names = addrs.map((a, i) => { const n = addrs.length > 1 ? `${p}-${i + 1}` : p; if (!addrNames.has(n)) { addrNames.add(n); ctx.addresses.push({ name: n, type: a.includes("-") ? "ip-range" : "ip-netmask", value: a.includes("-") || a.includes("/") ? a : `${a}/32`, description: `SRX source NAT pool ${p}`, vendorExt: { srx: { pool: p } } }); } return n; });
    pools.set(p, { names, pat: !P.some((t) => t[0] === "port" && t[1] === "no-translation"), fallback: P.some((t) => t[0] === "overflow-pool" && t[1] === "interface") });
  }
  const dpools = new Map();
  for (const p of new Set(at("security", "nat", "destination", "pool").map((t) => t[0]))) {
    const P = at("security", "nat", "destination", "pool", p);
    const a = (P.find((t) => t[0] === "address" && t[1] !== "port") || [])[1];
    const pr = P.find((t) => t[0] === "address" && (t[1] === "port" || t[2] === "port")); const port = pr ? (t => (t[1] === "port" ? t[2] : t[3]))(pr) : null;
    dpools.set(p, { addr: a, port: port ? Number(port) : null });
  }
  const ruleSets = (kind) => [...new Set(at("security", "nat", kind, "rule-set").map((t) => t[0]))];
  const rsFrom = (kind, rs) => { const f = at("security", "nat", kind, "rule-set", rs, "from"); return { zones: f.filter((t) => t[0] === "zone").map((t) => t[1]), ifs: f.filter((t) => t[0] === "interface").map((t) => IF(t[1])), ri: f.filter((t) => t[0] === "routing-instance").map((t) => t[1]) }; };
  const rsTo = (rs) => { const f = at("security", "nat", "source", "rule-set", rs, "to"); return { zones: f.filter((t) => t[0] === "zone").map((t) => t[1]), ifs: f.filter((t) => t[0] === "interface").map((t) => IF(t[1])), ri: f.filter((t) => t[0] === "routing-instance").map((t) => t[1]) }; };
  const zonesOf = (sel) => [...new Set([...sel.zones, ...sel.ifs.map(zoneOfIf).filter(Boolean)])];
  const matchList = (R, key) => R.filter((t) => t[0] === "match" && t[1] === key).map((t) => t[2]);
  const portSvc = (proto, port) => { const n = `${proto.toUpperCase()}-${port}`; return mkSvc(n, proto, String(port), null); };
  const natAddr = (R, key, keyName, zs) => [...matchList(R, key).map(inline), ...matchList(R, keyName).map((n) => resolve(zs, n))];
  const statics = []; // { fromZones, real (cidr), mapped (cidr), realName, mappedName }
  const dnats = []; // { fromZones, pre (name/cidr), real (cidr), realName, port, prePort, proto }
  // static NAT (evaluated first on Junos)
  for (const rs of ruleSets("static")) {
    const from = rsFrom("static", rs); const fz = zonesOf(from);
    for (const r of new Set(at("security", "nat", "static", "rule-set", rs, "rule").map((t) => t[0]))) {
      const R = at("security", "nat", "static", "rule-set", rs, "rule", r);
      const dst = natAddr(R, "destination-address", "destination-address-name", fz);
      const pre = (R.find((t) => t[0] === "then" && t[1] === "static-nat" && t[2] === "prefix") || [])[3];
      const preName = (R.find((t) => t[0] === "then" && t[1] === "static-nat" && t[2] === "prefix-name") || [])[3];
      const realName = pre ? inline(pre) : preName ? resolve([], preName) : null;
      if (!realName || dst.length !== 1) { finding("natPolicies", `${rs}/${r}`, "static NAT rule with several or no addresses: not converted"); continue; }
      const realZ = egressZones([realName]) || [];
      statics.push({ fromZones: fz, mappedName: dst[0], realName });
      nat.push({ kind: "rule", name: `${rs}-${r}`, enabled: !isInactive(["security", "nat", "static", "rule-set", rs, "rule", r]), description: `SRX static NAT ${rs}/${r}`, toInterface: null, service: "any", natType: "ipv4",
        from: realZ.length ? realZ : ["any"], to: fz.length ? fz : ["any"], sources: [realName], destinations: ["any"], snat: { type: "static", address: dst[0], bidirectional: true }, dnat: null, vendorExt: { srx: { kind: "static", ruleSet: rs } } });
    }
  }
  for (const rs of ruleSets("destination")) {
    const from = rsFrom("destination", rs); const fz = zonesOf(from);
    for (const r of new Set(at("security", "nat", "destination", "rule-set", rs, "rule").map((t) => t[0]))) {
      const R = at("security", "nat", "destination", "rule-set", rs, "rule", r);
      const dst = natAddr(R, "destination-address", "destination-address-name", fz);
      const src = natAddr(R, "source-address", "source-address-name", fz);
      const dport = matchList(R, "destination-port")[0]; const proto = matchList(R, "protocol")[0] || (dport ? "tcp" : null);
      const off = R.some((t) => t[0] === "then" && t[1] === "destination-nat" && t[2] === "off");
      const pool = (R.find((t) => t[0] === "then" && t[1] === "destination-nat" && t[2] === "pool") || [])[3];
      const dp = pool ? dpools.get(pool) : null;
      const enabled = !isInactive(["security", "nat", "destination", "rule-set", rs, "rule", r]);
      const service = dport && proto ? portSvc(proto, dport) : "any";
      const preZ = egressZones(dst) || fz;
      if (off || !dp) { nat.push({ kind: "rule", name: `${rs}-${r}`, enabled, description: `SRX destination NAT ${rs}/${r} (off)`, toInterface: null, service, natType: "ipv4", from: fz, to: preZ, sources: src.length ? src : ["any"], destinations: dst.length ? dst : ["any"], snat: null, dnat: null, vendorExt: { srx: { kind: "destination" } } }); continue; }
      const realName = inline(dp.addr);
      dnats.push({ fromZones: fz, preName: dst[0], realName, port: dp.port, prePort: dport ? Number(dport) : null, proto: proto || "tcp" });
      nat.push({ kind: "rule", name: `${rs}-${r}`, enabled, description: `SRX destination NAT ${rs}/${r} -> pool ${pool}`, toInterface: null, service, natType: "ipv4", from: fz, to: preZ, sources: src.length ? src : ["any"], destinations: dst, snat: null, dnat: { address: realName, port: dp.port }, vendorExt: { srx: { kind: "destination", pool } } });
    }
  }
  // source NAT rule-sets: interface > zone > routing-instance context (Junos precedence), then config order
  const srs = ruleSets("source").map((rs) => ({ rs, from: rsFrom("source", rs), to: rsTo(rs) }));
  const prec = (x) => (x.from.ifs.length || x.to.ifs.length ? 0 : x.from.zones.length || x.to.zones.length ? 1 : 2);
  srs.sort((a, b) => prec(a) - prec(b));
  for (const { rs, from, to } of srs) {
    const fz = zonesOf(from), tz = zonesOf(to);
    if (from.ri.length || to.ri.length) finding("natPolicies", rs, "routing-instance NAT context: zones derived from the instance's interfaces are not used; review");
    for (const r of new Set(at("security", "nat", "source", "rule-set", rs, "rule").map((t) => t[0]))) {
      const R = at("security", "nat", "source", "rule-set", rs, "rule", r);
      const src = natAddr(R, "source-address", "source-address-name", fz); const dst = natAddr(R, "destination-address", "destination-address-name", tz);
      const dport = matchList(R, "destination-port")[0]; const proto = matchList(R, "protocol")[0];
      const th = R.find((t) => t[0] === "then" && t[1] === "source-nat") || [];
      let snat = null;
      if (th[2] === "interface") { const egIf = to.ifs[0] || (ctx.zones.find((z) => z.name === tz[0]) || { interfaces: [] }).interfaces.find((n) => (ctx.interfaces.find((i) => i.name === n) || {}).ip || (ctx.interfaces.find((i) => i.name === n) || {}).mode === "dhcp"); snat = { type: "interface", interface: egIf || null, ip: null }; }
      else if (th[2] === "pool") { const p = pools.get(th[3]); if (!p) { finding("natPolicies", `${rs}/${r}`, `source pool ${th[3]} not defined`); continue; } snat = { type: "pool", addresses: p.names, pat: p.pat, fallback: p.fallback }; }
      else if (th[2] !== "off") { finding("natPolicies", `${rs}/${r}`, "source NAT rule without then source-nat: skipped"); continue; }
      nat.push({ kind: "rule", name: `${rs}-${r}`, enabled: !isInactive(["security", "nat", "source", "rule-set", rs, "rule", r]), description: `SRX source NAT ${rs}/${r}${th[2] === "off" ? " (off)" : ""}`, toInterface: null, service: dport && proto ? portSvc(proto, dport) : "any", natType: "ipv4",
        from: fz.length ? fz : ["any"], to: tz.length ? tz : ["any"], sources: src.length ? src : ["any"], destinations: dst.length ? dst : ["any"], snat, dnat: null, vendorExt: { srx: { kind: "source" } } });
    }
  }
  if (at("security", "nat", "proxy-arp").length) finding("natPolicies", "proxy-arp", "proxy-arp entries: the target answers ARP for NAT addresses on its own (check per target)", "info");
  ctx.natPolicies.push(...nat);

  // ---------- security policies ----------
  const pols = []; const seen = new Set();
  const addrOf = (zs, list) => (list.includes("any") || list.includes("any-ipv4") ? ["any"] : list.map((n) => resolve(zs, n)).filter(Boolean));
  const mkPolicy = (name, fromZ, toZ, P, inactive) => {
    const M = (k) => P.filter((t) => t[0] === "match" && t[1] === k).map((t) => t[2]);
    const then = P.filter((t) => t[0] === "then").map((t) => t.slice(1));
    const act = (then.find((t) => ["permit", "deny", "reject"].includes(t[0])) || ["deny"])[0];
    const notes = []; let enabled = !inactive;
    let srcs = addrOf(fromZ, M("source-address")); let dsts = addrOf(toZ, M("destination-address"));
    let services = M("application").map(svcRef);
    if (services.includes("any") || !services.length) services = ["any"];
    if (M("source-address-excluded").length || P.some((t) => t[0] === "match" && t[1] === "source-address-excluded")) notes.push("source negated");
    const dyn = M("dynamic-application").filter((x) => x !== "any" && x !== "none");
    if (dyn.length) { enabled = false; notes.push(`FCT-REVIEW: dynamic-application ${dyn.join(",")} (AppID) not converted`); }
    if (M("source-identity").filter((x) => x !== "any").length) { enabled = false; notes.push("FCT-REVIEW: source-identity (user) match not converted"); }
    if (M("url-category").filter((x) => x !== "any" && x !== "none").length) { enabled = false; notes.push("FCT-REVIEW: url-category match not converted"); }
    if (then.some((t) => t[0] === "permit" && t[1] === "tunnel")) { enabled = false; notes.push(`FCT-REVIEW: policy-based VPN ${(then.find((t) => t[1] === "tunnel") || [])[3] || ""}: rebuild as route-based`); }
    if (then.some((t) => t[0] === "permit" && t[1] === "application-services")) notes.push("application-services (IDP/UTM/AppSecure) not converted");
    // destination behind static / destination NAT: policy matches the real address; the targets match the pre-NAT one
    const same = (x, y) => { if (x === y) return true; const a = A.expand(ctx, [x]), b = A.expand(ctx, [y]); return !!a && !!b && A.covers(a, b) && A.covers(b, a); };
    if (!dsts.includes("any")) {
      for (const s of statics) if ((s.fromZones.length === 0 || fromZ.some((z) => s.fromZones.includes(z))) && dsts.some((d) => same(d, s.realName))) { dsts = dsts.map((d) => (same(d, s.realName) ? s.mappedName : d)); notes.push(`destination ${s.realName} -> static NAT ${s.mappedName} (SRX policies match the translated address)`); }
      for (const d of dnats) if ((d.fromZones.length === 0 || fromZ.some((z) => d.fromZones.includes(z))) && dsts.some((x) => same(x, d.realName))) {
        dsts = dsts.map((x) => (same(x, d.realName) ? d.preName : x)); notes.push(`destination ${d.realName} -> pre-NAT ${d.preName} (SRX policies match the translated address)`);
        if (d.port && d.prePort && d.port !== d.prePort) { services = services.map((sv) => { const so = ctx.services.find((x) => x.name === sv); return so && so.protocol === "ports" && (so[d.proto] || []).length === 1 && so[d.proto][0].dst === String(d.port) ? portSvc(d.proto, d.prePort) : sv; }); notes.push(`port ${d.port} -> pre-NAT port ${d.prePort}`); }
      }
    }
    let nm = name; let k = 1; while (seen.has(nm)) nm = `${name}-${++k}`; seen.add(nm);
    const logs = then.filter((t) => t[0] === "log").map((t) => t[1]);
    const sch = (P.find((t) => t[0] === "scheduler-name") || [])[1] || "always";
    pols.push({ id: nm, name: nm, uuid: null, enabled, fromInterfaces: fromZ, toInterfaces: toZ, sources: srcs.length ? srcs : ["any"], destinations: dsts.length ? dsts : ["any"], sourceNegate: false, destinationNegate: false, serviceNegate: false, services,
      applications: [], appCategories: [], appGroups: [], urlCategories: [], action: act === "permit" ? "accept" : "deny", sourceAction: act === "reject" ? "reset-both" : act, schedule: sch, users: [], fsso: [], internetService: false, internetServiceNames: [],
      log: logs.length ? "all" : "disable", logStart: logs.includes("session-init"), nat: false, ippool: false, poolnames: [], profiles: {}, comment: [(P.find((t) => t[0] === "description") || [])[1] || "", ...notes].filter(Boolean).join(" | ").slice(0, 1000), ruleType: "universal", tags: [], vendorExt: { srx: {} } });
  };
  const pairs = []; for (const t of atRaw("security", "policies", "from-zone")) { const k = `${t[3]}\u0000${t[5]}`; if (t[4] === "to-zone" && !pairs.includes(k)) pairs.push(k); }
  for (const k of pairs) {
    const [fz, tz] = k.split("\u0000");
    for (const p of new Set(at("security", "policies", "from-zone", fz, "to-zone", tz, "policy").map((t) => t[0]))) {
      const P = at("security", "policies", "from-zone", fz, "to-zone", tz, "policy", p);
      mkPolicy(p, [fz], [tz], P, isInactive(["security", "policies", "from-zone", fz, "to-zone", tz, "policy", p]));
    }
  }
  for (const p of new Set(at("security", "policies", "global", "policy").map((t) => t[0]))) {
    const P = at("security", "policies", "global", "policy", p);
    const fz = P.filter((t) => t[0] === "match" && t[1] === "from-zone").map((t) => t[2]); const tz = P.filter((t) => t[0] === "match" && t[1] === "to-zone").map((t) => t[2]);
    mkPolicy(p, fz.length && !fz.includes("any") ? fz : [], tz.length && !tz.includes("any") ? tz : [], P, isInactive(["security", "policies", "global", "policy", p]));
  }
  const dp = (at("security", "policies", "default-policy")[0] || [])[0];
  if (dp === "permit-all") { pols.push({ ...pols[0], id: "default-permit-all", name: "default-permit-all" }); Object.assign(pols[pols.length - 1], { enabled: true, fromInterfaces: [], toInterfaces: [], sources: ["any"], destinations: ["any"], services: ["any"], action: "accept", sourceAction: "permit", schedule: "always", log: "all", logStart: false, comment: "SRX default-policy permit-all" }); }
  ctx.securityPolicies.push(...pols);
  if (at("security", "idp").length || at("security", "utm").length) finding("profiles", "idp/utm", "IDP / UTM security profiles are not converted", "info");
  if (at("security", "flow").length) finding("system", "security flow", "security flow options (TCP MSS, session timeouts) are not converted", "info");
  return ir;
}
