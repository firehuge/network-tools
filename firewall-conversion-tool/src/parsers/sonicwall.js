// SonicWall SonicOS 6.5 / 7 source parser: the E-CLI `show current-config` output (indented blocks closed by `exit`).
// Inferred from the SonicOS E-CLI reference guide; there is no SonicWall in the lab. Model notes:
// - Address objects are bound to zones; access rules are per zone pair (from / to), ordered by priority.
// - Access rules for published servers use the public (pre-NAT) address with the server's zone as `to`; the IR uses the
//   zone of the pre-NAT destination, so such rules are re-zoned by route lookup.
// - NAT policies are ordered; inbound / outbound name interfaces. `reflexive` adds the mirrored outbound rule.
// - Built-in objects (X0 IP, X0 Subnet, LAN Subnets, WAN Primary IP; HTTP, DNS (Name Service) ...) are synthesised.
// - Site-to-site VPN policies become one route-based tunnel per policy in zone VPN; tunnel-interface policies use their
//   tunnel interface. Shared secrets are never read.
import { emptyIR, emptyContext } from "../core/ir.js";
import * as A from "../core/addrmath.js";

export const id = "sonicwall";
export const label = "SonicWall SonicOS (show current-config)";

export function detect(text) {
  return /^\s*access-rule (ipv4 |ipv6 )?from \S+ to \S+ action /m.test(text) || (/^address-object ipv4 /m.test(text) && /^(nat-policy|service-object) /m.test(text));
}

const tok = (line) => { const out = []; const re = /"((?:[^"\\]|\\.)*)"|(\S+)/g; let m; while ((m = re.exec(line))) out.push(m[1] !== undefined ? m[1].replace(/\\(.)/g, "$1") : m[2]); return out; };
// indentation tree; `exit` lines only close blocks
function tree(text) {
  const root = { t: [], kids: [], ind: -1 }; const stack = [root];
  for (const raw of text.replace(/\r\n?/g, "\n").split("\n")) {
    if (!raw.trim() || /^\s*[!#]/.test(raw)) continue;
    const ind = raw.length - raw.trimStart().length; const t = tok(raw.trim());
    while (stack.length > 1 && ind <= stack[stack.length - 1].ind) stack.pop();
    if (t[0] === "exit" || t[0] === "end") continue;
    const n = { t, kids: [], ind }; stack[stack.length - 1].kids.push(n); stack.push(n);
  }
  return root;
}
const ENC = { "aes-128": "aes128", "aes-192": "aes192", "aes-256": "aes256", "aes-gcm16-128": "aes128gcm", "aes-gcm16-256": "aes256gcm", "triple-des": "3des", des: "des" };
const HASH = { md5: "md5", "sha-1": "sha1", "sha-256": "sha256", "sha-384": "sha384", "sha-512": "sha512" };
const ICMP = { "echo-reply": 0, "destination-unreachable": 3, "source-quench": 4, redirect: 5, "echo-request": 8, "router-advertise": 9, "router-solicit": 10, "time-exceeded": 11, "parameter-problem": 12, timestamp: 13, "timestamp-reply": 14, traceroute: 30 };
const IPPROTO = { gre: 47, esp: 50, ah: 51, eigrp: 88, ospf: 89, pim: 103, igmp: 2, ipcomp: 108, l2tp: 115, "6over4": 41 };
const BUILTIN_SVC = {
  HTTP: [["tcp", "80"]], HTTPS: [["tcp", "443"]], SSH: [["tcp", "22"]], Telnet: [["tcp", "23"]], FTP: [["tcp", "21"]], "SMTP (Send E-Mail)": [["tcp", "25"]], "POP3 (Retrieve E-Mail)": [["tcp", "110"]],
  IMAP4: [["tcp", "143"]], "DNS (Name Service)": [["tcp", "53"], ["udp", "53"]], NTP: [["udp", "123"]], Syslog: [["udp", "514"]], SNMP: [["udp", "161"]], "Terminal Services": [["tcp", "3389"]],
  LDAP: [["tcp", "389"]], IKE: [["udp", "500"]], "IKE (Key Exchange)": [["udp", "500"]], BGP: [["tcp", "179"]], "MS SQL": [["tcp", "1433"]], RADIUS: [["udp", "1812"]],
};
const DAYMAP = { sun: "sunday", mon: "monday", tue: "tuesday", wed: "wednesday", thu: "thursday", fri: "friday", sat: "saturday", SU: "sunday", M: "monday", T: "tuesday", W: "wednesday", TH: "thursday", F: "friday", SA: "saturday" };
const ALLDAYS = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"];

export function parse(text) {
  const T = tree(text);
  const top = (...w) => T.kids.filter((n) => w.every((x, i) => n.t[i] === x));
  const sub = (n, ...w) => n.kids.filter((k) => w.every((x, i) => k.t[i] === x));
  const val = (n, ...w) => { const k = sub(n, ...w)[0]; return k ? k.t[w.length] : null; };
  const has = (n, ...w) => sub(n, ...w).length > 0;
  const adm = top("administration")[0];
  const hostname = adm ? val(adm, "firewall-name") : null;
  const fw = (text.match(/firmware-version\s+"?SonicOS ([\d.]+)/) || [])[1] || null;
  const ir = emptyIR({ vendor: "sonicwall", format: "e-cli", version: fw, hostname });
  const ctx = emptyContext("default", "single"); ir.contexts.push(ctx);
  const X = { sonicwall: {} };
  const finding = (section, ref, message, severity = "warning") => ir.findings.push({ severity, section, context: "default", ref, message, sourceLine: null });

  // ---------- system ----------
  if (hostname) ctx.system.push({ key: "hostname", value: hostname, vendorExt: X });
  const tm = top("time")[0]; if (tm && val(tm, "timezone")) ctx.system.push({ key: "timezone", value: val(tm, "timezone"), vendorExt: X });
  const ntp = tm ? sub(tm, "ntp", "server").map((n) => n.t[2]) : []; if (ntp.length) ctx.system.push({ key: "ntp", sync: "enable", type: "custom", servers: ntp, vendorExt: X });
  const dnsB = top("dns")[0]; const dns = dnsB ? sub(dnsB, "server").map((n) => n.t[1]) : []; if (dns.length) ctx.system.push({ key: "dns", servers: dns, domain: null, vendorExt: X });
  for (const n of T.kids.filter((k) => k.t[0] === "log" && k.t[1] === "syslog")) for (const s of sub(n, "server")) finding("logging", s.t.join(" "), "syslog server not converted (set it on the target)", "info");

  // ---------- interfaces ----------
  const mask2len = (m) => (String(m).startsWith("/") ? Number(m.slice(1)) : (A.ip2n(m) >>> 0).toString(2).replace(/0+$/, "").length);
  const mkIf = (o) => ({ alias: "", description: "", status: "up", mode: "static", ip: null, secondary: [], allowaccess: [], vlanId: null, parent: null, members: [], mtu: null, remoteIp: null, vendorExt: X, ...o });
  const zoneOf = new Map(); const defaults = [];
  const ipAssign = (n, ifn, it) => {
    const ia = sub(n, "ip-assignment")[0]; if (!ia) return;
    const z = ia.t[1]; if (z) zoneOf.set(ifn, z);
    const mode = ia.t.slice(2).filter((x) => x !== "mode")[0] || "static";
    if (mode === "static") { const ip = val(ia, "ip"), m = val(ia, "netmask"); if (ip && m) it.ip = `${ip}/${mask2len(m)}`; const gw = val(ia, "gateway"); if (gw) defaults.push({ ifn, gw }); }
    else if (mode === "dhcp") it.mode = "dhcp";
    else finding("interfaces", ifn, `ip-assignment ${mode} not converted`);
  };
  const acc = { https: "https", http: "http", ping: "ping", ssh: "ssh", snmp: "snmp" };
  for (const n of top("interface")) {
    if (n.t[1] === "ipv6") continue;
    const phys = n.t[1]; const vlan = n.t[2] === "vlan" ? Number(n.t[3]) : null; const name = vlan ? `${phys}:V${vlan}` : phys;
    if (n.t.includes("tunnel")) { finding("interfaces", n.t.join(" "), "wireless tunnel interface not converted"); continue; }
    const it = mkIf({ name, kind: vlan ? "vlan" : "physical", vlanId: vlan, parent: vlan ? phys : null, description: val(n, "comment") || "" });
    ipAssign(n, name, it);
    it.allowaccess = sub(n, "management").map((k) => acc[k.t[1]]).filter(Boolean);
    const mtu = Number(val(n, "mtu")); if (mtu && mtu !== 1500) it.mtu = mtu;
    if (has(n, "shutdown-port") || has(n, "no", "enable")) it.status = "down";
    if (has(n, "port", "redundancy") || has(n, "link-aggregation")) finding("interfaces", name, "port redundancy / link aggregation not converted");
    ctx.interfaces.push(it);
  }
  for (const a of T.kids.filter((k) => k.t[0] === "port" && k.t[1] === "aggregation")) finding("interfaces", a.t.join(" "), "port aggregation not converted (set up the LAG on the target)");
  const tunnelPolicy = new Map();
  for (const n of top("tunnel-interface", "vpn")) {
    const name = n.t[2]; const it = mkIf({ name, kind: "tunnel", description: `SonicOS VPN tunnel interface (policy ${val(n, "policy") || "-"})` });
    ipAssign(n, name, it); if (!zoneOf.has(name)) zoneOf.set(name, "VPN"); tunnelPolicy.set(val(n, "policy"), name); ctx.interfaces.push(it);
  }

  // ---------- addresses ----------
  const addrNames = new Set(); const grpNames = new Set();
  const newAddr = (a) => { if (!addrNames.has(a.name)) { addrNames.add(a.name); ctx.addresses.push({ description: "", vendorExt: X, ...a }); } return a.name; };
  const objFromTokens = (name, w, zone) => {
    const i = (k) => w.indexOf(k); const desc = zone ? `zone ${zone}` : "";
    if (i("host") >= 0) return newAddr({ name, type: "ip-netmask", value: `${w[i("host") + 1]}/32`, description: desc });
    if (i("network") >= 0) return newAddr({ name, type: "ip-netmask", value: `${w[i("network") + 1]}/${mask2len(w[i("network") + 2])}`, description: desc });
    if (i("range") >= 0) return newAddr({ name, type: "ip-range", value: `${w[i("range") + 1]}-${w[i("range") + 2]}`, description: desc });
    return null;
  };
  for (const n of top("address-object")) {
    const fam = n.t[1]; const name = n.t[2]; const inline = n.t.slice(3); const kidT = n.kids.flatMap((k) => k.t); const w = [...inline, ...kidT];
    const zone = (() => { const i = w.indexOf("zone"); return i >= 0 ? w[i + 1] : null; })();
    if (fam === "ipv4") { if (!objFromTokens(name, w, zone)) newAddr({ name, type: "unsupported", value: "", reason: "address object without host / network / range" }); }
    else if (fam === "fqdn") { let d = w[w.indexOf("domain") + 1] || ""; let desc = zone ? `zone ${zone}` : ""; if (d.startsWith("*.")) { d = d.slice(2); desc = `${desc ? `${desc} | ` : ""}SonicOS wildcard FQDN *.${d}: converted to ${d} (sub-domains not matched)`; finding("addresses", name, `wildcard FQDN *.${d} converted to ${d}`); } newAddr({ name, type: "fqdn", value: d, description: desc }); }
    else if (fam === "mac") newAddr({ name, type: "unsupported", value: w[w.indexOf("address") + 1] || "", reason: "MAC address object (layer 2 match)" });
    else if (fam === "ipv6") newAddr({ name, type: "unsupported", value: w[w.indexOf("host") + 1] || "", reason: "IPv6 address object (IPv6 is not converted)" });
    else newAddr({ name, type: "unsupported", value: "", reason: `${fam} address object` });
  }
  for (const n of top("address-group")) {
    if (n.t[1] === "ipv6") { finding("addressGroups", n.t[2], "IPv6 address group not converted"); continue; }
    const name = n.t[2]; grpNames.add(name);
    ctx.addressGroups.push({ name, members: n.kids.filter((k) => /^address-(object|group)$/.test(k.t[0])).map((k) => k.t[2]), exclude: [], description: "", vendorExt: X });
  }
  // built-in objects
  const ifByName = (n) => ctx.interfaces.find((i) => i.name === n);
  const subnetOf = (it) => { const c = A.cidrRange(it.ip); return c ? `${A.n2ip(c[0])}/${it.ip.split("/")[1]}` : null; };
  const builtin = (n) => {
    let m;
    if ((m = /^(.+) IP$/.exec(n)) && ifByName(m[1]) && ifByName(m[1]).ip) return newAddr({ name: n, type: "ip-netmask", value: `${ifByName(m[1]).ip.split("/")[0]}/32`, description: "SonicOS default object" });
    if ((m = /^(.+) Subnet$/.exec(n)) && ifByName(m[1]) && ifByName(m[1]).ip) return newAddr({ name: n, type: "ip-netmask", value: subnetOf(ifByName(m[1])), description: "SonicOS default object" });
    if (n === "WAN Primary IP" && defaults[0] && ifByName(defaults[0].ifn).ip) return newAddr({ name: n, type: "ip-netmask", value: `${ifByName(defaults[0].ifn).ip.split("/")[0]}/32`, description: "SonicOS default object" });
    if ((m = /^(.+) Subnets$/.exec(n))) {
      const mem = ctx.interfaces.filter((i) => i.ip && zoneOf.get(i.name) === m[1]).map((i) => builtin(`${i.name} Subnet`)).filter(Boolean);
      if (mem.length) { grpNames.add(n); ctx.addressGroups.push({ name: n, members: mem, exclude: [], description: "SonicOS default group", vendorExt: X }); return n; }
    }
    return null;
  };
  // address spec at w[i]: any | name X | group X | host IP | network IP M | range A B | fqdn F | mac M
  const addrSpec = (w, i) => {
    const k = w[i];
    if (!k || k === "any") return { ref: "any", next: i + 1 };
    if (k === "name" || k === "group") { const n = w[i + 1]; if (!addrNames.has(n) && !grpNames.has(n) && !builtin(n)) finding("addresses", n, "referenced address not found in the config"); return { ref: n, next: i + 2 }; }
    if (k === "host") return { ref: newAddr({ name: `H-${w[i + 1]}`, type: "ip-netmask", value: `${w[i + 1]}/32`, description: "FCT: inline host" }), next: i + 2 };
    if (k === "network") return { ref: newAddr({ name: `N-${w[i + 1]}-${mask2len(w[i + 2])}`, type: "ip-netmask", value: `${w[i + 1]}/${mask2len(w[i + 2])}`, description: "FCT: inline network" }), next: i + 3 };
    if (k === "range") return { ref: newAddr({ name: `R-${w[i + 1]}-${w[i + 2]}`, type: "ip-range", value: `${w[i + 1]}-${w[i + 2]}`, description: "FCT: inline range" }), next: i + 3 };
    if (k === "fqdn") return { ref: newAddr({ name: `F-${w[i + 1]}`, type: "fqdn", value: w[i + 1].replace(/^\*\./, ""), description: "FCT: inline FQDN" }), next: i + 2 };
    if (k === "mac") return { ref: newAddr({ name: `M-${w[i + 1]}`, type: "unsupported", value: w[i + 1], reason: "MAC address (layer 2 match)" }), next: i + 2 };
    if (k === "original") return { ref: "original", next: i + 1 };
    return { ref: "any", next: i + 1 };
  };

  // ---------- services ----------
  const svcNames = new Set(); const sgNames = new Set();
  const newSvc = (s) => { if (!svcNames.has(s.name)) { svcNames.add(s.name); ctx.services.push({ description: "", category: "", tcp: [], udp: [], sctp: [], vendorExt: X, ...s }); } return s.name; };
  const rng = (a, b) => (a === b || !b ? String(a) : `${a}-${b}`);
  const svcFromProto = (name, w) => {
    const p = (w[0] || "").toLowerCase();
    if (p === "tcp" || p === "udp") return newSvc({ name, protocol: "ports", [p]: [{ dst: rng(w[1], w[2]), src: null }] });
    if (p === "icmp") { const t = w[1]; if (!t || t === "none") return newSvc({ name, protocol: "icmp", icmpType: null, icmpCode: null }); if (ICMP[t] === undefined) return newSvc({ name, protocol: "unsupported", raw: `icmp ${t}`, reason: `ICMP type ${t}` }); return newSvc({ name, protocol: "icmp", icmpType: ICMP[t], icmpCode: null }); }
    if (p === "custom") return newSvc({ name, protocol: "ip", ipProtocol: Number(w[1]) });
    if (IPPROTO[p] !== undefined) { const s = newSvc({ name, protocol: "ip", ipProtocol: IPPROTO[p] }); if (w[1] && w[1] !== "none") { ctx.services.find((x) => x.name === s).description = `SonicOS ${p} ${w[1]}: sub-type not kept`; finding("services", name, `${p} sub-type ${w[1]} dropped (whole protocol matched)`); } return s; }
    return newSvc({ name, protocol: "unsupported", raw: w.join(" "), reason: `${p || "?"} service` });
  };
  for (const n of top("service-object")) { const w = [...n.t.slice(2), ...n.kids.flatMap((k) => k.t)]; svcFromProto(n.t[1], w); }
  const sgRaw = top("service-group").map((n) => [n.t[1], n.kids.filter((k) => /^service-(object|group)$/.test(k.t[0])).map((k) => k.t[1])]); for (const [g] of sgRaw) sgNames.add(g);
  const svcByName = (n) => {
    if (!n || n === "any" || n === "Any") return "any";
    if (svcNames.has(n) || sgNames.has(n)) return n;
    const b = BUILTIN_SVC[n]; if (b) { const o = { name: n, protocol: "ports", tcp: [], udp: [], sctp: [], description: "SonicOS default service" }; for (const [pr, d] of b) o[pr].push({ dst: d, src: null }); return newSvc(o); }
    if (n === "Ping") return newSvc({ name: n, protocol: "icmp", icmpType: 8, icmpCode: null, description: "SonicOS default service" });
    finding("services", n, "referenced service not found in the config and not a known SonicOS default"); return newSvc({ name: n, protocol: "unsupported", raw: n, reason: "unknown SonicOS service" });
  };
  for (const [g, mem] of sgRaw) ctx.serviceGroups.push({ name: g, members: mem.map(svcByName), description: "", vendorExt: X });
  const svcSpec = (w, i) => {
    const k = w[i];
    if (!k || k === "any") return { ref: "any", next: i + 1 };
    if (k === "original") return { ref: "original", next: i + 1 };
    if (k === "name" || k === "group") return { ref: svcByName(w[i + 1]), next: i + 2 };
    if (k === "protocol") return { ref: svcFromProto(`${w[i + 1].toUpperCase()}-${rng(w[i + 2], w[i + 3])}`, w.slice(i + 1, i + 4)), next: i + 4 };
    return { ref: "any", next: i + 1 };
  };

  // ---------- schedules ----------
  for (const n of top("schedule")) {
    const name = n.t[1]; const occurs = val(n, "occurs") || "recurring";
    const ev = sub(n, "event")[0];
    const dt = (s) => { const p = String(s).split(":"); return p.length >= 5 ? `${p[3]}:${p[4]} ${p[0]}/${p[1]}/${p[2]}` : null; };
    const recs = sub(n, "recurring").map((k) => { const days = k.t.slice(3); return { days: days.includes("all") || !days.length ? [...ALLDAYS] : days.map((d) => DAYMAP[d]).filter(Boolean), start: k.t[1], end: k.t[2] }; });
    if (occurs === "once" && ev) { ctx.schedules.push({ name, type: "onetime", start: dt(ev.t[1]) || "00:00 2000/01/01", end: dt(ev.t[2]) || "23:59 2099/12/31", vendorExt: X }); continue; }
    if (occurs === "mixed") finding("schedules", name, "mixed schedule: the one-time window is dropped, recurring windows kept");
    if (recs.length === 1) ctx.schedules.push({ name, type: "recurring", ...recs[0], vendorExt: X });
    else if (recs.length > 1) { recs.forEach((r, i) => ctx.schedules.push({ name: `${name}-${i + 1}`, type: "recurring", ...r, derived: name, vendorExt: X })); ctx.schedules.push({ name, type: "group", members: recs.map((_, i) => `${name}-${i + 1}`), vendorExt: { sonicwall: { splitWindows: true } } }); }
    else finding("schedules", name, "schedule without windows");
  }
  const schedNames = new Set(ctx.schedules.map((s) => s.name));
  const DEFAULT_SCHED = { "Work Hours": [["monday", "tuesday", "wednesday", "thursday", "friday"], "08:00", "17:00"], "After Hours": null, "Weekend Hours": [["saturday", "sunday"], "00:00", "23:59"] };
  let schN = 0;
  const schedSpec = (w, i, rname) => {
    const k = w[i];
    if (!k || k === "always-on") return { ref: "always", next: i + 1 };
    if (k === "name") { const n = w[i + 1]; if (!schedNames.has(n)) { const d = DEFAULT_SCHED[n]; if (d) { ctx.schedules.push({ name: n, type: "recurring", days: d[0], start: d[1], end: d[2], description: "SonicOS default schedule (default hours assumed)", vendorExt: X }); schedNames.add(n); finding("schedules", n, "SonicOS default schedule: default hours assumed, check the source"); } else finding("schedules", n, "schedule not found in the config"); } return { ref: n, next: i + 2 }; }
    if (k === "days") { const days = String(w[i + 1]).split("-").map((d) => DAYMAP[d]).filter(Boolean); const nm = `${rname}-sched${schN++ ? `-${schN}` : ""}`; ctx.schedules.push({ name: nm, type: "recurring", days, start: w[i + 3], end: w[i + 4], description: "FCT: inline schedule", vendorExt: X }); schedNames.add(nm); return { ref: nm, next: i + 5 }; }
    return { ref: "always", next: i + 1 };
  };

  // ---------- routes ----------
  for (const d of defaults) ctx.routes.push({ name: `default-${d.ifn}`, vr: "default", destination: "0.0.0.0/0", gateway: d.gw, interface: d.ifn, distance: 1, priority: 0, blackhole: false, enabled: true, comment: "interface default gateway", vendorExt: X });
  if (defaults.length > 1) finding("routes", "default", "several WAN default gateways (failover / load balancing): review on the target");
  const cidrsOf = (names) => { const sp = A.expand(ctx, names); if (!sp) return null; const out = []; for (const [s, e] of sp) { let a = s; while (a <= e) { let len = 32; while (len > 0) { const size = 2 ** (32 - (len - 1)); if (a % size !== 0 || a + size - 1 > e) break; len--; } out.push(`${A.n2ip(a)}/${len}`); a += 2 ** (32 - len); } } return out; };
  const routePolicies = T.kids.filter((k) => k.t[0] === "route-policy");
  // (route policies are read after VPN so tunnel interfaces exist)

  // ---------- VPN ----------
  const vpnIfs = [];
  for (const n of T.kids.filter((k) => k.t[0] === "vpn" && k.t[1] === "policy")) {
    const kind = n.t[2] === "ipv4" ? n.t[3] : n.t[2]; const name = n.t[2] === "ipv4" ? n.t[4] : n.t[3];
    if (!["site-to-site", "tunnel-interface"].includes(kind)) { ctx.vpn.push({ kind: "unsupported", name: name || kind, reason: `SonicOS ${kind} VPN policy (remote access / group VPN): rebuild with the target's remote access VPN`, vendorExt: X }); continue; }
    const P = (...w) => { const k = sub(n, "proposal", ...w)[0]; return k ? k.t[w.length + 1] : null; };
    const ike = (P("ike", "exchange") || "ikev2").toLowerCase();
    const e1 = ENC[P("ike", "encryption") || "aes-256"], h1 = HASH[P("ike", "authentication") || "sha-256"] || "sha256";
    const e2 = ENC[P("ipsec", "encryption") || "aes-256"], h2 = HASH[P("ipsec", "authentication") || "sha-256"] || "sha256";
    const pfsK = sub(n, "proposal", "ipsec", "perfect-forward-secrecy")[0]; const pfs = pfsK ? [pfsK.t[pfsK.t.length - 1]] : [];
    const gw = val(n, "gateway", "primary"); const bound = sub(n, "bound-to")[0];
    const bif = bound ? (bound.t[1] === "interface" ? bound.t[2] : (defaults[0] || {}).ifn) : (defaults[0] || {}).ifn;
    if (bound && bound.t[1] === "zone") finding("vpn", name, `bound to zone ${bound.t[2]}: converted on the default WAN interface`);
    if (val(n, "gateway", "secondary")) finding("vpn", name, "secondary gateway not converted");
    const auth = sub(n, "auth-method")[0]; const psk = !auth || auth.t[1] === "shared-secret";
    const routeBased = kind === "tunnel-interface";
    let tif;
    if (routeBased) { tif = tunnelPolicy.get(name); if (!tif) { tif = `vpn-${name}`.slice(0, 31); finding("vpn", name, "tunnel-interface policy without a tunnel interface in the config"); } }
    else tif = `vpn-${name}`.slice(0, 31);
    if (!ctx.interfaces.some((i) => i.name === tif)) { ctx.interfaces.push(mkIf({ name: tif, kind: "tunnel", description: `SonicOS VPN policy ${name} (${kind} on the source)`, synthetic: true })); zoneOf.set(tif, "VPN"); vpnIfs.push(tif); }
    const enabled = !has(n, "no", "enable");
    if (!enabled) finding("vpn", name, "VPN policy is disabled on the source", "info");
    ctx.vpn.push({ kind: "ike-gateway", name, interface: bif, localIp: null, remoteGw: gw, type: !gw || gw === "0.0.0.0" ? "dynamic" : "static", ikeVersion: ike === "ikev2" ? "2" : "1", ikeVersionRaw: ike, mode: ike === "aggressive" ? "aggressive" : "main",
      proposals: [e1 ? (/gcm/.test(e1) ? `${e1}-${h1}` : `${e1}-${h1}`) : `unsupported:${P("ike", "encryption")}`], dhGroups: [P("ike", "dh-group") || "14"], lifetime: Number(P("ike", "lifetime")) || 28800,
      localId: null, peerId: null, authmethod: psk ? "psk" : "signature", hasPsk: psk, natTraversal: "enable", dpd: "on-idle", passive: false, tunnelInterface: tif, profileName: null, vendorExt: { sonicwall: { kind, enabled } } });
    const sel = (dir) => { const k = sub(n, "network", dir)[0]; if (!k) return ["0.0.0.0/0"]; const s = addrSpec(k.t, 2).ref; if (s === "any") return ["0.0.0.0/0"]; return cidrsOf([s]) || []; };
    const L = routeBased ? ["0.0.0.0/0"] : sel("local"), R = routeBased ? ["0.0.0.0/0"] : sel("remote");
    let k = 0;
    for (const l of L) for (const r of R) ctx.vpn.push({ kind: "ipsec-tunnel", name: `${name}-${++k}`, phase1: name, proposals: [e2 ? (/gcm/.test(e2) ? e2 : `${e2}-${h2}`) : `unsupported:${P("ipsec", "encryption")}`], pfs: pfs.length > 0, dhGroups: pfs, lifetime: Number(P("ipsec", "lifetime")) || 3600, local: l, remote: r, protocol: null, autoNegotiate: enabled, tunnel: tif, vendorExt: X });
    if (!routeBased) for (const r of R) if (r !== "0.0.0.0/0" && !ctx.routes.some((x) => x.destination === r && x.interface === tif)) ctx.routes.push({ name: `vpn-${name}-${r}`, vr: "default", destination: r, gateway: null, interface: tif, distance: 1, priority: 0, blackhole: false, enabled: true, comment: `remote network of ${name}`, synthetic: true, vendorExt: X });
  }

  // route policies (static routes when source and service are any)
  let rn = 0;
  for (const n of routePolicies) {
    const w = n.t; if (w[1] === "ipv6") { finding("routes", w.join(" "), "IPv6 route policy not converted"); continue; }
    const i0 = w.indexOf("interface"); const ifn = w[i0 + 1]; const metric = Number(w[w.indexOf("metric") + 1]) || 1;
    const si = w.indexOf("source"), di = w.indexOf("destination"), sv = w.indexOf("service"), gi = w.indexOf("gateway");
    const src = si >= 0 ? addrSpec(w, si + 1).ref : "any"; const dst = di >= 0 ? addrSpec(w, di + 1).ref : "any"; const svc = sv >= 0 ? svcSpec(w, sv + 1).ref : "any";
    const name = val(n, "name") || `route-${++rn}`;
    if (src !== "any" || svc !== "any") { finding("routes", name, "policy-based route (source / service match) not converted"); continue; }
    let gw = null; if (gi >= 0 && w[gi + 1] === "host") gw = w[gi + 2]; else if (gi >= 0 && w[gi + 1] === "name") { const a = ctx.addresses.find((x) => x.name === w[gi + 2]); gw = a ? a.value.split("/")[0] : null; }
    for (const d of (dst === "any" ? ["0.0.0.0/0"] : cidrsOf([dst]) || [])) ctx.routes.push({ name: `${name}${d !== "0.0.0.0/0" && (cidrsOf([dst]) || []).length > 1 ? `-${d}` : ""}`, vr: "default", destination: d, gateway: gw, interface: ifn, distance: metric, priority: 0, blackhole: false, enabled: !has(n, "no", "enable"), comment: "", vendorExt: X });
  }

  // ---------- zones ----------
  const zoneInfo = new Map(top("zone").map((z) => [z.t[1], val(z, "security-type")]));
  const zoneNames = [...new Set(zoneOf.values())];
  for (const z of zoneNames) ctx.zones.push({ name: z, interfaces: [...zoneOf].filter(([, v]) => v === z).map(([k]) => k), intrazone: "deny", description: zoneInfo.get(z) ? `SonicOS ${zoneInfo.get(z)} zone` : `SonicOS ${z} zone`, mode: "layer3", vendorExt: X });
  for (const [z] of zoneInfo) if (!zoneNames.includes(z)) finding("zones", z, "zone has no interfaces", "info");
  ctx.virtualRouters.push({ name: "default", interfaces: ctx.interfaces.filter((i) => zoneOf.has(i.name)).map((i) => i.name), vendorExt: X });
  const table = [];
  for (const it of ctx.interfaces) if (it.ip && zoneOf.has(it.name)) { const r = A.cidrRange(it.ip); if (r) table.push({ r, len: Number(it.ip.split("/")[1]), ifn: it.name }); }
  for (const r of ctx.routes) if (!r.blackhole && zoneOf.has(r.interface)) { const c = A.cidrRange(r.destination); if (c) table.push({ r: c, len: Number(r.destination.split("/")[1]), ifn: r.interface }); }
  const lookup = (span) => { let best = null; for (const x of table) if (span[0] >= x.r[0] && span[1] <= x.r[1] && (!best || x.len > best.len)) best = x; return best ? zoneOf.get(best.ifn) : null; };
  const zonesFor = (names) => { const sp = A.expand(ctx, names); if (!sp || A.isAny(sp)) return null; const out = new Set(); for (const s of sp) { const z = lookup(s); if (!z) return null; out.add(z); } return [...out]; };
  const ifZones = (ifs) => [...new Set(ifs.map((i) => zoneOf.get(i)).filter(Boolean))];

  // ---------- NAT ----------
  const portOf = (svcName) => { const so = ctx.services.find((s) => s.name === svcName); if (!so || so.protocol !== "ports") return null; for (const p of ["tcp", "udp"]) if ((so[p] || []).length === 1 && /^\d+$/.test(so[p][0].dst) && !(so[p === "tcp" ? "udp" : "tcp"] || []).length) return { proto: p, port: Number(so[p][0].dst) }; return null; };
  const dnats = []; const defIf = defaults.length ? defaults[0].ifn : null;
  let natN = 0;
  for (const n of T.kids.filter((k) => k.t[0] === "nat-policy")) {
    const w = n.t; if (w[1] === "ipv6" || w[1] === "nat64") { finding("natPolicies", w.join(" ").slice(0, 60), `${w[1]} NAT policy not converted`); continue; }
    const at = (k) => w.indexOf(k);
    const inI = w[at("inbound") + 1], outI = w[at("outbound") + 1];
    const S = at("source") >= 0 ? addrSpec(w, at("source") + 1).ref : "any", TS = at("translated-source") >= 0 ? addrSpec(w, at("translated-source") + 1).ref : "original";
    const D = at("destination") >= 0 ? addrSpec(w, at("destination") + 1).ref : "any", TD = at("translated-destination") >= 0 ? addrSpec(w, at("translated-destination") + 1).ref : "original";
    const SV = at("service") >= 0 ? svcSpec(w, at("service") + 1).ref : "any", TSV = at("translated-service") >= 0 ? svcSpec(w, at("translated-service") + 1).ref : "original";
    const name = val(n, "name") || `nat-${++natN}`; const notes = [];
    const enabled = !has(n, "no", "enable");
    let dnat = null;
    if (TD !== "original") { let p = null; if (TSV !== "original") { const pp = portOf(TSV); if (pp) p = pp.port; else notes.push(`translated service ${TSV} is not a single port: port translation dropped`); } dnat = { address: TD, port: p }; const pp = SV !== "any" ? portOf(SV) : null; if (D !== "any") dnats.push({ pre: D, real: TD, prePort: pp ? pp.port : null, from: inI }); }
    let snat = null;
    if (TS !== "original") {
      const m = /^(.+) IP$/.exec(TS); const ts = A.expand(ctx, [TS]), ss = A.expand(ctx, [S]);
      if (m && ifByName(m[1])) snat = { type: "interface", interface: m[1], ip: null };
      else if (ts && ss && ts.length === 1 && ts[0][0] === ts[0][1] && ss.length === 1 && ss[0][0] === ss[0][1]) snat = { type: "static", address: TS, bidirectional: false };
      else snat = { type: "pool", addresses: [TS], pat: true, fallback: false };
    }
    let from = inI && inI !== "any" ? ifZones([inI]) : [];
    let to = D !== "any" ? zonesFor([D]) || [] : [];
    if (!to.length && outI && outI !== "any") to = ifZones([outI]);
    if (!from.length) from = ["any"]; if (!to.length) to = ["any"];
    ctx.natPolicies.push({ kind: "rule", name, enabled, description: [val(n, "comment") || "", ...notes].filter(Boolean).join(" | "), toInterface: outI && outI !== "any" ? outI : null, service: SV, natType: "ipv4", from, to, sources: [S], destinations: [D], snat, dnat, vendorExt: { sonicwall: {} } });
    if (has(n, "reflexive")) {
      if (dnat && TS === "original" && SV === "any") ctx.natPolicies.push({ kind: "rule", name: `${name}-reflexive`, enabled, description: `SonicOS reflexive rule of ${name}`, toInterface: inI && inI !== "any" ? inI : null, service: "any", natType: "ipv4", from: zonesFor([TD]) || ["any"], to: from, sources: [TD], destinations: ["any"], snat: { type: "static", address: D, bidirectional: false }, dnat: null, vendorExt: { sonicwall: { reflexive: name } } });
      else finding("natPolicies", name, "reflexive policy with source or service translation: mirror rule not generated");
    }
    if (notes.length) finding("natPolicies", name, notes.join("; "));
  }

  // ---------- access rules ----------
  const seen = new Set(); const pairN = new Map();
  const same = (x, y) => { if (x === y) return true; const a = A.expand(ctx, [x]), b = A.expand(ctx, [y]); return !!a && !!b && A.covers(a, b) && A.covers(b, a); };
  for (const n of T.kids.filter((k) => k.t[0] === "access-rule" && k.t.includes("from"))) {
    const w = n.t; const v6 = w[1] === "ipv6";
    const fz = w[w.indexOf("from") + 1], tz = w[w.indexOf("to") + 1], act = w[w.indexOf("action") + 1] || "deny";
    const si = w.indexOf("source"); const di = w.indexOf("destination"); const sv = w.indexOf("service"); const sch = w.indexOf("schedule"); const sp = w.indexOf("port", si);
    const k0 = `${fz}-${tz}`; pairN.set(k0, (pairN.get(k0) || 0) + 1);
    let name = val(n, "name") || `${k0}-${pairN.get(k0)}`; const b = name; let q = 1; while (seen.has(name)) name = `${b}-${++q}`; seen.add(name);
    const notes = []; let enabled = !has(n, "no", "enable");
    const src = si >= 0 && w[si + 1] === "address" ? addrSpec(w, si + 2).ref : "any";
    const dst = di >= 0 && w[di + 1] === "address" ? addrSpec(w, di + 2).ref : "any";
    const svc = sv >= 0 ? svcSpec(w, sv + 1).ref : "any";
    const schedule = sch >= 0 ? schedSpec(w, sch + 1, name).ref : "always";
    if (sp >= 0 && sp < (sv >= 0 ? sv : w.length) && w[sp + 1] !== "any") { enabled = false; notes.push("FCT-REVIEW: source port match not converted"); }
    if (v6) { enabled = false; notes.push("FCT-REVIEW: IPv6 rule (IPv6 is not converted)"); }
    const inc = sub(n, "users", "included")[0]; const users = inc && inc.t[2] !== "all" ? [inc.t[3] || inc.t[2]] : [];
    if (users.length) { enabled = false; notes.push(`FCT-REVIEW: users included ${users.join(",")} (SSO / user match) not converted`); }
    const exc = sub(n, "users", "excluded")[0]; if (exc && exc.t[2] !== "none") notes.push(`users excluded ${exc.t.slice(2).join(" ")} not converted`);
    for (const a of [src, dst]) { const o = ctx.addresses.find((x) => x.name === a); if (o && o.type === "unsupported") { enabled = false; notes.push(`FCT-REVIEW: ${a} is ${o.reason}`); } }
    const prof = ["dpi", "dpi-ssl", "botnet-filter", "geo-ip-filter", "bandwidth-management", "quality-of-service", "connection-limit"].filter((p) => has(n, p)); if (prof.length) notes.push(`security services not converted: ${prof.join(", ")}`);
    let toZ = tz === "any" ? [] : [tz]; const fromZ = fz === "any" ? [] : [fz];
    if (dst !== "any") {
      const hit = dnats.some((d) => same(dst, d.pre));
      if (hit) { const z = zonesFor([dst]); if (z && z.join() !== toZ.join()) { notes.push(`to-zone ${tz} -> ${z.join(",")} (zone of the pre-NAT destination; SonicOS rules name the server's zone)`); toZ = z; } }
      if (/ IP$/.test(dst) && ctx.addresses.some((a) => a.name === dst && a.description === "SonicOS default object")) notes.push(`destination ${dst} is the firewall itself: on the target this is management / local-in traffic`);
    }
    ctx.securityPolicies.push({ id: name, name, uuid: null, enabled, fromInterfaces: fromZ, toInterfaces: toZ, sources: [src], destinations: [dst], sourceNegate: false, destinationNegate: false, serviceNegate: false, services: [svc],
      applications: [], appCategories: [], appGroups: [], urlCategories: [], action: act === "allow" ? "accept" : "deny", sourceAction: act === "discard" ? "drop" : act, schedule, users, fsso: [], internetService: false, internetServiceNames: [],
      log: has(n, "logging") ? "all" : "disable", logStart: false, nat: false, ippool: false, poolnames: [], profiles: {}, comment: [val(n, "comment") || "", ...notes].filter(Boolean).join(" | ").slice(0, 1000), ruleType: "universal", tags: [], vendorExt: { sonicwall: { pair: k0 } } });
  }
  if (!ctx.securityPolicies.length) finding("securityPolicies", "access-rule", "no access rules found");
  finding("securityPolicies", "default rules", "SonicOS default access rules that are not in the export (for example LAN -> WAN allow) are not created; the target's default applies", "info");
  return ir;
}
