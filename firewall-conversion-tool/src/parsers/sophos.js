// Sophos Firewall (SFOS 18+) source parser: the Entities.xml from Backup & firmware > Import export (or the XML API
// <Get> output, same entity format). Inferred from the Sophos Firewall XML API reference and admin help; there is no
// Sophos device in the lab. Model notes:
// - Zones (LAN / WAN / DMZ / VPN / custom) are the policy unit; interfaces join one zone.
// - Firewall rules are ordered (Position Top / After / Before / Bottom, replayed in export order); first match wins.
// - SFOS 18+ has separate NAT rules (ordered, first match). Firewall rules match the original (pre-NAT) destination but
//   the destination zone of the translated server; the IR wants the zone of the pre-NAT destination, so the to-zone of
//   such rules is recomputed by route lookup.
// - Policy-based IPsec ("SiteToSite") becomes one route-based tunnel per connection in zone VPN; route-based
//   ("TunnelInterface") uses its xfrm interface. Pre-shared keys are never read.
import { emptyIR, emptyContext } from "../core/ir.js";
import * as A from "../core/addrmath.js";
// namespace import: the single-file build wraps xml.js as X
import * as X from "../core/xml.js";

const { parseXml, kids, kid, txt } = X;

export const id = "sophos";
export const label = "Sophos Firewall (SFOS Entities.xml)";

export function detect(text) {
  return /<Configuration[^>]*\bAPIVersion=/.test(text) && /<(FirewallRule|IPHost|Interface|NATRule)>/.test(text);
}

const ENC = { AES128: "aes128", AES192: "aes192", AES256: "aes256", AES128GCM: "aes128gcm", AES256GCM: "aes256gcm", "3DES": "3des", DES: "des" };
const HASH = { MD5: "md5", SHA1: "sha1", SHA2_256: "sha256", SHA2_384: "sha384", SHA2_512: "sha512" };
const ICMP = { "echo reply": 0, "destination unreachable": 3, "source quench": 4, redirect: 5, "echo request": 8, "time exceeded": 11, "parameter problem": 12, "timestamp request": 13, "timestamp reply": 14 };
const IPPROTO = { ICMP: 1, IGMP: 2, TCP: 6, UDP: 17, GRE: 47, ESP: 50, AH: 51, OSPF: 89, PIM: 103, VRRP: 112, SCTP: 132 };
// default SFOS services, used when an export references them without defining them
const PREDEF = {
  HTTP: [["tcp", "80"]], HTTPS: [["tcp", "443"]], SSH: [["tcp", "22"]], TELNET: [["tcp", "23"]], FTP: [["tcp", "21"]], SMTP: [["tcp", "25"]], SMTPS: [["tcp", "465"]],
  POP3: [["tcp", "110"]], POP3S: [["tcp", "995"]], IMAP: [["tcp", "143"]], IMAPS: [["tcp", "993"]], DNS: [["tcp", "53"], ["udp", "53"]], NTP: [["udp", "123"]], Syslog: [["udp", "514"]],
  SNMP: [["udp", "161"]], LDAP: [["tcp", "389"]], LDAPS: [["tcp", "636"]], RDP: [["tcp", "3389"]], "MS-SQL": [["tcp", "1433"]], MYSQL: [["tcp", "3306"]], TFTP: [["udp", "69"]],
  IKE: [["udp", "500"]], "IKE-NAT": [["udp", "4500"]], BGP: [["tcp", "179"]], RADIUS: [["udp", "1812"]], SMB: [["tcp", "445"]], Kerberos: [["tcp", "88"], ["udp", "88"]],
};
const COUNTRY = { antarctica: "AQ", "united states": "US", canada: "CA", mexico: "MX", "united kingdom": "GB", germany: "DE", france: "FR", china: "CN", russia: "RU", "russian federation": "RU", "north korea": "KP", iran: "IR", brazil: "BR", india: "IN", japan: "JP", australia: "AU", netherlands: "NL" };
const DAYS = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"];

export function parse(text) {
  const root = kid(parseXml(text), "Configuration") || parseXml(text);
  const all = (tag) => kids(root, tag);
  const list = (n, path, tag) => { const x = path ? path.split("/").reduce((c, t) => kid(c, t), n) : n; return kids(x, tag).map((c) => c.text.trim()).filter(Boolean); };
  const hostname = txt(root, "AdminSettings/HostnameSettings/HostName");
  const ir = emptyIR({ vendor: "sophos", format: "entities-xml", version: root.attrs.APIVersion || null, hostname });
  const ctx = emptyContext("default", "single"); ir.contexts.push(ctx);
  const VX = { sophos: {} };
  const finding = (section, ref, message, severity = "warning") => ir.findings.push({ severity, section, context: "default", ref, message, sourceLine: null });

  // ---------- system ----------
  if (hostname) ctx.system.push({ key: "hostname", value: hostname, vendorExt: VX });
  const tz = txt(root, "Time/TimeZone"); if (tz) ctx.system.push({ key: "timezone", value: tz, vendorExt: VX });
  const dns = ["DNS1", "DNS2", "DNS3"].map((k) => txt(root, `DNS/IPv4Settings/${k}`)).filter(Boolean);
  if (dns.length) ctx.system.push({ key: "dns", servers: dns, domain: null, vendorExt: VX });
  const ntp = ["Server1", "Server2"].map((k) => txt(root, `Time/NTPServer/${k}`)).filter(Boolean);
  if (ntp.length) ctx.system.push({ key: "ntp", sync: "enable", type: "custom", servers: ntp, vendorExt: VX });
  for (const s of kids(kid(root, "SyslogServers"), "SyslogServer")) ctx.logging.push({ key: "syslog", server: txt(s, "IPAddress"), port: txt(s, "Port", "514"), mode: "udp", facility: (txt(s, "Facility") || "").toLowerCase() || null, vendorExt: VX });

  // ---------- interfaces and zones ----------
  const zoneAccess = new Map();
  for (const z of all("Zone")) { const acc = []; const aa = kid(z, "ApplianceAccess"); for (const g of kids(aa)) for (const s of kids(g)) { const k = s.tag.toLowerCase(); if (k === "https") acc.push("https"); else if (k === "ssh") acc.push("ssh"); else if (k === "ping") acc.push("ping"); else if (k === "snmp") acc.push("snmp"); } zoneAccess.set(txt(z, "Name"), { acc, type: txt(z, "Type"), desc: txt(z, "Description", "") }); }
  const zoneOf = new Map(); const defaults = [];
  const ipOf = (n, ipk = "IPAddress", mk = "Netmask") => { const ip = txt(n, ipk), m = txt(n, mk); if (!ip || !m) return null; const len = m.includes(".") ? (A.ip2n(m) >>> 0).toString(2).replace(/0+$/, "").length : Number(m); return `${ip}/${len}`; };
  const mkIf = (o) => ({ alias: "", description: "", status: "up", mode: "static", ip: null, secondary: [], allowaccess: [], vlanId: null, parent: null, members: [], mtu: null, remoteIp: null, vendorExt: VX, ...o });
  const lagMembers = new Set(all("LAG").flatMap((l) => list(l, "MemberInterface", "Interface")));
  const addZone = (ifn, z) => { if (z && z !== "None") zoneOf.set(ifn, z); };
  for (const i of all("Interface")) {
    const name = txt(i, "Name"); const v4 = txt(i, "IPv4Configuration") !== "Disable";
    const ip = v4 && /static/i.test(txt(i, "IPv4Assignment", "")) ? ipOf(i) : null;
    const dhcp = v4 && /dhcp/i.test(txt(i, "IPv4Assignment", ""));
    ctx.interfaces.push(mkIf({ name, kind: "physical", description: txt(i, "Description", ""), status: /disabled/i.test(txt(i, "Status", "")) ? "down" : "up", mode: dhcp ? "dhcp" : "static", ip, mtu: Number(txt(i, "MTU")) && Number(txt(i, "MTU")) !== 1500 ? Number(txt(i, "MTU")) : null }));
    addZone(name, txt(i, "NetworkZone"));
    const gw = txt(i, "IPv4GatewayAddress"); if (gw) defaults.push({ ifn: name, gw, gwName: txt(i, "IPv4GatewayName") });
    if (lagMembers.has(name)) finding("interfaces", name, `member of a LAG`, "info");
  }
  for (const v of all("VLAN")) {
    const name = txt(v, "Name") || txt(v, "Hardware");
    ctx.interfaces.push(mkIf({ name, kind: "vlan", vlanId: Number(txt(v, "VLANID")), parent: txt(v, "Interface"), ip: /static/i.test(txt(v, "IPv4Assignment", "")) ? ipOf(v) : null, mode: /dhcp/i.test(txt(v, "IPv4Assignment", "")) ? "dhcp" : "static" }));
    addZone(name, txt(v, "Zone"));
  }
  for (const l of all("LAG")) {
    const name = txt(l, "Name");
    ctx.interfaces.push(mkIf({ name, kind: "aggregate", members: list(l, "MemberInterface", "Interface"), ip: ipOf(l), mtu: Number(txt(l, "MTU")) && Number(txt(l, "MTU")) !== 1500 ? Number(txt(l, "MTU")) : null }));
    addZone(name, txt(l, "NetworkZone"));
  }
  for (const x of all("XFRMInterface")) {
    const name = txt(x, "Name");
    ctx.interfaces.push(mkIf({ name, kind: "tunnel", ip: ipOf(x, "IPv4Address", "Netmask"), description: `xfrm interface of IPsec connection ${txt(x, "Connectionname") || "-"}` }));
    addZone(name, txt(x, "NetworkZone") || "VPN");
  }
  for (const k of ["BridgePair", "Bridge", "WirelessNetworks", "RED", "Alias"]) if (all(k).length) finding("interfaces", k, `${k} entries are not converted`, "warning");
  ctx.virtualRouters.push({ name: "default", interfaces: ctx.interfaces.map((i) => i.name), vendorExt: VX });

  // ---------- addresses ----------
  const addrNames = new Set();
  const newAddr = (a) => { if (addrNames.has(a.name)) return a.name; addrNames.add(a.name); ctx.addresses.push({ description: "", vendorExt: VX, ...a }); return a.name; };
  const groups = new Map(); // name -> members
  const groupAdd = (g, m) => { if (!groups.has(g)) groups.set(g, []); if (!groups.get(g).includes(m)) groups.get(g).push(m); };
  for (const h of all("IPHost")) {
    const name = txt(h, "Name"); const type = txt(h, "HostType"); const desc = txt(h, "Description", "");
    if (txt(h, "IPFamily") === "IPv6") { newAddr({ name, type: "unsupported", value: txt(h, "IPAddress"), reason: "IPv6 host (IPv6 is not converted)", description: desc }); continue; }
    if (type === "IP") newAddr({ name, type: "ip-netmask", value: `${txt(h, "IPAddress")}/32`, description: desc });
    else if (type === "Network") newAddr({ name, type: "ip-netmask", value: ipOf(h, "IPAddress", "Subnet"), description: desc });
    else if (type === "IPRange") newAddr({ name, type: "ip-range", value: `${txt(h, "StartIPAddress")}-${txt(h, "EndIPAddress")}`, description: desc });
    else if (type === "IPList") {
      const items = (txt(h, "ListOfIPAddresses") || "").split(",").map((s) => s.trim()).filter(Boolean);
      const mem = items.map((v, i) => newAddr({ name: `${name}-${i + 1}`, type: /-/.test(v) ? "ip-range" : "ip-netmask", value: /[/-]/.test(v) ? v : `${v}/32`, description: `item ${i + 1} of IP list ${name}` }));
      ctx.addressGroups.push({ name, members: mem, exclude: [], description: desc || `Sophos IP list (${items.length} entries)`, vendorExt: { sophos: { ipList: true } } });
    } else newAddr({ name, type: "unsupported", value: type, reason: `IP host type ${type}`, description: desc });
    for (const g of list(h, "HostGroupList", "HostGroup")) groupAdd(g, name);
  }
  for (const g of all("IPHostGroup")) { const name = txt(g, "Name"); for (const m of list(g, "HostList", "Host")) groupAdd(name, m); if (!groups.has(name)) groups.set(name, []); ctx.addressGroups.push({ name, members: null, exclude: [], description: txt(g, "Description", ""), vendorExt: VX }); }
  for (const f of all("FQDNHost")) {
    const name = txt(f, "Name"); let v = txt(f, "FQDN") || ""; let desc = txt(f, "Description", "");
    if (v.startsWith("*.")) { v = v.slice(2); desc = `${desc ? `${desc} | ` : ""}Sophos wildcard FQDN *.${v}: converted to ${v} (sub-domains not matched)`; finding("addresses", name, `wildcard FQDN *.${v} converted to ${v}; sub-domains are not matched on most targets`); }
    newAddr({ name, type: "fqdn", value: v, description: desc });
    for (const g of list(f, "FQDNHostGroupList", "FQDNHostGroup")) groupAdd(g, name);
  }
  for (const g of all("FQDNHostGroup")) { const name = txt(g, "Name"); for (const m of list(g, "FQDNHostList", "FQDNHost")) groupAdd(name, m); if (!groups.has(name)) groups.set(name, []); ctx.addressGroups.push({ name, members: null, exclude: [], description: txt(g, "Description", ""), vendorExt: VX }); }
  for (const m of all("MACHost")) { const name = txt(m, "Name"); newAddr({ name, type: "unsupported", value: txt(m, "MACAddress") || "", reason: "MAC host (layer 2 match)" }); }
  const countries = new Map(); // country group -> geo members (used directly in rules: most targets cannot group regions)
  for (const c of all("CountryGroup")) {
    const name = txt(c, "Name"); const mem = [];
    for (const cn of list(c, "CountryList", "Country")) { const code = COUNTRY[cn.toLowerCase()]; mem.push(newAddr(code ? { name: `geo-${code}`, type: "geo", value: code, description: cn } : { name: `geo-${cn}`, type: "unsupported", value: cn, reason: `country ${cn}: no ISO code mapping` })); }
    countries.set(name, mem);
  }
  for (const g of ctx.addressGroups) if (g.members === null) g.members = groups.get(g.name) || [];
  for (const [g, m] of groups) if (m && !ctx.addressGroups.some((x) => x.name === g)) { ctx.addressGroups.push({ name: g, members: m, exclude: [], description: "", vendorExt: VX }); }
  // system hosts: #Port1 = interface address
  const sysHost = (n) => { const ifn = n.replace(/^#+/, ""); const it = ctx.interfaces.find((i) => i.name === ifn); if (!it || !it.ip) return null; return newAddr({ name: n, type: "ip-netmask", value: `${it.ip.split("/")[0]}/32`, description: `Sophos system host: ${ifn} address` }); };
  const addrRef = (n) => { if (!n || /^any$/i.test(n)) return "any"; if (countries.has(n)) return countries.get(n); if (addrNames.has(n) || ctx.addressGroups.some((g) => g.name === n)) return n; if (n.startsWith("#")) { const r = sysHost(n); if (r) return r; } finding("addresses", n, "referenced host not found in the export"); return n; };

  // ---------- services ----------
  const svcNames = new Set();
  const newSvc = (s) => { if (svcNames.has(s.name)) return s.name; svcNames.add(s.name); ctx.services.push({ description: "", category: "", tcp: [], udp: [], sctp: [], vendorExt: VX, ...s }); return s.name; };
  const port = (p) => { const v = String(p || "").trim().replace(":", "-"); return !v || v === "1-65535" || v === "0-65535" ? null : v; };
  for (const s of all("Services")) {
    const name = txt(s, "Name"); const type = txt(s, "Type"); const det = kids(kid(s, "ServiceDetails"), "ServiceDetail");
    if (type === "TCPorUDP") { const o = { name, protocol: "ports", tcp: [], udp: [], sctp: [] }; for (const d of det) { const pr = (txt(d, "Protocol") || "TCP").toLowerCase(); if (!o[pr]) continue; o[pr].push({ dst: port(txt(d, "DestinationPort")) || "1-65535", src: port(txt(d, "SourcePort")) }); } newSvc(o); }
    else if (type === "IP") { if (det.length !== 1) { newSvc({ name, protocol: "unsupported", raw: type, reason: "IP service with several protocols" }); continue; } const pn = txt(det[0], "ProtocolName") || ""; const num = /^\d+$/.test(pn) ? Number(pn) : IPPROTO[pn.toUpperCase()]; newSvc(num === undefined ? { name, protocol: "unsupported", raw: pn, reason: `IP protocol ${pn}` } : { name, protocol: "ip", ipProtocol: num }); }
    else if (type === "ICMP") { if (det.length !== 1) { newSvc({ name, protocol: "unsupported", raw: type, reason: "ICMP service with several types" }); continue; } const t = (txt(det[0], "ICMPType") || "").toLowerCase(); const c = txt(det[0], "ICMPCode") || ""; const code = /^\d+$/.test(c) ? Number(c) : null; if (/^any/.test(t)) newSvc({ name, protocol: "icmp", icmpType: null, icmpCode: null }); else if (ICMP[t] !== undefined || /^\d+$/.test(t)) newSvc({ name, protocol: "icmp", icmpType: ICMP[t] ?? Number(t), icmpCode: code }); else newSvc({ name, protocol: "unsupported", raw: t, reason: `ICMP type ${t}` }); }
    else newSvc({ name, protocol: "unsupported", raw: type, reason: `${type} service (IPv4 only is converted)` });
  }
  const svcGroups = new Map(all("ServiceGroup").map((g) => [txt(g, "Name"), list(g, "ServiceList", "Service")]));
  const svcRef = (n) => {
    if (!n || /^any$/i.test(n)) return "any";
    if (svcNames.has(n) || svcGroups.has(n)) return n;
    const p = PREDEF[n]; if (p) { const o = { name: n, protocol: "ports", tcp: [], udp: [], sctp: [], description: "Sophos default service" }; for (const [pr, d] of p) o[pr].push({ dst: d, src: null }); return newSvc(o); }
    finding("services", n, "referenced service not found in the export and not a known default"); return newSvc({ name: n, protocol: "unsupported", raw: n, reason: "unknown Sophos service" });
  };
  for (const [g, mem] of svcGroups) ctx.serviceGroups.push({ name: g, members: mem.map(svcRef), description: "", vendorExt: VX });

  // ---------- schedules ----------
  const hm = (t) => (t || "00:00").slice(0, 5);
  for (const s of all("Schedule")) {
    const name = txt(s, "Name"); const type = txt(s, "Type"); const det = kids(kid(s, "ScheduleDetails"), "ScheduleDetail");
    if (/one\s*time/i.test(type || "")) { const d = det[0]; ctx.schedules.push({ name, type: "onetime", start: `${hm(txt(d, "StartTime"))} ${(txt(d, "StartDate") || "2000-01-01").replace(/-/g, "/")}`, end: `${hm(txt(d, "StopTime"))} ${(txt(d, "StopDate") || "2099-12-31").replace(/-/g, "/")}`, vendorExt: VX }); continue; }
    const rec = det.map((d) => { let days = list(d, "Days", "Day").map((x) => x.toLowerCase()); if (!days.length || days.includes("all")) days = [...DAYS]; return { days, start: hm(txt(d, "StartTime")), end: hm(txt(d, "StopTime")) }; });
    if (rec.length === 1) ctx.schedules.push({ name, type: "recurring", ...rec[0], vendorExt: VX });
    else { rec.forEach((r, i) => ctx.schedules.push({ name: `${name}-${i + 1}`, type: "recurring", ...r, derived: name, vendorExt: VX })); ctx.schedules.push({ name, type: "group", members: rec.map((_, i) => `${name}-${i + 1}`), vendorExt: { sophos: { splitWindows: true } } }); }
  }
  const schedRef = (n) => (!n || /^all the time$/i.test(n) ? "always" : n);

  // ---------- routes ----------
  for (const d of defaults) ctx.routes.push({ name: `default-${d.ifn}`, vr: "default", destination: "0.0.0.0/0", gateway: d.gw, interface: d.ifn, distance: 1, priority: 0, blackhole: false, enabled: true, comment: d.gwName ? `gateway ${d.gwName}` : "", vendorExt: VX });
  if (defaults.length > 1) finding("routes", "default", "several WAN gateways (SD-WAN / failover): all become default routes with the same distance; review the gateway / SD-WAN policy on the target");
  let rn = 0;
  for (const r of all("UnicastRoute")) {
    if (txt(r, "IPFamily") === "IPv6") { finding("routes", txt(r, "DestinationIP"), "IPv6 route not converted"); continue; }
    const ifn = txt(r, "Interface"); const dst = ipOf(r, "DestinationIP", "Netmask");
    ctx.routes.push({ name: `route-${++rn}`, vr: "default", destination: dst, gateway: txt(r, "Gateway"), interface: ifn, distance: Number(txt(r, "AdministrativeDistance")) || 1, priority: Number(txt(r, "Distance")) || 0, blackhole: /^null$/i.test(ifn || ""), enabled: true, comment: "", vendorExt: VX });
  }
  if (all("SDWANPolicyRoute").length || all("PolicyRoute").length) finding("routes", "SD-WAN", "SD-WAN / policy routes are not converted");
  if (kid(root, "BGP") || kid(root, "OSPF")) ctx.dynamicRouting.push({ kind: kid(root, "BGP") ? "bgp" : "ospf", name: "dynamic", unsupported: true, vendorExt: VX });

  // ---------- VPN ----------
  const prof = new Map(all("VPNProfile").map((p) => [txt(p, "Name"), p]));
  const cidrsOf = (names) => { const sp = A.expand(ctx, names); if (!sp) return null; const out = []; for (const [s, e] of sp) { let a = s; while (a <= e) { let len = 32; while (len > 0) { const size = 2 ** (32 - (len - 1)); if (a % size !== 0 || a + size - 1 > e) break; len--; } out.push(`${A.n2ip(a)}/${len}`); a += 2 ** (32 - len); } } return out; };
  const props = (ph) => { const out = []; for (let k = 1; k <= 3; k++) { const e = txt(ph, `EncryptionAlgorithm${k}`), h = txt(ph, `AuthenticationAlgorithm${k}`); if (!e) continue; const ee = ENC[e.toUpperCase()]; if (!ee) { out.push(`unsupported:${e}`); continue; } out.push(/gcm/.test(ee) ? ee : `${ee}-${HASH[(h || "SHA2_256").toUpperCase()] || "sha256"}`); } return out; };
  const vpnIfs = [];
  for (const c of kids(kid(root, "VPNIPSecConnection"), "Configuration")) {
    const name = txt(c, "Name"); const type = txt(c, "ConnectionType");
    if (!/^(SiteToSite|TunnelInterface)$/i.test(type || "")) { ctx.vpn.push({ kind: "unsupported", name, reason: `Sophos IPsec ${type || "?"} (remote access): rebuild with the target's remote access VPN`, vendorExt: VX }); continue; }
    if (/^inactive$/i.test(txt(c, "Status", ""))) finding("vpn", name, "connection is inactive on the source", "info");
    const p = prof.get(txt(c, "Policy")); if (!p) finding("vpn", name, `IPsec profile ${txt(c, "Policy")} not in the export: default proposals used`);
    const p1 = kid(p, "Phase1"), p2 = kid(p, "Phase2");
    const dh1 = kids(kid(p1, "DHGroup"), "DHGroup").map((x) => x.text.trim()).filter(Boolean); const pfsRaw = txt(p2, "PFSGroup") || "None";
    const pfs = /^none$/i.test(pfsRaw) ? [] : /same/i.test(pfsRaw) ? [dh1[0] || "14"] : [pfsRaw.replace(/\D/g, "")];
    const routeBased = /^TunnelInterface$/i.test(type);
    let tif;
    if (routeBased) { const x = all("XFRMInterface").find((i) => txt(i, "Connectionname") === name); tif = x ? txt(x, "Name") : null; if (!tif) { finding("vpn", name, "route-based connection without an xfrm interface in the export"); tif = `xfrm-${name}`.slice(0, 31); } }
    else { tif = `vpn-${name}`.slice(0, 31); }
    if (!ctx.interfaces.some((i) => i.name === tif)) { ctx.interfaces.push(mkIf({ name: tif, kind: "tunnel", description: `Sophos IPsec ${name} (policy-based on the source)`, synthetic: true })); zoneOf.set(tif, "VPN"); vpnIfs.push(tif); }
    const auth = txt(c, "AuthenticationType") || "PresharedKey";
    const passive = /respond/i.test(txt(c, "ActionOnVPNRestart", ""));
    ctx.vpn.push({ kind: "ike-gateway", name, interface: txt(c, "LocalWANPort"), localIp: null, remoteGw: txt(c, "RemoteHost"), type: /^\*$|any/i.test(txt(c, "RemoteHost", "")) ? "dynamic" : "static", ikeVersion: /IKEv1/i.test(txt(p, "KeyExchange", "IKEv2")) ? "1" : "2", ikeVersionRaw: txt(p, "KeyExchange"), mode: /aggressive/i.test(txt(p, "AuthenticationMode", "")) ? "aggressive" : "main",
      proposals: p1 ? props(p1) : ["aes256-sha256"], dhGroups: dh1.length ? dh1 : ["14"], lifetime: Number(txt(p1, "KeyLife")) || 28800, localId: txt(c, "LocalID"), peerId: txt(c, "RemoteID"), authmethod: /preshared/i.test(auth) ? "psk" : "signature", hasPsk: /preshared/i.test(auth),
      natTraversal: "enable", dpd: txt(p, "DeadPeerDetection") === "Enable" ? "on-idle" : "on-demand", passive, tunnelInterface: tif, profileName: txt(c, "Policy"), vendorExt: { sophos: { connectionType: type } } });
    const loc = list(c, null, "LocalSubnet").flatMap(addrRef), rem = list(c, null, "RemoteNetwork").flatMap(addrRef);
    const L = routeBased || loc.includes("any") || !loc.length ? ["0.0.0.0/0"] : cidrsOf(loc) || []; const R = routeBased || rem.includes("any") || !rem.length ? ["0.0.0.0/0"] : cidrsOf(rem) || [];
    let k = 0;
    for (const l of L) for (const r of R) ctx.vpn.push({ kind: "ipsec-tunnel", name: `${name}-${++k}`, phase1: name, proposals: p2 ? props(p2) : ["aes256gcm"], pfs: pfs.length > 0, dhGroups: pfs, lifetime: Number(txt(p2, "KeyLife")) || 3600, local: l, remote: r, protocol: null, autoNegotiate: !passive, tunnel: tif, vendorExt: VX });
    if (!routeBased) for (const r of R) if (r !== "0.0.0.0/0" && !ctx.routes.some((x) => x.destination === r && x.interface === tif)) ctx.routes.push({ name: `vpn-${name}-${r}`, vr: "default", destination: r, gateway: null, interface: tif, distance: 1, priority: 0, blackhole: false, enabled: true, comment: `remote network of ${name}`, synthetic: true, vendorExt: VX });
  }
  if (all("SSLVPNPolicy").length || kid(root, "SSLVPNSettings")) ctx.vpn.push({ kind: "unsupported", name: "SSL VPN", reason: "Sophos SSL VPN (remote access): rebuild with the target's remote access VPN", vendorExt: VX });

  // zones (after tunnels)
  for (const it of ctx.interfaces) if (it.ip && !zoneOf.has(it.name) && it.kind !== "tunnel") finding("zones", it.name, "interface with an address but no zone", "info");
  const zoneNames = [...new Set(zoneOf.values())];
  for (const z of zoneNames) { const za = zoneAccess.get(z) || { acc: [], desc: "" }; ctx.zones.push({ name: z, interfaces: [...zoneOf].filter(([, v]) => v === z).map(([k]) => k), intrazone: "deny", description: za.desc || `Sophos ${za.type || z} zone`, mode: "layer3", vendorExt: VX }); for (const [ifn, zz] of zoneOf) if (zz === z) { const it = ctx.interfaces.find((i) => i.name === ifn); if (it && it.kind !== "tunnel") it.allowaccess = [...za.acc]; } }
  for (const [z] of zoneAccess) if (!zoneNames.includes(z)) finding("zones", z, "zone has no interfaces", "info");

  // route lookup -> zone
  const table = [];
  for (const it of ctx.interfaces) if (it.ip && zoneOf.has(it.name)) { const r = A.cidrRange(it.ip); if (r) table.push({ r, len: Number(it.ip.split("/")[1]), ifn: it.name }); }
  for (const r of ctx.routes) if (!r.blackhole && zoneOf.has(r.interface)) { const c = A.cidrRange(r.destination); if (c) table.push({ r: c, len: Number(r.destination.split("/")[1]), ifn: r.interface }); }
  const lookup = (span) => { let best = null; for (const x of table) if (span[0] >= x.r[0] && span[1] <= x.r[1] && (!best || x.len > best.len)) best = x; return best ? zoneOf.get(best.ifn) : null; };
  const zonesFor = (names) => { const sp = A.expand(ctx, names); if (!sp || A.isAny(sp)) return null; const out = new Set(); for (const s of sp) { const z = lookup(s); if (!z) return null; out.add(z); } return [...out]; };
  const ifZones = (ifs) => [...new Set(ifs.map((i) => zoneOf.get(i)).filter(Boolean))];

  // ---------- ordering (replay Position as an import would) ----------
  const ordered = (nodes) => { const out = []; for (const n of nodes) { const pos = txt(n, "Position", "Bottom"); const nm = txt(n, "Name"); if (/^top$/i.test(pos)) out.unshift(n); else if (/^after$/i.test(pos)) { const i = out.findIndex((x) => txt(x, "Name") === txt(n, "After/Name")); out.splice(i < 0 ? out.length : i + 1, 0, n); } else if (/^before$/i.test(pos)) { const i = out.findIndex((x) => txt(x, "Name") === txt(n, "Before/Name")); out.splice(i < 0 ? out.length : i, 0, n); } else out.push(n); void nm; } return out; };

  // ---------- NAT ----------
  const portOf = (svcName) => { const so = ctx.services.find((s) => s.name === svcName); if (!so || so.protocol !== "ports") return null; for (const p of ["tcp", "udp"]) if ((so[p] || []).length === 1 && /^\d+$/.test(so[p][0].dst) && !(so[p === "tcp" ? "udp" : "tcp"] || []).length) return { proto: p, port: Number(so[p][0].dst) }; return null; };
  const fwByName = new Map(all("FirewallRule").map((r) => [txt(r, "Name"), r]));
  const dnats = []; // { pre, real, prePort, port, proto, fromZones }
  const extZones = [...new Set(defaults.map((d) => zoneOf.get(d.ifn)).filter(Boolean))];
  const defIf = defaults.length ? defaults[0].ifn : null;
  for (const r of ordered(all("NATRule"))) {
    const name = txt(r, "Name"); const notes = [];
    if (txt(r, "IPFamily") === "IPv6") { finding("natPolicies", name, "IPv6 NAT rule not converted"); continue; }
    const linked = txt(r, "LinkedFirewallrule"); const fw = linked && !/^none$/i.test(linked) ? fwByName.get(linked) : null; const np = fw ? kid(fw, "NetworkPolicy") : null;
    if (linked && !/^none$/i.test(linked) && !fw) notes.push(`linked firewall rule ${linked} not found`);
    let sources = (fw ? list(np, "SourceNetworks", "Network") : list(r, "OriginalSourceNetworks", "Network")).flatMap(addrRef);
    let destinations = (fw ? list(np, "DestinationNetworks", "Network") : list(r, "OriginalDestinationNetworks", "Network")).flatMap(addrRef);
    let svcs = (fw ? list(np, "Services", "Service") : list(r, "OriginalServices", "Service")).map(svcRef);
    if (!sources.length || sources.includes("any")) sources = ["any"]; if (!destinations.length || destinations.includes("any")) destinations = ["any"]; if (!svcs.length || svcs.includes("any")) svcs = ["any"];
    let service = svcs[0];
    if (svcs.length > 1) { service = `${name}-svc`; if (!svcGroups.has(service)) { svcGroups.set(service, svcs); ctx.serviceGroups.push({ name: service, members: svcs, description: `services of NAT rule ${name}`, vendorExt: VX }); } }
    const inIfs = list(r, "InboundInterfaces", "Interface"), outIfs = list(r, "OutboundInterfaces", "Interface");
    let from = inIfs.length ? ifZones(inIfs) : fw ? list(np, "SourceZones", "Zone") : [];
    const tdst = txt(r, "TranslatedDestination", "Original"), tsvc = txt(r, "TranslatedService", "Original"), tsrc = txt(r, "TranslatedSource", "Original");
    let dnat = null;
    if (!/^original$/i.test(tdst)) {
      const real = addrRef(tdst); let p = null; if (!/^original$/i.test(tsvc)) { const pp = portOf(svcRef(tsvc)); if (pp) p = pp.port; else notes.push(`translated service ${tsvc} is not a single port: port translation dropped`); }
      dnat = { address: real, port: p };
      const pre = destinations.length === 1 ? destinations[0] : null; const pp = service !== "any" ? portOf(service) : null;
      if (pre && pre !== "any") dnats.push({ pre, real, port: p, prePort: pp ? pp.port : null, proto: pp ? pp.proto : "tcp", fromZones: from });
      else notes.push("DNAT with several or any original destinations: firewall rules are not re-mapped");
    }
    let snat = null; const outIf = outIfs.length === 1 ? outIfs[0] : null;
    if (/^masq$/i.test(tsrc)) snat = { type: "interface", interface: outIf || (dnat ? null : defIf), ip: null };
    else if (!/^original$/i.test(tsrc)) {
      const t = addrRef(tsrc); const ts = A.expand(ctx, [t]); const ss = A.expand(ctx, sources);
      if (ts && ss && ts.length === 1 && ts[0][0] === ts[0][1] && ss.length === 1 && ss[0][0] === ss[0][1]) snat = { type: "static", address: t, bidirectional: false };
      else snat = { type: "pool", addresses: [t], pat: true, fallback: false };
    }
    const preZ = destinations.includes("any") ? null : zonesFor(destinations);
    let to = preZ || (outIfs.length ? ifZones(outIfs) : fw ? list(np, "DestinationZones", "Zone") : []);
    if (!dnat && snat && snat.type === "interface" && !snat.interface && extZones.length) snat.interface = defIf;
    if (!from.length) from = ["any"]; if (!to.length) to = ["any"];
    const desc = [txt(r, "Description", ""), fw ? `linked to firewall rule ${linked}` : "", ...notes].filter(Boolean).join(" | ");
    ctx.natPolicies.push({ kind: "rule", name, enabled: txt(r, "Status") !== "Disable" && (!fw || txt(fw, "Status") !== "Disable"), description: desc, toInterface: outIf, service, natType: "ipv4", from, to, sources, destinations, snat, dnat, vendorExt: { sophos: { linked: fw ? linked : null } } });
    if (notes.length) finding("natPolicies", name, notes.join("; "));
  }

  // ---------- firewall rules ----------
  const seen = new Set();
  const same = (x, y) => { if (x === y) return true; const a = A.expand(ctx, [x]), b = A.expand(ctx, [y]); return !!a && !!b && A.covers(a, b) && A.covers(b, a); };
  for (const r of ordered(all("FirewallRule"))) {
    let name = txt(r, "Name"); const notes = []; let enabled = txt(r, "Status") !== "Disable";
    const ptype = txt(r, "PolicyType", "Network"); const np = kid(r, "NetworkPolicy");
    const k0 = name; let k = 1; while (seen.has(name)) name = `${k0}-${++k}`; seen.add(name);
    const base = { id: name, name, uuid: null, sourceNegate: false, destinationNegate: false, serviceNegate: false, applications: [], appCategories: [], appGroups: [], urlCategories: [], fsso: [], internetService: false, internetServiceNames: [], nat: false, ippool: false, poolnames: [], profiles: {}, ruleType: "universal", tags: [], logStart: false };
    if (!np) {
      const hp = kid(r, "HTTPBasedPolicy") || kid(r, "WAFPolicy");
      const hosted = hp ? addrRef(txt(hp, "HostedAddress")) : "any";
      ctx.securityPolicies.push({ ...base, enabled: false, fromInterfaces: hp ? list(hp, "SourceZones", "Zone") : [], toInterfaces: [], sources: ["any"], destinations: [hosted], services: ["any"], action: "accept", sourceAction: "accept", schedule: "always", users: [], log: "all", comment: [txt(r, "Description", ""), `FCT-REVIEW: ${ptype} rule (web server protection / WAF reverse proxy) has no firewall-rule equivalent: rebuild as a reverse proxy or DNAT`].filter(Boolean).join(" | "), vendorExt: { sophos: { policyType: ptype } } });
      finding("securityPolicies", name, `${ptype} (WAF) rule emitted disabled`); continue;
    }
    if (txt(r, "IPFamily") === "IPv6") { enabled = false; notes.push("FCT-REVIEW: IPv6 rule (IPv6 is not converted)"); }
    let fromZ = list(np, "SourceZones", "Zone"), toZ = list(np, "DestinationZones", "Zone");
    let srcs = list(np, "SourceNetworks", "Network").flatMap(addrRef), dsts = list(np, "DestinationNetworks", "Network").flatMap(addrRef);
    let services = list(np, "Services", "Service").map(svcRef);
    if (!srcs.length || srcs.includes("any")) srcs = ["any"]; if (!dsts.length || dsts.includes("any")) dsts = ["any"]; if (!services.length || services.includes("any")) services = ["any"];
    const users = txt(np, "MatchIdentity") === "Enable" || ptype === "User" ? list(np, "Identity", "Member") : [];
    if (users.length) { enabled = false; notes.push(`FCT-REVIEW: user / identity match ${users.join(",")} not converted`); }
    for (const a of [...srcs, ...dsts]) { const o = ctx.addresses.find((x) => x.name === a); if (o && o.type === "unsupported") { enabled = false; notes.push(`FCT-REVIEW: ${a} is ${o.reason}`); } }
    const prof = []; for (const [tag, lbl] of [["WebFilter", "web filter"], ["ApplicationControl", "application control"], ["IntrusionPrevention", "IPS"], ["TrafficShappingPolicy", "traffic shaping"]]) { const v = txt(np, tag); if (v && !/^none$/i.test(v)) prof.push(`${lbl} ${v}`); }
    for (const tag of ["ScanVirus", "ProxyMode", "DecryptHTTPS", "ScanFTP", "Sandstorm"]) if (txt(np, tag) === "Enable") prof.push(tag);
    if (prof.length) notes.push(`security profiles not converted: ${prof.join(", ")}`);
    // destinations that are DNAT original addresses: the rule's destination zone is the server's; the IR uses the pre-NAT zone
    if (!dsts.includes("any")) {
      const hits = dnats.filter((d) => dsts.some((x) => same(x, d.pre)) && (!d.fromZones.length || !fromZ.length || fromZ.some((z) => d.fromZones.includes(z))));
      if (hits.length) {
        const z = zonesFor(dsts); if (z && z.join() !== toZ.join()) { notes.push(`to-zone ${toZ.join(",") || "any"} -> ${z.join(",")} (zone of the pre-NAT destination; Sophos rules name the translated server's zone)`); toZ = z; }
      }
      for (const a of dsts) if (/^#/.test(a)) notes.push(`destination ${a} is the firewall itself: on the target this is management / local-in traffic`);
    }
    const act = (txt(np, "Action") || "Drop").toLowerCase();
    ctx.securityPolicies.push({ ...base, enabled, fromInterfaces: fromZ, toInterfaces: toZ, sources: srcs, destinations: dsts, services, action: act === "accept" ? "accept" : "deny", sourceAction: act === "reject" ? "reset-both" : act, schedule: schedRef(txt(np, "Schedule")), users, log: txt(np, "LogTraffic") === "Enable" ? "all" : "disable",
      comment: [txt(r, "Description", ""), ...notes].filter(Boolean).join(" | ").slice(0, 1000), vendorExt: { sophos: { policyType: ptype } } });
  }
  if (all("FirewallRuleGroup").length) finding("securityPolicies", "FirewallRuleGroup", "firewall rule groups are display grouping only; rule order is kept", "info");
  ctx.securityPolicies.push({ ...ctx.securityPolicies[0], id: "implicit-drop", name: "implicit-drop", enabled: true, fromInterfaces: [], toInterfaces: [], sources: ["any"], destinations: ["any"], services: ["any"], action: "deny", sourceAction: "drop", schedule: "always", users: [], log: "all", comment: "Sophos implicit default drop (made explicit)", vendorExt: { sophos: { implicit: true } } });
  return ir;
}
