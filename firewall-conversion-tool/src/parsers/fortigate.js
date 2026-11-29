// FortiGate (FortiOS CLI backup) -> IR. See docs/DESIGN.md 4 and docs/FORTIGATE-PANOS.md.
// Anything not understood is reported as a finding with its source line; nothing is dropped silently.
import { emptyIR, emptyContext, addFinding } from "../core/ir.js";
import { parseFortiTree, findConfig } from "./fortios-tree.js";

export const id = "fortigate";
export const label = "Fortinet FortiGate (FortiOS CLI backup .conf)";

export function detect(text) {
  return /^#config-version=FG/m.test(text) || /^config system global/m.test(text);
}

export function maskToPrefix(mask) {
  if (/^\d+$/.test(mask)) return Number(mask);
  const parts = mask.split(".").map(Number);
  if (parts.length !== 4 || parts.some((o) => !(o >= 0 && o <= 255))) return null;
  const bits = parts.map((o) => o.toString(2).padStart(8, "0")).join("");
  if (!/^1*0*$/.test(bits)) return null;
  return bits.indexOf("0") === -1 ? 32 : bits.indexOf("0");
}
const cidr = (ip, mask) => { const p = maskToPrefix(mask); return p === null ? null : `${ip}/${p}`; };

const edits = (node, path) => { const c = node && findConfig(node, path); return c ? c.children.filter((x) => x.type === "edit") : []; };
const one = (s, k, d = null) => (s[k] && s[k].length ? s[k][0] : d);
const all = (s, k) => (s[k] ? s[k] : []);
const on = (s, k, dflt = false) => (s[k] ? s[k][0] === "enable" : dflt);

// FortiOS sections this parser understands (relative to the VDOM or global root).
const PARSED_VDOM = new Set(["system interface", "system zone", "router static", "router bgp", "firewall address", "firewall addrgrp",
  "firewall service custom", "firewall service group", "firewall service category", "firewall schedule recurring", "firewall schedule onetime",
  "firewall schedule group", "firewall vip", "firewall vipgrp", "firewall ippool", "firewall policy", "vpn ipsec phase1-interface",
  "vpn ipsec phase2-interface", "system dhcp server", "system settings", "firewall central-snat-map", "user local", "user group",
  "log syslogd setting", "system dns", "system ntp", "system global", "system ha", "system admin", "system snmp community",
  "system snmp sysinfo", "router setting"]);
// Sections that are vendor plumbing with no migration content; listed once as info so users know they were seen.
const IGNORED = /^(system (accprofile|replacemsg|auto-update|fortiguard|central-management|ftm-push|automation-|object-tagging|password-policy|console|fips-cc|sso-admin|storage|switch-interface$|session-ttl|probe-response|sflow|link-monitor|custom-language|ips-urlfilter-dns|cluster-sync)|wireless-controller|switch-controller|extender-controller|endpoint-control|certificate|log (fortiguard|fortianalyzer|memory|disk|null-device|gui-display|setting|threat-weight|eventfilter)|report |wanopt|web-proxy|firewall (internet-service|ssh|ssl-|address6-template|ipmacbinding|shaper|traffic-class|access-proxy)|dlp |icap|ips (global|settings|rule|decoder)|application (name|rule-settings)|webfilter (ftgd-|search-engine|content$|ips-urlfilter)|antivirus (settings|quarantine)|spamfilter|emailfilter|dnsfilter domain-filter|videofilter|waf|voip|alertemail|vpn (certificate|ssl|ocvpn|l2tp|pptp)|user (device|fortitoken|setting|peer$|quarantine|security-exempt|nac)|router (auth-path|multicast|policy6|access-list6|prefix-list6|rip|ripng|ospf6|isis|bfd6)|dnsfilter|hardware|monitoring|gtp|casb|ztna|virtual-patch|rule |authentication|file-filter|diameter-filter|ethernet-oam|sctp-filter|vpn kmip-server)/;

function finding(ir, ctx, section, ref, message, line, severity = "warning") { addFinding(ir, { severity, section, context: ctx ? ctx.name : null, ref, message, sourceLine: line }); }

// ---------- interfaces ----------
function parseInterface(e, ir, ctxFor) {
  const s = e.settings; const vdom = one(s, "vdom", "root"); const ctx = ctxFor(vdom); if (!ctx) return;
  let type = one(s, "type", s.vlanid && s.interface ? "vlan" : "physical");
  if (s.vlanid && s.interface && type === "physical") type = "vlan";
  const kind = { physical: "physical", vlan: "vlan", aggregate: "aggregate", loopback: "loopback", tunnel: "tunnel", "redundant": "redundant", "hard-switch": "switch", "vap-switch": "wifi", "switch": "switch", "emac-vlan": "vlan", "vdom-link": "vdom-link" }[type] || type;
  const ipv = s.ip ? cidr(s.ip[0], s.ip[1] || "255.255.255.255") : null;
  const it = {
    name: e.key, kind, alias: one(s, "alias", ""), description: one(s, "description", ""), status: one(s, "status", "up"),
    mode: one(s, "mode", "static"), ip: ipv && ipv !== "0.0.0.0/0" ? ipv : null, secondary: [], allowaccess: all(s, "allowaccess"),
    role: one(s, "role", ""), vlanId: s.vlanid ? Number(s.vlanid[0]) : null, parent: one(s, "interface"), members: all(s, "member"),
    mtu: s["mtu-override"] && on(s, "mtu-override") ? Number(one(s, "mtu")) : null, remoteIp: s["remote-ip"] ? s["remote-ip"].join(" ") : null,
    vendorExt: { fortigate: { line: e.line, type } },
  };
  for (const sec of edits(e, "secondaryip")) { const c = sec.settings.ip ? cidr(sec.settings.ip[0], sec.settings.ip[1]) : null; if (c) it.secondary.push({ ip: c, allowaccess: all(sec.settings, "allowaccess") }); }
  if (s.ip && !ipv) finding(ir, ctx, "interfaces", e.key, `interface netmask ${s.ip[1]} is not contiguous`, e.line);
  ctx.interfaces.push(it);
}

// ---------- objects ----------
function parseAddresses(node, ctx, ir) {
  for (const e of edits(node, "firewall address")) {
    const s = e.settings; const type = one(s, "type", "ipmask");
    const base = { name: e.key, description: one(s, "comment", ""), vendorExt: { fortigate: { line: e.line, type, associatedInterface: one(s, "associated-interface") } } };
    // FortiOS built-ins that appear in every backup: "all" (0/0) and "none" (0.0.0.0/32 placeholder)
    if ((e.key === "all" || e.key === "none") && type === "ipmask") { ctx.addresses.push({ ...base, type: "ip-netmask", value: e.key === "all" ? "0.0.0.0/0" : "0.0.0.0/32", builtin: true }); continue; }
    if (type === "ipmask") {
      const [ip, mask] = s.subnet || ["0.0.0.0", "0.0.0.0"];
      const c = cidr(ip, mask);
      if (c === null) { finding(ir, ctx, "addresses", e.key, `non-contiguous mask ${mask}: not convertible`, e.line); ctx.addresses.push({ ...base, type: "unsupported", value: `${ip} ${mask}` }); continue; }
      ctx.addresses.push({ ...base, type: "ip-netmask", value: c });
    } else if (type === "iprange") ctx.addresses.push({ ...base, type: "ip-range", value: `${one(s, "start-ip")}-${one(s, "end-ip")}` });
    else if (type === "fqdn" && /[*?]/.test(one(s, "fqdn", ""))) { ctx.addresses.push({ ...base, type: "unsupported", value: one(s, "fqdn") }); finding(ir, ctx, "addresses", e.key, "wildcard FQDN: PAN-OS FQDN objects take exact names; use a custom URL category or a domain EDL in the rule", e.line); }
    else if (type === "fqdn") ctx.addresses.push({ ...base, type: "fqdn", value: one(s, "fqdn") });
    else if (type === "geography") ctx.addresses.push({ ...base, type: "geo", value: one(s, "country") });
    else if (type === "wildcard") { const [ip, wc] = s.wildcard; ctx.addresses.push({ ...base, type: "wildcard", value: `${ip}/${wc}` }); }
    else if (type === "interface-subnet") { const [ip, mask] = s.subnet || []; const c = ip ? cidr(ip, mask) : null; ctx.addresses.push({ ...base, type: c ? "ip-netmask" : "unsupported", value: c || "", derived: "interface-subnet" }); }
    else { ctx.addresses.push({ ...base, type: "unsupported", value: "" }); finding(ir, ctx, "addresses", e.key, `address type ${type} has no conversion`, e.line); }
  }
  for (const e of edits(node, "firewall addrgrp")) {
    const s = e.settings;
    ctx.addressGroups.push({ name: e.key, members: all(s, "member"), exclude: on(s, "exclude") ? all(s, "exclude-member") : [], description: one(s, "comment", ""), vendorExt: { fortigate: { line: e.line } } });
  }
}

// "80 443 8000-8080:1024-65535" -> [{dst:"80"}, ...]
function portRanges(list) {
  return list.map((p) => { const [dst, src] = p.split(":"); return { dst, src: src || null }; });
}

// FortiOS factory-default services. A full backup normally lists them under "firewall service custom"; trimmed or
// hand-made configs may not, so a policy that names one still converts (reported as a FortiOS default).
const DEFAULT_SERVICES = {
  ALL: { protocol: "ip", ipProtocol: 0 }, ALL_TCP: { tcp: ["1-65535"] }, ALL_UDP: { udp: ["1-65535"] }, ALL_ICMP: { protocol: "icmp" }, PING: { protocol: "icmp", icmpType: 8 },
  HTTP: { tcp: ["80"] }, HTTPS: { tcp: ["443"] }, SSH: { tcp: ["22"] }, TELNET: { tcp: ["23"] }, FTP: { tcp: ["21"] }, SMTP: { tcp: ["25"] }, SMTPS: { tcp: ["465"] },
  DNS: { tcp: ["53"], udp: ["53"] }, NTP: { tcp: ["123"], udp: ["123"] }, SNMP: { tcp: ["161-162"], udp: ["161-162"] }, SYSLOG: { udp: ["514"] }, RDP: { tcp: ["3389"] },
  IMAP: { tcp: ["143"] }, IMAPS: { tcp: ["993"] }, POP3: { tcp: ["110"] }, POP3S: { tcp: ["995"] }, LDAP: { tcp: ["389"] }, LDAP_UDP: { udp: ["389"] }, KERBEROS: { tcp: ["88"], udp: ["88"] },
  SAMBA: { tcp: ["139"] }, SMB: { tcp: ["445"] }, MYSQL: { tcp: ["3306"] }, "MS-SQL": { tcp: ["1433", "1434"] }, BGP: { tcp: ["179"] }, IKE: { udp: ["500", "4500"] },
  DHCP: { udp: ["67-68"] }, TFTP: { udp: ["69"] }, RADIUS: { udp: ["1812", "1813"] }, GRE: { protocol: "ip", ipProtocol: 47 }, ESP: { protocol: "ip", ipProtocol: 50 }, AH: { protocol: "ip", ipProtocol: 51 },
};
function addDefaultServices(ctx, ir) {
  const known = new Set([...ctx.services.map((x) => x.name), ...ctx.serviceGroups.map((x) => x.name)]);
  const wanted = new Set([...ctx.securityPolicies.flatMap((p) => p.services || []), ...ctx.serviceGroups.flatMap((g) => g.members)]);
  for (const n of wanted) {
    const d = DEFAULT_SERVICES[n]; if (!d || known.has(n)) continue;
    const svc = { name: n, description: "", category: "", builtin: true, vendorExt: { fortigate: { line: null } } };
    if (d.protocol === "ip") Object.assign(svc, { protocol: "ip", ipProtocol: d.ipProtocol });
    else if (d.protocol === "icmp") Object.assign(svc, { protocol: "icmp", icmpType: d.icmpType ?? null, icmpCode: null });
    else Object.assign(svc, { protocol: "ports", tcp: portRanges(d.tcp || []), udp: portRanges(d.udp || []), sctp: [] });
    ctx.services.push(svc); known.add(n);
    finding(ir, ctx, "services", n, `service ${n} is not in the backup; using the FortiOS factory-default definition`, null);
  }
}

function parseServices(node, ctx) {
  for (const e of edits(node, "firewall service custom")) {
    const s = e.settings; const proto = one(s, "protocol", "TCP/UDP/SCTP");
    const svc = { name: e.key, description: one(s, "comment", ""), category: one(s, "category", ""), vendorExt: { fortigate: { line: e.line } } };
    if (proto === "TCP/UDP/SCTP" || proto === "TCP/UDP/UDP-Lite/SCTP") {
      svc.protocol = "ports"; svc.tcp = portRanges(all(s, "tcp-portrange")); svc.udp = portRanges(all(s, "udp-portrange")); svc.sctp = portRanges(all(s, "sctp-portrange"));
      if (s.fqdn || s.iprange) svc.destinationRestricted = one(s, "fqdn") || one(s, "iprange");
    } else if (proto === "ICMP" || proto === "ICMP6") { svc.protocol = proto.toLowerCase(); svc.icmpType = s.icmptype ? Number(s.icmptype[0]) : null; svc.icmpCode = s.icmpcode ? Number(s.icmpcode[0]) : null; }
    else if (proto === "IP") { svc.protocol = "ip"; svc.ipProtocol = Number(one(s, "protocol-number", "0")); }
    else { svc.protocol = "other"; svc.raw = proto; }
    ctx.services.push(svc);
  }
  for (const e of edits(node, "firewall service group")) ctx.serviceGroups.push({ name: e.key, members: all(e.settings, "member"), description: one(e.settings, "comment", ""), vendorExt: { fortigate: { line: e.line } } });
}

function parseSchedules(node, ctx, ir) {
  for (const e of edits(node, "firewall schedule recurring")) {
    const s = e.settings;
    ctx.schedules.push({ name: e.key, builtin: e.key === "always", type: "recurring", days: all(s, "day"), start: one(s, "start", "00:00"), end: one(s, "end", "00:00"), vendorExt: { fortigate: { line: e.line } } });
  }
  for (const e of edits(node, "firewall schedule onetime")) {
    const s = e.settings;
    ctx.schedules.push({ name: e.key, type: "onetime", start: s.start ? s.start.join(" ") : "", end: s.end ? s.end.join(" ") : "", vendorExt: { fortigate: { line: e.line } } });
  }
  for (const e of edits(node, "firewall schedule group")) ctx.schedules.push({ name: e.key, type: "group", members: all(e.settings, "member"), vendorExt: { fortigate: { line: e.line } } });
}

// ---------- NAT objects ----------
function parseNatObjects(node, ctx, ir) {
  for (const e of edits(node, "firewall vip")) {
    const s = e.settings; const type = one(s, "type", "static-nat");
    const v = { kind: "vip", name: e.key, type, extip: one(s, "extip"), extintf: one(s, "extintf", "any"), mappedip: all(s, "mappedip").map((m) => m.replace(/"/g, "")),
      portforward: on(s, "portforward"), protocol: one(s, "protocol", "tcp"), extport: one(s, "extport"), mappedport: one(s, "mappedport"),
      arpReply: on(s, "arp-reply", true), natSourceVip: on(s, "nat-source-vip"), srcFilter: all(s, "src-filter"), description: one(s, "comment", ""), vendorExt: { fortigate: { line: e.line } } };
    if (s["mapped-addr"]) v.mappedAddr = one(s, "mapped-addr");
    if (type !== "static-nat") finding(ir, ctx, "natPolicies", e.key, `VIP type ${type} (load balancer / server-load-balance / fqdn) is not converted automatically`, e.line);
    ctx.natPolicies.push(v);
  }
  for (const e of edits(node, "firewall vipgrp")) ctx.natPolicies.push({ kind: "vipgrp", name: e.key, members: all(e.settings, "member"), interface: one(e.settings, "interface", "any"), vendorExt: { fortigate: { line: e.line } } });
  for (const e of edits(node, "firewall ippool")) {
    const s = e.settings;
    ctx.natPolicies.push({ kind: "ippool", name: e.key, type: one(s, "type", "overload"), startip: one(s, "startip"), endip: one(s, "endip"), sourceStart: one(s, "source-startip"), sourceEnd: one(s, "source-endip"), arpReply: on(s, "arp-reply", true), description: one(s, "comment", ""), vendorExt: { fortigate: { line: e.line } } });
  }
  for (const e of edits(node, "firewall central-snat-map")) {
    const s = e.settings;
    ctx.natPolicies.push({ kind: "central-snat", name: `central-snat-${e.key}`, srcintf: all(s, "srcintf"), dstintf: all(s, "dstintf"), orig: all(s, "orig-addr"), dst: all(s, "dst-addr"), natIppool: all(s, "nat-ippool"), nat: on(s, "nat", true), enabled: one(s, "status", "enable") !== "disable", vendorExt: { fortigate: { line: e.line } } });
  }
}

// ---------- policies ----------
function parsePolicies(node, ctx, ir) {
  for (const e of edits(node, "firewall policy")) {
    const s = e.settings;
    const p = {
      id: e.key, name: one(s, "name", ""), uuid: one(s, "uuid"), enabled: one(s, "status", "enable") !== "disable",
      fromInterfaces: all(s, "srcintf"), toInterfaces: all(s, "dstintf"), sources: all(s, "srcaddr"), destinations: all(s, "dstaddr"),
      sourceNegate: on(s, "srcaddr-negate"), destinationNegate: on(s, "dstaddr-negate"), serviceNegate: on(s, "service-negate"),
      services: all(s, "service"), action: one(s, "action", "deny"), schedule: one(s, "schedule", "always"),
      users: [...all(s, "users"), ...all(s, "groups")], fsso: all(s, "fsso-groups"),
      applications: all(s, "application"), appCategories: all(s, "app-category"), appGroups: all(s, "app-group"), internetService: on(s, "internet-service") || on(s, "internet-service-src"),
      internetServiceNames: [...all(s, "internet-service-name"), ...all(s, "internet-service-id")],
      log: one(s, "logtraffic", "utm"), logStart: on(s, "logtraffic-start"),
      nat: on(s, "nat"), ippool: on(s, "ippool"), poolnames: all(s, "poolname"), matchVip: on(s, "match-vip"),
      profiles: Object.fromEntries(["av-profile", "webfilter-profile", "ips-sensor", "application-list", "dnsfilter-profile", "ssl-ssh-profile", "file-filter-profile", "emailfilter-profile", "dlp-sensor", "waf-profile", "profile-group"].filter((k) => s[k]).map((k) => [k, one(s, k)])),
      comment: one(s, "comments", ""), vendorExt: { fortigate: { line: e.line } },
    };
    if (s.srcaddr6 || s.dstaddr6) p.ipv6 = { sources: all(s, "srcaddr6"), destinations: all(s, "dstaddr6") };
    ctx.securityPolicies.push(p);
  }
}

// ---------- routing ----------
function parseRouting(node, ctx, ir) {
  for (const e of edits(node, "router static")) {
    const s = e.settings; const dst = s.dst ? cidr(s.dst[0], s.dst[1] || "255.255.255.255") : "0.0.0.0/0";
    ctx.routes.push({ name: `static-${e.key}`, destination: dst, gateway: one(s, "gateway"), interface: one(s, "device"), distance: Number(one(s, "distance", "10")),
      priority: Number(one(s, "priority", "0")), blackhole: on(s, "blackhole"), enabled: one(s, "status", "enable") !== "disable", dstaddr: one(s, "dstaddr"),
      sdwan: on(s, "sdwan") || !!s["sdwan-zone"], comment: one(s, "comment", ""), vendorExt: { fortigate: { line: e.line } } });
  }
  const bgp = findConfig(node, "router bgp");
  if (bgp && bgp.settings.as) {
    const s = bgp.settings;
    const b = { kind: "bgp", name: "bgp", as: one(s, "as"), routerId: one(s, "router-id"), neighbors: [], networks: [], redistribute: [], vendorExt: { fortigate: { line: bgp.line } } };
    for (const n of edits(bgp, "neighbor")) {
      const ns = n.settings;
      b.neighbors.push({ ip: n.key, remoteAs: one(ns, "remote-as"), description: one(ns, "description", ""), multihop: on(ns, "ebgp-enforce-multihop"), ttl: ns["ebgp-multihop-ttl"] ? Number(ns["ebgp-multihop-ttl"][0]) : null,
        updateSource: one(ns, "update-source"), password: !!ns.password, routeMapIn: one(ns, "route-map-in"), routeMapOut: one(ns, "route-map-out"), shutdown: on(ns, "shutdown"), line: n.line });
    }
    for (const n of edits(bgp, "network")) { const p = n.settings.prefix; if (p) b.networks.push(cidr(p[0], p[1] || "255.255.255.255")); }
    for (const c of bgp.children.filter((x) => x.type === "config" && x.path.startsWith("redistribute"))) if (c.settings.status && c.settings.status[0] === "enable") b.redistribute.push({ source: c.path.replace(/^redistribute\s+/, ""), routeMap: one(c.settings, "route-map") });
    if (edits(bgp, "neighbor-group").length) finding(ir, ctx, "dynamicRouting", "bgp", "BGP neighbor-groups / dynamic neighbors need manual conversion", bgp.line);
    ctx.dynamicRouting.push(b);
  }
  for (const proto of ["router ospf", "router rip", "router isis", "router policy", "router route-map", "router prefix-list", "router access-list", "router community-list", "router aspath-list"]) {
    const c = findConfig(node, proto);
    if (c && (c.children.length || Object.keys(c.settings).length)) {
      ctx.dynamicRouting.push({ kind: proto.replace("router ", ""), name: proto, unsupported: true, vendorExt: { fortigate: { line: c.line } } });
    }
  }
}

// ---------- VPN ----------
function parseVpn(node, ctx, ir) {
  for (const e of edits(node, "vpn ipsec phase1-interface")) {
    const s = e.settings;
    ctx.vpn.push({ kind: "ike-gateway", name: e.key, tunnelInterface: e.key, interface: one(s, "interface"), remoteGw: one(s, "remote-gw"), type: one(s, "type", "static"), ikeVersion: one(s, "ike-version", "1"),
      mode: one(s, "mode", "main"), proposals: all(s, "proposal"), dhGroups: all(s, "dhgrp"), lifetime: Number(one(s, "keylife", "86400")), localId: one(s, "localid"), peerId: one(s, "peerid"),
      authmethod: one(s, "authmethod", "psk"), hasPsk: !!s.psksecret, natTraversal: one(s, "nattraversal", "enable"), dpd: one(s, "dpd", "on-demand"), dpdRetryInterval: one(s, "dpd-retryinterval"),
      localGw: one(s, "local-gw"), netDevice: on(s, "net-device"), addRoute: one(s, "add-route", "enable"), vendorExt: { fortigate: { line: e.line } } });
  }
  for (const e of edits(node, "vpn ipsec phase2-interface")) {
    const s = e.settings;
    const sel = (pre) => {
      const t = one(s, `${pre}-addr-type`, "subnet");
      if (t === "subnet") { const v = s[`${pre}-subnet`]; return v ? cidr(v[0], v[1] || "255.255.255.255") : "0.0.0.0/0"; }
      if (t === "ip") return `${one(s, `${pre}-start-ip`)}/32`;
      if (t === "range") return `${one(s, `${pre}-start-ip`)}-${one(s, `${pre}-end-ip`)}`;
      return { name: one(s, `${pre}-name`), type: t };
    };
    ctx.vpn.push({ kind: "ipsec-tunnel", name: e.key, phase1: one(s, "phase1name"), proposals: all(s, "proposal"), pfs: on(s, "pfs", true), dhGroups: all(s, "dhgrp"),
      lifetime: Number(one(s, "keylifeseconds", "43200")), local: sel("src"), remote: sel("dst"), protocol: one(s, "protocol"), autoNegotiate: on(s, "auto-negotiate"), vendorExt: { fortigate: { line: e.line } } });
  }
  for (const path of ["vpn ipsec phase1", "vpn ipsec phase2", "vpn ipsec manualkey", "vpn ipsec manualkey-interface"]) for (const e of edits(node, path))
    ctx.vpn.push({ kind: "unsupported", name: e.key, reason: `${path} (policy-based / manual-key VPN)`, vendorExt: { fortigate: { line: e.line } } });
}

function parseDhcp(node, ctx) {
  for (const e of edits(node, "system dhcp server")) {
    const s = e.settings;
    ctx.system.push({ key: "dhcp-server", name: `dhcp-${e.key}`, interface: one(s, "interface"), gateway: one(s, "default-gateway"), netmask: one(s, "netmask"),
      dns: [one(s, "dns-server1"), one(s, "dns-server2")].filter(Boolean), dnsService: one(s, "dns-service", "specify"), lease: Number(one(s, "lease-time", "604800")),
      domain: one(s, "domain"), ranges: edits(e, "ip-range").map((r) => `${one(r.settings, "start-ip")}-${one(r.settings, "end-ip")}`),
      reserved: edits(e, "reserved-address").map((r) => ({ ip: one(r.settings, "ip"), mac: one(r.settings, "mac") })), vendorExt: { fortigate: { line: e.line } } });
  }
}

function parseUsers(node, ctx) {
  for (const e of edits(node, "user local")) ctx.users.push({ kind: "local-user", name: e.key, type: one(e.settings, "type", "password"), enabled: one(e.settings, "status", "enable") !== "disable", vendorExt: { fortigate: { line: e.line } } });
  for (const e of edits(node, "user group")) ctx.users.push({ kind: "group", name: e.key, members: all(e.settings, "member"), groupType: one(e.settings, "group-type", "firewall"), vendorExt: { fortigate: { line: e.line } } });
}

// system-wide settings (config global in multi-VDOM, top level otherwise)
function parseSystem(node, ctx, ir) {
  const g = findConfig(node, "system global");
  if (g) {
    const s = g.settings;
    if (s.hostname) ctx.system.push({ key: "hostname", value: one(s, "hostname"), vendorExt: { fortigate: { line: g.line } } });
    if (s.timezone) ctx.system.push({ key: "timezone", value: one(s, "timezone"), vendorExt: { fortigate: { line: g.line } } });
    for (const k of ["admin-sport", "admin-ssh-port", "admin-port", "admintimeout"]) if (s[k]) ctx.management.push({ key: k, value: one(s, k), vendorExt: { fortigate: { line: g.line } } });
    if (s["admin-https-redirect"]) ctx.management.push({ key: "admin-https-redirect", value: one(s, "admin-https-redirect"), vendorExt: { fortigate: { line: g.line } } });
  }
  const dns = findConfig(node, "system dns");
  if (dns) ctx.system.push({ key: "dns", servers: [one(dns.settings, "primary"), one(dns.settings, "secondary")].filter(Boolean), domain: one(dns.settings, "domain"), vendorExt: { fortigate: { line: dns.line } } });
  const ntp = findConfig(node, "system ntp");
  if (ntp) {
    const servers = edits(ntp, "ntpserver").map((n) => one(n.settings, "server")).filter(Boolean);
    ctx.system.push({ key: "ntp", sync: one(ntp.settings, "ntpsync", "disable"), type: one(ntp.settings, "type", "fortiguard"), servers, vendorExt: { fortigate: { line: ntp.line } } });
  }
  for (const e of edits(node, "system admin")) ctx.management.push({ key: "admin", name: e.key, profile: one(e.settings, "accprofile"), trusthosts: Object.keys(e.settings).filter((k) => /^trusthost\d+$/.test(k)).map((k) => e.settings[k].join(" ")), vendorExt: { fortigate: { line: e.line } } });
  const sys = findConfig(node, "log syslogd setting");
  if (sys && on(sys.settings, "status")) ctx.logging.push({ key: "syslog", server: one(sys.settings, "server"), port: one(sys.settings, "port", "514"), mode: one(sys.settings, "mode", "udp"), facility: one(sys.settings, "facility", "local7"), vendorExt: { fortigate: { line: sys.line } } });
  const snmpi = findConfig(node, "system snmp sysinfo");
  if (snmpi && on(snmpi.settings, "status")) ctx.management.push({ key: "snmp-sysinfo", contact: one(snmpi.settings, "contact-info"), location: one(snmpi.settings, "location"), vendorExt: { fortigate: { line: snmpi.line } } });
  for (const e of edits(node, "system snmp community")) ctx.management.push({ key: "snmp-community", name: one(e.settings, "name", e.key), hosts: edits(e, "hosts").map((h) => (h.settings.ip || []).join(" ")), vendorExt: { fortigate: { line: e.line } } });
  const ha = findConfig(node, "system ha");
  if (ha && ha.settings.mode && one(ha.settings, "mode") !== "standalone") ctx.ha.push({ key: "ha", mode: one(ha.settings, "mode"), group: one(ha.settings, "group-name"), hbdev: all(ha.settings, "hbdev"), monitor: all(ha.settings, "monitor"), vendorExt: { fortigate: { line: ha.line } } });
}

export function parse(text) {
  const tree = parseFortiTree(text);
  const hdr = tree.header || "";
  const ir = emptyIR({ vendor: id, format: "fortios-cli", version: (hdr.match(/-(\d+\.\d+\.\d+)-/) || [])[1], hostname: null });
  ir.source.model = (hdr.match(/^config-version=([A-Z0-9]+)-/) || [])[1] || null;
  const glob = tree.children.find((c) => c.type === "config" && c.path === "global");
  const scopes = [];
  if (glob) {
    // multi-VDOM backup: "config global" ... then "config vdom / edit <name>" blocks (the first one only declares names)
    for (const c of tree.children.filter((c) => c.type === "config" && c.path === "vdom")) for (const e of c.children.filter((x) => x.type === "edit")) if (e.children.length) scopes.push({ name: e.key, node: e });
  } else scopes.push({ name: "root", node: tree });
  const multi = !!glob;
  for (const sc of scopes) if (!ir.contexts.find((c) => c.name === sc.name)) ir.contexts.push(emptyContext(sc.name, multi ? "vdom" : "single"));
  if (!ir.contexts.length) ir.contexts.push(emptyContext("root", "single"));
  const ctxFor = (name) => ir.contexts.find((c) => c.name === name) || null;
  const sysNode = glob || tree; const sysCtx = multi ? ir.shared : ir.contexts[0];

  // global section: interfaces (with set vdom), system settings
  for (const e of edits(sysNode, "system interface")) {
    if (!ctxFor(one(e.settings, "vdom", "root"))) { finding(ir, null, "interfaces", e.key, `interface belongs to VDOM ${one(e.settings, "vdom")} which has no config block`, e.line); continue; }
    parseInterface(e, ir, ctxFor);
  }
  parseSystem(sysNode, sysCtx, ir);
  const hn = sysCtx.system.find((x) => x.key === "hostname"); if (hn) ir.source.hostname = hn.value;
  if (glob) for (const c of glob.children.filter((x) => x.type === "config" && !PARSED_VDOM.has(x.path))) reportUnparsed(ir, null, c);

  for (const sc of scopes) {
    const ctx = ctxFor(sc.name);
    if (!multi) { /* interfaces/system already parsed from root */ }
    else for (const e of edits(sc.node, "system interface")) parseInterface(e, ir, () => ctx);
    for (const e of edits(sc.node, "system zone")) {
      const s = e.settings; ctx.zones.push({ name: e.key, interfaces: all(s, "interface"), intrazone: one(s, "intrazone", "deny"), description: one(s, "description", ""), vendorExt: { fortigate: { line: e.line } } });
    }
    parseRouting(sc.node, ctx, ir);
    parseAddresses(sc.node, ctx, ir);
    parseServices(sc.node, ctx);
    parseSchedules(sc.node, ctx, ir);
    parseNatObjects(sc.node, ctx, ir);
    parsePolicies(sc.node, ctx, ir);
    addDefaultServices(ctx, ir);
    parseVpn(sc.node, ctx, ir);
    parseDhcp(sc.node, ctx);
    parseUsers(sc.node, ctx);
    const st = findConfig(sc.node, "system settings");
    if (st) {
      if (on(st.settings, "central-nat")) ctx.system.push({ key: "central-nat", value: true, vendorExt: { fortigate: { line: st.line } } });
      const om = one(st.settings, "opmode"); if (om === "transparent") ctx.system.push({ key: "opmode", value: "transparent", vendorExt: { fortigate: { line: st.line } } });
      const ngfw = one(st.settings, "ngfw-mode"); if (ngfw === "policy-based") ctx.system.push({ key: "ngfw-mode", value: "policy-based", vendorExt: { fortigate: { line: st.line } } });
    }
    if (multi) parseSystem(sc.node, ctx, ir);
    for (const c of sc.node.children.filter((x) => x.type === "config" && !PARSED_VDOM.has(x.path) && !x.path.startsWith("router "))) reportUnparsed(ir, ctx, c);
    for (const c of sc.node.children.filter((x) => x.type === "config" && x.path.startsWith("router ") && !PARSED_VDOM.has(x.path) && !/^router (ospf|rip|isis|policy|route-map|prefix-list|access-list|community-list|aspath-list)$/.test(x.path))) reportUnparsed(ir, ctx, c);
  }
  for (const u of tree.unknown || []) addFinding(ir, { severity: "warning", section: "system", ref: null, message: `unrecognized line: ${u.text.slice(0, 80)}`, sourceLine: u.line });
  return ir;
}

function reportUnparsed(ir, ctx, c) {
  if (!c.children.length && !Object.keys(c.settings).length) return;
  const ignored = IGNORED.test(c.path) || /-profile$|^(antivirus|webfilter|ips|application|dlp|dnsfilter|emailfilter|file-filter) /.test(c.path);
  addFinding(ir, { severity: ignored ? "info" : "warning", section: /profile|antivirus|webfilter|ips |application |dlp|dnsfilter/.test(c.path) ? "profiles" : "system", context: ctx ? ctx.name : "global", ref: c.path,
    message: ignored ? `"config ${c.path}" is FortiGate-specific (profiles, FortiGuard, controllers, certificates); rebuild on the target if needed` : `"config ${c.path}" is not converted`, sourceLine: c.line });
}
