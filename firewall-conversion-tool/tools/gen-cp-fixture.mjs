// Generates the synthetic Check Point bundle: node tools/gen-cp-fixture.mjs tests/fixtures/checkpoint/synthetic-cp.json (SYNTHETIC; documentation/RFC1918 addresses only).
import fs from "node:fs";
let n = 0; const uid = () => `00000000-0000-4000-8000-${(++n).toString(16).padStart(12, "0")}`;
const O = []; const by = {};
const add = (o) => { o.uid = uid(); O.push(o); by[o.name] = o; return o.uid; };
const U = (name) => { if (!by[name]) throw new Error(name); return by[name].uid; };
// built-ins
add({ name: "Any", type: "CpmiAnyObject" }); add({ name: "Policy Targets", type: "Global" }); add({ name: "Original", type: "Global" }); add({ name: "None", type: "Global" });
for (const a of ["Accept", "Drop", "Reject", "Inform", "Apply Layer"]) add({ name: a, type: "RulebaseAction" });
add({ name: "Log", type: "Track" }); add({ name: "None ", type: "Track" }); by["TrackNone"] = O[O.length - 1]; O[O.length - 1].name = "None";
for (const z of ["ExternalZone", "InternalZone", "DMZZone", "VoiceZone"]) add({ name: z, type: "security-zone" });
// hosts / networks / ranges
add({ name: "H_WEB", type: "host", "ipv4-address": "172.16.30.10", comments: "web server", "nat-settings": { "auto-rule": true, method: "static", "ipv4-address": "203.0.113.10", "install-on": "All" } });
add({ name: "H_MAIL", type: "host", "ipv4-address": "172.16.30.25", "nat-settings": { "auto-rule": true, method: "static", "ipv4-address": "203.0.113.25", "install-on": "All" } });
add({ name: "H_DNS1", type: "host", "ipv4-address": "10.10.0.53" });
add({ name: "H_SYSLOG", type: "host", "ipv4-address": "192.0.2.10" });
add({ name: "H_ADMIN", type: "host", "ipv4-address": "10.10.0.100" });
add({ name: "H_PUB_SSH", type: "host", "ipv4-address": "203.0.113.22" });
add({ name: "H_NAT_SERVERS", type: "host", "ipv4-address": "203.0.113.40" });
add({ name: "Net_LAN", type: "network", subnet4: "10.10.0.0", "mask-length4": 24, "nat-settings": { "auto-rule": true, method: "hide", "hide-behind": "gateway", "install-on": "All" } });
add({ name: "Net_VOICE", type: "network", subnet4: "10.20.0.0", "mask-length4": 24, "nat-settings": { "auto-rule": true, method: "hide", "hide-behind": "ip-address", "ipv4-address": "203.0.113.50", "install-on": "All" } });
add({ name: "Net_DMZ", type: "network", subnet4: "172.16.30.0", "mask-length4": 24 });
add({ name: "Net_SERVERS", type: "network", subnet4: "10.40.0.0", "subnet-mask": "255.255.255.0" });
add({ name: "Net_BRANCH", type: "network", subnet4: "10.70.0.0", "mask-length4": 24 });
add({ name: "Net_PARTNER", type: "network", subnet4: "10.80.0.0", "mask-length4": 24 });
add({ name: "Net_PARTNER2", type: "network", subnet4: "10.81.0.0", "mask-length4": 24 });
add({ name: "Net_V6", type: "network", subnet6: "2001:db8:10::", "mask-length6": 64 });
add({ name: "R_PRINTERS", type: "address-range", "ipv4-address-first": "10.10.0.200", "ipv4-address-last": "10.10.0.220" });
add({ name: ".updates.example.com", type: "dns-domain", "is-sub-domain": false });
add({ name: ".cdn.example.net", type: "dns-domain", "is-sub-domain": true });
add({ name: "W_EVEN", type: "wildcard", "ipv4-address": "10.30.0.0", "ipv4-mask-wildcard": "0.0.254.255" });
add({ name: "G_INTERNAL", type: "group", members: [U("Net_LAN"), U("Net_VOICE"), U("Net_SERVERS")] });
add({ name: "GW1-VPN-DOMAIN", type: "group", members: [U("Net_LAN"), U("Net_SERVERS")] });
add({ name: "BRANCH-DOMAIN", type: "group", members: [U("Net_BRANCH")] });
add({ name: "G_PARTNER", type: "group", members: [U("Net_PARTNER"), U("Net_PARTNER2")] });
add({ name: "G_LAN_NO_PRINTERS", type: "group-with-exclusion", include: U("Net_LAN"), except: U("R_PRINTERS") });
// services (predefined ones appear in the dictionary like any other object)
const tcp = (name, port, extra = {}) => add({ name, type: "service-tcp", port, ...extra }); const udp = (name, port) => add({ name, type: "service-udp", port });
tcp("http", "80"); tcp("https", "443"); tcp("ssh", "22"); tcp("smtp", "25"); tcp("tcp-587", "587"); tcp("tcp-8443", "8443"); tcp("tcp-2222", "2222"); tcp("tcp-high", ">1023"); tcp("tcp-range", "5000-5010", { "source-port": "1024-65535" });
udp("domain-udp", "53"); tcp("domain-tcp", "53"); udp("ntp-udp", "123"); udp("syslog", "514"); udp("sip", "5060");
add({ name: "echo-request", type: "service-icmp", "icmp-type": 8 });
add({ name: "gre", type: "service-other", "ip-protocol": 47 });
add({ name: "ALL_DCE_RPC", type: "service-dce-rpc", "interface-uuid": "00000000-0000-0000-0000-000000000000" });
add({ name: "SG_WEB", type: "service-group", members: [U("http"), U("https")] });
add({ name: "SG_MAIL", type: "service-group", members: [U("smtp"), U("tcp-587")] });
add({ name: "Facebook", type: "application-site", "primary-category": "Social Networking" });
add({ name: "AR_Admins", type: "access-role" });
// time objects
add({ name: "T_BUSINESS", type: "time", "start-now": true, "end-never": true, "hours-ranges": [{ index: 1, enabled: true, from: "08:00", to: "18:00" }], recurrence: { pattern: "Weekly", weekdays: ["Mon", "Tue", "Wed", "Thu", "Fri"] } });
add({ name: "T_SPLIT", type: "time", "start-now": true, "end-never": true, "hours-ranges": [{ index: 1, enabled: true, from: "06:00", to: "09:00" }, { index: 2, enabled: true, from: "17:00", to: "20:00" }], recurrence: { pattern: "Daily" } });
add({ name: "T_MAINT", type: "time", "start-now": false, start: { date: "10-Jan-2027", time: "22:00" }, "end-never": false, end: { date: "11-Jan-2027", time: "04:00" }, "hours-ranges": [] });
// gateways and VPN
add({ name: "SYNTH-CP-GW1", type: "simple-gateway", "ipv4-address": "198.51.100.2", version: "R81.20", "os-name": "Gaia",
  interfaces: [
    { name: "eth0", "ipv4-address": "198.51.100.2", "ipv4-mask-length": 24, topology: "external", "security-zone-settings": { "auto-calculated": true } },
    { name: "eth1", "ipv4-address": "10.10.0.1", "ipv4-mask-length": 24, topology: "internal", "topology-settings": { "ip-address-behind-this-interface": "network defined by the interface ip and net mask", "interface-leads-to-dmz": false }, "security-zone-settings": { "auto-calculated": true } },
    { name: "eth2.20", "ipv4-address": "10.20.0.1", "ipv4-mask-length": 24, topology: "internal", "topology-settings": { "ip-address-behind-this-interface": "network defined by the interface ip and net mask", "interface-leads-to-dmz": false }, "security-zone-settings": { "auto-calculated": false, "specific-zone": "VoiceZone" } },
    { name: "eth3", "ipv4-address": "172.16.30.1", "ipv4-mask-length": 24, topology: "internal", "topology-settings": { "ip-address-behind-this-interface": "network defined by the interface ip and net mask", "interface-leads-to-dmz": true }, "security-zone-settings": { "auto-calculated": true } },
    { name: "bond1", "ipv4-address": "10.40.0.1", "ipv4-mask-length": 24, topology: "internal", "topology-settings": { "ip-address-behind-this-interface": "specific", "specific-network": "Net_SERVERS", "interface-leads-to-dmz": false }, "security-zone-settings": { "auto-calculated": true } },
  ],
  "vpn-settings": { "vpn-domain-type": "manual", "vpn-domain": U("GW1-VPN-DOMAIN") } });
add({ name: "OTHER-GW", type: "simple-gateway", "ipv4-address": "198.51.100.200", interfaces: [] });
add({ name: "BRANCH-GW", type: "interoperable-device", "ipv4-address": "198.51.100.30", "vpn-settings": { "vpn-domain-type": "manual", "vpn-domain": U("BRANCH-DOMAIN") } });
add({ name: "PARTNER-GW", type: "interoperable-device", "ipv4-address": "198.51.100.60", "vpn-settings": { "vpn-domain-type": "manual", "vpn-domain": U("G_PARTNER") } });
add({ name: "STAR-BRANCH", type: "vpn-community-star", "center-gateways": [U("SYNTH-CP-GW1")], "satellite-gateways": [U("BRANCH-GW")], "encryption-method": "ikev2 only", "tunnel-granularity": "per-subnet", "use-shared-secret": true,
  "ike-phase-1": { "encryption-algorithm": "aes-256", "data-integrity": "sha256", "diffie-hellman-group": "group-14", "ike-p1-rekey-time": 1440 },
  "ike-phase-2": { "encryption-algorithm": "aes-gcm-256", "data-integrity": "sha256", "ike-p2-use-pfs": true, "ike-p2-pfs-dh-grp": "group-14", "ike-p2-rekey-time": 3600 } });
add({ name: "MESH-PARTNER", type: "vpn-community-meshed", gateways: [U("SYNTH-CP-GW1"), U("PARTNER-GW")], "encryption-method": "ikev1 for ipv4 and ikev2 for ipv6 only", "tunnel-granularity": "per-subnet", "use-shared-secret": true,
  "ike-phase-1": { "encryption-algorithm": "aes-128", "data-integrity": "sha1", "diffie-hellman-group": "group-2" },
  "ike-phase-2": { "encryption-algorithm": "aes-128", "data-integrity": "sha1", "ike-p2-use-pfs": false } });
add({ name: "RemoteAccess", type: "vpn-community-remote-access" });
add({ name: "Network", type: "access-layer" }); add({ name: "Guest-Layer", type: "access-layer" });

let rn = 0;
const rule = (name, o) => ({ uid: uid(), type: "access-rule", name, "rule-number": ++rn, enabled: o.enabled ?? true, comments: o.comments || "",
  source: (o.src || ["Any"]).map(U), "source-negate": !!o.srcNeg, destination: (o.dst || ["Any"]).map(U), "destination-negate": !!o.dstNeg,
  service: (o.svc || ["Any"]).map(U), "service-negate": false, action: U(o.action || "Accept"), track: { type: U(o.track === "None" ? "TrackNone" : "Log"), "per-session": false },
  time: (o.time || ["Any"]).map(U), vpn: (o.vpn || ["Any"]).map(U), content: [U("Any")], "install-on": (o.on || ["Policy Targets"]).map(U), ...(o.layer ? { "inline-layer": U(o.layer) } : {}) });
const section = (name, rules) => ({ uid: uid(), type: "access-section", name, rulebase: rules });
const network = [
  section("Management", [
    rule("admin-access", { src: ["H_ADMIN"], dst: ["SYNTH-CP-GW1"], svc: ["ssh", "https"] }),
    rule("stealth", { dst: ["SYNTH-CP-GW1"], action: "Drop" }),
  ]),
  section("Inbound", [
    rule("web-in", { src: ["ExternalZone"], dst: ["H_WEB"], svc: ["SG_WEB", "tcp-8443"] }),
    rule("mail-in", { dst: ["H_MAIL"], svc: ["smtp"] }),
  ]),
  section("Outbound", [
    rule("lan-out", { src: ["G_INTERNAL"], dst: ["ExternalZone"] }),
    rule("voice-business", { src: ["Net_VOICE"], svc: ["sip"], time: ["T_BUSINESS"] }),
    rule("voice-split", { src: ["Net_VOICE"], svc: ["tcp-range"], time: ["T_SPLIT"] }),
    rule("social", { src: ["Net_LAN"], svc: ["Facebook"], action: "Drop" }),
    rule("admins-only", { src: ["AR_Admins"], dst: ["Net_SERVERS"], svc: ["ssh"] }),
    rule("dns", { src: ["G_INTERNAL"], dst: ["H_DNS1"], svc: ["domain-udp", "domain-tcp"], track: "None" }),
    rule("syslog-reject", { src: ["Net_SERVERS"], dst: ["H_SYSLOG"], svc: ["syslog"], action: "Reject" }),
    rule("not-printers", { src: ["R_PRINTERS"], srcNeg: true, dst: ["Net_SERVERS"], svc: ["https"] }),
    rule("lan-no-printers", { src: ["G_LAN_NO_PRINTERS"], dst: ["Net_DMZ"], svc: ["https", "echo-request"] }),
    rule("updates", { src: ["Net_SERVERS"], dst: [".updates.example.com", ".cdn.example.net"], svc: ["https"] }),
    rule("wild", { src: ["Net_LAN"], dst: ["W_EVEN"], svc: ["tcp-high"] }),
    rule("gre-dcerpc", { src: ["Net_SERVERS"], dst: ["Net_DMZ"], svc: ["gre", "ALL_DCE_RPC"] }),
  ]),
  section("VPN", [
    rule("branch-in", { src: ["BRANCH-DOMAIN"], dst: ["Net_LAN"], vpn: ["STAR-BRANCH"] }),
    rule("partner", { src: ["G_PARTNER"], dst: ["Net_SERVERS"], svc: ["https"], vpn: ["MESH-PARTNER"] }),
    rule("remote-users", { dst: ["Net_LAN"], vpn: ["RemoteAccess"] }),
  ]),
  section("Other", [
    rule("maint", { src: ["H_ADMIN"], dst: ["Net_SERVERS"], svc: ["ssh"], time: ["T_MAINT"] }),
    rule("old-rule", { src: ["Net_DMZ"], dst: ["Net_LAN"], enabled: false }),
    rule("guest", { src: ["VoiceZone"], dst: ["ExternalZone"], action: "Apply Layer", layer: "Guest-Layer" }),
    rule("other-gateway-only", { src: ["Net_LAN"], dst: ["Net_DMZ"], on: ["OTHER-GW"] }),
    rule("v6-only", { src: ["Net_V6"], dst: ["Net_DMZ"] }),
    rule("Cleanup rule", { action: "Drop" }),
  ]),
];
rn = 0;
const guest = [rule("guest-web", { svc: ["http", "https"] }), rule("guest-dns", { dst: ["H_DNS1"], svc: ["domain-udp"] }), rule("guest-cleanup", { action: "Drop" })];
let nn = 0;
const natRule = (name, o) => ({ uid: uid(), type: "nat-rule", name: name || "", "rule-number": ++nn, enabled: o.enabled ?? true, method: o.method || "static", comments: o.comments || "", "auto-generated": !!o.auto,
  "original-source": U(o.os || "Any"), "original-destination": U(o.od || "Any"), "original-service": U(o.osv || "Any"),
  "translated-source": U(o.ts || "Original"), "translated-destination": U(o.td || "Original"), "translated-service": U(o.tsv || "Original"), "install-on": [U(o.on || "Policy Targets")] });
const nat = [
  { uid: uid(), type: "nat-section", name: "Manual Lower", rulebase: [] },
  natRule("no-nat-partner", { os: "Net_LAN", od: "G_PARTNER" }),
  natRule("ssh-forward", { od: "H_PUB_SSH", osv: "tcp-2222", td: "H_ADMIN", tsv: "ssh" }),
  natRule("servers-hide", { os: "Net_SERVERS", ts: "H_NAT_SERVERS", method: "hide" }),
  { uid: uid(), type: "nat-section", name: "Automatic Generated Rules : Machine Static NAT", rulebase: [natRule("", { os: "H_WEB", ts: "H_WEB", auto: true })] },
  natRule("dmz-hide-other", { os: "Net_DMZ", ts: "H_NAT_SERVERS", method: "hide", on: "OTHER-GW" }),
];
const dict = (rb) => { const ids = new Set(); const walk = (x) => { if (Array.isArray(x)) x.forEach(walk); else if (x && typeof x === "object") Object.values(x).forEach(walk); else if (typeof x === "string" && /^0{8}-/.test(x)) ids.add(x); }; walk(rb); return O.filter((o) => ids.has(o.uid)); };
const gaia = `# SYNTHETIC Gaia clish "show configuration" excerpt
set hostname SYNTH-CP-GW1
set timezone America/Chicago
set dns primary 192.0.2.53
set dns suffix example.test
set ntp active on
set ntp server primary 192.0.2.123 version 4
add syslog log-remote-address 192.0.2.10 level info
set interface Mgmt ipv4-address 192.0.2.5 mask-length 28
set interface Mgmt state on
set interface eth0 ipv4-address 198.51.100.2 mask-length 24
set interface eth0 state on
set interface eth0 comments "Internet"
set interface eth1 ipv4-address 10.10.0.1 mask-length 24
set interface eth1 state on
set interface eth1 comments "LAN"
add interface eth2 vlan 20
set interface eth2 state on
set interface eth2.20 ipv4-address 10.20.0.1 mask-length 24
set interface eth2.20 state on
set interface eth3 ipv4-address 172.16.30.1 mask-length 24
set interface eth3 state on
set interface eth3 mtu 1400
add bonding group 1
add bonding group 1 interface eth4
add bonding group 1 interface eth5
set bonding group 1 mode 8023AD
set interface bond1 ipv4-address 10.40.0.1 mask-length 24
set interface bond1 state on
set interface eth6 state off
set static-route default nexthop gateway address 198.51.100.1 on
set static-route 10.50.0.0/16 nexthop gateway address 10.10.0.254 on
set static-route 10.60.0.0/16 nexthop blackhole
set static-route 192.0.2.128/25 nexthop gateway logical eth1 on
set static-route 10.90.0.0/16 nexthop gateway address 10.40.0.254 priority 2 on
set as 65010
set router-id 10.255.0.1
set bgp external remote-as 65020 on
set bgp external remote-as 65020 peer 198.51.100.20 on
set bgp external remote-as 65020 export-routemap EXPORT-ISP preference 1 on
set routemap EXPORT-ISP id 10 on
set routemap EXPORT-ISP id 10 allow
set routemap EXPORT-ISP id 10 match network 10.10.0.0/16 all
set ospf area backbone on
set ospf interface eth1 area backbone on
`;
const bundle = {
  "fct-checkpoint-bundle": 1,
  comment: "SYNTHETIC test data: documentation (RFC 5737) and private addresses only. Not a real configuration.",
  "management-version": "R81.20", gateway: "SYNTH-CP-GW1",
  "policy-package": { name: "Standard", "access-layers": ["Network"] },
  objects: O.filter((o) => ["simple-gateway", "interoperable-device", "vpn-community-star", "vpn-community-meshed", "vpn-community-remote-access", "host", "network", "address-range", "group"].includes(o.type)),
  "access-layers": [
    { name: "Network", uid: U("Network"), "implicit-cleanup-action": "drop", rulebase: network, "objects-dictionary": dict(network) },
    { name: "Guest-Layer", uid: U("Guest-Layer"), "implicit-cleanup-action": "drop", rulebase: guest, "objects-dictionary": dict(guest) },
  ],
  "nat-rulebase": { rulebase: nat, "objects-dictionary": dict(nat) },
  gaia,
};
fs.writeFileSync(process.argv[2], JSON.stringify(bundle, null, 1) + "\n");
