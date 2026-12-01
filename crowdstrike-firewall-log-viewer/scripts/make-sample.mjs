// SPDX-License-Identifier: Apache-2.0
// Generates samples/falcon-firewall-sample-synthetic.csv: fake hosts, documentation/private IPs, fixed random seed.
// Usage: node scripts/make-sample.mjs [rows] [output.csv] [crlf]   (defaults: 3000 rows, samples/ file)
// Same 35 columns as a Falcon Firewall Management event export. Nothing here comes from a real environment.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const N = Number(process.argv[2] || 3000);
let seed = 20261201;
const rnd = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 4294967296; };
const pick = (a) => a[Math.floor(rnd() * a.length)];
const hex = (n) => Array.from({ length: n }, () => "0123456789abcdef"[Math.floor(rnd() * 16)]).join("");

const HEADER = ["ID", "IPV", "CommandLine", "ConnectionDirection", "EventType", "AuditFlag", "LogFlag", "MonitorFlag", "Hidden", "HostName", "ICMPCode", "ICMPType", "ImageFileName", "LocalAddress", "LocalPort", "MatchCount", "MatchCountSinceLastReport", "NetworkProfile", "PID", "Platform", "PolicyName", "PolicyID", "Protocol", "RemoteAddress", "RemotePort", "RuleAction", "RuleDescription", "RuleFamilyID", "RuleGroupName", "RuleName", "RuleID", "Status", "Timestamp", "TreeID", "DomainNameList"];

const hosts = [];
const plats = [["windows", "LAB-WIN"], ["mac", "LAB-MAC"], ["linux", "LAB-LNX"]];
for (const [pl, pre] of plats) for (let i = 1; i <= 5; i++) hosts.push({ pl, name: `${pre}-${String(i).padStart(2, "0")}`, ip: `10.20.${plats.findIndex((p) => p[0] === pl) + 1}.${10 + i}`, aid: hex(32), mon: i >= 4 /* hosts 4 and 5 of each platform are in a monitor-mode policy, hosts 1-3 are enforced */ });

// Synthetic policies: three enforced, three in monitor mode (windows, linux, mac order).
// ASSUMPTION for the demo data: monitor mode sets MonitorFlag=true; enforced sets it to false. Block rules keep RuleAction 2 in both;
// the built-in "Default block inbound" rule reports RuleAction 1 in monitor mode (as seen in real exports) and 2 when enforced.
const policies = [
  { n: "Lab Workstation Enforced Policy", id: hex(32), monitor: false }, { n: "Lab Server Enforced Policy", id: hex(32), monitor: false }, { n: "Lab Mac Enforced Policy", id: hex(32), monitor: false },
  { n: "Lab Workstation Monitor-Mode Policy", id: hex(32), monitor: true }, { n: "Lab Server Monitor-Mode Policy", id: hex(32), monitor: true }, { n: "Lab Mac Monitor-Mode Policy", id: hex(32), monitor: true },
];
const groups = ["Lab Baseline Rules", "Lab Server Rules", "Lab Discovery Rules"];
const winProcs = ["C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\lsass.exe", "C:\\Program Files\\Example App\\exampleapp.exe", "C:\\Program Files (x86)\\Example Legacy\\legacy.exe", "C:\\Windows\\System32\\dns.exe", "System"];
const macProcs = ["/usr/sbin/mDNSResponder", "/usr/libexec/rapportd", "/System/Library/CoreServices/sharingd", "/usr/sbin/netbiosd"];
const linProcs = ["/usr/sbin/sshd", "/usr/bin/avahi-daemon", "/usr/lib/systemd/systemd-resolved", "/usr/sbin/chronyd"];
const remotes = ["203.0.113.10", "203.0.113.45", "198.51.100.7", "198.51.100.88", "192.0.2.15", "192.0.2.200", "10.30.0.5", "10.30.0.6", "10.40.8.20", "172.16.5.9"];
// [name, description, direction, proto, localPort, remotePort|"eph", action, remoteChoices|special]
const rules = [
  ["Allow mDNS", "Allow multicast DNS on the local segment", 1, 17, 5353, 5353, 1, ["224.0.0.251"], "ff02::fb"],
  ["Allow NetBIOS Name Service", "Allow UDP 137 from the local subnet", 1, 17, 137, 137, 1, ["10.20.1.255"]],
  ["Allow NetBIOS Datagram", "Allow UDP 138 from the local subnet", 1, 17, 138, 138, 1, ["10.20.1.255"]],
  ["Allow SSDP Discovery", "Allow UDP 1900 discovery", 1, 17, 1900, "eph", 1, ["239.255.255.250"]],
  ["Block Inbound SMB", "Block TCP 445 from outside the subnet", 1, 6, 445, "eph", 2, remotes],
  ["Block Inbound RDP", "Block TCP 3389 from untrusted networks", 1, 6, 3389, "eph", 2, remotes],
  ["Allow Inbound SSH Admin", "Allow SSH from the admin network", 1, 6, 22, "eph", 1, ["10.30.0.5", "10.30.0.6"]],
  ["Allow Outbound HTTPS", "Allow TCP 443 to any destination", 0, 6, "eph", 443, 1, remotes],
  ["Allow Outbound DNS", "Allow DNS to the internal resolvers", 0, 17, "eph", 53, 1, ["10.30.0.5", "10.30.0.6"]],
  ["Block Outbound Telnet", "Block TCP 23 to any destination", 0, 6, "eph", 23, 2, remotes],
  ["Allow NTP", "Allow time sync, UDP 123", 0, 17, "eph", 123, 1, ["203.0.113.123", "198.51.100.123"]],
  ["Block Outbound SMTP", "Block direct mail sending", 0, 6, "eph", 25, 2, remotes],
  ["Allow Syslog", "Allow UDP 514 to the log collector", 0, 17, "eph", 514, 1, ["10.40.8.20"]],
  // seen in real exports: a built-in "block" rule that still reports RuleAction 1 (monitor mode does not enforce), ICMPv6 and protocol 0 rows
  ["Default block inbound", "Default rule to block inbound", 1, 17, "eph", "eph", 1, remotes, null, null, false, "Default Rules"],
  ["Allow ICMPv6 Neighbor Discovery", "Allow IPv6 neighbor discovery", 1, 58, "", "", 1, ["fe80::1"], "fe80::1", ["0", "135"], true],
  ["Allow IPv6 Hop-by-Hop", "Allow IPv6 extension header traffic", 1, 0, "", "", 1, ["ff02::1"], "ff02::1", null, true],
];
const weights = [30, 6, 5, 3, 7, 4, 4, 12, 9, 2, 5, 2, 4, 40, 3, 1];
const wsum = weights.reduce((a, b) => a + b, 0);
const pickRule = () => { let r = rnd() * wsum; for (let i = 0; i < rules.length; i++) { r -= weights[i]; if (r <= 0) return i; } return 0; };

const q = (s) => (/[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s);
const t0 = Date.UTC(2026, 9, 5, 0, 0, 0);
const rows = [];
for (let n = 0; n < N; n++) {
  const h = pick(hosts);
  const ts = new Date(t0 + Math.floor(rnd() * 5 * 86400000)).toISOString().replace(/\.\d{3}Z$/, "Z");
  const pol = policies[(h.pl === "linux" ? 1 : h.pl === "mac" ? 2 : 0) + (h.mon ? 3 : 0)];
  const grp = groups[Math.floor(rnd() * 3)];
  const procs = h.pl === "windows" ? winProcs : h.pl === "mac" ? macProcs : linProcs;
  if (rnd() < 0.015) { // rule could not be applied: no addresses, no ports
    const f = rules[pickRule()];
    rows.push([`${h.aid}:${n}:${10000 + n}-${hex(6)}`, "", "", "", "FirewallRuleApplicationFailed", "", "", "", "false", h.name, "", "", "", "", "", "", "", "", "", h.pl, pol.n, pol.id, "", "", "", "", f[1], hex(32), grp, f[0], String(4000 + pickRule()), "1073741824", ts, "", ""]);
    continue;
  }
  const ri = pickRule(), r = rules[ri];
  const [name, desc, dir, proto, lp, rp, act, rem] = r;
  const v6 = r[10] || (r[8] && rnd() < 0.35);
  const icmp = r[9] || ["", ""];
  const remote = v6 ? r[8] : pick(rem);
  const eph = () => String(49152 + Math.floor(rnd() * 16000));
  const image = rnd() < 0.08 || r[3] === 58 ? "" : pick(procs);
  const cmd = image && rnd() < 0.7 ? (image.includes("\\") ? `"${image}" -k NetworkService -p, -s Dnscache` : `${image} --config /etc/example.conf, verbose`) : "";
  const local = v6 ? "fe80::" + hex(4) + ":" + hex(4) : h.ip;
  rows.push([
    `${h.aid}:${n}:${10000 + n}-${hex(6)}`, v6 ? "ipv6" : "ipv4", cmd, String(dir), v6 ? "FirewallRuleIP6Matched" : "FirewallRuleIP4Matched",
    "true", rnd() < 0.4 ? "true" : "false", pol.monitor ? "true" : "false", "false", h.name, icmp[0], icmp[1], image, local, lp === "eph" ? eph() : String(lp), "1", String(1 + Math.floor(rnd() * 40)),
    h.pl === "mac" ? "255" : pick(["0", "1", "2", "4"]), image ? String(100 + Math.floor(rnd() * 30000)) : "", h.pl, pol.n, pol.id, String(proto), remote, rp === "eph" ? eph() : String(rp), String(name === "Default block inbound" ? (pol.monitor ? 1 : 2) : act),
    desc, hex(32), r[11] || grp, name, String(4000 + ri), "", ts, "", "",
  ]);
}
const eol = process.argv[4] === "crlf" ? "\r\n" : "\n"; // real Falcon exports use LF
const out = [HEADER.join(","), ...rows.map((r) => r.map(q).join(","))].join(eol) + eol;
const file = process.argv[3] ? path.resolve(process.argv[3]) : path.join(root, "samples", "falcon-firewall-sample-synthetic.csv");
fs.mkdirSync(path.dirname(file), { recursive: true });
fs.writeFileSync(file, out);
console.log("wrote", path.relative(process.cwd(), file), rows.length, "rows");
