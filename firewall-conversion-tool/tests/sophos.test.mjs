// Sophos Firewall (SFOS Entities.xml) -> IR -> PAN-OS / FortiOS / ASA. Synthetic fixture only.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import * as so from "../src/parsers/sophos.js";
import { validateIR } from "../src/core/ir.js";
import { convert, detectVendor } from "../src/core/registry.js";

const fx = fs.readFileSync(new URL("./fixtures/sophos/synthetic-sfos.xml", import.meta.url), "utf8");
const ir = so.parse(fx); const c = ir.contexts[0];
const pol = (n) => c.securityPolicies.find((p) => p.name === n);
const nat = (n) => c.natPolicies.find((p) => p.name === n);
const P = convert(fx, "sophos", "panos", { mode: "firewall" }).files.firewall;
const F = convert(fx, "sophos", "fortigate").files.firewall;

test("detects Entities.xml and not PAN-OS XML", () => {
  assert.equal(detectVendor(fx), "sophos");
  assert.equal(detectVendor(fs.readFileSync(new URL("./fixtures/panos/synthetic-fw.xml", import.meta.url), "utf8")), "panos");
  assert.deepEqual(validateIR(ir), []); assert.equal(ir.source.hostname, "SYNTH-SFOS-1"); assert.equal(ir.source.version, "2000.2");
});
test("interfaces, VLAN, LAG, xfrm, zones with appliance access, routes", () => {
  const it = (n) => c.interfaces.find((i) => i.name === n);
  assert.equal(it("Port4.20").vlanId, 20); assert.equal(it("Port4.20").parent, "Port4"); assert.deepEqual(it("Servers").members, ["Port5", "Port6"]);
  assert.equal(it("Port3").mtu, 1400); assert.equal(it("Port7").status, "down"); assert.equal(it("xfrm1").kind, "tunnel"); assert.equal(it("xfrm1").ip, "169.254.10.1/30");
  assert.deepEqual(it("Port1").allowaccess, ["https", "ssh", "ping"]);
  const z = Object.fromEntries(c.zones.map((x) => [x.name, x.interfaces]));
  assert.deepEqual(z.LAN, ["Port1", "Servers"]); assert.deepEqual(z.VOICE, ["Port4.20"]); assert.deepEqual(z.VPN.sort(), ["vpn-BRANCH", "xfrm1"]);
  const r = (d) => c.routes.find((x) => x.destination === d);
  assert.equal(r("0.0.0.0/0").gateway, "198.51.100.1"); assert.equal(r("10.50.0.0/16").interface, "Port1"); assert.equal(r("10.80.0.0/24").interface, "xfrm1"); assert.equal(r("10.70.0.0/24").interface, "vpn-BRANCH");
});
test("hosts: IP list -> group, system host, wildcard FQDN, MAC / IPv6 unsupported, country -> geo", () => {
  const a = (n) => c.addresses.find((x) => x.name === n);
  assert.deepEqual(c.addressGroups.find((g) => g.name === "L_JUMP").members, ["L_JUMP-1", "L_JUMP-2", "L_JUMP-3"]); assert.equal(a("L_JUMP-3").value, "10.40.0.0/28");
  assert.deepEqual(c.addressGroups.find((g) => g.name === "G_INTERNAL").members, ["Net_LAN", "Net_VOICE", "Net_SERVERS"]);
  assert.equal(a("#Port1").value, "10.10.0.1/32"); assert.equal(a("F_CDN").value, "cdn.example.net"); assert.equal(a("M_CAMERA").type, "unsupported"); assert.equal(a("V6_ONLY").type, "unsupported");
  assert.deepEqual(pol("block-countries").sources, ["geo-AQ"]); assert.equal(a("geo-AQ").type, "geo");
});
test("services: ports with source ranges, IP protocol, ICMP, defaults", () => {
  const s = (n) => c.services.find((x) => x.name === n);
  assert.deepEqual(s("SIP").tcp, [{ dst: "5060", src: null }]); assert.deepEqual(s("SIP").udp, [{ dst: "5060", src: null }]);
  assert.deepEqual(s("RTP").udp, [{ dst: "10000-20000", src: "1024-65535" }]);
  assert.equal(s("GRE").ipProtocol, 47); assert.equal(s("PROTO-253").ipProtocol, 253); assert.equal(s("PING-ECHO").icmpType, 8); assert.equal(s("ICMPv6-ECHO").protocol, "unsupported");
  assert.deepEqual(s("DNS").udp, [{ dst: "53", src: null }]); assert.equal(s("HTTPS").description, "Sophos default service");
});
test("schedules: recurring, split windows, one-time", () => {
  const s = (n) => c.schedules.find((x) => x.name === n);
  assert.deepEqual([s("Work hours").start, s("Work hours").end, s("Work hours").days.length], ["08:00", "18:00", 5]);
  assert.deepEqual(s("Split shift").members, ["Split shift-1", "Split shift-2"]); assert.equal(s("Split shift-2").days.length, 7);
  assert.equal(s("Maintenance").start, "22:00 2027/01/10"); assert.equal(pol("lan-out").schedule, "always");
});
test("rule order follows Position replay; implicit drop is explicit", () => {
  assert.deepEqual(c.securityPolicies.map((p) => p.name).slice(0, 4), ["block-countries", "web-in", "mail-in", "admins-ssh"]);
  const n = c.securityPolicies.map((p) => p.name);
  assert.ok(n.indexOf("dns") === n.indexOf("lan-out") - 3); assert.equal(n.at(-1), "implicit-drop"); assert.equal(pol("implicit-drop").action, "deny");
});
test("rules: DNAT zone re-mapped, users / WAF / IPv6 / MAC disabled, reject, profiles noted", () => {
  assert.deepEqual(pol("web-in").toInterfaces, ["WAN"]); assert.deepEqual(pol("web-in").destinations, ["H_WEB_PUB"]); assert.match(pol("web-in").comment, /zone of the pre-NAT destination/);
  for (const n of ["admins-ssh", "waf-portal", "v6-web", "camera", "old-rule"]) assert.equal(pol(n).enabled, false, n);
  assert.equal(pol("syslog-reject").sourceAction, "reset-both"); assert.match(pol("lan-out").comment, /web filter Default Workplace Policy/);
  assert.match(pol("to-firewall-dns").comment, /firewall itself/);
});
test("NAT: DNAT with port, SNAT host, no-NAT, pool, linked MASQ, default SNAT", () => {
  assert.deepEqual(nat("dnat-web").dnat, { address: "H_WEB", port: 443 }); assert.deepEqual(nat("dnat-web").from, ["WAN"]); assert.equal(nat("dnat-web").service, "TCP-8443");
  assert.deepEqual(nat("snat-mail").snat, { type: "static", address: "H_MAIL_PUB", bidirectional: false });
  assert.equal(nat("no-nat-branch").snat, null); assert.deepEqual(nat("no-nat-branch").to, ["VPN"]);
  assert.equal(nat("voice-pool").snat.type, "pool");
  assert.deepEqual(nat("lan-out-nat").sources, ["G_INTERNAL"]); assert.deepEqual(nat("lan-out-nat").snat, { type: "interface", interface: "Port2", ip: null }); assert.match(nat("lan-out-nat").description, /linked to firewall rule lan-out/);
  assert.equal(nat("loopback-web").enabled, false); assert.equal(c.natPolicies.at(-1).name, "Default SNAT IPv4");
});
test("IPsec: policy-based -> tunnel with selectors; route-based on xfrm; remote access unsupported; PSK never read", () => {
  const g = (n) => c.vpn.find((v) => v.name === n);
  assert.equal(g("BRANCH").ikeVersion, "2"); assert.deepEqual(g("BRANCH").proposals, ["aes256-sha256"]); assert.deepEqual(g("BRANCH").dhGroups, ["14"]); assert.equal(g("BRANCH").tunnelInterface, "vpn-BRANCH");
  const t = c.vpn.filter((v) => v.phase1 === "BRANCH"); assert.deepEqual(t.map((x) => [x.local, x.remote]), [["10.10.0.0/24", "10.70.0.0/24"], ["10.40.0.0/24", "10.70.0.0/24"]]); assert.deepEqual(t[0].proposals, ["aes256gcm"]);
  assert.equal(g("PARTNER").tunnelInterface, "xfrm1"); assert.equal(g("PARTNER").passive, true); assert.deepEqual(c.vpn.find((v) => v.phase1 === "PARTNER").dhGroups, ["2"]);
  assert.equal(g("ROADWARRIOR").kind, "unsupported");
  assert.doesNotMatch(JSON.stringify(ir), /SYNTHETIC-PLACEHOLDER/);
  assert.doesNotMatch(P + F, /SYNTHETIC-PLACEHOLDER/);
});
test("targets: PAN-OS pre-NAT destination and DNAT, FortiOS VIP", () => {
  assert.match(P, /set rulebase security rules web-in to \[ WAN \]/); assert.match(P, /set rulebase security rules web-in destination \[ H_WEB_PUB \]/);
  assert.match(P, /set rulebase nat rules dnat-web destination-translation translated-address H_WEB/);
  assert.match(F, /edit "dnat-web-vip"/);
});
