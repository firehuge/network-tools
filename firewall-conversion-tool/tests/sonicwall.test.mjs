// SonicWall SonicOS (E-CLI show current-config) -> IR -> PAN-OS / FortiOS / ASA. Synthetic fixture only.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import * as sw from "../src/parsers/sonicwall.js";
import { validateIR } from "../src/core/ir.js";
import { convert, detectVendor } from "../src/core/registry.js";

const fx = fs.readFileSync(new URL("./fixtures/sonicwall/synthetic-sonicos.txt", import.meta.url), "utf8");
const ir = sw.parse(fx); const c = ir.contexts[0];
const pol = (n) => c.securityPolicies.find((p) => p.name === n);
const nat = (n) => c.natPolicies.find((p) => p.name === n);
const P = convert(fx, "sonicwall", "panos", { mode: "firewall" }).files.firewall;
const F = convert(fx, "sonicwall", "fortigate").files.firewall;

test("detects show current-config; other fixtures keep their vendor", () => {
  assert.equal(detectVendor(fx), "sonicwall");
  for (const [f, v] of [["asa/synthetic-asa.cfg", "asa"], ["ftd/synthetic-ftd.cfg", "ftd"], ["srx/synthetic-srx.set", "srx"]]) assert.equal(detectVendor(fs.readFileSync(new URL(`./fixtures/${f}`, import.meta.url), "utf8")), v);
  assert.deepEqual(validateIR(ir), []); assert.equal(ir.source.hostname, "SYNTH-SW-1"); assert.equal(ir.source.version, "7.0.1");
});
test("interfaces from ip-assignment (zone, static, gateway), VLAN, tunnel interface, management", () => {
  const it = (n) => c.interfaces.find((i) => i.name === n);
  assert.equal(it("X3:V20").vlanId, 20); assert.equal(it("X3:V20").parent, "X3"); assert.equal(it("X2").mtu, 1400); assert.deepEqual(it("X0").allowaccess, ["https", "ping", "ssh"]);
  assert.equal(it("TI-PARTNER").kind, "tunnel"); assert.equal(it("TI-PARTNER").ip, "169.254.10.1/30");
  const z = Object.fromEntries(c.zones.map((x) => [x.name, x.interfaces]));
  assert.deepEqual(z.LAN, ["X0", "X4"]); assert.deepEqual(z.VOICE, ["X3:V20"]); assert.deepEqual(z.VPN, ["TI-PARTNER", "vpn-BRANCH"]);
  const r = (d) => c.routes.find((x) => x.destination === d);
  assert.equal(r("0.0.0.0/0").gateway, "198.51.100.1"); assert.equal(r("10.50.0.0/16").gateway, "10.10.0.254"); assert.equal(r("10.80.0.0/24").interface, "TI-PARTNER"); assert.equal(r("10.70.0.0/24").interface, "vpn-BRANCH");
});
test("objects: one-line and block forms, /mask, wildcard FQDN, MAC / IPv6 unsupported, built-ins", () => {
  const a = (n) => c.addresses.find((x) => x.name === n);
  assert.equal(a("Net_SERVERS").value, "10.40.0.0/24"); assert.equal(a("R_VOICE_POOL").value, "203.0.113.50-203.0.113.51"); assert.equal(a("F_CDN").value, "cdn.example.net");
  assert.equal(a("M_CAMERA").type, "unsupported"); assert.equal(a("V6_ONLY").type, "unsupported"); assert.equal(a("X0 IP").value, "10.10.0.1/32");
  assert.deepEqual(c.addressGroups.find((g) => g.name === "G_MGMT").members, ["H_ADMIN", "G_LOCAL_VPN"]);
  const s = (n) => c.services.find((x) => x.name === n);
  assert.deepEqual(s("RTP").udp, [{ dst: "10000-20000", src: null }]); assert.equal(s("GRE-svc").ipProtocol, 47); assert.equal(s("PROTO-253").ipProtocol, 253); assert.equal(s("PING-ECHO").icmpType, 8);
  assert.deepEqual(s("DNS (Name Service)").udp, [{ dst: "53", src: null }]); assert.equal(s("OSPF-hello").ipProtocol, 89);
});
test("schedules: recurring, split windows, once, inline days/time", () => {
  const s = (n) => c.schedules.find((x) => x.name === n);
  assert.deepEqual(s("Work Hours Custom").days, ["monday", "tuesday", "wednesday", "thursday", "friday"]);
  assert.deepEqual(s("Split Shift").members, ["Split Shift-1", "Split Shift-2"]); assert.equal(s("Maintenance").start, "22:00 2027/01/10");
  assert.deepEqual([s("lunch-browsing-sched").start, s("lunch-browsing-sched").days.length], ["12:00", 5]);
});
test("access rules: order, actions, DNAT re-zone, disabled for review, inline objects", () => {
  assert.deepEqual(c.securityPolicies.slice(0, 3).map((p) => p.name), ["web-in", "mail-in", "wan-lan-default"]);
  assert.deepEqual(pol("web-in").toInterfaces, ["WAN"]); assert.match(pol("web-in").comment, /pre-NAT destination/);
  assert.equal(pol("wan-lan-default").sourceAction, "drop"); assert.equal(pol("syslog-deny").action, "deny");
  for (const n of ["admins-ssh", "camera", "v6-web", "old-rule"]) assert.equal(pol(n).enabled, false, n);
  assert.deepEqual(pol("gre-printers").sources, ["R-10.10.0.200-10.10.0.220"]); assert.deepEqual(pol("voice-ping-dns").destinations, ["H-10.10.0.53"]);
  assert.match(pol("lan-out").comment, /botnet-filter, geo-ip-filter/); assert.match(pol("to-firewall-dns").comment, /firewall itself/);
});
test("NAT: DNAT with port, reflexive mirror, no-NAT, pool, interface PAT", () => {
  assert.deepEqual(nat("dnat-web").dnat, { address: "Web Server", port: 443 }); assert.deepEqual(nat("dnat-web").from, ["WAN"]);
  assert.deepEqual(nat("dnat-mail-reflexive").snat, { type: "static", address: "H_MAIL_PUB", bidirectional: false }); assert.deepEqual(nat("dnat-mail-reflexive").sources, ["H_MAIL"]);
  assert.equal(nat("no-nat-branch").snat, null); assert.equal(nat("voice-pool").snat.type, "pool"); assert.deepEqual(nat("default-outbound").snat, { type: "interface", interface: "X1", ip: null });
  assert.equal(nat("loopback-web").enabled, false);
});
test("VPN: site-to-site -> tunnel + selectors; tunnel-interface on its TI; group VPN unsupported; secret never read", () => {
  const g = (n) => c.vpn.find((v) => v.name === n);
  assert.deepEqual([g("BRANCH").ikeVersion, g("BRANCH").proposals[0], g("BRANCH").dhGroups[0]], ["2", "aes256-sha256", "14"]);
  assert.deepEqual(c.vpn.filter((v) => v.phase1 === "BRANCH").map((t) => [t.local, t.remote, t.proposals[0]]), [["10.10.0.0/24", "10.70.0.0/24", "aes256gcm"], ["10.40.0.0/24", "10.70.0.0/24", "aes256gcm"]]);
  assert.equal(g("PARTNER").tunnelInterface, "TI-PARTNER"); assert.equal(g("PARTNER").ikeVersion, "1"); assert.equal(g("WAN GroupVPN").kind, "unsupported");
  assert.doesNotMatch(JSON.stringify(ir) + P + F, /SYNTHETIC-PLACEHOLDER/);
});
test("targets: PAN-OS rule on the pre-NAT zone, FortiOS VIP", () => {
  assert.match(P, /security rules web-in to \[ WAN \]/); assert.match(P, /nat rules dnat-web destination-translation translated-port 443/);
  assert.match(F, /edit "dnat-web-vip"/);
});
