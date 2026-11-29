// Check Point (Management API JSON bundle + Gaia clish) -> IR -> PAN-OS / FortiOS. Synthetic fixture only.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import * as cp from "../src/parsers/checkpoint.js";
import { validateIR } from "../src/core/ir.js";
import { convert, detectVendor } from "../src/core/registry.js";

const fx = fs.readFileSync(new URL("./fixtures/checkpoint/synthetic-cp.json", import.meta.url), "utf8");
const B = JSON.parse(fx);
const ir = cp.parse(fx); const c = ir.contexts[0];
const pol = (n) => c.securityPolicies.find((p) => p.name === n);
const nat = (n) => c.natPolicies.find((p) => p.name === n);
const P = convert(fx, "checkpoint", "panos", { mode: "firewall" }).files.firewall;
const F = convert(fx, "checkpoint", "fortigate").files.firewall;

test("detects the bundle, a bare show-access-rulebase reply and Gaia clish", () => {
  assert.equal(detectVendor(fx), "checkpoint");
  const L = B["access-layers"][0];
  assert.equal(detectVendor(JSON.stringify({ name: "Network", rulebase: L.rulebase, "objects-dictionary": L["objects-dictionary"] })), "checkpoint");
  assert.equal(detectVendor(B.gaia), "checkpoint");
  assert.equal(detectVendor('{"some": "json"}'), null);
  assert.deepEqual(validateIR(ir), []); assert.equal(ir.source.hostname, "SYNTH-CP-GW1"); assert.equal(ir.source.version, "R81.20");
});
test("Gaia interfaces, VLANs, bonds, routes and BGP; Mgmt is not a data interface", () => {
  const it = (n) => c.interfaces.find((i) => i.name === n);
  assert.equal(it("eth2.20").vlanId, 20); assert.equal(it("eth2.20").parent, "eth2");
  assert.deepEqual(it("bond1").members, ["eth4", "eth5"]); assert.equal(it("eth3").mtu, 1400); assert.equal(it("eth6").status, "down");
  assert.equal(it("Mgmt"), undefined); assert.ok(c.management.some((m) => m.key === "mgmt-interface"));
  const r = (d) => c.routes.filter((x) => x.destination === d);
  assert.equal(r("0.0.0.0/0")[0].interface, "eth0"); assert.equal(r("10.60.0.0/16")[0].blackhole, true); assert.equal(r("192.0.2.128/25")[0].interface, "eth1"); assert.equal(r("10.90.0.0/16")[0].priority, 2);
  const bgp = c.dynamicRouting.find((d) => d.kind === "bgp");
  assert.equal(bgp.as, "65010"); assert.deepEqual(bgp.neighbors.map((n) => [n.ip, n.remoteAs]), [["198.51.100.20", "65020"]]); assert.deepEqual(bgp.networks, ["10.10.0.0/16"]);
});
test("zones come from the gateway topology (auto-calculated and specific security zones)", () => {
  const z = Object.fromEntries(c.zones.map((x) => [x.name, x.interfaces]));
  assert.deepEqual(z.ExternalZone, ["eth0"]); assert.deepEqual(z.InternalZone, ["eth1", "bond1"]); assert.deepEqual(z.DMZZone, ["eth3"]); assert.deepEqual(z.VoiceZone, ["eth2.20"]);
  assert.deepEqual(z.vpn, ["vpn-BRANCH-GW", "vpn-PARTNER-GW"]);
});
test("objects: ranges, FQDN, wildcard, exclusion group, services with Check Point port expressions", () => {
  const a = (n) => c.addresses.find((x) => x.name === n);
  assert.equal(a("R_PRINTERS").value, "10.10.0.200-10.10.0.220"); assert.equal(a(".updates.example.com").value, "updates.example.com");
  assert.equal(a("W_EVEN").value, "10.30.0.0/0.0.254.255"); assert.equal(a("Net_SERVERS").value, "10.40.0.0/24");
  assert.deepEqual(c.addressGroups.find((g) => g.name === "G_LAN_NO_PRINTERS").exclude, ["R_PRINTERS"]);
  const s = (n) => c.services.find((x) => x.name === n);
  assert.equal(s("tcp-high").tcp[0].dst, "1024-65535"); assert.equal(s("tcp-range").tcp[0].src, "1024-65535"); assert.equal(s("gre").ipProtocol, 47); assert.equal(s("echo-request").icmpType, 8);
  assert.equal(s("ALL_DCE_RPC").protocol, "unsupported");
  assert.ok(ir.findings.some((f) => f.ref === ".cdn.example.net"));
});
test("time objects: weekly, split windows and one-time", () => {
  const s = (n) => c.schedules.find((x) => x.name === n);
  assert.deepEqual(s("T_BUSINESS").days, ["monday", "tuesday", "wednesday", "thursday", "friday"]); assert.equal(s("T_BUSINESS").start, "08:00");
  assert.deepEqual(s("T_SPLIT").members, ["T_SPLIT-1", "T_SPLIT-2"]);
  assert.deepEqual([s("T_MAINT").type, s("T_MAINT").start, s("T_MAINT").end], ["onetime", "22:00 2027/01/10", "04:00 2027/01/11"]);
});
test("policies: sections, zones by route lookup, reject, negate, review items, install-on", () => {
  const names = c.securityPolicies.map((p) => p.name);
  assert.ok(!names.includes("other-gateway-only")); assert.equal(names[names.length - 1], "Cleanup rule");
  assert.deepEqual([pol("lan-out").fromInterfaces, pol("lan-out").toInterfaces], [["InternalZone", "VoiceZone"], ["ExternalZone"]]);
  assert.equal(pol("syslog-reject").sourceAction, "reset-both");
  assert.equal(pol("not-printers").sourceNegate, true); assert.deepEqual(pol("not-printers").fromInterfaces, []);
  for (const n of ["social", "admins-only", "remote-users", "v6-only", "old-rule"]) assert.equal(pol(n).enabled, false, n);
  assert.match(pol("social").comment, /FCT-REVIEW: application/);
  assert.equal(pol("dns").log, "disable"); assert.equal(pol("voice-business").schedule, "T_BUSINESS");
  assert.deepEqual(pol("branch-in").fromInterfaces, ["vpn"]); assert.deepEqual(pol("admin-access").destinations, ["SYNTH-CP-GW1"]);
  assert.match(pol("admin-access").comment, /gateway itself/);
});
test("destinations behind static NAT become the pre-NAT address (client-side destination NAT)", () => {
  assert.deepEqual(pol("web-in").destinations, ["H_WEB-nat"]); assert.deepEqual(pol("web-in").fromInterfaces, ["ExternalZone"]); assert.deepEqual(pol("web-in").toInterfaces, ["DMZZone"]);
  assert.deepEqual(pol("mail-in").destinations, ["H_MAIL", "H_MAIL-nat"]);
  assert.deepEqual(pol("maint").destinations, ["Net_SERVERS"]);
});
test("inline layer is flattened with its own cleanup", () => {
  const g = c.securityPolicies.filter((p) => p.name.startsWith("guest-"));
  assert.deepEqual(g.map((p) => p.name), ["guest-guest-web", "guest-guest-dns", "guest-guest-cleanup"]);
  assert.deepEqual(g[0].fromInterfaces, ["VoiceZone"]); assert.deepEqual(g[0].toInterfaces, ["ExternalZone"]); assert.equal(g[2].action, "deny");
  const layers = JSON.parse(fx); layers["access-layers"][1].rulebase.pop();
  const c2 = cp.parse(JSON.stringify(layers)).contexts[0];
  assert.equal(c2.securityPolicies.find((p) => p.name === "guest-cleanup").action, "deny");
});
test("NAT order: manual above, automatic static, automatic hide; manual dnat with port", () => {
  assert.deepEqual(c.natPolicies.map((n) => n.name), ["no-nat-partner", "ssh-forward", "servers-hide", "auto-static-H_WEB", "auto-static-H_MAIL", "auto-hide-Net_LAN", "auto-hide-Net_VOICE"]);
  assert.deepEqual([nat("no-nat-partner").snat, nat("no-nat-partner").dnat, nat("no-nat-partner").to], [null, null, ["vpn"]]);
  assert.deepEqual(nat("ssh-forward").dnat, { address: "H_ADMIN", port: 22 }); assert.deepEqual(nat("ssh-forward").to, ["ExternalZone"]);
  assert.deepEqual(nat("auto-static-H_WEB").snat, { type: "static", address: "H_WEB-nat", bidirectional: true });
  assert.deepEqual(nat("auto-hide-Net_LAN").snat, { type: "interface", interface: "eth0", ip: null });
  assert.equal(nat("auto-hide-Net_VOICE").snat.addresses[0], "Net_VOICE-hide");
});
test("VPN communities become route-based tunnels per peer with per-subnet selectors", () => {
  const gw = c.vpn.filter((v) => v.kind === "ike-gateway");
  assert.deepEqual(gw.map((v) => [v.name, v.remoteGw, v.ikeVersion, v.proposals[0], v.dhGroups[0]]), [["STAR-BRANCH-BRANCH-GW", "198.51.100.30", "2", "aes256-sha256", "14"], ["MESH-PARTNER-PARTNER-GW", "198.51.100.60", "1", "aes128-sha1", "2"]]);
  const p2 = c.vpn.filter((v) => v.kind === "ipsec-tunnel" && v.phase1 === "MESH-PARTNER-PARTNER-GW");
  assert.deepEqual(p2.map((v) => `${v.local}>${v.remote}`), ["10.10.0.0/24>10.80.0.0/24", "10.10.0.0/24>10.81.0.0/24", "10.40.0.0/24>10.80.0.0/24", "10.40.0.0/24>10.81.0.0/24"]);
  assert.equal(c.vpn.find((v) => v.name === "STAR-BRANCH-BRANCH-GW-1").proposals[0], "aes256gcm");
  assert.ok(c.vpn.some((v) => v.kind === "unsupported" && v.name === "RemoteAccess"));
});
test("renders to PAN-OS and FortiOS without placeholders leaking secrets", () => {
  assert.match(P, /set rulebase security rules web-in destination \[ H_WEB-nat \]/);
  assert.match(P, /set rulebase security rules social disabled yes/);
  assert.match(F, /set wildcard 10\.30\.0\.0 255\.255\.1\.0/);
  assert.doesNotMatch(P + F, /undefined/);
  // FortiOS: VIPs and plain addresses cannot share dstaddr (61E lab) -> split
  assert.match(F, /set name "mail-in"\n(?:.*\n)*?\s+set dstaddr "H_MAIL"\n/); assert.match(F, /set name "mail-in-vip"/);
  // strong-crypto note for the IKEv1 aes128-sha1 community
  const rep = convert(fx, "checkpoint", "fortigate").report.bySection.vpn.items.find((i) => i.ref === "MESH-PARTNER-PARTNER-GW");
  assert.match(rep.note, /strong-crypto/);
});
