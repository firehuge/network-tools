// Barracuda CloudGen Firewall (FCT bundle) -> IR -> PAN-OS / FortiOS / ASA. Synthetic fixture only.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import * as bc from "../src/parsers/barracuda.js";
import { validateIR } from "../src/core/ir.js";
import { convert, detectVendor } from "../src/core/registry.js";

const fx = fs.readFileSync(new URL("./fixtures/barracuda/synthetic-cgf.json", import.meta.url), "utf8");
const ir = bc.parse(fx); const c = ir.contexts[0];
const pol = (n) => c.securityPolicies.find((p) => p.name === n);
const nat = (n) => c.natPolicies.find((p) => p.name === n);
const P = convert(fx, "barracuda", "panos", { mode: "firewall" }).files.firewall;
const F = convert(fx, "barracuda", "fortigate").files.firewall;

test("detects the bundle; the Check Point JSON bundle keeps its vendor", () => {
  assert.equal(detectVendor(fx), "barracuda");
  assert.equal(detectVendor(fs.readFileSync(new URL("./fixtures/checkpoint/synthetic-cp.json", import.meta.url), "utf8")), "checkpoint");
  assert.deepEqual(validateIR(ir), []); assert.equal(ir.source.hostname, "SYNTH-CGF-1");
});
test("interfaces from ip -j addr (VLAN, secondary, tunnel), zone per interface, static routes only", () => {
  const it = (n) => c.interfaces.find((i) => i.name === n);
  assert.deepEqual([it("port4.20").vlanId, it("port4.20").parent], [20, "port4"]); assert.deepEqual(it("port1").secondary, [{ ip: "10.10.0.2/32", allowaccess: [] }]);
  assert.equal(it("port3").mtu, 1400); assert.equal(it("tvpn0").kind, "tunnel"); assert.equal(it("lo"), undefined);
  assert.deepEqual(c.zones.find((z) => z.name === "VPN").interfaces, ["vpn-BRANCH"]);
  assert.deepEqual(c.routes.map((r) => r.destination), ["0.0.0.0/0", "10.50.0.0/16", "192.0.2.0/24", "10.70.0.0/24", "10.80.0.0/24"]);
  assert.equal(c.routes[2].blackhole, true); assert.ok(ir.findings.some((f) => /ospf route/.test(f.message)));
});
test("objects: lists, references with exclusion, hostname, geo, services with client ports", () => {
  assert.deepEqual(c.addressGroups.find((g) => g.name === "Mail Servers").members, ["Mail Servers-1", "Mail Servers-2"]);
  const ex = c.addressGroups.find((g) => g.name === "LAN no Admin"); assert.deepEqual([ex.members, ex.exclude], [["LAN"], ["Admin PC"]]);
  assert.equal(c.addresses.find((a) => a.name === "Updates").value, "updates.example.com"); assert.equal(c.addresses.find((a) => a.name === "Blocked Geo").value, "KP");
  const s = (n) => c.services.find((x) => x.name === n);
  assert.deepEqual(s("App Ports").tcp, [{ dst: "9000-9010", src: null }, { dst: "9100", src: null }]); assert.deepEqual(s("NTP from 123").udp, [{ dst: "123", src: "123" }]);
  assert.equal(s("Proto 253").ipProtocol, 253); assert.deepEqual(s("HTTP+S").tcp.map((p) => p.dst), ["80", "443"]);
  assert.deepEqual(c.serviceGroups.find((g) => g.name === "Web Group").members, ["HTTP+S", "TCP-8443"]);
});
test("rules: order, Internet via WAN, cascade inlined, bidirectional mirror, review", () => {
  assert.deepEqual(c.securityPolicies.slice(0, 3).map((p) => p.name), ["web-in", "mail-in", "web-8443"]);
  assert.deepEqual([pol("lan-out").fromInterfaces, pol("lan-out").toInterfaces, pol("lan-out").destinations], [["port1"], ["port2"], ["any"]]);
  assert.deepEqual([pol("dmz-web").sources, pol("dmz-web").toInterfaces], [["LAN"], ["port3"]]); assert.equal(pol("dmz-back"), undefined);
  assert.deepEqual([pol("branch-vpn-rev").sources, pol("branch-vpn-rev").fromInterfaces], [["Branch"], ["VPN"]]);
  assert.equal(pol("deny-lan-dmz").sourceAction, "reset-both"); assert.equal(pol("geo-block").action, "deny");
  for (const n of ["admin-ssh", "camera", "v6-web", "map-legacy", "old-rule"]) assert.equal(pol(n).enabled, false, n);
});
test("NAT from rule actions: Dst NAT (port, first target), Dynamic NAT, connection pools, No SNAT", () => {
  assert.deepEqual(nat("web-8443-nat").dnat, { address: "H-10.30.0.10", port: 443 }); assert.deepEqual(nat("mail-in-nat").dnat.address, "H-10.30.0.25");
  assert.deepEqual(nat("lan-out-nat").snat, { type: "interface", interface: "port2", ip: null }); assert.deepEqual(nat("voice-out-nat").snat.addresses, ["SNAT-Pool-ip"]);
  assert.deepEqual(nat("web-out-nat").snat.addresses, ["Web Public"]); assert.equal(nat("branch-vpn-nat"), undefined);
});
test("VPN: FCT-shaped list; policy- and route-based; secrets never read", () => {
  assert.deepEqual(c.vpn.filter((v) => v.phase1 === "BRANCH").map((t) => [t.local, t.remote, t.proposals[0], t.dhGroups[0]]), [["10.10.0.0/24", "10.70.0.0/24", "aes256gcm", "14"], ["10.40.0.0/24", "10.70.0.0/24", "aes256gcm", "14"]]);
  assert.equal(c.vpn.find((v) => v.name === "PARTNER").tunnelInterface, "tvpn0"); assert.equal(c.vpn.find((v) => v.name === "Client-to-Site").kind, "unsupported");
  assert.doesNotMatch(JSON.stringify(ir) + P + F, /SYNTHETIC-PLACEHOLDER/);
});
test("targets: PAN-OS DNAT port, FortiOS VIP", () => {
  assert.match(P, /nat rules web-8443-nat destination-translation translated-port 443/); assert.match(F, /edit "web-in-nat-vip"|extip 198\.51\.100\.10/);
});
