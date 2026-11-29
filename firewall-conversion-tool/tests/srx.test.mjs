// Juniper SRX (Junos) -> IR -> PAN-OS / FortiOS. Synthetic fixture only.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import * as srx from "../src/parsers/srx.js";
import { validateIR } from "../src/core/ir.js";
import { convert, detectVendor } from "../src/core/registry.js";

const fx = fs.readFileSync(new URL("./fixtures/srx/synthetic-srx.set", import.meta.url), "utf8");
const ir = srx.parse(fx); const c = ir.contexts[0];
const pol = (n) => c.securityPolicies.find((p) => p.name === n);
const nat = (n) => c.natPolicies.find((p) => p.name === n);
const P = convert(fx, "srx", "panos", { mode: "firewall" }).files.firewall;
const F = convert(fx, "srx", "fortigate").files.firewall;

test("detects set and curly Junos config", () => {
  assert.equal(detectVendor(fx), "srx");
  assert.equal(detectVendor("security {\n  zones {\n    security-zone trust {\n      interfaces { ge-0/0/1.0; }\n    }\n  }\n}\n"), "srx");
  assert.deepEqual(validateIR(ir), []); assert.equal(ir.source.hostname, "SYNTH-SRX-01"); assert.equal(ir.source.version, "22.4R3.25");
});
test("curly config converts to the same set lines (lists, quotes, inactive)", () => {
  const lines = srx.curlyToSet(`security { policies { from-zone trust to-zone untrust { inactive: policy p1 { match { source-address [ a b ]; application junos-http; } then { permit; } } } } }
applications { application A { description "my app"; protocol tcp; } }`);
  assert.deepEqual(lines, [
    "deactivate security policies from-zone trust to-zone untrust policy p1",
    "set security policies from-zone trust to-zone untrust policy p1 match source-address a",
    "set security policies from-zone trust to-zone untrust policy p1 match source-address b",
    "set security policies from-zone trust to-zone untrust policy p1 match application junos-http",
    "set security policies from-zone trust to-zone untrust policy p1 then permit",
    "set applications application A description \"my app\"",
    "set applications application A protocol tcp",
  ]);
});
test("interfaces: unit 0 is the port, vlan units are subinterfaces, ae members, lo0/st0 units", () => {
  const i = (n) => c.interfaces.find((x) => x.name === n);
  assert.equal(i("ge-0/0/0").ip, "203.0.113.2/29");
  assert.deepEqual([i("ge-0/0/1.20").kind, i("ge-0/0/1.20").parent, i("ge-0/0/1.20").vlanId], ["vlan", "ge-0/0/1", 20]);
  assert.deepEqual(i("ae0").members, ["ge-0/0/3", "ge-0/0/4"]);
  assert.equal(i("ge-0/0/5").mode, "dhcp"); assert.equal(i("st0.0").kind, "tunnel"); assert.equal(i("lo0.0").kind, "loopback");
  assert.deepEqual(c.zones.find((z) => z.name === "untrust").interfaces, ["ge-0/0/0", "ge-0/0/5"]);
  assert.deepEqual(i("ge-0/0/1.10").allowaccess, ["ping", "ssh", "https"]);
});
test("address books: zone and global names that clash are renamed, policies resolve per zone", () => {
  assert.equal(c.addresses.find((a) => a.name === "WEB").value, "172.30.5.99/32");
  assert.equal(c.addresses.find((a) => a.name === "WEB_dmz").value, "172.30.5.10/32");
  assert.deepEqual(pol("admin").destinations, ["WEB_dmz"]);
});
test("policies match post-NAT addresses: rewritten to the pre-NAT address and port", () => {
  assert.deepEqual([pol("web-in").destinations, pol("web-in").services], [["WEB-PUB"], ["TCP-8443"]]);
  assert.deepEqual(pol("mail-in").destinations, ["MAIL-PUB"]);
  assert.deepEqual(nat("RS-IN-web").dnat, { address: "WEB_dmz", port: 443 });
});
test("NAT: static first, then destination, then source; off = exemption; pool without PAT", () => {
  assert.deepEqual(c.natPolicies.map((n) => n.name), ["RS-STATIC-mail", "RS-IN-web", "RS-OUT-no-nat-branch", "RS-OUT-voice-pool", "RS-OUT-rest"]);
  assert.equal(nat("RS-OUT-no-nat-branch").snat, null);
  assert.deepEqual(nat("RS-OUT-voice-pool").snat, { type: "pool", addresses: ["POOL-VOICE"], pat: false, fallback: true });
  assert.deepEqual(nat("RS-STATIC-mail").snat, { type: "static", address: "MAIL-PUB", bidirectional: true });
});
test("policies: AppID and inactive disabled, reject, global policy, schedules split", () => {
  assert.equal(pol("social").enabled, false); assert.equal(pol("old-rule").enabled, false);
  assert.equal(pol("syslog-out").sourceAction, "reset-both");
  assert.deepEqual([pol("deny-log").fromInterfaces, pol("deny-log").toInterfaces], [[], []]);
  assert.deepEqual(c.schedules.find((s) => s.name === "BUSINESS").members, ["BUSINESS-1", "BUSINESS-2"]);
  assert.equal(c.schedules.find((s) => s.name === "MAINT-2027").start, "01:00 2027/01/10");
});
test("routing and VPN: st0 next-hop routes, qualified next-hop, BGP export, traffic selectors", () => {
  assert.ok(c.routes.some((r) => r.destination === "10.230.0.0/16" && r.interface === "st0.0"));
  assert.ok(c.routes.some((r) => r.destination === "198.18.0.0/15" && r.distance === 200));
  assert.deepEqual(c.dynamicRouting[0].networks, ["10.30.1.0/24"]);
  assert.deepEqual(c.vpn.filter((v) => v.kind === "ipsec-tunnel" && v.phase1 === "VPN-PARTNER").map((v) => [v.local, v.remote]), [["10.30.1.0/24", "10.240.0.0/16"], ["10.30.20.0/24", "10.240.0.0/16"]]);
  const g = c.vpn.find((v) => v.name === "VPN-BRANCH"); assert.deepEqual([g.ikeVersion, g.proposals, g.dhGroups, g.tunnelInterface], ["2", ["aes256-sha256"], ["14"], "st0.0"]);
  assert.match(P, /tunnel ipsec VPN-BRANCH tunnel-interface tunnel\.1/);
  assert.match(F, /set psksecret "<<SET-PSK:VPN-BRANCH>>"/); assert.doesNotMatch(P + F, /SYNTHETIC-NOT-A-KEY/);
});
test("syslog facility-override is carried; PAN-OS facility is always a valid keyword (Panorama lab)", () => {
  assert.match(P, /facility LOG_LOCAL7/);
  const noFac = fx.replace(/^set system syslog host 192\.0\.2\.10 facility-override local7\n/m, "");
  const P2 = convert(noFac, "srx", "panos", { mode: "firewall" }).files.firewall;
  assert.match(P2, /facility LOG_USER/); assert.doesNotMatch(P2, /LOG_NULL/);
});
test("Junos wildcard-address mask is inverted for the IR / PAN-OS ip-wildcard (Panorama lab)", () => {
  assert.equal(c.addresses.find((a) => a.name === "W-EVEN").value, "10.30.0.0/0.0.254.255");
  assert.match(P, /address W-EVEN ip-wildcard 10\.30\.0\.0\/0\.0\.254\.255/);
  assert.match(F, /set wildcard 10\.30\.0\.0 255\.255\.1\.0/);
});
