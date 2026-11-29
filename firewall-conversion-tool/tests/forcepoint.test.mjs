// Forcepoint NGFW (SMC exported_data.xml) -> IR -> PAN-OS / FortiOS / ASA. Synthetic fixture only.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import * as fp from "../src/parsers/forcepoint.js";
import * as A from "../src/core/addrmath.js";
import { validateIR } from "../src/core/ir.js";
import { convert, detectVendor } from "../src/core/registry.js";

const fx = fs.readFileSync(new URL("./fixtures/forcepoint/synthetic-smc.xml", import.meta.url), "utf8");
const ir = fp.parse(fx); const c = ir.contexts[0];
const pol = (n) => c.securityPolicies.find((p) => p.name === n);
const nat = (n) => c.natPolicies.find((p) => p.name === n);
const P = convert(fx, "forcepoint", "panos", { mode: "firewall" }).files.firewall;
const F = convert(fx, "forcepoint", "fortigate").files.firewall;

test("detects the SMC export; other XML fixtures keep their vendor", () => {
  assert.equal(detectVendor(fx), "forcepoint");
  for (const [f, v] of [["sophos/synthetic-sfos.xml", "sophos"], ["panos/synthetic-fw.xml", "panos"]]) assert.equal(detectVendor(fs.readFileSync(new URL(`./fixtures/${f}`, import.meta.url), "utf8")), v);
  assert.deepEqual(validateIR(ir), []); assert.equal(ir.source.hostname, "SYNTH-FP-1");
});
test("interfaces, VLAN, tunnel, zones (incl. interface without zone), routes", () => {
  const it = (n) => c.interfaces.find((i) => i.name === n);
  assert.equal(it("Interface 3.20").vlanId, 20); assert.equal(it("Interface 3.20").parent, "Interface 3"); assert.equal(it("Interface 2").mtu, 1400);
  assert.deepEqual(it("Interface 0").allowaccess, ["https", "ssh", "ping"]); assert.equal(it("Tunnel 1000").ip, "169.254.20.1/30");
  const z = Object.fromEntries(c.zones.map((x) => [x.name, x.interfaces]));
  assert.deepEqual(z["Interface 4"], ["Interface 4"]); assert.deepEqual(z.VPN, ["Tunnel 1000", "vpn-Branch-VPN"]); assert.equal(z["Unused Zone"], undefined);
  const r = (d) => c.routes.find((x) => x.destination === d);
  assert.deepEqual([r("0.0.0.0/0").gateway, r("0.0.0.0/0").interface], ["198.51.100.1", "Interface 1"]); assert.equal(r("10.50.0.0/16").gateway, "10.10.0.254"); assert.equal(r("10.80.0.0/24").interface, "Tunnel 1000");
});
test("elements: secondary addresses, wildcard domain, geo, exclusion expression, services", () => {
  assert.deepEqual(c.addressGroups.find((g) => g.name === "Mail Server").members, ["Mail Server_10.30.0.25", "Mail Server_10.30.0.26"]);
  assert.equal(c.addresses.find((a) => a.name === "*.cdn.example.net").value, "cdn.example.net"); assert.equal(c.addresses.find((a) => a.name === "Blocked Country").value, "KP");
  const ex = c.addressGroups.find((g) => g.name === "LAN except Admin"); assert.deepEqual([ex.members, ex.exclude], [["Net LAN"], ["Admin PC"]]);
  assert.deepEqual(A.expand(c, ["LAN except Admin"]).map((r) => r.map(A.n2ip)), [["10.10.0.0", "10.10.0.49"], ["10.10.0.51", "10.10.0.255"]]);
  const s = (n) => c.services.find((x) => x.name === n);
  assert.deepEqual(s("SSH from high port").tcp, [{ dst: "22", src: "1024-65535" }]); assert.equal(s("Port Unreachable").icmpCode, 3); assert.equal(s("GRE").ipProtocol, 47);
  assert.deepEqual(s("DNS (UDP)").udp, [{ dst: "53", src: null }]);
});
test("access rules: zone cells, route-lookup zones, Jump flattened, Continue dropped, review", () => {
  assert.deepEqual(c.securityPolicies.map((p) => p.name).slice(0, 4), ["web-in", "dmz-web", "dmz-mail", "voice"]);
  assert.deepEqual([pol("web-in").fromInterfaces, pol("web-in").toInterfaces], [["External"], ["External"]]);
  assert.deepEqual([pol("dmz-web").sources, pol("dmz-web").fromInterfaces, pol("dmz-web").toInterfaces], [["Net LAN"], ["Internal"], ["DMZ"]]);
  assert.deepEqual(pol("lan-out").fromInterfaces, ["Internal"]); assert.deepEqual(pol("branch-vpn").toInterfaces, ["VPN"]);
  assert.equal(pol("logging-defaults"), undefined); assert.equal(pol("ssh-srcport").sourceAction, "reset-both"); assert.equal(pol("dmz-mail").log, "disable");
  for (const n of ["admins-ssh", "v6-web", "old-rule"]) assert.equal(pol(n).enabled, false, n);
});
test("NAT: static DNAT with port, no-NAT, static / pool / interface source NAT", () => {
  assert.deepEqual(nat("dnat-web").dnat, { address: "Web Server", port: 443 }); assert.equal(nat("no-nat-branch").snat, null);
  assert.equal(nat("web-static-out").snat.type, "static"); assert.deepEqual(nat("voice-pool").snat.addresses, ["NAT Pool"]);
  assert.deepEqual(nat("default-outbound").snat, { type: "interface", interface: "Interface 1", ip: null }); assert.equal(nat("old-nat").enabled, false);
});
test("VPN: policy-based -> tunnel + site selectors; route-based on its tunnel interface; mobile unsupported; keys never read", () => {
  const g = (n) => c.vpn.find((v) => v.name === n);
  assert.deepEqual([g("Branch-VPN").remoteGw, g("Branch-VPN").ikeVersion, g("Branch-VPN").proposals[0]], ["203.0.113.10", "2", "aes256-sha256"]);
  assert.deepEqual(c.vpn.filter((v) => v.phase1 === "Branch-VPN").map((t) => [t.local, t.remote, t.proposals[0]]), [["10.10.0.0/24", "10.70.0.0/24", "aes256gcm"], ["10.40.0.0/24", "10.70.0.0/24", "aes256gcm"]]);
  assert.deepEqual([g("Partner").tunnelInterface, g("Partner").ikeVersion], ["Tunnel 1000", "1"]); assert.equal(g("Mobile VPN").kind, "unsupported");
  assert.doesNotMatch(JSON.stringify(ir) + P + F, /SYNTHETIC-PLACEHOLDER/);
});
test("targets: PAN-OS DNAT, FortiOS interface NAT on the outbound policy", () => {
  assert.match(P, /nat rules dnat-web destination-translation translated-port 443/);
  assert.match(F, /set name "lan-out"\n(?:.*\n)*?        set nat enable/);
});
