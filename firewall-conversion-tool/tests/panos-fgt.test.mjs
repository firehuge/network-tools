// PAN-OS -> IR -> FortiOS: behavior the output must keep. Synthetic fixture only.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import * as panos from "../src/parsers/panos.js";
import { validateIR } from "../src/core/ir.js";
import { convert, detectVendor } from "../src/core/registry.js";
import { setLinesToTree, toXml } from "../src/core/panos-xml.js";

const fx = fs.readFileSync(new URL("./fixtures/panos/synthetic-fw.xml", import.meta.url), "utf8");
const res = convert(fx, "panos", "fortigate");
const out = res.files.firewall;
const items = Object.fromEntries(Object.entries(res.report.bySection).map(([s, b]) => [s, Object.fromEntries(b.items.map((i) => [i.ref, i]))]));
const block = (head) => { const i = out.indexOf(head); return out.slice(i, out.indexOf("\nend", i)); };
const policy = (name) => { const b = block("config firewall policy"); const i = b.indexOf(`set name "${name}"`); return b.slice(b.lastIndexOf("edit ", i), b.indexOf("next", i)); };

test("detects PAN-OS XML and set format", () => {
  assert.equal(detectVendor(fx), "panos");
  assert.equal(detectVendor("set deviceconfig system hostname X\nset rulebase security rules a action allow\n"), "panos");
});
test("IR is valid and complete", () => {
  const ir = panos.parse(fx); assert.deepEqual(validateIR(ir), []);
  const c = ir.contexts[0];
  assert.equal(ir.source.hostname, "SYNTH-PA-01");
  assert.equal(c.securityPolicies.length, 10); assert.equal(c.natPolicies.filter((n) => n.kind === "rule").length, 4);
  assert.ok(c.addresses.find((a) => a.name === "SH_DNS1"), "shared objects merged");
  assert.equal(c.interfaces.find((i) => i.name === "loopback.1").ip, "10.255.255.1/32");
});
test("every IR item is recorded exactly once", () => {
  const ir = panos.parse(fx);
  const counted = (s) => res.report.bySection[s].items.length;
  for (const s of ["addresses", "addressGroups", "services", "serviceGroups", "securityPolicies", "routes", "zones"]) assert.equal(counted(s), ir.contexts[0][s].length, s);
  assert.equal(counted("natPolicies"), 4); assert.equal(counted("schedules"), 4);
});
test("interfaces, VLANs, aggregates, loopback, zones", () => {
  const i = block("config system interface");
  assert.match(i, /edit "port2\.20"[\s\S]*?set interface "port2"\n\s+set vlanid 20\n\s+set ip 10\.10\.20\.1 255\.255\.255\.0/);
  assert.match(i, /edit "agg1"[\s\S]*?set type aggregate\n\s+set member "port5" "port6"/);
  assert.match(i, /edit "port4"[\s\S]*?set mode dhcp/);
  assert.match(i, /edit "port2"[\s\S]*?set allowaccess ping https ssh/);
  assert.match(out, /edit "trust"\n\s+set intrazone allow\n\s+set interface "port2" "port2\.20" "agg1"/);
  assert.equal(items.interfaces["ethernet1/8"].confidence, "unsupported");
  assert.equal(items.zones.trust.confidence, "approximate", "loopback kept outside the zone (FortiOS refuses it)");
  assert.match(policy("inside-to-internet"), /set srcintf "trust" "lo1"/);
});
test("objects: wildcard inverted, ranges, fqdn, predefined services created", () => {
  assert.match(out, /edit "W_EVEN"\n\s+set type wildcard\n\s+set wildcard 10\.10\.0\.0 255\.255\.1\.0/);
  assert.match(out, /edit "service-http"\n\s+set protocol TCP\/UDP\/SCTP\n\s+set tcp-portrange 80 8080/);
  assert.match(out, /set udp-portrange 514:1024-65535/);
  assert.equal(items.addressGroups.DG_QUARANTINE.confidence, "unsupported");
});
test("schedules: several weekly windows -> recurring per window + group", () => {
  assert.match(out, /edit "BUSINESS-2"\n\s+set day friday\n\s+set start "08:00"\n\s+set end "17:00"/);
  assert.match(block("config firewall schedule group"), /edit "BUSINESS"\n\s+set member "BUSINESS-1" "BUSINESS-2"/);
});
test("NAT: DNAT -> VIP used by the policy, bidirectional static -> VIP with nat-source-vip", () => {
  assert.match(out, /edit "web-dnat-vip"[\s\S]*?set extip 203\.0\.113\.3\n\s+set mappedip "172\.16\.5\.10"[\s\S]*?set extport 8443\n\s+set mappedport 443/);
  assert.match(policy("web-in"), /set dstaddr "web-dnat-vip"/);
  assert.match(out, /edit "mail-static-vip"[\s\S]*?set extintf "any"\n\s+set nat-source-vip enable/);
  assert.match(policy("mail-in"), /set dstaddr "mail-static-vip"/);
});
test("NAT: PAN-OS rule order kept by splitting the policy (pool for the voice subnet, interface NAT for the rest)", () => {
  const p1 = policy("inside-to-internet-nat1"), p2 = policy("inside-to-internet");
  assert.match(p1, /set srcaddr "N_VOICE"[\s\S]*set nat enable\n\s+set ippool enable\n\s+set poolname "POOL_OUT"/);
  assert.match(p2, /set srcaddr "G_INSIDE"[\s\S]*set nat enable/); assert.doesNotMatch(p2, /ippool/);
  assert.ok(out.indexOf('set name "inside-to-internet-nat1"') < out.indexOf('set name "inside-to-internet"\n'));
  assert.doesNotMatch(policy("branch-vpn"), /set nat enable/, "VPN traffic (other zones) is not NATed");
});
test("policies: app-default mapped to ports, users/dynamic groups disabled for review, reset -> send-deny-packet", () => {
  assert.match(policy("apps-out"), /set service "HTTPS" "HTTP"/); assert.match(policy("apps-out"), /set schedule "BUSINESS"/);
  assert.equal(items.securityPolicies["apps-out"].confidence, "approximate");
  assert.match(policy("admins-ssh"), /set status disable[\s\S]*FCT-REVIEW: user\/group match/);
  assert.match(policy("no-quarantine"), /set status disable/);
  assert.match(policy("not-servers"), /set srcaddr-negate enable[\s\S]*set send-deny-packet enable/);
  assert.match(policy("old-rule"), /set status disable/); assert.doesNotMatch(policy("old-rule"), /FCT-REVIEW/);
});
test("IPsec: phase1 name, proposals, PSK placeholder, phase2 selectors, tunnel IP and zone after phase1", () => {
  assert.match(out, /edit "GW-BRANCH"\n\s+set interface "port1"\n\s+set ike-version 2\n\s+set remote-gw 198\.51\.100\.20/);
  assert.match(out, /set psksecret "<<SET-PSK:GW-BRANCH>>"/);
  assert.match(out, /set proposal aes256gcm\n\s+set pfs enable\n\s+set dhgrp 14/);
  assert.match(out, /edit "GW-BRANCH"\n\s+set vdom "root"\n\s+set ip 169\.254\.10\.1 255\.255\.255\.255\n\s+set remote-ip 169\.254\.10\.2 255\.255\.255\.252/);
  assert.ok(out.indexOf("config vpn ipsec phase1-interface") < out.lastIndexOf('edit "vpn"'));
  assert.ok(!/SYNTHETIC-NOT-A/.test(out), "no source secrets in output");
});
test("routing: static, blackhole, device for tunnel route, BGP", () => {
  assert.match(out, /set dst 10\.200\.0\.0 255\.255\.0\.0\n\s+set gateway 169\.254\.10\.2\n\s+set device "GW-BRANCH"/);
  assert.match(out, /set dst 10\.99\.0\.0 255\.255\.0\.0\n\s+set blackhole enable\n\s+set distance 200/);
  assert.match(out, /config router bgp\n\s+set as 65010[\s\S]*edit "169\.254\.10\.2"\n\s+set remote-as 65020\n\s+set update-source "GW-BRANCH"/);
});
test("report: every item labeled lab-tested / doc-inferred / unsupported; limitations listed", () => {
  const all = Object.values(res.report.bySection).flatMap((b) => b.items);
  assert.ok(all.every((i) => ["lab-tested", "doc-inferred", "unsupported"].includes(i.basis)));
  assert.ok(all.filter((i) => i.confidence === "unsupported").every((i) => i.basis === "unsupported"));
  assert.ok(res.report.limits.length > 3);
});
test("set-format input (one leaf per line, as show/config-output-format set prints it)", () => {
  const set = ["set deviceconfig system hostname SETFW", "set network interface ethernet ethernet1/1 layer3 ip 192.0.2.1/24", "set zone outside network layer3 [ ethernet1/1 ]",
    "set address H1 ip-netmask 192.0.2.10", ...["from outside", "to outside", "source any", "destination H1", "application any", "service any", "action allow"].map((x) => `set rulebase security rules r1 ${x}`)].join("\n");
  const ir = panos.parse(set); const c = ir.contexts[0];
  assert.equal(ir.source.hostname, "SETFW"); assert.equal(c.interfaces[0].ip, "192.0.2.1/24"); assert.deepEqual(c.zones[0].interfaces, ["ethernet1/1"]);
  assert.equal(c.securityPolicies[0].destinations[0], "H1"); assert.equal(c.addresses[0].value, "192.0.2.10/32");
  void setLinesToTree; void toXml;
});
