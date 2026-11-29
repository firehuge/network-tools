// VyOS 1.4+/rolling (show configuration commands) source and target. Synthetic fixtures only.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { validateIR } from "../src/core/ir.js";
import { convert, detectVendor, parseSource } from "../src/core/registry.js";

const fx = (p) => fs.readFileSync(new URL(`./fixtures/${p}`, import.meta.url), "utf8");
const vy = fx("vyos/synthetic-vyos.set");
const ir = parseSource(vy, "vyos"); const c = ir.contexts[0];
const SOURCES = [["vyos/synthetic-vyos.set", "vyos"], ["mikrotik/synthetic-routeros.rsc", "mikrotik"], ["pfsense/synthetic-config.xml", "pfsense"], ["fortigate/synthetic-full.conf", "fortigate"], ["asa/synthetic-asa.cfg", "asa"], ["panos/synthetic-fw.xml", "panos"]];

test("detects set commands and builds a valid IR: zones, VLAN, VTI, blackhole", () => {
  assert.equal(detectVendor(vy), "vyos"); assert.deepEqual(validateIR(ir), []); assert.equal(ir.source.hostname, "fct-vyos-synthetic");
  assert.deepEqual(c.zones.find((z) => z.name === "LAN").interfaces, ["eth1", "eth1.30"]);
  assert.equal(c.interfaces.find((i) => i.name === "vti1").kind, "tunnel");
  assert.ok(c.routes.find((r) => r.destination === "10.99.0.0/16").blackhole);
  assert.equal(c.securityPolicies.find((p) => p.name === "LAN-DMZ-30").enabled, false);
});
test("target: global state policy, zone default drop, no duplicate set lines (group dedup)", () => {
  for (const [f, v] of SOURCES) {
    const out = convert(fx(f), v, "vyos").files.firewall; const lines = out.split("\n").filter((l) => l.startsWith("set "));
    assert.equal(new Set(lines).size, lines.length, `${v}: duplicate set lines`);
  }
  const out = convert(vy, "vyos", "vyos").files.firewall;
  assert.match(out, /set firewall global-options state-policy established action 'accept'/);
  assert.match(out, /set firewall zone LAN default-action 'drop'/);
});
test("target: static NAT uses inbound-interface without 'name' and is never emitted disabled (VyOS lab)", () => {
  const out = convert(fx("asa/synthetic-asa.cfg"), "asa", "vyos").files.firewall;
  assert.match(out, /^set nat static rule \d+ inbound-interface '[^']+'$/m);
  assert.doesNotMatch(out, /^set nat static rule \d+ (inbound-interface name|disable)/m);
  assert.doesNotMatch(out, /^set nat (source|destination) rule \d+ (inbound|outbound)-interface '[^']+'$/m);
});
test("target: FortiGate VIPs become destination NAT", () => {
  assert.match(convert(fx("fortigate/synthetic-full.conf"), "fortigate", "vyos").files.firewall, /set nat destination rule \d+ description 'VIP_WEB'/);
});
test("lab mode: only FCT- names, NAT rules 9001+ disabled, routes in the lab VRF, no zones or interfaces", () => {
  const lab = { prefix: "FCT-", natBase: 9000, vrf: "FCT-LAB", table: "1999", natIf: "eth0" };
  for (const [f, v] of SOURCES) {
    const out = convert(fx(f), v, "vyos", { lab }).files.firewall; const lines = out.split("\n").filter((l) => l.startsWith("set "));
    assert.ok(lines.length > 10, v);
    assert.ok(!lines.some((l) => /^set (interfaces|firewall zone)/.test(l)), `${v}: zone/interface lines`);
    for (const l of lines.filter((x) => /^set nat (source|destination) rule/.test(x))) assert.match(l, /rule 9\d{3} /, l);
    for (const l of lines.filter((x) => /^set protocols static/.test(x))) assert.fail(`${v}: route outside the lab VRF: ${l}`);
  }
});
