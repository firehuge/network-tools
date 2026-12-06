import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const I = require("../src/core.js");
const rd = (f) => fs.readFileSync(new URL(`../docs/examples/${f}`, import.meta.url), "utf8");

test("FortiGate .conf: interfaces, zones, phase1, policies; secrets skipped", () => {
  const r = I.importBackup("x.conf", rd("synthetic-fortigate.conf"));
  assert.equal(r.kind, "fortigate"); assert.equal(r.name, "EXAMPLE-FGT");
  assert.deepEqual(r.interfaces.map((x) => x.name), ["wan1", "internal", "OLD-VPN"]);
  assert.equal(r.interfaces[0].ip, "198.51.100.1/29");
  assert.equal(r.zones[0].name, "LAN-ZONE");
  assert.equal(r.phase1[0].remote, "203.0.113.9");
  assert.equal(r.policies[0].status, "disable");
  assert.ok(!JSON.stringify(r).includes("ZXhhbXBsZS"), "psksecret must not be kept");
});
test("PAN-OS firewall XML: interfaces, zones, VRs", () => {
  const r = I.importBackup("x.xml", rd("synthetic-panos-firewall.xml"));
  assert.equal(r.kind, "panos"); assert.equal(r.name, "EXAMPLE-PA");
  assert.ok(r.interfaces.some((x) => x.name === "ethernet1/2.20" && x.ip === "10.20.0.1/24"));
  assert.deepEqual(r.zones.map((z) => z.name), ["untrust", "trust"]);
  assert.equal(r.vrs[0].name, "default");
  assert.ok(!JSON.stringify(r).includes("ZXhhbXBsZQ"));
});
test("Panorama XML: templates, stacks, device groups", () => {
  const r = I.importBackup("p.xml", rd("synthetic-panorama.xml"));
  assert.equal(r.kind, "panorama");
  assert.deepEqual(r.templates.map((t) => t.name), ["TPL-NET"]);
  assert.deepEqual(r.templateStacks[0], { name: "TS-EDGE", templates: ["TPL-NET"], devices: ["000000000001"] });
  assert.deepEqual(r.deviceGroups, ["DG-EDGE"]);
  assert.deepEqual(r.deviceGroupDevices, { "DG-EDGE": ["000000000001"] });
  assert.equal(r.version, "11.1.0");
  assert.ok(r.vrs.some((v) => v.name === "VR-EDGE"));
  assert.ok(r.addresses.some((a) => a.cidr === "10.40.0.0/16"));
});
test("unknown file is rejected", () => { assert.throws(() => I.importBackup("x.txt", "hello")); });
test("PAN-OS 12.1 XML: version comes from detail-version (12.1.9), not the train attribute (12.1.0)", () => {
  const x = '<?xml version="1.0"?>\n<config version="12.1.0" urldb="paloaltonetworks" detail-version="12.1.9"><devices><entry name="localhost.localdomain"><deviceconfig><system><hostname>EXAMPLE-121</hostname></system></deviceconfig></entry></devices></config>';
  const r = I.importBackup("x.xml", x);
  assert.equal(r.kind, "panos"); assert.equal(r.version, "12.1.9");
});
