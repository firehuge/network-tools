// Cloud form factor = the same vendor's virtual firewall in a public cloud. Cloud-native firewall services are not a target.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { convert, parseSource, emitTarget } from "../src/core/registry.js";
import { CLOUD_DEFINITION, CLOUD_NOT_SUPPORTED, cloudNotes } from "../src/core/catalog.js";

const cat = JSON.parse(fs.readFileSync(new URL("../catalog/models.json", import.meta.url), "utf8"));
const fgt = fs.readFileSync(new URL("./fixtures/fortigate/synthetic-full.conf", import.meta.url), "utf8");

test("definition: same vendor's virtual firewall in a cloud; cloud-native firewalls explicitly unsupported", () => {
  assert.match(CLOUD_DEFINITION, /same vendor's virtual firewall/);
  for (const n of ["AWS Network Firewall", "Azure Firewall", "GCP Cloud NGFW", "OCI Network Firewall"]) assert.ok(CLOUD_NOT_SUPPORTED.includes(n), n);
  assert.match(CLOUD_NOT_SUPPORTED, /^Not supported/);
});
test("FortiGate -> VM-Series in AWS: same config, cloud notes first in the guide and in the report", () => {
  const ir = parseSource(fgt, "fortigate");
  const plain = emitTarget(ir, "panos", {}); const cloud = emitTarget(parseSource(fgt, "fortigate"), "panos", { cloud: { vendor: cat.vendors.paloalto, provider: "aws" } });
  assert.equal(cloud.files.firewall, plain.files.firewall, "the config conversion itself is unchanged");
  assert.match(cloud.guide[0], /VM-Series in AWS/); assert.ok(cloud.guide.some((g) => /Elastic IPs/.test(g)));
  assert.ok(cloud.guide.some((g) => /static route\(s\) in this config/.test(g)) && cloud.guide.some((g) => /destination \/ static NAT rule\(s\)/.test(g)));
  assert.ok(cloud.report.limits.some((l) => l.startsWith("Cloud (doc-inferred): Not supported")));
  assert.ok(!plain.guide.some((g) => /Cloud target/.test(g)) && !plain.report.limits.some((l) => /^Cloud/.test(l)));
});
test("every catalog vendor / cloud pair yields notes with its NIC layout", () => {
  for (const v of Object.values(cat.vendors)) for (const p of v.virtual?.cloud || []) {
    const n = cloudNotes(v, p, null); assert.equal(n.length, 6); assert.ok(n[0].includes(v.virtual.model)); assert.equal(n[5], CLOUD_NOT_SUPPORTED);
  }
  const az = convert(fgt, "fortigate", "fortigate", { cloud: { vendor: cat.vendors.fortinet, provider: "azure" } });
  assert.ok(az.guide.some((g) => /user-defined routes/.test(g)));
});
