// Generated docs stay in sync with the code: docs/TESTING.md (pairwise matrix) and docs/TERMINOLOGY.md (all-vendor terms).
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";
import { build as testing } from "../tools/testing-matrix.mjs";
import { build as terms } from "../tools/terms-table.mjs";
const I = createRequire(import.meta.url)("../src/core.js");
test("docs/TESTING.md is generated from the current model and results (npm run docs:testing)", () => {
  assert.equal(fs.readFileSync(new URL("../docs/TESTING.md", import.meta.url), "utf8"), testing());
});
test("docs/TERMINOLOGY.md is generated from ITM.TERMS (npm run docs:terms)", () => {
  assert.equal(fs.readFileSync(new URL("../docs/TERMINOLOGY.md", import.meta.url), "utf8"), terms());
});
test("every vendor has a term for every concept, including GUI menu paths, BGP and NAT exemption", () => {
  const vendors = ["fortigate", "panos", "ftd", "iosxe", "routeros", "vyos", "pfsense", "junos", "asa", "checkpoint", "sophos", "sonicwall", "forcepoint", "barracuda", "unifi", "edgerouter", "bigip"];
  for (const k of ["ike", "esp", "pfs", "selectors", "tunnelIf", "underlay", "zone", "dpd", "vr", "gui", "bgp", "nat"]) for (const v of vendors) assert.ok(I.TERMS[k] && I.TERMS[k][v], `TERMS.${k}.${v}`);
});
