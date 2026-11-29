// Cisco FTD (LINA running-config) -> IR -> PAN-OS / FortiOS. Synthetic fixture only.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import * as ftd from "../src/parsers/ftd.js";
import { validateIR } from "../src/core/ir.js";
import { convert, detectVendor } from "../src/core/registry.js";

const fx = fs.readFileSync(new URL("./fixtures/ftd/synthetic-ftd.cfg", import.meta.url), "utf8");
const asaFx = fs.readFileSync(new URL("./fixtures/asa/synthetic-asa.cfg", import.meta.url), "utf8");
const ir = ftd.parse(fx); const c = ir.contexts[0];
const pol = (n) => c.securityPolicies.find((p) => p.name === n);
const P = convert(fx, "ftd", "panos", { mode: "firewall" }).files.firewall;
const F = convert(fx, "ftd", "fortigate").files.firewall;

test("detects FTD and keeps ASA detection separate", () => {
  assert.equal(detectVendor(fx), "ftd"); assert.equal(detectVendor(asaFx), "asa");
  assert.equal(ir.source.vendor, "ftd"); assert.equal(ir.source.version, "7.4.2"); assert.deepEqual(validateIR(ir), []);
});
test("FMC rules: names from rule-id remarks, ifc zones, one policy per ACE", () => {
  assert.deepEqual(c.securityPolicies.map((p) => p.name), ["Fastpath-Rsync", "Web-In", "Block-Social", "Branch-Out", "Branch-In", "Users-Out", "Users-Out-2", "DNS-Out", "default-action"]);
  assert.deepEqual([pol("Users-Out-2").fromInterfaces, pol("Users-Out-2").toInterfaces], [["guest"], ["outside"]]);
  assert.deepEqual(pol("DNS-Out").toInterfaces, ["outside"], "no destination ifc: egress from routing");
});
test("built-in prefilter tunnel rules (rule-id 9998) are skipped without creating services", () => {
  assert.ok(ir.findings.some((f) => f.ref === "rule-id 9998"));
  assert.ok(!c.services.some((s) => /GRE|IPINIP|^41$/.test(s.name)));
});
test("trust, L7 and default action", () => {
  assert.match(pol("Fastpath-Rsync").comment, /trust \(fastpath\)/); assert.equal(pol("Fastpath-Rsync").action, "accept");
  assert.equal(pol("Block-Social").enabled, false); assert.match(pol("Block-Social").comment, /FCT-REVIEW: FTD L7 rule/);
  assert.equal(pol("default-action").action, "deny");
});
test("real -> mapped destination, VPN-sourced rules come from the vpn zone (no sysopt permit-vpn)", () => {
  assert.deepEqual(pol("Web-In").destinations, ["WEB-SRV-PUB"]);
  assert.deepEqual(pol("Branch-In").fromInterfaces, ["vpn"]); assert.deepEqual(pol("Branch-Out").toInterfaces, ["vpn"]);
  assert.ok(!c.securityPolicies.some((p) => /vpn-in$/.test(p.name)), "no permit-vpn bypass rule");
});
test("FMC |acSvcg- service groups get valid names on both targets", () => {
  assert.match(P, /set service-group acSvcg-268435457 members \[ TCP-80 TCP-443 \]/);
  assert.match(F, /set service "acSvcg-268435457"/); assert.doesNotMatch(F + P, /\|ac/);
});
