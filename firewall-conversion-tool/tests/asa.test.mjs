// Cisco ASA -> IR -> PAN-OS / FortiOS: behavior the output must keep. Synthetic fixture only.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import * as asa from "../src/parsers/asa.js";
import { validateIR } from "../src/core/ir.js";
import { convert, detectVendor } from "../src/core/registry.js";

const fx = fs.readFileSync(new URL("./fixtures/asa/synthetic-asa.cfg", import.meta.url), "utf8");
const ir = asa.parse(fx); const c = ir.contexts[0];
const pan = convert(fx, "asa", "panos", { mode: "firewall" });
const fgt = convert(fx, "asa", "fortigate");
const P = pan.files.firewall, F = fgt.files.firewall;
const items = (res) => Object.fromEntries(Object.entries(res.report.bySection).map(([s, b]) => [s, Object.fromEntries(b.items.map((i) => [i.ref, i]))]));
const fBlock = (head) => { const i = F.indexOf(head); return F.slice(i, F.indexOf("\nend", i)); };
const fPolicy = (name) => { const b = fBlock("config firewall policy"); const i = b.indexOf(`set name "${name}"`); return i < 0 ? null : b.slice(b.lastIndexOf("edit ", i), b.indexOf("next", i)); };
const pRule = (name) => P.split("\n").filter((l) => l.startsWith(`set rulebase security rules ${name} `)).join("\n");

test("detects ASA running-config", () => {
  assert.equal(detectVendor(fx), "asa");
  assert.equal(detectVendor(": Saved\nASA Version 9.18(2)\nhostname x\n"), "asa");
});
test("IR is valid; nameif is the zone; names, objects, groups", () => {
  assert.deepEqual(validateIR(ir), []);
  assert.equal(ir.source.hostname, "SYNTH-ASA-01");
  assert.deepEqual(c.zones.map((z) => z.name).sort(), ["backup", "dmz", "inside", "management", "outside", "servers", "vpn", "vti-branch", "voice"].sort());
  assert.equal(c.natPolicies.length, 6);
  assert.equal(c.securityPolicies.length, 20);
  assert.ok(c.interfaces.find((i) => i.name === "Tunnel1" && i.ip === "169.254.20.1/30"), "VTI keeps its /30");
});
test("egress zone from routing; management-only interface excluded", () => {
  assert.match(pRule("OUTSIDE_IN-1"), /to \[ dmz \]/);
  assert.doesNotMatch(P, /rulebase security rules \S+ to \[[^\]]*management/);
});
test("ACLs use real addresses: static NAT destinations rewritten to the mapped address and port", () => {
  assert.match(pRule("OUTSIDE_IN-2"), /destination \[ H_WEB2-mapped \][\s\S]*service \[ TCP-8443 \]/);
  assert.match(fPolicy("OUTSIDE_IN-2"), /set dstaddr "H_WEB2-nat-vip"\n[\s\S]*set service "TCP-8443"/);
  assert.match(P, /rulebase nat rules H_WEB2-nat destination-translation translated-port 443/);
});
test("NAT order: manual, object static, object dynamic, after-auto; identity NAT is an exemption", () => {
  const order = [...P.matchAll(/^set rulebase nat rules (\S+) from/gm)].map((m) => m[1]);
  assert.deepEqual(order, ["nat-manual-1", "nat-manual-2", "H_WEB2-nat", "H_MAIL-nat", "N_INSIDE-nat", "nat-after-3"]);
  assert.doesNotMatch(P, /nat-manual-1 (source|destination)-translation/);
  assert.match(P, /H_MAIL-nat source-translation static-ip bi-directional yes/);
});
test("FortiOS NAT: per-dimension intersection keeps ASA NAT scope without partial overlaps", () => {
  assert.doesNotMatch(F, /FCT-REVIEW: [^"]*overlaps only part/);
  assert.match(fPolicy("INSIDE_IN-7-nat1"), /set dstaddr "N_BRANCH"/);
  assert.doesNotMatch(fPolicy("INSIDE_IN-7-nat1"), /set nat enable/);
  assert.match(fPolicy("INSIDE_IN-7-nat2"), /set srcaddr "N_INSIDE"[\s\S]*set nat enable/);
});
test("security-level implicit permits only for interfaces without an inbound ACL", () => {
  assert.match(pRule("seclevel-voice"), /from \[ voice \][\s\S]*to \[ outside dmz servers backup vti-branch vpn \]/);
  assert.equal(pRule("seclevel-inside"), "", "inside has an ACL");
});
test("crypto map -> route-based tunnel, routes for remote selectors, permit-vpn policy", () => {
  assert.match(P, /set zone vpn network layer3 \[ tunnel\.2 \]/);
  assert.match(P, /static-route vpn-OUTSIDE_MAP-10-1 destination 10\.200\.0\.0\/16/);
  assert.match(P, /proxy-id OUTSIDE_MAP-10-2 local 10\.10\.20\.0\/24/);
  assert.match(pRule("OUTSIDE_MAP-10-vpn-in"), /from \[ vpn \]/);
  assert.match(F, /edit "OUTSIDE_MAP-10-1"\n\s+set phase1name "OUTSIDE_MAP-10"/);
  assert.match(F, /edit "OUTSIDE_MAP-10-2"\n\s+set phase1name "OUTSIDE_MAP-10"/);
  assert.match(F, /edit "vpn"\n\s+set intrazone deny\n\s+set interface "OUTSIDE_MAP-10"/);
});
test("VTI -> tunnel interface with /30 (PAN-OS) and ip/remote-ip (FortiOS)", () => {
  assert.match(P, /tunnel units tunnel\.1 ip 169\.254\.20\.1\/30/);
  assert.match(P, /tunnel ipsec vti-branch tunnel-interface tunnel\.1/);
  assert.match(F, /set ip 169\.254\.20\.1 255\.255\.255\.255\n\s+set remote-ip 169\.254\.20\.2 255\.255\.255\.252/);
  assert.equal(items(fgt).interfaces.Tunnel1.confidence, "exact");
});
test("no secrets: PSKs and passwords become placeholders", () => {
  const enc = new RegExp(["psksecret", "set password"].map((k) => `${k} E${"NC"}`).join("|") + "|pre-shared-key [^<\\s]{6,}");
  for (const o of [P, F]) assert.doesNotMatch(o, enc);
  assert.match(F, /psksecret "<<SET-PSK:OUTSIDE_MAP-10>>"/);
});
test("report: every item labeled; ASA source limits listed", () => {
  for (const res of [pan, fgt]) for (const b of Object.values(res.report.bySection)) for (const i of b.items) assert.ok(["lab-tested", "doc-inferred", "unsupported"].includes(i.basis), `${i.ref} ${i.basis}`);
  assert.ok(pan.report.limits.some((l) => /^Source: ASA ACLs/.test(l))); assert.ok(fgt.report.limits.some((l) => /^Source: /.test(l)));
});

test("multiple-context bundle: system config + changeto context X + show running-config per context", async () => {
  const { parseSource: ps, emitTarget } = await import("../src/core/registry.js");
  const t = fs.readFileSync(new URL("./fixtures/asa/synthetic-asa-multicontext.txt", import.meta.url), "utf8");
  const ir = ps(t, "asa");
  assert.equal(ir.source.hostname, "SYNTH-ASA-MC");
  assert.deepEqual(ir.contexts.map((c) => [c.name, c.kind]), [["TENANT-A", "context"], ["TENANT-B", "context"]]);
  assert.deepEqual(validateIR(ir), []);
  assert.ok(ir.findings.some((f) => f.context === "TENANT-C" && /not in the bundle/.test(f.message)));
  assert.equal(ir.contexts[1].securityPolicies.length, 3); assert.equal(ir.contexts[1].natPolicies.length, 2);
  assert.match(emitTarget(ir, "panos").files.firewall, /set vsys vsys2 /);
  assert.match(emitTarget(ir, "fortigate").files.firewall, /edit TENANT-B/);
  assert.match(emitTarget(ir, "asa").files.firewall, /! ===== context TENANT-B =====/);
  assert.equal(ir.contexts[1].interfaces.find((i) => i.name === "GigabitEthernet0/7.110").vlanId, 110, "VLAN tag from the system context");
  assert.match(emitTarget(ir, "panos").files.firewall, /virtual-router vr-TENANT-B interface \[ ethernet1\/8 ethernet1\/8\.110 \]/);
  const shared = ps(t.replace(/(changeto context TENANT-B[\s\S]*?)interface GigabitEthernet0\/7\n/, "$1interface GigabitEthernet0/0\n"), "asa");
  assert.ok(shared.findings.some((f) => /shared interface GigabitEthernet0\/0 in contexts TENANT-A, TENANT-B/.test(f.message)));
});
