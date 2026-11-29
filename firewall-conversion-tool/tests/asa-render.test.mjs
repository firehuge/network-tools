// IR -> Cisco ASA renderer. No ASA in the lab: verified by re-parsing the output with FCT's own ASA parser (round trip).
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { convert, detectVendor } from "../src/core/registry.js";
import * as asaParser from "../src/parsers/asa.js";
import { validateIR } from "../src/core/ir.js";

const FIXTURES = ["asa/synthetic-asa.cfg", "ftd/synthetic-ftd.cfg", "srx/synthetic-srx.set", "checkpoint/synthetic-cp.json", "sophos/synthetic-sfos.xml", "sonicwall/synthetic-sonicos.txt", "forcepoint/synthetic-smc.xml", "barracuda/synthetic-cgf.json", "panos/synthetic-fw.xml", "fortigate/synthetic-full.conf", "mikrotik/synthetic-routeros.rsc", "vyos/synthetic-vyos.set", "pfsense/synthetic-config.xml"];
const read = (f) => fs.readFileSync(new URL(`./fixtures/${f}`, import.meta.url), "utf8");
const render = (f) => { const t = read(f); return convert(t, detectVendor(t), "asa"); };
const count = (out, re) => (out.match(re) || []).length;

for (const f of FIXTURES) {
  test(`ASA render ${f}: re-parses cleanly with matching counts`, () => {
    const r = render(f); const out = r.files.firewall;
    assert.doesNotMatch(out, /undefined|NaN|\[object /);
    assert.equal(detectVendor(out), "asa");
    const ir = asaParser.parse(out); assert.deepEqual(validateIR(ir), []);
    const c = ir.contexts[0];
    assert.equal(c.securityPolicies.filter((p) => !p.vendorExt.asa.derived).length, count(out, /^access-list \S+_access_in extended /gm));
    assert.equal(c.natPolicies.length, count(out, /^nat /gm));
    assert.equal(c.addressGroups.length + c.serviceGroups.length, count(out, /^object-group (network|service) /gm));
  });
  test(`ASA render ${f}: names are unique and every reference is defined`, () => {
    const out = render(f).files.firewall;
    const defs = [...out.matchAll(/^(object|object-group) (?:network|service) (\S+)/gm)].map((m) => m[2]);
    assert.equal(new Set(defs).size, defs.length, "duplicate object names");
    const refs = [...out.split("\n").filter((l) => !/ remark |^!/.test(l)).map((l) => l.replace(/ description .*$/, "")).join("\n").matchAll(/(?:^|\s)(?:object-group|object) (\S+)/gm)].map((m) => m[1]).filter((n) => !["network", "service"].includes(n));
    for (const n of refs) assert.ok(defs.includes(n), `undefined reference ${n}`);
    for (const l of out.split("\n")) if (/ remark /.test(l)) assert.ok(l.replace(/^.* remark /, "").length <= 100, l);
    const used = new Set([...out.matchAll(/^access-group (\S+) in interface (\S+)/gm)].map((m) => m[1]));
    for (const acl of new Set([...out.matchAll(/^access-list (\S+_access_in) /gm)].map((m) => m[1]))) assert.ok(used.has(acl), `${acl} not applied`);
  });
}

test("ASA render: every report item is labelled and secrets are placeholders", () => {
  for (const f of FIXTURES) {
    const r = render(f);
    for (const s of Object.values(r.report.bySection)) for (const i of s.items) assert.ok(i.basis, `${f} ${i.ref} has no basis`);
    assert.doesNotMatch(r.files.firewall, /pre-shared-key (?!<<SET-PSK:)/);
  }
});

test("ASA render: ACLs use real addresses and ports (pre-NAT destination rewritten)", () => {
  const out = render("panos/synthetic-fw.xml").files.firewall;
  assert.match(out, /^nat \(any,dmz\) \d+ source static any any destination static H_WEB_PUB H_WEB service TCP-8443 tcp-443-real/m);
  assert.match(out, /^access-list untrust_ethernet1_1_access_in extended permit object-group web-in-svc any4 object H_WEB log$/m);
  assert.doesNotMatch(out, /^access-list .* object H_WEB_PUB/m);
});

test("ASA render: route-based tunnel ingress is narrowed, never opened to any", () => {
  const out = render("asa/synthetic-asa.cfg").files.firewall;
  assert.doesNotMatch(out, /^access-list outside_access_in extended permit ip any4 any4/m);
  assert.match(out, /^access-list outside_access_in extended permit ip object-group seclevel-vti-branch-from-vti-branch any4/m);
});

test("ASA render: unconvertible rules are inactive with an FCT-REVIEW remark", () => {
  const out = render("checkpoint/synthetic-cp.json").files.firewall;
  const lines = out.split("\n");
  lines.forEach((l, i) => { if (/remark .*FCT-REVIEW/.test(l)) assert.match(lines[i + 1], / inactive$/); });
  assert.match(out, /^crypto map ExternalZone_map interface ExternalZone$/m);
  assert.match(out, /^no sysopt connection permit-vpn$/m);
});

test("FortiGate VIPs / IP pools / policy NAT -> twice NAT, ACEs on the real address and port", () => {
  const out = render("fortigate/synthetic-full.conf").files.firewall;
  assert.match(out, /^nat \(wan1,\S+\) \d+ source static any any destination static VIP_WEB H-10\.20\.0\.10 service tcp-443 tcp-8443-real description VIP_WEB$/m);
  assert.match(out, /^nat \(any,wan1\) \d+ source dynamic H-10\.20\.0\.25 VIP_MAIL description VIP_MAIL-snat$/m);
  assert.match(out, /^nat \(GUEST,any\) \d+ source dynamic any POOL_OUT description Guest-out-pool-nat$/m);
  assert.match(out, /^access-list wan1_access_in extended permit object tcp-8443-real any4 object H-10\.20\.0\.10$/m);
  assert.doesNotMatch(out, /FortiOS-native NAT \(vip\)/);
});
