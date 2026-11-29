// pfSense CE 2.7+/2.9 (config.xml) source and target. Synthetic fixtures only.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { validateIR } from "../src/core/ir.js";
import { convert, detectVendor, parseSource } from "../src/core/registry.js";

const fx = (p) => fs.readFileSync(new URL(`./fixtures/${p}`, import.meta.url), "utf8");
const pf = fx("pfsense/synthetic-config.xml");
const ir = parseSource(pf, "pfsense"); const c = ir.contexts[0];
const SOURCES = [["pfsense/synthetic-config.xml", "pfsense"], ["mikrotik/synthetic-routeros.rsc", "mikrotik"], ["vyos/synthetic-vyos.set", "vyos"], ["fortigate/synthetic-full.conf", "fortigate"], ["asa/synthetic-asa.cfg", "asa"], ["panos/synthetic-fw.xml", "panos"]];
const rules = (xml) => [...xml.matchAll(/<rule>(.*?)<\/rule>/gs)].map((m) => m[1]).filter((r) => /<type>/.test(r));
const tag = (r, t) => (r.match(new RegExp(`<${t}>([^<]*)</${t}>`)) || [])[1];

test("detects config.xml and builds a valid IR: interfaces, VLAN, VTI, port forwards and auto outbound NAT", () => {
  assert.equal(detectVendor(pf), "pfsense"); assert.deepEqual(validateIR(ir), []); assert.equal(ir.source.hostname, "fct-pfsense-synthetic");
  assert.deepEqual(c.zones.map((z) => z.name), ["WAN", "LAN", "DMZ", "GUEST", "BRANCH_VTI"]);
  assert.equal(c.interfaces.find((i) => i.name === "vtnet1.30").vlanId, 30);
  assert.equal(c.natPolicies.find((n) => n.name === "web-dnat").dnat.port, 443);
  assert.ok(c.natPolicies.some((n) => n.name === "auto-LAN-WAN"));
  assert.match(c.securityPolicies.find((p) => p.name === "work-hours-only").comment, /FCT-REVIEW: schedule WORKHOURS/);
});
test("target: wan is the default-route interface; no floating rules; a policy becomes one rule per from-zone interface, tunnel zones on enc0", () => {
  assert.match(convert(pf, "pfsense", "pfsense").files.firewall, /<wan><enable\/><if>vtnet0<\/if>/);
  for (const [f, v] of SOURCES) assert.doesNotMatch(convert(fx(f), v, "pfsense").files.firewall, /<floating>/, v);
  const pan = rules(convert(fx("panos/synthetic-fw.xml"), "panos", "pfsense").files.firewall).filter((r) => tag(r, "descr") === "branch-vpn");
  // trust = ethernet1/2, ethernet1/2.20, ae1 (+ loopback, not assigned); vpn = tunnel.1 -> enc0 (IPsec tab)
  assert.deepEqual(pan.map((r) => tag(r, "interface")).sort(), ["enc0", "lan", "opt1", "opt4"]);
});
test("target: alias names are [A-Za-z0-9_] and at most 31 chars, unique; descriptions carry no backslash (GUI lab)", () => {
  for (const [f, v] of SOURCES) {
    const xml = convert(fx(f), v, "pfsense").files.firewall;
    const names = [...xml.matchAll(/<alias><name>([^<]*)<\/name>/g)].map((m) => m[1]);
    assert.ok(names.length, v); assert.equal(new Set(names).size, names.length, `${v}: duplicate alias`);
    for (const n of names) assert.match(n, /^[A-Za-z0-9_]{1,31}$/, `${v}: ${n}`);
    assert.doesNotMatch(xml, /<descr>[^<]*\\[^<]*<\/descr>/, v);
  }
});
test("target: FortiGate VIPs become port forwards / 1:1, policy NAT becomes hybrid outbound NAT", () => {
  const xml = convert(fx("fortigate/synthetic-full.conf"), "fortigate", "pfsense").files.firewall;
  assert.match(xml, /<destination><address>203\.0\.113\.3<\/address><port>443<\/port><\/destination>.*?<target>10\.20\.0\.10<\/target>/s);
  assert.match(xml, /<onetoone>/); assert.match(xml, /<outbound><mode>hybrid<\/mode>/);
});
