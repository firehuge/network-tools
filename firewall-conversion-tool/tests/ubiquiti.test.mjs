// Ubiquiti (roadmap phase 8): EdgeOS and UniFi as simulated, doc-inferred sources and targets. Synthetic fixtures only;
// nothing here comes from or goes to real Ubiquiti gear.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { validateIR } from "../src/core/ir.js";
import { convert, detectVendor, parseSource, EMITTERS } from "../src/core/registry.js";
import { basisFor } from "../src/core/verification.js";

const fx = (p) => fs.readFileSync(new URL(`./fixtures/${p}`, import.meta.url), "utf8");
const er = fx("edgeos/synthetic-edgeos.set"), uf = fx("unifi/synthetic-unifi.json");

test("detection: EdgeOS and UniFi are recognised, VyOS stays VyOS", () => {
  assert.equal(detectVendor(er), "edgeos"); assert.equal(detectVendor(uf), "unifi"); assert.equal(detectVendor(fx("vyos/synthetic-vyos.set")), "vyos");
});
test("EdgeOS source: service nat, switch0, bond-group and interface rulesets through the VyOS 1.3 model", () => {
  const ir = parseSource(er, "edgeos"); const c = ir.contexts[0];
  assert.deepEqual(validateIR(ir), []); assert.equal(ir.source.vendor, "edgeos"); assert.equal(ir.source.hostname, "fct-er-synthetic");
  assert.deepEqual(c.interfaces.find((i) => i.name === "switch0").members, ["eth1", "eth2"]);
  assert.deepEqual(c.interfaces.find((i) => i.name === "bond0").members, ["eth4", "eth5"]);
  const d = c.natPolicies.find((n) => n.name === "dnat-1"); assert.equal(d.dnat.port, 8443); assert.equal(d.dnat.address, "H-10.60.1.20");
  assert.equal(c.natPolicies.find((n) => n.name === "snat-5010").snat.type, "interface");
  assert.equal(c.natPolicies.find((n) => n.name === "snat-5020").snat.type, "pool");
  assert.ok(ir.findings.some((f) => /exclude/.test(f.message)));
  const p = c.securityPolicies.find((x) => x.name === "WAN_IN-30"); assert.deepEqual(p.destinations, ["H-203.0.113.20"], "policy behind DNAT is pre-NAT in the IR");
  assert.equal(c.securityPolicies.find((x) => x.name === "LAN_IN-30").enabled, false);
});
test("EdgeOS target: EdgeOS dialect only (firewall name, zone-policy, service nat, rules 1/2)", () => {
  for (const [f, v] of [["edgeos/synthetic-edgeos.set", "edgeos"], ["fortigate/synthetic-full.conf", "fortigate"], ["vyos/synthetic-vyos.set", "vyos"]]) {
    const out = convert(fx(f), v, "edgeos").files.firewall; const set = out.split("\n").filter((l) => l.startsWith("set "));
    assert.ok(!set.some((l) => /^set (firewall ipv4|firewall zone|firewall global-options|nat |service ntp|vrf )/.test(l)), `${f}: VyOS-only syntax left`);
    assert.ok(set.some((l) => /^set service nat rule \d+ type (destination|source|masquerade)$/.test(l)), `${f}: service nat`);
    assert.ok(set.some((l) => /rule 1 state established enable$/.test(l)), `${f}: state rule`);
    for (const l of set.filter((x) => /^set service nat rule/.test(x))) { const n = Number(l.split(" ")[4]); const t = set.find((x) => x.startsWith(`set service nat rule ${n} type`)); assert.ok(t, `rule ${n} typed`); assert.ok(/destination$/.test(t) ? n < 5000 : n >= 5000, `rule ${n} range`); }
  }
  const fo = convert(fx("fortigate/synthetic-full.conf"), "fortigate", "edgeos").files.firewall;
  assert.match(fo, /# FCT-REVIEW EdgeOS has no FQDN groups/); assert.match(fo, /^set zone-policy zone LAN interface /m);
  const r = convert(er, "edgeos", "edgeos").report; assert.equal(r.pair, "edgeos->edgeos");
  for (const b of Object.values(r.bySection)) for (const it of b.items) assert.notEqual(it.basis, "lab-tested", "EdgeOS is never lab-tested");
});
test("UniFi source: zones, groups, policies, port forwards, custom NAT, routes", () => {
  const ir = parseSource(uf, "unifi"); const c = ir.contexts[0];
  assert.deepEqual(validateIR(ir), []);
  assert.deepEqual(c.zones.find((z) => z.name === "INTERNAL").interfaces, ["Default", "Servers"]);
  assert.deepEqual(c.zones.find((z) => z.name === "EXTERNAL").interfaces, ["wan", "wan2"]);
  assert.ok(!c.securityPolicies.some((p) => p.name === "Allow_Return_Traffic"), "predefined skipped");
  assert.ok(!c.securityPolicies.some((p) => p.name === "SSH_to_gateway"), "gateway zone skipped");
  assert.equal(c.securityPolicies.find((p) => p.name === "Block_social").enabled, false, "APP target disabled");
  assert.equal(c.securityPolicies.find((p) => p.name === "Kids_gaming_hours").schedule, "sched-1");
  assert.equal(c.securityPolicies.find((p) => p.name === "Not_to_printers").sourceNegate, true);
  assert.deepEqual(c.securityPolicies.find((p) => p.name === "IoT_web_out").services, ["Web_ports-tcp"]);
  const pf = c.natPolicies.find((n) => n.name === "pf-NAS_web"); assert.equal(pf.dnat.port, 8443); assert.deepEqual(pf.destinations, ["H-203.0.113.40"]);
  assert.ok(c.securityPolicies.find((p) => p.name === "pf-NAS_web"), "explicit allow for the port forward");
  assert.equal(c.natPolicies.find((n) => n.name === "nat-Servers_via_second_IP").snat.type, "pool");
  assert.ok(c.routes.find((r) => r.destination === "10.99.0.0/16").blackhole);
});
test("UniFi target: valid import plan, one zone pair / protocol per policy, port forwards, doc-inferred", () => {
  for (const [f, v] of [["unifi/synthetic-unifi.json", "unifi"], ["fortigate/synthetic-full.conf", "fortigate"], ["edgeos/synthetic-edgeos.set", "edgeos"], ["panos/synthetic-fw.xml", "panos"]]) {
    const r = convert(fx(f), v, "unifi"); const j = JSON.parse(r.files.firewall);
    assert.equal(j._fct_format, "unifi-network-import-plan");
    const zones = new Set(["External", "Vpn", ...j.firewall_zone.map((z) => z.name)]);
    for (const p of j.firewall_policy) { assert.ok(zones.has(p.source.zone) && zones.has(p.destination.zone), `${f}: ${p.name} zones`); assert.ok(["ALLOW", "BLOCK", "REJECT"].includes(p.action)); assert.ok(typeof p.protocol === "string"); if (p._fct_review) assert.equal(p.enabled, false); }
    const groups = new Set(j.firewallgroup.map((g) => g.name)); for (const p of j.firewall_policy) for (const s of [p.source, p.destination]) { if (s.ip_group) assert.ok(groups.has(s.ip_group)); if (s.port_group) assert.ok(groups.has(s.port_group)); }
    for (const b of Object.values(r.report.bySection)) for (const it of b.items) assert.notEqual(it.basis, "lab-tested");
  }
  const fg = JSON.parse(convert(fx("fortigate/synthetic-full.conf"), "fortigate", "unifi").files.firewall);
  const web = fg.portforward.find((p) => p.name === "VIP_WEB"); assert.ok(web, "FortiGate VIP -> port forward"); assert.equal(web.dst_port, "443"); assert.equal(web.fwd_port, "8443"); assert.equal(web.fwd, "10.20.0.10");
  assert.ok(basisFor("unifi->unifi", "securityPolicies", "exact") !== "lab-tested");
});
test("every fixture converts to EdgeOS and UniFi, and EdgeOS / UniFi convert to every target", () => {
  const root = new URL("./fixtures/", import.meta.url); const files = [];
  for (const v of fs.readdirSync(root)) for (const f of fs.readdirSync(new URL(`${v}/`, root))) files.push(`${v}/${f}`);
  for (const f of files) { const t = fx(f); const v = detectVendor(t); if (!v) continue; for (const tgt of ["edgeos", "unifi"]) assert.ok(convert(t, v, tgt).files.firewall.length > 50, `${f} -> ${tgt}`); }
  for (const [t, v] of [[er, "edgeos"], [uf, "unifi"]]) for (const e of EMITTERS) assert.ok(convert(t, v, e.id).files.firewall.length > 50, `${v} -> ${e.id}`);
});
