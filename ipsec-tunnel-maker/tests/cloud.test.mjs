// Cloud and SASE peers (src/cloud.js): provider facts, pre-checks, the AWS importer, site naming, vendor switching,
// vendor-specific FIPS notes, Terraform shape, and on-prem output for every registered vendor x provider.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";
import { CLOUDS } from "../tools/interop.mjs";
const require = createRequire(import.meta.url);
const I = require("../src/core.js");
const ex = (n) => fs.readFileSync(new URL(`../docs/examples/${n}`, import.meta.url), "utf8");
const VENDORS = Object.keys(I.VENDOR_LABELS).filter((v) => v !== "cloud");

function cloudModel(provider, vendor = "fortigate", routing = "bgp", profile = "best-practice", variant) {
  const m = I.defaultModel();
  m.sides[0] = I.switchVendor(m.sides[0], vendor);
  m.sides[1] = I.cloudSide(provider, variant);
  m.profile = profile;
  const types = I.PROVIDERS[provider].routing;
  m.routing.type = types.includes(routing) ? routing : types[0];
  m.routing.bgp = Object.assign({}, m.routing.bgp, { asA: 65001, asB: I.cloudAsn ? I.cloudAsn(provider) || 64512 : 64512 });
  return m;
}
const codes = (r) => r.checks.map((c) => `${c.level}:${c.code}`);
const errors = (r) => r.checks.filter((c) => c.level === "error");

test("tools/interop.mjs CLOUDS is a subset of ITM.PROVIDERS", () => {
  assert.deepEqual(Object.keys(CLOUDS).sort(), Object.keys(I.PROVIDERS).sort());
  for (const [k, c] of Object.entries(CLOUDS)) {
    const p = I.PROVIDERS[k], sub = (a, b, what) => a.forEach((x) => assert.ok(b.includes(x), `${k} ${what}: ${x} not in provider`));
    sub(c.ikeEnc, p.ike.enc, "ikeEnc"); sub(c.espEnc, p.esp.enc, "espEnc"); sub(c.ikeInteg, p.ike.integ, "ikeInteg"); sub(c.espInteg, p.esp.integ, "espInteg"); sub(c.dh, p.ike.dh, "dh");
    assert.deepEqual(c.ikeLife, p.life.ike, `${k} ikeLife`); assert.deepEqual(c.espLife, p.life.esp, `${k} espLife`);
    assert.equal(c.bgp, p.routing.includes("bgp"), `${k} bgp`); assert.equal(c.static, p.routing.includes("static"), `${k} static`);
  }
});

test("DigitalOcean is not a provider", () => assert.equal(I.PROVIDERS.digitalocean, undefined));

test("every provider renders clean defaults for both profiles", () => {
  for (const p of Object.keys(I.PROVIDERS)) for (const prof of ["best-practice", "fips"]) {
    const r = I.renderAll(cloudModel(p, "fortigate", "bgp", prof));
    assert.deepEqual(errors(r), [], `${p} ${prof}`);
    assert.ok(r.sides[1].cli && r.sides[1].gui && r.sides[1].terraform, `${p} has cli, gui and terraform`);
    assert.ok(codes(r).includes("info:cloud-docs"), `${p} cites its docs`);
  }
});

test("provider pre-checks fire on bad input", () => {
  let m = cloudModel("aws"); m.sides[1].tunnels[0].inside = "169.254.169.252/30";
  assert.ok(codes(I.renderAll(m)).includes("error:cloud-inside-reserved"), "AWS reserved inside CIDR");
  m = cloudModel("aws"); m.sides[1].tunnels[1].inside = m.sides[1].tunnels[0].inside;
  assert.ok(codes(I.renderAll(m)).includes("error:cloud-inside-dup"), "duplicate inside CIDR");
  m = cloudModel("azure"); m.sides[1].tunnels[0].inside = "169.254.100.0/30";
  assert.ok(codes(I.renderAll(m)).includes("error:cloud-inside"), "Azure APIPA range is 169.254.21.0-169.254.22.255");
  m = cloudModel("azure"); m.sides[1].tunnels[0].inside = "169.254.21.0/30"; m.sides[1].tunnels[1] && (m.sides[1].tunnels[1].inside = "169.254.22.0/30");
  assert.ok(!codes(I.renderAll(m)).includes("error:cloud-inside"), "Azure 169.254.22.x accepted");
  m = cloudModel("gcp", "fortigate", "static");
  assert.deepEqual(errors(I.renderAll(m)).map((c) => c.code).filter((c) => c === "cloud-routing"), [], "HA VPN forces BGP in the model helper");
  m = cloudModel("gcp"); m.routing.type = "static";
  assert.ok(codes(I.renderAll(m)).includes("error:cloud-routing"), "HA VPN static is an error");
  m = cloudModel("gcp", "fortigate", "static", "best-practice", "classic"); m.routing.type = "static";
  assert.ok(!codes(I.renderAll(m)).includes("error:cloud-routing"), "Classic VPN static is fine");
  m = cloudModel("zscaler"); m.routing.type = "bgp";
  assert.ok(codes(I.renderAll(m)).includes("error:cloud-routing"), "ZIA is static only");
  m = cloudModel("aws"); m.routing.bgp.asA = 64512; m.routing.bgp.asB = 64512;
  assert.ok(errors(I.renderAll(m)).length, "same AS on both ends");
  m = cloudModel("zscaler", "fortigate", "static");
  const z = I.renderAll(m);
  assert.ok(!z.checks.some((c) => /0\.0\.0\.0\/1/.test(c.msg) && c.level === "error"), "ZIA /1 routes do not trip overlap checks");
  assert.ok(!/encryption null|esp-null|"null"/i.test(z.sides[0].cli + z.sides[1].cli + z.sides[1].terraform), "no NULL ESP rendered");
});

test("AWS importer: all four download formats, PSKs in memory only", () => {
  for (const [f, fmt] of [["aws-generic.txt", "generic"], ["aws-fortigate.txt", "fortigate"], ["aws-panos.txt", "panos"], ["aws-cisco.txt", "cisco"]]) {
    const imp = I.parseAwsConfig(ex(f));
    assert.equal(imp.format, fmt, f);
    assert.equal(imp.tunnels.length, 2, f);
    assert.deepEqual(imp.tunnels.map((t) => t.publicIp), ["203.0.113.10", "203.0.113.11"], f);
    assert.ok(imp.tunnels.every((t) => /^EXAMPLE_ONLY_/.test(t.psk)), `${f} PSKs parsed`);
    const m = I.applyCloudImport(I.defaultModel(), imp);
    assert.equal(m.sides[1].provider, "aws");
    const exported = JSON.stringify(I.exportModel(m));
    assert.ok(!/EXAMPLE_ONLY_/.test(exported), `${f}: export strips PSKs`);
    const plain = I.renderAll(m), all = (r) => r.sides.map((s) => [s.cli, s.gui, s.terraform || ""].join("\n")).join("\n");
    assert.ok(!/EXAMPLE_ONLY_/.test(all(plain)), `${f}: PSKs not in output by default`);
    assert.ok(/<PSK>|PSK/.test(all(plain)), `${f}: placeholder used`);
    assert.ok(/EXAMPLE_ONLY_t1_key_1/.test(all(I.renderAll(m, { pskOut: true }))), `${f}: opt-in puts PSKs in output`);
    if (imp.connectionId) assert.ok(I.awsAlignCli(m).includes(`modify-vpn-tunnel-options --vpn-connection-id ${imp.connectionId} `), f);
  }
  assert.throws(() => I.parseAwsConfig("config system global\nend\n"), /Not an AWS/);
  assert.equal(I.awsFormat(fs.readFileSync(new URL("./fixtures/" + fs.readdirSync(new URL("./fixtures/", import.meta.url)).find((n) => /\.conf$|forti/i.test(n)), import.meta.url), "utf8")), null);
});

test("site names drive object names; ITM- prefix optional", () => {
  assert.equal(I.sanitizeName("  Chicago HQ #1 "), "Chicago-HQ-1");
  assert.equal(I.sanitizeName("a".repeat(20), 12), "a".repeat(12));
  const m = I.defaultModel(); m.sides[0].siteName = "Chicago HQ"; m.sides[1].siteName = "Dallas";
  assert.equal(I.siteStem(m), "ITM-Chicago-HQ-Dallas");
  m.itmPrefix = false; assert.equal(I.siteStem(m), "Chicago-HQ-Dallas");
  m.siteNaming = false; assert.equal(I.siteStem(m), null);
  const c = cloudModel("aws"); c.sides[0].siteName = "Chicago"; c.itmPrefix = false;
  const r = I.renderAll(c);
  assert.match(r.sides[0].cli, /Chicago/); assert.match(r.sides[0].title, /^Chicago/);
});

test("switchVendor resets vendor fields and remembers them per vendor", () => {
  const mem = {};
  let s = I.defaultModel().sides[0]; s.vdom = "custom-vdom"; s.label = "";
  s = I.switchVendor(s, "panos", mem);
  assert.equal(s.vendor, "panos"); assert.equal(s.vdom, undefined); assert.equal(s.caps, I.DEFAULT_CAPS.panos);
  s = I.switchVendor(s, "junos", mem); assert.equal(s.vendor, "junos");
  s = I.switchVendor(s, "fortigate", mem); assert.equal(s.vdom, "custom-vdom", "FortiGate fields come back");
  for (const v of VENDORS) { const n = I.switchVendor(I.defaultModel().sides[0], v); assert.equal(n.vendor, v); assert.equal(n.label, ""); }
});

test("FIPS notes name only the selected vendors", () => {
  const m = cloudModel("aws", "panos", "bgp", "fips");
  const n = I.fipsNotes(m).join("\n");
  assert.ok(!/FortiOS|FortiGate/.test(n), n); assert.match(n, /PAN-OS/);
  const f = I.fipsNotes(cloudModel("aws", "fortigate", "bgp", "fips")).join("\n");
  assert.match(f, /FortiOS/);
});

test("Terraform output shape per provider", () => {
  const want = { aws: /resource "aws_vpn_connection"/, azure: /resource "azurerm_virtual_network_gateway_connection"/, gcp: /resource "google_compute_vpn_tunnel"/, oci: /resource "oci_core_ipsec"/, ibm: /resource "ibm_is_vpn_gateway_connection"/, zscaler: /resource "zia_/, prisma: /resource "|Terraform/ };
  for (const [p, re] of Object.entries(want)) {
    const tf = I.renderAll(cloudModel(p)).sides[1].terraform;
    assert.match(tf, re, p);
    assert.ok(!/undefined|NaN/.test(tf), `${p} terraform has no undefined/NaN`);
    assert.equal(I.tfFmt(tf), tf, `${p} terraform is fmt-clean`);
  }
});

test("every vendor x provider x routing x profile renders without undefined/NaN or exceptions", () => {
  for (const v of VENDORS) for (const p of Object.keys(I.PROVIDERS)) for (const rt of ["static", "bgp"]) for (const prof of ["best-practice", "fips"]) {
    const r = I.renderAll(cloudModel(p, v, rt, prof));
    const on = r.sides[0], txt = [on.title, on.cli, on.gui, r.sides[1].cli, r.sides[1].gui, r.sides[1].terraform || ""].join("\n");
    assert.ok(on.cli && on.gui, `${v} ${p} ${rt} ${prof}: on-prem output`);
    assert.ok(!/\bundefined\b|\bNaN\b|\[object Object\]/.test(txt), `${v} ${p} ${rt} ${prof}: ${(txt.match(/.*(undefined|NaN|\[object Object\]).*/) || [""])[0]}`);
    assert.match(on.cli, /MTU|MSS/i, `${v} ${p}: MTU/MSS guidance`);
    const n = r.cloud.tunnels.length;
    if (n > 1 && r.cloud.kind !== "internet-forwarding" && r.sides[0] && I.PROVIDERS[p].routing.includes(rt)) assert.match(on.cli, new RegExp(`tunnel ${n} of ${n}`), `${v} ${p}: every tunnel rendered`);
  }
});

test("docs/CLOUD.md is generated from the provider facts (npm run docs:cloud)", async () => {
  const { build } = await import("../tools/cloud-doc.mjs");
  assert.equal(fs.readFileSync(new URL("../docs/CLOUD.md", import.meta.url), "utf8"), build());
});
