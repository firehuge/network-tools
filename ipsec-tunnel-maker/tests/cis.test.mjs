// CIS Level 1/2 alignment, the Excel export (read back from the ZIP), the per-side backup guidance, and docs/CIS.md staleness.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const I = require("../src/core.js");
const ex = (n) => fs.readFileSync(new URL(`../docs/examples/${n}`, import.meta.url), "utf8");

// Minimal reader for the stored (method 0) ZIP the writer produces: checks every CRC and returns name -> text.
function unzip(b) {
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength), files = {};
  let e = b.length - 22; while (dv.getUint32(e, true) !== 0x06054b50) e--;
  let p = dv.getUint32(e + 16, true); const n = dv.getUint16(e + 10, true);
  for (let k = 0; k < n; k++) {
    assert.equal(dv.getUint32(p, true), 0x02014b50);
    const method = dv.getUint16(p + 10, true), crc = dv.getUint32(p + 16, true), size = dv.getUint32(p + 20, true), nl = dv.getUint16(p + 28, true), xl = dv.getUint16(p + 30, true), cl = dv.getUint16(p + 32, true), off = dv.getUint32(p + 42, true);
    const name = new TextDecoder().decode(b.subarray(p + 46, p + 46 + nl));
    assert.equal(method, 0);
    const lnl = dv.getUint16(off + 26, true), lxl = dv.getUint16(off + 28, true), data = b.subarray(off + 30 + lnl + lxl, off + 30 + lnl + lxl + size);
    assert.equal(I.crc32(data), crc, `CRC ${name}`);
    files[name] = new TextDecoder().decode(data);
    p += 46 + nl + xl + cl;
  }
  return files;
}
const model = (vA = "fortigate", vB = "panos", cis = "l1") => { const m = I.defaultModel(); m.sides[0] = I.switchVendor(m.sides[0], vA); m.sides[1] = I.switchVendor(m.sides[1], vB); m.cis = cis; return m; };

test("CIS levels: L1 items only at Level 1, L2 adds items, crypto unchanged", () => {
  const base = I.renderAll(model("fortigate", "panos", "off"));
  const l1 = I.renderAll(model()), l2 = I.renderAll(model("fortigate", "panos", "l2"));
  assert.deepEqual(l1.crypto.ike, base.crypto.ike); assert.deepEqual(l1.crypto.esp, base.crypto.esp);
  assert.equal(base.sides[0].cis, undefined);
  assert.match(l1.sides[0].cis, /\[L1\] 2\.2\.1/); assert.ok(!/\[L2\]/.test(l1.sides[0].cis));
  assert.match(l2.sides[0].cis, /\[L2\] 2\.1\.9 Enable Global Strong Encryption/);
  assert.match(l2.sides[1].cis, /\[L2\] 1\.7\.1 Enabling Post-Quantum/);
  assert.match(l1.sides[1].cis, /set rulebase security rules ITM-TUN-out service application-default/);
  assert.ok(l2.checks.some((c) => c.code === "cis-pq"));
  for (const r of [l1, l2]) for (const s of r.sides) assert.match(s.cis, /RFC 8221[\s\S]*RFC 8247/);
});

test("CIS is Best practice only; FIPS and Custom keep their own standard", () => {
  for (const p of ["fips", "custom"]) {
    const m = model(); m.profile = p; const r = I.renderAll(m);
    assert.ok(r.sides.every((s) => !s.cis)); assert.ok(r.checks.some((c) => c.code === "cis-profile"));
  }
});

test("CIS covers every vendor and cloud without undefined", () => {
  for (const v of Object.keys(I.VENDOR_LABELS).filter((x) => x !== "cloud")) {
    const r = I.renderAll(model(v, "fortigate", "l2"));
    assert.ok(r.sides[0].cis && !/undefined|NaN/.test(r.sides[0].cis), v);
    const known = I.CIS_BENCHMARKS[v] || I.CIS_OTHER[v] || I.CIS_NONE.includes(v);
    assert.ok(known, `${v} has a CIS mapping, a named benchmark, or is listed as none`);
  }
  const m = model(); m.sides[1] = I.cloudSide("aws"); m.routing.type = "bgp";
  assert.match(I.renderAll(m).sides[1].cis, /Cloud provider/);
  assert.match(I.renderAll(Object.assign(model("iosxe", "panos", "l2"))).sides[0].cis, /permit esp host 198\.51\.100\.2 any/);
});

test("CIS PSK pre-check", () => {
  assert.ok(I.precheck(model(), { pskLength: 10 }).some((c) => c.code === "cis-psk" && c.level === "error"));
  assert.ok(!I.precheck(model(), { pskLength: 40 }).some((c) => c.code === "cis-psk"));
});

test("Excel export: valid package, every part, version/date stamp, inline strings only", () => {
  const m = model(); m.sides[0].siteName = "Chicago"; m.sides[1].siteName = "Dallas";
  const out = I.renderAll(m), when = new Date(2026, 10, 29, 9, 5);
  const f = unzip(I.buildXlsx(m, out, { generatedAt: when }));
  for (const p of ["[Content_Types].xml", "_rels/.rels", "xl/workbook.xml", "xl/_rels/workbook.xml.rels", "xl/styles.xml", "docProps/core.xml"]) assert.ok(f[p], p);
  const names = [...f["xl/workbook.xml"].matchAll(/<sheet name="([^"]+)"/g)].map((x) => x[1]);
  assert.deepEqual(names, ["Summary", "Pre-checks", "A Chicago CLI", "A Chicago GUI", "A Chicago CIS", "B Dallas CLI", "B Dallas GUI", "B Dallas CIS"]);
  names.forEach((_, i) => assert.ok(f[`xl/worksheets/sheet${i + 1}.xml`] && f["[Content_Types].xml"].includes(`sheet${i + 1}.xml`)));
  const all = Object.values(f).join("\n");
  assert.ok(!/<f>|t="s"/.test(all), "no formulas, no shared strings");
  assert.match(f["xl/worksheets/sheet1.xml"], new RegExp(`IPSEC Tunnel Maker record[\\s\\S]*${I.VERSION} \\(built ${I.BUILD_DATE}\\)[\\s\\S]*2026-11-29 09:05`));
  assert.match(f["xl/worksheets/sheet3.xml"], /config vpn ipsec phase1-interface/);
  assert.match(f["xl/worksheets/sheet2.xml"], /forti-policy/);
  for (const x of Object.values(f)) if (/^<\?xml/.test(x)) assert.ok(!/[\x00-\x08\x0B\x0C\x0E-\x1F]/.test(x));
});

test("Excel export: PSK masked unless opted in, imported cloud PSKs too", () => {
  const m = I.applyCloudImport(I.defaultModel(), I.parseAwsConfig(ex("aws-generic.txt")));
  const typed = "TypedSecret-abcdefghijklmnopqrstuvwxyz";
  const txt = (o) => Object.values(unzip(o)).join("\n");
  const masked = txt(I.buildXlsx(m, I.renderAll(m, {}), { redact: [typed, "EXAMPLE_ONLY_t1_key_1", "EXAMPLE_ONLY_t2_key_2"] }));
  assert.ok(!/EXAMPLE_ONLY_|TypedSecret/.test(masked)); assert.match(masked, /&lt;PSK&gt; placeholder/);
  // even if a caller passes output that contains secrets, redact replaces them when not opted in
  const leaky = txt(I.buildXlsx(m, I.renderAll(m, { pskOut: true }), { redact: ["EXAMPLE_ONLY_t1_key_1", "EXAMPLE_ONLY_t2_key_2"] }));
  assert.ok(!/EXAMPLE_ONLY_/.test(leaky));
  const shown = txt(I.buildXlsx(m, I.renderAll(m, { pskOut: true }), { pskIncluded: true, redact: [] }));
  assert.match(shown, /EXAMPLE_ONLY_t1_key_1/); assert.match(shown, /INCLUDED in this workbook/);
  assert.match(shown, /Terraform/);
});

test("Excel cells: XML-escaped, long text truncated at the Excel limit", () => {
  const m = model("fortigate", "panos", "off"); const out = I.renderAll(m);
  out.sides[0].gui = ["<&> \"quoted\" " + "x".repeat(40000)];
  const s = unzip(I.buildXlsx(m, out, {}))["xl/worksheets/sheet4.xml"];
  assert.match(s, /&lt;&amp;&gt; &quot;quoted&quot;/); assert.match(s, /truncated/);
  const cell = s.match(/&lt;&amp;&gt;[^<]*/)[0]; assert.ok(cell.length < 32767 + 100);
});

test("backup guidance for every vendor, parsed only where a parser exists", () => {
  for (const v of Object.keys(I.VENDOR_LABELS)) { const g = I.BACKUP_GUIDE[v]; assert.ok(g && g.file && g.how, v); }
  assert.deepEqual(Object.entries(I.BACKUP_GUIDE).filter(([, g]) => g.parsed === true).map(([k]) => k).sort(), ["fortigate", "panorama", "panos"]);
  assert.equal(I.BACKUP_GUIDE.cloud.parsed, "aws");
});

test("docs/CIS.md is generated (npm run docs:cis)", async () => {
  const { build } = await import("../tools/cis-doc.mjs");
  assert.equal(fs.readFileSync(new URL("../docs/CIS.md", import.meta.url), "utf8"), build());
});
