import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { parseFortiTree, tokenizeLine } from "../src/parsers/fortios-tree.js";
import * as fortigate from "../src/parsers/fortigate.js";
import { validateIR } from "../src/core/ir.js";
import { convert, detectVendor } from "../src/core/registry.js";
import { summarize } from "../src/core/report.js";

const fx = fs.readFileSync(new URL("./fixtures/fortigate/synthetic-multivdom.conf", import.meta.url), "utf8");

test("tokenizer handles quotes and escapes", () => {
  assert.deepEqual(tokenizeLine('set comment "a \\"b\\" c" x'), ["set", "comment", 'a "b" c', "x"]);
});
test("tree parses multi-line quoted values as one setting", () => {
  const t = parseFortiTree('config x\n edit "a"\n  set cert "line1\nline2"\n next\nend\n');
  assert.equal(t.children[0].children[0].settings.cert[0], "line1\nline2");
});
test("detects FortiGate and splits VDOMs", () => {
  assert.equal(detectVendor(fx), "fortigate");
  const ir = fortigate.parse(fx);
  assert.deepEqual(validateIR(ir), []);
  assert.deepEqual(ir.contexts.map((c) => [c.name, c.kind]), [["root", "vdom"], ["LAB2", "vdom"]]);
  assert.equal(ir.source.version, "7.2.10");
});
test("unparsed sections and odd objects are reported, never dropped", () => {
  const ir = fortigate.parse(fx);
  assert.ok(ir.findings.some((f) => f.ref === "WEIRD_MASK" && f.severity === "warning"));
  assert.equal(ir.source.hostname, "FCT-SYNTH-01");
});
test("FortiGate -> PAN-OS: every address accounted for in the report", () => {
  const { ir, text, report } = convert(fx, "fortigate", "panos");
  const parsed = ir.contexts.reduce((n, c) => n + c.addresses.length, 0);
  const row = summarize(report).find((r) => r.section === "addresses");
  assert.equal(row.total, parsed);
  assert.match(text, /^set vsys vsys1 address NET_LAN ip-netmask 10\.10\.10\.0\/24$/m);
  assert.match(text, /^set vsys vsys2 address NET_LAB2 ip-netmask 172\.16\.20\.0\/24$/m);
  assert.match(text, /address "Bad Name_With_Chars" ip-netmask/);
  assert.match(text, /^set vsys vsys2 display-name LAB2$/m);
  assert.ok(report.bySection.addresses.items.some((i) => i.ref === "WEIRD_MASK" && i.confidence === "unsupported"));
  assert.ok(report.bySection.addresses.items.some((i) => i.ref === "GEO_US" && i.confidence === "approximate"));
});
