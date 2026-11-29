// Golden tests: every lab fixture and built-in sample renders byte-for-byte the reviewed output in tests/golden/.
// Regenerate after an intended change with: npm run golden:update (then review the diff).
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const I = require("../src/core.js");
const SAMPLES = require("../src/samples.js");
const DIR = path.join(path.dirname(new URL(import.meta.url).pathname), "golden");
const FIX = path.join(path.dirname(new URL(import.meta.url).pathname), "fixtures");

function doc(name, model) {
  const r = I.renderAll(model);
  const parts = [`# ${name}`, `# crypto: ${JSON.stringify(r.crypto.ike)} ${JSON.stringify(r.crypto.esp)}`, ...r.crypto.notes.map((n) => "# " + n), ""];
  r.sides.forEach((s, i) => {
    parts.push(`==================== side ${i}: ${s.title}`, "---- cli", s.cli, "---- gui", ...s.gui.map((g, k) => `${k + 1}. ${g}`), "---- api", s.api || "(none)",
      ...(s.terraform ? ["---- terraform", s.terraform] : []), "---- verify", s.verify, "---- rollback", s.rollback, "---- notes", ...(s.notes || []), "");
  });
  parts.push("==================== pre-checks", ...r.checks.map((c) => `${c.level} ${c.code}: ${c.msg}${c.fix ? " | fix: " + c.fix : ""}`), "");
  return parts.join("\n");
}
const cases = [
  ...fs.readdirSync(FIX).filter((f) => f.endsWith(".json")).sort().map((f) => [f.replace(/\.json$/, ""), I.importModel(fs.readFileSync(path.join(FIX, f), "utf8"))]),
  ...Object.entries(SAMPLES).map(([k, v]) => ["sample-" + k, I.importModel(JSON.stringify(v.model))]),
];
for (const [name, model] of cases) {
  test(`golden: ${name}`, () => {
    const got = doc(name, model);
    const file = path.join(DIR, name + ".txt");
    if (process.env.UPDATE_GOLDEN) { fs.mkdirSync(DIR, { recursive: true }); fs.writeFileSync(file, got); return; }
    assert.ok(fs.existsSync(file), `missing golden file ${file}; run npm run golden:update`);
    assert.equal(got, fs.readFileSync(file, "utf8"));
  });
}
test("golden output never contains a real PSK", () => {
  for (const [, model] of cases) for (const s of I.renderAll(model).sides) {
    const all = [s.cli, s.api].join("\n");
    assert.ok(!/psksecret (?!<PSK>)\S/.test(s.cli), "Forti psksecret must be the placeholder");
    assert.ok(!/ENC [A-Za-z0-9+/=]{8,}/.test(all));
  }
});
