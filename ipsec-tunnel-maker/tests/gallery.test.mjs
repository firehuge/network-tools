// Every gallery preset renders; examples/ and src/gallery-data.js stay in sync with the generator.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const I = require("../src/core.js");
const G = require("../src/gallery.js");

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const thisFile = fileURLToPath(import.meta.url);

// Documentation / lab ranges that must never appear in gallery output.
// Private name markers are not hardcoded here; see loadScrubTerms().
const LAB_RANGE = /192\.168\.(60|50|1)\./;

/** Load optional private scrub terms (same source as public_guard). Absent in public CI. */
function loadScrubTerms() {
  const candidates = [];
  if (process.env.PUBLIC_GUARD_TERMS) candidates.push(process.env.PUBLIC_GUARD_TERMS);
  candidates.push(path.join(os.homedir(), ".public-guard-terms"));
  for (const p of candidates) {
    let text;
    try {
      text = fs.readFileSync(p, "utf8");
    } catch {
      continue;
    }
    const pats = text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#"))
      .map((l) => new RegExp(l, "i"));
    if (pats.length) return pats;
  }
  return null;
}

function assertScrubbed(blob, id) {
  assert.ok(!LAB_RANGE.test(blob), `${id}: lab range`);
  const terms = loadScrubTerms();
  if (!terms) return;
  for (const re of terms) {
    assert.ok(!re.test(blob), `${id}: scrub`);
  }
}

test("gallery catalog is sorted by first device, then second, and has both filters", () => {
  const all = G.catalog();
  assert.ok(all.length > 400, `expected a preset per supported pair, got ${all.length}`);
  const sorted = G.sorted();
  for (let i = 1; i < sorted.length; i++) {
    const a = sorted[i - 1], b = sorted[i];
    const ka = a.aLabel + "\0" + a.bLabel + "\0" + (a.sort || "") + a.id;
    const kb = b.aLabel + "\0" + b.bLabel + "\0" + (b.sort || "") + b.id;
    assert.ok(ka.localeCompare(kb) <= 0, `out of order: ${a.id} then ${b.id}`);
  }
  const first = G.firstDevices();
  const second = G.secondDevices();
  assert.ok(first.includes("FortiGate") && first.includes("F5 BIG-IP") && first.includes("UniFi Gateway"));
  assert.ok(second.includes("AWS Site-to-Site VPN") && second.includes("Zscaler ZIA IPsec"));
  const onlyFg = G.filter(null, { first: "FortiGate" });
  assert.ok(onlyFg.length && onlyFg.every((p) => p.aLabel === "FortiGate"));
  const both = G.filter(null, { first: "FortiGate", second: "VyOS" });
  assert.ok(both.length >= 2 && both.every((p) => p.aLabel === "FortiGate" && p.bLabel === "VyOS"));
  const q = G.filter(null, { q: "ikev1" });
  assert.ok(q.length >= 5 && q.every((p) => `${p.scenario} ${p.ikeVersion}`.toLowerCase().includes("ikev1")));
  const cis = G.filter(null, { q: "cis l2" });
  assert.ok(cis.length >= 1);
  for (const p of all) {
    assert.ok(p.status === "Lab-tested" || p.status === "Lab-tested: FAIL" || p.status === "Simulated only" || p.status === "Simulated only: FAIL", p.id + " " + p.status);
    assert.ok(Array.isArray(p.limitations));
  }
});

test("every gallery preset renders both sides without undefined", () => {
  let n = 0;
  for (const p of G.catalog()) {
    const m = G.modelOf(p);
    const res = I.renderAll(m);
    assert.equal(res.sides.length, 2, p.id);
    for (const s of res.sides) {
      const blob = (s.cli || "") + (Array.isArray(s.gui) ? s.gui.join("") : (s.gui || "")) + (s.api || "") + (s.verify || "");
      assert.ok(!/undefined|NaN|\[object Object\]/.test(blob), `${p.id}: dirty output`);
      assert.ok((s.cli && s.cli.length > 40) || (Array.isArray(s.gui) && s.gui.length >= 3), `${p.id}: empty side`);
      assertScrubbed(blob, p.id);
    }
    assert.equal(m.ikeVersion || "ikev2", p.ikeVersion);
    assert.equal(m.routing.type, p.routing);
    n++;
  }
  assert.equal(n, G.catalog().length);
});

test("examples/ and gallery-data.js are current (npm run docs:gallery)", () => {
  const r = spawnSync(process.execPath, ["tools/gallery-presets.mjs", "--check"], { cwd: root, encoding: "utf8" });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});

test("scrub terms are read from PUBLIC_GUARD_TERMS or ~/.public-guard-terms, not hardcoded", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "itm-scrub-"));
  const f = path.join(dir, "terms");
  fs.writeFileSync(f, "# comment\nZzUniqueScrubTokenY\n");
  const prev = process.env.PUBLIC_GUARD_TERMS;
  process.env.PUBLIC_GUARD_TERMS = f;
  try {
    const pats = loadScrubTerms();
    assert.ok(pats && pats.length >= 1);
    assert.ok(pats.some((re) => re.test("prefix ZzUniqueScrubTokenY suffix")));
    assert.ok(pats.every((re) => !re.test("clean documentation text")));
  } finally {
    if (prev === undefined) delete process.env.PUBLIC_GUARD_TERMS;
    else process.env.PUBLIC_GUARD_TERMS = prev;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("this test file does not embed private scrub terms", () => {
  const terms = loadScrubTerms();
  if (!terms) return;
  const src = fs.readFileSync(thisFile, "utf8");
  for (const re of terms) {
    assert.ok(!re.test(src), "gallery.test.mjs must not hardcode a private scrub term");
  }
});
