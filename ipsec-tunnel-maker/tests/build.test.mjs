import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
const html = fs.readFileSync(new URL("../ipsec-tunnel-maker.html", import.meta.url), "utf8");
test("strict CSP with hashes and no network", () => {
  const csp = html.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)[1];
  for (const d of ["default-src 'none'", "connect-src 'none'", "form-action 'none'", "object-src 'none'"]) assert.ok(csp.includes(d), d);
  assert.match(csp, /script-src 'sha256-[A-Za-z0-9+/=]+'/);
  assert.ok(!/unsafe-inline|unsafe-eval|https?:/.test(csp));
});
test("single file: no external scripts, styles or links to load", () => {
  assert.ok(!/<script[^>]+src=/i.test(html)); assert.ok(!/<link[^>]+rel="?stylesheet/i.test(html));
  assert.ok(!/\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon/.test(html));
});
test("Help and Dark are the last two header buttons", () => {
  const hdr = html.match(/<header[\s\S]*?<\/header>/)[0];
  const btns = [...hdr.matchAll(/<button[^>]*>([^<]*)<\/button>/g)].map((m) => m[1].trim());
  assert.deepEqual(btns.slice(-2).map((b) => b.replace(/^[^A-Za-z]+/, "")), ["Help", "Dark"]);
});
