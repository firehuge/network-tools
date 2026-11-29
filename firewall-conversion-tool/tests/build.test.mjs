import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
const html = fs.readFileSync(new URL("../firewall-conversion-tool.html", import.meta.url), "utf8");
const pkg = JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url), "utf8"));
test("strict CSP with hashes and no network", () => {
  const csp = html.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)[1];
  for (const d of ["default-src 'none'", "connect-src 'none'", "form-action 'none'", "object-src 'none'"]) assert.ok(csp.includes(d), d);
  assert.ok(!/unsafe-inline|unsafe-eval|https?:/.test(csp));
});
test("single file: no external scripts or styles, no network APIs", () => {
  assert.ok(!/<script[^>]+src=/i.test(html)); assert.ok(!/<link[^>]+rel="?stylesheet/i.test(html));
  assert.ok(!/\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon/.test(html));
});
test("version stamp and latest-version link", () => {
  assert.ok(html.includes(`"${pkg.version}"`) && html.includes(`"${pkg.buildDate}"`));
  assert.ok(html.includes("https://github.com/firehuge/network-tools/tree/main/firewall-conversion-tool"));
  assert.ok(html.includes("Get the latest version"));
});
test("bundled script runs headless and converts the fixture", async () => {
  const vm = await import("node:vm");
  const js = html.match(/<script>([\s\S]*)<\/script>/)[1];
  // expose internals for the smoke test only
  const probe = js.replace(/\n\}\)\(\);\s*$/, "\nglobalThis.__fct = { convert, planInterfaces: panos.planInterfaces };\n})();");
  const ctx = { globalThis: {} }; ctx.globalThis = ctx; vm.createContext(ctx); vm.runInContext(probe, ctx);
  const fx = fs.readFileSync(new URL("./fixtures/fortigate/synthetic-multivdom.conf", import.meta.url), "utf8");
  assert.match(ctx.__fct.convert(fx, "fortigate", "panos").text, /NET_LAN ip-netmask 10\.10\.10\.0\/24/);
  const px = fs.readFileSync(new URL("./fixtures/panos/synthetic-fw.xml", import.meta.url), "utf8");
  assert.match(ctx.__fct.convert(px, "panos", "fortigate").files.firewall, /config firewall vip/);
});
test("fixtures are marked synthetic", () => {
  const root = new URL("./fixtures/", import.meta.url);
  for (const v of fs.readdirSync(root)) { const dir = new URL(`${v}/`, root); for (const f of fs.readdirSync(dir)) assert.match(fs.readFileSync(new URL(f, dir), "utf8").split("\n").slice(0, 3).join("\n"), /SYNTHETIC/, `${v}/${f}`); }
});
