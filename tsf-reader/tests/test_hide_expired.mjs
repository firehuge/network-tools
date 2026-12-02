#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * "Hide expired licenses" (v1.1.0). Synthetic bundles only, written to a temp folder (never committed).
 * Covers: off by default, hides expired licenses + their alerts everywhere (dashboard, findings, health, license list,
 * HTML/CSV exports, Compare), the "N expired licenses hidden" note and "Show them", per-license dismiss,
 * localStorage persistence across page loads, and that dismissals are per device serial.
 */
import { chromium } from "playwright-core";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const PORT = 8771;
const chrome =
  process.env.CHROME_PATH ||
  ["/usr/bin/google-chrome-stable", "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"].find((p) => fs.existsSync(p));

let failed = 0;
const assert = (c, m) => { if (!c) { failed++; console.error("  FAIL:", m); } else console.log("  ok  :", m); };

function startServer() {
  const server = http.createServer((req, res) => {
    const rel = decodeURIComponent((req.url || "/").split("?")[0]);
    const fp = path.join(ROOT, rel === "/" ? "pan-tsf-triage.html" : rel);
    if (!fp.startsWith(ROOT) || !fs.existsSync(fp) || fs.statSync(fp).isDirectory()) { res.writeHead(404); res.end("not found"); return; }
    res.writeHead(200, { "Content-Type": fp.endsWith(".html") ? "text/html; charset=utf-8" : "application/octet-stream" });
    fs.createReadStream(fp).pipe(res);
  });
  return new Promise((resolve) => server.listen(PORT, "127.0.0.1", () => resolve(server)));
}

const bar = (cmd) => `\n${"=".repeat(80)}\n== ${cmd}\n${"=".repeat(80)}\n\n`;
const entry = (feature, expires, expired) => `License entry:\nFeature: ${feature}\nExpires: ${expires}\nExpired: ${expired}\n\n`;
function cli({ serial = "012345678901", licenses }) {
  return [
    "Palo Alto Networks tech support (SYNTHETIC TEST DATA — not a live device)\n",
    bar("show system info"),
    `hostname: lab-tsf-hide
ip-address: 192.0.2.10
netmask: 255.255.255.0
default-gateway: 192.0.2.1
time: Mon Nov 10 12:00:00 2026
uptime: 10 days, 1:00:00
family: 400
model: PA-440
serial: ${serial}
sw-version: 11.1.4
app-version: 8990-9100
app-release-date: 2026/11/08 16:00:00 PDT
av-version: 4920-5510
av-release-date: 2026/11/08 16:00:00 PDT
threat-version: 8990-9100
threat-release-date: 2026/11/08 16:00:00 PDT
wildfire-version: 1105-1200
wildfire-release-date: 2026/11/08 16:00:00 PDT
url-filtering-version: 20261108.40111
url-filtering-release-date: 2026/11/08 00:00:00 PDT
wf-private-version: 0
global-protect-datafile-version: 0
platform-family: 400
operational-mode: normal
system-mode: normal
`,
    bar("request license info"), licenses,
  ].join("");
}
function writeTsf(name, text) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tsf-hide-"));
  const folder = `techsupport_${name}_20261110_120000`;
  const cliDir = path.join(dir, folder, "tmp", "cli");
  fs.mkdirSync(cliDir, { recursive: true });
  fs.writeFileSync(path.join(cliDir, `techsupport_${folder}.txt`), text);
  const tgz = path.join(dir, `${name}.tgz`);
  const r = spawnSync("tar", ["-czf", tgz, "-C", dir, folder], { encoding: "utf8" });
  if (r.status !== 0) throw new Error("tar failed: " + r.stderr);
  return tgz;
}

const ACTIVE = entry("Threat Prevention", "November 10, 2028", "No");
const EXP_URL = entry("PAN-DB URL Filtering", "October 01, 2026", "Yes");
const EXP_WF = entry("WildFire License", "October 15, 2026", "Yes");
const SOON = entry("GlobalProtect Gateway License", "November 20, 2026", "No");   // 10 days after the device clock

const hasT = (r, re) => r.findings.some((f) => re.test(f.title));
const countT = (r, re) => r.findings.filter((f) => re.test(f.title)).length;

async function main() {
  const server = await startServer();
  const browser = await chromium.launch({ executablePath: chrome, args: ["--no-sandbox", "--disable-dev-shm-usage"], headless: true });
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 900 }, acceptDownloads: true });
  const errors = [];
  async function open(file) {
    const page = await ctx.newPage();
    page.on("pageerror", (e) => errors.push(String(e)));
    page.on("console", (m) => { if (m.type() === "error" && !/404|favicon/i.test(m.text())) errors.push(m.text()); });
    await page.goto(`http://127.0.0.1:${PORT}/pan-tsf-triage.html`, { waitUntil: "load" });
    await page.waitForFunction(() => window.__TSF && typeof window.__TSF.loadFiles === "function");
    if (file) {
      await page.locator("#fi").setInputFiles(file);
      await page.waitForFunction(() => window.__TSF && window.__TSF.ready === true, null, { timeout: 120000 });
    }
    return page;
  }
  const rep = (page) => page.evaluate(() => window.__TSF.getReport());
  const ls = (page, k) => page.evaluate((k) => window.localStorage.getItem(k), k);
  async function download(page, fn) {
    const [d] = await Promise.all([page.waitForEvent("download"), page.evaluate(fn)]);
    return fs.readFileSync(await d.path(), "utf8");
  }

  const bundle = writeTsf("hide-a", cli({ licenses: ACTIVE + EXP_URL + EXP_WF + SOON }));
  const bundleOther = writeTsf("hide-b", cli({ serial: "012345678902", licenses: ACTIVE + EXP_URL + EXP_WF + SOON }));
  const bundleClean = writeTsf("hide-c", cli({ licenses: ACTIVE + SOON }));

  // ---- 1. default is off ----
  console.log("\n== off by default ==");
  let page = await open(bundle);
  let r = await rep(page);
  assert(await page.locator("#hide-expired").count() === 1, "toggle exists");
  assert((await page.locator("label:has(#hide-expired)").innerText()).trim() === "Hide expired licenses", "toggle is labeled 'Hide expired licenses'");
  assert(!(await page.locator("#hide-expired").isChecked()), "toggle is unchecked by default");
  assert(r.hideExpired === false && r.hiddenExpiredLicenses.length === 0, "nothing hidden by default");
  assert(countT(r, /^License expired:/) === 2, "both expired-license alerts shown by default, got " + countT(r, /^License expired:/));
  assert(hasT(r, /License expiring soon/), "expiring-soon alert shown");
  assert(await page.locator("#licnote-dash").isHidden(), "no hidden note by default");
  assert(/EXPIRED/.test(r.device["Licenses"]), "device summary lists expired licenses by default");
  const healthOn = r.health;
  const critOn = await page.locator("#pill-c").innerText();
  assert(await ls(page, "tsf.hideExpiredLicenses") === null, "nothing stored in localStorage until the user chooses");
  const csvAll = await download(page, () => window.__TSF.exportCSV(false));
  assert(/License expired: WildFire/.test(csvAll) && /License expired: PAN-DB/.test(csvAll), "CSV export has the expired alerts by default");
  assert(!/expired license/i.test(csvAll.split("\n").filter((l) => l.startsWith('"note"')).join("")), "no note row in the default CSV");

  // ---- 2. turn it on ----
  console.log("\n== hide on ==");
  await page.locator("#hide-expired").check();
  await page.waitForTimeout(200);
  r = await rep(page);
  assert(r.hideExpired === true, "report says hide is on");
  assert(!hasT(r, /^License expired:/), "expired-license alerts removed from findings");
  assert(hasT(r, /License expiring soon/), "expiring-soon alert is NOT hidden");
  assert(r.hiddenExpiredLicenses.length === 2, "2 expired licenses hidden, got " + r.hiddenExpiredLicenses.length);
  assert(r.health === healthOn + 24, `health improves by the two critical alerts (24): ${healthOn} -> ${r.health}`);
  assert((await page.locator("#pill-c").innerText()) !== critOn, "critical count pill changed (" + critOn + " -> " + (await page.locator("#pill-c").innerText()) + ")");
  assert(!/License expired/.test(await page.locator("#topfindings").innerText()), "dashboard top findings have no expired-license alert");
  assert(!/EXPIRED/.test(r.device["Licenses"]) && /2 expired licenses hidden/.test(r.device["Licenses"]), "device summary drops expired licenses and says how many are hidden: " + r.device["Licenses"]);
  const noteDash = await page.locator("#licnote-dash").innerText();
  assert(/2 expired licenses hidden/.test(noteDash) && /WildFire/.test(noteDash), "dashboard note: " + noteDash.replace(/\s+/g, " "));
  await page.evaluate(() => window.__TSF.showTab("findings"));
  assert(/2 expired licenses hidden/.test(await page.locator("#licnote-find").innerText()), "findings tab note");
  assert(!/License expired/.test(await page.locator("#issues").innerText()), "findings list has no expired-license alert");
  await page.evaluate(() => window.__TSF.showTab("system"));
  const licTable = await page.locator("#sysbody table.data", { hasText: "Threat Prevention" }).innerText();
  assert(/Threat Prevention/.test(licTable) && /GlobalProtect Gateway/.test(licTable) && !/PAN-DB|WildFire/.test(licTable), "license table drops the expired rows and keeps the active ones");
  assert(/2 expired licenses hidden/.test(await page.locator("#sysbody .licnote").innerText()), "license section note");
  assert(await ls(page, "tsf.hideExpiredLicenses") === "1", "choice stored in localStorage");
  const csvHidden = await download(page, () => window.__TSF.exportCSV(false));
  assert(!/License expired/.test(csvHidden), "CSV export excludes the expired alerts");
  assert(/"note","no","2 expired licenses hidden"/.test(csvHidden), "CSV export says what was left out");
  const htmlHidden = await download(page, () => window.__TSF.exportHTML(false));
  assert(!/License expired/.test(htmlHidden) && /2 expired licenses hidden/.test(htmlHidden), "HTML report excludes expired alerts and states the count");
  assert(new RegExp(`Health score ${r.health}/100`).test(htmlHidden), "HTML report health score matches the on-screen score");
  await page.close();

  // ---- 3. persistence ----
  console.log("\n== persists across loads ==");
  page = await open(bundle);
  r = await rep(page);
  assert(await page.locator("#hide-expired").isChecked(), "toggle is still on after reloading the page and file");
  assert(!hasT(r, /^License expired:/) && r.hiddenExpiredLicenses.length === 2, "still hidden after reload");
  // other device with same licenses is also affected (global toggle)
  await page.close();
  page = await open(bundleClean);
  r = await rep(page);
  assert(r.hideExpired === true && r.hiddenExpiredLicenses.length === 0, "a device with no expired licenses shows no note");
  assert(await page.locator("#licnote-dash").isHidden(), "no note when nothing is hidden");
  await page.close();

  // ---- 4. show them again ----
  console.log("\n== show them ==");
  page = await open(bundle);
  await page.locator("#licnote-dash button.lic-show").click();
  await page.waitForTimeout(200);
  r = await rep(page);
  assert(countT(r, /^License expired:/) === 2 && r.hiddenExpiredLicenses.length === 0, "Show them restores both alerts");
  assert(!(await page.locator("#hide-expired").isChecked()) && await ls(page, "tsf.hideExpiredLicenses") === "0", "toggle off and stored as off");
  assert(r.health === healthOn, "health back to " + healthOn + ", got " + r.health);
  await page.close();

  // ---- 5. per-license dismiss ----
  console.log("\n== per-license dismiss ==");
  page = await open(bundle);
  await page.evaluate(() => window.__TSF.showTab("findings"));
  const card = page.locator("#issues .issue", { hasText: "License expired: WildFire" });
  assert(await card.locator("button.lic-dismiss").count() === 1, "expired-license card has a 'Hide this license' button");
  assert(await page.locator("#issues .issue", { hasText: "License expiring soon" }).locator("button.lic-dismiss").count() === 0, "expiring-soon card has no dismiss button");
  await card.locator("button.lic-dismiss").click();
  await page.waitForTimeout(200);
  r = await rep(page);
  assert(countT(r, /^License expired:/) === 1 && hasT(r, /License expired: PAN-DB/) && !hasT(r, /License expired: WildFire/), "only the dismissed license's alert is hidden");
  assert(r.hiddenExpiredLicenses.length === 1 && /WildFire/.test(r.hiddenExpiredLicenses[0]), "1 license hidden: " + r.hiddenExpiredLicenses);
  assert(r.hideExpired === false, "global toggle stays off");
  assert(/1 expired license hidden/.test(await page.locator("#licnote-find").innerText()), "note uses the singular");
  await page.close();
  page = await open(bundle);
  r = await rep(page);
  assert(r.hiddenExpiredLicenses.length === 1, "dismissal persists after reload");
  await page.close();
  page = await open(bundleOther);
  r = await rep(page);
  assert(r.hiddenExpiredLicenses.length === 0 && countT(r, /^License expired:/) === 2, "dismissal does not hide the same license on a different device serial");
  await page.close();
  page = await open(bundle);
  await page.locator("#hide-expired").check();
  assert((await rep(page)).hiddenExpiredLicenses.length === 2, "toggle on hides all expired licenses on top of a dismissal");
  await page.locator("#hide-expired").uncheck();
  assert((await rep(page)).hiddenExpiredLicenses.length === 1, "toggle off leaves the dismissal in place");
  await page.locator("#licnote-dash button.lic-show").click();
  r = await rep(page);
  assert(r.hiddenExpiredLicenses.length === 0 && countT(r, /^License expired:/) === 2, "Show them clears the dismissal for this device");
  await page.close();

  // ---- 6. compare ----
  console.log("\n== compare ==");
  page = await open(bundleClean);                       // before: no expired licenses
  await page.locator("#fi2").setInputFiles(bundle);     // after: two expired
  await page.waitForFunction(() => window.__TSF.compareReport() !== null, null, { timeout: 60000 });
  let cmp = await page.evaluate(() => window.__TSF.compareReport());
  const addedExp = (c) => c.findings.added.filter((f) => /^License expired:/.test(f.title)).length;
  assert(addedExp(cmp) === 2, "compare lists the new expired-license findings when not hidden, got " + addedExp(cmp));
  await page.locator("#hide-expired").check();
  await page.waitForTimeout(200);
  cmp = await page.evaluate(() => window.__TSF.compareReport());
  assert(addedExp(cmp) === 0, "compare drops hidden expired-license findings after the toggle");
  assert(cmp.health.after > 0 && cmp.licenses.length >= 2, "compare health recomputed and the license-changes table stays complete (" + cmp.licenses.length + " changes)");
  await page.locator("#hide-expired").uncheck();
  await page.waitForTimeout(200);
  cmp = await page.evaluate(() => window.__TSF.compareReport());
  assert(addedExp(cmp) === 2, "compare shows them again when turned off");
  await page.close();

  assert(errors.length === 0, "no page errors (" + errors.join(" | ") + ")");
  await browser.close();
  server.close();
  console.log(failed ? `\n${failed} FAILED` : "\nALL PASSED");
  process.exit(failed ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
