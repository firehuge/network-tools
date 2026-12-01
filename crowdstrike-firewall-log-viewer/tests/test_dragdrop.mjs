/* Drag-and-drop / file-reload regression test. Runs in Firefox AND Chromium (playwright-core).
 * Synthetic samples only. Flows covered:
 *   1. drop a file on the drop zone               -> loads
 *   2. drop a file on the page OUTSIDE the zone    -> default prevented (browser must not open/navigate to the file) and loads
 *   3. load a second file after the first          -> input + drop both still work, no page refresh
 *   4. re-select the SAME file via the file input  -> change fires again and reloads
 *   5. click the zone after a load                 -> the file chooser still opens
 * Env: BROWSERS=firefox,chromium (default both). A missing browser is a FAILURE unless ALLOW_MISSING_BROWSER=1.
 */
import { chromium, firefox } from "playwright-core";
import fs from "node:fs";
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

// ---- per-tool config (edited per repo) ----
/*PRE*/import os from "node:os";
// second synthetic file: a copy of the sample under another name
const copy2 = path.join(os.tmpdir(), "falcon-sample-copy-" + process.pid + ".csv");
fs.copyFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "samples", "falcon-firewall-sample-synthetic.csv"), copy2);
process.on("exit", () => fs.rmSync(copy2, { force: true }));
/*ENDPRE*/
const CFG = /*CFG*/ {
  name: "CrowdStrike Firewall Log Viewer",
  html: "crowdstrike-firewall-log-viewer.html",
  dropSel: "#drop",
  inputSel: "#fi",
  openSel: "#btn-open", // visible control that opens the picker (the drop box is hidden once a file is loaded)
  samples: ["samples/falcon-firewall-sample-synthetic.csv", copy2],
  // true once the named file is loaded and shown
  loaded: (name) => !document.querySelector("#app").hidden && !!window.__csfw.files && window.__csfw.files.includes(name),
  // forget the loaded file so a reload of the same file is observable
  clear: () => { window.__csfw.files = []; },
} /*ENDCFG*/;
// -------------------------------------------

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(here, "..");
const url = "file://" + path.join(root, CFG.html);
const files = CFG.samples.map((s) => (path.isAbsolute(s) ? s : path.join(root, s)));
const wanted = (process.env.BROWSERS || "firefox,chromium").split(",");
const launchers = { firefox, chromium };
// Prefer an installed Chrome/Chromium (like the other tests in this repo); fall back to Playwright's bundled Chromium.
const sysChrome = process.env.CHROME_PATH || ["/usr/bin/google-chrome-stable", "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"].find((p) => fs.existsSync(p));
let failed = 0;
const ok = (c, m) => { if (!c) { failed++; console.error("  FAIL:", m); } else console.log("  ok  :", m); };

// Build a DataTransfer carrying a real File and fire dragenter/dragover/drop at `selector`.
// Returns whether each event's default action was prevented (if not, a real browser navigates to the file).
async function dropFile(page, selector, file) {
  const b64 = fs.readFileSync(file).toString("base64");
  return page.evaluate(async ({ selector, name, b64 }) => {
    const bin = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    const dt = new DataTransfer();
    dt.items.add(new File([bin], name));
    const target = selector === "body" ? document.body : document.querySelector(selector);
    const res = {};
    for (const type of ["dragenter", "dragover", "drop"]) {
      const ev = new DragEvent(type, { bubbles: true, cancelable: true, dataTransfer: dt });
      target.dispatchEvent(ev);
      res[type] = ev.defaultPrevented;
    }
    return res;
  }, { selector, name: path.basename(file), b64 });
}
const loadedOk = async (page, name, msg) => {
  try { await page.waitForFunction(CFG.loaded, name, { timeout: 15000 }); ok(true, msg); }
  catch { ok(false, msg + " (timed out)"); }
};
// Click the zone and wait for the native file chooser. NOTE: Playwright's Firefox intermittently stops emitting
// "filechooser" after a few choosers on the same page (reproduced on a bare <input hidden> page with no app code),
// so each page only opens ONE chooser here and the same-file case is covered via the cleared input value.
const openChooser = async (page) => {
  for (let i = 0; i < 4; i++) {
    const [ch] = await Promise.all([page.waitForEvent("filechooser", { timeout: 3000 }).catch(() => null), page.click(CFG.openSel || CFG.dropSel)]);
    if (ch) return ch;
    await page.waitForTimeout(300);
  }
  return null;
};
const reset = async (page) => {
  await page.goto(url);
  await page.waitForSelector(CFG.dropSel);
};

for (const bname of wanted) {
  console.log(`\n===== ${CFG.name} :: ${bname} =====`);
  let browser;
  const launch = () => launchers[bname].launch(bname === "chromium" ? { args: ["--no-sandbox"], executablePath: sysChrome } : {});
  try {
    try { browser = await launch(); }
    catch (first) {
      // Browser not installed yet (fresh CI runner or box): install Playwright's build once, then retry.
      if (bname === "chromium" && sysChrome) throw first;
      const cli = path.join(path.dirname(createRequire(import.meta.url).resolve("playwright-core/package.json")), "cli.js");
      console.log(`  ${bname} not installed; running: playwright-core install ${bname}`);
      spawnSync(process.execPath, [cli, "install", bname], { stdio: "inherit" });
      browser = await launch();
    }
  }
  catch (e) {
    if (process.env.ALLOW_MISSING_BROWSER === "1") { console.log("  skip:", bname, "not installed"); continue; }
    ok(false, bname + " could not launch: " + String(e.message).split("\n")[0]); continue;
  }
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  const navs = [];
  page.on("framenavigated", (f) => { if (f === page.mainFrame()) navs.push(f.url()); });

  // 1. drop on zone
  await reset(page);
  const r1 = await dropFile(page, CFG.dropSel, files[0]);
  ok(r1.dragover && r1.drop, "drop zone prevents default on dragover+drop");
  await loadedOk(page, path.basename(files[0]), "dropping file 1 on the zone loads it");

  // 3a. second file by drop, no refresh
  const r1b = await dropFile(page, CFG.dropSel, files[1]);
  ok(r1b.drop, "second drop on zone is still handled");
  await loadedOk(page, path.basename(files[1]), "dropping a second file replaces the first without refreshing");

  // 2. drop outside the zone
  await reset(page);
  const r2 = await dropFile(page, "body", files[0]);
  ok(r2.dragover && r2.drop, "dragover/drop OUTSIDE the zone are default-prevented (browser will not open the file in the tab)");
  await loadedOk(page, path.basename(files[0]), "dropping anywhere on the page loads the file");

  // 3b. second file via the file input after a load
  await page.setInputFiles(CFG.inputSel, files[1]);
  await loadedOk(page, path.basename(files[1]), "file input still works after a first load (second file via picker)");

  // 4. click zone after a load -> chooser opens; input value cleared; same file re-selected reloads
  const chooser = await openChooser(page);
  ok(!!chooser, "clicking the zone after a load still opens the file chooser");
  if (chooser) {
    await chooser.setFiles(files[1]);
    await loadedOk(page, path.basename(files[1]), "file 2 loads via the chooser");
    const val = await page.evaluate((s) => { const i = document.querySelector(s); return i ? i.value : null; }, CFG.inputSel);
    ok(val === "", "file input value is cleared after a load, so choosing the SAME file again fires change [value=" + JSON.stringify(val) + "]");
    // 5. the same file again: the cleared value is what lets a real browser fire `change`; blank the view and re-supply it
    await page.evaluate(CFG.clear);
    await page.setInputFiles(CFG.inputSel, files[1]);
    await loadedOk(page, path.basename(files[1]), "re-selecting the same file reloads it");
  }
  const own = errors.filter((e) => !/ResizeObserver/.test(e));
  ok(own.length === 0, "no page errors" + (own.length ? ": " + own.join(" | ") : ""));
  ok(navs.every((u) => u === url || u === "about:blank"), "page never navigated away to the dropped file");
  await browser.close();
}
console.log(failed ? `\n${failed} FAILED` : "\nALL PASSED");
process.exit(failed ? 1 : 0);
