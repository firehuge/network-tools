#!/usr/bin/env node
// Build ipsec-tunnel-maker.html: inline style and script, pin them with CSP hashes, refuse network APIs.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const src = (f) => fs.readFileSync(path.join(ROOT, "src", f), "utf8");
const css = src("style.css");
const js = [src("core.js"), src("vendors.js"), src("bigip.js"), src("panmgmt.js"), src("ubiquiti.js"), src("cloud.js"), src("cis.js"), src("xlsx.js"), src("importguide.js"), src("gallery-data.js"), src("gallery.js"), src("samples.js"), src("app.js")].join("\n");

const BANNED = [/\bfetch\s*\(/, /XMLHttpRequest/, /WebSocket/, /EventSource/, /sendBeacon/, /importScripts/, /serviceWorker/, /\bimport\s*\(/, /\beval\s*\(/, /new\s+Function\s*\(/, /document\.cookie/, /\.innerHTML\s*=/];
for (const re of BANNED) if (re.test(js)) { console.error(`assemble: banned API in script: ${re}`); process.exit(1); }
if (/<\/script/i.test(js)) { console.error("assemble: script contains </script"); process.exit(1); }

const h = (s) => "sha256-" + crypto.createHash("sha256").update(s, "utf8").digest("base64");
const csp = `default-src 'none'; script-src '${h(js)}'; style-src '${h(css)}'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'`;
let html = src("template.html");
html = html.replace("<!--CSP-->", `<meta http-equiv="Content-Security-Policy" content="${csp}">`);
html = html.replace("/*STYLE*/", () => css).replace("/*SCRIPT*/", () => js);
if (/style="/.test(html)) { console.error("assemble: inline style attribute would be blocked by CSP"); process.exit(1); }
fs.writeFileSync(path.join(ROOT, "ipsec-tunnel-maker.html"), html);
console.log(`assemble: wrote ipsec-tunnel-maker.html (${html.length} bytes)`);
