#!/usr/bin/env node
// Build firewall-conversion-tool.html: bundle the ES modules in dependency order into one inline script,
// embed the static catalog, pin script/style with CSP hashes, refuse network APIs.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const rd = (f) => fs.readFileSync(path.join(ROOT, f), "utf8");
const pkg = JSON.parse(rd("package.json"));

// Order matters: dependencies first. Every module shares one scope, so exported names must be unique
// except where listed as namespace imports (`import * as x`), which become objects below.
const MODULES = ["src/core/version.js", "src/core/ir.js", "src/core/verification.js", "src/core/limits.js", "src/core/report.js", "src/core/names.js", "src/core/catalog.js", "src/core/xml.js", "src/core/addrmath.js", "src/core/panos-xml.js", "src/core/lower.js",
  "src/parsers/fortios-tree.js", "src/parsers/fortigate.js", "src/parsers/panos.js", "src/parsers/asa.js", "src/parsers/ftd.js", "src/parsers/srx.js", "src/parsers/checkpoint.js", "src/parsers/sophos.js", "src/parsers/sonicwall.js", "src/parsers/forcepoint.js", "src/parsers/barracuda.js", "src/parsers/mikrotik.js", "src/parsers/vyos.js", "src/parsers/edgeos.js", "src/parsers/pfsense.js", "src/parsers/unifi.js", "src/emitters/panos-set.js", "src/emitters/fortios.js", "src/emitters/asa.js", "src/emitters/mikrotik.js", "src/emitters/vyos.js", "src/emitters/pfsense.js", "src/emitters/edgeos.js", "src/emitters/unifi.js", "src/core/registry.js", "src/ui/app.js"];

function bundle() {
  const parts = []; const nsWrapped = new Map();
  for (const f of MODULES) if (/import \* as/.test(rd(f))) for (const m of rd(f).matchAll(/import \* as (\w+) from "([^"]+)"/g)) nsWrapped.set(path.join(path.dirname(f), m[2]), m[1]);
  for (const f of MODULES) {
    let code = rd(f).replace(/^import [^;]+;\s*$/gm, "");
    if (nsWrapped.has(f)) {
      // Namespace module: wrap in an IIFE returning its exports so `fortigate.parse` etc. work.
      const names = [...code.matchAll(/^export (?:const|function|let) (\w+)/gm)].map((m) => m[1]);
      const ns = nsWrapped.get(f);
      code = `const ${ns} = (() => {\n${code.replace(/^export /gm, "")}\nreturn { ${names.join(", ")} };\n})();`;
    } else code = code.replace(/^export /gm, "");
    parts.push(`// ---- ${f}\n${code}`);
  }
  return parts.join("\n");
}

let js = `"use strict";\nconst CATALOG = ${JSON.stringify(JSON.parse(rd("catalog/models.json")))};\n` + bundle();
js = js.replace(/__VERSION__/g, pkg.version).replace(/__BUILD_DATE__/g, pkg.buildDate);
js = `(() => {\n${js}\n})();`;
const css = rd("src/ui/style.css");

const BANNED = [/\bfetch\s*\(/, /XMLHttpRequest/, /WebSocket/, /EventSource/, /sendBeacon/, /importScripts/, /serviceWorker/, /\bimport\s*\(/, /\beval\s*\(/, /new\s+Function\s*\(/, /document\.cookie/, /\.innerHTML\s*=/];
for (const re of BANNED) if (re.test(js)) { console.error(`assemble: banned API in script: ${re}`); process.exit(1); }
if (/<\/script/i.test(js)) { console.error("assemble: script contains </script"); process.exit(1); }

const h = (s) => "sha256-" + crypto.createHash("sha256").update(s, "utf8").digest("base64");
const csp = `default-src 'none'; script-src '${h(js)}'; style-src '${h(css)}'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'`;
let html = rd("src/ui/template.html");
html = html.replace("<!--CSP-->", `<meta http-equiv="Content-Security-Policy" content="${csp}">`);
html = html.replace("/*STYLE*/", () => css).replace("/*SCRIPT*/", () => js);
if (/style="/.test(html)) { console.error("assemble: inline style attribute would be blocked by CSP"); process.exit(1); }
fs.writeFileSync(path.join(ROOT, "firewall-conversion-tool.html"), html);
console.log(`assemble: wrote firewall-conversion-tool.html (${html.length} bytes)`);
