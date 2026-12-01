// SPDX-License-Identifier: Apache-2.0
// Inlines src/ into the single shipped page and stamps the version and build date.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const rd = (f) => fs.readFileSync(path.join(root, "src", f), "utf8");
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
const date = new Intl.DateTimeFormat("en-CA", { timeZone: "America/Chicago", year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date());
const html = rd("template.html")
  .replace("/*@@STYLE@@*/", () => rd("style.css").trim())
  .replace("/*@@ENGINE@@*/", () => rd("engine.cjs").replace(/<\/script/gi, "<\\/script").trim())
  .replace("/*@@APP@@*/", () => rd("app.js").replace(/<\/script/gi, "<\\/script").trim())
  .replace("@@TOOL_VERSION@@", pkg.version)
  .replace("@@BUILD_DATE@@", date);
if (/@@[A-Z_]+@@/.test(html)) throw new Error("unreplaced placeholder");
const out = path.join(root, "crowdstrike-firewall-log-viewer.html");
fs.writeFileSync(out, html);
console.log("built", path.relative(root, out), "v" + pkg.version, date, (html.length / 1024).toFixed(0) + " KB");
