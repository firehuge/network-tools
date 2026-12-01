/* SPDX-License-Identifier: Apache-2.0 */
/* The shipped page must show a version stamp and a plain link to the public repo, and never fetch it. */
import fs from "node:fs";
import path from "node:path";
import assert from "node:assert";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
const htmlPath = path.join(root, "crowdstrike-firewall-log-viewer.html");
const html = fs.readFileSync(htmlPath, "utf8");
const latest = "https://github.com/firehuge/network-tools/tree/main/crowdstrike-firewall-log-viewer";

assert(pkg.version, "package.json must have a version");
assert(html.includes("Get the latest version"), "page must include Get the latest version");
assert(html.includes(latest), "page must link to the public folder");
assert(html.includes("v" + pkg.version), "page must show package.json version");
assert(/built \d{4}-\d{2}-\d{2}/.test(html), "page must show a build date");
assert(!html.includes("@@TOOL_VERSION@@") && !html.includes("@@BUILD_DATE@@"), "page must be stamped");
const helpIdx = html.indexOf('id="help"');
const help = html.slice(helpIdx, html.indexOf("</section>", helpIdx));
assert(help.includes("Get the latest version"), "Help includes a Get the latest version topic");
assert(!/fetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource|importScripts/.test(html.replace(/<!--[\s\S]*?-->/g, "")), "page must not use any network API");
assert(!/\bsrc=["']https?:|\bhref=["'](?!https:\/\/github\.com\/firehuge\/network-tools)https?:|url\(\s*["']?https?:/.test(html), "no external resources are referenced");
console.log("ok latest-version stamp in", path.basename(htmlPath), "v" + pkg.version);
