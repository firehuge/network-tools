/* Check the shipped page shows a version stamp and a plain link to the public repo. */
import fs from "fs";
import path from "path";
import assert from "assert";
import { fileURLToPath } from "url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
const htmlPath = path.join(root, "pan-physical-upgrade.html");
const html = fs.readFileSync(htmlPath, "utf8");
const latest = "https://github.com/firehuge/network-tools/tree/main/pan-physical-upgrade";

assert(pkg.version, "package.json must have a version");
assert(html.includes("Get the latest version"), "page must include Get the latest version");
assert(html.includes(latest), "page must link to the public folder");
assert(html.includes("v" + pkg.version), "page must show package.json version");
assert(/built \d{4}-\d{2}-\d{2}/.test(html), "page must show a build date");
assert(!html.includes("@@TOOL_VERSION@@") && !html.includes("@@BUILD_DATE@@"), "page must be stamped");
const helpIdx = html.indexOf('id="help"');
assert(helpIdx >= 0, "help panel present");
const helpEnd = html.indexOf("</section>", helpIdx);
const help = html.slice(helpIdx, helpEnd < 0 ? undefined : helpEnd);
assert(help.includes("Get the latest version"), "Help includes a Get the latest version topic");
assert(!/fetch\s*\(\s*['"]https:\/\/github\.com/.test(html), "must not fetch the GitHub URL");
console.log("ok latest-version stamp in", path.basename(htmlPath), "v" + pkg.version);
