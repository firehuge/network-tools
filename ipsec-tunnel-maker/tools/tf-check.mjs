// Renders the Terraform tab for every cloud provider (static and BGP where supported, both profiles) and runs
// `terraform fmt -check` and `terraform init -backend=false` + `terraform validate` on each.
// Needs a terraform binary (TERRAFORM env or PATH) and registry access for init. Not part of `npm test`/CI:
// run `npm run tf:check` locally. Usage: node tools/tf-check.mjs [--fmt-only] [provider...]
import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const ITM = require("../src/core.js");
const TF = process.env.TERRAFORM || "terraform";
const args = process.argv.slice(2), fmtOnly = args.includes("--fmt-only"), only = args.filter((a) => !a.startsWith("--"));
const root = join(process.env.TMPDIR || "/tmp", "itm-tf-check");
rmSync(root, { recursive: true, force: true });
const cache = join(process.env.TMPDIR || "/tmp", "itm-tf-plugin-cache"); mkdirSync(cache, { recursive: true });
const env = { ...process.env, TF_PLUGIN_CACHE_DIR: cache, TF_IN_AUTOMATION: "1", CHECKPOINT_DISABLE: "1" };
const cases = [];
for (const p of Object.keys(ITM.PROVIDERS)) {
  if (only.length && !only.includes(p)) continue;
  const prov = ITM.PROVIDERS[p];
  for (const v of Object.keys(prov.variants)) for (const rt of (p === "gcp" ? (v === "classic" ? ["static"] : ["bgp"]) : prov.routing)) for (const profile of ["best-practice", "fips"]) {
    const m = ITM.defaultModel(); m.profile = profile; m.sides[1] = ITM.cloudSide(p, v); m.routing.type = rt; m.routing.bgp.asB = ITM.cloudAsn(p);
    if (p === "prisma" && rt === "bgp") m.sides[1].tunnels = m.sides[1].tunnels.concat([{ publicIp: "203.0.113.12", inside: "10.255.251.8/30" }]);
    cases.push({ id: `${p}-${v}-${rt}-${profile}`, tf: ITM.renderAll(m).sides[1].terraform });
  }
}
let bad = 0; const validated = new Set();
for (const c of cases) {
  const dir = join(root, c.id); mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "main.tf"), c.tf);
  try { execFileSync(TF, ["fmt", "-check", "-diff"], { cwd: dir, env, stdio: "pipe" }); }
  catch (e) { bad++; console.log(`FMT ${c.id}\n${e.stdout}${e.stderr}`); continue; }
  if (fmtOnly) { console.log(`ok fmt ${c.id}`); continue; }
  try {
    execFileSync(TF, ["init", "-backend=false", "-input=false", "-no-color"], { cwd: dir, env, stdio: "pipe" });
    execFileSync(TF, ["validate", "-no-color"], { cwd: dir, env, stdio: "pipe" });
    validated.add(c.id); console.log(`ok fmt+validate ${c.id}`);
  } catch (e) { bad++; console.log(`VALIDATE ${c.id}\n${e.stdout}${e.stderr}`); }
}
console.log(`${cases.length} Terraform outputs, ${bad} failed.`);
process.exit(bad ? 1 : 0);
