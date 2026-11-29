// Simulate every distinct parameter set the pairwise model produces (all vendor + cloud pairs, best-practice and FIPS):
// strongSwan <-> strongSwan in network namespaces with exactly those proposals and lifetimes, route-based (XFRM interfaces,
// static routes and eBGP via FRR) and policy-based (narrowed selectors, for crypto-map ASA pairs). Writes
// docs/testing/sim-results.json. Needs root (namespaces): sudo node tools/sim/run-sim.mjs
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { pairs, negotiate, swProposals } from "../interop.mjs";
const sets = new Map();
for (const [a, b] of pairs()) for (const profile of ["best-practice", "fips"]) {
  const n = negotiate(a, b, profile); if (!n.ok) continue;
  const p = swProposals(n), mode = a.policyBased || b.policyBased ? "policy" : "route";
  const k = `${p.key}|${mode}`;
  if (!sets.has(k)) sets.set(k, { ...p, mode, pairs: 0 });
  sets.get(k).pairs++;
}
const ver = (c, a) => { try { return execFileSync(c, a, { encoding: "utf8" }).split("\n")[0].trim(); } catch { return "unknown"; } };
const out = { date: new Date().toLocaleDateString("en-CA"), strongswan: ver("/usr/lib/ipsec/charon", ["--version"]), frr: ver("/usr/lib/frr/bgpd", ["--version"]).replace(/^bgpd version /, "FRR "), kernel: ver("uname", ["-r"]), runs: [] };
for (const s of sets.values()) for (const rt of s.mode === "policy" ? ["static"] : ["static", "bgp"]) {
  const line = execFileSync(new URL("./sim-pair.sh", import.meta.url).pathname, [s.ike, s.esp, String(s.ikeLife), String(s.espLife), s.mode, rt], { encoding: "utf8" }).trim().split("\n").pop();
  const r = JSON.parse(line); r.pass = r.ikeEstablished && r.childInstalled && r.pingLanToLan && (rt === "static" || r.bgpRouteLearned === true);
  r.pairsUsingThisSet = s.pairs; out.runs.push(r);
  console.log(r.pass ? "PASS" : "FAIL", s.ike, s.esp, s.ikeLife, s.espLife, s.mode, rt);
}
fs.writeFileSync(new URL("../../docs/testing/sim-results.json", import.meta.url), JSON.stringify(out, null, 2) + "\n");
