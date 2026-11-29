// Pairwise interoperability: every vendor pair is rendered as one tunnel, pre-checked, and its effective crypto compared with
// the pairwise model in tools/interop.mjs (which also covers the cloud providers). API bodies must parse; generated
// scripts must compile where a checker exists on the box / CI runner.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { execFileSync } from "node:child_process";
import { I, ends, pairs, negotiate, routing, swProposals } from "../tools/interop.mjs";
const fx = (n) => JSON.parse(fs.readFileSync(new URL(`./fixtures/${n}.json`, import.meta.url), "utf8"));
// one side template per end (synthetic or lab fixture), re-addressed per pair
const T = {
  fortigate: fx("sim-junos").sides[0], panos: fx("sim-pan-standalone").sides[1], panorama: fx("sim-pan-panorama").sides[1], scm: fx("sim-pan-scm").sides[1],
  ftd: fx("sim-ftd").sides[1], iosxe: fx("lab-v60-c8kv-chr").sides[0], routeros: fx("lab-v60-forti-chr").sides[1], vyos: fx("lab-v60-forti-vyos").sides[1], pfsense: fx("lab-v60-forti-pf").sides[1],
  junos: fx("sim-junos").sides[1], asa: fx("sim-asa").sides[1], "asa-policy": fx("sim-asa-policy").sides[1], checkpoint: fx("sim-checkpoint").sides[1], sophos: fx("sim-sophos").sides[1],
  sonicwall: fx("sim-sonicwall").sides[1], forcepoint: fx("sim-forcepoint").sides[1], barracuda: fx("sim-barracuda").sides[1], unifi: fx("sim-unifi").sides[1], "unifi-policy": fx("sim-unifi-policy").sides[1], edgerouter: fx("sim-edgerouter").sides[1], "edgerouter-policy": fx("sim-edgerouter-policy").sides[1],
  bigip: fx("lab-v60-f5-forti").sides[1],
};
function model(a, b, routingType, profile) {
  const side = (e, k) => ({ ...structuredClone(T[e.key]), label: `${e.label} ${k ? "B" : "A"}`, underlayIp: `203.0.113.${k + 1}/30`, tunnelIp: `169.254.77.${k + 1}/30`, localNets: [`10.77.${k + 1}.0/24`], testLoopback: null,
    ...(e.key === "panos" || e.key === "panorama" || e.key === "scm" ? { proxyIds: [] } : {}) });
  const m = { version: 1, name: "IOP", profile, natT: false, dpd: true, mgmtNets: [], natExempt: true, existingTunnel: false, routing: { type: routingType, bgp: { asA: 65001, asB: 65002, advertise: true } }, sides: [side(a, 0), side(b, 1)] };
  // a crypto-map ASA needs mirrored selectors: PAN-OS gets proxy IDs, FTD and ASA go policy-based too
  for (const [k, e] of [[0, a], [1, b]]) {
    const o = k ? a : b;
    if (o.policyBased && ["panos", "panorama", "scm"].includes(e.key)) m.sides[k].proxyIds = [{ name: "P1", local: m.sides[k].localNets[0], remote: m.sides[1 - k].localNets[0] }];
    if (o.policyBased && e.key === "ftd") m.sides[k].policyBased = true;
  }
  return I.importModel(JSON.stringify(m));
}
const vendorPairs = pairs().filter(([a, b]) => a.kind === "vendor" && b.kind === "vendor");
const EXPECTED_ERRORS = new Set(["asa-bgp-policy", "unifi-bgp-policy", "er-bgp-policy"]);

for (const profile of ["best-practice", "fips"]) {
  test(`interop (${profile}): every vendor pair renders, pre-checks clean, and matches the pairwise model`, () => {
    let n = 0;
    for (const [a, b] of vendorPairs) {
      const neg = negotiate(a, b, profile), rt = routing(a, b);
      for (const routingType of ["static", "bgp"]) {
        if (!neg.ok || rt[routingType] !== "yes") continue;
        const m = model(a, b, routingType, profile);
        const res = I.renderAll(m);
        const errs = res.checks.filter((c) => c.level === "error" && !EXPECTED_ERRORS.has(c.code));
        assert.deepEqual(errs.map((c) => c.code + ": " + c.msg), [], `${a.key} <-> ${b.key} ${routingType}`);
        const eff = I.effectiveCrypto(m);
        assert.equal(eff.ike.enc, neg.ike.enc, `${a.key} <-> ${b.key}: IKE enc`);
        assert.equal(eff.esp.enc, neg.esp.enc, `${a.key} <-> ${b.key}: ESP enc`);
        for (const s of res.sides) assert.ok(!/undefined|NaN|\[object/.test(s.cli + s.gui.join("") + s.api + s.verify + s.rollback), `${a.key} <-> ${b.key}: no undefined`);
        n++;
      }
    }
    assert.ok(n > 250, `rendered ${n} pair/routing combinations`);
  });
}

test("interop model: clouds and limits", () => {
  const E = Object.fromEntries(ends().map((e) => [e.key, e]));
  // Check Point / Sophos / SonicWall / Oracle / IBM / Zscaler / Prisma: phase 1 has no AES-GCM
  for (const [a, b] of [["checkpoint", "fortigate"], ["fortigate", "oci"], ["junos", "zscaler"], ["panos", "prisma"], ["unifi", "fortigate"]]) assert.equal(negotiate(E[a], E[b]).ike.enc, "aes-256-cbc", a + b);
  assert.equal(negotiate(E.unifi, E.fortigate).esp.enc, "aes-256-cbc");
  assert.equal(negotiate(E.unifi, E.routeros).esp.integ, "sha256");
  assert.equal(negotiate(E.edgerouter, E.aws).ike.enc, "aes-256-gcm");
  assert.equal(negotiate(E.junos, E.aws).ike.enc, "aes-256-gcm");
  // GCP HA VPN: BGP only, fixed lifetimes; Zscaler: static only, SHA-256 PRF with DH 20
  assert.match(routing(E.junos, E.gcp).static, /^no/); assert.equal(routing(E.junos, E.gcp).bgp, "yes");
  assert.equal(negotiate(E.junos, E.gcp).ike.life, 36000); assert.equal(negotiate(E.junos, E.gcp).esp.life, 10800);
  assert.match(routing(E.fortigate, E.zscaler).bgp, /^no/); assert.equal(negotiate(E.fortigate, E.zscaler).ike.integ, "sha256");
  // crypto-map ASA: no BGP; only peers that can narrow selectors
  assert.match(routing(E["asa-policy"], E.panos).bgp, /^no/);
  assert.ok(negotiate(E["asa-policy"], E.panos).ok); assert.ok(negotiate(E["asa-policy"], E.azure).ok); assert.ok(!negotiate(E["asa-policy"], E.junos).ok);
  assert.ok(negotiate(E["unifi-policy"], E.panos).ok); assert.ok(!negotiate(E["unifi-policy"], E.junos).ok);
  assert.match(routing(E["unifi-policy"], E.panos).bgp, /^no/);
  assert.equal(swProposals(negotiate(E.fortigate, E.panos)).ike, "aes256gcm16-prfsha384-ecp384");
});

// JSON bodies: one-line objects or pretty blocks that open with "{" / "[" at column 0 and close at column 0
function jsonBodies(api) {
  const out = [], L = api.split("\n");
  for (let k = 0; k < L.length; k++) {
    if (/^\s*\{.*\}\s*$|^\s*\[.*\]\s*$/.test(L[k])) out.push(L[k]);
    else if (/^[{[]$/.test(L[k])) { const close = L[k] === "{" ? "}" : "]"; let j = k; while (j < L.length && L[j] !== close) j++; out.push(L.slice(k, j + 1).join("\n")); k = j; }
  }
  return out;
}
// XML: runs of lines that start with "<" (placeholders such as <PSK> or <firewall> excluded)
function xmlBlocks(api) {
  const out = []; let cur = [];
  for (const l of api.split("\n").concat([""])) {
    if ((/^\s*<[A-Za-z?/]/.test(l) && !/^\s*<[A-Za-z -]+>\s*$/.test(l) && !/^\s*<(PSK|firewall)/.test(l)) || (cur.length && /^\s+\S/.test(l))) cur.push(l); else { if (cur.length) out.push(cur.join("\n")); cur = []; }
  }
  return out;
}
let PY = false; try { execFileSync("python3", ["--version"]); PY = true; } catch { /* no python on this runner */ }
test("syntax: API bodies parse, XML is well formed, smc-python compiles", () => {
  const all = fs.readdirSync(new URL("./fixtures/", import.meta.url)).filter((f) => f.startsWith("sim-"));
  let json = 0; const xml = [];
  for (const f of all) {
    const res = I.renderAll(I.importModel(JSON.stringify(fx(f.replace(/\.json$/, "")))));
    for (const s of res.sides) {
      for (const b of jsonBodies(s.api)) { assert.doesNotThrow(() => JSON.parse(b), `${f}: ${b.slice(0, 80)}`); json++; }
      xml.push(...xmlBlocks(s.api).map((x) => [f, x]));
    }
  }
  assert.ok(json > 100, `checked ${json} JSON bodies`);
  assert.ok(xml.length >= 4, `found ${xml.length} XML blocks`);
  if (!PY) return;
  for (const [f, x] of xml) execFileSync("python3", ["-c", "import sys,xml.etree.ElementTree as E; E.fromstring('<root>'+sys.stdin.read()+'</root>')"], { input: x.replace(/\(paste[^)]*\)/, "") });
  for (const f of ["sim-forcepoint", "sim-forcepoint-bgp"]) {
    const cli = I.renderAll(I.importModel(JSON.stringify(fx(f)))).sides[1].cli;
    execFileSync("python3", ["-c", "import ast,sys; ast.parse(sys.stdin.read())"], { input: cli.replace(/<([^>]+)>/g, "PLACEHOLDER") });
  }
});
