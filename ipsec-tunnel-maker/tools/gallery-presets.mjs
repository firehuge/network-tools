// Builds the Examples gallery catalog (src/gallery-data.js), examples/*.txt and examples/README.md.
// Run: node tools/gallery-presets.mjs
// Check: node tools/gallery-presets.mjs --check
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { ends, pairs, negotiate, routing, swProposals } from "./interop.mjs";
import { I } from "./interop.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const lab = JSON.parse(fs.readFileSync(path.join(root, "docs/testing/lab-results.json"), "utf8"));
const sim = JSON.parse(fs.readFileSync(path.join(root, "docs/testing/sim-results.json"), "utf8"));

const ABBR = {
  fortigate: "FG", panos: "PA", panorama: "PANO", scm: "SCM", ftd: "FTD", iosxe: "XE",
  routeros: "ROS", vyos: "VY", pfsense: "PF", junos: "SRX", asa: "ASA", "asa-policy": "ASAp",
  checkpoint: "CP", sophos: "SF", sonicwall: "SW", forcepoint: "FP", barracuda: "BC",
  unifi: "UF", "unifi-policy": "UFp", edgerouter: "ER", "edgerouter-policy": "ERp", bigip: "F5",
  aws: "AWS", azure: "AZ", gcp: "GCP", oci: "OCI", ibm: "IBM", zscaler: "ZIA", prisma: "PR",
};

const labOf = (a, b) => lab.results.find((r) => (r.a === a && r.b === b) || (r.a === b && r.b === a));
const simOf = (n, mode, rt) => {
  if (!n || !n.ok) return null;
  const p = swProposals(n);
  return sim.runs.find((r) => r.ike === p.ike && r.esp === p.esp && r.ikeLife === p.ikeLife && r.espLife === p.espLife && r.mode === mode && r.routing === rt);
};

function statusOf(a, b, rt) {
  const n = negotiate(a, b), L = labOf(a.key, b.key);
  if (L && L[rt] && !/^not verified/.test(L[rt])) {
    const fail = /^FAIL/.test(L[rt]);
    const detail = L[rt].replace(/^(ok|FAIL)\s*/, "").replace(/^\(|\)$/g, "");
    const short = detail && detail !== L[rt] ? detail.slice(0, 160) : "";
    return {
      code: fail ? "LF" : "L",
      status: fail ? "Lab-tested: FAIL" : "Lab-tested",
      statusDetail: [L.date, short].filter(Boolean).join(" — "),
    };
  }
  if (!n.ok) return { code: "N", status: "Not supported", statusDetail: n.issues.join("; ") };
  const r = routing(a, b);
  if (r[rt] !== "yes") return { code: "N", status: "Not supported", statusDetail: r[rt].replace(/^no \(|\)$/g, "") };
  const s = simOf(n, a.policyBased || b.policyBased ? "policy" : "route", rt);
  if (!s) return { code: "S", status: "Simulated only", statusDetail: "parameters; no netns run recorded" };
  return { code: s.pass ? "S" : "SF", status: s.pass ? "Simulated only" : "Simulated only: FAIL", statusDetail: `strongSwan netns ${s.pass ? "passed" : "FAILED"} ${sim.date}` };
}

function limitations(a, b, n, extra) {
  const out = [];
  for (const note of (n && n.notes) || []) out.push(note);
  if (n && n.ts && n.ts !== "0.0.0.0/0 <-> 0.0.0.0/0 (route-based)") out.push("Selectors: " + n.ts);
  if (a.policyBased || b.policyBased) out.push("Policy-based: protected networks must be mirrored on the peer.");
  if (a.key === "ftd" || b.key === "ftd") out.push("FTD eval mode flags AES/AES-GCM as cryptoRestricted; register Export-Controlled Features for production.");
  if (extra) for (const x of extra) if (x && !out.includes(x)) out.push(x);
  // unique, keep short
  const seen = new Set();
  return out.filter((x) => { const k = x.toLowerCase(); if (seen.has(k)) return false; seen.add(k); return true; }).slice(0, 4);
}

function stemFor(aKey, bKey, suffix) {
  const s = `${ABBR[aKey] || aKey}-${ABBR[bKey] || bKey}${suffix ? "-" + suffix : ""}`;
  return s.length <= 14 ? s : s.slice(0, 14);
}

function endRef(e) {
  return { key: e.key, kind: e.kind, vendor: e.kind === "cloud" ? e.key : e.vendor, label: e.label, policyBased: !!e.policyBased };
}

function compareLabels(a, b) { return a.label.localeCompare(b.label) || a.key.localeCompare(b.key); }

function orderPair(a, b) {
  // Cloud / SASE is always side B (the form assumes that).
  if (a.kind === "cloud" && b.kind !== "cloud") return [b, a];
  if (b.kind === "cloud") return [a, b];
  return compareLabels(a, b) <= 0 ? [a, b] : [b, a];
}

function scenarioLabel(p) {
  const bits = [];
  bits.push(p.routing === "bgp" ? "BGP" : "Static");
  if (p.ikeVersion === "ikev1") bits.push("IKEv1");
  else bits.push("IKEv2");
  if (p.cis === "l1") bits.push("CIS L1");
  if (p.cis === "l2") bits.push("CIS L2");
  if (p.profile === "fips") bits.push("FIPS 140-3");
  if (p.ends.some((e) => e.policyBased)) bits.push("policy-based");
  return bits.join(", ");
}

function sortRank(p) {
  const r = p.routing === "static" ? "0" : "1";
  const ike = p.ikeVersion === "ikev1" ? "1" : "0";
  const cis = p.cis === "l2" ? "3" : p.cis === "l1" ? "2" : "0";
  const prof = p.profile === "fips" ? "1" : "0";
  return `${r}${ike}${cis}${prof}`;
}

function makePreset(a, b, opts) {
  const [A, B] = orderPair(a, b);
  const routingType = opts.routing;
  const ikeVersion = opts.ikeVersion || "ikev2";
  const cis = opts.cis || "off";
  const profile = opts.profile || "best-practice";
  const suffix = opts.suffix || (routingType === "bgp" ? "B" : "");
  const id = [A.key, B.key, routingType, ikeVersion !== "ikev2" ? ikeVersion : "", cis !== "off" ? "cis-" + cis : "", profile !== "best-practice" ? profile : ""].filter(Boolean).join("--");
  const st = statusOf(A, B, routingType);
  const n = negotiate(A, B, profile);
  const tags = [routingType, ikeVersion, profile];
  if (cis !== "off") tags.push("cis", "cis-" + cis);
  if (A.kind === "cloud" || B.kind === "cloud") tags.push("cloud", (A.kind === "cloud" ? A.key : B.key));
  if (A.policyBased || B.policyBased) tags.push("policy-based");
  if (["unifi", "unifi-policy", "edgerouter", "edgerouter-policy"].includes(A.key) || ["unifi", "unifi-policy", "edgerouter", "edgerouter-policy"].includes(B.key)) tags.push("ubiquiti");
  if (A.key === "bigip" || B.key === "bigip") tags.push("bigip");
  if (["panos", "panorama", "scm"].includes(A.key) || ["panos", "panorama", "scm"].includes(B.key)) tags.push("pan-management");
  const extra = [];
  if (ikeVersion === "ikev1") extra.push("IKEv1 cannot use AES-GCM for IKE (RFC 5282); IKE degrades to AES-256-CBC.");
  if (cis === "l2") extra.push("CIS L2 PPK on PAN-OS is IKEv2-only. Forti global password-policy / strong-crypto are CIS items; apply them only where appropriate.");
  const p = {
    id, stem: stemFor(A.key, B.key, suffix),
    aKey: A.key, bKey: B.key, aLabel: A.label, bLabel: B.label,
    routing: routingType, ikeVersion, cis, profile,
    ends: [endRef(A), endRef(B)],
    code: st.code, status: st.status, statusDetail: st.statusDetail,
    limitations: limitations(A, B, n, extra),
    tags,
  };
  p.scenario = scenarioLabel(p);
  p.sort = sortRank(p);
  return p;
}

function buildCatalog() {
  const out = [];
  const seen = new Set();
  const add = (p) => { if (seen.has(p.id)) return; seen.add(p.id); out.push(p); };

  for (const [a, b] of pairs()) {
    const n = negotiate(a, b);
    if (!n.ok) continue;
    const rt = routing(a, b);
    for (const routingType of ["static", "bgp"]) {
      if (rt[routingType] !== "yes") continue;
      add(makePreset(a, b, { routing: routingType }));
    }
  }

  // Scenario extras: IKEv1 and CIS on pairs that already have a supported static (or BGP) best-practice preset.
  const byKeys = (ak, bk) => out.find((p) => ((p.aKey === ak && p.bKey === bk) || (p.aKey === bk && p.bKey === ak)) && p.routing === "static" && p.ikeVersion === "ikev2" && p.cis === "off");
  const E = Object.fromEntries(ends().map((e) => [e.key, e]));
  const ikev1Pairs = [
    ["fortigate", "vyos"], ["panos", "vyos"], ["panorama", "iosxe"], ["vyos", "pfsense"], ["routeros", "vyos"],
    ["fortigate", "panos"], ["fortigate", "pfsense"],
  ];
  for (const [ak, bk] of ikev1Pairs) {
    if (!E[ak] || !E[bk]) continue;
    const n = negotiate(E[ak], E[bk]);
    if (!n.ok) continue;
    if (routing(E[ak], E[bk]).static === "yes") add(makePreset(E[ak], E[bk], { routing: "static", ikeVersion: "ikev1", suffix: "V1" }));
  }
  const cisPairs = [
    ["fortigate", "vyos", "l2"], ["fortigate", "panos", "l1"], ["fortigate", "panos", "l2"],
    ["panos", "vyos", "l1"], ["iosxe", "vyos", "l2"], ["fortigate", "iosxe", "l2"],
  ];
  for (const [ak, bk, cis] of cisPairs) {
    if (!E[ak] || !E[bk]) continue;
    if (routing(E[ak], E[bk]).static !== "yes") continue;
    add(makePreset(E[ak], E[bk], { routing: "static", cis, suffix: cis.toUpperCase() }));
  }
  // FIPS as a common scenario (one well-known pair).
  if (E.fortigate && E.panos && negotiate(E.fortigate, E.panos, "fips").ok) {
    add(makePreset(E.fortigate, E.panos, { routing: "static", profile: "fips", suffix: "FP" }));
  }

  out.sort((a, b) => (a.aLabel + "\0" + a.bLabel + "\0" + a.sort + a.id).localeCompare(b.aLabel + "\0" + b.bLabel + "\0" + b.sort + b.id));
  return out;
}

function renderExample(p, model, res) {
  const lines = [];
  lines.push(`# ${p.aLabel} <-> ${p.bLabel} — ${p.scenario}`);
  lines.push(`Status: ${p.status}${p.statusDetail ? " (" + p.statusDetail + ")" : ""}`);
  if (p.limitations.length) {
    lines.push("Limitations:");
    for (const x of p.limitations) lines.push(`- ${x}`);
  }
  lines.push("");
  lines.push("Synthetic documentation addresses only. The PSK is the placeholder <PSK>.");
  lines.push("");
  res.sides.forEach((s, i) => {
    const title = i === 0 ? p.aLabel : p.bLabel;
    lines.push(`## ${title} — CLI`);
    lines.push("");
    lines.push(s.cli || "(no CLI)");
    lines.push("");
    lines.push(`## ${title} — GUI`);
    lines.push("");
    const gui = Array.isArray(s.gui) ? s.gui.join("\n") : (s.gui || "(no GUI)");
    lines.push(gui);
    lines.push("");
    if (s.api && String(s.api).trim()) {
      lines.push(`## ${title} — API`);
      lines.push("");
      lines.push(s.api);
      lines.push("");
    }
    if (s.verify && String(s.verify).trim()) {
      lines.push(`## ${title} — Verify`);
      lines.push("");
      lines.push(s.verify);
      lines.push("");
    }
  });
  return lines.join("\n").replace(/\s+$/, "") + "\n";
}

function readme(catalog) {
  const lines = [];
  lines.push("# IPSEC Tunnel Maker examples");
  lines.push("");
  lines.push("Generated by `node tools/gallery-presets.mjs`. Do not edit by hand. Each file is the tool's output for a built-in gallery preset (both sides). Addresses are documentation ranges only (RFC 5737, 169.254/16, RFC 1918 examples). The pre-shared key is the placeholder `<PSK>`.");
  lines.push("");
  lines.push("In the app, open **Examples** in the header to search and filter the same list, then one-click load a preset into the form.");
  lines.push("");
  lines.push(`Sorted alphabetically by the first device, then the second device, then the scenario. ${catalog.length} presets.`);
  lines.push("");
  lines.push("| First device | Second device | Scenario | Status | File |");
  lines.push("| --- | --- | --- | --- | --- |");
  for (const p of catalog) {
    const file = `${p.id}.txt`;
    const st = p.statusDetail ? `${p.status} (${p.statusDetail.replace(/\|/g, "/")})` : p.status;
    lines.push(`| ${p.aLabel} | ${p.bLabel} | ${p.scenario} | ${st} | [${file}](${file}) |`);
  }
  lines.push("");
  return lines.join("\n");
}

function dataModule(catalog) {
  return "/* Generated by tools/gallery-presets.mjs. Do not edit by hand. */\n"
    + "(function (root, factory) {\n"
    + "  const D = factory();\n"
    + "  if (typeof module === \"object\" && module.exports) module.exports = D; else root.ITM_GALLERY_DATA = D;\n"
    + "})(typeof self !== \"undefined\" ? self : this, function () {\n"
    + "  \"use strict\";\n"
    + "  return " + JSON.stringify(catalog, null, 2) + ";\n"
    + "});\n";
}

const CHECK = process.argv.includes("--check");
const catalog = buildCatalog();
const dataPath = path.join(root, "src/gallery-data.js");
const exDir = path.join(root, "examples");
const readmePath = path.join(exDir, "README.md");

// Write data first so gallery.js can load it, then render examples.
const dataText = dataModule(catalog);
if (!CHECK) fs.writeFileSync(dataPath, dataText);

const require = createRequire(import.meta.url);
const { modelOf } = require("../src/gallery.js");

const files = {};
let renderErrors = 0;
for (const p of catalog) {
  try {
    const model = modelOf(p);
    const res = I.renderAll(model);
    files[p.id + ".txt"] = renderExample(p, model, res);
  } catch (e) {
    renderErrors++;
    console.error("render failed", p.id, e.message || e);
  }
}
if (renderErrors) {
  console.error(renderErrors, "preset(s) failed to render");
  process.exit(1);
}

const readmeText = readme(catalog);

function failIfStale(file, want) {
  const got = fs.existsSync(file) ? fs.readFileSync(file, "utf8") : "";
  if (got !== want) {
    console.error("stale:", path.relative(root, file), "— run: npm run docs:gallery");
    return true;
  }
  return false;
}

if (CHECK) {
  let stale = failIfStale(dataPath, dataText) | failIfStale(readmePath, readmeText);
  const existing = fs.existsSync(exDir) ? fs.readdirSync(exDir).filter((f) => f.endsWith(".txt")).sort() : [];
  const want = Object.keys(files).sort();
  if (existing.join("\n") !== want.join("\n")) {
    console.error("examples/ file list is stale — run: npm run docs:gallery");
    stale = true;
  }
  for (const [name, text] of Object.entries(files)) {
    if (failIfStale(path.join(exDir, name), text)) stale = true;
  }
  if (stale) process.exit(1);
  console.log("gallery examples up to date:", catalog.length, "presets");
  process.exit(0);
}

fs.mkdirSync(exDir, { recursive: true });
for (const f of fs.readdirSync(exDir)) {
  if (f.endsWith(".txt") || f === "README.md") fs.unlinkSync(path.join(exDir, f));
}
fs.writeFileSync(dataPath, dataText);
fs.writeFileSync(readmePath, readmeText);
for (const [name, text] of Object.entries(files)) fs.writeFileSync(path.join(exDir, name), text);
console.log("wrote", catalog.length, "presets,", Object.keys(files).length, "example files");
