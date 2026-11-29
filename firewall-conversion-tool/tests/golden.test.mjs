// Golden output: synthetic input -> exact expected emitter output. UPDATE_GOLDEN=1 rewrites.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { convert } from "../src/core/registry.js";

const cases = [
  ["fortigate/synthetic-multivdom.conf", "fortigate", "panos", "firewall", "fgt-multivdom.panos.set"],
  ["fortigate/synthetic-multivdom.conf", "fortigate", "panos", "panorama", "fgt-multivdom.panorama.set"],
  ["fortigate/synthetic-full.conf", "fortigate", "panos", "firewall", "fgt-full.panos.set"],
  ["fortigate/synthetic-full.conf", "fortigate", "panos", "panorama", "fgt-full.panorama.set"],
  ["fortigate/synthetic-multivdom-full.conf", "fortigate", "panos", "firewall", "fgt-multivdom-full.panos.set"],
  ["fortigate/synthetic-multivdom-full.conf", "fortigate", "panos", "panorama", "fgt-multivdom-full.panorama.set"],
  ["panos/synthetic-fw.xml", "panos", "fortigate", "firewall", "pan-fw.fortios.conf"],
  ["panos/synthetic-fw.xml", "panos", "panos", "firewall", "pan-fw.panos.set"],
  ["panos/synthetic-fw.xml", "panos", "panos", "panorama", "pan-fw.panorama.set"],
  ["asa/synthetic-asa.cfg", "asa", "panos", "firewall", "asa.panos.set"],
  ["asa/synthetic-asa.cfg", "asa", "panos", "panorama", "asa.panorama.set"],
  ["asa/synthetic-asa.cfg", "asa", "fortigate", "firewall", "asa.fortios.conf"],
  ["ftd/synthetic-ftd.cfg", "ftd", "panos", "firewall", "ftd.panos.set"],
  ["ftd/synthetic-ftd.cfg", "ftd", "panos", "panorama", "ftd.panorama.set"],
  ["ftd/synthetic-ftd.cfg", "ftd", "fortigate", "firewall", "ftd.fortios.conf"],
  ["srx/synthetic-srx.set", "srx", "panos", "firewall", "srx.panos.set"],
  ["srx/synthetic-srx.set", "srx", "panos", "panorama", "srx.panorama.set"],
  ["srx/synthetic-srx.set", "srx", "fortigate", "firewall", "srx.fortios.conf"],
  ["checkpoint/synthetic-cp.json", "checkpoint", "panos", "firewall", "checkpoint.panos.set"],
  ["checkpoint/synthetic-cp.json", "checkpoint", "panos", "panorama", "checkpoint.panorama.set"],
  ["checkpoint/synthetic-cp.json", "checkpoint", "fortigate", "firewall", "checkpoint.fortios.conf"],
  ["sophos/synthetic-sfos.xml", "sophos", "panos", "firewall", "sophos.panos.set"],
  ["sophos/synthetic-sfos.xml", "sophos", "panos", "panorama", "sophos.panorama.set"],
  ["sophos/synthetic-sfos.xml", "sophos", "fortigate", "firewall", "sophos.fortios.conf"],
  ["sophos/synthetic-sfos.xml", "sophos", "asa", "firewall", "sophos.asa.cfg"],
  ["sonicwall/synthetic-sonicos.txt", "sonicwall", "panos", "firewall", "sonicwall.panos.set"],
  ["sonicwall/synthetic-sonicos.txt", "sonicwall", "panos", "panorama", "sonicwall.panorama.set"],
  ["sonicwall/synthetic-sonicos.txt", "sonicwall", "fortigate", "firewall", "sonicwall.fortios.conf"],
  ["sonicwall/synthetic-sonicos.txt", "sonicwall", "asa", "firewall", "sonicwall.asa.cfg"],
  ["forcepoint/synthetic-smc.xml", "forcepoint", "panos", "firewall", "forcepoint.panos.set"],
  ["forcepoint/synthetic-smc.xml", "forcepoint", "panos", "panorama", "forcepoint.panorama.set"],
  ["forcepoint/synthetic-smc.xml", "forcepoint", "fortigate", "firewall", "forcepoint.fortios.conf"],
  ["forcepoint/synthetic-smc.xml", "forcepoint", "asa", "firewall", "forcepoint.asa.cfg"],
  ["barracuda/synthetic-cgf.json", "barracuda", "panos", "firewall", "barracuda.panos.set"],
  ["barracuda/synthetic-cgf.json", "barracuda", "panos", "panorama", "barracuda.panorama.set"],
  ["barracuda/synthetic-cgf.json", "barracuda", "fortigate", "firewall", "barracuda.fortios.conf"],
  ["barracuda/synthetic-cgf.json", "barracuda", "asa", "firewall", "barracuda.asa.cfg"],
  ["panos/synthetic-fw.xml", "panos", "asa", "firewall", "pan-fw.asa.cfg"],
  ["fortigate/synthetic-full.conf", "fortigate", "asa", "firewall", "fgt-full.asa.cfg"],
  ["fortigate/synthetic-full.conf", "fortigate", "fortigate", "firewall", "fgt-full.fortios.conf"],
  ["srx/synthetic-srx.set", "srx", "asa", "firewall", "srx.asa.cfg"],
  ["checkpoint/synthetic-cp.json", "checkpoint", "asa", "firewall", "checkpoint.asa.cfg"],
  ["asa/synthetic-asa-multicontext.txt", "asa", "panos", "firewall", "asa-multicontext.panos.set"],
  ["asa/synthetic-asa-multicontext.txt", "asa", "panos", "panorama", "asa-multicontext.panorama.set"],
  ["asa/synthetic-asa-multicontext.txt", "asa", "fortigate", "firewall", "asa-multicontext.fortios.conf"],
  ["asa/synthetic-asa-multicontext.txt", "asa", "asa", "firewall", "asa-multicontext.asa.cfg"],
  ...[["mikrotik/synthetic-routeros.rsc", "mikrotik", "ros"], ["vyos/synthetic-vyos.set", "vyos", "vyos"], ["pfsense/synthetic-config.xml", "pfsense", "pfsense"],
    ["fortigate/synthetic-full.conf", "fortigate", "fgt-full"], ["panos/synthetic-fw.xml", "panos", "pan-fw"], ["asa/synthetic-asa.cfg", "asa", "asa"]].flatMap(([f, v, t]) => [
    ...(["fortigate", "panos", "asa"].includes(v) ? [] : [[f, v, "panos", "firewall", `${t}.panos.set`], [f, v, "panos", "panorama", `${t}.panorama.set`], [f, v, "fortigate", "firewall", `${t}.fortios.conf`], [f, v, "asa", "firewall", `${t}.asa.cfg`]]),
    [f, v, "mikrotik", "firewall", `${t}.ros.rsc`], [f, v, "vyos", "firewall", `${t}.vyos.set`], [f, v, "pfsense", "firewall", `${t}.pfsense.xml`]]),
  // Ubiquiti (simulated, doc-inferred): EdgeOS and UniFi as sources into every target, and as targets from the main sources
  ...[["edgeos/synthetic-edgeos.set", "edgeos", "edgeos"], ["unifi/synthetic-unifi.json", "unifi", "unifi"]].flatMap(([f, v, t]) => [
    [f, v, "panos", "firewall", `${t}.panos.set`], [f, v, "fortigate", "firewall", `${t}.fortios.conf`], [f, v, "asa", "firewall", `${t}.asa.cfg`],
    [f, v, "mikrotik", "firewall", `${t}.ros.rsc`], [f, v, "vyos", "firewall", `${t}.vyos.set`], [f, v, "pfsense", "firewall", `${t}.pfsense.xml`]]),
  ...[["edgeos/synthetic-edgeos.set", "edgeos", "edgeos"], ["unifi/synthetic-unifi.json", "unifi", "unifi"], ["fortigate/synthetic-full.conf", "fortigate", "fgt-full"],
    ["panos/synthetic-fw.xml", "panos", "pan-fw"], ["vyos/synthetic-vyos.set", "vyos", "vyos"]].flatMap(([f, v, t]) => [
    [f, v, "edgeos", "firewall", `${t}.edgeos.set`], [f, v, "unifi", "firewall", `${t}.unifi.json`]]),
];
for (const [inp, src, tgt, which, gold] of cases) test(`golden ${inp} -> ${tgt} ${which}`, () => {
  const text = convert(fs.readFileSync(new URL(`./fixtures/${inp}`, import.meta.url), "utf8"), src, tgt, { mode: "both" }).files[which];
  const g = new URL(`./golden/${gold}`, import.meta.url);
  if (process.env.UPDATE_GOLDEN) fs.writeFileSync(g, text);
  assert.equal(text, fs.readFileSync(g, "utf8"));
});
