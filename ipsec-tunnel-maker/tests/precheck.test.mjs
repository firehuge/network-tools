import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const I = require("../src/core.js");
const load = (n) => I.importModel(fs.readFileSync(new URL(`./fixtures/${n}.json`, import.meta.url), "utf8"));
const codes = (m, ctx) => I.precheck(m, ctx).filter((c) => c.level === "error").map((c) => c.code);

test("lab fixtures have no errors", () => {
  for (const f of ["lab-direct", "lab-v60-fips", "lab-v60-pa-vm", "lab-v60-c8kv", "lab-v60-forti-c8kv", "lab-v60-bgp-forti-pa", "lab-v60-bgp-forti-c8kv", "lab-v60-forti-pavm", "lab-v60-c8kv-pavm", "lab-v60-fips-bgp", "lab-v60-fc8-bgp", "lab-v60-forti-chr", "lab-v60-pa440-chr", "lab-v60-pavm-chr", "lab-v60-c8kv-chr", "lab-v60-forti-vyos", "lab-v60-pa440-vyos", "lab-v60-pavm-vyos", "lab-v60-c8kv-vyos", "lab-v60-chr-vyos", "lab-v60-forti-pf", "lab-v60-pa440-pf", "lab-v60-pavm-pf", "lab-v60-c8kv-pf", "lab-v60-chr-pf", "lab-v60-vyos-pf"]) assert.deepEqual(codes(load(f)), [], f);
});
test("FTD evaluation licence gate", () => {
  const m = I.importModel(JSON.stringify(require("../src/samples.js")["forti-ftd"].model));
  m.sides[1].caps = "ftd-eval";
  assert.ok(codes(m).includes("ftd-licence"));
});
test("C8000V without licence boot level is an error", () => {
  const m = load("lab-v60-c8kv"); m.sides[1].caps = "iosxe-c8kv-nolicence";
  assert.ok(codes(m).includes("ios-licence"));
});
test("FortiGate policy must exist and be enabled", () => {
  const m = load("lab-v60-fips"); m.sides[0].createPolicies = false;
  assert.ok(codes(m).includes("forti-policy-missing"));
  const imp = I.parseFortiConf(fs.readFileSync(new URL("../docs/examples/synthetic-fortigate.conf", import.meta.url), "utf8"));
  const m2 = load("lab-v60-fips"); m2.sides[0].tunnelIf = "OLD-VPN";
  assert.ok(codes(m2, { imports: [imp] }).includes("forti-policy-disabled"));
});
test("management overlap with 172.16.1.0/24", () => {
  const m = load("lab-v60-fips"); m.sides[0].localNets = ["172.16.1.0/25"];
  assert.ok(codes(m).includes("mgmt-overlap"));
});
test("crypto support tables: aes-256-gcm IKE refused by strong-crypto FortiGate in custom profile", () => {
  const m = load("lab-v60-fips"); m.profile = "custom"; m.custom = { ike: { enc: "aes-256-gcm", integ: "sha384", dh: 20, life: 28800 }, esp: { enc: "aes-256-gcm", integ: "none", pfs: 20, life: 3600 } };
  assert.ok(codes(m).includes("crypto-ike"));
});
test("best-practice degrades GCM IKE to CBC for the strong-crypto FortiGate", () => {
  const e = I.effectiveCrypto(load("lab-v60-forti-c8kv"));
  assert.equal(e.ike.enc, "aes-256-cbc"); assert.equal(e.esp.enc, "aes-256-gcm"); assert.ok(e.notes.length);
});
test("proxy-ID / selector mirroring", () => {
  const m = load("lab-v60-pa-vm");
  m.sides[0].proxyIds = [{ local: "10.255.20.0/24", remote: "10.255.100.0/24" }];
  assert.ok(codes(m).includes("selectors"));
  m.sides[1].proxyIds = [{ local: "10.255.100.0/24", remote: "10.255.20.0/24" }];
  assert.ok(!codes(m).includes("selectors"));
});
test("tunnel subnet, FortiGate name length, PAN tunnel name, IOS tunnel name, Panorama scope", () => {
  let m = load("lab-v60-fips"); m.sides[1].tunnelIp = "10.255.9.2/30"; assert.ok(codes(m).includes("tunnel-subnet"));
  m = load("lab-v60-fips"); m.sides[0].tunnelIf = "A-VERY-LONG-NAME-X"; assert.ok(codes(m).includes("forti-name"));
  m = load("lab-v60-fips"); m.sides[1].tunnelIf = "tun12"; assert.ok(codes(m).includes("pan-tunnel"));
  m = load("lab-v60-c8kv"); m.sides[1].tunnelIf = "Tu-x"; assert.ok(codes(m).includes("ios-tunnel"));
  m = load("lab-v60-pa-vm"); delete m.sides[1].deviceGroup; assert.ok(codes(m).includes("pano-scope"));
});
test("PSK length and design export never carries a PSK", () => {
  assert.ok(codes(load("lab-v60-fips"), { pskLength: 8 }).includes("psk-length"));
  const m = load("lab-v60-fips"); m.psk = "secret-value"; assert.ok(!I.exportModel(m).includes("secret-value"));
});
test("BGP pre-checks: AS numbers, same AS, no nets", () => {
  let m = load("lab-v60-bgp-forti-pa"); m.routing.bgp.asB = m.routing.bgp.asA; assert.ok(codes(m).includes("bgp-same-as"));
  m = load("lab-v60-bgp-forti-pa"); m.routing.bgp.asA = 0; assert.ok(codes(m).includes("bgp-as"));
  m = load("lab-v60-bgp-forti-pa"); m.sides[0].localNets = [];
  assert.ok(I.precheck(m).some((c) => c.code === "bgp-no-nets"));
  m = I.importModel(JSON.stringify(require("../src/samples.js")["forti-ftd-bgp"].model));
  assert.ok(I.precheck(m).some((c) => c.code === "bgp-ftd"));
});

test("RouterOS pairs: PAN-OS peer gets the ros-pan note, pfSense peer gets the pf-ros info", () => {
  const pan = I.precheck(load("lab-v60-pa440-chr")).map((c) => c.code);
  assert.ok(pan.includes("ros-pan"));
  const pf = I.precheck(load("lab-v60-chr-pf"));
  assert.ok(pf.some((c) => c.code === "pf-ros" && c.level === "info"));
  assert.ok(!pf.some((c) => c.code === "pf-ros" && c.level === "warn"));
  assert.ok(!I.precheck(load("lab-v60-forti-chr")).some((c) => c.code === "ros-pan" || c.code === "pf-ros"));
});
