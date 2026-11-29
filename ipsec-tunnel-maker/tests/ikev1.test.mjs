import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const I = require("../src/core.js");

function loadFortiVyos() {
  const m = I.defaultModel();
  m.name = "ITM-T-FVIKE";
  m.ikeVersion = "ikev1";
  m.sides[0] = Object.assign(m.sides[0], {
    vendor: "fortigate", label: "FortiGate", caps: "fortigate-74",
    underlayIf: "port1", underlayIp: "203.0.113.1/30", tunnelIf: "ITM-T-FVIKE",
    tunnelIp: "169.254.200.1/30", localNets: ["10.200.1.0/24"], vdom: "root", lanIf: "port2",
  });
  m.sides[1] = Object.assign(I.switchVendor(I.defaultModel().sides[1], "vyos"), {
    vendor: "vyos", label: "VyOS", caps: "vyos-rolling",
    underlayIf: "eth1", underlayIp: "203.0.113.2/30", tunnelIf: "vti20",
    tunnelIp: "169.254.200.2/30", localNets: ["10.200.2.0/24"],
  });
  return m;
}

test("IKEv1 degrades IKE AES-GCM to AES-CBC and warns", () => {
  const m = loadFortiVyos();
  const e = I.effectiveCrypto(m);
  assert.equal(e.ike.enc, "aes-256-cbc");
  assert.equal(e.ike.integ, "sha384");
  assert.ok(e.notes.some((n) => /IKEv1 cannot use AES-GCM/.test(n)));
  assert.equal(I.cryptoSummary(m).ike.startsWith("IKEv1 "), true);
  const checks = I.precheck(m);
  assert.ok(checks.some((c) => c.code === "ikev1-legacy"));
});

test("IKEv2 default is unchanged (GCM IKE stays GCM)", () => {
  const m = loadFortiVyos();
  delete m.ikeVersion;
  const e = I.effectiveCrypto(m);
  assert.equal(e.ike.enc, "aes-256-gcm");
  assert.ok(!e.notes.some((n) => /IKEv1 cannot use AES-GCM/.test(n)));
  assert.equal(I.cryptoSummary(m).ike.startsWith("IKEv2 "), true);
});

test("IKEv1 renderers emit version-specific syntax", () => {
  const m = loadFortiVyos();
  const r = I.renderAll(m);
  const forti = r.sides[0];
  const vyos = r.sides[1];
  assert.match(forti.cli, /set ike-version 1/);
  assert.match(forti.cli, /set mode main/);
  assert.match(forti.api, /"ike-version": "1"/);
  assert.match(vyos.cli, /key-exchange ikev1/);
  assert.match(vyos.cli, /task-scheduler task ITM-up-vti20/);
  assert.doesNotMatch(vyos.cli, /task-scheduler task ITM-up-vti20 description/);
  // peer vendors
  const vendors = ["iosxe", "routeros", "pfsense", "panos", "ftd", "bigip"];
  for (const v of vendors) {
    const n = I.defaultModel();
    n.name = "ITM-T-X";
    n.ikeVersion = "ikev1";
    n.sides[0] = m.sides[0];
    n.sides[1] = Object.assign(I.switchVendor(I.defaultModel().sides[1], v), {
      vendor: v, label: v, underlayIp: "203.0.113.2/30", tunnelIp: "169.254.200.2/30",
      localNets: ["10.200.2.0/24"],
    });
    if (v === "iosxe") { n.sides[1].caps = "iosxe-17"; n.sides[1].underlayIf = "GigabitEthernet2"; n.sides[1].tunnelIf = "Tunnel25"; }
    if (v === "routeros") { n.sides[1].caps = "routeros-7"; n.sides[1].underlayIf = "ether1"; n.sides[1].tunnelIf = "ITM-T-X"; }
    if (v === "pfsense") { n.sides[1].caps = "pfsense-2"; n.sides[1].underlayIf = "wan"; n.sides[1].tunnelIf = "ipsec9"; }
    if (v === "panos") { n.sides[1].caps = "panos-11"; n.sides[1].underlayIf = "ethernet1/1"; n.sides[1].tunnelIf = "tunnel.20"; n.sides[1].vr = "default"; n.sides[1].zoneLan = "trust"; }
    if (v === "ftd") { n.sides[1].caps = "ftd-licensed"; n.sides[1].underlayIf = "outside"; n.sides[1].tunnelIf = "20"; }
    if (v === "bigip") { n.sides[1].caps = "bigip-17"; n.sides[1].underlayIf = "external"; n.sides[1].tunnelIf = "ITM-T-X"; }
    const side = I.renderAll(n).sides[1];
    const blob = [side.cli, side.api, (side.gui || []).join("\n")].join("\n");
    if (v === "iosxe") {
      assert.match(side.cli, /crypto isakmp policy /);
      assert.doesNotMatch(side.cli, /crypto ikev2 proposal/);
    } else if (v === "routeros") {
      assert.match(side.cli, /exchange-mode=main/);
      assert.doesNotMatch(side.cli, /remote-id=address:/);
    } else if (v === "pfsense") {
      assert.match(blob, /"iketype": "ikev1"/);
    } else if (v === "panos") {
      assert.match(blob, /ikev1/);
      assert.doesNotMatch(side.api || blob, /"version", "ikev2"\]/);
    } else if (v === "ftd") {
      assert.match(side.api, /ikev1policies/);
      assert.match(side.api, /"ikev1Enabled": true/);
      assert.match(side.api, /"ikev2Enabled": false/);
    } else if (v === "bigip") {
      assert.match(blob, /version replace-all-with \{ v1 \}/);
    }
  }
});

test("custom DH14/PFS14 is accepted on FortiGate and IOS XE", () => {
  const m = I.defaultModel();
  m.name = "ITM-T-FC14";
  m.profile = "custom";
  m.custom = { ike: { enc: "aes-256-cbc", integ: "sha256", dh: 14, life: 28800 }, esp: { enc: "aes-256-gcm", integ: "none", pfs: 14, life: 3600 } };
  m.sides[0] = Object.assign(m.sides[0], {
    vendor: "fortigate", caps: "fortigate-74-strong", underlayIp: "203.0.113.5/30",
    tunnelIf: "ITM-T-FC14", tunnelIp: "169.254.201.1/30", localNets: ["10.201.1.0/24"],
  });
  m.sides[1] = Object.assign(I.switchVendor(I.defaultModel().sides[1], "iosxe"), {
    vendor: "iosxe", caps: "iosxe-17", underlayIf: "GigabitEthernet2", underlayIp: "203.0.113.6/30",
    tunnelIf: "Tunnel25", tunnelIp: "169.254.201.2/30", localNets: ["10.201.2.0/24"],
  });
  const e = I.effectiveCrypto(m);
  assert.equal(e.ike.dh, 14);
  assert.equal(e.esp.pfs, 14);
  const r = I.renderAll(m);
  assert.match(r.sides[0].cli, /set dhgrp 14/);
  assert.match(r.sides[0].cli, /set dhgrp 14/); // p1 and p2
  assert.match(r.sides[1].cli, /group 14/);
  assert.match(r.sides[1].cli, /set pfs group14/);
  const checks = I.precheck(m);
  assert.ok(!checks.some((c) => c.level === "error"));
});
