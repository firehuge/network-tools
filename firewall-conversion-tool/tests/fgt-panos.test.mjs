// FortiGate -> PAN-OS conversion behavior on the synthetic full fixture.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { convert } from "../src/core/registry.js";
import { SECTIONS, validateIR } from "../src/core/ir.js";
import * as fortigate from "../src/parsers/fortigate.js";

const fx = (n) => fs.readFileSync(new URL(`./fixtures/fortigate/${n}`, import.meta.url), "utf8");
const full = convert(fx("synthetic-full.conf"), "fortigate", "panos", { mode: "both" });
const fw = full.files.firewall; const pano = full.files.panorama;
const item = (section, ref) => full.report.bySection[section].items.find((i) => String(i.ref) === String(ref));
const lines = (re) => fw.split("\n").filter((l) => re.test(l));

for (const name of fs.readdirSync(new URL("./fixtures/fortigate/", import.meta.url))) {
  test(`report accounts for every IR item exactly once: ${name}`, () => {
    const res = convert(fx(name), "fortigate", "panos", { mode: "both" });
    assert.deepEqual(validateIR(res.ir), []);
    for (const s of SECTIONS) {
      const parsed = [res.ir.shared, ...res.ir.contexts].reduce((n, c) => n + c[s].length, 0);
      const b = res.report.bySection[s];
      assert.equal(b.items.length, parsed, `${s}: parsed ${parsed}, recorded ${b.items.length}`);
    }
  });
}

test("parser: interfaces, zones, vlan/aggregate/tunnel kinds", () => {
  const ir = fortigate.parse(fx("synthetic-full.conf"));
  const c = ir.contexts[0];
  const k = Object.fromEntries(c.interfaces.map((i) => [i.name, i.kind]));
  assert.equal(k.vlan10, "vlan"); assert.equal(k.lag1, "aggregate"); assert.equal(k["to-hq"], "tunnel"); assert.equal(k["lo-bgp"], "loopback");
  assert.deepEqual(c.zones.map((z) => z.name), ["LAN", "GUEST"]);
  assert.equal(ir.source.version, "7.4.4"); assert.equal(ir.source.hostname, "FCT_SYNTH_BRANCH");
});

test("interfaces map to PAN-OS ports, VLAN units, ae members, loopback and tunnel", () => {
  assert.ok(fw.includes("set network interface ethernet ethernet1/4 layer3 units ethernet1/4.10 tag 10"));
  assert.ok(fw.includes("set network interface ethernet ethernet1/5 aggregate-group ae1"));
  assert.ok(fw.includes("set network interface tunnel units tunnel.1 ip 169.254.10.1/30"));
  assert.ok(fw.includes("set network interface loopback units loopback.1 ip 10.255.0.1"));
  assert.ok(fw.includes("set network interface ethernet ethernet1/2 layer3 dhcp-client enable yes"));
  assert.ok(fw.includes("set zone LAN network layer3 [ ethernet1/3 ethernet1/4.10 ]"));
  assert.equal(item("interfaces", "mgmt").confidence, "manual");
  assert.ok(!/zone port3|zone port4/.test(fw), "aggregate members are not zoned");
  assert.ok(fw.includes("interface-management-profile FCT-MGMT-https-ping-snmp-ssh https yes"));
  assert.match(item("interfaces", "port1").note, /fgfm has no PAN-OS equivalent/);
});

test("objects: builtins, rename, fqdn, range, geo, exclusion groups", () => {
  assert.ok(!/set address all /.test(fw));
  assert.ok(fw.includes('set address "Server Farm _old_" ip-netmask 10.20.5.0/24'));
  assert.ok(fw.includes("set address PRINTERS ip-range 10.20.0.200-10.20.0.220"));
  assert.equal(item("addressGroups", "LAN_EXCEPT_WEB").confidence, "manual");
  assert.equal(item("addresses", "BLOCK_CN").confidence, "approximate");
  assert.ok(lines(/rules Block-CN source/).join().includes("[ CN ]"));
});

test("services: TCP+UDP split, ICMP -> app, IP protocol -> app or flagged", () => {
  assert.ok(fw.includes("set service-group DNS members [ DNS-tcp DNS-udp ]"));
  assert.ok(fw.includes("set service APP_8080 protocol tcp source-port 1024-65535"));
  assert.equal(item("services", "PING").confidence, "approximate");
  assert.equal(item("services", "WEIRD_PROTO").confidence, "manual");
  assert.ok(fw.includes("set rulebase security rules LAG-to-wan-apps application [ ping ]"));
});

test("policies: unmapped apps/users/exclusions/service-negate are emitted DISABLED and flagged", () => {
  for (const [id, rn] of [[6, "Users-only"], [7, "App-control"], [10, "Excluded-group"], [11, "Svc-negate"]]) {
    assert.equal(item("securityPolicies", id).confidence, "manual", rn);
    assert.ok(fw.includes(`set rulebase security rules ${rn} disabled yes`), rn);
    assert.match(lines(new RegExp(`rules ${rn} description`))[0], /FCT-REVIEW/);
  }
  assert.ok(fw.includes("set rulebase security rules Old-disabled disabled yes"));
  assert.ok(fw.includes("set rulebase security rules Negated negate-source yes"));
  assert.ok(fw.includes("set rulebase security rules Negated schedule maint-window"));
  assert.ok(!fw.includes("rules LAN-to-Internet disabled"));
});

test("NAT: VIP -> DNAT with port translation, nat-source-vip, policy SNAT, IP pool", () => {
  assert.ok(fw.includes("set rulebase nat rules VIP_WEB-dnat destination-translation translated-port 8443"));
  assert.ok(fw.includes("set rulebase nat rules VIP_WEB-dnat to [ wan1 ]"));
  assert.ok(fw.includes("set rulebase nat rules VIP_MAIL-snat source-translation static-ip translated-address VIP_MAIL"));
  assert.ok(fw.includes("set rulebase nat rules LAN-to-Internet-snat source-translation dynamic-ip-and-port interface-address interface ethernet1/1"));
  assert.ok(fw.includes("set rulebase nat rules Guest-out-pool-snat-wan2 source-translation dynamic-ip-and-port translated-address [ POOL_OUT ]"));
  const nat = fw.split("\n").filter((l) => / nat rules \S+ from /.test(l)).map((l) => l.split(" ")[4]);
  assert.ok(nat.indexOf("VIP_WEB-dnat") < nat.indexOf("LAN-to-Internet-snat"), "VIP rules first");
  assert.equal(item("securityPolicies", 2).confidence, "approximate");
});

test("routing: static, tunnel route, blackhole clamp, disabled route flagged, BGP peers", () => {
  assert.ok(fw.includes("static-route static-3 nexthop discard"));
  assert.ok(fw.includes("static-route static-3 admin-dist 240"));
  assert.equal(item("routes", "static-4").confidence, "manual");
  assert.ok(fw.includes("peer peer-169-254-10-2 local-address ip 169.254.10.1/30"));
  assert.ok(fw.includes("peer-group FCT-IBGP peer peer-10-255-0-2 local-address interface loopback.1"));
  assert.ok(fw.includes("redist-profile FCT-BGP-NETWORKS filter destination [ 10.20.0.0/24 ]"));
  assert.equal(item("dynamicRouting", "bgp").confidence, "manual"); // redistribute connected needs review
  assert.equal(item("dynamicRouting", "router ospf").confidence, "manual");
});

test("IPsec: crypto, gateway, PSK placeholder, proxy IDs from selectors", () => {
  // mixed GCM + CBC IKE proposals: all kept, hash non-auth (for GCM) plus the CBC hashes (PA-440 lab validate passes)
  assert.match(fw, /set network ike crypto-profiles ike-crypto-profiles to-hq-ike encryption \[ (aes-256-gcm aes-256-cbc|aes-256-cbc aes-256-gcm) \]/);
  assert.ok(fw.includes("set network ike crypto-profiles ike-crypto-profiles to-hq-ike hash [ non-auth sha256 ]"));
  assert.doesNotMatch(item("vpn", "to-hq").note || "", /left out/);
  assert.ok(fw.includes("set network ike crypto-profiles ike-crypto-profiles to-hq-ike dh-group [ group20 group14 ]"));
  assert.ok(fw.includes('set network ike gateway to-hq authentication pre-shared-key key "<<SET-PSK:to-hq>>"'));
  assert.ok(fw.includes("set network ike crypto-profiles ipsec-crypto-profiles to-hq-esp esp authentication [ none ]"));
  assert.ok(fw.includes("set network tunnel ipsec to-hq auto-key proxy-id to-hq-p2 local 10.20.0.0/24"));
  assert.ok(!/SYNTHETIC-NOT-A-REAL/.test(fw + pano), "no source secrets in output");
});

test("system: hostname sanitized, DNS, NTP, DHCP, syslog, admin flagged", () => {
  assert.ok(fw.includes("set deviceconfig system hostname FCT_SYNTH_BRANCH"));
  assert.ok(fw.includes("set deviceconfig system ntp-servers primary-ntp-server ntp-server-address 192.0.2.123"));
  assert.ok(fw.includes("set network dhcp interface ethernet1/4.20 server reserved 10.30.20.50 mac 00:11:22:33:44:55"));
  assert.ok(fw.includes("set shared log-settings syslog FCT-SYSLOG server syslog-1 server 192.0.2.514"));
  assert.ok(fw.includes("set rulebase security rules LAN-to-Internet log-setting FCT-LOGFWD"));
  assert.equal(item("management", "admin:admin").confidence, "manual");
});

test("Panorama output: template for network, device group for policy, post-rulebase default rules", () => {
  assert.ok(pano.startsWith("set template FCT-TPL settings default-vsys vsys1\n"));
  assert.ok(pano.includes("set template FCT-TPL config devices localhost.localdomain network interface ethernet ethernet1/1 layer3 ip 203.0.113.2/29"));
  assert.ok(pano.includes("set template FCT-TPL config devices localhost.localdomain vsys vsys1 zone LAN network layer3 [ ethernet1/3 ethernet1/4.10 ]"));
  assert.ok(pano.includes("set template FCT-TPL config devices localhost.localdomain vsys vsys1 import network interface ["));
  assert.ok(pano.includes("set device-group FCT-DG pre-rulebase security rules LAN-to-Internet action allow"));
  assert.ok(pano.includes("set device-group FCT-DG post-rulebase default-security-rules rules intrazone-default action deny"));
  assert.ok(pano.includes("set template FCT-TPL config devices localhost.localdomain deviceconfig system hostname FCT_SYNTH_BRANCH"));
  assert.ok(pano.includes("set template FCT-TPL config shared log-settings syslog FCT-SYSLOG"));
  assert.ok(!/^set (network|zone|address|rulebase|deviceconfig) /m.test(pano));
});

test("interface map override and target port list", () => {
  const r = convert(fx("synthetic-full.conf"), "fortigate", "panos", { interfaceMap: { wan1: "ethernet1/8", port1: "skip" }, targetPorts: ["ethernet1/1", "ethernet1/2", "ethernet1/3", "ethernet1/4", "ethernet1/5", "ethernet1/6", "ethernet1/7", "ethernet1/8"] });
  assert.ok(r.text.includes("set network interface ethernet ethernet1/8 layer3 ip 203.0.113.2/29"));
  assert.ok(!r.text.includes("10.20.0.1/24"));
  assert.equal(r.report.bySection.interfaces.items.find((i) => i.ref === "port1").confidence, "manual");
  assert.ok(!r.text.includes("rules LAN-to-Internet disabled yes"), "LAN zone still has vlan10, rule stays enabled");
  const r2 = convert(fx("synthetic-full.conf"), "fortigate", "panos", { interfaceMap: { lag1: "skip" } });
  assert.ok(r2.text.includes("set rulebase security rules LAG-to-wan disabled yes"), "rule on an unmapped interface is disabled");
  assert.ok(r2.text.includes("set zone lag1 network layer3 [ ]"));
});

test("multi-VDOM -> multi-vsys firewall and per-VDOM device groups", () => {
  const r = convert(fx("synthetic-multivdom.conf"), "fortigate", "panos", { mode: "both" });
  assert.ok(r.files.firewall.includes("set vsys vsys2 display-name LAB2"));
  assert.ok(r.files.panorama.includes("set device-group FCT-DG-LAB2 address NET_LAB2 ip-netmask 172.16.20.0/24"));
});

// Cases found by validating converted lab output on a real PA-440 candidate (each one was a PAN-OS load/validate error).
test("lab-found: network object names have no spaces, interface comments sit on the port", () => {
  assert.ok(lines(/ike gateway Branch_Office_2 /).length > 0);
  assert.equal(lines(/ike (gateway|crypto-profiles \S+) "[^"]* [^"]*"/).length, 0);
  assert.ok(lines(/^set network interface ethernet ethernet1\/1 comment ISP-A$/).length === 1);
  assert.equal(lines(/layer3 comment/).length, 0);
  assert.ok(lines(/^set network interface tunnel units tunnel\.\d+$/).length >= 1, "IP-less tunnel unit still created");
});
test("lab-found: NAT rules get exactly one real destination zone and no regions", () => {
  const to = lines(/rulebase nat rules .* to \[/);
  for (const l of to) assert.match(l, /to \[ ("[^"]+"|\S+) \]$/);
  assert.equal(to.filter((l) => /to \[ any \]/.test(l)).length, 0);
  assert.ok(lines(/nat rules VIP_TWO_WANS-dnat-wan1 to/).length && lines(/nat rules VIP_TWO_WANS-dnat-wan2 to/).length);
  assert.match(lines(/nat rules VIP_ORPHAN-dnat description/)[0], /FCT-REVIEW: destination zone wan1 taken from the default route/);
  assert.equal(lines(/nat rules .* (source|destination) \[ CN \]/).length, 0);
  assert.equal(lines(/nat rules .* service \[/).length, 0, "NAT service is a single value");
});
test("lab-found: routes, proxy IDs, DHCP and odd objects", () => {
  assert.ok(lines(/static-route static-5-1 destination 10\.70\.1\.0\/24/).length && lines(/static-route static-5-2 destination 10\.70\.2\.0\/23/).length);
  assert.ok(lines(/static-route static-6 metric 11/).length, "duplicate destination gets a unique metric");
  assert.equal(lines(/proxy-id Branch_Office_2-p2-\d+ local/).length, 4);
  assert.equal(item("system", "dhcp-2").confidence, "manual");
  assert.equal(lines(/dhcp interface .* 10\.255\.1\./).length, 0);
  assert.equal(item("addresses", "WILD_EXAMPLE").confidence, "unsupported");
  assert.equal(item("services", "PROXY_WEB").confidence, "unsupported");
  assert.equal(lines(/198\.51\.100\.77/).length, 0, "DHCP lease address not emitted");
  assert.match(lines(/security rules LAN-to-Branch2-NAT description/)[0], /no IP address to source-NAT to/);
});

test("lab-found: GCM-only IKE profile uses hash non-auth", () => {
  const conf = ["#config-version=FG100F-7.4.4-FW-build2662-240514:opmode=0:vdom=0", "config system interface", '    edit "wan1"', "        set ip 203.0.113.2 255.255.255.248", "        set type physical", "    next", "end",
    "config vpn ipsec phase1-interface", '    edit "gcm-only"', '        set interface "wan1"', "        set ike-version 2", "        set proposal aes256gcm-prfsha384", "        set dhgrp 20", "        set remote-gw 198.51.100.30", "    next", "end"].join("\n");
  const out = convert(conf, "fortigate", "panos", { mode: "firewall" }).files.firewall;
  assert.match(out, /ike-crypto-profiles gcm-only-ike encryption \[ aes-256-gcm \]/);
  assert.match(out, /ike-crypto-profiles gcm-only-ike hash \[ non-auth \]/);
});
