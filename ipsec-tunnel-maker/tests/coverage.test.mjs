// Every vendor renderer must cover every part of standing up a tunnel, as CLI and as GUI steps, for static and BGP routing,
// with and without NAT exemption. The regexes say what "covered" means for each vendor.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const I = require("../src/core.js");
const load = (n) => I.importModel(fs.readFileSync(new URL(`./fixtures/${n}.json`, import.meta.url), "utf8"));

// section -> [cli regex, gui regex]; bgp-only and static-only parts are separate keys
const SPEC = {
  fortigate: { fixture: "lab-v60-forti-chr", idx: 0, cli: {
    interface: /config system interface[\s\S]*?type loopback|set interface "?[\w-]+"?[\s\S]*?config vpn ipsec phase1-interface/, ike: /config vpn ipsec phase1-interface/, esp: /config vpn ipsec phase2-interface/,
    static: /config router static[\s\S]*?set (device|gateway)/, bgp: /config router bgp[\s\S]*?set as [\s\S]*?config neighbor[\s\S]*?remote-as[\s\S]*?config network/,
    firewall: /config firewall policy/, nat: /set nat (disable|enable)|config firewall policy[\s\S]*?(nat|NAT)/ },
    gui: { interface: /Network > Interfaces/, ike: /Phase 1 proposal/, esp: /Phase 2 selectors/, static: /Network > Static Routes/, bgp: /Network > BGP/, firewall: /Firewall Policy/, nat: /NAT/, verify: /Bring Up|Dashboard/ } },
  panos: { fixture: "lab-v60-pa440-chr", idx: 0, cli: {
    interface: /set network interface tunnel units/, ike: /set network ike gateway/, esp: /set network tunnel ipsec/, static: /static-route/, bgp: /protocol bgp[\s\S]*?peer-as[\s\S]*?redist/,
    firewall: /rulebase security rules/, nat: /rulebase nat|NAT/ },
    gui: { interface: /Network > Interfaces > Tunnel/, ike: /IKE Gateways > Add/, esp: /IPSec Tunnels > Add/, static: /Static Routes > Add/, bgp: /BGP: Enable/, firewall: /Policies > Security/, nat: /Policies > NAT|NAT/, verify: /./ } },
  panorama: { fixture: "lab-v60-pavm-chr", idx: 0, cli: {
    interface: /network interface tunnel units/, ike: /network ike gateway/, esp: /network tunnel ipsec/, static: /static-route/, bgp: /protocol bgp[\s\S]*?peer-as[\s\S]*?redist/,
    firewall: /security rules|rulebase/, nat: /rulebase nat|NAT/ },
    gui: { interface: /Network > Interfaces > Tunnel/, ike: /IKE Gateways > Add/, esp: /IPSec Tunnels > Add/, static: /Static Routes > Add/, bgp: /BGP: Enable/, firewall: /Policies > Security/, nat: /Policies > NAT|NAT/, verify: /Commit and Push/ } },
  iosxe: { fixture: "lab-v60-c8kv-chr", idx: 0, cli: {
    interface: /interface Tunnel\d+[\s\S]*?tunnel mode ipsec ipv4/, ike: /crypto ikev2 proposal[\s\S]*?crypto ikev2 profile/, esp: /crypto ipsec transform-set[\s\S]*?crypto ipsec profile/,
    static: /ip route .* Tunnel\d+/, bgp: /router bgp \d+[\s\S]*?remote-as[\s\S]*?network /, firewall: /zone-based|class-map|zone security|! Firewall/i, nat: /ip nat|NAT exemption|route-map/i },
    gui: { interface: /Tunnel\d+/, ike: /IKEv2/, esp: /IPsec/, static: /static route|Static Routing|ip route/i, bgp: /BGP/, firewall: /zone|firewall|Zone/i, nat: /NAT/, verify: /Monitoring/ } },
  routeros: { fixture: "lab-v60-forti-chr", idx: 1, cli: {
    interface: /\/interface bridge add[\s\S]*?\/ip address add/, ike: /\/ip ipsec profile add[\s\S]*?\/ip ipsec identity add/, esp: /\/ip ipsec proposal add[\s\S]*?\/ip ipsec policy add/,
    static: /\/ip route add dst-address=[\d./]+ gateway=/, bgp: /\/routing bgp connection add[\s\S]*?remote\.as=/, firewall: /\/ip firewall filter add/, nat: /\/ip firewall nat add|NAT/ },
    gui: { interface: /Bridge > Add/, ike: /Profiles > Add[\s\S]*Peers > Add|Identities > Add/, esp: /Proposals > Add[\s\S]*Policies > Add|Policies > Add/, static: /IP > Routes > Add/, bgp: /Routing > BGP/, firewall: /Firewall|firewall/, nat: /NAT/, verify: /./ } },
  vyos: { fixture: "lab-v60-forti-vyos", idx: 1, cli: {
    interface: /set interfaces vti vti\d+ address/, ike: /set vpn ipsec ike-group/, esp: /set vpn ipsec esp-group/, static: /set protocols static route [\d./]+ next-hop/, bgp: /set protocols bgp system-as[\s\S]*?neighbor[\s\S]*?network/,
    firewall: /set firewall|! Firewall/, nat: /set nat source rule|NAT/ },
    gui: { interface: /vti/i, ike: /ike-group|IKE/i, esp: /esp-group|ESP/i, static: /static/i, bgp: /BGP/, firewall: /firewall/i, nat: /NAT/, verify: /Verify|operational/ } },
  pfsense: { fixture: "lab-v60-forti-pf", idx: 1, cli: {
    interface: /\$config\["interfaces"\]\["opt\d+"\][\s\S]*"if" => "ipsec\d+"/, ike: /"phase1"[\s\S]*"iketype": "ikev2"/, esp: /"mode": "vti"/, static: /\["staticroutes"\]\["route"\]\[\] = array\("network"/,
    bgp: /router bgp \d+[\s\S]*remote-as[\s\S]*network /, firewall: /"type": "pass"/, nat: /nonat|NAT exemption/ },
    gui: { interface: /Interfaces > Assignments/, ike: /Add P1/, esp: /Add P2/, static: /Static Routes > Add/, bgp: /FRR[\s\S]*BGP[\s\S]*Neighbors/, firewall: /Firewall > Rules > IPsec/, nat: /NAT exemption/, verify: /Status > IPsec/ } },
  // ---- phase 4 (simulated vendors; synthetic fixtures). GUI steps carry section tags; GUI-only vendors say so in the CLI tab.
  junos: { fixture: "sim-junos", idx: 1, cli: {
    interface: /set interfaces st0 unit \d+ family inet address/, ike: /set security ike gateway [\s\S]*?version v2-only/, esp: /set security ipsec vpn \S+ bind-interface st0\.\d+/,
    static: /set routing-options static route [\d./]+ next-hop st0\.\d+/, bgp: /set protocols bgp group \S+ type external[\s\S]*?peer-as[\s\S]*?export/, firewall: /set security policies from-zone/, nat: /source-nat off|NAT exemption/ },
    gui: { interface: /\[Interface\] J-Web/, ike: /\[IKE\]/, esp: /\[IPsec\]/, static: /\[Static routes\]/, bgp: /\[BGP\] Network > Routing > BGP/, firewall: /\[Security policy\]/, nat: /\[NAT exemption\]/, verify: /\[Verify\]/ } },
  asa: { fixture: "sim-asa", idx: 1, cli: {
    interface: /interface Tunnel\d+[\s\S]*?tunnel protection ipsec profile/, ike: /crypto ikev2 policy \d+[\s\S]*?tunnel-group [\d.]+ type ipsec-l2l/, esp: /crypto ipsec ikev2 ipsec-proposal[\s\S]*?crypto ipsec profile/,
    static: /^route vti\d+ [\d.]+ [\d.]+ [\d.]+/m, bgp: /router bgp \d+[\s\S]*?remote-as[\s\S]*?network /, firewall: /access-group \S+ in interface vti\d+/, nat: /nat \(inside,vti\d+\) 1 source static|NAT exemption/ },
    gui: { interface: /\[Interface\] ASDM/, ike: /IKEv2 Policies/, esp: /IKEv2 IPsec Prop/, static: /\[Static routes\]/, bgp: /\[BGP\][\s\S]*BGP/, firewall: /Access Rules/, nat: /NAT Rules/, verify: /\[Verify\]/ } },
  checkpoint: { fixture: "sim-checkpoint", idx: 1, cli: {
    interface: /add vpn tunnel \d+ type numbered local/, ike: /mgmt_cli add interoperable-device[\s\S]*?add vpn-community-star[\s\S]*?ike-phase-1/, esp: /ike-phase-2/,
    static: /set static-route [\d./]+ nexthop gateway address/, bgp: /set bgp external remote-as \d+ peer[\s\S]*?inbound-route-filter/, firewall: /mgmt_cli add access-rule/, nat: /mgmt_cli add nat-rule|NAT exemption/ },
    gui: { interface: /\[Interface\] Gaia Portal/, ike: /Interoperable Device/, esp: /Phase 2/, static: /\[Static routes\]/, bgp: /Advanced Routing > BGP/, firewall: /Access Control/, nat: /NAT/, verify: /vpn tu/ } },
  sophos: { fixture: "sim-sophos", idx: 1, cli: {
    interface: /# --- Interface: GUI only/, ike: /# --- IKE \(phase 1\)/, esp: /IPsec \(phase 2\)/, static: /# --- Static routes/, bgp: /router bgp \d+[\s\S]*?remote-as/, firewall: /# --- Security policy/, nat: /# --- NAT exemption/ },
    gui: { interface: /xfrm\d+/, ike: /IPsec profiles/, esp: /Phase 2/, static: /\[Static routes\]/, bgp: /Routing > BGP/, firewall: /Firewall rules/, nat: /NAT rules/, verify: /\[Verify\]/ } },
  sonicwall: { fixture: "sim-sonicwall", idx: 1, cli: {
    interface: /tunnel-interface vpn \S+/, ike: /vpn policy tunnel-interface/, esp: /proposal ipsec|ipsec/i, static: /route-policy ipv4/, bgp: /router bgp \d+[\s\S]*?remote-as/, firewall: /access-rule ipv4 from/, nat: /nat-policy|NAT exemption/ },
    gui: { interface: /VPN Tunnel Interface/, ike: /Rules and Settings > Policies > Add/, esp: /Phase 2/, static: /\[Static routes\]/, bgp: /Advanced Routing/, firewall: /Security Rules/, nat: /NAT Rules/, verify: /Active Tunnels/ } },
  forcepoint: { fixture: "sim-forcepoint", idx: 1, cli: {
    interface: /tunnel_interface\.add_layer3_interface/, ike: /# --- IKE/, esp: /IPsec/, static: /static|route/i, bgp: /# --- BGP/, firewall: /fw_ipv4_access_rules/, nat: /fw_ipv4_nat_rules|NAT exemption/ },
    gui: { interface: /Tunnel Interface/, ike: /VPN Profile/, esp: /IPsec SA/, static: /\[Static routes\]/, bgp: /Dynamic Routing > BGP/, firewall: /Access rules/, nat: /NAT tab/, verify: /VPN SAs/ } },
  barracuda: { fixture: "sim-barracuda", idx: 1, cli: {
    interface: /VPN Next Hop Interface vpnr\d+/, ike: /# --- IKE \(phase 1\)/, esp: /# --- IPsec \(phase 2\)/, static: /# --- Static routes/, bgp: /# --- BGP/, firewall: /Pass rules/, nat: /No SNAT/ },
    gui: { interface: /VPN Next Hop Interface/, ike: /IPsec IKEv2 Tunnels/, esp: /Phase 2/, static: /\[Static routes\]/, bgp: /\[BGP\]/, firewall: /Forwarding Rules/, nat: /No SNAT/, verify: /\[Verify\]/ } },
  ftdfull: { fixture: "sim-ftd", idx: 1, cli: {
    interface: /interface Tunnel\d+/, ike: /crypto ikev2 policy/, esp: /crypto ipsec ikev2 ipsec-proposal/, static: /^route /m, bgp: /router bgp \d+[\s\S]*?remote-as/, firewall: /Access Control/, nat: /NAT exemption/ },
    gui: { interface: /FMC: \[Interface\][\s\S]*Virtual Tunnel/, ike: /FMC: \[IKE\] Objects > Object Management > VPN > IKEv2 Policy/, esp: /FMC: \[IPsec\]/, static: /FMC: \[Static routes\]/, bgp: /FMC: \[BGP\]/, firewall: /FMC: \[Security policy\]/, nat: /FMC: \[NAT exemption\]/, verify: /FMC: [\s\S]*\[Verify\]/ } },
  unifi: { fixture: "sim-unifi", idx: 1, cli: {
    interface: /# --- Interface: GUI only/, ike: /# --- IKE \(phase 1\)/, esp: /# --- IPsec \(phase 2\)/,
    static: /# --- Static routes/, bgp: /router bgp \d+[\s\S]*?remote-as/, firewall: /# --- Security policy/, nat: /# --- NAT exemption/ },
    gui: { interface: /\[Interface\] UniFi Network/, ike: /\[IKE\]/, esp: /\[IPsec\]/, static: /\[Static routes\]/, bgp: /\[BGP\][\s\S]*Settings > Routing > BGP/, firewall: /\[Security policy\]/, nat: /\[NAT exemption\]/, verify: /\[Verify\]/ } },
  edgerouter: { fixture: "sim-edgerouter", idx: 1, cli: {
    interface: /set interfaces vti vti\d+ address/, ike: /set vpn ipsec ike-group \S+ key-exchange ikev2/, esp: /set vpn ipsec site-to-site peer [\d.]+ vti bind vti\d+/,
    static: /set protocols static interface-route [\d./]+ next-hop-interface vti\d+/, bgp: /set protocols bgp \d+ neighbor [\d.]+ remote-as/, firewall: /auto-firewall-nat-exclude|WAN_LOCAL/, nat: /NAT exemption|auto-firewall-nat-exclude/ },
    gui: { interface: /\[Interface\] EdgeOS/, ike: /\[IKE\]/, esp: /\[IPsec\]/, static: /\[Static routes\]/, bgp: /\[BGP\]/, firewall: /\[Security policy\]/, nat: /\[NAT exemption\]/, verify: /\[Verify\]/ } },
  bigip: { fixture: "lab-v60-f5-forti", idx: 1, cli: {
    interface: /tmsh create net tunnels tunnel /, ike: /tmsh create net ipsec ike-peer /, esp: /tmsh create net ipsec ipsec-policy \S+ protocol esp mode interface/,
    static: /tmsh create net route \S+ network [\d./]+ interface /, bgp: /imish <<'ITM_IMISH'[\s\S]*?router bgp \d+[\s\S]*?remote-as/, firewall: /ip-forward|AFM/, nat: /NAT/ },
    gui: { interface: /\[Interface\]/, ike: /\[IKE\]/, esp: /\[IPsec\]/, static: /\[Static routes\]/, bgp: /\[BGP\]/, firewall: /\[Security policy\]/, nat: /\[NAT exemption\]/, verify: /\[Verify\]/ } },
  scm: { fixture: "sim-pan-scm", idx: 1, cli: {
    interface: /# set network interface tunnel units/, ike: /# set network ike gateway/, esp: /# set network tunnel ipsec/, static: /static-route/, bgp: /protocol bgp/, firewall: /security rules/, nat: /NAT|nat/ },
    gui: { interface: /Device Settings > Interfaces > Tunnel/, ike: /IKE Gateways > Add/, esp: /Device Settings > IPSec Tunnels > Add/, static: /Logical Routers > \S+ > Static routes/, bgp: /Logical Routers > \S+ > BGP/, firewall: /Security Services > Security Policy/, nat: /Network Policies > NAT/, verify: /Push Config/ } },
  panoramaModes: { fixture: "sim-pan-panorama", idx: 1, cli: {
    interface: /set template \S+ config network interface tunnel units/, ike: /network ike gateway/, esp: /network tunnel ipsec/, static: /static-route/, bgp: /protocol bgp[\s\S]*?peer-as/, firewall: /set device-group \S+ pre-rulebase security rules/, nat: /NAT|nat/ },
    gui: { interface: /Network > Interfaces > Tunnel/, ike: /IKE Gateways > Add/, esp: /IPSec Tunnels > Add/, static: /Static Routes > Add/, bgp: /BGP: Enable/, firewall: /Policies > Security/, nat: /Policies > NAT/, verify: /Push to Devices/ } },
  ftd: { fixture: null, idx: 1, cli: {}, gui: {} },
};

for (const [vendor, spec] of Object.entries(SPEC)) {
  if (!spec.fixture) continue;
  for (const routing of ["static", "bgp"]) for (const natExempt of [false, true]) {
    test(`coverage: ${vendor}, ${routing} routing, NAT exemption ${natExempt}: every section in CLI and GUI`, () => {
      const m = load(spec.fixture);
      m.routing = { type: routing, bgp: { asA: 65101, asB: 65102, advertise: true } };
      m.natExempt = natExempt;
      const r = I.renderAll(m).sides[spec.idx];
      const keys = ["interface", "ike", "esp", routing, "firewall", "nat"];
      for (const k of keys) {
        assert.match(r.cli, spec.cli[k], `${vendor} CLI is missing the ${k} section`);
        assert.match(r.gui.join("\n"), spec.gui[k], `${vendor} GUI steps are missing the ${k} section`);
      }
      assert.ok(r.verify.split("\n").length >= 4, `${vendor} verify`);
      assert.match(r.verify, /ike|ipsec|crypto|vpn/i, `${vendor} verify must show IKE/IPsec state`);
      assert.match(r.verify, routing === "bgp" ? /bgp/i : /route/i, `${vendor} verify must show the routes`);
      assert.match(r.verify, /debug|diagnose|log|sniff|test vpn|swanctl|tool|troubleshoot/i, `${vendor} must give a troubleshooting command`);
      assert.ok(r.rollback.split("\n").length >= 4, `${vendor} rollback`);
      assert.ok(!/undefined|NaN|\[object/.test(r.cli + r.gui.join("") + r.verify + r.rollback), `${vendor} renders no undefined`);
    });
  }
}

// FTD is paper-only (powered off in the lab): GUI steps and REST bodies must still cover each section, no CLI config exists.
for (const sample of ["forti-ftd", "forti-ftd-bgp"]) for (const natExempt of [false, true]) {
  test(`coverage: ftd paper-only (${sample}, NAT exemption ${natExempt})`, () => {
    const m = I.importModel(JSON.stringify(require("../src/samples.js")[sample].model)); m.natExempt = natExempt;
    const r = I.renderAll(m).sides[1], g = r.gui.join("\n");
    const bgp = m.routing.type === "bgp";
    for (const [k, re] of Object.entries({ interface: /Virtual Tunnel Interfaces/, ike: /IKE Policies/, esp: /IPSec Proposals/, vpn: /Site-to-Site VPN/, zone: /Security Zones/,
      routing: bgp ? /BGP[\s\S]*Neighbors[\s\S]*Remote AS[\s\S]*Networks/ : /Static Routing/, nat: /Policies > NAT/, firewall: /Access Control/ })) assert.match(g, re, `ftd GUI missing ${k}`);
    assert.ok(bgp ? !/Static Routing/.test(g) : true, "ftd BGP mode must not render the static route step");
    assert.match(r.api, /ikev2policies/); assert.match(r.api, /ikev2proposals/);
    assert.match(r.verify, /debug crypto ikev2/); assert.match(r.cli, /no configuration CLI/);
    assert.ok(r.rollback.length > 40);
  });
}

// NAT exemption really renders configuration (not only a note) when asked for.
test("coverage: natExempt renders real exemption config on every vendor that has a NAT engine", () => {
  const want = { panos: [/rulebase nat rules .*-nonat/, "lab-v60-pa440-chr", 0], iosxe: [/ip access-list extended .*-NONAT\n deny ip/, "lab-v60-c8kv-chr", 0],
    routeros: [/\/ip firewall nat add chain=srcnat action=accept/, "lab-v60-forti-chr", 1], vyos: [/set nat source rule \d+ exclude/, "lab-v60-forti-vyos", 1], pfsense: [/"nonat" => true/, "lab-v60-forti-pf", 1] };
  for (const [v, [re, fx, idx]] of Object.entries(want)) {
    const m = load(fx); m.natExempt = true;
    assert.match(I.renderAll(m).sides[idx].cli, re, v);
    m.natExempt = false;
    assert.doesNotMatch(I.renderAll(m).sides[idx].cli, /^( deny ip|set nat source rule \d+ exclude|\/ip firewall nat add|set rulebase nat rules|\$config\["nat"\]\["outbound"\]\["rule"\])/m, v);
  }
});

test("RouterOS BGP: instance carries AS + router ID (7.20+), connection is multihop and has no template", () => {
  const cli = I.renderAll(load("lab-v60-mesh-bgp-forti-chr")).sides[1].cli;
  assert.match(cli, /\/routing bgp instance add name=ITM-BGP as=65105 router-id=10\.255\.11\.2/);
  assert.match(cli, /\/routing bgp connection add name=ITM-FCH instance=ITM-BGP [^\n]*multihop=yes/);
  assert.doesNotMatch(cli, /templates=|bgp template/);
});

test("RouterOS IPsec policies use explicit destinations and level=unique (one SA per policy)", () => {
  const cli = I.renderAll(load("lab-v60-forti-chr")).sides[1].cli;
  const pol = cli.split("\n").filter((l) => l.startsWith("/ip ipsec policy add"));
  assert.equal(pol.length, 4);
  pol.forEach((l) => { assert.match(l, /level=unique/); assert.doesNotMatch(l, /dst-address=0\.0\.0\.0\/0/); });
});

test("PAN-OS BGP with a 4-byte AS number is flagged before it fails the commit", () => {
  const m = load("lab-v60-mesh-bgp-pavm-vyos");
  m.routing.bgp.asA = 65602; m.routing.bgp.asB = 65106;
  const codes = I.precheck(m).map((c) => c.code);
  assert.ok(codes.includes("bgp-as-2byte"), "expected bgp-as-2byte");
});

// Phase 4: API tabs carry the vendor's programmatic path; Panorama/SCM output targets the right scope and push.
test("coverage: phase 4 API tabs and management-mode scoping", () => {
  const api = { junos: /<load-configuration/, checkpoint: /mgmt_cli|add-vpn-community-star|vpn-community-star/, sophos: /<VPNIPSecConnection>|IPSecConnection/i, forcepoint: /SMC|smc/, barracuda: /REST|rest/, ftd: /ikev2policies[\s\S]*ftds2svpns/, "pan-scm": /candidate:push[\s\S]*|ike-gateways/ };
  for (const [v, re] of Object.entries(api)) assert.match(I.renderAll(load(`sim-${v}`)).sides[1].api, re, v);
  const scm = I.renderAll(load("sim-pan-scm-bgp")).sides[1];
  assert.match(scm.api, /"folder":"Branch-East"/); assert.match(scm.api, /POST \/config\/operations\/v1\/config-versions\/candidate:push/); assert.match(scm.api, /"bgp":\{"enable":true/);
  assert.doesNotMatch(scm.cli, /^set /m, "SCM CLI is reference-only (commented)");
  const pano = I.renderAll(load("sim-pan-panorama")).sides[1];
  assert.match(pano.cli, /^commit-all template-stack name TS-EDGE$/m); assert.match(pano.cli, /^commit-all shared-policy device-group DG-EDGE$/m);
  assert.match(pano.cli, /set template-stack TS-EDGE variable/); assert.match(pano.gui.join("\n"), /Overrides:/);
  const sa = I.renderAll(load("sim-pan-standalone")).sides[1];
  assert.doesNotMatch(sa.cli, /template|device-group|commit-all/); assert.match(sa.cli, /^commit$/m);
});

test("pre-checks: Panorama version, template-stack / device-group membership, zone and VR in template; SCM scope", () => {
  const imp = I.importBackup("p.xml", fs.readFileSync(new URL("../docs/examples/synthetic-panorama.xml", import.meta.url), "utf8"));
  const m = load("sim-pan-panorama");
  let codes = I.precheck(m, { imports: [imp] }).map((c) => c.level + ":" + c.code);
  for (const c of ["pano-version", "pano-device-not-in-stack", "pano-device-not-in-dg", "pano-vr-missing", "pano-template-not-in-stack", "pano-stack-missing", "pano-dg-missing"]) assert.ok(!codes.includes("error:" + c), "clean fixture has no " + c);
  Object.assign(m.sides[1], { panoramaVersion: "10.2.9", osVersion: "11.1.4", deviceSerial: "000000000099", vr: "VR-NOPE", template: "TPL-OTHER" });
  codes = I.precheck(m, { imports: [imp] }).map((c) => c.level + ":" + c.code);
  for (const c of ["pano-version", "pano-device-not-in-stack", "pano-device-not-in-dg", "pano-template-not-in-stack"]) assert.ok(codes.includes("error:" + c), "expected " + c);
  m.sides[1].template = "TPL-NET"; codes = I.precheck(m, { imports: [imp] }).map((c) => c.level + ":" + c.code);
  assert.ok(codes.includes("error:pano-vr-missing"));
  const s = load("sim-pan-scm"); delete s.sides[1].folder; s.sides[1].osVersion = "10.1.9";
  codes = I.precheck(s).map((c) => c.level + ":" + c.code);
  assert.ok(codes.includes("warn:scm-scope") && codes.includes("error:scm-version"));
});

test("pre-checks: phase 4 vendor rules", () => {
  const codes = (fx, f) => { const m = load(fx); f(m); return I.precheck(m).map((c) => c.level + ":" + c.code); };
  assert.ok(codes("sim-asa-policy", (m) => { m.routing.type = "bgp"; }).includes("error:asa-bgp-policy"));
  assert.ok(codes("sim-junos", (m) => { m.sides[1].tunnelIf = "ge-0/0/1"; }).includes("error:junos-st0"));
  assert.ok(codes("sim-checkpoint", (m) => { m.sides[1].tunnelIf = "vpnt150"; }).includes("error:cp-vti"));
  assert.ok(codes("sim-barracuda", (m) => { m.sides[1].tunnelIf = "tun0"; }).includes("error:cgf-vpnr"));
  assert.ok(codes("sim-sonicwall", (m) => { m.sides[1].tunnelIf = "SIM-TI"; }).includes("warn:sw-name"));
  // Check Point / Sophos / SonicWall have no AES-GCM in phase 1: best practice falls back to AES-CBC and says so
  for (const v of ["checkpoint", "sophos", "sonicwall", "unifi"]) {
    const m = load(`sim-${v}`); const e = I.effectiveCrypto(m);
    assert.equal(e.ike.enc, "aes-256-cbc", v); assert.ok(e.notes.some((n) => /not supported/.test(n)), v);
  }
  assert.equal(I.effectiveCrypto(load("sim-unifi")).esp.enc, "aes-256-cbc");
  assert.ok(codes("sim-unifi-policy", (m) => { m.routing.type = "bgp"; }).includes("error:unifi-bgp-policy"));
  assert.ok(codes("sim-edgerouter-policy", (m) => { m.routing.type = "bgp"; }).includes("error:er-bgp-policy"));
  assert.ok(codes("sim-edgerouter", (m) => { m.sides[1].tunnelIf = "tun0"; }).includes("error:er-vti"));
  const ok = I.precheck(load("sim-junos")).filter((c) => c.level === "error");
  assert.deepEqual(ok, []);
});
