// Lab facts: the rendered output contains the exact settings that worked live (see docs/DESIGN.md, "Generated vs worked").
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const I = require("../src/core.js");
const load = (n) => I.importModel(fs.readFileSync(new URL(`./fixtures/${n}.json`, import.meta.url), "utf8"));

test("FIPS Forti<->PA-440: strong-crypto Forti gets aes256-sha384 / aes256gcm, PAN gets aes-256-cbc+sha384 IKE", () => {
  const r = I.renderAll(load("lab-v60-fips"));
  assert.match(r.sides[0].cli, /set proposal aes256-sha384\n/);
  assert.match(r.sides[0].cli, /set proposal aes256gcm\n/);
  assert.match(r.sides[1].api, /<encryption><member>aes-256-cbc<\/member><\/encryption><hash><member>sha384<\/member><\/hash>/);
  assert.match(r.sides[1].api, /<esp><encryption><member>aes-256-gcm<\/member><\/encryption><authentication><member>none<\/member>/);
});
test("Forti policies are rendered enabled; Forti API sets the PSK without the SSH re-entry prompt", () => {
  const s = I.renderAll(load("lab-v60-fips")).sides[0];
  assert.equal((s.cli.match(/set status enable/g) || []).length, 2);
  assert.match(s.api, /POST \/api\/v2\/cmdb\/vpn\.ipsec\/phase1-interface\n[\s\S]*"psksecret": "<PSK>"/);
  assert.ok(s.notes.some((n) => /psksecret again/.test(n)));
});
test("PAN-OS XML API: one set call per object; static route carries destination+interface+nexthop together", () => {
  const api = I.renderAll(load("lab-v60-fips")).sides[1].api.split("\n");
  const rt = api.filter((l) => /static-route/.test(l));
  assert.equal(rt.length, 1);
  assert.match(rt[0], /<entry name="ITM-FIPS-RT1"><destination>10\.255\.30\.0\/24<\/destination><interface>tunnel\.12<\/interface><nexthop><ip-address>10\.255\.2\.1<\/ip-address><\/nexthop><\/entry>/);
  assert.ok(api.length < 20);
});
test("PA-440<->PA-VM: VM side is Panorama template + device group, vsys import, GCM uses non-auth", () => {
  const vm = I.renderAll(load("lab-v60-pa-vm")).sides[1].api;
  assert.match(vm, /template\/entry\[@name='TPL-EXAMPLE'\]/);
  assert.match(vm, /device-group\/entry\[@name='DG-EXAMPLE'\]\/pre-rulebase/);
  assert.match(vm, /import\/network&element=<interface><member>tunnel\.11<\/member><member>loopback\.11<\/member>/);
  assert.match(vm, /<hash><member>non-auth<\/member><\/hash>/);
  assert.match(vm, /<template-stack><name>TS-EXAMPLE<\/name>/);
});
test("IOS XE: IKEv2 proposal/policy/keyring/profile, transform-set, ipsec profile, VTI", () => {
  const c = I.renderAll(load("lab-v60-c8kv")).sides[1].cli;
  for (const re of [/crypto ikev2 proposal ITM-C8K-IKE\n encryption aes-gcm-256\n prf sha384\n group 20/, /crypto ikev2 policy ITM-C8K-POL\n match address local 172\.16\.60\.245/,
    /crypto ikev2 keyring ITM-C8K-KR\n peer ITM-C8K-PEER\n  address 172\.16\.60\.242\n  pre-shared-key <PSK>/, /crypto ipsec transform-set ITM-C8K-IPSEC esp-gcm 256/,
    /set pfs group20/, /interface Tunnel13\n[\s\S]*tunnel mode ipsec ipv4\n tunnel destination 172\.16\.60\.242\n tunnel protection ipsec profile ITM-C8K-IPSEC-PROF/,
    /ip route 10\.255\.50\.0 255\.255\.255\.0 Tunnel13 10\.255\.4\.1/]) assert.match(c, re);
  const f = I.renderAll(load("lab-v60-forti-c8kv")).sides[1].cli;
  assert.match(f, /encryption aes-cbc-256\n integrity sha384/, "Forti strong-crypto forces CBC IKE on the router too");
});
test("an opted-in PSK is XML-escaped in PAN-OS API output", () => {
  const a = I.renderAll(load("lab-v60-fips"), { psk: "a&b<c" }).sides[1].api;
  assert.match(a, /<key>a&amp;b&lt;c<\/key>/);
});
test("BGP: every renderer emits AS, router-id, neighbour on the peer tunnel address, and the advertised net with an anchor route", () => {
  const fp = I.renderAll(load("lab-v60-bgp-forti-pa"));
  assert.match(fp.sides[0].cli, /config router bgp\n    set as 65101\n    set router-id 10\.255\.7\.1\n    config neighbor\n        edit "10\.255\.7\.2"\n            set remote-as 65102/);
  assert.match(fp.sides[0].cli, /config network\n        edit 0\n            set prefix 10\.255\.31\.0 255\.255\.255\.0/);
  assert.match(fp.sides[0].cli, /set dst 10\.255\.31\.0 255\.255\.255\.0\n        set blackhole enable/);
  assert.ok(!/static-route[^\n]*BGPFP-RT1/.test(fp.sides[1].api), "no static route to the peer net in BGP mode");
  assert.match(fp.sides[1].api, /<local-as>65102<\/local-as>/);
  assert.match(fp.sides[1].api, /<nexthop><discard\/><\/nexthop>/);
  assert.match(fp.sides[1].api, /<peer-as>65101<\/peer-as><local-address><interface>tunnel\.14<\/interface>/);
  assert.match(fp.sides[1].api, /redist-rules&element=<entry name="ITM-BGPFP-ADV">/);
  const fc = I.renderAll(load("lab-v60-bgp-forti-c8kv")).sides[1].cli;
  assert.match(fc, /router bgp 65103\n bgp router-id 10\.255\.8\.2\n bgp log-neighbor-changes\n neighbor 10\.255\.8\.1 remote-as 65101/);
  assert.match(fc, / address-family ipv4\n  network 10\.255\.82\.0 mask 255\.255\.255\.0\n  neighbor 10\.255\.8\.1 activate/);
  const ftd = I.renderAll(I.importModel(JSON.stringify(require("../src/samples.js")["forti-ftd-bgp"].model))).sides[1];
  assert.match(ftd.api, /virtualrouters\/<default VR id>\/bgp/);
  assert.match(ftd.api, /"autonomousSystemNumber": "65003"/);
});
test("static mode output has no BGP", () => {
  for (const f of ["lab-v60-fips", "lab-v60-c8kv"]) for (const s of I.renderAll(load(f)).sides) assert.ok(!/router bgp|protocol bgp|<bgp>/i.test(s.cli + s.api), f);
});

test("lab: existingTunnel renders routing only (no phase 1, policies or crypto)", () => {
  for (const f of ["lab-v60-fips-bgp", "lab-v60-fc8-bgp"]) for (const s of I.renderAll(load(f)).sides) {
    const all = s.cli + s.api;
    assert.ok(!/phase1-interface|ike-crypto|crypto ikev2|firewall\/policy|ike gateway|ipsec-crypto|crypto ipsec/i.test(all), f);
    assert.ok(/bgp/i.test(all), f);
  }
});

test("lab: Forti BGP REST adds neighbours/networks one by one (never replaces the first tunnel's)", () => {
  const api = I.renderAll(load("lab-v60-fips-bgp")).sides[0].api;
  assert.match(api, /POST \/api\/v2\/cmdb\/router\/bgp\/neighbor/);
  assert.match(api, /POST \/api\/v2\/cmdb\/router\/bgp\/network/);
  assert.ok(!/"neighbor": \[/.test(api));
});

test("lab: RouterOS output has the verified shape", () => {
  const c = I.renderAll(load("lab-v60-forti-chr")).sides[1].cli;
  assert.match(c, /\/ip ipsec proposal add name=ITM-FCH-PROP enc-algorithms=aes-256-gcm auth-algorithms="" pfs-group=ecp384/);
  assert.match(c, /\/ip ipsec profile add name=ITM-FCH-PROF enc-algorithm=aes-256 hash-algorithm=sha384 dh-group=ecp384/);
  assert.match(c, /src-address=10\.255\.91\.0\/24 dst-address=10\.255\.35\.0\/24 [^\n]*level=unique/);
  assert.match(c, /\/ip address add address=10\.255\.11\.2\/32 interface=ITM-T11/);
  assert.match(c, /\/ip route add dst-address=10\.255\.35\.0\/24 gateway=172\.16\.60\.241/);
  assert.ok(!/undefined|NaN/.test(c));
});

test("lab: VyOS output has the verified shape", () => {
  const c = I.renderAll(load("lab-v60-forti-vyos")).sides[1].cli;
  assert.match(c, /^configure\n/);
  assert.match(c, /set vpn ipsec site-to-site peer ITM-FVY vti bind vti1/);
  assert.match(c, /set vpn ipsec esp-group ITM-FVY-ESP proposal 1 encryption aes256gcm128/);
  assert.ok(!/esp-group ITM-FVY-ESP proposal 1 hash/.test(c));
  assert.ok(!/next-hop \S+ description/.test(c));
  assert.match(c, /commit\nsave$/);
});

test("lab: every mesh tunnel uses its own /30 (10.255.6.0/30 stays reserved for the FTD)", () => {
  const mesh = ["lab-v60-fips", "lab-v60-pa-vm", "lab-v60-c8kv", "lab-v60-forti-c8kv", "lab-v60-forti-pavm", "lab-v60-c8kv-pavm", "lab-v60-forti-chr", "lab-v60-pa440-chr", "lab-v60-pavm-chr", "lab-v60-c8kv-chr",
    "lab-v60-forti-vyos", "lab-v60-pa440-vyos", "lab-v60-pavm-vyos", "lab-v60-c8kv-vyos", "lab-v60-chr-vyos"];
  const nets = mesh.map((f) => I.parseCidr(load(f).sides[0].tunnelIp).cidr);
  assert.equal(new Set(nets).size, nets.length, nets.join(" "));
  assert.ok(!nets.includes("10.255.6.0/30"));
});

test("PAN-OS gateway facing a RouterOS peer: NAT-T on, passive mode, one proxy ID per policy pair (CLI, API, GUI)", () => {
  for (const f of ["lab-v60-pa440-chr", "lab-v60-pavm-chr"]) {
    const s = I.renderAll(load(f)).sides[0];
    assert.match(s.cli, /protocol-common nat-traversal enable yes/, f);
    assert.match(s.cli, /protocol-common passive-mode yes/, f);
    assert.equal((s.cli.match(/auto-key proxy-id \S+ local /g) || []).length, 4, f);
    assert.match(s.api, /<passive-mode>yes<\/passive-mode>/, f);
    assert.equal((s.api.match(/<entry name="ITM-\w+-P\d">/g) || []).length, 4, f);
    assert.ok(s.gui.some((g) => /Passive Mode on/.test(g)), f);
    assert.ok(s.gui.some((g) => /NAT Traversal on/.test(g)), f);
    assert.ok(s.gui.some((g) => /one per policy of the MikroTik peer/.test(g)), f);
  }
});
test("PAN-OS gateway facing a non-RouterOS peer keeps NAT-T off and has no passive mode or generated proxy IDs", () => {
  const s = I.renderAll(load("lab-v60-fips")).sides[1];
  assert.match(s.cli, /nat-traversal enable no/);
  assert.doesNotMatch(s.cli, /passive-mode/);
  assert.doesNotMatch(s.cli, /proxy-id/);
});
test("pfSense FRR steps carry the eBGP policy, null route and static-route cleanup advice", () => {
  const g = I.renderAll(load("lab-v60-mesh-bgp-forti-pf")).sides[1].gui.join("\n");
  assert.match(g, /PERMIT-ALL/);
  assert.match(g, /Raw Config tab/);
  assert.match(g, /Null routes/);
});

test("pfSense <-> RouterOS: tunnel-mode Phase 2 per selector pair, not a VTI", () => {
  const r = I.renderAll(load("lab-v60-chr-pf"));
  const pf = r.sides[1];
  assert.match(pf.cli, /"mode": "tunnel"/);
  assert.equal((pf.cli.match(/"mode": "tunnel"/g) || []).length, 4);
  assert.ok(!/"mode": "vti"/.test(pf.cli), "no VTI phase 2");
  assert.match(pf.cli, /foreach \(\$t\["phase2"\] as \$p2\)/);
  assert.match(pf.cli, /tunnel address/);
  assert.ok(!/interfaces"]\["opt/.test(pf.cli) && !/\$config\["interfaces"\]\["opt/.test(pf.cli), "no OPT VTI assignment");
  assert.match(pf.cli, /descr" => "ITM-RPF tunnel address"/);
  assert.match(pf.cli, /"subnet_bits" => "32"/);
  assert.match(pf.cli, /while \(isset\(\$used\[\$r\]\)\)/);
  assert.ok(pf.notes.some((n) => /tunnel-mode Phase 2s/.test(n)));
  // RouterOS side still has four unique policies
  const ros = r.sides[0];
  assert.equal((ros.cli.match(/level=unique/g) || []).length, 4);
});

test("VyOS output includes a task-scheduler job that brings the VTI back up after a DPD or IKE restart", () => {
  const vy = I.renderAll(load("lab-v60-forti-vyos")).sides[1];
  assert.match(vy.cli, /set vpn ipsec ike-group ITM-FVY-IKE dead-peer-detection action restart/);
  assert.match(vy.cli, /set system task-scheduler task ITM-up-vti1 interval 1/);
  assert.match(vy.cli, /set system task-scheduler task ITM-up-vti1 executable path '\/bin\/ip'/);
  assert.match(vy.cli, /set system task-scheduler task ITM-up-vti1 executable arguments 'link set dev vti1 up'/);
  assert.match(vy.rollback, /delete system task-scheduler task ITM-up-vti1/);
});

test("BIG-IP <-> RouterOS: NAT-T off and the BIG-IP is the IKE responder", () => {
  const r = I.renderAll(load("lab-v60-f5-chr"));
  const ros = r.sides[0].cli;
  const f5 = r.sides[1].cli;
  assert.match(ros, /nat-traversal=no/);
  assert.match(f5, /nat-traversal off/);
  assert.match(f5, /passive true/);
  const checks = I.precheck(load("lab-v60-f5-chr"));
  assert.ok(checks.some((c) => c.code === "f5-ros" && c.level === "warn"));
  assert.ok(!checks.some((c) => c.code === "f5-ros-natt"));
});
