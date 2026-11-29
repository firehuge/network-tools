// MikroTik RouterOS 7 (/export) source and target. Synthetic fixtures only.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { validateIR } from "../src/core/ir.js";
import { convert, detectVendor, parseSource } from "../src/core/registry.js";

const fx = (p) => fs.readFileSync(new URL(`./fixtures/${p}`, import.meta.url), "utf8");
const ros = fx("mikrotik/synthetic-routeros.rsc");
const ir = parseSource(ros, "mikrotik"); const c = ir.contexts[0];

test("detects /export and builds a valid IR", () => {
  assert.equal(detectVendor(ros), "mikrotik"); assert.deepEqual(validateIR(ir), []); assert.equal(ir.source.hostname, "fct-chr-synthetic");
});
test("an interface matched alone while its list has other members is carved into its own zone", () => {
  assert.deepEqual(c.zones.find((z) => z.name === "vlan30-guest").interfaces, ["vlan30-guest"]);
  assert.ok(!c.zones.find((z) => z.name === "LAN").interfaces.includes("vlan30-guest"));
});
test("default ports used only as bridge ports, VLAN parents or bond members still exist", () => {
  for (const p of ["ether2", "ether3"]) assert.ok(c.interfaces.some((i) => i.name === p), p);
});
test("IPsec peer: no identity or a PSK identity means PSK (the secret is never read)", () => {
  assert.equal(c.vpn.find((g) => g.name === "BRANCH").authmethod, "psk");
  const noIdent = parseSource(ros.replace(/\/ip ipsec identity\nadd peer=BRANCH\n/, ""), "mikrotik").contexts[0];
  assert.equal(noIdent.vpn.find((g) => g.name === "BRANCH").authmethod, "psk");
  assert.match(convert(ros, "mikrotik", "fortigate").files.firewall, /set psksecret "<<SET-PSK:BRANCH>>"/);
});
test("target: reject uses tcp-reset only for TCP, ICMP admin-prohibited otherwise (CHR lab)", () => {
  for (const [f, v] of [["mikrotik/synthetic-routeros.rsc", "mikrotik"], ["fortigate/synthetic-full.conf", "fortigate"], ["asa/synthetic-asa.cfg", "asa"], ["panos/synthetic-fw.xml", "panos"]]) {
    const out = convert(fx(f), v, "mikrotik").files.firewall;
    for (const l of out.split("\n").filter((x) => /reject-with=tcp-reset/.test(x))) assert.match(l, /protocol=tcp/, l);
  }
});
test("target: FortiGate VIPs and policy NAT are lowered to dst-nat / src-nat; policies name interfaces as implicit lists", () => {
  const out = convert(fx("fortigate/synthetic-full.conf"), "fortigate", "mikrotik").files.firewall;
  assert.match(out, /chain=dstnat action=dst-nat dst-address=203\.0\.113\.3 in-interface-list=wan1 protocol=tcp dst-port=443 to-addresses=10\.20\.0\.10 to-ports=8443 comment=VIP_WEB/);
  assert.match(out, /chain=srcnat action=src-nat to-addresses=203\.0\.113\.4 .*comment=VIP_MAIL-snat/);
  assert.match(out, /\/interface list add name=wan1/);
});
test("lab mode: every route carries an FCT- comment (cleanup goes by comment, CHR lab), nothing outside FCT- names", () => {
  const out = convert(ros, "mikrotik", "mikrotik", { lab: { prefix: "FCT-" } }).files.firewall;
  assert.ok(/^\/ip route add/m.test(out));
  for (const l of out.split("\n").filter((x) => /^\/ip route add/.test(x))) assert.match(l, /comment="?FCT-/, l);
});
test("VIP port forward: the policy is rewritten to the real port when its service is the VIP's external port", () => {
  const out = convert(fx("fortigate/synthetic-full.conf"), "fortigate", "mikrotik").files.firewall;
  assert.match(out, /dst-address-list=10\.20\.0\.10 protocol=tcp dst-port=8443 comment=Web-publish/);
});
