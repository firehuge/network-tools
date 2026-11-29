// Set-lines -> XML converter used by the lab harness (load into a candidate via the XML API).
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { setLinesToTree, find, innerXml, tokenize } from "../src/core/panos-xml.js";

const fw = (t) => setLinesToTree(t, "firewall");
const xml = (t, path = ["devices", "localhost.localdomain"]) => innerXml(find(fw(t), path));

test("tokenize handles quotes and member lists", () => {
  assert.deepEqual(tokenize('address "A B" ip-netmask 10.0.0.0/8'), ["address", "A B", "ip-netmask", "10.0.0.0/8"]);
  assert.deepEqual(tokenize("zone z network layer3 [ ethernet1/1 ethernet1/2 ]"), ["zone", "z", "network", "layer3", ["ethernet1/1", "ethernet1/2"]]);
});

test("interfaces, units and flags", () => {
  const x = xml("set network interface ethernet ethernet1/4 layer3 units ethernet1/4.10 ip 10.0.0.1/24\nset network interface ethernet ethernet1/5 layer3\nset network virtual-router default routing-table ip static-route r1 nexthop discard");
  assert.match(x, /<entry name="ethernet1\/4"><layer3><units><entry name="ethernet1\/4.10"><ip><entry name="10.0.0.1\/24"><\/entry><\/ip>/);
  assert.match(x, /<entry name="ethernet1\/5"><layer3><\/layer3><\/entry>/);
  assert.match(x, /<nexthop><discard><\/discard><\/nexthop>/);
});

test("'any' is a choice for proxy-id protocol but a value for NAT service", () => {
  const x = xml("set network tunnel ipsec t auto-key proxy-id p protocol any\nset rulebase nat rules n service any\nset rulebase nat rules n to [ untrust ]\nset network virtual-router v protocol redist-profile R action redist");
  assert.match(x, /<protocol><any><\/any><\/protocol>/);
  assert.match(x, /<service>any<\/service>/);
  assert.match(x, /<to><member>untrust<\/member><\/to>/);
  assert.match(x, /<action><redist><\/redist><\/action>/);
});

test("shared and Panorama template/device-group placement", () => {
  const t = fw("set shared log-settings syslog S server s1 server 192.0.2.1");
  assert.match(innerXml(t.children.get("shared")), /<log-settings><syslog><entry name="S"><server><entry name="s1"><server>192.0.2.1<\/server>/);
  const p = setLinesToTree("set template T config devices localhost.localdomain network interface tunnel units tunnel.1\nset device-group D address a ip-netmask 10.0.0.0/8", "panorama");
  const px = innerXml(find(p, ["devices", "localhost.localdomain"]));
  assert.match(px, /<template><entry name="T"><config><devices><entry name="localhost.localdomain"><network><interface><tunnel><units><entry name="tunnel.1">/);
  assert.match(px, /<device-group><entry name="D"><address><entry name="a"><ip-netmask>10.0.0.0\/8<\/ip-netmask>/);
});

test("golden outputs convert to well-formed XML", () => {
  for (const f of ["fgt-full.panos.set", "fgt-full.panorama.set", "fgt-multivdom.panos.set", "fgt-multivdom.panorama.set"]) {
    const text = fs.readFileSync(new URL(`./golden/${f}`, import.meta.url), "utf8");
    const out = innerXml(find(setLinesToTree(text, f.includes("panorama") ? "panorama" : "firewall"), ["devices", "localhost.localdomain"]));
    let depth = 0; for (const m of out.matchAll(/<(\/?)([a-z0-9-]+)[^>]*>/g)) { depth += m[1] ? -1 : 1; assert.ok(depth >= 0, f); }
    assert.equal(depth, 0, f);
  }
});

test("member list under a token that elsewhere opens named entries (vsys import virtual-router)", () => {
  const xml = innerXml(setLinesToTree("set vsys vsys2 import network virtual-router [ vr-a ]\nset network virtual-router vr-a interface [ ethernet1/3 ]"));
  assert.ok(xml.includes("<import><network><virtual-router><member>vr-a</member></virtual-router></network></import>"));
  assert.ok(xml.includes('<network><virtual-router><entry name="vr-a"><interface><member>ethernet1/3</member>'));
});
