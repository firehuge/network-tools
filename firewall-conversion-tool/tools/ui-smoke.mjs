// Browser smoke test of the built page: upload -> interface mapping grid -> convert -> outputs, with synthetic data only.
// Needs playwright-core and a Chrome/Chromium (not a repo dependency):
//   npm i --no-save playwright-core && CHROME=/usr/bin/google-chrome node tools/ui-smoke.mjs [shot.png]
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
const { chromium } = await import("playwright-core");
const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const page0 = "file://" + path.join(root, "firewall-conversion-tool.html");
const fixture = path.join(root, "tests/fixtures/fortigate/synthetic-multivdom-full.conf");
const browser = await chromium.launch({ executablePath: process.env.CHROME || "/usr/bin/google-chrome", headless: true });
const ctx = await browser.newContext({ acceptDownloads: true }); const page = await ctx.newPage();
const errors = [], requests = [];
page.on("pageerror", (e) => errors.push(e.message)); page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
page.on("request", (r) => !r.url().startsWith("file:") && !r.url().startsWith("blob:") && !r.url().startsWith("data:") && requests.push(r.url()));
const step = (s) => console.log("ok -", s);
await page.goto(page0); await page.waitForSelector("#tgtVendor option", { state: "attached" });
step("page loads, version " + (await page.textContent("#ver")));

await page.setInputFiles("#file", fixture);
await page.waitForSelector("#map table tr:nth-child(2)", { state: "attached" });
assert.equal(await page.textContent("#detected"), "fortigate");
assert.match(await page.textContent("#status"), /root.*TENANT2/);
const rows = await page.$$eval("#map table tr", (trs) => trs.slice(1).map((tr) => [...tr.children].map((td) => td.querySelector("select")?.value ?? td.textContent)));
assert.ok(rows.some((r) => r[0] === "TENANT2"), "TENANT2 rows in the grid");
const selects = await page.$$("#map select[data-if]"); assert.ok(selects.length >= 4);
step(`mapping grid: ${rows.length} rows, ${selects.length} port selectors, contexts root + TENANT2`);

// Auto-mapped ports step aside for an explicit choice; two explicit choices on one port -> warning.
const ifs = await page.$$eval("#map select[data-if]", (ss) => ss.map((s) => [s.dataset.if, s.value]));
const [a, b] = ifs.filter(([, v]) => v !== "skip");
await page.selectOption(`#map select[data-if="${a[0]}"]`, b[1]);
assert.equal(await page.inputValue(`#map select[data-if="${b[0]}"]`), a[1], "auto-mapped port moves to the freed port");
assert.equal(await page.textContent("#mapWarn"), "");
await page.selectOption(`#map select[data-if="${b[0]}"]`, b[1]);
assert.match(await page.textContent("#mapWarn"), new RegExp(`${b[1].replace("/", "\\/")} <- `));
step(`auto ports step aside; duplicate explicit target warns (${a[0]}, ${b[0]} -> ${b[1]})`);
await page.click("#analyze"); assert.equal(await page.textContent("#mapWarn"), "");

// Remap one port to a free port and check the output uses it.
const free = (await page.$$eval(`#map select[data-if="${a[0]}"] option`, (os) => os.map((o) => o.value))).filter((v) => /ethernet/.test(v) && !ifs.some(([, x]) => x === v)).pop();
await page.selectOption(`#map select[data-if="${a[0]}"]`, free);
await page.click("#go");
let out = await page.inputValue("#out");
const ipA = rows.find((r) => r[1] === a[0])[3];
assert.ok(out.includes(`set network interface ethernet ${free} layer3 ip ${ipA}`), `${a[0]}'s address on remapped port ${free}`);
assert.match(out, /set vsys vsys2 /);
step(`remap ${a[0]}: ${a[1]} -> ${free} reflected in firewall output (multi-vsys)`);

await page.click('#tabs button[data-tab="panorama"]'); out = await page.inputValue("#out");
assert.match(out, /set template FCT-TPL config devices localhost\.localdomain network interface ethernet/);
assert.match(out, /set device-group FCT-DG-TENANT2 pre-rulebase security rules/);
step("Panorama tab: template + per-VDOM device groups");
await page.click('#tabs button[data-tab="guide"]'); assert.ok((await page.inputValue("#out")).length > 20); step("manual steps tab");
assert.ok((await page.$$("#report table.report tr")).length > 3); step("report table rendered");

// Save map, reset, load map back.
const [dl] = await Promise.all([page.waitForEvent("download"), page.click("#saveMap")]);
const mapFile = path.join(os.tmpdir(), "fct-ui-map.json"); await dl.saveAs(mapFile);
assert.equal(JSON.parse(fs.readFileSync(mapFile, "utf8")).map[a[0]], free);
await page.click("#analyze"); assert.equal(await page.inputValue(`#map select[data-if="${a[0]}"]`), a[1]);
await page.setInputFiles("#loadMap", mapFile); await page.waitForFunction(([n, v]) => document.querySelector(`#map select[data-if="${n}"]`)?.value === v, [a[0], free]);
fs.rmSync(mapFile); step("save map / reset / load map round trip");

// PAN-OS source -> FortiGate target.
await page.selectOption("#tgtCatalog", "fortinet"); await page.selectOption("#formFactor", "virtual");
assert.equal(await page.inputValue("#tgtVendor"), "fortigate"); assert.ok(await page.isHidden("#dg"), "Panorama fields hidden for FortiGate");
await page.setInputFiles("#file", path.join(root, "tests/fixtures/panos/synthetic-fw.xml"));
await page.waitForFunction(() => document.querySelector("#detected").textContent === "panos");
await page.waitForSelector('#map select[data-if="ethernet1/2"]', { state: "attached" });
assert.equal(await page.inputValue('#map select[data-if="ethernet1/2"]'), "port2");
await page.selectOption('#map select[data-if="ethernet1/2"]', "port7");
await page.click("#go"); out = await page.inputValue("#out");
assert.match(out, /config firewall vip/); assert.match(out, /edit "port7"\n\s+set vdom "root"\n\s+set ip 10\.10\.1\.1 255\.255\.255\.0/);
const hdr = await page.$$eval("#report table.report th", (ths) => ths.map((t) => t.textContent)); assert.ok(hdr.includes("Verified by"));
assert.match(await page.textContent("#report"), /Vendor limitations[\s\S]*doc-inferred/);
step("PAN-OS -> FortiGate: detect, port remap ethernet1/2 -> port7, VIPs, basis column, limitations");

// Cisco ASA source -> FortiGate, then -> PAN-OS.
await page.setInputFiles("#file", path.join(root, "tests/fixtures/asa/synthetic-asa.cfg"));
await page.waitForFunction(() => document.querySelector("#detected").textContent === "asa");
await page.waitForSelector('#map select[data-if="GigabitEthernet0/0"]', { state: "attached" });
await page.click("#go"); out = await page.inputValue("#out");
assert.match(out, /edit "OUTSIDE_MAP-10"\n\s+set interface "port1"/); assert.match(out, /set name "seclevel-voice"/);
assert.match(await page.textContent("#report"), /Source: ASA ACLs match real/);
await page.selectOption("#tgtCatalog", "paloalto"); await page.waitForFunction(() => document.querySelector("#tgtVendor").value === "panos");
await page.click("#go"); out = await page.inputValue("#out");
assert.match(out, /set rulebase nat rules H_WEB2-nat destination-translation translated-port 443/);
step("ASA -> FortiGate and ASA -> PAN-OS: detect, crypto map tunnel, seclevel rules, NAT, source limitations");

await page.setInputFiles("#file", path.join(root, "tests/fixtures/ftd/synthetic-ftd.cfg"));
await page.waitForFunction(() => document.querySelector("#detected").textContent === "ftd");
await page.click("#go"); out = await page.inputValue("#out");
assert.match(out, /set rulebase security rules Block-Social disabled yes/);
step("FTD -> PAN-OS: detect, FMC rule names, L7 rule disabled");

await page.setInputFiles("#file", path.join(root, "tests/fixtures/srx/synthetic-srx.set"));
await page.waitForFunction(() => document.querySelector("#detected").textContent === "srx");
await page.click("#go"); out = await page.inputValue("#out");
assert.match(out, /set rulebase security rules social disabled yes/); assert.match(out, /set rulebase security rules web-in service \[ TCP-8443 \]/);
assert.match(await page.textContent("#report"), /Source: .*display set/);
step("SRX -> PAN-OS: detect, AppSecure rule disabled, pre-NAT destination port, source limitations");

await page.setInputFiles("#file", path.join(root, "tests/fixtures/checkpoint/synthetic-cp.json"));
await page.waitForFunction(() => document.querySelector("#detected").textContent === "checkpoint");
await page.click("#go"); out = await page.inputValue("#out");
assert.match(out, /set rulebase security rules web-in destination \[ H_WEB-nat \]/); assert.match(out, /set rulebase security rules social disabled yes/);
assert.match(await page.textContent("#report"), /Source: Rules have no zones/);
step("Check Point -> PAN-OS: detect JSON bundle, topology zones, pre-NAT destination, App Control rule disabled");

await page.selectOption("#tgtVendor", "asa"); await page.click("#go"); out = await page.inputValue("#out");
assert.match(out, /^access-group \S+_access_in in interface \S+$/m); assert.match(out, /^nat \(DMZZone,ExternalZone\) \d+ source static H_WEB H_WEB-nat/m); assert.match(out, /pre-shared-key <<SET-PSK:/);
assert.match(await page.textContent("#report"), /ASA ACLs have no egress zone/);
step("Check Point -> Cisco ASA: interface ACLs, twice NAT, PSK placeholders, ASA limits in the report");

await page.selectOption("#tgtVendor", "panos");
await page.setInputFiles("#file", path.join(root, "tests/fixtures/sophos/synthetic-sfos.xml"));
await page.waitForFunction(() => document.querySelector("#detected").textContent === "sophos");
await page.click("#go"); out = await page.inputValue("#out");
assert.match(out, /security rules web-in to \[ WAN \]/); assert.match(out, /security rules admins-ssh disabled yes/);
assert.match(await page.textContent("#report"), /Source: .*Entities\.xml/);
step("Sophos -> PAN-OS: detect Entities.xml, DNAT rule on the pre-NAT zone, user rule disabled, source limitations");

await page.setInputFiles("#file", path.join(root, "tests/fixtures/sonicwall/synthetic-sonicos.txt"));
await page.waitForFunction(() => document.querySelector("#detected").textContent === "sonicwall");
await page.click("#go"); out = await page.inputValue("#out");
assert.match(out, /security rules web-in to \[ WAN \]/); assert.match(out, /security rules admins-ssh disabled yes/);
assert.match(await page.textContent("#report"), /SonicOS E-CLI reference/);
step("SonicWall -> PAN-OS: detect show current-config, DNAT rule on the pre-NAT zone, user rule disabled, source limitations");

await page.setInputFiles("#file", path.join(root, "tests/fixtures/forcepoint/synthetic-smc.xml"));
await page.waitForFunction(() => document.querySelector("#detected").textContent === "forcepoint");
await page.click("#go"); out = await page.inputValue("#out");
assert.match(out, /security rules dmz-web from \[ Internal \]/); assert.match(out, /security rules admins-ssh disabled yes/);
assert.match(await page.textContent("#report"), /SMC Export elements XML/);
step("Forcepoint -> PAN-OS: detect SMC export, Jump rule inlined with route-lookup zones, user rule disabled, source limitations");

await page.setInputFiles("#file", path.join(root, "tests/fixtures/barracuda/synthetic-cgf.json"));
await page.waitForFunction(() => document.querySelector("#detected").textContent === "barracuda");
await page.click("#go"); out = await page.inputValue("#out");
assert.match(out, /security rules lan-out to \[ port2 \]/); assert.match(out, /security rules admin-ssh disabled yes/);
assert.match(await page.textContent("#report"), /barracuda-export\.sh/);
step("Barracuda -> PAN-OS: detect FCT bundle, Internet via the WAN zone, user rule disabled, source limitations");

// MikroTik / VyOS / pfSense as sources and as targets (virtual, physical model with a verified port layout, generic appliance).
await page.selectOption("#tgtCatalog", "paloalto"); await page.waitForFunction(() => document.querySelector("#tgtVendor").value === "panos");
await page.setInputFiles("#file", path.join(root, "tests/fixtures/mikrotik/synthetic-routeros.rsc"));
await page.waitForFunction(() => document.querySelector("#detected").textContent === "mikrotik");
await page.click("#go"); out = await page.inputValue("#out");
assert.match(out, /set rulebase security rules guest-web /); assert.match(await page.textContent("#report"), /Source: /);
step("MikroTik -> PAN-OS: detect /export, carved guest zone, source limitations");

await page.selectOption("#tgtCatalog", "mikrotik"); await page.selectOption("#formFactor", "physical"); await page.selectOption("#platform", "RB5009UG+S+IN");
assert.equal(await page.inputValue("#tgtVendor"), "mikrotik"); assert.match(await page.textContent("#mgmtNote"), /in-band/);
await page.setInputFiles("#file", path.join(root, "tests/fixtures/vyos/synthetic-vyos.set"));
await page.waitForFunction(() => document.querySelector("#detected").textContent === "vyos");
await page.waitForSelector('#map select[data-if="eth1"]', { state: "attached" });
const rbPorts = await page.$$eval('#map select[data-if="eth1"] option', (os) => os.map((o) => o.value)); assert.ok(rbPorts.includes("sfp-sfpplus1"), "RB5009 ports in the grid");
await page.selectOption('#map select[data-if="eth1"]', "sfp-sfpplus1");
await page.click("#go"); out = await page.inputValue("#out");
assert.match(out, /^\/ip firewall filter add chain=forward /m); assert.match(out, /sfp-sfpplus1/);
step("VyOS -> MikroTik RB5009 (physical, verified ports): eth1 -> sfp-sfpplus1 reflected, filter rules");

await page.selectOption("#tgtCatalog", "vyos"); await page.selectOption("#formFactor", "physical");
assert.equal(await page.inputValue("#platform"), "generic"); assert.equal(await page.isHidden("#nicsWrap"), false);
await page.selectOption("#formFactor", "cloud"); assert.ok((await page.$$eval("#platform option", (os) => os.map((o) => o.value))).includes("aws"));
await page.setInputFiles("#file", path.join(root, "tests/fixtures/pfsense/synthetic-config.xml"));
await page.waitForFunction(() => document.querySelector("#detected").textContent === "pfsense");
await page.click("#go"); out = await page.inputValue("#out");
assert.match(out, /^set firewall zone \S+ default-action 'drop'$/m); assert.match(out, /^set nat destination rule /m);
step("pfSense -> VyOS (generic physical appliance, then cloud): zones, destination NAT");

await page.selectOption("#tgtCatalog", "pfsense"); await page.selectOption("#formFactor", "physical"); await page.selectOption("#platform", "Netgate 4200");
await page.setInputFiles("#file", path.join(root, "tests/fixtures/fortigate/synthetic-multivdom-full.conf"));
await page.waitForFunction(() => document.querySelector("#detected").textContent === "fortigate");
await page.click("#go"); out = await page.inputValue("#out");
assert.match(out, /<if>igc[0-3]<\/if>/); assert.match(out, /<name>TENANT2_/);
await page.click('#tabs button[data-tab="guide"]'); assert.match(await page.inputValue("#out"), /Several source contexts/);
await page.click('#tabs button[data-tab="firewall"]');
step("FortiGate multi-VDOM -> pfSense Netgate 4200: igc ports, per-VDOM prefixes, guide note");

await page.selectOption("#tgtCatalog", "ubiquiti-edgeos"); await page.selectOption("#formFactor", "physical"); await page.selectOption("#platform", "EdgeRouter X (ER-X)");
await page.setInputFiles("#file", path.join(root, "tests/fixtures/unifi/synthetic-unifi.json"));
await page.waitForFunction(() => document.querySelector("#detected").textContent === "unifi");
await page.click("#go"); out = await page.inputValue("#out");
assert.match(out, /^set service nat rule \d+ type destination$/m); assert.match(out, /^set zone-policy zone /m); assert.match(out, /^set interfaces ethernet eth[0-4] /m); assert.doesNotMatch(out, /^set firewall ipv4 /m);
step("UniFi -> EdgeOS ER-X (unverified ports): detect, service nat, zone-policy, eth0..eth4");

await page.selectOption("#tgtCatalog", "ubiquiti-unifi"); await page.selectOption("#formFactor", "physical"); await page.selectOption("#platform", "Cloud Gateway Ultra (UCG-Ultra)");
await page.setInputFiles("#file", path.join(root, "tests/fixtures/edgeos/synthetic-edgeos.set"));
await page.waitForFunction(() => document.querySelector("#detected").textContent === "edgeos");
await page.click("#go"); out = await page.inputValue("#out"); { const j = JSON.parse(out); assert.equal(j._fct_format, "unifi-network-import-plan"); assert.ok(j.firewall_policy.length > 3); assert.ok(j.portforward.length >= 1); }
step("EdgeOS -> UniFi UCG-Ultra: detect, JSON import plan with policies and port forwards");

await page.selectOption("#tgtCatalog", "paloalto"); await page.selectOption("#formFactor", "cloud"); await page.selectOption("#platform", "aws");
assert.match(await page.textContent("#ffNote"), /same vendor's virtual firewall/); assert.match(await page.textContent("#ffNote"), /AWS Network Firewall/);
await page.setInputFiles("#file", path.join(root, "tests/fixtures/fortigate/synthetic-full.conf"));
await page.waitForFunction(() => document.querySelector("#detected").textContent === "fortigate");
await page.click("#go"); await page.click('#tabs button[data-tab="guide"]'); { const g = await page.inputValue("#out"); assert.match(g, /^1\. Cloud target: VM-Series in AWS/); assert.match(g, /Elastic IPs/); assert.match(g, /Not supported: converting to a cloud-native firewall/); }
await page.click('#tabs button[data-tab="firewall"]');
step("FortiGate -> PAN-OS cloud (VM-Series in AWS): definition next to the form factor, cloud notes in the guide");

if (process.argv[2]) { await page.screenshot({ path: process.argv[2], fullPage: true }); step("screenshot " + process.argv[2]); }
assert.deepEqual(errors, [], "no page errors"); assert.deepEqual(requests, [], "no network requests"); step("no console errors, no network requests");
await browser.close();
