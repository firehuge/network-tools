// IR -> Ubiquiti EdgeOS (EdgeRouter, EdgeOS 2.x) configuration commands. Built on the VyOS emitter (same Vyatta
// lineage) and rewritten to the EdgeOS dialect; every rewrite is listed in the report. Doc-inferred and simulated
// (EdgeOS CLI reference / config guides); no EdgeRouter is lab-tested.
// - `firewall ipv4 name` -> `firewall name`; `log` -> `log enable`; the global state policy becomes rules 1 / 2
//   (accept established + related, drop invalid) at the top of every ruleset.
// - Zones -> `zone-policy zone Z interface I` / `from F firewall name X`; zones without an interface are commented.
// - NAT -> `service nat rule N`: destination rules keep 1-4999, source rules are renumbered from 5000
//   (masquerade -> type masquerade, address -> type source outside-address, DNAT -> inside-address).
//   Static 1:1 rules have no EdgeOS form and are commented out (FCT-REVIEW).
// - Domain groups (FQDN) have no EdgeOS form: the group is commented and rules using it are disabled.
// - bonding members -> `ethernet ethN bond-group bondM`; dummy interfaces -> loopback lo addresses;
//   `service ntp` -> `system ntp`; `system syslog remote` -> `system syslog host`.
import * as vyosEmitter from "./vyos.js";
import { TARGET_LIMITS } from "../core/limits.js";
import { basisFor } from "../core/verification.js";

export const id = "edgeos";
export const label = "Ubiquiti EdgeOS / EdgeRouter (set commands)";

// EdgeRouter ports are eth0..ethN with no dedicated management port (eth0 is the usual WAN / setup port)
const withPorts = (opts) => (opts.targetPorts && opts.targetPorts.length ? opts : { ...opts, targetPorts: Array.from({ length: 8 }, (_, i) => `eth${i}`) });
export function planInterfaces(ir, opts = {}) { return vyosEmitter.planInterfaces(ir, withPorts(opts)); }

function words(line) {
  const out = []; const re = /'([^']*)'|"([^"]*)"|(\S+)/g; let m;
  while ((m = re.exec(line))) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}
const q = (s) => `'${String(s).replace(/'/g, "")}'`;

export function translate(text) {
  const notes = new Set(); const lines = String(text).split("\n");
  const set = lines.filter((l) => l.startsWith("set ")).map((l) => ({ l, w: words(l).slice(1) }));
  const stateful = set.some((x) => x.w[0] === "firewall" && x.w[1] === "global-options" && x.w[2] === "state-policy");
  const zoneIfs = new Map(); for (const x of set) if (x.w[0] === "firewall" && x.w[1] === "zone" && x.w[3] === "member" && x.w[4] === "interface") { if (!zoneIfs.has(x.w[2])) zoneIfs.set(x.w[2], []); zoneIfs.get(x.w[2]).push(x.w[5]); }
  const domGroups = new Set(set.filter((x) => x.w[0] === "firewall" && x.w[1] === "group" && x.w[2] === "domain-group").map((x) => x.w[3]));
  const domRules = new Set(set.filter((x) => x.w[0] === "firewall" && x.w[1] === "ipv4" && x.w[2] === "name" && x.w[4] === "rule" && x.w.includes("domain-group")).map((x) => `${x.w[3]}|${x.w[5]}`));
  // NAT renumbering
  const natNo = new Map(); let dN = 0, sN = 4990;
  for (const x of set) if (x.w[0] === "nat" && x.w[2] === "rule") { const k = `${x.w[1]}|${x.w[3]}`; if (natNo.has(k)) continue; if (x.w[1] === "destination") natNo.set(k, Math.min(dN += 10, 4999)); else if (x.w[1] === "source") natNo.set(k, Math.min(sN += 10, 9999)); }
  const masq = new Set(set.filter((x) => x.w[0] === "nat" && x.w[1] === "source" && x.w[4] === "translation" && x.w[5] === "address" && x.w[6] === "masquerade").map((x) => x.w[3]));
  const out = []; const seenRuleset = new Set(); const typed = new Set(); const disabledDom = new Set();
  for (const l of lines) {
    if (!l.startsWith("set ")) { out.push(l.replace(/VyOS 1\.4 \/ 1\.5/g, "EdgeOS 2.x").replace(/-> VyOS/g, "-> EdgeOS")); continue; }
    const w = words(l).slice(1); const S = (...a) => out.push(`set ${a.join(" ")}`);
    if (w[0] === "firewall" && w[1] === "global-options") { if (w[2] === "state-policy") { notes.add("global state policy -> rules 1 (accept established / related) and 2 (drop invalid) in every ruleset"); continue; } out.push(`# FCT-REVIEW (no EdgeOS form): ${l}`); continue; }
    if (w[0] === "firewall" && w[1] === "group" && w[2] === "domain-group") { out.push(`# FCT-REVIEW EdgeOS has no FQDN groups: ${l}`); notes.add("domain (FQDN) groups have no EdgeOS form: commented, rules using them disabled"); continue; }
    if (w[0] === "firewall" && w[1] === "ipv4" && w[2] === "name") {
      const rs = w[3]; const rest = w.slice(4);
      if (!seenRuleset.has(rs)) { seenRuleset.add(rs); if (stateful) { S("firewall name", q(rs), "rule 1 action accept"); S("firewall name", q(rs), "rule 1 state established enable"); S("firewall name", q(rs), "rule 1 state related enable"); S("firewall name", q(rs), "rule 2 action drop"); S("firewall name", q(rs), "rule 2 state invalid enable"); } }
      if (rest[0] === "rule" && domRules.has(`${rs}|${rest[1]}`)) { if (!disabledDom.has(`${rs}|${rest[1]}`)) { disabledDom.add(`${rs}|${rest[1]}`); S("firewall name", q(rs), "rule", rest[1], "disable"); } if (rest.includes("domain-group")) { out.push(`# FCT-REVIEW EdgeOS has no FQDN groups: ${l}`); continue; } }
      if (rest[0] === "rule" && rest[2] === "log" && rest.length === 3) { S("firewall name", q(rs), "rule", rest[1], "log enable"); continue; }
      if (rest[0] === "rule" && rest[2] === "state" && rest.length === 4) { S("firewall name", q(rs), "rule", rest[1], "state", rest[3], "enable"); continue; }
      S("firewall name", q(rs), ...rest.map((x, i) => (i >= 2 && /[\s!]/.test(x) ? q(x) : x))); continue;
    }
    if (w[0] === "firewall" && w[1] === "zone") {
      const z = w[2];
      if (!zoneIfs.has(z)) { out.push(`# FCT-REVIEW zone without an interface (EdgeOS needs one): ${l}`); notes.add("zones without an interface are commented out"); continue; }
      if (w[3] === "member" && w[4] === "interface") { S("zone-policy zone", z, "interface", q(w[5])); continue; }
      if (w[3] === "default-action") { S("zone-policy zone", z, "default-action", q(w[4])); continue; }
      if (w[3] === "intra-zone-filtering") { notes.add("intra-zone traffic: EdgeOS zone-policy has no intra-zone filter setting (check the EdgeOS default for your release)"); out.push(`# FCT-REVIEW intra-zone filtering: ${l}`); continue; }
      if (w[3] === "from" && w[5] === "firewall" && w[6] === "name") { if (!zoneIfs.has(w[4])) { out.push(`# FCT-REVIEW from-zone without an interface: ${l}`); continue; } S("zone-policy zone", z, "from", w[4], "firewall name", q(w[7])); continue; }
      out.push(`# FCT-REVIEW (no EdgeOS form): ${l}`); continue;
    }
    if (w[0] === "nat" && w[2] === "rule") {
      const kind = w[1], n = w[3], rest = w.slice(4);
      if (kind === "static") { out.push(`# FCT-REVIEW EdgeOS has no static (1:1) NAT: build a destination + source rule pair: ${l}`); notes.add("static 1:1 NAT has no EdgeOS form: commented out"); continue; }
      const N = natNo.get(`${kind}|${n}`); const b = `service nat rule ${N}`;
      if (!typed.has(`${kind}|${n}`)) { typed.add(`${kind}|${n}`); S(b, "type", kind === "destination" ? "destination" : masq.has(n) ? "masquerade" : "source"); }
      if (rest[0] === "translation" && rest[1] === "address") { if (rest[2] === "masquerade") continue; S(b, kind === "destination" ? "inside-address address" : "outside-address address", q(rest[2])); continue; }
      if (rest[0] === "translation" && rest[1] === "port") { S(b, kind === "destination" ? "inside-address port" : "outside-address port", q(rest[2])); continue; }
      if ((rest[0] === "outbound-interface" || rest[0] === "inbound-interface") && rest[1] === "name") { S(b, rest[0], q(rest[2])); continue; }
      S(b, ...rest.map((x) => (/[\s!]/.test(x) ? q(x) : x))); continue;
    }
    if (w[0] === "interfaces" && w[1] === "bonding" && w[3] === "member" && w[4] === "interface") { S("interfaces ethernet", w[5], "bond-group", w[2]); continue; }
    if (w[0] === "interfaces" && w[1] === "dummy") { if (w[3] === "address") { S("interfaces loopback lo address", q(w[4])); notes.add("dummy interfaces -> loopback lo addresses"); } else out.push(`# ${l}`); continue; }
    if (w[0] === "interfaces" && w[1] === "virtual-ethernet") { out.push(`# FCT-REVIEW (no EdgeOS form): ${l}`); continue; }
    if (w[0] === "service" && w[1] === "ntp" && w[2] === "server") { S("system ntp server", q(w[3])); continue; }
    if (w[0] === "system" && w[1] === "syslog" && w[2] === "remote") { S("system syslog host", ...w.slice(3)); continue; }
    if (w[0] === "protocols" && w[1] === "static" && w[2] === "route" && w[4] === "interface") { S("protocols static interface-route", w[3], "next-hop-interface", ...w.slice(5)); continue; }
    if (w[0] === "vrf") { out.push(`# FCT-REVIEW EdgeOS has no VRFs: ${l}`); notes.add("VRFs have no EdgeOS form: commented out"); continue; }
    out.push(l);
  }
  if (natNo.size) notes.add("NAT -> service nat: destination rules 1-4999, source rules renumbered from 5000");
  return { text: out.join("\n"), notes: [...notes] };
}

export function emit(ir, opts = {}) {
  const r = vyosEmitter.emit(ir, withPorts(opts));
  const t = translate(r.files.firewall);
  const report = r.report; report.pair = `${ir.source.vendor}->edgeos`; report.limits = TARGET_LIMITS.edgeos || report.limits;
  for (const [sec, b] of Object.entries(report.bySection)) for (const it of b.items) it.basis = basisFor(report.pair, sec, it.confidence); // items were stamped with the VyOS pair
  for (const n of t.notes) report.notes.push(`EdgeOS: ${n}`);
  report.notes.push("EdgeOS target is doc-inferred and simulated (no EdgeRouter lab).");
  const guide = ["Paste the commands in configure mode on a lab EdgeRouter first, then `compare`, `commit` and `save`.", "Rules marked FCT-REVIEW are disabled or commented: review them before commit.", "IPsec tunnels are not generated: build them by hand (EdgeOS VPN wizard or `vpn ipsec site-to-site`)."];
  return { files: { firewall: t.text }, guide, report };
}
