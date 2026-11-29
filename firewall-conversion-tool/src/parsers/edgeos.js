// Ubiquiti EdgeOS source parser (EdgeRouter, EdgeOS 1.10 / 2.x). Input is `show configuration commands` (set lines).
// EdgeOS is Vyatta-derived like VyOS 1.3, so the EdgeOS-only syntax is rewritten to its VyOS 1.3 form and the VyOS
// parser does the rest (interface-bound chains, zone-policy, groups, static routes, IPsec site-to-site peers):
// - `service nat rule N type destination|source|masquerade` -> `nat destination|source rule N`, inside-address ->
//   translation (address / port), outside-address -> translation address, masquerade -> translation masquerade.
// - `interfaces switch switchN` (switch-port members) -> a bridge with members; `ethernet ethN bond-group bondM` ->
//   bonding member; `ethernet ethN pppoe M` -> pppoeM on ethN.
// Doc-inferred and simulated (EdgeOS CLI reference and config guides); no EdgeRouter is lab-tested.
import * as vyos from "./vyos.js";

export const id = "edgeos";
export const label = "Ubiquiti EdgeOS / EdgeRouter (show configuration commands)";

export function detect(text) {
  const t = String(text);
  return /^set interfaces (ethernet|switch) /m.test(t) && /^set (service nat rule |interfaces switch |system offload |service ubnt-discover|service unms|service gui )/m.test(t);
}

function words(line) {
  const out = []; const re = /'([^']*)'|"([^"]*)"|(\S+)/g; let m;
  while ((m = re.exec(line))) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}
const qv = (w) => w.map((x) => (/[\s'"!]/.test(x) || x === "" ? `'${x.replace(/'/g, "")}'` : x)).join(" ");

export function toVyos(text) {
  const out = []; const nat = new Map(); let natOrder = [];
  for (const raw of String(text).replace(/\r/g, "").split("\n")) {
    const l = raw.trim(); if (!l.startsWith("set ")) { out.push(raw); continue; }
    const w = words(l).slice(1);
    if (w[0] === "service" && w[1] === "nat" && w[2] === "rule" && w[3]) { if (!nat.has(w[3])) { nat.set(w[3], []); natOrder.push(w[3]); } nat.get(w[3]).push(w.slice(4)); continue; }
    if (w[0] === "interfaces" && w[1] === "switch") {
      if (w[3] === "switch-port" && w[4] === "interface") { out.push(`set interfaces bridge ${w[2]} member interface ${w[5]}`); continue; }
      if (w[3] === "switch-port") continue;
      out.push(`set ${qv(["interfaces", "bridge", ...w.slice(2)])}`); continue;
    }
    if (w[0] === "interfaces" && w[1] === "ethernet" && w[3] === "bond-group") { out.push(`set interfaces bonding ${w[4]} member interface ${w[2]}`); continue; }
    if (w[0] === "interfaces" && w[1] === "ethernet" && w[3] === "pppoe" && w[4]) {
      const n = `pppoe${w[4]}`; out.push(`set interfaces pppoe ${n} source-interface ${w[2]}`); if (w.length > 5) out.push(`set ${qv(["interfaces", "pppoe", n, ...w.slice(5)])}`); continue;
    }
    out.push(raw);
  }
  for (const n of natOrder) {
    const rows = nat.get(n); const type = (rows.find((r) => r[0] === "type") || [])[1] || "source";
    const kind = type === "destination" ? "destination" : "source"; const b = `set nat ${kind} rule ${n}`;
    for (const r of rows) {
      if (r[0] === "type" || r[0] === "log") continue;
      if (r[0] === "inside-address" && r[1] === "address") out.push(`${b} translation address ${qv([r[2]])}`);
      else if (r[0] === "inside-address" && r[1] === "port") out.push(`${b} translation port ${qv([r[2]])}`);
      else if (r[0] === "outside-address" && r[1] === "address") out.push(`${b} translation address ${qv([r[2]])}`);
      else if (r[0] === "outside-address" && r[1] === "port") out.push(`${b} translation port ${qv([r[2]])}`);
      else out.push(`${b} ${qv(r)}`);
    }
    if (type === "masquerade") out.push(`${b} translation address masquerade`);
  }
  return out.join("\n");
}

export function parse(text) {
  const ir = vyos.parse(toVyos(text));
  ir.source.vendor = "edgeos"; ir.source.format = "set-commands (EdgeOS)";
  const m = String(text).match(/EdgeOS\s+v?([\d.]+)/i); if (m) ir.source.version = m[1];
  ir.findings.push({ severity: "info", section: "general", context: "default", ref: "edgeos", message: "EdgeOS source: parsed through the VyOS 1.3 model (doc-inferred, simulated; no EdgeRouter lab)", sourceLine: null });
  if (/^set system offload /m.test(text)) ir.findings.push({ severity: "info", section: "system", context: "default", ref: "offload", message: "hardware offload (hwnat / ipsec offload) settings are not converted", sourceLine: null });
  if (/^set firewall name \S+ /m.test(text) && /^set interfaces \S+ \S+ (vif \S+ )?firewall local name /m.test(text)) ir.findings.push({ severity: "info", section: "management", context: "default", ref: "local", message: "firewall local rulesets (traffic to the router) are not converted", sourceLine: null });
  return ir;
}
