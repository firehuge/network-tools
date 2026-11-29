// Prints the tested / inferred matrix (Markdown) from the registry and src/core/verification.js. Used for README.md.
import { PARSERS, EMITTERS } from "../src/core/registry.js";
import { LAB_SECTIONS } from "../src/core/verification.js";
import { VENDOR_LABEL } from "../src/core/limits.js";
const T = EMITTERS.map((e) => e.id);
const head = { panos: "PAN-OS / Panorama", fortigate: "FortiOS", asa: "Cisco ASA", mikrotik: "MikroTik", vyos: "VyOS", pfsense: "pfSense", edgeos: "EdgeOS", unifi: "UniFi" };
const rows = PARSERS.map((p) => p.id).sort((a, b) => (VENDOR_LABEL[a] || a).localeCompare(VENDOR_LABEL[b] || b));
const out = [`| Source \\ Target | ${T.map((t) => head[t] || t).join(" | ")} |`, `|---|${T.map(() => "---").join("|")}|`];
for (const s of rows) out.push(`| ${VENDOR_LABEL[s] || s} | ${T.map((t) => { const l = LAB_SECTIONS[`${s}->${t}`]; return l ? `**lab** (${l.length})` : "inferred"; }).join(" | ")} |`);
console.log(out.join("\n"));
