// Vendor-neutral intermediate representation (IR). See docs/DESIGN.md section 3.
// Every parser produces one IR document; every emitter consumes one. Nothing vendor-specific lives here
// except the `vendorExt` bag on each object, which carries source-only data for the report.

export const IR_SCHEMA_VERSION = 1;

export const SECTIONS = [
  "system", "management", "interfaces", "zones", "virtualRouters", "routes", "dynamicRouting",
  "addresses", "addressGroups", "services", "serviceGroups", "applications", "schedules",
  "securityPolicies", "natPolicies", "vpn", "users", "profiles", "ha", "logging",
];

// Confidence of a converted item. Ordered worst -> best.
export const CONFIDENCE = Object.freeze({ UNSUPPORTED: "unsupported", MANUAL: "manual", APPROX: "approximate", EXACT: "exact" });

export function emptyContext(name = "default", kind = "single") {
  const ctx = { name, kind };
  // Every section is a list of items so the report can account for each one.
  // system / management / ha / logging items are { key, value, ... } settings.
  for (const s of SECTIONS) ctx[s] = [];
  return ctx;
}

// kind: single | vsys | vdom | context | device-group | domain
export function emptyIR(source) {
  return {
    schema: IR_SCHEMA_VERSION,
    source: { vendor: source.vendor, format: source.format, version: source.version || null, hostname: source.hostname || null },
    contexts: [],          // one per vsys / VDOM / ASA context / Panorama device group (+template)
    shared: emptyContext("shared", "shared"), // objects visible to every context (PAN shared, Forti global, FMC global domain)
    findings: [],          // [{ severity, section, context, ref, message, sourceLine }]
  };
}

export function addFinding(ir, f) {
  const sev = ["info", "warning", "error"];
  if (!sev.includes(f.severity)) throw new Error(`bad severity ${f.severity}`);
  ir.findings.push({ context: null, ref: null, sourceLine: null, ...f });
}

// Minimal structural validation, so a parser bug fails loudly in tests instead of producing silent gaps.
export function validateIR(ir) {
  const errs = [];
  if (ir.schema !== IR_SCHEMA_VERSION) errs.push("schema version mismatch");
  if (!ir.source || !ir.source.vendor) errs.push("missing source.vendor");
  for (const ctx of [ir.shared, ...ir.contexts]) {
    for (const s of SECTIONS) if (!(s in ctx)) errs.push(`${ctx.name}: missing section ${s}`);
    const names = new Set();
    for (const a of ctx.addresses) {
      if (!a.name) errs.push(`${ctx.name}: address without name`);
      if (names.has(a.name)) errs.push(`${ctx.name}: duplicate address ${a.name}`);
      names.add(a.name);
      if (!["ip-netmask", "ip-range", "fqdn", "wildcard", "geo", "unsupported"].includes(a.type)) errs.push(`${ctx.name}: address ${a.name} bad type ${a.type}`);
    }
    for (const v of ctx.services) {
      // IP-protocol services carry the number in ipProtocol (emitters read only that field)
      if (v.protocol === "ip" && !(Number.isInteger(v.ipProtocol) && v.ipProtocol >= 0 && v.ipProtocol <= 255)) errs.push(`${ctx.name}: service ${v.name} protocol ip without numeric ipProtocol`);
    }
  }
  return errs;
}
