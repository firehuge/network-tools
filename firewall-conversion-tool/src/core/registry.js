// Parser / emitter registry. New vendors register here; the UI and tests read this list.
import * as fortigate from "../parsers/fortigate.js";
import * as panosParser from "../parsers/panos.js";
import * as asa from "../parsers/asa.js";
import * as ftd from "../parsers/ftd.js";
import * as srx from "../parsers/srx.js";
import * as checkpoint from "../parsers/checkpoint.js";
import * as sophos from "../parsers/sophos.js";
import * as sonicwall from "../parsers/sonicwall.js";
import * as forcepoint from "../parsers/forcepoint.js";
import * as barracuda from "../parsers/barracuda.js";
import * as mikrotik from "../parsers/mikrotik.js";
import * as vyos from "../parsers/vyos.js";
import * as pfsense from "../parsers/pfsense.js";
import * as edgeos from "../parsers/edgeos.js";
import * as unifi from "../parsers/unifi.js";
import * as panos from "../emitters/panos-set.js";
import * as fortios from "../emitters/fortios.js";
import * as asaEmitter from "../emitters/asa.js";
import * as rosEmitter from "../emitters/mikrotik.js";
import * as vyosEmitter from "../emitters/vyos.js";
import * as pfEmitter from "../emitters/pfsense.js";
import * as edgeosEmitter from "../emitters/edgeos.js";
import * as unifiEmitter from "../emitters/unifi.js";
import { SOURCE_LIMITS } from "./limits.js";
import { cloudNotes } from "./catalog.js";

export const PARSERS = [checkpoint, sophos, sonicwall, forcepoint, barracuda, pfsense, unifi, mikrotik, edgeos, vyos, fortigate, panosParser, ftd, asa, srx];
export const EMITTERS = [panos, fortios, asaEmitter, rosEmitter, vyosEmitter, pfEmitter, edgeosEmitter, unifiEmitter];
// catalog vendor key (catalog/models.json) -> emitter id
export const CATALOG_EMITTER = { paloalto: "panos", fortinet: "fortigate", "cisco-asa": "asa", mikrotik: "mikrotik", vyos: "vyos", pfsense: "pfsense", "ubiquiti-edgeos": "edgeos", "ubiquiti-unifi": "unifi" };

export function detectVendor(text) {
  const p = PARSERS.find((x) => x.detect(text));
  return p ? p.id : null;
}

export function parseSource(text, sourceId) {
  const p = PARSERS.find((x) => x.id === sourceId);
  if (!p) throw new Error(`no parser for ${sourceId}`);
  return p.parse(text);
}

export function emitTarget(ir, targetId, opts = {}) {
  const e = EMITTERS.find((x) => x.id === targetId);
  if (!e) throw new Error(`no emitter for ${targetId}`);
  const res = e.emit(ir, opts);
  // source-side limits (what the parser cannot read or never carries over) are listed with the target limits
  if (res.report) res.report.limits = [...(res.report.limits || []), ...(SOURCE_LIMITS[ir.source.vendor] || []).map((l) => `Source: ${l}`)];
  // cloud form factor (same vendor's virtual firewall in a public cloud): cloud notes go first in the guide and into the report
  if (opts.cloud) {
    const notes = cloudNotes(opts.cloud.vendor, opts.cloud.provider, ir);
    res.guide = [...notes, ...(res.guide || [])];
    if (res.report) res.report.limits = [...notes.map((n) => `Cloud (doc-inferred): ${n}`), ...(res.report.limits || [])];
  }
  return res;
}

export function planTarget(ir, targetId, opts = {}) {
  const e = EMITTERS.find((x) => x.id === targetId);
  return e && e.planInterfaces ? e.planInterfaces(ir, opts) : { rows: [], byName: {} };
}

export function convert(text, sourceId, targetId, opts = {}) {
  const ir = parseSource(text, sourceId);
  return { ir, ...emitTarget(ir, targetId, opts) };
}
