// Conversion report: every source item ends up exactly once as exact / approximate / manual / unsupported.
// Nothing is dropped silently: emitters must call record() for each item they touch.
import { CONFIDENCE, SECTIONS } from "./ir.js";
import { basisFor } from "./verification.js";

// pair = "<sourceVendor>-><target>" (e.g. "panos->fortigate"): decides the lab-tested / doc-inferred label.
export function newReport(pair = null, limits = []) {
  const bySection = {};
  for (const s of SECTIONS) bySection[s] = { exact: 0, approximate: 0, manual: 0, unsupported: 0, items: [] };
  return { pair, bySection, notes: [], limits };
}

export function record(report, section, ref, confidence, note = "") {
  if (!Object.values(CONFIDENCE).includes(confidence)) throw new Error(`bad confidence ${confidence}`);
  const b = report.bySection[section];
  if (!b) throw new Error(`unknown section ${section}`);
  b[confidence] += 1;
  b.items.push({ ref, confidence, note, basis: basisFor(report.pair, section, confidence) });
}

// Section score = worst confidence present; overall = counts. Shown as a table in the UI.
export function summarize(report) {
  const order = ["unsupported", "manual", "approximate", "exact"];
  const rows = [];
  for (const [section, b] of Object.entries(report.bySection)) {
    const total = b.exact + b.approximate + b.manual + b.unsupported;
    if (!total) continue;
    const worst = order.find((c) => b[c] > 0);
    rows.push({ section, total, exact: b.exact, approximate: b.approximate, manual: b.manual, unsupported: b.unsupported, worst, basis: basisFor(report.pair, section, "exact") });
  }
  return rows;
}
