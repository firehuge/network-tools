// UI: upload -> detect -> target (vendor, form factor, model) -> interface mapping grid -> convert -> outputs + report.
// DOM is built with createElement/textContent only (innerHTML is banned by the build). Nothing leaves the browser.
import { VERSION, BUILD_DATE, LATEST_URL } from "../core/version.js";
import { PARSERS, EMITTERS, CATALOG_EMITTER, detectVendor, parseSource, emitTarget, planTarget } from "../core/registry.js";
import { summarize } from "../core/report.js";
import { modelPorts, virtualPorts, CLOUD_DEFINITION, CLOUD_NOT_SUPPORTED } from "../core/catalog.js";

const $ = (id) => document.getElementById(id);
function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) if (k === "text") n.textContent = v; else if (v !== null && v !== undefined) n.setAttribute(k, v);
  for (const k of kids) n.append(k);
  return n;
}
function fillSelect(sel, items, value) { sel.replaceChildren(...items.map(([v, t]) => el("option", { value: v, text: t }))); if (value !== undefined) sel.value = value; }

const state = { ir: null, plan: null, map: {}, result: null };

function vendorEntry() { return CATALOG.vendors[$("tgtCatalog").value]; }
function currentModel() { const v = vendorEntry(); return (v.physical || []).find((m) => (m.model || m.family) === $("platform").value) || null; }
function targetPorts() {
  const ff = $("formFactor").value;
  if (ff === "physical") { const p = modelPorts(currentModel()); if (p) return p; const n = Number($("nics").value) || 24; return virtualPorts($("tgtCatalog").value, n); }
  return virtualPorts($("tgtCatalog").value, Number($("nics").value) || 8);
}

function targetOptions() {
  const vend = vendorEntry(); const ff = $("formFactor").value;
  if (ff === "virtual") fillSelect($("platform"), (vend.virtual?.platforms || []).map((p) => [p, `${vend.virtual.model} on ${p}`]));
  else if (ff === "cloud") fillSelect($("platform"), (vend.virtual?.cloud || []).map((p) => [p, `${vend.virtual.model} in ${p}`]));
  else { const ms = (vend.physical || []).filter((m) => !m.sourceOnly); fillSelect($("platform"), ms.length ? ms.map((m) => [m.model || m.family, `${m.model || m.family}${m.verified ? "" : " (unverified)"}${m.ports ? "" : " - enter port count"}`]) : [["generic", `Generic appliance - enter port count${vend.physicalNote ? ` (${vend.physicalNote})` : ""}`]]); }
  const em = CATALOG_EMITTER[$("tgtCatalog").value];
  if (em) $("tgtVendor").value = em;
  $("emitNote").textContent = em ? "" : `No renderer for ${vend.label} yet; pick another target vendor (see the roadmap in docs/DESIGN.md).`;
  emitterChanged();
  platformChanged();
}
function emitterChanged() {
  const pan = $("tgtVendor").value === "panos";
  for (const id of ["tpl", "dg"]) $(id).parentElement.hidden = !pan;
  $("outMode").parentElement.hidden = !pan;
  document.querySelector('#tabs button[data-tab="panorama"]').hidden = !pan;
}
function platformChanged() {
  const m = $("formFactor").value === "physical" ? currentModel() : null;
  const known = m && m.ports;
  $("nicsWrap").hidden = !!known;
  $("nicsLabel").textContent = $("formFactor").value === "physical" ? "Data ports on target" : "Data vNICs (vNIC 1 is management)";
  const mg = m && m.mgmt ? (m.mgmt.dedicated ? `dedicated management port ${m.mgmt.dedicated}` : "in-band management") : $("formFactor").value === "physical" ? "management layout unknown for this model" : /^in-band/.test(vendorEntry().mgmtStyle || "") && vendorEntry().virtual?.interfaces?.mgmt ? `management: ${vendorEntry().virtual.interfaces.mgmt}` : "management on vNIC 1";
  $("mgmtNote").textContent = mg;
  const ff = $("formFactor").value;
  $("ffNote").textContent = ff === "cloud" ? `${CLOUD_DEFINITION} ${CLOUD_NOT_SUPPORTED}` : ff === "virtual" ? "Virtual = the same vendor's virtual firewall on a hypervisor (vNIC order as listed)." : "Physical = a current hardware model of the target vendor (port layout from the catalog).";
  if (state.ir) analyze();
}

function analyze() {
  const text = $("src").value; const src = $("srcVendor").value || detectVendor(text);
  if (!src) { $("status").textContent = "Could not detect the source vendor. Pick it manually."; return; }
  try { state.ir = parseSource(text, src); } catch (e) { $("status").textContent = `Parse error: ${e.message}`; return; }
  const ctxs = state.ir.contexts.map((c) => `${c.name}${c.kind !== "single" ? ` (${c.kind})` : ""}`).join(", ");
  $("status").textContent = `${state.ir.source.vendor} ${state.ir.source.version || ""} ${state.ir.source.hostname || ""} - contexts: ${ctxs}`;
  renderMap();
}

function renderMap() {
  const ports = targetPorts();
  state.plan = planTarget(state.ir, $("tgtVendor").value, { interfaceMap: state.map, targetPorts: ports });
  const t = el("table", { class: "grid" });
  t.append(el("tr", {}, ...["Context", "Source interface", "Type", "IP", "Zone", "Used", "Target", "Note"].map((h) => el("th", { text: h }))));
  for (const r of state.plan.rows) {
    let cell;
    if (r.kind === "physical" || r.kind === "switch" || /^mgmt/i.test(r.name)) {
      const s = el("select", { "data-if": r.name });
      fillSelect(s, [["skip", "(do not migrate)"], ["MGT", "MGT (management port)"], ...ports.map((p) => [p, p])], r.target || "skip");
      s.addEventListener("change", () => { state.map[r.name] = s.value; renderMap(); });
      cell = el("td", {}, s);
    } else cell = el("td", { text: r.target || "-" });
    t.append(el("tr", { class: r.target === "skip" && r.used ? "warnrow" : null }, el("td", { text: r.ctx }), el("td", { text: r.name }), el("td", { text: r.kind }), el("td", { text: r.ip || "" }), el("td", { text: r.zone || "" }), el("td", { text: r.used ? "yes" : "no" }), cell, el("td", { text: r.note })));
  }
  const dup = Object.entries(state.plan.rows.reduce((a, r) => { if (r.target && !["skip", "MGT"].includes(r.target)) (a[r.target] ||= []).push(r.name); return a; }, {})).filter(([, v]) => v.length > 1);
  $("mapWarn").textContent = dup.length ? `Two source interfaces map to the same target: ${dup.map(([k, v]) => `${k} <- ${v.join(", ")}`).join("; ")}` : "";
  $("map").replaceChildren(t);
}

function renderReport(rows, notes) {
  const t = el("table", { class: "report" });
  t.append(el("tr", {}, ...["Section", "Total", "Exact", "Approx.", "Manual", "Unsupported", "Verified by"].map((h) => el("th", { text: h }))));
  for (const r of rows) t.append(el("tr", { class: `c-${r.worst}` }, ...[r.section, r.total, r.exact, r.approximate, r.manual, r.unsupported, r.basis].map((v) => el("td", { text: String(v) }))));
  const items = el("ul", { class: "notes" });
  for (const [section, b] of Object.entries(state.result.report.bySection)) for (const i of b.items) if (i.confidence !== "exact") items.append(el("li", { class: `cf-${i.confidence}`, text: `[${i.confidence} · ${i.basis}] ${section}: ${i.ref} - ${i.note}` }));
  const ul = el("ul", { class: "notes" });
  for (const n of notes) ul.append(el("li", { class: `sev-${n.severity}`, text: `[${n.severity}] ${n.context || ""} ${n.section}: ${n.ref || ""} ${n.message}${n.sourceLine ? ` (line ${n.sourceLine})` : ""}` }));
  const lim = el("ul", { class: "notes" }); for (const l of state.result.report.limits || []) lim.append(el("li", { text: l }));
  $("report").replaceChildren(el("p", { class: "small", text: `Pair ${state.result.report.pair}. "Verified by": lab-tested = this section's output was accepted by a lab device of the target vendor; doc-inferred = built from vendor documentation and synthetic tests only.` }), t,
    el("h3", { text: "Vendor limitations (target, and Source: lines for the source)" }), lim, el("h3", { text: "Items that are not exact" }), items, el("h3", { text: `Source sections not converted / notes (${notes.length})` }), ul);
}

function convertNow() {
  if (!state.ir) analyze(); if (!state.ir) return;
  const opts = { mode: $("outMode").value, template: $("tpl").value || "FCT-TPL", deviceGroup: $("dg").value || "FCT-DG", interfaceMap: state.map, targetPorts: targetPorts(), cloud: $("formFactor").value === "cloud" ? { vendor: vendorEntry(), provider: $("platform").value } : undefined };
  try { state.result = emitTarget(state.ir, $("tgtVendor").value, opts); } catch (e) { $("out").value = `Error: ${e.message}`; return; }
  showTab(state.result.files.firewall ? "firewall" : "panorama");
  renderReport(summarize(state.result.report), state.result.report.notes);
}
function showTab(which) {
  const r = state.result; if (!r) return;
  for (const b of document.querySelectorAll("#tabs button")) b.classList.toggle("on", b.dataset.tab === which);
  $("out").value = which === "guide" ? r.guide.map((g, i) => `${i + 1}. ${g}`).join("\n") : r.files[which] || `(no ${which} output in this mode)`;
}

function download(name, text) {
  const a = el("a", { download: name }); a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" })); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function init() {
  $("ver").textContent = `v${VERSION} (${BUILD_DATE})`;
  $("latest").setAttribute("href", LATEST_URL);
  $("catDate").textContent = CATALOG.lastReviewed;
  fillSelect($("srcVendor"), [["", "Auto-detect"], ...PARSERS.map((p) => [p.id, p.label])]);
  fillSelect($("tgtVendor"), EMITTERS.map((e) => [e.id, e.label]));
  fillSelect($("tgtCatalog"), Object.entries(CATALOG.vendors).map(([k, v]) => [k, v.label]), "paloalto");
  fillSelect($("formFactor"), [["physical", "Physical appliance"], ["virtual", "Virtual (hypervisor)"], ["cloud", "Cloud (same vendor's virtual firewall in a public cloud)"]]);
  fillSelect($("outMode"), [["both", "Firewall and Panorama"], ["firewall", "Standalone firewall"], ["panorama", "Panorama (template + device group)"]]);
  $("tgtCatalog").addEventListener("change", targetOptions);
  $("tgtVendor").addEventListener("change", () => { emitterChanged(); if (state.ir) renderMap(); });
  $("supported").textContent = `Sources: ${PARSERS.map((p) => p.label.split(" (")[0]).join(", ")}. Targets: ${EMITTERS.map((e) => e.label.split(" (")[0]).join(", ")}.`;
  $("formFactor").addEventListener("change", targetOptions);
  $("platform").addEventListener("change", platformChanged);
  $("nics").addEventListener("change", () => state.ir && renderMap());
  targetOptions();
  /* File intake shared by the tools (community feedback, Firefox drag-and-drop): a drop is accepted anywhere on the page
     (otherwise Firefox opens the dropped file in the tab), the picker is cleared after each pick so the same file can be
     chosen again, dropped files are copied before the handler returns (Firefox empties the drop data afterwards), and the
     file input is never re-created. targets: [{zone, input, onFiles, click}]. anywhere: index of the target that receives drops
     outside every zone (-1 = just stop the browser from opening them). */
  function installFileDrop(targets, anywhere) {
    const hasFiles = (e) => { const t = e.dataTransfer && e.dataTransfer.types; return !!t && Array.prototype.indexOf.call(t, "Files") >= 0; };
    const filesOf = (dt) => {
      let f = Array.from((dt && dt.files) || []);
      if (!f.length && dt && dt.items) f = Array.from(dt.items).filter((i) => i.kind === "file").map((i) => i.getAsFile()).filter(Boolean);
      return f;
    };
    const pick = (e) => targets.find((t) => t.zone.contains(e.target)) || (anywhere >= 0 ? targets[anywhere] : null);
    const mark = (hot) => targets.forEach((t) => t.zone.classList.toggle("over", t === hot));
    ["dragenter", "dragover"].forEach((n) => document.addEventListener(n, (e) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = "copy";
      mark(pick(e));
    }, true));
    document.addEventListener("dragleave", (e) => { if (hasFiles(e) && !e.relatedTarget) mark(null); }, true);
    document.addEventListener("dragend", () => mark(null), true);
    document.addEventListener("drop", (e) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      mark(null);
      const t = pick(e), f = filesOf(e.dataTransfer);
      if (t && f.length) t.onFiles(f);
    }, true);
    targets.forEach((t) => {
      if (t.click !== false) { // click false: the zone holds its own controls (textarea, buttons) and only receives drops
        t.zone.addEventListener("click", (e) => { if (e.target !== t.input && !(e.target.closest && e.target.closest("button,a,label"))) t.input.click(); });
        t.zone.addEventListener("keydown", (e) => { if (e.target === t.zone && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); t.input.click(); } });
      }
      t.input.addEventListener("click", (e) => e.stopPropagation());
      t.input.addEventListener("change", () => { const f = Array.from(t.input.files); t.input.value = ""; if (f.length) t.onFiles(f); });
    });
  }
  
  const readSource = (f) => {
    const r = new FileReader();
    r.onload = () => { $("src").value = r.result; $("detected").textContent = detectVendor(r.result) || "unknown"; state.map = {}; window.__fctLoaded = f.name; analyze(); };
    r.readAsText(f);
  };
  // A backup can be dropped anywhere on the page (otherwise the browser opens it and the work in progress is lost).
  installFileDrop([{ zone: $("srcSection"), input: $("file"), onFiles: (fs) => readSource(fs[0]), click: false }], 0);
  $("analyze").addEventListener("click", () => { state.map = {}; analyze(); });
  $("go").addEventListener("click", convertNow);
  for (const b of document.querySelectorAll("#tabs button")) b.addEventListener("click", () => showTab(b.dataset.tab));
  $("copy").addEventListener("click", () => navigator.clipboard && navigator.clipboard.writeText($("out").value));
  $("save").addEventListener("click", () => download({ fortigate: "converted-fortigate.conf", asa: "converted-asa.cfg", mikrotik: "converted-routeros.rsc", vyos: "converted-vyos.set", pfsense: "converted-pfsense-config.xml", edgeos: "converted-edgeos.set", unifi: "converted-unifi-plan.json" }[$("tgtVendor").value] || "converted.txt", $("out").value));
  $("saveMap").addEventListener("click", () => download("interface-map.json", JSON.stringify({ tool: "firewall-conversion-tool", map: state.map }, null, 2)));
  $("loadMap").addEventListener("change", () => {
    const f = $("loadMap").files[0]; $("loadMap").value = ""; if (!f) return;
    const r = new FileReader(); r.onload = () => { try { state.map = JSON.parse(r.result).map || {}; if (state.ir) renderMap(); } catch (e) { $("mapWarn").textContent = `Bad map file: ${e.message}`; } }; r.readAsText(f);
  });
}
if (typeof document !== "undefined") document.addEventListener("DOMContentLoaded", init);
