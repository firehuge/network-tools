/* IPSEC Tunnel Maker: Excel (.xlsx) export of a whole design for records. A minimal hand-written writer (SpreadsheetML in an
 * uncompressed ZIP), so the page stays one offline file with no library or CDN. Every cell is an inline string, so nothing
 * in a config line can turn into a formula. The PSK is whatever the render options put in the output: <PSK> unless the
 * caller opted in. Pure functions only. */
(function (root, install) {
  if (typeof module === "object" && module.exports) module.exports = install;
  else install(root.ITM);
})(typeof self !== "undefined" ? self : this, function install(ITM) {
  "use strict";
  if (ITM.buildXlsx) return ITM;
  const enc = (s) => new TextEncoder().encode(s);
  const CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
  const crc32 = (b) => { let c = 0xffffffff; for (let i = 0; i < b.length; i++) c = CRC[(c ^ b[i]) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
  // ZIP, method 0 (stored). files: [[name, Uint8Array]]
  function zip(files, date) {
    const d = date || new Date();
    const dosTime = (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1), dosDate = ((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
    const parts = [], central = []; let off = 0;
    const u16 = (v) => [v & 0xff, (v >>> 8) & 0xff], u32 = (v) => [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
    for (const [name, data] of files) {
      const nm = enc(name), c = crc32(data);
      const common = [...u16(20), ...u16(0x0800), ...u16(0), ...u16(dosTime), ...u16(dosDate), ...u32(c), ...u32(data.length), ...u32(data.length), ...u16(nm.length), ...u16(0)];
      const local = Uint8Array.from([...u32(0x04034b50), ...common]);
      parts.push(local, nm, data);
      central.push(Uint8Array.from([...u32(0x02014b50), ...u16(20), ...common, ...u16(0), ...u16(0), ...u16(0), ...u32(0), ...u32(off)]), nm);
      off += local.length + nm.length + data.length;
    }
    const cdLen = central.reduce((a, b) => a + b.length, 0);
    const end = Uint8Array.from([...u32(0x06054b50), ...u16(0), ...u16(0), ...u16(files.length), ...u16(files.length), ...u32(cdLen), ...u32(off), ...u16(0)]);
    const all = [...parts, ...central, end], out = new Uint8Array(all.reduce((a, b) => a + b.length, 0));
    let p = 0; for (const b of all) { out.set(b, p); p += b.length; }
    return out;
  }
  const MAXC = 32767;
  const x = (s) => { let t = String(s == null ? "" : s).replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]/g, ""); if (t.length > MAXC) t = t.slice(0, MAXC - 40) + " …(truncated; see the .txt download)"; return t.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;"); };
  const col = (n) => { let s = ""; n++; while (n) { const r = (n - 1) % 26; s = String.fromCharCode(65 + r) + s; n = Math.floor((n - 1) / 26); } return s; };
  // sheet: { name, widths: [chars], rows: [[cell]] }, cell = string | { v, s } with s = style index (1 bold, 2 mono, 3 wrap)
  function sheetXml(sh) {
    const rows = sh.rows.map((r, i) => `<row r="${i + 1}">${r.map((c, j) => { const o = c && typeof c === "object" ? c : { v: c }; return o.v === "" || o.v == null ? "" : `<c r="${col(j)}${i + 1}" t="inlineStr"${o.s ? ` s="${o.s}"` : ""}><is><t xml:space="preserve">${x(o.v)}</t></is></c>`; }).join("")}</row>`).join("");
    const cols = sh.widths ? `<cols>${sh.widths.map((w, j) => `<col min="${j + 1}" max="${j + 1}" width="${w}" customWidth="1"/>`).join("")}</cols>` : "";
    return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>${cols}<sheetData>${rows}</sheetData></worksheet>`;
  }
  const safeName = (s, used) => { let n = String(s).replace(/[\[\]:*?/\\]/g, "-").slice(0, 31) || "Sheet"; let k = 2; while (used.has(n.toLowerCase())) n = n.slice(0, 28) + "-" + k++; used.add(n.toLowerCase()); return n; };
  function workbook(sheets, meta) {
    const used = new Set(); sheets.forEach((s) => { s.name = safeName(s.name, used); });
    const files = [
      ["[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>${sheets.map((s, i) => `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join("")}<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/></Types>`],
      ["_rels/.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>`],
      ["docProps/core.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>${x(meta.title)}</dc:title><dc:creator>${x(meta.creator)}</dc:creator><dcterms:created xsi:type="dcterms:W3CDTF">${x(meta.created)}</dcterms:created></cp:coreProperties>`],
      ["xl/workbook.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>${sheets.map((s, i) => `<sheet name="${x(s.name)}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join("")}</sheets></workbook>`],
      ["xl/_rels/workbook.xml.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${sheets.map((s, i) => `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join("")}<Relationship Id="rId${sheets.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`],
      ["xl/styles.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="3"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font><font><sz val="10"/><name val="Consolas"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="4"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/><xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment wrapText="1" vertical="top"/></xf></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`],
      ...sheets.map((s, i) => [`xl/worksheets/sheet${i + 1}.xml`, sheetXml(s)]),
    ];
    return zip(files.map(([n, t]) => [n, enc(t)]), meta.date);
  }

  // The record of one design: summary + parameters, pre-checks, then CLI and GUI (and Terraform / CIS where present) per side.
  // opts: { out (renderAll result rendered with the PSK choice already applied), pskIncluded, sideNames, generatedAt (Date) }
  function designSheets(m, out, opts) {
    opts = opts || {};
    const B = (v) => ({ v, s: 1 }), M = (v) => ({ v, s: 2 }), W = (v) => ({ v, s: 3 });
    const names = opts.sideNames || m.sides.map((s, i) => s.siteName || s.label || ITM.VENDOR_LABELS[s.vendor] || `Side ${"AB"[i]}`);
    const when = opts.generatedAt || new Date();
    const stamp = `${when.getFullYear()}-${String(when.getMonth() + 1).padStart(2, "0")}-${String(when.getDate()).padStart(2, "0")} ${String(when.getHours()).padStart(2, "0")}:${String(when.getMinutes()).padStart(2, "0")}`;
    const c = out.crypto || {}, ike = c.ike || {}, esp = c.esp || {};
    const sum = [[B("IPSEC Tunnel Maker record"), ""], ["Tool version", `${ITM.VERSION} (built ${ITM.BUILD_DATE})`], ["Generated", `${stamp} (local time of the browser)`], ["Latest version", ITM.LATEST_URL],
      ["Tunnel name", m.name], ["Crypto profile", (ITM.PROFILES[m.profile] || {}).label || m.profile], ["CIS alignment", ITM.CIS_LEVELS ? ITM.CIS_LEVELS[m.cis] || "Off" : "Off"],
      ["Routing", m.routing.type === "bgp" ? `BGP (AS ${(m.routing.bgp || {}).asA} / ${(m.routing.bgp || {}).asB})` : "Static"], ["NAT traversal", m.natT ? "On" : "Off"], ["Dead peer detection", m.dpd === false ? "Off" : "On"],
      ["Pre-shared key", opts.pskIncluded ? "INCLUDED in this workbook (opted in): store it like a password" : "<PSK> placeholder (not included)"], [""],
      [B("Effective crypto"), ""], ["IKE (phase 1)", `IKEv2 ${ike.enc || ""} / ${ike.integ || ""} / DH ${ike.dh || ""} / ${ike.life || ""} s`], ["IPsec (phase 2)", `${esp.enc || ""}${esp.integ && esp.integ !== "none" ? " / " + esp.integ : ""} / PFS ${esp.pfs || "off"} / ${esp.life || ""} s`],
      ...(c.notes || []).map((n) => ["Note", W(n)]), [""], [B("Parameter"), ...names.map(B)]];
    const keys = [["vendor", "Vendor"], ["provider", "Cloud provider"], ["variant", "Gateway type"], ["siteName", "Site name"], ["label", "Device label"], ["caps", "Capability"], ["underlayIf", "Underlay interface"], ["underlayIp", "Underlay address"], ["tunnelIf", "Tunnel interface"], ["tunnelIp", "Tunnel address"], ["localNets", "Protected networks"], ["zoneLan", "LAN zone"], ["zoneVpn", "VPN zone"], ["vr", "Virtual router"], ["vdom", "VDOM"], ["lanIf", "LAN interface"], ["template", "Template"], ["deviceGroup", "Device group"], ["folder", "SCM folder"]];
    for (const [k, l] of keys) if (m.sides.some((s) => s[k] !== undefined && s[k] !== "" && s[k] !== null)) sum.push([l, ...m.sides.map((s) => (Array.isArray(s[k]) ? s[k].join(", ") : k === "vendor" ? ITM.VENDOR_LABELS[s[k]] || s[k] : s[k] == null ? "" : String(s[k])))]);
    if (out.cloud) { sum.push([""], [B("Cloud tunnel"), B("Cloud public IP"), B("Inside /30"), B("On-prem inside"), B("Role")]); out.cloud.tunnels.forEach((t, k) => sum.push([`Tunnel ${k + 1}`, t.publicIp, t.inside, t.peerInside, t.role])); }
    const sheets = [{ name: "Summary", widths: [26, 60, 60], rows: sum },
      { name: "Pre-checks", widths: [10, 22, 90, 60], rows: [[B("Level"), B("Code"), B("Finding"), B("Fix")], ...(out.checks || []).map((k) => [k.level, k.code, W(k.msg), W(k.fix || "")])] }];
    out.sides.forEach((r, i) => {
      const who = `${"AB"[i]} ${names[i]}`.slice(0, 24);
      const lines = (t) => String(t || "").split("\n").map((l) => [M(l)]);
      sheets.push({ name: `${who} CLI`, widths: [140], rows: [[B(`${r.title || names[i]}: CLI`)], ...lines(r.cli)] });
      sheets.push({ name: `${who} GUI`, widths: [6, 140], rows: [[B("#"), B(`${r.title || names[i]}: GUI steps`)], ...(r.gui || []).map((g, k) => [String(k + 1), W(g)])] });
      if (r.terraform) sheets.push({ name: `${who} Terraform`, widths: [140], rows: [[B("Terraform")], ...lines(r.terraform)] });
      if (r.cis) sheets.push({ name: `${who} CIS`, widths: [140], rows: [[B("CIS benchmark alignment")], ...lines(r.cis)] });
    });
    return { sheets, stamp };
  }
  function buildXlsx(m, out, opts) {
    const { sheets } = designSheets(m, out, opts);
    // Belt and braces: without the opt-in, any known secret that still reached the text becomes <PSK>.
    const red = ((opts && opts.redact) || []).filter((z) => z && z.length >= 4);
    if (red.length && !(opts && opts.pskIncluded)) {
      const fix = (v) => red.reduce((a, z) => a.split(z).join(ITM.PSK_PLACEHOLDER || "<PSK>"), String(v == null ? "" : v));
      sheets.forEach((sh) => { sh.rows = sh.rows.map((r) => r.map((c) => (c && typeof c === "object" ? Object.assign({}, c, { v: fix(c.v) }) : fix(c)))); });
    }
    const when = (opts && opts.generatedAt) || new Date();
    return workbook(sheets, { title: `IPSEC Tunnel Maker: ${m.name}`, creator: `IPSEC Tunnel Maker ${ITM.VERSION}`, created: when.toISOString().replace(/\.\d+Z$/, "Z"), date: when });
  }
  Object.assign(ITM, { buildXlsx, xlsxSheets: designSheets, zipStore: zip, crc32 });
  return ITM;
});
