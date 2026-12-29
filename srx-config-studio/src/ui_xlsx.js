/* ---------- XLSX writer (store-only ZIP, inline strings) ---------- */
const CRC_TABLE = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
function crc32(u8) { let c = 0xffffffff; for (let i = 0; i < u8.length; i++) c = CRC_TABLE[(c ^ u8[i]) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }
function zipStore(files) {
  const enc = new TextEncoder();
  const parts = [], cd = [];
  let offset = 0;
  const d = new Date();
  const dosTime = (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1);
  const dosDate = ((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
  for (const f of files) {
    const name = enc.encode(f.name), data = enc.encode(f.data), crc = crc32(data);
    const lh = new Uint8Array(30 + name.length), lv = new DataView(lh.buffer);
    lv.setUint32(0, 0x04034b50, true); lv.setUint16(4, 20, true); lv.setUint16(6, 0x0800, true); lv.setUint16(8, 0, true);
    lv.setUint16(10, dosTime, true); lv.setUint16(12, dosDate, true); lv.setUint32(14, crc, true);
    lv.setUint32(18, data.length, true); lv.setUint32(22, data.length, true); lv.setUint16(26, name.length, true); lv.setUint16(28, 0, true);
    lh.set(name, 30);
    parts.push(lh, data);
    const ch = new Uint8Array(46 + name.length), cv = new DataView(ch.buffer);
    cv.setUint32(0, 0x02014b50, true); cv.setUint16(4, 20, true); cv.setUint16(6, 20, true); cv.setUint16(8, 0x0800, true); cv.setUint16(10, 0, true);
    cv.setUint16(12, dosTime, true); cv.setUint16(14, dosDate, true); cv.setUint32(16, crc, true);
    cv.setUint32(20, data.length, true); cv.setUint32(24, data.length, true); cv.setUint16(28, name.length, true);
    cv.setUint32(42, offset, true);
    ch.set(name, 46);
    cd.push(ch);
    offset += lh.length + data.length;
  }
  const cdSize = cd.reduce((a, c) => a + c.length, 0);
  const end = new Uint8Array(22), ev = new DataView(end.buffer);
  ev.setUint32(0, 0x06054b50, true); ev.setUint16(8, files.length, true); ev.setUint16(10, files.length, true);
  ev.setUint32(12, cdSize, true); ev.setUint32(16, offset, true);
  return new Blob([...parts, ...cd, end], { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' });
}
function xmlEsc(s) {
  return String(s).replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
const CELL_LIMIT = 32767;
function clipCell(s, notes, where) {
  s = String(s == null ? '' : s);
  if (s.length <= CELL_LIMIT) return s;
  notes.push(where + ': text was longer than Excel\'s 32,767-character cell limit and was cut short');
  return s.slice(0, CELL_LIMIT - 60) + ' … [truncated: exceeded Excel cell limit]';
}
function colLetter(n) { let s = ''; while (n > 0) { const m = (n - 1) % 26; s = String.fromCharCode(65 + m) + s; n = Math.floor((n - 1) / 26); } return s; }
function sheetXml(sheet, notes) {
  const rows = sheet.rows;
  const cols = sheet.widths.map((w, i) => '<col min="' + (i + 1) + '" max="' + (i + 1) + '" width="' + w + '" customWidth="1"/>').join('');
  let x = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">';
  x += '<sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>';
  x += '<sheetViews><sheetView workbookViewId="0">' + (sheet.header ? '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>' : '') + '</sheetView></sheetViews>';
  x += '<sheetFormatPr defaultRowHeight="15"/>';
  if (cols) x += '<cols>' + cols + '</cols>';
  x += '<sheetData>';
  rows.forEach((r, ri) => {
    let lines = 1;
    r.forEach((c, ci) => {
      const w = Math.max(4, (sheet.widths[ci] || 10) - 2);
      let k = 0;
      for (const ln of String(c && typeof c === 'object' ? c.v : c == null ? '' : c).split('\n')) { k += Math.max(1, Math.ceil(ln.length / w)); if (k > 27) break; }
      if (k > lines) lines = k;
    });
    x += '<row r="' + (ri + 1) + '" ht="' + Math.min(409, lines * 15 + 3) + '" customHeight="1">';
    r.forEach((c, ci) => {
      const ref = colLetter(ci + 1) + (ri + 1);
      const style = ri === 0 && sheet.header ? 1 : (c && typeof c === 'object' && c.bold ? 3 : 2);
      const raw = c && typeof c === 'object' ? c.v : c;
      const val = clipCell(raw == null ? raw : noSecrets(raw), notes, sheet.name + '!' + ref);
      x += '<c r="' + ref + '" t="inlineStr" s="' + style + '"><is><t xml:space="preserve">' + xmlEsc(val) + '</t></is></c>';
    });
    x += '</row>';
  });
  x += '</sheetData>';
  if (sheet.header && rows.length) x += '<autoFilter ref="A1:' + colLetter(rows[0].length) + Math.max(1, rows.length) + '"/>';
  x += '<pageMargins left="0.5" right="0.5" top="0.6" bottom="0.6" header="0.3" footer="0.3"/>';
  x += '<pageSetup orientation="landscape" fitToWidth="1" fitToHeight="0" paperSize="1"/>';
  x += '</worksheet>';
  return x;
}
function buildXlsx(sheets, notes) {
  const files = [];
  files.push({ name: '[Content_Types].xml', data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' + sheets.map((s, i) => '<Override PartName="/xl/worksheets/sheet' + (i + 1) + '.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>').join('') + '</Types>' });
  files.push({ name: '_rels/.rels', data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>' });
  files.push({ name: 'xl/workbook.xml', data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>' + sheets.map((s, i) => '<sheet name="' + xmlEsc(s.name) + '" sheetId="' + (i + 1) + '" r:id="rId' + (i + 1) + '"/>').join('') + '</sheets></workbook>' });
  files.push({ name: 'xl/_rels/workbook.xml.rels', data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + sheets.map((s, i) => '<Relationship Id="rId' + (i + 1) + '" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet' + (i + 1) + '.xml"/>').join('') + '<Relationship Id="rId' + (sheets.length + 1) + '" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>' });
  files.push({ name: 'xl/styles.xml', data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="3"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF1F3A5F"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border><border><left style="thin"><color rgb="FFD5DBE3"/></left><right style="thin"><color rgb="FFD5DBE3"/></right><top style="thin"><color rgb="FFD5DBE3"/></top><bottom style="thin"><color rgb="FFD5DBE3"/></bottom><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="4"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf><xf numFmtId="49" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf><xf numFmtId="49" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1" applyNumberFormat="1"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>' });
  sheets.forEach((s, i) => files.push({ name: 'xl/worksheets/sheet' + (i + 1) + '.xml', data: sheetXml(s, notes) }));
  return zipStore(files);
}

/* secrets never go into the workbook */
function noSecrets(s) {
  return scrubSecrets(s, '[secret removed]');
}
function addrCell(list, from, to) {
  if (!list.length) return '(none listed)';
  return list.map(n => objLines(n, resolveAddress(n, from, to)).join('\n')).join('\n');
}
function appCell(list) {
  if (!list.length) return '(none listed)';
  return list.map(n => objLines(n, resolveApp(n)).join('\n')).join('\n');
}
function buildRulesWorkbook() {
  const notes = [];
  const t = S.tree;
  const pr = M.policyRows(t);
  const hdr = ['Order', 'Rule name', 'From zone', 'To zone', 'Source addresses', 'Destination addresses', 'Applications', 'Action', 'Logging', 'Enabled', 'Description', 'Scheduler', 'Other options', 'Flags'];
  const rows = [hdr];
  pr.forEach(p => {
    const flags = [];
    if (p.global) flags.push('Global policy');
    if (changed(p.node)) flags.push('Edited in SRX Config Studio');
    if (p.unparsed) flags.push('No match section found; check raw config');
    if (!p.action) flags.push('No action found');
    rows.push([String(p.order), p.name, p.global ? 'Global' : p.from, p.global ? 'Global' : p.to,
      addrCell(p.src, p.global ? null : p.from, p.global ? null : p.to), addrCell(p.dst, p.global ? null : p.from, p.global ? null : p.to), appCell(p.app),
      p.action || '(no action)', p.logs.join(', '), p.inactive ? 'Disabled' : 'Enabled', p.desc || '', p.sched || '',
      noSecrets(p.extras.concat(p.global ? ['match from-zone ' + (p.mfrom.join(', ') || 'any (not specified)'), 'match to-zone ' + (p.mto.join(', ') || 'any (not specified)')] : []).join('\n')), flags.join('; ')]);
  });
  if (!pr.length) rows.push(['', 'No security policies found in this configuration', '', '', '', '', '', '', '', '', '', '', '', '']);
  const nat = [['Type', 'Rule set', 'From', 'To', 'Rule', 'Match', 'Action', 'Enabled', 'Flags']];
  for (const r of M.natRows(t)) nat.push([r.kind, r.ruleSet, r.from, r.to, r.name, noSecrets(r.match.join('\n')), noSecrets(r.then.join('\n')), r.inactive ? 'Disabled' : 'Enabled', changed(r.node) ? 'Edited in SRX Config Studio' : '']);
  if (nat.length === 1) nat.push(['', 'No NAT rules found', '', '', '', '', '', '', '']);
  const ad = [['Address book', 'Type', 'Name', 'Value / members', 'Resolved values', 'Used by']];
  for (const a of allAddressEntries()) {
    ad.push([a.book, a.kind === 'set' ? 'Address set' : 'Address', a.name, a.kind === 'set' ? setMembers(a.node).map(m => m.name).join('\n') : a.value, a.kind === 'set' ? objLines(a.name, resolveAddress(a.name, a.zone, null)).join('\n') : a.value, usedBy(a.name).join('\n')]);
  }
  if (ad.length === 1) ad.push(['', '', 'No address objects found', '', '', '']);
  const ap = [['Type', 'Name', 'Protocol / ports or members', 'Resolved', 'Used by']];
  for (const d of appDefs()) {
    if (!['application', 'application-set'].includes(kw(d))) continue;
    ap.push([kw(d) === 'application-set' ? 'Application set' : 'Application', M.nm(d), kw(d) === 'application-set' ? kids(d).filter(c => !c.cm).map(c => M.vals(c).join(' ')).join('\n') : appValue(d), kw(d) === 'application-set' ? objLines(M.nm(d), resolveApp(M.nm(d))).join('\n') : resolveApp(M.nm(d)).text, usedBy(M.nm(d)).join('\n')]);
  }
  const usedPre = new Set(); for (const p of pr) for (const a of p.app) if (/^junos-/.test(a)) usedPre.add(a);
  for (const a of usedPre) ap.push(['Predefined', a, PREDEF[a] || '(details not in this tool)', PREDEF[a] || 'predefined', '']);
  if (ap.length === 1) ap.push(['', 'No applications defined', '', '', '']);
  const hn = hostname();
  const dp = M.child(M.path(t, ['security', 'policies']) || { c: [] }, 'default-policy');
  const dirty = isDirty();
  const sum = [
    [{ v: 'SRX firewall rules export', bold: true }, ''],
    ['Hostname', hn ? hn.name + (hn.inherited ? ' (inherited from group ' + hn.group + ')' : '') : 'not set'],
    ['Junos version', junosVersion() || 'not in file'],
    ['Source file', S.fileName],
    ['Export time', new Date().toLocaleString()],
    ['Tool', 'SRX Config Studio v' + VERSION + ' (build ' + BUILD + ')'],
    ['Default policy', dp ? (kids(dp).map(pathStr).join(', ') || M.vals(dp).join(', ')) : 'not configured (Junos default on SRX is deny-all)'],
    ['Security policies', String(pr.length) + ' (' + pr.filter(p => p.global).length + ' global, ' + pr.filter(p => p.inactive).length + ' disabled)'],
    ['NAT rules', String(M.natRows(t).length)],
    ['Edits', dirty ? 'This export includes unsaved edits made in SRX Config Studio (' + DIFF.commands.length + ' change commands compared with the loaded file).' : 'No edits; this is the configuration as loaded.'],
    ['Secrets', 'Password hashes, pre-shared keys and other secrets are not included in this workbook.'],
  ];
  const sheets = [
    { name: 'Summary', rows: sum, widths: [22, 100], header: false },
    { name: 'Security Rules', rows, widths: [7, 24, 14, 14, 40, 40, 36, 12, 18, 10, 30, 14, 30, 24], header: true },
    { name: 'NAT Rules', rows: nat, widths: [12, 22, 18, 18, 22, 40, 36, 10, 22], header: true },
    { name: 'Address Objects', rows: ad, widths: [14, 12, 26, 40, 50, 50], header: true },
    { name: 'Applications', rows: ap, widths: [16, 26, 50, 50, 50], header: true },
  ];
  const blob = buildXlsx(sheets, notes);
  if (notes.length) sum.push(['Truncation', notes.join('\n')]);
  return { blob: notes.length ? buildXlsx(sheets, []) : blob, notes: notes.map(noSecrets), ruleCount: pr.length };
}
function exportXlsx() {
  const r = buildRulesWorkbook();
  download(baseName() + '-rules.xlsx', r.blob);
  if (r.notes.length) alert(r.notes.join('\n'));
}
function exportCsvRules() {
  const pr = M.policyRows(S.tree);
  const q = (s) => { s = noSecrets(String(s == null ? '' : s)); if (/^[=+\-@]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
  const lines = [['Order', 'Name', 'From zone', 'To zone', 'Source', 'Destination', 'Application', 'Action', 'Logging', 'Enabled', 'Description'].map(q).join(',')];
  for (const p of pr) lines.push([p.order, p.name, p.from, p.to, p.src.join('; '), p.dst.join('; '), p.app.join('; '), p.action || '', p.logs.join('; '), p.inactive ? 'disabled' : 'enabled', p.desc || ''].map(q).join(','));
  download(baseName() + '-rules.csv', lines.join('\r\n') + '\r\n', 'text/csv');
}
