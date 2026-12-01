/* SPDX-License-Identifier: Apache-2.0 */
/* Engine tests: CSV parser, IP/time helpers, filter language, search, export. Synthetic data only. */
import { createRequire } from "node:module";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
const require = createRequire(import.meta.url);
const E = require("../src/engine.cjs");
const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
let failed = 0, passed = 0;
const ok = (c, m) => { if (!c) { failed++; console.error("  FAIL:", m); } else { passed++; } };
const eq = (a, b, m) => ok(JSON.stringify(a) === JSON.stringify(b), m + (JSON.stringify(a) === JSON.stringify(b) ? "" : " got " + JSON.stringify(a) + " want " + JSON.stringify(b)));

/* independent reference CSV parser (character state machine) */
function refParse(text) {
  const rows = []; let row = [], f = "", q = false, i = 0;
  if (text.charCodeAt(0) === 0xfeff) i = 1;
  for (; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"') { if (text[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += c; }
    else if (c === '"' && f === "") q = true;
    else if (c === ",") { row.push(f); f = ""; }
    else if (c === "\n" || c === "\r") { if (c === "\r" && text[i + 1] === "\n") i++; row.push(f); f = ""; if (!(row.length === 1 && row[0] === "")) rows.push(row); row = []; }
    else f += c;
  }
  if (f !== "" || row.length) { row.push(f); rows.push(row); }
  return rows;
}
function rowsOf(ds) { const out = []; for (let i = 0; i < ds.n; i++) out.push(ds.cols.map((c) => c.dict[c.codes[i]])); return out; }

console.log("== CSV parser ==");
const tricky = 'a,b,c\r\n1,"x, y",3\r\n"he said ""hi""","multi\nline",\r\n,,\r\n\r\nlast,"",end';
const t1 = E.parseCsvText(tricky);
eq(rowsOf(t1), [["1", "x, y", "3"], ['he said "hi"', "multi\nline", ""], ["", "", ""], ["last", "", "end"]], "quotes, commas, newlines in fields, CRLF, blank line, no trailing newline");
eq(t1.headers, ["a", "b", "c"], "headers");
eq(E.parseCsvText("\ufeffx,y\n1,2\n").headers, ["x", "y"], "BOM stripped");
eq(E.parseCsvText("x;y\n1;2\n").delimiter, ";", "semicolon delimiter detected");
eq(E.parseCsvText("x\ty\n1\t2\n").delimiter, "\t", "tab delimiter detected");
eq(rowsOf(E.parseCsvText('x|y\n"a|b"|2\n')), [["a|b", "2"]], "pipe delimiter with quoted delimiter");
const rag = E.parseCsvText("a,b,c\n1,2\n1,2,3,4\n");
eq(rowsOf(rag), [["1", "2", ""], ["1", "2", "3"]], "ragged rows padded or truncated");
ok(rag.warnings.length === 1, "ragged rows produce a warning");
eq(E.parseCsvText("a,a,\n1,2,3\n").headers, ["a", "a_2", "col_3"], "duplicate and empty headers made unique");
eq(rowsOf(E.parseCsvText("a,b\n1,2")), [["1", "2"]], "last row without newline");
eq(rowsOf(E.parseCsvText("a,b\n1,\n")), [["1", ""]], "trailing empty field kept");
eq(rowsOf(E.parseCsvText('a,b\n"x"y,2\n')), [["xy", "2"]], "stray text after closing quote tolerated");
eq(rowsOf(E.parseCsvText('a,b\n"unterminated,2\n')), [["unterminated,2\n"]].map((r) => [r[0], ""]), "unterminated quote at EOF does not hang");
eq(E.parseCsvText("").n, 0, "empty input");

const sample = fs.readFileSync(path.join(root, "samples", "falcon-firewall-sample-synthetic.csv"), "utf8");
const ref = refParse(sample);
const whole = E.parseCsvText(sample);
ok(whole.n === ref.length - 1, `row count matches the reference parser (${whole.n} vs ${ref.length - 1})`);
eq(rowsOf(whole), ref.slice(1), "every cell matches the reference parser");
ok(whole.n === 3000 && whole.headers.length === 35, "sample has 3000 rows and 35 columns");
for (const size of [1, 2, 3, 7, 61, 1000, 65536]) {
  const ds = E.createDataset(), p = E.createCsvParser((r) => ds.addRecord(r));
  for (let i = 0; i < sample.length; i += size) p.push(sample.slice(i, i + size));
  p.end();
  const d = ds.finish();
  ok(d.n === whole.n && JSON.stringify(rowsOf(d)) === JSON.stringify(rowsOf(whole)), `chunked parse in ${size}-char pieces gives identical rows`);
}
/* chunk boundaries inside quotes, doubled quotes and CRLF */
{
  const txt = 'h1,h2\r\n"a""b",x\r\n"line1\r\nline2",y\r\n';
  for (let size = 1; size < 9; size++) {
    const ds = E.createDataset(), p = E.createCsvParser((r) => ds.addRecord(r));
    for (let i = 0; i < txt.length; i += size) p.push(txt.slice(i, i + size));
    p.end();
    eq(rowsOf(ds.finish()), [['a"b', "x"], ["line1\r\nline2", "y"]], `quote/CRLF split across chunks (${size})`);
  }
}

console.log("== IP and time helpers ==");
ok(E.parseIP("10.1.2.3") && E.parseIP("10.1.2.3").f === 4, "ipv4 parse");
ok(E.parseIP("256.1.1.1") === null && E.parseIP("1.2.3") === null && E.parseIP("abc") === null && E.parseIP("") === null, "invalid ip rejected");
ok(E.parseIP("::1").v === 1n && E.parseIP("fe80::1").f === 6 && E.parseIP("2001:db8::").v === (0x20010db8n << 96n), "ipv6 parse (compressed forms)");
ok(E.parseIP("::ffff:192.0.2.1").v === 0xffffc0000201n, "ipv4-mapped ipv6");
ok(E.parseIP("fe80::1%12") !== null && E.parseIP("[2001:db8::1]") !== null, "zone id and brackets");
const c8 = E.parseCIDR("10.0.0.0/8");
ok(c8 && E.parseIP("10.255.255.255").v <= c8.hi && E.parseIP("10.0.0.0").v >= c8.lo && E.parseIP("192.0.2.1").v > c8.hi, "cidr range");
const c25 = E.parseCIDR("192.0.2.0/25");
ok(E.parseIP("192.0.2.127").v <= c25.hi && E.parseIP("192.0.2.128").v > c25.hi && E.parseCIDR("192.0.2.9").len === 32, "cidr /25 edges and bare address");
ok(E.parseCIDR("10.0.0.0/33") === null && E.parseCIDR("10.0.0.0/x") === null, "bad cidr rejected");
eq(E.fmtTime(Date.UTC(2026, 9, 12, 8, 5, 3), "utc"), "2026-10-12 08:05:03", "fmtTime utc");
eq(E.parseTime("2026-10-12T08:05:03Z"), Date.UTC(2026, 9, 12, 8, 5, 3), "iso Z");
eq(E.parseTime("2026-10-12 08:05:03", "utc"), Date.UTC(2026, 9, 12, 8, 5, 3), "naive as utc");
eq(E.parseTime("2026-10-12T08:05:03+02:00"), Date.UTC(2026, 9, 12, 6, 5, 3), "offset");
eq(E.parseTime("1760256303"), 1760256303000, "epoch seconds");
eq(E.parseTime("1760256303123"), 1760256303123, "epoch ms");
ok(isNaN(E.parseTime("not a time")) && isNaN(E.parseTime("")), "bad time is NaN");

console.log("== view and column mapping ==");
const view = E.buildView(whole);
ok(view.srcInfo.mode === "direction", "source/destination derived from connection direction");
ok(view.timeCol && view.timeCol.ts.length === 3000 && !view.timeCol.ts.some((x) => x !== x), "all timestamps parsed");
const get = (name, i) => { const c = view.byName.get(name); return c.dict[c.codes[i]]; };
let dirOk = true;
for (let i = 0; i < whole.n; i++) {
  const inbound = get("connectiondirection", i) === "1";
  if (get("src_ip", i) !== get(inbound ? "remoteaddress" : "localaddress", i) || get("dst_ip", i) !== get(inbound ? "localaddress" : "remoteaddress", i)) dirOk = false;
  if (get("dst_port", i) !== get(inbound ? "localport" : "remoteport", i) || get("src_port", i) !== get(inbound ? "remoteport" : "localport", i)) dirOk = false;
}
ok(dirOk, "src/dst ip and port swap with direction for every row");
eq([...new Set(view.byName.get("action").dict)].sort(), ["allow", "block", ""].sort(), "action decoded to allow/block (blank for failed rule events)");
ok(view.byName.get("proto").dict.includes("tcp") && view.byName.get("proto").dict.includes("udp"), "protocol numbers decoded");
ok(view.byName.get("process").dict.every((s) => !/[\\/]/.test(s)), "process shows the file name only");
ok(view.findCol("addr.src") === view.byName.get("src_ip") && view.findCol("SPORT") === view.byName.get("src_port") && view.findCol("hostname") === view.byName.get("hostname") && view.findCol("rule") === view.byName.get("rulename"), "field aliases resolve");
{
  const local = E.buildView(whole, Object.assign(E.defaultSettings(whole.headers), { srcdst: "local" }));
  const c = local.byName.get("src_ip"), l = local.byName.get("localaddress");
  ok(c.dict[c.codes[5]] === l.dict[l.codes[5]], "local-is-source mapping option works");
}
{ /* other export variant: explicit src/dst columns, text action, different time format */
  const csv = "Time,Computer,srcip,dstip,sport,dport,Proto,Action,Rule\n2026-10-01 10:00:00,h1,10.0.0.1,198.51.100.5,5000,443,6,Allow,r1\n2026-10-01 11:00:00,h2,10.0.0.2,198.51.100.6,5001,22,6,Deny,r2\n";
  const ds = E.parseCsvText(csv), v = E.buildView(ds);
  ok(v.srcInfo.mode === "explicit", "explicit source/destination columns detected");
  const run = (s) => { const m = E.evalAst(E.parseFilter(s, v), v, { tz: "utc" }); return m.reduce((a, b) => a + b, 0); };
  eq([run("action eq block"), run("action eq allow"), run("dst_port eq 22"), run("time geq '2026-10-01 10:30'"), run("host eq h1"), run("src_ip eq 10.0.0.0/24")], [1, 1, 1, 1, 1, 2], "variant export filters");
  eq(v.roleCols.host.name, "Computer", "host role detected from another header name");
}

console.log("== filter language (compared with brute force over the parsed rows) ==");
const rows = whole.n, cell = (name, i) => get(name, i);
const cidr = (s, c) => { const ip = E.parseIP(s), r = E.parseCIDR(c); return !!ip && ip.f === r.f && ip.v >= r.lo && ip.v <= r.hi; };
const T = (s, tz) => E.parseTime(s, tz);
const cases = [
  ["action eq block", (i) => cell("ruleaction", i) === "2"],
  ["action eq blocked", (i) => cell("ruleaction", i) === "2"],
  ["action eq deny", (i) => cell("ruleaction", i) === "2"],
  ["RuleAction eq 2", (i) => cell("ruleaction", i) === "2"],
  ["action neq allow", (i) => cell("ruleaction", i) !== "1"],
  ["src_ip eq 10.0.0.0/8 and dport eq 445", (i) => cidr(cell("src_ip", i), "10.0.0.0/8") && cell("dst_port", i) === "445"],
  ["src_ip neq 10.0.0.0/8", (i) => !cidr(cell("src_ip", i), "10.0.0.0/8")],
  ["not src_ip eq 10.0.0.0/8", (i) => !cidr(cell("src_ip", i), "10.0.0.0/8")],
  ["dst_ip in (10.30.0.5, 10.30.0.6)", (i) => ["10.30.0.5", "10.30.0.6"].includes(cell("dst_ip", i))],
  ["dst_ip in 10.30.0.5,10.30.0.6", (i) => ["10.30.0.5", "10.30.0.6"].includes(cell("dst_ip", i))],
  ["dst_ip not in (10.30.0.5,10.30.0.6)", (i) => !["10.30.0.5", "10.30.0.6"].includes(cell("dst_ip", i))],
  ["dst_ip eq 10.30.0.0/16 or dst_ip eq 198.51.100.0/24", (i) => cidr(cell("dst_ip", i), "10.30.0.0/16") || cidr(cell("dst_ip", i), "198.51.100.0/24")],
  ["(dport eq 443 or dport eq 53) and not action eq block", (i) => ["443", "53"].includes(cell("dst_port", i)) && cell("ruleaction", i) !== "2"],
  ["dport gt 1023", (i) => cell("dst_port", i) !== "" && Number(cell("dst_port", i)) > 1023],
  ["dport leq 53", (i) => cell("dst_port", i) !== "" && Number(cell("dst_port", i)) <= 53],
  ["dst_port in (22,3389)", (i) => ["22", "3389"].includes(cell("dst_port", i))],
  ["host contains LAB-WIN", (i) => /lab-win/i.test(cell("hostname", i))],
  ["host not contains LAB-WIN", (i) => !/lab-win/i.test(cell("hostname", i))],
  ["host !contains LAB-WIN", (i) => !/lab-win/i.test(cell("hostname", i))],
  ["host startswith lab-mac", (i) => /^lab-mac/i.test(cell("hostname", i))],
  ["rule endswith SMB", (i) => /smb$/i.test(cell("rulename", i))],
  ["rule matches 'ssh|rdp'", (i) => /ssh|rdp/i.test(cell("rulename", i))],
  ["proto eq udp and dir eq inbound", (i) => cell("protocol", i) === "17" && cell("connectiondirection", i) === "1"],
  ["Protocol eq 6", (i) => cell("protocol", i) === "6"],
  ["NetworkProfile eq public", (i) => cell("networkprofile", i) === "2"],
  ["src_ip eq ff02::/16", (i) => cidr(cell("src_ip", i), "ff02::/16")],
  ["dst_ip eq fe80::/10", (i) => cidr(cell("dst_ip", i), "fe80::/10")],
  ["ImageFileName eq ''", (i) => cell("imagefilename", i) === ""],
  ["CommandLine eq \"\"", (i) => cell("commandline", i) === ""],
  ["status eq 1073741824", (i) => cell("status", i) === "1073741824"],
  ["EventType contains Failed", (i) => /failed/i.test(cell("eventtype", i))],
  ["time geq '2026-10-06' and time lt '2026-10-07'", (i) => { const t = view.timeCol.ts[i]; return t >= T("2026-10-06", "utc") && t < T("2026-10-07", "utc"); }],
  ["time eq 2026-10-07", (i) => { const t = view.timeCol.ts[i]; return t >= T("2026-10-07", "utc") && t < T("2026-10-08", "utc"); }],
  ["time gt 2026-10-08T12:00:00Z", (i) => view.timeCol.ts[i] > T("2026-10-08T12:00:00Z")],
  ["Timestamp startswith 2026-10-09", (i) => cell("timestamp", i).startsWith("2026-10-09")],
  ["mdns", (i) => view.rawCols.some((c) => c.dict[c.codes[i]].toLowerCase().includes("mdns"))],
  ["mdns and action eq allow", (i) => view.rawCols.some((c) => c.dict[c.codes[i]].toLowerCase().includes("mdns")) && cell("ruleaction", i) === "1"],
  ["addr.src eq 203.0.113.0/24 && port.dst eq 445", (i) => cidr(cell("src_ip", i), "203.0.113.0/24") && cell("dst_port", i) === "445"],
  ["SRC_IP EQ 10.30.0.5 AND NOT (DPORT EQ 22)", (i) => cell("src_ip", i) === "10.30.0.5" && cell("dst_port", i) !== "22"],
  ["dport=443 and src_ip!=10.20.1.11", (i) => cell("dst_port", i) === "443" && cell("src_ip", i) !== "10.20.1.11"],
  ["host eq 'LAB-WIN-01' or host eq \"LAB-MAC-02\"", (i) => ["LAB-WIN-01", "LAB-MAC-02"].includes(cell("hostname", i))],
  ["process contains svchost", (i) => /svchost/i.test(cell("process", i))],
  /* monitor vs enforced (effective = RuleAction combined with MonitorFlag) */
  ["effective eq blocked", (i) => cell("ruleaction", i) === "2" && cell("monitorflag", i) === "false"],
  ["effective eq would-block", (i) => cell("ruleaction", i) === "2" && cell("monitorflag", i) === "true"],
  ["effective eq allowed", (i) => cell("ruleaction", i) === "1" && cell("monitorflag", i) === "false"],
  ["effective eq would-allow", (i) => cell("ruleaction", i) === "1" && cell("monitorflag", i) === "true"],
  ["mode eq monitor", (i) => cell("monitorflag", i) === "true"],
  ["mode eq enforced", (i) => cell("monitorflag", i) === "false"],
  ["MonitorFlag eq enforced", (i) => cell("monitorflag", i) === "false"],
  ["MonitorFlag eq false and action eq block", (i) => cell("monitorflag", i) === "false" && cell("ruleaction", i) === "2"],
  ["effective in (blocked, would-block)", (i) => cell("ruleaction", i) === "2"],
  ["eff eq would-block and host contains MAC", (i) => cell("ruleaction", i) === "2" && cell("monitorflag", i) === "true" && /mac/i.test(cell("hostname", i))],
  ['effective eq ""', (i) => cell("ruleaction", i) === ""],
  /* variants seen in real exports: ICMPv6 / protocol 0 rows, blank ports, paths with parentheses, a built-in "block" rule that reports RuleAction 1 */
  ["proto eq icmpv6", (i) => cell("protocol", i) === "58"],
  ["proto eq 58 and ICMPType eq 135", (i) => cell("protocol", i) === "58" && cell("icmptype", i) === "135"],
  ["proto eq hopopt", (i) => cell("protocol", i) === "0"],
  ['dst_port eq ""', (i) => cell("dst_port", i) === ""],
  ['dst_port neq ""', (i) => cell("dst_port", i) !== ""],
  ['process contains "(x86)"', (i) => /\(x86\)/i.test(cell("imagefilename", i))],
  ['RuleName eq "Default block inbound" and action eq allow', (i) => cell("rulename", i) === "Default block inbound" && cell("ruleaction", i) === "1"],
  ['RuleGroupName eq "Default Rules" and RuleAction eq 1', (i) => cell("rulegroupname", i) === "Default Rules" && cell("ruleaction", i) === "1"],
];
for (const [expr, fn] of cases) {
  let want = 0; for (let i = 0; i < rows; i++) if (fn(i)) want++;
  let got = -1;
  try { got = E.evalAst(E.parseFilter(expr, view), view, { tz: "utc" }).reduce((a, b) => a + b, 0); } catch (e) { console.error("   threw", expr, e.message); }
  ok(got === want && want >= 0, `${expr}  =>  ${got} (brute force ${want})`);
  if (want === 0 || want === rows) console.log("   note: filter matches", want, "rows (weak check):", expr);
}
{ /* monitor vs enforced: truth table, settings and fallbacks (hand-made rows, not the sample) */
  const H = "RuleAction,MonitorFlag,RuleName,RuleDescription,EventType\n";
  const csv = H + ["1,false,Allow A,,m", "2,false,Block B,,m", "1,true,Allow C,,m", "2,true,Block D,,m", "1,true,Default block inbound,Default rule to block inbound,m", "0,true,Z,,m", ",,Failed,,FirewallRuleApplicationFailed", "1,,NoFlag,,m"].join("\n") + "\n";
  const dsx = E.parseCsvText(csv);
  const eff = (st) => { const v = E.buildView(dsx, st), c = v.byName.get("effective"); return Array.from({ length: dsx.n }, (_, i) => c.dict[c.codes[i]]); };
  const modeOf = (st) => { const v = E.buildView(dsx, st), c = v.byName.get("mode"); return c ? Array.from({ length: dsx.n }, (_, i) => c.dict[c.codes[i]]) : null; };
  const base = E.defaultSettings(dsx.headers);
  ok(base.roles.monitor === "MonitorFlag", "MonitorFlag column is detected as the monitor role");
  eq(eff(base), ["allowed", "blocked", "would-allow", "would-block", "would-allow", "invalid", "", "allowed"], "effective truth table (flag true = monitor)");
  eq(modeOf(base), ["enforced", "enforced", "monitor", "monitor", "monitor", "monitor", "", ""], "mode: monitor / enforced / blank");
  eq(eff(Object.assign({}, base, { monitor: "inverted" })), ["would-allow", "would-block", "allowed", "blocked", "allowed", "invalid", "", "allowed"], "inverted: false = monitor-only");
  eq(eff(Object.assign({}, base, { monitor: "ignore" })), ["allowed", "blocked", "allowed", "blocked", "allowed", "invalid", "", "allowed"], "ignore: every row is enforced");
  ok(modeOf(Object.assign({}, base, { monitor: "ignore" })) === null, "ignore removes the mode column");
  eq(eff(Object.assign({}, base, { monitorValues: "1" })).slice(0, 4), ["allowed", "blocked", "allowed", "blocked"], "values that mean true are editable");
  eq(eff(Object.assign({}, base, { inferBlock: "block|deny" })), ["allowed", "blocked", "would-allow", "would-block", "would-block", "invalid", "", "allowed"], "optional rule-name/description pattern turns monitor allows of block rules into would-block");
  /* policy mode override (toolbar): Auto | Monitor | Enforce */
  const pmEff = (pm, extra) => eff(Object.assign({}, base, { policyMode: pm }, extra || {}));
  const pmMode = (pm, extra) => modeOf(Object.assign({}, base, { policyMode: pm }, extra || {}));
  eq(pmEff("auto"), eff(base), "policy mode auto = file behaviour");
  eq(pmEff("monitor"), ["would-allow", "would-block", "would-allow", "would-block", "would-allow", "invalid", "", "would-allow"], "Monitor override: allow -> would-allow, block -> would-block, every row");
  eq(pmMode("monitor"), ["monitor", "monitor", "monitor", "monitor", "monitor", "monitor", "", "monitor"], "Monitor override: mode is monitor for every row that has an action");
  eq(pmEff("monitor", { inferBlock: "block|deny" }), ["would-allow", "would-block", "would-allow", "would-block", "would-block", "invalid", "", "would-allow"], "Monitor + block-name pattern: allow rows of block/deny-named rules become would-block");
  eq(pmEff("enforce"), ["allowed", "blocked", "allowed", "blocked", "allowed", "invalid", "", "allowed"], "Enforce override: allowed / blocked straight from RuleAction");
  eq(pmMode("enforce"), ["enforced", "enforced", "enforced", "enforced", "enforced", "enforced", "", "enforced"], "Enforce override: mode is enforced for every row that has an action");
  eq(pmEff("enforce", { inferBlock: "block|deny" }), pmEff("enforce"), "the block-name pattern has no effect when enforcing");
  eq(pmEff("monitor", { monitor: "ignore" }), pmEff("monitor"), "override wins over the Field mapping monitor setting (ignore)");
  eq(pmEff("bogus"), eff(base), "unknown policy mode falls back to auto");
  { /* filters follow the override, including the raw flag's decoded words */
    const vM = E.buildView(dsx, Object.assign({}, base, { policyMode: "monitor" })), vE = E.buildView(dsx, Object.assign({}, base, { policyMode: "enforce" }));
    const cn = (v, e) => E.evalAst(E.parseFilter(e, v), v, { tz: "utc" }).reduce((a, b) => a + b, 0);
    eq([cn(vM, "mode eq monitor"), cn(vM, "mode eq enforced"), cn(vM, "effective eq would-block"), cn(vM, "MonitorFlag eq monitor")], [7, 0, 2, 6], "filters follow the Monitor override");
    eq([cn(vE, "mode eq enforced"), cn(vE, "effective eq blocked"), cn(vE, "effective eq would-block"), cn(vE, "MonitorFlag eq enforced")], [7, 2, 0, 6], "filters follow the Enforce override");
    const exp = E.parseCsvText(E.exportCsv(vM, [0, 1, 2, 3], [vM.byName.get("effective"), vM.byName.get("mode")], { protect: false }).join(""));
    eq([exp.headers.join(), exp.cols[0].dict.join("|"), exp.cols[1].dict.join("|")], ["effective,mode", "would-allow|would-block", "monitor"], "CSV export follows the override");
  }
  { /* no monitor column in the file: Monitor / Enforce still work */
    const dn = E.parseCsvText("RuleAction,RuleName\n1,A\n2,B\n"), sn = E.defaultSettings(dn.headers);
    const g = (pm) => { const v = E.buildView(dn, Object.assign({}, sn, { policyMode: pm })); const c = v.byName.get("effective"), m = v.byName.get("mode"); return [Array.from(c.codes, (x) => c.dict[x]).join("|"), m ? Array.from(m.codes, (x) => m.dict[x]).join("|") : "-"]; };
    eq([g("auto"), g("monitor"), g("enforce")], [["allowed|blocked", "-"], ["would-allow|would-block", "monitor|monitor"], ["allowed|blocked", "enforced|enforced"]], "override works on files without a monitor flag column");
  }
  const bad = E.parseCsvText(csv); E.buildView(bad, Object.assign({}, base, { inferBlock: "(" }));
  ok(bad.warnings.some((w) => /regular expression/.test(w)), "an invalid pattern is ignored with a warning");
  const old = { roles: Object.assign({}, base.roles), srcdst: "auto", labels: base.labels, naiveTz: "utc" }; delete old.roles.monitor;
  eq(eff(old), eff(base), "settings saved by version 0.1.1 (no monitor role) still work");
  const noMon = E.parseCsvText("RuleAction,RuleName\n1,A\n2,B\n"), vn = E.buildView(noMon);
  eq([vn.byName.get("mode") || null, Array.from(vn.byName.get("effective").dict)], [null, ["allowed", "blocked"]], "without a monitor column: no mode column, effective = allowed/blocked");
  const vt = E.buildView(E.parseCsvText("Action,Flags.Monitor\nallow,true\ndeny,true\ndeny,false\n"));
  const ct = vt.byName.get("effective"); eq(Array.from(ct.codes, (c) => ct.dict[c]), ["would-allow", "would-block", "blocked"], "Flags.Monitor header (Elastic/FDR style) and allow/deny words work");
}
{ /* line endings: real exports use LF; the same file with CRLF, and without a final newline, must parse identically */
  const txt = fs.readFileSync(path.join(root, "samples", "falcon-firewall-sample-synthetic.csv"), "utf8");
  ok(!txt.includes("\r"), "sample file uses LF line endings, like real exports");
  const a = JSON.stringify(rowsOf(E.parseCsvText(txt)));
  ok(a === JSON.stringify(rowsOf(E.parseCsvText(txt.replace(/\n/g, "\r\n")))), "CRLF version parses to the same rows");
  ok(a === JSON.stringify(rowsOf(E.parseCsvText(txt.replace(/\n$/, "")))), "missing final newline parses to the same rows");
  const blanks = [...Array(rows).keys()].filter((i) => cell("protocol", i) !== "" && cell("dst_port", i) === "").length;
  ok(blanks > 0 && blanks === [...Array(rows).keys()].filter((i) => ["58", "0"].includes(cell("protocol", i))).length, "ICMPv6/protocol-0 rows have blank ports and still load");
}
{ /* local-time interpretation of zone-less filter times */
  const a = E.evalAst(E.parseFilter("time geq 2026-10-07", view), view, { tz: "local" }).reduce((x, y) => x + y, 0);
  let want = 0; for (let i = 0; i < rows; i++) if (view.timeCol.ts[i] >= T("2026-10-07", "local")) want++;
  ok(a === want, "zone-less filter times follow the Local/UTC display setting");
}

console.log("== filter errors ==");
const err = (s) => { try { E.parseFilter(s, view); return null; } catch (e) { return e instanceof E.FilterError ? e : "other:" + e.message; } };
const e1 = err("srcip2 eq 1.1.1.1"); ok(e1 && /Unknown field 'srcip2'/.test(e1.message) && /src_ip/.test(e1.message) && e1.pos === 0, "unknown field suggests the closest name");
ok(err("src_ip eq") && err("src_ip eq").pos >= 9, "missing value");
ok(/closing parenthesis/.test(err("(src_ip eq 1.1.1.1").message), "unclosed parenthesis");
ok(/Unexpected closing/.test(err("src_ip eq 1.1.1.1)").message), "extra closing parenthesis");
ok(/quote/.test(err("host eq 'abc").message), "unterminated quote");
ok(/needs a condition/.test(err("and src_ip eq 1.1.1.1").message), "leading and");
ok(err("src_ip eq 1.1.1.1 and") !== null, "trailing and");
ok(/regular expression/.test(err("rule matches '('").message), "bad regex");
ok(/not a date/.test(err("time geq banana").message), "bad time value");
ok(err("dport in ()") !== null, "empty list");
ok(err("") === null && err("   ") === null, "empty filter is fine");
ok(E.parseFilter("a b", view).type === "and", "two free-text words are an implicit AND");

console.log("== quick search, sort, counts, export ==");
{
  const q = (s) => { const m = E.quickMask(view, s); return m ? m.reduce((a, b) => a + b, 0) : -1; };
  let w1 = 0, w2 = 0, w3 = 0;
  for (let i = 0; i < rows; i++) {
    const all = view.rawCols.map((c) => c.dict[c.codes[i]].toLowerCase()).join("\u0001");
    if (all.includes("lab-win") ) w1++;
    if (all.includes("lab-win") && all.includes("smb")) w2++;
    if (all.includes("lab-win") && !all.includes("smb")) w3++;
  }
  eq([q("lab-win"), q("LAB-WIN smb"), q("lab-win -smb"), q(""), q('"Block Inbound SMB"')], [w1, w2, w3, -1, q("block inbound smb") === q('"Block Inbound SMB"') ? q('"Block Inbound SMB"') : -2], "quick search: case-insensitive, AND, exclusion, phrases");
  ok(q("allow") > 0, "quick search sees decoded action text");
}
{
  const tcol = view.timeCol;
  const o = E.sortOrder(view, tcol, "desc");
  let sorted = true; for (let i = 1; i < o.length; i++) if (tcol.ts[o[i - 1]] < tcol.ts[o[i]]) sorted = false;
  ok(sorted && o.length === rows, "sort by time descending");
  const o2 = E.sortOrder(view, view.byName.get("dst_port"), "asc");
  let ns = true; for (let i = 1; i < o2.length; i++) { const a = Number(view.byName.get("dst_port").dict[view.byName.get("dst_port").codes[o2[i - 1]]] || Infinity), b = Number(view.byName.get("dst_port").dict[view.byName.get("dst_port").codes[o2[i]]] || Infinity); if (a > b) ns = false; }
  ok(ns, "numeric column sorts numerically");
  const o3 = E.sortOrder(view, view.byName.get("src_ip"), "asc"); const ips = Array.from(o3, (i) => E.parseIP(cell("src_ip", i)));
  let is = true; for (let i = 1; i < ips.length; i++) { const a = ips[i - 1], b = ips[i]; if (a && b && (a.f > b.f || (a.f === b.f && a.v > b.v))) is = false; }
  ok(is, "ip column sorts by address, not text");
  const top = E.topCounts(view, view.byName.get("action"), o, 5);
  ok(top.reduce((a, t) => a + t.count, 0) === rows, "topCounts adds up to the row count");
}
{
  const idx = Array.from({ length: 50 }, (_, i) => i);
  const chunks = E.exportCsv(view, idx, [view.byName.get("time"), view.byName.get("hostname"), view.byName.get("commandline")], { protect: false });
  const back = E.parseCsvText(chunks.join(""));
  ok(back.n === 50 && back.headers.join() === "time_utc,HostName,CommandLine", "export has header plus one line per row");
  ok(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(back.cols[0].dict[0]), "export writes UTC ISO times");
  ok(back.cols[2].dict.join("|") === Array.from(new Set(idx.map((i) => cell("commandline", i)))).join("|"), "commas and quotes survive export and re-import");
  eq([E.csvField("=1+1", true), E.csvField("-5", true), E.csvField("-cmd", true), E.csvField("a,b"), E.csvField('x"y'), E.csvField("=1+1", false)], ["'=1+1", "-5", "'-cmd", '"a,b"', '"x""y"', "=1+1"], "csv field quoting and formula protection");
}

console.log(failed ? `\n${failed} failed, ${passed} passed` : `\nall ${passed} engine checks passed`);
process.exit(failed ? 1 : 0);
