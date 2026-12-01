# Changelog

All notable changes to the CrowdStrike Firewall Log Viewer. Versions follow `package.json`; the page footer shows the version and build date.

## 0.1.4 - 2026-12-01

Audited after community feedback about drag and drop in Firefox in sibling tools. This viewer already accepted a drop anywhere on the page, copied the dropped files before the handler returned and cleared the picker after each pick, so there is no behaviour change.

- Tests: new `tests/test_dragdrop.mjs` covers drop, drop-anywhere, second-file and same-file flows in Firefox and Chrome with synthetic data only.

## 0.1.3 - 2026-12-01

- **Policy mode switch** at the top of the page: Auto (from file) | Monitor | Enforce. Monitor treats every row as monitor mode (allow -> would-allow, block -> would-block), Enforce treats every row as enforced (allowed / blocked from RuleAction), Auto keeps the MonitorFlag behaviour. A banner with a "Back to Auto" button shows while it is overridden; the choice is saved in localStorage.
- In Monitor, a tick box "Treat block/deny-named rules as would-block" mirrors the Field mapping pattern (off by default).
- Mode, Effective, pills, row tint, histogram, summary widgets, filters (including `MonitorFlag eq monitor`) and CSV export all follow the override.
- Auto shows how many rows in the file say monitor and how many say enforced.
- Help and README describe the switch (new screenshots); 171 engine checks including a truth table for each override, plus UI tests for the toggle, banner, persistence, tick box and export.

## 0.1.2 - 2026-12-01

- New derived **Effective** column (`allowed`, `blocked`, `would-block`, `would-allow`) and **Mode** (`monitor` / `enforced`) from `RuleAction` and `MonitorFlag`, with pills, amber row tint for monitor-only would-blocks, a three-colour histogram, a **Monitor vs enforced** summary widget and `effective` / `mode` filter fields. `MonitorFlag eq monitor` works too.
- Field mapping: choose the monitor-flag column, whether true or false means monitor, the values that count as true, or ignore the flag, plus an optional pattern (regex on rule name/description) that turns monitor-mode allows into would-block. Settings saved by 0.1.1 keep working.
- `docs/MONITOR-MODE.md`: public sources and confidence levels for how Falcon encodes monitor vs enforced mode. RuleAction 1 = allow, 2 = block confirmed by CrowdStrike's own LogScale transform; how monitor mode appears in events is not publicly documented, so the Mode/Effective reading is labelled an interpretation.
- Synthetic sample now mixes enforced and monitor-mode policies (MonitorFlag true and false, RuleAction 1 and 2). Sample and README say clearly that it is synthetic.
- Tests: 158 engine checks (effective truth table, inverted/ignore/values/pattern settings, old saved settings, files without a flag) and UI checks for the new column, widgets and tint.

## 0.1.1 - 2026-12-01

- README and in-page help describe the input simply as the Falcon console firewall log export (CSV); removed the export-size and API notes that could not be verified.
- README and Help now label the `RuleAction` mapping (1 = allow, 2 = block) as unverified, and note that monitor-mode rows from "block" rules can still carry `RuleAction` 1.
- Tested against a second, larger real export (about 28,000 rows, 14.5 MB, same 35 columns, LF line endings): row count and every cell match an independent parser, loads in about half a second.
- Synthetic sample now matches real exports more closely: LF line endings (`make-sample.mjs ... crlf` writes CRLF), ICMPv6 and protocol-0 rows with blank ports and ICMP type/code, a Windows path with parentheses, and a built-in "block" rule that reports `RuleAction` 1.
- New tests for those variants (blank-port filters, ICMPv6, CRLF/LF/no-final-newline parity).

## 0.1.0 - 2026-12-01

First release.

- Single-file, offline page: drop or choose one or more Falcon firewall event CSV files. No network calls (strict CSP), nothing uploaded.
- Streaming CSV parser: quoted fields, commas and line breaks inside fields, CRLF/LF, BOM, comma/tab/semicolon/pipe delimiters, ragged rows. Tested in 1-character chunks against an independent parser.
- Dictionary-encoded columns and virtualised table: 300,000 rows (128 MB) load in about 2.5 s; filters take milliseconds.
- Palo Alto / FortiGate style filter bar: `field operator value` with `eq neq contains startswith endswith in gt lt geq leq matches`, `and or not`, parentheses, CIDR matching for IPv4 and IPv6, quoted values, time comparisons, free-text terms, field-name and value autocomplete, and precise error messages with a caret under the problem.
- Click a cell to filter on it, Shift/Alt+click to exclude it. Quick free-text search across all columns.
- Time range: presets counted back from the newest entry or from now, custom range, drag-to-zoom histogram, Local/UTC display with both shown in tooltips.
- Column chooser (show/hide/reorder, header drag, resize, sort), derived Source/Destination from connection direction, decoded Action/Direction/Protocol/Network profile that match both words and raw numbers.
- Detail drawer with every field, prev/next, per-field filter/exclude/copy, copy row as JSON or text.
- Summary widgets (action, sources, destinations, ports, rules, hosts, process, direction, or any column) that apply filters.
- Saved filters and example filters, CSV export of the filtered view with spreadsheet-formula protection.
- Editable field mapping and value labels for other CrowdStrike export variants, remembered per column layout.
- Light and dark theme (choice saved), in-page Help, version and build date with a "Get the latest version" link (no update checks).
