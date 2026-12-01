# Changelog

All notable changes to the CrowdStrike Firewall Log Viewer. Versions follow `package.json`; the page footer shows the version and build date.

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
