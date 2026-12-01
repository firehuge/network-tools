# CrowdStrike Firewall Log Viewer

An offline, single-file viewer for **CrowdStrike Falcon Firewall Management** event logs exported as CSV. It feels like the
Palo Alto **Monitor > Traffic** view or FortiGate **Log & Report**: a filter bar with field operators, click-a-cell filtering,
a time range with a histogram, a column chooser, summary widgets and a detail pane.

- **One HTML file.** Open `crowdstrike-firewall-log-viewer.html` in a current browser. No install, no server, no account.
- **Nothing is uploaded.** The page has a strict Content Security Policy with no network access. Your log file stays on your computer.
- **Fast.** Dictionary-encoded columns and a virtualised table: about 12,000 rows load in about 0.1 s, 300,000 rows (128 MB) in about 2.5 s, and filters answer in milliseconds.
- **Light and dark** theme (your choice is remembered), the same look as the other tools in this repository.

![Overview](docs/screenshots/02-overview-light.png)

> Not affiliated with or endorsed by CrowdStrike. CrowdStrike and Falcon are trademarks of their owners. Read [LEGAL.md](../LEGAL.md) in the repository root. Use only on logs you are allowed to view; your organization's security team should approve the tool before use.

## Quick start

1. Download `crowdstrike-firewall-log-viewer.html` from this folder and open it in Chrome, Edge, Firefox or Safari.
2. Drag your CSV onto the dashed box (or click it). Several files with the same columns can be dropped together and are merged.
3. Type a filter, for example `src_ip eq 10.1.1.1 and dst_port eq 443 and action eq block`, and press **Enter**. Or click any cell to filter on its value.

A small synthetic file to try it with is in [`samples/`](samples/falcon-firewall-sample-synthetic.csv). It has the same columns as a real export and only fake hosts and documentation addresses.

## Getting the logs

The viewer reads the **firewall log export from the Falcon console** (a CSV file). The columns are listed [below](#what-the-csv-looks-like).

1. Export the firewall logs from the Falcon console as a CSV file.
2. Open the CSV in the viewer. Column names are matched case-insensitively, and anything that is named differently can be fixed in **Field mapping**.

## What the CSV looks like

A typical export has one row per rule match and these columns:

`ID, IPV, CommandLine, ConnectionDirection, EventType, AuditFlag, LogFlag, MonitorFlag, Hidden, HostName, ICMPCode, ICMPType, ImageFileName, LocalAddress, LocalPort, MatchCount, MatchCountSinceLastReport, NetworkProfile, PID, Platform, PolicyName, PolicyID, Protocol, RemoteAddress, RemotePort, RuleAction, RuleDescription, RuleFamilyID, RuleGroupName, RuleName, RuleID, Status, Timestamp, TreeID, DomainNameList`

- `Timestamp` is ISO 8601 UTC (`2026-10-05T14:03:11Z`). Rows are not necessarily in time order.
- Addresses are the **local** and **remote** end of the connection. `ConnectionDirection` says which one initiated it.
- `RuleAction`, `ConnectionDirection`, `Protocol` and `NetworkProfile` are numbers. The viewer decodes them (see below) and keeps the raw value searchable.
- `FirewallRuleApplicationFailed` events (rule could not be applied on a host) have no addresses or ports; they are shown with a yellow row.
- Many fields can be empty, for example `ImageFileName` and `CommandLine` for system traffic.

### How values are decoded

| Column | Raw value | Shown as |
|---|---|---|
| `RuleAction` | 1 / 2 / 0 | allow / block (deny) / invalid (**unverified**, see below) |
| `ConnectionDirection` | 0 / 1 / 2 / 3 | outbound / inbound / neither / both |
| `Protocol` | 6, 17, 1, 58 ... | tcp, udp, icmp, icmpv6 ... (standard IP protocol numbers) |
| `NetworkProfile` | 1 / 2 / 4 / 255 | domain / public / private / any |

These follow CrowdStrike's published event field definitions. **The `RuleAction` mapping (1 = allow, 2 = block) is unverified against a live console**, so treat the Action column with care. If it is wrong for your data, edit the labels in **Field mapping**.
`MonitorFlag` is true for events from rules in monitor or watch mode; in that case the action is what the rule is configured to do,
so check `MonitorFlag` before assuming the traffic was really blocked. In the exports this tool was tested with, every row had `MonitorFlag` true, and rows from rules whose name says "block" still carried `RuleAction` 1 (shown as allow), which fits monitor mode not enforcing the rule.

**Source and destination.** Falcon reports local and remote addresses. By default the viewer derives *Source IP / Source port /
Destination IP / Destination port* from the connection direction: for an **inbound** connection the remote side is the source,
for **outbound** (and other values) the local side is the source. You can instead choose "local is source", "remote is source" or
map explicit source/destination columns in **Field mapping**. The raw LocalAddress/RemoteAddress columns are always there too.

### Monitor mode vs enforced

Falcon policies can be **enforced** (rules really allow or block) or in **Monitor mode** (all traffic is allowed and would-be blocks are
reported as "would be blocked"). The export has a `MonitorFlag` column, and the viewer adds two derived columns from it:

| Column | Values | Meaning |
|---|---|---|
| `mode` | `monitor`, `enforced` | `MonitorFlag` true / false |
| `effective` | `allowed`, `blocked`, `would-block`, `would-allow` | the action combined with the mode. `allowed` and `blocked` are enforced. `would-block` and `would-allow` come from monitor mode: the traffic was allowed. |

`Effective` and **Monitor vs enforced** are in the default columns and summary widgets (amber means monitor-only, red means really blocked).
![Monitor vs enforced](docs/screenshots/09-monitor-vs-enforced-light.png)

#### Policy mode switch: Auto | Monitor | Enforce

If you know which mode the policy was in, say so with the **Policy mode** switch at the top of the page. It is one click and is remembered in your browser.

| Choice | What it does |
|---|---|
| **Auto (from file)** | The default. Reads `MonitorFlag` row by row (shows how many rows say monitor and how many enforced). |
| **Monitor** | Treats every row as monitor mode: traffic was allowed. An allow becomes `would-allow`, an explicit block becomes `would-block`. A tick box, **Treat block/deny-named rules as would-block**, also turns allows from rules whose name or description contains block or deny into `would-block`. It is off by default (same setting as the pattern in Field mapping) and is only a guess from rule names. |
| **Enforce** | Treats every row as enforced: `allowed` and `blocked` straight from `RuleAction`. |

While the choice is not Auto, a banner says the view is overridden and has a **Back to Auto** button. The override changes the `mode` and `effective` columns, so the pills, row tint, histogram, summary widgets, filters and CSV export all follow it. Rows without an action (rule-failure events) stay blank.

![Policy mode switch set to Monitor](docs/screenshots/10-policy-mode-monitor-override-light.png)

![Policy mode switch set to Enforce](docs/screenshots/11-policy-mode-enforce-override-light.png)

Try `effective eq would-block`, `mode eq enforced and action eq block` or `MonitorFlag eq monitor`.

**This is an interpretation.** CrowdStrike documents monitor mode, but not how it is encoded in each event; the flags are only described as
"monitor / audit / log flag". See [docs/MONITOR-MODE.md](docs/MONITOR-MODE.md) for the sources and confidence levels. In the real exports
tested, every row had `MonitorFlag` true and `RuleAction` 1 even for rules named "block", so monitor-mode rows may show `would-allow` where
the console would say "would be blocked". If that is the case for your data, set a **pattern** such as `block|deny` in **Field mapping**
to treat monitor-mode allows from matching rules as `would-block`. You can also flip the meaning of the flag or ignore it there.

The sample file contains both kinds of rows (hosts 1-3 of each platform are enforced, hosts 4-5 are in monitor-mode policies). **That is synthetic data: the way it encodes monitor mode follows the assumption above, not a confirmed Falcon export.**

## Using the viewer

![Filter and details](docs/screenshots/03-filter-and-details-light.png)

| Area | What it does |
|---|---|
| **Filter bar** | Type a filter and press **Enter** (or **Apply**). A green border means the filter is valid, red shows the error and a caret under the exact spot. **Ctrl+Space** or typing shows suggestions for field names, operators and values from your data; **Tab** accepts. |
| **Quick search** | Words are searched in every column, live. Spaces mean AND, `-word` excludes, `"two words"` is a phrase. |
| **Click a cell** | Adds `field eq value` to the filter. **Shift+click** or **Alt+click** adds `field neq value`. |
| **Time range** | Presets (15 minutes ... 30 days) count back from the newest log entry, or from now (your choice). **Custom** takes from/to. **Drag across the histogram** to zoom; double-click it to reset. **Local / UTC** switches how times are shown and how zone-less times you type are read. Hover a time to see both. |
| **Table** | Click a header to sort, drag its right edge to resize, drag a header to reorder. **Columns** shows/hides any column, including all the raw ones; the layout is remembered per file layout. |
| **Row tools** | **ⓘ** opens the detail pane with every field (decoded values next to the raw ones, + / - / copy per field, previous/next, copy as JSON or text). **⧉** copies the row's visible columns as tab-separated text. Arrow keys move the selection, **Enter** opens details, **Esc** closes. |
| **Summary** | Top actions, sources, destinations, destination ports, rules, hosts, processes and directions for the **filtered** rows. Click an entry to filter, Shift/Alt+click to exclude. Add a widget for any column, remove with ×. |
| **Filters ▾ / Save filter** | Saved filters live in this browser (localStorage). A few examples are offered. |
| **Export CSV** | Downloads the filtered, sorted rows, with the visible columns or all original columns. Times are written as UTC ISO 8601. Values starting with `= + - @` get a leading apostrophe so spreadsheets do not run them as formulas (you can turn that off). |
| **Field mapping** | Tells the viewer which column is the time, host, addresses, ports, rule and so on, and lets you edit the value labels. Needed only when your export names things differently. |
| **Help** | The same guide in the page itself. |

Row colours: **block** rows are tinted red and the Action cell is a red pill, **allow** is a green pill, rule-failure events are yellow.

## Filter syntax

A filter is a set of conditions `field operator value` joined by `and`, `or`, `not`, with parentheses to group. Keywords and field
names are not case sensitive. Values with spaces, brackets, commas or quotes go in quotes: `rule eq "Allow mDNS"` or `host eq 'LAB-WIN-01'`.
Inside a quoted value, double a quote character to include it (`"a ""quoted"" word"`). There are no backslash escapes, so Windows
paths work as typed: `ImageFileName eq 'C:\Windows\System32\svchost.exe'`.

| Operator | Meaning | Example |
|---|---|---|
| `eq`, `neq` (`=`, `==`, `!=`) | equals / not equals. Case-insensitive. On IP fields a value containing `/` is a CIDR match. On number fields it compares numerically. `""` means empty. | `dst_ip eq 10.0.0.0/8` |
| `contains`, `not contains` (`!contains`) | substring | `process contains svchost` |
| `startswith`, `endswith` | prefix / suffix | `host startswith LAB-` |
| `in`, `not in` | one of a list; list items may be CIDRs. Parentheses are optional | `dst_port in (22,3389,445)` |
| `gt`, `lt`, `geq`, `leq` (`>` `<` `>=` `<=`) | numbers, IP addresses, times, otherwise text order | `dst_port gt 1023` |
| `matches` (`regex`) | regular expression, case-insensitive | `rule matches "ssh\|rdp"` |
| `and`, `or`, `not`, `( )` (`&&`, `\|\|`, `!`) | combine. `and` binds tighter than `or`; two conditions side by side mean `and` | `(a or b) and not c` |
| bare word | free text, matched against every column | `mdns and action eq block` |

**Fields.** Any column of your file by its header name (`RuleName`, `ImageFileName`, ...), plus these friendly names:

| Field | Meaning | Also accepted |
|---|---|---|
| `time` | event time | `timestamp` when no such column exists, `receive_time`, `event_time` |
| `src_ip`, `dst_ip` | source / destination address (derived, see above) | `src`, `srcip`, `addr.src`, `dst`, `dstip`, `addr.dst` |
| `src_port`, `dst_port` | source / destination port | `sport`, `port.src`, `dport`, `port.dst` |
| `action` | `allow` or `block` (`deny`, `blocked`, `drop` all mean block) | `RuleAction` accepts 1 / 2 as well |
| `effective` | `allowed`, `blocked`, `would-block`, `would-allow` (see Monitor mode vs enforced) | `eff` |
| `mode` | `monitor` or `enforced` | `enforcement`; `MonitorFlag` accepts `monitor` / `enforced` too |
| `dir` | `inbound` / `outbound` | `direction`, `ConnectionDirection` accepts 0 / 1 |
| `proto` | `tcp`, `udp`, `icmp` ... | `Protocol` accepts the number too |
| `process` | file name of the process image | `app` |
| `host`, `rule`, `policy`, `event`, `platform`, `user` | the host name, rule name, policy name, event type, platform, user columns, whatever they are called in your file | |

**Time values.** `time geq "2026-10-12 08:00"`, `time lt 2026-10-13`, `time eq 2026-10-12` (the whole day), or with an explicit zone
`time geq 2026-10-12T08:00:00Z`. A value without a zone is read as **Local** or **UTC** according to the selector in the time bar;
add `Z` or an offset to be unambiguous.

**Examples**

```
src_ip eq 10.1.1.1 and dport eq 443 and action eq block
dir eq inbound and dst_port in (22,23,445,3389,5985) and action eq allow
src_ip eq 10.0.0.0/8 and not dst_ip in (10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,224.0.0.0/4)
host startswith LAB- and process contains svchost and not (rule contains DNS or rule contains NTP)
EventType contains Failed
Platform eq mac and proto eq udp and dst_port in (137,138,5353)
time geq "2026-10-06 00:00" and time lt "2026-10-07 00:00" and action eq block
src_ip eq 2001:db8::/32
CommandLine eq ""
```

Errors point at the problem, for example `Filter error at character 1: Unknown field 'srcip2'. Did you mean 'src_ip'?` with a caret
line under the text. A bad filter never changes the table; the previous result stays.

## Other CrowdStrike export variants

Different consoles and API versions name columns differently (`ComputerName`, `LocalIP`, `Action`, `source_ip`, ...). The viewer
recognises common names automatically. If a role is missing or wrong, open **Field mapping**, choose the column for each role, and
adjust the value labels (for example `1=allow, 2=deny`). The choice is stored in this browser and reused for files with the same
columns. Unknown extra columns are always kept and can be searched, shown and exported.

If the file has explicit source and destination columns, they are used as is. If the timestamps are not ISO (for example epoch
seconds or `MM/DD/YYYY HH:MM`), they are still read; for zone-less times, choose UTC or local in the mapping.

## Limits and good to know

- The whole file is held in memory, in compact form. Around 500,000 rows is comfortable on a normal laptop (300,000 rows used about 230 MB of browser memory in testing); several million rows may be slow or exhaust memory. Export a narrower time slice instead.
- The table is virtualised, so scrolling is smooth, but the scroll bar height is limited by the browser (roughly 1 million rows in Chrome and Edge, fewer in Firefox).
- A time range hides rows whose time cannot be read.
- Saved filters, theme, time zone choice and column layout are stored in this browser's local storage for this file location, not in your log data.
- The page never checks for updates. Use the **Get the latest version** link in the footer.

## Privacy

The page makes no network requests (enforced with a `connect-src 'none'` Content Security Policy and checked by the tests) and does not write your log data anywhere. Only your settings are saved locally. Do not post real logs, screenshots of them or saved filters containing real hostnames or addresses in issues or pull requests; use the synthetic sample.

## Development

```
npm install            # only Playwright, for the browser tests
npm run build          # src/ -> crowdstrike-firewall-log-viewer.html (stamps version and build date)
npm test               # build, engine tests, version-stamp test, browser tests (needs Chrome or Chromium; set CHROME_PATH)
npm run sample         # regenerate the synthetic sample (fixed seed)
node scripts/screenshots.mjs docs/screenshots   # README screenshots from the synthetic sample
```

- `src/engine.cjs` is the DOM-free engine (CSV parser, columns, filter language, search, export). `src/app.js`, `src/style.css` and `src/template.html` are the page; `scripts/build.mjs` inlines them.
- Tests use only the generated synthetic sample. The engine tests compare every filter result with a brute-force evaluation and the parser with an independent reference parser, including byte-by-byte chunking.
- Bump `version` in `package.json` and add a line to `CHANGELOG.md` for each release, then run `npm run build`.

## License

Apache License 2.0, see [LICENSE](../LICENSE).
