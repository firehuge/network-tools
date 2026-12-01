# PAN Tech-Support Triage Viewer (tsf-reader)

> **Read [../LEGAL.md](../LEGAL.md) first.** Provided AS IS, without warranty; use at your own risk. Review any generated
> configuration or report and test in a lab before production. Not affiliated with, endorsed, sponsored or supported by any
> vendor. All trademarks belong to their owners ([LEGAL.md section 7](../LEGAL.md#7-not-affiliated-trademarks)).
> "Lab-tested" means tested on specific versions in a personal lab, not vendor-certified; simulated and doc-inferred items
> are flagged. This is a personal project and does not represent any employer.

A single HTML page that reads a Palo Alto Networks **tech support file** (TSF) from a firewall or Panorama and highlights problems in plain English.

## Quick start
1. Open `pan-tsf-triage.html` in Chrome, Edge, Firefox or Safari (double-click it; no server needed).
2. Drop a `techsupport_*.tgz` onto the page.
3. Read the dashboard and the **Findings** tab.

To try it, load `samples/techsupport_fw-issues.tgz` (synthetic data).

Nothing is uploaded; the page works offline. See [INSTALL.md](INSTALL.md) and [USAGE.md](USAGE.md).


## Get the latest version

This tool is often passed around as a file. The in-page footer shows the tool name, version and
build date, and a **Get the latest version** link to this folder (no account needed):

https://github.com/firehuge/network-tools/tree/main/tsf-reader

The link is a plain address. The page does not check for updates by itself.


## Development
```
python3 scripts/generate_samples.py   # rebuild synthetic samples
npm install                            # test dependency (playwright-core)
npm test                               # headless tests (Chrome; set CHROME_PATH if not on PATH) plus a drag-and-drop regression test that also needs Firefox: npx playwright-core install firefox
python3 build/assemble.py              # rebuild pan-tsf-triage.html from build/*
```
