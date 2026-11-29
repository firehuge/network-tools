# GlobalProtect Log Viewer

> **Read [../LEGAL.md](../LEGAL.md) first.** Provided AS IS, no warranty; use only legally licensed Palo Alto Networks products and do not use it to violate any vendor terms; organizations must have their security team approve it before use. Not affiliated with Palo Alto Networks.

A single web page that reads the log bundle from the Palo Alto Networks **GlobalProtect** VPN app and tells you, in plain English, what went wrong.

## What it does
- **Summary card:** username, local IP, VPN tunnel IP, portal, gateway, last successful login, last failure and its reason, app version, OS and computer name.
- **Problems found:** a red or yellow card per issue (wrong password, SSO/SAML failure, portal unreachable, certificate errors, gateway failures, HIP check failures, IPSec fallback to SSL, MFA failures, expired sessions, DNS or no internet, tunnel drops, network changes), each with what it means and what to try.
- **All log lines:** every log file merged into one timeline, filterable and searchable.
- **Report:** print or save the summary as PDF.

## Privacy
It runs entirely in your browser. It works offline, has no server and uploads nothing. A strict Content-Security-Policy in the page blocks all network access. The **Help** button (top right, next to **Dark**) opens a built-in usage guide.

## Quick start
1. Open `gp-log-viewer.html` in Chrome, Edge, Firefox or Safari (double-click it).
2. Drag a GlobalProtect log bundle onto the page (`.zip`, `.tgz`, `.tar.gz`, `.log`, `.txt`).
3. Read the summary and problem cards.

To try it, load `samples/GlobalProtectLogs.tgz` (synthetic data).


## Get the latest version

This tool is often passed around as a file. The in-page footer shows the tool name, version and
build date, and a **Get the latest version** link to this folder (no account needed):

https://github.com/firehuge/network-tools/tree/main/gp-log-viewer

The link is a plain address. The page does not check for updates by itself.


## Documentation
- [Install](INSTALL.md)
- [Usage and problem-card reference](USAGE.md)
- [How end users collect logs](docs/collect-logs.md)

## Development
```
node tests/test_viewer.mjs          # parser tests, Node 18+, no dependencies
npm ci && npm test                  # parser tests plus a headless-Chrome check (CSP, Help, sample files)
python3 scripts/make_samples.py     # regenerate the synthetic samples
```
