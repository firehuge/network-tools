# SRX Config Studio testing

**v0.2.0-beta.1 · Public Beta · 2026-12-29**

Tested with sample configs, not yet loaded on a real SRX. The Excel export was checked with openpyxl and LibreOffice, not Microsoft Excel.

| Area | How it was tested | Result |
|---|---|---|
| Round trips | Converted the synthetic sample between curly-brace and `display set` formats; compared with a separate Python parser. Also checked five additional sample configurations locally (not included here). | Passed |
| Edits and change commands | Disabled, deleted, reordered, added and renamed rules; changed descriptions and routes. Applied the exported commands in the tool and in a separate simulator. Browser test checked rename blocking, undo and redo. | Passed |
| All pages | Opened all 24 pages in headless Chrome. | Passed, no browser errors |
| Input formats | Loaded a gzip file and pasted text; rejected XML and JSON. | Passed |
| Excel | Read workbooks with openpyxl: rule counts, nested and looping groups, disabled rules, empty configuration, formula-like text, long cells, non-bold data cells and wrapped text. Opened the example workbook in LibreOffice Calc. | Passed |
| Secrets | Synthetic configuration with password hashes, pre-shared keys, SNMP communities, RADIUS/TACACS+ secrets, SSH keys, a private key and other secrets, in both formats. Checked every page, the redacted copy, CSV and Excel. | Passed |
| Hostile strings | Loaded HTML and script text in configuration values. | Displayed as text |
| Offline use | Monitored browser requests; checked the Content Security Policy and clicked the latest-version link with the request intercepted. | No automatic network requests |
| Large configuration | 5,000 security policies and 10,000 address objects: load, view, edit and export to Excel. | Passed |
| VPN and DHCP | Viewed sample settings. These pages are read-only; changes require the raw-text editor. | Viewed only |
| Real SRX | Load and commit an exported configuration. | Not tested |
| Microsoft Excel | Open an exported workbook. | Not tested |
| Firefox, Edge, Safari | Browser use. | Not tested |

See [DEVELOPMENT.md](DEVELOPMENT.md) to run the tests.
