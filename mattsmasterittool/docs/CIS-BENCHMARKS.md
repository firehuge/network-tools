# CIS Benchmarks in MMIT: bring your own files

CIS Benchmarks are licensed content (CIS terms of use; some formats need CIS SecureSuite membership). **MMIT does not ship, bundle or download them.**
You get the files under your own CIS account and upload them to your own MMIT. They stay on your server and are never sent anywhere.

MMIT's own checks, mappings and logic are original; they match imported CIS recommendations by number and by short title patterns, and they
never read or store benchmark text that you have not uploaded yourself.

## How to get your CIS Benchmark files

1. **Create a free CIS WorkBench account** (workbench.cisecurity.org) and accept CIS's terms of use.
2. **Download the benchmark yourself.** In WorkBench open the benchmark and download the PDF, or the Excel / XCCDF files your account offers.
3. **Optional: export structured files with the open-source [mitre/cis-bench](https://github.com/mitre/cis-bench) tool.** Run it yourself, on your own computer, with your own WorkBench login:

   `~bash
   pipx install cis-bench
   cis-bench auth login --browser chrome
   cis-bench get "ubuntu 22.04" --format xccdf --style cis     # or --format json | yaml | csv
   `~

   MMIT does not run cis-bench and never sees your WorkBench credentials.

## Upload

**Library > Upload (offline / air-gapped) > Upload CIS Benchmark** (roles ISSO and Admin; the upload is CSRF-protected). Accepted:

| File | What MMIT maps |
|------|----------------|
| PDF | recommendation number, title, level, automated / manual, rationale, audit, remediation, default value, CIS Controls, MITRE ATT&CK section |
| CSV / XLSX (WorkBench Excel, cis-bench CSV) | you confirm the column mapping; ref, title, profile, assessment, default value, MITRE, NIST and CIS Controls columns are guessed from the header |
| XCCDF XML (WorkBench, CIS-CAT Pro, cis-bench XCCDF, either style) | rule id to recommendation number, title, severity, automated / manual, check and fix text, NIST 800-53 and ATT&CK identifiers |
| JSON / YAML (cis-bench) | ref, title, profiles (Level 1 / Level 2), assessment, description, rationale, impact, audit, remediation, default value, references, mitre_mapping, NIST 800-53, CIS Controls |
| ZIP | any of the above inside |

You review counts and pick the product, version and device type before anything is imported. Re-importing the same product and version updates it in place.
NIST SP 800-53 references go to the control's NIST column (used by checklists, POA&M and attestations); ATT&CK references are added to the control's discussion text.
YAML import needs the PyYAML package (installed with MMIT); if it is missing, export JSON or XCCDF instead.

## Supplier-terms rule for MMIT content

- Free or openly licensed content (DISA STIGs, NIST OSCAL, SCAP Security Guide) may be fetched from the official source on demand.
- Licensed or login-gated content (CIS Benchmarks) is never bundled, fetched or proxied by MMIT; the tool guides users to get it themselves.
- Test fixtures in this repository are hand-written synthetic files with no CIS text.
