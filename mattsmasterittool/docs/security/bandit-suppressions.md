# Bandit and Semgrep triage (B-84)

Bandit runs as `bandit -r app scripts -ll -ii` (medium severity and medium confidence or higher).
The current results are recorded in `docs/security/bandit-baseline.json`. CI runs the same command with
`-b docs/security/bandit-baseline.json`, so any **new** medium-or-higher finding fails the build and must be fixed or
reviewed and added here. No `# nosec` comments are used.

Semgrep runs `p/python` and `p/owasp-top-ten`; ERROR-severity findings fail CI. Reviewed ERROR findings carry a
`# nosemgrep` comment with the reason on the line above.

## Bandit summary

| Test | Severity | Description | Count | Assessment |
|---|---|---|---|---|
| B104 | Medium | Hardcoded bind to all interfaces | 16 | False positive / by design. Most hits compare device data with the address `0.0.0.0` (routes, DNS, SNMP notify hosts, firewall rules) and never bind a socket. The syslog, trap and flow receivers bind `0.0.0.0` so managed devices can send to MMIT; each bind is overridable (`ITOPS_SYSLOG_BIND`, `ITOPS_TRAP_BIND`, `ITOPS_FLOW_BIND`) and the listeners are documented in the PPSM. |
| B108 | Medium | Hardcoded temp directory | 9 | False positive. `/tmp` appears as a mount-point name in Linux compliance checks, as a placeholder directory on in-memory job objects, and as a legacy log path that is only read if present. The ACR SSH file adapter stages uploads in the remote device `/tmp` with mode 0600 and removes them. |
| B303 | Medium | Use of SHA-1 | 3 | Not used for security decisions. SHA-1 is used to match Cisco certificate fingerprints as the device reports them, in a legacy PKCS#12 format that FIPS mode refuses, and for a demo certificate in seeded sample data. |
| B310 | Medium | Audit URL open | 4 | Reviewed. The eCFR and SAM.gov fetchers build fixed https URLs. The AI endpoint is checked to start with `http://` or `https://`. Follow-up: the global-admin-only vendor `api_hook` is not scheme-checked before `urlopen`; tracked for a later hardening change. |
| B314 | Medium | XML parsing with stdlib ElementTree | 35 | False positive on supported Python. Python 3.13 expat does not resolve external entities (undefined entity error) and enforces an input amplification limit, which was verified locally. Uploaded XML goes through the bounded upload reader. |
| B321 | High | FTP usage | 1 | By design and opt-in. Plain FTP is an explicit config-export destination choice that the UI labels "Plain FTP (unencrypted)" and warns about; the default is FTPS with certificate verification. |
| B402 | High | Import of ftplib | 4 | Same as B321: the FTP/FTPS export destination. |
| B501 | High | Request with verify=False | 1 | Known device behaviour. PAN-OS keygen talks to firewalls that ship self-signed certificates; later polling honours the per-device `verify_tls` setting. Residual risk accepted for the one-time key exchange and documented. |
| B505 | Medium | Weak cryptographic key | 1 | Demo data only: a deliberately weak 1024-bit RSA / SHA-1 certificate is generated for seeded sample data so certificate findings can be demonstrated. |
| B507 | High | SSH with no host key verification | 2 | Reviewed. Inside MMIT the F5 emergency SSH path uses `sshpin` (trust on first use, changed keys refused). The remaining AutoAddPolicy lines are the standalone-ACR fallback and the vendored ACR SSH wrapper, which compares the key with an optional configured `host_key_sha256` pin. Follow-up: require pinning when the wrapper runs inside MMIT. |
| B601 | Medium | Paramiko exec_command | 11 | By design: MMIT runs fixed, read-only show commands on managed devices over SSH. Commands come from code constants or admin-defined collection profiles, not from unauthenticated input. |
| B608 | Medium | SQL built with string formatting | 36 | False positive. Values are always bound parameters. The interpolated parts are table or column names taken from fixed tuples, schema migrations, `sqlite_master` / `PRAGMA table_info` results, or existing table names checked against `sqlite_master`; placeholder lists are generated as `?` repeats. |
| B610 | Medium | Django extra() | 1 | False positive: a local audit-rule field named `extra`, not Django. |
| B704 | Medium | markupsafe Markup | 2 | Reviewed. Both renderers HTML-escape the input first and then re-introduce only a fixed set of tags (redaction markers, escaped Markdown output, links limited to http(s) and relative URLs). |

Total reviewed Bandit findings at `-ll -ii`: 126.

## Bandit locations

- **B104**: `app/compliance/b64_asa.py:98`, `app/compliance/cischecks.py:170`, `app/compliance/cischecks.py:322`, `app/compliance/cischecks.py:323`, `app/main_p2.py:146`, `app/p4/flows.py:190`, `app/p4/fwrules.py:253`, `app/p4/fwrules.py:256`, `app/p4/syslogd.py:142`, `app/p4/topoparse.py:123`, `app/p4/topoparse.py:127`, `app/p4/topoparse.py:389`, `app/p4/topoparse.py:397`, `app/p4/topoparse.py:92`, `app/traprx.py:412`, `app/traprx.py:604`
- **B108**: `app/certauto/acr/adapters/sshfiles.py:63`, `app/compliance/linuxcfg/ctl_sys2.py:250`, `app/compliance/linuxcfg/ctl_sys2.py:257`, `app/compliance/linuxcfg/ctl_sys2.py:258`, `app/p4/harden.py:392`, `app/p4/siteinfo.py:302`, `app/p4/stigview.py:363`
- **B303**: `app/certauto/acr/adapters/cisco_iosxe.py:100`, `app/certauto/acr/certs.py:198`, `app/seed2.py:51`
- **B310**: `app/compliance/linux_evidence.py:361`, `app/main_p2.py:1184`, `app/p4/bdcapture.py:298`, `app/p4/kcontracts.py:267`
- **B314**: `app/agentless.py:108`, `app/agentless.py:123`, `app/agentless.py:128`, `app/certauto/acr/adapters/panos.py:66`, `app/certauto/acr/adapters/panos.py:81`, `app/compliance/cischecks.py:387`, `app/compliance/cischecks.py:395`, `app/compliance/net_proofs.py:130`, `app/content.py:143`, `app/content.py:352`, `app/content.py:430`, `app/main_p2.py:790`, `app/main_p2.py:823`, `app/p4/fwretrieve.py:102`, `app/p4/fwrules.py:28`, `app/p4/fwrules.py:334`, `app/p4/fwrules.py:468`, `app/p4/harden.py:316`, `app/p4/harden.py:319`, `app/p4/harden.py:79`, `app/p4/ipsecgen.py:442`, `app/p4/ipsecgen.py:561`, `app/p4/panos.py:30`, `app/p4/panos.py:83`, `app/p4/panos_upgrade.py:216`, `app/p4/topoparse.py:59`, `app/scanner.py:352`, `app/scanner.py:580`, `app/scanner.py:729`, `app/scanner.py:742`, `app/scanner.py:750`, `app/scanner.py:818`, `scripts/gen_linuxcfg_benchmarks.py:18`, `scripts/gen_wincfg_catalog.py:29`
- **B321**: `app/p4/cfgexport.py:352`
- **B402**: `app/p4/cfgexport.py:345`, `app/p4/cfgexport.py:358`, `app/p4/cfgexport.py:368`, `app/p4/cfgexport.py:380`
- **B501**: `app/agentless.py:101`
- **B505**: `app/seed2.py:49`
- **B507**: `app/certauto/acr/adapters/f5.py:514`, `app/certauto/acr/adapters/sshcli.py:17`
- **B601**: `app/agentless.py:183`, `app/agentless.py:186`, `app/agentless.py:188`, `app/certauto/acr/adapters/f5.py:520`, `app/certauto/acr/adapters/sshcli.py:42`, `app/compliance/collect.py:76`, `app/p4/iosxe.py:47`, `app/p4/netcfg.py:103`, `app/p4/topo.py:224`, `app/p4/vulnscan.py:201`, `app/scanner.py:493`
- **B608**: `app/db.py:235`, `app/keyvault.py:166`, `app/keyvault.py:195`, `app/keyvault.py:200`, `app/p4/alertdedup.py:29`, `app/p4/alertdedup.py:36`, `app/p4/alertdedup.py:39`, `app/p4/apiq.py:111`, `app/p4/apiq.py:114`, `app/p4/apiq.py:75`, `app/p4/apiq.py:938`, `app/p4/auditlog.py:107`, `app/p4/auditlog.py:69`, `app/p4/cfgchanges.py:44`, `app/p4/ctrlclass.py:221`, `app/p4/ctrlclass.py:235`, `app/p4/custdir.py:72`, `app/p4/itsm.py:147`, `app/p4/licenses.py:141`, `app/p4/licenses.py:452`, `app/p4/logretention.py:60`, `app/p4/milestones.py:286`, `app/p4/milestones.py:288`, `app/p4/onboard.py:212`, `app/p4/onboard.py:239`, `app/p4/selfbackup.py:205`, `app/p4/selfbackup.py:410`, `app/p4/siteinfo.py:286`, `app/p4/tenancy.py:1141`, `app/p4/tenancy.py:165`, `app/p4/useradmin.py:212`, `app/snmpv3.py:110`, `app/snmpv3.py:175`, `app/sshpin.py:135`, `scripts/tenancy_inventory_dry_run.py:30`, `scripts/tenancy_inventory_dry_run.py:31`
- **B610**: `app/compliance/linuxcfg/ctl_audit.py:48`
- **B704**: `app/main.py:42`, `app/p4/kb.py:115`

## Semgrep ERROR findings (reviewed)

| Rule | Location | Assessment |
|---|---|---|
| csv-writer-injection | `app/p4/patching.py` (software inventory CSV) | False positive: `app/main.py` installs `app.csvsafe`, which wraps `csv.writer` so every CSV export neutralises spreadsheet formulas. |
| dangerous-subprocess-use-tainted-env-args | `app/p4/ntp.py` (`chronyc tracking` / `sources`) | Argument list, no shell. The executable is the operator-set `ITOPS_CHRONYC` or a PATH lookup of `chronyc`; request users cannot set it. |
| unverified-ssl-context | `agent/mmit_agent.py` | Only with the explicit operator flag `--insecure`; the default verifies TLS and `--ca-file` pins the server certificate. |
| use-defused-xml-parse | `app/scanner.py`, `scripts/gen_wincfg_catalog.py` | Same assessment as Bandit B314: stdlib expat rejects external entities and limits entity amplification. |

Semgrep WARNING findings (SHA-1 fingerprints, demo key sizes, nginx `$host` headers, file modes, informational) are reported but do not fail the gate.
