# Firewall rule analyzer — Retrieve config

On-demand, read-only pull of a firewall's running configuration into the existing rule analyzer (`/fwrules`), analysed through the same `fwrules.run` path as an uploaded config.

## Scope
- Vendors: **Palo Alto (PAN-OS)**, **FortiGate**, **Cisco IOS/IOS-XE** (SSH), **F5 BIG-IP** (API/SSH), **Cisco FTD** (FDM REST), **VyOS**, **MikroTik RouterOS** and **pfSense** (SSH). Cisco, F5, FTD, VyOS, RouterOS and pfSense reuse the Config-backup read-only fetch (`netcfg.fetch`).
- Transport: the device's existing saved connections (see *Method selection and fallback*). Retrieve never creates a scheduled backup target; there is no schedule, no discovery and no scanning.
- Allowlisted operations only (`fwretrieve.READ_OPS`):
  - PAN API: `<show><config><running/></config></show>`, `<show><system><info/></system></show>` (type=op)
  - FortiGate API: `GET /api/v2/monitor/system/config/backup?scope=global`, `GET /api/v2/monitor/system/status` (version)
  - SSH: PAN `set cli pager off` / `set cli config-output-format xml` / `show config running`; FortiGate `show full-configuration`
  - SSH exec (VyOS / RouterOS / pfSense): `show configuration commands`, `/export terse` (+ `<menu> export verbose terse`), `cat /conf/config.xml`
  No config mutation, commit, import or write call exists in the module (enforced by a static unit test).

## Method selection and fallback
A device can have several saved, independently authorized read-only connections. Retrieve tries them **in order, once each** (no retry loops, so no lockout-prone repeated logins):
1. the Config-backup connection (`cfg_targets`, its configured method and credential) — the backup schedule toggle does not affect on-demand use;
2. the device's saved **API** device credential (`device_creds`, method `api`);
3. the device's saved **SSH** device credential (`device_creds`, method `ssh`).

A method is only used when a credential for that method is saved **on this device**. Credentials are never guessed and never borrowed from another device, tenant, or method (e.g. a tenant-wide vault SSH password not attached to the device is not tried). No ports or hosts are scanned; every connection goes to the asset's CMDB IP on the saved port (default 443/22).

Each candidate is re-authorized immediately before use inside the background job (asset still in the same org as at request time, credential still the device's own and same-org, host still the asset IP). The first **complete** result wins; a Partial result is kept only if no later method returns a complete config. A device-side denial (e.g. API HTTP 403) moves on to the next saved method — it does not alter device permissions.

The Retrieve form has a method choice: **Auto** (all eligible saved methods in the order above) or **API only** / **SSH only** (the user's explicit choice limits attempts to that method).

Per-attempt outcomes are recorded (`fw_retrievals.attempts`) and shown on the status page: Success, Partial, Invalid/incomplete payload, Denied by device, Unreachable, Timed out, Not configured (no credential saved — not tried), Not authorized (not tried), Unsupported, Skipped. The /fwrules page lists each device's saved methods as *Configured / Not configured / Not authorized* — configuration only; reachability is only known after an attempt.

SSH output must be the complete configuration: paged output (`--More--`), CLI errors, or FortiGate output that does not end with a closing `end` are refused. MMIT does not change console paging on the device; if a FortiGate admin profile pages output, use the API or set console output to standard on the device yourself. SSH host keys use the platform's existing SSH behaviour (shared `known_hosts`, first-use acceptance) — unchanged by this feature.

Bounds: each HTTP call 60 s; SSH connect 15 s / session ≤ 90 s (FortiGate interactive session ≤ 280 s); whole job ≤ 420 s across methods (remaining methods are marked Skipped). One running retrieval per device (409).

## Authorization
- Asset must be visible and **writable** to the caller (`owned_write`); readonly users can view retrieval status but never the config body or credentials (403).
- The connection host must equal the asset IP (host overrides refused → no SSRF via saved connections); a vault credential must belong to the asset's org.
- Global admin sees all tenants (org filter on `/fwrules`); multi-tenant ISSO sees only assigned orgs. Guessed retrieval/asset ids return 404.
- POST `/fwrules/retrieve` requires a same-origin `Origin`/`Referer` (session cookie is SameSite=lax; there is no separate CSRF token system).

## Validation and storage
- Refused: HTML pages, JSON/API error bodies, PAN `status="error"`, empty or truncated payloads, CLI errors, configs with no policy / zero rules, unsupported vendors.
- Partial (missing object sections or unresolved references) is analysed and labelled `[PARTIAL]`.
- Secrets (passwords, keys, PSKs, SNMP communities, private keys, `ENC` blobs) are replaced with `**REDACTED**` **before** the body is stored or shown. Bodies are tenant-scoped via the asset's org.
- Each attempt records timestamp, device, user, method, status, error, device version/model, rule/NAT/object counts, SHA-256 and size. A failed retrieval never replaces the previous successful analysis.
- Jobs run asynchronously (one at a time per device, 409 if one is running), with HTTP/SSH timeouts.

## Tests
`tests/test_fwretrieve.py` (units: fallback API 403→SSH, SSH timeout→API, partial→complete, paged/truncated SSH, all-failed keeps prior analysis, no SSH saved → not configured/not tried, cross-tenant/host-override never contacted, ownership change mid-job, timeouts; API/SSH mocks, malformed/denied/empty/partial, PAN+Forti parsing, version) and `tests/e2e_fwretrieve.py` (tenants A/B/C, ISSO, global admin, readonly, guessed ids, SSRF host override, cross-org credential, failure keeps prior analysis).

## Known limitations (live lab, updated 2026-11-15)
- PAN-OS: an early lab retrieve was labelled Partial because a rule referenced the predefined region `US`. That is now classified as a predefined region (not unresolved). A later live API retrieve of the lab PA-440 is **Success** (device info `PAN-OS 11.1.6-h40 PA-440`). SSH is still not configured for that device and is not tried.
- FortiGate API config-backup still returns HTTP 403 (access profile / Trusted Hosts — MMIT does not change device permissions). SSH retrieve with the saved banner opt-in succeeds and is analysed.
- FortiGate SSH dumps from the lab start at `#global_vdom=1` with no `#config-version=` header, so device info may fall back to the hostname (the lab unit reports `Primary`) instead of a model/version string. The config analysis is unaffected.

## FortiGate SSH login banner (opt-in)
FortiGate SSH pulls (Config backups and Retrieve config) use a bounded interactive session: wait for the CLI prompt → send the one allow-listed read-only command (`show full-configuration`) → advance the `--More--` pager with a space (session only; no console/paging setting is changed) → finish when the CLI prompt returns and no more data arrives. Nothing is sent before the CLI prompt is recognised.

If the firewall shows a login banner that must be accepted — FortiOS prompt `(Press 'a' to accept):` — enable **Accept FortiGate login banner (SSH)** under *Edit connection* (per connection, off by default, writers only, tenant-scoped). MMIT then answers `a` to that exact prompt **once**. Any other prompt (e.g. `(y/n)`), a repeated banner, a second password prompt, a stall mid-output or exceeding 280 s stops the pull with a clear message; the previous backup/analysis is kept. With the option off, a banner produces "NOT CONFIGURED/Not configured: … enable 'Accept FortiGate login banner'". This is not host-key verification (host-key handling is unchanged) and changes nothing on the firewall. The option lives on the Config-backup connection; Monitoring SSH device credentials do not carry it.

## PAN-OS regions and device version
Rules may reference PAN-OS **predefined regions** directly — ISO 3166-1 alpha-2 country codes (e.g. `US`) plus PAN's extra codes (A1, A2, AP, EU, AN, CE, DN, LN), per Palo Alto Networks KB "Firewall Region Code Legend" and *Objects > Regions*. These are resolved by the firewall's GeoIP database, so the analyzer lists them as "predefined regions" instead of unresolved references. Custom regions and same-named custom address objects resolve to the config's own objects; any other unknown name (including non-code two-letter names) still marks the retrieval **Partial**. Device version/model come from `show system info` regardless of tag order (PAN-OS 11.x returns `<model>` before `<sw-version>`); if that call is refused the config analysis is unaffected and the version shows "unavailable".

## FortiGate API 403 diagnosis (read-only)
When FortiGate returns HTTP 401/403 on config backup, MMIT reports **denied** with operator guidance only — it never changes the firewall, tokens, trusted hosts, or access profiles. Typical causes called out in the error text:
- API user **access profile** lacks read for System (config backup) / required VDOMs
- API user **Trusted Hosts** omit the MMIT server's source IP
- Token invalid or wrong admin

Fix those on the FortiGate admin UI, then retry Retrieve.

## FortiGate object coverage & version
The analyzer resolves policy `srcaddr`/`dstaddr` against `firewall address` (subnet, iprange, fqdn, geography, wildcard, mac, dynamic), **VIP / VIP group / IP pool** names, built-ins (`all`, `none`, `FABRIC_DEVICE`, …), and common **SSL-VPN tunnel address** objects when SSL-VPN is present. Nested `config` blocks under those sections (for example `config quic` or `config realservers` inside a VIP in FortiOS 7.4+ `show full-configuration`) are tracked with a section stack so later objects in the same parent are still registered. Remaining unresolved names still mark the result Partial.

Device version prefers `#config-version=`; if absent (common on some SSH full-configuration dumps), falls back to `/api/v2/monitor/system/status` JSON, a CLI `Version:` line, or hostname+`#buildno=`.
