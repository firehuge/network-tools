# SSL certificate monitoring and tiered expiry alerts (MMIT 0.27.0)

**What it proves:** MMIT watches SSL/TLS certificates from the right source for each device type and alerts before they expire:

- **TLS Probe** for firewalls and appliances: one read-only TLS handshake per watched port. It runs on a click or on an opt-in schedule, which is off by default.
- **Device API**: the device's own certificate store, read through its saved Config-backup connection (vendored ACR adapter inventory, read-only).
- **Linux agent 2.1.0**: reports public certificate files from watched paths on its normal check-in. It never opens key files.
- **Windows agent 2.2.0**: reports leaf certificates in `LocalMachine\My` on its normal check-in. It sends public certificate bytes only and tags IIS and WinRM bindings.

Each certificate gets one alert at a time:

- **CERT_EXPIRING**: warning at 30 days, high at 14 days, critical at 7 days
- **CERT_EXPIRED**: critical at 0 days

Repeated probes and check-ins never add a second alert. When a certificate crosses into a worse tier, MMIT resolves the old alert and raises a new one. A renewed, replaced or removed certificate resolves the alert automatically, with **CERT_RENEWED** or **CERT_REMOVED**.

Live run: 2026-12-11, about 6:59–7:06 PM CT, on the MMIT test server (0.27.0, running as the non-root `mmit` user).

## Setup

- Lab devices were already in the CMDB:
  - PAN-OS 12.1.9 PA-VM in FIPS-CC mode
  - PA-440 on PAN-OS 11.1.6
  - the MMIT server itself
- The Linux test host (Ubuntu) runs the agent as an unprivileged service user. The agent was upgraded from 2.0.1 to 2.1.0 by replacing the script and restarting the service.
- The Windows Server 2025 lab host (AD DS, AD CS, IIS) had its agent upgraded from 2.1.0 to 2.2.0. It was downloaded from MMIT over WinRM-HTTPS by a lab break-glass account. The password was read from a user-only file and never printed. The certificate store was only read; no AD, IIS or CA certificate was changed.
- All 3 built-in scan/discovery schedules and the new certificate schedule were **off**. No probe ran at startup.

## Steps and results

| # | Step | Expected | Result |
|---|---|---|---|
| 1 | "Check certificates now" on the 12.1.9 FIPS-CC PA-VM (port 443) | Row with exact expiry, Healthy, TLS Probe | ECDSA P-384, **194 days**, Healthy, SHA-256 fingerprint recorded |
| 2 | Same on the PA-440 | Healthy | RSA-3072, **353 days**, Healthy |
| 3 | Same on the MMIT server | Healthy | RSA-3072 self-signed, **786 days**, Healthy |
| 4 | Linux asset: watch `/tmp/mmit-cert-drill/expiring.crt` (asset page). Place a self-signed **5-day** EC P-256 cert there (key generated in a separate temp folder and deleted at once) | Agent receives the path, reports the cert on the next check-in, and MMIT raises a Critical alert | The path reached the agent on check-in. Row: Linux Agent, **4 days left** (expires in 4 d 23 h), **Critical**. **CERT_EXPIRING critical** raised at 7:02:54 PM CT, with the device, file, expiry date and a Cert Automation renew link |
| 5 | Keep checking in for 1 minute with the same cert | No duplicate alert | One open alert only |
| 6 | Replace the file with a **365-day** cert (same name) | Auto-resolve on the next check-in | **CERT_RENEWED** at 7:03:55 PM CT ("was renewed: it now expires 2027-12-12"). The CERT_EXPIRING alert was resolved the same second. Row: Healthy, 364 days |
| 7 | Windows agent 2.2.0 check-in | `LocalMachine\My` leaf certs reported, bindings tagged, CA cert skipped | 8 leaf certs reported (the lab root CA was skipped). IIS sites were tagged `HTTPS <site>:443` and the WinRM listener cert `WinRM 0.0.0.0:5986`. Older duplicates with an earlier expiry are shown as "Replaced" |
| 8 | Windows host has two lab test certs that **expired 5 days earlier** | CERT_EXPIRED critical, one per cert | 2 × **CERT_EXPIRED critical** (one of them bound to an IIS site), with no repeats on later check-ins. These are real findings on the lab host and were left for the owner |
| 9 | Cleanup: delete the drill folder and the watch entry | Row disappears, nothing open | Done. The agent's watched-path list is now empty |

## Unit and E2E coverage

`tests/test_certmon.py` covers the following:

- tiers and thresholds
- Linux payloads: watched path, CA filtering, bad paths, refusal of private-key content
- Windows payloads: thumbprint key, CA skipped, binding tag, renewal shown as superseded
- de-duplication
- 30 → 14 → 7 → expired escalation
- auto-resolve on renewal and on removal
- tenant ownership of rows and alerts
- a real TLS probe against a local TLS server
- the schedule: off by default, and never a run on the first tick after it is turned on
- removal of the old hourly CERT_EXPIRY alert

## Bugs found and fixed during the live run

- **Duplicate TLS rows.** The port scanner's older `tls-scan` rows did not match the new probe's rows, so each port showed twice. Now there is one row per host:port: older rows are merged into `tls-probe` on upgrade, and the scanner writes `tls-probe`.
- **Wrong "Replaced" label.** Two Windows certs with the **same** expiry were labelled "Replaced (newer cert installed)". Now only a cert with an **earlier** expiry than a healthy cert with the same subject counts as replaced.


## Device API inventory in "Check all certificates now" (MMIT 0.28.0)

Live run: 2026-12-11, about 7:15–7:22 PM CT, on the MMIT test server (0.28.0, non-root `mmit` user). Read-only: no device was changed.

"Check all certificates now" (and the per-asset button) now also reads the certificate store of every asset with a saved
read-only device connection. Each certificate is stored with `source=device-api`, the object name and location, what uses
it (SSL/TLS service profile and the service behind it: management, GlobalProtect portal/gateway, client-ssl profile, SSL VPN,
admin GUI, httpd), subject, issuer, SHA-256, expiry and days left, and runs through the same tiered alerts.

Noise rules (so vendor defaults do not spam operators):

- **CA certificates** are kept only when something uses them, and never when expired. Unused vendor root CAs are skipped. Kept CAs show a "· CA" badge.
- **Vendor system trust-store entries** (for example FTD system certificates) are skipped unless used.
- **Vendor default leaf certificates** (for example factory `Fortinet_*` certificates) that nothing uses are shown as "· not alerting".
- **Unused leaf certificates that expired over 30 days ago** are shown as "· not alerting". A certificate whose only binding is an SSL/TLS profile that the device reports as unreferenced counts as unused.
- **Same certificate under several names** (same SHA-256) is one row, with all bindings plus "also stored as …".
- **Same certificate as the TLS Probe row** on the same asset (typically the management certificate) is shown but alerts only once, on the TLS Probe row.
- Recently expired or expiring certificates still alert even when unused, because they are real findings.

| # | Device (lab label) | Result |
|---|---|---|
| 1 | Check all: 24 assets, 24 TLS handshakes, **307 device-API certificates** from 10 devices in 30 s | 0 tracebacks; the one TLS failure was a Windows host with no listener on 443 (expected) |
| 2 | PAN-OS 12.1.9 FIPS-CC PA-VM | 26 certs, 6 with bindings. Lab test certs for every key level (RSA 2048–4096, EC P-256/384/521, IKE and TLS) at 194 days. 2 recently expired ACR soak certs → 2 × CERT_EXPIRED |
| 3 | PA-440 on PAN-OS 11.1.6 | 35 certs, 11 bound: management (`acr-mgmt` profile), GlobalProtect portal and gateway profiles, unreferenced test profiles. An expired wildcard bound only to unreferenced profiles is shown, not alerted. A duplicated SSO certificate stored under 2 names collapsed into 1 row |
| 4 | Panorama-managed PA-VM 11.2 | 7 certs including the GlobalProtect portal / gateway certs pushed from the Panorama template; management cert matched the TLS Probe row (one alert source) |
| 5 | Panorama 11.2 (its own store, `panorama-local` mode) | 1 cert (management, same as TLS Probe) |
| 6 | FortiGate 7.4.9 | 28 certs, 5 bound (admin GUI, SSL VPN, SSL/SSH inspection profiles). 16 factory/unused long-expired certs shown as not alerting; Fortinet CA certs skipped |
| 7 | F5 BIG-IP (REST metadata, no PEM) | 27 certs, 9 bound (client-ssl profiles, httpd). Expiring lab certs → CERT_EXPIRING warning |
| 8 | Cisco FTDv | Before the fix: 134 rows, mostly vendor trust store. After: system certs skipped |
| 9 | VyOS, MikroTik CHR, pfSense | 12 / 24 / 13 certs; recently expired soak certs alert |
| 10 | Repeat Check all | No duplicate alerts |

### Bugs found and fixed during this run

- **F5 and FTD returned 0 certificates.** Their adapters return REST metadata without PEM, and the 0.27.0 code skipped rows without PEM. Metadata rows are now recorded (subject, issuer, key, SHA-256, expiry).
- **Panorama returned 0 certificates.** It was read as a firewall. Panorama assets now read Panorama's own store.
- **Fortinet CA certificates were treated as leaf certificates** (the adapter does not flag them). The role now also comes from the certificate's BasicConstraints.
- **Alert flood from vendor defaults / old leftovers.** The first live read raised 16 CERT_EXPIRED alerts on the FortiGate alone (factory certs expired ~640 days ago). The noise rules above now apply.
- **CERT_WEAK re-fired every hour per certificate** (about 2 alerts a minute on the test server). It is now one open alert per certificate.
- **743 open CERT_WEAK and 3,482 open legacy CERT_EXPIRY alerts.** The legacy CERT_EXPIRY alerts are closed once on upgrade (replaced by tiered alerts in 0.27.0). Existing CERT_WEAK alerts no longer multiply.
- **"used by not in use"** wording on unused rows → "not in use".

Coverage: `tests/test_certmon_device.py` (bindings, CA vs leaf, vendor defaults, fingerprint de-dup, TLS cross-dedup, F5 metadata rows, tiers, no repeats, renewal → CERT_RENEWED, removal → CERT_REMOVED, adapter error keeps rows, Check-all includes device-API assets, Panorama local store, state-based CERT_WEAK, legacy CERT_EXPIRY closed).

