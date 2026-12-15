# Federal compliance features

What MMIT does for current US federal rules, where to find it, and how to keep it current. Rule status checked Nov 29, 2026.

## Vulnerability due dates (CISA BOD 26-04)

BOD 26-04 (June 10, 2026) replaced BOD 22-01 and BOD 19-02, which CISA revoked. The KEV catalog continues.

- **Where:** Security & Compliance → *Vulnerability due dates* (`/vuln-due`), CSV at `/vuln-due.csv`, history at `/vuln-due/history` (`?fmt=json`).
- **Inputs:**
  - *Reachable from the internet* — set on each device (CMDB → device → Internet exposure). Not set = worst case (Yes).
  - *In the KEV* — from the CISA KEV sync (CVEs page → Sync CISA KEV).
  - *Automatable* and *technical impact* — CISA Vulnrichment (SSVC) data in the CVE record, fetched daily from
    `cveawg.mitre.org` (button: *Get CISA automatable / impact data*). An ISSO can set them by hand; the sync never overwrites
    hand-set values. Air-gapped: set `ssvc_auto=off` and set inputs by hand.
- **Clock start:** the earlier of the CISA KEV date-added and the date MMIT first found the CVE on the device.
- **Timelines:** BOD 26-04 Table 1 (3 days + forensic triage, 3, 14, 60 days, or fix at next upgrade). The page shows all 16 rows.
- **Unknown inputs:** worst case by default (global admin can switch to best case). Items using an assumed input are counted and labelled.
- **History:** every change to an item's rule or due date is stored in `vuln_due_hist` with the inputs used. Nothing is overwritten.
  CISA's own catalog due date is still shown as "catalog" for reference.
- **Keeping current:** CISA reviews Table 1 each fiscal year. Check the directive page after each review and update
  `TABLE` / `TABLE_VERSION` in `app/p4/bod2604.py` (the unit test `tests/test_bod2604.py` lists every row).

## Remediation rule per system (POA&M, ConMon, eMASS / OSCAL exports)

Each RMF system (`/grc/{system}` → *Remediation deadlines*) picks the rule used for every finding's due date:

| Rule | Who it is for | How the date is set |
| --- | --- | --- |
| CISA BOD 26-04 | Federal civilian agencies | Table 1 for CVE findings (see above). Findings with no CVE use 30/90/180 as a fallback. |
| FedRAMP 2026 | FedRAMP cloud service providers | VDR-TFR-PVR: impact rating PAIN-2..5 (from severity, or set per finding), likely exploitable (KEV or automatable) and internet reachable, by class A–D. KEVs never later than their BOD 26-04 date. PAIN-1 = routine operations. |
| Custom | Contract-specific SLAs | Days per severity. |
| Old fixed windows | Not current | Critical/High 30, Moderate 90, Low 180. |

- A milestone date on the finding always wins.
- Systems that existed before this change were set to *Old fixed windows* so no published date moved silently; the system and
  ConMon pages warn until someone picks a current rule. New systems start on BOD 26-04.
- Every change of rule is in the audit log with who and when.
- FedRAMP 2026 VDR: optional from Jul 4, 2026; required for new and ongoing certifications from Dec 7, 2026; grace period ends
  Mar 7, 2027. Source: fedramp.gov/2026/reference/vulnerability-detection-and-response.

## Log retention (OMB M-26-14)

M-26-14 (May 22, 2026) rescinded M-21-31. It asks for logs searchable for 6 months and retrievable for 1 year.

- **Where:** Monitoring → Logs → *Retention* (`/logs/retention`).
- **Defaults:** 183 days searchable (`syslog_retention_days`), 365 days archive (`log_archive_days`, 0 = no archive). Installs that
  had saved a shorter value keep it and see a warning with a one-click *Use M-26-14* button.
- **Archive:** each whole day older than the searchable period is written to `DATA_DIR/log-archive/YYYY/logs-YYYY-MM-DD.jsonl.gz`,
  verified, fingerprinted (SHA-256 in `manifest.jsonl`), then removed from search. Archives past the archive period are deleted and
  the deletion is recorded in the manifest. Include `log-archive` in backups.
- **Retrieve:** global admins download a day; staff search inside a day (`/logs/archive/<file>/search?q=`) and only see their own
  customers' devices.
- **Storage:** the page estimates space from the last 7 days' log rate and warns when it passes half (or 90%) of free disk.
- **If logs go to a SIEM** that keeps them for the M-26-14 periods, record that in the SSP (AU-11); MMIT's local copy can be shorter.

## Tamper-evident audit log (AU-9, AU-10)

- Every row in `audit` gets `prev_hash` and `hash = sha256(prev_hash|id|ts|who|action)` within seconds (background sealer).
- Triggers refuse UPDATE of audit content, DELETE, and re-sealing; `audit_anchors` (signed heads) are append-only too.
- Every hour (and on `/audit/head`) the chain head is signed with the server e-sign key (Ed25519, or ECDSA P-384 / SHA-384 in FIPS mode; `/approvals/pubkey.pem`), message
  `MMIT-AUDIT-HEAD|<last_id>|<head_hash>|<ts>`.
- `/audit/verify` recomputes the chain and every signed head; it reports the first changed entry, a missing entry id, or a bad
  checkpoint. Keep a copy of `/audit/head` outside MMIT (for example in the audit file) so a later check proves nothing before it changed.
- Rows that existed before this version are sealed at upgrade; the chain proves integrity from that point on.

## Auditor accounts (AC-2(2), AC-6)

- `/auditors` (global admin, or a customer's tenant admin for that customer): username, name, email, password, end date (max 180
  days), customers. The account gets the Auditor role and read-only membership of those customers.
- Read-only is enforced server-side for every route: any POST/PUT/DELETE other than sign-out, theme and MFA setup is refused.
- On the end date the account is signed out on its next click, deactivated, and the expiry is written to the audit log. Extend or
  end access from the same page.
- For an all-customers audit, a global admin picks every customer (new customers added later are not included automatically).

## BOD 26-02: end-of-support edge devices

Page: **Assets > Edge devices past end of support** (`/assets/lifecycle/edge`), CSV `/assets/lifecycle/edge.csv?kind=inventory|removed`.

- Edge device: set by hand on the device page (Yes/No), otherwise a network type (firewall, router, switch, load balancer, VPN,
  wireless, gateway, proxy) whose **Reachable from the internet** is Yes or not set (counted to be safe).
- End-of-support date: earliest of vendor end of support / end of life, hardware EOL (not for virtual devices) and OS EOL; a matching
  row in the imported CISA EOS Edge Device List can make it earlier.
- Deadline: on the CISA list and EOS on or before Feb 5, 2027 -> Feb 5, 2027; any other EOS on or before Aug 5, 2027 -> Aug 5, 2027;
  later -> the device's EOS date. Supported hardware running EOS software is flagged "update software now" (action 1).
- Plan per device: replacement planned, software update planned, replaced, removed from network, or reviewed as not edge. Replaced and
  removed devices go into the removed-device CSV with their date (actions 4, 7, 9).
- CISA's list is shared with agencies; import it as CSV (vendor, product or model, version, end-of-support date). It is public data and
  applies to every customer.

## Rules MMIT follows (checked Nov 2026)

| Rule | Status | What MMIT does |
|---|---|---|
| CISA BOD 26-04 (Jun 10, 2026) | In force | Vulnerability due dates (`/vuln-due`), default rule for new RMF systems |
| CISA BOD 22-01 and BOD 19-02 | Revoked Jun 10, 2026 | Not used. The KEV catalog itself continues and is still pulled |
| CISA BOD 26-02 (Feb 5, 2026) | In force | End-of-support edge device report (`/assets/lifecycle/edge`) |
| OMB M-26-14 (May 22, 2026) | In force | Log retention defaults: 6 months searchable, 1 year retrievable (`/logs/retention`) |
| OMB M-21-31 | Rescinded May 22, 2026 | Not used (its EL1-EL3 logging tiers are gone) |
| OMB M-22-18 and M-23-16 | Rescinded Jan 23, 2026 by M-26-05 | No secure-software self-attestation form is required; keep a software inventory (MMIT SBOM pages) |
| FedRAMP Consolidated Rules 2026 (VDR) | Optional Jul 4, 2026, required Dec 7, 2026 | Remediation rule option per system |
| NIST SP 800-53 Rev 5, Release 5.2.0 (Aug 27, 2025) | Current | Catalog fetched from NIST OSCAL content; the library page warns if an older release is loaded |
| NIST OSCAL 1.2.3 | Current | SSP, POA&M and assessment results exports are stamped 1.2.3 and checked against NIST's JSON schemas on every export (`X-OSCAL-Valid` header, `/grc/{id}/oscal-check`) |
