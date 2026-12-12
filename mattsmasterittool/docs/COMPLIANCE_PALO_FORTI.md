# Palo Alto & FortiGate compliance (MMIT)

**Scope:** PAN-OS and FortiGate first. Windows/Linux later. No POA&M / IPsec in this work.

## Product rules

- Every automated check is grounded in `app/scanner.py` `NET_RULES` / `CIS_ONLY` / `CIS_RX` (title regex against **imported** STIG/CIS controls).
- **No invented DISA STIG V-IDs.** Native control identities come from XCCDF/STIG zip or CIS import the operator loads into the Library.
- **No CIS Benchmark PDFs** are committed (copyright). CIS mappings are title-regex only against imported recommendations.
- **Do not assume CIS Level 2 includes all Level 1** for scoring. The checklist UI may *show* L1 when filtering L2 for reviewer convenience; coverage claims must not treat that as universal.
- Missing config, failed collection, stale config, or unsupported mode → **never Compliant**. Use Not_Reviewed / Open / insufficient evidence.

### Payload classification (root-cause fix)

FortiGate `GET /api/v2/monitor/system/config/backup` may return **HTTP 403/424 JSON** when the API key lacks backup rights. Evaluating regex against that error body previously produced **false MISSING** and even **false MATCH** (forbidden patterns absent from the error JSON).

MMIT now:
1. **Classifies** payloads (`usable_cli` / `usable_xml` / `error_json` / `html` / `empty`).
2. On Forti backup denial, **assembles** allowlisted CMDB GETs into CLI-like text (`assemble_forti_cmdb`) — read-only.
3. Emits **INSUFFICIENT** when no usable config exists (never Compliant).
4. Distinguishes **MISSING** (setting absent) vs **MISMATCH** (setting present, wrong value), e.g. `admintimeout 60` vs required ≤10.

### Provenance / required collected sections

Every FGT-01…18 and PAN-01…17 check declares required collected section(s) in `app/compliance/provenance.py`:

| Mode | Meaning |
|------|---------|
| `full_cli` / `full_xml` | Collector marked a complete backup / running-config; all checks may score |
| `cmdb_partial` | Forti CMDB assemble; each check needs its path(s) in `MMIT_CMDB_OK` and the matching `config …` block present |
| unmarked / tiny / error JSON / HTML / auth denial | **INSUFFICIENT** (especially all `must_not` / absence rules) — never MATCH or MISSING from a partial body |

`usable_cli` alone is **not** proof of complete config. Absence rules (FGT-01, FGT-09, PAN-01/02/07/17) and full-source claims (PAN-09/10, FGT-07) require sourced completeness. API failure/timeouts/malformed payloads emit CONFIG **INSUFFICIENT** only — they never autofill Compliant or erase prior `stv_rule_art` on INSUFFICIENT re-pull.

Evidence rows keep `collection_source` + timestamps; secrets stay redacted before store.


- Manual / process checks may collect READ-ONLY evidence but **human attestation remains required**.

## Inventory (code source of truth)

Generate live counts:

```bash
.venv/bin/python - <<'PY'
from app.compliance import inventory
from collections import Counter
c = Counter((r["vendor"], r["mode"]) for r in inventory())
for k,v in sorted(c.items()): print(k, v)
for r in inventory():
    if r["vendor"] in ("paloalto","fortinet"):
        print(f"{r['vendor']:9} {r['mode']:8} {r['id']:16} {r['title'][:60]}")
PY
```

### Automated config checks (deterministic regex on running-config)

| Vendor | MMIT IDs | Count | Source |
|--------|----------|-------|--------|
| Palo Alto | PAN-01 … PAN-10 | 10 | `NET_RULES['paloalto']` |
| Palo Alto | PAN-11 … PAN-17 | 7 | `CIS_ONLY['paloalto']` (password complexity parts, mgmt profile HTTP/Telnet) |
| FortiGate | FGT-01 … FGT-09 | 9 | `NET_RULES['fortinet']` |
| FortiGate | FGT-10 … FGT-18 | 9 | `CIS_ONLY['fortinet']` (DNS, banners, password-policy, USB, TLS, hostname, TZ, syslog enc, HTTPS TLS) |

**Measured totals:** 17 Palo Alto + 18 FortiGate config rules (plus 6 evidence/human plans). These are MMIT internal IDs.

Each emits MATCH / MISMATCH / MISSING with expected pattern + config lines into `stv_rule_art`, mapped to STIG titles via rule title-regex and to CIS via `CIS_RX`.

### Manual / evidence plans (`app/compliance/catalog.py`)

| ID | Mode | Why manual |
|----|------|------------|
| PAN-EV-ADMINS | evidence | Admin inventory needs human least-privilege review |
| PAN-EV-PHYSICAL | human | Facility/console cannot be proven from config |
| PAN-EV-SYSLOG-REACH | evidence | Config ≠ reachability; RO status + human confirm |
| FGT-EV-ADMINS | evidence | Same for Forti admin/accprofile |
| FGT-EV-PHYSICAL | human | Physical/console process |
| FGT-EV-SYSLOG-REACH | evidence | Syslog operational proof |

Allowlisted commands are constants (API GET / op XML / SSH show) in `MANUAL_PLANS`.  
**IDs `PAN-*` / `FGT-*` are MMIT internal check identifiers**, mapped to *imported* STIG/CIS control **titles** via regex (`CIS_RX` / STIG title_rx). They are **not** official DISA V-IDs or CIS recommendation numbers.

## CIS check registry (`app/compliance/cischecks.py`)

Checks are bound to an exact benchmark key and version. They run only when the asset is assigned that framework. A different benchmark version gets no registry checks: it falls back to the NET_RULES bindings above.

| Benchmark | Key / version | Checks | config | semi | human |
|-----------|---------------|--------|--------|------|-------|
| CIS FortiGate 7.4.x | `cis:fortigate:1-0-1` / 1.0.1 | 45 | 40 | 5 | 0 |
| CIS Palo Alto Firewall 11 | `cis:pan-os:1-2-0` / 1.2.0 | 62 | 53 | 6 | 3 |

- Each check has a mode, an expiry for attestations (days) and the evidence collectors it uses.
- **Results:** MATCH, MISMATCH, MISSING, NA, EVIDENCE and INSUFFICIENT. A registry check owns its control, so NET_RULES title fills for that control are dropped.
- **config:** sets the checklist status: MATCH gives Not a Finding, MISMATCH or MISSING gives Open, NA gives Not Applicable.
- **semi:** sets Open only on a definite failure. Otherwise the result is EVIDENCE for an ISSO to attest.
- **human:** never sets status.
- **INSUFFICIENT:** never scores. Example: FortiOS hides admin and accprofile objects from read-only collector accounts, so the admin checks report that instead of guessing.
- **License-aware N/A:**
  - FortiGate: the scan appends the license status from `GET /api/v2/monitor/license/status`.
  - PAN-OS: the scan appends the `request license info` op response.
  - A subscription-gated check (IPS, AV, Advanced Threat Prevention, Advanced URL Filtering, Advanced WildFire, DNS Security) is N/A only when the license is absent or expired.
- **PAN-OS effective config:** for a Panorama-managed firewall the effective running config (local plus Panorama-pushed) is evaluated, so template and device-group settings count.
- **XCCDF import:** the Automated or Manual label comes from the rule title suffix. If there is no suffix, a rule with a check-content-ref is Automated and anything else is Manual. The ctrl_id comes from `_rule_<num>_`.

### Read-only evidence collectors (added)

| Plan | Op |
|------|----|
| FGT-EV-NTP | GET `/api/v2/monitor/system/ntp/status` |
| FGT-EV-FIRMWARE | GET `/api/v2/monitor/system/firmware` |
| FGT-EV-POLICY-USAGE | GET `/api/v2/monitor/firewall/policy` (hit counts / last used) |
| FGT-EV-LICENSE | GET `/api/v2/monitor/license/status` |
| PAN-EV-LICENSE | op `request license info`, `show system info` |

Evidence is attached to the registry controls that list the plan as a collector. Evidence never changes status.

### ISSO attestation (`app/p4/cisattest.py`)

Registry semi and human items, and CIS Manual items that have no registry check, go to an attestation queue. The queue is shown on the device checklist and, for all devices, at `/checklists/attestations`.

1. A Network, Server, ISSO or Admin user proposes a status with a note.
2. An ISSO signs or rejects it with a password re-check. This is an e-signature in the approvals hash chain, and it is always required, even when approval enforcement is off.
3. Separation of duties applies: the proposer cannot sign.
4. The signature is refused if the control's evidence changed after the proposal.

A signed attestation sets the status (source `attested`) and expires after the check's expiry (365 days by default). Expired attestations return the control to Not Reviewed and raise a `cis-attestation` alert.

A signed attestation also goes to **re-review** (Not Reviewed plus an alert) when either of these changes:
- the registry facts for that control change on a compliance scan, or
- a new config backup version changes those facts.

## Explicit source mappings (`app/compliance/mappings.py`)

Bindings cite **imported** Library metadata only: `frameworks.key` + `version` + `fw_controls.ctrl_id`.
Example Lab identities (audited on TEST):

| Framework key | Version | Source file (Library metadata) |
|---------------|---------|--------------------------------|
| `cis:fortigate:1-0-1` | 1.0.1 | upload:CIS_FortiGate_7.4.x_Benchmark_v1.0.1.pdf (licensed upload; PDF not in repo) |
| `cis:pan-os:1-2-0` | 1.2.0 | upload:CIS_Palo_Alto_Firewall_11_Benchmark_v1.2.0.pdf (licensed upload; PDF not in repo) |
| `stig:fn_fortigate_firewall_ndm_stig` | V1R6 | U_FN_FortiGate_Firewall_NDM_STIG_V1R6_Manual-xccdf.xml |
| `stig:fn_fortigate_firewall_stig` | V1R5 | U_FN_FortiGate_Firewall_STIG_V1R5_Manual-xccdf.xml |
| `fips:140-3` | 2026 | MMIT built-in |

Broad STIG title-regex scoring is **disabled** for auto-fill/artifacts. Unique CIS title_rx remains a fallback only when no explicit binding matches and the regex hits exactly one control.

**Gap:** Lab Palo Alto has no DISA PAN-OS STIG imported — document only; do not invent V-IDs.

## Other vendors (same evaluator and provenance rules)
Automated checks also exist for Cisco IOS/IOS-XE (11), F5 BIG-IP (13), Cisco FTD (9, FDM REST export, `mode=full_api`), VyOS (10), MikroTik RouterOS (16) and pfSense (10). Cisco, F5, VyOS, RouterOS and pfSense score only from a complete config collected by MMIT (`MMIT_SOURCE mode=full_cli`); anything else is INSUFFICIENT. Rules live in `scanner.NET_RULES`.

## Collectors

- Config pull: existing `scanner.fetch_config` / `netcfg` / checklist **Pull current artifacts** (API or SSH). Output stored redacted (`app/compliance/redact.py`).
- Rule artifacts: `stigview.rule_artifacts` → MATCH/MISMATCH/MISSING/INSUFFICIENT for the **35** automated config checks (17 PAN + 18 FGT).
- Manual evidence plans: `app/compliance/collect.py` executes **only** allowlisted READ-ONLY ops (no shell eval of user input). Wired into:
  - checklist **Pull current artifacts** (tenant-scoped via existing asset access)
  - `POST /devices/{id}/checklist/collect-evidence?plan_id=` (optional plan filter)
- Dry-run (no device I/O): `GET /devices/{id}/checklist/manual-plan`
- Evidence artifacts are stored as `evidence:<plan>:<op>` with redacted bodies. **Control status is never auto-set to Compliant** — `human_decision_required` stays true; physical plans stay `skipped_human` / Not Reviewed.

## Sample dry-run (fixtures, no secrets)

```bash
.venv/bin/python scripts/fw_compliance_dry_run.py paloalto tests/fixtures/compliance/pan_compliant.xml
.venv/bin/python scripts/fw_compliance_dry_run.py fortinet tests/fixtures/compliance/fgt_noncompliant.conf
.venv/bin/python scripts/fw_compliance_dry_run.py paloalto --plans-only
```

## Gaps (honest — do not call compliance "complete")

| Area | Status |
|------|--------|
| 35 MMIT config rules | Implemented with provenance gates; Lab RO verify after each TEST deploy |
| 6 evidence/human plans | Collect RO only; human attestation still required |
| DISA PAN-OS STIG | **Not imported** on Lab Palo Alto — STIG scoring unavailable until operator imports XCCDF |
| Full CIS/STIG Library coverage | Only after operator import; MMIT IDs ≠ official V-IDs / CIS numbers |
| Forti backup API | Lab key may 403 → CMDB assemble (partial); snmp/community 400 → FGT-09 INSUFFICIENT |
| FIPS / version skew | PAN-09 / FGT-07 strings vary by firmware; incomplete payload → INSUFFICIENT, not pass |
| Windows / Linux / POA&M / IPsec | Out of scope this workstream |

Live Lab Palo Alto (192.0.2.3) / Lab Fortigate (192.0.2.2) results are reported per deploy. If unreachable or 403/400 on a path, status is **live partial / INSUFFICIENT**, not success. Mock transports cover failure paths in unit tests.

## Tests

- `tests/test_fw_compliance.py` — redact, inventory, fixtures, collectors, bindings, parser semantics, **adversarial absence/provenance** (all 18 FGT path-fails, PAN absence, nesting, error bodies)
- `tests/e2e_stigview_rules.py` — PAN/FGT MATCH/MISMATCH/MISSING + unique CIS/STIG title fallback + physical = manual
- Related: `tests/test_tenancy_*.py`, `tests/e2e_tenancy*.py` (migrate idempotent; no tenant data changes in this work)
