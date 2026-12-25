# MMIT integrator API

The machine-readable contract is [openapi-v1.json](openapi-v1.json) (OpenAPI 3.1, generated from the real routes; also served at `/api/v1/openapi.json` to a signed-in session or any valid API key, with a readable page at `/apidocs` that works offline). Working examples are in [examples/](examples/): a standard-library Python client and curl commands. Only 192.0.2.x addresses appear in them.

Regenerate the static copy after any API change (a test fails until you do):

    python -m app.p4.apispec --write

## What an integrator can rely on

| Topic | Behaviour |
|---|---|
| Authentication | `Authorization: Bearer <token>`. Either a 1-hour token from `POST /oauth/token` (client credentials) or a **personal access token** (key) from *API keys* (`/apitokens`, under Admin > Users & access). |
| Tenant boundary | Every call is limited to the API client's customer and the customers below it, and a key can be narrowed further to chosen customers. Provider-internal records (internal runbooks, staff-only rows) are never visible to a key. Platform-wide clients are not issued. |
| Scopes | One read scope per data area (full list below, alphabetical), the narrow write scopes `tickets:write` and `assets:write`, and two **extra** scopes that unlock hidden fields: `pii:read` and `config_text:read`. A client holds the ceiling; a key holds a subset. Every endpoint requires its scope. |
| Field-level hiding | Secrets (passwords, keys, pre-shared keys, SNMP communities, tokens, anything stored encrypted) are **never** returned, whatever the scopes. Personal details (requester, assignee, approver, owner, who, usernames, email, phone, free-text notes and comments) are left out unless the key has `pii:read`. Configuration text is left out unless the key has `config_text:read`, and is always run through the secret redactor. **Allow-list per scope:** each answer returns only its documented fields (table *Fields each scope can return* below); a field added to MMIT later stays hidden until it is documented, and an undocumented answer returns nothing to a key (500 `field_policy_missing`). An answer with fields left out carries `X-MMIT-Hidden-Fields: pii,secret,unlisted,...`. Existing keys and clients are **not** given `pii:read` at upgrade; the *API keys* page lists the ones without it and an administrator can grant it in one click (CSRF-checked, audited). |
| Key rotation | *Rotate* on a key or an API client gives a new secret at once; the old one keeps working for the rotation overlap (default 24 hours, 0 to 7 days (0-168 hours), set by a global administrator; other values are refused), never past its own expiry. Revoke and Disable stop at once. Every create, rotate, revoke and disable is in the audit log. |
| Personal access tokens (keys) | Named, scoped to some of the client's scopes, narrowed to chosen customers if wanted, **expiring** (1 to 365 days by default, administrator-configurable), optional **address allow-list** (IPs and networks), shown once, stored as a hash, revocable, last use and use count recorded. Disabling the client kills its tokens. Create and revoke are audited. |
| Token-use audit | `api_requests` keeps every authenticated call and every refusal (401/403/429) with time, client, token id, method, path, status, address and duration (90 days by default); the *API tokens* page shows it. Reads and creates also appear in the audit log as `api:<client>`, with the customer (`org_id`) and the key (`token_id`); `GET /api/v1/audit` with a key narrowed to some customers returns only entries for those customers (entries with no customer stay hidden). |
| Errors | `{"detail": "...", "error": {"code", "message", "status", "request_id", "details"?}, "request_id"}`. `detail` is the older field and stays. Branch on `error.code`. `/oauth/token` keeps its RFC 6749 body. Codes below. |
| Request ids | Every answer, success or error, has `X-Request-Id` and `X-API-Version: 1`. A client-sent `X-Request-Id` of 1-64 characters from `A-Za-z0-9._-` is echoed; anything else (too long, spaces, markup, CR/LF) is replaced by a fresh id, never rejected. The same id is in `error.request_id` and top-level `request_id` of every error, so quote it when reporting a problem. |
| Error envelope | `{"detail": "...", "error": {"code", "message", "status", "request_id", "details"?}, "request_id"}` on every `/api/v1/*` error: 400, 401 (missing or bad token), 403 (missing scope, address not allowed, or a write without a bearer token refused by the CSRF check), 404 (unknown record, unknown `/api/v1/...` path, unknown version), 405 (method not allowed on an existing path, with `Allow`), 409, 422 (validation error; `detail` keeps FastAPI's list and `error.details` repeats it), 429 and 500. A 500 says only `Internal Server Error` (`error.code = internal_error`); the traceback goes to the server log under the request id, never to the client. Schemas: `ErrorEnvelope` and `ErrorDetail` in [openapi-v1.json](openapi-v1.json). |
| Rate limits | Per API client per minute (default 600; `MMIT_API_RATE_PER_MIN` or the *API tokens* page). `X-RateLimit-Limit`, `-Remaining`, `-Reset` (Unix time) on every authenticated answer; 429 adds `Retry-After`. Failed sign-ins are limited per address (30 per minute). Counters are per server process. |
| Lists | `{"items", "count", "total", "next_after_id", "next_page"}`, `X-Total-Count`, and `Link: <...>; rel="next"`. Every list pages: `limit` is **100 by default and at most 1000** (a larger value is reduced; `X-Page-Limit` says which was used). Page with `limit` + `after_id` (default order) or `limit` + `page` (any sort). `/finance` pages its contracts and budgets together with `limit` + `page`. |
| Filtering | The B-13 grammar of the web lists: `q`, `f_<column>`, `sort`. `=a|b` any of, `!=x` not equal, `^` starts, `$` ends, ranges, `:null`, relative dates. Unknown columns and unreadable filters are **400**, never ignored. Columns are listed per endpoint in the document. |
| Conditional requests | `ETag` on every successful GET; `If-None-Match` gets 304. |
| Idempotency | `Idempotency-Key` (8-128 of `A-Za-z0-9._:-`) is **required** on creates. Same key + same body: the first answer again with `Idempotent-Replayed: true`, nothing created. Same key + other body: 422 `idempotency_key_reuse`. Keys are per API client and last 24 hours; a stored answer is replayed only to the **same key** - another key of the client gets 409 `idempotency_key_conflict`. A refused attempt (4xx) does not use the key. |
| Versioning | See below. |

### Error codes

`missing_token`, `invalid_token` (401); `insufficient_scope`, `ip_not_allowed`, `org_not_allowed` (403); `not_found`, `unsupported_version` (404); `already_exists`, `idempotency_in_progress`, `idempotency_key_conflict` (409); `validation_error`, `asset_not_found`, `invalid_group`, `idempotency_key_reuse` (422); `invalid_query`, `invalid_filter`, `invalid_parameter`, `invalid_json`, `idempotency_key_required`, `invalid_idempotency_key` (400); `payload_too_large` (413); `rate_limited`, `too_many_failures` (429); `field_policy_missing` (500). New codes may be added inside v1; treat an unknown code by its status.

## Scopes and endpoints

Generated from the routes by `python -m app.p4.apispec --write` (with the OpenAPI copy). `tests/test_api_gate.py` fails the build when an `/api/v1` route has no scope, no OpenAPI entry or no row here.

**Standing rule:** every new or changed feature ships with its API endpoint, its scope and its docs in the same change. The gate enforces it.

<!-- api-endpoints:start -->
| Scope | What it reads or does |
|---|---|
| `admin:read` | Authentication and enterprise SSO status (no secrets) |
| `admin:write` | Update authentication and session security policy settings |
| `ai:read` | Optional AI compliance evaluator status, egress policy, golden-set gate status, redaction preview, and advisory evaluation runs |
| `ai:write` | Trigger optional AI advisory evaluations (never auto-attests), run golden-set checks, and activate the AI kill switch |
| `alerts:read` | Alerts (monitoring and security) with state and timing |
| `alerts:write` | Manage ChatOps/ITSM alerting targets and trigger outbound delivery or sync |
| `assets:read` | Devices (assets): name, type, vendor, model, OS, address, site, status |
| `assets:write` | Create and update assets (allow-listed fields) |
| `audit:read` | Audit log entries by this customer's people (with hash chain fields) |
| `catalog:read` | Service catalog items, asset vendor/OS form schemas, and fulfillment status |
| `catalog:write` | Submit service catalog requests, toggle item visibility, and run approved fulfillments |
| `certs:read` | Certificates: subject, issuer, dates, key type and size (never keys or PEM) |
| `changes:read` | Change records and approvals |
| `changes:write` | Create and update changes and attach implementation evidence |
| `compliance:read` | Control status per device (framework and control IDs, no licensed text) |
| `compliance:write` | Toggle per-organization compliance crosswalks/overlays and record manual attestations |
| `config_text:read` | Extra: include device configuration text (already redacted of passwords, keys and communities) |
| `configs:read` | Configuration backup history; the text itself also needs config_text:read |
| `edge:read` | BOD 26-02 end-of-support edge devices |
| `esign:read` | E-signature chain verification |
| `events:write` | Send HMAC-signed inbound events (create an alert or incident) |
| `exec:read` | Executive KPIs, persona dashboards, and board pack snapshots |
| `exec:write` | Create board pack snapshots and update persona tile preferences |
| `finance:read` | Contracts and budgets |
| `findings:read` | Findings from scans and checks |
| `findings:write` | Push scanner findings (bulk) and mark findings fixed or reopened |
| `grc:read` | RMF systems and OSCAL POA&M |
| `intel:read` | Market intelligence: awards, recompete radar, entities, and watchlists |
| `intel:write` | Market intelligence: import awards and manage watchlists |
| `inventory:read` | Hardware inventory: asset tag, serial, lifecycle, warranty and end-of-life dates |
| `ipam:read` | Subnets, VLANs and VRFs |
| `kb:read` | Published self-service knowledge base articles |
| `library:read` | Proposal content library: boilerplate, past performance, resumes, LCAT matches, and key personnel |
| `library:write` | Proposal content library: create/update content items, past performance, and key personnel |
| `licenses:read` | License use per product for this customer |
| `pii:read` | Extra: include personal details (names, usernames, email, phone, free-text notes) |
| `pricing:rates` | Read restricted labor rate sets, wrap rates, LCATs, and loaded rates |
| `pricing:read` | Read proposal price totals, BOE summaries, and teaming agreements (no rate tables) |
| `pricing:write` | Create and update rate sets, LCATs, price models, labor/ODC lines, and teaming records |
| `problems:read` | Problem records (ITIL problem management) |
| `proposals:read` | Proposals workspace: requirements, compliance matrix, outline, reviews, and readiness |
| `proposals:write` | Proposals workspace: shred RFPs, manage requirements, outline sections, and reviews |
| `reports:read` | Customer report snapshots |
| `reports:write` | Create, update, and delete saved custom reports |
| `software:read` | Software inventory per device |
| `tickets:read` | Tickets (no notes or attachments) |
| `tickets:write` | Create and update tickets and add notes |
| `vpn:read` | IPsec VPN tunnels: peers, crypto settings and status (never pre-shared keys) |
| `vulns:read` | Open CVEs with BOD 26-04 due dates |

| Method and path | Scope | Summary |
|---|---|---|
| `POST /api/v1/ai/evaluate` | `ai:write` | Run an optional advisory AI evaluation on a class B evidence result |
| `GET /api/v1/ai/golden` | `ai:read` | List AI golden-set quality gate status per family |
| `POST /api/v1/ai/golden/{family}/run` | `ai:write` | Run the synthetic golden-set quality gate for a family |
| `POST /api/v1/ai/kill` | `ai:write` | Activate the instant platform AI kill switch |
| `POST /api/v1/ai/redact-preview` | `ai:read` | Preview deterministic pre-egress redaction offline (no outbound call) |
| `GET /api/v1/ai/runs` | `ai:read` | List tenant-scoped advisory AI compliance evaluation runs |
| `GET /api/v1/ai/runs/{run_id}` | `ai:read` | Get one advisory AI compliance evaluation run with verified citations and redaction summary |
| `GET /api/v1/ai/status` | `ai:read` | Get optional AI compliance evaluator status, egress policy, kill switch, and golden-set gate |
| `GET /api/v1/alerts` | `alerts:read` | List alerts |
| `GET /api/v1/assets` | `assets:read` | List assets (CMDB sync) |
| `POST /api/v1/assets` | `assets:write` | Create an asset |
| `GET /api/v1/assets/eol-radar` | `assets:read` | List End-of-Life (EoL) & OS/firmware lifecycle risk matches |
| `GET /api/v1/assets/{aid}` | `assets:read` | Get one asset |
| `PATCH /api/v1/assets/{aid}` | `assets:write` | Update an asset (allow-listed fields) |
| `GET /api/v1/audit` | `audit:read` | Audit log of this customer's people |
| `GET /api/v1/audit/tokens` | `audit:read` | API token-use audit report |
| `GET /api/v1/auth/mfa/status` | `admin:read` | Get NIST 800-63B-4 password policy and WebAuthn/MFA status (no secrets) |
| `GET /api/v1/auth/sessions/policy` | `admin:read` | Get concurrent-session and per-role timeout policy |
| `PUT /api/v1/auth/sessions/policy` | `admin:write` | Update concurrent-session and per-role timeout policy |
| `GET /api/v1/auth/sso/status` | `admin:read` | Get enterprise OIDC SSO and mTLS authentication status (no secrets) |
| `GET /api/v1/backups/restore-tests` | `compliance:read` | List non-destructive backup restore verification runs (NIST CP-9) |
| `GET /api/v1/catalog` | `catalog:read` | List service catalog items for this organization |
| `GET /api/v1/catalog/fulfillments` | `catalog:read` | List service catalog fulfillment records |
| `GET /api/v1/catalog/fulfillments/{fid}` | `catalog:read` | Get one catalog fulfillment record with preview and output |
| `POST /api/v1/catalog/fulfillments/{fid}/execute` | `catalog:write` | Execute an already-approved catalog fulfillment |
| `GET /api/v1/catalog/{cid}/asset-schema` | `catalog:read` | Resolve vendor/OS form schema and push target for an asset |
| `POST /api/v1/catalog/{cid}/order` | `catalog:write` | Submit a service catalog request |
| `PATCH /api/v1/catalog/{cid}/visibility` | `catalog:write` | Enable or hide a service catalog item for this organization |
| `GET /api/v1/certs` | `certs:read` | List certificates |
| `GET /api/v1/certs/expiring` | `certs:read` | Expiring soon: certificates by days left |
| `GET /api/v1/changes` | `changes:read` | List changes with approvals |
| `POST /api/v1/changes` | `changes:write` | Create a change request (Draft) |
| `GET /api/v1/changes/{cid}` | `changes:read` | Get one change |
| `PATCH /api/v1/changes/{cid}` | `changes:write` | Update change status or implementation result |
| `GET /api/v1/changes/{cid}/blast-radius` | `changes:read` | Compute dependency blast radius for a change request |
| `POST /api/v1/changes/{cid}/evidence` | `changes:write` | Attach implementation evidence to a change |
| `GET /api/v1/cloud/aws/findings` | `compliance:read` | List AWS cloud posture findings |
| `GET /api/v1/cloud/aws/posture` | `compliance:read` | List AWS cloud posture scan runs |
| `GET /api/v1/cloud/azure/findings` | `compliance:read` | List Azure cloud posture findings |
| `GET /api/v1/cloud/azure/posture` | `compliance:read` | List Azure cloud posture scan runs |
| `GET /api/v1/cloud/gcp/findings` | `compliance:read` | List GCP cloud posture findings |
| `GET /api/v1/cloud/gcp/posture` | `compliance:read` | List GCP cloud posture scan runs |
| `GET /api/v1/cmdb/search` | `assets:read` | Unified CMDB 360-degree deep search across 10 tenant-scoped categories with secret-redacted config snippets |
| `GET /api/v1/compliance` | `compliance:read` | Control status per device |
| `GET /api/v1/compliance/access-review-policy-audit` | `compliance:read` | Audit user access review campaigns, terminated-user retention, security policy renewals & acknowledgements, and CAPA closure (NIST AC-2(3)/CA-5/PL-1, SOC 2) |
| `GET /api/v1/compliance/ad-directory-hygiene-audit` | `compliance:read` | Audit Active Directory LDAPS Transport, Bind Least-Privilege, OU Delegation Boundaries & Step-Up Auth Telemetry (NIST AC-6/SC-8, CIS AD) |
| `GET /api/v1/compliance/agency-checklist-audit` | `compliance:read` | Audit State & Federal Agency Custom Compliance Checklists for Open Critical/High Controls & Import SHA-256 Integrity |
| `GET /api/v1/compliance/agent-script-guard-audit` | `compliance:read` | Audit Signed Remote Agent Script SHA-256 Integrity, Ad-Hoc Custom Execution Flags, Timeout Caps & Two-Person SoD (NIST CM-7/AC-5/SI-7) |
| `GET /api/v1/compliance/agent-telemetry-hygiene-audit` | `compliance:read` | Audit NIST SI-7 / CM-8 Endpoint Agent Telemetry Hygiene, Local Host Cert Expiry, SBOM Freshness & OS EOL |
| `GET /api/v1/compliance/agent-update-integrity-audit` | `compliance:read` | Audit Endpoint Agent SHA-256 Self-Update Readiness, Legacy Scripts & Fleet Version Skew (NIST SI-7/CM-2/SR-11, CISA BOD 22-01) |
| `GET /api/v1/compliance/ai-egress-governance-audit` | `compliance:read` | Audit AI Provider Egress Policy, TLS Enforcement, Run Quotas, Provenance Retention & Evaluation Guardrails (NIST AI RMF 1.0 / ISO 42001) |
| `GET /api/v1/compliance/ai-eval-guardrails-audit` | `compliance:read` | Audit NIST AI RMF 1.0 / OMB M-24-10 AI Model Evaluation Drift, Citation Guardrails & Golden Benchmark Regressions |
| `GET /api/v1/compliance/api-token-webhook-audit` | `compliance:read` | Audit API Token Lifecycle/Scopes & Outbound/Inbound Webhook TLS/HMAC Signing Governance (NIST IA-5/SC-8/SC-23, SOC 2, OWASP API Top 10) |
| `GET /api/v1/compliance/api-write-toggle-hygiene-audit` | `compliance:read` | API write-gate exposure & least-privilege toggle hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/asset-property-custody-audit` | `compliance:read` | Asset property custody & hardware accountability hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/audit-bundle` | `compliance:read` | List generated assessor audit bundle runs |
| `POST /api/v1/compliance/audit-bundle` | `compliance:read` | Build a verifiable offline assessor audit bundle ZIP |
| `GET /api/v1/compliance/audit-bundle-freshness-audit` | `compliance:read` | Audit SOC 2 / FedRAMP Audit Evidence Bundle Cryptographic Signing, SHA-256 Digests & Quarterly Export Freshness |
| `GET /api/v1/compliance/audit-log-chain-audit` | `compliance:read` | Cryptographic audit log anchoring & chain integrity auditor (JSON or Markdown) |
| `GET /api/v1/compliance/audit-log-retention-audit` | `compliance:read` | Audit audit-log integrity, actor attribution, and retention readiness (NIST SP 800-53 AU-2/AU-3/AU-11, OMB M-21-31, IRS Pub 1075) |
| `GET /api/v1/compliance/audit-pbc-readiness-audit` | `compliance:read` | Audit SOC 2 / FedRAMP External Auditor Window Expiration, Overdue PBC Requests & Evidence Digest Completeness |
| `GET /api/v1/compliance/audit-windows` | `compliance:read` | List auditor assessment windows |
| `GET /api/v1/compliance/audit-windows/{wid}` | `compliance:read` | Get one auditor assessment window with in-scope frameworks, assets and action items |
| `GET /api/v1/compliance/audit-windows/{wid}/pbc` | `compliance:read` | List provided-by-client (PBC) request checklist items of an assessment window |
| `POST /api/v1/compliance/audit-windows/{wid}/pbc` | `compliance:write` | Add a provided-by-client (PBC) request to an assessment window |
| `GET /api/v1/compliance/auto-evidence` | `compliance:read` | List automated SHA-256 compliance evidence events (CM-3, SI-2, CP-9) |
| `GET /api/v1/compliance/auto-evidence-freshness-audit` | `compliance:read` | Automated evidence collection freshness, SHA-256 integrity & vault-link auditor (JSON or Markdown) |
| `GET /api/v1/compliance/automation-orchestration-hygiene-audit` | `compliance:read` | Network & infrastructure automation orchestration hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/aws-posture-hygiene-audit` | `compliance:read` | AWS cloud security posture & account compliance auditor (JSON or Markdown) |
| `GET /api/v1/compliance/background-job-reliability-audit` | `compliance:read` | Background worker job reliability & failure hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/backup-job-health-audit` | `compliance:read` | Enterprise backup job SLA, RPO breach, TLS verification & run-health auditor (JSON or Markdown) |
| `GET /api/v1/compliance/backup-restore-resilience-audit` | `compliance:read` | Audit Backup Transport TLS, Job Freshness, Restore Integrity, Audit-Chain Parity & Automated Drill Schedules (NIST CP-9/CP-9(1)/CP-10, ISO 27001 A.8.13, SOC 2 A1.2) |
| `GET /api/v1/compliance/backup-restore-tests` | `compliance:read` | List NIST CP-9/CP-10 automated backup restore-test compliance evidence |
| `POST /api/v1/compliance/backup-restore-tests` | `compliance:write` | Run automated NIST CP-9/CP-10 SQLite backup restore-verification test |
| `GET /api/v1/compliance/bod2602-edge-eos-audit` | `compliance:read` | Audit CISA BOD 26-02 End-of-Support Edge Device Decommission Deadlines, Reporting Attestations & Active EoS Appliances (SA-22/CM-8) |
| `GET /api/v1/compliance/bod2604-ssvc-sla-audit` | `compliance:read` | Audit CISA BOD 26-04 SSVC Vulnerability Remediation SLA Compliance & Repeated Due-Date Pushback Governance (RA-5/SI-2) |
| `GET /api/v1/compliance/cert-auto-lifecycle-audit` | `compliance:read` | Automated certificate lifecycle & push hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/cert-ct-radar-audit` | `compliance:read` | Audit NIST SC-17 / CA/B Forum Certificate Transparency Shadow Certificates, Expired CT Discoveries & Overdue Renewal Milestones |
| `GET /api/v1/compliance/cfg-change-integrity-audit` | `compliance:read` | Configuration change integrity, unapproved drift, SoD & SHA digest auditor (JSON or Markdown) |
| `GET /api/v1/compliance/change-control-audit` | `compliance:read` | Audit Change Management, CAB linkage, rollback plans, and Ansible automation governance (NIST CM-3/CM-4/CM-5, SOC 2 CC8.1) |
| `GET /api/v1/compliance/change-freeze-cab-audit` | `compliance:read` | Audit ITIL v4 / SOC 2 CC8.1 Change Model Backout/Test Discipline, CAB SoD & Change-Caused Incident Rate |
| `GET /api/v1/compliance/chatops-itsm-delivery-audit` | `compliance:read` | Audit NIST IR-6 / SOC 2 ChatOps & ITSM Incident Escalation Target Signing, Routing Coverage & Delivery Failures |
| `POST /api/v1/compliance/checklists/import` | `compliance:write` | Import a customer-supplied SCSEM or custom agency checklist (CSV, JSON, CKLB, or XCCDF) |
| `GET /api/v1/compliance/checklists/imported` | `compliance:read` | List org-scoped imported SCSEM and custom agency checklists |
| `GET /api/v1/compliance/checklists/imported/{cid}` | `compliance:read` | Get one imported agency checklist with items and rollup |
| `GET /api/v1/compliance/cis-controls-rollup-audit` | `compliance:read` | Audit CIS Critical Security Controls v8 IG1/IG2/IG3 Safeguard Mapping Coverage & Rollup Freshness |
| `GET /api/v1/compliance/cis-manual-attestation-audit` | `compliance:read` | CIS benchmark manual attestation expiry, SoD self-approval & evidence SHA auditor (JSON or Markdown) |
| `GET /api/v1/compliance/cisco-dnac-sync-hygiene-audit` | `compliance:read` | Cisco Catalyst Center / DNAC inventory & sync hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/cloud-posture` | `compliance:read` | List deterministic multi-cloud posture findings across AWS, Azure, and GCP inventory |
| `GET /api/v1/compliance/cmdb-sync-integrity-audit` | `compliance:read` | Audit CIS Control 1 / ITIL CMDB Reconciliation Run Reliability, Weekly Freshness & Per-Asset Sync Errors |
| `GET /api/v1/compliance/cmmc-sprs-readiness-audit` | `compliance:read` | Audit 32 CFR Part 170 CMMC 2.0 SSP Presence, SPRS Conditional Score Floor, 180-Day POA&M Closeout & Executive Affirmation SoD |
| `GET /api/v1/compliance/config-baseline-drift-audit` | `compliance:read` | Audit NIST CM-2/CM-3 Golden Configuration Baseline Pinning, Unacknowledged Drift & SHA-256 Digest Integrity |
| `GET /api/v1/compliance/config-baselines` | `compliance:read` | List golden configuration baselines and drift evaluation results (NIST CM-2 / CM-6) |
| `POST /api/v1/compliance/config-baselines` | `compliance:write` | Pin a golden configuration baseline with optional initial SHA-256 drift check (NIST CM-2 / CM-6) |
| `GET /api/v1/compliance/config-export-hygiene-audit` | `compliance:read` | Audit NIST CP-9 / CM-3 Automated Config Export TLS Verification, SFTP Host Key Pinning & Backup Freshness |
| `GET /api/v1/compliance/conmon` | `compliance:read` | Get FedRAMP / NIST CA-7 Continuous Monitoring (ConMon) readiness rollup |
| `POST /api/v1/compliance/conmon/promote-poam` | `compliance:write` | Promote open High/Critical findings into POA&M items (idempotent) |
| `GET /api/v1/compliance/conmon/sla` | `compliance:read` | Get FedRAMP / NIST CA-7 ConMon SLA policy, posture metrics, and POA&M link counts |
| `GET /api/v1/compliance/container-workload-security-audit` | `compliance:read` | Container runtime workload & finding security auditor (JSON or Markdown) |
| `GET /api/v1/compliance/control-classification-hygiene-audit` | `compliance:read` | Control classification & inheritance governance hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/crosswalk-attestation-currency-audit` | `compliance:read` | Compliance crosswalk attestation & evidence currency auditor (JSON or Markdown) |
| `GET /api/v1/compliance/crosswalks` | `compliance:read` | List compliance framework crosswalks (SOC 2, ISO 27001, HIPAA, PCI-DSS 4.0) |
| `GET /api/v1/compliance/crosswalks/{key}` | `compliance:read` | Evaluate one compliance framework crosswalk |
| `PATCH /api/v1/compliance/crosswalks/{key}` | `compliance:write` | Enable or disable a crosswalk framework for this organization |
| `GET /api/v1/compliance/crypto-inventory` | `compliance:read` | Get FIPS runtime posture and cryptographic algorithm inventory |
| `GET /api/v1/compliance/dcim-pdu-telemetry-audit` | `compliance:read` | Data center PDU telemetry & power capacity hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/dcim-physical-power-audit` | `compliance:read` | NIST PE-2/PE-9/PE-14, SOC 2 CC6.4/A1.2 & Uptime Tier III/IV DCIM Physical Infrastructure, Rack Power Redundancy & Thermal Readiness Auditor |
| `GET /api/v1/compliance/dfars-cui-reporting-audit` | `compliance:read` | Audit DFARS 252.204-7012 72-Hour DIBNet Incident Reporting SLA, 90-Day Forensic Preservation & CUI Cloud Vendor FedRAMP Moderate Equivalency |
| `GET /api/v1/compliance/disa-stig-cat1-audit` | `compliance:read` | Audit Open DISA STIG CAT I Findings, Stale STIG/SCAP Scan Age & Unassigned Asset Hardening Baselines (DoDI 8500.01 / NIST CM-6) |
| `GET /api/v1/compliance/dr-exercises` | `compliance:read` | List BC/DR exercises and RTO/RPO SLA results (NIST CP-4 / ISO 22301) |
| `POST /api/v1/compliance/dr-exercises` | `compliance:write` | Log a BC/DR exercise with RTO/RPO SLA evaluation and CP-4 SHA-256 evidence |
| `GET /api/v1/compliance/dr-readiness-audit` | `compliance:read` | Audit server DR service targets, failover exercises, RTO/RPO attainment, and contingency plan reviews (NIST SP 800-53 CP-2/CP-4/CP-10, ISO 22301, SOC 2 A1.3) |
| `GET /api/v1/compliance/dr-tabletop-cadence-audit` | `compliance:read` | Audit NIST CP-4 / ISO 22301 Disaster Recovery Target Site Coverage, Exercise Cadence & RTO/RPO SLA Breaches |
| `GET /api/v1/compliance/encryption-at-rest-audit` | `compliance:read` | Audit Encryption-at-Rest, Storage Mechanism, Cloud KMS Attestation & DB Backend Key Custody (NIST SC-28/SC-12, FIPS 140-3, SOC 2 CC6.1) |
| `GET /api/v1/compliance/enterprise-connector-health-audit` | `compliance:read` | Enterprise EDR, Ansible & cloud connector health auditor (JSON or Markdown) |
| `GET /api/v1/compliance/enterprise-server-posture` | `compliance:read` | Unified 20-Pillar Enterprise Server & Compliance Executive Posture Scorecard (NIST 800-53, FedRAMP, CMMC 2.0, SOC 2, ISO 27001/22301) |
| `GET /api/v1/compliance/eol-lifecycle-risk-audit` | `compliance:read` | Audit End-of-Life (EoL) & Unsupported System Lifecycle Exposure, Catalog Freshness & Feed Allowlist Integrity (NIST SA-22/CM-8/SI-2) |
| `GET /api/v1/compliance/esign-approval-audit` | `compliance:read` | Audit 21 CFR Part 11 / NIST AU-10 Electronic Signature Hash Chain Integrity, Failed Re-Auth Bursts & Meaning Completeness |
| `GET /api/v1/compliance/evidence-pack` | `compliance:read` | Generate live CMMC L2 / FedRAMP SSP & POA&M auditor evidence pack |
| `GET /api/v1/compliance/evidence-package-custody-audit` | `compliance:read` | Signed compliance evidence package & chain-of-custody auditor (JSON or Markdown) |
| `GET /api/v1/compliance/evidence-vault-custody-audit` | `compliance:read` | Audit NIST AU-9 / SOC 2 Evidence Vault SHA-256 Chain of Custody, OCR Extraction Health & Class-C Capture Cadence |
| `GET /api/v1/compliance/export-control-itar-ear-audit` | `compliance:read` | Audit ITAR/EAR Controlled Item TCP/License Coverage, Unclassified Regimes, Open FSO Reviews & Consolidated Screening List Hits (22 CFR / 15 CFR) |
| `GET /api/v1/compliance/export/pdf` | `compliance:read` | Download compliance auditor Executive Summary PDF |
| `GET /api/v1/compliance/export/zip` | `compliance:read` | Download compliance auditor ZIP package |
| `GET /api/v1/compliance/fedramp-conmon-cadence-audit` | `compliance:read` | Audit FedRAMP ConMon Monthly Package Cadence, 30-Day High/Critical SLA Ceilings & Deviation Request Two-Person SoD (NIST 800-137 / CA-7) |
| `GET /api/v1/compliance/fim-baseline-tamper-audit` | `compliance:read` | File Integrity Monitoring (FIM) baseline & tamper drift auditor (JSON or Markdown) |
| `GET /api/v1/compliance/finding-controls` | `compliance:read` | Finding-to-control map with owners |
| `GET /api/v1/compliance/flow-exporter-hygiene-audit` | `compliance:read` | NetFlow / IPFIX telemetry exporter & collector hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/fortigate-upgrade-exec-audit` | `compliance:read` | FortiGate firmware upgrade execution & HA safety hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/fti` | `compliance:read` | Get IRS Pub 1075 FTI safeguard status for this organization |
| `GET /api/v1/compliance/fw-retrieval-freshness-audit` | `compliance:read` | Firewall configuration retrieval & backup freshness auditor (JSON or Markdown) |
| `GET /api/v1/compliance/fw-rulebase-analysis-audit` | `compliance:read` | Firewall rulebase analysis & risk hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/fw-upgrade-exec-hygiene-audit` | `compliance:read` | Firewall firmware upgrade execution & rollback hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/hardening-profile-drift-audit` | `compliance:read` | Server hardening profile drift & deviation governance auditor (JSON or Markdown) |
| `GET /api/v1/compliance/host-firewall-governance-audit` | `compliance:read` | Host-based firewall sync & rule governance hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/host-port-exposure-audit` | `compliance:read` | Audit CIS Control 4 / NIST CM-7 Host Listening Ports for Cleartext Legacy Protocols & Wildcard-Exposed Databases/Admin Daemons |
| `GET /api/v1/compliance/identity-zero-trust-audit` | `compliance:read` | Audit Identity, MFA enforcement, privileged sprawl, and API token TTLs (NIST SP 800-53 AC-2/AC-6/IA-2(1), CISA ZTMM) |
| `GET /api/v1/compliance/inbound-webhook-security-audit` | `compliance:read` | Audit Inbound HMAC-SHA256 Webhook Secret Rotation, Dormancy, Source Attribution & Replay-Cache Health (NIST IA-3/SC-8/SI-10, OWASP API2) |
| `GET /api/v1/compliance/incident-sla-audit` | `compliance:read` | Audit Incident Response SLAs, DFARS 7012 / CISA CIRCIA 72-hour reporting compliance, and FedRAMP vulnerability remediation windows |
| `GET /api/v1/compliance/infra-config-drift-audit` | `compliance:read` | Infrastructure config target & unacknowledged drift hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/infra-patch-plan-hygiene-audit` | `compliance:read` | Infrastructure patch baseline & rollout plan hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/infra-topology-integrity-audit` | `compliance:read` | Infrastructure topology discovery freshness, error & unmatched CMDB neighbor auditor (JSON or Markdown) |
| `GET /api/v1/compliance/integrations-hub-health-audit` | `compliance:read` | Enterprise integrations hub health & connectivity auditor (JSON or Markdown) |
| `GET /api/v1/compliance/ipam-dhcp-dns-hygiene-audit` | `compliance:read` | Enterprise IPAM DHCP scope & DNS audit hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/ipsec-tunnel-hygiene-audit` | `compliance:read` | IPsec VPN tunnel encryption & crypto hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/ir-runbook-readiness-audit` | `compliance:read` | Audit Incident Response Playbook Ownership, Annual Review Freshness, Tabletop Drill Cadence, AAR Evidence & DFARS 72h Clocks (NIST IR-3/IR-4/IR-8, DFARS 7012) |
| `GET /api/v1/compliance/iso20k-service-readiness-audit` | `compliance:read` | ISO/IEC 20000-1 & ITIL v4 service management readiness auditor (JSON or Markdown) |
| `GET /api/v1/compliance/itil-iso20k` | `compliance:read` | List ITIL 4 practice mappings and ISO/IEC 20000-1:2018 clause crosswalks with org-scoped readiness |
| `GET /api/v1/compliance/itsm-jira-pd-sync-audit` | `compliance:read` | ITSM Jira & PagerDuty connector sync reliability auditor (JSON or Markdown) |
| `GET /api/v1/compliance/juniper-mist-sync-hygiene-audit` | `compliance:read` | Juniper Mist cloud wireless & campus sync hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/kev-patch-sla-audit` | `compliance:read` | Audit CISA BOD 22-01 Known Exploited Vulnerabilities Patch-SLA, Ransomware Exposure & POA&M Promotion Gaps (NIST RA-5/SI-2/CA-5) |
| `GET /api/v1/compliance/legal-ack-compliance-audit` | `compliance:read` | Legal, acceptable-use & policy acknowledgement hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/mcp-tool-governance-audit` | `compliance:read` | Audit NIST AI RMF / OWASP LLM Enterprise MCP Outbound Server TLS Transport, Authentication & Sync Health |
| `GET /api/v1/compliance/meraki-fleet-sync-hygiene-audit` | `compliance:read` | Cisco Meraki cloud fleet & connector sync hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/mfa-passkey-session-audit` | `compliance:read` | Audit Privileged & User MFA Enrollment, FIDO2 Passkey Phishing-Resistance, Tenant MFA Enforcement & Session Lifetimes (NIST 800-63B AAL3, IA-2(1), AC-12, EO 14028) |
| `GET /api/v1/compliance/mir-version-custody-audit` | `compliance:read` | Major Incident Report (MIR) custody & delivery hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/monitoring-availability-audit` | `compliance:read` | Audit Watched Critical Services, Alert Routing, Maintenance Windows & Backup RPO Resilience (NIST SI-4/AU-6/CA-7/CP-9, SOC 2 CC7.2/A1.2, ISO 27001) |
| `GET /api/v1/compliance/monitoring-suppression-hygiene-audit` | `compliance:read` | Server monitoring thresholds, maintenance & suppression hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/multicloud-posture-hygiene-audit` | `compliance:read` | Multi-cloud CSPM posture & finding remediation auditor (JSON or Markdown) |
| `GET /api/v1/compliance/netbox-sync-hygiene-audit` | `compliance:read` | NetBox DCIM/IPAM source-of-truth sync hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/netconf-hardening-backup-audit` | `compliance:read` | NETCONF / Junos backup & hardening run hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/nist-csf-profile-gap-audit` | `compliance:read` | NIST CSF 2.0 profile tier gap & target maturity auditor (JSON or Markdown) |
| `GET /api/v1/compliance/nist-oscal-baselines` | `compliance:read` | Get NIST SP 800-53 Rev 5 LOW/MODERATE/HIGH baseline summary and controls |
| `POST /api/v1/compliance/nist-oscal-baselines/sync` | `compliance:write` | Sync NIST SP 800-53 Rev 5 LOW/MODERATE/HIGH OSCAL baselines |
| `GET /api/v1/compliance/nist-oscal-status` | `compliance:read` | Get NIST SP 800-53 Rev 5 OSCAL catalog status and filterable control browser |
| `POST /api/v1/compliance/nist-oscal-sync` | `compliance:write` | Sync public-domain NIST SP 800-53 Rev 5 OSCAL JSON catalog |
| `GET /api/v1/compliance/ntp-time-sync-audit` | `compliance:read` | Audit Server NTP Time-Sync Redundancy, Authoritative Stratum Upstreams & Chrony Daemon Integrity (NIST AU-8/AU-8(1), PCI DSS 10.6, SOC 2 CC7.2) |
| `GET /api/v1/compliance/offbox-config-replication-audit` | `compliance:read` | Off-box config replication destination TLS, transfer health & SHA verification auditor (JSON or Markdown) |
| `GET /api/v1/compliance/oidc-mtls-binding-audit` | `compliance:read` | OIDC federation state & mTLS client-cert binding hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/oncall-escalation-readiness-audit` | `compliance:read` | On-call escalation & incident coverage readiness auditor (JSON or Markdown) |
| `GET /api/v1/compliance/os-hardening-run-audit` | `compliance:read` | OS hardening run execution & remediation hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/overlays` | `compliance:read` | List FedRAMP Rev 5 and DoD IL4/IL5 OSCAL 1.2.3 overlays |
| `GET /api/v1/compliance/overlays/{key}` | `compliance:read` | Evaluate one FedRAMP/DoD overlay or export its OSCAL 1.2.3 profile |
| `GET /api/v1/compliance/pam-checkout-hygiene-audit` | `compliance:read` | Privileged access (PAM) checkout expiry & session hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/passkey-credential-integrity-audit` | `compliance:read` | Passkey credential attestation & sign-count integrity auditor (JSON or Markdown) |
| `GET /api/v1/compliance/password-policy-hygiene-audit` | `compliance:read` | Audit Password Length, Breached-Password Blocklist, Break-Glass Exemptions & Credential Age Hygiene (NIST 800-63B-4, IA-5(1), CIS) |
| `GET /api/v1/compliance/password-reset-token-audit` | `compliance:read` | Password reset token expiry & credential recovery hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/path-trace-spof-resilience-audit` | `compliance:read` | Critical service path-trace SPOF & HA resilience auditor (JSON or Markdown) |
| `GET /api/v1/compliance/people-team-ownership-audit` | `compliance:read` | Workforce directory & operational team ownership hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/pia-register` | `compliance:read` | List Privacy Impact Assessments, regulated data inventory, and NIST PT-2/RA-8 summary |
| `POST /api/v1/compliance/pia-register` | `compliance:write` | Create a Privacy Impact Assessment and regulated data inventory record |
| `GET /api/v1/compliance/pia-sorn-privacy-audit` | `compliance:read` | Audit E-Gov Act Sec 208 / GDPR Art. 35 Privacy Impact Assessment Encryption, Review Currency, Risk Mitigations & SoD |
| `GET /api/v1/compliance/pii-dlp-guardrail-audit` | `compliance:read` | Audit PII/PCI Data-Loss Prevention Guardrail Telemetry & Unredacted Sensitive Data Exposure in Tickets/Notes (NIST PT-2/SI-12, GDPR Art. 32) |
| `GET /api/v1/compliance/pki-tls-audit` | `compliance:read` | Audit PKI and TLS certificate lifecycle compliance (NIST SP 800-52r2, CA/B Forum 47-day, PQC readiness) |
| `GET /api/v1/compliance/poam-dr-plan-currency-audit` | `compliance:read` | POA&M remediation & disaster recovery plan currency auditor (JSON or Markdown) |
| `GET /api/v1/compliance/privacy-training-ato-audit` | `compliance:read` | Audit Privacy Impact Assessments (PIA), Security Awareness Training & ATO System Readiness (NIST AT-2/PT-2/CA-6, E-Gov Act, GDPR Art 35, SOC 2) |
| `GET /api/v1/compliance/problem-rca-hygiene-audit` | `compliance:read` | ITSM problem management & root-cause action hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/quarterly-access-review-audit` | `compliance:read` | Audit SOX / NIST AC-2(3) Quarterly Access Review Overdue Campaigns, Self-Certification SoD & Unapplied Revocations |
| `GET /api/v1/compliance/risk-waiver-expiry-audit` | `compliance:read` | Audit NIST CA-5/PM-9 Risk Waiver Expiration, Self-Approval SoD & High-Risk Compensating Control Completeness |
| `GET /api/v1/compliance/risk-waivers` | `compliance:read` | List policy exceptions, risk waivers, and NIST PM-9/CA-5 summary |
| `POST /api/v1/compliance/risk-waivers` | `compliance:write` | Create a pending policy exception or risk waiver request |
| `GET /api/v1/compliance/sam-license-compliance-audit` | `compliance:read` | Software Asset Management & license compliance hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/scheduled-report-delivery-audit` | `compliance:read` | Scheduled compliance report delivery & ownership hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/security-training` | `compliance:read` | List security awareness and role-based training completions (NIST AT-2 / AT-3) |
| `POST /api/v1/compliance/security-training` | `compliance:write` | Record a security awareness or role-based training completion (NIST AT-2 / AT-3) |
| `GET /api/v1/compliance/security-training-audit` | `compliance:read` | Audit NIST AT-2/AT-3 & FedRAMP Annual Security Awareness Training Course Coverage & Expired Completions |
| `GET /api/v1/compliance/self-backup-resilience-audit` | `compliance:read` | Audit Platform Self-Backup Schedule, Snapshot Retention, Artifact Size & Recent Failure Telemetry (NIST CP-9/CP-9(1), SOC 2 A1.2, ISO 27001 A.8.13) |
| `GET /api/v1/compliance/server-catalog-provisioning-audit` | `compliance:read` | Audit NIST CM-2 / AC-2 / IA-5 Self-Service Server Provisioning, CA/PQC TLS Security & Access Grant Expiry/SoD |
| `GET /api/v1/compliance/server-cert-watch-audit` | `compliance:read` | Server TLS certificate watch, expiry window, weak crypto & self-signed auditor (JSON or Markdown) |
| `GET /api/v1/compliance/server-patching-fleet-audit` | `compliance:read` | Server fleet patching job & SLA compliance hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/server-readiness-bundle` | `compliance:read` | Unified 5-pillar CISO/ISSO server & infrastructure audit readiness bundle (Fleet, PKI/TLS, Containers 800-190, Zero Trust Identity, CP-9 Backups) |
| `GET /api/v1/compliance/server-service-watch-audit` | `compliance:read` | Critical server service availability, watchlist health & telemetry freshness auditor (JSON or Markdown) |
| `GET /api/v1/compliance/server-syslog-hygiene-audit` | `compliance:read` | Server syslog ingestion, disabled alert-rule, RFC 5424 critical burst & host attribution auditor (JSON or Markdown) |
| `GET /api/v1/compliance/service-dependency-spof-audit` | `compliance:read` | Audit Service Dependency Single Points of Failure (SPOF), Circular Recovery Deadlocks & Unbacked Critical Nodes (NIST CP-2/CP-10, ISO 22301) |
| `GET /api/v1/compliance/service-restarter-sod-audit` | `compliance:read` | Audit Service Restarter Two-Person Separation-of-Duties, Critical-Service Allowlists & Change Ticket Coverage (NIST AC-5/CM-3, SOC 2 CC8.1) |
| `GET /api/v1/compliance/servicenow-sync-audit` | `compliance:read` | Audit NIST CM-8 / IR-6 / ITIL ServiceNow CMDB & Incident Integration Transport, Auth & Sync Reliability |
| `GET /api/v1/compliance/siem-syslog-forwarding-audit` | `compliance:read` | Audit SIEM Syslog Forwarding TLS Transport, Delivery Health & Off-Box Audit Log Backlog Lag (NIST AU-4/AU-5/AU-9(2), SC-8, OMB M-21-31) |
| `GET /api/v1/compliance/snmp-trap-security-audit` | `compliance:read` | Audit NIST SC-8 / AU-9 SNMPv3 AuthPriv vs Legacy v1/v2c Trap Ingestion Security & Drop Bursts |
| `GET /api/v1/compliance/sso-federation-security-audit` | `compliance:read` | Audit SSO OIDC, SAML 2.0, CAC/PIV & SCIM 2.0 Federation Security, TLS Enforcement, IdP Admin Elevation & Replay Hygiene (NIST IA-2/IA-8/SC-8) |
| `GET /api/v1/compliance/ssp-ato-freshness-audit` | `compliance:read` | Audit FedRAMP / NIST PL-2 System Security Plan Profile Completeness, Control Narrative Quality & POA&M Traceability |
| `GET /api/v1/compliance/ssp-workbench` | `compliance:read` | List System Security Plan control narratives, system profile, and optional OSCAL 1.2.3 preview |
| `POST /api/v1/compliance/ssp-workbench` | `compliance:write` | Create or update a versioned SSP control narrative and append an immutable revision |
| `GET /api/v1/compliance/statuspage-sla-comms-audit` | `compliance:read` | Audit SOC 2 A1.2 / ISO 22301 Status Page Component Health, Open Incident Update Cadence & Upstream Outages |
| `GET /api/v1/compliance/supply-chain-ndaa-taa-audit` | `compliance:read` | Audit NDAA Section 889 / TAA / NIST SP 800-161 Supply Chain Vendor Reviews, Prohibited Hits & SCRM Waiver SoD |
| `GET /api/v1/compliance/tenancy-rbac-isolation-audit` | `compliance:read` | Audit Multi-Tenant Organization Isolation, Platform/Tenant Admin Role-Sprawl & API Client Scoping (NIST AC-2/AC-4/AC-6, SOC 2 CC6.1/CC6.3) |
| `GET /api/v1/compliance/tenant-onboarding-hygiene-audit` | `compliance:read` | Tenant onboarding & org assignment governance hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/threat-intel-ioc-audit` | `compliance:read` | Audit Threat-Intel Provider Freshness, High-Risk IP Reputation Hits & Active Asset IOC Correlation (NIST SI-4/SI-5, CISA AIS) |
| `GET /api/v1/compliance/user-session-hygiene-audit` | `compliance:read` | Active user session lifetime & revocation hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/vendor-diag-bundle-hygiene-audit` | `compliance:read` | Vendor support diagnostic bundle & integrity hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/vendor-risk` | `compliance:read` | List third-party vendor risk & TPRM register entries (NIST SR-6 / SA-9) |
| `POST /api/v1/compliance/vendor-risk` | `compliance:write` | Create a third-party vendor risk profile with optional initial attestation |
| `GET /api/v1/compliance/vendor-risk-attestation-audit` | `compliance:read` | Audit NIST SP 800-161 / SOC 2 CC9.2 Third-Party Vendor SOC 2 / ISO / FedRAMP Attestation Expiration & Review Cadence |
| `GET /api/v1/compliance/vuln-scan-hostkey-audit` | `compliance:read` | Audit Vulnerability Scanner SLA (CISA KEV, Critical CVSS, High EPSS), Scan Run Coverage & SSH Host-Key Cryptographic Hygiene (NIST RA-5/SI-2/SC-13) |
| `GET /api/v1/compliance/webauthn-fido2-hygiene-audit` | `compliance:read` | FIDO2 / WebAuthn phishing-resistant credential hygiene auditor (JSON or Markdown) |
| `GET /api/v1/compliance/workload-segmentation-matrix-audit` | `compliance:read` | Server workload micro-segmentation matrix policy violations & audit freshness auditor (JSON or Markdown) |
| `GET /api/v1/configs` | `configs:read` | List configuration backups |
| `GET /api/v1/configs/changes` | `configs:read` | List config change checks |
| `GET /api/v1/configs/{vid}` | `configs:read` | Get one configuration backup |
| `GET /api/v1/connectors/ansible/runs` | `assets:read` | List Ansible runner execution history |
| `GET /api/v1/connectors/cloud/resources` | `assets:read` | List synced AWS/Azure/GCP live inventory resources |
| `GET /api/v1/connectors/falcon/hosts` | `assets:read` | List synced CrowdStrike Falcon hosts |
| `GET /api/v1/connectors/status` | `assets:read` | Get enterprise connector configuration status |
| `GET /api/v1/containers` | `assets:read` | List container and Kubernetes workloads |
| `POST /api/v1/containers/checkin` | none (public) | Container and Kubernetes agent telemetry check-in (X-Agent-Token) |
| `GET /api/v1/containers/{cid}` | `assets:read` | Get one container workload |
| `GET /api/v1/contracts/ai-governance-rmf-audit` | `compliance:read` | Enterprise & GovCon AI governance, NIST AI RMF 1.0, OMB M-24-10 impact assessment, ISO/IEC 42001, CUI zero-data-retention, red-team & shadow-AI compliance auditor (JSON or Markdown) |
| `GET /api/v1/contracts/bcp-coop-resilience-audit` | `compliance:read` | Enterprise & GovCon business continuity, COOP, tabletop exercise & mission-essential function (MEF) resilience auditor (JSON or Markdown) |
| `GET /api/v1/contracts/burn-runway-forecast` | `compliance:read` | DCAA monthly CLIN burn-rate, funding runway (months) & FAR 52.232-22 Limitation-of-Funds exhaustion forecaster (JSON or Markdown) |
| `GET /api/v1/contracts/cas-ics-audit` | `compliance:read` | FAR Part 30 Cost Accounting Standards (CAS 401-420), DS-1 Disclosure Statement & FAR 52.216-7 DCAA incurred cost submission (ICS) readiness auditor (JSON or Markdown) |
| `GET /api/v1/contracts/closeout-claims-audit` | `compliance:read` | FAR 4.804 contract closeout, fee-holdback receivables, release of claims & DCMA quick-closeout auditor (JSON or Markdown) |
| `GET /api/v1/contracts/cloud-exit-portability-audit` | `compliance:read` | Enterprise & Federal Cloud Exit-Strategy, DORA Article 28/30 ICT Portability, Vendor Lock-In & Egress Cost-Shock auditor (JSON or Markdown) |
| `GET /api/v1/contracts/cpars-narratives` | `proposals:read` | FAR 15.305 Past Performance & CPARS proposal narrative generator with rebuttal alerts (JSON or Markdown) |
| `GET /api/v1/contracts/cyber-incident-sla-audit` | `compliance:read` | DFARS 252.204-7012 (72-hour DIBNet), CIRCIA/CISA (72-hour incident / 24-hour ransomware), SEC Form 8-K Item 1.05 (4-business-day materiality) & breach notification SLA auditor (JSON or Markdown) |
| `GET /api/v1/contracts/cyber-insurance-liability-audit` | `compliance:read` | Enterprise & GovCon cyber insurance, contractual liability cap & underwriting warranty auditor (JSON or Markdown) |
| `GET /api/v1/contracts/data-rights-ip-audit` | `compliance:read` | FAR 52.227 / DFARS 252.227-7013 & 7014 intellectual property, technical data rights (GPR/LR/RR), pre-award assertions & SBIR data protection auditor (JSON or Markdown) |
| `GET /api/v1/contracts/dcaa-timekeeping-audit` | `compliance:read` | DCAA timekeeping, labor distribution, floor-check & uncompensated overtime (FAR 52.237-10) compliance auditor (JSON or Markdown) |
| `GET /api/v1/contracts/ecfr` | `compliance:read` | Get cached or live-synced eCFR Title 48 (FAR/DFARS) and Title 32 (CMMC/DoD) regulatory structure |
| `GET /api/v1/contracts/esg-sustainability-audit` | `compliance:read` | Enterprise & federal sustainability, GHG carbon accounting (Scope 1/2/3), CSRD/ISSB & FAR Part 23 EPEAT green-IT procurement auditor (JSON or Markdown) |
| `GET /api/v1/contracts/ethics-mandatory-disclosure-audit` | `compliance:read` | FAR 52.203-13 contractor code of business ethics, OIG mandatory disclosure, anti-kickback & FAR 52.209-6 SAM suspension/debarment screening auditor (JSON or Markdown) |
| `GET /api/v1/contracts/evm-dcaa-audit` | `proposals:read` | DCAA provisional indirect wrap-rate, EIA-748 EVM CPI/SPI, and FAR 52.232-22 CLIN funding audit (JSON or Markdown) |
| `GET /api/v1/contracts/export-foci-audit` | `compliance:read` | ITAR / EAR export control (TCP), DFARS 252.204-7012 CUI/SPRS & DCSA FOCI compliance auditor (JSON or Markdown) |
| `GET /api/v1/contracts/federal-register` | `compliance:read` | Live Federal Register FAR/DFARS/CMMC regulatory rule-change watch |
| `GET /api/v1/contracts/finops-cloud-cost-audit` | `compliance:read` | FinOps FOCUS 1.0 cloud-cost allocation, tagging hygiene, commitment utilization (RI/SP/CUD), idle-waste savings & GovCon CLIN chargeback auditor (JSON or Markdown) |
| `GET /api/v1/contracts/gfp-property-audit` | `compliance:read` | DFARS 252.245-7003 / FAR Part 45 Government-furnished property (GFP/CAP) accountability, IUID & DCMA PMSA readiness auditor (JSON or Markdown) |
| `GET /api/v1/contracts/gsa-prc-mfc-pricing-audit` | `compliance:read` | Enterprise & GovCon GSA MAS Price Reductions Clause (GSAR 552.238-81 / PRC), Most-Favored-Customer (MFC), IFF (0.75%) & TDR Commercial Sales Practice pricing auditor (JSON or Markdown) |
| `GET /api/v1/contracts/insider-threat-vetting-audit` | `compliance:read` | Enterprise & GovCon insider threat program, Trusted Workforce 2.0 Continuous Vetting (SEAD 3/4) & privileged offboarding auditor (JSON or Markdown) |
| `GET /api/v1/contracts/labor-clearance-audit` | `compliance:read` | FAR 52.222-41 SCA wage determination, NISPOM/DCSA security clearance (FCL/PCL) & key personnel compliance auditor (JSON or Markdown) |
| `GET /api/v1/contracts/ma-novation-legal-hold-audit` | `compliance:read` | Enterprise & GovCon M&A / novation (FAR 42.1204), divestiture, legal hold (FRCP 37(e)) & litigation ePreservation readiness auditor (JSON or Markdown) |
| `GET /api/v1/contracts/nara-foia-records-governance-audit` | `compliance:read` | Enterprise & Federal Records Management, NARA M-23-07 / 36 CFR 1236, SEC 17a-4 WORM Retention & FOIA / DSR Response SLA auditor (JSON or Markdown) |
| `GET /api/v1/contracts/nispom-fcl-physical-audit` | `compliance:read` | Enterprise & GovCon physical security, NISPOM (32 CFR Part 117) facility clearance (FCL), ICD 705 SCIF & badge-access auditor (JSON or Markdown) |
| `GET /api/v1/contracts/past-performance` | `compliance:read` | List Past Performance & CPARS reference citations |
| `POST /api/v1/contracts/past-performance` | `compliance:write` | Create a Past Performance & CPARS citation |
| `GET /api/v1/contracts/past-performance/match` | `compliance:read` | Match Past Performance citations against an RFP (FAR 15.305) |
| `GET /api/v1/contracts/privacy-data-governance-audit` | `compliance:read` | Enterprise & GovCon privacy, data governance, PIA/SORN, GDPR/CCPA/HIPAA & cross-border data residency auditor (JSON or Markdown) |
| `GET /api/v1/contracts/proposal-boe-pack` | `proposals:read` | Export 1-click Red-Team / DCAA Proposal & BOE Evidence Pack (JSON or Markdown) |
| `GET /api/v1/contracts/renewal-cliff` | `proposals:read` | Contract-cliff revenue at risk, option deadlines, and recompete lead-time alerts |
| `GET /api/v1/contracts/sam-license-trueup-audit` | `compliance:read` | Enterprise & GovCon software asset management (SAM), license true-up, shelfware reclamation & open-source copyleft risk auditor (JSON or Markdown) |
| `GET /api/v1/contracts/sbom-eo14028-assurance-audit` | `compliance:read` | Enterprise & GovCon supply-chain SBOM, EO 14028 / OMB M-22-18 / M-23-16 self-attestation & NIST SSDF software assurance auditor (JSON or Markdown) |
| `GET /api/v1/contracts/scrm-subcontractor-flowdown-audit` | `compliance:read` | Enterprise & GovCon supply-chain SCRM (NIST SP 800-161), subcontractor DFARS 252.204-7012/7019/7020 flow-down, CMMC SPRS & NDAA 889 Tier-1/Tier-2 supplier assurance auditor (JSON or Markdown) |
| `GET /api/v1/contracts/section508-vpat-accessibility-audit` | `compliance:read` | Enterprise & Federal Section 508 (36 CFR Part 1194), WCAG 2.2 AA & VPAT 2.5 / Accessibility Conformance Report (ACR) procurement auditor (JSON or Markdown) |
| `GET /api/v1/contracts/small-business-plan-audit` | `compliance:read` | FAR Part 19 / SBA small business subcontracting plan (ISR/SSR) & socioeconomic goal compliance auditor (JSON or Markdown) |
| `GET /api/v1/contracts/sovereign-cloud-il5-boundary-audit` | `compliance:read` | Enterprise & GovCon sovereign cloud data-residency, FedRAMP High / DoD IL4-IL6 boundary, BYOK/FIPS HSM & ITAR geo-fencing auditor (JSON or Markdown) |
| `GET /api/v1/contracts/subcontractor-audit` | `proposals:read` | DCMA CPSR subcontractor cyber flowdown & FAR 52.219-9 small-business goal audit (JSON or Markdown) |
| `GET /api/v1/contracts/supply-origin-889-audit` | `compliance:read` | Buy American Act (FAR 52.225-1), Trade Agreements Act (FAR 52.225-5), NDAA Section 889 (FAR 52.204-25) & specialty metals supply-chain origin auditor (JSON or Markdown) |
| `GET /api/v1/contracts/teaming-oci-audit` | `proposals:read` | Teaming agreement, FAR 52.219-14 50% workshare limit, SAM.gov exclusion, and FAR 9.5 OCI audit (JSON or Markdown) |
| `GET /api/v1/contracts/tech-debt-fitara-modernization-audit` | `compliance:read` | Enterprise & Federal technical debt, legacy End-of-Support (EoS) application retirement & FITARA / OMB A-11 modernization capital-planning auditor (JSON or Markdown) |
| `GET /api/v1/contracts/transition-clause-audit` | `compliance:read` | Contract transition-in/out milestone, CDRL evidence & mandatory FAR/DFARS clause flowdown auditor (JSON or Markdown) |
| `GET /api/v1/contracts/vehicle-ceiling-audit` | `compliance:read` | GWAC / IDIQ / GSA MAS vehicle ceiling burn, headroom & pending option window auditor (JSON or Markdown) |
| `GET /api/v1/contracts/vendor-tprm-soc2-audit` | `compliance:read` | Enterprise & GovCon vendor third-party risk management (TPRM), SOC 2 Type II bridge-letter, FedRAMP/ISO authorization & sub-processor concentration auditor (JSON or Markdown) |
| `GET /api/v1/contracts/workforce-8140-key-personnel-audit` | `compliance:read` | Enterprise & GovCon DoD 8140 / NICE cyber-workforce certification compliance & contract Key Personnel bench auditor (JSON or Markdown) |
| `GET /api/v1/contracts/wrap-rate-pricing-audit` | `compliance:read` | DCAA indirect wrap-rate, labor margin & FAR 15.403-4 TINA pricing sanity auditor (JSON or Markdown) |
| `GET /api/v1/contracts/zero-trust-m2209-governance-audit` | `compliance:read` | Enterprise & Federal Zero Trust Architecture (OMB M-22-09 / CISA ZTMM 2.0 / DoD Zero Trust FY27) executive governance & pillar maturity auditor (JSON or Markdown) |
| `GET /api/v1/contracts/{kid}/evm` | `compliance:read` | List ANSI/EIA-748 Earned Value Management periods for a contract |
| `POST /api/v1/contracts/{kid}/evm` | `compliance:write` | Record or update an ANSI/EIA-748 EVM reporting period on a contract |
| `GET /api/v1/contracts/{kid}/transition` | `compliance:read` | List Post-Award 30/60/90-day Transition-In milestones for a contract |
| `POST /api/v1/contracts/{kid}/transition` | `compliance:write` | Add a transition-in milestone or seed the 10-step 30/60/90-day federal mobilization checklist |
| `GET /api/v1/dependencies` | `assets:read` | List service dependency edges |
| `POST /api/v1/dependencies` | `assets:write` | Create a service dependency edge |
| `GET /api/v1/dependencies/blast-radius` | `assets:read` | Compute dependency blast radius for an asset or service |
| `DELETE /api/v1/dependencies/{dep_id}` | `assets:write` | Delete a service dependency edge |
| `GET /api/v1/edge-eos` | `edge:read` | BOD 26-02 end-of-support edge devices |
| `GET /api/v1/esign/verify` | `esign:read` | Verify the e-signature chain |
| `POST /api/v1/events/inbound` | `events:write` | Receive an HMAC-signed inbound event |
| `GET /api/v1/evidence/artifacts` | `compliance:read` | List evidence vault artifacts |
| `GET /api/v1/evidence/artifacts/{aid}` | `compliance:read` | Get one evidence vault artifact with links and extracted text |
| `POST /api/v1/evidence/artifacts/{aid}/verify` | `compliance:read` | Verify SHA-256 integrity of a stored evidence artifact |
| `GET /api/v1/evidence/class-c` | `compliance:read` | List guided manual evidence capture items |
| `POST /api/v1/evidence/class-c` | `compliance:write` | Create a guided manual evidence capture item |
| `GET /api/v1/evidence/class-c/reminders` | `compliance:read` | List Due Soon and Overdue manual evidence renewal reminders |
| `GET /api/v1/exec/board-packs` | `exec:read` | List quarterly executive board pack snapshots |
| `POST /api/v1/exec/board-packs` | `exec:write` | Create a quarterly executive board pack snapshot |
| `GET /api/v1/exec/board-packs/{pack_id}` | `exec:read` | Get one executive board pack snapshot with full payload |
| `GET /api/v1/exec/board-risk-register` | `compliance:read` | Unified severity-ranked Enterprise & GovCon Board Risk Register across funding, ceilings, proposals, transitions & OCI (JSON or Markdown) |
| `GET /api/v1/exec/buyer-readiness-dossier` | `compliance:read` | Unified 1-click C-suite Executive Buyer & Audit Readiness Dossier across GovCon, Capture ROI, Vehicle Ceilings, Teaming/OCI & Enterprise TCO (JSON or Markdown) |
| `GET /api/v1/exec/enterprise-certification-pack` | `compliance:read` | Unified Enterprise & GovCon Go-Live Certification Pack & Executive Evidence Manifest across 8 readiness pillars, refreshed for the 3.0.0-beta.1 suite, the Ed25519-signed 5.0.0-beta.1 v5 milestone and the 6.5.0-beta.1 v6 milestone, refreshed for the Ed25519-signed 8.0.0-beta.1 v7 milestone (JSON or Markdown) |
| `GET /api/v1/exec/enterprise-tco-pack` | `compliance:read` | Enterprise tool-consolidation TCO & 3-year ROI proof-pack exporter backed by live instance counts (JSON or Markdown) |
| `GET /api/v1/exec/govcon-scorecard` | `exec:read` | Unified CISO / CFO / Capture Executive Scorecard (JSON or Markdown board brief) |
| `GET /api/v1/exec/personas/{persona}` | `exec:read` | Get live role-tailored persona dashboard tiles |
| `GET /api/v1/exec/roi/presets` | `exec:read` | Get Enterprise ROI & TCO buyer archetypes and 14 consolidated tool categories |
| `GET /api/v1/exec/roi/scenarios` | `exec:read` | List saved Enterprise ROI & TCO scenarios |
| `POST /api/v1/exec/roi/scenarios` | `exec:write` | Model and save an Enterprise ROI & TCO scenario |
| `GET /api/v1/exec/summary` | `exec:read` | Get executive dashboard KPI summary |
| `GET /api/v1/exec/tile-prefs` | `exec:read` | List saved persona tile preferences |
| `POST /api/v1/exec/tile-prefs` | `exec:write` | Save a persona tile pin/hide preference |
| `GET /api/v1/executive/posture` | `assets:read` | Executive Readiness Posture scorecard (0-100) across fleet health, SBOM/OSV vulns, certs, IOCs, cloud outages, and open tickets |
| `GET /api/v1/finance` | `finance:read` | Contracts and budgets |
| `GET /api/v1/findings` | `findings:read` | List findings |
| `POST /api/v1/findings` | `findings:write` | Push scanner findings (bulk) |
| `GET /api/v1/findings/{fid}` | `findings:read` | Get one finding |
| `PATCH /api/v1/findings/{fid}` | `findings:write` | Mark a finding fixed or reopened |
| `GET /api/v1/firewall/exposure-audit` | `compliance:read` | List perimeter vs. host exposure findings |
| `GET /api/v1/host-firewall/inventory` | `compliance:read` | List read-only host firewall inventory |
| `GET /api/v1/host-firewall/rules` | `compliance:read` | List host firewall rules |
| `GET /api/v1/host-firewall/syncs` | `compliance:read` | List host firewall agent sync reports |
| `GET /api/v1/integrations/chatops-itsm/deliveries` | `alerts:read` | List ChatOps/ITSM outbound deliveries and inbound webhook receipts |
| `GET /api/v1/integrations/chatops-itsm/links` | `alerts:read` | List MMIT-to-Jira/PagerDuty sync links |
| `POST /api/v1/integrations/chatops-itsm/pagerduty/webhook/{tid}` | none (public) | Receive an HMAC-verified PagerDuty v3 inbound webhook |
| `GET /api/v1/integrations/chatops-itsm/targets` | `alerts:read` | List ChatOps (Slack/Teams) and ITSM (Jira/PagerDuty) targets (no secrets) |
| `POST /api/v1/integrations/chatops-itsm/targets` | `alerts:write` | Create a ChatOps/ITSM target (disabled by default) |
| `POST /api/v1/integrations/chatops-itsm/targets/{tid}/deliver` | `alerts:write` | Deliver a Slack/Teams alert, create a Jira issue, or send a PagerDuty event |
| `POST /api/v1/integrations/chatops-itsm/targets/{tid}/sync` | `alerts:write` | Sync linked Jira issue statuses or PagerDuty incidents |
| `POST /api/v1/integrations/chatops-itsm/targets/{tid}/test` | `alerts:write` | Run a dry-run or live connection test for a ChatOps/ITSM target |
| `GET /api/v1/integrations/health` | `alerts:read` | List unified health, status, ownership, and latest check results across all 12 MMIT connectors |
| `POST /api/v1/integrations/itential/callback` | `events:write` | Receive an HMAC-signed Itential execution result |
| `GET /api/v1/integrations/itential/config` | `changes:read` | Get Itential integration configuration (off by default) |
| `GET /api/v1/integrations/itential/runs` | `changes:read` | List Itential outbound triggers and inbound evidence callbacks |
| `POST /api/v1/integrations/itential/trigger` | `changes:write` | Trigger an outbound Itential workflow |
| `GET /api/v1/integrations/jira-pagerduty` | `alerts:read` | List Jira Cloud and PagerDuty connector status (no secrets) |
| `GET /api/v1/integrations/jira-pagerduty/items` | `alerts:read` | List synced Jira Cloud issues and PagerDuty incidents |
| `GET /api/v1/integrations/mcp` | `alerts:read` | List configured outbound MCP servers and MCP hub summary (no secrets) |
| `POST /api/v1/integrations/mcp/servers` | `alerts:write` | Register an outbound Streamable-HTTP MCP server (disabled by default) |
| `GET /api/v1/intel/agencies` | `intel:read` | Get federal toptier agency budget authority & outlays from USAspending.gov |
| `GET /api/v1/intel/awards` | `intel:read` | List market intelligence awards |
| `POST /api/v1/intel/awards/import` | `intel:write` | Import normalized awards into market intelligence |
| `GET /api/v1/intel/edgar` | `intel:read` | Get cached or live SEC EDGAR 10-K/10-Q/8-K company filings by ticker |
| `GET /api/v1/intel/entities/{uei}` | `intel:read` | Get entity profile and advisory exclusion status |
| `GET /api/v1/intel/fx-rates` | `intel:read` | Get US Treasury Fiscal Data FX rates of exchange & FMS currency conversion |
| `GET /api/v1/intel/recompetes` | `intel:read` | List expiring recompete awards |
| `GET /api/v1/intel/watch` | `intel:read` | List market intelligence watchlist entries |
| `POST /api/v1/intel/watch` | `intel:write` | Add competitor, partner, or agency to watchlist |
| `GET /api/v1/inventory` | `inventory:read` | Hardware inventory |
| `GET /api/v1/ipam/subnets` | `ipam:read` | List subnets |
| `GET /api/v1/kb` | `kb:read` | List knowledge base articles |
| `GET /api/v1/library/items` | `library:read` | List proposal content library items |
| `POST /api/v1/library/items` | `library:write` | Create a proposal content library item |
| `GET /api/v1/library/items/{iid}` | `library:read` | Get a proposal content library item with version history |
| `GET /api/v1/library/key-personnel` | `library:read` | List proposed key personnel assignments |
| `POST /api/v1/library/key-personnel` | `library:write` | Assign key personnel to an opportunity |
| `GET /api/v1/library/lcat-match` | `library:read` | Run LCAT qualification match report |
| `GET /api/v1/library/past-performance` | `library:read` | Search past performance references |
| `POST /api/v1/library/past-performance` | `library:write` | Create a past performance reference |
| `GET /api/v1/licenses` | `licenses:read` | License use per product |
| `GET /api/v1/lifecycle` | `inventory:read` | List asset lifecycle and end-of-life status |
| `GET /api/v1/mcp` | none (public) | Get the optional MMIT MCP server capability manifest |
| `POST /api/v1/mcp` | none (public) | Invoke the optional token-scoped read-only MMIT MCP JSON-RPC 2.0 endpoint |
| `GET /api/v1/metrics/prometheus` | `assets:read` | Export org-scoped fleet metrics in Prometheus OpenMetrics text format |
| `GET /api/v1/netbox/devices` | `inventory:read` | List NetBox devices |
| `GET /api/v1/netbox/prefixes` | `ipam:read` | List NetBox IPAM prefixes |
| `GET /api/v1/netbox/sites` | `inventory:read` | List NetBox sites |
| `GET /api/v1/netcfg/{aid}/security-diff` | `assets:read` | Analyze security-relevant network config drift between two versions |
| `POST /api/v1/network/aaa-radius-tacacs/audit` | `compliance:read` | Audit network AAA, TACACS+, RADIUS/RadSec & 802.1X policy servers (NIST IA-2/AC-2 / DISA STIG) |
| `POST /api/v1/network/ad-ldaps-kerberos-perimeter/audit` | `compliance:read` | Audit Tier-0 AD Domain Controller network perimeter for LDAP/389 block, no DC internet, PAW-only & SMB signing |
| `POST /api/v1/network/adc-loadbalancer/audit` | `compliance:read` | Audit load balancer, ADC & reverse-proxy TLS, persistence cookie & backend security (NIST 800-52r2 / PCI-DSS 4.0) |
| `POST /api/v1/network/ai-gpu-cluster-egress-isolation/audit` | `compliance:read` | Audit AI/ML GPU inference clusters for zero direct internet egress, private registries, prompt-DLP & SSRF block |
| `POST /api/v1/network/ai-llm-mcp-egress-gateway/audit` | `compliance:read` | Audit AI/LLM inference & MCP egress gateway micro-perimeter against NIST AI RMF & OWASP LLM Top 10 |
| `POST /api/v1/network/ai-rdma-rocev2-fabric/audit` | `compliance:read` | Audit AI / HPC Data-Center RDMA (RoCEv2) & InfiniBand fabric security against NIST SC-7/SC-8/SC-5 |
| `POST /api/v1/network/anycast-gslb-resilience/audit` | `compliance:read` | Audit GSLB, Anycast BGP/DNS Failover & Multi-Region Edge Resilience (NIST CP-10 / SC-5) |
| `POST /api/v1/network/api-gateway-mtls/audit` | `compliance:read` | Audit API Gateway mTLS, OAuth2/JWT & Rate Limiting (NIST SP 800-204B / OWASP API) |
| `POST /api/v1/network/api-gateway-waf-owasp/audit` | `compliance:read` | Audit API gateways & WAFs against OWASP API Top 10 (2023) & PCI-DSS 4.0 Req 6.4.2 |
| `POST /api/v1/network/appid-l7-identity-firewall/audit` | `compliance:read` | Audit NGFW Layer-7 App-ID, User-ID/SGT identity binding & evasive app blocking against CISA ZTMM |
| `POST /api/v1/network/artifact-registry-supply-chain-egress/audit` | `compliance:read` | Audit build and prod VPCs for internal-proxy-only package pulls, Cosign/SBOM gates, TLS 1.3 private registry & blocked tunnels |
| `POST /api/v1/network/attack-path-lateral/analyze` | `compliance:read` | Firewall zone & east-west transitive attack-path / lateral-movement graph analyzer with Mermaid export |
| `POST /api/v1/network/b2b-vendor-extranet-vpn/audit` | `compliance:read` | Audit third-party B2B partner VPNs for dedicated VRF/DMZ, /32 scoping, IKEv2 AES-256-GCM & 90d recertification |
| `POST /api/v1/network/backup-airgap-vault-isolation/audit` | `compliance:read` | Audit immutable backup cyber-vaults for pull-only replication, zero prod inbound, non-AD auth & <=90d restore drills |
| `POST /api/v1/network/bastion-jumpbox-pam-session/audit` | `compliance:read` | Audit PAM bastions for zero direct SSH/RDP, JIT ephemeral creds, immutable recording & break-glass |
| `POST /api/v1/network/bgp-flowspec-rtbh-ddos/audit` | `compliance:read` | Audit BGP FlowSpec, RFC 7999 RTBH & volumetric DDoS scrubbing edges against RFC 8955 & CISA DDoS guidance |
| `POST /api/v1/network/bgp-route-leak-rpki-guard/audit` | `compliance:read` | Audit eBGP peer inventories for RPKI ROV, IRR prefix filters, max-prefix limits & MANRS compliance |
| `POST /api/v1/network/bgp-routing/audit` | `compliance:read` | Audit multi-vendor BGP & routing security against RFC 7454, NIST SP 800-189 & MANRS |
| `POST /api/v1/network/bgp-rpki-manrs/audit` | `compliance:read` | Audit BGP RPKI Route Origin Validation (ROV) & MANRS Peering Security (RFC 6811 / NIST SP 800-189) |
| `POST /api/v1/network/bmc-idrac-ilo-ipmi-oob-hardening/audit` | `compliance:read` | Audit server BMC/iDRAC/iLO OOB networks for dedicated PAM-only VLAN isolation, disabled IPMI cipher-0, Redfish TLS 1.3 & SIEM logs |
| `POST /api/v1/network/bms-bacnet-hvac-badge-vlan/audit` | `compliance:read` | Audit smart-building BMS/HVAC/badge networks for non-routable VLAN isolation, JIT PAM vendor access & PoE MAC-pinning |
| `POST /api/v1/network/bms-pacs-poe-isolation/audit` | `compliance:read` | Audit Smart-Building BMS, PACS/CCTV & PoE campus network isolation against NIST PE-3 & SC-7 |
| `POST /api/v1/network/branch-cellular-starlink-failover/audit` | `compliance:read` | Audit branch 5G/LTE & LEO satellite backup WANs for IPsec overlay, SIM/APN lock & 90d failover drills |
| `POST /api/v1/network/branch-physsec-cctv-badge-vlan/audit` | `compliance:read` | Audit IP CCTV, badge PACS & exterior PoE networks for isolated VLANs, 802.1X/MACsec & TLS VMS streams |
| `POST /api/v1/network/branch-pos-pci-segmentation/audit` | `compliance:read` | Audit micro-branch & retail/POS Cardholder Data Environment (CDE) segmentation against PCI-DSS 4.0 Req 1 & 10 |
| `POST /api/v1/network/cache-redis-memcached-perimeter/audit` | `compliance:read` | Audit Redis/Valkey/Memcached clusters for private binding, no UDP/11211, wire TLS 1.2+ & ACL auth |
| `POST /api/v1/network/campus-8021x-eaptls-nac-quarantine/audit` | `compliance:read` | Audit campus access switches for 802.1X EAP-TLS closed-mode, EDR CoA Quarantine VLAN, DHCP Snooping/DAI & shut unused ports |
| `POST /api/v1/network/campus-nac-8021x-mab/audit` | `compliance:read` | Audit campus switches for 802.1X closed-mode NAC, MAB quarantine, DHCP Snooping/DAI & port security |
| `POST /api/v1/network/cdn-cache-poisoning-origin-shield/audit` | `compliance:read` | Audit CDN distributions for stripped unkeyed headers, HTTP smuggling normalization, Origin Shield mTLS pinning & auth no-store rules |
| `POST /api/v1/network/cdn-edge-bot-ddos-waf/audit` | `compliance:read` | Audit CDN edge distributions for origin IP lock, origin mTLS, bot rate-limiting & blocking L7 WAF |
| `POST /api/v1/network/cdn-edge-bot-shield/audit` | `compliance:read` | Audit CDN edge WAF, bot management & origin-shield lockdown (NIST SC-5/SC-7) |
| `POST /api/v1/network/cert-tls-fleet-radar/analyze` | `compliance:read` | Firewall & network TLS/IPsec certificate fleet expiry, weak-crypto & auto-renewal readiness radar |
| `POST /api/v1/network/cgnat-nat64-carrier/audit` | `compliance:read` | Audit Carrier-Grade NAT (CGNAT / NAT64 / DNS64) & subscriber attribution configs against RFC 6888 & NIST AU-3 |
| `POST /api/v1/network/change-blast-radius/audit` | `compliance:read` | Audit proposed firewall/network config diff for blast radius, regressions & CAB risk (NIST CM-3/CM-4) |
| `POST /api/v1/network/change-blast-radius/simulate` | `compliance:read` | Pre-change firewall rule & routing blast-radius regression simulator with automated CAB Go/No-Go gating |
| `POST /api/v1/network/cicd-runner-egress-firewall/audit` | `compliance:read` | Audit CI/CD build runners for ephemeral VPC isolation, FQDN egress allowlists, PR lateral block & PrivateLink HSM |
| `POST /api/v1/network/ciso-scorecard/audit` | `compliance:read` | Unified multi-vendor Firewall & Network CISO Executive Scorecard across all 6 posture auditors |
| `POST /api/v1/network/cloud-egress-finops-waste/audit` | `compliance:read` | Audit cloud network egress FinOps for idle NAT/EIPs, Storage Gateway endpoints, <=20% cross-AZ & anomaly alerts |
| `POST /api/v1/network/cloud-egress-fqdn-nat-gateway/audit` | `compliance:read` | Audit cloud egress firewalls, FQDN-allowlist NAT gateways & C2 exfiltration prevention against CISA Cloud TRA |
| `POST /api/v1/network/cloud-egress-nat-privatelink/audit` | `compliance:read` | Audit AWS/Azure/GCP VPC egress for direct IGW exposure, PrivateLink/Private Endpoints, FQDN FW & Flow Logs |
| `POST /api/v1/network/cloud-imds-ssrf-egress-guard/audit` | `compliance:read` | Audit cloud compute and Kubernetes workloads for IMDSv2 hop-limit=1, pod metadata blocks, WAF SSRF & VPC-endpoint IAM keys |
| `POST /api/v1/network/cloud-nat-egress-ip-reputation/audit` | `compliance:read` | Audit cloud NAT egress pools for prod/dev IP separation, RBL reputation monitoring, SMTP/25 blocks & host Flow Log mapping |
| `POST /api/v1/network/cloud-privatelink-vpc-service-controls/audit` | `compliance:read` | Audit cloud data perimeters for PrivateLink/Private Endpoints, org-tenant policy locks, blocked public PaaS & private DNS |
| `POST /api/v1/network/cloud-tgw-vwan-inspection/audit` | `compliance:read` | Audit AWS Transit Gateway and Azure vWAN hubs for spoke-to-spoke inspection, symmetric AZ routing & zero bypass peering |
| `POST /api/v1/network/cloud-transit-peering/audit` | `compliance:read` | Audit AWS TGW, Azure Virtual WAN & VPC peering attachments for transitive route leaks & uninspected egress |
| `POST /api/v1/network/cloud-vpc-sg/audit` | `compliance:read` | Audit multi-cloud VPC, Security Group, NACL & NSG firewall posture against CIS Cloud & NIST SC-7 |
| `POST /api/v1/network/cnsa2-network-pqc-migration/audit` | `compliance:read` | Audit network hardware fleets for NSA CNSA 2.0 ML-KEM-1024 hybrid TLS/IKEv2, RFC 8784 PPK & FIPS 140-3 readiness |
| `POST /api/v1/network/compliance-evidence-packager/generate` | `compliance:read` | Generate SHA-256-fingerprinted FedRAMP/CMMC/PCI-DSS network auditor evidence bundle |
| `POST /api/v1/network/compliance-poam-crosswalk/generate` | `compliance:read` | 100-Domain Multi-Framework Network Compliance Crosswalk & Automated FedRAMP/CMMC POA&M Generator |
| `GET /api/v1/network/compliance/evidence-bundle` | `compliance:read` | Generate unified CMMC L2 & FedRAMP network/firewall compliance evidence bundle with POA&M items |
| `POST /api/v1/network/config-backup-dr/audit` | `compliance:read` | Audit network config backup, golden-baseline drift & ransomware recovery (NIST CP-9/CM-2) |
| `POST /api/v1/network/cross-domain-data-diode/audit` | `compliance:read` | Audit Cross-Domain Solution (CDS), Unidirectional Data Diode & Air-Gap transfer configs against NSA RTB & NIST SC-7 |
| `POST /api/v1/network/db-wire-tls-private-subnet/audit` | `compliance:read` | Audit database perimeters for private-subnet isolation, wire TLS 1.2+/mTLS, app-tier SG & JIT PAM bastion |
| `POST /api/v1/network/dc-evpn-vxlan-vtep-isolation/audit` | `compliance:read` | Audit data center EVPN-VXLAN fabrics for BGP TCP-AO/MD5 auth, VTEP loopback ACLs, inter-VRF NGFW inspection & BUM storm control |
| `POST /api/v1/network/dci-multisite-stretch/audit` | `compliance:read` | Audit Data-Center Interconnect (DCI) & multi-site EVPN/VXLAN stretch security against RFC 9014 |
| `POST /api/v1/network/ddos-protection/audit` | `compliance:read` | Audit multi-vendor firewall DDoS, zone-protection & flood rate-limiting against NIST SP 800-53 SC-5 |
| `POST /api/v1/network/ddos-rate-limit-scrubbing/audit` | `compliance:read` | Audit perimeter DDoS SYN-cookie, UDP amplification rate-limiting, BGP FlowSpec & scrubbing capacity |
| `POST /api/v1/network/deception-honeypot/audit` | `compliance:read` | Audit Network Deception, Canary Tokens & Internal Honeypot Containment (MITRE Engage / NIST SC-26) |
| `POST /api/v1/network/dhcp-ipam-security/audit` | `compliance:read` | Audit DHCP Snooping, IPAM, DAI, IP Source Guard & IPv6 RA-Guard (NIST SC-7 / RFC 6105) |
| `POST /api/v1/network/dhcp-snooping-arp-ndp-spoof/audit` | `compliance:read` | Audit access VLANs for DHCP Snooping, Dynamic ARP Inspection, IP Source Guard & IPv6 SAVI |
| `POST /api/v1/network/dns-egress/audit` | `compliance:read` | Audit multi-vendor DNS security, DoT/DoH & egress filtering against CISA Protective DNS & NIST SP 800-81-2 |
| `POST /api/v1/network/dns-exfiltration-dga-tunneling/audit` | `compliance:read` | Audit Protective DNS for tunneling entropy blocks, DGA sinkholing, NRD <30d & UDP/53/DoH blocking |
| `POST /api/v1/network/dns-rpz-split-horizon-axfr/audit` | `compliance:read` | Audit enterprise DNS planes for Protective DNS RPZ sinkholing, split-horizon separation, TSIG-locked AXFR & SIEM query logs |
| `POST /api/v1/network/dns-rpz-tunneling-defense/audit` | `compliance:read` | Audit DNS firewall RPZ sinkholing, DGA/DNS-tunneling defense & RRL against CISA Protective DNS |
| `POST /api/v1/network/dns-security-dnssec-rpz/audit` | `compliance:read` | Audit enterprise DNS resolvers for open recursion, DNSSEC validation, RPZ sinkholes & TSIG AXFR |
| `POST /api/v1/network/dnssec-zone-security/audit` | `compliance:read` | Audit authoritative DNS, DNSSEC, TSIG zone-transfer & RRL security (NIST SP 800-81-2) |
| `POST /api/v1/network/dr-gslb-anycast-bgp-failover/audit` | `compliance:read` | Audit DR site pairs for sub-60s GSLB health probes, RPKI BGP readiness, firewall policy sync & 90-day failover drills |
| `POST /api/v1/network/ebpf-cilium-runtime/audit` | `compliance:read` | Audit Cloud-Native eBPF / Cilium Host-Firewall & Tetragon runtime network security against NIST SP 800-190 |
| `POST /api/v1/network/ebpf-runtime-container-network-guard/audit` | `compliance:read` | Audit Kubernetes/container clusters for eBPF L7 identity policies, kernel reverse-shell blocks, denied hostNetwork & FQDN egress |
| `POST /api/v1/network/edge-waf-ato-credential-stuffing/audit` | `compliance:read` | Audit edge WAF properties for auth rate-limiting & bot scoring, leaked-credential blocks, ASN velocity & strict origin-IP cloaking |
| `POST /api/v1/network/edr-xdr-network-containment/audit` | `compliance:read` | Audit EDR/XDR-to-NGFW quarantine pipelines for <=60s SLA, mTLS/HMAC auth, DC safelists & rollback drills |
| `POST /api/v1/network/egress-dlp-c2-beaconing/audit` | `compliance:read` | Audit outbound egress zones for NIST SC-7(5) default-deny, DoH/Tor bypass, C2 EDL sinkhole & DLP |
| `POST /api/v1/network/email-gateway-dmarc/audit` | `compliance:read` | Audit Secure Email Gateway, DMARC/SPF/DKIM, MTA-STS & DANE (CISA BOD 18-01) |
| `POST /api/v1/network/email-gateway-smtp-tls-dmarc/audit` | `compliance:read` | Audit perimeter email gateways for DMARC p=reject, MTA-STS, DANE, DKIM-2048 & open-relay blocking |
| `POST /api/v1/network/encrypted-dns-doh-ech/audit` | `compliance:read` | Audit Encrypted DNS (DoH/DoT/DoQ) & TLS Encrypted Client Hello (ECH) egress visibility controls against NSA/CISA & NIST SC-7 |
| `POST /api/v1/network/enterprise-posture/audit` | `compliance:read` | Unified 25-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index |
| `POST /api/v1/network/enterprise-wifi-8021x-wips/audit` | `compliance:read` | Audit enterprise wireless SSIDs for WPA3-Enterprise/802.1X EAP-TLS, 802.11w PMF, WIPS & guest isolation |
| `POST /api/v1/network/erp-sap-financial-enclave/audit` | `compliance:read` | Audit SOX financial ERP enclaves for dedicated zone, SNC/TLS RFC encryption, zero internet, DMZ MFT & PAM bastion |
| `POST /api/v1/network/evpn-vxlan-fabric/audit` | `compliance:read` | Audit data-center spine-leaf, EVPN-VXLAN & overlay fabric security (NIST SC-7/SC-8 / RFC 7432) |
| `POST /api/v1/network/executive-boardroom-scorecard/generate` | `compliance:read` | CISO & Boardroom 100-Domain Enterprise Network Security Executive Scorecard across 8 risk categories |
| `POST /api/v1/network/firewall-change-governance-cab/audit` | `compliance:read` | Audit firewall rule pushes for ITSM/CAB tickets, SoD, temp-rule expiry & pre-change risk gates |
| `POST /api/v1/network/gnmi-netconf-telemetry/audit` | `compliance:read` | Audit model-driven streaming telemetry (gNMI / gRPC) & NETCONF/RESTCONF security against RFC 6242/8040/8341 |
| `POST /api/v1/network/govcloud-privatelink-interconnect/audit` | `compliance:read` | Audit GovCloud PrivateLink, Direct Connect & ExpressRoute interconnect security against FedRAMP High |
| `POST /api/v1/network/graphql-grpc-schema-waf/audit` | `compliance:read` | Audit API gateways for positive OpenAPI/Protobuf schema WAF, GraphQL depth caps, BOLA rate limits & gRPC mTLS |
| `POST /api/v1/network/guest-byod-captive-isolation/audit` | `compliance:read` | Audit guest/BYOD enclaves for L2 client isolation, RFC 1918 blocking, HTTPS portal & SMTP/SMB blocks |
| `POST /api/v1/network/ha-dr/audit` | `compliance:read` | Audit multi-vendor firewall HA/failover/VRRP/HSRP readiness against NIST SP 800-34 & CP-10 |
| `POST /api/v1/network/ha-firmware-cve-lifecycle/audit` | `compliance:read` | Audit firewall fleet for CISA KEV CVEs, EoL firmware/hardware, HA sync & golden backup freshness |
| `POST /api/v1/network/healthcare-iomt-medical-vlan/audit` | `compliance:read` | Audit clinical IoMT VLANs for isolation, HL7/DICOM TLS, inline IPS virtual-patching & zero lateral SMB/RDP |
| `POST /api/v1/network/hsm-kms-transport/audit` | `compliance:read` | Audit Network-Attached HSM & KMS transport configs against FIPS 140-3 L3 & NIST SP 800-57 |
| `POST /api/v1/network/hw-secure-boot-firmware/audit` | `compliance:read` | Audit network hardware Secure-Boot, TPM/TAM root-of-trust & firmware integrity against NIST SP 800-193 |
| `POST /api/v1/network/icap-dlp-web-proxy-inspection/audit` | `compliance:read` | Audit SWG/ICAP DLP egress proxies for TLS upload scanning, personal cloud blocks, archive flags & fail-closed CUI zones |
| `POST /api/v1/network/idp-sso-radius-proxy-perimeter/audit` | `compliance:read` | Audit IdP/SSO/RADIUS proxy edges for DMZ WAF rate limits, legacy auth block, RadSec TLS & cert expiry |
| `POST /api/v1/network/igp-ospf-isis-security/audit` | `compliance:read` | Audit OSPF & IS-IS Interior Gateway Protocol (IGP) Routing Security (NIST SP 800-189 / DISA STIG) |
| `GET /api/v1/network/intel/asn` | `compliance:read` | Look up BGP ASN holder and announced prefixes via RIPEstat |
| `GET /api/v1/network/intel/bgp-origin-audit` | `compliance:read` | Run 1-click BGP Route-Hijack & MANRS / NIST SP 800-189 origin audit |
| `GET /api/v1/network/intel/cloud-edl` | `compliance:read` | Export vendor-native Official Cloud Egress Allowlist EDL (AWS, GCP, Cloudflare, GitHub) |
| `GET /api/v1/network/intel/cloud-match` | `compliance:read` | Match IP or CIDR against official AWS, Google Cloud, and Cloudflare prefix feeds |
| `GET /api/v1/network/intel/domain-posture` | `compliance:read` | Evaluate domain and email security posture (DNSSEC, CAA, SPF, DMARC, MTA-STS, CISA BOD 18-01) |
| `GET /api/v1/network/intel/edl` | `compliance:read` | Export vendor-native Firewall External Dynamic List (EDL) or CLI blocklist |
| `GET /api/v1/network/intel/github-release` | `compliance:read` | Look up latest GitHub Public Release and compare installed firmware/software version |
| `GET /api/v1/network/intel/http-headers` | `compliance:read` | Audit HTTPS security headers against OWASP baseline (HSTS, CSP, XFO, XCTO, Referrer, Permissions) |
| `POST /api/v1/network/intel/ioc-sync` | `compliance:read` | Sync abuse.ch ThreatFox and URLhaus IOC feeds into local SQLite cache |
| `GET /api/v1/network/intel/ipinfo` | `compliance:read` | Look up IP geolocation, ASN, and anycast status via IPinfo |
| `GET /api/v1/network/intel/mitre-attack` | `compliance:read` | Evaluate MITRE ATT&CK network/perimeter defense coverage with opt-in STIX 2.1 catalog sync |
| `GET /api/v1/network/intel/peeringdb` | `compliance:read` | Look up PeeringDB ASN, IXP presence, and peering policy |
| `GET /api/v1/network/intel/perimeter-audit` | `compliance:read` | Run 1-click unified external perimeter audit (CISA BOD 18-01 + NIST SP 800-52 Rev 2 + OWASP + Cloud Edge) |
| `POST /api/v1/network/intel/perimeter-batch` | `compliance:read` | Run batch external perimeter audit across up to 10 domains |
| `GET /api/v1/network/intel/perimeter-scoreboard` | `compliance:read` | Rank all cached external domains worst-first with fleet federal-readiness KPIs |
| `POST /api/v1/network/intel/public-blocklist-sync` | `compliance:read` | Sync zero-key public firewall blocklists (Spamhaus DROP, Tor Exits, Emerging Threats, CINSscore) into EDL cache |
| `GET /api/v1/network/intel/rdap` | `compliance:read` | Look up authoritative RIR IP ownership via RDAP |
| `GET /api/v1/network/intel/rpki` | `compliance:read` | Validate BGP ASN and prefix against RPKI ROAs (RIPEstat) |
| `GET /api/v1/network/intel/summary` | `compliance:read` | Executive rollup of all cached Network & Cyber Intelligence posture metrics |
| `GET /api/v1/network/intel/tls-audit` | `compliance:read` | Audit TLS protocol version, cipher suite, and certificate chain against NIST SP 800-52 Rev 2 |
| `GET /api/v1/network/intel/urlscan` | `compliance:read` | Query zero-key urlscan.io public domain sightings, observed IPs, and ASNs |
| `POST /api/v1/network/iot-nac-profiling/audit` | `compliance:read` | Audit IoT, BMS & medical-device profiling, VLAN isolation & NAC quarantine (NIST SP 800-213) |
| `POST /api/v1/network/ips-ids-signature-tuning/audit` | `compliance:read` | Audit NGFW IPS/IDS inline block mode, <=24h signature currency, bypass exceptions & fail-open alerts |
| `POST /api/v1/network/ips-threat-prev/audit` | `compliance:read` | Audit NGFW IDS/IPS, threat-prevention & C2 DNS sinkhole posture (NIST SI-3/SI-4 / PCI-DSS 4.0) |
| `POST /api/v1/network/ipv6-dual-stack-parity/audit` | `compliance:read` | Audit dual-stack interfaces for IPv4/IPv6 firewall parity, RA-Guard, DHCPv6-Guard & transition tunnels |
| `POST /api/v1/network/ipv6-dualstack/audit` | `compliance:read` | Audit IPv6 & dual-stack firewall security against OMB M-21-07, NIST SP 800-119 & RFC 4890 |
| `POST /api/v1/network/ipv6-ra-guard-ndp-hardening/audit` | `compliance:read` | Audit L2/L3 switches for IPv6 RA-Guard, DHCPv6-Guard, NDP cache rate limits & RH0 extension-header drops |
| `POST /api/v1/network/ipv6-transition-tunnel/audit` | `compliance:read` | Audit IPv6 transition tunneling (6to4/Teredo/ISATAP) & extension-header filtering against RFC 6169/9098 |
| `GET /api/v1/network/junos/certs` | `inventory:read` | Junos PKI certificates |
| `GET /api/v1/network/junos/eol` | `inventory:read` | Junos software end-of-support status |
| `GET /api/v1/network/junos/logs` | `inventory:read` | Collected Junos logs |
| `GET /api/v1/network/junos/logs/convert` | `inventory:read` | Convert collected Junos logs to CEF, RFC 5424, JSON, or CSV |
| `POST /api/v1/network/k8s-cni-networkpolicy/audit` | `compliance:read` | Audit Kubernetes CNI NetworkPolicies, default-deny pod rules & IMDS blocking against NSA/CISA guidance |
| `POST /api/v1/network/k8s-egress-fqdn-cilium-policy/audit` | `compliance:read` | Audit Kubernetes clusters for default-deny pod egress, L7 FQDN allowlists, IMDSv2 block & NodePort hygiene |
| `POST /api/v1/network/k8s-gateway-api-ingress/audit` | `compliance:read` | Audit Kubernetes Gateway API, Ingress Controller & Service-Mesh edge security against NIST SP 800-190 |
| `POST /api/v1/network/k8s-ingress-gateway-api-tls-waf/audit` | `compliance:read` | Audit Kubernetes Ingress & Gateway API controllers for TLS 1.3 cert-manager rotation, pod mTLS, L7 WAF/rate-limits & ReferenceGrants |
| `POST /api/v1/network/k8s-netpol-mesh/audit` | `compliance:read` | Audit Kubernetes NetworkPolicy, Ingress TLS & Service-Mesh mTLS against NSA/CISA K8s & NIST SP 800-204 |
| `POST /api/v1/network/kafka-event-bus-mtls-isolation/audit` | `compliance:read` | Audit Kafka/event-bus clusters for disabled PLAINTEXT, mTLS/SASL-SHA512, controller isolation & PrivateLink |
| `POST /api/v1/network/l2-nac/audit` | `compliance:read` | Audit multi-vendor L2 switch, 802.1X NAC & VLAN hopping security against DISA STIG L2S |
| `POST /api/v1/network/l2-stp-pim-storm-control/audit` | `compliance:read` | Audit Layer-2 switches for native VLAN 1, DTP, STP BPDU/Root Guard, storm control & unused ports |
| `POST /api/v1/network/load-balancer-tls-waf-vip/audit` | `compliance:read` | Audit ADC/LB VIPs (F5/NetScaler/ALB) for TLS 1.2+/1.3, backend TLS re-encryption, HSTS & WAF |
| `POST /api/v1/network/ma-untrusted-interconnect-quarantine/audit` | `compliance:read` | Audit M&A/divestiture network bridges for Quarantine VRF/DMZ, zero flat AD/RFC 1918 routing, NAT+IPS+DLP & sunset TTLs |
| `POST /api/v1/network/macsec-link-encryption/audit` | `compliance:read` | Audit IEEE 802.1AE MACsec L2 Link Encryption & MKA (NIST SC-8 / NSA CSfC) |
| `POST /api/v1/network/mainframe-tn3270-mq-enclave/audit` | `compliance:read` | Audit Tier-0 z/OS mainframe enclaves for mandatory AT-TLS, dedicated firewall zone, IBM MQ mTLS/CHLAUTH & PAM TSO/RACF |
| `POST /api/v1/network/mft-sftp-as2-gateway/audit` | `compliance:read` | Audit MFT/SFTP/AS2 perimeter gateways for DMZ proxy, zero cleartext FTP, key/cert auth, ICAP DLP & <=24h patch SLA |
| `POST /api/v1/network/mgmt-plane-snmp-netconf/audit` | `compliance:read` | Audit network device management plane (SNMPv3 authPriv, TACACS+/RADIUS AAA, SSHv2 & NETCONF TLS) |
| `POST /api/v1/network/mgmt-plane/audit` | `compliance:read` | Audit network device management-plane, SNMPv3, NTP auth & OOB hardening against DISA STIG & NIST CM-7/AU-8 |
| `POST /api/v1/network/microseg-east-west/audit` | `compliance:read` | Audit east-west microsegmentation & zero-trust lateral-movement policy (NIST SP 800-207 / CISA ZTMM) |
| `POST /api/v1/network/microsegmentation-east-west/audit` | `compliance:read` | Audit DC microsegmentation (NSX-T/Illumio/ACI) for default-deny, flat VLANs & lateral ports |
| `POST /api/v1/network/microsegmentation-host-firewall/audit` | `compliance:read` | Audit east-west workload microsegmentation & host-firewall policies against NIST 800-207 & CISA ZTMM |
| `POST /api/v1/network/mpls-l3vpn-vrf-route-leak-isolation/audit` | `compliance:read` | Audit MPLS/L3VPN WAN edges for strict VRF Route-Target filtering, CE-PE BGP TCP-AO/MD5 & max-prefix, IPsec overlay & zero cross-VRF leaks |
| `POST /api/v1/network/mpls-vrf-l3vpn/audit` | `compliance:read` | Audit MPLS L3VPN, VRF-Lite Route-Leaking & PE-CE Isolation (NIST SC-7 / RFC 4364) |
| `POST /api/v1/network/multi-cloud-fw-policy-parity/audit` | `compliance:read` | Audit AWS/Azure/GCP/on-prem firewall policy parity, <=24h EDL sync, uniform TLS & unified SIEM schema |
| `POST /api/v1/network/multicast-pim-igmp/audit` | `compliance:read` | Audit IP Multicast, PIM-SM/SSM & IGMP Snooping Security (NIST SP 800-189 / DISA Router STIG) |
| `POST /api/v1/network/nac-8021x-mab-quarantine/audit` | `compliance:read` | Audit enterprise NAC, IEEE 802.1X EAP-TLS, MAB spoofing defense & quarantine VLANs against NIST 800-207 |
| `POST /api/v1/network/nas-backup-repo-ransomware-isolation/audit` | `compliance:read` | Audit Veeam/Rubrik/NAS backup planes for non-AD isolated VLANs, blocked user SMB/RDP/SSH, immutable mTLS vaults & dual-custody PAM |
| `POST /api/v1/network/nat-exposure/audit` | `compliance:read` | Audit multi-vendor NAT/VIP port-forwarding configs against CISA BOD 23-02 |
| `POST /api/v1/network/nat-policy-optimization/analyze` | `compliance:read` | Analyze firewall/NAT rulebases for zero-hit stale rules, expired exceptions, shadowed duplicates & missing CAB tickets |
| `POST /api/v1/network/nat-pool-session-dos/audit` | `compliance:read` | Audit firewall NAT pool exhaustion, RFC 6056 port randomization & session-table DoS resilience |
| `GET /api/v1/network/nat-route-audit` | `compliance:read` | List cross-vendor NAT, static route, and asymmetric routing audit findings |
| `POST /api/v1/network/net-dr-golden-rollback/audit` | `compliance:read` | Audit network DR, automated commit-confirmed rollback & golden-baseline attestation against NIST SP 800-34 |
| `POST /api/v1/network/netdevops-gitops-security/audit` | `compliance:read` | Audit Network Automation, IaC/GitOps & NetDevOps Pipeline Security (NIST SP 800-53 CM-3) |
| `POST /api/v1/network/netflow-ndr/audit` | `compliance:read` | Audit network telemetry, NetFlow/IPFIX, sFlow, SPAN/TAP & NDR sensor readiness (OMB M-21-31 / NIST SI-4) |
| `POST /api/v1/network/netops-gitops-drift-guard/audit` | `compliance:read` | Audit NetOps IaC pipelines for zero hardcoded secrets, auto drift reconciliation & signed commits |
| `POST /api/v1/network/ntp-ptp-time-integrity/audit` | `compliance:read` | Audit enterprise NTP/NTS/PTP time sync for cryptographic auth, >=3 sources, <=100ms drift & mode-6 |
| `POST /api/v1/network/ntp-time-security/audit` | `compliance:read` | Audit NTP, NTS & network time-synchronization security (NIST AU-8 / RFC 8915) |
| `POST /api/v1/network/object-hygiene/audit` | `compliance:read` | Audit unused, duplicate, and overly broad firewall address/service objects across vendors |
| `POST /api/v1/network/observability-otel-metrics-perimeter/audit` | `compliance:read` | Audit OTel/Prometheus/Grafana pipelines for zero unauth public UI, collector mTLS, scrape VLAN & PII redaction |
| `POST /api/v1/network/oob-bastion-console/audit` | `compliance:read` | Audit OOB console server, BMC/IPMI VLAN & SSH bastion network security (NIST AC-17 / STIG) |
| `POST /api/v1/network/oob-bmc-console-airgap/audit` | `compliance:read` | Audit OOB console, BMC/iDRAC/iLO & management-plane air-gap isolation and MFA bastion controls |
| `POST /api/v1/network/oob-console-bmc-security/audit` | `compliance:read` | Audit out-of-band (OOB) management networks, serial consoles & BMC/iDRAC/iLO isolation against NIST SC-7 & CISA OOB |
| `POST /api/v1/network/optical-dwdm-layer1/audit` | `compliance:read` | Audit Optical DWDM / OTN Layer-1 Transport Encryption & Fiber-Tap Security (NIST SC-8 / CSfC) |
| `POST /api/v1/network/ot-ics-purdue-zone/audit` | `compliance:read` | Audit IT/OT firewall conduits against IEC 62443 & NIST SP 800-82r3 Purdue Model IDMZ boundaries |
| `POST /api/v1/network/ot-ics-purdue/audit` | `compliance:read` | Audit OT/ICS/SCADA Purdue-Model & IEC 62443-3-3 firewall segmentation against NIST SP 800-82r3 |
| `POST /api/v1/network/packet-broker-ndr-tap/audit` | `compliance:read` | Audit NPB/TAP visibility %, <=0.5% NDR drop rate, >=72h PCAP retention & TLS 1.3 JA4 metadata |
| `POST /api/v1/network/packet-broker-tap/audit` | `compliance:read` | Audit Network Packet Broker (NPB), Passive TAP/SPAN & Visibility Fabric (NIST SI-4 / TIC 3.0) |
| `POST /api/v1/network/pci-cde-hsm-network-segmentation/audit` | `compliance:read` | Audit PCI-DSS CDE and payment HSM enclaves for stateful isolation, zero direct internet, switch mTLS & OOB HSM admin |
| `POST /api/v1/network/pki-cert-lifecycle/audit` | `compliance:read` | Audit network PKI, TLS certificate lifecycle, ACME/EST automation & PQC readiness (NIST 800-52r2 / CNSA 2.0) |
| `POST /api/v1/network/pki-scep-est-acme-perimeter/audit` | `compliance:read` | Audit PKI auto-enrollment (AD CS/SCEP/EST/ACME) for Tier-0 CA zone, TLS 1.3 auth, zero ESC8 HTTP & proxy CRL/OCSP |
| `GET /api/v1/network/policy-diff` | `compliance:read` | List firewall policy diff and pre-flight simulation runs |
| `POST /api/v1/network/policy-diff` | `compliance:write` | Run a firewall policy diff and pre-flight change impact simulation |
| `POST /api/v1/network/policy-shadow-any-governance/audit` | `compliance:read` | Audit firewall rulebases for any-any exposure, shadowing & semi-annual review governance against NIST SP 800-41r1 |
| `POST /api/v1/network/post-quantum-tls-vpn/audit` | `compliance:read` | Audit Post-Quantum Cryptography (PQC) Hybrid TLS 1.3, IKEv2 PPK & CNSA 2.0 Readiness (FIPS 203) |
| `POST /api/v1/network/pqc-crypto-agility-inventory/audit` | `compliance:read` | Audit TLS/IPsec gateways for NSA CNSA 2.0 & NIST FIPS 203/204 Post-Quantum Cryptography readiness |
| `POST /api/v1/network/pqc-hybrid-tls-ipsec-readiness/audit` | `compliance:read` | Audit post-quantum hybrid TLS 1.3 (ML-KEM) & IPsec IKEv2 (RFC 8784/9370) perimeter readiness against CNSA 2.0 |
| `POST /api/v1/network/print-mfp-vlan-isolation/audit` | `compliance:read` | Audit enterprise print/MFP VLANs for zero internet, IPPS TLS, no LDAP/SMBv1 scan-to-folder & 802.1X jacks |
| `POST /api/v1/network/private-5g-gtp-firewall/audit` | `compliance:read` | Audit Private 5G / LTE APN, MEC & GTP/PFCP Firewall Security (NIST SP 1800-33 / CISA 5G) |
| `POST /api/v1/network/private-5g-lte-apn-perimeter/audit` | `compliance:read` | Audit enterprise Private 5G/CBRS/LTE APNs for NGFW termination, IMSI/IMEI SIM lock, slice VRFs & IPSec user-plane |
| `POST /api/v1/network/proxy-pac-wpad-spoofing-hardening/audit` | `compliance:read` | Audit enterprise web proxy discovery for disabled WPAD spoofing, HTTPS signed PAC files, SAML/Kerberos auth & blocked direct evasion |
| `POST /api/v1/network/ptp-ieee1588-timing/audit` | `compliance:read` | Audit Precision Time Protocol (PTP / IEEE 1588v2) & PNT timing security against NIST SC-45 & CISA PNT |
| `POST /api/v1/network/public-dns-caa-mta-sts-takeover/audit` | `compliance:read` | Audit public domains for DNS CAA CA locks, enforced MTA-STS & TLS-RPT, dangling-CNAME subdomain takeover prevention & zone alerts |
| `POST /api/v1/network/quic-http3-transport/audit` | `compliance:read` | Audit HTTP/3 & QUIC (UDP/443) NGFW inspection & downgrade policies against NSA/CISA & NIST SC-7 |
| `POST /api/v1/network/remediation-cli-synthesizer/generate` | `compliance:read` | Synthesize vendor-native Apply, Rollback & Verification CLI CAB packs from 100-Domain Network Posture findings |
| `POST /api/v1/network/remediation-plan` | `compliance:read` | Generate vendor-native firewall remediation and rollback CLI/API plan |
| `POST /api/v1/network/remediation-plan/pack` | `compliance:read` | Download deterministic SHA-256 verified Firewall CAB Remediation Pack (.zip) |
| `GET /api/v1/network/remediation-plan/samples` | `compliance:read` | Return RFC 5737 sample firewall configurations for all 8 supported platforms |
| `POST /api/v1/network/resilience-dr-tabletop/score` | `compliance:read` | Score enterprise network DR readiness, RTO failover compliance, immutable golden configs & tabletop SLA |
| `POST /api/v1/network/retail-kiosk-cde-network-guard/audit` | `compliance:read` | Audit lobby kiosk/signage/CDE VLANs for zero corp routing, FQDN egress, 802.1X lobby jacks & <=90d ASV scans |
| `POST /api/v1/network/reverse-proxy-smuggling-h2/audit` | `compliance:read` | Audit edge reverse proxies for strict RFC 9112 parsing, HTTP/2 Rapid-Reset limits, XFF strip & backend mTLS |
| `GET /api/v1/network/routing-audit` | `compliance:read` | List routing-protocol and control-plane hardening audit findings (NIST SC-5 / SC-7) |
| `POST /api/v1/network/routing-protocol-auth-bfd/audit` | `compliance:read` | Audit BGP/OSPF/IS-IS peering for TCP-AO/HMAC-SHA256 auth, GTSM TTL security, max-prefix & BFD |
| `POST /api/v1/network/rule-decommission/audit` | `compliance:read` | Audit firewall rule hit-counts, recertification & stale-policy decommission (PCI-DSS 4.0 Req 1.2.7) |
| `GET /api/v1/network/rule-hygiene` | `compliance:read` | List cross-vendor firewall rule hygiene findings |
| `GET /api/v1/network/rule-hygiene/nist-800-41` | `compliance:read` | Compute NIST SP 800-41 Rev 1 firewall policy compliance scorecard across all adapters |
| `POST /api/v1/network/saas-tenant-restriction-ip-lock/audit` | `compliance:read` | Audit SaaS gateways for HTTP Tenant-Restriction headers, static egress IP lock, OAuth & inline upload DLP |
| `POST /api/v1/network/san-iscsi-nvmeof-storage-fabric/audit` | `compliance:read` | Audit SAN/iSCSI/NVMe-oF/NFSv4 storage fabrics for non-routable VLANs, wire encryption, zero user access & OOB mgmt |
| `POST /api/v1/network/san-storage-network/audit` | `compliance:read` | Audit SAN, iSCSI, Fibre Channel & NVMe-oF storage network security (NIST SP 800-209) |
| `POST /api/v1/network/sase-casb-dlp/audit` | `compliance:read` | Audit SASE, SSE, CASB & Inline Cloud-DLP Edge Security (NIST SC-7 / CISA ZTMM) |
| `POST /api/v1/network/sase-sse-casb-swg/audit` | `compliance:read` | Audit SASE/SSE profiles for per-app ZTNA, SWG TLS inspection, CASB, DLP & split-tunnel blocking |
| `POST /api/v1/network/satellite-wan-security/audit` | `compliance:read` | Audit LEO Satellite / Starlink, Cellular Failover & Hybrid Remote WAN Security (CISA / NIST SC-8) |
| `POST /api/v1/network/scada-dnp3-modbus-iec104-dpi/audit` | `compliance:read` | Audit OT/ICS industrial firewalls for Modbus/IEC-104 L7 write-command DPI, DNP3 SAv5/TLS, historian diodes & zero IT-to-PLC rules |
| `POST /api/v1/network/sdn-fabric-controller/audit` | `compliance:read` | Audit SDN Controller, Cisco ACI / NSX / Catalyst Center Fabric Security (NIST CM-7 / AC-6) |
| `POST /api/v1/network/sdwan-app-aware-overlay/audit` | `compliance:read` | Audit SD-WAN overlay crypto, PKI control-plane pinning & VRF branch segmentation against NIST 800-207 |
| `POST /api/v1/network/sdwan-dia-sse-cloud-inspection/audit` | `compliance:read` | Audit branch SD-WAN Direct Internet Breakout for SSE/SWG tunnel steering, verified SaaS bypasses, fail-closed & BFD health |
| `POST /api/v1/network/sdwan-edge/audit` | `compliance:read` | Audit multi-vendor SD-WAN, SASE & Cloud-Edge security against NIST SP 800-207 & CISA Cloud TRA |
| `POST /api/v1/network/sdwan-overlay-sla-ipsec/audit` | `compliance:read` | Audit SD-WAN branch overlays for AES-256-GCM IPsec, VRF segmentation, DIA inspection & dual-underlay SLA |
| `POST /api/v1/network/secrets-vault-kms-perimeter/audit` | `compliance:read` | Audit secrets vault and KMS clusters for zero public IP, TLS 1.3/mTLS, PrivateLink & immutable SIEM audit stream |
| `POST /api/v1/network/segment-routing-srv6/audit` | `compliance:read` | Audit Segment Routing (SR-MPLS / SRv6) & PCE path-control configs against RFC 8754 & RFC 8253 |
| `GET /api/v1/network/segmentation-matrix` | `compliance:read` | List network segmentation zone-pair policies and SC-7 rulebase violations |
| `POST /api/v1/network/segmentation-matrix` | `compliance:write` | Upsert a zone-pair segmentation policy or run an SC-7 audit with evidence emission |
| `POST /api/v1/network/segmentation/audit` | `compliance:read` | Run NIST SP 800-207 zero-trust micro-segmentation & zone-matrix audit across 8 firewall vendors |
| `POST /api/v1/network/serverless-vpc-egress/audit` | `compliance:read` | Audit serverless function groups for VPC NAT/FQDN firewall egress, zero public URLs, PrivateLink & DNS logging |
| `POST /api/v1/network/service-mesh-mtls-east-west/audit` | `compliance:read` | Audit Istio/Linkerd/Cilium service meshes for strict mTLS, <=24h SPIFFE rotation & L7 default-deny |
| `POST /api/v1/network/shadow-iot-unmanaged-asset/audit` | `compliance:read` | Audit network zones for unmanaged endpoints, rogue NAT/APs, IoT VLAN isolation & auto-quarantine |
| `POST /api/v1/network/siem-logging/audit` | `compliance:read` | Audit multi-vendor firewall logging & SIEM telemetry against OMB M-21-31 & NIST SP 800-92 |
| `POST /api/v1/network/siem-syslog-tls-ingestion-perimeter/audit` | `compliance:read` | Audit SIEM/SOAR pipelines for RFC 5425 Syslog-over-TLS/mTLS, rate-limited DMZ relays, SOAR allowlists & silent-feed alerts |
| `POST /api/v1/network/snmp-telemetry-security/audit` | `compliance:read` | Audit SNMPv3 authPriv, gNMI/NETCONF & Streaming Telemetry Security (NIST CM-7 / DISA STIG) |
| `POST /api/v1/network/soar-automated-containment/audit` | `compliance:read` | Audit firewall SOAR automated quarantine, Dynamic Address Groups (DAG) & HTTPS EDL feeds against NIST IR-4 |
| `POST /api/v1/network/soc-netflow-siem-coverage/audit` | `compliance:read` | Audit firewall/network Syslog-TLS, NetFlow/IPFIX, NTP auth & OMB M-21-31 Event Logging tier |
| `POST /api/v1/network/split-tunnel-local-breakout/audit` | `compliance:read` | Audit SD-Branch & SASE local-breakout split-tunnel policies against CISA TIC 3.0 & NIST SP 800-46r2 |
| `POST /api/v1/network/ssh-cert-ca-bastion-perimeter/audit` | `compliance:read` | Audit SSH bastion domains for ephemeral SSH CA certs, disabled port-forwarding, FIDO2 MFA & SIEM TTY recording |
| `POST /api/v1/network/ssl-tls-decryption-privacy/audit` | `compliance:read` | Audit NGFW SSL/TLS decryption coverage, HIPAA/PCI privacy bypass, QUIC blocking & CA key strength |
| `POST /api/v1/network/ssl-vpn-edge/audit` | `compliance:read` | Audit SSL-VPN & Remote-Access Edge Appliance Hardening (CISA ED 24-01 / NIST SP 800-113) |
| `POST /api/v1/network/swg-egress-proxy/audit` | `compliance:read` | Audit Secure Web Gateway (SWG), egress proxy & CASB URL filtering (NIST SC-7 / CISA TIC 3.0) |
| `POST /api/v1/network/synthetic-probe-sla-visibility/audit` | `compliance:read` | Audit synthetic network probes for multi-region BGP/DNS coverage, <=90d token rotation, <=5m MTTD & SLA tracking |
| `POST /api/v1/network/threat-intel-edl-security/audit` | `compliance:read` | Audit NGFW External Dynamic Lists (EDL) & Threat-Intel Feed Security (NIST SI-4 / CISA AIS) |
| `POST /api/v1/network/tls-inspect/audit` | `compliance:read` | Audit multi-vendor firewall TLS/SSL decryption & cipher compliance against NIST SP 800-52r2 |
| `POST /api/v1/network/tls-ja4-ech-encrypted-inspection/audit` | `compliance:read` | Audit perimeter NGFW/NDR for JA4+ fingerprinting, DoH/DoT blocking, QUIC policy, ECH governance & bad-cert drops |
| `POST /api/v1/network/tls-revocation-ocsp-crl/audit` | `compliance:read` | Audit firewall/ADC TLS certificate revocation (OCSP stapling, CRL & CA pinning) against NIST SP 800-52r2 |
| `POST /api/v1/network/uc-sip-sbc-tls-srtp-toll-fraud/audit` | `compliance:read` | Audit enterprise UC/SIP SBC perimeters for TLS 1.3 + SRTP, disabled SIP ALG, international toll-fraud velocity caps & voice VLAN ACLs |
| `POST /api/v1/network/vdi-daas-zero-trust-egress/audit` | `compliance:read` | Audit VDI/DaaS pools for SWG/NGFW egress, TLS 1.3 + MFA gateway, lateral isolation & clipboard/USB DLP lock |
| `POST /api/v1/network/vendor-migration-readiness/assess` | `compliance:read` | Assess multi-vendor firewall migration readiness, translation complexity & cutover effort |
| `POST /api/v1/network/voip-sip-sbc/audit` | `compliance:read` | Audit VoIP, SIP trunking & SBC firewall security (NIST SP 800-58) |
| `POST /api/v1/network/voip-sip-tls-srtp-sbc/audit` | `compliance:read` | Audit VoIP SBCs for SIP-TLS, SRTP media encryption, VoIP VLAN isolation, toll-fraud & SIP ALG |
| `GET /api/v1/network/vpn-audit` | `compliance:read` | List cross-vendor VPN, IPsec, and remote-access posture audit findings (NIST SC-8 / AC-17) |
| `POST /api/v1/network/vpn-fips/audit` | `compliance:read` | Audit multi-vendor IPsec/IKEv2 VPN configs against NIST SP 800-77 Rev 1 & FIPS 140-3 |
| `POST /api/v1/network/vpn-mesh-ha-failover/audit` | `compliance:read` | Audit multi-site IPsec/WireGuard VPN mesh redundancy, DPD/BFD failover & IKEv2 crypto resilience |
| `POST /api/v1/network/vpn-remote-access-mfa-posture/audit` | `compliance:read` | Audit remote-access VPN gateways for phishing-resistant MFA, HIP posture, split-tunnel & legacy protocols |
| `POST /api/v1/network/waf-api-schema-bot-defense/audit` | `compliance:read` | Audit enterprise WAF, OpenAPI schema enforcement, GraphQL & bot defense against OWASP API Top 10 & PCI 4.0 |
| `POST /api/v1/network/waf-api/audit` | `compliance:read` | Audit multi-vendor WAF, reverse-proxy & OWASP API security against PCI-DSS 4.0 Req 6.4.2 |
| `POST /api/v1/network/wan-cloud-interconnect/audit` | `compliance:read` | Audit Direct Connect, ExpressRoute, Interconnect & MPLS WAN security (NIST SC-7/SC-8) |
| `POST /api/v1/network/wan-mpls-macsec-encryption/audit` | `compliance:read` | Audit WAN MPLS, dark-fiber & DCI circuits for MACsec/IPsec GCM-256, <=24h rekey & carrier diversity |
| `POST /api/v1/network/webhook-egress-ssrf-signing/audit` | `compliance:read` | Audit outbound webhook dispatchers for post-DNS SSRF blocking, HMAC/mTLS signing, FQDN allowlists & strict TLS |
| `POST /api/v1/network/webrtc-turn-media-perimeter/audit` | `compliance:read` | Audit WebRTC TURN/STUN & real-time media-relay perimeter security against RFC 8656 & NIST SC-7/SC-8 |
| `POST /api/v1/network/wifi-wpa3/audit` | `compliance:read` | Audit enterprise Wi-Fi & WPA3-Enterprise WLAN security against NIST SP 800-153 & PCI-DSS 4.0 |
| `POST /api/v1/network/win-lateral-smb-rdp-winrm-perimeter/audit` | `compliance:read` | Audit internal VLANs for blocked workstation SMB/445 & WinRM, PAM-only NLA RDP, disabled LLMNR & SMBv3 signing |
| `POST /api/v1/network/wireguard-mesh-vpn/audit` | `compliance:read` | Audit WireGuard & Overlay Mesh VPN Security (NIST SP 800-77r1 / CISA ZTMM) |
| `POST /api/v1/network/zero-trust-segmentation-maturity/assess` | `compliance:read` | Map 100-domain network posture onto CISA ZTMM 2.0 Network Pillar maturity stages |
| `POST /api/v1/network/zero-trust-segmentation-policy/audit` | `compliance:read` | Audit Zero-Trust Policy-as-Code, Identity-Aware Micro-Perimeter & Continuous Verification (NIST SP 800-207) |
| `POST /api/v1/network/zt-connector-tunnel/audit` | `compliance:read` | Audit Zero-Trust App Connectors & outbound-only reverse-proxy tunnels against CISA ZTMM & NIST 800-207 |
| `POST /api/v1/network/zt-microperimeter-policy-drift/audit` | `compliance:read` | Audit firewall and microsegmentation baselines for zero any-any/shadow rules, GitOps sync, ticket tags & east-west deny |
| `POST /api/v1/network/ztna-clientless-rdp-ssh-bastion/audit` | `compliance:read` | Audit clientless ZTNA, browser-isolated RDP/SSH bastions & session recording against NIST 800-207 |
| `POST /api/v1/network/ztna-iap-device-trust/audit` | `compliance:read` | Audit ZTNA/IAP per-app scoping, mTLS device attestation, <=12h TTL & SCIM instant revoke |
| `POST /api/v1/network/ztna-remote-access/audit` | `compliance:read` | Audit multi-vendor ZTNA, GlobalProtect & remote-access VPN security against CISA ZTMM & NIST SP 800-46r2 |
| `POST /api/v1/network/ztp-secure-bootstrap/audit` | `compliance:read` | Audit Zero-Touch Provisioning (ZTP / SZTP) & secure device bootstrap configs against RFC 8572 & IEEE 802.1AR |
| `GET /api/v1/openapi.json` | signed-in session or any valid token | This document |
| `GET /api/v1/opportunity-radar` | `proposals:read` | List deduplicated Federal and SLED RFI/RFP opportunities with fit scores and deadline alerts |
| `POST /api/v1/opportunity-radar` | `proposals:write` | Ingest or deduplicate a Federal or SLED RFI/RFP opportunity into Opportunity Radar |
| `GET /api/v1/opportunity-radar/gsa-calc` | `proposals:read` | List cached GSA CALC+ v3 federal ceiling labor rates |
| `POST /api/v1/opportunity-radar/sync-federal-register` | `proposals:write` | Opt-in live sync of FAR/DFARS/CMMC/NIST regulatory rule alerts from Federal Register API |
| `POST /api/v1/opportunity-radar/sync-grants-gov` | `proposals:write` | Opt-in live sync of federal grant opportunities from Grants.gov search2 API |
| `POST /api/v1/opportunity-radar/sync-gsa-calc` | `proposals:write` | Sync GSA CALC+ v3 MAS ceiling labor rates for Price-to-Win (PTW) and BOE benchmarking |
| `POST /api/v1/opportunity-radar/sync-usaspending` | `proposals:write` | Sync federal contract awards and incumbent recompete intelligence from USAspending.gov v2 |
| `GET /api/v1/opportunity-radar/watchlists` | `proposals:read` | List saved NAICS, keyword, agency, and state opportunity watchlists |
| `POST /api/v1/opportunity-radar/watchlists` | `proposals:write` | Create a saved NAICS, keyword, and state watchlist and rescore the radar feed |
| `POST /api/v1/opportunity-radar/{item_id}/promote` | `proposals:write` | Promote a radar opportunity in 1 click into BD Capture, RFP Shred, Proposal Library, and Pricing/BOE |
| `GET /api/v1/ops/vendor-ticket-diagnostics` | `tickets:read` | Vendor ticket diagnostics, RMA tracker, entitlement gap audit, and SLA escalation matrix (JSON or Markdown) |
| `GET /api/v1/oscal/diffs` | `compliance:read` | List saved OSCAL assessment-results diffs |
| `POST /api/v1/oscal/diffs` | `compliance:write` | Compare two OSCAL assessment-results JSON documents |
| `GET /api/v1/oscal/diffs/{did}` | `compliance:read` | Get one saved OSCAL assessment-results diff with all control rows |
| `GET /api/v1/pathtrace` | `assets:read` | List saved application path traces |
| `POST /api/v1/pathtrace/run` | `assets:read` | Run an offline application path trace simulation |
| `GET /api/v1/pathtrace/{tid}` | `assets:read` | Get one saved path trace with all hops |
| `POST /api/v1/pathtrace/{tid}/link-service` | `assets:write` | Link traced hops into the service dependency map |
| `GET /api/v1/portfolio/summary` | `compliance:read` | List multi-org MSP / executive portfolio rollup |
| `GET /api/v1/pricing/escalation` | `pricing:read` | Get BLS CPI-U multi-year labor escalation & US federal holidays billable calendar |
| `GET /api/v1/pricing/lcats` | `pricing:rates` | List labor categories and CALC+ benchmarks (restricted) |
| `POST /api/v1/pricing/lcats` | `pricing:write` | Create a labor category |
| `POST /api/v1/pricing/lcats/{lid}/benchmark` | `pricing:write` | Update LCAT ceiling-rate benchmark |
| `GET /api/v1/pricing/per-diem` | `pricing:read` | Get GSA Per Diem locality rate & FAR 31.205-46 Travel ODC estimate |
| `GET /api/v1/pricing/rates` | `pricing:rates` | List wrap-rate sets (restricted) |
| `POST /api/v1/pricing/rates` | `pricing:write` | Create a wrap-rate set |
| `GET /api/v1/pricing/treasury` | `pricing:read` | Get US Treasury average interest rates, CAS 414 FCCM & Prompt Payment Act estimate |
| `GET /api/v1/problems` | `problems:read` | List problems |
| `GET /api/v1/proposals/capture-roi-audit` | `proposals:read` | Enterprise Bid/No-Bid gate scorecard, win-rate, PTW variance, and B&P Capture ROI analytics (JSON or Markdown) |
| `GET /api/v1/proposals/compliance-matrix-audit` | `compliance:read` | RFP Section L/M compliance matrix shred completeness, pricing BOE check & GAO bid-protest risk auditor (JSON or Markdown) |
| `GET /api/v1/proposals/win-loss` | `proposals:read` | List Win/Loss & FAR 15.506 debrief records |
| `POST /api/v1/proposals/win-loss` | `proposals:write` | Record a Win/Loss & FAR 15.506 debrief |
| `GET /api/v1/proposals/win-loss/summary` | `proposals:read` | Get Win/Loss win-rate, B&P ROI & root-cause summary |
| `GET /api/v1/proposals/{oid}/outline` | `proposals:read` | List proposal outline sections |
| `POST /api/v1/proposals/{oid}/outline` | `proposals:write` | Create a proposal outline section |
| `GET /api/v1/proposals/{oid}/price` | `pricing:read` | Get proposal price rollup and BOE summary |
| `POST /api/v1/proposals/{oid}/price/labor` | `pricing:write` | Add a priced labor line to a proposal |
| `POST /api/v1/proposals/{oid}/price/odcs` | `pricing:write` | Add an ODC line to a proposal |
| `GET /api/v1/proposals/{oid}/readiness` | `proposals:read` | Get proposal readiness and compliance gap rollup |
| `GET /api/v1/proposals/{oid}/requirements` | `proposals:read` | List proposal compliance matrix requirements |
| `POST /api/v1/proposals/{oid}/requirements` | `proposals:write` | Add a compliance matrix requirement |
| `GET /api/v1/proposals/{oid}/reviews` | `proposals:read` | List color-team proposal reviews |
| `POST /api/v1/proposals/{oid}/reviews` | `proposals:write` | Schedule a color-team proposal review |
| `POST /api/v1/proposals/{oid}/shred` | `proposals:write` | Shred RFP or amendment text into requirements |
| `POST /api/v1/report-builder/preview` | `reports:read` | Execute a read-only custom report preview |
| `GET /api/v1/report-builder/saved` | `reports:read` | List saved custom reports |
| `POST /api/v1/report-builder/saved` | `reports:write` | Create a saved custom report definition |
| `DELETE /api/v1/report-builder/saved/{rid}` | `reports:write` | Delete a saved custom report |
| `GET /api/v1/report-builder/saved/{rid}` | `reports:read` | Get one saved custom report definition |
| `GET /api/v1/report-builder/schema` | `reports:read` | Get allowlisted report builder entities, columns, safe joins, and operators |
| `GET /api/v1/reports` | `reports:read` | List customer report snapshots |
| `GET /api/v1/reports/catalog` | `reports:read` | List the report catalogue |
| `GET /api/v1/reports/runs` | `reports:read` | List report run history |
| `GET /api/v1/reports/schedules` | `reports:read` | List report schedules |
| `GET /api/v1/reports/{rid}` | `reports:read` | Get one report snapshot |
| `GET /api/v1/sbom/acr-cert-automation-audit` | `compliance:read` | Audit Automated Certificate Renewal (ACR) Runs/Pushes, Renewal Milestones & CT Shadow-Cert Discoveries (NIST SC-12/SC-17/CM-8, CA/B Forum 47-Day Readiness) |
| `GET /api/v1/sbom/agent-osv` | `compliance:read` | List Agent 2.5.0 SBOM OSV.dev findings prioritized by CISA KEV and FIRST.org EPSS |
| `GET /api/v1/sbom/cloud-posture-evidence-audit` | `compliance:read` | Audit Multi-Cloud CSPM Posture, Connector Sync/Auth Hygiene & Compliance Evidence Vault Integrity (NIST CA-7/CM-8/RA-5/AU-9, CIS Cloud, FedRAMP ConMon) |
| `GET /api/v1/sbom/container-compliance-audit` | `compliance:read` | Audit container workloads against NIST SP 800-190 (privileged flags, unpinned images, host network, risky ports) |
| `GET /api/v1/sbom/crypto-posture-audit` | `compliance:read` | Audit encryption-at-rest key rotation, SSH host-key pinning & algorithms, local X.509 certs, and vault credential rotation (NIST SC-12/SC-13/SC-28 / FIPS 140-3) |
| `GET /api/v1/sbom/deps-dev` | `compliance:read` | Get Google deps.dev v3 multi-ecosystem package metadata & supply-chain cache |
| `GET /api/v1/sbom/endpoint-agent-hygiene-audit` | `compliance:read` | Audit Endpoint Agent Hygiene, Risky Wildcard Listeners, Local Cert Expiry & Remote Script Governance (NIST CM-6/CM-7/SC-12/SI-4, CIS v8) |
| `GET /api/v1/sbom/fim-hostfw-patching-audit` | `compliance:read` | Audit File Integrity Monitoring (FIM), Host Firewall Enforcement & Enterprise Patch Compliance (NIST SI-2/SI-7/SC-7(12), PCI-DSS 4.0, CIS v8, SOC 2) |
| `GET /api/v1/sbom/fleet-drift-audit` | `compliance:read` | Run server fleet compliance & patch-posture drift scorecard (JSON or Markdown) |
| `GET /api/v1/sbom/kev-status` | `compliance:read` | Get CISA KEV catalog sync status for SBOM prioritization |
| `GET /api/v1/sbom/linux-advisories` | `compliance:read` | List cached Red Hat, Ubuntu USN, and GitHub GHSA advisories |
| `POST /api/v1/sbom/linux-advisories/sync` | `compliance:write` | Sync Red Hat RHSA, Ubuntu USN, and GitHub GHSA advisories |
| `GET /api/v1/sbom/openssf-scorecard` | `compliance:read` | Query or refresh OpenSSF Scorecard OSS supply-chain security scores for GitHub dependencies |
| `GET /api/v1/sbom/os-hardening-baseline-audit` | `compliance:read` | Audit server OS hardening baselines, exposed risky listeners, host hygiene, profile drift, and compliance scan scores (NIST CM-2/CM-6/CM-7, CIS v8 #4) |
| `GET /api/v1/sbom/pam-waiver-poam-audit` | `compliance:read` | Audit PAM Break-Glass Checkouts, Risk Waiver Expiry, POA&M Overdue SLAs & Cloud Posture Findings (NIST AC-6(2)/CA-5/RA-3, FedRAMP ConMon, SOC 2) |
| `GET /api/v1/sbom/patch-sla` | `compliance:read` | List NIST NVD v2 & CISA ICS-CERT advisories with patch-SLA due dates |
| `POST /api/v1/sbom/patch-sla/sync` | `compliance:write` | Sync NIST NVD v2 and CISA ICS-CERT advisories with FedRAMP Patch SLA due dates |
| `GET /api/v1/sbom/registry-drift` | `compliance:read` | Check PyPI and npm registry version drift and SPDX license metadata for SBOM dependencies |
| `GET /api/v1/sbom/software-license-cmdb-audit` | `compliance:read` | Audit SAM license true-up exposure, shelfware waste, prohibited software, CMDB sync freshness, and asset lifecycle EOL (NIST CM-8/SA-22, ISO 19770-1, FinOps) |
| `GET /api/v1/sbom/supply-chain-provenance-audit` | `compliance:read` | Audit Software Supply-Chain SBOM Provenance, NTIA PURL Completeness, Copyleft License Risk, OpenSSF Scorecard & OSV Findings (EO 14028, NIST 800-161 SR-3) |
| `GET /api/v1/sbom/vendor-scrm-audit` | `compliance:read` | Audit third-party vendor risk, SOC 2/ISO 27001/FedRAMP attestation expiry, and exposed contract spend (NIST SP 800-161 / SR-3 / SR-6 / SOC 2 CC9.2) |
| `GET /api/v1/security/access-reviews` | `compliance:read` | List privileged access review campaigns and NIST AC-2/AC-6 summary |
| `POST /api/v1/security/access-reviews` | `compliance:write` | Create an access review campaign, add a directory roster item, or decide a non-self item |
| `GET /api/v1/security/cert-radar` | `compliance:read` | List correlated certificate and TLS lifecycle / weak-cipher findings |
| `POST /api/v1/security/cert-radar/ct-sync` | `compliance:write` | Sync public Certificate Transparency logs (Cert Spotter / crt.sh) for shadow certificate discovery |
| `GET /api/v1/security/encryption-at-rest` | `compliance:read` | Get host database and storage encryption-at-rest posture |
| `GET /api/v1/security/ir-runbooks` | `compliance:read` | List IR runbooks, tabletop exercises, and IR-3/IR-4 evidence |
| `POST /api/v1/security/ir-runbooks` | `compliance:write` | Create an IR playbook or start/complete an IR tabletop or incident run |
| `GET /api/v1/security/kev-priority` | `vulns:read` | List CISA KEV risk-based prioritized vulnerabilities |
| `POST /api/v1/security/password-breach-check` | `compliance:read` | Check candidate password or SHA-1 prefix against HIBP Pwned Passwords (NIST SP 800-63B k-anonymity) |
| `GET /api/v1/security/threat-intel` | `compliance:read` | List cached threat-intel IP reputation lookups |
| `GET /api/v1/security/threat-intel/iocs` | `compliance:read` | List cached abuse.ch IOC feed records (URLhaus, ThreatFox, MalwareBazaar) |
| `GET /api/v1/security/threat-intel/mitre` | `compliance:read` | List cached MITRE ATT&CK STIX 2.1 collections (Enterprise, ICS, Mobile) |
| `GET /api/v1/software` | `software:read` | Software inventory per device |
| `GET /api/v1/statuspage/upstream` | `assets:read` | List cached Upstream Cloud & SaaS Outage Radar statuses |
| `GET /api/v1/systems` | `grc:read` | List RMF systems |
| `GET /api/v1/systems/{sid}/poam` | `grc:read` | OSCAL POA&M for a system |
| `GET /api/v1/teaming` | `pricing:read` | List teaming agreements and NDAs with exclusion status |
| `POST /api/v1/teaming` | `pricing:write` | Create a teaming agreement or NDA |
| `GET /api/v1/tickets` | `tickets:read` | List tickets |
| `POST /api/v1/tickets` | `tickets:write` | Create a ticket |
| `GET /api/v1/tickets/{tid}` | `tickets:read` | Get one ticket |
| `PATCH /api/v1/tickets/{tid}` | `tickets:write` | Update ticket status, assignee, priority or group |
| `POST /api/v1/tickets/{tid}/notes` | `tickets:write` | Add a note to a ticket |
| `GET /api/v1/token` | any valid token | Describe the calling token |
| `GET /api/v1/vpn-tunnels` | `vpn:read` | List IPsec VPN tunnels |
| `GET /api/v1/vulns` | `vulns:read` | Open CVEs with BOD 26-04 due dates |
| `POST /oauth/token` | none (public) | Exchange client credentials for a 1-hour bearer token |

Fields each scope can return. Anything not listed is never returned, including fields added later; PII fields also need `pii:read`, and `config_text` also needs `config_text:read`.

| Scope | Fields |
|---|---|
| `admin:read` | blocklist_count, client_id_configured, client_secret_configured, global_absolute_hours, global_idle_minutes, groups_claim, history_count, issuer_url, min_len_mfa, min_len_single_factor, mtls_enabled, nist_63b4_enabled, oidc_enabled, provider_name, require_sso_standard_users, session_abs_minutes_admin, session_abs_minutes_tenant_admin, session_abs_minutes_user, session_concurrent_max, session_limit_admin, session_limit_policy, session_limit_tenant_admin, session_limit_user, session_lock_minutes, session_lock_minutes_admin, session_lock_minutes_tenant_admin, session_lock_minutes_user, trusted_proxy_cidr_count, trusted_proxy_configured, webauthn_enabled, webauthn_enrolled_count |
| `admin:write` | global_absolute_hours, global_idle_minutes, session_abs_minutes_admin, session_abs_minutes_tenant_admin, session_abs_minutes_user, session_concurrent_max, session_limit_admin, session_limit_policy, session_limit_tenant_admin, session_limit_user, session_lock_minutes, session_lock_minutes_admin, session_lock_minutes_tenant_admin, session_lock_minutes_user |
| `ai:read` | advisory_only, agree, asset_id, attestation_policy, attestation_required, cache_key, cases, citation_fail, citations.artifact_id, citations.end, citations.line, citations.quote, citations.start, citations.supports, confidence, control_eval_state, ctrl_id, decided_by, egress_mode, egress_ok, egress_reason, enabled, family, framework_key, golden_families.agree, golden_families.cases, golden_families.citation_fail, golden_families.family, golden_families.pass, golden_families.state, golden_families.ts, id, kill_by, kill_reason, kill_ts, killed, latency_ms, licensed_omitted, licensed_text_allowed, max_runs_per_day, missing_evidence, model, model_digest, pass, proposed_status, provider, reason, reasoning, redacted_text, redaction_summary, requested_by, result_id, runs_today, state, template_version, tenant_ai_enabled, tenant_optin_platform, tokens_in, tokens_out, total_redacted, ts |
| `ai:write` | advisory_only, agree, attestation_required, by, cached, cases, citation_fail, citations_count, enabled, family, id, killed, message, model, model_digest, pass, proposed_status, reason, redaction_summary, run_id, state, template_version, ts |
| `alerts:read` | account_email, acked_by, acked_ts, alerts_on, allow_private_egress, asset_id, assigned_to, assignee, attempts, auth_configured, auth_header, auth_type, base_url, category, config_url, configured, conn_id, connector_key, connector_name, created_at, default_tool, direction, enabled, endpoint_masked, endpoint_url, event_type, external_id, external_key, external_url, health_state, http_status, id, issue_type, kind, last_checked_at, last_error, last_status, last_success_at, last_sync_at, last_sync_msg, last_sync_ts, last_test_msg, last_test_ok, last_test_ts, local_id, local_kind, message, name, org_id, owner, poll_minutes, priority, project_key, provider, remote_status, repeat_count, resolved_ts, routing_events, routing_key_set, routing_severities, scope_label, secret_set, service_or_project, severity, snooze_until, status, summary, synced_at, target_count, target_id, ticket_id, title, ts, updated_at, updated_remote, url, webhook_secret_set, who |
| `alerts:write` | account_email, allow_private_egress, enabled, endpoint_masked, http_status, id, idempotent_replay, issue_type, last_test_msg, last_test_ok, last_test_ts, message, name, ok, org_id, project_key, provider, routing_events, routing_severities, secret_set, server, status, webhook_secret_set |
| `assets:read` | account_or_project, active_incidents, actor, ansible.default_timeout_sec, ansible.enabled, ansible.env_enabled, asset_criticality, asset_id, asset_name, bucket, category, check_mode, checked_at, cloud.aws.account_or_project, cloud.aws.auth_mode, cloud.aws.enabled, cloud.aws.last_status, cloud.aws.last_sync_at, cloud.aws.partition, cloud.aws.region, cloud.aws.secret_set, cloud.azure.account_or_project, cloud.azure.auth_mode, cloud.azure.enabled, cloud.azure.last_status, cloud.azure.last_sync_at, cloud.azure.partition, cloud.azure.region, cloud.azure.secret_set, cloud.gcp.account_or_project, cloud.gcp.auth_mode, cloud.gcp.enabled, cloud.gcp.last_status, cloud.gcp.last_sync_at, cloud.gcp.partition, cloud.gcp.region, cloud.gcp.secret_set, cluster_name, component_name, container_name, containment_status, counts, created_at, created_by, created_ts, criticality, cycle, cycles_detected, days_until_eol, description, dest_fqdn, dest_ip, dest_port, detected_version, device_id, direct_downstream_count, display_name, downstream.criticality, downstream.depth, downstream.id, downstream.name, downstream.path, downstream.site, downstream.type, downstream.via_label, downstream.via_rel, env_keys, eol_date, exposed_ports, external_ip, falcon.base_url, falcon.enabled, falcon.last_status, falcon.last_sync_at, falcon.secret_set, falcon.sync_spotlight, findings, findings_count, finished_at, has_ha, health_probes, hops.asset_id, hops.device_name, hops.evidence, hops.hop_order, hops.input_tuple, hops.matched_rule, hops.redundancy, hops.redundancy_label, hops.stage, hops.stage_label, hops.translated_tuple, hops.verdict, host_asset_id, hostname, id, image, image_digest, impact_tier, impacted_assets_count, impacted_services_count, indicator, ip, last_changed, last_seen, latest_version, local_ip, lts, mac, max_criticality, max_depth, max_depth_reached, mode, model, name, namespace, network_mode, notes, org_id, os_version, owner_group, platform, playbook, poam_id, poam_promoted, pod_ip, pod_name, priority, privileged, product, protocol, provider, provider_key, provider_name, query, queue_job_id, rc, region, rel_label, rel_type, resource_id, resource_type, restart_count, results, risk, run_as_root, runtime, sbom_summary, scrubbed_env_count, security_flags, seeds.criticality, seeds.id, seeds.name, seeds.site, seeds.type, sensor_version, serial, severity, site, source_cidr, source_id, source_key, source_name, source_type, spof_count, spotlight_vulns, started_at, state, status, status_url, summary, support_date, synced_at, target_count, target_id, target_name, target_type, tenant_id, tls_certs, total_downstream_count, transitive_downstream_count, type, upstream.criticality, upstream.depth, upstream.id, upstream.name, upstream.site, upstream.type, upstream.via_label, upstream.via_rel, upstream_count, vendor, version_a, version_b |
| `assets:write` | created_by, created_edges, created_ts, criticality, deleted, edges.action, edges.id, edges.redundancy, edges.source_id, edges.target_id, hostname, id, ip, last_changed, last_seen, mac, model, name, notes, org_id, os_version, owner_group, rel_label, rel_type, serial, site, source_id, source_name, source_type, status, target_id, target_name, target_type, trace_id, type, updated_edges, vendor |
| `audit:read` | action, client_id, client_name, customer, denied_401, denied_403, err_4xx, err_5xx, hash, id, kind, last_ip, last_used, name, ok_2xx, org_id, prev_hash, rate_429, state, token_id, top_endpoints, total_requests, ts, who, window_days |
| `catalog:read` | actor, asset_id, catalog_id, change_id, created_ts, description, enabled, error, finished_ts, fulfillment_mode, group_name, handler_key, id, item_key, management_mode, name, needs_change, org_id, output, preview, priority, push_target, requested_mode, security_sensitive, started_ts, status, summary, supported_vendors, ticket_id, vendor_or_os |
| `catalog:write` | actor, asset_id, catalog_id, change_id, created_ts, enabled, error, finished_ts, fulfillment_id, handler_key, id, item_key, management_mode, org_id, output, preview, push_target, requested_mode, started_ts, status, summary, ticket_id, vendor_or_os |
| `certs:read` | alerting, aname, asset_id, cert_role, days, expires, fingerprint, host, id, issuer, key_size, key_type, kind, last_seen, name, not_after, not_before, org_id, port, sans, serial, sig_alg, status, subject, use, where |
| `changes:read` | actor, approvals.approver, approvals.decision, approvals.group_name, approvals.step, approvals.ts, backout, base_url, change_key, change_trigger_path, change_type, close_code, compliance_trigger_path, cycles_detected, description, direct_downstream_count, direction, downstream.criticality, downstream.depth, downstream.id, downstream.name, downstream.path, downstream.site, downstream.type, downstream.via_label, downstream.via_rel, enabled, end, endpoint_url, evidence_note_id, has_inbound_secret, has_outbound_secret, http_code, id, impact_tier, impacted_assets_count, impacted_services_count, impl_result, job_id, max_criticality, max_depth, max_depth_reached, org_id, ref_id, ref_type, requester, risk, seeds.criticality, seeds.id, seeds.name, seeds.site, seeds.type, start, status, summary, ticket_id, title, total_downstream_count, transitive_downstream_count, trigger_on_approved_change, trigger_on_failed_compliance, trigger_type, ts, updated_by, updated_ts, upstream.criticality, upstream.depth, upstream.id, upstream.name, upstream.site, upstream.type, upstream.via_label, upstream.via_rel, upstream_count |
| `changes:write` | actor, author, backout, change_id, change_key, change_type, close_code, description, direction, end, endpoint_url, evidence_note_id, http_code, id, impl_result, job_id, kind, org_id, ref_id, ref_type, requester, result, risk, source, start, status, summary, ticket_id, title, trigger_type, ts |
| `compliance:read` | aaa_grade, aaa_score, aar_summary, ac, account_id, account_or_project, accounts, ack_by, ack_reason, acl_auth_required, action, active_backup_cipher, active_backup_kdf, active_links_count, active_password_kdf, active_vault_cipher, actor, actual_rpo_minutes, actual_rto_minutes, actual_sha256, ad_forest_zone, adc_grade, adc_hardened_ready, adc_score, added.baseline_reason, added.baseline_state, added.change, added.control_id, added.current_reason, added.current_state, added.description, added.title, added_count, admin_via_pam_bastion, advisories, agency_label, ai_egress_hardened, ai_fabric_ready, aka, alerts, announced, anomaly_rate_siem_alerts, anycast, api_gateway, api_gw_grade, api_gw_score, api_token_age_days, api_token_hashing, api_waf_score, apis_evaluated, app_policy_id, app_sg_only_ingress, app_tier_sg_only, appliance_mode_symmetric, applied_at, apply_commands_count, approaching_due_count, approval_status_filter, approved_by, approved_items, apps, array_mgmt_oob_pam_only, artifact_count, artifact_id, artifacts, as_of, as_of_date, asn, asn_announced, asn_holder, assessment_ref, asset, asset_id, asset_name, assets, assignments, asv_scan_days_ago, at_rest_posture, at_risk_domains, ato_telemetry_to_siem, attachments_evaluated, attack_paths_found, attestation_id, attestation_label, attestation_manifest, attestation_note, attestation_prompt, attestation_type, attls_enforced_no_cleartext, audit_chain_status, audit_retention_days, audit_retention_floor_days, audit_retention_ok, audit_rows_checked, audit_status_filter, audit_stream_to_siem, audited_at, auditor_note, auditor_notes, auditor_usernames, auth_mode, auth_rate_limit_bot_score, auth_responses_no_store, auth_strength, auto_expire_hours, auto_quarantine_enabled, automated_parity_ci, average_age_days, average_sprs_score, avg_grade, avg_score, axfr_tsig_locked, baa_min_domestic_pct, bac, backend, backend_tls_reencrypt, backup_commands, backup_dr_grade, backup_dr_score, backup_enclave, backup_format, backup_medium, backup_name, backup_platform, backup_restore_status, backup_restore_test_id, backup_sha256, backup_vendor, badge_exception_only_filter, base, baseline_label, baseline_risk_score, baseline_rule_count, baseline_sha256, baseline_version, baselines, bastion_id, bfd_enabled, bgp_audits_total, bgp_detected, bgp_flap_alerts_siem, bgp_manrs_ready, blanket_bypass_rules, blast_radius, blast_radius_score, blast_radius_tier, block_untrusted_expired_certs, blockers, bmc_auth_logs_to_siem, bmc_platforms, bms_poe_grade, bms_poe_score, bod_18_01_compliant, bod_18_01_pass_count, bod_18_01_ready, bot_rate_limit_enabled, bpdu_root_guard_enabled, branch_id, branch_site, branches_evaluated, breach_count, breached, breached_count, broad_objects, broker_cluster, bucket, bulk_delete_anomaly_siem, bum_storm_control_active, bundle_id, bundle_sha256, business_justification, by_charge_type, by_classification, by_contract, by_framework_tier, by_license_metric, by_matter_type, by_mef_tier, by_provider, by_regime, by_reporting_regime, by_risk_tier, by_segment, by_severity, by_tier, by_unit, caa_records, caa_records_locked, cab_decision, cab_risk_level, cache_cluster, cache_counts, cache_deception_alerts_siem, cached, cadence, cadence_days, calculation_notes, campus_site, candidate_risk_score, candidate_rule_count, candidate_sha256, capabilities, carrier_diverse_dual_homed, carrier_overlay_ipsec, carrier_role, cas_ics_score, categories_count, category, cde_enclave, cde_isolated_no_corp, cdn_distribution, cdn_edge_grade, cdn_edge_score, cdn_vendor, cds_diode_grade, cds_diode_score, ce_pe_bgp_auth_maxpfx, cellular_domain, central_aaa_enforced, cert_automation_ready, cert_days_remaining, cert_issuer, cert_key, cert_name, cert_not_after, cert_subject, certificate_ref, certificates, certification_score, certification_tier, certs_evaluated, cfg_source_id, cgnat_security_grade, cgnat_security_score, change_grade, change_id, change_ref, change_safety_score, change_ticket_tags_required, charge_type_filter, check_id, checked_at, checklist_done, checklist_total, checks, ci_platform, cidrs, cipher_bits, cipher_name, circuit_id, circuits, cis_benchmark_id, cis_cloud_ready, cis_controls, cisa_5g_ready, cisa_ais_edl_ready, cisa_bod_23_02_ready, cisa_ed_2401_ready, cisa_pnt_ready, cisa_satwan_ready, city, classification_filter, classification_marking, clearance_level_filter, clearance_ready_pct, cleartext_ftp_disabled, cleartext_ldap_blocked, cleartext_mgmt_enabled, client_note, clinical_zone, clins, clipboard_usb_locked, clock_drift_ms, closed_links_count, closed_message, closed_ts, closeout_readiness_score, closeout_risk_level, closeout_windows_days, closure_suggestions_count, cloud, cloud_account, cloud_attested, cloud_fw_grade, cloud_fw_score, cloud_note, cloud_platform, cloud_provider, cloud_providers, cloud_region, cloud_workload, clouds_covered, cluster, cluster_name, cmmc_l2_ready, cni_engine, cnsa20_on_track, cnsa_20_ready, code, collection_purpose, collections, compensating_controls, completed_at, completed_by, complexity_tier, compliance_matrix_grade, compliance_matrix_score, compliance_pct, compliance_scorecard, conduits_evaluated, confidence, confidence_score, conn_audit_to_siem, console_pam_mfa_dual_custody, containment_sla_sec, continuous_session_eval, contract_id, contract_id_filter, contract_number, contract_ref, contract_type, contract_type_filter, control, control_id, controller_ports_isolated, controller_stack, controls, controls_count, controls_json, cor_name, core_vendor, country, country_code, counts, course_code, course_id, course_title, coverage_pct, coverage_score, covered_count, cp10_gslb_ready, cp9_compliant, cp9_failing_runs, cp9_latest_status, cp9_passing_runs, cp9_schedule_enabled, cp9_total_runs, cpars_cost, cpars_management, cpars_quality, cpars_sb_rating_forecast, cpars_schedule, cpi, created_at, created_by, created_ts, critical_count, critical_cve_inline_block, critical_expiring_count, critical_failed, critical_poam_count, critical_regressions, critical_risks, criticality, crl_ocsp_via_dmz_proxy, cross_az_traffic_pct, cross_ns_routing_locked, cross_tenant_exfil_alerts, crosswalk_refs, crown_jewels_isolated, crypto_policy, cryptography_fips, cryptography_openssl, cryptography_version, csfc_l2_ready, csfc_optical_ready, csp_present, cui_enclave_ready_pct, current_label, current_sha256, current_version, customer_agency, cv, cve_ids_json, dai_enabled, dane_tlsa_published, dangerous_cmds_disabled, data_class, data_classes, data_owner, data_sensitivity_csv, data_subjects, days_remaining, days_since_attested, days_until_expiry, days_until_review, db_backend, db_backend_encryption, db_backend_ready, db_backend_tls, db_cluster, db_encrypted, db_format, dba_jit_bastion_only, dc_count, dc_fabric_ready, dc_internet_egress_denied, dcaa_audit_risk_level, dci_hardened, ddos_edge_hardened, ddos_grade, ddos_ready, ddos_resilience_score, ddos_score, ddtc_dcsa_risk_level, debarment_risk_level, deception_grade, deception_score, decided_at, decided_by, decision_rationale, dedicated_iomt_vlan, dedicated_least_priv_sg, dedicated_nonroutable_vlan, dedicated_oob_pam_only, dedicated_sox_fw_zone, dedicated_tier0_fw_zone, dedicated_vrf_dmz, default_creds_removed, default_deny_east_west, default_deny_egress_pct, department, description, detail, device_cert_attested, device_class, device_family, device_fleet, device_id, device_name, devices, devices_evaluated, dfars_72h_applicable, dfars_clock_status, dfars_deadline_at, dfars_withholding_exposure_pct, dga_sinkhole_enabled, dhcp_ipam_grade, dhcp_ipam_score, dhcp_snooping_dai_active, dhcp_snooping_enabled, dhcpv6_guard_enabled, dia_flows_logged_siem, dia_steered_to_sse, direct_internet_ssh_rdp_blocked, direct_udp53_doh_blocked, direct_web_evasion_blocked, direction, disa_stig_l2_ready, disk_encrypted, disposal_method, distribution_id, divergent_allow_rules, dkim_key_bits, dlp_evidence_to_siem, dmarc_policy, dmarc_record, dmz_relay_rate_limited, dmz_reverse_proxy, dmz_waf_rate_limited, dnp3_sav5_tls_enforced, dns_egress_grade, dns_egress_logged, dns_egress_score, dns_hardened, dns_plane, dns_provider, dns_query_logs_to_siem, dns_rebinding_ssrf_blocked, dns_rpz_hardened, dns_security_score, dns_vendor, dnssec_grade, dnssec_score, dnssec_valid, doh_tor_bypass_zones, dol_backpay_exposure_dollars, domain, domain_gateway, domain_score, domain_zone, domains, domains_attested, domains_evaluated, domains_mapped, domains_total, domains_with_evidence, dr_bgp_rpki_ready, dr_certified, dr_readiness_score, dr_rollback_ready, dr_site_pair, drift, drift_reconcile_automated, drift_status, ds1_compliant_pct, dtp_disabled, dual_control_breakglass, dual_isp_bfd_active, due, due_date, due_or_observed_at, due_soon_14d, due_soon_days, duplicate_groups, duplicate_shadowed_rules, duration_ms, eac, eaptls_closed_mode, east_west_default_deny, ebpf_engine, ebpf_l7_identity_enforced, ebpf_network_grade, ebpf_network_score, ebpf_runtime_ready, ech_policy_governed, ecosystem, edge_property, edges_evaluated, edi_via_dmz_mft_only, edl_security_grade, edl_security_score, edl_sync_lag_hours, edr_coa_quarantine_active, edr_vendor, effective_status, egress_anomaly_alerting, egress_containment_score, egress_fqdn_allowlist, egress_fqdn_firewall, egress_hardened, egress_nat_attribution, egress_proxy_blocks_rfc1918, egress_tier, egress_via_swg_ngfw, email_sec_grade, email_sec_score, enabled, enclave_id, enclaves, enclaves_evaluated, encrypted_archive_flagged, encrypted_dns_grade, encrypted_dns_score, encryption_at_rest, encryption_gap, encryption_in_transit, encryption_mode, ends_at, enforcement_gateway, enforcement_mode, enforcement_plane, engine, enterprise_ready, enterprise_risk_grade, enterprise_risk_score, enterprise_version, entitlements, entity_stage, environment_filter, eol_non_pqc_pct, eol_or_near_eol, ephemeral_isolated_vpc, ephemeral_ssh_ca_certs, erp_enclave, erp_platform, esign_algorithm, estimated_hours, etc, ethics_compliance_score, ev, evaluated_at, event_type, evidence, evidence_artifact_id, evidence_controls, evidence_count, evidence_hash, evidence_name, evidence_sha256, evidence_vault_hash, evpn_bgp_peer_auth, executed_at, executive_next_actions, executive_ready, exercise_type, expected_hash, expected_sha256, expired_temp_rules, expires_at, expires_date, expiring_contracts_count, expiring_licenses_count, expiring_total, expiry_bucket, explanation, export_foci_score, export_marking, exposed_nodeports, exposed_poe_mac_pinned, exposure, exposure_grade, exposure_score, ext_header_rh0_dropped, exterior_port_8021x_macsec, extracted_text, extracted_text_chars, fabric_grade, fabric_name, fabric_score, fabric_site, fabric_vendor, fac_count, facilitator, facilities, facility_bms, facility_net_ready, facility_type_filter, fail_closed_tunnel_policy, fail_count, fail_open_unmonitored, failed, failover_drill_days_ago, failover_plane, families, families_count, far23_only_filter, fca_treble_exposure_dollars, fcl_risk_only_filter, federal_ready, federal_ready_count, federal_workload_filter, fedramp_ready, feed, fido2_hardware_mfa, file_kind, filename, filings, filters, finding_id, finding_label, finding_status, finding_type, findings, findings_count, findings_mapped, findings_summary, findings_total, finished_at, fips140_3_hw_capable, fips_140_3_ready, fips_active, fips_grade, fips_hsm_ready, fips_mode, fips_score, fips_warning, firewall, firewall_asset_id, firewall_sip_alg_disabled, firewalls_evaluated, firmware_resilient, first_seen, flagged, flagged_items, flags, flat_vlan_any_any, fleet_grade, fleet_health_score, fleet_healthy, fleet_lifecycle_healthy, fleet_score, floor_jack_8021x_locked, flow_attributed_to_host, flow_logs_to_siem, flowdown_gaps, follow_up_actions, fqdn_allowlist_enforced, framework, framework_key, framework_keys, framework_tier_filter, frameworks, frameworks_mapped, fti_enabled, full_apply_script, full_rollback_script, function_group, funding_runway_grade, funding_runway_score, fw_policy_parity_synced, gap_count, gateway_id, gateway_name, gateway_prompt_dlp_ratelimit, gateway_tls13_mfa, gateways_evaluated, generated_at, geo_asn_velocity_rules, geoip_anomaly_blocked, gitops_baseline_in_sync, govcloud_interconnect_ready, gpu_cluster, grade, graphql_introspection_depth_cap, grpc_mtls_enforced, gslb_resilience_grade, gslb_resilience_score, gslb_sub60s_health_probes, gtsm_ttl_security, h2_rapid_reset_mitigated, ha_detected, ha_failover_ready, ha_grade, ha_out_of_sync, ha_score, handle, hard_expiry_alert, hashlib_fips, high_count, high_failed, high_poam_count, hijack_risk, hip_posture_enforced, historian_unidirectional, hl7_dicom_tls_enforced, hmac_or_mtls_signed, holder, host, host_fw, host_ip, host_scoped_nat, hostnetwork_pods_denied, hosts, hosts_eol, hosts_total, hosts_with_kev, hsm_oob_mgmt_only, hsm_platform, hsm_subnet_airgapped, hsm_transport_grade, hsm_transport_score, hsts, hsts_enabled, html_url, http80_redirect_only, http_score, http_smuggling_normalized, https_portal_24h_expiry, hygiene_grade, hygiene_score, icap_av_dlp_inline, icap_fail_closed_sensitive, ics_on_time_pct, id, idle_nat_or_eip_count, idle_timeout_min, idmz_bypass_violations, idp_gateway, idp_platform, iec62443_ready, igp_security_grade, igp_security_score, ikev2_aes256_gcm_pfs, image_ref, imds_exposed_namespaces, imds_metadata_blocked, imdsv2_hop_limit_one, immutable_airgap_mtls_sync, immutable_pull_audit_log, impact_level, implementation_status, imported_at, imported_by, in_transit_tls_enforced, inbound_prod_mgmt_denied, incident_ref, incidents, info_traffic, info_type, ingress_proxy, inheritance_reference, inherited_provider, inline_ips_virtual_patch, inline_prevention_ready, inspection_platform, integration, integrity_detail, integrity_ok, inter_vrf_fw_inspected, interconnect_name, interfaces_evaluated, internal_proxy_only, internet_exposed_mgmt, inventory, inventory_count, inventory_ts, ioc_type, ioc_value, iot_isolated_dedicated_vlan, iot_nac_grade, iot_nac_score, ip, ip_forfeiture_risk_level, ip_protection_score, ip_source_guard_enabled, ip_value_at_risk_dollars, ipmi_cipher0_disabled, ipps_tls_only, ips_grade, ips_score, ipsec_user_plane_encrypted, ipv4_only_vlans_block_v6, ipv6_compliant, ipv6_grade, ipv6_parity_score, ipv6_savi_nd_inspection, ipv6_score, ipv6_transition_hardened, isolated_no_internet_vlan, isp_or_asn, isp_sla_breach_tracked, issued_date, issuer, item_count, item_kind, items, items_total, itsm_ticket_linked, ix_count, ja4_fingerprinting_active, ja4_metadata_enabled, jit_ephemeral_creds, k8s_gateway_hardened, k8s_net_grade, k8s_net_score, k8s_netpol_score, kernel_fips, kev_exposed_firewalls, kev_hits, key, key_parts, key_personnel_fill_rate_pct, key_rotation_hours, key_size, key_type, kiosk_zone, l2_client_isolation, l2_nac_grade, l2_nac_score, l7_identity_hardened, l7_waf_blocking_mode, l7_write_cmd_dpi_locked, label, labor_compliance_score, last_attested_at, last_captured_ts, last_evidence_at, last_reviewed_at, last_synced_at, last_verified_at, lateral_deny_to_siem, lateral_ports_exposed, lateral_risk_score, lateral_risks, lateral_session_isolation, lateral_smb_rdp_blocked, latest_check_id, latest_checked_at, latest_evidence_artifact_id, latest_evidence_sha256, latest_review_decision, latest_risk_score, latest_scan_at, lawful_authority, leaked_cred_check_active, learner_email, learner_name, legacy_auth_blocked_edge, legacy_crypto_tunnels, legacy_proto_enabled, lessons_learned, level, license_metric_filter, licensed, lifecycle_grade, lifecycle_score, link_type, linked_checklist_id, linked_controls, linked_evidence_ids, linked_finding_ref, linked_poam_id, linked_poam_ids, links.assessment_ref, links.control_id, links.framework_key, links.id, links.linked_by, links.linked_ts, liquidated_damages_exposure_dollars, listener, live_evidence_count, live_instance_proof, live_poam_count, live_records, llmnr_nbtns_disabled, lobby_jack_8021x_mac_lock, local_bypass_verified_saas, lof_alerts, logging_grade, logging_score, m2131_tier, mac_mobility_alerts_siem, macsec_grade, macsec_score, mainframe_lpar, malware_family, manifest, manifest_sha256, manrs_compliant, manrs_ready, manrs_score, manual_only_count, manual_review_items, markdown_change_plan, marking_compliant_pct, match_count, matched, matches, matter_type_filter, matters, max_epss, max_prefix_limit, mechanism, media_type, mef_tier_filter, mesh_mtls_score, mesh_resilient, mesh_vpn_grade, mesh_vpn_score, meshes_evaluated, mfa_enforced, mfa_enrolled_users, mfa_strength, mfa_total_users, mfp_count, mft_platform, mgmt_grade, mgmt_score, microseg_grade, microseg_hardened, microseg_score, milestone, milestone_owner, milestone_status, milestone_target_date, milestone_ticket, min_tls_version, missing_c2_sinkhole, missing_default_deny, missing_dhcp_dai, missing_dnssec_validation, missing_dot1x_closed, missing_evidence, missing_flow_logs, missing_flowspec_scrubbing, missing_immutable_golden, missing_l7_default_deny, missing_mfa_bastion, missing_ml_kem_hybrid, missing_netflow_ipfix, missing_pmf_ssids, missing_prefix_limits, missing_ra_dhcpv6_guard, missing_rpki_rov, missing_rpz_sinkhole, missing_swg_tls_inspect, missing_syn_protection, missing_syslog_tls, missing_tls13, missing_ztna_least_priv, mitigations, mitre_coverage_score, mitre_engage_ready, mitre_enterprise_version, mitre_grade, mlkem_hybrid_supported, mmit_modules, mode, modified_count, monlist_mode6_disabled, monthly_blocked_revenue_dollars, mpls_vrf_grade, mpls_vrf_score, mq_channel_mtls_chlauth, mta_sts_enforce_active, mta_sts_enforced, mta_sts_record, mtls_sasl_enforced, mtls_tls13_enforced, multi_region_bgp_dns, multicast_grade, multicast_score, mx_records, na_count, nac_compliant, nac_hardened, nac_platform, nac_reject_logs_siem, nac_score, naics, name, namespace_fqdn_egress_locked, namespaces_evaluated, narrative_text, nat_entries_checked, nat_ips_dlp_inspected, nat_pool, native_vlan_1_in_use, ndaa_889_clean_pct, ndp_cache_rate_limited, ndr_bridge_monitored, ndr_visibility_ready, netconf_tls_only, netdevops_grade, netdevops_score, new_exposures_count, new_regressions_count, newly_failing.baseline_reason, newly_failing.baseline_state, newly_failing.change, newly_failing.control_id, newly_failing.current_reason, newly_failing.current_state, newly_failing.description, newly_failing.title, newly_failing_count, newly_passing.baseline_reason, newly_passing.baseline_state, newly_passing.change, newly_passing.control_id, newly_passing.current_reason, newly_passing.current_state, newly_passing.description, newly_passing.title, newly_passing_count, next_due_ts, next_hop_or_src, next_review_due, nist_800_204b_ready, nist_800_207_ready, nist_800_209_ready, nist_800_213_ready, nist_800_41_ready, nist_800_52_compliant, nist_800_52_pass_count, nist_800_52_ready, nist_800_58_ready, nist_800_63b_compliant, nist_800_81_ready, nist_ac17_oob_ready, nist_au8_ready, nist_cm3_gitops_ready, nist_control, nist_controls, nist_wifi_ready, noc_alert_mttd_min, non_ad_isolated_auth, non_ad_isolated_vlan, non_fips_blockers, noncompliant_order_value_dollars, nonroutable_bms_vlan, not_after, not_reviewed_count, note, notes, nrd_30d_blocked, nsa_cisa_compliant, nsa_doh_ready, nsa_k8s_ready, nsa_rtb_ready, ntp_server_count, nvr_vms_tls_encrypted, object_name, objects_declared, observed_sha256, observed_source, observed_source_ref, observed_value, ocr_engine, ocr_status, omb_m2107_ready, omb_m2131_tier, oob_cli_edit_siem_alert, oob_hardened, oob_score, oob_security_grade, oob_security_score, oob_zone, open_critical_findings, open_egress_zones, open_findings_count, open_high_critical_findings, open_high_findings, open_poam_count, open_poams, open_recursion_exposed, open_relay_blocked, openssl_fips, optical_l1_grade, optical_l1_score, optimal_pillars, org, org_id, org_label, org_name, org_tenant_endpoint_policy, origin_ip_cloaked_mtls, origin_ip_locked_to_cdn, origin_mtls_enforced, origin_shield_mtls_pinned, origin_shield_ready, origination, os_to_bmc_passthrough_off, oscal_preview, oscal_version, osv_ids_json, ot_ids_alerts_soc, ot_protocols, ot_purdue_grade, ot_purdue_score, otel_grpc_mtls, outbound_coverage_pct, outbound_smtp_smb_blocked, outcome, output, overall_grade, overall_posture_score, overall_readiness_grade, overall_readiness_score, overall_score, overall_stage, overdue, overdue_closeout_count, overdue_count, overdue_poams, overlay_ipsec_enforced, owasp_api_ready, owasp_baseline_pass, owasp_pass_count, owner, owner_email, owner_group, owner_name, owner_username, p2pe_tls13_enforced, paas_private_endpoints_only, pac_https_signed_only, packages, packet_drop_pct, parity_gap_interfaces, parity_json, parity_status, partial_count, participants, partner_tunnel, parts, pass_count, pass_rate_pct, passed, passive_profiling_active, paste_tunnel_egress_blocked, patch_sla_hours, payment_switch_tls13_mtls, pcap_retention_hours, pci_cde_ready, pci_recert_ready, pci_waf_ready, pct_pass, peeringdb_name, peers_evaluated, pending_items, per_app_scoped, per_job_egress_logged, per_token_bola_ratelimit, perimeter_federal_ready, perimeter_name, perimeter_total, period, permissions_policy_present, permissive_mtls_meshes, permit_edges, personal_cloud_uploads_blocked, personal_upload_dlp, phase, pia_code, pii_secret_redacted_egress, pillar, pillars, pinned_sha256, pipeline_id, pkg_manager, pkg_name, pkg_version, pki_domain, pki_grade, pki_platform, pki_score, plaintext_listener_disabled, planes_impacted, plans, platform, playbooks, pmsa_score, pmsa_status, poam, poam_id, poam_items, poam_items_generated, pod_metadata_netpol_block, policies, policy.auto_promote_enabled, policy.critical_days, policy.high_days, policy.medium_days, policy.org_id, policy.updated_at, policy.updated_by, policy_action, policy_domain, policy_general, policy_governed, policy_id, policy_or_control_ref, policy_pair, policy_tier_filter, pop_end, pop_start, port, port_agent_fwd_disabled, port_exhaustion_alerted, port_label, portfolio_training_pct, positive_schema_validated, pqc_cnsa_grade, pqc_cnsa_score, pqc_firmware_signing, pqc_readiness_score, pqc_ready, pr_prod_lateral_blocked, practices, pre_checks, preaward_7017_pct, prechange_risk_gate_passed, prefix, prefix_count, prefix_or_target, premerge_dryrun_validated, prerelease, pricing_integrity_grade, pricing_integrity_score, print_zone, priorities, prioritized_remediation, priority, priority_actions, priority_remediations, privacy_bypass_configured, privacy_risk_level, private_5g_grade, private_5g_score, private_agent_tls_pinned, private_apn_ngfw_only, private_apn_sim_locked, private_autounseal_kms, private_dns_override_active, private_interconnect_used, private_model_registry_only, private_no_public_ip, private_no_udp11211, private_service_endpoints, private_signing_hsm, private_subnet_only, private_subnets_direct_igw, privatelink_federation_only, privatelink_per_vpc, privatelink_storage_kms, privileged_items, probe_suite, processor_fqdn_only_egress, procurement_risk_level, prod_dev_nat_separated, products, profiles_checked, profiles_evaluated, programs, promoted, proposals, protective_dns_ready, protocol, protocol_stack, provider, provider_filter, providers, proxy_auth_saml_kerberos, proxy_cluster, proxy_engine, proxy_platform, proxy_zone, ptp_security_grade, ptp_security_score, public_auth_no_recursion, public_paas_egress_blocked, public_unauth_urls, published_at, pull_only_replication, purdue_score, pv, python_openssl, quarantine_vrf_dmz, quarterly_failover_tested, query, quic_bypass_blocked, quic_inspected_or_fallback, quic_security_grade, quic_security_score, quic_visibility_ready, quick_closeout_unlockable_dollars, ra_guard_enabled, racks, radsec_tls_enforced, ransomware_known, ransomware_recovery_ready, rbl_reputation_monitored, rdma_fabric_grade, rdma_fabric_score, rdp_pam_nla_only, readiness_pct, readiness_score, readiness_status, ready, ready_domains, reason, recent_scans, recert_days_ago, recommendations, recommended_profile, recorded_by, records, redfish_tls13_mfa_only, ref_code, reference_url, references, referrer_policy, regime_filter, region, registry_platform, registry_zone, regressions_detected, related_rule, release_baseline, release_milestone, release_name, release_signing_note, remediation, remediation_notes, remediation_plan, remediation_steps, remote_cidr, removed.baseline_reason, removed.baseline_state, removed.change, removed.control_id, removed.current_reason, removed.current_state, removed.description, removed.title, removed_count, replaced_tool_breakdown, replication_vrf_isolated, repo, report_ref, report_sha256, reporting_regime_filter, reports_or_pulses, requested_at, requested_by, requires_cab, requires_maintenance_window, residency_only_filter, resign_ca_key_bits, resilience_score, resolved_exposures_count, resolved_ip, resolved_regressions_count, resolver_zone, resolvers_evaluated, resource_id, resource_type, responsible_roles, restore_drill_days_ago, retention_days, retention_gaps, reverse_shell_egress_blocked, review_bucket, review_cadence_days, revocation_hardened, revoked_items, rfc1918_blackhole_default, rfc1918_internal_blocked, rfc6888_ready, rfc8784_ppk_deployed, rfc9112_strict_parsing, risk_delta, risk_level, risk_score, risk_severity, risk_tier_filter, risks, rogue_gnb_monitoring, rogue_mac_siem_alert, rogue_nat_ap_detected, role, role_category, role_scope, rollback_commands_count, rollback_drill_days, rooms, roster, router_id, routing_grade, routing_score, rows.baseline_reason, rows.baseline_state, rows.change, rows.control_id, rows.current_reason, rows.current_state, rows.description, rows.title, rpc_ephemeral_scoped, rpki_manrs_grade, rpki_manrs_score, rpki_status, rpz_threat_sinkhole_active, rto_breach_sites, rule, rule_dst_zones, rule_id, rule_name, rule_position, rule_services, rule_src_zones, rules, rules_evaluated, ruleset_hash, run_id, run_type, runbook_id, runbook_title, runner_pool, runtime_net_alerts_siem, runtime_switch, runtime_switch_source, saas_app, safe_for_cab_approval, safe_to_deploy, safelist_crown_jewels, sam_screening_pct, sample_config, sample_prefixes, san_count, san_security_grade, san_security_score, sase_dlp_grade, sase_dlp_score, sase_edge_ready, sase_ready, sase_score, satellite_wan_grade, satellite_wan_score, sb_compliance_score, sbc_cluster, sbc_id, sbc_vendor, sbir_warn_days, sc5_ddos_ready, scada_zone, scan_smbv1_ldap_clear_off, scanned_at, scep_est_acme_tls13_auth, schedules, schema, scim_instant_revoke, scope_asset_ids, scope_assets, scope_id, scope_types, score, score_pct, scorecards, scrape_vlan_isolated, scratch_cleaned, sdn_security_grade, sdn_security_score, sdwan_compliant, sdwan_grade, sdwan_hardened, sdwan_score, sdwan_sse_pair, secrets_in_git_detected, sections, segment_id, segment_name, segmentation_grade, segmentation_score, self_test, self_test_ok, semiannual_seg_test_current, sensor_id, sensor_zone, server_header, service, service_name, serving_stack, session_dos_hardened, session_recording_immutable, session_recording_to_siem, session_signing, session_ttl_hours, severity, sha256, sha256sums, shadow_api_discovery_active, shadow_oauth_blocked, shelfware_only_filter, short_title, shortest_hop_count, siem_pipeline, siem_platform, siem_ready, siem_user_ip_attribution, sig_alg, signature_age_hours, signed, signed_artifact_gate, signed_commits_branch_prot, signer_fingerprint, signing_cert_days_left, silent_feed_heartbeat_alert, sim_imsi_imei_locked, single_underlay_branches, sip_alg_disabled, sip_flood_alerts_siem, sip_tls13_srtp_enforced, sip_tls_enforced, site_zone, sites_evaluated, size_bytes, sizing_inputs, sla_breach_only_filter, sla_breached_count, sla_policy, sla_status, slice_vrf_segmented, smb_signing_ntlmv1_blocked, smbv3_signing_encryption, smtp25_mining_blocked, snc_tls_rfc_encrypted, snmp_mode, soar_egress_allowlisted, soar_hardened, sod_enforced, source, source_format, source_id, source_key, source_label, source_ref, source_type, source_vendor, sources, spf_record, spi, split_horizon_no_internal_leak, split_tunnel_exposed, split_tunnel_grade, split_tunnel_privileged, split_tunnel_score, spof_tunnels, spoke_to_spoke_inspected, spoliation_only_filter, spooler_rpc_restricted, sprs_isolated, srtp_media_enforced, srv6_hardened, ssh_domain, ssh_platform, ssh_strong_ciphers_only, ssids_evaluated, ssl_bypass_list_governed, ssl_vpn_grade, ssl_vpn_score, sso_rbac_proxy, ssrf_metadata_blocked, stale_svid_rotation, stale_tabletop_sites, standard, standards_coverage, standards_references, started_at, starts_at, stateful_cde_isolation, static_egress_ip_locked, status, status_code, status_filter, status_source, step_count, steps_completed, steps_total, stig_aaa_ready, stig_dhcp_ready, stig_igp_ready, stig_mgmt_ready, stig_mpls_ready, stig_multicast_ready, stig_sdn_ready, stig_snmp_ready, storage_fabric, storage_gateway_endpoints, storm_control_enabled, stratum_sources, strict_tls_cert_verified, strong_auth_key_cert, subject, submitted_at, submitted_by, subsystem, subsystems, summary, sunset_ttl_tagged, suppliers, supply_origin_score, sv, swg_grade, swg_score, swg_vendor, switch_domain, switch_id, switch_vendor, switches_evaluated, synced, synced_at, synced_by_feed, syslog_rfc5425_tls_mtls, system_name, system_profile, systems, sztp_ready, taa_compliant_pct, table_count, tactic_summary, tag_name, tap_visibility_pct, target_id, target_rpo_minutes, target_rto_minutes, target_type, target_vendor, tcam_reclaimable_pct, tcp_ready_pct, tcpi, techniques, telemetry_grade, telemetry_hardened, telemetry_score, telemetry_sec_grade, telemetry_sec_score, telemetry_stack, temp_exceptions_expiring, tenant_header_injected, tenant_namespace_isolated, terminal_count, tests, third_party_sharing, threat_type, threatfox_synced, thresholds, tic3_breakout_ready, tic3_egress_ready, tic3_visibility_ready, tic3_wan_ready, ticket_id, tier, tier0_admin_paw_only, tier0_ca_zone_isolated, tier_filter, time_sync_grade, time_sync_score, timed_airgap_schedule, timezone, title, titles, tls13_cert_manager_auto, tls13_private_endpoint, tls_inspect_grade, tls_inspect_score, tls_profile, tls_rpt_reporting_wired, tls_score, tls_upload_icap_scanned, tls_version, toll_fraud_limits_enabled, toll_fraud_velocity_caps, tooling, top_findings, top_recommendations, top_remediation_actions, topic_acl_least_priv, total_active_exclusions, total_additional, total_cached, total_checks, total_controls, total_domains, total_entries, total_findings, total_hits, total_ip_portfolio_value_dollars, total_open_rea_cda_dollars, total_order_value_dollars, total_questioned_costs_dollars, total_synced, total_techniques, total_tracked, total_trapped_holdback_dollars, total_unallowable_flagged_dollars, total_unrefunded_overpayments_dollars, total_value, traditional_pillars, transit_compliant, transit_hub, transit_score, transition_readiness_grade, transition_readiness_score, transitive_routing_blocked, triggered_by, trueup_only_filter, ts, tso_racf_via_pam_bastion, tunneling_entropy_block, tunnels_evaluated, turn_hardened, unauth_doh_dot_blocked, unauthenticated_apis, unauthenticated_peers, unblocked_transition_tunnels, unchanged.baseline_reason, unchanged.baseline_state, unchanged.change, unchanged.control_id, unchanged.current_reason, unchanged.current_state, unchanged.description, unchanged.title, unchanged_count, underprovisioned_edges, undocumented_rules, unencrypted_overlays, unenforced_cni_namespaces, unified_siem_schema, uniform_tls_policy, uninspected_dia_branches, uninspected_egress_count, uninspected_ics_protocols, uninspected_prod_paths, uninsured_gap_only_filter, unique_asns, unique_ips, unique_zones, unisolated_guest_ssids, unkeyed_headers_stripped, unlinked_findings_count, unmanaged_device_count, unmediated_remote_access, unrotated_default_creds, unshut_unused_ports, untested_failover_tunnels, untrusted_outbound_certs_blocked, unused_count, unused_objects, unused_ports_shut_blackhole, unused_ports_shutdown, unused_stale_rules, unvalidated_schemas, updated_at, updated_by, updated_ts, uploaded_by, uploaded_ts, ups_poe_failover_tested, upstream_backend_mtls, upstream_mtls_pinned, upstream_timeout_sec, urlhaus_synced, user_smb_rdp_ssh_blocked, vac, validating_roas, vault_cluster, vault_name, vdi_pool, vehicle_health_grade, vehicle_health_score, vehicles, vendor, vendor_detected, vendor_id, vendor_jit_pam_only, vendor_label, vendor_model, vendor_name, vendors, verdict, verified_ok, verified_ts, version, violation_id, vip_name, visibility_grade, visibility_score, vlan_zone, voice_vlan_acl_isolated, voip_grade, voip_score, voip_vlan_isolated, vpc_egress_firewalled, vpc_endpoint_iam_bound, vpc_flow_logs_enabled, vpc_id, vpn_type, vrf_rt_filter_strict, vtep_peer_allowlist_locked, vuln_count, waf_grade, waf_hardened, waf_not_blocking, waf_policy_attached, waf_provider, waf_rate_limit_enforced, waf_score, waf_ssrf_rules_active, waiver_code, wan_edge, wan_interconnect_grade, wan_interconnect_score, warranty_drift_only_filter, weak_ciphers_enabled, weak_classical_keys, weak_corp_auth_ssids, weak_crypto_count, webhook_gateway, webhook_mtls_or_hmac, website, who, why, wifi_grade, wifi_score, window_id, wire_auth_encryption, wire_tls_enforced, wireless_compliant, wireless_score, within_sla_count, workload_identity_bound, workloads, worm_archive_private_ep, wpad_autodiscovery_disabled, ws_to_ws_smb_winrm_blocked, x_content_type_options, x_frame_options, xff_edge_sanitized, zero_any_any_or_shadow_rules, zero_corp_pci_routing, zero_dangling_cname_takeover, zero_direct_internet, zero_direct_internet_egress, zero_direct_port22_exposed, zero_flat_ad_rfc1918, zero_hit_count, zero_internet_or_wifi_path, zero_it_to_plc_direct, zero_public_unauth_ui, zero_single_dc_nat_spof, zero_trust_ew_ready, zero_unauth_http_certsrv, zero_uninspected_peering, zero_unintended_vrf_leak, zero_user_subnet_access, zone_edit_audit_alerted, zone_id, zone_pairs, zones_analyzed, zones_evaluated, zt_connector_ready, zt_policy_grade, zt_policy_score, ztmm_maturity, ztmm_mesh_ready, ztmm_sse_ready, ztmm_stage, ztna_bastion_hardened, ztna_grade, ztna_ready, ztna_score |
| `compliance:write` | ac, action, actor, added.baseline_reason, added.baseline_state, added.change, added.control_id, added.current_reason, added.current_state, added.description, added.title, added_count, agency_label, artifact_count, artifact_ids, asset_id, attestation_note, attestation_prompt, attestations, audit_id, auditor_note, bac, baseline, baseline_label, baseline_risk_score, baseline_rule_count, baseline_sha256, baselines, by_provider, by_source, cadence_days, campaign, candidate_risk_score, candidate_rule_count, candidate_sha256, capabilities, checklist.checked, checklist.label, checklist_done, checklist_total, client_note, closure_suggestions, completion, contract_id, contract_number, contract_type, control_id, controls_count, cor_name, course, cpars_cost, cpars_management, cpars_quality, cpars_schedule, cpi, created_at, created_by, created_ts, current_label, current_sha256, customer_agency, cv, days_remaining, description, device_name, discovered, domain, dry_run, due, due_date, due_soon_days, eac, enabled, enhancements_count, error, etc, ev, evidence, evidence_artifact_id, evidence_name, evidence_sha256, exercise, fail_count, families_count, filename, framework_key, hygiene_regressions, hygiene_resolved, id, idempotent_replay, imported_at, imported_by, initial_check, integrity_ok, item, item_count, items, key, label, last_captured_ts, linked_checklist_id, milestone, mode, modified_count, na_count, naics, name, new_exposures_count, new_regressions_count, newly_exposed_ports, newly_failing.baseline_reason, newly_failing.baseline_state, newly_failing.change, newly_failing.control_id, newly_failing.current_reason, newly_failing.current_state, newly_failing.description, newly_failing.title, newly_failing_count, newly_passing.baseline_reason, newly_passing.baseline_state, newly_passing.change, newly_passing.control_id, newly_passing.current_reason, newly_passing.current_state, newly_passing.description, newly_passing.title, newly_passing_count, next_due_ts, not_reviewed_count, note, ok, org_id, oscal_version, owner, owner_username, pass_count, period, phase, policy, pop_end, pop_start, promoted, provider, pv, ref_code, removed.baseline_reason, removed.baseline_state, removed.change, removed.control_id, removed.current_reason, removed.current_state, removed.description, removed.title, removed_count, replayed, report_sha256, resolved_exposures, resolved_exposures_count, resolved_regressions_count, revision, risk_delta, role, rows.baseline_reason, rows.baseline_state, rows.change, rows.control_id, rows.current_reason, rows.current_state, rows.description, rows.title, rto_ms, rule_diff, run_id, runbook, severities, sha256, shadow, skipped_existing, snapshot_sha256, source, source_format, source_type, spi, status, summary, sv, synced_at, synced_total, tables_verified, target, target_label, tcpi, tested_at, title, total_value, unchanged.baseline_reason, unchanged.baseline_state, unchanged.change, unchanged.control_id, unchanged.current_reason, unchanged.current_state, unchanged.description, unchanged.title, unchanged_count, updated_by, updated_ts, vac, vendor, vendor_label, verdict, version, window_id, would_promote |
| `configs:read` | added, alert_id, asset, asset_id, baseline, change_id, change_key, config_text, decided_by, decided_ts, id, note, org_id, prev_id, removed, sha, size, source, status, ts, version_id, who, window_from, window_to |
| `edge:read` | deadline, done, edge_why, eos, id, model, name, on_list, org_id, os_version, rule, state, type, vendor |
| `esign:read` | active_alg, algorithms, head, ok, problems.id, problems.problem, records, unverifiable, unverifiable_note |
| `events:write` | action, actor, alert_id, asset_id, direction, endpoint_url, event_type, evidence_note_id, http_code, id, job_id, org_id, received_at, ref_id, ref_type, severity, source, status, summary, ticket_id, ticket_key, title, trigger_type, ts, webhook_id |
| `exec:read` | annual_hours_saved, annual_labor_savings, annual_license_savings, archetype, as_of, assets_count, backlog_by_customer_type, budget, categories, created_by, created_ts, decisions_waiting, generated_at, headlines, hidden, hourly_rate, id, incumbent_annual_spend, it_headcount, mmit_annual_cost, name, org_id, overall_grade, overall_score, payback_months, payload, persona, pillars, pinned, pipeline_by_stage, presets, quarter, renewal_cliff_summary, service_health, sha256, sort_order, subtitle, three_year_roi_pct, three_year_savings, tile_key, tiles, title, tools_consolidated, top_risks, trend_4q, updated_ts, username, utilization_by_dept, year1_net_savings |
| `exec:write` | annual_hours_saved, annual_labor_savings, annual_license_savings, archetype, assets_count, breakdown, created_by, created_ts, hidden, hourly_rate, id, incumbent_annual_spend, it_headcount, mmit_annual_cost, name, org_id, payback_months, persona, pinned, quarter, sha256, sort_order, three_year_roi_pct, three_year_savings, tile_key, title, tools_consolidated, updated_ts, username, year1_net_savings |
| `finance:read` | budgets.amount, budgets.category, budgets.fy, budgets.org_id, contracts.asset_id, contracts.category, contracts.cost, contracts.id, contracts.kind, contracts.name, contracts.org_id, contracts.owner, contracts.renewal_date, contracts.start, contracts.tbm_pool, contracts.tbm_solution, contracts.tbm_tower, contracts.vendor, limit, page, total_budgets, total_contracts |
| `findings:read` | asset, asset_id, cve, disposition, first_seen, id, last_seen, org_id, port, ref, severity, source, status, title |
| `findings:write` | asset, asset_id, created, cve, disposition, first_seen, id, ids, last_seen, org_id, port, ref, reopened, severity, source, status, title, updated |
| `grc:read` | baseline, emass_id, id, impact_a, impact_c, impact_i, kind, name, org_id |
| `intel:read` | agencies, agency_code, agency_path, amount_usd, as_of_date, award_id, awards_count, cached, cage, companies, created_ts, current_end, exclusion_checked_ts, exclusion_detail, exclusion_flag, expiration, fetched_ts, id, kind, label, legal_name, months_left, naics, notes, obligated, org_id, owner, parent_idv, piid, potential_end, potential_value, psc, rates, recipient_name, recipient_uei, ref, registration_status, sb_types, set_aside, source, start_date, total_obligated, total_potential, uei, urgency |
| `intel:write` | as_of_date, bad_rows, created_ts, id, imported, kind, label, notes, org_id, owner, ref, sha256, source |
| `inventory:read` | asset_id, asset_tag, assigned_to, branch, ca_profile, cert_id, content, criticality, days_left, device_count, device_type, end_of_engineering, end_of_support, eol, eosale, eosoftware, eosupport, event_count, events, facility, format, hostname, hw_eol_date, id, is_virtual, issuer, junos_branch, junos_status, kind, life_status, lifecycle_state, lifecycle_status, line_count, log_file, log_id, manufacturer, model, name, not_after, org_id, os_eol_date, os_version, overall_eol, po_ref, present, primary_ip, region, release_type, remote_id, role, serial, sha256, site, site_name, slug, status, stock_location, subject, support_end, ts, type, updated, vendor, version, warranty_end |
| `ipam:read` | cidr, description, gateway, id, org_id, prefix, present, remote_id, role, site, site_name, status, subnet_id, updated, vlan_id, vlan_name, vrf |
| `kb:read` | created, id, kind, next_review, org_id, owner_group, tags, title, updated |
| `library:read` | allocation_pct, approved_by, body, commitment_letter_ref, contract_id, contract_ref, corporate, customer_name, customer_type, degrees_summary, gap_count, id, kind, lcat, meets, name, opp_id, org_id, owner, person_id, pop_end, pop_start, rating_date, rating_source, relevance_score, review_due, role, status, substitution_notice_days, tags, title, updated_ts, value, version, versions.edited_by, versions.status, versions.title, versions.ts, versions.version, years_experience |
| `library:write` | allocation_pct, approved_by, commitment_letter_ref, contract_id, contract_ref, corporate, customer_name, customer_type, id, kind, opp_id, org_id, owner, person_id, pop_end, pop_start, rating_date, rating_source, relevance_score, review_due, role, status, substitution_notice_days, title, updated_ts, value, version |
| `licenses:read` | devices, installs, metric, named_users, product, prohibited, publisher |
| `pricing:rates` | approved_by, benchmark_ts, description, direct_rate_high, direct_rate_low, education, effective_from, escalation_pct, esign_id, fee_pct, fringe_pct, ga_pct, id, min_years, name, org_id, overhead_pct, pool |
| `pricing:read` | bls_cpi, cached, calculation, city, clin_totals, county, estimate, exclusion_detail, exclusion_flag, exclusivity, expires, federal_holidays, fiscal_year, id, include_rates, kind, labor, lodging_by_month, meals, model, odcs, opp_id, org_id, p75_warnings, partner_name, partner_uei, period_totals, periods, ptw, rate_set, rates, record_date, role, sb_category, signed_date, source, state, status, summary, totals, workshare_pct, zip_code |
| `pricing:write` | amount, approved_by, benchmark, benchmark_ts, boe_method, boe_text, clin, description, direct_rate, direct_rate_high, direct_rate_low, education, effective_from, escalation_pct, esign_id, exclusion_detail, exclusion_flag, exclusivity, expires, extended_total, fee_pct, fringe_pct, ga_pct, hours, id, kind, lcat_id, loaded_rate, min_years, model_id, name, opp_id, org_id, overhead_pct, partner_name, partner_uei, period, pool, role, sb_category, signed_date, source_ref, status, wbs, workshare_pct |
| `problems:read` | created, fix_change_id, id, kb_article_id, org_id, owner, priority, problem_key, resolved_ts, service_id, status, title, updated |
| `proposals:read` | active, active_subcontractors, agencies, agency, agency_breakdown, agreements, as_of, avg_price_delta_pct, bid_decision, bp_cost, bp_roi, buckets, by_reason, candidate_status, capture_roi_grade, capture_roi_score, chair, changed_by_amendment, checks, checks_passed, checks_total, clins, color, compliance, compliance_pct, compliant_count, compliant_subcontractors, contract_number, cpsr_grade, cpsr_readiness_score, created_at, created_by, created_ts, current_price, customer_agency, days_until_due, dcaa_evm_grade, dcaa_evm_score, deadline_bucket, debrief_date, debrief_type, decided, dedup_key, due, education_level, est_value, eval_weight, evm_snapshots, exception_count, expiring_contracts, external_id, fetched_at, findings, first_seen, fit_score, fit_tier, gap_count, gaps, gate_gaps, generated_at, horizon_days, id, incumbent_award_id, incumbent_vendor, indirect_rates, jurisdiction, keyword, keywords, l_ref, labor_category, last_seen, lessons_learned, lost, lost_value, m_ref, matched_watchlists, max_value, min_fit_score, min_value, min_years_experience, naics, naics_codes, name, narratives, no_bid, notice_type, notice_types, number, oci_alerts, open_cpars_rebuttal_alerts, open_must_fix, opp_id, opp_number, options_value_at_risk, org_id, our_price, outcome, outline_final, outline_id, outline_total, owner, page, page_limit, para_ref, partial_count, pending_options, portfolio_avg_cpars, posted_date, primary_reason, promoted_doc_id, promoted_opp_id, promoted_price_model_id, provider, psc, psc_codes, qa_answered, qa_total, readiness_score, ready_for_g4, recompete_flag, recompete_gaps, ref, req_type, response_due, response_status, revenue_at_risk, sb_goals, scheduled, scope, section, set_aside, set_asides, signed_by, sin, solicitation_no, source_kind, state, states, status, strengths, subcontractors, summary, teaming_grade, teaming_score, text, title, top_loss_reasons, total_active_contract_value, total_bp_cost, total_matching, total_requirements, total_subcontract_value, updated_ts, url, vendor_name, volume, weaknesses, win_rate_count_pct, win_rate_value_pct, winner_name, winning_price, won, won_value, workshare_alerts, writer |
| `proposals:write` | already_promoted, bp_cost, candidate_status, chair, changed_by_amendment, changed_count, color, compliance, created_by, created_ts, customer_agency, debrief_date, debrief_type, deduped, doc_id, due, eval_weight, extracted_count, fetched, hit_count, id, ingested, item, keyword, kind, l_ref, lessons_learned, library_matches, links, m_ref, number, ocr_used, ok, open_must_fix, opp_id, opp_number, opp_statuses, org_id, our_price, outcome, outline_id, owner, page, page_limit, para_ref, price_model_id, primary_reason, ref, replayed, req_type, response_status, saved, scheduled, section, sha256, signed_by, status, strengths, summary, term, text, title, total_count, updated_ts, volume, weaknesses, winner_name, winning_price, writer |
| `reports:read` | alert_on_failure, alert_recorded, artifact_available, artifact_hash, audience, base_entity, category, cdrl_id, created, created_by, cron, description, duration_ms, email, enabled, error_summary, fail_count, finished, fmt, formats, freq, href, html, id, key, last_run, last_status, name, needs_review, next_run, org_id, owner, paused_reason, period_from, period_to, ran_at, report_key, row_count, schedulable, schedule_id, schedule_name, sha256, size, status, tags, title, to_archive, to_email, triggered_by, tz, updated_at, visibility, webhook, who |
| `reports:write` | deleted, id |
| `software:read` | asset, asset_id, id, seen, software, source, version |
| `tickets:read` | asset_id, assignee, change_id, closed, created, description, due, generated_at, group_name, id, open_cases, org_id, priority, requester, sla_breaches, sla_health_grade, sla_health_score, status, summary, ticket_key, title, vendor_scorecard |
| `tickets:write` | asset_id, assignee, author, change_id, closed, created, description, due, group_name, id, key, note, org_id, priority, requester, status, ticket_id, ticket_key, title, ts, visibility |
| `vpn:read` | asset_id, b_asset_id, b_vendor, change_id, customer_name, id, ike_version, last_checked, last_status, local_id, local_ip, local_ts, mode, monitor_status, name, org_id, partner_contact_email, partner_contact_name, partner_contact_phone, peer_id, peer_ip, phase1_auth, phase1_dh, phase1_enc, phase1_lifetime, phase2_auth, phase2_enc, phase2_lifetime, phase2_pfs, remote_ts, routing, status, updated, vendor |
| `vulns:read` | aname, asset_criticality, asset_id, asset_name, automatable, bod_due, bod_rule, cve_id, cvss, days_to_due, due_date, due_state, epss_percentile, epss_score, first_seen, fixed_version, installed_version, kev, kev_added, known_ransomware_use, org_id, overdue, package_name, poam_id, poam_promoted, priority, product, public_exposed, required_action, risk_score, severity, source_key, source_type, status, summary, tech_impact, vendor_project, vulnerability_name |
<!-- api-endpoints:end -->

## CMDB sync (assets)

`GET /api/v1/assets` (scope `assets:read`) is built for a CMDB pull. Each device has `hostname`, `serial`, `mac`, `owner_group` (the owning team), `criticality`, `status` and `last_changed`. `last_changed` moves only when a CMDB field changes (name, type, vendor, model, OS version, serial, IP, site, owner team, criticality, lifecycle state, customer), never on monitoring polls. Retired, wiped, disposed and deleted devices stay in the list with `status = "retired"`, so the CMDB can retire them too. Pull only what changed with `changed_since` (`YYYY-MM-DD` or `YYYY-MM-DD HH:MM:SS`, server local time) and page with `limit` (100 by default, 1000 at most) and `after_id`.

### Example: ServiceNow scheduled import

A ServiceNow scheduled script (or a MID Server script) can pull changed devices and upsert them into `cmdb_ci_hardware`, matching on serial number, then name. `install_status` 7 is *Retired* in a default instance. The values below are placeholders.

```javascript
// ServiceNow scheduled job: pull MMIT assets changed since the last run
var MMIT = 'https://mmit.example.com';               // your MMIT address
var TOKEN = gs.getProperty('x_mmit.api_token');      // a personal access token with assets:read, stored as a password property
var since = gs.getProperty('x_mmit.last_sync', '2026-01-01');
var after = 0, started = new GlideDateTime().getDisplayValue();
while (true) {
  var rq = new sn_ws.RESTMessageV2();
  rq.setHttpMethod('get');
  rq.setEndpoint(MMIT + '/api/v1/assets?limit=1000&changed_since=' + encodeURIComponent(since) + (after ? '&after_id=' + after : ''));
  rq.setRequestHeader('Authorization', 'Bearer ' + TOKEN);
  var res = rq.execute();
  if (res.getStatusCode() != 200) { gs.error('MMIT sync: HTTP ' + res.getStatusCode()); break; }
  var page = JSON.parse(res.getBody());
  page.items.forEach(function (a) {
    var ci = new GlideRecord('cmdb_ci_hardware');
    if (!(a.serial && ci.get('serial_number', a.serial)) && !ci.get('name', a.hostname || a.name)) ci.initialize();
    ci.setValue('name', a.hostname || a.name);
    ci.setValue('serial_number', a.serial || '');
    ci.setValue('ip_address', a.ip || '');
    ci.setValue('mac_address', a.mac || '');
    ci.setValue('manufacturer', a.vendor || '');      // a reference field in many instances: map the name to a company record
    ci.setValue('model_number', a.model || '');
    ci.setValue('u_mmit_owner_team', a.owner_group || '');   // map the team to a field or group in your instance
    ci.setValue('u_mmit_criticality', a.criticality || '');
    ci.setValue('install_status', a.status == 'retired' ? 7 : 1);   // 7 = Retired, 1 = Installed
    ci.setValue('correlation_id', 'mmit-' + a.id);
    if (ci.isNewRecord()) ci.insert(); else ci.update();
  });
  if (!page.next_after_id) break;
  after = page.next_after_id;
}
gs.setProperty('x_mmit.last_sync', started);
```

The same pull with curl:

    curl -s -H "Authorization: Bearer $TOKEN" "https://mmit.example.com/api/v1/assets?changed_since=2026-12-01&limit=1000"

## Versioning and deprecation policy

The full policy is in [VERSIONING.md](VERSIONING.md). Summary:

* The **major version is in the URL**: `/api/v1/...`. `X-API-Version` on every answer says which version answered. An unknown version (`/api/v2/...` today) is a 404 with `error.code = unsupported_version` and `X-API-Supported-Versions`.
* The OpenAPI document has its own `info.version` (currently 1.5.0). Within v1 a change is **additive only**: new endpoints, new response fields, new optional parameters, new scopes, new error codes. Clients must ignore fields they do not know.
* A breaking change (removing or renaming a field, endpoint or scope, tightening validation of something that was accepted, changing a type or default) needs **/api/v2**. v1 keeps working next to it.
* <a id="deprecations"></a>Deprecation: an endpoint or field marked for removal answers with `Deprecation: true`, `Sunset: <HTTP date>` and `Link: <...>; rel="deprecation"`, is marked `deprecated` in the document, and is announced in the CHANGELOG. The Sunset date is at least **6 months** after the first release that carries the header. Nothing is deprecated today.
* v1 compatibility choices kept on purpose: `status` and `since` remain as the older filters; `detail` remains in error bodies; `limit` above the maximum is clamped, not refused.
* **1.5.0 security rulings (deliberate exceptions to additive-only):** every list now pages at 100 by default and 1000 at most (`assets`, `findings` and `systems` no longer return every row without `limit`, and `/licenses` uses the list envelope); `/finance` is paged; answers return only allow-listed fields; existing keys lost the `pii:read` an unreleased 0.42 build gave them; `/api/v1/openapi.json` needs a session or a key. Clients that read every row must follow `next_after_id` / `Link`.

## Not in the stable API

`/api/...` routes used by agents, collectors and MMIT's own pages (listed as internal, with the reason, in `app/p4/apispec.py`) are not covered by these promises. `tests/test_api_contract.py` fails when a new `/api` or `/oauth` route is neither documented nor listed there.

## Pricing, BOE & Teaming (`pricing:read`, `pricing:rates`, `pricing:write`)

- `GET /api/v1/pricing/rates` — List restricted wrap-rate sets (`pricing:rates`)
- `POST /api/v1/pricing/rates` — Create a wrap-rate set (`pricing:write`, `Idempotency-Key`)
- `GET /api/v1/pricing/lcats` — List labor categories and GSA CALC+ benchmarks (`pricing:rates`)
- `POST /api/v1/pricing/lcats` — Create a labor category (`pricing:write`, `Idempotency-Key`)
- `POST /api/v1/pricing/lcats/{lid}/benchmark` — Compute/import LCAT ceiling-rate benchmark (`pricing:write`, `Idempotency-Key`)
- `GET /api/v1/proposals/{oid}/price` — Get proposal price rollup and BOE (`pricing:read`; rate columns included only with `pricing:rates`)
- `POST /api/v1/proposals/{oid}/price/labor` — Add a priced labor line (`pricing:write`, `Idempotency-Key`)
- `POST /api/v1/proposals/{oid}/price/odcs` — Add an ODC line (`pricing:write`, `Idempotency-Key`)
- `GET /api/v1/teaming` — List teaming agreements & NDAs with SAM.gov exclusion status and workshare summary (`pricing:read`)
- `POST /api/v1/teaming` — Create a teaming agreement or NDA (`pricing:write`, `Idempotency-Key`)
