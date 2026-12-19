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
| Request ids | Every answer has `X-Request-Id` (a client-sent id of 8-64 safe characters is echoed). |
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
| `alerts:read` | Alerts (monitoring and security) with state and timing |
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
| `finance:read` | Contracts and budgets |
| `findings:read` | Findings from scans and checks |
| `findings:write` | Push scanner findings (bulk) and mark findings fixed or reopened |
| `grc:read` | RMF systems and OSCAL POA&M |
| `inventory:read` | Hardware inventory: asset tag, serial, lifecycle, warranty and end-of-life dates |
| `ipam:read` | Subnets, VLANs and VRFs |
| `kb:read` | Published self-service knowledge base articles |
| `licenses:read` | License use per product for this customer |
| `pii:read` | Extra: include personal details (names, usernames, email, phone, free-text notes) |
| `problems:read` | Problem records (ITIL problem management) |
| `reports:read` | Customer report snapshots |
| `software:read` | Software inventory per device |
| `tickets:read` | Tickets (no notes or attachments) |
| `tickets:write` | Create and update tickets and add notes |
| `vpn:read` | IPsec VPN tunnels: peers, crypto settings and status (never pre-shared keys) |
| `vulns:read` | Open CVEs with BOD 26-04 due dates |

| Method and path | Scope | Summary |
|---|---|---|
| `GET /api/v1/alerts` | `alerts:read` | List alerts |
| `GET /api/v1/assets` | `assets:read` | List assets (CMDB sync) |
| `POST /api/v1/assets` | `assets:write` | Create an asset |
| `GET /api/v1/assets/{aid}` | `assets:read` | Get one asset |
| `PATCH /api/v1/assets/{aid}` | `assets:write` | Update an asset (allow-listed fields) |
| `GET /api/v1/audit` | `audit:read` | Audit log of this customer's people |
| `GET /api/v1/audit/tokens` | `audit:read` | API token-use audit report |
| `GET /api/v1/auth/mfa/status` | `admin:read` | Get NIST 800-63B-4 password policy and WebAuthn/MFA status (no secrets) |
| `GET /api/v1/auth/sso/status` | `admin:read` | Get enterprise OIDC SSO and mTLS authentication status (no secrets) |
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
| `GET /api/v1/compliance` | `compliance:read` | Control status per device |
| `GET /api/v1/compliance/audit-windows` | `compliance:read` | List auditor assessment windows |
| `GET /api/v1/compliance/audit-windows/{wid}` | `compliance:read` | Get one auditor assessment window with in-scope frameworks, assets and action items |
| `GET /api/v1/compliance/audit-windows/{wid}/pbc` | `compliance:read` | List provided-by-client (PBC) request checklist items of an assessment window |
| `POST /api/v1/compliance/audit-windows/{wid}/pbc` | `compliance:write` | Add a provided-by-client (PBC) request to an assessment window |
| `GET /api/v1/compliance/crosswalks` | `compliance:read` | List compliance framework crosswalks (SOC 2, ISO 27001, HIPAA, PCI-DSS 4.0) |
| `GET /api/v1/compliance/crosswalks/{key}` | `compliance:read` | Evaluate one compliance framework crosswalk |
| `PATCH /api/v1/compliance/crosswalks/{key}` | `compliance:write` | Enable or disable a crosswalk framework for this organization |
| `GET /api/v1/compliance/export/pdf` | `compliance:read` | Download compliance auditor Executive Summary PDF |
| `GET /api/v1/compliance/export/zip` | `compliance:read` | Download compliance auditor ZIP package |
| `GET /api/v1/compliance/finding-controls` | `compliance:read` | Finding-to-control map with owners |
| `GET /api/v1/compliance/fti` | `compliance:read` | Get IRS Pub 1075 FTI safeguard status for this organization |
| `GET /api/v1/compliance/overlays` | `compliance:read` | List FedRAMP Rev 5 and DoD IL4/IL5 OSCAL 1.2.3 overlays |
| `GET /api/v1/compliance/overlays/{key}` | `compliance:read` | Evaluate one FedRAMP/DoD overlay or export its OSCAL 1.2.3 profile |
| `GET /api/v1/configs` | `configs:read` | List configuration backups |
| `GET /api/v1/configs/changes` | `configs:read` | List config change checks |
| `GET /api/v1/configs/{vid}` | `configs:read` | Get one configuration backup |
| `GET /api/v1/containers` | `assets:read` | List container and Kubernetes workloads |
| `POST /api/v1/containers/checkin` | none (public) | Container and Kubernetes agent telemetry check-in (X-Agent-Token) |
| `GET /api/v1/containers/{cid}` | `assets:read` | Get one container workload |
| `GET /api/v1/dependencies` | `assets:read` | List service dependency edges |
| `POST /api/v1/dependencies` | `assets:write` | Create a service dependency edge |
| `GET /api/v1/dependencies/blast-radius` | `assets:read` | Compute dependency blast radius for an asset or service |
| `DELETE /api/v1/dependencies/{dep_id}` | `assets:write` | Delete a service dependency edge |
| `GET /api/v1/edge-eos` | `edge:read` | BOD 26-02 end-of-support edge devices |
| `GET /api/v1/esign/verify` | `esign:read` | Verify the e-signature chain |
| `POST /api/v1/events/inbound` | `events:write` | Receive an HMAC-signed inbound event |
| `GET /api/v1/finance` | `finance:read` | Contracts and budgets |
| `GET /api/v1/findings` | `findings:read` | List findings |
| `POST /api/v1/findings` | `findings:write` | Push scanner findings (bulk) |
| `GET /api/v1/findings/{fid}` | `findings:read` | Get one finding |
| `PATCH /api/v1/findings/{fid}` | `findings:write` | Mark a finding fixed or reopened |
| `GET /api/v1/firewall/exposure-audit` | `compliance:read` | List perimeter vs. host exposure findings |
| `GET /api/v1/host-firewall/inventory` | `compliance:read` | List read-only host firewall inventory |
| `GET /api/v1/host-firewall/rules` | `compliance:read` | List host firewall rules |
| `GET /api/v1/host-firewall/syncs` | `compliance:read` | List host firewall agent sync reports |
| `GET /api/v1/integrations/jira-pagerduty` | `alerts:read` | List Jira Cloud and PagerDuty connector status (no secrets) |
| `GET /api/v1/integrations/jira-pagerduty/items` | `alerts:read` | List synced Jira Cloud issues and PagerDuty incidents |
| `GET /api/v1/inventory` | `inventory:read` | Hardware inventory |
| `GET /api/v1/ipam/subnets` | `ipam:read` | List subnets |
| `GET /api/v1/kb` | `kb:read` | List knowledge base articles |
| `GET /api/v1/licenses` | `licenses:read` | License use per product |
| `GET /api/v1/lifecycle` | `inventory:read` | List asset lifecycle and end-of-life status |
| `GET /api/v1/netbox/devices` | `inventory:read` | List NetBox devices |
| `GET /api/v1/netbox/prefixes` | `ipam:read` | List NetBox IPAM prefixes |
| `GET /api/v1/netbox/sites` | `inventory:read` | List NetBox sites |
| `GET /api/v1/network/junos/eol` | `inventory:read` | Junos software end-of-support status |
| `GET /api/v1/network/junos/logs` | `inventory:read` | Collected Junos logs |
| `GET /api/v1/openapi.json` | signed-in session or any valid token | This document |
| `GET /api/v1/pathtrace` | `assets:read` | List saved application path traces |
| `POST /api/v1/pathtrace/run` | `assets:read` | Run an offline application path trace simulation |
| `GET /api/v1/pathtrace/{tid}` | `assets:read` | Get one saved path trace with all hops |
| `POST /api/v1/pathtrace/{tid}/link-service` | `assets:write` | Link traced hops into the service dependency map |
| `GET /api/v1/problems` | `problems:read` | List problems |
| `GET /api/v1/reports` | `reports:read` | List customer report snapshots |
| `GET /api/v1/reports/catalog` | `reports:read` | List the report catalogue |
| `GET /api/v1/reports/runs` | `reports:read` | List report run history |
| `GET /api/v1/reports/schedules` | `reports:read` | List report schedules |
| `GET /api/v1/reports/{rid}` | `reports:read` | Get one report snapshot |
| `GET /api/v1/security/encryption-at-rest` | `compliance:read` | Get host database and storage encryption-at-rest posture |
| `GET /api/v1/software` | `software:read` | Software inventory per device |
| `GET /api/v1/systems` | `grc:read` | List RMF systems |
| `GET /api/v1/systems/{sid}/poam` | `grc:read` | OSCAL POA&M for a system |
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
| `admin:read` | blocklist_count, client_id_configured, client_secret_configured, groups_claim, history_count, issuer_url, min_len_mfa, min_len_single_factor, mtls_enabled, nist_63b4_enabled, oidc_enabled, provider_name, require_sso_standard_users, trusted_proxy_cidr_count, trusted_proxy_configured, webauthn_enabled, webauthn_enrolled_count |
| `alerts:read` | acked_by, acked_ts, alerts_on, asset_id, assigned_to, assignee, base_url, conn_id, enabled, external_key, id, kind, last_sync_msg, last_sync_ts, last_test_msg, last_test_ok, last_test_ts, message, org_id, poll_minutes, priority, project_key, repeat_count, resolved_ts, routing_key_set, secret_set, service_or_project, severity, snooze_until, status, synced_at, ticket_id, title, ts, updated_remote, url |
| `assets:read` | cluster_name, container_name, created_at, created_by, created_ts, criticality, cycles_detected, dest_fqdn, dest_ip, dest_port, direct_downstream_count, downstream.criticality, downstream.depth, downstream.id, downstream.name, downstream.path, downstream.site, downstream.type, downstream.via_label, downstream.via_rel, env_keys, exposed_ports, findings, findings_count, has_ha, health_probes, hops.asset_id, hops.device_name, hops.evidence, hops.hop_order, hops.input_tuple, hops.matched_rule, hops.redundancy, hops.redundancy_label, hops.stage, hops.stage_label, hops.translated_tuple, hops.verdict, host_asset_id, hostname, id, image, image_digest, impact_tier, impacted_assets_count, impacted_services_count, ip, last_changed, last_seen, mac, max_criticality, max_depth, max_depth_reached, mode, model, name, namespace, network_mode, notes, org_id, os_version, owner_group, pod_ip, pod_name, privileged, protocol, rel_label, rel_type, restart_count, run_as_root, runtime, sbom_summary, scrubbed_env_count, security_flags, seeds.criticality, seeds.id, seeds.name, seeds.site, seeds.type, serial, site, source_cidr, source_id, source_name, source_type, spof_count, state, status, summary, target_id, target_name, target_type, tenant_id, tls_certs, total_downstream_count, transitive_downstream_count, type, upstream.criticality, upstream.depth, upstream.id, upstream.name, upstream.site, upstream.type, upstream.via_label, upstream.via_rel, upstream_count, vendor |
| `assets:write` | created_by, created_edges, created_ts, criticality, deleted, edges.action, edges.id, edges.redundancy, edges.source_id, edges.target_id, hostname, id, ip, last_changed, last_seen, mac, model, name, notes, org_id, os_version, owner_group, rel_label, rel_type, serial, site, source_id, source_name, source_type, status, target_id, target_name, target_type, trace_id, type, updated_edges, vendor |
| `audit:read` | action, client_id, client_name, customer, denied_401, denied_403, err_4xx, err_5xx, hash, id, kind, last_ip, last_used, name, ok_2xx, org_id, prev_hash, rate_429, state, token_id, top_endpoints, total_requests, ts, who, window_days |
| `catalog:read` | actor, asset_id, catalog_id, change_id, created_ts, description, enabled, error, finished_ts, fulfillment_mode, group_name, handler_key, id, item_key, management_mode, name, needs_change, org_id, output, preview, priority, push_target, requested_mode, security_sensitive, started_ts, status, summary, supported_vendors, ticket_id, vendor_or_os |
| `catalog:write` | actor, asset_id, catalog_id, change_id, created_ts, enabled, error, finished_ts, fulfillment_id, handler_key, id, item_key, management_mode, org_id, output, preview, push_target, requested_mode, started_ts, status, summary, ticket_id, vendor_or_os |
| `certs:read` | alerting, aname, asset_id, cert_role, days, expires, fingerprint, host, id, issuer, key_size, key_type, kind, last_seen, name, not_after, not_before, org_id, port, sans, serial, sig_alg, status, subject, use, where |
| `changes:read` | approvals.approver, approvals.decision, approvals.group_name, approvals.step, approvals.ts, backout, change_key, change_type, close_code, cycles_detected, description, direct_downstream_count, downstream.criticality, downstream.depth, downstream.id, downstream.name, downstream.path, downstream.site, downstream.type, downstream.via_label, downstream.via_rel, end, id, impact_tier, impacted_assets_count, impacted_services_count, impl_result, max_criticality, max_depth, max_depth_reached, org_id, requester, risk, seeds.criticality, seeds.id, seeds.name, seeds.site, seeds.type, start, status, summary, ticket_id, title, total_downstream_count, transitive_downstream_count, upstream.criticality, upstream.depth, upstream.id, upstream.name, upstream.site, upstream.type, upstream.via_label, upstream.via_rel, upstream_count |
| `changes:write` | author, backout, change_id, change_key, change_type, close_code, description, end, id, impl_result, kind, org_id, requester, result, risk, source, start, status, summary, ticket_id, title, ts |
| `compliance:read` | account_id, action, applied_at, approved_by, asset, asset_id, assets, audit_retention_days, audit_retention_floor_days, audit_retention_ok, auditor_note, auditor_usernames, backend, base, change_id, check_id, checked_at, cis_controls, classification_marking, client_note, closed_message, closed_ts, cloud_attested, cloud_note, control_id, counts, coverage_pct, created_by, created_ts, critical_failed, data_class, db_backend, db_backend_encryption, db_backend_ready, db_backend_tls, db_encrypted, db_format, description, detail, direction, disk_encrypted, drift, due_date, effective_status, enabled, ends_at, evidence_artifact_id, evidence_name, evidence_sha256, expected_hash, expires_at, explanation, export_marking, failed, finding_id, finding_label, finding_status, finding_type, finished_at, fips_active, fips_warning, firewall, firewall_asset_id, framework, framework_keys, frameworks, fti_enabled, high_failed, host, host_fw, host_ip, id, impact_level, inventory, inventory_ts, key, licensed, listener, mechanism, mfa_enforced, mfa_enrolled_users, mfa_total_users, mode, nist_controls, org_id, org_name, oscal_version, output, owner, owner_username, passed, poam, port, port_label, protocol, provider, ready, recommended_profile, ref_code, region, remediation, remote_cidr, requested_by, resource_id, rule, ruleset_hash, run_id, scope_asset_ids, scope_id, service, severity, short_title, source, sprs_isolated, standard, started_at, starts_at, status, target_id, ticket_id, title, total_additional, total_checks, total_controls, triggered_by, ts, updated_by, updated_ts, vendor, version, who, window_id |
| `compliance:write` | auditor_note, client_note, control_id, created_by, created_ts, description, due_date, enabled, evidence_artifact_id, evidence_name, evidence_sha256, id, key, org_id, owner_username, ref_code, status, title, updated_by, updated_ts, window_id |
| `configs:read` | added, alert_id, asset, asset_id, baseline, change_id, change_key, config_text, decided_by, decided_ts, id, note, org_id, prev_id, removed, sha, size, source, status, ts, version_id, who, window_from, window_to |
| `edge:read` | deadline, done, edge_why, eos, id, model, name, on_list, org_id, os_version, rule, state, type, vendor |
| `esign:read` | active_alg, algorithms, head, ok, problems.id, problems.problem, records, unverifiable, unverifiable_note |
| `events:write` | action, alert_id, asset_id, event_type, id, org_id, received_at, severity, source, ticket_id, ticket_key, title, webhook_id |
| `finance:read` | budgets.amount, budgets.category, budgets.fy, budgets.org_id, contracts.asset_id, contracts.category, contracts.cost, contracts.id, contracts.kind, contracts.name, contracts.org_id, contracts.owner, contracts.renewal_date, contracts.start, contracts.tbm_pool, contracts.tbm_solution, contracts.tbm_tower, contracts.vendor, limit, page, total_budgets, total_contracts |
| `findings:read` | asset, asset_id, cve, disposition, first_seen, id, last_seen, org_id, port, ref, severity, source, status, title |
| `findings:write` | asset, asset_id, created, cve, disposition, first_seen, id, ids, last_seen, org_id, port, ref, reopened, severity, source, status, title, updated |
| `grc:read` | baseline, emass_id, id, impact_a, impact_c, impact_i, kind, name, org_id |
| `inventory:read` | asset_id, asset_tag, assigned_to, branch, content, criticality, device_count, device_type, end_of_engineering, end_of_support, eol, eosale, eosoftware, eosupport, facility, hostname, hw_eol_date, id, is_virtual, junos_branch, junos_status, life_status, lifecycle_state, lifecycle_status, line_count, log_file, manufacturer, model, name, org_id, os_eol_date, os_version, overall_eol, po_ref, present, primary_ip, region, release_type, remote_id, role, serial, sha256, site, site_name, slug, status, stock_location, support_end, ts, type, updated, vendor, version, warranty_end |
| `ipam:read` | cidr, description, gateway, id, org_id, prefix, present, remote_id, role, site, site_name, status, subnet_id, updated, vlan_id, vlan_name, vrf |
| `kb:read` | created, id, kind, next_review, org_id, owner_group, tags, title, updated |
| `licenses:read` | devices, installs, metric, named_users, product, prohibited, publisher |
| `problems:read` | created, fix_change_id, id, kb_article_id, org_id, owner, priority, problem_key, resolved_ts, service_id, status, title, updated |
| `reports:read` | alert_on_failure, alert_recorded, artifact_available, artifact_hash, audience, category, cdrl_id, created, cron, duration_ms, email, enabled, error_summary, fail_count, finished, fmt, formats, freq, href, html, id, key, last_run, last_status, name, needs_review, next_run, org_id, owner, paused_reason, period_from, period_to, ran_at, report_key, row_count, schedulable, schedule_id, schedule_name, sha256, size, status, tags, title, to_archive, to_email, triggered_by, tz, webhook, who |
| `software:read` | asset, asset_id, id, seen, software, source, version |
| `tickets:read` | asset_id, assignee, change_id, closed, created, description, due, group_name, id, org_id, priority, requester, status, ticket_key, title |
| `tickets:write` | asset_id, assignee, author, change_id, closed, created, description, due, group_name, id, key, note, org_id, priority, requester, status, ticket_id, ticket_key, title, ts, visibility |
| `vpn:read` | asset_id, b_asset_id, b_vendor, change_id, customer_name, id, ike_version, last_checked, last_status, local_id, local_ip, local_ts, mode, monitor_status, name, org_id, partner_contact_email, partner_contact_name, partner_contact_phone, peer_id, peer_ip, phase1_auth, phase1_dh, phase1_enc, phase1_lifetime, phase2_auth, phase2_enc, phase2_lifetime, phase2_pfs, remote_ts, routing, status, updated, vendor |
| `vulns:read` | aname, asset_id, automatable, bod_due, bod_rule, cve_id, first_seen, kev, kev_added, org_id, overdue, public_exposed, status, tech_impact |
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

* The **major version is in the URL**: `/api/v1/...`. `X-API-Version` on every answer says which version answered. An unknown version (`/api/v2/...` today) is a 404 with `error.code = unsupported_version` and `X-API-Supported-Versions`.
* The OpenAPI document has its own `info.version` (currently 1.5.0). Within v1 a change is **additive only**: new endpoints, new response fields, new optional parameters, new scopes, new error codes. Clients must ignore fields they do not know.
* A breaking change (removing or renaming a field, endpoint or scope, tightening validation of something that was accepted, changing a type or default) needs **/api/v2**. v1 keeps working next to it.
* <a id="deprecations"></a>Deprecation: an endpoint or field marked for removal answers with `Deprecation: true`, `Sunset: <HTTP date>` and `Link: <...>; rel="deprecation"`, is marked `deprecated` in the document, and is announced in the CHANGELOG. The Sunset date is at least **6 months** after the first release that carries the header. Nothing is deprecated today.
* v1 compatibility choices kept on purpose: `status` and `since` remain as the older filters; `detail` remains in error bodies; `limit` above the maximum is clamped, not refused.
* **1.5.0 security rulings (deliberate exceptions to additive-only):** every list now pages at 100 by default and 1000 at most (`assets`, `findings` and `systems` no longer return every row without `limit`, and `/licenses` uses the list envelope); `/finance` is paged; answers return only allow-listed fields; existing keys lost the `pii:read` an unreleased 0.42 build gave them; `/api/v1/openapi.json` needs a session or a key. Clients that read every row must follow `next_after_id` / `Link`.

## Not in the stable API

`/api/...` routes used by agents, collectors and MMIT's own pages (listed as internal, with the reason, in `app/p4/apispec.py`) are not covered by these promises. `tests/test_api_contract.py` fails when a new `/api` or `/oauth` route is neither documented nor listed there.
