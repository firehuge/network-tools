"""OpenAPI 3.1 for the MMIT integrator API, generated from the real FastAPI routes (B-36).

PUBLIC maps every documented (method, path) to its summary, scope and shape; INTERNAL lists every other /api or /oauth route with the reason it is not part of the
stable API. tests/test_api_contract.py fails when a route is in neither table, when a table row has no route, and when docs/api/openapi-v1.json is stale.
Regenerate the static copy with:  python -m app.p4.apispec --write"""
from __future__ import annotations
import copy, json, os, sys
from fastapi.routing import APIRoute
from .. import main as _main   # loads every module and route first (matters when this file is run as a script)
from . import tenancy as ten
from . import apiq
from . import apiread as R
from . import repcatalog as RC
from . import atrest as AR
from . import awsposture as AWP
from . import cloudposture as CP
from . import inbound_webhooks
from . import apiwrite
from . import catfulfill
from . import crosswalks
from . import auditview
from . import jirapd
from . import netbox as NB
from . import oidc as OIDC
from . import webauthn as WA
from . import sessions as SESS
from . import junos_netconf as JN
from . import lifecycle as LC
from . import servicedep as SD
from . import exposure as EXP
from . import pathtrace as PT
from . import intel as INT
from . import container_agent as CA
from . import evidence_auto as EA
from . import report_builder as RB
from . import execdash as EXD

MACHINE = "machine endpoint with its own shared token (agents, collectors, device reports); not the integrator API"
UI = "browser JSON for MMIT's own pages (session sign-in, CSRF); not a stable integration surface"

def _L(id_, summary, scope, tag, cols, *, desc="", extra=()):
    return dict(id=id_, kind="list", summary=summary, scope=scope, tag=tag, cols=cols, desc=desc, extra=extra)
def _P(id_, summary, scope, tag, cols, desc=""): return dict(id=id_, kind="list_py", summary=summary, scope=scope, tag=tag, cols=cols, desc=desc)
def _I(id_, summary, scope, tag, cols, desc=""): return dict(id=id_, kind="item", summary=summary, scope=scope, tag=tag, cols=cols, desc=desc)
def _O(id_, summary, scope, tag, desc=""): return dict(id=id_, kind="object", summary=summary, scope=scope, tag=tag, desc=desc)

PUBLIC = {
    ("GET", "/api/v1/assets"): _L("listAssets", "List assets (CMDB sync)", "assets:read", "Assets", apiq.COLS_ASSETS, extra=("changed_since",),
                                  desc="CMDB sync: hostname, serial, MAC, owner team, criticality and last_changed (moves only when a CMDB field changes, never on polling). "
                                       "Retired, wiped, disposed and deleted devices stay in the list with status retired, so a CMDB can retire them too. "
                                       "changed_since returns only devices changed on or after that date or date-time; page with limit and after_id."),
    ("GET", "/api/v1/assets/{aid}"): _I("getAsset", "Get one asset", "assets:read", "Assets", apiq.COLS_ASSETS),
    ("GET", "/api/v1/containers"): _P("listContainers", "List container and Kubernetes workloads", "assets:read", "Containers", CA.COLS_CONTAINER,
                                      desc="Read-only inventory of container and Kubernetes workloads collected by Node DaemonSet and Sidecar agents. Filter by cluster_name, namespace, mode, runtime, privileged, or state."),
    ("GET", "/api/v1/containers/{cid}"): _I("getContainer", "Get one container workload", "assets:read", "Containers", CA.COLS_CONTAINER_DETAIL,
                                            desc="Returns one container workload including exposed ports, security context flags, compliance findings, local TLS certificate metadata, health probes, and non-secret environment key names."),
    ("POST", "/api/v1/containers/checkin"): dict(id="checkinContainers", kind="public", auth=False, summary="Container and Kubernetes agent telemetry check-in (X-Agent-Token)", scope=None, tag="Containers", cols=CA.COLS_CHECKIN_RESULT,
                                                 desc="Agent-authenticated (X-Agent-Token) telemetry check-in for Node DaemonSet and Pod/Task Sidecar modes. Bounded payload size; secret-like environment keys are scrubbed server-side."),
    ("POST", "/api/v1/assets"): dict(id="createAsset", kind="create", summary="Create an asset", scope="assets:write", tag="Assets", model="AssetIn", cols=apiq.COLS_ASSETS,
                                      desc="Creates an asset for the token's customer (or a customer below it). An asset with the same name in that customer is a 409. Requires Idempotency-Key."),
    ("PATCH", "/api/v1/assets/{aid}"): dict(id="updateAsset", kind="update", summary="Update an asset (allow-listed fields)", scope="assets:write", tag="Assets", model="AssetPatchIn", cols=apiq.COLS_ASSETS,
                                            desc="Updates allow-listed asset fields. Path parameter aid accepts numeric ID, serial:<val>, hostname:<val>, external:<val>, or an identifier matched by external_id, serial or hostname within the token's customer. Requires per-tenant assets:write toggle and If-Match."),
    ("GET", "/api/v1/findings"): _L("listFindings", "List findings", "findings:read", "Findings", apiq.COLS_FINDINGS, extra=("status",),
                                    desc="status is the older exact-match filter; f_status uses the list grammar."),
    ("GET", "/api/v1/findings/{fid}"): _I("getFinding", "Get one finding", "findings:read", "Findings", apiwrite.COLS_FINDING_DETAIL),
    ("POST", "/api/v1/findings"): dict(id="pushFindings", kind="create", summary="Push scanner findings (bulk)", scope="findings:write", tag="Findings", model="FindingsBulkIn", cols=apiwrite.COLS_FINDINGS_BULK,
                                        desc="Bulk upserts 1 to 200 findings tagged with the scanner source (e.g. tenable, qualys, crowdstrike, defender). Requires per-tenant findings:write toggle and Idempotency-Key."),
    ("PATCH", "/api/v1/findings/{fid}"): dict(id="updateFinding", kind="update", summary="Mark a finding fixed or reopened", scope="findings:write", tag="Findings", model="FindingPatchIn", cols=apiwrite.COLS_FINDING_DETAIL,
                                              desc="Updates finding status to Fixed or Reopened/Open only (compliance verdicts are never writable over the API). Requires per-tenant findings:write toggle and If-Match."),
    ("GET", "/api/v1/systems"): _L("listSystems", "List RMF systems", "grc:read", "GRC", apiq.COLS_SYSTEMS),
    ("GET", "/api/v1/systems/{sid}/poam"): _O("getSystemPoam", "OSCAL POA&M for a system", "grc:read", "GRC", "An OSCAL plan-of-action-and-milestones document."),
    ("GET", "/api/v1/esign/verify"): _O("verifyEsign", "Verify the e-signature chain", "esign:read", "GRC"),
    ("GET", "/api/v1/changes"): _L("listChanges", "List changes with approvals", "changes:read", "Changes", apiq.COLS_CHANGES, extra=("since",), desc="Each change carries its approvals. since is the older filter for start >= date."),
    ("GET", "/api/v1/changes/{cid}"): _I("getChange", "Get one change", "changes:read", "Changes", apiwrite.COLS_CHANGE_DETAIL),
    ("POST", "/api/v1/changes"): dict(id="createChange", kind="create", summary="Create a change request (Draft)", scope="changes:write", tag="Changes", model="ChangeIn", cols=apiwrite.COLS_CHANGE_DETAIL,
                                       desc="Creates a Draft change request for the token's customer. Approvals remain human-only. Requires per-tenant changes:write toggle and Idempotency-Key."),
    ("PATCH", "/api/v1/changes/{cid}"): dict(id="updateChange", kind="update", summary="Update change status or implementation result", scope="changes:write", tag="Changes", model="ChangePatchIn", cols=apiwrite.COLS_CHANGE_DETAIL,
                                             desc="Updates implementation status (Approved and Rejected are human-only and never writable via API), implementation result, close code or window. Requires per-tenant changes:write toggle and If-Match."),
    ("POST", "/api/v1/changes/{cid}/evidence"): dict(id="addChangeEvidence", kind="create", summary="Attach implementation evidence to a change", scope="changes:write", tag="Changes", model="ChangeEvidenceIn", cols=apiwrite.COLS_CHANGE_EVIDENCE,
                                                     desc="Records masked implementation logs or verification results on a change. Requires per-tenant changes:write toggle and Idempotency-Key."),
    ("GET", "/api/v1/catalog"): dict(id="listCatalog", kind="keyset", summary="List service catalog items for this organization", scope="catalog:read", tag="Catalog", cols=catfulfill.COLS_CATALOG, extra=("include_disabled",),
                                     desc="Lists service catalog items with Auto-fulfilled vs Manual mode, supported vendors/OSes, and per-org enabled status. Pages with limit (100 default, 1000 max) and after_id."),
    ("PATCH", "/api/v1/catalog/{cid}/visibility"): dict(id="setCatalogVisibility", kind="update", summary="Enable or hide a service catalog item for this organization", scope="catalog:write", tag="Catalog", model="CatalogVisibilityIn", cols=catfulfill.COLS_VISIBILITY,
                                                        desc="Per-tenant toggle to show or hide a catalog item from requesters in this organization."),
    ("GET", "/api/v1/catalog/{cid}/asset-schema"): dict(id="getCatalogAssetSchema", kind="item", summary="Resolve vendor/OS form schema and push target for an asset", scope="catalog:read", tag="Catalog", cols=catfulfill.COLS_ASSET_SCHEMA, extra=("asset_id",),
                                                        desc="Detects the target asset's vendor/OS, standalone vs controller-managed push target, effective fulfillment mode, and vendor-specific form fields."),
    ("POST", "/api/v1/catalog/{cid}/order"): dict(id="orderCatalogItem", kind="create", summary="Submit a service catalog request", scope="catalog:write", tag="Catalog", model="CatalogOrderIn", cols=catfulfill.COLS_ORDER_OUT,
                                                  desc="Submits a service catalog request, opening a ticket, linked change (if required) with ITIL 4 / ISO 20000-1 approvals, and a pending/manual fulfillment record with preview. Never executes fulfillment before approval. Requires Idempotency-Key."),
    ("GET", "/api/v1/catalog/fulfillments"): dict(id="listCatalogFulfillments", kind="keyset", summary="List service catalog fulfillment records", scope="catalog:read", tag="Catalog", cols=catfulfill.COLS_FULFILLMENT, extra=("change_id", "ticket_id", "status"),
                                                  desc="Lists catalog fulfillment records scoped to this customer. Pages with limit (100 default, 1000 max) and after_id."),
    ("GET", "/api/v1/catalog/fulfillments/{fid}"): _I("getCatalogFulfillment", "Get one catalog fulfillment record with preview and output", "catalog:read", "Catalog", catfulfill.COLS_FULFILLMENT),
    ("POST", "/api/v1/catalog/fulfillments/{fid}/execute"): dict(id="executeCatalogFulfillment", kind="create", summary="Execute an already-approved catalog fulfillment", scope="catalog:write", tag="Catalog", model="CatalogExecuteIn", cols=catfulfill.COLS_FULFILLMENT,
                                                                 desc="Runs the registered fulfiller for an already-Approved fulfillment record. Strictly refuses execution (409 approval_required) before approval, and is idempotent if already succeeded."),
    ("GET", "/api/v1/tickets"): _L("listTickets", "List tickets", "tickets:read", "Tickets", apiq.COLS_TICKETS, extra=("status",), desc="No notes or attachments. status is the older exact-match filter."),
    ("GET", "/api/v1/tickets/{tid}"): _I("getTicket", "Get one ticket", "tickets:read", "Tickets", apiq.COLS_TICKETS + [("description", "Description"), ("ticket_key", "Key")]),
    ("POST", "/api/v1/tickets"): dict(id="createTicket", kind="create", summary="Create a ticket", scope="tickets:write", tag="Tickets", model="TicketIn", cols=apiq.COLS_TICKETS,
                                       desc="Creates a ticket for the token's customer (or a customer below it) as the API client. Requires Idempotency-Key."),
    ("PATCH", "/api/v1/tickets/{tid}"): dict(id="updateTicket", kind="update", summary="Update ticket status, assignee, priority or group", scope="tickets:write", tag="Tickets", model="TicketPatchIn", cols=apiq.COLS_TICKETS + [("description", "Description"), ("ticket_key", "Key")],
                                             desc="Updates allow-listed ticket fields, including close (Closed/Resolved) and reopen (Open/In Progress). Requires per-tenant tickets:write toggle and If-Match."),
    ("POST", "/api/v1/tickets/{tid}/notes"): dict(id="addTicketNote", kind="create", summary="Add a note to a ticket", scope="tickets:write", tag="Tickets", model="TicketNoteIn", cols=apiwrite.COLS_TICKET_NOTE,
                                                  desc="Adds an internal or customer-visible note to a ticket. Requires per-tenant tickets:write toggle and Idempotency-Key."),
    ("POST", "/api/v1/events/inbound"): dict(id="ingestInboundEvent", kind="create", summary="Receive an HMAC-signed inbound event", scope="events:write", tag="Events",
                                             model="InboundEventIn", cols=inbound_webhooks.COLS_INBOUND_EVENT, hmac=True,
                                             desc="Receives an HMAC-SHA256 signed event from an external monitoring or SIEM tool (Splunk, Zabbix, PRTG) and creates an alert or incident for the target customer. Requires X-MMIT-Signature (t=<unix>,v1=<hex>) and Idempotency-Key."),
    ("GET", "/api/v1/finance"): dict(id="getFinance", kind="paged_object", summary="Contracts and budgets", scope="finance:read", tag="Finance",
                                      desc="Object with contracts and budgets, paged together: limit (100 by default, 1000 at most) and page apply to each list; next_page is null on the last page."),
    ("GET", "/api/v1/software"): _L("listSoftware", "Software inventory per device", "software:read", "Software", apiq.COLS_SOFTWARE),
    ("GET", "/api/v1/licenses"): _P("listLicenses", "License use per product", "licenses:read", "Software", R.COLS_LICENSES,
                                    desc="Installs and named users per product in this customer. Shared entitlement pools are not shown (they span customers)."),
    ("GET", "/api/v1/audit"): dict(id="listAudit", kind="keyset", summary="Audit log of this customer's people", scope="audit:read", tag="Audit", extra=("since", "until"),
                                    desc="Hash-chained audit entries by this customer's people and this API client. Pages with limit and after_id; since and until are dates."),
    ("GET", "/api/v1/audit/tokens"): dict(_P("listTokenAudit", "API token-use audit report", "audit:read", "Audit", apiq.COLS_TOKEN_AUDIT,
                                             desc="Per-key API usage summary (request counts, 2xx/401/403/4xx/5xx, last used, last direct IP, top endpoints) over the last days (1-365, default 30), scoped to this token's allowed customers. Never returns raw secrets or full hashes."),
                                          extra=("days",)),
    ("GET", "/api/v1/vulns"): _P("listVulns", "Open CVEs with BOD 26-04 due dates", "vulns:read", "Vulnerabilities", apiq.COLS_VULNS),
    ("GET", "/api/v1/edge-eos"): _P("listEdgeEos", "BOD 26-02 end-of-support edge devices", "edge:read", "Vulnerabilities", apiq.COLS_EDGE),
    ("GET", "/api/v1/alerts"): _L("listAlerts", "List alerts", "alerts:read", "Alerts", R.COLS_ALERTS, extra=("status",),
                                  desc="status=open (not resolved) or status=resolved. acked_by and assigned_to need pii:read."),
    ("GET", "/api/v1/certs"): _L("listCerts", "List certificates", "certs:read", "Certificates", R.COLS_CERTS, desc="Metadata only: private keys, CSRs and PEM are never returned."),
    ("GET", "/api/v1/certs/expiring"): _P("listExpiringCerts", "Expiring soon: certificates by days left", "certs:read", "Certificates", R.COLS_EXPIRING,
                                         desc="The Expiring soon list: status is expired, critical (7 days or less by default), warning (30 days or less by default) or healthy. Metadata only: keys and PEM are never returned. Filters use the list grammar, e.g. f_status=critical."),
    ("GET", "/api/v1/compliance/finding-controls"): _P("listFindingControls", "Finding-to-control map with owners", "compliance:read", "Compliance", R.COLS_FCTRL,
                                                       desc="Which controls each finding maps to (STIG, SCAP, CVE or manual), with the finding's owner or the device's owner team. owner needs pii:read. Control IDs only, no benchmark text."),
    ("GET", "/api/v1/compliance/export/pdf"): dict(id="exportCompliancePdf", kind="doc", media_type="application/pdf", summary="Download compliance auditor Executive Summary PDF", scope="compliance:read", tag="Compliance",
                                                   desc="Offline Executive Summary PDF built from the single compliance status rule. Optional org_id and asset_id narrow the scope (within the token's allowed customers). Personal details (prepared_by, exception/action-item owners) need pii:read."),
    ("GET", "/api/v1/compliance/export/zip"): dict(id="exportComplianceZip", kind="doc", media_type="application/zip", summary="Download compliance auditor ZIP package", scope="compliance:read", tag="Compliance",
                                                   desc="Deterministic offline auditor ZIP containing executive-summary.pdf, CSV/JSON device/control/finding/exception tables, redacted evidence proofs, SHA256SUMS, manifest.json and manifest.sig. Optional org_id and asset_id narrow the scope. Personal details need pii:read."),
    ("GET", "/api/v1/compliance/audit-windows"): _P("listAuditorAssessmentWindows", "List auditor assessment windows", "compliance:read", "Compliance", auditview.COLS_WINDOW,
                                                    desc="Time-bounded read-only assessment windows of the token's customers, with stored and effective status."),
    ("GET", "/api/v1/compliance/audit-windows/{wid}"): _I("getAuditorAssessmentWindow", "Get one auditor assessment window with in-scope frameworks, assets and action items", "compliance:read", "Compliance", auditview.COLS_WINDOW,
                                                          desc="Returns 403 window_closed when the window has expired or was closed early."),
    ("GET", "/api/v1/compliance/audit-windows/{wid}/pbc"): _P("listAuditorAssessmentPbc", "List provided-by-client (PBC) request checklist items of an assessment window", "compliance:read", "Compliance", auditview.COLS_PBC),
    ("POST", "/api/v1/compliance/audit-windows/{wid}/pbc"): dict(id="createAuditorAssessmentPbc", kind="create", summary="Add a provided-by-client (PBC) request to an assessment window", scope="compliance:write", tag="Compliance", model="PbcCreateIn", cols=auditview.COLS_PBC,
                                                                   desc="Creates a PBC item with status requested. Requires the per-tenant compliance:write toggle and Idempotency-Key."),
    ("GET", "/api/v1/compliance/crosswalks"): _P("listComplianceCrosswalks", "List compliance framework crosswalks (SOC 2, ISO 27001, HIPAA, PCI-DSS 4.0)", "compliance:read", "Compliance", crosswalks.COLS_CROSSWALK,
                                                 desc="Returns all available crosswalk frameworks with per-organization enablement and live NIST 800-53 rollup counts."),
    ("GET", "/api/v1/compliance/crosswalks/{key}"): _I("getComplianceCrosswalk", "Evaluate one compliance framework crosswalk", "compliance:read", "Compliance", crosswalks.COLS_CROSSWALK,
                                                       desc="Returns all requirements for the named crosswalk with live NIST 800-53 status and any manual attestations."),
    ("PATCH", "/api/v1/compliance/crosswalks/{key}"): dict(id="toggleComplianceCrosswalk", kind="update", summary="Enable or disable a crosswalk framework for this organization", scope="compliance:write", tag="Compliance", model="CrosswalkToggleIn", cols=crosswalks.COLS_CROSSWALK_TOGGLE,
                                                           desc="Toggles whether a crosswalk framework is active for the token's organization."),
    ("GET", "/api/v1/compliance/overlays"): _P("listComplianceOverlays", "List FedRAMP Rev 5 and DoD IL4/IL5 OSCAL 1.2.3 overlays", "compliance:read", "Compliance", crosswalks.COLS_OVERLAY,
                                               desc="Returns all available OSCAL 1.2.3 overlays with live NIST 800-53 coverage."),
    ("GET", "/api/v1/compliance/overlays/{key}"): _I("getComplianceOverlay", "Evaluate one FedRAMP/DoD overlay or export its OSCAL 1.2.3 profile", "compliance:read", "Compliance", crosswalks.COLS_OVERLAY,
                                                     desc="Pass format=oscal to retrieve an OSCAL 1.2.3 profile JSON document."),
    ("GET", "/api/v1/cloud/aws/posture"): _L("listAwsPostureRuns", "List AWS cloud posture scan runs", "compliance:read", "Compliance", AWP.COLS_POSTURE_RUNS,
                                             desc="Read-only AWS posture scan run summaries for the token's allowed organizations."),
    ("GET", "/api/v1/cloud/aws/findings"): _L("listAwsPostureFindings", "List AWS cloud posture findings", "compliance:read", "Compliance", AWP.COLS_POSTURE_FINDINGS,
                                              desc="Read-only AWS posture findings across IAM, S3, EC2, Security Groups, CloudTrail, and KMS with NIST 800-53 and CIS AWS control IDs (no licensed text)."),
    ("GET", "/api/v1/cloud/azure/posture"): _P("listAzurePostureRuns", "List Azure cloud posture scan runs", "compliance:read", "Compliance", CP.COLS_POSTURE_RUNS,
                                               desc="Read-only Azure posture scan run summaries for the token's allowed organizations."),
    ("GET", "/api/v1/cloud/azure/findings"): _P("listAzurePostureFindings", "List Azure cloud posture findings", "compliance:read", "Compliance", CP.COLS_POSTURE_FINDINGS,
                                                desc="Read-only Azure posture findings across IAM/MFA, Storage, Logging, Encryption, and Network with NIST 800-53 and CIS Azure control IDs (no licensed text)."),
    ("GET", "/api/v1/cloud/gcp/posture"): _P("listGcpPostureRuns", "List GCP cloud posture scan runs", "compliance:read", "Compliance", CP.COLS_POSTURE_RUNS,
                                             desc="Read-only GCP posture scan run summaries for the token's allowed organizations."),
    ("GET", "/api/v1/cloud/gcp/findings"): _P("listGcpPostureFindings", "List GCP cloud posture findings", "compliance:read", "Compliance", CP.COLS_POSTURE_FINDINGS,
                                              desc="Read-only GCP posture findings across IAM/MFA, Storage, Logging, Encryption, and Network with NIST 800-53 and CIS GCP control IDs (no licensed text)."),
    ("GET", "/api/v1/security/encryption-at-rest"): _I("getEncryptionAtRest", "Get host database and storage encryption-at-rest posture", "compliance:read", "Compliance", AR.COLS_ATREST,
                                                      desc="Read-only encryption-at-rest posture for the SQLite database and host storage layer. Returns posture metadata only; never exposes host paths or secrets."),
    ("GET", "/api/v1/auth/sso/status"): _I("getAuthSsoStatus", "Get enterprise OIDC SSO and mTLS authentication status (no secrets)", "admin:read", "Security", OIDC.COLS_SSO_STATUS,
                                           desc="Read-only enterprise authentication configuration status for OIDC SSO and fail-closed mTLS/PIV proxy header auth. Never returns client secrets or credentials."),
    ("GET", "/api/v1/network/junos/eol"): _P("listJunosEol", "Junos software end-of-support status", "inventory:read", "Inventory", JN.COLS_EOL,
                                            desc="Latest Junos software version and end-of-support status (supported, approaching_eol, eol, unknown) collected over NETCONF for each Juniper device the key may see. Optional asset_id filters to one device."),
    ("GET", "/api/v1/network/junos/logs"): _P("listJunosLogs", "Collected Junos logs", "inventory:read", "Inventory", JN.COLS_LOGS,
                                             desc="Junos log files collected over NETCONF (allow-listed log files only), with secrets redacted. Optional asset_id filters to one device."),
    ("GET", "/api/v1/network/junos/certs"): _P("listJunosPkiCerts", "Junos PKI certificates", "inventory:read", "Inventory", JN.COLS_CERTS,
                                              desc="Local and CA X.509 certificates collected from Junos devices over NETCONF with expiry status (valid, expiring_soon, expired, unknown). Optional asset_id filters to one device."),
    ("GET", "/api/v1/network/junos/logs/convert"): _I("convertJunosLogs", "Convert collected Junos logs to CEF, RFC 5424, JSON, or CSV", "inventory:read", "Inventory", JN.COLS_LOG_CONVERT,
                                                     desc="Converts a collected Junos log snapshot (secrets redacted) into SIEM-ready CEF, RFC 5424 syslog, JSON, or formula-safe CSV. Optional log_id, asset_id, and fmt query parameters."),
    ("GET", "/api/v1/auth/mfa/status"): _I("getAuthMfaStatus", "Get NIST 800-63B-4 password policy and WebAuthn/MFA status (no secrets)", "admin:read", "Security", WA.COLS_MFA_STATUS,
                                           desc="Read-only password policy (NIST SP 800-63B-4 profile, blocklist, history) and WebAuthn/FIDO2 enrollment status. Never returns secrets or credentials."),
    ("GET", "/api/v1/auth/sessions/policy"): _I("getAuthSessionPolicy", "Get concurrent-session and per-role timeout policy", "admin:read", "Security", SESS.COLS_SESSION_POLICY,
                                                desc="Read-only session control policy including concurrent-session limits, eviction vs reject policy, and per-role idle lock and absolute timeouts."),
    ("PUT", "/api/v1/auth/sessions/policy"): dict(id="updateAuthSessionPolicy", kind="update", summary="Update concurrent-session and per-role timeout policy", scope="admin:write", tag="Security", model="SessionPolicyUpdateIn", cols=SESS.COLS_SESSION_POLICY,
                                                  desc="Update session limit policy (evict or reject), per-role concurrent session limits, and per-role idle lock and absolute session timeouts."),
    ("GET", "/api/v1/compliance/fti"): _I("getComplianceFtiStatus", "Get IRS Pub 1075 FTI safeguard status for this organization", "compliance:read", "Compliance", crosswalks.COLS_FTI,
                                          desc="Returns data_class, mandatory MFA status, FIPS posture warning, 7-year audit retention compliance, and export marking."),
        ("GET", "/api/v1/compliance"): _P("listCompliance", "Control status per device", "compliance:read", "Compliance", R.COLS_COMPLIANCE,
                                      desc="Framework and control IDs with the status; no benchmark text (licensed content stays in your own MMIT). who needs pii:read."),
    ("GET", "/api/v1/integrations/jira-pagerduty"): _P("listJiraPagerDutyConnections", "List Jira Cloud and PagerDuty connector status (no secrets)", "alerts:read", "Integrations", jirapd.COLS_CONN),
    ("GET", "/api/v1/integrations/jira-pagerduty/items"): _P("listJiraPagerDutyItems", "List synced Jira Cloud issues and PagerDuty incidents", "alerts:read", "Integrations", jirapd.COLS_ITEM),
    ("GET", "/api/v1/configs"): _L("listConfigs", "List configuration backups", "configs:read", "Configurations", R.COLS_CONFIGS, desc="Metadata only. who needs pii:read."),
    ("GET", "/api/v1/configs/changes"): _L("listConfigChanges", "List config change checks", "configs:read", "Configurations", R.COLS_CFGCHANGES, extra=("status",),
                                           desc="Scheduled config change checks, one row per changed backup. status is Authorized (an approved change ticket covered it), Unapproved (raises one CONFIG_UNAPPROVED_CHANGE alert) or Acknowledged. Metadata only: no configuration text. decided_by and note need pii:read."),
    ("GET", "/api/v1/configs/{vid}"): _I("getConfig", "Get one configuration backup", "configs:read", "Configurations", R.COLS_CONFIGS + [("config_text", "Configuration text (needs config_text:read; secrets redacted)")],
                                         desc="config_text is present only when the token also has config_text:read, and passwords, keys and communities are always replaced by markers."),
    ("GET", "/api/v1/inventory"): _L("listInventory", "Hardware inventory", "inventory:read", "Inventory", R.COLS_INVENTORY, desc="assigned_to needs pii:read."),
    ("GET", "/api/v1/ipam/subnets"): _L("listSubnets", "List subnets", "ipam:read", "IPAM", R.COLS_SUBNETS),
    ("GET", "/api/v1/netbox/sites"): _P("listNetboxSites", "List NetBox sites", "inventory:read", "Inventory", NB.COLS_SITES, desc="Sites synced from the read-only NetBox CMDB/IPAM connector for this customer."),
    ("GET", "/api/v1/netbox/devices"): _P("listNetboxDevices", "List NetBox devices", "inventory:read", "Inventory", NB.COLS_DEVICES, desc="Devices synced from NetBox and linked to MMIT assets for this customer."),
    ("GET", "/api/v1/netbox/prefixes"): _P("listNetboxPrefixes", "List NetBox IPAM prefixes", "ipam:read", "IPAM", NB.COLS_PREFIXES, desc="IPAM prefixes synced from NetBox and linked to MMIT subnets for this customer."),
    ("GET", "/api/v1/kb"): _L("listKb", "List knowledge base articles", "kb:read", "Knowledge", R.COLS_KB, desc="Published self-service articles only; internal runbooks are never returned."),
    ("GET", "/api/v1/problems"): _L("listProblems", "List problems", "problems:read", "Service desk", R.COLS_PROBLEMS, desc="owner needs pii:read."),
    ("GET", "/api/v1/reports"): _L("listReports", "List customer report snapshots", "reports:read", "Reports", R.COLS_REPORTS, desc="who needs pii:read."),
    ("GET", "/api/v1/reports/{rid}"): _I("getReport", "Get one report snapshot", "reports:read", "Reports", R.COLS_REPORTS + [("html", "The report (HTML)")]),
    ("GET", "/api/v1/reports/catalog"): _P("listReportCatalog", "List the report catalogue", "reports:read", "Reports", RC.COLS_CATALOG, desc="Every built-in report that can be scheduled, with its category and tags. Platform-wide reports are not listed."),
    ("GET", "/api/v1/reports/schedules"): _L("listReportSchedules", "List report schedules", "reports:read", "Reports", RC.COLS_SCHED, desc="Schedules of the customers this key may see. Schedules with no organisation are left out."),
    ("GET", "/api/v1/report-builder/schema"): dict(id="getReportBuilderSchema", kind="object", summary="Get allowlisted report builder entities, columns, safe joins, and operators", scope="reports:read", tag="Reports",
                                                   desc="Returns the hardcoded allowlist of queryable entities, safe joins, column types, operators, calculated functions, and row limits."),
    ("GET", "/api/v1/report-builder/saved"): _P("listSavedCustomReports", "List saved custom reports", "reports:read", "Reports", RB.COLS_SAVED_REPORTS,
                                                desc="Lists tenant-scoped and visibility-scoped saved custom report definitions."),
    ("GET", "/api/v1/report-builder/saved/{rid}"): dict(id="getSavedCustomReport", kind="object", summary="Get one saved custom report definition", scope="reports:read", tag="Reports",
                                                        desc="Returns one saved custom report definition if the calling token has organization and visibility access."),
    ("POST", "/api/v1/report-builder/preview"): dict(id="previewCustomReport", kind="create", summary="Execute a read-only custom report preview", scope="reports:read", tag="Reports", model="ReportPreviewIn", cols=RB.COLS_PREVIEW,
                                                     desc="Compiles and runs an allowlist-only parameterized report query capped at 100 rows."),
    ("POST", "/api/v1/report-builder/saved"): dict(id="createSavedCustomReport", kind="create", summary="Create a saved custom report definition", scope="reports:write", tag="Reports", model="SavedReportIn", cols=RB.COLS_SAVED_REPORTS,
                                                   desc="Validates and saves a tenant-scoped custom report definition with private, role, or org visibility."),
    ("DELETE", "/api/v1/report-builder/saved/{rid}"): _O("deleteSavedCustomReport", "Delete a saved custom report", "reports:write", "Reports",
                                                         desc="Deletes a saved custom report owned by the calling API client or an organization administrator."),
    ("GET", "/api/v1/reports/runs"): _P("listReportRuns", "List report run history", "reports:read", "Reports", RC.COLS_RUNS, desc="Runs of the customers this key may see: status, duration, rows, SHA-256 and error summary. Runs with no organisation are left out."),
    ("GET", "/api/v1/vpn-tunnels"): _L("listVpnTunnels", "List IPsec VPN tunnels", "vpn:read", "VPN", R.COLS_VPN,
                                       desc="Pre-shared keys are never returned. partner_contact_* need pii:read."),
    ("GET", "/api/v1/lifecycle"): _P("listLifecycle", "List asset lifecycle and end-of-life status", "inventory:read", "Inventory", LC.COLS_LIFECYCLE,
                                     desc="Resolved hardware and OS/firmware lifecycle milestones per asset, including offline Juniper Junos branch EoE/EoS resolution and NETCONF software snapshots."),
    ("GET", "/api/v1/dependencies"): _P("listDependencies", "List service dependency edges", "assets:read", "Dependencies", SD.COLS_DEPS,
                                        desc="Tenant-scoped dependency edges between devices (assets) and business services."),
    ("POST", "/api/v1/dependencies"): dict(id="createDependency", kind="create", summary="Create a service dependency edge", scope="assets:write", tag="Dependencies", model="DependencyIn", cols=SD.COLS_DEPS,
                                           desc="Creates a tenant-scoped dependency edge between two assets or services. Rejects self-loops (400) and duplicate edges (409). Requires Idempotency-Key."),
    ("DELETE", "/api/v1/dependencies/{dep_id}"): _O("deleteDependency", "Delete a service dependency edge", "assets:write", "Dependencies",
                                                    desc="Deletes a tenant-scoped service dependency edge by ID."),
    ("GET", "/api/v1/dependencies/blast-radius"): dict(id="getDependencyBlastRadius", kind="object", summary="Compute dependency blast radius for an asset or service", scope="assets:read", tag="Dependencies",
                                                       extra=("entity_type", "entity_id", "max_depth"),
                                                       desc="Cycle-safe recursive traversal returning upstream dependencies, downstream impacted assets/services, impact tier, and plain-English summary."),
    ("GET", "/api/v1/changes/{cid}/blast-radius"): dict(id="getChangeBlastRadius", kind="object", summary="Compute dependency blast radius for a change request", scope="changes:read", tag="Changes",
                                                        extra=("max_depth",),
                                                        desc="Cycle-safe recursive blast-radius traversal across all assets and services linked to a change request."),
    ("GET", "/api/v1/firewall/exposure-audit"): _P("listExposureAudit", "List perimeter vs. host exposure findings", "compliance:read", "Firewall", EXP.COLS_EXPOSURE,
                                                   desc="Read-only, tenant-scoped cross-check of PAN-OS, FortiGate and Junos perimeter allow rules against server listening ports and host firewall rules. "
                                                        "Filter with finding_type, severity, vendor and asset_id."),
    ("GET", "/api/v1/evidence/artifacts"): _P("listEvidenceArtifacts", "List evidence vault artifacts", "compliance:read", "Compliance", EA.COLS_ARTIFACTS,
                                              desc="List tenant-scoped evidence vault artifacts with SHA-256 digests and offline OCR/text extraction status."),
    ("GET", "/api/v1/evidence/artifacts/{aid}"): dict(id="getEvidenceArtifact", kind="object", summary="Get one evidence vault artifact with links and extracted text", scope="compliance:read", tag="Compliance",
                                                      desc="Returns artifact metadata, SHA-256 digest, extracted text, and linked controls."),
    ("POST", "/api/v1/evidence/artifacts/{aid}/verify"): dict(id="verifyEvidenceArtifact", kind="create", summary="Verify SHA-256 integrity of a stored evidence artifact", scope="compliance:read", tag="Compliance", model="ArtifactVerifyIn", cols=(),
                                                              desc="Re-hashes the stored evidence file on disk and compares against the recorded SHA-256 digest."),
    ("GET", "/api/v1/evidence/class-c"): _P("listClassCCaptures", "List guided manual evidence capture items", "compliance:read", "Compliance", EA.COLS_CLASS_C,
                                            desc="List guided manual-control evidence capture workflows with computed Current, Due Soon, and Overdue status."),
    ("POST", "/api/v1/evidence/class-c"): dict(id="createClassCCapture", kind="create", summary="Create a guided manual evidence capture item", scope="compliance:write", tag="Compliance", model="ClassCCreateIn", cols=EA.COLS_CLASS_C,
                                               desc="Creates a tenant-scoped manual-control capture workflow with checklist, owner, and review cadence."),
    ("GET", "/api/v1/evidence/class-c/reminders"): _P("listClassCReminders", "List Due Soon and Overdue manual evidence renewal reminders", "compliance:read", "Compliance", EA.COLS_CLASS_C,
                                                      desc="Returns manual-control capture items whose renewal status is Overdue or Due Soon, sorted by next_due_ts."),
    ("GET", "/api/v1/oscal/diffs"): _P("listOscalDiffs", "List saved OSCAL assessment-results diffs", "compliance:read", "Compliance", EA.COLS_OSCAL_DIFFS,
                                       desc="List saved OSCAL assessment-results control diff summaries for allowed organizations."),
    ("POST", "/api/v1/oscal/diffs"): dict(id="createOscalDiff", kind="create", summary="Compare two OSCAL assessment-results JSON documents", scope="compliance:write", tag="Compliance", model="OscalDiffIn", cols=EA.COLS_OSCAL_DIFFS,
                                          desc="Computes and stores a deterministic control-by-control diff (newly passing, regressions, unchanged, added, removed)."),
    ("GET", "/api/v1/oscal/diffs/{did}"): dict(id="getOscalDiff", kind="object", summary="Get one saved OSCAL assessment-results diff with all control rows", scope="compliance:read", tag="Compliance",
                                               desc="Returns summary deltas and control-by-control diff buckets for a saved OSCAL assessment-results comparison."),
    ("GET", "/api/v1/pathtrace"): _P("listPathTraces", "List saved application path traces", "assets:read", "Path Tracing", PT.COLS_TRACES,
                                     desc="Lists tenant-scoped saved end-to-end application path traces with verdict, SPOF count, and HA status."),
    ("GET", "/api/v1/pathtrace/{tid}"): dict(id="getPathTrace", kind="object", summary="Get one saved path trace with all hops", scope="assets:read", tag="Path Tracing",
                                             desc="Returns one tenant-scoped path trace including ordered DNS, firewall, load balancer, host, and listener hops."),
    ("POST", "/api/v1/pathtrace/run"): dict(id="runPathTrace", kind="create", summary="Run an offline application path trace simulation", scope="assets:read", tag="Path Tracing", model="PathTraceRunIn", cols=PT.COLS_TRACES,
                                            desc="Read-only offline simulation over cached DNS, firewall, load balancer, and host snapshots (uses documentation IPs such as 198.51.100.10/32 -> 203.0.113.20). Set save=true to store the trace."),
    ("POST", "/api/v1/pathtrace/{tid}/link-service"): dict(id="linkPathTraceToServiceMap", kind="create", summary="Link traced hops into the service dependency map", scope="assets:write", tag="Path Tracing", model="PathTraceLinkIn", cols=PT.COLS_LINK,
                                                           desc="Creates or updates service dependency edges between consecutive asset hops with SPOF/HA redundancy metadata."),
    ("GET", "/api/v1/intel/awards"): _P("listIntelAwards", "List market intelligence awards", "intel:read", "Market Intelligence", INT.COLS_AWARDS,
                                        desc="Lists tenant-scoped awards imported from USAspending, SAM Contract Awards, or offline CSV/JSON."),
    ("GET", "/api/v1/intel/recompetes"): _P("listIntelRecompetes", "List expiring recompete awards", "intel:read", "Market Intelligence", INT.COLS_AWARDS,
                                            desc="Lists awards expiring within the requested recompete horizon (default 24 months), sorted soonest first."),
    ("POST", "/api/v1/intel/awards/import"): dict(id="importIntelAwards", kind="create", summary="Import normalized awards into market intelligence", scope="intel:write", tag="Market Intelligence",
                                                  model="IntelAwardsImportIn", cols=INT.COLS_IMPORT_RESULT,
                                                  desc="Upserts one or more normalized award records into tenant-scoped market intelligence. Requires Idempotency-Key."),
    ("GET", "/api/v1/intel/entities/{uei}"): _I("getIntelEntity", "Get entity profile and advisory exclusion status", "intel:read", "Market Intelligence", INT.COLS_ENTITY,
                                                desc="Returns cached SAM.gov registration metadata, advisory exclusion status, and award totals for a UEI."),
    ("GET", "/api/v1/intel/watch"): _P("listIntelWatch", "List market intelligence watchlist entries", "intel:read", "Market Intelligence", INT.COLS_WATCH,
                                       desc="Lists watched competitors, teaming partners, and agencies for this organization."),
    ("POST", "/api/v1/intel/watch"): dict(id="createIntelWatch", kind="create", summary="Add competitor, partner, or agency to watchlist", scope="intel:write", tag="Market Intelligence",
                                          model="IntelWatchIn", cols=INT.COLS_WATCH,
                                          desc="Adds or updates a competitor, teaming partner, or agency on the market intelligence watchlist. Requires Idempotency-Key."),
    ("GET", "/api/v1/exec/summary"): dict(id="getExecSummary", kind="object", summary="Get executive dashboard KPI summary", scope="exec:read", tag="Executive",
                                          desc="Tenant-scoped executive summary covering weighted pipeline, book-to-bill, funded/unfunded backlog, revenue run-rate, planning margin, department utilization, compliance posture, risks, service health, budget rollup, and 4-quarter trend."),
    ("GET", "/api/v1/exec/personas/{persona}"): dict(id="getPersonaDashboard", kind="object", summary="Get live role-tailored persona dashboard tiles", scope="exec:read", tag="Executive",
                                                     desc="Returns clickable tiles with live counts and pin/hide preferences for the requested staff persona."),
    ("GET", "/api/v1/exec/tile-prefs"): _P("listExecTilePrefs", "List saved persona tile preferences", "exec:read", "Executive", EXD.COLS_TILE_PREFS,
                                           desc="List tenant-scoped user pin/hide preferences for persona dashboard tiles."),
    ("POST", "/api/v1/exec/tile-prefs"): dict(id="saveExecTilePref", kind="create", summary="Save a persona tile pin/hide preference", scope="exec:write", tag="Executive",
                                              model="TilePrefIn", cols=EXD.COLS_TILE_PREFS, desc="Pin or hide a tile for a persona. Supports Idempotency-Key."),
    ("GET", "/api/v1/exec/board-packs"): _P("listExecBoardPacks", "List quarterly executive board pack snapshots", "exec:read", "Executive", EXD.COLS_BOARD_PACKS,
                                            desc="List tenant-scoped immutable executive board pack snapshots with SHA-256 digests."),
    ("POST", "/api/v1/exec/board-packs"): dict(id="createExecBoardPack", kind="create", summary="Create a quarterly executive board pack snapshot", scope="exec:write", tag="Executive",
                                               model="BoardPackCreateIn", cols=EXD.COLS_BOARD_PACKS, desc="Capture an immutable SHA-256 verified executive board pack snapshot. Supports Idempotency-Key."),
    ("GET", "/api/v1/exec/board-packs/{pack_id}"): dict(id="getExecBoardPack", kind="object", summary="Get one executive board pack snapshot with full payload", scope="exec:read", tag="Executive",
                                                        desc="Returns board pack metadata, SHA-256 digest, and the canonical KPI payload."),
    ("GET", "/api/v1/token"): dict(id="getToken", kind="whoami", summary="Describe the calling token", scope=None, tag="Auth", auth=True,
                                    desc="Any valid token. Shows the customer, scopes, expiry, allowed addresses and the rate limit."),
    ("GET", "/api/v1/openapi.json"): dict(id="getOpenapi", kind="doc", summary="This document", scope=None, tag="Docs", auth=True,
                                          desc="Needs a signed-in MMIT session or any valid API key; anonymous requests get 401."),
    ("POST", "/oauth/token"): dict(id="issueToken", kind="oauth", summary="Exchange client credentials for a 1-hour bearer token", scope=None, tag="Auth", auth=False),
}

# ---------------------------------------------------------------- field allow-lists (ruling A1)
# Each documented answer has an allow tree: key -> True (value passed, then the secret/PII/config rules) or key -> subtree (dicts, or each dict in a list).
# A field not listed here is never returned, including columns added to a table or a SELECT later. Built once at import from copies of the documented columns.
_ENV = {"count": True, "next_after_id": True, "next_page": True, "total": True}
_CONTRACT = ("asset_id", "category", "cost", "id", "kind", "name", "org_id", "owner", "renewal_date", "start", "tbm_pool", "tbm_solution", "tbm_tower", "vendor")
_EXTRA_TREES = {
    ("GET", "/api/v1/catalog"): {"items": {c[0]: True for c in catfulfill.COLS_CATALOG}, "count": True, "next_after_id": True},
    ("PATCH", "/api/v1/catalog/{cid}/visibility"): {"id": True, "org_id": True, "enabled": True},
    ("GET", "/api/v1/catalog/{cid}/asset-schema"): True,
    ("GET", "/api/v1/catalog/fulfillments"): {"items": {c[0]: True for c in catfulfill.COLS_FULFILLMENT}, "count": True, "next_after_id": True},
    ("POST", "/api/v1/containers/checkin"): {c[0]: True for c in CA.COLS_CHECKIN_RESULT},
    ("GET", "/api/v1/catalog/fulfillments/{fid}"): {**{c[0]: True for c in catfulfill.COLS_FULFILLMENT}, "preview": True, "output": True},
    ("POST", "/api/v1/catalog/fulfillments/{fid}/execute"): {**{c[0]: True for c in catfulfill.COLS_FULFILLMENT}, "preview": True, "output": True},
    ("GET", "/api/v1/audit"): {"items": {k: True for k in ("action", "hash", "id", "org_id", "prev_hash", "token_id", "ts", "who")}, "count": True, "next_after_id": True},
    ("GET", "/api/v1/esign/verify"): {k: True for k in ("active_alg", "algorithms", "head", "ok", "records", "unverifiable", "unverifiable_note")} | {"problems": {"id": True, "problem": True}},
    ("GET", "/api/v1/finance"): {"budgets": {k: True for k in ("amount", "category", "fy", "org_id")}, "contracts": {k: True for k in _CONTRACT},
                                 "limit": True, "next_page": True, "page": True, "total_budgets": True, "total_contracts": True},
    ("GET", "/api/v1/compliance/audit-windows"): {"items": {**{c[0]: True for c in auditview.COLS_WINDOW}, "framework_keys": True, "scope_asset_ids": True, "auditor_usernames": True}, **_ENV},
    ("GET", "/api/v1/compliance/audit-windows/{wid}"): {**{c[0]: True for c in auditview.COLS_WINDOW}, "framework_keys": True, "scope_asset_ids": True, "auditor_usernames": True, "assets": True, "frameworks": True, "poam": True, "classification_marking": True},
    ("GET", "/api/v1/compliance/crosswalks"): {"items": {**{c[0]: True for c in crosswalks.COLS_CROSSWALK}, "counts": True}, **_ENV},
    ("GET", "/api/v1/compliance/crosswalks/{key}"): True,
    ("GET", "/api/v1/compliance/overlays"): {"items": {**{c[0]: True for c in crosswalks.COLS_OVERLAY}, "counts": True}, **_ENV},
    ("GET", "/api/v1/integrations/jira-pagerduty"): {"items": {c[0]: True for c in jirapd.COLS_CONN}, **_ENV},
    ("GET", "/api/v1/integrations/jira-pagerduty/items"): {"items": {c[0]: True for c in jirapd.COLS_ITEM}, **_ENV},
    ("GET", "/api/v1/compliance/overlays/{key}"): True,
    ("GET", "/api/v1/systems/{sid}/poam"): True,   # one OSCAL document built from a fixed schema (grc.oscal_poam), not table rows
    ("GET", "/api/v1/token"): {k: True for k in ("allow_ips", "client_id", "expires_in", "kind", "name", "org_id", "rate_limit_per_minute", "scopes")},
    ("POST", "/api/v1/tickets"): {k: True for k in ("created", "due", "group_name", "id", "key", "org_id", "priority", "status", "title")},
    ("DELETE", "/api/v1/dependencies/{dep_id}"): {"deleted": True, "id": True},
    ("GET", "/api/v1/report-builder/schema"): True,
    ("GET", "/api/v1/report-builder/saved/{rid}"): True,
    ("POST", "/api/v1/report-builder/preview"): True,
    ("POST", "/api/v1/report-builder/saved"): True,
    ("DELETE", "/api/v1/report-builder/saved/{rid}"): {"deleted": True, "id": True},

    ("GET", "/api/v1/dependencies/blast-radius"): {
        "seeds": {"id": True, "name": True, "site": True, "type": True, "criticality": True},
        "upstream": {"id": True, "name": True, "site": True, "type": True, "depth": True, "criticality": True, "via_rel": True, "via_label": True},
        "downstream": {"id": True, "name": True, "site": True, "type": True, "depth": True, "criticality": True, "via_rel": True, "via_label": True, "path": True},
        "upstream_count": True, "direct_downstream_count": True, "transitive_downstream_count": True,
        "total_downstream_count": True, "impacted_assets_count": True, "impacted_services_count": True,
        "max_criticality": True, "impact_tier": True, "max_depth": True, "max_depth_reached": True,
        "cycles_detected": True, "summary": True,
    },
    ("GET", "/api/v1/evidence/artifacts/{aid}"): {**{c[0]: True for c in EA.COLS_ARTIFACTS}, "extracted_text": True, "links": {"id": True, "framework_key": True, "control_id": True, "assessment_ref": True, "linked_by": True, "linked_ts": True}},
    ("POST", "/api/v1/evidence/artifacts/{aid}/verify"): {"artifact_id": True, "org_id": True, "expected_sha256": True, "actual_sha256": True, "verified_ok": True, "reason": True, "verified_ts": True},
    ("POST", "/api/v1/evidence/class-c"): {**{c[0]: True for c in EA.COLS_CLASS_C}, "checklist": {"label": True, "checked": True}, "artifact_ids": True},
    ("POST", "/api/v1/oscal/diffs"): {**{c[0]: True for c in EA.COLS_OSCAL_DIFFS}, "summary": True, "newly_passing": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "newly_failing": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "unchanged": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "added": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "removed": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "rows": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}},
    ("GET", "/api/v1/oscal/diffs/{did}"): {**{c[0]: True for c in EA.COLS_OSCAL_DIFFS}, "summary": True, "newly_passing": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "newly_failing": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "unchanged": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "added": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "removed": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "rows": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}},
    ("GET", "/api/v1/pathtrace/{tid}"): {**{c[0]: True for c in PT.COLS_TRACES}, "summary": True, "hops": {"hop_order": True, "stage": True, "stage_label": True, "asset_id": True, "device_name": True, "input_tuple": True, "translated_tuple": True, "verdict": True, "matched_rule": True, "redundancy": True, "redundancy_label": True, "evidence": True}},
    ("POST", "/api/v1/pathtrace/run"): {**{c[0]: True for c in PT.COLS_TRACES}, "summary": True, "hops": {"hop_order": True, "stage": True, "stage_label": True, "asset_id": True, "device_name": True, "input_tuple": True, "translated_tuple": True, "verdict": True, "matched_rule": True, "redundancy": True, "redundancy_label": True, "evidence": True}},
    ("POST", "/api/v1/pathtrace/{tid}/link-service"): {"trace_id": True, "created_edges": True, "updated_edges": True, "edges": {"id": True, "source_id": True, "target_id": True, "redundancy": True, "action": True}},
    ("POST", "/api/v1/intel/awards/import"): {c[0]: True for c in INT.COLS_IMPORT_RESULT},
    ("GET", "/api/v1/intel/entities/{uei}"): {**{c[0]: True for c in INT.COLS_ENTITY}, "sb_types": True, "naics": True, "awards_count": True, "total_obligated": True, "total_potential": True},
    ("POST", "/api/v1/intel/watch"): {c[0]: True for c in INT.COLS_WATCH},
    ("GET", "/api/v1/exec/summary"): {"as_of": True, "quarter": True, "org_id": True, "headlines": True, "pipeline_by_stage": True, "backlog_by_customer_type": True, "utilization_by_dept": True, "decisions_waiting": True, "top_risks": True, "service_health": True, "budget": True, "trend_4q": True},
    ("GET", "/api/v1/exec/personas/{persona}"): {"persona": True, "title": True, "subtitle": True, "org_id": True, "tiles": True},
    ("POST", "/api/v1/exec/tile-prefs"): {c[0]: True for c in EXD.COLS_TILE_PREFS},
    ("POST", "/api/v1/exec/board-packs"): {c[0]: True for c in EXD.COLS_BOARD_PACKS},
    ("GET", "/api/v1/exec/board-packs/{pack_id}"): {**{c[0]: True for c in EXD.COLS_BOARD_PACKS}, "payload": True},
    ("GET", "/api/v1/changes/{cid}/blast-radius"): {
        "seeds": {"id": True, "name": True, "site": True, "type": True, "criticality": True},
        "upstream": {"id": True, "name": True, "site": True, "type": True, "depth": True, "criticality": True, "via_rel": True, "via_label": True},
        "downstream": {"id": True, "name": True, "site": True, "type": True, "depth": True, "criticality": True, "via_rel": True, "via_label": True, "path": True},
        "upstream_count": True, "direct_downstream_count": True, "transitive_downstream_count": True,
        "total_downstream_count": True, "impacted_assets_count": True, "impacted_services_count": True,
        "max_criticality": True, "impact_tier": True, "max_depth": True, "max_depth_reached": True,
        "cycles_detected": True, "summary": True,
    },
}
_SUB = {("GET", "/api/v1/changes"): {"approvals": {k: True for k in ("approver", "decision", "group_name", "step", "ts")}}}

def _tree(key, m):
    if key in _EXTRA_TREES: return copy.deepcopy(_EXTRA_TREES[key])
    if m["kind"] in ("doc", "oauth"): return None   # the OpenAPI document itself; the token answer (exempt)
    cols = {c[0]: True for c in m.get("cols") or ()} | _SUB.get(key, {})
    if m["kind"] in ("list", "list_py"): return {"items": cols, **_ENV}
    if m["kind"] in ("create", "item", "update"): return cols
    raise KeyError(f"no field allow-list for {key}")

PUBLIC.update({
    ("GET", "/api/v1/host-firewall/rules"): _P("listHostFirewallRules", "List host firewall rules", "compliance:read", "Host firewall", __import__("app.p4.hostfw", fromlist=["COLS_RULES"]).COLS_RULES,
                                              desc="Agent-managed host firewall rules requested through the Service Catalog, with approval and apply status. Scoped to the token's customers."),
    ("GET", "/api/v1/host-firewall/syncs"): _P("listHostFirewallSyncs", "List host firewall agent sync reports", "compliance:read", "Host firewall", __import__("app.p4.hostfw", fromlist=["COLS_SYNCS"]).COLS_SYNCS,
                                              desc="Reports sent by host agents: mode, detected backend, ruleset hashes, drift and command output."),
    ("GET", "/api/v1/host-firewall/inventory"): _P("listHostFirewallInventory", "List read-only host firewall inventory", "compliance:read", "Host firewall", __import__("app.p4.hostfw", fromlist=["COLS_INVENTORY"]).COLS_INVENTORY,
                                                  desc="Per-server host firewall mode (monitor_only or managed) and the latest read-only inventory reported by the agent."),
})
ALLOW = {k: _tree(k, m) for k, m in PUBLIC.items()}

def field_tree(method: str, path: str):
    """(known, tree) for a route template. known False: not a documented answer, so nothing may be returned to an API key."""
    k = (method, path)
    return (k in ALLOW, ALLOW.get(k))

def scope_fields() -> dict:
    """Fields each scope can return (union over its documented answers), for the README."""
    out = {}
    def keys(t, pre=""):
        if t is True or t is None: return set()
        r = set()
        for k, v in t.items():
            if k in _ENV and not pre: continue
            r |= {pre + k} if v is True else keys(v, (pre + k + ".") if k not in ("items",) else pre)
        return r
    for k, m in PUBLIC.items():
        if m.get("scope"): out.setdefault(m["scope"], set()).update(keys(ALLOW[k]))
    return {s: sorted(v) for s, v in sorted(out.items())}

GUARD = "version guard: answers 404 unsupported_version (or not_found) with the error envelope; documents nothing"
_UI = lambda *p: {(m, x): UI for m, x in p}
_MC = lambda *p: {(m, x): MACHINE for m, x in p}
INTERNAL = {}
INTERNAL.update(_MC(("POST", "/api/agent/enroll"), ("POST", "/api/agent/ingest"), ("POST", "/api/agent/job-result"), ("GET", "/api/agent/hostfw/desired"), ("POST", "/api/agent/hostfw/report"), ("POST", "/api/agent/telemetry"), ("GET", "/api/agent/service-restart/pending"), ("POST", "/api/agent/service-restart/report"), ("GET", "/api/agent/script/{plat}"), ("GET", "/api/agent/script/{plat}/manifest"),
                    ("POST", "/api/snmp/ingest"), ("POST", "/api/backups/report"), ("POST", "/api/fim/report"), ("GET", "/api/fim/agent"), ("POST", "/api/oncall/trigger"), ("POST", "/api/topology/neighbors"), ("POST", "/api/meraki/webhook/{token}")))   # Meraki webhook receiver: URL token + sharedSecret, not the integrator API
INTERNAL.update(_UI(("GET", "/api/{name}"), ("GET", "/api/dcim/models"), ("GET", "/api/vulnscan/findings"), ("GET", "/api/flows/series"), ("GET", "/api/flows/top"), ("GET", "/api/fwrules/retrievals/{rid}"),
                    ("GET", "/api/sbom/summary"), ("GET", "/api/fim/events"), ("GET", "/api/agent-telemetry/summary"), ("GET", "/api/agent-telemetry/asset/{aid}"), ("GET", "/api/service-restarter/jobs"), ("GET", "/api/assets/{aid}/interfaces"), ("GET", "/api/assets/{aid}/metrics"), ("GET", "/api/monitoring/thresholds"),
                    ("POST", "/api/monitoring/thresholds"), ("GET", "/api/monitoring/maintenance"), ("POST", "/api/monitoring/maintenance"), ("GET", "/api/views/list"), ("GET", "/api/alerts/routes"),
                    ("GET", "/api/licenses/position"), ("POST", "/api/ui/workspace"), ("GET", "/api/ui/pins"), ("POST", "/api/ui/pins"), ("GET", "/api/search/quick"), ("GET", "/api/activity/drawer"),
                    ("POST", "/api/activity/seen"), ("GET", "/api/audit/verify"), ("POST", "/api/audit/verify")))
INTERNAL.update({(m, "/api/v{ver:int}/{rest:path}"): GUARD for m in ("GET", "POST", "PUT", "PATCH", "DELETE")})

_TYPE = {"int": {"type": "integer"}, "num": {"type": "number"}, "money": {"type": "number"}, "bool": {"type": "boolean"}, "date": {"type": "string", "format": "date"},
         "datetime": {"type": "string"}, "enum": {"type": "string"}, "text": {"type": "string"}, "list_int": {"type": "array", "items": {"type": "integer"}}}
_ERR = {"400": ("BadRequest", "Malformed request or an unknown filter, sort or parameter (error.code invalid_query, invalid_filter, invalid_parameter, invalid_json)"),
        "401": ("Unauthorized", "Missing, invalid, expired or revoked token (error.code missing_token, invalid_token)"),
        "403": ("Forbidden", "Token lacks the scope, or the address is not allowed (error.code insufficient_scope, ip_not_allowed, org_not_allowed)"),
        "404": ("NotFound", "No such record in this token's customer"),
        "409": ("Conflict", "Conflict (already_exists, ambiguous_asset, idempotency_in_progress, idempotency_key_conflict: the Idempotency-Key was used by another key of this client)"),
        "412": ("PreconditionFailed", "If-Match ETag does not match the current record (error.code precondition_failed)"),
        "422": ("Unprocessable", "Body failed validation (validation_error), invalid status transition (invalid_transition), or Idempotency-Key reuse (idempotency_key_reuse)"),
        "428": ("PreconditionRequired", "If-Match header with the current ETag is required on PATCH (error.code precondition_required)"),
        "429": ("RateLimited", "Rate limit exceeded; see Retry-After (error.code rate_limited)")}
_HDR = {"X-RateLimit-Limit": "Requests allowed per minute for this API client", "X-RateLimit-Remaining": "Requests left in this minute", "X-RateLimit-Reset": "Unix time the window resets",
        "X-API-Version": "API major version that answered", "X-Request-Id": "Request id; quote it when reporting a problem"}

def _props(cols):
    return {c[0]: dict(_TYPE.get(c[2] if len(c) > 2 else "text"), description=c[1]) for c in cols}

PAGED = ("keyset", "list", "list_py", "paged_object")   # every collection kind: limit default DEFAULT_PAGE, at most MAX_PAGE
SINGLE = ("create", "doc", "item", "oauth", "object", "update", "whoami")   # one record or one document, nothing to page
SINGLE_OBJECTS = {("GET", "/api/v1/esign/verify"), ("GET", "/api/v1/systems/{sid}/poam"), ("DELETE", "/api/v1/dependencies/{dep_id}"), ("GET", "/api/v1/dependencies/blast-radius"), ("GET", "/api/v1/changes/{cid}/blast-radius"), ("GET", "/api/v1/pathtrace/{tid}"), ("GET", "/api/v1/evidence/artifacts/{aid}"), ("GET", "/api/v1/oscal/diffs/{did}"), ("GET", "/api/v1/report-builder/schema"), ("GET", "/api/v1/report-builder/saved/{rid}"), ("DELETE", "/api/v1/report-builder/saved/{rid}"), ("GET", "/api/v1/exec/summary"), ("GET", "/api/v1/exec/personas/{persona}"), ("GET", "/api/v1/exec/board-packs/{pack_id}")}   # 'object' kinds allowed: each is one document

def _limit_param():
    return {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": apiq.MAX_PAGE, "default": apiq.DEFAULT_PAGE},
            "description": f"Page size: {apiq.DEFAULT_PAGE} by default, at most {apiq.MAX_PAGE} (larger values are reduced to {apiq.MAX_PAGE})."}

def _std_params(m):
    ps = []
    if m["kind"] in ("list", "keyset"):
        ps.append(_limit_param())
        ps.append({"name": "after_id", "in": "query", "schema": {"type": "integer", "minimum": 0}, "description": "Return rows with id greater than this (default order only). Use next_after_id from the previous page."})
    if m["kind"] == "list":
        ps.append({"name": "page", "in": "query", "schema": {"type": "integer", "minimum": 1}, "description": "1-based page; use with limit, required for a custom sort."})
    if m["kind"] in ("list_py", "paged_object"):
        ps.append(_limit_param())
        ps.append({"name": "page", "in": "query", "schema": {"type": "integer", "minimum": 1}, "description": "1-based page."})
    if m["kind"] in ("list", "list_py"):
        ps.append({"name": "q", "in": "query", "schema": {"type": "string"}, "description": 'Keywords across every column: words are ANDed, "quoted phrase", -word excludes.'})
        ps.append({"name": "sort", "in": "query", "schema": {"type": "string"}, "description": "Column, or -column for descending; up to 3, comma separated. Default id ascending."})
        for c in m["cols"]:
            t = c[2] if len(c) > 2 else "text"
            ps.append({"name": "f_" + c[0], "in": "query", "schema": {"type": "string"}, "description": f"Filter on {c[1]} ({t}). Grammar: abc contains, =abc equals, !=abc not equal, =a|b any of, ^abc starts, $abc ends"
                       + (", >n >=n <n <=n n..m ranges, :null :notnull" if t in ("int", "num", "money", "date", "datetime") else "") + (", :today :-7d :+30d relative dates" if t in ("date", "datetime") else "") + "."})
    return ps

def _resp(code):
    n, d = _ERR[code]; return {"$ref": "#/components/responses/" + n}

def _op(method, path, m, op):
    ps = [p for p in op.get("parameters", []) if p["name"] not in ("limit", "after_id", "page", "q", "sort")]
    for p in ps: p.pop("title", None); p.setdefault("schema", {}).pop("title", None)
    extra = {"status": "Exact match on status (older filter, kept for v1)", "since": "Only rows on or after this date (YYYY-MM-DD)", "changed_since": "Only rows whose last_changed is on or after this date or date-time (YYYY-MM-DD or YYYY-MM-DD HH:MM:SS)", "until": "Only rows on or before this date (YYYY-MM-DD)", "days": "Report window in days (1 to 365, default 30)", "entity_type": "Target entity type: asset or service", "entity_id": "Numeric ID of the target asset or service", "max_depth": "Maximum traversal depth (1 to 16, default 8)"}
    have = {p["name"] for p in ps}
    for e in m.get("extra", ()):
        if e not in have: ps.append({"name": e, "in": "query", "schema": {"type": "string"}, "description": extra[e]})
    ps = [p for p in ps if not (m["kind"] != "keyset" and p["name"] in ("since", "until") and "since" not in m.get("extra", ()) and "until" not in m.get("extra", ()))]
    ps = [dict(p, schema={"type": "string"}, description=extra.get(p["name"], p.get("description", ""))) if p["name"] in extra and p["in"] == "query" else p for p in ps]
    ps += _std_params(m)
    hdr = {k: {"$ref": "#/components/headers/" + k} for k in ("X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset", "X-API-Version", "X-Request-Id")}
    auth = m.get("auth", True) and m["kind"] not in ("public", "oauth")
    out = {"operationId": m["id"], "summary": m["summary"], "tags": [m["tag"]], "parameters": ps}
    if m.get("desc"): out["description"] = m["desc"]
    if auth: out["security"] = [{"oauth2": [m["scope"]] if m["scope"] else []}, {"bearer": []}]
    else: out["security"] = []
    k = m["kind"]; ok_hdr = dict(hdr, **({"ETag": {"$ref": "#/components/headers/ETag"}} if method == "GET" else {})) if auth else {"X-API-Version": hdr["X-API-Version"], "X-Request-Id": hdr["X-Request-Id"]}
    if k in ("list", "list_py", "keyset"):
        item = {"type": "object", "properties": _props(m["cols"])} if k != "keyset" else {"type": "object", "properties": {"id": {"type": "integer"}, "ts": {"type": "string"}, "who": {"type": "string"}, "action": {"type": "string"}, "org_id": {"type": ["integer", "null"], "description": "Customer the entry was recorded for"}, "token_id": {"type": ["string", "null"], "description": "First 12 characters of the API key's id"}, "prev_hash": {"type": "string"}, "hash": {"type": "string"}}}
        sch = {"type": "object", "required": ["items", "count"], "properties": {"items": {"type": "array", "items": item}, "count": {"type": "integer", "description": "Rows in this page"},
               "total": {"type": "integer", "description": "Rows matching the filters, all pages"}, "next_after_id": {"type": ["integer", "null"], "description": "Pass as after_id for the next page; null on the last page"},
               "next_page": {"type": ["integer", "null"], "description": "Pass as page for the next page; null on the last page"}}}
        out["responses"] = {"200": {"description": "A page of rows. The Link header (rel=next) carries the next page's URL.", "headers": dict(ok_hdr, **{"X-Total-Count": {"schema": {"type": "integer"}, "description": "Same as total"}, "Link": {"schema": {"type": "string"}, "description": "rel=next URL when more rows follow"}}), "content": {"application/json": {"schema": sch}}},
                            "304": {"description": "Not modified (If-None-Match matched ETag)"}}
    elif k == "item":
        out["responses"] = {"200": {"description": "The record", "headers": ok_hdr, "content": {"application/json": {"schema": {"type": "object", "properties": _props(m["cols"])}}}}, "304": {"description": "Not modified"}}
    elif k == "create":
        _MODS = {"TicketIn": apiq.TicketIn, "IntelAwardsImportIn": INT.IntelAwardsImportIn, "IntelWatchIn": INT.IntelWatchIn,
         "TilePrefIn": EXD.TilePrefIn, "BoardPackCreateIn": EXD.BoardPackCreateIn, "AssetIn": apiq.AssetIn, "InboundEventIn": inbound_webhooks.InboundEventIn,
                 "TicketPatchIn": apiwrite.TicketPatchIn, "TicketNoteIn": apiwrite.TicketNoteIn,
                 "ChangeIn": apiwrite.ChangeIn, "ChangePatchIn": apiwrite.ChangePatchIn, "ChangeEvidenceIn": apiwrite.ChangeEvidenceIn,
                 "AssetPatchIn": apiwrite.AssetPatchIn, "FindingsBulkIn": apiwrite.FindingsBulkIn, "FindingPatchIn": apiwrite.FindingPatchIn, "CatalogOrderIn": catfulfill.CatalogOrderIn, "CatalogExecuteIn": catfulfill.CatalogExecuteIn, "PbcCreateIn": auditview.PbcCreateIn, "DependencyIn": SD.DependencyIn, "PathTraceRunIn": PT.PathTraceRunIn, "PathTraceLinkIn": PT.PathTraceLinkIn, "ArtifactVerifyIn": EA.ArtifactVerifyIn, "ClassCCreateIn": EA.ClassCCreateIn, "OscalDiffIn": EA.OscalDiffIn, "ReportPreviewIn": RB.ReportPreviewIn, "SavedReportIn": RB.SavedReportIn}
        mod = _MODS[m["model"]].model_json_schema()
        if m.get("hmac"):
            ps.append({"name": "X-MMIT-Signature", "in": "header", "required": True, "schema": {"type": "string"},
                       "description": "HMAC-SHA256 signature using the customer's inbound webhook secret: t=<unix>,v1=<hex HMAC-SHA256(secret, 't.raw_body')>. Timestamp must be within 300 seconds."})
            ps.append({"name": "X-MMIT-Webhook-Id", "in": "header", "required": False, "schema": {"type": "integer"},
                       "description": "Optional inbound webhook configuration ID within the target customer."})
        mod.pop("title", None)
        for v in mod.get("properties", {}).values(): v.pop("title", None)
        ps.append({"name": "Idempotency-Key", "in": "header", "required": True, "schema": {"type": "string", "minLength": 8, "maxLength": 128, "pattern": "^[A-Za-z0-9._:-]{8,128}$"},
                   "description": "Unique per create. Repeating the same request with the same key returns the first answer (Idempotent-Replayed: true) and creates nothing; keys last 24 hours."})
        out["requestBody"] = {"required": True, "content": {"application/json": {"schema": mod}}}
        out["responses"] = {"201": {"description": "Created. Location points at the new record.", "headers": dict(ok_hdr, Location={"schema": {"type": "string"}}, **{"Idempotent-Replayed": {"schema": {"type": "string", "enum": ["true", "false"]}, "description": "true when this is a stored answer for a repeated key"}}),
                                    "content": {"application/json": {"schema": {"type": "object", "properties": _props(m["cols"])}}}}}
    elif k == "update":
        _MODS = {"TicketPatchIn": apiwrite.TicketPatchIn, "ChangePatchIn": apiwrite.ChangePatchIn,
                 "AssetPatchIn": apiwrite.AssetPatchIn, "FindingPatchIn": apiwrite.FindingPatchIn, "CatalogVisibilityIn": catfulfill.CatalogVisibilityIn, "CrosswalkToggleIn": crosswalks.CrosswalkToggleIn, "SessionPolicyUpdateIn": SESS.SessionPolicyUpdateIn}
        mod = _MODS[m["model"]].model_json_schema()
        mod.pop("title", None)
        for v in mod.get("properties", {}).values(): v.pop("title", None)
        ps.append({"name": "If-Match", "in": "header", "required": True, "schema": {"type": "string"},
                   "description": "Current ETag from GET (quoted 32-hex). Returns 428 if missing or 412 if the record changed."})
        out["requestBody"] = {"required": True, "content": {"application/json": {"schema": mod}}}
        out["responses"] = {"200": {"description": "Updated record with its new ETag.", "headers": dict(ok_hdr, ETag={"$ref": "#/components/headers/ETag"}),
                                    "content": {"application/json": {"schema": {"type": "object", "properties": _props(m["cols"])}}}}}
    elif k == "whoami":
        out["responses"] = {"200": {"description": "Token details", "headers": ok_hdr, "content": {"application/json": {"schema": {"type": "object", "properties": {
            "kind": {"type": "string", "enum": ["oauth", "pat"]}, "name": {"type": ["string", "null"]}, "client_id": {"type": "string"}, "org_id": {"type": "integer"}, "scopes": {"type": "array", "items": {"type": "string"}},
            "expires_in": {"type": "integer", "description": "Seconds left"}, "allow_ips": {"type": "array", "items": {"type": "string"}}, "rate_limit_per_minute": {"type": "integer"}}}}}}}
    elif k == "oauth":
        out["requestBody"] = {"required": True, "content": {"application/x-www-form-urlencoded": {"schema": {"type": "object", "required": ["grant_type"], "properties": {
            "grant_type": {"type": "string", "enum": ["client_credentials"]}, "client_id": {"type": "string"}, "client_secret": {"type": "string"}, "scope": {"type": "string", "description": "Space separated; default is every scope of the client"}}}}}}
        out["description"] = "Client id and secret may also be sent as HTTP Basic. Errors keep the RFC 6749 body {\"error\": \"invalid_client\"}. For scripts, a personal access token (Authentication) avoids this step."
        out["responses"] = {"200": {"description": "Token", "headers": ok_hdr, "content": {"application/json": {"schema": {"type": "object", "properties": {"access_token": {"type": "string"}, "token_type": {"const": "Bearer"}, "expires_in": {"type": "integer"}, "scope": {"type": "string"}}}}}},
                            "400": {"description": "unsupported_grant_type or invalid_scope", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/OAuthError"}}}},
                            "401": {"description": "invalid_client", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/OAuthError"}}}},
                            "429": _resp("429")}
        return out
    elif m.get("media_type"):
        out["responses"] = {"200": {"description": "Binary download", "headers": ok_hdr, "content": {m["media_type"]: {"schema": {"type": "string", "format": "binary"}}}}, **({"304": {"description": "Not modified"}} if method == "GET" else {})}
    else:
        if m.get("model") == "CatalogVisibilityIn":
            mod = catfulfill.CatalogVisibilityIn.model_json_schema()
            mod.pop("title", None)
            for v in mod.get("properties", {}).values(): v.pop("title", None)
            out["requestBody"] = {"required": True, "content": {"application/json": {"schema": mod}}}
        out["responses"] = {"200": {"description": "OK", "headers": ok_hdr, "content": {"application/json": {"schema": {"type": "object"}}}}, **({"304": {"description": "Not modified"}} if method == "GET" else {})}
    codes = ["400", "401", "403", "429"] if auth else ["429"] if k == "oauth" else []
    if "{" in path or k == "object" and "{sid}" in path: codes.append("404")
    if k == "create": codes += ["409", "422"]
    if k == "public" and method == "POST":
        ps.append({"name": "Idempotency-Key", "in": "header", "required": True, "schema": {"type": "string", "minLength": 8, "maxLength": 128}, "description": "Optional client-supplied idempotency key; check-ins are naturally idempotent upserts."})
        codes += ["401", "422"]
    if k == "update": codes += ["409", "412", "422", "428"]
    for c in sorted(set(codes)): out["responses"][c] = _resp(c)
    return out

DESCRIPTION = """Integrator API for MMIT. Every request is limited to the customer (and the customers below it) that owns the token.

**Authentication.** Send `Authorization: Bearer <token>`. Get a token either from /oauth/token (client credentials, valid one hour) or as a personal access token created on the API tokens page (named, scoped, expiring, optional address allow-list; shown once). Tokens carry scopes; an endpoint needs the scope listed on it.

**Versioning.** The major version is in the URL (/api/v1). Inside v1 changes only add fields, endpoints, optional parameters and scopes. Removing or changing anything needs /api/v2; deprecated endpoints answer with Deprecation and Sunset headers for at least 6 months first. X-API-Version names the version that answered. See docs/api/README.md.

**Errors.** Every /api/v1 error has the status code, the older `detail` field and an `error` object with a stable code, a message, the status and a request_id (also in X-Request-Id). /oauth/token keeps the RFC 6749 body.

**Rate limits.** Per API client per minute. Every answer carries X-RateLimit-Limit, X-RateLimit-Remaining and X-RateLimit-Reset; a 429 adds Retry-After (seconds). Repeated failed sign-ins from one address are limited separately.

**Lists.** One envelope: items, count, total, next_after_id, next_page. Filter and sort with the same grammar as the web lists (q, f_<column>, sort). An unknown column or a filter the API cannot read is a 400, never ignored. Page with limit and after_id, or limit and page. Every list returns 100 rows per page by default and at most 1000 (a larger limit is reduced to 1000; X-Page-Limit says which was used).

**Fields.** Each answer returns only its documented fields (the allow-list per scope in docs/api/README.md); a field added to MMIT later stays hidden until it is documented. Secrets are never returned, personal details need pii:read and configuration text needs config_text:read.

**Conditional requests.** Every GET returns an ETag; send it back as If-None-Match to get 304 with no body.

**Idempotency.** Create endpoints require an Idempotency-Key header. Repeating a request with the same key and body returns the first answer and creates nothing, to the same API key only; another key of the client gets 409 idempotency_key_conflict."""

_SPEC = [None]
def spec():
    if _SPEC[0] is None: _SPEC[0] = _build()
    return copy.deepcopy(_SPEC[0])

def _contexts():
    """Every real route, with include prefixes applied (newer FastAPI keeps included routers nested, older flattens them)."""
    from ..main import app
    from fastapi import routing
    if hasattr(routing, "iter_route_contexts"): return [c for c in routing.iter_route_contexts(app.routes) if isinstance(c.original_route, APIRoute)]
    return [r for r in app.routes if isinstance(r, APIRoute)]

def public_routes():
    out = {}
    for c in _contexts():
        path = c.path
        if not path or not (path.startswith("/api/") or path.startswith("/oauth/")): continue
        for m in (c.original_route.methods or set()) - {"HEAD", "OPTIONS"}: out[(m, path)] = c
    return out

def _build():
    from fastapi.openapi.utils import get_openapi
    routes = public_routes(); chosen = [r for k, r in routes.items() if k in PUBLIC]
    miss = [k for k in PUBLIC if k not in routes]
    if miss: raise KeyError(f"documented but not routed: {miss}")
    base = get_openapi(title="MMIT API", version=apiq.API_DOC_VERSION, openapi_version="3.1.0", description=DESCRIPTION, routes=chosen)
    paths = {}
    for p, ops in base["paths"].items():
        for method, op in ops.items():
            m = PUBLIC.get((method.upper(), p))
            if m: paths.setdefault(p, {})[method] = _op(method.upper(), p, m, op)
    scopes = dict(sorted(ten.SCOPES.items()))
    hdrs = {k: {"description": d, "schema": {"type": "string"}} for k, d in _HDR.items()}; hdrs["ETag"] = {"description": "Entity tag; send it as If-None-Match", "schema": {"type": "string"}}
    err_schema = {"type": "object", "required": ["detail", "error", "request_id"], "properties": {"detail": {"description": "Message (older field, kept for v1)"}, "request_id": {"type": "string"},
                  "error": {"type": "object", "required": ["code", "message", "status", "request_id"], "properties": {"code": {"type": "string", "description": "Stable machine-readable code"}, "message": {"type": "string"},
                            "status": {"type": "integer"}, "request_id": {"type": "string"}, "details": {"type": "array", "items": {"type": "object", "properties": {"loc": {"type": "array", "items": {}}, "msg": {"type": "string"}, "type": {"type": "string"}}}}}}}}
    resp = {n: {"description": d, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}} for n, d in _ERR.values()}
    resp["RateLimited"]["headers"] = {"Retry-After": {"description": "Seconds to wait", "schema": {"type": "integer"}}}
    return {"openapi": "3.1.0", "info": {"title": "MMIT API", "version": apiq.API_DOC_VERSION, "description": DESCRIPTION, "x-api-major-version": apiq.API_VERSION},
            "servers": [{"url": "/"}], "tags": [{"name": t} for t in sorted({m["tag"] for m in PUBLIC.values()})], "paths": dict(sorted(paths.items())),
            "components": {"securitySchemes": {"oauth2": {"type": "oauth2", "flows": {"clientCredentials": {"tokenUrl": "/oauth/token", "scopes": scopes}}},
                                               "bearer": {"type": "http", "scheme": "bearer", "description": "Personal access token (mmit_pat_...) from the API tokens page, or an OAuth access token"}},
                           "headers": hdrs, "responses": resp, "schemas": {"Error": err_schema, "OAuthError": {"type": "object", "properties": {"error": {"type": "string"}}}}}}

def dumps(s=None): return json.dumps(s or spec(), indent=2, sort_keys=True) + chr(10)

def check_routes():
    """Problems between the live routes and the two tables (empty list = contract holds)."""
    live = public_routes(); bad = []
    for k in sorted(live):
        if k in PUBLIC and k in INTERNAL: bad.append(f"{k} is in both PUBLIC and INTERNAL")
        elif k not in PUBLIC and k not in INTERNAL: bad.append(f"undocumented route {k[0]} {k[1]}: add it to PUBLIC (with scope and shape) or INTERNAL (with the reason)")
    for k in sorted(set(PUBLIC) | set(INTERNAL)):
        if k not in live: bad.append(f"stale entry {k[0]} {k[1]}: no such route")
    for k, m in PUBLIC.items():
        if m.get("scope") and m["scope"] not in ten.SCOPES: bad.append(f"{k} uses unknown scope {m['scope']}")
    return bad

DOC_START, DOC_END = "<!-- api-endpoints:start -->", "<!-- api-endpoints:end -->"

def endpoints_markdown():
    """The scope and endpoint tables in docs/api/README.md (between the markers), from PUBLIC and the enforced scope list."""
    out = ["| Scope | What it reads or does |", "|---|---|"]
    for k, d in sorted(ten.SCOPES.items()): out.append(f"| `{k}` | {d} |")
    out += ["", "| Method and path | Scope | Summary |", "|---|---|---|"]
    for (m, pth), e in sorted(PUBLIC.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        out.append(f"| `{m} {pth}` | {chr(96) + e['scope'] + chr(96) if e.get('scope') else ('signed-in session or any valid token' if e['kind'] == 'doc' else 'any valid token' if e.get('auth', True) and e['kind'] not in ('public', 'oauth') else 'none (public)')} | {e['summary']} |")
    out += ["", "Fields each scope can return. Anything not listed is never returned, including fields added later; PII fields also need `pii:read`, and "
            "`config_text` also needs `config_text:read`.", "", "| Scope | Fields |", "|---|---|"]
    for sc, fs in scope_fields().items(): out.append(f"| `{sc}` | {', '.join(fs)} |")
    return chr(10).join(out)

def write_readme(path):
    t = open(path).read(); a, b = t.index(DOC_START) + len(DOC_START), t.index(DOC_END)
    new = t[:a] + chr(10) + endpoints_markdown() + chr(10) + t[b:]
    if new != t: open(path, "w").write(new)
    return new != t

if __name__ == "__main__":
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); dst = os.path.join(here, "docs", "api", "openapi-v1.json")
    if "--write" in sys.argv:
        os.makedirs(os.path.dirname(dst), exist_ok=True); open(dst, "w").write(dumps()); print("wrote", os.path.relpath(dst, here))
        rd = os.path.join(here, "docs", "api", "README.md")
        if write_readme(rd): print("updated", os.path.relpath(rd, here))
    else: sys.stdout.write(dumps())
