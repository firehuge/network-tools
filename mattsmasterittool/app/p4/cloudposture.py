"""Read-only Azure and GCP cloud security posture assessment.

Extends MMIT cloud posture beyond AWS with opt-in, multi-tenant read-only checks for
Microsoft Azure (commercial + Azure Government) and Google Cloud Platform (GCP) across
IAM/MFA, Storage, Logging, Encryption, and Network exposure.

All checks map to NIST 800-53 Rev 5 and CIS Azure / CIS GCP control IDs (IDs only, no
licensed benchmark text). Uses httpx REST calls directly against official Azure ARM/Graph
and GCP APIs (no heavy cloud SDK required; google-auth is imported lazily only for GCP
service-account / ADC token minting). Secrets are never echoed in HTML, logs, or API."""
from __future__ import annotations
import datetime as dt
import json
import logging
import os
from urllib.parse import quote
import httpx
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from ..db import ex, now
from ..main import user, require, render, audit
from .. import nav
from . import tenancy as ten

log = logging.getLogger("mmit.cloudposture")
router = APIRouter()

SCHEMA = """
CREATE TABLE IF NOT EXISTS cloud_posture_targets(
  id INTEGER PRIMARY KEY, org_id INTEGER, provider TEXT NOT NULL, label TEXT NOT NULL,
  scope_id TEXT NOT NULL DEFAULT '', partition TEXT NOT NULL DEFAULT 'commercial',
  region TEXT NOT NULL DEFAULT '', auth_mode TEXT NOT NULL DEFAULT 'default',
  tenant_id TEXT NOT NULL DEFAULT '', vault_cred_id INTEGER, cloud_account_id INTEGER,
  enabled INTEGER NOT NULL DEFAULT 0, created_by TEXT, created_at TEXT, updated_at TEXT);
CREATE INDEX IF NOT EXISTS ix_cp_t_org ON cloud_posture_targets(provider, org_id);
CREATE TABLE IF NOT EXISTS cloud_posture_runs(
  id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL, org_id INTEGER, provider TEXT NOT NULL,
  scope_id TEXT, region TEXT, status TEXT NOT NULL,
  total_checks INTEGER NOT NULL DEFAULT 0, passed INTEGER NOT NULL DEFAULT 0,
  failed INTEGER NOT NULL DEFAULT 0, critical_failed INTEGER NOT NULL DEFAULT 0,
  high_failed INTEGER NOT NULL DEFAULT 0, error TEXT, triggered_by TEXT,
  started_at TEXT, finished_at TEXT);
CREATE INDEX IF NOT EXISTS ix_cp_r_org ON cloud_posture_runs(provider, org_id, id);
CREATE TABLE IF NOT EXISTS cloud_posture_findings(
  id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL, target_id INTEGER NOT NULL, org_id INTEGER,
  provider TEXT NOT NULL, service TEXT NOT NULL, check_id TEXT NOT NULL, title TEXT NOT NULL,
  resource_id TEXT NOT NULL, status TEXT NOT NULL, severity TEXT NOT NULL,
  detail TEXT, remediation TEXT, nist_controls TEXT, cis_controls TEXT, checked_at TEXT);
CREATE INDEX IF NOT EXISTS ix_cp_f_org ON cloud_posture_findings(provider, org_id, run_id, service, status);
"""

PROVIDERS = ("azure", "gcp")
PROVIDER_META = {
    "azure": {
        "name": "Azure",
        "title": "Azure cloud posture",
        "scope_label": "Subscription ID",
        "scope_placeholder": "00000000-0000-0000-0000-000000000000",
        "region_default": "eastus",
        "auth_modes": ("default", "vault", "cloud_account"),
    },
    "gcp": {
        "name": "GCP",
        "title": "GCP cloud posture",
        "scope_label": "Project ID",
        "scope_placeholder": "my-gcp-project-id",
        "region_default": "us-central1",
        "auth_modes": ("default", "vault", "cloud_account"),
    },
}
PARTITIONS = ("commercial", "government")
SERVICES = ("iam", "storage", "logging", "encryption", "network")
SENSITIVE_PORTS = {
    22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL",
    1433: "MSSQL", 27017: "MongoDB", 6379: "Redis", 5985: "WinRM-HTTP", 5986: "WinRM-HTTPS",
}
ROLES = ("Admin", "ISSO", "Network", "Server")

AZURE_ENDPOINTS = {
    "commercial": ("https://login.microsoftonline.com", "https://management.azure.com", "https://graph.microsoft.com"),
    "government": ("https://login.microsoftonline.us", "https://management.usgovcloudapi.net", "https://graph.microsoft.us"),
}

COLS_POSTURE_RUNS = [
    ("id", "Run ID", "int"),
    ("target_id", "Target ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("provider", "Cloud provider (azure or gcp)"),
    ("scope_id", "Azure subscription ID or GCP project ID"),
    ("region", "Primary region or location"),
    ("status", "Run status"),
    ("total_checks", "Total checks evaluated", "int"),
    ("passed", "Checks passed", "int"),
    ("failed", "Checks failed", "int"),
    ("critical_failed", "Critical failures", "int"),
    ("high_failed", "High failures", "int"),
    ("triggered_by", "Triggered by"),
    ("started_at", "Started at", "datetime"),
    ("finished_at", "Finished at", "datetime"),
]

COLS_POSTURE_FINDINGS = [
    ("id", "Finding ID", "int"),
    ("run_id", "Run ID", "int"),
    ("target_id", "Target ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("provider", "Cloud provider (azure or gcp)"),
    ("service", "Service area (iam, storage, logging, encryption, network)"),
    ("check_id", "Check ID"),
    ("title", "Check title"),
    ("resource_id", "Resource identifier"),
    ("status", "Check status (pass or fail)"),
    ("severity", "Severity (critical, high, medium, low)"),
    ("detail", "Finding detail"),
    ("remediation", "Remediation summary"),
    ("nist_controls", "NIST 800-53 control IDs"),
    ("cis_controls", "CIS Benchmark control IDs"),
    ("checked_at", "Checked at", "datetime"),
]


def _finding(service: str, check_id: str, title: str, resource_id: str, passed: bool,
             severity: str, detail: str, remediation: str, nist: str, cis: str) -> dict:
    return {
        "service": service,
        "check_id": check_id,
        "title": title,
        "resource_id": str(resource_id)[:200],
        "status": "pass" if passed else "fail",
        "severity": severity,
        "detail": detail[:400],
        "remediation": remediation[:300],
        "nist_controls": nist,
        "cis_controls": cis,
    }


def _parse_port_spec(spec: str) -> list[int]:
    s = str(spec or "").strip()
    if not s:
        return []
    if s in ("*", "0-65535", "all"):
        return sorted(SENSITIVE_PORTS)
    hits = set()
    for part in s.split(","):
        p = part.strip()
        if not p:
            continue
        if "-" in p:
            lo_s, _, hi_s = p.partition("-")
            if lo_s.isdigit() and hi_s.isdigit():
                lo, hi = int(lo_s), int(hi_s)
                for sp in SENSITIVE_PORTS:
                    if lo <= sp <= hi:
                        hits.add(sp)
        elif p.isdigit():
            val = int(p)
            if val in SENSITIVE_PORTS:
                hits.add(val)
    return sorted(hits)


def _load_target_creds(target: dict) -> dict:
    mode = (target.get("auth_mode") or "default").strip()
    if mode == "vault" and target.get("vault_cred_id"):
        from .. import cloud
        row = (ten.q_raw("SELECT * FROM vault_creds WHERE id=?", (int(target["vault_cred_id"]),)) or [None])[0]
        if not row or (target.get("org_id") is not None and row.get("org_id") != target.get("org_id")):
            raise RuntimeError("Referenced vault credential not found in this organization")
        return cloud.dec(row.get("secret_enc") or "") if row.get("secret_enc") else {}
    if mode == "cloud_account" and target.get("cloud_account_id"):
        from .. import cloud
        row = (ten.q_raw("SELECT * FROM cloud_accounts WHERE id=?", (int(target["cloud_account_id"]),)) or [None])[0]
        if not row or (target.get("org_id") is not None and row.get("org_id") != target.get("org_id")):
            raise RuntimeError("Referenced cloud account not found in this organization")
        if row.get("provider") != target.get("provider"):
            raise RuntimeError("Referenced cloud account provider does not match target")
        return cloud.dec(row.get("creds_enc") or "") if row.get("creds_enc") else {}
    return {}


# ---------------- Azure auth & read-only checks ----------------
def _azure_tokens(target: dict, client: httpx.Client) -> tuple[str, str]:
    part = "government" if target.get("partition") == "government" else "commercial"
    login_url, arm_url, graph_url = AZURE_ENDPOINTS[part]
    creds = _load_target_creds(target)
    tid = (creds.get("tenant_id") or target.get("tenant_id") or os.environ.get("AZURE_TENANT_ID") or "").strip()
    cid = (creds.get("client_id") or os.environ.get("AZURE_CLIENT_ID") or "").strip()
    csec = (creds.get("client_secret") or os.environ.get("AZURE_CLIENT_SECRET") or "").strip()
    if not (tid and cid and csec):
        raise RuntimeError("Azure credentials missing (provide vault/cloud_account service principal or AZURE_TENANT_ID/CLIENT_ID/CLIENT_SECRET)")

    def _tok(resource_base: str) -> str:
        r = client.post(
            f"{login_url}/{tid}/oauth2/v2.0/token",
            data={
                "grant_type": "client_credentials",
                "client_id": cid,
                "client_secret": csec,
                "scope": f"{resource_base}/.default",
            },
            timeout=20,
        )
        r.raise_for_status()
        tok = (r.json() or {}).get("access_token")
        if not tok:
            raise RuntimeError("Azure OAuth token response did not include access_token")
        return tok

    arm_tok = _tok(arm_url)
    try:
        graph_tok = _tok(graph_url)
    except Exception:
        graph_tok = ""
    return arm_tok, graph_tok


def _az_get_json(client: httpx.Client, url: str, token: str, params: dict | None = None) -> dict:
    r = client.get(url, headers={"Authorization": f"Bearer {token}"}, params=params, timeout=30)
    r.raise_for_status()
    return r.json() or {}


def _az_list(client: httpx.Client, url: str, token: str, params: dict | None = None, max_pages: int = 10) -> list[dict]:
    items = []
    next_url = url
    cur_params = params
    for _ in range(max_pages):
        data = _az_get_json(client, next_url, token, cur_params)
        items.extend(data.get("value") or [])
        next_url = data.get("nextLink") or data.get("@odata.nextLink") or ""
        cur_params = None
        if not next_url:
            break
    return items


def _check_azure_iam(client: httpx.Client, arm: str, graph: str, sub: str, arm_tok: str, graph_tok: str) -> list[dict]:
    out = []
    # 1. Entra ID Security Defaults or Conditional Access MFA
    mfa_ok = False
    mfa_detail = "Graph token unavailable; cannot verify Entra ID MFA enforcement"
    if graph_tok:
        try:
            sd = _az_get_json(client, f"{graph}/v1.0/policies/identitySecurityDefaultsEnforcementPolicy", graph_tok)
            if sd.get("isEnabled") is True:
                mfa_ok = True
                mfa_detail = "Entra ID Security Defaults enabled"
            else:
                ca_policies = _az_list(client, f"{graph}/v1.0/identity/conditionalAccess/policies", graph_tok)
                enforced = [
                    p.get("displayName", p.get("id", "policy"))
                    for p in ca_policies
                    if p.get("state") == "enabled"
                    and "mfa" in (p.get("grantControls") or {}).get("builtInControls", [])
                ]
                if enforced:
                    mfa_ok = True
                    mfa_detail = f"Conditional Access MFA enforced by {len(enforced)} enabled policy(ies)"
                else:
                    mfa_detail = "Security Defaults disabled and no enabled Conditional Access MFA policy found"
        except Exception as e:
            mfa_detail = f"Unable to read Entra ID MFA policy: {type(e).__name__}"
    out.append(_finding(
        "iam", "AZ-IAM-MFA-DEFAULTS", "Entra ID MFA enforced (Security Defaults or Conditional Access)",
        f"subscription:{sub}", mfa_ok, "critical", mfa_detail,
        "Enable Entra ID Security Defaults or an enabled Conditional Access policy requiring MFA.",
        "IA-2(1)", "CIS-AZ-1.1.1",
    ))

    # 2. Subscription Owner count <= 3 and 3. No custom wildcard RBAC roles
    defs = _az_list(client, f"{arm}/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions",
                    arm_tok, {"api-version": "2022-04-01"})
    owner_def_ids = {
        d.get("id", "").lower() for d in defs
        if (d.get("properties") or {}).get("roleName") == "Owner"
    }
    assigns = _az_list(client, f"{arm}/subscriptions/{sub}/providers/Microsoft.Authorization/roleAssignments",
                       arm_tok, {"api-version": "2022-04-01"})
    owners = [
        a for a in assigns
        if (a.get("properties") or {}).get("roleDefinitionId", "").lower() in owner_def_ids
        or (a.get("properties") or {}).get("roleDefinitionId", "").lower().endswith("/8e3af657-a8ff-443c-a75c-2fe8c4bcb635")
    ]
    owner_ok = len(owners) <= 3
    out.append(_finding(
        "iam", "AZ-IAM-OWNER-COUNT", "Subscription Owner assignments limited to 3 or fewer",
        f"subscription:{sub}", owner_ok, "high",
        f"{len(owners)} Owner role assignment(s) on subscription",
        "Reduce subscription-level Owner assignments to 3 or fewer principals and use least-privilege RBAC.",
        "AC-6(5)", "CIS-AZ-1.23",
    ))

    custom_wildcards = []
    for d in defs:
        props = d.get("properties") or {}
        if props.get("type") != "CustomRole":
            continue
        perms = props.get("permissions") or []
        has_star = any("*" in (p.get("actions") or []) for p in perms)
        scopes = props.get("assignableScopes") or []
        broad_scope = any(s in ("/", f"/subscriptions/{sub}") for s in scopes)
        if has_star and broad_scope:
            custom_wildcards.append(props.get("roleName") or d.get("name", "custom-role"))
    out.append(_finding(
        "iam", "AZ-IAM-CUSTOM-WILDCARD", "No custom RBAC role grants wildcard (*) actions at subscription scope",
        f"subscription:{sub}", len(custom_wildcards) == 0, "high",
        "No subscription-scoped wildcard custom roles found" if not custom_wildcards
        else f"Wildcard custom roles: {', '.join(custom_wildcards[:5])}",
        "Remove wildcard (*) actions from custom RBAC role definitions and scope permissions narrowly.",
        "AC-6", "CIS-AZ-1.22",
    ))
    return out


def _check_azure_storage(client: httpx.Client, arm: str, sub: str, arm_tok: str) -> list[dict]:
    out = []
    accts = _az_list(client, f"{arm}/subscriptions/{sub}/providers/Microsoft.Storage/storageAccounts",
                     arm_tok, {"api-version": "2023-01-01"})
    for a in accts:
        name = a.get("name") or a.get("id", "storage")
        rid = f"azure:storage/{name}"
        props = a.get("properties") or {}

        no_pub = props.get("allowBlobPublicAccess") is False
        out.append(_finding(
            "storage", "AZ-STOR-PUBLIC-BLOB", "Storage account blocks anonymous public blob access",
            rid, no_pub, "critical",
            "allowBlobPublicAccess is false" if no_pub else "allowBlobPublicAccess is enabled or unset",
            "Set allowBlobPublicAccess to false on the storage account.",
            "AC-3", "CIS-AZ-3.15",
        ))

        https_only = props.get("supportsHttpsTrafficOnly") is True
        out.append(_finding(
            "storage", "AZ-STOR-HTTPS-ONLY", "Storage account enforces HTTPS-only transfer",
            rid, https_only, "high",
            "supportsHttpsTrafficOnly is true" if https_only else "HTTP traffic is permitted",
            "Enable Secure transfer required (supportsHttpsTrafficOnly=true).",
            "SC-8", "CIS-AZ-3.1",
        ))

        tls = str(props.get("minimumTlsVersion") or "")
        tls_ok = tls in ("TLS1_2", "TLS1_3")
        out.append(_finding(
            "storage", "AZ-STOR-MIN-TLS", "Storage account enforces minimum TLS 1.2",
            rid, tls_ok, "medium",
            f"minimumTlsVersion={tls or 'unset'}",
            "Set minimumTlsVersion to TLS1_2 on the storage account.",
            "SC-8(1)", "CIS-AZ-3.15",
        ))

        nacl = props.get("networkAcls") or {}
        deny_ok = str(nacl.get("defaultAction") or "").lower() == "deny"
        out.append(_finding(
            "storage", "AZ-STOR-DEFAULT-DENY", "Storage account network firewall defaults to Deny",
            rid, deny_ok, "high",
            f"networkAcls.defaultAction={nacl.get('defaultAction') or 'Allow'}",
            "Set storage account network ACL defaultAction to Deny and allow-list required subnets/IPs.",
            "SC-7", "CIS-AZ-3.8",
        ))
    return out


def _check_azure_logging(client: httpx.Client, arm: str, sub: str, arm_tok: str) -> list[dict]:
    out = []
    diags = _az_list(client, f"{arm}/subscriptions/{sub}/providers/Microsoft.Insights/diagnosticSettings",
                     arm_tok, {"api-version": "2021-05-01-preview"})
    required = {"Administrative", "Security", "Policy"}
    covered = set()
    for d in diags:
        for lg in (d.get("properties") or {}).get("logs") or []:
            if lg.get("enabled") and lg.get("category") in required:
                covered.add(lg["category"])
    diag_ok = required.issubset(covered)
    out.append(_finding(
        "logging", "AZ-LOG-ACTIVITY-DIAG", "Subscription Activity Log diagnostic export covers Administrative, Security, and Policy",
        f"subscription:{sub}", diag_ok, "high",
        f"Enabled categories: {', '.join(sorted(covered)) or 'none'}",
        "Configure an Activity Log diagnostic setting exporting Administrative, Security, and Policy categories.",
        "AU-2", "CIS-AZ-5.1.1",
    ))

    pricings = _az_list(client, f"{arm}/subscriptions/{sub}/providers/Microsoft.Security/pricings",
                        arm_tok, {"api-version": "2023-01-01"})
    std_plans = [p.get("name") for p in pricings if (p.get("properties") or {}).get("pricingTier") == "Standard"]
    def_ok = len(std_plans) > 0
    out.append(_finding(
        "logging", "AZ-LOG-DEFENDER-TIER", "Microsoft Defender for Cloud Standard tier enabled",
        f"subscription:{sub}", def_ok, "medium",
        f"Standard plans active: {', '.join(std_plans[:6])}" if def_ok else "No Defender for Cloud Standard plans enabled",
        "Enable Microsoft Defender for Cloud Standard tier for compute, storage, and Key Vault.",
        "SI-4", "CIS-AZ-2.1.1",
    ))
    return out


def _check_azure_encryption(client: httpx.Client, arm: str, sub: str, arm_tok: str) -> list[dict]:
    out = []
    disks = _az_list(client, f"{arm}/subscriptions/{sub}/providers/Microsoft.Compute/disks",
                     arm_tok, {"api-version": "2023-04-02"})
    for d in disks:
        name = d.get("name") or d.get("id", "disk")
        enc = ((d.get("properties") or {}).get("encryption") or {}).get("type") or ""
        ok_enc = bool(enc) and enc.lower() != "none"
        out.append(_finding(
            "encryption", "AZ-ENC-DISK-SSE", "Managed disk has server-side encryption enabled",
            f"azure:disk/{name}", ok_enc, "high",
            f"encryption.type={enc or 'none'}",
            "Enable encryption at rest (SSE with PMK or CMK) on all managed disks.",
            "SC-28", "CIS-AZ-7.2",
        ))

    vaults = _az_list(client, f"{arm}/subscriptions/{sub}/providers/Microsoft.KeyVault/vaults",
                      arm_tok, {"api-version": "2023-07-01"})
    for v in vaults:
        name = v.get("name") or v.get("id", "vault")
        props = v.get("properties") or {}
        sd = props.get("enableSoftDelete") is not False
        pp = props.get("enablePurgeProtection") is True
        out.append(_finding(
            "encryption", "AZ-ENC-KV-PURGE", "Key Vault enables soft delete and purge protection",
            f"azure:keyvault/{name}", sd and pp, "high",
            f"softDelete={sd}, purgeProtection={pp}",
            "Enable both soft delete and purge protection on the Key Vault.",
            "SC-12", "CIS-AZ-8.4",
        ))
        rbac = props.get("enableRbacAuthorization") is True
        out.append(_finding(
            "encryption", "AZ-ENC-KV-RBAC", "Key Vault uses Azure RBAC authorization",
            f"azure:keyvault/{name}", rbac, "medium",
            "RBAC authorization enabled" if rbac else "Legacy vault access policy mode active",
            "Enable Azure RBAC authorization on the Key Vault.",
            "AC-3", "CIS-AZ-8.6",
        ))
    return out


def _check_azure_network(client: httpx.Client, arm: str, sub: str, arm_tok: str) -> list[dict]:
    out = []
    nsgs = _az_list(client, f"{arm}/subscriptions/{sub}/providers/Microsoft.Network/networkSecurityGroups",
                    arm_tok, {"api-version": "2023-05-01"})
    internet_srcs = {"*", "0.0.0.0/0", "::/0", "internet", "any"}
    for n in nsgs:
        name = n.get("name") or n.get("id", "nsg")
        rules = (n.get("properties") or {}).get("securityRules") or []
        exposed = set()
        for r in rules:
            rp = r.get("properties") or {}
            if str(rp.get("direction") or "").lower() != "inbound" or str(rp.get("access") or "").lower() != "allow":
                continue
            srcs = [rp.get("sourceAddressPrefix") or ""] + list(rp.get("sourceAddressPrefixes") or [])
            if not any(str(s).strip().lower() in internet_srcs for s in srcs):
                continue
            ports = [rp.get("destinationPortRange") or ""] + list(rp.get("destinationPortRanges") or [])
            for ps in ports:
                for p in _parse_port_spec(ps):
                    exposed.add(p)
        out.append(_finding(
            "network", "AZ-NET-NSG-MGMT-PORTS", "NSG blocks internet inbound access to sensitive management/DB ports",
            f"azure:nsg/{name}", len(exposed) == 0, "critical",
            "No sensitive ports open to internet" if not exposed
            else "Internet-exposed ports: " + ", ".join(f"{p}/{SENSITIVE_PORTS[p]}" for p in sorted(exposed)),
            "Restrict NSG inbound rules on management and database ports to trusted source CIDRs.",
            "SC-7", "CIS-AZ-6.1",
        ))

    watchers = _az_list(client, f"{arm}/subscriptions/{sub}/providers/Microsoft.Network/networkWatchers",
                        arm_tok, {"api-version": "2023-05-01"})
    flow_ok = False
    flow_detail = "No Network Watcher NSG flow logs with >= 90-day retention found"
    for w in watchers:
        wid = w.get("id") or ""
        if not wid:
            continue
        try:
            fls = _az_list(client, f"{arm}{wid}/flowLogs", arm_tok, {"api-version": "2023-05-01"})
        except Exception:
            fls = []
        for fl in fls:
            fp = fl.get("properties") or {}
            ret = fp.get("retentionPolicy") or {}
            if fp.get("enabled") and ret.get("enabled") and int(ret.get("days") or 0) >= 90:
                flow_ok = True
                flow_detail = f"Flow log '{fl.get('name')}' enabled with {ret.get('days')}d retention"
                break
        if flow_ok:
            break
    out.append(_finding(
        "network", "AZ-NET-NSG-FLOW-LOGS", "NSG flow logs enabled with at least 90-day retention",
        f"subscription:{sub}", flow_ok, "medium", flow_detail,
        "Enable Network Watcher NSG flow logs with retention of 90 days or more.",
        "AU-12", "CIS-AZ-6.4",
    ))
    return out


# ---------------- GCP auth & read-only checks ----------------
def _gcp_token(target: dict) -> str:
    try:
        import google.auth
        from google.auth.transport.requests import Request as GoogleAuthRequest
        from google.oauth2 import service_account
    except ImportError as e:
        raise RuntimeError("google-auth is not installed; install google-auth to run GCP posture scans") from e

    scopes = ["https://www.googleapis.com/auth/cloud-platform.read-only"]
    creds_dict = _load_target_creds(target)
    sa_raw = creds_dict.get("service_account_json") or creds_dict.get("credentials_json")
    if sa_raw:
        info = json.loads(sa_raw) if isinstance(sa_raw, str) else sa_raw
        creds = service_account.Credentials.from_service_account_info(info, scopes=scopes)
    else:
        creds, _ = google.auth.default(scopes=scopes)
    creds.refresh(GoogleAuthRequest())
    if not creds.token:
        raise RuntimeError("Failed to obtain GCP OAuth access token")
    return creds.token


def _gcp_get(client: httpx.Client, url: str, token: str, params: dict | None = None) -> dict:
    r = client.get(url, headers={"Authorization": f"Bearer {token}"}, params=params, timeout=30)
    r.raise_for_status()
    return r.json() or {}


def _gcp_post(client: httpx.Client, url: str, token: str, body: dict | None = None) -> dict:
    r = client.post(url, headers={"Authorization": f"Bearer {token}"}, json=body or {}, timeout=30)
    r.raise_for_status()
    return r.json() or {}


def _parse_rotation_days(rot: str) -> int | None:
    s = str(rot or "").strip()
    if s.endswith("s") and s[:-1].replace(".", "", 1).isdigit():
        return int(float(s[:-1]) // 86400)
    return None


def _check_gcp_iam_and_audit(client: httpx.Client, project: str, tok: str, now_utc: dt.datetime) -> tuple[list[dict], dict]:
    out = []
    pol = _gcp_post(client, f"https://cloudresourcemanager.googleapis.com/v1/projects/{project}:getIamPolicy", tok, {})
    bindings = pol.get("bindings") or []

    # 1. No public IAM bindings
    pub = []
    sa_prim = []
    gmail_members = []
    for b in bindings:
        role = b.get("role") or ""
        for m in b.get("members") or []:
            if m in ("allUsers", "allAuthenticatedUsers"):
                pub.append(f"{role}:{m}")
            if m.startswith("serviceAccount:") and role in ("roles/owner", "roles/editor"):
                sa_prim.append(f"{role}:{m}")
            if m.lower().endswith("@gmail.com"):
                gmail_members.append(m)

    out.append(_finding(
        "iam", "GCP-IAM-PUBLIC-BINDING", "Project IAM policy has no allUsers or allAuthenticatedUsers bindings",
        f"project:{project}", len(pub) == 0, "critical",
        "No public project IAM bindings" if not pub else f"Public bindings: {', '.join(pub[:5])}",
        "Remove allUsers and allAuthenticatedUsers from project IAM bindings.",
        "AC-3", "CIS-GCP-1.1",
    ))
    out.append(_finding(
        "iam", "GCP-IAM-SA-ADMIN", "Service accounts are not granted primitive Owner or Editor roles",
        f"project:{project}", len(sa_prim) == 0, "high",
        "No service accounts hold roles/owner or roles/editor" if not sa_prim else f"Over-privileged SAs: {', '.join(sa_prim[:5])}",
        "Replace roles/owner and roles/editor on service accounts with least-privilege predefined roles.",
        "AC-6(5)", "CIS-GCP-1.5",
    ))
    out.append(_finding(
        "iam", "GCP-IAM-CORP-MFA-SSO", "Project IAM uses corporate identities only (no consumer @gmail.com accounts)",
        f"project:{project}", len(gmail_members) == 0, "high",
        "No consumer @gmail.com accounts in project IAM" if not gmail_members else f"Consumer accounts: {', '.join(gmail_members[:5])}",
        "Use corporate Workspace or Cloud Identity accounts with enforced 2-Step Verification.",
        "IA-2(1)", "CIS-GCP-1.1",
    ))

    # User-managed service account keys rotated <= 90d
    sas = _gcp_get(client, f"https://iam.googleapis.com/v1/projects/{project}/serviceAccounts", tok).get("accounts") or []
    stale_keys = []
    for sa in sas:
        email = sa.get("email") or ""
        if not email:
            continue
        keys = _gcp_get(
            client,
            f"https://iam.googleapis.com/v1/projects/{project}/serviceAccounts/{email}/keys",
            tok, {"keyTypes": "USER_MANAGED"},
        ).get("keys") or []
        for k in keys:
            if k.get("disabled"):
                continue
            va = str(k.get("validAfterTime") or "")
            age = 0
            try:
                created = dt.datetime.fromisoformat(va.replace("Z", "+00:00"))
                age = (now_utc - created).days
            except Exception:
                age = 0
            if age > 90:
                stale_keys.append(f"{email} ({age}d)")
    out.append(_finding(
        "iam", "GCP-IAM-USER-SA-KEYS", "User-managed service account keys rotated within 90 days",
        f"project:{project}", len(stale_keys) == 0, "high",
        "No active user-managed SA keys older than 90 days" if not stale_keys else f"Stale SA keys: {', '.join(stale_keys[:5])}",
        "Rotate or eliminate user-managed service account keys every 90 days; prefer Workload Identity.",
        "IA-5(1)", "CIS-GCP-1.4",
    ))
    return out, pol


def _check_gcp_storage(client: httpx.Client, project: str, tok: str) -> list[dict]:
    out = []
    buckets = _gcp_get(client, "https://storage.googleapis.com/storage/v1/b", tok, {"project": project}).get("items") or []
    for b in buckets:
        name = b.get("name") or "bucket"
        rid = f"gcp:bucket/{name}"
        iam_cfg = b.get("iamConfiguration") or {}
        pap = str(iam_cfg.get("publicAccessPrevention") or "").lower() == "enforced"
        pub_iam = False
        try:
            bpol = _gcp_get(client, f"https://storage.googleapis.com/storage/v1/b/{name}/iam", tok)
            for bd in bpol.get("bindings") or []:
                if any(m in ("allUsers", "allAuthenticatedUsers") for m in (bd.get("members") or [])):
                    pub_iam = True
        except Exception:
            pass
        out.append(_finding(
            "storage", "GCP-STOR-PUBLIC-ACCESS", "Cloud Storage bucket blocks public access",
            rid, pap and not pub_iam, "critical",
            f"publicAccessPrevention={iam_cfg.get('publicAccessPrevention') or 'inherited'}, publicIam={pub_iam}",
            "Set publicAccessPrevention=enforced and remove allUsers/allAuthenticatedUsers bucket IAM bindings.",
            "AC-3", "CIS-GCP-5.1",
        ))

        ubla = bool((iam_cfg.get("uniformBucketLevelAccess") or {}).get("enabled"))
        out.append(_finding(
            "storage", "GCP-STOR-UBLA", "Cloud Storage bucket enables Uniform Bucket-Level Access",
            rid, ubla, "medium",
            "Uniform Bucket-Level Access enabled" if ubla else "Legacy object ACLs still allowed",
            "Enable Uniform Bucket-Level Access on the Cloud Storage bucket.",
            "AC-3", "CIS-GCP-5.2",
        ))

        ver = bool((b.get("versioning") or {}).get("enabled"))
        out.append(_finding(
            "storage", "GCP-STOR-VERSIONING", "Cloud Storage bucket enables object versioning",
            rid, ver, "low",
            "Object versioning enabled" if ver else "Object versioning disabled",
            "Enable object versioning on Cloud Storage buckets holding important data.",
            "CP-9", "CIS-GCP-5.3",
        ))
    return out


def _check_gcp_logging(client: httpx.Client, project: str, tok: str, iam_pol: dict) -> list[dict]:
    out = []
    req_types = {"ADMIN_READ", "DATA_READ", "DATA_WRITE"}
    found_types = set()
    for ac in iam_pol.get("auditConfigs") or []:
        if ac.get("service") == "allServices":
            for lc in ac.get("auditLogConfigs") or []:
                if not lc.get("exemptedMembers") and lc.get("logType") in req_types:
                    found_types.add(lc["logType"])
    out.append(_finding(
        "logging", "GCP-LOG-AUDIT-CONFIG", "Cloud Audit Logs enabled for allServices (ADMIN_READ, DATA_READ, DATA_WRITE)",
        f"project:{project}", req_types.issubset(found_types), "high",
        f"Enabled allServices log types: {', '.join(sorted(found_types)) or 'none'}",
        "Enable ADMIN_READ, DATA_READ, and DATA_WRITE audit logs for allServices without exemptions.",
        "AU-2", "CIS-GCP-2.1",
    ))

    sinks = _gcp_get(client, f"https://logging.googleapis.com/v2/projects/{project}/sinks", tok).get("sinks") or []
    active_broad = [
        s.get("name", "sink") for s in sinks
        if not s.get("disabled") and s.get("destination") and not (s.get("filter") or "").strip()
    ]
    out.append(_finding(
        "logging", "GCP-LOG-SINK-CONFIG", "Project has an active unfiltered Cloud Logging export sink",
        f"project:{project}", len(active_broad) > 0, "high",
        f"Active broad sink(s): {', '.join(active_broad[:5])}" if active_broad else "No active unfiltered log export sink configured",
        "Create an active Cloud Logging sink with an empty filter exporting all logs to durable storage or SIEM.",
        "AU-6", "CIS-GCP-2.2",
    ))
    return out


def _check_gcp_encryption(client: httpx.Client, project: str, region: str, tok: str) -> list[dict]:
    out = []
    loc = region or "global"
    rings = _gcp_get(client, f"https://cloudkms.googleapis.com/v1/projects/{project}/locations/{loc}/keyRings", tok).get("keyRings") or []
    for ring in rings:
        rname = ring.get("name") or ""
        if not rname:
            continue
        keys = _gcp_get(client, f"https://cloudkms.googleapis.com/v1/{rname}/cryptoKeys", tok).get("cryptoKeys") or []
        for k in keys:
            kname = k.get("name") or "key"
            days = _parse_rotation_days(k.get("rotationPeriod") or "")
            rot_ok = days is not None and 0 < days <= 90
            out.append(_finding(
                "encryption", "GCP-ENC-KMS-ROTATION", "Cloud KMS key rotates automatically every 90 days or less",
                kname, rot_ok, "medium",
                f"rotationPeriod={days}d" if days is not None else "No automatic rotation period configured",
                "Set Cloud KMS crypto key rotationPeriod to 90 days or less.",
                "SC-12", "CIS-GCP-1.10",
            ))
            kpol = _gcp_get(client, f"https://cloudkms.googleapis.com/v1/{kname}:getIamPolicy", tok)
            kpub = any(
                m in ("allUsers", "allAuthenticatedUsers")
                for bd in (kpol.get("bindings") or [])
                for m in (bd.get("members") or [])
            )
            out.append(_finding(
                "encryption", "GCP-ENC-KMS-PUBLIC", "Cloud KMS key is not publicly accessible",
                kname, not kpub, "critical",
                "No public IAM bindings on KMS key" if not kpub else "KMS key grants access to allUsers/allAuthenticatedUsers",
                "Remove allUsers and allAuthenticatedUsers from the KMS key IAM policy.",
                "SC-12", "CIS-GCP-1.9",
            ))

    disks_agg = _gcp_get(client, f"https://compute.googleapis.com/compute/v1/projects/{project}/aggregated/disks", tok)
    for scope_data in (disks_agg.get("items") or {}).values():
        for d in scope_data.get("disks") or []:
            dname = d.get("name") or "disk"
            cmek = bool((d.get("diskEncryptionKey") or {}).get("kmsKeyName"))
            out.append(_finding(
                "encryption", "GCP-ENC-DISK-CMEK", "Compute persistent disk uses customer-managed KMS encryption (CMEK)",
                f"gcp:disk/{dname}", cmek, "medium",
                "CMEK configured" if cmek else "Google-managed encryption only (no CMEK)",
                "Encrypt sensitive Compute Engine persistent disks with a customer-managed KMS key.",
                "SC-28", "CIS-GCP-4.7",
            ))
    return out


def _check_gcp_network(client: httpx.Client, project: str, tok: str) -> list[dict]:
    out = []
    fws = _gcp_get(client, f"https://compute.googleapis.com/compute/v1/projects/{project}/global/firewalls", tok).get("items") or []
    for fw in fws:
        if fw.get("disabled") or fw.get("direction", "INGRESS") != "INGRESS":
            continue
        srcs = set(fw.get("sourceRanges") or [])
        if not (srcs & {"0.0.0.0/0", "::/0"}):
            continue
        exposed = set()
        for al in fw.get("allowed") or []:
            proto = str(al.get("IPProtocol") or "").lower()
            ports = al.get("ports") or []
            if proto == "all" or (proto in ("tcp", "udp") and not ports):
                exposed.update(SENSITIVE_PORTS)
            else:
                for ps in ports:
                    exposed.update(_parse_port_spec(ps))
        name = fw.get("name") or "firewall"
        out.append(_finding(
            "network", "GCP-NET-FW-MGMT-PORTS", "VPC firewall blocks internet ingress to sensitive management/DB ports",
            f"gcp:firewall/{name}", len(exposed) == 0, "critical",
            "No sensitive ports open to 0.0.0.0/0" if not exposed
            else "Internet-exposed ports: " + ", ".join(f"{p}/{SENSITIVE_PORTS[p]}" for p in sorted(exposed)),
            "Restrict VPC firewall sourceRanges on management and database ports to trusted CIDRs or IAP.",
            "SC-7", "CIS-GCP-3.6",
        ))

    nets = _gcp_get(client, f"https://compute.googleapis.com/compute/v1/projects/{project}/global/networks", tok).get("items") or []
    has_default = any(n.get("name") == "default" for n in nets)
    out.append(_finding(
        "network", "GCP-NET-DEFAULT-VPC", "Default VPC network is absent",
        f"project:{project}", not has_default, "medium",
        "No default VPC network present" if not has_default else "Default VPC network exists in project",
        "Delete the default VPC network and use custom-mode VPC networks.",
        "SC-7", "CIS-GCP-3.1",
    ))

    subs_agg = _gcp_get(client, f"https://compute.googleapis.com/compute/v1/projects/{project}/aggregated/subnetworks", tok)
    for scope_data in (subs_agg.get("items") or {}).values():
        for sn in scope_data.get("subnetworks") or []:
            sname = sn.get("name") or "subnet"
            fl = bool(sn.get("enableFlowLogs") or (sn.get("logConfig") or {}).get("enable"))
            out.append(_finding(
                "network", "GCP-NET-FLOW-LOGS", "VPC subnetwork has Flow Logs enabled",
                f"gcp:subnet/{sname}", fl, "medium",
                "VPC Flow Logs enabled" if fl else "VPC Flow Logs disabled",
                "Enable VPC Flow Logs on the subnetwork.",
                "AU-12", "CIS-GCP-3.8",
            ))
    return out


# ---------------- Scan runner ----------------
def run_scan(target_id: int, *, triggered_by: str = "manual", http_client: httpx.Client | None = None,
             token_override: tuple[str, str] | str | None = None, now_utc: dt.datetime | None = None) -> int:
    """Execute a read-only Azure or GCP posture scan for one target and persist run + findings."""
    t = (ten.q_raw("SELECT * FROM cloud_posture_targets WHERE id=?", (int(target_id),)) or [None])[0]
    if not t:
        raise HTTPException(404, "Cloud posture target not found")
    provider = t["provider"]
    if provider not in PROVIDERS:
        raise HTTPException(400, f"Unsupported cloud posture provider: {provider}")

    started = now()
    rid = ex(
        "INSERT INTO cloud_posture_runs(target_id,org_id,provider,scope_id,region,status,triggered_by,started_at) VALUES(?,?,?,?,?,?,?,?)",
        (t["id"], t["org_id"], provider, t["scope_id"], t["region"], "running", triggered_by, started),
    )
    now_u = now_utc or dt.datetime.now(dt.timezone.utc)
    own_client = http_client is None
    client = http_client or httpx.Client(timeout=30)
    try:
        scope_id = (t.get("scope_id") or "").strip()
        if not scope_id:
            raise RuntimeError(f"{PROVIDER_META[provider]['scope_label']} is required on the target")
        findings = []
        if provider == "azure":
            part = "government" if t.get("partition") == "government" else "commercial"
            _, arm_url, graph_url = AZURE_ENDPOINTS[part]
            if isinstance(token_override, tuple):
                arm_tok, graph_tok = token_override
            else:
                arm_tok, graph_tok = _azure_tokens(t, client)
            findings.extend(_check_azure_iam(client, arm_url, graph_url, scope_id, arm_tok, graph_tok))
            findings.extend(_check_azure_storage(client, arm_url, scope_id, arm_tok))
            findings.extend(_check_azure_logging(client, arm_url, scope_id, arm_tok))
            findings.extend(_check_azure_encryption(client, arm_url, scope_id, arm_tok))
            findings.extend(_check_azure_network(client, arm_url, scope_id, arm_tok))
        else:
            gcp_tok = token_override if isinstance(token_override, str) else _gcp_token(t)
            iam_findings, iam_pol = _check_gcp_iam_and_audit(client, scope_id, gcp_tok, now_u)
            findings.extend(iam_findings)
            findings.extend(_check_gcp_storage(client, scope_id, gcp_tok))
            findings.extend(_check_gcp_logging(client, scope_id, gcp_tok, iam_pol))
            findings.extend(_check_gcp_encryption(client, scope_id, t.get("region") or "global", gcp_tok))
            findings.extend(_check_gcp_network(client, scope_id, gcp_tok))

        ts = now()
        for f in findings:
            ex(
                "INSERT INTO cloud_posture_findings(run_id,target_id,org_id,provider,service,check_id,title,resource_id,status,severity,detail,remediation,nist_controls,cis_controls,checked_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (rid, t["id"], t["org_id"], provider, f["service"], f["check_id"], f["title"], f["resource_id"],
                 f["status"], f["severity"], f["detail"], f["remediation"], f["nist_controls"], f["cis_controls"], ts),
            )
        passed = sum(1 for f in findings if f["status"] == "pass")
        failed = sum(1 for f in findings if f["status"] == "fail")
        crit = sum(1 for f in findings if f["status"] == "fail" and f["severity"] == "critical")
        high = sum(1 for f in findings if f["status"] == "fail" and f["severity"] == "high")
        ex(
            "UPDATE cloud_posture_runs SET status='ok', total_checks=?, passed=?, failed=?, critical_failed=?, high_failed=?, finished_at=? WHERE id=?",
            (len(findings), passed, failed, crit, high, now(), rid),
        )
    except Exception as e:
        log.exception("%s posture scan target=%s", provider, target_id)
        ex("UPDATE cloud_posture_runs SET status='failed', error=?, finished_at=? WHERE id=?",
           (f"{type(e).__name__}: {str(e)[:240]}", now(), rid))
    finally:
        if own_client:
            client.close()
    return rid


# ---------------- UI routes ----------------
def _visible_orgs(u) -> set[int] | None:
    if u.get("is_platform_admin"):
        return None
    sc = ten.scope_for_user(u["username"])
    if not isinstance(sc, dict):
        return None
    return set(sc.get("allowed") or [])


def _check_provider(provider: str) -> str:
    p = (provider or "").strip().lower()
    if p not in PROVIDERS:
        raise HTTPException(404, "Cloud posture provider not found")
    return p


def _target_for(u, provider: str, tid: int, write: bool = False) -> dict:
    t = (ten.q_raw("SELECT * FROM cloud_posture_targets WHERE id=? AND provider=?", (int(tid), provider)) or [None])[0]
    if not t:
        raise HTTPException(404, "Cloud posture target not found")
    if not u.get("is_platform_admin"):
        allowed = _visible_orgs(u) or set()
        if t.get("org_id") not in allowed:
            raise HTTPException(404, "Cloud posture target not found")
        if write:
            ten.require_org_access(u, int(t["org_id"]), write=True)
    return t


def _go(provider: str, msg: str = ""):
    return RedirectResponse(f"/cloud/{provider}/posture" + (f"?msg={quote(msg)}" if msg else ""), 303)


def _render_posture(provider: str, request: Request, service: str, status: str, severity: str, target_id: str, msg: str, u):
    if nav.is_customer_only(u):
        raise HTTPException(403, "Cloud posture is for IT staff")
    allowed = _visible_orgs(u)
    all_targets = ten.q_raw("SELECT * FROM cloud_posture_targets WHERE provider=? ORDER BY id DESC", (provider,))
    all_runs = ten.q_raw("SELECT * FROM cloud_posture_runs WHERE provider=? ORDER BY id DESC LIMIT 200", (provider,))
    if allowed is None:
        targets = all_targets
        runs = all_runs[:50]
    else:
        targets = [t for t in all_targets if t.get("org_id") in allowed]
        runs = [r for r in all_runs if r.get("org_id") in allowed][:50]

    latest_run_ids = {}
    for r in runs:
        if r["status"] == "ok" and r["target_id"] not in latest_run_ids:
            latest_run_ids[r["target_id"]] = r["id"]
    if target_id.isdigit() and int(target_id) in latest_run_ids:
        rids = {latest_run_ids[int(target_id)]}
    else:
        rids = set(latest_run_ids.values())

    findings = []
    if rids:
        raw_f = ten.q_raw(
            "SELECT * FROM cloud_posture_findings WHERE provider=? "
            "ORDER BY CASE status WHEN 'fail' THEN 0 ELSE 1 END, "
            "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, id DESC LIMIT 2000",
            (provider,),
        )
        for f in raw_f:
            if f["run_id"] not in rids:
                continue
            if service in SERVICES and f["service"] != service:
                continue
            if status in ("pass", "fail") and f["status"] != status:
                continue
            if severity in ("critical", "high", "medium", "low") and f["severity"] != severity:
                continue
            findings.append(f)
            if len(findings) >= 500:
                break

    tot_pass = sum(r["passed"] for r in runs if r["id"] in rids)
    tot_fail = sum(r["failed"] for r in runs if r["id"] in rids)
    tot_crit = sum(r["critical_failed"] for r in runs if r["id"] in rids)
    tot_high = sum(r["high_failed"] for r in runs if r["id"] in rids)
    orgs = ten.writable_orgs(u) if not u.get("is_platform_admin") else ten.q_raw("SELECT id, name FROM orgs ORDER BY lower(name)")
    can_write = bool(u.get("is_platform_admin") or (set(u.get("group_list") or []) & set(ROLES) and orgs))
    return render(
        request, "cloud_posture.html", u,
        provider=provider, meta=PROVIDER_META[provider],
        targets=targets, runs=runs, findings=findings,
        services=SERVICES, service=service, status=status, severity=severity, target_id=target_id,
        tot_pass=tot_pass, tot_fail=tot_fail, tot_crit=tot_crit, tot_high=tot_high,
        orgs=orgs, can_write=can_write, msg=msg,
    )


@router.get("/cloud/azure/posture", response_class=HTMLResponse)
def azure_posture_page(request: Request, service: str = "", status: str = "", severity: str = "", target_id: str = "", msg: str = "", u=Depends(user)):
    return _render_posture("azure", request, service, status, severity, target_id, msg, u)


@router.get("/cloud/gcp/posture", response_class=HTMLResponse)
def gcp_posture_page(request: Request, service: str = "", status: str = "", severity: str = "", target_id: str = "", msg: str = "", u=Depends(user)):
    return _render_posture("gcp", request, service, status, severity, target_id, msg, u)


@router.post("/cloud/{provider}/targets")
def create_target(
    provider: str,
    u=Depends(user),
    label: str = Form(...),
    scope_id: str = Form(""),
    partition: str = Form("commercial"),
    region: str = Form(""),
    auth_mode: str = Form("default"),
    tenant_id: str = Form(""),
    vault_cred_id: str = Form(""),
    cloud_account_id: str = Form(""),
    org_id: str = Form(""),
    enabled: str = Form(""),
):
    p = _check_provider(provider)
    require(u, *ROLES)
    lbl = label.strip()[:80]
    if not lbl:
        return _go(p, "Target label is required")
    mode = auth_mode.strip() if auth_mode.strip() in PROVIDER_META[p]["auth_modes"] else "default"
    part = partition.strip() if partition.strip() in PARTITIONS else "commercial"
    reg = (region.strip() or PROVIDER_META[p]["region_default"])[:40]
    if u.get("is_platform_admin"):
        oid = int(org_id) if org_id.strip().isdigit() else None
    else:
        oid = ten.require_create_org(u, org_id)
    vcid = int(vault_cred_id) if vault_cred_id.strip().isdigit() else None
    caid = int(cloud_account_id) if cloud_account_id.strip().isdigit() else None
    en = 1 if enabled in ("1", "on", "true", "yes") else 0
    tid = ex(
        "INSERT INTO cloud_posture_targets(org_id,provider,label,scope_id,partition,region,auth_mode,tenant_id,vault_cred_id,cloud_account_id,enabled,created_by,created_at,updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (oid, p, lbl, scope_id.strip()[:120], part, reg, mode, tenant_id.strip()[:80], vcid, caid, en, u["username"], now(), now()),
    )
    audit(u, f"{p}_posture: target created id={tid} label={lbl} org={oid} mode={mode}")
    return _go(p, f"{PROVIDER_META[p]['name']} posture target '{lbl}' saved.")


@router.post("/cloud/{provider}/targets/{tid:int}/toggle")
def toggle_target(provider: str, tid: int, u=Depends(user)):
    p = _check_provider(provider)
    require(u, *ROLES)
    t = _target_for(u, p, tid, write=True)
    nxt = 0 if t["enabled"] else 1
    ex("UPDATE cloud_posture_targets SET enabled=?, updated_at=? WHERE id=?", (nxt, now(), tid))
    audit(u, f"{p}_posture: target id={tid} enabled={nxt}")
    return _go(p, f"Target '{t['label']}' {'enabled' if nxt else 'disabled'}.")


@router.post("/cloud/{provider}/targets/{tid:int}/scan")
def trigger_scan(provider: str, tid: int, u=Depends(user)):
    p = _check_provider(provider)
    require(u, *ROLES)
    _target_for(u, p, tid, write=True)
    rid = run_scan(tid, triggered_by=u["username"])
    r = (ten.q_raw("SELECT * FROM cloud_posture_runs WHERE id=?", (rid,)) or [None])[0]
    audit(u, f"{p}_posture: scan run={rid} target={tid} status={r['status']} failed={r['failed']}")
    if r["status"] != "ok":
        return _go(p, f"Scan failed: {r['error']}")
    return _go(p, f"Scan complete: {r['passed']} passed, {r['failed']} failed.")


@router.post("/cloud/{provider}/targets/{tid:int}/delete")
def delete_target(provider: str, tid: int, u=Depends(user)):
    p = _check_provider(provider)
    require(u, *ROLES)
    t = _target_for(u, p, tid, write=True)
    ex("DELETE FROM cloud_posture_findings WHERE target_id=?", (tid,))
    ex("DELETE FROM cloud_posture_runs WHERE target_id=?", (tid,))
    ex("DELETE FROM cloud_posture_targets WHERE id=?", (tid,))
    audit(u, f"{p}_posture: target deleted id={tid} label={t['label']}")
    return _go(p, f"Target '{t['label']}' removed.")


# ---------------- Read-only /api/v1 endpoints ----------------
def _api_runs(provider: str, request: Request, tok: dict):
    from . import apiq
    allowed = {int(i) for i in (tok.get("allowed") or [])}
    rows = []
    if allowed:
        fetched = ten.q_raw(
            "SELECT id, target_id, org_id, provider, scope_id, region, status, total_checks, passed, failed, "
            "critical_failed, high_failed, triggered_by, started_at, finished_at "
            "FROM cloud_posture_runs WHERE provider=? AND org_id IS NOT NULL ORDER BY id",
            (provider,),
        )
        rows = [{k: r[k] for k, *_ in COLS_POSTURE_RUNS} for r in fetched if r["org_id"] in allowed]
    return apiq.listing_py(request, tok, f"{provider} posture runs", rows, COLS_POSTURE_RUNS, tuple(c[0] for c in COLS_POSTURE_RUNS))


def _api_findings(provider: str, request: Request, tok: dict):
    from . import apiq
    allowed = {int(i) for i in (tok.get("allowed") or [])}
    rows = []
    if allowed:
        fetched = ten.q_raw(
            "SELECT id, run_id, target_id, org_id, provider, service, check_id, title, resource_id, status, "
            "severity, detail, remediation, nist_controls, cis_controls, checked_at "
            "FROM cloud_posture_findings WHERE provider=? AND org_id IS NOT NULL ORDER BY id",
            (provider,),
        )
        rows = [{k: r[k] for k, *_ in COLS_POSTURE_FINDINGS} for r in fetched if r["org_id"] in allowed]
    return apiq.listing_py(request, tok, f"{provider} posture findings", rows, COLS_POSTURE_FINDINGS, tuple(c[0] for c in COLS_POSTURE_FINDINGS))


@router.get("/api/v1/cloud/azure/posture")
def api_azure_posture_runs(request: Request):
    tok = ten.api_auth(request, "compliance:read")
    return _api_runs("azure", request, tok)


@router.get("/api/v1/cloud/azure/findings")
def api_azure_posture_findings(request: Request):
    tok = ten.api_auth(request, "compliance:read")
    return _api_findings("azure", request, tok)


@router.get("/api/v1/cloud/gcp/posture")
def api_gcp_posture_runs(request: Request):
    tok = ten.api_auth(request, "compliance:read")
    return _api_runs("gcp", request, tok)


@router.get("/api/v1/cloud/gcp/findings")
def api_gcp_posture_findings(request: Request):
    tok = ten.api_auth(request, "compliance:read")
    return _api_findings("gcp", request, tok)


# ── Pillar 97: Multi-Cloud CSPM Posture & Finding Remediation Auditor ─────────

def audit_multicloud_posture_hygiene(*, top_n: int = 25) -> dict:
    """Audit cloud_posture_runs and cloud_posture_findings across AWS/Azure/GCP for failed runs, critical/high findings, and stale >14d scans."""
    from datetime import datetime, timezone, timedelta
    from ..db import q
    now_dt = datetime.now(timezone.utc)
    stale_cut = (now_dt - timedelta(days=14)).isoformat()
    try:
        runs = [dict(r) for r in q("SELECT id, provider, scope_id, status, critical_failed, high_failed, error, finished_at FROM cloud_posture_runs ORDER BY id DESC LIMIT 500")]
    except Exception:
        runs = []
    try:
        findings_rows = [dict(r) for r in q("SELECT id, provider, service, check_id, title, resource_id, status, severity FROM cloud_posture_findings WHERE lower(status)='fail' AND lower(severity) IN ('critical','high') ORDER BY id DESC LIMIT 500")]
    except Exception:
        findings_rows = []
    failed_runs = [r for r in runs if (r.get("status") or "").lower() in ("failed", "error") or bool((r.get("error") or "").strip())]
    latest_ts = (runs[0].get("finished_at") or "") if runs else ""
    stale_scan = bool(runs and latest_ts and latest_ts < stale_cut)
    findings = []
    for f in findings_rows[:top_n]:
        findings.append({
            "severity": (f.get("severity") or "high").lower(),
            "category": "multicloud_posture_high_critical_finding",
            "check_id": f.get("check_id"),
            "detail": f"{(f.get('provider') or 'cloud').upper()} {f.get('service')} check {f.get('check_id')} failed on {f.get('resource_id')}: {f.get('title')}.",
        })
    for r in failed_runs[:top_n]:
        findings.append({
            "severity": "high",
            "category": "multicloud_posture_run_error",
            "run_id": r.get("id"),
            "detail": f"Multi-cloud posture run #{r.get('id')} ({r.get('provider')}) failed: {r.get('error') or r.get('status')}.",
        })
    if stale_scan:
        findings.append({
            "severity": "medium",
            "category": "stale_multicloud_posture_scan",
            "detail": f"Latest multi-cloud CSPM scan ({latest_ts}) is older than 14 days.",
        })
    score = 100
    score -= min(45, len(findings_rows) * 10)
    score -= min(35, len(failed_runs) * 15)
    score -= 20 if stale_scan else 0
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.multicloud_posture_hygiene.v1",
        "generated_at": now_dt.isoformat(),
        "score": score,
        "grade": grade,
        "summary": {
            "total_runs": len(runs),
            "failed_runs": len(failed_runs),
            "open_high_critical_findings": len(findings_rows),
            "stale_scan": stale_scan,
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/multicloud-posture-hygiene-audit")
def api_multicloud_posture_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_multicloud_posture_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Multi-Cloud CSPM Posture & Finding Remediation ({data['grade']} / {data['score']})",
            f"- Runs: {sm['total_runs']} (failed {sm['failed_runs']}) | Open High/Crit Findings: {sm['open_high_critical_findings']} | Stale (>14d): {sm['stale_scan']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
