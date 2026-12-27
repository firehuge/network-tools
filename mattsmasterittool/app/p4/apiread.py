"""Read API scopes for auditors' tools: changes, tickets, finance, software, audit, vulnerability due dates, EOS edge devices.
Same OAuth2 client-credentials tokens as /api/v1/assets; every query is limited to the client's customer subtree.
Paging, filters and the list envelope are shared with the other lists (apiq.listing). Each call is written to the audit log as the API client."""
from __future__ import annotations
import json
from fastapi import APIRouter, Request, HTTPException
from fastapi.responses import JSONResponse
from ..db import q, now
from . import tenancy as ten
from . import apiq
from .apiq import ApiError

router = APIRouter()
NEW = {"changes:read": "Change records and approvals", "tickets:read": "Tickets (no notes or attachments)",
       "finance:read": "Contracts and budgets", "software:read": "Software inventory per device", "licenses:read": "License use per product for this customer",
       "audit:read": "Audit log entries by this customer's people (with hash chain fields)",
       "vulns:read": "Open CVEs with BOD 26-04 due dates", "edge:read": "BOD 26-02 end-of-support edge devices"}
NEW.update({
    "alerts:read": "Alerts (monitoring and security) with state and timing",
    "certs:read": "Certificates: subject, issuer, dates, key type and size (never keys or PEM)",
    "compliance:read": "Control status per device (framework and control IDs, no licensed text)",
    "configs:read": "Configuration backup history; the text itself also needs config_text:read",
    "inventory:read": "Hardware inventory: asset tag, serial, lifecycle, warranty and end-of-life dates",
    "ipam:read": "Subnets, VLANs and VRFs",
    "kb:read": "Published self-service knowledge base articles",
    "problems:read": "Problem records (ITIL problem management)",
    "reports:read": "Customer report snapshots",
    "vpn:read": "IPsec VPN tunnels: peers, crypto settings and status (never pre-shared keys)"})
ten.SCOPES.update(NEW)

def migrate(): pass
def tick(): pass

def _page(limit, after_id):
    try: lim = max(1, min(int(limit or apiq.DEFAULT_PAGE), apiq.MAX_PAGE))
    except ValueError: raise HTTPException(400, "limit must be a number")
    try: aid = int(after_id or 0)
    except ValueError: raise HTTPException(400, "after_id must be a number")
    return lim, aid

def _log(tok, what, n): apiq.log_read(tok, what, n)

def _out(tok, what, rows, lim):
    _log(tok, what, len(rows))
    return JSONResponse({"items": rows, "count": len(rows), "next_after_id": rows[-1]["id"] if len(rows) == lim else None}, headers={"X-Page-Limit": str(lim)})

@router.get("/api/v1/changes")
def changes(request: Request, since: str = ""):
    tok = ten.api_auth(request, "changes:read")
    base = ("SELECT id, title, change_type, risk, requester, start, end, status, ticket_id, org_id FROM changes WHERE COALESCE(demo,0)=0 AND start>=?"
            if since else "SELECT id, title, change_type, risk, requester, start, end, status, ticket_id, org_id FROM changes WHERE COALESCE(demo,0)=0")
    resp = apiq.listing(request, tok, "changes", base, [since] if since else [], apiq.COLS_CHANGES)
    d = json.loads(resp.body); ids = [r["id"] for r in d["items"]]
    if ids:
        ap = q("SELECT change_id, step, group_name, decision, approver, ts FROM change_approvals WHERE change_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) ORDER BY change_id, step", (json.dumps(list(ids)),))
        by = {}
        for a in ap: by.setdefault(a["change_id"], []).append({k: a[k] for k in ("step", "group_name", "decision", "approver", "ts")})
        for r in d["items"]: r["approvals"] = by.get(r["id"], [])
    return JSONResponse(d, headers={k: v for k, v in resp.headers.items() if k.lower() in ("x-total-count", "link", "x-page-limit")})

@router.get("/api/v1/tickets")
def tickets(request: Request, status: str = ""):
    tok = ten.api_auth(request, "tickets:read")
    base = ("SELECT id, title, requester, group_name, assignee, priority, status, created, due, closed, change_id, asset_id, org_id FROM tickets WHERE COALESCE(demo,0)=0 AND status=?"
            if status else "SELECT id, title, requester, group_name, assignee, priority, status, created, due, closed, change_id, asset_id, org_id FROM tickets WHERE COALESCE(demo,0)=0")
    return apiq.listing(request, tok, "tickets", base, [status] if status else [], apiq.COLS_TICKETS)

@router.get("/api/v1/finance")
def finance(request: Request):
    """Contracts and budgets, paged together: the same limit (100 by default, 1000 at most) and page apply to each list."""
    tok = ten.api_auth(request, "finance:read"); p = request.query_params
    lim = apiq.page_limit(p); page = apiq._int(p, "page", 1, 1, 10 ** 6, clamp=False); off = (page - 1) * lim
    con = q("SELECT id, name, vendor, kind, category, cost, start, renewal_date, owner, asset_id, org_id, tbm_pool, tbm_tower, tbm_solution FROM contracts WHERE COALESCE(demo,0)=0 ORDER BY id LIMIT ? OFFSET ?", (lim, off))
    bud = q("SELECT fy, category, amount, org_id FROM budgets ORDER BY fy, category LIMIT ? OFFSET ?", (lim, off))
    nc = q("SELECT COUNT(*) n FROM contracts WHERE COALESCE(demo,0)=0", one=True)["n"]; nb = q("SELECT COUNT(*) n FROM budgets", one=True)["n"]
    more = nc > page * lim or nb > page * lim
    _log(tok, "finance", len(con) + len(bud))
    return JSONResponse({"contracts": con, "budgets": bud, "total_contracts": nc, "total_budgets": nb, "page": page, "limit": lim, "next_page": page + 1 if more else None},
                        headers={"X-Page-Limit": str(lim), "X-Total-Count": str(max(nc, nb))})

@router.get("/api/v1/software")
def software(request: Request):
    tok = ten.api_auth(request, "software:read")
    base = "SELECT s.id, s.asset_id, a.name asset, s.software, s.version, s.source, s.seen FROM sam_inventory s JOIN assets a ON a.id=s.asset_id WHERE s.asset_id IS NOT NULL"
    return apiq.listing(request, tok, "software", base, [], apiq.COLS_SOFTWARE)

@router.get("/api/v1/licenses")
def licenses(request: Request):
    """Per product: installs and named users in this customer. Shared entitlement pools are not shown (they span customers)."""
    import re as _re
    tok = ten.api_auth(request, "licenses:read")
    inv = q("SELECT s.asset_id, s.software, s.version FROM sam_inventory s JOIN assets a ON a.id=s.asset_id WHERE s.asset_id IS NOT NULL")
    out = []
    for p in ten.q_raw("SELECT id, name, publisher, metric, match_re, version_re, prohibited FROM sam_products ORDER BY name"):
        try: rx = _re.compile(p["match_re"] or _re.escape(p["name"]), _re.I); vx = _re.compile(p["version_re"]) if p["version_re"] else None
        except _re.error: continue
        hit = [i for i in inv if rx.search(i["software"] or "") and (not vx or vx.search(i["version"] or ""))]
        users = q("SELECT COUNT(*) n FROM sam_assign WHERE product_id=?", (p["id"],), one=True)["n"]
        if hit or users:
            out.append({"product": p["name"], "publisher": p["publisher"], "metric": p["metric"], "prohibited": bool(p["prohibited"]),
                        "installs": len(hit), "devices": len({i["asset_id"] for i in hit}), "named_users": users})
    return apiq.listing_py(request, tok, "licenses", out, COLS_LICENSES, tuple(c[0] for c in COLS_LICENSES))

@router.get("/api/v1/audit")
def audit_api(request: Request, limit: str = "100", after_id: str = "0", since: str = "", until: str = ""):
    """A key narrowed to some customers reads only entries recorded for those customers (org_id); entries with no customer stay hidden from it.
    A whole-client key also reads its customers' people's entries (as before) and every API entry recorded for its customers."""
    tok = ten.api_auth(request, "audit:read"); lim, aid = _page(limit, after_id)
    allowed = sorted(int(o) for o in tok["allowed"]); allowed_j = json.dumps(allowed)
    u_bound = (until + " 23:59:59") if until else ""
    if apiq.narrowed(tok):
        rows = ten.q_raw(
            "SELECT id, ts, who, action, org_id, token_id, prev_hash, hash FROM audit "
            "WHERE id>? AND org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) "
            "AND (?='' OR ts>=?) AND (?='' OR ts<=?) ORDER BY id LIMIT ?",
            (aid, allowed_j, since, since, u_bound, u_bound, lim),
        )
    else:
        names = sorted({r["username"] for r in ten.q_raw("SELECT DISTINCT username FROM org_members WHERE org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))", (allowed_j,))})
        names.append(f"api:{tok['client_id']}")
        rows = ten.q_raw(
            "SELECT id, ts, who, action, org_id, token_id, prev_hash, hash FROM audit "
            "WHERE id>? AND ((who IN (SELECT value FROM json_each(?)) AND (org_id IS NULL OR org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)))) "
            "OR org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))) "
            "AND (?='' OR ts>=?) AND (?='' OR ts<=?) ORDER BY id LIMIT ?",
            (aid, json.dumps(names), allowed_j, allowed_j, since, since, u_bound, u_bound, lim),
        )
    return _out(tok, "audit", [dict(r) for r in rows], lim)

@router.get("/api/v1/vulns")
def vulns(request: Request):
    tok = ten.api_auth(request, "vulns:read")
    from . import bod2604
    rows = bod2604.rows_for({"username": f"api:{tok['client_id']}", "group_list": []})
    keep = ("asset_id", "aname", "org_id", "cve_id", "status", "public_exposed", "kev", "kev_added", "automatable", "tech_impact", "first_seen", "bod_due", "bod_rule", "overdue")
    return apiq.listing_py(request, tok, "vulns", rows, apiq.COLS_VULNS, keep)

@router.get("/api/v1/edge-eos")
def edge(request: Request):
    tok = ten.api_auth(request, "edge:read")
    from . import bod2602
    keep = ("id", "name", "type", "vendor", "model", "os_version", "org_id", "edge_why", "on_list", "eos", "state", "deadline", "rule", "done")
    return apiq.listing_py(request, tok, "edge-eos", bod2602.rows(), apiq.COLS_EDGE, keep)


# ---------------------------------------------------------------- 0.42 read scopes per data area (each list shares the apiq envelope and grammar;
# tenancy comes from the token's customer scope in db.q, and the middleware leaves out secrets, personal details and config text by scope)
COLS_ALERTS = [("id", "ID", "int"), ("ts", "Raised", "datetime"), ("kind", "Kind"), ("severity", "Severity"), ("message", "Message"), ("asset_id", "Asset", "int"),
               ("ticket_id", "Ticket", "int"), ("resolved_ts", "Resolved", "datetime"), ("acked_by", "Acknowledged by"), ("acked_ts", "Acknowledged", "datetime"),
               ("assigned_to", "Assigned to"), ("snooze_until", "Snoozed until", "datetime"), ("repeat_count", "Repeats", "int"), ("org_id", "Customer", "int")]
COLS_CERTS = [("id", "ID", "int"), ("name", "Name"), ("host", "Host"), ("port", "Port", "int"), ("subject", "Subject"), ("sans", "SANs"), ("issuer", "Issuer"), ("serial", "Serial"),
              ("key_type", "Key type"), ("key_size", "Key size", "int"), ("sig_alg", "Signature algorithm"), ("not_before", "Valid from", "datetime"), ("not_after", "Expires", "datetime"),
              ("fingerprint", "Fingerprint"), ("status", "Status"), ("cert_role", "Role"), ("asset_id", "Asset", "int"), ("last_seen", "Last seen", "datetime"), ("org_id", "Customer", "int")]
COLS_COMPLIANCE = [("asset_id", "Asset", "int"), ("asset", "Asset name"), ("org_id", "Customer", "int"), ("framework", "Framework"), ("control_id", "Control"),
                   ("severity", "Severity"), ("status", "Status"), ("ts", "Checked", "datetime"), ("who", "Set by")]
COLS_CONFIGS = [("id", "ID", "int"), ("asset_id", "Asset", "int"), ("asset", "Asset name"), ("ts", "Taken", "datetime"), ("sha", "SHA-256"), ("size", "Bytes", "int"),
                ("source", "Source"), ("baseline", "Baseline", "bool"), ("change_id", "Change", "int"), ("who", "Taken by"), ("org_id", "Customer", "int")]
COLS_INVENTORY = [("id", "ID", "int"), ("name", "Name"), ("asset_tag", "Asset tag"), ("serial", "Serial"), ("type", "Type"), ("vendor", "Vendor"), ("model", "Model"),
                  ("lifecycle_state", "Lifecycle"), ("stock_location", "Stock location"), ("assigned_to", "Assigned to"), ("po_ref", "PO"), ("warranty_end", "Warranty ends", "date"),
                  ("support_end", "Support ends", "date"), ("hw_eol_date", "Hardware end of life", "date"), ("os_eol_date", "OS end of life", "date"), ("criticality", "Criticality"),
                  ("is_virtual", "Virtual", "bool"), ("site", "Site"), ("org_id", "Customer", "int")]
COLS_SUBNETS = [("id", "ID", "int"), ("site", "Site"), ("vlan_id", "VLAN", "int"), ("vlan_name", "VLAN name"), ("cidr", "CIDR"), ("gateway", "Gateway"), ("vrf", "VRF"),
                ("description", "Description"), ("org_id", "Customer", "int")]
COLS_KB = [("id", "ID", "int"), ("title", "Title"), ("kind", "Kind"), ("tags", "Tags"), ("owner_group", "Owner group"), ("created", "Created", "datetime"),
           ("updated", "Updated", "datetime"), ("next_review", "Next review", "date"), ("org_id", "Customer", "int")]
COLS_PROBLEMS = [("id", "ID", "int"), ("problem_key", "Key"), ("title", "Title"), ("status", "Status"), ("priority", "Priority"), ("owner", "Owner"), ("service_id", "Service", "int"),
                 ("fix_change_id", "Fix change", "int"), ("kb_article_id", "Known error article", "int"), ("created", "Created", "datetime"), ("updated", "Updated", "datetime"),
                 ("resolved_ts", "Resolved", "datetime"), ("org_id", "Customer", "int")]
COLS_LICENSES = [("devices", "Devices", "int"), ("installs", "Installs", "int"), ("metric", "Metric"), ("named_users", "Named users", "int"),
                 ("product", "Product"), ("prohibited", "Prohibited", "bool"), ("publisher", "Publisher")]
COLS_REPORTS = [("id", "ID", "int"), ("title", "Title"), ("period_from", "From", "date"), ("period_to", "To", "date"), ("sha256", "SHA-256"), ("cdrl_id", "Deliverable", "int"),
                ("created", "Created", "datetime"), ("who", "Created by"), ("org_id", "Customer", "int")]
COLS_VPN = [("id", "ID", "int"), ("name", "Name"), ("customer_name", "Partner"), ("status", "Status"), ("mode", "Mode"), ("vendor", "Vendor"), ("b_vendor", "Peer vendor"),
            ("asset_id", "Device", "int"), ("b_asset_id", "Peer device", "int"), ("ike_version", "IKE version"), ("local_ip", "Local address"), ("peer_ip", "Peer address"),
            ("local_id", "Local ID"), ("peer_id", "Peer ID"), ("phase1_enc", "Phase 1 encryption"), ("phase1_auth", "Phase 1 integrity"), ("phase1_dh", "Phase 1 DH group"),
            ("phase1_lifetime", "Phase 1 lifetime"), ("phase2_enc", "Phase 2 encryption"), ("phase2_auth", "Phase 2 integrity"), ("phase2_pfs", "Phase 2 PFS"),
            ("phase2_lifetime", "Phase 2 lifetime"), ("local_ts", "Local networks"), ("remote_ts", "Remote networks"), ("routing", "Routing"), ("last_status", "Last status"),
            ("last_checked", "Last checked", "datetime"), ("monitor_status", "Monitor status"), ("partner_contact_name", "Partner contact"),
            ("partner_contact_email", "Partner email"), ("partner_contact_phone", "Partner phone"), ("change_id", "Change", "int"), ("updated", "Updated", "datetime"), ("org_id", "Customer", "int")]

def _sel(cols, table, alias=""):
    return ", ".join((alias + "." if alias else "") + c[0] for c in cols) + f" FROM {table}" + (f" {alias}" if alias else "")

@router.get("/api/v1/alerts")
def alerts_api(request: Request, status: str = ""):
    tok = ten.api_auth(request, "alerts:read")
    w = {"open": " WHERE resolved_ts IS NULL", "resolved": " WHERE resolved_ts IS NOT NULL"}.get(status, "")
    if status and not w: raise ApiError(400, "invalid_parameter", "status is open or resolved")
    return apiq.listing(request, tok, "alerts", "SELECT " + _sel(COLS_ALERTS, "alerts") + w, [], COLS_ALERTS)

@router.get("/api/v1/certs")
def certs_api(request: Request):
    tok = ten.api_auth(request, "certs:read")
    return apiq.listing(request, tok, "certs", "SELECT " + _sel(COLS_CERTS, "certs") + " WHERE COALESCE(demo,0)=0", [], COLS_CERTS)

COLS_EXPIRING = [("id", "Certificate", "int"), ("kind", "Kind"), ("name", "Name"), ("use", "Use"), ("asset_id", "Asset", "int"), ("aname", "Asset name"),
                 ("expires", "Expires", "date"), ("days", "Days left", "int"), ("status", "Status"), ("where", "Where"), ("alerting", "Alerting", "bool"), ("org_id", "Customer", "int")]

@router.get("/api/v1/certs/expiring")
def certs_expiring_api(request: Request):
    """The Expiring soon list: certificates (and any other expiry items a module registers) with days left and
    expired / critical / warning / healthy status. Metadata only; keys and PEM are never included."""
    tok = ten.api_auth(request, "certs:read")
    from . import certmon
    ids = {}
    for r in q("SELECT id, asset_id, name, subject, not_after FROM certs WHERE not_after IS NOT NULL AND COALESCE(status,'') NOT LIKE '%staged%'"):
        ids.setdefault((r["asset_id"], r["name"] or r["subject"] or "certificate", str(r["not_after"] or "")[:10]), r["id"])
    allowed = set(tok["allowed"]); rows = []
    for i in certmon.expiring_items():
        if i.get("org_id") is None or i["org_id"] not in allowed: continue
        d = {k: i.get(k) for k in (c[0] for c in COLS_EXPIRING)}
        if i.get("kind") == "certificate": d["id"] = ids.get((i.get("asset_id"), i.get("name"), i.get("expires")))
        rows.append(d)
    return apiq.listing_py(request, tok, "certs-expiring", rows, COLS_EXPIRING, tuple(c[0] for c in COLS_EXPIRING))

COLS_FCTRL = [("id", "ID", "int"), ("finding_id", "Finding", "int"), ("asset_id", "Asset", "int"), ("asset", "Asset name"), ("standard", "Standard"),
              ("control_id", "Control"), ("source", "Mapped by"), ("finding_status", "Finding status"), ("severity", "Severity"), ("owner", "Owner"),
              ("org_id", "Customer", "int")]

@router.get("/api/v1/compliance/finding-controls")
def finding_controls_api(request: Request):
    """B-74 finding-to-control map with the finding's owner (the finding's own owner, else the device's owner team)."""
    tok = ten.api_auth(request, "compliance:read")
    rows = q("SELECT fc.finding_id, fc.standard, fc.control_id, fc.source, f.asset_id, a.name asset, f.status finding_status, f.severity, f.owner, a.owner_group, a.org_id "
             "FROM finding_controls fc JOIN findings f ON f.id=fc.finding_id JOIN assets a ON a.id=f.asset_id ORDER BY fc.finding_id, fc.standard, fc.control_id")
    from ..compliance import cstatus
    out = []
    for n, r in enumerate(rows, 1):
        d = dict(r); d["id"] = n; d["owner"] = cstatus.owner_of(d) or None; out.append(d)
    return apiq.listing_py(request, tok, "finding-controls", out, COLS_FCTRL, tuple(c[0] for c in COLS_FCTRL))

@router.get("/api/v1/compliance/export/zip")
def compliance_export_zip_api(request: Request, org_id: str = "", asset_id: str = ""):
    """Deterministic compliance auditor ZIP (executive summary PDF, CSV/JSON tables, redacted proofs, SHA-256 manifest and signature).
    Requires compliance:read; personal details (prepared_by, exception/action-item owners) are included only with pii:read."""
    import hashlib
    from fastapi.responses import Response
    from ..compliance import auditor_export as AE
    tok = ten.api_auth(request, "compliance:read")
    oid = int(org_id) if str(org_id or "").strip().isdigit() else None
    aid = int(asset_id) if str(asset_id or "").strip().isdigit() else None
    if org_id and oid is None: raise ApiError(400, "invalid_parameter", "org_id must be an integer")
    if asset_id and aid is None: raise ApiError(400, "invalid_parameter", "asset_id must be an integer")
    pii = "pii:read" in (tok.get("scopes") or "").split()
    bundle = AE.collect(org_id=oid, asset_id=aid, allowed_orgs=tok["allowed"], include_pii=pii, requester=tok.get("name") or tok.get("client_id") or "")
    data, man = AE.build_zip(bundle)
    sha = hashlib.sha256(data).hexdigest()
    fname = AE.filename("zip", bundle)
    apiq.log_read(tok, f"compliance-export-zip org={oid or 'all'} device={aid or 'all'}", len(man["files"]))
    return Response(data, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"', "X-Export-SHA256": sha})

@router.get("/api/v1/compliance/export/pdf")
def compliance_export_pdf_api(request: Request, org_id: str = "", asset_id: str = ""):
    """Offline compliance auditor Executive Summary PDF (counts from the single status rule).
    Requires compliance:read; personal details are included only with pii:read."""
    import hashlib
    from fastapi.responses import Response
    from ..compliance import auditor_export as AE
    tok = ten.api_auth(request, "compliance:read")
    oid = int(org_id) if str(org_id or "").strip().isdigit() else None
    aid = int(asset_id) if str(asset_id or "").strip().isdigit() else None
    if org_id and oid is None: raise ApiError(400, "invalid_parameter", "org_id must be an integer")
    if asset_id and aid is None: raise ApiError(400, "invalid_parameter", "asset_id must be an integer")
    pii = "pii:read" in (tok.get("scopes") or "").split()
    bundle = AE.collect(org_id=oid, asset_id=aid, allowed_orgs=tok["allowed"], include_pii=pii, requester=tok.get("name") or tok.get("client_id") or "")
    data = AE.build_pdf(bundle)
    sha = hashlib.sha256(data).hexdigest()
    fname = AE.filename("pdf", bundle)
    apiq.log_read(tok, f"compliance-export-pdf org={oid or 'all'} device={aid or 'all'}", 1)
    return Response(data, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"', "X-Export-SHA256": sha})

@router.get("/api/v1/compliance")
def compliance_api(request: Request):
    tok = ten.api_auth(request, "compliance:read")
    rows = q("SELECT c.asset_id, a.name asset, a.org_id, k.framework, k.control_id, k.severity, c.status, c.ts, c.who FROM compliance c JOIN assets a ON a.id=c.asset_id "
             "JOIN controls k ON k.id=c.control_pk ORDER BY c.asset_id, k.framework, k.control_id")
    return apiq.listing_py(request, tok, "compliance", rows, COLS_COMPLIANCE, tuple(c[0] for c in COLS_COMPLIANCE))

_CFG_SQL = "SELECT v.id, v.asset_id, a.name asset, v.ts, v.sha, v.size, v.source, v.baseline, v.change_id, v.who, a.org_id FROM cfg_versions v JOIN assets a ON a.id=v.asset_id"

@router.get("/api/v1/configs")
def configs_api(request: Request):
    tok = ten.api_auth(request, "configs:read")
    return apiq.listing(request, tok, "configs", "SELECT * FROM (SELECT v.id, v.asset_id, a.name asset, v.ts, v.sha, v.size, v.source, v.baseline, v.change_id, v.who, a.org_id FROM cfg_versions v JOIN assets a ON a.id=v.asset_id)", [], COLS_CONFIGS)

COLS_CFGCHANGES = [("id", "ID", "int"), ("asset_id", "Asset", "int"), ("asset", "Asset name"), ("version_id", "New backup", "int"), ("prev_id", "Previous backup", "int"),
                   ("ts", "Checked", "datetime"), ("window_from", "Previous backup taken", "datetime"), ("window_to", "New backup taken", "datetime"),
                   ("added", "Lines added", "int"), ("removed", "Lines removed", "int"), ("status", "Status"), ("change_id", "Approved change", "int"),
                   ("change_key", "Approved change key"), ("alert_id", "Alert", "int"), ("decided_by", "Decided by"), ("decided_ts", "Decided", "datetime"),
                   ("note", "Note"), ("org_id", "Customer", "int")]

@router.get("/api/v1/configs/changes")
def config_changes_api(request: Request, status: str = ""):
    """Scheduled config change checks: one row per changed backup, Authorized (covered by an approved change), Unapproved or Acknowledged."""
    tok = ten.api_auth(request, "configs:read")
    if status and status not in ("Authorized", "Unapproved", "Acknowledged"): raise ApiError(400, "invalid_parameter", "status is Authorized, Unapproved or Acknowledged")
    base = (
        "SELECT k.id, k.asset_id, a.name asset, k.version_id, k.prev_id, k.ts, k.window_from, k.window_to, k.added, k.removed, k.status, k.change_id, c.change_key, "
        "k.alert_id, k.decided_by, k.decided_ts, k.note, COALESCE(k.org_id, a.org_id) org_id FROM cfg_change_checks k JOIN assets a ON a.id=k.asset_id "
        "LEFT JOIN changes c ON c.id=k.change_id WHERE k.status=?"
        if status else
        "SELECT k.id, k.asset_id, a.name asset, k.version_id, k.prev_id, k.ts, k.window_from, k.window_to, k.added, k.removed, k.status, k.change_id, c.change_key, "
        "k.alert_id, k.decided_by, k.decided_ts, k.note, COALESCE(k.org_id, a.org_id) org_id FROM cfg_change_checks k JOIN assets a ON a.id=k.asset_id "
        "LEFT JOIN changes c ON c.id=k.change_id"
    )
    return apiq.listing(request, tok, "config-changes", base, [status] if status else [], COLS_CFGCHANGES)

@router.get("/api/v1/configs/{vid}")
def config_get(vid: int, request: Request):
    """One backup. config_text is returned only with config_text:read, and is always run through the secret redactor first."""
    tok = ten.api_auth(request, "configs:read")
    r = q(_CFG_SQL + " WHERE v.id=?", (vid,), one=True)
    if not r: raise ApiError(404, "not_found", "No such configuration backup")
    out = dict(r)
    if "config_text:read" in (tok["scopes"] or "").split():
        from . import cfgredact
        b = q("SELECT v.body, a.vendor FROM cfg_versions v JOIN assets a ON a.id=v.asset_id WHERE v.id=?", (vid,), one=True)
        out["config_text"] = cfgredact.redact(b["body"] or "", b["vendor"])
    apiq.log_read(tok, f"config {vid}", 1); return out

@router.get("/api/v1/inventory")
def inventory_api(request: Request):
    tok = ten.api_auth(request, "inventory:read")
    return apiq.listing(request, tok, "inventory", "SELECT " + _sel(COLS_INVENTORY, "assets") + " WHERE COALESCE(demo,0)=0", [], COLS_INVENTORY)

@router.get("/api/v1/ipam/subnets")
def subnets_api(request: Request):
    tok = ten.api_auth(request, "ipam:read")
    return apiq.listing(request, tok, "subnets", "SELECT " + _sel(COLS_SUBNETS, "subnets") + " WHERE COALESCE(demo,0)=0", [], COLS_SUBNETS)

@router.get("/api/v1/kb")
def kb_api(request: Request):
    tok = ten.api_auth(request, "kb:read")   # customer view only: Published + Self-Service (Internal runbooks are staff-only)
    return apiq.listing(request, tok, "kb", "SELECT " + _sel(COLS_KB, "kb_articles") + " WHERE status='Published' AND audience='Self-Service'", [], COLS_KB)

@router.get("/api/v1/problems")
def problems_api(request: Request):
    tok = ten.api_auth(request, "problems:read")
    return apiq.listing(request, tok, "problems", "SELECT " + _sel(COLS_PROBLEMS, "problems"), [], COLS_PROBLEMS)

@router.get("/api/v1/reports")
def reports_api(request: Request):
    tok = ten.api_auth(request, "reports:read")
    return apiq.listing(request, tok, "reports", "SELECT " + _sel(COLS_REPORTS, "cmp_qbr_snapshots"), [], COLS_REPORTS)

@router.get("/api/v1/reports/{rid}")
def report_get(rid: int, request: Request):
    tok = ten.api_auth(request, "reports:read")
    """reports:read plus access to the report's customer. Secrets are masked exactly like the screen (cmppack.snapshot_html); sections marked as
    personal details (prepared by, data-pii) are included only with pii:read."""
    r = q("SELECT id, title, period_from, period_to, sha256, cdrl_id, created, who, org_id, html FROM cmp_qbr_snapshots WHERE id=?", (rid,), one=True)
    if not r or r["org_id"] is None or r["org_id"] not in tok["allowed"]: raise ApiError(404, "not_found", "No such report")
    from . import cmppack
    r = dict(r); r["html"] = cmppack.snapshot_html(r, pii="pii:read" in (tok.get("scopes") or "").split())
    apiq.log_read(tok, f"report {rid}", 1); return r

@router.get("/api/v1/vpn-tunnels")
def vpn_api(request: Request):
    tok = ten.api_auth(request, "vpn:read")
    return apiq.listing(request, tok, "vpn-tunnels", "SELECT " + _sel(COLS_VPN, "ipsec_tunnels"), [], COLS_VPN)
