"""Approval-Gated Service Restarter: strict per-host service allowlist, default critical-service denylist,
two-person approval workflow (distinct requester and approver), HMAC-SHA256 signed job dispatch, and
pre/post service state audit trail."""
from __future__ import annotations

import hashlib
import hmac
import os
import re
from typing import Any

from fastapi import APIRouter, Depends, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from .. import agents, security
from ..db import ex, now, q
from ..main import audit, render, user
from ..main_p2 import go
from . import tenancy as ten

router = APIRouter()

VIEW_ROLES = ("Server", "Network", "ISSO", "Admin", "Auditor")
REQUEST_ROLES = ("Server", "Network", "ISSO", "Admin")
APPROVER_ROLES = ("Admin", "ISSO", "Server")

SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._-]{0,127}$")

DEFAULT_DENYLIST = frozenset({
    "sshd",
    "ssh",
    "sshd.service",
    "ssh.service",
    "systemd-journald",
    "systemd-journald.service",
    "systemd-udevd",
    "systemd-udevd.service",
    "systemd-logind",
    "systemd-logind.service",
    "systemd-networkd",
    "systemd-networkd.service",
    "dbus",
    "dbus.service",
    "init",
    "systemd",
    "mmit-agent",
    "mmit-agent.service",
    "windefend",
    "eventlog",
    "rpcss",
    "lsm",
    "dcomlaunch",
    "netlogon",
    "mpssvc",
})

SCHEMA = """
CREATE TABLE IF NOT EXISTS service_restart_allowlist(
  id INTEGER PRIMARY KEY,
  org_id INTEGER,
  asset_id INTEGER NOT NULL,
  service_name TEXT NOT NULL,
  platform TEXT NOT NULL DEFAULT 'linux',
  allow_critical INTEGER NOT NULL DEFAULT 0,
  notes TEXT DEFAULT '',
  added_by TEXT DEFAULT '',
  added_ts TEXT NOT NULL,
  UNIQUE(org_id, asset_id, service_name)
);
CREATE INDEX IF NOT EXISTS ix_sr_allow_asset ON service_restart_allowlist(asset_id);
CREATE INDEX IF NOT EXISTS ix_sr_allow_org ON service_restart_allowlist(org_id);

CREATE TABLE IF NOT EXISTS service_restart_jobs(
  id INTEGER PRIMARY KEY,
  org_id INTEGER,
  asset_id INTEGER NOT NULL,
  service_name TEXT NOT NULL,
  platform TEXT NOT NULL DEFAULT 'linux',
  reason TEXT NOT NULL,
  ticket_ref TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  requested_by TEXT NOT NULL,
  requested_ts TEXT NOT NULL,
  approved_by TEXT DEFAULT '',
  approved_ts TEXT DEFAULT '',
  rejected_by TEXT DEFAULT '',
  rejected_ts TEXT DEFAULT '',
  decision_note TEXT DEFAULT '',
  dispatched_ts TEXT DEFAULT '',
  completed_ts TEXT DEFAULT '',
  pre_state TEXT DEFAULT '',
  post_state TEXT DEFAULT '',
  exit_code INTEGER,
  output TEXT DEFAULT '',
  signature TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_sr_jobs_asset_status ON service_restart_jobs(asset_id, status);
CREATE INDEX IF NOT EXISTS ix_sr_jobs_org ON service_restart_jobs(org_id);
"""


def validate_service_name(name: str) -> str:
    s = (name or "").strip()
    if not s or ".." in s or "/" in s or "\\" in s or not SERVICE_NAME_RE.match(s):
        raise ValueError("invalid service name: only alphanumeric, @, ., _, and - are permitted")
    return s


def is_denylisted(name: str) -> bool:
    return (name or "").strip().lower() in DEFAULT_DENYLIST


def _signing_key() -> bytes:
    secret = getattr(security, "SECRET", None) or os.environ.get("ITOPS_SECRET") or "mmit-service-restarter-key"
    if isinstance(secret, bytes):
        return secret
    return str(secret).encode("utf-8")


def sign_job(job_id: int, asset_id: int, service_name: str, approved_by: str, approved_ts: str) -> str:
    msg = f"{int(job_id)}|{int(asset_id)}|{service_name}|{approved_by}|{approved_ts}".encode("utf-8")
    return hmac.new(_signing_key(), msg, hashlib.sha256).hexdigest()


def verify_job_signature(job: dict[str, Any]) -> bool:
    expected = sign_job(
        int(job["id"]),
        int(job["asset_id"]),
        str(job["service_name"]),
        str(job.get("approved_by") or ""),
        str(job.get("approved_ts") or ""),
    )
    return hmac.compare_digest(expected, str(job.get("signature") or ""))


def _allowed_orgs(u):
    if not u:
        return set()
    if u.get("platform_admin") or u.get("is_platform_admin"):
        return None
    try:
        sc = ten.scope_for_user(u["username"])
        if sc is None:
            return None
        if isinstance(sc, dict):
            return {int(x) for x in (sc.get("allowed") or ())}
        return {int(x) for x in sc} if sc else set()
    except Exception:
        return set()


def _groups(u) -> set[str]:
    return {g.strip() for g in (u.get("groups") or "").split(",") if g.strip()}


def _is_readonly_member(u) -> bool:
    if u.get("platform_admin") or u.get("is_platform_admin"):
        return False
    role = (u.get("role") or "").strip().lower()
    if role in ("customer", "readonly", "viewer") or "Customer" in _groups(u):
        return True
    try:
        mems = q("SELECT role FROM org_members WHERE username=?", (u["username"],))
        if mems and all((m.get("role") or "").lower() in ("readonly", "viewer") for m in mems):
            return True
    except Exception:
        pass
    return False


def _can_view(u) -> bool:
    if not u:
        return False
    if u.get("platform_admin") or u.get("is_platform_admin"):
        return True
    if (u.get("role") or "").strip().lower() == "customer" or "Customer" in _groups(u):
        return False
    return bool(_groups(u) & set(VIEW_ROLES)) or (u.get("role") or "").lower() == "admin"


def _can_request(u) -> bool:
    if not u or _is_readonly_member(u):
        return False
    if u.get("platform_admin") or u.get("is_platform_admin"):
        return True
    return bool(_groups(u) & set(REQUEST_ROLES)) or (u.get("role") or "").lower() == "admin"


def _can_approve(u) -> bool:
    if not u or _is_readonly_member(u):
        return False
    if u.get("platform_admin") or u.get("is_platform_admin"):
        return True
    if (u.get("role") or "").lower() == "admin":
        return True
    return bool(_groups(u) & set(APPROVER_ROLES))


def _is_admin(u) -> bool:
    if not u or _is_readonly_member(u):
        return False
    if u.get("platform_admin") or u.get("is_platform_admin"):
        return True
    return "Admin" in _groups(u) or (u.get("role") or "").lower() == "admin"


def _get_scoped_asset(asset_id: int, allowed_orgs) -> dict[str, Any] | None:
    a = q("SELECT id, name, site, org_id FROM assets WHERE id=? AND COALESCE(demo,0)=0", (int(asset_id),), one=True)
    if not a:
        return None
    if allowed_orgs is not None and (a.get("org_id") is None or int(a["org_id"]) not in allowed_orgs):
        return None
    return dict(a)


def _scoped_assets(allowed_orgs) -> list[dict[str, Any]]:
    rows = q("SELECT id, name, site, org_id FROM assets WHERE COALESCE(demo,0)=0 ORDER BY name")
    if allowed_orgs is None:
        return list(rows)
    return [r for r in rows if r.get("org_id") is not None and int(r["org_id"]) in allowed_orgs]


def add_allowlist_entry(u, asset_id: int, service_name: str, platform: str = "linux", allow_critical: bool = False, notes: str = "") -> int:
    if not _can_approve(u):
        raise HTTPException(403, "insufficient permissions to manage service allowlist")
    svc = validate_service_name(service_name)
    plat = (platform or "linux").strip().lower()
    if plat not in ("linux", "windows"):
        raise HTTPException(400, "platform must be linux or windows")
    if is_denylisted(svc) and not (allow_critical and _is_admin(u)):
        raise HTTPException(400, f"service '{svc}' is protected by the default critical-service denylist")
    asset = _get_scoped_asset(asset_id, _allowed_orgs(u))
    if not asset:
        raise HTTPException(404, "asset not found")
    existing = q(
        "SELECT id FROM service_restart_allowlist WHERE asset_id=? AND service_name=?",
        (int(asset_id), svc),
        one=True,
    )
    if existing:
        raise HTTPException(409, f"service '{svc}' is already allowlisted on {asset['name']}")
    entry_id = ex(
        "INSERT INTO service_restart_allowlist(org_id,asset_id,service_name,platform,allow_critical,notes,added_by,added_ts) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (
            asset.get("org_id"),
            int(asset_id),
            svc,
            plat,
            1 if (allow_critical and _is_admin(u)) else 0,
            (notes or "").strip()[:240],
            u["username"],
            now(),
        ),
    )
    audit(u, f"service-restarter allowlist add: {asset['name']} service={svc} platform={plat}")
    return int(entry_id)


def create_restart_request(u, asset_id: int, service_name: str, reason: str, ticket_ref: str = "") -> int:
    if not _can_request(u):
        raise HTTPException(403, "insufficient permissions to request service restart")
    svc = validate_service_name(service_name)
    rsn = (reason or "").strip()
    if len(rsn) < 3:
        raise HTTPException(400, "reason is required (at least 3 characters)")
    asset = _get_scoped_asset(asset_id, _allowed_orgs(u))
    if not asset:
        raise HTTPException(404, "asset not found")
    allow = q(
        "SELECT * FROM service_restart_allowlist WHERE asset_id=? AND service_name=?",
        (int(asset_id), svc),
        one=True,
    )
    if not allow:
        raise HTTPException(403, f"service '{svc}' is not on the allowlist for {asset['name']}")
    if is_denylisted(svc) and not int(allow.get("allow_critical") or 0):
        raise HTTPException(403, f"service '{svc}' is denylisted")
    job_id = ex(
        "INSERT INTO service_restart_jobs(org_id,asset_id,service_name,platform,reason,ticket_ref,status,requested_by,requested_ts) "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        (
            asset.get("org_id"),
            int(asset_id),
            svc,
            allow["platform"],
            rsn[:300],
            (ticket_ref or "").strip()[:64],
            "pending",
            u["username"],
            now(),
        ),
    )
    audit(u, f"service-restarter request #{job_id}: {asset['name']} service={svc} ticket={ticket_ref or '-'}")
    return int(job_id)


def approve_restart_job(u, job_id: int, note: str = "") -> dict[str, Any]:
    if not _can_approve(u):
        raise HTTPException(403, "insufficient permissions to approve service restart")
    job = q("SELECT * FROM service_restart_jobs WHERE id=?", (int(job_id),), one=True)
    if not job:
        raise HTTPException(404, "restart job not found")
    asset = _get_scoped_asset(int(job["asset_id"]), _allowed_orgs(u))
    if not asset:
        raise HTTPException(404, "restart job not found")
    if job["status"] != "pending":
        raise HTTPException(409, f"job #{job_id} is '{job['status']}', not pending")
    if (job["requested_by"] or "").strip().lower() == (u["username"] or "").strip().lower():
        raise HTTPException(403, "two-person approval required: requester cannot approve their own restart job")
    ts = now()
    sig = sign_job(int(job["id"]), int(job["asset_id"]), str(job["service_name"]), u["username"], ts)
    ex(
        "UPDATE service_restart_jobs SET status='approved', approved_by=?, approved_ts=?, decision_note=?, signature=? WHERE id=?",
        (u["username"], ts, (note or "").strip()[:240], sig, int(job_id)),
    )
    audit(u, f"service-restarter approve #{job_id}: {asset['name']} service={job['service_name']} requested_by={job['requested_by']}")
    return dict(q("SELECT * FROM service_restart_jobs WHERE id=?", (int(job_id),), one=True))


def reject_restart_job(u, job_id: int, note: str = "") -> dict[str, Any]:
    if not _can_approve(u):
        raise HTTPException(403, "insufficient permissions to reject service restart")
    job = q("SELECT * FROM service_restart_jobs WHERE id=?", (int(job_id),), one=True)
    if not job:
        raise HTTPException(404, "restart job not found")
    asset = _get_scoped_asset(int(job["asset_id"]), _allowed_orgs(u))
    if not asset:
        raise HTTPException(404, "restart job not found")
    if job["status"] != "pending":
        raise HTTPException(409, f"job #{job_id} is '{job['status']}', not pending")
    ex(
        "UPDATE service_restart_jobs SET status='rejected', rejected_by=?, rejected_ts=?, decision_note=? WHERE id=?",
        (u["username"], now(), (note or "").strip()[:240], int(job_id)),
    )
    audit(u, f"service-restarter reject #{job_id}: {asset['name']} service={job['service_name']}")
    return dict(q("SELECT * FROM service_restart_jobs WHERE id=?", (int(job_id),), one=True))


def claim_approved_jobs(asset_id: int) -> list[dict[str, Any]]:
    """Return approved, signature-verified restart jobs for this asset and mark them dispatched."""
    rows = q(
        "SELECT * FROM service_restart_jobs WHERE asset_id=? AND status='approved' ORDER BY id ASC LIMIT 10",
        (int(asset_id),),
    )
    ts = now()
    out = []
    for r in rows:
        if not verify_job_signature(r):
            continue
        try:
            svc = validate_service_name(r["service_name"])
        except ValueError:
            continue
        ex("UPDATE service_restart_jobs SET status='dispatched', dispatched_ts=? WHERE id=? AND status='approved'", (ts, int(r["id"])))
        out.append({
            "job_id": int(r["id"]),
            "service_name": svc,
            "platform": r["platform"],
            "approved_by": r["approved_by"],
            "approved_ts": r["approved_ts"],
            "signature": r["signature"],
        })
    return out


@router.get("/api/agent/service-restart/pending")
def api_agent_restart_pending(request: Request, x_agent_token: str = Header(...)):
    g, aid = agents.auth(x_agent_token, request.client.host if request.client else None)
    if not aid:
        raise HTTPException(401, "bad or revoked agent key")
    jobs = claim_approved_jobs(aid)
    if jobs:
        audit({"username": f"agent:{aid}"}, f"service-restarter dispatched {len(jobs)} job(s) to asset_id={aid}")
    return JSONResponse({"asset_id": aid, "jobs": jobs})


@router.post("/api/agent/service-restart/report")
async def api_agent_restart_report(request: Request, x_agent_token: str = Header(...)):
    data = await request.json()
    if not isinstance(data, dict):
        raise HTTPException(400, "JSON object required")
    g, aid = agents.auth(x_agent_token, request.client.host if request.client else None)
    if not aid:
        raise HTTPException(401, "bad or revoked agent key")
    try:
        job_id = int(data.get("job_id") or 0)
    except (TypeError, ValueError):
        raise HTTPException(400, "valid job_id required")
    job = q("SELECT * FROM service_restart_jobs WHERE id=? AND asset_id=?", (job_id, int(aid)), one=True)
    if not job:
        raise HTTPException(404, "job not found for this agent")
    if job["status"] not in ("approved", "dispatched"):
        raise HTTPException(409, f"job #{job_id} is already '{job['status']}'")
    try:
        exit_code = int(data.get("exit_code", 1))
    except (TypeError, ValueError):
        exit_code = 1
    pre_state = str(data.get("pre_state") or "").strip()[:64]
    post_state = str(data.get("post_state") or "").strip()[:64]
    output = str(data.get("output") or "").strip()[:2000]
    final_status = "completed" if exit_code == 0 else "failed"
    ex(
        "UPDATE service_restart_jobs SET status=?, completed_ts=?, pre_state=?, post_state=?, exit_code=?, output=? WHERE id=?",
        (final_status, now(), pre_state, post_state, exit_code, output, job_id),
    )
    audit(
        {"username": f"agent:{aid}"},
        f"service-restarter result #{job_id}: service={job['service_name']} status={final_status} pre={pre_state} post={post_state} exit={exit_code}",
    )
    try:
        from . import auto_evidence
        _arow = ten.q_raw("SELECT org_id FROM assets WHERE id=?", (int(aid),))
        _oid = int(job.get("org_id") or (_arow[0]["org_id"] if _arow and _arow[0].get("org_id") else 1))
        auto_evidence.emit_operational_evidence(
            org_id=_oid,
            event_type="service_restart",
            source_id=f"service-restart:{job_id}",
            title=f"Service Restart #{job_id}: {job['service_name']} ({final_status})",
            summary=f"Asset #{aid} service={job['service_name']} pre={pre_state} post={post_state} exit={exit_code}",
            actor=f"agent:{aid}",
            controls=("CM-3", "SI-2"),
            payload={
                "job_id": int(job_id),
                "asset_id": int(aid),
                "service_name": job["service_name"],
                "status": final_status,
                "pre_state": pre_state,
                "post_state": post_state,
                "exit_code": exit_code,
                "ticket_ref": job.get("ticket_ref") or "",
                "requested_by": job.get("requested_by") or "",
                "approved_by": job.get("approved_by") or "",
            },
        )
    except Exception:
        pass
    return JSONResponse({"ok": True, "job_id": job_id, "status": final_status})


@router.get("/api/service-restarter/jobs")
def api_restarter_jobs(u=Depends(user)):
    if not _can_view(u):
        raise HTTPException(403, "forbidden")
    assets = _scoped_assets(_allowed_orgs(u))
    amap = {int(a["id"]): a["name"] for a in assets}
    rows = []
    for r in q("SELECT * FROM service_restart_jobs ORDER BY id DESC LIMIT 200"):
        aid = int(r["asset_id"])
        if aid not in amap:
            continue
        d = dict(r)
        d["asset_name"] = amap[aid]
        d.pop("signature", None)
        rows.append(d)
    return JSONResponse({"jobs": rows})


@router.get("/service-restarter", response_class=HTMLResponse)
def page_service_restarter(request: Request, msg: str = "", u=Depends(user)):
    if not _can_view(u):
        raise HTTPException(403, "forbidden")
    assets = _scoped_assets(_allowed_orgs(u))
    amap = {int(a["id"]): a["name"] for a in assets}
    allowlist = []
    for r in q("SELECT * FROM service_restart_allowlist ORDER BY asset_id, service_name"):
        if int(r["asset_id"]) not in amap:
            continue
        d = dict(r)
        d["asset_name"] = amap[int(r["asset_id"])]
        allowlist.append(d)
    jobs = []
    for r in q("SELECT * FROM service_restart_jobs ORDER BY id DESC LIMIT 100"):
        if int(r["asset_id"]) not in amap:
            continue
        d = dict(r)
        d["asset_name"] = amap[int(r["asset_id"])]
        d["can_self_approve"] = (d["requested_by"] or "").lower() != (u["username"] or "").lower()
        jobs.append(d)
    return render(
        request,
        "service_restarter.html",
        u,
        msg=msg,
        assets=assets,
        allowlist=allowlist,
        jobs=jobs,
        can_request=_can_request(u),
        can_approve=_can_approve(u),
        is_admin=_is_admin(u),
        denylist_sample=sorted(list(DEFAULT_DENYLIST))[:10],
    )


@router.post("/service-restarter/allowlist")
def ui_add_allowlist(
    asset_id: int = Form(...),
    service_name: str = Form(...),
    platform: str = Form("linux"),
    allow_critical: int = Form(0),
    notes: str = Form(""),
    u=Depends(user),
):
    try:
        add_allowlist_entry(u, asset_id, service_name, platform=platform, allow_critical=bool(allow_critical), notes=notes)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return go("/service-restarter", f"Allowlisted {service_name.strip()}")


@router.post("/service-restarter/allowlist/{entry_id}/delete")
def ui_delete_allowlist(entry_id: int, u=Depends(user)):
    if not _can_approve(u):
        raise HTTPException(403, "forbidden")
    row = q("SELECT * FROM service_restart_allowlist WHERE id=?", (int(entry_id),), one=True)
    if not row or not _get_scoped_asset(int(row["asset_id"]), _allowed_orgs(u)):
        raise HTTPException(404, "allowlist entry not found")
    ex("DELETE FROM service_restart_allowlist WHERE id=?", (int(entry_id),))
    audit(u, f"service-restarter allowlist remove: asset_id={row['asset_id']} service={row['service_name']}")
    return go("/service-restarter", f"Removed {row['service_name']}")


@router.post("/service-restarter/request")
def ui_request_restart(
    asset_id: int = Form(...),
    service_name: str = Form(...),
    reason: str = Form(...),
    ticket_ref: str = Form(""),
    u=Depends(user),
):
    try:
        jid = create_restart_request(u, asset_id, service_name, reason, ticket_ref=ticket_ref)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return go("/service-restarter", f"Restart request #{jid} submitted for approval")


@router.post("/service-restarter/jobs/{job_id}/approve")
def ui_approve_restart(job_id: int, decision_note: str = Form(""), u=Depends(user)):
    approve_restart_job(u, job_id, note=decision_note)
    return go("/service-restarter", f"Restart job #{job_id} approved and queued for agent")


@router.post("/service-restarter/jobs/{job_id}/reject")
def ui_reject_restart(job_id: int, decision_note: str = Form(""), u=Depends(user)):
    reject_restart_job(u, job_id, note=decision_note)
    return go("/service-restarter", f"Restart job #{job_id} rejected")


def audit_service_restarter_sod() -> dict:
    """NIST SP 800-53 AC-5 / CM-3 / AU-12 & SOC 2 CC8.1 Service Restarter Separation-of-Duties & Critical-Service Hygiene Auditor."""
    from datetime import datetime, timezone

    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    try:
        allowlist = q("SELECT id, asset_id, service_name, allow_critical FROM service_restart_allowlist")
    except Exception:
        allowlist = []
    try:
        jobs = q("SELECT id, asset_id, service_name, ticket_ref, status, requested_by, approved_by FROM service_restart_jobs ORDER BY id DESC LIMIT 200")
    except Exception:
        jobs = []

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    for al in allowlist:
        svc = str(al.get("service_name") or "").strip().lower()
        if int(al.get("allow_critical") or 0) or svc in DEFAULT_DENYLIST:
            _add(
                "high",
                "NIST CM-3 / AC-6",
                "SR_CRITICAL_SERVICE_ALLOWLISTED",
                f"allowlist:{al.get('id')}:{al.get('service_name')}",
                f"Protected/critical service '{al.get('service_name')}' (asset #{al.get('asset_id')}) is allowlisted for remote restarts.",
                "Remove core OS/SSH/journald services from the remote restarter allowlist unless covered by a formal waiver.",
            )

    failed_jobs = 0
    for j in jobs:
        jid = j.get("id")
        req_by = str(j.get("requested_by") or "").strip().lower()
        app_by = str(j.get("approved_by") or "").strip().lower()
        status = str(j.get("status") or "").strip().lower()
        ticket = str(j.get("ticket_ref") or "").strip()

        if req_by and app_by and req_by == app_by:
            _add(
                "critical",
                "NIST AC-5 / SOC 2 CC8.1",
                "SR_SOD_SELF_APPROVAL",
                f"service_restart_job:{jid}",
                f"Service restart job #{jid} ({j.get('service_name')}) was self-approved by '{req_by}', violating two-person SoD.",
                "Enforce distinct requester and approver identities and investigate the self-approved restart.",
            )
        if status in ("approved", "dispatched", "completed", "succeeded") and not ticket:
            _add(
                "medium",
                "NIST CM-3 / AU-12",
                "SR_MISSING_CHANGE_TICKET",
                f"service_restart_job:{jid}",
                f"Executed/approved restart job #{jid} ({j.get('service_name')}) lacks a change-control ticket reference.",
                "Require a valid change/incident ticket_ref on all approved service restarts.",
            )
        if status == "failed":
            failed_jobs += 1

    if failed_jobs:
        _add(
            "medium",
            "NIST CP-10 / SI-4",
            "SR_FAILED_RESTART_JOBS",
            "service_restart_jobs",
            f"{failed_jobs} service restart job(s) ended in 'failed' state.",
            "Review failed restart job pre/post state logs and verify service health on affected hosts.",
        )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 AC-5 / CM-3 / AU-12",
            "SOC 2 CC8.1 Change Management & Two-Person SoD",
            "CIS Controls v8 Controlled Administrative Execution",
        ],
        "summary": {
            "score": score,
            "grade": grade,
            "allowlist_entries": len(allowlist),
            "jobs_audited": len(jobs),
            "failed_jobs": failed_jobs,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _service_restarter_sod_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Service Restarter Separation-of-Duties & Critical-Service Hygiene Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Scope:** allowlist={s['allowlist_entries']}, jobs={s['jobs_audited']}, failed={s['failed_jobs']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | AC-5 / CM-3 | CLEAN | service_restarter | Zero SoD self-approvals, denylisted critical services, or failed restart jobs |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/service-restarter-sod-audit")
def api_service_restarter_sod_audit(request: Request, format: str = "json"):
    from fastapi.responses import PlainTextResponse
    from ..main import require
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_service_restarter_sod()
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_service_restarter_sod_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
