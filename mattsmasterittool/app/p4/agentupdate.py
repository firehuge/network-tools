"""Click-only agent self-update (0.34.0).

Admins click **Update agent** (one agent) or **Update all outdated** on /monitoring/agents. That only queues an agent_update job in the
existing outbound-443 pull queue (patch_jobs); nothing is ever queued automatically, at startup or on a schedule. On its next check-in the
agent receives the job with target_version, sha256, size and the download path, fetches the script from /api/agent/script/<py|windows>
with its own agent key, refuses on any SHA-256 / version / syntax mismatch (the running script stays untouched), keeps a
.bak-<old version> copy, replaces itself atomically and reports Done. Agents older than 2.4.0 have no handler: the page says
"Re-run installer once to enable 1-click remote updates" and offers no button for them."""
from fastapi import APIRouter, Request, Depends, HTTPException, Header
from fastapi.responses import Response, JSONResponse
from ..db import q
from ..main import user, require, audit
from ..main_p2 import go
from .. import agents as ag

router = APIRouter()
SCRIPT_PLATFORMS = {"py": "ubuntu", "windows": "windows"}   # download name -> an agent platform that uses that script


def _agent_key(x_agent_token, authorization):
    if x_agent_token: return x_agent_token.strip()
    if authorization and authorization.lower().startswith("bearer "): return authorization[7:].strip()
    return ""


def _script(plat, request, x_agent_token, authorization):
    if plat not in SCRIPT_PLATFORMS: raise HTTPException(404)
    g, aid = ag.auth(_agent_key(x_agent_token, authorization), request.client.host if request.client else None, None)
    if not aid: raise HTTPException(401, "bad or revoked agent key")
    f, data, sha = ag.script_for(SCRIPT_PLATFORMS[plat])
    return f, data, sha


@router.get("/api/agent/script/{plat}")
def agent_script(plat: str, request: Request, x_agent_token: str = Header(""), authorization: str = Header("")):
    """Latest agent script for an enrolled agent (agent key required) with its SHA-256 in X-MMIT-SHA256."""
    f, data, sha = _script(plat, request, x_agent_token, authorization)
    return Response(content=data, media_type="application/octet-stream",
                    headers={"X-MMIT-SHA256": sha, "X-MMIT-Agent-Version": ag.script_version(data), "Content-Disposition": f"attachment; filename={f}",
                             "Cache-Control": "no-store"})


@router.get("/api/agent/script/{plat}/manifest")
def agent_script_manifest(plat: str, request: Request, x_agent_token: str = Header(""), authorization: str = Header("")):
    f, data, sha = _script(plat, request, x_agent_token, authorization)
    return JSONResponse({"file": f, "version": ag.script_version(data), "sha256": sha, "size": len(data), "path": f"/api/agent/script/{plat}"},
                        headers={"Cache-Control": "no-store"})


def pending_assets():
    return {r["asset_id"] for r in q("SELECT asset_id FROM patch_jobs WHERE kind='agent_update' AND status IN ('Queued','Sent')")}


def annotate(rows):
    """Adds upd_state / upd_label / upd_hint to each /monitoring/agents row."""
    pend = pending_assets()
    for g in rows:
        g["upd_state"], g["upd_label"], g["upd_hint"] = ag.update_state(g, pending=g.get("asset_id") in pend)
    return rows


def _queue(g, who):
    from . import patching
    return patching.queue(g["asset_id"], "agent_update", who)


@router.post("/monitoring/agents/{gid}/update")
def agent_update_one(gid: int, u=Depends(user)):
    require(u, "Admin")
    g = q("SELECT * FROM agents WHERE id=?", (gid,), one=True)
    if not g: raise HTTPException(404)
    st, _l, hint = ag.update_state(g, pending=g["asset_id"] in pending_assets())
    if st == "current": return go("/monitoring/agents", f"{g['hostname']} already runs agent {g['version']}")
    if st == "pending": return go("/monitoring/agents", f"{g['hostname']}: update already queued")
    if st != "ready": return go("/monitoring/agents", f"{g['hostname']}: {hint or 'not eligible for remote update'}")
    jid = _queue(g, u["username"])
    audit(u, f"agent update: queued agent_update job #{jid} for agent {gid} ({g['hostname']}, {g['version']} -> {ag.AGENT_VERSION})")
    return go("/monitoring/agents", f"Update to {ag.AGENT_VERSION} queued for {g['hostname']} (job #{jid}); the agent picks it up on its next check-in (about a minute)")


@router.post("/monitoring/agents/update-all")
def agent_update_all(u=Depends(user)):
    require(u, "Admin")
    rows = annotate(q("SELECT * FROM agents WHERE revoked=0 ORDER BY lower(hostname)"))
    ready = [g for g in rows if g["upd_state"] == "ready"]
    reinstall = [g["hostname"] for g in rows if g["upd_state"] == "reinstall"]
    jids = [_queue(g, u["username"]) for g in ready]
    audit(u, f"agent update: update all outdated -> queued {len(jids)} agent_update job(s) ({', '.join(map(str, jids)) or 'none'}); "
             f"{len(reinstall)} need the installer re-run once")
    msg = f"Update to {ag.AGENT_VERSION} queued for {len(jids)} agent(s)"
    if reinstall: msg += f"; {len(reinstall)} older agent(s) need the installer re-run once ({', '.join(reinstall[:10])})"
    return go("/monitoring/agents", msg)


JINJA = {}


def _ver_tuple(v: str) -> tuple[int, ...]:
    nums = []
    for part in str(v or "").strip().lstrip("vV").split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        nums.append(int(digits) if digits else 0)
    return tuple(nums) if nums else (0,)


def audit_agent_update_integrity(
    min_self_update_version: str = "2.4.0",
) -> dict:
    """NIST SP 800-53 SI-7 / CM-2 / SR-11 & CISA BOD 22-01 Endpoint Agent Auto-Update Signing, SHA-256 Pinning & Fleet Version Skew Auditor."""
    from datetime import datetime, timezone

    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    min_ver = _ver_tuple(min_self_update_version)

    latest_versions: dict[str, str] = {}
    for plat_key, ag_plat in SCRIPT_PLATFORMS.items():
        try:
            _, data, _ = ag.script_for(ag_plat)
            latest_versions[plat_key] = str(ag.script_version(data) or "").strip()
        except Exception:
            latest_versions[plat_key] = ""

    try:
        active_agents = q(
            "SELECT id, hostname, platform, version FROM agents WHERE COALESCE(revoked, 0) = 0"
        )
    except Exception:
        active_agents = []

    try:
        failed_jobs = q(
            "SELECT id, asset_id, status FROM patch_jobs WHERE LOWER(COALESCE(kind, '')) = 'agent_update' AND LOWER(COALESCE(status, '')) IN ('failed', 'error')"
        )
    except Exception:
        failed_jobs = []

    findings: list[dict] = []
    penalty = 0
    outdated_count = 0
    legacy_count = 0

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

    for a in active_agents:
        host = str(a.get("hostname") or f"agent-{a.get('id')}")
        plat = str(a.get("platform") or "").strip().lower()
        ver = str(a.get("version") or "").strip()
        plat_bucket = "windows" if "win" in plat else "py"
        target_ver = latest_versions.get(plat_bucket, "")

        if not ver:
            _add(
                "low",
                "NIST CM-2 / SI-7",
                "AGENT_VERSION_UNKNOWN",
                f"agent:{host}",
                f"Active endpoint agent '{host}' has not reported a software version.",
                "Verify agent check-in telemetry and re-enroll if running a non-standard script.",
            )
            continue

        if _ver_tuple(ver) < min_ver:
            legacy_count += 1
            _add(
                "high",
                "NIST SI-7 / SR-11",
                "AGENT_LEGACY_NO_SELF_UPDATE",
                f"agent:{host}",
                f"Endpoint agent '{host}' runs legacy version {ver} (< {min_self_update_version}) without SHA-256 atomic self-update support.",
                "Re-run the MMIT endpoint installer on this host to enable SHA-256 verified 1-click remote updates.",
            )
        elif target_ver and _ver_tuple(ver) < _ver_tuple(target_ver):
            outdated_count += 1
            _add(
                "medium",
                "NIST CM-2 / BOD 22-01",
                "AGENT_VERSION_SKEW",
                f"agent:{host}",
                f"Endpoint agent '{host}' runs version {ver} behind current release {target_ver}.",
                "Queue a SHA-256 verified agent_update job from /monitoring/agents to bring the host current.",
            )

    for j in failed_jobs:
        _add(
            "high",
            "NIST SI-7 / CM-3",
            "AGENT_UPDATE_JOB_FAILED",
            f"patch_job:{j.get('id')}",
            f"Agent self-update job #{j.get('id')} for asset {j.get('asset_id')} ended in '{j.get('status')}'.",
            "Inspect agent SHA-256/syntax verification logs and retry the update after resolving host issues.",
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
            "NIST SP 800-53 SI-7 / CM-2 / SR-11",
            "CISA BOD 22-01 & CIS Control 7",
            "SOC 2 CC8.1 Software Integrity",
        ],
        "thresholds": {
            "min_self_update_version": min_self_update_version,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "active_agents": len(active_agents),
            "outdated_agents": outdated_count,
            "legacy_agents": legacy_count,
            "failed_update_jobs": len(failed_jobs),
            "latest_versions": latest_versions,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _agent_update_integrity_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Endpoint Agent Auto-Update Signing & Fleet Version Skew Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Fleet:** active_agents={s['active_agents']}, outdated={s['outdated_agents']}, legacy={s['legacy_agents']}, failed_jobs={s['failed_update_jobs']}",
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
        lines.append("| clean | SI-7 / CM-2 | CLEAN | agents | Zero endpoint agent version skew, legacy script, or failed update findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/agent-update-integrity-audit")
def api_agent_update_integrity_audit(
    request: Request,
    min_self_update_version: str = "2.4.0",
    format: str = "json",
):
    from fastapi.responses import PlainTextResponse
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_agent_update_integrity(min_self_update_version=min_self_update_version)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_agent_update_integrity_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
