"""SNMP trap log (B-71): the page under Monitoring plus the schema and scheduler hooks for the native trap receiver (app/traprx.py).
The listener is off unless ITOPS_TRAPS=1. Pages follow the usual rules: CSRF on every POST, group checks, tenant scope through the device's customer."""
import logging, re
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go
from . import tenancy as ten
from .. import traplib, traprx

log = logging.getLogger("mmit.traps")
router = APIRouter()
VIEW = ("Network", "Server", "ISSO", "Help Desk", "Auditor", "PM", "Finance")
STAFF = ("Network", "Server", "ISSO")
SCHEMA = """
CREATE TABLE IF NOT EXISTS snmp_traps(id INTEGER PRIMARY KEY, ts TEXT, asset_id INTEGER, src_ip TEXT, via TEXT, version TEXT, sec_level TEXT, snmp_user TEXT, engine_id TEXT,
  trap_oid TEXT, name TEXT, family TEXT, state TEXT, severity TEXT, summary TEXT, varbinds TEXT, alert_id INTEGER, outcome TEXT);
CREATE INDEX IF NOT EXISTS ix_snmp_traps_asset ON snmp_traps(asset_id, id);
CREATE TABLE IF NOT EXISTS snmp_trap_state(asset_id INTEGER NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL, open INTEGER DEFAULT 0, alert_id INTEGER, first_ts TEXT, last_ts TEXT,
  n INTEGER DEFAULT 1, last_alert_epoch REAL, PRIMARY KEY(asset_id, kind, key));
CREATE TABLE IF NOT EXISTS snmp_trap_drops(day TEXT NOT NULL, src_ip TEXT NOT NULL, reason TEXT NOT NULL, n INTEGER DEFAULT 0, first_ts TEXT, last_ts TEXT, PRIMARY KEY(day, src_ip, reason));
CREATE TABLE IF NOT EXISTS snmp_trap_pan_pending(asset_id INTEGER NOT NULL, key TEXT NOT NULL, detail TEXT, event TEXT, spis TEXT, first_epoch REAL NOT NULL, first_ts TEXT, trap_id INTEGER, PRIMARY KEY(asset_id, key));
CREATE TABLE IF NOT EXISTS snmp_trap_pan_alias(asset_id INTEGER NOT NULL, name TEXT NOT NULL, canon TEXT NOT NULL, PRIMARY KEY(asset_id, name));
CREATE TABLE IF NOT EXISTS snmp_trap_engines(engine_id TEXT PRIMARY KEY, asset_id INTEGER NOT NULL, source TEXT, who TEXT, ts TEXT, last_seen TEXT);
"""
# Tenants see only traps and engine bindings of devices in their own customers. Traps from unknown senders are never stored (only counted).
_OWN_ASSET = "asset_id IN (SELECT id FROM main.assets WHERE in_scope(org_id))"
def _register_rules():
    ten.EXTRA_TABLE_RULES["snmp_traps"] = _OWN_ASSET
    ten.EXTRA_TABLE_RULES["snmp_trap_engines"] = _OWN_ASSET
try: _register_rules()
except AttributeError: pass   # tenancy is only half imported (it was the entry point of this import chain); start() and tick() register again, before tenancy.tables() is first read

OUTCOME = {"alerted": "Alert raised", "counted": "Repeat, already alerted", "cleared": "Alert cleared", "logged": "Logged only", "error": "Error"}

def start():
    """Called once by the p4 scheduler start. Does nothing unless ITOPS_TRAPS=1."""
    _register_rules()
    traprx.start_from_env()

def tick():
    _register_rules()
    traprx.housekeeping()

def _can_add_asset(u): return bool(u.get("is_platform_admin") or u.get("is_admin") or {"Network", "Server"} & set(u.get("group_list") or []))
def _sees_unknown(u):
    """Unknown senders belong to no customer, so only the platform administrator and staff who can see every customer get the list."""
    if u.get("is_platform_admin"): return True
    try:
        from . import tenancy as ten
        sc = ten.scope_for_user(u["username"])
        if sc is None: return True
        if sc.get("deny"): return False
        return {int(o["id"]) for o in ten.q_raw("SELECT id FROM orgs")} <= set(sc.get("allowed") or ())
    except Exception:
        return False

def _can_manage(u): return bool(u.get("is_platform_admin") or u.get("is_admin") or set(STAFF) & set(u.get("group_list") or []))

@router.get("/monitoring/traps", response_class=HTMLResponse)
def traps_page(request: Request, msg: str = "", family: str = "", device: int = 0, outcome: str = "", u=Depends(user)):
    require(u, *VIEW)
    sql, args = "SELECT * FROM snmp_traps WHERE 1=1", []
    if family in traplib.FAMILY_LABEL: sql += " AND family=?"; args.append(family)
    if device: sql += " AND asset_id=?"; args.append(device)
    if outcome in OUTCOME: sql += " AND outcome=?"; args.append(outcome)
    rows = q(sql + " ORDER BY id DESC LIMIT 200", tuple(args))
    names = {a["id"]: a["name"] for a in q("SELECT id, name FROM assets")}
    for r in rows: r["device"] = names.get(r["asset_id"]) or "—"
    from .ipsec import trap_tunnel_matches
    tmatch = trap_tunnel_matches(u, rows)  # tunnel traps that match one VPN tunnel link to that tunnel's row
    for r in rows:
        r["tunnel"] = tmatch.get(r["id"])
        r["held_window"] = None
        if r.get("outcome") == "alerted" and not r.get("alert_id") and r.get("asset_id"):
            try:
                sp = q("""SELECT id, window_id FROM alert_suppressions WHERE asset_id=? AND reason LIKE 'maintenance window%'
                          AND ts BETWEEN datetime(?, '-5 seconds') AND datetime(?, '+10 minutes') ORDER BY id LIMIT 1""", (r["asset_id"], r["ts"], r["ts"]))
            except Exception: sp = []
            if sp: r["held_window"] = True
        r["tunnel_missing"] = r.get("family") == "ipsec" and not r["tunnel"]   # neutral note instead of a link to another tunnel
    devices = sorted(({"id": i, "name": n} for i, n in names.items()), key=lambda d: d["name"].casefold())
    families = sorted(traplib.FAMILY_LABEL.items(), key=lambda kv: kv[1].casefold())
    admin = bool(u.get("is_platform_admin"))
    if traprx.ACTIVE: traprx.ACTIVE.drops.flush()
    unknown = traprx.unknown_sources_24h() if _sees_unknown(u) else None
    nocreds = traprx.nocreds_24h() if _sees_unknown(u) else None
    drops = q("SELECT src_ip, reason, SUM(n) n, MAX(last_ts) last FROM snmp_trap_drops WHERE day >= date('now','localtime','-7 days') GROUP BY src_ip, reason ORDER BY n DESC, src_ip LIMIT 100") if admin else []
    for d in drops: d["why"] = traprx.DROP_LABEL.get(d["reason"], d["reason"])
    engines = q("SELECT e.engine_id, e.asset_id, e.source, e.ts FROM snmp_trap_engines e ORDER BY e.engine_id")
    for e in engines: e["device"] = names.get(e["asset_id"]) or "—"
    engines.sort(key=lambda e: (e["device"].casefold(), e["engine_id"]))
    return render(request, "snmp_traps.html", u, rows=rows, devices=devices, families=families, outcomes=sorted(OUTCOME.items(), key=lambda kv: kv[1]), f_family=family, f_device=device, f_outcome=outcome,
                  outcome_label=OUTCOME, family_label=traplib.FAMILY_LABEL, status=traprx.status(), drops=drops, engines=engines, can_manage=_can_manage(u), admin=admin,
                  v2c_sites=traprx.v2c_sites(), sites=sorted({(a["site"] or "").strip() for a in q("SELECT site FROM assets") if (a["site"] or "").strip()}, key=str.casefold) if admin else [],
                  catalogue=traplib.catalogue(), msg=msg, unknown=unknown, nocreds=nocreds, can_add_asset=_can_add_asset(u))

def _hex_engine(s: str) -> str:
    h = re.sub(r"[\s:]", "", (s or "").strip().lower())
    h = h[2:] if h.startswith("0x") else h
    if not re.fullmatch(r"[0-9a-f]{10,64}", h) or len(h) % 2: raise HTTPException(400, "Engine ID must be 5 to 32 bytes of hexadecimal, for example 80001f8880aabbccdd")
    return h

@router.post("/monitoring/traps/engines")
def engine_add(u=Depends(user), engine_id: str = Form(...), asset_id: int = Form(...)):
    require(u, *STAFF)
    a = q("SELECT id, name, org_id FROM assets WHERE id=?", (asset_id,), one=True)
    if not a: raise HTTPException(404, "Device not found")
    ten.require_org_access(u, a["org_id"], write=True)
    h = _hex_engine(engine_id)
    old = ten.q_raw("SELECT asset_id FROM snmp_trap_engines WHERE engine_id=?", (h,))
    if old and old[0]["asset_id"] != asset_id: raise HTTPException(409, "That engine ID already belongs to another device")
    ex("INSERT INTO snmp_trap_engines(engine_id,asset_id,source,who,ts) VALUES(?,?,?,?,?) ON CONFLICT(engine_id) DO UPDATE SET source=excluded.source, who=excluded.who", (h, asset_id, "admin", u["username"], now()))
    audit(u, f"SNMP trap engine ID {h} bound to device #{asset_id}")
    return go("/monitoring/traps", f"Engine ID bound to {a['name']}")

@router.post("/monitoring/traps/engines/delete")
def engine_del(u=Depends(user), engine_id: str = Form(...)):
    require(u, *STAFF)
    e = q("SELECT engine_id, asset_id FROM snmp_trap_engines WHERE engine_id=?", (_hex_engine(engine_id),), one=True)
    if not e: raise HTTPException(404, "Engine ID not found")
    a = q("SELECT org_id FROM assets WHERE id=?", (e["asset_id"],), one=True)
    ten.require_org_access(u, (a or {}).get("org_id"), write=True)
    ex("DELETE FROM snmp_trap_engines WHERE engine_id=?", (e["engine_id"],))
    audit(u, f"SNMP trap engine ID {e['engine_id']} unbound")
    return go("/monitoring/traps", "Engine ID removed")

@router.post("/monitoring/traps/v2c")
def v2c_save(u=Depends(user), sites: str = Form(""), community: str = Form(""), confirm: str = Form("")):
    require(u, "Admin")
    if not u.get("is_platform_admin"): raise HTTPException(403, "Global administrator only")
    lst = [s.strip() for s in re.split(r"[,\n]", sites) if s.strip()]
    if lst and (confirm != "1" or not (community.strip() or traprx.v2c_community())):
        raise HTTPException(400, "Tick the confirmation and give a trap community to allow SNMPv1/v2c traps")
    traprx.set_v2c(lst, community.strip() or None)
    audit(u, "SNMPv1/v2c trap opt-in " + (f"enabled for sites: {', '.join(lst)}" if lst else "switched off"))
    return go("/monitoring/traps", "SNMPv1/v2c traps allowed for: " + ", ".join(lst) + ". A finding was raised." if lst else "SNMPv1/v2c traps are refused again (SNMPv3 only)")


# ---------------------------------------------------------------------------
# Pillar 78: SNMPv3 Trap Ingestion Security & Drop-Rate Auditor
# ---------------------------------------------------------------------------
def audit_snmp_trap_security(org_id=None) -> dict:
    """Audit SNMP trap protocol versions (v1/v2c vs v3 authPriv) and trap drop/rejection bursts."""
    from datetime import datetime, timezone
    from app.db import q as _q

    now = datetime.now(timezone.utc)

    def _safe(sql, p=()):
        try:
            return _q(sql, p) or []
        except Exception:
            return []

    traps = _safe("SELECT id, src_ip, version, sec_level, outcome FROM snmp_traps ORDER BY id DESC LIMIT 500", ())
    drops = _safe("SELECT day, src_ip, reason, n FROM snmp_trap_drops ORDER BY n DESC LIMIT 100", ())

    findings = []
    score = 100

    legacy_sources = set()
    weak_v3_sources = set()
    for t in traps:
        ver = (t.get("version") or "").lower().strip()
        sec = (t.get("sec_level") or "").lower().strip()
        src = t.get("src_ip") or "unknown"
        if ver in ("1", "v1", "2", "2c", "v2c"):
            legacy_sources.add(src)
        elif ver in ("3", "v3") and sec and sec != "authpriv":
            weak_v3_sources.add(src)

    if legacy_sources:
        score -= min(30, len(legacy_sources) * 15)
        findings.append({
            "severity": "critical",
            "code": "SNMP_LEGACY_V1_V2C_TRAPS",
            "sources": sorted(legacy_sources)[:10],
            "detail": f"{len(legacy_sources)} source(s) sent cleartext SNMPv1/v2c traps.",
            "remediation": "Migrate all trap senders to SNMPv3 authPriv (SHA-256 + AES-128/256).",
        })
    if weak_v3_sources:
        score -= min(20, len(weak_v3_sources) * 10)
        findings.append({
            "severity": "high",
            "code": "SNMPV3_WEAK_SECURITY_LEVEL",
            "sources": sorted(weak_v3_sources)[:10],
            "detail": f"{len(weak_v3_sources)} source(s) sent SNMPv3 traps without authPriv encryption.",
            "remediation": "Enforce SNMPv3 authPriv on all trap engines (NIST SC-8).",
        })

    total_drops = sum(int(d.get("n") or 0) for d in drops)
    if total_drops > 0:
        score -= min(20, 10 if total_drops < 50 else 20)
        findings.append({
            "severity": "high" if total_drops >= 50 else "medium",
            "code": "SNMP_TRAP_DROPS_DETECTED",
            "total_drops": total_drops,
            "detail": f"{total_drops} SNMP trap(s) were dropped across {len(drops)} source/reason bucket(s).",
            "remediation": "Review snmp_trap_drops for misconfigured engine IDs, invalid USM credentials, or flood sources.",
        })

    score = max(0, min(100, score))
    return {
        "audited_at": now.isoformat(),
        "frameworks": ["NIST SP 800-53 SC-8", "NIST SP 800-53 AU-9", "DISA STIG SNMPv3", "CIS Control 4"],
        "summary": {
            "score": score,
            "grade": "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F"))),
            "traps_sampled": len(traps),
            "legacy_v1_v2c_sources": len(legacy_sources),
            "weak_v3_sources": len(weak_v3_sources),
            "total_drops": total_drops,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


from fastapi import Request

@router.get("/api/v1/compliance/snmp-trap-security-audit")
def api_v1_snmp_trap_security_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4.tenancy import api_auth
    tok = api_auth(request, "compliance:read")
    org_id = tok.get("org_id") if isinstance(tok, dict) else None
    rep = audit_snmp_trap_security(org_id=org_id)
    if (format or "").lower() == "md":
        s = rep["summary"]
        lines = [
            "# SNMPv3 Trap Ingestion Security & Drop-Rate Audit",
            f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
            f"- **Sampled Traps:** {s['traps_sampled']} | **Legacy v1/v2c Sources:** {s['legacy_v1_v2c_sources']} | **Weak v3 Sources:** {s['weak_v3_sources']} | **Total Drops:** {s['total_drops']}",
            "",
            "## Findings",
        ]
        for f in rep["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['code']}`: {f['detail']}")
        if not rep["findings"]:
            lines.append("- None (compliant)")
        return PlainTextResponse("\n".join(lines))
    return JSONResponse(rep)
