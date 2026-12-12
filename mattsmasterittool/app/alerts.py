import json, smtplib, httpx, threading
from email.message import EmailMessage
from .db import q, ex, now

def get_settings():
    return {r["k"]: r["v"] for r in q("SELECT k,v FROM settings")}

def owner_org(org_id=None):
    """Owning tenant for an event. Explicit org_id wins; else a trusted job scope (as_org_scope);
    else a tenant session with exactly one assigned org. Anything ambiguous (multi-tenant user,
    platform, unscoped background) -> None = platform-owned (global admin only, never tenant hooks)."""
    if org_id not in (None, ""): return int(org_id)
    try:
        from .p4 import tenancy as ten
        sc = ten.current()
    except Exception:
        return None
    if isinstance(sc, dict) and not sc.get("deny"):
        if sc.get("job_org_id") is not None: return int(sc["job_org_id"])
        roles = sc.get("roles") or {}
        if len(roles) == 1: return int(next(iter(roles)))
    return None

def _raw(sql, args=()):
    from . import db as _db
    with _db.conn() as c:
        cur = c.execute(sql, args); return cur.fetchall(), cur.lastrowid

def fire(kind, severity, message, org_id=None, asset_id=None):
    """Record an alert (owned by org_id / owner_org()) and deliver it to the platform-managed MSP-wide
    sinks (settings webhook / Splunk HEC / SMTP — only a global admin can configure these).
    Tenant-owned webhooks are fed by tenancy.emit with the same owner (subtree match only).
    Returns the owner org id (None = platform-owned)."""
    oid = owner_org(org_id)
    if (kind == "DEVICE_DOWN" and asset_id) or kind == "DEVICE_RECOVERED": rows = []   # monitor fires these only on a state change: every outage/recovery is its own alert
    else: rows, _ = _raw("SELECT 1 FROM alerts WHERE kind=? AND message=? AND org_id IS ? AND ts > datetime('now','localtime','-1 hour')", (kind, message, oid))
    if rows: return oid
    try: _, aid = _raw("INSERT INTO alerts(ts,kind,severity,message,delivered,org_id,asset_id) VALUES(?,?,?,?,?,?,?)", (now(), kind, severity, message, "pending", oid, asset_id))
    except Exception:   # before p4.opsloop.migrate added alerts.asset_id
        _, aid = _raw("INSERT INTO alerts(ts,kind,severity,message,delivered,org_id) VALUES(?,?,?,?,?,?)", (now(), kind, severity, message, "pending", oid))
    threading.Thread(target=_deliver, args=(aid, kind, severity, message, oid), daemon=True).start()
    return oid

def _deliver(aid, kind, severity, message, org_id=None):
    s = get_settings(); out = []
    payload = {"source": "itops", "kind": kind, "severity": severity, "message": message, "time": now(), "org_id": org_id}
    if s.get("webhook_url"):
        try:
            httpx.post(s["webhook_url"], json=payload, timeout=5); out.append("webhook")
        except Exception as e: out.append(f"webhook-failed:{type(e).__name__}")
    if s.get("splunk_hec_url") and s.get("splunk_hec_token"):
        try:
            httpx.post(s["splunk_hec_url"], json={"event": payload, "sourcetype": "itops:alert"},
                       headers={"Authorization": "Splunk " + s["splunk_hec_token"]}, timeout=5, verify=False); out.append("splunk")
        except Exception as e: out.append(f"splunk-failed:{type(e).__name__}")
    if s.get("smtp_host") and s.get("alert_emails"):
        try:
            m = EmailMessage(); m["Subject"] = f"[MMIT {severity}] {kind}: {message[:80]}"
            m["From"] = s.get("smtp_from") or "itops@localhost"; m["To"] = s["alert_emails"]; m.set_content(message)
            with smtplib.SMTP(s["smtp_host"], int(s.get("smtp_port") or 25), timeout=10) as sm:
                if s.get("smtp_tls") == "on": sm.starttls()
                if s.get("smtp_user"): sm.login(s["smtp_user"], s.get("smtp_pass", ""))
                sm.send_message(m)
            out.append("email")
        except Exception as e: out.append(f"email-failed:{type(e).__name__}")
    ex("UPDATE alerts SET delivered=? WHERE id=?", (",".join(out) or "logged-only", aid))
