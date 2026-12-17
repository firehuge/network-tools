import json, os, smtplib, httpx, threading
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

def single_team_org():
    """The org that p4.tenancy.ensure_default_org() moves org-less records into on a single-team install, else None.
    Mirrors its switch exactly (opt-out setting, e2e off, exactly one org which is the auto-created default)."""
    if os.environ.get("MMIT_E2E"): return None
    try:
        st = {r[0]: r[1] for r in _raw("SELECT k, v FROM settings WHERE k IN ('single_team_auto','default_org_id')")[0]}
        if st.get("single_team_auto") == "0" or not str(st.get("default_org_id") or "").isdigit(): return None
        orgs = _raw("SELECT id FROM orgs LIMIT 2")[0]
        did = int(st["default_org_id"])
        return did if len(orgs) == 1 and orgs[0][0] == did else None
    except Exception:
        return None

def _raw(sql, args=()):
    from . import db as _db
    with _db.conn() as c:
        cur = c.execute(sql, args); return cur.fetchall(), cur.lastrowid

# Non-urgent, condition-based reminders re-checked on every scheduler tick: one alert/email per identical message per day
# (urgent kinds such as P1, DEVICE_DOWN, IPSEC_TUNNEL_DOWN keep the 1-hour window). Milestone schedules (p4/milestones.py, 0.39) replace EOL / RENEWAL / LICENSE expiry here while their schedule is on.
DAILY_KINDS = {"BUDGET_FORECAST", "BUDGET_OVERRUN", "CAPTURE_DUE", "CERT_WEAK", "EOL", "EVIDENCE_SIGNOFF_EXPIRED", "EVIDENCE_STALE", "KEV", "LICENSE", "PROFILE_DEVIATION_EXPIRED", "REMINDER_DIGEST", "RENEWAL", "TRAP_V2C_ENABLED", "pam-rotation"}

def fire(kind, severity, message, org_id=None, asset_id=None, dedupe_key=None):
    """Record an alert (owned by org_id / owner_org()) and deliver it to the platform-managed MSP-wide
    sinks (settings webhook / Splunk HEC / SMTP — only a global admin can configure these).
    Tenant-owned webhooks are fed by tenancy.emit with the same owner (subtree match only).
    Returns the owner org id (None = platform-owned)."""
    oid = owner_org(org_id)
    # Single-team installs: background jobs have no tenant scope (oid None), and ensure_default_org() later moves NULL-owned
    # alerts into the default org. Owning the alert by that org at insert, and treating NULL as the same owner in the
    # duplicate check, keeps the 1-hour suppression working (before 0.37.0 the check never matched and repeats fired every tick).
    st = single_team_org()
    if oid is None and st is not None: oid = st
    if (kind == "DEVICE_DOWN" and asset_id) or kind == "DEVICE_RECOVERED": rows = []   # monitor fires these only on a state change: every outage/recovery is its own alert
    elif dedupe_key:
        # stable key (no volatile fields such as uptime); alerts stored before the key existed still match on the message
        try:
            rows, _ = _raw("SELECT 1 FROM alerts WHERE kind=? AND (dedupe_key=? OR (dedupe_key IS NULL AND message=?)) AND (org_id IS ? OR (? IS NOT NULL AND org_id IS NULL)) AND ts > datetime('now','localtime',?) LIMIT 1",
                           (kind, dedupe_key, message, oid, st if (st is not None and oid == st) else None, "-1 day" if kind in DAILY_KINDS else "-1 hour"))
        except Exception:
            rows, _ = _raw("SELECT 1 FROM alerts WHERE kind=? AND message=? AND (org_id IS ? OR (? IS NOT NULL AND org_id IS NULL)) AND ts > datetime('now','localtime',?) LIMIT 1",
                           (kind, message, oid, st if (st is not None and oid == st) else None, "-1 day" if kind in DAILY_KINDS else "-1 hour"))
    else: rows, _ = _raw("SELECT 1 FROM alerts WHERE kind=? AND message=? AND (org_id IS ? OR (? IS NOT NULL AND org_id IS NULL)) AND ts > datetime('now','localtime',?) LIMIT 1",
                         (kind, message, oid, st if (st is not None and oid == st) else None, "-1 day" if kind in DAILY_KINDS else "-1 hour"))
    if rows: return oid
    if dedupe_key:
        try:
            _, aid = _raw("INSERT INTO alerts(ts,kind,severity,message,delivered,org_id,asset_id,dedupe_key) VALUES(?,?,?,?,?,?,?,?)", (now(), kind, severity, message, "pending", oid, asset_id, dedupe_key))
            threading.Thread(target=_deliver, args=(aid, kind, severity, message, oid), daemon=True).start()
            return oid
        except Exception: pass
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
                       headers={"Authorization": "Splunk " + s["splunk_hec_token"]}, timeout=5, verify=(s.get("splunk_hec_verify") or "1") != "0"); out.append("splunk")   # certificate verification on unless an administrator turned it off (audited)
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
