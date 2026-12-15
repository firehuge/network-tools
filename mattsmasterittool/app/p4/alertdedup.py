"""One-time, idempotent cleanup for the pre-0.37.0 alert repeat bug.

Before 0.37.0, background alerts (contract RENEWAL, asset EOL, ...) on a single-team install were inserted with no owner and
moved into the default organization a moment later, so the 1-hour duplicate check in alerts.fire() never matched and the same
alert was recorded (and emailed) on every scheduler tick. migrate() collapses each run of identical OPEN alerts (same kind,
message and owner, NULL owner counted as the single-team default org) into the earliest one. Alerts someone touched (linked
ticket/change, acknowledged, assigned, notes) or that a certificate monitor points at are never removed. One summary line goes
into the tamper-evident audit log; existing audit rows are never touched. Running it again finds nothing to do."""
import logging
from ..db import conn, now
from .. import alerts as _alerts

log = logging.getLogger("mmit.alertdedup")
STATEFUL = ("DEVICE_DOWN", "DEVICE_RECOVERED")   # every outage/recovery is its own event, never collapsed

def _ids(c, sql):
    try: return {r[0] for r in c.execute(sql) if r[0] is not None}
    except Exception: return set()

def collapse(who="system"):
    """-> (removed, groups, per_kind). Safe to call any time."""
    did = _alerts.single_team_org()
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(alerts)")}
        if not {"org_id", "resolved_ts"} <= cols: return 0, 0, {}
        touched = [x for x in ("ticket_id", "acked_by", "assigned_to") if x in cols]
        keep = _ids(c, "SELECT alert_id FROM tickets") | _ids(c, "SELECT alert_id FROM changes") | _ids(c, "SELECT mon_alert_id FROM certs") | _ids(c, "SELECT local_id FROM sn_links WHERE kind='incident'")
        groups = c.execute(
            "SELECT kind, message, IFNULL(org_id, ?) AS o, MIN(id), COUNT(*), MIN(ts), MAX(ts) FROM alerts WHERE resolved_ts IS NULL "
            f"AND kind NOT IN ({','.join('?' * len(STATEFUL))}) GROUP BY kind, message, o HAVING COUNT(*) > 1",
            (did if did is not None else -1, *STATEFUL)).fetchall()
        removed, per = 0, {}
        for kind, msg, o, first, n, t0, t1 in groups:
            oc, oa = ("(org_id=? OR org_id IS NULL)", (o,)) if (did is not None and o == did) else (("org_id IS NULL", ()) if o == -1 else ("org_id=?", (o,)))
            extra = "".join(f" AND {x} IS NULL" for x in touched) + (" AND (notes IS NULL OR notes='')" if "notes" in cols else "")
            cand = [r[0] for r in c.execute(f"SELECT id FROM alerts WHERE resolved_ts IS NULL AND kind=? AND message=? AND {oc} AND id != ?{extra}",
                                            (kind, msg, *oa, first)) if r[0] not in keep]
            for i in range(0, len(cand), 500):
                chunk = cand[i:i + 500]; c.execute(f"DELETE FROM alerts WHERE id IN ({','.join('?' * len(chunk))})", chunk)
            if not cand: continue
            removed += len(cand); per[kind] = per.get(kind, 0) + len(cand)
            if "notes" in cols:
                c.execute("UPDATE alerts SET notes=? WHERE id=? AND (notes IS NULL OR notes='')",
                          (f"Repeated {len(cand)} more time(s) between {t0} and {t1}; the repeats were collapsed into this alert by the 0.37.0 cleanup.", first))
        if removed:
            summary = ", ".join(f"{k}: {v}" for k, v in sorted(per.items()))
            c.execute("INSERT INTO audit(ts, who, action) VALUES(?,?,?)",
                      (now(), who, f"Alert cleanup (0.37.0 repeat-alert fix): removed {removed} duplicate open alert(s), kept the earliest of each ({summary})"))
    if removed: log.warning("collapsed %s duplicate open alerts (%s)", removed, per)
    return removed, len([g for g in groups]), per

def migrate():
    try: collapse()
    except Exception: log.exception("alert duplicate cleanup failed (alerts left as they were)")
