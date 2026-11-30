"""Prometheus metrics (text exposition format 0.0.4) for /metrics. Alert rules: deploy/prometheus/acr-alerts.yml."""
import json
import time
from datetime import datetime

from . import ha

STATE = {"scheduler_last_run": 0.0, "scheduler_last_ok": 0.0, "scheduler_errors": 0}


def _esc(v) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def _ts(s):
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp()
    except Exception:
        return None


def render(db) -> str:
    lines, now = [], time.time()

    def m(name, help_, typ, samples):
        lines.append(f"# HELP {name} {help_}"); lines.append(f"# TYPE {name} {typ}")
        for labels, v in samples:
            lab = ",".join(f'{k}="{_esc(x)}"' for k, x in labels.items())
            lines.append(f"{name}{{{lab}}} {v}" if lab else f"{name} {v}")

    certs = db.q("""SELECT c.id, c.name, c.common_name, c.enabled, i.name issuer, i.kind ikind,
                    (SELECT v.not_after FROM cert_versions v WHERE v.cert_id=c.id ORDER BY v.id DESC LIMIT 1) na,
                    (SELECT v.renew_at FROM cert_versions v WHERE v.cert_id=c.id ORDER BY v.id DESC LIMIT 1) ra,
                    (SELECT v.id FROM cert_versions v WHERE v.cert_id=c.id ORDER BY v.id DESC LIMIT 1) vid
                    FROM certificates c JOIN issuers i ON i.id=c.issuer_id""")
    exp, ren = [], []
    for c in certs:
        lab = {"cert": c["name"], "cn": c["common_name"], "issuer": c["issuer"], "issuer_kind": c["ikind"], "enabled": c["enabled"]}
        if _ts(c["na"]):
            exp.append((lab, int(_ts(c["na"]))))
        if _ts(c["ra"]):
            ren.append((lab, int(_ts(c["ra"]))))
    m("acr_certificate_expiry_timestamp_seconds", "notAfter of the newest version of each managed certificate", "gauge", exp)
    m("acr_certificate_renew_at_timestamp_seconds", "planned renewal time (ARI window or 2/3 of lifetime)", "gauge", ren)
    latest = {c["id"]: c["vid"] for c in certs}
    tg = db.q("""SELECT t.id, t.enabled, t.dry_run, t.last_status, t.last_run, t.deployed_version, t.cert_id, c.name cname, d.name dname, d.kind,
                 (SELECT v.not_after FROM cert_versions v WHERE v.id=t.deployed_version) dna
                 FROM targets t JOIN certificates c ON c.id=t.cert_id JOIN devices d ON d.id=t.device_id""")
    st, cur, dexp = [], [], []
    for t in tg:
        lab = {"target": t["id"], "cert": t["cname"], "device": t["dname"], "kind": t["kind"]}
        if not t["enabled"]:
            continue
        st.append(({**lab, "status": t["last_status"] or "never"}, 1))
        cur.append((lab, 1 if t["deployed_version"] and t["deployed_version"] == latest.get(t["cert_id"]) else 0))
        if _ts(t["dna"]):
            dexp.append((lab, int(_ts(t["dna"]))))
    m("acr_target_last_status", "last deploy status per enabled binding (value 1, status in the label)", "gauge", st)
    m("acr_target_deployed_is_latest", "1 when the binding has the newest certificate version deployed", "gauge", cur)
    m("acr_target_deployed_expiry_timestamp_seconds", "notAfter of the version deployed on each binding", "gauge", dexp)
    inv = db.q("SELECT d.name, d.kind, i.ts, i.error FROM devices d LEFT JOIN device_inventory i ON i.device_id=d.id")
    m("acr_device_inventory_age_seconds", "seconds since the last device inventory", "gauge",
      [({"device": r["name"], "kind": r["kind"]}, int(now - _ts(r["ts"]))) for r in inv if _ts(r["ts"])])
    m("acr_device_inventory_error", "1 when the last inventory of the device failed", "gauge",
      [({"device": r["name"], "kind": r["kind"]}, 1 if r["error"] else 0) for r in inv if r["ts"]])
    runs = db.q("SELECT kind, status, count(*) n FROM runs GROUP BY kind, status")
    m("acr_runs_total", "issue/deploy runs recorded, by kind and status", "counter", [({"kind": r["kind"], "status": r["status"]}, r["n"]) for r in runs])
    fails = db.q("SELECT count(*) n FROM runs WHERE status='failed' AND started > ?", (datetime.utcfromtimestamp(now - 86400).isoformat(),), one=True)
    m("acr_runs_failed_24h", "failed runs in the last 24 h", "gauge", [({}, fails["n"] if fails else 0)])
    try:
        unm = db.q("SELECT count(*) n FROM discovered_endpoints WHERE managed=0", one=True)
        m("acr_discovered_unmanaged_endpoints", "TLS endpoints found by the network scan whose certificate ACR does not manage", "gauge", [({}, unm["n"])])
        dexp2 = db.q("SELECT host, port, sni, subject, not_after FROM discovered_endpoints WHERE managed=0")
        m("acr_discovered_expiry_timestamp_seconds", "notAfter of certificates found by the network scan (unmanaged only)", "gauge",
          [({"host": r["host"], "port": r["port"], "sni": r["sni"] or "", "subject": r["subject"]}, int(_ts(r["not_after"]))) for r in dexp2 if _ts(r["not_after"])])
    except Exception:
        pass
    try:
        ct = db.q("SELECT count(*) n FROM ct_entries WHERE known=0 AND acknowledged=0", one=True)
        m("acr_ct_unknown_certificates", "certificates in CT logs for watched domains that ACR did not issue (unacknowledged)", "gauge", [({}, ct["n"])])
    except Exception:
        pass
    try:
        rv = db.q("SELECT status, count(*) n FROM revocation_checks GROUP BY status")
        m("acr_revocation_status", "latest OCSP/CRL check results by status", "gauge", [({"status": r["status"]}, r["n"]) for r in rv])
    except Exception:
        pass
    m("acr_scheduler_last_run_timestamp_seconds", "last scheduler pass", "gauge", [({}, int(STATE["scheduler_last_run"]))])
    m("acr_scheduler_last_success_timestamp_seconds", "last scheduler pass without errors", "gauge", [({}, int(STATE["scheduler_last_ok"]))])
    b = ha.last_backup()
    if b.get("db"):
        m("acr_backup_last_age_seconds", "age of the newest encrypted backup file", "gauge",
          [({"part": k}, b[k]["age_s"]) for k in ("db", "key") if b.get(k)])
    m("acr_ha_role", "this node's HA role", "gauge", [({"role": ha.role()}, 1)])
    m("acr_up", "ACR is serving", "gauge", [({}, 1)])
    return "\n".join(lines) + "\n"
