"""Extra Prometheus/OpenMetrics families for monitoring tools, appended to /metrics. All values are public certificate facts.

  acr_cert_days_remaining{cert,cn,issuer,customer,device_type,manufacturer,status,fips}   whole days to notAfter (negative = expired)
  acr_certs_by_status{status}                                                               count per status
  acr_cert_revoked{cert,cn,issuer,customer,method,status}                                   1 revoked, 0 not (only where a central check has run)
  acr_cert_revocation_status{status}                                                        count per central revocation result
  acr_revocation_last_check_timestamp_seconds                                               newest central revocation check
  acr_renewal_failures_total / acr_deploy_failures_total                                    failed issue / deploy runs since the database was created
  acr_cert_last_deploy_ok{cert,device}                                                      1 when the last deploy to that device succeeded and verified
  acr_scheduler_alive                                                                       1 when the scheduler ran within 2 intervals (or is disabled elsewhere)
"""
from __future__ import annotations

import time
from datetime import datetime

from . import certdata, metrics as _m


def _esc(v) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def scheduler_state(cfg) -> dict:
    last, ok = _m.STATE["scheduler_last_run"], _m.STATE["scheduler_last_ok"]
    interval = int(getattr(cfg, "scheduler_interval_s", 3600) or 3600)
    enabled = bool(getattr(cfg, "scheduler_enabled", True))
    alive = enabled and last > 0 and time.time() - last < 2 * interval + 60
    return {"enabled": enabled, "alive": bool(alive), "interval_s": interval,
            "last_run": datetime.utcfromtimestamp(last).isoformat(timespec="seconds") + "Z" if last else None,
            "last_ok": datetime.utcfromtimestamp(ok).isoformat(timespec="seconds") + "Z" if ok else None}


def render(db, cfg=None) -> str:
    lines = []

    def m(name, help_, typ, samples):
        lines.append(f"# HELP {name} {help_}")
        lines.append(f"# TYPE {name} {typ}")
        for labels, v in samples:
            lab = ",".join(f'{k}="{_esc(x)}"' for k, x in labels.items())
            lines.append(f"{name}{{{lab}}} {v}" if lab else f"{name} {v}")

    rows = certdata.collect(db)
    s = certdata.summary(rows)
    m("acr_cert_days_remaining", "whole days until notAfter of the newest version (negative = expired)", "gauge",
      [({"cert": r["name"], "cn": r["common_name"], "issuer": r["issuer"], "customer": r["customer"], "device_type": r["device_type"],
         "manufacturer": r["manufacturer"], "status": r["status"], "fips": "true" if r["fips"] else "false"}, r["days_remaining"])
       for r in rows if r["days_remaining"] is not None])
    m("acr_certs_by_status", "managed certificates per status (ok, warning, critical, expired, pending)", "gauge", [({"status": k}, v) for k, v in s["by_status"].items()])
    m("acr_cert_revoked", "1 when the central revocation check says the certificate is revoked, 0 otherwise (only certificates that have been checked)", "gauge",
      [({"cert": r["name"], "cn": r["common_name"], "issuer": r["issuer"], "customer": r["customer"], "method": r["revocation_method"] or "", "status": r["revocation_status"]},
        1 if r["revocation_status"] == "revoked" else 0) for r in rows if r.get("revocation_status")])
    m("acr_cert_revocation_status", "managed certificates per central revocation result (good, revoked, unknown, error, not checked)", "gauge",
      [({"status": k}, v) for k, v in s["by_revocation"].items()])
    last = db.q("SELECT max(checked) t FROM revocation_status", one=True)
    ts = 0
    if last and last["t"]:
        try:
            ts = int(datetime.fromisoformat(last["t"]).timestamp())
        except ValueError:
            pass
    m("acr_revocation_last_check_timestamp_seconds", "newest central revocation check (0 = never)", "gauge", [({}, ts)])
    f = db.q("SELECT kind, count(*) n FROM runs WHERE status='failed' GROUP BY kind")
    fk = {r["kind"]: r["n"] for r in f}
    m("acr_renewal_failures_total", "failed issue (renewal) runs", "counter", [({}, fk.get("issue", 0))])
    m("acr_deploy_failures_total", "failed deploy runs", "counter", [({}, fk.get("deploy", 0))])
    m("acr_cert_last_deploy_ok", "1 when the last deploy to the device succeeded and the service presents the new certificate", "gauge",
      [({"cert": r["name"], "device": t["device"]}, 1 if t["deploy_status"] == "ok" and t["verify_result"] in ("ok", "none") else 0)
       for r in rows for t in r["targets"] if t["enabled"] and not t["dry_run"] and t["deploy_status"] != "never"])
    st = scheduler_state(cfg) if cfg is not None else {"alive": False}
    m("acr_scheduler_alive", "1 when the scheduler ran within two intervals", "gauge", [({}, 1 if st["alive"] else 0)])
    return "\n".join(lines) + "\n"


def to_openmetrics(text: str) -> str:
    """Prometheus text 0.0.4 -> OpenMetrics 1.0: counter families lose the _total suffix in HELP/TYPE, and the body ends with # EOF."""
    out = []
    for ln in text.splitlines():
        if ln.startswith(("# HELP ", "# TYPE ")):
            parts = ln.split(" ", 3)
            if len(parts) >= 3 and parts[2].endswith("_total") and (ln.startswith("# HELP ") or ln.endswith(" counter")):
                parts[2] = parts[2][:-6]
                ln = " ".join(parts)
        out.append(ln)
    return "\n".join(out) + "\n# EOF\n"
