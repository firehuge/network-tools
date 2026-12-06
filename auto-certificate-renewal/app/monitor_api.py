"""Optional read-only monitoring / integration API under /api/v1/monitor/ (off by default; see apitokens.py).

  GET /api/v1/monitor/summary   counts by status, expiry bucket and revocation result             (read:certs or read:metrics)
  GET /api/v1/monitor/certs     paginated, filterable certificates with days_remaining, status, device, customer, issuer, key type,
                                serial, fingerprint, not_after, last deploy/verify result, revocation result       (read:certs)
  GET /api/v1/monitor/health    scheduler alive, last run, failed renewals, central revocation check, version     (read:metrics)
  GET /api/v1/monitor/cmdb      flat export with stable IDs for ServiceNow cmdb_ci_certificate-style import (JSON or ?format=csv) (read:certs)
  GET /metrics (and /api/v1/monitor/metrics)  Prometheus text, or OpenMetrics with Accept: application/openmetrics-text or ?format=openmetrics (read:metrics)

Only the whitelisted fields below are ever returned: no private keys, vault blobs, device credentials, tokens or raw settings.
"""
from __future__ import annotations

import csv
import io
import json
import math

from fastapi import Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from . import certdata, monitor_metrics, version
from .apitokens import Denied, Tokens
from .reportfiles import guard
from .util import now

CERT_FIELDS = ("id", "stable_id", "name", "common_name", "sans", "enabled", "issuer", "issuer_kind", "key_type", "key_alg", "key_size", "serial", "fingerprint_sha256",
               "not_before", "not_after", "renew_at", "days_remaining", "status", "customer", "device_type", "manufacturer", "device", "devices", "fips",
               "last_issue_status", "last_issue_time", "last_deploy_status", "last_deploy_time", "last_verify_result", "revocation_status", "revocation_method",
               "revocation_reason", "revoked_at", "revocation_checked", "revocation_detail", "targets")
MAX_PER_PAGE = 500
CMDB_COLS = ["correlation_id", "name", "subject_common_name", "subject_dn", "issuer_common_name", "issuer_dn", "serial_number", "fingerprint", "thumb_print",
             "valid_from", "valid_to", "key_size", "key_type", "signature_algorithm", "status", "days_remaining", "subject_alternative_names", "installed_on",
             "customer", "manufacturer", "device_type", "fips_device", "last_deploy_status", "last_verify_result", "revocation_status", "revoked_on", "revocation_reason",
             "discovery_source", "last_updated"]
_CMDB_STATE = {"ok": "valid", "warning": "expiring", "critical": "expiring", "expired": "expired", "pending": "pending"}


def cert_view(r: dict) -> dict:
    return {k: r.get(k) for k in CERT_FIELDS}


def cmdb_row(r: dict) -> dict:
    """Stable ID = acr-cert-<id> (does not change when the certificate is renewed; the fingerprint does).
    Names follow ServiceNow's cmdb_ci_certificate / Discovery certificate fields (verify against your instance's dictionary before mapping)."""
    return {"correlation_id": r["stable_id"], "name": r["name"], "subject_common_name": r["common_name"], "subject_dn": r["subject_dn"],
            "issuer_common_name": r["issuer_cn"] or r["issuer"], "issuer_dn": r["issuer_dn"], "serial_number": r["serial"] or "", "fingerprint": r["fingerprint_sha256"] or "",
            "thumb_print": r["sha1_thumbprint"] or "", "valid_from": certdata.utc_glide(r["not_before"]), "valid_to": certdata.utc_glide(r["not_after"]),
            "key_size": r["key_size"] or "", "key_type": r["key_alg"] or r["key_type"], "signature_algorithm": r["signature_algorithm"], "status": _CMDB_STATE.get(r["status"], r["status"]),
            "days_remaining": r["days_remaining"] if r["days_remaining"] is not None else "", "subject_alternative_names": ", ".join(r["sans"]),
            "installed_on": ", ".join(r["devices"]), "customer": r["customer"], "manufacturer": ", ".join(r["manufacturers"]), "device_type": ", ".join(r["device_types"]),
            "fips_device": "true" if r["fips"] else "false", "last_deploy_status": r["last_deploy_status"] or "", "last_verify_result": r["last_verify_result"] or "",
            "revocation_status": r["revocation_status"] or "not checked", "revoked_on": certdata.utc_glide(r["revoked_at"]), "revocation_reason": r["revocation_reason"] or "",
            "discovery_source": "ACR Auto-Certificate-Renewal", "last_updated": certdata.utc_glide(r["issued"])}


def register(app, svc):
    tokens = Tokens(svc)
    db = svc.db

    def metrics_text() -> str:
        from . import metrics as _m
        return _m.render(db) + monitor_metrics.render(db, svc.cfg)

    @app.exception_handler(Denied)
    async def _denied(request, exc: Denied):
        return JSONResponse({"error": exc.message}, exc.status, headers={**exc.headers, "Cache-Control": "no-store"})

    def ip_of(request: Request) -> str:
        return request.client.host if request.client else ""

    def auth(request: Request, *scopes):
        return tokens.authenticate(request.headers.get("authorization", ""), scopes, ip_of(request), request.url.path)

    def params(request: Request):
        try:
            return certdata.parse_filters(request.query_params), None
        except ValueError as e:
            return None, JSONResponse({"error": str(e)}, 400)

    def thresholds(request: Request):
        try:
            w = int(request.query_params.get("warn_days", certdata.WARNING_DAYS))
            c = int(request.query_params.get("critical_days", certdata.CRITICAL_DAYS))
            return max(1, min(w, 3650)), max(0, min(c, 3650))
        except ValueError:
            return certdata.WARNING_DAYS, certdata.CRITICAL_DAYS

    @app.get("/api/v1/monitor/summary")
    def summary(request: Request):
        auth(request, "read:certs", "read:metrics")
        w, c = thresholds(request)
        return {"generated": now().isoformat(timespec="seconds"), **certdata.summary(certdata.collect(db, c, w)), "thresholds": {"warning_days": w, "critical_days": c}}

    @app.get("/api/v1/monitor/certs")
    def certs(request: Request):
        auth(request, "read:certs")
        f, err = params(request)
        if err:
            return err
        w, c = thresholds(request)
        rows = certdata.select(db, f, c, w)
        try:
            per = max(1, min(int(request.query_params.get("per_page", 100)), MAX_PER_PAGE))
            page = max(1, int(request.query_params.get("page", 1)))
        except ValueError:
            return JSONResponse({"error": "page and per_page must be whole numbers"}, 400)
        pages = max(1, math.ceil(len(rows) / per))
        return {"generated": now().isoformat(timespec="seconds"), "total": len(rows), "page": page, "per_page": per, "pages": pages,
                "items": [cert_view(r) for r in rows[(page - 1) * per: page * per]]}

    @app.get("/api/v1/monitor/health")
    def health(request: Request):
        auth(request, "read:metrics")
        sch = monitor_metrics.scheduler_state(svc.cfg)
        fails = {r["kind"]: r["n"] for r in db.q("SELECT kind, count(*) n FROM runs WHERE status='failed' GROUP BY kind")}
        f24 = db.q("SELECT count(*) n FROM runs WHERE status='failed' AND started > ?", ((now().replace(microsecond=0) - __import__("datetime").timedelta(hours=24)).isoformat(),), one=True)["n"]
        last = db.q("SELECT kind, status, started, error FROM runs WHERE status='failed' ORDER BY id DESC LIMIT 1", one=True)
        rv = db.q("SELECT max(checked) t, sum(status='revoked') revoked, sum(status IN ('unknown','error')) problems FROM revocation_status", one=True)
        from .revcheck import RevCheck
        rc = RevCheck(svc).config()
        ok = (sch["alive"] or not sch["enabled"]) and not (rv["revoked"] or 0)
        body = {"ok": bool(ok), "time": now().isoformat(timespec="seconds"), "version": version.VERSION, "scheduler": sch,
                "renewals": {"failed_total": fails.get("issue", 0), "failed_deploys_total": fails.get("deploy", 0), "failed_last_24h": f24,
                            "last_failure": last and {"kind": last["kind"], "at": last["started"], "error": (last["error"] or "")[:200]}},
                "revocation_check": {"enabled": rc["enabled"], "last_check": rv["t"], "revoked": rv["revoked"] or 0, "unknown_or_error": rv["problems"] or 0}}
        if request.query_params.get("strict") in ("1", "true", "yes") and not ok:
            return JSONResponse(body, 503)
        return body

    @app.get("/api/v1/monitor/cmdb")
    def cmdb(request: Request):
        auth(request, "read:certs")
        f, err = params(request)
        if err:
            return err
        rows = [cmdb_row(r) for r in certdata.select(db, f)]
        if request.query_params.get("format") == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(CMDB_COLS)
            for r in rows:
                w.writerow([guard(str(r[c])) for c in CMDB_COLS])
            return Response(buf.getvalue(), media_type="text/csv", headers={"Cache-Control": "no-store"})
        return {"result": rows, "count": len(rows), "generated": now().isoformat(timespec="seconds"),
                "note": "correlation_id is stable across renewals; fingerprint changes with each renewal"}

    def metrics_response(request: Request):
        om = request.query_params.get("format") == "openmetrics" or "application/openmetrics-text" in request.headers.get("accept", "")
        body = metrics_text()
        if om:
            return PlainTextResponse(monitor_metrics.to_openmetrics(body), media_type="application/openmetrics-text; version=1.0.0; charset=utf-8")
        return PlainTextResponse(body, media_type="text/plain; version=0.0.4")

    @app.get("/api/v1/monitor/metrics")
    def metrics_alias(request: Request):
        if not tokens.ip_allowed_for_metrics(ip_of(request)):
            auth(request, "read:metrics")
        return metrics_response(request)

    def metrics_authorized(request: Request) -> bool:
        """For the existing /metrics endpoint: a scoped read:metrics token, or (optional) an allowlisted source address, when the monitor API is on."""
        if not tokens.enabled():
            return False
        if tokens.ip_allowed_for_metrics(ip_of(request)):
            return True
        if request.headers.get("authorization", "").lower().startswith("bearer acrm_"):
            auth(request, "read:metrics")
            return True
        return False

    app.state.monitor_metrics_authorized = metrics_authorized
    app.state.monitor_metrics_response = metrics_response
    return tokens
