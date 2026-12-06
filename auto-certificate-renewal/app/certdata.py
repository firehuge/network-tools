"""One flat, secret-free record per managed certificate. The report mailer and the monitoring API both read this,
so they always agree on status, days remaining and filters.

Only public facts leave this module: names, issuer, key type, serial, SHA-256 fingerprint, validity dates, where it is
installed and the last deploy/verify result. Private keys, vault blobs, device credentials and raw settings are never
selected. `customer`, `device_type` and `manufacturer` use the 1.0 GUI inventory model when it is present
(`app/inventory.py`, devices.customer / devices.device_type) and fall back to adapter-kind defaults otherwise, so this
works on a database from before the GUI redesign.
"""
from __future__ import annotations

import functools
import json
from datetime import timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from . import integ_db
from .util import now, parse_iso

CRITICAL_DAYS = 7
WARNING_DAYS = 30
BUCKETS = (("expired", None), ("0-7", 7), ("8-14", 14), ("15-30", 30), ("31-60", 60), ("61-90", 90), (">90", None))
STATUSES = ("expired", "critical", "warning", "ok", "pending")

_MANUFACTURER = {
    "panos": "Palo Alto Networks", "strata-cloud-manager": "Palo Alto Networks", "fortigate": "Fortinet", "fortimanager": "Fortinet",
    "f5": "F5", "cisco-iosxe": "Cisco", "cisco-asa": "Cisco", "ftd": "Cisco", "cisco-aci": "Cisco", "pfsense": "Netgate", "vyos": "VyOS",
    "mikrotik": "MikroTik", "unifi": "Ubiquiti", "iis": "Microsoft", "junos-srx": "Juniper", "aruba-cx": "HPE Aruba", "netscaler": "Citrix",
    "checkpoint": "Check Point", "vcenter": "VMware", "esxi": "VMware", "netapp-ontap": "NetApp", "idrac": "Dell", "ilo": "HPE",
}
_TYPE = {
    "panos": "firewall", "strata-cloud-manager": "firewall", "fortigate": "firewall", "fortimanager": "firewall", "cisco-asa": "firewall",
    "ftd": "firewall", "pfsense": "firewall", "checkpoint": "firewall", "junos-srx": "firewall", "f5": "load balancer", "netscaler": "load balancer",
    "haproxy": "load balancer", "cisco-iosxe": "router/switch", "vyos": "router/switch", "mikrotik": "router/switch", "aruba-cx": "router/switch",
    "cisco-aci": "router/switch", "unifi": "router/switch", "iis": "server", "ssh-files": "server", "nginx": "server", "apache": "server",
    "tomcat": "server", "acr-self": "server", "kubernetes": "server", "vcenter": "hypervisor", "esxi": "hypervisor", "netapp-ontap": "storage", "idrac": "bmc", "ilo": "bmc",
    "simulated": "simulated",
}


def _vendor(kind: str) -> str:
    try:  # the 1.0 GUI catalog, when this branch is merged with it
        from . import inventory
        return inventory.vendor(kind).manufacturer
    except Exception:
        return _MANUFACTURER.get(kind, "Other")


def _dtype(kind: str, override: str | None) -> str:
    if override:
        return override
    try:
        from . import inventory
        return inventory.device_type(kind, None)
    except Exception:
        return _TYPE.get(kind, "other")


@functools.lru_cache(maxsize=2048)
def pem_facts(pem: str) -> dict:
    """Subject/issuer DN, key size and signature algorithm from a public certificate (cached by PEM text)."""
    try:
        c = x509.load_pem_x509_certificate(pem.encode())
    except Exception:
        return {}
    k = c.public_key()
    if isinstance(k, rsa.RSAPublicKey):
        kt, ks = "RSA", k.key_size
    elif isinstance(k, ec.EllipticCurvePublicKey):
        kt, ks = "EC " + k.curve.name, k.key_size
    elif isinstance(k, ed25519.Ed25519PublicKey):
        kt, ks = "Ed25519", 256
    else:
        kt, ks = type(k).__name__, 0
    try:
        sig = c.signature_hash_algorithm.name if c.signature_hash_algorithm else ""
        sigalg = f"{sig}With{'RSA' if kt == 'RSA' else 'ECDSA' if kt.startswith('EC') else kt}" if sig else c.signature_algorithm_oid._name
    except Exception:
        sigalg = ""

    def cn(name):
        v = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        return v[0].value if v else ""
    return {"subject_dn": c.subject.rfc4514_string(), "issuer_dn": c.issuer.rfc4514_string(), "issuer_cn": cn(c.issuer),
            "key_alg": kt, "key_size": ks, "signature_algorithm": sigalg,
            "sha1_thumbprint": c.fingerprint(hashes.SHA1()).hex().upper()}  # identifier only (Windows thumbprint)


def days_remaining(not_after: str | None) -> int | None:
    d = parse_iso(not_after) if not_after else None
    return None if d is None else int((d - now()).total_seconds() // 86400)


def classify(days: int | None, has_version: bool = True, critical: int = CRITICAL_DAYS, warning: int = WARNING_DAYS) -> str:
    if not has_version or days is None:
        return "pending"
    if days < 0:
        return "expired"
    return "critical" if days <= critical else "warning" if days <= warning else "ok"


def bucket(days: int | None) -> str:
    if days is None:
        return "unknown"
    if days < 0:
        return "expired"
    for name, hi in BUCKETS[1:-1]:
        if days <= hi:
            return name
    return ">90"


def _fips(kind, identity, settings) -> bool:
    try:
        from .fips_guidance import is_fips
        return bool(is_fips(identity, settings))
    except Exception:
        return False


def _cols(db, table):
    return {r["name"] for r in db.q(f"PRAGMA table_info({table})")}


def collect(db, critical: int = CRITICAL_DAYS, warning: int = WARNING_DAYS) -> list[dict]:
    """All managed certificates, newest version each, sorted by days remaining (soonest first, pending last)."""
    integ_db.ensure(db)
    rev = {r["version_id"]: r for r in db.q("SELECT * FROM revocation_status WHERE source='managed'")}
    dcols, ccols = _cols(db, "devices"), _cols(db, "certificates")
    dsel = "d.id did, d.name dname, d.kind dkind, d.settings dsettings, " + \
        ("d.customer dcust, " if "customer" in dcols else "NULL dcust, ") + ("d.device_type dtype, " if "device_type" in dcols else "NULL dtype, ")
    ident = {r["device_id"]: json.loads(r["identity"] or "{}") for r in db.q("SELECT device_id, identity FROM device_inventory")}
    targets: dict[int, list] = {}
    for t in db.q(f"SELECT t.id tid, t.cert_id, t.enabled, t.dry_run, t.last_status, t.last_run, t.deployed_version, t.binding, {dsel.rstrip(', ')} "
                  "FROM targets t JOIN devices d ON d.id=t.device_id ORDER BY t.id"):
        run = db.q("SELECT status, started, finished, steps FROM runs WHERE target_id=? AND kind='deploy' ORDER BY id DESC LIMIT 1", (t["tid"],), one=True)
        verify = "none"
        if run:
            try:
                steps = " ".join(json.loads(run["steps"] or "[]"))
            except ValueError:
                steps = ""
            verify = "ok" if "verify ok" in steps else "failed" if run["status"] == "failed" else "not verified" if run["status"] == "dry-run" else "unknown"
        st = json.loads(t["dsettings"] or "{}")
        targets.setdefault(t["cert_id"], []).append({
            "target_id": t["tid"], "device": t["dname"], "device_kind": t["dkind"], "enabled": bool(t["enabled"]), "dry_run": bool(t["dry_run"]),
            "deploy_status": t["last_status"] or "never", "deploy_time": t["last_run"], "deployed_version": t["deployed_version"],
            "verify_result": verify, "customer": t["dcust"], "device_type": _dtype(t["dkind"], t["dtype"]), "manufacturer": _vendor(t["dkind"]),
            "fips": _fips(t["dkind"], ident.get(t["did"]), st)})
    out = []
    csel = "c.customer ccust," if "customer" in ccols else "NULL ccust,"
    for c in db.q(f"SELECT c.id, c.name, c.common_name, c.sans, c.key_type, c.enabled, {csel} i.name issuer, i.kind ikind FROM certificates c "
                  "JOIN issuers i ON i.id=c.issuer_id ORDER BY c.name"):
        v = db.q("SELECT id, serial, sha256, not_before, not_after, renew_at, issued, cert_pem FROM cert_versions WHERE cert_id=? ORDER BY id DESC LIMIT 1",
                 (c["id"],), one=True)
        last_issue = db.q("SELECT status, started FROM runs WHERE cert_id=? AND kind='issue' ORDER BY id DESC LIMIT 1", (c["id"],), one=True)
        tg = targets.get(c["id"], [])
        days = days_remaining(v["not_after"]) if v else None
        facts = pem_facts(v["cert_pem"]) if v else {}
        last = max((t for t in tg if t["deploy_time"]), key=lambda t: t["deploy_time"], default=tg[0] if tg else None)
        customers = sorted({t["customer"] for t in tg if t["customer"]}) or [c["ccust"] or "Default"]
        out.append({
            "id": c["id"], "stable_id": f"acr-cert-{c['id']}", "name": c["name"], "common_name": c["common_name"], "sans": json.loads(c["sans"] or "[]"),
            "enabled": bool(c["enabled"]), "issuer": c["issuer"], "issuer_kind": c["ikind"], "issuer_cn": facts.get("issuer_cn", ""),
            "key_type": c["key_type"], "key_alg": facts.get("key_alg", ""), "key_size": facts.get("key_size", 0),
            "signature_algorithm": facts.get("signature_algorithm", ""), "subject_dn": facts.get("subject_dn", ""), "issuer_dn": facts.get("issuer_dn", ""),
            "serial": v["serial"] if v else None, "fingerprint_sha256": v["sha256"] if v else None, "sha1_thumbprint": facts.get("sha1_thumbprint"),
            "not_before": v["not_before"] if v else None, "not_after": v["not_after"] if v else None, "renew_at": v["renew_at"] if v else None,
            "issued": v["issued"] if v else None, "version_id": v["id"] if v else None,
            "days_remaining": days, "status": classify(days, bool(v), critical, warning), "bucket": bucket(days),
            "customer": customers[0], "customers": customers, "device_type": (tg[0]["device_type"] if tg else ""), "manufacturer": (tg[0]["manufacturer"] if tg else ""),
            "device": ", ".join(t["device"] for t in tg), "devices": [t["device"] for t in tg], "device_kinds": sorted({t["device_kind"] for t in tg}),
            "device_types": sorted({t["device_type"] for t in tg}), "manufacturers": sorted({t["manufacturer"] for t in tg}),
            "fips": any(t["fips"] for t in tg),
            "last_issue_status": last_issue["status"] if last_issue else None, "last_issue_time": last_issue["started"] if last_issue else None,
            "last_deploy_status": last["deploy_status"] if last else None, "last_deploy_time": last["deploy_time"] if last else None,
            "last_verify_result": last["verify_result"] if last else None,
            **_rev_fields(rev.get(v["id"]) if v else None, v),
            "targets": [{k: t[k] for k in ("target_id", "device", "device_kind", "enabled", "dry_run", "deploy_status", "deploy_time", "verify_result", "fips")}
                        for t in tg]})
    out.sort(key=lambda r: (r["days_remaining"] is None, r["days_remaining"] if r["days_remaining"] is not None else 0, r["name"]))
    return out


def _rev_fields(r, v) -> dict:
    """Latest central revocation result, only if it was for the newest version (an older version's result says nothing about this one)."""
    if not r or not v or r["version_id"] != v["id"]:
        return {"revocation_status": None, "revocation_method": None, "revocation_reason": None, "revoked_at": None, "revocation_checked": None,
                "revocation_next_update": None, "revocation_detail": None}
    return {"revocation_status": r["status"], "revocation_method": r["method"], "revocation_reason": r["reason"] or None, "revoked_at": r["revoked_at"],
            "revocation_checked": r["checked"], "revocation_next_update": r["next_update"], "revocation_detail": r["detail"]}


# ------------------------------------------------------------------------------------------------ filters
FILTER_KEYS = ("within", "status", "q", "customer", "device_type", "manufacturer", "issuer", "fips", "key_type", "device", "revocation")
REVOCATION_STATES = ("good", "revoked", "unknown", "error", "not checked")


def parse_filters(params) -> dict:
    """From a dict or query-string mapping; unknown keys are dropped, blanks ignored, `within` must be a whole number of days."""
    f = {}
    for k in FILTER_KEYS:
        v = params.get(k)
        if v is None or str(v).strip() == "":
            continue
        v = str(v).strip()[:120]
        if k == "within":
            if not v.lstrip("-").isdigit() or not -3650 <= int(v) <= 3650:
                raise ValueError("within must be a whole number of days")
            v = int(v)
        elif k == "fips":
            if v.lower() not in ("yes", "no", "true", "false", "1", "0", "on"):
                raise ValueError("fips must be yes or no")
            v = v.lower() in ("yes", "true", "1", "on")
        elif k == "status" and v not in STATUSES:
            raise ValueError(f"status must be one of {', '.join(STATUSES)}")
        elif k == "revocation" and v not in REVOCATION_STATES:
            raise ValueError(f"revocation must be one of {', '.join(REVOCATION_STATES)}")
        f[k] = v
    return f


def _ci(a, b) -> bool:
    return str(b).lower() in str(a or "").lower()


def matches(r: dict, f: dict) -> bool:
    if "within" in f and (r["days_remaining"] is None or r["days_remaining"] > f["within"]):
        return False
    if "status" in f and r["status"] != f["status"]:
        return False
    if "fips" in f and r["fips"] != f["fips"]:
        return False
    if "revocation" in f and (r.get("revocation_status") or "not checked") != f["revocation"]:
        return False
    if "customer" in f and f["customer"].lower() not in {c.lower() for c in r["customers"]}:
        return False
    if "device_type" in f and f["device_type"].lower() not in {c.lower() for c in r["device_types"]}:
        return False
    if "manufacturer" in f and f["manufacturer"].lower() not in {c.lower() for c in r["manufacturers"]}:
        return False
    if "issuer" in f and not (_ci(r["issuer"], f["issuer"]) or _ci(r["issuer_cn"], f["issuer"]) or _ci(r["issuer_kind"], f["issuer"])):
        return False
    if "key_type" in f and not (_ci(r["key_type"], f["key_type"]) or _ci(r["key_alg"], f["key_type"])):
        return False
    if "device" in f and not any(_ci(d, f["device"]) for d in r["devices"]):
        return False
    if "q" in f and not any(_ci(x, f["q"]) for x in [r["name"], r["common_name"], r["device"], r["issuer"], r["serial"], r["fingerprint_sha256"], *r["sans"]]):
        return False
    return True


def select(db, f: dict | None = None, critical: int = CRITICAL_DAYS, warning: int = WARNING_DAYS) -> list[dict]:
    f = f or {}
    return [r for r in collect(db, critical, warning) if matches(r, f)]


def summary(rows: list[dict]) -> dict:
    by_status = {s: 0 for s in STATUSES}
    by_bucket = {b: 0 for b, _ in BUCKETS}
    by_bucket["unknown"] = 0
    for r in rows:
        by_status[r["status"]] += 1
        by_bucket[r["bucket"]] += 1
    by_rev = {k: 0 for k in REVOCATION_STATES}
    for r in rows:
        by_rev[r.get("revocation_status") or "not checked"] = by_rev.get(r.get("revocation_status") or "not checked", 0) + 1
    return {"total": len(rows), "by_status": by_status, "by_revocation": by_rev, "by_expiry_bucket": by_bucket,
            "fips": sum(1 for r in rows if r["fips"]),
            "soonest": next(({"name": r["name"], "days_remaining": r["days_remaining"], "not_after": r["not_after"]} for r in rows if r["days_remaining"] is not None), None)}


def utc_glide(iso: str | None) -> str:
    """ServiceNow glide_date_time: 'YYYY-MM-DD HH:MM:SS' in UTC."""
    d = parse_iso(iso) if iso else None
    return d.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if d else ""
