"""Certificate & TLS Lifecycle / Weak-Cipher Monitor (N-09).

Correlates collected host and network-device certificates and TLS profiles across:
  - Local / PEM certificates (`certs` table and embedded X.509 PEM blocks)
  - Palo Alto PAN-OS (XML/set `<certificate>` and `<ssl-tls-service-profile>`)
  - Fortinet FortiGate (`config vpn certificate local`, `ssl-ssh-profile`, `system global`)
  - Juniper Junos (`security pki local-certificate` / `ca-certificate`, SSL termination)
  - F5 BIG-IP TMOS (`sys file ssl-cert`, `ltm profile client-ssl` / `server-ssl`)

Deterministically flags:
  - expired          certificate not_after is in the past (critical)
  - expiring_14d     expires within 14 days (critical)
  - expiring_30d     expires within 30 days (high)
  - expiring_90d     expires within 90 days (medium)
  - weak_key         RSA < 2048 bits, EC < 256 bits, or DSA (high)
  - weak_sig         SHA-1 or MD5 signature algorithm (high)
  - weak_tls         SSLv3, TLS 1.0/1.1, strong-crypto disabled, or weak ciphers (high)
  - self_signed      subject equals issuer on leaf/device certificate (medium)

Includes org-scoped renewal milestone hooks (`cert_renewal_milestones`), strict-CSP
`/security/cert-radar` UI, formula-safe `.csv`/`.json` exports, and
`GET /api/v1/security/cert-radar`.
"""
from __future__ import annotations

import csv
import datetime as _dt
import hashlib
import io
import base64
import json
import re
from typing import Any, Optional
import xml.etree.ElementTree as _ET

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from ..db import conn as db, now
from ..main import audit, render, require, user
from . import apiq
from . import rule_hygiene as RHYG
from . import tenancy as ten
from .apiq import ApiError

router = APIRouter()

READ_ROLES = ("Network", "ISSO", "Auditor", "Server")
WRITE_ROLES = ("Network", "ISSO", "Server")

SOURCES: dict[str, str] = {
    "f5": "F5 BIG-IP",
    "pfsense": "pfSense",
    "fortigate": "Fortinet FortiGate",
    "junos": "Juniper Junos",
    "local": "Local / PEM",
    "panos": "Palo Alto PAN-OS",
    "ct_log": "Certificate Transparency (CT)",
}
VALID_SOURCES = frozenset(SOURCES.keys())

FLAG_LABELS: dict[str, str] = {
    "expired": "Expired",
    "expiring_14d": "Expiring <= 14d",
    "expiring_30d": "Expiring <= 30d",
    "expiring_90d": "Expiring <= 90d",
    "self_signed": "Self-signed",
    "shadow_cert": "Shadow cert (untracked in CMDB)",
    "weak_key": "Weak key (<2048 RSA / <256 EC)",
    "weak_sig": "Weak signature (SHA-1 / MD5)",
    "weak_tls": "Weak TLS / cipher",
}
VALID_FLAGS = frozenset(FLAG_LABELS.keys())

SEVERITIES = ("critical", "high", "medium", "low", "info")
VALID_SEVERITIES = frozenset(SEVERITIES)
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

MILESTONE_STATUSES = ("planned", "csr_generated", "issued", "deployed", "verified")
VALID_MILESTONE_STATUSES = frozenset(MILESTONE_STATUSES)

_PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----")
_WEAK_SIG_RE = re.compile(r"(?:md2|md4|md5|sha-?1(?!\d))", re.I)
_WEAK_CIPHER_RE = re.compile(
    r"\b(?:rc4|3des|des-cbc|des\b|export|exp-|null|anull|enull|anon|md5|sslv2|sslv3|ssl3|tls1-0|tls1_0|tlsv1(?:\.0)?(?!\.\d)|tls1-1|tls1_1|tlsv1\.1|tls11)\b",
    re.I,
)

COLS_CERT_RADAR = (
    ("cert_key", "Deterministic certificate or TLS profile identifier"),
    ("org_id", "Organization ID"),
    ("asset_id", "Associated asset ID (0 if standalone)"),
    ("device_name", "Host or network device name"),
    ("source", "Certificate source: local, panos, fortigate, junos, f5"),
    ("source_label", "Human-readable source label"),
    ("cert_name", "Certificate common name, record name, or TLS profile name"),
    ("item_kind", "Item kind: certificate or tls_profile"),
    ("subject", "X.509 certificate subject"),
    ("issuer", "X.509 certificate issuer"),
    ("key_type", "Public key algorithm (RSA, EC, Ed25519, DSA)"),
    ("key_size", "Public key size in bits (0 if unknown or TLS profile)"),
    ("sig_alg", "Signature algorithm or TLS protocol/cipher summary"),
    ("not_after", "Certificate expiration timestamp (UTC ISO-8601)"),
    ("days_remaining", "Days until expiration (negative if expired, null if N/A)"),
    ("expiry_bucket", "Lifecycle bucket: expired, expiring_14d, expiring_30d, expiring_90d, healthy, unknown"),
    ("flags", "Comma-separated risk flags"),
    ("severity", "Highest risk severity: critical, high, medium, low, info"),
    ("milestone_status", "Renewal milestone status if scheduled"),
    ("milestone_target_date", "Planned renewal target date (YYYY-MM-DD)"),
    ("milestone_owner", "Renewal milestone owner"),
    ("milestone_ticket", "Linked change ticket or reference"),
    ("detail", "Human-readable risk summary"),
)
KEEP_CERT_RADAR = frozenset(c[0] for c in COLS_CERT_RADAR)


def migrate() -> None:
    if "cert_renewal_milestones" not in ten.ORG_TABLES:
        ten.ORG_TABLES.append("cert_renewal_milestones")
    if "cert_ct_discoveries" not in ten.ORG_TABLES:
        ten.ORG_TABLES.append("cert_ct_discoveries")
    with db() as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS cert_renewal_milestones (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                org_id INTEGER NOT NULL,
                cert_key TEXT NOT NULL,
                cert_name TEXT NOT NULL DEFAULT '',
                device_name TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'planned',
                target_date TEXT NOT NULL DEFAULT '',
                owner TEXT NOT NULL DEFAULT '',
                ticket_ref TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                updated_by TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL,
                UNIQUE(org_id, cert_key)
            )
        """)
        c.execute("CREATE INDEX IF NOT EXISTS idx_cert_ms_org ON cert_renewal_milestones(org_id, status)")
        c.execute("""
            CREATE TABLE IF NOT EXISTS cert_ct_discoveries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                org_id INTEGER NOT NULL,
                domain TEXT NOT NULL,
                cert_sha256 TEXT NOT NULL,
                common_name TEXT NOT NULL DEFAULT '',
                dns_names_json TEXT NOT NULL DEFAULT '[]',
                issuer TEXT NOT NULL DEFAULT '',
                not_before TEXT NOT NULL DEFAULT '',
                not_after TEXT NOT NULL DEFAULT '',
                provider TEXT NOT NULL DEFAULT 'certspotter',
                tracked_in_cmdb INTEGER NOT NULL DEFAULT 0,
                discovered_at TEXT NOT NULL,
                UNIQUE(org_id, cert_sha256)
            )
        """)
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_cert_ct_org_domain ON cert_ct_discoveries(org_id, domain)"
        )


# ------------------------------------------------------------------ time & x509 helpers

def _utc_now(as_of: Optional[_dt.datetime] = None) -> _dt.datetime:
    if as_of is not None:
        return as_of if as_of.tzinfo else as_of.replace(tzinfo=_dt.timezone.utc)
    return _dt.datetime.now(_dt.timezone.utc)


def _parse_dt(val: Optional[str]) -> Optional[_dt.datetime]:
    if not val:
        return None
    s = str(val).strip()
    if not s:
        return None
    # Handle trailing Z or common ISO / ASN.1 / vendor formats
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = _dt.datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=_dt.timezone.utc)
    except ValueError:
        pass
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
        "%b %d %H:%M:%S %Y GMT",
        "%b %d %H:%M:%S %Y",
        "%Y/%m/%d %H:%M:%S",
        "%Y/%m/%d",
    ):
        try:
            return _dt.datetime.strptime(s, fmt).replace(tzinfo=_dt.timezone.utc)
        except ValueError:
            continue
    return None


def _make_cert_key(source: str, device_name: str, item_kind: str, cert_name: str) -> str:
    raw = f"{source}|{device_name}|{item_kind}|{cert_name}".lower().encode("utf-8")
    return "cr-" + hashlib.sha256(raw).hexdigest()[:12]


def _classify_item(
    *,
    source: str,
    device_name: str,
    cert_name: str,
    item_kind: str = "certificate",
    org_id: int = 1,
    asset_id: int = 0,
    subject: str = "",
    issuer: str = "",
    key_type: str = "",
    key_size: int = 0,
    sig_alg: str = "",
    not_after: Optional[_dt.datetime] = None,
    weak_tls_reason: str = "",
    as_of: Optional[_dt.datetime] = None,
) -> dict[str, Any]:
    ref_now = _utc_now(as_of)
    flags: list[str] = []
    reasons: list[str] = []
    days_remaining: Optional[int] = None
    expiry_bucket = "unknown"

    if not_after is not None:
        delta = not_after - ref_now
        days_remaining = int(delta.total_seconds() // 86400)
        if delta.total_seconds() < 0:
            expiry_bucket = "expired"
            flags.append("expired")
            reasons.append(f"Expired {abs(days_remaining)}d ago ({not_after.date().isoformat()})")
        elif days_remaining <= 14:
            expiry_bucket = "expiring_14d"
            flags.append("expiring_14d")
            reasons.append(f"Expires in {days_remaining}d (<= 14d critical window)")
        elif days_remaining <= 30:
            expiry_bucket = "expiring_30d"
            flags.append("expiring_30d")
            reasons.append(f"Expires in {days_remaining}d (<= 30d window)")
        elif days_remaining <= 90:
            expiry_bucket = "expiring_90d"
            flags.append("expiring_90d")
            reasons.append(f"Expires in {days_remaining}d (<= 90d window)")
        else:
            expiry_bucket = "healthy"

    kt = (key_type or "").strip().upper()
    ks = int(key_size or 0)
    if kt == "DSA":
        flags.append("weak_key")
        reasons.append("Deprecated DSA key")
    elif kt == "RSA" and 0 < ks < 2048:
        flags.append("weak_key")
        reasons.append(f"Weak RSA-{ks} key (< 2048 bits)")
    elif kt in ("EC", "ECDSA") and 0 < ks < 256:
        flags.append("weak_key")
        reasons.append(f"Weak EC-{ks} key (< 256 bits)")

    sa = (sig_alg or "").strip()
    if sa and _WEAK_SIG_RE.search(sa):
        flags.append("weak_sig")
        reasons.append(f"Weak signature algorithm ({sa})")

    if weak_tls_reason:
        flags.append("weak_tls")
        reasons.append(weak_tls_reason)

    subj_clean = (subject or "").strip()
    iss_clean = (issuer or "").strip()
    if item_kind == "certificate" and subj_clean and iss_clean and subj_clean.lower() == iss_clean.lower():
        flags.append("self_signed")
        reasons.append("Self-signed certificate (subject matches issuer)")

    # Highest severity
    if "expired" in flags or "expiring_14d" in flags:
        sev = "critical"
    elif any(f in flags for f in ("expiring_30d", "weak_key", "weak_sig", "weak_tls")):
        sev = "high"
    elif any(f in flags for f in ("expiring_90d", "self_signed")):
        sev = "medium"
    else:
        sev = "info"

    src = source if source in VALID_SOURCES else "local"
    return {
        "cert_key": _make_cert_key(src, device_name, item_kind, cert_name),
        "org_id": int(org_id),
        "asset_id": int(asset_id),
        "device_name": str(device_name or "host"),
        "source": src,
        "source_label": SOURCES.get(src, src),
        "cert_name": str(cert_name or subj_clean or "unnamed"),
        "item_kind": item_kind,
        "subject": subj_clean,
        "issuer": iss_clean,
        "key_type": kt,
        "key_size": ks,
        "sig_alg": sa,
        "not_after": not_after.isoformat() if not_after else "",
        "days_remaining": days_remaining,
        "expiry_bucket": expiry_bucket,
        "flags": ",".join(flags),
        "flags_list": flags,
        "severity": sev,
        "milestone_status": "",
        "milestone_target_date": "",
        "milestone_owner": "",
        "milestone_ticket": "",
        "detail": "; ".join(reasons) if reasons else "Healthy certificate / TLS posture.",
    }


def parse_pem_certificate(
    pem_text: str,
    *,
    source: str = "local",
    device_name: str = "host",
    cert_name: str = "",
    org_id: int = 1,
    asset_id: int = 0,
    as_of: Optional[_dt.datetime] = None,
) -> Optional[dict[str, Any]]:
    """Parse an X.509 PEM certificate offline via cryptography.x509."""
    try:
        cert = x509.load_pem_x509_certificate(pem_text.encode("utf-8"))
    except Exception:
        return None

    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    cn_attrs = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    cn = str(cn_attrs[0].value) if cn_attrs else ""
    name = cert_name.strip() or cn or subject[:64] or "pem-cert"

    pub = cert.public_key()
    key_type = ""
    key_size = 0
    if isinstance(pub, rsa.RSAPublicKey):
        key_type, key_size = "RSA", int(pub.key_size)
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key_type, key_size = "EC", int(pub.key_size)
    elif isinstance(pub, dsa.DSAPublicKey):
        key_type, key_size = "DSA", int(pub.key_size)
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        key_type, key_size = "Ed25519", 256
    elif isinstance(pub, ed448.Ed448PublicKey):
        key_type, key_size = "Ed448", 448

    sig_hash = getattr(cert, "signature_hash_algorithm", None)
    sig_alg = sig_hash.name if sig_hash is not None else str(cert.signature_algorithm_oid._name)

    na = getattr(cert, "not_valid_after_utc", None)
    if na is None:
        na = cert.not_valid_after.replace(tzinfo=_dt.timezone.utc)

    return _classify_item(
        source=source,
        device_name=device_name,
        cert_name=name,
        item_kind="certificate",
        org_id=org_id,
        asset_id=asset_id,
        subject=subject,
        issuer=issuer,
        key_type=key_type,
        key_size=key_size,
        sig_alg=sig_alg,
        not_after=na,
        as_of=as_of,
    )


# ------------------------------------------------------------------ vendor config parsers

def parse_panos_certs_and_tls(
    text: str,
    *,
    device_name: str = "panos-fw",
    org_id: int = 1,
    asset_id: int = 0,
    as_of: Optional[_dt.datetime] = None,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    txt = (text or "").strip()
    if not txt:
        return items

    if txt.startswith("<"):
        try:
            root = RHYG._safe_parse_xml(txt)
        except ValueError:
            return items
        if root is None:
            return items

        for cert_el in root.findall(".//certificate/entry"):
            cname = cert_el.attrib.get("name") or "panos-cert"
            pub_pem = (cert_el.findtext("public-key") or "").strip()
            if "BEGIN CERTIFICATE" in pub_pem:
                parsed = parse_pem_certificate(
                    pub_pem,
                    source="panos",
                    device_name=device_name,
                    cert_name=cname,
                    org_id=org_id,
                    asset_id=asset_id,
                    as_of=as_of,
                )
                if parsed:
                    items.append(parsed)
                    continue
            subj = (cert_el.findtext("subject") or cert_el.findtext("common-name") or "").strip()
            iss = (cert_el.findtext("issuer") or "").strip()
            alg = (cert_el.findtext("algorithm") or "").strip()
            k_type = "RSA" if "rsa" in alg.lower() else ("EC" if "ec" in alg.lower() else alg)
            k_size = 0
            km = re.search(r"(\d{3,4})", (cert_el.findtext("key-size") or alg or ""))
            if km:
                k_size = int(km.group(1))
            na = _parse_dt(cert_el.findtext("not-valid-after") or cert_el.findtext("expiry-epoch"))
            sig = (cert_el.findtext("signature-algorithm") or "").strip()
            items.append(_classify_item(
                source="panos",
                device_name=device_name,
                cert_name=cname,
                item_kind="certificate",
                org_id=org_id,
                asset_id=asset_id,
                subject=subj,
                issuer=iss,
                key_type=k_type,
                key_size=k_size,
                sig_alg=sig,
                not_after=na,
                as_of=as_of,
            ))

        for prof_el in root.findall(".//ssl-tls-service-profile/entry"):
            pname = prof_el.attrib.get("name") or "ssl-tls-profile"
            ps = prof_el.find("protocol-settings")
            min_ver = (ps.findtext("min-version") if ps is not None else "") or ""
            weak_reasons: list[str] = []
            if min_ver.lower() in ("tls1-0", "tls1-1", "sslv3"):
                weak_reasons.append(f"min-version {min_ver} allows legacy TLS")
            if ps is not None:
                for enc_tag in ("enc-algo-3des", "enc-algo-rc4", "auth-algo-sha1"):
                    if (ps.findtext(enc_tag) or "").strip().lower() == "yes":
                        weak_reasons.append(f"weak {enc_tag} enabled")
            items.append(_classify_item(
                source="panos",
                device_name=device_name,
                cert_name=pname,
                item_kind="tls_profile",
                org_id=org_id,
                asset_id=asset_id,
                sig_alg=f"min-version={min_ver or 'default'}",
                weak_tls_reason="; ".join(weak_reasons),
                as_of=as_of,
            ))
    else:
        # PAN-OS set format
        prof_settings: dict[str, list[str]] = {}
        for ln in txt.splitlines():
            m = re.search(r"ssl-tls-service-profile\s+(\S+)\s+protocol-settings\s+(.+)$", ln.strip())
            if m:
                prof_settings.setdefault(m.group(1), []).append(m.group(2).strip())
        for pname, lines in prof_settings.items():
            blob = " ".join(lines)
            weak_reasons = []
            if re.search(r"min-version\s+(?:tls1-0|tls1-1|sslv3)\b", blob, re.I):
                weak_reasons.append("Legacy min-version (TLS 1.0/1.1 or SSLv3)")
            if re.search(r"(?:enc-algo-3des|enc-algo-rc4|auth-algo-sha1)\s+yes\b", blob, re.I):
                weak_reasons.append("Weak cipher/hash enabled (3DES/RC4/SHA-1)")
            items.append(_classify_item(
                source="panos",
                device_name=device_name,
                cert_name=pname,
                item_kind="tls_profile",
                org_id=org_id,
                asset_id=asset_id,
                sig_alg=blob[:80],
                weak_tls_reason="; ".join(weak_reasons),
                as_of=as_of,
            ))
    return items


def parse_fortigate_certs_and_tls(
    text: str,
    *,
    device_name: str = "fortigate-fw",
    org_id: int = 1,
    asset_id: int = 0,
    as_of: Optional[_dt.datetime] = None,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    txt = (text or "").strip()
    if not txt:
        return items

    # 1. Local certificates (with embedded PEM or metadata)
    cert_blocks = re.findall(
        r"config\s+vpn\s+certificate\s+local\b([\s\S]*?)^\s*end\s*$",
        txt,
        re.I | re.M,
    )
    for blk in cert_blocks:
        for edit_m in re.finditer(r'edit\s+"?([^"\n]+)"?([\s\S]*?)\bnext\b', blk, re.I):
            cname = edit_m.group(1).strip()
            body = edit_m.group(2)
            pem_m = _PEM_RE.search(body)
            if pem_m:
                parsed = parse_pem_certificate(
                    pem_m.group(0),
                    source="fortigate",
                    device_name=device_name,
                    cert_name=cname,
                    org_id=org_id,
                    asset_id=asset_id,
                    as_of=as_of,
                )
                if parsed:
                    items.append(parsed)
                    continue
            na_m = re.search(r"not-after\s+\"?([^\"\n]+)\"?", body, re.I)
            subj_m = re.search(r"subject\s+\"?([^\"\n]+)\"?", body, re.I)
            iss_m = re.search(r"issuer\s+\"?([^\"\n]+)\"?", body, re.I)
            items.append(_classify_item(
                source="fortigate",
                device_name=device_name,
                cert_name=cname,
                item_kind="certificate",
                org_id=org_id,
                asset_id=asset_id,
                subject=subj_m.group(1).strip() if subj_m else "",
                issuer=iss_m.group(1).strip() if iss_m else "",
                not_after=_parse_dt(na_m.group(1)) if na_m else None,
                as_of=as_of,
            ))

    # 2. Global strong-crypto / TLS minimum version
    glob_m = re.search(r"config\s+system\s+global\b([\s\S]*?)^\s*end\s*$", txt, re.I | re.M)
    if glob_m:
        gbody = glob_m.group(1)
        weak_reasons: list[str] = []
        if re.search(r"set\s+strong-crypto\s+disable\b", gbody, re.I):
            weak_reasons.append("strong-crypto disabled in system global")
        ver_m = re.search(r"set\s+(?:admin-https-ssl-versions|ssl-min-proto-ver)\s+([^\n]+)", gbody, re.I)
        ver_str = ver_m.group(1).strip() if ver_m else ""
        if ver_str and re.search(r"\b(?:sslv3|tlsv1-0|tls1-0|tlsv1-1|tls1-1)\b", ver_str, re.I):
            weak_reasons.append(f"Legacy TLS enabled ({ver_str})")
        if weak_reasons or ver_str:
            items.append(_classify_item(
                source="fortigate",
                device_name=device_name,
                cert_name="system-global-tls",
                item_kind="tls_profile",
                org_id=org_id,
                asset_id=asset_id,
                sig_alg=ver_str or "strong-crypto",
                weak_tls_reason="; ".join(weak_reasons),
                as_of=as_of,
            ))

    # 3. SSL/SSH inspection profiles
    for blk in re.findall(r"config\s+firewall\s+ssl-ssh-profile\b([\s\S]*?)^\s*end\s*$", txt, re.I | re.M):
        for edit_m in re.finditer(r'edit\s+"?([^"\n]+)"?([\s\S]*?)\bnext\b', blk, re.I):
            pname = edit_m.group(1).strip()
            body = edit_m.group(2)
            weak_reasons = []
            if re.search(r"set\s+min-allowed-ssl-version\s+(?:ssl-3\.0|tls-1\.0|tls-1\.1)\b", body, re.I):
                weak_reasons.append("min-allowed-ssl-version allows SSLv3/TLS 1.0/1.1")
            if re.search(r"set\s+unsupported-ssl-cipher\s+allow\b", body, re.I):
                weak_reasons.append("unsupported-ssl-cipher set to allow")
            items.append(_classify_item(
                source="fortigate",
                device_name=device_name,
                cert_name=pname,
                item_kind="tls_profile",
                org_id=org_id,
                asset_id=asset_id,
                sig_alg="ssl-ssh-profile",
                weak_tls_reason="; ".join(weak_reasons),
                as_of=as_of,
            ))
    return items


def parse_junos_certs_and_tls(
    text: str,
    *,
    device_name: str = "junos-srx",
    org_id: int = 1,
    asset_id: int = 0,
    as_of: Optional[_dt.datetime] = None,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    txt = (text or "").strip()
    if not txt:
        return items

    # Junos PKI certificate entries (display set or show security pki local-certificate)
    pki_certs: dict[str, dict[str, str]] = {}
    cur_cert: Optional[str] = None
    for raw_ln in txt.splitlines():
        ln = raw_ln.strip()
        m_set = re.match(r"set\s+security\s+pki\s+(?:local-certificate|ca-certificate)\s+(\S+)\s+(.*)$", ln)
        if m_set:
            cname = m_set.group(1).strip('"')
            pki_certs.setdefault(cname, {})
            rest = m_set.group(2)
            for k in ("subject", "issuer", "not-after", "key-size", "key-type", "signature-algorithm"):
                km = re.search(rf"{k}\s+\"?([^\"\n]+)\"?", rest, re.I)
                if km:
                    pki_certs[cname][k] = km.group(1).strip()
            continue

        # Operational output: `Certificate identifier: web-cert`
        m_id = re.match(r"Certificate\s+identifier:\s*(\S+)", ln, re.I)
        if m_id:
            cur_cert = m_id.group(1).strip()
            pki_certs.setdefault(cur_cert, {})
            continue
        if cur_cert:
            if ln.lower().startswith("subject:"):
                pki_certs[cur_cert]["subject"] = ln.split(":", 1)[1].strip()
            elif ln.lower().startswith("issuer:"):
                pki_certs[cur_cert]["issuer"] = ln.split(":", 1)[1].strip()
            elif ln.lower().startswith("not after:"):
                pki_certs[cur_cert]["not-after"] = ln.split(":", 1)[1].strip()
            elif ln.lower().startswith("public key algorithm:"):
                val = ln.split(":", 1)[1].strip()
                pki_certs[cur_cert]["key-type"] = "RSA" if "rsa" in val.lower() else ("EC" if "ec" in val.lower() else val)
                km = re.search(r"(\d{3,4})", val)
                if km:
                    pki_certs[cur_cert]["key-size"] = km.group(1)
            elif ln.lower().startswith("signature algorithm:"):
                pki_certs[cur_cert]["signature-algorithm"] = ln.split(":", 1)[1].strip()

    for cname, meta in pki_certs.items():
        items.append(_classify_item(
            source="junos",
            device_name=device_name,
            cert_name=cname,
            item_kind="certificate",
            org_id=org_id,
            asset_id=asset_id,
            subject=meta.get("subject", ""),
            issuer=meta.get("issuer", ""),
            key_type=meta.get("key-type", ""),
            key_size=int(meta["key-size"]) if str(meta.get("key-size", "")).isdigit() else 0,
            sig_alg=meta.get("signature-algorithm", ""),
            not_after=_parse_dt(meta.get("not-after")),
            as_of=as_of,
        ))

    # Junos SSL termination / proxy profiles
    ssl_profs: dict[str, list[str]] = {}
    for ln in txt.splitlines():
        m = re.match(r"set\s+services\s+ssl\s+(?:termination|initiation)\s+profile\s+(\S+)\s+(.+)$", ln.strip())
        if m:
            ssl_profs.setdefault(m.group(1).strip('"'), []).append(m.group(2).strip())
    for pname, lines in ssl_profs.items():
        blob = " ".join(lines)
        weak_reasons = []
        if re.search(r"protocol-version\s+(?:all|ssl3|tls1|tls11)\b", blob, re.I):
            weak_reasons.append("Legacy SSLv3/TLS 1.0/1.1 protocol-version configured")
        if _WEAK_CIPHER_RE.search(blob):
            weak_reasons.append("Weak cipher suite configured")
        items.append(_classify_item(
            source="junos",
            device_name=device_name,
            cert_name=pname,
            item_kind="tls_profile",
            org_id=org_id,
            asset_id=asset_id,
            sig_alg=blob[:80],
            weak_tls_reason="; ".join(weak_reasons),
            as_of=as_of,
        ))
    return items


def parse_f5_certs_and_tls(
    text: str,
    *,
    device_name: str = "f5-bigip",
    org_id: int = 1,
    asset_id: int = 0,
    as_of: Optional[_dt.datetime] = None,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    txt = (text or "").strip()
    if not txt:
        return items

    # 0. F5 iControl REST JSON (`/mgmt/tm/sys/file/ssl-cert`, `client-ssl`, `server-ssl`, or combined dict)
    if txt.startswith("{"):
        try:
            doc = json.loads(txt)
        except Exception:
            doc = None
        if isinstance(doc, dict):
            def _iter_f5_items(key: str, kind_marker: str) -> list[dict[str, Any]]:
                sub = doc.get(key)
                if isinstance(sub, dict) and isinstance(sub.get("items"), list):
                    return [x for x in sub["items"] if isinstance(x, dict)]
                if isinstance(sub, list):
                    return [x for x in sub if isinstance(x, dict)]
                if isinstance(doc.get("items"), list):
                    return [
                        x for x in doc["items"]
                        if isinstance(x, dict) and kind_marker in str(x.get("kind") or "")
                    ]
                return []

            for cert in _iter_f5_items("ssl_certs", "ssl-cert"):
                cname = str(cert.get("fullPath") or cert.get("name") or "f5-cert").strip()
                ks_raw = cert.get("certificateKeySize") or cert.get("keySize") or 0
                ks_int = int(ks_raw) if str(ks_raw).isdigit() else 0
                items.append(_classify_item(
                    source="f5",
                    device_name=device_name,
                    cert_name=cname,
                    item_kind="certificate",
                    org_id=org_id,
                    asset_id=asset_id,
                    subject=str(cert.get("subject") or "").strip(),
                    issuer=str(cert.get("issuer") or "").strip(),
                    key_type=str(cert.get("keyType") or "").strip(),
                    key_size=ks_int,
                    sig_alg=str(cert.get("signatureAlgorithm") or "").strip(),
                    not_after=_parse_dt(cert.get("expirationString") or cert.get("expirationDate")),
                    as_of=as_of,
                ))

            for key_name, kind_s, marker in (
                ("client_ssl", "client-ssl", "profile:client-ssl"),
                ("server_ssl", "server-ssl", "profile:server-ssl"),
            ):
                for prof in _iter_f5_items(key_name, marker):
                    pname = str(prof.get("fullPath") or prof.get("name") or kind_s).strip()
                    ciphers = str(prof.get("ciphers") or "").strip()
                    opts_val = prof.get("options") or []
                    opts = " ".join(str(x) for x in opts_val) if isinstance(opts_val, list) else str(opts_val)
                    weak_reasons: list[str] = []
                    if ciphers and _WEAK_CIPHER_RE.search(ciphers):
                        weak_reasons.append(f"Weak cipher string on {kind_s}: {ciphers}")
                    if "no-tlsv1" not in opts.lower() and re.search(r"\b(?:tlsv1|sslv3)\b", ciphers, re.I):
                        weak_reasons.append("Legacy TLSv1/SSLv3 permitted")
                    if re.search(r"\bno-tlsv1\.2\b", opts, re.I):
                        weak_reasons.append("TLSv1.2 disabled")
                    items.append(_classify_item(
                        source="f5",
                        device_name=device_name,
                        cert_name=f"{kind_s}:{pname}",
                        item_kind="tls_profile",
                        org_id=org_id,
                        asset_id=asset_id,
                        sig_alg=ciphers or kind_s,
                        weak_tls_reason="; ".join(weak_reasons),
                        as_of=as_of,
                    ))
            if items:
                return items

    # 1. `sys file ssl-cert /Common/name.crt { ... }`
    for m in re.finditer(r"sys\s+file\s+ssl-cert\s+(\S+)\s*\{([\s\S]*?)\n[ \t]*\}", txt):
        cname = m.group(1).strip()
        body = m.group(2)
        exp_m = re.search(r"expiration-string\s+\"?([^\"\n]+)\"?", body)
        subj_m = re.search(r"subject\s+\"?([^\"\n]+)\"?", body)
        iss_m = re.search(r"issuer\s+\"?([^\"\n]+)\"?", body)
        kt_m = re.search(r"key-type\s+(\S+)", body)
        ks_m = re.search(r"certificate-key-size\s+(\d+)", body)
        sig_m = re.search(r"signature-algorithm\s+(\S+)", body)
        items.append(_classify_item(
            source="f5",
            device_name=device_name,
            cert_name=cname,
            item_kind="certificate",
            org_id=org_id,
            asset_id=asset_id,
            subject=subj_m.group(1).strip() if subj_m else "",
            issuer=iss_m.group(1).strip() if iss_m else "",
            key_type=kt_m.group(1).strip() if kt_m else "",
            key_size=int(ks_m.group(1)) if ks_m else 0,
            sig_alg=sig_m.group(1).strip() if sig_m else "",
            not_after=_parse_dt(exp_m.group(1)) if exp_m else None,
            as_of=as_of,
        ))

    # 2. `ltm profile client-ssl /Common/name { ... }` and `server-ssl`
    for m in re.finditer(r"ltm\s+profile\s+(client-ssl|server-ssl)\s+(\S+)\s*\{([\s\S]*?)\n[ \t]*\}", txt):
        kind_s, pname, body = m.group(1), m.group(2).strip(), m.group(3)
        ciph_m = re.search(r"ciphers\s+\"?([^\"\n]+)\"?", body)
        ciphers = ciph_m.group(1).strip() if ciph_m else ""
        opts_m = re.search(r"options\s+\{([^}]+)\}", body)
        opts = opts_m.group(1).strip() if opts_m else ""
        weak_reasons: list[str] = []
        if ciphers and _WEAK_CIPHER_RE.search(ciphers):
            weak_reasons.append(f"Weak cipher string on {kind_s}: {ciphers}")
        if "no-tlsv1" not in opts.lower() and re.search(r"\b(?:tlsv1|sslv3)\b", ciphers, re.I):
            weak_reasons.append("Legacy TLSv1/SSLv3 permitted")
        if re.search(r"\bno-tlsv1\.2\b", opts, re.I):
            weak_reasons.append("TLSv1.2 disabled")
        items.append(_classify_item(
            source="f5",
            device_name=device_name,
            cert_name=f"{kind_s}:{pname}",
            item_kind="tls_profile",
            org_id=org_id,
            asset_id=asset_id,
            sig_alg=ciphers or kind_s,
            weak_tls_reason="; ".join(weak_reasons),
            as_of=as_of,
        ))
    return items


def parse_pfsense_certs_and_tls(
    text: str,
    *,
    device_name: str = "pfsense-fw",
    org_id: int = 1,
    asset_id: int = 0,
    as_of: Optional[_dt.datetime] = None,
) -> list[dict[str, Any]]:
    """Extract base64-encoded PEM certificates from pfSense `config.xml` `<cert>` and `<ca>` blocks."""
    items: list[dict[str, Any]] = []
    txt = (text or "").strip()
    if not txt or not txt.startswith("<"):
        return items
    try:
        root = RHYG._safe_parse_xml(txt)
    except ValueError:
        return items
    if root is None:
        return items

    idx = 0
    for tag in ("cert", "ca"):
        for el in root.findall(f".//{tag}"):
            crt_b64 = (el.findtext("crt") or "").strip()
            if not crt_b64:
                continue
            idx += 1
            cname = (el.findtext("descr") or el.findtext("refid") or f"pfsense-{tag}-{idx}").strip()
            try:
                pem_txt = base64.b64decode(crt_b64, validate=False).decode("utf-8", errors="ignore")
            except Exception:
                continue
            if "BEGIN CERTIFICATE" not in pem_txt:
                continue
            parsed = parse_pem_certificate(
                pem_txt,
                source="pfsense",
                device_name=device_name,
                cert_name=cname,
                org_id=org_id,
                asset_id=asset_id,
                as_of=as_of,
            )
            if parsed:
                items.append(parsed)
    return items


def analyze_config_certs_and_tls(
    text: str,
    *,
    source_hint: str = "",
    device_name: str = "device",
    org_id: int = 1,
    asset_id: int = 0,
    as_of: Optional[_dt.datetime] = None,
) -> list[dict[str, Any]]:
    """Auto-detect vendor/source and extract all certificates & TLS profiles from a config blob."""
    txt = (text or "").strip()
    if not txt:
        return []
    hint = (source_hint or "").strip().lower()
    if "palo" in hint or "pan" in hint:
        return parse_panos_certs_and_tls(txt, device_name=device_name, org_id=org_id, asset_id=asset_id, as_of=as_of)
    if "forti" in hint:
        return parse_fortigate_certs_and_tls(txt, device_name=device_name, org_id=org_id, asset_id=asset_id, as_of=as_of)
    if "juniper" in hint or "junos" in hint or "srx" in hint:
        return parse_junos_certs_and_tls(txt, device_name=device_name, org_id=org_id, asset_id=asset_id, as_of=as_of)
    if "f5" in hint or "bigip" in hint or "tmos" in hint:
        return parse_f5_certs_and_tls(txt, device_name=device_name, org_id=org_id, asset_id=asset_id, as_of=as_of)
    if "pfsense" in hint:
        return parse_pfsense_certs_and_tls(txt, device_name=device_name, org_id=org_id, asset_id=asset_id, as_of=as_of)

    # Auto-detect by content markers
    if "<pfsense" in txt:
        return parse_pfsense_certs_and_tls(txt, device_name=device_name, org_id=org_id, asset_id=asset_id, as_of=as_of)
    if (
        "ltm profile client-ssl" in txt
        or "ltm profile server-ssl" in txt
        or "sys file ssl-cert" in txt
        or "tm:sys:file:ssl-cert" in txt
        or "tm:ltm:profile:client-ssl" in txt
        or "tm:ltm:profile:server-ssl" in txt
    ):
        return parse_f5_certs_and_tls(txt, device_name=device_name, org_id=org_id, asset_id=asset_id, as_of=as_of)
    if "config vpn certificate" in txt or "config firewall ssl-ssh-profile" in txt or "strong-crypto" in txt:
        return parse_fortigate_certs_and_tls(txt, device_name=device_name, org_id=org_id, asset_id=asset_id, as_of=as_of)
    if "security pki" in txt or "services ssl termination" in txt or "Certificate identifier:" in txt:
        return parse_junos_certs_and_tls(txt, device_name=device_name, org_id=org_id, asset_id=asset_id, as_of=as_of)
    if "<ssl-tls-service-profile" in txt or "<certificate>" in txt or "ssl-tls-service-profile" in txt:
        return parse_panos_certs_and_tls(txt, device_name=device_name, org_id=org_id, asset_id=asset_id, as_of=as_of)

    # Fallback: extract any raw PEM certificates
    out: list[dict[str, Any]] = []
    for idx, pem in enumerate(_PEM_RE.findall(txt), start=1):
        parsed = parse_pem_certificate(
            pem,
            source="local",
            device_name=device_name,
            cert_name=f"{device_name}-cert-{idx}",
            org_id=org_id,
            asset_id=asset_id,
            as_of=as_of,
        )
        if parsed:
            out.append(parsed)
    return out


# ------------------------------------------------------------------ org correlation & milestones

def upsert_renewal_milestone(
    org_id: int,
    *,
    cert_key: str,
    cert_name: str = "",
    device_name: str = "",
    status: str = "planned",
    target_date: str = "",
    owner: str = "",
    ticket_ref: str = "",
    notes: str = "",
    updated_by: str = "user",
    audit_user: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    migrate()
    ck = (cert_key or "").strip()[:64]
    if not ck:
        raise ValueError("cert_key is required.")
    st = (status or "planned").strip().lower()
    if st not in VALID_MILESTONE_STATUSES:
        raise ValueError(f"Invalid milestone status '{st}'.")
    ts = now()
    with db() as c:
        c.execute(
            """
            INSERT INTO cert_renewal_milestones (
                org_id, cert_key, cert_name, device_name, status, target_date,
                owner, ticket_ref, notes, updated_by, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(org_id, cert_key) DO UPDATE SET
                cert_name=excluded.cert_name,
                device_name=excluded.device_name,
                status=excluded.status,
                target_date=excluded.target_date,
                owner=excluded.owner,
                ticket_ref=excluded.ticket_ref,
                notes=excluded.notes,
                updated_by=excluded.updated_by,
                updated_at=excluded.updated_at
            """,
            (
                int(org_id),
                ck,
                (cert_name or "").strip()[:120],
                (device_name or "").strip()[:120],
                st,
                (target_date or "").strip()[:32],
                (owner or "").strip()[:80],
                (ticket_ref or "").strip()[:64],
                (notes or "").strip()[:400],
                (updated_by or "user").strip()[:80],
                ts,
            ),
        )
    if audit_user:
        audit(audit_user, "security.cert_radar.milestone", target=f"org={org_id} cert={ck} status={st}")
    return {
        "org_id": int(org_id),
        "cert_key": ck,
        "status": st,
        "target_date": (target_date or "").strip()[:32],
        "owner": (owner or "").strip()[:80],
        "ticket_ref": (ticket_ref or "").strip()[:64],
        "updated_at": ts,
    }



# ------------------------------------------------------------------ Certificate Transparency (CT) discovery

_CT_DOMAIN_RE = re.compile(
    r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_CT_ALLOWED_HOSTS = frozenset({"api.certspotter.com", "crt.sh"})
_CT_MAX_BYTES = 4 * 1024 * 1024


def validate_ct_domain(domain: str) -> str:
    d = (domain or "").strip().lower().rstrip(".")
    if not d or not _CT_DOMAIN_RE.match(d):
        raise ValueError("Enter a valid public DNS domain (for example, example.org)")
    return d


def _ct_http_get_json(url: str, timeout: int = 15) -> Any:
    import urllib.parse
    import httpx
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in _CT_ALLOWED_HOSTS:
        raise ValueError(f"CT provider URL not allowlisted: {url}")
    headers = {
        "Accept": "application/json",
        "User-Agent": "MMIT-CertRadar/1.0",
    }
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream("GET", url, headers=headers) as resp:
            resp.raise_for_status()
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > _CT_MAX_BYTES:
                    raise ValueError("CT response exceeded 4 MiB safety limit")
            return json.loads(buf.decode("utf-8", errors="replace"))


def _parse_certspotter_payload(payload: Any, domain: str) -> list[dict[str, Any]]:
    if not isinstance(payload, list):
        return []
    out: list[dict[str, Any]] = []
    for row in payload:
        if not isinstance(row, dict):
            continue
        sha = str(row.get("cert_sha256") or row.get("tbs_sha256") or row.get("id") or "").strip().lower()
        if not sha:
            continue
        dns_names = [str(n).strip().lower() for n in (row.get("dns_names") or []) if str(n).strip()]
        cn = dns_names[0] if dns_names else domain
        iss_obj = row.get("issuer")
        if isinstance(iss_obj, dict):
            issuer = str(iss_obj.get("friendly_name") or iss_obj.get("name") or "").strip()
        else:
            issuer = str(iss_obj or "").strip()
        out.append({
            "cert_sha256": sha[:64],
            "common_name": cn[:255],
            "dns_names": sorted(set(dns_names))[:50],
            "issuer": issuer[:255],
            "not_before": str(row.get("not_before") or "").strip()[:64],
            "not_after": str(row.get("not_after") or "").strip()[:64],
            "provider": "certspotter",
        })
    return out


def _parse_crtsh_payload(payload: Any, domain: str) -> list[dict[str, Any]]:
    if not isinstance(payload, list):
        return []
    out: list[dict[str, Any]] = []
    for row in payload:
        if not isinstance(row, dict):
            continue
        names_raw = str(row.get("name_value") or row.get("common_name") or "").splitlines()
        dns_names = [n.strip().lower() for n in names_raw if n.strip()]
        cn = str(row.get("common_name") or (dns_names[0] if dns_names else domain)).strip().lower()
        serial = str(row.get("serial_number") or row.get("id") or "").strip().lower()
        key_src = f"crtsh:{serial}:{cn}:{row.get('not_after') or ''}"
        sha = hashlib.sha256(key_src.encode("utf-8")).hexdigest()
        out.append({
            "cert_sha256": sha,
            "common_name": cn[:255],
            "dns_names": sorted(set(dns_names or [cn]))[:50],
            "issuer": str(row.get("issuer_name") or "").strip()[:255],
            "not_before": str(row.get("not_before") or "").strip()[:64],
            "not_after": str(row.get("not_after") or "").strip()[:64],
            "provider": "crtsh",
        })
    return out


def _known_org_cert_hosts(org_id: int) -> set[str]:
    hosts: set[str] = set()
    try:
        rows = ten.q_raw(
            "SELECT host, name, subject, sans FROM certs WHERE org_id=? OR org_id IS NULL LIMIT 2000",
            (int(org_id),),
        )
        for r in rows:
            for k in ("host", "name", "subject", "sans"):
                val = str(r.get(k) or "").lower()
                for tok in re.findall(r"[a-z0-9*._-]+\.[a-z]{2,63}", val):
                    hosts.add(tok.lstrip("*."))
    except Exception:
        pass
    try:
        lrows = ten.q_raw(
            "SELECT subject, sans_json FROM agent_local_certs WHERE org_id=? OR org_id IS NULL LIMIT 2000",
            (int(org_id),),
        )
        for r in lrows:
            for val in (str(r.get("subject") or "").lower(), str(r.get("sans_json") or "").lower()):
                for tok in re.findall(r"[a-z0-9*._-]+\.[a-z]{2,63}", val):
                    hosts.add(tok.lstrip("*."))
    except Exception:
        pass
    return hosts


def sync_ct_domain(
    org_id: int,
    domain: str,
    *,
    provider: str = "auto",
    actor: str = "system",
    audit_user: Any = None,
    fetcher: Any = None,
) -> dict[str, Any]:
    """Query public Certificate Transparency logs (Cert Spotter primary, crt.sh fallback) and persist findings."""
    import urllib.parse
    dom = validate_ct_domain(domain)
    prov = (provider or "auto").strip().lower()
    if prov not in ("auto", "certspotter", "crtsh"):
        raise ValueError("provider must be auto, certspotter, or crtsh")

    get_json = fetcher or _ct_http_get_json
    cs_url = (
        "https://api.certspotter.com/v1/issuances?"
        + urllib.parse.urlencode({
            "domain": dom,
            "include_subdomains": "true",
            "expand": "dns_names",
        })
        + "&expand=issuer"
    )
    crt_url = "https://crt.sh/?" + urllib.parse.urlencode({"q": f"%.{dom}", "output": "json"})

    parsed: list[dict[str, Any]] = []
    used_provider = ""
    errors: list[str] = []

    order = ["certspotter", "crtsh"] if prov == "auto" else [prov]
    for p_name in order:
        try:
            if p_name == "certspotter":
                raw = get_json(cs_url)
                parsed = _parse_certspotter_payload(raw, dom)
            else:
                raw = get_json(crt_url)
                parsed = _parse_crtsh_payload(raw, dom)
            used_provider = p_name
            break
        except Exception as exc:
            errors.append(f"{p_name}: {exc}")

    if not used_provider:
        raise RuntimeError("CT lookup failed: " + "; ".join(errors))

    known_hosts = _known_org_cert_hosts(int(org_id))
    ts = now()
    upserted = 0
    shadow_count = 0

    dedup: dict[str, dict[str, Any]] = {}
    for rec in parsed:
        dedup[rec["cert_sha256"]] = rec

    with db() as c:
        for sha, rec in dedup.items():
            cand_hosts = {h.lstrip("*.") for h in ([rec["common_name"]] + list(rec["dns_names"])) if h}
            tracked = 1 if (cand_hosts & known_hosts) else 0
            if not tracked:
                shadow_count += 1
            c.execute(
                """
                INSERT INTO cert_ct_discoveries
                    (org_id, domain, cert_sha256, common_name, dns_names_json, issuer,
                     not_before, not_after, provider, tracked_in_cmdb, discovered_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(org_id, cert_sha256) DO UPDATE SET
                    domain=excluded.domain,
                    common_name=excluded.common_name,
                    dns_names_json=excluded.dns_names_json,
                    issuer=excluded.issuer,
                    not_before=excluded.not_before,
                    not_after=excluded.not_after,
                    provider=excluded.provider,
                    tracked_in_cmdb=excluded.tracked_in_cmdb,
                    discovered_at=excluded.discovered_at
                """,
                (
                    int(org_id), dom, sha, rec["common_name"],
                    json.dumps(rec["dns_names"]), rec["issuer"],
                    rec["not_before"], rec["not_after"],
                    used_provider, tracked, ts,
                ),
            )
            upserted += 1

    if audit_user is not None:
        audit(
            audit_user,
            "security.cert_radar.ct_sync",
            target=f"domain={dom} provider={used_provider} discovered={upserted} shadow={shadow_count}",
        )
    return {
        "domain": dom,
        "provider": used_provider,
        "discovered": upserted,
        "shadow_certs": shadow_count,
        "tracked_certs": upserted - shadow_count,
        "synced_at": ts,
    }


def load_org_cert_radar(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    source: str = "",
    flag: str = "",
    severity: str = "",
    q_text: str = "",
    as_of: Optional[_dt.datetime] = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    migrate()
    org_list = [int(target_org)] if (target_org is not None and int(target_org) in allowed_orgs) else sorted(allowed_orgs)
    if not org_list:
        return [], {
            "total_items": 0,
            "expired": 0,
            "expiring_14d": 0,
            "expiring_30d": 0,
            "expiring_90d": 0,
            "weak_crypto": 0,
            "self_signed": 0,
            "active_milestones": 0,
            "by_source": {},
            "by_severity": {s: 0 for s in SEVERITIES},
        }

    org_set = set(org_list)
    items: list[dict[str, Any]] = []
    seen_keys: set[tuple[int, str]] = set()

    # 1. Load org-scoped certs table rows (static SQL, org-filtered in Python)
    cert_rows = [
        r for r in ten.q_raw(
            "SELECT id, org_id, asset_id, name, host, subject, issuer, key_type, key_size, sig_alg, not_after, pem, source "
            "FROM certs ORDER BY id DESC",
            (),
        )
        if r.get("org_id") is not None and int(r["org_id"]) in org_set
    ]
    for r in cert_rows:
        oid = int(r["org_id"])
        aid = int(r.get("asset_id") or 0)
        dev = str(r.get("host") or r.get("name") or f"cert-{r['id']}")
        cname = str(r.get("name") or dev)
        pem_txt = str(r.get("pem") or "").strip()
        src_raw = str(r.get("source") or "local").lower()
        src = "panos" if "pan" in src_raw else (
            "fortigate" if "forti" in src_raw else (
                "junos" if "junos" in src_raw else (
                    "f5" if "f5" in src_raw else "local"
                )
            )
        )
        if pem_txt and "BEGIN CERTIFICATE" in pem_txt:
            parsed = parse_pem_certificate(
                pem_txt,
                source=src,
                device_name=dev,
                cert_name=cname,
                org_id=oid,
                asset_id=aid,
                as_of=as_of,
            )
            if parsed:
                if (oid, parsed["cert_key"]) not in seen_keys:
                    seen_keys.add((oid, parsed["cert_key"]))
                    items.append(parsed)
                continue
        it = _classify_item(
            source=src,
            device_name=dev,
            cert_name=cname,
            item_kind="certificate",
            org_id=oid,
            asset_id=aid,
            subject=str(r.get("subject") or ""),
            issuer=str(r.get("issuer") or ""),
            key_type=str(r.get("key_type") or ""),
            key_size=int(r.get("key_size") or 0),
            sig_alg=str(r.get("sig_alg") or ""),
            not_after=_parse_dt(r.get("not_after")),
            as_of=as_of,
        )
        if (oid, it["cert_key"]) not in seen_keys:
            seen_keys.add((oid, it["cert_key"]))
            items.append(it)

    # 2. Load latest cfg_versions for org-scoped assets (static SQL, org-filtered in Python)
    asset_rows = [
        r for r in ten.q_raw(
            "SELECT id, org_id, name, vendor FROM assets ORDER BY id",
            (),
        )
        if r.get("org_id") is not None and int(r["org_id"]) in org_set
    ]
    for a in asset_rows:
        aid = int(a["id"])
        oid = int(a["org_id"])
        cvs = ten.q_raw("SELECT body FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 1", (aid,))
        if not cvs or not cvs[0].get("body"):
            continue
        extracted = analyze_config_certs_and_tls(
            str(cvs[0]["body"]),
            source_hint=str(a.get("vendor") or ""),
            device_name=str(a.get("name") or f"asset-{aid}"),
            org_id=oid,
            asset_id=aid,
            as_of=as_of,
        )
        for it in extracted:
            if (oid, it["cert_key"]) not in seen_keys:
                seen_keys.add((oid, it["cert_key"]))
                items.append(it)

    # 2b. Load Certificate Transparency (CT) discovered certs (static SQL, org-filtered in Python)
    try:
        ct_rows = ten.q_raw(
            """SELECT id, org_id, domain, cert_sha256, common_name, dns_names_json,
                      issuer, not_before, not_after, provider, tracked_in_cmdb, discovered_at
               FROM cert_ct_discoveries
               ORDER BY id DESC
               LIMIT 2000""",
            (),
        )
    except Exception:
        ct_rows = []
    for r in ct_rows:
        oid = int(r["org_id"])
        if oid not in org_set:
            continue
        cn = str(r.get("common_name") or r.get("domain") or "ct-cert")
        sha_short = str(r.get("cert_sha256") or "")[:12]
        cert_name = f"{cn} [{sha_short}]" if sha_short else cn
        extra_flags = [] if int(r.get("tracked_in_cmdb") or 0) == 1 else ["shadow_cert"]
        extra_notes = [f"CT provider={r.get('provider') or 'ct'} domain={r.get('domain') or ''}"]
        if extra_flags:
            extra_notes.append("Not tracked in CMDB certificate inventory")
        it = _classify_item(
            org_id=oid,
            asset_id=0,
            device_name=f"CT:{r.get('domain') or cn}",
            source="ct_log",
            cert_name=cert_name,
            item_kind="certificate",
            subject=f"CN={cn}",
            issuer=str(r.get("issuer") or ""),
            not_after=_parse_dt(r.get("not_after")),
            as_of=as_of,
        )
        for fl in extra_flags:
            if fl not in it["flags_list"]:
                it["flags_list"].append(fl)
        if "reasons" in it and isinstance(it["reasons"], list):
            it["reasons"].extend(extra_notes)
        if "reason_summary" in it:
            parts = [it["reason_summary"]] if it["reason_summary"] else []
            parts.extend(extra_notes)
            it["reason_summary"] = "; ".join(parts)
        if "shadow_cert" in it["flags_list"] and SEV_RANK.get(it["severity"], 9) > SEV_RANK["medium"]:
            it["severity"] = "medium"
        if (oid, it["cert_key"]) not in seen_keys:
            seen_keys.add((oid, it["cert_key"]))
            items.append(it)

    # 3. Join renewal milestones
    ms_rows = [
        r for r in ten.q_raw(
            "SELECT org_id, cert_key, status, target_date, owner, ticket_ref FROM cert_renewal_milestones",
            (),
        )
        if r.get("org_id") is not None and int(r["org_id"]) in org_set
    ]
    ms_map = {(int(m["org_id"]), str(m["cert_key"])): m for m in ms_rows}
    for it in items:
        ms = ms_map.get((int(it["org_id"]), str(it["cert_key"])))
        if ms:
            it["milestone_status"] = str(ms.get("status") or "")
            it["milestone_target_date"] = str(ms.get("target_date") or "")
            it["milestone_owner"] = str(ms.get("owner") or "")
            it["milestone_ticket"] = str(ms.get("ticket_ref") or "")

    # 4. Apply filters
    s_filter = (source or "").strip().lower()
    f_filter = (flag or "").strip().lower()
    sev_filter = (severity or "").strip().lower()
    q_low = (q_text or "").strip().lower()

    filtered: list[dict[str, Any]] = []
    for it in items:
        if s_filter and it["source"] != s_filter:
            continue
        if f_filter:
            if f_filter == "healthy":
                if it["expiry_bucket"] != "healthy" or it["flags_list"]:
                    continue
            elif f_filter not in it["flags_list"]:
                continue
        if sev_filter and it["severity"] != sev_filter:
            continue
        if q_low:
            hay = f"{it['device_name']} {it['cert_name']} {it['subject']} {it['issuer']} {it['source']} {it['flags']} {it['detail']}".lower()
            if q_low not in hay:
                continue
        filtered.append(it)

    filtered.sort(key=lambda x: (
        SEV_RANK.get(x["severity"], 9),
        x["days_remaining"] if x["days_remaining"] is not None else 999999,
        x["device_name"].lower(),
        x["cert_name"].lower(),
    ))

    by_source: dict[str, int] = {}
    by_sev = {s: 0 for s in SEVERITIES}
    for it in filtered:
        by_source[it["source"]] = by_source.get(it["source"], 0) + 1
        if it["severity"] in by_sev:
            by_sev[it["severity"]] += 1

    summary = {
        "total_items": len(filtered),
        "expired": sum(1 for x in filtered if "expired" in x["flags_list"]),
        "expiring_14d": sum(1 for x in filtered if "expiring_14d" in x["flags_list"]),
        "expiring_30d": sum(1 for x in filtered if "expiring_30d" in x["flags_list"]),
        "expiring_90d": sum(1 for x in filtered if "expiring_90d" in x["flags_list"]),
        "weak_crypto": sum(1 for x in filtered if any(k in x["flags_list"] for k in ("weak_key", "weak_sig", "weak_tls"))),
        "self_signed": sum(1 for x in filtered if "self_signed" in x["flags_list"]),
        "shadow_certs": sum(1 for x in filtered if "shadow_cert" in x["flags_list"]),
        "active_milestones": sum(1 for x in filtered if x["milestone_status"] and x["milestone_status"] != "verified"),
        "by_source": dict(sorted(by_source.items())),
        "by_severity": by_sev,
    }
    return filtered, summary


# ------------------------------------------------------------------ exports (formula-safe CSV & SHA-256 JSON)

def build_cert_radar_csv(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    source: str = "",
    flag: str = "",
    severity: str = "",
    q_text: str = "",
) -> str:
    items, _ = load_org_cert_radar(
        allowed_orgs,
        target_org=target_org,
        source=source,
        flag=flag,
        severity=severity,
        q_text=q_text,
    )
    cols = [c[0] for c in COLS_CERT_RADAR]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for it in items:
        w.writerow([RHYG._csv_safe(it.get(c, "")) for c in cols])
    return buf.getvalue()


def build_cert_radar_json(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    source: str = "",
    flag: str = "",
    severity: str = "",
    q_text: str = "",
) -> dict[str, Any]:
    items, summary = load_org_cert_radar(
        allowed_orgs,
        target_org=target_org,
        source=source,
        flag=flag,
        severity=severity,
        q_text=q_text,
    )
    clean_items = [{k: v for k, v in it.items() if k != "flags_list"} for it in items]
    payload = {"generated_at": now(), "summary": summary, "items": clean_items}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["report_sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload


# ------------------------------------------------------------------ UI helpers & routes

def _user_allowed_orgs(u: dict[str, Any]) -> set[int]:
    if u.get("is_platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs ORDER BY id")
        return {int(r["id"]) for r in rows} or {1}
    allowed = {int(o) for o in (ten.view_orgs(u) or ())}
    if not allowed:
        raise HTTPException(status_code=403, detail="No organization access")
    return allowed


def _active_org(u: dict[str, Any]) -> int:
    allowed = sorted(_user_allowed_orgs(u))
    cur = u.get("active_org") or u.get("org_id")
    if cur and int(cur) in allowed:
        return int(cur)
    return allowed[0]


@router.get("/security/cert-radar", response_class=HTMLResponse)
def ui_cert_radar(
    request: Request,
    source: str = "",
    flag: str = "",
    severity: str = "",
    q: str = "",
    msg: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    org_id = _active_org(u)
    allowed = _user_allowed_orgs(u)
    s_clean = source.strip().lower() if source.strip().lower() in VALID_SOURCES else ""
    f_clean = flag.strip().lower() if (flag.strip().lower() in VALID_FLAGS or flag.strip().lower() == "healthy") else ""
    sev_clean = severity.strip().lower() if severity.strip().lower() in VALID_SEVERITIES else ""
    q_clean = (q or "").strip()[:120]

    items, summary = load_org_cert_radar(
        allowed,
        target_org=org_id,
        source=s_clean,
        flag=f_clean,
        severity=sev_clean,
        q_text=q_clean,
    )
    return render(
        request,
        "cert_radar.html",
        u,
        items=items,
        summary=summary,
        f_source=s_clean,
        f_flag=f_clean,
        f_severity=sev_clean,
        f_q=q_clean,
        msg=msg.strip()[:160],
    )


@router.post("/security/cert-radar/milestone")
def ui_cert_radar_milestone(
    request: Request,
    cert_key: str = Form(...),
    cert_name: str = Form(default=""),
    device_name: str = Form(default=""),
    status: str = Form(default="planned"),
    target_date: str = Form(default=""),
    owner: str = Form(default=""),
    ticket_ref: str = Form(default=""),
    notes: str = Form(default=""),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    org_id = _active_org(u)
    try:
        upsert_renewal_milestone(
            org_id,
            cert_key=cert_key,
            cert_name=cert_name,
            device_name=device_name,
            status=status,
            target_date=target_date,
            owner=owner,
            ticket_ref=ticket_ref,
            notes=notes,
            updated_by=str(u.get("username") or "user"),
            audit_user=u,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return RedirectResponse("/security/cert-radar?msg=Milestone+saved", status_code=303)


@router.get("/security/cert-radar/export.csv")
def ui_cert_radar_export_csv(
    source: str = "",
    flag: str = "",
    severity: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    org_id = _active_org(u)
    allowed = _user_allowed_orgs(u)
    body = build_cert_radar_csv(
        allowed,
        target_org=org_id,
        source=source.strip().lower(),
        flag=flag.strip().lower(),
        severity=severity.strip().lower(),
        q_text=q.strip(),
    )
    audit(u, "security.cert_radar.export", target=f"format=csv org={org_id}")
    return Response(
        body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="cert-radar-org{org_id}.csv"'},
    )


@router.get("/security/cert-radar/export.json")
def ui_cert_radar_export_json(
    source: str = "",
    flag: str = "",
    severity: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    org_id = _active_org(u)
    allowed = _user_allowed_orgs(u)
    data = build_cert_radar_json(
        allowed,
        target_org=org_id,
        source=source.strip().lower(),
        flag=flag.strip().lower(),
        severity=severity.strip().lower(),
        q_text=q.strip(),
    )
    audit(u, "security.cert_radar.export", target=f"format=json org={org_id}")
    return Response(
        json.dumps(data, indent=2, sort_keys=True),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="cert-radar-org{org_id}.json"'},
    )


# ------------------------------------------------------------------ REST API v1

@router.get("/api/v1/security/cert-radar")
def api_security_cert_radar(
    request: Request,
    source: str = "",
    flag: str = "",
    severity: str = "",
    org_id: Optional[int] = None,
    q: str = "",
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = set(int(x) for x in apiq.allowed_orgs(tok))
    if org_id is not None and int(org_id) not in allowed:
        raise ApiError(403, "forbidden", "Organization not allowed for this token")

    s_clean = (source or "").strip().lower()
    if s_clean and s_clean not in VALID_SOURCES:
        raise ApiError(400, "invalid_parameter", f"Unsupported source '{s_clean}'")
    f_clean = (flag or "").strip().lower()
    if f_clean and f_clean not in VALID_FLAGS and f_clean != "healthy":
        raise ApiError(400, "invalid_parameter", f"Unsupported flag '{f_clean}'")
    sev_clean = (severity or "").strip().lower()
    if sev_clean and sev_clean not in VALID_SEVERITIES:
        raise ApiError(400, "invalid_parameter", f"Unsupported severity '{sev_clean}'")

    items, summary = load_org_cert_radar(
        allowed,
        target_org=int(org_id) if org_id is not None else None,
        source=s_clean,
        flag=f_clean,
        severity=sev_clean,
        q_text=(q or "").strip()[:120],
    )
    clean_items = [{k: v for k, v in it.items() if k != "flags_list"} for it in items]
    resp = apiq.listing_py(request, tok, "cert_radar", clean_items, COLS_CERT_RADAR, KEEP_CERT_RADAR)
    payload = json.loads(resp.body)
    payload["summary"] = summary
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)


migrate()


@router.post("/security/cert-radar/ct-sync")
def ui_cert_radar_ct_sync(
    request: Request,
    domain: str = Form(...),
    provider: str = Form(default="auto"),
    u=Depends(user),
):
    require(u, *WRITE_ROLES)
    org_id = _active_org(u)
    try:
        res = sync_ct_domain(
            org_id,
            domain=domain,
            provider=provider,
            actor=str(u.get("username") or "user"),
            audit_user=u,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except RuntimeError as exc:
        import urllib.parse
        return RedirectResponse(
            "/security/cert-radar?msg=" + urllib.parse.quote(str(exc)[:140]),
            status_code=303,
        )
    import urllib.parse
    msg = f"CT sync ({res['provider']}): {res['discovered']} cert(s), {res['shadow_certs']} shadow"
    return RedirectResponse(
        "/security/cert-radar?source=ct_log&msg=" + urllib.parse.quote(msg),
        status_code=303,
    )


@router.post("/api/v1/security/cert-radar/ct-sync")
async def api_security_cert_radar_ct_sync(request: Request):
    tok = apiq.authenticate(request, "compliance:write")
    allowed = set(int(x) for x in apiq.allowed_orgs(tok))
    try:
        body = await request.json()
    except Exception:
        body = {}
    if not isinstance(body, dict):
        raise ApiError(400, "invalid_parameter", "JSON object body required")
    dom = str(body.get("domain") or "").strip()
    prov = str(body.get("provider") or "auto").strip().lower()
    req_org = body.get("org_id")
    target_org = int(req_org) if req_org is not None else (int(tok.get("org_id")) if tok.get("org_id") is not None else sorted(allowed)[0])
    if target_org not in allowed:
        raise ApiError(403, "forbidden", "Organization not allowed for this token")
    try:
        res = sync_ct_domain(target_org, domain=dom, provider=prov, actor=f"api:{tok['client_id']}")
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except RuntimeError as exc:
        raise ApiError(502, "upstream_error", str(exc))
    return JSONResponse(res)


# ── Enterprise Certificate Transparency Radar & Renewal Milestone Auditor (v6.7.0) ──

def audit_cert_ct_radar_hygiene() -> dict:
    """Audit NIST SC-17 / CA/B Forum Certificate Transparency shadow certificates,
    expired CT discoveries, and overdue certificate renewal milestones."""
    from datetime import datetime, timezone
    from .. import db as _db

    now = datetime.now(timezone.utc)
    today = now.strftime("%Y-%m-%d")
    try:
        ct_rows = [dict(r) for r in _db.q(
            "SELECT id, domain, cert_sha256, common_name, issuer, not_after, tracked_in_cmdb "
            "FROM cert_ct_discoveries ORDER BY id ASC"
        )]
    except Exception:
        ct_rows = []
    try:
        ms_rows = [dict(r) for r in _db.q(
            "SELECT id, cert_key, cert_name, device_name, status, target_date, owner "
            "FROM cert_renewal_milestones ORDER BY id ASC"
        )]
    except Exception:
        ms_rows = []

    findings = []
    for c in ct_rows:
        cid = c.get("id")
        cn = (c.get("common_name") or c.get("domain") or f"ct-{cid}").strip()
        tracked = int(c.get("tracked_in_cmdb") or 0)
        na = (c.get("not_after") or "").strip()

        if not tracked:
            findings.append({
                "check_id": "CRADAR-UNTRACKED-CT-CERT",
                "severity": "high",
                "control": "NIST SC-17 / CIS Control 3.10 / CA/B Forum",
                "target": f"ct:{cn}",
                "detail": f"Public Certificate Transparency log discovered '{cn}' (issuer={c.get('issuer') or 'unknown'}) not tracked in CMDB.",
                "remediation": "Verify certificate authorization, onboard legitimate certs into ACR/CMDB, or revoke rogue issuance.",
            })
        if na:
            try:
                dt = datetime.fromisoformat(na.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if dt < now:
                    findings.append({
                        "check_id": "CRADAR-CT-CERT-EXPIRED",
                        "severity": "high",
                        "control": "NIST SC-17 / SC-8",
                        "target": f"ct:{cn}",
                        "detail": f"CT-discovered certificate '{cn}' expired on {na}.",
                        "remediation": "Confirm replacement certificate is deployed and retire expired endpoint bindings.",
                    })
            except Exception:
                pass

    done_statuses = {"completed", "done", "closed", "renewed", "verified"}
    for m in ms_rows:
        mid = m.get("id")
        cname = (m.get("cert_name") or m.get("cert_key") or f"milestone-{mid}").strip()
        st = (m.get("status") or "").strip().lower()
        tdate = (m.get("target_date") or "").strip()[:10]
        owner = (m.get("owner") or "").strip()

        if st not in done_statuses and tdate and tdate < today:
            findings.append({
                "check_id": "CRADAR-MILESTONE-OVERDUE",
                "severity": "high",
                "control": "NIST SC-17 / ITIL Change",
                "target": f"milestone:{cname}",
                "detail": f"Certificate renewal milestone '{cname}' on {m.get('device_name') or 'unassigned'} is overdue ({tdate}, status={st}).",
                "remediation": "Execute automated renewal via ACR or complete manual cutover before certificate expiry.",
            })
        if st not in done_statuses and not owner:
            findings.append({
                "check_id": "CRADAR-MILESTONE-NO-OWNER",
                "severity": "medium",
                "control": "NIST SC-17 / ISO 27001 A.8.24",
                "target": f"milestone:{cname}",
                "detail": f"Open certificate renewal milestone '{cname}' has no assigned owner.",
                "remediation": "Assign a responsible system owner for every scheduled certificate renewal.",
            })

    sev_w = {"critical": 25, "high": 15, "medium": 8, "low": 3}
    score = max(0, 100 - sum(sev_w.get(f["severity"], 5) for f in findings))
    return {
        "audited_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": ["NIST SP 800-53 SC-17/SC-8", "CA/B Forum 47-Day Readiness", "CIS Controls 3.10", "ISO 27001 A.8.24"],
        "summary": {
            "ct_discoveries": len(ct_rows),
            "renewal_milestones": len(ms_rows),
            "findings_total": len(findings),
            "critical": sum(1 for f in findings if f["severity"] == "critical"),
            "high": sum(1 for f in findings if f["severity"] == "high"),
            "medium": sum(1 for f in findings if f["severity"] == "medium"),
            "score": score,
            "status": "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail"),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/cert-ct-radar-audit")
def api_v1_cert_ct_radar_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    from . import apiq as _apiq
    from fastapi.responses import PlainTextResponse
    tok = _ten.api_auth(request, "compliance:read")
    res = audit_cert_ct_radar_hygiene()
    _apiq.log_read(tok, "cert-ct-radar-audit", len(res["findings"]))
    if (format or "").lower() == "md":
        lines = [
            "# Certificate Transparency Radar & Renewal Milestone Audit",
            f"- Score: **{res['summary']['score']}/100** ({res['summary']['status']})",
            f"- CT discoveries: {res['summary']['ct_discoveries']} | Renewal milestones: {res['summary']['renewal_milestones']}",
        ]
        for f in res["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['check_id']}` ({f['target']}): {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return res
CERTSPOTTER_API_URL = "https://api.certspotter.com/v1/issuances"
_CERTSPOTTER_CT_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_CERTSPOTTER_CT_MAX_BYTES = 2 * 1024 * 1024


def fetch_certspotter_ct_issuances(
    domain: str,
    *,
    include_subdomains: bool = True,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch live Certificate Transparency issuances via SSLMate Cert Spotter v1 API (zero-key, SSRF-locked, 2 MiB max)."""
    import json as _json
    import urllib.parse as _up

    dom = (domain or "").strip().lower().rstrip(".")
    if not _CERTSPOTTER_CT_DOMAIN_RE.match(dom):
        raise ValueError(f"Invalid CT lookup domain: {domain!r}")
    params = {
        "domain": dom,
        "include_subdomains": "true" if include_subdomains else "false",
        "expand": ["dns_names", "issuer"],
    }
    url = f"{CERTSPOTTER_API_URL}?{_up.urlencode(params, doseq=True)}"

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, list) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-CTRadar/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _CERTSPOTTER_CT_MAX_BYTES + 1]
        if len(body) > _CERTSPOTTER_CT_MAX_BYTES:
            raise ValueError("Cert Spotter response exceeded 2 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    issuances = []
    for row in data or []:
        iss = row.get("issuer") if isinstance(row.get("issuer"), dict) else {}
        issuances.append({
            "id": str(row.get("id") or ""),
            "dns_names": [str(d).lower() for d in (row.get("dns_names") or [])],
            "not_before": str(row.get("not_before") or ""),
            "not_after": str(row.get("not_after") or ""),
            "revoked": bool(row.get("revoked", False)),
            "issuer_friendly": str(iss.get("friendly_name") or ""),
        })
    return {"domain": dom, "source_url": url, "count": len(issuances), "issuances": issuances}


def audit_server_ct_log_shadow_certs(
    domain: str,
    *,
    authorized_issuers: list[str] | None = None,
    known_hosts: list[str] | None = None,
    http_get=None,
) -> dict:
    """Audit live CT logs for shadow server subdomains, wildcard sprawl, and unauthorized CA issuances."""
    res = fetch_certspotter_ct_issuances(domain, include_subdomains=True, http_get=http_get)
    auth_iss = [x.strip().lower() for x in (authorized_issuers or []) if x.strip()]
    known = {x.strip().lower().rstrip(".") for x in (known_hosts or []) if x.strip()}

    findings = []
    shadow_hosts: set[str] = set()
    wildcards: set[str] = set()

    for row in res["issuances"]:
        if row["revoked"]:
            continue
        iss_name = row["issuer_friendly"].lower()
        if auth_iss and iss_name and not any(a in iss_name for a in auth_iss):
            findings.append({
                "severity": "critical",
                "type": "unauthorized_ca_issuance",
                "cert_id": row["id"],
                "issuer": row["issuer_friendly"],
                "dns_names": row["dns_names"][:10],
            })
        for dn in row["dns_names"]:
            if dn.startswith("*."):
                wildcards.add(dn)
            if known and dn not in known:
                shadow_hosts.add(dn)

    if wildcards:
        findings.append({
            "severity": "medium",
            "type": "wildcard_certificate_sprawl",
            "count": len(wildcards),
            "dns_names": sorted(wildcards)[:20],
        })
    if shadow_hosts:
        findings.append({
            "severity": "high",
            "type": "shadow_uninventoried_tls_hosts",
            "count": len(shadow_hosts),
            "dns_names": sorted(shadow_hosts)[:20],
        })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.ct_log_posture.v1",
        "domain": res["domain"],
        "issuances_inspected": res["count"],
        "shadow_host_count": len(shadow_hosts),
        "wildcard_count": len(wildcards),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
MOZILLA_TLS_GUIDELINES_URL = "https://ssl-config.mozilla.org/guidelines/latest.json"
_MOZ_TLS_MAX_BYTES = 512 * 1024


def fetch_mozilla_tls_guidelines(*, http_get=None, timeout: int = 12) -> dict:
    """Fetch official Mozilla Server-Side TLS Guidelines JSON (zero-key, SSRF-locked, 512 KiB max)."""
    import json as _json

    if http_get is not None:
        raw = http_get(MOZILLA_TLS_GUIDELINES_URL)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            MOZILLA_TLS_GUIDELINES_URL,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-MozillaTLS/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _MOZ_TLS_MAX_BYTES + 1]
        if len(body) > _MOZ_TLS_MAX_BYTES:
            raise ValueError("Mozilla TLS guidelines response exceeded 512 KiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    cfgs = data.get("configurations") if isinstance(data.get("configurations"), dict) else {}
    profiles = {}
    for pname, cfg in cfgs.items():
        if not isinstance(cfg, dict):
            continue
        ciphers_obj = cfg.get("ciphers") if isinstance(cfg.get("ciphers"), dict) else {}
        iana = [str(c) for c in (ciphers_obj.get("iana") or [])]
        openssl_c = [str(c) for c in (ciphers_obj.get("openssl") or [])]
        profiles[str(pname).lower()] = {
            "tls_versions": [str(v) for v in (cfg.get("tls_versions") or [])],
            "allowed_ciphers": sorted(set(iana + openssl_c)),
            "hsts_min_age": int(cfg.get("hsts_min_age") or 63072000),
            "ocsp_staple": bool(cfg.get("ocsp_staple", False)),
        }
    return {
        "source_url": MOZILLA_TLS_GUIDELINES_URL,
        "version": str(data.get("version") or ""),
        "profiles": profiles,
    }


def audit_server_tls_against_mozilla_guidelines(
    server_endpoints: list[dict],
    *,
    profile: str = "intermediate",
    http_get=None,
) -> dict:
    """Audit web/app server TLS protocols, ciphers, and HSTS against live Mozilla Server-Side TLS guidelines."""
    guide = fetch_mozilla_tls_guidelines(http_get=http_get)
    prof_key = (profile or "intermediate").strip().lower()
    prof = guide["profiles"].get(prof_key)
    if not prof:
        raise ValueError(f"Unknown Mozilla TLS profile: {profile!r}")

    allowed_protos = set(prof["tls_versions"])
    allowed_ciphers = set(prof["allowed_ciphers"])
    hsts_min = int(prof["hsts_min_age"])
    findings = []

    for ep in server_endpoints or []:
        host = str(ep.get("host") or "")
        protos = [str(x) for x in (ep.get("tls_versions") or [])]
        bad_protos = [v for v in protos if v not in allowed_protos]
        if bad_protos:
            findings.append({
                "severity": "critical" if any(v in ("SSLv3", "TLSv1.0", "TLSv1.1") for v in bad_protos) else "high",
                "type": "disallowed_tls_protocol",
                "host": host,
                "disallowed_protocols": bad_protos,
                "allowed_protocols": prof["tls_versions"],
            })
        ciphers = [str(x) for x in (ep.get("ciphers") or [])]
        bad_ciphers = [c for c in ciphers if allowed_ciphers and c not in allowed_ciphers]
        if bad_ciphers:
            findings.append({
                "severity": "high",
                "type": "non_compliant_tls_cipher",
                "host": host,
                "non_compliant_ciphers": bad_ciphers[:10],
            })
        hsts = ep.get("hsts_max_age")
        if hsts is not None and int(hsts) < hsts_min:
            findings.append({
                "severity": "medium",
                "type": "weak_hsts_max_age",
                "host": host,
                "hsts_max_age": int(hsts),
                "required_min": hsts_min,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.mozilla_tls_guidelines.v1",
        "guidelines_version": guide["version"],
        "profile": prof_key,
        "endpoints_audited": len(server_endpoints or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
ACME_PROVIDER_DIRECTORIES = {
    "letsencrypt": "https://acme-v02.api.letsencrypt.org/directory",
    "letsencrypt-staging": "https://acme-staging-v02.api.letsencrypt.org/directory",
    "google-trust": "https://dv.acme-v02.api.pki.goog/directory",
    "zerossl": "https://acme.zerossl.com/v2/DV90",
}
_ACME_DIR_MAX_BYTES = 64 * 1024


def fetch_acme_directory_capabilities(
    provider: str = "letsencrypt",
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official RFC 8555 ACME v2 directory & RFC 9773 ARI/short-lived profile capabilities (zero-key, SSRF-locked)."""
    import json as _json

    key = str(provider or "letsencrypt").strip().lower()
    if key not in ACME_PROVIDER_DIRECTORIES:
        raise ValueError(f"Unsupported ACME provider: {key!r}")
    url = ACME_PROVIDER_DIRECTORIES[key]

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-ACMEAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _ACME_DIR_MAX_BYTES + 1]
        if len(body) > _ACME_DIR_MAX_BYTES:
            raise ValueError("ACME directory response exceeded 64 KiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
    profiles = sorted(str(k) for k in (meta.get("profiles") or {}).keys()) if isinstance(meta.get("profiles"), dict) else []
    return {
        "provider": key,
        "source_url": url,
        "supports_rfc8555_v2": bool(data.get("newNonce") and data.get("newOrder") and data.get("newAccount")),
        "supports_ari_rfc9773": bool(data.get("renewalInfo")),
        "profiles": profiles,
        "supports_shortlived_profile": "shortlived" in profiles,
        "external_account_required": bool(meta.get("externalAccountRequired")),
    }


def audit_server_acme_ari_pki_readiness(
    acme_hosts: list[dict],
    *,
    provider: str = "letsencrypt",
    max_cert_days: int = 47,
    require_ari: bool = True,
    http_get=None,
) -> dict:
    """Audit server ACME/ACR automation fleets against live CA directory capabilities & 47-day short-lived cert readiness."""
    caps = fetch_acme_directory_capabilities(provider, http_get=http_get)
    findings = []

    for row in acme_hosts or []:
        host = str(row.get("host") or "")
        proto = str(row.get("acme_protocol") or "v2").strip().lower()
        uses_ari = bool(row.get("uses_ari"))
        try:
            days = int(row.get("cert_lifetime_days") or 90)
        except (TypeError, ValueError):
            days = 90
        if proto != "v2":
            findings.append({
                "severity": "critical",
                "type": "deprecated_acme_protocol_version",
                "host": host,
                "acme_protocol": proto,
            })
        if require_ari and caps["supports_ari_rfc9773"] and not uses_ari:
            findings.append({
                "severity": "high",
                "type": "missing_rfc9773_ari_renewal_automation",
                "host": host,
                "provider": caps["provider"],
            })
        if days > int(max_cert_days):
            findings.append({
                "severity": "medium",
                "type": "cert_lifetime_exceeds_shortlived_readiness_target",
                "host": host,
                "cert_lifetime_days": days,
                "max_cert_days": int(max_cert_days),
                "shortlived_profile_available": caps["supports_shortlived_profile"],
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.acme_ari_pki_readiness.v1",
        "provider": caps["provider"],
        "supports_ari_rfc9773": caps["supports_ari_rfc9773"],
        "profiles": caps["profiles"],
        "hosts_audited": len(acme_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
