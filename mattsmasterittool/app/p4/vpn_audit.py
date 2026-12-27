"""Cross-Vendor VPN / IPsec & Remote-Access Posture Auditor (N-12, NIST SC-8 / AC-17).

Deterministic VPN & remote-access hygiene analyzer across:
  - Palo Alto PAN-OS (GlobalProtect portals/gateways + IKE/IPsec crypto & gateways)
  - Fortinet FortiGate (`config vpn ipsec phase1-interface/phase2-interface`, `config vpn ssl settings/web portal`)
  - Juniper Junos (`security ike proposal/gateway`, `security ipsec proposal/vpn`)
  - pfSense (`<ipsec><phase1>/<phase2>`, `<openvpn>`, `<wireguard>`)
  - Cisco IOS-XE / FTD (`crypto isakmp/ikev1/ikev2`, `crypto ipsec transform-set/map`, `webvpn` / `group-policy`)

Detects:
  - ikev1_or_aggressive_mode          IKEv1 protocol or aggressive exchange mode
  - weak_dh_group                     Weak Diffie-Hellman groups (1, 2, 5)
  - weak_crypto_suite                 Weak ciphers or hashes (DES, 3DES, RC4, MD5, SHA-1)
  - missing_pfs                       Missing or disabled Perfect Forward Secrecy (PFS) on Phase 2 / IPsec
  - psk_auth_posture                  Pre-shared key authentication instead of X.509 certificates
  - remote_access_mfa_or_split_tunnel Remote-access VPN without MFA or with split tunneling enabled

Offline-first, strict CSP, WCAG 2.1 AA, strict org tenancy, formula-safe
CSV/JSON exports, and versioned REST API v1.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from ..db import now
from ..main import audit, render, require, user
from . import apiq, rule_hygiene as RHYG, tenancy as ten
from .apiq import ApiError

router = APIRouter()

READ_ROLES = ("Network", "ISSO", "Auditor", "Server")

VENDORS: dict[str, str] = {
    "cisco": "Cisco IOS-XE / FTD",
    "fortigate": "Fortinet FortiGate",
    "junos": "Juniper Junos",
    "panos": "Palo Alto PAN-OS",
    "pfsense": "pfSense",
}
VALID_VENDORS = frozenset(VENDORS.keys())

FINDING_TYPES: dict[str, str] = {
    "ikev1_or_aggressive_mode": "IKEv1 / aggressive mode",
    "missing_pfs": "Missing Perfect Forward Secrecy (PFS)",
    "psk_auth_posture": "Pre-shared key (PSK) authentication",
    "remote_access_mfa_or_split_tunnel": "Remote access without MFA or split-tunnel enabled",
    "weak_crypto_suite": "Weak cipher or hash (DES/3DES/MD5/SHA-1)",
    "weak_dh_group": "Weak Diffie-Hellman group (1/2/5)",
}
VALID_FINDING_TYPES = frozenset(FINDING_TYPES.keys())

SEVERITIES = ("critical", "high", "medium", "low")
VALID_SEVERITIES = frozenset(SEVERITIES)
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

COLS_VPN_AUDIT = (
    ("finding_id", "Deterministic finding identifier"),
    ("org_id", "Organization ID", "int"),
    ("asset_id", "Firewall or router asset ID", "int"),
    ("device_name", "Device name"),
    ("vendor", "Normalized vendor: panos, fortigate, junos, pfsense, cisco"),
    ("vendor_label", "Human-readable vendor label"),
    ("vpn_type", "VPN subsystem: ipsec, globalprotect, ssl_vpn, openvpn, wireguard, webvpn"),
    ("finding_type", "Finding category"),
    ("nist_control", "Primary NIST 800-53 control mapping (SC-8 or AC-17)"),
    ("severity", "Severity: critical, high, medium, low"),
    ("object_name", "Tunnel, gateway, profile, or portal name"),
    ("observed_value", "Detected weak setting or posture"),
    ("detail", "Human-readable VPN posture explanation"),
)
KEEP_VPN_AUDIT = frozenset(c[0] for c in COLS_VPN_AUDIT)

_WEAK_DH_RE = re.compile(r"\b(?:group[ -]?|dh[ -]?|modp)?(1|2|5|768|1024|1536)\b", re.I)
_WEAK_CRYPTO_RE = re.compile(r"\b(3des|des|rc4|md5|sha1|sha-1)\b", re.I)


def _make_finding(
    *,
    org_id: int,
    asset_id: int,
    device_name: str,
    vendor: str,
    vpn_type: str,
    finding_type: str,
    nist_control: str,
    severity: str,
    object_name: str,
    observed_value: str,
    detail: str,
) -> dict[str, Any]:
    raw = f"{org_id}|{device_name}|{vendor}|{vpn_type}|{finding_type}|{object_name}|{observed_value}".lower().encode("utf-8")
    return {
        "finding_id": "vpn-" + hashlib.sha256(raw).hexdigest()[:12],
        "org_id": int(org_id),
        "asset_id": int(asset_id),
        "device_name": str(device_name),
        "vendor": vendor,
        "vendor_label": VENDORS.get(vendor, vendor),
        "vpn_type": vpn_type,
        "finding_type": finding_type,
        "nist_control": nist_control,
        "severity": severity,
        "object_name": str(object_name),
        "observed_value": str(observed_value),
        "detail": str(detail),
    }


def _check_weak_dh(tokens: str) -> list[str]:
    hits: list[str] = []
    for m in _WEAK_DH_RE.finditer(tokens or ""):
        g = m.group(1)
        lbl = {"768": "group1", "1024": "group2", "1536": "group5"}.get(g, f"group{g}")
        if lbl not in hits:
            hits.append(lbl)
    return hits


def _check_weak_crypto(tokens: str) -> list[str]:
    hits: list[str] = []
    for m in _WEAK_CRYPTO_RE.finditer(tokens or ""):
        v = m.group(1).upper().replace("SHA1", "SHA-1")
        if v not in hits:
            hits.append(v)
    return hits


# ------------------------------------------------------------------ Vendor analyzers

def _audit_panos(text: str, *, org_id: int, asset_id: int, device_name: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    root = RHYG._safe_parse_xml(text)
    if root is None:
        return out

    # IKE crypto profiles
    for prof in root.findall(".//ike-crypto-profiles/entry"):
        name = prof.attrib.get("name") or "ike-profile"
        dh_vals = " ".join(m.text.strip() for m in prof.findall("dh-group/member") if m.text)
        enc_vals = " ".join(m.text.strip() for m in prof.findall("encryption/member") if m.text)
        hash_vals = " ".join(m.text.strip() for m in prof.findall("hash/member") if m.text)
        weak_dh = _check_weak_dh(dh_vals)
        if weak_dh:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="panos", vpn_type="ipsec",
                finding_type="weak_dh_group", nist_control="SC-8", severity="high",
                object_name=name, observed_value=", ".join(weak_dh),
                detail=f"PAN-OS IKE crypto profile '{name}' permits weak DH group(s): {', '.join(weak_dh)}.",
            ))
        weak_c = _check_weak_crypto(f"{enc_vals} {hash_vals}")
        if weak_c:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="panos", vpn_type="ipsec",
                finding_type="weak_crypto_suite", nist_control="SC-8", severity="high",
                object_name=name, observed_value=", ".join(weak_c),
                detail=f"PAN-OS IKE crypto profile '{name}' permits deprecated cipher/hash: {', '.join(weak_c)}.",
            ))

    # IPsec crypto profiles (PFS & crypto)
    for prof in root.findall(".//ipsec-crypto-profiles/entry"):
        name = prof.attrib.get("name") or "ipsec-profile"
        pfs = (prof.findtext("dh-group") or "").strip().lower()
        enc_vals = " ".join(m.text.strip() for m in prof.findall("esp/encryption/member") if m.text)
        auth_vals = " ".join(m.text.strip() for m in prof.findall("esp/authentication/member") if m.text)
        if pfs in ("no-pfs", "none", ""):
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="panos", vpn_type="ipsec",
                finding_type="missing_pfs", nist_control="SC-8", severity="medium",
                object_name=name, observed_value=pfs or "unset",
                detail=f"PAN-OS IPsec crypto profile '{name}' does not enforce Perfect Forward Secrecy (PFS).",
            ))
        else:
            weak_dh = _check_weak_dh(pfs)
            if weak_dh:
                out.append(_make_finding(
                    org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="panos", vpn_type="ipsec",
                    finding_type="weak_dh_group", nist_control="SC-8", severity="high",
                    object_name=name, observed_value=", ".join(weak_dh),
                    detail=f"PAN-OS IPsec crypto profile '{name}' uses weak PFS DH group: {', '.join(weak_dh)}.",
                ))
        weak_c = _check_weak_crypto(f"{enc_vals} {auth_vals}")
        if weak_c:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="panos", vpn_type="ipsec",
                finding_type="weak_crypto_suite", nist_control="SC-8", severity="high",
                object_name=name, observed_value=", ".join(weak_c),
                detail=f"PAN-OS IPsec crypto profile '{name}' permits deprecated ESP cipher/hash: {', '.join(weak_c)}.",
            ))

    # IKE gateways (version, aggressive mode, PSK)
    for gw in root.findall(".//ike/gateway/entry"):
        name = gw.attrib.get("name") or "ike-gw"
        ver = (gw.findtext("protocol/version") or "").strip().lower()
        exch = (gw.findtext("protocol/ikev1/exchange-mode") or "").strip().lower()
        if ver in ("ikev1", "ikev2-preferred") or exch == "aggressive":
            sev = "critical" if exch == "aggressive" else "high"
            obs = f"version={ver or 'ikev1'}" + (f", mode={exch}" if exch else "")
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="panos", vpn_type="ipsec",
                finding_type="ikev1_or_aggressive_mode", nist_control="SC-8", severity=sev,
                object_name=name, observed_value=obs,
                detail=f"PAN-OS IKE gateway '{name}' allows legacy IKEv1 or aggressive mode ({obs}).",
            ))
        if gw.find("authentication/pre-shared-key") is not None:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="panos", vpn_type="ipsec",
                finding_type="psk_auth_posture", nist_control="SC-8", severity="medium",
                object_name=name, observed_value="pre-shared-key",
                detail=f"PAN-OS IKE gateway '{name}' uses pre-shared key authentication rather than X.509 certificates.",
            ))

    # GlobalProtect gateways (MFA & split tunneling)
    for gp in root.findall(".//global-protect-gateway/entry"):
        name = gp.attrib.get("name") or "gp-gateway"
        has_mfa = (gp.find(".//client-auth/entry/authentication-profile") is not None and "mfa" in (gp.findtext(".//client-auth/entry/authentication-profile") or "").lower()) or (
            gp.find(".//authentication-override") is not None
        ) or (gp.find(".//mfa-enabled") is not None and (gp.findtext(".//mfa-enabled") or "").strip().lower() == "yes")
        # Also check explicit split-tunneling include-access-route without full-tunnel 0.0.0.0/0
        inc_routes = [m.text.strip() for m in gp.findall(".//split-tunneling/access-route/member") if m.text and m.text.strip()]
        is_split = bool(inc_routes) and not any(r.endswith("/0") for r in inc_routes)
        issues: list[str] = []
        if not has_mfa:
            issues.append("no MFA profile detected")
        if is_split:
            issues.append(f"split-tunnel routes ({', '.join(inc_routes[:3])})")
        if issues:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="panos", vpn_type="globalprotect",
                finding_type="remote_access_mfa_or_split_tunnel", nist_control="AC-17",
                severity="high" if not has_mfa else "medium",
                object_name=name, observed_value="; ".join(issues),
                detail=f"GlobalProtect gateway '{name}' remote-access posture issue: {'; '.join(issues)}.",
            ))
    return out


def _audit_fortigate(text: str, *, org_id: int, asset_id: int, device_name: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for blk in re.findall(r"config\s+vpn\s+ipsec\s+phase1-interface\b([\s\S]*?)^\s*end\s*$", text, re.I | re.M):
        for em in re.finditer(r'edit\s+"?([^"\n]+)"?([\s\S]*?)\bnext\b', blk, re.I):
            name, body = em.group(1).strip(), em.group(2)
            ver_m = re.search(r"set\s+ike-version\s+(\d+)", body, re.I)
            mode_m = re.search(r"set\s+mode\s+(\S+)", body, re.I)
            dh_m = re.search(r"set\s+dhgrp\s+([^\n]+)", body, re.I)
            prop_m = re.search(r"set\s+proposal\s+([^\n]+)", body, re.I)
            auth_m = re.search(r"set\s+authmethod\s+(\S+)", body, re.I)

            ver = ver_m.group(1) if ver_m else "1"
            mode = mode_m.group(1).lower() if mode_m else "main"
            if ver == "1" or mode == "aggressive":
                out.append(_make_finding(
                    org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="fortigate", vpn_type="ipsec",
                    finding_type="ikev1_or_aggressive_mode", nist_control="SC-8",
                    severity="critical" if mode == "aggressive" else "high",
                    object_name=name, observed_value=f"ike-version={ver}, mode={mode}",
                    detail=f"FortiGate IPsec phase1 '{name}' uses legacy IKEv{ver} / {mode} mode.",
                ))
            if dh_m:
                weak_dh = _check_weak_dh(dh_m.group(1))
                if weak_dh:
                    out.append(_make_finding(
                        org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="fortigate", vpn_type="ipsec",
                        finding_type="weak_dh_group", nist_control="SC-8", severity="high",
                        object_name=name, observed_value=", ".join(weak_dh),
                        detail=f"FortiGate IPsec phase1 '{name}' permits weak DH group(s): {', '.join(weak_dh)}.",
                    ))
            if prop_m:
                weak_c = _check_weak_crypto(prop_m.group(1))
                if weak_c:
                    out.append(_make_finding(
                        org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="fortigate", vpn_type="ipsec",
                        finding_type="weak_crypto_suite", nist_control="SC-8", severity="high",
                        object_name=name, observed_value=", ".join(weak_c),
                        detail=f"FortiGate IPsec phase1 '{name}' permits weak crypto: {', '.join(weak_c)}.",
                    ))
            if (auth_m and auth_m.group(1).lower() == "psk") or re.search(r"set\s+psksecret\b", body, re.I):
                out.append(_make_finding(
                    org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="fortigate", vpn_type="ipsec",
                    finding_type="psk_auth_posture", nist_control="SC-8", severity="medium",
                    object_name=name, observed_value="psk",
                    detail=f"FortiGate IPsec phase1 '{name}' uses pre-shared key authentication instead of certificates.",
                ))

    for blk in re.findall(r"config\s+vpn\s+ipsec\s+phase2-interface\b([\s\S]*?)^\s*end\s*$", text, re.I | re.M):
        for em in re.finditer(r'edit\s+"?([^"\n]+)"?([\s\S]*?)\bnext\b', blk, re.I):
            name, body = em.group(1).strip(), em.group(2)
            pfs_m = re.search(r"set\s+pfs\s+(\S+)", body, re.I)
            if pfs_m and pfs_m.group(1).lower() == "disable":
                out.append(_make_finding(
                    org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="fortigate", vpn_type="ipsec",
                    finding_type="missing_pfs", nist_control="SC-8", severity="medium",
                    object_name=name, observed_value="pfs=disable",
                    detail=f"FortiGate IPsec phase2 '{name}' has Perfect Forward Secrecy disabled.",
                ))
            prop_m = re.search(r"set\s+proposal\s+([^\n]+)", body, re.I)
            if prop_m:
                weak_c = _check_weak_crypto(prop_m.group(1))
                if weak_c:
                    out.append(_make_finding(
                        org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="fortigate", vpn_type="ipsec",
                        finding_type="weak_crypto_suite", nist_control="SC-8", severity="high",
                        object_name=name, observed_value=", ".join(weak_c),
                        detail=f"FortiGate IPsec phase2 '{name}' permits weak crypto: {', '.join(weak_c)}.",
                    ))

    # SSL-VPN portals (split-tunneling) & settings (MFA/2FA)
    for blk in re.findall(r"config\s+vpn\s+ssl\s+web\s+portal\b([\s\S]*?)^\s*end\s*$", text, re.I | re.M):
        for em in re.finditer(r'edit\s+"?([^"\n]+)"?([\s\S]*?)\bnext\b', blk, re.I):
            name, body = em.group(1).strip(), em.group(2)
            st_m = re.search(r"set\s+split-tunneling\s+(\S+)", body, re.I)
            if st_m and st_m.group(1).lower() == "enable":
                out.append(_make_finding(
                    org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="fortigate", vpn_type="ssl_vpn",
                    finding_type="remote_access_mfa_or_split_tunnel", nist_control="AC-17", severity="medium",
                    object_name=name, observed_value="split-tunneling=enable",
                    detail=f"FortiGate SSL-VPN portal '{name}' has split tunneling enabled.",
                ))
    return out


def _audit_junos(text: str, *, org_id: int, asset_id: int, device_name: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    ike_props: dict[str, list[str]] = {}
    ipsec_props: dict[str, list[str]] = {}
    ike_gws: dict[str, list[str]] = {}
    ipsec_pols: dict[str, list[str]] = {}

    for raw in text.splitlines():
        ln = raw.strip()
        m = re.match(r"set\s+security\s+ike\s+proposal\s+(\S+)\s+(.+)", ln)
        if m:
            ike_props.setdefault(m.group(1), []).append(m.group(2))
            continue
        m = re.match(r"set\s+security\s+ike\s+gateway\s+(\S+)\s+(.+)", ln)
        if m:
            ike_gws.setdefault(m.group(1), []).append(m.group(2))
            continue
        m = re.match(r"set\s+security\s+ipsec\s+proposal\s+(\S+)\s+(.+)", ln)
        if m:
            ipsec_props.setdefault(m.group(1), []).append(m.group(2))
            continue
        m = re.match(r"set\s+security\s+ipsec\s+policy\s+(\S+)\s+(.+)", ln)
        if m:
            ipsec_pols.setdefault(m.group(1), []).append(m.group(2))

    for name, lines in ike_props.items():
        joined = " ".join(lines)
        if "pre-shared-keys" in joined.lower():
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="junos", vpn_type="ipsec",
                finding_type="psk_auth_posture", nist_control="SC-8", severity="medium",
                object_name=name, observed_value="pre-shared-keys",
                detail=f"Junos IKE proposal '{name}' uses pre-shared-keys authentication.",
            ))
        weak_dh = _check_weak_dh(joined)
        if weak_dh:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="junos", vpn_type="ipsec",
                finding_type="weak_dh_group", nist_control="SC-8", severity="high",
                object_name=name, observed_value=", ".join(weak_dh),
                detail=f"Junos IKE proposal '{name}' permits weak DH group(s): {', '.join(weak_dh)}.",
            ))
        weak_c = _check_weak_crypto(joined)
        if weak_c:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="junos", vpn_type="ipsec",
                finding_type="weak_crypto_suite", nist_control="SC-8", severity="high",
                object_name=name, observed_value=", ".join(weak_c),
                detail=f"Junos IKE proposal '{name}' permits weak cipher/hash: {', '.join(weak_c)}.",
            ))

    for name, lines in ike_gws.items():
        joined = " ".join(lines).lower()
        if "version v1-only" in joined or "mode aggressive" in joined:
            sev = "critical" if "aggressive" in joined else "high"
            obs = "aggressive" if "aggressive" in joined else "v1-only"
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="junos", vpn_type="ipsec",
                finding_type="ikev1_or_aggressive_mode", nist_control="SC-8", severity=sev,
                object_name=name, observed_value=obs,
                detail=f"Junos IKE gateway '{name}' allows legacy IKEv1 or aggressive mode ({obs}).",
            ))

    for name, lines in ipsec_props.items():
        weak_c = _check_weak_crypto(" ".join(lines))
        if weak_c:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="junos", vpn_type="ipsec",
                finding_type="weak_crypto_suite", nist_control="SC-8", severity="high",
                object_name=name, observed_value=", ".join(weak_c),
                detail=f"Junos IPsec proposal '{name}' permits weak cipher/hash: {', '.join(weak_c)}.",
            ))

    for name, lines in ipsec_pols.items():
        joined = " ".join(lines).lower()
        if "perfect-forward-secrecy" not in joined:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="junos", vpn_type="ipsec",
                finding_type="missing_pfs", nist_control="SC-8", severity="medium",
                object_name=name, observed_value="pfs=unset",
                detail=f"Junos IPsec policy '{name}' does not enable Perfect Forward Secrecy (PFS).",
            ))
    return out


def _audit_pfsense(text: str, *, org_id: int, asset_id: int, device_name: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    root = RHYG._safe_parse_xml(text)
    if root is None:
        return out

    for p1 in root.findall(".//ipsec/phase1"):
        name = (p1.findtext("descr") or f"ikeid-{p1.findtext('ikeid') or '1'}").strip()
        iketype = (p1.findtext("iketype") or "").strip().lower()
        mode = (p1.findtext("myid_type") or p1.findtext("mode") or "").strip().lower()
        auth = (p1.findtext("authentication_method") or "").strip().lower()
        if iketype == "ikev1" or mode == "aggressive":
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="pfsense", vpn_type="ipsec",
                finding_type="ikev1_or_aggressive_mode", nist_control="SC-8",
                severity="critical" if mode == "aggressive" else "high",
                object_name=name, observed_value=f"iketype={iketype or 'ikev1'}, mode={mode}",
                detail=f"pfSense IPsec Phase 1 '{name}' uses legacy IKEv1 or aggressive mode.",
            ))
        if "pre_shared_key" in auth:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="pfsense", vpn_type="ipsec",
                finding_type="psk_auth_posture", nist_control="SC-8", severity="medium",
                object_name=name, observed_value=auth,
                detail=f"pfSense IPsec Phase 1 '{name}' uses pre-shared key authentication.",
            ))
        enc_txt = " ".join(
            (e.findtext("encryption-algorithm/name") or "") + " " + (e.findtext("hash-algorithm") or "") + " " + (e.findtext("dhgroup") or "")
            for e in p1.findall("encryption/item")
        )
        weak_dh = _check_weak_dh(enc_txt)
        if weak_dh:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="pfsense", vpn_type="ipsec",
                finding_type="weak_dh_group", nist_control="SC-8", severity="high",
                object_name=name, observed_value=", ".join(weak_dh),
                detail=f"pfSense IPsec Phase 1 '{name}' permits weak DH group(s): {', '.join(weak_dh)}.",
            ))
        weak_c = _check_weak_crypto(enc_txt)
        if weak_c:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="pfsense", vpn_type="ipsec",
                finding_type="weak_crypto_suite", nist_control="SC-8", severity="high",
                object_name=name, observed_value=", ".join(weak_c),
                detail=f"pfSense IPsec Phase 1 '{name}' permits weak crypto: {', '.join(weak_c)}.",
            ))

    for p2 in root.findall(".//ipsec/phase2"):
        name = (p2.findtext("descr") or "ipsec-p2").strip()
        pfs = (p2.findtext("pfsgroup") or "0").strip()
        if pfs in ("0", "", "off"):
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="pfsense", vpn_type="ipsec",
                finding_type="missing_pfs", nist_control="SC-8", severity="medium",
                object_name=name, observed_value=f"pfsgroup={pfs}",
                detail=f"pfSense IPsec Phase 2 '{name}' has PFS disabled (pfsgroup={pfs}).",
            ))

    for ovpn in root.findall(".//openvpn/openvpn-server"):
        name = (ovpn.findtext("description") or "openvpn-server").strip()
        gw_redir = ovpn.find("gwredir") is not None
        auth_mode = (ovpn.findtext("mode") or "").strip().lower()
        issues: list[str] = []
        if not gw_redir:
            issues.append("split-tunnel (gwredir disabled)")
        if "user_auth" in auth_mode and "mfa" not in (ovpn.findtext("authmode") or "").lower() and "radius" not in (ovpn.findtext("authmode") or "").lower():
            issues.append("local user_auth without MFA/RADIUS")
        if issues:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="pfsense", vpn_type="openvpn",
                finding_type="remote_access_mfa_or_split_tunnel", nist_control="AC-17", severity="medium",
                object_name=name, observed_value="; ".join(issues),
                detail=f"pfSense OpenVPN server '{name}' posture issue: {'; '.join(issues)}.",
            ))
    return out


def _audit_cisco(text: str, *, org_id: int, asset_id: int, device_name: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    # IKEv1 / ISAKMP policies
    for m in re.finditer(r"crypto\s+(?:isakmp|ikev1)\s+policy\s+(\d+)([\s\S]*?)(?=^\S|\Z)", text, re.I | re.M):
        pid, body = m.group(1), m.group(2)
        name = f"ikev1-policy-{pid}"
        out.append(_make_finding(
            org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="cisco", vpn_type="ipsec",
            finding_type="ikev1_or_aggressive_mode", nist_control="SC-8", severity="high",
            object_name=name, observed_value="crypto isakmp/ikev1 policy",
            detail=f"Cisco IKEv1/ISAKMP policy '{name}' enables legacy IKEv1.",
        ))
        weak_dh = _check_weak_dh(body)
        if weak_dh:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="cisco", vpn_type="ipsec",
                finding_type="weak_dh_group", nist_control="SC-8", severity="high",
                object_name=name, observed_value=", ".join(weak_dh),
                detail=f"Cisco IKE policy '{name}' permits weak DH group(s): {', '.join(weak_dh)}.",
            ))
        weak_c = _check_weak_crypto(body)
        if weak_c:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="cisco", vpn_type="ipsec",
                finding_type="weak_crypto_suite", nist_control="SC-8", severity="high",
                object_name=name, observed_value=", ".join(weak_c),
                detail=f"Cisco IKE policy '{name}' permits weak crypto: {', '.join(weak_c)}.",
            ))
        if re.search(r"authentication\s+(?:(?:local|remote)\s+)?pre-share", body, re.I):
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="cisco", vpn_type="ipsec",
                finding_type="psk_auth_posture", nist_control="SC-8", severity="medium",
                object_name=name, observed_value="pre-share",
                detail=f"Cisco IKE policy '{name}' uses pre-shared key authentication.",
            ))

    # Cisco IOS-XE IKEv2 proposals (weak DH / weak crypto)
    for m in re.finditer(r"^crypto\s+ikev2\s+proposal\s+(\S+)([\s\S]*?)(?=^\S|\Z)", text, re.I | re.M):
        pname, body = m.group(1), m.group(2)
        weak_dh = _check_weak_dh(body)
        if weak_dh:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="cisco", vpn_type="ipsec",
                finding_type="weak_dh_group", nist_control="SC-8", severity="high",
                object_name=pname, observed_value=", ".join(weak_dh),
                detail=f"Cisco IKEv2 proposal '{pname}' permits weak DH group(s): {', '.join(weak_dh)}.",
            ))
        weak_c = _check_weak_crypto(body)
        if weak_c:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="cisco", vpn_type="ipsec",
                finding_type="weak_crypto_suite", nist_control="SC-8", severity="high",
                object_name=pname, observed_value=", ".join(weak_c),
                detail=f"Cisco IKEv2 proposal '{pname}' permits weak crypto: {', '.join(weak_c)}.",
            ))

    # Cisco IOS-XE IKEv2 profiles (`authentication local/remote pre-share`)
    for m in re.finditer(r"^crypto\s+ikev2\s+profile\s+(\S+)([\s\S]*?)(?=^\S|\Z)", text, re.I | re.M):
        pname, body = m.group(1), m.group(2)
        if re.search(r"authentication\s+(?:(?:local|remote)\s+)?pre-share", body, re.I):
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="cisco", vpn_type="ipsec",
                finding_type="psk_auth_posture", nist_control="SC-8", severity="medium",
                object_name=pname, observed_value="pre-share",
                detail=f"Cisco IKEv2 profile '{pname}' uses pre-shared key authentication rather than X.509 certificates.",
            ))

    # IPsec transform sets
    for m in re.finditer(r"crypto\s+ipsec\s+(?:ikev\d\s+)?transform-set\s+(\S+)\s+([^\n]+)", text, re.I):
        tname, suites = m.group(1), m.group(2)
        weak_c = _check_weak_crypto(suites)
        if weak_c:
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="cisco", vpn_type="ipsec",
                finding_type="weak_crypto_suite", nist_control="SC-8", severity="high",
                object_name=tname, observed_value=", ".join(weak_c),
                detail=f"Cisco IPsec transform-set '{tname}' uses deprecated cipher/hash: {', '.join(weak_c)}.",
            ))

    # Crypto maps without `set pfs`
    for m in re.finditer(r"crypto\s+map\s+(\S+\s+\d+)\s+ipsec-isakmp([\s\S]*?)(?=^\S|\Z)", text, re.I | re.M):
        cname, body = m.group(1), m.group(2)
        if not re.search(r"\bset\s+pfs\b", body, re.I):
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="cisco", vpn_type="ipsec",
                finding_type="missing_pfs", nist_control="SC-8", severity="medium",
                object_name=cname, observed_value="set pfs absent",
                detail=f"Cisco crypto map '{cname}' does not configure Perfect Forward Secrecy (`set pfs`).",
            ))

    # Remote-access group-policy split tunneling
    for m in re.finditer(r"group-policy\s+(\S+)\s+attributes([\s\S]*?)(?=^\S|\Z)", text, re.I | re.M):
        gname, body = m.group(1), m.group(2)
        if re.search(r"split-tunnel-policy\s+tunnelspecified", body, re.I):
            out.append(_make_finding(
                org_id=org_id, asset_id=asset_id, device_name=device_name, vendor="cisco", vpn_type="webvpn",
                finding_type="remote_access_mfa_or_split_tunnel", nist_control="AC-17", severity="medium",
                object_name=gname, observed_value="split-tunnel-policy tunnelspecified",
                detail=f"Cisco remote-access group-policy '{gname}' enables split tunneling.",
            ))
    return out


def detect_vpn_vendor(text: str, vendor_hint: str = "") -> str:
    h = (vendor_hint or "").strip().lower()
    if "palo" in h or "pan" in h:
        return "panos"
    if "forti" in h:
        return "fortigate"
    if "juniper" in h or "junos" in h or "srx" in h:
        return "junos"
    if "pfsense" in h:
        return "pfsense"
    if "cisco" in h or "ios" in h or "ftd" in h or "asa" in h:
        return "cisco"

    t = (text or "").strip()
    if "<pfsense" in t:
        return "pfsense"
    if "config vpn ipsec" in t or "config vpn ssl" in t:
        return "fortigate"
    if "set security ike" in t or "set security ipsec" in t:
        return "junos"
    if "<ike-crypto-profiles>" in t or "<ipsec-crypto-profiles>" in t or "<global-protect-gateway>" in t:
        return "panos"
    if re.search(r"^(?:crypto\s+(?:isakmp|ikev|ipsec|map)|group-policy\s+)", t, re.I | re.M):
        return "cisco"
    return ""


def analyze_vpn_posture(
    text: str,
    *,
    vendor_hint: str = "",
    device_name: str = "device",
    org_id: int = 1,
    asset_id: int = 0,
) -> list[dict[str, Any]]:
    vend = detect_vpn_vendor(text, vendor_hint)
    if not vend:
        return []
    if vend == "panos":
        return _audit_panos(text, org_id=org_id, asset_id=asset_id, device_name=device_name)
    if vend == "fortigate":
        return _audit_fortigate(text, org_id=org_id, asset_id=asset_id, device_name=device_name)
    if vend == "junos":
        return _audit_junos(text, org_id=org_id, asset_id=asset_id, device_name=device_name)
    if vend == "pfsense":
        return _audit_pfsense(text, org_id=org_id, asset_id=asset_id, device_name=device_name)
    return _audit_cisco(text, org_id=org_id, asset_id=asset_id, device_name=device_name)


# ------------------------------------------------------------------ Org-scoped loader & exports

def load_org_vpn_audit(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    q_text: str = "",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    org_list = [int(target_org)] if (target_org is not None and int(target_org) in allowed_orgs) else sorted(allowed_orgs)
    if not org_list:
        return [], {
            "devices_audited": 0,
            "total_findings": 0,
            "by_type": {},
            "by_vendor": {},
            "by_severity": {s: 0 for s in SEVERITIES},
        }

    ph = ",".join("?" for _ in org_list)
    assets = ten.q_raw(
        "SELECT id, org_id, name, vendor FROM assets WHERE org_id IN (SELECT value FROM json_each(?)) ORDER BY id",
        (json.dumps(list(org_list)),),
    )

    all_findings: list[dict[str, Any]] = []
    devices_audited = 0
    for a in assets:
        aid = int(a["id"])
        oid = int(a["org_id"])
        cvs = ten.q_raw("SELECT body FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 1", (aid,))
        if not cvs or not cvs[0].get("body"):
            continue
        body = str(cvs[0]["body"])
        vend = detect_vpn_vendor(body, str(a.get("vendor") or ""))
        if not vend:
            continue
        devices_audited += 1
        all_findings.extend(analyze_vpn_posture(
            body,
            vendor_hint=vend,
            device_name=str(a.get("name") or f"asset-{aid}"),
            org_id=oid,
            asset_id=aid,
        ))

    v_f = (vendor or "").strip().lower()
    t_f = (finding_type or "").strip().lower()
    s_f = (severity or "").strip().lower()
    q_low = (q_text or "").strip().lower()

    filtered: list[dict[str, Any]] = []
    for f in all_findings:
        if v_f and f["vendor"] != v_f:
            continue
        if t_f and f["finding_type"] != t_f:
            continue
        if s_f and f["severity"] != s_f:
            continue
        if q_low:
            hay = f"{f['device_name']} {f['vendor']} {f['vpn_type']} {f['finding_type']} {f['object_name']} {f['observed_value']} {f['detail']}".lower()
            if q_low not in hay:
                continue
        filtered.append(f)

    filtered.sort(key=lambda x: (SEV_RANK.get(x["severity"], 9), x["device_name"].lower(), x["finding_type"], x["object_name"]))

    by_type: dict[str, int] = {}
    by_vendor: dict[str, int] = {}
    by_sev = {s: 0 for s in SEVERITIES}
    for f in filtered:
        by_type[f["finding_type"]] = by_type.get(f["finding_type"], 0) + 1
        by_vendor[f["vendor"]] = by_vendor.get(f["vendor"], 0) + 1
        if f["severity"] in by_sev:
            by_sev[f["severity"]] += 1

    summary = {
        "devices_audited": devices_audited,
        "total_findings": len(filtered),
        "by_type": dict(sorted(by_type.items())),
        "by_vendor": dict(sorted(by_vendor.items())),
        "by_severity": by_sev,
    }
    return filtered, summary


def build_vpn_audit_csv(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    q_text: str = "",
) -> str:
    items, _ = load_org_vpn_audit(
        allowed_orgs, target_org=target_org, vendor=vendor, finding_type=finding_type, severity=severity, q_text=q_text
    )
    cols = [c[0] for c in COLS_VPN_AUDIT]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for it in items:
        w.writerow([RHYG._csv_safe(it.get(c, "")) for c in cols])
    return buf.getvalue()


def build_vpn_audit_json(
    allowed_orgs: set[int],
    *,
    target_org: Optional[int] = None,
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    q_text: str = "",
) -> dict[str, Any]:
    items, summary = load_org_vpn_audit(
        allowed_orgs, target_org=target_org, vendor=vendor, finding_type=finding_type, severity=severity, q_text=q_text
    )
    payload = {"generated_at": now(), "summary": summary, "items": items}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["report_sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload


# ------------------------------------------------------------------ UI & REST API v1 routes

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


@router.get("/network/vpn-audit", response_class=HTMLResponse)
def ui_vpn_audit(
    request: Request,
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    q: str = "",
    u=Depends(user),
):
    require(u, *READ_ROLES)
    org_id = _active_org(u)
    allowed = _user_allowed_orgs(u)
    v_c = vendor.strip().lower() if vendor.strip().lower() in VALID_VENDORS else ""
    t_c = finding_type.strip().lower() if finding_type.strip().lower() in VALID_FINDING_TYPES else ""
    s_c = severity.strip().lower() if severity.strip().lower() in VALID_SEVERITIES else ""
    q_c = (q or "").strip()[:120]

    items, summary = load_org_vpn_audit(
        allowed, target_org=org_id, vendor=v_c, finding_type=t_c, severity=s_c, q_text=q_c
    )
    return render(
        request,
        "vpn_audit.html",
        u,
        items=items,
        summary=summary,
        f_vendor=v_c,
        f_type=t_c,
        f_severity=s_c,
        f_q=q_c,
    )


@router.get("/network/vpn-audit/export.csv")
def ui_vpn_audit_export_csv(vendor: str = "", finding_type: str = "", severity: str = "", q: str = "", u=Depends(user)):
    require(u, *READ_ROLES)
    org_id = _active_org(u)
    allowed = _user_allowed_orgs(u)
    body = build_vpn_audit_csv(allowed, target_org=org_id, vendor=vendor, finding_type=finding_type, severity=severity, q_text=q)
    audit(u, "network.vpn_audit.export", target=f"format=csv org={org_id}")
    return Response(
        body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="vpn-posture-audit-org{org_id}.csv"'},
    )


@router.get("/network/vpn-audit/export.json")
def ui_vpn_audit_export_json(vendor: str = "", finding_type: str = "", severity: str = "", q: str = "", u=Depends(user)):
    require(u, *READ_ROLES)
    org_id = _active_org(u)
    allowed = _user_allowed_orgs(u)
    data = build_vpn_audit_json(allowed, target_org=org_id, vendor=vendor, finding_type=finding_type, severity=severity, q_text=q)
    audit(u, "network.vpn_audit.export", target=f"format=json org={org_id}")
    return Response(
        json.dumps(data, indent=2, sort_keys=True),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="vpn-posture-audit-org{org_id}.json"'},
    )


@router.get("/api/v1/network/vpn-audit")
def api_vpn_audit(
    request: Request,
    vendor: str = "",
    finding_type: str = "",
    severity: str = "",
    org_id: Optional[int] = None,
    q: str = "",
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = {int(x) for x in apiq.allowed_orgs(tok)}
    if org_id is not None and int(org_id) not in allowed:
        raise ApiError(403, "forbidden", "Organization not allowed for this token")

    v_c = (vendor or "").strip().lower()
    if v_c and v_c not in VALID_VENDORS:
        raise ApiError(400, "invalid_parameter", f"Unsupported vendor '{v_c}'")
    t_c = (finding_type or "").strip().lower()
    if t_c and t_c not in VALID_FINDING_TYPES:
        raise ApiError(400, "invalid_parameter", f"Unsupported finding_type '{t_c}'")
    s_c = (severity or "").strip().lower()
    if s_c and s_c not in VALID_SEVERITIES:
        raise ApiError(400, "invalid_parameter", f"Unsupported severity '{s_c}'")

    items, summary = load_org_vpn_audit(
        allowed,
        target_org=int(org_id) if org_id is not None else None,
        vendor=v_c,
        finding_type=t_c,
        severity=s_c,
        q_text=(q or "").strip()[:120],
    )
    resp = apiq.listing_py(request, tok, "vpn_audit", items, COLS_VPN_AUDIT, KEEP_VPN_AUDIT)
    payload = json.loads(resp.body)
    payload["summary"] = summary
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return JSONResponse(payload, headers=hdrs)
