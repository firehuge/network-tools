"""Vendor-Native Firewall Remediation & Rollback Plan Generator.

Turns N-07 cross-vendor rule-hygiene findings (`app.p4.rule_hygiene`) and
semantic network config-drift findings (`app.p4.netcfg_secdiff`) into
deterministic, change-request-ready remediation + verification + atomic
rollback CLI/API plans across 6 enterprise platforms:

  - F5 BIG-IP (tmsh AFM / LTM / sys httpd)
  - Fortinet FortiGate (FortiOS CLI)
  - Cisco IOS-XE (extended ACL + configure replace rollback)
  - Juniper Junos (configure exclusive + commit confirmed 5 + rollback 1)
  - Palo Alto PAN-OS (CLI set/delete + named snapshot rollback)
  - pfSense (pfSsh.php / config.xml + config_backup() rollback)

Strict-CSP UI (`/network/remediation-plan`) and PAT-authenticated REST API
(`POST /api/v1/network/remediation-plan`). Offline-first; never executes live
changes on devices.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from typing import Any, Optional

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from ..main import render, require, user
from . import apiq, netcfg_secdiff, rule_hygiene
from .apiq import ApiError

router = APIRouter()

VENDORS: dict[str, str] = {
    "f5": "F5 BIG-IP (tmsh)",
    "fortigate": "Fortinet FortiGate (FortiOS)",
    "iosxe": "Cisco IOS-XE",
    "junos": "Juniper Junos",
    "mikrotik": "MikroTik RouterOS",
    "panos": "Palo Alto PAN-OS",
    "pfsense": "pfSense (FreeBSD / pfSsh)",
    "vyos": "VyOS (vyatta-cfg)",
}

VALID_VENDORS = frozenset(VENDORS.keys())
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_SAFE_TOKEN_RE = re.compile(r"[^A-Za-z0-9._:/-]+")

COLS_REMEDIATION_PLAN = (
    ("vendor", "Normalized vendor key", "text"),
    ("vendor_label", "Display name of vendor platform", "text"),
    ("device_name", "Target firewall or network device name", "text"),
    ("change_ref", "Change request or CAB ticket reference", "text"),
    ("source", "Input source (rule_hygiene, netcfg_secdiff, or mixed)", "text"),
    ("risk_level", "Highest finding severity across the plan", "text"),
    ("requires_cab", "Whether CAB approval is recommended before execution", "bool"),
    ("step_count", "Total number of remediation steps generated", "int"),
)


class RemediationPlanIn(BaseModel):
    vendor: str = Field(..., description="Target platform: f5, fortigate, iosxe, junos, panos, or pfsense")
    device_name: str = Field("firewall-01", description="Target device hostname or label")
    change_ref: str = Field("", description="Optional change request / CAB reference (e.g. CHG-0042)")
    source: str = Field("rule_hygiene", description="Finding source: rule_hygiene, netcfg_secdiff, or mixed")
    findings: list[dict[str, Any]] = Field(default_factory=list, description="Explicit list of hygiene or drift findings")
    config_text: str = Field("", description="Optional raw firewall config to analyze via N-07 rule hygiene")
    baseline_config: str = Field("", description="Optional baseline config for netcfg_secdiff drift analysis")
    candidate_config: str = Field("", description="Optional candidate config for netcfg_secdiff drift analysis")


def _clean_ident(val: Any, default: str = "RULE-1") -> str:
    raw = str(val or "").strip()
    cleaned = _SAFE_TOKEN_RE.sub("-", raw).strip("-")[:80]
    return cleaned or default


def _clean_rule_id(val: Any, default: str = "10") -> str:
    m = re.search(r"\d+", str(val or ""))
    return m.group(0) if m else default


def _norm_vendor(v: str) -> str:
    k = (v or "").strip().lower()
    aliases = {
        "paloalto": "panos",
        "pan-os": "panos",
        "fortios": "fortigate",
        "cisco_iosxe": "iosxe",
        "cisco-iosxe": "iosxe",
        "juniper": "junos",
        "srx": "junos",
        "bigip": "f5",
        "f5_bigip": "f5",
        "routeros": "mikrotik",
        "chr": "mikrotik",
        "vyatta": "vyos",
    }
    k = aliases.get(k, k)
    if k not in VALID_VENDORS:
        raise ValueError(f"Unsupported vendor '{v}'. Choose one of: {', '.join(sorted(VALID_VENDORS))}")
    return k


def _pre_checks_and_backup(vendor: str, device: str, snap: str) -> tuple[list[str], list[str], list[str]]:
    if vendor == "panos":
        return (
            ["show system info", "show high-availability state", "show jobs processed"],
            [f"configure", f"save config to {snap}.xml", "exit"],
            ["configure", f"load config from {snap}.xml", f'commit description "Rollback {snap}"', "exit"],
        )
    if vendor == "fortigate":
        return (
            ["get system status", "get system ha status", "diagnose sys session stat"],
            [f"execute backup config flash {snap}"],
            [f"execute restore config flash {snap}"],
        )
    if vendor == "pfsense":
        return (
            ["pfctl -si | head -n 20", "ls -lt /cf/conf/backup/ | head -n 5"],
            [f"cp /cf/conf/config.xml /cf/conf/backup/config-{snap}.xml"],
            [
                f"cp /cf/conf/backup/config-{snap}.xml /cf/conf/config.xml",
                "rm -f /tmp/config.cache",
                'pfSsh.php playback reloadall',
            ],
        )
    if vendor == "iosxe":
        return (
            ["show version | include Version", "show ip access-lists summary", "show archive"],
            [f"copy running-config flash:{snap}.cfg"],
            [f"configure replace flash:{snap}.cfg force", "write memory"],
        )
    if vendor == "junos":
        return (
            ["show chassis cluster status", "show system commit | last 5", "show security policies hit-count"],
            ["configure exclusive", f"save /var/tmp/{snap}.conf", "exit"],
            ["configure exclusive", "rollback 1", f'commit comment "Rollback {snap}"', "exit"],
        )
    if vendor == "mikrotik":
        return (
            ["/system resource print", "/ip firewall filter print stats", "/ip ipsec active-peers print"],
            [f"/system backup save name={snap}", f"/export file={snap}-export"],
            [f"/system backup load name={snap}.backup"],
        )
    if vendor == "vyos":
        return (
            ["show version", "show firewall summary", "show ip bgp summary"],
            ["configure", f"save /config/{snap}.boot", "exit"],
            ["configure", f"load /config/{snap}.boot", "commit", "save", "exit"],
        )
    # f5
    return (
        ["tmsh show cm failover-status", "tmsh show sys version | head -n 10", "tmsh list security firewall policy"],
        [f"tmsh save sys ucs /var/local/ucs/{snap}.ucs"],
        [f"tmsh load sys ucs /var/local/ucs/{snap}.ucs no-license"],
    )


def _step_for_finding(vendor: str, f: dict[str, Any], idx: int) -> dict[str, Any]:
    ftype = str(f.get("finding_type") or f.get("code") or f.get("category") or "policy_review").strip().lower()
    sev = str(f.get("severity") or "medium").strip().lower()
    if sev not in _SEV_RANK:
        sev = "medium"
    raw_rule = f.get("rule_name") or f.get("rule") or f.get("line") or f"rule-{idx}"
    rule = _clean_ident(raw_rule, f"rule-{idx}")
    rule_num = _clean_rule_id(raw_rule, str(idx * 10))
    fid = _clean_ident(f.get("finding_id") or f"F-{idx:03d}", f"F-{idx:03d}")
    detail = str(f.get("detail") or f.get("message") or f"Remediate {ftype} on {rule}").strip()
    zone_src = _clean_ident(f.get("src_zone") or "untrust", "untrust")
    zone_dst = _clean_ident(f.get("dst_zone") or "trust", "trust")
    acl_name = _clean_ident(f.get("acl_name") or (rule.split(":")[0] if ":" in rule else "OUTSIDE-IN"), "OUTSIDE-IN")

    apply_cmds: list[str] = []
    verify_cmds: list[str] = []
    rollback_cmds: list[str] = []
    summary = detail

    if vendor == "panos":
        if ftype in ("missing_logging", "logging_disabled"):
            summary = f"Enable session-end logging on PAN-OS security rule '{rule}'"
            apply_cmds = [
                f"set rulebase security rules {rule} log-end yes",
                f"set rulebase security rules {rule} log-setting default-syslog",
            ]
            verify_cmds = [f"show rulebase security rules {rule} | match log"]
            rollback_cmds = [f"set rulebase security rules {rule} log-end no"]
        elif ftype in ("disabled_stale", "shadowed", "redundant", "duplicate", "unused_zero_hit"):
            summary = f"Decommission stale/shadowed PAN-OS security rule '{rule}'"
            apply_cmds = [f"delete rulebase security rules {rule}"]
            verify_cmds = [f"show rulebase security rules {rule}"]
            rollback_cmds = ["# Restore deleted rule from pre-change named XML snapshot (see full rollback script)"]
        elif ftype in ("overly_permissive", "any_any_rule", "exposed_admin_port", "mgmt_plane_exposed"):
            summary = f"Disable overly permissive/exposed PAN-OS rule '{rule}' pending least-privilege scoping"
            apply_cmds = [
                f"set rulebase security rules {rule} disabled yes",
                f'set rulebase security rules {rule} description "Disabled pending least-privilege scoping"',
            ]
            verify_cmds = [f"show rulebase security rules {rule} | match disabled"]
            rollback_cmds = [f"set rulebase security rules {rule} disabled no"]
        elif ftype in ("weak_crypto", "ipsec_peer_changed"):
            summary = f"Harden PAN-OS IKE/IPsec crypto profile for '{rule}' (AES-256-GCM / SHA-384 / DH20)"
            apply_cmds = [
                "set network ike crypto-profiles ike-crypto-profiles mmit-fips-ike encryption aes-256-cbc hash sha384 dh-group group20",
                "set network ike crypto-profiles ipsec-crypto-profiles mmit-fips-ipsec esp encryption aes-256-gcm dh-group group20",
            ]
            verify_cmds = ["show vpn ike-sa", "show vpn ipsec-sa"]
            rollback_cmds = ["# Rebind previous IKE/IPsec crypto profile from pre-change XML snapshot"]
        else:
            summary = f"Document and audit PAN-OS rule '{rule}' ({ftype})"
            apply_cmds = [f'set rulebase security rules {rule} description "Reviewed under change control ({fid})"']
            verify_cmds = [f"show rulebase security rules {rule}"]
            rollback_cmds = [f"delete rulebase security rules {rule} description"]

    elif vendor == "fortigate":
        if ftype in ("missing_logging", "logging_disabled"):
            summary = f"Enable full session logging on FortiGate policy {rule_num}"
            apply_cmds = ["config firewall policy", f"  edit {rule_num}", "    set logtraffic all", "  next", "end"]
            verify_cmds = [f"show firewall policy {rule_num} | grep logtraffic"]
            rollback_cmds = ["config firewall policy", f"  edit {rule_num}", "    set logtraffic utm", "  next", "end"]
        elif ftype in ("disabled_stale", "shadowed", "redundant", "duplicate", "unused_zero_hit"):
            summary = f"Remove stale/shadowed FortiGate policy {rule_num}"
            apply_cmds = ["config firewall policy", f"  delete {rule_num}", "end"]
            verify_cmds = [f"show firewall policy {rule_num}"]
            rollback_cmds = ["# Restore deleted policy from flash backup (see full rollback script)"]
        elif ftype in ("overly_permissive", "any_any_rule", "exposed_admin_port", "mgmt_plane_exposed"):
            summary = f"Disable overly permissive/exposed FortiGate policy {rule_num} pending scoping"
            apply_cmds = [
                "config firewall policy",
                f"  edit {rule_num}",
                "    set status disable",
                f'    set comments "Disabled pending least-privilege scoping ({fid})"',
                "  next",
                "end",
            ]
            verify_cmds = [f"show firewall policy {rule_num} | grep status"]
            rollback_cmds = ["config firewall policy", f"  edit {rule_num}", "    set status enable", "  next", "end"]
        elif ftype in ("weak_crypto", "ipsec_peer_changed"):
            summary = f"Enforce FIPS-aligned AES256-SHA384 / DH20 on FortiGate IPsec phase1 '{rule}'"
            apply_cmds = [
                "config vpn ipsec phase1-interface",
                f"  edit {rule}",
                "    set proposal aes256-sha384 aes256gcm-prfsha384",
                "    set dhgrp 20",
                "  next",
                "end",
            ]
            verify_cmds = [f"diagnose vpn ike gateway list name {rule}"]
            rollback_cmds = ["# Restore prior phase1 proposal from flash backup"]
        else:
            summary = f"Annotate and review FortiGate policy {rule_num} ({ftype})"
            apply_cmds = ["config firewall policy", f"  edit {rule_num}", f'    set comments "Audited ({fid})"', "  next", "end"]
            verify_cmds = [f"show firewall policy {rule_num}"]
            rollback_cmds = ["config firewall policy", f"  edit {rule_num}", "    unset comments", "  next", "end"]

    elif vendor == "pfsense":
        if ftype in ("missing_logging", "logging_disabled"):
            summary = f"Enable packet logging on pfSense filter rule '{rule}'"
            apply_cmds = [
                f'php -r \'require_once("config.inc"); require_once("filter.inc"); $cfg=config_get_path("filter/rule",[]); foreach($cfg as &$r){{if(($r["tracker"]??"")==="{rule_num}"||($r["descr"]??"")==="{rule}")){{$r["log"]="";}}}} config_set_path("filter/rule",$cfg); write_config("Enable logging {fid}"); filter_configure();\'',
            ]
            verify_cmds = [f"pfctl -sr | grep -i '{rule_num}'"]
            rollback_cmds = ["# Restore pre-change config.xml backup and run pfSsh.php playback reloadall"]
        elif ftype in ("disabled_stale", "shadowed", "redundant", "duplicate", "unused_zero_hit", "overly_permissive", "any_any_rule", "exposed_admin_port", "mgmt_plane_exposed"):
            summary = f"Disable high-risk or shadowed pfSense filter rule '{rule}' and reload pf"
            apply_cmds = [
                f'php -r \'require_once("config.inc"); require_once("filter.inc"); $cfg=config_get_path("filter/rule",[]); foreach($cfg as &$r){{if(($r["tracker"]??"")==="{rule_num}"||($r["descr"]??"")==="{rule}")){{$r["disabled"]="";}}}} config_set_path("filter/rule",$cfg); write_config("Disable rule {fid}"); filter_configure();\'',
            ]
            verify_cmds = ["pfctl -sr | head -n 40"]
            rollback_cmds = ["# Restore pre-change config.xml backup and run pfSsh.php playback reloadall"]
        else:
            summary = f"Audit pfSense rule/VPN entry '{rule}' ({ftype})"
            apply_cmds = [f"# Review /cf/conf/config.xml entry '{rule}' ({fid}) and run filter_configure()"]
            verify_cmds = ["pfctl -sr | wc -l"]
            rollback_cmds = ["# Restore pre-change config.xml backup and run pfSsh.php playback reloadall"]

    elif vendor == "iosxe":
        if ftype in ("missing_logging", "logging_disabled"):
            summary = f"Enable syslog logging on IOS-XE ACL '{acl_name}' sequence {rule_num}"
            apply_cmds = [
                f"ip access-list extended {acl_name}",
                f"  ! Verify existing ACE {rule_num} with 'show access-lists {acl_name}', then append 'log'",
                f"  no {rule_num}",
                f"  {rule_num} permit ip any any log ! Replace with exact scoped ACE + log",
                "exit",
            ]
            verify_cmds = [f"show ip access-lists {acl_name}"]
            rollback_cmds = ["# Roll back via 'configure replace flash:<snapshot>.cfg force'"]
        elif ftype in ("disabled_stale", "shadowed", "redundant", "duplicate", "unused_zero_hit", "overly_permissive", "any_any_rule", "exposed_admin_port", "mgmt_plane_exposed"):
            summary = f"Remove shadowed or overly permissive IOS-XE ACE {rule_num} from '{acl_name}'"
            apply_cmds = [f"ip access-list extended {acl_name}", f"  no {rule_num}", "exit"]
            verify_cmds = [f"show ip access-lists {acl_name}"]
            rollback_cmds = ["# Roll back via 'configure replace flash:<snapshot>.cfg force'"]
        elif ftype in ("weak_crypto", "ipsec_peer_changed"):
            summary = f"Enforce Suite-B / FIPS AES-GCM-256 & DH20 on IOS-XE IKEv2 proposal"
            apply_cmds = [
                "crypto ikev2 proposal MMIT-FIPS-PROP",
                "  encryption aes-gcm-256",
                "  prf sha384",
                "  group 20",
                "exit",
            ]
            verify_cmds = ["show crypto ikev2 sa detailed"]
            rollback_cmds = ["# Roll back via 'configure replace flash:<snapshot>.cfg force'"]
        else:
            summary = f"Add audit remark for IOS-XE ACL '{acl_name}' ({ftype})"
            apply_cmds = [f"ip access-list extended {acl_name}", f"  remark Reviewed under {fid}", "exit"]
            verify_cmds = [f"show ip access-lists {acl_name}"]
            rollback_cmds = [f"ip access-list extended {acl_name}", f"  no remark Reviewed under {fid}", "exit"]

    elif vendor == "junos":
        pol_path = f"security policies from-zone {zone_src} to-zone {zone_dst} policy {rule}"
        if ftype in ("missing_logging", "logging_disabled"):
            summary = f"Enable session-close logging on Junos policy '{rule}'"
            apply_cmds = [f"set {pol_path} then log session-close"]
            verify_cmds = [f"show {pol_path} | display set"]
            rollback_cmds = [f"delete {pol_path} then log session-close"]
        elif ftype in ("disabled_stale", "shadowed", "redundant", "duplicate", "unused_zero_hit"):
            summary = f"Delete shadowed/stale Junos security policy '{rule}'"
            apply_cmds = [f"delete {pol_path}"]
            verify_cmds = [f"show {pol_path}"]
            rollback_cmds = ["rollback 1"]
        elif ftype in ("overly_permissive", "any_any_rule", "exposed_admin_port", "mgmt_plane_exposed"):
            summary = f"Deactivate overly permissive/exposed Junos policy '{rule}' with commit confirmed 5"
            apply_cmds = [f"deactivate {pol_path}"]
            verify_cmds = [f"show {pol_path}"]
            rollback_cmds = [f"activate {pol_path}"]
        elif ftype in ("weak_crypto", "ipsec_peer_changed"):
            summary = f"Harden Junos IKE/IPsec proposals to AES-256-GCM / SHA-384 / DH20"
            apply_cmds = [
                "set security ike proposal mmit-fips-ike dh-group group20 authentication-algorithm sha-384 encryption-algorithm aes-256-cbc",
                "set security ipsec proposal mmit-fips-ipsec protocol esp encryption-algorithm aes-256-gcm",
            ]
            verify_cmds = ["show security ike security-associations", "show security ipsec security-associations"]
            rollback_cmds = ["rollback 1"]
        else:
            summary = f"Annotate Junos policy '{rule}' ({ftype})"
            apply_cmds = [f'annotate {pol_path} "Reviewed under {fid}"']
            verify_cmds = [f"show {pol_path}"]
            rollback_cmds = ["rollback 1"]

    elif vendor == "mikrotik":
        if ftype in ("missing_logging", "logging_disabled"):
            summary = f"Enable syslog logging on MikroTik RouterOS filter rule '{rule}'"
            apply_cmds = [f'/ip firewall filter set [find comment~"{rule}"] log=yes log-prefix="MMIT-{fid}"']
            verify_cmds = [f'/ip firewall filter print where comment~"{rule}"']
            rollback_cmds = [f'/ip firewall filter set [find comment~"{rule}"] log=no']
        elif ftype in ("disabled_stale", "shadowed", "redundant", "duplicate", "unused_zero_hit"):
            summary = f"Remove stale/shadowed MikroTik RouterOS filter rule '{rule}'"
            apply_cmds = [f'/ip firewall filter remove [find comment~"{rule}"]']
            verify_cmds = ["/ip firewall filter print count-only"]
            rollback_cmds = ["# Restore pre-change RouterOS .backup archive (see full rollback script)"]
        elif ftype in ("overly_permissive", "any_any_rule", "exposed_admin_port", "mgmt_plane_exposed"):
            summary = f"Disable overly permissive/exposed MikroTik RouterOS rule '{rule}' pending scoping"
            apply_cmds = [f'/ip firewall filter disable [find comment~"{rule}"]']
            verify_cmds = [f'/ip firewall filter print where comment~"{rule}"']
            rollback_cmds = [f'/ip firewall filter enable [find comment~"{rule}"]']
        elif ftype in ("weak_crypto", "ipsec_peer_changed"):
            summary = f"Harden MikroTik RouterOS IPsec proposal '{rule}' to AES-256-GCM / SHA-384 / MODP4096"
            apply_cmds = [f'/ip ipsec proposal set [find name="{rule}"] enc-algorithms=aes-256-gcm auth-algorithms=sha384 pfs-group=modp4096']
            verify_cmds = ["/ip ipsec proposal print detail"]
            rollback_cmds = ["# Restore prior IPsec proposal from pre-change .backup archive"]
        else:
            summary = f"Annotate MikroTik RouterOS rule '{rule}' for change audit ({ftype})"
            apply_cmds = [f'/ip firewall filter set [find comment~"{rule}"] comment="{rule} [audited {fid}]"']
            verify_cmds = [f'/ip firewall filter print where comment~"{rule}"']
            rollback_cmds = [f'/ip firewall filter set [find comment~"{rule}"] comment="{rule}"']

    elif vendor == "vyos":
        base = f"firewall ipv4 forward filter rule {rule_num}"
        if ftype in ("missing_logging", "logging_disabled"):
            summary = f"Enable packet logging on VyOS rule {rule_num}"
            apply_cmds = [f"set {base} log enable"]
            verify_cmds = [f"show {base}"]
            rollback_cmds = [f"delete {base} log"]
        elif ftype in ("disabled_stale", "shadowed", "redundant", "duplicate", "unused_zero_hit"):
            summary = f"Delete shadowed/stale VyOS firewall rule {rule_num}"
            apply_cmds = [f"delete {base}"]
            verify_cmds = [f"show {base}"]
            rollback_cmds = ["# Restore pre-change /config/<snap>.boot and commit"]
        elif ftype in ("overly_permissive", "any_any_rule", "exposed_admin_port", "mgmt_plane_exposed"):
            summary = f"Disable overly permissive/exposed VyOS rule {rule_num} with commit-confirm 5"
            apply_cmds = [f"set {base} disable", f'set {base} description "Disabled pending scoping ({fid})"']
            verify_cmds = [f"show {base}"]
            rollback_cmds = [f"delete {base} disable"]
        elif ftype in ("weak_crypto", "ipsec_peer_changed"):
            summary = f"Enforce AES-256-GCM / SHA-384 / DH20 on VyOS IPsec IKE/ESP groups"
            apply_cmds = [
                "set vpn ipsec ike-group MMIT-FIPS proposal 10 encryption aes256gcm128",
                "set vpn ipsec ike-group MMIT-FIPS proposal 10 hash sha384",
                "set vpn ipsec ike-group MMIT-FIPS proposal 10 dh-group 20",
            ]
            verify_cmds = ["show vpn ike sa", "show vpn ipsec sa"]
            rollback_cmds = ["# Restore pre-change /config/<snap>.boot and commit"]
        else:
            summary = f"Annotate VyOS rule {rule_num} for change audit ({ftype})"
            apply_cmds = [f'set {base} description "Audited ({fid})"']
            verify_cmds = [f"show {base}"]
            rollback_cmds = [f"delete {base} description"]

    else:  # f5
        if ftype in ("missing_logging", "logging_disabled"):
            summary = f"Enable AFM logging on F5 BIG-IP firewall rule '{rule}'"
            apply_cmds = [f"tmsh modify security firewall policy /Common/edge-policy rules modify {{ {rule} {{ log yes }} }}"]
            verify_cmds = ["tmsh list security firewall policy /Common/edge-policy"]
            rollback_cmds = [f"tmsh modify security firewall policy /Common/edge-policy rules modify {{ {rule} {{ log no }} }}"]
        elif ftype in ("disabled_stale", "shadowed", "redundant", "duplicate", "unused_zero_hit"):
            summary = f"Delete shadowed/stale F5 BIG-IP AFM rule '{rule}'"
            apply_cmds = [f"tmsh modify security firewall policy /Common/edge-policy rules delete {{ {rule} }}"]
            verify_cmds = ["tmsh list security firewall policy /Common/edge-policy"]
            rollback_cmds = ["# Restore pre-change UCS archive if full rule reconstruction is required"]
        elif ftype in ("overly_permissive", "any_any_rule", "exposed_admin_port", "mgmt_plane_exposed"):
            summary = f"Disable overly permissive F5 BIG-IP AFM rule '{rule}' pending scoping"
            apply_cmds = [f"tmsh modify security firewall policy /Common/edge-policy rules modify {{ {rule} {{ status disabled }} }}"]
            verify_cmds = ["tmsh list security firewall policy /Common/edge-policy"]
            rollback_cmds = [f"tmsh modify security firewall policy /Common/edge-policy rules modify {{ {rule} {{ status enabled }} }}"]
        elif ftype in ("weak_crypto", "ipsec_peer_changed"):
            summary = f"Disable TLSv1.0/1.1 & weak ciphers on F5 BIG-IP Client-SSL profile '{rule}'"
            apply_cmds = [
                f"tmsh modify ltm profile client-ssl /Common/{rule} options {{ dont-insert-empty-fragments no-tlsv1 no-tlsv1.1 no-sslv3 }} ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384'",
            ]
            verify_cmds = [f"tmsh list ltm profile client-ssl /Common/{rule}"]
            rollback_cmds = ["# Restore prior Client-SSL profile from pre-change UCS archive"]
        else:
            summary = f"Tag F5 BIG-IP object '{rule}' for change review ({ftype})"
            apply_cmds = [f'tmsh modify security firewall policy /Common/edge-policy description "Audited ({fid})"']
            verify_cmds = ["tmsh list security firewall policy /Common/edge-policy"]
            rollback_cmds = ['tmsh modify security firewall policy /Common/edge-policy description none']

    return {
        "finding_id": fid,
        "finding_type": ftype,
        "severity": sev,
        "rule_name": rule,
        "summary": summary,
        "apply_commands": apply_cmds,
        "verify_commands": verify_cmds,
        "rollback_commands": rollback_cmds,
    }


def _commit_footer(vendor: str, snap: str) -> list[str]:
    if vendor == "panos":
        return [f'commit description "MMIT remediation {snap}"', "exit"]
    if vendor == "junos":
        return [f'commit confirmed 5 comment "MMIT remediation {snap}"', "# After verifying connectivity, run: commit", "exit"]
    if vendor == "iosxe":
        return ["end", "write memory"]
    if vendor == "f5":
        return ["tmsh save sys config"]
    if vendor == "vyos":
        return ["commit-confirm 5", "# After verifying connectivity, run: confirm && save", "exit"]
    if vendor == "mikrotik":
        return ["# RouterOS applies changes immediately; verify state via /ip firewall connection print count-only"]
    if vendor == "fortigate":
        return ["# FortiOS applies each block on 'end'; verify HA sync via 'get system ha status'"]
    return ["# pfSense applies rules via filter_configure(); verify state table via 'pfctl -ss | head'"]



_ROLLBACK_ETA_MINUTES: dict[str, int] = {
    "junos": 2,
    "panos": 3,
    "iosxe": 3,
    "vyos": 3,
    "mikrotik": 4,
    "f5": 4,
    "fortigate": 5,
    "pfsense": 5,
}


def compute_blast_radius(
    vendor: str,
    steps: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute executive & CAB Pre-Change Blast-Radius Preview before applying firewall remediation."""
    v = _norm_vendor(vendor)
    affected_rules: list[str] = []
    seen_rules: set[str] = set()
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    touches_any_any = False
    touches_mgmt = False
    touches_logging_only = bool(steps)

    for s in steps:
        sev = str(s.get("severity") or "medium").lower()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        rname = str(s.get("rule_name") or "").strip()
        if rname and rname not in seen_rules:
            seen_rules.add(rname)
            affected_rules.append(rname)
        blob = " ".join([
            str(s.get("finding_id") or ""),
            str(s.get("summary") or ""),
            " ".join(str(c) for c in (s.get("apply_commands") or [])),
        ]).lower()
        if any(k in blob for k in ("any-any", "any/any", "overly broad", "disabled yes", "set status disable", "deactivate", "drop", "deny")):
            touches_any_any = True
            touches_logging_only = False
        if any(k in blob for k in ("ssh", "rdp", "https", "443", "22", "3389", "mgmt", "management", "httpd", "telnet", "winbox")):
            touches_mgmt = True
            touches_logging_only = False
        if "log" not in blob:
            touches_logging_only = False

    # Extract unique zones/interfaces mentioned in findings if present
    zones: set[str] = set()
    for f in findings or []:
        for key in ("zone", "src_zone", "dst_zone", "interface", "srcintf", "dstintf", "from_zone", "to_zone"):
            val = str(f.get(key) or "").strip()
            if val and val.lower() not in ("any", "all"):
                zones.add(val[:40])

    # Deterministic 0-100 blast score
    score = (
        sev_counts["critical"] * 28
        + sev_counts["high"] * 16
        + sev_counts["medium"] * 8
        + sev_counts["low"] * 3
        + (15 if touches_mgmt else 0)
        + (12 if touches_any_any else 0)
        + min(len(affected_rules) * 4, 20)
    )
    if touches_logging_only:
        score = min(score, 20)
    score = max(0, min(100, score))

    if score >= 75:
        tier = "critical"
        window = "emergency_or_maintenance_window"
        signoffs = ["Network Engineer", "ISSO / Security", "CAB Chair"]
    elif score >= 45:
        tier = "high"
        window = "change_window"
        signoffs = ["Network Engineer", "ISSO / Security", "CAB Chair"]
    elif score >= 20:
        tier = "moderate"
        window = "change_window"
        signoffs = ["Network Engineer", "ISSO / Security"]
    else:
        tier = "low"
        window = "standard_business_hours"
        signoffs = ["Network Engineer"]

    if not steps:
        session_impact = "none"
    elif touches_mgmt:
        session_impact = "management_plane_risk"
    elif touches_any_any:
        session_impact = "existing_sessions_may_drop"
    elif touches_logging_only:
        session_impact = "none"
    else:
        session_impact = "scoped_traffic_policy_shift"

    return {
        "blast_score": score,
        "blast_tier": tier,
        "affected_rule_count": len(affected_rules),
        "affected_rules": affected_rules[:50],
        "affected_zones": sorted(zones)[:25],
        "severity_breakdown": sev_counts,
        "session_impact": session_impact,
        "recommended_window": window,
        "cab_signoffs_required": signoffs,
        "rollback_eta_minutes": _ROLLBACK_ETA_MINUTES.get(v, 5),
    }



SAMPLE_CONFIGS: dict[str, str] = {
    "panos": (
        "set rulebase security rules ALLOW-ANY-LEGACY from untrust to trust source any destination any service any action allow\n"
        "set rulebase security rules ALLOW-SSH-MGMT from untrust to trust source any destination 198.51.100.10/32 service tcp-22 action allow\n"
        "set rulebase security rules ALLOW-WEB-APP from untrust to dmz source any destination 203.0.113.20/32 service tcp-443 action allow\n"
    ),
    "fortigate": (
        "config firewall policy\n"
        "    edit 10\n"
        "        set name \"LEGACY-ANY-ALLOW\"\n"
        "        set srcintf \"wan1\"\n"
        "        set dstintf \"lan\"\n"
        "        set srcaddr \"all\"\n"
        "        set dstaddr \"all\"\n"
        "        set service \"ALL\"\n"
        "        set action accept\n"
        "        set logtraffic disable\n"
        "    next\n"
        "    edit 20\n"
        "        set name \"MGMT-SSH\"\n"
        "        set srcintf \"wan1\"\n"
        "        set dstintf \"mgmt\"\n"
        "        set srcaddr \"all\"\n"
        "        set dstaddr \"198.51.100.10\"\n"
        "        set service \"SSH\"\n"
        "        set action accept\n"
        "        set logtraffic all\n"
        "    next\n"
        "end\n"
    ),
    "iosxe": (
        "ip access-list extended EDGE-IN\n"
        " permit ip any any\n"
        " permit tcp any host 198.51.100.10 eq 22\n"
        " permit tcp any host 203.0.113.20 eq 443\n"
    ),
    "junos": (
        "set security policies from-zone untrust to-zone trust policy ALLOW-ALL match source-address any destination-address any application any\n"
        "set security policies from-zone untrust to-zone trust policy ALLOW-ALL then permit\n"
        "set security policies from-zone untrust to-zone dmz policy ALLOW-SSH match source-address any destination-address 198.51.100.10/32 application junos-ssh\n"
        "set security policies from-zone untrust to-zone dmz policy ALLOW-SSH then permit\n"
    ),
    "pfsense": (
        "<pfsense><filter>"
        "<rule><type>pass</type><interface>wan</interface><protocol>any</protocol><source><any/></source><destination><any/></destination><descr>Legacy Any-Any</descr></rule>"
        "<rule><type>pass</type><interface>wan</interface><protocol>tcp</protocol><source><any/></source><destination><address>198.51.100.10</address><port>22</port></destination><descr>WAN SSH</descr></rule>"
        "</filter></pfsense>\n"
    ),
    "f5": (
        "security firewall rule-list EDGE-POLICY {\n"
        "    rules {\n"
        "        allow-any { action accept ip-protocol any source { addresses { any } } destination { addresses { any } } }\n"
        "        allow-ssh { action accept ip-protocol tcp source { addresses { any } } destination { addresses { 198.51.100.10/32 } ports { 22 } } }\n"
        "    }\n"
        "}\n"
    ),
    "mikrotik": (
        "/ip firewall filter\n"
        "add chain=forward action=accept comment=\"LEGACY-ANY-ALLOW\"\n"
        "add chain=input protocol=tcp dst-port=22 action=accept comment=\"WAN-SSH\"\n"
    ),
    "vyos": (
        "set firewall ipv4 forward filter rule 10 action accept\n"
        "set firewall ipv4 forward filter rule 10 description 'LEGACY-ANY-ALLOW'\n"
        "set firewall ipv4 input filter rule 20 action accept\n"
        "set firewall ipv4 input filter rule 20 protocol tcp\n"
        "set firewall ipv4 input filter rule 20 destination port 22\n"
    ),
}


def compute_compliance_scorecard(
    vendor: str,
    steps: list[dict[str, Any]],
    blast_radius: dict[str, Any],
) -> dict[str, Any]:
    """Map firewall remediation findings to NIST 800-53 Rev 5, PCI-DSS v4.0, DISA STIG, and CIS controls."""
    blobs = [
        " ".join([
            str(s.get("finding_id") or ""),
            str(s.get("summary") or ""),
            " ".join(str(c) for c in (s.get("apply_commands") or [])),
        ]).lower()
        for s in (steps or [])
    ]
    joined = "\n".join(blobs)

    has_any_any = any(k in joined for k in ("any-any", "any/any", "overly broad", "disabled yes", "set status disable"))
    has_mgmt_exposed = any(k in joined for k in ("ssh", "rdp", "telnet", "winbox", "22", "3389", "mgmt", "management", "httpd"))
    has_logging_gap = any(k in joined for k in ("logtraffic", "log-end", "no-log", "logging", "log disabled"))
    has_cleartext = any(k in joined for k in ("telnet", "http ", "port 80", "ftp", "snmpv2", "cleartext"))

    controls = [
        {
            "id": "SC-7 / AC-4",
            "framework": "NIST SP 800-53 Rev 5",
            "title": "Boundary Protection & Deny-by-Default (No Any-Any)",
            "status": "fail" if has_any_any else "pass",
            "crosswalk": "PCI-DSS 4.0 Req 1.2.1 | DISA NET-FW-000100 | CIS-FW-4.1",
            "mitre_attack": ["T1190", "T1046", "T1572", "T1048"],
        },
        {
            "id": "CM-7 / AC-17",
            "framework": "NIST SP 800-53 Rev 5",
            "title": "Management Plane Least-Privilege Isolation (SSH/RDP/Admin)",
            "status": "fail" if has_mgmt_exposed else "pass",
            "crosswalk": "PCI-DSS 4.0 Req 1.3.1 | DISA NET-FW-000220 | CIS-FW-4.4",
            "mitre_attack": ["T1133", "T1021"],
        },
        {
            "id": "AU-2 / AU-12",
            "framework": "NIST SP 800-53 Rev 5",
            "title": "Security Policy Audit Logging Enabled",
            "status": "fail" if has_logging_gap else "pass",
            "crosswalk": "PCI-DSS 4.0 Req 10.2.1 | DISA NET-FW-000310 | CIS-FW-8.2",
            "mitre_attack": ["T1562.004", "T1595"],
        },
        {
            "id": "SC-8",
            "framework": "NIST SP 800-53 Rev 5",
            "title": "Transmission Confidentiality (No Cleartext Protocols)",
            "status": "fail" if has_cleartext else "pass",
            "crosswalk": "PCI-DSS 4.0 Req 4.2.1 | DISA NET-FW-000410 | CIS-FW-3.10",
            "mitre_attack": ["T1040", "T1557"],
        },
    ]

    passed = sum(1 for c in controls if c["status"] == "pass")
    failed = len(controls) - passed
    sev = blast_radius.get("severity_breakdown") or {}
    penalty = (
        int(sev.get("critical", 0)) * 22
        + int(sev.get("high", 0)) * 14
        + int(sev.get("medium", 0)) * 7
        + int(sev.get("low", 0)) * 3
    )
    score = max(0, min(100, 100 - penalty))
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    exposed_mitre = sorted({
        tid
        for c in controls
        if c["status"] == "fail"
        for tid in c.get("mitre_attack", [])
    })
    return {
        "vendor": _norm_vendor(vendor),
        "score": score,
        "grade": grade,
        "passed_controls": passed,
        "failed_controls": failed,
        "total_controls": len(controls),
        "exposed_mitre_techniques": exposed_mitre,
        "controls": controls,
    }


def generate_remediation_plan(
    vendor: str,
    findings: list[dict[str, Any]],
    *,
    device_name: str = "firewall-01",
    change_ref: str = "",
    source: str = "rule_hygiene",
) -> dict[str, Any]:
    v = _norm_vendor(vendor)
    dev = _clean_ident(device_name, "firewall-01")
    chg = _clean_ident(change_ref, "CHG-DRAFT") if change_ref else "CHG-DRAFT"
    snap = _clean_ident(f"pre-{chg}-{dev}", "pre-change")[:48]

    pre_checks, backup_cmds, full_rb_cmds = _pre_checks_and_backup(v, dev, snap)
    ordered = sorted(findings or [], key=lambda x: -_SEV_RANK.get(str(x.get("severity") or "medium").lower(), 2))
    steps = [_step_for_finding(v, item, i + 1) for i, item in enumerate(ordered)]

    max_sev = "info"
    for s in steps:
        if _SEV_RANK.get(s["severity"], 0) > _SEV_RANK.get(max_sev, 0):
            max_sev = s["severity"]
    blast_radius = compute_blast_radius(v, steps, ordered)
    compliance_scorecard = compute_compliance_scorecard(v, steps, blast_radius)
    requires_cab = max_sev in ("critical", "high") or len(steps) >= 3 or blast_radius["blast_tier"] in ("high", "critical")

    apply_lines: list[str] = [f"# MMIT Remediation Plan — {VENDORS[v]} ({dev}) [{chg}]", "# 1. Pre-flight Backup"]
    apply_lines.extend(backup_cmds)
    if v == "panos":
        apply_lines.append("configure")
    elif v == "junos":
        apply_lines.append("configure exclusive")
    elif v == "iosxe":
        apply_lines.append("configure terminal")
    elif v == "vyos":
        apply_lines.append("configure")
    apply_lines.append("# 2. Remediation Steps")
    for s in steps:
        apply_lines.append(f"# [{s['severity'].upper()}] {s['finding_id']}: {s['summary']}")
        apply_lines.extend(s["apply_commands"])
    apply_lines.append("# 3. Commit / Save")
    apply_lines.extend(_commit_footer(v, snap))

    rb_lines: list[str] = [f"# MMIT Atomic Rollback Plan — {VENDORS[v]} ({dev}) [{chg}]"]
    rb_lines.extend(full_rb_cmds)
    rb_lines.append("# Per-step inverse commands (if targeted rollback is preferred):")
    for s in reversed(steps):
        rb_lines.append(f"# Undo {s['finding_id']} ({s['rule_name']})")
        rb_lines.extend(s["rollback_commands"])

    md_lines = [
        f"# Firewall Remediation & Rollback Plan — {dev}",
        f"- **Platform:** {VENDORS[v]} (`{v}`)",
        f"- **Change Reference:** `{chg}`",
        f"- **Source:** `{source}`",
        f"- **Risk Level:** `{max_sev}` | **CAB Approval Recommended:** `{'yes' if requires_cab else 'no'}`",
        f"- **Steps:** `{len(steps)}`",
        "",
        "## Pre-Change Blast-Radius Preview",
        f"- **Blast Score:** `{blast_radius['blast_score']}/100` (`{blast_radius['blast_tier']}`)",
        f"- **Session Impact:** `{blast_radius['session_impact']}` | **Recommended Window:** `{blast_radius['recommended_window']}`",
        f"- **Affected Rules (`{blast_radius['affected_rule_count']}`):** {', '.join(f'`{r}`' for r in blast_radius['affected_rules'][:15]) or 'none'}",
        f"- **Required Sign-Offs:** {', '.join(blast_radius['cab_signoffs_required'])} | **Atomic Rollback ETA:** `~{blast_radius['rollback_eta_minutes']} min`",
        "",
        "## Zero-Trust Compliance Scorecard (NIST 800-53 / PCI-DSS 4.0 / DISA STIG)",
        f"- **Posture Score:** `{compliance_scorecard['score']}/100` (Grade **`{compliance_scorecard['grade']}`**) — `{compliance_scorecard['passed_controls']}/{compliance_scorecard['total_controls']}` baseline controls passing",
        *[
            f"- `[{c['status'].upper()}]` **{c['id']}** ({c['title']}) — {c['crosswalk']}"
            for c in compliance_scorecard["controls"]
        ],
        "",
        "## Pre-Checks",
        "```text",
        *pre_checks,
        "```",
        "",
        "## Apply Script",
        "```text",
        *apply_lines,
        "```",
        "",
        "## Atomic Rollback Script",
        "```text",
        *rb_lines,
        "```",
    ]

    return {
        "vendor": v,
        "vendor_label": VENDORS[v],
        "device_name": dev,
        "change_ref": chg,
        "source": source,
        "risk_level": max_sev,
        "requires_cab": requires_cab,
        "step_count": len(steps),
        "blast_radius": blast_radius,
        "compliance_scorecard": compliance_scorecard,
        "pre_checks": pre_checks,
        "backup_commands": backup_cmds,
        "remediation_steps": steps,
        "full_apply_script": "\n".join(apply_lines),
        "full_rollback_script": "\n".join(rb_lines),
        "markdown_change_plan": "\n".join(md_lines),
    }


def plan_from_config(
    vendor: str,
    config_text: str,
    *,
    device_name: str = "firewall-01",
    change_ref: str = "",
) -> dict[str, Any]:
    v = _norm_vendor(vendor)
    hygiene_vendor = v if v in rule_hygiene.VENDORS else ""
    _, rules = rule_hygiene.parse_vendor_config(config_text, vendor=hygiene_vendor)
    findings = rule_hygiene.analyze_rules(rules, vendor=hygiene_vendor or v, device_name=device_name)
    return generate_remediation_plan(v, findings, device_name=device_name, change_ref=change_ref, source="rule_hygiene")


def plan_from_drift(
    vendor: str,
    baseline_config: str,
    candidate_config: str,
    *,
    device_name: str = "firewall-01",
    change_ref: str = "",
) -> dict[str, Any]:
    v = _norm_vendor(vendor)
    drift = netcfg_secdiff.analyze_config_drift(baseline_config, candidate_config, vendor=v)
    return generate_remediation_plan(
        v,
        drift.get("findings") or [],
        device_name=device_name,
        change_ref=change_ref,
        source="netcfg_secdiff",
    )


# ------------------------------------------------------------------ Strict-CSP UI

@router.get("/network/remediation-plan", response_class=HTMLResponse)
def ui_remediation_plan(
    request: Request,
    u=Depends(user),
):
    require(u, "Network", "ISSO", "Auditor", "Server")
    return render(
        request,
        "fw_remediation.html",
        u,
        vendors=sorted(VENDORS.items()),
        plan=None,
        error="",
        form_vendor="panos",
        form_device="edge-fw-01",
        form_change_ref="CHG-0001",
        form_mode="hygiene",
        form_config="",
        form_baseline="",
        form_candidate="",
    )


@router.post("/network/remediation-plan", response_class=HTMLResponse)
def ui_remediation_plan_post(
    request: Request,
    vendor: str = Form("panos"),
    device_name: str = Form("edge-fw-01"),
    change_ref: str = Form("CHG-0001"),
    mode: str = Form("hygiene"),
    config_text: str = Form(""),
    baseline_config: str = Form(""),
    candidate_config: str = Form(""),
    use_sample: str = Form(""),
    u=Depends(user),
):
    require(u, "Network", "ISSO", "Auditor", "Server")
    if use_sample.strip().lower() in ("1", "true", "yes") or (mode != "drift" and not config_text.strip() and use_sample):
        v_key = _norm_vendor(vendor) if vendor in VENDORS else "panos"
        config_text = SAMPLE_CONFIGS.get(v_key, SAMPLE_CONFIGS["panos"])
        mode = "hygiene"
    plan = None
    error = ""
    try:
        if mode == "drift":
            plan = plan_from_drift(vendor, baseline_config, candidate_config, device_name=device_name, change_ref=change_ref)
        else:
            plan = plan_from_config(vendor, config_text, device_name=device_name, change_ref=change_ref)
    except Exception as exc:
        error = str(exc)
    return render(
        request,
        "fw_remediation.html",
        u,
        vendors=sorted(VENDORS.items()),
        plan=plan,
        error=error,
        form_vendor=vendor,
        form_device=device_name,
        form_change_ref=change_ref,
        form_mode=mode,
        form_config=config_text,
        form_baseline=baseline_config,
        form_candidate=candidate_config,
    )


# ------------------------------------------------------------------ REST API

@router.post("/api/v1/network/remediation-plan")
async def api_network_remediation_plan(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        raw = await request.json()
        body = RemediationPlanIn(**(raw if isinstance(raw, dict) else {}))
    except Exception as exc:
        raise ApiError(400, "invalid_body", f"Invalid request payload: {exc}")

    try:
        if body.findings:
            plan = generate_remediation_plan(
                body.vendor,
                body.findings,
                device_name=body.device_name,
                change_ref=body.change_ref,
                source=body.source or "mixed",
            )
        elif body.baseline_config or body.candidate_config:
            plan = plan_from_drift(
                body.vendor,
                body.baseline_config,
                body.candidate_config,
                device_name=body.device_name,
                change_ref=body.change_ref,
            )
        elif body.config_text:
            plan = plan_from_config(
                body.vendor,
                body.config_text,
                device_name=body.device_name,
                change_ref=body.change_ref,
            )
        else:
            raise ApiError(400, "invalid_parameter", "Provide findings, config_text, or baseline_config + candidate_config")
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))

    return JSONResponse(plan)


# ------------------------------------------------------------------ CAB Remediation Pack (.zip)

def _safe_slug(value: str, fallback: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", (value or "").strip()).strip(".-")
    return (slug[:48] or fallback)


def build_remediation_pack_zip(plan: dict[str, Any]) -> tuple[bytes, str, str]:
    """Build a deterministic, SHA-256-verified CAB remediation pack ZIP archive.

    Contains:
      - README-CAB.md   (Markdown CAB change request & risk summary)
      - plan.json       (Canonical JSON plan payload)
      - 01-precheck.txt (Pre-checks + pre-flight backup commands)
      - 02-apply.txt    (Vendor-native apply script)
      - 03-verify.txt   (Per-step post-change verification commands)
      - 04-rollback.txt (Atomic rollback script)
      - SHA256SUMS.txt  (SHA-256 digest manifest of all 6 artifacts)
    """
    precheck_lines = [
        f"# Pre-Checks — {plan.get('device_name', 'device')} ({plan.get('vendor_label', plan.get('vendor', ''))})",
        f"# Change Ref: {plan.get('change_ref', 'CHG-0001')}",
        "",
        *list(plan.get("pre_checks") or []),
        "",
        "# Pre-Flight Backup Commands",
        *list(plan.get("backup_commands") or []),
        "",
    ]
    verify_lines = [
        f"# Verification Commands — {plan.get('device_name', 'device')} ({plan.get('vendor_label', plan.get('vendor', ''))})",
        f"# Change Ref: {plan.get('change_ref', 'CHG-0001')}",
        "",
    ]
    for step in list(plan.get("remediation_steps") or []):
        verify_lines.append(f"# Step {step.get('step', '?')}: {step.get('title', '')}")
        for cmd in list(step.get("verify_commands") or []):
            verify_lines.append(str(cmd))
        verify_lines.append("")

    members: list[tuple[str, bytes]] = [
        ("README-CAB.md", (str(plan.get("markdown_change_plan") or "").rstrip() + "\n").encode("utf-8")),
        ("plan.json", (json.dumps(plan, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("01-precheck.txt", "\n".join(precheck_lines).encode("utf-8")),
        ("02-apply.txt", (str(plan.get("full_apply_script") or "").rstrip() + "\n").encode("utf-8")),
        ("03-verify.txt", "\n".join(verify_lines).encode("utf-8")),
        ("04-rollback.txt", (str(plan.get("full_rollback_script") or "").rstrip() + "\n").encode("utf-8")),
    ]
    checksum_lines = [
        f"{hashlib.sha256(data).hexdigest()}  {name}"
        for name, data in members
    ]
    members.append(("SHA256SUMS.txt", ("\n".join(checksum_lines) + "\n").encode("utf-8")))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in members:
            zi = zipfile.ZipInfo(filename=name, date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, data)
    raw = buf.getvalue()
    digest = hashlib.sha256(raw).hexdigest()
    v_slug = _safe_slug(str(plan.get("vendor") or ""), "fw")
    d_slug = _safe_slug(str(plan.get("device_name") or ""), "device")
    c_slug = _safe_slug(str(plan.get("change_ref") or ""), "chg")
    filename = f"remediation-pack-{v_slug}-{d_slug}-{c_slug}.zip"
    return raw, filename, digest


def _pack_response(plan: dict[str, Any]) -> Response:
    raw, filename, digest = build_remediation_pack_zip(plan)
    return Response(
        content=raw,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
            "X-Pack-SHA256": digest,
        },
    )


@router.post("/network/remediation-plan/pack")
def ui_remediation_plan_pack(
    request: Request,
    vendor: str = Form("panos"),
    device_name: str = Form("edge-fw-01"),
    change_ref: str = Form("CHG-0001"),
    mode: str = Form("hygiene"),
    config_text: str = Form(""),
    baseline_config: str = Form(""),
    candidate_config: str = Form(""),
    u=Depends(user),
):
    require(u, "Network", "ISSO", "Auditor", "Server")
    if mode == "drift":
        plan = plan_from_drift(vendor, baseline_config, candidate_config, device_name=device_name, change_ref=change_ref)
    else:
        plan = plan_from_config(vendor, config_text, device_name=device_name, change_ref=change_ref)
    return _pack_response(plan)


@router.post("/api/v1/network/remediation-plan/pack")
async def api_network_remediation_plan_pack(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        raw = await request.json()
        body = RemediationPlanIn(**(raw if isinstance(raw, dict) else {}))
    except Exception as exc:
        raise ApiError(400, "invalid_body", f"Invalid request payload: {exc}")

    try:
        if body.findings:
            plan = generate_remediation_plan(
                body.vendor,
                body.findings,
                device_name=body.device_name,
                change_ref=body.change_ref,
                source=body.source or "mixed",
            )
        elif body.baseline_config or body.candidate_config:
            plan = plan_from_drift(
                body.vendor,
                body.baseline_config,
                body.candidate_config,
                device_name=body.device_name,
                change_ref=body.change_ref,
            )
        elif body.config_text:
            plan = plan_from_config(
                body.vendor,
                body.config_text,
                device_name=body.device_name,
                change_ref=body.change_ref,
            )
        else:
            raise ApiError(400, "invalid_parameter", "Provide findings, config_text, or baseline_config + candidate_config")
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))

    return _pack_response(plan)


@router.get("/api/v1/network/remediation-plan/samples")
def api_network_remediation_samples(request: Request, vendor: str = ""):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    if vendor:
        v = _norm_vendor(vendor)
        return JSONResponse({"vendor": v, "vendor_label": VENDORS[v], "sample_config": SAMPLE_CONFIGS[v]})
    return JSONResponse({
        "vendors": [
            {"vendor": k, "vendor_label": VENDORS[k], "sample_config": SAMPLE_CONFIGS[k]}
            for k in sorted(SAMPLE_CONFIGS.keys())
        ]
    })
