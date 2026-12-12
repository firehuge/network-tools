"""Grounded Palo Alto / FortiGate compliance inventory and manual evidence plans.

Sources in-repo (not invented V-IDs):
  - app.scanner.NET_RULES['paloalto'|'fortinet']
  - app.scanner.CIS_ONLY['fortinet']
  - app.scanner.CIS_RX title regexes (match imported CIS/STIG control titles)

Manual plans never auto-pass. They list allowlisted READ-ONLY show/API ops for
evidence capture; human attestation remains required on the device checklist.
"""
from __future__ import annotations
import os
from .evaluate import evaluate_vendor_config

# Evidence collection plans for controls that cannot be proven from config alone.
# title_hints match imported fw_controls.title (case-insensitive regex).
# Commands are allowlisted constants only — never shell-eval'd from user input.
MANUAL_PLANS = {
    "paloalto": [
        {
            "id": "PAN-EV-ADMINS",
            "title": "Administrative account inventory (human decision)",
            "mode": "evidence",
            "why_manual": "Config may show admin objects, but least-privilege / account ownership needs human review of who should have access.",
            "title_hints": [r"admin.*(account|user|role)", r"least privilege", r"privileged.*(account|user)"],
            "allowlisted": [
                {"channel": "api", "op": "show_admins",
                 "api_type": "op", "cmd_xml": "<show><admins></admins></show>",
                 "ssh": "show admins", "desc": "List configured admins (read-only)"},
                {"channel": "api", "op": "show_admins_all",
                 "api_type": "op", "cmd_xml": "<show><admins><all/></admins></show>",
                 "ssh": "show admins all", "desc": "List all admin sessions/objects (read-only)"},
            ],
            "human_decision": True,
        },
        {
            "id": "PAN-EV-PHYSICAL",
            "title": "Physical / console security (human / process)",
            "mode": "human",
            "why_manual": "Cage access, console cable control, and facility badges cannot be observed from PAN-OS config.",
            "title_hints": [r"physical security", r"console.*(access|port|security)", r"tamper"],
            "allowlisted": [],
            "human_decision": True,
            "evidence_notes": "Upload photos/ticket IDs via checklist artifact; leave status Not_Reviewed until ISSO attests.",
        },
        {
            "id": "PAN-EV-SYSLOG-REACH",
            "title": "Syslog reachability / operational proof",
            "mode": "evidence",
            "why_manual": "Config proves a syslog server is set; delivery/reachability needs a live operational read. PAN-OS op uses show system setting logging (version-safe); older show logging status is unsupported on some images → error, not Compliant.",
            "title_hints": [r"syslog", r"central audit", r"log.*(forward|server)"],
            "allowlisted": [
                {"channel": "api", "op": "show_log_system",
                 "api_type": "op", "cmd_xml": "<show><system><setting><logging/></setting></system></show>",
                 "ssh": "show system setting logging", "desc": "System logging settings/rates (read-only; version-safe)"},
            ],
            "human_decision": True,
            "config_rule_id": "PAN-05",  # related automated config check
        },
        {
            "id": "PAN-EV-LICENSE",
            "title": "License and subscription list",
            "mode": "evidence",
            "why_manual": "License-dependent CIS items are N/A when the subscription is absent; the license list is the evidence for that decision.",
            "title_hints": [],
            "allowlisted": [
                {"channel": "api", "op": "request_license_info", "api_type": "op", "cmd_xml": "<request><license><info></info></license></request>",
                 "ssh": "request license info", "desc": "Installed licenses and expiry (read-only)"},
                {"channel": "api", "op": "show_system_info", "api_type": "op", "cmd_xml": "<show><system><info></info></system></show>",
                 "ssh": "show system info", "desc": "Model, serial, PAN-OS and content versions (read-only)"},
            ],
            "human_decision": True,
        },
    ],
    "fortinet": [
        {
            "id": "FGT-EV-ADMINS",
            "title": "Administrative account inventory (human decision)",
            "mode": "evidence",
            "why_manual": "Admin list from config/API still needs human review of membership and roles.",
            "title_hints": [r"admin.*(account|user|profile)", r"least privilege", r"privileged"],
            "allowlisted": [
                {"channel": "api", "op": "get_system_admin",
                 "api_path": "/api/v2/cmdb/system/admin", "method": "GET",
                 "ssh": "show system admin", "desc": "List system admins (read-only GET)"},
                {"channel": "api", "op": "get_system_accprofile",
                 "api_path": "/api/v2/cmdb/system/accprofile", "method": "GET",
                 "ssh": "show system accprofile", "desc": "List admin profiles (read-only GET)"},
            ],
            "human_decision": True,
        },
        {
            "id": "FGT-EV-PHYSICAL",
            "title": "Physical / console security (human / process)",
            "mode": "human",
            "why_manual": "Physical access and console protection are site processes, not FortiOS config.",
            "title_hints": [r"physical security", r"console", r"tamper"],
            "allowlisted": [],
            "human_decision": True,
            "evidence_notes": "Upload facility evidence via checklist; do not mark Compliant without attestation.",
        },
        {
            "id": "FGT-EV-SYSLOG-REACH",
            "title": "Syslog reachability / operational proof",
            "mode": "evidence",
            "why_manual": "Config shows syslog enabled; operational delivery needs a status read + human confirm.",
            "title_hints": [r"syslog", r"central", r"log.*(server|forward)"],
            "allowlisted": [
                {"channel": "api", "op": "get_log_syslogd",
                 "api_path": "/api/v2/cmdb/log.syslogd/setting", "method": "GET",
                 "ssh": "show log syslogd setting", "desc": "Syslogd setting (read-only)"},
            ],
            "human_decision": True,
            "config_rule_id": "FGT-04",
        },
        {
            "id": "FGT-EV-NTP",
            "title": "NTP synchronisation status",
            "mode": "evidence",
            "why_manual": "Config shows NTP is enabled; the live sync state shows the clock is actually correct.",
            "title_hints": [],
            "allowlisted": [
                {"channel": "api", "op": "get_ntp_status", "api_path": "/api/v2/monitor/system/ntp/status", "method": "GET",
                 "ssh": "diagnose sys ntp status", "desc": "NTP server reachability and sync (read-only GET)"},
            ],
            "human_decision": True,
        },
        {
            "id": "FGT-EV-FIRMWARE",
            "title": "Running and available firmware",
            "mode": "evidence",
            "why_manual": "Whether the running release is the right one depends on the vendor-recommended release and change windows.",
            "title_hints": [],
            "allowlisted": [
                {"channel": "api", "op": "get_firmware", "api_path": "/api/v2/monitor/system/firmware", "method": "GET",
                 "ssh": "get system status", "desc": "Current firmware and versions offered by FortiGuard (read-only GET)"},
            ],
            "human_decision": True,
        },
        {
            "id": "FGT-EV-POLICY-USAGE",
            "title": "Firewall policy hit counts and last use",
            "mode": "evidence",
            "why_manual": "Zero-hit policies are candidates for removal; a person decides whether each is still needed.",
            "title_hints": [],
            "allowlisted": [
                {"channel": "api", "op": "get_policy_usage", "api_path": "/api/v2/monitor/firewall/policy", "method": "GET",
                 "ssh": "diagnose firewall iprope show 100004", "desc": "Per-policy hit count, bytes, first/last used (read-only GET)"},
            ],
            "human_decision": True,
        },
        {
            "id": "FGT-EV-LICENSE",
            "title": "FortiGuard license status",
            "mode": "evidence",
            "why_manual": "License-dependent CIS items are N/A when the service is not licensed; the license status is the evidence.",
            "title_hints": [],
            "allowlisted": [
                {"channel": "api", "op": "get_license_status", "api_path": "/api/v2/monitor/license/status", "method": "GET",
                 "ssh": "get system fortiguard-service status", "desc": "FortiGuard service entitlements (read-only GET)"},
            ],
            "human_decision": True,
        },
    ],
}

def inventory():
    """Structured inventory of supported automated + manual plans (no invented STIG IDs)."""
    from .. import scanner
    rows = []
    for vendor, rules in scanner.NET_RULES.items():
        if vendor not in ("paloalto", "fortinet"):
            continue
        for rid, title, sev, must, mustnot, stig_rx, fips in rules:
            rows.append({
                "vendor": vendor, "id": rid, "title": title, "severity": sev,
                "mode": "config", "source": "NET_RULES",
                "cis_rx": scanner.CIS_RX.get(rid),
                "stig_title_rx": stig_rx, "fips": fips,
                "must": must, "must_not": mustnot,
                "human_decision": False,
            })
    for vendor, rules in scanner.CIS_ONLY.items():
        if vendor not in ("paloalto", "fortinet"):
            continue
        for rid, title, sev, must, mustnot in rules:
            rows.append({
                "vendor": vendor, "id": rid, "title": title, "severity": sev,
                "mode": "config", "source": "CIS_ONLY",
                "cis_rx": scanner.CIS_RX.get(rid),
                "stig_title_rx": None, "fips": None,
                "must": must, "must_not": mustnot,
                "human_decision": False,
            })
    for vendor, plans in MANUAL_PLANS.items():
        for p in plans:
            rows.append({
                "vendor": vendor, "id": p["id"], "title": p["title"], "severity": "manual",
                "mode": p["mode"], "source": "MANUAL_PLANS",
                "cis_rx": None, "stig_title_rx": None, "fips": None,
                "must": None, "must_not": None,
                "human_decision": True,
                "why_manual": p.get("why_manual"),
                "title_hints": p.get("title_hints"),
                "allowlisted_ops": [a.get("op") for a in p.get("allowlisted") or []],
            })
    return rows

def plan_for_control(vendor: str, control_title: str):
    """Return matching manual plan for a control title, or None."""
    import re
    title = control_title or ""
    for p in MANUAL_PLANS.get(vendor, []):
        for hint in p.get("title_hints") or []:
            if re.search(hint, title, re.I):
                return p
    return None

def dry_run_plan(vendor: str, control_title: str = ""):
    """Printable allowlisted command plan (never executes)."""
    p = plan_for_control(vendor, control_title) if control_title else None
    plans = [p] if p else list(MANUAL_PLANS.get(vendor, []))
    out = []
    for pl in plans:
        if not pl:
            continue
        block = {
            "id": pl["id"], "title": pl["title"], "mode": pl["mode"],
            "why_manual": pl.get("why_manual"), "human_decision": True,
            "commands": [],
        }
        for a in pl.get("allowlisted") or []:
            block["commands"].append({
                "op": a.get("op"), "desc": a.get("desc"),
                "api": {"type": a.get("api_type"), "cmd_xml": a.get("cmd_xml"),
                        "path": a.get("api_path"), "method": a.get("method") or "GET"},
                "ssh": a.get("ssh"),
                "note": "READ-ONLY allowlisted — not executed by dry-run",
            })
        if pl["mode"] == "human" and not block["commands"]:
            block["commands"].append({"note": pl.get("evidence_notes") or "Human evidence upload only"})
        out.append(block)
    return out

def evaluate_fixture(vendor: str, path: str):
    text = open(path, encoding="utf-8", errors="replace").read()
    from .redact import redact_config
    return evaluate_vendor_config(vendor, redact_config(text))
