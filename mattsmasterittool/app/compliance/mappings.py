"""Explicit sourced bindings: MMIT rule id -> imported Library control IDs.

Bindings cite framework key + version + ctrl_id from the operator-imported Library.
They do NOT invent DISA V-IDs or CIS recommendation numbers, and do not ship CIS PDFs.

Title-regex fallback (CIS_RX / legacy STIG title_rx) is only used when:
  - no explicit binding matches any assigned framework on the asset, AND
  - the regex yields exactly one control (never multi-hit / never silent ignore).

STIG title_rx is NOT used for scoring when SOURCE_BINDINGS exist for that rule —
broad STIG regexes previously matched unrelated controls (syslog, FIPS, SNMP).
"""
from __future__ import annotations
import re
from typing import Optional

# framework.key values as stored in frameworks.key on Lab (audited 2026-11-06)
FW_CIS_FGT = "cis:fortigate:1-0-1"
FW_CIS_PAN = "cis:pan-os:1-2-0"
FW_STIG_FGT_NDM = "stig:fn_fortigate_firewall_ndm_stig"
FW_STIG_FGT_FW = "stig:fn_fortigate_firewall_stig"
FW_FIPS = "fips:140-3"

# MMIT rule_id -> list of exact Library targets
SOURCE_BINDINGS = {
    # --- FortiGate existing ---
    "FGT-01": [
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "1.3", "kind": "cis",
         "note": "CIS: Disable management services on WAN (telnet/http)"},
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "2.4.5", "kind": "cis",
         "note": "CIS: only encrypted access channels"},
    ],
    "FGT-02": [
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "2.1.1", "kind": "cis"},
        {"framework_key": FW_STIG_FGT_NDM, "version": "V1R6", "ctrl_id": "FGFW-ND-000050", "kind": "stig",
         "note": "DoW banner (pre-login); config proves banner enable, content still human"},
    ],
    "FGT-03": [
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "2.4.4", "kind": "cis"},
        {"framework_key": FW_STIG_FGT_NDM, "version": "V1R6", "ctrl_id": "FGFW-ND-000270", "kind": "stig"},
        {"framework_key": FW_STIG_FGT_NDM, "version": "V1R6", "ctrl_id": "FGFW-ND-000275", "kind": "stig"},
    ],
    "FGT-04": [
        {"framework_key": FW_STIG_FGT_NDM, "version": "V1R6", "ctrl_id": "FGFW-ND-000295", "kind": "stig",
         "note": "send log data to central audit server"},
        {"framework_key": FW_STIG_FGT_FW, "version": "V1R5", "ctrl_id": "FNFG-FW-000100", "kind": "stig",
         "note": "send traffic log entries to central audit"},
    ],
    "FGT-05": [
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "2.1.4", "kind": "cis"},
        {"framework_key": FW_STIG_FGT_NDM, "version": "V1R6", "ctrl_id": "FGFW-ND-000120", "kind": "stig",
         "note": "synchronize clocks via NTP — not NTP auth (000215)"},
    ],
    "FGT-06": [
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "2.1.9", "kind": "cis"},
        {"framework_key": FW_FIPS, "version": "2026", "ctrl_id": "FIPS-03", "kind": "fips"},
    ],
    "FGT-07": [
        {"framework_key": FW_FIPS, "version": "2026", "ctrl_id": "FIPS-01", "kind": "fips",
         "note": "FIPS-CC mode string; not algorithm-family STIG rows"},
    ],
    "FGT-08": [
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "2.2.2", "kind": "cis"},
        {"framework_key": FW_STIG_FGT_NDM, "version": "V1R6", "ctrl_id": "FGFW-ND-000045", "kind": "stig"},
    ],
    "FGT-09": [
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "2.3.1", "kind": "cis"},
        {"framework_key": FW_FIPS, "version": "2026", "ctrl_id": "FIPS-05", "kind": "fips",
         "note": "no v1/v2c communities — not SNMP HMAC auth STIG"},
    ],
    "FGT-10": [
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "1.1", "kind": "cis"},
    ],
    "FGT-11": [
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "2.1.2", "kind": "cis"},
    ],
    # --- FortiGate new automatable (CIS FortiGate 7.4.x 1.0.1) ---
    "FGT-12": [
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "2.2.1", "kind": "cis"},
    ],
    "FGT-13": [
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "2.1.7", "kind": "cis"},
    ],
    "FGT-14": [
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "2.1.8", "kind": "cis"},
    ],
    "FGT-15": [
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "2.1.5", "kind": "cis"},
    ],
    "FGT-16": [
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "2.1.3", "kind": "cis"},
    ],
    "FGT-17": [
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "7.3.2", "kind": "cis"},
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "7.3.3", "kind": "cis"},
    ],
    "FGT-18": [
        {"framework_key": FW_CIS_FGT, "version": "1.0.1", "ctrl_id": "2.1.10", "kind": "cis"},
    ],
    # --- Palo Alto existing ---
    "PAN-01": [
        {"framework_key": FW_CIS_PAN, "version": "1.2.0", "ctrl_id": "1.2.3", "kind": "cis"},
    ],
    "PAN-02": [
        {"framework_key": FW_CIS_PAN, "version": "1.2.0", "ctrl_id": "1.2.3", "kind": "cis"},
    ],
    "PAN-03": [
        {"framework_key": FW_CIS_PAN, "version": "1.2.0", "ctrl_id": "1.1.2", "kind": "cis"},
    ],
    "PAN-04": [
        {"framework_key": FW_CIS_PAN, "version": "1.2.0", "ctrl_id": "1.4.1", "kind": "cis"},
    ],
    "PAN-05": [
        {"framework_key": FW_CIS_PAN, "version": "1.2.0", "ctrl_id": "1.1.1.1", "kind": "cis"},
    ],
    "PAN-06": [
        {"framework_key": FW_CIS_PAN, "version": "1.2.0", "ctrl_id": "1.6.2", "kind": "cis"},
    ],
    "PAN-07": [
        {"framework_key": FW_CIS_PAN, "version": "1.2.0", "ctrl_id": "1.5.1", "kind": "cis"},
        {"framework_key": FW_FIPS, "version": "2026", "ctrl_id": "FIPS-05", "kind": "fips"},
    ],
    "PAN-08": [
        {"framework_key": FW_CIS_PAN, "version": "1.2.0", "ctrl_id": "1.3.1", "kind": "cis"},
    ],
    "PAN-09": [
        {"framework_key": FW_FIPS, "version": "2026", "ctrl_id": "FIPS-01", "kind": "fips"},
    ],
    "PAN-10": [
        {"framework_key": FW_CIS_PAN, "version": "1.2.0", "ctrl_id": "1.2.1", "kind": "cis"},
    ],
    # --- Palo Alto new automatable (CIS Palo Alto Firewall 11 1.2.0) ---
    "PAN-11": [
        {"framework_key": FW_CIS_PAN, "version": "1.2.0", "ctrl_id": "1.3.2", "kind": "cis"},
    ],
    "PAN-12": [
        {"framework_key": FW_CIS_PAN, "version": "1.2.0", "ctrl_id": "1.3.3", "kind": "cis"},
    ],
    "PAN-13": [
        {"framework_key": FW_CIS_PAN, "version": "1.2.0", "ctrl_id": "1.3.4", "kind": "cis"},
    ],
    "PAN-14": [
        {"framework_key": FW_CIS_PAN, "version": "1.2.0", "ctrl_id": "1.3.5", "kind": "cis"},
    ],
    "PAN-15": [
        {"framework_key": FW_CIS_PAN, "version": "1.2.0", "ctrl_id": "1.3.6", "kind": "cis"},
    ],
    "PAN-16": [
        {"framework_key": FW_CIS_PAN, "version": "1.2.0", "ctrl_id": "1.3.9", "kind": "cis"},
    ],
    "PAN-17": [
        {"framework_key": FW_CIS_PAN, "version": "1.2.0", "ctrl_id": "1.2.4", "kind": "cis",
         "note": "HTTP/Telnet disabled for all management profiles"},
    ],
}

# Documented gaps (not bindings)
GAPS = [
    {
        "vendor": "paloalto",
        "gap": "No DISA PAN-OS STIG imported on Lab Palo Alto — STIG scoring unavailable until operator imports official XCCDF.",
        "required": "DISA Palo Alto Networks PAN-OS STIG XCCDF (version as published by DISA)",
    },
]

def resolve_targets(rule_id: str, assigned_frameworks: list[dict]) -> list[dict]:
    """Return matched Library controls for an asset's assigned frameworks.

    assigned_frameworks items: {id, key, version, kind}
    Returns: [{framework_id, ctrl_id, kind, framework_key, version, note}]
    Does not invent matches — version must match when binding specifies version.
    """
    out = []
    by_key = {}
    for f in assigned_frameworks:
        by_key.setdefault(f.get("key"), []).append(f)
    for b in SOURCE_BINDINGS.get(rule_id, []):
        cands = by_key.get(b["framework_key"]) or []
        for f in cands:
            if b.get("version") and str(f.get("version") or "") != str(b["version"]):
                continue
            if b.get("kind") and f.get("kind") and f["kind"] != b["kind"]:
                continue
            out.append({
                "framework_id": f["id"],
                "ctrl_id": b["ctrl_id"],
                "kind": b.get("kind") or f.get("kind"),
                "framework_key": b["framework_key"],
                "version": b.get("version") or f.get("version"),
                "note": b.get("note") or "",
                "mmit_rule": rule_id,
            })
    return out

# STIG rows whose verdict comes only from the deterministic B-64 evidence (rule:b64, signed by a person).
# The scanner checks named here still run and still show as their own findings and as a rule artifact on the row, but they no longer set the row's status.
B64_OWNED_STIG = {
    "PAN-01": {"PANW-NM-000046"},
    "PAN-02": {"PANW-NM-000046"},
    "PAN-04": {"PANW-AG-000052"},
    "FGT-04": {"FGFW-ND-000295", "FNFG-FW-000105"},
    "IOS-04": {"CASA-ND-000690"},
    "IOS-05": {"CISC-ND-001450"},
    "F5-03": {"F5BI-DM-300057"},
    "F5-04": {"F5BI-DM-300057"},
    "F5-13": {"F5BI-AP-300159", "F5BI-VN-300040"},
}

def b64_owned(rule_id: str, ctrl_id) -> bool:
    """True when the scanner check rule_id must not set the status of this STIG row."""
    return str(ctrl_id or "") in B64_OWNED_STIG.get(rule_id, ())

def unique_title_fallback(rule_id: str, title_rx: Optional[str], controls: list[dict], kind_filter: str) -> list[dict]:
    """Safe title-regex fallback: returns 0 or 1 control; refuses multi-hit."""
    if not title_rx:
        return []
    hits = []
    for c in controls:
        if c.get("kind") != kind_filter:
            continue
        if re.search(title_rx, c.get("title") or "", re.I):
            hits.append(c)
    if len(hits) == 1:
        return hits
    return []  # none or ambiguous — do not score

def binding_inventory():
    """Serializable inventory of explicit bindings (for docs/tests)."""
    rows = []
    for rid, binds in SOURCE_BINDINGS.items():
        for b in binds:
            rows.append({"mmit_rule": rid, **b})
    return rows
