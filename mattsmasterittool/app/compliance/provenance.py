"""Per-check collection provenance: required sections/paths for each MMIT rule.

A partial CMDB assemble is never treated as a complete config. Each rule declares
what must have been successfully collected before MATCH / MISSING / MISMATCH are
allowed. Otherwise the result is INSUFFICIENT (never Compliant).

MMIT_SOURCE header lines in normalized text:
  # MMIT_SOURCE mode=full_cli|full_xml|cmdb_partial
  # MMIT_CMDB_OK path=/api/v2/cmdb/...
  # MMIT_CMDB_FAIL path=/api/v2/cmdb/...
"""
from __future__ import annotations
import re
from typing import Optional

# FortiGate: CMDB paths that must succeed for the named check under cmdb_partial mode.
# Under full_cli (backup/SSH show full-configuration), all checks may evaluate.
FGT_REQUIRED_CMDB = {
    "FGT-01": ("/api/v2/cmdb/system/interface",),          # must_not telnet/http allowaccess
    "FGT-02": ("/api/v2/cmdb/system/global",),              # pre-login-banner
    "FGT-03": ("/api/v2/cmdb/system/global",),              # admintimeout
    "FGT-04": ("/api/v2/cmdb/log.syslogd/setting",),        # syslog enable
    "FGT-05": ("/api/v2/cmdb/system/ntp",),                 # ntpsync
    "FGT-06": ("/api/v2/cmdb/system/global",),              # strong-crypto
    "FGT-07": ("/api/v2/cmdb/system/global",),              # fips-cc (MISSING only if global OK)
    "FGT-08": ("/api/v2/cmdb/system/global",),              # admin-lockout-threshold
    "FGT-09": ("/api/v2/cmdb/system/snmp/community",),      # must_not communities (absence proof)
    "FGT-10": ("/api/v2/cmdb/system/dns",),
    "FGT-11": ("/api/v2/cmdb/system/global",),              # post-login-banner
    "FGT-12": ("/api/v2/cmdb/system/password-policy",),
    "FGT-13": ("/api/v2/cmdb/system/auto-install",),
    "FGT-14": ("/api/v2/cmdb/system/global",),              # ssl-static-key-ciphers
    "FGT-15": ("/api/v2/cmdb/system/global",),              # hostname
    "FGT-16": ("/api/v2/cmdb/system/global",),              # timezone
    "FGT-17": ("/api/v2/cmdb/log.syslogd/setting",),        # enc-algorithm
    "FGT-18": ("/api/v2/cmdb/system/global",),              # admin-https-ssl-versions
}

# CMDB path → CLI block open line (nesting faithfulness / unmarked CLI gate)
FGT_CMDB_BLOCK = {
    "/api/v2/cmdb/system/interface": "config system interface",
    "/api/v2/cmdb/system/global": "config system global",
    "/api/v2/cmdb/log.syslogd/setting": "config log syslogd setting",
    "/api/v2/cmdb/system/ntp": "config system ntp",
    "/api/v2/cmdb/system/snmp/community": "config system snmp community",
    "/api/v2/cmdb/system/dns": "config system dns",
    "/api/v2/cmdb/system/password-policy": "config system password-policy",
    "/api/v2/cmdb/system/auto-install": "config system auto-install",
}

# Palo Alto: XML context anchors that must appear before scoring.
# Empty-tuple rules require mode=full_xml (or large running-config) — never score from a snippet.
PAN_REQUIRED_XML_ANCHORS = {
    "PAN-01": ("<disable-telnet>", "<service>"),
    "PAN-02": ("<disable-http>", "<service>"),
    "PAN-03": ("<login-banner>",),
    "PAN-04": ("<idle-timeout>",),
    "PAN-05": ("<syslog>",),
    "PAN-06": ("<ntp-servers>", "<ntp-server"),
    "PAN-07": (),  # must_not <v2c> — full_xml only
    "PAN-08": ("<password-complexity>",),
    "PAN-09": (),  # fips — full_xml only (MISSING must not mean "disabled" on a snippet)
    "PAN-10": (),  # permitted-ip — full_xml only
    "PAN-11": ("<minimum-length>", "<password-complexity>"),
    "PAN-12": ("<password-complexity>",),
    "PAN-13": ("<password-complexity>",),
    "PAN-14": ("<password-complexity>",),
    "PAN-15": ("<password-complexity>",),
    "PAN-16": ("<password-complexity>",),
    "PAN-17": ("<disable-telnet>", "<disable-http>"),
}

# Absence / must_not rules: never MATCH unless provenance proves the source was collected.
ABSENCE_RULES = frozenset({
    "FGT-01", "FGT-09",
    "PAN-01", "PAN-02", "PAN-07", "PAN-17",
})

# Rules whose positive "MISSING" would imply a security claim without full source.
FULL_SOURCE_RULES = frozenset(ABSENCE_RULES | {"PAN-09", "PAN-10", "FGT-07"})


def parse_source_header(text: str) -> dict:
    """Extract MMIT_SOURCE / CMDB_OK / CMDB_FAIL markers from normalized text."""
    mode = None
    ok, fail = set(), set()
    for line in (text or "").splitlines():
        if line.startswith("# MMIT_SOURCE"):
            m = re.search(r"mode=(\S+)", line)
            if m:
                mode = m.group(1).strip()
        elif line.startswith("# MMIT_CMDB_OK"):
            m = re.search(r"path=(\S+)", line)
            if m:
                ok.add(m.group(1).strip())
        elif line.startswith("# MMIT_CMDB_FAIL"):
            m = re.search(r"path=(\S+)", line)
            if m:
                fail.add(m.group(1).strip())
    if mode is None:
        if ok or fail:
            mode = "cmdb_partial"
        elif text and ("config system" in text or "config log" in text):
            mode = "cli_unmarked"
        elif text and "<config" in text:
            mode = "xml_unmarked"
    return {"mode": mode, "cmdb_ok": ok, "cmdb_fail": fail}


def _pan_full_enough(text: str) -> bool:
    return bool(text and "<config" in text and "<deviceconfig>" in text and len(text) > 5000)


def rule_collection_ok(vendor: str, rule_id: str, header: dict, text: str) -> tuple[bool, str]:
    """Return (ok_to_score, reason). If not ok → caller must emit INSUFFICIENT."""
    mode = header.get("mode")
    if vendor == "fortinet":
        req = FGT_REQUIRED_CMDB.get(rule_id, ())
        if mode == "full_cli":
            return True, "full_cli"
        if mode == "cmdb_partial":
            ok = header.get("cmdb_ok") or set()
            fail = header.get("cmdb_fail") or set()
            for p in req:
                if p in fail or p not in ok:
                    return False, f"required CMDB path not collected: {p}"
            # Nesting: required CLI block open must appear so unrelated settings cannot match
            for p in req:
                blk = FGT_CMDB_BLOCK.get(p)
                if blk and blk not in (text or ""):
                    return False, f"required CLI block missing for path {p}: {blk}"
            return True, "cmdb_partial paths ok"
        if mode == "cli_unmarked":
            if rule_id in FULL_SOURCE_RULES:
                return False, "full-source rule requires MMIT_SOURCE mode=full_cli or successful CMDB path"
            for p in req:
                blk = FGT_CMDB_BLOCK.get(p)
                if blk and blk not in (text or ""):
                    return False, f"block not in unmarked CLI: {blk}"
            if not req:
                return False, "no required section declared"
            return True, "cli_unmarked block present"
        return False, f"unknown/insufficient collection mode={mode!r}"

    if vendor == "paloalto":
        if mode == "full_xml":
            return True, "full_xml"
        if mode in ("xml_unmarked", None):
            if rule_id in FULL_SOURCE_RULES:
                if _pan_full_enough(text):
                    return True, "xml large+deviceconfig full-source-ok"
                return False, "full-source rule needs full running-config XML"
            anchors = PAN_REQUIRED_XML_ANCHORS.get(rule_id)
            if anchors is None:
                return False, "no anchors declared"
            if rule_id in ("PAN-12", "PAN-13", "PAN-14", "PAN-15", "PAN-16", "PAN-11"):
                if "<password-complexity>" not in (text or ""):
                    return False, "password-complexity block not in payload"
                return True, "password-complexity present"
            if rule_id == "PAN-06":
                if "<ntp-servers>" in (text or "") or "<ntp-server" in (text or ""):
                    return True, "ntp anchor"
                return False, "ntp anchors missing"
            missing = [a for a in (anchors or ()) if a and a not in (text or "")]
            if missing:
                # Allow MISSING evaluation for banner/idle/syslog/pwd when parent <system> exists
                if rule_id in ("PAN-03", "PAN-04", "PAN-05", "PAN-08") and "<system>" in (text or ""):
                    return True, "system context"
                return False, f"anchors missing: {','.join(missing)}"
            return True, "xml anchors ok"
        return False, f"unknown/insufficient collection mode={mode!r}"

    if vendor == "ftd":
        if mode == "full_api":
            return True, "full_api"
        return False, "needs the FDM REST settings export collected by MMIT (MMIT_SOURCE mode=full_api)"

    if vendor in ("cisco", "f5", "vyos", "mikrotik", "pfsense", "juniper", "junos"):
        # Scored only from a complete running config collected by MMIT (backup connection / SSH show run), marked full_cli.
        if mode == "full_cli":
            return True, "full_cli"
        return False, "needs the complete running config from a saved backup/SSH connection (MMIT_SOURCE mode=full_cli)"

    return False, "unsupported vendor"


def source_label(header: dict, rule_id: str) -> str:
    mode = header.get("mode") or "unknown"
    if mode == "cmdb_partial":
        req = FGT_REQUIRED_CMDB.get(rule_id, ())
        return f"cmdb_partial:{','.join(req)}"
    return mode or "unknown"
