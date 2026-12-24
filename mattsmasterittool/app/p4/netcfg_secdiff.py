"""Security-Aware Network Config Drift Diff (0.67).

Semantic diff analyzer for network device configuration backups across 8 platforms:
PAN-OS, FortiGate, pfSense, Cisco IOS-XE, Juniper Junos, F5 BIG-IP, VyOS, and MikroTik RouterOS.

Highlights security-impacting drift on /netcfg/{aid}/diff and GET /api/v1/netcfg/{aid}/security-diff:
- Newly exposed any/any permissive rules (NIST SP 800-53 SC-7)
- Disabled logging / removed syslog targets (AU-2)
- Weakened cryptography / deprecated protocols (SC-13 / FIPS 140-3)
- Management plane exposure / cleartext admin services (AC-6 / CM-7)
- IPsec / VPN peer or certificate authentication changes (SC-8)
- BGP neighbor / routing policy changes (SC-7 / CM-3)
"""
from __future__ import annotations

import difflib
import re
from typing import Any

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}

_VENDOR_DETECT = (
    ("panos", re.compile(r"<config\b|<security>\s*<rules>|<ike>\s*<gateway>|set rulebase security", re.I)),
    ("fortigate", re.compile(r"^config (?:firewall policy|vpn ipsec phase1-interface|router bgp|system global)", re.I | re.M)),
    ("pfsense", re.compile(r"<pfsense>|<filter>\s*<rule>|<ipsec>\s*<phase1>", re.I)),
    ("vyos", re.compile(r"^set (?:firewall (?:ipv4|name)|vpn ipsec|service (?:https|ssh|telnet))", re.I | re.M)),
    ("junos", re.compile(r"^(?:set (?:security policies|protocols bgp|security ike|system services|system syslog)|security\s*\{)", re.I | re.M)),
    ("f5", re.compile(r"^(?:ltm (?:virtual|pool|profile|rule)|net (?:self|ipsec)|sys syslog)\s+", re.I | re.M)),
    ("mikrotik", re.compile(r"^/(?:ip firewall filter|ip ipsec|routing bgp|ip service|system logging)", re.I | re.M)),
    ("iosxe", re.compile(r"^(?:ip access-list|crypto ikev2|crypto isakmp|router bgp|line vty|interface (?:Gigabit|Loopback|Tunnel))", re.I | re.M)),
)

# Line-level security patterns evaluated on added (+) and removed (-) diff lines.
_ADDED_RULES: list[tuple[str, str, str, str, re.Pattern[str]]] = [
    (
        "critical",
        "any-any-exposure",
        "SC-7",
        "Permissive any/any rule added",
        re.compile(
            r"(?i)(?:"
            r"permit\s+(?:ip|tcp|udp)\s+any\s+any"
            r"|action=accept.*(?:src-address=0\.0\.0\.0/0|dst-address=0\.0\.0\.0/0)"
            r"|/ip firewall filter add\b(?=.*action=accept)(?!.*src-address)(?!.*dst-address)"
            r"|set\s+firewall\s+.*\baction\s+accept\b.*0\.0\.0\.0/0"
            r"|source-address\s+any.*destination-address\s+any.*permit"
            r")"
        ),
    ),
    (
        "high",
        "logging-disabled",
        "AU-2",
        "Firewall or system logging disabled",
        re.compile(
            r"(?i)(?:"
            r"set\s+logtraffic\s+disable"
            r"|<log-end>\s*no\s*</log-end>"
            r"|<log-start>\s*no\s*</log-start>"
            r"|^\s*no\s+logging\b"
            r"|log-traffic\s+disabled"
            r"|set\s+firewall\s+.*\bdisable-log\b"
            r"|/system logging\s+disable\b"
            r")"
        ),
    ),
    (
        "high",
        "weak-crypto",
        "SC-13",
        "Weak cipher, hash, DH group, or deprecated TLS version added",
        re.compile(
            r"(?i)(?:"
            r"\b(?:3des|des-cbc|rc4|null-enc|md5|sha1|hmac-md5|hmac-sha1)\b"
            r"|\b(?:dh-group1|dh-group2|dh-group5|group\s+[125]\b|modp768|modp1024)\b"
            r"|\b(?:sslv3|tls1[-_.]?0|tls1[-_.]?1|tlsv1\.0|tlsv1\.1)\b"
            r"|snmp-server\s+community\b.*(?:public|private)"
            r"|set\s+min-version\s+tls1-[01]"
            r")"
        ),
    ),
    (
        "high",
        "mgmt-exposure",
        "AC-6",
        "Cleartext or exposed management service added",
        re.compile(
            r"(?i)(?:"
            r"^\s*ip\s+http\s+server\b"
            r"|transport\s+input\s+.*\btelnet\b"
            r"|set\s+allowaccess\s+.*\b(?:http|telnet)\b"
            r"|set\s+system\s+services\s+(?:telnet|ftp)\b"
            r"|set\s+service\s+telnet\b"
            r"|/ip service\s+set\s+(?:telnet|ftp|www)\b.*disabled=no"
            r"|<protocol>\s*http\s*</protocol>"
            r"|^\s*service\s+telnet\b"
            r")"
        ),
    ),
    (
        "medium",
        "ipsec-vpn-change",
        "SC-8",
        "IPsec / IKE VPN peer, proposal, or certificate changed",
        re.compile(
            r"(?i)(?:"
            r"vpn\.ipsec|phase1-interface|set\s+remote-gw\b|set\s+certificate\b"
            r"|crypto\s+(?:ikev2|isakmp|ipsec|map)\b|pki\s+trustpoint\b"
            r"|<ike>\s*<gateway>|<local-certificate>|ike-crypto-profile"
            r"|set\s+security\s+(?:ike|ipsec)\b|set\s+vpn\s+ipsec\b"
            r"|/ip ipsec\s+(?:peer|identity|proposal|profile)\b"
            r"|net\s+ipsec\s+(?:ike-peer|ipsec-sa)\b"
            r"|<ipsec>|<phase1>|<certref>"
            r")"
        ),
    ),
    (
        "medium",
        "bgp-routing-change",
        "CM-3",
        "BGP neighbor, ASN, or routing policy changed",
        re.compile(
            r"(?i)(?:"
            r"router\s+bgp\b|neighbor\s+\d+\.\d+\.\d+\.\d+\s+remote-as\b"
            r"|config\s+router\s+bgp\b|set\s+remote-as\b"
            r"|set\s+protocols\s+bgp\b|protocols\s+bgp\b"
            r"|/routing bgp\s+(?:connection|peer|template)\b"
            r"|<bgp>|<peer-group>|<peer-as>"
            r"|ip\s+route\s+0\.0\.0\.0\s+0\.0\.0\.0\b"
            r")"
        ),
    ),
]

_REMOVED_RULES: list[tuple[str, str, str, str, re.Pattern[str]]] = [
    (
        "high",
        "logging-disabled",
        "AU-2",
        "Logging or syslog configuration removed",
        re.compile(r"(?i)(?:<log\s*/>|^\s*logging\s+host\b|set\s+system\s+syslog\b|sys\s+syslog\b|set\s+logtraffic\s+all)"),
    ),
    (
        "high",
        "mgmt-exposure",
        "AC-6",
        "Management interface access restriction removed",
        re.compile(r"(?i)(?:permitted-ip|set\s+trusthost\d*\b|access-class\s+\S+\s+in\b)"),
    ),
    (
        "medium",
        "ipsec-vpn-change",
        "SC-8",
        "IPsec / IKE VPN peer or certificate binding removed",
        re.compile(r"(?i)(?:phase1-interface|crypto\s+ikev2\s+profile|set\s+security\s+ike\b|set\s+vpn\s+ipsec\b|/ip ipsec\s+peer\b)"),
    ),
    (
        "medium",
        "bgp-routing-change",
        "CM-3",
        "BGP neighbor or routing peer removed",
        re.compile(r"(?i)(?:neighbor\s+\d+\.\d+\.\d+\.\d+\s+remote-as\b|set\s+protocols\s+bgp\b.*neighbor|/routing bgp\s+(?:connection|peer)\b)"),
    ),
]


def detect_vendor(text: str, hint: str | None = None) -> str:
    h = (hint or "").strip().lower()
    for key, aliases in (
        ("panos", ("panos", "pan-os", "palo", "pa-440", "pa-vm", "panorama")),
        ("fortigate", ("forti", "fgt")),
        ("pfsense", ("pfsense",)),
        ("vyos", ("vyos",)),
        ("junos", ("junos", "juniper", "vsrx", "srx")),
        ("iosxe", ("iosxe", "ios-xe", "cisco", "c8kv", "c8000")),
        ("f5", ("f5", "bigip", "big-ip", "tmos")),
        ("mikrotik", ("mikrotik", "routeros", "chr")),
    ):
        if any(a in h for a in aliases):
            return key
    sample = text or ""
    for vname, pat in _VENDOR_DETECT:
        if pat.search(sample):
            return vname
    return "generic"


def _detect_block_any_any(added_block: str) -> list[dict[str, Any]]:
    """Catch multi-line any/any allow rules (FortiGate, PAN-OS XML, pfSense XML, Junos, F5)."""
    hits: list[dict[str, Any]] = []
    lo = added_block.lower()

    if 'set srcaddr "all"' in lo and 'set dstaddr "all"' in lo and "set action accept" in lo:
        hits.append({
            "severity": "critical",
            "category": "any-any-exposure",
            "control": "SC-7",
            "change": "added",
            "title": "FortiGate permissive all/all accept policy added",
            "evidence": 'set srcaddr "all" + set dstaddr "all" + set action accept',
        })

    if "<source>" in lo and "<member>any</member>" in lo and "<destination>" in lo and "<action>allow</action>" in lo:
        hits.append({
            "severity": "critical",
            "category": "any-any-exposure",
            "control": "SC-7",
            "change": "added",
            "title": "PAN-OS permissive any/any allow security rule added",
            "evidence": "<source><member>any</member></source> + <destination><member>any</member></destination> + <action>allow</action>",
        })

    if "<type>pass</type>" in lo and lo.count("<any") >= 2:
        hits.append({
            "severity": "critical",
            "category": "any-any-exposure",
            "control": "SC-7",
            "change": "added",
            "title": "pfSense permissive any/any pass rule added",
            "evidence": "<type>pass</type> with source <any/> and destination <any/>",
        })

    if ("ltm virtual" in lo or "security firewall" in lo) and "0.0.0.0:0" in lo and ("action accept" in lo or "ip-protocol any" in lo):
        hits.append({
            "severity": "critical",
            "category": "any-any-exposure",
            "control": "SC-7",
            "change": "added",
            "title": "F5 BIG-IP wide-open 0.0.0.0:0 allow rule or virtual added",
            "evidence": "0.0.0.0:0 with accept / ip-protocol any",
        })

    return hits


def analyze_config_drift(old_text: str, new_text: str, vendor: str | None = None) -> dict[str, Any]:
    """Return structured security-impact findings between two device configurations."""
    old_lines = (old_text or "").splitlines()
    new_lines = (new_text or "").splitlines()
    detected = detect_vendor((new_text or "") + "\n" + (old_text or ""), hint=vendor)

    diff_lines = list(difflib.unified_diff(old_lines, new_lines, lineterm="", n=0))
    added_lines = [l[1:] for l in diff_lines if l.startswith("+") and not l.startswith("+++")]
    removed_lines = [l[1:] for l in diff_lines if l.startswith("-") and not l.startswith("---")]

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(item: dict[str, Any]) -> None:
        key = (item["category"], item["change"], item["evidence"][:100])
        if key not in seen:
            seen.add(key)
            findings.append(item)

    if added_lines:
        for hit in _detect_block_any_any("\n".join(added_lines)):
            _add(hit)

    for line in added_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("!"):
            continue
        for sev, cat, ctrl, title, pat in _ADDED_RULES:
            if pat.search(stripped):
                _add({
                    "severity": sev,
                    "category": cat,
                    "control": ctrl,
                    "change": "added",
                    "title": title,
                    "evidence": stripped[:160],
                })

    for line in removed_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("!"):
            continue
        for sev, cat, ctrl, title, pat in _REMOVED_RULES:
            if pat.search(stripped):
                _add({
                    "severity": sev,
                    "category": cat,
                    "control": ctrl,
                    "change": "removed",
                    "title": title,
                    "evidence": stripped[:160],
                })

    findings.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["category"], f["title"]))

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    categories: dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        categories[f["category"]] = categories.get(f["category"], 0) + 1

    risk_level = "none"
    for lvl in ("critical", "high", "medium", "low"):
        if counts[lvl] > 0:
            risk_level = lvl
            break

    return {
        "vendor": detected,
        "risk_level": risk_level,
        "total_findings": len(findings),
        "added_lines": len(added_lines),
        "removed_lines": len(removed_lines),
        "counts": counts,
        "categories": categories,
        "findings": findings,
    }
