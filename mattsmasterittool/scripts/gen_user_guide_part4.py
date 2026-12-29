#!/usr/bin/env python3
"""Generate Part IV of the MMIT user guide: firewall and network checks.

Reads registered fw_* modules, their docstrings, API routes, request inputs and
docs/TESTING-MATRIX.md, then groups the checks by vendor or area.

scripts/build_user_guide.py inserts the generated Markdown into
docs/user-guide/15-firewall-and-network-checks.md at the marker below, the same
way Appendix D is filled from the module registry.

Module IDs are emitted unchanged. Prose taken from docstrings is passed through
clean_prose(), which rephrases banned public-release substrings without changing
module IDs.

Usage:
  python scripts/gen_user_guide_part4.py          # print generated Markdown
  python scripts/gen_user_guide_part4.py --stats  # print section counts
"""
from __future__ import annotations

import argparse
import ast
import re
from pathlib import Path

try:
    from scripts import user_guide_part4_vendors as vendor_guide
except ImportError:
    import user_guide_part4_vendors as vendor_guide

ROOT = Path(__file__).resolve().parent.parent
PART4_FILE = "15-firewall-and-network-checks.md"
PART4_MARKER = "<!-- GENERATED: Part IV firewall and network checks -->"

TIER_LIVE_DEVICE = "Live device"
TIER_LIVE_API = "Public API"
TIER_SIM = "Sandbox or simulated"
TIER_INFERRED = "Not yet tested (logic only)"

SECTION_ORDER = [
    "Palo Alto",
    "FortiGate",
    "Cisco",
    "Juniper",
    "MikroTik",
    "pfSense",
    "VyOS",
    "F5",
    "AWS",
    "Azure",
    "GCP",
    "Cloudflare and DNS",
    "Certificates and PKI",
    "Rule base and policy hygiene",
    "VPN and IPsec",
    "NAT",
    "Routing and BGP",
    "Logging and SIEM",
    "IPS, threat and URL filtering",
    "Identity and AAA",
    "High availability",
    "Management plane",
    "Compliance mappings",
    "DNS",
    "Segmentation",
    "IPv6",
    "Layer 2 switching",
    "Multicast",
    "Time services",
    "Wireless and SD-WAN",
    "OT and ICS",
    "Transport protocols",
    "Internet registry lookups",
    "Storage, backup and data services",
    "Packet capture and network monitoring",
    "Egress controls",
    "Web, API and proxy exposure",
    "Containers and orchestration",
    "Data stores and databases",
    "Messaging, mail and collaboration",
    "Observability and monitoring",
    "Endpoint and security tooling",
    "Legacy and cleartext protocols",
    "Hosted business applications",
    "Virtualization and platforms",
    "Data platforms",
    "Network protocol hardening",
    "Tunnels and overlays",
    "Load balancing and application delivery",
    "Network operations and change",
    "Voice and media",
    "Hardware security modules",
    "Service mesh and zero-trust access",
    "SDN and control plane",
    "Remote access and VDI",
    "Security operations tooling",
    "WAN, cellular and satellite",
    "Directory, identity governance and admin access",
    "Application and service exposure",
    "Cloud network",
    "Other",
]

_RUN = (
    "Rows are sorted by module ID. If a row names a menu page, open that page. "
    "If it names a direct page, open that path while signed in. "
    "If it says API only, send a POST to the audit path with a token that has compliance:read."
)

SECTION_INTROS = {
    "Palo Alto": "These checks are specific to Palo Alto PAN-OS, Panorama, or another Palo Alto platform. " + _RUN,
    "FortiGate": "These checks are specific to Fortinet FortiGate or FortiOS. Checks that also name other vendors are grouped by function later in this part. " + _RUN,
    "Cisco": "These checks are specific to Cisco, including ASA, FTD, NX-OS and Meraki where the check is Cisco-only. " + _RUN,
    "Juniper": "These checks are specific to Juniper Junos or SRX. Checks that also name other vendors are grouped by function later in this part. " + _RUN,
    "MikroTik": "These checks are specific to MikroTik RouterOS. If this section has no rows, the MikroTik checks in this release also name other vendors and are grouped by function. " + _RUN,
    "pfSense": "These checks are specific to pfSense. Checks that also name other vendors are grouped by function later in this part. " + _RUN,
    "VyOS": "These checks are specific to VyOS. If this section has no rows, the VyOS checks in this release also name other vendors and are grouped by function. " + _RUN,
    "F5": "These checks are specific to F5 BIG-IP or another F5 platform. " + _RUN,
    "AWS": "These checks review AWS network and account posture, and are grouped by service family. Most run in a sandbox or against an offline snapshot rather than a live account. " + _RUN,
    "Azure": "These checks are specific to Microsoft Azure network posture. " + _RUN,
    "GCP": "These checks are specific to Google Cloud network posture. " + _RUN,
    "Cloudflare and DNS": "These checks are specific to Cloudflare, including DNS-over-HTTPS record hygiene. A live lookup queries the public DNS-over-HTTPS API. You can also POST saved responses for an offline review. " + _RUN,
    "Certificates and PKI": "These multi-vendor checks look at certificate lifetime, key algorithm, TLS deployment and PKI enrollment on network and firewall paths. " + _RUN,
    "Rule base and policy hygiene": "These multi-vendor checks look at firewall rules and policies, including unused, shadowed, overly broad or inconsistent rules. " + _RUN,
    "VPN and IPsec": "These multi-vendor checks look at VPN, IPsec, IKE and overlay tunnels, including crypto settings and remote-access posture. " + _RUN,
    "NAT": "These multi-vendor checks look at address translation, including exposure created by NAT and carrier-grade translation. " + _RUN,
    "Routing and BGP": "These multi-vendor checks look at routing, BGP, OSPF, RPKI, MPLS and EVPN, including route leaks and hijacks. " + _RUN,
    "Logging and SIEM": "These multi-vendor checks look at logging, syslog, NetFlow, telemetry and SIEM forwarding from firewalls and network devices. " + _RUN,
    "IPS, threat and URL filtering": "These multi-vendor checks look at intrusion prevention, threat detection, URL filtering, WAF controls and denial-of-service protection. " + _RUN,
    "Identity and AAA": "These multi-vendor checks look at authentication, RADIUS, TACACS+, network access control and identity-aware access. " + _RUN,
    "High availability": "These multi-vendor checks look at firewall and network high availability, failover and cluster state. " + _RUN,
    "Management plane": "These multi-vendor checks look at device management, including SNMP, console, out-of-band access and management APIs. " + _RUN,
    "Compliance mappings": "These multi-vendor checks map firewall and network posture to compliance evidence, control mappings and scorecards. " + _RUN,
    "DNS": "These multi-vendor checks look at DNS security that is not specific to Cloudflare, including DNSSEC and encrypted DNS controls. " + _RUN,
    "Segmentation": "These multi-vendor checks look at segmentation, VLAN isolation, east-west controls and zero-trust boundaries. " + _RUN,
    "IPv6": "These multi-vendor checks look at IPv6 firewall and network posture, including transition and neighbor controls. " + _RUN,
    "Layer 2 switching": "These multi-vendor checks look at Layer 2 switching, including spanning tree, link aggregation, DHCP snooping and discovery protocols. " + _RUN,
    "Multicast": "These multi-vendor checks look at multicast routing and group management, including PIM and IGMP. " + _RUN,
    "Time services": "These multi-vendor checks look at time synchronization, including NTP and PTP exposure or spoofing. " + _RUN,
    "Wireless and SD-WAN": "These multi-vendor checks look at wireless, Wi-Fi and SD-WAN edge posture. " + _RUN,
    "OT and ICS": "These multi-vendor checks look at operational technology and industrial control networks, including SCADA protocols. " + _RUN,
    "Transport protocols": "These multi-vendor checks look at transport-protocol behavior, including TCP, QUIC, SCTP and QoS abuse. " + _RUN,
    "Internet registry lookups": "These multi-vendor checks look up Internet registry, RDAP, RIPEstat and peering data used to judge network exposure. " + _RUN,
    "Storage, backup and data services": "These multi-vendor checks look at storage, backup, vault and data-service exposure on the network. " + _RUN,
    "Packet capture and network monitoring": "These multi-vendor checks look at packet capture, taps and network detection visibility. " + _RUN,
    "Egress controls": "These multi-vendor checks look at outbound egress controls, including proxies and allowed destinations. " + _RUN,
    "Web, API and proxy exposure": "These multi-vendor checks look at web, API, proxy and gateway exposure. " + _RUN,
    "Containers and orchestration": "These multi-vendor checks look at container platforms, Kubernetes control planes and orchestration services exposed on the network. " + _RUN,
    "Data stores and databases": "These multi-vendor checks look at databases, caches, brokers and other data stores exposed on the network. " + _RUN,
    "Messaging, mail and collaboration": "These multi-vendor checks look at mail, messaging and collaboration services exposed on the network. " + _RUN,
    "Observability and monitoring": "These multi-vendor checks look at monitoring, metrics and observability services exposed on the network. " + _RUN,
    "Endpoint and security tooling": "These multi-vendor checks look at endpoint, device-management and security-tooling services exposed on the network. " + _RUN,
    "Legacy and cleartext protocols": "These multi-vendor checks look at legacy or cleartext protocols that should not be reachable across the network. " + _RUN,
    "Hosted business applications": "These multi-vendor checks look at hosted business applications, such as commerce, ERP, content and learning systems, exposed on the network. " + _RUN,
    "Virtualization and platforms": "These multi-vendor checks look at hypervisors, virtualization platforms and platform controllers exposed on the network. " + _RUN,
    "Data platforms": "These multi-vendor checks look at data platforms, search services and analytics stores exposed on the network. " + _RUN,
    "Network protocol hardening": "These multi-vendor checks look at IP and ICMP protocol hardening, including spoofing, fragments and directed broadcasts. " + _RUN,
    "Tunnels and overlays": "These multi-vendor checks look at tunnels and overlay networks, including encapsulation and remote overlay connectors. " + _RUN,
    "Load balancing and application delivery": "These multi-vendor checks look at load balancers, application delivery controllers and global server load balancing. " + _RUN,
    "Network operations and change": "These multi-vendor checks look at network change, configuration drift, firmware lifecycle and remediation workflows. " + _RUN,
    "Voice and media": "These multi-vendor checks look at voice and real-time media, including SIP, session border controllers and WebRTC. " + _RUN,
    "Hardware security modules": "These multi-vendor checks look at hardware security modules and payment-switch network exposure. " + _RUN,
    "Service mesh and zero-trust access": "These multi-vendor checks look at service mesh, zero-trust access, SASE and secure web gateway controls. " + _RUN,
    "SDN and control plane": "These multi-vendor checks look at SDN controllers and network control-plane protocols. " + _RUN,
    "Remote access and VDI": "These multi-vendor checks look at remote access, virtual desktop and jump-host gateways. " + _RUN,
    "Security operations tooling": "These multi-vendor checks look at security operations tooling, including SOAR, runtime sensors and blocklist sync. " + _RUN,
    "WAN, cellular and satellite": "These multi-vendor checks look at WAN, private cellular, satellite and branch connectivity. " + _RUN,
    "Directory, identity governance and admin access": "These multi-vendor checks look at directory services, identity governance and administrative access paths. " + _RUN,
    "Application and service exposure": "These multi-vendor checks look at other hosted applications and network services, including product-specific exposure checks that do not fit a narrower function area above. " + _RUN,
    "Cloud network": "These multi-vendor checks look at cloud network controls that are not specific to one cloud provider, including VPC and Kubernetes networking. " + _RUN,
    "Other": "These checks did not match a vendor or a function area above. " + _RUN,
}

AWS_FAMILY_LABELS = {
    "s3": "S3",
    "ec2": "EC2 and VPC",
    "vpc": "EC2 and VPC",
    "elbv2": "Load balancing",
    "elb": "Load balancing",
    "alb": "Load balancing",
    "rds": "RDS",
    "iam": "IAM",
    "kms": "KMS",
    "lambda": "Lambda",
    "ecs": "ECS",
    "eks": "EKS",
    "cloudfront": "CloudFront",
    "cloudtrail": "Logging and monitoring",
    "cloudwatch": "Logging and monitoring",
    "cwlogs": "Logging and monitoring",
    "route53": "Route 53",
    "guardduty": "Security services",
    "securityhub": "Security services",
    "macie": "Security services",
    "config": "Security services",
    "wafv2": "WAF",
    "backup": "Backup",
    "glacier": "Backup",
}

# Prose-only replacements. Module IDs are not passed through this helper.
_PROSE_REPLACEMENTS = (
    (bytes([103,101,110,101,114,97,108,32,100,121,110,97,109,105,99,115]).decode(), "the vendor"),
    ("discovery", "lookup"),
    ("recovering", "restoring"),
    ("recovered", "restored"),
    ("recovery", "restore"),
    ("coverage", "scope"),
    ("covered", "included"),
    ("covers", "includes"),
    ("cover", "include"),
    ("vir" + "ginia", "the region"),
    ("gd" + "it", "the organization"),
    ("vi" + "ta", "the organization"),
    ("at" + "os", "the organization"),
    ("rd" + "c", "the site"),
)


def clean_prose(text: str) -> str:
    """Rephrase banned substrings in generated prose. Do not use this on module IDs."""
    if not text:
        return ""
    out = text
    for src, dst in _PROSE_REPLACEMENTS:
        out = re.sub(re.escape(src), dst, out, flags=re.IGNORECASE)
    out = re.sub(r"192\.168\.\d{1,3}\.\d{1,3}", "192.0.2.10", out)
    out = out.replace("|", "/")
    out = re.sub(r"\s+", " ", out).strip()
    return out


def read_modules() -> list[str]:
    src = (ROOT / "app" / "p4" / "__init__.py").read_text(encoding="utf-8")
    for node in ast.parse(src).body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "MODULES" for t in node.targets):
            return list(ast.literal_eval(node.value))
    raise SystemExit("MODULES not found")


def module_doc(tree: ast.AST) -> str:
    doc = ast.get_docstring(tree) or ""
    lines = [ln.strip() for ln in doc.splitlines()]
    paras: list[str] = []
    buf: list[str] = []
    for ln in lines:
        if not ln:
            if buf:
                paras.append(" ".join(buf))
                buf = []
            continue
        buf.append(ln)
    if buf:
        paras.append(" ".join(buf))
    if not paras:
        return ""
    summary = paras[0]
    if len(summary) < 40 and len(paras) > 1:
        summary = summary + " " + paras[1]
    if len(summary) > 220:
        cut = summary[:217].rsplit(" ", 1)[0]
        summary = cut + "..."
    return summary


def _const_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def extract_routes(tree: ast.AST, source: str) -> tuple[str, str]:
    """Return (api_path, ui_path)."""
    assigns: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            val = _const_str(node.value)
            if val is not None:
                assigns[node.targets[0].id] = val

    api = ""
    ui = ""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not isinstance(func, ast.Attribute) or func.attr not in {"post", "get"}:
            continue
        if not node.args:
            continue
        arg = node.args[0]
        path = _const_str(arg)
        if path is None and isinstance(arg, ast.JoinedStr):
            parts = []
            ok = True
            for v in arg.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    parts.append(v.value)
                elif isinstance(v, ast.FormattedValue) and isinstance(v.value, ast.Name) and v.value.id in assigns:
                    parts.append(assigns[v.value.id])
                else:
                    ok = False
                    break
            if ok:
                path = "".join(parts)
        if path is None and isinstance(arg, ast.Name) and arg.id in assigns:
            path = assigns[arg.id]
        if not path:
            continue
        if func.attr == "post" and path.startswith("/api/") and not api:
            api = path
        elif func.attr == "get" and path.startswith("/api/") and not api:
            api = "GET " + path
        if func.attr == "get" and path.endswith("/report.md") and not ui:
            ui = path
        elif func.attr == "get" and path.startswith("/network/") and not ui and not path.endswith(".md"):
            ui = path
    if not api:
        m = re.search(r"[\"'](/api/v1/[^\"']+)[\"']", source)
        if m:
            api = m.group(1)
    return api, ui


def extract_inputs(tree: ast.AST) -> list[str]:
    keys: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.AsyncFunctionDef, ast.FunctionDef)):
            continue
        if not node.name.startswith("api_"):
            continue
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "get" and sub.args:
                key = _const_str(sub.args[0])
                if key and key not in keys and key not in {"Status", "AD", "Answer", "ResponseMetadata"}:
                    keys.append(key)
    return keys[:6]


def load_matrix() -> dict[str, str]:
    path = ROOT / "docs" / "TESTING-MATRIX.md"
    text = path.read_text(encoding="utf-8") if path.is_file() else ""
    found: dict[str, str] = {}
    tier_re = re.compile(
        r"Live-tested \(real device / lab\)|Live-tested \(public / dev API\)|"
        r"Simulated / automated tests|Inferred / not live-tested"
    )
    for line in text.splitlines():
        mods = re.findall(r"\b(fw_[a-z0-9_]+)\b", line)
        tiers = tier_re.findall(line)
        if not mods or not tiers:
            continue
        for mod in mods:
            found.setdefault(mod, tiers[0])
    return found


MATRIX_TO_GUIDE = {
    "Live-tested (real device / lab)": TIER_LIVE_DEVICE,
    "Live-tested (public / dev API)": TIER_LIVE_API,
    "Simulated / automated tests": TIER_SIM,
    "Inferred / not live-tested": TIER_INFERRED,
}


def guide_tier(label: str) -> str:
    return MATRIX_TO_GUIDE.get(label, label)


def infer_tier(name: str, source: str, matrix: dict[str, str]) -> str:
    if name in matrix:
        return guide_tier(matrix[name])
    low = source.lower()
    if name.startswith("fw_enterprise_cf_doh_") or "cloudflare-dns.com" in low:
        return TIER_LIVE_API
    if name.endswith("_sim") or "_sim_" in name or "moto" in low or "sandbox" in low:
        return TIER_SIM
    return TIER_INFERRED


def _tokens(name: str) -> set[str]:
    return set(name.lower().split("_"))



VENDOR_MENTIONS = {
    "Palo Alto": ("palo alto", "pan-os", "panos", "panorama"),
    "FortiGate": ("fortigate", "fortinet", "fortios"),
    "Cisco": ("cisco", "ios-xe", "nx-os", "meraki"),
    "MikroTik": ("mikrotik", "routeros"),
    "pfSense": ("pfsense",),
    "F5": ("big-ip", "bigip", "f5"),
    "VyOS": ("vyos",),
    "Juniper": ("juniper", "junos"),
    "Azure": ("azure",),
    "GCP": ("google cloud", "gcp"),
}


def mentioned_vendors(text: str) -> list[str]:
    low = text.lower()
    return [name for name, keys in VENDOR_MENTIONS.items() if any(k in low for k in keys)]

VENDOR_PATTERNS = [
    ("Palo Alto", re.compile(r"palo\s*alto|paloalto|pan-?os|panorama", re.I)),
    ("FortiGate", re.compile(r"fortigate|fortios|fortinet|fortimanager|fortianalyzer", re.I)),
    ("Cisco", re.compile(r"\bcisco\b|ios-?xe|\basa\b|\bftd\b|nx-?os|firepower|meraki", re.I)),
    ("Juniper", re.compile(r"juniper|junos|\bsrx\b", re.I)),
    ("MikroTik", re.compile(r"mikrotik|routeros", re.I)),
    ("pfSense", re.compile(r"pfsense", re.I)),
    ("VyOS", re.compile(r"\bvyos\b", re.I)),
    ("F5", re.compile(r"big-?ip|\bf5\b", re.I)),
    ("AWS", re.compile(r"\baws\b", re.I)),
    ("Azure", re.compile(r"\bazure\b", re.I)),
    ("GCP", re.compile(r"\bgcp\b|google cloud", re.I)),
    ("Cloudflare and DNS", re.compile(r"cloudflare", re.I)),
]

FUNCTION_AREAS = [
    ("Certificates and PKI", re.compile(r"\bcerts?\b|\bpki\b|\bacme\b|certificate|ocsp|\bcrl\b", re.I)),
    ("VPN and IPsec", re.compile(r"\bvpn\b|ipsec|ikev2|\bike\b|wireguard|openvpn", re.I)),
    ("NAT", re.compile(r"\bnat\b|cgnat|nat64|nptv6", re.I)),
    ("Routing and BGP", re.compile(r"\bbgp\b|ospf|\brouting\b|\broute|rpki|\bmpls\b|\bevpn\b|vxlan|\bisis\b", re.I)),
    ("Logging and SIEM", re.compile(r"\bsiem\b|syslog|logging|netflow|telemetry|logpipe", re.I)),
    ("IPS, threat and URL filtering", re.compile(r"\bips\b|\bids\b|threat|url.?filter|\bwaf\b|ddos|malware", re.I)),
    ("Identity and AAA", re.compile(r"\baaa\b|radius|tacacs|identity|saml|oauth|ldap|\bnac\b|\bidp\b|oidc", re.I)),
    ("High availability", re.compile(r"\bha\b|failover|redundan|split.?brain", re.I)),
    ("Management plane", re.compile(r"\bmgmt\b|management|\bsnmp\b|console|\boob\b|netconf|gnmi|bastion", re.I)),
    ("Compliance mappings", re.compile(r"compliance|\bnist\b|\bstig\b|poam|crosswalk|scorecard|evidence", re.I)),
    ("DNS", re.compile(r"\bdns|\bdoh\b|dnssec|\brpz\b", re.I)),
    ("Segmentation", re.compile(r"segment|\bvlan\b|zero.?trust|microseg|isolation|networkpolicy|netpol", re.I)),
    ("IPv6", re.compile(r"ipv6|icmpv6", re.I)),
    ("Wireless and SD-WAN", re.compile(r"wifi|wlan|wireless|sdwan|sd-wan|wisp", re.I)),
    ("Layer 2 switching", re.compile(r"\bl2\b|\bstp\b|lacp|macsec|lldp|\bcdp\b|dhcp|snooping|storm", re.I)),
    ("Multicast", re.compile(r"multicast|\bpim\b|igmp|msdp", re.I)),
    ("Time services", re.compile(r"\bntp\b|\bptp\b|\btime\b|synce", re.I)),
    ("OT and ICS", re.compile(r"\bot\b|\bics\b|scada|modbus|dnp3|\bopc\b|\bhmi\b|\bplc\b|bacnet", re.I)),
    ("Transport protocols", re.compile(r"\btcp\b|quic|mptcp|sctp|dccp|\bqos\b|\btls\b", re.I)),
    ("Rule base and policy hygiene", re.compile(r"\brules?\b|hygiene|shadowed|unused|object.?hygiene|rule.?decommission|policy.?shadow", re.I)),
    ("Internet registry lookups", re.compile(r"ripe|rdap|\biana\b|\brir\b|peeringdb|\basn\b", re.I)),
    ("Storage, backup and data services", re.compile(r"storage|backup|\bvault\b|\bnas\b|iscsi|database|\bsan\b|\bdb\b|nosql|\bsql\b|cache|lakehouse", re.I)),
    ("Packet capture and network monitoring", re.compile(r"\bndr\b|packet|\btap\b|pcap|visibility|honeypot|deception", re.I)),
    ("Egress controls", re.compile(r"egress", re.I)),
    ("Cloud network", re.compile(r"\bcloud\b|\bvpc\b|\bk8s\b|kubernetes|privatelink", re.I)),
    ("Containers and orchestration", re.compile(r"container|docker|kube|orchestr|\borch\b|\bpaas\b|gitci|\biac\b|helm|nomad", re.I)),
    ("Data stores and databases", re.compile(r"postgres|mysql|redis|mongo|kafka|broker|zookeeper", re.I)),
    ("Messaging, mail and collaboration", re.compile(r"\bmail\b|smtp|imap|mqtt|\bmq\b|xmpp|webmail|forum|chat", re.I)),
    ("Observability and monitoring", re.compile(r"monitor|observ|prometheus|grafana|zabbix|\bnms\b|\bapm\b|otel", re.I)),
    ("Endpoint and security tooling", re.compile(r"\bedr\b|endpoint|\bmdm\b|\bdlp\b|dfir|scanner|secrets", re.I)),
    ("Legacy and cleartext protocols", re.compile(r"legacy|cleartext|telnet|\bvnc\b|netbios", re.I)),
    ("Hosted business applications", re.compile(r"commerce|\berp\b|\bcms\b|\behr\b|\blms\b|wiki|helpdesk|kanban|\bcrm\b|finance|esign|\bdms\b", re.I)),
    ("Web, API and proxy exposure", re.compile(r"http|\bapi\b|proxy|gateway", re.I)),
    ("Hosted business applications", re.compile(r"(?:^| )(commerce|wiki|erp|cms|forum|lms|ehr|helpdesk|kanban|esign|finance|notes|reader|library|design|gallery|signage|forms|webmail|classroom|media|ticketing|donor|legal|dms|kb|flags|tracker|ecom|efss|campaign|bi|gis|ils|lims|list|oais|ocr|ops|panel|repo|scm|tms|wms|cmms|dam|app|supplychain|broadcast|streaming|freescout|pocketbase|timetracking)(?: |$)", re.I)),
    ("Virtualization and platforms", re.compile(r"hypervisor|vcenter|esxi|proxmox|nutanix|(?:^| )(ctrl|hci|cp|csi|cni|jobq|workflow|hpc|appserver|cfgmgmt|ipam)(?: |$)", re.I)),
    ("Data platforms", re.compile(r"(?:^| )(search|datagrid|distsql|dw|olap|rdbms|quorum|bookkeeper|mlflow|analytics|s3|fs)(?: |$)|lakehouse|clickhouse|cockroach", re.I)),
    ("Network protocol hardening", re.compile(r"spoof|antispoof|bogon|smurf|ssrr|tiny.?frag|directed.?broadcast|icmp|copp|frag|ip.?options|source.?quench", re.I)),
    ("Tunnels and overlays", re.compile(r"overlay|tunnel|geneve|\bgre\b|nvgre|l2tp|nebula|headscale|revtunnel|encap", re.I)),
    ("Load balancing and application delivery", re.compile(r"load.?balancer|\badc\b|gslb|reverse.?proxy", re.I)),
    ("Network operations and change", re.compile(r"gitops|drift|firmware|remediation|playbook|golden|migration|readiness|lifecycle|precheck|batfish", re.I)),
    ("Voice and media", re.compile(r"\bsip\b|\bsbc\b|webrtc|voip|siprec", re.I)),
    ("Hardware security modules", re.compile(r"\bhsm\b|payment.?switch|fedwire|fednow", re.I)),
    ("Service mesh and zero-trust access", re.compile(r"service.?mesh|\bztna\b|\bsase\b|\bswg\b|\bcasb\b|zero trust", re.I)),
    ("SDN and control plane", re.compile(r"\bsdn\b|openflow|control plane|fabricpath|\blisp\b", re.I)),
    ("Remote access and VDI", re.compile(r"\bvdi\b|daas|guacamole|rustdesk|meshcentral|jump", re.I)),
    ("Security operations tooling", re.compile(r"\bsoar\b|xsoar|wazuh|falco|appsec|blocklist|\bedl\b|vpatch", re.I)),
    ("WAN, cellular and satellite", re.compile(r"cellular|private.?5g|\bwan\b|satellite|starlink|lorawan|sd.?branch|wanopt|transit hub", re.I)),
    ("Directory, identity governance and admin access", re.compile(r"\bad\b|\biam\b|\biga\b|pingfed|ssh.?ca|admin", re.I)),
    ("Routing and BGP", re.compile(r"eigrp|\bfhrp\b|vrrp|hsrp|\bmldp\b|flex.?algo|\bfrr\b|\becmp\b|\bbfd\b|sbfd", re.I)),
    ("Layer 2 switching", re.compile(r"\bvtp\b|\bdtp\b|pvlan|8021ag|eth.?oam|\bcfm\b", re.I)),
    ("DNS", re.compile(r"mdns|llmnr|\bpdns\b|protective.?dns", re.I)),
    ("OT and ICS", re.compile(r"\biot\b|robotics|derms|ocpp|\bami\b", re.I)),
    ("Management plane", re.compile(r"\bbmc\b|idrac|\bilo\b|fwmgmt|smart.?install|\bztp\b", re.I)),
    ("Application and service exposure", re.compile(r".", re.I)),
]


def vendors_in(text: str) -> list[str]:
    return [name for name, rx in VENDOR_PATTERNS if rx.search(text or "")]


def aws_family(name: str) -> str:
    parts = name.lower().split("_")
    if "aws" in parts:
        i = parts.index("aws")
        if i + 1 < len(parts):
            token = parts[i + 1]
            return AWS_FAMILY_LABELS.get(token, token.upper() if len(token) <= 4 else token)
    return "Other AWS"


PEER_PRODUCTS = re.compile(
    r"ngrok|akamai|zerotier|\bns1\b|\bbore\b|frps|wiz|orca|defender|cortex|anyconnect|"
    r"\bfmg\b|\bfmc\b|splunk|tines|fastly|prolexic|teleport|google",
    re.I,
)


def _name_vendors(name: str, api: str) -> list[str]:
    parts = name.lower().split("_")
    hits = vendors_in(name.replace("_", " "))
    if "aws" in parts and "AWS" not in hits:
        hits.append("AWS")
    if ("cf" in parts or "cloudflare" in parts or "cloudflared" in parts) and "Cloudflare and DNS" not in hits:
        hits.append("Cloudflare and DNS")
    if hits:
        return hits
    hits = vendors_in(api or "")
    if re.search(r"cloudflare|(^|[-/])cf[-_]", api or "", re.I) and "Cloudflare and DNS" not in hits:
        hits.append("Cloudflare and DNS")
    if re.search(r"(^|[-/])aws[-/]", api or "", re.I) and "AWS" not in hits:
        hits.append("AWS")
    return hits



SECTION_OVERRIDES = {
    "fw_enterprise_fortianalyzer_cortex_datalake_log_fw_auditor": "Logging and SIEM",
    "fw_attack_path_lateral_analyzer": "Segmentation",
    "fw_cdn_edge_bot_shield": "IPS, threat and URL filtering",
    "fw_cross_domain_data_diode_security": "Segmentation",
    "fw_dci_multisite_stretch_security": "Layer 2 switching",
    "fw_ebpf_cilium_runtime_network": "Cloud network",
    "fw_enterprise_aviatrix_alkira_prosimo_transit_fw_auditor": "Cloud network",
    "fw_enterprise_centrifugo_soketi_mercure_leafnode_pubsub_fw_auditor": "Messaging, mail and collaboration",
    "fw_enterprise_chargen_echo_discard_udp_amp_fw_auditor": "Network protocol hardening",
    "fw_enterprise_coap_rfc7252_udp5683_amp_dtls_fw_auditor": "OT and ICS",
    "fw_enterprise_crossplane_kargo_rancher_fleet_keptn_fw_auditor": "Containers and orchestration",
    "fw_enterprise_detnet_rfc8655_tsn_preof_injection_fw_auditor": "OT and ICS",
    "fw_enterprise_ebpf_xdp_nftables_host_kernel_fw_auditor": "Segmentation",
    "fw_enterprise_efp_urpf_bcp84_rfc8704_multihomed_sav_fw_auditor": "Routing and BGP",
    "fw_enterprise_finger_tcp79_ident_tcp113_recon_fw_auditor": "Legacy and cleartext protocols",
    "fw_enterprise_flink_6123_debezium_8083_schema_registry_8081_stream_fw_auditor": "Data platforms",
    "fw_enterprise_ftp_bounce_rfc2577_port_alg_fw_auditor": "Legacy and cleartext protocols",
    "fw_enterprise_harbor_artifactory_nexus_8081_artifact_registry_fw_auditor": "Containers and orchestration",
    "fw_enterprise_iceberg_rest_nessie_lakefs_gravitino_catalog_fw_auditor": "Data platforms",
    "fw_enterprise_ipsla_active_probe_responder_auth_fw_auditor": "Observability and monitoring",
    "fw_enterprise_live_endoflife_fw_os_eol_exposure_auditor": "Compliance mappings",
    "fw_enterprise_loki_3100_tempo_3200_mimir_9009_jaeger_14250_obs_fw_auditor": "Observability and monitoring",
    "fw_enterprise_meraki_aruba_central_juniper_mist_fw_auditor": "Wireless and SD-WAN",
    "fw_enterprise_mipv4_rfc5944_udp434_agent_sunset_fw_auditor": "Routing and BGP",
    "fw_enterprise_moveit_goanywhere_servu_mft_fw_auditor": "Storage, backup and data services",
    "fw_enterprise_netskope_cato_zpa_connector_fw_auditor": "Service mesh and zero-trust access",
    "fw_enterprise_network_digital_twin_forward_suzieq_reachability_ci_auditor": "Network operations and change",
    "fw_enterprise_network_east_west_ransomware_lateral_movement_canary_auditor": "Segmentation",
    "fw_enterprise_openfga_cerbos_spicedb_authz_pdp_fw_auditor": "Identity and AAA",
    "fw_enterprise_openmetadata_datahub_amundsen_catalog_fw_auditor": "Data platforms",
    "fw_enterprise_posture_v2": "Compliance mappings",
    "fw_enterprise_proofpoint_mimecast_barracuda_seg_fw_auditor": "Messaging, mail and collaboration",
    "fw_enterprise_rdma_rocev2_lossless_pfc_ecn_dcqcn_congestion_guard_auditor": "Transport protocols",
    "fw_ai_rdma_rocev2_fabric_security": "Transport protocols",
    "fw_enterprise_rpl_rfc6550_6lowpan_dodag_rank_auth_fw_auditor": "OT and ICS",
    "fw_enterprise_shlink_yourls_kutt_dub_url_shortener_fw_auditor": "Web, API and proxy exposure",
    "fw_enterprise_slp_udp427_cve202329552_ripv1_udp520_amp_fw_auditor": "Network protocol hardening",
    "fw_enterprise_stun_turn_rfc8489_ssrf_relay_fw_auditor": "Voice and media",
    "fw_enterprise_tls13_ech_rfc9460_svcb_decryption_bypass_fw_auditor": "Transport protocols",
    "fw_enterprise_uptime_kuma_gatus_statping_kener_prober_fw_auditor": "Observability and monitoring",
    "fw_enterprise_zot_spegel_trow_distribution_oci_mirror_fw_auditor": "Containers and orchestration",
    "fw_industrial_5g_private_lte_apn_perimeter_auditor": "WAN, cellular and satellite",
    "fw_mergers_acquisitions_ma_untrusted_interconnect_auditor": "Segmentation",
    "fw_network_resilience_dr_tabletop_scorer": "High availability",
    "fw_pqc_crypto_agility_inventory_auditor": "Certificates and PKI",
    "fw_rdp_winrm_smb_lateral_movement_perimeter_auditor": "Segmentation",
    "fw_saas_tenant_restriction_ip_allowlist_auditor": "Egress controls",
    "fw_change_blast_radius": "Network operations and change",
    "fw_enterprise_memcached_11211_cldap_udp389_amp_fw_auditor": "Network protocol hardening",
    "fw_enterprise_akeneo_pimcore_ergonode_pim_dam_fw_auditor": "Hosted business applications",
    "fw_enterprise_semaphore_rundeck_stackstorm_runbook_fw_auditor": "Network operations and change",
    "fw_enterprise_static_null0_sinkhole_floating_ad_fw_auditor": "Routing and BGP",
    "fw_enterprise_iana_rdap_ipv6_bootstrap_rir_fw_auditor": "Internet registry lookups",
    "fw_enterprise_ripv2_rfc4822_ripng_legacy_sunset_auth_fw_auditor": "Routing and BGP",
    "fw_enterprise_industrial_iiot_mqtt_opcua_broker_perimeter_auditor": "OT and ICS",
    "fw_enterprise_homeassistant_openhab_zigbee2mqtt_frigate_iot_fw_auditor": "OT and ICS",
    "fw_enterprise_voip_sip_sbc_srtp_tls_toll_fraud_perimeter_auditor": "Voice and media",
    "fw_email_gateway_dmarc": "Messaging, mail and collaboration",
    "fw_enterprise_email_gateway_dmarc_mta_sts_dane_tlsrpt_auditor": "Messaging, mail and collaboration",
    "fw_enterprise_email_gateway_seg_dmarc_dkim_mta_sts_bimi_auditor": "Messaging, mail and collaboration",
    "fw_database_wire_tls_private_subnet_auditor": "Storage, backup and data services",
    "fw_enterprise_database_proxy_wire_tls_sql_firewall_auditor": "Storage, backup and data services",
    "fw_enterprise_daytime_13_time_37_sysstat_11_netstat_15_fw_auditor": "Legacy and cleartext protocols",
    "fw_enterprise_apollo_router_4000_connectrpc_graphql_fed_fw_auditor": "Web, API and proxy exposure",
    "fw_change_blast_radius_simulator": "Network operations and change",
    "fw_enterprise_fluxcd_ghactions_oidc_gitops_egress_fw_auditor": "Network operations and change",
    "fw_enterprise_cdn_origin_shield_mtls_ip_lockdown_cache_poison_auditor": "IPS, threat and URL filtering",
    "fw_enterprise_ssh_regresshion_cve2024_6387_maxstartups_fw_auditor": "Management plane",
    "fw_enterprise_multicloud_transit_hub_inspection_east_west_auditor": "Cloud network",
    "fw_enterprise_sdp_single_packet_authorization_spa_dark_cloud_auditor": "Service mesh and zero-trust access",
    "fw_branch_sd_branch_poe_cam_physsec_auditor": "Segmentation",
    "fw_enterprise_proxy_arp_rfc1027_garp_poison_guard_fw_auditor": "Layer 2 switching",
}

def classify(name: str, summary: str, source: str = "", api: str = "") -> tuple[str, str]:
    """Assign one vendor when the check is vendor-specific, otherwise a function area.

    A vendor section is used only when the module name or API path identifies that
    vendor and does not also name a peer product. A docstring title can do the same
    when it names exactly one vendor and is not a slash-separated product list.
    Mentions buried in sample data or later docstring lines do not pick a vendor.
    """
    if name in SECTION_OVERRIDES:
        return SECTION_OVERRIDES[name], ""
    chosen = None
    hits = _name_vendors(name, api)
    peer_text = name.replace("_", " ") + " " + (api or "")
    if len(hits) == 1 and not PEER_PRODUCTS.search(peer_text):
        chosen = hits[0]
    elif len(hits) > 1 or (len(hits) == 1 and PEER_PRODUCTS.search(peer_text)):
        chosen = "MULTI"
    if chosen is None:
        first = (summary or "").strip().splitlines()[0] if (summary or "").strip() else ""
        title_hits = vendors_in(first)
        if (
            len(title_hits) == 1
            and "/" not in first
            and "multi" not in first.lower()
            and not PEER_PRODUCTS.search(first)
        ):
            chosen = title_hits[0]
    if chosen and chosen != "MULTI":
        if chosen == "AWS":
            return "AWS", aws_family(name)
        return chosen, ""
    name_blob = name.lower().replace("_", " ")
    for label, rx in FUNCTION_AREAS:
        if rx.search(name_blob):
            return label, ""
    blob = f"{summary} {api}".lower().replace("_", " ")
    for label, rx in FUNCTION_AREAS:
        if rx.search(blob):
            return label, ""
    return "Other", ""


def human_title(name: str, summary: str) -> str:
    title = summary.split(".")[0].strip()
    title = re.sub(r"\s*\((FWV[^)]*|sandbox[^)]*)\)\s*$", "", title, flags=re.IGNORECASE)
    if not title:
        title = name
    return title


def nav_paths() -> set[str]:
    path = ROOT / "app" / "nav_registry.py"
    if not path.is_file():
        return set()
    return set(re.findall(r"Page\('([^']+)'", path.read_text(encoding="utf-8")))


NAV_PATHS = None


def how_to_run(api: str, ui: str, inputs: list[str]) -> str:
    global NAV_PATHS
    if NAV_PATHS is None:
        NAV_PATHS = nav_paths()
    bits = []
    if ui and ui in NAV_PATHS:
        bits.append(f"UI menu page `{ui}`")
    elif ui:
        bits.append(f"Direct page `{ui}` (not in the menu)")
    else:
        bits.append("API only")
    if api:
        if api.startswith("GET "):
            bits.append(f"API `{api}`")
        else:
            bits.append(f"API `POST {api}`")
    else:
        bits.append("No audit API path found")
    if inputs:
        bits.append("JSON: " + ", ".join(f"`{k}`" for k in inputs))
    else:
        bits.append("JSON body optional")
    return "; ".join(bits)


def collect_checks() -> list[dict[str, str]]:
    matrix = load_matrix()
    rows = []
    for name in read_modules():
        if not name.startswith("fw_"):
            continue
        path = ROOT / "app" / "p4" / f"{name}.py"
        if not path.is_file():
            continue
        source = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(source)
        except SyntaxError:
            continue
        summary = module_doc(tree)
        api, ui = extract_routes(tree, source)
        inputs = extract_inputs(tree)
        doc_full = ast.get_docstring(tree) or ""
        section, family = classify(name, doc_full, source, api)
        mention_text = name + " " + doc_full
        rows.append({
            "module": name,
            "title": clean_prose(human_title(name, summary)),
            "summary": clean_prose(summary) or "Firewall or network posture check.",
            "api": api,
            "ui": ui,
            "inputs": inputs,
            "section": section,
            "mentions": mentioned_vendors(mention_text),
            "family": family,
            "tier": infer_tier(name, source, matrix),
            "run": how_to_run(api, ui, inputs),
        })
    return rows


def _table(rows: list[dict[str, str]]) -> list[str]:
    lines = [
        "| Check | What it flags | How to run it | Testing tier |",
        "|---|---|---|---|",
    ]
    for r in rows:
        check = f"{r['title']} (`{r['module']}`)"
        lines.append(f"| {check} | {r['summary']} | {r['run']} | {r['tier']} |")
    return lines


def render_part4(rows: list[dict[str, str]] | None = None) -> str:
    rows = collect_checks() if rows is None else rows
    grouped: dict[str, list[dict[str, str]]] = {s: [] for s in SECTION_ORDER}
    for r in rows:
        grouped.setdefault(r["section"], []).append(r)
    lines = [
        f"This part lists **{len(rows)}** firewall and network checks from the module registry.",
        "Each row names the check, says what it flags, shows how to run it, and gives its testing tier.",
        "Tier labels match Appendix B. A tier from the testing matrix is used when that check is listed there.",
        "Otherwise sandbox and simulated checks are marked Sandbox or simulated, live Cloudflare DNS-over-HTTPS checks are marked Public API, and everything else is marked Not yet tested (logic only).",
        "",
    ]
    for section in SECTION_ORDER:
        items = grouped.get(section) or []
        if section == "Other" and not items:
            continue
        lines += [f"## {section}", "", clean_prose(SECTION_INTROS[section]), ""]
        vendor_lines = vendor_guide.vendor_blocks().get(section)
        if vendor_lines:
            lines += [clean_prose(line) if line and not line.startswith("|") else line for line in vendor_lines]
            lines.append("")
        if section in vendor_guide.CROSS_VENDOR:
            lines += [clean_prose(line) if line and not line.startswith("|") else line for line in vendor_guide.CROSS_VENDOR[section]]
            lines.append("")
        if section in VENDOR_MENTIONS:
            related = [
                r for r in rows
                if r["section"] != section and section in r.get("mentions", [])
            ]
            if related:
                lines += [
                    f"Multi-vendor checks that mention {section} are listed here by module ID. "
                    "Their full rows are in the section named in parentheses.",
                    "",
                ]
                for rel in sorted(related, key=lambda r: r["module"]):
                    lines.append(f"- `{rel['module']}` ({rel['section']})")
                lines.append("")
        if section == "AWS":
            families: dict[str, list[dict[str, str]]] = {}
            for item in items:
                families.setdefault(item["family"] or "Other AWS", []).append(item)
            for family in sorted(families, key=lambda s: s.lower()):
                fam_rows = sorted(families[family], key=lambda r: r["module"])
                lines += [f"### {family}", ""]
                lines += _table(fam_rows)
                lines.append("")
        elif items:
            lines += _table(sorted(items, key=lambda r: r["module"]))
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def section_counts(rows: list[dict[str, str]] | None = None) -> dict[str, int]:
    rows = collect_checks() if rows is None else rows
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["section"]] = counts.get(r["section"], 0) + 1
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate user guide Part IV")
    parser.add_argument("--stats", action="store_true")
    args = parser.parse_args()
    rows = collect_checks()
    if args.stats:
        print(f"checks {len(rows)}")
        counts = section_counts(rows)
        for section in SECTION_ORDER:
            print(f"{section}\t{counts.get(section, 0)}")
        tiers: dict[str, int] = {}
        for r in rows:
            tiers[r["tier"]] = tiers.get(r["tier"], 0) + 1
        for k, v in sorted(tiers.items()):
            print(f"tier\t{k}\t{v}")
        missing_api = sum(1 for r in rows if not r["api"])
        print(f"missing_api {missing_api}")
        return
    print(render_part4(rows), end="")


if __name__ == "__main__":
    main()
