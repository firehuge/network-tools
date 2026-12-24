"""PAN-OS helpers shared by config backup, rule retrieval, compliance and hardening.

A Panorama-managed firewall's local ``show config running`` holds only what was configured on the box itself; rules and
settings pushed from Panorama (device groups / templates) are missing. ``show config effective-running`` is the merged
config the firewall actually enforces, so managed firewalls use that. Panorama itself also carries every template and
device group in its own config; for checks about Panorama's own hardening those sections are set aside.
All calls here are read-only operational commands."""
import re
from ..safe_xml import safe_fromstring
import xml.etree.ElementTree as ET

OPS = {
    "info": "<show><system><info></info></system></show>",
    "panorama_status": "<show><panorama-status></panorama-status></show>",
    "running": "<show><config><running></running></config></show>",
    "effective": "<show><config><effective-running></effective-running></config></show>",
    "licenses": "<request><license><info></info></license></request>",
}
MODES = ("panorama", "managed", "standalone")


def _ok(xml_text):
    return bool(xml_text) and re.search(r"status=[\"']success[\"']", xml_text[:300]) is not None


def mode_from(info_xml, pstatus_xml):
    """-> 'panorama' | 'managed' | 'standalone'. Panorama = system info model Panorama (or M-series in Panorama mode).
    Managed = `show panorama-status` lists a Panorama server (connected or not; a disconnected managed box still runs
    pushed config). Anything unreadable -> standalone (the local running config is then the only source)."""
    model = ""
    try: model = (safe_fromstring(info_xml).findtext(".//system/model") or "").strip()
    except Exception: pass
    if model.lower() == "panorama" or re.match(r"(?i)^m-\d", model): return "panorama"
    if _ok(pstatus_xml) and re.search(r"(?im)^\s*(Panorama Server \d+|Connected)\s*:", pstatus_xml.replace("<![CDATA[", "\n")): return "managed"
    return "standalone"


FIPS_SUPPLEMENT = "# MMIT_SUPPLEMENT pan-operational-mode"


def operational_mode(text):
    """Crypto operational mode from show system info: XML <operational-mode>x</operational-mode> (API) or the CLI line
    'operational-mode: x'. -> lower-case value ('normal', 'fips-cc', ...) or '' when absent. The running config itself
    never carries the mode (live PA-VM 11.1.6-h7 in FIPS-CC: no fips/cc-mode element in show config running)."""
    m = re.search(r"<operational-mode>\s*([\w-]+)\s*</operational-mode>", text or "") or \
        re.search(r"(?m)^\s*operational-mode:\s*([\w-]+)", text or "")
    return m.group(1).lower() if m else ""


def fips_supplement(text):
    """Labelled block appended to a collected PAN-OS config so PAN-09 scores the real mode. '' if the mode is unknown."""
    mode = operational_mode(text)
    return f"\n{FIPS_SUPPLEMENT}\n<operational-mode>{mode}</operational-mode>\n" if mode else ""


def running_config(get):
    """get(cmd_xml) -> response text (raises on transport errors). Returns (config_text, mode, source_label).
    Managed firewalls: effective-running (falls back to local running with a label if the device refuses it)."""
    info, ps = "", ""
    try: info = get(OPS["info"])
    except Exception: pass
    try: ps = get(OPS["panorama_status"])
    except Exception: pass
    mode = mode_from(info, ps)
    if mode == "managed":
        try:
            eff = get(OPS["effective"])
            if _ok(eff) and "<config" in eff: return eff, mode, "effective-running (local + Panorama-pushed)"
        except Exception: pass
        return get(OPS["running"]), mode, "local running only (effective-running refused — Panorama-pushed settings not included)"
    return get(OPS["running"]), mode, "running"


STRIP_ON_PANORAMA = ("template", "template-stack", "device-group", "log-collector-group")


def panorama_own(cfg_text):
    """Panorama config with template / template-stack / device-group sections removed, so checks about Panorama's own
    management hardening do not match a value that only exists in a template meant for firewalls. Text outside the
    XML document (e.g. an MMIT_SOURCE header) is kept."""
    i = cfg_text.find("<")
    if i < 0: return cfg_text
    head, body = cfg_text[:i], cfg_text[i:]
    try: root = safe_fromstring(body)
    except ET.ParseError: return cfg_text
    cfg = root if root.tag == "config" else root.find(".//config")
    if cfg is None: return cfg_text
    for ent in cfg.findall("devices/entry"):
        for tag in STRIP_ON_PANORAMA:
            for el in list(ent.findall(tag)): ent.remove(el)
    return head + ET.tostring(root, encoding="unicode")
