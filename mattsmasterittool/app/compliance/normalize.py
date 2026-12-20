"""Normalize / classify vendor config payloads before evaluation.

Root cause addressed: FortiGate API monitor/system/config/backup often returns
HTTP 403/424 JSON errors when the API key lacks backup privilege. Evaluating
regex rules against that error body produced false MISSING and false MATCH
(must_not patterns not found in the error JSON).

This module:
  - classifies payload usability
  - synthesizes CLI-like text from allowlisted Forti CMDB GET JSON (read-only)
  - never treats an error/HTML/empty body as a compliant config
"""
from __future__ import annotations
import json, re
from typing import Optional, Tuple
import httpx

from .redact import redact_config

# Allowlisted Forti CMDB paths used to assemble evidence when backup is denied.
# GET only. No SET/POST/PUT/DELETE.
FORTI_CMDB_PATHS = (
    "/api/v2/cmdb/system/global",
    "/api/v2/cmdb/system/password-policy",
    "/api/v2/cmdb/system/auto-install",
    "/api/v2/cmdb/system/dns",
    "/api/v2/cmdb/system/ntp",
    "/api/v2/cmdb/log.syslogd/setting",
    "/api/v2/cmdb/system/snmp/community",
    "/api/v2/cmdb/system/interface",
)

def classify_payload(vendor: str, text: str) -> Tuple[str, str]:
    """Return (kind, detail).

    kind: empty | error_json | html | usable_cli | usable_xml | usable_cmdb_synth | unknown
    """
    if text is None or not str(text).strip():
        return "empty", "no payload"
    s = str(text).lstrip("\ufeff").strip()
    low = s[:500].lower()
    if low.startswith("<!doctype html") or low.startswith("<html") or "login" in low and "<form" in low:
        return "html", "html/login page — not a config"
    if s.startswith("{") or s.startswith("["):
        try:
            j = json.loads(s)
        except Exception:
            return "unknown", "json-like but not parseable"
        if isinstance(j, dict):
            st = str(j.get("status") or "").lower()
            code = j.get("http_status")
            if st == "error" or (isinstance(code, int) and code >= 400):
                return "error_json", f"api error http_status={code} status={st}"
            # Forti CMDB single-object GET shape
            if "results" in j and ("revision" in j or "path" in j or "http_method" in j):
                return "usable_cmdb_synth", "cmdb json object"
            # assembled multi-block marker
            if j.get("_mmit_synth") == "forti_cmdb":
                return "usable_cmdb_synth", "assembled cmdb"
        return "unknown", "json without usable config markers"
    if "# MMIT_SOURCE mode=cmdb_partial" in s:
        return "usable_cmdb_synth", "cmdb_partial assemble"
    if "# MMIT_SOURCE mode=full_cli" in s or (vendor == "fortinet" and ("config system" in s or "config log" in s or "config firewall" in s)):
        if "# MMIT_SOURCE mode=full_cli" in s:
            return "usable_cli", "full_cli marked"
        return "usable_cli", "cli-like fortigate config (unmarked)"
    if vendor == "paloalto" and ("<config" in s or "<response" in s):
        if 'status="error"' in s[:300] or "status='error'" in s[:300]:
            return "error_json", "pan api error response"
        if "# MMIT_SOURCE mode=full_xml" in s:
            return "usable_xml", "full_xml marked"
        return "usable_xml", "pan-os xml config"
    if vendor == "ftd" and "# MMIT_SOURCE mode=full_api" in s:
        return "usable_cli", "ftd fdm export"
    if vendor == "cisco" and ("hostname" in s or "interface " in s):
        return "usable_cli", "cisco-like"
    if vendor == "f5" and ("sys global-settings" in s or re.search(r"(?m)^(ltm|net|sys) \S", s)):
        return "usable_cli", "f5 tmsh config"
    if vendor in ("juniper", "junos") and (re.search(r"(?m)^set (system|security|interfaces|protocols) ", s) or "security {" in s):
        return "usable_cli", "junos config"
    return "unknown", "unrecognized payload shape"

def _cli_set_lines(obj: dict, indent=4) -> list:
    lines = []
    pad = " " * indent
    for k, v in obj.items():
        if k.startswith("q_") or k in ("name", "q_origin_key"):
            continue
        if isinstance(v, (dict, list)):
            continue  # nested handled by caller when needed
        if v is None or v == "":
            continue
        # Forti represents space-separated multi-values as strings already
        lines.append(f"{pad}set {k} {v}")
    return lines

def cmdb_json_to_cli(path: str, results) -> str:
    """Convert one CMDB GET results payload to CLI-like text for regex evaluation.

    Nesting is path-faithful: /api/v2/cmdb/log.syslogd/setting →
    `config log syslogd setting` (not a flat `config log syslogd setting` mangling).
    Interface/snmp lists use edit/next blocks so allowaccess cannot match outside iface.
    """
    rest = path[len("/api/v2/cmdb/"):]
    # Replace dotted CMDB names with spaces: log.syslogd → log syslogd
    parts = []
    for seg in rest.split("/"):
        parts.extend(seg.replace(".", " ").split())
    cfg_path = " ".join(parts)
    lines = [f"config {cfg_path}"]
    if isinstance(results, dict):
        lines.extend(_cli_set_lines(results, 4))
        # nest ntpserver entries lightly
        if isinstance(results.get("ntpserver"), list):
            lines.append("    config ntpserver")
            for ent in results["ntpserver"]:
                if not isinstance(ent, dict):
                    continue
                eid = ent.get("id") or ent.get("q_origin_key") or "1"
                lines.append(f"        edit {eid}")
                lines.extend(_cli_set_lines(ent, 12))
                lines.append("        next")
            lines.append("    end")
    elif isinstance(results, list):
        for ent in results:
            if not isinstance(ent, dict):
                continue
            ename = ent.get("name") or ent.get("q_origin_key") or "entry"
            lines.append(f'    edit "{ename}"')
            lines.extend(_cli_set_lines(ent, 8))
            # interface allowaccess
            if "allowaccess" in ent and ent["allowaccess"] is not None:
                # already emitted by _cli_set_lines if scalar
                pass
            lines.append("    next")
    lines.append("end")
    return "\n".join(lines)

def assemble_forti_cmdb(base: str, api_key: str, vdom: Optional[str] = None,
                        verify_tls: bool = False, timeout: float = 20.0,
                        transport=None) -> Tuple[str, dict]:
    """GET allowlisted CMDB paths and assemble CLI-like config. Read-only."""
    headers = {"Authorization": f"Bearer {api_key}"}
    params = {"vdom": vdom} if vdom else {}
    blocks = []
    meta = {"paths_ok": [], "paths_fail": [], "vendor": "fortinet", "mode": "cmdb_assemble"}
    with httpx.Client(verify=verify_tls, timeout=timeout, transport=transport) as c:
        for path in FORTI_CMDB_PATHS:
            try:
                r = c.get(f"{base.rstrip('/')}{path}", headers=headers, params=params)
                if r.status_code != 200:
                    meta["paths_fail"].append({"path": path, "http": r.status_code})
                    continue
                j = r.json()
                if str(j.get("status") or "").lower() == "error":
                    meta["paths_fail"].append({"path": path, "http": j.get("http_status"), "err": True})
                    continue
                results = j.get("results")
                if results is None:
                    meta["paths_fail"].append({"path": path, "http": r.status_code, "empty": True})
                    continue
                blocks.append(cmdb_json_to_cli(path, results))
                meta["paths_ok"].append(path)
            except Exception as e:
                meta["paths_fail"].append({"path": path, "exc": type(e).__name__})
    notes = ["# MMIT_SOURCE mode=cmdb_partial"]
    if vdom:
        notes.append(f"# MMIT_VDOM {vdom}")
    for pth in meta["paths_ok"]:
        notes.append(f"# MMIT_CMDB_OK path={pth}")
    for f in meta["paths_fail"]:
        notes.append(f"# MMIT_CMDB_FAIL path={f.get('path')} http={f.get('http')} exc={f.get('exc')}")
    text = "\n".join(notes) + ("\n\n" if notes else "") + "\n\n".join(blocks)
    text = redact_config(text)
    meta["bytes"] = len(text)
    meta["usable"] = bool(blocks)
    meta["mode"] = "cmdb_partial"
    return text, meta

def normalize_for_eval(vendor: str, text: str) -> Tuple[str, str, str]:
    """Return (normalized_text_or_empty, kind, detail).

    If kind is not usable_*, normalized text is empty and callers must emit INSUFFICIENT.
    """
    kind, detail = classify_payload(vendor, text or "")
    if kind in ("usable_cli", "usable_xml", "usable_cmdb_synth"):
        # For raw CMDB single JSON, convert
        if kind == "usable_cmdb_synth" and (text or "").lstrip().startswith("{"):
            try:
                j = json.loads(text)
                if j.get("_mmit_synth") == "forti_cmdb" and "cli" in j:
                    return j["cli"], kind, detail
                # single cmdb object — need path; without path leave as unknown
                if "results" in j and "path" in j:
                    path = "/api/v2/cmdb/" + "/".join(filter(None, [j.get("path"), j.get("name")]))
                    cli = cmdb_json_to_cli(path, j.get("results"))
                    return redact_config(cli), kind, detail
            except Exception as e:
                return "", "unknown", f"cmdb normalize failed: {type(e).__name__}"
        if vendor == "paloalto":
            text = strip_pan_meta(text)
        return text, kind, detail
    return "", kind, detail

PAN_META_ATTRS = re.compile(r'\s(?:ptpl|ptpl-loc|src|admin|dirtyId|time|loc|overrides)="[^"]*"')
def strip_pan_meta(text: str) -> str:
    """Panorama-pushed elements in effective-running / merged config carry attributes (`<login-banner ptpl="TPL">`) that
    plain `<tag>` rule regexes would miss (live PA-VM 11.1.13: pushed banner/idle-timeout scored MISSING). Drop those
    provenance attributes for evaluation; entry names and values are untouched."""
    return PAN_META_ATTRS.sub("", text or "")

def presence_rx(must_rx: str) -> Optional[str]:
    """Derive a looser 'setting present' regex from a compliance must pattern.

    Used to distinguish MISSING (setting absent) from MISMATCH (present, wrong value).
    """
    if not must_rx:
        return None
    # XML: <tag>value</tag> → <tag>[^<]*</tag>
    m = re.match(r"^<([A-Za-z0-9_-]+)>(.*)</\1>$", must_rx.strip(), re.I)
    if m:
        return f"<{m.group(1)}>[^<]*</{m.group(1)}>"
    # Forti/Cisco set KEY value...
    m = re.search(r"(set\s+[A-Za-z0-9_-]+)\s+", must_rx, re.I)
    if m:
        return m.group(1) + r"\s+\S+"
    # config ... set status enable style multi-line — look for the config stanza key
    m = re.search(r"(config\s+[^\n]+)", must_rx, re.I)
    if m:
        return re.escape(m.group(1).strip())[:80]
    return None
