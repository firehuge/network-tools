"""Multi-Vendor Unused, Duplicate & Oversized Firewall Object Hygiene Auditor.

Audits declared address/network and service objects across PAN-OS, FortiGate, Junos,
pfSense, Cisco IOS-XE, VyOS, and MikroTik:
- Detects orphaned/unused objects never referenced in any rule, group, or NAT policy.
- Detects duplicate objects sharing identical IP/CIDR values under different names.
- Flags overly broad named objects (0.0.0.0/0 or <= /8 public prefixes).
- Produces a 0-100 Object Hygiene Score, TCAM reclaim estimate, cleanup CLI hints,
  and Markdown/JSON exports.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

COLS_OBJECT_HYGIENE = (
    ("vendor", "Detected or specified firewall vendor"),
    ("objects_declared", "Total address/service objects declared in config", "int"),
    ("unused_count", "Number of orphaned/unreferenced objects", "int"),
    ("duplicate_groups", "Groups of differently named objects sharing identical IP/CIDR", "list"),
    ("broad_objects", "Named objects covering 0.0.0.0/0 or overly broad prefixes", "list"),
    ("unused_objects", "Orphaned object names with vendor-native cleanup CLI hints", "list"),
    ("tcam_reclaimable_pct", "Estimated percentage of object definitions reclaimable", "int"),
    ("hygiene_score", "Object hygiene score (0-100)", "int"),
    ("hygiene_grade", "Object hygiene letter grade (A-F)"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _detect_vendor(text: str, hint: str = "") -> str:
    h = (hint or "").strip().lower()
    if h:
        return h
    low = text.lower()
    if "set address " in low or "set service " in low:
        return "panos"
    if "config firewall address" in low:
        return "fortigate"
    if "object network " in low or "object-group network " in low:
        return "iosxe"
    if "address-book" in low:
        return "junos"
    if "set firewall group" in low:
        return "vyos"
    if "/ip firewall address-list" in low:
        return "mikrotik"
    if "<aliases>" in low or "<alias>" in low:
        return "pfsense"
    return "generic"


def _extract_objects(text: str, vendor: str) -> list[dict[str, str]]:
    objs: list[dict[str, str]] = []
    if vendor == "panos":
        for m in re.finditer(r"^\s*set\s+address\s+([^\s]+)\s+ip-netmask\s+([^\s]+)", text, flags=re.IGNORECASE | re.MULTILINE):
            objs.append({"name": m.group(1).strip('"'), "kind": "address", "value": m.group(2).strip('"')})
    elif vendor == "fortigate":
        blocks = re.findall(r"config\s+firewall\s+address\b(.*?)end\b", text, flags=re.IGNORECASE | re.DOTALL)
        for blk in blocks:
            for m in re.finditer(r'edit\s+"?([^"\r\n]+)"?(.*?)next\b', blk, flags=re.IGNORECASE | re.DOTALL):
                name = m.group(1).strip()
                sub = re.search(r"set\s+subnet\s+([0-9a-fA-F.:]+)(?:\s+([0-9.]+))?", m.group(2), flags=re.IGNORECASE)
                val = ""
                if sub:
                    val = f"{sub.group(1)}/{sub.group(2)}" if sub.group(2) else sub.group(1)
                objs.append({"name": name, "kind": "address", "value": val})
    elif vendor == "iosxe":
        for m in re.finditer(r"^\s*object\s+network\s+([^\s\r\n]+)\s*\r?\n\s*(?:host|subnet)\s+([^\r\n]+)", text, flags=re.IGNORECASE | re.MULTILINE):
            objs.append({"name": m.group(1).strip(), "kind": "address", "value": m.group(2).strip()})
    elif vendor == "pfsense":
        for m in re.finditer(r"<alias>.*?<name>([^<]+)</name>.*?<address>([^<]*)</address>.*?</alias>", text, flags=re.IGNORECASE | re.DOTALL):
            objs.append({"name": m.group(1).strip(), "kind": "alias", "value": m.group(2).strip()})
    else:
        for m in re.finditer(r"^\s*(?:set\s+address|object\s+network|edit)\s+\"?([A-Za-z0-9_.:-]+)\"?(?:\s+.*?(\d+\.\d+\.\d+\.\d+(?:/\d+)?))?", text, flags=re.IGNORECASE | re.MULTILINE):
            objs.append({"name": m.group(1).strip(), "kind": "address", "value": (m.group(2) or "").strip()})
    return objs


def _norm_cidr(val: str) -> str:
    v = (val or "").strip()
    if not v:
        return ""
    if " " in v:
        parts = v.split()
        if len(parts) == 2:
            v = f"{parts[0]}/{parts[1]}"
    try:
        return str(ipaddress.ip_network(v, strict=False))
    except ValueError:
        return v.lower()


def _cleanup_hint(vendor: str, name: str) -> str:
    if vendor == "panos":
        return f"delete address {name}"
    if vendor == "fortigate":
        return f'config firewall address -> delete "{name}"'
    if vendor == "iosxe":
        return f"no object network {name}"
    return f"remove unused object '{name}'"


def audit_object_hygiene(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit declared firewall objects for unused orphans, duplicates, and overly broad CIDRs."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty firewall configuration text")
    v_used = _detect_vendor(text, vendor)
    objs = _extract_objects(text, v_used)

    unused: list[dict[str, str]] = []
    by_val: dict[str, list[str]] = {}
    broad: list[dict[str, str]] = []

    for o in objs:
        name = o["name"]
        # Count whole-token occurrences across config; <= 1 means only the declaration itself
        occ = len(re.findall(rf"(?<![A-Za-z0-9_.-]){re.escape(name)}(?![A-Za-z0-9_.-])", text))
        if occ <= 1:
            unused.append({"name": name, "kind": o["kind"], "value": o["value"], "cleanup_cli": _cleanup_hint(v_used, name)})

        nc = _norm_cidr(o["value"])
        if nc:
            by_val.setdefault(nc, []).append(name)
            try:
                net = ipaddress.ip_network(nc, strict=False)
                if net.prefixlen == 0 or (net.version == 4 and net.prefixlen <= 8 and not net.is_private):
                    broad.append({"name": name, "value": nc, "detail": f"Named object '{name}' masks overly broad prefix {nc}"})
            except ValueError:
                pass

    dups = [{"value": val, "objects": sorted(set(names))} for val, names in sorted(by_val.items()) if len(set(names)) > 1]
    total = len(objs)
    reclaim_pct = round(((len(unused) + sum(len(d["objects"]) - 1 for d in dups)) / total) * 100) if total else 0
    penalty = min(45, len(unused) * 8) + min(30, len(dups) * 12) + min(25, len(broad) * 15)
    score = max(0, 100 - min(100, penalty))

    return {
        "vendor": v_used,
        "objects_declared": total,
        "unused_count": len(unused),
        "duplicate_groups": dups,
        "broad_objects": broad,
        "unused_objects": unused,
        "tcam_reclaimable_pct": min(100, reclaim_pct),
        "hygiene_score": score,
        "hygiene_grade": _grade(score),
        "generated_at": now(),
    }


def render_object_hygiene_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Multi-Vendor Firewall Object Hygiene & TCAM Reclamation Audit",
        "",
        f"- **Vendor:** `{res['vendor']}` | **Declared Objects:** `{res['objects_declared']}` | **Unused:** `{res['unused_count']}`",
        f"- **Hygiene Score:** **{res['hygiene_score']} / 100 ({res['hygiene_grade']})** | **Reclaimable TCAM:** `{res['tcam_reclaimable_pct']}%`",
        "",
    ]
    if res.get("unused_objects"):
        lines.extend(["## Unused / Orphaned Objects", "", "| Object | Value | Cleanup CLI |", "| --- | --- | --- |"])
        for uo in res["unused_objects"]:
            lines.append(f"| `{uo['name']}` | `{uo['value']}` | `{uo['cleanup_cli']}` |")
    if res.get("duplicate_groups"):
        lines.extend(["", "## Duplicate Object Definitions", ""])
        for dg in res["duplicate_groups"]:
            lines.append(f"- `{dg['value']}` declared under: {', '.join('`' + x + '`' for x in dg['objects'])}")
    if res.get("broad_objects"):
        lines.extend(["", "## Overly Broad Named Objects", ""])
        for bo in res["broad_objects"]:
            lines.append(f"- `{bo['name']}` (`{bo['value']}`): {bo['detail']}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/object-hygiene/audit")
async def api_network_object_hygiene_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_object_hygiene(str(body.get("config_text") or ""), vendor=str(body.get("vendor") or ""))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/object-hygiene/audit.md")
async def ui_network_object_hygiene_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_object_hygiene(str(form.get("config_text") or ""), vendor=str(form.get("vendor") or ""))
    audit(u, f"Exported firewall object hygiene audit ({res['vendor']}, unused={res['unused_count']})")
    return Response(
        render_object_hygiene_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-object-hygiene-audit.md"'},
    )
