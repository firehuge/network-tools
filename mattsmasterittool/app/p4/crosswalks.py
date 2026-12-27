"""Compliance framework crosswalks (SOC 2, ISO 27001, HIPAA, PCI-DSS 4.0),
FedRAMP Rev 5 / DoD IL4-IL5 OSCAL 1.2.3 overlays, and IRS Pub 1075 FTI tenant mode helpers.

Single spine: NIST SP 800-53 Rev 5 live evidence rolls up into every mapped requirement.
Requirements without automated technical proofs render honestly as manual_needed with guided
evidence upload and attestation. Zero licensed commercial framework text is shipped in the repo.
"""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import os
import re
from collections import defaultdict
from typing import Any, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

from .. import db, fips as _fips
from ..db import DATA_DIR, ex, now, q
from ..main import audit, render, require, user
from ..main_p2 import go
from . import apiq, tenancy as ten
from .apiq import ApiError

router = APIRouter()

ten.SCOPES.update({
    "compliance:write": "Toggle per-organization compliance crosswalks/overlays and record manual attestations",
})

SCHEMA = """
CREATE TABLE IF NOT EXISTS crosswalk_org_settings(
  org_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  pack_key TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  updated_by TEXT,
  updated_ts TEXT,
  PRIMARY KEY(org_id, kind, pack_key)
);
CREATE TABLE IF NOT EXISTS crosswalk_attestations(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  pack_key TEXT NOT NULL,
  req_id TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  evidence_name TEXT,
  evidence_path TEXT,
  evidence_sha256 TEXT,
  attested_by TEXT,
  attested_ts TEXT,
  expires TEXT,
  UNIQUE(org_id, kind, pack_key, req_id)
);
CREATE INDEX IF NOT EXISTS idx_cw_att_org ON crosswalk_attestations(org_id, kind, pack_key);
CREATE TABLE IF NOT EXISTS crosswalk_custom_text(
  org_id INTEGER NOT NULL,
  pack_key TEXT NOT NULL,
  req_id TEXT NOT NULL,
  description TEXT NOT NULL,
  imported_by TEXT,
  imported_ts TEXT,
  PRIMARY KEY(org_id, pack_key, req_id)
);
"""

DATA_DIR_CW = os.path.join(os.path.dirname(__file__), "data", "crosswalks")
DATA_DIR_OV = os.path.join(os.path.dirname(__file__), "data", "overlays")

VIEW = ("ISSO", "Auditor", "Network", "Server")
EDIT = ("ISSO",)
VALID_ATTEST_STATUS = ("satisfied", "not_satisfied", "not_applicable")
FTI_MARKING = "FEDERAL TAX INFORMATION (FTI) — HANDLE PER IRS PUB 1075"
FTI_BANNER_LABEL = "FTI — IRS Pub 1075 Safeguards"
FTI_RETENTION_DAYS = 2555  # 7 years
VALID_DATA_CLASSES = ("standard", "CUI", "FTI")

_NIST_RE = re.compile(r"\b([A-Za-z]{2})[- ]?0*(\d{1,2})(?:\(\d+\))?\b")
_STATUS_MAP = {
    "pass": "pass", "passed": "pass", "compliant": "pass", "notafinding": "pass", "satisfied": "pass", "ok": "pass",
    "fail": "fail", "failed": "fail", "open": "fail", "non-compliant": "fail", "not_satisfied": "fail",
    "na": "na", "n/a": "na", "not_applicable": "na", "notapplicable": "na",
}

_CW_CACHE: Optional[dict[str, dict[str, Any]]] = None
_OV_CACHE: Optional[dict[str, dict[str, Any]]] = None


def migrate():
    ten._ensure_col("orgs", "data_class", "TEXT NOT NULL DEFAULT 'standard'")


def tick():
    pass


def start():
    pass


# ====================================================================== Pack loaders
def load_crosswalks() -> dict[str, dict[str, Any]]:
    global _CW_CACHE
    if _CW_CACHE is None:
        out: dict[str, dict[str, Any]] = {}
        if os.path.isdir(DATA_DIR_CW):
            for fn in sorted(os.listdir(DATA_DIR_CW)):
                if fn.endswith(".json"):
                    with open(os.path.join(DATA_DIR_CW, fn), encoding="utf-8") as f:
                        d = json.load(f)
                    out[d["key"]] = d
        _CW_CACHE = out
    return _CW_CACHE


def load_overlays() -> dict[str, dict[str, Any]]:
    global _OV_CACHE
    if _OV_CACHE is None:
        out: dict[str, dict[str, Any]] = {}
        if os.path.isdir(DATA_DIR_OV):
            for fn in sorted(os.listdir(DATA_DIR_OV)):
                if fn.endswith(".json"):
                    with open(os.path.join(DATA_DIR_OV, fn), encoding="utf-8") as f:
                        d = json.load(f)
                    out[d["id"]] = d
        _OV_CACHE = out
    return _OV_CACHE


# ====================================================================== Org & permission helpers
def _norm_nist(raw: str) -> list[str]:
    if not raw:
        return []
    found = []
    for m in _NIST_RE.finditer(str(raw)):
        cid = f"{m.group(1).upper()}-{int(m.group(2))}"
        if cid not in found:
            found.append(cid)
    return found


def _has_table(name: str) -> bool:
    return bool(ten.q_raw("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)))


def _active_org_for_user(u: dict[str, Any], org_param: str = "") -> Optional[int]:
    if org_param and str(org_param).isdigit():
        oid = int(org_param)
        if u.get("is_platform_admin"):
            return oid
        sc = ten.scope_for_user(u["username"]) or {}
        if oid in set(sc.get("allowed") or ()):
            return oid
        raise HTTPException(403, "Organization outside your scope")
    if u.get("is_platform_admin"):
        rows = ten.q_raw("SELECT id FROM orgs ORDER BY id LIMIT 1")
        return int(rows[0]["id"]) if rows else None
    sc = ten.scope_for_user(u["username"]) or {}
    roles = sc.get("roles") or {}
    if roles:
        return int(sorted(roles)[0])
    allowed = sorted(sc.get("allowed") or ())
    return int(allowed[0]) if allowed else None


def _can_edit(u: dict[str, Any], org_id: Optional[int]) -> bool:
    if u.get("is_platform_admin") or u.get("is_admin"):
        return True
    if "ISSO" in (u.get("group_list") or []):
        if org_id is None:
            return True
        sc = ten.scope_for_user(u["username"]) or {}
        return int(org_id) in set(sc.get("allowed") or ())
    if org_id is not None:
        return int(org_id) in set(ten.admin_orgs(u))
    return False


def is_pack_enabled(org_id: Optional[int], kind: str, pack_key: str) -> bool:
    if org_id is None:
        return False
    rows = ten.q_raw(
        "SELECT enabled FROM crosswalk_org_settings WHERE org_id=? AND kind=? AND pack_key=?",
        (int(org_id), kind, pack_key),
    )
    return bool(rows and int(rows[0]["enabled"] or 0) == 1)


def set_pack_enabled(org_id: int, kind: str, pack_key: str, enabled: bool, actor: str) -> None:
    ex(
        "INSERT INTO crosswalk_org_settings(org_id,kind,pack_key,enabled,updated_by,updated_ts) VALUES(?,?,?,?,?,?) "
        "ON CONFLICT(org_id,kind,pack_key) DO UPDATE SET enabled=excluded.enabled, updated_by=excluded.updated_by, updated_ts=excluded.updated_ts",
        (int(org_id), kind, pack_key, 1 if enabled else 0, actor, now()),
    )


def enabled_packs_for_org(org_id: Optional[int], kind: str) -> set[str]:
    if org_id is None:
        return set()
    rows = ten.q_raw(
        "SELECT pack_key FROM crosswalk_org_settings WHERE org_id=? AND kind=? AND enabled=1",
        (int(org_id), kind),
    )
    return {r["pack_key"] for r in rows}

_NET_RULE_NIST: Optional[dict[str, str]] = None


def _network_rule_nist() -> dict[str, str]:
    """{STIG rule id or V-ID: NIST 800-53 ids} from the shipped network rule metadata (IDs only), plus MMIT connector rules."""
    global _NET_RULE_NIST
    if _NET_RULE_NIST is None:
        out: dict[str, str] = {}
        try:
            from ..compliance import net_proofs as _np
            rows = list(_np.rules()) + [r for rs in _np.CONNECTOR_RULES.values() for r in rs]
        except Exception:
            rows = []
        for r in rows:
            nist = str(r.get("nist") or "").strip()
            if not nist:
                continue
            for k in [r.get("rule_id"), r.get("v_id")] + list(r.get("also") or []):
                if k:
                    out.setdefault(str(k), nist)
        _NET_RULE_NIST = out
    return _NET_RULE_NIST


def _preload_fw_control_nist() -> tuple[dict[str, list[str]], dict[str, str]]:
    """Preload fw_controls NIST mappings once per nist_posture() call to avoid N+1 scans.

    Returns (all_map, first_map):
      - all_map: {id_str: [unique normalized NIST IDs across all matching fw_controls rows]}
      - first_map: {id_str: first raw nist string in table order} (exact grc.ctrl_for LIMIT 1 semantics)
    """
    all_map: dict[str, list[str]] = {}
    first_map: dict[str, str] = {}
    if not _has_table("fw_controls"):
        return all_map, first_map
    for r in ten.q_raw("SELECT ctrl_id, vuln_id, rule_id, nist FROM fw_controls WHERE nist IS NOT NULL AND nist<>''"):
        raw_nist = str(r["nist"] or "")
        if not raw_nist:
            continue
        cids = _norm_nist(raw_nist)
        for col in ("ctrl_id", "vuln_id", "rule_id"):
            val = r.get(col)
            if not val:
                continue
            k = str(val)
            if k not in first_map:
                first_map[k] = raw_nist
            if cids:
                bucket = all_map.setdefault(k, [])
                for cid in cids:
                    if cid not in bucket:
                        bucket.append(cid)
    return all_map, first_map


def _ctrl_for_finding(f: dict[str, Any], first_map: dict[str, str], kind_ctrl: dict[str, str]) -> str:
    ref = f.get("ref")
    if ref:
        raw = first_map.get(str(ref))
        if raw:
            return re.split(r"[,\s]+", raw)[0]
    return kind_ctrl.get((f.get("kind") or "").lower(), "SI-2" if f.get("cve") else "RA-5")


def _library_nist(ids: list[str], fw_map: Optional[dict[str, list[str]]] = None) -> list[str]:
    """NIST 800-53 ids that imported Library controls (STIG rule id, V-ID, rule id) carry for any of ids."""
    ids = [str(i) for i in ids if i]
    if not ids:
        return []
    if fw_map is not None:
        found: list[str] = []
        for i in ids:
            for cid in fw_map.get(i, ()):
                if cid not in found:
                    found.append(cid)
        return found
    if not _has_table("fw_controls"):
        return []
    ph = ",".join("?" * len(ids))
    found = []
    ids_j = json.dumps(list(ids))
    for r in ten.q_raw(
        "SELECT nist FROM fw_controls WHERE nist IS NOT NULL AND nist<>'' AND (ctrl_id IN (SELECT value FROM json_each(?)) OR vuln_id IN (SELECT value FROM json_each(?)) OR rule_id IN (SELECT value FROM json_each(?)))",
        (ids_j, ids_j, ids_j),
    ):
        for cid in _norm_nist(r["nist"]):
            if cid not in found:
                found.append(cid)
    return found


def _nist_for_network_ids(ids: list[str], fw_map: Optional[dict[str, list[str]]] = None) -> list[str]:
    found = _library_nist(ids, fw_map=fw_map)
    meta = _network_rule_nist()
    for i in ids:
        for cid in _norm_nist(meta.get(str(i), "")):
            if cid not in found:
                found.append(cid)
    return found


# ====================================================================== NIST 800-53 Live Posture Rollup
def nist_posture(org_id: Optional[int] = None) -> dict[str, dict[str, int]]:
    """Aggregate live NIST SP 800-53 Rev 5 control posture for an org subtree."""
    counts: dict[str, dict[str, int]] = defaultdict(lambda: {"pass": 0, "fail": 0, "na": 0, "unknown": 0})
    allowed = set(ten.subtree([int(org_id)])) if org_id is not None else None

    if allowed is not None:
        if not allowed:
            return {}
        aids = {int(r["id"]) for r in ten.q_raw("SELECT id FROM assets WHERE org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))", (json.dumps([int(o) for o in allowed]),))}
    else:
        aids = {int(r["id"]) for r in ten.q_raw("SELECT id FROM assets")}

    # 1. Checklist + fw_controls (with signed cis_attest override)
    if aids and _has_table("asset_frameworks") and _has_table("fw_controls") and _has_table("checklist"):
        att: dict[tuple[int, int], str] = {}
        if _has_table("cis_attest"):
            for r in ten.q_raw(
                "SELECT asset_id, control_pk, status FROM cis_attest WHERE state='signed' AND (expires IS NULL OR expires>=?) ORDER BY id",
                (now(),),
            ):
                if int(r["asset_id"]) in aids:
                    att[(int(r["asset_id"]), int(r["control_pk"]))] = str(r["status"] or "")
        for r in ten.q_raw(
            "SELECT x.asset_id, fc.id pk, fc.nist, c.status st "
            "FROM asset_frameworks x "
            "JOIN fw_controls fc ON fc.framework_id=x.framework_id AND fc.nist IS NOT NULL AND fc.nist<>'' "
            "LEFT JOIN checklist c ON c.asset_id=x.asset_id AND c.control_pk=fc.id"
        ):
            aid = int(r["asset_id"])
            if aid not in aids:
                continue
            raw_st = att.get((aid, int(r["pk"]))) or r["st"] or ""
            st = _STATUS_MAP.get(str(raw_st).strip().lower(), "unknown")
            for cid in _norm_nist(r["nist"]):
                counts[cid][st] += 1

    # 2. Direct compliance table (legacy controls table)
    if aids and _has_table("compliance") and _has_table("controls"):
        for r in ten.q_raw(
            "SELECT cp.asset_id, ct.control_id, cp.status FROM compliance cp JOIN controls ct ON ct.id=cp.control_pk"
        ):
            if int(r["asset_id"]) not in aids:
                continue
            st = _STATUS_MAP.get(str(r["status"] or "").strip().lower(), "unknown")
            for cid in _norm_nist(r["control_id"]):
                counts[cid][st] += 1

    fw_all_map: dict[str, list[str]] = {}
    fw_first_map: dict[str, str] = {}
    if aids and (_has_table("findings") or _has_table("linux_evid_results")):
        fw_all_map, fw_first_map = _preload_fw_control_nist()

    # 3. Open findings mapped to 800-53 via finding_controls or preloaded fw_controls / grc.KIND_CTRL
    if aids and _has_table("findings"):
        fc_map: dict[int, list[str]] = defaultdict(list)
        if _has_table("finding_controls"):
            for r in ten.q_raw("SELECT finding_id, control_id FROM finding_controls"):
                for cid in _norm_nist(r["control_id"]):
                    if cid not in fc_map[int(r["finding_id"])]:
                        fc_map[int(r["finding_id"])].append(cid)
        kind_ctrl: Optional[dict[str, str]] = None
        try:
            from . import grc
            kind_ctrl = dict(getattr(grc, "KIND_CTRL", {}) or {})
        except Exception:
            pass
        for f in ten.q_raw("SELECT id, asset_id, ref, kind, cve, source FROM findings WHERE status IN ('Open','Pending Verification')"):
            if not f.get("asset_id") or int(f["asset_id"]) not in aids:
                continue
            cids = list(fc_map.get(int(f["id"]), ()))
            net_ev = str(f.get("source") or "") == "network-evidence"
            if not cids and net_ev:
                # Network evidence findings carry a STIG rule id: map it through the Library / shipped rule metadata.
                # Never fall back to the generic default (RA-5), which would blame vulnerability scanning for a firewall finding.
                cids = _nist_for_network_ids([f.get("ref") or ""], fw_map=fw_all_map)
            elif not cids and kind_ctrl is not None:
                try:
                    cids = _norm_nist(_ctrl_for_finding(f, fw_first_map, kind_ctrl) or "")
                except Exception:
                    cids = []
            for cid in cids:
                counts[cid]["fail"] += 1

    # 4. Open POA&M items
    if _has_table("poam_items"):
        for p in ten.q_raw("SELECT security_control, asset_id, org_id FROM poam_items WHERE status NOT IN ('Completed','Risk Accepted')"):
            if allowed is not None:
                p_org = p.get("org_id")
                p_aid = p.get("asset_id")
                if p_aid and int(p_aid) not in aids:
                    continue
                if not p_aid and (p_org is None or int(p_org) not in allowed):
                    continue
            for cid in _norm_nist(p.get("security_control") or ""):
                counts[cid]["fail"] += 1

    # 5. Network evidence proofs (B-10 / B-64, domain 'network') that never reached a decided checklist row, e.g. the
    #    device has no STIG library assigned. Latest result per (asset, rule); the effective verdict is a live sign-off
    #    or the deterministic verdict. review / attest (unsigned proposals) never count as pass or fail.
    if aids and _has_table("linux_evid_results"):
        _evid_network_posture(aids, counts, fw_map=fw_all_map)

    return dict(counts)


def _evid_network_posture(aids: set[int], counts, fw_map: Optional[dict[str, list[str]]] = None) -> None:
    try:
        rows = ten.q_raw("SELECT * FROM linux_evid_results WHERE COALESCE(domain,'linux')='network' ORDER BY id DESC")
    except Exception:
        return
    decided: dict[tuple[int, str], bool] = {}
    if _has_table("checklist") and _has_table("fw_controls"):
        for r in ten.q_raw(
            "SELECT k.asset_id, k.status, c.ctrl_id, c.vuln_id, c.nist FROM checklist k JOIN fw_controls c ON c.id=k.control_pk "
            "WHERE c.nist IS NOT NULL AND c.nist<>''"
        ):
            if int(r["asset_id"]) not in aids:
                continue
            if _STATUS_MAP.get(str(r["status"] or "").strip().lower(), "unknown") == "unknown":
                continue
            for key in (r["ctrl_id"], r["vuln_id"]):
                if key:
                    decided[(int(r["asset_id"]), str(key))] = True
    seen: set[tuple[int, str]] = set()
    for r in rows:
        aid = r.get("asset_id")
        if not aid or int(aid) not in aids:
            continue
        key = (int(aid), str(r["rule"]))
        if key in seen:
            continue
        seen.add(key)
        try:
            ids = [str(x) for x in json.loads(r.get("ctrl_ids") or "[]") if x]
        except Exception:
            ids = []
        ids = [str(r["rule"])] + [i for i in ids if i != str(r["rule"])]
        if any(decided.get((int(aid), i)) for i in ids):
            continue   # the checklist already carries this proof (counted in source 1, including manual edits)
        live_signoff = None if str(r.get("signoff_state") or "").lower() in ("expired", "revoked") else r.get("signoff_verdict")
        verdict = live_signoff or r.get("verdict")
        st = {"pass": "pass", "fail": "fail", "na": "na"}.get(str(verdict or "").strip().lower())
        if not st:
            continue
        for cid in _nist_for_network_ids(ids, fw_map=fw_map):
            counts[cid][st] += 1


def _attestations_map(org_id: Optional[int], kind: str, pack_key: str) -> dict[str, dict[str, Any]]:
    if org_id is None:
        return {}
    today = dt.date.today().isoformat()
    out: dict[str, dict[str, Any]] = {}
    for r in ten.q_raw(
        "SELECT * FROM crosswalk_attestations WHERE org_id=? AND kind=? AND pack_key=?",
        (int(org_id), kind, pack_key),
    ):
        exp = (r.get("expires") or "").strip()
        if exp and exp < today:
            continue
        out[r["req_id"]] = dict(r)
    return out


def _custom_text_map(org_id: Optional[int], pack_key: str) -> dict[str, str]:
    if org_id is None:
        return {}
    return {
        r["req_id"]: r["description"]
        for r in ten.q_raw("SELECT req_id, description FROM crosswalk_custom_text WHERE org_id=? AND pack_key=?", (int(org_id), pack_key))
    }


def _eval_requirement(req: dict[str, Any], posture: dict[str, dict[str, int]], att: Optional[dict[str, Any]], custom_desc: str = "") -> dict[str, Any]:
    mode = req.get("mode") or "auto_mapped"
    nist_ids = list(req.get("nist_800_53") or [])
    p_tot = sum(posture.get(c, {}).get("pass", 0) for c in nist_ids)
    f_tot = sum(posture.get(c, {}).get("fail", 0) for c in nist_ids)
    na_tot = sum(posture.get(c, {}).get("na", 0) for c in nist_ids)

    if mode == "manual_only" or not nist_ids:
        if att and att.get("status") in VALID_ATTEST_STATUS:
            status = att["status"]
            source = "manual_attestation"
        else:
            status = "manual_needed"
            source = "manual_needed"
    else:
        if f_tot > 0 and p_tot > 0:
            status = "partial"
            source = "auto_800_53"
        elif f_tot > 0:
            status = "not_satisfied"
            source = "auto_800_53"
        elif p_tot > 0:
            status = "satisfied"
            source = "auto_800_53"
        elif na_tot > 0:
            status = "not_applicable"
            source = "auto_800_53"
        elif att and att.get("status") in VALID_ATTEST_STATUS:
            status = att["status"]
            source = "manual_attestation"
        else:
            status = "manual_needed"
            source = "no_automated_evidence"

    return {
        "id": req["id"],
        "domain": req.get("domain") or "",
        "title": req.get("title") or "",
        "description": custom_desc or "",
        "mode": mode,
        "nist_800_53": nist_ids,
        "status": status,
        "source": source,
        "pass_count": p_tot,
        "fail_count": f_tot,
        "attestation": {
            "status": att["status"],
            "note": att.get("note") or "",
            "evidence_name": att.get("evidence_name") or "",
            "evidence_sha256": att.get("evidence_sha256") or "",
            "attested_by": att.get("attested_by") or "",
            "attested_ts": att.get("attested_ts") or "",
            "expires": att.get("expires") or "",
        } if att else None,
    }


def evaluate_crosswalk(key: str, org_id: Optional[int] = None, *, posture: Optional[dict[str, dict[str, int]]] = None) -> dict[str, Any]:
    packs = load_crosswalks()
    if key not in packs:
        raise KeyError(f"Unknown crosswalk: {key}")
    pack = packs[key]
    pos = posture if posture is not None else nist_posture(org_id)
    atts = _attestations_map(org_id, "crosswalk", key)
    ctext = _custom_text_map(org_id, key)

    rows = [_eval_requirement(r, pos, atts.get(r["id"]), ctext.get(r["id"], "")) for r in pack["requirements"]]
    counts = {k: 0 for k in ("satisfied", "partial", "not_satisfied", "manual_needed", "not_applicable")}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    denom = max(0, len(rows) - counts["not_applicable"])
    pct = round(100 * counts["satisfied"] / denom) if denom else 0
    return {
        "key": pack["key"],
        "title": pack["title"],
        "short_title": pack.get("short_title") or pack["title"],
        "version": pack.get("version") or "",
        "licensed": bool(pack.get("licensed")),
        "notice": pack.get("notice") or "",
        "enabled": is_pack_enabled(org_id, "crosswalk", key),
        "org_id": org_id,
        "total": len(rows),
        "counts": counts,
        "coverage_pct": pct,
        "requirements": rows,
    }


def list_crosswalks_summary(org_id: Optional[int] = None, *, only_enabled: bool = False, posture: Optional[dict[str, dict[str, int]]] = None) -> list[dict[str, Any]]:
    pos = posture if posture is not None else nist_posture(org_id)
    out = []
    for key in sorted(load_crosswalks()):
        ev = evaluate_crosswalk(key, org_id, posture=pos)
        if only_enabled and not ev["enabled"]:
            continue
        out.append({k: ev[k] for k in ("key", "title", "short_title", "version", "licensed", "enabled", "org_id", "total", "counts", "coverage_pct")})
    return out


# ====================================================================== FedRAMP Rev 5 & DoD IL4/IL5 Overlays
def evaluate_overlay(key: str, org_id: Optional[int] = None, *, posture: Optional[dict[str, dict[str, int]]] = None) -> dict[str, Any]:
    packs = load_overlays()
    if key not in packs:
        raise KeyError(f"Unknown overlay: {key}")
    ov = packs[key]
    pos = posture if posture is not None else nist_posture(org_id)
    atts = _attestations_map(org_id, "overlay", key)

    ctrl_rows = []
    counts = {k: 0 for k in ("satisfied", "partial", "not_satisfied", "manual_needed", "not_applicable")}
    for cid in ov["controls"]:
        c = pos.get(cid, {})
        p, f, na = c.get("pass", 0), c.get("fail", 0), c.get("na", 0)
        att = atts.get(cid)
        if f > 0 and p > 0:
            st, src = "partial", "auto_800_53"
        elif f > 0:
            st, src = "not_satisfied", "auto_800_53"
        elif p > 0:
            st, src = "satisfied", "auto_800_53"
        elif na > 0:
            st, src = "not_applicable", "auto_800_53"
        elif att and att.get("status") in VALID_ATTEST_STATUS:
            st, src = att["status"], "manual_attestation"
        else:
            st, src = "manual_needed", "no_automated_evidence"
        counts[st] += 1
        ctrl_rows.append({"control_id": cid, "status": st, "source": src, "pass_count": p, "fail_count": f})

    extra_rows = [_eval_requirement(r, pos, atts.get(r["id"])) for r in ov.get("additional_requirements") or []]
    for er in extra_rows:
        counts[er["status"]] = counts.get(er["status"], 0) + 1

    total = len(ctrl_rows) + len(extra_rows)
    denom = max(0, total - counts["not_applicable"])
    pct = round(100 * counts["satisfied"] / denom) if denom else 0
    return {
        "key": ov["id"],
        "title": ov["title"],
        "version": ov.get("version") or "",
        "oscal_version": ov.get("oscal_version") or "1.2.3",
        "base": ov.get("base") or "nist-800-53-r5",
        "impact_level": ov.get("impact_level") or "",
        "sprs_isolated": True,
        "enabled": is_pack_enabled(org_id, "overlay", key),
        "org_id": org_id,
        "total_controls": len(ctrl_rows),
        "total_additional": len(extra_rows),
        "total": total,
        "counts": counts,
        "coverage_pct": pct,
        "parameters": dict(ov.get("parameters") or {}),
        "controls": ctrl_rows,
        "additional_requirements": extra_rows,
        "notes": ov.get("notes") or "",
    }


def list_overlays_summary(org_id: Optional[int] = None, *, only_enabled: bool = False, posture: Optional[dict[str, dict[str, int]]] = None) -> list[dict[str, Any]]:
    pos = posture if posture is not None else nist_posture(org_id)
    out = []
    for key in sorted(load_overlays()):
        ev = evaluate_overlay(key, org_id, posture=pos)
        if only_enabled and not ev["enabled"]:
            continue
        out.append({
            k: ev[k] for k in (
                "key", "title", "version", "oscal_version", "base", "impact_level",
                "sprs_isolated", "enabled", "org_id", "total_controls", "total_additional", "total", "counts", "coverage_pct"
            )
        })
    return out


def overlay_oscal_profile(key: str) -> dict[str, Any]:
    """Render an OSCAL 1.2.3 Profile JSON document for a FedRAMP Rev 5 / DoD IL4-IL5 overlay."""
    packs = load_overlays()
    if key not in packs:
        raise KeyError(f"Unknown overlay: {key}")
    ov = packs[key]
    import uuid
    ns = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
    return {
        "profile": {
            "uuid": str(uuid.uuid5(ns, f"mmit-overlay-{ov['id']}")),
            "metadata": {
                "title": ov["title"],
                "last-modified": now().replace(" ", "T") + "Z",
                "version": ov.get("version") or "Rev 5",
                "oscal-version": ov.get("oscal_version") or "1.2.3",
                "remarks": ov.get("notes") or "",
            },
            "imports": [
                {
                    "href": "https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json",
                    "include-controls": [{"with-ids": [c.lower() for c in ov["controls"]]}],
                }
            ],
            "modify": {
                "set-parameters": [
                    {"param-id": pid, "values": [str(val)]}
                    for pid, val in sorted((ov.get("parameters") or {}).items())
                ]
            },
        }
    }


def save_attestation(
    org_id: int,
    kind: str,
    pack_key: str,
    req_id: str,
    status: str,
    actor: str,
    *,
    note: str = "",
    expires: str = "",
    evidence_name: str = "",
    evidence_bytes: Optional[bytes] = None,
) -> dict[str, Any]:
    if kind not in ("crosswalk", "overlay"):
        raise ValueError("kind must be crosswalk or overlay")
    if status not in VALID_ATTEST_STATUS:
        raise ValueError("status must be one of " + ", ".join(VALID_ATTEST_STATUS))
    req_id = (req_id or "").strip()
    if not req_id:
        raise ValueError("req_id is required")
    if kind == "crosswalk":
        pack = load_crosswalks().get(pack_key)
        if not pack or req_id not in {r["id"] for r in pack["requirements"]}:
            raise ValueError("Unknown requirement for this crosswalk")
    else:
        ov = load_overlays().get(pack_key)
        valid_ids = set(ov["controls"]) | {r["id"] for r in (ov.get("additional_requirements") or [])} if ov else set()
        if not ov or req_id not in valid_ids:
            raise ValueError("Unknown requirement for this overlay")

    ev_path = ""
    ev_sha = ""
    safe_name = ""
    if evidence_bytes:
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(evidence_name or "evidence.bin"))[:120]
        ev_sha = hashlib.sha256(evidence_bytes).hexdigest()
        d = os.path.join(DATA_DIR, "crosswalk_evidence", str(int(org_id)))
        os.makedirs(d, mode=0o700, exist_ok=True)
        ev_path = os.path.join(d, f"{ev_sha[:16]}_{safe_name}")
        with open(ev_path, "wb") as f:
            f.write(evidence_bytes)

    ex(
        "INSERT INTO crosswalk_attestations(org_id,kind,pack_key,req_id,status,note,evidence_name,evidence_path,evidence_sha256,attested_by,attested_ts,expires) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(org_id,kind,pack_key,req_id) DO UPDATE SET "
        "status=excluded.status, note=excluded.note, "
        "evidence_name=CASE WHEN excluded.evidence_name<>'' THEN excluded.evidence_name ELSE crosswalk_attestations.evidence_name END, "
        "evidence_path=CASE WHEN excluded.evidence_path<>'' THEN excluded.evidence_path ELSE crosswalk_attestations.evidence_path END, "
        "evidence_sha256=CASE WHEN excluded.evidence_sha256<>'' THEN excluded.evidence_sha256 ELSE crosswalk_attestations.evidence_sha256 END, "
        "attested_by=excluded.attested_by, attested_ts=excluded.attested_ts, expires=excluded.expires",
        (int(org_id), kind, pack_key, req_id, status, (note or "")[:2000], safe_name, ev_path, ev_sha, actor, now(), (expires or "").strip() or None),
    )
    return ten.q_raw(
        "SELECT id, org_id, kind, pack_key, req_id, status, note, evidence_name, evidence_sha256, attested_by, attested_ts, expires "
        "FROM crosswalk_attestations WHERE org_id=? AND kind=? AND pack_key=? AND req_id=?",
        (int(org_id), kind, pack_key, req_id),
    )[0]


# ====================================================================== IRS Pub 1075 FTI Tenant Mode
def org_data_class(org_id: Optional[int]) -> str:
    if org_id is None:
        return "standard"
    try:
        rows = ten.q_raw("SELECT data_class FROM orgs WHERE id=?", (int(org_id),))
        if rows and rows[0].get("data_class") in VALID_DATA_CLASSES:
            return str(rows[0]["data_class"])
    except Exception:
        pass
    return "standard"


def is_fti_org(org_id: Optional[int]) -> bool:
    return org_data_class(org_id) == "FTI"


def any_fti_org() -> bool:
    try:
        return bool(ten.q_raw("SELECT 1 FROM orgs WHERE UPPER(COALESCE(data_class,'standard'))='FTI' LIMIT 1"))
    except Exception:
        return False


def fti_marking_for_org(org_id: Optional[int]) -> Optional[str]:
    return FTI_MARKING if is_fti_org(org_id) else None


def fti_status(org_id: int) -> dict[str, Any]:
    rows = ten.q_raw("SELECT id, name, COALESCE(data_class,'standard') data_class, COALESCE(require_mfa,0) require_mfa FROM orgs WHERE id=?", (int(org_id),))
    if not rows:
        raise HTTPException(404, "Organization not found")
    o = rows[0]
    dc = o.get("data_class") or "standard"
    fti = dc == "FTI"

    # MFA enrollment across org members
    members = ten.q_raw(
        "SELECT u.id, u.username, COALESCE(u.totp_enabled,0) totp_enabled, COALESCE(u.totp_secret,'') totp_secret "
        "FROM org_members m JOIN users u ON u.username=m.username WHERE m.org_id=?",
        (int(org_id),),
    )
    enrolled = 0
    for m in members:
        has_2fa = bool(m["totp_enabled"] and m["totp_secret"])
        if not has_2fa:
            try:
                from . import passkeys
                has_2fa = passkeys.has_active(m["id"])
            except Exception:
                pass
        if has_2fa:
            enrolled += 1

    mfa_enforced = bool(int(o.get("require_mfa") or 0) == 1 or fti)
    fips_active = bool(_fips.host_fips())
    fips_warning = (
        "FIPS 140-3 mode is not active on this host — IRS Pub 1075 FTI safeguards require FIPS-validated cryptography."
        if (fti and not fips_active) else None
    )

    try:
        from . import logretention
        s_days, a_days = logretention.days()
        eff_days = max(s_days, a_days)
    except Exception:
        eff_days = 0
    floor = FTI_RETENTION_DAYS if fti else 0
    ret_ok = (eff_days >= floor) if fti else True

    return {
        "org_id": int(o["id"]),
        "org_name": o["name"],
        "data_class": dc,
        "fti_enabled": fti,
        "recommended_profile": "fti-pub1075" if fti else None,
        "mfa_enforced": mfa_enforced,
        "mfa_enrolled_users": enrolled,
        "mfa_total_users": len(members),
        "fips_active": fips_active,
        "fips_warning": fips_warning,
        "audit_retention_days": eff_days,
        "audit_retention_floor_days": floor,
        "audit_retention_ok": ret_ok,
        "export_marking": FTI_MARKING if fti else None,
        "ready": bool(mfa_enforced and ret_ok and fips_active) if fti else True,
    }


def fti_banner_for(u: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
    """Return FTI banner context ONLY when the signed-in user belongs to an FTI org. Zero impact for standard orgs."""
    if not u or not u.get("username"):
        return None
    try:
        rows = ten.q_raw(
            "SELECT o.id, o.name FROM orgs o JOIN org_members m ON m.org_id=o.id "
            "WHERE m.username=? AND UPPER(COALESCE(o.data_class,'standard'))='FTI' ORDER BY o.id LIMIT 1",
            (u["username"],),
        )
        if not rows:
            return None
        return {"org_id": int(rows[0]["id"]), "org_name": rows[0]["name"], "label": FTI_BANNER_LABEL, "marking": FTI_MARKING}
    except Exception:
        return None


def fti_workspace_warnings(u: Optional[dict[str, Any]], org_id: Optional[int] = None) -> list[str]:
    """Return FTI guardrail warnings for the Compliance Workspace when viewing an FTI org."""
    oids: list[int] = []
    if org_id is not None:
        if is_fti_org(org_id):
            oids.append(int(org_id))
    elif u:
        b = fti_banner_for(u)
        if b:
            oids.append(b["org_id"])
    warns: list[str] = []
    for oid in oids:
        st = fti_status(oid)
        if st["fips_warning"]:
            warns.append(f"{st['org_name']}: {st['fips_warning']}")
        if not st["audit_retention_ok"]:
            warns.append(
                f"{st['org_name']}: Audit log retention is {st['audit_retention_days']} days — "
                f"IRS Pub 1075 FTI mode requires at least {FTI_RETENTION_DAYS} days (7 years)."
            )
    return warns


JINJA = {"fti_banner_for": fti_banner_for}


# ====================================================================== Web UI Routes
@router.get("/compliance/crosswalks", response_class=HTMLResponse)
def web_crosswalks(request: Request, org: str = "", msg: str = "", u=Depends(user)):
    require(u, *VIEW)
    oid = _active_org_for_user(u, org)
    pos = nist_posture(oid)
    packs = list_crosswalks_summary(oid, posture=pos)
    orgs = ten.q_raw("SELECT id, name, COALESCE(data_class,'standard') data_class FROM orgs ORDER BY name") if u.get("is_platform_admin") else []
    return render(
        request, "crosswalks.html", u,
        packs=packs, org_id=oid, orgs=orgs, can_edit=_can_edit(u, oid), msg=msg,
    )


@router.post("/compliance/crosswalks/{key}/toggle")
def web_crosswalk_toggle(key: str, org_id: str = Form(""), enabled: str = Form("0"), u=Depends(user)):
    if key not in load_crosswalks():
        raise HTTPException(404, "Crosswalk framework not found")
    oid = _active_org_for_user(u, org_id)
    if oid is None or not _can_edit(u, oid):
        raise HTTPException(403, "Admin or ISSO access required")
    en = str(enabled).lower() in ("1", "true", "on", "yes")
    set_pack_enabled(oid, "crosswalk", key, en, u["username"])
    audit(u, f"crosswalk {key} {'enabled' if en else 'disabled'} for org {oid}")
    return go(f"/compliance/crosswalks?org={oid}", f"{load_crosswalks()[key]['short_title']} {'enabled' if en else 'disabled'}.")


@router.get("/compliance/crosswalks/{key}")
def web_crosswalk_detail(request: Request, key: str, org: str = "", status: str = "", format: str = "", msg: str = "", u=Depends(user)):
    require(u, *VIEW)
    if key not in load_crosswalks():
        raise HTTPException(404, "Crosswalk framework not found")
    oid = _active_org_for_user(u, org)
    ev = evaluate_crosswalk(key, oid)
    reqs = ev["requirements"]
    if status in ("satisfied", "partial", "not_satisfied", "manual_needed", "not_applicable"):
        reqs = [r for r in reqs if r["status"] == status]

    marking = fti_marking_for_org(oid)
    if format == "json":
        payload = dict(ev, requirements=reqs)
        if marking:
            payload["classification_marking"] = marking
        return JSONResponse(payload)
    if format == "csv":
        buf = io.StringIO()
        if marking:
            buf.write(f"# {marking}\n")
        w = csv.writer(buf)
        w.writerow(["requirement_id", "domain", "title", "mode", "nist_800_53", "status", "source", "pass_count", "fail_count"])
        for r in reqs:
            w.writerow([r["id"], r["domain"], r["title"], r["mode"], " ".join(r["nist_800_53"]), r["status"], r["source"], r["pass_count"], r["fail_count"]])
        return Response(
            buf.getvalue().encode("utf-8"),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="crosswalk-{key}.csv"'},
        )

    return render(
        request, "crosswalk_detail.html", u,
        ev=ev, reqs=reqs, org_id=oid, status_filter=status, can_edit=_can_edit(u, oid),
        can_import=bool(u.get("is_platform_admin") or u.get("is_admin") or (oid is not None and oid in set(ten.admin_orgs(u)))),
        msg=msg,
    )


@router.post("/compliance/crosswalks/{key}/attest")
async def web_crosswalk_attest(
    key: str,
    org_id: str = Form(""),
    req_id: str = Form(...),
    status: str = Form(...),
    note: str = Form(""),
    expires: str = Form(""),
    evidence: Optional[UploadFile] = File(None),
    u=Depends(user),
):
    if key not in load_crosswalks():
        raise HTTPException(404, "Crosswalk framework not found")
    oid = _active_org_for_user(u, org_id)
    if oid is None or not _can_edit(u, oid):
        raise HTTPException(403, "Admin or ISSO access required")
    from .. import security as sec
    ev_bytes = await sec.read_upload_limited(evidence, max_bytes=32 * 1024 * 1024, allow_ext=sec.EVIDENCE_UPLOAD_EXT) if evidence and evidence.filename else None
    ev_name = sec.safe_filename(evidence.filename) if ev_bytes is not None else ""
    try:
        save_attestation(oid, "crosswalk", key, req_id, status, u["username"], note=note, expires=expires, evidence_name=ev_name, evidence_bytes=ev_bytes)
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(u, f"crosswalk attestation {key}/{req_id}={status} org={oid}")
    return go(f"/compliance/crosswalks/{key}?org={oid}", f"Saved attestation for {req_id}.")


@router.post("/compliance/crosswalks/{key}/import-text")
async def web_crosswalk_import_text(key: str, org_id: str = Form(""), file: UploadFile = File(...), u=Depends(user)):
    if key not in load_crosswalks():
        raise HTTPException(404, "Crosswalk framework not found")
    oid = _active_org_for_user(u, org_id)
    is_adm = bool(u.get("is_platform_admin") or u.get("is_admin") or (oid is not None and oid in set(ten.admin_orgs(u))))
    if oid is None or not is_adm:
        raise HTTPException(403, "Administrator access required to import licensed descriptions")
    from .. import security as sec
    raw = (await sec.read_upload_limited(file, max_bytes=10 * 1024 * 1024, allow_ext={".csv", ".json", ".txt"})).decode("utf-8", errors="replace")
    valid_ids = {r["id"] for r in load_crosswalks()[key]["requirements"]}
    entries: list[tuple[str, str]] = []
    if (file.filename or "").lower().endswith(".json") or raw.lstrip().startswith(("{", "[")):
        try:
            obj = json.loads(raw)
        except ValueError:
            raise HTTPException(400, "Invalid JSON file")
        if isinstance(obj, dict):
            entries = [(str(k).strip(), str(v).strip()) for k, v in obj.items()]
        elif isinstance(obj, list):
            for row in obj:
                if isinstance(row, dict):
                    rid = str(row.get("id") or row.get("req_id") or "").strip()
                    desc = str(row.get("description") or row.get("text") or "").strip()
                    if rid and desc:
                        entries.append((rid, desc))
    else:
        for row in csv.DictReader(io.StringIO(raw)):
            rid = str(row.get("id") or row.get("req_id") or row.get("control_id") or "").strip()
            desc = str(row.get("description") or row.get("text") or "").strip()
            if rid and desc:
                entries.append((rid, desc))
    n = 0
    for rid, desc in entries:
        if rid in valid_ids and desc:
            ex(
                "INSERT INTO crosswalk_custom_text(org_id,pack_key,req_id,description,imported_by,imported_ts) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(org_id,pack_key,req_id) DO UPDATE SET description=excluded.description, imported_by=excluded.imported_by, imported_ts=excluded.imported_ts",
                (int(oid), key, rid, desc[:4000], u["username"], now()),
            )
            n += 1
    audit(u, f"imported {n} custom descriptions for crosswalk {key} org={oid}")
    return go(f"/compliance/crosswalks/{key}?org={oid}", f"Imported {n} control descriptions for this organization.")


@router.get("/compliance/overlays", response_class=HTMLResponse)
def web_overlays(request: Request, org: str = "", msg: str = "", u=Depends(user)):
    require(u, *VIEW)
    oid = _active_org_for_user(u, org)
    overlays = list_overlays_summary(oid)
    orgs = ten.q_raw("SELECT id, name, COALESCE(data_class,'standard') data_class FROM orgs ORDER BY name") if u.get("is_platform_admin") else []
    return render(request, "overlays.html", u, overlays=overlays, org_id=oid, orgs=orgs, can_edit=_can_edit(u, oid), msg=msg)


@router.post("/compliance/overlays/{key}/toggle")
def web_overlay_toggle(key: str, org_id: str = Form(""), enabled: str = Form("0"), u=Depends(user)):
    if key not in load_overlays():
        raise HTTPException(404, "Overlay not found")
    oid = _active_org_for_user(u, org_id)
    if oid is None or not _can_edit(u, oid):
        raise HTTPException(403, "Admin or ISSO access required")
    en = str(enabled).lower() in ("1", "true", "on", "yes")
    set_pack_enabled(oid, "overlay", key, en, u["username"])
    audit(u, f"overlay {key} {'enabled' if en else 'disabled'} for org {oid}")
    return go(f"/compliance/overlays?org={oid}", f"{load_overlays()[key]['title']} {'enabled' if en else 'disabled'}.")


@router.get("/compliance/overlays/{key}")
def web_overlay_detail(request: Request, key: str, org: str = "", format: str = "", msg: str = "", u=Depends(user)):
    require(u, *VIEW)
    if key not in load_overlays():
        raise HTTPException(404, "Overlay not found")
    oid = _active_org_for_user(u, org)
    if format == "oscal":
        prof = overlay_oscal_profile(key)
        marking = fti_marking_for_org(oid)
        if marking:
            prof["profile"]["metadata"]["remarks"] = (marking + "\n" + (prof["profile"]["metadata"].get("remarks") or "")).strip()
        return Response(
            json.dumps(prof, indent=2).encode("utf-8"),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="oscal-profile-{key}.json"'},
        )
    ev = evaluate_overlay(key, oid)
    return render(request, "overlay_detail.html", u, ev=ev, org_id=oid, can_edit=_can_edit(u, oid), msg=msg)


@router.post("/compliance/overlays/{key}/attest")
async def web_overlay_attest(
    key: str,
    org_id: str = Form(""),
    req_id: str = Form(...),
    status: str = Form(...),
    note: str = Form(""),
    expires: str = Form(""),
    evidence: Optional[UploadFile] = File(None),
    u=Depends(user),
):
    if key not in load_overlays():
        raise HTTPException(404, "Overlay not found")
    oid = _active_org_for_user(u, org_id)
    if oid is None or not _can_edit(u, oid):
        raise HTTPException(403, "Admin or ISSO access required")
    from .. import security as sec
    ev_bytes = await sec.read_upload_limited(evidence, max_bytes=32 * 1024 * 1024, allow_ext=sec.EVIDENCE_UPLOAD_EXT) if evidence and evidence.filename else None
    ev_name = sec.safe_filename(evidence.filename) if ev_bytes is not None else ""
    try:
        save_attestation(oid, "overlay", key, req_id, status, u["username"], note=note, expires=expires, evidence_name=ev_name, evidence_bytes=ev_bytes)
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(u, f"overlay attestation {key}/{req_id}={status} org={oid}")
    return go(f"/compliance/overlays/{key}?org={oid}", f"Saved attestation for {req_id}.")


# ====================================================================== /api/v1 Endpoints
class CrosswalkToggleIn(BaseModel):
    enabled: bool = Field(..., description="Enable or disable this framework for the organization")


COLS_CROSSWALK = [
    ("key", "Crosswalk key", "text"),
    ("title", "Framework title", "text"),
    ("short_title", "Short title", "text"),
    ("version", "Version", "text"),
    ("licensed", "Customer-supplied text", "bool"),
    ("enabled", "Enabled for org", "bool"),
    ("org_id", "Organization ID", "int"),
    ("total", "Total requirements", "int"),
    ("coverage_pct", "Coverage percent", "int"),
]
KEEP_CROSSWALK = ("key", "title", "short_title", "version", "licensed", "enabled", "org_id", "total", "counts", "coverage_pct")

COLS_OVERLAY = [
    ("key", "Overlay key", "text"),
    ("title", "Overlay title", "text"),
    ("version", "Version", "text"),
    ("oscal_version", "OSCAL version", "text"),
    ("base", "Base catalog", "text"),
    ("impact_level", "Impact level", "text"),
    ("sprs_isolated", "SPRS isolated to 800-171", "bool"),
    ("enabled", "Enabled for org", "bool"),
    ("org_id", "Organization ID", "int"),
    ("total_controls", "Control count", "int"),
    ("total_additional", "Additional requirements", "int"),
    ("total", "Total items", "int"),
    ("coverage_pct", "Coverage percent", "int"),
]
KEEP_OVERLAY = (
    "key", "title", "version", "oscal_version", "base", "impact_level",
    "sprs_isolated", "enabled", "org_id", "total_controls", "total_additional", "total", "counts", "coverage_pct",
)

COLS_CROSSWALK_TOGGLE = [
    ("key", "Crosswalk key", "text"),
    ("org_id", "Organization ID", "int"),
    ("enabled", "Enabled for org", "bool"),
]

COLS_ATTESTATION = [
    ("id", "Attestation ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("kind", "Pack kind", "text"),
    ("pack_key", "Pack key", "text"),
    ("req_id", "Requirement ID", "text"),
    ("status", "Status", "text"),
    ("note", "Note", "text"),
    ("evidence_name", "Evidence file name", "text"),
    ("evidence_sha256", "Evidence SHA-256", "text"),
    ("attested_by", "Attested by", "text"),
    ("attested_ts", "Attested timestamp", "datetime"),
    ("expires", "Expiry date", "date"),
]

COLS_FTI = [
    ("org_id", "Organization ID", "int"),
    ("org_name", "Organization name", "text"),
    ("data_class", "Data classification", "text"),
    ("fti_enabled", "IRS Pub 1075 FTI mode active", "bool"),
    ("recommended_profile", "Recommended profile ID", "text"),
    ("mfa_enforced", "MFA enforced", "bool"),
    ("mfa_enrolled_users", "MFA enrolled users", "int"),
    ("mfa_total_users", "Total org users", "int"),
    ("fips_active", "Host FIPS mode active", "bool"),
    ("fips_warning", "FIPS posture warning", "text"),
    ("audit_retention_days", "Current audit retention days", "int"),
    ("audit_retention_floor_days", "Minimum retention days", "int"),
    ("audit_retention_ok", "Retention meets floor", "bool"),
    ("export_marking", "Export classification marking", "text"),
    ("ready", "Overall FTI readiness", "bool"),
]


@router.get("/api/v1/compliance/crosswalks")
def api_crosswalks_list(request: Request, enabled_only: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    items = list_crosswalks_summary(int(tok["org_id"]), only_enabled=enabled_only)
    return apiq.listing_py(request, tok, "compliance/crosswalks", items, COLS_CROSSWALK, KEEP_CROSSWALK)


@router.get("/api/v1/compliance/crosswalks/{key}")
def api_crosswalk_get(request: Request, key: str, status: Optional[str] = None):
    tok = apiq.authenticate(request, "compliance:read")
    if key not in load_crosswalks():
        raise ApiError(404, "not_found", f"Crosswalk '{key}' not found")
    ev = evaluate_crosswalk(key, int(tok["org_id"]))
    if status:
        ev["requirements"] = [r for r in ev["requirements"] if r["status"] == status]
    apiq.log_read(tok, f"compliance/crosswalks/{key}", len(ev["requirements"]))
    return JSONResponse(ev)


@router.patch("/api/v1/compliance/crosswalks/{key}")
def api_crosswalk_toggle(request: Request, key: str, body: CrosswalkToggleIn):
    tok = apiq.authenticate(request, "compliance:write")
    if key not in load_crosswalks():
        raise ApiError(404, "not_found", f"Crosswalk '{key}' not found")
    oid = int(tok["org_id"])
    set_pack_enabled(oid, "crosswalk", key, body.enabled, f"api:{tok['client_id']}")
    apiq.log_write(tok, f"crosswalk {key} enabled={body.enabled}", oid)
    return JSONResponse({"key": key, "org_id": oid, "enabled": bool(body.enabled)})


@router.get("/api/v1/compliance/overlays")
def api_overlays_list(request: Request, enabled_only: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    items = list_overlays_summary(int(tok["org_id"]), only_enabled=enabled_only)
    return apiq.listing_py(request, tok, "compliance/overlays", items, COLS_OVERLAY, KEEP_OVERLAY)


@router.get("/api/v1/compliance/overlays/{key}")
def api_overlay_get(request: Request, key: str, format: Optional[str] = None):
    tok = apiq.authenticate(request, "compliance:read")
    if key not in load_overlays():
        raise ApiError(404, "not_found", f"Overlay '{key}' not found")
    oid = int(tok["org_id"])
    if format == "oscal":
        prof = overlay_oscal_profile(key)
        apiq.log_read(tok, f"compliance/overlays/{key}:oscal", 1)
        return JSONResponse(prof)
    ev = evaluate_overlay(key, oid)
    apiq.log_read(tok, f"compliance/overlays/{key}", ev["total"])
    return JSONResponse(ev)


@router.get("/api/v1/compliance/fti")
def api_fti_status(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    st = fti_status(int(tok["org_id"]))
    apiq.log_read(tok, "compliance/fti", 1)
    return JSONResponse(st)


# ── Pillar 121: Compliance Crosswalk Attestation & Evidence Currency Auditor ──

def audit_crosswalk_attestation_currency(*, top_n: int = 25) -> dict:
    """Audit crosswalk_attestations for expired attestations, non-compliant/gap statuses, and missing evidence hashes."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    today = now_iso[:10]
    try:
        rows = [dict(r) for r in q("SELECT id, org_id, kind, pack_key, req_id, status, evidence_sha256, expires FROM crosswalk_attestations ORDER BY id DESC LIMIT 500")]
    except Exception:
        rows = []
    expired = [r for r in rows if (r.get("expires") or "").strip() and (r.get("expires") or "")[:10] < today]
    gaps = [r for r in rows if (r.get("status") or "").lower() in ("gap", "fail", "non_compliant", "not_met")]
    no_ev = [r for r in rows if (r.get("status") or "").lower() in ("pass", "met", "compliant", "attested") and not (r.get("evidence_sha256") or "").strip()]
    findings = []
    for r in expired[:top_n]:
        findings.append({
            "severity": "high",
            "category": "expired_crosswalk_attestation",
            "attestation_id": r.get("id"),
            "detail": f"Crosswalk attestation {r.get('pack_key')}:{r.get('req_id')} expired on {r.get('expires')}.",
        })
    for r in gaps[:top_n]:
        findings.append({
            "severity": "high",
            "category": "crosswalk_requirement_gap",
            "attestation_id": r.get("id"),
            "detail": f"Crosswalk requirement {r.get('pack_key')}:{r.get('req_id')} has status '{r.get('status')}'.",
        })
    for r in no_ev[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "crosswalk_attestation_missing_evidence_hash",
            "attestation_id": r.get("id"),
            "detail": f"Passing crosswalk attestation {r.get('pack_key')}:{r.get('req_id')} has no evidence_sha256 digest.",
        })
    score = 100
    score -= min(40, len(expired) * 15)
    score -= min(40, len(gaps) * 15)
    score -= min(20, len(no_ev) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.crosswalk_attestation_currency.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_attestations": len(rows),
            "expired_attestations": len(expired),
            "requirement_gaps": len(gaps),
            "missing_evidence_hash": len(no_ev),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/crosswalk-attestation-currency-audit")
def api_crosswalk_attestation_currency_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_crosswalk_attestation_currency(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Compliance Crosswalk Attestation & Evidence Currency ({data['grade']} / {data['score']})",
            f"- Attestations: {sm['total_attestations']} | Expired: {sm['expired_attestations']} | Gaps: {sm['requirement_gaps']} | Missing Evidence Hash: {sm['missing_evidence_hash']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
NIST_OSCAL_LATEST_RELEASE_URL = "https://api.github.com/repos/usnistgov/oscal-content/releases/latest"
_NIST_OSCAL_MAX_BYTES = 256 * 1024
_OVERLAY_KEYS = (
    "fedramp_rev5_low",
    "fedramp_rev5_moderate",
    "fedramp_rev5_high",
    "dod_il4",
    "dod_il5",
)


def fetch_nist_oscal_latest_release(http_get=None, *, timeout: int = 10) -> dict[str, Any]:
    """Fetch latest official usnistgov/oscal-content release metadata (zero-key, SSRF-locked, bounded 256 KiB)."""
    if http_get is not None:
        raw = http_get(NIST_OSCAL_LATEST_RELEASE_URL)
        data = raw if isinstance(raw, dict) else json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            NIST_OSCAL_LATEST_RELEASE_URL,
            timeout=timeout,
            headers={"Accept": "application/vnd.github+json", "User-Agent": "MMIT-OSCAL-Currency/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _NIST_OSCAL_MAX_BYTES + 1]
        if len(body) > _NIST_OSCAL_MAX_BYTES:
            raise ValueError("NIST OSCAL release response exceeded 256 KiB cap")
        data = json.loads(body.decode("utf-8"))
    return {
        "source_url": NIST_OSCAL_LATEST_RELEASE_URL,
        "tag_name": str(data.get("tag_name") or ""),
        "published_at": str(data.get("published_at") or ""),
        "html_url": str(data.get("html_url") or ""),
    }


def audit_compliance_rule_currency(*, live_oscal: bool = False, http_get=None) -> dict[str, Any]:
    """GA Gate G6 compliance rule & OSCAL crosswalk currency verifier across CMMC 2.0, NIST 800-171, FedRAMP Rev 5, and DoD IL4/IL5."""
    from pathlib import Path as _Path
    import re as _re
    data_dir = _Path(__file__).resolve().parent / "data"
    findings: list[dict[str, str]] = []

    cmmc_rules = json.loads((data_dir / "cmmc_rules.json").read_text())
    l1_reqs = cmmc_rules.get("l1_reqs") or []
    levels = cmmc_rules.get("levels") or {}
    if len(l1_reqs) < 17:
        findings.append({"severity": "high", "artifact": "cmmc_rules.json", "detail": f"Expected >=17 CMMC L1 practices, found {len(l1_reqs)}."})
    if not {"L1 Self", "L2 Self", "L2 C3PAO", "L3"} <= set(levels.keys()):
        findings.append({"severity": "high", "artifact": "cmmc_rules.json", "detail": "Missing required CMMC 2.0 assessment levels."})

    cmmc_cw = json.loads((data_dir / "cmmc_crosswalk.json").read_text())
    cw_map = cmmc_cw.get("map") or {}
    if not cw_map:
        findings.append({"severity": "high", "artifact": "cmmc_crosswalk.json", "detail": "CMMC crosswalk map is empty."})
    for ctrl_id, mapped in cw_map.items():
        if not _re.fullmatch(r"[A-Z]{2}-\d+(?:\(\d+\))?", str(ctrl_id)) or not mapped:
            findings.append({"severity": "medium", "artifact": "cmmc_crosswalk.json", "detail": f"Invalid or empty crosswalk entry: {ctrl_id}."})

    overlay_summary: dict[str, dict[str, Any]] = {}
    for key in _OVERLAY_KEYS:
        ov_path = data_dir / "overlays" / f"{key}.json"
        ov = json.loads(ov_path.read_text())
        ctrls = ov.get("controls") or []
        prof = overlay_oscal_profile(key)
        oscal_ver = str(ov.get("oscal_version") or "")
        overlay_summary[key] = {
            "version": str(ov.get("version") or ""),
            "oscal_version": oscal_ver,
            "control_count": len(ctrls),
            "sprs_isolated": bool(ov.get("sprs_isolated")),
            "profile_ok": bool(prof and isinstance(prof.get("profile"), dict)),
        }
        if not ctrls or not overlay_summary[key]["profile_ok"]:
            findings.append({"severity": "high", "artifact": f"overlays/{key}.json", "detail": f"Overlay {key} missing controls or invalid OSCAL profile."})
        if not ov.get("sprs_isolated"):
            findings.append({"severity": "medium", "artifact": f"overlays/{key}.json", "detail": f"Overlay {key} is not marked sprs_isolated."})

    oscal_live = None
    if live_oscal or http_get is not None:
        oscal_live = fetch_nist_oscal_latest_release(http_get=http_get)
        if not oscal_live.get("tag_name"):
            findings.append({"severity": "low", "artifact": "oscal-content", "detail": "Live NIST OSCAL release tag was empty."})

    score = max(0, 100 - sum(20 if f["severity"] == "high" else (10 if f["severity"] == "medium" else 3) for f in findings))
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.ga_gate_g6_currency.v1",
        "score": score,
        "grade": grade,
        "cmmc_rules_version": str(cmmc_rules.get("version") or ""),
        "cmmc_l1_count": len(l1_reqs),
        "cmmc_crosswalk_entries": len(cw_map),
        "overlays": overlay_summary,
        "nist_oscal_live": oscal_live,
        "findings_count": len(findings),
        "findings": findings,
    }
