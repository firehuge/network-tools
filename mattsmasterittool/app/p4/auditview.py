"""Time-bounded, read-only Auditor Assessment Windows and the Provided-By-Client (PBC) request checklist.

An Admin or ISSO opens an assessment window for one organization (title, framework / crosswalk / overlay scope,
optional asset scope, start and end dates, assigned Auditor accounts). An assigned Auditor sees only that window:
in-scope framework roll-ups, control/evidence drill-down, in-scope POA&M items, the PBC checklist and a one-click
Auditor Evidence Pack (ZIP/PDF) scoped to the window. After ends_at the window is treated as expired; an Admin/ISSO can
close it early. Auditor-only accounts that are assigned to any window are confined to their assessment view.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
from typing import Any, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field

from ..db import DATA_DIR, ex, now, q
from ..main import audit, render, user
from ..main_p2 import go
from . import apiq, tenancy as ten
from .apiq import ApiError

router = APIRouter()

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_window(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL,
  title TEXT NOT NULL,
  framework_keys TEXT NOT NULL DEFAULT '[]',
  scope_asset_ids TEXT NOT NULL DEFAULT '[]',
  starts_at TEXT NOT NULL,
  ends_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'draft',
  auditor_usernames TEXT NOT NULL DEFAULT '[]',
  created_by TEXT,
  created_ts TEXT,
  closed_ts TEXT,
  closed_by TEXT
);
CREATE INDEX IF NOT EXISTS ix_audit_window_org ON audit_window(org_id);
CREATE TABLE IF NOT EXISTS audit_pbc_item(
  id INTEGER PRIMARY KEY,
  window_id INTEGER NOT NULL,
  org_id INTEGER NOT NULL,
  ref_code TEXT NOT NULL,
  title TEXT NOT NULL,
  control_id TEXT,
  description TEXT,
  owner_username TEXT,
  due_date TEXT,
  status TEXT NOT NULL DEFAULT 'requested',
  evidence_artifact_id INTEGER,
  evidence_name TEXT,
  evidence_path TEXT,
  evidence_sha256 TEXT,
  auditor_note TEXT,
  client_note TEXT,
  created_by TEXT,
  created_ts TEXT,
  updated_by TEXT,
  updated_ts TEXT,
  UNIQUE(window_id, ref_code)
);
CREATE INDEX IF NOT EXISTS ix_audit_pbc_window ON audit_pbc_item(window_id);
"""

PBC_STATUSES = ("requested", "in_progress", "provided", "accepted", "needs_rework")
STAFF_PBC_STATUSES = ("requested", "in_progress", "provided")
AUDITOR_PBC_STATUSES = ("accepted", "needs_rework")
WINDOW_STATUSES = ("draft", "active", "closed", "expired")
MAX_UPLOAD = 25 * 1024 * 1024
BUILTIN_FRAMEWORKS = (
    ("nist-800-53-r5", "NIST SP 800-53 Rev 5"),
    ("nist-800-171-r2", "NIST SP 800-171 Rev 2"),
    ("cis-v8.1", "CIS Controls v8.1"),
    ("stig", "DISA STIG"),
)

# Paths an Auditor-only account assigned to any assessment window may still use outside the assessment pages.
_AUDITOR_ALLOW_PREFIXES = (
    "/compliance/audit-windows", "/logout", "/login", "/theme", "/settings/mfa", "/me/", "/static/", "/health", "/status",
    "/login/mfa", "/login/webauthn", "/favicon",
)


def migrate():
    pass


def tick():
    _expire_due()


def start():
    pass


# ====================================================================== helpers
def _loads(s, default):
    try:
        v = json.loads(s or "")
        return v if isinstance(v, type(default)) else default
    except Exception:
        return default


def _has_table(name: str) -> bool:
    return bool(ten.q_raw("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)))


def compliance_write_enabled(org_id: int) -> bool:
    """Per-tenant toggle for compliance writes over /api/v1 (default off), stored beside the other write toggles."""
    row = ten.q_raw("SELECT enabled FROM api_write_toggles WHERE org_id=? AND scope='compliance:write'", (int(org_id),))
    return bool(row and row[0]["enabled"])


def _expire_due():
    try:
        ex("UPDATE audit_window SET status='expired' WHERE status IN ('draft','active') AND ends_at < ?", (now(),))
    except Exception:
        pass


def _norm_dt(s: str, *, end: bool) -> str:
    s = (s or "").strip().replace("T", " ")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        dt.date.fromisoformat(s)
        return s + (" 23:59:59" if end else " 00:00:00")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}(:\d{2})?", s):
        if len(s) == 16:
            s += ":00"
        dt.datetime.fromisoformat(s)
        return s
    raise ValueError("Dates must be YYYY-MM-DD or YYYY-MM-DD HH:MM")


def effective_status(w: dict) -> str:
    if w.get("status") == "closed":
        return "closed"
    n = now()
    if (w.get("ends_at") or "") < n:
        return "expired"
    if w.get("status") == "draft":
        return "draft"
    if (w.get("starts_at") or "") > n:
        return "scheduled"
    return "active"


def _window(wid: int) -> Optional[dict]:
    rows = ten.q_raw("SELECT * FROM audit_window WHERE id=?", (int(wid),))
    return dict(rows[0]) if rows else None


def _public_window(w: dict) -> dict:
    eff = effective_status(w)
    return {
        "id": int(w["id"]),
        "org_id": int(w["org_id"]),
        "title": w["title"],
        "framework_keys": _loads(w.get("framework_keys"), []),
        "scope_asset_ids": _loads(w.get("scope_asset_ids"), []),
        "starts_at": w["starts_at"],
        "ends_at": w["ends_at"],
        "status": w["status"],
        "effective_status": eff,
        "auditor_usernames": _loads(w.get("auditor_usernames"), []),
        "created_by": w.get("created_by") or "",
        "created_ts": w.get("created_ts") or "",
        "closed_ts": w.get("closed_ts") or "",
        "closed_message": _closed_message(w, eff),
    }


def _closed_message(w: dict, eff: str) -> str:
    if eff == "expired":
        return f"Assessment window closed on {str(w.get('ends_at') or '')[:10]}"
    if eff == "closed":
        return f"Assessment window closed on {str(w.get('closed_ts') or '')[:10]}".strip()
    if eff == "scheduled":
        return f"Assessment window opens on {str(w.get('starts_at') or '')[:10]}"
    if eff == "draft":
        return "Assessment window is not active yet"
    return ""


def _user_orgs(username: str) -> set:
    sc = ten.scope_for_user(username) or {}
    return set(sc.get("allowed") or ())


def _is_staff(u: dict, org_id: int) -> bool:
    """Admin (global) or ISSO within the window's organization may manage windows."""
    if u.get("is_platform_admin") or u.get("is_admin"):
        return True
    groups = set(u.get("group_list") or [])
    if "ISSO" in groups and int(org_id) in _user_orgs(u["username"]):
        return True
    if int(org_id) in set(ten.admin_orgs(u)) and "Auditor" not in groups:
        return True
    return False


def _is_auditor(u: dict) -> bool:
    try:
        from . import auditlog
        if auditlog.is_auditor_only(u):
            return True
    except Exception:
        pass
    return "Auditor" in set(u.get("group_list") or []) and not (u.get("is_platform_admin") or u.get("is_admin"))


def _assigned(w: dict, username: str) -> bool:
    return username in _loads(w.get("auditor_usernames"), [])


def _staff_orgs(u: dict) -> Optional[set]:
    """None = every org (global admin); else orgs where the user is staff."""
    if u.get("is_platform_admin") or u.get("is_admin"):
        return None
    out = set()
    for oid in _user_orgs(u["username"]) | set(ten.admin_orgs(u)):
        if _is_staff(u, int(oid)):
            out.add(int(oid))
    return out


def _auditor_windows_any(username: str) -> list[dict]:
    return [dict(r) for r in ten.q_raw("SELECT * FROM audit_window ORDER BY id") if _assigned(dict(r), username)]


def access(u: dict, w: dict) -> tuple[str, Optional[str]]:
    """Return (role, denial). role is 'staff' or 'auditor'. denial is None when allowed, else a message."""
    oid = int(w["org_id"])
    if _is_staff(u, oid):
        return "staff", None
    if _is_auditor(u) and _assigned(w, u["username"]) and oid in _user_orgs(u["username"]):
        eff = effective_status(w)
        if eff == "active":
            return "auditor", None
        return "auditor", _closed_message(w, eff) or "Assessment window is not open"
    return "", "Not found"


def _get_window_for(u: dict, wid: int) -> tuple[dict, str]:
    w = _window(wid)
    if not w:
        raise HTTPException(404, "Assessment window not found")
    role, deny = access(u, w)
    if not role:
        raise HTTPException(404, "Assessment window not found")
    if deny:
        raise HTTPException(403, deny)
    return w, role


# ====================================================================== auditor confinement
def enforce_auditor_scope(request: Request, u: Optional[dict]) -> None:
    """Auditor-only accounts assigned to any assessment window can only use their assessment pages."""
    if not u or not u.get("username"):
        return
    try:
        from . import auditlog
        if not auditlog.is_auditor_only(u):
            return
    except Exception:
        return
    p = request.url.path or "/"
    if any(p == x or p.startswith(x) for x in _AUDITOR_ALLOW_PREFIXES):
        return
    if not _has_table("audit_window"):
        return
    if _auditor_windows_any(u["username"]):
        raise HTTPException(403, "Auditor accounts assigned to an assessment can only open their assessment view.")



# ====================================================================== scope data
def framework_choices() -> list[tuple[str, str]]:
    out = list(BUILTIN_FRAMEWORKS)
    try:
        from . import crosswalks as cw
        out += [(k, v.get("short_title") or v["title"]) for k, v in sorted(cw.load_crosswalks().items())]
        out += [(k, v["title"]) for k, v in sorted(cw.load_overlays().items())]
    except Exception:
        pass
    return out


def _scope_assets(w: dict) -> list[dict]:
    oid = int(w["org_id"])
    orgs = set(ten.subtree([oid]))
    rows = [dict(r) for r in ten.q_raw("SELECT id, name, type, ip, org_id FROM assets WHERE org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) ORDER BY name", (json.dumps([int(o) for o in orgs]),))]
    ids = [int(x) for x in _loads(w.get("scope_asset_ids"), []) if str(x).isdigit()]
    if ids:
        rows = [r for r in rows if int(r["id"]) in set(ids)]
    return rows


def window_summary(w: dict) -> dict:
    """In-scope frameworks, controls, evidence and POA&M for the window."""
    from . import crosswalks as cw
    oid = int(w["org_id"])
    keys = _loads(w.get("framework_keys"), [])
    assets = _scope_assets(w)
    aids = {int(a["id"]) for a in assets}
    posture = cw.nist_posture(oid)

    frameworks = []
    cws, ovs = cw.load_crosswalks(), cw.load_overlays()
    labels = dict(framework_choices())
    for k in keys:
        if k in cws:
            ev = cw.evaluate_crosswalk(k, oid)
            frameworks.append({"key": k, "title": ev["short_title"], "kind": "crosswalk", "total": ev["total"],
                               "counts": ev["counts"], "coverage_pct": ev["coverage_pct"],
                               "controls": [{"id": r["id"], "title": r["title"], "status": r["status"], "nist_800_53": r["nist_800_53"],
                                             "evidence": (r.get("attestation") or {}).get("evidence_name") or ""} for r in ev["requirements"]]})
        elif k in ovs:
            ev = cw.evaluate_overlay(k, oid)
            cnt = ev["counts"]
            frameworks.append({"key": k, "title": ev["title"], "kind": "overlay", "total": ev["total"], "counts": cnt,
                               "coverage_pct": ev["coverage_pct"],
                               "controls": [{"id": c["control_id"], "title": "", "status": c["status"], "nist_800_53": [c["control_id"]], "evidence": ""}
                                            for c in ev["controls"]]
                                           + [{"id": r["id"], "title": r["title"], "status": r["status"], "nist_800_53": r["nist_800_53"], "evidence": ""}
                                              for r in ev["additional_requirements"]]})
        else:
            controls = []
            if aids and _has_table("asset_frameworks") and _has_table("fw_controls") and _has_table("checklist"):
                like = {"nist-800-53-r5": "nist:800-53%", "nist-800-171-r2": "%800-171%", "cis-v8.1": "cis%", "stig": "%stig%"}.get(k, k)
                fw_ids = [int(r["id"]) for r in ten.q_raw("SELECT id FROM frameworks WHERE key LIKE ? OR kind LIKE ?", (like, like))]
                if fw_ids:
                    fph = ",".join("?" * len(fw_ids))
                    aph = ",".join("?" * len(aids))
                    agg: dict[str, dict] = {}
                    for r in ten.q_raw(
                        "SELECT fc.ctrl_id, fc.title, fc.nist, c.status st FROM asset_frameworks x "
                        "JOIN fw_controls fc ON fc.framework_id=x.framework_id LEFT JOIN checklist c ON c.asset_id=x.asset_id AND c.control_pk=fc.id "
                        "WHERE x.framework_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) AND x.asset_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))",
                        (json.dumps([int(x) for x in fw_ids]), json.dumps([int(x) for x in aids]))):
                        cid = r["ctrl_id"] or ""
                        a = agg.setdefault(cid, {"id": cid, "title": r["title"] or "", "nist_800_53": cw._norm_nist(r["nist"] or ""), "pass": 0, "fail": 0, "evidence": ""})
                        st = (r["st"] or "").strip()
                        if st == "NotAFinding":
                            a["pass"] += 1
                        elif st == "Open":
                            a["fail"] += 1
                    for a in agg.values():
                        st = "not_satisfied" if a["fail"] else ("satisfied" if a["pass"] else "manual_needed")
                        controls.append({"id": a["id"], "title": a["title"], "status": st, "nist_800_53": a["nist_800_53"], "evidence": ""})
            controls.sort(key=lambda c: str(c["id"]))
            cnt = {s: sum(1 for c in controls if c["status"] == s) for s in ("satisfied", "not_satisfied", "manual_needed")}
            cnt.update(partial=0, not_applicable=0)
            pct = round(100 * cnt["satisfied"] / len(controls)) if controls else 0
            frameworks.append({"key": k, "title": labels.get(k, k), "kind": "framework", "total": len(controls), "counts": cnt,
                               "coverage_pct": pct, "controls": controls})

    poam = []
    if _has_table("poam_items"):
        scoped_ids = [int(x) for x in _loads(w.get("scope_asset_ids"), []) if str(x).isdigit()]
        nist_scope = set()
        for f in frameworks:
            for c in f["controls"]:
                nist_scope.update(c.get("nist_800_53") or [])
                nist_scope.update(cw._norm_nist(c["id"]))
        for p in ten.q_raw("SELECT id, item_key, weakness, security_control, status, risk_level, scheduled_completion, asset_id, org_id FROM poam_items WHERE org_id=? ORDER BY id", (oid,)):
            if scoped_ids and p.get("asset_id") and int(p["asset_id"]) not in set(scoped_ids):
                continue
            if scoped_ids and not p.get("asset_id"):
                continue
            pc = set(cw._norm_nist(p.get("security_control") or ""))
            if keys and nist_scope and pc and not (pc & nist_scope):
                continue
            poam.append({"id": int(p["id"]), "item_key": p["item_key"], "weakness": (p.get("weakness") or "")[:300],
                         "security_control": p.get("security_control") or "", "status": p.get("status") or "",
                         "risk_level": p.get("risk_level") or "", "scheduled_completion": p.get("scheduled_completion") or "",
                         "asset_id": p.get("asset_id")})
    return {
        "assets": [{"id": int(a["id"]), "name": a["name"], "type": a.get("type") or ""} for a in assets],
        "frameworks": frameworks,
        "poam": poam,
        "nist_controls_with_evidence": sum(1 for v in posture.values() if v.get("pass") or v.get("fail")),
    }


def pbc_rows(wid: int) -> list[dict]:
    out = []
    for r in ten.q_raw("SELECT * FROM audit_pbc_item WHERE window_id=? ORDER BY ref_code, id", (int(wid),)):
        d = dict(r)
        d.pop("evidence_path", None)
        out.append(d)
    return out


def _pbc_public(d: dict) -> dict:
    return {k: d.get(k) for k in PBC_COLS_KEYS}


PBC_COLS_KEYS = ("id", "window_id", "org_id", "ref_code", "title", "control_id", "description", "owner_username", "due_date", "status",
                 "evidence_artifact_id", "evidence_name", "evidence_sha256", "auditor_note", "client_note", "created_by", "created_ts",
                 "updated_by", "updated_ts")


def _next_ref(wid: int) -> str:
    n = ten.q_raw("SELECT COUNT(*) n FROM audit_pbc_item WHERE window_id=?", (int(wid),))[0]["n"]
    i = int(n) + 1
    while ten.q_raw("SELECT 1 FROM audit_pbc_item WHERE window_id=? AND ref_code=?", (int(wid), f"PBC-{i:03d}")):
        i += 1
    return f"PBC-{i:03d}"


def _store_evidence(wid: int, name: str, data: bytes) -> tuple[str, str, str]:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(name or "evidence.bin"))[:120] or "evidence.bin"
    sha = hashlib.sha256(data).hexdigest()
    d = os.path.join(DATA_DIR, "audit_window_evidence", str(int(wid)))
    os.makedirs(d, mode=0o700, exist_ok=True)
    p = os.path.join(d, f"{sha[:16]}_{safe}")
    with open(p, "wb") as f:
        f.write(data)
    return safe, p, sha


def create_window(org_id: int, title: str, framework_keys: list, scope_asset_ids: list, starts_at: str, ends_at: str,
                  auditor_usernames: list, actor: str, status: str = "active") -> dict:
    title = (title or "").strip()
    if not title:
        raise ValueError("Title is required")
    if not ten.q_raw("SELECT 1 FROM orgs WHERE id=?", (int(org_id),)):
        raise ValueError("Unknown organization")
    s, e = _norm_dt(starts_at, end=False), _norm_dt(ends_at, end=True)
    if e <= s:
        raise ValueError("End must be after start")
    if status not in ("draft", "active"):
        raise ValueError("status must be draft or active")
    valid = {k for k, _ in framework_choices()}
    fks = [k for k in framework_keys if k in valid]
    orgs = set(ten.subtree([int(org_id)]))
    aids = []
    orgs_j = json.dumps([int(o) for o in orgs])
    for x in scope_asset_ids:
        if str(x).isdigit() and ten.q_raw("SELECT 1 FROM assets WHERE id=? AND org_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))", (int(x), orgs_j)):
            aids.append(int(x))
    auds = []
    for un in auditor_usernames:
        un = (un or "").strip()
        if un and ten.q_raw("SELECT 1 FROM org_members WHERE username=? AND org_id=?", (un, int(org_id))) and un not in auds:
            auds.append(un)
    wid = ex(
        "INSERT INTO audit_window(org_id,title,framework_keys,scope_asset_ids,starts_at,ends_at,status,auditor_usernames,created_by,created_ts) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (int(org_id), title[:200], json.dumps(fks), json.dumps(aids), s, e, status, json.dumps(auds), actor, now()),
    )
    return _window(int(wid))


def add_pbc(w: dict, *, title: str, control_id: str = "", description: str = "", owner: str = "", due: str = "",
            ref_code: str = "", actor: str = "", by_auditor: bool = False) -> dict:
    title = (title or "").strip()
    if not title:
        raise ValueError("Title is required")
    ref = (ref_code or "").strip() or _next_ref(int(w["id"]))
    if ten.q_raw("SELECT 1 FROM audit_pbc_item WHERE window_id=? AND ref_code=?", (int(w["id"]), ref)):
        raise ValueError("That PBC reference already exists in this window")
    if due:
        dt.date.fromisoformat(due[:10])
    pid = ex(
        "INSERT INTO audit_pbc_item(window_id,org_id,ref_code,title,control_id,description,owner_username,due_date,status,created_by,created_ts,updated_by,updated_ts) "
        "VALUES(?,?,?,?,?,?,?,?,'requested',?,?,?,?)",
        (int(w["id"]), int(w["org_id"]), ref[:32], title[:200], (control_id or "")[:64], (description or "")[:2000], (owner or "")[:80],
         (due or "")[:10], actor, now(), actor, now()),
    )
    return dict(ten.q_raw("SELECT * FROM audit_pbc_item WHERE id=?", (int(pid),))[0])


def update_pbc(w: dict, pid: int, *, role: str, status: str = "", note: str = "", actor: str = "",
               evidence_name: str = "", evidence_bytes: Optional[bytes] = None, evidence_artifact_id: Optional[int] = None) -> dict:
    rows = ten.q_raw("SELECT * FROM audit_pbc_item WHERE id=? AND window_id=?", (int(pid), int(w["id"])))
    if not rows:
        raise LookupError("PBC item not found")
    cur = dict(rows[0])
    status = (status or "").strip()
    if role == "auditor":
        if evidence_bytes:
            raise PermissionError("Auditors cannot upload evidence")
        if status not in AUDITOR_PBC_STATUSES:
            raise ValueError("Auditors may only mark a provided item accepted or needs_rework")
        if cur["status"] != "provided":
            raise ValueError("Only a provided item can be accepted or sent back for rework")
        ex("UPDATE audit_pbc_item SET status=?, auditor_note=?, updated_by=?, updated_ts=? WHERE id=?",
           (status, (note or cur.get("auditor_note") or "")[:2000], actor, now(), int(pid)))
    else:
        if status and status not in STAFF_PBC_STATUSES:
            raise ValueError("Staff may set requested, in_progress or provided")
        ev_nm, ev_p, ev_sha = cur.get("evidence_name"), cur.get("evidence_path"), cur.get("evidence_sha256")
        if evidence_bytes:
            if len(evidence_bytes) > MAX_UPLOAD:
                raise ValueError("Evidence file is too large (25 MiB max)")
            ev_nm, ev_p, ev_sha = _store_evidence(int(w["id"]), evidence_name, evidence_bytes)
            if not status:
                status = "provided"
        ev_art = int(evidence_artifact_id) if evidence_artifact_id is not None else cur.get("evidence_artifact_id")
        new_st = status if status else cur.get("status")
        new_note = note[:2000] if note else cur.get("client_note")
        ex(
            "UPDATE audit_pbc_item SET evidence_name=?, evidence_path=?, evidence_sha256=?, evidence_artifact_id=?, status=?, client_note=?, updated_by=?, updated_ts=? WHERE id=?",
            (ev_nm, ev_p, ev_sha, ev_art, new_st, new_note, actor, now(), int(pid)),
        )
    d = dict(ten.q_raw("SELECT * FROM audit_pbc_item WHERE id=?", (int(pid),))[0])
    d.pop("evidence_path", None)
    return d


def _fti_marking(org_id: int) -> Optional[str]:
    try:
        from . import crosswalks as cw
        return cw.fti_marking_for_org(int(org_id))
    except Exception:
        return None


def build_window_export(w: dict, kind: str, requester: str) -> tuple[bytes, str, str]:
    """Scoped Auditor Evidence Pack for one window. Returns (bytes, filename, sha256)."""
    from ..compliance import auditor_export as AE
    oid = int(w["org_id"])
    bundle = AE.collect(org_id=oid, allowed_orgs=set(ten.subtree([oid])), include_pii=False, requester=requester)
    ids = [int(x) for x in _loads(w.get("scope_asset_ids"), []) if str(x).isdigit()]
    if ids:
        keep = set(ids)
        names = {d["name"] for d in bundle["devices"] if int(d["id"]) in keep}
        bundle["devices"] = [d for d in bundle["devices"] if int(d["id"]) in keep]
        bundle["findings"] = [f for f in bundle["findings"] if int(f.get("asset_id") or 0) in keep]
        bundle["proofs"] = [p for p in bundle["proofs"] if int(p.get("asset_id") or 0) in keep]
        bundle["exceptions"] = [e for e in bundle["exceptions"] if not e.get("device") or e.get("device") in names]
        # Rebuild the per-control roll-up from the in-scope devices only, so out-of-scope devices never appear.
        agg: dict = {}
        for f in bundle["findings"]:
            k = (f.get("standard") or "", f.get("control_id") or "")
            c = agg.setdefault(k, {"standard": k[0], "control_id": k[1], "title": f.get("title") or "", "severity": f.get("severity") or "",
                                   "status": f.get("status") or "", "state": f.get("state") or "", "note": "", "devices": set(),
                                   "failing": set(), "checked": f.get("checked") or "", "plain_summary": ""})
            c["devices"].add(f.get("device"))
            if f.get("state") == "fail":
                c["failing"].add(f.get("device"))
        keep_ctrls = []
        for k in sorted(agg, key=lambda x: (x[0].lower(), x[1].lower())):
            c = agg[k]
            keep_ctrls.append({"standard": c["standard"], "control_id": c["control_id"], "title": c["title"], "severity": c["severity"],
                               "status": "Fail" if c["failing"] else c["status"], "state": c["state"], "note": c["note"],
                               "devices_total": len(c["devices"]), "devices_failing": len(c["failing"]),
                               "failing_devices": sorted(c["failing"], key=str.lower), "checked": c["checked"], "plain_summary": ""})
        bundle["controls"] = keep_ctrls
        bundle["summary"]["totals"]["controls"] = len(keep_ctrls)
        t = bundle["summary"]["totals"]
        t["devices"] = len(bundle["devices"])
        t["findings"] = len(bundle["findings"])
        t["proofs"] = len(bundle["proofs"])
        t["exceptions_poam"] = len(bundle["exceptions"])
    summ = window_summary(w)
    bundle["summary"]["assessment_window"] = {
        "id": int(w["id"]), "title": w["title"], "starts_at": w["starts_at"], "ends_at": w["ends_at"],
        "framework_keys": _loads(w.get("framework_keys"), []), "scope_asset_ids": ids,
        "frameworks": [{k: f[k] for k in ("key", "title", "total", "counts", "coverage_pct")} for f in summ["frameworks"]],
    }
    bundle["assessment_pbc"] = [{k: r.get(k) for k in ("ref_code", "title", "control_id", "status", "due_date", "evidence_name", "evidence_sha256")}
                                for r in pbc_rows(int(w["id"]))]
    if kind == "pdf":
        data = AE.build_pdf(bundle)
    else:
        data, _ = AE.build_zip(bundle)
        import io
        import zipfile
        src = zipfile.ZipFile(io.BytesIO(data))
        entries = {n: src.read(n) for n in src.namelist() if n not in ("manifest.json", "manifest.sig", "SHA256SUMS")}
        entries["assessment-window.json"] = AE._json_bytes(bundle["summary"]["assessment_window"])
        pbc_bytes = AE._json_bytes(bundle["assessment_pbc"])
        marking = _fti_marking(oid)
        entries["pbc-checklist.json"] = pbc_bytes
        data, _ = _repack(entries)
    base = re.sub(r"[^A-Za-z0-9._-]", "_", w["title"])[:60] or "assessment"
    return data, f"assessment-{int(w['id'])}-{base}.{kind}", hashlib.sha256(data).hexdigest()


def _repack(entries: dict) -> tuple[bytes, dict]:
    """Rebuild a deterministic signed ZIP (SHA256SUMS, manifest.json, manifest.sig) from payload entries."""
    import io
    import zipfile
    from ..compliance import auditor_export as AE
    from . import approvals
    sha_lines = []
    files = []
    for path in sorted(entries):
        digest = hashlib.sha256(entries[path]).hexdigest()
        files.append({"path": path, "sha256": digest, "size": len(entries[path])})
        sha_lines.append(f"{digest}  {path}")
    alg = approvals.active_alg()
    manifest = {
        "package": "MMIT Auditor Assessment Evidence Pack",
        "format": 1,
        "created_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "signature": {"alg": alg, "file": "manifest.sig", "public_key": "/approvals/pubkey.pem?alg=" + alg},
        "files": files,
    }
    marking = None
    try:
        rj = json.loads(entries.get("summary.json", b"{}"))
        marking = rj.get("classification_marking")
    except Exception:
        pass
    if marking:
        manifest["classification_marking"] = marking
    mbytes = AE._json_bytes(manifest)
    all_entries = dict(entries)
    all_entries["SHA256SUMS"] = ("\n".join(sha_lines) + "\n").encode("utf-8")
    all_entries["manifest.json"] = mbytes
    all_entries["manifest.sig"] = approvals.sign_bytes(mbytes, alg)[1].encode("utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(all_entries):
            zi = zipfile.ZipInfo(filename=path, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, all_entries[path])
    return buf.getvalue(), manifest


def _split(s) -> list[str]:
    if isinstance(s, (list, tuple)):
        return [str(x).strip() for x in s if str(x).strip()]
    return [x.strip() for x in re.split(r"[,\s]+", str(s or "")) if x.strip()]


# ====================================================================== Web UI
@router.get("/compliance/audit-windows", response_class=HTMLResponse)
def windows_page(request: Request, org: str = "", msg: str = "", u=Depends(user)):
    staff = _staff_orgs(u)
    is_staff = staff is None or bool(staff)
    wins = [dict(r) for r in ten.q_raw("SELECT * FROM audit_window ORDER BY id DESC")]
    rows = []
    if is_staff:
        for w in wins:
            if staff is None or int(w["org_id"]) in staff:
                rows.append(_public_window(w))
    else:
        if not _is_auditor(u):
            raise HTTPException(403, "Admin, ISSO or assigned Auditor only")
        mine = _user_orgs(u["username"])
        for w in wins:
            if _assigned(w, u["username"]) and int(w["org_id"]) in mine:
                rows.append(_public_window(w))
        audit(u, "auditview: view list")
    if org.isdigit() and is_staff:
        rows = [r for r in rows if r["org_id"] == int(org)]
    orgs = []
    if is_staff:
        orgs = [o for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if staff is None or o["id"] in staff]
    names = {o["id"]: o["name"] for o in ten.q_raw("SELECT id, name FROM orgs")}
    auditors = ten.q_raw("SELECT DISTINCT u.username, m.org_id FROM users u JOIN org_members m ON m.username=u.username WHERE COALESCE(u.auditor,0)=1 OR u.groups='Auditor' ORDER BY u.username") if is_staff else []
    assets = []
    if is_staff:
        allowed = None if staff is None else staff
        for a in ten.q_raw("SELECT id, name, org_id FROM assets ORDER BY name"):
            if allowed is None or a.get("org_id") in allowed:
                assets.append(a)
    toggles = {o["id"]: compliance_write_enabled(o["id"]) for o in orgs}
    return render(request, "audit_windows.html", u, rows=rows, is_staff=is_staff, toggles=toggles, orgs=orgs, names=names, frameworks=framework_choices(),
                  auditors=auditors, assets=assets, msg=msg, today=dt.date.today().isoformat())


@router.post("/compliance/audit-windows")
async def windows_create(request: Request, u=Depends(user)):
    f = await request.form()
    oid = str(f.get("org_id") or "")
    if not oid.isdigit():
        raise HTTPException(400, "Pick an organization")
    if not _is_staff(u, int(oid)):
        raise HTTPException(403, "Admin or ISSO only")
    try:
        w = create_window(int(oid), f.get("title") or "", f.getlist("framework_keys") or _split(f.get("framework_keys_csv")),
                          f.getlist("scope_asset_ids"), f.get("starts_at") or "", f.get("ends_at") or "",
                          f.getlist("auditor_usernames") or _split(f.get("auditors_csv")), u["username"],
                          status="draft" if f.get("draft") else "active")
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(u, f"auditview: window created window={w['id']} org={oid}")
    return go(f"/compliance/audit-windows/{w['id']}", "Assessment window created.")


@router.post("/compliance/audit-windows/write-toggle/{oid}")
def write_toggle(oid: int, enabled: str = Form("0"), u=Depends(user)):
    if not _is_staff(u, oid):
        raise HTTPException(403, "Admin or ISSO only")
    flag = 1 if str(enabled) in ("1", "on", "true") else 0
    ex("INSERT INTO api_write_toggles(org_id, scope, enabled, updated_by, updated_ts) VALUES(?, 'compliance:write', ?, ?, ?) "
       "ON CONFLICT(org_id, scope) DO UPDATE SET enabled=excluded.enabled, updated_by=excluded.updated_by, updated_ts=excluded.updated_ts", (oid, flag, u["username"], now()))
    audit(u, f"auditview: compliance API write toggle org={oid} enabled={flag}")
    return go("/compliance/audit-windows", "Compliance API write setting saved.")


@router.get("/compliance/audit-windows/{wid}", response_class=HTMLResponse)
def window_detail(request: Request, wid: int, msg: str = "", u=Depends(user)):
    w, role = _get_window_for(u, wid)
    summ = window_summary(w)
    pw = _public_window(w)
    if role == "auditor":
        audit(u, f"auditview: view window={wid}")
    org = ten.q_raw("SELECT name FROM orgs WHERE id=?", (int(w["org_id"]),))
    return render(request, "audit_window_detail.html", u, w=pw, role=role, summ=summ, pbc=pbc_rows(wid), msg=msg,
                  org_name=org[0]["name"] if org else "", fti_marking=_fti_marking(int(w["org_id"])),
                  staff_statuses=STAFF_PBC_STATUSES)


@router.post("/compliance/audit-windows/{wid}/activate")
def window_activate(wid: int, u=Depends(user)):
    w = _window(wid)
    if not w or not _is_staff(u, int(w["org_id"])):
        raise HTTPException(404 if not w else 403, "Admin or ISSO only")
    if w["status"] == "draft":
        ex("UPDATE audit_window SET status='active' WHERE id=?", (wid,))
        audit(u, f"auditview: window activated window={wid}")
    return go(f"/compliance/audit-windows/{wid}", "Assessment window activated.")


@router.post("/compliance/audit-windows/{wid}/close")
def window_close(wid: int, u=Depends(user)):
    w = _window(wid)
    if not w or not _is_staff(u, int(w["org_id"])):
        raise HTTPException(404 if not w else 403, "Admin or ISSO only")
    ex("UPDATE audit_window SET status='closed', closed_ts=?, closed_by=? WHERE id=?", (now(), u["username"], wid))
    audit(u, f"auditview: window closed window={wid}")
    return go("/compliance/audit-windows", "Assessment window closed.")


@router.post("/compliance/audit-windows/{wid}/assign")
async def window_assign(request: Request, wid: int, u=Depends(user)):
    w = _window(wid)
    if not w or not _is_staff(u, int(w["org_id"])):
        raise HTTPException(404 if not w else 403, "Admin or ISSO only")
    f = await request.form()
    auds = [a for a in (f.getlist("auditor_usernames") or _split(f.get("auditors_csv")))
            if ten.q_raw("SELECT 1 FROM org_members WHERE username=? AND org_id=?", (a, int(w["org_id"])))]
    ex("UPDATE audit_window SET auditor_usernames=? WHERE id=?", (json.dumps(auds), wid))
    audit(u, f"auditview: window auditors updated window={wid}")
    return go(f"/compliance/audit-windows/{wid}", "Assigned auditors updated.")


@router.post("/compliance/audit-windows/{wid}/pbc")
async def pbc_add(request: Request, wid: int, u=Depends(user)):
    w, role = _get_window_for(u, wid)
    f = await request.form()
    try:
        item = add_pbc(w, title=f.get("title") or "", control_id=f.get("control_id") or "", description=f.get("description") or "",
                       owner=f.get("owner_username") or "", due=f.get("due_date") or "", ref_code=f.get("ref_code") or "",
                       actor=u["username"], by_auditor=(role == "auditor"))
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(u, f"auditview: pbc_update window={wid} pbc={item['id']} action=create role={role}")
    return go(f"/compliance/audit-windows/{wid}", f"PBC item {item['ref_code']} added.")


@router.post("/compliance/audit-windows/{wid}/pbc/{pid}")
async def pbc_update(request: Request, wid: int, pid: int, evidence: Optional[UploadFile] = File(None), u=Depends(user)):
    w, role = _get_window_for(u, wid)
    f = await request.form()
    from .. import security as sec
    data = await sec.read_upload_limited(evidence, max_bytes=32 * 1024 * 1024, allow_ext=sec.EVIDENCE_UPLOAD_EXT) if evidence is not None and evidence.filename else None
    ev_name = sec.safe_filename(evidence.filename) if data else ""
    try:
        item = update_pbc(w, pid, role=role, status=f.get("status") or "", note=f.get("note") or "", actor=u["username"],
                          evidence_name=ev_name, evidence_bytes=data)
    except LookupError:
        raise HTTPException(404, "PBC item not found")
    except PermissionError as e:
        raise HTTPException(403, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(u, f"auditview: pbc_update window={wid} pbc={pid} status={item['status']} role={role}")
    return go(f"/compliance/audit-windows/{wid}", f"PBC item {item['ref_code']} updated.")


@router.get("/compliance/audit-windows/{wid}/pbc/{pid}/evidence")
def pbc_evidence(wid: int, pid: int, u=Depends(user)):
    w, role = _get_window_for(u, wid)
    rows = ten.q_raw("SELECT * FROM audit_pbc_item WHERE id=? AND window_id=?", (pid, wid))
    if not rows or not rows[0].get("evidence_path") or not os.path.isfile(rows[0]["evidence_path"]):
        raise HTTPException(404, "No evidence attached")
    r = rows[0]
    audit(u, f"auditview: download window={wid} pbc={pid} evidence role={role}")
    return FileResponse(r["evidence_path"], filename=r["evidence_name"] or "evidence.bin")


@router.get("/compliance/audit-windows/{wid}/export/{kind}")
def window_export(wid: int, kind: str, u=Depends(user)):
    if kind not in ("zip", "pdf"):
        raise HTTPException(404, "Unknown export")
    w, role = _get_window_for(u, wid)
    data, fname, sha = build_window_export(w, kind, u["username"])
    audit(u, f"auditview: download window={wid} {kind} sha256={sha[:16]} role={role}")
    return Response(data, media_type="application/zip" if kind == "zip" else "application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"', "X-Export-SHA256": sha})


# ====================================================================== /api/v1
class PbcCreateIn(BaseModel):
    title: str = Field(..., min_length=1, max_length=200, description="Request title")
    ref_code: str = Field(default="", max_length=32, description="Optional reference such as PBC-001 (auto-assigned when blank)")
    control_id: Optional[str] = Field(default="", max_length=64, description="Optional control identifier")
    description: Optional[str] = Field(default="", max_length=2000, description="What is requested")
    owner_username: Optional[str] = Field(default="", max_length=80, description="Client owner of the request")
    due_date: Optional[str] = Field(default="", max_length=10, description="Due date YYYY-MM-DD")


COLS_WINDOW = [
    ("id", "Window ID", "int"), ("org_id", "Organization ID", "int"), ("title", "Title", "text"),
    ("starts_at", "Start", "datetime"), ("ends_at", "End", "datetime"), ("status", "Stored status", "text"),
    ("effective_status", "Effective status (scheduled, active, expired, closed, draft)", "text"),
    ("created_by", "Created by", "text"), ("created_ts", "Created", "datetime"), ("closed_ts", "Closed", "datetime"),
    ("closed_message", "Message when the window is not open", "text"),
]
KEEP_WINDOW = tuple(c[0] for c in COLS_WINDOW) + ("framework_keys", "scope_asset_ids", "auditor_usernames")
COLS_PBC = [
    ("id", "PBC item ID", "int"), ("window_id", "Window ID", "int"), ("org_id", "Organization ID", "int"),
    ("ref_code", "Reference code", "text"), ("title", "Title", "text"), ("control_id", "Control", "text"),
    ("description", "Description", "text"), ("owner_username", "Owner", "text"), ("due_date", "Due date", "date"),
    ("status", "Status", "text"), ("evidence_artifact_id", "Linked evidence artifact", "int"),
    ("evidence_name", "Attached evidence file name", "text"), ("evidence_sha256", "Attached evidence SHA-256", "text"),
    ("auditor_note", "Auditor note", "text"), ("client_note", "Client note", "text"),
    ("created_by", "Created by", "text"), ("created_ts", "Created", "datetime"),
    ("updated_by", "Updated by", "text"), ("updated_ts", "Updated", "datetime"),
]


def _api_window(tok: dict, wid: int) -> dict:
    w = _window(wid)
    if not w or int(w["org_id"]) not in set(tok["allowed"]):
        raise ApiError(404, "not_found", "Assessment window not found")
    eff = effective_status(w)
    if eff in ("expired", "closed"):
        raise ApiError(403, "window_closed", _closed_message(w, eff))
    return w


@router.get("/api/v1/compliance/audit-windows")
def api_windows_list(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = set(tok["allowed"])
    rows = [_public_window(dict(r)) for r in ten.q_raw("SELECT * FROM audit_window ORDER BY id") if int(r["org_id"]) in allowed]
    return apiq.listing_py(request, tok, "compliance/audit-windows", rows, COLS_WINDOW, KEEP_WINDOW)


@router.get("/api/v1/compliance/audit-windows/{wid}")
def api_window_get(request: Request, wid: int):
    tok = apiq.authenticate(request, "compliance:read")
    w = _api_window(tok, wid)
    out = _public_window(w)
    s = window_summary(w)
    out.update(assets=s["assets"], frameworks=s["frameworks"], poam=s["poam"])
    marking = _fti_marking(int(w["org_id"]))
    if marking:
        out["classification_marking"] = marking
    apiq.log_read(tok, f"auditview: view window={wid}", len(s["frameworks"]))
    return JSONResponse(out)


@router.get("/api/v1/compliance/audit-windows/{wid}/pbc")
def api_pbc_list(request: Request, wid: int):
    tok = apiq.authenticate(request, "compliance:read")
    _api_window(tok, wid)
    rows = [_pbc_public(r) for r in pbc_rows(wid)]
    return apiq.listing_py(request, tok, f"auditview: view window={wid} pbc", rows, COLS_PBC, PBC_COLS_KEYS)


@router.post("/api/v1/compliance/audit-windows/{wid}/pbc")
def api_pbc_create(request: Request, wid: int, body: PbcCreateIn):
    tok = apiq.authenticate(request, "compliance:write")
    if not compliance_write_enabled(int(tok["org_id"])):
        raise ApiError(403, "write_api_disabled", "Write API for compliance:write is turned off for this customer; an Admin or ISSO can enable it on Auditor assessments")
    w = _api_window(tok, wid)

    def _run():
        try:
            item = add_pbc(w, title=body.title, control_id=body.control_id or "", description=body.description or "",
                           owner=body.owner_username or "", due=body.due_date or "", ref_code=body.ref_code or "",
                           actor=f"api:{tok['client_id']}")
        except ValueError as e:
            raise ApiError(400, "invalid_pbc_item", str(e))
        apiq.log_write(tok, f"auditview: pbc_update window={wid} pbc={item['id']} action=create", int(w["org_id"]))
        return 201, _pbc_public(item), {"Location": f"/api/v1/compliance/audit-windows/{wid}/pbc"}

    return apiq.idempotent(request, tok, body.model_dump(), _run)


# ── Enterprise Auditor Window & PBC Readiness Auditor (v6.7.0) ──

def audit_pbc_readiness() -> dict:
    """Audit SOC 2 / FedRAMP / CMMC external auditor assessment windows and PBC item
    SLA compliance, evidence hashing, and least-privilege window closure."""
    from datetime import datetime, timezone
    from .. import db as _db

    now = datetime.now(timezone.utc)
    today = now.strftime("%Y-%m-%d")
    try:
        windows = [dict(r) for r in _db.q(
            "SELECT id, org_id, title, starts_at, ends_at, status, auditor_usernames FROM audit_window ORDER BY id ASC"
        )]
    except Exception:
        windows = []
    try:
        items = [dict(r) for r in _db.q(
            "SELECT id, window_id, ref_code, title, owner_username, due_date, status, evidence_sha256 "
            "FROM audit_pbc_item ORDER BY id ASC"
        )]
    except Exception:
        items = []

    findings = []
    for w in windows:
        wid = w.get("id")
        st = (w.get("status") or "").strip().lower()
        ends = (w.get("ends_at") or "").strip()
        if st in ("open", "active") and ends:
            try:
                end_dt = datetime.fromisoformat(ends.replace("Z", "+00:00"))
                if end_dt.tzinfo is None:
                    end_dt = end_dt.replace(tzinfo=timezone.utc)
                if end_dt < now:
                    findings.append({
                        "check_id": "PBC-WINDOW-EXPIRED-OPEN",
                        "severity": "high",
                        "control": "NIST AC-2 / SOC 2 CC6.2",
                        "target": f"audit_window:{wid}",
                        "detail": f"Auditor window '{w.get('title')}' (#{wid}) expired on {ends} but remains {st}.",
                        "remediation": "Close expired auditor assessment windows immediately to revoke temporary external auditor access.",
                    })
            except Exception:
                pass

    closed_statuses = {"accepted", "closed", "complete", "completed", "waived"}
    delivered_statuses = {"submitted", "accepted", "delivered", "under_review"}
    for it in items:
        ref = (it.get("ref_code") or f"pbc-{it.get('id')}").strip()
        st = (it.get("status") or "").strip().lower()
        due = (it.get("due_date") or "").strip()[:10]
        owner = (it.get("owner_username") or "").strip()
        sha = (it.get("evidence_sha256") or "").strip()

        if st not in closed_statuses and due and due < today:
            findings.append({
                "check_id": "PBC-ITEM-OVERDUE",
                "severity": "high",
                "control": "SOC 2 CC4.1 / FedRAMP CA-2",
                "target": f"pbc:{ref}",
                "detail": f"PBC request {ref} ('{it.get('title')}') is past due ({due}) in status '{st}'.",
                "remediation": "Upload requested evidence artifact and notify the assigned control owner immediately.",
            })
        if st in delivered_statuses and not sha:
            findings.append({
                "check_id": "PBC-UNHASHED-EVIDENCE",
                "severity": "medium",
                "control": "NIST AU-9 / SOC 2 CC7.2",
                "target": f"pbc:{ref}",
                "detail": f"PBC item {ref} is marked '{st}' without a recorded SHA-256 evidence digest.",
                "remediation": "Attach a vaulted artifact with computed SHA-256 digest to preserve audit chain of custody.",
            })
        if st not in closed_statuses and not owner:
            findings.append({
                "check_id": "PBC-UNASSIGNED-OWNER",
                "severity": "medium",
                "control": "NIST CA-2 / ISO 27001 A.5.2",
                "target": f"pbc:{ref}",
                "detail": f"Open PBC item {ref} has no assigned owner_username.",
                "remediation": "Assign an accountable control owner to every open auditor PBC request.",
            })

    sev_w = {"critical": 25, "high": 15, "medium": 8, "low": 3}
    score = max(0, 100 - sum(sev_w.get(f["severity"], 5) for f in findings))
    return {
        "audited_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "frameworks": ["SOC 2 CC4.1/CC6.2", "FedRAMP CA-2", "NIST SP 800-53 AC-2/AU-9", "CMMC CA.L2-3.12.1"],
        "summary": {
            "audit_windows": len(windows),
            "pbc_items": len(items),
            "findings_total": len(findings),
            "critical": sum(1 for f in findings if f["severity"] == "critical"),
            "high": sum(1 for f in findings if f["severity"] == "high"),
            "medium": sum(1 for f in findings if f["severity"] == "medium"),
            "score": score,
            "status": "pass" if score >= 85 and not any(f["severity"] == "critical" for f in findings) else ("warn" if score >= 60 else "fail"),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/audit-pbc-readiness-audit")
def api_v1_audit_pbc_readiness_audit(request: Request, format: str = "json"):
    from . import tenancy as _ten
    from . import apiq as _apiq
    from fastapi.responses import PlainTextResponse
    tok = _ten.api_auth(request, "compliance:read")
    res = audit_pbc_readiness()
    _apiq.log_read(tok, "audit-pbc-readiness-audit", len(res["findings"]))
    if (format or "").lower() == "md":
        lines = [
            "# Auditor Window & PBC Readiness Audit",
            f"- Score: **{res['summary']['score']}/100** ({res['summary']['status']})",
            f"- Windows: {res['summary']['audit_windows']} | PBC items: {res['summary']['pbc_items']}",
        ]
        for f in res["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['check_id']}` ({f['target']}): {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return res
