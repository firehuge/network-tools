"""B-74 per-control artifacts for Linux and Windows evidence.

The status of every control comes only from app.compliance.cstatus (cstatus.control_status, cstatus.status_note,
cstatus.exceptions_for): the one status rule. This module maps evidence results to controls and hands cstatus the effective
verdicts (a person's sign-off wins) and whether the evidence is stale; it never decides a status itself.

Two consumers plug in here:
  * the Device > Compliance tab (Firewall)  -> device_controls(asset_id)        one row per (standard, control)
  * the evidence export (random shit)       -> device_artifacts(asset_id)       one masked artifact + rule-result .json per row
                                               export_path(customer, art) / index_row(customer, art) / manifest_entries(art)

Every exported byte is masked with redact.redact_config, the same vendor-aware redaction (app.p4.cfgredact first, then the plain
patterns) the evidence pages already show on screen; it is idempotent on text that was redacted at collection, so the artifact reads
exactly like the screen. The raw stored bytes keep their own SHA-256 (sha256_raw) for the manifest, as B-64 records them.
Pure helpers have no database access; the adapters read linux_evid_results / linux_evid_items (domain linux and windows) and
the device's exceptions as cstatus.exceptions_for reads them."""
from __future__ import annotations
import json
import datetime as dt, hashlib, json, os, re
from typing import Iterable, Optional
from .redact import redact_config
from . import cstatus

STATUS_ORDER = tuple(cstatus.LABEL[s] for s in cstatus.STATES)   # display labels in cstatus precedence order
DOMAINS = ("linux", "windows")
_TEXT_MIME = ("", "text/plain", "text/csv", "application/json", "application/xml", "text/xml")
_SAFE = re.compile(r"[^A-Za-z0-9.-]")
RULE_VERSION = "cstatus-1"

# ---------------------------------------------------------------- pure helpers
def safe_id(value) -> str:
    """Filename-safe id: every character outside [A-Za-z0-9.-] becomes '_'. V-214518 -> V-214518, AC-2(1) -> AC-2_1_."""
    s = _SAFE.sub("_", str(value or "").strip())
    s = s.lstrip(".") or "_"        # never a hidden file or '..'
    return s[:120]

def artifact_name(control_id, hostname, status, ext="txt") -> str:
    """<CONTROL-ID>__<hostname>__<status>.<ext>, every part filename-safe ('Needs review' -> 'Needs_review', 'N/A' -> 'N_A')."""
    return f"{safe_id(control_id)}__{safe_id(hostname)}__{safe_id(status)}.{safe_id(ext) or 'txt'}"

def mask(text: str) -> str:
    """The on-screen redaction (Credential bot's cfgredact + plain patterns). Fails closed inside redact_config."""
    return redact_config(text or "")

def sha256(b) -> str:
    return hashlib.sha256(b if isinstance(b, (bytes, bytearray)) else str(b).encode("utf-8")).hexdigest()

def _loads(v, default):
    if isinstance(v, (list, dict)): return v
    try: return json.loads(v) if v else default
    except (TypeError, ValueError): return default

def record_of(items: list[dict]) -> dict:
    """The B-64 per-control record (item op 'b64-record') when the result has one, else {}."""
    for it in items:
        if it.get("op") == "b64-record" and it.get("_text") is not None: return _loads(it["_text"], {}) or {}
    return {}

def controls_of(result: dict, record: Optional[dict] = None) -> list[tuple[str, str, Optional[str]]]:
    """[(standard, control_id, level)] a result answers.
    STIG V-IDs from ctrl_ids; CIS section ids + levels (ids only) from a cis_* B-64 record; otherwise the MMIT/plan rule itself."""
    rec = record or {}
    ids = [str(x) for x in _loads(result.get("ctrl_ids"), []) if x]
    prof = str(rec.get("profile") or "")
    if prof.startswith("cis"):
        cis = (rec.get("benchmarks") or {}).get("cis") or {}
        m = re.search(r"_l(\d)", prof)
        lv = ",".join(cis.get("levels") or []) or (f"L{m.group(1)}" if m else None)
        secs = [str(s) for s in cis.get("sections") or [] if s]
        if secs: return [("CIS", s, lv) for s in secs]
    if ids: return [("STIG", i, None) for i in ids]
    rule = str(result.get("rule") or "")
    base = rec.get("control") or rule.split("@", 1)[0] or ("result-" + str(result.get("id")))
    std = "MMIT" if prof == "mmit" or str(result.get("plan_id") or "").startswith(("B64L", "B64W")) else (result.get("domain") or "linux").capitalize()
    return [(std, str(base), None)]

def build_artifact(hostname: str, standard: str, control_id: str, level: Optional[str], entries: list[dict], status: str,
                   exception: Optional[dict] = None, status_note: str = "") -> dict:
    """One per-control artifact from already-loaded entries: [{result: row, items: [row + '_raw': bytes|None], status, freshness}].
    Returns {standard, control_id, safe_id, hostname, status, filename, meta_filename, content (masked bytes), sha256 (export bytes),
    meta (dict), meta_bytes, raw: [{item_id, op, sha256_raw, sha256_recorded, raw_ok, included}]}."""
    fname = artifact_name(control_id, hostname, status, "txt")
    raw, parts = [], []
    head = [f"Control: {control_id}", f"Standard: {standard}" + (f" (level {level})" if level else ""), f"Host: {hostname}", f"Status: {status}",
            f"Status rule: {RULE_VERSION}, app.compliance.cstatus"]
    if status_note: head.append(f"Note: {status_note}")
    if exception and status == "Exception": head.append(f"Exception: {exception.get('kind') or 'approved'}, approved until {exception.get('expires')}")
    checked = []
    for e in entries:
        r = e["result"]; checked.append(r.get("ts") or "")
        parts.append(f"\n=== result #{r.get('id')} rule {r.get('rule')} [{r.get('domain') or 'linux'}] verdict {r.get('verdict')}"
                     + (f", signed {r.get('signoff_verdict')} by {r.get('signoff_by')}" if r.get("signoff_verdict") else "")
                     + f", evidence {e.get('freshness')} -> {e['status']}\nReason: {mask(r.get('reason') or '')}")
        for it in e["items"]:
            b = it.get("_raw"); text_ok = (it.get("mime") or "") in _TEXT_MIME
            got = sha256(b) if b is not None else None
            raw.append({"item_id": it.get("id"), "op": it.get("op"), "sha256_raw": got, "sha256_recorded": it.get("sha256"),
                        "raw_ok": bool(got) and got == it.get("sha256"), "included": b is not None and text_ok})
            if b is None: parts.append(f"--- {it.get('op')}: file purged or missing (recorded sha256 {it.get('sha256')})"); continue
            if not text_ok: parts.append(f"--- {it.get('op')}: {it.get('mime')} attachment not exported (cannot be masked); sha256 {got}"); continue
            parts.append(f"--- {it.get('op')} (rc {it.get('rc')}, raw sha256 {got})\n" + mask(b.decode("utf-8", "replace")))
    content = mask("\n".join(head + parts) + "\n").encode("utf-8")
    meta = {"control_id": control_id, "safe_id": safe_id(control_id), "standard": standard, "level": level, "hostname": hostname,
            "status": status, "status_note": status_note or "", "status_rule": RULE_VERSION, "exception": _exc_view(exception),
            "checked_at": max(checked) if checked else None, "artifact": fname, "sha256": sha256(content), "masked": True,
            "results": [{"result_id": e["result"].get("id"), "rule": e["result"].get("rule"), "domain": e["result"].get("domain") or "linux",
                         "plan_id": e["result"].get("plan_id"), "title": e["result"].get("title"), "severity": e["result"].get("severity"),
                         "verdict": e["result"].get("verdict"), "signoff_verdict": e["result"].get("signoff_verdict"), "signoff_by": e["result"].get("signoff_by"),
                         "proposed_verdict": e["result"].get("proposed_verdict"), "freshness": e.get("freshness"), "status": e["status"],
                         "manifest_sha": e["result"].get("manifest_sha"), "ts": e["result"].get("ts")} for e in entries],
            "raw_items": raw}
    meta_bytes = json.dumps(_mask_tree(meta), indent=1, sort_keys=True, default=str).encode("utf-8")   # every string value masked, JSON stays valid
    return {"standard": standard, "control_id": control_id, "safe_id": safe_id(control_id), "level": level, "hostname": hostname, "status": status,
            "status_note": status_note or "", "exception": meta["exception"], "checked_at": meta["checked_at"], "filename": fname, "meta_filename": fname.rsplit(".", 1)[0] + ".json",
            "content": content, "sha256": meta["sha256"], "meta": meta, "meta_bytes": meta_bytes, "raw": raw}

def _mask_tree(v):
    if isinstance(v, str): return mask(v)
    if isinstance(v, dict): return {k: _mask_tree(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)): return [_mask_tree(x) for x in v]
    return v

def export_path(customer, art: dict) -> str:
    """<customer>/<hostname>/<standard>/<CONTROL-ID>__<hostname>__<status>.<ext> (the spec's zip layout)."""
    return "/".join((safe_id(customer or "customer"), safe_id(art["hostname"]), safe_id(art["standard"]), art["filename"]))

def index_row(customer, art: dict) -> dict:
    """One index.csv row: customer, hostname, standard, control, status, exception, artifact path, sha256, checked_at."""
    exc = art.get("exception")
    return {"customer": customer or "", "hostname": art["hostname"], "standard": art["standard"], "control": art["control_id"], "status": art["status"],
            "exception": f"approved until {exc['expires']}" if exc and art["status"] == "Exception" else (art.get("status_note") or ""), "artifact path": export_path(customer, art), "sha256": art["sha256"],
            "checked_at": art.get("checked_at") or ""}

def manifest_entries(customer, art: dict) -> list[dict]:
    """Manifest rows for the exporter: the masked artifact + its .json (export SHA-256) and every raw item (raw-bytes SHA-256 per B-64)."""
    p = export_path(customer, art)
    out = [{"path": p, "sha256": art["sha256"], "kind": "artifact-masked"},
           {"path": p.rsplit(".", 1)[0] + ".json", "sha256": sha256(art["meta_bytes"]), "kind": "rule-result"}]
    out += [{"path": p, "item_id": r["item_id"], "op": r["op"], "sha256_raw": r["sha256_raw"] or r["sha256_recorded"], "raw_ok": r["raw_ok"], "kind": "raw-bytes"} for r in art["raw"]]
    return out

# ---------------------------------------------------------------- database adapters
def _q(*a, **k):
    from ..db import q
    return q(*a, **k)

def hostname_of(asset: dict) -> str:
    return (asset or {}).get("name") or f"asset-{(asset or {}).get('id')}"

def _exc_view(e: Optional[dict]) -> Optional[dict]:
    """The exception fields shown in rows and metadata (cstatus exception dicts)."""
    return {k: e.get(k) for k in ("kind", "approved", "expires", "by", "why", "active", "undated", "note")} if e else None

def _pick_exception(excs: list[dict]) -> Optional[dict]:
    act = [e for e in excs if e.get("active")]
    if act: return max(act, key=lambda e: str(e.get("expires") or ""))
    und = [e for e in excs if e.get("undated")]
    return und[0] if und else None

def latest_results(asset_id: int, domains: Iterable[str] = DOMAINS) -> list[dict]:
    """Newest result per (domain, rule) for the asset."""
    ds = tuple(domains)
    if not ds: return []
    rows = _q("SELECT * FROM linux_evid_results WHERE asset_id=? AND COALESCE(domain,'linux') IN (SELECT value FROM json_each(?)) ORDER BY id DESC", (asset_id, json.dumps(list(ds))))
    seen, out = set(), []
    for r in rows:
        k = (r.get("domain") or "linux", r["rule"])
        if k not in seen: seen.add(k); out.append(r)
    return out

def _items(result_id: int, with_bytes: bool) -> list[dict]:
    its = _q("SELECT * FROM linux_evid_items WHERE result_id=? AND superseded_by IS NULL ORDER BY id", (result_id,)) if _has_col("superseded_by") else \
          _q("SELECT * FROM linux_evid_items WHERE result_id=? ORDER BY id", (result_id,))
    for it in its:
        b = None
        if with_bytes or it.get("op") == "b64-record":
            try:
                with open(it["path"], "rb") as f: b = f.read()
            except (OSError, TypeError): b = None
        it["_raw"] = b if with_bytes else None
        it["_text"] = b.decode("utf-8", "replace") if (b is not None and it.get("op") == "b64-record") else None
    return its

def _has_col(c):
    try: return c in {r["name"] for r in _q("PRAGMA table_info(linux_evid_items)")}
    except Exception: return False

def _fresh(items, today_dt=None):
    from ..p4 import evidence as ev
    return ev.worst([ev.freshness(i, today_dt) for i in items])

def _signoff_live(r):
    return None if str(r.get("signoff_state") or "").lower() in ("expired", "revoked") else r.get("signoff_verdict")

def _eff(r):
    """The verdict that counts for one result: a live sign-off wins over the rule verdict (as linux_evidence.effective)."""
    return _signoff_live(r) or r.get("verdict")

def _grouped(asset_id, domains, extra_exceptions, today, with_bytes):
    today = today or dt.date.today()
    tdt = dt.datetime.combine(today, dt.time(12), dt.timezone.utc)
    excmap = cstatus.exceptions_for(asset_id, today)
    for e in extra_exceptions or ():   # caller-supplied cstatus-shaped exceptions: {control_id, approved, expires, ...}
        d = dict(e); d["active"] = cstatus.is_active_exception(d, today); d["undated"] = cstatus.is_undated_exception(d)
        excmap.setdefault(str(d.get("control_id")), []).append(d)
    groups = {}
    for r in latest_results(asset_id, domains):
        its = _items(r["id"], with_bytes); rec = record_of(its); fr = _fresh(its, tdt)
        for std, cid, lv in controls_of(r, rec):
            groups.setdefault((std, cid), {"level": lv, "entries": [], "rec": rec})["entries"].append({"result": r, "items": its, "freshness": fr})
    out = []
    for (std, cid), g in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1])):
        excs = cstatus.exceptions_matching(excmap, cid, [e["result"]["rule"] for e in g["entries"]])
        for e in g["entries"]:
            e["status"] = cstatus.label(cstatus.control_status([_eff(e["result"])], excs, stale=e["freshness"] in ("stale", "none"), today=today))
        stale = any(e["freshness"] in ("stale", "none") for e in g["entries"])
        st = cstatus.control_status([_eff(e["result"]) for e in g["entries"]], excs, stale=stale, today=today)
        g.update(standard=std, control_id=cid, exception=_pick_exception(excs), exceptions=excs, state=st, status=cstatus.label(st),
                 status_note=cstatus.status_note(excs, today))
        out.append(g)
    return out

def device_controls(asset_id: int, domains: Iterable[str] = DOMAINS, extra_exceptions: Iterable[dict] = (), today: Optional[dt.date] = None) -> list[dict]:
    """Device > Compliance rows (no file bytes read): {standard, control_id, safe_id, level, title, status, severity, checked_at, freshness,
    exception, status_note, state, rules, results: [{result_id, rule, domain, verdict, signoff_verdict, proposed_verdict, reason, status, freshness,
    items: [{item_id, op, sha256, view_url, download_url}]}], evidence_url}. Sorted worst status first, then standard, control."""
    rows = []
    for g in _grouped(asset_id, domains, extra_exceptions, today, with_bytes=False):
        es = g["entries"]; r0 = es[0]["result"]
        from ..p4 import evidence as ev
        rows.append({"standard": g["standard"], "control_id": g["control_id"], "safe_id": safe_id(g["control_id"]), "level": g["level"],
                     "title": (g["rec"].get("benchmarks") or {}).get("title") or r0.get("title"), "status": g["status"], "severity": r0.get("severity"),
                     "checked_at": max((e["result"].get("ts") or "") for e in es) or None, "freshness": ev.worst([e["freshness"] for e in es]),
                     "exception": _exc_view(g["exception"]), "status_note": g["status_note"], "state": g["state"], "rules": [e["result"]["rule"] for e in es],
                     "results": [{"result_id": e["result"]["id"], "rule": e["result"]["rule"], "domain": e["result"].get("domain") or "linux",
                                  "verdict": e["result"].get("verdict"), "signoff_verdict": _signoff_live(e["result"]), "proposed_verdict": e["result"].get("proposed_verdict"),
                                  "reason": mask(e["result"].get("reason") or ""), "status": e["status"], "freshness": e["freshness"],
                                  "items": [{"item_id": i["id"], "op": i.get("op"), "sha256": i.get("sha256"), "view_url": f"/evidence/{i['id']}",
                                             "download_url": f"/evidence/{i['id']}/download"} for i in e["items"]]} for e in es],
                     "evidence_url": "/windows-evidence" if r0.get("domain") == "windows" else "/linux-evidence"})
    rows.sort(key=lambda x: (STATUS_ORDER.index(x["status"]), x["standard"], x["control_id"]))
    return rows

def device_artifacts(asset_id: int, domains: Iterable[str] = DOMAINS, extra_exceptions: Iterable[dict] = (), today: Optional[dt.date] = None,
                     hostname: Optional[str] = None) -> list[dict]:
    """Masked per-control artifacts for the exporter (see build_artifact). Deterministic order: standard, control id."""
    host = hostname or hostname_of(_q("SELECT id, name FROM assets WHERE id=?", (asset_id,), one=True) or {"id": asset_id})
    return [build_artifact(host, g["standard"], g["control_id"], g["level"], g["entries"], g["status"], g["exception"], g["status_note"])
            for g in _grouped(asset_id, domains, extra_exceptions, today, with_bytes=True)]

def summary(rows: list[dict]) -> dict:
    """Counts per status in STATUS_ORDER (for the tab header)."""
    return {s: sum(1 for r in rows if r["status"] == s) for s in STATUS_ORDER}

def can_read(u: Optional[dict]) -> bool:
    """The existing compliance read check, as a boolean for hiding (never graying) the tab: the evidence pages' require(u, *evidence.READ)."""
    if not u: return False
    from fastapi import HTTPException
    from ..main import require
    from ..p4.evidence import READ
    try: require(u, *READ); return True
    except HTTPException: return False
