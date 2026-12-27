"""Compliance phase 2: one compliance dataset per device, read by the Device > Compliance tab, the Devices tab, the Controls report and
the Exceptions & POA&M tab. Status always comes from cstatus (control_status per device, rollup_state across devices); this module
only gathers rows and never decides a status itself.

Sources per device (read only; nothing here writes):
  - Linux / Windows evidence results: control_artifacts.device_controls() (already decided by cstatus)
  - device checklist (STIG / CIS content assigned to the device through asset_frameworks)
  - built-in device checks (compliance table): recorded results only, like the Device checks page
Tenancy: every query joins the tenancy-scoped assets table, so another customer's devices never appear.
"""
from __future__ import annotations
import json
import datetime as dt
from typing import Iterable, Optional
from . import cstatus

LABELS = tuple(cstatus.LABEL[s] for s in cstatus.STATES)   # Exception, Fail, Needs review, Pass, N/A
PILL = {"exception": "blue", "fail": "red", "review": "warn", "pass": "green", "na": "grey"}
ACTION = ("fail", "review")   # "Needs my action": failing or needs review with no active exception

def _q(*a, **k):
    from ..db import q
    return q(*a, **k)

def _row(source, standard, control_id, title, state, *, note="", severity="", checked="", view_url="", download_url="", open_url="", exception=None, level=""):
    return dict(source=source, standard=standard or "", control_id=str(control_id or ""), title=title or "", state=state, status=cstatus.label(state),
                pill=PILL.get(state, "warn"), note=note or "", severity=severity or "", checked=(checked or "")[:16], view_url=view_url, download_url=download_url,
                open_url=open_url, exception=exception, level=level or "", action=state in ACTION)

def _evidence_rows(aid, today):
    from . import control_artifacts as CA
    out = []
    for c in CA.device_controls(aid, today=today):
        it = None
        for r in c.get("results") or []:
            if r.get("items"): it = r["items"][0]; break
        row = _row("Evidence", c["standard"], c["control_id"], c.get("title"), c["state"], note=c.get("status_note") or "", severity=c.get("severity"),
                   checked=c.get("checked_at") or "", view_url=it["view_url"] if it else "", download_url=it["download_url"] if it else "",
                   open_url=f"{c['evidence_url']}?asset_id={aid}", exception=c.get("exception"), level=c.get("level"))
        row["proof"] = _proof(c, it)
        out.append(row)
    return out

def _proof(c, it):
    """The proof behind one evidence row, shown on the device Compliance tab so an ISSO sees it without another click:
    the check, its result and reason, and the start of the collected evidence file (masked like the evidence page). Read only."""
    res = next((r for r in c.get("results") or [] if it and any(i.get("item_id") == it["item_id"] for i in r.get("items") or [])), None) \
        or ((c.get("results") or [None])[0])
    if not res: return None
    from . import control_artifacts as CA
    text = ""
    if it:
        row = _q("SELECT path, mime FROM linux_evid_items WHERE id=?", (it["item_id"],), one=True)
        if row and (row["mime"] or "text/plain").startswith("text"):
            try:
                with open(row["path"], "rb") as f: text = CA.mask(f.read(20000).decode("utf-8", "replace"))
            except OSError: text = ""
    lines = [x.rstrip() for x in text.splitlines() if x.strip()]
    return dict(check=res.get("rule") or "", verdict=res.get("verdict") or "", reason=(res.get("reason") or "")[:300],
                excerpt="\n".join(lines[:6])[:600], more=len(lines) > 6, sha256=(it or {}).get("sha256") or "")

def _checklist_rows(aids, excmaps, today):
    if not aids: return {}
    out = {}
    for r in _q("""SELECT af.asset_id aid, f.id fid, f.name fwname, c.ctrl_id, c.vuln_id, c.rule_id, c.title, c.severity, COALESCE(k.status,'Not_Reviewed') st, k.ts
                    FROM asset_frameworks af JOIN assets a ON a.id=af.asset_id JOIN frameworks f ON f.id=af.framework_id JOIN fw_controls c ON c.framework_id=f.id
                    LEFT JOIN checklist k ON k.asset_id=af.asset_id AND k.control_pk=c.id WHERE af.asset_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))""", (json.dumps([int(x) for x in aids]),)):
        excs = cstatus.exceptions_matching(excmaps.get(r["aid"], {}), r["vuln_id"], r["ctrl_id"], r["rule_id"])
        st = cstatus.control_status([r["st"]], excs, today=today)
        out.setdefault(r["aid"], []).append(_row("Checklist", r["fwname"], r["vuln_id"] or r["ctrl_id"] or r["rule_id"], r["title"], st,
                                                 note=cstatus.status_note(excs, today), severity=r["severity"], checked=r["ts"] or "",
                                                 open_url=f"/checklist/{r['aid']}/{r['fid']}", exception=_exc(excs, today)))
    return out

def _check_rows(aids, excmaps, today):
    if not aids: return {}
    out = {}
    for r in _q("""SELECT r.asset_id aid, c.framework, c.control_id, c.title, c.severity, r.status st, r.ts FROM compliance r JOIN controls c ON c.id=r.control_pk
                    JOIN assets a ON a.id=r.asset_id WHERE r.asset_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))""", (json.dumps([int(x) for x in aids]),)):
        excs = cstatus.exceptions_matching(excmaps.get(r["aid"], {}), r["control_id"])
        st = cstatus.control_status([r["st"]], excs, today=today)
        out.setdefault(r["aid"], []).append(_row("Device check", r["framework"], r["control_id"], r["title"], st, note=cstatus.status_note(excs, today),
                                                 severity=r["severity"], checked=r["ts"] or "", open_url=f"/compliance/{r['aid']}", exception=_exc(excs, today)))
    return out

def _exc(excs, today):
    act = [e for e in excs if cstatus.is_active_exception(e, today)]
    if act: e = max(act, key=lambda x: str(x.get("expires") or ""))
    else:
        und = [e for e in excs if cstatus.is_undated_exception(e)]
        e = und[0] if und else None
    return {k: e.get(k) for k in ("kind", "approved", "expires", "by", "why")} if e else None

def _evidence_assets(aids):
    if not aids: return set()
    try: return {r["asset_id"] for r in _q("SELECT DISTINCT asset_id FROM linux_evid_results WHERE asset_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))", (json.dumps([int(x) for x in aids]),))}
    except Exception: return set()

ORDER = {s: i for i, s in enumerate(("fail", "review", "exception", "pass", "na"))}   # worst first on screen: what to fix leads
def sort_rows(rows):
    rows.sort(key=lambda r: (ORDER.get(r["state"], 1), r["standard"].lower(), r["control_id"]))
    return rows

def rows_for_assets(aids: Iterable[int], today: Optional[dt.date] = None) -> dict:
    """{asset_id: [row, ...]} for the given (already tenancy-visible) devices. One row per (source, standard, control)."""
    today = today or dt.date.today(); aids = [int(a) for a in aids]
    excmaps = {a: cstatus.exceptions_for(a, today) for a in aids}
    ck, dc, ev = _checklist_rows(aids, excmaps, today), _check_rows(aids, excmaps, today), _evidence_assets(aids)
    out = {}
    for a in aids:
        rows = []
        if a in ev:
            try: rows += _evidence_rows(a, today)
            except Exception: pass
        rows += ck.get(a, []) + dc.get(a, [])
        out[a] = sort_rows(rows)
    return out

def device_rows(aid: int, today: Optional[dt.date] = None) -> list:
    return rows_for_assets([aid], today).get(int(aid), [])

def summary(rows) -> dict:
    """{label: count} in cstatus precedence order (Exception, Fail, Needs review, Pass, N/A)."""
    c = cstatus.counts(r["state"] for r in rows)
    return {cstatus.LABEL[s]: c[s] for s in cstatus.STATES}

def visible_assets(org: int = 0, group: str = "", qtext: str = ""):
    """Tenancy-scoped device list (demo rows left out, as on the Overview)."""
    from ..p4.issorollup import type_label
    rows = [a for a in _q("SELECT id, name, type, os_version, ip, org_id, COALESCE(demo,0) demo FROM assets ORDER BY name COLLATE NOCASE") if not a["demo"]]
    for a in rows: a["group"] = type_label(a["type"], a["os_version"])
    if org: rows = [a for a in rows if a["org_id"] == org]
    if group: rows = [a for a in rows if a["group"] == group]
    if qtext: rows = [a for a in rows if qtext.lower() in (a["name"] or "").lower()]
    return rows

def device_rollup(assets, rowmap) -> list:
    """One row per device: counts per status and the device's overall state (worst first)."""
    out = []
    for a in assets:
        rows = rowmap.get(a["id"], [])
        s = summary(rows); st = cstatus.rollup_state([r["state"] for r in rows]) if rows else ""
        out.append(dict(id=a["id"], name=a["name"], group=a["group"], org_id=a["org_id"], counts=s, total=len(rows), state=st,
                        status=cstatus.label(st) if st else "No results yet", pill=PILL.get(st, "grey"), undated=sum(1 for r in rows if r["note"] == cstatus.UNDATED_NOTE)))
    out.sort(key=lambda d: (d["total"] == 0, -d["counts"]["Fail"], -d["counts"]["Needs review"], (d["name"] or "").lower()))
    return out

def controls(assets, rowmap, standard: str = "", status: str = "") -> list:
    """Controls report rows: one per (standard, control) across the devices, with the plain-English card from cstatus.control_card()."""
    names = {a["id"]: a["name"] for a in assets}; agg = {}
    for aid, rows in rowmap.items():
        for r in rows:
            if standard and r["standard"] != standard: continue
            g = agg.setdefault((r["standard"], r["control_id"]), dict(standard=r["standard"], control_id=r["control_id"], title=r["title"], devices={}, notes=set(),
                                                                     checked="", exception=None, severity=r["severity"]))
            prev = g["devices"].get(aid)
            g["devices"][aid] = r["state"] if prev is None else cstatus.rollup_state([prev, r["state"]])
            if r["note"]: g["notes"].add(r["note"])
            if r["checked"] and r["checked"] > g["checked"]: g["checked"] = r["checked"]
            if r["exception"] and not g["exception"]: g["exception"] = r["exception"]
            if not g["title"] and r["title"]: g["title"] = r["title"]
    out = []
    for g in agg.values():
        sts = list(g["devices"].values()); st = cstatus.rollup_state(sts)
        failing = [names.get(a, str(a)) for a, s in g["devices"].items() if s == "fail"]
        note = cstatus.UNDATED_NOTE if cstatus.UNDATED_NOTE in g["notes"] else ""
        card = cstatus.control_card(g["control_id"], g["title"], st, devices=len(sts), failing=len(failing), review=sum(1 for s in sts if s == "review"),
                                    exception=g["exception"], checked=g["checked"], note=note if st == "review" else "")
        out.append(dict(g, state=st, status=cstatus.label(st), pill=PILL.get(st, "warn"), card=card, note=note, failing=sorted(failing, key=str.lower),
                        device_count=len(sts), counts={cstatus.LABEL[k]: v for k, v in cstatus.counts(sts).items()}, devices=sorted(g["devices"].items())))
    if status: out = [c for c in out if c["status"] == status]
    out.sort(key=lambda c: (ORDER.get(c["state"], 1), c["standard"].lower(), c["control_id"]))
    return out

# ---------------- Exceptions & POA&M: read-only combined view of the 4 existing tables ----------------
def _allowed_orgs(u):
    if u.get("is_platform_admin"): return None   # every customer
    try:
        from ..p4 import tenancy as ten
        sc = ten.scope_for_user(u["username"])
        return set(sc.get("allowed") or set()) if isinstance(sc, dict) else set()
    except Exception: return set()

def _exc_state(approved, expires, today, pending_word="Waiting for approval"):
    e = dict(approved=approved, expires=expires)
    if not approved: return "Pending", pending_word, "grey"
    if cstatus.is_active_exception(e, today): return "Active", "", "blue"
    if cstatus.is_undated_exception(e): return "Needs review", cstatus.UNDATED_NOTE, "warn"
    return "Expired", "The review date has passed", "red"

def exceptions(u, today: Optional[dt.date] = None) -> list:
    """Accepted risks (findings), profile deviations, action items (cmp_poam) and older action tracker items (poam_items), newest problems first.
    Undated approved exceptions read Needs review with "Exception needs a review date", as the status rule does."""
    today = today or dt.date.today(); tdy = today.isoformat(); out = []
    try:
        for r in _q("""SELECT f.id, f.title, f.status, f.isso_status, f.isso_by, f.milestone, f.disp_just, a.id aid, a.name aname FROM findings f JOIN assets a ON a.id=f.asset_id
                       WHERE f.status='Accepted Risk' OR f.isso_status='Risk Accepted' ORDER BY f.id DESC LIMIT 500"""):
            approved = r["isso_status"] == "Risk Accepted" and r["status"] == "Accepted Risk"
            st, note, pill = _exc_state(approved, r["milestone"], today, "Waiting for ISSO approval")
            out.append(dict(kind="Accepted risk", item=r["title"], where=r["aname"], where_url=f"/assets/{r['aid']}#compliance", by=r["isso_by"] or "", due=r["milestone"] or "",
                            state=st, note=note, pill=pill, why=r["disp_just"] or "", url=f"/findings/{r['id']}"))
    except Exception: pass
    try:
        allowed = _allowed_orgs(u)
        for r in _q("""SELECT d.id, d.scope_kind, d.scope_id, d.setting_key, d.justification, d.expires, d.state, d.decided_by, d.org_id, a.id aid, a.name aname
                       FROM profile_deviation d LEFT JOIN assets a ON d.scope_kind='asset' AND a.id=d.scope_id ORDER BY d.id DESC LIMIT 500"""):
            if r["scope_kind"] == "asset":
                if r["aid"] is None: continue   # another customer's device (the scoped assets join hid it)
            elif allowed is not None and r["org_id"] not in allowed: continue
            st, note, pill = _exc_state(r["state"] == "approved", r["expires"], today)
            if r["state"] in ("revoked", "rejected", "expired"): st, note, pill = r["state"].capitalize(), "", "red" if r["state"] == "expired" else "grey"
            key = r["setting_key"] or ""
            out.append(dict(kind="Approved deviation" if r["state"] == "approved" else "Deviation request", item=key[8:] if key.startswith("control:") else key,
                            where=r["aname"] or "Whole profile", where_url=f"/assets/{r['aid']}#compliance" if r["aid"] else "", by=r["decided_by"] or "",
                            due=r["expires"] or "", state=st, note=note, pill=pill, why=r["justification"] or "", url="/settings/profiles/deviations"))
    except Exception: pass
    try:
        for r in _q("SELECT id, poam_key, title, owner, scheduled_completion, status FROM cmp_poam ORDER BY id DESC LIMIT 500"):
            closed = r["status"] in ("Closed", "Risk Accepted"); overdue = bool(r["scheduled_completion"] and r["scheduled_completion"] < tdy and not closed)
            out.append(dict(kind="Action item", item=f"{r['poam_key'] or ''} {r['title'] or ''}".strip(), where="", where_url="", by=r["owner"] or "",
                            due=r["scheduled_completion"] or "", state="Overdue" if overdue else (r["status"] or "Open"), note="", pill="red" if overdue else "grey" if closed else "warn",
                            why="", url=f"/compliance/poam/{r['id']}"))
    except Exception: pass
    try:
        for r in _q("""SELECT p.id, p.plan_id, p.item_key, p.weakness, p.poc, p.scheduled_completion, p.status, a.name aname, a.id aid FROM poam_items p LEFT JOIN assets a ON a.id=p.asset_id
                       ORDER BY p.id DESC LIMIT 500"""):
            closed = (r["status"] or "").lower() in ("completed", "closed")
            overdue = bool(r["scheduled_completion"] and r["scheduled_completion"] < tdy and not closed)
            out.append(dict(kind="Older action item", item=f"{r['item_key'] or ''} {r['weakness'] or ''}".strip(), where=r["aname"] or "", where_url=f"/assets/{r['aid']}#compliance" if r["aid"] else "",
                            by=r["poc"] or "", due=r["scheduled_completion"] or "", state="Overdue" if overdue else (r["status"] or "Open"), note="",
                            pill="red" if overdue else "grey" if closed else "warn", why="", url=f"/poam/{r['plan_id']}" if r["plan_id"] else "/poam"))
    except Exception: pass
    rank = {"Needs review": 0, "Expired": 1, "Overdue": 2, "Pending": 3}
    out.sort(key=lambda e: (rank.get(e["state"], 4), e["due"] or "9999", e["kind"], e["item"].lower()))
    return out
