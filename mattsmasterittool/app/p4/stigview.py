import tempfile
"""Device checklist (STIG Viewer style): every STIG/CIS control assigned to one device in a two-pane view, editable status /
finding details / artifacts with reviewer + timestamp, manual-check attestation + evidence upload, point-in-time snapshots with
side-by-side compare, 'Pull current artifacts' via the agentless collector, and .ckl/.cklb (per benchmark) + CSV export."""
import csv, io, json, os, re
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import StreamingResponse, FileResponse
from ..db import q, ex, now, DATA_DIR
from ..main import user, require, render, audit
from ..main_p2 import go
from .. import content
from .. import security as sec

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS stv_artifacts(id INTEGER PRIMARY KEY, asset_id INTEGER, control_pk INTEGER, kind TEXT, text TEXT, fname TEXT, path TEXT, who TEXT, ts TEXT, tenant_id INTEGER);
CREATE INDEX IF NOT EXISTS ix_stv_art ON stv_artifacts(asset_id, control_pk);
CREATE TABLE IF NOT EXISTS stv_rule_art(asset_id INTEGER, control_pk INTEGER, rule_id TEXT, result TEXT, lines TEXT, expected TEXT, source TEXT, ts TEXT, PRIMARY KEY(asset_id, control_pk, rule_id));
CREATE TABLE IF NOT EXISTS stv_snapshots(id INTEGER PRIMARY KEY, asset_id INTEGER, label TEXT, data TEXT, who TEXT, ts TEXT, tenant_id INTEGER);
"""
EDIT = ("ISSO", "Admin", "Server", "Network")
ADIR = os.path.join(DATA_DIR, "evidence", "stv")

def _asset(u, aid, write=False):
    """Tenant-isolated asset guard for device checklist routes."""
    from . import tenancy as ten
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404)
    if not u.get("is_platform_admin"):
        if write: ten.owned_write(u, a.get("org_id"))
        else: ten.require_org_access(u, a.get("org_id"), write=False)
    return a

def migrate(): pass
def tick(): pass
def start(): pass

def level(r):
    s = f"{r.get('severity') or ''} {r.get('baselines') or ''}"
    m = re.search(r"Level ([12])", s); return f"L{m.group(1)}" if m else ""
def manual(r):
    a = (r.get("automated") or "").lower(); return a == "manual" or (r.get("kind") == "cis" and a not in ("automated", "auto"))

def rows(aid):
    fws = q("SELECT f.* FROM asset_frameworks x JOIN frameworks f ON f.id=x.framework_id WHERE x.asset_id=? AND f.kind IN ('stig','cis') ORDER BY f.kind DESC, f.name", (aid,))
    out = []
    for f in fws:
        for r in content._rows_for(aid, f["id"]):
            r = dict(r); r.update(fw=f["name"], fw_id=f["id"], fw_key=f["key"], kind=f["kind"], lvl=level(r)); r["manual"] = manual(r); out.append(r)
    return fws, out

def _lines(rx, cfg):
    out = []
    for m in re.finditer(rx, cfg, re.S | re.M | re.I):
        a = cfg.rfind("\n", 0, m.start()) + 1; b = cfg.find("\n", m.end()); out.append(cfg[a:b if b >= 0 else len(cfg)].strip()[:300])
        if len(out) >= 8: break
    return out

def rule_artifacts(aid, cfg, source):
    """Per-control artifacts from config rules.

    Prefer explicit SOURCE_BINDINGS (framework key + version + ctrl_id). Unique CIS
    title_rx is fallback only. Broad STIG title_rx is not used for scoring (avoids
    false positives). Returns number of control artifacts written.
    """
    from .. import scanner
    from ..compliance.mappings import resolve_targets, unique_title_fallback
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True); vendor = scanner.device_vendor(dict(a)) if a else None
    if not vendor or not cfg: return 0
    assigned = [dict(x) for x in q(
        "SELECT f.id, f.key, f.version, f.kind FROM asset_frameworks x JOIN frameworks f ON f.id=x.framework_id WHERE x.asset_id=?", (aid,))]
    ctl = [dict(x) for x in q(
        "SELECT c.id, c.ctrl_id, c.title, f.kind, f.id AS framework_id FROM asset_frameworks x JOIN frameworks f ON f.id=x.framework_id JOIN fw_controls c ON c.framework_id=f.id WHERE x.asset_id=? AND f.kind IN ('stig','cis','fips')", (aid,))]
    by_fw_ctrl = {(c["framework_id"], c["ctrl_id"]): c for c in ctl}
    from ..compliance.evaluate import evaluate_vendor_config
    results = {r.id: r for r in evaluate_vendor_config(vendor, cfg)}
    # If payload insufficient, record a device-level artifact and skip false per-control MATCH
    if "CONFIG" in results and results["CONFIG"].result in ("INSUFFICIENT", "ERROR"):
        r0 = results["CONFIG"]
        ex("INSERT INTO stv_artifacts(asset_id,control_pk,kind,text,who,ts) VALUES(?,?,?,?,?,?)",
           (aid, 0, "config:insufficient", json.dumps({"result": r0.result, "detail": r0.lines, "payload_kind": r0.payload_kind}, indent=1)[:5000], "system", now()))
        return 0
    n = 0
    for rid, r in results.items():
        if rid == "CONFIG":
            continue
        targets = []
        for tgt in resolve_targets(rid, assigned):
            row = by_fw_ctrl.get((tgt["framework_id"], tgt["ctrl_id"]))
            if row: targets.append(row)
        if not targets:
            # Unique CIS + STIG title_rx independently (never multi-hit). CIS hit must
            # not suppress STIG unique match — e2e custom frameworks need both.
            cis_rx = scanner.CIS_RX.get(rid)
            for h in unique_title_fallback(rid, cis_rx, ctl, "cis"):
                targets.append(h)
            if r.stig_rx:
                for h in unique_title_fallback(rid, r.stig_rx, ctl, "stig"):
                    targets.append(h)
        # Preserve prior evidence when this pass is INSUFFICIENT (do not silently erase)
        if r.result == "INSUFFICIENT":
            for c in targets:
                ex("INSERT INTO stv_artifacts(asset_id,control_pk,kind,text,who,ts) VALUES(?,?,?,?,?,?)",
                   (aid, c["id"], f"evidence:insufficient:{rid}"[:80],
                    json.dumps({"rule": rid, "result": r.result, "detail": list(r.lines),
                                "collection_source": getattr(r, "collection_source", None),
                                "note": "Prior rule_art not cleared"}, indent=1)[:8000],
                    "system", now()))
                n += 1
            continue
        ex("DELETE FROM stv_rule_art WHERE asset_id=? AND rule_id=?", (aid, rid))
        for c in targets:
            exp = r.expected
            if getattr(r, "collection_source", None):
                exp = f"{exp} [source={r.collection_source}]"
            ex("INSERT OR REPLACE INTO stv_rule_art VALUES(?,?,?,?,?,?,?,?)",
               (aid, c["id"], rid, r.result, json.dumps(list(r.lines)), exp, source, now())); n += 1
    try:
        n += write_registry_artifacts(aid, registry_results(aid, vendor, cfg), source)
    except Exception:
        pass
    return n


def registry_results(aid, vendor, cfg):
    """CIS check registry (app.compliance.cischecks) for this asset's assigned benchmarks.
    Returns [(control_row, Check, Outcome)]; only exact framework key + version matches are evaluated."""
    from ..compliance import cischecks
    from ..compliance.normalize import normalize_for_eval
    norm, nkind, _ = normalize_for_eval(vendor, cfg or "")
    if not norm or nkind not in ("usable_cli", "usable_xml", "usable_cmdb_synth"): return []
    assigned = [dict(x) for x in q("SELECT f.id, f.key, f.version, f.kind FROM asset_frameworks x JOIN frameworks f ON f.id=x.framework_id WHERE x.asset_id=? AND f.kind='cis'", (aid,))]
    out = []
    osv = (q("SELECT os_version FROM assets WHERE id=?", (aid,), one=True) or {}).get("os_version")
    for fid, chk, res in cischecks.evaluate(vendor, norm, assigned, os_version=osv):
        row = q("SELECT id, ctrl_id, title FROM fw_controls WHERE framework_id=? AND ctrl_id=?", (fid, chk.ctrl_id), one=True)
        if row: out.append((dict(row), chk, res))
    return out

def write_registry_artifacts(aid, results, source):
    """Per-control rule artifacts (rule_id CIS-REG) so the checklist shows what was checked and found."""
    ex("DELETE FROM stv_rule_art WHERE asset_id=? AND rule_id='CIS-REG'", (aid,))
    for row, chk, res in results:
        ex("INSERT OR REPLACE INTO stv_rule_art VALUES(?,?,?,?,?,?,?,?)",
           (aid, row["id"], "CIS-REG", res.result, json.dumps(list(res.lines)), f"[{chk.mode}] {res.expected}", source, now()))
    return len(results)

def _attach_evidence_to_controls(aid, vendor, results, who):
    """Store redacted evidence under matching control_pk when a plan maps; never changes checklist status."""
    from ..compliance.catalog import plan_for_control, MANUAL_PLANS
    import json as _json
    n = 0
    plans = {p["id"]: p for p in MANUAL_PLANS.get(vendor, [])}
    ctl = [dict(x) for x in q(
        "SELECT c.id, c.ctrl_id, c.title, f.kind FROM asset_frameworks x JOIN frameworks f ON f.id=x.framework_id JOIN fw_controls c ON c.framework_id=f.id WHERE x.asset_id=?",
        (aid,))]
    for r in results:
        s = r.sanitized()
        plan = plans.get(s["plan_id"]) or {}
        # Find controls: by config_rule_id binding via mappings, or title_hints
        pks = set()
        crid = plan.get("config_rule_id")
        if crid:
            try:
                from ..compliance.mappings import resolve_targets
                assigned = [dict(x) for x in q(
                    "SELECT f.id, f.key, f.version, f.kind FROM asset_frameworks x JOIN frameworks f ON f.id=x.framework_id WHERE x.asset_id=?", (aid,))]
                for tgt in resolve_targets(crid, assigned):
                    for c in ctl:
                        if c["ctrl_id"] == tgt["ctrl_id"]:
                            pks.add(c["id"])
            except Exception:
                pass
        for c in ctl:
            pl = plan_for_control(vendor, c.get("title") or "")
            if pl and pl.get("id") == s["plan_id"]:
                pks.add(c["id"])
        # CIS check registry: controls whose check names this collector
        try:
            from ..compliance import cischecks
            fws = [dict(x) for x in q("SELECT f.id, f.key, f.version FROM asset_frameworks x JOIN frameworks f ON f.id=x.framework_id WHERE x.asset_id=? AND f.kind='cis'", (aid,))]
            for f in fws:
                reg = cischecks.REGISTRY.get((f["key"], str(f["version"] or "")))
                if not reg: continue
                ids = [c.ctrl_id for c in reg[1].values() if s["plan_id"] in c.collectors]
                for cid in ids:
                    row = q("SELECT id FROM fw_controls WHERE framework_id=? AND ctrl_id=?", (f["id"], cid), one=True)
                    if row: pks.add(row["id"])
        except Exception:
            pass
        if not pks:
            pks.add(0)  # device-level artifact only
        kind = f"evidence:{s['plan_id']}:{s['op'] or s['status']}"
        body = _json.dumps({k: s[k] for k in ("plan_id","op","channel","status","http_status","error","human_decision_required")}, indent=1)
        body += "\n---\n" + (s.get("body") or "")[:15000]
        note = "Evidence only — checklist status unchanged; human attestation still required."
        body = note + "\n" + body
        for pk in pks:
            ex("INSERT INTO stv_artifacts(asset_id,control_pk,kind,text,who,ts) VALUES(?,?,?,?,?,?)",
               (aid, pk, kind[:80], body[:50000], who, now()))
            n += 1
    return n

def snapshot(aid, label, who):
    _, rs = rows(aid)
    art = {r["control_pk"]: r["text"] for r in q("SELECT control_pk, text FROM stv_artifacts WHERE asset_id=? AND kind!='file' ORDER BY id", (aid,))}
    data = {str(r["id"]): {"ctrl": r["ctrl_id"], "title": r["title"], "status": r["status"], "art": (art.get(r["id"]) or "")[:2000]} for r in rs}
    ex("INSERT INTO stv_snapshots(asset_id,label,data,who,ts) VALUES(?,?,?,?,?)", (aid, label, json.dumps(data), who, now()))

@router.get("/devices/{aid:int}/checklist")
def page(aid: int, request: Request, pk: int = 0, fwk: str = "", st: str = "", sev: str = "", lvl: str = "", fw: int = 0, qs: str = "", a: int = 0, b: int = 0, msg: str = "", aq: str = "", f_class: str = "", u=Depends(user)):
    asset = _asset(u, aid, write=False)
    fws, allr = rows(aid)
    from . import cisattest
    _fwby = {x["id"]: dict(x) for x in fws}; _af = cisattest.flags(aid)
    for r in allr:
        ck = cisattest.row_check(_fwby.get(r["fw_id"], {}), r) if r["kind"] == "cis" else None
        r["reg_mode"] = ck.mode if ck else None
        r["att_need"] = cisattest.needs_attestation(r, ck) if r["kind"] == "cis" else False
        r["att"] = _af.get(r["id"]); r["aq"] = cisattest.queue_state(r["att"], r["att_need"])
    _cc = {(x["framework_key"], x["ctrl_id"]): x for x in q("SELECT framework_key, ctrl_id, class, state, basis FROM control_class")}
    for r in allr:
        k = _cc.get((r.get("fw_key"), r["ctrl_id"])); r["cls"] = k["class"] if k else None; r["cstate"] = k["state"] if k else None
    from ..compliance import cstatus as _cst   # B-74: the one status rule; this page never computes its own
    _exc = _cst.exceptions_for(aid)
    for r in allr:
        r["state"] = _cst.control_status([r["status"]], _cst.exceptions_matching(_exc, r.get("ctrl_id"), r.get("vuln_id"), r.get("rule_id")))
        r["state_note"] = _cst.status_note(_cst.exceptions_matching(_exc, r.get("ctrl_id"), r.get("vuln_id"), r.get("rule_id")))
        r["state_label"] = _cst.label(r["state"])
    ccnt = {c: sum(1 for r in allr if r["cls"] == c) for c in ("A", "B", "C")}
    from collections import Counter as _Ctr
    aqcnt = dict(_Ctr(r["aq"] for r in allr if r["aq"]))
    if aq: allr = [r for r in allr if r["aq"] == aq]
    cnt = {s: sum(r["status"] == s for r in allr) for s in content.STATUSES}
    if fwk in ("stig", "cis"): allr = [r for r in allr if r["kind"] == fwk and (not fw or r["fw_id"] == fw)]
    cnt = {s: sum(r["status"] == s for r in allr) for s in content.STATUSES}
    scnt = _cst.counts(r["state"] for r in allr)
    if f_class in ("A", "B", "C"): allr = [r for r in allr if r["cls"] == f_class]
    lv_ok = lambda r: not lvl or r["lvl"] == lvl or (lvl == "L2" and r["lvl"] == "L1")
    rs = [r for r in allr if fwk and (not st or r["status"] == st) and (not sev or r["severity"] == sev) and lv_ok(r) and (not fw or r["fw_id"] == fw)
          and (not qs or qs.lower() in f"{r['ctrl_id']} {r['vuln_id']} {r['title']}".lower())]
    cur = next((r for r in allr if r["id"] == pk), rs[0] if rs else None)
    cur_card = None
    if cur:   # B-74: the plain-English card and auditor answer come from one helper (the cover sheet uses the same one)
        _cm = _cst.exceptions_matching(_exc, cur.get("ctrl_id"), cur.get("vuln_id"), cur.get("rule_id"))
        _ce = [e for e in _cm if e.get("active")] or [e for e in _cm if e.get("undated")]   # an undated approved exception explains a Needs review
        cur_card = _cst.control_card(cur.get("vuln_id") or cur["ctrl_id"], cur.get("title"), cur["state"], what=cur.get("check_text") or cur.get("title") or "",
                                     proof_href=f"/devices/{aid}/checklist?pk={cur['id']}", devices=1, failing=1 if cur["state"] == "fail" else 0,
                                     review=1 if cur["state"] == "review" else 0, exception=_ce[0] if _ce else None, note=_cst.status_note(_cm), owner=("group:" + asset["owner_group"]) if asset and asset.get("owner_group") else "")
    art = q("SELECT * FROM stv_artifacts WHERE asset_id=? AND control_pk=? ORDER BY id DESC", (aid, cur["id"])) if cur else []
    meta = q("SELECT who, ts, source, evidence FROM checklist WHERE asset_id=? AND control_pk=?", (aid, cur["id"]), one=True) if cur else None
    snaps = q("SELECT id, label, who, ts FROM stv_snapshots WHERE asset_id=? ORDER BY id DESC LIMIT 50", (aid,))
    cmp = None
    if a and b:
        sa, sb = (q("SELECT * FROM stv_snapshots WHERE id=? AND asset_id=?", (i, aid), one=True) for i in (a, b))
        if sa and sb:
            da, db_ = json.loads(sa["data"]), json.loads(sb["data"])
            cmp = {"a": sa, "b": sb, "rows": [dict(pk=k, ctrl=(db_.get(k) or da.get(k))["ctrl"], title=(db_.get(k) or da.get(k))["title"], sa=da.get(k, {}).get("status", "—"), sb=db_.get(k, {}).get("status", "—"),
                   aa=da.get(k, {}).get("art", ""), ab=db_.get(k, {}).get("art", "")) for k in sorted(set(da) | set(db_), key=int)
                   if da.get(k, {}).get("status") != db_.get(k, {}).get("status") or da.get(k, {}).get("art") != db_.get(k, {}).get("art")]}
    creds = q("SELECT method, host, last_test, last_ok FROM device_creds WHERE asset_id=?", (aid,))
    ra = q("SELECT * FROM stv_rule_art WHERE asset_id=? AND control_pk=? ORDER BY rule_id", (aid, cur["id"])) if cur else []
    ra = [dict(r, lines=json.loads(r["lines"] or "[]")) for r in ra]
    raw = q("SELECT text, ts, kind FROM stv_artifacts WHERE asset_id=? AND control_pk=0 AND kind='config:raw' ORDER BY id DESC LIMIT 1", (aid,), one=True)
    # Manual / evidence plan for controls with no automated rule artifact
    mplan = None
    if cur and not ra:
        try:
            from .. import scanner
            from ..compliance.catalog import plan_for_control, dry_run_plan
            vendor = scanner.device_vendor(dict(asset))
            if vendor in ("paloalto", "fortinet"):
                pl = plan_for_control(vendor, cur.get("title") or "")
                if pl:
                    mplan = dry_run_plan(vendor, cur.get("title") or "")[0]
        except Exception:
            mplan = None
    from .. import content as _ct
    _ct.ensure_stig_carry_schema()
    flags = _ct.review_flags_for_asset(aid, fw or None)
    for r in rs:
        fl = flags.get(r["id"]) or {}
        r["carried"] = fl.get("carried"); r["needs_rereview"] = fl.get("needs_rereview")
    if cur:
        fl = flags.get(cur["id"]) or {}
        cur["carried"] = fl.get("carried"); cur["needs_rereview"] = fl.get("needs_rereview")
    att_cur = cur_chk = None
    if cur and cur["kind"] == "cis":
        _c, cur_chk = cisattest.control_check(cur["id"])
        att_cur = cisattest.current(aid, cur["id"])
    return render(request, "stigview.html", u, ra=ra, raw=raw, mplan=mplan, att_cur=att_cur, cur_chk=cur_chk, aq=aq, aqcnt=aqcnt,
                  is_isso=bool(u.get("is_admin") or u.get("is_platform_admin") or "ISSO" in u["group_list"]), fwk=fwk, asset=asset, fws=fws, rs=rs[:1500], n=len(rs), total=len(allr), cnt=cnt, cur=cur, art=art, meta=meta, snaps=snaps, cmp=cmp, creds=creds, flags=flags,
                  labels=content.LABEL, statuses=content.STATUSES, scnt=scnt, cur_card=cur_card, slabels=_cst.LABEL, spill=_cst.PILL, sorder=_cst.STATES, f=dict(fwk=fwk, st=st, sev=sev, lvl=lvl, fw=fw, qs=qs, cls=f_class), ccnt=ccnt, sevs=sorted({r["severity"] for r in allr if r["severity"] and not r["lvl"]}),
                  can_edit=u["is_admin"] or any(g in u["group_list"] for g in EDIT), msg=msg)

@router.post("/devices/{aid:int}/checklist/{pk:int}")
async def save(aid: int, pk: int, request: Request, u=Depends(user)):
    require(u, *EDIT); asset = _asset(u, aid, write=True); f = await request.form()
    if not q("SELECT 1 FROM asset_frameworks x JOIN fw_controls c ON c.framework_id=x.framework_id WHERE x.asset_id=? AND c.id=?", (aid, pk), one=True): raise HTTPException(404)
    stt = f.get("status") if f.get("status") in content.STATUSES else "Not_Reviewed"
    if f.get("attest") and not (f.get("details") or "").strip(): return go(f"/devices/{aid}/checklist?pk={pk}", "Attestation needs finding details")
    det = (f.get("details") or "") + (f"\n[Attested by {u['username']} {now()}]" if f.get("attest") else "")
    content.set_status(aid, pk, stt, u["username"], "manual-override", comments=f.get("comments") or None, details=det.strip() or None)
    oid = asset.get("org_id")
    if (f.get("artifact") or "").strip():
        ex("INSERT INTO stv_artifacts(asset_id,control_pk,kind,text,who,ts,tenant_id) VALUES(?,?,?,?,?,?,?)", (aid, pk, f.get("akind") or "evidence", f.get("artifact")[:20000], u["username"], now(), oid))
    up = f.get("file")
    if getattr(up, "filename", ""):
        data = await sec.read_upload_limited(up)
        if len(data) > 25 * 2**20: return go(f"/devices/{aid}/checklist?pk={pk}", "File over 25 MB")
        os.makedirs(ADIR, exist_ok=True); name = re.sub(r"[^\w.-]", "_", up.filename)[:80]; p = os.path.join(ADIR, f"{aid}_{pk}_{now().replace(' ', 'T').replace(':', '')}_{name}")
        open(p, "wb").write(data); _xid = ex("INSERT INTO stv_artifacts(asset_id,control_pk,kind,fname,path,who,ts,tenant_id) VALUES(?,?,?,?,?,?,?,?)", (aid, pk, "file", name, p, u["username"], now(), oid))
        try: from . import ocr as _ocr; _ocr.on_stv_upload(_xid, u["username"])   # B-24: read images, PDFs and text for search and support
        except Exception: pass
    try:
        from . import cisextras; cisextras.backfill(50)  # SHA-256 of new evidence right away
    except Exception: pass
    audit(u, f"device checklist asset #{aid} control #{pk} -> {stt}")
    return go(f"/devices/{aid}/checklist?pk={pk}&{request.url.query}", "Saved")

@router.get("/devices/{aid:int}/checklist/artifact/{xid:int}")
def artifact_file(aid: int, xid: int, u=Depends(user)):
    _asset(u, aid, write=False)
    r = q("SELECT * FROM stv_artifacts WHERE id=? AND asset_id=? AND kind='file'", (xid, aid), one=True)
    if not r or not os.path.realpath(r["path"]).startswith(os.path.realpath(ADIR) + os.sep): raise HTTPException(404)
    from . import cisextras
    st = cisextras.check(dict(r))
    if st in ("changed", "missing"):
        audit(u, f"evidence file #{xid} asset #{aid} failed its hash check ({st})")
        raise HTTPException(409, f"This evidence file is {st}: it no longer matches the SHA-256 saved when it was uploaded. Ask an ISSO to review it.")
    return FileResponse(r["path"], filename=r["fname"], headers={"X-Evidence-SHA256": r.get("sha256") or ""})

@router.post("/devices/{aid:int}/checklist/snapshot")
async def snap(aid: int, request: Request, u=Depends(user)):
    require(u, *EDIT); _asset(u, aid, write=True); f = await request.form(); snapshot(aid, (f.get("label") or "Manual snapshot")[:80], u["username"])
    audit(u, f"device checklist snapshot asset #{aid}"); return go(f"/devices/{aid}/checklist", "Snapshot saved")

def _why(e):
    """Plain-language reason a collector failed (unreachable / sign-in refused / other)."""
    n = type(e).__name__; t = str(e)
    if isinstance(e, (OSError, TimeoutError)) or n in ("NoValidConnectionsError", "ConnectError", "ConnectTimeout", "ReadTimeout", "SSHException") or "Unable to connect" in t or "timed out" in t.lower():
        return f"unreachable — check the IP/port and that this server is allowed to connect ({n})"
    if n in ("AuthenticationException", "BadAuthenticationType") or " 401" in t or " 403" in t or "auth" in t.lower():
        return f"sign-in refused — check the account or key ({n})"
    return f"{n}: {t[:120]}"

@router.post("/devices/{aid:int}/checklist/pull")
def pull(aid: int, u=Depends(user), fwk: str = Form(""), fw: str = Form(""), lvl: str = Form("")):
    """Run the agentless collector for this device; save its output as timestamped device-level evidence, then snapshot.
    READ-ONLY collectors only — never pushes config and never auto-marks controls Compliant."""
    require(u, *EDIT); asset = _asset(u, aid, write=True); from .. import agentless
    creds = q("SELECT * FROM device_creds WHERE asset_id=? AND enabled=1 AND method IN ('api','ssh')", (aid,))
    if not creds and not q("SELECT 1 FROM cfg_versions WHERE asset_id=? LIMIT 1", (aid,), one=True): return go(f"/devices/{aid}/checklist", "No API/SSH credentials for this device — add them on the device page, or attach evidence per control")
    ok = 0; errs = []
    for d in creds:
        try:
            r = agentless.test(d["vendor"], d["method"], d["host"], d["port"], agentless.dec(d["creds_enc"]), bool(d["verify_tls"]))
            ex("INSERT INTO stv_artifacts(asset_id,control_pk,kind,text,who,ts) VALUES(?,?,?,?,?,?)", (aid, 0, f"collector:{d['method']}", json.dumps(r, indent=1, default=str)[:20000], u["username"], now())); ok += 1
        except Exception as e: errs.append(f"{d['method']} {d['host']}: {_why(e)}")
    from .. import scanner
    a = dict(q("SELECT * FROM assets WHERE id=?", (aid,), one=True)); vendor = scanner.device_vendor(a); cfg = None; nr = 0
    if vendor:
        class _J:
            id = 0; dir = tempfile.gettempdir(); row = {"cred_ids": ""}
            def log(self, m): pass
        try: cfg = scanner.fetch_config(_J(), a, vendor)
        except Exception as e: errs.append(f"config pull: {type(e).__name__}: {str(e)[:120]}")
    if not cfg:
        try: from . import netcfg; v = netcfg.latest(aid); cfg = v["body"] if v else None
        except Exception: cfg = None
    if cfg:
        try:
            from ..compliance.redact import redact_config
            cfg = redact_config(cfg)
        except Exception:
            pass
        ex("INSERT INTO stv_artifacts(asset_id,control_pk,kind,text,who,ts) VALUES(?,?,?,?,?,?)", (aid, 0, "config:raw", cfg[:500000], u["username"], now()))
        nr = rule_artifacts(aid, cfg, "pull")
    # Allowlisted READ-ONLY evidence plans (never auto-pass checklist status)
    nev = 0
    if vendor in ("paloalto", "fortinet"):
        try:
            from ..compliance.collect import collect_all_evidence
            from .. import agentless as _al
            for d in creds:
                if d["method"] not in ("api", "ssh"): continue
                try:
                    cr = _al.dec(d["creds_enc"])
                except Exception as e:
                    errs.append(f"cred decode {d['method']}: {type(e).__name__}"); continue
                results = collect_all_evidence(
                    vendor, host=d["host"], port=d["port"] or (443 if d["method"]=="api" else 22),
                    method=d["method"], cr=cr, verify_tls=bool(d["verify_tls"]), timeout=12.0)
                nev = _attach_evidence_to_controls(aid, vendor, results, u["username"])
                for r in results:
                    s = r.sanitized()
                    if s["status"] not in ("ok", "skipped_human"):
                        errs.append(f"{s['plan_id']}/{s['op']}:{s['status']}")
                break  # first usable cred set
        except Exception as e:
            errs.append(f"evidence collect: {type(e).__name__}: {str(e)[:120]}")
    snapshot(aid, f"Pull current artifacts ({ok} ok, {len(errs)} failed, {nev} evidence)", u["username"]); audit(u, f"device checklist pull asset #{aid}: {ok} ok {len(errs)} failed {nev} evidence")
    import urllib.parse as _up
    keep = {k: v for k, v in (("fwk", fwk), ("fw", fw), ("lvl", lvl)) if v and re.fullmatch(r"[\w.-]{1,40}", v)}  # stay on the benchmark view the user was on
    return go(f"/devices/{aid}/checklist" + ("?" + _up.urlencode(keep) if keep else ""), f"Collected from {ok} source(s); {nr} config rule artifact(s); {nev} evidence op(s)" + (f"; notes: {'; '.join(errs[:6])}" if errs else "") + ". Evidence never auto-marks Compliant.")

@router.get("/devices/{aid:int}/checklist.csv")
def csv_export(aid: int, kind: str = "cis", u=Depends(user)):
    asset = _asset(u, aid, write=False)
    _, rs = rows(aid); b = io.StringIO(); w = csv.writer(b)
    w.writerow(["Benchmark", "Control", "Level", "Severity", "Title", "Type", "Status", "Finding details", "Comments", "Audit", "Remediation"])
    for r in rs:
        if kind and r["kind"] != kind: continue
        w.writerow([r["fw"], r["ctrl_id"], r["lvl"], r["severity"], r["title"], "Manual" if r["manual"] else "Automated", content.LABEL.get(r["status"], r["status"]), r["finding_details"] or "", r["comments"] or "", r["check_text"] or "", r["fix_text"] or ""])
    audit(u, f"device checklist CSV asset #{aid}"); fn = re.sub(r"\W+", "_", asset["name"])[:60]
    return StreamingResponse(iter([b.getvalue()]), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename={fn}_{kind or 'all'}_checklist.csv"})

@router.get("/devices/{aid:int}/checklist/manual-plan")
def manual_plan(aid: int, pk: int = 0, u=Depends(user)):
    """Return allowlisted READ-ONLY evidence plan for a control (JSON). Does not contact the device."""
    asset = _asset(u, aid, write=False)
    from .. import scanner
    from ..compliance.catalog import dry_run_plan, plan_for_control
    from fastapi.responses import JSONResponse
    vendor = scanner.device_vendor(dict(asset))
    if vendor not in ("paloalto", "fortinet"):
        return JSONResponse({"vendor": vendor, "plans": [], "note": "No Palo/Forti manual plan catalog for this vendor"})
    title = ""
    if pk:
        row = q("SELECT c.title FROM fw_controls c JOIN asset_frameworks x ON x.framework_id=c.framework_id WHERE x.asset_id=? AND c.id=?", (aid, pk), one=True)
        title = (row or {}).get("title") or ""
    plans = dry_run_plan(vendor, title) if title else dry_run_plan(vendor)
    return JSONResponse({"vendor": vendor, "asset_id": aid, "control_pk": pk or None, "title": title,
                         "plans": plans, "note": "Dry-run only — commands are allowlisted READ-ONLY and are not executed here. Human attestation still required; never treat missing evidence as Compliant."})

@router.post("/devices/{aid:int}/checklist/collect-evidence")
def collect_evidence(aid: int, plan_id: str = "", u=Depends(user)):
    """Execute allowlisted READ-ONLY evidence ops for a plan (or all evidence plans). Does not change control status."""
    require(u, *EDIT)
    asset = _asset(u, aid, write=True)
    from .. import scanner, agentless
    from ..compliance.collect import collect_plan, collect_all_evidence
    from fastapi.responses import JSONResponse
    vendor = scanner.device_vendor(dict(asset))
    if vendor not in ("paloalto", "fortinet"):
        return JSONResponse({"ok": False, "error": "vendor not Palo/Forti"}, 400)
    creds = q("SELECT * FROM device_creds WHERE asset_id=? AND enabled=1 AND method IN ('api','ssh')", (aid,))
    if not creds:
        return JSONResponse({"ok": False, "error": "no api/ssh credentials", "human_decision_required": True}, 400)
    d = creds[0]
    try: cr = agentless.dec(d["creds_enc"])
    except Exception as e: return JSONResponse({"ok": False, "error": f"cred decode: {type(e).__name__}"}, 400)
    if plan_id:
        results = collect_plan(vendor, plan_id, host=d["host"], port=d["port"] or (443 if d["method"]=="api" else 22),
                               method=d["method"], cr=cr, verify_tls=bool(d["verify_tls"]), timeout=12.0)
    else:
        results = collect_all_evidence(vendor, host=d["host"], port=d["port"] or (443 if d["method"]=="api" else 22),
                                       method=d["method"], cr=cr, verify_tls=bool(d["verify_tls"]), timeout=12.0)
    _attach_evidence_to_controls(aid, vendor, results, u["username"])
    out = [{k: r.sanitized()[k] for k in ("plan_id","op","channel","status","http_status","error","human_decision_required")} for r in results]
    audit(u, f"device checklist evidence collect asset #{aid} plan={plan_id or '*'}")
    return JSONResponse({"ok": True, "vendor": vendor, "results": out,
                         "note": "Evidence stored redacted. Control status unchanged — human attestation still required. Never treat missing/failed collection as Compliant."})

JINJA = {}


@router.post("/devices/{aid:int}/checklist/carry-forward")
def checklist_carry(aid: int, fw: int = Form(...), u=Depends(user)):
    """Apply prior reviews whose Rule_Ver + check digest still match the selected framework revision."""
    from .. import content
    require(u, "ISSO", "Admin", "Server", "Network")
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404)
    from . import tenancy as ten
    if not u.get("is_platform_admin"): ten.owned_write(u, a.get("org_id"))
    if not q("SELECT 1 FROM asset_frameworks WHERE asset_id=? AND framework_id=?", (aid, fw), one=True):
        raise HTTPException(400, "Framework not assigned to this device")
    carried, rereview, unmatched = content.apply_carried_reviews(aid, fw)
    audit(u, f"stig carry-forward asset #{aid} fw={fw}: carried={carried} rereview={rereview}")
    return go(f"/devices/{aid}/checklist?fw={fw}", f"Carry-forward: {carried} applied, {rereview} flagged for re-review, {unmatched} unmatched")


def audit_disa_stig_cat1_hygiene(max_scan_age_days: int = 90) -> dict:
    """DISA STIG CAT I Open Findings, Asset Baseline Coverage & Checklist Currency Auditor (DoDI 8500.01 / NIST CM-6)."""
    from datetime import datetime, timezone

    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    max_scan_age_days = max(7, min(int(max_scan_age_days or 90), 365))

    try:
        stig_fws = q("SELECT id, name FROM frameworks WHERE LOWER(COALESCE(kind,''))='stig'")
    except Exception:
        stig_fws = []
    try:
        open_cat1 = q(
            "SELECT f.id, f.asset_id, f.title, f.severity, f.last_seen, a.name AS asset_name "
            "FROM findings f LEFT JOIN assets a ON a.id=f.asset_id "
            "WHERE LOWER(COALESCE(f.status,'open')) IN ('open','fail','failed') "
            "AND (LOWER(COALESCE(f.severity,'')) IN ('cat i','cat1','critical') OR LOWER(COALESCE(f.title,'')) LIKE '%stig%')"
        )
    except Exception:
        open_cat1 = []
    try:
        assets = q("SELECT id, name, type FROM assets")
    except Exception:
        assets = []
    try:
        assigned = q("SELECT DISTINCT asset_id FROM asset_frameworks")
    except Exception:
        assigned = []

    assigned_ids = {r.get("asset_id") for r in assigned}
    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    for f in open_cat1:
        fid = f.get("id")
        aname = str(f.get("asset_name") or f"asset-{f.get('asset_id')}")
        sev = str(f.get("severity") or "").strip().lower()
        if sev in ("cat i", "cat1", "critical"):
            _add(
                "critical",
                "DISA STIG CAT I / NIST CM-6",
                "STIG_CAT1_OPEN_FINDING",
                f"finding:{fid}:{aname}",
                f"Open CAT I / Critical STIG finding #{fid} on '{aname}': {f.get('title')}.",
                "Remediate the CAT I STIG finding immediately or document an AO-approved mitigation waiver.",
            )
        ls = str(f.get("last_seen") or "").strip()
        if ls:
            try:
                dt = datetime.fromisoformat(ls.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                age = max(0, int((now_dt - dt).total_seconds() // 86400))
                if age > max_scan_age_days:
                    _add(
                        "high",
                        "DISA STIG / NIST CA-7",
                        "STIG_SCAN_STALE",
                        f"finding:{fid}:{aname}",
                        f"STIG finding #{fid} on '{aname}' was last scanned {age} days ago (limit {max_scan_age_days}d).",
                        "Re-run the STIG/SCAP benchmark scan to verify current host compliance state.",
                    )
            except Exception:
                pass

    if stig_fws and assets:
        for a in assets:
            if a.get("id") not in assigned_ids:
                _add(
                    "medium",
                    "DISA STIG / NIST CM-6",
                    "STIG_UNASSIGNED_ASSET",
                    f"asset:{a.get('id')}:{a.get('name')}",
                    f"Asset '{a.get('name')}' has no STIG/CIS hardening framework assigned.",
                    "Bind the applicable DISA STIG or CIS Benchmark checklist to the asset.",
                )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "DISA Security Technical Implementation Guides (STIG)",
            "DoDI 8500.01 / RMF CAT I Zero-Tolerance",
            "NIST SP 800-53 CM-6 / CA-7",
        ],
        "thresholds": {
            "max_scan_age_days": max_scan_age_days,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "stig_frameworks_loaded": len(stig_fws),
            "assets_audited": len(assets),
            "open_cat1_findings": sum(1 for f in findings if f["code"] == "STIG_CAT1_OPEN_FINDING"),
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _disa_stig_cat1_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# DISA STIG CAT I & Checklist Currency Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Scope:** stig_frameworks={s['stig_frameworks_loaded']}, assets={s['assets_audited']}, open_cat1={s['open_cat1_findings']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | DISA STIG / CM-6 | CLEAN | stigview | Zero open CAT I STIG findings, stale scans, or unassigned assets |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/disa-stig-cat1-audit")
def api_disa_stig_cat1_audit(request: Request, max_scan_age_days: int = 90, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_disa_stig_cat1_hygiene(max_scan_age_days=max_scan_age_days)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_disa_stig_cat1_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
