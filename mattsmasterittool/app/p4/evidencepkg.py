"""Signed audit evidence package: one zip per customer, optional RMF system and period.

Contents (only what the requester may see; queries go through the tenant scope):
  rmf/        OSCAL 1.2.3 SSP, POA&M, assessment results (with schema check result) + eMASS workbooks (when a system is picked)
  stig/       CKLB per device and checklist; attestations.csv (signer, expiry)
  inventory/  devices.csv (no credentials), eos-edge.csv (BOD 26-02)
  change/     changes.csv, approvals-ledger.json (e-signs for these changes/attestations), verify.json, drift.csv, config-hashes.csv
              (version hashes only; no config text)
  vuln/       findings.csv (BOD 26-04 inputs and due dates)
  network/    network_patching_compliance.csv, network_upgrade_plans.csv (network-device firmware compliance and upgrade plans)
  audit/      audit-log.csv for the period + audit-verify.json
  manifest.json  every file with SHA-256 and size, generator (version, commit), scope, requester, created_utc
  manifest.sig   signature (base64) over manifest.json with the e-sign key: Ed25519, or ECDSA P-384/SHA-384 in FIPS mode (manifest signature.alg)
Building and every download go into the hash-chained audit log. /evidence-package/verify re-checks a returned zip."""
from __future__ import annotations
import base64, csv, datetime as dt, hashlib, io, json, os, re, zipfile
from fastapi import APIRouter, Request, Form, Depends, HTTPException, UploadFile, File
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse
from ..db import q, ex, now, conn, DATA_DIR
from ..main import user, require, render, audit
from ..main_p2 import go
from . import tenancy as ten

router = APIRouter()
ROLES = ("ISSO", "Auditor")
PDIR = os.path.join(DATA_DIR, "evidence-packages")
SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence_packages(id INTEGER PRIMARY KEY, org_id INTEGER, system_id INTEGER, period_from TEXT, period_to TEXT,
  requester TEXT, ts TEXT, fname TEXT, sha256 TEXT, manifest_sha256 TEXT, size INTEGER, files INTEGER, note TEXT);
"""

def migrate():
    with conn() as c: c.executescript(SCHEMA)
    ten._tables.clear()

def tick(): pass

def _csv(rows, cols):
    b = io.StringIO(); w = csv.writer(b); w.writerow(cols)
    for r in rows: w.writerow([r.get(c) if isinstance(r, dict) else r[i] for i, c in enumerate(cols)])
    return b.getvalue().encode()

def _j(o): return json.dumps(o, indent=1, default=str).encode()

def _slug(s): return re.sub(r"[^A-Za-z0-9_-]+", "_", s or "")[:40] or "x"

def sign(data: bytes, alg=None) -> str:
    from . import approvals
    return approvals.sign_bytes(data, alg)[1]

def sig_status(data: bytes, sig_b64: str, alg=None) -> str:
    """'ok' | 'bad' | 'unverifiable in FIPS mode' (an Ed25519 package checked on a FIPS host)."""
    from . import approvals
    return approvals.verify_bytes(data, sig_b64, alg)

def check_sig(data: bytes, sig_b64: str, alg=None) -> bool:
    return sig_status(data, sig_b64, alg) == "ok"

def build(u, org_id, system_id=None, since="", until="", include_artifacts=True, against=None):
    """Return (zip bytes, manifest dict). Raises HTTPException on scope problems."""
    from . import approvals, auditlog, bod2602, bod2604, grc
    from .. import content, meta
    org = q("SELECT id, name FROM orgs WHERE id=?", (org_id,), one=True)
    if not org: raise HTTPException(404, "Customer not found")
    if not u.get("is_platform_admin"): ten.require_org_access(u, org_id, write=False)
    files = {}
    s = None
    if system_id:
        s = q("SELECT * FROM grc_systems WHERE id=?", (system_id,), one=True)
        if not s: raise HTTPException(404, "System not found")
        if s.get("org_id") not in (None, org_id): raise HTTPException(400, "That system belongs to another customer")
        oscal = {}
        for name, fn in (("ssp", grc.oscal_ssp), ("poam", grc.oscal_poam), ("ar", grc.oscal_ar)):
            doc = fn(system_id); errs = grc.validate_oscal(doc); oscal[name] = {"valid": not errs, "errors": errs[:20]}
            files[f"rmf/{name}.oscal.json"] = _j(doc)
        files["rmf/oscal-check.json"] = _j({"oscal-version": grc.OSCAL_VERSION, "catalog": grc.catalog_label(), "models": oscal})
        files["rmf/emass/control-information.xlsx"] = grc.emass_controls(system_id)
        files["rmf/emass/poam.xlsx"] = grc.emass_poam(system_id)
    assets = q("""SELECT id, name, type, vendor, model, os_version, serial, ip, site, status, criticality, public_exposed, edge_device,
                  hw_eol_date, os_eol_date, is_virtual, last_seen FROM assets WHERE org_id=? AND COALESCE(demo,0)=0 ORDER BY name""", (org_id,))
    aids = {a["id"] for a in assets}
    files["inventory/devices.csv"] = _csv(assets, ["id", "name", "type", "vendor", "model", "os_version", "serial", "ip", "site", "status", "criticality",
                                                   "public_exposed", "edge_device", "hw_eol_date", "os_eol_date", "is_virtual", "last_seen"])
    edge = [r for r in bod2602.rows() if r["id"] in aids]
    files["inventory/eos-edge.csv"] = _csv([dict(r, plan_status=r["plan"].get("status") or "", plan_date=r["plan"].get("plan_date") or "") for r in edge],
                                           ["id", "name", "vendor", "model", "os_version", "edge_why", "on_list", "eos", "state", "deadline", "rule", "plan_status", "plan_date"])
    # checklists
    for a in assets:
        for f in q("SELECT f.id, f.name, f.kind FROM asset_frameworks x JOIN frameworks f ON f.id=x.framework_id WHERE x.asset_id=? AND f.kind IN ('stig','cis')", (a["id"],)):
            try: files[f"stig/{_slug(a['name'])}/{_slug(f['name'])}.cklb"] = content.export_cklb(a["id"], f["id"]).encode()
            except Exception as e: files[f"stig/{_slug(a['name'])}/{_slug(f['name'])}.error.txt"] = str(e)[:300].encode()
    att = [dict(r) for r in q("SELECT * FROM cis_attest WHERE asset_id IN (SELECT id FROM assets WHERE org_id=?) ORDER BY id", (org_id,))]
    files["stig/attestations.csv"] = _csv(att, ["id", "asset_id", "ctrl_id", "framework_key", "status", "state", "proposed_by", "proposed_ts",
                                               "decided_by", "decided_ts", "expires", "evidence_sha", "esign_id", "reason"])
    # change + config
    # Static SQL per (since, until) combination: index 0 = no period, 1 = since only, 2 = until only, 3 = both.
    pk = (1 if since else 0) + (2 if until else 0)
    pargs = [x for x in (since, (until + " 23:59:59") if until else "") if x]
    ch = q(("SELECT id, title, change_type, risk, requester, start, end, status, ticket_id FROM changes WHERE org_id=? AND COALESCE(demo,0)=0 ORDER BY id",
            "SELECT id, title, change_type, risk, requester, start, end, status, ticket_id FROM changes WHERE org_id=? AND COALESCE(demo,0)=0 AND start >= ? ORDER BY id",
            "SELECT id, title, change_type, risk, requester, start, end, status, ticket_id FROM changes WHERE org_id=? AND COALESCE(demo,0)=0 AND start <= ? ORDER BY id",
            "SELECT id, title, change_type, risk, requester, start, end, status, ticket_id FROM changes WHERE org_id=? AND COALESCE(demo,0)=0 AND start >= ? AND start <= ? ORDER BY id")[pk], (org_id, *pargs))
    files["change/changes.csv"] = _csv(ch, ["id", "title", "change_type", "risk", "requester", "start", "end", "status", "ticket_id"])
    refs = {("change", str(c["id"])) for c in ch} | {("cisattest", str(a["id"])) for a in att}
    try:
        from . import profiles
        pf, prefs = profiles.evidence_files(org_id); files.update(pf); refs |= prefs
    except Exception: pass
    try:   # B-26 / B-08: class and state of every control in scope
        from . import ctrlclass
        files["coverage/coverage.csv"] = _csv(ctrlclass.coverage_rows(org_id), ["framework", "control", "cls", "state", "reviewed"])
    except Exception as e: files["coverage/error.txt"] = f"coverage not built: {type(e).__name__}".encode()
    evc = {}
    try:   # evidence artifacts, custody chain and AI runs (B-09 / B-23 / B-26)
        from . import evidence as _ev
        _f, _r, evc = _ev.package_files(org_id, since, until, u["username"], include_artifacts, against); files.update(_f); refs |= _r
    except _ev.OscalError: raise
    except Exception as e: files["evidence/error.txt"] = f"evidence section not built: {type(e).__name__}".encode()
    led = [dict(r) for r in q("SELECT * FROM esign ORDER BY id") if (r["kind"], str(r["ref"])) in refs]
    files["change/approvals-ledger.json"] = _j({"public_key_pem": approvals.pubkey_pem().decode(), "records": led})
    v = approvals.verify(); files["change/verify.json"] = _j({"ledger_ok": v["ok"], "records_in_ledger": v["records"], "head": v["head"], "problems": v["problems"][:20]})
    dr = q(("SELECT d.id, d.asset_id, d.version_id, d.baseline_id, d.ts, d.added, d.removed, d.status, d.change_id, d.expected, d.who, d.resolved_ts, d.note FROM cfg_drift d WHERE d.asset_id IN (SELECT id FROM assets WHERE org_id=?) ORDER BY d.id",
            "SELECT d.id, d.asset_id, d.version_id, d.baseline_id, d.ts, d.added, d.removed, d.status, d.change_id, d.expected, d.who, d.resolved_ts, d.note FROM cfg_drift d WHERE d.asset_id IN (SELECT id FROM assets WHERE org_id=?) AND d.ts >= ? ORDER BY d.id",
            "SELECT d.id, d.asset_id, d.version_id, d.baseline_id, d.ts, d.added, d.removed, d.status, d.change_id, d.expected, d.who, d.resolved_ts, d.note FROM cfg_drift d WHERE d.asset_id IN (SELECT id FROM assets WHERE org_id=?) AND d.ts <= ? ORDER BY d.id",
            "SELECT d.id, d.asset_id, d.version_id, d.baseline_id, d.ts, d.added, d.removed, d.status, d.change_id, d.expected, d.who, d.resolved_ts, d.note FROM cfg_drift d WHERE d.asset_id IN (SELECT id FROM assets WHERE org_id=?) AND d.ts >= ? AND d.ts <= ? ORDER BY d.id")[pk], (org_id, *pargs))
    files["change/drift.csv"] = _csv(dr, ["id", "asset_id", "version_id", "baseline_id", "ts", "added", "removed", "status", "change_id", "expected", "who", "resolved_ts", "note"])
    cv = q(("SELECT id, asset_id, ts, sha, size, source, who, baseline, change_id FROM cfg_versions WHERE asset_id IN (SELECT id FROM assets WHERE org_id=?) ORDER BY id",
            "SELECT id, asset_id, ts, sha, size, source, who, baseline, change_id FROM cfg_versions WHERE asset_id IN (SELECT id FROM assets WHERE org_id=?) AND ts >= ? ORDER BY id",
            "SELECT id, asset_id, ts, sha, size, source, who, baseline, change_id FROM cfg_versions WHERE asset_id IN (SELECT id FROM assets WHERE org_id=?) AND ts <= ? ORDER BY id",
            "SELECT id, asset_id, ts, sha, size, source, who, baseline, change_id FROM cfg_versions WHERE asset_id IN (SELECT id FROM assets WHERE org_id=?) AND ts >= ? AND ts <= ? ORDER BY id")[pk], (org_id, *pargs))
    files["change/config-hashes.csv"] = _csv(cv, ["id", "asset_id", "ts", "sha", "size", "source", "who", "baseline", "change_id"])
    # network-device firmware / patching (org-scoped; versions, statuses and plan state only, never credentials)
    try:
        from . import netpatch
        npx = netpatch.org_snapshot(org_id)
    except Exception:
        npx = {"devices": [], "plans": []}
    files["network/network_patching_compliance.csv"] = _csv(npx["devices"], ["device", "vendor", "model", "current_version", "target_baseline", "status", "managing_panorama"])
    files["network/network_upgrade_plans.csv"] = _csv(npx["plans"],
                                                    ["plan_id", "device", "vendor", "current_version", "target_version", "status", "guardrail_status",
                                                     "linked_change", "created", "completed"])
    # vulns
    vr = bod2604.rows_for(u, org_id=org_id)
    files["vuln/findings.csv"] = _csv(vr, ["asset_id", "aname", "cve_id", "status", "public_exposed", "kev", "kev_added", "automatable", "tech_impact",
                                          "ssvc_src", "first_seen", "bod_due", "bod_rule", "overdue", "cvss"])
    # audit
    ar = [dict(r) for r in auditlog._rows(u, since=since, until=until, limit=50000)]
    files["audit/audit-log.csv"] = _csv(ar, ["id", "ts", "who", "event_type", "outcome", "src_ip", "target", "action", "prev_hash", "hash", "chain_v"])
    av = auditlog.verify(); files["audit/audit-verify.json"] = _j({k: av.get(k) for k in ("ok", "rows_checked", "pending", "first_bad_row", "missing_id", "anchors_ok", "anchors_bad")})
    b = meta.build_info()
    from . import approvals
    alg = approvals.active_alg()
    man = {"package": "MMIT audit evidence package", "format": 1, **evc,
           "generator": {"app": b.get("app_name"), "version": b.get("version"), "commit": b.get("git_commit")},
           "scope": {"customer_id": org_id, "customer": org["name"], "system_id": system_id, "system": (s or {}).get("name"), "from": since or None, "to": until or None},
           "requester": u["username"], "created_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "signature": {"alg": alg, "file": "manifest.sig", "public_key": "/approvals/pubkey.pem?alg=" + alg},
           "files": [{"path": p, "sha256": hashlib.sha256(d).hexdigest(), "size": len(d)} for p, d in sorted(files.items())]}
    mbytes = json.dumps(man, indent=1).encode()
    zb = io.BytesIO()
    with zipfile.ZipFile(zb, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", mbytes); z.writestr("manifest.sig", sign(mbytes, alg))
        z.writestr("README.txt", f"MMIT audit evidence package.\nCheck: manifest.sig is an {alg} signature (base64) over manifest.json; the public key is at /approvals/pubkey.pem?alg={alg}.\n"
                                 "Each file's SHA-256 is listed in manifest.json. Or upload the zip to /evidence-package/verify.\n"
                                 "Contents by folder: ai/, audit/, change/, evidence/, inventory/, network/, rmf/ (when a system is picked), stig/, vuln/.\n"
                                 "evidence/: collected artifacts with a JSON sidecar each (hash, collector, custody events), custody.jsonl (hash chain) and chain-check.json. ai/runs.json: AI-assisted controls and who approved them.\n"
                                 "network/network_patching_compliance.csv: network-device firmware compliance (device, vendor, model, current version, target baseline, status, managing Panorama).\n"
                                 "network/network_upgrade_plans.csv: network-device upgrade plans (plan ID, device, vendor, current/target version, status, guardrail status, linked change, created/completed).\n")
        for p, d in sorted(files.items()): z.writestr(p, d)
    return zb.getvalue(), man, hashlib.sha256(mbytes).hexdigest()

def verify_zip(data: bytes) -> dict:
    out = {"ok": False, "signature_ok": False, "files_checked": 0, "problems": []}
    try: z = zipfile.ZipFile(io.BytesIO(data))
    except Exception: out["problems"].append("not a zip file"); return out
    names = set(z.namelist())
    if "manifest.json" not in names or "manifest.sig" not in names: out["problems"].append("manifest.json or manifest.sig missing"); return out
    mb = z.read("manifest.json")
    try: man = json.loads(mb)
    except Exception: out["problems"].append("manifest.json is not valid JSON"); return out
    alg = ((man.get("signature") or {}).get("alg")) or "Ed25519"
    st = sig_status(mb, z.read("manifest.sig").decode().strip(), alg); out["signature_alg"] = alg; out["signature_status"] = st
    out["signature_ok"] = st == "ok"
    if st == "bad": out["problems"].append("manifest signature does not match this server's key")
    elif st != "ok": out["notes"] = [f"manifest signature ({alg}) is {st}: this host's crypto provider cannot check it. File hashes were still checked; check the signature on a non-FIPS host."]
    listed = set()
    for f in man.get("files", []):
        listed.add(f["path"])
        if f["path"] not in names: out["problems"].append(f"missing: {f['path']}"); continue
        if hashlib.sha256(z.read(f["path"])).hexdigest() != f["sha256"]: out["problems"].append(f"changed: {f['path']}")
        out["files_checked"] += 1
    try:
        from . import evidence as _ev; out["problems"] += _ev.verify_package(z, names)
    except Exception as e: out["problems"].append(f"evidence check error: {type(e).__name__}")
    extra = names - listed - {"manifest.json", "manifest.sig", "README.txt"}
    out["problems"] += [f"not in manifest: {n}" for n in sorted(extra)]
    out["scope"] = man.get("scope"); out["created_utc"] = man.get("created_utc"); out["requester"] = man.get("requester")
    out["manifest_sha256"] = hashlib.sha256(mb).hexdigest()
    out["ok"] = st in ("ok", "unverifiable in FIPS mode") and not out["problems"]
    return out

def _orgs(u):
    if u.get("is_platform_admin"): return q("SELECT id, name FROM orgs ORDER BY name")
    sc = ten.scope_for_user(u["username"]); ids = sorted((sc.get("allowed") or set()) if isinstance(sc, dict) else set())
    return [o for o in q("SELECT id, name FROM orgs ORDER BY name") if o["id"] in ids]

@router.get("/evidence-package", response_class=HTMLResponse)
def old_page(request: Request, msg: str = "", u=Depends(user)):
    """Compliance phase 2: the Audit package menu page became the Export auditor package button (Overview and Controls).
    Same ISSO/Auditor check first, then a clean redirect; the build, download, diff and verify routes stay where they are."""
    require(u, *ROLES)
    from fastapi.responses import RedirectResponse
    from urllib.parse import urlencode
    return RedirectResponse("/compliance/export" + ("?" + urlencode({"msg": msg}) if msg else ""), 303)

@router.get("/compliance/export", response_class=HTMLResponse)
def page(request: Request, msg: str = "", u=Depends(user)):
    """Export auditor package: ISSO and Auditor only."""
    require(u, *ROLES)
    orgs = _orgs(u); oids = {o["id"] for o in orgs}
    systems = [s for s in q("SELECT id, name, org_id FROM grc_systems WHERE kind='system' ORDER BY name") if s.get("org_id") is None or s["org_id"] in oids]
    pk = [p for p in q("SELECT * FROM evidence_packages ORDER BY id DESC LIMIT 100") if p["org_id"] in oids]
    return render(request, "evidence_pkg.html", u, orgs=orgs, systems=systems, pk=pk, msg=msg)

@router.post("/evidence-package/build")
def r_build(org_id: int = Form(...), system_id: str = Form(""), since: str = Form(""), until: str = Form(""), include_artifacts: str = Form(""), against: str = Form(""), u=Depends(user)):
    require(u, *ROLES)
    for d in (since, until):
        if d and not re.match(r"^\d{4}-\d{2}-\d{2}$", d): raise HTTPException(400, "Dates must be YYYY-MM-DD")
    sid = int(system_id) if system_id.isdigit() else None
    prev = None
    if against.strip().isdigit(): prev = _package_files(u, int(against), org_id)
    data, man, msha = build(u, org_id, sid, since, until, include_artifacts != "0", prev)
    os.makedirs(PDIR, exist_ok=True)
    zsha = hashlib.sha256(data).hexdigest()
    org = q("SELECT name FROM orgs WHERE id=?", (org_id,), one=True)
    fname = f"audit-package_{_slug(org['name'])}_{sid or 'all'}_{since or 'start'}_{until or dt.date.today().isoformat()}_{zsha[:8]}.zip"
    with open(os.path.join(PDIR, fname), "wb") as f: f.write(data)
    pid = ex("""INSERT INTO evidence_packages(org_id,system_id,period_from,period_to,requester,ts,fname,sha256,manifest_sha256,size,files)
                VALUES(?,?,?,?,?,?,?,?,?,?,?)""", (org_id, sid, since or None, until or None, u["username"], now(), fname, zsha, msha, len(data), len(man["files"])))
    audit(u, f"evidence package #{pid} built for customer {org_id} system {sid or '-'} {since or 'start'}..{until or 'today'}: {len(man['files'])} files, zip sha256 {zsha}")
    return go("/compliance/export", f"Package #{pid} ready. Zip SHA-256 {zsha}")

def _package_files(u, pid, org_id=None):
    p = q("SELECT * FROM evidence_packages WHERE id=?", (pid,), one=True)
    if not p: raise HTTPException(404)
    if not u.get("is_platform_admin"): ten.require_org_access(u, p["org_id"], write=False)
    if org_id is not None and p["org_id"] != org_id: raise HTTPException(400, "Packages for different customers cannot be compared")
    path = os.path.join(PDIR, p["fname"])
    if not os.path.realpath(path).startswith(os.path.realpath(PDIR) + os.sep) or not os.path.exists(path): raise HTTPException(404, "Package file is gone")
    data = open(path, "rb").read()
    if hashlib.sha256(data).hexdigest() != p["sha256"]: raise HTTPException(409, "The stored package changed since it was built")
    z = zipfile.ZipFile(io.BytesIO(data)); return {n: z.read(n) for n in z.namelist() if n.startswith(("evidence/artifacts/", "oscal/", "change/approvals-ledger"))}

@router.get("/evidence-package/{pid:int}/diff")
def r_diff(pid: int, against: int, u=Depends(user)):
    """What changed in package pid since the earlier package 'against' (same customer)."""
    require(u, *ROLES)
    p = q("SELECT * FROM evidence_packages WHERE id=?", (pid,), one=True)
    if not p: raise HTTPException(404)
    from . import evidence as _ev
    new = _package_files(u, pid); old = _package_files(u, against, p["org_id"])
    audit(u, f"evidence package #{pid} compared with #{against}")
    return JSONResponse({"package": pid, "against": against, **_ev.diff(_ev.summarize(old), _ev.summarize(new))})

@router.get("/evidence-package/{pid:int}/download")
def r_dl(pid: int, u=Depends(user)):
    require(u, *ROLES)
    p = q("SELECT * FROM evidence_packages WHERE id=?", (pid,), one=True)
    if not p: raise HTTPException(404)
    if not u.get("is_platform_admin"): ten.require_org_access(u, p["org_id"], write=False)
    path = os.path.join(PDIR, p["fname"])
    if not os.path.realpath(path).startswith(os.path.realpath(PDIR) + os.sep) or not os.path.exists(path): raise HTTPException(404, "Package file is gone")
    if hashlib.sha256(open(path, "rb").read()).hexdigest() != p["sha256"]: raise HTTPException(409, "The stored package changed since it was built")
    audit(u, f"evidence package #{pid} downloaded (sha256 {p['sha256']})")
    return FileResponse(path, filename=p["fname"], media_type="application/zip", headers={"X-Package-SHA256": p["sha256"]})

@router.post("/evidence-package/verify", response_class=HTMLResponse)
async def r_verify(request: Request, file: UploadFile = File(...), u=Depends(user)):
    require(u, *ROLES)
    from .. import security as sec
    data = await sec.read_upload_limited(file)
    res = verify_zip(data); res["zip_sha256"] = hashlib.sha256(data).hexdigest()
    known = q("SELECT id FROM evidence_packages WHERE sha256=?", (res["zip_sha256"],), one=True)
    res["known_package"] = known["id"] if known else None
    audit(u, f"evidence package verify: ok={res['ok']} sig={res['signature_ok']} files={res['files_checked']} problems={len(res['problems'])}")
    if "json" in (request.headers.get("accept") or ""):
        from fastapi.responses import JSONResponse; return JSONResponse(res)
    return render(request, "evidence_pkg_verify.html", u, r=res)


# ── Pillar 98: Signed Compliance Evidence Package & Chain-of-Custody Auditor ──

def audit_evidence_package_custody(*, top_n: int = 25) -> dict:
    """Audit evidence_packages for missing archive SHA-256, missing manifest SHA-256, empty packages, and stale >90d packages."""
    from datetime import datetime, timezone, timedelta
    now_dt = datetime.now(timezone.utc)
    stale_cut = (now_dt - timedelta(days=90)).isoformat()
    try:
        pkgs = [dict(r) for r in q("SELECT id, org_id, system_id, requester, ts, fname, sha256, manifest_sha256, size, files FROM evidence_packages ORDER BY id DESC LIMIT 500")]
    except Exception:
        pkgs = []
    missing_sha = [x for x in pkgs if not (x.get("sha256") or "").strip()]
    missing_msha = [x for x in pkgs if not (x.get("manifest_sha256") or "").strip()]
    empty_pkgs = [x for x in pkgs if int(x.get("files") or 0) <= 0 or int(x.get("size") or 0) <= 0]
    latest_ts = (pkgs[0].get("ts") or "") if pkgs else ""
    stale_pkg = bool(pkgs and latest_ts and latest_ts < stale_cut)
    findings = []
    for x in missing_sha[:top_n]:
        findings.append({
            "severity": "critical",
            "category": "evidence_package_missing_sha256",
            "package_id": x.get("id"),
            "detail": f"Evidence package #{x.get('id')} ({x.get('fname') or 'pkg'}) is missing an archive SHA-256 digest.",
        })
    for x in missing_msha[:top_n]:
        findings.append({
            "severity": "high",
            "category": "evidence_package_missing_manifest_sha256",
            "package_id": x.get("id"),
            "detail": f"Evidence package #{x.get('id')} ({x.get('fname') or 'pkg'}) is missing a manifest SHA-256 digest.",
        })
    for x in empty_pkgs[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "empty_evidence_package",
            "package_id": x.get("id"),
            "detail": f"Evidence package #{x.get('id')} has zero files or zero bytes.",
        })
    if stale_pkg:
        findings.append({
            "severity": "medium",
            "category": "stale_evidence_package",
            "detail": f"Latest compliance evidence package ({latest_ts}) is older than 90 days.",
        })
    score = 100
    score -= min(40, len(missing_sha) * 20)
    score -= min(30, len(missing_msha) * 15)
    score -= min(15, len(empty_pkgs) * 10)
    score -= 15 if stale_pkg else 0
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.evidence_package_custody.v1",
        "generated_at": now_dt.isoformat(),
        "score": score,
        "grade": grade,
        "summary": {
            "total_packages": len(pkgs),
            "missing_sha256": len(missing_sha),
            "missing_manifest_sha256": len(missing_msha),
            "empty_packages": len(empty_pkgs),
            "stale_packages": stale_pkg,
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/evidence-package-custody-audit")
def api_evidence_package_custody_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_evidence_package_custody(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Signed Compliance Evidence Package & Chain-of-Custody ({data['grade']} / {data['score']})",
            f"- Packages: {sm['total_packages']} | Missing SHA-256: {sm['missing_sha256']} | Missing Manifest SHA: {sm['missing_manifest_sha256']} | Empty: {sm['empty_packages']} | Stale (>90d): {sm['stale_packages']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
