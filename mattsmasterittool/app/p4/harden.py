import tempfile
"""Hardening push: apply (and revert) a small set of compliance fixes to firewalls, then re-check them.

Palo Alto has two paths, chosen from what the firewall reports about itself (app/p4/panos.py):
  * standalone firewall  -> set the values on the firewall itself, partial commit of only this run's admin changes
  * Panorama-managed     -> set the values in the firewall's Panorama template (highest-priority template of its stack),
                            partial commit on Panorama, then push that template stack to this one firewall only
  * Panorama itself      -> set on Panorama, partial commit
FortiGate: REST PUT of single system/global settings (applied immediately; no commit step).

Safety rules (enforced here, not in the UI):
  * a separate write credential (device credential method 'api_write'); the read-only monitoring key is never used to write
  * refuse when anyone holds a config/commit lock, when this admin already has uncommitted changes, when a managed
    firewall's template is out of sync (a push would carry someone else's committed-not-pushed changes), or when
    Panorama runs an older PAN-OS than the firewall
  * take config + commit locks for the run and always release them
  * every value is read before it is changed; revert restores exactly those values (or deletes what did not exist)
  * fixes never touch management interface / permitted-IP / routing settings
"""
import json, re, time, html, xml.etree.ElementTree as ET
from ..safe_xml import safe_fromstring
import httpx
from fastapi import APIRouter, Request, Form, HTTPException, Depends
from fastapi.responses import HTMLResponse
from ..db import q, ex, now

SCHEMA = """CREATE TABLE IF NOT EXISTS harden_runs(id INTEGER PRIMARY KEY, asset_id INTEGER, target_asset_id INTEGER, vendor TEXT, mode TEXT,
  action TEXT, fixes TEXT, snapshot TEXT, status TEXT, log TEXT, verify TEXT, change_id INTEGER, revert_of INTEGER, who TEXT, ts TEXT, finished TEXT);"""
router = APIRouter()
LOCK_COMMENT = "MMIT hardening run"
DEFAULT_BANNER = "Authorized use only. Activity on this system is monitored and recorded."
_transport = None          # tests inject httpx.MockTransport
SLEEP = time.sleep         # tests replace
JOB_WAIT = 600

# ---------------- fix catalog ----------------
# Palo Alto: (scope, parent xpath relative to the scope root, leaf, value). scope 'dev' = devices/entry/<rel>, 'mgt' = mgt-config/<rel>
PAN_FIXES = {
    "pan-idle-timeout": {"title": "Management idle timeout 10 minutes", "rules": ["PAN-04"],
                         "steps": [("dev", "deviceconfig/setting/management", "idle-timeout", "10")]},
    "pan-login-banner": {"title": "Login banner", "rules": ["PAN-03"], "params": {"banner": DEFAULT_BANNER},
                         "steps": [("dev", "deviceconfig/system", "login-banner", "{banner}")]},
    "pan-password-complexity": {"title": "Minimum password complexity (length 15 under STIG, upper/lower/number/special, history 24)",
                                "rules": ["PAN-08", "PAN-11", "PAN-12", "PAN-13", "PAN-14", "PAN-15", "PAN-16"],
                                "params": {"pw_min_len": "15"},
                                "steps": [("mgt", "password-complexity", k, v) for k, v in (("enabled", "yes"), ("minimum-length", "{pw_min_len}"),
                                          ("minimum-uppercase-letters", "1"), ("minimum-lowercase-letters", "1"), ("minimum-numeric-letters", "1"),
                                          ("minimum-special-characters", "1"), ("password-history-count", "24"))]},
    "pan-ntp": {"title": "Primary and secondary NTP servers (two servers; STIG finding if only one)", "rules": ["PAN-06"], "params": {"ntp": "", "ntp2": ""},
                "steps": [("dev", "deviceconfig/system/ntp-servers/primary-ntp-server", "ntp-server-address", "{ntp}"),
                          ("dev", "deviceconfig/system/ntp-servers/secondary-ntp-server", "ntp-server-address", "{ntp2}")]},
}
# FortiGate: system/global field -> value
FGT_FIXES = {
    "fgt-admintimeout": {"title": "Admin idle timeout 10 minutes", "rules": ["FGT-03"], "steps": [("system/global", "admintimeout", 10)]},
    "fgt-admin-lockout": {"title": "Admin lockout after 3 failures for 900 seconds", "rules": ["FGT-08"], "steps": [("system/global", "admin-lockout-threshold", 3), ("system/global", "admin-lockout-duration", 900)]},
}
FIXES = {"paloalto": PAN_FIXES, "fortinet": FGT_FIXES}


def pan_xpath(scope, rel, template=None):
    dev = "/config/devices/entry[@name='localhost.localdomain']"
    if template:
        root = f"{dev}/template/entry[@name='{template}']/config"
        return f"{root}/devices/entry[@name='localhost.localdomain']/{rel}" if scope == "dev" else f"{root}/mgt-config/{rel}"
    return f"{dev}/{rel}" if scope == "dev" else f"/config/mgt-config/{rel}"


class Refused(Exception):
    """A safety check stopped the run before any change."""


# ---------------- PAN-OS XML API client ----------------
class Pan:
    def __init__(self, host, key, verify=False, port=None):
        self.base = f"https://{host}:{port or 443}/api/"; self.key = key; self.verify = verify; self.vsys = None

    def _call(self, params):
        with httpx.Client(verify=self.verify, timeout=60, **({"transport": _transport} if _transport else {})) as c:
            r = c.post(self.base, data=params, headers={"X-PAN-KEY": self.key})
        r.raise_for_status()
        try: x = safe_fromstring(r.text)
        except ET.ParseError: raise RuntimeError(f"not a PAN-OS XML response (HTTP {r.status_code})")
        return x

    def _params(self, cmd):
        """Firewall lock commands need a vsys (live PA-440 11.1): `show config-locks/commit-locks` take it inside the command
        (`<show><config-locks><vsys>vsys1</vsys></config-locks></show>`), `request config-lock/commit-lock add|remove` take
        it as the `vsys` request parameter."""
        if not self.vsys or "lock" not in cmd: return {"type": "op", "cmd": cmd}
        if cmd.startswith("<show>"): return {"type": "op", "cmd": re.sub(r"(<(?:config-locks|commit-locks)>)", rf"\1<vsys>{self.vsys}</vsys>", cmd, count=1)}
        return {"type": "op", "cmd": cmd, "vsys": self.vsys}

    def op(self, cmd, check=True):
        x = self._call(self._params(cmd))
        if x.get("status") != "success" and not self.vsys and "vsys not provided" in _msg(x).lower():
            self.vsys = "vsys1"
            x = self._call(self._params(cmd))
        if check and x.get("status") != "success": raise RuntimeError(_msg(x))
        return x

    def get(self, xpath):
        x = self._call({"type": "config", "action": "get", "xpath": xpath})
        if x.get("status") != "success": raise RuntimeError(_msg(x))
        return x

    def write(self, action, xpath, element=None):
        p = {"type": "config", "action": action, "xpath": xpath}
        if element is not None: p["element"] = element
        x = self._call(p)
        if x.get("status") != "success": raise RuntimeError(f"{action} {xpath}: {_msg(x)}")
        return x

    def commit(self, cmd, action=None):
        x = self._call({"type": "commit", "cmd": cmd, **({"action": action} if action else {})})
        if x.get("status") != "success": raise RuntimeError(_msg(x))
        job = x.findtext(".//job")
        if not job:   # "There are no changes to commit."
            return None, _msg(x)
        return job, ""

    def wait(self, job, log):
        t0 = time.time()
        while time.time() - t0 < JOB_WAIT:
            j = self.op(f"<show><jobs><id>{job}</id></jobs></show>").find(".//job")
            st = (j.findtext("status") or "") if j is not None else ""
            if st == "FIN":
                res = j.findtext("result") or ""
                det = " ".join(t.strip() for t in j.find("details").itertext() if t.strip())[:400] if j.find("details") is not None else ""
                devs = [(d.findtext("serial-no") or d.findtext("devicename") or "", d.findtext("result") or "") for d in j.iter("entry") if d.findtext("result")]
                log(f"job {job} {j.findtext('type') or ''}: {res} {det}" + (f" devices={devs}" if devs else ""))
                if res != "OK" or any(r not in ("OK", "") for _, r in devs): raise RuntimeError(f"job {job} result {res} {det[:200]}")
                return res
            SLEEP(3)
        raise RuntimeError(f"job {job} did not finish in {JOB_WAIT}s")


def _msg(x):
    return " ".join(t.strip() for t in x.itertext() if t.strip())[:300] or x.get("status", "?")


def _xml_text(s): return html.escape(str(s), quote=False)


# ---------------- PAN-OS run ----------------
def _locks(pan):
    c = pan.op("<show><config-locks></config-locks></show>"); m = pan.op("<show><commit-locks></commit-locks></show>")
    return [(e.get("name"), "config") for e in c.iter("entry") if e.get("name")] + [(e.get("name"), "commit") for e in m.iter("entry") if e.get("name")]


def _take_locks(pan, log):
    """-> admin name of this credential (read back from the lock it took)."""
    held = _locks(pan)
    if held: raise Refused(f"locked by another session: {held} — nothing changed")
    for kind in ("config-lock", "commit-lock"):
        cmd = f"<request><{kind}><add><comment>{LOCK_COMMENT}</comment></add></{kind}></request>"
        pan.op(cmd); log(f"{kind} taken")
    mine = [n for n, k in _locks(pan) if k == "config"]
    if len(mine) != 1: raise RuntimeError(f"could not identify this credential's admin from the lock ({mine})")
    return mine[0]


def _release(pan, log):
    for kind in ("commit-lock", "config-lock"):
        try: pan.op(f"<request><{kind}><remove></remove></{kind}></request>"); log(f"{kind} released")
        except Exception as e:
            if re.search(r"(?i)not currently (held|locked)", str(e)): log(f"{kind} already released (a successful commit releases it)")
            else: log(f"{kind} release: {type(e).__name__}: {str(e)[:120]}")


def _own_pending(pan, admin):
    """True when this admin already has uncommitted changes (another worker on the same account) -> refuse."""
    x = pan.op(f"<show><config><list><change-summary><partial><admin><member>{_xml_text(admin)}</member></admin></partial></change-summary></list></config></show>", check=False)
    if x.get("status") != "success": raise Refused("cannot list this admin's pending changes on this PAN-OS version — refusing a commit that might include them")
    return any(True for _ in x.iter("entry")) or bool((x.findtext(".//summary") or "").strip())


def _ver(s):
    m = re.search(r"(\d+)\.(\d+)\.(\d+)(?:-h(\d+))?", s or "")
    return tuple(int(g or 0) for g in m.groups()) if m else None


def pan_managed_target(pano, serial):
    """-> dict(stack, templates, template, in_sync, fw_version, connected) for this firewall serial on this Panorama."""
    dev = pano.op("<show><devices><connected></connected></devices></show>")
    ent = next((e for e in dev.iter("entry") if e.findtext("serial") == serial), None)
    if ent is None: raise Refused(f"firewall {serial} is not a connected device on this Panorama")
    status = {c.tag: (c.text or "").strip() for c in ent if (c.text or "").strip()}
    # template sync lives in `show templates` (per template / stack -> devices), not in `show devices connected` (live 11.1.13)
    sync = ""
    try:
        for t in pano.op("<show><templates></templates></show>").iter("entry"):
            d = next((e for e in t.findall("devices/entry") if e.findtext("serial") == serial), None)
            if d is not None and d.findtext("template-status"): sync = d.findtext("template-status").strip(); break
    except RuntimeError: pass
    status_fields = {"template-status": sync or "unknown"}
    base = "/config/devices/entry[@name='localhost.localdomain']"
    stacks = pano.get(f"{base}/template-stack")
    stack = next((e for e in stacks.iter("entry") if any(d.get("name") == serial for d in e.findall("devices/entry"))), None)
    if stack is not None:
        tpls = [m.text for m in stack.findall("templates/member") if m.text]
        return dict(stack=stack.get("name"), templates=tpls, template=tpls[0] if tpls else None, sync=sync, fw_version=status.get("sw-version"), connected=status.get("connected"), status_fields=status_fields)
    t = pano.get(f"{base}/template")
    tpl = next((e for e in t.iter("entry") if any(d.get("name") == serial for d in e.findall("devices/entry"))), None)
    if tpl is None: raise Refused(f"firewall {serial} has no template or template stack on Panorama — nothing to push to")
    return dict(stack=None, templates=[tpl.get("name")], template=tpl.get("name"), sync=sync, fw_version=status.get("sw-version"), connected=status.get("connected"), status_fields=status_fields)


def ntp_pair(params):
    """Two NTP servers from the form: 'ntp' may hold "primary, secondary" (comma or space separated), or 'ntp2' the second."""
    p = dict(params or {})
    first = str(p.get("ntp") or "").replace(",", " ").split()
    second = str(p.get("ntp2") or "").replace(",", " ").split()
    servers = first + second
    return servers


def _render_steps(fix_ids, params):
    steps = []
    for fid in fix_ids:
        f = PAN_FIXES[fid]; p = dict(f.get("params", {})); p.update({k: v for k, v in (params or {}).items() if v})
        for scope, rel, leaf, val in f["steps"]:
            steps.append(dict(fix=fid, scope=scope, rel=rel, leaf=leaf, value=val.format(**p)))
    return steps


def pan_apply(write, fix_ids=None, params=None, mode="standalone", template=None, push=None, snapshot=None, log=print, refused_before_write=None):
    """write: Pan for the device that holds the config (firewall itself, or Panorama). push: dict(stack/template, serial)
    for managed firewalls. snapshot given -> revert to it. Returns snapshot of prior values."""
    admin = _take_locks(write, log)
    try:
        if refused_before_write: raise Refused(refused_before_write)
        if _own_pending(write, admin): raise Refused(f"admin {admin} already has uncommitted changes on this device — nothing changed")
        if snapshot is None:
            steps = _render_steps(fix_ids, params); snap = []
            for s in steps:
                xp = pan_xpath(s["scope"], f"{s['rel']}/{s['leaf']}", template)
                cur = write.get(xp).find(f".//{s['leaf']}")
                s["prev"] = cur.text if cur is not None else None; s["existed"] = cur is not None
                if s["existed"] and (s["prev"] or "") == str(s["value"]): log(f"{s['rel']}/{s['leaf']} already {_short(s['prev'])!r} — no change"); continue
                snap.append(s)
            if not snap:
                log("already compliant — nothing written, no commit"); return snap
            for s in snap:
                write.write("set", pan_xpath(s["scope"], s["rel"], template), f"<{s['leaf']}>{_xml_text(s['value'])}</{s['leaf']}>")
                log(f"set {s['rel']}/{s['leaf']} (was {'unset' if not s['existed'] else repr(_short(s['prev']))})")
        else:
            snap = snapshot
            if not snap:
                log("the run changed nothing — nothing to revert"); return snap
            for s in reversed(snap):
                xp = pan_xpath(s["scope"], f"{s['rel']}/{s['leaf']}", template)
                if s["existed"]: write.write("edit", xp, f"<{s['leaf']}>{_xml_text(s['prev'] or '')}</{s['leaf']}>"); log(f"restored {s['rel']}/{s['leaf']}")
                else: write.write("delete", xp); log(f"removed {s['rel']}/{s['leaf']} (did not exist before)")
        job, why = write.commit(f"<commit><partial><admin><member>{_xml_text(admin)}</member></admin></partial></commit>")
        if job: write.wait(job, log)
        else: log(f"commit: {why}")
        if push:
            what = f"<template-stack><name>{_xml_text(push['stack'])}</name>" if push.get("stack") else f"<template><name>{_xml_text(push['template'])}</name>"
            tag = "template-stack" if push.get("stack") else "template"
            pj, why = write.commit(f"<commit-all>{what}<device><member>{_xml_text(push['serial'])}</member></device></{tag}></commit-all>", action="all")
            if pj: write.wait(pj, log)
            else: log(f"push: {why}")
        return snap
    finally:
        _release(write, log)


def _short(s): return (s or "")[:40] + ("…" if s and len(s) > 40 else "")


# ---------------- FortiGate run ----------------
def fgt_apply(host, key, fix_ids=None, snapshot=None, verify=False, port=None, log=print, params=None):
    base = f"https://{host}:{port or 443}/api/v2/cmdb/"; h = {"Authorization": f"Bearer {key}"}
    with httpx.Client(verify=verify, timeout=30, **({"transport": _transport} if _transport else {})) as c:
        def get(path, field):
            r = c.get(base + path, headers=h, params={"format": field})
            if r.status_code in (401, 403):
                raise Refused(f"FortiGate refused the write API key (HTTP {r.status_code}) — check the API user's trusted hosts include the MMIT server and its admin profile allows write")
            r.raise_for_status()
            return (r.json().get("results") or {}).get(field)
        def put(path, field, val):
            r = c.put(base + path, headers=h, json={field: val})
            if r.status_code >= 400 or (r.json() or {}).get("status") != "success": raise RuntimeError(f"PUT {path} {field}: HTTP {r.status_code} {r.text[:160]}")
        if snapshot is None:
            snap = []
            p_ov = dict(params or {})
            for fid in fix_ids:
                for path, field, val in FGT_FIXES[fid]["steps"]:
                    if fid == "fgt-admin-lockout" and field == "admin-lockout-threshold" and p_ov.get("lockout_attempts"):
                        val = int(p_ov["lockout_attempts"])
                    elif fid == "fgt-admin-lockout" and field == "admin-lockout-duration" and p_ov.get("lockout_seconds"):
                        val = int(p_ov["lockout_seconds"])
                    prev = get(path, field)
                    if str(prev) == str(val): log(f"{path} {field} already {val} — no change"); continue
                    snap.append(dict(fix=fid, path=path, field=field, value=val, prev=prev))
            if not snap: log("already compliant — nothing written")
            for s in snap: put(s["path"], s["field"], s["value"]); log(f"set {s['path']} {s['field']}={s['value']} (was {s['prev']})")
            return snap
        for s in reversed(snapshot): put(s["path"], s["field"], s["prev"]); log(f"restored {s['path']} {s['field']}={s['prev']}")
        return snapshot


# ---------------- orchestration ----------------
def _dc(aid, method):
    from ..cloud import dec
    d = q("SELECT * FROM device_creds WHERE asset_id=? AND method=? AND enabled=1", (aid, method), one=True)
    return (dict(d), dec(d["creds_enc"]) or {}) if d else (None, {})


def detect(asset):
    """Read-only: -> dict(vendor, mode, serial, version, panorama_asset, why)."""
    from .. import scanner
    from . import panos
    v = scanner.device_vendor(asset)
    if v == "fortinet": return dict(vendor=v, mode="standalone")
    if v != "paloalto": return dict(vendor=v, mode=None, why="hardening push supports Palo Alto and FortiGate")
    d, cr = _dc(asset["id"], "api")
    if not d: return dict(vendor=v, mode=None, why="no read-only API device credential (Monitoring) to identify the firewall")
    ro = Pan(d["host"], cr.get("api_key") or cr.get("key"), bool(d["verify_tls"]), d["port"])
    info = ET.tostring(ro.op(panos.OPS["info"]), encoding="unicode")
    ps = ET.tostring(ro.op(panos.OPS["panorama_status"], check=False), encoding="unicode")
    mode = panos.mode_from(info, ps)
    x = safe_fromstring(info)
    out = dict(vendor=v, mode=mode, serial=x.findtext(".//system/serial"), version=x.findtext(".//system/sw-version"))
    if mode == "managed":
        ip = (re.search(r"Panorama Server 1\s*:\s*(\S+)", safe_fromstring(ps).findtext(".//result") or "") or [None, None])[1]
        pa = q("SELECT * FROM assets WHERE ip=? AND (model LIKE '%anorama%' OR name LIKE '%anorama%')", (ip,), one=True) if ip else None
        if not pa: pa = q("SELECT a.* FROM assets a JOIN device_creds d ON d.asset_id=a.id AND d.method='api_write' WHERE a.model LIKE '%anorama%'", one=True)
        out.update(panorama_ip=ip, panorama_asset=dict(pa) if pa else None)
        if not pa: out["why"] = f"managed by Panorama {ip or '?'} which is not in the CMDB — add it with a write credential"
    return out


def run(asset_id, fix_ids, who, params=None, change_id=None, revert_of=None):
    a = dict(q("SELECT * FROM assets WHERE id=?", (asset_id,), one=True))
    lines = []
    def log(m): lines.append(f"{time.strftime('%H:%M:%S')} {m}")
    rid = ex("INSERT INTO harden_runs(asset_id,vendor,action,fixes,status,who,ts,change_id,revert_of) VALUES(?,?,?,?,?,?,?,?,?)",
             (asset_id, None, "revert" if revert_of else "apply", json.dumps(fix_ids or []), "Running", who, now(), change_id, revert_of))
    det, snap, target_id, status, verify = {}, None, None, "Failed", {}
    try:
        det = detect(a); log(f"detected {det.get('vendor')} mode={det.get('mode')} serial={det.get('serial') or '-'} version={det.get('version') or '-'}")
        if not det.get("mode"): raise Refused(det.get("why") or "unsupported")
        prev = None; ntp_refusal = None
        params = dict(params or {})
        if not revert_of:
            from ..compliance import banner_check as _bc
            from ..compliance.evaluate import _resolve_profile_context, _pget
            _pctx = _resolve_profile_context(asset_id=asset_id)
            _pid = _pctx["id"] if _pctx else None
            if "pan-login-banner" in (fix_ids or []) and not (params.get("banner") or "").strip():
                bref = str(_pget(_pctx, "login_banner_text_ref", "") or "")
                params["banner"] = _bc.default_banner_for_profile(_pid, bref, DEFAULT_BANNER)
            if "pan-password-complexity" in (fix_ids or []) and not params.get("pw_min_len"):
                params["pw_min_len"] = str(int(_pget(_pctx, "password_min_length", 15)))
            if "fgt-admin-lockout" in (fix_ids or []):
                params.setdefault("lockout_attempts", int(_pget(_pctx, "lockout_attempts", 3)))
                params.setdefault("lockout_seconds", int(_pget(_pctx, "lockout_seconds", 900)))
        if not revert_of and "pan-ntp" in (fix_ids or []):
            servers = ntp_pair(params)
            if not servers:
                row_ntp = q("SELECT v FROM settings WHERE k IN ('profile_ntp_servers','ntp_servers') AND TRIM(COALESCE(v,''))!='' ORDER BY CASE k WHEN 'profile_ntp_servers' THEN 0 ELSE 1 END LIMIT 1", one=True)
                if row_ntp and row_ntp["v"]:
                    servers = ntp_pair({"ntp": row_ntp["v"]})
            if len(servers) != 2 or servers[0] == servers[1]:
                ntp_refusal = "the NTP fix needs two different NTP servers (primary and secondary); the STIG counts a single NTP server as a finding. Enter both, for example 'ntp1.example, ntp2.example'. Nothing changed"
            else:
                params = dict(params, ntp=servers[0], ntp2=servers[1])
        if revert_of:
            pr = q("SELECT * FROM harden_runs WHERE id=? AND asset_id=?", (revert_of, asset_id), one=True)
            if not pr or pr["status"] not in ("Applied", "Applied (verify open)"): raise Refused("only an applied run can be reverted")
            if q("SELECT id FROM harden_runs WHERE revert_of=? AND status='Reverted'", (revert_of,), one=True): raise Refused("that run was already reverted")
            prev = json.loads(pr["snapshot"]); fix_ids = json.loads(pr["fixes"])
        if det["vendor"] == "fortinet":
            target_id = asset_id; d, cr = _dc(asset_id, "api_write")
            if not d: raise Refused("no write API credential (device credential 'api_write') on this FortiGate")
            snap = fgt_apply(d["host"], cr.get("api_key"), fix_ids, prev, bool(d["verify_tls"]), d["port"], log, params)
        else:
            push, template = None, None
            if det["mode"] == "managed":
                pa = det.get("panorama_asset") or {}
                target_id = pa.get("id")
                d, cr = _dc(target_id, "api_write") if target_id else (None, {})
                if not d: raise Refused(det.get("why") or "no write API credential on the managing Panorama")
                pano = Pan(d["host"], cr.get("api_key"), bool(d["verify_tls"]), d["port"])
                pver = (pano.op("<show><system><info></info></system></show>").findtext(".//sw-version"))
                if _ver(pver) and _ver(det.get("version")) and _ver(pver) < _ver(det["version"]):
                    raise Refused(f"Panorama {pver} is older than the firewall {det['version']} — Panorama must be equal or newer")
                tgt = pan_managed_target(pano, det["serial"])
                log(f"Panorama {pver}: stack={tgt['stack']} templates={tgt['templates']} -> writing template {tgt['template']}; template status={tgt['sync'] or 'unknown'}")
                if not re.search(r"(?i)^in sync$", tgt["sync"] or ""):
                    raise Refused(f"template status is '{tgt['sync'] or 'unknown'}' — pushing could also deliver other committed-but-not-pushed changes; it must be In Sync first")
                if prev and prev and prev[0].get("template") and prev[0]["template"] != tgt["template"]:
                    raise Refused("template assignment changed since the run — revert manually")
                template = tgt["template"]; push = dict(stack=tgt["stack"], template=tgt["template"], serial=det["serial"]); w = pano
            else:
                target_id = asset_id; d, cr = _dc(asset_id, "api_write")
                if not d: raise Refused("no write API credential (device credential 'api_write') on this device")
                w = Pan(d["host"], cr.get("api_key"), bool(d["verify_tls"]), d["port"])
            snap = pan_apply(w, fix_ids, params, det["mode"], template, push, prev, log, ntp_refusal)
            for s in snap: s["template"] = template
        status = "Reverted" if revert_of else "Applied"
        verify = recheck(a, fix_ids, det.get("vendor"), log)
        if not revert_of and any(r != "MATCH" for r in verify.values()): status = "Applied (verify open)"
    except Refused as e: log(f"REFUSED: {e}"); status = "Refused"
    except Exception as e: log(f"FAILED: {type(e).__name__}: {str(e)[:300]}")
    ex("UPDATE harden_runs SET target_asset_id=?, vendor=?, mode=?, snapshot=?, status=?, log=?, verify=?, finished=? WHERE id=?",
       (target_id, det.get("vendor"), det.get("mode"), json.dumps(snap) if snap is not None else None, status, "\n".join(lines), json.dumps(verify), now(), rid))
    return rid


def recheck(a, fix_ids, vendor, log):
    """Pull the device's config read-only (effective-running for managed PAN) and evaluate the rules the fixes target."""
    from .. import scanner
    from ..compliance.evaluate import evaluate_vendor_config
    class J:
        id = 0; dir = tempfile.gettempdir()
        def log(self, m): log(m.strip())
    rules = [r for f in fix_ids for r in FIXES[vendor][f]["rules"]]
    try:
        cfg = scanner.fetch_config(J(), a, vendor)
        res = {r.id: r.result for r in evaluate_vendor_config(vendor, cfg or "", asset_id=a["id"]) if r.id in rules}
    except Exception as e:
        log(f"verify failed: {type(e).__name__}: {str(e)[:120]}"); return {}
    log("verify: " + ", ".join(f"{k}={v}" for k, v in sorted(res.items())))
    return res


# ---------------- routes ----------------
from ..main import user, render, audit
from ..main_p2 import go


def _is_junos(a):
    """Junos asset: its Config-backup target says juniper, or the CMDB vendor/model/name does. (scanner.device_vendor is left alone: other pages key on it.)"""
    from . import netcfg
    t = q("SELECT vendor FROM cfg_targets WHERE asset_id=?", (a["id"],), one=True)
    return (t["vendor"] if t else "") == "juniper" or netcfg.guess_vendor(dict(a)) == "juniper"


def junos_report(aid):
    """Juniper Junos: read-only check of the newest stored configuration backup (set-form). Nothing is sent to the device and MMIT never
    applies the suggested commands. -> {results, summary, script, version_id, ts} or None when there is no backup yet."""
    from . import junos_harden as J, netcfg
    v = netcfg.latest(aid)
    if not v: return None
    from . import profiles
    lim, prof = profiles.param(aid, "junos_idle_max_min", J.MAX_IDLE_MINUTES)
    if prof == "baseline":
        lim2, prof2 = profiles.param(aid, "admin_idle_timeout_minutes", J.MAX_IDLE_MINUTES)
        if prof2 != "baseline":
            lim, prof = lim2, prof2
    bref, _ = profiles.param(aid, "login_banner_text_ref", "")
    res = J.assess(v["body"], lim, prof, banner_ref=str(bref or ""))
    return {"results": res, "summary": J.summary(res), "script": J.fix_script(res), "version_id": v["id"], "ts": v["ts"]}


def _asset_guard(u, aid, write=True):
    from .netcfg import _asset_guard as g   # lazy: netcfg imports main, which registers this module (cycle when a CLI imports netcfg first)
    return g(u, aid, write)


@router.get("/harden/{aid:int}", response_class=HTMLResponse)
def harden_page(request: Request, aid: int, msg: str = "", u=Depends(user)):
    a = _asset_guard(u, aid, write=False)
    from .. import scanner
    v = scanner.device_vendor(dict(a)) or ("juniper" if _is_junos(a) else None)
    runs = [dict(r) for r in q("SELECT * FROM harden_runs WHERE asset_id=? ORDER BY id DESC LIMIT 20", (aid,))]
    jun = junos_report(aid) if v == "juniper" else None
    return render(request, "harden.html", u, a=a, vendor=v, fixes=FIXES.get(v, {}), runs=runs, msg=msg, jun=jun,
                  has_write=bool(q("SELECT 1 FROM device_creds WHERE asset_id=? AND method='api_write'", (aid,), one=True)))


@router.post("/harden/{aid:int}/run")
def harden_run(request: Request, aid: int, u=Depends(user), fixes: list[str] = Form([]), banner: str = Form(""), ntp: str = Form(""), ntp2: str = Form(""),
               change_id: str = Form(""), confirm: str = Form("")):
    from . import fwretrieve
    fwretrieve._same_origin(request)
    a = _asset_guard(u, aid, write=True)
    from .. import scanner
    v = scanner.device_vendor(dict(a)); fixes = [f for f in fixes if f in FIXES.get(v, {})]
    if not fixes: return go(f"/harden/{aid}", "Pick at least one fix")
    if confirm != "yes": return go(f"/harden/{aid}", "Confirm that this changes the device configuration")
    rid = run(aid, fixes, u["username"], {"banner": banner.strip(), "ntp": ntp.strip(), "ntp2": ntp2.strip()}, int(change_id) if change_id.isdigit() else None)
    r = q("SELECT status FROM harden_runs WHERE id=?", (rid,), one=True)
    audit(u, f"hardening run #{rid} on asset #{aid}: {','.join(fixes)} -> {r['status']}")
    return go(f"/harden/{aid}", f"Run #{rid}: {r['status']}")


@router.post("/harden/{aid:int}/revert/{rid:int}")
def harden_revert(request: Request, aid: int, rid: int, u=Depends(user), confirm: str = Form("")):
    from . import fwretrieve
    fwretrieve._same_origin(request)
    _asset_guard(u, aid, write=True)
    if confirm != "yes": return go(f"/harden/{aid}", "Confirm the revert")
    nid = run(aid, None, u["username"], revert_of=rid)
    r = q("SELECT status FROM harden_runs WHERE id=?", (nid,), one=True)
    audit(u, f"hardening revert #{nid} of run #{rid} on asset #{aid} -> {r['status']}")
    return go(f"/harden/{aid}", f"Revert run #{nid}: {r['status']}")


@router.post("/harden/{aid:int}/writecred")
def harden_writecred(request: Request, aid: int, u=Depends(user), api_key: str = Form(""), clear: str = Form("")):
    """Store / remove the write API credential (method api_write) for this device. The key is encrypted and never shown."""
    from . import fwretrieve
    from .. import agentless, scanner
    fwretrieve._same_origin(request)
    a = _asset_guard(u, aid, write=True)
    if clear == "yes":
        ex("DELETE FROM device_creds WHERE asset_id=? AND method='api_write'", (aid,)); audit(u, f"hardening write credential removed for asset #{aid}")
        return go(f"/harden/{aid}", "Write credential removed")
    if len(api_key.strip()) < 8: return go(f"/harden/{aid}", "Paste the write API key / token")
    v = scanner.device_vendor(dict(a)) or ""
    ro = q("SELECT host, port, verify_tls FROM device_creds WHERE asset_id=? AND method='api'", (aid,), one=True)
    agentless.save(aid, v, "api_write", (ro and ro["host"]) or a["ip"], (ro and ro["port"]) or 443, {"api_key": api_key.strip()}, bool(ro and ro["verify_tls"]))
    audit(u, f"hardening write credential saved for asset #{aid}")
    return go(f"/harden/{aid}", "Write credential saved (encrypted; never shown)")


# ── Pillar 145: OS Hardening Run Execution & Remediation Hygiene ──────────────

def audit_os_hardening_run(*, top_n: int = 25) -> dict:
    """Audit harden_runs for failed hardening runs, live apply runs missing a rollback snapshot, and live apply runs missing a linked change_id."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        rows = [dict(r) for r in q("SELECT id, asset_id, vendor, mode, action, snapshot, status, change_id FROM harden_runs ORDER BY id DESC LIMIT 500")]
    except Exception:
        rows = []
    failed = [r for r in rows if (r.get("status") or "").lower() in ("failed", "error", "aborted")]
    apply_runs = [r for r in rows if (r.get("mode") or "").lower() in ("apply", "enforce", "remediate")]
    no_snap = [r for r in apply_runs if not (r.get("snapshot") or "").strip()]
    no_chg = [r for r in apply_runs if r.get("change_id") is None]
    findings = []
    for r in failed[:top_n]:
        findings.append({
            "severity": "high",
            "category": "hardening_run_failed",
            "run_id": r.get("id"),
            "detail": f"OS hardening run #{r.get('id')} ({r.get('vendor')}, asset #{r.get('asset_id')}) ended with status '{r.get('status')}'.",
        })
    for r in no_snap[:top_n]:
        findings.append({
            "severity": "high",
            "category": "hardening_apply_missing_snapshot",
            "run_id": r.get("id"),
            "detail": f"Live hardening apply run #{r.get('id')} on asset #{r.get('asset_id')} has no pre-change rollback snapshot.",
        })
    for r in no_chg[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "hardening_apply_missing_change_ticket",
            "run_id": r.get("id"),
            "detail": f"Live hardening apply run #{r.get('id')} on asset #{r.get('asset_id')} has no linked change_id.",
        })
    score = 100
    score -= min(40, len(failed) * 15)
    score -= min(35, len(no_snap) * 15)
    score -= min(25, len(no_chg) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.os_hardening_run.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_runs": len(rows),
            "failed_runs": len(failed),
            "apply_missing_snapshot": len(no_snap),
            "apply_missing_change_id": len(no_chg),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/os-hardening-run-audit")
def api_os_hardening_run_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_os_hardening_run(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# OS Hardening Run Execution & Remediation Hygiene ({data['grade']} / {data['score']})",
            f"- Runs: {sm['total_runs']} | Failed: {sm['failed_runs']} | Missing Snapshot: {sm['apply_missing_snapshot']} | Missing Change ID: {sm['apply_missing_change_id']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
