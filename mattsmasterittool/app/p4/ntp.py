"""Time / NTP: choose servers (default NIST, backup Google, plus custom), push them to chrony via the root helper
(install/server/mmit-ntp-apply, fired by mmit-ntp.path when data/ntp/desired.conf changes), show chrony sync status, and a /health page."""
import os, re, time, socket, struct, shutil, subprocess, datetime as dt
from fastapi import APIRouter, Request, Form, Depends
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go, setting, setset
router = APIRouter(); SCHEMA = ""; START = time.time()
DEF_P, DEF_B = "time.nist.gov", "time.google.com"
HOST = re.compile(r"^([A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*\.?|[0-9A-Fa-f:.]{2,45})$")
def migrate(): pass
def ntp_dir(): return os.environ.get("ITOPS_NTP_DIR") or os.path.join(os.path.dirname(os.path.abspath(os.environ.get("ITOPS_DB", "data/itops.db"))), "ntp")
def servers():
    custom = [h for h in re.split(r"[\s,]+", setting("ntp_custom", "")) if h]
    return [("primary", setting("ntp_primary", DEF_P))] + ([("backup", setting("ntp_backup", DEF_B))] if setting("ntp_backup", DEF_B) else []) + [("custom", h) for h in custom]

def write_desired():
    d = ntp_dir(); os.makedirs(d, exist_ok=True)
    body = "".join(f"{r} {h}\n" for r, h in servers()); tmp = os.path.join(d, ".desired.tmp")
    open(tmp, "w").write(body); os.replace(tmp, os.path.join(d, "desired.conf"))
    helper = os.environ.get("ITOPS_NTP_HELPER", "/usr/local/sbin/mmit-ntp-apply")   # path unit applies it anyway; sudo is the fallback
    if os.path.exists(helper) and shutil.which("sudo"):
        try: subprocess.run(["sudo", "-n", helper], timeout=20, capture_output=True)
        except Exception: pass
    return body

def sntp(host, timeout=2.0):
    """One SNTP query → (offset_ms, delay_ms, stratum) or error string. Used for 'Test' and when chrony isn't available."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            t0 = time.time(); s.sendto(b"\x23" + 47 * b"\0", (host, 123)); d, _ = s.recvfrom(512); t3 = time.time()
        st = d[1]; t1 = struct.unpack("!II", d[32:40]); t2 = struct.unpack("!II", d[40:48])
        f = lambda x: x[0] - 2208988800 + x[1] / 2**32
        off = ((f(t1) - t0) + (f(t2) - t3)) / 2; delay = (t3 - t0) - (f(t2) - f(t1))
        return {"offset_ms": round(off * 1000, 2), "delay_ms": round(delay * 1000, 1), "stratum": st}
    except Exception as e: return {"error": str(e) or e.__class__.__name__}

CONTAINER = os.environ.get("MMIT_CONTAINER") == "1"   # container install: the host's clock/NTP is authoritative; we only report skew

def chrony_status():
    exe = os.environ.get("ITOPS_CHRONYC") or shutil.which("chronyc")
    if not exe:
        if CONTAINER: return {"ok": False, "state": "host-managed (container)", "container": True, "sources": []}
        return {"ok": False, "state": "chrony not installed", "sources": []}
    try:
        # nosemgrep  (reviewed: argv list, no shell; exe is operator-set ITOPS_CHRONYC or PATH lookup; see docs/security/bandit-suppressions.md)
        t = subprocess.run([exe, "-n", "-c", "tracking"], capture_output=True, text=True, timeout=5)
        # nosemgrep  (reviewed: argv list, no shell; exe is operator-set ITOPS_CHRONYC or PATH lookup; see docs/security/bandit-suppressions.md)
        s = subprocess.run([exe, "-n", "-c", "sources"], capture_output=True, text=True, timeout=5)
    except Exception as e: return {"ok": False, "state": f"chronyc failed: {e}", "sources": []}
    if t.returncode != 0 or not t.stdout.strip(): return {"ok": False, "state": "chronyd not running", "detail": (t.stderr or "").strip()[:200], "sources": []}
    f = t.stdout.strip().split(",")
    src = []
    for line in s.stdout.strip().splitlines():
        p = line.split(",")
        if len(p) >= 10: src.append({"mode": p[0], "state": p[1], "name": p[2], "stratum": p[3], "poll": p[4], "reach": p[5], "last": p[6], "offset_ms": round(float(p[7]) * 1000, 3), "err_ms": round(float(p[9]) * 1000, 3)})
    synced = f[2] not in ("0", "16") and f[13].strip().lower() != "not synchronised" and any(x["state"] == "*" for x in src)
    off = float(f[4]) * 1000
    return {"ok": synced, "state": "synchronised" if synced else "not synchronised", "ref": f[1], "stratum": int(f[2]), "offset_ms": round(off, 3),
            "last_offset_ms": round(float(f[5]) * 1000, 3), "rms_ms": round(float(f[6]) * 1000, 3), "root_delay_ms": round(float(f[10]) * 1000, 2),
            "leap": f[13], "sources": src, "level": "green" if synced and abs(off) < 100 else "yellow" if synced else "red"}

_SNTP_CACHE = {"key": None, "ts": 0.0, "val": None}
_SNTP_TTL_SEC = 30.0

def _cached_sntp(host, fresh=False):
    if os.environ.get("ITOPS_NTP_OFFLINE"):
        return {"error": "offline"}
    now_m = time.monotonic()
    if not fresh and _SNTP_CACHE["key"] == host and _SNTP_CACHE["val"] is not None and (now_m - _SNTP_CACHE["ts"]) < _SNTP_TTL_SEC:
        return _SNTP_CACHE["val"]
    val = sntp(host)
    _SNTP_CACHE.update(key=host, ts=now_m, val=val)
    return val

def status_summary(fresh=False):
    c = chrony_status()
    if c.get("ref") is not None or c["ok"]: return c
    p = _cached_sntp(setting("ntp_primary", DEF_P), fresh=fresh)   # no chrony: at least measure skew (30s cached)
    if "offset_ms" in p: c.update(offset_ms=p["offset_ms"], level=("green" if c.get("container") and abs(p["offset_ms"]) < 100 else "yellow" if abs(p["offset_ms"]) < 1000 else "red"), probe=True)
    else: c["level"] = "yellow" if c.get("container") else "red"
    return c

def applied():
    try: return open(os.path.join(ntp_dir(), "applied.status")).read().strip()
    except Exception: return ""

@router.get("/settings/time")
def time_page(request: Request, msg: str = "", test: str = "", u=Depends(user)):
    require(u)
    tests = {h: sntp(h) for _, h in servers()} if test else {}
    return render(request, "ntp.html", u, sv=servers(), primary=setting("ntp_primary", DEF_P), backup=setting("ntp_backup", DEF_B),
                  custom=setting("ntp_custom", ""), st=status_summary(fresh=bool(test)), tests=tests, applied=applied(), desired=os.path.join(ntp_dir(), "desired.conf"), msg=msg)

@router.post("/settings/time")
def time_save(u=Depends(user), primary: str = Form(DEF_P), backup: str = Form(""), custom: str = Form(""), preset: str = Form("")):
    require(u)
    if preset == "default": primary, backup, custom = DEF_P, DEF_B, ""
    hosts = [primary.strip(), backup.strip()] + [h for h in re.split(r"[\s,]+", custom) if h]
    bad = [h for h in hosts if h and not HOST.match(h)]
    if not primary.strip() or bad: return go("/settings/time", "Invalid server name: " + (", ".join(bad) or "primary is required"))
    if len(hosts) > 12: return go("/settings/time", "At most 10 custom servers")
    setset("ntp_primary", primary.strip()); setset("ntp_backup", backup.strip()); setset("ntp_custom", " ".join(hosts[2:]))
    _SNTP_CACHE.update(key=None, ts=0.0, val=None)
    write_desired(); audit(u, "NTP servers set: " + ", ".join(h for h in hosts if h))
    if CONTAINER: return go("/settings/time", "Saved — running in a container: configure NTP on the Docker host; these servers are used for the skew probe")
    return go("/settings/time", "Saved — chrony is being reconfigured (takes a few seconds; reload to see sync status)")

@router.get("/health")
def health(request: Request, u=Depends(user)):
    chk = []
    try: r = q("PRAGMA quick_check", one=True); chk.append(("Database", "green" if list(r.values())[0] == "ok" else "red", f"quick_check {list(r.values())[0]}"))
    except Exception as e: chk.append(("Database", "red", str(e)))
    dbp = os.environ.get("ITOPS_DB", "data/itops.db")
    try:
        du = shutil.disk_usage(os.path.dirname(os.path.abspath(dbp))); pct = round(100 * du.used / du.total)
        chk.append(("Disk (data)", "red" if pct > 90 else "yellow" if pct > 80 else "green", f"{pct}% used · {du.free // 2**30} GB free · DB {os.path.getsize(dbp) // 2**20 if os.path.exists(dbp) else 0} MB"))
    except Exception as e: chk.append(("Disk (data)", "yellow", str(e)))
    n = status_summary()
    txt = n["state"] + (f" · {n.get('ref')} stratum {n.get('stratum')}" if n.get("ref") else "") + (f" · offset {n['offset_ms']} ms" if n.get("offset_ms") is not None else "") + (" (SNTP probe)" if n.get("probe") else "")
    chk.append(("Time sync (NTP)", n.get("level", "red"), txt))
    try: la = os.getloadavg(); chk.append(("Load average", "green" if la[0] < (os.cpu_count() or 1) * 2 else "yellow", " / ".join(f"{x:.2f}" for x in la)))
    except Exception: pass
    up = int(time.time() - START); chk.append(("App uptime", "green", f"{up // 86400}d {up % 86400 // 3600}h {up % 3600 // 60}m"))
    try: from . import MODULES as M; chk.append(("Modules", "green", ", ".join(M)))
    except Exception: pass
    return render(request, "health.html", u, chk=chk, ntp=n, overall="red" if any(c[1] == "red" for c in chk) else "yellow" if any(c[1] == "yellow" for c in chk) else "green")

def tick(): pass
JINJA = {}


def audit_ntp_time_sync(
    min_ntp_servers: int = 2,
) -> dict:
    """NIST SP 800-53 AU-8 / AU-8(1), PCI DSS 10.6 & SOC 2 CC7.2 Server NTP Time-Sync Redundancy & Chrony Integrity Auditor."""
    from datetime import datetime, timezone

    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    min_ntp_servers = max(1, min(int(min_ntp_servers or 2), 10))

    r_bak = q("SELECT v FROM settings WHERE k='ntp_backup'", one=True)
    backup_val = (r_bak["v"] if r_bak is not None and r_bak["v"] is not None else DEF_B).strip()
    configured = servers()
    hosts = [h for role, h in configured if h and not (role == "backup" and not backup_val)]
    unique_hosts = list(dict.fromkeys(hosts))
    invalid_hosts = [h for h in unique_hosts if not HOST.match(h)]
    backup_set = bool(backup_val)

    try:
        st = chrony_status()
    except Exception:
        st = {"ok": False, "state": "unavailable", "sources": []}

    chrony_ok = bool(st.get("ok"))
    is_container = bool(st.get("container")) or CONTAINER
    state_str = str(st.get("state") or "")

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

    if len(unique_hosts) < min_ntp_servers:
        _add(
            "high",
            "NIST AU-8 / AU-8(1)",
            "NTP_INSUFFICIENT_REDUNDANCY",
            "ntp:servers",
            f"Only {len(unique_hosts)} unique NTP upstream server(s) configured (minimum {min_ntp_servers} required for falseticker resilience).",
            "Configure at least two independent stratum-1/2 NTP sources (e.g. primary NIST + backup pool/internal stratum).",
        )

    if not backup_set:
        _add(
            "medium",
            "NIST AU-8 / PCI 10.6",
            "NTP_NO_BACKUP_SERVER",
            "settings:ntp_backup",
            "No backup NTP server is configured.",
            "Set a secondary NTP upstream server to maintain authoritative log timestamps during primary outage.",
        )

    for h in invalid_hosts:
        _add(
            "high",
            "NIST AU-8 / CM-6",
            "NTP_INVALID_SERVER_HOST",
            f"ntp:{h}",
            f"Configured NTP server '{h}' failed hostname/IP syntax validation.",
            "Correct or remove the malformed NTP server entry and reapply desired.conf.",
        )

    if not chrony_ok and not is_container and "not installed" not in state_str.lower():
        _add(
            "medium",
            "NIST AU-8(1) / SOC 2 CC7.2",
            "NTP_CHRONY_UNSYNCED",
            "chrony:daemon",
            f"Chrony time synchronization is not healthy (state='{state_str or 'unknown'}').",
            "Verify chronyd service status and UDP/123 egress to configured authoritative time sources.",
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
            "NIST SP 800-53 AU-8 / AU-8(1) (Time Stamps)",
            "PCI DSS Req 10.6 & SOC 2 CC7.2",
            "OMB M-21-31 Event Correlation Accuracy",
        ],
        "thresholds": {
            "min_ntp_servers": min_ntp_servers,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "configured_servers": len(unique_hosts),
            "backup_configured": backup_set,
            "invalid_servers": len(invalid_hosts),
            "chrony_ok": chrony_ok,
            "host_managed_container": is_container,
            "chrony_state": state_str,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _ntp_time_sync_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Server NTP Time-Sync Redundancy & Chrony Integrity Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **NTP:** configured_servers={s['configured_servers']}, backup={s['backup_configured']}, chrony_ok={s['chrony_ok']} ({s['chrony_state']})",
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
        lines.append("| clean | AU-8 / PCI 10.6 | CLEAN | ntp | Zero server NTP time-sync redundancy or chrony integrity findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/ntp-time-sync-audit")
def api_ntp_time_sync_audit(
    request: Request,
    min_ntp_servers: int = 2,
    format: str = "json",
):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_ntp_time_sync(min_ntp_servers=min_ntp_servers)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_ntp_time_sync_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
