"""Authenticated (credentialed) vulnerability scanning.
* Collectors: SSH (paramiko; dpkg / rpm / apk inventory + /etc/os-release, host keys pinned on first use) and WinRM (pywinrm; installed
  programs from the Uninstall registry keys + OS build). Credentials are Fernet-encrypted and never shown again.
* Scale: targets are scanned in a thread pool (vs_workers), and (ecosystem, package, version) tuples are de-duplicated across all hosts
  before they're matched, with a 24 h cache, so 1,000 identical Ubuntu hosts cost one lookup per distinct package.
* Matching: OSV.dev /v1/querybatch (online) or an imported OSV JSON/zip feed (offline / air-gapped, matched locally with dpkg / rpm /
  apk version ordering), plus custom product rules (CSV) for Windows / third-party software.
* Prioritization: CVSS base score (computed from the vector), EPSS probability + percentile from FIRST (api.first.org, or an imported
  epss_scores CSV) and CISA KEV (cves.kev, kept by the existing KEV sync). P1 = KEV, or CVSS>=9 and EPSS>=0.1; P2 = EPSS>=0.1, or
  CVSS>=7 and EPSS>=0.01; P3 = CVSS>=4; P4 = rest. risk = CVSS x (1 + 10 x EPSS) + 50 if KEV.
Findings are linked into asset_cves (confidence 'scanner') so CVE, POA&M and report pages see them."""
import json, re, io, csv, gzip, zipfile, time, threading, hashlib, datetime as dt
from concurrent.futures import ThreadPoolExecutor
import httpx
from fastapi import APIRouter, Request, Form, Depends, UploadFile, File, HTTPException
from .. import security as sec
from fastapi.responses import Response, JSONResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go, setting, setset
from .. import cloud
router = APIRouter()
ROLES = ("Server", "ISSO")
SCHEMA = """
CREATE TABLE IF NOT EXISTS vs_creds(id INTEGER PRIMARY KEY, name TEXT, kind TEXT, username TEXT, secret_enc TEXT, port INTEGER, created TEXT);
CREATE TABLE IF NOT EXISTS vs_targets(id INTEGER PRIMARY KEY, asset_id INTEGER, host TEXT, cred_id INTEGER, enabled INTEGER DEFAULT 1,
  os TEXT, ecosystem TEXT, last_scan TEXT, last_status TEXT, pkg_count INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS vs_hostkeys(host TEXT PRIMARY KEY, keytype TEXT, fp TEXT, first_seen TEXT);
CREATE TABLE IF NOT EXISTS vs_pkgs(target_id INTEGER, name TEXT, version TEXT, ecosystem TEXT, PRIMARY KEY(target_id, name, version));
CREATE TABLE IF NOT EXISTS vs_osvcache(ecosystem TEXT, name TEXT, version TEXT, ids TEXT, ts REAL, PRIMARY KEY(ecosystem, name, version));
CREATE TABLE IF NOT EXISTS vs_vuln(id TEXT PRIMARY KEY, cves TEXT, vector TEXT, cvss REAL, summary TEXT, fixed TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS vs_feed(vuln_id TEXT, ecosystem TEXT, name TEXT, introduced TEXT, fixed TEXT);
CREATE INDEX IF NOT EXISTS vs_feed_i ON vs_feed(ecosystem, name);
CREATE TABLE IF NOT EXISTS vs_rules(id INTEGER PRIMARY KEY, product_re TEXT, fixed TEXT, cve TEXT, cvss REAL, summary TEXT);
CREATE TABLE IF NOT EXISTS vs_epss(cve TEXT PRIMARY KEY, epss REAL, pct REAL, ts REAL);
CREATE TABLE IF NOT EXISTS vs_findings(id INTEGER PRIMARY KEY, target_id INTEGER, asset_id INTEGER, cve TEXT, vuln_id TEXT, pkg TEXT,
  installed TEXT, fixed TEXT, cvss REAL, epss REAL, epss_pct REAL, kev INTEGER DEFAULT 0, priority TEXT, risk REAL, status TEXT DEFAULT 'Open',
  first_seen TEXT, last_seen TEXT, UNIQUE(target_id, cve, pkg));
CREATE TABLE IF NOT EXISTS vs_runs(id INTEGER PRIMARY KEY, started TEXT, finished TEXT, who TEXT, targets INTEGER, ok INTEGER, failed INTEGER,
  lookups INTEGER, findings INTEGER, note TEXT);
"""
def migrate():
    from .. import db
    with db.conn() as c:
        if "org_id" not in {r[1] for r in c.execute("PRAGMA table_info(vs_runs)").fetchall()}: c.execute("ALTER TABLE vs_runs ADD COLUMN org_id INTEGER")
LOCK = threading.Lock()
def cfg(k, d=""): return setting("vs_" + k, d)

# ---------------- version ordering ----------------
def _dpkg_part(a, b):
    def order(c): return 0 if c.isdigit() else (ord(c) if c.isalpha() else (-1 if c == "~" else ord(c) + 256))
    while a or b:
        na = re.match(r"[^\d]*", a).group(); nb = re.match(r"[^\d]*", b).group()
        for i in range(max(len(na), len(nb))):
            x = order(na[i]) if i < len(na) else 0; y = order(nb[i]) if i < len(nb) else 0
            if i >= len(na) and i < len(nb) and nb[i] == "~": x = 0
            if x != y: return (x > y) - (x < y)
        a, b = a[len(na):], b[len(nb):]
        da = re.match(r"\d*", a).group(); db_ = re.match(r"\d*", b).group()
        x, y = int(da or 0), int(db_ or 0)
        if x != y: return (x > y) - (x < y)
        a, b = a[len(da):], b[len(db_):]
    return 0
def dpkg_cmp(a, b):
    def split(v):
        e, _, r = v.partition(":") if ":" in v else ("0", "", v)
        u, _, rev = r.rpartition("-") if "-" in r else (r, "", "0")
        return int(e or 0), u, rev
    ea, ua, ra = split(a); eb, ub, rb = split(b)
    if ea != eb: return (ea > eb) - (ea < eb)
    return _dpkg_part(ua, ub) or _dpkg_part(ra, rb)
def rpm_cmp(a, b):
    def seg(v): return re.findall(r"\d+|[a-zA-Z]+|~", v)
    def epoch(v): return (int(v.split(":")[0]), v.split(":", 1)[1]) if re.match(r"^\d+:", v) else (0, v)
    ea, a = epoch(a); eb, b = epoch(b)
    if ea != eb: return (ea > eb) - (ea < eb)
    sa, sb = seg(a), seg(b)
    for x, y in zip(sa, sb):
        if x == y: continue
        if x == "~" or y == "~": return -1 if x == "~" else 1
        if x.isdigit() and y.isdigit(): return (int(x) > int(y)) - (int(x) < int(y))
        if x.isdigit() != y.isdigit(): return 1 if x.isdigit() else -1
        return (x > y) - (x < y)
    if len(sa) == len(sb): return 0
    longer = sa if len(sa) > len(sb) else sb; nxt = longer[min(len(sa), len(sb))]
    r = -1 if nxt == "~" else 1
    return r if len(sa) > len(sb) else -r
def generic_cmp(a, b):
    pa = [int(x) if x.isdigit() else x for x in re.findall(r"\d+|[a-zA-Z]+", a or "")]; pb = [int(x) if x.isdigit() else x for x in re.findall(r"\d+|[a-zA-Z]+", b or "")]
    for x, y in zip(pa, pb):
        if x != y:
            if type(x) != type(y): return 1 if isinstance(x, int) else -1
            return (x > y) - (x < y)
    return (len(pa) > len(pb)) - (len(pa) < len(pb))
def vcmp(eco, a, b):
    e = (eco or "").split(":")[0]
    if e in ("Debian", "Ubuntu"): return dpkg_cmp(a, b)
    if e in ("Rocky Linux", "AlmaLinux", "Red Hat", "openSUSE", "SUSE", "RPM"): return rpm_cmp(a, b)
    return generic_cmp(a, b)

# ---------------- scoring ----------------
def cvss_score(vector):
    if not vector: return None
    try:
        if vector.startswith("CVSS:4"):
            from cvss import CVSS4; return float(CVSS4(vector).base_score)
        if vector.startswith("CVSS:3"):
            from cvss import CVSS3; return float(CVSS3(vector).scores()[0])
        from cvss import CVSS2; return float(CVSS2(vector).scores()[0])
    except Exception: return None
def prioritize(cvss, epss, kev):
    c, e = cvss or 0.0, epss or 0.0
    p = "P1" if kev or (c >= 9 and e >= 0.1) else "P2" if e >= 0.1 or (c >= 7 and e >= 0.01) else "P3" if c >= 4 else "P4"
    return p, round(c * (1 + 10 * e) + (50 if kev else 0), 2)

# ---------------- collectors ----------------
def ecosystem(osr):
    i, v = osr.get("ID", "").lower(), osr.get("VERSION_ID", "")
    if i == "debian": return "Debian:" + v.split(".")[0]
    if i == "ubuntu":
        lts = v.endswith(".04") and int(v.split(".")[0]) % 2 == 0
        return f"Ubuntu:{v}" + (":LTS" if lts else "")
    if i == "rocky": return "Rocky Linux:" + v.split(".")[0]
    if i == "almalinux": return "AlmaLinux:" + v.split(".")[0]
    if i == "alpine": return "Alpine:v" + ".".join(v.split(".")[:2])
    if i in ("rhel", "centos", "ol", "fedora", "amzn"): return "RPM:" + i
    return i or "unknown"
LINUX_CMD = ("cat /etc/os-release; echo ===MMIT===; (dpkg-query -W -f '${source:Package}\\t${Version}\\t${Package}\\n' 2>/dev/null "
             "|| rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{NAME}\\n' 2>/dev/null || apk info -v 2>/dev/null)")
# RPM distros (Fedora, RHEL, CentOS, Rocky, Alma, Oracle, Amazon): the vendor's own security advisories from dnf
# (dnf5 'advisory', dnf4 'updateinfo'). Read-only, no root needed; lists only fixes for packages that are installed.
RPM_ADV_CMD = ("; if ! command -v dpkg-query >/dev/null 2>&1 && command -v dnf >/dev/null 2>&1; then echo ===ADVLIST===; "
               "(dnf -q advisory list --available --security 2>/dev/null || dnf -q updateinfo list --available --security 2>/dev/null); "
               "echo ===ADVINFO===; (dnf -q advisory info --available --security 2>/dev/null || dnf -q updateinfo info --available --security 2>/dev/null); fi")
LINUX_CMD = LINUX_CMD + RPM_ADV_CMD
# About page: operating systems the credentialed scanner understands, and where its CVE data comes from (alphabetical)
SCAN_OS = sorted(["AlmaLinux (OSV + dnf advisories)", "Alpine (OSV)", "Amazon Linux (dnf advisories)", "CentOS Stream (dnf advisories)",
                  "Debian (OSV)", "Fedora (dnf advisories)", "Oracle Linux (dnf advisories)", "Red Hat Enterprise Linux (dnf advisories)",
                  "Rocky Linux (OSV + dnf advisories)", "Ubuntu (OSV)", "Windows (installed programs + OS build)"], key=str.lower)
RPM_SEV_CVSS = {"critical": 9.0, "important": 7.5, "moderate": 5.0, "low": 3.0}   # vendor severity -> score used for priority when no CVSS
class Collected(tuple):
    """(os name, ecosystem, packages) plus .adv: vendor advisory hits [(adv_id, severity, pkg, fixed_version, [cves], title)]."""
    adv = ()
def _nevra(s):
    s = re.sub(r"\.(x86_64|aarch64|i686|noarch|ppc64le|s390x|src)$", "", s.strip())
    parts = s.rsplit("-", 2)
    if len(parts) < 3: return None, None
    v = parts[1] + "-" + parts[2]
    return parts[0], v.split(":", 1)[1] if ":" in v else v
def parse_advisories(lst, info):
    """dnf5 'advisory list' / dnf4 'updateinfo list' rows + 'info' blocks -> [(adv, severity, pkg, fixed, cves, title)]."""
    cves, titles = {}, {}
    cur = None
    for l in info.splitlines():
        m = re.match(r"\s*(Name|Update ID)\s*:\s*(\S+)", l)
        if m: cur = m.group(2); cves.setdefault(cur, set()); continue
        if cur:
            cves[cur] |= set(CVE_RE.findall(l))
            t = re.match(r"\s*Title\s*:\s*(.+)", l)
            if t and cur not in titles: titles[cur] = t.group(1).strip()
    out = []
    for l in lst.splitlines():
        f = l.split()
        if len(f) < 3 or f[0] in ("Name", "Last") or not re.match(r"[A-Z][A-Za-z0-9]*-\d{4}[:-]", f[0]): continue
        sev = next((x.split("/")[0] for x in f[1:] if x.split("/")[0].lower() in RPM_SEV_CVSS or x.split("/")[0].lower() == "none"), "")
        nv = next((x for x in reversed(f[1:]) if re.search(r"-\d[^-]*-[^-]+$", x) and not re.match(r"\d{4}-\d\d-\d\d$", x)), None)
        if not nv: continue
        n, v = _nevra(nv)
        if n: out.append((f[0], sev, n, v, sorted(cves.get(f[0], ())), titles.get(f[0], "")))
    return out
def parse_linux(out):
    out, _, adv = out.partition("===ADVLIST===")
    adv_list, _, adv_info = adv.partition("===ADVINFO===")
    head, _, body = out.partition("===MMIT===")
    osr = {k: v.strip().strip('"') for k, _, v in (l.partition("=") for l in head.splitlines()) if k}
    eco = ecosystem(osr); pk = set()
    for l in body.splitlines():
        f = l.split("\t")
        if len(f) >= 2: pk.add((f[0].split(" ")[0], f[1].replace("0:", "", 1) if eco.startswith(("RPM", "Rocky", "Alma")) and f[1].startswith("0:") else f[1]))
        elif eco.startswith("Alpine") and l.strip():
            m = re.match(r"(.+)-(\d[^-]*-r\d+)$", l.strip())
            if m: pk.add((m.group(1), m.group(2)))
    r = Collected((osr.get("PRETTY_NAME", eco), eco, sorted(pk)))
    r.adv = parse_advisories(adv_list, adv_info) if adv_list.strip() else ()
    return r
def ssh_collect(host, port, username, secret):
    import paramiko
    c = paramiko.SSHClient()
    class Pin(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, client, hostname, key):
            fp = hashlib.sha256(key.asbytes()).hexdigest(); row = q("SELECT * FROM vs_hostkeys WHERE host=?", (f"{host}:{port}",), one=True)
            if row and row["fp"] != fp: raise paramiko.SSHException(f"host key changed for {host} (pinned {row['fp'][:16]}…, got {fp[:16]}…)")
            if not row: ex("INSERT INTO vs_hostkeys VALUES(?,?,?,?)", (f"{host}:{port}", key.get_name(), fp, now()))
    c.set_missing_host_key_policy(Pin())
    kw = dict(hostname=host, port=port or 22, username=username, timeout=int(cfg("timeout", "20")), allow_agent=False, look_for_keys=False)
    if secret.get("key"):
        kw["pkey"] = load_pkey(paramiko, secret["key"], secret.get("passphrase"))
    else: kw["password"] = secret.get("password")
    c.connect(**kw)
    try:
        from ..ssh_exec import exec_validated_ssh
        _, o, _ = exec_validated_ssh(c, LINUX_CMD, timeout=int(cfg("timeout", "20")) * 6)
        return parse_linux(o.read().decode("utf-8", "replace"))
    finally: c.close()
WIN_PS = ("$o=Get-CimInstance Win32_OperatingSystem; $u=(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion').UBR;"
          "Write-Output (\"OS`t\"+$o.Caption+\"`t\"+$o.Version+'.'+$u);"
          "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*,HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* "
          "-ErrorAction SilentlyContinue | ?{$_.DisplayName} | %{ Write-Output ($_.DisplayName+\"`t\"+$_.DisplayVersion) }")
def parse_windows(out):
    osn, pk = "Windows", set()
    for l in out.splitlines():
        f = l.rstrip("\r").split("\t")
        if f[0] == "OS" and len(f) >= 3: osn = f[1].strip(); pk.add(("Windows OS", f[2].strip()))
        elif len(f) >= 2 and f[0].strip(): pk.add((f[0].strip(), f[1].strip()))
    return osn, "Windows", sorted(pk)
def winrm_collect(host, port, username, secret):
    import winrm
    s = winrm.Session(f"https://{host}:{port or 5986}/wsman" if (port or 5986) == 5986 else f"http://{host}:{port}/wsman", auth=(username, secret.get("password")),
                      transport=cfg("winrm_transport", "ntlm"), server_cert_validation="validate" if cfg("winrm_verify", "on") == "on" else "ignore")
    r = s.run_ps(WIN_PS)
    if r.status_code: raise RuntimeError(r.std_err.decode("utf-8", "replace")[:300])
    return parse_windows(r.std_out.decode("utf-8", "replace"))
COLLECT = {"ssh": ssh_collect, "winrm": winrm_collect}   # tests may replace entries

# ---------------- matching ----------------
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
def _vuln_detail(vid, http):
    row = q("SELECT * FROM vs_vuln WHERE id=?", (vid,), one=True)
    if row and time.time() - (row["ts"] or 0) < 86400: return row
    r = http.get(cfg("osv_url", "https://api.osv.dev") + "/v1/vulns/" + vid); r.raise_for_status(); d = r.json()
    cves = sorted(set(CVE_RE.findall(" ".join([vid] + d.get("aliases", []) + d.get("upstream", []) + d.get("related", [])[:0]))))
    vec = next((s["score"] for t in ("CVSS_V4", "CVSS_V3", "CVSS_V2") for s in d.get("severity", []) if s.get("type") == t), "")
    fixed = {}
    for a in d.get("affected", []):
        for rg in a.get("ranges", []):
            for e in rg.get("events", []):
                if "fixed" in e: fixed[a.get("package", {}).get("ecosystem", "") + "|" + a.get("package", {}).get("name", "")] = e["fixed"]
    ex("INSERT OR REPLACE INTO vs_vuln VALUES(?,?,?,?,?,?,?)", (vid, json.dumps(cves), vec, cvss_score(vec), (d.get("summary") or d.get("details") or "")[:300], json.dumps(fixed), time.time()))
    return q("SELECT * FROM vs_vuln WHERE id=?", (vid,), one=True)
def match_online(tuples):
    """tuples: set of (eco, name, version). Returns {(eco,name,ver): [vuln ids]} and number of remote lookups."""
    out, todo = {}, []
    for t in tuples:
        c = q("SELECT ids, ts FROM vs_osvcache WHERE ecosystem=? AND name=? AND version=?", t, one=True)
        if c and time.time() - c["ts"] < 86400: out[t] = json.loads(c["ids"])
        else: todo.append(t)
    with httpx.Client(timeout=60) as http:
        for i in range(0, len(todo), 1000):
            chunk = todo[i:i + 1000]
            r = http.post(cfg("osv_url", "https://api.osv.dev") + "/v1/querybatch", json={"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]})
            r.raise_for_status()
            for t, res in zip(chunk, r.json().get("results", [])):
                ids = [v["id"] for v in (res or {}).get("vulns", [])]; out[t] = ids
                ex("INSERT OR REPLACE INTO vs_osvcache VALUES(?,?,?,?,?)", (*t, json.dumps(ids), time.time()))
        need = {v for ids in out.values() for v in ids}
        for vid in need: _vuln_detail(vid, http)
    return out, len(todo)
def match_offline(tuples):
    out = {}
    for e, n, v in tuples:
        ids = []
        for f in q("SELECT * FROM vs_feed WHERE ecosystem=? AND name=?", (e, n)):
            if (not f["introduced"] or f["introduced"] == "0" or vcmp(e, v, f["introduced"]) >= 0) and (not f["fixed"] or vcmp(e, v, f["fixed"]) < 0): ids.append(f["vuln_id"])
        out[(e, n, v)] = ids
    return out, 0
def import_osv(raw, name=""):
    docs = []
    if name.endswith(".zip") or raw[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(raw)) as z: docs = [json.loads(z.read(n)) for n in z.namelist() if n.endswith(".json")]
    else:
        d = json.loads(raw); docs = d if isinstance(d, list) else [d]
    n = 0
    for d in docs:
        vid = d["id"]; ex("DELETE FROM vs_feed WHERE vuln_id=?", (vid,))
        cves = sorted(set(CVE_RE.findall(" ".join([vid] + d.get("aliases", []) + d.get("upstream", [])))))
        vec = next((s["score"] for t in ("CVSS_V4", "CVSS_V3", "CVSS_V2") for s in d.get("severity", []) if s.get("type") == t), "")
        fixed = {}
        for a in d.get("affected", []):
            p = a.get("package", {})
            for rg in a.get("ranges", []):
                intro = fx = ""
                for e in rg.get("events", []):
                    if "introduced" in e: intro = e["introduced"]
                    if "fixed" in e:
                        fx = e["fixed"]; ex("INSERT INTO vs_feed VALUES(?,?,?,?,?)", (vid, p.get("ecosystem"), p.get("name"), intro, fx)); fixed[p.get("ecosystem", "") + "|" + p.get("name", "")] = fx; intro = ""
                if intro: ex("INSERT INTO vs_feed VALUES(?,?,?,?,?)", (vid, p.get("ecosystem"), p.get("name"), intro, ""))
        ex("INSERT OR REPLACE INTO vs_vuln VALUES(?,?,?,?,?,?,?)", (vid, json.dumps(cves), vec, cvss_score(vec), (d.get("summary") or d.get("details") or "")[:300], json.dumps(fixed), 1e12))
        n += 1
    return n
def epss_refresh(cves):
    stale = [c for c in cves if not q("SELECT 1 FROM vs_epss WHERE cve=? AND ts>?", (c, time.time() - 86400), one=True)]
    if not stale or cfg("source", "online") == "offline": return 0
    with httpx.Client(timeout=30) as http:
        for i in range(0, len(stale), 100):
            r = http.get(cfg("epss_url", "https://api.first.org/data/v1/epss"), params={"cve": ",".join(stale[i:i + 100])}); r.raise_for_status()
            for d in r.json().get("data", []):
                ex("INSERT OR REPLACE INTO vs_epss VALUES(?,?,?,?)", (d["cve"], float(d["epss"]), float(d.get("percentile") or 0), time.time()))
    return len(stale)
def import_epss(raw):
    if raw[:2] == b"\x1f\x8b": raw = gzip.decompress(raw)
    n = 0; t = time.time()
    for row in csv.reader(io.StringIO(raw.decode("utf-8", "replace"))):
        if row and row[0].startswith("CVE-") and len(row) >= 2:
            ex("INSERT OR REPLACE INTO vs_epss VALUES(?,?,?,?)", (row[0], float(row[1]), float(row[2]) if len(row) > 2 else 0, t + 86400 * 30)); n += 1
    return n

# ---------------- scan ----------------
def load_pkey(paramiko, pem, passphrase=None):
    """Private key of any common type. paramiko's base PKey.from_private_key cannot be called directly
    (TypeError 'file_obj'), which made every SSH-key scan credential fail."""
    from .. import fips
    for K in fips.ssh_key_classes(paramiko):
        try: return K.from_private_key(io.StringIO(pem), password=passphrase or None)
        except paramiko.PasswordRequiredException: raise ValueError("this private key needs its passphrase")
        except Exception: pass
    fips.refuse_ed25519_ssh_key(paramiko, pem, passphrase or None)
    raise ValueError("unsupported or invalid private key (use OpenSSH or PEM: ed25519, ecdsa or rsa)")

def _secret(c): return cloud.dec(c["secret_enc"])
def _scan_target(t):
    c = q("SELECT * FROM vs_creds WHERE id=?", (t["cred_id"],), one=True)
    if not c: raise RuntimeError("credential missing")
    return COLLECT[c["kind"]](t["host"], c["port"], c["username"], _secret(c))
PROGRESS = {}   # live progress of the running scan, read by /vulnscan/progress
def _prog(**kw): PROGRESS.update(kw, ts=time.time())
def run_scan(who="schedule", target_ids=None):
    if not LOCK.acquire(blocking=False): return None
    try:
        PROGRESS.clear()
        try:
            from . import tenancy as _ten; _sc = _ten.current()
            _org = min(_sc["roles"]) if isinstance(_sc, dict) and _sc.get("roles") else None   # a tenant's run belongs to it; global / scheduled runs: NULL = global admin only
        except Exception: _org = None
        rid = ex("INSERT INTO vs_runs(started,who,targets,ok,failed,lookups,findings,org_id) VALUES(?,?,0,0,0,0,0,?)", (now(), who, _org))
        ts = [t for t in q("SELECT * FROM vs_targets WHERE enabled=1") if not target_ids or t["id"] in target_ids]
        res = {}
        _prog(phase="Collecting package lists", done=0, total=len(ts), who=who, run=rid)
        with ThreadPoolExecutor(max_workers=max(1, min(int(cfg("workers", "16")), 128))) as pool:
            futs = {t["id"]: pool.submit(_scan_target, t) for t in ts}
            for tid, f in futs.items():
                try: res[tid] = ("ok", f.result())
                except Exception as e: res[tid] = ("err", f"{type(e).__name__}: {e}"[:300])
                _prog(done=len(res))
        tuples = set()
        for tid, (st, r) in res.items():
            if st != "ok": ex("UPDATE vs_targets SET last_scan=?, last_status=? WHERE id=?", (now(), r, tid)); continue
            osn, eco, pk = r
            ex("DELETE FROM vs_pkgs WHERE target_id=?", (tid,))
            for n, v in pk: ex("INSERT OR IGNORE INTO vs_pkgs VALUES(?,?,?,?)", (tid, n, v, eco))
            ex("UPDATE vs_targets SET last_scan=?, last_status='ok', os=?, ecosystem=?, pkg_count=? WHERE id=?", (now(), osn, eco, len(pk), tid))
            if eco != "Windows" and not eco.startswith("RPM:"): tuples |= {(eco, n, v) for n, v in pk}   # Fedora/RHEL: vendor advisories (dnf), not OSV
        mode = cfg("source", "online")
        _prog(phase=f"Matching {len(tuples)} package versions to advisories" if tuples else "Reading vendor advisories", done=len(ts), total=len(ts))
        matches, lookups = match_offline(tuples) if mode == "offline" else match_online(tuples)
        if mode == "both":
            off, _ = match_offline(tuples)
            for k, v in off.items(): matches[k] = sorted(set(matches.get(k, [])) | set(v))
        rules = q("SELECT * FROM vs_rules")
        found = {}   # tid -> list of (cve, vid, pkg, ver, fixed, cvss, summary)
        for tid, (st, r) in res.items():
            if st != "ok": continue
            _, eco, pk = r; lst = found.setdefault(tid, [])
            inst = dict(pk)
            for adv_id, sev, n, fx, cvl, title in getattr(r, "adv", ()) or ():
                score = RPM_SEV_CVSS.get((sev or "").lower())
                summ = f"{adv_id} ({sev or 'unrated'}): {title}"[:300]
                for cv in cvl or [adv_id]: lst.append((cv, adv_id, n, inst.get(n, ""), fx, score, summ))
            for n, v in pk:
                for vid in matches.get((eco, n, v), []):
                    d = q("SELECT * FROM vs_vuln WHERE id=?", (vid,), one=True)
                    if not d: continue
                    fx = json.loads(d["fixed"] or "{}").get(f"{eco}|{n}", "")
                    for cv in json.loads(d["cves"] or "[]") or [vid]: lst.append((cv, vid, n, v, fx, d["cvss"], d["summary"]))
                for ru in rules:
                    try: hit = re.search(ru["product_re"], n, re.I)
                    except re.error: hit = None
                    if hit and v and generic_cmp(v, ru["fixed"]) < 0: lst.append((ru["cve"], f"rule:{ru['id']}", n, v, ru["fixed"], ru["cvss"], ru["summary"]))
        allc = sorted({f[0] for l in found.values() for f in l if f[0].startswith("CVE-")})
        try: epss_refresh(allc)
        except Exception as e: ex("UPDATE vs_runs SET note=? WHERE id=?", (f"EPSS refresh failed: {e}"[:200], rid))
        total = 0
        _prog(phase="Saving findings")
        for tid, lst in found.items():
            t = q("SELECT * FROM vs_targets WHERE id=?", (tid,), one=True); seen = set()
            for cv, vid, n, v, fx, cvss, summ in lst:
                if (cv, n) in seen: continue
                seen.add((cv, n)); e = q("SELECT * FROM vs_epss WHERE cve=?", (cv,), one=True) or {}
                kev = 1 if q("SELECT 1 FROM cves WHERE cve_id=? AND kev=1", (cv,), one=True) else 0
                p, risk = prioritize(cvss, e.get("epss"), kev)
                ex("""INSERT INTO vs_findings(target_id,asset_id,cve,vuln_id,pkg,installed,fixed,cvss,epss,epss_pct,kev,priority,risk,status,first_seen,last_seen)
                      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,'Open',?,?) ON CONFLICT(target_id,cve,pkg) DO UPDATE SET vuln_id=excluded.vuln_id, installed=excluded.installed,
                      fixed=excluded.fixed, cvss=excluded.cvss, epss=excluded.epss, epss_pct=excluded.epss_pct, kev=excluded.kev, priority=excluded.priority,
                      risk=excluded.risk, status=CASE WHEN status='Accepted' THEN 'Accepted' ELSE 'Open' END, last_seen=excluded.last_seen""",
                   (tid, t["asset_id"], cv, vid, n, v, fx, cvss, e.get("epss"), e.get("pct"), kev, p, risk, now(), now()))
                if t["asset_id"] and cv.startswith("CVE-"):
                    ex("INSERT OR IGNORE INTO cves(cve_id,summary,cvss,severity,source) VALUES(?,?,?,?,'mmit-scan')", (cv, summ, cvss, p))
                    ex("UPDATE cves SET cvss=COALESCE(cvss,?) WHERE cve_id=?", (cvss, cv))
                    ex("INSERT OR IGNORE INTO asset_cves(asset_id,cve_id,confidence) VALUES(?,?,'scanner')", (t["asset_id"], cv))
                total += 1
            # anything not seen in this successful scan is fixed
            for f in q("SELECT id, cve, pkg FROM vs_findings WHERE target_id=? AND status='Open'", (tid,)):
                if (f["cve"], f["pkg"]) not in seen: ex("UPDATE vs_findings SET status='Fixed', last_seen=? WHERE id=?", (now(), f["id"]))
        ok = sum(1 for s, _ in res.values() if s == "ok")
        ex("UPDATE vs_runs SET finished=?, targets=?, ok=?, failed=?, lookups=?, findings=? WHERE id=?", (now(), len(res), ok, len(res) - ok, lookups, total, rid))
        setset("vs_last_run", str(time.time()))
        return rid
    finally:
        PROGRESS.clear(); LOCK.release()
def tick():
    h = float(cfg("schedule_hours", "0") or 0)
    if h > 0 and time.time() - float(cfg("last_run", "0") or 0) >= h * 3600 and not LOCK.locked():
        threading.Thread(target=run_scan, daemon=True).start()

PRI_ORDER = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}
def package_groups(status="Open"):
    """Default findings view: one row per host + package that has a fix available (what an engineer actually patches)."""
    g = {}
    for f in q("""SELECT f.*, t.host FROM vs_findings f JOIN vs_targets t ON t.id=f.target_id
                  WHERE f.status=? AND COALESCE(f.fixed,'')!='' ORDER BY f.risk DESC""", (status,)):
        k = (f["target_id"], f["pkg"])
        r = g.setdefault(k, {"target_id": f["target_id"], "host": f["host"], "pkg": f["pkg"], "installed": f["installed"], "fixed": f["fixed"],
                             "priority": f["priority"], "cvss": f["cvss"], "kev": 0, "cves": [], "ticket_id": None, "risk": f["risk"] or 0})
        r["cves"].append(f["cve"]); r["kev"] |= f["kev"] or 0; r["ticket_id"] = r["ticket_id"] or f["ticket_id"]
        if PRI_ORDER.get(f["priority"], 9) < PRI_ORDER.get(r["priority"], 9): r["priority"] = f["priority"]
        if (f["cvss"] or 0) > (r["cvss"] or 0): r["cvss"] = f["cvss"]
        if generic_cmp(f["fixed"], r["fixed"]) > 0: r["fixed"] = f["fixed"]
        r["risk"] = max(r["risk"], f["risk"] or 0)
    return sorted(g.values(), key=lambda r: (PRI_ORDER.get(r["priority"], 9), -int(r["kev"]), -(r["cvss"] or 0), -len(r["cves"]), r["host"], r["pkg"]))

@router.get("/vulnscan/progress")
def progress(u=Depends(user)):
    require(u, *ROLES)
    return JSONResponse({"running": LOCK.locked(), **{k: v for k, v in PROGRESS.items() if k != "ts"}})

# ---------------- web ----------------
def _ctx(request, u, msg=None, **kw):
    fl = request.query_params
    sql = "SELECT f.*, t.host FROM vs_findings f JOIN vs_targets t ON t.id=f.target_id WHERE f.status=?"; args = [fl.get("status", "Open")]
    if fl.get("priority"): sql += " AND f.priority=?"; args.append(fl["priority"])
    if fl.get("kev"): sql += " AND f.kev=1"
    sql += " ORDER BY f.priority, f.risk DESC LIMIT 1000"
    summ = {r["priority"]: r["n"] for r in q("SELECT priority, COUNT(*) n FROM vs_findings WHERE status='Open' GROUP BY priority")}
    view = fl.get("view") or ("all" if any(fl.get(k) for k in ("status", "priority", "kev")) else "packages")
    groups = package_groups() if view == "packages" else []
    nofix = q("SELECT COUNT(*) n FROM vs_findings WHERE status='Open' AND COALESCE(fixed,'')=''", one=True)["n"]
    return render(request, "vulnscan.html", u, msg=msg or fl.get("msg"), creds=q("SELECT id,name,kind,username,port,created FROM vs_creds"),
                  targets=q("SELECT t.*, c.name cname FROM vs_targets t LEFT JOIN vs_creds c ON c.id=t.cred_id ORDER BY t.host"),
                  assets=q("SELECT id,name,ip FROM assets WHERE COALESCE(ip,'')!='' ORDER BY name"), findings=q(sql, tuple(args)), summ=summ,
                  runs=q("SELECT * FROM vs_runs ORDER BY id DESC LIMIT 10"), fl=fl, running=LOCK.locked(), view=view, pkg_groups=groups, nofix=nofix, prog=dict(PROGRESS),
                  c={k: cfg(k, d) for k, d in (("source", "online"), ("workers", "16"), ("schedule_hours", "0"), ("timeout", "20"), ("osv_url", "https://api.osv.dev"),
                     ("epss_url", "https://api.first.org/data/v1/epss"), ("winrm_transport", "ntlm"), ("winrm_verify", "on"))},
                  rules=q("SELECT * FROM vs_rules"), feed=q("SELECT COUNT(DISTINCT vuln_id) n FROM vs_feed", one=True)["n"],
                  epss_n=q("SELECT COUNT(*) n FROM vs_epss", one=True)["n"], kev_n=q("SELECT COUNT(*) n FROM cves WHERE kev=1", one=True)["n"])
@router.get("/vulnscan")
def page(request: Request, u=Depends(user)):
    require(u, *ROLES); return _ctx(request, u)
@router.post("/vulnscan/creds")
def add_cred(u=Depends(user), name: str = Form(...), kind: str = Form("ssh"), username: str = Form(...), password: str = Form(""), key: str = Form(""),
             passphrase: str = Form(""), port: str = Form("")):
    require(u, *ROLES)
    if kind not in COLLECT: raise HTTPException(400, "kind must be ssh or winrm")
    sec = {"password": password} if password else {}
    if key.strip(): sec.update(key=key.strip() + "\n", passphrase=passphrase)
    if not sec: return go("/vulnscan", "Password or private key required")
    ex("INSERT INTO vs_creds(name,kind,username,secret_enc,port,created) VALUES(?,?,?,?,?,?)",
       (name, kind, username, cloud.enc(sec), int(port) if port.strip().isdigit() else (22 if kind == "ssh" else 5986), now()))
    audit(u, f"vulnscan: added {kind} credential '{name}' (secret stored encrypted)"); return go("/vulnscan", "Credential saved (encrypted)")
@router.post("/vulnscan/creds/{cid}/delete")
def del_cred(cid: int, u=Depends(user)):
    require(u, *ROLES); ex("DELETE FROM vs_creds WHERE id=?", (cid,)); ex("UPDATE vs_targets SET enabled=0 WHERE cred_id=?", (cid,))
    audit(u, f"vulnscan: deleted credential {cid}"); return go("/vulnscan", "Credential deleted")
@router.post("/vulnscan/targets")
def add_targets(u=Depends(user), hosts: str = Form(""), cred_id: int = Form(...), asset_ids: list[str] = Form([])):
    require(u, *ROLES); n = 0
    for a in asset_ids:
        r = q("SELECT id, ip FROM assets WHERE id=?", (int(a),), one=True)
        if r and not q("SELECT 1 FROM vs_targets WHERE host=?", (r["ip"],), one=True): ex("INSERT INTO vs_targets(asset_id,host,cred_id) VALUES(?,?,?)", (r["id"], r["ip"], cred_id)); n += 1
    for h in re.split(r"[\s,]+", hosts.strip()):
        if not h: continue
        if not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]+", h): return go("/vulnscan", f"Bad host: {h}")
        if q("SELECT 1 FROM vs_targets WHERE host=?", (h,), one=True): continue
        a = q("SELECT id FROM assets WHERE ip=? OR name=?", (h, h), one=True)
        ex("INSERT INTO vs_targets(asset_id,host,cred_id) VALUES(?,?,?)", (a["id"] if a else None, h, cred_id)); n += 1
    audit(u, f"vulnscan: added {n} targets"); return go("/vulnscan", f"Added {n} targets")
@router.post("/vulnscan/targets/{tid}/delete")
def del_target(tid: int, u=Depends(user)):
    require(u, *ROLES); ex("DELETE FROM vs_targets WHERE id=?", (tid,)); ex("DELETE FROM vs_pkgs WHERE target_id=?", (tid,)); return go("/vulnscan", "Target removed")
@router.post("/vulnscan/hostkey/{tid}/reset")
def reset_hostkey(tid: int, u=Depends(user)):
    require(u, "Admin"); t = q("SELECT * FROM vs_targets WHERE id=?", (tid,), one=True)
    ex("DELETE FROM vs_hostkeys WHERE host LIKE ?", (t["host"] + ":%",)); audit(u, f"vulnscan: reset pinned SSH host key for {t['host']}")
    return go("/vulnscan", "Pinned host key cleared; next scan pins the new key")
@router.post("/vulnscan/run")
def run_now(u=Depends(user), wait: str = Form("")):
    require(u, *ROLES)
    if LOCK.locked(): return go("/vulnscan", "A scan is already running")
    audit(u, "vulnscan: started scan")
    if wait: rid = run_scan(u["username"]); return go("/vulnscan", f"Scan {rid} finished")
    threading.Thread(target=run_scan, args=(u["username"],), daemon=True).start(); return go("/vulnscan", "Scan started; reload to see progress")
@router.post("/vulnscan/settings")
def save_settings(u=Depends(user), source: str = Form("online"), workers: str = Form("16"), schedule_hours: str = Form("0"), timeout: str = Form("20"),
                  osv_url: str = Form(""), epss_url: str = Form(""), winrm_transport: str = Form("ntlm"), winrm_verify: str = Form("")):
    require(u, "Admin")
    if source not in ("online", "offline", "both"): source = "online"
    for k, v in (("source", source), ("workers", str(max(1, min(128, int(workers or 16))))), ("schedule_hours", str(max(0.0, float(schedule_hours or 0)))),
                 ("timeout", str(max(3, int(timeout or 20)))), ("winrm_transport", winrm_transport if winrm_transport in ("ntlm", "kerberos", "credssp", "basic") else "ntlm"),
                 ("winrm_verify", "on" if winrm_verify else "off")):
        setset("vs_" + k, v)
    for k, v in (("osv_url", osv_url), ("epss_url", epss_url)):
        if v.strip():
            if not re.match(r"^https?://", v.strip()): return go("/vulnscan", f"{k} must be http(s)")
            setset("vs_" + k, v.strip().rstrip("/") if k == "osv_url" else v.strip())
    audit(u, "vulnscan: settings changed"); return go("/vulnscan", "Settings saved")
@router.post("/vulnscan/import")
async def import_feed(u=Depends(user), kind: str = Form(...), file: UploadFile = File(...)):
    require(u, "Admin", "ISSO"); raw = await sec.read_upload_limited(file, allow_ext={".json", ".zip", ".gz", ".csv", ".txt"})
    try:
        if kind == "osv": n = import_osv(raw, file.filename or ""); msg = f"Imported {n} OSV advisories"
        elif kind == "epss": n = import_epss(raw); msg = f"Imported {n} EPSS scores"
        elif kind == "rules":
            n = 0
            for r in csv.DictReader(io.StringIO(raw.decode("utf-8", "replace"))):
                re.compile(r["product_re"]); ex("INSERT INTO vs_rules(product_re,fixed,cve,cvss,summary) VALUES(?,?,?,?,?)",
                                                (r["product_re"], r["fixed"], r["cve"], float(r.get("cvss") or 0), r.get("summary", ""))); n += 1
            msg = f"Imported {n} product rules"
        else: raise ValueError("unknown kind")
    except Exception as e: return go("/vulnscan", f"Import failed: {type(e).__name__}: {e}"[:200])
    audit(u, f"vulnscan: {msg}"); return go("/vulnscan", msg)
@router.post("/vulnscan/kev-sync")
def kev(u=Depends(user)):
    require(u, *ROLES); from .. import cve
    try: r = cve.kev_sync()
    except Exception as e: return go("/vulnscan", f"KEV sync failed: {e}"[:200])
    return go("/vulnscan", f"KEV catalog synced: {r['kev_total']} entries")
@router.post("/vulnscan/findings/{fid}/status")
def set_status(fid: int, u=Depends(user), status: str = Form(...)):
    require(u, "ISSO"); 
    if status not in ("Open", "Accepted", "False positive"): raise HTTPException(400)
    ex("UPDATE vs_findings SET status=? WHERE id=?", (status, fid)); audit(u, f"vulnscan: finding {fid} -> {status}"); return go("/vulnscan", "Updated")
@router.get("/vulnscan/findings.csv")
def export(u=Depends(user)):
    require(u, *ROLES, "Auditor"); out = io.StringIO(); w = csv.writer(out)
    w.writerow(["priority", "risk", "host", "cve", "package", "installed", "fixed", "cvss", "epss", "epss_percentile", "kev", "status", "first_seen", "last_seen"])
    for f in q("SELECT f.*, t.host FROM vs_findings f JOIN vs_targets t ON t.id=f.target_id ORDER BY priority, risk DESC"):
        w.writerow([f["priority"], f["risk"], f["host"], f["cve"], f["pkg"], f["installed"], f["fixed"], f["cvss"], f["epss"], f["epss_pct"], f["kev"], f["status"], f["first_seen"], f["last_seen"]])
    return Response(out.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=vuln-findings.csv"})
@router.get("/api/vulnscan/findings")
def api_findings(u=Depends(user), status: str = "Open"):
    require(u, *ROLES, "Auditor")
    return JSONResponse([dict(r) for r in q("SELECT f.*, t.host FROM vs_findings f JOIN vs_targets t ON t.id=f.target_id WHERE f.status=? ORDER BY priority, risk DESC", (status,))])
JINJA = {}


# ── Pillar 156: Vulnerability Scanner Fleet & KEV/EPSS Posture ──────────────
def audit_vulnscan_fleet_hygiene() -> dict:
    from ..db import q as _q
    from datetime import datetime, timezone, timedelta

    now_dt = datetime.now(timezone.utc)
    cutoff_14d = (now_dt - timedelta(days=14)).strftime("%Y-%m-%d")
    findings = []

    try:
        targets = _q("SELECT id, host, cred_id, enabled, last_scan, last_status, pkg_count FROM vs_targets")
    except Exception:
        targets = []
    try:
        vfinds = _q("SELECT id, target_id, cve, pkg, cvss, kev, priority, status FROM vs_findings")
    except Exception:
        vfinds = []
    try:
        runs = _q("SELECT id, started, finished, targets, ok, failed FROM vs_runs ORDER BY id DESC LIMIT 50")
    except Exception:
        runs = []

    enabled_targets = [t for t in targets if int(t.get("enabled") or 0) == 1]
    stale_targets = []
    failed_targets = []
    uncred_targets = []
    for t in enabled_targets:
        ls = str(t.get("last_scan") or "")
        st = str(t.get("last_status") or "").lower()
        if not ls or ls[:10] < cutoff_14d:
            stale_targets.append(t)
        if st and st not in ("ok", "success", "completed", "clean", "done"):
            failed_targets.append(t)
        if not t.get("cred_id"):
            uncred_targets.append(t)

    open_finds = [f for f in vfinds if str(f.get("status") or "Open").lower() in ("open", "active", "new", "")]
    kev_open = [f for f in open_finds if int(f.get("kev") or 0) == 1]
    crit_cvss = [f for f in open_finds if float(f.get("cvss") or 0.0) >= 9.0]
    failed_runs = [r for r in runs if int(r.get("failed") or 0) > 0]

    if kev_open:
        findings.append({
            "id": "VSCAN-001", "severity": "critical",
            "title": f"{len(kev_open)} open CISA KEV vulnerabilities detected by scanner fleet",
            "detail": f"KEV CVEs: {', '.join(sorted({str(f.get('cve') or '') for f in kev_open if f.get('cve')})[:5])}",
            "recommendation": "Prioritize emergency patching for all CISA KEV findings within BOD 22-01 due dates.",
        })
    if crit_cvss:
        findings.append({
            "id": "VSCAN-002", "severity": "high",
            "title": f"{len(crit_cvss)} open CVSS >= 9.0 critical findings across scanned hosts",
            "detail": f"Affected packages include: {', '.join(sorted({str(f.get('pkg') or '') for f in crit_cvss if f.get('pkg')})[:5])}",
            "recommendation": "Remediate or apply compensating controls for CVSS >= 9.0 vulnerabilities.",
        })
    if failed_targets:
        findings.append({
            "id": "VSCAN-003", "severity": "high",
            "title": f"{len(failed_targets)} enabled vulnerability scan targets reported failure",
            "detail": f"Hosts: {', '.join(str(t.get('host') or t.get('id')) for t in failed_targets[:5])}",
            "recommendation": "Verify SSH reachability, hostkeys, and package manager permissions on failed targets.",
        })
    if stale_targets:
        findings.append({
            "id": "VSCAN-004", "severity": "medium",
            "title": f"{len(stale_targets)} enabled scan targets have not scanned within 14 days",
            "detail": f"Stale hosts: {', '.join(str(t.get('host') or t.get('id')) for t in stale_targets[:5])}",
            "recommendation": "Run scheduled authenticated vulnerability scans at least bi-weekly across all enabled hosts.",
        })
    if uncred_targets:
        findings.append({
            "id": "VSCAN-005", "severity": "medium",
            "title": f"{len(uncred_targets)} enabled scan targets lack assigned scanner credentials",
            "detail": f"Uncredentialed hosts: {', '.join(str(t.get('host') or t.get('id')) for t in uncred_targets[:5])}",
            "recommendation": "Assign least-privilege SSH credentials to enable authenticated package inventory scans.",
        })
    if failed_runs:
        findings.append({
            "id": "VSCAN-006", "severity": "low",
            "title": f"{len(failed_runs)} recent scanner runs had partial target failures",
            "detail": f"Latest failed run id: {failed_runs[0].get('id')}",
            "recommendation": "Review scanner run logs and clear transient target failures.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "vulnscan_fleet_hygiene",
        "title": "Vulnerability Scanner Fleet & KEV/EPSS Posture",
        "framework": "NIST RA-5 / CISA BOD 22-01 / FedRAMP ConMon",
        "score": score, "grade": grade,
        "summary": {
            "enabled_targets": len(enabled_targets),
            "stale_targets": len(stale_targets),
            "failed_targets": len(failed_targets),
            "uncredentialed_targets": len(uncred_targets),
            "open_findings": len(open_finds),
            "open_kev_findings": len(kev_open),
            "open_critical_cvss": len(crit_cvss),
            "failed_runs": len(failed_runs),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_vulnscan_fleet_md(res: dict) -> str:
    lines = [
        f"# {res['title']}",
        f"- **Score:** {res['score']}/100 (Grade {res['grade']})",
        f"- **Framework:** {res['framework']}",
        "", "## Summary",
    ]
    for k, v in res.get("summary", {}).items():
        lines.append(f"- **{k}:** {v}")
    lines.append("")
    lines.append("## Findings")
    if not res["findings"]:
        lines.append("- None. Scanner fleet posture is clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/vulnscan-fleet-hygiene-audit")
def api_vulnscan_fleet_hygiene_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_vulnscan_fleet_hygiene()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_vulnscan_fleet_md(res), media_type="text/markdown")
    return JSONResponse(res)
UBUNTU_USN_API_URL = "https://ubuntu.com/security/notices.json"
REDHAT_CSAF_API_URL = "https://access.redhat.com/hydra/rest/securitydata/csaf.json"
_ADVISORY_MAX_BYTES = 2 * 1024 * 1024


def fetch_ubuntu_usn_notices(*, limit: int = 20, release: str = "", http_get=None, timeout: int = 12) -> dict:
    """Fetch official Ubuntu Security Notices (USN) JSON feed (zero-key, SSRF-locked, bounded 2 MiB)."""
    import json as _json
    import urllib.parse as _up

    lim = max(1, min(int(limit), 50))
    params = {"limit": str(lim)}
    if release:
        params["release"] = re.sub(r"[^a-z0-9._-]", "", release.lower())[:32]
    url = f"{UBUNTU_USN_API_URL}?{_up.urlencode(params)}"

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-LinuxAdvisory/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _ADVISORY_MAX_BYTES + 1]
        if len(body) > _ADVISORY_MAX_BYTES:
            raise ValueError("Ubuntu USN feed exceeded 2 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    notices = []
    for n in data.get("notices") or []:
        notices.append({
            "id": str(n.get("id") or ""),
            "title": str(n.get("title") or ""),
            "published": str(n.get("published") or ""),
            "cves": [str(c) for c in (n.get("cves_ids") or [])],
            "releases": [str(rk) for rk in (n.get("release_packages") or {}).keys()],
        })
    return {"vendor": "ubuntu", "source_url": url, "count": len(notices), "notices": notices}


def fetch_redhat_csaf_advisories(*, per_page: int = 20, http_get=None, timeout: int = 12) -> dict:
    """Fetch official Red Hat Security Data CSAF/RHSA advisories JSON (zero-key, SSRF-locked, bounded 2 MiB)."""
    import json as _json

    lim = max(1, min(int(per_page), 50))
    url = f"{REDHAT_CSAF_API_URL}?per_page={lim}"

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, list) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-LinuxAdvisory/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _ADVISORY_MAX_BYTES + 1]
        if len(body) > _ADVISORY_MAX_BYTES:
            raise ValueError("Red Hat CSAF feed exceeded 2 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    advisories = []
    for a in data or []:
        advisories.append({
            "id": str(a.get("RHSA") or ""),
            "severity": str(a.get("severity") or "").lower(),
            "released_on": str(a.get("released_on") or ""),
            "cves": [str(c).upper() for c in (a.get("CVEs") or [])],
            "packages": [str(pk) for pk in (a.get("released_packages") or [])[:25]],
        })
    return {"vendor": "redhat", "source_url": url, "count": len(advisories), "advisories": advisories}


def correlate_linux_fleet_vendor_advisories(
    fleet_hosts: list[dict],
    *,
    ubuntu_http_get=None,
    redhat_http_get=None,
) -> dict:
    """Correlate Ubuntu & RHEL/Rocky/Alma server CVE exposure against live USN & RHSA CSAF advisories."""
    usn = fetch_ubuntu_usn_notices(limit=25, http_get=ubuntu_http_get)
    rhsa = fetch_redhat_csaf_advisories(per_page=25, http_get=redhat_http_get)

    usn_by_cve: dict[str, list[str]] = {}
    for n in usn["notices"]:
        for c in n["cves"]:
            usn_by_cve.setdefault(c.upper(), []).append(n["id"])

    rhsa_by_cve: dict[str, list[dict]] = {}
    for a in rhsa["advisories"]:
        for c in a["cves"]:
            rhsa_by_cve.setdefault(c.upper(), []).append({"id": a["id"], "severity": a["severity"]})

    matched = []
    for h in fleet_hosts or []:
        host = str(h.get("host") or "")
        distro = str(h.get("distro") or "").lower()
        cves = [str(c).strip().upper() for c in (h.get("cves") or []) if str(c).strip()]
        for cve in cves:
            if "ubuntu" in distro and cve in usn_by_cve:
                matched.append({
                    "severity": "high",
                    "host": host,
                    "distro": distro,
                    "cve": cve,
                    "vendor_advisories": usn_by_cve[cve],
                    "source": "ubuntu-usn",
                })
            elif any(k in distro for k in ("rhel", "redhat", "rocky", "alma", "centos", "oracle")) and cve in rhsa_by_cve:
                hits = rhsa_by_cve[cve]
                sev = "critical" if any(x["severity"] == "critical" for x in hits) else "high"
                matched.append({
                    "severity": sev,
                    "host": host,
                    "distro": distro,
                    "cve": cve,
                    "vendor_advisories": [x["id"] for x in hits],
                    "source": "redhat-csaf",
                })

    crit = sum(1 for m in matched if m["severity"] == "critical")
    high = sum(1 for m in matched if m["severity"] == "high")
    score = max(0, 100 - crit * 20 - high * 10)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.linux_vendor_advisories.v1",
        "ubuntu_usn_fetched": usn["count"],
        "redhat_rhsa_fetched": rhsa["count"],
        "matched_count": len(matched),
        "critical_count": crit,
        "high_count": high,
        "score": score,
        "grade": grade,
        "findings": matched,
    }
MARIADB_RELEASES_API_URL = "https://downloads.mariadb.org/rest-api/mariadb/"
_MARIADB_MAX_BYTES = 256 * 1024


def fetch_mariadb_official_releases(*, http_get=None, timeout: int = 12) -> dict:
    """Fetch official MariaDB Foundation REST API major-release & LTS support metadata (zero-key, SSRF-locked, 256 KiB)."""
    import json as _json

    if http_get is not None:
        raw = http_get(MARIADB_RELEASES_API_URL)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            MARIADB_RELEASES_API_URL,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-MariaDBAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _MARIADB_MAX_BYTES + 1]
        if len(body) > _MARIADB_MAX_BYTES:
            raise ValueError("MariaDB REST API response exceeded 256 KiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    by_series = {}
    for row in (data.get("major_releases") or []):
        if not isinstance(row, dict):
            continue
        rid = str(row.get("release_id") or "").strip()
        if not rid:
            continue
        by_series[rid] = {
            "release_id": rid,
            "status": str(row.get("release_status") or ""),
            "support_type": str(row.get("release_support_type") or ""),
            "eol_date": str(row.get("release_eol_date") or ""),
        }
    lts_series = sorted(
        (rid for rid, m in by_series.items() if m["status"] == "Stable" and "Long Term" in m["support_type"]),
        key=lambda x: [int(p) if p.isdigit() else 0 for p in x.split(".")],
        reverse=True,
    )
    return {
        "source_url": MARIADB_RELEASES_API_URL,
        "by_series": by_series,
        "lts_series": lts_series,
    }


def audit_mariadb_server_fleet_currency(
    mariadb_hosts: list[dict],
    *,
    require_lts: bool = True,
    http_get=None,
) -> dict:
    """Audit enterprise MariaDB database servers against live MariaDB Foundation LTS & release-status metadata."""
    md = fetch_mariadb_official_releases(http_get=http_get)
    by_series = md["by_series"]
    findings = []

    for row in mariadb_hosts or []:
        host = str(row.get("host") or "")
        raw_ver = str(row.get("mariadb_version") or "").strip()
        parts = raw_ver.split(".")
        series = f"{parts[0]}.{parts[1]}" if len(parts) >= 2 else raw_ver
        info = by_series.get(series)
        if not info:
            findings.append({
                "severity": "critical",
                "type": "eol_or_unsupported_mariadb_series",
                "host": host,
                "series": series,
                "mariadb_version": raw_ver,
                "active_lts_series": md["lts_series"],
            })
            continue
        if info["status"] in ("Preview", "RC", "Alpha", "Beta"):
            findings.append({
                "severity": "critical",
                "type": "prerelease_mariadb_in_server_fleet",
                "host": host,
                "series": series,
                "status": info["status"],
            })
        elif require_lts and "Long Term" not in info["support_type"]:
            findings.append({
                "severity": "high",
                "type": "non_lts_rolling_mariadb_series",
                "host": host,
                "series": series,
                "support_type": info["support_type"],
                "active_lts_series": md["lts_series"],
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    score = max(0, 100 - crit * 30 - high * 15)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.mariadb_currency.v1",
        "lts_series": md["lts_series"],
        "hosts_audited": len(mariadb_hosts or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
