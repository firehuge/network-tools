import json
from .safe_xml import safe_fromstring as _safe_xml_fromstring
"""Official, machine-readable control content — nothing hand-written except the FIPS 140-3 operational checks.
- DISA STIGs: XCCDF from the DISA STIG Library compilation zip (zip of zips) or single STIG zips/XML (upload fallback)
- NIST SP 800-53 Rev5 catalog + LOW/MODERATE/HIGH baselines, NIST SP 800-171 Rev3: NIST OSCAL JSON (usnistgov/oscal-content)
- DISA CCI list -> NIST 800-53 Rev5 mapping so STIG results roll up to NIST controls
- CIS: licensed; we use SCAP Security Guide CIS profiles (oscap) and import the user's own CIS XCCDF / CIS-CAT export
- Checklists per asset with STIG Viewer .ckl/.cklb export"""
import hashlib
import io, os, re, json, zipfile, uuid, datetime as dt, xml.etree.ElementTree as ET
import httpx
from .db import q, ex, now, DATA_DIR, conn

CONTENT_DIR = os.path.join(DATA_DIR, "content")
OSCAL = "https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov"
URLS = {
 "800-53": f"{OSCAL}/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json",
 "LOW": f"{OSCAL}/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline_profile.json",
 "MODERATE": f"{OSCAL}/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline_profile.json",
 "HIGH": f"{OSCAL}/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline_profile.json",
 "800-171r3": f"{OSCAL}/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json",
 "CCI": "https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_CCI_List.zip",
}
STIG_LIBRARY_PAGE = "https://public.cyber.mil/stigs/compilations/"

SCHEMA8 = """
CREATE TABLE IF NOT EXISTS frameworks(id INTEGER PRIMARY KEY, key TEXT UNIQUE, name TEXT, version TEXT, kind TEXT, device_type TEXT, source TEXT, imported TEXT, n INTEGER DEFAULT 0, license_note TEXT);
CREATE TABLE IF NOT EXISTS fw_controls(id INTEGER PRIMARY KEY, framework_id INTEGER, ctrl_id TEXT, vuln_id TEXT, rule_id TEXT, title TEXT, severity TEXT,
  check_text TEXT, fix_text TEXT, discussion TEXT, ccis TEXT, nist TEXT, baselines TEXT, family TEXT, automated TEXT, UNIQUE(framework_id, ctrl_id));
CREATE INDEX IF NOT EXISTS ix_fwc_fw ON fw_controls(framework_id);
CREATE TABLE IF NOT EXISTS cci_map(cci TEXT PRIMARY KEY, nist TEXT, definition TEXT);
CREATE TABLE IF NOT EXISTS asset_frameworks(asset_id INTEGER, framework_id INTEGER, PRIMARY KEY(asset_id, framework_id));
CREATE TABLE IF NOT EXISTS checklist(asset_id INTEGER, control_pk INTEGER, status TEXT DEFAULT 'Not Reviewed', source TEXT, comments TEXT, evidence TEXT,
  finding_details TEXT, who TEXT, ts TEXT, PRIMARY KEY(asset_id, control_pk));
CREATE TABLE IF NOT EXISTS checklist_history(id INTEGER PRIMARY KEY, asset_id INTEGER, control_pk INTEGER, old TEXT, new TEXT, who TEXT, ts TEXT);
"""

def check_digest(text):
    """SHA-256 of normalized check content — STIG Manager ReviewParser approach (reimplemented; not embedded).
    Attribution: NUWCDIVNPT STIG Manager review-handling docs — Reviews keyed by Rule Version + check digest."""
    t = re.sub(r"\s+", " ", (text or "").strip())
    return hashlib.sha256(t.encode("utf-8", errors="replace")).hexdigest()

def ensure_framework_provenance():
    """Additive columns for official-import provenance (URL, SHA-256, release label)."""
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(frameworks)")}
        if "source_url" not in cols: c.execute("ALTER TABLE frameworks ADD COLUMN source_url TEXT")
        if "content_sha256" not in cols: c.execute("ALTER TABLE frameworks ADD COLUMN content_sha256 TEXT")
        if "release_label" not in cols: c.execute("ALTER TABLE frameworks ADD COLUMN release_label TEXT")

def ensure_stig_carry_schema():
    """Additive columns/tables for review carry-forward. Idempotent."""
    with conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(fw_controls)")]
        if "check_digest" not in cols:
            c.execute("ALTER TABLE fw_controls ADD COLUMN check_digest TEXT")
        c.execute("""CREATE TABLE IF NOT EXISTS stig_reviews(
            id INTEGER PRIMARY KEY,
            asset_id INTEGER NOT NULL,
            org_id INTEGER,
            rule_ver TEXT NOT NULL,
            check_digest TEXT NOT NULL,
            status TEXT,
            comments TEXT,
            finding_details TEXT,
            who TEXT, ts TEXT, source TEXT,
            last_rule_id TEXT,
            last_control_pk INTEGER,
            needs_rereview INTEGER DEFAULT 0,
            UNIQUE(asset_id, rule_ver, check_digest)
        )""")
        c.execute("CREATE INDEX IF NOT EXISTS ix_stig_reviews_asset ON stig_reviews(asset_id)")
        c.execute("CREATE INDEX IF NOT EXISTS ix_stig_reviews_ver ON stig_reviews(rule_ver, check_digest)")
        # backfill digests where missing
        for r in c.execute("SELECT id, check_text FROM fw_controls WHERE check_digest IS NULL OR check_digest=''").fetchall():
            t = re.sub(r"\s+", " ", (r[1] or "").strip())
            c.execute("UPDATE fw_controls SET check_digest=? WHERE id=?", (hashlib.sha256(t.encode('utf-8','replace')).hexdigest(), r[0]))

def init8():
    with conn() as c: c.executescript(SCHEMA8)
    ensure_stig_carry_schema()
    ensure_framework_provenance()
    seed_fips()

STATUSES = ["Open", "NotAFinding", "Not_Applicable", "Not_Reviewed"]
LABEL = {"Open": "Open", "NotAFinding": "Not a Finding", "Not_Applicable": "N/A", "Not_Reviewed": "Not Reviewed"}
CAT = {"high": "CAT I", "medium": "CAT II", "low": "CAT III"}

# ---- STIG product -> device type (for auto-assigning checklists) ----
DEVICE_MAP = [
 (r"Palo Alto.*(NDM|Network Device Management)", "Firewall:paloalto"), (r"Palo Alto.*(ALG|Application Layer Gateway)", "Firewall:paloalto"), (r"Palo Alto.*IDPS", "Firewall:paloalto"),
 (r"Forti", "Firewall:fortinet"), (r"Cisco ASA", "Firewall:cisco asa"), (r"Firepower|FTD", "Firewall:firepower"),
 (r"Cisco IOS XE Router|Cisco IOS Router|Cisco IOS-XR", "Router:cisco"), (r"Cisco IOS XE Switch|Cisco IOS Switch", "Switch:cisco"), (r"Cisco NX-OS|Cisco NX OS", "Switch:cisco nx-os"),
 (r"Cisco ACI", "Switch:cisco aci"), (r"Arista", "Switch:arista"), (r"Juniper.*SRX", "Firewall:juniper"), (r"Juniper|Junos", "Router:juniper"),
 (r"F5 BIG-IP", "Load Balancer:f5"), (r"Citrix|NetScaler", "Load Balancer:citrix"), (r"Infoblox", "Network:infoblox"), (r"Aruba|HPE.*(Switch|AOS)", "Switch:aruba"),
 (r"Dell OS10", "Switch:dell"), (r"ESXi", "Hypervisor:vmware"), (r"vCenter|VMware vSphere", "Hypervisor:vmware"),
 (r"Windows Server 2022", "Server:windows server 2022"), (r"Windows Server 2019", "Server:windows server 2019"), (r"Windows Server 2016", "Server:windows server 2016"),
 (r"Windows 11", "Workstation:windows 11"), (r"Windows 10", "Workstation:windows 10"),
 (r"Red Hat Enterprise Linux 9", "Server:rhel 9"), (r"Red Hat Enterprise Linux 8", "Server:rhel 8"), (r"Canonical Ubuntu 24\.04|Ubuntu 24\.04", "Server:ubuntu 24.04"),
 (r"Canonical Ubuntu 22\.04|Ubuntu 22\.04", "Server:ubuntu 22.04"), (r"Oracle Linux", "Server:oracle linux"), (r"SUSE|SLES", "Server:suse"),
]
def device_type_for(title):
    if "Requirements Guide" in (title or ""): return ""   # SRGs are parents of STIGs; assign manually if wanted
    for rx, dtp in DEVICE_MAP:
        if re.search(rx, title or "", re.I): return dtp
    return ""

def asset_matches(a, device_type):
    if not device_type: return False
    typ, _, kw = device_type.partition(":")
    hay = " ".join(str(a.get(k) or "") for k in ("vendor", "model", "os_version", "name")).lower()
    if kw == "*": return (a.get("type") or "") in (["Firewall", "Switch", "Router", "Load Balancer", "Network"] if typ == "Network" else ["Server"])
    words = [w for w in re.split(r"\s+", kw) if w]
    if kw in ("windows server 2022", "windows server 2019", "windows server 2016", "rhel 9", "rhel 8", "ubuntu 24.04", "ubuntu 22.04", "windows 10", "windows 11"):
        h2 = hay.replace("red hat enterprise linux", "rhel")
        return all(w in h2 for w in words)
    alias = {"paloalto": ["palo alto", "pan-os"], "fortinet": ["fortinet", "fortigate"], "f5": ["f5", "big-ip"], "vmware": ["esxi", "vmware"]}.get(kw, [kw])
    return any(x in hay for x in alias)

# ---- XCCDF (STIG / CIS / any) ----
def _strip_ns(root):
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag: el.tag = el.tag.split("}", 1)[1]
    return root

def _desc_tag(desc, tag):
    m = re.search(rf"<{tag}>(.*?)</{tag}>", desc or "", re.S)
    return (m.group(1) if m else "").strip()

CIS_ASSESS = re.compile(r"\s*\((Automated|Manual)\)\s*$")
CIS_RULE_NUM = re.compile(r"_rule_(\d+(?:\.\d+)*)_")

def _cis_xccdf_fields(r, title):
    """CIS XCCDF: (ctrl_id, title, assessment). Assessment from the title suffix when present, else Automated when the rule
    carries a machine check (check-content-ref / check-content), Manual otherwise. ctrl_id is the recommendation number
    embedded in CIS rule ids (xccdf_org.cisecurity.benchmarks_rule_1.2.3_...), so it lines up with PDF/CSV imports."""
    m = CIS_ASSESS.search(title)
    if m: assess, title = m.group(1), CIS_ASSESS.sub("", title).strip()
    else: assess = "Automated" if r.find("check/check-content-ref") is not None or (r.findtext("check/check-content") or "").strip() else "Manual"
    n = CIS_RULE_NUM.search(r.get("id") or "")
    return (n.group(1) if n else None), title, assess

def parse_xccdf(data, kind="stig"):
    root = _strip_ns(_safe_xml_fromstring(data))
    if root.tag == "data-stream-collection":
        bm = next(root.iter("Benchmark"), None)
        if bm is None: raise ValueError("no XCCDF Benchmark in datastream")
        root = bm
    if root.tag != "Benchmark": raise ValueError(f"not an XCCDF Benchmark (root={root.tag})")
    title = (root.findtext("title") or "").strip()
    ver = (root.findtext("version") or "").strip()
    rel = next((p.text for p in root.findall("plain-text") if p.get("id") == "release-info"), "") or ""
    m = re.search(r"Release:\s*(\d+)", rel); version = f"V{ver}R{m.group(1)}" if m and ver.isdigit() else ver
    rules = []
    for g in root.iter("Group"):
        for r in g.findall("Rule"):
            desc = r.findtext("description") or ""
            fix = r.findtext("fixtext") or ""
            chk = ""
            ce = r.find("check/check-content")
            if ce is not None: chk = ce.text or ""
            ccis = [i.text for i in r.findall("ident") if i.text and i.text.startswith("CCI-")]
            idents = " ".join((i.text or "") + " " + (i.get("system") or "") for i in r.findall("ident") if not (i.text or "").startswith("CCI-"))
            rtitle, extra = (r.findtext("title") or "").strip(), {}
            if kind == "cis":
                num, rtitle, assess = _cis_xccdf_fields(r, rtitle); extra = dict(automated=assess)
                if num: extra["ctrl_id"] = num
                from . import cisimport as _ci
                nist = _ci.nist_refs(idents + " " + " ".join(i.text or "" for i in r.findall("reference")))
                if nist: extra["nist"] = ",".join(nist)
                atk = _ci.attack_refs(idents + " " + desc)
                if atk: extra["attack"] = atk
            rules.append(dict(vuln_id=g.get("id"), rule_id=r.get("id"), ctrl_id=(r.findtext("version") or g.get("id") or r.get("id")).strip(),
                              title=rtitle, severity=CAT.get(r.get("severity", "medium"), r.get("severity")) if kind == "stig" else (r.get("severity") or "medium").title(),
                              check_text=chk.strip(), fix_text=fix.strip(), discussion=_desc_tag(desc, "VulnDiscussion") or re.sub("<[^>]+>", "", desc)[:4000], ccis=",".join(ccis)))
            rules[-1].update(extra)
            atk = rules[-1].pop("attack", None)
            if atk: rules[-1]["discussion"] = (rules[-1]["discussion"] + "\n\nMITRE ATT&CK: " + ", ".join(atk)).strip()
    if not rules:  # CIS-CAT / flat benchmarks: Rules directly under Benchmark
        for r in root.iter("Rule"):
            num, rtitle, assess = _cis_xccdf_fields(r, (r.findtext("title") or "").strip()) if kind == "cis" else (None, (r.findtext("title") or "").strip(), None)
            rules.append(dict(vuln_id=r.get("id"), rule_id=r.get("id"), ctrl_id=num or r.get("id"), title=rtitle, automated=assess, severity=(r.get("severity") or "medium").title(),
                              check_text="", fix_text=(r.findtext("fixtext") or "").strip(), discussion=re.sub("<[^>]+>", "", r.findtext("description") or "")[:4000], ccis=""))
    return dict(title=title, version=version, benchmark_id=root.get("id"), rules=rules)

def save_framework(key, name, version, kind, rows, source, device_type="", license_note=None, source_url=None, content_sha256=None, release_label=None):
    with conn() as c:
        old = c.execute("SELECT id FROM frameworks WHERE key=?", (key,)).fetchone()
        ensure_framework_provenance()
        if old:
            fid = old[0]
            c.execute("UPDATE frameworks SET name=?,version=?,kind=?,device_type=?,source=?,imported=?,license_note=? WHERE id=?",
                      (name, version, kind, device_type, source, now(), license_note, fid))
        else:
            fid = c.execute("INSERT INTO frameworks(key,name,version,kind,device_type,source,imported,license_note) VALUES(?,?,?,?,?,?,?,?)",
                           (key, name, version, kind, device_type, source, now(), license_note)).lastrowid
        # Provenance — only overwrite when caller supplies a value (keep prior on re-import without meta)
        if source_url is not None:
            c.execute("UPDATE frameworks SET source_url=? WHERE id=?", (source_url, fid))
        if content_sha256 is not None:
            c.execute("UPDATE frameworks SET content_sha256=? WHERE id=?", (content_sha256, fid))
        if release_label is not None:
            c.execute("UPDATE frameworks SET release_label=? WHERE id=?", (release_label, fid))
        cmap = {r[0]: r[1] for r in c.execute("SELECT cci, nist FROM cci_map")}
        for r in rows:
            nist = r.get("nist") or ",".join(sorted({cmap[x] for x in (r.get("ccis") or "").split(",") if x in cmap}))
            dig = r.get("check_digest") or check_digest(r.get("check_text"))
            # Detect check-content change for carry-forward flagging (same ctrl_id / Rule_Ver).
            prev = c.execute("SELECT id, check_digest FROM fw_controls WHERE framework_id=? AND ctrl_id=?", (fid, r["ctrl_id"])).fetchone()
            c.execute("""INSERT INTO fw_controls(framework_id,ctrl_id,vuln_id,rule_id,title,severity,check_text,fix_text,discussion,ccis,nist,baselines,family,automated,check_digest)
                         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(framework_id,ctrl_id) DO UPDATE SET vuln_id=excluded.vuln_id, rule_id=excluded.rule_id, title=excluded.title,
                         severity=excluded.severity, check_text=excluded.check_text, fix_text=excluded.fix_text, discussion=excluded.discussion, ccis=excluded.ccis, nist=excluded.nist,
                         baselines=excluded.baselines, family=excluded.family, automated=COALESCE(excluded.automated, automated), check_digest=excluded.check_digest""",
                      (fid, r["ctrl_id"], r.get("vuln_id"), r.get("rule_id"), r.get("title"), r.get("severity"), r.get("check_text"), r.get("fix_text"), r.get("discussion"),
                       r.get("ccis"), nist, r.get("baselines"), r.get("family"), r.get("automated"), dig))
            if prev and prev[1] and prev[1] != dig:
                # Flag asset reviews that were on the old digest for this Rule_Ver — need re-review.
                c.execute("""UPDATE stig_reviews SET needs_rereview=1 WHERE rule_ver=? AND check_digest=? AND needs_rereview=0""",
                          (r["ctrl_id"], prev[1]))
        n = c.execute("SELECT COUNT(*) FROM fw_controls WHERE framework_id=?", (fid,)).fetchone()[0]
        c.execute("UPDATE frameworks SET n=? WHERE id=?", (n, fid))
    if device_type: auto_assign(fid)
    try:
        from .p4 import cisrollup; cisrollup.on_framework_saved(fid)   # B-21: ids of CIS Controls found in the file, no text
    except Exception: pass
    try:
        from .p4 import ctrlclass; ctrlclass.on_framework_saved(fid)   # B-08: seed + auto classes for the new or re-imported benchmark; never raises
    except Exception: pass
    return fid, n

def import_xccdf_bytes(data, fname="", kind="stig", source_url=None, content_sha256=None, release_label=None):
    b = parse_xccdf(data, kind)
    if kind == "cis" or "CIS" in b["title"]:
        kind = "cis"; key = "cis:" + re.sub(r"\W+", "_", b["title"].lower())[:80]
        note = "CIS Benchmark content is licensed by CIS and imported from your own copy; it is not redistributed with MMIT."
    else:
        key = "stig:" + re.sub(r"\W+", "_", (b["benchmark_id"] or b["title"]).lower())[:80]; note = None
    return save_framework(key, b["title"], b["version"], kind, b["rules"], fname or "upload",
                          device_type_for(b["title"]), note,
                          source_url=source_url, content_sha256=content_sha256, release_label=release_label) + (b["title"],)

def import_stig_zip(data, fname="", only=None, progress=None, source_url=None, content_sha256=None, release_label=None):
    """Single STIG zip, nested DISA library compilation (zip of zips), or raw XCCDF XML. only = optional regex on inner STIG zip names.
    Provenance (source_url / content_sha256 / release_label) is stamped on every framework imported from this blob."""
    out, errs = [], []
    def walk(zb, depth=0):
        with zipfile.ZipFile(io.BytesIO(zb)) as z:
            for n in z.namelist():
                low = n.lower(); base = os.path.basename(n)
                if low.endswith(".zip") and depth < 3:
                    if depth == 0 and only and not re.search(only, base, re.I): continue
                    try: walk(z.read(n), depth + 1)
                    except Exception as e: errs.append(f"{base}: {type(e).__name__}")
                elif low.endswith("xccdf.xml"):
                    try:
                        fid, cnt, title = import_xccdf_bytes(z.read(n), base, "stig",
                            source_url=source_url, content_sha256=content_sha256, release_label=release_label)
                        out.append((title, cnt))
                        if progress: progress(f"{title}: {cnt} rules")
                    except Exception as e: errs.append(f"{base}: {type(e).__name__}: {str(e)[:80]}")
    if data[:2] == b"PK": walk(data)
    else:
        fid, cnt, title = import_xccdf_bytes(data, fname, source_url=source_url, content_sha256=content_sha256, release_label=release_label)
        out.append((title, cnt))
    return out, errs

def download_stig_library(month_hint=None, progress=None):
    """Latest DISA SRG/STIG Library compilation; tries the current and previous quarters.
    Returns (path, meta) where meta has url, sha256, release_label, bytes. Callers that only need the path
    can do `path, _ = download_stig_library()` or keep using path = download_stig_library()[0]."""
    os.makedirs(CONTENT_DIR, exist_ok=True)
    today = dt.date.today(); tried = []
    for back in range(0, 15):
        y, m = today.year, today.month - back
        while m <= 0: m += 12; y -= 1
        name = f"U_SRG-STIG_Library_{dt.date(y, m, 1).strftime('%B')}_{y}.zip"
        url = f"https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/{name}"; tried.append(name)
        try:
            h = httpx.head(url, timeout=20, follow_redirects=True)
            if h.status_code != 200 or int(h.headers.get("content-length", 0)) < 1_000_000: continue
        except Exception: continue
        path = os.path.join(CONTENT_DIR, name)
        expect = int(h.headers["content-length"])
        if not os.path.exists(path) or os.path.getsize(path) != expect:
            if progress: progress(f"downloading {name} ({expect // 1_000_000} MB)")
            with httpx.stream("GET", url, timeout=900, follow_redirects=True) as r, open(path + ".part", "wb") as f:
                for ch in r.iter_bytes(1 << 20): f.write(ch)
            os.replace(path + ".part", path)
        # SHA-256 of the on-disk compilation (provenance)
        hsh = hashlib.sha256()
        with open(path, "rb") as f:
            for ch in iter(lambda: f.read(1 << 20), b""): hsh.update(ch)
        meta = {
            "url": url,
            "path": path,
            "bytes": os.path.getsize(path),
            "sha256": hsh.hexdigest(),
            "release_label": f"{dt.date(y, m, 1).strftime('%B')} {y}",
            "fname": name,
        }
        return path, meta
    raise RuntimeError("STIG library not reachable (tried " + ", ".join(tried[:4]) + " …). Download it from public.cyber.mil and upload it here.")

# ---- NIST OSCAL ----
def _fetch(key, path=None):
    os.makedirs(CONTENT_DIR, exist_ok=True)
    local = path or os.path.join(CONTENT_DIR, os.path.basename(URLS[key]))
    if not os.path.exists(local):
        r = httpx.get(URLS[key], timeout=120, follow_redirects=True); r.raise_for_status(); open(local, "wb").write(r.content)
    return open(local, "rb").read()

def _prose(parts):
    out = []
    for p in parts or []:
        if p.get("prose"): out.append(p["prose"])
        out.append(_prose(p.get("parts")))
    return "\n".join(x for x in out if x)

def _label(c):
    return next((p["value"] for p in c.get("props", []) if p["name"] == "label" and p.get("class") != "zero-padded"), c["id"].upper())

def import_oscal_catalog(data, key, name, baselines=None):
    cat = json.loads(data)["catalog"]; rows = []
    def walk(ctrls, fam):
        for c in ctrls:
            if any(p.get("name") == "status" and p.get("value") == "withdrawn" for p in c.get("props", [])): walk(c.get("controls", []), fam); continue
            stmt = _prose([p for p in c.get("parts", []) if p.get("name") == "statement"])
            guid = _prose([p for p in c.get("parts", []) if p.get("name") == "guidance"])
            bl = ",".join(b for b, ids in (baselines or {}).items() if c["id"] in ids)
            rows.append(dict(ctrl_id=_label(c), vuln_id=c["id"], rule_id=c["id"], title=c.get("title", ""), severity="", check_text=stmt, fix_text="", discussion=guid[:4000],
                             ccis="", nist=_label(c), baselines=bl, family=fam))
            walk(c.get("controls", []), fam)
    for g in cat.get("groups", []): walk(g.get("controls", []), g.get("title"))
    ver = cat.get("metadata", {}).get("version", "")
    return save_framework(key, name, ver, "nist", rows, "NIST OSCAL (usnistgov/oscal-content)")

def import_nist(progress=None, files=None):
    files = files or {}
    bls = {}
    for b in ("LOW", "MODERATE", "HIGH"):
        prof = json.loads(_fetch(b, files.get(b)))["profile"]
        bls[b] = {i for imp in prof["imports"] for inc in imp.get("include-controls", []) for i in inc.get("with-ids", [])}
    fid, n = import_oscal_catalog(_fetch("800-53", files.get("800-53")), "nist:800-53r5", "NIST SP 800-53 Rev 5", bls)
    if progress: progress(f"800-53 Rev5: {n} controls+enhancements")
    fid2, n2 = import_oscal_catalog(_fetch("800-171r3", files.get("800-171r3")), "nist:800-171r3", "NIST SP 800-171 Rev 3")
    if progress: progress(f"800-171 Rev3: {n2} requirements")
    return {"800-53r5": n, "LOW": len(bls["LOW"]), "MODERATE": len(bls["MODERATE"]), "HIGH": len(bls["HIGH"]), "800-171r3": n2}

def import_cci(data=None):
    data = data or _fetch("CCI")
    if data[:2] == b"PK":
        z = zipfile.ZipFile(io.BytesIO(data)); data = z.read(next(n for n in z.namelist() if n.lower().endswith(".xml")))
    root = _strip_ns(_safe_xml_fromstring(data)); n = 0
    with conn() as c:
        for it in root.iter("cci_item"):
            refs = it.findall("references/reference")
            r5 = [r.get("index") for r in refs if r.get("title") == "NIST SP 800-53 Revision 5"] or [r.get("index") for r in refs if r.get("title") == "NIST SP 800-53 Revision 4"]
            if not r5: continue
            ctl = re.match(r"([A-Z]{2}-\d+(?:\s*\(\d+\))?)", r5[0].strip())
            if not ctl: continue
            c.execute("INSERT OR REPLACE INTO cci_map(cci,nist,definition) VALUES(?,?,?)", (it.get("id"), ctl.group(1).replace(" ", ""), (it.findtext("definition") or "")[:500])); n += 1
        # re-roll existing STIG rules
        cmap = {r[0]: r[1] for r in c.execute("SELECT cci,nist FROM cci_map")}
        for pk, ccis in c.execute("SELECT id, ccis FROM fw_controls WHERE ccis IS NOT NULL AND ccis!=''").fetchall():
            c.execute("UPDATE fw_controls SET nist=? WHERE id=?", (",".join(sorted({cmap[x] for x in ccis.split(",") if x in cmap})), pk))
    return n

# ---- FIPS 140-3 (operational checks; there is no machine-readable FIPS control catalog) ----
FIPS = [
 ("FIPS-01", "FIPS mode enabled on the device/OS", "CAT I", "Linux: /proc/sys/crypto/fips_enabled = 1 (RHEL: fips-mode-setup --check; Ubuntu Pro: fips-updates). Windows: HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\FipsAlgorithmPolicy Enabled=1. PAN-OS: FIPS-CC mode. FortiOS: 'config system fips-cc'. Cisco: 'fips' / 'crypto engine compliance fips'.", "auto"),
 ("FIPS-02", "Only FIPS-approved SSH ciphers/MACs/KEX offered", "CAT II", "Scan: ssh2-enum-algos must not offer arcfour/3des-cbc/blowfish/hmac-md5/hmac-sha1-96/diffie-hellman-group1-sha1.", "auto"),
 ("FIPS-03", "Only TLS 1.2+ with approved cipher suites on management interfaces", "CAT II", "Scan: no SSLv3/TLS1.0/TLS1.1, no RC4/3DES/NULL/EXPORT suites.", "auto"),
 ("FIPS-04", "Certificates use approved key sizes and signatures", "CAT II", "RSA >= 2048, ECDSA P-256/P-384, SHA-256+ signatures (certificate scan).", "auto"),
 ("FIPS-05", "SNMP uses v3 authPriv with SHA/AES", "CAT II", "No v1/v2c communities; v3 users with SHA-2/AES-128+.", "auto"),
 ("FIPS-06", "Cryptographic module has a valid CMVP certificate", "CAT II", "Look up the module/firmware at https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules/search and record the certificate number as evidence.", "manual"),
]
def seed_fips():
    if q("SELECT 1 FROM frameworks WHERE key='fips:140-3'", one=True): return
    save_framework("fips:140-3", "FIPS 140-3 operational checks", "2026", "fips",
                   [dict(ctrl_id=a, vuln_id=a, rule_id=a, title=b, severity=c, check_text=d, fix_text="", discussion="", ccis="", nist="SC-13", automated=e) for a, b, c, d, e in FIPS], "MMIT built-in")


def apply_carried_reviews(asset_id, framework_id):
    """For each control in framework: if a stig_reviews row matches rule_ver+digest, apply to checklist.
    Returns (carried, needs_rereview, unmatched). Inspired by STIG Manager; reimplemented in Python."""
    ensure_stig_carry_schema()
    carried = rereview = unmatched = 0
    rows = q("SELECT id, ctrl_id, rule_id, check_digest, check_text FROM fw_controls WHERE framework_id=?", (framework_id,))
    for c in rows:
        dig = c.get("check_digest") or check_digest(c.get("check_text"))
        rev = q("SELECT * FROM stig_reviews WHERE asset_id=? AND rule_ver=? AND check_digest=?", (asset_id, c["ctrl_id"], dig), one=True)
        if rev and not rev.get("needs_rereview"):
            set_status(asset_id, c["id"], rev["status"], rev.get("who") or "carry-forward", source="carry-forward",
                       comments=rev.get("comments"), details=rev.get("finding_details"))
            carried += 1
        else:
            # Same Rule_Ver but different/missing digest → flag if prior review exists on another digest
            prior = q("SELECT * FROM stig_reviews WHERE asset_id=? AND rule_ver=? ORDER BY ts DESC LIMIT 1", (asset_id, c["ctrl_id"]), one=True)
            if prior and prior.get("check_digest") != dig:
                ex("UPDATE stig_reviews SET needs_rereview=1 WHERE id=?", (prior["id"],))
                rereview += 1
            else:
                unmatched += 1
    return carried, rereview, unmatched

def review_flags_for_asset(asset_id, framework_id=None):
    """Map control_pk -> {carried, needs_rereview} for UI badges (controls of the asset's assigned frameworks; 2 queries)."""
    ensure_stig_carry_schema()
    out = {}
    sql = """SELECT c.id pk, c.ctrl_id, c.check_digest, r.status rst, r.needs_rereview, r.check_digest rdig, r.source
             FROM asset_frameworks x JOIN fw_controls c ON c.framework_id=x.framework_id
             LEFT JOIN stig_reviews r ON r.asset_id=? AND r.rule_ver=c.ctrl_id AND r.check_digest=c.check_digest
             WHERE x.asset_id=?"""
    args = [asset_id, asset_id]
    if framework_id:
        sql += " AND c.framework_id=?"; args.append(framework_id)
    flagged = {}
    for r in q("SELECT rule_ver, check_digest FROM stig_reviews WHERE asset_id=? AND needs_rereview=1 AND check_digest IS NOT NULL", (asset_id,)):
        flagged.setdefault(r["rule_ver"], set()).add(r["check_digest"])
    for row in q(sql, tuple(args)):
        prior = bool(row.get("ctrl_id")) and bool(flagged.get(row["ctrl_id"], set()) - {row["check_digest"] or ""})
        out[row["pk"]] = {
            "carried": bool(row.get("rst") and (row.get("source") == "carry-forward" or row.get("rdig"))),
            "needs_rereview": prior or bool(row.get("needs_rereview")),
        }
    return out

def import_ckl_to_checklist(asset, data, fname, who="ckl-import"):
    """Improved .ckl import into modern fw_controls checklist + stig_reviews. Falls back gracefully."""
    ensure_stig_carry_schema()
    root = _safe_xml_fromstring(data); n = matched = 0
    for istig in root.iter("iSTIG"):
        info = {s.findtext("SID_NAME"): s.findtext("SID_DATA") for s in istig.iter("SI_DATA")}
        stigid = (info.get("stigid") or info.get("title") or "").strip()
        for v in istig.iter("VULN"):
            d = {s.findtext("VULN_ATTRIBUTE"): s.findtext("ATTRIBUTE_DATA") for s in v.iter("STIG_DATA")}
            n += 1
            rule_ver = (d.get("Rule_Ver") or d.get("Rule_ID") or d.get("Vuln_Num") or "").strip()
            vuln = (d.get("Vuln_Num") or "").strip()
            rule_id = (d.get("Rule_ID") or "").strip()
            status_raw = v.findtext("STATUS") or "Not_Reviewed"
            # Map CKL statuses to content.STATUSES
            st = {"Open": "Open", "NotAFinding": "NotAFinding", "Not_Applicable": "Not_Applicable", "Not_Reviewed": "Not_Reviewed",
                  "open": "Open", "notafinding": "NotAFinding", "not_applicable": "Not_Applicable", "not_reviewed": "Not_Reviewed"}.get(
                (status_raw or "").replace(" ", ""), "Not_Reviewed")
            comments = v.findtext("COMMENTS") or ""
            details = v.findtext("FINDING_DETAILS") or ""
            chk = d.get("Check_Content") or d.get("Checktext") or ""
            dig = check_digest(chk) if chk else None
            ctrl = None
            if rule_ver:
                ctrl = q("SELECT id, check_digest, check_text, ctrl_id, rule_id FROM fw_controls WHERE ctrl_id=? ORDER BY id DESC LIMIT 1", (rule_ver,), one=True)
            if not ctrl and rule_id:
                ctrl = q("SELECT id, check_digest, check_text, ctrl_id, rule_id FROM fw_controls WHERE rule_id=? ORDER BY id DESC LIMIT 1", (rule_id,), one=True)
            if not ctrl and vuln:
                ctrl = q("SELECT id, check_digest, check_text, ctrl_id, rule_id FROM fw_controls WHERE vuln_id=? ORDER BY id DESC LIMIT 1", (vuln,), one=True)
            if ctrl:
                set_status(asset["id"], ctrl["id"], st, who, source=f"ckl:{fname}", comments=comments or None, details=details or None)
                # If imported check digest differs from library, flag re-review
                lib_dig = ctrl.get("check_digest") or check_digest(ctrl.get("check_text"))
                if dig and lib_dig and dig != lib_dig:
                    ex("UPDATE stig_reviews SET needs_rereview=1 WHERE asset_id=? AND rule_ver=?", (asset["id"], ctrl["ctrl_id"]))
                matched += 1
            elif rule_ver:
                # Store orphan review so a later library import can carry it forward
                ex("""INSERT INTO stig_reviews(asset_id,org_id,rule_ver,check_digest,status,comments,finding_details,who,ts,source,last_rule_id,needs_rereview)
                      VALUES(?,?,?,?,?,?,?,?,?,?,?,0)
                      ON CONFLICT(asset_id, rule_ver, check_digest) DO UPDATE SET status=excluded.status, comments=excluded.comments,
                      finding_details=excluded.finding_details, who=excluded.who, ts=excluded.ts, source=excluded.source""",
                   (asset["id"], asset.get("org_id"), rule_ver, dig or check_digest(details or comments or rule_ver), st, comments, details, who, now(), f"ckl:{fname}", rule_id))
    return n, matched

def import_cklb_to_checklist(asset, data, fname, who="cklb-import"):
    ensure_stig_carry_schema()
    j = json.loads(data); n = matched = 0
    for s in j.get("stigs", []):
        for r in s.get("rules", []):
            n += 1
            rule_ver = (r.get("rule_version") or r.get("group_id") or r.get("rule_id") or "").strip()
            status_raw = r.get("status") or "not_reviewed"
            st = {"open": "Open", "not_a_finding": "NotAFinding", "not_applicable": "Not_Applicable", "not_reviewed": "Not_Reviewed",
                  "Open": "Open", "NotAFinding": "NotAFinding", "Not_Applicable": "Not_Applicable", "Not_Reviewed": "Not_Reviewed"}.get(status_raw, "Not_Reviewed")
            comments = r.get("comments") or ""
            details = r.get("finding_details") or ""
            chk = r.get("check_content") or r.get("checktext") or ""
            dig = check_digest(chk) if chk else None
            ctrl = q("SELECT id, check_digest, check_text, ctrl_id, rule_id FROM fw_controls WHERE ctrl_id=? ORDER BY id DESC LIMIT 1", (rule_ver,), one=True) if rule_ver else None
            if not ctrl and r.get("rule_id"):
                ctrl = q("SELECT id, check_digest, check_text, ctrl_id, rule_id FROM fw_controls WHERE rule_id=? ORDER BY id DESC LIMIT 1", (r.get("rule_id"),), one=True)
            if ctrl:
                set_status(asset["id"], ctrl["id"], st, who, source=f"cklb:{fname}", comments=comments or None, details=details or None)
                matched += 1
            elif rule_ver:
                ex("""INSERT INTO stig_reviews(asset_id,org_id,rule_ver,check_digest,status,comments,finding_details,who,ts,source,last_rule_id,needs_rereview)
                      VALUES(?,?,?,?,?,?,?,?,?,?,?,0)
                      ON CONFLICT(asset_id, rule_ver, check_digest) DO UPDATE SET status=excluded.status, comments=excluded.comments,
                      finding_details=excluded.finding_details, who=excluded.who, ts=excluded.ts, source=excluded.source""",
                   (asset["id"], asset.get("org_id"), rule_ver, dig or check_digest(details or comments or rule_ver), st, comments, details, who, now(), f"cklb:{fname}", r.get("rule_id")))
    return n, matched

# ---- assignment & checklists ----
def auto_assign(fid=None):
    fws = (q("SELECT * FROM frameworks WHERE device_type!='' AND device_type IS NOT NULL AND id=?", (fid,))
           if fid else q("SELECT * FROM frameworks WHERE device_type!='' AND device_type IS NOT NULL"))
    assets = q("SELECT * FROM assets"); n = 0
    for f in fws:
        for a in assets:
            if asset_matches(a, f["device_type"]): n += ex("INSERT OR IGNORE INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (a["id"], f["id"])) and 1
    fips = q("SELECT id FROM frameworks WHERE key='fips:140-3'", one=True)
    if fips:
        for a in assets: ex("INSERT OR IGNORE INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (a["id"], fips["id"]))
    return n

def set_status(asset_id, control_pk, status, who, source="manual", comments=None, details=None, evidence=None):
    ensure_stig_carry_schema()
    old = q("SELECT status FROM checklist WHERE asset_id=? AND control_pk=?", (asset_id, control_pk), one=True)
    if source == "auto" and old and q("SELECT source FROM checklist WHERE asset_id=? AND control_pk=?", (asset_id, control_pk), one=True)["source"] == "manual-override": return
    ex("""INSERT INTO checklist(asset_id,control_pk,status,source,comments,finding_details,evidence,who,ts) VALUES(?,?,?,?,?,?,?,?,?)
          ON CONFLICT(asset_id,control_pk) DO UPDATE SET status=excluded.status, source=excluded.source, comments=COALESCE(excluded.comments,comments),
          finding_details=COALESCE(excluded.finding_details,finding_details), evidence=COALESCE(excluded.evidence,evidence), who=excluded.who, ts=excluded.ts""",
       (asset_id, control_pk, status, source, comments, details, evidence, who, now()))
    if not old or old["status"] != status:
        ex("INSERT INTO checklist_history(asset_id,control_pk,old,new,who,ts) VALUES(?,?,?,?,?,?)", (asset_id, control_pk, old["status"] if old else None, status, who, now()))
    # Persist review keyed by Rule_Ver + check digest (STIG Manager-style carry-forward key).
    ctrl = q("SELECT ctrl_id, rule_id, check_digest, check_text FROM fw_controls WHERE id=?", (control_pk,), one=True)
    if ctrl:
        dig = ctrl.get("check_digest") or check_digest(ctrl.get("check_text"))
        a = q("SELECT org_id FROM assets WHERE id=?", (asset_id,), one=True)
        ex("""INSERT INTO stig_reviews(asset_id,org_id,rule_ver,check_digest,status,comments,finding_details,who,ts,source,last_rule_id,last_control_pk,needs_rereview)
              VALUES(?,?,?,?,?,?,?,?,?,?,?,?,0)
              ON CONFLICT(asset_id, rule_ver, check_digest) DO UPDATE SET status=excluded.status, comments=COALESCE(excluded.comments,comments),
              finding_details=COALESCE(excluded.finding_details,finding_details), who=excluded.who, ts=excluded.ts, source=excluded.source,
              last_rule_id=excluded.last_rule_id, last_control_pk=excluded.last_control_pk, needs_rereview=0""",
           (asset_id, (a or {}).get("org_id"), ctrl["ctrl_id"], dig, status, comments, details, who, now(), source, ctrl.get("rule_id"), control_pk))

def auto_fill(asset_id, results, who="scanner"):
    """results: list of dicts {stig_id|rule_title_rx|fips_id|ssg_rule, status, details}. Matches the asset's assigned frameworks."""
    allf = {r["framework_id"]: r["kind"] for r in q("SELECT x.framework_id, f.kind FROM asset_frameworks x JOIN frameworks f ON f.id=x.framework_id WHERE x.asset_id=?", (asset_id,))}
    if not allf: return 0
    n = 0
    for r in results:
        fws = [k for k, v in allf.items() if (not r.get("fw_kind") or v == r["fw_kind"]) and (not r.get("not_kind") or v != r["not_kind"])]
        if not fws: continue
        fws_j = json.dumps([int(x) for x in fws])
        if r.get("ctrl_id") and r.get("vuln_id"): rows = q("SELECT id FROM fw_controls WHERE framework_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) AND (ctrl_id=? OR vuln_id=?)", (fws_j, r["ctrl_id"], r["vuln_id"]))
        elif r.get("ctrl_id"): rows = q("SELECT id FROM fw_controls WHERE framework_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) AND ctrl_id=?", (fws_j, r["ctrl_id"]))
        elif r.get("title_rx"):
            rows = [x for x in q("SELECT id, title FROM fw_controls WHERE framework_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))", (fws_j,)) if re.search(r["title_rx"], x["title"] or "", re.I)]
        else: continue
        for x in rows: set_status(asset_id, x["id"], r["status"], who, "auto", details=r.get("details")); n += 1
    return n

def score(asset_id, fw_id=None):
    if fw_id:
        rows_sc = q("SELECT COALESCE(k.status,'Not_Reviewed') st, COUNT(*) n FROM asset_frameworks af JOIN fw_controls c ON c.framework_id=af.framework_id LEFT JOIN checklist k ON k.asset_id=af.asset_id AND k.control_pk=c.id WHERE af.asset_id=? AND af.framework_id=? GROUP BY st", (asset_id, fw_id))
    else:
        rows_sc = q("SELECT COALESCE(k.status,'Not_Reviewed') st, COUNT(*) n FROM asset_frameworks af JOIN fw_controls c ON c.framework_id=af.framework_id LEFT JOIN checklist k ON k.asset_id=af.asset_id AND k.control_pk=c.id WHERE af.asset_id=? GROUP BY st", (asset_id,))
    d = {r["st"]: r["n"] for r in rows_sc}
    done = d.get("NotAFinding", 0) + d.get("Open", 0)
    pct = round(100 * d.get("NotAFinding", 0) / done) if done else None
    return dict(open=d.get("Open", 0), naf=d.get("NotAFinding", 0), na=d.get("Not_Applicable", 0), nr=d.get("Not_Reviewed", 0), total=sum(d.values()), pct=pct,
                color="grey" if pct is None else "green" if pct >= 90 else "yellow" if pct >= 70 else "red")

def nist_rollup(asset_id=None, baseline=None):
    """STIG/FIPS results rolled up to NIST 800-53 controls via CCI. Any Open -> Open, all NAF -> Satisfied."""
    sql = ("SELECT c.nist, k.status FROM checklist k JOIN fw_controls c ON c.id=k.control_pk JOIN frameworks f ON f.id=c.framework_id WHERE f.kind IN ('stig','fips','ssg','cis') AND c.nist IS NOT NULL AND c.nist!='' AND k.asset_id=?"
           if asset_id else
           "SELECT c.nist, k.status FROM checklist k JOIN fw_controls c ON c.id=k.control_pk JOIN frameworks f ON f.id=c.framework_id WHERE f.kind IN ('stig','fips','ssg','cis') AND c.nist IS NOT NULL AND c.nist!=''")
    agg = {}
    for r in q(sql, (asset_id,) if asset_id else ()):
        for n in r["nist"].split(","):
            base = n.split("(")[0]
            a = agg.setdefault(base, {"Open": 0, "NotAFinding": 0, "Not_Applicable": 0, "Not_Reviewed": 0}); a[r["status"]] = a.get(r["status"], 0) + 1
    out = []
    bl = None
    if baseline: bl = {r["ctrl_id"] for r in q("SELECT ctrl_id FROM fw_controls c JOIN frameworks f ON f.id=c.framework_id WHERE f.key='nist:800-53r5' AND baselines LIKE ?", (f"%{baseline}%",))}
    for ctl, a in sorted(agg.items(), key=lambda kv: (kv[0].split("-")[0], int(re.sub(r"\D", "", kv[0].split("-")[1]) or 0))):
        if bl is not None and ctl not in bl: continue
        st = "Open" if a["Open"] else "Satisfied" if a["NotAFinding"] else "Not Reviewed"
        out.append(dict(ctl=ctl, **a, st=st, color="red" if st == "Open" else "green" if st == "Satisfied" else "grey"))
    return out

# ---- STIG Viewer export ----
def _rows_for(asset_id, fw_id):
    return q("""SELECT c.*, COALESCE(k.status,'Not_Reviewed') status, k.comments, k.finding_details FROM fw_controls c
                LEFT JOIN checklist k ON k.control_pk=c.id AND k.asset_id=? WHERE c.framework_id=? ORDER BY c.id""", (asset_id, fw_id))

def export_ckl(asset_id, fw_id):
    a = q("SELECT * FROM assets WHERE id=?", (asset_id,), one=True); f = q("SELECT * FROM frameworks WHERE id=?", (fw_id,), one=True)
    from xml.sax.saxutils import escape as E
    S = []
    for r in _rows_for(asset_id, fw_id):
        sd = lambda k, v: f"<STIG_DATA><VULN_ATTRIBUTE>{k}</VULN_ATTRIBUTE><ATTRIBUTE_DATA>{E(str(v or ''))}</ATTRIBUTE_DATA></STIG_DATA>"
        sev = {"CAT I": "high", "CAT II": "medium", "CAT III": "low"}.get(r["severity"], (r["severity"] or "medium").lower())
        S.append("<VULN>" + sd("Vuln_Num", r["vuln_id"]) + sd("Severity", sev) + sd("Rule_ID", r["rule_id"]) + sd("Rule_Ver", r["ctrl_id"]) + sd("Rule_Title", r["title"]) +
                 sd("Vuln_Discuss", r["discussion"]) + sd("Check_Content", r["check_text"]) + sd("Fix_Text", r["fix_text"]) + sd("STIGRef", f"{f['name']} :: {f['version']}") +
                 "".join(sd("CCI_REF", c) for c in (r["ccis"] or "").split(",") if c) +
                 f"<STATUS>{r['status']}</STATUS><FINDING_DETAILS>{E(r['finding_details'] or '')}</FINDING_DETAILS><COMMENTS>{E(r['comments'] or '')}</COMMENTS><SEVERITY_OVERRIDE></SEVERITY_OVERRIDE><SEVERITY_JUSTIFICATION></SEVERITY_JUSTIFICATION></VULN>")
    si = lambda k, v: f"<SI_DATA><SID_NAME>{k}</SID_NAME><SID_DATA>{E(str(v or ''))}</SID_DATA></SI_DATA>"
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<!--DISA STIG Viewer :: 2.18 (exported by MMIT)-->\n<CHECKLIST><ASSET><ROLE>None</ROLE><ASSET_TYPE>Computing</ASSET_TYPE>'
            f"<HOST_NAME>{E(a['name'])}</HOST_NAME><HOST_IP>{E(a['ip'] or '')}</HOST_IP><HOST_MAC></HOST_MAC><HOST_FQDN></HOST_FQDN><TARGET_COMMENT></TARGET_COMMENT><TECH_AREA></TECH_AREA><TARGET_KEY></TARGET_KEY><WEB_OR_DATABASE>false</WEB_OR_DATABASE><WEB_DB_SITE></WEB_DB_SITE><WEB_DB_INSTANCE></WEB_DB_INSTANCE></ASSET>"
            "<STIGS><iSTIG><STIG_INFO>" + si("version", f["version"]) + si("title", f["name"]) + si("stigid", f["key"]) + "</STIG_INFO>" + "".join(S) + "</iSTIG></STIGS></CHECKLIST>").encode()

def export_cklb(asset_id, fw_id):
    a = q("SELECT * FROM assets WHERE id=?", (asset_id,), one=True); f = q("SELECT * FROM frameworks WHERE id=?", (fw_id,), one=True)
    st = {"Open": "open", "NotAFinding": "not_a_finding", "Not_Applicable": "not_applicable", "Not_Reviewed": "not_reviewed"}
    sid = str(uuid.uuid4())
    rules = [dict(uuid=str(uuid.uuid4()), stig_uuid=sid, group_id=r["vuln_id"], rule_id=r["rule_id"], rule_version=r["ctrl_id"], rule_title=r["title"],
                  severity={"CAT I": "high", "CAT II": "medium", "CAT III": "low"}.get(r["severity"], "medium"), discussion=r["discussion"], check_content=r["check_text"],
                  fix_text=r["fix_text"], ccis=[c for c in (r["ccis"] or "").split(",") if c], status=st.get(r["status"], "not_reviewed"),
                  finding_details=r["finding_details"] or "", comments=r["comments"] or "", overrides={}) for r in _rows_for(asset_id, fw_id)]
    return json.dumps(dict(title=f"{a['name']} - {f['name']}", id=str(uuid.uuid4()), active=False, mode=1, has_path=True,
                           target_data=dict(target_type="Computing", host_name=a["name"], ip_address=a["ip"] or "", mac_address="", fqdn="", comments="", role="None", is_web_database=False, technology_area="", web_db_site="", web_db_instance=""),
                           stigs=[dict(stig_name=f["name"], display_name=f["name"], stig_id=f["key"], version=f["version"], release_info=f["version"], uuid=sid, reference_identifier="", size=len(rules), rules=rules)]), indent=1).encode()

# ---- SCAP Security Guide (ComplianceAsCode) release fetch -> DATA_DIR/ssg ----
SSG_API = "https://api.github.com/repos/ComplianceAsCode/content/releases/latest"
def update_ssg(data=None, progress=None):
    """Download (or accept an uploaded) scap-security-guide-*.zip and extract the *-ds.xml datastreams into DATA_DIR/ssg. Idempotent."""
    d = os.path.join(DATA_DIR, "ssg"); os.makedirs(d, exist_ok=True); ver = "upload"
    if data is None:
        rel = httpx.get(SSG_API, timeout=60, follow_redirects=True).json(); ver = rel.get("tag_name", "?")
        stamp = os.path.join(d, ".version")
        if os.path.exists(stamp) and open(stamp).read().strip() == ver and any(f.endswith("-ds.xml") for f in os.listdir(d)):
            return {"version": ver, "files": len([f for f in os.listdir(d) if f.endswith("-ds.xml")]), "note": "already current"}
        asset = next(a for a in rel["assets"] if re.match(r"scap-security-guide-[\d.]+\.zip$", a["name"]))
        if progress: progress(f"downloading {asset['name']} ({asset['size']//1_000_000} MB)")
        data = httpx.get(asset["browser_download_url"], timeout=900, follow_redirects=True).content
    n = 0
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for nm in z.namelist():
            if nm.endswith("-ds.xml") and "/ssg-" in "/" + nm:
                open(os.path.join(d, os.path.basename(nm)), "wb").write(z.read(nm)); n += 1
    open(os.path.join(d, ".version"), "w").write(ver)
    from . import scanner; scanner._BENCH.clear()   # the cached rule metadata belongs to the old datastream files
    return {"version": ver, "files": n}

def ssg_inventory():
    out = {}
    for base in [os.path.join(DATA_DIR, "ssg"), "/usr/share/xml/scap/ssg/content"]:
        if os.path.isdir(base):
            for f in sorted(os.listdir(base)):
                if f.endswith("-ds.xml"): out.setdefault(f[4:-7], base)
    return out

def import_cis_upload(data, fname):
    """User-supplied CIS Benchmark XCCDF (CIS WorkBench / CIS-CAT Pro zip or xml)."""
    if data[:2] == b"PK":
        res = []
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for nm in z.namelist():
                if nm.lower().endswith(".xml") and "xccdf" in nm.lower():
                    try: res.append(import_xccdf_bytes(z.read(nm), os.path.basename(nm), "cis"))
                    except Exception: pass
        return res
    return [import_xccdf_bytes(data, fname, "cis")]

def assign(fid, asset_ids):
    for a in asset_ids: ex("INSERT OR IGNORE INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (int(a), fid))
def unassign(fid, aid): ex("DELETE FROM asset_frameworks WHERE asset_id=? AND framework_id=?", (aid, fid))

def export_xlsx(asset_id, fw_id):
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill
    a = q("SELECT * FROM assets WHERE id=?", (asset_id,), one=True); f = q("SELECT * FROM frameworks WHERE id=?", (fw_id,), one=True)
    wb = Workbook(); ws = wb.active; ws.title = "Checklist"
    ws.append([f"{f['name']} {f['version'] or ''}", f"Asset: {a['name']} {a['ip'] or ''}", f"Exported {now()}"])
    cols = ["Rule Version / Control", "Vuln ID", "Rule ID", "Severity", "Title", "Status", "Finding Details", "Comments", "CCIs", "NIST 800-53", "Check", "Fix"]
    ws.append(cols)
    for c in ws[2]: c.font = Font(bold=True, color="FFFFFF"); c.fill = PatternFill("solid", fgColor="1F3A5F")
    fills = {"Open": "F8D7DA", "NotAFinding": "D1E7DD", "Not_Applicable": "E2E3E5"}
    for r in _rows_for(asset_id, fw_id):
        ws.append([r["ctrl_id"], r["vuln_id"], r["rule_id"], r["severity"], r["title"], LABEL.get(r["status"], r["status"]), r["finding_details"], r["comments"], r["ccis"], r["nist"],
                   (r["check_text"] or "")[:3000], (r["fix_text"] or "")[:3000]])
        if r["status"] in fills: ws.cell(ws.max_row, 6).fill = PatternFill("solid", fgColor=fills[r["status"]])
    ws.auto_filter.ref = f"A2:L{ws.max_row}"; ws.freeze_panes = "A3"
    for col, w in zip("ABCDEFGHIJKL", (18, 12, 22, 9, 60, 14, 40, 30, 20, 16, 50, 50)): ws.column_dimensions[col].width = w
    b = io.BytesIO(); wb.save(b); return b.getvalue()


def checklist_summary():
    """Single source for the home compliance tile: device checklists (CIS benchmarks, STIGs, other frameworks
    assigned to devices). Controls with no checklist row yet count as not reviewed. Scoped through assets."""
    tot = q("""SELECT COUNT(*) n, COUNT(DISTINCT af.asset_id) dev FROM asset_frameworks af JOIN assets a ON a.id=af.asset_id
               JOIN fw_controls c ON c.framework_id=af.framework_id""", one=True) or {}
    got = q("""SELECT SUM(k.status='NotAFinding') p, SUM(k.status='Open') f, SUM(k.status='Not_Applicable') na
               FROM asset_frameworks af JOIN assets a ON a.id=af.asset_id JOIN fw_controls c ON c.framework_id=af.framework_id
               JOIN checklist k ON k.asset_id=af.asset_id AND k.control_pk=c.id""", one=True) or {}
    p, f, na = got.get("p") or 0, got.get("f") or 0, got.get("na") or 0
    n = tot.get("n") or 0
    return {"p": p, "f": f, "na": na, "nr": max(n - p - f - na, 0), "total": n, "devices": tot.get("dev") or 0,
            "pct": round(100 * p / (p + f)) if (p + f) else None}
