"""CIS Benchmark importer: PDF (pdftotext -layout, pdfplumber fallback), CSV/XLSX (column mapping), ZIP (XCCDF/CSV/XLSX/PDF).
Parsing is local only; uploaded benchmark files are licensed CIS content and are never written into the repo."""
import io, re, csv, json, zipfile, shutil, subprocess, tempfile, os
FIELDS = ["number", "title", "profile", "assessment", "description", "rationale", "impact", "audit", "remediation", "default", "references", "cis_controls", "additional"]
HEAD = {"Profile Applicability:": "profile", "Description:": "description", "Rationale:": "rationale", "Impact:": "impact", "Audit:": "audit",
        "Remediation:": "remediation", "Default Value:": "default", "References:": "references", "CIS Controls:": "cis_controls",
        "Additional Information:": "additional", "MITRE ATT&CK Mappings:": "mitre"}
NUM = re.compile(r"^(\d+(?:\.\d+)+|\d+)\s+(.*)$")
ASSESS = re.compile(r"\((Automated|Manual)\)\s*$")
NOISE = re.compile(r"^(Page \d+|Internal Only - General|\f)$")

def pdf_text(data: bytes) -> str:
    if shutil.which("pdftotext"):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "b.pdf"); open(p, "wb").write(data)
            r = subprocess.run(["pdftotext", "-layout", p, "-"], capture_output=True, timeout=600)
            if r.returncode == 0 and r.stdout.strip(): return r.stdout.decode("utf-8", "replace")
    import pdfplumber
    with pdfplumber.open(io.BytesIO(data)) as pdf:
        return "\n".join((pg.extract_text(layout=True) or "") + "\n\f" for pg in pdf.pages)

def _clean(lines):
    out = [l.replace("\f", "").rstrip() for l in lines]
    out = [l for l in out if not NOISE.match(l.strip())]
    # dedent: drop common leading indent
    ind = min((len(l) - len(l.lstrip()) for l in out if l.strip()), default=0)
    txt = "\n".join(l[ind:] for l in out)
    return re.sub(r"\n{3,}", "\n\n", txt).strip()

def _controls(txt):
    """CIS Controls table -> [{'version':'v8','id':'8.1','title':...}]"""
    res, pending = [], []
    for l in txt.splitlines():
        s = l.strip()
        m = re.match(r"^(?:(v\d+)\s+)?(\d{1,2}\.\d{1,2})\s+([A-Z].*)$", s)
        if m and len(l) - len(l.lstrip()) >= 4 or (m and m.group(1)):
            pending.append({"version": m.group(1) or "", "id": m.group(2), "title": re.sub(r"\s+[●o](\s+[●o])*\s*$", "", m.group(3)).strip()}); continue
        v = re.match(r"^(v\d+)\b", s)
        if v:
            for p in pending:
                if not p["version"]: p["version"] = v.group(1)
            res += pending; pending = []
    for p in pending:
        if not p["version"] and res: p["version"] = res[-1]["version"]
    return res + pending

def _title_back(lines, i):
    """walk back from 'Profile Applicability:' at i to collect the wrapped '<num> <title> (Automated)' header"""
    buf = []
    j = i - 1
    while j >= 0 and len(buf) < 6:
        s = lines[j].strip()
        if not s or NOISE.match(s):
            if buf: break
            j -= 1; continue
        buf.insert(0, s); j -= 1
    for k, s in enumerate(buf):
        m = re.match(r"^(\d+(?:\.\d+)+|\.\d+(?:\.\d+)*)\s+(.*)$", s)
        if m: return m.group(1), " ".join([m.group(2)] + buf[k + 1:]).strip()
    return None, None

def parse_pdf_text(text):
    lines = text.splitlines()
    idx = [i for i, l in enumerate(lines) if l.strip() == "Profile Applicability:"]
    # benchmark header
    head = [l.strip() for l in lines[:12] if l.strip()]
    vers = next((re.search(r"v(\d+\.\d+\.\d+)", l).group(1) for l in head if re.search(r"v\d+\.\d+\.\d+", l)), "")
    name = " ".join(l for l in head[:4] if not re.search(r"v\d+\.\d+\.\d+|Terms of Use|Internal Only", l))[:200]
    app = next((i for i, l in enumerate(lines) if l.strip() == "Appendix: Summary Table"), len(lines))
    recs = []
    for k, i in enumerate(idx):
        end = idx[k + 1] if k + 1 < len(idx) else app
        num, title = _title_back(lines, i)
        if not num: continue
        if num.startswith(".") and recs:  # typo in source PDF (e.g. ".3" for "5.3"): repair from the previous recommendation
            prev = recs[-1]["number"].split("."); num = ".".join(prev[:len(prev) - len(num.split(".")) + 1]) + num
        # the next rec's header lines belong to the next rec: cut them off
        if k + 1 < len(idx):
            nn, _ = _title_back(lines, idx[k + 1]); j = idx[k + 1] - 1
            while j > i and not re.match(r"^\s*" + re.escape(nn or "@@") + r"\s", lines[j]): j -= 1
            end = j if j > i else end
        cur, buf = "profile", {}
        for l in lines[i + 1:end]:
            s = l.strip()
            if s in HEAD: cur = HEAD[s]; buf.setdefault(cur, []); continue
            buf.setdefault(cur, []).append(l)
        r = {f: _clean(v) for f, v in buf.items()}
        m = ASSESS.search(title)
        prof = [re.sub(r"^[•\-\*]\s*", "", p.strip()) for p in r.get("profile", "").splitlines() if p.strip()]
        lvl = re.match(r"^\((L\d|NG|BL)\)\s*", title)
        rec = {"number": num, "title": ASSESS.sub("", re.sub(r"^\((L\d|NG|BL)\)\s*", "", title)).strip(), "assessment": m.group(1) if m else "",
               "profiles": prof, "level": ({"NG": "Next Generation", "BL": "BitLocker"}.get(lvl.group(1)) or "Level " + lvl.group(1)[1]) if lvl else (min(re.findall(r"Level \d", " ".join(prof))) if re.findall(r"Level \d", " ".join(prof)) else ""),
               **{f: r.get(f, "") for f in ("description", "rationale", "impact", "audit", "remediation", "default", "references", "additional")},
               "cis_controls": _controls(r.get("cis_controls", ""))}
        rec["profile"] = ", ".join(prof)
        recs.append(rec)
    summ = summary_table(lines[app:]); have = {r["number"] for r in recs}; notes = []
    for n, t in summ:
        if n not in have:  # listed in the PDF's summary table but the body has no section for it: import as a stub so nothing is lost
            m = ASSESS.search(t); lvl = re.match(r"^\(L(\d)\)\s*", t)
            recs.append({"number": n, "title": ASSESS.sub("", re.sub(r"^\(L\d\)\s*", "", t)).strip(), "assessment": m.group(1) if m else "", "profiles": [], "profile": "",
                         "level": ("Level " + lvl.group(1)) if lvl else "", **{f: "" for f in ("description", "rationale", "impact", "audit", "remediation", "default", "references")},
                         "additional": "Listed in the benchmark's summary table; the PDF has no detail section for this recommendation.", "cis_controls": [], "stub": True})
            notes.append(f"{n}: summary-table only (no detail section in the PDF) — imported as a stub")
    recs.sort(key=lambda r: [int(x) if x.isdigit() else 0 for x in r["number"].split(".")])
    return {"name": name, "version": vers, "recs": recs, "summary": [n for n, _ in summ], "notes": notes}

def summary_table(lines):
    """numbers of the recommendations listed in the PDF's own Appendix: Summary Table (titles ending (Automated)/(Manual))."""
    out, cur = [], None
    for l in lines[1:]:
        s = l.strip()
        if s.startswith("Appendix:"): break
        if not s or NOISE.match(s): continue
        w = re.match(r"^(\d+)(\.\d+)*\.?(\s|$)", s)
        if cur and w and (cur[0].endswith(".") or int(w.group(1)) < int(cur[0].split(".")[0]) or re.fullmatch(r"\d+", s)):  # long numbers wrap: "18.10.43.6.1." + "1"
            d = re.match(r"^(\d+(?:\.\d+)*\.?)\s*(.*)$", s); cur[0] += d.group(1); cur[1] += " " + d.group(2); continue
        m = re.match(r"^(\d+(?:\.\d+)*\.?)\s{2,}(.*)$", s)
        if m: cur = [m.group(1), m.group(2)]; out.append(cur)
        elif cur: cur[1] += " " + s
    clean = lambda t: re.sub(r"\s+", " ", re.sub(r"(\s+o)+\s*$", "", re.sub(r"[\uf000-\uf8ff\u25a1]", "", t))).strip()
    return [(n, clean(t)) for n, t in out if re.search(r"\((Automated|Manual)\)", clean(t))]

# ---------- tabular ----------
CSV_GUESS = {"number": r"^(ref|rec(ommendation)?\s*#|number|section\s*#|id|control\s*id|rule)", "title": r"^(title|recommendation|name)$",
             "profile": r"profile|level", "assessment": r"assessment|scoring|automated", "description": r"^description",
             "rationale": r"rationale", "impact": r"impact", "audit": r"audit", "remediation": r"remediation|fix", "default": r"default",
             "cis_controls": r"cis[\s_]*controls|safeguard|controls?\s*v8", "references": r"references",
             "mitre": r"mitre|att&?ck", "nist": r"nist"}

def read_table(data, fname):
    if fname.lower().endswith((".xlsx", ".xlsm")):
        from openpyxl import load_workbook
        wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        best = []
        for ws in wb.worksheets:
            rows = [[("" if c is None else str(c)) for c in r] for r in ws.iter_rows(values_only=True)]
            rows = [r for r in rows if any(x.strip() for x in r)]
            if len(rows) > len(best): best = rows
        return best
    t = data.decode("utf-8-sig", "replace")
    try: dia = csv.Sniffer().sniff(t[:4096], delimiters=",;\t|")
    except Exception: dia = csv.excel
    return [r for r in csv.reader(io.StringIO(t), dia) if any(x.strip() for x in r)]

def guess_mapping(header):
    m = {}
    for f, rx in CSV_GUESS.items():
        for i, h in enumerate(header):
            if i not in m.values() and re.search(rx, h.strip(), re.I): m[f] = i; break
    return m

NIST_RX = re.compile(r"\b([A-Z]{2})-(\d{1,2})(?:\s*\((\d{1,2})\))?")
ATTACK_RX = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
def nist_refs(text):
    """NIST SP 800-53 control ids found in free text ('AC-2, SI-4(1)') -> sorted unique ['AC-2', 'SI-4(1)']."""
    return sorted({f"{m.group(1)}-{int(m.group(2))}" + (f"({int(m.group(3))})" if m.group(3) else "") for m in NIST_RX.finditer(str(text or ""))})
def attack_refs(text): return sorted(set(ATTACK_RX.findall(str(text or ""))))

def table_recs(rows, mapping):
    out = []
    for r in rows[1:]:
        g = lambda f: (r[mapping[f]].strip() if f in mapping and mapping[f] is not None and mapping[f] < len(r) else "")
        num, title = g("number"), g("title")
        if not (num or title): continue
        m = ASSESS.search(title); a = g("assessment") or (m.group(1) if m else "")
        lvl = re.search(r"\b(L|Level\s*)([12])\b", g("profile") + " " + title)
        out.append({"number": num or title[:40], "title": ASSESS.sub("", re.sub(r"^\(L\d\)\s*", "", title)).strip(), "assessment": "Automated" if "auto" in a.lower() else ("Manual" if a else ""),
                    "profile": g("profile"), "profiles": [g("profile")] if g("profile") else [], "level": ("Level " + lvl.group(2)) if lvl else "",
                    **{f: g(f) for f in ("description", "rationale", "impact", "audit", "remediation", "default", "references")}, "additional": "",
                    "nist": nist_refs(g("nist")), "attack": attack_refs(g("mitre")),
                    "cis_controls": [{"version": "", "id": x, "title": ""} for x in re.findall(r"\b\d{1,2}\.\d{1,2}\b", g("cis_controls"))]})
    return out

# ---------- structured exports (cis-bench JSON / YAML you produced yourself, and similar) ----------
def _s(v):
    if v is None: return ""
    if isinstance(v, (list, tuple)): return "\n".join(_s(x) for x in v)
    if isinstance(v, dict): return "\n".join(f"{k}: {_s(x)}" for k, x in v.items())
    return re.sub(r"<[^>]+>", "", str(v)).strip()
def _first(d, *keys):
    for k in keys:
        if d.get(k) not in (None, "", []): return d[k]
    return None

def bench_rec(d):
    """One recommendation from a cis-bench style export -> the same record shape the PDF / table importers produce."""
    num = _s(_first(d, "ref", "number", "recommendation", "id", "control_id")); title = _s(d.get("title"))
    if not (num or title): return None
    m = ASSESS.search(title)
    assess = _s(_first(d, "assessment_status", "assessment", "scoring", "automated")) or (m.group(1) if m else "")
    profiles = _first(d, "profiles", "profile", "level", "levels")
    profiles = [_s(x) for x in (profiles if isinstance(profiles, list) else ([profiles] if profiles else []))]
    lvl = re.search(r"\b(?:L|Level\s*)([12])\b", " ".join(profiles) + " " + title)
    ctl = _first(d, "cis_controls", "controls", "cis_safeguards")
    ctl_txt = ctl if isinstance(ctl, str) else json.dumps(ctl) if ctl else ""
    return {"number": num or title[:40], "title": ASSESS.sub("", re.sub(r"^\(L\d\)\s*", "", title)).strip(),
            "assessment": "Automated" if "auto" in assess.lower() else ("Manual" if "manual" in assess.lower() else ""),
            "profiles": profiles, "profile": ", ".join(profiles), "level": ("Level " + lvl.group(1)) if lvl else "",
            "description": _s(d.get("description")), "rationale": _s(d.get("rationale")), "impact": _s(d.get("impact")), "audit": _s(d.get("audit")),
            "remediation": _s(d.get("remediation")), "default": _s(_first(d, "default_value", "default")), "references": _s(d.get("references")), "additional": _s(_first(d, "additional_info", "additional")),
            "cis_controls": [{"version": "", "id": x, "title": ""} for x in re.findall(r"\b\d{1,2}\.\d{1,2}\b", ctl_txt)],
            "nist": nist_refs(_s(_first(d, "nist", "nist_800_53", "nist_controls", "nist_mapping"))),
            "attack": attack_refs(_s(_first(d, "mitre_mapping", "mitre", "attack", "att&ck")))}

def parse_structured(data, fname):
    """cis-bench JSON / YAML export (one benchmark, a list of benchmarks, or a bare list of recommendations) -> parts of kind 'bench'."""
    low = fname.lower()
    if low.endswith((".yaml", ".yml")):
        try: import yaml
        except ImportError: raise ValueError("YAML import needs the PyYAML package (pip install pyyaml); alternatively export JSON or XCCDF with cis-bench")
        obj = yaml.safe_load(data.decode("utf-8-sig", "replace"))
    else: obj = json.loads(data.decode("utf-8-sig", "replace"))
    books = [obj] if isinstance(obj, dict) else (obj if isinstance(obj, list) and obj and isinstance(obj[0], dict) and "recommendations" in obj[0] else [{"recommendations": obj}])
    parts = []
    for b in books:
        recs = [x for x in (bench_rec(d) for d in (b.get("recommendations") or []) if isinstance(d, dict)) if x]
        if not recs: continue
        name = _s(b.get("title")) or os.path.splitext(fname)[0]; ver = _s(b.get("version")).lstrip("vV") or "1.0.0"
        parts.append({"kind": "bench", "fname": fname, "name": name, "version": ver, "recs": recs, "summary": [r["number"] for r in recs], "notes": []})
    return parts or [{"kind": "skip", "fname": fname}]

# ---------- staging ----------
def parse_upload(data, fname):
    """-> list of parts {kind:'pdf'|'table'|'xccdf', fname, ...}"""
    low = fname.lower()
    if low.endswith(".zip"):
        parts = []
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for n in z.namelist():
                if n.endswith("/") or "__MACOSX" in n: continue
                b = z.read(n)
                if n.lower().endswith(".zip"): continue
                parts += parse_upload(b, os.path.basename(n))
        return parts
    if low.endswith(".pdf") or data[:5] == b"%PDF-":
        p = parse_pdf_text(pdf_text(data)); return [{"kind": "pdf", "fname": fname, **p}]
    if low.endswith((".xml",)) and (b"Benchmark" in data[:4000] or b"xccdf" in data[:4000].lower()):
        return [{"kind": "xccdf", "fname": fname, "size": len(data), "_raw": data}]
    if low.endswith((".json", ".yaml", ".yml")): return parse_structured(data, fname)
    if low.endswith((".csv", ".tsv", ".xlsx", ".xlsm")):
        rows = read_table(data, fname)
        return [{"kind": "table", "fname": fname, "header": rows[0] if rows else [], "rows": rows, "mapping": guess_mapping(rows[0] if rows else [])}]
    return [{"kind": "skip", "fname": fname}]

def stats(recs, summary=None):
    s = {"total": len(recs), "automated": sum(r["assessment"] == "Automated" for r in recs), "manual": sum(r["assessment"] == "Manual" for r in recs),
         "l1": sum(r.get("level") == "Level 1" for r in recs), "l2": sum(r.get("level") == "Level 2" for r in recs)}
    for f in ("description", "rationale", "audit", "remediation", "default"): s["has_" + f] = sum(bool(r.get(f)) for r in recs)
    s["has_controls"] = sum(bool(r.get("cis_controls")) for r in recs)
    if summary is not None:
        got = [r["number"] for r in recs]; s["summary"] = len(summary)
        s["missing"] = [n for n in summary if n not in got]; s["extra"] = [n for n in got if n not in summary]
    return s

def guess_product(name):
    n = name.lower()
    for k, v in (("palo alto", ("Firewall", "PAN-OS")), ("fortigate", ("Firewall", "FortiGate")), ("esxi", ("Hypervisor", "VMware ESXi")),
                 ("ubuntu", ("Linux", "Ubuntu")), ("red hat", ("Linux", "RHEL")), ("windows server", ("Windows", "Windows Server")),
                 ("windows", ("Windows", "Windows")), ("cisco", ("Router/Switch", "Cisco IOS"))):
        if k in n: return v
    return ("Other", re.sub(r"^CIS\s+|\s+Benchmark$", "", name)[:40])

# ---------- staging + commit ----------
import uuid, hashlib, base64
from .db import DATA_DIR, q
STAGE_DIR = os.path.join(DATA_DIR, "cis-staging")
DEVICE_TYPES = ["", "Firewall:paloalto", "Firewall:fortinet", "Firewall:cisco asa", "Firewall:juniper", "Hypervisor:vmware", "Server:ubuntu 24.04", "Server:ubuntu 22.04",
                "Server:rhel 9", "Server:rhel 8", "Server:windows server 2022", "Server:windows server 2019", "Server:windows server 2016", "Server:windows server 2025",
                "Workstation:windows 11", "Workstation:windows 10", "Router:cisco", "Switch:cisco", "Switch:arista", "Load Balancer:f5", "Network:*", "Server:*"]
GUESS_DT = [(r"palo alto", "Firewall:paloalto"), (r"fortigate", "Firewall:fortinet"), (r"esxi|vmware", "Hypervisor:vmware"), (r"ubuntu.*24\.04", "Server:ubuntu 24.04"),
            (r"ubuntu.*22\.04", "Server:ubuntu 22.04"), (r"windows server 2025", "Server:windows server 2025"), (r"windows server 2022", "Server:windows server 2022"),
            (r"windows server 2019", "Server:windows server 2019"), (r"windows 11", "Workstation:windows 11"), (r"red hat.*9", "Server:rhel 9"), (r"cisco ios", "Router:cisco")]

def slug(s): return re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")[:60] or "benchmark"

def stage(data, fname):
    os.makedirs(STAGE_DIR, mode=0o700, exist_ok=True)
    import time
    for f in os.listdir(STAGE_DIR):  # abandoned previews expire after a day
        fp = os.path.join(STAGE_DIR, f)
        if time.time() - os.path.getmtime(fp) > 86400: os.remove(fp)
    parts = parse_upload(data, fname); tok = uuid.uuid4().hex[:16]
    for i, p in enumerate(parts):
        if p["kind"] == "xccdf":  # keep the raw xml for the existing XCCDF importer
            open(os.path.join(STAGE_DIR, f"{tok}-{i}.xml"), "wb").write(p.pop("_raw"))
        if p["kind"] in ("pdf", "bench"):
            p["stats"] = stats(p["recs"], p["summary"])
            prod = guess_product(p["name"])[1]; p["product"] = prod
            p["device_type"] = next((v for rx, v in GUESS_DT if re.search(rx, p["name"], re.I)), "")
    json.dump({"fname": fname, "parts": parts}, open(os.path.join(STAGE_DIR, tok + ".json"), "w"))
    return tok

def load(tok):
    if not re.fullmatch(r"[0-9a-f]{16}", tok or ""): raise FileNotFoundError(tok)
    return json.load(open(os.path.join(STAGE_DIR, tok + ".json")))

def discard(tok):
    for f in os.listdir(STAGE_DIR) if os.path.isdir(STAGE_DIR) else []:
        if f.startswith(tok): os.remove(os.path.join(STAGE_DIR, f))

def _disc(r):
    ctl = "\n".join(f"{c.get('version') or ''} {c['id']} {c.get('title') or ''}".strip() for c in r.get("cis_controls") or [])
    parts = [("Description", r.get("description")), ("Rationale", r.get("rationale")), ("Impact", r.get("impact")), ("Default value", r.get("default")),
             ("CIS Controls", ctl), ("Profile", r.get("profile")), ("References", r.get("references")), ("Additional information", r.get("additional")),
             ("MITRE ATT&CK", ", ".join(r.get("attack") or []) or r.get("mitre")), ("NIST SP 800-53", ", ".join(r.get("nist") or []))]
    return "\n\n".join(f"{k}:\n{v}" for k, v in parts if v)

def to_rows(recs):
    return [{"ctrl_id": r["number"], "rule_id": f"CIS {r['number']}", "title": r["title"], "severity": r.get("level") or "",
             "check_text": r.get("audit"), "fix_text": r.get("remediation"), "discussion": _disc(r), "family": r["number"].split(".")[0],
             "automated": r.get("assessment") or None, "baselines": r.get("level") or "",
             "ccis": "", "nist": ",".join(r.get("nist") or [])} for r in recs]

def commit(tok, choices):
    """choices: per part index -> {product, version, device_type, name, mapping(for tables), skip}. Returns [(fid, key, new, changed, same)]."""
    from . import content
    st = load(tok); out = []
    for i, p in enumerate(st["parts"]):
        ch = choices.get(i) or {}
        if ch.get("skip") or p["kind"] == "skip": continue
        if p["kind"] == "xccdf":
            fid, n, t = content.import_xccdf_bytes(open(os.path.join(STAGE_DIR, f"{tok}-{i}.xml"), "rb").read(), p["fname"], "cis")
            out.append((fid, t, n, 0, 0)); continue
        recs = p["recs"] if p["kind"] in ("pdf", "bench") else table_recs(p["rows"], ch.get("mapping") or p["mapping"])
        prod, ver = ch.get("product") or p.get("product") or p["fname"], ch.get("version") or p.get("version") or "1"
        key = f"cis:{slug(prod)}:{slug(ver)}"; rows = to_rows(recs)
        old = {r["ctrl_id"]: hashlib.sha256(json.dumps([r["title"], r["check_text"], r["fix_text"], r["discussion"]]).encode()).hexdigest()
               for r in q("SELECT c.* FROM fw_controls c JOIN frameworks f ON f.id=c.framework_id WHERE f.key=?", (key,))}
        new = sum(r["ctrl_id"] not in old for r in rows)
        same = sum(old.get(r["ctrl_id"]) == hashlib.sha256(json.dumps([r["title"], r["check_text"], r["fix_text"], r["discussion"]]).encode()).hexdigest() for r in rows)
        name = ch.get("name") or p.get("name") or f"CIS {prod} Benchmark"
        fid, n = content.save_framework(key, name, ver, "cis", rows, f"upload:{p['fname']}", ch["device_type"] if ch.get("device_type") is not None else p.get("device_type", ""),
                                        "Licensed CIS Benchmark content uploaded by this organisation — do not redistribute.")
        out.append((fid, key, new, len(rows) - new - same, same))
    discard(tok); return out
