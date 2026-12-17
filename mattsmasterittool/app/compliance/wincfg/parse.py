"""B-64 Windows parsers: turn the text a Windows host exports into facts that keep the file and 1-based line they came from.

Inputs (all plain text; nothing here touches a host or the network):
  secedit /export INF            sections [System Access] [Event Audit] [Kerberos Policy] [Registry Values] [Privilege Rights] [Group Membership]
  auditpol /get /category:* /r   CSV
  gpresult /x                    XML (parsed with expat; DTDs and entities are refused)
  reg export                     .reg files (REGEDIT4 / Version 5.00, UTF-16LE or UTF-8)
  Format-List output / CSV       firewall profiles, Defender preferences and status, features, services, local users and groups, TPM, OS facts
  manage-bde -status             BitLocker volumes
Redaction is line by line and never changes the number of lines, so a citation's line number is the same in the raw and the redacted text."""
from __future__ import annotations
import csv, io, re
import xml.parsers.expat as expat

# ---------------------------------------------------------------- text
def decode(raw: bytes) -> str:
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"): return raw.decode("utf-16", "replace")
    if raw.startswith(b"\xef\xbb\xbf"): return raw[3:].decode("utf-8", "replace")
    if len(raw) >= 4 and raw[1:2] == b"\x00" and raw[3:4] == b"\x00": return raw.decode("utf-16-le", "replace")      # UTF-16LE without a BOM
    return raw.decode("utf-8", "replace")

def split_lines(text: str):
    text = text.replace("\x00", "")
    lines = text.split("\n")
    if lines and lines[-1] == "": lines.pop()
    return [l.rstrip("\r") for l in lines]

# ---------------------------------------------------------------- redaction (Windows-aware; redact_config would mangle 'ClearTextPassword = 0')
_SECRET_NAME = re.compile(r"(default)?password$|passwd|^secret|secret$|apikey|api_key|privatekey|private_key|^token$|credential|pwd$|sharedsecret", re.I)
_RECOVERY = re.compile(r"\b(?:\d{6}-){7}\d{6}\b")
_XML_SECRET = re.compile(r'(\b(?:cpassword|password|newcpassword)=")[^"]*(")', re.I)
_KV_SECRET = re.compile(r"^(\s*(?:recovery\s*password|password|secret|api[ _-]?key|token)\s*[:=]\s*)\S.*$", re.I)

def redact_reg_lines(lines):
    """Hide string values of secret-looking names and binary blobs of 64+ bytes; the line count is unchanged."""
    out, hide = [], False
    for l in lines:
        if hide:                                   # continuation of a hidden hex value
            out.append("  <redacted>"); hide = l.rstrip().endswith("\\"); continue
        m = re.match(r'^("(?:[^"\\]|\\.)*"|@)=(.*)$', l)
        if m:
            name = m.group(1).strip('"'); val = m.group(2)
            if val.startswith('"') and _SECRET_NAME.search(name.replace("\\\\", "\\").split("\\")[-1]):
                out.append(f'{m.group(1)}="<redacted>"'); continue
            hm = re.match(r"^hex(?:\([0-9a-fA-F]+\))?:(.*)$", val)
            if hm and hm.group(1).count(",") + 1 >= 64:
                out.append(f"{m.group(1)}=hex:<redacted>"); hide = l.rstrip().endswith("\\"); continue
        out.append(l)
    return out

def redact_lines(kind, lines):
    if kind == "reg": return redact_reg_lines(lines)
    out = []
    for l in lines:
        l = _RECOVERY.sub("<redacted-recovery-password>", l)
        if kind == "xml": l = _XML_SECRET.sub(r"\1<redacted>\2", l)
        elif kind in ("kv", "bde", "csv"): l = _KV_SECRET.sub(r"\1<redacted>", l)
        out.append(l)
    return out

# ---------------------------------------------------------------- registry (.reg)
HIVE = {"HKEY_LOCAL_MACHINE": "HKLM", "HKEY_CURRENT_USER": "HKCU", "HKEY_USERS": "HKU", "HKEY_CLASSES_ROOT": "HKCR", "HKEY_CURRENT_CONFIG": "HKCC"}

def norm_key(k):
    k = k.strip().strip("\\")
    head, _, tail = k.partition("\\")
    head = HIVE.get(head.upper(), head.upper())
    tail = re.sub(r"(?i)^(SYSTEM\\)ControlSet00\d", r"\1CurrentControlSet", tail)
    tail = re.sub(r"(?i)\\ControlSet00\d\\", r"\\CurrentControlSet\\", tail)
    return (head + "\\" + tail).rstrip("\\") if tail else head

def _unq(s):
    return re.sub(r"\\(.)", r"\1", s[1:-1]) if len(s) >= 2 and s[0] == s[-1] == '"' else s

def _hex_bytes(s):
    s = re.sub(r"\\\s*", "", s).strip()
    return bytes(int(x, 16) for x in s.split(",") if x.strip()) if s else b""

class RegVal:
    __slots__ = ("key", "name", "kind", "value", "line")
    def __init__(self, key, name, kind, value, line): self.key, self.name, self.kind, self.value, self.line = key, name, kind, value, line

def parse_reg(lines):
    """-> (keys, roots). keys: {key.lower(): {'key': name, 'line': n, 'values': {name.lower(): RegVal}}}. roots: the first key of the export (what was exported recursively)."""
    keys, roots, cur, i, n = {}, [], None, 0, len(lines)
    if not lines or not re.match(r"^(Windows Registry Editor Version 5\.00|REGEDIT4)\s*$", lines[0].strip().lstrip("\ufeff")): return None
    while i < n:
        l = lines[i]; ln = i + 1; i += 1
        s = l.strip()
        if not s or s.startswith(";"): continue
        if s.startswith("[") and s.endswith("]"):
            if s.startswith("[-"): cur = None; continue
            k = norm_key(s[1:-1]); cur = keys.setdefault(k.lower(), {"key": k, "line": ln, "values": {}})
            if not roots: roots.append(k)
            continue
        if cur is None: continue
        while s.endswith("\\") and i < n:       # continuation
            s = s[:-1] + lines[i].strip(); i += 1
        m = re.match(r'^("(?:[^"\\]|\\.)*"|@)=(.*)$', s)
        if not m: continue
        name = "" if m.group(1) == "@" else _unq(m.group(1)); v = m.group(2).strip()
        if v.startswith('"'): kind, val = "sz", _unq(v)
        elif v.lower().startswith("dword:"): kind, val = "dword", int(v[6:], 16)
        elif v.lower().startswith("hex(b):"): kind, val = "qword", int.from_bytes(_hex_bytes(v[7:]), "little")
        elif v.lower().startswith("hex(2):"): kind, val = "expand_sz", _hex_bytes(v[7:]).decode("utf-16-le", "replace").rstrip("\x00")
        elif v.lower().startswith("hex(7):"): kind, val = "multi_sz", [x for x in _hex_bytes(v[7:]).decode("utf-16-le", "replace").split("\x00") if x]
        elif v.lower().startswith("hex"): kind, val = "binary", v.split(":", 1)[-1]
        else: continue
        cur["values"][name.lower()] = RegVal(cur["key"], name, kind, val, ln)
    return keys, roots

class RegStore:
    """All exported keys of a bundle. get() tells apart a value that is absent from a key that was never exported."""
    def __init__(self): self.files = []        # (path, keys, roots)
    def add(self, path, parsed):
        if parsed: self.files.append((path, parsed[0], [r.lower() for r in parsed[1]]))
    def absent_roots(self, lines):
        self.absent = [norm_key(l.split(None, 1)[1]).lower() for l in lines if l.upper().startswith("ABSENT ")] if lines else []
    absent = ()
    def covered(self, key):
        k = key.lower()
        if any(k == r or k.startswith(r + "\\") for _, _, roots in self.files for r in roots): return True
        return any(k == r or k.startswith(r + "\\") for r in self.absent)
    def get(self, hive, path, name):
        """-> ('found', RegVal, file) | ('absent', None, None) | ('uncovered', None, None)"""
        key = norm_key(hive + "\\" + path); k = key.lower()
        for fpath, keys, _ in self.files:
            e = keys.get(k)
            if e and name.lower() in e["values"]: return "found", e["values"][name.lower()], fpath
        return ("absent", None, None) if self.covered(key) else ("uncovered", None, None)
    def key_values(self, hive, path):
        key = norm_key(hive + "\\" + path).lower()
        for fpath, keys, _ in self.files:
            if key in keys: return fpath, keys[key]
        return None, None
    def subkeys(self, hive, path):
        key = norm_key(hive + "\\" + path).lower() + "\\"
        return sorted({(fp, e["key"], e["line"]) for fp, keys, _ in self.files for k, e in keys.items() if k.startswith(key)})

# ---------------------------------------------------------------- secedit INF
class Inf:
    def __init__(self): self.sections = {}      # section lower -> {key lower: (key, value, line)}
    def get(self, section, key):
        return self.sections.get(section.lower(), {}).get(key.lower())
    def has(self, section): return section.lower() in self.sections

def parse_inf(lines):
    inf, cur = Inf(), None
    for n, l in enumerate(lines, 1):
        s = l.strip()
        if not s or s.startswith(";"): continue
        m = re.match(r"^\[(.+)\]$", s)
        if m: cur = inf.sections.setdefault(m.group(1).strip().lower(), {}); continue
        if cur is None or "=" not in s: continue
        k, v = s.split("=", 1); cur[k.strip().lower()] = (k.strip(), v.strip(), n)
    return inf if inf.sections else None

def inf_registry(inf):
    """[Registry Values]: 'MACHINE\\Software\\...\\Name=4,1' -> {(path lower, name lower): (type, value, line)}."""
    out = {}
    for k, (key, v, ln) in (inf.sections.get("registry values") or {}).items():
        path, _, name = key.rpartition("\\"); path = re.sub(r"(?i)^MACHINE\\", "", path)
        t, _, val = v.partition(",")
        kind = {"1": "sz", "2": "expand_sz", "3": "binary", "4": "dword", "7": "multi_sz"}.get(t.strip(), "sz")
        if kind == "dword":
            try: val = int(val.strip())
            except ValueError: pass
        elif kind == "sz": val = val.strip().strip('"')
        elif kind == "multi_sz": val = [x for x in re.split(r"[|,]", val) if x]
        out[(norm_key("HKLM\\" + path).lower(), name.lower())] = (kind, val, ln)
    return out

def split_principals(v):
    return [t.strip().strip('"') for t in v.split(",") if t.strip()]

# ---------------------------------------------------------------- auditpol /r CSV
def parse_csv(lines):
    """-> (header, rows) where a row is {'_line': n, col: value}. Skips PowerShell's '#TYPE' line."""
    idx = [i for i, l in enumerate(lines) if l.strip() and not l.startswith("#TYPE")]
    if not idx: return None
    start = idx[0]; body = lines[start:]
    rd = csv.reader(io.StringIO("\n".join(body)))
    try: header = next(rd)
    except StopIteration: return None
    header = [h.strip().lstrip("\ufeff") for h in header]
    rows, ln = [], start + 1
    for row in rd:
        ln += 1
        if not row or not any(c.strip() for c in row): continue
        d = {h: (row[i].strip() if i < len(row) else "") for i, h in enumerate(header)}; d["_line"] = ln
        rows.append(d)
    return header, rows

def audit_key(name): return re.sub(r"^(Audit\s+)+", "", name.strip(), flags=re.I).lower()

def parse_auditpol(lines):
    t = parse_csv(lines)
    if not t or "Subcategory" not in t[0]: return None
    out = {}
    for r in t[1]:
        inc = r.get("Inclusion Setting", "")
        out[audit_key(r["Subcategory"])] = (r["Subcategory"], inc, r["_line"])
    return out or None

# ---------------------------------------------------------------- Format-List blocks (Get-NetFirewallProfile, Get-MpPreference, Get-Tpm, os facts ...)
def parse_blocks(lines):
    """Blocks of 'Key : value' lines separated by blank lines -> [{key lower: (value, line)}]. A line starting with whitespace continues the previous value."""
    blocks, cur, last = [], {}, None
    for n, l in enumerate(lines, 1):
        if not l.strip():
            if cur: blocks.append(cur); cur, last = {}, None
            continue
        m = re.match(r"^([A-Za-z0-9_.\- ]+?)\s*:\s?(.*)$", l)
        if m and not l[0].isspace():
            last = m.group(1).strip().lower()
            if last in cur: blocks.append(cur); cur = {}
            cur[last] = (m.group(2).strip(), n)
        elif last and l[0].isspace(): v, ln = cur[last]; cur[last] = ((v + " " + l.strip()).strip(), ln)
    if cur: blocks.append(cur)
    return blocks

def truthy(v):
    s = str(v).strip().lower()
    return True if s in ("true", "1", "yes", "on", "enabled") else False if s in ("false", "0", "no", "off", "disabled") else None

def to_int(v):
    try: return int(str(v).strip())
    except (TypeError, ValueError): return None

# ---------------------------------------------------------------- manage-bde -status
def parse_bde(lines):
    vols, cur, inprot = [], None, False
    for n, l in enumerate(lines, 1):
        m = re.match(r"^Volume\s+([A-Za-z]:)\s*(?:\[(.*?)\])?(?:\s*\[(.*?)\])?", l.strip())
        if m and l.lstrip().startswith("Volume"):
            cur = {"mount": m.group(1).upper(), "label": m.group(2) or "", "kind": m.group(3) or "", "line": n, "protectors": [], "lines": {}}; vols.append(cur); inprot = False; continue
        if cur is None: continue
        kv = re.match(r"^\s+([A-Za-z][A-Za-z ]+?):\s*(.*)$", l)
        if kv:
            k = kv.group(1).strip().lower(); v = kv.group(2).strip(); inprot = (k == "key protectors")
            cur[k] = v; cur["lines"][k] = n
            if inprot and v and v != "None Found": cur["protectors"].append((v, n))
            continue
        if inprot and re.match(r"^\s{4,}\S", l): cur["protectors"].append((l.strip(), n))
        elif not l.strip(): inprot = False
    return vols or None

def parse_bitlocker_ps(lines):
    out = []
    for b in parse_blocks(lines):
        if "mountpoint" in b:
            out.append({"mount": b["mountpoint"][0].upper().rstrip("\\"), "line": b["mountpoint"][1], "kind": b.get("volumetype", ("", 0))[0], "protection": b.get("protectionstatus", ("", 0)),
                        "status": b.get("volumestatus", ("", 0)), "method": b.get("encryptionmethod", ("", 0)), "protectors": b.get("keyprotector", ("", 0))})
    return out or None

# ---------------------------------------------------------------- XML (gpresult /x) with line numbers
class XNode:
    __slots__ = ("tag", "attrs", "text", "kids", "line", "parent")
    def __init__(self, tag, attrs, line, parent): self.tag, self.attrs, self.text, self.kids, self.line, self.parent = tag, attrs, "", [], line, parent
    def find_all(self, tag):
        out = []
        for k in self.kids:
            if k.tag == tag: out.append(k)
            out.extend(k.find_all(tag))
        return out
    def child(self, tag): return next((k for k in self.kids if k.tag == tag), None)
    def ctext(self, tag): c = self.child(tag); return c.text.strip() if c is not None else ""

def parse_xml(text):
    p = expat.ParserCreate(); root = XNode("#doc", {}, 0, None); cur = [root]
    def refuse(*a, **k): raise expat.ExpatError("DTD / entity declarations are not accepted")
    p.EntityDeclHandler = refuse; p.StartDoctypeDeclHandler = refuse; p.ExternalEntityRefHandler = lambda *a: 0
    def start(name, attrs):
        n = XNode(re.sub(r"^[^:]+:", "", name), attrs, p.CurrentLineNumber, cur[-1]); cur[-1].kids.append(n); cur.append(n)
    def end(name): cur.pop()
    def cdata(d): cur[-1].text += d
    p.StartElementHandler, p.EndElementHandler, p.CharacterDataHandler = start, end, cdata
    p.Parse(text.lstrip("\ufeff"), True)
    return root.kids[0] if root.kids else None
