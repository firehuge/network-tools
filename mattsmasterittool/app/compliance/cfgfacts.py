"""B-64 shared fact layer: deterministic parsers for stored or live network configs, with source line numbers.

Each parser works per block or stanza (never one regex over the whole file) on the REDACTED text, so every value and citation is already safe to store or show,
and the line numbers in a citation match the redacted artifact. The raw-bytes SHA-256 is taken before redaction (the backup hash) and the redacted text gets its own.

Vendors: forti (FortiOS config tree), pan (XML export, element line numbers from expat), junos (curly-brace or display-set, both flattened to 'set'-style statements), ios and asa (indentation
hierarchy), f5 (tmsh brace tree, flattened like Junos). A parser that cannot read its input raises Insufficient; callers report error/insufficient, never pass.

facts(doc) returns the vendor-neutral facts the rules and the evidence page share: aaa.servers, aaa.auth_order, accounts.local, banner.present, crypto.ssh,
crypto.tls, log.syslog_targets, mgmt.idle_timeout_min, ntp.auth, ntp.servers, snmp.communities, snmp.v3. No AI and no network access in this module."""
from __future__ import annotations
import hashlib, re
import xml.parsers.expat
import xml.etree.ElementTree as ET
from .redact import redact_config

PARSER = "b64-1"

class Insufficient(Exception):
    pass

def sha(b): return hashlib.sha256(b if isinstance(b, bytes) else b.encode("utf-8", "replace")).hexdigest()

# ---------------------------------------------------------------- IOS / ASA indentation tree
class Node:
    __slots__ = ("text", "line", "kids", "indent")
    def __init__(self, text, line, indent): self.text, self.line, self.kids, self.indent = text, line, [], indent
    def find(self, rx): return [k for k in self.kids if re.match(rx, k.text, re.I)]
    def first(self, rx):
        f = self.find(rx); return f[0] if f else None

def ios_tree(lines):
    root = Node("", 0, -1); stack = [root]; delim = None
    for i, raw in enumerate(lines, 1):
        if delim is not None:   # inside a banner body
            if delim in raw: delim = None
            continue
        s = raw.strip()
        if not s or s == "!" or s.startswith("!") and len(s) < 3 or s in ("exit", "end", "exit-address-family"): continue
        ind = len(raw) - len(raw.lstrip(" "))
        while stack[-1].indent >= ind: stack.pop()
        n = Node(s, i, ind); stack[-1].kids.append(n); stack.append(n)
        m = re.match(r"banner\s+\S+\s+(\^C|\S)(.*)$", s, re.I)
        if m and m.group(1) not in m.group(2): delim = m.group(1)
    return root

# ---------------------------------------------------------------- FortiOS config tree (config / edit / set ... next / end)
def forti_tree(lines):
    """Node tree: 'config system admin' > 'edit "admin"' > 'set accprofile "super_admin"'. next closes an edit, end closes a config. VDOM configs nest the same way."""
    root = Node("", 0, -1); stack = [root]
    for i, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith("#"): continue
        if re.match(r"config\s+\S", s) or re.match(r"edit\s+\S", s):
            n = Node(s, i, 0); stack[-1].kids.append(n); stack.append(n)
        elif s == "next":
            if stack[-1].text.startswith("edit "): stack.pop()
        elif s == "end":
            while len(stack) > 1 and stack[-1].text.startswith("edit "): stack.pop()
            if len(stack) > 1: stack.pop()
        elif re.match(r"(set|unset|append)\s+\S", s): stack[-1].kids.append(Node(s, i, 0))
    return root

# ---------------------------------------------------------------- Junos / F5 brace trees flattened to statements
_TOK = re.compile(r'"[^"]*"|\[[^\]]*\]|[^\s;{}]+')
def brace_stmts(lines, junos=True):
    """[(statement, line)] with each statement the full path ('system login class ops idle-timeout 15'). Inactive Junos subtrees are dropped."""
    out, stack = [], []
    for i, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith(("#", "/*", "*", "##")): continue
        s = re.sub(r"\s+##.*$", "", s)
        opens, closes = s.count("{"), s.count("}")
        body = s.replace("{", " ").replace("}", " ").strip().rstrip(";").strip()
        inactive = body.startswith("inactive:")
        body = body.replace("inactive:", "").strip()
        if opens > closes:   # opens a block
            stack.append((body, inactive)); continue
        if body:
            toks = _TOK.findall(body)
            if not any(x[1] for x in stack) and not inactive:
                if toks and toks[-1].startswith("["):   # 'members [ a b ];'
                    for m in toks[-1].strip("[]").split(): out.append((" ".join([b for b, _ in stack] + toks[:-1] + [m]), i))
                else: out.append((" ".join([b for b, _ in stack] + [body]), i))
        for _ in range(closes - opens):
            if stack: stack.pop()
    return out

def junos_stmts(lines):
    if any(l.startswith("set ") for l in lines):
        off = [l.strip()[len("deactivate "):] for l in lines if l.startswith("deactivate ")]
        out = []
        for i, l in enumerate(lines, 1):
            if not l.startswith("set "): continue
            p = l.strip()[4:]
            if any(p == d or p.startswith(d + " ") for d in off): continue
            out.append((p, i))
        return out
    return brace_stmts(lines)

# ---------------------------------------------------------------- PAN-OS XML with line numbers
def pan_xml(text):
    if re.search(r"<!DOCTYPE|<!ENTITY", text): raise Insufficient("DTD not accepted")
    p = xml.parsers.expat.ParserCreate(); stack, holder = [], {}
    def start(tag, attrs):
        el = ET.Element(tag, attrs); el.set("__line", str(p.CurrentLineNumber)); el.text = ""
        if stack: stack[-1].append(el)
        else: holder["root"] = el
        stack.append(el)
    def end(tag): stack.pop()
    def chars(d):
        if stack: stack[-1].text += d
    p.StartElementHandler, p.EndElementHandler, p.CharacterDataHandler = start, end, chars
    try: p.Parse(text, True)
    except xml.parsers.expat.ExpatError as e: raise Insufficient(f"XML does not parse ({e})")
    return holder.get("root")

def ln(el): return int(el.get("__line") or 0)
def tx(el): return (el.text or "").strip() if el is not None else ""
def members(el, path): return [tx(m) for m in el.findall(path) if tx(m)] if el is not None else []

# ---------------------------------------------------------------- document
class Doc:
    """One config artifact: raw hash, redacted text and lines, the vendor parse. vendor in asa|f5|forti|ios|junos|pan."""
    def __init__(self, raw, vendor, artifact_id=None, collected_at=None, source_kind="backup", raw_sha=None):
        raw = (raw or "").replace("\r\n", "\n")
        if not raw.strip(): raise Insufficient("empty configuration")
        self.vendor, self.artifact_id, self.collected_at, self.source_kind = vendor, artifact_id, collected_at, source_kind
        self.sha256 = raw_sha or sha(raw); self.red = redact_config(raw)
        if vendor == "pan": self.red = re.sub(r"<(redacted(?::\w+)?)>", r"[\1]", self.red)   # the marker must not look like an XML tag
        self.redacted_sha256 = sha(self.red)
        self.lines = self.red.split("\n")
        if len(self.lines) != len(raw.split("\n")): raise Insufficient("redaction changed the line count; citations would not match")
        if vendor in ("ios", "asa"):
            self.tree = ios_tree(self.lines)
            if not self.tree.kids or not any(re.match(r"(hostname|interface|ASA Version|version)\b", k.text, re.I) for k in self.tree.kids): raise Insufficient("not an IOS/ASA running-config")
        elif vendor == "forti":
            self.tree = forti_tree(self.lines)
            if not any(k.text.startswith("config ") and re.match(r"config (system|firewall|log|vdom)\b", k.text) for k in self.tree.kids): raise Insufficient("not a FortiOS configuration")
        elif vendor == "junos":
            self.stmts = junos_stmts(self.lines)
            if not any(s.startswith(("system ", "security ", "interfaces ")) for s, _ in self.stmts): raise Insufficient("not a Junos configuration")
        elif vendor == "f5":
            self.stmts = brace_stmts(self.lines, junos=False)
            if not any(s.startswith(("sys ", "ltm ", "net ", "security ", "auth ", "apm ")) for s, _ in self.stmts): raise Insufficient("not a BIG-IP tmsh configuration")
        elif vendor == "pan":
            i = self.red.find("<")
            if i < 0: raise Insufficient("not XML")
            body = re.sub(r"<\?xml[^>]*\?>", "", self.red[i:], count=1)   # keep line numbers: the prefix and the declaration become blank
            self.xml = pan_xml(re.sub(r"[^\n]", "", self.red[:i]) + body)
            if self.xml is not None and self.xml.tag != "config": self.xml = self.xml.find(".//config")   # API reply <response><result><config>
            if self.xml is None or self.xml.find("devices") is None: raise Insufficient("not a PAN-OS configuration export")
        else:
            raise Insufficient(f"no config parser for vendor {vendor!r}")

    def cite(self, n): return {"line": n, "text": self.lines[n - 1].strip()[:300]} if 0 < n <= len(self.lines) else None
    def st(self, rx): return [(s, n) for s, n in self.stmts if re.match(rx, s)]
    def top(self, rx): return self.tree.find(rx)
    def artifact(self): return {"id": self.artifact_id, "sha256": self.sha256, "redacted_sha256": self.redacted_sha256, "collected_at": self.collected_at}

def F(fact, value, line, scope="global"): return {"fact": fact, "scope": scope, "value": value, "line": line}

# ---------------------------------------------------------------- shared facts per vendor
def _ios_facts(d):
    out = []; t = d.tree
    for n in t.find(r"(tacacs-server host|radius-server host)\s"): out.append(F("aaa.servers", n.text.split()[2], n.line))
    for n in t.find(r"(tacacs|radius) server \S+"):
        a = n.first(r"address ipv[46] ")
        if a: out.append(F("aaa.servers", a.text.split()[2], a.line, n.text))
    for n in t.find(r"aaa-server \S+ (\(\S+\)\s+)?host "): out.append(F("aaa.servers", n.text.split()[-1], n.line))
    for n in t.find(r"aaa authentication login "): out.append(F("aaa.auth_order", n.text.split()[4:], n.line, n.text.split()[3]))
    for n in t.find(r"logging (host\s+)?(\S+\s+)?\d+\.\d+\.\d+\.\d+"):
        ips = re.findall(r"\d+\.\d+\.\d+\.\d+", n.text); out.append(F("log.syslog_targets", ips[0], n.line))
    for n in t.find(r"ntp server "): out.append(F("ntp.servers", next((x for x in n.text.split()[2:] if re.match(r"[\d.:a-fA-F]+$|\S+\.\S+", x) and x not in ("vrf", "key")), ""), n.line))
    a = t.first(r"ntp authenticate"); out.append(F("ntp.auth", bool(a) and bool(t.find(r"ntp trusted-key")), a.line if a else 0))
    for n in t.find(r"snmp-server community "): out.append(F("snmp.communities", n.text.split()[2], n.line))
    for n in t.find(r"snmp-server (group \S+ v3|user \S+ \S+ v3)"): out.append(F("snmp.v3", n.text.split()[2], n.line))
    for n in t.find(r"banner (motd|login|exec)"): out.append(F("banner.present", True, n.line, n.text.split()[1]))
    for n in t.find(r"username \S+"):
        m = re.search(r"privilege (\d+)", n.text); out.append(F("accounts.local", {"name": n.text.split()[1], "role": f"privilege {m.group(1)}" if m else "privilege 1"}, n.line))
    for n in t.find(r"line (vty|con|console)"):
        e = n.first(r"exec-timeout ")
        if e:
            p = e.text.split(); out.append(F("mgmt.idle_timeout_min", int(p[1]) + (1 if len(p) > 2 and int(p[2]) > 0 else 0), e.line, n.text))
    for n in t.find(r"(ssh|console) timeout \d+"): out.append(F("mgmt.idle_timeout_min", int(n.text.split()[-1]), n.line, n.text.split()[0]))
    for n in t.find(r"ip ssh (version|server algorithm encryption)|ssh cipher encryption"): out.append(F("crypto.ssh", n.text, n.line))
    for n in t.find(r"(ip http tls-version|ssl server-version|ip http secure-ciphersuite|ssl cipher)"): out.append(F("crypto.tls", n.text, n.line))
    return out

def _jun_facts(d):
    out = []
    for s, n in d.st(r"system (tacplus-server|radius-server) \S+"): out.append(F("aaa.servers", s.split()[2], n))
    for s, n in d.st(r"system authentication-order "): out.append(F("aaa.auth_order", s.split()[2], n))
    for s, n in d.st(r"system syslog host \S+"): out.append(F("log.syslog_targets", s.split()[3], n, " ".join(s.split()[4:6])))
    for s, n in d.st(r"system ntp server \S+"): out.append(F("ntp.servers", s.split()[3], n))
    keys = d.st(r"system ntp authentication-key "); tk = d.st(r"system ntp trusted-key ")
    out.append(F("ntp.auth", bool(keys and tk), (keys or tk or [("", 0)])[0][1]))
    for s, n in d.st(r"snmp community \S+"): out.append(F("snmp.communities", s.split()[2], n))
    for s, n in d.st(r"snmp v3 usm local-engine user \S+"): out.append(F("snmp.v3", s.split()[5], n))
    for s, n in d.st(r"system login (message|announcement) "): out.append(F("banner.present", True, n, s.split()[2]))
    seen = set()
    for s, n in d.st(r"system login user \S+ class \S+"):
        u = s.split()[3]; seen.add(u); out.append(F("accounts.local", {"name": u, "role": s.split()[5]}, n))
    for s, n in d.st(r"system login user \S+"):
        u = s.split()[3]
        if u not in seen: seen.add(u); out.append(F("accounts.local", {"name": u, "role": None}, n))
    for s, n in d.st(r"system login class \S+ idle-timeout \d+"): out.append(F("mgmt.idle_timeout_min", int(s.split()[-1]), n, "login class " + s.split()[3]))
    for s, n in d.st(r"system services ssh (ciphers|macs|key-exchange|protocol-version) "): out.append(F("crypto.ssh", " ".join(s.split()[3:]), n))
    for s, n in d.st(r"system services web-management https "): out.append(F("crypto.tls", " ".join(s.split()[3:]), n))
    return out

def _f5_facts(d):
    out = []
    for s, n in d.st(r"auth (tacacs|radius-server) \S+ (servers|server) "): out.append(F("aaa.servers", s.split()[-1], n))
    for s, n in d.st(r"auth source type "): out.append(F("aaa.auth_order", s.split()[-1], n))
    for s, n in d.st(r"sys syslog remote-servers \S+ host "): out.append(F("log.syslog_targets", s.split()[-1], n))
    for s, n in d.st(r"sys ntp servers "): out.append(F("ntp.servers", s.split()[-1], n))
    out.append(F("ntp.auth", bool(d.st(r"sys ntp .*(key|restrict)")), 0))
    for s, n in d.st(r"sys snmp communities \S+ community-name "): out.append(F("snmp.communities", s.split()[-1], n))
    for s, n in d.st(r"sys snmp users \S+ username "): out.append(F("snmp.v3", s.split()[-1], n))
    for s, n in d.st(r"sys (global-settings gui-security-banner-text|sshd banner-text) "): out.append(F("banner.present", True, n))
    for s, n in d.st(r"auth user \S+ partition-access \S+ role \S+"): out.append(F("accounts.local", {"name": s.split()[2], "role": s.split()[-1]}, n))
    for s, n in d.st(r"sys sshd inactivity-timeout \d+"): out.append(F("mgmt.idle_timeout_min", -(-int(s.split()[-1]) // 60), n, "sshd"))
    for s, n in d.st(r"sys httpd auth-pam-idle-timeout \d+"): out.append(F("mgmt.idle_timeout_min", -(-int(s.split()[-1]) // 60), n, "httpd"))
    for s, n in d.st(r"sys httpd ssl-(ciphersuite|protocol) "): out.append(F("crypto.tls", " ".join(s.split()[2:]), n))
    return out

def _pan_facts(d):
    out = []; x = d.xml
    for dev in x.findall("devices/entry"):
        sysn = dev.find("deviceconfig/system")
        if sysn is not None:
            for tag in ("primary-ntp-server", "secondary-ntp-server"):
                a = sysn.find(f"ntp-servers/{tag}/ntp-server-address")
                if a is not None: out.append(F("ntp.servers", tx(a), ln(a)))
                au = sysn.find(f"ntp-servers/{tag}/authentication-type")
                if au is not None: out.append(F("ntp.auth", au.find("none") is None, ln(au), tag))
            lb = sysn.find("login-banner")
            if lb is not None and tx(lb): out.append(F("banner.present", True, ln(lb)))
        st = dev.find("deviceconfig/setting/management")
        if st is not None:
            it = st.find("idle-timeout")
            if it is not None: out.append(F("mgmt.idle_timeout_min", int(tx(it) or 0), ln(it), "management"))
    for scope in (x.find("shared"), *x.findall("devices/entry/vsys/entry")):
        if scope is None: continue
        for e in scope.findall("log-settings/syslog/entry/server/entry"):
            s = e.find("server"); out.append(F("log.syslog_targets", tx(s), ln(s if s is not None else e)))
        for e in scope.findall("server-profile/tacplus/entry/server/entry") + scope.findall("server-profile/radius/entry/server/entry"):
            a = e.find("address") if e.find("address") is not None else e.find("ip-address"); out.append(F("aaa.servers", tx(a), ln(e)))
    for e in x.findall("mgt-config/users/entry"):
        role = e.find("permissions/role-based")
        r = next(iter(role), None) if role is not None else None
        out.append(F("accounts.local", {"name": e.get("name"), "role": (r.tag + (":" + tx(r) if tx(r) else "")) if r is not None else None}, ln(e)))
    for e in x.findall("devices/entry/deviceconfig/system/snmp-setting/access-setting/version/v2c/snmp-community-string"): out.append(F("snmp.communities", tx(e), ln(e)))
    for e in x.findall("devices/entry/deviceconfig/system/snmp-setting/access-setting/version/v3/users/entry"): out.append(F("snmp.v3", e.get("name"), ln(e)))
    for e in x.findall("shared/ssl-tls-service-profile/entry/protocol-settings/min-version"): out.append(F("crypto.tls", "min-version " + tx(e), ln(e)))
    for e in x.findall("devices/entry/deviceconfig/system/ssh/profiles/mgmt-profiles/entry/ciphers"): out.append(F("crypto.ssh", "ciphers set", ln(e)))
    return out

def _forti_facts(d):
    out = []
    def walk(n):
        for k in n.kids:
            yield k; yield from walk(k)
    def val(n, key):
        for k in n.kids:
            m = re.match(r"set\s+" + key + r"\s+(.*)$", k.text)
            if m: return m.group(1).strip().strip('"'), k.line
        return None, 0
    for b in [n for n in walk(d.tree) if n.text.startswith("config ")]:
        path = b.text[7:].strip()
        if re.fullmatch(r"log syslogd\d? setting", path):
            st, _l = val(b, "status"); sv, l2 = val(b, "server")
            if st == "enable" and sv: out.append(F("log.syslog_targets", sv, l2))
        elif path == "system global":
            v, l = val(b, "admintimeout")
            out.append(F("mgmt.idle_timeout_min", int(v) if v and v.isdigit() else 5, l, "admintimeout"))
            pb, l = val(b, "pre-login-banner")
            if pb == "enable": out.append(F("banner.present", True, l))
        elif path == "system admin":
            for e in b.kids:
                if e.text.startswith("edit "):
                    ap, l = val(e, "accprofile"); out.append(F("accounts.local", {"name": e.text[5:].strip().strip('"'), "role": ap}, l or e.line))
        elif path == "system ntp":
            for e in walk(b):
                if e.text.startswith("config ntpserver"):
                    for x in walk(e):
                        m = re.match(r"set\s+server\s+(\S+)", x.text)
                        if m: out.append(F("ntp.servers", m.group(1).strip('"'), x.line))
        elif path == "system snmp community":
            for e in b.kids:
                if e.text.startswith("edit "): out.append(F("snmp.communities", "community " + e.text[5:].strip(), e.line))
    return out

def facts(d):
    fn = {"ios": _ios_facts, "asa": _ios_facts, "junos": _jun_facts, "f5": _f5_facts, "pan": _pan_facts, "forti": _forti_facts}[d.vendor]
    return sorted(fn(d), key=lambda f: (f["fact"], f["line"], str(f["scope"])))
