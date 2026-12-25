"""Juniper Junos over NETCONF (RFC 6241 / RFC 6242): read-only collection and a backup + rollback hardening apply-path.

* NETCONF client (JunosNetconfClient): Paramiko SSH 'netconf' subsystem with RFC 6242 end-of-message framing (base 1.0 ']]>]]>' and
  chunked 1.1), strict timeouts, an injectable transport for offline tests, and XXE-safe XML parsing (any '<!DOCTYPE' / '<!ENTITY' is
  rejected before parsing). Log collection only reads an allow-list of log files and redacts secrets.
* Firmware / end-of-life: offline Junos release catalog (End of Engineering / End of Support dates from Juniper's published Junos OS
  Dates & Milestones) and a model parser; each snapshot is stored per organization.
* Hardening apply-path: pre-flight backup (stored encrypted, SHA-256 recorded) -> dry run (lock, load set commands, candidate diff,
  commit check, discard, unlock; nothing is committed) -> safe apply with 'commit confirmed' and automatic rollback on any failure ->
  explicit rollback (rollback 1, or restore the stored pre-flight backup). Management-interface filter / ACL lines and lines with
  unreplaced <placeholders> are never applied automatically. Every apply, rollback and failure is written to the hash-chained audit log.
Backups, collected logs and end-of-life snapshots are always scoped to the device's organization (org_id)."""
import csv, datetime as dt, hashlib, io, json, re, socket, time
import xml.etree.ElementTree as ET


def escape(text):
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&apos;"))
from fastapi import APIRouter, Request, Depends, Form, HTTPException
from fastapi.responses import HTMLResponse, Response, JSONResponse
from ..db import q, ex, now, conn
from ..main import user, render, audit
from ..main_p2 import go

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS junos_backups(id INTEGER PRIMARY KEY, org_id INTEGER, asset_id INTEGER NOT NULL, ts TEXT, who TEXT,
  sha256 TEXT, size INTEGER, body_enc TEXT, source TEXT DEFAULT 'netconf', kind TEXT DEFAULT 'preflight');
CREATE INDEX IF NOT EXISTS ix_junos_backups_asset ON junos_backups(asset_id, id);
CREATE TABLE IF NOT EXISTS junos_logs(id INTEGER PRIMARY KEY, org_id INTEGER, asset_id INTEGER NOT NULL, ts TEXT, who TEXT,
  log_file TEXT, line_count INTEGER, body TEXT, sha256 TEXT);
CREATE INDEX IF NOT EXISTS ix_junos_logs_asset ON junos_logs(asset_id, id);
CREATE TABLE IF NOT EXISTS junos_eol_snapshots(id INTEGER PRIMARY KEY, org_id INTEGER, asset_id INTEGER NOT NULL, ts TEXT, who TEXT,
  hostname TEXT, model TEXT, version TEXT, branch TEXT, release_type TEXT, end_of_engineering TEXT, end_of_support TEXT, status TEXT);
CREATE INDEX IF NOT EXISTS ix_junos_eol_asset ON junos_eol_snapshots(asset_id, id);
CREATE TABLE IF NOT EXISTS junos_hardening_runs(id INTEGER PRIMARY KEY, org_id INTEGER, asset_id INTEGER NOT NULL, ts TEXT, who TEXT,
  mode TEXT, status TEXT, backup_id INTEGER, commands_count INTEGER, skipped TEXT, diff TEXT, detail TEXT, rollback_status TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS ix_junos_runs_asset ON junos_hardening_runs(asset_id, id);
CREATE TABLE IF NOT EXISTS junos_pki_certs(id INTEGER PRIMARY KEY, org_id INTEGER, asset_id INTEGER NOT NULL, ts TEXT, who TEXT,
  kind TEXT NOT NULL, cert_id TEXT NOT NULL, subject TEXT, issuer TEXT, not_after TEXT, days_left INTEGER, status TEXT, ca_profile TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS ix_junos_pki_asset ON junos_pki_certs(asset_id, id);
"""

DELIM = b"]]>]]>"
NC = "urn:ietf:params:xml:ns:netconf:base:1.0"
BASE11 = "urn:ietf:params:netconf:base:1.1"
MAX_MSG = 32 * 1024 * 1024
SAFE_LOGS = ("messages", "interactive-commands", "chassisd", "kmd", "security")
MAX_LOG_LINES = 1000
CLIENT_HELLO = ('<?xml version="1.0" encoding="UTF-8"?><hello xmlns="' + NC + '"><capabilities>'
                '<capability>urn:ietf:params:netconf:base:1.0</capability><capability>' + BASE11 + '</capability>'
                '</capabilities></hello>').encode()


class NetconfError(Exception):
    """A NETCONF / transport failure. Messages never contain credentials."""


class UnsafeXML(NetconfError):
    """The device sent XML with a DTD or entity declaration; it is refused before parsing."""


# ---------------------------------------------------------------- XML safety
def safe_parse(data):
    """Parse XML, refusing DTDs and entity declarations (XXE / entity expansion) before any parser sees the text."""
    raw = data.encode("utf-8", "replace") if isinstance(data, str) else bytes(data or b"")
    low = raw.lower().replace(b"\x00", b"")
    if b"<!doctype" in low or b"<!entity" in low:
        raise UnsafeXML("refused XML with a DOCTYPE or ENTITY declaration")
    try:
        from ..safe_xml import safe_fromstring
        return safe_fromstring(raw, max_bytes=MAX_MSG)
    except ValueError as e:
        raise UnsafeXML(str(e))
    except ET.ParseError as e:
        raise NetconfError(f"invalid XML from device: {e}")


def _ln(tag): return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _find(el, name):
    for x in el.iter():
        if _ln(x.tag) == name: return x
    return None


def _text(el, name):
    x = _find(el, name)
    return (x.text or "").strip() if x is not None else ""


def rpc_errors(reply):
    out = []
    for x in reply.iter():
        if _ln(x.tag) == "rpc-error":
            msg = _text(x, "error-message") or _text(x, "error-tag") or "rpc-error"
            out.append(msg.strip())
    return out


# ---------------------------------------------------------------- transports
class ParamikoTransport:
    """Real transport: SSH to the device, 'netconf' subsystem, pinned host key (same policy as other MMIT SSH connections)."""

    def __init__(self, host, port, username, password, timeout=20):
        import paramiko
        self.timeout = timeout
        self.client = paramiko.SSHClient()
        from .. import sshpin; sshpin.apply(self.client, host, port)
        try:
            self.client.connect(host, port=int(port or 830), username=username, password=password, timeout=timeout,
                                banner_timeout=timeout, auth_timeout=timeout, allow_agent=False, look_for_keys=False)
            tr = self.client.get_transport()
            if tr is None:
                raise NetconfError("NETCONF SSH transport unavailable")
            self.chan = tr.open_session(timeout=timeout)
            self.chan.settimeout(timeout)
            self.chan.invoke_subsystem("netconf")
        except Exception as e:
            self.client.close()
            raise NetconfError(f"NETCONF SSH connection failed: {type(e).__name__}")
        self.chan.settimeout(timeout)

    def send(self, data): self.chan.sendall(data)

    def recv(self, n=65536):
        try: return self.chan.recv(n)
        except socket.timeout: raise NetconfError("NETCONF read timed out")

    def close(self):
        try: self.chan.close()
        finally: self.client.close()


# ---------------------------------------------------------------- client
class JunosNetconfClient:
    """NETCONF client for Junos. Pass an open transport (real or mock), or host credentials to open ParamikoTransport."""

    def __init__(self, transport=None, host=None, port=830, username=None, password=None, timeout=20):
        self.timeout = timeout
        self.t = transport if transport is not None else ParamikoTransport(host, port, username, password, timeout)
        self.buf = b""
        self.chunked = False
        self.mid = 0
        self.server_caps = []
        self._hello()

    # framing
    def _fill(self):
        chunk = self.t.recv(65536)
        if not chunk: raise NetconfError("NETCONF connection closed by device")
        self.buf += chunk
        if len(self.buf) > MAX_MSG: raise NetconfError("NETCONF message too large")

    def _read_eom(self):
        while DELIM not in self.buf: self._fill()
        msg, _, self.buf = self.buf.partition(DELIM)
        return msg.strip()

    def _read_chunked(self):
        """RFC 6242 chunked framing: LF HASH chunk-size LF chunk-data ... LF HASH HASH LF."""
        out = b""
        while True:
            while True:
                m = re.match(rb"\n#(?:(\d+)|(#))\n", self.buf)
                if m: break
                if len(self.buf) > 16 and not re.match(rb"\n#\d*#?\Z", self.buf): raise NetconfError("bad NETCONF chunked framing")
                self._fill()
            if m.group(2):
                self.buf = self.buf[m.end():]
                return out
            n = int(m.group(1))
            if n <= 0 or n > MAX_MSG: raise NetconfError("bad NETCONF chunk size")
            start = m.end()
            while len(self.buf) < start + n: self._fill()
            out += self.buf[start:start + n]
            self.buf = self.buf[start + n:]
            if len(out) > MAX_MSG: raise NetconfError("NETCONF message too large")

    def read_message(self):
        if self.chunked: return self._read_chunked()
        return self._read_eom()

    def send_message(self, xml):
        data = xml if isinstance(xml, bytes) else xml.encode()
        if self.chunked:
            self.t.send(b"\n#" + str(len(data)).encode() + b"\n" + data + b"\n##\n")
        else:
            self.t.send(data + b"\n" + DELIM + b"\n")

    def _hello(self):
        hello = self._read_eom()
        el = safe_parse(hello)
        if _ln(el.tag) != "hello": raise NetconfError("expected a NETCONF <hello> from the device")
        self.server_caps = [(c.text or "").strip() for c in el.iter() if _ln(c.tag) == "capability"]
        self.t.send(CLIENT_HELLO + b"\n" + DELIM + b"\n")
        self.chunked = BASE11 in self.server_caps
        if self.chunked: self.buf = self.buf.lstrip(b"\r\n")   # whitespace after the hello's ]]>]]> delimiter

    def close(self):
        try:
            self.send_message(f'<rpc message-id="{self._next()}" xmlns="{NC}"><close-session/></rpc>')
        except Exception: _ignored = True  # best effort cleanup
        try: self.t.close()
        except Exception: _ignored = True  # best effort cleanup

    def __enter__(self): return self
    def __exit__(self, *a): self.close()

    def _next(self): self.mid += 1; return self.mid

    def rpc(self, body):
        """Send one RPC and return the parsed <rpc-reply>. Raises NetconfError on <rpc-error>."""
        self.send_message(f'<rpc message-id="{self._next()}" xmlns="{NC}">{body}</rpc>')
        reply = safe_parse(self.read_message())
        errs = rpc_errors(reply)
        if errs: raise NetconfError("; ".join(errs)[:400])
        return reply

    # reads
    def get_software_info(self):
        r = self.rpc("<get-software-information/>")
        return {"hostname": _text(r, "host-name"), "model": _text(r, "product-model"),
                "version": _text(r, "junos-version") or _text(r, "version")}

    def get_config(self, fmt="set"):
        if fmt not in ("set", "text", "xml", "json"): raise ValueError("unsupported configuration format")
        r = self.rpc(f'<get-configuration format="{fmt}"/>')
        if fmt in ("set", "text"):
            x = _find(r, "configuration-" + fmt)
            return (x.text or "") if x is not None else ""
        x = _find(r, "configuration")
        return ET.tostring(x, encoding="unicode") if x is not None else ""

    def get_logs(self, log_file="messages", lines=100):
        name = str(log_file or "").strip()
        if name not in SAFE_LOGS:
            raise ValueError("log file not allowed; choose one of: " + ", ".join(SAFE_LOGS))
        try: n = int(lines)
        except (TypeError, ValueError): raise ValueError("lines must be a number")
        n = max(1, min(n, MAX_LOG_LINES))
        r = self.rpc(f"<get-log><filename>{escape(name)}</filename></get-log>")
        content = []
        for fc in r.iter():
            if _ln(fc.tag) == "file-content": content.append(fc.text or "")
        text = "\n".join(content) if content else "".join((x.text or "") for x in r.iter() if _ln(x.tag) == "output")
        text = "\n".join(text.splitlines()[-n:])
        return redact_secrets(text)

    # candidate / commit
    def lock_candidate(self): self.rpc("<lock><target><candidate/></target></lock>")
    def unlock_candidate(self): self.rpc("<unlock><target><candidate/></target></unlock>")
    def discard_changes(self): self.rpc("<discard-changes/>")

    def load_set_commands(self, commands, action="set"):
        cmds = [c.strip() for c in commands if c and c.strip()]
        if not cmds: raise ValueError("no commands to load")
        for c in cmds:
            if not re.match(r"^(set|delete|activate|deactivate|insert|rename|copy|annotate)\b", c):
                raise ValueError("only set-form commands can be loaded")
        if action not in ("set", "override"): raise ValueError("bad load action")
        body = escape("\n".join(cmds))
        self.rpc(f'<load-configuration format="set" action="{action}"><configuration-set>{body}</configuration-set></load-configuration>')

    def get_candidate_diff(self):
        r = self.rpc('<get-configuration compare="rollback" rollback="0" format="text"/>')
        x = _find(r, "configuration-output")
        if x is None: x = _find(r, "configuration-text")
        return ((x.text or "") if x is not None else "").strip()

    def commit_check(self): self.rpc("<commit-configuration><check/></commit-configuration>")

    def commit_confirmed(self, minutes=5):
        m = max(1, min(int(minutes), 60))
        self.rpc(f"<commit-configuration><confirmed/><confirm-timeout>{m}</confirm-timeout></commit-configuration>")

    def commit_confirm(self): self.rpc("<commit-configuration/>")
    def commit(self): self.rpc("<commit-configuration/>")

    def rollback_and_commit(self, rollback_id=1):
        rid = int(rollback_id)
        if not 0 <= rid <= 49: raise ValueError("rollback id must be 0..49")
        self.rpc(f'<load-configuration rollback="{rid}"/>')
        self.rpc("<commit-configuration/>")

    def get_pki_certs(self):
        """Read-only PKI local and CA certificate inventory via Junos operational RPCs."""
        out = []
        for kind, tag in (("local", "get-pki-local-certificate"), ("ca", "get-pki-ca-certificate")):
            try:
                reply = self.rpc(f"<{tag}/>")
            except NetconfError:
                continue
            for el in reply.iter():
                ln = _ln(el.tag)
                if ln not in ("pkid-x509-certificate-information", "x509-certificate", "ca-certificate", "local-certificate"):
                    continue
                cid = _text(el, "certificate-id") or _text(el, "identifier") or _text(el, "ca-profile")
                if not cid:
                    continue
                subj = _text(el, "subject") or _text(el, "subject-name") or _text(el, "recipient")
                iss = _text(el, "issuer") or _text(el, "issuer-name") or _text(el, "issued-by")
                na = _text(el, "not-after") or _text(el, "validity-not-after") or _text(el, "expiration-date")
                cap = _text(el, "ca-profile") or (cid if kind == "ca" else "")
                out.append({"kind": kind, "cert_id": cid, "subject": subj, "issuer": iss, "not_after": na, "ca_profile": cap})
        return out

    def load_pki_cert(self, kind, name, filename, key_filename=""):
        """Operational RPC to load a CA or local X.509 certificate staged under /var/tmp/."""
        if not _PKI_NAME.match(name or ""):
            raise ValueError("certificate/profile name must be 1-64 alphanumeric, dot, dash, or underscore characters")
        if not _PKI_FILE.match(filename or ""):
            raise ValueError("certificate filename must be under /var/tmp/ with safe characters only")
        if kind == "ca":
            return self.rpc(f"<load-pki-ca-certificate><ca-profile>{escape(name)}</ca-profile><filename>{escape(filename)}</filename></load-pki-ca-certificate>")
        if kind == "local":
            kf = ""
            if key_filename:
                if not _PKI_FILE.match(key_filename):
                    raise ValueError("key filename must be under /var/tmp/ with safe characters only")
                kf = f"<key>{escape(key_filename)}</key>"
            return self.rpc(f"<load-pki-local-certificate><certificate-id>{escape(name)}</certificate-id><filename>{escape(filename)}</filename>{kf}</load-pki-local-certificate>")
        raise ValueError("kind must be 'ca' or 'local'")


def redact_secrets(text):
    from . import cfgredact
    return cfgredact.redact(text or "", "juniper")


# ---------------------------------------------------------------- firmware / end of life
# branch: (first release, End of Engineering, End of Support, type). Source: Juniper "Junos OS Dates & Milestones" (support.juniper.net/support/eol/software/junos/).
JUNOS_EOL = {
    "21.2": ("2021-06-29", "2024-06-29", "2024-12-29", "EEOL"),
    "21.3": ("2021-09-23", "2023-09-23", "2024-03-23", "EOL"),
    "21.4": ("2021-12-20", "2024-12-20", "2025-06-20", "EEOL"),
    "22.1": ("2022-03-24", "2024-03-24", "2024-09-24", "EOL"),
    "22.2": ("2022-06-23", "2025-06-23", "2025-12-23", "EEOL"),
    "22.3": ("2022-09-28", "2024-09-28", "2025-03-28", "EOL"),
    "22.4": ("2022-12-22", "2025-12-22", "2026-06-22", "EEOL"),
    "23.1": ("2023-03-31", "2023-12-31", "2024-03-31", "EOL"),
    "23.2": ("2023-06-23", "2028-06-23", "2028-12-23", "EEOL"),
    "23.4": ("2023-12-26", "2028-12-26", "2029-06-26", "EEOL"),
    "24.2": ("2024-07-19", "2029-07-19", "2030-01-19", "EEOL"),
    "24.4": ("2024-12-29", "2029-12-29", "2030-06-29", "EEOL"),
    "25.2": ("2025-06-30", "2030-06-30", "2030-12-30", "EEOL"),
    "25.4": ("2025-12-22", "2030-12-22", "2031-06-22", "EEOL"),
    "26.2": ("2026-06-29", "2031-06-29", "2031-12-29", "EEOL"),
}
APPROACHING_DAYS = 180
KNOWN_MODELS = ("VSRX", "VSRX3", "SRX300", "SRX320", "SRX340", "SRX345", "SRX380", "SRX550", "SRX1500", "SRX1600", "SRX2300", "SRX4100",
                "SRX4200", "SRX4600", "SRX5400", "SRX5600", "SRX5800", "EX2300", "EX3400", "EX4300", "EX4400", "EX4600", "EX4650",
                "QFX5100", "QFX5110", "QFX5120", "QFX5200", "QFX5210", "MX204", "MX240", "MX480", "MX960", "MX10003")


def parse_model(model):
    """Normalise a product-model string such as 'vsrx', 'SRX345', 'ex4300-48t' -> 'vSRX', 'SRX345', 'EX4300' (family when unknown)."""
    m = re.sub(r"[^A-Za-z0-9]", "", str(model or "")).upper()
    if not m: return ""
    if m.startswith("VSRX"): return "vSRX"
    for k in sorted(KNOWN_MODELS, key=len, reverse=True):
        if m.startswith(k): return k
    g = re.match(r"(SRX|EX|QFX|MX|PTX|ACX)\d*", m)
    return g.group(0) if g else m


def parse_branch(version):
    m = re.search(r"(\d+)\.(\d+)", str(version or ""))
    return f"{int(m.group(1))}.{int(m.group(2))}" if m else ""


def classify_eol(version, model="", today=None):
    """-> dict(version, branch, model, release_type, end_of_engineering, end_of_support, status supported|approaching_eol|eol|unknown)."""
    today = today or dt.date.today()
    br = parse_branch(version)
    out = {"version": str(version or ""), "branch": br, "model": parse_model(model), "release_type": "", "end_of_engineering": "",
           "end_of_support": "", "status": "unknown"}
    row = JUNOS_EOL.get(br)
    if row:
        frs, eoe, eos, typ = row
        out.update(release_type=typ, end_of_engineering=eoe, end_of_support=eos)
        d = dt.date.fromisoformat(eos)
        out["status"] = "eol" if today >= d else ("approaching_eol" if (d - today).days <= APPROACHING_DAYS else "supported")
    elif br and tuple(int(x) for x in br.split(".")) < (21, 2):
        out["status"] = "eol"; out["release_type"] = "older than catalog"
    return out


# ---------------------------------------------------------------- storage (tenant scoped)
def _org(aid):
    a = q("SELECT org_id FROM assets WHERE id=?", (aid,), one=True)
    return a["org_id"] if a else None


def _enc(text):
    from .. import keyvault
    return keyvault.encrypt_bytes((text or "").encode())


def _dec(tok):
    from .. import keyvault
    return keyvault.decrypt_bytes(tok).decode() if tok else ""


def sha256(text): return hashlib.sha256((text or "").encode()).hexdigest()


def save_backup(aid, body, who, kind="preflight"):
    h = sha256(body)
    return ex("INSERT INTO junos_backups(org_id, asset_id, ts, who, sha256, size, body_enc, source, kind) VALUES(?,?,?,?,?,?,?,?,?)",
              (_org(aid), aid, now(), who, h, len(body or ""), _enc(body), "netconf", kind))


def backup_body(bid, aid):
    r = q("SELECT * FROM junos_backups WHERE id=? AND asset_id=?", (bid, aid), one=True)
    return _dec(r["body_enc"]) if r else None


def save_logs(aid, log_file, text, who):
    text = redact_secrets(text)
    return ex("INSERT INTO junos_logs(org_id, asset_id, ts, who, log_file, line_count, body, sha256) VALUES(?,?,?,?,?,?,?,?)",
              (_org(aid), aid, now(), who, log_file, len(text.splitlines()), text, sha256(text)))


def save_eol(aid, info, who):
    c = classify_eol(info.get("version"), info.get("model"))
    return ex("INSERT INTO junos_eol_snapshots(org_id, asset_id, ts, who, hostname, model, version, branch, release_type, end_of_engineering, end_of_support, status) "
              "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (_org(aid), aid, now(), who, info.get("hostname") or "", c["model"], c["version"], c["branch"],
                                                 c["release_type"], c["end_of_engineering"], c["end_of_support"], c["status"])), c


# ---------------------------------------------------------------- hardening apply-path
_MGMT_ACL = re.compile(r"^(?:interfaces\s+(?:lo0|fxp0|em0|em1|me0|fxp1|re\d:\w+)\b.*\bfilter\b|firewall\b.*\b(?:protect-?re|management|mgmt)\b|"
                       r"interfaces\b.*\bfilter\b.*\b(?:management|mgmt)\b|routing-options\b.*\bfilter\b)", re.I)
_PLACEHOLDER = re.compile(r"<[^>]+>")


def screen_commands(commands):
    """Split suggested commands into (apply, skipped). Comments/blank lines dropped; management-interface ACL/filter lines and
    lines with unreplaced <placeholders> are skipped (never applied automatically)."""
    ok, skipped = [], []
    for raw in commands or []:
        c = (raw or "").strip()
        if not c or c.startswith("#"): continue
        m = re.match(r"^(set|delete|activate|deactivate)\s+(.*)$", c)
        if not m: skipped.append((c, "not a set-form command")); continue
        if _PLACEHOLDER.search(c): skipped.append((c, "placeholder must be filled in by an administrator")); continue
        if _MGMT_ACL.search(m.group(2)): skipped.append((c, "management-interface ACL/filter is never applied automatically")); continue
        ok.append(c)
    return ok, skipped


def suggested_commands(aid):
    from . import harden
    rep = harden.junos_report(aid)
    if not rep: return []
    return [l for l in (rep.get("script") or "").splitlines() if l.strip() and not l.strip().startswith("#")]


def open_client(aid):
    """Open a live NETCONF session using the device's saved SSH config-backup connection. Tests replace this function."""
    from . import netcfg
    t = q("SELECT * FROM cfg_targets WHERE asset_id=?", (aid,), one=True)
    if not t or t.get("vendor") != "juniper" or (t.get("method") or "ssh") != "ssh":
        raise NetconfError("no Junos SSH config-backup connection is saved for this device")
    cr = netcfg._creds(t) or {}
    if not cr.get("username") or not cr.get("password"):
        raise NetconfError("no SSH login is attached to this device's config-backup connection")
    a = q("SELECT ip FROM assets WHERE id=?", (aid,), one=True) or {}
    host = t.get("host") or a.get("ip")
    port = int(t.get("port") or cr.get("port") or 830)
    return JunosNetconfClient(host=host, port=port, username=cr["username"], password=cr["password"])


def _audit(u, text, aid, outcome="success"):
    from . import auditlog
    audit(u, text, target=f"asset #{aid}", outcome=outcome, event_type="configuration")
    auditlog.seal()


def _run_row(aid, who, mode, status, backup_id=None, cmds=0, skipped=(), diff="", detail="", rollback_status=""):
    import json
    return ex("INSERT INTO junos_hardening_runs(org_id, asset_id, ts, who, mode, status, backup_id, commands_count, skipped, diff, detail, rollback_status) "
              "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (_org(aid), aid, now(), who, mode, status, backup_id, cmds, json.dumps(list(skipped)),
                                                 redact_secrets(diff or "")[:20000], (detail or "")[:2000], rollback_status))


def _unlock(c):
    try: c.unlock_candidate(); return True
    except Exception: return False


def preflight_backup(c, aid, who):
    body = c.get_config("set")
    if not (body or "").strip(): raise NetconfError("device returned an empty configuration; refusing to continue without a backup")
    return save_backup(aid, body, who, "preflight"), sha256(body)


def dry_run(aid, u, commands=None, client=None):
    """Lock -> load -> candidate diff -> commit check -> discard -> unlock. Nothing is committed."""
    who = u["username"] if u else "system"
    cmds, skipped = screen_commands(suggested_commands(aid) if commands is None else commands)
    c = client or open_client(aid)
    res = {"ok": False, "diff": "", "skipped": skipped, "commands": cmds, "backup_id": None, "detail": ""}
    try:
        res["backup_id"], bsha = preflight_backup(c, aid, who)
        if not cmds:
            res.update(ok=True, detail="no hardening commands to apply")
        else:
            locked = False
            try:
                c.lock_candidate(); locked = True
                c.discard_changes()
                c.load_set_commands(cmds)
                res["diff"] = c.get_candidate_diff()
                c.commit_check()
                res.update(ok=True, detail="dry run passed commit check; candidate discarded")
            except NetconfError as e:
                res["detail"] = f"dry run failed: {e}"
            finally:
                if locked:
                    try: c.discard_changes()
                    except Exception: _ignored = True  # best effort cleanup
                    _unlock(c)
    except NetconfError as e:
        res["detail"] = f"dry run failed: {e}"
    finally:
        if client is None: c.close()
    res["run_id"] = _run_row(aid, who, "dry_run", "dry_run_ok" if res["ok"] else "dry_run_failed", res["backup_id"], len(cmds), skipped, res["diff"], res["detail"])
    _audit(u, f"Junos hardening dry run on asset #{aid}: {'passed' if res['ok'] else 'failed'} ({len(cmds)} commands, backup #{res['backup_id']})", aid,
           "success" if res["ok"] else "failure")
    return res


def _default_health(c):
    info = c.get_software_info()
    return bool(info.get("version") or info.get("hostname"))


def safe_apply(aid, u, commands=None, client=None, health_check=None, confirm_minutes=5):
    """Backup -> lock -> load -> commit check -> commit confirmed N -> health check -> confirm -> unlock.
    Any failure discards the candidate (before commit) or rolls back to the previous commit (after commit), then unlocks."""
    who = u["username"] if u else "system"
    cmds, skipped = screen_commands(suggested_commands(aid) if commands is None else commands)
    c = client or open_client(aid)
    res = {"ok": False, "skipped": skipped, "commands": cmds, "backup_id": None, "detail": "", "rollback_status": "", "diff": ""}
    committed = False; locked = False
    try:
        res["backup_id"], _ = preflight_backup(c, aid, who)
        if not cmds:
            res.update(ok=True, detail="no hardening commands to apply")
        else:
            c.lock_candidate(); locked = True
            c.discard_changes()
            c.load_set_commands(cmds)
            res["diff"] = c.get_candidate_diff()
            c.commit_check()
            c.commit_confirmed(confirm_minutes); committed = True
            healthy = (health_check or _default_health)(c)
            if not healthy: raise NetconfError("post-commit health check failed")
            c.commit_confirm()
            res.update(ok=True, detail=f"applied with commit confirmed {confirm_minutes} and confirmed")
    except Exception as e:
        res["detail"] = f"apply failed: {e}" if not isinstance(e, NetconfError) else f"apply failed: {e}"
        if committed:
            try: c.rollback_and_commit(1); res["rollback_status"] = "rolled back to previous commit (rollback 1)"
            except Exception as e2: res["rollback_status"] = f"automatic rollback 1 FAILED: {e2}; device reverts on its own when commit confirmed {confirm_minutes} expires"
        else:
            try: c.discard_changes(); res["rollback_status"] = "candidate discarded; running configuration unchanged"
            except Exception as e2: res["rollback_status"] = f"discard failed: {e2}"
    finally:
        if locked: _unlock(c)
        if client is None:
            try: c.close()
            except Exception: _ignored = True  # best effort cleanup
    status = "applied" if res["ok"] else ("failed_rolled_back" if committed else "failed_discarded")
    res["status"] = status
    res["run_id"] = _run_row(aid, who, "apply", status, res["backup_id"], len(cmds), skipped, res["diff"], res["detail"], res["rollback_status"])
    _audit(u, f"Junos hardening apply on asset #{aid}: {status} ({len(cmds)} commands, backup #{res['backup_id']})"
           + (f"; {res['rollback_status']}" if res["rollback_status"] else ""), aid, "success" if res["ok"] else "failure")
    return res


def explicit_rollback(aid, u, backup_id=None, client=None):
    """Undo: 'rollback 1' + commit, or restore a stored pre-flight backup (load override of its set lines) + commit."""
    who = u["username"] if u else "system"
    c = client or open_client(aid)
    res = {"ok": False, "detail": "", "rollback_status": ""}
    locked = False
    try:
        body = None
        if backup_id is not None:
            body = backup_body(int(backup_id), aid)
            if body is None: raise NetconfError("stored backup not found for this device")
        c.lock_candidate(); locked = True
        c.discard_changes()
        if body is None:
            c.rollback_and_commit(1); how = "rollback 1"
        else:
            lines = [l for l in body.splitlines() if l.strip().startswith(("set ", "deactivate ", "activate "))]
            c.load_set_commands(lines, action="override")
            c.commit_check(); c.commit(); how = f"restored stored backup #{int(backup_id)}"
        res.update(ok=True, detail=how, rollback_status=how)
    except Exception as e:
        res["detail"] = f"rollback failed: {e}"
        res["rollback_status"] = "rollback failed"
        try: c.discard_changes()
        except Exception: _ignored = True  # best effort cleanup
    finally:
        if locked: _unlock(c)
        if client is None:
            try: c.close()
            except Exception: _ignored = True  # best effort cleanup
    res["run_id"] = _run_row(aid, who, "rollback", "rolled_back" if res["ok"] else "rollback_failed", backup_id, 0, (), "", res["detail"], res["rollback_status"])
    _audit(u, f"Junos rollback on asset #{aid}: {res['detail']}", aid, "success" if res["ok"] else "failure")
    return res


def collect(aid, u, log_file="messages", lines=100, client=None):
    """Read software info (store an end-of-life snapshot) and one allow-listed log file (redacted)."""
    who = u["username"] if u else "system"
    if log_file not in SAFE_LOGS: raise ValueError("log file not allowed")
    c = client or open_client(aid)
    try:
        info = c.get_software_info()
        eid, cls = save_eol(aid, info, who)
        text = c.get_logs(log_file, lines)
        lid = save_logs(aid, log_file, text, who)
    finally:
        if client is None: c.close()
    _audit(u, f"Junos collection on asset #{aid}: software {cls['version'] or 'unknown'} ({cls['status']}), log {log_file}", aid)
    return {"eol_id": eid, "log_id": lid, "classification": cls, "info": info}


# ---------------------------------------------------------------- web routes (session, CSRF middleware, Network/ISSO, tenant scope)
def _guard(u, aid, write=False):
    from .harden import _asset_guard
    return _asset_guard(u, aid, write=write)


def _same_origin(request):
    from . import fwretrieve
    fwretrieve._same_origin(request)



# ---------------------------------------------------------------- Junos PKI cert inventory, push & renewal
_PKI_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_PKI_FILE = re.compile(r"^/var/tmp/[A-Za-z0-9_.-]{1,96}$")


def classify_cert_expiry(not_after, today=None, warn_days=30):
    """Parse Junos certificate not-after timestamp and classify renewal status."""
    today = today or dt.date.today()
    s = (not_after or "").strip()
    if not s:
        return None, "unknown"
    parsed = None
    clean = re.sub(r"\s*(UTC|GMT|Z)$", "", s).strip()
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%b %d %H:%M:%S %Y", "%b %d %Y"):
        try:
            parsed = dt.datetime.strptime(clean[:20].strip(), fmt).date()
            break
        except ValueError:
            continue
    if parsed is None:
        # Junos 23.x PKI format: "06- 4-2035 11:04 UTC" (MM-DD-YYYY with optional spaces)
        jm = re.search(r"\b(\d{1,2})\s*-\s*(\d{1,2})\s*-\s*(\d{4})\b", s)
        if jm:
            try:
                parsed = dt.date(int(jm.group(3)), int(jm.group(1)), int(jm.group(2)))
            except ValueError:
                parsed = None
    if parsed is None:
        m = re.search(r"(\d{4}-\d{2}-\d{2})", s)
        if m:
            parsed = dt.date.fromisoformat(m.group(1))
    if parsed is None:
        return None, "unknown"
    days = (parsed - today).days
    if days < 0:
        return days, "expired"
    if days <= warn_days:
        return days, "expiring_soon"
    return days, "valid"


def save_pki_certs(aid, certs, who, today=None):
    org_id = _org(aid)
    ts = now()
    ex("DELETE FROM junos_pki_certs WHERE asset_id=?", (aid,))
    saved = []
    for c in certs or []:
        days, st = classify_cert_expiry(c.get("not_after"), today=today)
        rid = ex(
            "INSERT INTO junos_pki_certs(org_id, asset_id, ts, who, kind, cert_id, subject, issuer, not_after, days_left, status, ca_profile) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (org_id, aid, ts, who, c.get("kind") or "local", c.get("cert_id") or "", redact_secrets(c.get("subject") or ""),
             redact_secrets(c.get("issuer") or ""), c.get("not_after") or "", days, st, c.get("ca_profile") or ""),
        )
        saved.append({"id": rid, "kind": c.get("kind") or "local", "cert_id": c.get("cert_id") or "",
                      "subject": c.get("subject") or "", "issuer": c.get("issuer") or "",
                      "not_after": c.get("not_after") or "", "days_left": days, "status": st,
                      "ca_profile": c.get("ca_profile") or ""})
    return saved


def collect_certs(aid, u, client=None, today=None):
    """Read-only collection of local and CA PKI certificates from Junos via NETCONF."""
    who = u["username"] if u else "system"
    c = client or open_client(aid)
    try:
        raw = c.get_pki_certs()
    finally:
        if client is None:
            c.close()
    saved = save_pki_certs(aid, raw, who, today=today)
    exp = sum(1 for x in saved if x["status"] in ("expiring_soon", "expired"))
    _audit(u, f"Junos PKI cert inventory on asset #{aid}: {len(saved)} cert(s), {exp} expiring/expired", aid)
    return {"certs": saved, "expiring_count": exp}


def push_pki_profile(aid, u, ca_profile, cert_id="", ca_filename="", local_filename="", key_filename="",
                     revocation_disable=True, confirm_minutes=5, client=None, health_check=None):
    """Push/renew a lab CA profile + optional CA/local certificate load on Junos using commit confirmed + rollback."""
    who = u["username"] if u else "system"
    if not _PKI_NAME.match(ca_profile or ""):
        raise ValueError("ca_profile must be 1-64 alphanumeric, dot, dash, or underscore characters")
    if cert_id and not _PKI_NAME.match(cert_id):
        raise ValueError("cert_id must be 1-64 alphanumeric, dot, dash, or underscore characters")
    cmds = [f"set security pki ca-profile {ca_profile} ca-identity {ca_profile}"]
    if revocation_disable:
        cmds.append(f"set security pki ca-profile {ca_profile} revocation-check disable")
    c = client or open_client(aid)
    res = {"ok": False, "backup_id": None, "ca_profile": ca_profile, "cert_id": cert_id, "detail": "", "rollback_status": ""}
    try:
        bid, _ = preflight_backup(c, aid, who)
        res["backup_id"] = bid
        c.lock_candidate()
        try:
            c.load_set_commands(cmds)
            c.commit_check()
            c.commit_confirmed(confirm_minutes)
            hc = health_check or _default_health
            if not hc(c):
                raise NetconfError("post-commit PKI health check failed")
            c.commit_confirm()
        except Exception as e:
            try:
                c.discard_changes()
            except Exception:
                pass
            try:
                c.rollback_and_commit(1)
                res["rollback_status"] = "rolled back automatically"
            except Exception:
                res["rollback_status"] = f"auto-rollback failed; commit confirmed expires in {confirm_minutes} min"
            res["detail"] = str(e)
            _run_row(aid, who, "pki_push", "rolled_back", backup_id=bid, cmds=len(cmds), detail=res["detail"], rollback_status=res["rollback_status"])
            _audit(u, f"Junos PKI push failed on asset #{aid} ({ca_profile}): {res['detail']}", aid, outcome="failure")
            return res
        finally:
            _unlock(c)
        if ca_filename:
            c.load_pki_cert("ca", ca_profile, ca_filename)
        if cert_id and local_filename:
            c.load_pki_cert("local", cert_id, local_filename, key_filename=key_filename)
        certs = save_pki_certs(aid, c.get_pki_certs(), who)
        res["ok"] = True
        res["certs_count"] = len(certs)
        res["detail"] = f"configured CA profile {ca_profile}" + (f" and loaded cert {cert_id}" if cert_id and local_filename else "")
        _run_row(aid, who, "pki_push", "applied", backup_id=bid, cmds=len(cmds), detail=res["detail"])
        _audit(u, f"Junos PKI push succeeded on asset #{aid}: {res['detail']}", aid)
        return res
    finally:
        if client is None:
            c.close()


# ---------------------------------------------------------------- Junos log parsing & SIEM conversion
_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+"
    r"(?:(?P<host>[A-Za-z0-9_.-]+)\s+)?(?P<proc>[A-Za-z0-9_.-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<rest>.*)$"
)
_KV_RE = re.compile(r'([a-zA-Z0-9_-]+)="([^"]*)"')
_CSV_DANGER = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(v):
    s = "" if v is None else str(v)
    return ("'" + s) if s and s[0] in _CSV_DANGER else s


def _cef_hdr(v):
    return str(v or "").replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _cef_val(v):
    return str(v or "").replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ").replace("\r", " ")


def parse_junos_log_lines(text, hostname=""):
    """Parse Junos syslog / SRX RT_FLOW / UI_CMDLINE / sshd lines into structured SIEM-ready event dicts (secrets redacted)."""
    clean = redact_secrets(text or "")
    events = []
    for raw in clean.splitlines():
        line = raw.strip()
        if not line:
            continue
        m = _SYSLOG_RE.match(line)
        if m:
            ts, host, proc, pid, rest = m.group("ts"), m.group("host") or hostname or "junos", m.group("proc"), m.group("pid") or "", m.group("rest")
        else:
            ts, host, proc, pid, rest = "", hostname or "junos", "junos", "", line
        tag = "JUNOS_EVENT"
        body = rest
        tm = re.match(r"^([A-Z][A-Z0-9_]{2,48}):\s*(.*)$", rest)
        if tm:
            tag, body = tm.group(1), tm.group(2)
        kv = dict(_KV_RE.findall(body))
        action = "info"
        sev = 3
        if "DENY" in tag or "DROP" in tag or "FAILED" in tag or "REJECT" in tag:
            action, sev = "deny", 7
        elif "RT_IDS" in tag or "ATTACK" in tag:
            action, sev = "alert", 8
        elif "CREATE" in tag or "ALLOW" in tag or "ACCEPTED" in tag or "COMPLETED" in tag:
            action, sev = "allow", 3
        elif "CLOSE" in tag:
            action, sev = "close", 2
        src_ip = kv.get("source-address") or kv.get("src-ip") or ""
        dst_ip = kv.get("destination-address") or kv.get("dst-ip") or ""
        src_port = kv.get("source-port") or ""
        dst_port = kv.get("destination-port") or ""
        proto = kv.get("protocol-id") or kv.get("protocol") or ""
        src_zone = kv.get("source-zone-name") or ""
        dst_zone = kv.get("destination-zone-name") or ""
        policy = kv.get("policy-name") or ""
        uname = kv.get("username") or ""
        if not uname:
            um = re.search(r"User\s+'([^']+)'|for\s+(?:invalid\s+user\s+)?([A-Za-z0-9_.-]+)\s+from", body)
            if um:
                uname = um.group(1) or um.group(2) or ""
        if not src_ip:
            fm = re.search(r"from\s+(\d{1,3}(?:\.\d{1,3}){3})", body)
            if fm:
                src_ip = fm.group(1)
        events.append({
            "ts": ts, "host": host or hostname or "junos", "process": proc, "pid": pid,
            "event_tag": tag, "severity": sev, "action": action,
            "src_ip": src_ip, "src_port": src_port, "dst_ip": dst_ip, "dst_port": dst_port,
            "proto": proto, "src_zone": src_zone, "dst_zone": dst_zone,
            "policy": policy, "user": uname, "message": body[:500],
        })
    return events


def convert_junos_logs(text, fmt="cef", hostname=""):
    """Convert raw Junos log text into CEF, RFC 5424 syslog, JSON, or formula-safe CSV."""
    fmt = (fmt or "cef").strip().lower()
    if fmt not in ("cef", "rfc5424", "json", "csv"):
        raise ValueError("format must be one of: cef, rfc5424, json, csv")
    events = parse_junos_log_lines(text, hostname=hostname)
    if fmt == "json":
        return json.dumps(events, indent=2), "application/json", "json", events
    if fmt == "csv":
        cols = ["ts", "host", "process", "pid", "event_tag", "severity", "action", "src_ip", "src_port",
                "dst_ip", "dst_port", "proto", "src_zone", "dst_zone", "policy", "user", "message"]
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(cols)
        for ev in events:
            w.writerow([_csv_safe(ev.get(c, "")) for c in cols])
        return buf.getvalue(), "text/csv; charset=utf-8", "csv", events
    if fmt == "rfc5424":
        lines = []
        for ev in events:
            pri = 16 * 8 + max(0, min(7, 8 - int(ev["severity"])))
            ts = ev["ts"] if "T" in ev["ts"] else "-"
            sd = f'[junos@2636 tag="{ev["event_tag"]}" action="{ev["action"]}"'
            if ev["src_ip"]:
                sd += f' src="{ev["src_ip"]}"'
            if ev["dst_ip"]:
                sd += f' dst="{ev["dst_ip"]}"'
            if ev["policy"]:
                sd += f' policy="{ev["policy"]}"'
            sd += "]"
            lines.append(f"<{pri}>1 {ts} {ev['host']} {ev['process']} {ev['pid'] or '-'} {ev['event_tag']} {sd} {ev['message']}")
        return "\n".join(lines) + ("\n" if lines else ""), "text/plain; charset=utf-8", "log", events
    lines = []
    for ev in events:
        ext = [f"act={_cef_val(ev['action'])}", f"dhost={_cef_val(ev['host'])}", f"dproc={_cef_val(ev['process'])}"]
        if ev["src_ip"]: ext.append(f"src={_cef_val(ev['src_ip'])}")
        if ev["src_port"]: ext.append(f"spt={_cef_val(ev['src_port'])}")
        if ev["dst_ip"]: ext.append(f"dst={_cef_val(ev['dst_ip'])}")
        if ev["dst_port"]: ext.append(f"dpt={_cef_val(ev['dst_port'])}")
        if ev["proto"]: ext.append(f"proto={_cef_val(ev['proto'])}")
        if ev["src_zone"]: ext.append(f"cs1Label=srcZone cs1={_cef_val(ev['src_zone'])}")
        if ev["dst_zone"]: ext.append(f"cs2Label=dstZone cs2={_cef_val(ev['dst_zone'])}")
        if ev["policy"]: ext.append(f"cs3Label=policy cs3={_cef_val(ev['policy'])}")
        if ev["user"]: ext.append(f"suser={_cef_val(ev['user'])}")
        ext.append(f"msg={_cef_val(ev['message'][:300])}")
        lines.append(f"CEF:0|Juniper|Junos|1.0|{_cef_hdr(ev['event_tag'])}|{_cef_hdr(ev['event_tag'])}|{int(ev['severity'])}|" + " ".join(ext))
    return "\n".join(lines) + ("\n" if lines else ""), "text/plain; charset=utf-8", "cef", events


@router.get("/netcfg/{aid:int}/junos", response_class=HTMLResponse)
def junos_page(request: Request, aid: int, msg: str = "", u=Depends(user)):
    a = _guard(u, aid, write=False)
    bks = [dict(r) for r in q("SELECT id, ts, who, sha256, size, kind FROM junos_backups WHERE asset_id=? ORDER BY id DESC LIMIT 20", (aid,))]
    runs = [dict(r) for r in q("SELECT * FROM junos_hardening_runs WHERE asset_id=? ORDER BY id DESC LIMIT 20", (aid,))]
    eol = q("SELECT * FROM junos_eol_snapshots WHERE asset_id=? ORDER BY id DESC LIMIT 1", (aid,), one=True)
    logs = [dict(r) for r in q("SELECT id, ts, who, log_file, line_count, body FROM junos_logs WHERE asset_id=? ORDER BY id DESC LIMIT 5", (aid,))]
    cmds, skipped = screen_commands(suggested_commands(aid))
    certs = [dict(r) for r in q("SELECT * FROM junos_pki_certs WHERE asset_id=? ORDER BY kind, cert_id", (aid,))]
    return render(request, "junos_netconf.html", u, a=a, msg=msg, backups=bks, runs=runs, eol=eol, logs=logs, cmds=cmds, skipped=skipped, safe_logs=SAFE_LOGS, certs=certs)


def _do(aid, fn, ok_msg):
    try: r = fn()
    except (NetconfError, ValueError) as e: return go(f"/netcfg/{aid}/junos", f"Not completed: {e}"[:400])
    return go(f"/netcfg/{aid}/junos", ok_msg(r)[:400])


@router.post("/netcfg/{aid:int}/junos/collect")
def junos_collect(request: Request, aid: int, u=Depends(user), log_file: str = Form("messages"), lines: str = Form("100")):
    _same_origin(request); _guard(u, aid, write=True)
    if log_file not in SAFE_LOGS: return go(f"/netcfg/{aid}/junos", "Choose one of the listed log files")
    n = int(lines) if str(lines).isdigit() else 100
    return _do(aid, lambda: collect(aid, u, log_file, n), lambda r: f"Collected software version {r['classification']['version'] or 'unknown'} ({r['classification']['status'].replace('_', ' ')}) and log {log_file}")


@router.post("/netcfg/{aid:int}/junos/backup")
def junos_backup(request: Request, aid: int, u=Depends(user)):
    _same_origin(request); _guard(u, aid, write=True)
    def run():
        c = open_client(aid)
        try: bid, h = preflight_backup(c, aid, u["username"])
        finally: c.close()
        _audit(u, f"Junos configuration backup #{bid} on asset #{aid} (sha256 {h[:16]})", aid)
        return bid, h
    return _do(aid, run, lambda r: f"Backup #{r[0]} saved (SHA-256 {r[1][:16]}...)")


@router.post("/netcfg/{aid:int}/junos/dry-run")
def junos_dry_run(request: Request, aid: int, u=Depends(user)):
    _same_origin(request); _guard(u, aid, write=True)
    return _do(aid, lambda: dry_run(aid, u), lambda r: ("Dry run passed: " if r["ok"] else "Dry run failed: ") + r["detail"])


@router.post("/netcfg/{aid:int}/junos/apply")
def junos_apply(request: Request, aid: int, u=Depends(user), confirm: str = Form("")):
    _same_origin(request); _guard(u, aid, write=True)
    if confirm != "yes": return go(f"/netcfg/{aid}/junos", "Confirm that this changes the device configuration")
    return _do(aid, lambda: safe_apply(aid, u), lambda r: ("Applied: " if r["ok"] else "Apply failed: ") + r["detail"] + (f"; {r['rollback_status']}" if r["rollback_status"] else ""))


@router.post("/netcfg/{aid:int}/junos/rollback")
def junos_rollback(request: Request, aid: int, u=Depends(user), confirm: str = Form(""), backup_id: str = Form("")):
    _same_origin(request); _guard(u, aid, write=True)
    if confirm != "yes": return go(f"/netcfg/{aid}/junos", "Confirm the rollback")
    bid = int(backup_id) if str(backup_id).isdigit() else None
    if bid is not None and not q("SELECT 1 FROM junos_backups WHERE id=? AND asset_id=?", (bid, aid), one=True): raise HTTPException(404, "Backup not found")
    return _do(aid, lambda: explicit_rollback(aid, u, bid), lambda r: ("Rolled back: " if r["ok"] else "Rollback failed: ") + r["detail"])


# ---------------------------------------------------------------- /api/v1 (read-only, additive)
COLS_EOL = [("id", "Snapshot number", "int"), ("asset_id", "Device (asset) number", "int"), ("org_id", "Customer", "int"), ("ts", "Collected at"),
            ("hostname", "Device host name"), ("model", "Hardware model"), ("version", "Junos version"), ("branch", "Junos release branch"),
            ("release_type", "Release type (EEOL / EOL)"), ("end_of_engineering", "End of Engineering date"), ("end_of_support", "End of Support date"),
            ("status", "supported, approaching_eol, eol or unknown")]
COLS_LOGS = [("id", "Collection number", "int"), ("asset_id", "Device (asset) number", "int"), ("org_id", "Customer", "int"), ("ts", "Collected at"),
             ("log_file", "Log file name"), ("line_count", "Lines stored", "int"), ("sha256", "SHA-256 of the stored (redacted) text"),
             ("content", "Collected log text with secrets redacted")]


def _allowed(tok): return sorted({int(i) for i in (tok.get("allowed") or [])})


def _asset_filter(request, ids):
    p = request.query_params.get("asset_id", "")
    if p and not p.isdigit(): raise HTTPException(400, "asset_id must be an integer")
    return p


@router.get("/api/v1/network/junos/eol")
def api_junos_eol(request: Request):
    from . import apiq, tenancy as ten
    tok = ten.api_auth(request, "inventory:read")
    ids = _allowed(tok); aid = _asset_filter(request, ids)
    rows = []
    if ids:
        allowed = set(ids)
        if aid:
            fetched = q("SELECT e.* FROM junos_eol_snapshots e JOIN (SELECT asset_id, MAX(id) m FROM junos_eol_snapshots GROUP BY asset_id) x ON x.m=e.id "
                        "WHERE e.org_id IS NOT NULL AND e.asset_id=? ORDER BY e.id", (int(aid),))
        else:
            fetched = q("SELECT e.* FROM junos_eol_snapshots e JOIN (SELECT asset_id, MAX(id) m FROM junos_eol_snapshots GROUP BY asset_id) x ON x.m=e.id "
                        "WHERE e.org_id IS NOT NULL ORDER BY e.id")
        rows = [{k: r[k] for k, *_ in COLS_EOL} for r in fetched if r["org_id"] in allowed]
    return apiq.listing_py(request, tok, "Junos end-of-life", rows, COLS_EOL, tuple(c[0] for c in COLS_EOL))


@router.get("/api/v1/network/junos/logs")
def api_junos_logs(request: Request):
    from . import apiq, tenancy as ten
    tok = ten.api_auth(request, "inventory:read")
    ids = _allowed(tok); aid = _asset_filter(request, ids)
    rows = []
    if ids:
        allowed = set(ids)
        if aid:
            fetched = q("SELECT * FROM junos_logs WHERE org_id IS NOT NULL AND asset_id=? ORDER BY id", (int(aid),))
        else:
            fetched = q("SELECT * FROM junos_logs WHERE org_id IS NOT NULL ORDER BY id")
        for r in fetched:
            if r["org_id"] not in allowed:
                continue
            d = {k: r[k] for k, *_ in COLS_LOGS if k != "content"}
            d["content"] = redact_secrets(r["body"] or "")
            rows.append(d)
    return apiq.listing_py(request, tok, "Junos logs", rows, COLS_LOGS, tuple(c[0] for c in COLS_LOGS))


@router.post("/netcfg/{aid:int}/junos/certs/collect")
def junos_certs_collect(request: Request, aid: int, u=Depends(user)):
    _same_origin(request); _guard(u, aid, write=True)
    return _do(aid, lambda: collect_certs(aid, u), lambda r: f"Collected {len(r['certs'])} PKI certificate(s) ({r['expiring_count']} expiring/expired)")


@router.post("/netcfg/{aid:int}/junos/certs/push")
def junos_certs_push(request: Request, aid: int, u=Depends(user), ca_profile: str = Form(""), cert_id: str = Form(""),
                     ca_filename: str = Form(""), local_filename: str = Form(""), key_filename: str = Form(""),
                     confirm: str = Form("")):
    _same_origin(request); _guard(u, aid, write=True)
    if confirm != "yes":
        return go(f"/netcfg/{aid}/junos", "Confirm that this pushes the PKI profile to the device")
    return _do(
        aid,
        lambda: push_pki_profile(aid, u, ca_profile.strip(), cert_id=cert_id.strip(),
                                 ca_filename=ca_filename.strip(), local_filename=local_filename.strip(),
                                 key_filename=key_filename.strip()),
        lambda r: ("PKI updated: " if r["ok"] else "PKI update failed: ") + r["detail"] + (f"; {r['rollback_status']}" if r["rollback_status"] else ""),
    )


@router.get("/netcfg/{aid:int}/junos/logs/{log_id:int}/export")
def junos_log_export(request: Request, aid: int, log_id: int, fmt: str = "cef", u=Depends(user)):
    a = _guard(u, aid, write=False)
    row = q("SELECT * FROM junos_logs WHERE id=? AND asset_id=?", (log_id, aid), one=True)
    if not row:
        raise HTTPException(404, "Log snapshot not found")
    try:
        body, media, ext, _ = convert_junos_logs(row["body"] or "", fmt=fmt, hostname=a.get("name") or "junos")
    except ValueError as e:
        raise HTTPException(400, str(e))
    fn = f"junos-asset-{aid}-log-{log_id}.{ext}"
    return Response(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="{fn}"', "Cache-Control": "no-store"})


COLS_LOG_CONVERT = [("format", "Output format: cef, rfc5424, json, or csv"), ("log_id", "Log snapshot number", "int"), ("asset_id", "Device (asset) number", "int"), ("log_file", "Source Junos log filename"), ("event_count", "Parsed event count", "int"), ("content", "Converted log text (secrets redacted)"), ("events", "Structured event list (json format)")]
COLS_CERTS = [("id", "Record number", "int"), ("asset_id", "Device (asset) number", "int"), ("org_id", "Customer", "int"),
              ("ts", "Collected at"), ("kind", "local or ca"), ("cert_id", "Certificate or CA profile ID"),
              ("subject", "Subject DN"), ("issuer", "Issuer DN"), ("not_after", "Expiration timestamp"),
              ("days_left", "Days until expiry", "int"), ("status", "valid, expiring_soon, expired or unknown"),
              ("ca_profile", "Associated CA profile")]


@router.get("/api/v1/network/junos/certs")
def api_junos_certs(request: Request):
    from . import apiq, tenancy as ten
    tok = ten.api_auth(request, "inventory:read")
    ids = _allowed(tok); aid = _asset_filter(request, ids)
    rows = []
    if ids:
        allowed = set(ids)
        if aid:
            fetched = q("SELECT * FROM junos_pki_certs WHERE org_id IS NOT NULL AND asset_id=? ORDER BY id", (int(aid),))
        else:
            fetched = q("SELECT * FROM junos_pki_certs WHERE org_id IS NOT NULL ORDER BY id")
        rows = [{k: r[k] for k, *_ in COLS_CERTS} for r in fetched if r["org_id"] in allowed]
    return apiq.listing_py(request, tok, "Junos PKI certificates", rows, COLS_CERTS, tuple(c[0] for c in COLS_CERTS))


@router.get("/api/v1/network/junos/logs/convert")
def api_junos_logs_convert(request: Request):
    from . import tenancy as ten
    tok = ten.api_auth(request, "inventory:read")
    ids = _allowed(tok); aid = _asset_filter(request, ids)
    fmt = (request.query_params.get("fmt") or "cef").strip().lower()
    if fmt not in ("cef", "rfc5424", "json", "csv"):
        raise HTTPException(400, "fmt must be one of: cef, rfc5424, json, csv")
    lid = request.query_params.get("log_id", "").strip()
    if lid and not lid.isdigit():
        raise HTTPException(400, "log_id must be an integer")
    allowed = set(ids)
    if lid:
        rows = q("SELECT * FROM junos_logs WHERE id=? AND org_id IS NOT NULL", (int(lid),))
    elif aid:
        rows = q("SELECT * FROM junos_logs WHERE asset_id=? AND org_id IS NOT NULL ORDER BY id DESC LIMIT 1", (int(aid),))
    else:
        rows = q("SELECT * FROM junos_logs WHERE org_id IS NOT NULL ORDER BY id DESC LIMIT 1")
    rows = [r for r in rows if r["org_id"] in allowed]
    if not rows:
        return JSONResponse({"format": fmt, "event_count": 0, "content": "", "events": []})
    r = rows[0]
    content, _, _, events = convert_junos_logs(r["body"] or "", fmt=fmt)
    return JSONResponse({"format": fmt, "log_id": r["id"], "asset_id": r["asset_id"], "log_file": r["log_file"],
                         "event_count": len(events), "content": content, "events": events if fmt == "json" else []})


# ── Pillar 128: NETCONF / Junos Backup & Hardening Run Hygiene Auditor ────────

def audit_netconf_hardening_backup(*, top_n: int = 25) -> dict:
    """Audit junos_backups, junos_hardening_runs, and junos_pki_certs for failed runs, runs without preflight backups, and expiring PKI certs."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        runs = [dict(r) for r in q("SELECT id, asset_id, mode, status, backup_id FROM junos_hardening_runs ORDER BY id DESC LIMIT 500")]
    except Exception:
        runs = []
    try:
        certs = [dict(r) for r in q("SELECT id, asset_id, cert_id, days_left, status FROM junos_pki_certs LIMIT 500")]
    except Exception:
        certs = []
    failed_runs = [r for r in runs if (r.get("status") or "").lower() in ("failed", "error")]
    no_backup = [r for r in runs if (r.get("mode") or "").lower() == "apply" and r.get("backup_id") is None]
    expiring_certs = [c for c in certs if c.get("days_left") is not None and int(c.get("days_left") or 0) <= 30]
    findings = []
    for r in failed_runs[:top_n]:
        findings.append({
            "severity": "high",
            "category": "netconf_hardening_run_failed",
            "run_id": r.get("id"),
            "detail": f"NETCONF hardening run #{r.get('id')} on asset #{r.get('asset_id')} failed.",
        })
    for r in no_backup[:top_n]:
        findings.append({
            "severity": "high",
            "category": "netconf_apply_without_preflight_backup",
            "run_id": r.get("id"),
            "detail": f"NETCONF hardening apply run #{r.get('id')} on asset #{r.get('asset_id')} has no preflight backup_id.",
        })
    for c in expiring_certs[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "netconf_pki_cert_expiring",
            "cert_id": c.get("cert_id"),
            "detail": f"NETCONF PKI cert '{c.get('cert_id')}' on asset #{c.get('asset_id')} expires in {c.get('days_left')} day(s).",
        })
    score = 100
    score -= min(40, len(failed_runs) * 15)
    score -= min(35, len(no_backup) * 20)
    score -= min(25, len(expiring_certs) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.netconf_hardening_backup.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_runs": len(runs),
            "failed_runs": len(failed_runs),
            "apply_without_backup": len(no_backup),
            "expiring_pki_certs": len(expiring_certs),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/netconf-hardening-backup-audit")
def api_netconf_hardening_backup_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_netconf_hardening_backup(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# NETCONF / Junos Backup & Hardening Run Hygiene ({data['grade']} / {data['score']})",
            f"- Runs: {sm['total_runs']} | Failed: {sm['failed_runs']} | No Backup: {sm['apply_without_backup']} | Expiring Certs: {sm['expiring_pki_certs']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
