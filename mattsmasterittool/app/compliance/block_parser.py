"""Per-block structured config parsers for network & firewall STIG compliance.

Covers all MMIT network & firewall vendors: Cisco IOS-XE, F5 BIG-IP TMOS,
FortiGate, PAN-OS, Juniper Junos, pfSense, Cisco FTD, MikroTik RouterOS, and VyOS.

Eliminates whole-config regex false passes where one compliant stanza masks a
non-compliant stanza elsewhere in the config:
  - Cisco IOS-XE: parses every `line con` / `line vty` / `line aux` block plus
    global HTTP/AAA directives so a good `exec-timeout`, `transport input`, or
    `login` on one line cannot hide a missing or weak setting on another.
  - F5 BIG-IP TMOS: brace-aware `tmsh` stanza parser for management blocks
    (`sys global-settings`, `sys httpd`, `sys sshd`, `sys syslog`, `sys ntp`,
    `sys snmp`, `auth password-policy`) and LTM blocks (`ltm virtual`,
    `ltm profile client-ssl`, `ltm profile server-ssl`) so one hardened block
    cannot mask an insecure virtual server or SSL profile.

Pure module: no DB writes, no network calls, no licensed STIG/CIS prose.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import ipaddress
import re
from typing import Optional
import xml.etree.ElementTree as _ET

_UNSPEC_V4 = str(ipaddress.IPv4Address(0))


def _safe_parse_xml(xml_text: str):
    """Parse XML safely with stdlib XMLPullParser after rejecting DTD/ENTITY declarations."""
    if not xml_text or "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
        return None
    parser = _ET.XMLPullParser(events=("start", "end"))
    try:
        parser.feed(xml_text)
        root = None
        for ev, elem in parser.read_events():
            if ev == "start" and root is None:
                root = elem
        parser.close()
        return root
    except _ET.ParseError:
        return None


# ---------------------------------------------------------------------------
# Cisco IOS / IOS-XE per-block parser
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class IosLineBlock:
    header: str          # e.g. "line vty 0 4"
    kind: str            # "con" | "vty" | "aux"
    lines: tuple[str, ...]  # stripped child commands inside the block

    def has_cmd(self, rx: str) -> bool:
        return any(re.search(rx, ln, re.I) for ln in self.lines)

    def find_cmd(self, rx: str) -> Optional[str]:
        for ln in self.lines:
            if re.search(rx, ln, re.I):
                return ln
        return None


def parse_ios_line_blocks(cfg: str) -> list[IosLineBlock]:
    """Parse all `line con`, `line vty`, and `line aux` blocks from IOS/IOS-XE config."""
    blocks: list[IosLineBlock] = []
    cur_hdr: Optional[str] = None
    cur_kind: Optional[str] = None
    cur_lines: list[str] = []

    def _flush() -> None:
        nonlocal cur_hdr, cur_kind, cur_lines
        if cur_hdr and cur_kind:
            blocks.append(IosLineBlock(header=cur_hdr, kind=cur_kind, lines=tuple(cur_lines)))
        cur_hdr = None
        cur_kind = None
        cur_lines = []

    for raw in (cfg or "").splitlines():
        if raw.startswith("# MMIT_"):
            continue
        if not raw.strip() or raw.strip() == "!":
            _flush()
            continue
        # Top-level (non-indented) line
        if not raw[0].isspace():
            _flush()
            m = re.match(r"^line\s+(con|vty|aux)\b(.*)$", raw.strip(), re.I)
            if m:
                cur_hdr = re.sub(r"\s+", " ", raw.strip())
                cur_kind = m.group(1).lower()
                cur_lines = []
        elif cur_hdr is not None:
            cur_lines.append(re.sub(r"\s+", " ", raw.strip()))

    _flush()
    return blocks


def _ios_exec_timeout_seconds(block: IosLineBlock) -> tuple[str, Optional[int], str]:
    """Return (state, seconds, raw_cmd) for a line block's exec-timeout.
    state in ('ok', 'never', 'missing').
    """
    cmd = block.find_cmd(r"^exec-timeout\b")
    if not cmd:
        return "missing", None, ""
    m = re.match(r"^exec-timeout\s+(\d+)(?:\s+(\d+))?$", cmd, re.I)
    if not m:
        return "missing", None, cmd
    mins = int(m.group(1))
    secs = int(m.group(2)) if m.group(2) is not None else 0
    total = mins * 60 + secs
    if total == 0:
        return "never", 0, cmd
    return "ok", total, cmd


def _ios_http_enabled(cfg: str) -> bool:
    """True if `ip http server` or `ip http secure-server` is enabled (and not negated)."""
    enabled = False
    for raw in (cfg or "").splitlines():
        s = re.sub(r"\s+", " ", raw.strip()).lower()
        if s in ("ip http server", "ip http secure-server"):
            enabled = True
        elif s in ("no ip http server", "no ip http secure-server"):
            # If only one is negated while the other is enabled, be conservative:
            pass
    # Track each individually so disabling both yields False
    http_on = False
    https_on = False
    for raw in (cfg or "").splitlines():
        s = re.sub(r"\s+", " ", raw.strip()).lower()
        if s == "ip http server":
            http_on = True
        elif s == "no ip http server":
            http_on = False
        elif s == "ip http secure-server":
            https_on = True
        elif s == "no ip http secure-server":
            https_on = False
    return http_on or https_on


def _ios_aaa_new_model(cfg: str) -> bool:
    on = False
    for raw in (cfg or "").splitlines():
        s = re.sub(r"\s+", " ", raw.strip()).lower()
        if s == "aaa new-model":
            on = True
        elif s == "no aaa new-model":
            on = False
    return on


def eval_ios_block_rules(cfg: str, results: list, *, max_exec_minutes: int = 5) -> list:
    """Apply per-block evaluation to Cisco IOS/IOS-XE line rules (IOS-01, IOS-04, IOS-12)."""
    from .evaluate import Result

    blocks = parse_ios_line_blocks(cfg)
    vty_blocks = [b for b in blocks if b.kind == "vty"]
    mgmt_blocks = [b for b in blocks if b.kind in ("con", "vty")]
    aaa_on = _ios_aaa_new_model(cfg)
    max_sec = max_exec_minutes * 60

    out = []
    seen_provenance_ok = False
    base_kw = {}

    for r in results:
        if r.result == "INSUFFICIENT":
            out.append(r)
            continue
        seen_provenance_ok = True
        if not base_kw:
            base_kw = dict(payload_kind=r.payload_kind, collection_source=r.collection_source)

        # IOS-01: Telnet not allowed on ANY VTY block (and every VTY block must restrict transport input)
        if r.id == "IOS-01":
            if not vty_blocks:
                out.append(r)
                continue
            bad_lines: list[str] = []
            good_lines: list[str] = []
            for b in vty_blocks:
                cmd = b.find_cmd(r"^transport\s+input\b")
                if not cmd:
                    bad_lines.append(f"{b.header}: missing transport input (defaults to all/telnet)")
                    continue
                protos = cmd.lower().split()[2:]
                if not protos:
                    bad_lines.append(f"{b.header}: {cmd} (no protocol specified)")
                elif any(p in ("telnet", "all", "rlogin", "pad") for p in protos):
                    bad_lines.append(f"{b.header}: {cmd}")
                elif all(p in ("ssh", "none") for p in protos):
                    good_lines.append(f"{b.header}: {cmd}")
                else:
                    bad_lines.append(f"{b.header}: {cmd} (non-SSH protocol)")
            if bad_lines:
                out.append(replace(
                    r,
                    result="MISMATCH",
                    expected="every line vty block sets transport input ssh or none",
                    lines=tuple(bad_lines),
                ))
            else:
                out.append(replace(
                    r,
                    result="MATCH",
                    expected="every line vty block sets transport input ssh or none",
                    lines=tuple(good_lines),
                ))
            continue

        # IOS-04: Exec timeout <= max_exec_minutes on EVERY line con / line vty block (+ ip http timeout-policy)
        if r.id == "IOS-04":
            if not mgmt_blocks:
                out.append(replace(r, result="MISSING", lines=("no line con or line vty blocks found",)))
                continue
            bad_lines = []
            good_lines = []
            for b in mgmt_blocks:
                # Disabled VTY (transport input none + no exec) does not allow interactive sessions
                if b.kind == "vty" and b.has_cmd(r"^transport\s+input\s+none$") and b.has_cmd(r"^no\s+exec$"):
                    good_lines.append(f"{b.header}: disabled (no exec / transport input none)")
                    continue
                state, total, cmd = _ios_exec_timeout_seconds(b)
                if state == "missing":
                    bad_lines.append(f"{b.header}: missing exec-timeout (defaults to 10m > {max_exec_minutes}m)")
                elif state == "never":
                    bad_lines.append(f"{b.header}: {cmd} (timeout disabled)")
                elif total is not None and total > max_sec:
                    bad_lines.append(f"{b.header}: {cmd} ({total}s > {max_sec}s)")
                else:
                    good_lines.append(f"{b.header}: {cmd}")

            if _ios_http_enabled(cfg):
                hm = re.search(r"(?mi)^ip\s+http\s+timeout-policy\s+idle\s+(\d+)\b", cfg)
                if hm:
                    idle_s = int(hm.group(1))
                    if idle_s == 0 or idle_s > max_sec:
                        bad_lines.append(f"global: {hm.group(0)} ({idle_s}s > {max_sec}s)")
                    else:
                        good_lines.append(f"global: {hm.group(0)}")

            exp = f"exec-timeout <= {max_exec_minutes}m on every line con/vty block"
            if bad_lines:
                out.append(replace(r, result="MISMATCH", expected=exp, lines=tuple(bad_lines)))
            else:
                out.append(replace(r, result="MATCH", expected=exp, lines=tuple(good_lines)))
            continue

        out.append(r)

    # IOS-12: Per-block line login authentication on every line con / line vty block
    if seen_provenance_ok and mgmt_blocks:
        bad_auth: list[str] = []
        good_auth: list[str] = []
        for b in mgmt_blocks:
            if b.kind == "vty" and b.has_cmd(r"^transport\s+input\s+none$") and b.has_cmd(r"^no\s+exec$"):
                good_auth.append(f"{b.header}: disabled")
                continue
            if b.has_cmd(r"^no\s+login\b"):
                bad_auth.append(f"{b.header}: no login (authentication disabled)")
                continue
            auth_cmd = b.find_cmd(r"^login(?:\s+(?:local|authentication\s+\S+))?$")
            if auth_cmd:
                good_auth.append(f"{b.header}: {auth_cmd}")
            elif aaa_on:
                good_auth.append(f"{b.header}: aaa new-model default login")
            else:
                bad_auth.append(f"{b.header}: missing login / login local / login authentication")

        out.append(Result(
            id="IOS-12",
            title="Authentication enforced on every console and VTY line block",
            severity="CAT I",
            result="MISMATCH" if bad_auth else "MATCH",
            expected="every line con/vty block enforces login (no `no login`)",
            lines=tuple(bad_auth if bad_auth else good_auth),
            stig_rx=r"authenticate|authentication",
            source="NET_RULES",
            **base_kw,
        ))

    if seen_provenance_ok:
        out.extend(_eval_ios_interfaces_and_routing(cfg, base_kw))

    return out


# ---------------------------------------------------------------------------
# F5 BIG-IP TMOS brace-aware per-block parser
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TmshBlock:
    header: str   # e.g. "sys httpd" or "ltm virtual /Common/vs_web"
    kind: str     # e.g. "sys httpd", "ltm virtual", "ltm profile client-ssl"
    name: str     # e.g. "" for singletons or "/Common/vs_web" for named objects
    body: str     # inner text between outer { and }


def _classify_tmsh_header(hdr: str) -> tuple[str, str]:
    toks = hdr.split()
    if len(toks) >= 4 and toks[0] == "ltm" and toks[1] == "profile":
        return f"ltm profile {toks[2]}", " ".join(toks[3:])
    if len(toks) >= 3 and toks[0] == "ltm" and toks[1] in ("virtual", "pool", "node", "rule", "snat"):
        return f"ltm {toks[1]}", " ".join(toks[2:])
    if len(toks) >= 2 and toks[0] in ("sys", "auth", "net", "cm", "security"):
        return f"{toks[0]} {toks[1]}", " ".join(toks[2:])
    return hdr, ""


def parse_tmsh_blocks(cfg: str) -> list[TmshBlock]:
    """Parse top-level brace-delimited `tmsh` stanzas without crossing block boundaries."""
    text = cfg or ""
    n = len(text)
    i = 0
    blocks: list[TmshBlock] = []

    while i < n:
        # Skip whitespace and comment lines
        while i < n and text[i] in " \t\r\n":
            i += 1
        if i >= n:
            break
        if text[i] == "#":
            nl = text.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue

        # Read stanza header up to '{' or newline
        start = i
        brace_pos = -1
        while i < n:
            ch = text[i]
            if ch == "{":
                brace_pos = i
                break
            if ch == "\n":
                break
            i += 1

        if brace_pos == -1:
            # Non-block top-level line; advance past newline
            i += 1
            continue

        header = re.sub(r"\s+", " ", text[start:brace_pos].strip())
        # Scan matching closing '}' respecting double-quoted strings and backslash escapes
        depth = 1
        j = brace_pos + 1
        in_str = False
        esc = False
        while j < n and depth > 0:
            ch = text[j]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            j += 1

        if depth == 0:
            body = text[brace_pos + 1 : j - 1]
            kind, name = _classify_tmsh_header(header)
            blocks.append(TmshBlock(header=header, kind=kind, name=name, body=body))
            i = j
        else:
            break

    return blocks


def _tmsh_field(body: str, key: str) -> Optional[str]:
    """Return value of a single-line or quoted field inside a tmsh block body."""
    # Quoted value (possibly multiline)
    mq = re.search(rf'(?m)^\s*{re.escape(key)}\s+"((?:[^"\\]|\\.)*)"', body, re.S)
    if mq:
        return mq.group(1)
    # Braced single/multiline value
    mb = re.search(rf"(?m)^\s*{re.escape(key)}\s*\{{([\s\S]*?)\}}", body)
    if mb:
        return mb.group(1).strip()
    # Unquoted token/rest-of-line
    mu = re.search(rf"(?m)^\s*{re.escape(key)}\s+([^\n]+)", body)
    if mu:
        return mu.group(1).strip()
    return None



def _tmsh_singleton_field(blocks: list[TmshBlock], key: str) -> Optional[str]:
    """Return effective value of `key` across singleton tmsh stanzas (e.g. brief + # MMIT_F5_LIST all-properties).
    Later explicit values override earlier ones; an empty/brief stanza never masks a later explicit value.
    """
    val: Optional[str] = None
    for b in blocks:
        v = _tmsh_field(b.body, key)
        if v is not None:
            val = v
    return val


def _tmsh_allow_is_all(body: str) -> bool:
    val = _tmsh_field(body, "allow")
    if val is None:
        return False
    tokens = re.findall(r"\S+", val)
    return any(t.lower() == "all" for t in tokens)


def _tmsh_ssl_protocol_ok(val: Optional[str]) -> bool:
    if not val:
        return False
    has_no_tls1 = bool(re.search(r"-TLSv1(?![.\d])", val))
    has_no_tls11 = "-TLSv1.1" in val
    return has_no_tls1 and has_no_tls11


_WEAK_CIPHER_TOKENS = ("sslv2", "sslv3", "tlsv1", "tlsv1.1", "rc4", "des", "3des", "null", "export", "md5")


def _f5_ssl_profile_issues(blk: TmshBlock) -> list[str]:
    """Check one `ltm profile client-ssl` or `ltm profile server-ssl` block for weak TLS/ciphers."""
    issues: list[str] = []
    opts_raw = _tmsh_field(blk.body, "options") or ""
    opts = {t.lower() for t in re.findall(r"[^\s{}]+", opts_raw)}
    ciphers_raw = _tmsh_field(blk.body, "ciphers") or ""
    cipher_group = _tmsh_field(blk.body, "cipher-group") or ""

    # Require disabling SSLv3, TLSv1.0, TLSv1.1 unless cipher-group / explicit modern ciphers exclude them
    missing_opts = [o for o in ("no-sslv3", "no-tlsv1", "no-tlsv1.1") if o not in opts]
    # Check if ciphers explicitly allow weak protocols/ciphers (un-negated)
    weak_found = []
    if ciphers_raw and ciphers_raw.lower() != "none":
        for tok in re.split(r"[:\s]+", ciphers_raw.strip()):
            tl = tok.lower()
            if not tl or tl.startswith("!") or tl.startswith("-"):
                continue
            if tl in _WEAK_CIPHER_TOKENS or tl.startswith("sslv") or tl in ("all", "default"):
                weak_found.append(tok)

    if weak_found:
        issues.append(f"{blk.header}: weak/legacy ciphers ({', '.join(weak_found)})")
    if missing_opts and not (cipher_group and cipher_group.lower() != "none"):
        issues.append(f"{blk.header}: options missing {', '.join(missing_opts)}")
    return issues


def _f5_virtual_profiles(body: str) -> list[str]:
    """Extract profile names referenced inside an `ltm virtual` block's `profiles { ... }`."""
    m = re.search(r"(?m)^\s*profiles\s*\{", body)
    if not m:
        return []
    start = m.end()
    depth = 1
    j = start
    while j < len(body) and depth > 0:
        if body[j] == "{":
            depth += 1
        elif body[j] == "}":
            depth -= 1
        j += 1
    inner = body[start : j - 1] if depth == 0 else ""
    # Top-level entries inside profiles { <name> { ... } }
    names: list[str] = []
    d = 0
    for ln in inner.splitlines():
        s = ln.strip()
        if not s:
            continue
        if d == 0:
            pm = re.match(r"^([^\s{}]+)\s*\{", s)
            if pm:
                names.append(pm.group(1))
        d += s.count("{") - s.count("}")
    return names


def eval_f5_block_rules(cfg: str, results: list, *, approved_banners: Optional[list[str]] = None) -> list:
    """Apply brace-aware per-block evaluation to F5 BIG-IP TMOS management & LTM stanzas."""
    from .evaluate import Result
    from . import banner_check

    blocks = parse_tmsh_blocks(cfg)
    by_kind: dict[str, list[TmshBlock]] = {}
    for b in blocks:
        by_kind.setdefault(b.kind, []).append(b)

    out = []
    seen_provenance_ok = False
    base_kw = {}

    for r in results:
        if r.result == "INSUFFICIENT":
            out.append(r)
            continue
        seen_provenance_ok = True
        if not base_kw:
            base_kw = dict(payload_kind=r.payload_kind, collection_source=r.collection_source)

        # F5-01: GUI login banner configured in sys global-settings (merging brief + all-properties stanzas)
        if r.id == "F5-01":
            gs = by_kind.get("sys global-settings", [])
            if not gs:
                out.append(replace(r, result="MISSING", lines=("no sys global-settings stanza found",)))
                continue
            en = (_tmsh_singleton_field(gs, "gui-security-banner") or "").lower()
            txt = _tmsh_singleton_field(gs, "gui-security-banner-text") or ""
            if en == "disabled":
                out.append(replace(r, result="MISMATCH", lines=("sys global-settings: gui-security-banner disabled",)))
            elif not txt.strip() or txt.strip().lower() == "none":
                out.append(replace(r, result="MISMATCH", lines=("sys global-settings: missing gui-security-banner-text",)))
            elif approved_banners and not banner_check.banner_matches(txt, approved_banners):
                out.append(replace(r, result="MISMATCH", lines=("sys global-settings: gui-security-banner-text does not match approved profile banner",)))
            else:
                out.append(replace(r, result="MATCH", lines=("sys global-settings: gui-security-banner enabled",)))
            continue

        # F5-02: SSH login banner configured in sys sshd
        if r.id == "F5-02":
            ss = by_kind.get("sys sshd", [])
            if not ss:
                out.append(replace(r, result="MISSING", lines=("no sys sshd stanza found",)))
                continue
            en = (_tmsh_singleton_field(ss, "banner") or "").lower()
            txt = _tmsh_singleton_field(ss, "banner-text") or ""
            if en != "enabled":
                out.append(replace(r, result="MISMATCH", lines=(f"sys sshd: banner {en or 'unset'}",)))
            elif approved_banners and not banner_check.banner_matches(txt, approved_banners):
                out.append(replace(r, result="MISMATCH", lines=("sys sshd: banner-text does not match approved profile banner",)))
            else:
                out.append(replace(r, result="MATCH", lines=("sys sshd: banner enabled",)))
            continue

        # F5-03: GUI/REST idle timeout <= 600s in sys httpd
        if r.id == "F5-03":
            hs = by_kind.get("sys httpd", [])
            if not hs:
                out.append(replace(r, result="MISSING", lines=("no sys httpd stanza found",)))
                continue
            val = _tmsh_singleton_field(hs, "auth-pam-idle-timeout")
            if val and val.isdigit() and 1 <= int(val) <= 600:
                out.append(replace(r, result="MATCH", lines=(f"sys httpd: auth-pam-idle-timeout {val}",)))
            else:
                out.append(replace(r, result="MISMATCH", lines=(f"sys httpd: auth-pam-idle-timeout {val or 'missing'}",)))
            continue

        # F5-04: SSH idle timeout <= 600s in sys sshd
        if r.id == "F5-04":
            ss = by_kind.get("sys sshd", [])
            if not ss:
                out.append(replace(r, result="MISSING", lines=("no sys sshd stanza found",)))
                continue
            val = _tmsh_singleton_field(ss, "inactivity-timeout")
            if val and val.isdigit() and 1 <= int(val) <= 600:
                out.append(replace(r, result="MATCH", lines=(f"sys sshd: inactivity-timeout {val}",)))
            else:
                out.append(replace(r, result="MISMATCH", lines=(f"sys sshd: inactivity-timeout {val or 'missing'}",)))
            continue

        # F5-07: SNMP v1/v2c communities absent in every sys snmp block
        if r.id == "F5-07":
            sn = by_kind.get("sys snmp", [])
            if not sn:
                out.append(r)
                continue
            bad = []
            for b in sn:
                for cm in re.finditer(r"(?m)^\s*community-name\s+(\S+)", b.body):
                    bad.append(f"{b.header}: community-name {cm.group(1)}")
            out.append(replace(r, result="MISMATCH" if bad else "MATCH", lines=tuple(bad)))
            continue

        # F5-11: GUI/REST allow != All in every sys httpd block
        if r.id == "F5-11":
            hs = by_kind.get("sys httpd", [])
            if not hs:
                out.append(r)
                continue
            bad = [f"{b.header}: allow includes All" for b in hs if _tmsh_allow_is_all(b.body)]
            out.append(replace(r, result="MISMATCH" if bad else "MATCH", lines=tuple(bad)))
            continue

        # F5-12: SSH allow != All in every sys sshd block
        if r.id == "F5-12":
            ss = by_kind.get("sys sshd", [])
            if not ss:
                out.append(r)
                continue
            bad = [f"{b.header}: allow includes All" for b in ss if _tmsh_allow_is_all(b.body)]
            out.append(replace(r, result="MISMATCH" if bad else "MATCH", lines=tuple(bad)))
            continue

        # F5-13: GUI TLS 1.0/1.1 disabled in sys httpd
        if r.id == "F5-13":
            hs = by_kind.get("sys httpd", [])
            if not hs:
                out.append(replace(r, result="MISSING", lines=("no sys httpd stanza found",)))
                continue
            sp = _tmsh_singleton_field(hs, "ssl-protocol")
            if _tmsh_ssl_protocol_ok(sp):
                out.append(replace(r, result="MATCH", lines=(f"sys httpd: ssl-protocol {sp}",)))
            else:
                out.append(replace(r, result="MISMATCH", lines=(f"sys httpd: ssl-protocol {sp or 'missing'}",)))
            continue

        out.append(r)

    # Per-block LTM checks (emitted only when LTM SSL profiles or virtual servers are present)
    if seen_provenance_ok:
        ssl_profiles = by_kind.get("ltm profile client-ssl", []) + by_kind.get("ltm profile server-ssl", [])
        bad_profile_names: set[str] = set()
        if ssl_profiles:
            ssl_bad: list[str] = []
            ssl_good: list[str] = []
            for p in ssl_profiles:
                issues = _f5_ssl_profile_issues(p)
                if issues:
                    ssl_bad.extend(issues)
                    if p.name:
                        bad_profile_names.add(p.name)
                        bad_profile_names.add(p.name.rsplit("/", 1)[-1])
                else:
                    ssl_good.append(f"{p.header}: TLS 1.2+ / strong ciphers")
            out.append(Result(
                id="F5-14",
                title="Every LTM SSL profile disables SSLv3/TLS 1.0/TLS 1.1 and weak ciphers",
                severity="CAT II",
                result="MISMATCH" if ssl_bad else "MATCH",
                expected="every ltm profile client-ssl/server-ssl disables SSLv3, TLSv1.0, TLSv1.1 and weak ciphers",
                lines=tuple(ssl_bad or ssl_good),
                stig_rx=r"\bTLS\b|cryptographic",
                source="NET_RULES",
                **base_kw,
            ))

        virtuals = by_kind.get("ltm virtual", [])
        if virtuals:
            vs_bad: list[str] = []
            vs_good: list[str] = []
            for v in virtuals:
                if (_tmsh_field(v.body, "disabled") is not None) or re.search(r"(?m)^\s*disabled\s*$", v.body):
                    vs_good.append(f"{v.header}: administratively disabled")
                    continue
                profs = _f5_virtual_profiles(v.body)
                dest = _tmsh_field(v.body, "destination") or ""
                rules_raw = _tmsh_field(v.body, "rules") or ""
                weak_refs = [p for p in profs if p in bad_profile_names or p.rsplit("/", 1)[-1] in bad_profile_names]
                is_http_port = bool(re.search(r"[:.](80|http)$", dest.strip(), re.I))
                has_redirect = bool(re.search(r"https|redirect", rules_raw, re.I))
                has_ssl_prof = any("ssl" in p.lower() for p in profs)
                if weak_refs:
                    vs_bad.append(f"{v.header}: references non-compliant SSL profile ({', '.join(weak_refs)})")
                elif is_http_port and not has_redirect and not has_ssl_prof:
                    vs_bad.append(f"{v.header}: cleartext HTTP destination ({dest}) without HTTPS redirect or SSL profile")
                else:
                    vs_good.append(f"{v.header}: ok")
            out.append(Result(
                id="F5-15",
                title="Every active LTM virtual server uses compliant TLS profiles (no unredirected cleartext HTTP)",
                severity="CAT II",
                result="MISMATCH" if vs_bad else "MATCH",
                expected="every active ltm virtual uses compliant SSL profiles and avoids unredirected cleartext HTTP",
                lines=tuple(vs_bad or vs_good),
                stig_rx=r"\bTLS\b|cryptographic|nonsecure",
                source="NET_RULES",
                **base_kw,
            ))

    return out


# ---------------------------------------------------------------------------
# Cisco IOS-XE per-interface & per-routing-protocol parsers (IOS-13, IOS-14)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class IosSectionBlock:
    header: str             # e.g. "interface GigabitEthernet1" or "router bgp 65001"
    kind: str               # "interface" | "router bgp" | "router ospf"
    name: str               # e.g. "GigabitEthernet1", "65001", "1"
    lines: tuple[str, ...]  # stripped child commands

    def has_cmd(self, rx: str) -> bool:
        return any(re.search(rx, ln, re.I) for ln in self.lines)


def parse_ios_sections(cfg: str) -> list[IosSectionBlock]:
    """Parse top-level `interface ...`, `router bgp ...`, and `router ospf ...` blocks."""
    blocks: list[IosSectionBlock] = []
    cur_hdr: Optional[str] = None
    cur_kind: Optional[str] = None
    cur_name: str = ""
    cur_lines: list[str] = []

    def _flush() -> None:
        nonlocal cur_hdr, cur_kind, cur_name, cur_lines
        if cur_hdr and cur_kind:
            blocks.append(IosSectionBlock(header=cur_hdr, kind=cur_kind, name=cur_name, lines=tuple(cur_lines)))
        cur_hdr = None
        cur_kind = None
        cur_name = ""
        cur_lines = []

    for raw in (cfg or "").splitlines():
        if raw.startswith("# MMIT_"):
            continue
        if not raw.strip() or raw.strip() == "!":
            _flush()
            continue
        if not raw[0].isspace():
            _flush()
            s = re.sub(r"\s+", " ", raw.strip())
            mi = re.match(r"^interface\s+(\S+.*)$", s, re.I)
            mr = re.match(r"^router\s+(bgp|ospf)\s+(\S+).*$", s, re.I)
            if mi:
                cur_hdr, cur_kind, cur_name, cur_lines = s, "interface", mi.group(1), []
            elif mr:
                cur_hdr, cur_kind, cur_name, cur_lines = s, f"router {mr.group(1).lower()}", mr.group(2), []
        elif cur_hdr is not None:
            cur_lines.append(re.sub(r"\s+", " ", raw.strip()))

    _flush()
    return blocks


def _eval_ios_interfaces_and_routing(cfg: str, base_kw: dict) -> list:
    """Return IOS-13 (per-interface redirects/proxy-arp) and IOS-14 (per-router BGP/OSPF auth)."""
    from .evaluate import Result

    sections = parse_ios_sections(cfg)
    ifaces = [b for b in sections if b.kind == "interface"]
    bgps = [b for b in sections if b.kind == "router bgp"]
    ospfs = [b for b in sections if b.kind == "router ospf"]
    extra: list = []

    # IOS-13: Every active L3 interface disables IP redirects and proxy-ARP
    active_l3 = [
        b for b in ifaces
        if not re.match(r"^(?:loopback|lo|null)(?:[\d/]|$)", b.name, re.I)
        and not b.has_cmd(r"^shutdown$")
        and b.has_cmd(r"^ip\s+(?:address\s+\d|unnumbered\s+\S)")
    ]
    if active_l3:
        bad_if: list[str] = []
        good_if: list[str] = []
        for b in active_l3:
            missing: list[str] = []
            if not b.has_cmd(r"^no\s+ip\s+redirects$"):
                missing.append("no ip redirects")
            if not b.has_cmd(r"^no\s+ip\s+proxy-arp$"):
                missing.append("no ip proxy-arp")
            if missing:
                bad_if.append(f"{b.header}: missing {', '.join(missing)}")
            else:
                good_if.append(f"{b.header}: redirects & proxy-arp disabled")
        extra.append(Result(
            id="IOS-13",
            title="Every active L3 interface disables IP redirects and proxy-ARP",
            severity="CAT II",
            result="MISMATCH" if bad_if else "MATCH",
            expected="every active L3 interface configures `no ip redirects` and `no ip proxy-arp`",
            lines=tuple(bad_if or good_if),
            stig_rx=r"redirect|proxy.arp",
            source="NET_RULES",
            **base_kw,
        ))

    # IOS-14: Per-router BGP & OSPF neighbor authentication
    if bgps or ospfs:
        bad_rt: list[str] = []
        good_rt: list[str] = []

        # BGP: every neighbor with remote-as must have password (directly or via peer-group)
        for b in bgps:
            pg_with_pw: set[str] = set()
            peer_pw: set[str] = set()
            peer_pg: dict[str, str] = {}
            peers: list[str] = []
            for ln in b.lines:
                mpw = re.match(r"^neighbor\s+(\S+)\s+password\s+\S", ln, re.I)
                if mpw:
                    peer_pw.add(mpw.group(1))
                    pg_with_pw.add(mpw.group(1))
                mpg = re.match(r"^neighbor\s+(\S+)\s+peer-group\s+(\S+)$", ln, re.I)
                if mpg:
                    peer_pg[mpg.group(1)] = mpg.group(2)
                mra = re.match(r"^neighbor\s+(\S+)\s+remote-as\s+\d+", ln, re.I)
                if mra:
                    p = mra.group(1)
                    if p not in peers:
                        peers.append(p)
            if not peers:
                good_rt.append(f"{b.header}: no BGP neighbors configured")
            for p in peers:
                pg = peer_pg.get(p)
                if p in peer_pw or (pg and pg in pg_with_pw):
                    good_rt.append(f"{b.header}: neighbor {p} authenticated")
                else:
                    bad_rt.append(f"{b.header}: neighbor {p} missing password authentication")

        # OSPF: every active OSPF area or OSPF-enabled interface requires message-digest / key-chain auth
        ospf_ifaces = [
            b for b in ifaces
            if not b.has_cmd(r"^shutdown$") and b.has_cmd(r"^ip\s+ospf\s+\d+\s+area\s+\S+")
        ]
        for b in ospfs:
            authed_areas: set[str] = set()
            net_areas: list[str] = []
            for ln in b.lines:
                ma = re.match(r"^area\s+(\S+)\s+authentication\s+(?:message-digest|key-chain)\b", ln, re.I)
                if ma:
                    authed_areas.add(ma.group(1))
                mn = re.match(r"^network\s+\S+\s+\S+\s+area\s+(\S+)", ln, re.I)
                if mn and mn.group(1) not in net_areas:
                    net_areas.append(mn.group(1))

            # Check interfaces bound to this OSPF process
            proc_ifaces = [
                ib for ib in ospf_ifaces
                if ib.has_cmd(rf"^ip\s+ospf\s+{re.escape(b.name)}\s+area\s+\S+")
            ]
            if not net_areas and not proc_ifaces:
                if authed_areas:
                    good_rt.append(f"{b.header}: area authentication configured")
                else:
                    bad_rt.append(f"{b.header}: missing OSPF message-digest/key-chain authentication")
                continue

            for area in net_areas:
                if area in authed_areas:
                    good_rt.append(f"{b.header}: area {area} authentication enabled")
                else:
                    bad_rt.append(f"{b.header}: area {area} missing authentication message-digest")

            for ib in proc_ifaces:
                m_ar = re.search(rf"ip\s+ospf\s+{re.escape(b.name)}\s+area\s+(\S+)", "\n".join(ib.lines), re.I)
                area = m_ar.group(1) if m_ar else ""
                if_auth = ib.has_cmd(r"^ip\s+ospf\s+authentication\s+(?:message-digest|key-chain)\b")
                if if_auth or (area and area in authed_areas):
                    good_rt.append(f"{b.header} ({ib.header}): OSPF authentication enabled")
                else:
                    bad_rt.append(f"{b.header} ({ib.header}): missing OSPF message-digest/key-chain authentication")

        extra.append(Result(
            id="IOS-14",
            title="Every BGP neighbor and OSPF area/interface enforces cryptographic authentication",
            severity="CAT II",
            result="MISMATCH" if bad_rt else "MATCH",
            expected="every BGP neighbor has password auth and every OSPF area/interface uses message-digest/key-chain auth",
            lines=tuple(bad_rt or good_rt),
            stig_rx=r"routing.*authenticat|BGP|OSPF",
            source="NET_RULES",
            **base_kw,
        ))

    return extra


# ---------------------------------------------------------------------------
# FortiGate per-interface parser (FGT-01 per-interface allowaccess)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FgtInterfaceBlock:
    vdom: str
    name: str
    allowaccess: tuple[str, ...]
    status: str


def parse_fgt_interfaces(cfg: str) -> list[FgtInterfaceBlock]:
    """Parse `config system interface` / `edit <name>` blocks across all VDOMs."""
    blocks: list[FgtInterfaceBlock] = []
    cur_vdom = "root"
    in_vdom_cfg = False
    in_if_cfg = False
    depth = 0
    cur_name: Optional[str] = None
    cur_allow: tuple[str, ...] = ()
    cur_status = "up"

    def _flush_if() -> None:
        nonlocal cur_name, cur_allow, cur_status
        if cur_name is not None:
            blocks.append(FgtInterfaceBlock(
                vdom=cur_vdom,
                name=cur_name,
                allowaccess=cur_allow,
                status=cur_status,
            ))
        cur_name = None
        cur_allow = ()
        cur_status = "up"

    for raw in (cfg or "").splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        low = s.lower()
        if not in_if_cfg:
            if low == "config vdom":
                in_vdom_cfg = True
                continue
            if in_vdom_cfg and low.startswith("edit "):
                cur_vdom = s[5:].strip().strip('"').strip("'")
                continue
            if low == "config system interface":
                in_if_cfg = True
                depth = 1
                continue
            continue

        # Inside `config system interface`
        if low.startswith("config "):
            depth += 1
            continue
        if low == "end":
            depth -= 1
            if depth == 0:
                _flush_if()
                in_if_cfg = False
            continue
        if depth == 1:
            if low.startswith("edit "):
                _flush_if()
                cur_name = s[5:].strip().strip('"').strip("'")
                cur_allow = ()
                cur_status = "up"
            elif low == "next":
                _flush_if()
            elif cur_name is not None:
                if low.startswith("set allowaccess "):
                    toks = [t.strip('"').strip("'").lower() for t in s.split()[2:]]
                    cur_allow = tuple(toks)
                elif low.startswith("set status "):
                    cur_status = s.split()[2].strip('"').strip("'").lower()

    _flush_if()
    return blocks


def eval_fgt_block_rules(cfg: str, results: list) -> list:
    """Apply per-interface evaluation to FGT-01 so every interface's allowaccess is checked individually."""
    ifaces = parse_fgt_interfaces(cfg)
    if not ifaces:
        return results

    out = []
    for r in results:
        if r.id == "FGT-01" and r.result != "INSUFFICIENT":
            bad: list[str] = []
            good: list[str] = []
            for ib in ifaces:
                insecure = [t for t in ib.allowaccess if t in ("telnet", "http")]
                label = f"{ib.vdom}/{ib.name}" if ib.vdom != "root" else ib.name
                if insecure:
                    bad.append(f"interface {label}: allowaccess includes {', '.join(insecure)}")
                else:
                    good.append(f"interface {label}: ok")
            out.append(replace(
                r,
                result="MISMATCH" if bad else "MATCH",
                expected="no interface allows telnet or cleartext http in allowaccess",
                lines=tuple(bad or good[:5]),
            ))
            continue
        out.append(r)
    return out


# ---------------------------------------------------------------------------
# PAN-OS multi-vsys / per-zone XML parser (PAN-19, PAN-20)
# ---------------------------------------------------------------------------

def eval_pan_block_rules(cfg: str, results: list) -> list:
    """Evaluate per-vsys/per-zone Zone Protection Profile (PAN-19) and Log Forwarding (PAN-20)."""
    from .evaluate import Result

    if not results or all(r.result == "INSUFFICIENT" for r in results):
        return results

    base_kw = {}
    for r in results:
        if r.result != "INSUFFICIENT":
            base_kw = dict(payload_kind=r.payload_kind, collection_source=r.collection_source)
            break

    # Strip leading # MMIT_ comment lines before XML parse
    xml_lines = [ln for ln in (cfg or "").splitlines() if not ln.startswith("# MMIT_")]
    xml_text = "\n".join(xml_lines).strip()
    start = xml_text.find("<")
    if start < 0:
        return results
    xml_text = xml_text[start:]

    root = _safe_parse_xml(xml_text)
    if root is None:
        return results

    vsys_entries = root.findall(".//vsys/entry")
    if not vsys_entries:
        return results

    out = list(results)

    # PAN-19: Every zone in every vsys has a Zone Protection Profile
    zpp_bad: list[str] = []
    zpp_good: list[str] = []
    for ve in vsys_entries:
        vname = ve.attrib.get("name", "vsys1")
        for ze in ve.findall("./zone/entry"):
            zname = ze.attrib.get("name", "unnamed")
            zpp = (ze.findtext("./network/zone-protection-profile") or "").strip()
            if zpp:
                zpp_good.append(f"{vname}/{zname}: zone-protection-profile={zpp}")
            else:
                zpp_bad.append(f"{vname}/{zname}: missing zone-protection-profile")

    if zpp_bad or zpp_good:
        out.append(Result(
            id="PAN-19",
            title="Every zone across every vsys binds a Zone Protection Profile",
            severity="CAT II",
            result="MISMATCH" if zpp_bad else "MATCH",
            expected="every vsys/zone configures a non-empty <zone-protection-profile>",
            lines=tuple(zpp_bad or zpp_good),
            stig_rx=r"zone protection|flood|denial.of.service",
            source="NET_RULES",
            **base_kw,
        ))

    # PAN-20: Every enabled security rule in every vsys binds a Log Forwarding Profile (<log-setting>)
    lf_bad: list[str] = []
    lf_good: list[str] = []
    for ve in vsys_entries:
        vname = ve.attrib.get("name", "vsys1")
        for re_el in ve.findall("./rulebase/security/rules/entry"):
            rname = re_el.attrib.get("name", "unnamed")
            if (re_el.findtext("./disabled") or "").strip().lower() == "yes":
                continue
            ls = (re_el.findtext("./log-setting") or "").strip()
            if ls:
                lf_good.append(f"{vname}/{rname}: log-setting={ls}")
            else:
                lf_bad.append(f"{vname}/{rname}: missing log-setting (Log Forwarding Profile)")

    if lf_bad or lf_good:
        out.append(Result(
            id="PAN-20",
            title="Every active security rule across every vsys binds a Log Forwarding Profile",
            severity="CAT II",
            result="MISMATCH" if lf_bad else "MATCH",
            expected="every active security rule configures <log-setting>",
            lines=tuple(lf_bad or lf_good),
            stig_rx=r"log forwarding|audit.*central|syslog",
            source="NET_RULES",
            **base_kw,
        ))

    return out


# ---------------------------------------------------------------------------
# Juniper Junos per-block parser (JUN-21, JUN-22, JUN-23)
# ---------------------------------------------------------------------------

JUNOS_INSECURE_INBOUND = frozenset({
    "telnet", "http", "ftp", "tftp", "rlogin", "finger", "xnm-clear-text",
})
JUNOS_WEAK_IKE_AUTH = frozenset({"md5", "sha1", "sha-1"})
JUNOS_WEAK_IKE_ENC = frozenset({"des-cbc", "3des-cbc"})
JUNOS_WEAK_DH_GROUPS = frozenset({"group1", "group2", "group5"})
JUNOS_WEAK_IPSEC_AUTH = frozenset({"hmac-md5-96", "hmac-sha1-96"})
JUNOS_WEAK_IPSEC_ENC = frozenset({"des-cbc", "3des-cbc"})
JUNOS_WEAK_PROPOSAL_SETS = frozenset({"basic", "compatible", "standard"})


def _junos_active_paths(cfg: str) -> list[str]:
    """Return active Junos `set`-style paths (without leading `set `).

    Supports both `show configuration | display set` (honoring `deactivate`
    directives) and curly-brace Junos configs (via `cfgfacts.junos_stmts`).
    """
    raw_lines = [
        ln.strip()
        for ln in (cfg or "").replace("\r\n", "\n").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    has_set = any(ln.startswith("set ") for ln in raw_lines)
    if has_set:
        off = [ln[len("deactivate "):].strip() for ln in raw_lines if ln.startswith("deactivate ")]
        out: list[str] = []
        for ln in raw_lines:
            if not ln.startswith("set "):
                continue
            path = ln[4:].strip()
            if any(path == d or path.startswith(d + " ") for d in off):
                continue
            out.append(path)
        return out
    # Fallback: curly-brace Junos config
    if any("{" in ln for ln in raw_lines):
        try:
            from .cfgfacts import junos_stmts
            return [stmt for stmt, _ln_no in junos_stmts(raw_lines) if isinstance(stmt, str) and stmt]
        except Exception:
            return []
    return []


def _junos_toks(path: str) -> list[str]:
    return [t.strip('"') for t in re.findall(r'"[^"]*"|\S+', path)]


def _expand_junos_list(tokens: list[str]) -> list[str]:
    return [t.lower() for t in tokens if t not in ("[", "]")]


@dataclass(frozen=True)
class JunosZoneInbound:
    zone: str
    interface: Optional[str]  # None for zone-level, iface name for interface-level
    services: tuple[str, ...]
    excepted: tuple[str, ...]


def parse_junos_zones(cfg: str) -> list[JunosZoneInbound]:
    """Parse per-zone and per-interface `host-inbound-traffic system-services`."""
    paths = _junos_active_paths(cfg)
    # key: (zone, iface_or_None) -> {"svcs": set, "exc": set}
    acc: dict[tuple[str, Optional[str]], dict[str, set[str]]] = {}

    def _ensure(zone: str, iface: Optional[str]) -> dict[str, set[str]]:
        return acc.setdefault((zone, iface), {"svcs": set(), "exc": set()})

    for p in paths:
        toks = _junos_toks(p)
        # security zones security-zone <z> ...
        if len(toks) < 4 or toks[:3] != ["security", "zones", "security-zone"]:
            continue
        zone = toks[3]
        rest = toks[4:]
        _ensure(zone, None)
        if len(rest) >= 3 and rest[0] == "host-inbound-traffic" and rest[1] == "system-services":
            vals = _expand_junos_list(rest[2:])
            if vals and vals[-1] == "except":
                for v in vals[:-1]:
                    _ensure(zone, None)["exc"].add(v)
            else:
                for v in vals:
                    _ensure(zone, None)["svcs"].add(v)
        elif (
            len(rest) >= 5
            and rest[0] == "interfaces"
            and rest[2] == "host-inbound-traffic"
            and rest[3] == "system-services"
        ):
            iface = rest[1]
            vals = _expand_junos_list(rest[4:])
            if vals and vals[-1] == "except":
                for v in vals[:-1]:
                    _ensure(zone, iface)["exc"].add(v)
            else:
                for v in vals:
                    _ensure(zone, iface)["svcs"].add(v)

    return [
        JunosZoneInbound(
            zone=z,
            interface=iface,
            services=tuple(sorted(data["svcs"])),
            excepted=tuple(sorted(data["exc"])),
        )
        for (z, iface), data in sorted(acc.items(), key=lambda kv: (kv[0][0], kv[0][1] or ""))
    ]


@dataclass(frozen=True)
class JunosPolicyBlock:
    scope: str        # e.g. "trust->untrust" or "global"
    name: str
    action: str       # permit | deny | reject | ""
    has_log: bool


def parse_junos_policies(cfg: str) -> list[JunosPolicyBlock]:
    """Parse every active zone-pair and global Junos security policy."""
    paths = _junos_active_paths(cfg)
    acc: dict[tuple[str, str], dict[str, object]] = {}

    for p in paths:
        toks = _junos_toks(p)
        if len(toks) < 5 or toks[:2] != ["security", "policies"]:
            continue
        scope: Optional[str] = None
        pname: Optional[str] = None
        rest: list[str] = []
        if len(toks) >= 8 and toks[2] == "from-zone" and toks[4] == "to-zone" and toks[6] == "policy":
            scope = f"{toks[3]}->{toks[5]}"
            pname = toks[7]
            rest = toks[8:]
        elif len(toks) >= 5 and toks[2] == "global" and toks[3] == "policy":
            scope = "global"
            pname = toks[4]
            rest = toks[5:]
        if not scope or not pname:
            continue
        rec = acc.setdefault((scope, pname), {"action": "", "has_log": False})
        if rest and rest[0] == "then":
            sub = rest[1:]
            if sub and sub[0] in ("permit", "deny", "reject"):
                rec["action"] = sub[0]
            if sub and sub[0] == "log":
                rec["has_log"] = True

    return [
        JunosPolicyBlock(
            scope=scope,
            name=name,
            action=str(rec["action"]),
            has_log=bool(rec["has_log"]),
        )
        for (scope, name), rec in sorted(acc.items())
    ]


@dataclass(frozen=True)
class JunosVpnCryptoSummary:
    ike_proposals: dict[str, dict[str, str]]
    ike_policies: dict[str, dict[str, object]]
    ike_gateways: dict[str, dict[str, str]]
    ipsec_proposals: dict[str, dict[str, str]]
    ipsec_policies: dict[str, dict[str, object]]
    ipsec_vpns: dict[str, dict[str, str]]


def parse_junos_vpn_crypto(cfg: str) -> JunosVpnCryptoSummary:
    """Parse Junos IKE/IPsec proposals, policies, gateways, and VPNs."""
    paths = _junos_active_paths(cfg)
    ike_props: dict[str, dict[str, str]] = {}
    ike_pols: dict[str, dict[str, object]] = {}
    ike_gws: dict[str, dict[str, str]] = {}
    ipsec_props: dict[str, dict[str, str]] = {}
    ipsec_pols: dict[str, dict[str, object]] = {}
    ipsec_vpns: dict[str, dict[str, str]] = {}

    for p in paths:
        toks = _junos_toks(p)
        if len(toks) < 4 or toks[0] != "security":
            continue
        if toks[1] == "ike":
            kind, name, rest = toks[2], toks[3], toks[4:]
            if kind == "proposal":
                rec = ike_props.setdefault(name, {})
                if len(rest) >= 2 and rest[0] in ("authentication-algorithm", "encryption-algorithm", "dh-group"):
                    rec[rest[0]] = rest[1].lower()
            elif kind == "policy":
                rec = ike_pols.setdefault(name, {"proposals": [], "proposal-set": ""})
                if len(rest) >= 2 and rest[0] == "proposals":
                    rec["proposals"] = list(rec["proposals"]) + _expand_junos_list(rest[1:])
                elif len(rest) >= 2 and rest[0] == "proposal-set":
                    rec["proposal-set"] = rest[1].lower()
            elif kind == "gateway":
                rec = ike_gws.setdefault(name, {})
                if len(rest) >= 2 and rest[0] in ("ike-policy", "version"):
                    rec[rest[0]] = rest[1]
        elif toks[1] == "ipsec":
            kind, name, rest = toks[2], toks[3], toks[4:]
            if kind == "proposal":
                rec = ipsec_props.setdefault(name, {})
                if len(rest) >= 2 and rest[0] in ("authentication-algorithm", "encryption-algorithm"):
                    rec[rest[0]] = rest[1].lower()
            elif kind == "policy":
                rec = ipsec_pols.setdefault(name, {"proposals": [], "proposal-set": "", "pfs": ""})
                if len(rest) >= 2 and rest[0] == "proposals":
                    rec["proposals"] = list(rec["proposals"]) + _expand_junos_list(rest[1:])
                elif len(rest) >= 2 and rest[0] == "proposal-set":
                    rec["proposal-set"] = rest[1].lower()
                elif len(rest) >= 3 and rest[0] == "perfect-forward-secrecy" and rest[1] == "keys":
                    rec["pfs"] = rest[2].lower()
            elif kind == "vpn":
                rec = ipsec_vpns.setdefault(name, {})
                if len(rest) >= 3 and rest[0] == "ike" and rest[1] in ("gateway", "ipsec-policy"):
                    rec[rest[1]] = rest[2]

    return JunosVpnCryptoSummary(
        ike_proposals=ike_props,
        ike_policies=ike_pols,
        ike_gateways=ike_gws,
        ipsec_proposals=ipsec_props,
        ipsec_policies=ipsec_pols,
        ipsec_vpns=ipsec_vpns,
    )


def _junos_ike_prop_weak_reasons(prop_name: str, prop: dict[str, str]) -> list[str]:
    bad: list[str] = []
    if prop.get("authentication-algorithm") in JUNOS_WEAK_IKE_AUTH:
        bad.append(f"IKE proposal {prop_name} auth={prop['authentication-algorithm']}")
    if prop.get("encryption-algorithm") in JUNOS_WEAK_IKE_ENC:
        bad.append(f"IKE proposal {prop_name} enc={prop['encryption-algorithm']}")
    if prop.get("dh-group") in JUNOS_WEAK_DH_GROUPS:
        bad.append(f"IKE proposal {prop_name} dh={prop['dh-group']}")
    return bad


def _junos_ipsec_prop_weak_reasons(prop_name: str, prop: dict[str, str]) -> list[str]:
    bad: list[str] = []
    if prop.get("authentication-algorithm") in JUNOS_WEAK_IPSEC_AUTH:
        bad.append(f"IPsec proposal {prop_name} auth={prop['authentication-algorithm']}")
    if prop.get("encryption-algorithm") in JUNOS_WEAK_IPSEC_ENC:
        bad.append(f"IPsec proposal {prop_name} enc={prop['encryption-algorithm']}")
    return bad


def eval_junos_block_rules(cfg: str, results: list) -> list:
    """Evaluate Juniper Junos per-block checks:
      - JUN-21: per-zone / per-interface host-inbound-traffic cleartext services
      - JUN-22: per-policy session logging (zone-pair + global)
      - JUN-23: per-gateway / per-VPN IKE & IPsec proposal strength
    """
    from .evaluate import Result

    if results and all(r.result == "INSUFFICIENT" for r in results):
        return results

    base_kw: dict[str, object] = {}
    for r in results:
        if r.result != "INSUFFICIENT":
            base_kw = dict(payload_kind=r.payload_kind, collection_source=r.collection_source)
            break

    out = list(results)

    # JUN-21: per-zone / per-interface host-inbound-traffic
    zones = parse_junos_zones(cfg)
    z_bad: list[str] = []
    z_good: list[str] = []
    for zb in zones:
        label = f"zone/{zb.zone}/{zb.interface}" if zb.interface else f"zone/{zb.zone}"
        svcs = set(zb.services)
        exc = set(zb.excepted)
        exposed: list[str] = []
        if "all" in svcs:
            # `system-services all` exposes every insecure service not explicitly excepted
            rem = sorted(JUNOS_INSECURE_INBOUND - exc)
            if rem:
                exposed.append(f"all (exposes {', '.join(rem)})")
        else:
            for s in sorted(svcs & JUNOS_INSECURE_INBOUND - exc):
                exposed.append(s)
        if exposed:
            z_bad.append(f"{label}: host-inbound-traffic exposes {', '.join(exposed)}")
        else:
            z_good.append(f"{label}: host-inbound-traffic ok")

    if z_bad or z_good:
        out.append(Result(
            id="JUN-21",
            title="No security zone or interface exposes cleartext host-inbound-traffic services",
            severity="CAT I",
            result="MISMATCH" if z_bad else "MATCH",
            expected="no zone/interface host-inbound-traffic allows telnet, http, ftp, tftp, rlogin, finger, xnm-clear-text, or unrestricted all",
            lines=tuple(z_bad or z_good[:8]),
            stig_rx=r"nonsecure|unencrypted|telnet|host-inbound-traffic",
            source="NET_RULES",
            **base_kw,
        ))

    # JUN-22: per-policy logging (every active zone-pair & global policy)
    pols = parse_junos_policies(cfg)
    p_bad: list[str] = []
    p_good: list[str] = []
    for pb in pols:
        label = f"{pb.scope}/{pb.name}"
        if pb.has_log:
            p_good.append(f"{label}: logging enabled")
        else:
            p_bad.append(f"{label} ({pb.action or 'policy'}): missing session logging (then log session-init/session-close)")

    if p_bad or p_good:
        out.append(Result(
            id="JUN-22",
            title="Every active security policy logs sessions",
            severity="CAT II",
            result="MISMATCH" if p_bad else "MATCH",
            expected="every active zone-pair and global security policy configures `then log`",
            lines=tuple(p_bad or p_good[:8]),
            stig_rx=r"log.*session|audit.*traffic|policy.*log",
            source="NET_RULES",
            **base_kw,
        ))

    # JUN-23: per-gateway / per-VPN IKE & IPsec proposal strength
    vpn = parse_junos_vpn_crypto(cfg)
    v_bad: list[str] = []
    v_good: list[str] = []

    ike_props_ci = {k.lower(): (k, v) for k, v in vpn.ike_proposals.items()}
    ike_pols_ci = {k.lower(): (k, v) for k, v in vpn.ike_policies.items()}
    ipsec_props_ci = {k.lower(): (k, v) for k, v in vpn.ipsec_proposals.items()}
    ipsec_pols_ci = {k.lower(): (k, v) for k, v in vpn.ipsec_policies.items()}

    for gw_name, gw in sorted(vpn.ike_gateways.items()):
        gw_issues: list[str] = []
        if (gw.get("version") or "").lower() == "v1-only":
            gw_issues.append("version=v1-only (deprecated IKEv1)")
        pol_ref = gw.get("ike-policy") or ""
        pol_entry = ike_pols_ci.get(pol_ref.lower()) if pol_ref else None
        if pol_entry:
            pol_name, pol = pol_entry
            pset = str(pol.get("proposal-set") or "").lower()
            if pset in JUNOS_WEAK_PROPOSAL_SETS:
                gw_issues.append(f"ike-policy {pol_name} uses weak proposal-set={pset}")
            for pref in pol.get("proposals") or []:
                pe = ike_props_ci.get(pref.lower())
                if pe:
                    gw_issues.extend(_junos_ike_prop_weak_reasons(pe[0], pe[1]))
        if gw_issues:
            v_bad.append(f"ike-gateway {gw_name}: {'; '.join(gw_issues)}")
        else:
            v_good.append(f"ike-gateway {gw_name}: strong IKE crypto")

    for vpn_name, vc in sorted(vpn.ipsec_vpns.items()):
        vpn_issues: list[str] = []
        pol_ref = vc.get("ipsec-policy") or ""
        pol_entry = ipsec_pols_ci.get(pol_ref.lower()) if pol_ref else None
        if pol_entry:
            pol_name, pol = pol_entry
            pset = str(pol.get("proposal-set") or "").lower()
            if pset in JUNOS_WEAK_PROPOSAL_SETS:
                vpn_issues.append(f"ipsec-policy {pol_name} uses weak proposal-set={pset}")
            pfs = str(pol.get("pfs") or "").lower()
            if pfs in JUNOS_WEAK_DH_GROUPS:
                vpn_issues.append(f"ipsec-policy {pol_name} weak pfs={pfs}")
            for pref in pol.get("proposals") or []:
                pe = ipsec_props_ci.get(pref.lower())
                if pe:
                    vpn_issues.extend(_junos_ipsec_prop_weak_reasons(pe[0], pe[1]))
        if vpn_issues:
            v_bad.append(f"ipsec-vpn {vpn_name}: {'; '.join(vpn_issues)}")
        else:
            v_good.append(f"ipsec-vpn {vpn_name}: strong IPsec crypto")

    # If proposals exist without gateways/VPNs wired yet, evaluate standalone proposals too
    if not vpn.ike_gateways and vpn.ike_proposals:
        for pname, prop in sorted(vpn.ike_proposals.items()):
            issues = _junos_ike_prop_weak_reasons(pname, prop)
            if issues:
                v_bad.extend(issues)
            else:
                v_good.append(f"IKE proposal {pname}: strong")
    if not vpn.ipsec_vpns and vpn.ipsec_proposals:
        for pname, prop in sorted(vpn.ipsec_proposals.items()):
            issues = _junos_ipsec_prop_weak_reasons(pname, prop)
            if issues:
                v_bad.extend(issues)
            else:
                v_good.append(f"IPsec proposal {pname}: strong")

    if v_bad or v_good:
        out.append(Result(
            id="JUN-23",
            title="Every IKE gateway and IPsec VPN uses strong cryptographic proposals",
            severity="CAT II",
            result="MISMATCH" if v_bad else "MATCH",
            expected="no IKE gateway or IPsec VPN uses MD5/SHA-1, DES/3DES, DH group 1/2/5, weak proposal-set, or IKEv1-only",
            lines=tuple(v_bad or v_good[:8]),
            stig_rx=r"IKE|IPsec|cryptographic|FIPS",
            fips="FIPS-04",
            source="NET_RULES",
            **base_kw,
        ))

    return out


# ---------------------------------------------------------------------------
# pfSense XML per-interface & per-rulebase parser (PFS-11, PFS-12, PFS-13)
# ---------------------------------------------------------------------------

PFSENSE_MGMT_PORTS = frozenset({"22", "23", "80", "443", "8443", "161", "3389", "ssh", "telnet", "http", "https"})


@dataclass(frozen=True)
class PfsenseInterfaceBlock:
    key: str           # e.g. "wan", "lan", "opt1"
    descr: str
    if_name: str
    enabled: bool
    is_wan: bool
    blockpriv: bool
    blockbogons: bool


@dataclass(frozen=True)
class PfsenseRuleBlock:
    tracker: str
    rule_type: str     # pass | block | reject
    interfaces: tuple[str, ...]
    floating: bool
    disabled: bool
    logged: bool
    src_any: bool
    dst_any: bool
    dst_port: str
    descr: str


def _parse_pfsense_root(cfg: str):
    xml_lines = [ln for ln in (cfg or "").splitlines() if not ln.startswith("# MMIT_")]
    xml_text = "\n".join(xml_lines).strip()
    start = xml_text.find("<")
    if start < 0:
        return None
    return _safe_parse_xml(xml_text[start:])


def parse_pfsense_interfaces(cfg: str) -> list[PfsenseInterfaceBlock]:
    """Parse every `<interfaces>/<key>` block from pfSense `config.xml`."""
    root = _parse_pfsense_root(cfg)
    if root is None:
        return []
    ifaces_el = root.find("./interfaces")
    if ifaces_el is None:
        return []
    out: list[PfsenseInterfaceBlock] = []
    for child in list(ifaces_el):
        key = child.tag.lower()
        descr = (child.findtext("./descr") or key).strip()
        if_name = (child.findtext("./if") or "").strip()
        has_enable = child.find("./enable") is not None
        has_disable = child.find("./disabled") is not None
        enabled = (has_enable or key in ("wan", "lan")) and not has_disable
        has_gw = bool((child.findtext("./gateway") or "").strip())
        is_wan = (
            key == "wan"
            or has_gw
            or any(tok in descr.lower() for tok in ("wan", "untrust", "outside", "external", "internet"))
        )
        out.append(PfsenseInterfaceBlock(
            key=key,
            descr=descr,
            if_name=if_name,
            enabled=enabled,
            is_wan=is_wan,
            blockpriv=child.find("./blockpriv") is not None,
            blockbogons=child.find("./blockbogons") is not None,
        ))
    return out


def parse_pfsense_rules(cfg: str) -> list[PfsenseRuleBlock]:
    """Parse every `<filter>/<rule>` block from pfSense `config.xml`."""
    root = _parse_pfsense_root(cfg)
    if root is None:
        return []
    flt = root.find("./filter")
    if flt is None:
        return []
    out: list[PfsenseRuleBlock] = []
    for idx, rel in enumerate(flt.findall("./rule")):
        tracker = (rel.findtext("./tracker") or str(idx)).strip()
        rtype = (rel.findtext("./type") or "pass").strip().lower()
        raw_if = (rel.findtext("./interface") or "").strip().lower()
        ifaces = tuple(i.strip() for i in raw_if.split(",") if i.strip())
        floating = rel.find("./floating") is not None and (rel.findtext("./floating") or "yes").strip().lower() != "no"
        disabled = rel.find("./disabled") is not None
        logged = rel.find("./log") is not None
        src_el = rel.find("./source")
        dst_el = rel.find("./destination")
        src_any = src_el is not None and src_el.find("./any") is not None
        dst_any = dst_el is not None and dst_el.find("./any") is not None
        dst_port = (dst_el.findtext("./port") or "").strip().lower() if dst_el is not None else ""
        descr = (rel.findtext("./descr") or f"rule-{tracker}").strip()
        out.append(PfsenseRuleBlock(
            tracker=tracker,
            rule_type=rtype,
            interfaces=ifaces,
            floating=floating,
            disabled=disabled,
            logged=logged,
            src_any=src_any,
            dst_any=dst_any,
            dst_port=dst_port,
            descr=descr,
        ))
    return out


def eval_pfsense_block_rules(cfg: str, results: list) -> list:
    """Evaluate pfSense per-interface (PFS-11) and per-rulebase (PFS-12, PFS-13) checks."""
    from .evaluate import Result

    if not results or all(r.result == "INSUFFICIENT" for r in results):
        return results

    base_kw: dict[str, object] = {}
    for r in results:
        if r.result != "INSUFFICIENT":
            base_kw = dict(payload_kind=r.payload_kind, collection_source=r.collection_source)
            break

    out = list(results)
    ifaces = parse_pfsense_interfaces(cfg)
    wan_keys = {ib.key for ib in ifaces if ib.is_wan} | {"wan"}

    # PFS-11: Every enabled WAN / external interface enables blockpriv & blockbogons
    wan_bad: list[str] = []
    wan_good: list[str] = []
    for ib in ifaces:
        if not ib.enabled or not ib.is_wan:
            continue
        missing = []
        if not ib.blockpriv:
            missing.append("blockpriv")
        if not ib.blockbogons:
            missing.append("blockbogons")
        label = f"{ib.key} ({ib.descr})" if ib.descr.lower() != ib.key else ib.key
        if missing:
            wan_bad.append(f"interface {label}: missing {', '.join(missing)}")
        else:
            wan_good.append(f"interface {label}: blockpriv + blockbogons enabled")

    if wan_bad or wan_good:
        out.append(Result(
            id="PFS-11",
            title="Every enabled WAN/external interface blocks RFC1918 private and bogon networks",
            severity="CAT II",
            result="MISMATCH" if wan_bad else "MATCH",
            expected="every enabled WAN/external interface sets both <blockpriv/> and <blockbogons/>",
            lines=tuple(wan_bad or wan_good[:8]),
            stig_rx=r"spoof|bogon|private.*address|egress|ingress",
            source="NET_RULES",
            **base_kw,
        ))

    # PFS-12: No active WAN/floating pass rule allows unrestricted any->any or unrestricted mgmt ports
    rules = parse_pfsense_rules(cfg)
    r_bad: list[str] = []
    r_good: list[str] = []
    for rb in rules:
        if rb.disabled or rb.rule_type != "pass":
            continue
        on_wan = rb.floating or any(i in wan_keys for i in rb.interfaces)
        if not on_wan:
            continue
        scope = "floating" if rb.floating else ",".join(rb.interfaces)
        label = f"{scope}/rule[{rb.tracker}] ({rb.descr})"
        if rb.src_any and rb.dst_any and not rb.dst_port:
            r_bad.append(f"{label}: unrestricted pass any -> any")
        elif rb.src_any and rb.dst_port in PFSENSE_MGMT_PORTS:
            r_bad.append(f"{label}: unrestricted source any -> management port {rb.dst_port}")
        else:
            r_good.append(f"{label}: scoped pass rule")

    if r_bad or r_good:
        out.append(Result(
            id="PFS-12",
            title="No active WAN/floating pass rule permits unrestricted any-to-any or management access",
            severity="CAT I",
            result="MISMATCH" if r_bad else "MATCH",
            expected="active WAN/floating pass rules restrict source/destination and never expose management ports to any",
            lines=tuple(r_bad or r_good[:8]),
            stig_rx=r"deny.*by default|restrict.*management|overly permissive",
            source="NET_RULES",
            **base_kw,
        ))

    # PFS-13: Every active firewall rule logs traffic (evaluated on full configs carrying <interfaces>)
    if ifaces and rules:
        l_bad: list[str] = []
        l_good: list[str] = []
        for rb in rules:
            if rb.disabled:
                continue
            scope = "floating" if rb.floating else (",".join(rb.interfaces) or "unscoped")
            label = f"{scope}/rule[{rb.tracker}] ({rb.descr})"
            if rb.logged:
                l_good.append(f"{label}: logging enabled")
            else:
                l_bad.append(f"{label}: missing <log/> on active {rb.rule_type} rule")
        if l_bad or l_good:
            out.append(Result(
                id="PFS-13",
                title="Every active pfSense firewall rule logs matched traffic",
                severity="CAT II",
                result="MISMATCH" if l_bad else "MATCH",
                expected="every active <filter><rule> enables <log/>",
                lines=tuple(l_bad or l_good[:8]),
                stig_rx=r"log.*traffic|audit.*firewall|syslog",
                source="NET_RULES",
                **base_kw,
            ))

    return out


# ---------------------------------------------------------------------------
# Cisco FTD (FDM flattened REST export) per-interface & per-rulebase parser
# (upgrades FTD-09; adds FTD-10, FTD-11)
# ---------------------------------------------------------------------------

FTD_ANY_TOKENS = frozenset({"any", "any-ipv4", "any-ipv6"})


@dataclass(frozen=True)
class FtdInterfaceBlock:
    index: int
    name: str
    hardware_name: str
    enabled: bool
    management_only: bool
    has_zone_field: bool
    security_zone: Optional[str]
    anti_spoofing: Optional[bool]


@dataclass(frozen=True)
class FtdAccessRuleBlock:
    policy_index: int
    rule_index: int
    name: str
    enabled: bool
    rule_action: str
    event_log_action: str
    source_networks: tuple[str, ...]
    destination_networks: tuple[str, ...]
    destination_ports: tuple[str, ...]
    has_network_fields: bool


def parse_ftd_interfaces(cfg: str) -> list[FtdInterfaceBlock]:
    """Parse `interfaces[i].*` blocks from flattened FDM REST export."""
    acc: dict[int, dict[str, str]] = {}
    for raw in (cfg or "").splitlines():
        m = re.match(r"^interfaces\[(\d+)\]\.([^\s=]+)\s*=\s*(.*)$", raw.strip())
        if not m:
            continue
        idx = int(m.group(1))
        acc.setdefault(idx, {})[m.group(2)] = m.group(3).strip()

    out: list[FtdInterfaceBlock] = []
    for idx in sorted(acc):
        d = acc[idx]
        name = "" if d.get("name", "null") == "null" else d.get("name", "")
        hw = "" if d.get("hardwareName", "null") == "null" else d.get("hardwareName", "")
        enabled = d.get("enabled", "true").lower() == "true"
        mgmt_only = d.get("managementOnly", "false").lower() == "true"
        has_zone = any(k == "securityZone" or k.startswith("securityZone.") for k in d)
        zone: Optional[str] = None
        if "securityZone.name" in d and d["securityZone.name"] not in ("", "null"):
            zone = d["securityZone.name"]
        elif "securityZone" in d and d["securityZone"] not in ("", "null"):
            zone = d["securityZone"]
        anti_spoof: Optional[bool] = None
        if "antiSpoofing" in d and d["antiSpoofing"].lower() in ("true", "false"):
            anti_spoof = d["antiSpoofing"].lower() == "true"
        out.append(FtdInterfaceBlock(
            index=idx,
            name=name,
            hardware_name=hw,
            enabled=enabled,
            management_only=mgmt_only,
            has_zone_field=has_zone,
            security_zone=zone,
            anti_spoofing=anti_spoof,
        ))
    return out


def parse_ftd_access_rules(cfg: str) -> list[FtdAccessRuleBlock]:
    """Parse `accesspolicy[p].rule[r].*` blocks from flattened FDM REST export."""
    acc: dict[tuple[int, int], dict[str, str]] = {}
    for raw in (cfg or "").splitlines():
        m = re.match(r"^accesspolicy\[(\d+)\]\.rule\[(\d+)\]\.([^\s=]+)\s*=\s*(.*)$", raw.strip())
        if not m:
            continue
        key = (int(m.group(1)), int(m.group(2)))
        acc.setdefault(key, {})[m.group(3)] = m.group(4).strip()

    out: list[FtdAccessRuleBlock] = []
    for (pidx, ridx) in sorted(acc):
        d = acc[(pidx, ridx)]
        name = "" if d.get("name", "null") == "null" else d.get("name", f"rule[{ridx}]")
        enabled = d.get("enabled", "true").lower() != "false"
        action = (d.get("ruleAction") or "").upper()
        log_act = (d.get("eventLogAction") or "").upper()
        src_nets = tuple(
            v.lower()
            for k, v in sorted(d.items())
            if re.match(r"^sourceNetworks\[\d+\]\.name$", k) and v not in ("", "null")
        )
        dst_nets = tuple(
            v.lower()
            for k, v in sorted(d.items())
            if re.match(r"^destinationNetworks\[\d+\]\.name$", k) and v not in ("", "null")
        )
        dst_ports = tuple(
            v.lower()
            for k, v in sorted(d.items())
            if re.match(r"^destinationPorts\[\d+\]\.name$", k) and v not in ("", "null")
        )
        has_net_fields = any(
            k.startswith("sourceNetworks") or k.startswith("destinationNetworks")
            for k in d
        )
        out.append(FtdAccessRuleBlock(
            policy_index=pidx,
            rule_index=ridx,
            name=name,
            enabled=enabled,
            rule_action=action,
            event_log_action=log_act,
            source_networks=src_nets,
            destination_networks=dst_nets,
            destination_ports=dst_ports,
            has_network_fields=has_net_fields,
        ))
    return out


def eval_ftd_block_rules(cfg: str, results: list) -> list:
    """Apply per-block evaluation for Cisco FTD (FDM REST export):
      - FTD-09: upgraded to per-rule logging check (skipping disabled rules)
      - FTD-10: per-interface check (logical name, securityZone, antiSpoofing)
      - FTD-11: per-rulebase overly permissive PERMIT any->any / TRUST check
    """
    from .evaluate import Result

    if not results or all(r.result == "INSUFFICIENT" for r in results):
        return results

    base_kw: dict[str, object] = {}
    for r in results:
        if r.result != "INSUFFICIENT":
            base_kw = dict(payload_kind=r.payload_kind, collection_source=r.collection_source)
            break

    rules = parse_ftd_access_rules(cfg)
    ifaces = parse_ftd_interfaces(cfg)

    out = []
    for r in results:
        if r.id == "FTD-09" and r.result != "INSUFFICIENT" and rules:
            bad: list[str] = []
            good: list[str] = []
            for rb in rules:
                if not rb.enabled:
                    continue
                label = f"accesspolicy[{rb.policy_index}].rule[{rb.rule_index}] ({rb.name})"
                if not rb.event_log_action or rb.event_log_action == "LOG_NONE":
                    bad.append(f"{label}: eventLogAction={rb.event_log_action or 'MISSING'}")
                else:
                    good.append(f"{label}: eventLogAction={rb.event_log_action}")
            out.append(replace(
                r,
                result="MISMATCH" if bad else "MATCH",
                expected="every active access rule configures eventLogAction other than LOG_NONE",
                lines=tuple(bad or good[:8]),
            ))
            continue
        out.append(r)

    # FTD-10: Per-interface posture (emitted when interfaces[i] items exist)
    if ifaces:
        i_bad: list[str] = []
        i_good: list[str] = []
        for ib in ifaces:
            if not ib.enabled or ib.management_only:
                continue
            label = f"interfaces[{ib.index}] ({ib.name or ib.hardware_name or 'unnamed'})"
            issues: list[str] = []
            if not ib.name:
                issues.append("missing logical name")
            if ib.has_zone_field and not ib.security_zone:
                issues.append("unassigned securityZone")
            if ib.anti_spoofing is False:
                issues.append("antiSpoofing=false")
            if issues:
                i_bad.append(f"{label}: {', '.join(issues)}")
            else:
                i_good.append(f"{label}: ok")
        if i_bad or i_good:
            out.append(Result(
                id="FTD-10",
                title="Every enabled FTD data interface has a logical name, security zone, and anti-spoofing",
                severity="CAT II",
                result="MISMATCH" if i_bad else "MATCH",
                expected="every enabled non-management interface configures a logical name, securityZone, and antiSpoofing",
                lines=tuple(i_bad or i_good[:8]),
                stig_rx=r"interface|security zone|anti-spoofing|uRPF",
                source="NET_RULES",
                **base_kw,
            ))

    # FTD-11: Per-rulebase overly permissive PERMIT any->any or TRUST (emitted when rules carry network/TRUST fields)
    has_scope_data = any(rb.has_network_fields or rb.rule_action == "TRUST" for rb in rules)
    if rules and has_scope_data:
        p_bad: list[str] = []
        p_good: list[str] = []
        for rb in rules:
            if not rb.enabled:
                continue
            label = f"accesspolicy[{rb.policy_index}].rule[{rb.rule_index}] ({rb.name})"
            if rb.rule_action == "TRUST":
                p_bad.append(f"{label}: ruleAction=TRUST bypasses inspection")
                continue
            if rb.rule_action == "PERMIT":
                src_any = (not rb.source_networks) or any(n in FTD_ANY_TOKENS for n in rb.source_networks)
                dst_any = (not rb.destination_networks) or any(n in FTD_ANY_TOKENS for n in rb.destination_networks)
                if src_any and dst_any and not rb.destination_ports:
                    p_bad.append(f"{label}: unrestricted PERMIT any -> any (no port restriction)")
                    continue
            p_good.append(f"{label}: {rb.rule_action or 'RULE'} ok")
        if p_bad or p_good:
            out.append(Result(
                id="FTD-11",
                title="No active FTD access rule uses TRUST or unrestricted PERMIT any-to-any",
                severity="CAT I",
                result="MISMATCH" if p_bad else "MATCH",
                expected="active access rules do not use TRUST or unrestricted PERMIT any -> any without port scoping",
                lines=tuple(p_bad or p_good[:8]),
                stig_rx=r"overly permissive|inspect|deny.*by default",
                source="NET_RULES",
                **base_kw,
            ))

    return out


# ---------------------------------------------------------------------------
# MikroTik RouterOS per-block parser (/ip service, /ip firewall filter, /ip ssh)
# (upgrades ROS-01..05, ROS-14, ROS-16; adds ROS-17)
# ---------------------------------------------------------------------------

ROS_MGMT_SERVICES = ("ssh", "winbox", "www-ssl", "api-ssl", "reverse-proxy")
ROS_MGMT_PORTS = frozenset({"22", "23", "80", "443", "8291", "8728", "8729"})
ROS_WILDCARD_NETS = frozenset({f"{_UNSPEC_V4}/0", "::/0", _UNSPEC_V4, "::"})


def _parse_ros_kv(text: str) -> dict[str, str]:
    """Parse RouterOS `key=value` / `key="quoted value"` pairs."""
    out: dict[str, str] = {}
    for m in re.finditer(r'([a-zA-Z0-9_-]+)=("[^"]*"|\S+)', text):
        out[m.group(1).lower()] = m.group(2).strip('"')
    return out


@dataclass(frozen=True)
class RosServiceBlock:
    name: str
    disabled: bool
    available_from: tuple[str, ...]
    port: str


def parse_ros_services(cfg: str) -> list[RosServiceBlock]:
    """Parse `/ip service set <name> ...` entries from RouterOS terse export."""
    by_name: dict[str, RosServiceBlock] = {}
    for raw in (cfg or "").splitlines():
        s = raw.strip()
        if not s.startswith("/ip service set "):
            continue
        rest = s[len("/ip service set "):].strip()
        m_find = re.match(r"^\[\s*find\s+[^\]]*name=([^\s\]]+)[^\]]*\]\s*(.*)$", rest, re.I)
        if m_find:
            name = m_find.group(1).strip('"').lower()
            kv = _parse_ros_kv(m_find.group(2))
        else:
            parts = rest.split(None, 1)
            if not parts:
                continue
            name = parts[0].strip('"').lower()
            kv = _parse_ros_kv(parts[1] if len(parts) > 1 else "")
        disabled = kv.get("disabled", "no").lower() == "yes"
        af_raw = kv.get("available-from", "").strip()
        af = tuple(x.strip() for x in af_raw.split(",") if x.strip()) if af_raw else ()
        by_name[name] = RosServiceBlock(
            name=name,
            disabled=disabled,
            available_from=af,
            port=kv.get("port", ""),
        )
    return [by_name[k] for k in sorted(by_name)]


@dataclass(frozen=True)
class RosFilterRule:
    index: int
    chain: str
    action: str
    disabled: bool
    comment: str
    has_source_scope: bool
    dst_ports: tuple[str, ...]


def parse_ros_firewall_rules(cfg: str) -> list[RosFilterRule]:
    """Parse `/ip firewall filter add ...` rules from RouterOS terse export."""
    out: list[RosFilterRule] = []
    idx = 0
    for raw in (cfg or "").splitlines():
        s = raw.strip()
        if not s.startswith("/ip firewall filter add "):
            continue
        idx += 1
        kv = _parse_ros_kv(s[len("/ip firewall filter add "):])
        chain = kv.get("chain", "").lower()
        action = kv.get("action", "accept").lower()
        disabled = kv.get("disabled", "no").lower() == "yes"
        comment = kv.get("comment", "") or f"rule-{idx}"
        src_scope = any(
            bool(kv.get(k))
            for k in (
                "src-address",
                "src-address-list",
                "in-interface",
                "in-interface-list",
                "ipsec-policy",
                "connection-state",
            )
        )
        dp_raw = kv.get("dst-port", "")
        dst_ports = tuple(p.strip() for p in dp_raw.split(",") if p.strip()) if dp_raw else ()
        out.append(RosFilterRule(
            index=idx,
            chain=chain,
            action=action,
            disabled=disabled,
            comment=comment,
            has_source_scope=src_scope,
            dst_ports=dst_ports,
        ))
    return out


def parse_ros_ssh(cfg: str) -> dict[str, str]:
    """Merge `/ip ssh set ...` attributes from RouterOS terse export."""
    merged: dict[str, str] = {}
    for raw in (cfg or "").splitlines():
        s = raw.strip()
        if s.startswith("/ip ssh set "):
            merged.update(_parse_ros_kv(s[len("/ip ssh set "):]))
    return merged


def eval_mikrotik_block_rules(cfg: str, results: list) -> list:
    """Apply per-block evaluation for MikroTik RouterOS:
      - ROS-01..04: per-service cleartext disabled check (order-independent)
      - ROS-05: per-service `available-from` restriction across all enabled mgmt services
      - ROS-14: `/ip ssh` strong-crypto & password/forwarding posture
      - ROS-16: active `chain=input` drop/reject rule check (order-independent)
      - ROS-17: per-rule `chain=input` overly permissive accept check
    """
    from .evaluate import Result

    if not results or all(r.result == "INSUFFICIENT" for r in results):
        return results

    base_kw: dict[str, object] = {}
    for r in results:
        if r.result != "INSUFFICIENT":
            base_kw = dict(payload_kind=r.payload_kind, collection_source=r.collection_source)
            break

    svcs = parse_ros_services(cfg)
    svc_map = {sb.name: sb for sb in svcs}
    rules = parse_ros_firewall_rules(cfg)
    ssh_kv = parse_ros_ssh(cfg)

    cleartext_map = {
        "ROS-01": "telnet",
        "ROS-02": "ftp",
        "ROS-03": "www",
        "ROS-04": "api",
    }

    out = []
    for r in results:
        if r.result == "INSUFFICIENT":
            out.append(r)
            continue

        if r.id in cleartext_map and svcs:
            sname = cleartext_map[r.id]
            sb = svc_map.get(sname)
            if sb is not None:
                if not sb.disabled:
                    out.append(replace(
                        r,
                        result="MISMATCH",
                        expected=f"/ip service {sname} must set disabled=yes",
                        lines=(f"/ip service {sname}: enabled (disabled=no)",),
                    ))
                else:
                    out.append(replace(
                        r,
                        result="MATCH",
                        expected=f"/ip service {sname} must set disabled=yes",
                        lines=(f"/ip service {sname}: disabled=yes",),
                    ))
                continue

        if r.id == "ROS-05" and svcs:
            bad5: list[str] = []
            good5: list[str] = []
            for sname in ROS_MGMT_SERVICES:
                sb = svc_map.get(sname)
                if sb is None or sb.disabled:
                    continue
                if not sb.available_from:
                    bad5.append(f"/ip service {sname}: enabled with empty available-from")
                elif any(net in ROS_WILDCARD_NETS for net in sb.available_from):
                    bad5.append(f"/ip service {sname}: wildcard available-from={','.join(sb.available_from)}")
                else:
                    good5.append(f"/ip service {sname}: restricted to {','.join(sb.available_from)}")
            if bad5 or good5:
                out.append(replace(
                    r,
                    result="MISMATCH" if bad5 else "MATCH",
                    expected="every enabled management service sets a non-wildcard available-from restriction",
                    lines=tuple(bad5 or good5),
                ))
                continue

        if r.id == "ROS-14" and ssh_kv:
            bad14: list[str] = []
            if ssh_kv.get("strong-crypto", "no").lower() != "yes":
                bad14.append(f"/ip ssh: strong-crypto={ssh_kv.get('strong-crypto', 'no')} (expected yes)")
            if ssh_kv.get("always-allow-password-login", "no").lower() == "yes":
                bad14.append("/ip ssh: always-allow-password-login=yes")
            if ssh_kv.get("forwarding-enabled", "no").lower() in ("both", "remote"):
                bad14.append(f"/ip ssh: forwarding-enabled={ssh_kv.get('forwarding-enabled')}")
            out.append(replace(
                r,
                result="MISMATCH" if bad14 else "MATCH",
                expected="/ip ssh sets strong-crypto=yes without always-allow-password-login=yes or remote forwarding",
                lines=tuple(bad14 or ("/ip ssh: strong-crypto=yes",)),
            ))
            continue

        if r.id == "ROS-16" and rules:
            drops = [
                f"filter[{rb.index}] ({rb.comment}): chain=input action={rb.action}"
                for rb in rules
                if not rb.disabled and rb.chain == "input" and rb.action in ("drop", "reject")
            ]
            out.append(replace(
                r,
                result="MATCH" if drops else "MISMATCH",
                expected="at least one active /ip firewall filter rule in chain=input has action=drop or reject",
                lines=tuple(drops or ("no active drop/reject rule in chain=input",)),
            ))
            continue

        out.append(r)

    # ROS-17: Per-rule /ip firewall filter input-chain permissive accept check
    input_rules = [rb for rb in rules if not rb.disabled and rb.chain == "input"]
    if input_rules:
        bad17: list[str] = []
        good17: list[str] = []
        for rb in input_rules:
            if rb.action != "accept":
                good17.append(f"filter[{rb.index}] ({rb.comment}): action={rb.action}")
                continue
            if not rb.has_source_scope and not rb.dst_ports:
                bad17.append(f"filter[{rb.index}] ({rb.comment}): unrestricted input accept (no source or port scope)")
            elif not rb.has_source_scope and any(p in ROS_MGMT_PORTS for p in rb.dst_ports):
                exposed = [p for p in rb.dst_ports if p in ROS_MGMT_PORTS]
                bad17.append(f"filter[{rb.index}] ({rb.comment}): unrestricted input accept to mgmt port(s) {','.join(exposed)}")
            else:
                good17.append(f"filter[{rb.index}] ({rb.comment}): scoped input accept")
        out.append(Result(
            id="ROS-17",
            title="No active RouterOS input firewall rule permits unrestricted any or management access",
            severity="CAT I",
            result="MISMATCH" if bad17 else "MATCH",
            expected="active chain=input accept rules restrict source/interface and never expose management ports to any",
            lines=tuple(bad17 or good17[:8]),
            stig_rx=r"deny.*by default|restrict.*management|overly permissive",
            source="NET_RULES",
            **base_kw,
        ))

    return out


# ---------------------------------------------------------------------------
# VyOS per-block parser (set service ssh, set firewall, set system ntp/syslog)
# (upgrades VYOS-03, VYOS-04, VYOS-06, VYOS-07, VYOS-09; adds VYOS-11)
# ---------------------------------------------------------------------------

VYOS_WEAK_SSH_CIPHERS = frozenset({
    "3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc",
    "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc",
})
VYOS_WEAK_SSH_MACS = frozenset({"hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96", "umac-64@openssh.com"})
VYOS_WEAK_SSH_KEX = frozenset({
    "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1",
})
VYOS_MGMT_PORTS = frozenset({"22", "23", "80", "443", "161"})
VYOS_WILDCARDS = frozenset({_UNSPEC_V4, f"{_UNSPEC_V4}/0", "::", "::/0"})


def _vyos_toks(line: str) -> list[str]:
    return [t.strip("'").strip('"') for t in re.findall(r"'[^']*'|\"[^\"]*\"|\S+", line)]


@dataclass(frozen=True)
class VyosSshConfig:
    enabled: bool
    listen_addresses: tuple[str, ...]
    disable_password_auth: bool
    ciphers: tuple[str, ...]
    macs: tuple[str, ...]
    kex: tuple[str, ...]


def parse_vyos_ssh(cfg: str) -> VyosSshConfig:
    """Parse all `set service ssh ...` lines from VyOS `show configuration commands`."""
    enabled = False
    listen: list[str] = []
    no_pw = False
    ciphers: list[str] = []
    macs: list[str] = []
    kex: list[str] = []
    for raw in (cfg or "").splitlines():
        s = raw.strip()
        if not s.startswith("set service ssh"):
            continue
        enabled = True
        toks = _vyos_toks(s)[3:]
        if not toks:
            continue
        if toks[0] == "listen-address" and len(toks) >= 2:
            listen.append(toks[1])
        elif toks[0] == "disable-password-authentication":
            no_pw = True
        elif toks[0] == "ciphers" and len(toks) >= 2:
            ciphers.append(toks[1].lower())
        elif toks[0] == "mac" and len(toks) >= 2:
            macs.append(toks[1].lower())
        elif toks[0] == "key-exchange" and len(toks) >= 2:
            kex.append(toks[1].lower())
    return VyosSshConfig(
        enabled=enabled,
        listen_addresses=tuple(listen),
        disable_password_auth=no_pw,
        ciphers=tuple(ciphers),
        macs=tuple(macs),
        kex=tuple(kex),
    )


@dataclass(frozen=True)
class VyosFirewallRule:
    chain: str        # e.g. "ipv4/input" or "name/WAN-LOCAL"
    is_input: bool
    rule_id: str
    action: str
    disabled: bool
    has_source_scope: bool
    dst_ports: tuple[str, ...]


def parse_vyos_firewall(cfg: str) -> tuple[dict[str, str], list[VyosFirewallRule]]:
    """Parse VyOS firewall chains' default-actions and per-rule blocks (1.3 & 1.4+ syntax)."""
    defaults: dict[str, str] = {}
    rules_acc: dict[tuple[str, str], dict[str, object]] = {}

    for raw in (cfg or "").splitlines():
        s = raw.strip()
        if not s.startswith("set firewall "):
            continue
        toks = _vyos_toks(s)[2:]
        chain: Optional[str] = None
        is_input = False
        rest: list[str] = []

        # VyOS 1.4+: set firewall ipv4|ipv6 <input|forward|output|name <n>> filter ...
        if len(toks) >= 4 and toks[0] in ("ipv4", "ipv6") and toks[2] == "filter":
            chain = f"{toks[0]}/{toks[1]}"
            is_input = toks[1].lower() == "input"
            rest = toks[3:]
        elif len(toks) >= 4 and toks[0] in ("ipv4", "ipv6") and toks[1] == "name":
            chain = f"{toks[0]}/name/{toks[2]}"
            is_input = "local" in toks[2].lower() or "input" in toks[2].lower()
            rest = toks[3:]
        elif len(toks) >= 3 and toks[0] == "name":
            chain = f"name/{toks[1]}"
            is_input = "local" in toks[1].lower() or "input" in toks[1].lower()
            rest = toks[2:]

        if not chain or not rest:
            continue
        if rest[0] == "default-action" and len(rest) >= 2:
            defaults[chain] = rest[1].lower()
        elif rest[0] == "rule" and len(rest) >= 3:
            rid = rest[1]
            sub = rest[2:]
            rec = rules_acc.setdefault(
                (chain, rid),
                {"is_input": is_input, "action": "", "disabled": False, "src_scope": False, "dst_ports": []},
            )
            if sub[0] == "action" and len(sub) >= 2:
                rec["action"] = sub[1].lower()
            elif sub[0] == "disable":
                rec["disabled"] = True
            elif sub[0] in ("source", "inbound-interface", "state"):
                rec["src_scope"] = True
            elif sub[0] == "destination" and len(sub) >= 3 and sub[1] == "port":
                rec["dst_ports"] = list(rec["dst_ports"]) + [p.strip().lower() for p in sub[2].split(",") if p.strip()]

    rules = [
        VyosFirewallRule(
            chain=chain,
            is_input=bool(rec["is_input"]),
            rule_id=rid,
            action=str(rec["action"]),
            disabled=bool(rec["disabled"]),
            has_source_scope=bool(rec["src_scope"]),
            dst_ports=tuple(rec["dst_ports"]),
        )
        for (chain, rid), rec in sorted(rules_acc.items(), key=lambda kv: (kv[0][0], int(kv[0][1]) if kv[0][1].isdigit() else 0, kv[0][1]))
    ]
    return defaults, rules


def parse_vyos_ntp_syslog(cfg: str) -> tuple[list[str], list[str], dict[str, list[str]]]:
    """Parse VyOS NTP servers, NTP allow-client networks, and remote syslog targets."""
    ntp_servers: list[str] = []
    ntp_allow_clients: list[str] = []
    syslog_targets: dict[str, list[str]] = {}

    for raw in (cfg or "").splitlines():
        s = raw.strip()
        if s.startswith("set service ntp "):
            toks = _vyos_toks(s)[3:]
            if len(toks) >= 2 and toks[0] == "server":
                if toks[1] not in ntp_servers:
                    ntp_servers.append(toks[1])
            elif len(toks) >= 3 and toks[0] == "allow-client" and toks[1] == "address":
                ntp_allow_clients.append(toks[2])
        elif s.startswith("set system syslog "):
            toks = _vyos_toks(s)[3:]
            if len(toks) >= 2 and toks[0] in ("host", "remote"):
                target = toks[1]
                fac = " ".join(toks[2:]) if len(toks) > 2 else ""
                syslog_targets.setdefault(target, []).append(fac)

    return ntp_servers, ntp_allow_clients, syslog_targets


def eval_vyos_block_rules(cfg: str, results: list) -> list:
    """Apply per-block evaluation for VyOS:
      - VYOS-03: per-target remote syslog host validation (rejects 0.0.0.0 / 127.0.0.1 / ::1)
      - VYOS-04: NTP server presence + rejects open wildcard allow-client 0.0.0.0/0 or ::/0
      - VYOS-06: SSH listen-address checks every configured listen-address (rejects 0.0.0.0 / ::)
      - VYOS-07: SSH password-auth disabled + checks every configured cipher/MAC/KEX
      - VYOS-09: checks every configured input filter chain default-action (IPv4 & IPv6)
      - VYOS-11: per-rule firewall input overly permissive accept check
    """
    from .evaluate import Result

    if not results or all(r.result == "INSUFFICIENT" for r in results):
        return results

    base_kw: dict[str, object] = {}
    for r in results:
        if r.result != "INSUFFICIENT":
            base_kw = dict(payload_kind=r.payload_kind, collection_source=r.collection_source)
            break

    ssh = parse_vyos_ssh(cfg)
    fw_defaults, fw_rules = parse_vyos_firewall(cfg)
    ntp_servers, ntp_allow_clients, syslog_targets = parse_vyos_ntp_syslog(cfg)

    out = []
    for r in results:
        if r.result == "INSUFFICIENT":
            out.append(r)
            continue

        if r.id == "VYOS-03" and syslog_targets:
            bad3 = [
                f"syslog target {t}: loopback/wildcard address is not a remote syslog server"
                for t in sorted(syslog_targets)
                if t in (_UNSPEC_V4, "127.0.0.1", "::", "::1", "localhost")
            ]
            good3 = [f"syslog target {t}: remote ok" for t in sorted(syslog_targets) if t not in (_UNSPEC_V4, "127.0.0.1", "::", "::1", "localhost")]
            out.append(replace(
                r,
                result="MISMATCH" if bad3 else "MATCH",
                expected="every remote syslog target is a valid non-loopback, non-wildcard host",
                lines=tuple(bad3 or good3),
            ))
            continue

        if r.id == "VYOS-04" and (ntp_servers or ntp_allow_clients):
            bad4: list[str] = []
            if not ntp_servers:
                bad4.append("no NTP server configured")
            for net in ntp_allow_clients:
                if net in VYOS_WILDCARDS:
                    bad4.append(f"ntp allow-client {net}: wildcard open NTP exposure")
            out.append(replace(
                r,
                result="MISMATCH" if bad4 else "MATCH",
                expected="NTP servers configured without wildcard allow-client 0.0.0.0/0 or ::/0",
                lines=tuple(bad4 or [f"ntp server {s}" for s in ntp_servers[:5]]),
            ))
            continue

        if r.id == "VYOS-06" and ssh.enabled:
            bad6: list[str] = []
            if not ssh.listen_addresses:
                bad6.append("service ssh: no listen-address configured (binds all interfaces)")
            for addr in ssh.listen_addresses:
                if addr in VYOS_WILDCARDS:
                    bad6.append(f"service ssh: wildcard listen-address {addr}")
            out.append(replace(
                r,
                result="MISMATCH" if bad6 else "MATCH",
                expected="every SSH listen-address binds a specific non-wildcard management IP",
                lines=tuple(bad6 or [f"ssh listen-address {a}" for a in ssh.listen_addresses]),
            ))
            continue

        if r.id == "VYOS-07" and ssh.enabled:
            bad7: list[str] = []
            if not ssh.disable_password_auth:
                bad7.append("service ssh: disable-password-authentication not set")
            weak_c = [c for c in ssh.ciphers if c in VYOS_WEAK_SSH_CIPHERS]
            weak_m = [m for m in ssh.macs if m in VYOS_WEAK_SSH_MACS]
            weak_k = [k for k in ssh.kex if k in VYOS_WEAK_SSH_KEX]
            if weak_c:
                bad7.append(f"service ssh: weak cipher(s) {', '.join(weak_c)}")
            if weak_m:
                bad7.append(f"service ssh: weak MAC(s) {', '.join(weak_m)}")
            if weak_k:
                bad7.append(f"service ssh: weak key-exchange {', '.join(weak_k)}")
            out.append(replace(
                r,
                result="MISMATCH" if bad7 else "MATCH",
                expected="SSH disables password authentication and permits only strong ciphers, MACs, and key-exchange",
                lines=tuple(bad7 or ("service ssh: password-auth disabled and crypto clean",)),
            ))
            continue

        if r.id == "VYOS-09" and fw_defaults:
            input_chains = {k: v for k, v in fw_defaults.items() if k.endswith("/input")}
            if input_chains:
                bad9 = [
                    f"{ch}: default-action={act} (expected drop or reject)"
                    for ch, act in sorted(input_chains.items())
                    if act not in ("drop", "reject")
                ]
                good9 = [f"{ch}: default-action={act}" for ch, act in sorted(input_chains.items())]
                out.append(replace(
                    r,
                    result="MISMATCH" if bad9 else "MATCH",
                    expected="every input firewall filter chain sets default-action drop or reject",
                    lines=tuple(bad9 or good9),
                ))
                continue

        out.append(r)

    # VYOS-11: Per-rule firewall input overly permissive accept check
    active_input = [rb for rb in fw_rules if rb.is_input and not rb.disabled]
    if active_input:
        bad11: list[str] = []
        good11: list[str] = []
        for rb in active_input:
            label = f"{rb.chain}/rule[{rb.rule_id}]"
            if rb.action != "accept":
                good11.append(f"{label}: action={rb.action or 'none'}")
                continue
            if not rb.has_source_scope and not rb.dst_ports:
                bad11.append(f"{label}: unrestricted input accept (no source or port scope)")
            elif not rb.has_source_scope and any(p in VYOS_MGMT_PORTS for p in rb.dst_ports):
                exposed = [p for p in rb.dst_ports if p in VYOS_MGMT_PORTS]
                bad11.append(f"{label}: unrestricted input accept to mgmt port(s) {','.join(exposed)}")
            else:
                good11.append(f"{label}: scoped input accept")
        out.append(Result(
            id="VYOS-11",
            title="No active VyOS input firewall rule permits unrestricted any or management access",
            severity="CAT I",
            result="MISMATCH" if bad11 else "MATCH",
            expected="active input accept rules restrict source/interface and never expose management ports to any",
            lines=tuple(bad11 or good11[:8]),
            stig_rx=r"deny.*by default|restrict.*management|overly permissive",
            source="NET_RULES",
            **base_kw,
        ))

    return out
