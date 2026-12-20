"""Per-block structured config parsers for Cisco IOS-XE and F5 BIG-IP TMOS.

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
import re
from typing import Optional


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
    import xml.etree.ElementTree as ET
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

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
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
