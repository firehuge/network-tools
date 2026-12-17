"""Redact secrets from firewall configs / collector output before storage or display."""
import re

# Patterns are bounded (no user-supplied eval). Avoid matching structural keywords
# like Forti "config system snmp community" / "edit" (that would hide noncompliance).
_PATTERNS = [
    # JSON / API evidence: "password":"...", "api-key": "..."
    (re.compile(r'("(?:api[_-]?key|apikey|secret|token|password|passwd|private[_-]?key|community)"\s*:\s*)"[^"]*"', re.I),
     r'\1"<redacted>"'),
    (re.compile(r"(api[_-]?key|apikey|secret|token|password|passwd|private[_-]?key)\s*[=:]\s*\S+", re.I),
     r"\1=<redacted>"),
    (re.compile(r"(set\s+(?:password|passwd|secret|key|api-key)\s+)\S+", re.I), r"\1<redacted>"),
    (re.compile(r"(Authorization:\s*Bearer\s+)\S+", re.I), r"\1<redacted>"),
    (re.compile(r"(<phash>)[^<]+(</phash>)", re.I), r"\1<redacted>\2"),
    (re.compile(r"(<community-string>)[^<]+(</community-string>)", re.I), r"\1<redacted>\2"),
    (re.compile(r"(snmp-server community\s+(?:[067]\s+)?(?!<redacted>))\S+", re.I), r"\1<redacted>"),
    # Forti SNMP community *name* value only (keep "config system snmp community" / "edit")
    (re.compile(r"(config system snmp community\b[\s\S]*?\bset name\s+)(\S+)", re.I), r"\1<redacted>"),
    (re.compile(r"(key\s*=\s*)[A-Za-z0-9+/=_\-]{8,}", re.I), r"\1<redacted>"),
    (re.compile(r"(?<!pre-)(shared-key\s+)\S+", re.I), r"\1<redacted>"),
]

# Forms the vendor-aware redactor may not reach, applied in the normal and the fallback path. Each prefix is followed by an optional one-digit encryption
# type and then the secret; a value that is already a marker is left alone.
_PREFIXES = [
    r"\b(?:username|user)[ \t]+\S+(?:[ \t]+privilege[ \t]+\d+)?[ \t]+(?:password|secret)[ \t]+",
    r"\benable[ \t]+(?:password|secret)[ \t]+(?:level[ \t]+\d+[ \t]+)?",
    r"^[ \t]*(?:key|key-string)[ \t]+(?!chain\b)",
    r"\b(?:tacacs|radius)(?:-server)?[ \t]+(?:host[ \t]+\S+[ \t]+)?(?:(?:auth-port|acct-port|timeout|retransmit)[ \t]+\S+[ \t]+)*key[ \t]+",
    r"\bcrypto[ \t]+isakmp[ \t]+key[ \t]+",
    r"\bpre-shared-key[ \t]+(?:(?:local|remote)[ \t]+)?",
    r"\b(?:ntp[ \t]+authentication-key|message-digest-key)[ \t]+\d+[ \t]+md5[ \t]+",
    r"\bneighbor[ \t]+\S+[ \t]+password[ \t]+",
    r"\bset[ \t]+(?:password|passwd|psksecret|key|secret|community-name)[ \t]+(?:ENC[ \t]+)?",
    r"\bphash[ \t]+",
    r"^[ \t]*password[ \t]+(?:level[ \t]+\d+[ \t]+)?(?!(?:required|requisite|sufficient|optional|include|substack)(?:[ \t]|$)|\[)",   # not a Linux PAM stack line (password requisite pam_pwquality.so)
    r"\bsnmp-server[ \t]+user[ \t]+\S+[ \t]+\S+[ \t]+(?:v3[ \t]+)?(?:(?:access[ \t]+\S+[ \t]+)?auth[ \t]+\S+[ \t]+)",
    r"\bpriv[ \t]+(?:aes|des|3des)[ \t]+(?:\d+[ \t]+)?",
    r"snmp-system[ \t]+community[ \t]+",
    r"\bsnmp-server[ \t]+host[ \t]+(?:\S+[ \t]+)?\S+[ \t]+(?:traps[ \t]+|informs[ \t]+)?(?:version[ \t]+\S+[ \t]+)?(?:community[ \t]+)?(?!version\b|traps\b|informs\b)",
]
_EXTRA_RX = [re.compile("(" + p + r")(?:(\d)[ \t]+)?(\S+)" + (r"(?=[ \t]*$)" if "snmp-server[ \\t]+host" in p else ""), re.I | re.M) for p in _PREFIXES]
_XML = re.compile(r"(<(?:phash|pre-shared-key|authentication-key|secret|password|key)>)[^<]+(</)", re.I)
_CERT_HDR = re.compile(r"^\s*certificate\s+(?:self-signed\s+|ca\s+|rollover\s+)?[0-9A-Fa-f]+\s*$|^\s*(?:certificate|hexdata)\s*$", re.I)
def _cert_hex(text):
    """IOS certificate chain blocks: hex lines between 'certificate ...' and 'quit' are masked (also when the vendor-aware pass could not run)."""
    res, mode = [], False
    for line in text.split("\n"):
        st = line.strip()
        if mode:
            if st.lower() == "quit": mode = False
            elif st and re.fullmatch(r"[0-9A-Fa-f\s]+(?:quit)?", st) and not st.startswith("<redacted"):
                line = line[:len(line) - len(line.lstrip())] + "<redacted>" + (" quit" if st.lower().endswith("quit") else "")
                if st.lower().endswith("quit"): mode = False
            elif st: mode = False
        else:
            if _CERT_HDR.match(line): mode = True
        res.append(line)
    return "\n".join(res)
_CRYPT = re.compile(r"\$(?:1|2[aby]?|5|6|8|9|y)\$[^\s\"';<>]+")

def _mask(m):
    pre, typ, val = m.group(1), m.group(2), m.group(3)
    if val.startswith("<redacted"): return m.group(0)
    if not typ and re.fullmatch(r"\d+", val) and re.match(r"\s*(?:key|key-string)\s*$", pre, re.I): return m.group(0)   # a key-chain id, not a secret
    return pre + (typ + " " if typ else "") + "<redacted>"

def _plain(text):
    out = text
    for rx in _EXTRA_RX: out = rx.sub(_mask, out)
    out = _XML.sub(r"\1<redacted>\2", out); out = _CRYPT.sub("<redacted>", out)
    for rx, repl in _PATTERNS: out = rx.sub(repl, out)
    return _cert_hex(out)

def redact_config(text: str) -> str:
    """Mask device and API secrets. Vendor-aware pass first (keyed markers, so a changed secret still looks different), then the plain patterns.
    If the vendor-aware pass cannot run (no master key), the plain patterns alone still mask every listed form: it never fails open."""
    if not text:
        return text or ""
    out = text
    try:
        from ..p4.cfgredact import redact as _vendor
        out = _vendor(out)
    except Exception:
        pass
    return _plain(out)
