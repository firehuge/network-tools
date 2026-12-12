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
    (re.compile(r"(snmp-server community\s+)\S+", re.I), r"\1<redacted>"),
    # Forti SNMP community *name* value only (keep "config system snmp community" / "edit")
    (re.compile(r"(config system snmp community\b[\s\S]*?\bset name\s+)(\S+)", re.I), r"\1<redacted>"),
    (re.compile(r"(key\s*=\s*)[A-Za-z0-9+/=_\-]{8,}", re.I), r"\1<redacted>"),
    (re.compile(r"(shared-key\s+)\S+", re.I), r"\1<redacted>"),
]

def redact_config(text: str) -> str:
    if not text:
        return text or ""
    out = text
    for rx, repl in _PATTERNS:
        out = rx.sub(repl, out)
    return out
