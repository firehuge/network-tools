"""Privacy guardrail (ISO/IEC 20000-1:2018 clause 8.7.3; NIST SP 800-53 SI-10 / PT-2): MMIT never stores SSNs or payment-card numbers.
check(text) -> sorted rule names found ("card", "ssn"); the matched value is never stored, echoed or logged.
* ssn: any SSN-shaped 123-45-6789 (valid area or not), plus a bare 9-digit number (or 123 45 6789) within 40 characters of
  "SSN", "social security" or "SS#".
* card: 13-19 digits (spaces / dashes allowed between digits) that pass the Luhn check.
Policy by surface: People directory and HR cases -> reject() (hard 400 with a plain-English message); ticket forms -> warn_text()
(non-blocking notice). Hits are written to the audit log as "pii_guard hit (<surface>, rule=<rule>)" with no content."""
import re
from fastapi import HTTPException

SSN_DASHED = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
SSN_LABEL = re.compile(r"(ssn|social\s*security|ss\s*#|ss\s*no)", re.I)
SSN_BARE = re.compile(r"(?<![\d-])(\d{9}|\d{3} \d{2} \d{4})(?![\d-])")
CARD = re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])")
MESSAGE = ("This looks like a Social Security number or a payment card number. MMIT does not store SSNs, card numbers, pay, "
           "banking or medical information. Remove it and try again.")
NOTICE = "Never enter SSNs, card numbers, pay, bank, medical or other personal information here."
WARNING = ("Heads up: something you entered looks like a Social Security or payment card number. Please edit it out - "
           "tickets are visible to IT staff and must not hold SSNs or card numbers.")

def luhn(digits):
    s, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9: d -= 9
        s += d; alt = not alt
    return s % 10 == 0

def check(text):
    """-> sorted list of rule names ("card", "ssn") found in text. Never returns the matched value."""
    t = str(text or "")
    if not t: return []
    hits = set()
    if SSN_DASHED.search(t): hits.add("ssn")
    else:
        for m in SSN_BARE.finditer(t):
            if SSN_LABEL.search(t[max(0, m.start() - 40): m.end() + 40]): hits.add("ssn"); break
    for m in CARD.finditer(t):
        d = re.sub(r"\D", "", m.group(0))
        if 13 <= len(d) <= 19 and len(set(d)) > 1 and luhn(d): hits.add("card"); break
    return sorted(hits)

def check_all(*texts):
    out = set()
    for t in texts: out.update(check(t))
    return sorted(out)

def _log(surface, rules, who=None):
    try:
        from ..db import ex, now
        for r in rules: ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), who or "system", f"pii_guard hit ({surface}, rule={r})"))
    except Exception: pass

def reject(surface, *texts, who=None):
    """Hard reject (HTTP 400) when any text holds an SSN- or card-shaped number. Used by the People directory and HR cases."""
    rules = check_all(*texts)
    if rules:
        _log(surface, rules, who); raise HTTPException(400, MESSAGE)

def warn_text(surface, *texts, who=None):
    """Soft warning for ticket forms: -> WARNING text (and an audit line with no content) or "" when clean. Never blocks."""
    rules = check_all(*texts)
    if rules: _log(surface, rules, who); return WARNING
    return ""

JINJA = {"pii_notice": NOTICE}
