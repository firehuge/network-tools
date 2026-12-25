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


def audit_pii_dlp_guardrail(max_guard_hits: int = 10) -> dict:
    """NIST SP 800-53 PT-2 / SI-10 / SI-12, ISO/IEC 20000-1 & GDPR Art. 32 PII/PCI Data-Loss Prevention Guardrail Auditor.
    Never returns, logs, or echoes matched PII values — only record IDs and rule categories ('ssn', 'card')."""
    from datetime import datetime, timezone
    from ..db import q

    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    max_guard_hits = max(1, min(int(max_guard_hits or 10), 10000))

    try:
        tickets = q("SELECT id, title, description FROM tickets ORDER BY id DESC LIMIT 500")
    except Exception:
        tickets = []
    try:
        notes = q("SELECT id, ticket_id, note FROM ticket_notes ORDER BY id DESC LIMIT 500")
    except Exception:
        notes = []
    try:
        r_hits = q("SELECT COUNT(*) AS c FROM audit WHERE action LIKE 'pii_guard hit%'", one=True)
        guard_hits = int((r_hits or {}).get("c") or 0)
    except Exception:
        guard_hits = 0

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    exposed_tickets = 0
    for t in tickets:
        rules = check_all(t.get("title"), t.get("description"))
        if rules:
            exposed_tickets += 1
            _add(
                "critical",
                "NIST PT-2 / SI-12 / GDPR Art. 32",
                "PII_EXPOSED_IN_TICKET",
                f"ticket:{t.get('id')}",
                f"Ticket #{t.get('id')} contains unredacted sensitive data matching rules: {', '.join(rules)}.",
                "Redact the sensitive value from the ticket immediately and notify the privacy/ISSO team.",
            )

    exposed_notes = 0
    for n in notes:
        rules = check(n.get("note"))
        if rules:
            exposed_notes += 1
            _add(
                "critical",
                "NIST PT-2 / SI-12 / GDPR Art. 32",
                "PII_EXPOSED_IN_TICKET_NOTE",
                f"ticket_note:{n.get('id')}",
                f"Ticket note #{n.get('id')} (ticket #{n.get('ticket_id')}) contains unredacted sensitive data matching rules: {', '.join(rules)}.",
                "Purge or redact the sensitive value from the ticket note and reinforce PII handling training.",
            )

    if guard_hits >= max_guard_hits:
        _add(
            "medium",
            "NIST SI-10 / AU-6",
            "PII_GUARD_HIT_BURST",
            "audit:pii_guard",
            f"{guard_hits} PII guardrail interception events logged in audit (threshold {max_guard_hits}).",
            "Review intake forms and user workflows generating repeated SSN/card submissions.",
        )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 PT-2 / SI-10 / SI-12",
            "ISO/IEC 20000-1 Privacy Guardrail",
            "GDPR Art. 32 & PCI-DSS Data Minimization",
        ],
        "thresholds": {
            "max_guard_hits": max_guard_hits,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "tickets_scanned": len(tickets),
            "notes_scanned": len(notes),
            "exposed_tickets": exposed_tickets,
            "exposed_notes": exposed_notes,
            "guard_hits_logged": guard_hits,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _pii_dlp_guardrail_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# PII Detection, Redaction & DLP Guardrail Hygiene Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Scanned:** tickets={s['tickets_scanned']} (exposed={s['exposed_tickets']}), notes={s['notes_scanned']} (exposed={s['exposed_notes']}), guard_hits={s['guard_hits_logged']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | PT-2 / SI-12 | CLEAN | pii_guard | Zero unredacted SSN/card exposures or guardrail bursts detected |")
    return chr(10).join(lines) + chr(10)
