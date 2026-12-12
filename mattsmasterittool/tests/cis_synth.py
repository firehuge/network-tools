"""Synthetic CIS-style benchmark PDF generator (no CIS content)."""
import io
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
RECS = [("1.1.1", "Ensure 'Login Banner' is set", "Automated", "Level 1"), ("1.1.2", "Ensure 'Idle timeout' is less than or equal to 10 minutes for device", "Automated", "Level 1"),
        ("1.2.1", "Ensure HTTP and Telnet options are disabled for the management interface", "Manual", "Level 2"), ("2.1", "Ensure a widget is configured with a very long title that wraps onto a second line of the header", "Automated", "Level 2")]
def pdf(version="1.0.0", extra=False):
    buf = io.BytesIO(); cv = canvas.Canvas(buf, pagesize=letter); pg = [1]
    def page(lines):
        y = 740
        for l in lines: cv.setFont("Helvetica", 10); cv.drawString(50, y, l); y -= 14
        cv.drawString(480, 40, f"Page {pg[0]}"); pg[0] += 1; cv.showPage()
    page(["CIS Synthetic Firewall", "Benchmark", f"v{version} - 01-01-2026", "Terms of Use"])
    recs = RECS + ([("2.2", "Ensure the new thing is enabled", "Automated", "Level 1")] if extra else [])
    for n, t, a, l in recs:
        head = f"{n} {t} ({a})"; hl = [head] if len(head) < 80 else [head[:70], head[70:]]
        page(hl + ["Profile Applicability:", "", f"• {l}", "Description:", f"Synthetic description for {n}.", "Rationale:", f"Synthetic rationale for {n}.",
                   "Impact:", "None.", "Audit:", f"Run: show config | match rec-{n}", "Remediation:", f"Set rec-{n} to enabled.", "Default Value:", "Disabled",
                   "References:", "1. https://example.invalid", "CIS Controls:", "", " Controls", "                       Control            IG 1 IG 2 IG 3", " Version",
                   "            8.1 Establish and Maintain an Audit Log Management", "    v8      Establish and maintain an audit log process.   ●  ●  ●"])
    sm = ["Appendix: Summary Table", "            CIS Benchmark Recommendation         Set", "                                     Correctly", ""]
    for n, t, a, l in recs: sm += [f"{n}      {t[:55]}", f"         {t[55:]} ({a})"] if len(t) > 55 else [f"{n}      {t} ({a})"]
    page(sm); cv.save(); return buf.getvalue()

