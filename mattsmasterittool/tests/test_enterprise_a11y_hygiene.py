"""Enterprise HTML security & Section 508 / WCAG 2.1 AA regression gate.

Enforces across every Jinja template under app/templates/:
  1. Every <a ... target="_blank"> includes rel="noopener" (prevents reverse tabnabbing).
  2. Every <th> header includes a scope= attribute (WCAG 2.1 AA 1.3.1 / Section 508).
  3. Every <img> includes an alt= attribute (WCAG 2.1 AA 1.1.1 / Section 508).
"""
from pathlib import Path
import re

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "app" / "templates"


def test_no_target_blank_without_noopener():
    offenders = []
    for path in sorted(TEMPLATES_DIR.rglob("*.html")):
        text = path.read_text(errors="ignore")
        for m in re.finditer(r'<a\b[^>]*target=["\']_blank["\'][^>]*>', text, flags=re.I):
            if "noopener" not in m.group(0).lower():
                offenders.append(f"{path.name}: {m.group(0)}")
    assert not offenders, "target=_blank links missing rel=noopener:\n" + "\n".join(offenders)


def test_all_table_headers_have_scope():
    offenders = []
    for path in sorted(TEMPLATES_DIR.rglob("*.html")):
        text = path.read_text(errors="ignore")
        for m in re.finditer(r"<th(?:\s[^>]*|)>", text, flags=re.I):
            if not re.search(r"\bscope\s*=", m.group(0), flags=re.I):
                offenders.append(f"{path.name}: {m.group(0)}")
    assert not offenders, "<th> tags missing scope=:\n" + "\n".join(offenders)


def test_all_images_have_alt():
    offenders = []
    for path in sorted(TEMPLATES_DIR.rglob("*.html")):
        text = path.read_text(errors="ignore")
        for m in re.finditer(r"<img\b[^>]*>", text, flags=re.I):
            if not re.search(r"\balt\s*=", m.group(0), flags=re.I):
                offenders.append(f"{path.name}: {m.group(0)}")
    assert not offenders, "<img> tags missing alt=:\n" + "\n".join(offenders)
