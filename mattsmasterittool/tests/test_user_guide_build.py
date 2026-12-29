"""MMIT User Guide (phase 1): chapter sources, syllabus anchors, offline assets, and the PDF build."""
import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GUIDE = ROOT / "docs" / "user-guide"
BUILD = ROOT / "scripts" / "build_user_guide.py"
CAPTURE = ROOT / "scripts" / "capture_user_guide_screens.py"

EXPECTED_CHAPTERS = [
    "00-title-page.md",
    "01-what-is-mmit.md", "02-beta-status.md", "03-install-offline.md",
    "04-first-login.md", "05-navigation.md",
    "06-network-and-firewall-engineer.md", "07-cloud-engineer.md",
    "08-compliance-and-grc-analyst.md", "09-proposal-and-capture-manager.md",
    "10-executive-scorecard-viewer.md",
    "11-compliance-auditors.md", "12-cert-packs.md", "13-crosswalks.md", "14-exports.md",
    "15-firewall-and-network-checks.md",
    "16-server-cloud-and-lifecycle-checks.md",
    "17-database-local-or-external.md", "18-high-availability.md", "19-backups.md",
    "20-upgrades.md", "21-signed-release-verification.md",
    "22-api-guide.md",
    "23-glossary.md", "24-testing-tiers.md", "25-faq.md", "26-module-index.md",
]

MIN_PAGES = 20


def load_builder():
    spec = importlib.util.spec_from_file_location("build_user_guide", BUILD)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def guide_sources():
    files = sorted(GUIDE.glob("*.md"))
    files += sorted(GUIDE.glob("*.css"))
    return files


def test_every_chapter_file_exists():
    missing = [f for f in EXPECTED_CHAPTERS if not (GUIDE / f).is_file()]
    assert not missing, missing
    builder = load_builder()
    assert builder.chapter_files() == EXPECTED_CHAPTERS
    numbered = [p.name for p in GUIDE.glob("*.md")]
    assert all(re.match(r"^\d{2}-[a-z0-9-]+\.md$", n) for n in numbered), numbered
    for f in EXPECTED_CHAPTERS:
        text = (GUIDE / f).read_text(encoding="utf-8")
        assert text.startswith("# "), f
        assert "lorem" not in text.lower(), f


def test_every_syllabus_entry_resolves_to_an_anchor():
    builder = load_builder()
    chapters = builder.load_chapters()
    anchors = {"syllabus"}
    for part, _files in builder.SYLLABUS:
        if part:
            anchors.add("part--" + builder.slugify(part))
    for ch in chapters:
        for _lv, _title, anchor in ch["anchors"]:
            assert anchor not in anchors, f"duplicate anchor {anchor}"
            anchors.add(anchor)
    entries = builder.syllabus_entries(chapters)
    assert len(entries) > len(EXPECTED_CHAPTERS)
    unresolved = [(title, anchor) for _lv, title, anchor in entries if anchor not in anchors]
    assert not unresolved, unresolved
    # Markdown links to #anchors inside chapters must resolve too.
    for src in GUIDE.glob("*.md"):
        for target in re.findall(r"\]\(#([^)\s]+)\)", src.read_text(encoding="utf-8")):
            assert target in anchors, f"{src.name}: #{target}"


def test_no_remote_urls_in_css_or_fonts():
    paths = list(GUIDE.rglob("*")) + [BUILD, CAPTURE]
    for p in paths:
        if not p.is_file():
            continue
        if p.suffix.lower() in (".css", ".html", ".svg"):
            text = p.read_text(encoding="utf-8", errors="ignore")
            assert not re.search(r"https?://|//fonts\.|@import\s+url", text, re.I), p.name
        if p.suffix.lower() in (".woff", ".woff2", ".ttf", ".otf"):
            pytest.fail(f"bundled font {p.name}: use local system fonts only")
    src = BUILD.read_text(encoding="utf-8")
    assert not re.search(r"https?://", src), "build script references a remote URL"
    assert "@import" not in src


IPV4 = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
HOST = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|org|net|io|gov|edu|mil|local|lan|internal|cloud|dev|app)\b",
    re.I,
)


def test_no_hostnames_or_ips_in_guide_sources():
    bad = []
    for src in guide_sources():
        text = src.read_text(encoding="utf-8")
        for rx in (IPV4, HOST, re.compile(r"https?://", re.I), re.compile(r"\blocalhost\b", re.I)):
            for m in rx.finditer(text):
                bad.append(f"{src.name}: {m.group(0)}")
    assert not bad, bad


def test_capture_script_needs_env_and_hides_the_address():
    env = {k: v for k, v in os.environ.items() if k != "MMIT_GUIDE_BASE_URL"}
    r = subprocess.run([sys.executable, str(CAPTURE)], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 2
    assert "MMIT_GUIDE_BASE_URL" in r.stderr
    src = CAPTURE.read_text(encoding="utf-8")
    assert "MMIT_GUIDE_BASE_URL" in src
    assert not re.search(r"https?://", src)


def test_build_produces_pdf_with_outline(tmp_path):
    pytest.importorskip("reportlab")
    out = tmp_path / "MMIT-User-Guide.pdf"
    r = subprocess.run([sys.executable, str(BUILD), "--out", str(out)], capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stdout + r.stderr
    assert out.is_file() and out.read_bytes().startswith(b"%PDF")
    m = re.search(r"Pages:\s*(\d+)", r.stdout)
    assert m, r.stdout
    pages = int(m.group(1))
    assert pages > MIN_PAGES, pages
    data = out.read_bytes()
    assert b"/Outlines" in data, "PDF has no outline"
    assert b"/Subtype /Link" in data or b"/Subtype/Link" in data, "PDF has no links"
    text = ""
    try:
        import pypdfium2 as pdfium
        pdf = pdfium.PdfDocument(str(out))
        assert len(pdf) == pages
        assert len(list(pdf.get_toc(max_depth=10))) > len(EXPECTED_CHAPTERS)
        text = "\n".join(pdf[i].get_textpage().get_text_range() for i in range(min(6, len(pdf))))
        pdf.close()
    except ImportError:
        pass
    if text:
        assert "Syllabus" in text
        assert "BETA" in text
