"""MMIT User Guide (phase 1): chapter sources, syllabus anchors, offline assets, and the PDF build."""
import ast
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


def _guide_ip_allowed(value):
    """Only the loopback address 127.0.0.1 may appear in guide sources."""
    return value == "127.0.0.1"


def _guide_source_problems(name, text):
    bad = []
    for rx in (IPV4, HOST, re.compile(r"https?://", re.I), re.compile(r"\blocalhost\b", re.I)):
        for m in rx.finditer(text):
            if rx is IPV4 and _guide_ip_allowed(m.group(0)):
                continue
            bad.append(f"{name}: {m.group(0)}")
    return bad


def test_no_hostnames_or_ips_in_guide_sources():
    bad = []
    for src in guide_sources():
        bad.extend(_guide_source_problems(src.name, src.read_text(encoding="utf-8")))
    assert not bad, bad


def test_guide_sources_still_refuse_other_addresses():
    assert _guide_ip_allowed("127.0.0.1")
    for value in ("127.0.0.2", "10.0.0.1", "192.0.2.1", "8.8.8.8", "0.0.0.0", "127.0.0.10"):
        assert not _guide_ip_allowed(value), value
        assert _guide_source_problems("sample.md", "address " + value) == ["sample.md: " + value]
    assert _guide_source_problems("sample.md", "loopback 127.0.0.1 and 127.0.0.1/32") == []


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


def _load_part4():
    spec = importlib.util.spec_from_file_location(
        "gen_user_guide_part4", ROOT / "scripts" / "gen_user_guide_part4.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _section(markdown: str, title: str) -> str:
    marker = f"## {title}\n"
    start = markdown.index(marker)
    rest = markdown[start + len(marker):]
    nxt = rest.find("\n## ")
    return rest if nxt < 0 else rest[:nxt]


def test_vendor_sections_have_steps_and_feature_tables():
    mod = _load_part4()
    text = mod.render_part4()
    vendors = [
        "Palo Alto", "FortiGate", "Cisco", "Juniper", "MikroTik",
        "pfSense", "VyOS", "F5", "Azure", "GCP",
    ]
    for vendor in vendors:
        body = _section(text, vendor)
        assert "No check module is named for this vendor alone." not in body
        assert "**Steps**" in body, vendor
        assert "\n1. " in body, vendor
        assert "| Feature | What it does | Changes the device | Testing tier |" in body, vendor
        assert "Live device" in body or "Public API" in body or "Sandbox or simulated" in body or "Not yet tested (logic only)" in body
        related = body.find("Multi-vendor checks that mention")
        features = body.find("| Feature | What it does |")
        if related >= 0:
            assert features >= 0 and features < related, vendor


def test_part4_builds_when_iosxe_is_absent(tmp_path):
    pytest.importorskip("reportlab")
    iosxe = ROOT / "app" / "p4" / "iosxe.py"
    hidden = iosxe.with_suffix(".py.held")
    # The public tree already omits the held-back connector.
    moved = iosxe.is_file()
    if moved:
        iosxe.rename(hidden)
    try:
        mod = _load_part4()
        cisco = _section(mod.render_part4(), "Cisco")
        text = mod.render_part4()
        cisco = _section(text, "Cisco")
        lowered = text.lower()
        for banned in ("ios-xe", "ios xe", "iosxe", "c8000", "c8kv", "pfsense live ipsec", "live ipsec status"):
            assert banned not in lowered, banned
        assert "**Test connection**" not in cisco
        assert "Collect operational state" not in cisco
        assert "**Steps**" in cisco
        assert "| Feature | What it does | Changes the device | Testing tier |" in cisco
        out = tmp_path / "MMIT-User-Guide.pdf"
        r = subprocess.run(
            [sys.executable, str(BUILD), "--out", str(out)],
            capture_output=True, text=True, timeout=180,
        )
        assert r.returncode == 0, r.stdout + r.stderr
        assert out.is_file() and out.read_bytes().startswith(b"%PDF")
    finally:
        if moved:
            hidden.rename(iosxe)

def _matrix_entries():
    entries = []
    status_re = re.compile(
        r"^\**\s*(Live-tested|Simulated / automated tests|Automated unit & API tests|Inferred / not live-tested|Deferred)"
    )
    for line in (ROOT / "docs" / "TESTING-MATRIX.md").read_text(encoding="utf-8").splitlines():
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        status_indices = [i for i, c in enumerate(cells[1:], 1) if status_re.match(c)]
        if not status_indices:
            continue
        status_index = status_indices[0]
        name_index = 2 if re.match(r"\d{4}-\d{2}-\d{2}$", cells[0]) else 0
        raw = cells[name_index]
        names = {raw.replace("**", "").strip()}
        bold = re.match(r"\*\*(.+?)\*\*", raw)
        if bold:
            names.add(bold.group(1))
        names.add(re.split(r"\s+\(\x60", raw.replace("**", ""), maxsplit=1)[0].strip())
        entries.append((names, cells[status_index]))
    return entries


def _check_tier_source(label, tier, source, entries):
    assert isinstance(source, str) and source.strip(), f"{label}: {tier} has no testing-matrix source"
    matches = [status for names, status in entries if source in names]
    assert matches, f"{label}: source {source!r} is not in docs/TESTING-MATRIX.md"
    expected = {
        "Live device": r"Live-tested \(real device / lab\)",
        "Public API": r"Live-tested \(public / dev API(?: — sandbox)?\)",
    }[tier]
    assert any(re.search(expected, status) for status in matches), (
        f"{label}: {tier} does not match {source!r}: {matches}"
    )


def test_live_and_public_guide_tiers_reference_testing_matrix():
    mod = _load_part4()
    vg = mod.vendor_guide
    entries = _matrix_entries()
    tiers = {name: getattr(vg, name) for name in ("LIVE", "PUBLIC", "SIM", "LOGIC")}
    checked_tiers = {vg.LIVE, vg.PUBLIC}

    tree = ast.parse((ROOT / "scripts" / "user_guide_part4_vendors.py").read_text(encoding="utf-8"))
    sourced_rows = []
    checked = 0

    def value(node):
        if isinstance(node, ast.Name) and node.id in tiers:
            return tiers[node.id]
        return ast.literal_eval(node)

    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_table"):
            continue
        for item in node.args[0].elts:
            assert isinstance(item, ast.Tuple), ast.dump(item)
            row = [value(e) for e in item.elts]
            feature, tier = row[0], row[3]
            sourced_rows.append((feature, tier))
            if tier in checked_tiers:
                source = row[4] if len(row) > 4 else ""
                _check_tier_source(feature, tier, source, entries)
                checked += 1

    rendered = []
    for vendor, body in vg.vendor_blocks().items():
        in_table = False
        for line in body:
            if line == "| Feature | What it does | Changes the device | Testing tier |":
                in_table = True
                continue
            if in_table:
                if not line.startswith("|"):
                    in_table = False
                    continue
                if line.startswith("|---"):
                    continue
                cells = [c.strip() for c in line.strip().strip("|").split("|")]
                rendered.append((cells[0], cells[3]))
    assert sorted(rendered) == sorted(sourced_rows), "Rendered vendor rows differ from the sourced data"

    cross_lines = []
    for entries_for_page in vg.CROSS_VENDOR.values():
        cross_lines += [
            line for line in entries_for_page
            if line.startswith("Testing tier:") and (vg.LIVE in line or vg.PUBLIC in line)
        ]
    sourced_cross = []
    for route, parts in vg.CROSS_VENDOR_TIERS.items():
        sourced_cross.append("Testing tier: " + " ".join(text for _, text, _ in parts))
        for tier, text, source in parts:
            if tier in checked_tiers:
                assert text.startswith(tier), (route, text)
                _check_tier_source(route, tier, source, entries)
                checked += 1
    assert sorted(cross_lines) == sorted(sourced_cross), "Cross-vendor live tier without source data"
    assert checked > 0

    rendered_guide = "\n".join(
        line for body in list(vg.vendor_blocks().values()) + list(vg.CROSS_VENDOR.values()) for line in body
    )
    for distinctive in ("(B-62)", "(B-93)", "(N-07)", "Vendor Case Diagnostics & Tech-Support Pull"):
        assert distinctive not in rendered_guide
