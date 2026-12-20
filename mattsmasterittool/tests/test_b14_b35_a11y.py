"""Automated WCAG 2.1 AA / Section 508 accessibility suite (B-14 + B-35).

Programmatically verifies:
1. lang="en" across rendered pages, standalone HTML templates, and Python HTML responses.
2. WCAG 2.1 AA contrast ratios (>= 4.5:1 normal text, >= 3.0:1 UI borders/controls)
   parsed directly from app/static/mmit.css for BOTH light and dark themes.
3. Single-key shortcut disable toggle (WCAG 2.1.4) presence & JS gating hooks.
4. Auto-reload / auto-refresh pause toggle (WCAG 2.2.2) presence, prefers-reduced-motion, & polling gates.
5. Table header scope="col" across templates & rendered pages, plus stacked-table ARIA role preservation.
6. Chart & SVG text alternatives (WCAG 1.1.1: role="img", aria-label, <title>, .sr-only).
7. Dialog focus handling (WCAG 2.1.2 / 2.4.3: role="dialog", aria-modal="true", aria-labelledby, mmitTrapFocus).
8. Strict CSP compliance (zero un-nonced inline <script>, zero inline on*= event attributes).
"""
import glob
import os
import re
import shutil
import tempfile

import pytest

_TMP = tempfile.mkdtemp(prefix="mmit-b14-b35-a11y-")
os.environ.setdefault("ITOPS_DB", os.path.join(_TMP, "t.db"))
os.environ.setdefault("DATA_DIR", _TMP)
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"

from fastapi.testclient import TestClient  # noqa: E402
from app import db  # noqa: E402
from app.db import ex, hashpw, q  # noqa: E402
from app.main import app  # noqa: E402
from app.p4 import init13, mfa as _mfa  # noqa: E402

_mfa.user_needs_mfa_enroll = lambda u: False
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(scope="module", autouse=True)
def _setup():
    db.init()
    init13()
    if not q("SELECT id FROM users WHERE username='a11y_admin'"):
        ex(
            "INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,1)",
            ("a11y_admin", hashpw("A11yPass!2026"), "A11y Admin", "a11y@example.invalid", "Admin"),
        )
    yield
    shutil.rmtree(_TMP, ignore_errors=True)


def _client():
    c = TestClient(app)
    r = c.get("/login")
    m = re.search(r'name="csrf_token" value="([^"]+)"', r.text)
    assert m
    r2 = c.post(
        "/login",
        data={"username": "a11y_admin", "password": "A11yPass!2026", "csrf_token": m.group(1)},
        follow_redirects=False,
    )
    assert r2.status_code in (302, 303), r2.status_code
    return c


def _read(rel: str) -> str:
    return open(os.path.join(ROOT, rel), "r", encoding="utf-8").read()


# ---- WCAG 2.1 relative luminance & contrast math ----
def _hex_to_rgb(h: str):
    h = h.strip().lstrip("#")
    if len(h) == 3:
        h = "".join(ch * 2 for ch in h)
    return tuple(int(h[i : i + 2], 16) for i in (0, 2, 4))


def _rel_lum(h: str) -> float:
    def ch(v: int) -> float:
        s = v / 255.0
        return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4

    r, g, b = _hex_to_rgb(h)
    return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)


def _contrast(a: str, b: str) -> float:
    la, lb = _rel_lum(a), _rel_lum(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def _parse_css_vars(block: str) -> dict:
    return {m.group(1): m.group(2).strip() for m in re.finditer(r"--([a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{3,6})", block)}


def test_lang_en_templates_and_rendered_pages():
    # 1. Every standalone HTML template with <html must specify lang="en"
    for path in sorted(glob.glob(os.path.join(ROOT, "app", "templates", "**", "*.html"), recursive=True)):
        txt = open(path, "r", encoding="utf-8").read()
        for m in re.finditer(r"<html\b[^>]*>", txt, re.IGNORECASE):
            assert re.search(r'\blang\s*=\s*["\']en["\']', m.group(0), re.IGNORECASE), (path, m.group(0))

    # 2. Python-emitted standalone HTML pages must specify lang="en"
    for rel in ("app/main.py", "app/p4/statuspage.py", "app/p4/siteinfo.py", "app/p4/qol.py", "app/p4/ipsec.py"):
        txt = _read(rel)
        assert "<!doctype html><html>" not in txt.lower(), f"Missing lang='en' in {rel}"

    # 3. Rendered key pages (including 404 error page) emit <html lang="en">
    c = _client()
    for path in ("/login", "/", "/monitoring", "/alerts", "/assets", "/compliance/hub", "/proposals", "/library", "/pricing/rates", "/pricing/lcats", "/teaming", "/noc", "/m/oncall"):
        r = c.get(path)
        assert r.status_code == 200, (path, r.status_code)
        assert re.search(r'<html\b[^>]*\blang=["\']en["\']', r.text[:400], re.IGNORECASE), path
    r404 = c.get("/definitely-missing-b14-page", headers={"Accept": "text/html"})
    assert r404.status_code == 404
    assert re.search(r'<html\b[^>]*\blang=["\']en["\']', r404.text[:400], re.IGNORECASE)


def test_wcag_aa_contrast_light_and_dark_tokens():
    css = _read("app/static/mmit.css")
    roots = re.findall(r":root\{([^}]+)\}", css)
    darks = re.findall(r"html\[data-theme=dark\]\{([^}]+)\}", css)
    assert roots and darks
    light = {}
    for blk in roots:
        light.update(_parse_css_vars(blk))
    dark = dict(light)
    for blk in darks:
        dark.update(_parse_css_vars(blk))

    text_pairs = [
        ("ink", "bg", 4.5),
        ("ink", "card", 4.5),
        ("muted", "bg", 4.5),
        ("muted", "card", 4.5),
        ("muted", "th", 4.5),
        ("b", "bg", 4.5),
        ("b", "card", 4.5),
        ("ok-fg", "ok-bg", 4.5),
        ("warn-fg", "warn-bg", 4.5),
        ("bad-fg", "bad-bg", 4.5),
        ("info-fg", "info-bg", 4.5),
        ("neu-fg", "neu-bg", 4.5),
        ("navink", "nav", 4.5),
    ]
    ui_pairs = [
        ("inb", "input", 3.0),
        ("inb", "card", 3.0),
    ]
    for theme_name, tok in (("light", light), ("dark", dark)):
        for fg, bg, req in text_pairs + ui_pairs:
            ratio = _contrast(tok[fg], tok[bg])
            assert ratio >= req, f"{theme_name} {fg}({tok[fg]}) on {bg}({tok[bg]}) = {ratio:.2f}:1 < {req}:1"
        btn_ratio = _contrast("#ffffff", tok["btn-bg"])
        assert btn_ratio >= 4.5, f"{theme_name} #fff on btn-bg({tok['btn-bg']}) = {btn_ratio:.2f}:1 < 4.5:1"

    assert ":focus-visible{outline:2px solid #2563eb" in css
    assert "html[data-theme=dark] :focus-visible{outline:2px solid #60a5fa" in css
    assert _contrast("#60a5fa", dark["card"]) >= 3.0


def test_single_key_shortcuts_disable_toggle():
    c = _client()
    r = c.get("/")
    assert r.status_code == 200
    assert 'id="toggle-shortcuts"' in r.text
    assert "data-toggle-shortcuts" in r.text
    assert 'aria-pressed="false"' in r.text

    shortcuts_js = _read("app/static/shortcuts.js")
    assert "mmit.shortcuts.disabled" in shortcuts_js
    assert "isDisabled" in shortcuts_js
    assert "setDisabled" in shortcuts_js
    assert "if(isDisabled())return;" in shortcuts_js
    assert "data-toggle-shortcuts" in shortcuts_js

    mmit_js = _read("app/static/mmit.js")
    assert "window.mmitShortcuts.isDisabled()" in mmit_js


def test_autorefresh_pause_toggle_and_reduced_motion():
    c = _client()
    r_home = c.get("/")
    assert 'id="toggle-autorefresh"' in r_home.text
    assert "data-toggle-autorefresh" in r_home.text

    r_mon = c.get("/monitoring")
    assert r_mon.status_code == 200
    assert 'id="mon-pause"' in r_mon.text
    assert "data-toggle-autorefresh" in r_mon.text

    r_noc = c.get("/noc")
    assert r_noc.status_code == 200
    assert 'id="nb-pause"' in r_noc.text

    oncall_tpl = _read("app/templates/oncall_mobile.html")
    assert 'http-equiv="refresh"' not in oncall_tpl.lower()

    mmit_js = _read("app/static/mmit.js")
    assert "mmit.autorefresh.paused" in mmit_js
    assert "prefers-reduced-motion: reduce" in mmit_js
    assert "window.mmitAutoRefresh" in mmit_js

    for rel in ("app/static/qol.js", "app/static/monitoring.js", "app/static/agents.js"):
        assert "mmitAutoRefresh" in _read(rel), rel
    assert "arPaused()" in _read("app/static/noc.js")


def test_table_header_scope_and_stacked_semantics():
    missing = []
    for path in sorted(glob.glob(os.path.join(ROOT, "app", "templates", "**", "*.html"), recursive=True)):
        txt = open(path, "r", encoding="utf-8").read()
        for m in re.finditer(r"<th\b[^>]*>", txt, re.IGNORECASE):
            if not re.search(r"\bscope\s*=", m.group(0), re.IGNORECASE):
                missing.append((os.path.relpath(path, ROOT), m.group(0)))
    assert not missing, f"Unscoped <th> found: {missing[:10]}"

    c = _client()
    for path in ("/monitoring", "/alerts", "/assets", "/proposals", "/library", "/pricing/rates", "/pricing/lcats", "/teaming"):
        r = c.get(path)
        assert r.status_code == 200
        if "<th" in r.text.lower():
            assert 'scope="col"' in r.text, path

    base_html = _read("app/templates/base.html")
    mmit_js = _read("app/static/mmit.js")
    assert "mmitApplyStackRoles" in base_html
    assert "window.mmitApplyStackRoles" in mmit_js
    for role in ("'table'", "'rowgroup'", "'row'", "'columnheader'", "'cell'"):
        assert role in mmit_js, role


def test_chart_and_svg_text_alternatives():
    chart_js = _read("app/static/chart.js")
    assert "svg.setAttribute('role','img')" in chart_js
    assert "svg.setAttribute('aria-label'" in chart_js
    assert "<title>" in chart_js
    assert "Metric summary for last" in chart_js

    logs_html = _read("app/templates/logs.html")
    assert 'role="img"' in logs_html
    assert "<title>" in logs_html
    assert "sr-only" in logs_html

    noc_html = _read("app/templates/noc.html")
    assert 'id="nb-svg"' in noc_html
    assert 'role="img"' in noc_html
    assert "aria-label=" in noc_html
    assert "<title>Network topology overview" in _read("app/static/noc.js")

    base_html = _read("app/templates/base.html")
    assert 'aria-hidden="true" focusable="false"' in base_html


def test_dialog_aria_and_focus_trap():
    base_html = _read("app/templates/base.html")
    assert 'id="actdrawer" class="drawer" role="dialog" aria-modal="true" aria-labelledby="actdrawer-title"' in base_html

    banner_html = _read("app/templates/banner.html")
    assert 'role="dialog" aria-modal="true" aria-labelledby="bn_title"' in banner_html

    mmit_js = _read("app/static/mmit.js")
    assert "window.mmitTrapFocus" in mmit_js
    assert "e.key==='Escape'" in mmit_js
    assert "e.key!=='Tab'" in mmit_js
    assert "e.shiftKey" in mmit_js
    assert "prev.focus()" in mmit_js
    assert "f0[0].focus()" in mmit_js
    assert "bg.setAttribute('role','dialog')" in mmit_js
    assert "bg.setAttribute('aria-modal','true')" in mmit_js

    shortcuts_js = _read("app/static/shortcuts.js")
    assert "help.setAttribute('role','dialog')" in shortcuts_js
    assert "help.setAttribute('aria-modal','true')" in shortcuts_js
    assert "window.mmitTrapFocus(help,closeHelp)" in shortcuts_js

    qol_js = _read("app/static/qol.js")
    assert "window.mmitTrapFocus(dr,closeD)" in qol_js


def test_strict_csp_no_inline_handlers_in_touched_templates():
    touched = (
        "app/templates/base.html",
        "app/templates/banner.html",
        "app/templates/monitoring.html",
        "app/templates/noc.html",
        "app/templates/logs.html",
        "app/templates/oncall_mobile.html",
    )
    inline_ev = re.compile(r"\son(?:click|change|input|keydown|keyup|submit|focus|blur|load)\s*=", re.IGNORECASE)
    for rel in touched:
        txt = _read(rel)
        assert not inline_ev.search(txt), f"Inline event handler in {rel}"
        for m in re.finditer(r"<script\b([^>]*)>", txt, re.IGNORECASE):
            attrs = m.group(1)
            if "src=" not in attrs.lower():
                assert "nonce=" in attrs.lower(), f"Un-nonced inline script in {rel}: {m.group(0)}"
