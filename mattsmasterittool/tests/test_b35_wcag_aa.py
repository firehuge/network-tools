"""Offline WCAG 2.1 AA accessibility invariant tests (B-35).

Verifies rendered HTML, templates, CSS, and JS accessibility invariants:
- <html lang="en">, skip link to <main id="main" tabindex="-1">
- Table <th scope="col"> and accessible table names across shared/hub templates
- Chart & SVG text alternatives (role="img", aria-label, <title>, .sr-only)
- Dialog / modal focus-trap wiring (aria-modal="true", aria-labelledby, mmitTrapFocus)
- Form <label for> / id associations on /settings
- WCAG 2.5.3 label-in-name compliance (Account menu, Copy link)
- CSS contrast / underline / focus-visible / sr-only rules
- Zero inline style="..." regressions in touched templates (settings.html, NetBox card)
"""
import os
import re
import shutil
import tempfile

import pytest

_TMP = tempfile.mkdtemp(prefix="mmit-b35-wcag-")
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
    if not q("SELECT id FROM users WHERE username='wcag_admin'"):
        ex(
            "INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,1)",
            ("wcag_admin", hashpw("WcagPass!2026"), "WCAG Admin", "wcag@example.invalid", "Admin"),
        )
    yield
    shutil.rmtree(_TMP, ignore_errors=True)


def _authed_client():
    c = TestClient(app)
    r = c.get("/login")
    m = re.search(r'name="csrf_token" value="([^"]+)"', r.text)
    assert m
    r2 = c.post(
        "/login",
        data={"username": "wcag_admin", "password": "WcagPass!2026", "csrf_token": m.group(1)},
        follow_redirects=False,
    )
    assert r2.status_code in (302, 303)
    return c


def test_rendered_pages_lang_skip_main_and_account_menu():
    c = _authed_client()
    r_login = TestClient(app).get("/login")
    assert r_login.status_code == 200
    assert '<html lang="en"' in r_login.text
    assert '<main id="main" tabindex="-1">' in r_login.text

    for path in ("/", "/settings", "/reports", "/integrations/device-sources"):
        r = c.get(path)
        assert r.status_code == 200, f"{path} returned {r.status_code}"
        assert '<html lang="en"' in r.text, f"{path} missing lang=en"
        assert 'class="skip" href="#main"' in r.text, f"{path} missing skip link"
        assert '<main id="main" tabindex="-1">' in r.text, f"{path} missing main tabindex=-1"
        assert 'summary aria-label="Account menu"' not in r.text
        assert '<span class="sr-only"> account menu</span>' in r.text
        assert 'id="actdrawer" class="drawer" role="dialog" aria-modal="true" aria-labelledby="actdrawer-title"' in r.text


def test_settings_form_labels_tables_and_no_inline_styles():
    c = _authed_client()
    r = c.get("/settings")
    assert r.status_code == 200
    # Every visible text/password input and select has an id matched by a <label for="...">
    labels_for = set(re.findall(r'<label[^>]+for="([^"]+)"', r.text))
    for inp_id in ("set-smtp_host", "set-smtp_port", "set-splunk_hec_verify", "set-smtp_tls", "set-ldap_enabled", "set-base_url_v", "u-username", "u-password"):
        assert inp_id in labels_for, f"Missing <label for='{inp_id}'> on /settings"
        assert f'id="{inp_id}"' in r.text, f"Missing id='{inp_id}' on /settings"
    assert '<th scope="col">User</th>' in r.text
    assert '<th scope="col">Time</th>' in r.text

    # Zero inline style= attributes in settings.html and NetBox card in device_sources.html
    settings_src = open(os.path.join(ROOT, "app/templates/settings.html")).read()
    assert 'style="' not in settings_src
    dev_src = open(os.path.join(ROOT, "app/templates/device_sources.html")).read()
    nb_idx = dev_src.index('id="source-netbox"')
    assert 'style="' not in dev_src[nb_idx:]


def test_table_scope_across_updated_templates():
    checked = [
        "app/templates/device_sources.html",
        "app/templates/settings.html",
        "app/templates/audit_window_detail.html",
        "app/templates/audit_windows.html",
        "app/templates/overlay_detail.html",
        "app/templates/portal.html",
        "app/templates/problems.html",
        "app/templates/itsm_cab.html",
        "app/templates/itsm_services.html",
        "app/templates/_saved_views.html",
        "app/templates/harden.html",
        "app/templates/snmp_traps.html",
        "app/templates/mon_maintenance.html",
        "app/templates/mon_thresholds.html",
        "app/templates/noc.html",
    ]
    for rel in checked:
        src = open(os.path.join(ROOT, rel)).read()
        for m in re.finditer(r"<thead>([sS]*?)</thead>", src):
            assert "<th>" not in m.group(1), f"Bare <th> inside <thead> in {rel}"


def test_chart_and_svg_text_alternatives():
    asset_tpl = open(os.path.join(ROOT, "app/templates/asset.html")).read()
    assert 'role="img" aria-label="CPU, memory and disk history"' in asset_tpl
    assert 'class="mc-sr sr-only"' in asset_tpl

    chart_js = open(os.path.join(ROOT, "app/static/chart.js")).read()
    assert "<title>CPU, memory and disk history" in chart_js
    assert "sr.textContent=" in chart_js

    topo_tpl = open(os.path.join(ROOT, "app/templates/topology.html")).read()
    assert 'id="topo" role="img" aria-label="Network topology diagram"' in topo_tpl
    assert "<title>Network topology diagram</title>" in topo_tpl

    pdu_tpl = open(os.path.join(ROOT, "app/templates/dcim_pdus.html")).read()
    assert 'role="img" aria-label="PDU load history sparkline"' in pdu_tpl

    sprs_tpl = open(os.path.join(ROOT, "app/templates/sprs.html")).read()
    assert 'role="img" aria-label="SPRS score history chart"' in sprs_tpl


def test_dialog_focus_trap_and_css_invariants():
    mmit_js = open(os.path.join(ROOT, "app/static/mmit.js")).read()
    assert "window.mmitTrapFocus=" in mmit_js
    assert 'aria-labelledby' in mmit_js
    assert 'role="listbox" tabindex="0" aria-label="Pages and actions"' in mmit_js
    assert '<button type="button" class="pin' not in mmit_js

    qol_js = open(os.path.join(ROOT, "app/static/qol.js")).read()
    assert "window.mmitTrapFocus(dr,closeD)" in qol_js

    short_js = open(os.path.join(ROOT, "app/static/shortcuts.js")).read()
    assert "window.mmitTrapFocus(help,closeHelp)" in short_js
    assert 'aria-labelledby' in short_js
    assert '<th scope="col">Key</th>' in short_js

    list_tpl = open(os.path.join(ROOT, "app/templates/_list.html")).read()
    assert 'aria-label="Copy link to this filtered view">Copy link</button>' in list_tpl

    css = open(os.path.join(ROOT, "app/static/mmit.css")).read()
    assert ".sr-only{" in css
    assert ":focus-visible{" in css
    assert "text-decoration:underline" in css
    assert ".msg a{color:#1e40af}" in css

    for rel in ("app/templates/oncall_mobile.html", "app/templates/mir_email.html"):
        assert '<html lang="en">' in open(os.path.join(ROOT, rel)).read()
