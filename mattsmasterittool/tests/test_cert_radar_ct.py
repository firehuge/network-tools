"""Tests for Certificate Transparency (Cert Spotter + crt.sh fallback) shadow-cert discovery in Cert Radar."""
from __future__ import annotations

import os
import re
import shutil
import tempfile

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def ct_env():
    td = tempfile.mkdtemp(prefix="mmit-ct-radar-")
    db_path = os.path.join(td, "itops.db")
    os.environ["ITOPS_DB"] = db_path
    os.environ["ITOPS_SECRET"] = "test-secret-ct-radar-0123456789abcdef"

    import importlib
    import app.db as db_mod
    import app.main as main_mod
    importlib.reload(db_mod)
    db_mod.init()
    from app.p4 import init13
    init13()

    from app.db import ex, now
    org = ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("CT Org", None, now()))
    pw = main_mod.hashpw("CtRadarPass!2026#Safe")
    ex(
        "INSERT INTO users(username, pw_hash, name, email, groups, platform_admin) VALUES(?,?,?,?,?,1)",
        ("ctadmin", pw, "CT Admin", "ctadmin@example.test", "Admin,Server,Network,ISSO"),
    )
    ex("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", ("ctadmin", org, "tenant_admin"))

    # Seed one tracked cert in CMDB (portal.example.org) so shadow.example.org is flagged as shadow_cert
    ex(
        "INSERT INTO certs(name, host, port, subject, sans, issuer, not_after, status, org_id) VALUES(?,?,?,?,?,?,?,?,?)",
        ("portal.example.org", "portal.example.org", 443, "CN=portal.example.org", "portal.example.org", "Example CA", "2027-06-01", "ok", org),
    )

    client = TestClient(main_mod.app)
    yield {"client": client, "org": org}
    shutil.rmtree(td, ignore_errors=True)


def test_ct_domain_validation(ct_env):
    from app.p4 import cert_radar as cr
    assert cr.validate_ct_domain("Example.ORG.") == "example.org"
    for bad in ("", "192.0.2.1", "http://example.org", "*.example.org", "bad host.org", "localhost"):
        with pytest.raises(ValueError):
            cr.validate_ct_domain(bad)


def test_ct_sync_certspotter_and_crtsh_fallback_and_shadow_correlation(ct_env):
    from app.p4 import cert_radar as cr
    org = ct_env["org"]

    cs_payload = [
        {
            "cert_sha256": "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000",
            "dns_names": ["portal.example.org"],
            "issuer": {"friendly_name": "Let's Encrypt R10"},
            "not_before": "2026-11-01T00:00:00Z",
            "not_after": "2027-05-01T00:00:00Z",
        },
        {
            "cert_sha256": "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
            "dns_names": ["shadow.example.org"],
            "issuer": {"friendly_name": "ZeroSSL RSA"},
            "not_before": "2026-12-01T00:00:00Z",
            "not_after": "2027-01-02T00:00:00Z",
        },
    ]

    res1 = cr.sync_ct_domain(org, "example.org", provider="auto", fetcher=lambda _u: cs_payload)
    assert res1["provider"] == "certspotter"
    assert res1["discovered"] == 2
    assert res1["tracked_certs"] == 1
    assert res1["shadow_certs"] == 1

    # Verify fallback to crt.sh when Cert Spotter errors
    def _fallback_fetcher(url: str):
        if "certspotter.com" in url:
            raise OSError("certspotter 503")
        return [
            {
                "id": 99001,
                "serial_number": "abcdef012345",
                "common_name": "legacy-vpn.example.org",
                "name_value": "legacy-vpn.example.org",
                "issuer_name": "CN=Example Public CA",
                "not_before": "2026-10-01T00:00:00",
                "not_after": "2027-04-01T00:00:00",
            }
        ]

    res2 = cr.sync_ct_domain(org, "example.org", provider="auto", fetcher=_fallback_fetcher)
    assert res2["provider"] == "crtsh"
    assert res2["discovered"] == 1
    assert res2["shadow_certs"] == 1

    # Verify load_org_cert_radar returns all 3 CT certs and filters shadow_cert cleanly
    items, summary = cr.load_org_cert_radar({org}, target_org=org, source="ct_log")
    assert len(items) == 3
    assert summary["shadow_certs"] == 2

    shadows, _ = cr.load_org_cert_radar({org}, target_org=org, flag="shadow_cert")
    shadow_names = {x["cert_name"] for x in shadows}
    assert any("shadow.example.org" in n for n in shadow_names)
    assert any("legacy-vpn.example.org" in n for n in shadow_names)
    assert not any("portal.example.org" in n for n in shadow_names)


def test_cert_radar_ui_and_template_hygiene(ct_env):
    client = ct_env["client"]
    gl = client.get("/login")
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', gl.text) or re.search(r'value="([^"]+)"[^>]*name="csrf_token"', gl.text)
    csrf = m.group(1) if m else ""
    r_login = client.post(
        "/login",
        data={"username": "ctadmin", "password": "CtRadarPass!2026#Safe", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert r_login.status_code in (302, 303)

    r = client.get("/security/cert-radar?source=ct_log")
    assert r.status_code == 200
    assert "Shadow CT certs" in r.text
    assert "shadow.example.org" in r.text
    assert "Discover Public Certificates (Certificate Transparency)" in r.text

    tpl = open(os.path.join(os.path.dirname(__file__), "..", "app", "templates", "cert_radar.html"), encoding="utf-8").read()
    assert "style=" not in tpl
    assert "<script" not in tpl
    for th in re.findall(r"<th\b[^>]*>", tpl):
        assert 'scope="col"' in th or 'scope="row"' in th
