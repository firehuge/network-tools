"""Tests for 0.65 Vendor Case One-Click Diagnostics & Tech-Support Pull."""
from __future__ import annotations

import io
import json
import os
import tarfile
import tempfile

_D = tempfile.mkdtemp(prefix="mmit-vdiag-")
os.environ.setdefault("ITOPS_DB", os.path.join(_D, "itops.db"))
os.environ.setdefault("DATA_DIR", _D)
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app, user  # noqa: E402
from app.p4 import init13, vendor_diag as VD  # noqa: E402
from app.db import conn, SCHEMA, init2, init3, init4, ex, now  # noqa: E402


def _boot_db():
    import app.db as _db
    os.makedirs(_D, exist_ok=True)
    _db.DB_PATH = os.path.join(_D, 'itops.db')
    with conn() as c:
        c.executescript(SCHEMA)
    init2(); init3(); init4()
    from app.agents import init5; init5()
    from app.reportview import init6; init6()
    from app.agentless import init7; init7()
    from app.content import init8; init8()
    from app.scanner import init9; init9()
    from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
    from app.forms import init11; init11()
    from app.remed import init12; init12()
    init13()


def test_redact_diagnostics_strips_secrets():
    raw = (
        "-----BEGIN EC PRIVATE KEY-----\n"
        "MHcCAQEEIFakeSecretKeyMaterial0123456789\n"
        "-----END EC PRIVATE KEY-----\n"
        "set enc-password supersecretvalue\n"
        "<phash>$5$salt$hashedpassword</phash>\n"
        "<pre-shared-key>my-ipsec-psk-99</pre-shared-key>\n"
        "Authorization: Bearer tok_live_abc123\n"
        "hostname lab-edge-fw\n"
    )
    out = VD.redact_diagnostics(raw)
    assert "IFakeSecretKeyMaterial" not in out
    assert "supersecretvalue" not in out
    assert "hashedpassword" not in out
    assert "my-ipsec-psk-99" not in out
    assert "tok_live_abc123" not in out
    assert "[REDACTED-PRIVATE-KEY]" in out
    assert "[REDACTED]" in out
    assert "hostname lab-edge-fw" in out


def test_vendor_case_pull_and_download_bundle(monkeypatch):
    _boot_db()
    aid = ex(
        "INSERT INTO assets(name, type, ip, vendor, model, status, org_id) VALUES(?,?,?,?,?,?,?)",
        ("fw-diag-test", "Firewall", "192.0.2.44", "Palo Alto", "PA-440", "Active", 1),
    )
    ex(
        "INSERT INTO cfg_versions(asset_id, ts, sha, size, body, source, who, note) VALUES(?,?,?,?,?,?,?,?)",
        (aid, now(), "abc123", 120, "<config><phash>SUPERSECRETPHASH</phash><hostname>fw-diag-test</hostname></config>", "test", "admin", "baseline"),
    )
    ex(
        "INSERT INTO cfg_targets(asset_id, vendor, method, cred_id, host, port, verify_tls) VALUES(?,?,?,?,?,?,?)",
        (aid, "panos", "api", 0, "192.0.2.44", 443, 0),
    )
    vid = ex("INSERT INTO vendors(name, portal_url, email) VALUES(?,?,?)", ("Acme Firewall", "https://support.example.com", "tac@example.com"))
    tid = ex("INSERT INTO tickets(title, status, priority, created, org_id) VALUES(?,?,?,?,?)", ("TAC case test", "Open", "High", now(), 1))
    cid = ex(
        "INSERT INTO vendor_cases(ticket_id, vendor_id, asset_id, case_no, severity, status, summary) VALUES(?,?,?,?,?,?,?)",
        (tid, vid, aid, "TAC-0001", "P2", "Open", "HA failover diagnostics needed"),
    )

    from app.p4 import netcfg
    monkeypatch.setattr(netcfg, "_creds", lambda t: {"api_key": "dummy-key"})
    monkeypatch.setattr(
        VD,
        "collect_live_diagnostics",
        lambda kind, host, port, creds, verify_tls=False: {
            "panos_system_info.xml": VD.redact_diagnostics("<result><hostname>fw-diag-test</hostname><password>leakedpw</password></result>"),
        },
    )

    app.dependency_overrides[user] = lambda: {"id": 1, "username": "admin", "role": "Network", "is_platform_admin": 1, "org_id": 1}
    try:
        client = TestClient(app)
        r_page = client.get(f"/cases/{cid}")
        assert r_page.status_code == 200
        assert "Diagnostics &amp; tech-support bundles" in r_page.text

        import re as _re
        m_csrf = _re.search(r'name="_csrf" value="([^"]+)"', r_page.text)
        csrf_tok = m_csrf.group(1) if m_csrf else client.cookies.get("csrf_token", "")
        r_pull = client.post(
            f"/cases/{cid}/pull-diagnostics",
            data={"include_backup": "1", "include_live": "1", "_csrf": csrf_tok},
            headers={"X-CSRF-Token": csrf_tok} if csrf_tok else {},
            follow_redirects=False,
        )
        assert r_pull.status_code in (302, 303)

        diags = VD.list_case_diags(cid)
        assert len(diags) == 1
        d = diags[0]
        assert d["vendor_kind"] == "panos"
        assert d["live_collected"] == 1
        assert d["artifact_count"] >= 4

        r_dl = client.get(f"/cases/{cid}/diagnostics/{d['id']}")
        assert r_dl.status_code == 200
        assert r_dl.headers.get("x-content-type-options") == "nosniff"
        with tarfile.open(fileobj=io.BytesIO(r_dl.content), mode="r:gz") as tf:
            names = tf.getnames()
            assert "MANIFEST.json" in names
            assert "00_case_asset_metadata.json" in names
            assert "02_latest_config_backup_redacted.txt" in names
            assert "live_panos_system_info.xml" in names
            manifest = json.loads(tf.extractfile("MANIFEST.json").read().decode("utf-8"))
            assert manifest["redacted"] is True
            assert manifest["live_collected"] is True
            cfg_txt = tf.extractfile("02_latest_config_backup_redacted.txt").read().decode("utf-8")
            assert "SUPERSECRETPHASH" not in cfg_txt
            assert "[REDACTED]" in cfg_txt
            live_txt = tf.extractfile("live_panos_system_info.xml").read().decode("utf-8")
            assert "leakedpw" not in live_txt
            assert "[REDACTED]" in live_txt
    finally:
        app.dependency_overrides.pop(user, None)
