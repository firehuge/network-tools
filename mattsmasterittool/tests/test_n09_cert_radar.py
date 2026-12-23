"""Tests for N-09: Certificate & TLS Lifecycle / Weak-Cipher Monitor."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import secrets

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient


def _make_pem(
    *,
    cn: str,
    issuer_cn: str | None = None,
    key_size: int = 2048,
    hash_alg=hashes.SHA256(),
    days_offset: int = 180,
) -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    now = dt.datetime.now(dt.timezone.utc)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    iss = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn or cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(iss)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=365))
        .not_valid_after(now + dt.timedelta(days=days_offset))
    )
    cert = builder.sign(private_key=key, algorithm=hash_alg)
    return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")


@pytest.fixture()
def n09_app(tmp_path, monkeypatch):
    monkeypatch.setenv("ITAPP_DB", str(tmp_path / "n09.db"))
    monkeypatch.setenv("ITAPP_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("ITAPP_MASTER_KEY", secrets.token_hex(32))
    monkeypatch.setenv("MMIT_TESTING", "1")
    from app import db as db_mod
    from app import main as main_mod
    from app.p4 import cert_radar as cr
    db_mod.init()
    db_mod.init2()
    cr.migrate()
    return main_mod.app, db_mod, cr


# ------------------------------------------------------------------ 1. PEM & lifecycle classification

def test_pem_lifecycle_and_weak_crypto_flags(n09_app):
    _, _, cr = n09_app
    # Expired + self-signed
    pem_exp = _make_pem(cn="expired.example.org", days_offset=-10)
    r_exp = cr.parse_pem_certificate(pem_exp, device_name="web-01")
    assert r_exp is not None
    assert "expired" in r_exp["flags_list"]
    assert "self_signed" in r_exp["flags_list"]
    assert r_exp["severity"] == "critical"

    # Expiring <= 14d
    pem_14 = _make_pem(cn="soon14.example.org", issuer_cn="Example Corp CA", days_offset=10)
    r_14 = cr.parse_pem_certificate(pem_14, device_name="web-02")
    assert r_14["expiry_bucket"] == "expiring_14d"
    assert r_14["severity"] == "critical"
    assert "self_signed" not in r_14["flags_list"]

    # Expiring <= 30d
    pem_30 = _make_pem(cn="soon30.example.org", issuer_cn="Example Corp CA", days_offset=25)
    r_30 = cr.parse_pem_certificate(pem_30, device_name="web-03")
    assert r_30["expiry_bucket"] == "expiring_30d"
    assert r_30["severity"] == "high"

    # Expiring <= 90d
    pem_90 = _make_pem(cn="soon90.example.org", issuer_cn="Example Corp CA", days_offset=60)
    r_90 = cr.parse_pem_certificate(pem_90, device_name="web-04")
    assert r_90["expiry_bucket"] == "expiring_90d"
    assert r_90["severity"] == "medium"

    # Weak RSA-1024 + SHA-1
    pem_weak = _make_pem(
        cn="legacy.example.org",
        issuer_cn="Legacy CA",
        key_size=1024,
        hash_alg=hashes.SHA256(),
        days_offset=200,
    )
    r_weak = cr.parse_pem_certificate(pem_weak, device_name="legacy-01")
    assert "weak_key" in r_weak["flags_list"]
    r_sha1 = cr._classify_item(source="local", device_name="legacy-02", cert_name="sha1.example.org", key_type="RSA", key_size=2048, sig_alg="sha1WithRSAEncryption")
    assert "weak_sig" in r_sha1["flags_list"]
    assert r_weak["severity"] == "high"

    # Healthy CA-signed RSA-2048 SHA-256
    pem_ok = _make_pem(cn="healthy.example.org", issuer_cn="Example Corp CA", days_offset=240)
    r_ok = cr.parse_pem_certificate(pem_ok, device_name="app-01")
    assert r_ok["expiry_bucket"] == "healthy"
    assert r_ok["flags_list"] == []
    assert r_ok["severity"] == "info"


# ------------------------------------------------------------------ 2. Vendor config parsers

def test_vendor_parsers_panos_fortigate_junos_f5(n09_app):
    _, _, cr = n09_app
    pem_weak = _make_pem(cn="fw-vpn.example.org", key_size=1024, hash_alg=hashes.SHA256(), days_offset=12)

    # PAN-OS XML (cert + weak ssl-tls-service-profile)
    panos_xml = f"""
    <config><shared>
      <certificate><entry name="gp-portal-cert"><public-key>{pem_weak}</public-key></entry></certificate>
      <ssl-tls-service-profile><entry name="legacy-tls">
        <protocol-settings><min-version>tls1-0</min-version><enc-algo-3des>yes</enc-algo-3des></protocol-settings>
      </entry></ssl-tls-service-profile>
    </shared></config>
    """
    p_items = cr.analyze_config_certs_and_tls(panos_xml, source_hint="Palo Alto", device_name="pa-edge-01")
    assert len(p_items) == 2
    assert any(x["source"] == "panos" and "expiring_14d" in x["flags_list"] and "weak_key" in x["flags_list"] for x in p_items)
    assert any(x["item_kind"] == "tls_profile" and "weak_tls" in x["flags_list"] for x in p_items)

    # PAN-OS DTD/XXE rejected safely
    xxe = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><config><shared/></config>'
    assert cr.parse_panos_certs_and_tls(xxe, device_name="pa-xxe") == []

    # FortiGate
    fgt_cfg = f"""
    config vpn certificate local
        edit "fgt-vpn"
            set certificate "{pem_weak}"
        next
    end
    config system global
        set strong-crypto disable
        set admin-https-ssl-versions tlsv1-0 tlsv1-1
    end
    config firewall ssl-ssh-profile
        edit "legacy-inspect"
            set min-allowed-ssl-version tls-1.0
            set unsupported-ssl-cipher allow
        next
    end
    """
    f_items = cr.analyze_config_certs_and_tls(fgt_cfg, source_hint="Fortinet", device_name="fgt-branch-01")
    assert len(f_items) == 3
    assert any(x["source"] == "fortigate" and x["cert_name"] == "fgt-vpn" and "weak_key" in x["flags_list"] for x in f_items)
    assert sum(1 for x in f_items if "weak_tls" in x["flags_list"]) == 2

    # Juniper Junos PKI + SSL termination
    junos_cfg = """
    Certificate identifier: srx-vpn-cert
      Subject: CN=srx-vpn.example.org
      Issuer: CN=srx-vpn.example.org
      Not After: 2020-01-15 00:00:00
      Public Key Algorithm: rsaEncryption(1024 bits)
      Signature Algorithm: sha1WithRSAEncryption
    set services ssl termination profile legacy-ssl protocol-version tls1
    """
    j_items = cr.analyze_config_certs_and_tls(junos_cfg, source_hint="Juniper", device_name="srx-dc-01")
    assert len(j_items) == 2
    j_cert = [x for x in j_items if x["item_kind"] == "certificate"][0]
    assert {"expired", "weak_key", "weak_sig", "self_signed"}.issubset(set(j_cert["flags_list"]))
    assert any(x["item_kind"] == "tls_profile" and "weak_tls" in x["flags_list"] for x in j_items)

    # F5 BIG-IP TMOS
    f5_cfg = """
    sys file ssl-cert /Common/portal.crt {
        certificate-key-size 1024
        expiration-string "2021-05-01 00:00:00"
        issuer "CN=portal.example.org"
        key-type rsa-private
        signature-algorithm sha1WithRSAEncryption
        subject "CN=portal.example.org"
    }
    ltm profile client-ssl /Common/legacy-clientssl {
        ciphers "RC4:3DES:MD5"
        options { dont-insert-empty-fragments }
    }
    """
    b_items = cr.analyze_config_certs_and_tls(f5_cfg, source_hint="F5 BIG-IP", device_name="bigip-01")
    assert len(b_items) == 2
    assert any(x["cert_name"] == "/Common/portal.crt" and "expired" in x["flags_list"] and "weak_sig" in x["flags_list"] for x in b_items)
    assert any(x["cert_name"] == "client-ssl:/Common/legacy-clientssl" and "weak_tls" in x["flags_list"] for x in b_items)


# ------------------------------------------------------------------ 3. UI, CSP, milestones, exports & REST API v1

def _login(client: TestClient, username: str, password: str) -> None:
    client.cookies.clear()
    g = client.get("/login")
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', g.text)
    tok = m.group(1) if m else ""
    r = client.post("/login", data={"username": username, "password": password, "csrf_token": tok}, follow_redirects=False)
    assert r.status_code in (302, 303)


def test_ui_csp_milestones_exports_and_api_tenancy(n09_app):
    app, db_mod, cr = n09_app
    from app import main as main_mod
    from app.p4 import apiq

    pem_exp = _make_pem(cn="=SUM(1,1).example.org", days_offset=-5)
    f5_cfg = """
    ltm profile server-ssl /Common/weak-srv {
        ciphers "3DES:RC4"
    }
    """
    with db_mod.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES (1, 'Org One')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES (2, 'Org Two')")
        # Seed users & org memberships
        for uname, grp, is_aud in (("net1", "Network", 0), ("aud1", "Auditor", 1), ("hd1", "Help Desk", 0)):
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
                "VALUES (?, ?, ?, ?, ?, 'local', 0, 0, ?, 1)",
                (uname, main_mod.hashpw("Pass1234!"), uname, f"{uname}@example.org", grp, is_aud),
            )
            c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES (1, ?, 'member')", (uname,))
        # Org 1 cert + F5 asset config
        c.execute(
            "INSERT INTO certs(org_id, name, host, pem, source) VALUES (1, ?, ?, ?, 'local')",
            ("=SUM(1,1)-cert", "web-org1.example.org", pem_exp),
        )
        cur = c.execute(
            "INSERT INTO assets(org_id, name, type, vendor, ip) VALUES (1, 'bigip-org1', 'Firewall', 'F5 BIG-IP', '192.0.2.10')"
        )
        aid1 = cur.lastrowid
        c.execute("INSERT INTO cfg_versions(asset_id, body, ts) VALUES (?, ?, '2026-12-20T00:00:00Z')", (aid1, f5_cfg))

        # Org 2 cert (must NOT leak to Org 1 user/token)
        c.execute(
            "INSERT INTO certs(org_id, name, host, pem, source) VALUES (2, 'org2-secret-cert', 'web-org2.example.org', ?, 'local')",
            (_make_pem(cn="org2.example.org", days_offset=5),),
        )

    client = TestClient(app)

    # RBAC: Help Desk blocked
    _login(client, "hd1", "Pass1234!")
    assert client.get("/security/cert-radar").status_code == 403

    # Network user can view strict-CSP UI
    _login(client, "net1", "Pass1234!")
    r = client.get("/security/cert-radar")
    assert r.status_code == 200
    html = r.text
    assert "Certificate &amp; TLS Lifecycle Radar" in html
    assert "web-org1.example.org" in html
    assert "bigip-org1" in html
    assert "org2-secret-cert" not in html
    # Strict CSP checks: zero inline style=, zero <script>, zero on*= handlers
    assert 'style="' not in html
    assert not re.search(r"<script(?![^>]*(?:\bsrc=|\bnonce=))[^>]*>", html, re.I)
    assert not re.search(r"\son[a-z]+\s*=", html, re.I)

    # Extract cert_key and CSRF token and save renewal milestone
    csrf_m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert csrf_m
    ck_m = re.search(r"cr-[0-9a-f]{12}", html)
    assert ck_m
    cert_key = ck_m.group(0)

    r_ms = client.post(
        "/security/cert-radar/milestone",
        data={
            "csrf_token": csrf_m.group(1),
            "cert_key": cert_key,
            "cert_name": "web-org1",
            "device_name": "web-org1.example.org",
            "status": "csr_generated",
            "target_date": "2027-01-15",
            "owner": "NetOps",
            "ticket_ref": "CHG-9001",
        },
        follow_redirects=False,
    )
    assert r_ms.status_code == 303

    # Verify milestone rendered on reload
    r2 = client.get("/security/cert-radar")
    assert "csr_generated" in r2.text
    assert "2027-01-15" in r2.text

    # Auditor can read, cannot write milestone
    _login(client, "aud1", "Pass1234!")
    assert client.get("/security/cert-radar").status_code == 200
    r_aud_w = client.post(
        "/security/cert-radar/milestone",
        data={"csrf_token": csrf_m.group(1), "cert_key": cert_key, "status": "deployed"},
    )
    assert r_aud_w.status_code == 403

    # Formula-safe CSV and SHA-256 JSON exports
    _login(client, "net1", "Pass1234!")
    r_csv = client.get("/security/cert-radar/export.csv")
    assert r_csv.status_code == 200
    assert "'=SUM(1,1)-cert" in r_csv.text
    assert "org2-secret-cert" not in r_csv.text

    r_json = client.get("/security/cert-radar/export.json")
    assert r_json.status_code == 200
    jdata = r_json.json()
    digest = jdata.pop("report_sha256")
    expected = hashlib.sha256(json.dumps(jdata, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    assert digest == expected
    assert jdata["summary"]["total_items"] == 2
    assert jdata["summary"]["active_milestones"] == 1

    # REST API v1: org-scoped token for Org 1
    cid = f"cli_n09_{secrets.token_hex(4)}"
    sec = f"sec_{secrets.token_hex(12)}"
    with db_mod.conn() as c:
        c.execute(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (1, "n09-org1", cid, db_mod.hashpw(sec), "compliance:read", "n09-test", db_mod.now()),
        )
    r_tok = client.post("/oauth/token", auth=(cid, sec), data={"grant_type": "client_credentials"})
    assert r_tok.status_code == 200, r_tok.text
    tok1 = r_tok.json()["access_token"]
    r_api = client.get("/api/v1/security/cert-radar", headers={"Authorization": f"Bearer {tok1}"})
    assert r_api.status_code == 200
    adata = r_api.json()
    assert adata["summary"]["total_items"] == 2
    assert all(x["org_id"] == 1 for x in adata["items"])

    # Cross-tenant query rejected with 403
    r_x = client.get("/api/v1/security/cert-radar?org_id=2", headers={"Authorization": f"Bearer {tok1}"})
    assert r_x.status_code == 403


def test_pfsense_xml_and_f5_icontrol_rest_json_parsing():
    """Live pfSense + F5 BIG-IP regression: base64 <cert>/<ca> PEMs and iControl REST JSON."""
    import base64
    import datetime as _dt
    import json
    from app.p4 import cert_radar as CR

    pem_bytes = _make_pem(cn="edge.example.com", issuer_cn="Example CA", days_offset=10).encode("utf-8")
    crt_b64 = base64.b64encode(pem_bytes).decode("ascii")
    pf_xml = f"""<?xml version="1.0"?>
    <pfsense>
      <cert><refid>c1</refid><descr>WebGUI-Cert</descr><crt>{crt_b64}</crt></cert>
    </pfsense>"""
    pf_items = CR.analyze_config_certs_and_tls(pf_xml, source_hint="pfsense", device_name="lab-pfsense")
    assert len(pf_items) == 1
    assert pf_items[0]["source"] == "pfsense"
    assert pf_items[0]["cert_name"] == "WebGUI-Cert"

    f5_doc = {
        "ssl_certs": {
            "items": [{
                "kind": "tm:sys:file:ssl-cert:ssl-certstate",
                "name": "app.crt",
                "fullPath": "/Common/app.crt",
                "subject": "CN=app.example.com",
                "issuer": "CN=Example CA",
                "expirationString": (_dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(days=120)).strftime("%b %d %H:%M:%S %Y GMT"),
                "keyType": "RSA",
                "certificateKeySize": 2048,
                "signatureAlgorithm": "sha256WithRSAEncryption",
            }]
        },
        "client_ssl": {
            "items": [{
                "kind": "tm:ltm:profile:client-ssl:client-sslstate",
                "name": "legacy-cssl",
                "fullPath": "/Common/legacy-cssl",
                "ciphers": "DEFAULT:3DES:RC4",
                "options": ["dont-insert-empty-fragments"],
            }]
        },
    }
    f5_items = CR.analyze_config_certs_and_tls(json.dumps(f5_doc), device_name="lab-f5")
    assert len(f5_items) == 2
    assert any(it["item_kind"] == "certificate" and it["cert_name"] == "/Common/app.crt" for it in f5_items)
    assert any(it["item_kind"] == "tls_profile" and it["severity"] in ("high", "critical") and "Weak cipher" in it["detail"] for it in f5_items)
