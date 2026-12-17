"""B-73 round 2 (Admin C): /ipsec/new shows only the Basic fields (peer, local and remote networks,
shared key, preset); everything else sits in a collapsed Advanced section with safe defaults.
A tunnel can be built from the Basic fields alone. FIPS-strict keeps approved crypto, and SHA-1 is never allowed."""
import os, sys, tempfile, re, pathlib
D = tempfile.mkdtemp(prefix="mmit-b73tb-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q
def ok(m): print("PASS", m)
PW = "B73-Pass-77!"

with TestClient(app):
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('b73_adm',?,'a','a@example.invalid','Admin',1)", (hashpw(PW),))
    ex("INSERT INTO assets(name,type,vendor,ip) VALUES('fw-a','firewall','Generic','192.0.2.10')")
    ex("INSERT INTO assets(name,type,vendor,ip) VALUES('fw-b','firewall','Generic','192.0.2.11')")
    B = q("SELECT id FROM assets WHERE name='fw-b'", one=True)["id"]
    from app.p4 import ipsec as IP; IP.migrate()
    cl = TestClient(app); tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
    r = cl.post("/login", data={"username": "b73_adm", "password": PW, **({"csrf_token": m.group(1)} if m else {})}, follow_redirects=True)
    assert "Sign out" in r.text
    def csrf():
        return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/ipsec").text).group(1)

    for mode in ("partner", "managed"):
        t = cl.get("/ipsec/new?mode=" + mode).text
        assert 'id="basic-fields"' in t and 'id="advanced-fields"' in t
        assert not re.search(r'<details id="advanced-fields"[^>]*\bopen\b', t)
        basic = t[t.find('id="basic-fields"'):t.find('id="advanced-fields"')]
        names = set(re.findall(r'name="([a-z0-9_]+)"', basic))
        allowed = {"mode", "b_asset_id", "customer_name", "peer_ip", "local_ts", "remote_ts", "psk", "preset"}
        assert names <= allowed, names - allowed
        assert {"peer_ip", "local_ts", "remote_ts", "psk", "preset"} <= names, names
        assert "ertificate" not in basic and "auth_method" not in names, "Basic must not offer a certificate choice"
        adv = t[t.find('id="advanced-fields"'):]
        for n in ("phase1_enc", "phase2_enc", "phase1_dh", "ike_version", "routing", "asset_id", "name", "notes"):
            assert 'name="%s"' % n in adv, n
        assert '>aes-256-gcm</option>' in adv
        assert "<h1" in t and "New VPN tunnel" in t
        adv_cert = adv[adv.find('id="cert-auth"'):]
        assert 'id="cert-auth"' in adv and 'Certificate (set up on the firewall)' in adv_cert and "set up the certificates on the firewalls themselves" in adv_cert
    ok("Basic has no certificate option; Advanced holds the option labeled Certificate (set up on the firewall) with its note")

    # Basic-only build: partner tunnel, only the Basic fields are sent
    basic_post = {"csrf_token": csrf(), "id": "0", "basic_split": "1", "mode": "partner", "customer_name": "Partner site",
                  "peer_ip": "192.0.2.60", "local_ts": "10.1.0.0/24", "remote_ts": "10.2.0.0/24", "auth_method": "psk",
                  "psk": "Basic-Only-Shared-Key-0001", "preset": "standard"}
    r = cl.post("/ipsec/save", data=basic_post, follow_redirects=False)
    assert r.status_code in (302, 303), (r.status_code, r.text[:300])
    row = q("SELECT * FROM ipsec_tunnels WHERE peer_ip='192.0.2.60'", one=True)
    assert row, "tunnel not created"
    assert row["name"] == "Tunnel to Partner site", row["name"]
    assert row["local_ts"] == "10.1.0.0/24" and row["remote_ts"] == "10.2.0.0/24" and row["customer_name"] == "Partner site"
    assert (row["ike_version"], row["phase1_enc"], row["phase1_auth"], row["phase1_dh"], row["phase2_enc"], row["phase2_auth"], row["phase2_pfs"]) == \
           ("IKEv2", "aes-256-gcm", "sha256", "14", "aes-256-gcm", "sha256", "14"), dict(row)
    assert row["psk_enc"], "shared key not stored"
    assert cl.get("/ipsec/%d" % row["id"]).status_code == 200
    ok("a partner tunnel is built using only the Basic fields, with the standard safe defaults and a name made from the peer")

    # Basic-only build with the FIPS-strict preset (form also carries the prefilled Advanced defaults, as a browser sends them)
    fips_post = {"csrf_token": csrf(), "id": "0", "basic_split": "1", "mode": "managed", "b_asset_id": str(B), "peer_ip": "",
                 "local_ts": "10.1.0.0/24", "remote_ts": "10.3.0.0/24", "auth_method": "psk", "preset": "fips",
                 "ike_version": "IKEv2", "phase1_enc": "aes-256-gcm", "phase1_auth": "sha256", "phase1_dh": "14",
                 "phase2_enc": "aes-256-gcm", "phase2_auth": "sha256", "phase2_pfs": "14"}
    r = cl.post("/ipsec/save", data=fips_post, follow_redirects=False)
    assert r.status_code in (302, 303), (r.status_code, r.text[:300])
    row = q("SELECT * FROM ipsec_tunnels WHERE mode='managed' ORDER BY id DESC LIMIT 1", one=True)
    assert row["name"] == "Tunnel to fw-b", row["name"]
    assert row["peer_ip"] == "192.0.2.11", row["peer_ip"]
    assert (row["ike_version"], row["phase1_enc"], row["phase1_auth"], row["phase1_dh"], row["phase2_enc"], row["phase2_auth"], row["phase2_pfs"]) == \
           ("IKEv2", "aes-256-gcm", "sha384", "20", "aes-256-gcm", "sha384", "20"), dict(row)
    ok("Basic-only build between two managed devices with the FIPS-strict preset gets IKEv2, AES-256-GCM, SHA-384 and DH group 20")

    # a crypto choice made under Advanced is kept
    adv_post = dict(fips_post, csrf_token=csrf(), peer_ip="192.0.2.61", phase1_auth="sha512", phase2_auth="sha512")
    r = cl.post("/ipsec/save", data=adv_post, follow_redirects=False)
    row = q("SELECT * FROM ipsec_tunnels WHERE peer_ip='192.0.2.61'", one=True)
    assert row["phase1_auth"] == "sha512" and row["phase2_auth"] == "sha512"
    ok("a setting changed under Advanced is kept even when a preset is chosen")

    # SHA-1 is never accepted
    for preset in ("standard", "fips"):
        ip = "192.0.2.7" + ("1" if preset == "standard" else "2")
        r = cl.post("/ipsec/save", data=dict(basic_post, csrf_token=csrf(), peer_ip=ip, preset=preset, phase1_auth="sha1", phase2_auth="sha-1"), follow_redirects=False)
        row = q("SELECT * FROM ipsec_tunnels WHERE peer_ip=?", (ip,), one=True)
        assert row and "sha1" not in (row["phase1_auth"] + row["phase2_auth"]).lower(), row and dict(row)
    assert "sha1" not in IP.G.INTEGS
    t = cl.get("/ipsec/new").text
    assert not re.search(r'<option[^>]*>\s*sha-?1\s*<', t, re.I)
    ok("SHA-1 key exchange or integrity is never offered or saved, with either preset")

    # editing an existing tunnel keeps the full form
    tid = q("SELECT MIN(id) i FROM ipsec_tunnels", one=True)["i"]
    t = cl.get("/ipsec/%d" % tid).text
    assert 'id="basic-fields"' not in t and 'name="phase1_enc"' in t and ">Save<" in t
    ok("editing an existing tunnel keeps the full form")
print("ALL OK")
