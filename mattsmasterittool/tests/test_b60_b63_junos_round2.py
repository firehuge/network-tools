"""B-60, B-61, B-62, B-63 Junos Round 2 automated verification suite."""
import atexit
import datetime as dt
import json
import os
import re
import shutil
import socket
import sys
import tempfile

_TD = tempfile.mkdtemp(prefix="mmit_b60_b63_")
os.environ["ITOPS_DB"] = os.path.join(_TD, "test.db")
os.environ["DATA_DIR"] = _TD
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"
atexit.register(lambda: shutil.rmtree(_TD, ignore_errors=True))

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

def _no_net(*a, **k):
    raise AssertionError("network call in offline unit test")

socket.socket.connect = _no_net
socket.create_connection = _no_net

from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app.p4 import mfa as _mfa
_mfa.user_needs_mfa_enroll = lambda u: False
from app.p4 import ipsecgen, ipsec, junos_harden, junos_netconf as jn


class MockJunosPKIClient:
    """Offline mock NETCONF client for PKI cert inventory, push, and rollback tests."""
    def __init__(self, fail_health=False):
        self.fail_health = fail_health
        self.calls = []
        self.rolled_back = False
        self.committed = False
        self.certs = [
            {"kind": "ca", "cert_id": "lab-ca", "subject": "CN=Lab Root CA", "issuer": "CN=Lab Root CA",
             "not_after": "2028-06-01 00:00:00 UTC", "ca_profile": "lab-ca"},
            {"kind": "local", "cert_id": "vsrx-ike-cert", "subject": "CN=vsrx.example.com", "issuer": "CN=Lab Root CA",
             "not_after": "2027-01-05 00:00:00 UTC", "ca_profile": "lab-ca"},
            {"kind": "local", "cert_id": "old-vpn-cert", "subject": "CN=old.example.com", "issuer": "CN=Lab Root CA",
             "not_after": "2025-01-01 00:00:00 UTC", "ca_profile": "lab-ca"},
        ]

    def get_config(self, fmt='set'):
        self.calls.append("get_config_set")
        return "set system host-name vsrx-lab\nset security ike proposal p1\n"

    def lock_candidate(self): self.calls.append("lock")
    def unlock_candidate(self): self.calls.append("unlock")
    def load_set_commands(self, cmds): self.calls.append(("load_set", list(cmds)))
    def commit_check(self): self.calls.append("commit_check")
    def commit_confirmed(self, minutes=5): self.calls.append(("commit_confirmed", minutes))
    def commit_confirm(self):
        self.calls.append("commit_confirm")
        self.committed = True
    def discard_changes(self): self.calls.append("discard")
    def rollback_and_commit(self, rid=1):
        self.calls.append(("rollback", rid))
        self.rolled_back = True
    def get_pki_certs(self):
        self.calls.append("get_pki_certs")
        return list(self.certs)
    def load_pki_cert(self, kind, name, filename, key_filename=""):
        self.calls.append(("load_pki_cert", kind, name, filename, key_filename))
        if kind == "local":
            self.certs.append({"kind": "local", "cert_id": name, "subject": f"CN={name}.example.com",
                               "issuer": "CN=Lab Root CA", "not_after": "2028-12-01 00:00:00 UTC", "ca_profile": "lab-ca"})
    def get_software_info(self):
        return {"hostname": "vsrx-lab", "model": "vsrx", "version": "23.2R2.21"}
    def close(self): pass


def _seed_asset(org_id, name="vsrx-test", ip="192.0.2.10"):
    return ex(
        "INSERT INTO assets(name, type, vendor, model, ip, org_id) VALUES(?,?,?,?,?,?)",
        (name, "Firewall", "Juniper", "vSRX", ip, org_id),
    )


def _create_user_and_login(client, username, groups="network", org_id=1, platform_admin=0):
    uid = ex(
        "INSERT INTO users(username, pw_hash, name, email, groups, platform_admin) VALUES(?,?,?,?,?,?)",
        (username, hashpw("StrongPass123!@#"), username, f"{username}@example.invalid", groups, platform_admin),
    )
    ex("INSERT OR IGNORE INTO org_members(username, org_id, role) VALUES(?,?,?)", (username, org_id, "admin"))
    r = client.get("/login")
    m = re.search(r'name="csrf_token" value="([^"]+)"', r.text)
    tok = m.group(1) if m else ""
    r2 = client.post("/login", data={"username": username, "password": "StrongPass123!@#", "csrf_token": tok}, follow_redirects=False)
    assert r2.status_code in (302, 303), f"login failed: {r2.status_code}"
    for bp in ("/banner", "/tos"):
        bm = re.search(r'name="csrf_token" value="([^"]+)"', client.get(bp + "?next=/").text)
        if bm:
            client.post(bp + "/ack", data={"agree": "1", "next": "/", "csrf_token": bm.group(1)})
    return uid


def _get_csrf(client, path):
    r = client.get(path)
    assert r.status_code == 200, f"GET {path} -> {r.status_code}"
    m = re.search(r'name="csrf_token" value="([^"]+)"', r.text)
    return m.group(1) if m else ""


def test_b60_cert_based_ike_all_5_peers():
    base = {
        "name": "vsrx-peer-cert",
        "local_ip": "198.51.100.1", "remote_ip": "203.0.113.1",
        "local_ts": "10.10.0.0/24", "remote_ts": "10.20.0.0/24",
        "ike_version": "ikev2", "ike_enc": "aes256", "ike_int": "sha256", "ike_dh": "14",
        "esp_enc": "aes256", "esp_int": "sha256", "pfs_dh": "14",
        "tunnel_mode": "route", "tunnel_ip": "169.254.10.1/30",
        "auth_method": "certificate", "ca_profile": "lab-ca",
        "local_cert": "vsrx-ike-cert", "peer_cert_dn": "CN=peer.example.com",
        "psk": "SHOULD-NOT-APPEAR",
    }
    expected_markers = {
        "junos": ["rsa-signatures", "local-certificate vsrx-ike-cert", "ca-profile lab-ca", "st0.0"],
        "paloalto": ["certificate", "vsrx-ike-cert", "lab-ca"],
        "fortigate": ["set authmethod signature", 'set certificate "vsrx-ike-cert"'],
        "pfsense": ["Mutual RSA", "vsrx-ike-cert", "lab-ca"],
        "iosxe": ["authentication local rsa-sig", "pki trustpoint lab-ca"],
    }
    side = {"public_ip": "198.51.100.1", "tunnel_ip": "169.254.10.1/30", "iface": "", "tunnel_if": "",
            "nets": ["10.10.0.0/24"], "cert_name": "vsrx-ike-cert", "cert_dn": "CN=vsrx.example.com", "ca_profile": "lab-ca"}
    peer = {"public_ip": "203.0.113.1", "tunnel_ip": "169.254.10.2/30", "nets": ["10.20.0.0/24"],
            "cert_name": "peer-ike-cert", "cert_dn": "CN=peer.example.com"}
    for vendor, markers in expected_markers.items():
        cfg = ipsecgen.render(vendor, dict(base), dict(side), dict(peer), psk="SHOULD-NOT-APPEAR")
        for mk in markers:
            assert mk in cfg, f"{vendor} missing cert marker {mk!r}:\n{cfg}"
        assert "SHOULD-NOT-APPEAR" not in cfg, f"{vendor} leaked PSK in cert mode"
        assert "pre-shared-key" not in cfg.lower() or vendor == "pfsense", f"{vendor} emitted pre-shared-key in cert mode"

    pol = dict(base, routing="policy")
    cfg_pol = ipsecgen.render("junos", pol, dict(side), dict(peer), psk="SHOULD-NOT-APPEAR")
    assert "traffic-selector" in cfg_pol and "bind-interface st0.0" in cfg_pol

    tun = {
        "name": "t1", "a_vendor": "junos", "b_vendor": "paloalto",
        "a_public_ip": "198.51.100.1", "b_public_ip": "203.0.113.1",
        "local_ts": "10.1.0.0/24", "remote_ts": "10.2.0.0/24",
        "auth_method": "certificate", "ca_profile": "lab-ca",
        "a_cert_name": "vsrx-cert", "b_cert_name": "pa-cert",
        "a_cert_dn": "CN=vsrx.example.com", "b_cert_dn": "CN=pa.example.com",
    }
    sa, sb = ipsec.sides(tun)
    assert sa["local_cert"] == "vsrx-cert" and sa["cert_dn"] == "CN=vsrx.example.com" and sa["ca_profile"] == "lab-ca"
    assert sb["local_cert"] == "pa-cert" and sb["cert_dn"] == "CN=pa.example.com" and sb["ca_profile"] == "lab-ca"


def test_b60_junos_pki_inventory_push_and_rollback():
    aid = _seed_asset(1, "vsrx-pki-test")
    u = {"id": 1, "username": "tester", "role": "admin", "org_id": 1}
    mock = MockJunosPKIClient()

    today = dt.date(2026, 12, 19)
    res = jn.collect_certs(aid, u, client=mock, today=today)
    assert len(res["certs"]) == 3 and res["expiring_count"] == 2
    by_id = {c["cert_id"]: c for c in res["certs"]}
    assert by_id["lab-ca"]["status"] == "valid"
    assert by_id["vsrx-ike-cert"]["status"] == "expiring_soon"
    assert by_id["old-vpn-cert"]["status"] == "expired"

    ok = jn.push_pki_profile(
        aid, u, ca_profile="lab-ca", cert_id="vsrx-ike-2027",
        ca_filename="/var/tmp/lab-ca.pem", local_filename="/var/tmp/vsrx.pem",
        key_filename="/var/tmp/vsrx.key", client=mock, health_check=lambda c: True,
    )
    assert ok["ok"] is True and ok["backup_id"] is not None
    assert mock.committed is True and mock.rolled_back is False
    assert ("load_pki_cert", "ca", "lab-ca", "/var/tmp/lab-ca.pem", "") in mock.calls
    assert ("load_pki_cert", "local", "vsrx-ike-2027", "/var/tmp/vsrx.pem", "/var/tmp/vsrx.key") in mock.calls

    mock_fail = MockJunosPKIClient()
    bad = jn.push_pki_profile(
        aid, u, ca_profile="lab-ca", client=mock_fail, health_check=lambda c: False,
    )
    assert bad["ok"] is False and mock_fail.rolled_back is True and "rolled back" in bad["rollback_status"]

    try:
        jn.push_pki_profile(aid, u, ca_profile="../bad;rm", client=mock)
        assert False, "should reject invalid ca_profile"
    except ValueError:
        pass
    try:
        mock.load_pki_cert = jn.JunosNetconfClient.load_pki_cert.__get__(mock, MockJunosPKIClient)
        mock.load_pki_cert("ca", "lab-ca", "/etc/passwd")
        assert False, "should reject filename outside /var/tmp/"
    except ValueError:
        pass


def test_b61_20_stig_checks_and_no_mgmt_acl():
    empty = junos_harden.assess("")
    assert len(empty) == 20, f"expected 20 DISA Junos STIG checks, got {len(empty)}"
    codes = [f["id"] for f in empty]
    assert codes == [f"JUN-{i:02d}" for i in range(1, 21)], codes
    for f in empty:
        rem = " ".join(f.get("fix") or ()).lower()
        assert "firewall family inet filter" not in rem, f"mgmt ACL suggested in {f['id']}"
        assert "lo0" not in rem, f"loopback filter suggested in {f['id']}"


def test_b62_junos_log_parsing_and_siem_conversion():
    sample = (
        'Dec 19 10:15:01 vsrx-lab RT_FLOW: RT_FLOW_SESSION_DENY: '
        'source-address="192.0.2.50" source-port="54321" destination-address="198.51.100.10" '
        'destination-port="443" protocol-id="6" policy-name="deny-all" '
        'source-zone-name="untrust" destination-zone-name="trust"\n'
        'Dec 19 10:16:00 vsrx-lab mgd[1234]: UI_CMDLINE_READ_LINE: User \'=CMD("calc")\' used command \'set system login user x authentication encrypted-password "$6$supersecret"\'\n'
    )
    events = jn.parse_junos_log_lines(sample)
    assert len(events) == 2
    assert events[0]["event_tag"] == "RT_FLOW_SESSION_DENY" and events[0]["action"] == "deny" and events[0]["severity"] == 7
    assert events[0]["src_ip"] == "192.0.2.50" and events[0]["dst_port"] == "443" and events[0]["policy"] == "deny-all"
    assert "supersecret" not in events[1]["message"]

    cef, mt, ext, _ = jn.convert_junos_logs(sample, fmt="cef")
    assert cef.startswith("CEF:0|Juniper|Junos|1.0|RT_FLOW_SESSION_DENY|") and "src=192.0.2.50" in cef and "supersecret" not in cef

    rfc, _, _, _ = jn.convert_junos_logs(sample, fmt="rfc5424")
    assert '[junos@2636 tag="RT_FLOW_SESSION_DENY" action="deny"' in rfc

    js_str, _, _, _ = jn.convert_junos_logs(sample, fmt="json")
    parsed = json.loads(js_str)
    assert len(parsed) == 2 and parsed[0]["src_zone"] == "untrust"

    csv_str, _, _, _ = jn.convert_junos_logs(sample, fmt="csv")
    assert "'=CMD" in csv_str, f"CSV formula injection not neutralized:\n{csv_str}"
    assert "supersecret" not in csv_str
    # Real Junos 23.2R2.21 blank-hostname syslog + MM-DD-YYYY PKI expiry format
    blank_host = "Dec 20 04:37:38   mgd[9466]: UI_LOGIN_EVENT: User 'netops' login, class 'j-super-user'"
    bh_evs = jn.parse_junos_log_lines(blank_host, hostname="vsrx")
    assert len(bh_evs) == 1 and bh_evs[0]["host"] == "vsrx" and bh_evs[0]["process"] == "mgd" and bh_evs[0]["event_tag"] == "UI_LOGIN_EVENT" and bh_evs[0]["user"] == "netops"
    d_left, d_st = jn.classify_cert_expiry("06- 4-2035 11:04 UTC", today=dt.date(2026, 12, 19))
    assert d_st == "valid" and d_left > 3000


def test_http_routes_and_api_tenancy(client):
    org1 = ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Tenant One", None, now()))
    org2 = ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Tenant Two", None, now()))
    a1 = _seed_asset(org1, "vsrx-org1")
    a2 = _seed_asset(org2, "vsrx-org2")
    log1 = ex(
        "INSERT INTO junos_logs(org_id, asset_id, ts, who, log_file, line_count, body) VALUES(?,?,?,?,?,?,?)",
        (org1, a1, "2026-12-19 10:00:00", "tester", "messages", 1,
         'Dec 19 10:15:01 vsrx-org1 RT_FLOW: RT_FLOW_SESSION_DENY: source-address="192.0.2.9" destination-address="198.51.100.9" destination-port="22"'),
    )
    jn.save_pki_certs(a1, [{"kind": "local", "cert_id": "org1-cert", "subject": "CN=org1", "issuer": "CN=CA", "not_after": "2028-01-01"}], "tester")
    jn.save_pki_certs(a2, [{"kind": "local", "cert_id": "org2-cert", "subject": "CN=org2", "issuer": "CN=CA", "not_after": "2028-01-01"}], "tester")

    uid1 = _create_user_and_login(client, "junos_admin1", groups="network", org_id=org1, platform_admin=0)

    r = client.get(f"/netcfg/{a1}/junos")
    assert r.status_code == 200
    assert "org1-cert" in r.text and f"/netcfg/{a1}/junos/logs/{log1}/export?fmt=cef" in r.text

    r_cef = client.get(f"/netcfg/{a1}/junos/logs/{log1}/export?fmt=cef")
    assert r_cef.status_code == 200 and "CEF:0|Juniper|Junos|1.0|" in r_cef.text
    r_bad = client.get(f"/netcfg/{a1}/junos/logs/{log1}/export?fmt=xml")
    assert r_bad.status_code == 400

    csrf = _get_csrf(client, f"/netcfg/{a1}/junos")
    r_nc = client.post(f"/netcfg/{a1}/junos/certs/push", data={"csrf_token": csrf, "ca_profile": "lab-ca"}, follow_redirects=False)
    assert r_nc.status_code in (302, 303) and "Confirm" in r_nc.headers.get("location", "")

    import time
    from app.p4 import apiq
    ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
       (org1, "junos-r2", "mmit_junos_r2", hashpw("x"), "inventory:read", "junos_admin1", now()))
    raw_tok = apiq.PAT_PREFIX + "junos-r2-test-token-not-a-secret"
    ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,use_count,revoked) VALUES(?,?,?,?,?,?,?,?,?,0,0)",
       (apiq._hash(raw_tok), "mmit_junos_r2", org1, "inventory:read", time.time() + 3600, "pat", "junos-r2", "junos_admin1", now()))
    hdr = {"Authorization": f"Bearer {raw_tok}"}
    r_api_c = client.get("/api/v1/network/junos/certs", headers=hdr)
    assert r_api_c.status_code == 200, f"{r_api_c.status_code}: {r_api_c.text}"
    ids = [row["cert_id"] for row in r_api_c.json()["items"]]
    assert "org1-cert" in ids and "org2-cert" not in ids, ids

    r_api_l = client.get(f"/api/v1/network/junos/logs/convert?log_id={log1}&fmt=cef", headers=hdr)
    assert r_api_l.status_code == 200 and r_api_l.json()["event_count"] == 1 and "CEF:0|" in r_api_l.json()["content"]


def test_template_hygiene():
    for rel in ("app/templates/junos_netconf.html", "app/templates/ipsec.html"):
        txt = open(os.path.join(ROOT, rel)).read()
        assert "style=" not in txt, f"inline style found in {rel}"
        assert not re.search(r"<script(?![^>]*(?:\bsrc=|\bnonce=))", txt, re.I), f"un-nonced <script> found in {rel}"
        for bid in ("B-60", "B-61", "B-62", "B-63"):
            assert bid not in txt, f"internal ID {bid} leaked in {rel}"


if __name__ == "__main__":
    with TestClient(app) as _c:
        for fn in (
            test_b60_cert_based_ike_all_5_peers,
            test_b60_junos_pki_inventory_push_and_rollback,
            test_b61_20_stig_checks_and_no_mgmt_acl,
            test_b62_junos_log_parsing_and_siem_conversion,
            test_template_hygiene,
        ):
            fn()
            print("PASS:", fn.__name__)
        test_http_routes_and_api_tenancy(_c)
        print("PASS: test_http_routes_and_api_tenancy")
    print("ALL B-60..B-63 JUNOS ROUND 2 TESTS PASS")
