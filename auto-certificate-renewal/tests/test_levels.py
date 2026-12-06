import os
import shutil
import subprocess
import types

import pytest
from cryptography import x509

from app import certs, cryptopolicy, levels
from app.adapters import AdapterError
from app.issuers.opensslca import OpenSslCaIssuer
from app.leveltest import level_test, render
from app.service import Service

OPENSSL = shutil.which("openssl")


def _ossl35():
    if not OPENSSL:
        return False
    v = subprocess.run([OPENSSL, "version"], capture_output=True, text=True).stdout.split()[1]
    return tuple(int(x) for x in v.split(".")[:2]) >= (3, 5)


@pytest.mark.parametrize("lid", list(levels.LEVELS))
def test_every_level_makes_a_key_and_csr_with_its_hash(lid):
    lv = levels.get(lid)
    k = certs.new_key(lid)
    assert certs.key_level(k) == f"{lv.family}{lv.size}"
    csr = x509.load_pem_x509_csr(certs.make_csr(k, "a.lab.test", ["a.lab.test"], level=lid))
    assert csr.is_signature_valid
    if lv.hash:
        assert csr.signature_hash_algorithm.name == lv.hash
    assert cryptopolicy.check_key_type(lid, allow_exception=True) is None or lv.policy == "exception"


def test_policy_flags():
    assert "rsa2048" in cryptopolicy.EXCEPTION_KEYS and "mldsa87" in cryptopolicy.APPROVED_KEYS
    with pytest.raises(ValueError):
        cryptopolicy.check_key_type("rsa2048")
    assert levels.get("ec384").cnsa == "1.0" and levels.get("mldsa87").cnsa == "2.0"
    assert not levels.get("mldsa65").fips_cc_classic and levels.get("ec521").fips_cc_classic


def test_panos_support_matches_lab_results():
    s = levels.support
    assert s("panos", "mldsa65", {"version": "11.1.6-h40"})[0] == levels.NO
    assert "Unknown certificate algorithm" in s("panos", "mldsa87", {"version": "11.2.10"})[1]
    assert s("panos", "mldsa44", {"version": "12.1.9", "fips_cc": True})[0] == levels.NO
    assert s("panos", "mldsa44", {"version": "12.1.9", "fips_cc": False})[0] == levels.WARN
    assert s("panos", "ec384", {"version": "12.1.9", "fips_cc": True})[0] == levels.YES
    assert s("panos", "ec521", {"version": "12.1.9"}, browser_facing=True)[0] == levels.WARN
    assert s("f5", "mldsa65")[0] == levels.NO and s("sshfiles", "mldsa65")[0] == levels.WARN
    with pytest.raises(ValueError):
        levels.get("rsa1024")


def test_level_gate_refuses_before_any_change():
    ad = types.SimpleNamespace(cap=types.SimpleNamespace(kind="panos"), settings={})
    logs = []
    with pytest.raises(AdapterError, match="cannot be used on this device"):
        Service._level_gate({"key_type": "mldsa65"}, ad, {"version": "12.1.9", "fips_cc": True}, {"type": "ssl-tls-profile"}, False, logs.append)
    Service._level_gate({"key_type": "mldsa65"}, ad, {"version": "12.1.9", "fips_cc": True}, {"type": "x"}, True, logs.append)
    assert any("PLAN would refuse" in m for m in logs)
    Service._level_gate({"key_type": "mldsa65"}, ad, {"version": "12.1.9", "fips_cc": True}, {"force_level": True}, False, logs.append)


def test_panos_device_csr_explains_unsupported_levels():
    from app.adapters.panos import PanOS
    a = PanOS("192.0.2.1", creds={"api_key": "x"}, settings={})
    for lid, word in (("ec521", "P-521"), ("mldsa65", "ML-DSA")):
        with pytest.raises(AdapterError, match=word):
            a.device_csr("n", "cn", ["cn"], lid)


def test_level_test_matrix_on_simulated_devices(svc):
    svc.add_issuer("lab", "localca", {"days": 30})
    svc.add_device("simA", "simulated", "simA")
    res = level_test(svc, "lab", ["simA"], ["ec256", "ec521", "rsa4096-sha512", "mldsa65", "rsa2048"], "lt.lab.test", [],
                     {"type": "service", "name": "https"}, live=True, log=lambda m: None)
    st = {r["level"]: r["devices"]["simA"]["status"] for r in res["rows"]}
    assert st == {"ec256": "ok", "ec521": "ok", "rsa4096-sha512": "ok", "mldsa65": "ok", "rsa2048": "ok"}, res
    assert "PASS" in render(res)


def _mini_ca(tmp, key_alg):
    cnf = tmp / "ca.cnf"
    d = tmp / "ec384"
    (d / "newcerts").mkdir(parents=True)
    (d / "index.txt").write_text("")
    (d / "serial").write_text("1000\n")
    (tmp / "pass").write_text("labpass123")
    cnf.write_text(f"""[ca]
default_ca = tier-ec384
[tier-ec384]
dir = {d}
database = $dir/index.txt
new_certs_dir = $dir/newcerts
serial = $dir/serial
certificate = $dir/issuing.pem
private_key = {tmp}/issuing.key
default_days = 30
default_md = sha384
policy = pol
copy_extensions = copy
[pol]
commonName = optional
[req]
distinguished_name = dn
[dn]
[v3_root]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
[v3_tls]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
""")
    env = dict(os.environ, OPENSSL_CONF=str(cnf))
    subprocess.run([OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-keyout", str(tmp / "issuing.key"),
                    "-passout", f"file:{tmp}/pass", "-subj", "/CN=Mini Issuing", "-days", "30", "-extensions", "v3_root",
                    "-out", str(d / "issuing.pem")], check=True, capture_output=True, env=env)
    shutil.copy(d / "issuing.pem", d / "root.pem")
    return cnf


@pytest.mark.skipif(not OPENSSL, reason="openssl not installed")
def test_opensslca_local_issues_and_returns_chain(tmp_path):
    cnf = _mini_ca(tmp_path, "ec")
    iss = OpenSslCaIssuer("t", {"mode": "local", "openssl": OPENSSL, "config": str(cnf), "passin": f"file:{tmp_path}/pass"}, {}, None, lambda s: None)
    k = certs.new_key("ec384")
    out = iss.issue(certs.make_csr(k, "x.lab.test", ["x.lab.test"], level="ec384"), ["x.lab.test"])
    leaf = x509.load_pem_x509_certificate(out.cert_pem)
    assert leaf.signature_hash_algorithm.name == "sha384" and certs.key_matches(out.cert_pem, k)
    assert out.chain_pem.count(b"BEGIN CERTIFICATE") == 2
    assert iss.check()["ok"]
    with pytest.raises(Exception, match="openssl ca failed|unsafe"):
        OpenSslCaIssuer("t", {"mode": "local", "openssl": OPENSSL, "config": str(cnf), "section": "tier-{base};x"}, {}, None, lambda s: None) \
            .issue(certs.make_csr(k, "x", ["x"]), ["x"])


@pytest.mark.skipif(not _ossl35(), reason="needs OpenSSL 3.5+")
def test_opensslca_reports_ml_dsa_capability(tmp_path):
    cnf = _mini_ca(tmp_path, "ec")
    iss = OpenSslCaIssuer("t", {"mode": "local", "openssl": OPENSSL, "config": str(cnf)}, {}, None, lambda s: None)
    assert iss.check()["ml_dsa_capable"] is True


def test_winrm_put_file_chunks_fit_the_command_line():
    import base64 as b64
    from app import winrmx

    class R:
        status_code, std_out, std_err = 0, b"", b""

    class S:
        def __init__(self):
            self.scripts = []

        def run_ps(self, script):
            self.scripts.append(script)
            return R()

    data = bytes(range(256)) * 40  # ~10 KB, the size of an ML-DSA-87 CSR
    s = S()
    winrmx.put_file(s, "'C:/t/req.csr'", data)
    # every encoded command (UTF-16LE base64 of the script) stays under cmd.exe's 8191-char limit
    assert all(len(b64.b64encode(x.encode("utf-16-le"))) + 30 < 8191 for x in s.scripts)
    joined = "".join(x.split("FromBase64String('")[1].split("')")[0] for x in s.scripts[1:])
    assert b64.b64decode(joined) == data


def test_device_rules_from_the_2026_12_06_level_test():
    S = levels.support
    # Cisco IOS XE: RSA only (ECDSA PKCS#12 refused by the device; ML-DSA cannot go in PKCS#12)
    assert S("cisco-iosxe", "rsa4096-sha512")[0] == levels.YES
    for lid in ("ec256", "ec384", "ec521", "mldsa65"):
        assert S("cisco-iosxe", lid)[0] == levels.NO
    # F5: P-521 refused in an SSL profile, ML-DSA refused
    assert S("f5", "ec384")[0] == levels.YES and S("f5", "ec521")[0] == levels.NO and S("f5", "mldsa87")[0] == levels.NO
    # FTD / pfSense / MikroTik / VyOS: every classical level incl. P-521 passed; ML-DSA refused before any change
    for kind in ("ftd", "pfsense", "mikrotik", "vyos"):
        assert S(kind, "ec521")[0] == levels.YES and S(kind, "rsa2048")[0] == levels.YES
        st, why = S(kind, "mldsa44")
        assert st == levels.NO and why
