"""B-07: FIPS detection, FIPS-strict refusal of non-approved algorithms (MD5/SHA-1 security uses, weak outbound TLS/SSH), known-answer
self-test, and a lint that keeps bare MD5/SHA-1 out of app/. Script style (own temp DB), no network."""
import os, sys, re, ssl, tempfile, glob
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
os.environ.pop("MMIT_FIPS_STRICT", None)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app import fips, snmpv3
def ok(m): print("PASS", m)
def strict(on):
    os.environ["MMIT_FIPS_STRICT"] = "1" if on else "0"; fips._S["t"] = 0; fips.apply_policy()

with TestClient(app):
    d = fips.detect()
    assert d["level"] in ("fips", "partial", "off") and {"kernel_fips", "hashlib_fips", "cryptography_fips", "python_openssl", "strict"} <= set(d) and d["why"]; ok(f"detect(): level={d['level']}")
    strict(False)
    assert fips.security_hash("md5", b"x").hexdigest(); assert snmpv3.canon_auth("SHA1") == "SHA"; ok("strict off: legacy behaviour unchanged (SNMPv3 SHA-1 still accepted)")
    base = ssl.create_default_context(); orig_ciphers = list(__import__("paramiko").Transport._preferred_ciphers)
    strict(True)
    for name in ("md5", "sha1", "MD5"):
        try: fips.security_hash(name); raise AssertionError(name)
        except fips.NotApproved: pass
    assert fips.security_hash("sha256", b"abc").hexdigest().startswith("ba7816bf"); assert fips.nonsecurity_hash("md5", b"x").hexdigest(); ok("strict: MD5/SHA-1 refused for security use; SHA-256 fine; non-security checksums allowed")
    try: snmpv3.canon_auth("SHA-1"); raise AssertionError
    except ValueError as e: assert "SHA-256" in str(e)
    assert snmpv3.canon_auth("SHA-256") == "SHA256"; ok("strict: SNMPv3 SHA-1 refused, SHA-256 accepted")
    ctx = ssl.create_default_context()
    assert isinstance(ctx, ssl.SSLContext) and ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    t12 = [c["name"] for c in ctx.get_ciphers() if c["protocol"] == "TLSv1.2"]
    assert t12 and all(("GCM" in n or n.endswith(("SHA256", "SHA384"))) and "CHACHA" not in n for n in t12), t12; ok(f"strict: ssl.create_default_context is TLS 1.2+ with {len(t12)} approved TLS 1.2 suites")
    import httpx
    hc = httpx._config.create_ssl_context(); assert hc.minimum_version >= ssl.TLSVersion.TLSv1_2
    hc2 = httpx._config.create_ssl_context(verify=False); assert hc2.minimum_version >= ssl.TLSVersion.TLSv1_2; ok("strict: httpx contexts (verify on and off) hardened")
    import paramiko
    T = paramiko.Transport
    bad = re.compile(r"chacha|curve25519|mlkem|sntrup|ed25519|md5|-sha1$|^hmac-sha1|group1-sha1|group14-sha1|group-exchange-sha1|3des|arcfour|blowfish", re.I)
    for attr in ("_preferred_ciphers", "_preferred_kex", "_preferred_macs", "_preferred_keys"):
        v = getattr(T, attr); assert v and not [x for x in v if bad.search(x)], (attr, v)
    ok("strict: paramiko offers only approved ciphers/KEX/MACs/host-key types")
    res = fips.self_test(); assert all(o for _, o, _ in res), [r for r in res if not r[1]]; ok(f"self-test: {len(res)} known-answer/policy checks pass in strict mode")
    strict(False)
    assert list(paramiko.Transport._preferred_ciphers) == orig_ciphers and ssl.create_default_context().minimum_version == base.minimum_version; ok("strict off restores paramiko and TLS defaults")
    res = fips.self_test(); assert all(o for _, o, _ in res); ok("self-test passes with strict off")
    os.environ.pop("MMIT_FIPS_STRICT", None); fips._S["t"] = 0

# lint: no bare MD5/SHA-1 in app/ (security uses must go through fips.security_hash; checksums say usedforsecurity=False)
ALLOW = {"app/certauto/acr/certs.py": "legacy PKCS#12 export, refused in FIPS-strict", "app/certauto/acr/adapters/cisco_iosxe.py": "device trustpoint fingerprint lookup (identification)",
         "app/seed2.py": "demo data: a deliberately weak certificate for the certificate-findings demo"}
hits = []
for p in glob.glob(os.path.join(ROOT, "app", "**", "*.py"), recursive=True):
    rel = os.path.relpath(p, ROOT)
    for i, line in enumerate(open(p, encoding="utf-8"), 1):
        if re.search(r"hashlib\.(md5|sha1)\((?![^)]*usedforsecurity=False)|hashlib\.new\(\s*['\"](md5|sha1)['\"](?![^)]*usedforsecurity=False)|hashes\.(MD5|SHA1)\(", line) and rel not in ALLOW:
            hits.append(f"{rel}:{i}")
assert not hits, hits; ok("lint: no bare MD5/SHA-1 in app/ outside the documented allowlist")
print("ALL OK")
