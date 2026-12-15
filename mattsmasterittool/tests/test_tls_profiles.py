"""B-20 / SPEC-B05 tls_profile: nginx TLS profile files (default, fips, cnsa), the certificate check, installer / container wiring, and the app-side probe.
No nginx needed: cipher lists are expanded with the system openssl. Own temp dir."""
import os, re, sys, subprocess, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); T = os.path.join(ROOT, "install", "tls")
def ok(m): print("PASS", m)
def rd(p): return open(os.path.join(ROOT, p)).read()
def directive(txt, name): return [m.group(1).strip() for m in re.finditer(r"^\s*" + name + r"\s+(.+?);", txt, re.M)]
def expand(lst): return [l.split()[0] for l in subprocess.run(["openssl", "ciphers", "-v", lst], capture_output=True, text=True, check=True).stdout.splitlines() if not l.startswith("TLS_")]

prof = {n: rd(f"install/tls/{n}.conf") for n in ("default", "fips", "cnsa")}
for n, t in prof.items(): assert t.splitlines()[0] == f"# mmit-tls-profile: {n}"
ok("each profile file starts with its marker line")
assert directive(prof["default"], "ssl_protocols") == ["TLSv1.2 TLSv1.3"] and not directive(prof["default"], "ssl_ciphers"); ok("default profile = what MMIT shipped before (TLS 1.2/1.3 only, no cipher list)")
sets = {}
for n in ("fips", "cnsa"):
    t = prof[n]; assert directive(t, "ssl_protocols") == ["TLSv1.2 TLSv1.3"]
    c = expand(directive(t, "ssl_ciphers")[0]); sets[n] = set(c)
    assert c and all(x.startswith("ECDHE-") and "GCM" in x and not re.search(r"CHACHA|CBC|RC4|3DES|MD5|-SHA$|(?<!EC)DHE", x) for x in c), c
    suites = directive(t, "ssl_conf_command")[0]; assert suites.startswith("Ciphersuites ") and "CHACHA" not in suites and all("GCM" in s for s in suites.split()[1].split(":"))
    assert directive(t, "ssl_session_tickets") == ["off"] and directive(t, "ssl_prefer_server_ciphers") == ["on"]
    assert not re.search(r"secp256k1|x25519|x448|ffdhe", directive(t, "ssl_ecdh_curve")[0], re.I)
ok("fips / cnsa: ECDHE + AES-GCM only (no ChaCha20, CBC, RSA key exchange, DHE), approved TLS 1.3 suites, no session tickets, NIST curves")
assert sets["cnsa"] < sets["fips"] and all("AES256-GCM-SHA384" in x for x in sets["cnsa"]) and directive(prof["cnsa"], "ssl_ecdh_curve") == ["secp384r1"] and directive(prof["cnsa"], "ssl_conf_command") == ["Ciphersuites TLS_AES_256_GCM_SHA384"]; ok("cnsa is a strict subset: AES-256-GCM / SHA-384 / P-384 only")
for p in ("install/server/nginx-mmit.conf", "install/container/nginx.conf.template"):
    t = rd(p); assert "include /etc/nginx/mmit-tls.conf;" in t and not directive(t, "ssl_protocols") and "ssl_ciphers" not in t
ok("both nginx templates take protocol/cipher settings only from the profile include")
ins, ent, dc = rd("install/server/install.sh"), rd("install/container/nginx-entrypoint.sh"), rd("install/container/docker-compose.yml")
assert "--tls-profile" in ins and "MMIT_TLS_PROFILE" in ins and "/etc/nginx/mmit-tls.conf" in ins and "check-cert.sh" in ins and "1.19.4" in ins and "mmit-tls.conf" in ins.split("--uninstall")[1].split("fi\n")[0] + ins
assert re.search(r"nginx -t &&", ins) and ins.index("check-cert.sh") < ins.index('sed "s#127.0.0.1:8080#') < ins.index("nginx -t &&"); ok("installer: validates profile, nginx version and certificate before it writes the site config; upgrade keeps the profile in use")
assert "MMIT_TLS_PROFILE" in ent and "check-cert.sh" in ent and "mmit-tls-profiles" in dc and len(re.findall(r"^\s+MMIT_TLS_PROFILE: ", dc, re.M)) == 2; ok("container: profile passed to nginx and app, check + copy in the entrypoint")
for f in ("install/server/install.sh",): subprocess.run(["bash", "-n", os.path.join(ROOT, f)], check=True)
for f in ("install/container/nginx-entrypoint.sh", "install/tls/check-cert.sh"): subprocess.run(["sh", "-n", os.path.join(ROOT, f)], check=True)
ok("shell syntax of installer, entrypoint and check-cert.sh")

# certificate check
d = tempfile.mkdtemp()
def cert(name, args):
    subprocess.run(["openssl", "req", "-x509", *args.split(), "-nodes", "-days", "2", "-subj", "/CN=t.example.invalid", "-keyout", f"{d}/{name}.key", "-out", f"{d}/{name}.crt"], check=True, capture_output=True)
    return f"{d}/{name}.crt"
def chk(p, c): return subprocess.run(["sh", os.path.join(T, "check-cert.sh"), p, c], capture_output=True, text=True).returncode
CERTS = {"rsa2048": "-newkey rsa:2048 -sha256", "rsa3072": "-newkey rsa:3072 -sha384", "p256": "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -sha256",
         "p384": "-newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -sha384", "rsa1024": "-newkey rsa:1024 -sha256", "ed25519": "-newkey ed25519", "rsa3072sha256": "-newkey rsa:3072 -sha256"}
want = {"rsa2048": (0, 1), "rsa3072": (0, 0), "p256": (0, 1), "p384": (0, 0), "rsa1024": (1, 1), "ed25519": (1, 1), "rsa3072sha256": (0, 1)}
for n, a in CERTS.items():
    c = cert(n, a); got = (chk("fips", c), chk("cnsa", c)); assert got == want[n], (n, got, want[n]); assert chk("default", c) == 0
ok("check-cert.sh: fips needs RSA>=2048 / NIST EC; cnsa needs P-384 or RSA>=3072 with SHA-384+; default accepts anything")
assert chk("bogus", d + "/p384.crt") == 2 and chk("fips", d + "/nope.crt") == 2; ok("bad usage exits 2")

# app-side probe (assert-only: MMIT reports, never sets)
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D; sys.path.insert(0, ROOT)
from app import fips
os.environ.pop("MMIT_TLS_PROFILE", None); os.environ["MMIT_TLS_CONF"] = D + "/none.conf"; assert fips.tls_profile() is None
open(D + "/m.conf", "w").write(prof["cnsa"]); os.environ["MMIT_TLS_CONF"] = D + "/m.conf"; assert fips.tls_profile() == "cnsa"
os.environ["MMIT_TLS_PROFILE"] = "fips"; assert fips.tls_profile() == "fips"; os.environ["MMIT_TLS_PROFILE"] = "weird"; assert fips.tls_profile() is None
assert {"tls_profile", "fips_mode"} <= set(fips.detect()); ok("fips.detect() reports tls_profile (env or marker file) and fips_mode; unknown values ignored")
print("ALL OK")
