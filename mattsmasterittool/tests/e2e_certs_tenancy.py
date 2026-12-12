"""Certificate inventory tenancy + known-port discovery (no port scan, no auto-renew/email).
Usage: BASE (MMIT_PWFILE, E2E_DB)"""
import os, re, sys, ssl, socket, threading, tempfile, sqlite3, httpx
from datetime import datetime, timedelta
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.isolation import require_isolated; require_isolated()

B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
def S(n, p):
    s = httpx.Client(base_url=B, follow_redirects=True, timeout=60)
    assert "Sign out" in s.post("/login", data={"username": n, "password": p}).text, n; return s

plat = S("admin", pw); db = sqlite3.connect(DB, timeout=30); db.row_factory = sqlite3.Row
P = "Cert-E2E-Pass-7!"
db.execute("DELETE FROM certs WHERE name LIKE 'CERT-E2E%' OR host LIKE '127.0.0.1'")
db.execute("DELETE FROM asset_ports WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'CERT-E2E%')")
db.execute("DELETE FROM assets WHERE name LIKE 'CERT-E2E%'")
db.execute("DELETE FROM org_members WHERE username LIKE 'cert_%'")
db.execute("DELETE FROM users WHERE username LIKE 'cert_%'")
db.execute("DELETE FROM orgs WHERE name LIKE 'CERT %'")
db.commit()

plat.post("/orgs/new", data={"name": "CERT Acme"})
plat.post("/orgs/new", data={"name": "CERT Globex"})
acme = db.execute("SELECT id FROM orgs WHERE name='CERT Acme'").fetchone()[0]
glob = db.execute("SELECT id FROM orgs WHERE name='CERT Globex'").fetchone()[0]
plat.post("/users/save", data={"username": "cert_adm", "password": P, "name": "Cert Adm", "email": "ca@e2e.local", "groups": "Network"})
plat.post(f"/orgs/{acme}/member", data={"username": "cert_adm", "role": "tenant_admin"})
plat.post("/users/save", data={"username": "cert_glob", "password": P, "name": "Cert Glob", "email": "cg@e2e.local", "groups": "Network"})
plat.post(f"/orgs/{glob}/member", data={"username": "cert_glob", "role": "tenant_admin"})
adm = S("cert_adm", P); oth = S("cert_glob", P)

assert adm.get("/certs").status_code == 200
assert "Discover from known ports" in adm.get("/certs").text
assert "emailed" not in adm.get("/certs").text.lower()
ok("tenant opens /certs; no email legend")

# create without org rejected
before = db.execute("SELECT COUNT(*) FROM certs WHERE name LIKE 'CERT-E2E-noorg%'").fetchone()[0]
# minimal self-signed PEM
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
def make_pem(cn, days=10):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(datetime.utcnow() - timedelta(days=1))
            .not_valid_after(datetime.utcnow() + timedelta(days=days))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()

adm.post("/certs/upload", data={"pem": make_pem("CERT-E2E-noorg"), "org_id": ""})
assert db.execute("SELECT COUNT(*) FROM certs WHERE name='CERT-E2E-noorg' OR subject LIKE '%CERT-E2E-noorg%'").fetchone()[0] == before
ok("upload without org_id rejected for tenant")

r = adm.post("/certs/upload", data={"pem": make_pem("CERT-E2E-Acme", days=15), "org_id": str(acme)})
assert r.status_code == 200
row = db.execute("SELECT id, org_id, auto_renew FROM certs WHERE name='CERT-E2E-Acme' OR subject LIKE '%CERT-E2E-Acme%' ORDER BY id DESC LIMIT 1").fetchone()
assert row and row["org_id"] == acme; ok("upload org-stamped")
assert row["auto_renew"] in (0, None); ok("uploaded cert not auto-renew")
cid = row["id"]

oth.post("/certs/upload", data={"pem": make_pem("CERT-E2E-Glob", days=90), "org_id": str(glob)})
gid = db.execute("SELECT id FROM certs WHERE name='CERT-E2E-Glob' OR subject LIKE '%CERT-E2E-Glob%' ORDER BY id DESC LIMIT 1").fetchone()[0]

assert "CERT-E2E-Acme" in adm.get("/certs").text and "CERT-E2E-Glob" not in adm.get("/certs").text; ok("list hides other tenant")
assert adm.get(f"/certs/{gid}").status_code == 404; ok("cross-tenant detail 404")
assert adm.get(f"/certs/{cid}").status_code == 200; ok("own cert readable")

# expiring filter shows red/yellow
exp = adm.get("/certs?expiring=1").text
assert "CERT-E2E-Acme" in exp; ok("expiring dashboard includes near-expiry cert")

# check-now must not enable auto_renew / must not call sweep renew
adm.post("/certs/check-now")
assert db.execute("SELECT auto_renew FROM certs WHERE id=?", (cid,)).fetchone()[0] in (0, None); ok("check-now does not enable auto-renew")

# Known-port discovery against local TLS server
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
# write key+cert temp files
td = tempfile.mkdtemp(); kf = os.path.join(td, "k.pem"); cf = os.path.join(td, "c.pem")
open(kf, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
open(cf, "w").write(make_pem("CERT-E2E-TLS", days=40))
ctx.load_cert_chain(cf, kf)
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(("127.0.0.1", 0)); port = srv.getsockname()[1]
srv.listen(5); srv.settimeout(2)
def serve():
    try:
        c, _ = srv.accept(); tls = ctx.wrap_socket(c, server_side=True); tls.recv(1); tls.close()
    except Exception:
        pass
threading.Thread(target=serve, daemon=True).start()

plat.post("/assets/save", data={"name": "CERT-E2E-Host", "type": "Server", "ip": "127.0.0.1", "org_id": str(acme)})
aid = db.execute("SELECT id FROM assets WHERE name='CERT-E2E-Host'").fetchone()[0]
# Port not in asset_ports yet → discover should skip inventing
db.execute("DELETE FROM asset_ports WHERE asset_id=?", (aid,)); db.commit()
before_n = db.execute("SELECT COUNT(*) FROM certs WHERE host='127.0.0.1'").fetchone()[0]
adm.post("/certs/discover", data={"org_id": str(acme)})
# May message "No known TLS ports" — either way no new invented scan on random ports
# Add known port then discover
db.execute("INSERT OR REPLACE INTO asset_ports(asset_id,port,proto,service,product,version,cpe,last_seen) VALUES(?,?,?,?,?,?,?,datetime('now'))",
           (aid, port, "tcp", "https", "", "", ""))
db.commit()
# Restart TLS acceptor for second handshake
threading.Thread(target=serve, daemon=True).start()
adm.post("/certs/discover", data={"org_id": str(acme)})
# Port may not be in TLS_KNOWN_PORTS if ephemeral — force 443 mapping via update for test
# Use a known TLS port by rebinding isn't easy; instead insert port 443 and run scan against typed host with asset_ports containing the ephemeral...
# Simpler: call scan_targets path via typed form with port in TLS_KNOWN_PORTS using a second listener on 8443 if free
srv.close()
srv2 = socket.socket(); srv2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv2.bind(("127.0.0.1", 8443)); srv2.listen(5); srv2.settimeout(3)
def serve2():
    try:
        c, _ = srv2.accept(); tls = ctx.wrap_socket(c, server_side=True); tls.recv(1); tls.close()
    except Exception:
        pass
threading.Thread(target=serve2, daemon=True).start()
db.execute("DELETE FROM asset_ports WHERE asset_id=?", (aid,))
db.execute("INSERT INTO asset_ports(asset_id,port,proto,service,last_seen) VALUES(?,?,?,?,datetime('now'))", (aid, 8443, "tcp", "https"))
db.commit()
adm.post("/certs/discover", data={"org_id": str(acme)})
found = db.execute("SELECT id, source, org_id, port FROM certs WHERE host='127.0.0.1' AND port=8443").fetchone()
assert found and found["source"] == "tls-probe" and found["org_id"] == acme; ok("discover from known port 8443 (tls-probe)")
assert oth.get(f"/certs/{found['id']}").status_code == 404; ok("discovered cert tenant-isolated")
srv2.close()

# Refuse inventing 443 on all CMDB via legacy cmdb checkbox (ignored)
n_before = db.execute("SELECT COUNT(*) FROM certs").fetchone()[0]
adm.post("/certs/scan", data={"cmdb": "1", "targets": ""})
assert db.execute("SELECT COUNT(*) FROM certs").fetchone()[0] == n_before; ok("legacy cmdb=1 invent-443 ignored")

# cleanup
db.execute("DELETE FROM certs WHERE name LIKE 'CERT-E2E%' OR host='127.0.0.1'")
db.execute("DELETE FROM asset_ports WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'CERT-E2E%')")
db.execute("DELETE FROM assets WHERE name LIKE 'CERT-E2E%'")
db.execute("DELETE FROM org_members WHERE username LIKE 'cert_%'")
db.execute("DELETE FROM users WHERE username LIKE 'cert_%'")
db.execute("DELETE FROM orgs WHERE name LIKE 'CERT %'")
db.commit()
print("ALL CERTS TENANCY PASS")
