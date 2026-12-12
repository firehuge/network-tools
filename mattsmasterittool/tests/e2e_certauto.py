"""Certificate Automation e2e: page, plain-English policy check, live inspect of a local TLS listener (CMDB asset 127.0.0.1),
ML-DSA blocked on FIPS-CC 12.1 before anything is generated, dry run, stage (key + CSR + Pending Approval change), renewal
change from an inspection, CA profile, RBAC (Help Desk 403, Auditor read-only), tenant isolation, audit entries. Fixtures CA-* / ca_*."""
import os, re, sys, sqlite3, json, ssl, socket, threading, tempfile, datetime as dt, httpx
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
db = sqlite3.connect(os.environ["E2E_DB"], timeout=10); db.row_factory = sqlite3.Row
def ok(m): print("PASS", m)
def C(u, p):
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=60, headers={"Origin": B})
    r = c.post("/login", data={"username": u, "password": p}); assert r.status_code in (302, 303), (u, r.status_code); return c
def clean():
    db.execute("DELETE FROM certauto_pushes WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'CA-%')")
    db.execute("DELETE FROM certauto_signed WHERE cert_id IN (SELECT id FROM certs WHERE name LIKE 'ca-%.example.test' OR name LIKE 'CA-%')")
    db.execute("DELETE FROM cfg_targets WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'CA-%')")
    db.execute("DELETE FROM certauto_runs WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'CA-%')")
    db.execute("DELETE FROM certauto_facts WHERE asset_id IN (SELECT id FROM assets WHERE name LIKE 'CA-%')")
    db.execute("DELETE FROM certauto_profiles WHERE name LIKE 'CA-%'")
    db.execute("DELETE FROM changes WHERE title LIKE 'Certificate renewal: CA-%' OR title LIKE 'Certificate renewal: ca-%'")
    db.execute("DELETE FROM certs WHERE name LIKE 'ca-%.example.test' OR name LIKE 'CA-%'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'ca_%'"); db.execute("DELETE FROM users WHERE username LIKE 'ca_%'")
    db.execute("DELETE FROM assets WHERE name LIKE 'CA-%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'CA %'"); db.commit()
clean()
# local TLS listener: RSA-3072 / SHA-256 self-signed, 300 days
D = tempfile.mkdtemp(); k = rsa.generate_private_key(public_exponent=65537, key_size=3072)
nm = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ca-e2e.example.test")]); now = dt.datetime.now(dt.timezone.utc)
c = (x509.CertificateBuilder().subject_name(nm).issuer_name(nm).public_key(k.public_key()).serial_number(99)
     .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=300)).sign(k, hashes.SHA256()))
open(f"{D}/c.pem", "wb").write(c.public_bytes(serialization.Encoding.PEM))
open(f"{D}/k.pem", "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sctx.load_cert_chain(f"{D}/c.pem", f"{D}/k.pem")
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(("127.0.0.1", 0)); srv.listen(8); PORT = srv.getsockname()[1]
def serve():
    while True:
        s, _a = srv.accept()
        try: sctx.wrap_socket(s, server_side=True).close()
        except Exception: pass
threading.Thread(target=serve, daemon=True).start()

adm = C("admin", pw)
for n in ("A", "B"): adm.post("/orgs/new", data={"name": f"CA {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"CA {n}",)).fetchone()[0] for n in ("A", "B")}
def ins(sql, args): x = db.execute(sql, args).lastrowid; db.commit(); return x
FW = ins("INSERT INTO assets(name,type,ip,vendor,model,os_version,org_id,status) VALUES(?,?,?,?,?,?,?,?)", ("CA-PAVM121", "Firewall", "127.0.0.1", "Palo Alto Networks", "PA-VM", "12.1.9", O["A"], "up"))
BFW = ins("INSERT INTO assets(name,type,ip,vendor,org_id,status) VALUES(?,?,?,?,?,?)", ("CA-B-FW", "Firewall", "127.0.0.1", "Palo Alto Networks", O["B"], "up"))
P = "Ca-e2e-Pass-2026!x"
for un, g, org in (("ca_net", "Network", "A"), ("ca_aud", "Auditor", "A"), ("ca_hd", "Help Desk", "A"), ("ca_netb", "Network", "B")):
    adm.post("/users/save", data={"username": un, "password": P, "name": un, "email": f"{un}@e2e.local", "groups": g}); adm.post(f"/orgs/{O[org]}/member", data={"username": un, "role": "operator"})
net, aud, hd, netb = C("ca_net", P), C("ca_aud", P), C("ca_hd", P), C("ca_netb", P)

t = adm.get("/certauto"); assert t.status_code == 200 and "Encryption-level compatibility" in t.text and "Supported device adapters" in t.text; ok("page renders")
assert "Certificate Automation" in adm.get("/certs").text; ok("linked from Certificates")
assert hd.get("/certauto").status_code == 403; ok("Help Desk: 403")
assert aud.get("/certauto").status_code == 200 and "/certauto/facts" not in aud.get("/certauto").text; ok("Auditor: read-only view")
r = net.post("/certauto/check", data={"kind": "panos", "level": "mldsa65", "version": "12.1.9", "fips_cc": "1"})
assert r.status_code == 200 and "BLOCK" in r.text and "MMIT will not stage" in r.text; ok("policy check: ML-DSA-65 on 12.1.9 FIPS-CC -> BLOCK, plain English")
r = net.post("/certauto/check", data={"kind": "panos", "level": "ec384", "version": "12.1.9", "fips_cc": "1"}); assert "PASS" in r.text and "Safe to use" in r.text; ok("policy check: ECDSA P-384 -> PASS")

r = net.post("/certauto/inspect", data={"asset_id": FW, "port": PORT}); assert r.status_code in (302, 303), r.status_code
run = db.execute("SELECT * FROM certauto_runs WHERE asset_id=? ORDER BY id DESC", (FW,)).fetchone(); res = json.loads(run["result"])
assert run["status"] == "inspected" and res["key"] == "RSA-3072" and res["level"] == "rsa3072" and res["expiry"] == "ok" and res["fips_cc_ready"], res
assert res["gate"]["verdict"] == "PASS"; ok("inspect: RSA-3072 read from live listener, ok expiry, FIPS-CC ready, gate PASS")
assert netb.post("/certauto/inspect", data={"asset_id": FW, "port": PORT}).status_code in (403, 404); ok("other tenant cannot inspect org A asset")
assert aud.post("/certauto/stage", data={"asset_id": FW, "level": "ec384", "dry_run": "1"}).status_code == 403; ok("Auditor cannot stage")

db.execute("INSERT OR REPLACE INTO certauto_facts(asset_id,org_id,kind,facts,who,ts) VALUES(?,?,?,?,?,?)", (FW, O["A"], "panos", json.dumps({"version": "12.1.9", "fips_cc": True, "crypto_mode": "fips-cc"}), "e2e", "now")); db.commit()
ncert = db.execute("SELECT COUNT(*) FROM certs").fetchone()[0]
r = net.post("/certauto/stage", data={"asset_id": FW, "level": "mldsa87", "dry_run": "0", "cn": "ca-mldsa.example.test"}); assert r.status_code in (302, 303)
assert "Blocked" in r.headers["location"] or "Blocked" in httpx.URL(r.headers["location"]).params.get("msg", "")
b = db.execute("SELECT * FROM certauto_runs WHERE asset_id=? ORDER BY id DESC", (FW,)).fetchone(); assert b["status"] == "blocked" and b["verdict"] == "BLOCK"
assert db.execute("SELECT COUNT(*) FROM certs").fetchone()[0] == ncert; ok("stage ML-DSA-87 on FIPS-CC 12.1: BLOCKED, no key/cert created")
r = net.post("/certauto/stage", data={"asset_id": FW, "level": "ec384", "dry_run": "1"}); d = db.execute("SELECT * FROM certauto_runs WHERE asset_id=? ORDER BY id DESC", (FW,)).fetchone()
assert d["status"] == "dry-run" and len(json.loads(d["result"])["plan"]) >= 5 and db.execute("SELECT COUNT(*) FROM certs").fetchone()[0] == ncert; ok("dry run: plan recorded, nothing generated")
r = net.post("/certauto/stage", data={"asset_id": FW, "level": "ec384", "dry_run": "0", "cn": "ca-stage.example.test"})
s = db.execute("SELECT * FROM certauto_runs WHERE asset_id=? ORDER BY id DESC", (FW,)).fetchone(); assert s["status"] == "staged" and s["cert_id"] and s["change_id"], dict(s)
ce = db.execute("SELECT * FROM certs WHERE id=?", (s["cert_id"],)).fetchone(); assert ce["csr_pem"].startswith("-----BEGIN CERTIFICATE REQUEST") and ce["org_id"] == O["A"] and ce["key_type"] == "EC" and ce["key_size"] == 384
ch = db.execute("SELECT * FROM changes WHERE id=?", (s["change_id"],)).fetchone(); assert ch["status"] == "Pending Approval" and ch["org_id"] == O["A"]; ok("stage ec384: CSR cert + Pending Approval change in org A, nothing pushed")
r = net.post(f"/certauto/runs/{run['id']}/change"); assert r.status_code in (302, 303)
assert db.execute("SELECT change_id FROM certauto_runs WHERE id=?", (run["id"],)).fetchone()[0]; ok("renewal change opened from an inspection")
assert netb.post(f"/certauto/runs/{run['id']}/change").status_code in (403, 404); ok("other tenant cannot open change on org A run")
assert "CA-PAVM121" not in netb.get("/certauto").text; ok("other tenant does not see org A runs")
r = net.post("/certauto/profiles", data={"name": "CA-internal", "kind": "internal", "org_id": O["A"]}); assert r.status_code in (302, 303)
pid = db.execute("SELECT id FROM certauto_profiles WHERE name='CA-internal'").fetchone()[0]
assert net.post("/certauto/profiles", data={"name": "CA-x", "kind": "bogus", "org_id": O["A"]}).status_code == 400; ok("CA profile saved; unknown CA type rejected")
assert netb.post(f"/certauto/profiles/{pid}/delete").status_code in (403, 404); assert net.post(f"/certauto/profiles/{pid}/delete").status_code in (302, 303); ok("CA profile delete tenant-guarded")
acts = [r[0] for r in db.execute("SELECT action FROM audit WHERE action LIKE 'certauto%' ORDER BY id DESC LIMIT 30")]
assert any("BLOCKED" in a for a in acts) and any("staged" in a for a in acts) and any("inspect" in a for a in acts); ok("audit log: inspect, blocked, staged")
assert "Certificate automation adapters" in adm.get("/about").text; ok("About lists the certificate automation adapters")

# ---- Wave 7: auto-recheck on facts refresh, sign, CR-gated push, encryption gate at push, read-back, rollback, RBAC, tenancy
loc = lambda r: httpx.URL(r.headers.get("location", "")).params.get("msg", "")
SIM = ins("INSERT INTO assets(name,type,ip,vendor,org_id,status) VALUES(?,?,?,?,?,?)", ("CA-SIM", "Firewall", "127.0.0.1", "Simulated", O["A"], "up"))
db.execute("INSERT INTO cfg_targets(asset_id,vendor,method,host,enabled) VALUES(?,?,?,?,1)", (SIM, "simulated", "api", "127.0.0.1")); db.commit()
assert net.post("/certauto/inspect", data={"asset_id": SIM, "port": PORT}).status_code in (302, 303)
ir = db.execute("SELECT * FROM certauto_runs WHERE asset_id=? AND status='inspected' ORDER BY id DESC", (SIM,)).fetchone(); res = json.loads(ir["result"])
res["gate"] = {"verdict": "BLOCK", "label": "stale"}; db.execute("UPDATE certauto_runs SET result=? WHERE id=?", (json.dumps(res), ir["id"])); db.commit()
r = net.post("/certauto/facts", data={"asset_id": SIM}); assert r.status_code in (302, 303) and "Re-checked 1 inspection" in loc(r), loc(r)
g = json.loads(db.execute("SELECT result FROM certauto_runs WHERE id=?", (ir["id"],)).fetchone()[0])["gate"]
assert g["verdict"] != "BLOCK" and g.get("rechecked"), g; ok("facts refresh re-checks the latest inspection verdict automatically (stale BLOCK -> " + g["verdict"] + ")")
r = net.post("/certauto/stage", data={"asset_id": SIM, "level": "ec384", "dry_run": "0", "cn": "ca-push.example.test", "confirm_untested": "1"})
st = db.execute("SELECT * FROM certauto_runs WHERE asset_id=? AND status='staged' ORDER BY id DESC", (SIM,)).fetchone(); CID, CHG = st["cert_id"], st["change_id"]
assert CID and CHG and db.execute("SELECT status FROM changes WHERE id=?", (CHG,)).fetchone()[0] == "Pending Approval"
net.post("/certauto/profiles", data={"name": "CA-lab", "kind": "internal", "org_id": O["A"]}); PID = db.execute("SELECT id FROM certauto_profiles WHERE name='CA-lab'").fetchone()[0]
net.post("/certauto/profiles", data={"name": "CA-adcs", "kind": "adcs", "org_id": O["A"]}); AD = db.execute("SELECT id FROM certauto_profiles WHERE name='CA-adcs'").fetchone()[0]
for cl in (aud, hd): assert cl.post(f"/certauto/certs/{CID}/sign", data={"profile_id": PID}).status_code == 403
assert netb.post(f"/certauto/certs/{CID}/sign", data={"profile_id": PID}).status_code in (403, 404); ok("sign: Auditor/Help Desk 403, other tenant refused")
r = net.post(f"/certauto/certs/{CID}/sign", data={"profile_id": AD}); assert "Upload signed certificate" in loc(r); ok("AD CS profile: plain-English hook -> manual upload")
r = net.post(f"/certauto/certs/{CID}/push"); assert r.status_code == 400 and "not signed" in r.text; ok("push refused before signing (400)")
r = net.post(f"/certauto/certs/{CID}/sign", data={"profile_id": PID, "days": "30"}); assert r.status_code in (302, 303) and "signed by CA profile" in loc(r), loc(r)
sg = db.execute("SELECT * FROM certauto_signed WHERE cert_id=?", (CID,)).fetchone(); cr = db.execute("SELECT * FROM certs WHERE id=?", (CID,)).fetchone()
leaf = x509.load_pem_x509_certificate(cr["pem"].encode()); cac = x509.load_pem_x509_certificate(sg["chain_pem"].encode()); leaf.verify_directly_issued_by(cac)
assert sg["method"] == "internal-lab-ca" and leaf.fingerprint(hashes.SHA256()).hex() == sg["sha256"] and "PRIVATE KEY" not in json.dumps(dict(sg))
ok("internal lab CA signed the staged CSR; leaf + chain stored, fingerprint recorded")
r = net.post(f"/certauto/certs/{CID}/push", data={"object_name": "mmit-e2e-ec384"}); assert r.status_code == 403 and "Pending Approval" in r.text, (r.status_code, r.text[:200])
assert db.execute("SELECT status FROM certauto_runs WHERE cert_id=? ORDER BY id DESC", (CID,)).fetchone()[0] == "push-blocked"
assert db.execute("SELECT COUNT(*) FROM certauto_pushes WHERE cert_id=?", (CID,)).fetchone()[0] == 0; ok("push BLOCKED (403) while change is Pending Approval; logged, no device call")
db.execute("UPDATE changes SET status='Rejected' WHERE id=?", (CHG,)); db.commit()
assert net.post(f"/certauto/certs/{CID}/push", data={"object_name": "mmit-e2e-ec384"}).status_code == 403; ok("push BLOCKED when change is Rejected")
db.execute("UPDATE changes SET status='Approved' WHERE id=?", (CHG,)); db.execute("UPDATE certauto_runs SET level='mldsa87' WHERE id=?", (st["id"],))
db.execute("INSERT OR REPLACE INTO certauto_facts(asset_id,org_id,kind,facts,who,ts) VALUES(?,?,?,?,?,?)", (SIM, O["A"], "simulated", json.dumps({"version": "12.1.9", "fips_cc": True}), "e2e", "now")); db.commit()
r = net.post(f"/certauto/certs/{CID}/push", data={"object_name": "mmit-e2e-ec384"}); assert r.status_code == 400 and "encryption-level gate" in r.text, r.text[:200]; ok("push BLOCKED by the encryption-level gate (ML-DSA on FIPS-CC) even with an approved change")
db.execute("UPDATE certauto_runs SET level='ec384' WHERE id=?", (st["id"],)); db.commit()
for cl in (aud, hd): assert cl.post(f"/certauto/certs/{CID}/push", data={"object_name": "mmit-e2e-ec384"}).status_code == 403
assert netb.post(f"/certauto/certs/{CID}/push", data={"object_name": "mmit-e2e-ec384"}).status_code in (403, 404); ok("push: Auditor/Help Desk 403, other tenant refused")
assert net.post(f"/certauto/certs/{CID}/push", data={"object_name": "acr-bad"}).status_code == 400; ok("device object name must be mmit-*")
r = net.post(f"/certauto/certs/{CID}/push", data={"object_name": "mmit-e2e-ec384"}); assert r.status_code in (302, 303) and "read-back matched" in loc(r), loc(r)
pu = db.execute("SELECT * FROM certauto_pushes WHERE cert_id=? ORDER BY id DESC", (CID,)).fetchone(); pr = json.loads(pu["result"])
assert pu["status"] == "pushed" and pr["verified"] and pr["readback"]["running_sha256"] == sg["sha256"] and json.loads(pu["previous"])["object_existed"] is False; ok("approved push: mocked device read-back fingerprint matches, previous state recorded")
assert net.post(f"/certauto/certs/{CID}/push", data={"object_name": "mmit-e2e-ec384"}).status_code == 409; ok("second push of the same object refused (409)")
t = net.get("/certauto").text; assert "mmit-e2e-ec384" in t and "Roll back" in t; assert "mmit-e2e-ec384" not in netb.get("/certauto").text; ok("pushes listed with Roll back; hidden from other tenant")
for cl in (aud, hd): assert cl.post(f"/certauto/pushes/{pu['id']}/rollback").status_code == 403
assert netb.post(f"/certauto/pushes/{pu['id']}/rollback").status_code in (403, 404); ok("rollback: Auditor/Help Desk 403, other tenant refused")
r = net.post(f"/certauto/pushes/{pu['id']}/rollback"); assert r.status_code in (302, 303) and "confirms it is gone" in loc(r), loc(r)
pu2 = db.execute("SELECT * FROM certauto_pushes WHERE id=?", (pu["id"],)).fetchone(); assert pu2["status"] == "rolled-back" and json.loads(pu2["rollback_result"])["verified_gone"] and pu2["rolled_back_by"] == "ca_net"
assert net.post(f"/certauto/pushes/{pu['id']}/rollback").status_code == 400; ok("rollback removed the object, read-back verified gone; repeat rollback refused")
acts = [r[0] for r in db.execute("SELECT action FROM audit WHERE action LIKE 'certauto%' ORDER BY id DESC LIMIT 60")]
for w in ("push BLOCKED", "certauto signed", "read-back MATCH", "certauto rollback push"): assert any(w in a for a in acts), w
ok("audit trail: signed, push BLOCKED, push read-back MATCH, rollback")
net.post(f"/certauto/profiles/{PID}/delete"); net.post(f"/certauto/profiles/{AD}/delete")
clean(); print("ALL CERTAUTO E2E PASS")
