"""IPsec tunnels: tenant isolation, worksheet omits PSK, CLI copy-only, admin-only PSK (masked by default since 0.30.0).
Usage: BASE (MMIT_PWFILE, E2E_DB)"""
import os, re, sys, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
def S(n, p):
    s = httpx.Client(base_url=B, follow_redirects=True, timeout=60)
    assert "Sign out" in s.post("/login", data={"username": n, "password": p}).text, n; return s
plat = S("admin", pw); db = sqlite3.connect(DB, timeout=30); db.row_factory = sqlite3.Row
P = "Ipsec-E2E-Pass-9!"
# cleanup
db.execute("DELETE FROM ipsec_tunnels WHERE name LIKE 'IPSEC-E2E%'")
db.execute("DELETE FROM assets WHERE name LIKE 'IPSEC-E2E%'")
db.execute("DELETE FROM org_members WHERE username LIKE 'ipsec_%'")
db.execute("DELETE FROM users WHERE username LIKE 'ipsec_%'")
db.execute("DELETE FROM orgs WHERE name LIKE 'IPSEC %'")
db.commit()

plat.post("/orgs/new", data={"name": "IPSEC Acme"})
plat.post("/orgs/new", data={"name": "IPSEC Globex"})
acme = db.execute("SELECT id FROM orgs WHERE name='IPSEC Acme'").fetchone()[0]
glob = db.execute("SELECT id FROM orgs WHERE name='IPSEC Globex'").fetchone()[0]
plat.post("/users/save", data={"username": "ipsec_adm", "password": P, "name": "IPsec Adm", "email": "ia@e2e.local", "groups": "Network"})
plat.post(f"/orgs/{acme}/member", data={"username": "ipsec_adm", "role": "tenant_admin"})
plat.post("/users/save", data={"username": "ipsec_ro", "password": P, "name": "IPsec RO", "email": "ir@e2e.local", "groups": "Auditor"})
plat.post(f"/orgs/{acme}/member", data={"username": "ipsec_ro", "role": "readonly"})
plat.post("/users/save", data={"username": "ipsec_glob", "password": P, "name": "IPsec Glob", "email": "ig@e2e.local", "groups": "Network"})
plat.post(f"/orgs/{glob}/member", data={"username": "ipsec_glob", "role": "tenant_admin"})
adm = S("ipsec_adm", P); ro = S("ipsec_ro", P); oth = S("ipsec_glob", P)

assert adm.get("/ipsec").status_code == 200; ok("tenant opens /ipsec")
# create without org rejected
before = db.execute("SELECT COUNT(*) c FROM ipsec_tunnels WHERE name='IPSEC-E2E-noorg'").fetchone()[0]
adm.post("/ipsec/save", data={"id": "0", "name": "IPSEC-E2E-noorg", "status": "Draft", "vendor": "paloalto", "ike_version": "IKEv2"})
assert db.execute("SELECT COUNT(*) c FROM ipsec_tunnels WHERE name='IPSEC-E2E-noorg'").fetchone()[0] == before; ok("create without org_id rejected")

# devices
plat.post("/assets/save", data={"name": "IPSEC-E2E-PA", "type": "Firewall", "vendor": "Palo Alto Networks", "model": "PA-440", "org_id": str(acme)})
plat.post("/assets/save", data={"name": "IPSEC-E2E-FG", "type": "Firewall", "vendor": "Fortinet", "model": "FG-60F", "org_id": str(glob)})
pa = db.execute("SELECT id FROM assets WHERE name='IPSEC-E2E-PA'").fetchone()[0]
fg = db.execute("SELECT id FROM assets WHERE name='IPSEC-E2E-FG'").fetchone()[0]

r = adm.post("/ipsec/save", data={
    "id": "0", "name": "IPSEC-E2E-Acme", "customer_name": "Acme Corp", "status": "Draft",
    "vendor": "paloalto", "ike_version": "IKEv2", "org_id": str(acme), "asset_id": str(pa),
    "local_ip": "203.0.113.10", "peer_ip": "198.51.100.20", "local_ts": "10.1.0.0/16", "remote_ts": "10.168.50.0/24",
    "phase1_enc": "aes-256-gcm", "phase1_dh": "14", "phase1_lifetime": "28800",
    "phase2_enc": "aes-256-gcm", "phase2_pfs": "14", "phase2_lifetime": "3600",
})
assert r.status_code == 200
row = db.execute("SELECT * FROM ipsec_tunnels WHERE name='IPSEC-E2E-Acme'").fetchone()
assert row and row["org_id"] == acme and row["asset_id"] == pa; ok("tunnel org-stamped + device linked")
tid = row["id"]

oth.post("/ipsec/save", data={
    "id": "0", "name": "IPSEC-E2E-Glob", "customer_name": "Globex", "status": "Draft",
    "vendor": "fortigate", "ike_version": "IKEv2", "org_id": str(glob), "asset_id": str(fg),
    "peer_ip": "198.51.100.99",
})
gid = db.execute("SELECT id FROM ipsec_tunnels WHERE name='IPSEC-E2E-Glob'").fetchone()[0]

assert "IPSEC-E2E-Acme" in adm.get("/ipsec").text and "IPSEC-E2E-Glob" not in adm.get("/ipsec").text; ok("list hides other tenant")
assert adm.get(f"/ipsec/{gid}").status_code == 404; ok("cross-tenant detail 404")
assert adm.get(f"/ipsec/{tid}").status_code == 200; ok("own tunnel readable")

# tenant cannot set PSK
adm.post("/ipsec/save", data={
    "id": str(tid), "name": "IPSEC-E2E-Acme", "customer_name": "Acme Corp", "status": "Draft",
    "vendor": "paloalto", "ike_version": "IKEv2", "org_id": str(acme), "asset_id": str(pa),
    "local_ip": "203.0.113.10", "peer_ip": "198.51.100.20", "psk": "TenantShouldNotSetThis!",
})
row = db.execute("SELECT psk_enc FROM ipsec_tunnels WHERE id=?", (tid,)).fetchone()
assert not row["psk_enc"]; ok("tenant cannot set PSK")

# admin sets PSK
SECRET = "Super-Secret-PSK-42!"
plat.post("/ipsec/save", data={
    "id": str(tid), "name": "IPSEC-E2E-Acme", "customer_name": "Acme Corp", "status": "Ready",
    "vendor": "paloalto", "ike_version": "IKEv2", "org_id": str(acme), "asset_id": str(pa),
    "local_ip": "203.0.113.10", "peer_ip": "198.51.100.20", "local_ts": "10.1.0.0/16", "remote_ts": "10.168.50.0/24",
    "psk": SECRET,
})
row = db.execute("SELECT psk_enc FROM ipsec_tunnels WHERE id=?", (tid,)).fetchone()
assert row["psk_enc"] and SECRET not in row["psk_enc"]; ok("PSK encrypted at rest")

# admin sees PSK; tenant does not
assert SECRET not in plat.get(f"/ipsec/{tid}").text; ok("admin page keeps PSK masked by default")
assert plat.get(f"/ipsec/{tid}/psk").json()["psk"] == SECRET; ok("admin can reveal PSK")
assert adm.get(f"/ipsec/{tid}/psk").status_code == 403; ok("tenant cannot reveal PSK")
assert SECRET not in adm.get(f"/ipsec/{tid}").text; ok("tenant cannot view PSK")

# worksheet: no PSK
ws = adm.get(f"/ipsec/{tid}/worksheet.csv")
assert ws.status_code == 200 and "text/csv" in ws.headers.get("content-type", "")
assert SECRET not in ws.text and "psk_enc" not in ws.text.lower()
assert "never exported" in ws.text.lower() or "Pre-shared key" in ws.text; ok("worksheet omits PSK")
assert oth.get(f"/ipsec/{tid}/worksheet.csv").status_code == 404; ok("cross-tenant worksheet 404")

# CLI copy-only endpoints
cli = adm.get(f"/ipsec/{tid}/cli/paloalto")
assert cli.status_code == 200 and "Palo Alto" in cli.text and "copy-only" in cli.text.lower()
assert SECRET not in cli.text and "<PSK>" in cli.text; ok("tenant CLI redacts PSK")
cli_a = plat.get(f"/ipsec/{tid}/cli/paloalto")
assert SECRET not in cli_a.text; ok("admin CLI masks PSK by default")
assert SECRET in plat.get(f"/ipsec/{tid}/cli/paloalto?include_psk=1").text; ok("admin CLI includes PSK only on request")
assert SECRET not in adm.get(f"/ipsec/{tid}/cli/paloalto?include_psk=1").text; ok("tenant include_psk ignored")
cli_f = plat.get(f"/ipsec/{tid}/cli/fortigate")
assert cli_f.status_code == 200 and "FortiGate" in cli_f.text; ok("FortiGate CLI generated")

# audit must not contain raw PSK
aud = db.execute("SELECT action FROM audit WHERE action LIKE '%ipsec%' ORDER BY id DESC LIMIT 20").fetchall()
assert all(SECRET not in (a["action"] or "") for a in aud); ok("audit log has no raw PSK")

# readonly cannot save/delete
ro.post("/ipsec/save", data={"id": str(tid), "name": "HACKED", "status": "Draft", "vendor": "paloalto", "ike_version": "IKEv2", "org_id": str(acme)})
assert db.execute("SELECT name FROM ipsec_tunnels WHERE id=?", (tid,)).fetchone()["name"] == "IPSEC-E2E-Acme"; ok("readonly cannot edit")
ro.post(f"/ipsec/{tid}/delete")
assert db.execute("SELECT id FROM ipsec_tunnels WHERE id=?", (tid,)).fetchone(); ok("readonly cannot delete")

# nav present
assert "VPN tunnels" in plat.get("/ipsec").text; ok("menu label present (VPN tunnels)")

# cleanup
adm.post(f"/ipsec/{tid}/delete")
oth.post(f"/ipsec/{gid}/delete")
db.execute("DELETE FROM ipsec_tunnels WHERE name LIKE 'IPSEC-E2E%'")
db.execute("DELETE FROM assets WHERE name LIKE 'IPSEC-E2E%'")
db.execute("DELETE FROM org_members WHERE username LIKE 'ipsec_%'")
db.execute("DELETE FROM users WHERE username LIKE 'ipsec_%'")
db.execute("DELETE FROM orgs WHERE name LIKE 'IPSEC %'")
db.commit()
print("ALL IPSEC PASS")
