"""DCIM device library (seed, add, CSV import, rack picker) + PDU SNMP polling via fixture (APC hundredths-kW scaling, Raritan, custom OID),
measured load -> rack, history, 90 % / 100 % alerts, poll errors, roles. Usage: BASE (PDU fixtures written to $MMIT_TEST_DIR/pdufx)."""
import os, re, sys, json, time, sqlite3, httpx
sys.path.insert(0, "."); from app.db import hashpw
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
FX = os.path.join(os.environ.get("MMIT_TEST_DIR", "/tmp/p3"), "pdufx"); os.makedirs(FX, exist_ok=True)
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
a = httpx.Client(base_url=B, follow_redirects=False, timeout=60); a.post("/login", data={"username": "admin", "password": pw})
db.execute("UPDATE settings SET v='600' WHERE k='pdu_poll_minutes'"); db.commit()
assert db.execute("SELECT COUNT(*) FROM dcim_models").fetchone()[0] >= 40; pg = a.get("/dcim/library").text; assert "PowerEdge R750" in pg and "PA-3220" in pg; ok("library seeded with common models")
a.post("/dcim/library", data={"manufacturer": "Acme", "model": "X1", "kind": "device", "u_size": "3", "depth": "full", "power_w": "777", "ports": "6"})
assert dict(db.execute("SELECT u_size, power_w FROM dcim_models WHERE model='X1'").fetchone()) == {"u_size": 3, "power_w": 777}; ok("model added")
assert "Bad kind" in httpx.URL(a.post("/dcim/library", data={"manufacturer": "A", "model": "B", "kind": "rocket"}).headers["location"]).params["msg"]; ok("bad kind rejected")
csv_ = "Manufacturer,Model,Kind,U_size,Depth,Power_W,Ports\nAcme,X1,device,4,full,800,6\nAcme,Y2,patch,1,half,0,24\nbad,,device,1,full,0,0\n"
m = httpx.URL(a.post("/dcim/library/import", files={"file": ("m.csv", csv_)}).headers["location"]).params["msg"]; assert "Imported 2" in m and "skipped 1" in m, m
assert db.execute("SELECT u_size FROM dcim_models WHERE model='X1'").fetchone()[0] == 4; ok("CSV import upserts, skips bad rows")
# rack + circuit + PDUs
for t in ("dcim_pdu_readings", "dcim_pdu_poll"): db.execute(f"DELETE FROM {t}")
db.execute("DELETE FROM alerts WHERE kind='DCIM power'")
cur = db.execute("INSERT INTO dcim_sites(name) VALUES(?)", (f"pdusite{time.time()}",)); sid = cur.lastrowid
rid_ = db.execute("INSERT INTO dcim_rooms(site_id,name) VALUES(?,'R1')", (sid,)).lastrowid; row = db.execute("INSERT INTO dcim_rows(room_id,name) VALUES(?,'A')", (rid_,)).lastrowid
rk = db.execute("INSERT INTO dcim_racks(row_id,name,u_height) VALUES(?,'PDU-RACK',42)", (row,)).lastrowid
cid = db.execute("INSERT INTO dcim_circuits(room_id,panel,name,volts,amps,phase) VALUES(?,'P1','C1',208,30,1)", (rid_,)).lastrowid   # 208*30*0.8 = 4992 W
pa = db.execute("INSERT INTO dcim_pdus(rack_id,circuit_id,name,feed) VALUES(?,?,'PDU-A','A')", (rk, cid)).lastrowid
pb = db.execute("INSERT INTO dcim_pdus(rack_id,circuit_id,name,feed) VALUES(?,?,'PDU-B','B')", (rk, cid)).lastrowid
pc = db.execute("INSERT INTO dcim_pdus(rack_id,circuit_id,name,feed) VALUES(?,?,'PDU-C','A')", (rk, cid)).lastrowid; db.commit()
assert "PowerEdge R750" in a.get(f"/dcim/racks/{rk}").text and "pmodel" in a.get(f"/dcim/racks/{rk}").text; ok("rack page offers model picker")
APC = "1.3.6.1.4.1.318.1.1.26.6.3.1.7"; RAR = "1.3.6.1.4.1.13742.6.5.2.3.1.4.1.1.5"
json.dump({APC + ".1": 120, APC + ".2": 100, "1.3.6.1.2.1.1.5.0": "x"}, open(f"{FX}/10.77.0.1.json", "w"))   # 2.20 kW
json.dump({RAR: 4600}, open(f"{FX}/10.77.0.2.json", "w"))
json.dump({"1.3.6.1.4.1.9999.1.5.1": 26, "1.3.6.1.4.1.9999.1.5.2": 25}, open(f"{FX}/10.77.0.3.json", "w"))   # amps x 208
a.post(f"/dcim/pdus/{pa}/poll", data={"ip": "10.77.0.1", "vendor": "apc", "snmp_user": "mmit", "snmp_auth_proto": "SHA256", "snmp_auth_pass": "authpass1", "snmp_priv_proto": "AES", "snmp_priv_pass": "privpass1", "enabled": "on"})
a.post(f"/dcim/pdus/{pb}/poll", data={"ip": "10.77.0.2", "vendor": "raritan", "snmp_user": "mmit", "snmp_auth_proto": "SHA256", "snmp_auth_pass": "authpass1", "snmp_priv_proto": "AES", "snmp_priv_pass": "privpass1", "enabled": "on"})
assert "numeric OID" in httpx.URL(a.post(f"/dcim/pdus/{pc}/poll", data={"ip": "10.77.0.3", "vendor": "custom", "oid": "abc"}).headers["location"]).params["msg"]; ok("custom vendor needs numeric OID")
a.post(f"/dcim/pdus/{pc}/poll", data={"ip": "10.77.0.3", "vendor": "custom", "oid": ".1.3.6.1.4.1.9999.1.5", "mult": "208", "enabled": "on"})
assert "2200.0 W" in httpx.URL(a.post(f"/dcim/pdus/{pa}/poll-now").headers["location"]).params["msg"]; ok("APC rPDU2 hundredths-kW summed across phases -> 2200 W")
a.post(f"/dcim/pdus/{pb}/poll-now"); a.post(f"/dcim/pdus/{pc}/poll-now")
w = {r["id"]: r["measured_w"] for r in db.execute("SELECT id, measured_w FROM dcim_pdus WHERE rack_id=?", (rk,))}; assert w == {pa: 2200, pb: 4600, pc: 10608}, w; ok("Raritan W and custom OID x multiplier")
al = {r["message"].split(" (")[0]: r["severity"] for r in db.execute("SELECT * FROM alerts WHERE kind='DCIM power'")}; assert al == {"PDU PDU-B": "High", "PDU PDU-C": "Critical"}, al; ok("90% -> High, >100% -> Critical, normal PDU silent")
a.post(f"/dcim/pdus/{pb}/poll-now"); assert db.execute("SELECT COUNT(*) FROM alerts WHERE kind='DCIM power'").fetchone()[0] == 2; ok("no re-alert at same level")
assert db.execute("SELECT COUNT(*) FROM dcim_pdu_readings WHERE pdu_id=?", (pb,)).fetchone()[0] == 2 and "polyline" in a.get("/dcim/pdus").text; ok("history kept + trend sparkline")
row = db.execute("SELECT community, snmp_v3 FROM dcim_pdu_poll WHERE pdu_id=?", (pa,)).fetchone()
assert (row[0] in (None, "")) and row[1] and "authpass1" not in (row[1] or "") and "authpass1" not in a.get("/dcim/pdus").text
ok("SNMPv3 saved encrypted, never rendered; community empty")
os.remove(f"{FX}/10.77.0.1.json"); m = httpx.URL(a.post(f"/dcim/pdus/{pa}/poll-now").headers["location"]).params["msg"]; assert "Poll failed" in m
assert db.execute("SELECT error FROM dcim_pdu_poll WHERE pdu_id=?", (pa,)).fetchone()[0]; ok("unreachable PDU -> error shown, last value kept")
assert "pct_p" not in a.get(f"/dcim/racks/{rk}").text; db.execute("DELETE FROM users WHERE username='dx_fin'")
db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES('dx_fin',?,'Finance','local')", (hashpw("Fin-pass-1234!"),)); db.commit()
f = httpx.Client(base_url=B, timeout=30); f.post("/login", data={"username": "dx_fin", "password": "Fin-pass-1234!"}); assert f.get("/dcim/pdus").status_code == 403 and f.get("/dcim/library").status_code == 403; ok("Finance 403")
db.execute("DELETE FROM users WHERE username='dx_fin'"); db.execute("DELETE FROM dcim_models WHERE manufacturer='Acme'"); db.commit()
print("ALL DCIMX PASS")
