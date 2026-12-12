"""DCIM e2e: site/room/row/rack tree, placing CMDB assets in a rack (overlap + front/rear faces), drag-move JSON API, power circuits/PDUs
(A/B redundancy, 3-phase capacity), patch-panel cable trace, topology 'cable' links, asset-page location, reports. Usage: tests/e2e_dcim.py BASE."""
import os, re, sys, math, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60); assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
def one(sql, a=()): return db.execute(sql, a).fetchone()
# idempotent: drop prior E2E site
for s in db.execute("SELECT id FROM dcim_sites WHERE name='E2E-DC'").fetchall():
    rooms = [r[0] for r in db.execute("SELECT id FROM dcim_rooms WHERE site_id=?", (s[0],))]
    for rm in rooms:
        racks = [r[0] for r in db.execute("SELECT k.id FROM dcim_racks k JOIN dcim_rows w ON w.id=k.row_id WHERE w.room_id=?", (rm,))]
        for k in racks:
            ms = [r[0] for r in db.execute("SELECT id FROM dcim_mounts WHERE rack_id=?", (k,))]
            for m in ms: db.execute("DELETE FROM dcim_cables WHERE a_mount=? OR b_mount=?", (m, m))
            db.execute("DELETE FROM dcim_mounts WHERE rack_id=?", (k,)); db.execute("DELETE FROM dcim_pdus WHERE rack_id=?", (k,)); db.execute("DELETE FROM dcim_racks WHERE id=?", (k,))
        db.execute("DELETE FROM dcim_rows WHERE room_id=?", (rm,)); db.execute("DELETE FROM dcim_circuits WHERE room_id=?", (rm,)); db.execute("DELETE FROM dcim_rooms WHERE id=?", (rm,))
    db.execute("DELETE FROM dcim_sites WHERE id=?", (s[0],))
A = {}
for n, t in (("dsrv1", "Server"), ("dsrv2", "Server"), ("dsw1", "Switch")):
    r = one("SELECT id FROM assets WHERE name=?", (n,)); A[n] = r[0] if r else db.execute("INSERT INTO assets(name,type) VALUES(?,?)", (n, t)).lastrowid
# Clear prior mounts for these assets (idempotent across re-runs / shared racks)
aids = tuple(A.values())
if aids:
    qmarks = ",".join("?" * len(aids))
    mids = [r[0] for r in db.execute(f"SELECT id FROM dcim_mounts WHERE asset_id IN ({qmarks})", aids)]
    for m in mids:
        db.execute("DELETE FROM dcim_cables WHERE a_mount=? OR b_mount=?", (m, m))
    db.execute(f"DELETE FROM dcim_mounts WHERE asset_id IN ({qmarks})", aids)
db.commit()
assert c.get("/dcim").status_code == 200
c.post("/dcim/add/site", data={"name": "E2E-DC", "extra": "1 Main St", "shared": "1"}); sid = one("SELECT id FROM dcim_sites WHERE name='E2E-DC'")[0]
c.post("/dcim/add/room", data={"name": "Hall 1", "parent": sid, "extra": "2"}); rm = one("SELECT id FROM dcim_rooms WHERE site_id=?", (sid,))[0]
c.post("/dcim/add/row", data={"name": "A", "parent": rm}); rw = one("SELECT id FROM dcim_rows WHERE room_id=?", (rm,))[0]
c.post("/dcim/add/rack", data={"name": "A01", "parent": rw, "extra": "42"}); rk = one("SELECT id FROM dcim_racks WHERE row_id=?", (rw,))[0]
assert "A01" in c.get("/dcim").text; ok("site → room → row → rack tree")
assert "not empty" in c.post(f"/dcim/delete/site/{sid}").text; ok("non-empty site cannot be deleted")
def mount(**f): return c.post(f"/dcim/racks/{rk}/mount", data={"u_size": 1, "face": "full", "kind": "device", "power_w": 0, **f})
mount(asset_id=A["dsrv1"], u_start=10, u_size=2, power_w=400); mount(asset_id=A["dsw1"], u_start=40, power_w=150)
m1 = one("SELECT id FROM dcim_mounts WHERE asset_id=?", (A["dsrv1"],))[0]; msw = one("SELECT id FROM dcim_mounts WHERE asset_id=?", (A["dsw1"],))[0]
r = mount(asset_id=A["dsrv2"], u_start=11); assert any(x in r.text.lower() for x in ("occupied", "taken", "overlap", "can't place", "cant place", "already")), r.text[:400]
assert not one("SELECT 1 FROM dcim_mounts WHERE asset_id=?", (A["dsrv2"],)); ok("overlapping U rejected")
mount(label="Rear PDU shelf", kind="shelf", u_start=20, face="rear"); mount(label="Front blank", kind="blank", u_start=20, face="front")
assert one("SELECT COUNT(*) FROM dcim_mounts WHERE rack_id=? AND u_start=20", (rk,))[0] == 2; ok("front-only + rear-only share a U")
assert "out of" in mount(label="x", u_start=42, u_size=2).text.lower() or one("SELECT COUNT(*) FROM dcim_mounts WHERE label='x'")[0] == 0; ok("mount beyond rack height rejected")
mount(label="PP-A01", kind="patch", u_start=41, ports=24); pp = one("SELECT id FROM dcim_mounts WHERE label='PP-A01'")[0]
r = c.post(f"/dcim/mounts/{m1}/move", json={"u_start": 40, "face": "full"}); assert r.status_code == 409; ok("drag-move onto occupied U → 409")
r = c.post(f"/dcim/mounts/{m1}/move", json={"u_start": 5, "face": "full"}); assert r.json()["ok"] and one("SELECT u_start FROM dcim_mounts WHERE id=?", (m1,))[0] == 5; ok("drag-move JSON API")
p = c.get(f"/dcim/racks/{rk}").text; assert 'class="mnt"' in p and "dsrv1" in p and 'data-face="rear"' in p; ok("rack elevation renders front/rear with devices")
# power
c.post("/dcim/circuits", data={"room_id": rm, "panel": "PP1", "name": "1/3", "volts": 208, "amps": 30, "phase": 1})
c.post("/dcim/circuits", data={"room_id": rm, "panel": "PP1", "name": "2/4/6", "volts": 208, "amps": 30, "phase": 3})
c1 = one("SELECT id FROM dcim_circuits WHERE name='1/3' AND room_id=?", (rm,))[0]; c3 = one("SELECT id FROM dcim_circuits WHERE name='2/4/6' AND room_id=?", (rm,))[0]
c.post(f"/dcim/racks/{rk}/pdu", data={"name": "PDU-A", "circuit_id": c1, "feed": "A", "measured_w": 1200})
c.post(f"/dcim/racks/{rk}/pdu", data={"name": "PDU-B", "circuit_id": c3, "feed": "B", "measured_w": 900})
os.environ.setdefault("ITOPS_DB", DB); sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.p4 import dcim
assert round(dcim.circuit_w({"volts": 208, "amps": 30, "phase": 3})) == round(208 * 30 * .8 * math.sqrt(3)); ok("3-phase usable = V×A×0.8×√3")
st = dcim.rack_stats(dict(one("SELECT * FROM dcim_racks WHERE id=?", (rk,))))
assert st["redundant"] and round(st["cap_w"]) == round(208 * 30 * .8) and st["meas_w"] == 2100 and st["alloc_w"] == 550, st; ok("A+B feeds: capacity = smaller feed; measured sums PDUs")
pw_ = c.get("/dcim/power").text; assert "2/4/6" in pw_ and "PDU-A" in pw_; ok("power page lists circuits + PDUs")
# cables + trace through patch panel
assert "already" not in c.post("/dcim/cables", data={"a_mount": msw, "a_port": "Gi1/0/1", "b_mount": pp, "b_port": "1", "ctype": "Cat6"}).text
c.post("/dcim/cables", data={"a_mount": pp, "a_port": "r1", "b_mount": m1, "b_port": "eth0", "ctype": "Cat6", "label": "A01-1"})
assert "already cabled" in c.post("/dcim/cables", data={"a_mount": msw, "a_port": "Gi1/0/1", "b_mount": m1, "b_port": "eth1"}).text; ok("port double-cabling rejected")
r = c.post("/dcim/cables", data={"a_mount": msw, "a_port": "Gi1/0/2", "b_mount": pp, "b_port": "99"}); assert one("SELECT COUNT(*) FROM dcim_cables WHERE b_port='99'")[0] == 0; ok("invalid patch-panel port rejected")
tr = dcim.trace(msw, "Gi1/0/1"); assert len(tr) == 2 and tr[-1]["to"][0]["asset"] == "dsrv1" and tr[-1]["to"][1] == "eth0"; ok("trace switch → panel front 1 → rear r1 → server eth0")
assert "dsrv1" in c.get("/dcim/cables", params={"mount": msw, "port": "Gi1/0/1"}).text; ok("trace page")
assert db.execute("SELECT 1 FROM topo_links WHERE proto='cable' AND ((a_asset=? AND b_asset=?) OR (a_asset=? AND b_asset=?))", (A["dsw1"], A["dsrv1"], A["dsrv1"], A["dsw1"])).fetchone(); ok("cable shows as topology link")
a = c.get(f"/assets/{A['dsrv1']}").text; assert "Rack location" in a and "A01" in a and "dsw1" in a; ok("asset page shows rack location + far end")
rp = c.get("/dcim/reports").text; assert "Hall 1" in rp and "BTU" in rp; ok("space/power/cooling report")
print("ALL DCIM PASS")
