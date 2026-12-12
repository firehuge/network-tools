"""Projects tenant unlock (PR #12): A/B isolation, readonly, wrong id 404, logged out, global admin, export. Usage: BASE."""
import os, re, sys, sqlite3, httpx, datetime as dt
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row; P2 = "Prj-Tenant-Pass-9!"
def clean():
    db.execute("DELETE FROM time_entries WHERE task_id IN (SELECT id FROM tasks WHERE project_id IN (SELECT id FROM projects WHERE name LIKE 'PRJ-%'))")
    db.execute("DELETE FROM raci WHERE project_id IN (SELECT id FROM projects WHERE name LIKE 'PRJ-%')")
    db.execute("DELETE FROM tasks WHERE project_id IN (SELECT id FROM projects WHERE name LIKE 'PRJ-%')")
    db.execute("DELETE FROM projects WHERE name LIKE 'PRJ-%'")
    db.execute("DELETE FROM org_members WHERE username LIKE 'prj_%'"); db.execute("DELETE FROM users WHERE username LIKE 'prj_%'"); db.execute("DELETE FROM orgs WHERE name LIKE 'PRJ %'"); db.commit()
clean()
def C(u, p): c = httpx.Client(base_url=B, follow_redirects=False, timeout=60); c.post("/login", data={"username": u, "password": p}); return c
plat = C("admin", pw)
for n in ("A", "B"): plat.post("/orgs/new", data={"name": f"PRJ {n}"})
O = {n: db.execute("SELECT id FROM orgs WHERE name=?", (f"PRJ {n}",)).fetchone()[0] for n in ("A", "B")}
for un, mem in (("prj_a", ("A", "tenant_admin")), ("prj_aro", ("A", "readonly")), ("prj_b", ("B", "tenant_admin"))):
    plat.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": "PM,Network"}); plat.post(f"/orgs/{O[mem[0]]}/member", data={"username": un, "role": mem[1]})
A, ARO, Bc = C("prj_a", P2), C("prj_aro", P2), C("prj_b", P2)
assert "Projects" in A.get("/projects").text and "not tenant-scoped" not in A.get("/projects").text.lower(); ok("tenant can open /projects (unlocked)")
assert ARO.post("/projects/new", data={"name": "PRJ-ro", "start": "2026-01-01", "finish": "2026-02-01", "org_id": str(O["A"])}).status_code == 403; ok("readonly cannot create")
r = A.post("/projects/new", data={"name": "PRJ-Alpha", "start": "2026-01-01", "finish": "2026-06-01", "org_id": str(O["A"]), "owner": "prj_a", "description": "a"})
assert r.status_code == 303; pidA = int(re.search(r"/projects/(\d+)", r.headers.get("location","")).group(1))
assert db.execute("SELECT org_id FROM projects WHERE id=?", (pidA,)).fetchone()[0] == O["A"]; ok("create stamps org_id")
r = Bc.post("/projects/new", data={"name": "PRJ-Beta", "start": "2026-01-01", "finish": "2026-06-01", "org_id": str(O["B"])})
pidB = int(re.search(r"/projects/(\d+)", r.headers.get("location","")).group(1))
assert "PRJ-Alpha" in A.get("/projects").text and "PRJ-Beta" not in A.get("/projects").text; ok("list scoped to tenant A")
assert "PRJ-Beta" in Bc.get("/projects").text and "PRJ-Alpha" not in Bc.get("/projects").text; ok("list scoped to tenant B")
assert A.get(f"/projects/{pidB}").status_code == 404 and Bc.get(f"/projects/{pidA}").status_code == 404; ok("detail cross-tenant 404")
assert ARO.get(f"/projects/{pidA}").status_code == 200; ok("readonly can view own org project")
assert ARO.post(f"/projects/{pidA}/task", data={"wbs": "1", "name": "t", "start": "2026-01-01", "finish": "2026-01-15"}).status_code == 403; ok("readonly cannot add task")
assert A.post(f"/projects/{pidA}/task", data={"wbs": "1", "name": "Build", "start": "2026-01-01", "finish": "2026-01-15", "est_hours": "8"}).status_code == 303
tid = db.execute("SELECT id FROM tasks WHERE project_id=?", (pidA,)).fetchone()[0]
assert Bc.post(f"/tasks/{tid}/update", data={"pct": "50"}).status_code == 404
assert ARO.post(f"/tasks/{tid}/update", data={"pct": "50"}).status_code == 403
assert A.post(f"/tasks/{tid}/update", data={"pct": "40"}).status_code == 303
assert db.execute("SELECT pct FROM tasks WHERE id=?", (tid,)).fetchone()[0] == 40; ok("task update: A ok, B 404, readonly 403")
assert A.post(f"/tasks/{tid}/time", data={"hours": "1.5", "day": "2026-01-02", "note": "work"}).status_code == 303
assert Bc.post(f"/tasks/{tid}/time", data={"hours": "9", "day": "2026-01-02"}).status_code == 404; ok("time entry scoped")
exA = A.get(f"/projects/{pidA}/export?fmt=xml"); exB = Bc.get(f"/projects/{pidA}/export?fmt=xml")
assert exA.status_code == 200 and "PRJ-Alpha" in exA.text and "Build" in exA.text and exB.status_code == 404; ok("export parity + cross-tenant 404")
assert "PRJ-Alpha" in plat.get("/projects").text and "PRJ-Beta" in plat.get("/projects").text; ok("global admin sees all")
assert httpx.get(B + "/projects", follow_redirects=False).status_code in (302, 303, 401, 403); ok("logged out denied")
# legacy NULL org project: tenant cannot see
nul = db.execute("INSERT INTO projects(name,owner,start,finish,status,org_id) VALUES('PRJ-Legacy','admin','2026-01-01','2026-02-01','Active',NULL)").lastrowid; db.commit()
assert "PRJ-Legacy" not in A.get("/projects").text and "PRJ-Legacy" in plat.get("/projects").text
assert A.get(f"/projects/{nul}").status_code == 404; ok("NULL org legacy = global-admin only")
clean(); print("ALL PROJECTS TENANCY PASS")
