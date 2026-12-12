"""KB tenant unlock: org isolation, readonly, export, delete, cross-tenant 404.
Usage: BASE (MMIT_PWFILE, E2E_DB)"""
import os, re, sys, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
def S(n, p):
    s = httpx.Client(base_url=B, follow_redirects=True, timeout=60)
    assert "Sign out" in s.post("/login", data={"username": n, "password": p}).text, n; return s
plat = S("admin", pw); db = sqlite3.connect(DB, timeout=30); db.row_factory = sqlite3.Row
P = "Tenancy-kb-Pass-2!"
db.execute("DELETE FROM kb_runs WHERE article_id IN (SELECT id FROM kb_articles WHERE title LIKE 'KB-E2E%')")
db.execute("DELETE FROM kb_links WHERE article_id IN (SELECT id FROM kb_articles WHERE title LIKE 'KB-E2E%')")
db.execute("DELETE FROM kb_versions WHERE article_id IN (SELECT id FROM kb_articles WHERE title LIKE 'KB-E2E%')")
db.execute("DELETE FROM kb_articles WHERE title LIKE 'KB-E2E%'")
db.execute("DELETE FROM org_members WHERE username LIKE 'kb_%'")
db.execute("DELETE FROM users WHERE username LIKE 'kb_%'")
db.execute("DELETE FROM orgs WHERE name LIKE 'KB %'")
db.commit()
plat.post("/orgs/new", data={"name": "KB Acme"})
plat.post("/orgs/new", data={"name": "KB Globex"})
acme = db.execute("SELECT id FROM orgs WHERE name='KB Acme'").fetchone()[0]
glob = db.execute("SELECT id FROM orgs WHERE name='KB Globex'").fetchone()[0]
plat.post("/users/save", data={"username": "kb_adm", "password": P, "name": "KB Adm", "email": "kba@e2e.local", "groups": "Network"})
plat.post(f"/orgs/{acme}/member", data={"username": "kb_adm", "role": "tenant_admin"})
plat.post("/users/save", data={"username": "kb_ro", "password": P, "name": "KB RO", "email": "kbr@e2e.local", "groups": "Auditor"})
plat.post(f"/orgs/{acme}/member", data={"username": "kb_ro", "role": "readonly"})
plat.post("/users/save", data={"username": "kb_glob", "password": P, "name": "KB Glob", "email": "kbg@e2e.local", "groups": "Network"})
plat.post(f"/orgs/{glob}/member", data={"username": "kb_glob", "role": "tenant_admin"})
adm = S("kb_adm", P); ro = S("kb_ro", P); oth = S("kb_glob", P)

assert adm.get("/kb").status_code == 200; ok("tenant opens /kb")
assert adm.get("/flows").status_code == 200; ok("flows tenant-unlocked")
r_sbom = adm.get("/sbom"); assert r_sbom.status_code in (200, 403) and "temporary" not in (r_sbom.text or "").lower(); ok("sbom not module-locked (group gate ok)")
assert adm.get("/setup/customer").status_code == 403; ok("setup system-only for tenant")

# create without org rejected
before = db.execute("SELECT COUNT(*) c FROM kb_articles WHERE title='KB-E2E-noorg'").fetchone()[0]
adm.post("/kb/save", data={"id": "0", "title": "KB-E2E-noorg", "kind": "Article", "body": "x", "status": "Published"})
assert db.execute("SELECT COUNT(*) c FROM kb_articles WHERE title='KB-E2E-noorg'").fetchone()[0] == before; ok("create without org_id rejected")

adm.post("/kb/save", data={"id": "0", "title": "KB-E2E-Acme", "kind": "Article", "body": "## hi\nsecret-acme", "status": "Published", "org_id": str(acme), "tags": "vpn"})
aid = db.execute("SELECT id, org_id FROM kb_articles WHERE title='KB-E2E-Acme'").fetchone()
assert aid and aid["org_id"] == acme; ok("article org-stamped")
oth.post("/kb/save", data={"id": "0", "title": "KB-E2E-Glob", "kind": "Article", "body": "glob-body", "status": "Published", "org_id": str(glob)})
gid = db.execute("SELECT id FROM kb_articles WHERE title='KB-E2E-Glob'").fetchone()[0]

assert "KB-E2E-Acme" in adm.get("/kb").text and "KB-E2E-Glob" not in adm.get("/kb").text; ok("list hides other tenant")
assert "KB-E2E-Acme" not in oth.get("/kb").text; ok("other tenant hides Acme article")
assert adm.get(f"/kb/a/{gid}").status_code == 404; ok("cross-tenant article 404")
assert adm.get(f"/kb/a/{aid['id']}").status_code == 200 and "secret-acme" in adm.get(f"/kb/a/{aid['id']}").text; ok("own article readable")

# search
assert "KB-E2E-Acme" in adm.get("/kb?s=secret-acme").text; ok("search finds own")
assert "KB-E2E-Glob" not in adm.get("/kb?s=glob").text; ok("search cannot find other tenant")

# export
ex = adm.get(f"/kb/a/{aid['id']}/export")
assert ex.status_code == 200 and "KB-E2E-Acme" in ex.text; ok("export markdown")
assert oth.get(f"/kb/a/{aid['id']}/export").status_code == 404; ok("cross-tenant export 404")

# readonly cannot save/delete
before = db.execute("SELECT updated FROM kb_articles WHERE id=?", (aid["id"],)).fetchone()[0]
ro.post("/kb/save", data={"id": str(aid["id"]), "title": "KB-E2E-Acme-hacked", "kind": "Article", "body": "x", "status": "Published"})
assert db.execute("SELECT title FROM kb_articles WHERE id=?", (aid["id"],)).fetchone()[0] == "KB-E2E-Acme"; ok("readonly cannot edit")
ro.post(f"/kb/a/{aid['id']}/delete")
assert db.execute("SELECT id FROM kb_articles WHERE id=?", (aid["id"],)).fetchone(); ok("readonly cannot delete")

# link to out-of-scope asset rejected
fa = db.execute("INSERT INTO assets(name,type,org_id) VALUES('kb-glob-asset','server',?)", (glob,)).lastrowid
db.commit()
adm.post("/kb/link", data={"article_id": str(aid["id"]), "kind": "asset", "oid": str(fa)})
assert not db.execute("SELECT 1 FROM kb_links WHERE article_id=? AND oid=?", (aid["id"], fa)).fetchone(); ok("cannot link out-of-scope asset")

# global admin sees all
pt = plat.get("/kb").text
assert "KB-E2E-Acme" in pt and "KB-E2E-Glob" in pt; ok("global admin sees all KB")
assert "KB-E2E-Acme" in plat.get(f"/kb?org={acme}").text; ok("global admin org filter")

# delete own
adm.post(f"/kb/a/{aid['id']}/delete")
assert not db.execute("SELECT id FROM kb_articles WHERE id=?", (aid["id"],)).fetchone(); ok("tenant can delete own article")

print("ALL TENANCY KB E2E PASS")
