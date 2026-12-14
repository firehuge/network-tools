"""Cross-tenant leak probe (synthetic data, isolated DB only).
Seeds a marker row (id 777001) owned by customer B into every org-scoped table (plus child rows pointing at B's parents),
and an MSP-internal NULL-org marker row (id 777002) into the same tables. Then, signed in as customer-A accounts, opens every
GET route (ids filled with 777001 / 777002) and reports bodies that contain B's marker (cross-tenant leak) or the internal marker.
Usage: E2E_DB=... python tests/leak_probe.py BASE  -> JSON lines on stdout, summary last."""
import os, re, sys, json, sqlite3, httpx
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
B = sys.argv[1].rstrip("/")
db = sqlite3.connect(os.environ["E2E_DB"]); db.row_factory = sqlite3.Row
from app.db import hashpw
def orgid(name):
    db.execute("INSERT OR IGNORE INTO orgs(name, ts) VALUES(?, datetime('now'))", (name,)); db.commit()
    return db.execute("SELECT id FROM orgs WHERE name=?", (name,)).fetchone()[0]
A_ID, B_ID = orgid("Leak Cust A"), orgid("Leak Cust B")
PW = "Leak-Probe-Pass-77!"
PROBES = {"lk_cust": ("Customer", "readonly"), "lk_staff": ("Network,Server,ISSO,Help Desk,Finance,PM,Auditor,HR", "operator"),
          "lk_tadmin": ("Network,Server,ISSO,Help Desk,Finance,PM,Auditor,HR", "tenant_admin")}
for un, (g, role) in PROBES.items():
    db.execute("DELETE FROM users WHERE username=?", (un,))
    db.execute("INSERT INTO users(username,pw_hash,name,email,groups,active) VALUES(?,?,?,?,?,1)", (un, hashpw(PW), un, un + "@probe.local", g))
    db.execute("INSERT OR REPLACE INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, A_ID, role))
db.commit()
def login(un):
    c = httpx.Client(base_url=B, follow_redirects=True, timeout=30, headers={"Accept": "text/html"})
    c.get("/login")
    r = c.post("/login", data={"username": un, "password": PW}, follow_redirects=False)
    assert r.status_code in (302, 303) and "/login" not in r.headers.get("location", ""), (un, r.status_code, r.text[:300])
    return c
adm_pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
adm = httpx.Client(base_url=B, follow_redirects=True, timeout=30, headers={"Accept": "text/html"}); adm.get("/login"); adm.post("/login", data={"username": "admin", "password": adm_pw})
spec = adm.get("/openapi.json", headers={"Accept": "application/json"}).json()
gets = sorted(p for p, ops in spec["paths"].items() if "get" in ops)
SIDE = re.compile(r"logout|/poll|/sync|/run\b|keygen|wipe|delete|test-alert|/act\b|/ack|/issue|/oauth|/sso/|/scim|/\.well|/agent/download|/page/|/ha/|/update|support-zip|/qr\.png|/reveal|/psk")
def seed():
    SKIP_T = {"users", "orgs", "org_members", "settings", "audit", "sessions", "login_fail", "sqlite_sequence"}
    seeded = []
    tabs = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    for oid, rid, mark in ((B_ID, 777001, "ZZLEAKB"), (None, 777002, "ZZINTERNAL")):
        for t in tabs:
            if t in SKIP_T or t.startswith(("sqlite", "hr_")): continue
            cols = db.execute(f"PRAGMA table_info({t})").fetchall()
            names = [c["name"] for c in cols]
            if "id" not in names: continue
            vals = {}
            for c in cols:
                n, ty = c["name"], (c["type"] or "").upper()
                if n == "id": vals[n] = rid
                elif n == "org_id": vals[n] = oid
                elif n.endswith("_id") or n in ("a_asset", "b_asset", "a_mount", "b_mount"): vals[n] = rid
                elif "INT" in ty or "REAL" in ty or "NUM" in ty: vals[n] = 1 if c["notnull"] else None
                elif n in ("status",): vals[n] = "Open"
                elif n in ("visibility",): vals[n] = "Customer"
                else: vals[n] = f"{mark}-{t}-{n}"[:200]
            try:
                db.execute(f"INSERT OR REPLACE INTO {t}({','.join(vals)}) VALUES({','.join('?'*len(vals))})", list(vals.values())); seeded.append((t, rid))
            except Exception: pass
    db.commit()
    return seeded

clients = {un: login(un) for un in PROBES}
seeded = []
seed_res = seed()
found = []
counts = {}
for un in PROBES:
    c = clients[un]; n = 0
    for p in gets:
        if SIDE.search(p): continue
        for rid, mark in ((777001, "ZZLEAKB"), (777002, "ZZINTERNAL")):
            if "{" not in p and rid == 777002: pass
            path = re.sub(r"\{[^}]+\}", str(rid), p) if "{" in p else p
            if "{" not in p and rid == 777002: path = p  # same list page, check both markers below
            try: r = c.get(path)
            except Exception as e: continue
            n += 1
            body = r.text
            for m in ("ZZLEAKB", "ZZINTERNAL"):
                if m in body and r.status_code == 200:
                    tbls = sorted(set(re.findall(m + r"-([a-z0-9_]+)-", body)))[:6]
                    found.append({"user": un, "path": path, "marker": m, "tables": tbls})
            if "{" not in p: break
    counts[un] = n
uniq = {(f["user"], f["path"], f["marker"]): f for f in found}
for f in uniq.values(): print(json.dumps(f))
print(json.dumps({"summary": True, "seeded_rows": len(seed_res), "requests": counts, "hits": len(uniq)}))
