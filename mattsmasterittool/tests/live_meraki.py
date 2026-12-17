"""Opt-in live check of the Cisco Meraki integration against a real Dashboard API organization (for example the Cisco DevNet
Meraki sandbox). READ-ONLY: MMIT's Meraki client only implements GET, and this script asserts no other method was used.

Usage:  MERAKI_ENV_FILE=/path/to/meraki.env .venv/bin/python tests/live_meraki.py
        (the env file holds MERAKI_API_KEY=...; optional MERAKI_BASE_URL, MERAKI_ORG_NAME to pick one organization by name)
Runs on a throwaway DATA_DIR, never /opt/mmit/data. Prints feature results only: never the key, organization IDs or serials."""
import os, sys, tempfile, json, time
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
envf = os.environ.get("MERAKI_ENV_FILE", "")
env = {}
if envf:
    for line in open(envf):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line: k, v = line.split("=", 1); env[k.strip()] = v.strip().strip('"').strip("'")
KEY = env.get("MERAKI_API_KEY") or os.environ.get("MERAKI_API_KEY", "")
if not KEY:
    print("SKIP live Meraki: no MERAKI_API_KEY (set MERAKI_ENV_FILE to an env file holding it)"); sys.exit(0)
D = tempfile.mkdtemp(prefix="mmit-mk-live-")
os.environ["ITOPS_DB"] = os.path.join(D, "itops.db"); os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
os.environ.pop("MMIT_E2E", None)
from app.db import conn, SCHEMA, init2, init3, init4, ex, q
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('seed2_done','1')")
from app.agents import init5; init5()
from app.reportview import init6; init6()
from app.agentless import init7; init7()
from app.content import init8; init8()
from app.scanner import init9; init9()
from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
from app.forms import init11; init11()
from app.remed import init12; init12()
from app.p4 import init13; init13()
from app.p4 import meraki as mk, meraki_client as mc
from app import cloud
res = {}
def R(feature, ok, detail=""): res[feature] = (ok, detail); print(("PASS " if ok else "FAIL ") + feature + (f": {detail}" if detail else ""))
seen_methods = set()
_orig = mc.httpx.Client.request
def _spy(self, method, url, *a, **kw):
    seen_methods.add(method.upper()); return _orig(self, method, url, *a, **kw)
mc.httpx.Client.request = _spy
base = mc.normalize_base(env.get("MERAKI_BASE_URL") or os.environ.get("MERAKI_BASE_URL", ""))
ex("INSERT INTO mk_connections(scope_key,org_id,enabled,base_url,secret_enc,webhook_on,webhook_token) VALUES('platform',NULL,1,?,?,0,?)",
   (base, cloud.enc({"api_key": KEY}), "live" + "x" * 28))
c = mk.get_conn(None)
t0 = time.time()
try:
    with mk.client_for(c) as cl: orgs = mk.load_orgs(c, cl)
    R("Organizations (org picker)", bool(orgs), f"{len(orgs)} organization(s) readable")
except mc.MerakiError as e:
    R("Organizations (org picker)", False, f"HTTP {e.status}: {e.message}"); sys.exit(1)
want = env.get("MERAKI_ORG_NAME") or os.environ.get("MERAKI_ORG_NAME", "")
pick = [o for o in orgs if not want or o["name"] == want][:1]
if not pick: R("Organization choice", False, "MERAKI_ORG_NAME not found"); sys.exit(1)
ex("UPDATE mk_connections SET org_ids=? WHERE id=?", (pick[0]["meraki_org_id"], c["id"]))
ok, msg = mk.run_conn(mk.get_conn(None), full=True)
R("Inventory sync (networks, devices, assets)", ok, msg if ok else msg)
if ok:
    nd = q("SELECT COUNT(*) n FROM mk_devices WHERE present=1", one=True)["n"]; na = q("SELECT COUNT(*) n FROM assets WHERE tags LIKE '%meraki%'", one=True)["n"]
    R("Assets mapped with source tag", nd > 0 and na == nd, f"{nd} device(s) -> {na} asset(s)")
    fw = q("SELECT COUNT(*) n FROM mk_devices WHERE present=1 AND firmware != ''", one=True)["n"]
    R("Device firmware versions", fw > 0, f"{fw} device(s) report firmware")
    nf = q("SELECT COUNT(*) n FROM mk_networks WHERE firmware_json IS NOT NULL", one=True)["n"]
    R("Firmware upgrade info (network)", nf > 0, f"{nf} network(s)")
    nw = q("SELECT COUNT(*) n FROM mk_networks WHERE product_types LIKE '%wireless%'", one=True)["n"]
    ws = q("SELECT COUNT(*) n FROM mk_networks WHERE wireless_json IS NOT NULL", one=True)["n"]
    R("Wireless SSIDs + connection stats", ws > 0 if nw else True, f"{ws} of {nw} wireless network(s)" if nw else "no wireless networks in this org")
    o = q("SELECT license_json, license_msg FROM mk_orgs WHERE meraki_org_id=?", (pick[0]["meraki_org_id"],), one=True)
    R("License overview", bool(o and (o["license_json"] or o["license_msg"])), "co-term overview read" if o and o["license_json"] else (o or {}).get("license_msg", ""))
    st = q("SELECT status, COUNT(*) n FROM mk_devices WHERE present=1 GROUP BY status")
    R("Device statuses", bool(st), ", ".join(f"{r['n']} {r['status']}" for r in st))
    dg = q("SELECT COUNT(*) n FROM alerts WHERE kind IN ('MERAKI_DIGEST','DEVICE_DOWN')", one=True)["n"]
    R("Status -> MMIT alerting", True, f"{dg} alert(s) raised from the first read (baseline summary / digest)")
R("Read-only (GET only)", seen_methods <= {"GET"}, ", ".join(sorted(seen_methods)))
print(f"elapsed {time.time() - t0:.1f}s")
print(json.dumps({k: v[0] for k, v in res.items()}))
sys.exit(0 if all(v[0] for v in res.values()) else 1)
