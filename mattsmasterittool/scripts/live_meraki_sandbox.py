"""Opt-in LIVE read-only check of the Cisco Meraki connector against a Meraki organization (for example a Cisco DevNet
Meraki sandbox reservation). Not part of the offline unit test suite. Every result is labeled 'sandbox' and is not
real-hardware testing.

Run:  MMIT_LIVE_SANDBOX=1 MERAKI_API_KEY=... [MERAKI_BASE_URL=https://api.meraki.com/api/v1] [MERAKI_ORG_NAME=...] \
        PYTHONPATH=. python scripts/live_meraki_sandbox.py
The API key comes from the environment and is never printed. Uses a throwaway temp DB, removed at the end.
Only GET requests are sent to Meraki (MMIT's Meraki client implements GET only; the methods used are recorded and checked).
Prints counts only: never the key, organization IDs, names or serials."""
import os, sys, tempfile, shutil
if os.environ.get("MMIT_LIVE_SANDBOX") != "1":
    print("SKIP live sandbox check: set MMIT_LIVE_SANDBOX=1 to run it"); sys.exit(0)
KEY = os.environ.get("MERAKI_API_KEY", "")
if not KEY:
    print("SKIP live sandbox check: set MERAKI_API_KEY (and optionally MERAKI_BASE_URL / MERAKI_ORG_NAME)"); sys.exit(0)
D = tempfile.mkdtemp(prefix="mmit-meraki-live-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
os.environ.pop("MMIT_E2E", None)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
rc = 0
try:
    from fastapi.testclient import TestClient
    from app.main import app
    _tc = TestClient(app); _tc.__enter__()  # startup creates the schema
    from app.db import ex, q
    from app import cloud
    from app.p4 import meraki as mk, meraki_client as mc
    seen = set()
    _orig = mc.httpx.Client.request
    def _spy(self, method, url, *a, **kw):
        seen.add(str(method).upper()); return _orig(self, method, url, *a, **kw)
    mc.httpx.Client.request = _spy
    base = mc.normalize_base(os.environ.get("MERAKI_BASE_URL", ""))
    ex("INSERT INTO mk_connections(scope_key,org_id,enabled,base_url,secret_enc,webhook_on,webhook_token) VALUES('platform',NULL,1,?,?,0,?)",
       (base, cloud.enc({"api_key": KEY}), "livecheck" + "x" * 24))
    c = mk.get_conn(None)
    try:
        with mk.client_for(c) as cl: orgs = mk.load_orgs(c, cl)
    except mc.MerakiError as e:
        print(f"sandbox meraki: test connection FAILED: HTTP {e.status}: {e.message}"); sys.exit(1)
    print(f"sandbox meraki: test connection OK: the key can read {len(orgs)} organization(s)")
    want = os.environ.get("MERAKI_ORG_NAME", "")
    pick = [o for o in orgs if not want or o["name"] == want]
    if not pick:
        print("sandbox meraki: MERAKI_ORG_NAME not found among the key's organizations"); sys.exit(1)
    ex("UPDATE mk_connections SET org_ids=? WHERE id=?", (",".join(o["meraki_org_id"] for o in pick), c["id"]))
    ok, msg = mk.run_conn(mk.get_conn(None), full=True)
    nd = q("SELECT COUNT(*) n FROM mk_devices WHERE present=1", one=True)["n"]
    na = q("SELECT COUNT(*) n FROM assets WHERE tags LIKE '%meraki%'", one=True)["n"]
    nn = q("SELECT COUNT(*) n FROM mk_networks", one=True)["n"]
    print(f"sandbox meraki: sync {'OK' if ok else 'FAILED'}: {len(pick)} organization(s) selected, {nn} network(s), {nd} device(s) -> {na} asset(s)")
    ids1 = sorted(r["id"] for r in q("SELECT id FROM assets WHERE tags LIKE '%meraki%'"))
    ok2, msg2 = mk.run_conn(mk.get_conn(None), full=True)
    ids2 = sorted(r["id"] for r in q("SELECT id FROM assets WHERE tags LIKE '%meraki%'"))
    print(f"sandbox meraki: re-sync {'OK' if ok2 else 'FAILED'}: assets before {len(ids1)}, after {len(ids2)}, same asset ids: {ids1 == ids2}")
    st = q("SELECT COALESCE(status,'unknown') s, COUNT(*) n FROM mk_devices WHERE present=1 GROUP BY s ORDER BY s")
    print("sandbox meraki: device status " + (", ".join(f"{r['n']} {r['s']}" for r in st) or "none"))
    print(f"sandbox meraki: HTTP methods used: {', '.join(sorted(seen)) or 'none'} (GET only: {seen <= {'GET'}})")
    print(f"sandbox meraki: summary orgs={len(orgs)} selected={len(pick)} networks={nn} devices={nd} assets={na} "
          f"resync_idempotent={ids1 == ids2 and len(ids1) == na} get_only={seen <= {'GET'}}")
    rc = 0 if ok and ok2 and ids1 == ids2 and seen <= {"GET"} else 1
finally:
    shutil.rmtree(D, ignore_errors=True)
sys.exit(rc)
