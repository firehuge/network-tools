"""Opt-in LIVE read-only check of the Cisco Catalyst Center and SD-WAN connectors against the Cisco DevNet always-on sandboxes.
Not part of the offline unit test suite. Every result is labeled 'sandbox' and is not real-hardware testing.

Run:  MMIT_LIVE_SANDBOX=1 DNAC_PASSWORD=... SDWAN_PASSWORD=... PYTHONPATH=. python scripts/live_cisco_dnac_sdwan_sandbox.py
Credentials come from the environment and are never printed. Uses a throwaway temp DB.
Read-only: the only POSTs are the two login calls. TLS verification is off here only because the sandbox Catalyst Center uses a
self-signed certificate and this test host lacks the issuer of the SD-WAN sandbox certificate."""
import os, sys, tempfile
if os.environ.get("MMIT_LIVE_SANDBOX") != "1":
    print("SKIP live sandbox check: set MMIT_LIVE_SANDBOX=1 to run it"); sys.exit(0)
D = tempfile.mkdtemp(prefix="mmit-cisco-live-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import shutil
from fastapi.testclient import TestClient
from app.main import app
_tc = TestClient(app); _tc.__enter__()  # startup creates the schema
from app.db import ex, q
from app import cloud
from app.p4 import cisco_dnac as cd, certmon as cm

def run(kind, base, user, pw):
    ex("INSERT INTO cisco_connections(kind,scope_key,org_id,enabled,base_url,username,secret_enc,verify_tls) VALUES(?,?,NULL,1,?,?,?,0)",
       (kind, "platform", base, user, cloud.enc({"password": pw})))
    c = cd.get_conn(kind, None)
    ok, msg = cd.test_connection(c)
    print(f"sandbox {kind}: test connection {'OK' if ok else 'FAILED'}: {msg}")
    ok, msg, cnt = cd.sync(c)
    print(f"sandbox {kind}: sync {'OK' if ok else 'FAILED'}: {msg}; counts {cnt}")
    for a in q("SELECT d.name, d.serial, d.present, a.type, a.vendor, a.model, a.os_version, a.ip, a.site, a.status, a.org_id FROM cisco_devices d JOIN assets a ON a.id=d.asset_id WHERE d.conn_id=? ORDER BY d.name", (c["id"],)):
        print(f"sandbox {kind}: asset", dict(a))
    n1 = q("SELECT COUNT(*) n FROM assets", one=True)["n"]
    cd.sync(c)
    print(f"sandbox {kind}: re-sync assets before {n1}, after {q('SELECT COUNT(*) n FROM assets', one=True)['n']}")
    print(f"sandbox {kind}: summary", cd.get_conn(kind, None)["summary"])

try:
    run("dnac", os.environ.get("DNAC_URL", "https://sandboxdnac.cisco.com"), os.environ.get("DNAC_USER", "devnetuser"), os.environ["DNAC_PASSWORD"])
    run("sdwan", os.environ.get("SDWAN_URL", "https://sandbox-sdwan-2.cisco.com"), os.environ.get("SDWAN_USER", "devnetuser"), os.environ["SDWAN_PASSWORD"])
    items = [i for i in cm.expiring_items() if str(i["name"]).startswith("SD-WAN certificate")]
    for i in items: print("sandbox sdwan: expiring-soon item", {k: i.get(k) for k in ("name", "aname", "expires", "days", "status", "org_id")})
    print(f"sandbox sdwan: {len(items)} SD-WAN certificate(s) in Expiring soon")
finally:
    shutil.rmtree(D, ignore_errors=True)
