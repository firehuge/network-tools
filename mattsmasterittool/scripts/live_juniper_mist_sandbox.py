"""Opt-in LIVE read-only check of the Juniper Mist connector against a Mist org (for example a free trial org).
Not part of the offline unit test suite. Every result is labeled 'sandbox' and is not real-hardware testing.

Run:  MMIT_LIVE_SANDBOX=1 MIST_API_TOKEN=... [MIST_BASE_URL=https://api.mist.com] [MIST_ORG_ID=...] [MIST_VERIFY_TLS=0] \
        PYTHONPATH=. python scripts/live_juniper_mist_sandbox.py
The token comes from the environment and is never printed. Uses a throwaway temp DB. Only GET requests are sent to Mist."""
import os, sys, tempfile
if os.environ.get("MMIT_LIVE_SANDBOX") != "1":
    print("SKIP live sandbox check: set MMIT_LIVE_SANDBOX=1 to run it"); sys.exit(0)
if not os.environ.get("MIST_API_TOKEN"):
    print("SKIP live sandbox check: set MIST_API_TOKEN (and optionally MIST_BASE_URL / MIST_ORG_ID)"); sys.exit(0)
D = tempfile.mkdtemp(prefix="mmit-mist-live-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import shutil
try:
    from fastapi.testclient import TestClient
    from app.main import app
    _tc = TestClient(app); _tc.__enter__()  # startup creates the schema
    from app.db import ex, q
    from app import cloud
    from app.p4 import juniper_mist as jm, certmon as cm
    base = jm.cd.normalize_base(os.environ.get("MIST_BASE_URL") or "https://api.mist.com")
    ex("INSERT INTO mist_connections(scope_key,org_id,enabled,region,base_url,mist_org_id,secret_enc,verify_tls) VALUES('platform',NULL,1,'custom',?,?,?,?)",
       (base, (os.environ.get("MIST_ORG_ID") or "").strip() or None, cloud.enc({"token": os.environ["MIST_API_TOKEN"]}),
        0 if os.environ.get("MIST_VERIFY_TLS") == "0" else 1))
    c = jm.get_conn(None)
    okc, msg = jm.test_connection(c)
    print(f"sandbox mist: test connection {'OK' if okc else 'FAILED'}: {msg}")
    okc, msg, cnt = jm.sync(c)
    print(f"sandbox mist: sync {'OK' if okc else 'FAILED'}: {msg}; counts {cnt}")
    for a in q("SELECT d.name, d.serial, d.present, a.type, a.vendor, a.model, a.os_version, a.site, a.status FROM mist_devices d JOIN assets a ON a.id=d.asset_id WHERE d.conn_id=? ORDER BY d.name", (c["id"],)):
        print("sandbox mist: asset", dict(a))
    n1 = q("SELECT COUNT(*) n FROM assets", one=True)["n"]
    jm.sync(jm.get_conn(None))
    print(f"sandbox mist: re-sync assets before {n1}, after {q('SELECT COUNT(*) n FROM assets', one=True)['n']}")
    print("sandbox mist: summary", jm.get_conn(None)["summary"])
    items = [i for i in cm.expiring_items() if str(i["name"]).startswith("Mist ")]
    for i in items: print("sandbox mist: expiring-soon item", {k: i.get(k) for k in ("name", "expires", "days", "status")})
    print(f"sandbox mist: {len(items)} Mist certificate(s) in Expiring soon")
finally:
    shutil.rmtree(D, ignore_errors=True)
