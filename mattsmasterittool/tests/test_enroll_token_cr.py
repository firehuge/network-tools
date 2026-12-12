"""A token piped/pasted from Windows (trailing CR/LF) still enrolls; a wrong token is still refused (live lab find 2026-12-11)."""
import os, sys, tempfile
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db")); os.environ.setdefault("DATA_DIR", D)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app.main  # noqa: F401  (load the app first, as the server does; db.init seeds via main_p2)
from app import db; db.init() if hasattr(db, "init") else None
import app.main  # schema
from app import agents as ag, alerts
alerts.fire = lambda *a, **k: None
_, tok = ag.new_enrollment("crtest", "rhel", "test")
r, err = ag.enroll(tok + "\r\n", {"hostname": "fedora-cr-test", "platform": "rhel", "os": "Fedora Linux 45"}, "192.0.2.10")
assert r and not err, err
print("PASS token with trailing CR/LF enrolls")
r, err = ag.enroll(tok[:-2] + "xx", {"hostname": "x"}, "192.0.2.11")
assert not r and "invalid" in err
print("PASS wrong token refused")
print("ALL ENROLL TOKEN CR PASS")
from app.db import q, ex
aid = ex("INSERT INTO assets(name,type,ip,status) VALUES('DISCOVERED-ONLY','Server','192.0.2.20','unknown')")
_, tok2 = ag.new_enrollment("disc", "ubuntu", "test")
r, err = ag.enroll(tok2, {"hostname": "discovered-only", "platform": "ubuntu", "os": "Ubuntu 24.04.5 LTS · kernel 6.8.0"}, "192.0.2.20")
assert r and r["asset_id"] == aid, (r, err)
assert q("SELECT os_version FROM assets WHERE id=?", (aid,), one=True)["os_version"].startswith("Ubuntu 24.04"), "OS filled"
print("PASS enrolling onto a discovered-only asset fills its empty OS")
