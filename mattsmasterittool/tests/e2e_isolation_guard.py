"""Prove the live-data guard refuses /opt/mmit/data (and siblings). No server required.
Usage: python tests/e2e_isolation_guard.py [ignored-base]
"""
import os, sys, subprocess, tempfile

def ok(m): print("PASS", m)

def run_guard(env):
    return subprocess.run(
        [sys.executable, "-c",
         "import os,sys; sys.path.insert(0,'.'); from tests.isolation import require_isolated; require_isolated(); print('REACHED')"],
        env=env, capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), ".."),
    )

base = dict(os.environ)
base["PYTHONPATH"] = os.path.join(os.path.dirname(__file__), "..")
# 1) live path must trip
env = dict(base, MMIT_E2E="1", E2E_DB="/opt/mmit/data/itops.db", ITOPS_DB="/opt/mmit/data/itops.db",
           MMIT_TEST_DIR="/opt/mmit/data")
r = run_guard(env)
assert r.returncode != 0 and "REACHED" not in r.stdout + r.stderr
assert "isolation" in (r.stderr + r.stdout).lower() or "live" in (r.stderr + r.stdout).lower() or "refuse" in (r.stderr + r.stdout).lower()
ok("guard refuses E2E_DB under /opt/mmit/data")

# 2) sibling under /opt/mmit/data (the exact failure mode from the polluted sweep) must trip
env2 = dict(base, MMIT_E2E="1", E2E_DB="/opt/mmit/data/itops_e2e.db", ITOPS_DB="/opt/mmit/data/itops_e2e.db",
            MMIT_TEST_DIR="/opt/mmit/data")
r2 = run_guard(env2)
assert r2.returncode != 0 and "REACHED" not in r2.stdout + r2.stderr
ok("guard refuses sibling DB under /opt/mmit/data (itops_e2e.db)")

# 3) missing E2E_DB trips
env3 = dict(base, MMIT_E2E="1")
env3.pop("E2E_DB", None); env3.pop("ITOPS_DB", None); env3.pop("MMIT_TEST_DIR", None)
r3 = run_guard(env3)
assert r3.returncode != 0
ok("guard refuses when E2E_DB/ITOPS_DB unset under MMIT_E2E")

# 4) isolated temp path is allowed
td = tempfile.mkdtemp(prefix="mmit-iso-")
db = os.path.join(td, "itops.db")
open(db, "wb").write(b"")
env4 = dict(base, MMIT_E2E="1", E2E_DB=db, ITOPS_DB=db, MMIT_TEST_DIR=td)
r4 = run_guard(env4)
assert r4.returncode == 0 and "REACHED" in r4.stdout, (r4.returncode, r4.stdout, r4.stderr)
ok("guard allows isolated temp DATA_DIR")

# 5) app.db import under MMIT_E2E with live path must trip
r5 = subprocess.run(
    [sys.executable, "-c",
     "import os,sys; os.environ['MMIT_E2E']='1'; os.environ['ITOPS_DB']='/opt/mmit/data/itops.db'; "
     "sys.path.insert(0,'.'); import app.db"],
    env=dict(base, MMIT_E2E="1", ITOPS_DB="/opt/mmit/data/itops.db"),
    capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), ".."),
)
assert r5.returncode != 0
ok("app.db import refuses live ITOPS_DB when MMIT_E2E=1")

print("ALL ISOLATION GUARD PASS")
