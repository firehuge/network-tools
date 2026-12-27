import json
import os
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_main_p2_bandit_zero_med_high_and_main_zero_b608():
    bandit = Path("/workspace/b84-work/scanvenv/bin/bandit")
    if not bandit.exists():
        return
    p2 = REPO_ROOT / "app" / "main_p2.py"
    res2 = subprocess.run([str(bandit), "-q", "-ll", str(p2)], capture_output=True, text=True, check=False)
    assert res2.returncode == 0, res2.stdout + res2.stderr
    assert "# nosec" not in p2.read_text()

    pm = REPO_ROOT / "app" / "main.py"
    resm = subprocess.run([str(bandit), "-q", "-ll", "-f", "json", str(pm)], capture_output=True, text=True, check=False)
    data = json.loads(resm.stdout)
    b608 = [r for r in data.get("results", []) if r.get("test_id") == "B608"]
    assert b608 == [], f"Unexpected B608 in main.py: {b608}"
    assert "# nosec" not in pm.read_text()


def test_main_and_main_p2_runtime_queries(tmp_path):
    os.environ["ITOPS_DB"] = str(tmp_path / "t.db")
    os.environ["DATA_DIR"] = str(tmp_path)
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    os.environ["ITOPS_P4"] = "0"
    import app.db as db
    import app.main as main_mod
    import app.main_p2 as p2_mod

    db.init()
    assert main_mod.app is not None
    users = main_mod._assignable_users({"username": "admin", "is_platform_admin": True})
    assert isinstance(users, list)
    cd = getattr(p2_mod, "cloud_summary")()
    assert "by_acct" in cd and "by_svc" in cd
