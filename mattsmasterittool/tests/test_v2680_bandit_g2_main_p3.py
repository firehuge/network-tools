import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_main_p3_bandit_zero_med_high():
    bandit = Path("/workspace/b84-work/scanvenv/bin/bandit")
    if not bandit.exists():
        return
    res = subprocess.run(
        [str(bandit), "-q", "-ll", str(REPO_ROOT / "app" / "main_p3.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "# nosec" not in (REPO_ROOT / "app" / "main_p3.py").read_text()


def test_main_p3_static_sql_routes_load(tmp_path):
    os.environ["ITOPS_DB"] = str(tmp_path / "t.db")
    os.environ["DATA_DIR"] = str(tmp_path)
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    os.environ["ITOPS_P4"] = "0"
    import app.db as db
    db.init()
    import app.main as main_mod
    import app.main_p3 as p3

    assert main_mod.app is not None
    assert p3.finding_candidates("", set()) == []
    rows, done = p3.linked_findings("ticket", 999999)
    assert rows == [] and done is False
    rows_c, done_c = p3.linked_findings("change", 999999)
    assert rows_c == [] and done_c is False
    imp = p3.impact(999999, items={"asset": [], "circuit": [], "service": []})
    assert imp["n_assets"] == 0 and imp["emails"] == []
