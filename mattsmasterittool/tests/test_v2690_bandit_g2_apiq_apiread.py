import os
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_apiq_and_apiread_bandit_zero_med_high():
    bandit = Path("/workspace/b84-work/scanvenv/bin/bandit")
    if not bandit.exists():
        return
    targets = [
        str(REPO_ROOT / "app" / "p4" / "apiq.py"),
        str(REPO_ROOT / "app" / "p4" / "apiread.py"),
    ]
    res = subprocess.run([str(bandit), "-q", "-ll", *targets], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stdout + res.stderr
    for t in targets:
        assert "# nosec" not in Path(t).read_text()


def test_asset_sql_args_executes_cleanly(tmp_path):
    os.environ["ITOPS_DB"] = str(tmp_path / "t.db")
    os.environ["DATA_DIR"] = str(tmp_path)
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    os.environ["ITOPS_P4"] = "0"
    import app.db as db
    import app.main  # noqa: F401
    from app.p4 import apiq

    db.init()
    apiq.migrate()
    sql, args = apiq._asset_sql_args({1, 2})
    rows = db.q(sql, args)
    assert isinstance(rows, list)
