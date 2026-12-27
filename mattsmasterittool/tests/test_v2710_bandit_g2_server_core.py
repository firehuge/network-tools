import os
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

TARGETS = [
    "app/content.py",
    "app/p4/agent_telemetry.py",
    "app/p4/problems.py",
    "app/p4/monv2.py",
    "app/p4/patching.py",
    "app/p4/apiwrite.py",
]


def test_v2710_six_server_core_files_bandit_zero_med_high():
    bandit = Path("/workspace/b84-work/scanvenv/bin/bandit")
    if not bandit.exists():
        return
    paths = [str(REPO_ROOT / t) for t in TARGETS]
    res = subprocess.run([str(bandit), "-q", "-ll", *paths], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stdout + res.stderr
    for p in paths:
        assert "# nosec" not in Path(p).read_text()


def test_v2710_runtime_smoke(tmp_path):
    os.environ["ITOPS_DB"] = str(tmp_path / "t.db")
    os.environ["DATA_DIR"] = str(tmp_path)
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    os.environ["ITOPS_P4"] = "0"
    import app.db as db
    import app.main  # noqa: F401
    from app import content
    from app.p4 import monv2, problems

    db.init()
    problems.migrate()
    assert isinstance(content.score(999999), dict)
    assert isinstance(monv2._recent(999999, "cpu", 3), list)
