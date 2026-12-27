"""v2770: GA Gate G2 Bandit Medium cleanup across 8 core Server/Platform files (13 -> 0, 0 #nosec)."""
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = [
    "app/keyvault.py",
    "app/listquery.py",
    "app/p4/repcatalog.py",
    "app/bizassets.py",
    "app/cloud.py",
    "app/db.py",
    "app/listview.py",
    "app/p4/records.py",
]


def test_v2770_bandit_zero_med_high_and_zero_nosec():
    bandit_bin = Path("/workspace/b84-work/scanvenv/bin/bandit")
    if bandit_bin.exists():
        proc = subprocess.run(
            [str(bandit_bin), "-q", "-ll", "-f", "json", *TARGETS],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        data = json.loads(proc.stdout or "{}")
        assert len(data.get("results") or []) == 0, f"Bandit findings: {data.get('results')}"
    for rel in TARGETS:
        src = (ROOT / rel).read_text()
        assert "# nosec" not in src and "#nosec" not in src, f"nosec found in {rel}"


def test_v2770_listquery_and_records_import_smoke():
    from app import bizassets, db, keyvault, listquery, listview
    from app.p4 import records, repcatalog

    assert callable(listquery.to_sql)
    assert callable(records.rec_history)
    assert callable(bizassets._rows)
    assert callable(db.ex)
    assert callable(keyvault.reencrypt_all)
    assert callable(listview._enum_cols)
    assert callable(repcatalog.api_schedules)
