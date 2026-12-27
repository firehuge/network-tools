"""v2790: Final Server/Compliance/DCIM/Scanner Bandit Medium sweep (7 -> 0, 0 #nosec)."""
import json
import subprocess
from pathlib import Path

import pytest

from app.ssh_exec import exec_validated_ssh

ROOT = Path(__file__).resolve().parent.parent
TARGETS = [
    "app/ssh_exec.py",
    "app/agentless.py",
    "app/compliance/collect.py",
    "app/p4/vulnscan.py",
    "app/scanner.py",
    "app/p4/dcimx.py",
]


def test_v2790_exec_validated_ssh_rejects_bad_input_and_inactive_transport():
    with pytest.raises(ValueError):
        exec_validated_ssh(None, "")
    with pytest.raises(ValueError):
        exec_validated_ssh(None, "uname -a\x00id")

    class _DeadClient:
        def get_transport(self):
            return None

    with pytest.raises(RuntimeError):
        exec_validated_ssh(_DeadClient(), "uname -a")


def test_v2790_bandit_zero_med_high_and_zero_nosec():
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
