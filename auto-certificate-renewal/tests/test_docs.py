import re
from pathlib import Path

from app.adapters import REGISTRY

DOC = (Path(__file__).parent.parent / "docs" / "TESTING-STATUS.md").read_text()
WORD = {"live-verified": "Live-verified", "docs-only": "Theory / docs-only", "simulated": "Simulated", "inferred": "Inferred / untested"}


def test_every_adapter_is_listed_with_matching_status():
    rows = {m.group(1): m.group(2).strip() for m in re.finditer(r"^\| (\S+) \| ([^|]+) \|", DOC, re.M)}
    for kind, cls in REGISTRY.items():
        assert kind in rows, f"{kind} missing from docs/TESTING-STATUS.md"
        assert rows[kind] == WORD[cls.cap.status], f"{kind}: code says {cls.cap.status}, doc says {rows[kind]}"
