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


def test_about_device_list_is_complete_and_alphabetical():
    from app.adapters import REGISTRY, kinds_for_ui
    ui = kinds_for_ui()
    assert set(ui) == set(REGISTRY)
    labels = [c.cap.label for k, c in ui.items() if k != "simulated"]
    assert labels == sorted(labels, key=str.casefold)
    assert {k for k in ui if k != "simulated"} == {k for k in REGISTRY if k != "simulated"}
    excluded = kinds_for_ui("simulated", "acr-self")
    assert "simulated" not in excluded and "acr-self" not in excluded
    assert list(excluded) == [k for k, _ in sorted(excluded.items(), key=lambda kv: kv[1].cap.label.casefold())]
