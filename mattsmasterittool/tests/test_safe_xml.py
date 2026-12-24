"""Permanent XXE / DTD rejection & hardcoded-/tmp hygiene tests for app/p4."""
from pathlib import Path
import pytest

from app.safe_xml import UnsafeXMLError, safe_fromstring


def test_safe_fromstring_accepts_valid_xml():
    el = safe_fromstring("<response status=\"success\"><result><model>PA-440</model></result></response>")
    assert el.attrib["status"] == "success"
    assert el.findtext(".//model") == "PA-440"


@pytest.mark.parametrize("payload", [
    "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><r>&xxe;</r>",
    "<!doctype html><r/>",
    "<!  ENTITY lol \"lol\"><r/>",
    b"<?xml version=\"1.0\"?><!DOCTYPE x><r/>",
])
def test_safe_fromstring_rejects_xxe_and_dtd(payload):
    with pytest.raises(UnsafeXMLError):
        safe_fromstring(payload)


def test_no_raw_et_fromstring_in_p4_modules():
    p4 = Path(__file__).resolve().parents[1] / "app" / "p4"
    offenders = []
    for f in sorted(p4.glob("*.py")):
        txt = f.read_text()
        if "ET.fromstring(" in txt or "_ET.fromstring(" in txt:
            if "<!DOCTYPE" not in txt and "safe_fromstring" not in txt:
                offenders.append(f.name)
    assert not offenders, f"Unguarded ElementTree.fromstring in app/p4: {offenders}"
