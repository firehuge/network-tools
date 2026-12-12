"""Unit test: the IKEv2 post-quantum check (CIS 1.7.1) reads the real PAN-OS nodes (pq-ppk / pq-kem). Usage: python3 tests/test_pan_pq.py"""
import sys, os; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.compliance import cischecks as c

GW = ('<?xml version="1.0"?><config version="12.1.0" detail-version="12.1.9"><devices><entry name="localhost.localdomain">'
      '<network><ike><gateway>{}</gateway></ike></network></entry></devices></config>')


def _gw(name, inner):
    return f'<entry name="{name}"><protocol><version>ikev2</version><ikev2>{inner}</ikev2></protocol></entry>'


def test_kem_and_ppk_count_as_pq_and_version_is_detailed():
    p = c.Pan(GW.format(_gw("GW-KEM", "<pq-kem><enable>yes</enable></pq-kem>") + _gw("GW-PPK", "<pq-ppk><enabled>yes</enabled></pq-ppk>")))
    assert p.version == "12.1.9"
    o = c.pan_pq(p)
    assert o.result == c.MATCH, o


def test_gateway_without_pq_is_mismatch():
    o = c.pan_pq(c.Pan(GW.format(_gw("GW-KEM", "<pq-kem><enable>yes</enable></pq-kem>") + _gw("GW-PLAIN", ""))))
    assert o.result == c.MISMATCH and any("GW-PLAIN" in l for l in o.lines)


if __name__ == "__main__":
    test_kem_and_ppk_count_as_pq_and_version_is_detailed(); print("PASS pq-kem and pq-ppk count as PQ; detail-version used")
    test_gateway_without_pq_is_mismatch(); print("PASS gateway without PQ flagged")
    print("ALL PAN PQ PASS")
