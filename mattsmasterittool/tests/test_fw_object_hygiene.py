"""Unit tests for Multi-Vendor Unused, Duplicate & Broad Firewall Object Hygiene Auditor."""
from app.p4 import fw_object_hygiene as O


def test_object_hygiene_unused_duplicates_and_broad():
    cfg = """
set address WEB_SRV_1 ip-netmask 192.0.2.10/32
set address WEB_SRV_DUP ip-netmask 192.0.2.10/32
set address ORPHAN_HOST ip-netmask 198.51.100.55/32
set address ALL_WORLD ip-netmask 0.0.0.0/0
set rulebase security rules ALLOW_WEB source WEB_SRV_1 destination WEB_SRV_DUP action allow
"""
    res = O.audit_object_hygiene(cfg)
    assert res["vendor"] == "panos" and res["objects_declared"] == 4
    assert res["unused_count"] == 2
    assert any(u["name"] == "ORPHAN_HOST" and "delete address ORPHAN_HOST" in u["cleanup_cli"] for u in res["unused_objects"])
    assert len(res["duplicate_groups"]) == 1 and set(res["duplicate_groups"][0]["objects"]) == {"WEB_SRV_1", "WEB_SRV_DUP"}
    assert len(res["broad_objects"]) == 1 and res["broad_objects"][0]["name"] == "ALL_WORLD"
    md = O.render_object_hygiene_markdown(res)
    assert "ORPHAN_HOST" in md and "ALL_WORLD" in md
