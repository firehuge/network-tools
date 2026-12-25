"""Unit tests for OT / ICS / SCADA Purdue-Model & IEC 62443-3-3 Firewall Auditor."""
import pytest
from app.p4 import fw_ot_ics_purdue as OT


def test_ot_purdue_hardened_and_bypassed():
    good = OT.audit_ot_ics_purdue(
        "set rulebase security rules ot-historian from idmz to scada application modbus action allow log-setting siem-ot\n"
        "set rulebase security rules ot-jump from corp to ot-dmz destination jump-host action allow\n"
        "set rulebase security rules interzone-default action deny log-setting siem-ot\n"
    )
    assert good["vendor"] == "panos"
    assert good["ot_purdue_score"] == 100
    assert good["ot_purdue_grade"] == "A"
    assert good["iec62443_ready"] is True

    bad = OT.audit_ot_ics_purdue(
        "config firewall policy\n"
        "set srcintf corp dstintf scada action accept\n"
        "set srcintf plc dstintf internet action accept\n"
    )
    assert bad["vendor"] == "fortigate"
    assert bad["iec62443_ready"] is False
    assert bad["ot_purdue_score"] == 0
    assert bad["ot_purdue_grade"] == "F"
    md = OT.render_ot_ics_purdue_markdown(bad)
    assert "IEC 62443-3-3" in md
    assert "it_ot_dmz_enforced" in md
    assert "no_ot_internet_egress" in md


def test_ot_empty_raises():
    with pytest.raises(ValueError):
        OT.audit_ot_ics_purdue("  ")
