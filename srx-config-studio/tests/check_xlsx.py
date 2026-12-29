#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check exported workbooks with openpyxl."""
import json
import sys
import zipfile

import openpyxl

with open(sys.argv[1], encoding="utf-8") as fh:
    checks = json.load(fh)

for c in checks:
    name = c["name"]
    with zipfile.ZipFile(c["file"]) as z:
        assert z.testzip() is None
        xml = "".join(z.read(n).decode("utf-8") for n in z.namelist())
    wb = openpyxl.load_workbook(c["file"])
    assert wb.sheetnames == ["Summary", "Security Rules", "NAT Rules", "Address Objects", "Applications"], wb.sheetnames

    sec = wb["Security Rules"]
    nat = wb["NAT Rules"]
    if c["security"]:
        assert sec.max_row == c["security"] + 1, (name, sec.max_row, c["security"])
    if c["nat"]:
        assert nat.max_row == c["nat"] + 1, (name, nat.max_row, c["nat"])

    for ws in wb.worksheets:
        if ws.title != "Summary":
            assert ws.freeze_panes == "A2", (name, ws.title)
            assert ws.auto_filter.ref, (name, ws.title)
        for row in ws.iter_rows():
            for cell in row:
                assert cell.data_type != "f", (name, ws.title, cell.coordinate, "formula")
                header = ws.title != "Summary" and cell.row == 1
                title = ws.title == "Summary" and cell.coordinate == "A1"
                if header or title:
                    assert cell.font.bold, (name, ws.title, cell.coordinate, "header must be bold")
                else:
                    # Regression: String.prototype.bold once made every plain data cell bold.
                    assert not cell.font.bold, (name, ws.title, cell.coordinate, "data cell must not be bold")
                if not title:
                    assert cell.alignment.wrap_text, (name, ws.title, cell.coordinate, "cell must wrap text")

    if name == "sample":
        for secret in ("FAKE-ROOT-HASH", "FAKE-USER-HASH", "FAKE-VPN-PRESHARED-KEY", "FAKE-SNMP-COMMUNITY"):
            assert secret not in xml, secret
        rows = {r[1]: r for r in sec.iter_rows(min_row=2, values_only=True)}
        assert rows["old-ftp"][9] == "Disabled"
        assert rows["trust-web"][9] == "Enabled"
        assert rows["trust-web"][2:4] == ("trust", "untrust")
        assert "192.0.2.0/25" in rows["trust-web"][4], rows["trust-web"]
        assert "tcp/443" in rows["trust-web"][6], rows["trust-web"]
        assert rows["global-deny-all"][2] == "Global"
        guest = rows["guest-internet"][6]
        assert "    WEB-APPS:" in guest and "        junos-https (tcp/443)" in guest, guest
    elif name == "edge":
        assert "FAKEHASHVALUE" not in xml and "FAKEPSK" not in xml
        assert sec.cell(2, 2).value == "=formula-name"
        assert sec.cell(2, 2).data_type == "s"
        assert len(sec.cell(2, 5).value) <= 32767
        assert "details not in this tool" in sec.cell(2, 7).value
        summary = " ".join(str(v) for r in wb["Summary"].iter_rows(values_only=True) for v in r if v)
        assert "Truncation" in summary
    elif name == "empty":
        assert "No security policies" in str(sec.cell(2, 2).value)
    elif name == "nested":
        source, dest, apps = [sec.cell(2, i).value for i in (5, 6, 7)]
        assert "loop" in dest, dest
        assert "192.0.2.1/32" in source, source
        assert "tcp/5000-5010" in apps and "udp/53" in apps, apps
    elif name == "edited":
        rows = list(sec.iter_rows(min_row=2, values_only=True))
        assert rows[0][1] == "trust-block-telnet"
        by = {r[1]: r for r in rows}
        assert by["trust-web"][9] == "Disabled"
        assert by["trust-to-hq"][10] == "Edited description"
    print("ok Excel", name, c["security"], "security rules,", c["nat"], "NAT rules")
