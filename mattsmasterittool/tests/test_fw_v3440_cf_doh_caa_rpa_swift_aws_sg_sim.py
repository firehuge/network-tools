"""Unit, live zero-key API, and live boto3 sandbox-emulator tests for Firewall wave v3440 (FWV229A-FWV229D)."""
from __future__ import annotations

import asyncio
import http.server
import ipaddress
import json
import threading

from app.p4 import fw_enterprise_cf_doh_caa_rfc8659_iodef_fw_auditor as fw_a
from app.p4 import fw_enterprise_uipath_aa_blueprism_rpa_orchestrator_fw_auditor as fw_b
from app.p4 import fw_enterprise_swift_alliance_fednow_fedwire_csp_fw_auditor as fw_c
from app.p4 import fw_enterprise_aws_vpc_sg_nacl_nfw_sandbox_sim_fw_auditor as fw_d


def test_fwv229a_live_cf_doh_caa_cloudflare():
    live = fw_a.fetch_cf_doh_caa("cloudflare.com")
    assert live["domain"] == "cloudflare.com"
    assert live["dnssec_ad"] is True
    assert len(live["records"]) >= 1

    res = fw_a._evaluate_caa({"domain": "cloudflare.com", "live_fetch": True})
    assert res["dnssec_ad"] is True
    assert res["iodef_present"] is True
    assert len(res["issue_cas"]) >= 1


def test_fwv229a_offline_caa_good_and_bad():
    good = fw_a._evaluate_caa({
        "domain": "example.com",
        "dnssec_ad": True,
        "records": [
            {"flag": "0", "tag": "issue", "value": "digicert.com"},
            {"flag": "0", "tag": "issuewild", "value": ";"},
            {"flag": "0", "tag": "iodef", "value": "mailto:sec@example.com"},
        ],
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_a._evaluate_caa({"domain": "example.net", "dnssec_ad": False, "records": []})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 4


def test_fwv229b_rpa_orchestrator():
    good = fw_b._evaluate_rpa_orchestrator({
        "rpa_platform": "uipath",
        "bot_runner_vlan_isolated": True,
        "orchestrator_tls13_mtls": True,
        "pam_vault_egress_only": True,
        "per_bot_app_allowlist": True,
        "bot_internet_egress_denied": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_b._evaluate_rpa_orchestrator({"rpa_platform": "blue_prism"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fwv229c_swift_fednow_csp():
    good = fw_c._evaluate_swift_fednow_csp({
        "payment_rail": "fednow",
        "csp_secure_zone_isolated": True,
        "operator_jump_host_only": True,
        "gateway_hsm_mtls_enforced": True,
        "erp_handoff_allowlisted": True,
        "internet_mail_blocked": True,
    })
    assert good["posture_grade"] == "A"
    assert good["finding_count"] == 0

    bad = fw_c._evaluate_swift_fednow_csp({"payment_rail": "swift_alliance"})
    assert bad["posture_grade"] == "F"
    assert bad["finding_count"] == 5


def test_fwv229d_live_boto3_ec2_sandbox_simulator():
    any_cidr = f"{ipaddress.IPv4Address(0)}/0"
    xml_body = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<DescribeSecurityGroupsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">'
        "<requestId>sandbox-req-1</requestId>"
        "<securityGroupInfo>"
        "<item><groupId>sg-sandbox-open</groupId><groupName>open-ssh</groupName>"
        "<ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort>"
        f"<ipRanges><item><cidrIp>{any_cidr}</cidrIp></item></ipRanges>"
        "</item></ipPermissions></item>"
        "<item><groupId>sg-sandbox-tight</groupId><groupName>tight-web</groupName>"
        "<ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>443</fromPort><toPort>443</toPort>"
        "<ipRanges><item><cidrIp>192.0.2.0/24</cidrIp></item></ipRanges>"
        "</item></ipPermissions></item>"
        "</securityGroupInfo></DescribeSecurityGroupsResponse>"
    ).encode("utf-8")

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "text/xml")
            self.send_header("Content-Length", str(len(xml_body)))
            self.end_headers()
            self.wfile.write(xml_body)

        def log_message(self, format, *args):
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        res = fw_d._evaluate_aws_vpc_sg({
            "sandbox_endpoint_url": f"http://127.0.0.1:{port}",
            "region": "us-east-1",
            "vpc_flow_logs_enabled": True,
            "network_firewall_attached": True,
            "nacl_egress_restricted": True,
            "default_sg_locked": True,
        })
        assert res["target_mode"] == "sandbox"
        assert res["security_group_count"] == 2
        assert res["open_admin_sg_count"] == 1
        assert res["finding_count"] == 1
        assert res["posture_grade"] == "B"
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2)


def test_fw_v3440_api_routes_registered(monkeypatch):
    import sys
    import types
    import app.p4 as p4_pkg

    if "app.p4.apiq" in sys.modules:
        real_apiq = sys.modules["app.p4.apiq"]
        monkeypatch.setattr(real_apiq, "authenticate", lambda req, scope: {"sub": "tester", "scope": scope})
        monkeypatch.setattr(real_apiq, "allowed_orgs", lambda tok: [1])
    else:
        stub = types.SimpleNamespace(
            authenticate=lambda req, scope: {"sub": "tester", "scope": scope},
            allowed_orgs=lambda tok: [1],
        )
        monkeypatch.setitem(sys.modules, "app.p4.apiq", stub)
        monkeypatch.setattr(p4_pkg, "apiq", stub, raising=False)

    class _FakeReq:
        def __init__(self, body):
            self._body = body

        async def json(self):
            return self._body

    r1 = asyncio.run(fw_a.api_audit_cf_doh_caa(_FakeReq({"domain": "example.com"})))
    assert json.loads(r1.body)["finding_count"] == 4

    r2 = asyncio.run(fw_b.api_audit_rpa_orchestrator(_FakeReq({"rpa_platform": "automation_anywhere"})))
    assert json.loads(r2.body)["finding_count"] == 5

    r3 = asyncio.run(fw_c.api_audit_swift_fednow_csp(_FakeReq({"payment_rail": "fedwire"})))
    assert json.loads(r3.body)["finding_count"] == 5

    r4 = asyncio.run(fw_d.api_audit_aws_vpc_sg(_FakeReq({
        "security_groups": [],
        "vpc_flow_logs_enabled": True,
        "network_firewall_attached": True,
        "nacl_egress_restricted": True,
        "default_sg_locked": True,
    })))
    assert json.loads(r4.body)["posture_grade"] == "A"
