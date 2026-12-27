"""Tests for v2780 Firewall Suites FWV166A-FWV166D (incl. live PeeringDB ASN helper)."""
import pytest
from app.p4 import (
    fw_enterprise_live_peeringdb_ebgp_maxprefix_ixp_fw_auditor as FWV166A,
    fw_enterprise_camunda_zeebe_26500_windmill_kestra_orch_fw_auditor as FWV166B,
    fw_enterprise_emqx_1883_hivemq_vernemq_mosquitto_mqtt_fw_auditor as FWV166C,
    fw_enterprise_meilisearch_7700_typesense_8108_vespa_search_fw_auditor as FWV166D,
)

def test_fwv166a_bad_vs_good_and_asn_validation():
    bad = FWV166A.evaluate_config(
        "prefix-list none\nmax-prefix unlimited\nfrom ixp-zone to edge service tcp-22 action allow\nbogon-filter disabled\n"
    )
    good = FWV166A.evaluate_config(
        "set rulebase security rules ixp-bgp from ixp-zone to edge source 203.0.113.10/32 service tcp-179 action allow log-end yes\n"
    )
    assert bad["finding_count"] >= 4 and bad["score"] < 30
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"
    with pytest.raises(ValueError):
        FWV166A.fetch_live_peeringdb_asn(0)

def test_fwv166b_bad_vs_good():
    bad = FWV166B.evaluate_config('set rulebase security rules zeebe-open from user-vlan to orch-zone source any destination 198.51.100.131 service tcp-26500 action allow\nset rulebase security rules kestra-wan from untrust to orch-zone source any destination 198.51.100.132 service kestra-8080 action allow\nset rulebase security rules worker-egress from orch-workers to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV166B.evaluate_config('set rulebase security rules zeebe-mtls from worker-zone to orch-zone source 203.0.113.131/32 destination 198.51.100.131/32 service tcp-26500-mtls profile-setting ips-strict action allow log-end yes\nset rulebase security rules deny-worker-wan from orch-workers to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv166c_bad_vs_good():
    bad = FWV166C.evaluate_config('set rulebase security rules mqtt-clear from untrust to mqtt-zone source any destination 198.51.100.141 service tcp-1883 action allow\nset rulebase security rules emqx-dash from user-vlan to mqtt-zone source any destination 198.51.100.141 service tcp-18083 action allow\nset rulebase security rules epmd-open from any to mqtt-zone source any destination 198.51.100.141 service tcp-4369 action allow\nset rulebase security rules mqtt-pivot from mqtt-zone to ot-zone source any destination any service any action allow\n')
    good = FWV166C.evaluate_config('set rulebase security rules mqtts-mtls from iot-zone to mqtt-zone source 203.0.113.0/26 destination 198.51.100.141/32 service tcp-8883-mtls action allow log-end yes\nset rulebase security rules deny-mqtt-clear from any to mqtt-zone source any destination any service tcp-1883 action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv166d_bad_vs_good():
    bad = FWV166D.evaluate_config('set rulebase security rules meili-wan from untrust to search-zone source any destination 198.51.100.151 service tcp-7700 action allow\nset rulebase security rules typesense-open from user-vlan to search-zone source any destination 198.51.100.152 service tcp-8107 action allow\nset rulebase security rules vespa-cfg from any to search-zone source any destination 198.51.100.153 service tcp-19071 action allow\nset rulebase security rules search-wan from search-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV166D.evaluate_config('set rulebase security rules meili-app from app-zone to search-zone source 203.0.113.151/32 destination 198.51.100.151/32 service tcp-7700-tls action allow log-end yes\nset rulebase security rules deny-search-wan from search-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"
