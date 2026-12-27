"""Tests for v2690 Firewall Suites FWV159A-FWV159D."""
from app.p4 import (
    fw_enterprise_logstash_5044_fluentd_24224_cribl_4200_logpipe_fw_auditor as FWV159A,
    fw_enterprise_terraform_8800_awx_8043_saltstack_4505_cfgmgmt_fw_auditor as FWV159B,
    fw_enterprise_s7comm_102_profinet_34962_cip_44818_coap_plc_fw_auditor as FWV159C,
    fw_enterprise_ontap_11104_flasharray_onefs_8080_ceph_6789_storage_fw_auditor as FWV159D,
)

def test_fwv159a_bad_vs_good():
    bad = FWV159A.evaluate_config('set rulebase security rules beats-any from untrust to log-zone source any destination 198.51.100.60 service tcp-5044 action allow\nset rulebase security rules fluentd-open from user-vlan to log-zone source any destination 198.51.100.61 service tcp-24224 action allow\nset rulebase security rules cribl-ui-open from any to log-zone source any destination 198.51.100.62 service tcp-9000 action allow\nset rulebase security rules log-egress-any from log-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV159A.evaluate_config('set rulebase security rules beats-mtls from app-zone to log-zone source 203.0.113.10/32 destination 198.51.100.60/32 service tcp-5044-mtls action allow log-end yes\nset rulebase security rules cribl-oob from oob-mgmt to log-zone source 203.0.113.200/32 destination 198.51.100.62/32 service tcp-4200-tls action allow log-end yes\nset rulebase security rules deny-log-egress from log-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv159b_bad_vs_good():
    bad = FWV159B.evaluate_config('set rulebase security rules salt-wan from untrust to cfgmgmt-zone source any destination 198.51.100.70 service tcp-4505 action allow\nset rulebase security rules tfe-admin-open from user-vlan to cfgmgmt-zone source any destination 198.51.100.71 service tcp-8800 action allow\nset rulebase security rules awx-open from any to cfgmgmt-zone source any destination 198.51.100.72 service tcp-8043 action allow\nset rulebase security rules cfgmgmt-egress from cfgmgmt-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV159B.evaluate_config('set rulebase security rules salt-minions from server-zone to cfgmgmt-zone source 203.0.113.0/28 destination 198.51.100.70/32 service tcp-4505-4506 action allow log-end yes\nset rulebase security rules tfe-oob from oob-mgmt to cfgmgmt-zone source 203.0.113.200/32 destination 198.51.100.71/32 service tcp-8800-tls action allow log-end yes\nset rulebase security rules deny-cfgmgmt-egress from cfgmgmt-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv159c_bad_vs_good():
    bad = FWV159C.evaluate_config('set rulebase security rules s7-from-it from corp-it to ot-plc-zone source any destination 198.51.100.80 service tcp-102 action allow\nset rulebase security rules cip-open from any to ot-plc-zone source any destination 198.51.100.81 service tcp-44818 action allow\nset rulebase security rules profinet-it from corp-it to ot-plc-zone source any destination 198.51.100.82 service tcp-34962 action allow\nset rulebase security rules plc-to-wan from ot-plc-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV159C.evaluate_config('set rulebase security rules s7-ews-ot from ot-ews-zone to ot-plc-zone source 203.0.113.80/32 destination 198.51.100.80/32 service tcp-102 action allow log-end yes\nset rulebase security rules coaps-dtls from ot-dmz to ot-plc-zone source 203.0.113.85/32 destination 198.51.100.83/32 service udp-5684-dtls action allow log-end yes\nset rulebase security rules deny-plc-wan from ot-plc-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv159d_bad_vs_good():
    bad = FWV159D.evaluate_config('set rulebase security rules snapmirror-any from any to storage-mgmt source any destination 198.51.100.90 service tcp-11104 action allow\nset rulebase security rules onefs-open from user-vlan to storage-mgmt source any destination 198.51.100.91 service tcp-8080 action allow\nset rulebase security rules ceph-mon-open from untrust to storage-mgmt source any destination 198.51.100.92 service tcp-6789 action allow\nset rulebase security rules storage-egress from storage-mgmt to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV159D.evaluate_config('set rulebase security rules snapmirror-peer from dr-storage to storage-mgmt source 203.0.113.90/32 destination 198.51.100.90/32 service tcp-11104-tls action allow log-end yes\nset rulebase security rules onefs-oob from oob-mgmt to storage-mgmt source 203.0.113.200/32 destination 198.51.100.91/32 service tcp-8080-tls action allow log-end yes\nset rulebase security rules deny-storage-egress from storage-mgmt to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"
