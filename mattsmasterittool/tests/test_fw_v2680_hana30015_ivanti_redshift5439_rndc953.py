"""Tests for v2680 Firewall Suites FWV158A-FWV158D."""
from app.p4 import (
    fw_enterprise_sap_hana_30015_db2_50000_teradata_1025_rdbms_fw_auditor as FWV158A,
    fw_enterprise_ivanti_pulse_globalprotect_edge_vpn_mgmt_fw_auditor as FWV158B,
    fw_enterprise_redshift_5439_snowflake_bigquery_databricks_dw_fw_auditor as FWV158C,
    fw_enterprise_bind9_rndc_953_powerdns_8081_unbound_8953_dns_cp_fw_auditor as FWV158D,
)

def test_fwv158a_bad_vs_good():
    bad = FWV158A.evaluate_config('set rulebase security rules allow-hana-any from untrust to db-tier source any destination 198.51.100.15 application any service tcp-30015 action allow\nset rulebase security rules allow-db2-drda from user-vlan to db-tier source any destination 198.51.100.16 service tcp-50000 action allow\nset rulebase security rules allow-teradata from any to db-tier source any destination 198.51.100.17 service tcp-1025 action allow\nset rulebase security rules db-egress-any from db-tier to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV158A.evaluate_config('set rulebase security rules hana-app-tls from sap-app-zone to db-tier source 203.0.113.10/32 destination 198.51.100.15/32 service tcp-30015-tls action allow log-end yes\nset rulebase security rules db2-tls-only from app-zone to db-tier source 203.0.113.20/32 destination 198.51.100.16/32 service tcp-50001-tls action allow log-end yes\nset rulebase security rules deny-db-egress from db-tier to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv158b_bad_vs_good():
    bad = FWV158B.evaluate_config('set rulebase security rules ivanti-admin-wan from untrust to vpn-dmz source any destination 198.51.100.30 service tcp-8443 action allow\nset rulebase security rules vpn-egress-any from vpn-dmz to untrust source 198.51.100.30 destination any service any action allow\nset rulebase security rules vpn-to-dc-any from vpn-dmz to corp-ad source 198.51.100.30 destination 203.0.113.5 service any action allow\nset rulebase security rules legacy-sslvpn from untrust to vpn-dmz source any destination 198.51.100.31 service tcp-443 action allow\n')
    good = FWV158B.evaluate_config('set rulebase security rules ivanti-admin-oob from oob-mgmt to vpn-dmz source 203.0.113.200/32 destination 198.51.100.30/32 service tcp-8443-tls action allow log-end yes\nset rulebase security rules block-edl-vpn from untrust to vpn-dmz source edl-threat-blocklist destination 198.51.100.31/32 service any action deny log-end yes\nset rulebase security rules deny-vpn-egress from vpn-dmz to untrust source 198.51.100.30/32 destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv158c_bad_vs_good():
    bad = FWV158C.evaluate_config('set rulebase security rules redshift-open from any to dw-zone source any destination 198.51.100.40 service tcp-5439 action allow\nset rulebase security rules snowflake-pub-any from dw-zone to untrust source 198.51.100.0/24 destination any service tcp-443 action allow\nset rulebase security rules etl-direct-inet from etl-zone to untrust source any destination any service any action allow\n')
    good = FWV158C.evaluate_config('set rulebase security rules redshift-etl-tls from etl-zone to dw-zone source 203.0.113.40/32 destination 198.51.100.40/32 service tcp-5439-tls action allow log-end yes\nset rulebase security rules snowflake-privatelink from dw-zone to privatelink-zone source 198.51.100.0/24 destination 203.0.113.50/32 service tcp-443-tls action allow log-end yes\nset rulebase security rules deny-dw-inet from dw-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv158d_bad_vs_good():
    bad = FWV158D.evaluate_config('set rulebase security rules rndc-wide from any to dns-zone source any destination 198.51.100.53 service tcp-953 action allow\nset rulebase security rules pdns-api-open from untrust to dns-zone source any destination 198.51.100.54 service tcp-8081 action allow\nset rulebase security rules unbound-ctl-open from user-vlan to dns-zone source any destination 198.51.100.55 service tcp-8953 action allow\nset rulebase security rules dns-egress-any from dns-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV158D.evaluate_config('set rulebase security rules rndc-bastion from oob-mgmt to dns-zone source 203.0.113.200/32 destination 198.51.100.53/32 service tcp-953 action allow log-end yes\nset rulebase security rules pdns-mtls-admin from oob-mgmt to dns-zone source 203.0.113.200/32 destination 198.51.100.54/32 service tcp-8081-tls action allow log-end yes\nset rulebase security rules deny-dns-egress from dns-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"
