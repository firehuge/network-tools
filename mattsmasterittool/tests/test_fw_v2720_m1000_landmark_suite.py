"""Tests for 1,000-Module Landmark v2720 Firewall Suites FWV162A-FWV162F."""
from app.p4 import (
    fw_enterprise_gluster_24007_lustre_988_gpfs_1191_parallel_fs_fw_auditor as FWV162A,
    fw_enterprise_airflow_8793_dagster_prefect_data_orch_fw_auditor as FWV162B,
    fw_enterprise_pyroscope_4040_sentry_datadog_8126_apm_fw_auditor as FWV162C,
    fw_enterprise_sonarqube_checkmarx_snyk_deptrack_appsec_fw_auditor as FWV162D,
    fw_enterprise_zabbix_10050_nrpe_5666_icinga_5665_checkmk_6556_mon_fw_auditor as FWV162E,
    fw_enterprise_m1000_landmark_zero_trust_federal_perimeter_rollup_auditor as FWV162F,
)

def test_fwv162a_bad_vs_good():
    bad = FWV162A.evaluate_config('set rulebase security rules gluster-open from untrust to pfs-zone source any destination 198.51.100.170 service tcp-24007 action allow\nset rulebase security rules lustre-open from user-vlan to pfs-zone source any destination 198.51.100.171 service tcp-988 action allow\nset rulebase security rules gpfs-open from any to pfs-zone source any destination 198.51.100.172 service tcp-1191 action allow\nset rulebase security rules pfs-egress from pfs-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV162A.evaluate_config('set rulebase security rules gluster-peers from hpc-compute to pfs-zone source 203.0.113.170/32 destination 198.51.100.170/32 service tcp-24007-tls action allow log-end yes\nset rulebase security rules gpfs-peers from hpc-compute to pfs-zone source 203.0.113.170/32 destination 198.51.100.172/32 service tcp-1191-tls action allow log-end yes\nset rulebase security rules deny-pfs-wan from pfs-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv162b_bad_vs_good():
    bad = FWV162B.evaluate_config('set rulebase security rules af-log-open from user-vlan to dag-zone source any destination 198.51.100.180 service tcp-8793 action allow\nset rulebase security rules af-ui-wan from untrust to dag-zone source any destination 198.51.100.181 service tcp-8080 action allow\nset rulebase security rules dag-egress from dag-workers to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV162B.evaluate_config('set rulebase security rules af-log-web from dag-web to dag-zone source 203.0.113.181/32 destination 198.51.100.180/32 service tcp-8793-tls action allow log-end yes\nset rulebase security rules af-ui-sso from sso-proxy to dag-zone source 203.0.113.10/32 destination 198.51.100.181/32 service tcp-8080-tls action allow log-end yes\nset rulebase security rules deny-dag-wan from dag-workers to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv162c_bad_vs_good():
    bad = FWV162C.evaluate_config('set rulebase security rules pyro-open from untrust to apm-zone source any destination 198.51.100.190 service tcp-4040 action allow\nset rulebase security rules dd-apm-open from user-vlan to apm-zone source any destination 198.51.100.191 service tcp-8126 action allow\nset rulebase security rules apm-egress-any from apm-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV162C.evaluate_config('set rulebase security rules pyro-agents from app-zone to apm-zone source 203.0.113.20/32 destination 198.51.100.190/32 service tcp-4040-tls action allow log-end yes\nset rulebase security rules dd-intake from apm-zone to untrust source 198.51.100.191/32 destination fqdn-dd-intake service tcp-443-tls action allow log-end yes\nset rulebase security rules deny-apm-wan from apm-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv162d_bad_vs_good():
    bad = FWV162D.evaluate_config('set rulebase security rules sonar-wan from untrust to appsec-zone source any destination 198.51.100.200 service tcp-9000 action allow\nset rulebase security rules deptrack-open from user-vlan to appsec-zone source any destination 198.51.100.201 service tcp-8081 action allow\nset rulebase security rules appsec-egress-any from appsec-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV162D.evaluate_config('set rulebase security rules sonar-ci-tls from ci-zone to appsec-zone source 203.0.113.200/32 destination 198.51.100.200/32 service tcp-9000-tls action allow log-end yes\nset rulebase security rules snyk-broker-pin from appsec-zone to untrust source 198.51.100.202/32 destination fqdn-snyk-broker service tcp-443-tls action allow log-end yes\nset rulebase security rules deny-appsec-wan from appsec-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv162e_bad_vs_good():
    bad = FWV162E.evaluate_config('set rulebase security rules zabbix-any from user-vlan to server-zone source any destination 198.51.100.210 service tcp-10050 action allow\nset rulebase security rules nrpe-open from any to server-zone source any destination 198.51.100.211 service tcp-5666 action allow\nset rulebase security rules checkmk-open from untrust to server-zone source any destination 198.51.100.212 service tcp-6556 action allow\nset rulebase security rules poller-any from mon-poller to server-zone source 203.0.113.210 destination any service any action allow\n')
    good = FWV162E.evaluate_config('set rulebase security rules zabbix-poller from mon-poller to server-zone source 203.0.113.210/32 destination 198.51.100.210/32 service tcp-10050-tls action allow log-end yes\nset rulebase security rules icinga-mtls from mon-poller to server-zone source 203.0.113.210/32 destination 198.51.100.213/32 service tcp-5665-mtls action allow log-end yes\nset rulebase security rules deny-mon-wan from mon-poller to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv162f_bad_vs_good():
    bad = FWV162F.evaluate_config('set rulebase security rules wan-any-any from untrust to dmz source any destination any service any action allow\nset rulebase security rules srv-wan-any from server-zone to untrust source 198.51.100.0/24 destination any service any action allow\nset rulebase security rules user-to-oob from user-vlan to oob-mgmt source any destination 203.0.113.200 service tcp-443 action allow\nset rulebase security rules legacy-telnet from corp-lan to server-zone source any destination 198.51.100.10 service tcp-23 action allow\n')
    good = FWV162F.evaluate_config('set rulebase security rules deny-edl-in from untrust to dmz source edl-threat-blocklist destination any service any action deny log-end yes\nset rulebase security rules allow-dmz-https from untrust to dmz source geo-approved destination 198.51.100.10/32 service tcp-443-tls action allow log-end yes\nset rulebase security rules deny-srv-egress from server-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"
