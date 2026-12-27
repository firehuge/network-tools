"""Tests for v2710 Firewall Suites FWV161A-FWV161D."""
from app.p4 import (
    fw_enterprise_cloudflared_7844_zerotier_9993_ngrok_shadow_tunnel_fw_auditor as FWV161A,
    fw_enterprise_minio_9001_ceph_rgw_7480_seaweedfs_8333_s3_fw_auditor as FWV161B,
    fw_enterprise_hazelcast_5701_ignite_10800_coherence_7574_datagrid_fw_auditor as FWV161C,
    fw_enterprise_quay_cosign_rekor_notation_oci_supplychain_fw_auditor as FWV161D,
)

def test_fwv161a_bad_vs_good():
    bad = FWV161A.evaluate_config('set rulebase security rules allow-cf-tunnel from corp-lan to untrust source any destination any service tcp-7844 action allow\nset rulebase security rules allow-zerotier from server-zone to untrust source any destination any service udp-9993 action allow\nset rulebase security rules allow-ngrok from corp-lan to untrust source any destination fqdn-ngrok action allow\nset rulebase security rules srv-out-ssh from server-zone to untrust source 198.51.100.0/24 destination any service tcp-22 action allow\n')
    good = FWV161A.evaluate_config('set rulebase security rules deny-cf-tunnel from corp-lan to untrust source any destination any service tcp-7844 action deny log-end yes\nset rulebase security rules deny-zerotier from server-zone to untrust source any destination any service udp-9993 action deny log-end yes\nset rulebase security rules allow-cf-approved from edge-conn to untrust source 203.0.113.10/32 destination cf-edge-vips service tcp-443-tls action allow log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv161b_bad_vs_good():
    bad = FWV161B.evaluate_config('set rulebase security rules minio-ui-wan from untrust to objstore-zone source any destination 198.51.100.140 service tcp-9001 action allow\nset rulebase security rules rgw-open from user-vlan to objstore-zone source any destination 198.51.100.141 service tcp-7480 action allow\nset rulebase security rules seaweed-open from any to objstore-zone source any destination 198.51.100.142 service tcp-8333 action allow\nset rulebase security rules obj-egress from objstore-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV161B.evaluate_config('set rulebase security rules minio-oob from oob-mgmt to objstore-zone source 203.0.113.200/32 destination 198.51.100.140/32 service tcp-9001-tls action allow log-end yes\nset rulebase security rules s3-app-tls from app-zone to objstore-zone source 203.0.113.20/32 destination 198.51.100.140/32 service tcp-9000-tls action allow log-end yes\nset rulebase security rules deny-obj-wan from objstore-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv161c_bad_vs_good():
    bad = FWV161C.evaluate_config('set rulebase security rules hz-open from untrust to grid-zone source any destination 198.51.100.150 service tcp-5701 action allow\nset rulebase security rules ignite-open from user-vlan to grid-zone source any destination 198.51.100.151 service tcp-10800 action allow\nset rulebase security rules coh-open from any to grid-zone source any destination 198.51.100.152 service tcp-7574 action allow\nset rulebase security rules grid-egress from grid-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV161C.evaluate_config('set rulebase security rules hz-app-mtls from app-zone to grid-zone source 203.0.113.30/32 destination 198.51.100.150/32 service tcp-5701-mtls action allow log-end yes\nset rulebase security rules ignite-app-mtls from app-zone to grid-zone source 203.0.113.30/32 destination 198.51.100.151/32 service tcp-10800-mtls action allow log-end yes\nset rulebase security rules deny-grid-wan from grid-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv161d_bad_vs_good():
    bad = FWV161D.evaluate_config('set rulebase security rules reg5000-open from untrust to oci-zone source any destination 198.51.100.160 service tcp-5000 action allow\nset rulebase security rules k8s-pull-any from k8s-workers to untrust source 203.0.113.0/24 destination any service tcp-443 action allow\nset rulebase security rules quay-admin-open from user-vlan to oci-zone source any destination quay-admin service tcp-443 action allow\nset rulebase security rules signer-any from signer-zone to untrust source 198.51.100.165 destination any service any action allow\n')
    good = FWV161D.evaluate_config('set rulebase security rules reg-pull-tls from k8s-workers to oci-zone source 203.0.113.0/24 destination 198.51.100.160/32 service tcp-5000-tls action allow log-end yes\nset rulebase security rules rekor-egress from signer-zone to untrust source 198.51.100.165/32 destination fqdn-rekor-sigstore service tcp-443-tls action allow log-end yes\nset rulebase security rules deny-k8s-wan from k8s-workers to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"
