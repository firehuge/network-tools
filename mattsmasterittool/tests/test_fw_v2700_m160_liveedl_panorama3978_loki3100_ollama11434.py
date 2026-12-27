"""Tests for Milestone 160th v2700 Firewall Suites FWV160A-FWV160D."""
import pytest
from app.p4 import (
    fw_enterprise_m160_live_edl_spamhaus_feodo_kev_sync_fw_auditor as FWV160A,
    fw_enterprise_panorama_3978_fmg_541_fmc_8305_fwmgmt_plane_auditor as FWV160B,
    fw_enterprise_loki_3100_tempo_3200_mimir_9009_jaeger_14250_obs_fw_auditor as FWV160C,
    fw_enterprise_ollama_11434_vllm_8000_litellm_4000_llm_api_fw_auditor as FWV160D,
)

def test_fwv160a_bad_vs_good():
    bad = FWV160A.evaluate_config('set external-list spamhaus-drop url http://example.org/drop.txt edl-refresh manual\nset rulebase security rules wan-open from untrust to dmz source any destination 198.51.100.10 service any action allow\nset rulebase security rules lan-egress from internal to untrust source 203.0.113.0/24 destination any service any action allow\n')
    good = FWV160A.evaluate_config('set external-list spamhaus-drop url https://www.spamhaus.org/drop/drop.txt edl-refresh 15\nset rulebase security rules deny-edl-in from untrust to dmz source edl-spamhaus-drop destination any service any action deny log-end yes\nset rulebase security rules deny-edl-out from internal to untrust source any destination edl-feodo-c2 service any action deny log-end yes\nset rulebase security rules allow-https-dmz from untrust to dmz source geo-us destination 198.51.100.10/32 service tcp-443 action allow log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv160b_bad_vs_good():
    bad = FWV160B.evaluate_config('set rulebase security rules pano-wan from untrust to fwmgmt-zone source any destination 198.51.100.110 service tcp-3978 action allow\nset rulebase security rules fmg-open from user-vlan to fwmgmt-zone source any destination 198.51.100.111 service tcp-541 action allow\nset rulebase security rules fmc-open from any to fwmgmt-zone source any destination 198.51.100.112 service tcp-8305 action allow\nset rulebase security rules fwmgmt-egress from fwmgmt-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV160B.evaluate_config('set rulebase security rules pano-oob from oob-mgmt to fwmgmt-zone source 203.0.113.200/32 destination 198.51.100.110/32 service tcp-3978-tls action allow log-end yes\nset rulebase security rules fmg-oob from oob-mgmt to fwmgmt-zone source 203.0.113.201/32 destination 198.51.100.111/32 service tcp-541-tls action allow log-end yes\nset rulebase security rules deny-fwmgmt-wan from fwmgmt-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv160c_bad_vs_good():
    bad = FWV160C.evaluate_config('set rulebase security rules loki-open from untrust to obs-zone source any destination 198.51.100.120 service tcp-3100 action allow\nset rulebase security rules mimir-open from user-vlan to obs-zone source any destination 198.51.100.121 service tcp-9009 action allow\nset rulebase security rules jaeger-ui from any to obs-zone source any destination 198.51.100.122 service tcp-16686 action allow\nset rulebase security rules obs-egress from obs-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV160C.evaluate_config('set rulebase security rules loki-mtls from collector-zone to obs-zone source 203.0.113.120/32 destination 198.51.100.120/32 service tcp-3100-mtls action allow log-end yes\nset rulebase security rules tempo-mtls from collector-zone to obs-zone source 203.0.113.120/32 destination 198.51.100.121/32 service tcp-3200-mtls action allow log-end yes\nset rulebase security rules deny-obs-wan from obs-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv160d_bad_vs_good():
    bad = FWV160D.evaluate_config('set rulebase security rules ollama-wan from untrust to gpu-ai-zone source any destination 198.51.100.130 service tcp-11434 action allow\nset rulebase security rules vllm-open from user-vlan to gpu-ai-zone source any destination 198.51.100.131 service tcp-8000 action allow\nset rulebase security rules litellm-open from any to gpu-ai-zone source any destination 198.51.100.132 service tcp-4000 action allow\nset rulebase security rules gpu-egress from gpu-ai-zone to untrust source 198.51.100.0/24 destination any service any action allow\n')
    good = FWV160D.evaluate_config('set rulebase security rules ollama-gw from ai-gateway to gpu-ai-zone source 203.0.113.130/32 destination 198.51.100.130/32 service tcp-11434-mtls action allow log-end yes\nset rulebase security rules vllm-gw from ai-gateway to gpu-ai-zone source 203.0.113.130/32 destination 198.51.100.131/32 service tcp-8000-mtls action allow log-end yes\nset rulebase security rules deny-gpu-wan from gpu-ai-zone to untrust source any destination any service any action deny log-end yes\n')
    assert bad["finding_count"] >= 3 and bad["score"] < 70
    assert good["finding_count"] == 0 and good["score"] == 100 and good["grade"] == "A"

def test_fwv160a_rejects_unlisted_feed():
    with pytest.raises(ValueError):
        FWV160A.fetch_public_edl_feed("evil_feed")
