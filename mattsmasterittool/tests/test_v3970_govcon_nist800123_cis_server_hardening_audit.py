"""Tests for v39.70 GovCon/Enterprise NIST SP 800-123 & CIS Enterprise General Server Hardening, Minimal-Package & SSH/Kernel Baseline Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3970_fwr_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist800123_cis_server_hardening_audits"

URL = "/api/v1/contracts/govcon-nist800123-cis-server-hardening-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist800123_cis_server_hardening_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "server_program_name", "server_tier",
    "contract_value_usd", "minimal_package_os_build_enforced", "unneeded_daemons_compilers_legacy_protocols_removed_enforced",
    "sshv2_winrm_fips_root_password_auth_disabled_key_only_enforced", "strict_host_based_firewall_active_enforced",
    "kernel_mac_selinux_apparmor_hvci_aslr_enforced", "tmp_noexec_nosuid_nodev_sysctl_hardening_enforced",
    "automated_cis_stig_patch_cadence_critical_cve_14d_enforced", "fim_auditd_aide_sysmon_alerting_enforced",
    "immutable_audit_log_tls_siem_forwarding_enforced", "ntp_chrony_nts_time_sync_verified_enforced",
    "server_host_count", "open_server_gap_count",
    "last_cis_level2_benchmark_scan_date", "last_os_baseline_recertification_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist800123_cis_server_hardening_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("minimal_package_os_build_enforced", "unneeded_daemons_compilers_legacy_protocols_removed_enforced",
             "sshv2_winrm_fips_root_password_auth_disabled_key_only_enforced", "strict_host_based_firewall_active_enforced",
             "kernel_mac_selinux_apparmor_hvci_aslr_enforced", "tmp_noexec_nosuid_nodev_sysctl_hardening_enforced",
             "automated_cis_stig_patch_cadence_critical_cve_14d_enforced", "fim_auditd_aide_sysmon_alerting_enforced",
             "immutable_audit_log_tls_siem_forwarding_enforced",
             "ntp_chrony_nts_time_sync_verified_enforced")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST800123_CIS_SERVER_HARDENING_CLAUSE_REFS)
CONTROLS = ["SRV-01", "SRV-02", "SRV-03", "SRV-04", "SRV-05", "SRV-06"]
TIERS = ["linux_baremetal_prod_srv", "windows_ad_member_srv",
         "dmz_web_ingress_srv", "database_tier_host_srv",
         "hypervisor_host_srv"]
SEED_KEYS = ["SRV-R01", "SRV-R02", "SRV-R03", "SRV-R04", "SRV-R05", "SRV-R06"]
SEVERITY_SORTED = ["SRV-R05", "SRV-R06", "SRV-R03", "SRV-R04", "SRV-R01", "SRV-R02"]
TODAY = dt.date.today()


def _ago(days):
    return (TODAY - dt.timedelta(days=days)).isoformat()


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _reset(c):
    kcontracts.ensure_govcon_nist800123_cis_server_hardening_audits_table()
    c.execute("DELETE FROM k_govcon_nist800123_cis_server_hardening_audits")


def _row(c, key, **kw):
    # Default: healthy Linux bare-metal production server tier, minimal-package OS build enforced
    # and unneeded daemons, compilers and legacy protocols (Telnet/rsh/FTP/SNMPv1-v2c) removed, SSHv2 / WinRM FIPS-only hardening with root SSH login and password auth disabled (certificate/FIDO2 key auth only) and strict host-based firewall (nftables/firewalld/Windows Firewall) active,
    # kernel and MAC enforcement (SELinux/AppArmor enforcing or Windows HVCI, ASLR, sysctl network hardening, noexec/nosuid/nodev on /tmp and /var/tmp),
    # automated CIS/STIG security-patch cadence (critical CVEs <=14d, kernel livepatch/reboot SLA) and FIM (auditd/AIDE/Sysmon) alerting on /etc, binaries and privilege escalation,
    # immutable audit log forwarding over TLS to SIEM with NTP/chrony NTS time-sync verified,
    # CIS Level 2 benchmark scan 5 days ago,
    # OS baseline recertification 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key,
        server_program_name="Test Linux Bare-Metal Production Server",
        server_tier="linux_baremetal_prod_srv",
        contract_value_usd=1000000.0,
        minimal_package_os_build_enforced=1, unneeded_daemons_compilers_legacy_protocols_removed_enforced=1,
        sshv2_winrm_fips_root_password_auth_disabled_key_only_enforced=1, strict_host_based_firewall_active_enforced=1,
        kernel_mac_selinux_apparmor_hvci_aslr_enforced=1, tmp_noexec_nosuid_nodev_sysctl_hardening_enforced=1,
        automated_cis_stig_patch_cadence_critical_cve_14d_enforced=1, fim_auditd_aide_sysmon_alerting_enforced=1,
        immutable_audit_log_tls_siem_forwarding_enforced=1,
        ntp_chrony_nts_time_sync_verified_enforced=1,
        server_host_count=120.0, open_server_gap_count=45.0,
        last_cis_level2_benchmark_scan_date=_ago(5), last_os_baseline_recertification_date=_ago(40),
        notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["records"] if x["record_code"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["record_code"] for x in d["records"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("demo seed not in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3970_fwr", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        getattr(mod, SEED_FN)(s, 1, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def _custom(monkeypatch, rows, org=1):
    with conn() as c:
        _reset(c)
        for key, kw in rows:
            _row(c, key, **kw)
    _auth(monkeypatch, org=org)
    return TestClient(fastapi_app)


def test_schema_columns_unique_index_and_defaults():
    with conn() as c:
        _reset(c)
        info = c.execute("PRAGMA table_info(k_govcon_nist800123_cis_server_hardening_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist800123_cis_server_hardening_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist800123_cis_server_hardening_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist800123_cis_server_hardening_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("server_host_count", "open_server_gap_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "server_host_count", "open_server_gap_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "server_program_name", "server_tier", "last_os_baseline_recertification_date",
                    "last_cis_level2_benchmark_scan_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist800123_cis_server_hardening_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800123_cis_server_hardening_audits")
    kcontracts.ensure_govcon_nist800123_cis_server_hardening_audits_table()
    kcontracts.ensure_govcon_nist800123_cis_server_hardening_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800123_cis_server_hardening_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800123_cis_server_hardening_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800123_cis_server_hardening_audits")
    d = kcontracts.build_govcon_nist800123_cis_server_hardening_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800123_cis_server_hardening_audits_table()


def test_unique_index_blocks_duplicate_key_per_org():
    with conn() as c:
        _reset(c)
        _row(c, "DUP-01")
        _row(c, "DUP-01", org_id=2)
        with pytest.raises(sqlite3.IntegrityError):
            _row(c, "DUP-01")


def test_empty_org_returns_zeros(monkeypatch):
    with conn() as c:
        _reset(c)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert sm["overall_status"] == "green"
    assert [c["control"] for c in sm["control_rollup"]] == CONTROLS
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"server_tier": None, "status": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST800123_CIS_SERVER_HARDENING_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Minimal-Package OS Build with Unneeded Daemons, Compilers and Legacy Protocols (Telnet/rsh/FTP/SNMPv1-v2c) Removed Across Linux Bare-Metal Production, Windows AD Member, DMZ Web Ingress, Database Tier Host and Hypervisor Host Server Tiers" in controls[0][1]
    assert controls[0][2] == "NIST SP 800-53 CM-7"
    assert "SSHv2 / WinRM FIPS-Only Hardening with Root SSH Login and Password Auth Disabled (Certificate/FIDO2 Key Auth Only) and Strict Host-Based Firewall (nftables/firewalld/Windows Firewall) Active" in controls[1][1]
    assert controls[1][2] == "NIST SP 800-123"
    assert "Kernel and MAC Enforcement (SELinux/AppArmor Enforcing or Windows HVCI, ASLR, sysctl Network Hardening, noexec/nosuid/nodev on /tmp and /var/tmp)" in controls[2][1]
    assert controls[2][2] == "CIS Server Level 2"
    assert "Automated CIS/STIG Security-Patch Cadence (Critical CVEs <=14d, Kernel Livepatch/Reboot SLA) and FIM (auditd/AIDE/Sysmon) Alerting on /etc, Binaries and Privilege Escalation" in controls[3][1]
    assert controls[3][2] == "DISA OS STIG"
    assert "Immutable Audit Log Forwarding over TLS to SIEM with NTP/chrony NTS Time-Sync Verified" in controls[4][1]
    assert controls[4][2] == "NIST SP 800-53 CM-6"
    assert "Periodic CIS Level 2 Benchmark Scan and OS Baseline Recertification Currency" in controls[5][1]
    assert controls[5][2] == "CIS Server Level 2"
    assert tuple(kcontracts.GOVCON_NIST800123_CIS_SERVER_HARDENING_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST800123_CIS_SERVER_HARDENING_RECERT_MAX_AGE_DAYS == 90
    assert kcontracts.GOVCON_NIST800123_CIS_SERVER_HARDENING_SCAN_MAX_AGE_DAYS == 30


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, server_tier, contract_value_usd "
                         "FROM k_govcon_nist800123_cis_server_hardening_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["linux_baremetal_prod_srv", "windows_ad_member_srv",
                                    "dmz_web_ingress_srv", "database_tier_host_srv",
                                    "hypervisor_host_srv", "linux_baremetal_prod_srv"]
    assert sum(r[2] for r in rows) == 950000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_records"] == 6
    assert sm["compliant_count"] == 2
    assert sm["at_risk_count"] == 2
    assert sm["non_compliant_count"] == 2
    assert sm["portfolio_value_usd"] == 950000000.0
    assert sm["at_risk_value_usd"] == 540000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [180000000.0, 230000000.0]
    assert sorted(by["at_risk"]) == [150000000.0, 170000000.0]
    assert sorted(by["non_compliant"]) == [90000000.0, 130000000.0]
    assert sum(by["compliant"]) == 410000000.0
    assert sum(by["at_risk"]) == 320000000.0
    assert sum(by["non_compliant"]) == 220000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 540000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:3]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["SRV-04"]["failing_count"] == 1 and roll["SRV-04"]["at_risk_count"] == 0
    assert roll["SRV-04"]["passing_count"] == 5
    assert roll["SRV-05"]["failing_count"] == 1 and roll["SRV-05"]["at_risk_count"] == 0
    assert roll["SRV-05"]["passing_count"] == 5
    assert roll["SRV-06"]["failing_count"] == 0 and roll["SRV-06"]["at_risk_count"] == 2
    assert roll["SRV-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "SRV-R01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["server_tier"] == "linux_baremetal_prod_srv"
    assert a["cis_level2_benchmark_scan_age_days"] == 5 and a["os_baseline_recertification_age_days"] == 30
    assert a["server_host_count"] == 1850.0 and a["open_server_gap_count"] == 0.0
    assert a["unneeded_daemons_compilers_legacy_protocols_removed_enforced"] == 1 and a["strict_host_based_firewall_active_enforced"] == 1
    assert a["contract_value_usd"] == 230000000.0
    assert "Linux Bare-Metal Production Server" in a["server_program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "SRV-R02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["server_tier"] == "windows_ad_member_srv"
    assert b["cis_level2_benchmark_scan_age_days"] == 10 and b["os_baseline_recertification_age_days"] == 45
    assert b["contract_value_usd"] == 180000000.0
    assert "Windows AD Member Server" in b["server_program_name"]


def test_seeded_at_risk_stale_os_baseline_recertification(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SRV-R03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"SRV-06"}
    assert "OS baseline recertification" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-123"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "SRV-06"
    assert "140 days ago" in x["findings"][0]["message"]
    assert x["server_tier"] == "dmz_web_ingress_srv"
    assert x["os_baseline_recertification_age_days"] == 140 and x["stale_os_baseline_recertification"] is True
    assert x["stale_cis_level2_benchmark_scan"] is False
    assert x["control_results"]["SRV-06"] == "at_risk"
    assert x["control_results"]["SRV-05"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 170000000.0


def test_seeded_at_risk_stale_cis_level2_benchmark_scan(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SRV-R04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"SRV-06"}
    assert "CIS Level 2 benchmark scan" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "CIS Server Level 2"
    assert x["findings"][0]["control"] == "SRV-06"
    assert "75 days ago" in x["findings"][0]["message"]
    assert x["server_tier"] == "database_tier_host_srv"
    assert x["cis_level2_benchmark_scan_age_days"] == 75 and x["stale_cis_level2_benchmark_scan"] is True
    assert x["stale_os_baseline_recertification"] is False
    assert x["control_results"]["SRV-06"] == "at_risk"
    assert x["contract_value_usd"] == 150000000.0


def test_seeded_non_compliant_minimal_package_ssh_hardening_and_kernel_mac(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SRV-R05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"SRV-01", "SRV-02", "SRV-03"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"SRV-01", "SRV-02", "SRV-03"}
    assert x["server_tier"] == "hypervisor_host_srv"
    assert x["server_host_count"] == 640.0 and x["open_server_gap_count"] == 11.0
    assert x["control_results"]["SRV-01"] == "fail"
    assert x["control_results"]["SRV-02"] == "fail"
    assert x["control_results"]["SRV-03"] == "fail"
    assert x["control_results"]["SRV-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 130000000.0


def test_seeded_non_compliant_patch_cadence_and_audit_log_forwarding(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SRV-R06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"SRV-04", "SRV-05"}
    assert {f["control"] for f in x["findings"]} == {"SRV-04", "SRV-05"}
    assert x["finding_count"] == 2
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("automated CIS/STIG security-patch cadence (critical CVEs <=14d, kernel " in f["message"] for f in x["findings"])
    assert any("immutable audit log forwarding over TLS to SIEM" in f["message"] for f in x["findings"])
    assert x["automated_cis_stig_patch_cadence_critical_cve_14d_enforced"] == 0
    assert x["immutable_audit_log_tls_siem_forwarding_enforced"] == 0
    assert x["kernel_mac_selinux_apparmor_hvci_aslr_enforced"] == 1
    assert x["tmp_noexec_nosuid_nodev_sysctl_hardening_enforced"] == 1
    assert x["control_results"]["SRV-05"] == "fail"
    assert x["control_results"]["SRV-04"] == "fail"
    assert x["server_tier"] == "linux_baremetal_prod_srv"
    assert x["contract_value_usd"] == 90000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("minimal_package_os_build_enforced", "SRV-01", "SRV-01", "critical"),
    ("sshv2_winrm_fips_root_password_auth_disabled_key_only_enforced", "SRV-02", "SRV-02", "high"),
    ("kernel_mac_selinux_apparmor_hvci_aslr_enforced", "SRV-03", "SRV-03", "high"),
    ("automated_cis_stig_patch_cadence_critical_cve_14d_enforced", "SRV-04", "SRV-04", "high"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control, severity):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == severity and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_server_host_and_gap_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"minimal_package_os_build_enforced": 0,
                                               "server_host_count": 30.0, "open_server_gap_count": 45.0,
                                               "last_cis_level2_benchmark_scan_date": _ago(45)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"SRV-01", "SRV-06"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "server hosts 30.0" in msgs["SRV-01"]
    assert "open server gaps 45.0" in msgs["SRV-01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"NIST SP 800-53 CM-7", "CIS Server Level 2"}
    d2 = _get(_custom(monkeypatch, [("ROTATE", {"unneeded_daemons_compilers_legacy_protocols_removed_enforced": 0}),
                                    ("RECORD", {"immutable_audit_log_tls_siem_forwarding_enforced": 0})]))
    y = _one(d2, "ROTATE")
    assert y["status"] == "non_compliant" and _codes(y) == {"SRV-01"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert "removal of unneeded daemons, compilers and legacy protocols" in y["findings"][0]["message"]
    assert y["control_results"]["SRV-01"] == "fail"
    y = _one(d2, "RECORD")
    assert y["status"] == "non_compliant" and _codes(y) == {"SRV-05"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert y["control_results"]["SRV-05"] == "fail"
    d3 = _get(_custom(monkeypatch, [("LEASE", {"strict_host_based_firewall_active_enforced": 0}),
                                    ("SOCALERT", {"tmp_noexec_nosuid_nodev_sysctl_hardening_enforced": 0})]))
    y = _one(d3, "LEASE")
    assert y["status"] == "non_compliant" and _codes(y) == {"SRV-02"}
    assert y["finding_count"] == 1 and "strict host-based firewall (nftables/firewalld/Windows Firewall) active" in y["findings"][0]["message"]
    assert y["control_results"]["SRV-02"] == "fail"
    y = _one(d3, "SOCALERT")
    assert y["status"] == "non_compliant" and _codes(y) == {"SRV-03"}
    assert y["finding_count"] == 1 and "noexec/nosuid/nodev on /tmp and /var/tmp with sysctl network hardening" in y["findings"][0]["message"]
    assert y["control_results"]["SRV-03"] == "fail"


def test_cis_level2_benchmark_scan_30_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D30", {"last_cis_level2_benchmark_scan_date": _ago(30)}),
        ("D31", {"last_cis_level2_benchmark_scan_date": _ago(31)}),
        ("MISSING", {"last_cis_level2_benchmark_scan_date": None}),
        ("BAD", {"last_cis_level2_benchmark_scan_date": "2026-13-01"}),
    ]))
    assert _one(d, "D30")["status"] == "compliant" and _one(d, "D30")["stale_cis_level2_benchmark_scan"] is False
    for k in ("D31", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"SRV-06"}, k
    assert _one(d, "MISSING")["cis_level2_benchmark_scan_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D31")["cis_level2_benchmark_scan_age_days"] == 31
    assert _one(d, "D31")["control_results"]["SRV-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_os_baseline_recertification_90_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("E90", {"last_os_baseline_recertification_date": _ago(90)}),
        ("E91", {"last_os_baseline_recertification_date": _ago(91)}),
        ("MISSING", {"last_os_baseline_recertification_date": None}),
        ("BAD", {"last_os_baseline_recertification_date": "not-a-date"}),
    ]))
    assert _one(d, "E90")["status"] == "compliant" and _one(d, "E90")["stale_os_baseline_recertification"] is False
    for k in ("E91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"SRV-06"}, k
    assert _one(d, "E91")["os_baseline_recertification_age_days"] == 91
    assert _one(d, "E91")["control_results"]["SRV-06"] == "at_risk"


def test_invalid_server_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"server_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"server_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"SRV-06"}
    assert x["invalid_server_tier"] is True
    assert x["control_results"]["SRV-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_server_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"server_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"server_tier": "Database-Tier-Host-Srv"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["server_tier"] == "database_tier_host_srv"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"server_tier": "Windows-AD-Member-Srv"})]))
    assert _one(d2, "TIER-ALT2")["server_tier"] == "windows_ad_member_srv"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"strict_host_based_firewall_active_enforced": 0, "last_os_baseline_recertification_date": None,
                   "last_cis_level2_benchmark_scan_date": None, "server_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"SRV-02", "SRV-06"}
    assert x["finding_count"] == 4
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c


def test_server_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, server_tier="linux_baremetal_prod_srv")) == ["SRV-R06", "SRV-R01"]
    d = _get(client, server_tier="database_tier_host_srv")
    assert _keys(d) == ["SRV-R04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["server_tier"] == "database_tier_host_srv"
    assert _keys(_get(client, server_tier="Linux-Baremetal-Prod-Srv")) == ["SRV-R06", "SRV-R01"]
    assert _get(client, server_tier="windows_ad_member_srv")["summary"]["total_records"] == 1
    assert _get(client, server_tier="dmz_web_ingress_srv")["summary"]["total_records"] == 1
    assert _get(client, server_tier="hypervisor_host_srv")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["SRV-R05", "SRV-R06"]
    assert _keys(_get(client, status="at_risk")) == ["SRV-R03", "SRV-R04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["SRV-R01", "SRV-R02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", server_tier="hypervisor_host_srv")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", server_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"server_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_cis_level2_benchmark_scan_date": _ago(5),
                                            "last_os_baseline_recertification_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=30)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"SRV-06"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_nist800123_cis_server_hardening_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=300))
    y = _one(d, "ASOF")
    assert _codes(y) == {"SRV-06"} and y["finding_count"] == 2
    assert y["stale_os_baseline_recertification"] is True and y["stale_cis_level2_benchmark_scan"] is True


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist800123_cis_server_hardening_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-123 & CIS Enterprise General Server Hardening, Minimal-Package & SSH/Kernel Baseline Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "950000000.0" in body and "540000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "SRV-R01" in r2.text and "SRV-R05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, kernel_mac_selinux_apparmor_hvci_aslr_enforced=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["portfolio_value_usd"] == 10000.0
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_value_usd"] == 6000.0
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant_count"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_records"] == 0


def test_builder_without_org_returns_empty():
    d = kcontracts.build_govcon_nist800123_cis_server_hardening_audit(None, None)
    assert d["records"] == [] and d["org_id"] is None
    assert d["summary"]["total_records"] == 0


def test_scope_requested_is_compliance_read(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


def test_endpoint_requires_authentication():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


def test_api_spec_presence_and_single_objects_once():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    assert URL in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in (ROOT / "docs/api/README.md").read_text()


def test_findings_are_flat_and_reference_clauses(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert d["findings"]
    for f in d["findings"]:
        assert set(f) == {"code", "severity", "control", "record_code", "server_program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"SRV-R03", "SRV-R04", "SRV-R05", "SRV-R06"}
    assert d["findings"][0]["record_code"] == "SRV-R05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-123", "CIS Server Level 2", "DISA OS STIG",
                       "NIST SP 800-53 CM-6", "NIST SP 800-53 CM-7"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3970_govcon_nist800123_cis_server_hardening_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist800123_cis_server_hardening_audit)
    src += inspect.getsource(kcontracts._srv3970_rows)
    assert "FROM k_govcon_nist800123_cis_server_hardening_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist800123_cis_server_hardening_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist800123_cis_server_hardening_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist800123_cis_server_hardening_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist800123_cis_server_hardening_audit).lower()
    block += kcontracts.GOVCON_NIST800123_CIS_SERVER_HARDENING_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST800123_CIS_SERVER_HARDENING_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST800123_CIS_SERVER_HARDENING_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
