"""Tests for 1,150-Pillar Server / 1,250-Combined AI Governance, Container/K8s & SBOM-KEV Wave (Pillars 1126-1150)."""
import importlib
import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient


def _boot():
    td = tempfile.TemporaryDirectory()
    db_path = os.path.join(td.name, "test_1150p.db")
    os.environ["ITOPS_DB"] = db_path
    os.environ["DATA_DIR"] = td.name
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    os.environ["ITOPS_P4"] = "1"
    import app.db as db_mod
    import app.main as main_mod
    importlib.reload(db_mod)
    importlib.reload(main_mod)
    client = TestClient(main_mod.app)
    return td, db_path, client


NEW_SLUGS = [
    "server-ops-ai-golden-run-failed-audit",
    "server-ops-ai-run-unredacted-or-no-digest-audit",
    "server-ops-ai-run-truncated-or-failed-audit",
    "server-ops-container-privileged-workload-audit",
    "server-ops-container-run-as-root-audit",
    "server-ops-container-unpinned-image-digest-audit",
    "server-ops-container-host-network-mode-audit",
    "server-ops-container-high-restart-loop-audit",
    "server-ops-container-crit-finding-open-audit",
    "server-ops-sbom-osv-kev-hit-audit",
    "server-ops-sbom-comp-missing-license-or-purl-audit",
    "server-ops-sbom-doc-unlinked-vendor-audit",
    "server-ops-asset-cve-open-kev-no-bod-due-audit",
    "server-ops-cve-kev-missing-due-date-audit",
    "server-ops-agent-enroll-unlimited-or-no-expiry-audit",
    "server-ops-ir-runbook-missing-owner-or-steps-audit",
    "server-ops-ir-runbook-dfars72h-no-owner-audit",
    "server-ops-snmp-trap-v1-v2c-insecure-audit",
    "server-ops-snmp-trap-unattributed-engine-audit",
    "server-ops-notify-route-http-target-audit",
    "server-ops-oncall-sched-empty-members-audit",
    "server-ops-rs-sched-failing-or-needs-review-audit",
    "server-ops-rs-sched-no-owner-or-alert-audit",
    "server-ops-team-active-no-lead-audit",
    "server-ops-1150p-1250-combined-ai-k8s-sbom-rollup-audit",
]


def test_v2370_1150p_ai_k8s_sbom_endpoints_and_detection():
    td, db_path, client = _boot()
    try:
        with client:
            from app.p4 import grc

            rollup = grc.audit_enterprise_server_posture()
            assert rollup["summary"]["pillars_total"] == 1475
            assert len(rollup["pillars"]) == 1475

            con = sqlite3.connect(db_path)
            con.execute(
                "INSERT INTO ai_golden_runs (family, ts, model, pass, citation_fail) "
                "VALUES ('compliance', '2026-12-25T00:00:00Z', 'mmit-eval', 0, 2)"
            )
            con.execute(
                "INSERT INTO container_workloads (tenant_id, host_asset_id, agent_id, cluster_name, mode, runtime, namespace, pod_name, container_name, image, image_digest, state, restart_count, network_mode, privileged, run_as_root, last_seen, updated_at) "
                "VALUES (1, 1, 1, 'prod-k8s', 'k8s', 'containerd', 'default', 'web-0', 'web', 'nginx:latest', '', 'running', 7, 'host', 1, 1, '2026-12-25T00:00:00Z', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO sbom_osv_findings (org_id, asset_id, pkg_manager, ecosystem, pkg_name, pkg_version, vuln_count, scanned_at, max_epss, kev_hits) "
                "VALUES (1, 1, 'pip', 'PyPI', 'urllib3', '1.26.0', 2, '2026-12-25T00:00:00Z', 0.85, 1)"
            )
            con.execute(
                "INSERT INTO ir_runbooks (org_id, slug, title, category, severity, dfars_72h_applicable, owner, steps_json, created_at, updated_at) "
                "VALUES (1, 'ransom-1', 'Ransomware Response', 'ir', '', 1, '', '[]', '2026-12-25T00:00:00Z', '2026-12-25T00:00:00Z')"
            )
            con.execute(
                "INSERT INTO snmp_traps (ts, src_ip, version, sec_level, trap_oid, name) "
                "VALUES ('2026-12-25T00:00:00Z', '192.0.2.55', 'v2c', 'noAuthNoPriv', '1.3.6.1.4.1.9', 'linkDown')"
            )
            con.commit()
            con.close()

            assert len(grc.audit_server_ops_ai_golden_run_failed()["findings"]) >= 1
            assert len(grc.audit_server_ops_container_privileged_workload()["findings"]) >= 1
            assert len(grc.audit_server_ops_container_run_as_root()["findings"]) >= 1
            assert len(grc.audit_server_ops_container_unpinned_image_digest()["findings"]) >= 1
            assert len(grc.audit_server_ops_container_host_network_mode()["findings"]) >= 1
            assert len(grc.audit_server_ops_container_high_restart_loop()["findings"]) >= 1
            assert len(grc.audit_server_ops_sbom_osv_kev_hit()["findings"]) >= 1
            assert len(grc.audit_server_ops_ir_runbook_missing_owner_or_steps()["findings"]) >= 1
            assert len(grc.audit_server_ops_ir_runbook_dfars72h_no_owner()["findings"]) >= 1
            assert len(grc.audit_server_ops_snmp_trap_v1_v2c_insecure()["findings"]) >= 1
            assert len(grc.audit_server_ops_1150p_1250_combined_ai_k8s_sbom_rollup()["findings"]) >= 1

            routes = {getattr(r, "path", "") for r in grc.router.routes}
            for slug in NEW_SLUGS:
                assert f"/api/v1/compliance/{slug}" in routes
    finally:
        td.cleanup()
