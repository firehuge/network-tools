"""Unit tests for Network Automation, IaC/GitOps & NetDevOps Pipeline Security Auditor."""
import pytest
from app.p4 import fw_net_automation_gitops_drift as ND


def test_netdevops_hardened_and_weak_pipelines():
    hardened = (
        "# ansible network playbook\n"
        "secrets_backend: hashicorp vault via oidc workload identity\n"
        "pre_merge: batfish validation + ansible-playbook --check --diff dry-run\n"
        "git: signed commits required (commit.gpgsign true)\n"
        "pull_request: two-person review, required_approvals: 2, CAB approval\n"
        "schedule: config drift detection and reconciliation to git\n"
        "automation_account: least-privilege rbac, ephemeral token ttl 15m\n"
        "audit: immutable audit log forwarded to siem\n"
    )
    res = ND.audit_net_automation_gitops_drift(hardened)
    assert res["platform"] == "ansible_nornir"
    assert res["netdevops_score"] == 100
    assert res["netdevops_grade"] == "A"
    assert res["nist_cm3_gitops_ready"] is True
    md = ND.render_net_automation_gitops_markdown(res)
    assert "NetDevOps Pipeline Security Audit" in md
    assert "100 / 100 (A)" in md

    weak = (
        "# ansible network playbook\n"
        "ansible_user: netadmin\n"
        "ansible_password: ChangeMe123\n"
        "ansible_become: yes\n"
        "privilege: 15\n"
    )
    bad = ND.audit_net_automation_gitops_drift(weak)
    assert bad["netdevops_score"] < 40
    assert bad["nist_cm3_gitops_ready"] is False
    assert len(bad["recommendations"]) >= 4


def test_netdevops_empty_raises():
    with pytest.raises(ValueError):
        ND.audit_net_automation_gitops_drift("")
