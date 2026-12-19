"""Comprehensive tests for B-96: Container & Kubernetes Agent (Node DaemonSet + Pod/Task Sidecar).
Covers check-in validation & size bounds, secret/env scrubbing, compliance findings,
tenant isolation, RBAC, UI CSP/rendering, /api/v1 parity, manifest/ClusterRole static lint,
and live agent script --dry-run smoke test. Own temp DB, offline, RFC 5737 IPs only."""
from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

import yaml

D = tempfile.mkdtemp(prefix="mmit_b96_")
os.environ["ITOPS_DB"] = os.path.join(D, "test.db")
os.environ["DATA_DIR"] = D
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient  # noqa: E402
import app.main as M  # noqa: E402
from app import agents, db  # noqa: E402
from app.p4 import apiq, container_agent as CA, tenancy as ten  # noqa: E402


def _make_org_and_agent(name: str, ip: str) -> tuple[int, int, int, str]:
    oid = db.ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (name, None, db.now()))
    aid = db.ex(
        "INSERT INTO assets(name,type,ip,org_id,status) VALUES(?,?,?,?,?)",
        (f"{name}-node-01", "Server", ip, oid, "active"),
    )
    raw_tok = f"agk_test_{name.lower().replace(' ', '_')}_token"
    ag_id = db.ex(
        "INSERT INTO agents(asset_id,hostname,platform,os,version,key_hash,key_prefix,enrolled,revoked) "
        "VALUES(?,?,?,?,?,?,?,?,0)",
        (aid, f"{name}-node-01", "ubuntu", "Linux", "2.4.2", agents.H(raw_tok), raw_tok[:8], db.now()),
    )
    return oid, aid, ag_id, raw_tok


def _make_pat(oid: int, cid: str, scopes: str = "assets:read") -> str:
    db.ex(
        "INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
        (oid, cid, cid, db.hashpw("x-test-secret-not-real"), scopes, "tester", db.now()),
    )
    tk = apiq.PAT_PREFIX + f"{cid}-pat-test-token"
    db.ex(
        "INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,use_count,revoked) "
        "VALUES(?,?,?,?,?,?,?,?,?,0,0)",
        (apiq._hash(tk), cid, oid, scopes, time.time() + 3600, "pat", cid, "tester", db.now()),
    )
    return tk


def _login(client: TestClient, username: str, groups: str, org_id: int | None = None) -> None:
    pw = "TestPass12345!"
    db.ex(
        "INSERT OR REPLACE INTO users(username,name,pw_hash,groups) VALUES(?,?,?,?)",
        (username, username, db.hashpw(pw), groups),
    )
    if org_id is not None:
        db.ex(
            "INSERT OR REPLACE INTO org_members(org_id,username,role) VALUES(?,?,?)",
            (org_id, username, "member"),
        )
    g = client.get("/login")
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', g.text)
    csrf = m.group(1) if m else ""
    r = client.post("/login", data={"username": username, "password": pw, "csrf_token": csrf}, follow_redirects=False)
    assert r.status_code in (302, 303), f"login failed: {r.status_code}"


def run_tests() -> None:
    with TestClient(M.app) as client:
        org_a, _, ag_a, tok_a = _make_org_and_agent("OrgAlpha", "192.0.2.10")
        org_b, _, ag_b, tok_b = _make_org_and_agent("OrgBeta", "198.51.100.20")
        pat_a = _make_pat(org_a, "mmit_ctr_alpha", "assets:read")
        pat_b = _make_pat(org_b, "mmit_ctr_beta", "assets:read")

        # 1. Auth checks on check-in
        r = client.post("/api/v1/containers/checkin", json={"mode": "node", "runtime": "k8s", "workloads": []})
        assert r.status_code == 401
        r = client.post(
            "/api/v1/containers/checkin",
            headers={"X-Agent-Token": "invalid-token"},
            json={"mode": "node", "runtime": "k8s", "workloads": []},
        )
        assert r.status_code == 401

        # 2. Validation & size bounds
        r = client.post(
            "/api/v1/containers/checkin",
            headers={"X-Agent-Token": tok_a},
            json={"mode": "invalid_mode", "runtime": "k8s", "workloads": []},
        )
        assert r.status_code == 422

        oversize = b'{"mode":"node","runtime":"k8s","workloads":[{"container_name":"' + (b"a" * (CA.MAX_CHECKIN_BYTES + 1024)) + b'"}]}'
        r = client.post(
            "/api/v1/containers/checkin",
            headers={"X-Agent-Token": tok_a, "Content-Type": "application/json"},
            content=oversize,
        )
        assert r.status_code == 413

        too_many = {"mode": "node", "runtime": "k8s", "workloads": [{"container_name": f"c{i}"} for i in range(CA.MAX_WORKLOADS_PER_CHECKIN + 1)]}
        r = client.post("/api/v1/containers/checkin", headers={"X-Agent-Token": tok_a}, json=too_many)
        assert r.status_code == 413

        # 3. Node DaemonSet check-in with risky + hardened containers + secret env vars
        node_payload = {
            "mode": "node",
            "runtime": "k8s",
            "cluster_name": "alpha-prod-k8s",
            "workloads": [
                {
                    "namespace": "payments",
                    "pod_name": "risky-api-7f8b",
                    "container_name": "risky-api",
                    "image": "registry.example.com/payments/api:latest",
                    "state": "running",
                    "restart_count": 7,
                    "pod_ip": "192.0.2.41",
                    "network_mode": "host",
                    "exposed_ports": [{"port": 8443, "host_port": 8443, "proto": "tcp", "bind": "192.0.2.41"}],
                    "security_flags": {
                        "privileged": True,
                        "runAsNonRoot": False,
                        "runAsUser": 0,
                        "readOnlyRootFilesystem": False,
                        "allowPrivilegeEscalation": True,
                        "hostNetwork": True,
                        "hostPID": True,
                        "hostIPC": True,
                        "droppedCaps": [],
                        "addedCaps": ["SYS_ADMIN"],
                    },
                    "env": {
                        "APP_ENV": "production",
                        "LOG_LEVEL": "info",
                        "DB_PASSWORD": "DO_NOT_STORE_THIS_VALUE",
                        "STRIPE_API_KEY": "DO_NOT_STORE_KEY",
                        "JWT_SECRET": "DO_NOT_STORE_SECRET",
                        "AUTH_TOKEN": "DO_NOT_STORE_TOKEN",
                    },
                },
                {
                    "namespace": "payments",
                    "pod_name": "hardened-worker-1a2b",
                    "container_name": "hardened-worker",
                    "image": "registry.example.com/payments/worker@sha256:" + ("a" * 64),
                    "image_digest": "sha256:" + ("a" * 64),
                    "state": "running",
                    "restart_count": 0,
                    "pod_ip": "192.0.2.42",
                    "network_mode": "pod",
                    "exposed_ports": [{"port": 8080, "proto": "tcp"}],
                    "security_flags": {
                        "privileged": False,
                        "runAsNonRoot": True,
                        "runAsUser": 65532,
                        "readOnlyRootFilesystem": True,
                        "allowPrivilegeEscalation": False,
                        "hostNetwork": False,
                        "hostPID": False,
                        "hostIPC": False,
                        "droppedCaps": ["ALL"],
                        "addedCaps": [],
                    },
                    "env": ["APP_MODE=worker", "AWS_SECRET_ACCESS_KEY=never_store"],
                },
            ],
        }
        r = client.post("/api/v1/containers/checkin", headers={"X-Agent-Token": tok_a}, json=node_payload)
        assert r.status_code == 200, r.text
        res = r.json()
        assert res["ok"] is True
        assert res["ingested"] == 2
        assert res["scrubbed_env_keys"] == 5  # 4 in risky + 1 in hardened
        assert res["findings_open"] >= 9

        # Upsert idempotency: re-post same payload -> still 2 workloads for OrgAlpha
        r2 = client.post("/api/v1/containers/checkin", headers={"X-Agent-Token": tok_a}, json=node_payload)
        assert r2.status_code == 200

        # 4. Sidecar mode check-in for OrgBeta with expiring TLS cert & health probe
        sidecar_payload = {
            "mode": "sidecar",
            "runtime": "ecs",
            "cluster_name": "beta-fargate",
            "namespace": "billing",
            "pod_name": "billing-task-01",
            "container_name": "billing-svc",
            "image": "registry.example.com/billing/svc@sha256:" + ("b" * 64),
            "image_digest": "sha256:" + ("b" * 64),
            "pod_ip": "198.51.100.55",
            "exposed_ports": [{"port": 8443, "proto": "tcp", "bind": "127.0.0.1"}],
            "security_flags": {
                "privileged": False,
                "runAsNonRoot": True,
                "runAsUser": 65532,
                "readOnlyRootFilesystem": True,
                "allowPrivilegeEscalation": False,
                "droppedCaps": ["ALL"],
            },
            "tls_certs": [
                {
                    "endpoint": "127.0.0.1:8443",
                    "subject": "CN=billing.example.com",
                    "issuer": "CN=Internal CA",
                    "not_after": "2026-12-25",
                    "days_left": 6,
                    "sans": ["billing.example.com"],
                },
                {
                    "endpoint": "127.0.0.1:9443",
                    "subject": "-----BEGIN PRIVATE KEY----- leaked",
                    "days_left": -2,
                },
            ],
            "health_probes": [{"target": "https://127.0.0.1:8443/healthz", "kind": "https", "healthy": True, "status_code": 200, "latency_ms": 4}],
            "env": {"SERVICE_NAME": "billing", "CLIENT_SECRET": "topsecret"},
        }
        r = client.post("/api/v1/containers/checkin", headers={"X-Agent-Token": tok_b}, json=sidecar_payload)
        assert r.status_code == 200, r.text
        assert r.json()["ingested"] == 1
        assert r.json()["scrubbed_env_keys"] == 1

        # 5. GET /api/v1/containers — tenant isolation, filters, paging, secret scrubbing verification
        r_a = client.get("/api/v1/containers", headers={"Authorization": "Bearer " + pat_a})
        assert r_a.status_code == 200, r_a.text
        assert r_a.headers.get("x-page-limit") == "100"
        items_a = r_a.json()["items"]
        assert len(items_a) == 2
        assert all(x["tenant_id"] == org_a for x in items_a)

        # Filter privileged=true
        r_priv = client.get("/api/v1/containers?privileged=true", headers={"Authorization": "Bearer " + pat_a})
        assert r_priv.status_code == 200
        assert len(r_priv.json()["items"]) == 1
        risky_id = r_priv.json()["items"][0]["id"]
        hardened_id = next(x["id"] for x in items_a if x["id"] != risky_id)

        # Detail endpoint + findings + secret scrubbing + ETag 304
        r_det = client.get(f"/api/v1/containers/{risky_id}", headers={"Authorization": "Bearer " + pat_a})
        assert r_det.status_code == 200
        det = r_det.json()
        assert det["env_keys"] == ["APP_ENV", "LOG_LEVEL"]
        assert det["scrubbed_env_count"] == 4
        raw_det = json.dumps(det)
        for forbidden in ("DO_NOT_STORE", "DB_PASSWORD", "STRIPE_API_KEY", "JWT_SECRET", "AUTH_TOKEN"):
            assert forbidden not in raw_det, f"Leaked secret info: {forbidden}"
        rule_ids = {f["rule_id"] for f in det["findings"]}
        expected_rules = {
            "CTR_PRIVILEGED", "CTR_HOST_NETWORK", "CTR_HOST_PID", "CTR_HOST_IPC",
            "CTR_RUN_AS_ROOT", "CTR_PRIV_ESCALATION", "CTR_WRITABLE_ROOTFS",
            "CTR_CAPS_NOT_DROPPED", "CTR_MUTABLE_IMAGE_TAG", "CTR_HIGH_RESTARTS",
        }
        assert expected_rules <= rule_ids, f"Missing rules: {expected_rules - rule_ids}"

        etag = r_det.headers.get("etag")
        assert etag
        r_304 = client.get(f"/api/v1/containers/{risky_id}", headers={"Authorization": "Bearer " + pat_a, "If-None-Match": etag})
        assert r_304.status_code == 304

        # Hardened workload has 0 findings
        r_hard = client.get(f"/api/v1/containers/{hardened_id}", headers={"Authorization": "Bearer " + pat_a})
        assert r_hard.status_code == 200
        assert r_hard.json()["findings"] == []

        # Cross-tenant isolation: OrgBeta cannot read OrgAlpha's container
        r_cross = client.get(f"/api/v1/containers/{risky_id}", headers={"Authorization": "Bearer " + pat_b})
        assert r_cross.status_code == 404

        # OrgBeta sees its own sidecar workload with TLS cert findings and PEM redaction
        r_b = client.get("/api/v1/containers?mode=sidecar", headers={"Authorization": "Bearer " + pat_b})
        assert r_b.status_code == 200
        items_b = r_b.json()["items"]
        assert len(items_b) == 1
        beta_id = items_b[0]["id"]
        r_b_det = client.get(f"/api/v1/containers/{beta_id}", headers={"Authorization": "Bearer " + pat_b})
        assert r_b_det.status_code == 200
        b_det = r_b_det.json()
        b_rules = {f["rule_id"] for f in b_det["findings"]}
        assert {"CTR_TLS_CERT_EXPIRING", "CTR_TLS_CERT_EXPIRED"} <= b_rules
        assert "BEGIN PRIVATE KEY" not in json.dumps(b_det)
        assert b_det["env_keys"] == ["SERVICE_NAME"]

        # 6. Web UI rendering, CSP-safety, RBAC
        _login(client, "helpdesk_user", "Help Desk", org_a)
        r_deny = client.get("/containers")
        assert r_deny.status_code == 403

        _login(client, "server_admin", "Server,Admin", org_a)
        r_ui = client.get("/containers")
        assert r_ui.status_code == 200
        html = r_ui.text
        assert "Containers &amp; Kubernetes" in html
        assert "risky-api" in html
        assert "<script>" not in html.lower()
        assert 'style="' not in html.lower()
        assert not re.search(r"\bB-\d+\b", html)

        r_ui_det = client.get(f"/containers/{risky_id}")
        assert r_ui_det.status_code == 200
        assert "CTR_PRIVILEGED" in r_ui_det.text
        assert "<script>" not in r_ui_det.text.lower()
        assert 'style="' not in r_ui_det.text.lower()

    # 7. Static security lint of K8s manifests, Compose, Dockerfile, and Helm chart
    ds_docs = list(yaml.safe_load_all((ROOT / "install/container/k8s-daemonset.yaml").read_text()))
    cluster_roles = [d for d in ds_docs if d and d.get("kind") == "ClusterRole"]
    assert len(cluster_roles) == 1
    for rule in cluster_roles[0]["rules"]:
        assert "*" not in rule.get("apiGroups", [])
        assert "*" not in rule.get("resources", [])
        assert "*" not in rule.get("verbs", [])
        for res_name in rule.get("resources", []):
            assert "secret" not in res_name.lower(), f"ClusterRole must not access secrets: {res_name}"
            assert "exec" not in res_name.lower(), f"ClusterRole must not allow exec: {res_name}"
        for verb in rule.get("verbs", []):
            assert verb in ("get", "list", "watch"), f"ClusterRole must be read-only, found verb: {verb}"

    daemonsets = [d for d in ds_docs if d and d.get("kind") == "DaemonSet"]
    assert len(daemonsets) == 1
    ds_pod_spec = daemonsets[0]["spec"]["template"]["spec"]
    assert ds_pod_spec.get("hostNetwork") is False
    assert ds_pod_spec.get("hostPID") is False
    assert ds_pod_spec.get("hostIPC") is False
    ds_sc = ds_pod_spec["containers"][0]["securityContext"]
    assert ds_sc["privileged"] is False
    assert ds_sc["runAsNonRoot"] is True
    assert ds_sc["runAsUser"] == 65532
    assert ds_sc["readOnlyRootFilesystem"] is True
    assert ds_sc["allowPrivilegeEscalation"] is False
    assert "ALL" in ds_sc["capabilities"]["drop"]

    sc_doc = yaml.safe_load((ROOT / "install/container/k8s-sidecar-example.yaml").read_text())
    sc_pod = sc_doc["spec"]["template"]["spec"]
    assert sc_pod.get("automountServiceAccountToken") is False
    assert not sc_pod.get("volumes")
    sidecar_c = next(c for c in sc_pod["containers"] if c["name"] == "mmit-sidecar-agent")
    assert sidecar_c["securityContext"]["runAsNonRoot"] is True
    assert sidecar_c["securityContext"]["runAsUser"] == 65532
    assert sidecar_c["securityContext"]["readOnlyRootFilesystem"] is True
    assert sidecar_c["securityContext"]["allowPrivilegeEscalation"] is False
    assert "ALL" in sidecar_c["securityContext"]["capabilities"]["drop"]

    compose = yaml.safe_load((ROOT / "install/container/docker-compose.node.yml").read_text())
    svc = compose["services"]["mmit-container-agent"]
    assert svc["user"] == "65532:65532"
    assert svc["read_only"] is True
    assert "ALL" in svc["cap_drop"]
    assert "no-new-privileges:true" in svc["security_opt"]
    assert any(v.endswith(":ro") for v in svc["volumes"])

    df_txt = (ROOT / "install/container/Dockerfile.agent").read_text()
    assert "USER 65532:65532" in df_txt

    helm_rbac = (ROOT / "install/container/helm/mmit-container-agent/templates/rbac.yaml").read_text()
    assert "secrets" not in helm_rbac.lower()
    assert "exec" not in helm_rbac.lower()
    assert '"*"' not in helm_rbac

    # 8. Live smoke test of agent/mmit_container_agent.py --mode sidecar --dry-run
    env = dict(os.environ)
    env["TEST_SAFE_VAR"] = "visible-key-only"
    env["FAKE_SECRET_TOKEN"] = "must-not-appear-in-output"
    proc = subprocess.run(
        [sys.executable, str(ROOT / "agent/mmit_container_agent.py"), "--mode", "sidecar", "--dry-run"],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    out = json.loads(proc.stdout)
    assert out["mode"] == "sidecar"
    assert len(out["workloads"]) == 1
    w0 = out["workloads"][0]
    assert "TEST_SAFE_VAR" in w0["env_keys"]
    assert "FAKE_SECRET_TOKEN" not in proc.stdout
    assert "must-not-appear-in-output" not in proc.stdout
    assert "visible-key-only" not in proc.stdout

    print("ALL B-96 CONTAINER AGENT TESTS PASSED")


if __name__ == "__main__":
    try:
        run_tests()
    finally:
        shutil.rmtree(D, ignore_errors=True)
