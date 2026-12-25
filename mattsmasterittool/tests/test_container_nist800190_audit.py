import json
import os
import tempfile


def test_container_nist800190_audit(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-c800190-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, sbom
        init13()

        # 1. Hardened container
        db_mod.ex(
            "INSERT INTO container_workloads(cluster_name, runtime, namespace, container_name, image, image_digest, state, restart_count, network_mode, exposed_ports_json, security_flags_json, health_probes_json, last_seen, updated_at) "
            "VALUES('prod-east', 'podman', 'apps', 'api-gw', 'registry.example.org/api:1.4.2', 'sha256:abcdef123456', 'running', 0, 'bridge', ?, ?, ?, '2026-12-24T22:00:00Z', '2026-12-24T22:00:00Z')",
            (json.dumps([8443]), json.dumps({"privileged": False, "run_as_root": False}), json.dumps([{"type": "http", "path": "/healthz"}])),
        )
        # 2. Risky container
        db_mod.ex(
            "INSERT INTO container_workloads(cluster_name, runtime, namespace, container_name, image, image_digest, state, restart_count, network_mode, exposed_ports_json, security_flags_json, health_probes_json, last_seen, updated_at) "
            "VALUES('prod-east', 'docker', 'default', 'legacy-db', 'postgres:latest', '', 'running', 9, 'host', ?, ?, ?, '2026-12-24T22:00:00Z', '2026-12-24T22:00:00Z')",
            (json.dumps([5432, 22]), json.dumps({"privileged": True}), json.dumps([])),
        )

        rep = sbom.audit_container_nist800190(max_restarts=5)
        s = rep["summary"]
        assert s["total_workloads"] == 2
        assert s["privileged_count"] == 1
        assert s["unpinned_count"] == 1
        assert s["host_net_count"] == 1
        assert s["risky_port_count"] == 1
        assert s["missing_probe_count"] == 1
        assert s["crashloop_count"] == 1

        md = sbom._container_nist800190_markdown(rep)
        assert "NIST SP 800-190" in md
        assert "PRIVILEGED_OR_ROOT" in md
        assert "HOST_NETWORK" in md
