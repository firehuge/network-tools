"""Tests for Prometheus / OpenMetrics exporter (/api/v1/metrics/prometheus)."""
from __future__ import annotations

import os
import tempfile


def test_render_prometheus_metrics_tenancy_and_format(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-prom-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, agent_telemetry as at
        init13()

        o1 = db_mod.ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Prom Org 1", None, db_mod.now()))
        o2 = db_mod.ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Prom Org 2", None, db_mod.now()))
        db_mod.ex("INSERT INTO assets(name, type, ip, org_id) VALUES(?,?,?,?)", ("srv-1", "Server", "192.0.2.11", o1))
        db_mod.ex("INSERT INTO assets(name, type, ip, org_id) VALUES(?,?,?,?)", ("srv-2", "Server", "192.0.2.12", o1))
        db_mod.ex("INSERT INTO assets(name, type, ip, org_id) VALUES(?,?,?,?)", ("srv-3", "Server", "192.0.2.21", o2))

        full_text = at.render_prometheus_metrics(None)
        assert "# TYPE mmit_assets_total gauge" in full_text
        assert f'mmit_assets_total{{org_id="{o1}"}} 2' in full_text
        assert f'mmit_assets_total{{org_id="{o2}"}} 1' in full_text

        scoped_text = at.render_prometheus_metrics({o1})
        assert f'mmit_assets_total{{org_id="{o1}"}} 2' in scoped_text
        assert f'mmit_assets_total{{org_id="{o2}"}}' not in scoped_text
