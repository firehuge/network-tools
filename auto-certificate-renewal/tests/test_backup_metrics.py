import json

import pytest

from app import backup, ha, metrics


def test_backup_roundtrip_and_separate_kek(cfg, tmp_path, monkeypatch):
    from app.db import DB
    from app.service import Service
    from app.vault import Vault
    svc = Service(DB(cfg.db_path), Vault.from_settings(cfg), cfg)
    svc.add_issuer("lab", "localca", {"days": 30})
    svc.add_device("dev", "simulated", "h", creds={"password": "s3cret"})
    cid = svc.add_cert("web", "lab", "web.example.test"); svc.issue(cid)
    pub = backup.keygen(str(tmp_path / "kek.pem"))
    assert (tmp_path / "kek.pem").stat().st_mode & 0o777 == 0o600 and pub.startswith("acr-backup-x25519:")
    files = backup.backup(cfg, pub, str(tmp_path / "bk"))
    db_f, key_f = [f for f in files if "acr-db-" in f][0], [f for f in files if "vaultkey" in f][0]
    raw = open(db_f, "rb").read()
    assert b"SQLite" not in raw and b"web.example.test" not in raw  # encrypted
    hd = backup.header(raw)
    assert hd["kind"] == "db" and "eph" in hd
    r = backup.restore(str(tmp_path / "kek.pem"), db_f, key_f, str(tmp_path / "restored"))
    assert r["integrity"] == "ok" and r["rows"]["certificates"] == 1 and "opened" in r["vault_key_matches"]
    assert (tmp_path / "restored/acr.db").stat().st_mode & 0o777 == 0o600
    with pytest.raises(backup.BackupError):
        backup.restore(str(tmp_path / "kek.pem"), db_f, key_f, str(tmp_path / "restored"))  # no silent overwrite
    backup.keygen(str(tmp_path / "other.pem"))
    with pytest.raises(backup.BackupError, match="made for KEK"):
        backup.restore(str(tmp_path / "other.pem"), db_f, None, str(tmp_path / "x"))
    t = bytearray(raw); t[-5] ^= 1; open(tmp_path / "t.acrbk", "wb").write(bytes(t))
    with pytest.raises(backup.BackupError, match="tampered"):
        backup.restore(str(tmp_path / "kek.pem"), str(tmp_path / "t.acrbk"), None, str(tmp_path / "y"))
    # wrong vault key for this DB is detected
    other_cfg_key = tmp_path / "wrong.acrbk"
    open(other_cfg_key, "wb").write(backup.seal(b"A" * 44, backup.load_public(pub), "vaultkey", {"exportable": True}))
    with pytest.raises(Exception):
        backup.restore(str(tmp_path / "kek.pem"), db_f, str(other_cfg_key), str(tmp_path / "z"))


def test_metrics_and_standby(cfg, tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from app.web import create_app
    app = create_app(cfg, start_scheduler=False)
    svc = app.state.svc
    svc.add_issuer("lab", "localca", {"days": 30})
    cid = svc.add_cert("web", "lab", "web.example.test"); svc.issue(cid)
    svc.add_device("sim1", "simulated", "sim1")
    tid = svc.add_target("web", "sim1", {"type": "service", "name": "https"}, dry_run=False); svc.deploy(tid)
    c = TestClient(app)
    assert c.get("/metrics").status_code == 401
    monkeypatch.setenv("ACR_METRICS_TOKEN", "m-token")
    r = c.get("/metrics", headers={"authorization": "Bearer m-token"})
    assert r.status_code == 200
    t = r.text
    assert 'acr_certificate_expiry_timestamp_seconds{cert="web"' in t and 'acr_target_deployed_is_latest{target="%d"' % tid in t
    assert 'acr_target_last_status{' in t and 'acr_ha_role{role="single"} 1' in t and "# TYPE acr_runs_total counter" in t
    monkeypatch.setenv("ACR_HA_ROLE", "standby")
    assert not ha.scheduler_allowed() and c.get("/healthz").json()["role"] == "standby"
    from app.cli import main
    with pytest.raises(SystemExit, match="standby"):
        main(["run-once"])
    monkeypatch.setenv("ACR_HA_ROLE", "bogus")
    with pytest.raises(ValueError):
        ha.role()


def test_alert_rules_reference_real_metrics():
    import re
    from pathlib import Path
    rules = (Path(__file__).resolve().parents[1] / "deploy/prometheus/acr-alerts.yml").read_text()
    src = (Path(__file__).resolve().parents[1] / "app/metrics.py").read_text()
    for name in set(re.findall(r"\b(acr_[a-z0-9_]+)", rules)):
        assert f'"{name}"' in src, name
