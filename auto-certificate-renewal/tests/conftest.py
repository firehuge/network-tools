import pytest

from app import config
from app.adapters import simulated
from app.db import DB
from app.service import Service
from app.vault import Vault


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    monkeypatch.setenv("ACR_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ACR_DRY_RUN_ONLY", "false")
    monkeypatch.setenv("ACR_SCHEDULER", "false")
    return config.load()


@pytest.fixture
def svc(cfg):
    simulated.STORES.clear()
    return Service(DB(cfg.db_path), Vault.from_settings(cfg), cfg)
