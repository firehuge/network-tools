import os
import tempfile
import pytest


def test_safe_parse_blocks_xxe():
    from app.safe_xml import safe_parse, UnsafeXMLError
    with tempfile.NamedTemporaryFile("wb", suffix=".xml", delete=False) as tf:
        tf.write(b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>')
        path = tf.name
    try:
        with pytest.raises(UnsafeXMLError):
            safe_parse(path)
    finally:
        os.unlink(path)


def test_mitre_sync_and_allowlist(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-mitre-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, threat_intel as ti
        init13()

        with pytest.raises(ValueError):
            ti.fetch_mitre_attack_index(url="https://172.16.0.10/index.json")

        res = ti.sync_mitre_attack_catalog(
            fetcher=lambda: [
                {
                    "id": "x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019",
                    "name": "Enterprise ATT&CK",
                    "description": "Enterprise threat matrix",
                    "versions": [{"version": "16.1", "modified": "2025-10-01T00:00:00Z", "url": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"}],
                }
            ]
        )
        assert res["collections_synced"] == 1
        row = db_mod.q("SELECT name, latest_version FROM mitre_attack_collections", one=True)
        assert row["name"] == "Enterprise ATT&CK"
        assert row["latest_version"] == "16.1"
