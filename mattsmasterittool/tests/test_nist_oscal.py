import os
import tempfile
import pytest


def test_nist_oscal_allowlist_and_sync(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-oscal-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import grc

        with pytest.raises(ValueError):
            grc.fetch_nist_oscal_catalog("https://172.16.0.10/catalog.json")
        with pytest.raises(ValueError):
            grc.fetch_nist_oscal_catalog("https://raw.githubusercontent.com/other/repo/main/x.json")

        sample = {
            "catalog": {
                "metadata": {
                    "title": "NIST SP 800-53 Rev 5",
                    "version": "5.2.0",
                    "oscal-version": "1.1.2",
                    "last-modified": "2025-08-27T00:00:00Z",
                },
                "groups": [
                    {
                        "id": "ac",
                        "title": "Access Control",
                        "controls": [
                            {
                                "id": "ac-2",
                                "title": "Account Management",
                                "class": "SP800-53",
                                "controls": [
                                    {"id": "ac-2.1", "title": "Automated System Account Management", "class": "SP800-53-enhancement"}
                                ],
                            }
                        ],
                    }
                ],
            }
        }
        res = grc.sync_nist_oscal_catalog(fetcher=lambda u: sample)
        assert res["version"] == "5.2.0"
        assert res["families_count"] == 1
        assert res["controls_count"] == 1
        assert res["enhancements_count"] == 1
        rows = db_mod.q("SELECT ctrl_id, family_id, parent_id FROM nist_oscal_controls ORDER BY ctrl_id")
        assert [r["ctrl_id"] for r in rows] == ["AC-2", "AC-2.1"]


def test_nist_oscal_baselines_sync(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-oscal-bl-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import grc

        with pytest.raises(ValueError):
            grc.sync_nist_oscal_baselines("ULTRA")

        sample = {
            "catalog": {
                "metadata": {"version": "5.2.0", "oscal-version": "1.2.3"},
                "groups": [{"id": "ac", "controls": [{"id": "ac-2", "title": "Account Management", "controls": [{"id": "ac-2.1", "title": "Automated"}]}]}],
            }
        }
        res = grc.sync_nist_oscal_baselines("all", fetcher=lambda u: sample)
        assert set(res["baselines"].keys()) == {"LOW", "MODERATE", "HIGH"}
        assert res["baselines"]["LOW"]["controls_count"] == 1
        assert res["baselines"]["LOW"]["enhancements_count"] == 1
