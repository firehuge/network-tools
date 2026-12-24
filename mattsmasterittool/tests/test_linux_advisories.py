import os
import tempfile
import pytest


def test_linux_advisories_allowlist_and_sync(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-linadv-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, sbom
        init13()

        with pytest.raises(ValueError):
            sbom.fetch_linux_advisories("arch")
        with pytest.raises(ValueError):
            sbom.fetch_linux_advisories("redhat", base_url="https://172.16.0.10/cve.json")

        def fake_fetch(prov, *, limit=20):
            return [{
                "provider": prov,
                "advisory_id": f"{prov.upper()}-TEST-1",
                "title": f"Sample {prov} advisory",
                "severity": "high",
                "published_at": "2026-12-24T00:00:00Z",
                "cves": "CVE-2026-9999",
                "url": f"https://example.invalid/{prov}",
            }]

        res = sbom.sync_linux_advisories("all", limit=5, fetcher=fake_fetch)
        assert res["synced_total"] == 3
        assert res["by_provider"] == {"redhat": 1, "ubuntu": 1, "ghsa": 1}
