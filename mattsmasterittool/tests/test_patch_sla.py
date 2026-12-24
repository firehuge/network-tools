import os
import tempfile
import pytest


def test_patch_sla_allowlist_and_sync(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-psla-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, sbom
        init13()

        with pytest.raises(ValueError):
            sbom.fetch_patch_sla_source("unknown")
        with pytest.raises(ValueError):
            sbom.fetch_patch_sla_source("nvd", base_url="https://172.16.0.10/cves")

        def fake_fetch(src, *, limit=15):
            return [{
                "source": src,
                "advisory_id": f"{src.upper()}-1",
                "title": "Sample advisory",
                "severity": "critical",
                "cvss_score": 9.8,
                "published_at": "2026-12-20T00:00:00Z",
                "sla_days": 15,
                "due_date": "2027-01-04",
                "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-0001",
            }]

        res = sbom.sync_patch_sla_advisories("all", limit=5, fetcher=fake_fetch)
        assert res["synced_total"] == 2
        assert res["by_source"] == {"nvd": 1, "cisa_ics": 1}
