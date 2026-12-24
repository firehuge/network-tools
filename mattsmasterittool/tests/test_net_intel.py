"""Offline fixture tests for Enterprise BGP RPKI & Multi-Cloud Egress Prefix Intelligence."""
from __future__ import annotations

import os
import tempfile

def _use_temp_db(monkeypatch, db_file: str):
    import app.db as db_mod
    monkeypatch.setenv("ITOPS_DB", db_file)
    monkeypatch.setattr(db_mod, "DB_PATH", db_file)


def test_cloud_prefix_parsers_and_matcher(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        _use_temp_db(monkeypatch, os.path.join(td, "netintel.db"))
        from app.db import conn
        from app.p4 import net_intel as N

        with conn() as c:
            c.executescript(N.SCHEMA)

        aws_sample = {
            "syncToken": "1798070225",
            "prefixes": [{"ip_prefix": "198.51.100.0/24", "region": "us-east-1", "service": "S3"}],
            "ipv6_prefixes": [],
        }
        gcp_sample = {
            "syncToken": "1798056277529",
            "prefixes": [{"ipv4Prefix": "203.0.113.0/24", "service": "Google Cloud", "scope": "us-central1"}],
        }
        cf_sample = {
            "result": {"etag": "cf-v1", "ipv4_cidrs": ["192.0.2.0/24"], "ipv6_cidrs": []},
        }

        def fake_fetch(url: str):
            if "amazonaws.com" in url:
                return aws_sample
            if "gstatic.com" in url:
                return gcp_sample
            if "cloudflare.com" in url:
                return cf_sample
            return {"data": {"status": "valid", "validating_roas": [{"origin": "13335", "prefix": "192.0.2.0/24", "max_length": 24, "validity": "valid"}]}}

        assert N.sync_cloud_prefixes("aws", fetcher=fake_fetch)["prefix_count"] == 1
        assert N.sync_cloud_prefixes("gcp", fetcher=fake_fetch)["prefix_count"] == 1
        assert N.sync_cloud_prefixes("cloudflare", fetcher=fake_fetch)["prefix_count"] == 1

        m_aws = N.match_ip_against_cloud_prefixes("198.51.100.42")
        assert m_aws["matched"] is True
        assert m_aws["matches"][0]["provider"] == "aws"
        assert m_aws["matches"][0]["service"] == "S3"

        m_gcp = N.match_ip_against_cloud_prefixes("203.0.113.9", provider="gcp")
        assert m_gcp["matched"] is True
        assert m_gcp["matches"][0]["region"] == "us-central1"

        m_cf = N.match_ip_against_cloud_prefixes("192.0.2.10", provider="cloudflare")
        assert m_cf["matched"] is True

        m_miss = N.match_ip_against_cloud_prefixes("192.0.2.10", provider="aws")
        assert m_miss["matched"] is False

        # Offline-first RPKI returns unknown without live=True, then caches on live=True
        r0 = N.check_rpki("AS13335", "192.0.2.0/24", live=False, fetcher=fake_fetch)
        assert r0["status"] == "unknown" and r0["cached"] is False
        r1 = N.check_rpki("AS13335", "192.0.2.0/24", live=True, fetcher=fake_fetch)
        assert r1["status"] == "valid" and r1["cached"] is False
        r2 = N.check_rpki("13335", "192.0.2.0/24", live=False, fetcher=fake_fetch)
        assert r2["status"] == "valid" and r2["cached"] is True


def test_rdap_and_asn_offline_cache(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        _use_temp_db(monkeypatch, os.path.join(td, "netintel_rdap.db"))
        from app.db import conn
        from app.p4 import net_intel as N

        with conn() as c:
            c.executescript(N.SCHEMA)

        def fake_fetch(url: str):
            if "rdap.org" in url:
                return {
                    "handle": "NET-198-51-100-0-1",
                    "name": "EXAMPLE-NET",
                    "country": "US",
                    "cidr0_cidrs": [{"v4prefix": "198.51.100.0", "length": 24}],
                    "entities": [{"vcardArray": ["vcard", [["fn", {}, "text", "Example Network LLC"]]]}],
                }
            if "as-overview" in url:
                return {"data": {"holder": "CLOUDFLARENET", "announced": True}}
            return {"data": {"prefixes": [{"prefix": "198.51.100.0/24"}, {"prefix": "203.0.113.0/24"}]}}

        rd0 = N.lookup_rdap_ip("198.51.100.1", live=False, fetcher=fake_fetch)
        assert rd0["cached"] is False and rd0["handle"] == ""
        rd1 = N.lookup_rdap_ip("198.51.100.1", live=True, fetcher=fake_fetch)
        assert rd1["handle"] == "NET-198-51-100-0-1" and rd1["org_name"] == "Example Network LLC"
        rd2 = N.lookup_rdap_ip("198.51.100.1", live=False, fetcher=fake_fetch)
        assert rd2["cached"] is True and rd2["cidrs"] == ["198.51.100.0/24"]

        a1 = N.lookup_asn_overview("AS13335", live=True, fetcher=fake_fetch)
        assert a1["holder"] == "CLOUDFLARENET" and a1["announced"] is True and a1["prefix_count"] == 2
        a2 = N.lookup_asn_overview("13335", live=False, fetcher=fake_fetch)
        assert a2["cached"] is True and a2["prefix_count"] == 2


def test_ipinfo_offline_cache(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        _use_temp_db(monkeypatch, os.path.join(td, "netintel_ipinfo.db"))
        from app.db import conn
        from app.p4 import net_intel as N

        with conn() as c:
            c.executescript(N.SCHEMA)

        def fake_fetch(url: str):
            return {
                "ip": "198.51.100.1",
                "org": "AS13335 Example Cloud",
                "city": "Dallas",
                "region": "Texas",
                "country": "US",
                "timezone": "America/Chicago",
                "anycast": True,
            }

        i0 = N.lookup_ipinfo("198.51.100.1", live=False, fetcher=fake_fetch)
        assert i0["cached"] is False and i0["org"] == ""
        i1 = N.lookup_ipinfo("198.51.100.1", live=True, fetcher=fake_fetch)
        assert i1["org"] == "AS13335 Example Cloud" and i1["anycast"] is True
        i2 = N.lookup_ipinfo("198.51.100.1", live=False, fetcher=fake_fetch)
        assert i2["cached"] is True and i2["city"] == "Dallas"


def test_peeringdb_offline_cache():
    with tempfile.TemporaryDirectory() as td:
        os.environ["MMIT_DB_PATH"] = os.path.join(td, "netintel_pdb.db")
        from app.db import conn
        from app.p4 import net_intel as N

        with conn() as c:
            c.executescript(N.SCHEMA)

        def fake_fetch(url: str):
            return {
                "data": [{
                    "name": "Example Cloud",
                    "aka": "EXCLOUD",
                    "website": "https://example.org",
                    "info_type": "Content",
                    "info_traffic": "1-5 Tbps",
                    "policy_general": "Open",
                    "ix_count": 42,
                    "fac_count": 18,
                }]
            }

        p0 = N.lookup_peeringdb_asn("AS13335", live=False, fetcher=fake_fetch)
        assert p0["cached"] is False and p0["name"] == ""
        p1 = N.lookup_peeringdb_asn("AS13335", live=True, fetcher=fake_fetch)
        assert p1["name"] == "Example Cloud" and p1["ix_count"] == 42 and p1["policy_general"] == "Open"
        p2 = N.lookup_peeringdb_asn("13335", live=False, fetcher=fake_fetch)
        assert p2["cached"] is True and p2["fac_count"] == 18
