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


def test_github_release_tracker_and_version_drift(tmp_path, monkeypatch):
    import app.db as adb
    db_file = str(tmp_path / "net_intel_gh.db")
    monkeypatch.setenv("ITOPS_DB", db_file)
    monkeypatch.setattr(adb, "DB_PATH", db_file)
    from app.p4 import net_intel as N

    with adb.conn() as c:
        c.executescript(N.SCHEMA)

    def fake_fetch(url: str, timeout: int = 10):
        assert url == "https://api.github.com/repos/netbox-community/netbox/releases/latest"
        return {
            "tag_name": "v4.7.8",
            "name": "NetBox v4.7.8",
            "published_at": "2026-12-20T12:00:00Z",
            "html_url": "https://github.com/netbox-community/netbox/releases/tag/v4.7.8",
            "prerelease": False,
        }

    r0 = N.lookup_github_release("netbox-community/netbox", current_version="v4.7.0", live=False)
    assert r0["cached"] is False and r0["tag_name"] == "" and r0["drift_status"] == "unknown"

    r1 = N.lookup_github_release("netbox-community/netbox", current_version="v4.7.0", live=True, fetcher=fake_fetch)
    assert r1["cached"] is False and r1["tag_name"] == "v4.7.8" and r1["drift_status"] == "upgrade_available"

    r2 = N.lookup_github_release("netbox-community/netbox", current_version="4.7.8", live=False)
    assert r2["cached"] is True and r2["drift_status"] == "up_to_date"

    assert N.compare_release_versions("v4.8.0", "v4.7.8") == "ahead"
    try:
        N.parse_github_repo("bad/../../etc/passwd")
        assert False, "expected ValueError"
    except ValueError:
        pass


def test_abusech_ioc_sync_and_vendor_edl_exports(tmp_path, monkeypatch):
    import app.db as adb
    db_file = str(tmp_path / "net_intel_edl.db")
    monkeypatch.setenv("ITOPS_DB", db_file)
    monkeypatch.setattr(adb, "DB_PATH", db_file)
    from app.p4 import net_intel as N

    with adb.conn() as c:
        c.executescript(N.SCHEMA)

    def fake_fetch(url: str, timeout: int = 10, *, headers=None, post_body=None, max_bytes=0):
        assert headers and headers.get("Auth-Key") == "test-key"
        if "threatfox-api.abuse.ch" in url:
            return {
                "query_status": "ok",
                "data": [
                    {"ioc": "198.51.100.42:443", "ioc_type": "ip:port", "threat_type": "botnet_cc", "malware_printable": "CobaltStrike", "confidence_level": 90, "first_seen": "2026-12-23"},
                    {"ioc": "bad-c2.example.org", "ioc_type": "domain", "threat_type": "botnet_cc", "malware_printable": "AsyncRAT", "confidence_level": 80, "first_seen": "2026-12-23"},
                ],
            }
        return {
            "query_status": "ok",
            "urls": [
                {"url": "http://203.0.113.77/payload.bin", "threat": "malware_download", "tags": ["elf"], "date_added": "2026-12-23"},
            ],
        }

    res = N.sync_abusech_iocs("all", days=1, limit=10, auth_key="test-key", fetcher=fake_fetch)
    assert res["threatfox_synced"] == 2
    assert res["urlhaus_synced"] == 1
    assert res["total_cached"] >= 4

    panos_body, panos_cnt = N.render_firewall_edl("ip", "panos")
    assert panos_cnt == 2 and "198.51.100.42" in panos_body and "203.0.113.77" in panos_body

    mt_body, mt_cnt = N.render_firewall_edl("ip", "mikrotik")
    assert mt_cnt == 2 and "/ip firewall address-list add list=MMIT-IOC-BLOCK address=198.51.100.42" in mt_body

    vy_body, _ = N.render_firewall_edl("ip", "vyos")
    assert "set firewall group address-group MMIT-IOC-BLOCK address 203.0.113.77" in vy_body

    ios_body, _ = N.render_firewall_edl("ip", "iosxe")
    assert "object-group network MMIT-IOC-BLOCK" in ios_body and " host 198.51.100.42" in ios_body

    dom_body, dom_cnt = N.render_firewall_edl("domain", "fortigate")
    assert dom_cnt == 1 and "bad-c2.example.org" in dom_body


def test_domain_posture_offline_and_scoring(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        _use_temp_db(monkeypatch, os.path.join(td, "netintel_dom.db"))
        from app.db import conn
        from app.p4 import net_intel as N

        with conn() as c:
            c.executescript(N.SCHEMA)

        def fake_doh(url: str):
            if "type=DS" in url:
                return {"Status": 0, "AD": True, "Answer": [{"type": 43, "data": "2371 13 2 ABCD"}]}
            if "type=CAA" in url:
                return {"Status": 0, "AD": True, "Answer": [{"type": 257, "data": '0 issue "letsencrypt.org"'}]}
            if "type=MX" in url:
                return {"Status": 0, "AD": True, "Answer": [{"type": 15, "data": "10 mail.example.com."}]}
            if "_dmarc." in url:
                return {"Status": 0, "AD": True, "Answer": [{"type": 16, "data": '"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'}]}
            if "_mta-sts." in url:
                return {"Status": 0, "AD": True, "Answer": [{"type": 16, "data": '"v=STSv1; id=20261223"'}]}
            return {"Status": 0, "AD": True, "Answer": [{"type": 16, "data": '"v=spf1 include:_spf.example.com -all"'}]}

        live = N.check_domain_posture("example.com", live=True, fetcher=fake_doh)
        assert live["source"] == "live"
        assert live["dnssec_valid"] is True
        assert live["dmarc_policy"] == "reject"
        assert live["score"] == 100
        assert live["grade"] == "A"
        assert live["bod_18_01_compliant"] is True
        assert live["findings"] == []

        cached = N.check_domain_posture("example.com", live=False)
        assert cached["source"] == "cache"
        assert cached["score"] == 100
        assert cached["bod_18_01_compliant"] is True

def test_tls_and_http_header_audits(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        _use_temp_db(monkeypatch, os.path.join(td, "netintel_tls_http.db"))
        from app.db import conn
        from app.p4 import net_intel as N

        with conn() as c:
            c.executescript(N.SCHEMA)

        def fake_tls(h: str, pt: int):
            return {
                "tls_version": "TLSv1.3", "cipher_name": "TLS_AES_256_GCM_SHA384",
                "cipher_bits": 256, "cert_subject": h, "cert_issuer": "R11",
                "cert_not_after": "Mar 24 12:00:00 2027 GMT", "days_remaining": 90, "san_count": 2,
            }

        t_live = N.audit_tls_endpoint("example.com", port=443, live=True, probe=fake_tls)
        assert t_live["score"] == 100 and t_live["grade"] == "A" and t_live["nist_800_52_compliant"] is True
        assert N.audit_tls_endpoint("example.com", port=443, live=False)["source"] == "cache"

        def fake_http(h: str):
            return 200, {
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": "geolocation=()",
            }

        h_live = N.audit_http_headers("example.com", live=True, probe=fake_http)
        assert h_live["score"] == 100 and h_live["grade"] == "A" and h_live["owasp_baseline_pass"] is True
        assert N.audit_http_headers("example.com", live=False)["source"] == "cache"

def test_unified_external_perimeter_audit(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        _use_temp_db(monkeypatch, os.path.join(td, "netintel_perim.db"))
        from app.db import conn
        from app.p4 import net_intel as N

        with conn() as c:
            c.executescript(N.SCHEMA)

        def fake_doh(url: str):
            if "type=DS" in url:
                return {"Status": 0, "AD": True, "Answer": [{"type": 43, "data": "2371 13 2 ABCD"}]}
            if "type=CAA" in url:
                return {"Status": 0, "AD": True, "Answer": [{"type": 257, "data": '0 issue "letsencrypt.org"'}]}
            if "type=MX" in url:
                return {"Status": 0, "AD": True, "Answer": [{"type": 15, "data": "10 mail.example.com."}]}
            if "_dmarc." in url:
                return {"Status": 0, "AD": True, "Answer": [{"type": 16, "data": '"v=DMARC1; p=reject"'}]}
            if "_mta-sts." in url:
                return {"Status": 0, "AD": True, "Answer": [{"type": 16, "data": '"v=STSv1; id=20261224"'}]}
            return {"Status": 0, "AD": True, "Answer": [{"type": 16, "data": '"v=spf1 -all"'}]}

        def fake_tls(h: str, pt: int):
            return {
                "tls_version": "TLSv1.3", "cipher_name": "TLS_AES_256_GCM_SHA384",
                "cipher_bits": 256, "cert_subject": h, "cert_issuer": "R11",
                "cert_not_after": "Mar 24 12:00:00 2027 GMT", "days_remaining": 90, "san_count": 2,
            }

        def fake_http(h: str):
            return 200, {
                "Strict-Transport-Security": "max-age=31536000",
                "Content-Security-Policy": "default-src 'self'",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }

        res = N.audit_external_perimeter(
            "example.com", live=True,
            doh_fetcher=fake_doh, tls_probe=fake_tls, http_probe=fake_http,
            ip_resolver=lambda _: "198.51.100.10",
        )
        assert res["overall_score"] == 100 and res["overall_grade"] == "A"
        assert res["federal_ready"] is True and res["top_findings"] == []
        assert N.audit_external_perimeter("example.com", live=False)["source"] == "cache"

def test_urlscan_public_sightings_offline_and_cache(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        _use_temp_db(monkeypatch, os.path.join(td, "netintel_urlscan.db"))
        from app.db import conn
        from app.p4 import net_intel as N

        with conn() as c:
            c.executescript(N.SCHEMA)

        def fake_fetch(url: str):
            return {
                "total": 18,
                "results": [
                    {
                        "task": {"time": "2026-12-24T01:00:00Z", "url": "https://example.com/"},
                        "page": {"url": "https://example.com/", "ip": "198.51.100.10", "asn": "AS13335", "asnname": "CLOUDFLARENET", "status": "200"},
                        "result": "https://urlscan.io/api/v1/result/demo-1/",
                    }
                ],
            }

        res = N.lookup_urlscan_domain("example.com", size=5, live=True, fetcher=fake_fetch)
        assert res["source"] == "live" and res["total_hits"] == 18
        assert res["unique_ips"] == ["198.51.100.10"] and res["unique_asns"] == ["AS13335"]
        assert N.lookup_urlscan_domain("example.com", live=False)["source"] == "cache"


def test_mitre_attack_matrix_offline_sync_and_coverage(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        _use_temp_db(monkeypatch, os.path.join(td, "netintel_mitre.db"))
        from app.db import conn
        from app.p4 import net_intel as N

        with conn() as c:
            c.executescript(N.SCHEMA)

        # Offline empty cache -> gap score 0, grade F, 12 techniques
        empty = N.get_mitre_attack_matrix(live=False)
        assert empty["source"] == "cache"
        assert empty["total_techniques"] == 12
        assert empty["coverage_score"] == 0 and empty["grade"] == "F"
        assert empty["gap_count"] == 12

        # Mock STIX 2.1 index sync + partial telemetry populated
        def fake_stix():
            return {
                "name": "MITRE ATT&CK",
                "collections": [
                    {
                        "id": "x-mitre-collection--enterprise",
                        "name": "Enterprise ATT&CK",
                        "versions": [{"version": "20.2", "modified": "2026-12-23T17:20:18Z", "url": "https://example.org/enterprise-20.2.json"}],
                    },
                    {
                        "id": "x-mitre-collection--ics",
                        "name": "ICS ATT&CK",
                        "versions": [{"version": "20.2", "modified": "2026-12-23T17:21:46Z", "url": "https://example.org/ics-20.2.json"}],
                    },
                ],
            }

        with conn() as c:
            c.execute("INSERT INTO net_intel_ioc_feed(source, ioc_type, indicator, updated_at) VALUES('threatfox','ip','198.51.100.5','2026-12-24')")
            c.execute("INSERT INTO net_intel_urlscan_cache(domain, total_hits, checked_at) VALUES('example.com', 5, '2026-12-24')")

        synced = N.get_mitre_attack_matrix(live=True, fetcher=fake_stix)
        assert synced["source"] == "live"
        assert synced["enterprise_version"] == "20.2"
        assert len(synced["collections"]) == 2
        assert synced["covered_count"] >= 1
        assert synced["coverage_score"] > 0

        # Tactic filter
        c2 = N.get_mitre_attack_matrix(tactic="Command and Control", live=False)
        assert c2["source"] == "cache"
        assert c2["total_techniques"] == 3
        assert all(t["tactic"] == "Command and Control" for t in c2["techniques"])


def test_github_meta_cloud_feed_and_cloud_egress_edl(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        _use_temp_db(monkeypatch, os.path.join(td, "netintel_cloud_edl.db"))
        from app.db import conn
        from app.p4 import net_intel as N

        with conn() as c:
            c.executescript(N.SCHEMA)

        def fake_github_meta(_url: str):
            return {
                "verifiable_password_authentication": True,
                "hooks": ["192.0.2.0/26"],
                "actions": ["198.51.100.0/25", "2001:db8:1::/48"],
                "git": ["203.0.113.0/26"],
            }

        res = N.sync_cloud_prefixes("github", fetcher=fake_github_meta)
        assert res["provider"] == "github" and res["prefix_count"] == 4

        matched = N.match_ip_against_cloud_prefixes("192.0.2.15", provider="github")
        assert matched["matched"] is True and matched["matches"][0]["service"] == "hooks"

        panos_body, panos_n = N.render_cloud_egress_edl(provider="github", ip_version=4, fmt="panos")
        assert panos_n == 3 and "192.0.2.0/26" in panos_body and "2001:db8" not in panos_body

        hooks_body, hooks_n = N.render_cloud_egress_edl(provider="github", service="hooks", fmt="vyos")
        assert hooks_n == 1 and "set firewall group network-group MMIT-CLOUD-ALLOW-GITHUB network 192.0.2.0/26" in hooks_body

        mk_body, mk_n = N.render_cloud_egress_edl(provider="github", fmt="mikrotik")
        assert mk_n == 3 and "list=MMIT-CLOUD-ALLOW-GITHUB" in mk_body

        ios_body, ios_n = N.render_cloud_egress_edl(provider="github", service="git", fmt="iosxe")
        assert ios_n == 1 and "object-group network MMIT-CLOUD-ALLOW-GITHUB" in ios_body and "203.0.113.0 255.255.255.192" in ios_body


def test_bgp_origin_manrs_audit_and_summary(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        _use_temp_db(monkeypatch, os.path.join(td, "netintel_bgp_manrs.db"))
        from app.db import conn
        from app.p4 import net_intel as N

        with conn() as c:
            c.executescript(N.SCHEMA)

        # Cache miss offline
        miss = N.audit_bgp_origin("AS13335", "198.51.100.0/24", live=False)
        assert miss["source"] == "cache_miss" and miss["manrs_ready"] is False

        def fake_fetch(url: str, **_kw):
            if "rpki-validation" in url:
                return {"data": {"status": "valid", "validating_roas": [{"origin": "13335", "prefix": "198.51.100.0/24", "max_length": 24}]}}
            if "as-overview" in url:
                return {"data": {"holder": "CLOUDFLARENET", "announced": True}}
            if "announced-prefixes" in url:
                return {"data": {"prefixes": [{"prefix": "198.51.100.0/24"}]}}
            if "peeringdb.com" in url:
                return {"data": [{"name": "Cloudflare", "aka": "CF", "website": "https://example.com", "info_type": "Content", "info_traffic": "100+ Tbps", "policy_general": "Open", "ix_count": 2, "fac_count": 1}]}
            return {}

        res = N.audit_bgp_origin("AS13335", "198.51.100.0/24", live=True, fetcher=fake_fetch)
        assert res["source"] == "live" and res["score"] == 100 and res["grade"] == "A"
        assert res["manrs_ready"] is True and res["hijack_risk"] == "low"
        assert N.audit_bgp_origin("13335", "198.51.100.0/24", live=False)["source"] == "cache"

        summ = N.get_network_intel_summary()
        assert summ["bgp_audits_total"] == 1 and summ["bgp_manrs_ready"] == 1
        assert "mitre_coverage_score" in summ and "cache_counts" in summ


def test_public_firewall_blocklist_sync_and_edl_render(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        _use_temp_db(monkeypatch, os.path.join(td, "netintel_pub_bl.db"))
        from app.db import conn
        from app.p4 import net_intel as N

        with conn() as c:
            c.executescript(N.SCHEMA)

        def fake_fetch(host: str, path: str) -> str:
            if "spamhaus" in host and "dropv6" in path:
                return "; Spamhaus DROPv6\n2001:db8:dead::/48 ; SBL0002\n"
            if "spamhaus" in host:
                return "; Spamhaus DROP\n192.0.2.0/26 ; SBL0001\nnot-an-ip\n"
            if "torproject" in host:
                return "# Tor exits\n198.51.100.77\n"
            if "emergingthreats" in host:
                return "203.0.113.88\n"
            if "feodotracker" in host:
                return "# Feodo C2\n203.0.113.222\n"
            return "192.0.2.99\n"

        res = N.sync_public_blocklist(feed="all", limit=50, fetcher=fake_fetch)
        assert res["total_synced"] == 6 and res["total_cached"] == 6
        assert res["synced_by_feed"]["spamhaus_drop"] == 1
        assert res["synced_by_feed"]["tor_exits"] == 1

        edl_body, edl_n = N.render_firewall_edl(kind="ip", fmt="panos", min_confidence=80)
        assert edl_n == 6 and "192.0.2.0/26" in edl_body and "203.0.113.222" in edl_body and "2001:db8:dead::/48" in edl_body and "198.51.100.77" in edl_body


def test_perimeter_scoreboard_batch_and_dropv6(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        _use_temp_db(monkeypatch, os.path.join(td, "netintel_sb.db"))
        from app.db import conn
        from app.p4 import net_intel as N

        with conn() as c:
            c.executescript(N.SCHEMA)

        # Test Spamhaus DROPv6 parsing & sync
        def fake_v6(host: str, path: str) -> str:
            return "; Spamhaus DROPv6\n2001:db8:cafe::/48 ; SBL9999\n"

        r6 = N.sync_public_blocklist(feed="spamhaus_dropv6", limit=10, fetcher=fake_v6)
        assert r6["synced_by_feed"]["spamhaus_dropv6"] == 1
        edl_body, edl_n = N.render_firewall_edl(kind="ip", fmt="panos", min_confidence=90)
        assert edl_n == 1 and "2001:db8:cafe::/48" in edl_body

        # Seed two perimeter records and check worst-first scoreboard
        with conn() as c:
            c.execute(
                "INSERT INTO net_intel_perimeter_audit_cache(domain, overall_score, overall_grade, bod_18_01_compliant, nist_800_52_compliant, owasp_baseline_pass, federal_ready, top_findings_json, checked_at) VALUES(?,?,?,?,?,?,?,?,?)",
                ("good.example.com", 100, "A", 1, 1, 1, 1, "[]", "2026-12-24"),
            )
            c.execute(
                "INSERT INTO net_intel_perimeter_audit_cache(domain, overall_score, overall_grade, bod_18_01_compliant, nist_800_52_compliant, owasp_baseline_pass, federal_ready, top_findings_json, checked_at) VALUES(?,?,?,?,?,?,?,?,?)",
                ("weak.example.net", 40, "F", 0, 0, 0, 0, '["[DNS/Email] Missing DMARC"]', "2026-12-24"),
            )

        sb = N.get_perimeter_scoreboard()
        assert sb["total_domains"] == 2 and sb["avg_score"] == 70 and sb["avg_grade"] == "C"
        assert sb["federal_ready_count"] == 1
        assert sb["domains"][0]["domain"] == "weak.example.net"
        assert any("weak.example.net" in r for r in sb["priority_remediations"])

        batch = N.audit_perimeter_batch("good.example.com, weak.example.net", live=False)
        assert batch["total_domains"] == 2 and batch["domains"][0]["domain"] == "weak.example.net"


def test_oracle_fastly_atlassian_cloud_egress_and_feodo_c2(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        _use_temp_db(monkeypatch, os.path.join(td, "netintel_v080.db"))
        from app.db import conn
        from app.p4 import net_intel as N

        with conn() as c:
            c.executescript(N.SCHEMA)

        def fake_json(url: str, **_kw):
            if "oracle.com" in url:
                return {"last_updated_timestamp": "2026-12-24", "regions": [{"region": "us-ashburn-1", "cidrs": [{"cidr": "192.0.2.128/26", "tags": ["OCI"]}]}]}
            if "fastly.com" in url:
                return {"addresses": ["198.51.100.128/26"], "ipv6_addresses": ["2001:db8:f00::/48"]}
            if "atlassian.com" in url:
                return {"syncToken": "99", "items": [{"cidr": "203.0.113.128/26", "product": ["jira"], "region": ["us-east-1"]}]}
            raise AssertionError(url)

        for prov in ("oracle", "fastly", "atlassian"):
            r = N.sync_cloud_prefixes(prov, fetcher=fake_json)
            assert r["prefix_count"] >= 1

        edl, cnt = N.render_cloud_egress_edl(provider="oracle", fmt="panos", ip_version=4)
        assert cnt == 1 and "192.0.2.128/26" in edl
        edl2, cnt2 = N.render_cloud_egress_edl(provider="atlassian", fmt="fortigate", ip_version=4)
        assert cnt2 == 1 and "203.0.113.128/26" in edl2

        rf = N.sync_public_blocklist(feed="feodo_c2", limit=10, fetcher=lambda h, path: "# Feodo\n203.0.113.222\n")
        assert rf["synced_by_feed"]["feodo_c2"] == 1
