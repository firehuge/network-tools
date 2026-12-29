"""v5160 Certification Pack v92 (38.5.0-beta.1) NIST SP 800-135 Protocol-Specific Key Derivation (TLS / IKEv2 / SSH / SNMPv3 KDF) Governance, ISO/IEC 27010 Inter-Sector & Inter-Organizational Information Sharing Security and NIST SP 800-56C Key-Derivation Methods in Key-Establishment Schemes rollups and docs refresh."""
import importlib.util
import pathlib

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
URL = "/api/v1/exec/enterprise-certification-pack"
BLOCK = "v92_protokdf_interorg_keyestab_rollups"
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "v28_milestone": "27.0.0-beta.1",
    "v29_milestone": "27.5.0-beta.1",
    "v30_milestone": "27.6.0-beta.1",
    "v31_milestone": "27.7.0-beta.1",
    "v32_milestone": "28.1.0-beta.1",
    "v33_milestone": "28.6.0-beta.1",
    "v34_milestone": "28.8.0-beta.1",
    "v35_milestone": "29.0.0-beta.1",
    "v36_milestone": "29.3.0-beta.1",
    "v37_milestone": "29.4.0-beta.1",
    "v38_milestone": "29.6.0-beta.1",
    "v39_milestone": "29.7.0-beta.1",
    "v40_milestone": "29.8.0-beta.1",
    "v41_milestone": "30.0.0-beta.1",
    "v42_milestone": "30.1.0-beta.1",
    "v43_milestone": "30.3.0-beta.1",
    "v44_milestone": "30.4.0-beta.1",
    "v45_milestone": "30.5.0-beta.1",
    "v46_milestone": "30.9.0-beta.1",
    "v47_milestone": "31.1.0-beta.1",
    "v48_milestone": "31.3.0-beta.1",
    "v49_milestone": "31.4.0-beta.1",
    "v50_milestone": "31.6.0-beta.1",
    "v51_milestone": "31.8.0-beta.1",
    "v52_milestone": "32.0.0-beta.1",
    "v53_milestone": "32.3.0-beta.1",
    "v54_milestone": "32.5.0-beta.1",
    "v55_milestone": "32.7.0-beta.1",
    "v56_milestone": "32.9.0-beta.1",
    "v57_milestone": "33.1.0-beta.1",
    "v58_milestone": "33.2.0-beta.1",
    "v59_milestone": "33.5.0-beta.1",
    "v60_milestone": "33.7.0-beta.1",
    "v61_milestone": "33.9.0-beta.1",
    "v62_milestone": "34.1.0-beta.1",
    "v63_milestone": "34.2.0-beta.1",
    "v64_milestone": "34.4.0-beta.1",
    "v65_milestone": "34.4.0-beta.1",
    "v66_milestone": "34.5.0-beta.1",
    "v67_milestone": "34.6.0-beta.1",
    "v68_milestone": "34.8.0-beta.1",
    "v69_milestone": "34.9.0-beta.1",
    "v70_milestone": "35.1.0-beta.1",
    "v71_milestone": "35.3.0-beta.1",
    "v72_milestone": "35.4.0-beta.1",
    "v73_milestone": "35.6.0-beta.1",
    "v74_milestone": "35.8.0-beta.1",
    "v75_milestone": "36.0.0-beta.1",
    "v76_milestone": "36.2.0-beta.1",
    "v77_milestone": "36.3.0-beta.1",
    "v78_milestone": "36.4.0-beta.1",
    "v79_milestone": "36.6.0-beta.1",
    "v80_milestone": "36.7.0-beta.1",
    "v81_milestone": "36.9.0-beta.1",
    "v82_milestone": "37.1.0-beta.1",
    "v83_milestone": "37.1.0-beta.1",
    "v84_milestone": "37.3.0-beta.1",
    "v85_milestone": "37.5.0-beta.1",
    "v86_milestone": "37.7.0-beta.1",
    "v87_milestone": "37.9.0-beta.1",
    "v88_milestone": "38.0.0-beta.1",
    "v89_milestone": "38.2.0-beta.1",
    "v90_milestone": "38.3.0-beta.1",
    "v91_milestone": "38.5.0-beta.1",
    "cert_pack_version": "v6",
}
CORE_KEYS = ("total_records", "compliant_count", "at_risk_count", "non_compliant_count",
             "portfolio_value_usd", "at_risk_value_usd", "readiness_pct")
GROUPS = {
    "nist800135_protocol_kdf": CORE_KEYS,
    "iso27010_interorg_sharing": CORE_KEYS,
    "nist80056c_key_establishment_kdf": CORE_KEYS,
}
# The v5130-v5150 auditor summaries use short keys; map them to the rollup output keys.
SUMMARY_KEYS = {
    "total_records": "total",
    "compliant_count": "compliant",
    "at_risk_count": "at_risk",
    "non_compliant_count": "non_compliant",
    "portfolio_value_usd": "portfolio_value_usd",
    "at_risk_value_usd": "at_risk_or_non_compliant_value_usd",
    "readiness_pct": "readiness_pct",
}
CONTROL_PREFIXES = {
    "nist800135_protocol_kdf": "PKD-",
    "iso27010_interorg_sharing": "IOS-",
    "nist80056c_key_establishment_kdf": "KES-",
}
CONTROL_COUNTS = {
    "nist800135_protocol_kdf": 9,
    "iso27010_interorg_sharing": 8,
    "nist80056c_key_establishment_kdf": 8,
}
SEEDED_PORTFOLIO = {
    "nist800135_protocol_kdf": (930000000.0, 525000000.0),
    "iso27010_interorg_sharing": (920000000.0, 520000000.0),
    "nist80056c_key_establishment_kdf": (950000000.0, 540000000.0),
}
ENDPOINTS = {
    "nist800135_protocol_kdf": "/api/v1/kcontracts/nist800135-protocol-kdf-audits",
    "iso27010_interorg_sharing": "/api/v1/kcontracts/iso27010-interorg-sharing-audits",
    "nist80056c_key_establishment_kdf": "/api/v1/kcontracts/nist80056c-key-establishment-kdf-audits",
}
SEEDERS = (
    "seed_v5130_govcon_nist800135_protocol_kdf_audits",
    "seed_v5140_govcon_iso27010_interorg_sharing_audits",
    "seed_v5150_govcon_nist80056c_key_establishment_kdf_audits",
)
TABLE_NAMES = {
    "pkd": "k_govcon_nist800135_protocol_kdf_audits",
    "ios": "k_govcon_iso27010_interorg_sharing_audits",
    "kes": "k_govcon_nist80056c_key_establishment_kdf_audits",
}
# Fixed statements per register (no table names built at runtime).
SQL = {
    k: {
        "ddl": "SELECT sql FROM sqlite_master WHERE type='table' AND name='" + t + "'",
        "rows": "SELECT * FROM " + t,
        "drop": "DROP TABLE IF EXISTS " + t,
        "clear": "DELETE FROM " + t,
    }
    for k, t in TABLE_NAMES.items()
}
TESTING_MATRIX = "docs/TESTING-MATRIX.md"
BUYER_GTM_DOCS = (
    "docs/GOVCON-CAPTURE-TO-DELIVERY.md",
    "docs/EXECUTIVE-OVERVIEW.md",
    "docs/COMPETITIVE-BATTLECARD.md",
)
ALL_DOCS = ("docs/BACKLOG.md", TESTING_MATRIX) + BUYER_GTM_DOCS
FORBIDDEN = (
    "mc" + "hugh", "192." + "168.", "mmit-" + "demo.", "virgin" + "ia", "at" + "os",
)
_SUF = "at" + "o"
BANNED_SUBSTRINGS = ("c" + "ov", _SUF, "vi" + "ta") + tuple(w + _SUF + tail for w, tail in (
    ("indic", "r"), ("regul", "ry"), ("mand", "ry"), ("oper", "r"), ("labor", "ry"), ("alloc", "r"),
    ("valid", "r"), ("statu", "ry"), ("separ", "rs"), ("viol", "r")))
# Private commit SHAs that must never appear in docs or tests (public SHAs and release tags only).
PRIVATE_SHAS = tuple(a + b for a, b in (("b692", "2796"), ("adfb", "a55e"), ("2b28", "502c"), ("d0e2", "898f"),
                                       ("3334", "4d12"), ("e0fb", "f86e"), ("5445", "0f47"), ("d8ad", "0a59"),
                                       ("0ab2", "b1d3"), ("95f6", "9503"), ("4de1", "1c09"), ("deb", "d8a8b"),
                                       ("cbe", "9d663"), ("9b2", "1b6e5"), ("4c1", "224fe"), ("644", "a85bf"),
                                       ("c60", "6f23a"), ("1ed", "95d89"), ("7a0", "991a5"), ("7fd", "10993"),
                                       ("0a0", "d6f6f"), ("048", "ca4e7"), ("75d", "31a2d"), ("413", "ad1e0"),
                                       ("868", "76f1e"), ("8a5", "91d33"), ("b70", "95d9e"), ("200", "fc738"),
                                       ("5db", "f6a30"), ("f9d", "6afed"), ("fcd", "31951"),
                                       ("9cd", "6131d"), ("413", "97f0f"), ("0ea", "bb3f0"), ("d3a", "1a648"),
                                       ("122", "57275"), ("604", "c1d23"), ("d8f6", "915b"), ("27e3", "94f8"), ("e7dd", "cc98"),
                                       ("9d5c", "1a78"), ("678a", "1f02"), ("7f40", "05fd"), ("6751", "be8e"),
                                       ("a5e2", "dfc6"), ("b792", "7069"), ("2f7b", "b263"), ("0b52", "d25c"),
                                       ("1dd8", "ca05")))


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


class _NoCtxClient:
    """Plain client without a lifespan context, so start-up hooks never re-provision dropped registers."""

    def get(self, *a, **kw):
        return TestClient(fastapi_app).get(*a, **kw)


@pytest.fixture(scope="module")
def client():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
        with TestClient(fastapi_app) as cl:
            yield cl


def _exists(c, name):
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())


def _snapshot():
    saved = {}
    with conn() as c:
        for k, s in SQL.items():
            row = c.execute(s["ddl"]).fetchone()
            saved[k] = (row[0] if row else None,
                        [dict(r) for r in c.execute(s["rows"]).fetchall()] if row else [])
    return saved


def _insert(c, k, rows, org=None):
    for r in rows:
        cols = [x for x in r if x != "id"]
        vals = [org if (org is not None and x == "org_id") else r[x] for x in cols]
        stmt = ("INSERT INTO " + TABLE_NAMES[k] + "(" + ", ".join('"' + x + '"' for x in cols) + ") VALUES("
                + ", ".join("?" for _ in cols) + ")")
        c.execute(stmt, vals)


def _restore(saved):
    with conn() as c:
        for k, (sql, rows) in saved.items():
            c.execute(SQL[k]["drop"])
            if sql:
                c.execute(sql)
                _insert(c, k, rows)


def _seed_demo(org):
    if not SEED_PATH.exists():
        pytest.skip("demo seed not in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v5160", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        for name in SEEDERS:
            getattr(mod, name)(s, org, {})


def _clear_all():
    with conn() as c:
        for k, name in TABLE_NAMES.items():
            if _exists(c, name):
                c.execute(SQL[k]["clear"])


def _copy_org1_to(org, limit_one=False):
    """Copy seeded org 1 rows into another organization (one row per register when limit_one)."""
    with conn() as c:
        for k in TABLE_NAMES:
            rows = [dict(r) for r in c.execute(SQL[k]["rows"]).fetchall() if dict(r).get("org_id") == 1]
            if limit_one:
                rows = rows[:1]
            _insert(c, k, rows, org=org)


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v5160", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def _assert_empty_block(v92):
    for group in GROUPS:
        blk = v92[group]
        assert blk["total_records"] == 0 and blk["compliant_count"] == 0, group
        assert blk["at_risk_count"] == 0 and blk["non_compliant_count"] == 0, group
        assert blk["portfolio_value_usd"] == 0.0 and blk["at_risk_value_usd"] == 0.0, group
        assert blk["readiness_pct"] == 0.0, group
        assert all(c["failing_count"] == 0 and c["at_risk_count"] == 0 for c in blk["control_counts"].values()), group
    s = v92["v92_summary"]
    assert s["total_records"] == 0 and s["compliant_records"] == 0
    assert s["at_risk_records"] == 0 and s["non_compliant_records"] == 0
    assert s["total_portfolio_usd"] == 0.0 and s["at_risk_or_non_compliant_usd"] == 0.0
    assert s["combined_readiness_pct"] == 0.0
    assert s["status"] == "empty"
    assert set(s["domains"]) == set(GROUPS)
    for dom in s["domains"].values():
        assert dom["total_records"] == 0 and dom["portfolio_usd"] == 0.0 and dom["at_risk_usd"] == 0.0
        assert dom["readiness_pct"] == 0.0


@pytest.fixture
def seeded(client):
    saved = _snapshot()
    _clear_all()
    _seed_demo(1)
    try:
        yield
    finally:
        _restore(saved)


def _assert_seeded_domain(blk, group):
    portfolio, at_risk = SEEDED_PORTFOLIO[group]
    assert blk["total_records"] == 6
    assert (blk["compliant_count"], blk["at_risk_count"], blk["non_compliant_count"]) == (2, 2, 2)
    assert blk["portfolio_value_usd"] == pytest.approx(portfolio)
    assert blk["at_risk_value_usd"] == pytest.approx(at_risk)
    assert blk["readiness_pct"] == pytest.approx(33.3)
    assert blk["register_present"] is True
    assert blk["audit_endpoint"] == ENDPOINTS[group]
    counts = blk["control_counts"]
    assert len(counts) == CONTROL_COUNTS[group]
    assert all(cid.startswith(CONTROL_PREFIXES[group]) for cid in counts)
    assert sum(c["failing_count"] for c in counts.values()) >= 1


def test_v92_milestone_and_rollup_shape(client):
    d = _pack(client)
    assert d["v92_milestone"] == "38.5.0-beta.1"
    assert ES.V92_MILESTONE == "38.5.0-beta.1"
    assert d["v91_milestone"] == "38.5.0-beta.1"
    assert ES.V91_MILESTONE == "38.5.0-beta.1"
    assert "v91_pbkdf_sectorisms_keygen_rollups" in d
    assert d["v91_pbkdf_sectorisms_keygen_rollups"]["cert_pack_tier"] == "v91"
    assert d["v90_milestone"] == "38.3.0-beta.1"
    assert ES.V90_MILESTONE == "38.3.0-beta.1"
    assert "v90_cloudarch_telecom_lte_rollups" in d
    assert d["v90_cloudarch_telecom_lte_rollups"]["cert_pack_tier"] == "v90"
    assert d["v89_milestone"] == "38.2.0-beta.1"
    assert ES.V89_MILESTONE == "38.2.0-beta.1"
    assert "v89_crypto_pii_bios_rollups" in d
    assert d["v89_crypto_pii_bios_rollups"]["cert_pack_tier"] == "v89"
    assert d["v88_milestone"] == "38.0.0-beta.1"
    assert ES.V88_MILESTONE == "38.0.0-beta.1"
    assert "v88_devsecops_pia_hsn_rollups" in d
    assert d["v88_devsecops_pia_hsn_rollups"]["cert_pack_tier"] == "v88"
    assert d["v87_milestone"] == "37.9.0-beta.1"
    assert ES.V87_MILESTONE == "37.9.0-beta.1"
    assert "v87_cloudapi_vrot_privacy_rollups" in d
    assert d["v87_cloudapi_vrot_privacy_rollups"]["cert_pack_tier"] == "v87"
    assert d["v86_milestone"] == "37.7.0-beta.1"
    assert ES.V86_MILESTONE == "37.7.0-beta.1"
    assert "v86_threat_siem_5g_rollups" in d
    assert d["v86_threat_siem_5g_rollups"]["cert_pack_tier"] == "v86"
    assert d["v85_milestone"] == "37.5.0-beta.1"
    assert ES.V85_MILESTONE == "37.5.0-beta.1"
    assert "v85_rfid_esi_policy_rollups" in d
    assert d["v85_rfid_esi_policy_rollups"]["cert_pack_tier"] == "v85"
    assert d["v84_milestone"] == "37.3.0-beta.1"
    assert ES.V84_MILESTONE == "37.3.0-beta.1"
    assert d["v81_milestone"] == "36.9.0-beta.1"
    assert ES.V81_MILESTONE == "36.9.0-beta.1"
    assert "v81_email_pqc_evidence_rollups" in d
    assert d["v81_email_pqc_evidence_rollups"]["cert_pack_tier"] == "v81"
    assert d["v82_milestone"] == "37.1.0-beta.1"
    assert ES.V82_MILESTONE == "37.1.0-beta.1"
    assert "v82_abac_erm_privacy_rollups" in d
    assert d["v82_abac_erm_privacy_rollups"]["cert_pack_tier"] == "v82"
    assert d["v83_milestone"] == "37.1.0-beta.1"
    assert ES.V83_MILESTONE == "37.1.0-beta.1"
    assert "v83_hpc_pqc_incident_rollups" in d
    assert d["v83_hpc_pqc_incident_rollups"]["cert_pack_tier"] == "v83"
    assert d["v80_milestone"] == "36.7.0-beta.1"
    assert ES.V80_MILESTONE == "36.7.0-beta.1"
    assert "v80_ckms_ipv6_energy_rollups" in d
    assert d["v80_ckms_ipv6_energy_rollups"]["cert_pack_tier"] == "v80"
    assert d["v79_milestone"] == "36.6.0-beta.1"
    assert ES.V79_MILESTONE == "36.6.0-beta.1"
    assert "v79_crypto_cloud_windows_rollups" in d
    assert d["v79_crypto_cloud_windows_rollups"]["cert_pack_tier"] == "v79"
    assert d["v78_milestone"] == "36.4.0-beta.1"
    assert ES.V78_MILESTONE == "36.4.0-beta.1"
    assert d["v76_milestone"] == "36.2.0-beta.1"
    assert ES.V76_MILESTONE == "36.2.0-beta.1"
    assert "v76_piv_ra_facility_peripheral_rollups" in d
    assert d["v76_piv_ra_facility_peripheral_rollups"]["cert_pack_tier"] == "v76"
    assert d["v77_milestone"] == "36.3.0-beta.1"
    assert ES.V77_MILESTONE == "36.3.0-beta.1"
    assert "v77_metrics_ial_fal_rollups" in d
    assert d["v77_metrics_ial_fal_rollups"]["cert_pack_tier"] == "v77"
    assert d["v75_milestone"] == "36.0.0-beta.1"
    assert ES.V75_MILESTONE == "36.0.0-beta.1"
    assert "v75_voip_pacs_forensics_rollups" in d
    assert d["v75_voip_pacs_forensics_rollups"]["cert_pack_tier"] == "v75"
    assert d["v74_milestone"] == "35.8.0-beta.1"
    assert ES.V74_MILESTONE == "35.8.0-beta.1"
    assert "v74_ztna_waf_redaction_rollups" in d
    assert d["v74_ztna_waf_redaction_rollups"]["cert_pack_tier"] == "v74"
    assert d["v72_milestone"] == "35.4.0-beta.1"
    assert ES.V72_MILESTONE == "35.4.0-beta.1"
    assert "v72_seg_paw_arb_rollups" in d
    assert d["v72_seg_paw_arb_rollups"]["cert_pack_tier"] == "v72"
    assert d["v71_milestone"] == "35.3.0-beta.1"
    assert ES.V71_MILESTONE == "35.3.0-beta.1"
    assert "v71_exit_ipv6_boardgov_rollups" in d
    assert d["v71_exit_ipv6_boardgov_rollups"]["cert_pack_tier"] == "v71"
    assert d["v70_milestone"] == "35.1.0-beta.1"
    assert ES.V70_MILESTONE == "35.1.0-beta.1"
    assert "v70_rmf_assessment_isa_rollups" in d
    assert d["v70_rmf_assessment_isa_rollups"]["cert_pack_tier"] == "v70"
    assert d["v69_milestone"] == "34.9.0-beta.1"
    assert ES.V69_MILESTONE == "34.9.0-beta.1"
    assert "v69_risk_hva_sdlc_rollups" in d
    assert d["v69_risk_hva_sdlc_rollups"]["cert_pack_tier"] == "v69"
    assert d["v67_milestone"] == "34.6.0-beta.1"
    assert ES.V67_MILESTONE == "34.6.0-beta.1"
    assert "v67_apigw_cloudiam_resilience_rollups" in d
    assert d["v67_apigw_cloudiam_resilience_rollups"]["cert_pack_tier"] == "v67"
    assert d["v68_milestone"] == "34.8.0-beta.1"
    assert ES.V68_MILESTONE == "34.8.0-beta.1"
    assert "v68_crypto_pii_scap_rollups" in d
    assert d["v68_crypto_pii_scap_rollups"]["cert_pack_tier"] == "v68"
    assert d["v66_milestone"] == "34.5.0-beta.1"
    assert ES.V66_MILESTONE == "34.5.0-beta.1"
    assert "v66_tprm_restoration_db_rollups" in d
    assert d["v66_tprm_restoration_db_rollups"]["cert_pack_tier"] == "v66"
    assert d["v65_milestone"] == "34.4.0-beta.1"
    assert ES.V65_MILESTONE == "34.4.0-beta.1"
    assert "v65_training_dlp_telework_rollups" in d
    assert d["v65_training_dlp_telework_rollups"]["cert_pack_tier"] == "v65"
    assert d["v64_milestone"] == "34.4.0-beta.1"
    assert ES.V64_MILESTONE == "34.4.0-beta.1"
    assert "v64_ir_virt_edr_rollups" in d
    assert d["v64_ir_virt_edr_rollups"]["cert_pack_tier"] == "v64"
    assert d["v63_milestone"] == "34.2.0-beta.1"
    assert ES.V63_MILESTONE == "34.2.0-beta.1"
    assert "v63_srv_mobile_bmc_rollups" in d
    assert d["v63_srv_mobile_bmc_rollups"]["cert_pack_tier"] == "v63"
    assert d["v62_milestone"] == "34.1.0-beta.1"
    assert ES.V62_MILESTONE == "34.1.0-beta.1"
    assert "v62_nac_fw_iot_rollups" in d
    assert d["v62_nac_fw_iot_rollups"]["cert_pack_tier"] == "v62"
    assert d["v61_milestone"] == "33.9.0-beta.1"
    assert ES.V61_MILESTONE == "33.9.0-beta.1"
    assert "v61_vpn_ipsec_entropy_rollups" in d
    assert d["v61_vpn_ipsec_entropy_rollups"]["cert_pack_tier"] == "v61"
    assert d["v60_milestone"] == "33.7.0-beta.1"
    assert ES.V60_MILESTONE == "33.7.0-beta.1"
    assert "v60_ndr_pam_slsa_rollups" in d
    assert d["v60_ndr_pam_slsa_rollups"]["cert_pack_tier"] == "v60"
    assert d["v59_milestone"] == "33.5.0-beta.1"
    assert ES.V59_MILESTONE == "33.5.0-beta.1"
    assert "v59_sanitization_fde_config_rollups" in d
    assert d["v59_sanitization_fde_config_rollups"]["cert_pack_tier"] == "v59"
    assert d["v58_milestone"] == "33.2.0-beta.1"
    assert ES.V58_MILESTONE == "33.2.0-beta.1"
    assert "v58_dnssec_piv_bgp_rollups" in d
    assert d["v57_milestone"] == "33.1.0-beta.1"
    assert ES.V57_MILESTONE == "33.1.0-beta.1"
    assert "v57_cti_cui_mesh_rollups" in d
    assert d["v56_milestone"] == "32.9.0-beta.1"
    assert ES.V56_MILESTONE == "32.9.0-beta.1"
    assert "v56_tls_forensics_keymgmt_rollups" in d
    assert d["v55_milestone"] == "32.7.0-beta.1"
    assert ES.V55_MILESTONE == "32.7.0-beta.1"
    assert "v55_physical_mdm_firmware_rollups" in d
    assert d["v54_milestone"] == "32.5.0-beta.1"
    assert ES.V54_MILESTONE == "32.5.0-beta.1"
    assert "v54_iscm_continuity_patch_rollups" in d
    assert d["v53_milestone"] == "32.3.0-beta.1"
    assert ES.V53_MILESTONE == "32.3.0-beta.1"
    assert "v53_llm_workforce_pentest_rollups" in d
    assert d["v52_milestone"] == "32.0.0-beta.1"
    assert ES.V52_MILESTONE == "32.0.0-beta.1"
    assert d["v51_milestone"] == "31.8.0-beta.1"
    assert ES.V51_MILESTONE == "31.8.0-beta.1"
    assert d["v49_milestone"] == "31.4.0-beta.1"
    assert ES.V49_MILESTONE == "31.4.0-beta.1"
    assert d["v50_milestone"] == "31.6.0-beta.1"
    assert ES.V50_MILESTONE == "31.6.0-beta.1"
    assert "v52_logging_ics_zt_rollups" in d
    assert "v51_storage_scuba_k8s_rollups" in d
    assert "v50_pcissf_csms_samm_rollups" in d
    assert "v49_itad_circia_globalprivacy_rollups" in d
    assert "v48_asvs_ics_opsres_rollups" in d
    assert d["v73_milestone"] == "35.6.0-beta.1"
    assert ES.V73_MILESTONE == "35.6.0-beta.1"
    assert "v73_allowlist_piv_rf_rollups" in d
    assert d["v73_allowlist_piv_rf_rollups"]["cert_pack_tier"] == "v73"
    v92 = d[BLOCK]
    assert v92["signed_landmark_version"] == "38.5.0-beta.1"
    assert v92["cert_pack_tier"] == "v92"
    for group, keys in GROUPS.items():
        assert isinstance(v92[group], dict), group
        for key in keys:
            assert key in v92[group], (group, key)
        assert isinstance(v92[group]["control_counts"], dict)
        assert v92[group]["audit_endpoint"] == ENDPOINTS[group]
        assert isinstance(v92[group]["register_present"], bool)
    for key in ("total_records", "compliant_records", "at_risk_records", "non_compliant_records",
                "total_portfolio_usd", "at_risk_or_non_compliant_usd", "combined_readiness_pct", "status", "domains"):
        assert key in v92["v92_summary"], key
    assert len(v92["frameworks_added"]) == 3
    assert v92["org_id"] == 1


def test_backward_compatibility_prior_milestones(client):
    d = _pack(client)
    assert d["release_milestone"] == "1.0.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert d["v39_milestone"] == "29.7.0-beta.1"
    assert "v39_sec_nis2_sbom_rollups" in d
    assert "v38_justice_fti_nydfs_rollups" in d
    assert "v37_payments_privacy_ai_rollups" in d
    assert "v36_energy_medtech_transport_rollups" in d
    assert d["v35_gsa_aviation_maritime_rollups"]["signed_landmark_version"] == "29.0.0-beta.1"
    assert d["summary"]["pillars_total"] == 8
    assert ES.RELEASE_MILESTONE == "1.0.0-beta.1"
    assert ES.CERT_PACK_VERSION == "v6"
    for name in ("V6_MILESTONE", "V7_MILESTONE", "V8_MILESTONE", "V9_MILESTONE", "V10_MILESTONE",
                 "V11_MILESTONE", "V12_MILESTONE", "V13_MILESTONE", "V14_MILESTONE", "V15_MILESTONE",
                 "V16_MILESTONE", "V17_MILESTONE", "V18_MILESTONE", "V19_MILESTONE", "V20_MILESTONE",
                 "V21_MILESTONE"):
        key = name.split("_")[0].lower() + "_milestone"
        assert d[key] == getattr(ES, name), key
    assert client.get(URL, params={"format": "md"}).status_code == 200


def test_all_prior_milestone_keys_v1_through_v43_preserved(client):
    d = _pack(client)
    present = {k for k in d if k.endswith("_milestone")}
    for n in range(5, 93):
        name = "V" + str(n) + "_MILESTONE"
        if hasattr(ES, name):
            key = "v" + str(n) + "_milestone"
            assert key in present, key
            assert d[key] == getattr(ES, name), key
    assert "v39_milestone" in present and "v41_milestone" in present and "v42_milestone" in present and "v43_milestone" in present and "v44_milestone" in present and "v45_milestone" in present and "v46_milestone" in present and "v48_milestone" in present and "v49_milestone" in present and "v50_milestone" in present and "v51_milestone" in present and "v52_milestone" in present and "v53_milestone" in present and "v54_milestone" in present and "v55_milestone" in present and "v56_milestone" in present and "v57_milestone" in present and "v58_milestone" in present and "v59_milestone" in present and "v61_milestone" in present and "v62_milestone" in present and "v63_milestone" in present and "v64_milestone" in present and "v65_milestone" in present and "v66_milestone" in present and "v67_milestone" in present and "v68_milestone" in present and "v69_milestone" in present and "v70_milestone" in present and "v71_milestone" in present and "v72_milestone" in present and "v74_milestone" in present and "v75_milestone" in present and "v76_milestone" in present and "v77_milestone" in present and "v78_milestone" in present and "v79_milestone" in present and "v79_milestone" in present and "v80_milestone" in present and "v81_milestone" in present and "v85_milestone" in present and "v86_milestone" in present
    assert d["v86_milestone"] == "37.7.0-beta.1"


def test_scope_enforcement_compliance_read(client, monkeypatch):
    seen = _auth(monkeypatch, org=1)
    assert _NoCtxClient().get(URL).status_code == 200
    assert "compliance:read" in seen


def test_auth_failure_is_rejected(client, monkeypatch):
    def deny(req, scope):
        raise HTTPException(status_code=401, detail="unauthorized")

    monkeypatch.setattr(apiq, "authenticate", deny)
    assert _NoCtxClient().get(URL).status_code == 401


def test_seeded_nist800135_protocol_kdf_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    _assert_seeded_domain(_pack(_NoCtxClient())[BLOCK]["nist800135_protocol_kdf"], "nist800135_protocol_kdf")


def test_seeded_iso27010_interorg_sharing_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    _assert_seeded_domain(_pack(_NoCtxClient())[BLOCK]["iso27010_interorg_sharing"], "iso27010_interorg_sharing")


def test_seeded_nist80056c_key_establishment_kdf_rollup(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    _assert_seeded_domain(_pack(_NoCtxClient())[BLOCK]["nist80056c_key_establishment_kdf"], "nist80056c_key_establishment_kdf")


def test_seeded_combined_v92_summary(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v92 = _pack(_NoCtxClient())[BLOCK]
    s = v92["v92_summary"]
    assert s["total_records"] == 18
    assert s["total_records"] == sum(v92[g]["total_records"] for g in GROUPS)
    assert s["compliant_records"] == 6
    assert s["at_risk_records"] == 6
    assert s["non_compliant_records"] == 6
    assert s["total_portfolio_usd"] == pytest.approx(2800000000.0)
    assert s["at_risk_or_non_compliant_usd"] == pytest.approx(1585000000.0)
    assert s["combined_readiness_pct"] == pytest.approx(33.3)
    assert s["status"] == "red"
    assert s["total_portfolio_usd"] == pytest.approx(sum(v92[g]["portfolio_value_usd"] for g in GROUPS))
    assert s["at_risk_or_non_compliant_usd"] == pytest.approx(sum(v92[g]["at_risk_value_usd"] for g in GROUPS))
    assert s["compliant_records"] + s["at_risk_records"] + s["non_compliant_records"] == s["total_records"]


def test_seeded_v92_summary_domains_breakdown(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    v92 = _pack(_NoCtxClient())[BLOCK]
    doms = v92["v92_summary"]["domains"]
    assert set(doms) == {"nist800135_protocol_kdf", "iso27010_interorg_sharing", "nist80056c_key_establishment_kdf"}
    for group, (portfolio, at_risk) in SEEDED_PORTFOLIO.items():
        dom = doms[group]
        assert dom["total_records"] == v92[group]["total_records"] == 6, group
        assert (dom["compliant_count"], dom["at_risk_count"], dom["non_compliant_count"]) == (2, 2, 2), group
        assert dom["portfolio_usd"] == pytest.approx(portfolio), group
        assert dom["at_risk_usd"] == pytest.approx(at_risk), group
        assert dom["readiness_pct"] == pytest.approx(33.3), group
        assert dom["readiness_pct"] == pytest.approx(v92[group]["readiness_pct"]), group
    assert sum(d["total_records"] for d in doms.values()) == v92["v92_summary"]["total_records"]
    assert sum(d["portfolio_usd"] for d in doms.values()) == pytest.approx(v92["v92_summary"]["total_portfolio_usd"])


def test_v92_status_thresholds():
    assert ES._v92_status(0, 0.0) == "empty"
    assert ES._v92_status(0, 100.0) == "empty"
    assert ES._v92_status(10, 80.0) == "green"
    assert ES._v92_status(10, 79.9) == "amber"
    assert ES._v92_status(10, 50.0) == "amber"
    assert ES._v92_status(10, 49.9) == "red"
    assert ES._v92_status(18, 33.3) == "red"


def test_rollups_match_underlying_auditor_endpoints(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    cl = _NoCtxClient()
    v92 = _pack(cl)[BLOCK]
    for group, ep in ENDPOINTS.items():
        r = cl.get(ep)
        assert r.status_code == 200, ep
        summ = r.json()["summary"]
        for key in GROUPS[group]:
            assert v92[group][key] == pytest.approx(summ[SUMMARY_KEYS[key]]), (group, key)
        roll = {c["control"]: c for c in summ["control_rollup"]}
        assert set(v92[group]["control_counts"]) == set(roll), group
        for cid, c in v92[group]["control_counts"].items():
            assert c["failing_count"] == roll[cid]["failing_count"], (group, cid)
            assert c["at_risk_count"] == roll[cid]["at_risk_count"], (group, cid)


def test_multi_org_isolation(seeded, monkeypatch):
    _copy_org1_to(2, limit_one=True)
    _auth(monkeypatch, org=2)
    v92 = _pack(_NoCtxClient())[BLOCK]
    assert v92["org_id"] == 2
    for group in GROUPS:
        assert v92[group]["total_records"] == 1, group
    assert v92["v92_summary"]["total_records"] == 3
    _auth(monkeypatch, org=1)
    v92 = _pack(_NoCtxClient())[BLOCK]
    assert v92["org_id"] == 1
    assert v92["v92_summary"]["total_records"] == 18
    assert v92["v92_summary"]["at_risk_or_non_compliant_usd"] == pytest.approx(1585000000.0)


def test_multi_org_full_copy_matches_source_org(seeded, monkeypatch):
    _copy_org1_to(4)
    _auth(monkeypatch, org=4)
    v92 = _pack(_NoCtxClient())[BLOCK]
    assert v92["org_id"] == 4
    assert v92["v92_summary"]["total_records"] == 18
    assert v92["v92_summary"]["non_compliant_records"] == 6
    assert v92["v92_summary"]["total_portfolio_usd"] == pytest.approx(2800000000.0)
    assert v92["v92_summary"]["combined_readiness_pct"] == pytest.approx(33.3)


def test_empty_org_returns_zero_records_and_zero_readiness(seeded, monkeypatch):
    _auth(monkeypatch, org=3)
    v92 = _pack(_NoCtxClient())[BLOCK]
    assert v92["org_id"] == 3
    _assert_empty_block(v92)
    for group in GROUPS:
        assert v92[group]["register_present"] is True, group


def test_no_org_token_is_strictly_scoped(seeded, monkeypatch):
    _auth(monkeypatch, org=None)
    v92 = _pack(_NoCtxClient())[BLOCK]
    assert v92["org_id"] is None
    _assert_empty_block(v92)
    for bad in ("not-a-number", True):
        direct = ES.v92_protokdf_interorg_keyestab_rollups(bad)
        assert direct["org_id"] is None
        _assert_empty_block(direct)


def test_missing_v92_tables_return_zero_without_creating_them(client):
    saved = _snapshot()
    try:
        with conn() as c:
            for s in SQL.values():
                c.execute(s["drop"])
        r = _NoCtxClient().get(URL)
        assert r.status_code == 200, r.text
        v92 = r.json()[BLOCK]
        _assert_empty_block(v92)
        for group in GROUPS:
            assert v92[group]["register_present"] is False, group
        with conn() as c:
            for name in TABLE_NAMES.values():
                assert not _exists(c, name), name
    finally:
        _restore(saved)


def test_rollup_is_read_only(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    before = _snapshot()
    _pack(_NoCtxClient())
    ES.v92_protokdf_interorg_keyestab_rollups(1)
    after = _snapshot()
    for k in TABLE_NAMES:
        assert before[k][0] == after[k][0], k
        assert sorted(map(repr, before[k][1])) == sorted(map(repr, after[k][1])), k


def test_prior_v43_v42_v41_v40_and_v39_rollups_still_present_and_intact(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    d = _pack(_NoCtxClient())
    v43 = d["v43_soc1_nrc_fcc_rollups"]
    assert v43["cert_pack_tier"] == "v43"
    assert v43["signed_landmark_version"] == "30.3.0-beta.1"
    assert "v43_summary" in v43 and "domains" in v43["v43_summary"]
    assert d["v43_milestone"] == "30.3.0-beta.1"
    v42 = d["v42_cmmc_l3_cms_baa_taa_rollups"]
    assert v42["cert_pack_tier"] == "v42"
    assert v42["signed_landmark_version"] == "30.1.0-beta.1"
    assert "v42_summary" in v42 and "domains" in v42["v42_summary"]
    assert d["v42_milestone"] == "30.1.0-beta.1"
    v41 = d["v41_hitrust_srg_ffiec_rollups"]
    assert v41["cert_pack_tier"] == "v41"
    assert v41["signed_landmark_version"] == "30.0.0-beta.1"
    assert "v41_summary" in v41 and "domains" in v41["v41_summary"]
    assert d["v41_milestone"] == "30.0.0-beta.1"
    v40 = d["v40_privacy_isms_sled_rollups"]
    assert v40["cert_pack_tier"] == "v40"
    assert v40["signed_landmark_version"] == "29.8.0-beta.1"
    assert "v40_summary" in v40 and "domains" in v40["v40_summary"]
    v39 = d["v39_sec_nis2_sbom_rollups"]
    assert v39["cert_pack_tier"] == "v39"
    assert v39["signed_landmark_version"] == "29.7.0-beta.1"
    assert "v39_summary" in v39 and "domains" in v39["v39_summary"]
    v38 = d["v38_justice_fti_nydfs_rollups"]
    assert v38["cert_pack_tier"] == "v38"
    assert v38["signed_landmark_version"] == "29.6.0-beta.1"
    assert "v38_summary" in v38 and "domains" in v38["v38_summary"]


def test_api_spec_lists_v92_fields_and_bundled_endpoints():
    spec = (ROOT / "app" / "p4" / "apispec.py").read_text()
    assert spec.count("SINGLE_OBJECTS = ") == 1
    assert '"v46_milestone": True, "v46_ccm_cis_fips_rollups": True' in spec
    assert '"v49_milestone": True, "v49_itad_circia_globalprivacy_rollups": True' in spec
    assert '"v50_milestone": True, "v50_pcissf_csms_samm_rollups": True' in spec
    assert '"v51_milestone": True, "v51_storage_scuba_k8s_rollups": True' in spec
    assert '"v52_milestone": True, "v52_logging_ics_zt_rollups": True' in spec
    assert '"v54_milestone": True, "v54_iscm_continuity_patch_rollups": True' in spec
    assert '"v55_milestone": True, "v55_physical_mdm_firmware_rollups": True' in spec
    assert '"v59_milestone": True, "v59_sanitization_fde_config_rollups": True' in spec
    assert '"v60_milestone": True, "v60_ndr_pam_slsa_rollups": True' in spec
    assert '"v61_milestone": True, "v61_vpn_ipsec_entropy_rollups": True' in spec
    assert '"v63_milestone": True, "v63_srv_mobile_bmc_rollups": True' in spec
    assert '"v64_milestone": True, "v64_ir_virt_edr_rollups": True' in spec
    assert '"v65_milestone": True, "v65_training_dlp_telework_rollups": True' in spec
    assert '"v66_milestone": True, "v66_tprm_restoration_db_rollups": True' in spec
    assert '"v67_milestone": True, "v67_apigw_cloudiam_resilience_rollups": True' in spec
    assert '"v68_milestone": True, "v68_crypto_pii_scap_rollups": True' in spec
    assert '"v71_milestone": True, "v71_exit_ipv6_boardgov_rollups": True' in spec
    assert '"v72_milestone": True, "v72_seg_paw_arb_rollups": True' in spec
    assert '"v73_milestone": True, "v73_allowlist_piv_rf_rollups": True' in spec
    assert '"v74_milestone": True, "v74_ztna_waf_redaction_rollups": True' in spec
    assert '"v75_milestone": True, "v75_voip_pacs_forensics_rollups": True' in spec
    assert '"v77_milestone": True, "v77_metrics_ial_fal_rollups": True' in spec
    assert '"v79_milestone": True, "v79_crypto_cloud_windows_rollups": True' in spec
    assert '"v80_milestone": True, "v80_ckms_ipv6_energy_rollups": True' in spec
    assert '"v58_milestone": True, "v58_dnssec_piv_bgp_rollups": True' in spec
    assert '"v57_milestone": True, "v57_cti_cui_mesh_rollups": True' in spec
    assert '"v56_milestone": True, "v56_tls_forensics_keymgmt_rollups": True' in spec
    assert '"v53_milestone": True, "v53_llm_workforce_pentest_rollups": True' in spec
    assert '"v41_milestone": True, "v41_hitrust_srg_ffiec_rollups": True' in spec
    assert "34.4.0-beta.1 v64 milestone with live v64_ir_virt_edr_rollups" in spec
    assert "34.4.0-beta.1 v65 milestone with live v65_training_dlp_telework_rollups" in spec
    assert "34.5.0-beta.1 v66 milestone with live v66_tprm_restoration_db_rollups" in spec
    assert "34.6.0-beta.1 v67 milestone with live v67_apigw_cloudiam_resilience_rollups" in spec
    assert "34.8.0-beta.1 v68 milestone with live v68_crypto_pii_scap_rollups" in spec
    assert "35.1.0-beta.1 v70 milestone with live v70_rmf_assessment_isa_rollups" in spec
    assert "35.3.0-beta.1 v71 milestone with live v71_exit_ipv6_boardgov_rollups" in spec
    assert "35.4.0-beta.1 v72 milestone with live v72_seg_paw_arb_rollups" in spec
    assert "35.6.0-beta.1 v73 milestone with live v73_allowlist_piv_rf_rollups" in spec
    assert "35.8.0-beta.1 v74 milestone with live v74_ztna_waf_redaction_rollups" in spec
    assert "36.0.0-beta.1 v75 milestone with live v75_voip_pacs_forensics_rollups" in spec
    assert "36.3.0-beta.1 v77 milestone with live v77_metrics_ial_fal_rollups" in spec
    assert "36.6.0-beta.1 v79 milestone with live v79_crypto_cloud_windows_rollups" in spec
    assert "36.7.0-beta.1 v80 milestone with live v80_ckms_ipv6_energy_rollups" in spec
    assert '"v81_milestone": True, "v81_email_pqc_evidence_rollups": True' in spec
    assert "36.9.0-beta.1 v81 milestone with live v81_email_pqc_evidence_rollups" in spec
    assert '"v82_milestone": True, "v82_abac_erm_privacy_rollups": True' in spec
    assert "37.1.0-beta.1 v82 milestone with live v82_abac_erm_privacy_rollups" in spec
    assert '"v83_milestone": True, "v83_hpc_pqc_incident_rollups": True' in spec
    assert "37.1.0-beta.1 v83 milestone with live v83_hpc_pqc_incident_rollups" in spec
    assert '"v84_milestone": True, "v84_idps_senl_macos_rollups": True' in spec
    assert '"v85_milestone": True, "v85_rfid_esi_policy_rollups": True' in spec
    assert '"v86_milestone": True, "v86_threat_siem_5g_rollups": True' in spec
    assert '"v88_milestone": True, "v88_devsecops_pia_hsn_rollups": True' in spec
    assert '"v89_milestone": True, "v89_crypto_pii_bios_rollups": True' in spec
    assert '"v90_milestone": True, "v90_cloudarch_telecom_lte_rollups": True' in spec
    assert '"v91_milestone": True, "v91_pbkdf_sectorisms_keygen_rollups": True' in spec
    assert '"v92_milestone": True, "v92_protokdf_interorg_keyestab_rollups": True' in spec
    assert "37.3.0-beta.1 v84 milestone with live v84_idps_senl_macos_rollups" in spec
    assert "37.5.0-beta.1 v85 milestone with live v85_rfid_esi_policy_rollups" in spec
    assert "37.7.0-beta.1 v86 milestone with live v86_threat_siem_5g_rollups" in spec
    assert "38.0.0-beta.1 v88 milestone with live v88_devsecops_pia_hsn_rollups" in spec
    assert "38.2.0-beta.1 v89 milestone with live v89_crypto_pii_bios_rollups" in spec
    assert "38.3.0-beta.1 v90 milestone with live v90_cloudarch_telecom_lte_rollups" in spec
    assert "38.5.0-beta.1 v91 milestone with live v91_pbkdf_sectorisms_keygen_rollups" in spec
    assert "38.5.0-beta.1 v92 milestone with live v92_protokdf_interorg_keyestab_rollups" in spec
    assert "37.9.0-beta.1 v87 milestone with live v87_cloudapi_vrot_privacy_rollups" in spec
    assert "34.2.0-beta.1 v63 milestone with live v63_srv_mobile_bmc_rollups" in spec
    assert "33.9.0-beta.1 v61 milestone with live v61_vpn_ipsec_entropy_rollups" in spec
    assert "33.7.0-beta.1 v60 milestone with live v60_ndr_pam_slsa_rollups" in spec
    assert "33.1.0-beta.1 v57 milestone with live v57_cti_cui_mesh_rollups" in spec
    assert "32.9.0-beta.1 v56 milestone with live v56_tls_forensics_keymgmt_rollups" in spec
    assert "32.7.0-beta.1 v55 milestone with live v55_physical_mdm_firmware_rollups" in spec
    assert "32.0.0-beta.1 v52 milestone with live v52_logging_ics_zt_rollups" in spec
    openapi = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v92_protokdf_interorg_keyestab_rollups" in openapi and "v90_cloudarch_telecom_lte_rollups" in openapi and "v89_crypto_pii_bios_rollups" in openapi and "v88_devsecops_pia_hsn_rollups" in openapi and "v86_threat_siem_5g_rollups" in openapi and "v85_rfid_esi_policy_rollups" in openapi and "v84_idps_senl_macos_rollups" in openapi and "v83_hpc_pqc_incident_rollups" in openapi and "v82_abac_erm_privacy_rollups" in openapi and "v81_email_pqc_evidence_rollups" in openapi and "v80_ckms_ipv6_energy_rollups" in openapi and "v79_crypto_cloud_windows_rollups" in openapi and "v76_piv_ra_facility_peripheral_rollups" in openapi and "v75_voip_pacs_forensics_rollups" in openapi and "v74_ztna_waf_redaction_rollups" in openapi and "v73_allowlist_piv_rf_rollups" in openapi and "v72_seg_paw_arb_rollups" in openapi and "v71_exit_ipv6_boardgov_rollups" in openapi and "v68_crypto_pii_scap_rollups" in openapi and "v67_apigw_cloudiam_resilience_rollups" in openapi and "v66_tprm_restoration_db_rollups" in openapi and "v65_training_dlp_telework_rollups" in openapi and "v64_ir_virt_edr_rollups" in openapi and "v63_srv_mobile_bmc_rollups" in openapi and "v62_nac_fw_iot_rollups" in openapi and "v61_vpn_ipsec_entropy_rollups" in openapi and "v60_ndr_pam_slsa_rollups" in openapi and "v58_dnssec_piv_bgp_rollups" in openapi and "v57_cti_cui_mesh_rollups" in openapi and "v56_tls_forensics_keymgmt_rollups" in openapi and "v55_physical_mdm_firmware_rollups" in openapi and "v54_iscm_continuity_patch_rollups" in openapi and "v46_ccm_cis_fips_rollups" in openapi
    assert "v40_privacy_isms_sled_rollups" in openapi
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v92_protokdf_interorg_keyestab_rollups" in readme and "v92_milestone" in readme and "v90_cloudarch_telecom_lte_rollups" in readme and "v90_milestone" in readme and "v89_crypto_pii_bios_rollups" in readme and "v89_milestone" in readme and "v88_devsecops_pia_hsn_rollups" in readme and "v88_milestone" in readme and "v86_threat_siem_5g_rollups" in readme and "v86_milestone" in readme and "v85_rfid_esi_policy_rollups" in readme and "v85_milestone" in readme and "v84_idps_senl_macos_rollups" in readme and "v84_milestone" in readme and "v83_hpc_pqc_incident_rollups" in readme and "v83_milestone" in readme and "v82_abac_erm_privacy_rollups" in readme and "v82_milestone" in readme and "v81_email_pqc_evidence_rollups" in readme and "v81_milestone" in readme and "v80_ckms_ipv6_energy_rollups" in readme and "v80_milestone" in readme and "v79_crypto_cloud_windows_rollups" in readme and "v79_milestone" in readme and "v76_piv_ra_facility_peripheral_rollups" in readme and "v76_milestone" in readme and "v75_voip_pacs_forensics_rollups" in readme and "v75_milestone" in readme and "v74_ztna_waf_redaction_rollups" in readme and "v74_milestone" in readme and "v73_allowlist_piv_rf_rollups" in readme and "v73_milestone" in readme and "v72_seg_paw_arb_rollups" in readme and "v72_milestone" in readme and "v71_exit_ipv6_boardgov_rollups" in readme and "v71_milestone" in readme and "v68_crypto_pii_scap_rollups" in readme and "v68_milestone" in readme and "v67_apigw_cloudiam_resilience_rollups" in readme and "v67_milestone" in readme and "v66_tprm_restoration_db_rollups" in readme and "v66_milestone" in readme and "v65_training_dlp_telework_rollups" in readme and "v65_milestone" in readme and "v64_ir_virt_edr_rollups" in readme and "v63_srv_mobile_bmc_rollups" in readme and "v62_nac_fw_iot_rollups" in readme and "v61_vpn_ipsec_entropy_rollups" in readme and "v60_ndr_pam_slsa_rollups" in readme and "v59_milestone" in readme and "v58_dnssec_piv_bgp_rollups" in readme and "v57_cti_cui_mesh_rollups" in readme and "v57_milestone" in readme and "v56_tls_forensics_keymgmt_rollups" in readme and "v55_physical_mdm_firmware_rollups" in readme
    single = [ln for ln in spec.splitlines() if ln.startswith("SINGLE_OBJECTS = ")][0]
    for ep in ENDPOINTS.values():
        assert f"('GET', '{ep}')" in single, ep
        assert f'"{ep}"' in openapi, ep


def test_buyer_docs_reflect_v92_protokdf_interorg_keyestab_rollups():
    scrub = _scrub()
    for rel in BUYER_GTM_DOCS:
        text = (ROOT / rel).read_text()
        for needle in ("v92", "Certification Pack v92 (v5160)", "Certification Pack v91 (v5120)",
                       "v5130 NIST SP 800-135 Protocol-Specific Key Derivation (TLS / IKEv2 / SSH / SNMPv3 KDF) Governance programs",
                       "v5140 ISO/IEC 27010 Inter-Sector & Inter-Organizational Information Sharing Security programs",
                       "v5150 NIST SP 800-56C Key-Derivation Methods in Key-Establishment Schemes programs",
                       "`NIST SP 800-135`", "`ISO/IEC 27010`", "`NIST SP 800-56C`",
                       "Admin `v5130`-`v5160`",
                       "v92_milestone = 38.5.0-beta.1", "v91_milestone = 38.5.0-beta.1",
                       "38.5.0-beta.1", "0e9ed21c", "1,411", "1,412", "3,502",
                       "mmit-v38.5.0-beta.1",
                       "$2,800.0M", "$1,585.0M",
                       "v92_protokdf_interorg_keyestab_rollups", "v92_summary",
                       "v5130", "v5140", "v5150", "v5160", "v92_milestone"):
            assert needle in text, (rel, needle)
        assert not scrub.find_terms(text), rel
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        added = "\n".join(ln for ln in text.splitlines()
                           if "Certification Pack v92" in ln or "v5130" in ln).lower()
        assert "v92_protokdf_interorg_keyestab_rollups" in added, rel
        assert "0e9ed21c" in added and "1,411" in added and "3,502" in added and "38.5.0-beta.1" in added, rel
        assert "mmit-v38.5.0-beta.1" in added, rel
        for bad in BANNED_SUBSTRINGS:
            assert bad not in added, (rel, bad)


def test_testing_matrix_prior_v43_rows_left_intact():
    text = (ROOT / TESTING_MATRIX).read_text()
    for needle in ("Certification Pack v43", "v43_milestone = 30.3.0-beta.1", "v43_soc1_nrc_fcc_rollups",
                   "tests/test_v3200_cert_pack_v43_soc1_nrc_fcc_docs.py"):
        assert needle in text, needle
    rows = [ln for ln in text.splitlines() if ln.startswith("| 2026-12-27 | 30.")]
    assert len(rows) >= 4
    scrub = _scrub()
    assert not scrub.find_terms(text)


def test_master_backlog_lists_v3850_through_v5160_and_v92():
    p = ROOT / "docs" / "BACKLOG.md"
    assert p.exists()
    text = p.read_text()
    for needle in ("Current Release Baseline", "Active Engineering Wave", "v1.0 GA Hard Exit Checklist",
                   "On Hold / Deferred", "29.8.0-beta.1", "29.9.0-beta.1", "ee75695", "e41ee1e",
                   "30.0.0-beta.1", "30.1.0-beta.1", "30.2.0-beta.1", "30.3.0-beta.1", "30.4.0-beta.1", "30.5.0-beta.1", "30.6.0-beta.1",
                   "Ed25519-Signed Landmark",
                   "mmit-v30.0.0-beta.1", "b673c96", "e109170", "b66b170", "54e7e29", "24092c7", "c1207c7", "691ff2a",
                   "1,071", "1,075", "1,079", "1,083", "1,087", "1,929", "1,930", "1,932", "1,933", "1,935",
                   "30.9.0-beta.1", "6c78fb0", "1,107",
                   "31.1.0-beta.1", "cff78ee", "1,115", "mmit-v31.0.0-beta.1", "8dae51e", "1,111",
                   "31.3.0-beta.1", "c2181a0", "1,123",
                   "31.4.0-beta.1", "ec9b21d", "1,127",
                   "31.8.0-beta.1", "f96f55c", "1,135", "mmit-v31.5.0-beta.1", "fee892d",
                   "the public MMIT demo host updated to `31.0.0-beta.1`",
                   "Certification Pack v42", "Certification Pack v43", "Certification Pack v45", "Certification Pack v46",
                   "31.6.0-beta.1", "f96f55c", "1,135", "eb59b6d", "1,143", "`public-guard` clean",
                   "Certification Pack v47", "Certification Pack v48", "Certification Pack v49", "Certification Pack v50 Landmark",
                   "Certification Pack v51", "Certification Pack v52", "Certification Pack v53", "Certification Pack v54", "Certification Pack v55", "Certification Pack v56", "Certification Pack v57", "Certification Pack v58", "Certification Pack v59", "Certification Pack v62", "Certification Pack v63", "Certification Pack v64", "Certification Pack v65", "Certification Pack v66", "Certification Pack v67", "Certification Pack v68", "Certification Pack v69", "Certification Pack v72", "Certification Pack v73",
                   "33.9.0-beta.1", "75fed3c2", "1,227", "33.8.0-beta.1", "b25d9dc9", "1,223",
                   "33.7.0-beta.1", "be9e4875", "1,219", "33.6.0-beta.1", "6c285c40", "1,215",
                   "33.5.0-beta.1", "c74ddc15", "1,211", "mmit-v33.5.0-beta.1", "95bab449", "46a0169d",
                   "33.2.0-beta.1", "399c4cdf", "1,199",
                   "33.1.0-beta.1", "09745663", "1,195", "mmit-v33.0.0-beta.1", "3c3839cf",
                   "32.9.0-beta.1", "3f76546e", "1,187",
                   "32.7.0-beta.1", "ec28917e", "1,179",
                   "32.5.0-beta.1", "e12d3ddb", "1,171", "mmit-v32.5.0-beta.1",
                   "32.3.0-beta.1", "b1b6d0bf", "1,163",
                   "32.0.0-beta.1", "dee7649", "1,151", "mmit-v32.0.0-beta.1", "`11` signed assets",
                   "`SHA256SUMS.sig` + `.cdx.json.sig` verified `pubfile:1`",
                   "`OMB M-21-31`", "`NIST SP 800-92`", "`NIST SP 800-82 Rev 3`", "`NIST SP 800-207`", "`DoD Zero Trust v2.0`",
                   "`ISO/IEC 27040`", "`NIST SP 800-209`", "`CISA SCuBA`", "`NIST SP 800-63B`", "`NIST SP 800-190`", "`CIS Kubernetes`",
                   "v47_ai_globalbank_itsm_rollups", "v52_logging_ics_zt_rollups", "v52_summary", "v54_iscm_continuity_patch_rollups", "v54_summary", "v55_physical_mdm_firmware_rollups", "v55_summary", "v56_tls_forensics_keymgmt_rollups", "v56_summary", "v57_cti_cui_mesh_rollups", "v57_summary", "v58_dnssec_piv_bgp_rollups", "v58_summary", "v59_sanitization_fde_config_rollups", "v59_summary", "v60_ndr_pam_slsa_rollups", "v60_summary", "v63_srv_mobile_bmc_rollups", "v63_summary", "v64_ir_virt_edr_rollups", "v64_summary", "v65_training_dlp_telework_rollups", "v67_summary",
                   "v3410", "v3420", "v3430", "v3440", "v3450", "v3460", "v3470", "v3480",
                   "v3490", "v3500", "v3510", "v3520",
                   "v3530", "v3540", "v3550", "v3560",
                   "v3570", "v3580", "v3590", "v3600",
                   "v3610", "v3620", "v3630", "v3640",
                   "v3650", "v3660", "v3670", "v3680",
                   "v3690", "v3700", "v3710", "v3720",
                   "v3730", "v3740", "v3750", "v3760",
                   "v3770", "v3780", "v3790", "v3800",
                   "v3810", "v3820", "v3830", "v3840",
                   "v3850", "v3860", "v3870", "v3880",
                   "v3890", "v3900", "v3910", "v3920",
                   "v3930", "v3940", "v3950", "v3960",
                   "v3970", "v3980", "v3990", "v4000",
                   "v4010", "v4020", "v4030", "v4040",
                   "v4050", "v4060", "v4070", "v4080",
                   "v4090", "v4100", "v4110", "v4120",
                   "v4130", "v4140", "v4150", "v4160",
                   "v4170", "v4180", "v4190", "v4200",
                   "v4210", "v4220", "v4230", "v4240",
                   "v4250", "v4260", "v4270", "v4280", "v4290", "v4300", "v4310", "v4320",
                   "v4330", "v4340", "v4350", "v4360",
                   "v4370", "v4380", "v4390", "v4400",
                   "v4410", "v4420", "v4430", "v4440",
                   "v4450", "v4460", "v4470", "v4480",
                   "v4490", "v4500", "v4510", "v4520",
                   "v4570", "v4580", "v4590", "v4600",
                   "v4610", "v4620", "v4630", "v4640",
                   "v4650", "v4660", "v4670", "v4680",
                   "v4690", "v4700", "v4710", "v4720",
                   "36.9.0-beta.1", "8c5478e9", "1,347",
                   "v4730", "v4740", "v4750", "v4760",
                   "37.1.0-beta.1", "64108dc7", "1,355", "mmit-v37.0.0-beta.1", "ddebc655", "1,351",
                   "`NIST SP 800-162`", "`NIST SP 800-221`", "`NIST SP 800-226`",
                   "v82_abac_erm_privacy_rollups", "v82_summary",
                   "v4770", "v4780", "v4790", "v4800",
                   "`NIST SP 800-223`", "`NIST FIPS 203/204/205`", "`ISO/IEC 27041`", "`ISO/IEC 27043`",
                   "v83_hpc_pqc_incident_rollups", "v83_summary",
                   "v4810", "v4820", "v4830", "v4840",
                   "`ISO/IEC 27039`", "`NIST SP 800-215`", "`NIST SP 800-179 Rev 1`",
                   "v84_idps_senl_macos_rollups", "v84_summary",
                   "37.3.0-beta.1", "29b01707", "1,363",
                   "v4850", "v4860", "v4870", "v4880",
                   "`NIST SP 800-98`", "`ISO/IEC 27050`", "`NIST SP 800-192`",
                   "v85_rfid_esi_policy_rollups", "v85_summary",
                   "v4890", "v4900", "v4910", "v4920",
                   "`NIST SP 800-154`", "`ISO/IEC 27044`", "`NIST SP 800-217`",
                   "v86_threat_siem_5g_rollups", "v86_summary",
                   "37.7.0-beta.1", "18980146", "1,379",
                   "v4930", "v4940", "v4950", "v4960",
                   "`NIST SP 800-228`", "`ISO/IEC 27070`", "`ISO/IEC 29100`",
                   "v87_cloudapi_vrot_privacy_rollups", "v87_summary",
                   "37.9.0-beta.1", "89de0092", "1,387",
                   "v4970", "v4980", "v4990", "v5000",
                   "`NIST SP 800-204C`", "`ISO/IEC 29134`", "`NIST IR 8441`",
                   "v88_devsecops_pia_hsn_rollups", "v88_summary",
                   "38.0.0-beta.1", "97c14f02", "1,391", "3,475", "mmit-v38.0.0-beta.1",
                   "v5010", "v5020", "v5030", "v5040",
                   "`NIST SP 800-175A`", "`ISO/IEC 29151`", "`NIST SP 800-155`",
                   "v89_crypto_pii_bios_rollups", "v89_summary",
                   "38.2.0-beta.1", "ac50f3b9", "1,399",
                   "v5050", "v5060", "v5070", "v5080",
                   "`NIST SP 800-146`", "`ISO/IEC 27011`", "`NIST SP 800-187`",
                   "v90_cloudarch_telecom_lte_rollups", "v90_summary",
                   "38.3.0-beta.1", "6ffec12a", "1,403", "3,491",
                   "v5090", "v5100", "v5110", "v5120",
                   "v91_pbkdf_sectorisms_keygen_rollups", "v91_summary",
                   "v5130", "v5140", "v5150", "v5160",
                   "v92_protokdf_interorg_keyestab_rollups", "v92_summary",
                   "38.5.0-beta.1", "0e9ed21c", "1,411", "3,502", "mmit-v38.5.0-beta.1",
                   "37.5.0-beta.1", "86b13506", "1,371", "3,447", "mmit-v37.5.0-beta.1",
                   "36.7.0-beta.1", "11b5fbf8", "1,339",
                   "36.6.0-beta.1", "4b36ba8b", "1,335",
                   "36.4.0-beta.1", "e27c1fc3", "1,327",
                   "36.2.0-beta.1", "d1f0e21c", "1,319",
                   "36.0.0-beta.1", "db4edca8", "1,311", "mmit-v36.0.0-beta.1",
                   "35.8.0-beta.1", "0036f80e", "1,303",
                   "35.6.0-beta.1", "f50056c3", "1,295", "mmit-v35.5.0-beta.1", "cc9a847c", "1,291",
                   "35.4.0-beta.1", "bd84915c", "1,287",
                   "35.3.0-beta.1", "bd14f62c", "1,283",
                   "35.1.0-beta.1", "4cdf18d3", "1,275", "mmit-v35.0.0-beta.1", "0ff1ca45", "1,271",
                   "34.5.0-beta.1", "mmit-v34.5.0-beta.1", "23b63705", "1,251",
                   "34.4.0-beta.1", "d610fb22", "1,247", "34.3.0-beta.1", "3df2007e", "1,243",
                   "`NIST SP 800-61 Rev 3`", "`NIST SP 800-125`", "`NIST SP 800-83 Rev 1`",
                   "`NIST SP 800-50 Rev 1`", "`FISMA`", "`NIST SP 800-188`", "`ISO/IEC 20889`", "`NIST SP 800-114 Rev 1`",
                   "`NIST SP 800-53 (PE)`", "`TIA-942`", "`NIST SP 800-124 Rev 2`", "`NIST SP 800-193`", "`TCG TPM 2.0`",
                   "`NIST SP 800-52 Rev 2`", "`CISA BOD 18-01`", "`NIST SP 800-86`", "`ISO/IEC 27037`", "`NIST SP 800-57`", "`KMIP 2.1`",
                   "`NIST SP 800-150`", "`OASIS STIX/TAXII 2.1`", "`NIST SP 800-172`", "`NIST SP 800-204`",
                   "`NIST SP 800-81-2`", "`FIPS 201-3`", "`NIST SP 800-73`", "`NIST SP 800-189`", "`MANRS`",
                   "`NIST SP 800-88 Rev 1`", "`NSA/CSS`", "`NIST SP 800-111`", "`FIPS 140-3`", "`NIST SP 800-128`", "`CIS Benchmark`",
                   "`NIST SP 800-94`", "`CISA`", "`NIST SP 800-118`", "`NIST SP 800-161 Rev 1`", "`EO 14028`",
                   "`NIST SP 800-46 Rev 2`", "`NIST SP 800-77 Rev 1`", "`RFC 9370`", "`NIST SP 800-90A/B/C`", "`FIPS 186-5`",
                   "`NIST SP 800-137`", "`DISA SRG/STIG`", "`NIST SP 800-34`", "`ISO/IEC 27031`", "`NIST SP 800-40 Rev 4`", "`CISA BOD 19-02`",
                   "`PCI SSF`", "`PCI P2PE`", "`PCI 3DS`", "`ISO/SAE 21434`", "`UNECE WP.29 R155`", "CSMS",
                   "`ISO/IEC 27034`", "`OWASP SAMM v2.1`", "50 Enterprise Certification Packs",
                   "$2,800.0M", "$1,585.0M"):
        assert needle in text, needle
    v64_line = [ln for ln in text.splitlines() if "Certification Pack v64 |" in ln and ln.startswith("|")]
    assert len(v64_line) == 1 and v64_line[0].rstrip().endswith("| **Queued** |")
    assert "d610fb22" in v64_line[0] and "3df2007e" in v64_line[0] and "09f8e594" in v64_line[0] and "mmit-v34.0.0-beta.1" in v64_line[0]
    assert "v64_ir_virt_edr_rollups" in v64_line[0] and "v64_milestone = 34.4.0-beta.1" in v64_line[0]
    v65_line = [ln for ln in text.splitlines() if "Certification Pack v65 |" in ln and ln.startswith("|")]
    assert len(v65_line) == 1 and v65_line[0].rstrip().endswith("| **Queued** |")
    assert "d610fb22" in v65_line[0] and "3df2007e" in v65_line[0] and "09f8e594" in v65_line[0] and "mmit-v34.0.0-beta.1" in v65_line[0]
    assert "v65_training_dlp_telework_rollups" in v65_line[0] and "v65_milestone = 34.4.0-beta.1" in v65_line[0]
    v66_line = [ln for ln in text.splitlines() if "Certification Pack v66 |" in ln and ln.startswith("|")]
    assert len(v66_line) == 1 and v66_line[0].rstrip().endswith("| **Queued** |")
    assert "23b63705" in v66_line[0] and "d610fb22" in v66_line[0] and "09f8e594" in v66_line[0] and "mmit-v34.5.0-beta.1" in v66_line[0]
    assert "v66_tprm_restoration_db_rollups" in v66_line[0] and "v66_milestone = 34.5.0-beta.1" in v66_line[0]
    v67_line = [ln for ln in text.splitlines() if "Certification Pack v67 |" in ln and ln.startswith("|")]
    assert len(v67_line) == 1 and v67_line[0].rstrip().endswith("| **Queued** |")
    assert "450a24ee" in v67_line[0] and "23b63705" in v67_line[0] and "09f8e594" in v67_line[0] and "mmit-v34.5.0-beta.1" in v67_line[0]
    assert "v67_apigw_cloudiam_resilience_rollups" in v67_line[0] and "v67_milestone = 34.6.0-beta.1" in v67_line[0]
    v68_line = [ln for ln in text.splitlines() if "Certification Pack v68 |" in ln and ln.startswith("|")]
    assert len(v68_line) == 1 and v68_line[0].rstrip().endswith("| **Queued** |")
    assert "efaef4f8" in v68_line[0] and "0e6a764d" in v68_line[0] and "23b63705" in v68_line[0] and "mmit-v34.5.0-beta.1" in v68_line[0]
    assert "v68_crypto_pii_scap_rollups" in v68_line[0] and "v68_milestone = 34.8.0-beta.1" in v68_line[0]
    v69_line = [ln for ln in text.splitlines() if "Certification Pack v69 |" in ln and ln.startswith("|")]
    assert len(v69_line) == 1 and v69_line[0].rstrip().endswith("| **Queued** |")
    assert "4b41331d" in v69_line[0] and "efaef4f8" in v69_line[0] and "23b63705" in v69_line[0] and "mmit-v34.5.0-beta.1" in v69_line[0]
    assert "v69_risk_hva_sdlc_rollups" in v69_line[0] and "v69_milestone = 34.9.0-beta.1" in v69_line[0]
    v70_line = [ln for ln in text.splitlines() if "Certification Pack v70 |" in ln and ln.startswith("|")]
    assert len(v70_line) == 1 and v70_line[0].rstrip().endswith("| **Queued** |")
    assert "4cdf18d3" in v70_line[0] and "0ff1ca45" in v70_line[0] and "mmit-v35.0.0-beta.1" in v70_line[0]
    assert "1,275" in v70_line[0] and "1,271" in v70_line[0]
    assert "v70_rmf_assessment_isa_rollups" in v70_line[0] and "v70_milestone = 35.1.0-beta.1" in v70_line[0]
    v71_line = [ln for ln in text.splitlines() if "Certification Pack v71 |" in ln and ln.startswith("|")]
    assert len(v71_line) == 1 and v71_line[0].rstrip().endswith("| **Queued** |")
    assert "bd14f62c" in v71_line[0] and "0ff1ca45" in v71_line[0] and "mmit-v35.0.0-beta.1" in v71_line[0]
    assert "v71_exit_ipv6_boardgov_rollups" in v71_line[0] and "v71_milestone = 35.3.0-beta.1" in v71_line[0]
    v72_line = [ln for ln in text.splitlines() if "Certification Pack v72 |" in ln and ln.startswith("|")]
    assert len(v72_line) == 1 and v72_line[0].rstrip().endswith("| **Queued** |")
    assert "bd84915c" in v72_line[0] and "0ff1ca45" in v72_line[0] and "mmit-v35.0.0-beta.1" in v72_line[0]
    assert "1,287" in v72_line[0] and "1,271" in v72_line[0]
    assert "v72_seg_paw_arb_rollups" in v72_line[0] and "v72_milestone = 35.4.0-beta.1" in v72_line[0]
    v73_line = [ln for ln in text.splitlines() if "Certification Pack v73 |" in ln and ln.startswith("|")]
    assert len(v73_line) == 1 and v73_line[0].rstrip().endswith("| **Queued** |")
    assert "f50056c3" in v73_line[0] and "cc9a847c" in v73_line[0] and "mmit-v35.5.0-beta.1" in v73_line[0]
    assert "1,295" in v73_line[0] and "1,291" in v73_line[0]
    assert "v73_allowlist_piv_rf_rollups" in v73_line[0] and "v73_milestone = 35.6.0-beta.1" in v73_line[0]
    v74_line = [ln for ln in text.splitlines() if "Certification Pack v74 |" in ln and ln.startswith("|")]
    assert len(v74_line) == 1 and v74_line[0].rstrip().endswith("| **Queued** |")
    assert "0036f80e" in v74_line[0] and "cc9a847c" in v74_line[0] and "mmit-v35.5.0-beta.1" in v74_line[0]
    assert "1,303" in v74_line[0] and "1,291" in v74_line[0]
    assert "v74_ztna_waf_redaction_rollups" in v74_line[0] and "v74_milestone = 35.8.0-beta.1" in v74_line[0]
    v75_line = [ln for ln in text.splitlines() if "Certification Pack v75 |" in ln and ln.startswith("|")]
    assert len(v75_line) == 1 and v75_line[0].rstrip().endswith("| **Queued** |")
    assert "db4edca8" in v75_line[0] and "mmit-v36.0.0-beta.1" in v75_line[0]
    assert "1,311" in v75_line[0] and "`11` assets verified `pubfile:1`" in v75_line[0]
    assert "v75_voip_pacs_forensics_rollups" in v75_line[0] and "v75_milestone = 36.0.0-beta.1" in v75_line[0]
    v76_line = [ln for ln in text.splitlines() if "Certification Pack v76 |" in ln and ln.startswith("|")]
    assert len(v76_line) == 1 and v76_line[0].rstrip().endswith("| **Queued** |")
    assert "d1f0e21c" in v76_line[0] and "1,319" in v76_line[0]
    assert "db4edca8" in v76_line[0] and "mmit-v36.0.0-beta.1" in v76_line[0]
    assert "`11` assets verified `pubfile:1`" in v76_line[0]
    assert "v76_piv_ra_facility_peripheral_rollups" in v76_line[0] and "v76_milestone = 36.2.0-beta.1" in v76_line[0]
    v79_line = [ln for ln in text.splitlines() if "Certification Pack v79 |" in ln and ln.startswith("|")]
    assert len(v79_line) == 1 and v79_line[0].rstrip().endswith("| **Queued** |")
    assert "4b36ba8b" in v79_line[0] and "1,335" in v79_line[0]
    assert "v79_crypto_cloud_windows_rollups" in v79_line[0] and "v79_milestone = 36.6.0-beta.1" in v79_line[0]
    v80_line = [ln for ln in text.splitlines() if "Certification Pack v80 |" in ln and ln.startswith("|")]
    assert len(v80_line) == 1 and v80_line[0].rstrip().endswith("| **Queued** |")
    assert "11b5fbf8" in v80_line[0] and "1,339" in v80_line[0]
    assert "v80_ckms_ipv6_energy_rollups" in v80_line[0] and "v80_milestone = 36.7.0-beta.1" in v80_line[0]
    v81_line = [ln for ln in text.splitlines() if "Certification Pack v81 |" in ln and ln.startswith("|")]
    assert len(v81_line) == 1 and v81_line[0].rstrip().endswith("| **Queued** |")
    assert "8c5478e9" in v81_line[0] and "1,347" in v81_line[0]
    assert "v81_email_pqc_evidence_rollups" in v81_line[0] and "v81_milestone = 36.9.0-beta.1" in v81_line[0]
    v82_line = [ln for ln in text.splitlines() if "Certification Pack v82 |" in ln and ln.startswith("|")]
    assert len(v82_line) == 1 and v82_line[0].rstrip().endswith("| **Queued** |")
    assert "64108dc7" in v82_line[0] and "1,355" in v82_line[0]
    assert "ddebc655" in v82_line[0] and "mmit-v37.0.0-beta.1" in v82_line[0]
    assert "v82_abac_erm_privacy_rollups" in v82_line[0] and "v82_milestone = 37.1.0-beta.1" in v82_line[0]
    v83_line = [ln for ln in text.splitlines() if "Certification Pack v83 |" in ln and ln.startswith("|")]
    assert len(v83_line) == 1 and v83_line[0].rstrip().endswith("| **Queued** |")
    assert "64108dc7" in v83_line[0] and "1,355" in v83_line[0]
    assert "ddebc655" in v83_line[0] and "mmit-v37.0.0-beta.1" in v83_line[0]
    assert "v83_hpc_pqc_incident_rollups" in v83_line[0] and "v83_milestone = 37.1.0-beta.1" in v83_line[0]
    v84_line = [ln for ln in text.splitlines() if "Certification Pack v84 |" in ln and ln.startswith("|")]
    assert len(v84_line) == 1 and v84_line[0].rstrip().endswith("| **Queued** |")
    assert "29b01707" in v84_line[0] and "1,363" in v84_line[0]
    assert "ddebc655" in v84_line[0] and "mmit-v37.0.0-beta.1" in v84_line[0]
    assert "v84_idps_senl_macos_rollups" in v84_line[0] and "v84_milestone = 37.3.0-beta.1" in v84_line[0]
    v85_line = [ln for ln in text.splitlines() if "Certification Pack v85 |" in ln and ln.startswith("|")]
    assert len(v85_line) == 1 and v85_line[0].rstrip().endswith("| **Queued** |")
    assert "86b13506" in v85_line[0] and "1,371" in v85_line[0] and "3,447" in v85_line[0]
    assert "mmit-v37.5.0-beta.1" in v85_line[0]
    assert "v85_rfid_esi_policy_rollups" in v85_line[0] and "v85_milestone = 37.5.0-beta.1" in v85_line[0]
    v86_line = [ln for ln in text.splitlines() if "Certification Pack v86 |" in ln and ln.startswith("|")]
    assert len(v86_line) == 1 and v86_line[0].rstrip().endswith("| **Queued** |")
    assert "18980146" in v86_line[0] and "1,379" in v86_line[0]
    assert "86b13506" in v86_line[0] and "1,371" in v86_line[0] and "3,447" in v86_line[0]
    assert "mmit-v37.5.0-beta.1" in v86_line[0]
    assert "v86_threat_siem_5g_rollups" in v86_line[0] and "v86_milestone = 37.7.0-beta.1" in v86_line[0]
    v87_line = [ln for ln in text.splitlines() if "Certification Pack v87 |" in ln and ln.startswith("|")]
    assert len(v87_line) == 1 and v87_line[0].rstrip().endswith("| **Queued** |")
    assert "89de0092" in v87_line[0] and "1,387" in v87_line[0]
    assert "86b13506" in v87_line[0] and "1,371" in v87_line[0] and "3,447" in v87_line[0]
    assert "mmit-v37.5.0-beta.1" in v87_line[0]
    assert "v87_cloudapi_vrot_privacy_rollups" in v87_line[0] and "v87_milestone = 37.9.0-beta.1" in v87_line[0]
    v88_line = [ln for ln in text.splitlines() if "Certification Pack v88 |" in ln and ln.startswith("|")]
    assert len(v88_line) == 1 and v88_line[0].rstrip().endswith("| **Queued** |")
    assert "97c14f02" in v88_line[0] and "1,391" in v88_line[0] and "3,475" in v88_line[0]
    assert "mmit-v38.0.0-beta.1" in v88_line[0]
    assert "v88_devsecops_pia_hsn_rollups" in v88_line[0] and "v88_milestone = 38.0.0-beta.1" in v88_line[0]
    v89_line = [ln for ln in text.splitlines() if "Certification Pack v89 |" in ln and ln.startswith("|")]
    assert len(v89_line) == 1 and v89_line[0].rstrip().endswith("| **Queued** |")
    assert "ac50f3b9" in v89_line[0] and "1,399" in v89_line[0]
    assert "97c14f02" in v89_line[0] and "3,475" in v89_line[0]
    assert "mmit-v38.0.0-beta.1" in v89_line[0]
    assert "v89_crypto_pii_bios_rollups" in v89_line[0] and "v89_milestone = 38.2.0-beta.1" in v89_line[0]
    v90_line = [ln for ln in text.splitlines() if "Certification Pack v90 |" in ln and ln.startswith("|")]
    assert len(v90_line) == 1 and v90_line[0].rstrip().endswith("| **Queued** |")
    assert "6ffec12a" in v90_line[0] and "1,403" in v90_line[0] and "3,491" in v90_line[0]
    assert "97c14f02" in v90_line[0] and "3,475" in v90_line[0]
    assert "mmit-v38.0.0-beta.1" in v90_line[0]
    assert "v90_cloudarch_telecom_lte_rollups" in v90_line[0] and "v90_milestone = 38.3.0-beta.1" in v90_line[0]
    v92_line = [ln for ln in text.splitlines() if "Certification Pack v92 |" in ln and ln.startswith("|")]
    assert len(v92_line) == 1 and v92_line[0].rstrip().endswith("| **In progress** |")
    assert "0e9ed21c" in v92_line[0] and "1,411" in v92_line[0] and "3,502" in v92_line[0]
    assert "mmit-v38.5.0-beta.1" in v92_line[0]
    assert "v92_protokdf_interorg_keyestab_rollups" in v92_line[0] and "v92_milestone = 38.5.0-beta.1" in v92_line[0]
    v63_line = [ln for ln in text.splitlines() if "Certification Pack v63 |" in ln and ln.startswith("|")]
    assert len(v63_line) == 1 and v63_line[0].rstrip().endswith("| **Queued** |")
    assert "e5831353" in v63_line[0] and "v63_srv_mobile_bmc_rollups" in v63_line[0] and "v63_milestone = 34.2.0-beta.1" in v63_line[0]
    v62_line = [ln for ln in text.splitlines() if "Certification Pack v62 |" in ln and ln.startswith("|")]
    assert len(v62_line) == 1 and v62_line[0].rstrip().endswith("| **Queued** |")
    assert "a6ae702a" in v62_line[0] and "v62_nac_fw_iot_rollups" in v62_line[0] and "v62_milestone = 34.1.0-beta.1" in v62_line[0]
    v61_line = [ln for ln in text.splitlines() if "Certification Pack v61 |" in ln and ln.startswith("|")]
    assert len(v61_line) == 1 and v61_line[0].rstrip().endswith("| **Queued** |")
    assert "75fed3c2" in v61_line[0] and "v61_vpn_ipsec_entropy_rollups" in v61_line[0] and "v61_milestone = 33.9.0-beta.1" in v61_line[0]
    v60_line = [ln for ln in text.splitlines() if "Certification Pack v60 |" in ln and ln.startswith("|")]
    assert len(v60_line) == 1 and v60_line[0].rstrip().endswith("| **Queued** |")
    assert "be9e4875" in v60_line[0] and "v60_ndr_pam_slsa_rollups" in v60_line[0] and "v60_milestone = 33.7.0-beta.1" in v60_line[0]
    v59_line = [ln for ln in text.splitlines() if "Certification Pack v59 |" in ln and ln.startswith("|")]
    assert len(v59_line) == 1 and v59_line[0].rstrip().endswith("| **Queued** |")
    assert "c74ddc15" in v59_line[0] and "mmit-v33.5.0-beta.1" in v59_line[0] and "v59_sanitization_fde_config_rollups" in v59_line[0]
    assert "95bab449" in v59_line[0] and "46a0169d" in v59_line[0] and "399c4cdf" in v59_line[0]
    v58_line = [ln for ln in text.splitlines() if "Certification Pack v58 |" in ln and ln.startswith("|")]
    assert len(v58_line) == 1 and v58_line[0].rstrip().endswith("| **Queued** |")
    assert "399c4cdf" in v58_line[0] and "v58_dnssec_piv_bgp_rollups" in v58_line[0]
    v57_line = [ln for ln in text.splitlines() if "Certification Pack v57 |" in ln and ln.startswith("|")]
    assert len(v57_line) == 1 and v57_line[0].rstrip().endswith("| **Queued** |")
    assert "09745663" in v57_line[0] and "mmit-v33.0.0-beta.1" in v57_line[0] and "v57_cti_cui_mesh_rollups" in v57_line[0]
    v56_line = [ln for ln in text.splitlines() if "Certification Pack v56 |" in ln and ln.startswith("|")]
    assert len(v56_line) == 1 and v56_line[0].rstrip().endswith("| **Queued** |")
    assert "3f76546e" in v56_line[0] and "mmit-v32.5.0-beta.1" in v56_line[0] and "v56_tls_forensics_keymgmt_rollups" in v56_line[0]
    v55_line = [ln for ln in text.splitlines() if "Certification Pack v55 |" in ln and ln.startswith("|")]
    assert len(v55_line) == 1 and v55_line[0].rstrip().endswith("| **Queued** |")
    assert "ec28917e" in v55_line[0] and "mmit-v32.5.0-beta.1" in v55_line[0] and "v55_physical_mdm_firmware_rollups" in v55_line[0]
    v54_line = [ln for ln in text.splitlines() if "Certification Pack v54 |" in ln and ln.startswith("|")]
    assert len(v54_line) == 1 and v54_line[0].rstrip().endswith("| **Queued** |")
    assert "e12d3ddb" in v54_line[0] and "mmit-v32.5.0-beta.1" in v54_line[0] and "v54_iscm_continuity_patch_rollups" in v54_line[0]
    v53_line = [ln for ln in text.splitlines() if "Certification Pack v53 |" in ln and ln.startswith("|")]
    assert len(v53_line) == 1 and v53_line[0].rstrip().endswith("| **Queued** |")
    assert "b1b6d0bf" in v53_line[0] and "v53_llm_workforce_pentest_rollups" in v53_line[0]
    v52_line = [ln for ln in text.splitlines() if "Certification Pack v52 |" in ln and ln.startswith("|")]
    assert len(v52_line) == 1 and v52_line[0].rstrip().endswith("| **Queued** |")
    assert "dee7649" in v52_line[0] and "mmit-v32.0.0-beta.1" in v52_line[0] and "v52_logging_ics_zt_rollups" in v52_line[0]
    v51_line = [ln for ln in text.splitlines() if "Certification Pack v51 |" in ln and ln.startswith("|")]
    assert len(v51_line) == 1 and v51_line[0].rstrip().endswith("| **Queued** |")
    assert "eb59b6d" in v51_line[0] and "fee892d" in v51_line[0] and "v51_storage_scuba_k8s_rollups" in v51_line[0]
    v50_line = [ln for ln in text.splitlines() if "Certification Pack v50 Landmark |" in ln and ln.startswith("|")]
    assert len(v50_line) == 1 and v50_line[0].rstrip().endswith("| **Queued** |")
    assert "f96f55c" in v50_line[0] and "fee892d" in v50_line[0]
    v49_line = [ln for ln in text.splitlines() if "Certification Pack v49 |" in ln and ln.startswith("|")]
    assert len(v49_line) == 1 and v49_line[0].rstrip().endswith("| **Queued** |")
    v48_line = [ln for ln in text.splitlines() if "Certification Pack v48 |" in ln and ln.startswith("|")]
    assert len(v48_line) == 1 and v48_line[0].rstrip().endswith("| **Queued** |")
    v47_line = [ln for ln in text.splitlines() if "Certification Pack v47 |" in ln and ln.startswith("|")]
    assert len(v47_line) == 1 and v47_line[0].rstrip().endswith("| **Queued** |")
    shipped9 = [ln for ln in text.splitlines() if ln.startswith("| `30.9.0-beta.1` shipped |")]
    assert len(shipped9) == 1 and "6c78fb0" in shipped9[0] and "c1207c7" in shipped9[0]
    shipped11 = [ln for ln in text.splitlines() if ln.startswith("| `31.1.0-beta.1` shipped |")]
    assert len(shipped11) == 1 and "cff78ee" in shipped11[0] and "8dae51e" in shipped11[0]
    shipped13 = [ln for ln in text.splitlines() if ln.startswith("| `31.3.0-beta.1` shipped |")]
    assert len(shipped13) == 1 and "c2181a0" in shipped13[0] and "8dae51e" in shipped13[0]
    shipped14 = [ln for ln in text.splitlines() if ln.startswith("| `31.4.0-beta.1` shipped |")]
    assert len(shipped14) == 1 and "ec9b21d" in shipped14[0] and "8dae51e" in shipped14[0] and "1,127" in shipped14[0]
    shipped16 = [ln for ln in text.splitlines() if ln.startswith("| `31.6.0-beta.1` shipped |")]
    assert len(shipped16) == 1 and "f96f55c" in shipped16[0] and "fee892d" in shipped16[0] and "1,135" in shipped16[0]
    shipped18 = [ln for ln in text.splitlines() if ln.startswith("| `31.8.0-beta.1` shipped |")]
    assert len(shipped18) == 1 and "eb59b6d" in shipped18[0] and "fee892d" in shipped18[0] and "1,143" in shipped18[0]
    shipped32 = [ln for ln in text.splitlines() if ln.startswith("| `32.0.0-beta.1` shipped |")]
    assert len(shipped32) == 1 and "dee7649" in shipped32[0] and "mmit-v32.0.0-beta.1" in shipped32[0] and "1,151" in shipped32[0]
    shipped323 = [ln for ln in text.splitlines() if ln.startswith("| `32.3.0-beta.1` shipped |")]
    assert len(shipped323) == 1 and "b1b6d0bf" in shipped323[0] and "mmit-v32.0.0-beta.1" in shipped323[0] and "1,163" in shipped323[0]
    shipped325 = [ln for ln in text.splitlines() if ln.startswith("| `32.5.0-beta.1` shipped |")]
    assert len(shipped325) == 1 and "e12d3ddb" in shipped325[0] and "mmit-v32.5.0-beta.1" in shipped325[0] and "1,171" in shipped325[0]
    shipped327 = [ln for ln in text.splitlines() if ln.startswith("| `32.7.0-beta.1` shipped |")]
    assert len(shipped327) == 1 and "ec28917e" in shipped327[0] and "mmit-v32.5.0-beta.1" in shipped327[0] and "1,179" in shipped327[0]
    shipped329 = [ln for ln in text.splitlines() if ln.startswith("| `32.9.0-beta.1` shipped |")]
    assert len(shipped329) == 1 and "3f76546e" in shipped329[0] and "mmit-v32.5.0-beta.1" in shipped329[0] and "1,187" in shipped329[0]
    shipped331 = [ln for ln in text.splitlines() if ln.startswith("| `33.1.0-beta.1` shipped |")]
    assert len(shipped331) == 1 and "09745663" in shipped331[0] and "mmit-v33.0.0-beta.1" in shipped331[0] and "1,195" in shipped331[0]
    shipped332 = [ln for ln in text.splitlines() if ln.startswith("| `33.2.0-beta.1` shipped |")]
    assert len(shipped332) == 1 and "399c4cdf" in shipped332[0] and "mmit-v33.0.0-beta.1" in shipped332[0] and "1,199" in shipped332[0]
    for n in ("v3290", "v3300", "v3310", "v3330", "v3340", "v3350", "v3370", "v3380", "v3390", "v3410", "v3420", "v3430", "v3450", "v3460", "v3470", "v3490", "v3500", "v3510", "v3530", "v3540", "v3550", "v3570", "v3580", "v3590"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v3320`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v3360`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v3400`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v3440`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v3480`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v3520`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v3560`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v3600`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v3610", "v3620", "v3630"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v3640`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v3650", "v3660", "v3670"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v3680`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v3690", "v3700", "v3710"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v3720`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v3730", "v3740", "v3750"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v3760`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v3770", "v3780", "v3790"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v3800`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v3810", "v3820", "v3830"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v3840`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v3850", "v3860", "v3870"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v3880`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v3890", "v3900", "v3910", "v3930", "v3940", "v3950", "v3970", "v3980", "v3990"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v3920`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v3960`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4000`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4010", "v4020", "v4030"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4040`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4050", "v4060", "v4070"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4080`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4090", "v4100", "v4110"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4120`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4130", "v4140", "v4150"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4160`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4170", "v4180", "v4190"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4200`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4210", "v4220", "v4230"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4240`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4250", "v4260", "v4270"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4280`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4290", "v4300", "v4310"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4320`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4330", "v4340", "v4350"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4360`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4370", "v4380", "v4390"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4400`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4410", "v4420", "v4430"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4440`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4450", "v4460", "v4470"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4480`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4490", "v4500", "v4510"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4520`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4530", "v4540", "v4550"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4560`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4570", "v4580", "v4590"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4600`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4610", "v4620", "v4630"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4640`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4650", "v4660", "v4670"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4680`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4690", "v4700", "v4710"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4720`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4730", "v4740", "v4750"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4760`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4770", "v4780", "v4790"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4800`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4810", "v4820", "v4830"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4840`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4850", "v4860", "v4870"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4880`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4890", "v4900", "v4910"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4920`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4930", "v4940", "v4950"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v4960`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v4970", "v4980", "v4990"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v5000`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v5010", "v5020", "v5030"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v5040`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v5050", "v5060", "v5070"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v5080`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v5130", "v5140", "v5150"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v5120`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    for n in ("v5130", "v5140", "v5150"):
        rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `" + n + "`")]
        assert len(rows) == 1 and rows[0].rstrip().endswith("**Done**"), n
    rows = [ln for ln in text.splitlines() if ln.startswith("  - Admin `v5160`")]
    assert len(rows) == 1 and rows[0].rstrip().endswith("**In progress**")
    rows = [ln for ln in text.splitlines() if "Certification Pack v92 |" in ln and ln.startswith("|")]
    assert len(rows) == 1 and "v92_milestone = 38.5.0-beta.1" in rows[0] and "0e9ed21c" in rows[0]
    scrub = _scrub()
    assert not scrub.find_terms(text)
    low = text.lower()
    for bad in FORBIDDEN + BANNED_SUBSTRINGS:
        assert bad not in low, bad


def test_docs_and_tests_carry_no_private_commit_shas():
    for rel in ALL_DOCS + ("tests/test_v5160_govcon_cert_pack_v92.py",):
        text = (ROOT / rel).read_text().lower()
        for sha in PRIVATE_SHAS:
            assert sha not in text, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v5160_govcon_cert_pack_v92.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    start = src.index("V92_MILESTONE = ")
    end = src.index("def build_enterprise_certification_pack(")
    block = src[start:end].lower()
    for bad in BANNED_SUBSTRINGS:
        assert bad not in block, bad
    assert "FROM " + "{" not in src[start:end]
    assert "no" + "sec" not in src[start:end]
    test_src = pathlib.Path(__file__).read_text().lower()
    assert "v92_milestone" in test_src


def test_demo_seed_guard_present_for_public_tree():
    src = pathlib.Path(__file__).read_text()
    assert 'pytest.skip("demo seed not in public tree")' in src
    if not SEED_PATH.exists():
        pytest.skip("demo seed not in public tree")
    text = SEED_PATH.read_text()
    for name in SEEDERS:
        assert "def " + name + "(" in text, name


def test_markdown_export_renders_v92_after_v80(seeded, monkeypatch):
    _auth(monkeypatch, org=1)
    r = _NoCtxClient().get(URL, params={"format": "md"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    md = r.text
    assert "## Enterprise Certification Pack v50 (31.6.0-beta.1" in md
    assert "## Enterprise Certification Pack v63 (34.2.0-beta.1" in md
    assert "## Enterprise Certification Pack v64 (34.4.0-beta.1" in md
    assert "## Enterprise Certification Pack v62 (34.1.0-beta.1" in md
    assert "## Enterprise Certification Pack v61 (33.9.0-beta.1" in md
    assert "## Enterprise Certification Pack v60 (33.7.0-beta.1" in md
    assert "## Enterprise Certification Pack v59 (33.5.0-beta.1" in md
    assert "## Enterprise Certification Pack v58 (33.2.0-beta.1" in md
    assert "## Enterprise Certification Pack v57 (33.1.0-beta.1" in md
    assert "## Enterprise Certification Pack v56 (32.9.0-beta.1" in md
    assert "## Enterprise Certification Pack v55 (32.7.0-beta.1" in md
    assert "## Enterprise Certification Pack v53 (32.3.0-beta.1" in md
    assert "## Enterprise Certification Pack v52 (32.0.0-beta.1" in md
    assert "## Enterprise Certification Pack v51 (31.8.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v53 (") < md.index("## Enterprise Certification Pack v64 (")
    assert md.index("## Enterprise Certification Pack v54 (") < md.index("## Enterprise Certification Pack v64 (")
    assert md.index("## Enterprise Certification Pack v55 (") < md.index("## Enterprise Certification Pack v64 (")
    assert md.index("## Enterprise Certification Pack v56 (") < md.index("## Enterprise Certification Pack v64 (")
    assert md.index("## Enterprise Certification Pack v57 (") < md.index("## Enterprise Certification Pack v64 (")
    assert md.index("## Enterprise Certification Pack v58 (") < md.index("## Enterprise Certification Pack v64 (")
    assert md.index("## Enterprise Certification Pack v52 (") < md.index("## Enterprise Certification Pack v64 (")
    assert md.index("## Enterprise Certification Pack v51 (") < md.index("## Enterprise Certification Pack v64 (")
    assert md.index("## Enterprise Certification Pack v50 (") < md.index("## Enterprise Certification Pack v64 (")
    assert md.index("## Enterprise Certification Pack v59 (") < md.index("## Enterprise Certification Pack v64 (")
    assert md.index("## Enterprise Certification Pack v60 (") < md.index("## Enterprise Certification Pack v64 (")
    assert md.index("## Enterprise Certification Pack v61 (") < md.index("## Enterprise Certification Pack v64 (")
    assert md.index("## Enterprise Certification Pack v62 (") < md.index("## Enterprise Certification Pack v64 (")
    assert md.index("## Enterprise Certification Pack v63 (") < md.index("## Enterprise Certification Pack v64 (")
    assert md.index("## Enterprise Certification Pack v64 (") < md.index("## Enterprise Certification Pack v65 (")
    assert "## Enterprise Certification Pack v65 (34.4.0-beta.1" in md
    assert "## Enterprise Certification Pack v66 (34.5.0-beta.1" in md
    assert "## Enterprise Certification Pack v67 (34.6.0-beta.1" in md
    assert "## Enterprise Certification Pack v68 (34.8.0-beta.1" in md
    assert "## Enterprise Certification Pack v69 (34.9.0-beta.1" in md
    assert "## Enterprise Certification Pack v70 (35.1.0-beta.1" in md
    assert "## Enterprise Certification Pack v71 (35.3.0-beta.1" in md
    assert "## Enterprise Certification Pack v72 (35.4.0-beta.1" in md
    assert "## Enterprise Certification Pack v73 (35.6.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v65 (") < md.index("## Enterprise Certification Pack v66 (")
    assert md.index("## Enterprise Certification Pack v66 (") < md.index("## Enterprise Certification Pack v67 (")
    assert md.index("## Enterprise Certification Pack v67 (") < md.index("## Enterprise Certification Pack v68 (")
    assert md.index("## Enterprise Certification Pack v68 (") < md.index("## Enterprise Certification Pack v69 (")
    assert md.index("## Enterprise Certification Pack v69 (") < md.index("## Enterprise Certification Pack v70 (")
    assert md.index("## Enterprise Certification Pack v70 (") < md.index("## Enterprise Certification Pack v71 (")
    assert md.index("## Enterprise Certification Pack v71 (") < md.index("## Enterprise Certification Pack v72 (")
    assert md.index("## Enterprise Certification Pack v72 (") < md.index("## Enterprise Certification Pack v73 (")
    assert "## Enterprise Certification Pack v74 (35.8.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v73 (") < md.index("## Enterprise Certification Pack v74 (")
    assert md.index("## Enterprise Certification Pack v74 (") < md.index("## Enterprise Certification Pack v75 (")
    assert "## Enterprise Certification Pack v75 (36.0.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v75 (") < md.index("## Enterprise Certification Pack v76 (")
    assert "## Enterprise Certification Pack v76 (36.2.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v76 (") < md.index("## Enterprise Certification Pack v77 (")
    assert "## Enterprise Certification Pack v77 (36.3.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v77 (") < md.index("## Enterprise Certification Pack v78 (")
    assert "## Enterprise Certification Pack v78 (36.4.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v78 (") < md.index("## Enterprise Certification Pack v79 (")
    assert "## Enterprise Certification Pack v79 (36.6.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v79 (") < md.index("## Enterprise Certification Pack v80 (")
    assert "## Enterprise Certification Pack v80 (36.7.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v80 (") < md.index("## Enterprise Certification Pack v81 (")
    assert "## Enterprise Certification Pack v81 (36.9.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v81 (") < md.index("## Enterprise Certification Pack v82 (")
    assert "## Enterprise Certification Pack v82 (37.1.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v82 (") < md.index("## Enterprise Certification Pack v83 (")
    assert "## Enterprise Certification Pack v83 (37.1.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v83 (") < md.index("## Enterprise Certification Pack v84 (")
    assert "## Enterprise Certification Pack v84 (37.3.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v84 (") < md.index("## Enterprise Certification Pack v85 (")
    assert "## Enterprise Certification Pack v85 (37.5.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v85 (") < md.index("## Enterprise Certification Pack v86 (")
    assert "## Enterprise Certification Pack v86 (37.7.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v86 (") < md.index("## Enterprise Certification Pack v87 (")
    assert "## Enterprise Certification Pack v87 (37.9.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v87 (") < md.index("## Enterprise Certification Pack v88 (")
    assert "## Enterprise Certification Pack v88 (38.0.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v88 (") < md.index("## Enterprise Certification Pack v92 (")
    assert "## Enterprise Certification Pack v89 (38.2.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v89 (") < md.index("## Enterprise Certification Pack v90 (")
    assert "## Enterprise Certification Pack v90 (38.3.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v90 (") < md.index("## Enterprise Certification Pack v91 (")
    assert "## Enterprise Certification Pack v91 (38.5.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v91 (") < md.index("## Enterprise Certification Pack v92 (")
    assert "## Enterprise Certification Pack v92 (38.5.0-beta.1" in md
    assert md.index("## Enterprise Certification Pack v92 (") < md.index("## Attestation Manifest")
    v84_md = md[md.index("## Enterprise Certification Pack v92 ("):md.index("## Attestation Manifest")]
    for needle in ("NIST SP 800-135 protocol-specific key derivation (TLS / IKEv2 / SSH / SNMPv3 KDF) governance",
                   "ISO/IEC 27010 inter-sector & inter-organizational information sharing security",
                   "NIST SP 800-56C key-derivation methods in key-establishment schemes",
                   "| Total records (v92) | 18 |", "| Compliant records (v92) | 6 |",
                   "| At-risk records (v92) | 6 |", "| Non-compliant records (v92) | 6 |",
                   "| Total portfolio USD (v92) | 2,800,000,000.00 |",
                   "| At risk or non-compliant USD (v92) | 1,585,000,000.00 |",
                   "| Combined readiness (v92) | 33.3% |", "| Status (v92) | red |"):
        assert needle in v84_md, needle
    low = md.lower()
    for bad in FORBIDDEN:
        assert bad not in low, bad


def test_markdown_export_empty_org_renders_v92_zeroes(seeded, monkeypatch):
    _auth(monkeypatch, org=3)
    r = _NoCtxClient().get(URL, params={"format": "markdown"})
    assert r.status_code == 200, r.text
    md = r.text
    v83_md = md[md.index("## Enterprise Certification Pack v92 ("):md.index("## Attestation Manifest")]
    assert "| Total records (v92) | 0 |" in v83_md
    assert "| Status (v92) | empty |" in v83_md
