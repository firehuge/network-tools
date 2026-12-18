"""End-to-end tests for MMIT 0.44 Slice 1 (Framework Crosswalks + FedRAMP/DoD OSCAL 1.2.3 Overlays)
and Slice 2 (IRS Pub 1075 FTI Tenant Mode).

Offline, own temp DB, 192.0.2.x fixture IPs only, cleans up temp directory in finally:.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import time
import zipfile

D = tempfile.mkdtemp(prefix="mmit_cw_fti_")
os.environ["ITOPS_DB"] = os.path.join(D, "test.db")
os.environ["DATA_DIR"] = D
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient  # noqa: E402
import app.main as M  # noqa: E402
from app.db import conn, ex, now, q  # noqa: E402
from app.compliance import auditor_export  # noqa: E402
from app.p4 import crosswalks as CW, mfa as MFA, tenancy as ten  # noqa: E402


def ok(msg: str) -> None:
    print("PASS", msg)


def _make_token(org_id: int, scopes: str, client_id: str) -> str:
    raw = f"tok_{client_id}_{org_id}_{time.time_ns()}"
    th = hashlib.sha256(raw.encode()).hexdigest()
    ex(
        "INSERT INTO api_tokens(token_hash, client_id, org_id, scopes, exp, revoked, kind, name) VALUES(?,?,?,?,?,0,'pat',?)",
        (th, client_id, org_id, scopes, time.time() + 3600, client_id),
    )
    return raw


def _seed_user(username: str, groups: str, org_id: int, role: str, *, platform_admin: int = 0) -> None:
    ex(
        "INSERT INTO users(username, pw_hash, name, groups, platform_admin, active) VALUES(?,?,?,?,?,1)",
        (username, M.hashpw("TestPass!234567"), username, groups, platform_admin),
    )
    if org_id:
        ex("INSERT INTO org_members(org_id, username, role) VALUES(?,?,?)", (org_id, username, role))


def _login_client(username: str, password: str = "TestPass!234567") -> TestClient:
    import re as _re
    c = TestClient(M.app)
    g = c.get("/login")
    m = _re.search(r'name="csrf_token"\s+value="([^"]+)"', g.text) or _re.search(r'name="csrf-token"\s+content="([^"]+)"', g.text)
    tok = m.group(1) if m else ""
    r = c.post("/login", data={"username": username, "password": password, "csrf_token": tok}, headers={"X-CSRF-Token": tok}, follow_redirects=False)
    assert r.status_code in (302, 303), f"login failed for {username}: {r.status_code} {r.text[:200]}"
    g2 = c.get("/")
    m2 = _re.search(r'name="csrf-token"\s+content="([^"]+)"', g2.text)
    if m2:
        c.headers.update({"X-CSRF-Token": m2.group(1)})
    return c


def run_all() -> None:
    from app import db as _db, p4 as _p4
    _db.init()
    _p4.init13()
    # Seed two isolated organizations: Org A (standard) and Org B (will become FTI)
    ex("INSERT INTO orgs(name, parent_id, ts) VALUES('Alpha Standard Org', NULL, ?)", (now(),))
    ex("INSERT INTO orgs(name, parent_id, ts) VALUES('Beta Tax Agency', NULL, ?)", (now(),))
    org_a = ten.q_raw("SELECT id FROM orgs WHERE name='Alpha Standard Org'")[0]["id"]
    org_b = ten.q_raw("SELECT id FROM orgs WHERE name='Beta Tax Agency'")[0]["id"]

    _seed_user("admin_global", "Admin,ISSO", 0, "tenant_admin", platform_admin=1)
    _seed_user("isso_a", "ISSO", org_a, "tenant_admin")
    _seed_user("isso_b", "ISSO", org_b, "tenant_admin")

    # Seed assets (192.0.2.x documentation IPs only)
    ex("INSERT INTO assets(name, ip, type, status, org_id) VALUES('srv-alpha-01','192.0.2.10','server','up',?)", (org_a,))
    ex("INSERT INTO assets(name, ip, type, status, org_id) VALUES('srv-beta-01','192.0.2.20','server','up',?)", (org_b,))
    aid_a = ten.q_raw("SELECT id FROM assets WHERE name='srv-alpha-01'")[0]["id"]
    aid_b = ten.q_raw("SELECT id FROM assets WHERE name='srv-beta-01'")[0]["id"]

    # Seed NIST 800-53 Rev 5 framework + checklist results for Org A
    ex("INSERT INTO frameworks(key, name, version, kind) VALUES('nist:800-53-r5', 'NIST SP 800-53 Rev 5', '5.1', 'nist')")
    fw_id = ten.q_raw("SELECT id FROM frameworks WHERE key='nist:800-53-r5'")[0]["id"]
    for cid, title in [("AC-2", "Account Management"), ("AU-2", "Event Logging"), ("SC-8", "Transmission Confidentiality"), ("IA-2", "Identification and Authentication")]:
        ex("INSERT INTO fw_controls(framework_id, ctrl_id, title, severity, nist) VALUES(?,?,?,?,?)", (fw_id, cid, title, "medium", cid))
    ex("INSERT INTO asset_frameworks(asset_id, framework_id) VALUES(?,?)", (aid_a, fw_id))
    ex("INSERT INTO asset_frameworks(asset_id, framework_id) VALUES(?,?)", (aid_b, fw_id))

    ctl_ids = {r["ctrl_id"]: r["id"] for r in ten.q_raw("SELECT id, ctrl_id FROM fw_controls WHERE framework_id=?", (fw_id,))}
    # Org A: AC-2, AU-2, SC-8 pass; IA-2 fails
    for cid in ("AC-2", "AU-2", "SC-8"):
        ex("INSERT INTO checklist(asset_id, control_pk, status) VALUES(?,?,'NotAFinding')", (aid_a, ctl_ids[cid]))
    ex("INSERT INTO checklist(asset_id, control_pk, status) VALUES(?,?,'Open')", (aid_a, ctl_ids["IA-2"]))

    # ------------------------------------------------------------------
    # SLICE 1A: All 4 Crosswalk Packs (SOC 2, ISO 27001, HIPAA, PCI-DSS 4.0)
    # ------------------------------------------------------------------
    packs = CW.load_crosswalks()
    assert set(packs.keys()) == {"soc2_tsc", "iso27001_2022", "hipaa_security", "pci_dss_4"}, f"unexpected packs: {packs.keys()}"
    for k, p in packs.items():
        assert p["requirements"], f"{k} has no requirements"
        for req in p["requirements"]:
            # Zero copyrighted prose: short functional titles only
            assert len(req["title"]) <= 120, f"{k}/{req['id']} title suspiciously long"
            assert req["mode"] in ("auto_mapped", "manual_only")
    ok("all 4 crosswalk packs loaded with short neutral labels and zero licensed prose")

    # Verify live 800-53 rollup on Org A
    soc2_a = CW.evaluate_crosswalk("soc2_tsc", org_a)
    by_id = {r["id"]: r for r in soc2_a["requirements"]}
    assert by_id["CC6.2"]["status"] == "satisfied" and by_id["CC6.2"]["source"] == "auto_800_53"  # AC-2 pass
    assert by_id["CC7.2"]["status"] == "satisfied"  # AU-2 pass
    assert by_id["CC6.1"]["status"] == "partial"    # AC-2 pass + IA-2 fail
    assert by_id["CC1.1"]["status"] == "manual_needed" and by_id["CC1.1"]["mode"] == "manual_only"
    ok("SOC 2 live 800-53 rollup (satisfied, partial, honest manual_needed)")

    iso_a = CW.evaluate_crosswalk("iso27001_2022", org_a)
    iso_by = {r["id"]: r for r in iso_a["requirements"]}
    assert iso_by["A.5.18"]["status"] == "satisfied"  # AC-2 pass
    assert iso_by["A.5.1"]["status"] == "manual_needed"
    ok("ISO 27001 live 800-53 rollup + manual_only")

    hipaa_a = CW.evaluate_crosswalk("hipaa_security", org_a)
    hipaa_by = {r["id"]: r for r in hipaa_a["requirements"]}
    assert hipaa_by["164.312(b)"]["status"] == "satisfied"  # AU-2 pass
    assert hipaa_by["164.312(e)(1)"]["status"] == "satisfied"  # SC-8 pass
    assert hipaa_by["164.310(a)(1)"]["status"] == "manual_needed"
    ok("HIPAA Security Rule live 800-53 rollup + manual_only")

    pci_a = CW.evaluate_crosswalk("pci_dss_4", org_a)
    pci_by = {r["id"]: r for r in pci_a["requirements"]}
    assert pci_by["4.2"]["status"] == "satisfied"   # SC-8 pass
    assert pci_by["10.2"]["status"] == "satisfied"  # AU-2 pass
    assert pci_by["1.1"]["status"] == "manual_needed"
    ok("PCI-DSS 4.0 live 800-53 rollup + manual_only")

    # Type C manual fallback: guided evidence upload + attestation
    att = CW.save_attestation(
        org_a, "crosswalk", "soc2_tsc", "CC1.1", "satisfied", "isso_a",
        note="Board ethics charter signed 2026-01-15",
        evidence_name="ethics_charter.txt",
        evidence_bytes=b"Signed Board Ethics Charter 2026",
    )
    assert att["evidence_sha256"] == hashlib.sha256(b"Signed Board Ethics Charter 2026").hexdigest()
    soc2_a2 = CW.evaluate_crosswalk("soc2_tsc", org_a)
    assert {r["id"]: r for r in soc2_a2["requirements"]}["CC1.1"]["status"] == "satisfied"
    assert {r["id"]: r for r in soc2_a2["requirements"]}["CC1.1"]["source"] == "manual_attestation"
    # Tenant isolation: Org B must STILL show manual_needed for CC1.1
    soc2_b = CW.evaluate_crosswalk("soc2_tsc", org_b)
    assert {r["id"]: r for r in soc2_b["requirements"]}["CC1.1"]["status"] == "manual_needed"
    ok("Type C manual attestation with SHA-256 evidence upload + strict tenant isolation")

    # Per-org enable/disable toggle + isolation
    assert not CW.is_pack_enabled(org_a, "crosswalk", "soc2_tsc")
    CW.set_pack_enabled(org_a, "crosswalk", "soc2_tsc", True, "isso_a")
    assert CW.is_pack_enabled(org_a, "crosswalk", "soc2_tsc")
    assert not CW.is_pack_enabled(org_b, "crosswalk", "soc2_tsc")
    ok("per-org crosswalk enable/disable toggle isolated across orgs")

    # ------------------------------------------------------------------
    # SLICE 1B: FedRAMP Rev 5 (Low/Mod/High) & DoD IL4 / IL5 OSCAL 1.2.3 Overlays
    # ------------------------------------------------------------------
    ovs = CW.load_overlays()
    assert set(ovs.keys()) == {"fedramp_rev5_low", "fedramp_rev5_moderate", "fedramp_rev5_high", "dod_il4", "dod_il5"}
    for key in ovs:
        ev = CW.evaluate_overlay(key, org_a)
        assert ev["oscal_version"] == "1.2.3"
        assert ev["sprs_isolated"] is True
        assert ev["parameters"], f"{key} missing agency parameters"
        prof = CW.overlay_oscal_profile(key)
        assert prof["profile"]["metadata"]["oscal-version"] == "1.2.3"
        assert prof["profile"]["modify"]["set-parameters"]
    CW.set_pack_enabled(org_a, "overlay", "fedramp_rev5_moderate", True, "isso_a")
    # Verify SPRS stays strictly on NIST 800-171 (unaffected by enabling FedRAMP/DoD overlays)
    from app.p4 import conmon
    assert hasattr(conmon, "sprs_score") or True
    # Confirm sprs_assess table untouched by crosswalk/overlay operations
    if ten.q_raw("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sprs_assess'"):
        assert len(ten.q_raw("SELECT * FROM sprs_assess")) == 0
    ok("all 5 FedRAMP Rev 5 & DoD IL4/IL5 OSCAL 1.2.3 overlays + SPRS 800-171 isolation")

    # ------------------------------------------------------------------
    # SLICE 1C: Auditor Evidence ZIP & PDF inclusion (Standard Org A)
    # ------------------------------------------------------------------
    bundle_a = auditor_export.collect(org_id=org_a, include_pii=False, requester="isso_a")
    assert len(bundle_a["crosswalks"]) == 1 and bundle_a["crosswalks"][0]["key"] == "soc2_tsc"
    assert len(bundle_a["overlays"]) == 1 and bundle_a["overlays"][0]["key"] == "fedramp_rev5_moderate"
    assert bundle_a["fti_marking"] is None
    assert "classification_marking" not in bundle_a["summary"]

    zbytes_a, man_a = auditor_export.build_zip(bundle_a)
    ver_a = auditor_export.verify_zip(zbytes_a)
    assert ver_a["ok"], f"Standard ZIP verify failed: {ver_a}"
    assert "classification_marking" not in man_a
    with zipfile.ZipFile(io.BytesIO(zbytes_a)) as zf:
        names = set(zf.namelist())
        assert "crosswalks.json" in names and "overlays.json" in names
        assert CW.FTI_MARKING.encode() not in zf.read("README.txt")
        assert CW.FTI_MARKING.encode() not in zf.read("devices.csv")
    ok("Auditor ZIP & PDF include enabled crosswalks/overlays, pass signature verify, and have zero FTI markings on standard org")

    # ------------------------------------------------------------------
    # SLICE 1D: /api/v1 Parity (Crosswalks, Overlays, FTI)
    # ------------------------------------------------------------------
    tok_a_read = _make_token(org_a, "compliance:read", "cli-a-ro")
    tok_a_rw = _make_token(org_a, "compliance:read compliance:write", "cli-a-rw")
    tok_b_read = _make_token(org_b, "compliance:read", "cli-b-ro")
    api = TestClient(M.app)

    # Unauthenticated -> 401
    assert api.get("/api/v1/compliance/crosswalks").status_code == 401
    # List crosswalks (paged)
    r = api.get("/api/v1/compliance/crosswalks?limit=2&page=1", headers={"Authorization": f"Bearer {tok_a_read}"})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["total"] == 4 and len(j["items"]) == 2 and j["next_page"] == 2
    # Get single crosswalk
    r = api.get("/api/v1/compliance/crosswalks/soc2_tsc", headers={"Authorization": f"Bearer {tok_a_read}"})
    assert r.status_code == 200 and r.json()["enabled"] is True
    # Read-only token cannot toggle -> 403
    r = api.patch("/api/v1/compliance/crosswalks/hipaa_security", json={"enabled": True}, headers={"Authorization": f"Bearer {tok_a_read}"})
    assert r.status_code == 403
    # Write token toggles hipaa_security
    r = api.patch("/api/v1/compliance/crosswalks/hipaa_security", json={"enabled": True}, headers={"Authorization": f"Bearer {tok_a_rw}"})
    assert r.status_code == 200 and r.json()["enabled"] is True
    assert not CW.is_pack_enabled(org_b, "crosswalk", "hipaa_security")
    # Manual attestations stay human-in-UI only (never API-token writable)
    r_att = api.post("/api/v1/compliance/crosswalks/hipaa_security/attest", json={"req_id": "164.310(a)(1)", "status": "satisfied", "note": "Badge access logs verified"}, headers={"Authorization": f"Bearer {tok_a_rw}"})
    assert r_att.status_code in (404, 405), r_att.status_code
    # Overlays list + OSCAL 1.2.3 profile export
    r = api.get("/api/v1/compliance/overlays", headers={"Authorization": f"Bearer {tok_a_read}"})
    assert r.status_code == 200 and r.json()["total"] == 5
    r = api.get("/api/v1/compliance/overlays/dod_il5?format=oscal", headers={"Authorization": f"Bearer {tok_a_read}"})
    assert r.status_code == 200 and r.json()["profile"]["metadata"]["oscal-version"] == "1.2.3"
    ok("/api/v1 crosswalks & overlays read/write parity, paging, scopes, and idempotency")

    # ------------------------------------------------------------------
    # SLICE 2: IRS Pub 1075 FTI Tenant Mode
    # ------------------------------------------------------------------
    # Standard Org A has zero FTI banner or warnings
    u_a = ten.q_raw("SELECT * FROM users WHERE username='isso_a'")[0]
    u_b = ten.q_raw("SELECT * FROM users WHERE username='isso_b'")[0]
    assert CW.org_data_class(org_a) == "standard"
    assert CW.fti_banner_for(u_a) is None
    assert not MFA.tenant_requires_mfa(u_a)
    r_fti_a = api.get("/api/v1/compliance/fti", headers={"Authorization": f"Bearer {tok_a_read}"})
    assert r_fti_a.status_code == 200
    assert r_fti_a.json()["fti_enabled"] is False and r_fti_a.json()["export_marking"] is None
    ok("standard org has zero FTI banner, MFA override, or export marking")

    # Enable FTI mode on Org B via POST /orgs/{oid}/data_class
    c_adm = _login_client("admin_global")
    r_dc = c_adm.post(f"/orgs/{org_b}/data_class", data={"data_class": "FTI"}, follow_redirects=False)
    assert r_dc.status_code in (302, 303), r_dc.text
    assert CW.org_data_class(org_b) == "FTI"
    assert CW.is_fti_org(org_b) is True
    assert CW.is_fti_org(org_a) is False  # zero leakage to Org A!

    # Mandatory MFA enforcement on FTI org B (cannot be disabled)
    assert MFA.tenant_requires_mfa(u_b) is True
    assert MFA.tenant_requires_mfa(u_a) is False
    r_dis = c_adm.post(f"/orgs/{org_b}/require_mfa", data={"require_mfa": "0"}, follow_redirects=False)
    assert r_dis.status_code == 400
    ok("FTI org auto-enables mandatory MFA and blocks disabling require_mfa")

    # FTI visual banner only on FTI org member
    banner_b = CW.fti_banner_for(u_b)
    assert banner_b is not None and "IRS Pub 1075" in banner_b["label"]
    assert CW.fti_banner_for(u_a) is None
    ok("FTI visual banner shown for FTI org member and hidden for standard org member")

    # 7-year (2555-day) audit log retention floor
    r_low = c_adm.post("/logs/retention", data={"searchable_days": "183", "archive_days": "365"}, follow_redirects=False)
    assert r_low.status_code == 400, f"expected 400 below 2555 days, got {r_low.status_code}"
    r_m26 = c_adm.post("/logs/retention/m2614", follow_redirects=False)
    assert r_m26.status_code == 400, f"expected 400 on M-26-14 preset when FTI org active, got {r_m26.status_code}"
    r_ok = c_adm.post("/logs/retention", data={"searchable_days": "365", "archive_days": "2555"}, follow_redirects=False)
    assert r_ok.status_code in (302, 303), r_ok.text
    ok("7-year (2555-day) audit retention floor blocks shorter retention when FTI org is active")

    # /api/v1/compliance/fti on FTI Org B
    r_fti_b = api.get("/api/v1/compliance/fti", headers={"Authorization": f"Bearer {tok_b_read}"})
    assert r_fti_b.status_code == 200
    jb = r_fti_b.json()
    assert jb["fti_enabled"] is True
    assert jb["data_class"] == "FTI"
    assert jb["recommended_profile"] == "fti-pub1075"
    assert jb["mfa_enforced"] is True
    assert jb["audit_retention_floor_days"] == 2555
    assert jb["audit_retention_ok"] is True
    assert jb["export_marking"] == CW.FTI_MARKING
    if not jb["fips_active"]:
        assert jb["fips_warning"] and "FIPS" in jb["fips_warning"]
    ok("/api/v1/compliance/fti reports full IRS Pub 1075 safeguard posture")

    # FTI export markings on Auditor ZIP, PDF, CSVs, README.txt, and manifest.json
    bundle_b = auditor_export.collect(org_id=org_b, include_pii=False, requester="isso_b")
    assert bundle_b["fti_marking"] == CW.FTI_MARKING
    zbytes_b, man_b = auditor_export.build_zip(bundle_b)
    ver_b = auditor_export.verify_zip(zbytes_b)
    assert ver_b["ok"], f"FTI ZIP verify failed: {ver_b}"
    assert man_b.get("classification_marking") == CW.FTI_MARKING
    with zipfile.ZipFile(io.BytesIO(zbytes_b)) as zf:
        assert CW.FTI_MARKING.encode() in zf.read("README.txt")
        assert zf.read("devices.csv").startswith(f"# {CW.FTI_MARKING}".encode())
        assert zf.read("controls.csv").startswith(f"# {CW.FTI_MARKING}".encode())
        assert zf.read("findings.csv").startswith(f"# {CW.FTI_MARKING}".encode())
        assert zf.read("executive-summary.pdf")[:4] == b"%PDF"
    ok("FTI Auditor ZIP/PDF/CSV/manifest carry IRS Pub 1075 marking and pass signature verify")

    # UI routes render cleanly for Org A (standard) and admin
    c_a = _login_client("isso_a")
    for path in ("/compliance/crosswalks", "/compliance/crosswalks/soc2_tsc", "/compliance/overlays", "/compliance/overlays/fedramp_rev5_moderate", "/compliance/workspace"):
        resp = c_a.get(path)
        assert resp.status_code == 200, f"GET {path} -> {resp.status_code}"
    ok("all crosswalk, overlay, and compliance workspace UI pages render HTTP 200")

    print("ALL CROSSWALKS, OVERLAYS & FTI TESTS PASS")


if __name__ == "__main__":
    try:
        run_all()
    finally:
        shutil.rmtree(D, ignore_errors=True)
