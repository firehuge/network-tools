"""Tests for E-02: Market and Competitor Intelligence (USAspending / SAM.gov / Recompete Radar)."""
import csv
import datetime as dt
import io
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import re
import time

TMP = tempfile.mkdtemp(prefix="mmit_e02_")
os.environ["DATA_DIR"] = TMP
os.environ["ITOPS_DB"] = os.path.join(TMP, "itops.db")
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"
os.environ.pop("SAMGOV_API_KEY", None)

import httpx
from fastapi.testclient import TestClient

from app import db, main
from app.p4 import apiq, bdcapture, init13 as _init13, intel, tenancy as ten

db.init()
_init13()


def ok(msg):
    print("PASS", msg)


def _seed_users():
    db.ex("INSERT OR IGNORE INTO orgs(id, name, parent_id, ts) VALUES(1, 'Org Alpha', NULL, ?)", (db.now(),))
    db.ex("INSERT OR IGNORE INTO orgs(id, name, parent_id, ts) VALUES(2, 'Org Beta', NULL, ?)", (db.now(),))
    pw = db.hashpw("TestPass!2026#Secure")
    for uname, groups, is_adm, org_id, is_cust in [
        ("bd_user", "BD", 0, 1, False),
        ("prop_user", "Proposal", 0, 1, False),
        ("contracts_user", "Contracts", 0, 1, False),
        ("cust_user", "", 0, 1, True),
        ("admin_user", "Admin", 1, 1, False),
    ]:
        db.ex(
            "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, active, platform_admin) VALUES(?,?,?,?,?,1,?)",
            (uname, pw, uname, f"{uname}@example.com", groups, is_adm),
        )
        role = "member" if is_cust else "admin"
        db.ex("INSERT OR REPLACE INTO org_members(org_id, username, role) VALUES(?,?,?)", (org_id, uname, role))


def _login(client: TestClient, username: str) -> str:
    r = client.get("/login")
    assert r.status_code == 200
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', r.text) or re.search(r'value="([^"]+)"[^>]*name="csrf_token"', r.text)
    csrf = m.group(1) if m else ""
    r2 = client.post(
        "/login",
        data={"username": username, "password": "TestPass!2026#Secure", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert r2.status_code in (302, 303), (username, r2.status_code, r2.text[:200])
    r3 = client.get("/intel/recompetes")
    m2 = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', r3.text) or re.search(r'value="([^"]+)"[^>]*name="csrf_token"', r3.text)
    return m2.group(1) if m2 else csrf


def _make_api_token(org_id: int, scopes: list[str], client_id: str) -> str:
    sc = " ".join(scopes)
    db.ex(
        "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
        (org_id, client_id, client_id, db.hashpw("client-secret-test"), sc, "admin_user", db.now()),
    )
    raw_tok = apiq.PAT_PREFIX + f"{client_id}-{org_id}-token-test"
    db.ex(
        """INSERT INTO api_tokens(token_hash, client_id, org_id, scopes, exp, kind, name, created_by, created, use_count, revoked)
           VALUES(?,?,?,?,?,?,?,?,?,0,0)""",
        (apiq._hash(raw_tok), client_id, org_id, sc, time.time() + 3600, "pat", client_id, "admin_user", db.now()),
    )
    return raw_tok


try:
    _seed_users()
    client = TestClient(main.app)

    # ---------------------------------------------------------------- 1. 20-award fixture + recompete horizon + NAICS filter
    today = dt.date.today()
    fixture_awards = []
    # 6 awards ending within 24 months (months: 2, 5, 9, 14, 19, 22)
    within_offsets = [60, 150, 270, 420, 570, 660]
    for i, days in enumerate(within_offsets, start=1):
        end_d = (today + dt.timedelta(days=days)).isoformat()
        fixture_awards.append({
            "Award ID": f"AWD-RC-{i:02d}",
            "piid": f"W911NF-21-C-{i:04d}",
            "Awarding Agency": "Department of Defense" if i % 2 == 1 else "General Services Administration",
            "agency_code": "DOD" if i % 2 == 1 else "GSA",
            "Recipient UEI": f"UEI0000000{i:02d}",
            "Recipient Name": f"=HYPERLINK(\"http://evil\",\"Incumbent {i}\")" if i == 1 else f"Incumbent Corp {i}",
            "NAICS Code": "541512" if i <= 3 else "541519",
            "PSC Code": "D302",
            "set_aside": "SDVOSB" if i % 2 == 1 else "8(a)",
            "Award Amount": 1_000_000 * i,
            "potential_value": 2_500_000 * i,
            "Start Date": (today - dt.timedelta(days=730)).isoformat(),
            "End Date": end_d,
            "potential_end": end_d,
            "Description": f"Cybersecurity operations support #{i}",
        })
    # 10 awards ending > 24 months out (30..60 months)
    for i in range(7, 17):
        end_d = (today + dt.timedelta(days=900 + i * 60)).isoformat()
        fixture_awards.append({
            "Award ID": f"AWD-FAR-{i:02d}",
            "piid": f"GS-35F-{i:04d}",
            "Awarding Agency": "Department of Homeland Security",
            "agency_code": "DHS",
            "Recipient UEI": f"UEI9999999{i:02d}",
            "Recipient Name": f"Long Term Vendor {i}",
            "NAICS Code": "541512",
            "PSC Code": "D399",
            "Award Amount": 500_000,
            "potential_value": 1_500_000,
            "Start Date": (today - dt.timedelta(days=365)).isoformat(),
            "End Date": end_d,
            "potential_end": end_d,
            "Description": f"Long term contract #{i}",
        })
    # 4 expired awards (ended > 30 days ago)
    for i in range(17, 21):
        end_d = (today - dt.timedelta(days=90 + i * 10)).isoformat()
        fixture_awards.append({
            "Award ID": f"AWD-OLD-{i:02d}",
            "piid": f"FA8773-18-C-{i:04d}",
            "Awarding Agency": "Department of Defense",
            "agency_code": "DOD",
            "Recipient UEI": f"UEI8888888{i:02d}",
            "Recipient Name": f"Past Vendor {i}",
            "NAICS Code": "541512",
            "PSC Code": "D302",
            "Award Amount": 250_000,
            "potential_value": 500_000,
            "Start Date": (today - dt.timedelta(days=1800)).isoformat(),
            "End Date": end_d,
            "potential_end": end_d,
            "Description": f"Expired contract #{i}",
        })

    assert len(fixture_awards) == 20
    parsed_json, bad_json, sha_json = intel.parse_awards_payload(json.dumps({"results": fixture_awards}), source="usaspending")
    assert len(parsed_json) == 20 and len(bad_json) == 0 and len(sha_json) == 64

    # ---------------------------------------------------------------- 2. Bulk CSV import produces identical rows as API JSON path
    buf = io.StringIO()
    cols = [
        "award_id", "piid", "awarding_agency_name", "agency_code", "recipient_uei", "recipient_name",
        "naics_code", "product_or_service_code", "type_of_set_aside", "total_obligated_amount",
        "potential_total_value_of_award", "period_of_performance_start_date",
        "period_of_performance_current_end_date", "period_of_performance_potential_end_date", "award_description",
    ]
    from app import csvsafe as _cs
    _orig = csv.writer
    csv.writer = _cs._orig_writer
    w = csv.DictWriter(buf, fieldnames=cols)
    w.writeheader()
    for r in fixture_awards:
        w.writerow({
            "award_id": r["Award ID"],
            "piid": r["piid"],
            "awarding_agency_name": r["Awarding Agency"],
            "agency_code": r["agency_code"],
            "recipient_uei": r["Recipient UEI"],
            "recipient_name": r["Recipient Name"],
            "naics_code": r["NAICS Code"],
            "product_or_service_code": r["PSC Code"],
            "type_of_set_aside": r.get("set_aside", ""),
            "total_obligated_amount": r["Award Amount"],
            "potential_total_value_of_award": r["potential_value"],
            "period_of_performance_start_date": r["Start Date"],
            "period_of_performance_current_end_date": r["End Date"],
            "period_of_performance_potential_end_date": r["potential_end"],
            "award_description": r["Description"],
        })
    csv.writer = _orig
    parsed_csv, bad_csv, _ = intel.parse_awards_payload(buf.getvalue(), source="usaspending")
    assert len(parsed_csv) == 20 and len(bad_csv) == 0
    assert parsed_csv == parsed_json, "CSV import and API JSON parser must produce identical normalized rows"
    ok("bulk CSV import produces identical normalized rows to API JSON path")

    n_up = intel.upsert_awards(1, parsed_json, sha256=sha_json, actor="test", source="usaspending")
    assert n_up == 20
    recompetes = intel.list_awards({1}, recompetes_only=True, horizon_months=24, ref_date=today)
    assert len(recompetes) == 6, f"expected 6 recompetes, got {len(recompetes)}"
    assert [r["award_id"] for r in recompetes] == [f"AWD-RC-0{i}" for i in range(1, 7)]
    naics_filtered = intel.list_awards({1}, naics="541512", recompetes_only=True, horizon_months=24, ref_date=today)
    assert len(naics_filtered) == 3
    ok("20-award fixture: 6 recompetes within 24m sorted soonest-first + NAICS filter")

    # ---------------------------------------------------------------- 3. SSRF guard checks
    for bad_url in [
        "http://api.usaspending.gov/api/v2/search/spending_by_award/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/api",
        "http://172.16.0.1/api",
        "https://evil.example.com/api",
    ]:
        try:
            intel.validate_outbound_url(bad_url, "https://api.usaspending.gov")
            raise AssertionError(f"SSRF guard failed to block {bad_url}")
        except ValueError:
            pass
    assert intel.validate_outbound_url("https://api.usaspending.gov/api/v2/search/spending_by_award/", "https://api.usaspending.gov")
    assert intel.validate_outbound_url("http://192.0.2.11:8080/api/v2/search/spending_by_award/", "http://192.0.2.11:8080")
    ok("SSRF / scheme / host allowlist guard blocks private IPs, metadata, HTTP prod, and unknown hosts")

    # ---------------------------------------------------------------- 4. Web UI, Create Watch opportunity + Capture incumbent panel + CSV formula safety
    bd_client = TestClient(main.app)
    csrf_bd = _login(bd_client, "bd_user")

    r_page = bd_client.get("/intel/recompetes")
    assert r_page.status_code == 200
    assert "AWD-RC-01" in r_page.text or "W911NF-21-C-0001" in r_page.text
    assert "SAM.gov API key not configured" in r_page.text

    # No SAM key: entity page disables check button with clear reason
    r_ent_nokey = bd_client.get("/intel/entity/UEI000000001")
    assert r_ent_nokey.status_code == 200
    assert "disabled" in r_ent_nokey.text.lower()
    assert "SAM.gov API key not configured" in r_ent_nokey.text
    ok("no SAM key: entity check button disabled with reason while USAspending/recompetes work")

    # Formula-safe CSV export
    r_csv = bd_client.get("/intel/recompetes/export.csv")
    assert r_csv.status_code == 200
    assert "'=HYPERLINK(" in r_csv.text, "Formula injection must be neutralized with leading apostrophe"
    ok("CSV export neutralizes spreadsheet formula injection via app.csvsafe")

    # Create Watch opportunity from award #1
    aw1 = db.q("SELECT id FROM intel_awards WHERE org_id=1 AND award_id='AWD-RC-01'", one=True)
    r_watch = bd_client.post(f"/intel/awards/{aw1['id']}/create-watch", data={"csrf_token": csrf_bd}, follow_redirects=False)
    assert r_watch.status_code == 303
    opp = db.q("SELECT * FROM bd_opps WHERE incumbent_award_id=?", (aw1["id"],), one=True)
    assert opp is not None
    assert opp["stage"] == "Watch"
    assert opp["incumbent_uei"] == "UEI000000001"
    assert float(opp["est_value"]) == 2_500_000.0
    # Verify Capture tab shows Incumbent intelligence panel
    r_cap = bd_client.get(f"/proposals/{opp['id']}/capture")
    assert r_cap.status_code == 200
    assert "Incumbent intelligence" in r_cap.text
    assert "W911NF-21-C-0001" in r_cap.text
    ok("Create Watch opportunity pre-fills incumbent_uei, incumbent_award_id, est_value + renders Capture incumbent panel")

    # Agency page renders 5-FY spend + top incumbents + pipeline
    r_ag = bd_client.get("/intel/agency/DOD")
    assert r_ag.status_code == 200
    assert "5-FY Spend by NAICS" in r_ag.text
    assert "541512" in r_ag.text
    ok("Agency Intelligence page (/intel/agency/DOD) renders 5-FY spend, incumbents, and pipeline")

    # ---------------------------------------------------------------- 5. Mocked SAM.gov Entity + Exclusion + 7-day cache + k_subs badge
    sam_calls = []

    def sam_handler(request: httpx.Request) -> httpx.Response:
        sam_calls.append(str(request.url))
        if "/entity-information/v3/entities" in request.url.path:
            return httpx.Response(200, json={
                "entityData": [{
                    "entityRegistration": {
                        "legalBusinessName": "Flagged Teaming Partner LLC",
                        "cageCode": "9Z8Y7",
                        "registrationStatus": "Active",
                        "registrationExpirationDate": "2027-09-30",
                    },
                    "coreData": {"businessTypes": {"sbaBusinessTypeList": [{"sbaBusinessTypeDesc": "SDVOSB"}]}},
                    "assertions": {"goodsAndServices": {"naicsList": [{"naicsCode": "541512"}]}},
                }]
            })
        if "/entity-information/v4/exclusions" in request.url.path:
            return httpx.Response(200, json={
                "results": [{"exclusionType": "Ineligible (Proceedings Pending)", "excludingAgencyName": "DOD"}]
            })
        return httpx.Response(404)

    os.environ["MMIT_SAM_BASE"] = "http://192.0.2.10:8080"
    os.environ["SAMGOV_API_KEY"] = "test-sam-key-never-logged"
    intel._HTTP_TRANSPORT = httpx.MockTransport(sam_handler)
    try:
        res1 = intel.lookup_sam_entity_and_exclusions(1, "UEI000000001", actor="bd_user")
        assert res1["ok"] and not res1["cached"]
        assert res1["entity"]["exclusion_flag"] == 1
        assert res1["entity"]["cage"] == "9Z8Y7"
        assert len(sam_calls) == 2

        # Second call within 7 days makes NO outbound call
        res2 = intel.lookup_sam_entity_and_exclusions(1, "UEI000000001", actor="bd_user")
        assert res2["ok"] and res2["cached"]
        assert len(sam_calls) == 2, f"Expected 0 new HTTP calls on cache hit, got {len(sam_calls)}"

        # Add a subcontracting row in k_subs and confirm red exclusion badge on entity page
        db.ex("INSERT INTO fin_customer_contracts(id, org_id, name, status) VALUES(501, 1, 'DOD Cyber Prime', 'Active')")
        db.ex("INSERT INTO k_subs(contract_id, sub_uei, sub_name, value, sb_type, status) VALUES(501, 'UEI000000001', 'Flagged Teaming Partner LLC', 500000, 'SDVOSB', 'Active')")
        r_ent_excl = bd_client.get("/intel/entity/UEI000000001")
        assert r_ent_excl.status_code == 200
        assert "Active Exclusion Found (Advisory)" in r_ent_excl.text
        assert "Excluded" in r_ent_excl.text
        assert "test-sam-key-never-logged" not in r_ent_excl.text
    finally:
        intel._HTTP_TRANSPORT = None
        os.environ.pop("SAMGOV_API_KEY", None)
        os.environ.pop("MMIT_SAM_BASE", None)
    ok("SAM.gov Entity + Exclusion lookup cached 7 days (0 calls on 2nd lookup) + red badge on entity & teaming row")

    # ---------------------------------------------------------------- 6. Mocked USAspending empty page -> 500 back-off, prior data kept, stale banner
    usa_calls = []

    def usa_handler(request: httpx.Request) -> httpx.Response:
        usa_calls.append(len(usa_calls) + 1)
        if len(usa_calls) == 1:
            return httpx.Response(200, json={"results": []})
        return httpx.Response(500, text="Internal Server Error")

    os.environ["MMIT_USASPENDING_BASE"] = "http://192.0.2.11:8080"
    intel._HTTP_TRANSPORT = httpx.MockTransport(usa_handler)
    try:
        r_empty = intel.fetch_usaspending_awards(1, naics="541512", actor="bd_user")
        assert r_empty["ok"] and r_empty["imported"] == 0
        r_err = intel.fetch_usaspending_awards(1, naics="541512", actor="bd_user")
        assert not r_err["ok"] and "500" in r_err["error"]
        # Prior 20 awards must still be intact
        cnt_after = db.q("SELECT COUNT(*) n FROM intel_awards WHERE org_id=1", one=True)["n"]
        assert cnt_after == 20
        r_stale = bd_client.get("/intel/recompetes")
        assert r_stale.status_code == 200
        assert "Data feed warning (stale data shown)" in r_stale.text
    finally:
        intel._HTTP_TRANSPORT = None
        os.environ.pop("MMIT_USASPENDING_BASE", None)
    ok("USAspending empty page + 500: back-off, error recorded, prior 20 rows kept, stale banner rendered")

    # ---------------------------------------------------------------- 7. RBAC & CSRF checks
    prop_client = TestClient(main.app)
    csrf_prop = _login(prop_client, "prop_user")
    assert prop_client.get("/intel/recompetes").status_code == 200
    assert prop_client.post("/intel/watch", data={"kind": "agency", "ref": "DOD", "csrf_token": csrf_prop}).status_code == 403

    cust_client = TestClient(main.app)
    _login(cust_client, "cust_user")
    assert cust_client.get("/intel/recompetes").status_code == 403
    assert cust_client.get("/intel/entity/UEI000000001").status_code == 403

    # Missing CSRF token rejected
    assert bd_client.post("/intel/watch", data={"kind": "agency", "ref": "GSA"}).status_code == 403
    ok("RBAC (Customer 403, Proposal read-only 403 on write) and CSRF enforcement pass")

    # ---------------------------------------------------------------- 8. REST API v1: scopes, pagination, Idempotency-Key, tenant isolation
    tok_a_rw = _make_api_token(1, ["intel:read", "intel:write"], "cli-a")
    tok_a_ro = _make_api_token(1, ["intel:read"], "cli-a-ro")
    tok_b_ro = _make_api_token(2, ["intel:read"], "cli-b")

    h_a_rw = {"Authorization": f"Bearer {tok_a_rw}"}
    h_a_ro = {"Authorization": f"Bearer {tok_a_ro}"}
    h_b_ro = {"Authorization": f"Bearer {tok_b_ro}"}

    # List awards & recompetes with pagination
    r_api_aw = client.get("/api/v1/intel/awards?limit=5", headers=h_a_ro)
    assert r_api_aw.status_code == 200
    body_aw = r_api_aw.json()
    assert len(body_aw["items"]) == 5 and body_aw["total"] == 20

    r_api_rc = client.get("/api/v1/intel/recompetes?horizon_months=24", headers=h_a_ro)
    assert r_api_rc.status_code == 200
    assert r_api_rc.json()["total"] == 6

    # Entity API
    r_api_ent = client.get("/api/v1/intel/entities/UEI000000001", headers=h_a_ro)
    assert r_api_ent.status_code == 200
    assert r_api_ent.json()["exclusion_flag"] is True

    # Scope enforcement: read-only token cannot POST
    r_403 = client.post(
        "/api/v1/intel/watch",
        headers={**h_a_ro, "Idempotency-Key": "watch-key-0001"},
        json={"kind": "agency", "ref": "DOD"},
    )
    assert r_403.status_code == 403

    # Idempotency-Key on POST /api/v1/intel/watch
    r_w1 = client.post(
        "/api/v1/intel/watch",
        headers={**h_a_rw, "Idempotency-Key": "watch-key-0002"},
        json={"kind": "competitor", "ref": "UEI000000001", "label": "Flagged Corp"},
    )
    assert r_w1.status_code == 201
    r_w2 = client.post(
        "/api/v1/intel/watch",
        headers={**h_a_rw, "Idempotency-Key": "watch-key-0002"},
        json={"kind": "competitor", "ref": "UEI000000001", "label": "Flagged Corp"},
    )
    assert r_w2.status_code == 201
    assert r_w2.headers.get("Idempotent-Replayed") == "true"

    # Idempotency-Key on POST /api/v1/intel/awards/import
    r_imp = client.post(
        "/api/v1/intel/awards/import",
        headers={**h_a_rw, "Idempotency-Key": "import-key-0001"},
        json={"source": "import", "awards": [{"award_id": "API-AWD-1", "agency_code": "NASA", "obligated": 123456}]},
    )
    assert r_imp.status_code == 201 and r_imp.json()["imported"] == 1

    # Strict multi-tenant isolation: Org B cannot see Org A's awards, watch, or entities!
    assert client.get("/api/v1/intel/awards", headers=h_b_ro).json()["total"] == 0
    assert client.get("/api/v1/intel/watch", headers=h_b_ro).json()["total"] == 0
    assert client.get("/api/v1/intel/entities/UEI000000001", headers=h_b_ro).status_code == 404
    ok("API v1 endpoints, scopes, pagination, Idempotency-Key, and Org A/B tenant isolation pass")

    # ---------------------------------------------------------------- 9. Optional live USAspending.gov public API smoke check
    try:
        live_res = intel.fetch_usaspending_awards(2, naics="541512", limit=1, actor="live_smoke")
        if live_res.get("ok"):
            ok(f"live USAspending.gov smoke check succeeded (imported={live_res['imported']})")
        else:
            print(f"SKIP live USAspending.gov smoke check ({live_res.get('error')})")
    except Exception as exc:
        print(f"SKIP live USAspending.gov smoke check ({exc})")

    print("ALL E-02 TESTS PASS")
finally:
    shutil.rmtree(TMP, ignore_errors=True)
