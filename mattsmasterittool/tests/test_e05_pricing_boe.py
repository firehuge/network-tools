"""Comprehensive test suite for E-05 (Labor Pricing, BOE, GSA CALC+ Benchmarks & Teaming Agreements).

Covers all 7 specification acceptance tests plus multi-tenant isolation, formula-safe exports,
FAR 52.219-14 50% prime workshare checks, and /api/v1/ scope parity.
Uses fictional fixtures and RFC 5737 documentation addresses only (zero live outbound HTTP).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
from decimal import Decimal

import openpyxl
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


@pytest.fixture(scope="module")
def app_env():
    tmpdir = tempfile.mkdtemp(prefix="mmit_e05_pricing_")
    os.environ["ITOPS_DB"] = os.path.join(tmpdir, "test.db")
    os.environ["DATA_DIR"] = tmpdir
    for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
        os.environ[k] = "0"

    import app.db as db
    import app.main as main_mod
    from fastapi.testclient import TestClient
    import app.p4 as p4
    from app.p4 import milestones, pricing

    db.init()
    p4.init13()
    milestones.migrate()

    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name, ts) VALUES(1, 'Example Prime LLC', '2026-01-01')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name, ts) VALUES(2, 'Second Tenant Corp', '2026-01-01')")

    pw = "StrongPass!2026#Test"
    pw_hash = main_mod.hashpw(pw)
    users_spec = [
        ("price_lead", "Pricing", 0, 1),
        ("price_and_exec", "Pricing,Executive", 0, 1),
        ("exec_approver", "Executive", 0, 1),
        ("bd_user", "BD", 0, 1),
        ("prop_user", "Proposal", 0, 1),
        ("contracts_user", "Contracts", 0, 1),
        ("cust_user", "Customer", 0, 1),
        ("org2_pricer", "Pricing", 0, 2),
    ]
    with db.conn() as c:
        for uname, grps, is_pa, oid in users_spec:
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, groups, platform_admin, active) VALUES(?,?,?,?,1)",
                (uname, pw_hash, grps, is_pa),
            )
            c.execute(
                "INSERT OR REPLACE INTO org_members(username, org_id, role) VALUES(?,?,?)",
                (uname, oid, "operator"),
            )

        cur = c.execute(
            """INSERT INTO bd_opps(org_id, number, name, customer_name, stage, est_value, owner, due_ts, response_due, created)
               VALUES(1, 'OPP-2026-505', 'Enterprise Cyber Operations Support', 'Example Federal Agency',
                      'Active Proposal', 1500000, 'bd_user', '2027-02-01', '2027-02-01T17:00:00Z', '2026-12-15')"""
        )
        opp_id = int(cur.lastrowid)

        # PTW range from E-01 capture plan
        c.execute(
            """INSERT INTO bd_capture_plan(opp_id, ptw_low, ptw_high, updated_by, ts)
               VALUES(?, 100000.0, 500000.0, 'bd_user', '2026-12-15')""",
            (opp_id,),
        )
        # Hardware BOM line from bd_pricing that rolls into Materials
        c.execute(
            """INSERT INTO bd_pricing(opp_id, category, description, part_no, qty, unit_cost, markup_pct, source)
               VALUES(?, 'Hardware', 'Example Edge Firewall Appliance', 'FW-EX-440', 2, 1000.0, 10.0, 'manual')""",
            (opp_id,),
        )
        # Seed an excluded partner in E-02 intel_entities for Org 1
        c.execute(
            """INSERT INTO intel_entities(org_id, uei, legal_name, registration_status, exclusion_flag, exclusion_detail, exclusion_checked_ts, source, fetched_ts)
               VALUES(1, 'EXCL99998888', 'Debarred Example Sub LLC', 'Inactive', 1, 'Active SAM.gov Debarment', '2026-12-19T12:00:00Z', 'import', '2026-12-19T12:00:00Z')"""
        )

    for k, v in (("banner_enabled", "0"), ("banner_after_enabled", "0")):
        db.ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))

    def _make_token(client_id: str, org_id: int, scopes: str) -> str:
        raw_tok = f"tok_{client_id}_{org_id}_e05"
        thash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
        with db.conn() as c:
            c.execute(
                "INSERT OR REPLACE INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts, disabled) VALUES(?,?,?,?,?,?,?,0)",
                (org_id, client_id, client_id, thash, scopes, "price_lead", "2026-12-15"),
            )
            c.execute(
                "INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
                (thash, client_id, org_id, scopes, 4102444800.0),
            )
        return raw_tok

    tok_org1_full = _make_token("e05_org1_full", 1, "pricing:read pricing:rates pricing:write")
    tok_org1_totals = _make_token("e05_org1_totals", 1, "pricing:read")
    tok_org2_full = _make_token("e05_org2_full", 2, "pricing:read pricing:rates pricing:write")

    def login(username: str, password: str = pw) -> TestClient:
        cl = TestClient(main_mod.app)
        r0 = cl.get("/login")
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', r0.text) or re.search(
            r'name="csrf-token"\s+content="([^"]+)"', r0.text
        )
        tok = m.group(1) if m else ""
        r = cl.post("/login", data={"username": username, "password": password, "csrf_token": tok}, follow_redirects=False)
        assert r.status_code in (302, 303), f"login failed for {username}: {r.status_code}"
        r1 = cl.get("/about")
        m2 = re.search(r'name="csrf-token"\s+content="([^"]+)"', r1.text)
        if m2:
            cl.headers["X-CSRF-Token"] = m2.group(1)
        elif tok:
            cl.headers["X-CSRF-Token"] = tok
        return cl

    yield {
        "db": db,
        "main": main_mod,
        "pricing": pricing,
        "milestones": milestones,
        "opp_id": opp_id,
        "pw": pw,
        "login": login,
        "tok_org1_full": tok_org1_full,
        "tok_org1_totals": tok_org1_totals,
        "tok_org2_full": tok_org2_full,
    }

    shutil.rmtree(tmpdir, ignore_errors=True)


def test_acceptance_1_exact_decimal_loaded_rate(app_env):
    """AT-1: Loaded rate for direct 50.00 with 30/20/10/8 % = 50 * 1.3 * 1.2 * 1.1 * 1.08 = 92.66."""
    prc = app_env["pricing"]
    res = prc.compute_loaded_rate(
        direct_rate=Decimal("50.00"),
        fringe_pct=Decimal("30"),
        overhead_pct=Decimal("20"),
        ga_pct=Decimal("10"),
        fee_pct=Decimal("8"),
        escalation_pct=Decimal("3"),
        option_index=0,
    )
    assert res["loaded_rate"] == Decimal("92.66")
    assert res["wrap_multiplier"] == Decimal("1.8533")
    # Offsite overhead pool resolution
    rs = {"overhead_pct": "20.00", "overhead_pools_json": json.dumps({"onsite": "20.00", "offsite": "12.00"})}
    assert prc.get_pool_overhead(rs, "onsite") == Decimal("20.00")
    assert prc.get_pool_overhead(rs, "offsite") == Decimal("12.00")


def test_acceptance_2_multi_year_escalation(app_env):
    """AT-2: Escalation 3% gives option 1 = base * 1.03, option 2 = base * 1.0609."""
    prc = app_env["pricing"]
    assert prc.escalation_factor(Decimal("3"), 0) == Decimal("1")
    assert prc.escalation_factor(Decimal("3"), 1) == Decimal("1.03")
    assert prc.escalation_factor(Decimal("3"), 2) == Decimal("1.0609")

    base = prc.compute_loaded_rate(Decimal("50.00"), Decimal("30"), Decimal("20"), Decimal("10"), Decimal("8"), Decimal("3"), 0)["loaded_rate"]
    oy1 = prc.compute_loaded_rate(Decimal("50.00"), Decimal("30"), Decimal("20"), Decimal("10"), Decimal("8"), Decimal("3"), 1)["loaded_rate"]
    oy2 = prc.compute_loaded_rate(Decimal("50.00"), Decimal("30"), Decimal("20"), Decimal("10"), Decimal("8"), Decimal("3"), 2)["loaded_rate"]
    assert base == Decimal("92.66")
    # 50 * 1.85328 * 1.03 = 95.44392 -> 95.44; 50 * 1.85328 * 1.0609 = 98.3072376 -> 98.31
    assert oy1 == Decimal("95.44")
    assert oy2 == Decimal("98.31")


def test_acceptance_3_calc_benchmark_40_rates_and_ssrf(app_env):
    """AT-3: Mock CALC+ at http://192.0.2.12:8080 with 40 rates: median accurate, >P75 flagged; SSRF & default-off enforced."""
    prc = app_env["pricing"]
    # 40 deterministic rates: 101.00, 102.00, ..., 140.00
    forty_rates = [{"current_price": f"{100 + i}.00"} for i in range(1, 41)]
    seen_urls = []

    def fake_http_get(url: str, timeout: float):
        seen_urls.append(url)
        assert url.startswith("http://192.0.2.12:8080/api/rates/")
        assert timeout <= 15.0
        return {"results": forty_rates}

    stats = prc.fetch_calc_benchmark(
        "Cloud Security Engineer",
        education="Bachelors",
        min_years=5,
        base_url="http://192.0.2.12:8080/api/rates/",
        http_get=fake_http_get,
    )
    assert len(seen_urls) == 1
    assert stats["count"] == 40
    assert stats["min"] == "101.00"
    assert stats["max"] == "140.00"
    # Median of 101..140 is (120 + 121)/2 = 120.50
    assert stats["median"] == "120.50"
    # P75 linear interpolation on 40 items: index 0.75 * 39 = 29.25 -> 130 + 0.25 = 130.25
    assert stats["p75"] == "130.25"
    assert prc.is_above_p75(Decimal("130.25"), stats) is False
    assert prc.is_above_p75(Decimal("130.26"), stats) is True
    assert prc.is_above_p75(Decimal("150.00"), stats) is True

    # Outbound CALC+ is OFF by default without stub
    with pytest.raises(Exception) as exc_off:
        prc.fetch_calc_benchmark("Cloud Security Engineer", base_url="http://192.0.2.12:8080/api/rates/")
    assert getattr(exc_off.value, "status_code", None) == 409

    # SSRF validation blocks loopback, metadata, and RFC1918
    for bad_url in (
        "http://127.0.0.1:8080/rates",
        "http://localhost:8080/rates",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "file:///etc/passwd",
    ):
        with pytest.raises(ValueError):
            prc.validate_outbound_url(bad_url)


def test_acceptance_4_5_7_web_pricing_rbac_approval_and_xlsx_tieout(app_env):
    """AT-4, AT-5, AT-7: Full Pricing workflow, BD totals-only & 403 on rates, pricer separation of duties, XLSX tie-out."""
    db = app_env["db"]
    opp_id = app_env["opp_id"]
    pw = app_env["pw"]

    pricer = app_env["login"]("price_lead")
    pricer_exec = app_env["login"]("price_and_exec")
    exec_cl = app_env["login"]("exec_approver")
    bd_cl = app_env["login"]("bd_user")
    prop_cl = app_env["login"]("prop_user")
    cust_cl = app_env["login"]("cust_user")

    # 1. Create FY27 provisional rate set (30/20/10/8, 3% esc)
    r = pricer.post(
        "/pricing/rates",
        data={
            "name": "FY27 provisional",
            "pool": "onsite",
            "fringe_pct": "30.00",
            "overhead_pct": "20.00",
            "offsite_overhead_pct": "12.00",
            "ga_pct": "10.00",
            "fee_pct": "8.00",
            "escalation_pct": "3.00",
            "effective_from": "2026-10-01",
        },
        follow_redirects=False,
    )
    assert r.status_code in (302, 303)
    rs = db.q("SELECT * FROM price_rates WHERE org_id=1 ORDER BY id DESC LIMIT 1", one=True)
    assert rs and rs["name"] == "FY27 provisional"

    # 2. Create LCAT + benchmark
    r = pricer.post(
        "/pricing/lcats",
        data={
            "name": "Senior Security Architect",
            "description": "Zero-trust architecture lead",
            "min_years": "8",
            "education": "Bachelors",
            "direct_rate_low": "50.00",
            "direct_rate_high": "75.00",
        },
        follow_redirects=False,
    )
    assert r.status_code in (302, 303)
    lc = db.q("SELECT * FROM price_lcats WHERE org_id=1 ORDER BY id DESC LIMIT 1", one=True)
    assert lc

    r = pricer.post(
        f"/pricing/lcats/{lc['id']}/benchmark",
        data={"mode": "manual", "rates_csv": "80, 85, 90, 95, 100, 105, 110, 115"},
        follow_redirects=False,
    )
    assert r.status_code in (302, 303)

    # 3. Configure price model on opportunity + add Base & OY1 labor lines + ODC (including formula-injection payload!)
    r = pricer.post(
        f"/proposals/{opp_id}/price/model",
        data={"name": "Final Bid Model", "contract_type": "T&M", "rate_set_id": str(rs["id"]), "option_years": "2"},
        follow_redirects=False,
    )
    assert r.status_code in (302, 303)

    r = pricer.post(
        f"/proposals/{opp_id}/price/labor",
        data={
            "clin": "0001",
            "wbs": "1.1",
            "lcat_id": str(lc["id"]),
            "pool": "onsite",
            "period": "Base",
            "hours": "1000",
            "direct_rate": "50.00",
            "boe_method": "Historical actuals",
            "boe_text": "=SUM(A1:A10) historical task order baseline",
            "source_ref": "TO-2025-01",
        },
        follow_redirects=False,
    )
    assert r.status_code in (302, 303)

    r = pricer.post(
        f"/proposals/{opp_id}/price/labor",
        data={
            "clin": "0001",
            "wbs": "1.1",
            "lcat_id": str(lc["id"]),
            "pool": "onsite",
            "period": "OY1",
            "hours": "1000",
            "direct_rate": "50.00",
            "boe_method": "Engineering estimate",
            "boe_text": "Option Year 1 sustainment",
        },
        follow_redirects=False,
    )
    assert r.status_code in (302, 303)

    r = pricer.post(
        f"/proposals/{opp_id}/price/odc",
        data={
            "clin": "0002",
            "kind": "Travel",
            "description": "+CMD|site travel",
            "period": "Base",
            "amount": "5000.00",
            "boe_text": "Quarterly site visits",
        },
        follow_redirects=False,
    )
    assert r.status_code in (302, 303)

    # Verify Pricing user sees rates, BOM rollup ($2,200 = 2 * 1000 * 1.10), and Within PTW
    # Base labor = 1000 * 92.66 = 92,660.00; Base ODC = 5000 + 2200 = 7,200.00 -> Base Total = 99,860.00
    # OY1 labor = 1000 * 95.44 = 95,440.00 -> Grand Total = 195,300.00 (Within PTW 100k-500k)
    r_p = pricer.get(f"/proposals/{opp_id}/price")
    assert r_p.status_code == 200
    assert "92.66" in r_p.text
    assert "95.44" in r_p.text
    assert "195300.00" in r_p.text
    assert "Within PTW" in r_p.text
    assert "Direct Rate" in r_p.text

    # AT-4: BD and Proposal see totals (200), NEVER see rates, and get 403 on /pricing/rates, /pricing/lcats, and rate exports
    for restricted_cl in (bd_cl, prop_cl):
        r_tot = restricted_cl.get(f"/proposals/{opp_id}/price")
        assert r_tot.status_code == 200
        assert "195300.00" in r_tot.text
        assert "Direct Rate" not in r_tot.text
        assert "Loaded Rate" not in r_tot.text
        assert "92.66" not in r_tot.text
        assert "FY27 provisional" not in r_tot.text
        assert restricted_cl.get("/pricing/rates").status_code == 403
        assert restricted_cl.get("/pricing/lcats").status_code == 403
        assert restricted_cl.get(f"/proposals/{opp_id}/price/export.xlsx").status_code == 403
        assert restricted_cl.get(f"/proposals/{opp_id}/price/export.csv").status_code == 403
        # BOE report (rate-free) IS allowed and never leaks rates
        r_boe = restricted_cl.get(f"/proposals/{opp_id}/price/boe.csv")
        assert r_boe.status_code == 200
        assert "Direct Rate" not in r_boe.text
        assert "Loaded Rate" not in r_boe.text
        assert "'=SUM(A1:A10)" in r_boe.text  # formula-injection neutralized!

    # Customer side gets 403 everywhere
    for path in ("/pricing/rates", "/pricing/lcats", f"/proposals/{opp_id}/price", "/teaming"):
        assert cust_cl.get(path).status_code == 403

    # AT-5: Pricer cannot approve their own price model (even if holding Executive role!)
    # Touch model as price_and_exec so priced_by = 'price_and_exec'
    r_pe = pricer_exec.post(
        f"/proposals/{opp_id}/price/odc",
        data={"clin": "0002", "kind": "License", "description": "Tooling", "period": "OY1", "amount": "1000.00"},
        follow_redirects=False,
    )
    assert r_pe.status_code in (302, 303)
    r_self = pricer_exec.post(
        f"/proposals/{opp_id}/price/approve",
        data={"password": pw, "comment": "Self approval attempt"},
        follow_redirects=False,
    )
    assert r_self.status_code == 403

    # Executive without password -> 400; with password -> 303 Approved + esign_id
    r_nopw = exec_cl.post(f"/proposals/{opp_id}/price/approve", data={"password": ""}, follow_redirects=False)
    assert r_nopw.status_code == 400
    r_ok = exec_cl.post(
        f"/proposals/{opp_id}/price/approve",
        data={"password": pw, "comment": "Executive final price approval"},
        follow_redirects=False,
    )
    assert r_ok.status_code in (302, 303)
    mod_row = db.q("SELECT status, approved_by, esign_id FROM price_models WHERE org_id=1 AND opp_id=?", (opp_id,), one=True)
    assert mod_row["status"] == "Approved"
    assert mod_row["approved_by"] == "exec_approver"
    assert mod_row["esign_id"] is not None

    # AT-7: XLSX price workbook ties out: sum of lines = total per period, and formula injection cells prefixed
    r_xlsx = pricer.get(f"/proposals/{opp_id}/price/export.xlsx")
    assert r_xlsx.status_code == 200
    wb = openpyxl.load_workbook(io.BytesIO(r_xlsx.content))
    assert set(wb.sheetnames) >= {"Summary", "Labor Grid", "ODCs & Materials", "BOE Report", "Teaming"}

    # Sum Labor Grid by period
    ws_lab = wb["Labor Grid"]
    labor_by_period: dict[str, Decimal] = {}
    for row in list(ws_lab.iter_rows(min_row=2, values_only=True)):
        period = str(row[3])
        ext = Decimal(str(row[8])).quantize(Decimal("0.01"))
        labor_by_period[period] = labor_by_period.get(period, Decimal("0.00")) + ext

    # Sum ODCs by period + verify formula neutralization
    ws_odc = wb["ODCs & Materials"]
    odc_by_period: dict[str, Decimal] = {}
    odc_descs = []
    for row in list(ws_odc.iter_rows(min_row=2, values_only=True)):
        odc_descs.append(str(row[2]))
        period = str(row[3])
        amt = Decimal(str(row[4])).quantize(Decimal("0.01"))
        odc_by_period[period] = odc_by_period.get(period, Decimal("0.00")) + amt
    assert any(d.startswith("'+CMD|") for d in odc_descs)

    # Tie out against Summary sheet
    ws_sum = wb["Summary"]
    sum_rows = list(ws_sum.iter_rows(values_only=True))
    hdr_idx = next(i for i, r in enumerate(sum_rows) if r and r[0] == "Period")
    grand_sum = Decimal("0.00")
    for row in sum_rows[hdr_idx + 1 :]:
        if not row or not row[0]:
            break
        if row[0] == "GRAND TOTAL":
            assert Decimal(str(row[4])).quantize(Decimal("0.01")) == grand_sum
            break
        p_key = str(row[0])
        expected_lab = labor_by_period.get(p_key, Decimal("0.00"))
        expected_odc = odc_by_period.get(p_key, Decimal("0.00"))
        assert Decimal(str(row[2])).quantize(Decimal("0.01")) == expected_lab
        assert Decimal(str(row[3])).quantize(Decimal("0.01")) == expected_odc
        assert Decimal(str(row[4])).quantize(Decimal("0.01")) == expected_lab + expected_odc
        grand_sum += expected_lab + expected_odc

    # Verify BOE sheet has NO rate headers
    boe_headers = [c.value for c in wb["BOE Report"][1]]
    assert "Direct Rate" not in boe_headers and "Loaded Rate" not in boe_headers


def test_acceptance_6_teaming_workshare_milestones_and_exclusion(app_env):
    """AT-6: NDA expiring in 30 days produces a milestone notice; excluded partner shows badge; LOS 50% check."""
    db = app_env["db"]
    milestones = app_env["milestones"]
    opp_id = app_env["opp_id"]
    contracts_cl = app_env["login"]("contracts_user")
    bd_cl = app_env["login"]("bd_user")

    # Contracts can access /teaming, but gets 403 on /pricing/rates
    assert contracts_cl.get("/pricing/rates").status_code == 403
    assert contracts_cl.get("/teaming").status_code == 200

    today = dt.date(2026, 12, 20)
    exp_30 = (today + dt.timedelta(days=30)).isoformat()

    # Create NDA expiring in 30 days with excluded partner UEI
    r1 = contracts_cl.post(
        "/teaming",
        data={
            "partner_name": "Debarred Example Sub LLC",
            "partner_uei": "EXCL99998888",
            "opp_id": str(opp_id),
            "kind": "NDA",
            "role": "Sub",
            "workshare_pct": "35.00",
            "sb_category": "Small Business",
            "exclusivity": "Exclusive",
            "signed_date": "2026-01-20",
            "expires": exp_30,
            "doc_ref": "NDA-2026-01.pdf",
            "status": "Active",
        },
        follow_redirects=False,
    )
    assert r1.status_code in (302, 303)

    # Verify exclusion badge appears on /teaming and LOS 50% is compliant (Prime 65% / Sub 35%)
    r_page = contracts_cl.get("/teaming")
    assert r_page.status_code == 200
    assert "Excluded" in r_page.text
    assert "Active SAM.gov Debarment" in r_page.text
    assert "Compliant" in r_page.text

    # Add second sub with 25% workshare (total sub = 60%, prime = 40% -> LOS non-compliant!)
    r2 = contracts_cl.post(
        "/teaming",
        data={
            "partner_name": "Example Cloud Partner Inc",
            "partner_uei": "GOOD11112222",
            "opp_id": str(opp_id),
            "kind": "Teaming agreement",
            "role": "Sub",
            "workshare_pct": "25.00",
            "sb_category": "SDVOSB",
            "status": "Active",
        },
        follow_redirects=False,
    )
    assert r2.status_code in (302, 303)
    r_page2 = contracts_cl.get("/teaming")
    assert "Below 50% Prime" in r_page2.text

    # BD can read /teaming, cannot write (403)
    assert bd_cl.get("/teaming").status_code == 200
    assert bd_cl.post("/teaming", data={"partner_name": "Blocked"}, follow_redirects=False).status_code == 403

    # Milestone expiry notice for the NDA expiring in 30 days
    created = milestones.collect(today=today)
    assert created >= 1
    notice = db.q(
        "SELECT * FROM ms_notices WHERE kind='teaming' AND org_id=1 AND due_date=? AND milestone='30'",
        (exp_30,),
        one=True,
    )
    assert notice is not None
    assert "Debarred Example Sub LLC" in notice["label"]


def test_multitenant_isolation_and_api_v1_parity(app_env):
    """Strict org_id isolation and /api/v1/ scope enforcement (pricing:read vs pricing:rates vs pricing:write)."""
    from fastapi.testclient import TestClient
    cl = TestClient(app_env["main"].app)
    opp_id = app_env["opp_id"]

    h1_full = {"Authorization": f"Bearer {app_env['tok_org1_full']}", "Idempotency-Key": "e05-k1"}
    h1_totals = {"Authorization": f"Bearer {app_env['tok_org1_totals']}"}
    h2_full = {"Authorization": f"Bearer {app_env['tok_org2_full']}", "Idempotency-Key": "e05-k2"}

    # Token with pricing:read ONLY gets 403 on /api/v1/pricing/rates and /api/v1/pricing/lcats
    assert cl.get("/api/v1/pricing/rates", headers=h1_totals).status_code == 403
    assert cl.get("/api/v1/pricing/lcats", headers=h1_totals).status_code == 403

    # Token with pricing:read gets totals only on /api/v1/proposals/{oid}/price (no direct_rate/loaded_rate)
    r_tot = cl.get(f"/api/v1/proposals/{opp_id}/price", headers=h1_totals)
    assert r_tot.status_code == 200
    body_tot = r_tot.json()
    assert body_tot["include_rates"] is False
    assert "rate_set" not in body_tot
    for ln in body_tot["labor"]:
        assert "direct_rate" not in ln and "loaded_rate" not in ln

    # Token with pricing:read + pricing:rates gets full rate details
    r_full = cl.get(f"/api/v1/proposals/{opp_id}/price", headers=h1_full)
    assert r_full.status_code == 200
    body_full = r_full.json()
    assert body_full["include_rates"] is True
    assert body_full["rate_set"]["name"] == "FY27 provisional"
    assert all("loaded_rate" in ln for ln in body_full["labor"])

    # Org 2 cannot see Org 1's rates, LCATs, or teaming records
    assert cl.get("/api/v1/pricing/rates", headers=h2_full).json()["count"] == 0
    assert cl.get("/api/v1/pricing/lcats", headers=h2_full).json()["count"] == 0
    assert cl.get("/api/v1/teaming", headers=h2_full).json()["count"] == 0

    # Org 1 /api/v1/teaming returns exclusion flag & workshare summary
    r_tm = cl.get("/api/v1/teaming", headers=h1_totals)
    assert r_tm.status_code == 200
    tm_data = r_tm.json()
    assert tm_data["count"] >= 2
    assert any(it["exclusion_flag"] is True for it in tm_data["items"])
    assert tm_data["summary"]["los_50_compliant"] is False

    # Create a rate set via API for Org 2 and verify Org 1 still doesn't see it
    r_cr = cl.post(
        "/api/v1/pricing/rates",
        headers=h2_full,
        json={"name": "Org2 FY27 Rates", "fringe_pct": "25.00", "overhead_pct": "15.00", "ga_pct": "8.00", "fee_pct": "7.00"},
    )
    assert r_cr.status_code == 201
    assert cl.get("/api/v1/pricing/rates", headers=h2_full).json()["count"] == 1
    org1_names = [x["name"] for x in cl.get("/api/v1/pricing/rates", headers=h1_full).json()["items"]]
    assert "Org2 FY27 Rates" not in org1_names


def test_calc_v3_ceilingrates_elasticsearch_payload():
    """GSA CALC+ v3 ceilingrates returns Elasticsearch hits.hits[]._source.current_price."""
    from app.p4 import pricing as prc
    assert prc.DEFAULT_CALC_URL.endswith("/api/ceilingrates/")
    captured = {}

    def _stub_get(url: str, timeout: float):
        captured["url"] = url
        return {
            "hits": {
                "hits": [
                    {"_source": {"labor_category": "Network Engineer", "current_price": 115.0}},
                    {"_source": {"labor_category": "Network Engineer Sr", "current_price": 145.0}},
                    {"_source": {"labor_category": "Network Architect", "current_price": 175.0}},
                ]
            }
        }

    stats = prc.fetch_calc_benchmark("Network Engineer", min_years=5, base_url="https://192.0.2.50/acquisition/calc/v3/api/ceilingrates/", http_get=_stub_get)
    assert "keyword=Network+Engineer" in captured["url"]
    assert stats["count"] == 3
    assert float(stats["median"]) == 145.0
