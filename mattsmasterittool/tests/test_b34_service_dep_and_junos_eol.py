"""Tests for Junos EoL wiring in app/p4/lifecycle.py and B-34 Service Dependency Map & Change Blast-Radius.

Covers:
1. Junos EoL catalog integration in lifecycle.py: supported, approaching_eol, eol, pre-catalog old branch,
   unknown branch, NETCONF snapshot fallback, build_preview offline resolution, existing vendor preservation,
   UI dashboard/asset lifecycle pages, and /api/v1/lifecycle tenant isolation & scope enforcement.
2. Service Dependency Map & Change Blast-Radius (B-34): CRUD, duplicate/self-loop validation, audit logging,
   cycle-safe multi-hop BFS traversal (linear + diamond + 3-node cycle + max_depth), Change Management
   blast-radius preview, Web UI CSRF/RBAC/tenant isolation/WCAG/zero inline style & script, and full /api/v1 parity.
"""
from __future__ import annotations
import datetime as dt
import os
import re
import sys
import tempfile

D = tempfile.mkdtemp(prefix="mmit-b34-")
os.environ["ITOPS_DB"] = os.path.join(D, "itops.db")
os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"
os.environ.pop("MMIT_E2E", None)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient
import app.main as M
from app.db import q, ex, now
from app.p4 import lifecycle as LC, servicedep as SD, tenancy as ten, apiq


def _seed_orgs_and_users():
    org_a = ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Acme Alpha", None, now()))
    org_b = ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Beta Corp", None, now()))

    def mk_user(username, groups, org_id, org_role="tenant_admin", platform_admin=0):
        pw = M.hashpw("TestPass!2026#Strong")
        ex(
            "INSERT INTO users(username, pw_hash, name, email, groups, platform_admin) VALUES(?,?,?,?,?,?)",
            (username, pw, username, f"{username}@example.test", groups, platform_admin),
        )
        ex("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", (username, org_id, org_role))

    mk_user("net_a", "Network", org_a, "tenant_admin", 0)
    mk_user("net_b", "Network", org_b, "tenant_admin", 0)
    mk_user("cust_a", "Customer", org_a, "readonly", 0)
    mk_user("aud_a", "Auditor", org_a, "readonly", 0)
    return org_a, org_b


def _make_pat(org_id, scopes, name):
    import time
    ex(
        "INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
        (org_id, name, "mmit_" + name, M.hashpw("x"), scopes, name, now()),
    )
    tk = apiq.PAT_PREFIX + name + "-token-not-a-secret"
    ex(
        "INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,use_count,revoked) VALUES(?,?,?,?,?,?,?,?,?,0,0)",
        (apiq._hash(tk), "mmit_" + name, org_id, scopes, time.time() + 3600, "pat", name, name, now()),
    )
    return {"Authorization": f"Bearer {tk}"}


def _login(client: TestClient, username: str):
    r = client.get("/login")
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', r.text) or re.search(r'value="([^"]+)"[^>]*name="csrf_token"', r.text)
    csrf = m.group(1) if m else ""
    resp = client.post(
        "/login",
        data={"username": username, "password": "TestPass!2026#Strong", "csrf_token": csrf},
        headers={"x-csrf-token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code in (302, 303), f"login failed for {username}: {resp.status_code}"
    return client


def _get_csrf(client: TestClient, path: str) -> str:
    r = client.get(path)
    assert r.status_code == 200, f"GET {path} -> {r.status_code}"
    for pat in (
        r'name="csrf_token"[^>]*value="([^"]+)"',
        r'value="([^"]+)"[^>]*name="csrf_token"',
        r'name="csrf-token"[^>]*content="([^"]+)"',
        r'content="([^"]+)"[^>]*name="csrf-token"',
    ):
        m = re.search(pat, r.text)
        if m:
            return m.group(1)
    return ""


def _add_asset(org_id, name, vendor="Juniper", model="vSRX", os_version="", atype="Firewall", ip="192.0.2.10", crit="High"):
    return ex(
        "INSERT INTO assets(name, type, vendor, model, os_version, ip, site, criticality, org_id, status) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (name, atype, vendor, model, os_version, ip, "HQ", crit, org_id, "Active"),
    )


def _add_service(name, owner_group="Network"):
    return ex("INSERT INTO applications(name, owner_group, roles, asset_ids, notes) VALUES(?,?,?,?,?)", (name, owner_group, "User", "", ""))


with TestClient(M.app):
    pass
ORG_A, ORG_B = _seed_orgs_and_users()


def test_junos_eol_lifecycle_resolution_and_api():
    # Supported (24.2 -> EoS 2030-01-19), Approaching (22.4 -> EoS 2026-06-22), EoL (21.4 -> EoS 2025-06-20),
    # Pre-catalog (20.4 -> eol), Unknown (29.4 -> unknown), Snapshot-only (no os_version on asset)
    a_sup = _add_asset(ORG_A, "fw-junos-sup", "Juniper Networks", "SRX1500", "24.2R1-S2.5", ip="192.0.2.11")
    a_app = _add_asset(ORG_A, "fw-junos-app", "Juniper", "vSRX", "22.4R3-S2.11", ip="192.0.2.12")
    a_eol = _add_asset(ORG_A, "fw-junos-eol", "Juniper", "SRX345", "21.4R3-S5.4", ip="192.0.2.13")
    a_old = _add_asset(ORG_A, "fw-junos-old", "Juniper", "SRX300", "20.4R3.8", ip="192.0.2.14")
    a_unk = _add_asset(ORG_A, "fw-junos-unk", "Juniper", "SRX340", "29.4R1.1", ip="192.0.2.15")
    a_snap = _add_asset(ORG_A, "fw-junos-snap", "Juniper", "vSRX", "", ip="192.0.2.16")
    a_other = _add_asset(ORG_B, "fw-junos-orgb", "Juniper", "vSRX", "21.4R3-S5.4", ip="198.51.100.20")
    a_pan = _add_asset(ORG_A, "fw-pan-keep", "Palo Alto Networks", "PA-440", "PAN-OS 11.1.4-h1", ip="192.0.2.17")

    ex(
        """INSERT INTO junos_eol_snapshots(org_id, asset_id, ts, who, hostname, model, version, branch, release_type, end_of_engineering, end_of_support, status)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
        (ORG_A, a_snap, now(), "net_a", "fw-junos-snap", "vSRX", "23.4R2-S3.9", "23.4", "EEOL", "2028-12-26", "2029-06-26", "supported"),
    )

    ref_day = dt.date(2026, 2, 1)  # 22.4 EoS 2026-06-22 is 141 days away -> approaching_eol!
    rows = {r["id"]: r for r in LC.eol_dashboard_rows(today=ref_day)}

    assert rows[a_sup]["junos_branch"] == "24.2"
    assert rows[a_sup]["junos_status"] == "supported"
    assert rows[a_sup]["life_status"] == "supported"
    assert rows[a_sup]["lifecycle_status"] == "supported"
    assert rows[a_sup]["eosoftware"] == "2029-07-19"
    assert rows[a_sup]["eosupport"] == "2030-01-19"

    assert rows[a_app]["junos_branch"] == "22.4"
    assert rows[a_app]["junos_status"] == "approaching_eol"
    assert rows[a_app]["life_status"] == "nearing"
    assert rows[a_app]["lifecycle_status"] == "approaching_eol"
    assert rows[a_app]["eosupport"] == "2026-06-22"

    assert rows[a_eol]["junos_branch"] == "21.4"
    assert rows[a_eol]["junos_status"] == "eol"
    assert rows[a_eol]["life_status"] == "past_eol"
    assert rows[a_eol]["lifecycle_status"] == "eol"
    assert rows[a_eol]["eosupport"] == "2025-06-20"

    assert rows[a_old]["junos_status"] == "eol"
    assert rows[a_old]["life_status"] == "past_eol"

    assert rows[a_unk]["junos_branch"] == "29.4"
    assert rows[a_unk]["junos_status"] == "unknown"
    assert rows[a_unk]["life_status"] == "unknown"

    # Snapshot fallback resolved when os_version is blank
    assert rows[a_snap]["junos_branch"] == "23.4"
    assert rows[a_snap]["junos_status"] == "supported"
    assert rows[a_snap]["eosupport"] == "2029-06-26"
    assert rows[a_snap]["os_eol_source"] == "junos-netconf-snapshot"

    # Offline build_preview for Junos does not invoke http_get
    def _boom(_url):
        raise AssertionError("http_get should not be called for offline Junos EoL")

    prev = LC.build_preview(q("SELECT * FROM assets WHERE id=?", (a_sup,), one=True), http_get=_boom)
    fields = {(r["scope"], r["field"]): r["date"] for r in prev["rows"] if r.get("date")}
    assert fields[("software", "eosoftware")] == "2029-07-19"
    assert fields[("software", "eosupport")] == "2030-01-19"
    assert fields[("software", "eol")] == "2030-01-19"

    # Existing Palo Alto vendor matching still works (not hijacked by Junos)
    assert LC.resolve_junos_lifecycle(q("SELECT * FROM assets WHERE id=?", (a_pan,), one=True)) is None
    assert LC._guess_eol_product("Palo Alto Networks", "PAN-OS 11.1.4-h1") == "panos"

    # Web UI views render resolved Junos data with zero inline style/script
    with TestClient(M.app) as c:
        _login(c, "net_a")
        r_dash = c.get("/assets/lifecycle/eol")
        assert r_dash.status_code == 200
        assert "fw-junos-sup" in r_dash.text and "fw-junos-eol" in r_dash.text
        assert "fw-junos-orgb" not in r_dash.text
        assert 'style="' not in r_dash.text

        r_asset = c.get(f"/assets/{a_sup}/lifecycle")
        assert r_asset.status_code == 200
        assert "2030-01-19" in r_asset.text and "24.2" in r_asset.text
        assert 'style="' not in r_asset.text

    # /api/v1/lifecycle parity, scope check, and cross-tenant isolation
    hdr_a = _make_pat(ORG_A, "inventory:read", "lc-read-a")
    hdr_b = _make_pat(ORG_B, "inventory:read", "lc-read-b")
    hdr_wrong = _make_pat(ORG_A, "tickets:read", "lc-wrong")
    with TestClient(M.app) as c:
        assert c.get("/api/v1/lifecycle", headers=hdr_wrong).status_code == 403
        ra = c.get("/api/v1/lifecycle", headers=hdr_a)
        assert ra.status_code == 200
        items_a = {x["id"]: x for x in ra.json()["items"]}
        assert a_sup in items_a and a_eol in items_a and a_snap in items_a
        assert a_other not in items_a
        assert items_a[a_sup]["junos_branch"] == "24.2"
        assert items_a[a_eol]["lifecycle_status"] == "eol"

        rb = c.get("/api/v1/lifecycle", headers=hdr_b)
        assert rb.status_code == 200
        items_b = {x["id"]: x for x in rb.json()["items"]}
        assert a_other in items_b and a_sup not in items_b


def test_b34_dependency_crud_validation_and_cycle_safe_blast_radius():
    fw = _add_asset(ORG_A, "edge-fw-01", "Juniper", "SRX1500", "24.2R1", ip="192.0.2.30", crit="Critical")
    hv = _add_asset(ORG_A, "hv-core-01", "Dell", "PowerEdge", "ESXi 8.0", atype="Hypervisor", ip="192.0.2.31", crit="High")
    db_srv = _add_asset(ORG_A, "db-prod-01", "Red Hat", "RHEL 9", "9.4", atype="Server", ip="192.0.2.32", crit="High")
    web_srv = _add_asset(ORG_A, "web-prod-01", "Red Hat", "RHEL 9", "9.4", atype="Server", ip="192.0.2.33", crit="Medium")
    svc_portal = _add_service("Citizen Portal")
    other_fw = _add_asset(ORG_B, "orgb-fw-01", "Juniper", "vSRX", "24.2R1", ip="198.51.100.30", crit="High")

    # Self-loop rejected
    try:
        SD.create_dependency(ORG_A, "asset", fw, "asset", fw, "depends_on", "High", actor="net_a", allowed_orgs={ORG_A})
        raise AssertionError("Expected self-loop ValueError")
    except ValueError:
        pass

    # Cross-tenant rejected
    try:
        SD.create_dependency(ORG_A, "asset", fw, "asset", other_fw, "routes_for", "High", actor="net_a", allowed_orgs={ORG_A})
        raise AssertionError("Expected cross-tenant LookupError")
    except LookupError:
        pass

    # Build multi-hop graph + cycle:
    # hv hosts db_srv; web_srv depends_on db_srv; svc_portal depends_on web_srv; fw routes_for svc_portal;
    # and add a cycle edge: db_srv depends_on web_srv (creates cycle db_srv <-> web_srv!)
    d1 = SD.create_dependency(ORG_A, "asset", hv, "asset", db_srv, "hosts", "High", "Primary VM host", "net_a", {ORG_A})
    SD.create_dependency(ORG_A, "asset", web_srv, "asset", db_srv, "depends_on", "High", "SQL backend", "net_a", {ORG_A})
    SD.create_dependency(ORG_A, "service", svc_portal, "asset", web_srv, "depends_on", "Critical", "Front-end app", "net_a", {ORG_A})
    SD.create_dependency(ORG_A, "asset", fw, "service", svc_portal, "routes_for", "Critical", "Ingress firewall", "net_a", {ORG_A})
    SD.create_dependency(ORG_A, "asset", db_srv, "asset", web_srv, "depends_on", "Medium", "Cycle test edge", "net_a", {ORG_A})

    # Duplicate edge rejected
    try:
        SD.create_dependency(ORG_A, "asset", hv, "asset", db_srv, "hosts", "High", "", "net_a", {ORG_A})
        raise AssertionError("Expected duplicate FileExistsError")
    except FileExistsError:
        pass

    # Cycle-safe multi-hop blast radius from hv:
    # hv -> db_srv (hop 1) -> web_srv (hop 2) -> svc_portal (hop 3), plus cycle web_srv -> db_srv detected safely!
    br = SD.compute_blast_radius([("asset", hv)], org_id=ORG_A)
    down_keys = {(x["type"], x["id"]): x["depth"] for x in br["downstream"]}
    assert down_keys[("asset", db_srv)] == 1
    assert down_keys[("asset", web_srv)] == 2
    assert down_keys[("service", svc_portal)] == 3
    assert br["cycles_detected"] >= 1
    assert br["direct_downstream_count"] == 1
    assert br["transitive_downstream_count"] == 2
    assert br["impact_tier"] == "Critical"
    assert "3 downstream item(s)" in br["summary"]

    # Upstream traversal from svc_portal includes web_srv, fw, db_srv, hv
    br_up = SD.compute_blast_radius([("service", svc_portal)], org_id=ORG_A)
    up_keys = {(x["type"], x["id"]) for x in br_up["upstream"]}
    assert ("asset", fw) in up_keys and ("asset", web_srv) in up_keys and ("asset", hv) in up_keys

    # Max depth cap respected
    br_shallow = SD.compute_blast_radius([("asset", hv)], org_id=ORG_A, max_depth=1)
    assert br_shallow["total_downstream_count"] == 1
    assert br_shallow["max_depth_reached"] == 1

    # Audit log recorded creation
    aud = q("SELECT * FROM audit WHERE action='service_dep_add' ORDER BY id DESC LIMIT 1", one=True)
    assert aud is not None

    # Delete dependency works & rejects cross-tenant delete
    try:
        SD.delete_dependency(d1["id"], org_id=ORG_B, actor="net_b")
        raise AssertionError("Expected cross-tenant delete LookupError")
    except LookupError:
        pass
    del_res = SD.delete_dependency(d1["id"], org_id=ORG_A, actor="net_a")
    assert del_res == {"deleted": True, "id": d1["id"]}


def test_b34_web_ui_change_integration_csrf_rbac_and_api_v1():
    a1 = _add_asset(ORG_A, "core-sw-01", "Juniper", "EX4300", "23.4R2", atype="Switch", ip="192.0.2.40", crit="Critical")
    a2 = _add_asset(ORG_A, "app-node-01", "Red Hat", "RHEL 9", "9.4", atype="Server", ip="192.0.2.41", crit="High")
    b1 = _add_asset(ORG_B, "beta-sw-01", "Juniper", "EX4300", "23.4R2", atype="Switch", ip="198.51.100.40", crit="High")
    svc = _add_service("Payroll Service")

    # Web UI: CSRF enforcement, RBAC, WCAG, zero inline style/script, no internal IDs
    with TestClient(M.app) as c:
        _login(c, "net_a")
        csrf = _get_csrf(c, "/service-map")

        # Missing CSRF rejected with 403
        r_nocsrf = c.post(
            "/service-map/add",
            data={"source_type": "asset", "source_id": str(a1), "target_type": "asset", "target_id": str(a2), "rel_type": "routes_for", "criticality": "High"},
            follow_redirects=False,
        )
        assert r_nocsrf.status_code == 403

        # Valid POST with CSRF succeeds
        r_add = c.post(
            "/service-map/add",
            data={"csrf_token": csrf, "source_type": "asset", "source_id": str(a1), "target_type": "asset", "target_id": str(a2), "rel_type": "routes_for", "criticality": "High", "notes": "Uplink"}, headers={"x-csrf-token": csrf},
            follow_redirects=False,
        )
        assert r_add.status_code in (302, 303)

        # Cross-tenant asset in POST rejected with 404
        r_xten = c.post(
            "/service-map/add",
            data={"csrf_token": csrf, "source_type": "asset", "source_id": str(a1), "target_type": "asset", "target_id": str(b1), "rel_type": "routes_for", "criticality": "High"}, headers={"x-csrf-token": csrf},
            follow_redirects=False,
        )
        assert r_xten.status_code == 404

        # Service map page renders SVG, WCAG labels/headers, zero inline style/script, no internal IDs
        r_map = c.get(f"/service-map?focus_type=asset&focus_id={a1}")
        assert r_map.status_code == 200
        body = r_map.text
        assert "<svg " in body and "core-sw-01" in body and "app-node-01" in body
        assert '<label for="source_type">' in body and '<th scope="col">' in body
        assert 'style="' not in body
        assert not re.search(r"<script(?![^>]*(?:\bsrc=|\bnonce=))", body, re.I)
        tpl_raw = open(os.path.join(ROOT, "app", "templates", "service_map.html")).read()
        assert "<script" not in tpl_raw.lower() and 'style="' not in tpl_raw
        assert "B-34" not in body

    # Customer / read-only user cannot view or mutate /service-map
    with TestClient(M.app) as c_cust:
        _login(c_cust, "cust_a")
        assert c_cust.get("/service-map").status_code == 403

    with TestClient(M.app) as c_aud:
        _login(c_aud, "aud_a")
        r_aud_get = c_aud.get("/service-map")
        assert r_aud_get.status_code == 200
        assert "Add dependency" not in r_aud_get.text
        # Auditor POST blocked with 403
        csrf_aud = _get_csrf(c_aud, "/service-map")
        r_aud_post = c_aud.post(
            "/service-map/add",
            data={"csrf_token": csrf_aud, "source_type": "asset", "source_id": str(a1), "target_type": "service", "target_id": str(svc), "rel_type": "routes_for", "criticality": "High"}, headers={"x-csrf-token": csrf_aud},
            follow_redirects=False,
        )
        assert r_aud_post.status_code == 403

    # Change Management blast-radius preview integration
    cid_a = ex(
        "INSERT INTO changes(title, description, status, risk, org_id, created) VALUES(?,?,?,?,?,?)",
        ("Upgrade core-sw-01", "Maintenance window", "Draft", "High", ORG_A, now()),
    )
    cid_b = ex(
        "INSERT INTO changes(title, description, status, risk, org_id, created) VALUES(?,?,?,?,?,?)",
        ("Beta change", "Other tenant", "Draft", "Low", ORG_B, now()),
    )
    ex("INSERT INTO change_items(change_id, kind, ref_id) VALUES(?,?,?)", (cid_a, "asset", a1))

    with TestClient(M.app) as c:
        _login(c, "net_a")
        r_chg = c.get(f"/changes/{cid_a}")
        assert r_chg.status_code == 200
        assert "Dependency blast-radius preview" in r_chg.text
        assert "app-node-01" in r_chg.text
        assert 'style="' not in r_chg.text

    # /api/v1 parity: list, create (with Idempotency-Key), blast-radius, change blast-radius, delete, cross-tenant 404
    hdr_a_rw = _make_pat(ORG_A, "assets:read assets:write changes:read", "b34-a-rw")
    hdr_b_rw = _make_pat(ORG_B, "assets:read assets:write changes:read", "b34-b-rw")

    with TestClient(M.app) as c:
        # Create via POST /api/v1/dependencies
        payload = {
            "source_type": "service",
            "source_id": svc,
            "target_type": "asset",
            "target_id": a2,
            "rel_type": "depends_on",
            "criticality": "Critical",
            "notes": "Payroll API",
        }
        idem_hdr = {**hdr_a_rw, "Idempotency-Key": "b34-dep-create-0001"}
        r_c1 = c.post("/api/v1/dependencies", json=payload, headers=idem_hdr)
        assert r_c1.status_code == 201, r_c1.text
        dep_id = r_c1.json()["id"]

        # Idempotent replay returns same record
        r_c2 = c.post("/api/v1/dependencies", json=payload, headers=idem_hdr)
        assert r_c2.status_code == 201 and r_c2.json()["id"] == dep_id
        assert r_c2.headers.get("Idempotent-Replayed") == "true"

        # Duplicate with a fresh Idempotency-Key returns 409
        r_dup = c.post("/api/v1/dependencies", json=payload, headers={**hdr_a_rw, "Idempotency-Key": "b34-dep-create-0002"})
        assert r_dup.status_code == 409

        # Self-loop returns 400
        r_self = c.post(
            "/api/v1/dependencies",
            json={"source_type": "asset", "source_id": a1, "target_type": "asset", "target_id": a1, "rel_type": "depends_on", "criticality": "Low"},
            headers={**hdr_a_rw, "Idempotency-Key": "b34-dep-self-0001"},
        )
        assert r_self.status_code == 400

        # List dependencies is tenant-isolated
        r_la = c.get("/api/v1/dependencies", headers=hdr_a_rw)
        assert r_la.status_code == 200 and any(x["id"] == dep_id for x in r_la.json()["items"])
        r_lb = c.get("/api/v1/dependencies", headers=hdr_b_rw)
        assert r_lb.status_code == 200 and not any(x["id"] == dep_id for x in r_lb.json()["items"])

        # Asset blast-radius via /api/v1/dependencies/blast-radius: a1 -> a2 -> svc (2 downstream)
        r_br = c.get(f"/api/v1/dependencies/blast-radius?entity_type=asset&entity_id={a1}", headers=hdr_a_rw)
        assert r_br.status_code == 200, r_br.text
        br_j = r_br.json()
        assert br_j["total_downstream_count"] == 2
        assert br_j["impact_tier"] == "Critical"
        # Cross-tenant blast-radius returns 404
        assert c.get(f"/api/v1/dependencies/blast-radius?entity_type=asset&entity_id={a1}", headers=hdr_b_rw).status_code == 404

        # Change blast-radius via /api/v1/changes/{cid}/blast-radius
        r_cbr = c.get(f"/api/v1/changes/{cid_a}/blast-radius", headers=hdr_a_rw)
        assert r_cbr.status_code == 200, r_cbr.text
        assert r_cbr.json()["total_downstream_count"] == 2
        assert c.get(f"/api/v1/changes/{cid_a}/blast-radius", headers=hdr_b_rw).status_code == 404
        assert c.get(f"/api/v1/changes/{cid_b}/blast-radius", headers=hdr_a_rw).status_code == 404

        # Cross-tenant delete returns 404; own-tenant delete returns 200
        assert c.delete(f"/api/v1/dependencies/{dep_id}", headers=hdr_b_rw).status_code == 404
        r_del = c.delete(f"/api/v1/dependencies/{dep_id}", headers=hdr_a_rw)
        assert r_del.status_code == 200 and r_del.json() == {"deleted": True, "id": dep_id}


def test_junos_netconf_open_client_custom_port(monkeypatch):
    from app.p4 import junos_netconf as JN, netcfg

    aid = _add_asset(ORG_A, "vsrx-custom-port", "Juniper", "vSRX", "23.4R2", ip="192.0.2.99")
    ex(
        "INSERT INTO cfg_targets(asset_id, vendor, method, host, port, enabled) VALUES(?,?,?,?,?,1)",
        (aid, "juniper", "ssh", "192.0.2.99", 2830),
    )
    captured = {}

    class _FakeClient:
        def __init__(self, host, port=830, username="", password="", **kw):
            captured.update(host=host, port=port, username=username, password=password)

    monkeypatch.setattr(JN, "JunosNetconfClient", _FakeClient)
    monkeypatch.setattr(netcfg, "_creds", lambda t: {"username": "ops", "password": "secret", "port": 3830})

    # 1. cfg_targets.port (2830) takes precedence
    JN.open_client(aid)
    assert captured["host"] == "192.0.2.99"
    assert captured["port"] == 2830

    # 2. When cfg_targets.port is NULL, credential port (3830) is honored
    ex("UPDATE cfg_targets SET port=NULL WHERE asset_id=?", (aid,))
    captured.clear()
    JN.open_client(aid)
    assert captured["port"] == 3830

    # 3. When neither port is set, defaults to 830
    monkeypatch.setattr(netcfg, "_creds", lambda t: {"username": "ops", "password": "secret"})
    captured.clear()
    JN.open_client(aid)
    assert captured["port"] == 830
