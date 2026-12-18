"""B-81 Phase 1: Service Catalog Framework unit tests.

Covers:
1. Built-in 10 catalog items (including New Certificate Request & DNS Change Request) + Auto vs Manual badges.
2. Per-tenant admin enable/hide toggle, RBAC (non-admin denied; controls hidden), and blocked submit on hidden items.
3. Asset-driven vendor/OS detection, vendor form schema hook, Manual fallback for unsupported vendors,
   and Standalone vs Controller-managed firewall guardrail (connected controller vs disconnected -> Manual).
4. ITIL 4 / ISO 20000-1 (Clause 8.5.1) approval chain: Engineering group, auto-added Device/CI Owner,
   ISSO forced on security-sensitive items, configurable Customer approval, CAB/ECAB, and no self-approval (SoD).
5. Pluggable approval-gated fulfillment registry: never runs before Approved, runs once on approval,
   idempotent against double-run, captures failure cleanly, records Change/Ticket/Audit trail, and falls back to manual.
6. Full /api/v1/catalog* API parity, paging bounds (100/1000), tenant isolation, and scopes.
"""
import os, sys, tempfile, time, json

_td = tempfile.mkdtemp(prefix="mmit_b81p1_")
os.environ["ITOPS_DB"] = os.path.join(_td, "itops.db")
os.environ["ITOPS_PWFILE"] = os.path.join(_td, "pw.txt")
os.environ["ITOPS_SECRET"] = "test-secret-b81-phase1-catalog-framework-0123456789"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, now, q
from app.p4 import apiq, catfulfill, chgctl, tenancy as ten

PW = "TestPass!B81Phase1"

def ok(m):
    print("PASS", m)

def login(client, username, password=PW):
    import re
    g0 = client.get("/login")
    m0 = re.search(r'name="csrf_token"\s+value="([^"]+)"', g0.text) or re.search(r'name="csrf-token"\s+content="([^"]+)"', g0.text)
    tok0 = m0.group(1) if m0 else client.cookies.get("csrf_token", "")
    r = client.post("/login", data={"username": username, "password": password, "csrf_token": tok0}, follow_redirects=False)
    assert r.status_code in (302, 303), (username, r.status_code, r.text[:200])
    g = client.get("/catalog")
    m = re.search(r'name="csrf-token"\s+content="([^"]+)"', g.text)
    return m.group(1) if m else client.cookies.get("csrf_token", "")

def make_pat(org_id, scopes, label):
    cid = f"mmit_b81_{label}"
    ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
       (org_id, label, cid, hashpw("sec-" + label), scopes, "test", now()))
    tk = apiq.PAT_PREFIX + f"b81-{label}-token-not-a-secret"
    ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,use_count,revoked) VALUES(?,?,?,?,?,?,?,?,?,0,0)",
       (apiq._hash(tk), cid, org_id, scopes, time.time() + 3600, "pat", label, "test", now()))
    return {"Authorization": "Bearer " + tk}


with TestClient(app) as _boot:
    # Seed 2 orgs + users + assets (documentation IPs only: 192.0.2.x)
    OA = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org Alpha", None, now()))
    OB = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org Beta", None, now()))

    for uname, name, grps, role, org in [
        ("b81_adm_a", "Admin A", "Admin,Network", "tenant_admin", OA),
        ("b81_req_a", "Requester A", "Customer", "operator", OA),
        ("b81_net_a", "Net Eng A", "Network", "operator", OA),
        ("b81_srv_a", "Srv Owner A", "Server", "operator", OA),
        ("b81_isso_a", "ISSO A", "ISSO", "isso", OA),
        ("b81_cust_a", "Cust Approver A", "Customer", "operator", OA),
        ("b81_req_b", "Requester B", "Customer", "operator", OB),
    ]:
        ex("INSERT INTO users(username,name,pw_hash,groups) VALUES(?,?,?,?)", (uname, name, hashpw(PW), grps))
        ex("INSERT INTO org_members(org_id,username,role) VALUES(?,?,?)", (org, uname, role))

    # Assets in Org A & Org B (192.0.2.x documentation range only)
    fw_pan_standalone = ex(
        "INSERT INTO assets(name,type,vendor,model,os_version,ip,status,owner_group,org_id,mgmt_mode) VALUES(?,?,?,?,?,?,?,?,?,?)",
        ("FW-PAN-SA", "Firewall", "Palo Alto Networks", "PA-440", "PAN-OS 11.1", "192.0.2.10", "up", "Server", OA, "standalone"),
    )
    pano_up = ex(
        "INSERT INTO assets(name,type,vendor,model,os_version,ip,status,owner_group,org_id,mgmt_mode) VALUES(?,?,?,?,?,?,?,?,?,?)",
        ("PANO-01", "Firewall", "Palo Alto Networks", "Panorama", "PAN-OS 11.1", "192.0.2.11", "up", "Network", OA, "standalone"),
    )
    fw_pan_managed_up = ex(
        "INSERT INTO assets(name,type,vendor,model,os_version,ip,status,owner_group,org_id,mgmt_mode,controller_asset_id,controller_type,controller_scope) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("FW-PAN-MGMT-UP", "Firewall", "Palo Alto Networks", "PA-VM", "PAN-OS 11.1", "192.0.2.12", "up", "Network", OA, "controller_managed", pano_up, "panorama", "DG: prod-dg"),
    )
    pano_down = ex(
        "INSERT INTO assets(name,type,vendor,model,os_version,ip,status,owner_group,org_id,mgmt_mode) VALUES(?,?,?,?,?,?,?,?,?,?)",
        ("PANO-DOWN", "Firewall", "Palo Alto Networks", "Panorama", "PAN-OS 11.1", "192.0.2.13", "down", "Network", OA, "standalone"),
    )
    fw_pan_managed_down = ex(
        "INSERT INTO assets(name,type,vendor,model,os_version,ip,status,owner_group,org_id,mgmt_mode,controller_asset_id,controller_type,controller_scope) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("FW-PAN-MGMT-DN", "Firewall", "Palo Alto Networks", "PA-VM", "PAN-OS 11.1", "192.0.2.14", "up", "Network", OA, "controller_managed", pano_down, "panorama", "DG: dmz-dg"),
    )
    fw_fgt = ex(
        "INSERT INTO assets(name,type,vendor,model,os_version,ip,status,owner_group,org_id) VALUES(?,?,?,?,?,?,?,?,?)",
        ("FW-FGT-01", "Firewall", "Fortinet", "FortiGate 61E", "FortiOS 7.4", "192.0.2.15", "up", "Network", OA),
    )
    fw_unknown = ex(
        "INSERT INTO assets(name,type,vendor,model,os_version,ip,status,owner_group,org_id) VALUES(?,?,?,?,?,?,?,?,?)",
        ("FW-EXOTIC-01", "Firewall", "ExoticVendor", "X1", "1.0", "192.0.2.16", "up", "Network", OA),
    )
    srv_linux = ex(
        "INSERT INTO assets(name,type,vendor,model,os_version,ip,status,owner_group,org_id) VALUES(?,?,?,?,?,?,?,?,?)",
        ("SRV-LIN-01", "Server", "Dell", "R640", "Rocky Linux 9", "192.0.2.20", "up", "Server", OA),
    )
    srv_win = ex(
        "INSERT INTO assets(name,type,vendor,model,os_version,ip,status,owner_group,org_id) VALUES(?,?,?,?,?,?,?,?,?)",
        ("SRV-WIN-01", "Server", "Dell", "R640", "Windows Server 2022", "192.0.2.21", "up", "Server", OA),
    )
    fw_org_b = ex(
        "INSERT INTO assets(name,type,vendor,model,os_version,ip,status,owner_group,org_id) VALUES(?,?,?,?,?,?,?,?,?)",
        ("FW-BETA-01", "Firewall", "Palo Alto Networks", "PA-440", "PAN-OS 11.1", "192.0.2.99", "up", "Network", OB),
    )

    hA_rw = make_pat(OA, "catalog:read catalog:write", "orgA_rw")
    hA_ro = make_pat(OA, "catalog:read", "orgA_ro")
    hB_rw = make_pat(OB, "catalog:read catalog:write", "orgB_rw")

    # ---------------------------------------------------------------- 1. Catalog items & badges
    r = _boot.get("/api/v1/catalog", headers=hA_ro)
    assert r.status_code == 200 and r.headers.get("x-page-limit") == "100", (r.status_code, r.headers)
    items = r.json()["items"]
    names = {i["name"]: i for i in items}
    assert len(items) >= 10, names.keys()
    assert "New Certificate Request" in names and names["New Certificate Request"]["fulfillment_mode"] == "auto_after_approval"
    assert "DNS Change Request" in names and names["DNS Change Request"]["fulfillment_mode"] == "auto_after_approval"
    assert names["Firewall Rule Request"]["fulfillment_mode"] == "auto_after_approval"
    assert names["Database"]["fulfillment_mode"] == "manual"
    assert names["New Server (VM)"]["fulfillment_mode"] == "manual"
    assert names["Report a Problem"]["fulfillment_mode"] == "manual"

    r_max = _boot.get("/api/v1/catalog?limit=5000", headers=hA_ro)
    assert r_max.status_code == 200 and r_max.headers.get("x-page-limit") == "1000"
    ok("1. All 10 catalog items present (incl. New Certificate & DNS Change) with Auto vs Manual modes + 100/1000 paging")

    # Web /catalog badges & RBAC visibility
    c_req_a = TestClient(app)
    csrf_req_a = login(c_req_a, "b81_req_a")
    html = c_req_a.get("/catalog").text
    assert "Auto-fulfilled (after approval)" in html and "Manual (" in html
    assert "/catalog/admin" not in html  # hidden from non-admin
    assert c_req_a.get("/catalog/admin").status_code == 403
    assert c_req_a.post(f"/catalog/admin/{names['Database']['id']}/toggle", data={"enabled": "0", "csrf_token": csrf_req_a}).status_code == 403
    ok("2. /catalog shows honest Auto vs Manual badges; admin controls hidden & 403 for non-admin")

    # ---------------------------------------------------------------- 2. Per-tenant enable/hide & isolation
    db_id = names["Database"]["id"]
    fw_id = names["Firewall Rule Request"]["id"]
    cert_id = names["New Certificate Request"]["id"]
    dns_id = names["DNS Change Request"]["id"]

    # Read-only API token cannot toggle visibility
    assert _boot.patch(f"/api/v1/catalog/{db_id}/visibility", json={"enabled": False}, headers=hA_ro).status_code == 403

    # Org A hides Database via API
    rt = _boot.patch(f"/api/v1/catalog/{db_id}/visibility", json={"enabled": False}, headers=hA_rw)
    assert rt.status_code == 200 and rt.json()["enabled"] is False

    # Hidden from Org A requester web & API
    assert f'id="item{db_id}"' not in c_req_a.get("/catalog").text
    assert all(i["id"] != db_id for i in _boot.get("/api/v1/catalog", headers=hA_ro).json()["items"])
    # Blocked on Org A web submit & API submit
    assert c_req_a.post(f"/catalog/{db_id}/order", data={"title": "blocked", "csrf_token": csrf_req_a}).status_code == 403
    r_blk = _boot.post(f"/api/v1/catalog/{db_id}/order", json={"title": "blocked"}, headers={**hA_rw, "Idempotency-Key": "b81-hide-blk-001"})
    assert r_blk.status_code == 403 and r_blk.json()["error"]["code"] == "catalog_item_disabled"

    # Still visible & orderable for Org B!
    assert any(i["id"] == db_id for i in _boot.get("/api/v1/catalog", headers=hB_rw).json()["items"])
    r_ok_b = _boot.post(f"/api/v1/catalog/{db_id}/order", json={"title": "org B db"}, headers={**hB_rw, "Idempotency-Key": "b81-orgb-db-001"})
    assert r_ok_b.status_code == 201 and r_ok_b.json()["status"] == "manual"
    ok("3. Per-tenant enable/hide isolates Org A from Org B and blocks submit on hidden items")

    # ---------------------------------------------------------------- 3. Asset-driven vendor/OS + controller guardrail
    # Register a test fulfiller for (fw_rule, paloalto) to test preview, management_mode, push_target, and execution
    calls = []
    def pan_preview(ctx):
        prof = ctx["profile"]
        return {
            "summary": f"Preview PAN-OS rule on {prof['push_target']}",
            "diff": "+ set rulebase security rules allow-443 action allow",
            "management_mode": prof["management_mode"],
            "push_target": prof["push_target"],
        }
    def pan_exec(ctx):
        calls.append(ctx["fulfillment_id"])
        return {
            "ok": True,
            "summary": f"Applied PAN-OS rule via {ctx['profile']['push_target']}",
            "management_mode": ctx["profile"]["management_mode"],
            "push_target": ctx["profile"]["push_target"],
        }
    catfulfill.register_catalog_handler("fw_rule", pan_preview, pan_exec, vendor_or_os="paloalto")

    try:
        # Standalone PAN-OS
        s_sa = _boot.get(f"/api/v1/catalog/{fw_id}/asset-schema?asset_id={fw_pan_standalone}", headers=hA_ro).json()
        assert s_sa["vendor"] == "paloalto" and s_sa["management_mode"] == "standalone"
        assert s_sa["effective_mode"] == "auto_after_approval" and s_sa["direct_push_blocked"] is False
        assert any(f["name"] == "source_zone" for f in s_sa["vendor_fields"])

        # Controller-managed PAN-OS (controller UP)
        s_up = _boot.get(f"/api/v1/catalog/{fw_id}/asset-schema?asset_id={fw_pan_managed_up}", headers=hA_ro).json()
        assert s_up["management_mode"] == "controller" and "Panorama" in s_up["push_target"] and "DG: prod-dg" in s_up["push_target"]
        assert s_up["direct_push_blocked"] is True and s_up["effective_mode"] == "auto_after_approval"

        # Controller-managed PAN-OS (controller DOWN -> forced Manual!)
        s_dn = _boot.get(f"/api/v1/catalog/{fw_id}/asset-schema?asset_id={fw_pan_managed_down}", headers=hA_ro).json()
        assert s_dn["management_mode"] == "manual" and s_dn["direct_push_blocked"] is True and s_dn["effective_mode"] == "manual"
        assert "not connected" in (s_dn["push_target"] or "").lower()

        # FortiGate & unsupported vendor fallback & Linux/Windows OS detection
        s_fgt = _boot.get(f"/api/v1/catalog/{fw_id}/asset-schema?asset_id={fw_fgt}", headers=hA_ro).json()
        assert s_fgt["vendor"] == "fortigate" and any(f["name"] == "srcintf" for f in s_fgt["vendor_fields"])
        s_ex = _boot.get(f"/api/v1/catalog/{fw_id}/asset-schema?asset_id={fw_unknown}", headers=hA_ro).json()
        assert s_ex["vendor"] == "generic" and s_ex["effective_mode"] == "manual"

        assert catfulfill.detect_asset_profile(ten.q_raw("SELECT * FROM assets WHERE id=?", (srv_linux,))[0])["os_family"] == "linux"
        assert catfulfill.detect_asset_profile(ten.q_raw("SELECT * FROM assets WHERE id=?", (srv_win,))[0])["os_family"] == "windows"

        # Cross-tenant asset must 404 on both web and API
        assert _boot.get(f"/api/v1/catalog/{fw_id}/asset-schema?asset_id={fw_org_b}", headers=hA_ro).status_code == 404
        assert c_req_a.get(f"/catalog/asset-schema?item_id={fw_id}&asset_id={fw_org_b}").status_code == 404
        ok("4. Asset-driven vendor/OS detection, standalone vs controller-managed guardrail, manual fallback & tenant isolation")

        # ---------------------------------------------------------------- 4. ITIL 4 / ISO 20000-1 approval chain & SoD
        # Enable Customer approval for Org A on Medium/High
        chgctl.set_org_customer_approval(OA, True, "Medium,High", actor="test")

        # Submit Firewall Rule Request targeting fw_pan_standalone (owner_group='Server' != implementing group 'Network')
        r_ord = _boot.post(
            f"/api/v1/catalog/{fw_id}/order",
            json={"title": "Allow HTTPS to app", "fields": {"firewall": str(fw_pan_standalone)}, "vendor_fields": {"source_zone": "trust", "dest_zone": "dmz"}},
            headers={**hA_rw, "Idempotency-Key": "b81-pan-order-001"},
        )
        assert r_ord.status_code == 201, r_ord.text
        od = r_ord.json()
        chg_id = od["change_id"]
        ful_id = od["fulfillment_id"]
        assert chg_id and ful_id and od["status"] == "pending" and od["management_mode"] == "standalone"
        assert len(calls) == 0  # NEVER executes on submit!

        # Idempotent replay on POST /api/v1/catalog/{cid}/order
        r_rep = _boot.post(
            f"/api/v1/catalog/{fw_id}/order",
            json={"title": "Allow HTTPS to app", "fields": {"firewall": str(fw_pan_standalone)}, "vendor_fields": {"source_zone": "trust", "dest_zone": "dmz"}},
            headers={**hA_rw, "Idempotency-Key": "b81-pan-order-001"},
        )
        assert r_rep.status_code == 201 and r_rep.headers.get("idempotent-replayed") == "true" and r_rep.json()["fulfillment_id"] == ful_id

        # Check full ITIL 4 / ISO 20000-1 approval chain:
        # 1. Network (implementing), 2. Server (Device/CI owner auto-added!), 3. ISSO (security review), 4. Customer (org policy)
        st_rows = ten.q_raw("SELECT step, group_name, label FROM change_approvals WHERE change_id=? ORDER BY step", (chg_id,))
        grps = [r["group_name"] for r in st_rows]
        assert grps == ["Network", "Server", "ISSO", "Customer"], st_rows

        # Also verify Low-risk security-sensitive (New Certificate) STILL forces ISSO, and High-risk adds CAB (Admin), Emergency adds ECAB
        low_sec = chgctl.authority("Normal", "Low", "Server", security_sensitive=True)
        assert [g for g, _ in low_sec] == ["Server", "ISSO"], low_sec
        hi_chain = chgctl.authority("Normal", "High", "Network", asset_owner_groups=["Server"], security_sensitive=True, require_customer=True)
        assert [g for g, _ in hi_chain] == ["Network", "Server", "ISSO", "Customer", "Admin"], hi_chain
        em_chain = chgctl.authority("Emergency", "High", "Network")
        assert [g for g, _ in em_chain] == ["Admin"], em_chain
        ok("5. ITIL 4 / ISO 20000-1 approval chain: Engineering + Device/CI Owner + forced ISSO + Customer + CAB/ECAB")

        # ---------------------------------------------------------------- 5. Strictly approval-gated execution & SoD
        # Prepare change readiness (window + impl + backout)
        ex("UPDATE changes SET start='2030-05-01 22:00', end='2030-05-01 23:00', impl_plan='Add rule', backout='Remove rule', requester='b81_net_a' WHERE id=?", (chg_id,))

        # Refuse execution BEFORE approval (both direct and via API!)
        r_pre = _boot.post(f"/api/v1/catalog/fulfillments/{ful_id}/execute", json={}, headers={**hA_rw, "Idempotency-Key": "b81-exec-pre-001"})
        assert r_pre.status_code == 409 and r_pre.json()["error"]["code"] == "approval_required"
        assert len(calls) == 0

        # Separation of duties: requester (b81_net_a) CANNOT approve their own change!
        c_net = TestClient(app); csrf_net = login(c_net, "b81_net_a")
        r_sod = c_net.post(f"/changes/{chg_id}/decide", data={"decision": "Approved", "password": PW, "comment": "self", "csrf_token": csrf_net}, follow_redirects=False)
        assert r_sod.status_code == 303 and "Separation" in (r_sod.headers.get("location") or "")
        assert ten.q_raw("SELECT COUNT(*) n FROM audit WHERE action LIKE ?", (f"%change {chg_id} self-approval refused%",))[0]["n"] >= 1
        assert len(calls) == 0
        ok("6. Strictly refuses execution before Approved (409) & enforces + audits Separation of Duties (no self-approval)")

        # Approve all 4 steps by distinct approvers: Admin A (Network), Srv Owner A (Server), ISSO A (ISSO), Cust Approver A (Customer)
        for uname in ("b81_adm_a", "b81_srv_a", "b81_isso_a", "b81_cust_a"):
            cli = TestClient(app); tok_c = login(cli, uname)
            rd = cli.post(f"/changes/{chg_id}/decide", data={"decision": "Approved", "password": PW, "comment": "approved", "csrf_token": tok_c}, follow_redirects=False)
            assert rd.status_code == 303, (uname, rd.status_code, rd.text[:200])

        # Verify change is Approved AND fulfiller ran automatically EXACTLY ONCE!
        assert ten.q_raw("SELECT status FROM changes WHERE id=?", (chg_id,))[0]["status"] == "Approved"
        assert len(calls) == 1, calls
        frec = _boot.get(f"/api/v1/catalog/fulfillments/{ful_id}", headers=hA_ro).json()
        assert frec["status"] == "succeeded" and frec["actor"] == "b81_cust_a"
        assert frec["preview"] and "Preview PAN-OS rule" in frec["preview"]["summary"]
        assert frec["output"] and frec["output"]["ok"] is True

        # Idempotent against double execution!
        r_again = _boot.post(f"/api/v1/catalog/fulfillments/{ful_id}/execute", json={}, headers={**hA_rw, "Idempotency-Key": "b81-exec-again-001"})
        assert r_again.status_code == 200 and r_again.json()["status"] == "succeeded"
        assert len(calls) == 1  # STILL 1!

        # Verify notes on both Change and Ticket + audit entry
        assert ten.q_raw("SELECT COUNT(*) n FROM change_notes WHERE change_id=? AND note LIKE '%succeeded%'", (chg_id,))[0]["n"] >= 1
        assert ten.q_raw("SELECT COUNT(*) n FROM ticket_notes WHERE ticket_id=? AND note LIKE '%succeeded%'", (od["ticket_id"],))[0]["n"] >= 1
        assert ten.q_raw("SELECT COUNT(*) n FROM audit WHERE action LIKE ?", (f"%catalog fulfillment #{ful_id}%",))[0]["n"] >= 1

        # Cross-tenant fulfillment isolation (Org B gets 404)
        assert _boot.get(f"/api/v1/catalog/fulfillments/{ful_id}", headers=hB_rw).status_code == 404
        assert _boot.post(f"/api/v1/catalog/fulfillments/{ful_id}/execute", json={}, headers={**hB_rw, "Idempotency-Key": "b81-xten-001"}).status_code == 404
        ok("7. Post-approval execution ran exactly once, idempotent on retry, recorded Change/Ticket/Audit trail, tenant-isolated")

        # ---------------------------------------------------------------- 6. Disconnected controller guardrail on execution + failure handling
        r_dn = _boot.post(
            f"/api/v1/catalog/{fw_id}/order",
            json={"title": "Rule on disconnected controller FW", "fields": {"firewall": str(fw_pan_managed_down)}},
            headers={**hA_rw, "Idempotency-Key": "b81-ctrl-down-001"},
        )
        assert r_dn.status_code == 201 and r_dn.json()["status"] == "manual" and r_dn.json()["management_mode"] == "manual"
        dn_chg = r_dn.json()["change_id"]; dn_fid = r_dn.json()["fulfillment_id"]
        ex("UPDATE changes SET status='Approved' WHERE id=?", (dn_chg,))
        rec_dn = catfulfill.execute_fulfillment(fulfillment_id=dn_fid, actor="b81_adm_a")
        assert rec_dn["status"] == "manual" and len(calls) == 1  # direct push NEVER called!
        ok("8. Controller-managed firewall with disconnected controller refuses direct push and stays Manual")

        # Failure capture test
        catfulfill.register_catalog_handler("cert_request", lambda ctx: {"summary": "cert preview"}, lambda ctx: (_ for _ in ()).throw(RuntimeError("CA unreachable")))
        try:
            r_cf = _boot.post(f"/api/v1/catalog/{cert_id}/order", json={"title": "New TLS cert"}, headers={**hA_rw, "Idempotency-Key": "b81-cert-fail-001"})
            assert r_cf.status_code == 201
            cf_chg = r_cf.json()["change_id"]; cf_fid = r_cf.json()["fulfillment_id"]
            ex("UPDATE changes SET status='Approved' WHERE id=?", (cf_chg,))
            rec_fail = catfulfill.execute_fulfillment(fulfillment_id=cf_fid, actor="b81_adm_a")
            assert rec_fail["status"] == "failed" and "CA unreachable" in (rec_fail["error"] or "")
            ok("9. Failing fulfiller cleanly records status='failed' and error message without crashing")
        finally:
            catfulfill.unregister_catalog_handler("cert_request")

        # Paged fulfillments list
        r_fl = _boot.get("/api/v1/catalog/fulfillments", headers=hA_ro)
        assert r_fl.status_code == 200 and r_fl.headers.get("x-page-limit") == "100" and r_fl.json()["count"] >= 3
        r_fl_max = _boot.get("/api/v1/catalog/fulfillments?limit=9999", headers=hA_ro)
        assert r_fl_max.status_code == 200 and r_fl_max.headers.get("x-page-limit") == "1000"
        ok("10. GET /api/v1/catalog/fulfillments paged (100/1000) and scoped to Org A")
    finally:
        catfulfill.unregister_catalog_handler("fw_rule", "paloalto")

import shutil
shutil.rmtree(_td, ignore_errors=True)
print("B-81 PHASE 1 ALL PASS")
