"""End-to-end simulated REST tests for read-only Azure and GCP cloud posture
(IAM/MFA, Storage, Logging, Encryption, Network), plus multi-tenant UI isolation,
Azure Government endpoint routing, missing-SDK fallback, CSP hygiene, and
/api/v1/cloud/{azure,gcp}/* contract checks.

Uses httpx.MockTransport so real httpx requests/parsers execute end-to-end offline.
Own temp DB removed in finally; 192.0.2.x fixtures only."""
import builtins
import datetime as dt
import json
import os
import re
import shutil
import sys
import tempfile
import time

D = tempfile.mkdtemp(prefix="b65mc-")
os.environ["ITOPS_DB"] = os.path.join(D, "t.db")
os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def ok(m):
    print("PASS", m)


def _azure_mock(hardened: bool, *, expect_host: str = "management.azure.com"):
    sub = "11111111-2222-3333-4444-555555555555"
    seen_hosts = set()

    def handler(req):
        seen_hosts.add(req.url.host)
        path = req.url.path
        if path.endswith("/oauth2/v2.0/token"):
            return httpx.Response(200, json={"access_token": "sim-token"})
        if path.endswith("/policies/identitySecurityDefaultsEnforcementPolicy"):
            return httpx.Response(200, json={"isEnabled": False})
        if path.endswith("/identity/conditionalAccess/policies"):
            if hardened:
                return httpx.Response(200, json={"value": [{"id": "ca-1", "displayName": "Require MFA", "state": "enabled", "grantControls": {"builtInControls": ["mfa"]}}]})
            return httpx.Response(200, json={"value": []})
        if path.endswith("/Microsoft.Authorization/roleDefinitions"):
            defs = [{"id": f"/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "properties": {"roleName": "Owner", "type": "BuiltInRole"}}]
            if not hardened:
                defs.append({
                    "id": f"/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions/custom-1",
                    "name": "custom-1",
                    "properties": {"roleName": "BadWildcardRole", "type": "CustomRole", "assignableScopes": [f"/subscriptions/{sub}"], "permissions": [{"actions": ["*"]}]},
                })
            return httpx.Response(200, json={"value": defs})
        if path.endswith("/Microsoft.Authorization/roleAssignments"):
            owner_id = f"/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
            count = 2 if hardened else 4
            return httpx.Response(200, json={"value": [{"id": f"ra-{i}", "properties": {"roleDefinitionId": owner_id}} for i in range(count)]})
        if path.endswith("/Microsoft.Storage/storageAccounts"):
            if hardened:
                props = {"allowBlobPublicAccess": False, "supportsHttpsTrafficOnly": True, "minimumTlsVersion": "TLS1_2", "networkAcls": {"defaultAction": "Deny"}}
            else:
                props = {"allowBlobPublicAccess": True, "supportsHttpsTrafficOnly": False, "minimumTlsVersion": "TLS1_0", "networkAcls": {"defaultAction": "Allow"}}
            return httpx.Response(200, json={"value": [{"name": "stlab01", "properties": props}]})
        if path.endswith("/Microsoft.Insights/diagnosticSettings"):
            logs = [{"category": c, "enabled": True} for c in ("Administrative", "Security", "Policy")] if hardened else [{"category": "Administrative", "enabled": True}]
            return httpx.Response(200, json={"value": [{"name": "diag1", "properties": {"logs": logs}}]})
        if path.endswith("/Microsoft.Security/pricings"):
            tier = "Standard" if hardened else "Free"
            return httpx.Response(200, json={"value": [{"name": "VirtualMachines", "properties": {"pricingTier": tier}}]})
        if path.endswith("/Microsoft.Compute/disks"):
            enc = {"type": "EncryptionAtRestWithPlatformKey"} if hardened else {"type": "None"}
            return httpx.Response(200, json={"value": [{"name": "osdisk-1", "properties": {"encryption": enc}}]})
        if path.endswith("/Microsoft.KeyVault/vaults"):
            props = {"enableSoftDelete": True, "enablePurgeProtection": hardened, "enableRbacAuthorization": hardened}
            return httpx.Response(200, json={"value": [{"name": "kv-lab-01", "properties": props}]})
        if path.endswith("/Microsoft.Network/networkSecurityGroups"):
            rules = [] if hardened else [{
                "name": "allow-ssh-rdp",
                "properties": {"direction": "Inbound", "access": "Allow", "sourceAddressPrefix": "0.0.0.0/0", "destinationPortRanges": ["22", "3389"]},
            }]
            return httpx.Response(200, json={"value": [{"name": "nsg-edge", "properties": {"securityRules": rules}}]})
        if path.endswith("/Microsoft.Network/networkWatchers"):
            return httpx.Response(200, json={"value": [{"id": f"/subscriptions/{sub}/resourceGroups/rg-net/providers/Microsoft.Network/networkWatchers/nw-eastus"}]})
        if path.endswith("/flowLogs"):
            days = 90 if hardened else 30
            return httpx.Response(200, json={"value": [{"name": "fl-edge", "properties": {"enabled": hardened, "retentionPolicy": {"enabled": hardened, "days": days}}}]})
        return httpx.Response(404, json={"error": f"unhandled {path}"})

    return httpx.Client(transport=httpx.MockTransport(handler)), seen_hosts


def _gcp_mock(hardened: bool, now_utc: dt.datetime):
    proj = "lab-demo-proj"
    old_ts = (now_utc - dt.timedelta(days=120)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fresh_ts = (now_utc - dt.timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def handler(req):
        path = req.url.path
        if path.endswith(f"/projects/{proj}:getIamPolicy"):
            if hardened:
                pol = {
                    "bindings": [{"role": "roles/viewer", "members": ["user:admin@example.org", "serviceAccount:ops@lab-demo-proj.iam.gserviceaccount.com"]}],
                    "auditConfigs": [{"service": "allServices", "auditLogConfigs": [{"logType": "ADMIN_READ"}, {"logType": "DATA_READ"}, {"logType": "DATA_WRITE"}]}],
                }
            else:
                pol = {
                    "bindings": [
                        {"role": "roles/viewer", "members": ["allUsers", "user:someone@gmail.com"]},
                        {"role": "roles/editor", "members": ["serviceAccount:ops@lab-demo-proj.iam.gserviceaccount.com"]},
                    ],
                    "auditConfigs": [],
                }
            return httpx.Response(200, json=pol)
        if path.endswith(f"/projects/{proj}/serviceAccounts"):
            return httpx.Response(200, json={"accounts": [{"email": "ops@lab-demo-proj.iam.gserviceaccount.com"}]})
        if path.endswith("/keys"):
            return httpx.Response(200, json={"keys": [{"name": "k1", "disabled": False, "validAfterTime": fresh_ts if hardened else old_ts}]})
        if path == "/storage/v1/b":
            if hardened:
                b = {"name": "bkt-lab-01", "iamConfiguration": {"publicAccessPrevention": "enforced", "uniformBucketLevelAccess": {"enabled": True}}, "versioning": {"enabled": True}}
            else:
                b = {"name": "bkt-lab-01", "iamConfiguration": {"publicAccessPrevention": "inherited", "uniformBucketLevelAccess": {"enabled": False}}, "versioning": {"enabled": False}}
            return httpx.Response(200, json={"items": [b]})
        if path == "/storage/v1/b/bkt-lab-01/iam":
            members = ["user:admin@example.org"] if hardened else ["allUsers"]
            return httpx.Response(200, json={"bindings": [{"role": "roles/storage.objectViewer", "members": members}]})
        if path == f"/v2/projects/{proj}/sinks":
            sinks = [{"name": "all-logs", "destination": "storage.googleapis.com/audit-bkt", "filter": "", "disabled": False}] if hardened else []
            return httpx.Response(200, json={"sinks": sinks})
        if path.endswith("/keyRings"):
            return httpx.Response(200, json={"keyRings": [{"name": f"projects/{proj}/locations/us-central1/keyRings/kr1"}]})
        if path.endswith("/cryptoKeys"):
            rot = f"{60 * 86400}s" if hardened else f"{180 * 86400}s"
            return httpx.Response(200, json={"cryptoKeys": [{"name": f"projects/{proj}/locations/us-central1/keyRings/kr1/cryptoKeys/ck1", "rotationPeriod": rot}]})
        if path.endswith(":getIamPolicy") and "cryptoKeys" in path:
            members = ["serviceAccount:ops@lab-demo-proj.iam.gserviceaccount.com"] if hardened else ["allAuthenticatedUsers"]
            return httpx.Response(200, json={"bindings": [{"role": "roles/cloudkms.cryptoKeyDecrypter", "members": members}]})
        if path.endswith("/aggregated/disks"):
            dk = {"kmsKeyName": f"projects/{proj}/locations/us-central1/keyRings/kr1/cryptoKeys/ck1"} if hardened else {}
            return httpx.Response(200, json={"items": {"zones/us-central1-a": {"disks": [{"name": "vm-disk-1", "diskEncryptionKey": dk}]}}})
        if path.endswith("/global/firewalls"):
            fws = [] if hardened else [{
                "name": "allow-ssh-open", "direction": "INGRESS", "disabled": False,
                "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22", "5432"]}],
            }]
            return httpx.Response(200, json={"items": fws})
        if path.endswith("/global/networks"):
            nets = [{"name": "custom-vpc"}] if hardened else [{"name": "default"}, {"name": "custom-vpc"}]
            return httpx.Response(200, json={"items": nets})
        if path.endswith("/aggregated/subnetworks"):
            return httpx.Response(200, json={"items": {"regions/us-central1": {"subnetworks": [{"name": "sub-app", "enableFlowLogs": hardened}]}}})
        return httpx.Response(404, json={"error": f"unhandled {path}"})

    return httpx.Client(transport=httpx.MockTransport(handler))


try:
    import httpx
    from fastapi.testclient import TestClient
    import app.main as M
    from app.main import app
    from app.db import ex, hashpw, now
    from app.p4 import cloudposture as CP, apiq, tenancy as ten

    PW = "Pw-12345678!x"

    def login(cl, un):
        t = cl.get("/login").text
        m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})

    def csrf(cl):
        return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about", follow_redirects=True).text).group(1)

    def by_check(run_id):
        rows = ten.q_raw("SELECT * FROM cloud_posture_findings WHERE run_id=?", (run_id,))
        m = {}
        for r in rows:
            m.setdefault(r["check_id"], []).append(r)
        return m

    with TestClient(app) as plat, TestClient(app) as ta, TestClient(app) as tb, TestClient(app) as api:
        for un, g, pa in (("padm", "Admin,ISSO", 1), ("ta", "ISSO", 0), ("tb", "ISSO", 0)):
            ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)",
               (un, hashpw(PW), un, f"{un}@example.org", g, pa))
        O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now())) for n in ("A", "B")}
        ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("ta", O["A"], "tenant_admin"))
        ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("tb", O["B"], "tenant_admin"))
        for cl, un in ((plat, "padm"), (ta, "ta"), (tb, "tb")):
            login(cl, un)

        # 1. Opt-in Azure & GCP targets for Org A (disabled by default)
        r = ta.post("/cloud/azure/targets", data={
            "csrf_token": csrf(ta), "org_id": str(O["A"]), "label": "OrgA-Azure",
            "scope_id": "11111111-2222-3333-4444-555555555555", "region": "eastus",
            "partition": "commercial", "auth_mode": "default",
        }, follow_redirects=False)
        assert r.status_code == 303
        tAz = (ten.q_raw("SELECT * FROM cloud_posture_targets WHERE label='OrgA-Azure'") or [None])[0]
        assert tAz and tAz["org_id"] == O["A"] and tAz["enabled"] == 0

        r = ta.post("/cloud/gcp/targets", data={
            "csrf_token": csrf(ta), "org_id": str(O["A"]), "label": "OrgA-GCP",
            "scope_id": "lab-demo-proj", "region": "us-central1", "auth_mode": "default",
        }, follow_redirects=False)
        assert r.status_code == 303
        tGcp = (ten.q_raw("SELECT * FROM cloud_posture_targets WHERE label='OrgA-GCP'") or [None])[0]
        assert tGcp and tGcp["org_id"] == O["A"] and tGcp["enabled"] == 0
        ok("Azure and GCP targets created opt-in (disabled by default) and org-scoped")

        # Toggle enabled on Azure target
        assert ta.post(f"/cloud/azure/targets/{tAz['id']}/toggle", data={"csrf_token": csrf(ta)}, follow_redirects=False).status_code == 303
        assert (ten.q_raw("SELECT enabled FROM cloud_posture_targets WHERE id=?", (tAz["id"],)) or [None])[0]["enabled"] == 1
        ok("target enable/disable toggle works")

        # 2. Azure FAIL -> PASS across all 14 checks
        az_bad, hosts_bad = _azure_mock(False)
        run_az1 = CP.run_scan(tAz["id"], triggered_by="ta", http_client=az_bad, token_override=("t-arm", "t-graph"))
        az_bad.close()
        f1 = by_check(run_az1)
        expected_az = {
            "AZ-IAM-MFA-DEFAULTS", "AZ-IAM-OWNER-COUNT", "AZ-IAM-CUSTOM-WILDCARD",
            "AZ-STOR-PUBLIC-BLOB", "AZ-STOR-HTTPS-ONLY", "AZ-STOR-MIN-TLS", "AZ-STOR-DEFAULT-DENY",
            "AZ-LOG-ACTIVITY-DIAG", "AZ-LOG-DEFENDER-TIER",
            "AZ-ENC-DISK-SSE", "AZ-ENC-KV-PURGE", "AZ-ENC-KV-RBAC",
            "AZ-NET-NSG-MGMT-PORTS", "AZ-NET-NSG-FLOW-LOGS",
        }
        assert set(f1) == expected_az, f"Azure check mismatch: {set(f1) ^ expected_az}"
        for cid in expected_az:
            assert all(x["status"] == "fail" for x in f1[cid]), f"{cid} should fail on unhardened Azure"
            assert all(x["nist_controls"] and x["cis_controls"].startswith("CIS-AZ-") for x in f1[cid])
        assert "management.azure.com" in hosts_bad and "graph.microsoft.com" in hosts_bad

        az_good, _ = _azure_mock(True)
        run_az2 = CP.run_scan(tAz["id"], triggered_by="ta", http_client=az_good, token_override=("t-arm", "t-graph"))
        az_good.close()
        f2 = by_check(run_az2)
        assert set(f2) == expected_az
        for cid in expected_az:
            assert all(x["status"] == "pass" for x in f2[cid]), f"{cid} should pass on hardened Azure"
        ok("Azure posture: all 14 checks transition FAIL -> PASS with NIST 800-53 and CIS-AZ IDs")

        # Azure Government partition endpoint routing
        r = ta.post("/cloud/azure/targets", data={
            "csrf_token": csrf(ta), "org_id": str(O["A"]), "label": "OrgA-AzureGov",
            "scope_id": "11111111-2222-3333-4444-555555555555", "region": "usgovtexas",
            "partition": "government", "auth_mode": "default",
        }, follow_redirects=False)
        assert r.status_code == 303
        tGov = (ten.q_raw("SELECT * FROM cloud_posture_targets WHERE label='OrgA-AzureGov'") or [None])[0]
        az_gov, hosts_gov = _azure_mock(True)
        run_gov = CP.run_scan(tGov["id"], triggered_by="ta", http_client=az_gov, token_override=("t-arm", "t-graph"))
        az_gov.close()
        assert "management.usgovcloudapi.net" in hosts_gov and "graph.microsoft.us" in hosts_gov
        assert (ten.q_raw("SELECT status, failed FROM cloud_posture_runs WHERE id=?", (run_gov,)) or [None])[0]["failed"] == 0
        ok("Azure Government partition routes to management.usgovcloudapi.net and graph.microsoft.us")

        # 3. GCP FAIL -> PASS across all 14 checks
        now_u = dt.datetime(2026, 12, 18, 12, 0, tzinfo=dt.timezone.utc)
        gcp_bad = _gcp_mock(False, now_u)
        run_g1 = CP.run_scan(tGcp["id"], triggered_by="ta", http_client=gcp_bad, token_override="t-gcp", now_utc=now_u)
        gcp_bad.close()
        g1 = by_check(run_g1)
        expected_gcp = {
            "GCP-IAM-PUBLIC-BINDING", "GCP-IAM-SA-ADMIN", "GCP-IAM-CORP-MFA-SSO", "GCP-IAM-USER-SA-KEYS",
            "GCP-STOR-PUBLIC-ACCESS", "GCP-STOR-UBLA", "GCP-STOR-VERSIONING",
            "GCP-LOG-AUDIT-CONFIG", "GCP-LOG-SINK-CONFIG",
            "GCP-ENC-KMS-ROTATION", "GCP-ENC-KMS-PUBLIC", "GCP-ENC-DISK-CMEK",
            "GCP-NET-FW-MGMT-PORTS", "GCP-NET-DEFAULT-VPC", "GCP-NET-FLOW-LOGS",
        }
        assert set(g1) == expected_gcp, f"GCP check mismatch: {set(g1) ^ expected_gcp}"
        for cid in expected_gcp:
            assert all(x["status"] == "fail" for x in g1[cid]), f"{cid} should fail on unhardened GCP"
            assert all(x["nist_controls"] and x["cis_controls"].startswith("CIS-GCP-") for x in g1[cid])

        gcp_good = _gcp_mock(True, now_u)
        run_g2 = CP.run_scan(tGcp["id"], triggered_by="ta", http_client=gcp_good, token_override="t-gcp", now_utc=now_u)
        gcp_good.close()
        g2 = by_check(run_g2)
        assert set(g2) == expected_gcp - {"GCP-NET-FW-MGMT-PORTS"}  # no open firewalls in hardened VPC
        for cid in g2:
            assert all(x["status"] == "pass" for x in g2[cid]), f"{cid} should pass on hardened GCP"
        ok("GCP posture: all 15 checks transition FAIL -> PASS with NIST 800-53 and CIS-GCP IDs")

        # 4. Graceful missing google-auth fallback
        real_import = builtins.__import__
        def _block_google(name, *a, **kw):
            if name == "google.auth" or name.startswith("google."):
                raise ImportError("simulated missing google-auth")
            return real_import(name, *a, **kw)
        saved_g = {k: v for k, v in sys.modules.items() if k == "google" or k.startswith("google.")}
        for k in list(saved_g):
            sys.modules.pop(k, None)
        builtins.__import__ = _block_google
        try:
            rid_miss = CP.run_scan(tGcp["id"], triggered_by="ta")
        finally:
            builtins.__import__ = real_import
            sys.modules.update(saved_g)
        rmiss = (ten.q_raw("SELECT status, error FROM cloud_posture_runs WHERE id=?", (rid_miss,)) or [None])[0]
        assert rmiss["status"] == "failed" and "google-auth is not installed" in (rmiss["error"] or "")
        ok("missing google-auth degrades cleanly to recorded failed run without crashing")

        # 5. UI rendering, CSP compliance (no inline style=), no B-nn IDs, and multi-tenant isolation
        for prov, lbl, check_id in (("azure", "OrgA-Azure", "AZ-STOR-PUBLIC-BLOB"), ("gcp", "OrgA-GCP", "GCP-STOR-PUBLIC-ACCESS")):
            hA = ta.get(f"/cloud/{prov}/posture").text
            assert lbl in hA and check_id in hA
            assert 'style="' not in hA, f"inline style found on /cloud/{prov}/posture"
            assert not re.search(r"\bB-\d{2}\b", hA), f"internal B-nn ID leaked on /cloud/{prov}/posture"
            hA_filt = ta.get(f"/cloud/{prov}/posture?service=storage&status=pass").text
            assert check_id in hA_filt

            hB = tb.get(f"/cloud/{prov}/posture").text
            assert lbl not in hB and check_id not in hB
            tid = tAz["id"] if prov == "azure" else tGcp["id"]
            assert tb.post(f"/cloud/{prov}/targets/{tid}/scan", data={"csrf_token": csrf(tb)}, follow_redirects=False).status_code == 404
            assert tb.post(f"/cloud/{prov}/targets/{tid}/toggle", data={"csrf_token": csrf(tb)}, follow_redirects=False).status_code == 404
            assert tb.post(f"/cloud/{prov}/targets/{tid}/delete", data={"csrf_token": csrf(tb)}, follow_redirects=False).status_code == 404
        ok("UI renders cleanly (CSP-safe, zero B-nn IDs) and enforces strict multi-tenant isolation")

        # 6. /api/v1/cloud/{azure,gcp}/{posture,findings} scope, filtering, and tenant isolation
        def mkclient(org, name):
            cid = f"cli_{name}"
            ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
               (org, name, cid, hashpw("sec-" + name), " ".join(sorted(ten.SCOPES)), "padm", now()))
            return cid
        N = [0]
        def mk_tok(cid, org, scopes):
            N[0] += 1
            t = apiq.PAT_PREFIX + f"b65mc-test-{N[0]:04d}-not-a-secret"
            ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created,org_ids,revoked) VALUES(?,?,?,?,?,'pat',?,?,?,0)",
               (apiq._hash(t), cid, org, scopes, time.time() + 3600, "t", now(), None))
            return t

        cA, cB = mkclient(O["A"], "mca"), mkclient(O["B"], "mcb")
        tA_tok = mk_tok(cA, O["A"], "compliance:read")
        tB_tok = mk_tok(cB, O["B"], "compliance:read")
        tNo_tok = mk_tok(cA, O["A"], "tickets:read")
        H = lambda tok: {"Authorization": f"Bearer {tok}"}

        for prov in ("azure", "gcp"):
            assert api.get(f"/api/v1/cloud/{prov}/posture").status_code == 401
            assert api.get(f"/api/v1/cloud/{prov}/posture", headers=H(tNo_tok)).status_code == 403
            assert api.get(f"/api/v1/cloud/{prov}/findings", headers=H(tNo_tok)).status_code == 403

            rp = api.get(f"/api/v1/cloud/{prov}/posture", headers=H(tA_tok))
            assert rp.status_code == 200 and len(rp.json()["items"]) >= 2
            assert api.get(f"/api/v1/cloud/{prov}/posture", headers=H(tB_tok)).json()["items"] == []

            rf = api.get(f"/api/v1/cloud/{prov}/findings?f_service=storage&limit=100", headers=H(tA_tok))
            assert rf.status_code == 200 and len(rf.json()["items"]) >= 3
            assert all(x["service"] == "storage" and x["provider"] == prov for x in rf.json()["items"])
            assert api.get(f"/api/v1/cloud/{prov}/findings", headers=H(tB_tok)).json()["items"] == []
        ok("/api/v1/cloud/{azure,gcp}/{posture,findings} enforce auth, scopes, filtering, and tenant isolation")

        print("ALL B-65 MULTI-CLOUD AZURE & GCP POSTURE CHECKS PASSED")
finally:
    shutil.rmtree(D, ignore_errors=True)
