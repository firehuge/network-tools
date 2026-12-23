"""Regression & performance test for /compliance/workspace & /compliance/crosswalks N+1 fw_controls fix."""
import os
import re
import sys
import tempfile
import time

D = tempfile.mkdtemp()
os.environ["ITOPS_DB"] = os.path.join(D, "t.db")
os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402
from app import content  # noqa: E402
from app.db import ex, hashpw, now, q  # noqa: E402
from app.p4 import crosswalks as CW  # noqa: E402
from app.p4 import compworkspace as W  # noqa: E402
from app.p4 import grc  # noqa: E402

PW = "PerfTest-123456!x"


def test_workspace_and_crosswalks_n1_perf_and_accuracy():
    with TestClient(app) as client:
        # Create admin user and org
        ex(
            "INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)",
            ("perfadmin", hashpw(PW), "Perf Admin", "perfadmin@example.invalid", "Admin", 1),
        )
        org_id = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Perf Org", None, now()))
        ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("perfadmin", org_id, "tenant_admin"))

        # Login
        t = client.get("/login").text
        m = re.search(r'name="csrf_token" value="([^"]+)"', t)
        resp = client.post(
            "/login",
            data={"username": "perfadmin", "password": PW, **({"csrf_token": m.group(1)} if m else {})},
        )
        assert resp.status_code in (200, 302, 303)

        # Enable a crosswalk and overlay so tiles() exercises both summaries
        CW.set_pack_enabled(org_id, "crosswalk", "soc2", True, "perfadmin")
        CW.set_pack_enabled(org_id, "overlay", "fedramp_moderate", True, "perfadmin")

        # Seed 2,000 fw_controls rows with NIST mappings
        controls = []
        nist_pool = ["AC-2", "AC-6", "AU-2", "CM-6", "CM-7", "IA-2", "SC-7", "SC-8", "SI-2", "RA-5"]
        for i in range(2000):
            cid = f"V-{100000 + i}"
            rid = f"SV-{100000 + i}r1_rule"
            nist = nist_pool[i % len(nist_pool)]
            if i == 0:
                # Test multi-NIST string to verify exact first-token grc.ctrl_for parity
                nist = "AC-2, AU-6"
            controls.append(
                dict(
                    ctrl_id=f"CTRL-{i:04d}",
                    vuln_id=cid,
                    rule_id=rid,
                    title=f"Synthetic Control {i}",
                    severity="medium",
                    check_text="check",
                    fix_text="fix",
                    discussion="",
                    family="test",
                    automated=None,
                    baselines="",
                    ccis="",
                    nist=nist,
                )
            )
        fw_id, _ = content.save_framework(
            "stig:perf:synth", "Synthetic Perf STIG", "1.0", "stig", controls, "perf", "", "synthetic"
        )
        assert q("SELECT COUNT(*) n FROM fw_controls WHERE framework_id=?", (fw_id,), one=True)["n"] == 2000

        asset_id = ex(
            "INSERT INTO assets(name,type,ip,org_id,status) VALUES(?,?,?,?,?)",
            ("perf-host-01", "Server", "192.0.2.50", org_id, "active"),
        )
        ex("INSERT INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (asset_id, fw_id))

        # Seed 500 open findings (mix of vuln_id ref, rule_id ref, ctrl_id ref, network-evidence, and kind fallback)
        finding_rows = []
        for i in range(500):
            if i < 200:
                ref, kind, source, cve = f"V-{100000 + i}", "stig", "scanner", ""
            elif i < 350:
                ref, kind, source, cve = f"SV-{100000 + i}r1_rule", "config", "scanner", ""
            elif i < 420:
                ref, kind, source, cve = f"CTRL-{i:04d}", "vuln", "scanner", ""
            elif i < 460:
                ref, kind, source, cve = f"SV-{100000 + i}r1_rule", "stig", "network-evidence", ""
            else:
                ref, kind, source, cve = f"UNMAPPED-{i}", "cert" if i % 2 == 0 else "cve", "scanner", "CVE-2026-0001" if i % 2 else ""
            ex(
                "INSERT INTO findings(asset_id,title,severity,status,ref,kind,cve,source,first_seen,last_seen) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                (asset_id, f"Finding {i}", "Medium", "Open", ref, kind, cve, source, now(), now()),
            )
            finding_rows.append({"ref": ref, "kind": kind, "cve": cve, "source": source})

        # 1. Verify exact NIST posture accuracy against reference grc.ctrl_for + _library_nist
        expected_fails: dict[str, int] = {}
        for f in finding_rows:
            if f["source"] == "network-evidence":
                cids = CW._nist_for_network_ids([f["ref"]])
            else:
                cids = CW._norm_nist(grc.ctrl_for(f) or "")
            for cid in cids:
                expected_fails[cid] = expected_fails.get(cid, 0) + 1

        t0 = time.perf_counter()
        posture = CW.nist_posture(org_id)
        posture_dt = time.perf_counter() - t0
        assert posture_dt < 1.5, f"nist_posture took too long: {posture_dt:.3f}s"

        for cid, exp_n in expected_fails.items():
            got_n = posture.get(cid, {}).get("fail", 0)
            assert got_n == exp_n, f"NIST {cid}: expected {exp_n} fails, got {got_n}"

        # 2. Verify shared posture= matches unshared for both summary functions
        assert CW.list_crosswalks_summary(org_id, posture=posture) == CW.list_crosswalks_summary(org_id)
        assert CW.list_overlays_summary(org_id, posture=posture) == CW.list_overlays_summary(org_id)

        # 3. Verify _route_exists cache populates and matches
        W._ROUTE_EXISTS_CACHE.clear()
        assert W._route_exists("/compliance/workspace") is True
        assert W._route_exists("/nonexistent-route-xyz-999") is False
        assert len(W._ROUTE_EXISTS_CACHE) >= 2

        # 4. Verify live HTTP routes return 200 well under 3s
        t1 = time.perf_counter()
        r_ws = client.get("/compliance/workspace")
        ws_dt = time.perf_counter() - t1
        assert r_ws.status_code == 200, r_ws.status_code
        assert ws_dt < 3.0, f"/compliance/workspace took {ws_dt:.3f}s (limit 3.0s)"

        t2 = time.perf_counter()
        r_cw = client.get("/compliance/crosswalks")
        cw_dt = time.perf_counter() - t2
        assert r_cw.status_code == 200, r_cw.status_code
        assert cw_dt < 3.0, f"/compliance/crosswalks took {cw_dt:.3f}s (limit 3.0s)"
        print(f"PERF OK: posture={posture_dt:.3f}s, /compliance/workspace={ws_dt:.3f}s, /compliance/crosswalks={cw_dt:.3f}s")


if __name__ == "__main__":
    test_workspace_and_crosswalks_n1_perf_and_accuracy()
    print("PASS test_v063_workspace_perf")
