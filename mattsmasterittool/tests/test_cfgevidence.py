"""B-64 deterministic config-evidence extractor: per-vendor pass / fail / needs-review fixtures, citations that match the redacted artifact, redaction of seeded
secrets, byte-identical re-runs, no sockets, no AI module, parser failure never passes, proposals stored in the shared evidence store with the e-sign pre-filled,
re-audit of a past backup, live vs backup parity, organization lists (platform admin, CSRF). Script style, own temp DB, RFC 5737 addresses only."""
import os, sys, tempfile, re, json, glob, socket, subprocess
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
FX = os.path.join(ROOT, "tests", "fixtures", "b64")
from app.compliance import cfgevidence as cev, cfgfacts
def ok(m): print("PASS", m)
def fx(n): return open(os.path.join(FX, n)).read()

# vendor: (pass fixture, fail fixture, lists that make the pass fixture pass, rules that need a list, rules that are n/a on the pass fixture)
VENDORS = {
    "f5": ("f5_pass.conf", "f5_fail.conf", {"approved_inbound_services": ["tcp/443"], "approved_services": ["httpd", "sshd", "tcp/443"], "approved_suites": ["aes256", "ECDHE+AES-GCM", "modp2048", "sha256"]},
           {"F5BI-AP-300045", "F5BI-AP-300159", "F5BI-FW-300033", "F5BI-VN-300040"}, set(), {"F5BI-DM-300033", "F5BI-DM-300039"}),
    "asa": ("asa_pass.cfg", "asa_fail.cfg", {"approved_inbound_services": ["tcp/https"], "approved_suites": ["aes-256", "group 20", "sha-384", "sha384"], "authorized_egress_services": ["tcp/https", "udp/domain"]},
            {"CASA-FW-000010", "CASA-FW-000170", "CASA-VN-000340"}, set()),
    "ios": ("ios_pass.cfg", "ios_fail.cfg", {"allocated_prefixes": ["192.0.2.128/25"], "authorized_flows": ["permit tcp any host 192.0.2.10 eq 443"], "authorized_groups": ["233.252.0.0/24"], "access_downlink_ports": ["GigabitEthernet3"],
            "multicast_interfaces": ["GigabitEthernet3"], "noc_prefixes": ["192.0.2.0/27"]}, {"CISC-RT-000260", "CISC-RT-000410", "CISC-RT-000510", "CISC-RT-000790", "CISC-RT-000870"}, set()),
    "junos": ("junos_pass.conf", "junos_fail.set", {"approved_mgmt_services": ["netconf", "ssh"], "authorized_audit_roles": ["sec-admin"], "authorized_log_roles": ["auditor", "sec-admin"],
              "authorized_update_classes": ["sec-admin"], "approved_services": ["netconf", "ping", "ssh"], "approved_services_ppsm": ["https"], "authorized_flows": ["allow-web"], "authorized_vpn_peers": ["192.0.2.99"]},
              {"JUSX-DM-000039", "JUSX-DM-000077", "JUSX-DM-000108", "JUSX-DM-000165", "JUSX-AG-000083", "JUSX-AG-000087", "JUSX-AG-000126", "JUSX-VN-000015", "JUSX-VN-000017", "JUSX-VN-000027"}, set()),
    "forti": ("forti_pass.conf", "forti_fail.conf", {"approved_inbound_services": ["HTTPS"], "approved_mgmt_services": ["https", "ping", "ssh"], "authorized_full_access_admins": ["emergency"], "authorized_maintenance_roles": ["super_admin"]},
              {"FNFG-FW-000085", "FNFG-FW-000155", "FGFW-ND-000035", "FGFW-ND-000190", "FGFW-ND-000200"}, set(), {"FGFW-ND-000185"}),
    "pan": ("pan_pass.xml", "pan_fail.xml", {"approved_services_ppsm": ["dns", "ssl", "web-browsing"], "authorized_flows": ["web-in"], "approved_mgmt_services": ["https", "ssh"]}, {"PANW-AG-000038", "PANW-AG-000107", "PANW-NM-000046"}, set()),
}
SECRETS = ("FAKEPHASHVALUE", "FAKEPSKfixture123", "FAKENTPKEYfixture", "FAKESNMPcomm", "FAKETACKEY", "FAKEBGPKEY", "FAKEHASH9", "0811FAKE7")

# ---- fixtures and rule modules use RFC 5737 documentation addresses only
doc_net = re.compile(r"^(192\.0\.2|198\.51\.100|203\.0\.113|233\.252\.0)\.")   # RFC 5737, plus RFC 5771 MCAST-TEST-NET for multicast groups
for f in sorted(glob.glob(FX + "/*")) + sorted(glob.glob(ROOT + "/app/compliance/b64_*.py")) + [ROOT + "/app/compliance/cfgfacts.py", ROOT + "/app/compliance/cfgevidence.py"]:
    for ip in re.findall(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])", open(f).read()):
        assert doc_net.match(ip) or ip.startswith(("0.", "255.")), (f, ip)
ok("fixtures and rule code use RFC 5737 addresses only")

counts = {}
for vendor, (pf, ff, lists, need_list, na_ok, *cmd) in VENDORS.items():
    always = cmd[0] if cmd else set()   # rules that need a show command: needs-review on every fixture
    rids = sorted(r for r in cev.RULES if cev.handles(r, vendor))
    for name, lst, want in ((pf, lists, "pass"), (ff, {k: ["__none__"] for k in lists}, "fail"), (pf, {}, None)):
        d, err = cev.parse(fx(name), vendor, artifact_id="fixture:" + name, collected_at="2026-12-01 00:00:00")
        assert d and not err, (name, err)
        got = {}
        for rid in rids:
            rec = cev.evaluate(rid, d, {}, lst); v = rec["verdict"]; got[rid] = v
            exp = ("review" if rid in need_list else "na" if rid in na_ok else "pass") if want is None else ("na" if want == "pass" and rid in na_ok else want)
            if rid in always: exp = "review"
            assert v == exp, (vendor, name, rid, v, exp, rec["reason"])
            for c in rec["citations"]: assert d.lines[c["line"] - 1].strip()[:300] == c["text"], (rid, c)   # citation line numbers match the redacted artifact
            blob = cev.dumps(rec) + cev.excerpt(rec)
            assert not any(s in blob for s in SECRETS), (rid, [s for s in SECRETS if s in blob])
            assert rec["ai"] == {"enabled": False} and rec["method"] == "deterministic" and rec["artifact"]["sha256"] == cfgfacts.sha(fx(name).replace("\r\n", "\n"))
            assert rec["signoff"]["proposed_verdict"] == (v if v in ("pass", "fail", "na") else None)
            assert cev.dumps(cev.evaluate(rid, d, {}, lst)) == cev.dumps(rec)   # byte-identical re-run
        c = {}
        for v in got.values(): c[v] = c.get(v, 0) + 1
        counts[(vendor, name, "lists" if lst else "no lists")] = c
    assert not any(s in d.red for s in SECRETS)
    ok(f"{vendor}: {len(rids)} rules pass on the pass fixture, fail on the fail fixture, list rules need review without the list; citations match; secrets redacted; re-runs identical")
for k, v in sorted(counts.items()): print("   ", k, dict(sorted(v.items())))


# ---- FGFW-ND-000185 reads MMIT's capture records (meta), not the config
fd, _e = cev.parse(fx("forti_pass.conf"), "forti")
M = lambda **k: {"now": "2026-12-15 12:00:00", "last_pull": "2026-12-14 02:00:00", "pull_ok": True, "jobs": [], "versions": ["2026-12-01 02:00:00"], **k}
ev = lambda m, n=None: cev.evaluate("FGFW-ND-000185", fd, n or {}, {}, meta=m)
old = dict(last_pull="2026-12-01 02:00:00", versions=["2026-12-01 02:00:00"])
assert ev(M())["verdict"] == "pass" and ev(M(**old))["verdict"] == "fail" and ev(M(live_differs=True))["verdict"] == "fail"
assert ev(M(**old, jobs=["2026-12-14T03:00:00"]))["verdict"] == "pass" and ev(M(**old), {"backup_max_age_days": 30})["verdict"] == "pass"
assert ev(M(last_pull=None, pull_ok=False, versions=[]))["verdict"] == "review" and ev(None)["verdict"] == "review" and ev(M(last_pull="2026-12-14 02:00:00", pull_ok=False, versions=[]))["verdict"] == "review"
a, b = ev(M()), ev(M(now="2026-12-16 12:00:00")); assert cev.decision_key(a) == cev.decision_key(b) and a["context"]["evaluated_at"] != b["context"]["evaluated_at"] and cev.dumps(ev(M())) == cev.dumps(a)
assert a["params_used"] == {"backup_max_age_days": 7} and a["signoff"]["proposed_verdict"] == "pass" and a["citations"] == []
ok("FGFW-ND-000185: fresh backup or job passes, a stale one or a config changed since the last backup fails, no records or no history is needs-review; the evaluation time does not change the signed decision")

bare, _e = cev.parse("hostname sw-doc\n!\ninterface GigabitEthernet1\n description uplink\n!\ninterface GigabitEthernet2\n switchport mode access\n!\nend\n", "ios")
assert cev.evaluate("CISC-L2-000090", bare, {}, {})["verdict"] == "review" and cev.evaluate("CISC-L2-000090", bare, {}, {"access_downlink_ports": ["GigabitEthernet2"]})["verdict"] == "fail"
assert cev.evaluate("CISC-L2-000180", bare, {}, {})["verdict"] == "fail" and cev.evaluate("CISC-ND-001450", bare, {}, {})["verdict"] == "fail"
ok("IOS-XE switch: root guard needs a named or described downlink port (otherwise needs-review), a missing spanning-tree mode fails, one logging host fails")

# ---- offline: no socket is opened during parsing and evaluation
real = socket.socket
class NoNet(socket.socket):
    def __init__(self, *a, **k): raise AssertionError("B-64 opened a socket")
socket.socket = NoNet
try:
    for vendor, (pf, *_r) in VENDORS.items():
        d, _ = cev.parse(fx(pf), vendor)
        for rid in cev.RULES:
            if cev.handles(rid, vendor): cev.evaluate(rid, d, {}, {})
finally: socket.socket = real
ok("parsing and evaluation open no socket")

# ---- parser failure is never a pass
for vendor, (pf, *_r) in VENDORS.items():
    body = fx(pf)
    d, err = cev.parse(body[: len(body) // 3], vendor) if vendor == "pan" else cev.parse("garbage line\n", vendor)
    assert d is None and err, (vendor, err)
d, err = cev.parse("x\n", "fortinet-unknown"); assert d is None and "no config parser" in err
ok("truncated or unknown input -> error/insufficient, not pass")

# ---- no AI module is imported by a full B-64 evaluation (fresh interpreter: parse, facts, every rule, record, excerpt)
code = r'''
import os, sys, json
sys.path.insert(0, %r)
from app.compliance import cfgevidence as cev
from app.compliance.cfgfacts import facts
n = 0
for vendor, name in %r:
    d, err = cev.parse(open(os.path.join(%r, name)).read(), vendor); facts(d)
    for rid in sorted(cev.RULES):
        if cev.handles(rid, vendor): cev.dumps(cev.evaluate(rid, d, {}, {})); cev.excerpt(cev.evaluate(rid, d, {}, {})); n += 1
bad = sorted(m for m in sys.modules if m.startswith(("app.p4.aieval", "app.p4.aiprov", "app.main")) or m in ("openai", "anthropic"))
print(json.dumps({"n": n, "bad": bad}))
''' % (ROOT, [(v, f[0]) for v, f in VENDORS.items()] + [(v, f[1]) for v, f in VENDORS.items()], FX)
D2 = tempfile.mkdtemp(); env = dict(os.environ, ITOPS_DB=D2 + "/t.db", DATA_DIR=D2, PYTHONPATH=ROOT)
out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, timeout=300)
assert out.returncode == 0, out.stderr[-2000:]
res = json.loads(out.stdout.strip().splitlines()[-1]); assert res["bad"] == [] and res["n"] >= 2 * len(VENDORS), res
ok(f"{res['n']} evaluations in a fresh interpreter import no AI module and not the web app")

# ---- app level: proposals in the evidence store, page, pre-filled e-sign, past-backup re-audit, live parity, lists (platform admin, CSRF), tenancy
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app.compliance import net_proofs as npf, linux_evidence as le
PW = "Pw-12345678!x"
def login(cl, un):
    m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get("/login").text); cl.post("/login", data={"username": un, "password": PW, "csrf_token": m.group(1)})
def tok(cl):
    t = cl.get("/network-evidence").text
    if "csrf-token" not in t:
        for p in ("/banner", "/banner/after"):
            m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get(p + "?next=/network-evidence").text)
            if m: cl.post(p + "/ack", data={"agree": "1", "next": "/network-evidence", "csrf_token": m.group(1)})
        t = cl.get("/network-evidence").text
    return re.search(r'name="csrf-token" content="([^"]+)"', t).group(1)
with TestClient(app) as plat, TestClient(app) as na, TestClient(app) as nb, TestClient(app) as isso:
    for un, g, pa in (("padm", "Admin", 1), ("neta", "Network", 0), ("netb", "Network", 0), ("isa", "ISSO", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now())) for n in ("A", "B")}
    for un, o in (("neta", "A"), ("netb", "B"), ("isa", "A")): ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O[o], "tenant_admin"))
    A1 = ex("INSERT INTO assets(name,type,vendor,model,org_id) VALUES(?,?,?,?,?)", ("pa-a", "Firewall", "Palo Alto", "PA-440", O["A"]))
    for c, un in ((plat, "padm"), (na, "neta"), (nb, "netb"), (isso, "isa")): login(c, un)
    from app.p4 import netcfg
    v1, _c, _ = netcfg.store(A1, fx("pan_pass.xml"), "test", "tester")
    v2, _c, _ = netcfg.store(A1, fx("pan_fail.xml"), "test", "tester")
    rows = {r["rule"]: r for r in q("SELECT * FROM linux_evid_results WHERE asset_id=? AND bucket='b64' AND id IN (SELECT MAX(id) FROM linux_evid_results GROUP BY asset_id, rule)", (A1,))}
    pan_rules = sorted(r for r in cev.RULES if cev.handles(r, "pan"))
    assert sorted(rows) == pan_rules and all(r["verdict"] == "review" for r in rows.values()), sorted(rows)
    assert rows["PANW-AG-000051"]["proposed_verdict"] == "fail" and rows["PANW-AG-000051"]["proposed_by"] == "rule:b64" and rows["PANW-AG-000038"]["proposed_verdict"] is None
    rec = json.loads(open(q("SELECT path FROM linux_evid_items WHERE result_id=? AND op='b64-record'", (rows["PANW-AG-000051"]["id"],), one=True)["path"]).read())
    vrow = q("SELECT * FROM cfg_versions WHERE id=?", (v2,), one=True)
    assert rec["artifact"]["id"] == f"cfg_versions:{v2}" and rec["artifact"]["collected_at"] == vrow["ts"] and rec["source_kind"] == "backup" and rec["citations"]
    ok("a stored backup creates one B-64 proposal per rule (needs review until signed; proposed verdict and rule:b64 recorded; record names the backup)")

    page = na.get(f"/network-evidence?asset_id={A1}").text
    assert "Proposed: Open" in page and "rule:b64" in page and "Re-audit a past backup" in page and '<option value="fail" selected>' in page
    ok("the page shows the proposal, pre-selects it in the e-sign form and lists past backups")
    ck = q("SELECT 1 FROM linux_evid_results WHERE asset_id=? AND bucket='b64' AND reason LIKE 'Proposed FAIL%'", (A1,), one=True); assert ck

    rid = rows["PANW-AG-000051"]["id"]; t = tok(isso)
    r = isso.post(f"/linux-evidence/{rid}/signoff", data={"decision": "fail", "note": "confirmed from cited lines", "password": PW, "csrf_token": t}, follow_redirects=False)
    assert r.status_code == 303 and le.effective(q("SELECT * FROM linux_evid_results WHERE id=?", (rid,), one=True)) == "fail"
    assert q("SELECT signoff_by FROM linux_evid_results WHERE id=?", (rid,), one=True)["signoff_by"] == "isa"
    ok("a person e-signs the proposal; only then it counts")
    n051 = q("SELECT COUNT(*) n FROM linux_evid_results WHERE asset_id=? AND rule='PANW-AG-000051'", (A1,), one=True)["n"]
    v3, c3, _ = netcfg.store(A1, fx("pan_fail.xml").rstrip() + "\n<!-- unrelated change -->\n", "test", "tester"); assert c3 and v3 != v2
    assert q("SELECT COUNT(*) n FROM linux_evid_results WHERE asset_id=? AND rule='PANW-AG-000051'", (A1,), one=True)["n"] == n051 and le.effective(q("SELECT * FROM linux_evid_results WHERE id=?", (rid,), one=True)) == "fail"
    ok("a newer backup with the same decision (same verdict, found values and cited lines) keeps the signed row; no new signature asked")

    t = tok(na); r = na.post(f"/network-evidence/run/{A1}", data={"version_id": str(v1), "csrf_token": t}, follow_redirects=False); assert r.status_code == 303
    last = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule='PANW-AG-000051' ORDER BY id DESC LIMIT 1", (A1,), one=True)
    rec1 = json.loads(open(q("SELECT path FROM linux_evid_items WHERE result_id=? AND op='b64-record'", (last["id"],), one=True)["path"]).read())
    v1row = q("SELECT * FROM cfg_versions WHERE id=?", (v1,), one=True)
    assert last["proposed_verdict"] == "pass" and rec1["artifact"]["id"] == f"cfg_versions:{v1}" and rec1["artifact"]["collected_at"] == v1row["ts"] and rec1["artifact"]["sha256"] == (v1row["sha"] or rec1["artifact"]["sha256"])
    assert rec1["artifact"]["sha256"] != rec["artifact"]["sha256"]
    ok("re-audit of the older backup records that backup's hash and time, not the latest")
    assert nb.post(f"/network-evidence/run/{A1}", data={"version_id": str(v1), "csrf_token": tok(nb)}, follow_redirects=False).status_code in (403, 404)
    assert na.post(f"/network-evidence/run/{A1}", data={"version_id": str(v1)}, follow_redirects=False).status_code == 403
    ok("re-audit is tenant-scoped and needs the CSRF token")

    live = npf.run_asset(A1, fx("pan_fail.xml"), None, None, "live pull")
    lv = {r["rule"]: r["proposed_verdict"] for r in q("SELECT * FROM linux_evid_results WHERE asset_id=? AND bucket='b64' AND id IN (SELECT MAX(id) FROM linux_evid_results GROUP BY asset_id, rule)", (A1,))}
    assert lv == {k: r["proposed_verdict"] for k, r in rows.items()}, (lv, {k: r["proposed_verdict"] for k, r in rows.items()})
    ok("a live pull and the stored backup of the same config give the same proposals")

    form = {k: str(v) for k, v in npf.params().items()}
    assert na.post("/network-evidence/params", data={**form, "list_approved_services_ppsm": "dns", "csrf_token": tok(na)}, follow_redirects=False).status_code == 403
    assert plat.post("/network-evidence/params", data={**form, "list_approved_services_ppsm": "dns"}, follow_redirects=False).status_code == 403
    _r = plat.post("/network-evidence/params", data={**form, "list_authorized_flows": "a'b", "csrf_token": tok(plat)}, follow_redirects=False); assert "plain%20names" in _r.headers.get("location", ""), (_r.status_code, _r.headers.get("location"), _r.text[:200])
    r = plat.post("/network-evidence/params", data={**form, "list_approved_services_ppsm": "web-browsing, dns\nssl", "list_authorized_flows": "web-in", "csrf_token": tok(plat)}, follow_redirects=False)
    assert r.status_code == 303 and cev.list_values()["approved_services_ppsm"] == ["dns", "ssl", "web-browsing"] and q("SELECT 1 FROM audit WHERE action LIKE '%lists set: approved_services_ppsm, authorized_flows%'", one=True)
    npf.run_asset(A1, fx("pan_pass.xml"), v1)
    assert q("SELECT proposed_verdict FROM linux_evid_results WHERE asset_id=? AND rule='PANW-AG-000038' ORDER BY id DESC LIMIT 1", (A1,), one=True)["proposed_verdict"] == "pass"
    ok("organization lists: platform admin only, CSRF, validated, sorted, audited; a set list turns needs-review into a proposal")

    F1 = ex("INSERT INTO assets(name,type,vendor,model,org_id) VALUES(?,?,?,?,?)", ("fgt-a", "Firewall", "Fortinet", "FortiGate 60F", O["A"]))
    fv, _c, _ = netcfg.store(F1, fx("forti_pass.conf"), "test", "tester")
    fr = {r["rule"]: r for r in q("SELECT * FROM linux_evid_results WHERE asset_id=? AND bucket='b64' AND id IN (SELECT MAX(id) FROM linux_evid_results GROUP BY asset_id, rule)", (F1,))}
    assert sorted(fr) == sorted(r for r in cev.RULES if cev.handles(r, "forti")) and fr["FGFW-ND-000185"]["proposed_verdict"] == "pass" and fr["FGFW-ND-000295"]["proposed_verdict"] == "pass"
    frec = json.loads(open(q("SELECT path FROM linux_evid_items WHERE result_id=? AND op='b64-record'", (fr["FGFW-ND-000185"]["id"],), one=True)["path"]).read())
    assert frec["context"]["records"]["versions"] and frec["artifact"]["id"] == f"cfg_versions:{fv}"
    npf.run_asset(F1, fx("forti_fail.conf"), None, None, "live pull")   # a live config that differs from the stored backup
    assert q("SELECT proposed_verdict FROM linux_evid_results WHERE asset_id=? AND rule='FGFW-ND-000185' ORDER BY id DESC LIMIT 1", (F1,), one=True)["proposed_verdict"] == "fail"
    ok("FortiGate through the app: the backup-freshness rule uses the stored capture records; a live config that differs from the last backup is proposed as a fail")
from app.compliance.redact import redact_config
assert redact_config("    authentication-order [ tacplus password ];").endswith("password ];") and "FAKEHASH9" not in redact_config('set system login user a authentication encrypted-password "$6$FAKEHASH9x$y"')
print("PASS Junos list syntax after the word password stays readable; real Junos hashes are still masked")
print("ALL PASS")

