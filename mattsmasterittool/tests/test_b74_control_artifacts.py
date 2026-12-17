"""B-74 (Lab - Server): Linux + Windows per-control artifacts, the B-64 status rule, masking, raw SHA-256 and the asset Compliance tab slot.
Script style, temp DB, synthetic fixtures (192.0.2.x, no company names, benchmark ids and levels only)."""
import os, sys, tempfile, re, json, hashlib, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures", "wincfg"))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app.compliance import wincfg as W, linux_evidence as le, control_artifacts as CA
from app.compliance.wincfg import store as wstore
import wintree as T
N = 0
def ok(m):
    global N; N += 1; print("PASS", m)

# ---------------------------------------------------------------- pure: filename-safe ids and names
assert CA.safe_id("V-214518") == "V-214518" and CA.safe_id("AC-2(1)") == "AC-2_1_" and CA.safe_id("SV-254238r1_rule") == "SV-254238r1_rule"
assert CA.safe_id("5.2.4") == "5.2.4" and CA.safe_id("../../etc/passwd") == "_.._etc_passwd" and "/" not in CA.safe_id("a/b\\c:d") and CA.safe_id("") == "_"
ok("control ids are filename-safe: V-214518 unchanged, AC-2(1) -> AC-2_1_, no path parts")
assert CA.artifact_name("AC-2(1)", "srv-a", "Needs review") == "AC-2_1___srv-a__Needs_review.txt"
assert CA.artifact_name("V-214518", "srv-a", "N/A", "json") == "V-214518__srv-a__N_A.json" and CA.artifact_name("V-1", "a b", "Pass") == "V-1__a_b__Pass.txt"
ok("artifact names are <CONTROL-ID>__<hostname>__<status>.<ext>")

# ---------------------------------------------------------------- the one status rule is cstatus (no second implementation here)
from app.compliance import cstatus as CS
TODAY = dt.date(2026, 12, 16)
ACT = {"kind": "Approved deviation", "approved": True, "expires": "2027-01-31"}
assert CA.STATUS_ORDER == tuple(CS.LABEL[x] for x in CS.STATES) == ("Exception", "Fail", "Needs review", "Pass", "N/A")
assert not any(hasattr(CA, n) for n in ("control_status", "combine", "exception_active")), "no duplicate status rule in control_artifacts"
assert CS.control_status(["fail"], [ACT], today=TODAY) == "exception"
assert CS.control_status(["fail"], [dict(ACT, expires="2026-12-15")], today=TODAY) == "fail" and CS.control_status(["fail"], [dict(ACT, expires="2026-12-16")], today=TODAY) == "exception"
assert CS.control_status(["fail"], [dict(ACT, approved=False)], today=TODAY) == "fail"
ok("status comes only from cstatus; Exception only when approved and unexpired (expiry day still counts)")
UND = dict(ACT, expires="")
assert CS.control_status(["fail"], [UND], today=TODAY) == "review" and CS.status_note([UND], today=TODAY) == "Exception needs a review date"
assert CS.control_status(["pass"], [dict(UND, expires=None)], today=TODAY) == "review" and CS.status_note([ACT, UND], today=TODAY) == ""
assert CS.control_status(["fail"], stale=True) == "fail" and CS.control_status(["pass"], stale=True) == "review" and CS.control_status([]) == "review"
assert CS.control_status(["pass", "na"]) == "pass" and CS.control_status(["na"]) == "na" and CS.control_status(["review", "pass"]) == "review"
ok("cstatus: an approved undated exception -> Needs review with 'Exception needs a review date'; Fail beats stale; N/A only when all are N/A")

# ---------------------------------------------------------------- fixtures: secrets that must never leave masked
SECRETS = {"shadow hash": "$6$s4ltS4lt$Q1w2E3r4T5y6U7i8O9p0AaSsDdFfGgHhJjKkLlZzXxCcVvBbNnMm1234567890abcdefghij",
           "md5 hash": "$1$abcdEFGH$0123456789abcdefABCDEF", "snmp community": "C0mmun1tyS3cret", "snmp auth": "AuthK3yValue99",
           "snmp priv": "PrivK3yValue77", "psk": "PskSecretValue42", "private key body": "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ",
           "password": "Hunter2Hunter2xyz", "token": "tok_ABCDEFGH12345678", "bearer": "eyJhbGciOiJIUzI1NiJ9xyzBearer", "api key": "0123456789abcdefFEDCBA",
           "wpa passphrase": "WpaPhrasePlain1", "wpa passphrase quoted": "Wpa Quoted Phrase 2", "wpa psk": "WpaPskQuoted3", "psk quoted": "Hostapd Psk Quoted 5", "psk plain": "HostapdPskPlain7"}
RAW = "\n".join([
    "# collected from 192.0.2.21",
    "root:" + SECRETS["shadow hash"] + ":19700:0:99999:7:::",
    "operator:" + SECRETS["md5 hash"] + ":19700:0:99999:7:::",
    "snmp-server community " + SECRETS["snmp community"] + " RO",
    "snmp-server user mon grp v3 auth sha " + SECRETS["snmp auth"] + " priv aes 128 " + SECRETS["snmp priv"],
    "crypto isakmp key " + SECRETS["psk"] + " address 192.0.2.1",
    "-----BEGIN OPENSSH PRIVATE KEY-----", SECRETS["private key body"], "-----END OPENSSH PRIVATE KEY-----",
    "password=" + SECRETS["password"], "token: " + SECRETS["token"], "Authorization: Bearer " + SECRETS["bearer"], "api_key = " + SECRETS["api key"],
    "wpa_passphrase=" + SECRETS["wpa passphrase"], 'wpa_passphrase="' + SECRETS["wpa passphrase quoted"] + '"', 'wpa_psk="' + SECRETS["wpa psk"] + '"',
    "psk='" + SECRETS["psk quoted"] + "'", "psk=" + SECRETS["psk plain"],
    "PermitRootLogin no", "PASS_MIN_LEN 15", "password requisite pam_pwquality.so retry=3"])
PATTERNS = [re.compile(x) for x in (r"\$(1|5|6|y|2[aby])\$[A-Za-z0-9./]{4,}", r"PRIVATE KEY-----\s*[A-Za-z0-9+/=]{16,}", r"(?i)community\s+(?!<redacted)\S+",
            r"(?i)\bauth\s+(sha|md5)\S*\s+(?!<redacted)\S+", r"(?i)\bpriv\s+(aes|des|3des)\S*(\s+\d+)?\s+(?!<redacted)(?!\d+\s)\S+", r"(?i)isakmp key\s+(?!<redacted)\S+", r"(?i)password\s*[=:]\s*(?!<redacted)\S+",
            r"(?i)token\s*[=:]\s*(?!<redacted)\S+", r"(?i)bearer\s+(?!<redacted)\S+", r"(?i)api_?key\s*[=:]\s*(?!<redacted)\S+", r"(?i)(?<![\w-])(?:wpa[_-]?passphrase|wpa[_-]?psk|psk)\s*=\s*[\"']?(?!<redacted)\S")]
def leaks(b):
    t = b.decode("utf-8", "replace") if isinstance(b, (bytes, bytearray)) else str(b)
    return [k for k, v in SECRETS.items() if v in t] + [p.pattern for p in PATTERNS if p.search(t)]
assert leaks(RAW) and len([k for k, v in SECRETS.items() if v in RAW]) == len(SECRETS)
assert not leaks(CA.mask(RAW)), leaks(CA.mask(RAW))
assert "PermitRootLogin no" in CA.mask(RAW) and "password requisite pam_pwquality.so" in CA.mask(RAW) and "192.0.2.1" in CA.mask(RAW)
assert CA.mask(CA.mask(RAW)) == CA.mask(RAW)
from app.compliance.redact import redact_config
assert CA.mask(RAW) == redact_config(RAW); ok("mask() is the on-screen redaction: every fixture secret removed, settings readable, idempotent")

with TestClient(app) as pa, TestClient(app) as i1, TestClient(app) as fin:
    PW = "Pw-12345678!x"
    from app.p4 import mfa as _mfa; _mfa.user_needs_mfa_enroll = lambda u: False
    def login(cl, un):
        t_ = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t_)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    for un, g, p_ in (("padm", "Admin", 1), ("isso1", "ISSO", 0), ("help1", "Helpdesk", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, p_))
    O = ex("INSERT INTO orgs(name,ts) VALUES(?,?)", ("Org A", now()))
    for un, rl in (("isso1", "isso"), ("help1", "helpdesk")): ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O, rl))
    LX = ex("INSERT INTO assets(name,type,vendor,org_id,ip) VALUES(?,?,?,?,?)", ("lnx-host-a", "Server", "Linux", O, "192.0.2.21"))
    WN = ex("INSERT INTO assets(name,type,vendor,org_id,ip) VALUES(?,?,?,?,?)", ("win-host-a", "Server", "Microsoft", O, "192.0.2.31"))
    EMPTY = ex("INSERT INTO assets(name,type,vendor,org_id,ip) VALUES(?,?,?,?,?)", ("empty-host", "Server", "Linux", O, "192.0.2.41"))
    for c_, un in ((pa, "padm"), (i1, "isso1"), (fin, "help1")): login(c_, un)

    # Linux: plan results (STIG V-IDs), a two-STIG rule, a stale pass, an excepted fail, a CIS B-64 record (ids + level only), an n/a
    meta = lambda ids, title, sev="Medium": {"ctrl_ids": ids, "title": title, "severity": sev}
    r_fail = le.store_result(LX, None, "sshd_permit_root", "P-1", "auto", "fail", "password=" + SECRETS["password"] + " found", {"cfg": (0, RAW, "cat /etc/ssh/sshd_config")}, meta(["V-230296"], "Root SSH login"))
    r_pass = le.store_result(LX, None, "pass_min_len", "P-1", "auto", "pass", "15 >= 15", {"defs": (0, "PASS_MIN_LEN 15\n", "grep PASS_MIN_LEN /etc/login.defs")}, meta(["V-230369", "V-214518"], "Password length"))
    r_two = le.store_result(LX, None, "audit_rule_x", "P-1", "auto", "review", "needs a person", {"aud": (0, "-w /etc/passwd -p wa\n", "auditctl -l")}, meta(["V-214518"], "Audit rule"))
    r_stale = le.store_result(LX, None, "ntp_source", "P-1", "auto", "pass", "chrony ok", {"ntp": (0, "server 192.0.2.5 iburst\n", "chronyc sources")}, meta(["V-230484"], "Time source"))
    ex("UPDATE linux_evid_items SET ts=?, collected_end=? WHERE result_id=?", ("2025-01-01 00:00:00", "2025-01-01T00:00:00Z", r_stale))
    r_exc = le.store_result(LX, None, "fips_mode", "P-1", "auto", "fail", "not enabled", {"fips": (0, "0\n", "cat /proc/sys/crypto/fips_enabled")}, meta(["V-230223"], "FIPS mode"))
    r_na = le.store_result(LX, None, "wireless_off", "P-1", "auto", "na", "no wireless", {"wl": (0, "none\n", "nmcli radio")}, meta(["AC-18(1)"], "Wireless"))
    rec = {"control": "sshd_banner", "profile": "cis_l1", "verdict": "pass", "benchmarks": {"title": "SSH banner", "cis": {"sections": ["5.2.15"], "profiles": ["cis_l1_server"]}}}
    r_cis = le.store_result(LX, None, "sshd_banner@cis_l1", "B64L-cis_l1", "manual", "review", "Proposed PASS", {"b64-record": (0, json.dumps(rec), "record"), "config-excerpt": (0, "Banner /etc/issue.net\n", "excerpt")}, meta([], "SSH banner"))
    le.signoff(r_cis, "isso1", "pass", "checked")
    ex("INSERT INTO profile_deviation(scope_kind,scope_id,setting_key,justification,expires,state,org_id) VALUES(?,?,?,?,?,?,?)", ("asset", LX, "control:V-230223", "hardware waiver", (dt.date.today() + dt.timedelta(days=30)).isoformat(), "approved", O))
    ex("INSERT INTO profile_deviation(scope_kind,scope_id,setting_key,justification,expires,state,org_id) VALUES(?,?,?,?,?,?,?)", ("asset", LX, "control:V-230296", "old waiver", (dt.date.today() - dt.timedelta(days=1)).isoformat(), "approved", O))
    ex("INSERT INTO profile_deviation(scope_kind,scope_id,setting_key,justification,expires,state,org_id) VALUES(?,?,?,?,?,?,?)", ("asset", LX, "control:V-230369", "not decided", (dt.date.today() + dt.timedelta(days=30)).isoformat(), "proposed", O))

    rows = CA.device_controls(LX, domains=("linux",))
    by = {(r["standard"], r["control_id"]): r for r in rows}
    want = {("STIG", "V-230296"): "Fail", ("STIG", "V-230369"): "Pass", ("STIG", "V-214518"): "Needs review", ("STIG", "V-230484"): "Needs review",
            ("STIG", "V-230223"): "Exception", ("STIG", "AC-18(1)"): "N/A", ("CIS", "5.2.15"): "Pass"}
    assert {k: v["status"] for k, v in by.items()} == want, {k: v["status"] for k, v in by.items()}
    ok("Linux per-control mapping: STIG ids from ctrl_ids, CIS section from the B-64 record, statuses by the one rule")
    assert by[("CIS", "5.2.15")]["level"] == "L1" and by[("STIG", "V-214518")]["rules"] == ["audit_rule_x", "pass_min_len"] or sorted(by[("STIG", "V-214518")]["rules"]) == ["audit_rule_x", "pass_min_len"]
    assert by[("STIG", "V-230223")]["exception"]["kind"] == "Approved deviation" and by[("STIG", "V-230223")]["exception"]["active"] and by[("STIG", "V-230296")]["exception"] is None and by[("STIG", "V-230484")]["freshness"] == "stale"
    assert [r["status"] for r in rows] == sorted([r["status"] for r in rows], key=CA.STATUS_ORDER.index); ok("one control from two rules combines; exception expired/proposed ignored; worst first")
    assert all(not leaks(json.dumps(r)) for r in rows) and "found" in by[("STIG", "V-230296")]["results"][0]["reason"]; ok("tab rows carry masked reasons only")

    # Windows: real B-64 records through the store, one signed pass, plus a windows-domain result with secrets
    h = T.baseline("win2022"); T.violate(h, "pol-minimumpasswordlength")
    recs = W.audit(T.bundle(h), ("stig", "cis_l1"), T.PARAMS, platform="win2022", asset=WN, only={"pol-minimumpasswordlength", "pol-passwordcomplexity"})
    wids = wstore.store_records(WN, recs); assert len(wids) == len(recs) >= 3
    cpx = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule='pol-passwordcomplexity'", (WN,), one=True)
    wstore.signoff(cpx["id"], "isso1", "pass", "verified in policy export")
    le.store_result(WN, None, "autologon_secret", "P-W", "auto", "fail", "DefaultPassword present", {"reg": (0, "password=" + SECRETS["password"] + "\napi_key = " + SECRETS["api key"] + "\n", "reg query")},
                    {"ctrl_ids": ["V-253441"], "title": "Autologon"}, domain="windows")
    wrows = CA.device_controls(WN)
    wst = {(r["standard"], r["control_id"]): r["status"] for r in wrows}
    stig_ids = json.loads(cpx["ctrl_ids"]); assert stig_ids and all(wst[("STIG", v)] == "Pass" for v in stig_ids), (stig_ids, wst)
    ml = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule='pol-minimumpasswordlength'", (WN,), one=True)
    assert all(wst[("STIG", v)] == "Needs review" for v in json.loads(ml["ctrl_ids"])); ok("Windows STIG rows: signed -> Pass, unsigned proposal -> Needs review (never auto-scored)")
    cis_rows = [r for r in wrows if r["standard"] == "CIS"]
    assert cis_rows and all(re.fullmatch(r"[0-9.]+", r["control_id"]) and r["level"] for r in cis_rows), cis_rows[:2]
    assert wst[("STIG", "V-253441")] == "Fail" and all(r["evidence_url"] == "/windows-evidence" for r in wrows); ok("Windows CIS rows use section ids + levels only; windows-domain results map too")
    assert CA.device_controls(WN, domains=("linux",)) == [] and CA.device_controls(EMPTY) == []; ok("domains filter and empty device")

    # undated approved exceptions (cstatus): Needs review + "Exception needs a review date", in rows, meta JSON and the tab
    ex("INSERT INTO profile_deviation(scope_kind,scope_id,setting_key,justification,expires,state,org_id) VALUES(?,?,?,?,?,?,?)", ("asset", LX, "control:V-230296", "legacy waiver", "", "approved", O))
    by2 = {(r["standard"], r["control_id"]): r for r in CA.device_controls(LX, domains=("linux",))}
    u_ = by2[("STIG", "V-230296")]
    assert u_["status"] == "Needs review" and u_["state"] == "review" and u_["status_note"] == CS.UNDATED_NOTE == "Exception needs a review date", u_
    assert u_["exception"]["undated"] and not u_["exception"]["active"] and by2[("STIG", "V-230223")]["status_note"] == ""
    ua = {a["control_id"]: a for a in CA.device_artifacts(LX)}["V-230296"]
    um = json.loads(ua["meta_bytes"])
    assert ua["status"] == "Needs review" and ua["status_note"] == CS.UNDATED_NOTE and um["status_note"] == CS.UNDATED_NOTE and "Note: Exception needs a review date" in ua["content"].decode()
    assert ua["filename"].endswith("__Needs_review.txt") and CA.index_row("Org A", ua)["exception"] == CS.UNDATED_NOTE
    tp = i1.get(f"/assets/{LX}").text; slot = tp.split('id="tab-compliance"', 1)[1].split("</section>", 1)[0]
    assert "Exception needs a review date" in slot and 'data-status="Needs review"' in slot
    ok("approved exception without a review date: cstatus gives Needs review + 'Exception needs a review date' in rows, meta JSON, artifact, index row and tab")
    ex("DELETE FROM profile_deviation WHERE scope_id=? AND setting_key='control:V-230296' AND expires=''", (LX,))
    assert {(r["standard"], r["control_id"]): r["status"] for r in CA.device_controls(LX, domains=("linux",))}[("STIG", "V-230296")] == "Fail"
    # caller-supplied exceptions go through the same cstatus checks
    xr = {(r["standard"], r["control_id"]): r for r in CA.device_controls(LX, extra_exceptions=[{"control_id": "V-230296", "approved": True, "expires": None}])}
    assert xr[("STIG", "V-230296")]["status"] == "Needs review" and xr[("STIG", "V-230296")]["status_note"] == CS.UNDATED_NOTE
    xr = {(r["standard"], r["control_id"]): r for r in CA.device_controls(LX, extra_exceptions=[{"control_id": "AC-18(1)", "approved": True, "expires": (dt.date.today() + dt.timedelta(days=5)).isoformat()}])}
    assert xr[("STIG", "AC-18(1)")]["status"] == "Exception"; ok("extra_exceptions are judged by cstatus too (undated -> Needs review, dated -> Exception)")

    # artifacts: masking, raw sha, names, layout, determinism
    for aid, host in ((LX, "lnx-host-a"), (WN, "win-host-a")):
        arts = CA.device_artifacts(aid)
        assert arts and len(arts) == len(CA.device_controls(aid))
        names = [a["filename"] for a in arts]; assert len(set(names)) == len(names)
        for a in arts:
            assert re.fullmatch(r"[A-Za-z0-9._-]+__" + re.escape(host) + r"__(Exception|Fail|Needs_review|Pass|N_A)\.txt", a["filename"]), a["filename"]
            assert a["meta_filename"] == a["filename"][:-4] + ".json" and a["filename"].startswith(CA.safe_id(a["control_id"]) + "__")
            assert not leaks(a["content"]), (a["filename"], leaks(a["content"])); assert not leaks(a["meta_bytes"]), (a["filename"], leaks(a["meta_bytes"]))
            assert a["sha256"] == hashlib.sha256(a["content"]).hexdigest() == a["meta"]["sha256"]
            m = json.loads(a["meta_bytes"]); assert m["status"] == a["status"] and m["control_id"] == a["control_id"] and m["artifact"] == a["filename"] and m["masked"] is True
            for r_ in a["raw"]:
                it = q("SELECT * FROM linux_evid_items WHERE id=?", (r_["item_id"],), one=True)
                assert r_["sha256_raw"] == hashlib.sha256(open(it["path"], "rb").read()).hexdigest() == it["sha256"] == r_["sha256_recorded"] and r_["raw_ok"]
            me = CA.manifest_entries("Org A", a)
            assert me[0]["path"] == CA.export_path("Org A", a) == f"Org_A/{host}/{CA.safe_id(a['standard'])}/{a['filename']}" and me[0]["sha256"] == a["sha256"]
            assert {x["sha256_raw"] for x in me if x["kind"] == "raw-bytes"} == {r_["sha256_raw"] for r_ in a["raw"]}
            ir = CA.index_row("Org A", a); assert list(ir) == ["customer", "hostname", "standard", "control", "status", "exception", "artifact path", "sha256", "checked_at"]
        assert [x["content"] for x in CA.device_artifacts(aid)] == [x["content"] for x in arts] and [x["meta_bytes"] for x in CA.device_artifacts(aid)] == [x["meta_bytes"] for x in arts]
    ok("every Linux and Windows artifact and .json is masked (zero secret patterns), named per spec, laid out <customer>/<host>/<standard>/, deterministic")
    ok("raw-bytes SHA-256 of every stored item is preserved in the manifest entries and matches the recorded B-64 hash")
    la = {a["control_id"]: a for a in CA.device_artifacts(LX)}
    raw_fail = [r_ for r_ in la["V-230296"]["raw"]]; stored = open(q("SELECT path FROM linux_evid_items WHERE id=?", (raw_fail[0]["item_id"],), one=True)["path"], "rb").read()
    assert leaks(stored) and not leaks(la["V-230296"]["content"]) and raw_fail[0]["sha256_raw"] == hashlib.sha256(stored).hexdigest() != la["V-230296"]["sha256"]
    assert "AC-18_1___lnx-host-a__N_A.txt" == la["AC-18(1)"]["filename"] and la["V-230223"]["filename"].endswith("__Exception.txt") and la["V-230223"]["meta"]["exception"]["expires"]
    ok("unredacted stored bytes are masked on export while their raw SHA-256 stays the stored-bytes hash; AC-18(1) -> AC-18_1_")
    ex("INSERT INTO linux_evid_items(result_id,op,command,rc,path,sha256,size,ts,mime) VALUES(?,?,?,?,?,?,?,?,?)", (r_na, "photo", "upload", 0, os.path.join(D, "nope.png"), "ab" * 32, 3, now(), "image/png"))
    pic = os.path.join(D, "pic.png"); open(pic, "wb").write(b"\x89PNG password=" + SECRETS["password"].encode())
    ex("INSERT INTO linux_evid_items(result_id,op,command,rc,path,sha256,size,ts,mime) VALUES(?,?,?,?,?,?,?,?,?)", (r_na, "screenshot", "upload", 0, pic, hashlib.sha256(open(pic, "rb").read()).hexdigest(), 10, now(), "image/png"))
    a = {x["control_id"]: x for x in CA.device_artifacts(LX)}["AC-18(1)"]
    assert not leaks(a["content"]) and "attachment not exported" in a["content"].decode() and "purged or missing" in a["content"].decode()
    assert [r_["included"] for r_ in a["raw"]] == [True, False, False] and a["raw"][2]["raw_ok"] and not a["raw"][1]["raw_ok"]; ok("binary attachments are never exported unmasked; missing files are flagged")

    # asset page Compliance tab slot
    pg = i1.get(f"/assets/{LX}"); assert pg.status_code == 200, pg.status_code; t = pg.text
    assert 'id="asset-tabs"' in t and 'href="#tab-compliance"' in t and 'id="tab-compliance"' in t and 'data-slot="b74-device-compliance"' in t and 'id="tab-overview"' in t
    assert "V-230296" in t and "AC-18(1)" in t and f'href="/devices/{LX}/checklist"' in t and "/evidence/" in t and not leaks(t.split('id="tab-compliance"', 1)[1].split("</section>", 1)[0])
    ok("ISSO sees the Compliance tab with per-control rows, checklist and evidence links")
    pa_t = pa.get(f"/assets/{WN}").text; assert 'id="tab-compliance"' in pa_t and "Needs review" in pa_t; ok("global admin sees the tab")
    hp = fin.get(f"/assets/{LX}")
    if hp.status_code == 200:
        assert "tab-compliance" not in hp.text and 'id="asset-tabs"' not in hp.text and "b74-device-compliance" not in hp.text and "V-230296" not in hp.text
        ok("a user without compliance read sees the asset page with no Compliance tab at all (hidden, not grayed)")
    else: ok(f"a user without compliance read cannot open the asset page ({hp.status_code})")
    assert CA.can_read({"is_platform_admin": True}) and CA.can_read({"group_list": ["Auditor"]}) and CA.can_read({"group_list": ["Server"]})
    assert not CA.can_read({"group_list": ["Helpdesk"]}) and not CA.can_read({"group_list": ["Finance"]}) and not CA.can_read(None); ok("can_read mirrors the evidence pages' read groups")
    e = i1.get(f"/assets/{EMPTY}").text; assert 'id="tab-compliance"' in e and "No Linux or Windows control results" in e; ok("empty device renders the slot cleanly")
    n = pa.get("/assets/0").text; assert "asset-tabs" not in n; ok("new-asset form has no tabs")
print(f"ALL PASS ({N})")
