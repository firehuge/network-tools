"""B-64 Windows parsers (B-69 scope: Windows 11, Windows 10, Server 2022, Server 2019; local accounts; read-only live pull over PowerShell or WinRM): deterministic config evidence
from secedit, auditpol, gpresult, registry exports, firewall, BitLocker, Defender, features, services, TPM, local accounts and LAPS.
Fixtures are synthetic (tests/fixtures/wincfg/wintree.py): generic hostnames, the documentation domain example.test, RFC 5737 addresses only. Every control has a pass fixture (the baseline host)
and a fail fixture (the baseline host with one edit). Nothing here touches a Windows host."""
import base64, copy, functools, hashlib, io, json, os, re, socket, subprocess, sys, tarfile, tempfile, zipfile
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db"))
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(os.path.dirname(__file__), "fixtures", "wincfg"))
import pytest
import wintree as T
from app.compliance import wincfg as W
from app.compliance.wincfg import parse as P, bundle as BU, sids

CASES = [("win11", None), ("win10", None), ("win2022", None), ("win2019", None), ("win2022", 5), ("win2019", 5), ("win10", 0), ("win2019", 2)]   # (platform, DomainRole): member, workstation, DC, standalone
IDS = [f"{p}-role{r if r is not None else 'default'}" for p, r in CASES]
ALL_PROFILES = ("stig", "stig_fw", "stig_av", "cis_l2", "mmit")
REVIEW_ON_FAIL = {"chk-antivirus", "chk-firewall-inbound", "chk-gpo-managed", "ur-orphaned-sids"}     # a person decides these; the edit must at least take them off 'pass'

@functools.lru_cache(maxsize=None)
def host(plat, role): return T.baseline(plat, role)
@functools.lru_cache(maxsize=None)
def files(plat, role): return T.render(host(plat, role))
@functools.lru_cache(maxsize=None)
def base_records(plat, role): return W.audit(T.bundle(files(plat, role)), W.PROFILES, T.PARAMS, platform=plat)

def one(h, cid, prof="stig"): return W.audit(T.bundle(h), (prof,), T.PARAMS, platform=h.platform, only={cid})[0]
def hkcu(k): return k["kind"] == "reg" and any(q["hive"] != "HKLM" for q in k["spec"]["reqs"])
def applicable(k, h): return T.applies(k, h)

# ---------------------------------------------------------------- catalog and benchmarks
def test_catalog_has_the_four_stigs_plus_firewall_and_defender_and_counts_are_stable():
    want = {"win11": ("V2R11", 257, 255), "win10": ("V3R6", 267, 265), "win2022": ("V2R11", 277, 275), "win2019": ("V3R7", 283, 281), "winfw": ("V2R2", 21, 21), "winav": ("V2R10", 67, 64)}
    for p, (ver, rules, ctrls) in want.items():
        m = W.CAT["map"][p]; assert W.SOURCES[p]["version"] == ver and len(m) == rules and len({x["control"] for x in m}) == ctrls, p
        assert all(re.fullmatch(r"V-\d{5,6}", x["vid"]) and x["sv"].startswith("SV-") and x["control"] in W.CONTROLS for x in m)
    assert set(W.STIG_PLATFORMS) == {"win11", "win10", "win2022", "win2019"} and "Windows 11" in W.SOURCES["win11"]["stig"] and "Server 2019" in W.SOURCES["win2019"]["stig"]
    assert len(W.CONTROLS) == 521 and sum(1 for c in W.CONTROLS.values() if c["kind"] == "review") == 97

def test_cis_mapping_holds_section_ids_and_levels_only():
    assert "section ids and levels only" in W.CAT["cis_source"]
    n = 0
    for cid, k in W.CONTROLS.items():
        for x in k.get("cis", []):
            n += 1; assert set(x) == {"id", "level"} and re.fullmatch(r"\d+(\.\d+)+", x["id"]) and x["level"] in ("L1", "L2"), cid
    assert n >= 130
    for f in ("catalog.json", "regkeys.json"):
        txt = open(os.path.join(ROOT, "app", "compliance", "wincfg", f), encoding="utf-8").read()
        assert not re.search(r"Ensure '|\(Automated\)|\(Manual\)|Rationale|Remediation:|Profile Applicability", txt), f
    ids = json.load(open(os.path.join(ROOT, "scripts", "cis_ids_wincfg.json"))); assert set(ids) <= {"source", "controls", "meta"} | set(ids)
    assert all(set(x) == {"id", "level"} for v in ids["controls"].values() for x in v)

def test_every_stig_control_is_deterministic_or_needs_review_with_a_reason():
    for cid, k in W.CONTROLS.items():
        if k["kind"] == "review": assert k["reason"] and k["topic"], cid
        else: assert k["kind"] in ("reg", "policy", "userright", "audit", "hand", "fact", "legal_text", "legal_caption", "orphan_sids"), cid
    for cid in W.CONTROLS:
        if W.CONTROLS[cid]["kind"] == "hand": assert W.CONTROLS[cid]["spec"]["check"] in W.ctl.HAND, cid

# ---------------------------------------------------------------- pass fixtures
@pytest.mark.parametrize("plat,role", CASES, ids=IDS)
def test_baseline_host_passes_every_deterministic_control(plat, role):
    h = host(plat, role); recs = base_records(plat, role); bad = []
    assert {r["profile"] for r in recs} == set(W.PROFILES)
    for r in recs:
        k = W.CONTROLS[r["control"]]
        if k["kind"] == "review" or hkcu(k): assert r["verdict"] == "review" or (r["verdict"] == "na" and not applicable(k, h)), (r["control"], r["verdict"])          # no automatic decision / the collecting user's own hive
        elif r["verdict"] == "na": assert not applicable(k, h) or k["kind"] == "hand" or r["profile"].startswith("cis"), (r["control"], r["reason"])
        elif r["verdict"] != "pass": bad.append((r["profile"], r["control"], r["verdict"], r["reason"][:80]))
    assert not bad, bad[:8]

def test_fixture_verdict_counts_per_benchmark():
    got = {}
    for plat, role in CASES[:6]:
        for prof in ("stig", "stig_fw", "stig_av", "cis_l1", "cis_l2", "mmit"):
            rs = [r for r in base_records(plat, role) if r["profile"] == prof]; c = {}
            for r in rs: c[r["verdict"]] = c.get(r["verdict"], 0) + 1
            got[(plat, role, prof)] = (len(rs), c)
    assert got[("win2022", None, "stig")] == (275, {"pass": 200, "na": 39, "review": 36}) and got[("win2019", None, "stig")] == (281, {"pass": 204, "na": 40, "review": 37})
    assert got[("win11", None, "stig")] == (255, {"pass": 229, "review": 25, "na": 1}) and got[("win10", None, "stig")] == (265, {"pass": 238, "review": 26, "na": 1})
    assert got[("win2022", None, "stig_fw")] == (21, {"pass": 21}) and got[("win11", None, "mmit")] == (28, {"pass": 28})
    assert got[("win2022", 5, "stig")][1]["na"] == 14 and got[("win2022", None, "cis_l1")][0] == 103 and got[("win11", None, "cis_l2")][0] == 118

# ---------------------------------------------------------------- the failing edit for every control
@pytest.mark.parametrize("plat,role", CASES[:6], ids=IDS[:6])
def test_every_deterministic_control_fails_when_its_setting_is_edited(plat, role):
    base = host(plat, role); done, bad, n = set(), [], 0
    for prof in ALL_PROFILES:
        for cid in W.controls_for(prof, plat):
            k = W.CONTROLS[cid]
            if cid in done or k["kind"] == "review" or hkcu(k) or not applicable(k, base): continue
            done.add(cid); h = base.clone(); T.violate(h, cid); n += 1
            r = one(h, cid, prof); want = {"review"} if (cid in REVIEW_ON_FAIL or k["kind"] == "legal_caption") else {"fail"}
            if r["verdict"] not in want or not r["facts"]: bad.append((cid, r["verdict"], r["reason"][:80]))
            elif r["verdict"] == "fail": assert r["signoff"]["proposed_verdict"] == "fail" and r["signoff"]["state"] == "proposed"
    assert not bad, bad[:8]
    assert n >= 300

def test_edits_are_isolated_one_edit_changes_one_control():
    base = host("win2022", None); h = base.clone(); T.violate(h, "pol-minimumpasswordlength")
    before = {(r["profile"], r["control"]): r["verdict"] for r in base_records("win2022", None)}
    after = {(r["profile"], r["control"]): r["verdict"] for r in W.audit(T.bundle(h), W.PROFILES, T.PARAMS, platform="win2022")}
    assert {k for k in before if before[k] != after[k]} == {("stig", "pol-minimumpasswordlength"), ("cis_l1", "pol-minimumpasswordlength"), ("cis_l2", "pol-minimumpasswordlength")}

def test_hkcu_values_never_pass_and_missing_hklm_values_fail():
    h = host("win11", None); k = next(c for c, v in W.CONTROLS.items() if hkcu(v) and c in W.controls_for("stig", "win11"))
    r = one(h, k); assert r["verdict"] == "review" and "collecting user" in r["reason"]
    hk = next(c for c in W.controls_for("stig", "win11") if W.CONTROLS[c]["kind"] == "reg" and not hkcu(W.CONTROLS[c]) and not any(q.get("absent_ok") for q in W.CONTROLS[c]["spec"]["reqs"]))
    h2 = h.clone(); q = W.CONTROLS[hk]["spec"]["reqs"][0]; h2.delv(q["hive"], q["path"], q["name"]); r = one(h2, hk); assert r["verdict"] == "fail" and "is not set" in r["reason"]

def test_registry_value_in_an_uncollected_key_is_an_error_not_a_pass_or_a_fail():
    f = dict(files("win2022", None)); keep = {k: v for k, v in f.items() if not k.startswith("reg/")}
    keep["reg/001-empty.reg"] = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Example]\r\n".encode("utf-16")
    recs = {r["control"]: r for r in W.audit(T.bundle(keep), ("stig",), T.PARAMS, platform="win2022")}
    regs = [r for r in recs.values() if W.CONTROLS[r["control"]]["kind"] == "reg" and not hkcu(W.CONTROLS[r["control"]])]
    assert regs and all(r["verdict"] in ("error", "pass", "na") for r in regs)      # pass only through secedit [Registry Values] or an absent_ok default; never fail from a key that was not collected
    assert sum(1 for r in regs if r["verdict"] == "error") > 90 and all(r["signoff"]["proposed_verdict"] is None for r in regs if r["verdict"] == "error")

# ---------------------------------------------------------------- error never passes
def test_missing_or_garbled_inputs_never_pass():
    f = files("win2022", None); keep = {k: v for k, v in f.items() if k in ("os.txt", "collector.txt")}
    recs = W.audit(T.bundle(keep), ALL_PROFILES, T.PARAMS, platform="win2022")
    assert {r["control"] for r in recs if r["verdict"] == "pass"} <= {"chk-servicing-level", "chk-uefi", "chk-os-edition"} | {r["control"] for r in recs if r["profile"] == "cis_l2" and r["control"] in ("chk-servicing-level", "chk-uefi")}
    assert not [r for r in recs if r["verdict"] == "fail"] and sum(1 for r in recs if r["verdict"] == "error") > 400
    import random; rnd = random.Random(7); noise = {k: bytes(rnd.randrange(256) for _ in range(300)) for k in f}
    recs = W.audit(T.bundle(noise), ALL_PROFILES, T.PARAMS, platform="win2022"); assert not [r for r in recs if r["verdict"] == "pass"]
    nul = {k: (b"\x00" * 50 + v[:40]) for k, v in f.items()}; assert not [r for r in W.audit(T.bundle(nul), ALL_PROFILES, T.PARAMS, platform="win2022") if r["verdict"] == "pass"]

def test_a_control_does_not_pass_when_the_file_it_cites_is_removed():
    f = files("win2022", None); recs = base_records("win2022", None); bad = []
    cited = {}
    for r in recs:
        if r["profile"] == "stig" and r["verdict"] == "pass":
            for c in r["citations"]: cited.setdefault(c["file"], set()).add(r["control"])
    names = sorted(cited); regs = [n for n in names if n.startswith("reg/")]; pick = [n for n in names if not n.startswith("reg/")] + regs[::25]
    assert len(pick) >= 12
    for n in pick:
        sub = {k: v for k, v in f.items() if k != n}
        try: got = {r["control"]: r for r in W.audit(T.bundle(sub), ("stig",), T.PARAMS, platform="win2022", only=cited[n])}
        except W.Insufficient: continue
        bad += [(n, c, r["verdict"]) for c, r in got.items() if r["verdict"] == "pass" and all(x["file"] != n for x in r["citations"]) is False]
    assert not bad, bad[:6]

def test_loaders_refuse_unreadable_unsafe_and_oversized_input():
    with pytest.raises(W.Insufficient): W.from_dir(tempfile.mkdtemp(dir=D))
    with pytest.raises(W.Insufficient): W.from_zip(b"not a zip archive at all" * 40)
    with pytest.raises(W.Insufficient): W.from_tar(b"this is not a tar archive at all" * 40)
    data = T.zip_bytes(files("win2022", None)); 
    with pytest.raises(W.Insufficient): W.from_zip(data[: len(data) // 2])
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as z: z.writestr("../evil/secedit.inf", "x"); z.writestr("secedit.inf", "[Unicode]\n")
    with pytest.raises(W.Insufficient): W.from_zip(bio.getvalue())
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w") as t:
        ti = tarfile.TarInfo("/abs/secedit.inf"); ti.size = 3; t.addfile(ti, io.BytesIO(b"abc"))
    with pytest.raises(W.Insufficient): W.from_tar(bio.getvalue())
    with pytest.raises(W.Insufficient): W.from_zip(T.zip_bytes({"readme.txt": b"nothing the rules read"}))

def test_gpresult_with_a_dtd_is_refused_not_expanded():
    f = dict(files("win11", None)); f["gpresult.xml"] = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaaaaaaaaaaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]><Rsop><ComputerResults>&b;</ComputerResults></Rsop>'
    r = one_from(f, "chk-gpo-managed", plat="win11"); assert r["verdict"] in ("error", "review") and r["verdict"] != "pass"

def one_from(fl, cid, prof="stig", plat="win2022"): return W.audit(T.bundle(fl), (prof,), T.PARAMS, platform=plat, only={cid})[0]

# ---------------------------------------------------------------- determinism and input equivalence
def test_same_input_gives_byte_identical_json_and_order_does_not_matter():
    f = files("win2022", None); a = W.dumps(W.audit(T.bundle(f), W.PROFILES, T.PARAMS, platform="win2022")); b = W.dumps(W.audit(T.bundle(dict(reversed(list(f.items())))), W.PROFILES, T.PARAMS, platform="win2022"))
    assert a == W.dumps(W.audit(T.bundle(f), W.PROFILES, T.PARAMS, platform="win2022")) and json.loads(a)[0]["method"] == "deterministic"
    ra, rb = json.loads(a), json.loads(b); assert [(r["control"], r["verdict"], r["reason"], r["citations"]) for r in ra] == [(r["control"], r["verdict"], r["reason"], r["citations"]) for r in rb]
    assert ra[0]["artifact"]["redacted_sha256"] == rb[0]["artifact"]["redacted_sha256"]

def _norm(recs): return [(r["control"], r["profile"], r["verdict"], r["reason"], json.dumps(r["citations"], sort_keys=True), json.dumps(r["facts"], sort_keys=True)) for r in recs]

def frames(fl): return "\r\n".join("@@MMIT F %s %s" % (k, base64.b64encode(v).decode()) for k, v in sorted(fl.items()))

@pytest.mark.parametrize("plat,role", [("win2022", None), ("win11", None), ("win2019", 5)])
def test_directory_zip_tar_and_live_stream_give_the_same_records(plat, role, tmp_path):
    fl = files(plat, role); d = str(tmp_path / "bundle"); T.write_dir(fl, d); tp = str(tmp_path / "b.tar.gz"); T.write_tar(fl, tp); zp = str(tmp_path / "b.zip"); T.write_zip(fl, zp)
    ins = {"dir": W.from_dir(d), "zip": W.from_zip(zp), "tar": W.from_tar(tp), "live": W.from_live(lambda s: (0, frames(fl), "")), "mem": T.bundle(fl)}
    ref = _norm(W.audit(ins["dir"], W.PROFILES, T.PARAMS, platform=plat))
    for nm, b in ins.items():
        assert _norm(W.audit(b, W.PROFILES, T.PARAMS, platform=plat)) == ref, nm
        assert b.artifact()["redacted_sha256"] == ins["dir"].artifact()["redacted_sha256"] and b.source_kind == {"dir": "dir", "live": "live"}.get(nm, "backup")
    assert W.detect_platform(ins["zip"]) == plat
    assert ins["zip"].artifact()["sha256"] == hashlib.sha256(open(zp, "rb").read()).hexdigest() and ins["live"].artifact()["sha256"] == ins["dir"].artifact()["sha256"]

def _norm_nohash(recs): return [(r["control"], r["profile"], r["verdict"], r["reason"], [(c["file"], c["line"], c["text"]) for c in r["citations"]]) for r in recs]

def test_utf16_and_utf8_exports_parse_the_same():
    h = host("win2022", None); a = T.render(h, utf16=True); b = T.render(h, utf16=False)
    assert a["secedit.inf"][:2] == b"\xff\xfe" and b["secedit.inf"][:2] != b"\xff\xfe"
    assert _norm_nohash(W.audit(T.bundle(a), ("stig",), T.PARAMS, platform="win2022")) == _norm_nohash(W.audit(T.bundle(b), ("stig",), T.PARAMS, platform="win2022"))

def test_a_stored_bundle_can_be_re_audited_later_and_ages_use_the_collection_time_not_the_clock():
    aged = {k: next(c for c in W.CONTROLS if W.CONTROLS[c]["kind"] == "hand" and W.CONTROLS[c]["spec"]["check"] == k) for k in ("admin_pw_age", "accounts_unused")}
    mk = lambda when: T.bundle({**files("win2022", None), "collector.txt": f"ToolVersion : b64-windows-1\r\nCollectedAt : {when}\r\n".encode()})
    def run(b, c): return W.audit(b, ("stig",), T.PARAMS, platform="win2022", only={c})
    now_ok, later = mk("2026-12-01T12:00:00"), mk("2028-06-01T00:00:00")
    for k, c in aged.items():
        if c not in W.controls_for("stig", "win2022"): continue
        a, l = run(now_ok, c)[0], run(later, c)[0]
        assert a["verdict"] == "pass" and l["verdict"] == "fail" and l["artifact"]["collected_at"] == "2028-06-01T00:00:00" and a["artifact"]["collected_at"] == "2026-12-01T12:00:00", k
    assert any(c in W.controls_for("stig", "win2022") for c in aged.values()) or any(c in W.controls_for("stig", "win11") for c in aged.values())
    nots = {k: v for k, v in files("win11", None).items() if k != "collector.txt"}
    for c in aged.values():
        if c not in W.controls_for("stig", "win11"): continue
        got = W.audit(T.bundle(nots), ("stig",), T.PARAMS, platform="win11", only={c})[0]
        assert got["verdict"] == "error" and "collection time" in got["reason"]      # no clock fallback

# ---------------------------------------------------------------- the record
def test_record_shape_hashes_and_citations_match_the_redacted_artifact():
    fl = files("win2022", None); b = T.bundle(fl); recs = W.audit(b, W.PROFILES, T.PARAMS, platform="win2022", asset=7)
    assert recs and all(r["method"] == "deterministic" and r["ai"] == {"enabled": False} and r["rule_pack"] == W.PACK and r["parser"] == W.PARSER for r in recs)
    seen = 0
    for r in recs:
        a = r["artifact"]; assert a["sha256"] == b.raw_sha and a["redacted_sha256"] == b.redacted_sha and len(a["sha256"]) == 64 and r["asset"] == 7
        assert r["signoff"]["proposed_by"] == "rule:" + W.PACK and r["verdict_label"] in ("pass", "fail", "needs-review", "not-applicable", "error")
        assert r["signoff"]["state"] == ("proposed" if r["verdict"] in ("pass", "fail", "na") else "needs-review")
        assert (r["signoff"]["proposed_verdict"] is None) == (r["verdict"] in ("review", "error"))
        for c in r["citations"]:
            if c["line"]:
                seen += 1; e = b.entries[c["file"]]; assert c["text"].strip() == e.text[c["line"] - 1].strip() and c["file_sha256"] == e.raw_sha
    assert seen > 300
    bm = next(r for r in recs if r["control"] == "pol-minimumpasswordlength")["benchmarks"]
    assert bm["stig"][0]["vuln_ids"] == ["V-254291"] and bm["cis"]["sections"] and bm["cis"]["levels"] == ["L1"]
    assert "benchmark text" not in W.dumps(recs).lower()

def test_redaction_hides_secrets_but_keeps_line_numbers_and_the_raw_hash():
    f = dict(files("win2022", None)); regname = next(k for k in f if k.startswith("reg/") and k.endswith(".reg")); txt = f[regname].decode("utf-16")
    secrets = ["Sup3rS3cretPw!", "111111-222222-333333-444444-555555-666666-777777-888888", "Aq1Zx2Cv3Bn4Mm5Lk6Jh7Gf8Dd9Ss0Pp"]
    lines = txt.replace("\r\n", "\n").split("\n"); lines.insert(3, '"DefaultPassword"="%s"' % secrets[0]); f[regname] = "\r\n".join(lines).encode("utf-16")
    f["bitlocker-status.txt"] = f["bitlocker-status.txt"] + ("\r\n    Numerical Password:\r\n      ID: {00000000-0000-0000-0000-000000000000}\r\n      Password: %s\r\n" % secrets[1]).encode()
    f["gpresult.xml"] = f["gpresult.xml"].replace(b"</Rsop>", b'<Preferences><User cpassword="%s" name="x"/></Preferences></Rsop>' % secrets[2].encode())
    b = T.bundle(f); recs = W.audit(b, W.PROFILES, T.PARAMS, platform="win2022"); blob = W.dumps(recs) + "".join(W.excerpt(r) for r in recs) + "\n".join("\n".join(e.text) for e in b.entries.values())
    assert not [s for s in secrets if s in blob]
    assert b.entries[regname].text[3] == '"DefaultPassword"="<redacted>"' and len(b.entries[regname].text) == len(P.split_lines(P.decode(f[regname])))      # same line numbers as the raw export
    clean = T.bundle(files("win2022", None)); assert b.redacted_sha != clean.redacted_sha and b.raw_sha != clean.raw_sha
    r0 = W.audit(b, ("stig",), T.PARAMS, platform="win2022", only={"pol-minimumpasswordlength"})[0]; assert r0["verdict"] == "pass" and r0["citations"][0]["line"] == W.audit(clean, ("stig",), T.PARAMS, platform="win2022", only={"pol-minimumpasswordlength"})[0]["citations"][0]["line"]

def test_not_applicable_and_needs_review_fixtures():
    dc = {r["control"]: r for r in base_records("win2022", 5)}; mem = {r["control"]: r for r in base_records("win2022", None) if r["profile"] == "stig"}
    member_only = [c for c, k in W.CONTROLS.items() if k.get("role") == "member" and c in mem]; dc_only = [c for c, k in W.CONTROLS.items() if k.get("role") == "dc" and c in mem]
    assert member_only and dc_only and all(mem[c]["verdict"] == "pass" for c in member_only) and all(mem[c]["verdict"] == "na" and "domain controller" in mem[c]["reason"].lower() for c in dc_only)
    standalone = {r["control"]: r for r in base_records("win10", 0) if r["profile"] == "stig"}
    assert standalone["chk-os-edition"]["verdict"] == "na" and standalone["chk-no-local-users-on-domain"]["verdict"] == "na" if "chk-no-local-users-on-domain" in standalone else True
    review = {c: r for c, r in mem.items() if W.CONTROLS[c]["kind"] == "review"}; r = next(x for x in review.values() if x["verdict"] != "na")
    assert r["verdict"] == "review" and r["reason"] and r["signoff"]["state"] == "needs-review" and r["signoff"]["proposed_verdict"] is None

def test_organization_parameters_decide_the_judgement_controls_and_unset_ones_stay_review():
    f = files("win2022", None); cid = next(c for c in W.controls_for("stig", "win2022") if W.CONTROLS[c]["kind"] == "hand" and W.CONTROLS[c]["spec"]["check"] == "group_roster" and W.CONTROLS[c]["spec"]["group"] == "Administrators" and W.CONTROLS[c].get("role") != "dc")
    r = W.audit(T.bundle(f), ("stig",), {}, platform="win2022", only={cid})[0]; assert r["verdict"] == "review" and "authorized_administrators" in r["reason"]
    assert W.audit(T.bundle(f), ("stig",), {"authorized_administrators": "administrator"}, platform="win2022", only={cid})[0]["verdict"] == "pass"
    assert W.audit(T.bundle(f), ("stig",), {"authorized_administrators": "someoneelse"}, platform="win2022", only={cid})[0]["verdict"] == "fail"
    ntp = next(c for c in W.controls_for("stig", "win2022") if W.CONTROLS[c]["kind"] == "hand" and W.CONTROLS[c]["spec"]["check"] == "ntp_source")
    assert W.audit(T.bundle(f), ("stig",), {}, platform="win2022", only={ntp})[0]["verdict"] == "review"

def test_platform_detection_and_the_stig_profile_needs_a_platform():
    for plat, role in CASES[:4]: assert W.detect_platform(T.bundle(files(plat, role))) == plat
    no_os = {k: v for k, v in files("win2022", None).items() if k != "os.txt"}
    assert W.detect_platform(T.bundle(no_os)) is None
    with pytest.raises(ValueError): W.audit(T.bundle(no_os), ("stig",), T.PARAMS)
    assert W.audit(T.bundle(no_os), ("stig",), T.PARAMS, platform="win2019", only={"pol-minimumpasswordlength"})[0]["platform"] == "win2019"       # the operator can say which STIG to use

# ---------------------------------------------------------------- parsers
def test_reg_parser_handles_utf16_continuations_multi_sz_deleted_values_and_defaults():
    txt = ('Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Example\\Key]\r\n"Num"=dword:0000000a\r\n"Text"="a\\\\b \\"q\\""\r\n@="default"\r\n"Gone"=-\r\n'
           '"Multi"=hex(7):41,00,42,00,00,00,\\\r\n  43,00,00,00,00,00\r\n"Bin"=hex:01,02,\\\r\n  03\r\n\r\n[-HKEY_LOCAL_MACHINE\\SOFTWARE\\Example\\Deleted]\r\n')
    rs = P.RegStore(); rs.add("a.reg", P.parse_reg(P.split_lines(P.decode(txt.encode("utf-16")))))
    g = lambda n: rs.get("HKLM", "SOFTWARE\\Example\\Key", n)
    assert g("Num")[0] == "found" and g("Num")[1].value == 10 and g("Num")[1].kind == "dword"
    assert g("Text")[1].value == 'a\\b "q"' and g("Multi")[1].value == ["AB", "C"] and g("Missing")[0] == "absent" and rs.get("HKLM", "SOFTWARE\\Other", "x")[0] == "uncovered"
    assert g("Num")[1].line == 4 and g("Multi")[1].line == 8 or g("Multi")[1].line > 4

def test_secedit_auditpol_bitlocker_and_principal_parsers():
    inf = P.parse_inf(P.split_lines(P.decode(T.render(host("win2022", None))["secedit.inf"])))
    assert inf.has("System Access") and inf.get("System Access", "MinimumPasswordLength")[1] == "14" and inf.has("Privilege Rights")
    assert P.split_principals("*S-1-5-32-544,*S-1-5-21-2000000001-2000000002-2000000003-512, Guest ,") == ["*S-1-5-32-544", "*S-1-5-21-2000000001-2000000002-2000000003-512", "Guest"]
    ap = P.parse_auditpol(P.split_lines("Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\r\nHOST01,System,Audit Policy Change,{x},Success and Failure,\r\n".replace("\r\n", "\n")))
    assert ap["policy change"][1] == "Success and Failure" and P.audit_key("Audit Audit Policy Change") == "policy change"
    vols = P.parse_bde(T.render(host("win2022", None))["bitlocker-status.txt"].decode().split("\r\n"))
    assert vols and vols[0]["mount"].startswith("C") and "on" in vols[0]["protection status"].lower()
    lp = "S-1-5-21-1000000001-1000000002-1000000003"
    assert sids.key_of("*S-1-5-32-544", lp, {}) == sids.key_of("Administrators", lp, {}) and sids.key_of("*" + lp + "-1001", lp, {}) == "local:1001"
    assert sids.key_of("*S-1-5-21-2000000001-2000000002-2000000003-512", lp, {}) == sids.key_of("Domain Admins", lp, {}) == "domain:512"

def test_user_rights_domain_variants_and_local_account_sids():
    h = host("win2022", None).clone(); cid = next(c for c in W.controls_for("stig", "win2022") if W.CONTROLS[c]["kind"] == "userright" and W.CONTROLS[c]["spec"]["mode"] == "include" and any(p.get("domain_only") for p in W.CONTROLS[c]["spec"]["principals"]))
    assert one(h, cid)["verdict"] == "pass"
    h.os["PartOfDomain"] = "False"; h.os["DomainRole"] = "2"; r = one(h, cid); assert r["verdict"] == "pass"      # a standalone server is not asked for the domain-only groups
    h2 = host("win2022", None).clone(); h2.os.pop("PartOfDomain"); h2.os.pop("DomainRole"); r = one(h2, cid); assert r["verdict"] == "error" and "DomainRole" in r["reason"]      # unknown role: not scored

# ---------------------------------------------------------------- the collector and the live pull
PS1 = os.path.join(ROOT, "app", "compliance", "wincfg", "Collect-MmitWindowsEvidence.ps1")
ALLOWED_CMDLETS = {"New-PSSessionOption", "Select-Object", "Out-String", "Sort-Object", "Format-List", "Join-Path", "New-Object", "Test-Path", "Out-Null", "Get-WindowsFeature", "Get-CimInstance", "Get-WindowsOptionalFeature", "Get-WindowsCapability",
                   "Get-Volume", "Get-Tpm", "Get-NetFirewallRule", "Get-NetFirewallProfile", "Get-MpPreference", "Get-MpComputerStatus", "Get-LocalUser", "Get-LocalGroup", "Get-LocalGroupMember", "Get-ItemProperty",
                   "Get-Date", "Get-Credential", "Get-ComputerInfo", "Get-Command", "Confirm-SecureBootUEFI", "Write-Output", "Write-Error", "Where-Object", "Invoke-Command", "Compress-Archive", "ConvertTo-Csv",
                   "Get-BitLockerVolume", "Keep-Text", "Keep-File", "Write-Bundle", "Collect-MmitWindowsEvidence", "ForEach-Object", "Measure-Object"}

def _code(txt):
    txt = re.sub(r"<#.*?#>", "", txt, flags=re.S); return "\n".join(re.sub(r"(^|\s)#.*$", "", l) for l in txt.split("\n"))

def test_collector_is_read_only_and_uses_only_known_commands():
    code = _code(open(PS1, encoding="utf-8").read())
    toks = set(re.findall(r"\b([A-Z][a-z]+-[A-Z][A-Za-z]+)\b", re.sub(r"'[^'\n]*'", "''", code)))
    assert toks <= ALLOWED_CMDLETS, sorted(toks - ALLOWED_CMDLETS)
    assert not re.search(r"\b(Set|Remove|Add|Enable|Disable|Start|Stop|Restart|Install|Uninstall|Update|Register|Unregister|Clear|Reset|Import|Grant|Revoke|Rename|Move|Copy|Out-File|Export|Invoke-Expression|Invoke-WebRequest|Invoke-RestMethod|Set-Content|Add-Content|Disable-WSManCredSSP|Enable-PSRemoting)-", code)
    assert not re.search(r"\b(iex|curl|wget|netsh|sc\.exe|net\.exe|icacls|takeown|schtasks|wevtutil|bcdedit|fsutil|Start-Process)\b", code)
    nat = re.findall(r"(?<![\w.'\\-])(secedit|auditpol|gpresult|reg|manage-bde)\s+((?:/|-|export)[^\n|)]*)", code)
    assert {n for n, _ in nat} == {"secedit", "auditpol", "gpresult", "reg", "manage-bde"}
    for n, a in nat:
        assert {"secedit": a.startswith("/export "), "auditpol": a.startswith("/get "), "gpresult": a.startswith("/scope computer /x "), "reg": a.startswith("export "), "manage-bde": a.startswith("-status")}[n], (n, a)
    assert code.count("::Delete(") == 1 and "[System.IO.Directory]::Delete($tmp, $true)" in code and "WriteAllBytes($p" in code
    assert not re.search(r"(?i)-Authentication\s+(Basic|CredSSP)|AllowUnencrypted|TrustedHosts|Set-WSMan|ConvertTo-SecureString|-Password\b", code)
    assert "[switch]$Stream" in code and "[switch]$UseSSL" in code and "[string[]]$ComputerName" in code and "PSCredential]$Credential" in code
    assert "ReadOnly" in open(PS1, encoding="utf-8").read() or "READ-ONLY" in open(PS1, encoding="utf-8").read()

def test_collector_registry_list_is_generated_from_the_catalog_and_matches_it():
    txt = open(PS1, encoding="utf-8").read(); body = txt.split("#REGKEYS-BEGIN")[1].split("#REGKEYS-END")[0]
    listed = re.findall(r"^\s+'([^']+)'\s*$", body, flags=re.M); keys = json.load(open(os.path.join(ROOT, "app", "compliance", "wincfg", "regkeys.json")))
    assert listed == keys and len(keys) >= 100
    need = {(q["hive"] + "\\" + q["path"]).lower() for c in W.CONTROLS.values() if c["kind"] in ("reg", "legal_text", "legal_caption") for q in (c["spec"]["reqs"] if "reqs" in c["spec"] else [c["spec"]])}
    roots = [k.lower() for k in keys]; assert all(any(n == r or n.startswith(r + "\\") for r in roots) for n in need), [n for n in need if not any(n == r or n.startswith(r + "\\") for r in roots)][:3]
    tmpl = open(os.path.join(ROOT, "scripts", "wincfg_collector.ps1.tmpl"), encoding="utf-8").read(); assert tmpl.replace("#REGKEYS-LIST", "\n".join("  '" + k + "'" for k in keys)) == txt
    assert not re.search(r"(?m)^'@", txt)      # the live wrapper embeds the script in a here-string

def test_live_pull_wraps_the_script_and_runs_it_through_any_runner():
    seen = []
    def runner(script): seen.append(script); return 0, frames(files("win2022", None)) + "\r\n@@MMIT E members of Example unavailable\r\n", ""
    b = W.from_live(runner); assert len(seen) == 1 and seen[0].startswith("& ([scriptblock]::Create(@'") and seen[0].rstrip().endswith("-Stream") and W.collector_text() in seen[0]
    assert b.source_kind == "live" and b.collect_errors == ["members of Example unavailable"] and W.audit(b, ("stig",), T.PARAMS, platform="win2022")
    with pytest.raises(W.Insufficient): W.from_live(lambda s: (1, "", "access denied"))
    with pytest.raises(W.Insufficient): W.from_live(lambda s: (0, "@@MMIT F os.txt ***not-base64***", ""))
    with pytest.raises(W.Insufficient): W.parse_live_stream("@@MMIT F ../x ZGF0YQ==")

def test_winrm_and_psrp_adapters_are_duck_typed_and_import_nothing():
    class Res: status_code = 0; std_out = frames(files("win2022", None)).encode(); std_err = b""
    class Sess:
        def __init__(self): self.n = 0
        def run_ps(self, s): self.n += 1; return Res()
    s = Sess(); assert W.from_live(W.winrm_runner(s)).source_kind == "live" and s.n == 1
    class Streams: error = []
    class Cli:
        def execute_ps(self, s): return frames(files("win2022", None)), Streams(), False
    assert W.from_live(W.psrp_runner(Cli())).source_kind == "live"
    class Bad:
        def execute_ps(self, s): return "", type("S", (), {"error": ["boom"]})(), True
    with pytest.raises(W.Insufficient): W.from_live(W.psrp_runner(Bad()))
    assert W.psrp_runner(Bad())("x")[0] == 1
    code = "import sys; from app.compliance import wincfg; assert not [m for m in sys.modules if m.split('.')[0] in ('winrm', 'pypsrp', 'requests', 'paramiko', 'smbprotocol')], 'network libs'; print('ok')"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT, timeout=120); assert out.returncode == 0 and out.stdout.startswith("ok"), out.stderr[-300:]

# ---------------------------------------------------------------- offline, no AI, scrub
def test_no_ai_module_is_imported_and_the_web_app_is_not_loaded():
    code = ("import sys, tempfile; sys.path.insert(0, %r); sys.path.insert(0, %r)\n"
            "import wintree as T\nfrom app.compliance import wincfg as W\n"
            "recs = W.audit(T.bundle(T.baseline('win2022')), W.PROFILES, T.PARAMS, platform='win2022')\n"
            "bad = [m for m in sys.modules if m.split('.')[-1] in ('aieval', 'aiprov') or (m.startswith(('openai', 'anthropic', 'app.main', 'fastapi', 'torch', 'app.p4')) and m not in ('app.p4', 'app.p4.cfgredact'))]\n"
            "assert not bad, bad\nassert all(r['ai'] == {'enabled': False} for r in recs)\nprint('ok', len(recs))\n") % (ROOT, os.path.join(os.path.dirname(__file__), "fixtures", "wincfg"))
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT, timeout=240)
    assert out.returncode == 0 and out.stdout.startswith("ok"), out.stderr[-400:]

def test_the_audit_opens_no_socket(monkeypatch):
    def boom(*a, **k): raise AssertionError("network access")
    monkeypatch.setattr(socket, "socket", boom); monkeypatch.setattr(socket, "create_connection", boom); monkeypatch.setattr(socket, "getaddrinfo", boom)
    assert W.audit(T.bundle(files("win2019", None)), W.PROFILES, T.PARAMS, platform="win2019")

def test_fixtures_catalog_and_docs_use_documentation_addresses_and_generic_names_only():
    ip = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b"); flist = [os.path.join(ROOT, "tests", "fixtures", "wincfg", "wintree.py"), os.path.join(ROOT, "tests", "test_wincfg.py"), PS1,
        os.path.join(ROOT, "docs", "handoff", "WINDOWS-CONFIG-EVIDENCE-B64-STATUS.md")]
    for dp, _, fns in os.walk(os.path.join(ROOT, "app", "compliance", "wincfg")): flist += [os.path.join(dp, f) for f in fns if f.endswith((".py", ".json", ".ps1"))]
    bad = []
    for f in flist:
        if not os.path.exists(f): continue
        for m in ip.finditer(open(f, encoding="utf-8", errors="ignore").read()):
            a, b_, c, d = (int(x) for x in m.groups())
            if a > 255 or b_ > 255 or c > 255 or d > 255 or a == 0: continue
            if (a, b_, c) in ((192, 0, 2), (198, 51, 100), (203, 0, 113)) or m.group(0) in ("127.0.0.1", "255.255.255.255"): continue
            if a in (10, 192, 172, 169) or (a, b_) == (100, 64) or m.group(0).startswith(("4.18.", "10.0.", "5.00", "1.0.")): 
                if not m.group(0).startswith(("10.0.", "4.18.")): bad.append((os.path.basename(f), m.group(0)))
    assert not bad, bad[:6]
    words = re.compile("(?i)\\b(" + "|".join(["its" + "upplier", "vir" + "ginia", "cs" + "ra", "at" + "os\\b", "fire" + "huge", "mc" + "hugh", "fi" + "rem\\b", "vi" + "ta\\."]) + ")")
    for f in flist[:1] + [PS1] + [os.path.join(ROOT, "app", "compliance", "wincfg", x) for x in os.listdir(os.path.join(ROOT, "app", "compliance", "wincfg")) if x.endswith(".py")]:
        assert not words.search(open(f, encoding="utf-8", errors="ignore").read()), f

# ---------------------------------------------------------------- command line
def test_command_line_prints_a_summary_and_json(tmp_path, capsys):
    from app.compliance.wincfg.__main__ import main
    d = str(tmp_path / "root"); T.write_dir(files("win2022", None), d); out = str(tmp_path / "o.json")
    assert main([d, "--profile", "stig,stig_fw,cis_l1", "--json", out, "--param", "authorized_administrators=administrator"]) == 0
    txt = capsys.readouterr().out; assert "DISA STIG Windows Server 2022: 275 controls" in txt and "sha256" in txt and "platform win2022" in txt and len(json.load(open(out))) == 275 + 21 + 103
    assert main([d, "--profile", "stig", "--platform", "win2019", "--only", "pol-minimumpasswordlength", "--text"]) == 0 and "Windows Server 2019" in capsys.readouterr().out
    assert main([str(tmp_path / "nothing")]) == 2 and main([d, "--profile", "bogus"]) == 2
    z = str(tmp_path / "b.zip"); T.write_zip(files("win11", None), z); assert main([z, "--profile", "stig"]) == 0 and "Windows 11" in capsys.readouterr().out

# ---------------------------------------------------------------- sign-off flow (needs the database) and the page
def test_records_become_e_sign_proposals_and_only_a_person_can_sign():
    from app import db
    from app.compliance import linux_evidence as le
    from app.compliance.wincfg import store
    db.init()
    with db.conn() as c: c.executescript(le.SCHEMA)
    aid = db.ex("INSERT INTO assets(name,type) VALUES('win-fixture-host','server')"); lin = db.ex("INSERT INTO assets(name,type) VALUES('lin-fixture-host','server')")
    h = host("win2022", None).clone(); T.violate(h, "pol-minimumpasswordlength")
    only = {"pol-minimumpasswordlength", "chk-gpo-managed", "pol-lockoutbadcount", "reg-hklm-legalnoticecaption"}
    recs = W.audit(T.bundle(h), ("stig",), T.PARAMS, platform="win2022", only=only, asset=aid) + W.audit(T.bundle(h), ("cis_l1",), T.PARAMS, platform="win2022", only={"pol-minimumpasswordlength"}, asset=aid)
    ids = store.store_records(aid, recs)
    rows = {r["rule"]: r for r in db.q("SELECT * FROM linux_evid_results WHERE asset_id=?", (aid,))}
    fail = rows["pol-minimumpasswordlength"]
    assert fail["domain"] == "windows" and fail["plan_id"] == "B64W-stig" and fail["verdict"] == "review" and fail["proposed_verdict"] == "fail" and fail["proposed_by"] == "rule:" + W.PACK
    assert fail["reason"].startswith("Suggested: Failed (by the automatic check; a person must sign it off)") and json.loads(fail["ctrl_ids"]) == ["V-254291"] and le.effective(fail) == "review"     # nothing counts until a person signs
    assert rows["pol-minimumpasswordlength@cis_l1"]["plan_id"] == "B64W-cis_l1" and json.loads(rows["pol-minimumpasswordlength@cis_l1"]["ctrl_ids"]) == []
    assert db.q("SELECT COUNT(*) AS n FROM linux_evid_results WHERE asset_id=? AND COALESCE(domain,'linux')='linux'", (aid,), one=True)["n"] == 0          # never mixed into the Linux page
    items = db.q("SELECT * FROM linux_evid_items WHERE result_id=?", (fail["id"],)); assert {i["op"] for i in items} == {"config-excerpt", "b64-record"} and all(len(i["sha256"]) == 64 for i in items)
    assert any(recs[0]["artifact"]["sha256"] in i["command"] for i in items) and all(os.path.exists(i["path"]) for i in items)
    for who in ("rule:b64-windows-1", "windows-evidence", "linux-evidence"):
        with pytest.raises(ValueError): store.signoff(fail["id"], who, "pass", "x")
    with pytest.raises(ValueError): store.signoff(fail["id"], "alice", "pass", "")
    assert store.store_records(aid, recs) == ids
    with pytest.raises(ValueError): store.signoff(db.ex("INSERT INTO linux_evid_results(asset_id,rule,plan_id,bucket,verdict,reason,ts,domain) VALUES(?,?,?,?,?,?,?,?)", (lin, "x", "P", "manual", "review", "r", db.now(), "linux")), "alice", "pass", "n")
    assert store.signoff(fail["id"], "alice", "fail", "confirmed") == "fail"
    again = W.audit(T.bundle(h), ("stig",), T.PARAMS, platform="win2022", only={"pol-minimumpasswordlength"}, asset=aid)
    r2 = db.q("SELECT * FROM linux_evid_results WHERE id=?", (store.store_record(aid, again[0]),), one=True); assert r2["signoff_by"] == "alice" and r2["id"] == fail["id"]
    h3 = h.clone(); h3.pset("System Access", "MinimumPasswordLength", "5"); changed = W.audit(T.bundle(h3), ("stig",), T.PARAMS, platform="win2022", only={"pol-minimumpasswordlength"}, asset=aid)
    r3 = db.q("SELECT * FROM linux_evid_results WHERE id=?", (store.store_record(aid, changed[0]),), one=True); assert r3["signoff_by"] is None and r3["id"] != fail["id"]
    err = W.audit(T.bundle({k: v for k, v in files("win2022", None).items() if k != "secedit.inf"}), ("stig",), T.PARAMS, platform="win2022", only={"pol-minimumpasswordlength"}, asset=aid)[0]
    assert err["verdict"] == "error"; er = db.q("SELECT * FROM linux_evid_results WHERE id=?", (store.store_record(aid, err),), one=True)
    assert er["verdict"] == "review" and er["reason"].startswith("Could not be checked (input missing or unreadable; not scored)") and er["proposed_verdict"] is None and le.effective(er) == "review"

def test_windows_evidence_page_and_links_are_registered():
    from app.p4 import linuxevid
    paths = {getattr(r, "path", "") for r in linuxevid.router.routes}
    assert linuxevid.PAGE["windows"] == "/windows-evidence" and "/windows-evidence" in paths and "/linux-evidence/{rid}/signoff" in paths
    tpl = open(os.path.join(ROOT, "app", "templates", "linux_evidence.html"), encoding="utf-8").read(); assert "Windows evidence" in tpl and 'domain == "windows"' in tpl
    assert all(w in tpl for w in ("Needs your sign-off", "Passed", "Failed"))
    from app import nav, nav_registry as R      # Compliance phase 2: the evidence pages are details under Compliance > Devices (no menu item of their own)
    for h, l in (("/linux-evidence", "Linux servers"), ("/network-evidence", "Network devices"), ("/windows-evidence", "Windows computers")):
        p = R.PAGE_BY_HREF[h]; assert p.kind == "detail" and p.parent == "/compliance/devices" and p.label == l, p
        assert R.page_for(h, live=False).href == "/compliance/devices" and R.page_for(h, live=False).hub == "compliance"
    assert "/compliance/devices" in [h for h, _l in nav.HUBS["compliance"]]
    side = [l for s in nav.menu_for({"username": "a", "is_platform_admin": True, "is_admin": True, "group_list": ["Admin"]}, "/")["sections"] for _h, l in s["links"]]
    assert R.HUB_BY_KEY["compliance"].label in side and not {"Linux servers", "Network devices", "Windows computers"} & set(side)   # no sidebar entries of their own
    from app.p4 import qol
    u = {"username": "t", "group_list": ["Server"]}
    bars = [[(t["h"], t["l"]) for t in qol.hub_for(u, h)] for h in ("/windows-evidence", "/linux-evidence", "/network-evidence")]
    assert bars[0] == bars[1] == bars[2] and ("/compliance/devices", "Devices") in bars[0]   # one shared Compliance tab bar
    assert [t["h"] for t in qol.hub_for(u, "/windows-evidence") if t["on"]] == ["/compliance/devices"]
    fu = {"username": "c", "group_list": ["Finance"]}
    assert all(nav.can_open(fu, t["h"]) for t in qol.hub_for(fu, "/windows-evidence"))      # only tabs the user may open (the page itself stays 403 for Finance)
    from app.p4 import evidence as ev
    assert ev.framework_key({"domain": "windows"}) == "windows" and ev.framework_key({"domain": "network"}) == "network-stig" and ev.framework_key({}) == "linux"

if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q", "-x"]))


# ---------------------------------------------------------------- regressions found by the first read-only check of a real domain controller (Windows Server 2025, DomainRole 5)
def test_collector_errors_file_never_hides_the_collection_time():
    f = dict(files("win2022", 5)); want = BU.from_dir  # noqa: F841
    plain = T.bundle(f).collected_at; assert plain
    f["collector-errors.txt"] = b"manage-bde failed\r\nGet-BitLockerVolume failed\r\n"          # sorts before collector.txt, so it used to be picked as the collector file
    b = T.bundle(f); assert b.collected_at == plain
    r = {x["control"]: x for x in W.audit(b, ("stig",), T.PARAMS, platform="win2022")}
    assert not [c for c, x in r.items() if "no collection time" in x["reason"]]

def test_zip_made_by_windows_with_backslash_paths_reads_the_same_as_a_directory():
    f = files("win2022", 5); bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in sorted(f.items()): z.writestr(n.replace("/", "\\"), d)
    a, b = BU.from_zip(bio.getvalue()), T.bundle(f)
    assert a.redacted_sha == b.redacted_sha and sorted(a.entries) == sorted(b.entries)

def test_a_per_user_value_that_is_not_set_is_review_never_pass():
    h = host("win2022", None).clone(); k = "reg-hkcu-policies-attachments-savezoneinformation"
    q = W.CONTROLS[k]["spec"]["reqs"][0]; assert q["hive"] == "HKCU" and q.get("absent_ok")
    h.delv(q["hive"], q["path"], q["name"]); r = one(h, k); assert r["verdict"] == "review" and "other users are not covered" in r["reason"]

def test_windows_server_2025_is_checked_against_the_nearest_stig_and_says_so():
    f = dict(files("win2022", 5)); f["os.txt"] = f["os.txt"].replace(b"20348", b"26100")
    assert b"26100" in f["os.txt"]; b = T.bundle(f)
    assert W.detect_platform(b) == "win2022"
    note = W.platform_note(b); assert note and "26100" in note and "Server 2022 STIG" in note
    r = W.audit(b, ("stig",), T.PARAMS)[0]; assert r["platform"] == "win2022" and r["platform_note"] == note
    assert W.platform_note(T.bundle(files("win2022", 5))) is None and "platform_note" not in W.audit(T.bundle(files("win2022", 5)), ("stig",), T.PARAMS, only={r["control"]})[0]

def test_builtin_group_sids_resolve_to_their_names():
    for sid, name in {"S-1-5-32-548": "Account Operators", "S-1-5-32-549": "Server Operators", "S-1-5-32-550": "Print Operators", "S-1-5-32-554": "Pre-Windows 2000 Compatible Access", "S-1-5-32-580": "Remote Management Users"}.items():
        assert sids.label_of(sids.key_of("*" + sid)) == name and sids.key_of(name) == sid
