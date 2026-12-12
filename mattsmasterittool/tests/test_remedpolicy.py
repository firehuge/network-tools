"""Remediation policy per system: BOD 26-04 (CVE + non-CVE fallback), FedRAMP 2026 PAIN x LEV x IRV by class (KEV capped by
BOD 26-04), old fixed windows, custom days, milestone override."""
import os, sys, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
os.environ.setdefault("ITOPS_DB", os.path.join(tempfile.mkdtemp(prefix="mmit-rp-"), "itops.db"))
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
from app.p4 import remedpolicy as RP, bod2604
def ok(m): print("PASS", m)
bod2604.setting = lambda k, d="": d   # no DB settings in the unit test
INP = {}
RP._inputs = lambda f: INP.get(f.get("cve"), ({}, {}))
F = lambda **k: {"severity": "High", "first_seen": "2026-12-01 08:00:00", **k}
leg = {"remed_policy": "legacy"}
assert RP.due(leg, F()) == ("2026-12-31", "Old fixed windows: High 30 days"); ok("legacy High 30 days")
assert RP.due(leg, F(severity="CAT II"))[0] == "2027-03-01"; ok("legacy CAT II -> Moderate 90")
assert RP.due(leg, F(milestone="2027-01-15"))[0] == "2027-01-15"; ok("milestone wins")
cus = {"remed_policy": "custom", "remed_custom": '{"Critical": 7, "High": 21, "Moderate": 60, "Low": 120}'}
assert RP.due(cus, F())[0] == "2026-12-22" and "Custom" in RP.due(cus, F())[1]; ok("custom days")
INP["CVE-1"] = ({"public_exposed": 1}, {"kev": 1, "kev_added": "2026-11-28", "automatable": "no", "tech_impact": "partial"})
bod = {"remed_policy": "bod2604"}
d, why = RP.due(bod, F(cve="CVE-1")); assert d == "2026-12-12" and "row 4" in why, (d, why); ok("BOD 26-04 CVE uses Table 1 from KEV date")
d, why = RP.due(bod, F(severity="Low")); assert d == "2027-05-30" and "fallback" in why, (d, why); ok("BOD 26-04 non-CVE uses fallback windows")
assert RP.due({}, F(cve="CVE-1"))[1].startswith("BOD 26-04"); ok("no policy set (new system) = BOD 26-04")
fr = {"remed_policy": "fedramp2026", "fedramp_class": "B"}
INP["CVE-2"] = ({"public_exposed": 1}, {"kev": 0, "automatable": "yes"})
d, why = RP.due(fr, F(cve="CVE-2", severity="Critical")); assert d == "2026-12-05" and "PAIN-5" in why and "internet reachable" in why, (d, why); ok("FedRAMP B PAIN-5 LEV+IRV 4 days")
INP["CVE-3"] = ({"public_exposed": 0}, {"kev": 0, "automatable": "no"})
d, why = RP.due(fr, F(cve="CVE-3", severity="Moderate")); assert d == "2027-06-11" and "not likely" in why, (d, why); ok("FedRAMP B PAIN-3 NLEV 192 days")
d, _ = RP.due({**fr, "fedramp_class": "D"}, F(cve="CVE-2", severity="Critical")); assert d == "2026-12-02"; ok("FedRAMP D 12 hours -> next day")
d, why = RP.due({**fr, "fedramp_class": "C"}, F(cve="CVE-2", severity="High", pain=2)); assert "PAIN-2" in why and d == "2027-01-18"; ok("PAIN override on the finding (C, PAIN-2, LEV+IRV 48 days)")
d, why = RP.due(fr, F(cve="CVE-1", severity="Moderate")); assert d == "2026-12-12" and "KEV" in why, (d, why); ok("FedRAMP KEV capped by earlier BOD 26-04 date")
assert RP.due(fr, F(pain=1))[0] is None; ok("PAIN-1 = routine operations (no date)")
INP["CVE-4"] = ({"public_exposed": 0}, {"kev": 0, "automatable": "no", "tech_impact": "partial"})
assert RP.due(bod, F(cve="CVE-4"))[0] is None; ok("BOD 26-04 row 16 -> next upgrade (no date)")
print("REMEDIATION POLICY unit OK")
