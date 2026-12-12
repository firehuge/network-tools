"""BOD 26-04 Table 1: all 16 rows, unknown-input handling, clock start (KEV added vs first found), overdue."""
import os, sys, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
os.environ.setdefault("ITOPS_DB", os.path.join(tempfile.mkdtemp(prefix="mmit-bod-"), "itops.db"))
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
from app.p4 import bod2604 as b
def ok(m): print("PASS", m)
T, F, U = "3 days + forensic triage", "Fix on next system upgrade", None
expect = [  # exposed, kev, automatable, total -> label
    (1, 1, 1, 1, T), (1, 1, 1, 0, "3 days"), (1, 1, 0, 1, T), (1, 1, 0, 0, "14 days"),
    (1, 0, 1, 1, "3 days"), (1, 0, 1, 0, "14 days"), (1, 0, 0, 1, "14 days"), (1, 0, 0, 0, "60 days"),
    (0, 1, 1, 1, T), (0, 1, 1, 0, "14 days"), (0, 1, 0, 1, "14 days"), (0, 1, 0, 0, "14 days"),
    (0, 0, 1, 1, "60 days"), (0, 0, 1, 0, "60 days"), (0, 0, 0, 1, F), (0, 0, 0, 0, F)]
for i, (e, k, a, t, lab) in enumerate(expect, 1):
    r = b.timeline(e, k, "yes" if a else "no", "total" if t else "partial")
    assert r["label"] == lab and r["row"] == i and not r["assumed"], (i, r)
ok("all 16 Table 1 rows match")
r = b.timeline(None, 1, None, None)
assert r["label"] == T and set(r["assumed"]) == {"publicly exposed", "automatable", "total control"}; ok("unknown inputs -> worst case, listed as assumed")
r = b.timeline(None, 0, None, None, unknown="best")
assert r["label"] == F and r["assumed"]; ok("best-case setting -> fix on upgrade, still flagged")
assert b.timeline(1, None, "no", "partial")["inputs"]["kev"] == 0; ok("missing KEV flag = not in KEV (catalog is authoritative)")
assert b.start_date("2026-11-20 10:00:00", 1, "2026-11-01") == "2026-11-01"; ok("clock starts at KEV date when earlier")
assert b.start_date("2026-11-20 10:00:00", 1, "2026-12-01") == "2026-11-20"; ok("clock starts at first found when earlier")
assert b.start_date("2026-11-20 10:00:00", 0, "2026-11-01") == "2026-11-20"; ok("KEV date ignored when not in KEV")
e = b.evaluate(1, 1, "no", "partial", "2026-11-20", "2026-11-10", "worst")
assert e["due"] == "2026-11-24" and "row 4" in e["rule"]; ok("due = start + days")
assert b.overdue("2026-11-01", "Open", "2026-11-02") and not b.overdue("2026-11-01", "Patched", "2026-11-02") and not b.overdue(None); ok("overdue only while open")
auto, imp, added = b.parse_ssvc({"containers": {"adp": [{"metrics": [{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "active"}, {"Automatable": "yes"}, {"Technical Impact": "total"}]}}},
                                                                       {"other": {"type": "kev", "content": {"dateAdded": "2024-04-12"}}}]}]}})
assert (auto, imp, added) == ("yes", "total", "2024-04-12"); ok("parses CISA Vulnrichment SSVC from the CVE record")
print("BOD 26-04 unit OK")
