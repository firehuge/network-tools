"""BOD 26-02 rules: edge detection, CISA list matching, EOS date choice, deadlines."""
import os, sys, tempfile, datetime as dt
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
os.environ.setdefault("ITOPS_DB", os.path.join(tempfile.mkdtemp(prefix="mmit-bod2602-"), "itops.db"))
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
from app.p4 import bod2602 as M
def ok(m): print("PASS", m)
d = dt.date
assert M.deadline(d(2026, 12, 1), True)[0] == d(2027, 2, 5) and M.deadline(d(2027, 2, 5), True)[0] == d(2027, 2, 5)
assert M.deadline(d(2026, 12, 1), False)[0] == d(2027, 8, 5) and M.deadline(d(2027, 6, 1), True)[0] == d(2027, 8, 5)
assert M.deadline(d(2028, 1, 1), False)[0] == d(2028, 1, 1) and M.deadline(None, False)[0] is None
ok("deadlines: CISA list + EOS by Feb 5 2027 -> Feb 5 2027; EOS by Aug 5 2027 -> Aug 5 2027; later -> EOS date")
assert M.is_edge({"type": "Firewall", "public_exposed": 1})[0] and M.is_edge({"type": "Firewall", "public_exposed": None})[0]
assert not M.is_edge({"type": "Firewall", "public_exposed": 0})[0] and not M.is_edge({"type": "Server", "public_exposed": 1})[0]
assert M.is_edge({"type": "Server", "edge_device": 1})[0] and not M.is_edge({"type": "Firewall", "edge_device": 0, "public_exposed": 1})[0]
assert M.is_edge({"type": "Load Balancer", "public_exposed": 1})[0] and M.is_edge({"type": "Wireless AP", "public_exposed": 1})[0]
ok("edge: network type reachable (or maybe) from internet; hand setting wins")
L = [{"vendor": "Cisco", "product": "ASA 5506-X", "version": "", "eos_date": "2026-08-31"},
     {"vendor": "Fortinet", "product": "FortiGate 60E", "version": "6.4", "eos_date": "2026-09-30"}]
assert M.cisa_match({"vendor": "Cisco Systems", "model": "ASA5506-X"}, L)["product"] == "ASA 5506-X"
assert M.cisa_match({"vendor": "Fortinet", "model": "FortiGate-60E", "os_version": "6.4.15"}, L)
assert M.cisa_match({"vendor": "Fortinet", "model": "FortiGate-60E", "os_version": "7.2.10"}, L) is None
assert M.cisa_match({"vendor": "Palo Alto", "model": "ASA5506-X"}, L) is None and M.cisa_match({"vendor": "Cisco", "model": ""}, L) is None
ok("CISA list match by vendor + model (+ version when given)")
assert M.eos_date({"hw_eol_date": "2027-01-01", "os_eol_date": "2026-06-01", "type": "Firewall"}, {}) == d(2026, 6, 1)
assert M.eos_date({"hw_eol_date": "2020-01-01", "type": "VM", "is_virtual": 1, "os_eol_date": "2030-01-01"}, {}) == d(2030, 1, 1)
assert M.eos_date({"type": "Firewall"}, {"eosupport": d(2026, 3, 1)}) == d(2026, 3, 1) and M.eos_date({"type": "Router"}, {}) is None
assert M.eos_date({"type": "Router", "eol_date": "2026-05-05"}, {}) == d(2026, 5, 5)
ok("EOS date = earliest of vendor end of support/EOL, hardware EOL (not for virtual), OS EOL")
print("test_bod2602 ALL OK")
