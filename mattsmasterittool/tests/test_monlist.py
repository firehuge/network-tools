"""Pure checks for the Monitoring list (no server, no DB): derive/sort/filter/CSV. Run: .venv/bin/python tests/test_monlist.py"""
import os, sys, csv, io, datetime as dt
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app import monlist as M
def ok(m): print("PASS", m)
NOW = dt.datetime(2026, 11, 7, 12, 0, 0); fresh = "2026-11-07 11:59:00"; old = "2026-11-07 11:00:00"
R = [dict(id=1, name="fw-b", ip="10.0.0.10", type="firewall", status="up", last_seen=fresh, demo=0, has_snmp=0, agent_host=None, has_agent=0, methods="api"),
     dict(id=2, name="srv", ip="10.0.0.9", type="Server", status="up", last_seen=old, demo=0, has_snmp=0, agent_host="srv01.corp", has_agent=1, methods=None),
     dict(id=3, name="Sw-a", ip="2001:db8::1", type="", status="down", last_seen=None, demo=0, has_snmp=1, agent_host=None, has_agent=0, methods="ssh"),
     dict(id=4, name="=cmd|calc", ip="", type="Router", status="unknown", last_seen=None, demo=1, has_snmp=0, agent_host=None, has_agent=0, methods=None),
     dict(id=5, name="rtr", ip="9.0.0.1", type=" router ", status="warn", last_seen=fresh, demo=0, has_snmp=1, agent_host=None, has_agent=0, methods=None)]
M.q = lambda sql, *a, **k: [dict(r) for r in R]
B = lambda **qp: M.build(qp, now=NOW)
L = B(); by = {r["id"]: r for r in L["rows"]}
assert by[1]["type"] == "Firewall" and by[3]["type"] == "Unknown" and by[5]["type"] == "Router"; ok("type from CMDB, normalized, blank=Unknown")
assert by[2]["hostname"] == "srv01.corp" and by[2]["host_src"] == "agent" and by[1]["hostname"] == "fw-b" and by[1]["host_src"] == "name"; ok("agent hostname else asset name")
assert by[2]["status"] == "Stale" and by[1]["status"] == "Up" and by[4]["status"] == "Unknown" and by[5]["status"] == "Warning" and by[3]["status"] == "Down"; ok("Up/Warning/Down/Unknown/Stale")
assert by[1]["collection"] == "API" and by[2]["collection"] == "Agent" and by[3]["collection"] == "Multiple (SSH + SNMP)" and by[4]["collection"] == "Not configured"; ok("collection from evidence only")
assert [r["id"] for r in L["rows"]] == [3, 2, 5, 4, 1]; ok("default sort worst first")
assert [r["ip"] for r in B(sort="ip")["rows"]] == ["9.0.0.1", "10.0.0.9", "10.0.0.10", "2001:db8::1", ""]; ok("IP numeric sort v4 then v6, blanks last")
assert [r["ip"] for r in B(sort="ip", dir="desc")["rows"]][0] == ""; ok("desc reverses")
assert [r["hostname"] for r in B(sort="hostname")["rows"]][:3] == ["=cmd|calc", "fw-b", "rtr"]; ok("case-insensitive hostname")
assert [r["id"] for r in B(coll="Multiple")["rows"]] == [3] and [r["id"] for r in B(coll="SNMP")["rows"]] == [3, 5] and [r["id"] for r in B(coll="Not configured")["rows"]] == [4]; ok("collection filter")
assert [r["id"] for r in B(type="Router", status="Warning")["rows"]] == [5] and B(q="2001:DB8")["total"] == 1 and B(q="srv01")["total"] == 1; ok("combined filters + search host/IP")
X = B(sort="name; DROP", dir="sideways", status="Evil", coll="x", type="Nope", page="zz")
assert X["p"]["sort"] == "status" and X["p"]["dir"] == "asc" and not X["filtered"] and X["total"] == 5; ok("invalid sort/filter ignored")
h = {x["key"]: x for x in B(sort="ip")["hdr"]}; assert h["ip"]["aria"] == "ascending" and "dir=desc" in h["ip"]["url"] and h["hostname"]["aria"] == "none"; ok("aria-sort + toggle")
F = B(type="Router", sort="ip"); assert "type=Router" in F["csv"] and "sort=ip" in F["csv"]
rows = list(csv.reader(io.StringIO(M.to_csv(F).lstrip("\ufeff"))))
assert [r[0] for r in rows[1:]] == [M.cell(r["hostname"]) for r in F["rows"]]; ok("CSV same rows/order as list")
assert rows[2][0] == "'=cmd|calc" and M.cell("+1") == "'+1" and M.cell("@x") == "'@x" and M.cell("-2") == "'-2" and M.cell("10.0.0.1") == "10.0.0.1"; ok("formula guard, IPs untouched")
assert M.to_csv(F).startswith("\ufeff") and '"a,b"' in M.to_csv({"rows": [dict(by[1], hostname="a,b")]}); ok("UTF-8 BOM + quoting")
assert "community" not in M.SQL.split("THEN 1")[1] and "creds_enc" not in M.SQL and "community" not in str(L["rows"]); ok("no secret columns selected")
N = [dict(id=9, name="disc", ip="10.1.1.1", type="Server", status="up", last_seen=fresh, demo=0, has_snmp=0, agent_host=None, has_agent=0, methods=None)]
M.q = lambda sql, *a, **k: [dict(r) for r in R + N]
n = {r["id"]: r for r in B()["rows"]}
assert n[9]["status"] == "Not monitored" and n[9]["saved"] == "Up" and n[9]["color"] == "grey" and n[4]["status"] == "Unknown" and n[4]["demo"]; ok("saved Up without evidence = Not monitored; demo keeps status")
assert [r["id"] for r in B(status="Up")["rows"]] == [1] and [r["id"] for r in B(status="Not monitored")["rows"]] == [9]; ok("Up filter excludes unmonitored")
c = list(csv.reader(io.StringIO(M.to_csv(B(status="Not monitored")).lstrip("\ufeff"))))
assert c[0][6] == "Saved inventory status" and c[1][5:7] == ["Not monitored", "Up"]; ok("CSV parity: live vs saved status columns")
print("ALL MONLIST PASS")
