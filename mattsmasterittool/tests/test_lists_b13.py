"""B-13: enterprise list component on Assets (and Tickets/Changes through the shared build): alphabetical default, multi-key sort, typed filters, pagination,
aria-sort, tenancy, RBAC, and page/CSV/JSON/API row parity under the same URL. Script style (own temp DB), offline, 192.0.2.x fixtures."""
import os, sys, tempfile, re, io, csv
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
import app.main as M
from app.main import app
from app.db import ex, hashpw, q, now
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"
def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})

with TestClient(app) as plat, TestClient(app) as ta, TestClient(app) as tb:
    for un, g, pa in (("padm", "Admin", 1), ("ta", "Network", 0), ("tb", "Network", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now())) for n in ("A", "B")}
    ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("ta", O["A"], "tenant_admin"))
    ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("tb", O["B"], "tenant_admin"))
    names = ["zulu-sw", "alpha-fw", "Mike-rtr", "bravo-sw", "delta-fw", "echo-srv", "foxtrot-srv", "golf-rtr"]
    for i, n in enumerate(names):
        ex("INSERT INTO assets(name,type,vendor,model,serial,ip,site,owner_group,status,eol_date,cost,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
           (n, ("Firewall" if "fw" in n else "Router" if "rtr" in n else "Switch" if "sw" in n else "Server"), "V" + str(i % 3), "M" + str(i), "S%03d" % i, f"192.0.2.{10 + i}", "HQ" if i % 2 else "DR", "Network", "active",
            f"2027-0{1 + i % 9}-15", 100 * (i + 1), O["A"]))
    for i in range(30):
        ex("INSERT INTO assets(name,type,vendor,model,serial,ip,site,owner_group,status,cost,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)", (f"bulk-{i:02d}", "Switch", "V1", "M", f"B{i:03d}", f"192.0.2.{100 + i}", "HQ", "Network", "active", 5, O["A"]))
    ex("INSERT INTO assets(name,type,vendor,model,serial,ip,site,owner_group,status,cost,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)", ("b-only-asset", "Switch", "V1", "M", "SB", "192.0.2.250", "HQ", "Network", "active", 1, O["B"]))
    login(plat, "padm"); login(ta, "ta"); login(tb, "tb")
    M._EXPORT_HITS.clear()
    def clear(): M._EXPORT_HITS.clear()
    def page_names(cl, qs=""):
        h = cl.get("/assets" + qs).text; return re.findall(r'<td class="nm"><a href="/assets/\d+"><b>([^<]+)</b>', h), h
    def count(h): m = re.search(r'(\d+)–(\d+) of (\d+)', h); return int(m.group(3)) if m else 0
    def csv_rows(cl, qs):
        clear(); r = cl.get("/export/assets?fmt=csv" + qs); assert r.status_code == 200, (qs, r.status_code, r.text[:100]); return list(csv.DictReader(io.StringIO(r.content.decode("utf-8-sig"))))

    n0, h0 = page_names(ta); low = [x.lower() for x in n0]; assert n0 and low == sorted(low); ok("default order is alphabetical, case-insensitive")
    assert 'aria-sort="ascending"' in h0 and h0.count("aria-sort=") >= 10; ok("columns carry aria-sort")
    assert len(n0) == 20 and count(h0) == 38 and "Page 1/2" in h0; ok("20 per page, 38 rows, two pages")
    p2, h2 = page_names(ta, "?page=2"); assert len(p2) == 18 and not set(p2) & set(n0); ok("page two continues the list without overlap")
    p3, _ = page_names(ta, "?page=99"); assert p3 == p2; ok("a page past the end clamps to the last page")
    p200, h200 = page_names(ta, "?per=200"); assert len(p200) == 38; ok("per=200 shows everything")
    pb, _ = page_names(ta, "?per=7"); assert len(pb) == 20; ok("a per value that is not offered falls back to 20")
    d, _ = page_names(ta, "?per=200&sort=-name"); assert [x.lower() for x in d] == sorted([x.lower() for x in d], reverse=True); ok("descending sort via -name")
    m2, _ = page_names(ta, "?per=200&sort=type,-name"); t_ = {r["name"]: r["type"] for r in q("SELECT name,type FROM assets")}; ty = [t_[x] for x in m2]; assert ty == sorted(ty, key=str.lower); ok("two-key sort: type, then name descending")
    assert [x for x in m2 if t_[x] == "Firewall"] == ["delta-fw", "alpha-fw"]; ok("secondary key orders within the primary group")
    f1, _ = page_names(ta, "?per=200&f_name=-fw"); assert sorted(f1) == ["alpha-fw", "delta-fw"]; ok("contains filter")
    f2, hf = page_names(ta, "?per=200&f_type==Router"); assert sorted(f2) == ["Mike-rtr", "golf-rtr"] and "Type = Router" in hf; ok("exact filter and breadcrumb")
    f3, _ = page_names(ta, "?per=200&f_type==Router|Firewall"); assert len(f3) == 4; ok("in-list filter")
    f4, _ = page_names(ta, "?per=200&f_cost=>=700"); assert sorted(f4) == ["foxtrot-srv", "golf-rtr"], f4; ok("numeric comparator on cost")
    f5, _ = page_names(ta, "?per=200&f_cost=200..400"); assert sorted(f5) == sorted(["alpha-fw", "Mike-rtr", "bravo-sw"]); ok("numeric range")
    f6, _ = page_names(ta, "?per=200&f_eol_date=2027-01-01..2027-03-31"); assert len(f6) == 3, f6; ok("date range")
    f7, _ = page_names(ta, "?per=200&f_serial=:notnull&f_eol_date=:null"); assert len(f7) == 30; ok(":null / :notnull")
    f8, _ = page_names(ta, '?per=200&q="alpha-fw"'); assert f8 == ["alpha-fw"]; ok("quoted keyword")
    f9, _ = page_names(ta, "?per=200&q=-bulk -sw"); assert "bulk-00" not in f9 and "zulu-sw" not in f9 and "alpha-fw" in f9; ok("keyword exclusion")
    z, hz = page_names(ta, "?f_cost=>abc"); assert len(z) == 20 and "Ignored" in hz; ok("a filter that cannot be parsed is shown as ignored, never an error")
    for bad in ("?sort=nosuch", "?per=abc&page=x", "?f_name=%00%00", "?q=" + "a" * 5000, "?f_name=%27%3B+DROP+TABLE+assets%3B--"):
        assert ta.get("/assets" + bad).status_code == 200, bad
    assert q("SELECT COUNT(*) n FROM assets", one=True)["n"] > 0; ok("hostile sort, per, page, NUL, long and SQL-looking input is harmless")
    r = ta.get("/assets?s=alpha", follow_redirects=False); assert r.status_code == 303 and "q=alpha" in r.headers["location"]; ok("the old ?s= search link redirects to q=")

    # tenancy
    nb, hb = page_names(tb, "?per=200"); assert nb == ["b-only-asset"] and count(hb) == 1; ok("tenant B sees only its own asset")
    assert "b-only-asset" not in ta.get("/assets?per=200&q=b-only").text.split("<tbody>")[1].split("</tbody>")[0]; ok("tenant A cannot find tenant B's asset by keyword")
    assert all(r["name"] != "b-only-asset" for r in csv_rows(ta, "")); ok("tenant A's CSV never contains tenant B")
    assert sum(1 for r in csv_rows(plat, "") if not (r.get("name") or r.get("Name") or "").startswith("DEMO")) == 39; ok("global admin sees all 39")

    # parity: same URL, same rows, page / CSV / JSON / API
    for qs in ("", "&f_type==Switch", "&f_cost=200..400", "&f_name=bulk&f_serial=^B0", "&q=fw", "&f_eol_date=2027-01-01..2027-06-30&sort=-cost", "&f_vulns=0&f_kev=:null"):
        names_, h = page_names(ta, "?per=200" + qs); rows = csv_rows(ta, qs)
        assert count(h) == len(rows) == len(names_), (qs, count(h), len(rows), len(names_))
        clear(); j = ta.get("/export/assets?fmt=json" + qs).json(); assert j["count"] == len(rows)
        clear(); a = ta.get("/api/assets?" + qs.lstrip("&")).json(); assert len(a) == len(rows)
        assert [r["name"] for r in rows] == names_, qs
    ok("page, CSV, JSON and API return the same rows in the same order for 7 filter combinations")
    h = ta.get("/assets?f_type==Switch&sort=-cost&per=50").text
    assert "/export/assets?fmt=csv&amp;f_type" in h or "/export/assets?fmt=csv&f_type" in h; ok("export links carry the active filters")
    assert "Copy link" in h and "to export" in h; ok("export bar: copy link and row count")

    # tickets list shares the component
    ex("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,org_id) VALUES(?,?,?,?,?,?,?,?)", ("T-1 192.0.2.5", "d", "r", "Network", "P1", "New", now(), O["A"]))
    ex("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,org_id) VALUES(?,?,?,?,?,?,?,?)", ("T-2", "d", "r", "Network", "P3", "Closed", now(), O["A"]))
    h = ta.get("/tickets?f_priority==P1").text; assert "T-1 192.0.2.5" in h and ">T-2<" not in h and "Priority = P1" in h; ok("tickets list: enum filter and breadcrumb")
    h = ta.get("/tickets?f_updated=:-1d..:+1d").text; assert "T-1 192.0.2.5" in h; ok("tickets list: relative date filter")
    assert "T-1 192.0.2.5" in ta.get("/tickets?group=Network", follow_redirects=True).text; ok("legacy group link still works")
    assert 'aria-sort' in ta.get("/changes").text; ok("changes list uses the same component")
print("ALL PASS")
