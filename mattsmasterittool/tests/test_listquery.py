"""B-13 query grammar: every filter form per column type, relative dates, in-lists, keywords, sort, hostile input, URL round trip, and SQL versus Python parity
on a generated table. Pure module, in-memory SQLite, synthetic data."""
import os, sys, sqlite3, random, string
from datetime import date
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from app import listquery as L
from app.listquery import Col
N = [0]
def ok(m): N[0] += 1
COLS = [Col("id", "ID", "int"), Col("name", "Name"), Col("owner", "Owner"), Col("qty", "Qty", "int"), Col("price", "Price", "money"), Col("due", "Due", "date"), Col("ts", "Seen", "datetime"),
        Col("active", "Active", "bool"), Col("status", "Status", "enum", values=("Open", "Closed", "Waiting")), Col("note", "Note", searchable=False)]
TODAY = date(2026, 12, 15)
db = sqlite3.connect(":memory:"); db.row_factory = sqlite3.Row
db.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT, owner TEXT, qty, price, due TEXT, ts TEXT, active, status TEXT, note TEXT)")
R = random.Random(20261215)
names = ["alpha", "Alpha-2", "BRAVO", "bravo_x", "charlie 100%", "delta|pipe", "echo", "Foxtrot", "golf", "Hotel", "ünï", "o'brien", "x;DROP TABLE t", None, ""]
owners = ["matt", "Matt", "ana", "bo", None, "", "ops team"]
for i in range(1, 501):
    db.execute("INSERT INTO t VALUES(?,?,?,?,?,?,?,?,?,?)", (i, R.choice(names), R.choice(owners), R.choice([R.randint(-5, 500), None, "", "n/a", str(R.randint(0, 99)), R.randint(0, 9) + 0.5]),
              R.choice([round(R.uniform(0, 5000), 2), None, "1200.50", ""]), R.choice([f"2026-{R.randint(1, 12):02d}-{R.randint(1, 28):02d}", None, "", "n/a"]),
              R.choice([f"2026-{R.randint(10, 12):02d}-{R.randint(1, 28):02d} {R.randint(0, 23):02d}:00:00", None]), R.choice([1, 0, None, "true", "no", "Y"]), R.choice(["Open", "closed", "Waiting", None]), R.choice(["x", None, "secret"])))
ROWS = [dict(r) for r in db.execute("SELECT * FROM t ORDER BY id")]
def P(**kw): return L.parse({k: str(v) for k, v in kw.items()}, COLS, default_sort="name", default_dir="asc", me="matt", today=TODAY)
def ids_sql(qy):
    s, a = L.to_sql(qy, "SELECT * FROM t", [], COLS, paged=False); return [r["id"] for r in db.execute(s, a)]
def ids_py(qy): return [r["id"] for r in L.apply_py(qy, ROWS, COLS)]
def same(**kw):
    qy = P(**kw); a, b = ids_sql(qy), ids_py(qy); assert a == b, (kw, a[:8], b[:8]); ok(1); return a
def f(col, val, **kw): return same(**{"f_" + col: val}, **kw)
# text
for v in ("alpha", "ALPHA", "=alpha", "=ALPHA", "!=alpha", "^al", "$ta", "=alpha|echo|golf", "!=alpha|echo", "=delta\\|pipe", "100%", "_", "o'brien", "x;DROP", "ünï", "=", "!="): f("name", v)
assert len(f("name", "=alpha")) and len(f("name", "=ALPHA")) == len(f("name", "=alpha")); ok(1)
assert all(R_["name"] == "delta|pipe" for R_ in ROWS if R_["id"] in f("name", "=delta\\|pipe")) and f("name", "=delta\\|pipe"); ok(1)
assert not [i for i in f("name", "!=alpha") if ROWS[i - 1]["name"] == "alpha"] and any(ROWS[i - 1]["name"] is None for i in f("name", "!=alpha")); ok(1)   # null counts as not equal
f("name", ":null"); f("name", ":notnull"); f("owner", ":me"); f("owner", "=:me"); f("owner", "!=:me")
assert {ROWS[i - 1]["owner"].lower() for i in f("owner", "=:me")} == {"matt"}; ok(1)
assert all(ROWS[i - 1]["name"] in (None, "") for i in f("name", ":null")); ok(1)
# numbers and money
for v in ("5", ">5", ">=5", "<5", "<=5", "!=5", "1..50", "-5..0", "10.5", ">=:today", "abc", "1..", "..5", ">"): f("qty", v)
for v in (">100", "<=2500.5", "100..1000", ">=1,000", "1200.50", ":null"): f("price", v)
assert not [i for i in f("qty", ">=0") if not isinstance(ROWS[i - 1]["qty"], (int, float)) and not str(ROWS[i - 1]["qty"]).isdigit()]; ok(1)   # text such as n/a is never a number
# dates
for v in (">=2026-06-01", "<=2026-03-31", "2026-02-01..2026-04-30", ">=:-3m", "<:today", ":-30d..:today", "<=:+30d", ">=:-1y", "2026-05-05", ":null", ":notnull", "!=2026-05-05"): f("due", v)
for v in (">=2026-11-15", "2026-11-01..2026-12-15", ":-30d..:+1d"): f("ts", v)
assert P(f_due=">=:today").filters[0].vals == ("2026-12-15",) and P(f_due="<=:+30d").filters[0].vals == ("2027-01-14",) and P(f_due=">=:-3m").filters[0].vals == ("2026-09-15",) and P(f_due=">=:-1y").filters[0].vals == ("2025-12-15",); ok(1)
assert L._rel(":-1m", date(2026, 3, 31)) == "2026-02-28" and L._rel(":+1y", date(2028, 2, 29)) == "2029-02-28" and L._rel(":+12m", date(2026, 1, 31)) == "2027-01-31"; ok(1)
# bool, enum
for v in ("true", "=false", "!=true", "1", "no", "maybe"): f("active", v)
for v in ("=Open", "=open|closed", "wait", "!=Open", ":null"): f("status", v)
# keywords
for v in ("alpha", "alpha echo", '"charlie 100%"', "-alpha", "bravo -x", '-"ops team"', "matt", "%", "_", "ÜNÏ", "'; DROP TABLE t; --", "1) OR (1=1", "secret"): same(q=v)
assert same(q="secret") == [], "note is not searchable"; ok(1)
assert len(same(q="alpha echo")) <= len(same(q="alpha")); ok(1)
# sorting
for s in ("name", "-name", "qty", "-qty", "price,-name", "-due,name,qty", "ts", "active,-id", "owner", "status"): same(sort=s)
q_ = P(sort="name", dir="desc"); assert q_.sort == [("name", "desc")] and P(sort="-name").sort == [("name", "desc")] and P(sort="bogus").sort == [("name", "asc")] and P(sort="a,b,c,d").sort == [("name", "asc")]; ok(1)
assert len(P(sort="name,qty,price,due,ts").sort) == 3; ok(1)
seq = same(sort="owner"); assert seq == same(sort="owner"); ok(1)
vals = [(ROWS[i - 1]["owner"] or "").lower() for i in same(sort="owner")]; nz = [v for v in vals if v]; assert nz == sorted(nz) and vals[-1] == "" ; ok(1)   # alphabetical, case-insensitive, empty last
vals = [(ROWS[i - 1]["owner"] or "").lower() for i in same(sort="-owner")]; assert vals[-1] == "" and [v for v in vals if v] == sorted([v for v in vals if v], reverse=True); ok(1)   # empty last when descending too
# combined and random parity
single = [("name", ["alpha", "=Alpha-2", "^b", "$o", "!=echo|golf", ":null"]), ("qty", [">0", "<=100", "5..250", ":notnull", "!=1"]), ("due", [">=2026-03-01", "<=:+30d", "2026-01-01..2026-06-30"]),
          ("active", ["true", "false"]), ("status", ["=Open", "=waiting|open", "!=closed"]), ("owner", ["=:me", "ana", "!=bo", ":null"]), ("price", [">=1000", "<500"])]
for _ in range(100):
    kw = {}
    for col, opts in R.sample(single, R.randint(0, 3)): kw["f_" + col] = R.choice(opts)
    if R.random() < 0.5: kw["q"] = R.choice(["alpha", "-echo", "matt ops", "bravo -x", "100%"])
    if R.random() < 0.7: kw["sort"] = R.choice(["name", "-qty", "due,-name", "-price", "owner,id", "-ts,qty"])
    same(**kw)
ok(1)
# paging and count
qy = P(per=50, page=3, sort="id"); s, a = L.to_sql(qy, "SELECT * FROM t", [], COLS); got = [r["id"] for r in db.execute(s, a)]; assert got == list(range(101, 151)); ok(1)
s, a = L.to_sql(P(f_status="=Open"), "SELECT * FROM t", [], COLS, count=True); assert db.execute(s, a).fetchone()["n"] == len(ids_py(P(f_status="=Open"))); ok(1)
assert P(per=200).per == 200 and P(per=7).per == 20 and P(per="x").per == 20 and P(page=-4).page == 1 and P(page="x").page == 1; ok(1)
# hostile input
for bad in ("'; DROP TABLE t; --", "1) OR (1=1", "x" * 10000, "%", "_", "\\", "\x00", "name", "\"", "=" * 600, "((("):
    for col in ("name", "qty", "due", "active", "status"):
        qy = P(**{"f_" + col: bad}); s, a = L.to_sql(qy, "SELECT * FROM t", [], COLS, paged=False); db.execute(s, a).fetchall(); assert L.apply_py(qy, ROWS, COLS) is not None
    for q_ in (bad,): same(q=q_)
assert db.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 500; ok(1)
qy = P(f_name="x" * 10000, f_nope="a", f_qty="abc"); assert not qy.filters and len(qy.ignored) == 2 and "Ignored" in L.crumbs(qy, COLS)[-1]["label"]; ok(1)
qy = P(f_nope="a", sort="nope; DROP", cols="name,zzz,qty,name"); assert qy.cols == ["name", "qty"] and not qy.filters; s, a = L.to_sql(qy, "SELECT * FROM t", [], COLS); assert "nope" not in s and "DROP" not in s; ok(1)
for bad_key in ("a b", "x;y", "1x", 'a"b', ""):
    try: Col(bad_key, "x"); raise SystemExit("bad key accepted")
    except ValueError: pass
try: Col("a", "x", "weird"); raise SystemExit("bad type accepted")
except ValueError: pass
ok(1)
# legacy tuples and the unfilterable column
qy = L.parse({"f_name": "alpha", "sort": "name", "dir": "desc"}, [("id", "ID"), ("name", "Name")], default_sort="id"); assert qy.filters[0].op == "contains" and qy.sort == [("name", "desc")]; ok(1)
qy = L.parse({"f_name": "alpha"}, [Col("id", "ID"), Col("name", "Name", filterable=False)], default_sort="id"); assert not qy.filters and qy.ignored; ok(1)
qy = L.parse({"sort": "name"}, [Col("id", "ID"), Col("name", "Name", sortable=False)], default_sort="id", default_dir="asc"); assert qy.sort == [("id", "asc")]; ok(1)
# url round trip and crumbs
from urllib.parse import parse_qsl
for kw in ({"q": 'alpha "two words" -echo', "f_name": "=a|b", "f_qty": "1..5", "sort": "-qty,name", "per": 50, "cols": "name,qty", "page": 3}, {}, {"f_due": ">=:-7d"}):
    qy = P(**kw); u = L.url(qy); q2 = P(**dict(parse_qsl(u))); assert L.url(q2) == u and q2.sort == qy.sort and q2.per == qy.per and q2.page == qy.page and [x.raw for x in q2.filters] == [x.raw for x in qy.filters] and q2.q == qy.q; ok(1)
assert L.url(P(f_name="a", page=4), page=None) == "f_name=a" and L.url(P(f_name="a"), f_name=None) == "" and L.url(P(), sort="-qty") == "sort=-qty"; ok(1)
cr = L.crumbs(P(q="alpha", f_name="=echo", f_qty="1..5"), COLS, "/assets?x=1"); assert [c["label"] for c in cr] == ["Keyword: alpha", "Name = echo", "Qty between 1..5"] and cr[1]["url"] == "/assets?q=alpha&f_qty=1..5" and cr[0]["url"] == "/assets?f_name=%3Decho&f_qty=1..5"; ok(1)
print("ALL PASS", N[0], "checks")
