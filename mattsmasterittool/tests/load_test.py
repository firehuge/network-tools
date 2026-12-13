"""Latency measurement against a running MMIT test server (seeded by tests/load_seed.py).
Usage: python tests/load_test.py http://127.0.0.1:8812 [--n 15] [--budget 1.0] [--verify-budget 5] [--json out.json]
Logs in as loadadmin, requests each page / API N times sequentially (first request is a warm-up) and prints p50 / p95 / max seconds.
Exit 1 when an interactive endpoint's p95 exceeds --budget (audit verify has its own --verify-budget) or returns non-200."""
import sys, re, time, json
import httpx
B = sys.argv[1]; arg = lambda k, d: type(d)(sys.argv[sys.argv.index(k) + 1]) if k in sys.argv else d
NREQ, BUDGET, VBUDGET = arg("--n", 15), arg("--budget", 1.0), arg("--verify-budget", 5.0)
c = httpx.Client(base_url=B, timeout=120, follow_redirects=True)
t = c.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
r = c.post("/login", data={"username": "loadadmin", "password": "Load-Test-Pw1!", "csrf_token": m.group(1)}); assert "Sign out" in r.text, "login failed"
tok = re.search(r'name="csrf-token" content="([^"]+)"', c.get("/about").text).group(1)
EP = [("Ctrl-K search API (hits)", "GET", "/api/search/quick?q=router", False), ("Ctrl-K search API (no hit)", "GET", "/api/search/quick?q=zzqq", False),
      ("NOC wallboard", "GET", "/noc", False), ("NOC wallboard data.json", "GET", "/noc/data.json", False), ("/reports/qbr", "GET", "/reports/qbr", False), ("/reports/iso", "GET", "/reports/iso", False),
      ("Ticket list", "GET", "/tickets", False), ("Asset list", "GET", "/assets", False), ("Alerts list", "GET", "/alerts", False), ("People directory", "GET", "/people", False),
      ("HR cases", "GET", "/hr", False), ("Compliance Hub", "GET", "/compliance", False), ("Audit verify (full chain)", "POST", "/api/audit/verify", True)]
res = []
for name, meth, path, slow_ok in EP:
    ts = []; code = None
    for i in range(NREQ + 1):
        t0 = time.perf_counter()
        r = c.post(path, headers={"X-CSRF-Token": tok}) if meth == "POST" else c.get(path)
        d = time.perf_counter() - t0; code = r.status_code
        if i: ts.append(d)
        if slow_ok and i >= 3: break
    ts.sort(); p = lambda q: ts[min(len(ts) - 1, int(round(q * (len(ts) - 1))))]
    res.append(dict(name=name, path=path, status=code, n=len(ts), p50=p(.5), p95=p(.95), max=ts[-1], kb=len(r.content) // 1024, verify=slow_ok))
print(f"{'endpoint':32} {'http':>4} {'n':>3} {'p50 s':>7} {'p95 s':>7} {'max s':>7} {'KB':>6}")
bad = 0
for x in res:
    lim = VBUDGET if x["verify"] else BUDGET
    flag = "" if (x["p95"] <= lim and x["status"] == 200) else ("  <-- OVER BUDGET" if x["status"] == 200 else f"  <-- HTTP {x['status']}")
    bad += bool(flag); print(f"{x['name']:32} {x['status']:4} {x['n']:3} {x['p50']:7.3f} {x['p95']:7.3f} {x['max']:7.3f} {x['kb']:6}{flag}")
if "--json" in sys.argv: json.dump(res, open(sys.argv[sys.argv.index("--json") + 1], "w"), indent=1)
sys.exit(1 if bad else 0)
