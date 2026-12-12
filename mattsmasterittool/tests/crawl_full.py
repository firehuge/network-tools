"""Spider every same-origin page reachable from the menu (GET only), as one user.
Reports: non-200s, 5xx, raw JSON / tracebacks on HTML pages, links to pages that 404, slow pages.
Usage: crawl_full.py BASE USER PASSWORD [max_pages] [--json out.json]"""
import re, sys, time, json, html, urllib.parse as up, httpx
SKIP = re.compile(r"(?i)/(logout|theme)/?|delete|remove|revoke|purge|reset|/run\b|/run/|/poll|/test\b|/pull|/push|/apply|/revert|/export|download|\.csv|\.json|\.xml|\.ckl|\.zip|\.pdf|\.txt|/raw|/static/|/api/|/oauth|/scim|/webhook|/sso/|/saml|/metrics|/agent/|/cancel|/approve|/reject|/sign|/start|/stop|/ack|/snooze|/close|/rollback|/restore|/backup/now|/scan/now|/sync|/refresh|/fetch|/lookup|/collect|/kill|/retry|/mfa")
def main():
    B, U, P = sys.argv[1], sys.argv[2], sys.argv[3]; maxp = int(sys.argv[4]) if len(sys.argv) > 4 and sys.argv[4].isdigit() else 400
    out = sys.argv[sys.argv.index("--json") + 1] if "--json" in sys.argv else None
    c = httpx.Client(base_url=B, follow_redirects=False, timeout=120, headers={"Origin": B, "Accept": "text/html,application/xhtml+xml"})
    c.get("/login"); c.headers["X-CSRF-Token"] = c.cookies.get("csrf_token") or ""
    r = c.post("/login", data={"username": U, "password": P}); c.headers["X-CSRF-Token"] = c.cookies.get("csrf_token") or c.headers["X-CSRF-Token"]
    home = c.get("/", follow_redirects=True); assert "Sign out" in home.text, ("login failed", r.status_code)
    nav = re.findall(r'<aside class="side.*?</aside>', home.text, re.S)
    seeds = list(dict.fromkeys(h for h in re.findall(r'href="(/[^"#]*)"', nav[0] if nav else home.text)))
    queue = [(s, "menu") for s in seeds]; seen = {}; pat_seen = {}
    while queue and len(seen) < maxp:
        p, frm = queue.pop(0)
        p = p.replace("&amp;", "&")
        if p in seen or SKIP.search(p): continue
        # visit at most 2 instances of each numeric-id pattern (/assets/12 and /assets/13 are the same page)
        pat = re.sub(r"\d+", "N", up.urlsplit(p).path) + ("?" + "&".join(sorted(k for k in up.parse_qs(up.urlsplit(p).query))) if "?" in p else "")
        if pat_seen.get(pat, 0) >= 2: continue
        pat_seen[pat] = pat_seen.get(pat, 0) + 1
        t = time.time()
        try: r = c.get(p)
        except Exception as e: seen[p] = dict(st=0, ms=int((time.time() - t) * 1000), frm=frm, issues=["error:" + type(e).__name__]); continue
        ms = int((time.time() - t) * 1000); ct = r.headers.get("content-type", "")
        rec = dict(st=r.status_code, ms=ms, frm=frm, loc=r.headers.get("location"), issues=[])
        body = r.text if "text/html" in ct or "json" in ct else ""
        if r.status_code >= 500: rec["issues"].append("5xx")
        if "application/json" in ct and not p.startswith("/api"): rec["issues"].append("raw-json:" + body[:120])
        if re.search(r"Traceback \(most recent|Internal Server Error|jinja2\.exceptions|UndefinedError", body): rec["issues"].append("traceback")
        if re.search(r'\{"detail"', body) and "text/html" in ct: rec["issues"].append("json-detail-in-html")
        if "text/html" in ct and r.status_code == 200:
            if not re.search(r"<h1", body): rec["issues"].append("no-h1")
            for h in re.findall(r'href="(/[^"#]*)"', body):
                h = h.replace("&amp;", "&")
                if h not in seen: queue.append((h, p))
            if re.search(r'href="#"\s*>', body): rec["issues"].append("href-#")
        seen[p] = rec
    bad = {k: v for k, v in seen.items() if v["st"] not in (200, 303, 302, 307) or v["issues"]}
    slow = sorted(((v["ms"], k) for k, v in seen.items()), reverse=True)[:25]
    print(f"crawled {len(seen)} pages as {U}; problems {len(bad)}")
    for k, v in sorted(bad.items()): print(f"  {v['st']} {k} <- {v['frm']} {v.get('loc') or ''} {v['issues']}")
    print("slowest:", ", ".join(f"{k} {ms}ms" for ms, k in slow))
    if out: json.dump(dict(seen=seen, seeds=seeds), open(out, "w"), indent=1)
    return bad
if __name__ == "__main__":
    b = main(); sys.exit(1 if any(v["st"] >= 500 or "traceback" in v["issues"] for v in b.values()) else 0)
