#!/usr/bin/env python3
"""List every route that answers an anonymous browser (no session, valid CSRF token) with something other than a login redirect / 401 / 403.

Run against an ISOLATED data dir only (it imports the app and starts it in-process):
  ITOPS_DB=/tmp/inv/itops.db MMIT_E2E=1 ITOPS_P4=0 ITOPS_POLLER=0 ITOPS_SCANNER=0 ITOPS_RUNNER=0 .venv/bin/python scripts/unauth_route_inventory.py
Prints one line per exposed route: METHOD PATH STATUS. Review each; every entry must be intentional (login page, health, public portal, token-authenticated machine route).
"""
import os, re, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient
from app.main import app

def fill(path):
    return re.sub(r"{[^}]*}", "1", path)

def main():
    with TestClient(app, follow_redirects=False, raise_server_exceptions=False) as c:
        c.get("/login")
        tok = c.cookies.get("csrf_token") or ""
        out = []
        for r in app.routes:
            methods = sorted(m for m in (getattr(r, "methods", None) or []) if m not in ("HEAD", "OPTIONS"))
            path = getattr(r, "path", None)
            if not path or not methods or path.startswith("/static"):
                continue
            for m in methods:
                hdr = {"x-csrf-token": tok}
                resp = c.request(m, fill(path), headers=hdr, data={} if m != "GET" else None)
                loc = resp.headers.get("location", "")
                if resp.status_code in (401, 403) or (resp.status_code in (302, 303, 307) and "/login" in loc):
                    continue
                out.append((path, m, resp.status_code, loc))
        for path, m, sc, loc in sorted(out):
            print(f"{m:6} {path:55} {sc} {loc}")
        print(f"# {len(out)} anonymous-reachable method/route pairs", file=sys.stderr)

if __name__ == "__main__":
    main()
