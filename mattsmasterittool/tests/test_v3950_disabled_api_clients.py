"""Bearer tokens of a disabled API client are refused, even if a concurrent request issued one after disabling."""
import atexit
import hashlib
import os
import re
import secrets
import shutil
import sys
import tempfile
import time
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
D = tempfile.mkdtemp(prefix="mmit-disabled-client-")
atexit.register(shutil.rmtree, D, True)
for k in ("MMIT_E2E", "MMIT_SEED_DEMO", "MMIT_REQUIRE_ISOLATED", "MMIT_DB_ENGINE", "MMIT_KEY_DIR", "MMIT_PASSWORD_HASH"):
    os.environ.pop(k, None)
os.environ.update(ITOPS_DB=os.path.join(D, "itops.db"), DATA_DIR=D, MMIT_AUTH_LOG=os.path.join(D, "auth.log"))
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"
sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient
from app.main import app
from app import db
from app.db import ex, hashpw, q, now
from app.p4 import apiq, mcp_hub


def run():
    with TestClient(app) as web, TestClient(app) as api:
        pw = "Orchid!R7-" + secrets.token_hex(10)
        password_hash = hashpw(pw)
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin,active) VALUES(?,?,?,?,?,?,1)",
           ("disable-admin", password_hash, "Disable admin", "disable@example.com", "Admin", 1))
        oid = ex("INSERT INTO orgs(name,ts) VALUES(?,?)", ("Disable test customer", now()))
        m = re.search(r'name="csrf_token" value="([^"]+)"', web.get("/login").text)
        r = web.post("/login", data={"username": "disable-admin", "password": pw, "csrf_token": m.group(1)}, follow_redirects=False)
        assert r.status_code == 303

        def token(cid):
            value = apiq.PAT_PREFIX + secrets.token_urlsafe(24)
            ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,created,revoked) VALUES(?,?,?,?,?,'pat',?,0)",
               (hashlib.sha256(value.encode()).hexdigest(), cid, oid, "assets:read", time.time() + 3600, now()))
            return value

        def make():
            cid, sec = "mmit_" + secrets.token_hex(8), secrets.token_urlsafe(24)
            ident = ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts,disabled) VALUES(?,?,?,?,?,?,?,0)",
                       (oid, "Test client", cid, hashpw(sec), "assets:read", "disable-admin", now()))
            return ident, cid, sec

        def status(value):
            return api.get("/api/v1/assets", headers={"Authorization": "Bearer " + value}).status_code

        def disable(ident):
            csrf = re.search(r'name="csrf-token" content="([^"]+)"', web.get("/about", follow_redirects=True).text).group(1)
            r = web.post(f"/apitokens/clients/{ident}/disable", data={"csrf_token": csrf}, follow_redirects=False)
            assert r.status_code == 303, (r.status_code, r.text[:200])
            assert q("SELECT disabled FROM api_clients WHERE id=?", (ident,), one=True)["disabled"] == 1

        ident, cid, _ = make()
        active_id, active_cid, _ = make()
        old, active = token(cid), token(active_cid)
        assert status(old) == 200 and status(active) == 200
        disable(ident)
        assert status(old) == 401

        # A token remaining after the client was disabled must be refused by the bearer check itself.
        remaining = token(cid)
        assert status(remaining) == 401
        assert status(active) == 200
        print("PASS existing and remaining tokens of a disabled client are refused; other clients still work", flush=True)

        # Disable the client while an OAuth token request is verifying its secret.
        ident, cid, sec = make()
        real_check = db.checkpw
        disabled = []

        def check_and_disable(value, encoded):
            result = real_check(value, encoded)
            if not disabled:
                disabled.append(True)
                disable(ident)
            return result

        with mock.patch.object(db, "checkpw", side_effect=check_and_disable):
            r = api.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": cid, "client_secret": sec})
        assert disabled
        if r.status_code == 200:
            assert status(r.json()["access_token"]) == 401
        else:
            assert r.status_code in (400, 401)
        print("PASS a token issued concurrently with disabling its client is refused", flush=True)

        assert status(token("")) == 200
        assert status(token(None)) == 200
        print("PASS tokens with no API client still work", flush=True)

        mcp = "mmit_mcp_" + secrets.token_urlsafe(24)
        ex("INSERT INTO mcp_inbound_tokens(org_id,label,token_hash,created_by,revoked) VALUES(?,?,?,?,0)",
           (oid, "Test MCP", hashlib.sha256(mcp.encode()).hexdigest(), "disable-admin"))
        req = mock.Mock()
        req.headers = {"Authorization": "Bearer " + mcp}
        from fastapi import HTTPException
        with db.conn() as c, mock.patch.object(mcp_hub, "get_inbound_config", return_value={"enabled": True}):
            found, _ = mcp_hub._authenticate_inbound_token(c, req)
            assert found["org_id"] == oid
            c.execute("UPDATE mcp_inbound_tokens SET revoked=1 WHERE token_hash=?", (hashlib.sha256(mcp.encode()).hexdigest(),))
            for value in (mcp, old):
                req.headers = {"Authorization": "Bearer " + value}
                try:
                    mcp_hub._authenticate_inbound_token(c, req)
                    raise AssertionError("MCP accepted an invalid token")
                except HTTPException as e:
                    assert e.status_code == 401
        print("PASS MCP uses its own tokens and refuses revoked tokens and API tokens", flush=True)


if __name__ == "__main__":
    try:
        run()
    finally:
        shutil.rmtree(D, ignore_errors=True)
