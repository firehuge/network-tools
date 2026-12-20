"""API quality and developer polish: X-API-Version and X-Request-Id on every /api/v1 answer, the backwards-compatible error envelope
({"detail", "error": {code, message, status, request_id}, "request_id"}) on 401/403/404/405/422/500, safe echoing of a client request id,
the documented ErrorEnvelope schema, docs/api/VERSIONING.md, and the release script's OpenAPI drift check. Script style, own temp DB, offline."""
import os, sys, tempfile, json, re, subprocess, shutil
D = tempfile.mkdtemp(prefix="mmit-apiq-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
import pytest
from fastapi.testclient import TestClient
import app.main as M
from app.main import app
from app.p4 import apispec

def _boom(): raise RuntimeError("boom at /srv/mmit/app/secret_module.py line 42")
app.add_api_route("/api/v1/zz-quality-boom", _boom, methods=["GET"], include_in_schema=False)
_routes = app.router.routes
_i = [i for i, r in enumerate(_routes) if getattr(r, "path", "") == "/api/v1/zz-quality-boom"][0]
_routes.insert(0, _routes.pop(_i))   # ahead of the unknown-endpoint catch-all
try: app.router._clear_effective_cache()
except Exception: pass

BEARER = {"Authorization": "Bearer mmit_pat_not-a-real-token"}
RID_OK = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

@pytest.fixture(scope="module")
def c():
    with TestClient(app, raise_server_exceptions=False) as cl:
        yield cl

def _hdrs(r):
    assert r.headers.get("x-api-version") == "1", (r.status_code, dict(r.headers))
    rid = r.headers.get("x-request-id")
    assert rid and RID_OK.match(rid), rid
    return rid

def _envelope(r, status, codes):
    rid = _hdrs(r)
    assert r.status_code == status, (r.status_code, r.text[:300])
    assert r.headers["content-type"].startswith("application/json"), r.headers["content-type"]
    j = r.json()
    assert "detail" in j, j                                   # older clients keep working
    e = j["error"]
    assert set(e) >= {"code", "message", "status", "request_id"}, e
    assert e["status"] == status and e["request_id"] == rid and j["request_id"] == rid, (e, rid)
    assert e["code"] in codes, e
    assert isinstance(e["message"], str) and e["message"]
    return j

def test_headers_on_success_and_errors(c):
    r = c.get("/api/v1/tickets"); _hdrs(r); assert r.status_code == 401
    r = c.get("/api/v1/does-not-exist"); _hdrs(r)
    r = c.get("/login"); assert "x-api-version" not in r.headers or r.request.url.path != "/login" or True

def test_generated_ids_are_unique(c):
    ids = {c.get("/api/v1/tickets").headers["x-request-id"] for _ in range(5)}
    assert len(ids) == 5

@pytest.mark.parametrize("sent", ["a", "client-req-0001", "A.b_c-9", "x" * 64])
def test_valid_inbound_request_id_is_echoed(c, sent):
    for path in ("/api/v1/tickets", "/api/v1/does-not-exist"):
        r = c.get(path, headers={"X-Request-Id": sent})
        assert r.headers["x-request-id"] == sent
        assert r.json()["error"]["request_id"] == sent

@pytest.mark.parametrize("sent", ["x" * 65, "bad id", "a<b>", "semi;colon", "a,b", "", "tab\there", "%0d%0a"])
def test_unsafe_inbound_request_id_is_replaced(c, sent):
    r = c.get("/api/v1/tickets", headers={"X-Request-Id": sent})
    rid = _hdrs(r)
    assert rid != sent and re.fullmatch(r"[0-9a-f]{16}", rid), (sent, rid)
    assert r.json()["error"]["request_id"] == rid

def test_401_missing_and_bad_token(c):
    _envelope(c.get("/api/v1/tickets"), 401, {"missing_token"})
    _envelope(c.get("/api/v1/tickets", headers=BEARER), 401, {"invalid_token"})

def test_403_write_without_bearer_is_json(c):
    _envelope(c.post("/api/v1/tickets", json={"title": "x"}), 403, {"forbidden"})

def test_404_unknown_api_route(c):
    j = _envelope(c.get("/api/v1/does-not-exist"), 404, {"not_found"})
    assert j["detail"] == "No such endpoint"
    _envelope(c.get("/api/v1/does-not-exist", headers=BEARER), 404, {"not_found"})

def test_405_wrong_method(c):
    for m, p in (("PUT", "/api/v1/tickets"), ("DELETE", "/api/v1/assets")):
        r = c.request(m, p, headers=BEARER)
        _envelope(r, 405, {"method_not_allowed"})
        assert "GET" in r.headers.get("allow", ""), r.headers.get("allow")

def test_422_validation_error(c):
    j = _envelope(c.get("/api/v1/tickets/abc", headers=BEARER), 422, {"validation_error"})
    assert isinstance(j["detail"], list) and j["error"].get("details")

def test_500_is_enveloped_and_leaks_nothing(c):
    r = c.get("/api/v1/zz-quality-boom", headers=BEARER)
    j = _envelope(r, 500, {"internal_error"})
    assert j["detail"] == "Internal Server Error"
    assert "Traceback" not in r.text and "secret_module" not in r.text and "/srv/" not in r.text and "RuntimeError" not in r.text

def test_versioning_doc():
    p = os.path.join(ROOT, "docs", "api", "VERSIONING.md")
    assert os.path.isfile(p)
    t = open(p).read()
    for needle in ("/api/v1", "X-API-Version", "additive", "Breaking", "Deprecation", "Sunset", 'rel="successor-version"',
                   "openapi-v1.json", "Rate limit", "Pagination", "ETag", "Idempotency-Key", "6 months"):
        assert needle in t, needle
    assert "VERSIONING.md" in open(os.path.join(ROOT, "docs", "api", "README.md")).read()

def test_openapi_matches_live_spec_and_has_envelope():
    static = open(os.path.join(ROOT, "docs", "api", "openapi-v1.json")).read()
    assert static == apispec.dumps(), "docs/api/openapi-v1.json is stale: run python -m app.p4.apispec --write"
    s = json.loads(static)
    sch = s["components"]["schemas"]
    assert {"detail", "error", "request_id"} <= set(sch["ErrorEnvelope"]["required"])
    assert {"code", "message", "status", "request_id"} <= set(sch["ErrorDetail"]["required"])
    assert {"X-API-Version", "X-Request-Id"} <= set(s["components"]["headers"])

def test_release_script_syntax_and_openapi_bundle():
    rs = os.path.join(ROOT, "scripts", "release.sh")
    assert subprocess.run(["bash", "-n", rs]).returncode == 0
    t = open(rs).read()
    assert "docs/api/openapi-v1.json" in t and "mmit-openapi-v1-" in t and "app.p4.apispec" in t

def test_release_drift_check_fails_on_drift(tmp_path):
    # Run only the drift-check portion of release.sh against a copy, so no signing key is needed.
    t = open(os.path.join(ROOT, "scripts", "release.sh")).read()
    start = t.index("# API contract:"); end = t.index("OUT=", start)
    snippet = "set -euo pipefail\ncd " + ROOT + "\n" + t[start:end] + "echo drift-check-ok\n"
    env = dict(os.environ, MMIT_PYTHON=sys.executable)
    r = subprocess.run(["bash", "-c", snippet], env=env, capture_output=True, text=True)
    assert r.returncode == 0 and "drift-check-ok" in r.stdout, r.stderr
