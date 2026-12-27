"""v2880 GA Gate G2: final Bandit Medium sweep for app/p4/bdcapture.py, app/seed2.py and app/main.py (5 -> 0, 0 suppression comments)."""
import json
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ["app/p4/bdcapture.py", "app/seed2.py", "app/main.py"]


@pytest.fixture(scope="module")
def appmod():
    sys.path.insert(0, str(ROOT))
    for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
        import os
        os.environ[k] = "0"
    import app.main  # noqa: F401  load the app in its normal order
    from app import db
    db.init()
    from app.p4 import bdcapture
    bdcapture.migrate()
    return db


def test_zero_suppression_comments_and_bandit_clean():
    for rel in TARGETS:
        src = (ROOT / rel).read_text(encoding="utf-8")
        assert not re.search(r"#\s*nosec\b", src), rel
    bandit_bin = shutil.which("bandit")
    if not bandit_bin and Path("/workspace/b84-work/scanvenv/bin/bandit").exists():
        bandit_bin = "/workspace/b84-work/scanvenv/bin/bandit"
    if not bandit_bin:
        pytest.skip("bandit not installed")
    proc = subprocess.run([bandit_bin, "-q", "-ll", "-f", "json", *TARGETS], cwd=str(ROOT), capture_output=True, text=True)
    results = json.loads(proc.stdout or "{}").get("results", [])
    assert [r for r in results if r.get("issue_severity") in ("MEDIUM", "HIGH")] == []


def test_bdcapture_http_get_refuses_non_https(appmod, monkeypatch):
    from app.p4 import bdcapture as C
    opened = []

    def boom(*a, **k):
        opened.append(a)
        raise AssertionError("network must not be touched for a non-https URL")

    monkeypatch.setattr(urllib.request, "build_opener", boom)
    for bad in ("http://example.com/x", "file:///etc/hostname", "ftp://example.com/x", "gopher://example.com/"):
        with pytest.raises(ValueError):
            C._http_get(bad)
    assert opened == []


def test_bdcapture_http_get_https_and_http_errors(appmod, monkeypatch):
    from app.p4 import bdcapture as C

    class Resp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n): return b'{"ok": true}'

    seen = {}

    class Opener:
        def open(self, req, timeout=None):
            seen["url"] = req.full_url; seen["timeout"] = timeout
            if "err" in req.full_url:
                import io
                raise urllib.error.HTTPError(req.full_url, 429, "rate", {}, io.BytesIO(b"slow down"))
            return Resp()

    monkeypatch.setattr(urllib.request, "build_opener", lambda *h: Opener())
    assert C._http_get("https://api.sam.gov/opportunities/v2/search?limit=1", timeout=7) == (200, b'{"ok": true}')
    assert seen["timeout"] == 7 and seen["url"].startswith("https://api.sam.gov/")
    assert C._http_get("https://api.sam.gov/err") == (429, b"slow down")


def test_bdcapture_redirect_handler_https_only():
    from app.p4 import bdcapture as C
    h = C._HttpsOnlyRedirect()
    req = urllib.request.Request("https://api.sam.gov/a")
    with pytest.raises(urllib.error.URLError):
        h.redirect_request(req, None, 302, "Found", {}, "http://example.com/b")
    with pytest.raises(urllib.error.URLError):
        h.redirect_request(req, None, 302, "Found", {}, "file:///etc/hostname")


def test_bdcapture_run_row_static_sql_matches_previous_defaults(appmod):
    from app.p4 import bdcapture as C
    q = appmod.q
    rid = C._run_row("import", None, "ok", "tester", artifact="a.json", sha256="ab", items=4)
    row = q("SELECT * FROM bd_feed_runs WHERE id=?", (rid,), one=True)
    assert (row["trigger"], row["search_id"], row["status"], row["who"]) == ("import", None, "ok", "tester")
    assert (row["artifact"], row["sha256"], row["items"]) == ("a.json", "ab", 4)
    assert row["new_items"] == 0 and row["error"] is None and row["http_status"] is None and row["ts"]
    rid2 = C._run_row("manual", 3, "error", "tester", http_status=401, error="bad key", posted_from="2026-12-01", posted_to="2026-12-15")
    row2 = q("SELECT * FROM bd_feed_runs WHERE id=?", (rid2,), one=True)
    assert (row2["search_id"], row2["http_status"], row2["error"], row2["posted_from"], row2["posted_to"], row2["items"]) == (3, 401, "bad key", "2026-12-01", "2026-12-15", 0)
    rid3 = C._run_row("schedule", 1, "deferred", "system")
    assert q("SELECT items FROM bd_feed_runs WHERE id=?", (rid3,), one=True)["items"] == 0
    with pytest.raises(ValueError):
        C._run_row("manual", 1, "ok", "tester", **{"status=1, who": "x"})
    assert "?" in C._RUN_INSERT and "{" not in C._RUN_INSERT and "%" not in C._RUN_INSERT


def _old_redacted_html(v):
    from markupsafe import Markup, escape
    t = str(escape(v or ""))
    return Markup(re.sub(r"&lt;redacted(:[0-9a-f]+)?&gt;", lambda m: "<redacted" + (m.group(1) or "") + ">", t))


@pytest.mark.parametrize("v", [
    None, "", "plain", "<redacted>", "psk=<redacted:abc123> end", "<script>alert(1)</script>",
    "&lt;redacted&gt;", "<redacted:>", "<redacted:ABC>", "<redacted:abc", "a<redacted>b<redacted:0f>c",
    "quote \" & amp ' <b>", "<redacted:deadbeef>",
])
def test_main_redacted_html_output_unchanged(appmod, v):
    from markupsafe import Markup
    import app.main as M
    out = M._redacted_html(v)
    assert isinstance(out, Markup)
    assert str(out) == str(_old_redacted_html(v))


def test_main_redacted_html_escapes_injection(appmod):
    import app.main as M
    out = str(M._redacted_html("<img src=x onerror=alert(1)><redacted:aa>"))
    assert "<img" not in out and "&lt;img" in out and "<redacted:aa>" in out
    assert M.T.env.filters["redacted_html"] is M._redacted_html


def test_seed2_no_weak_crypto_primitives_and_demo_cert_seeds_weak(appmod, tmp_path):
    import ast
    src = (ROOT / "app/seed2.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = ast.unparse(node.func)
            assert not fn.endswith("SHA1") and not fn.endswith("MD5"), f"weak hash call in seed2.py: {fn}"
            if fn.endswith("generate_private_key"):
                sizes = [kw.value for kw in node.keywords if kw.arg == "key_size"] + list(node.args[1:2])
                for sz in sizes:
                    assert isinstance(sz, ast.Constant) and isinstance(sz.value, int) and sz.value >= 2048, ast.unparse(node)
    assert "hashes.SHA1" not in src and "generate_private_key(public_exponent=65537, key_size=1024)" not in src
    q = appmod.q
    if not q("SELECT 1 FROM certs WHERE name='demo-f5-mgmt.internal'", one=True):
        from app import seed2
        seed2.run()
    row = q("SELECT name, key_type, key_size, sig_alg, status, demo, host, port, source FROM certs WHERE name='demo-f5-mgmt.internal'", one=True)
    assert row is not None, "demo-f5-mgmt.internal was not seeded"
    assert (row["key_type"], row["key_size"], row["sig_alg"], row["status"]) == ("RSA", 1024, "SHA1-RSA", "Weak"), row
    assert row["demo"] == 1 and (row["host"], row["port"], row["source"]) == ("10.10.0.9", 443, "tls-probe"), row
    from app import certs
    assert certs.weak(row) == ["RSA 1024 < 2048", "weak signature SHA1-RSA"]
