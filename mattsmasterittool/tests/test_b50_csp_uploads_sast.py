"""B-50: Strict CSP (style-src-attr 'none', zero inline styles), bounded uploads/bodies,
and SAST/dependency hygiene regression suite.
Script style, own temp DB (removed in finally), 100% offline."""
import ast
import asyncio
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

D = tempfile.mkdtemp(prefix="b50-csp-uploads-sast-")
os.environ["ITOPS_DB"] = os.path.join(D, "t.db")
os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

try:
    from fastapi import HTTPException
    from fastapi.testclient import TestClient
    import app.main as M
    from app.main import app
    from app import security as sec
    from app.db import ex, hashpw, now
    from app.p4 import rfpshred

    def ok(msg: str) -> None:
        print(f"PASS {msg}")

    # =========================================================================
    # PILLAR 1: Strict CSP (style-src-attr 'none', zero inline style=)
    # =========================================================================
    csp = sec.build_csp("b50nonce")
    assert "style-src-attr 'none'" in csp, csp
    assert "style-src-attr 'unsafe-inline'" not in csp, csp
    assert "style-src 'unsafe-inline'" not in csp, csp
    ok("build_csp() enforces style-src-attr 'none' with zero 'unsafe-inline'")

    style_attr_re = re.compile(r'\bstyle\s*=\s*["\']', re.I)

    # 1a. Templates: zero inline style= (only mir_email.html exempted for offline HTML email clients)
    tpl_hits = []
    for p in sorted((ROOT / "app" / "templates").rglob("*.html")):
        if p.name == "mir_email.html":
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        if style_attr_re.search(txt):
            tpl_hits.append(str(p.relative_to(ROOT)))
    assert not tpl_hits, f"Browser templates with inline style= attribute: {tpl_hits}"
    ok("zero browser HTML templates contain inline style= attributes (single or double quoted)")

    # 1b. Python-emitted HTML in app/: zero inline style= attributes
    py_style_hits = []
    for p in sorted((ROOT / "app").rglob("*.py")):
        txt = p.read_text(encoding="utf-8", errors="replace")
        if style_attr_re.search(txt):
            py_style_hits.append(str(p.relative_to(ROOT)))
    assert not py_style_hits, f"Python files in app/ with inline style= attribute: {py_style_hits}"
    ok("zero app/**/*.py files emit inline style= attributes (single or double quoted)")

    # 1c. Static JS: zero inline style= attributes or setAttribute('style', ...)
    js_style_re = re.compile(r'(?:style\s*=\s*["\x27\x60]|setAttribute\(\s*["\x27]style["\x27])', re.I)
    js_hits = []
    for p in sorted((ROOT / "app" / "static").rglob("*.js")):
        for ln, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("/*") or stripped.startswith("//") or stripped.startswith("*"):
                continue
            if js_style_re.search(line):
                js_hits.append(f"{p.relative_to(ROOT)}:{ln}")
    assert not js_hits, f"Static JS files with inline style= attribute: {js_hits}"
    ok("zero app/static/**/*.js files inject inline style= attributes")

    # 1d. Browser-rendered <style> tags must carry a nonce
    style_tag_no_nonce = re.compile(r"<style(?![^>]*nonce)[^>]*>", re.I)
    exempt_style_tag = {
        "app/templates/mir_email.html",  # offline HTML email template
        "app/p4/qol.py",                 # standalone downloaded evidence.html inside ZIP export
        "app/p4/topoexport.py",          # Visio XML <StyleSheet>
        "app/security.py",               # docstring & style_tag() helper
        "app/tzlocal.py",                # docstring comment
    }
    unnonced = []
    for base, pat in [(ROOT / "app" / "templates", "*.html"), (ROOT / "app", "*.py")]:
        for p in sorted(base.rglob(pat)):
            rel = str(p.relative_to(ROOT))
            if rel in exempt_style_tag:
                continue
            if style_tag_no_nonce.search(p.read_text(encoding="utf-8", errors="replace")):
                unnonced.append(rel)
    assert not unnonced, f"Un-nonced <style> tags found in browser-rendered files: {unnonced}"
    ok("all browser-rendered <style> blocks carry a CSP nonce")

    # 1e. Live HTTP CSP header & rendered body checks
    _tc_cm = TestClient(app, raise_server_exceptions=False)
    client = _tc_cm.__enter__()
    for route in ("/login", "/status", "/b50-nonexistent-route-check"):
        resp = client.get(route, headers={"Accept": "text/html"})
        hdr = resp.headers.get("content-security-policy", "")
        assert "style-src-attr 'none'" in hdr, f"{route}: missing style-src-attr 'none' in {hdr}"
        assert "'unsafe-inline'" not in hdr, f"{route}: unsafe-inline present in {hdr}"
        assert not style_attr_re.search(resp.text), f"{route}: inline style= rendered in HTML response"
    ok("live HTTP responses (/login, /status, 404 error page) enforce strict CSP with zero inline style=")

    # =========================================================================
    # PILLAR 2: Bounded Upload & Request Body Reads (AST + Live 413 Tests)
    # =========================================================================
    unbounded_reads = []
    unbounded_bodies = []
    for p in sorted((ROOT / "app").rglob("*.py")):
        rel = str(p.relative_to(ROOT))
        src = p.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(src, filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Await) and isinstance(node.value, ast.Call):
                fn = node.value.func
                if isinstance(fn, ast.Attribute) and fn.attr == "read":
                    if len(node.value.args) == 0:
                        # Only allowed inside app/security.py read_upload_limited TypeError test-stub fallback
                        if not (rel == "app/security.py" and 130 <= node.lineno <= 160):
                            unbounded_reads.append(f"{rel}:{node.lineno}")
                elif isinstance(fn, ast.Attribute) and fn.attr == "body":
                    # app/p4/apiq.py enforces its own 256 KiB cap and is isolated from B-50 (B-36 boundary)
                    if rel != "app/p4/apiq.py":
                        unbounded_bodies.append(f"{rel}:{node.lineno}")

    assert not unbounded_reads, f"Unbounded await *.read() calls in app/: {unbounded_reads}"
    assert not unbounded_bodies, f"Unbounded await *.body() calls in app/: {unbounded_bodies}"
    ok("AST audit: zero unbounded await *.read() or await *.body() calls in app/")

    # 2b. Unit test sec.read_upload_limited & sec.read_body_limited
    class _ChunkedUpload:
        def __init__(self, filename: str, payload: bytes):
            self.filename = filename
            self._buf = payload
            self._pos = 0
        async def read(self, n: int = -1) -> bytes:
            if self._pos >= len(self._buf):
                return b""
            if n < 0:
                out = self._buf[self._pos:]; self._pos = len(self._buf); return out
            out = self._buf[self._pos:self._pos + n]; self._pos += len(out); return out

    try:
        asyncio.run(sec.read_upload_limited(_ChunkedUpload("huge.docx", b"A" * 2048), max_bytes=1024))
        raise AssertionError("expected 413 from read_upload_limited")
    except HTTPException as exc:
        assert exc.status_code == 413, exc.status_code

    class _FakeRequest:
        def __init__(self, chunks: list[bytes], content_length: str | None = None):
            self._chunks = chunks
            self.headers = {"content-length": content_length} if content_length is not None else {}
        async def stream(self):
            for ch in self._chunks:
                yield ch

    # Content-Length early reject
    try:
        asyncio.run(sec.read_body_limited(_FakeRequest([b"ok"], content_length="9999"), max_bytes=1024))
        raise AssertionError("expected 413 on oversized Content-Length")
    except HTTPException as exc:
        assert exc.status_code == 413, exc.status_code

    # Streaming reject without Content-Length
    try:
        asyncio.run(sec.read_body_limited(_FakeRequest([b"x" * 600, b"y" * 600]), max_bytes=1024))
        raise AssertionError("expected 413 on streaming oversize")
    except HTTPException as exc:
        assert exc.status_code == 413, exc.status_code

    # Bounded read succeeds and caches _body
    req_ok = _FakeRequest([b"hello ", b"world"])
    got = asyncio.run(sec.read_body_limited(req_ok, max_bytes=64))
    assert got == b"hello world" and req_ok._body == b"hello world"
    ok("read_upload_limited() and read_body_limited() enforce streaming byte caps with HTTP 413")

    # 2c. Live HTTP 413 rejection on Meraki webhook receiver (uses read_body_limited)
    valid_tok = "a" * 32
    r_meraki = client.post(
        f"/api/meraki/webhook/{valid_tok}",
        content=b"{" + b"x" * (1024 * 1024 + 64) + b"}",
        headers={"Content-Type": "application/json"},
    )
    assert r_meraki.status_code == 413, f"expected 413 on oversized Meraki webhook, got {r_meraki.status_code}"
    ok("live HTTP 413 rejection verified on /api/meraki/webhook/{token}")

    # 2d. Live HTTP 413 rejection on RFP shred upload (using temporarily lowered cap to avoid 20 MiB test payload)
    PW = "B50-TestPass!2026"
    ex("INSERT OR REPLACE INTO users(username, pw_hash, groups, platform_admin, active) VALUES(?,?,?,?,1)",
       ("b50admin", hashpw(PW), "Admin,ISSO,Proposal,BD", 1))
    r_login_page = client.get("/login")
    m_csrf = re.search(r'name="csrf_token" value="([^"]+)"', r_login_page.text)
    assert m_csrf, "missing login csrf_token"
    r_login = client.post("/login", data={"username": "b50admin", "password": PW, "csrf_token": m_csrf.group(1)}, follow_redirects=False)
    assert r_login.status_code in (302, 303), r_login.status_code
    # Create an opportunity so /proposals/{oid}/shred exists
    ex("INSERT INTO bd_opps(number, name, customer_name, stage, est_value, owner, due_ts, response_due, created) VALUES(?,?,?,?,?,?,?,?,?)",
       ("OPP-B50-001", "B-50 Upload Cap Test", "Example Agency", "Active Proposal", 1000000, "b50admin", "2026-12-30", "2026-12-30T17:00:00Z", now()))
    from app.db import q
    oid = q("SELECT id FROM bd_opps ORDER BY id DESC LIMIT 1", one=True)["id"]
    r_shred_page = client.get(f"/proposals/{oid}/shred")
    m_csrf2 = re.search(r'(?:name="csrf_token"\s+value="|name="csrf-token"\s+content=")([^"]+)"', r_shred_page.text)
    assert m_csrf2, f"missing shred csrf_token (status={r_shred_page.status_code})"
    orig_read_upload = sec.read_upload_limited
    async def _tight_cap(upload, *, max_bytes=None, allow_ext=None):
        return await orig_read_upload(upload, max_bytes=1024, allow_ext=allow_ext)
    sec.read_upload_limited = _tight_cap
    try:
        r_big = client.post(
            f"/proposals/{oid}/shred",
            data={"csrf_token": m_csrf2.group(1), "kind": "RFP", "version": "1.0", "pasted_text": ""},
            files={"file": ("oversize.txt", b"Z" * 2048, "text/plain")},
            headers={"Accept": "application/json"},
        )
        assert r_big.status_code == 413, f"expected 413 on oversized shred upload, got {r_big.status_code}"
    finally:
        sec.read_upload_limited = orig_read_upload
    ok("live HTTP 413 rejection verified on /proposals/{oid}/shred upload")

    # =========================================================================
    # PILLAR 3: SAST & Dependency Hygiene Checks
    # =========================================================================
    # 3a. Zero #nosec directives across app/ and scripts/
    nosec_hits = []
    for folder in ("app", "scripts"):
        for p in sorted((ROOT / folder).rglob("*.py")):
            if re.search(r"#\s*nosec\b", p.read_text(encoding="utf-8", errors="replace")):
                nosec_hits.append(str(p.relative_to(ROOT)))
    assert not nosec_hits, f"Unexpected #nosec directives found: {nosec_hits}"
    ok("zero #nosec directives across app/ and scripts/")

    # 3b. install/requirements.txt dependency hygiene: every package has version constraint, no http://
    req_path = ROOT / "install" / "requirements.txt"
    req_lines = [
        ln.strip() for ln in req_path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    assert len(req_lines) >= 20, f"unexpectedly few requirements: {len(req_lines)}"
    unconstrained = [r for r in req_lines if not re.search(r"(>=|==|~=|<=|>|<)", r)]
    insecure_urls = [r for r in req_lines if "http://" in r.lower()]
    assert not unconstrained, f"Unconstrained dependencies in install/requirements.txt: {unconstrained}"
    assert not insecure_urls, f"Insecure http:// URLs in install/requirements.txt: {insecure_urls}"
    ok(f"install/requirements.txt hygiene verified ({len(req_lines)} constrained dependencies, 0 bare/insecure entries)")

    # 3c. Security workflow template enforces SAST, SCA, DAST, and B-50 hygiene
    wf_txt = (ROOT / "docs" / "security" / "workflows" / "security.yml").read_text(encoding="utf-8")
    for token in ("bandit", "semgrep", "pip-audit", "trivy", "zap-baseline.py", "test_b50_csp_uploads_sast.py", "nosec"):
        assert token in wf_txt, f"docs/security/workflows/security.yml missing {token}"
    ok("docs/security/workflows/security.yml includes Bandit, Semgrep, pip-audit, Trivy, ZAP, and B-50 gate")

    # 3d. Bandit -ll check on B-50 modified Python files (when bandit binary is available)
    bandit_bin = shutil.which("bandit") or (
        "/workspace/b84-work/scanvenv/bin/bandit" if os.path.exists("/workspace/b84-work/scanvenv/bin/bandit") else None
    )
    if bandit_bin:
        targets = [
            "app/security.py", "app/toolupdate.py", "app/demo_mode.py",
            "app/p4/statuspage.py", "app/p4/rfpshred.py", "app/p4/agency_checklists.py",
            "app/p4/container_agent.py", "app/p4/inbound_webhooks.py", "app/p4/meraki.py",
            "tests/test_b50_csp_uploads_sast.py",
        ]
        proc = subprocess.run(
            [bandit_bin, "-ll", "-ii", "-b", "docs/security/bandit-baseline.json", "-q", *targets],
            cwd=str(ROOT), capture_output=True, text=True, check=False,
        )
        assert proc.returncode == 0, f"Bandit -ll -ii baseline check found new issues:\n{proc.stdout}\n{proc.stderr}"
        # Also verify app/main.py error-handler lines (300-370) have zero Bandit Medium/High findings
        import json as _json
        proc_m = subprocess.run(
            [bandit_bin, "-ll", "-ii", "-f", "json", "-q", "app/main.py"],
            cwd=str(ROOT), capture_output=True, text=True, check=False,
        )
        m_res = _json.loads(proc_m.stdout or "{}").get("results", [])
        err_hits = [r for r in m_res if 300 <= int(r.get("line_number", 0)) <= 370]
        assert not err_hits, f"Bandit findings in app/main.py error handlers: {err_hits}"
        ok(f"Bandit -ll -ii clean (0 new Medium/High) across all {len(targets)} B-50 files + app/main.py error handlers")
    else:
        ok("Bandit binary not installed in this environment (skipped local subprocess check)")

    print("ALL B-50 CHECKS PASSED")
finally:
    try:
        _tc_cm.__exit__(None, None, None)
    except Exception:
        pass
    shutil.rmtree(D, ignore_errors=True)
