"""Requests through the bundled web server keep their own authentication or carry a CSRF token."""
import ast
import base64
import datetime
import os
import re
import secrets
import shutil
import tempfile
import urllib.parse
import zlib
from html.parser import HTMLParser
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_TMP = tempfile.mkdtemp(prefix="mmit-proxy-csrf-")
os.environ["ITOPS_DB"] = os.path.join(_TMP, "t.db")
os.environ["DATA_DIR"] = _TMP
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"

from fastapi.testclient import TestClient  # noqa: E402
from app import db, security  # noqa: E402
from app.main import app  # noqa: E402
from app.p4 import init13, sso  # noqa: E402

PASSWORD = "Test-password-12345!"


@pytest.fixture(scope="module", autouse=True)
def initialized():
    db.init()
    init13()
    with TestClient(app):
        if not db.q("SELECT id FROM users WHERE username='proxycsrfadmin'", one=True):
            db.ex(
                "INSERT INTO users(username,pw_hash,name,email,groups,platform_admin,active,source) VALUES(?,?,?,?,?,1,1,'local')",
                ("proxycsrfadmin", db.hashpw(PASSWORD), "Proxy Test Admin", "proxycsrfadmin@example.com", "Admin"),
            )
        yield
    shutil.rmtree(_TMP, ignore_errors=True)


@pytest.fixture
def proxy():
    return {"X-MMIT-Proxy-Key": sso.cac_key(), "Accept": "application/json"}


@pytest.fixture
def idp(monkeypatch):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp.example.com")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    values = {
        "saml_enabled": "on",
        "saml_idp_sso_url": "https://idp.example.com/sso",
        "saml_idp_cert": pem,
        "saml_idp_entity": "https://idp.example.com/entity",
        "saml_sp_entity": "https://mmit.example.com/sp",
        "saml_group_map": '{"Server":"Server"}',
        "saml_groups_attr": "groups",
    }
    original = sso.cfg
    monkeypatch.setattr(sso, "cfg", lambda k, d="": values.get(k) if k in values else original(k, d))
    if not db.q("SELECT id FROM users WHERE username='proxysamluser'", one=True):
        db.ex(
            "INSERT INTO users(username,pw_hash,name,email,groups,source) VALUES(?,?,?,?,?,?)",
            ("proxysamluser", "x", "Proxy SAML User", "proxysamluser@example.com", "Server", "saml"),
        )

    def signed(request_id, audience="https://mmit.example.com/sp", sign=True):
        from lxml import etree
        from signxml import XMLSigner

        fmt = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")
        begin = fmt(now - datetime.timedelta(minutes=1))
        end = fmt(now + datetime.timedelta(minutes=5))
        aid = "_" + secrets.token_hex(16)
        assertion = etree.fromstring(
            f"""<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{aid}" Version="2.0" IssueInstant="{begin}">
<saml:Issuer>https://idp.example.com/entity</saml:Issuer>
<saml:Subject><saml:NameID>proxysamluser</saml:NameID>
<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
<saml:SubjectConfirmationData Recipient="http://testserver/sso/saml/acs" NotOnOrAfter="{end}" InResponseTo="{request_id}"/>
</saml:SubjectConfirmation></saml:Subject>
<saml:Conditions NotBefore="{begin}" NotOnOrAfter="{end}"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>
<saml:AttributeStatement><saml:Attribute Name="groups"><saml:AttributeValue>Server</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>
</saml:Assertion>""".encode()
        )
        if sign:
            assertion = XMLSigner(c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#").sign(
                assertion, key=key, cert=pem, reference_uri=aid
            )
        response = (
            b'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_response" Version="2.0">'
            b'<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
            + etree.tostring(assertion)
            + b"</samlp:Response>"
        )
        return base64.b64encode(response).decode()

    return signed


def start_saml(c):
    r = c.get("/sso/saml/login", follow_redirects=False)
    assert r.status_code == 303, r.text[:300]
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(r.headers["location"]).query)
    xml = zlib.decompress(base64.b64decode(query["SAMLRequest"][0]), -15).decode()
    return re.search(r'\bID="([^"]+)"', xml).group(1)


def saml_post(c, payload, proxy):
    return c.post(
        "/sso/saml/acs",
        data={"SAMLResponse": payload, "RelayState": "/"},
        headers=dict(proxy, Origin="https://idp.example.com"),
        follow_redirects=False,
    )


def saml_logins():
    return db.q("SELECT COUNT(*) AS n FROM audit WHERE who='proxysamluser' AND action LIKE 'login via saml%'", one=True)["n"]


def test_saml_acs_through_proxy_reaches_handler(idp, proxy):
    with TestClient(app) as c:
        rid = start_saml(c)
        saved = dict(c.cookies)
        payload = idp(rid)
        before = saml_logins()
        r = saml_post(c, payload, proxy)
        assert r.status_code == 303, (r.status_code, r.text[:300])
        assert saml_logins() == before + 1
        # The same signed assertion cannot be used again.
        c.cookies.clear()
        for k, v in saved.items():
            c.cookies.set(k, v)
        replay = saml_post(c, payload, proxy)
        assert replay.status_code == 401, (replay.status_code, replay.text[:300])
        assert saml_logins() == before + 1


@pytest.mark.parametrize("case", ["unsigned", "audience", "request", "no-pending"])
def test_saml_acs_through_proxy_still_verifies_response(idp, proxy, case):
    with TestClient(app) as c:
        rid = start_saml(c)
        if case == "unsigned":
            payload, expected = idp(rid, sign=False), 401
        elif case == "audience":
            payload, expected = idp(rid, audience="https://other.example.com/sp"), 401
        elif case == "request":
            payload, expected = idp("_another-request"), 401
        else:
            payload, expected = idp(rid), 400
            c.cookies.clear()
        before = saml_logins()
        r = saml_post(c, payload, proxy)
        assert r.status_code == expected, (r.status_code, r.text[:300])
        expected_detail = {
            "unsigned": "SAML signature invalid",
            "audience": "Wrong Audience",
            "request": "InResponseTo mismatch",
            "no-pending": "No pending SAML login",
        }[case]
        assert expected_detail in r.text, (r.status_code, r.text[:300])
        assert saml_logins() == before


def test_only_exact_saml_acs_path_is_exempt(proxy):
    assert "/sso/saml/acs" in security.CSRF_EXEMPT_EXACT
    assert not any("/sso/saml/acs".startswith(p) for p in security.CSRF_EXEMPT_PREFIXES)
    with TestClient(app) as c:
        r = c.post("/sso/saml/acs/other", data={"SAMLResponse": "eA=="}, headers=proxy, follow_redirects=False)
        assert r.status_code == 403 and r.json()["detail"] == "CSRF validation failed"


class Forms(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms = []
        self.current = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.current = {"method": (a.get("method") or "get").lower(), "action": a.get("action") or "", "fields": {}}
            self.forms.append(self.current)
        elif tag == "input" and self.current is not None and a.get("name"):
            self.current["fields"][a["name"]] = a.get("value") or ""

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None


def parse_forms(text):
    p = Forms()
    p.feed(text)
    p.close()
    return p.forms


def test_oncall_mobile_buttons_use_page_token(proxy):
    db.ex("DELETE FROM pages WHERE title='Proxy CSRF test page'")
    db.ex(
        "INSERT INTO pages(ts,title,detail,severity,source,status) VALUES(?,?,?,?,?,?)",
        (db.now(), "Proxy CSRF test page", "", "High", "test", "Triggered"),
    )
    pid = db.q("SELECT id FROM pages WHERE title='Proxy CSRF test page'", one=True)["id"]

    def status():
        return db.q("SELECT status FROM pages WHERE id=?", (pid,), one=True)["status"]

    with TestClient(app) as c:
        login_page = c.get("/login")
        token = next(f["fields"]["csrf_token"] for f in parse_forms(login_page.text) if f["fields"].get("csrf_token"))
        r = c.post("/login", data={"username": "proxycsrfadmin", "password": PASSWORD, "csrf_token": token}, follow_redirects=False)
        assert r.status_code == 303, (r.status_code, r.text[:300])
        for action, expected in (("ack", "Acknowledged"), ("resolve", "Resolved")):
            page = c.get("/m/oncall", headers=proxy, follow_redirects=False)
            assert page.status_code == 200, (page.status_code, page.headers.get("location"), page.text[:300])
            action_path = f"/m/oncall/pages/{pid}/{action}"
            form = next(f for f in parse_forms(page.text) if f["action"] == action_path)
            before = status()
            missing = c.post(action_path, data={}, headers=proxy, follow_redirects=False)
            assert missing.status_code == 403 and missing.json()["detail"] == "CSRF validation failed"
            wrong = c.post(action_path, data={"csrf_token": "incorrect-token"}, headers=proxy, follow_redirects=False)
            assert wrong.status_code == 403
            assert status() == before
            assert form["fields"].get("csrf_token")
            ok = c.post(action_path, data={"csrf_token": form["fields"]["csrf_token"]}, headers=proxy, follow_redirects=False)
            assert ok.status_code == 303, (ok.status_code, ok.text[:300])
            assert status() == expected


FORM = re.compile(r"<form\b[^>]*>.*?(?:</form\s*>|\Z)", re.I | re.S)
TOKEN = re.compile(r"""<input\b[^>]*\bname\s*=\s*["']?csrf_token\b[^>]*>""", re.I)
REF = re.compile(r"""\{%-?\s*(extends|include|import|from)\s+['"]([^'"]+)['"]""")


def missing_forms(text):
    text = re.sub(r"\{#.*?#\}|<!--.*?-->", "", text, flags=re.S)
    missing = []
    for m in FORM.finditer(text):
        form = m.group()
        opening = re.match(r"<form\b[^>]*>", form, re.I | re.S).group()
        method = re.search(r"""\bmethod\s*=\s*(?:["']([^"']*)["']|([^\s>]+))""", opening, re.I)
        if method and (method.group(1) or method.group(2) or "").lower() in ("post", "put", "patch", "delete"):
            tokens = TOKEN.findall(form)
            if not any(re.search(r"""\bvalue\s*=\s*["'][^"']+["']""", t) for t in tokens):
                missing.append(" ".join(opening.split()))
    return missing


def test_every_mutating_form_on_standalone_pages_has_csrf_token():
    tpl_dir = ROOT / "app" / "templates"
    templates = {str(p.relative_to(tpl_dir)): p.read_text(encoding="utf-8") for p in tpl_dir.rglob("*.html")}

    def refs(name, kinds):
        return [target for kind, target in REF.findall(templates.get(name, "")) if kind in kinds]

    def extends_base(name, seen=()):
        if name == "base.html":
            return True
        if name in seen:
            return False
        return any(extends_base(p, seen + (name,)) for p in refs(name, {"extends"}))

    def content(name, seen=None):
        seen = set() if seen is None else seen
        if name in seen:
            return ""
        seen.add(name)
        return templates.get(name, "") + "\n" + "\n".join(
            content(child, seen) for child in refs(name, {"include", "import", "from"})
        )

    assert len(missing_forms('<form method="post" action="/example"><button>Save</button></form>')) == 1
    assert not missing_forms('<form method="get" action="/example"></form>')

    base = templates["base.html"]
    assert "querySelectorAll('form')" in base and "i.name='csrf_token'" in base

    python_sources = {p: p.read_text(encoding="utf-8", errors="replace") for p in sorted((ROOT / "app").rglob("*.py"))}
    rendered = set()
    for p, src in python_sources.items():
        if "render" not in src and "TemplateResponse" not in src and "get_template" not in src:
            continue
        if p.name == "apispec.py":
            continue
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
                if fn in ("render", "TemplateResponse", "get_template", "select_template"):
                    for arg in list(node.args) + [k.value for k in node.keywords]:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value in templates:
                            rendered.add(arg.value)

    included = {child for name in templates for child in refs(name, {"include", "import", "from"})}
    failures = []
    checked = 0
    for name in sorted(templates):
        if extends_base(name):
            continue
        if name in included and name not in rendered and not re.search(r"<html\b|<!doctype\s+html", templates[name], re.I):
            continue  # fragment displayed inside another template
        text = content(name)
        checked += len(FORM.findall(text))
        for form in missing_forms(text):
            failures.append(f"{name}: {form}")

    # HTML pages assembled in Python. The demo decoy is handled before the CSRF middleware.
    # The /page/ on-call link authenticates with the token in its URL.
    for p, src in python_sources.items():
        if not re.search(r"<form\b", src, re.I) or p.name == "normalize.py":
            continue
        tree = ast.parse(src)
        rel = str(p.relative_to(ROOT))
        for node in ast.walk(tree):
            if isinstance(node, (ast.Constant, ast.JoinedStr)):
                if isinstance(node, ast.JoinedStr):
                    value = "".join(v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else "x" for v in node.values)
                elif isinstance(node.value, str):
                    value = node.value
                else:
                    continue
                if not re.search(r"<form\b", value, re.I):
                    continue
                for form in missing_forms(value):
                    if rel == "app/demo_mode.py" and 'action="/wp-login.php"' in form:
                        continue
                    if rel == "app/p4/oncall.py" and form == '<form method="post">' and "/page/" in security.CSRF_EXEMPT_PREFIXES:
                        continue
                    failures.append(f"{rel}:{node.lineno}: {form}")

    assert checked > 0
    assert not failures, "Forms without a CSRF token:\n" + "\n".join(failures)
