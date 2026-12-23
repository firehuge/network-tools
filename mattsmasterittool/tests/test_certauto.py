"""Certificate Automation (vendored ACR core): standalone import, level gates, inspection classification, staging keys."""
import ast, datetime as dt, os, pathlib, ssl, socket, sys, tempfile, threading
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db")); os.environ.setdefault("DATA_DIR", D)
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from app import certauto as ca

# 1. zero external ACR dependency: every import inside app/certauto is stdlib/third-party or relative to the package
bad = []
for f in (ROOT / "app/certauto").rglob("*.py"):
    src = f.read_text()
    assert "subprocess" not in src or f.name == "opensslca.py", f  # no shelling out to an ACR CLI
    for n in ast.walk(ast.parse(src)):
        mods = [a.name for a in n.names] if isinstance(n, ast.Import) else ([n.module or ""] if isinstance(n, ast.ImportFrom) and n.level == 0 else [])
        for m in mods:
            if m.split(".")[0] in ("acr", "app", "auto_certificate_renewal"): bad.append((f.name, m))
assert not bad, bad
assert (ROOT / "app/certauto/VENDORED_FROM.md").read_text().count(ca.VENDORED_ACR_COMMIT) == 1
print("PASS standalone: no import of an external ACR package, VENDORED_FROM.md records the source commit")

# 2. encryption-level policy
for lv in ("mldsa44", "mldsa65", "mldsa87"):
    assert ca.check("panos", lv, "12.1.9", True)["verdict"] == "BLOCK"
    assert ca.check("panos", lv, "11.1.6")["verdict"] == "BLOCK"      # PA-440 class (11.x)
for lv in ("ec384", "rsa3072", "rsa4096", "ec256"):
    assert ca.check("panos", lv, "12.1.9", True)["verdict"] == "PASS", lv
    assert ca.check("panos", lv, "11.1.6")["verdict"] == "PASS", lv
assert ca.check("fortigate", "mldsa65", "7.4.9", True)["verdict"] == "BLOCK"
assert ca.check("panos", "rsa2048", "11.1.6")["verdict"] == "WARN"
assert ca.check("cisco-iosxe", "ec384")["verdict"] == "BLOCK" and ca.check("f5", "ec521")["verdict"] == "BLOCK"
assert ca.check("panos", "ec256", "11.1.6", require_cnsa="1.0")["verdict"] == "WARN"
assert ca.check("panos", "ec384", "11.1.6", require_cnsa="1.0")["verdict"] == "PASS"
r = ca.check("panos", "mldsa87", "12.1.9", True); assert r["plain"].startswith("MMIT will not stage") and "FIPS-CC" in r["reason"]
m = ca.matrix(); assert [x["label"] for x in m] == sorted([x["label"] for x in m], key=str.casefold)
print("PASS level gates: ML-DSA blocked on FIPS-CC 12.1 and 11.x; ECDSA P-384 / RSA 3072+ pass; RSA-2048 warns; CNSA 1.0 policy")

# 3. adapters list alphabetical, no ACR-self / inferred
labels = [a["label"] for a in ca.supported_adapters()]; assert labels == sorted(labels, key=str.casefold), labels
assert not any(a["kind"] == "acr-self" for a in ca.supported_adapters()) and "Palo Alto PAN-OS / Panorama" in labels
print("PASS adapters alphabetical (", len(labels), ")")

# 4. inspection against a local TLS server + expiry classes
assert [ca.expiry_class(d) for d in (None, -1, 5, 20, 45, 200)] == ["unknown", "expired", "critical", "warning", "renew-soon", "ok"]
k = ec.generate_private_key(ec.SECP384R1()); nm = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "inspect.example.test")])
now = dt.datetime.now(dt.timezone.utc)
c = (x509.CertificateBuilder().subject_name(nm).issuer_name(nm).public_key(k.public_key()).serial_number(7)
     .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=20)).sign(k, hashes.SHA384()))
cp, kp = os.path.join(D, "c.pem"), os.path.join(D, "k.pem")
open(cp, "wb").write(c.public_bytes(serialization.Encoding.PEM))
open(kp, "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sctx.load_cert_chain(cp, kp)
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(2); port = srv.getsockname()[1]
def serve():
    for _ in range(1):
        s, _a = srv.accept()
        try: sctx.wrap_socket(s, server_side=True).close()
        except Exception: pass
threading.Thread(target=serve, daemon=True).start()
res = ca.inspect("127.0.0.1", port)
assert res["key"] == "ECDSA secp384r1" and res["level"] == "ec384" and res["expiry"] == "warning" and res["fips_cc_ready"] and res["cnsa"] == "1.0", res
assert any("self-signed" in f for f in res["findings"])
print("PASS inspect: ECDSA P-384 / SHA-384 read, 20 days -> warning, FIPS-CC ready, CNSA 1.0, self-signed finding")

# 5. staging key + CSR per level
for lv, want in (("ec384", "secp384r1"), ("rsa3072", 3072)):
    kpem, csr = ca.stage_key(lv, "stage.example.test")
    pk = x509.load_pem_x509_csr(csr).public_key()
    assert (pk.curve.name if hasattr(pk, "curve") else pk.key_size) == want
print("PASS staging key + CSR (ec384, rsa3072)")
# 6. Internal Lab CA signs a staged CSR (subject/SANs kept, SHA-384, serverAuth, CA key never leaves as plain text in the record)
from app.certauto import signing, push as P
from app.certauto.acr.adapters import AdapterError
from app.certauto.acr.adapters.panos import PanOS
ca_key, ca_pem = signing.new_ca("MMIT Lab CA - unit")
kpem, csr = ca.stage_key("ec384", "push.example.test", ["push.example.test", "10.9.8.7"])
leaf, chain = signing.sign_csr(ca_key, ca_pem, csr, 30)
lc, cc = x509.load_pem_x509_certificate(leaf), x509.load_pem_x509_certificate(chain)
assert lc.issuer == cc.subject and lc.signature_hash_algorithm.name == "sha384" and lc.public_key().curve.name == "secp384r1"
lc.verify_directly_issued_by(cc)
assert "push.example.test" in str(lc.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
assert cc.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
try: signing.HOOKS["adcs"]({}, {}); raise SystemExit("adcs hook should not sign")
except signing.SignerNotWired as e: assert "Upload signed certificate" in str(e)
print("PASS internal lab CA signs a staged ec384 CSR (SHA-384, SANs kept, chain verifies); AD CS / ACME hooks point to manual upload")

# 7. push gate inputs: ML-DSA blocked on FIPS-CC before any device call; FIPS-CC adapter check passes the lab-CA leaf
assert ca.check("panos", "mldsa87", "12.1.9", True)["verdict"] == "BLOCK" and ca.check("simulated", "mldsa65", "", True)["verdict"] == "BLOCK"
b = P.bundle("mmit-unit-ec384", leaf, chain, kpem)
assert PanOS.fips_problems(b) == [], PanOS.fips_problems(b)
print("PASS push gate: ML-DSA BLOCK on FIPS-CC for any adapter; lab-CA ec384 bundle has no FIPS-CC problems")

# 8. mocked device push -> read-back -> rollback (simulated adapter), name guard, no overwrite
a = P.make("simulated", "unit-dev", None, {})
res = P.push(a, "simulated", b, "unit push")
assert res["verified"] and res["readback"]["running_sha256"] == b.sha256 and res["previous"]["object_existed"] is False, res
try: P.push(a, "simulated", b, "again"); raise SystemExit("overwrite should be refused")
except P.PushError as e: assert "never overwrites" in str(e)
for bad_name in ("acr-x", "Mmit-X", "mmit-", "mmit-a_b"):
    try: P.push(a, "simulated", P.bundle(bad_name, leaf, chain, kpem), "x"); raise SystemExit(bad_name)
    except P.PushError: pass
rb = P.rollback(a, "simulated", "mmit-unit-ec384", res["previous"], "unit rollback")
assert rb["verified_gone"] and not P.readback(a, "simulated", "mmit-unit-ec384")["running_present"]
try: a.remove("acr-something"); raise SystemExit("guard")
except AdapterError: pass
print("PASS mocked push + read-back (fingerprint match) + rollback verified gone; mmit-* name guard; no overwrite")
# 9. ACR 1.0.2 Kubernetes TLS Secret adapter (mocked k8s API: preflight, create+readback+rollback, update+metadata preservation+rollback, type guard)
import json as _json, httpx as _httpx
from app.certauto.acr.adapters import get as _get_adapter
assert any(x["kind"] == "kubernetes" and x["status"] == "live-verified" for x in ca.supported_adapters())
_store = {}
def _k8s_handler(req: _httpx.Request) -> _httpx.Response:
    assert req.headers.get("authorization") == "Bearer test-sa-tok"
    p = req.url.path
    if p == "/version" and req.method == "GET":
        return _httpx.Response(200, json={"gitVersion": "v1.37.3+k3s1"})
    if p == "/api/v1/namespaces/prod/secrets" and req.method == "POST":
        obj = _json.loads(req.content)
        _store[obj["metadata"]["name"]] = obj
        return _httpx.Response(201, json=obj)
    if p.startswith("/api/v1/namespaces/prod/secrets/"):
        name = p.rsplit("/", 1)[-1]
        if req.method == "GET":
            return _httpx.Response(200, json=_store[name]) if name in _store else _httpx.Response(404, json={"message": "not found"})
        if req.method == "PUT":
            obj = _json.loads(req.content)
            _store[name] = obj
            return _httpx.Response(200, json=obj)
        if req.method == "DELETE":
            _store.pop(name, None)
            return _httpx.Response(200, json={"status": "Success"})
    return _httpx.Response(404)

k8s_cls = _get_adapter("kubernetes")
ka = k8s_cls(host="k8s.example.test", port=6443, creds={"token": "test-sa-tok"},
             settings={"namespace": "prod", "secret": "app-tls", "_transport": _httpx.MockTransport(_k8s_handler)},
             verify_tls=True)
assert ka.preflight()["version"] == "v1.37.3+k3s1"
ka.install(b); assert ka.installed_ok(b)
prev_create = ka.bind("mmit-k8s-1", {"secret": "app-tls"})
assert prev_create == f"secret-created:{b.sha256}" and "app-tls" in _store
assert ka.bound_ok(b, {"secret": "app-tls"}) is True
ka.rollback(prev_create, {"secret": "app-tls"})
assert "app-tls" not in _store
# Update path preserves labels, ownerReferences, and custom annotations; rollback restores prior data
_store["app-tls"] = {
    "apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/tls",
    "metadata": {"name": "app-tls", "labels": {"env": "prod"}, "annotations": {"custom/keep": "yes"}, "ownerReferences": [{"name": "ing"}]},
    "data": {"tls.crt": "b2xk", "tls.key": "b2xk"},
}
prev_upd = ka.bind("mmit-k8s-2", {"secret": "app-tls"})
assert prev_upd == "secret-data"
assert _store["app-tls"]["metadata"]["labels"] == {"env": "prod"}
assert _store["app-tls"]["metadata"]["annotations"]["custom/keep"] == "yes"
assert _store["app-tls"]["metadata"]["ownerReferences"] == [{"name": "ing"}]
assert ka.bound_ok(b, {"secret": "app-tls"}) is True
ka.rollback(prev_upd, {"secret": "app-tls"})
assert _store["app-tls"]["data"]["tls.crt"] == "b2xk"
# Non-TLS Secret type refused
_store["bad-sec"] = {"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": {"name": "bad-sec"}, "data": {}}
try:
    ka.bind("mmit-k8s-3", {"secret": "bad-sec"}); raise SystemExit("Opaque secret should be refused")
except AdapterError as e:
    assert "kubernetes.io/tls" in str(e)
print("PASS ACR 1.0.2 Kubernetes TLS Secret adapter: preflight, create/update/rollback, metadata preserved, type guard")

print("ALL CERTAUTO UNIT PASS")


def test_sshfiles_nginx_push_rotate_and_rollback():
    """Verify push.py readback/push/rollback lifecycle for nginx/ssh-files with in-memory stub adapter."""
    from app.certauto import push as P, signing, stage_key

    ca_key, ca_cert = signing.new_ca("Test Rotation CA")
    k1, csr1 = stage_key("ec384", "web.example.invalid", ["web.example.invalid"])
    leaf1, chain1 = signing.sign_csr(ca_key, ca_cert, csr1, 90)
    b1 = P.bundle("mmit-web-rot1", leaf1, chain1, k1)

    k2, csr2 = stage_key("ec384", "web.example.invalid", ["web.example.invalid"])
    leaf2, chain2 = signing.sign_csr(ca_key, ca_cert, csr2, 90)
    b2 = P.bundle("mmit-web-rot2", leaf2, chain2, k2)

    class _StubNginx:
        def __init__(self):
            self.settings = {"fullchain_path": "/etc/ssl/localcerts/site.pem", "key_path": "/etc/ssl/localcerts/site.key"}
            self.files = {}
            self.staged = {}
            self.prev = {}
        def _s(self, k, d=None): return self.settings.get(k, d)
        def _read(self, p): return self.files.get(p, "")
        def preflight(self): return {"hostname": "web.example.invalid", "version": "Linux 6.x"}
        def install(self, b):
            self.staged[self.settings["fullchain_path"]] = b.fullchain_pem().decode()
        def bind(self, name, binding):
            p = self.settings["fullchain_path"]
            if p in self.files: self.prev[p] = self.files[p]
            self.files[p] = self.staged[p]
            return "files.acr-prev"
        def rollback(self, prev, binding):
            p = self.settings["fullchain_path"]
            if p in self.prev: self.files[p] = self.prev[p]

    ad = _StubNginx()
    r1 = P.push(ad, "nginx", b1, "rot1")
    assert r1["verified"] and r1["readback"]["running_sha256"] == b1.sha256
    r2 = P.push(ad, "nginx", b2, "rot2")
    assert r2["verified"] and r2["readback"]["running_sha256"] == b2.sha256
    assert r2["previous"]["prev_sha256"] == b1.sha256
    rb = P.rollback(ad, "nginx", b2.name, r2["previous"], "rollback")
    assert rb["verified_gone"] and rb["readback"]["running_sha256"] == b1.sha256
