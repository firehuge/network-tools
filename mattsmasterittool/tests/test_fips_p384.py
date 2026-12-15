"""FIPS P-384 fallback: e-signatures, audit anchors and evidence packages use ECDSA P-384 / SHA-384 in FIPS-strict mode (or when the
crypto provider has no Ed25519), record the algorithm, keep verifying old Ed25519 signatures, and report 'unverifiable in FIPS mode'
(not a failure, not a crash) when Ed25519 cannot be checked. Also: strict refuses Ed25519 SSH client keys with a clear message, the
self-test and inventory follow the active algorithm, and the release verifier survives a provider without Ed25519. Script style, no network."""
import os, sys, io, json, zipfile, base64, hashlib, tempfile
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
os.environ.pop("MMIT_FIPS_STRICT", None)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app import fips, toolupdate
from app.db import q, ex
from app.p4 import approvals, auditlog, evidencepkg, vulnscan
def ok(m): print("PASS", m)
def strict(on):
    os.environ["MMIT_FIPS_STRICT"] = "1" if on else "0"; fips._S["t"] = 0; fips.apply_policy()
def no_ed25519(off):
    approvals._ED["ok"] = False if off else None
approvals.snapshot = lambda kind, ref: {"kind": kind, "ref": str(ref)}
approvals.check_sod = lambda *a, **k: None
approvals.reauth = lambda *a, **k: None
U = {"username": "unit", "name": "Unit Tester", "groups": "Admin"}

def S(decision="Approved", kind="profile", ref="1"):
    r, err = approvals.sign(U, "x", kind, ref, decision, "unit", force=True); assert r and not err, err; return r

with TestClient(app):
    strict(False); no_ed25519(False)
    assert approvals.ed25519_available(), "test host should offer Ed25519 (non-FIPS dev box)"
    assert approvals.active_alg() == approvals.ALG_ED25519; ok("strict off on a normal host: Ed25519 stays the default")
    e1 = S(); e2 = S(kind="profiledev", ref="2")
    assert e1["alg"] == e2["alg"] == "Ed25519" and q("SELECT alg FROM esign WHERE id=?", (e1["id"],), one=True)["alg"] == "Ed25519"
    ex("UPDATE esign SET alg=NULL WHERE id=?", (e1["id"],))   # a record written before algorithms were stored
    v = approvals.verify(); assert v["ok"] and v["algorithms"] == {"Ed25519": 2} and not v["unverifiable"], v; ok("Ed25519 records sign + verify; NULL alg (legacy row) reads as Ed25519")

    strict(True)
    assert approvals.active_alg() == approvals.ALG_P384
    p1 = S(kind="profile", ref="3"); p2 = S(kind="profiledev", ref="4")
    assert p1["alg"] == approvals.ALG_P384 and q("SELECT alg FROM esign WHERE id=?", (p2["id"],), one=True)["alg"] == approvals.ALG_P384
    assert len(base64.b64decode(p1["sig"])) > 64   # DER ECDSA, not a raw 64-byte EdDSA signature
    v = approvals.verify(); assert v["ok"] and v["algorithms"] == {"Ed25519": 2, approvals.ALG_P384: 2} and v["active_alg"] == approvals.ALG_P384, v
    ok("FIPS-strict: new e-signatures (profile apply + deviation) are ECDSA P-384 / SHA-384, stored with alg; old Ed25519 rows still verify")
    pk = approvals.public_keys(); assert set(pk) == {"Ed25519", approvals.ALG_P384} and all(p.startswith("-----BEGIN PUBLIC KEY") for p in pk.values())
    assert b"PUBLIC KEY" in approvals.pubkey_pem() and approvals.pubkey_pem() == approvals.pubkey_pem(approvals.ALG_P384)
    ok("public keys published for both algorithms; pubkey.pem serves the active P-384 key")
    sig0 = q("SELECT sig FROM esign WHERE id=?", (p1["id"],), one=True)["sig"]
    ex("UPDATE esign SET sig=? WHERE id=?", (approvals.sign_bytes(b"other", approvals.ALG_P384)[1], p1["id"]))
    v = approvals.verify(); assert not v["ok"] and any(p["id"] == p1["id"] and "signature invalid (ECDSA-P384-SHA384)" in p["problem"] for p in v["problems"]), v
    ex("UPDATE esign SET sig=? WHERE id=?", (sig0, p1["id"])); assert approvals.verify()["ok"]; ok("a wrong P-384 signature is a failure (no false pass)")
    ex("UPDATE esign SET alg='Ed25519' WHERE id=?", (p1["id"],)); assert not approvals.verify()["ok"]; ex("UPDATE esign SET alg=? WHERE id=?", (approvals.ALG_P384, p1["id"]))
    ok("relabelling a P-384 record as Ed25519 fails verification")

    # provider without Ed25519 (Rocky 9 FIPS provider): simulate
    strict(False); no_ed25519(True)
    assert approvals.active_alg() == approvals.ALG_P384; ok("no Ed25519 in the provider: P-384 is used even with strict off (no crash at signing)")
    S(kind="profile", ref="5")
    v = approvals.verify(); assert v["ok"] and sorted(v["unverifiable"]) == sorted([e1["id"], e2["id"]]) and "unverifiable in FIPS mode" in v["unverifiable_note"], v
    ok("old Ed25519 signatures report 'unverifiable in FIPS mode' and do not fail the chain")
    ex("UPDATE esign SET comment='tampered' WHERE id=?", (e2["id"],)); v = approvals.verify()
    assert not v["ok"] and any(p["id"] == e2["id"] and "hash mismatch" in p["problem"] for p in v["problems"]); ex("UPDATE esign SET comment='unit' WHERE id=?", (e2["id"],))
    ok("hash links are still checked on unverifiable Ed25519 rows (tamper detected)")
    assert approvals.pubkey_pem("Ed25519").startswith(b"-----BEGIN PUBLIC KEY"); ok("Ed25519 public key stays publishable from the cached PEM")
    assert approvals.verify_bytes(b"x", "AAAA", "RSA-PSS") == "bad"; ok("unknown algorithm label is bad, not unverifiable")

    # audit anchors
    no_ed25519(False); strict(False)
    ex("INSERT INTO audit(ts,who,action) VALUES(datetime('now'),'unit','anchor test 1')"); a1 = auditlog.anchor(force=True); assert a1["alg"] == "Ed25519"
    strict(True); ex("INSERT INTO audit(ts,who,action) VALUES(datetime('now'),'unit','anchor test 2')"); a2 = auditlog.anchor(force=True); assert a2["alg"] == approvals.ALG_P384
    av = auditlog.verify(); assert av["ok"] and av["anchors_ok"] >= 2 and av["anchors_unverifiable"] == 0, av
    no_ed25519(True); av = auditlog.verify(); assert av["ok"] and av["anchors_unverifiable"] >= 1 and av["anchors_bad"] == 0, av
    ok("audit anchors: P-384 under strict, alg stored, old Ed25519 anchors 'unverifiable' (not bad) without Ed25519")
    no_ed25519(False)

    # evidence package signature
    for alg in ("Ed25519", approvals.ALG_P384):
        man = json.dumps({"signature": {"alg": alg}, "files": [{"path": "a.txt", "sha256": hashlib.sha256(b"A").hexdigest(), "size": 1}]}).encode()
        zb = io.BytesIO()
        with zipfile.ZipFile(zb, "w") as z: z.writestr("manifest.json", man); z.writestr("manifest.sig", evidencepkg.sign(man, alg)); z.writestr("a.txt", b"A")
        r = evidencepkg.verify_zip(zb.getvalue()); assert r["ok"] and r["signature_ok"] and r["signature_alg"] == alg, r
        if alg == "Ed25519":
            no_ed25519(True); r = evidencepkg.verify_zip(zb.getvalue()); no_ed25519(False)
            assert r["ok"] and not r["signature_ok"] and r["signature_status"] == "unverifiable in FIPS mode" and r["notes"], r
    zb2 = io.BytesIO()
    with zipfile.ZipFile(zb2, "w") as z: z.writestr("manifest.json", man); z.writestr("manifest.sig", evidencepkg.sign(b"other", approvals.ALG_P384)); z.writestr("a.txt", b"A")
    assert not evidencepkg.verify_zip(zb2.getvalue())["ok"]; ok("evidence package: alg in manifest, both algorithms verify, Ed25519 'unverifiable' on FIPS, forged P-384 fails")

    # self-test + inventory
    res = fips.self_test(); assert all(o for _, o, _ in res) and any("P-384" in n for n, _, _ in res), res
    no_ed25519(True); res = fips.self_test(); no_ed25519(False)
    assert all(o for _, o, _ in res) and [d for n, o, d in res if n.startswith("Ed25519")][0].startswith("not offered"), res
    inv = {r[0]: r[1] for r in fips.inventory()}; assert inv["E-signature / audit anchor / evidence package"].startswith("ECDSA P-384"), inv
    ok("self-test has a P-384 check and reports Ed25519 as 'not offered' (not failed) without it; inventory shows P-384 in strict")

    # SSH client keys
    from cryptography.hazmat.primitives.asymmetric import ed25519, ec
    from cryptography.hazmat.primitives import serialization as ser
    import paramiko
    edk = ed25519.Ed25519PrivateKey.generate().private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()).decode()
    eck = ec.generate_private_key(ec.SECP384R1()).private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()).decode()
    assert isinstance(vulnscan.load_pkey(paramiko, eck), paramiko.ECDSAKey)
    try: vulnscan.load_pkey(paramiko, edk); raise AssertionError("Ed25519 accepted in strict")
    except fips.NotApproved as e: assert "ECDSA P-384" in str(e)
    from app.p4 import cfgexport
    try: cfgexport.load_pkey(edk); raise AssertionError
    except fips.NotApproved: pass
    strict(False); assert isinstance(vulnscan.load_pkey(paramiko, edk), paramiko.Ed25519Key)
    ok("SSH: strict refuses Ed25519 client keys with a clear message, ECDSA P-384 loads; strict off keeps Ed25519")

    # release verifier without provider Ed25519
    k = ed25519.Ed25519PrivateKey.generate(); pub = k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw); sg = k.sign(b"sums")
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric import ed25519 as edmod
    orig = edmod.Ed25519PublicKey.from_public_bytes
    def boom(*a, **kw): raise UnsupportedAlgorithm("no ed25519 in FIPS provider")
    edmod.Ed25519PublicKey.from_public_bytes = boom
    try: assert toolupdate.ed25519_verify(pub, b"sums", sg) and not toolupdate.ed25519_verify(pub, b"sumz", sg)
    finally: edmod.Ed25519PublicKey.from_public_bytes = orig
    ok("release check: provider without Ed25519 falls back to the pure verifier (no crash, still rejects a bad signature)")
    os.environ.pop("MMIT_FIPS_STRICT", None); fips._S["t"] = 0
print("ALL OK")
