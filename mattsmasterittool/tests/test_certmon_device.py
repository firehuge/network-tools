"""Device-API certificate inventory in /certmon (0.28.0): used_by bindings, CA vs leaf, vendor defaults, de-dup by
fingerprint, cross-source de-dup with the TLS Probe, tiered alerts and auto-resolve, metadata-only (F5/FTD) rows, Check-all."""
import os, sys, tempfile, datetime as dt
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db")); os.environ.setdefault("DATA_DIR", D)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
from app.db import conn, SCHEMA, init2, init3, init4
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
from app.agents import init5; init5()
from app.reportview import init6; init6()
from app.agentless import init7; init7()
from app.content import init8; init8()
from app.scanner import init9; init9()
from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
from app.forms import init11; init11()
from app.remed import init12; init12()
from app.p4 import init13; init13()
from app.db import q, ex
from app import alerts, certs
from app.p4 import certmon, certauto as ca
from app.certauto.acr import adapters as _ad
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
alerts._deliver = lambda *a, **k: None


def mk(cn, days, ca_=False):
    k = ec.generate_private_key(ec.SECP256R1()); t = dt.datetime.now(dt.timezone.utc)
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(t - dt.timedelta(days=abs(days) + 400)).not_valid_after(t + dt.timedelta(days=days, hours=12))
         .add_extension(x509.BasicConstraints(ca=ca_, path_length=None), True).sign(k, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.PEM).decode()


def row(name, pem, used=(), ca_=False, **kw): return {"name": name, "pem": pem, "used_by": list(used), "ca": ca_, "location": "shared", **kw}


GP, MGMT, OLD, ROOT, OLDROOT, FACT = mk("gp.lab.test", 5), mk("mgmt.lab.test", 200), mk("old.lab.test", -100), mk("Lab Root", 900, True), mk("Old Root", -10, True), mk("FGT", -640)
INV = [row("gp-cert", GP, ["ssl-tls-profile gp (gp-portal)"]), row("gp-cert-copy", GP, ["ssl-tls-profile gw (gp-gateway)"]),
       row("mgmt", MGMT, ["ssl-tls-profile m (management)"]), row("leftover", OLD, ["ssl-tls-profile x (unreferenced)"]),
       row("root-unused", ROOT, ca_=True), row("root-used", ROOT.replace("", "") , ["certificate-profile cp"], ca_=True, location="vsys1"),
       row("old-root", OLDROOT, ["certificate-profile cp"], ca_=True), row("Fortinet_Factory", FACT),
       {"name": "/Common/f5-meta", "subject": "CN=vip.lab.test,O=Lab", "issuer": "CN=Lab CA", "not_after": (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=10, hours=2)).isoformat(),
        "sha256": "ab" * 32, "key": "RSA-2048", "ca": False, "used_by": ["client-ssl vip"], "partition": "Common"}]

# ---- pure: classify + inventory_rows
res = certmon.inventory_rows({"id": 0}, INV)
by = {r["target"]: r for r in res}
assert "shared:gp-cert" in by and "also stored as gp-cert-copy" in by["shared:gp-cert"]["binding"], by.keys()
assert "gp-gateway" in by["shared:gp-cert"]["binding"] and "gp-portal" in by["shared:gp-cert"]["binding"]
assert not any(t.endswith("root-unused") for t in by), "unused CA root must be skipped"
assert not any(t.endswith("old-root") for t in by), "expired CA root must be skipped"
assert by["shared:root-unused"]["role"] == "CA" if "shared:root-unused" in by else True
ca_rows = [r for r in res if r["role"] == "CA"]; assert len(ca_rows) == 1 and "certificate-profile" in ca_rows[0]["binding"], ca_rows
assert by["shared:leftover"]["quiet"] and "not in use" in by["shared:leftover"]["quiet"]
assert by["shared:Fortinet_Factory"]["quiet"] and "vendor default" in by["shared:Fortinet_Factory"]["quiet"]
assert by["shared:mgmt"]["quiet"] is None and by["shared:gp-cert"]["quiet"] is None
f5 = by["Common:/Common/f5-meta"]; assert f5["d"]["key_type"] == "RSA" and f5["d"]["key_size"] == 2048 and f5["d"]["fingerprint"] == "AB" * 32 and f5["d"]["cn"] == "vip.lab.test"
assert certmon.in_use(["a (unreferenced)", "b (gp-portal)"]) == ["b (gp-portal)"]
print("pure: ok")

# ---- device_api end-to-end with a fake adapter (no network)
aid = ex("INSERT INTO assets(name, ip) VALUES(?,?)", ("FW-Device-API", "10.99.0.1"))
STATE = {"inv": INV}
class Fake:
    def __init__(self, host, port, creds, settings, verify, log=None): self.settings = settings
    def inventory(self): return STATE["inv"]
ca._kind_for = lambda a: "fakefw" if a["name"].startswith("FW-") else ""
ca._conn = lambda a, kind, write=False: {"host": a["ip"], "port": None, "creds": {}, "verify": False}
_orig_get = _ad.get; _ad.get = lambda k: Fake if k == "fakefw" else _orig_get(k)
n, err = certmon.device_api(q("SELECT * FROM assets WHERE id=?", (aid,), one=True))
assert err is None and n == len(res), (n, err, len(res))
rows = {r["target"]: r for r in certmon.rows(aid)}
assert rows["shared:gp-cert"]["source"] == "device-api" and rows["shared:gp-cert"]["tier"] == "critical"
assert rows["shared:leftover"]["tier"] == "quiet" and "not alerting" in rows["shared:leftover"]["label"]
assert rows["vsys1:root-used"]["src_label"].endswith("· CA")
def opn(kind=None): return q("SELECT * FROM alerts WHERE asset_id=? AND resolved_ts IS NULL" + (" AND kind=?" if kind else ""), (aid, kind) if kind else (aid,))
ex_ = opn("CERT_EXPIRING"); kinds = sorted(a["severity"] for a in ex_)
assert kinds == ["critical", "high"], kinds          # gp (5 d critical) + F5 VIP (10 d high); nothing for quiet rows
assert not opn("CERT_EXPIRED"), "vendor default / long-expired unused certs must not alert"
# repeat: no duplicates
certmon.device_api(q("SELECT * FROM assets WHERE id=?", (aid,), one=True)); assert len(opn("CERT_EXPIRING")) == 2
# renewal: gp cert replaced in place (same object name) -> CERT_RENEWED, alert resolved
NEW = mk("gp.lab.test", 365)
STATE["inv"] = [row("gp-cert", NEW, ["ssl-tls-profile gp (gp-portal)"])] + INV[2:]
certmon.device_api(q("SELECT * FROM assets WHERE id=?", (aid,), one=True))
assert len(opn("CERT_EXPIRING")) == 1 and q("SELECT 1 FROM alerts WHERE asset_id=? AND kind='CERT_RENEWED'", (aid,))
# removal: F5 row gone -> CERT_REMOVED and its alert resolved
STATE["inv"] = [x for x in STATE["inv"] if not x["name"].startswith("/Common")]
certmon.device_api(q("SELECT * FROM assets WHERE id=?", (aid,), one=True))
assert not opn("CERT_EXPIRING") and q("SELECT 1 FROM alerts WHERE asset_id=? AND kind='CERT_REMOVED'", (aid,))
# cross-source de-dup: same cert as the TLS Probe row -> device-api row quiet
fp = q("SELECT fingerprint FROM certs WHERE asset_id=? AND target='shared:mgmt'", (aid,), one=True)["fingerprint"]
ex("INSERT INTO certs(name, source, asset_id, host, port, fingerprint, not_after, mon_key) VALUES('mgmt.lab.test','tls-probe',?,?,443,?,?,?)",
   (aid, "10.99.0.1", fp, "2030-01-01 00:00:00", f"{aid}|tls-probe|443/tcp"))
certmon.device_api(q("SELECT * FROM assets WHERE id=?", (aid,), one=True))
assert "TLS Probe" in (q("SELECT mon_quiet FROM certs WHERE asset_id=? AND target='shared:mgmt'", (aid,), one=True)["mon_quiet"] or "")
# adapter error -> reported, nothing removed
class Boom(Fake):
    def inventory(self): raise ConnectionError("unreachable")
_ad.get = lambda k: Boom
before = q("SELECT COUNT(*) n FROM certs WHERE asset_id=? AND source='device-api'", (aid,), one=True)["n"]
n, err = certmon.device_api(q("SELECT * FROM assets WHERE id=?", (aid,), one=True))
assert n == 0 and err.startswith("ConnectionError") and q("SELECT COUNT(*) n FROM certs WHERE asset_id=? AND source='device-api'", (aid,), one=True)["n"] == before
_ad.get = lambda k: Fake if k == "fakefw" else _orig_get(k)
# Check-all includes device-api assets with a saved connection
ex("INSERT INTO cfg_targets(asset_id, vendor, method) VALUES(?,?,?)", (aid, "paloalto", "api"))
na, okc, errs, dn = certmon.probe_all()
assert dn >= 1, (na, okc, errs, dn)
# Panorama uses its own store
assert certmon.device_kind_settings({"name": "Lab Panorama"}, "panos") == {"mode": "panorama-local"} and certmon.device_kind_settings({"name": "PA-440"}, "panos") == {}
# CERT_WEAK is state-based (no hourly re-fire)
ex("INSERT INTO certs(name, source, key_type, key_size, not_after) VALUES('weak-1024','manual','RSA',1024,'2030-01-01 00:00:00')")
certs.sweep(); certs.sweep()
assert len(q("SELECT * FROM alerts WHERE kind='CERT_WEAK' AND message LIKE '%weak-1024%'")) == 1
# legacy CERT_EXPIRY leftovers are closed on migrate
ex("INSERT INTO alerts(ts, kind, severity, message) VALUES(datetime('now'),'CERT_EXPIRY','warning','old')"); certmon.migrate()
assert not q("SELECT 1 FROM alerts WHERE kind='CERT_EXPIRY' AND resolved_ts IS NULL")
print("test_certmon_device: all passed")


def test_certmon_device():   # pytest collects the module-level checks above
    assert True

# 0.28.0 live-run fixes: vendor system trust-store entries are skipped; unused certs read "not in use" (not "used by not in use")
_r = certmon.inventory_rows({"id": 0}, [{"name": "sys-ca", "subject": "CN=Vendor", "not_after": "2030-01-01T00:00:00", "sha256": "cd" * 32, "system": True, "used_by": []}])
assert _r == [], _r
assert certmon.where({"source": "device-api", "target": "shared:x", "binding": "not in use"}) == "device certificate store (shared:x), not in use"
print("live-run fixes: ok")
