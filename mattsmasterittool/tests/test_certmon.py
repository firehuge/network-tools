"""SSL certificate monitoring (0.27.0): tiers, dedup, escalation, auto-resolve, agent payloads (Windows/Linux), TLS probe,
tenant ownership and no run at startup. No network except a TLS server on 127.0.0.1."""
import os, sys, tempfile, base64, datetime as dt, ssl, socket, threading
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
from app.p4 import certmon
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
alerts._deliver = lambda *a, **k: None

def mk(cn, days, ca=False):
    k = ec.generate_private_key(ec.SECP256R1()); t = dt.datetime.now(dt.timezone.utc)
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(t - dt.timedelta(days=1)).not_valid_after(t + dt.timedelta(days=days, hours=12))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True).sign(k, hashes.SHA256()))
    return c, k

def pem(c): return c.public_bytes(serialization.Encoding.PEM).decode()
def der64(c): return base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode()
def open_alerts(aid, kind=None):
    return q("SELECT * FROM alerts WHERE asset_id=? AND resolved_ts IS NULL" + (" AND kind=?" if kind else ""), (aid, kind) if kind else (aid,))

# thresholds and tiers
assert certmon.thresholds() == (30, 14, 7)
assert [certmon.tier(d) for d in (90, 30, 20, 14, 10, 7, 3, 0, -5)] == ["ok", "warning", "warning", "high", "high", "critical", "critical", "expired", "expired"]

ex("INSERT INTO orgs(id,name) VALUES(7,'Tenant A')") if not q("SELECT 1 FROM orgs WHERE id=7", one=True) else None
lin = ex("INSERT INTO assets(name,type,ip,status,demo,org_id) VALUES('LNX-01','Server','192.0.2.10','up',0,7)")
win = ex("INSERT INTO assets(name,type,ip,status,demo,org_id) VALUES('WIN-01','Server','192.0.2.11','up',0,7)")

# --- Linux agent: watched path, 5-day cert -> one Critical alert, repeated check-ins do not spam
ex("INSERT INTO asset_cert_watch(asset_id,ports,paths) VALUES(?,?,?)", (lin, "", "/tmp/mmit-cert-drill/expiring.crt"))
assert certmon.watch_paths(lin) == ["/tmp/mmit-cert-drill/expiring.crt"]
c5, _ = mk("drill.example.test", 5)
for _ in range(3): assert certmon.record_agent(lin, [{"path": "/tmp/mmit-cert-drill/expiring.crt", "pem": pem(c5)}], "ubuntu") == 1
oa = open_alerts(lin)
assert len(oa) == 1 and oa[0]["kind"] == "CERT_EXPIRING" and oa[0]["severity"] == "critical" and oa[0]["org_id"] == 7, oa
assert "LNX-01" in oa[0]["message"] and "/tmp/mmit-cert-drill/expiring.crt" in oa[0]["message"] and "/certauto" in oa[0]["message"]
row = q("SELECT * FROM certs WHERE asset_id=? AND source='linux-agent'", (lin,), one=True)
assert row["org_id"] == 7 and row["fingerprint"] and len(row["fingerprint"]) == 64 and row["mon_tier"] == "critical"
# private keys are never accepted
assert certmon.record_agent(lin, [{"path": "/tmp/mmit-cert-drill/expiring.crt", "pem": "-----BEGIN PRIVATE KEY-----x"}], "ubuntu") == 0
assert not q("SELECT 1 FROM certs WHERE asset_id=? AND source='linux-agent'", (lin,))   # the bad report removed it (not reported)
assert not open_alerts(lin), "removed cert resolves its alert"
assert q("SELECT 1 FROM alerts WHERE asset_id=? AND kind='CERT_REMOVED'", (lin,))
# renewal on the same path auto-resolves
certmon.record_agent(lin, [{"path": "/tmp/mmit-cert-drill/expiring.crt", "pem": pem(c5)}], "ubuntu")
assert len(open_alerts(lin, "CERT_EXPIRING")) == 1
c365, _ = mk("drill.example.test", 365)
certmon.record_agent(lin, [{"path": "/tmp/mmit-cert-drill/expiring.crt", "pem": pem(c365)}], "ubuntu")
assert not open_alerts(lin), open_alerts(lin)
ren = q("SELECT * FROM alerts WHERE asset_id=? AND kind='CERT_RENEWED' ORDER BY id DESC", (lin,), one=True)
assert ren and ren["resolved_ts"] and "renewed" in ren["message"]
assert q("SELECT mon_tier FROM certs WHERE asset_id=? AND source='linux-agent'", (lin,), one=True)["mon_tier"] == "ok"
# CA certs from default (unconfigured) paths are ignored; bad paths ignored
cca, _ = mk("Some Root CA", 900, ca=True)
certmon.record_agent(lin, [{"path": "/etc/nginx/ssl/ca.crt", "pem": pem(cca)}, {"path": "relative.crt", "pem": pem(c365)},
                           {"path": "/tmp/mmit-cert-drill/expiring.crt", "pem": pem(c365)}], "ubuntu")
assert q("SELECT COUNT(*) n FROM certs WHERE asset_id=? AND source='linux-agent'", (lin,), one=True)["n"] == 1

# --- escalation 30 -> 14 -> 7 -> expired on one row (simulated by moving not_after)
cid = q("SELECT id FROM certs WHERE asset_id=? AND source='linux-agent'", (lin,), one=True)["id"]
seen = []
for days, kind, sev in ((25, "CERT_EXPIRING", "warning"), (12, "CERT_EXPIRING", "high"), (6, "CERT_EXPIRING", "critical"), (-2, "CERT_EXPIRED", "critical")):
    na = (dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) + dt.timedelta(days=days, hours=2)).isoformat(sep=" ")
    ex("UPDATE certs SET not_after=? WHERE id=?", (na, cid))
    for _ in range(2): certmon.evaluate_all()
    oa = open_alerts(lin)
    assert len(oa) == 1 and oa[0]["kind"] == kind and oa[0]["severity"] == sev, (days, oa)
    seen.append(oa[0]["id"])
assert len(set(seen)) == 4 and "Escalated from" in q("SELECT message FROM alerts WHERE id=?", (seen[1],), one=True)["message"]

# --- Windows agent: thumbprint-keyed, CA skipped, binding tag, renewal leaves old cert -> superseded resolves alert
w10, _ = mk("web.example.test", 10)
items = [{"store": "LocalMachine\\My", "thumbprint": "AA" * 20, "der_b64": der64(w10), "binding": "HTTPS 0.0.0.0:443"},
         {"store": "LocalMachine\\My", "thumbprint": "BB" * 20, "der_b64": der64(cca)}]
assert certmon.record_agent(win, items, "windows") == 1
oa = open_alerts(win); assert len(oa) == 1 and oa[0]["severity"] == "high" and "HTTPS 0.0.0.0:443" in oa[0]["message"], oa
w400, _ = mk("web.example.test", 400)
items = [{"thumbprint": "AA" * 20, "der_b64": der64(w10), "binding": ""}, {"thumbprint": "CC" * 20, "der_b64": der64(w400), "binding": "HTTPS 0.0.0.0:443"}]
certmon.record_agent(win, items, "windows")
assert not open_alerts(win), open_alerts(win)
assert "replaced by a newer certificate" in q("SELECT message FROM alerts WHERE asset_id=? AND kind='CERT_RENEWED' ORDER BY id DESC", (win,), one=True)["message"]
assert {r["label"] for r in certmon.rows(win)} == {"Healthy", "Replaced (newer cert installed)"}

# --- TLS probe against a local TLS server (read-only handshake)
tc, tk = mk("probe.example.test", 3)
cf, kf = os.path.join(D, "s.crt"), os.path.join(D, "s.key")
open(cf, "w").write(pem(tc)); open(kf, "wb").write(tk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cf, kf)
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5); port = srv.getsockname()[1]
def serve():
    while True:
        try:
            s, _ = srv.accept(); t = ctx.wrap_socket(s, server_side=True); t.close()
        except Exception: pass
threading.Thread(target=serve, daemon=True).start()
fw = ex("INSERT INTO assets(name,type,ip,status,demo,org_id) VALUES('FW-01','Firewall','127.0.0.1','up',0,7)")
ex("INSERT INTO asset_cert_watch(asset_id,ports,paths) VALUES(?,?,?)", (fw, str(port), ""))
ok, errs = certmon.probe_asset(q("SELECT * FROM assets WHERE id=?", (fw,), one=True))
assert ok == 1 and not errs, errs
r = q("SELECT * FROM certs WHERE asset_id=? AND source='tls-probe'", (fw,), one=True)
assert r["port"] == port and r["target"] == f"{port}/tcp" and r["org_id"] == 7 and r["name"] == "probe.example.test"
oa = open_alerts(fw); assert len(oa) == 1 and oa[0]["severity"] == "critical", oa
certmon.probe_asset(q("SELECT * FROM assets WHERE id=?", (fw,), one=True))
assert len(open_alerts(fw)) == 1, "re-probe does not duplicate"
n, okc, _, _dn = certmon.probe_all(); assert n >= 1 and okc >= 1

# --- schedule: off by default; switching on never runs at the first tick (startup)
calls = []
orig = certmon.probe_all; certmon.probe_all = lambda: calls.append(1) or (0, 0, [])
certmon.tick(); assert not calls and alerts.get_settings()["certmon_schedule"] == "off"
ex("UPDATE settings SET v='on' WHERE k='certmon_schedule'"); certmon.tick(); assert not calls and alerts.get_settings().get("certmon_last_run")
ex("UPDATE settings SET v='2000-01-01 00:00:00' WHERE k='certmon_last_run'"); certmon.tick(); assert calls == [1]
certmon.probe_all = orig

# --- legacy CERT_EXPIRY hourly re-fire is gone; sweep uses the tiered engine
certs.sweep(); assert not q("SELECT 1 FROM alerts WHERE kind='CERT_EXPIRY'")
print("test_certmon OK")
