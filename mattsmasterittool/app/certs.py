"""Certificate inventory, TLS discovery (known ports only), internal CA, CSR workflow, ACME client.

Discovery performs a read-only TLS handshake on ports already recorded in asset_ports / monitoring — never port-scans.
Inventory UI does not auto-renew or email; renew/ACME remain explicit admin actions."""
import json
import os, ssl, socket, json, datetime as dt
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from .db import q, ex, now, DATA_DIR
from . import alerts

# Ports already known to MMIT that speak TLS — discovery never invents others.
TLS_KNOWN_PORTS = frozenset({443, 8443, 636, 993, 995, 465, 4443, 9443, 5986, 10443})

CA_DIR = os.path.join(DATA_DIR, "ca"); KEY_DIR = os.path.join(DATA_DIR, "cert_keys")
LE_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"; LE_PROD = "https://acme-v02.api.letsencrypt.org/directory"

def _w(path, data, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f: f.write(data)
    os.chmod(path, mode)

def days_left(not_after):
    if not not_after: return None
    return (dt.datetime.fromisoformat(not_after) - dt.datetime.now()).days

def color(not_after):
    d = days_left(not_after)
    return "grey" if d is None else "red" if d < 30 else "yellow" if d <= 60 else "green"

def weak(c):
    """FIPS 140-3 / NIST SP 800-131A style checks."""
    w = []
    if c.get("key_type") == "RSA" and (c.get("key_size") or 0) < 2048: w.append(f"RSA {c.get('key_size')} < 2048")
    if c.get("key_type") == "EC" and (c.get("key_size") or 0) < 256: w.append("EC < P-256")
    if c.get("key_type") in ("DSA", "Ed25519", "Ed448"): w.append(f"{c['key_type']} not FIPS-approved for TLS here")
    sa = (c.get("sig_alg") or "").lower()
    if "sha1" in sa or "md5" in sa: w.append(f"weak signature {c.get('sig_alg')}")
    return w

def parse(data):
    """PEM or DER bytes -> list of cert dicts (leaf first)."""
    certs = x509.load_pem_x509_certificates(data) if b"-----BEGIN" in data else [x509.load_der_x509_certificate(data)]
    return [info(c) for c in certs]

def info(c):
    pk = c.public_key()
    kt = "RSA" if isinstance(pk, rsa.RSAPublicKey) else "EC" if isinstance(pk, ec.EllipticCurvePublicKey) else type(pk).__name__.replace("PublicKey", "").lstrip("_")
    try: sans = ", ".join(str(n.value) for n in c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except x509.ExtensionNotFound: sans = ""
    try: sig = c.signature_hash_algorithm.name.upper() + "-" + kt
    except Exception: sig = c.signature_algorithm_oid._name
    return {"subject": c.subject.rfc4514_string(), "issuer": c.issuer.rfc4514_string(), "serial": format(c.serial_number, "X"), "sans": sans,
            "key_type": kt, "key_size": getattr(pk, "key_size", None) or getattr(getattr(pk, "curve", None), "key_size", None), "sig_alg": sig,
            "not_before": c.not_valid_before_utc.replace(tzinfo=None).isoformat(sep=" "), "not_after": c.not_valid_after_utc.replace(tzinfo=None).isoformat(sep=" "),
            "pem": c.public_bytes(serialization.Encoding.PEM).decode(),
            "cn": next((a.value for a in c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)), c.subject.rfc4514_string())}

def scan(host, port=443, timeout=5):
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, int(port)), timeout=timeout) as s, ctx.wrap_socket(s, server_hostname=host) as t:
        chain = [x509.load_der_x509_certificate(c if isinstance(c, bytes) else c.public_bytes(1)) for c in (t.get_unverified_chain() or [])] if hasattr(t, "get_unverified_chain") else []
        if not chain: chain = [x509.load_der_x509_certificate(t.getpeercert(binary_form=True))]
    return [info(c) for c in chain]

CERT_COLS = ["subject", "sans", "issuer", "serial", "key_type", "key_size", "sig_alg", "not_before", "not_after", "pem"]
def upsert(d, chain=None, **kw):
    """Insert or update by (host,port) for scans, else by serial."""
    row = None
    if kw.get("host"): row = q("SELECT id FROM certs WHERE host=? AND port=?", (kw["host"], kw.get("port")), one=True)
    if not row and kw.get("id"): row = {"id": kw.pop("id")}
    if not row: row = q("SELECT id FROM certs WHERE serial=? AND issuer=?", (d["serial"], d["issuer"]), one=True)
    kw.pop("id", None)
    vals = {k: d.get(k) for k in CERT_COLS}; vals.update(kw)
    if chain is not None: vals["chain"] = " ⟶ ".join(c["cn"] for c in chain)
    vals.setdefault("name", d.get("cn")); vals["status"] = "Weak" if weak(vals) else "OK"
    _ALL_CERT_COLS = (
        "name", "host", "port", "subject", "sans", "issuer", "serial", "key_type", "key_size",
        "sig_alg", "not_before", "not_after", "chain", "pem", "key_pem", "csr_pem", "source",
        "asset_id", "owner_group", "auto_renew", "renew_days", "deploy_hook", "status",
        "last_scan", "note", "demo", "org_id", "fingerprint", "target", "binding", "mon_key",
        "mon_tier", "mon_alert_id", "last_seen", "check_error", "cert_role", "mon_quiet", "cert_use",
    )
    if row:
        vals.pop("name", None) if not kw.get("name") else None
        cur = q("SELECT * FROM certs WHERE id=?", (row["id"],), one=True) or {}
        merged = {col: vals[col] if col in vals else cur.get(col) for col in _ALL_CERT_COLS}
        ex(
            "UPDATE certs SET name=?, host=?, port=?, subject=?, sans=?, issuer=?, serial=?, key_type=?, key_size=?, "
            "sig_alg=?, not_before=?, not_after=?, chain=?, pem=?, key_pem=?, csr_pem=?, source=?, "
            "asset_id=?, owner_group=?, auto_renew=?, renew_days=?, deploy_hook=?, status=?, "
            "last_scan=?, note=?, demo=?, org_id=?, fingerprint=?, target=?, binding=?, mon_key=?, "
            "mon_tier=?, mon_alert_id=?, last_seen=?, check_error=?, cert_role=?, mon_quiet=?, cert_use=? WHERE id=?",
            [merged[col] for col in _ALL_CERT_COLS] + [row["id"]],
        )
        return row["id"]
    return ex(
        "INSERT INTO certs(name, host, port, subject, sans, issuer, serial, key_type, key_size, "
        "sig_alg, not_before, not_after, chain, pem, key_pem, csr_pem, source, "
        "asset_id, owner_group, auto_renew, renew_days, deploy_hook, status, "
        "last_scan, note, demo, org_id, fingerprint, target, binding, mon_key, "
        "mon_tier, mon_alert_id, last_seen, check_error, cert_role, mon_quiet, cert_use) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [vals.get(col) for col in _ALL_CERT_COLS],
    )

def scan_targets(targets):
    """targets: list of (host, port, asset_id[, org_id]). Returns (ok, errors). Read-only TLS handshake only."""
    ok, errs = 0, []
    for item in targets:
        host, port, aid = item[0], item[1], item[2]
        oid = item[3] if len(item) > 3 else None
        try:
            ch = scan(host, port)
            a = q("SELECT owner_group, org_id FROM assets WHERE id=?", (aid,), one=True) if aid else None
            extra = {"owner_group": (a or {}).get("owner_group"), "org_id": oid if oid is not None else (a or {}).get("org_id")}
            extra = {k: v for k, v in extra.items() if v is not None}
            upsert(ch[0], ch, host=host, port=int(port), source="tls-probe", last_scan=now(), asset_id=aid, **extra); ok += 1
        except Exception as e: errs.append(f"{host}:{port} {type(e).__name__}")
    return ok, errs

def known_tls_targets(asset_ids=None):
    """Build (host, port, asset_id, org_id) from asset_ports already known to MMIT. No port scanning."""
    if asset_ids is not None and not asset_ids:
        return []
    sql = """SELECT a.id aid, a.ip, a.org_id, p.port FROM assets a
             JOIN asset_ports p ON p.asset_id=a.id AND p.proto='tcp'
             WHERE a.ip IS NOT NULL AND a.ip!='' AND COALESCE(a.demo,0)=0 AND p.port IN (SELECT CAST(value AS INTEGER) FROM json_each(?))"""
    args = (json.dumps(sorted(TLS_KNOWN_PORTS)),)
    if asset_ids is not None:
        sql += " AND a.id IN (%s)" % (",".join("?" * len(asset_ids)))
        args = tuple(asset_ids)
    rows = q(sql, args)
    # Deduplicate by (ip, port)
    seen, out = set(), []
    for r in rows:
        key = (r["ip"], r["port"])
        if key in seen: continue
        seen.add(key)
        out.append((r["ip"], int(r["port"]), r["aid"], r.get("org_id")))
    return out

# ---------- keys / CSR ----------
def new_key(kind="RSA", size=3072):
    return ec.generate_private_key(ec.SECP384R1()) if kind == "EC" else rsa.generate_private_key(public_exponent=65537, key_size=int(size))

def key_bytes(k): return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

def _sans(cn, sans):
    import ipaddress
    out = []
    for n in [cn] + [s.strip() for s in (sans or "").replace(";", ",").split(",") if s.strip()]:
        try: out.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError: out.append(x509.DNSName(n))
    return list({str(x.value): x for x in out}.values())

def make_csr(cn, sans="", org="", kind="RSA", size=3072):
    k = new_key(kind, size)
    nm = [x509.NameAttribute(NameOID.COMMON_NAME, cn)] + ([x509.NameAttribute(NameOID.ORGANIZATION_NAME, org)] if org else [])
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(nm)).add_extension(x509.SubjectAlternativeName(_sans(cn, sans)), False).sign(k, hashes.SHA256())
    return k, csr

def save_key(cert_id, k):
    p = os.path.join(KEY_DIR, f"cert_{cert_id}.key"); _w(p, key_bytes(k)); return p

def new_csr_record(cn, sans, org, owner_group, asset_id):
    k, csr = make_csr(cn, sans, org)
    cid = ex("INSERT INTO certs(name,subject,sans,source,status,owner_group,asset_id,csr_pem,key_type,key_size) VALUES(?,?,?,?,?,?,?,?,?,?)",
             (cn, "CN=" + cn, sans, "external-ca", "CSR pending", owner_group, asset_id, csr.public_bytes(serialization.Encoding.PEM).decode(), "RSA", 3072))
    ex("UPDATE certs SET key_pem=? WHERE id=?", (save_key(cid, k), cid)); return cid

def attach_signed(cert_id, data):
    """Upload the CA-signed cert for a CSR. Verifies the public key matches the CSR key."""
    c = q("SELECT * FROM certs WHERE id=?", (cert_id,), one=True)
    leaf = x509.load_pem_x509_certificates(data)[0] if b"-----BEGIN" in data else x509.load_der_x509_certificate(data)
    if c.get("csr_pem"):
        csr = x509.load_pem_x509_csr(c["csr_pem"].encode())
        if csr.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != \
           leaf.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo):
            raise ValueError("Signed cert does not match this CSR's key")
    ch = parse(data); upsert(ch[0], ch, id=cert_id); return cert_id

# ---------- internal CA ----------
def ca_exists(): return os.path.exists(os.path.join(CA_DIR, "ca.pem"))

def ca_create(name="MMIT Internal Root CA", years=10):
    k = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Matt's Master IT Tool")])
    t = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(t - dt.timedelta(minutes=5)).not_valid_after(t + dt.timedelta(days=365 * years))
         .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
         .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), False).sign(k, hashes.SHA384()))
    _w(os.path.join(CA_DIR, "ca.key"), key_bytes(k)); _w(os.path.join(CA_DIR, "ca.pem"), c.public_bytes(serialization.Encoding.PEM), 0o644)
    return info(c)

def ca_load():
    k = serialization.load_pem_private_key(open(os.path.join(CA_DIR, "ca.key"), "rb").read(), None)
    return k, x509.load_pem_x509_certificate(open(os.path.join(CA_DIR, "ca.pem"), "rb").read())

def ca_sign(pubkey, cn, sans="", days=397):
    ck, cc = ca_load(); t = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])).issuer_name(cc.subject).public_key(pubkey)
         .serial_number(x509.random_serial_number()).not_valid_before(t - dt.timedelta(minutes=5)).not_valid_after(t + dt.timedelta(days=int(days)))
         .add_extension(x509.SubjectAlternativeName(_sans(cn, sans)), False).add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ck.public_key()), False).sign(ck, hashes.SHA256()))
    return c, cc

def ca_issue(cn, sans="", days=397, owner_group=None, asset_id=None, auto_renew=1, renew_days=30, deploy_hook="", cert_id=None):
    k = new_key(); c, cc = ca_sign(k.public_key(), cn, sans, days)
    d = info(c); chain = [d, info(cc)]
    cid = upsert(d, chain, id=cert_id, name=cn, source="internal-ca", owner_group=owner_group, asset_id=asset_id, auto_renew=auto_renew, renew_days=renew_days, deploy_hook=deploy_hook) \
        if cert_id else upsert(d, chain, name=cn, source="internal-ca", owner_group=owner_group, asset_id=asset_id, auto_renew=auto_renew, renew_days=renew_days, deploy_hook=deploy_hook)
    ex("UPDATE certs SET key_pem=? WHERE id=?", (save_key(cid, k), cid)); return cid

# ---------- ACME / Let's Encrypt ----------
CHALLENGE_DIR = os.path.join(DATA_DIR, "acme_challenges")
def acme_issue(cert_id, cn, sans="", challenge="http-01", directory=LE_STAGING, email="", dns_hook=""):
    """Real ACME v2 flow (acme lib). HTTP-01: this server answers /.well-known/acme-challenge/<token>, so port 80 of every name
    must reach this server from the internet. DNS-01: runs dns_hook script `<hook> add|del <_acme-challenge.name> <value>` (you supply it)."""
    import josepy as jose, subprocess
    from acme import client, messages, challenges, crypto_util
    akp = os.path.join(DATA_DIR, "acme", "account.key")
    if not os.path.exists(akp): _w(akp, key_bytes(rsa.generate_private_key(public_exponent=65537, key_size=2048)))
    akey = jose.JWKRSA(key=serialization.load_pem_private_key(open(akp, "rb").read(), None))
    net = client.ClientNetwork(akey, user_agent="itops-one")
    directory_obj = messages.Directory.from_json(net.get(directory).json()); cl = client.ClientV2(directory_obj, net=net)
    try: cl.new_account(messages.NewRegistration.from_data(email=email or None, terms_of_service_agreed=True))
    except Exception as e:
        if "already" not in str(e).lower() and type(e).__name__ != "ConflictError": raise
    k = new_key(); names = [cn] + [s.strip() for s in sans.split(",") if s.strip()]
    csr_pem = crypto_util.make_csr(key_bytes(k), names)
    order = cl.new_order(csr_pem); cleanup = []
    for authz in order.authorizations:
        ch = next(c for c in authz.body.challenges if c.chall.typ == challenge)
        resp, val = ch.response_and_validation(akey)
        if challenge == "http-01":
            _w(os.path.join(CHALLENGE_DIR, ch.chall.encode("token")), val.encode(), 0o644)
        else:
            if not dns_hook: raise RuntimeError("DNS-01 needs a DNS hook script (Settings → acme_dns_hook)")
            rec = "_acme-challenge." + authz.body.identifier.value
            subprocess.run([dns_hook, "add", rec, val], check=True, timeout=120); cleanup.append((rec, val))
        cl.answer_challenge(ch, resp)
    fin = cl.poll_and_finalize(order, deadline=dt.datetime.now() + dt.timedelta(seconds=180))
    for rec, val in cleanup: subprocess.run([dns_hook, "del", rec, val], timeout=120)
    ch = parse(fin.fullchain_pem.encode())
    upsert(ch[0], ch, id=cert_id, source="acme", note=f"ACME {challenge} via {directory}")
    ex("UPDATE certs SET key_pem=? WHERE id=?", (save_key(cert_id, k), cert_id)); return cert_id

# ---------- scheduler hooks ----------
def renew(c, who="auto-renew"):
    """Renew one cert (internal CA or ACME), open a Standard change, queue a deploy job if a hook is set."""
    from . import runner
    s = alerts.get_settings()
    if c["source"] == "internal-ca": ca_issue(c["name"], c["sans"], cert_id=c["id"], owner_group=c["owner_group"], asset_id=c["asset_id"],
                                             auto_renew=c["auto_renew"], renew_days=c["renew_days"], deploy_hook=c["deploy_hook"] or "")
    elif c["source"] == "acme": acme_issue(c["id"], c["name"], "", s.get("acme_challenge") or "http-01", LE_PROD if s.get("acme_production") == "on" else LE_STAGING, s.get("acme_email", ""), s.get("acme_dns_hook", ""))
    else: raise ValueError("Only internal-ca and acme certs renew automatically. External CA: generate a new CSR.")
    n = q("SELECT * FROM certs WHERE id=?", (c["id"],), one=True)
    chg = ex("INSERT INTO changes(title,description,change_type,risk,requester,status,backout) VALUES(?,?,?,?,?,?,?)",
             (f"Deploy renewed certificate {c['name']}", f"Cert #{c['id']} renewed by {who}. New expiry {n['not_after']}. Serial {n['serial']}. Deploy hook: {c['deploy_hook'] or 'none'}",
              "Standard", "Low", who, "Pending Approval", "Re-install previous certificate"))
    ex("INSERT INTO change_approvals(change_id,step,group_name) VALUES(?,?,?)", (chg, 1, c["owner_group"] or "Server"))
    # the deploy change belongs to the cert's org (else its asset's / the default org) so the engineer who renewed it can open it
    if c.get("asset_id"): ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id,label) VALUES(?,?,?,?)", (chg, "asset", c["asset_id"], c["name"]))
    if c.get("org_id"): ex("UPDATE changes SET org_id=? WHERE id=?", (c["org_id"], chg))
    from .p4 import chgctl; chgctl.adopt_org(chg)
    hook = c["deploy_hook"] or ""
    if hook.startswith("ansible:"):
        runner.queue_job(chg, hook.split(":", 1)[1], {"cert_id": c["id"], "cert_name": c["name"], "host": c["host"], "cert_pem_path": "via API /certs/%d/download" % c["id"]})
    elif hook.startswith("webhook:"):
        import httpx
        try: httpx.post(hook.split(":", 1)[1], json={"event": "cert_renewed", "cert_id": c["id"], "name": c["name"], "not_after": n["not_after"], "change_id": chg}, timeout=5)
        except Exception: pass
    alerts.fire("CERT_RENEWED", "info", f"Certificate {c['name']} renewed (expires {n['not_after'][:10]}); change #{chg} → {c['owner_group'] or 'Server'}")
    return chg

def sweep():
    """Auto-renew + weak-crypto alerts; expiry alerts are the tiered, state-based ones in p4.certmon (no hourly re-fire)."""
    try:
        from .p4 import certmon; certmon.evaluate_all()
    except Exception: pass
    for c in q("SELECT * FROM certs WHERE not_after IS NOT NULL"):
        d = days_left(c["not_after"])
        if c["auto_renew"] and c["source"] in ("internal-ca", "acme") and d <= (c["renew_days"] or 30):
            try: renew(c); continue
            except Exception as e: alerts.fire("CERT_RENEW_FAILED", "critical", f"Auto-renew failed for {c['name']}: {type(e).__name__} {str(e)[:120]}")
        if weak(c) and not c.get("mon_quiet"):   # state-based: one open CERT_WEAK per cert (no hourly re-fire)
            msg = f"Certificate {c['name']} weak/non-FIPS: {', '.join(weak(c))} → owner {c['owner_group'] or 'unassigned'}"
            if not q("SELECT 1 FROM alerts WHERE kind='CERT_WEAK' AND message=? AND resolved_ts IS NULL", (msg,), one=True):
                if not q("SELECT 1 FROM alerts WHERE kind='CERT_WEAK' AND message=? AND ts > datetime('now','localtime','-30 days')", (msg,), one=True):
                    alerts.fire("CERT_WEAK", "warning", msg, asset_id=c.get("asset_id"))
