"""Optional offsite copies of device config versions (S3-compatible, Azure Blob stub, Oracle Object Storage stub).

Local store remains the source of truth. When a backup connection has a destination,
each *new* version is queued; a durable SQLite queue (leased by the Phase-4 scheduler
tick) uploads and verifies by readback SHA-256. Remote deletion/retention is not
supported. Secrets use cloud.enc/dec; UI shows label + present only.
"""
import hashlib, ipaddress, logging, os, re, socket, time, uuid
from urllib.parse import urlparse
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go
from .. import cloud
# NET_ROLES duplicated here to avoid circular import with netcfg (cfgcopy←netcfg←main←cfgcopy).
NET_ROLES = ("Network", "ISSO")
def _asset_guard(u, aid, write=True):
    from . import netcfg as _n
    return _n._asset_guard(u, aid, write=write)

log = logging.getLogger("mmit.cfgcopy")
router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS cfg_destinations(
  id INTEGER PRIMARY KEY, org_id INTEGER, label TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 's3',
  endpoint TEXT, region TEXT, bucket TEXT NOT NULL, prefix TEXT DEFAULT '',
  access_key_enc TEXT, secret_key_enc TEXT, path_style INTEGER DEFAULT 1, tls_verify INTEGER DEFAULT 1,
  enabled INTEGER DEFAULT 1, rev INTEGER DEFAULT 1, created_by TEXT, ts TEXT, last_test TEXT, last_test_ok INTEGER);
CREATE TABLE IF NOT EXISTS cfg_copies(
  id INTEGER PRIMARY KEY, version_id INTEGER NOT NULL, asset_id INTEGER NOT NULL, org_id INTEGER,
  dest_id INTEGER NOT NULL, dest_rev INTEGER NOT NULL, object_key TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER DEFAULT 0, next_try TEXT, lease_until TEXT, lease_owner TEXT,
  last_error TEXT, verified_sha TEXT, created TEXT, updated TEXT);
CREATE INDEX IF NOT EXISTS ix_cfgc_status ON cfg_copies(status, next_try);
CREATE INDEX IF NOT EXISTS ix_cfgc_ver ON cfg_copies(version_id);
"""
LEASE_S = 120; MAX_ATTEMPTS = 8; BATCH = 5

def migrate():
    from ..db import conn
    with conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(cfg_targets)")]
        if "dest_id" not in cols: c.execute("ALTER TABLE cfg_targets ADD COLUMN dest_id INTEGER")
        if "cfg_install_id" not in {r[0] for r in c.execute("SELECT k FROM settings")}:
            c.execute("INSERT OR IGNORE INTO settings(k,v) VALUES('cfg_install_id',?)", (uuid.uuid4().hex,))

def install_id():
    r = q("SELECT v FROM settings WHERE k='cfg_install_id'", one=True)
    if r and r["v"]: return r["v"]
    v = uuid.uuid4().hex; ex("INSERT OR REPLACE INTO settings(k,v) VALUES('cfg_install_id',?)", (v,)); return v

def object_key(org_id, asset_id, version_id, sha):
    owner = f"org-{org_id}" if org_id is not None else "platform"
    return f"mmit/{install_id()}/{owner}/asset-{asset_id}/v-{version_id}-{sha[:12]}.cfg"

# ---------- SSRF / endpoint ----------
_BLOCK_HOSTS = {"metadata.google.internal", "metadata", "kubernetes.default", "kubernetes.default.svc"}
def validate_endpoint(url, allow_http=False):
    """Return normalized URL or raise ValueError. Blocks link-local/metadata/loopback. https default."""
    u = (url or "").strip()
    if not u: return ""
    if "://" not in u: u = "https://" + u
    p = urlparse(u)
    if p.scheme not in ("https",) and not (allow_http and p.scheme == "http"):
        raise ValueError("Endpoint must use https (http only for the built-in test stub)")
    if p.username or p.password: raise ValueError("Endpoint must not include credentials")
    host = (p.hostname or "").lower()
    if not host or host in _BLOCK_HOSTS or host.endswith(".internal"):
        raise ValueError("Endpoint host not allowed")
    try:
        ips = {ipaddress.ip_address(host)}
    except ValueError:
        try: ips = {ipaddress.ip_address(ai[4][0]) for ai in socket.getaddrinfo(host, p.port or 443, type=socket.SOCK_STREAM)}
        except socket.gaierror as e: raise ValueError(f"Endpoint host could not be resolved: {e}") from e
    for ip in ips:
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified \
           or ip.is_private or ip.is_reserved or str(ip) == "169.254.169.254":
            # Private allowed only for explicit stub mode (local MinIO in lab) via env override
            if not (os.environ.get("ITOPS_CFG_S3_ALLOW_PRIVATE") == "1" and ip.is_private and not ip.is_loopback and not ip.is_link_local):
                raise ValueError(f"Endpoint resolves to a blocked address ({ip})")
    return f"{p.scheme}://{host}" + (f":{p.port}" if p.port else "") + (p.path.rstrip("/") or "")

# ---------- transport ----------
class StubStore:
    """Local filesystem stand-in for S3 (tests). Keys under ITOPS_CFG_S3_STUB/."""
    def __init__(self, root): self.root = root; os.makedirs(root, exist_ok=True)
    def _p(self, key):
        safe = key.replace("..", "_"); path = os.path.join(self.root, safe)
        os.makedirs(os.path.dirname(path), exist_ok=True); return path
    def put(self, key, body: bytes):
        open(self._p(key), "wb").write(body); return {"etag": hashlib.md5(body, usedforsecurity=False).hexdigest()}   # S3 ETag semantics, not a security use
    def get(self, key):
        p = self._p(key)
        if not os.path.exists(p): raise FileNotFoundError(key)
        return open(p, "rb").read()
    def delete(self, key):
        p = self._p(key)
        if os.path.exists(p): os.remove(p)

def _client(dest, secrets):
    """Return a put/get/delete client. Azure Blob and Oracle Object Storage are stub-tested only
    (ITOPS_CFG_AZURE_STUB / ITOPS_CFG_OCI_STUB or shared ITOPS_CFG_S3_STUB). No real cloud calls."""
    kind = (dest.get("kind") or "s3").lower()
    stub = os.environ.get("ITOPS_CFG_S3_STUB")
    if kind in ("azure", "azure_blob", "blob"):
        stub = os.environ.get("ITOPS_CFG_AZURE_STUB") or stub
        if stub: return StubStore(stub)
        raise RuntimeError("Azure Blob adapter is stub-only (set ITOPS_CFG_AZURE_STUB; no real destination)")
    if kind in ("oracle", "oci", "oracle_oci"):
        stub = os.environ.get("ITOPS_CFG_OCI_STUB") or stub
        if stub: return StubStore(stub)
        raise RuntimeError("Oracle Object Storage adapter is stub-only (set ITOPS_CFG_OCI_STUB; no real destination)")
    if stub: return StubStore(stub)
    import boto3
    from botocore.config import Config
    kw = dict(aws_access_key_id=secrets["access_key"], aws_secret_access_key=secrets["secret_key"],
              region_name=(dest.get("region") or "us-east-1"),
              config=Config(signature_version="s3v4", s3={"addressing_style": "path" if dest.get("path_style") else "virtual"}))
    if dest.get("endpoint"):
        kw["endpoint_url"] = dest["endpoint"]
        if not dest.get("tls_verify", 1):
            raise RuntimeError("TLS verification is required for offsite copies")
    return boto3.client("s3", **kw)

def _put_get_del(dest, secrets, key, body: bytes):
    cl = _client(dest, secrets)
    if isinstance(cl, StubStore):
        cl.put(key, body); got = cl.get(key); return got
    bucket = dest["bucket"]
    cl.put_object(Bucket=bucket, Key=key, Body=body, ContentType="text/plain; charset=utf-8")
    obj = cl.get_object(Bucket=bucket, Key=key)
    return obj["Body"].read()

def _delete(dest, secrets, key):
    cl = _client(dest, secrets)
    if isinstance(cl, StubStore): cl.delete(key); return
    cl.delete_object(Bucket=dest["bucket"], Key=key)

# ---------- auth helpers ----------
def _dest_guard(u, did, write=True):
    require(u, *NET_ROLES)
    from . import tenancy as ten
    d = q("SELECT * FROM cfg_destinations WHERE id=?", (did,), one=True)
    if not d: raise HTTPException(404, "Destination not found")
    if not u.get("is_platform_admin"):
        if write: ten.owned_write(u, d["org_id"])
        else: ten.require_org_access(u, d["org_id"], write=False)
    return d

def _visible_dests(org_id):
    """Destinations the asset's org may use: same org_id, or platform (NULL) for global-admin-owned only when asset is unassigned.
    Tenant assets may only use destinations with the exact same org_id (same-owner invariant)."""
    if org_id is None:
        return q("SELECT id, label, org_id, enabled, rev FROM cfg_destinations WHERE org_id IS NULL AND enabled=1 ORDER BY label")
    return q("SELECT id, label, org_id, enabled, rev FROM cfg_destinations WHERE org_id=? AND enabled=1 ORDER BY label", (org_id,))

def public_dest(d):
    return dict(id=d["id"], label=d["label"], kind=d["kind"], org_id=d["org_id"], endpoint=d.get("endpoint") or "",
                region=d.get("region") or "", bucket=d["bucket"], prefix=d.get("prefix") or "",
                path_style=bool(d.get("path_style")), enabled=bool(d.get("enabled")), rev=d["rev"],
                has_keys=bool(d.get("access_key_enc") and d.get("secret_key_enc")),
                last_test=d.get("last_test"), last_test_ok=d.get("last_test_ok"))

# ---------- queue ----------
def enqueue(version_id, asset_id, org_id, dest_id, dest_rev, sha):
    key = object_key(org_id, asset_id, version_id, sha)
    # idempotent: one active row per version+dest
    ex_row = q("SELECT id, status FROM cfg_copies WHERE version_id=? AND dest_id=? AND status IN ('pending','leased','failed','verified') ORDER BY id DESC LIMIT 1",
               (version_id, dest_id), one=True)
    if ex_row and ex_row["status"] == "verified": return ex_row["id"]
    if ex_row and ex_row["status"] in ("pending", "leased"): return ex_row["id"]
    return ex("""INSERT INTO cfg_copies(version_id,asset_id,org_id,dest_id,dest_rev,object_key,status,attempts,next_try,created,updated)
                 VALUES(?,?,?,?,?,?,'pending',0,?,?,?)""",
              (version_id, asset_id, org_id, dest_id, dest_rev, key, now(), now(), now()))

def on_new_version(aid, vid, sha):
    t = q("SELECT dest_id FROM cfg_targets WHERE asset_id=?", (aid,), one=True)
    if not t or not t["dest_id"]: return None
    a = q("SELECT org_id FROM assets WHERE id=?", (aid,), one=True) or {}
    d = q("SELECT id, rev, org_id, enabled FROM cfg_destinations WHERE id=?", (t["dest_id"],), one=True)
    if not d or not d["enabled"]: return None
    # same-owner invariant
    if d["org_id"] != a.get("org_id"):
        log.warning("cfgcopy skip version %s: destination org mismatch", vid); return None
    return enqueue(vid, aid, a.get("org_id"), d["id"], d["rev"], sha)

def pending_version_ids(aid):
    return {r["version_id"] for r in q(
        "SELECT version_id FROM cfg_copies WHERE asset_id=? AND status IN ('pending','leased','failed')", (aid,))}

def _backoff(attempts):
    return min(3600, (2 ** min(attempts, 8)) + (attempts * 3))

def _claim(owner):
    rows = q("""SELECT * FROM cfg_copies WHERE status IN ('pending','failed') AND (next_try IS NULL OR next_try <= ?)
                AND (lease_until IS NULL OR lease_until < ?) ORDER BY id LIMIT ?""", (now(), now(), BATCH))
    out = []
    for r in rows:
        until = ( __import__("datetime").datetime.now() + __import__("datetime").timedelta(seconds=LEASE_S)).strftime("%Y-%m-%d %H:%M:%S")
        ex("UPDATE cfg_copies SET status='leased', lease_until=?, lease_owner=?, updated=? WHERE id=? AND status IN ('pending','failed')",
           (until, owner, now(), r["id"]))
        got = q("SELECT * FROM cfg_copies WHERE id=? AND lease_owner=?", (r["id"], owner), one=True)
        if got: out.append(got)
    return out

def _process(row):
    dest = q("SELECT * FROM cfg_destinations WHERE id=?", (row["dest_id"],), one=True)
    ver = q("SELECT id, asset_id, sha, body FROM cfg_versions WHERE id=?", (row["version_id"],), one=True)
    asset = ver and q("SELECT id, org_id FROM assets WHERE id=?", (ver["asset_id"],), one=True)
    def fail(msg, retry=True):
        att = (row["attempts"] or 0) + 1
        if not retry or att >= MAX_ATTEMPTS:
            ex("UPDATE cfg_copies SET status='failed', attempts=?, last_error=?, lease_until=NULL, lease_owner=NULL, updated=? WHERE id=?",
               (att, msg[:500], now(), row["id"]))
        else:
            nxt = (__import__("datetime").datetime.now() + __import__("datetime").timedelta(seconds=_backoff(att))).strftime("%Y-%m-%d %H:%M:%S")
            ex("UPDATE cfg_copies SET status='failed', attempts=?, next_try=?, last_error=?, lease_until=NULL, lease_owner=NULL, updated=? WHERE id=?",
               (att, nxt, msg[:500], now(), row["id"]))
    if not dest or not dest["enabled"]:
        return fail("Destination missing or disabled — copy paused until it is fixed", retry=False)
    if dest["rev"] != row["dest_rev"]:
        return fail("Destination settings changed since this copy was queued — re-queue from the device page or Retry", retry=False)
    if not ver or not asset:
        return fail("Config version no longer exists", retry=False)
    if dest["org_id"] != asset.get("org_id"):
        return fail("Destination owner no longer matches the device owner — copy blocked", retry=False)
    if not dest.get("access_key_enc") or not dest.get("secret_key_enc"):
        return fail("Destination has no access keys", retry=False)
    try:
        def _k(blob, *names):
            d = cloud.dec(blob) or {}
            for n in names:
                if d.get(n): return d[n]
            return None
        secrets = {"access_key": _k(dest["access_key_enc"], "access_key", "key", "v"),
                   "secret_key": _k(dest["secret_key_enc"], "secret_key", "secret", "v")}
        if not secrets["access_key"] or not secrets["secret_key"]:
            return fail("Destination keys could not be decrypted", retry=False)
        body = (ver["body"] or "").encode("utf-8")
        expect = ver["sha"] or hashlib.sha256(body).hexdigest()
        # prefix
        key = row["object_key"]
        pref = (dest.get("prefix") or "").strip().strip("/")
        if pref and not key.startswith(pref + "/") and not key.startswith(pref):
            key = f"{pref}/{key}"
        got = _put_get_del(dest, secrets, key, body)
        got_sha = hashlib.sha256(got).hexdigest()
        if got_sha != expect:
            try: _delete(dest, secrets, key)
            except Exception: pass
            return fail(f"Readback checksum mismatch (got {got_sha[:12]}…, expected {expect[:12]}…) — local copy kept", retry=True)
        ex("UPDATE cfg_copies SET status='verified', verified_sha=?, attempts=attempts+1, last_error=NULL, lease_until=NULL, lease_owner=NULL, object_key=?, updated=? WHERE id=?",
           (got_sha, key, now(), row["id"]))
    except Exception as e:
        log.info("cfgcopy %s failed: %s", row["id"], type(e).__name__)  # no secrets
        return fail(f"{type(e).__name__}: {str(e)[:200]}")

def tick():
    owner = f"tick-{os.getpid()}-{time.time_ns()}"
    for row in _claim(owner):
        try: _process(row)
        except Exception: log.exception("cfgcopy process %s", row["id"])

def retry_copy(cid, u):
    row = q("SELECT * FROM cfg_copies WHERE id=?", (cid,), one=True)
    if not row: raise HTTPException(404)
    _asset_guard(u, row["asset_id"], write=True)
    dest = q("SELECT id, rev, enabled FROM cfg_destinations WHERE id=?", (row["dest_id"],), one=True)
    if not dest or not dest["enabled"]: raise HTTPException(400, "Destination missing or disabled")
    ex("UPDATE cfg_copies SET status='pending', dest_rev=?, next_try=?, last_error=NULL, lease_until=NULL, lease_owner=NULL, updated=? WHERE id=?",
       (dest["rev"], now(), now(), cid))
    audit(u, f"cfg copy #{cid} re-queued"); return row["asset_id"]

# ---------- routes ----------
@router.get("/netcfg/destinations", response_class=HTMLResponse)
def dest_list(request: Request, msg: str = "", u=Depends(user)):
    require(u, *NET_ROLES)
    rows = [public_dest(d) for d in q("SELECT * FROM cfg_destinations ORDER BY label")]
    return render(request, "cfg_destinations.html", u, rows=rows, msg=msg)

@router.post("/netcfg/destinations")
def dest_create(request: Request, u=Depends(user), label: str = Form(...), bucket: str = Form(...),
                endpoint: str = Form(""), region: str = Form("us-east-1"), prefix: str = Form(""),
                access_key: str = Form(...), secret_key: str = Form(...), org_id: str = Form(""),
                path_style: str = Form("1"), kind: str = Form("s3")):
    require(u, *NET_ROLES)
    from . import tenancy as ten, fwretrieve
    fwretrieve._same_origin(request)
    oid = None
    if org_id.strip():
        if not org_id.isdigit(): raise HTTPException(400, "org_id")
        oid = int(org_id)
        if not u.get("is_platform_admin"): ten.owned_write(u, oid)
    elif not u.get("is_platform_admin"):
        # tenant must own the destination — use first writable org
        raise HTTPException(400, "Choose the organization that owns this destination")
    try: ep = validate_endpoint(endpoint) if endpoint.strip() else ""
    except ValueError as e: return go("/netcfg/destinations", str(e))
    kind_n = (kind or "s3").strip().lower()
    if kind_n in ("azure_blob", "blob"): kind_n = "azure"
    if kind_n in ("oracle_oci", "oci"): kind_n = "oracle"
    if kind_n not in ("s3", "azure", "oracle"):
        return go("/netcfg/destinations", "Kind must be s3, azure, or oracle (azure/oracle stub-only — no real cloud)")
    if not bucket.strip() or not re.match(r"^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$", bucket.strip().lower()):
        return go("/netcfg/destinations", "Bucket name looks invalid")
    did = ex("""INSERT INTO cfg_destinations(org_id,label,kind,endpoint,region,bucket,prefix,access_key_enc,secret_key_enc,path_style,tls_verify,enabled,rev,created_by,ts)
                VALUES(?,?,?,?,?,?,?,?,?,?,1,1,1,?,?)""",
             (oid, label.strip()[:80], kind_n, ep or None, region.strip()[:40], bucket.strip(), prefix.strip()[:120],
              cloud.enc({"access_key": access_key.strip()}), cloud.enc({"secret_key": secret_key.strip()}),
              1 if path_style else 0, u["username"], now()))
    audit(u, f"cfg destination #{did} created"); return go("/netcfg/destinations", f"Destination #{did} saved (no upload until a device uses it and Test/connection succeeds)")

@router.post("/netcfg/destinations/{did}/test")
def dest_test(request: Request, did: int, u=Depends(user)):
    from . import fwretrieve
    fwretrieve._same_origin(request)
    d = _dest_guard(u, did, write=True)
    key = f"{(d.get('prefix') or '').strip().strip('/') + '/' if (d.get('prefix') or '').strip() else ''}mmit/{install_id()}/_connection-test/{uuid.uuid4().hex}.txt"
    body = f"mmit-cfg-copy-test {now()} {did}\n".encode()
    try:
        secrets = {"access_key": cloud.dec(d["access_key_enc"])["access_key"], "secret_key": cloud.dec(d["secret_key_enc"])["secret_key"]}
        got = _put_get_del(d, secrets, key, body)
        if hashlib.sha256(got).hexdigest() != hashlib.sha256(body).hexdigest():
            raise RuntimeError("test readback mismatch")
        _delete(d, secrets, key)
        ex("UPDATE cfg_destinations SET last_test=?, last_test_ok=1 WHERE id=?", (now(), did))
        audit(u, f"cfg destination #{did} test ok"); return go("/netcfg/destinations", f"Test OK — put/readback/delete under {key.rsplit('/',1)[0]}/")
    except Exception as e:
        ex("UPDATE cfg_destinations SET last_test=?, last_test_ok=0 WHERE id=?", (now(), did))
        audit(u, f"cfg destination #{did} test failed"); return go("/netcfg/destinations", f"Test failed: {type(e).__name__}: {str(e)[:160]}")

@router.post("/netcfg/destinations/{did}/disable")
def dest_disable(request: Request, did: int, u=Depends(user), enabled: str = Form("0")):
    from . import fwretrieve
    fwretrieve._same_origin(request)
    _dest_guard(u, did, write=True)
    ex("UPDATE cfg_destinations SET enabled=?, rev=rev+1 WHERE id=?", (1 if enabled == "1" else 0, did))
    audit(u, f"cfg destination #{did} enabled={enabled}"); return go("/netcfg/destinations", "Destination updated (pending copies keep their snapshotted revision)")

@router.post("/netcfg/{aid:int}/destination")
def target_dest(request: Request, aid: int, u=Depends(user), dest_id: str = Form("")):
    from .netcfg import _target_guard
    from . import fwretrieve
    a, t = _target_guard(request, u, aid)
    if not dest_id.strip():
        ex("UPDATE cfg_targets SET dest_id=NULL WHERE asset_id=?", (aid,))
        audit(u, f"cfg destination cleared asset #{aid}"); return go(f"/netcfg/{aid}", "Offsite copy: None (local only)")
    if not dest_id.isdigit(): return go(f"/netcfg/{aid}", "Pick a destination or None")
    d = q("SELECT * FROM cfg_destinations WHERE id=? AND enabled=1", (int(dest_id),), one=True)
    if not d or d["org_id"] != a.get("org_id"):
        raise HTTPException(404, "Destination not found")
    ex("UPDATE cfg_targets SET dest_id=? WHERE asset_id=?", (d["id"], aid))
    audit(u, f"cfg destination #{d['id']} set on asset #{aid}"); return go(f"/netcfg/{aid}", f"New backups will also queue a copy to “{d['label']}”")

@router.post("/netcfg/copies/{cid}/retry")
def copy_retry(request: Request, cid: int, u=Depends(user)):
    from . import fwretrieve
    fwretrieve._same_origin(request)
    aid = retry_copy(cid, u); return go(f"/netcfg/{aid}", f"Copy #{cid} re-queued")


# ── Pillar 87: Off-Box Config Replication & Transfer Integrity Auditor ───────
def audit_offbox_config_replication(org_id: int | None = None) -> dict:
    from app import db as _db
    if org_id is not None:
        dests = _db.q("SELECT id, label, kind, tls_verify, enabled, last_test_ok FROM cfg_destinations WHERE org_id=? OR org_id IS NULL", (org_id,))
        copies = _db.q("SELECT id, asset_id, dest_id, status, last_error, verified_sha FROM cfg_copies WHERE org_id=? OR org_id IS NULL ORDER BY id DESC LIMIT 500", (org_id,))
    else:
        dests = _db.q("SELECT id, label, kind, tls_verify, enabled, last_test_ok FROM cfg_destinations")
        copies = _db.q("SELECT id, asset_id, dest_id, status, last_error, verified_sha FROM cfg_copies ORDER BY id DESC LIMIT 500")

    insecure_tls_dests = 0
    failed_test_dests = 0
    failed_copies = 0
    unverified_sha_copies = 0
    findings = []

    for d in dests:
        if int(d.get("enabled") or 0) == 0:
            continue
        if int(d.get("tls_verify") if d.get("tls_verify") is not None else 1) == 0:
            insecure_tls_dests += 1
            findings.append({"severity": "high", "control": "NIST SC-8 / CP-9",
                             "item": f"cfg-dest:{d.get('label') or d.get('id')}",
                             "issue": "Off-box config replication destination has TLS verification disabled"})
        if d.get("last_test_ok") is not None and int(d.get("last_test_ok")) == 0:
            failed_test_dests += 1
            findings.append({"severity": "high", "control": "NIST CP-9",
                             "item": f"cfg-dest:{d.get('label') or d.get('id')}",
                             "issue": "Off-box config replication destination failed last connectivity test"})

    for c in copies:
        st = (c.get("status") or "").lower()
        if st in ("failed", "error", "dead") or (c.get("last_error") or "").strip():
            failed_copies += 1
            findings.append({"severity": "high", "control": "NIST CP-9 / CM-3",
                             "item": f"cfg-copy:{c.get('id')}:asset:{c.get('asset_id')}",
                             "issue": f"Off-box config replication failed ({c.get('status') or 'error'})"})
        if st in ("ok", "done", "copied", "completed") and not (c.get("verified_sha") or "").strip():
            unverified_sha_copies += 1
            findings.append({"severity": "medium", "control": "NIST SI-7 / CP-9",
                             "item": f"cfg-copy:{c.get('id')}",
                             "issue": "Completed off-box config copy missing verified SHA checksum"})

    score = max(0, 100 - insecure_tls_dests * 18 - failed_test_dests * 15 - min(failed_copies, 5) * 12 - min(unverified_sha_copies, 5) * 6)
    grade = "PASS" if score >= 85 else ("WARN" if score >= 65 else "FAIL")
    return {
        "pillar": "offbox_config_replication",
        "score": score,
        "grade": grade,
        "controls": ["NIST CP-9", "NIST SC-8", "NIST SI-7", "CIS v8 11.4"],
        "summary": {
            "total_destinations": len(dests),
            "total_copies_checked": len(copies),
            "insecure_tls_destinations": insecure_tls_dests,
            "failed_test_destinations": failed_test_dests,
            "failed_copies": failed_copies,
            "unverified_sha_copies": unverified_sha_copies,
        },
        "findings": findings[:50],
    }


def _offbox_config_replication_md(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Off-Box Config Replication & Transfer Integrity Audit ({rep['grade']} — {rep['score']}/100)",
        "",
        f"- Destinations: {s['total_destinations']} (insecure TLS: {s['insecure_tls_destinations']}, failed test: {s['failed_test_destinations']})",
        f"- Copies checked: {s['total_copies_checked']} (failed: {s['failed_copies']}, unverified SHA: {s['unverified_sha_copies']})",
        "",
    ]
    for f in rep["findings"][:20]:
        lines.append(f"- **[{f['severity'].upper()}]** `{f['item']}` ({f['control']}): {f['issue']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/offbox-config-replication-audit")
def api_v1_offbox_config_replication_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4 import tenancy as _ten
    tok = _ten.api_auth(request, "compliance:read")
    rep = audit_offbox_config_replication(org_id=tok.get("org_id"))
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_offbox_config_replication_md(rep), media_type="text/markdown")
    return JSONResponse(rep)
