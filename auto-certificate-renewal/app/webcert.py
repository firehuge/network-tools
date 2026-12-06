"""ACR's own web UI certificate: show it, replace it, renew it, roll it back. Admin-only (callers check), audited.

How a change goes live without root and without a restart:
  1. validate: the key matches the leaf, the chain links up, it is in date, the key type is allowed, and OpenSSL can
     load the pair with ACR's TLS policy (TLS 1.2+, SP 800-52r2 suites);
  2. write the new pair next to the old one (temporary file, fsync, atomic rename, mode 0600, same owner as the TLS
     directory) after copying the current pair to fullchain.pem.bak / key.pem.bak;
  3. reload: the running server swaps the certificate for every NEW connection (an SNI callback hands each handshake the
     newest SSLContext; nothing is restarted and no session is cut). The CLI, which is a different process, asks the
     server through a small request file in the TLS directory that the server's watcher thread answers;
  4. verify: connect to this server's own HTTPS port and compare the served leaf with the new one. If it differs (or the
     reload failed) the .bak pair is put back, reloaded and checked again, and the change is reported as rolled back.
A server that cannot start because of a damaged pair falls back to the .bak pair at startup (startup_guard).
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import contextvars
import ipaddress
import json
import os
import shutil
import socket
import ssl
import tempfile
import threading
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import audit, certs, cryptopolicy
from .util import now, now_iso

WEB_CERT = "acr-web-ui"            # name of the managed certificate that renews the web UI certificate
WEB_DEVICE = "acr-web-ui-self"     # built-in 'acr-self' device the scheduler deploys it to
WEB_KIND = "acr-self"
KEY_CHOICES = (("ec384", "ECDSA P-384 (default)"), ("ec256", "ECDSA P-256"), ("rsa3072", "RSA 3072"), ("rsa4096", "RSA 4096"),
               ("rsa2048", "RSA 2048 (needs a written reason, policy exception)"))
SELF_SIGNED_DAYS = 397
MAX_UPLOAD = 256 * 1024
REQ_TTL = 120
HISTORY_KEEP = 25
_LOCK = threading.RLock()
CALLER: contextvars.ContextVar = contextvars.ContextVar("webcert_caller", default=("scheduler", "auto-renew"))   # (actor, history label) for the adapter


class WebCertError(Exception):
    pass


# ------------------------------------------------------------------------------------------------- where things live
class Paths:
    def __init__(self, cert: str, key: str):
        self.cert, self.key = Path(cert), Path(key)
        self.dir = self.cert.parent
        self.cert_bak, self.key_bak = Path(str(self.cert) + ".bak"), Path(str(self.key) + ".bak")
        self.objects = self.dir / "objects"
        self.req, self.res = self.dir / "reload.request", self.dir / "reload.result"
        self.lock = self.dir / ".webcert.lock"


def paths(env=None) -> Paths | None:
    env = os.environ if env is None else env
    c, k = env.get("ACR_TLS_CERT") or "", env.get("ACR_TLS_KEY") or ""
    return Paths(c, k) if c and k else None


def listen_addr(env=None) -> tuple[str, int]:
    """Where this server accepts HTTPS, as seen from itself (used for the verify connection)."""
    env = os.environ if env is None else env
    bind = env.get("ACR_BIND", "0.0.0.0")
    host = {"0.0.0.0": "127.0.0.1", "": "127.0.0.1", "::": "::1", "[::]": "::1", "*": "127.0.0.1"}.get(bind, bind.strip("[]"))
    return host, int(env.get("ACR_PORT", "8443"))


def manage_status(env=None) -> dict:
    """Can this instance manage its own web certificate? Containers behind a reverse proxy usually cannot (and should not)."""
    env = os.environ if env is None else env
    p = paths(env)
    off = (env.get("ACR_WEB_CERT_MANAGE") or "").strip().lower() in ("off", "0", "false", "no", "disabled")
    if off:
        return {"enabled": False, "why": "off", "reason": "Turned off by the administrator (ACR_WEB_CERT_MANAGE=off).", "paths": p}
    if not p:
        return {"enabled": False, "why": "proxy", "paths": None,
                "reason": "This instance serves plain HTTP (ACR_TLS_CERT / ACR_TLS_KEY are not set), which is how a container behind a reverse proxy runs. "
                          "The certificate that browsers see belongs to the proxy, so renew it there."}
    if not p.dir.is_dir() or not os.access(p.dir, os.W_OK):
        return {"enabled": False, "why": "readonly", "paths": p,
                "reason": f"ACR cannot write to {p.dir} (read-only mount or not owned by the service user). Fix that or manage the certificate outside ACR."}
    return {"enabled": True, "why": "", "reason": "", "paths": p}


# ------------------------------------------------------------------------------------------------- parsing + description
def _key_desc(pub) -> str:
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA {pub.key_size}"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ECDSA {pub.curve.name} ({pub.curve.key_size}-bit)"
    return type(pub).__name__.replace("PublicKey", "").replace("_", "")


def _sans(c) -> list[str]:
    try:
        v = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    return list(v.get_values_for_type(x509.DNSName)) + [str(i) for i in v.get_values_for_type(x509.IPAddress)]


def describe(pem: bytes | str) -> dict:
    """Everything the page shows about a certificate (the first one in the PEM is the leaf)."""
    pem = pem.encode() if isinstance(pem, str) else pem
    parts = certs.split_pem_chain(pem)
    if not parts:
        raise WebCertError("no certificate found (expected PEM text that starts with -----BEGIN CERTIFICATE-----)")
    c = x509.load_pem_x509_certificate(parts[0])
    nb, na = c.not_valid_before_utc, c.not_valid_after_utc
    ca = False
    try:
        ca = c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        pass
    self_signed = c.issuer == c.subject
    return {"subject": c.subject.rfc4514_string(), "issuer": c.issuer.rfc4514_string(), "issuer_cn": next((a.value for a in c.issuer if a.oid == x509.NameOID.COMMON_NAME), c.issuer.rfc4514_string()), "sans": _sans(c), "key": _key_desc(c.public_key()),
            "key_level": _level_of(c.public_key()), "not_before": nb.isoformat(), "not_after": na.isoformat(),
            "days_left": round((na - now()).total_seconds() / 86400, 1), "sha256": c.fingerprint(hashes.SHA256()).hex(), "serial": format(c.serial_number, "x"),
            "self_signed": self_signed and not ca, "chain_len": len(parts) - 1,
            "sig": getattr(c.signature_hash_algorithm, "name", "")}


def _level_of(pub) -> str:
    try:
        return certs.key_level(pub)
    except Exception:
        return ""


def current(p: Paths | None = None) -> dict | None:
    """Description of the certificate the server has on disk, plus policy findings. None when no file."""
    p = p or paths()
    if not p or not p.cert.exists():
        return None
    pem = p.cert.read_bytes()
    d = describe(pem)
    d["findings"] = [f for f in cryptopolicy.assess_cert(pem, public=not d["self_signed"]) if f]
    d["file"] = str(p.cert)
    d["has_bak"] = p.cert_bak.exists() and p.key_bak.exists()
    return d


def load_key(data: bytes, password: bytes | None = None):
    try:
        k = serialization.load_pem_private_key(data, password=password)
    except TypeError:
        raise WebCertError("the private key is encrypted: give its password") from None
    except ValueError as e:
        if "password" in str(e).lower() or "decrypt" in str(e).lower():
            raise WebCertError("the private key password is wrong or missing") from None
        raise WebCertError(f"could not read the private key (PEM expected): {e}") from None
    if not isinstance(k, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
        raise WebCertError("only RSA and ECDSA (P-256/P-384/P-521) keys can be used for the web UI")
    return k


def from_pfx(data: bytes, password: str | None) -> tuple[bytes, bytes]:
    """(fullchain PEM, key PEM) from a PKCS#12 / PFX file."""
    try:
        key, leaf, extra = pkcs12.load_key_and_certificates(data, password.encode() if password else None)
    except Exception as e:
        raise WebCertError(f"could not open the PFX/PKCS#12 file (wrong password, or an old 3DES/RC2 file; re-export it with AES): {e}") from None
    if key is None or leaf is None:
        raise WebCertError("the PFX has no private key or no certificate")
    pem = leaf.public_bytes(serialization.Encoding.PEM) + b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (extra or []))
    return pem, certs.key_pem(key)


# ------------------------------------------------------------------------------------------------- validation
def _signed_by(child: x509.Certificate, parent: x509.Certificate) -> bool:
    if child.issuer != parent.subject:
        return False
    try:
        pk = parent.public_key()
        if isinstance(pk, rsa.RSAPublicKey):
            from cryptography.hazmat.primitives.asymmetric import padding
            pk.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), child.signature_hash_algorithm)
        else:
            pk.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
        return True
    except Exception:
        return False


def order_chain(pem: bytes) -> tuple[bytes, list[str]]:
    """Leaf first, then each issuer in turn. Returns (ordered fullchain PEM, notes). Raises when the pieces do not link up."""
    parts = certs.split_pem_chain(pem)
    cs = [x509.load_pem_x509_certificate(p) for p in parts]
    if not cs:
        raise WebCertError("no certificate found in the PEM")
    notes: list[str] = []
    ordered = [cs[0]]
    rest = cs[1:]
    while rest:
        nxt = next((c for c in rest if _signed_by(ordered[-1], c)), None)
        if nxt is None:
            break
        ordered.append(nxt)
        rest.remove(nxt)
        if nxt.issuer == nxt.subject:
            break
    if rest:
        raise WebCertError("the chain does not fit together: " + ", ".join(c.subject.rfc4514_string()[:60] for c in rest)
                           + " is not the issuer of the certificate above it. Remove it or supply the right intermediate.")
    top = ordered[-1]
    if len(ordered) == 1 and top.issuer != top.subject:
        raise WebCertError(f"the chain is incomplete: the certificate was issued by '{top.issuer.rfc4514_string()}' but no issuer/intermediate "
                           "certificate was supplied. Add the CA's intermediate certificate(s) to the PEM (leaf first).")
    if top.issuer != top.subject:
        notes.append("The chain stops at an intermediate; the root is not included, which is normal. Clients must already trust that root.")
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in ordered), notes


def validate(cert_pem: bytes, key_pem: bytes, *, key_exception: bool = False) -> dict:
    """Raises WebCertError with a plain message, else {'fullchain': pem, 'info': describe(), 'warnings': [...]}."""
    chain, notes = order_chain(cert_pem)
    leaf_pem = certs.split_pem_chain(chain)[0]
    key = serialization.load_pem_private_key(key_pem, password=None)
    if not certs.key_matches(leaf_pem, key):
        raise WebCertError("the private key does not belong to this certificate (public keys differ)")
    info = describe(chain)
    n = now()
    if _dt.datetime.fromisoformat(info["not_before"]) > n + _dt.timedelta(minutes=5):
        raise WebCertError(f"the certificate is not valid yet (starts {info['not_before']})")
    if _dt.datetime.fromisoformat(info["not_after"]) <= n:
        raise WebCertError(f"the certificate has expired ({info['not_after']})")
    lvl = info["key_level"]
    if lvl in ("rsa2048",) and not key_exception:
        raise WebCertError("RSA 2048 is only allowed as a flagged policy exception: write a reason, or pick RSA 3072/4096 or P-256/P-384")
    c = x509.load_pem_x509_certificate(leaf_pem)
    try:
        eku = c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.SERVER_AUTH not in eku:
            raise WebCertError("the certificate is not allowed for 'TLS Web Server Authentication' (extended key usage)")
    except x509.ExtensionNotFound:
        pass
    try:
        if c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise WebCertError("this is a CA certificate, not a server certificate")
    except x509.ExtensionNotFound:
        pass
    warnings = list(notes)
    findings = cryptopolicy.assess_cert(chain, public=not info["self_signed"])
    warnings += [f for f in findings if f]
    if not info["sans"]:
        warnings.append("the certificate has no Subject Alternative Names; modern browsers reject that")
    # the real test: can OpenSSL serve it under ACR's TLS policy
    with tempfile.TemporaryDirectory() as td:
        cp, kp = Path(td, "c.pem"), Path(td, "k.pem")
        cp.write_bytes(chain)
        kp.write_bytes(key_pem)
        try:
            cryptopolicy.server_context(str(cp), str(kp))
        except (ssl.SSLError, OSError) as e:
            raise WebCertError(f"OpenSSL cannot use this pair under ACR's TLS policy: {e}") from None
    return {"fullchain": chain, "info": info, "warnings": warnings}


# ------------------------------------------------------------------------------------------------- generating
def parse_names(text) -> list[str]:
    """Names and IPs from a comma/space/newline separated string (or list), lower-cased, de-duplicated, validated."""
    raw = text if isinstance(text, (list, tuple)) else str(text or "").replace(",", " ").split()
    out = []
    for n in raw:
        n = n.strip().lower().rstrip(".")
        if not n:
            continue
        try:
            n = str(ipaddress.ip_address(n.strip("[]")))
        except ValueError:
            labels = n.removeprefix("*.").split(".")
            if not all(l and len(l) <= 63 and all(ch.isalnum() or ch in "-_" for ch in l) and not l.startswith("-") for l in labels) or len(n) > 253:
                raise WebCertError(f"'{n}' is not a valid host name or IP address")
        out.append(n)
    out = list(dict.fromkeys(out))
    if not out:
        raise WebCertError("give at least one host name or IP address")
    return out


def _check_level(level: str, exception: str = ""):
    if level not in dict(KEY_CHOICES):
        raise WebCertError("pick one of: " + ", ".join(k for k, _ in KEY_CHOICES))
    try:
        cryptopolicy.check_key_type(level, allow_exception=bool(exception.strip()))
    except ValueError as e:
        raise WebCertError(str(e)) from None


def self_signed(names: list[str], level: str = "ec384", days: int = SELF_SIGNED_DAYS, exception: str = "") -> tuple[bytes, bytes]:
    _check_level(level, exception)
    k = certs.new_key(level)
    cn = next((n for n in names if not _is_ip(n)), names[0])
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn[:64])])
    n = now()
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(n - _dt.timedelta(minutes=5)).not_valid_after(n + _dt.timedelta(days=int(days)))
         .add_extension(x509.SubjectAlternativeName(certs.san_entries(names)), False)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
         .sign(k, certs._HASHES[_levels_hash(level)]()))
    return c.public_bytes(serialization.Encoding.PEM), certs.key_pem(k)


def _levels_hash(level: str) -> str:
    from . import levels
    return levels.get(level).hash or "sha256"


def _is_ip(n: str) -> bool:
    try:
        ipaddress.ip_address(n.strip("[]"))
        return True
    except ValueError:
        return False


def make_csr(names: list[str], level: str = "ec384", exception: str = "") -> tuple[bytes, bytes]:
    """(CSR PEM, key PEM) for an outside CA."""
    _check_level(level, exception)
    k = certs.new_key(level)
    cn = next((n for n in names if not _is_ip(n)), names[0])
    return certs.make_csr(k, cn, names, level=level), certs.key_pem(k)


# ------------------------------------------------------------------------------------------------- server names (prefill)
def local_names(extra_host: str = "") -> dict:
    """Names and IPs this server answers to, for prefilling the forms."""
    host = socket.getfqdn() or socket.gethostname()
    ips = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # no packet is sent: the OS only picks the outgoing interface
            ips.append(s.getsockname()[0])
    except OSError:
        pass
    try:
        ips += [i[4][0] for i in socket.getaddrinfo(host, None, socket.AF_INET)]
    except OSError:
        pass
    ips = [i for i in dict.fromkeys(ips) if not i.startswith("127.")]
    reached = (extra_host or "").split(":")[0].strip("[]").lower()
    return {"hostname": host.lower(), "ips": ips, "reached": reached, "env_public": (os.environ.get("ACR_PUBLIC_HOSTNAME") or "").lower()}


def check_issuer_names(issuer_kind: str, issuer_settings: dict, names: list[str]):
    """Public CAs never sign internal names or IP addresses (CA/B Forum BR); stop before ordering, with a plain message."""
    from .dns_readiness import ca_identifier
    from .inventory import names_scope
    if not ca_identifier(issuer_kind, issuer_settings or {}):
        return
    sc, why = names_scope(names)
    if sc == "internal":
        raise WebCertError(f"This source is a public CA and will not sign internal names: {why}. Use your company CA (AD CS or the internal CA) for internal names or IP addresses, or use a public name.")
    ips = [n for n in names if _is_ip(n)]
    if ips:
        raise WebCertError(f"ACR gets public certificates by DNS proof, which cannot cover an IP address ({', '.join(ips)}). Use a host name.")


# ------------------------------------------------------------------------------------------------- atomic files
def _atomic_write(path: Path, data: bytes, mode: int = 0o600, owner_of: Path | None = None):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
        if owner_of is not None and hasattr(os, "geteuid") and os.geteuid() == 0:
            st = owner_of.stat()
            os.chown(tmp, st.st_uid, st.st_gid)  # root running the CLI must not leave root-owned files the service cannot read
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read(path: Path) -> bytes:
    return path.read_bytes()


def pair_loads(cert: Path, key: Path) -> bool:
    try:
        cryptopolicy.server_context(str(cert), str(key))
        return True
    except (ssl.SSLError, OSError, ValueError):
        return False


_FAULTS_USED: set[str] = set()


def _take_fault(kind: str) -> bool:
    """Testing only: ACR_WEBCERT_FAULT=reload|serve makes the FIRST reload (or the first verify) of this process fail, so the
    automatic rollback can be exercised for real. Unset in production; once used it does nothing more."""
    if (os.environ.get("ACR_WEBCERT_FAULT") or "").strip().lower() == kind and kind not in _FAULTS_USED:
        _FAULTS_USED.add(kind)
        return True
    return False


# ------------------------------------------------------------------------------------------------- the live server
class Live:
    """The running server's side: swap the certificate for new connections, verify, answer reload requests from the CLI."""

    def __init__(self):
        self.attached = False
        self.ctx = None
        self.paths: Paths | None = None
        self.hook = None          # tests: callable(paths) used instead of a real server
        self._stop = threading.Event()

    # -- server side
    def attach(self, ssl_ctx, p: Paths):
        """Call once with the listening SSLContext (uvicorn config.ssl). From now on handshakes use self.ctx."""
        self.paths, self.ctx, self.attached = p, ssl_ctx, True

        def cb(sslobj, _name, _ctx):
            try:
                if self.ctx is not None:
                    sslobj.context = self.ctx
            except Exception as e:  # never break a handshake because of the swap
                print(f"ACR web certificate: could not select the current certificate: {e}")
            return None
        ssl_ctx.sni_callback = cb
        threading.Thread(target=self._watch, daemon=True, name="acr-webcert-watch").start()

    def reload(self):
        if _take_fault("reload"):
            raise WebCertError("injected reload failure (ACR_WEBCERT_FAULT=reload)")
        p = self.paths
        self.ctx = cryptopolicy.server_context(str(p.cert), str(p.key))

    def _watch(self):
        p = self.paths
        while not self._stop.is_set():
            time.sleep(1.0)
            try:
                if not p.req.exists():
                    continue
                req = json.loads(p.req.read_text() or "{}")
                try:
                    p.req.unlink()
                except OSError:
                    pass
                if time.time() - float(req.get("ts", 0)) > REQ_TTL:
                    continue
                res = {"id": req.get("id"), "ok": False}
                try:
                    self.reload()
                    served = serve_sha()
                    res.update(ok=True, served=served, matches=(served == req.get("expect")) if req.get("expect") else None)
                except Exception as e:
                    res["error"] = f"{type(e).__name__}: {e}"[:300]
                _atomic_write(p.res, json.dumps(res).encode(), owner_of=p.dir)
            except Exception as e:
                print(f"ACR web certificate watcher: {type(e).__name__}: {e}")


LIVE = Live()


def serve_sha(timeout: float = 10.0, env=None) -> str:
    """SHA-256 of the leaf this server presents on its own HTTPS port (a real handshake through the same path browsers use)."""
    from .adapters.base import tls_leaf_sha256
    host, port = listen_addr(env)
    end = time.time() + timeout
    last: Exception | None = None
    while time.time() < end:
        try:
            return tls_leaf_sha256(host, port, None, timeout=5)
        except OSError as e:
            last = e
            time.sleep(0.5)
    raise WebCertError(f"could not connect to this server's own HTTPS port {host}:{port}: {last}")


def reload_server(p: Paths, expect_sha: str, wait: float = 25.0) -> dict:
    """Make the running server use the files on disk and report what it now presents.
    {'mode': 'in-process'|'request'|'none', 'served': sha|None}. mode 'none' = no running server answered (files only)."""
    if LIVE.hook:
        return LIVE.hook(p, expect_sha)
    if LIVE.attached:
        LIVE.reload()
        served = serve_sha()
        if _take_fault("serve"):
            served = "0" * 64   # injected: pretend the server still presents something else
        return {"mode": "in-process", "served": served}
    rid = os.urandom(6).hex()
    try:
        p.res.unlink()
    except OSError:
        pass
    _atomic_write(p.req, json.dumps({"id": rid, "expect": expect_sha, "ts": time.time()}).encode(), owner_of=p.dir)
    end = time.time() + wait
    while time.time() < end:
        time.sleep(0.5)
        if p.res.exists():
            try:
                res = json.loads(p.res.read_text())
            except ValueError:
                continue
            if res.get("id") == rid:
                if not res.get("ok"):
                    raise WebCertError(f"the running server could not load the new certificate: {res.get('error', 'unknown error')}")
                return {"mode": "request", "served": res.get("served")}
    try:
        p.req.unlink()
    except OSError:
        pass
    return {"mode": "none", "served": None}


# ------------------------------------------------------------------------------------------------- swap + rollback
def _leaf_sha(path: Path) -> str | None:
    try:
        return describe(path.read_bytes())["sha256"]
    except Exception:
        return None


def _history(svc, entry: dict):
    try:
        cur = json.loads(svc.setting("webcert.history", "[]"))
    except ValueError:
        cur = []
    cur.append(entry)
    svc.db.ex("INSERT INTO settings_kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", ("webcert.history", json.dumps(cur[-HISTORY_KEEP:])))


def history(svc) -> list[dict]:
    try:
        return list(reversed(json.loads(svc.setting("webcert.history", "[]"))))
    except ValueError:
        return []


class _FileLock:
    def __init__(self, p: Paths):
        self.p = p

    def __enter__(self):
        _LOCK.acquire()
        end = time.time() + 30
        while True:
            try:
                os.close(os.open(self.p.lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
                return self
            except FileExistsError:
                try:
                    if time.time() - self.p.lock.stat().st_mtime > 180:
                        self.p.lock.unlink()
                        continue
                except OSError:
                    pass
                if time.time() > end:
                    _LOCK.release()
                    raise WebCertError("another web certificate change is running; try again in a minute")
                time.sleep(0.3)

    def __exit__(self, *a):
        try:
            self.p.lock.unlink()
        except OSError:
            pass
        _LOCK.release()


def apply(svc, fullchain: bytes, key_pem: bytes, *, actor: str, source: str, key_exception: bool = False, note: str = "") -> dict:
    """Validate, swap, reload, verify; roll back on any failure. Raises WebCertError (message says whether it rolled back)."""
    st = manage_status()
    if not st["enabled"]:
        raise WebCertError(st["reason"])
    p: Paths = st["paths"]
    v = validate(fullchain, key_pem, key_exception=key_exception)
    new_sha = v["info"]["sha256"]
    with _FileLock(p):
        old_sha = _leaf_sha(p.cert)
        had_good_old = p.cert.exists() and p.key.exists() and pair_loads(p.cert, p.key)
        if had_good_old:  # keep the previous working pair as .bak (never overwrite a good .bak with a broken pair)
            _atomic_write(p.key_bak, _read(p.key), owner_of=p.dir)
            _atomic_write(p.cert_bak, _read(p.cert), owner_of=p.dir)
        _atomic_write(p.key, key_pem, owner_of=p.dir)
        _atomic_write(p.cert, v["fullchain"], owner_of=p.dir)
        err = None
        r = {"mode": "none", "served": None}
        try:
            r = reload_server(p, new_sha)
        except Exception as e:
            err = f"{type(e).__name__}: {e}"
        served = r.get("served")
        if err is None and r["mode"] != "none" and served != new_sha:
            err = f"the server presents {str(served)[:16]}... instead of the new certificate {new_sha[:16]}..."
        if err:
            rolled = False
            if had_good_old:
                _atomic_write(p.key, _read(p.key_bak), owner_of=p.dir)
                _atomic_write(p.cert, _read(p.cert_bak), owner_of=p.dir)
                try:
                    r2 = reload_server(p, old_sha or "")
                    rolled = r2["mode"] == "none" or r2.get("served") == old_sha
                except Exception:
                    rolled = False
            _history(svc, {"ts": now_iso(), "actor": actor, "action": source, "ok": False, "from": old_sha, "to": new_sha, "rolled_back": rolled,
                           "detail": err[:300]})
            audit.record(svc.db, actor, "webcert.failed", "web-ui", {"source": source, "error": err[:300], "to": new_sha, "rolled_back": rolled})
            raise WebCertError(f"The new certificate did not go live ({err}). "
                               + ("The previous certificate was restored and is being served again." if rolled else
                                  "ROLLBACK DID NOT CONFIRM: check the server and restore fullchain.pem.bak / key.pem.bak (acr web-cert rollback)."))
        note_txt = ("" if r["mode"] != "none" else "No running server answered the reload request, so the files are in place and the new certificate "
                    "will be used the next time the server starts.")
        _history(svc, {"ts": now_iso(), "actor": actor, "action": source, "ok": True, "from": old_sha, "to": new_sha, "rolled_back": False,
                       "detail": note or note_txt, "verified": r["mode"] != "none"})
        audit.record(svc.db, actor, "webcert.applied", "web-ui", {"source": source, "from": old_sha, "to": new_sha, "subject": v["info"]["subject"],
                                                              "not_after": v["info"]["not_after"], "verified": r["mode"] != "none", "reload": r["mode"]})
        if source in ("import", "csr", "selfsign") and autorenew_on(svc):
            # The admin took manual control; a scheduled renewal must not silently replace what they just installed.
            set_autorenew(svc, False, actor=actor)
            v["warnings"] = list(v["warnings"]) + ["Automatic renewal was turned off because you installed this certificate by hand. "
                                                   "Issue from a connected issuer again to switch it back on."]
    return {"ok": True, "info": v["info"], "warnings": v["warnings"], "from": old_sha, "to": new_sha, "verified": r["mode"] != "none",
            "reload": r["mode"], "note": note_txt}


def rollback(svc, *, actor: str) -> dict:
    """Put fullchain.pem.bak / key.pem.bak back and reload."""
    st = manage_status()
    if not st["enabled"]:
        raise WebCertError(st["reason"])
    p: Paths = st["paths"]
    if not (p.cert_bak.exists() and p.key_bak.exists()):
        raise WebCertError("there is no previous certificate (.bak) to go back to")
    if not pair_loads(p.cert_bak, p.key_bak):
        raise WebCertError("the previous certificate pair is damaged and cannot be used")
    with _FileLock(p):
        cur_sha, bak_sha = _leaf_sha(p.cert), _leaf_sha(p.cert_bak)
        if cur_sha and cur_sha == bak_sha:
            raise WebCertError("the previous certificate is the same as the one in use, so there is nothing to go back to")
        cur_c, cur_k = (_read(p.cert), _read(p.key)) if p.cert.exists() and p.key.exists() else (None, None)
        _atomic_write(p.key, _read(p.key_bak), owner_of=p.dir)
        _atomic_write(p.cert, _read(p.cert_bak), owner_of=p.dir)
        r = reload_server(p, bak_sha or "")
        if r["mode"] != "none" and r.get("served") != bak_sha:
            if cur_c and cur_k:
                _atomic_write(p.key, cur_k, owner_of=p.dir)
                _atomic_write(p.cert, cur_c, owner_of=p.dir)
                reload_server(p, cur_sha or "")
            raise WebCertError("the previous certificate did not go live after the reload; the current one was kept")
        if cur_c and cur_k:  # swap: the certificate we just left becomes the new .bak so rollback can be undone
            _atomic_write(p.key_bak, cur_k, owner_of=p.dir)
            _atomic_write(p.cert_bak, cur_c, owner_of=p.dir)
        _history(svc, {"ts": now_iso(), "actor": actor, "action": "rollback", "ok": True, "from": cur_sha, "to": bak_sha, "rolled_back": False,
                       "detail": "previous certificate restored", "verified": r["mode"] != "none"})
        audit.record(svc.db, actor, "webcert.rollback", "web-ui", {"from": cur_sha, "to": bak_sha, "verified": r["mode"] != "none"})
    return {"ok": True, "from": cur_sha, "to": bak_sha, "verified": r["mode"] != "none", "reload": r["mode"]}


def startup_guard(p: Paths | None = None) -> str | None:
    """Before the server binds: if the certificate pair cannot be loaded, put the .bak pair back. Returns a message or None."""
    p = p or paths()
    if not p:
        return None
    if p.cert.exists() and p.key.exists() and pair_loads(p.cert, p.key):
        return None
    if p.cert_bak.exists() and p.key_bak.exists() and pair_loads(p.cert_bak, p.key_bak):
        _atomic_write(p.key, _read(p.key_bak), owner_of=p.dir)
        _atomic_write(p.cert, _read(p.cert_bak), owner_of=p.dir)
        return f"ACR web certificate: the pair in {p.dir} could not be loaded, so the previous pair (.bak) was restored."
    return None


# ------------------------------------------------------------------------------------------------- managed certificate (acr-self target)
def web_binding(env=None) -> dict:
    host, port = listen_addr(env)
    return {"type": "web-ui", "name": "ACR web UI", "verify_host": host, "verify_port": port, "keep": 2, "browser_facing": True}


def ensure_managed(svc, issuer: str, names: list[str], level: str, *, actor: str, exception: str = "", autorenew: bool | None = None,
                   profile: str = "") -> tuple[int, int]:
    """Create or update the managed certificate + built-in 'acr-self' device + target. Returns (cert_id, target_id)."""
    host, port = listen_addr()
    d = svc.db.q("SELECT * FROM devices WHERE name=?", (WEB_DEVICE,), one=True)
    if not d:
        did = svc.db.ex("INSERT INTO devices(name,kind,host,port,settings,verify_tls,created) VALUES(?,?,?,?,?,0,?)",
                        (WEB_DEVICE, WEB_KIND, host, port, "{}", now_iso()))
        audit.record(svc.db, actor, "device.add", WEB_DEVICE, {"kind": WEB_KIND, "host": host})
        svc.db.ex("UPDATE devices SET customer='ACR', device_type='Server' WHERE id=?", (did,))
    else:
        did = d["id"]
        svc.db.ex("UPDATE devices SET host=?, port=? WHERE id=?", (host, port, did))
    iss = svc.db.q("SELECT id FROM issuers WHERE name=? OR id=?", (issuer, issuer), one=True)
    if not iss:
        raise WebCertError(f"no certificate source named {issuer}")
    cn = next((n for n in names if not _is_ip(n)), names[0])
    c = svc.db.q("SELECT * FROM certificates WHERE name=?", (WEB_CERT,), one=True)
    exc = exception.strip() or None
    cryptopolicy.check_key_type(level, allow_exception=bool(exc))
    if not c:
        cid = svc.add_cert(WEB_CERT, issuer, cn, names, level, profile, actor=actor, key_exception=exc)
    else:
        cid = c["id"]
        svc.db.ex("UPDATE certificates SET issuer_id=?, common_name=?, sans=?, key_type=?, key_exception=?, profile=?, enabled=1 WHERE id=?",
                  (iss["id"], cn, json.dumps(names), level, exc, profile, cid))
        audit.record(svc.db, actor, "cert.update", WEB_CERT, {"issuer": issuer, "cn": cn, "sans": names, "key": level})
    svc.db.ex("UPDATE certificates SET customer='ACR' WHERE id=?", (cid,))
    b = web_binding()
    t = svc.db.q("SELECT * FROM targets WHERE cert_id=? AND device_id=?", (cid, did), one=True)
    if not t:
        tid = svc.add_target(WEB_CERT, WEB_DEVICE, b, dry_run=False, actor=actor)
    else:
        tid = t["id"]
        svc.db.ex("UPDATE targets SET binding=?, dry_run=0 WHERE id=?", (json.dumps(b, sort_keys=True), tid))
    if autorenew is not None:
        set_autorenew(svc, autorenew, actor=actor)
    return cid, tid


def managed(svc) -> dict | None:
    c = svc.db.q("SELECT c.*, i.name issuer_name, i.kind issuer_kind FROM certificates c JOIN issuers i ON i.id=c.issuer_id WHERE c.name=?", (WEB_CERT,), one=True)
    if not c:
        return None
    t = svc.db.q("SELECT t.* FROM targets t JOIN devices d ON d.id=t.device_id WHERE t.cert_id=? AND d.name=?", (c["id"], WEB_DEVICE), one=True)
    v = svc.latest_version(c["id"])
    return {"cert": c, "target": t, "version": v, "autorenew": autorenew_on(svc)}


def autorenew_on(svc) -> bool:
    return svc.setting("webcert.autorenew", "off") == "on"


def set_autorenew(svc, on: bool, *, actor: str):
    svc.db.ex("INSERT INTO settings_kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", ("webcert.autorenew", "on" if on else "off"))
    t = svc.db.q("SELECT t.id FROM targets t JOIN certificates c ON c.id=t.cert_id WHERE c.name=?", (WEB_CERT,), one=True)
    if t:
        svc.db.ex("UPDATE targets SET enabled=? WHERE id=?", (1 if on else 0, t["id"]))
    audit.record(svc.db, actor, "webcert.autorenew", "web-ui", {"enabled": on})


def issue_and_apply(svc, *, actor: str, log=print) -> dict:
    """Get a new version from the managed certificate's issuer and put it on the web UI now (explicit admin action)."""
    m = managed(svc)
    if not m:
        raise WebCertError("no managed web certificate is set up yet")
    vid = svc.issue(m["cert"]["id"], actor)
    if not vid:
        raise WebCertError("the certificate source did not return a certificate yet (it may be waiting for approval); try again later")
    tok = CALLER.set((actor, "issue"))
    try:
        r = svc.deploy(m["target"]["id"], dry_run=False, actor=actor)
    finally:
        CALLER.reset(tok)
    if r["status"] != "ok":
        raise WebCertError(r.get("error") or "the new certificate could not be installed")
    return {"ok": True, "version": vid, "steps": r["steps"]}


# ------------------------------------------------------------------------------------------------- CSR flow (outside CA)
def csr_create(svc, names: list[str], level: str, *, actor: str, exception: str = "") -> str:
    csr, key = make_csr(names, level, exception)
    svc.db.ex("INSERT INTO settings_kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
              ("webcert.csr", json.dumps({"csr": csr.decode(), "key": svc.vault.seal(key), "names": names, "level": level, "created": now_iso(),
                                          "exception": exception.strip()})))
    audit.record(svc.db, actor, "webcert.csr", "web-ui", {"names": names, "key": level})
    return csr.decode()


def csr_pending(svc) -> dict | None:
    r = svc.db.q("SELECT v FROM settings_kv WHERE k='webcert.csr'", one=True)
    if not r:
        return None
    d = json.loads(r["v"])
    return {k: d[k] for k in ("csr", "names", "level", "created")}


def csr_finish(svc, signed_pem: bytes, *, actor: str) -> dict:
    r = svc.db.q("SELECT v FROM settings_kv WHERE k='webcert.csr'", one=True)
    if not r:
        raise WebCertError("no certificate request is waiting; create one first")
    d = json.loads(r["v"])
    key = svc.vault.open(d["key"])
    try:
        res = apply(svc, signed_pem, key, actor=actor, source="csr", key_exception=bool(d.get("exception")))
    except WebCertError:
        raise
    svc.db.ex("DELETE FROM settings_kv WHERE k='webcert.csr'")
    return res


def csr_cancel(svc, *, actor: str):
    svc.db.ex("DELETE FROM settings_kv WHERE k='webcert.csr'")
    audit.record(svc.db, actor, "webcert.csr_cancel", "web-ui", {})


# ------------------------------------------------------------------------------------------------- dashboard nudge
def nudge(svc) -> dict | None:
    """Banner data while the web UI still serves the install-time self-signed certificate and a way to replace it exists."""
    st = manage_status()
    if not st["enabled"] or svc.setting("webcert.banner", "show") == "dismissed":
        return None
    try:
        cur = current(st["paths"])
    except Exception:
        return None
    if not cur or not cur["self_signed"]:
        return None
    has_issuer = bool(svc.db.q("SELECT 1 FROM issuers WHERE enabled=1 LIMIT 1", one=True)) or bool(svc.db.q("SELECT 1 FROM dns_accounts WHERE enabled=1 LIMIT 1", one=True))
    if not has_issuer:
        return None
    return {"subject": cur["subject"], "days_left": cur["days_left"]}


def dismiss_nudge(svc, *, actor: str):
    svc.db.ex("INSERT INTO settings_kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", ("webcert.banner", "dismissed"))
    audit.record(svc.db, actor, "webcert.banner_dismissed", "web-ui", {})
