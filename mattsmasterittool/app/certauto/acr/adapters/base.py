"""Device adapter contract.

Every adapter does the same five things, so the deploy engine can treat devices alike:
  preflight()            read-only login + identity (hostname/model/version)
  install(bundle)        import the new certificate + key under a NEW versioned object name
  installed_ok(bundle)   read the object back and confirm it is this exact certificate (proof the import landed)
  bind(name, binding)    point a service/profile at the new object; returns what it pointed at before
  commit(note)           activate staged changes, if the platform has a candidate config
  remove(name)           delete an old object (only ever objects ACR created: names start with the prefix)
Rollback is bind(previous) + commit. Nothing is overwritten in place, so the old certificate stays on
the device until the new one is verified.
"""
import hashlib
import socket
import ssl
from dataclasses import dataclass, field


class AdapterError(Exception):
    pass


@dataclass
class Capability:
    kind: str
    label: str
    status: str            # live-verified | docs-only | simulated | inferred (theory, never run)
    bindings: list[str]    # binding types the adapter understands
    limitations: list[str] = field(default_factory=list)
    creds: list[str] = field(default_factory=list)      # credential fields the UI asks for


def tls_leaf_info(host: str, port: int, server_name: str | None = None, timeout=15) -> dict:
    """SHA-256 of the presented leaf, plus serial and subject (for management-cert read-back)."""
    from cryptography import x509
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as s:
        with ctx.wrap_socket(s, server_hostname=server_name or host) as t:
            der = t.getpeercert(binary_form=True)
    cert = x509.load_der_x509_certificate(der)
    nb = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after
    return {"sha256": hashlib.sha256(der).hexdigest(), "serial": format(cert.serial_number, "x"),
            "subject": cert.subject.rfc4514_string(), "not_after": nb.isoformat()}


def tls_leaf_sha256(host: str, port: int, server_name: str | None = None, timeout=15) -> str:
    return tls_leaf_info(host, port, server_name, timeout)["sha256"]


class Adapter:
    cap: Capability
    prefix = "acr"

    def __init__(self, host, port=None, creds=None, settings=None, verify_tls=False, log=print):
        self.host, self.port = host, port
        self.creds, self.settings = creds or {}, settings or {}
        self.verify_tls, self.log = verify_tls, log

    # --- contract -------------------------------------------------------------------------------
    def preflight(self) -> dict:
        raise NotImplementedError

    def install(self, bundle) -> None:
        raise NotImplementedError

    def installed_ok(self, bundle) -> bool:
        raise NotImplementedError

    def bind(self, name: str, binding: dict) -> str | None:
        raise AdapterError(f"{self.cap.label}: binding {binding.get('type')!r} is not supported")

    def commit(self, note: str = "") -> None:
        return None

    def remove(self, name: str) -> None:
        raise NotImplementedError

    def plan(self, bundle, binding: dict) -> list[str]:
        steps = [f"log in to {self.host} and read identity",
                 f"import certificate + key as '{bundle.name}' (leaf sha256 {bundle.sha256[:16]}...)",
                 f"read '{bundle.name}' back and compare fingerprint"]
        if binding.get("type"):
            steps.append(f"bind '{bundle.name}' to {binding.get('type')} {binding.get('name', '')}".rstrip())
            steps.append("commit/activate")
            if binding.get("verify_port"):
                steps.append(f"TLS handshake to {binding.get('verify_host', self.host)}:{binding['verify_port']} must present the new leaf")
            steps.append("on any failure: rebind previous certificate and commit")
        steps.append("keep the previous ACR object for rollback; delete older ACR objects")
        return steps

    # --- shared helpers ---------------------------------------------------------------------------
    def bound_ok(self, bundle, binding) -> bool | None:
        eps = binding.get("verify_endpoints")
        if eps:  # several listeners (VIPs / SNI names) that must all present the new leaf
            res = [tls_leaf_sha256(e.get("host", self.host), int(e["port"]), e.get("sni")) == bundle.sha256 for e in eps]
            self.log(f"verify: {sum(res)}/{len(res)} endpoints present the new leaf")
            return all(res)
        port = binding.get("verify_port")
        if not port:
            return None
        got = tls_leaf_sha256(binding.get("verify_host", self.host), int(port), binding.get("sni"))
        return got == bundle.sha256

    def guard_name(self, name: str):
        if not name.startswith(self.prefix + "-"):
            raise AdapterError(f"refusing to touch '{name}': ACR only removes objects it created ({self.prefix}-*)")


def pem_row(name: str, pem: bytes | str, **extra) -> dict:
    """Inventory row from a PEM certificate (subject, issuer, dates, fingerprint)."""
    from ..certs import info
    try:
        ci = info(pem)
    except Exception:
        return {"name": name, "error": "unparsable certificate", **extra}
    from cryptography import x509 as _x
    from ..certs import split_pem_chain
    leaf = split_pem_chain(pem)[0]
    c = _x.load_pem_x509_certificate(leaf)
    k = c.public_key()
    kdesc = f"RSA-{k.key_size}" if hasattr(k, "key_size") and not hasattr(k, "curve") else (f"EC {k.curve.name}" if hasattr(k, "curve") else type(k).__name__)
    return {"name": name, "subject": ci.subject, "issuer": ci.issuer, "sans": ci.sans,
            "not_before": ci.not_before.isoformat(), "not_after": ci.not_after.isoformat(),
            "sha256": ci.sha256, "serial": ci.serial, "key": kdesc, "sig": getattr(c.signature_hash_algorithm, "name", ""),
            "pem": leaf.decode(), **extra}
