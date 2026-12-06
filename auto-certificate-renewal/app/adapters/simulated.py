"""In-memory device for tests, demos and dry runs. Behaves like a candidate-config device."""
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .base import Adapter, AdapterError, Capability, pem_row

STORES: dict[str, dict] = {}


class Simulated(Adapter):
    cap = Capability(kind="simulated", label="Simulated device", status="simulated", bindings=["service"],
                     creds=[], limitations=["Test double: keeps certificates in memory only."])

    @property
    def st(self):
        return STORES.setdefault(self.host, {"objects": {}, "bound": {}, "candidate": {}, "commits": 0})

    def preflight(self):
        if self.settings.get("fail") == "preflight":
            raise AdapterError("simulated preflight failure")
        return {"hostname": self.host, "version": "sim-1.0"}

    def install(self, bundle):
        self.st["objects"][bundle.name] = bundle.cert_pem

    def device_csr(self, name, cn, names, key_type):
        """Test double for device-side key generation: the key is kept in the simulated device only."""
        from .. import certs
        k = certs.new_key(key_type)
        self.st.setdefault("keys", {})[name] = k
        return certs.make_csr(k, cn, names, level=key_type)

    def install_signed(self, bundle):
        if bundle.name not in self.st.get("keys", {}):
            raise AdapterError("no device key for " + bundle.name)
        self.st["objects"][bundle.name] = bundle.cert_pem

    def installed_ok(self, bundle):
        pem = self.st["objects"].get(bundle.name)
        return bool(pem) and x509.load_pem_x509_certificate(pem).fingerprint(hashes.SHA256()).hex() == bundle.sha256

    def bind(self, name, binding):
        svc = binding.get("name", "default")
        prev = self.st["candidate"].get(svc, self.st["bound"].get(svc))
        self.st["candidate"][svc] = name
        return prev

    def commit(self, note=""):
        self.st["bound"].update(self.st["candidate"])
        self.st["candidate"].clear()
        self.st["commits"] += 1

    def bound_ok(self, bundle, binding):
        if self.settings.get("fail") == "verify":
            return False
        return self.st["bound"].get(binding.get("name", "default")) == bundle.name

    def remove(self, name):
        self.guard_name(name)
        if name in self.st["bound"].values():
            raise AdapterError(f"{name} is in use")
        self.st["objects"].pop(name, None)

    def inventory(self):
        used = {}
        for k, v in self.st["bound"].items():
            used.setdefault(v, []).append(k)
        return [pem_row(n, p, has_key=True, used_by=used.get(n, [])) for n, p in self.st["objects"].items()]
