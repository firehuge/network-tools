"""ACR's own web UI certificate as a built-in target ('acr-self'): the normal scheduler renews it and it shows up in
reports, monitoring and alerts like any other certificate. Runs inside ACR itself, so no credentials and no network hop.

install  -> stage the version under <tls dir>/objects/<name>/ (validated, 0600)
bind     -> webcert.apply: atomic swap with .bak, reload, verify the served leaf; any failure restores the old pair and raises
rollback -> put the .bak pair back and reload
"""
import json
import shutil

from .. import webcert
from .base import Adapter, AdapterError, Capability, tls_leaf_sha256


class AcrSelf(Adapter):
    cap = Capability(
        kind=webcert.WEB_KIND, label="ACR web UI (this server)", status="live-verified", bindings=["web-ui"], creds=[],
        limitations=["Only the certificate on ACR's own HTTPS listener; a container behind a reverse proxy has nothing to swap (turned off there).",
                     "New connections get the new certificate at once; browsers keep an open connection on the old one until they reconnect.",
                     "The previous pair stays as fullchain.pem.bak / key.pem.bak; a failed swap is rolled back automatically."])
    prefix = "acr"

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.svc = None  # set by Service.adapter(); used for history + audit when swapping

    def _paths(self):
        st = webcert.manage_status()
        if not st["enabled"]:
            raise AdapterError("ACR cannot manage its own web certificate here: " + st["reason"])
        return st["paths"]

    def preflight(self) -> dict:
        p = self._paths()
        cur = webcert.current(p) or {}
        return {"hostname": cur.get("subject", ""), "model": "ACR web UI", "version": "", "serving_sha256": cur.get("sha256", ""), "tls_dir": str(p.dir)}

    def install(self, bundle) -> None:
        p = self._paths()
        self.guard_name(bundle.name)
        v = webcert.validate(bundle.fullchain_pem(), bundle.key_pem, key_exception=True)  # policy exceptions are the cert's own, checked at issue time
        d = p.objects / bundle.name
        d.mkdir(parents=True, exist_ok=True)
        webcert._atomic_write(d / "key.pem", bundle.key_pem, owner_of=p.dir)
        webcert._atomic_write(d / "fullchain.pem", v["fullchain"], owner_of=p.dir)
        self.log(f"staged {bundle.name} ({v['info']['key']}, expires {v['info']['not_after'][:10]})")

    def installed_ok(self, bundle) -> bool:
        p = self._paths()
        f = p.objects / bundle.name / "fullchain.pem"
        try:
            return webcert.describe(f.read_bytes())["sha256"] == bundle.sha256 and (p.objects / bundle.name / "key.pem").exists()
        except Exception:
            return False

    def bind(self, name: str, binding: dict) -> str | None:
        p = self._paths()
        self.guard_name(name)
        d = p.objects / name
        if not self.svc:
            raise AdapterError("internal: ACR service handle missing for the web certificate swap")
        prev = webcert._leaf_sha(p.cert)
        try:
            r = webcert.apply(self.svc, (d / "fullchain.pem").read_bytes(), (d / "key.pem").read_bytes(), actor=webcert.CALLER.get()[0], source=webcert.CALLER.get()[1], key_exception=True)
        except webcert.WebCertError as e:
            raise AdapterError(str(e)) from None
        self.log(f"web UI now presents {r['to'][:16]}... (reload: {r['reload']}, verified: {r['verified']})")
        return f"bak:{(prev or '')[:16]}"

    def rollback(self, prev, binding) -> None:
        try:
            webcert.rollback(self.svc, actor=webcert.CALLER.get()[0])
        except webcert.WebCertError as e:
            raise AdapterError(str(e)) from None

    def bound_ok(self, bundle, binding) -> bool | None:
        host, port = binding.get("verify_host") or webcert.listen_addr()[0], int(binding.get("verify_port") or webcert.listen_addr()[1])
        if webcert.manage_status()["paths"] is None:
            return None
        try:
            return tls_leaf_sha256(host, port) == bundle.sha256
        except OSError:
            return False

    def remove(self, name: str) -> None:
        p = self._paths()
        self.guard_name(name)
        shutil.rmtree(p.objects / name, ignore_errors=True)

    def plan(self, bundle, binding) -> list[str]:
        return ["validate the key, chain and dates",
                f"import {bundle.name} (leaf sha256 {bundle.sha256[:16]}...): stage it next to the web UI certificate",
                "copy the current pair to fullchain.pem.bak / key.pem.bak, then swap the files atomically (mode 0600)",
                "reload the server for new connections (no restart), connect to its own HTTPS port and compare the served leaf",
                "if the leaf is not the new one: rebind previous certificate (restore the .bak pair), reload and check again"]

    def inventory(self) -> list[dict]:
        from .base import pem_row
        p = self._paths()
        return [pem_row("web-ui", p.cert.read_bytes(), service="ACR web UI")] if p.cert.exists() else []
