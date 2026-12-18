"""Vendored ACR 1.0.2 live-verified Kubernetes TLS Secret adapter (cert-manager compatible)."""
import base64

import httpx

from ..cryptopolicy import client_context
from .base import Adapter, AdapterError, Capability, tls_leaf_sha256


class KubernetesSecret(Adapter):
    """Kubernetes API: writes a kubernetes.io/tls Secret (tls.crt = full chain, tls.key, ca.crt) that Ingress,
    Gateway API and most controllers read. It uses the same shape cert-manager writes, so a Secret can move between
    ACR/MMIT and cert-manager.

    API TLS: with a ca_pem credential (or setting) the API server is verified against that cluster CA only;
    verify_tls=true without ca_pem uses the system store; neither means unverified (lab only).
    Update: GET the live Secret and PUT it back with only data and acr.io/* annotations changed, so labels,
    other annotations, ownerReferences and finalizers survive. Rollback in the same run restores the previous
    data and annotations; a Secret created in this run (none existed) is deleted again on rollback.
    Verify: with tls_port (setting) or verify_port (binding) the served leaf on tls_host/verify_host (default: the
    API host) is compared; without one, the Secret is read back and its tls.crt leaf compared instead."""

    cap = Capability(
        kind="kubernetes",
        label="Kubernetes TLS Secret (cert-manager compatible)",
        status="live-verified",
        bindings=["secret"],
        creds=["token", "ca_pem"],
        limitations=[
            "Use a ServiceAccount token with a namespaced Role: create on secrets, plus get/update/delete limited (resourceNames) to the TLS Secret. delete is only used to undo a Secret created by this run.",
            "Give the cluster CA as the ca_pem credential so the API server certificate is verified.",
            "Set tls_port (and sni) so deploy checks the certificate the workload actually serves. Without it, only the Secret contents are read back.",
            "Controllers reload Secrets themselves (ingress-nginx within seconds). Pods that mount the Secret as a volume see the change after the kubelet sync period (often 60-90 s); raise the binding verify_wait if needed.",
            "Manual rollback after the run has ended is not possible (previous private key is not kept outside the run): redeploy the earlier version instead.",
            "Live-verified 2026-12-12 on a single-node k3s v1.37.3+k3s1 lab cluster (Traefik off, nginx workload mounting the Secret, namespaced ServiceAccount Role, cluster CA as ca_pem): 31/31 checks incl. strict API TLS, RSA-3072 update, ECDSA P-384 renew, update-rollback, first-create rollback, metadata preservation, and negative RBAC (403 on other Secrets/namespaces/pods). Not exercised: managed Kubernetes (EKS/AKS/GKE), ingress-nginx or Gateway API reloading by themselves, cert-manager coexistence, multi-node clusters and NetworkPolicy.",
            "Docs: https://kubernetes.io/docs/concepts/configuration/secret/#tls-secrets",
            "Docs: https://kubernetes.io/docs/reference/kubernetes-api/config-and-storage-resources/secret-v1/",
            "Docs: https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources",
            "Docs: https://cert-manager.io/docs/usage/certificate/#target-secret",
        ],
    )
    ACR_ANN = ("acr.io/version", "acr.io/sha256")

    def _base_url(self):
        return self.settings.get("api_server") or f"https://{self.host}:{self.port or 6443}"

    def _headers(self):
        return {"Authorization": f"Bearer {self.creds.get('token', '')}"}

    def _c(self):
        if not hasattr(self, "_cl"):
            if self.settings.get("_transport"):
                kw = {"transport": self.settings["_transport"]}
            else:
                ca = self.creds.get("ca_pem") or self.settings.get("ca_pem")
                kw = {"verify": client_context(self.verify_tls, cadata=ca.strip() + "\n" if ca else None)}
            self._cl = httpx.Client(base_url=self._base_url(), timeout=90, headers=self._headers(), **kw)
        return self._cl

    def _req(self, method, path, ok=(200, 201, 202, 204), what="", **kw):
        r = self._c().request(method, path, **kw)
        if r.status_code not in ok:
            raise AdapterError(f"{self.cap.kind}: {what or method + ' ' + path} -> HTTP {r.status_code} {r.text[:200]}")
        return r

    def _url(self, name=None):
        ns = self.settings.get("namespace", "default")
        return f"/api/v1/namespaces/{ns}/secrets" + (f"/{name}" if name else "")

    def _sec(self, binding):
        return binding.get("secret") or self.settings.get("secret", "acr-tls")

    def preflight(self):
        return {"version": self._req("GET", "/version").json().get("gitVersion", "")}

    def install(self, bundle):
        self._staged = bundle

    def installed_ok(self, bundle):
        return getattr(self, "_staged", None) is bundle

    def bind(self, name, binding):
        b = self._staged
        sec = self._sec(binding)
        cur = self._req("GET", self._url(sec), ok=(200, 404), what="get secret")
        e = lambda x: base64.b64encode(x).decode()  # noqa: E731
        data = {"tls.crt": e(b.fullchain_pem()), "tls.key": e(b.key_pem), "ca.crt": e(b.chain_pem or b"")}
        ann = {"acr.io/version": name, "acr.io/sha256": b.sha256}
        if cur.status_code == 200:
            obj = cur.json()
            if obj.get("type", "Opaque") != "kubernetes.io/tls":
                raise AdapterError(f"kubernetes: secret {sec} has type {obj.get('type')!r}, not kubernetes.io/tls (type cannot be changed in place)")
            md = obj.setdefault("metadata", {})
            old_ann = md.get("annotations") or {}
            self._prev = {"data": dict(obj.get("data") or {}), "ann": {k: old_ann.get(k) for k in self.ACR_ANN}}
            md.pop("managedFields", None)
            md["annotations"] = {**old_ann, **ann}
            obj["data"] = {**(obj.get("data") or {}), **data}
            self._req("PUT", self._url(sec), json=obj, what="update secret")
            prev_sha = (old_ann.get("acr.io/sha256") or "")[:16]
            return f"secret-data:{prev_sha}" if prev_sha else "secret-data"
        body = {
            "apiVersion": "v1",
            "kind": "Secret",
            "type": "kubernetes.io/tls",
            "metadata": {"name": sec, "annotations": ann, "labels": {"app.kubernetes.io/managed-by": "acr"}},
            "data": data,
        }
        self._req("POST", self._url(), json=body, what="create secret")
        return f"secret-created:{b.sha256}"

    def rollback(self, prev, binding):
        sec = self._sec(binding)
        if prev and prev.startswith("secret-created:"):
            want = prev.split(":", 1)[1]
            cur = self._req("GET", self._url(sec), ok=(200, 404), what="get secret")
            if cur.status_code == 404:
                return
            have = ((cur.json().get("metadata") or {}).get("annotations") or {}).get("acr.io/sha256")
            if have != want:
                raise AdapterError(f"kubernetes: not deleting secret {sec}: it changed since creation (sha256 {str(have)[:16]})")
            self._req("DELETE", self._url(sec), ok=(200, 202, 404), what="delete created secret")
            self.log(f"kubernetes: rollback deleted secret {sec} (created by this run)")
            return
        if prev and prev.startswith("secret-data"):
            p = getattr(self, "_prev", None)
            if not p:
                raise AdapterError("kubernetes: previous Secret data is only kept during the deploy run; redeploy the earlier version to roll back")
            obj = self._req("GET", self._url(sec), what="get secret").json()
            md = obj.setdefault("metadata", {})
            md.pop("managedFields", None)
            ann = dict(md.get("annotations") or {})
            for k, v in p["ann"].items():
                if v is None:
                    ann.pop(k, None)
                else:
                    ann[k] = v
            md["annotations"] = ann
            obj["data"] = p["data"]
            self._req("PUT", self._url(sec), json=obj, what="restore secret")
            self.log(f"kubernetes: rollback restored previous data in secret {sec}")

    def bound_ok(self, bundle, binding):
        port = binding.get("verify_port") or self.settings.get("tls_port")
        if port:
            host = binding.get("verify_host") or self.settings.get("tls_host") or self.host
            return tls_leaf_sha256(host, int(port), binding.get("sni") or self.settings.get("sni")) == bundle.sha256
        obj = self._req("GET", self._url(self._sec(binding)), what="read back secret").json()
        crt = base64.b64decode((obj.get("data") or {}).get("tls.crt", ""))
        self.log("kubernetes: no tls_port/verify_port; verified the Secret contents, not the served certificate")
        if not crt:
            return False
        from ..certs import info, split_pem_chain
        return info(split_pem_chain(crt)[0]).sha256 == bundle.sha256

    def remove(self, name):
        return None
