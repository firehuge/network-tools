#!/usr/bin/env python3
"""MMIT Container & Kubernetes Agent (Node DaemonSet + Pod/Task Sidecar).

Monitor-only by default: zero exec, zero container restart/kill, outbound HTTPS (TCP 443) only.
Runs as non-root UID 65532 with readOnlyRootFilesystem=true and capabilities dropped (ALL).
Requires only Python 3.10+ standard library (zero external packages).

Environment variables:
  MMIT_URL              Base HTTPS URL of MMIT server (e.g. https://mmit.example.com)
  MMIT_AGENT_TOKEN      Per-agent token issued during enrollment (sent as X-Agent-Token)
  MMIT_AGENT_MODE       "node" (DaemonSet / Docker / Podman host) or "sidecar" (Fargate / ECS / restricted K8s)
  MMIT_RUNTIME          Optional override: docker | podman | containerd | k8s | ecs
  MMIT_CLUSTER_NAME     Cluster or host group identifier
  MMIT_DOCKER_SOCKET    Read-only Docker/Podman unix socket path (default /var/run/docker.sock)
  MMIT_CA_BUNDLE        Optional custom CA bundle PEM path for internal PKI
  MMIT_TLS_PROBES       Comma-separated loopback host:port list for sidecar TLS cert probes (e.g. 127.0.0.1:8443)
  MMIT_HEALTH_PROBES    Comma-separated loopback URLs/targets (e.g. http://127.0.0.1:8080/healthz,tcp://127.0.0.1:5432)
  MMIT_INTERVAL_SECONDS Check-in interval in seconds (default 300, minimum 30)
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import http.client
import json
import logging
import os
import re
import socket
import ssl
import sys
import time
from typing import Any
from urllib.parse import urlparse

logging.basicConfig(
    level=os.environ.get("MMIT_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] mmit-container-agent: %(message)s",
)
log = logging.getLogger("mmit.container_agent")

SECRET_ENV_KEY_RE = re.compile(
    r"(?:^|_)(?:KEY|TOKEN|SECRET|PASS|PASSWD|PASSWORD|PWD|CREDENTIAL|CREDENTIALS|AUTH|"
    r"PRIVATE|APIKEY|API_KEY|ACCESS_KEY|SECRET_KEY|SESSION_TOKEN|BEARER|COOKIE|JWT|"
    r"CONNECTION_STRING|CONN_STR|DATABASE_URL|DB_URL|DSN|PEM|CERT_KEY|TLS_KEY|SSH_KEY|"
    r"SIGNING|ENCRYPTION|MASTER_KEY|WEBHOOK_SECRET|CLIENT_SECRET)(?:$|_)",
    re.I,
)
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def scrub_env_keys(env_items: Any) -> tuple[list[str], int]:
    """Return (safe_non_secret_key_names, scrubbed_count). Never returns or logs env values."""
    keys: list[str] = []
    if isinstance(env_items, dict):
        keys = [str(k) for k in env_items.keys()]
    elif isinstance(env_items, (list, tuple, set)):
        for item in env_items:
            s = str(item or "").strip()
            if "=" in s:
                s = s.split("=", 1)[0].strip()
            if s:
                keys.append(s)
    safe: set[str] = set()
    scrubbed = 0
    for k in keys:
        clean = re.sub(r"[^A-Za-z0-9_.-]", "", k.strip())[:128]
        if not clean:
            continue
        if SECRET_ENV_KEY_RE.search(clean):
            scrubbed += 1
        else:
            safe.add(clean)
    return sorted(safe), scrubbed


class UnixHTTPConnection(http.client.HTTPConnection):
    """Read-only HTTP client over a local Unix domain socket (Docker/Podman API)."""

    def __init__(self, socket_path: str, timeout: float = 10.0):
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def _unix_get_json(socket_path: str, path: str) -> Any:
    """Perform a strictly read-only GET request over the container runtime socket."""
    conn = UnixHTTPConnection(socket_path, timeout=10.0)
    try:
        conn.request("GET", path, headers={"Host": "localhost", "Accept": "application/json"})
        resp = conn.getresponse()
        body = resp.read(4 * 1024 * 1024)
        if resp.status >= 400:
            raise RuntimeError(f"Runtime socket GET {path} failed with HTTP {resp.status}")
        return json.loads(body.decode("utf-8"))
    finally:
        conn.close()


def collect_docker_node(socket_path: str) -> list[dict[str, Any]]:
    """Collect read-only container inventory from Docker/Podman socket."""
    containers = _unix_get_json(socket_path, "/containers/json?all=1")
    workloads: list[dict[str, Any]] = []
    for item in containers if isinstance(containers, list) else []:
        cid = str(item.get("Id") or "")
        if not cid:
            continue
        detail: dict[str, Any] = {}
        try:
            detail = _unix_get_json(socket_path, f"/containers/{cid}/json")
        except Exception as exc:
            log.debug("Could not inspect container %s: %s", cid[:12], exc)

        names = item.get("Names") or []
        cname = str(names[0] if names else cid[:12]).lstrip("/")
        cfg = detail.get("Config") or {}
        hcfg = detail.get("HostConfig") or {}
        state_obj = detail.get("State") or {}
        labels = cfg.get("Labels") or item.get("Labels") or {}

        user_spec = str(cfg.get("User") or "").strip()
        run_as_user = None
        run_as_non_root = None
        if user_spec:
            uid_part = user_spec.split(":", 1)[0]
            if uid_part.isdigit():
                run_as_user = int(uid_part)
                run_as_non_root = run_as_user != 0
            elif uid_part.lower() == "root":
                run_as_user = 0
                run_as_non_root = False
            else:
                run_as_non_root = True
        else:
            run_as_user = 0
            run_as_non_root = False

        sec_opts = [str(x) for x in (hcfg.get("SecurityOpt") or [])]
        no_new_privs = any("no-new-privileges" in x.lower() for x in sec_opts)
        ports: list[dict[str, Any]] = []
        for p in item.get("Ports") or []:
            if isinstance(p, dict) and p.get("PrivatePort"):
                ports.append({
                    "port": int(p["PrivatePort"]),
                    "host_port": int(p.get("PublicPort") or 0),
                    "proto": str(p.get("Type") or "tcp").lower(),
                    "bind": str(p.get("IP") or ""),
                })

        net_mode = str(hcfg.get("NetworkMode") or "")
        net_settings = detail.get("NetworkSettings") or {}
        pod_ip = str(net_settings.get("IPAddress") or "")
        if not pod_ip and isinstance(net_settings.get("Networks"), dict):
            for net in net_settings["Networks"].values():
                if isinstance(net, dict) and net.get("IPAddress"):
                    pod_ip = str(net["IPAddress"])
                    break

        safe_env_keys, _ = scrub_env_keys(cfg.get("Env") or [])
        image = str(item.get("Image") or cfg.get("Image") or "")
        image_id = str(item.get("ImageID") or detail.get("Image") or "")
        digest = image_id if image_id.startswith("sha256:") else ""

        workloads.append({
            "namespace": str(labels.get("io.kubernetes.pod.namespace") or labels.get("com.docker.compose.project") or "default"),
            "pod_name": str(labels.get("io.kubernetes.pod.name") or ""),
            "container_name": cname,
            "image": image,
            "image_digest": digest,
            "state": str(item.get("State") or state_obj.get("Status") or "unknown").lower(),
            "restart_count": int(detail.get("RestartCount") or 0),
            "pod_ip": pod_ip,
            "network_mode": net_mode,
            "exposed_ports": ports,
            "security_flags": {
                "privileged": bool(hcfg.get("Privileged", False)),
                "runAsNonRoot": run_as_non_root,
                "runAsUser": run_as_user,
                "readOnlyRootFilesystem": bool(hcfg.get("ReadonlyRootfs", False)),
                "allowPrivilegeEscalation": not no_new_privs,
                "hostNetwork": net_mode.lower() == "host",
                "hostPID": str(hcfg.get("PidMode") or "").lower() == "host",
                "hostIPC": str(hcfg.get("IpcMode") or "").lower() == "host",
                "droppedCaps": list(hcfg.get("CapDrop") or []),
                "addedCaps": list(hcfg.get("CapAdd") or []),
            },
            "env_keys": safe_env_keys,
        })
    return workloads


def collect_k8s_node() -> list[dict[str, Any]]:
    """Collect read-only Pod/Container inventory from the in-cluster Kubernetes API (GET /api/v1/pods)."""
    sa_dir = "/var/run/secrets/kubernetes.io/serviceaccount"
    token_path = os.path.join(sa_dir, "token")
    ca_path = os.path.join(sa_dir, "ca.crt")
    host = os.environ.get("KUBERNETES_SERVICE_HOST", "")
    port = int(os.environ.get("KUBERNETES_SERVICE_PORT", "443"))
    if not (host and os.path.exists(token_path)):
        raise RuntimeError("In-cluster Kubernetes ServiceAccount credentials not found")

    with open(token_path, "r", encoding="utf-8") as fh:
        token = fh.read().strip()

    ctx = ssl.create_default_context(cafile=ca_path if os.path.exists(ca_path) else None)
    node_name = os.environ.get("MMIT_NODE_NAME", "").strip()
    path = "/api/v1/pods"
    if node_name:
        path += f"?fieldSelector=spec.nodeName%3D{node_name}"

    conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=15.0)
    try:
        conn.request("GET", path, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})
        resp = conn.getresponse()
        body = resp.read(8 * 1024 * 1024)
        if resp.status >= 400:
            raise RuntimeError(f"K8s API GET {path} returned HTTP {resp.status}")
        data = json.loads(body.decode("utf-8"))
    finally:
        conn.close()

    workloads: list[dict[str, Any]] = []
    for pod in data.get("items") or []:
        meta = pod.get("metadata") or {}
        spec = pod.get("spec") or {}
        status = pod.get("status") or {}
        pod_sc = spec.get("securityContext") or {}
        statuses = {cs.get("name"): cs for cs in (status.get("containerStatuses") or []) if isinstance(cs, dict)}

        for c in spec.get("containers") or []:
            cname = str(c.get("name") or "")
            cs = statuses.get(cname) or {}
            sc = c.get("securityContext") or {}
            caps = sc.get("capabilities") or {}
            state_map = cs.get("state") or {}
            c_state = "running" if "running" in state_map else ("waiting" if "waiting" in state_map else ("terminated" if "terminated" in state_map else str(status.get("phase") or "unknown").lower()))

            image_id = str(cs.get("imageID") or "")
            digest = ""
            if "@sha256:" in image_id:
                digest = "sha256:" + image_id.split("@sha256:", 1)[1][:64]
            elif image_id.startswith("sha256:"):
                digest = image_id[:71]

            ports = []
            for p in c.get("ports") or []:
                if isinstance(p, dict) and p.get("containerPort"):
                    ports.append({
                        "port": int(p["containerPort"]),
                        "host_port": int(p.get("hostPort") or 0),
                        "proto": str(p.get("protocol") or "tcp").lower(),
                        "bind": str(p.get("hostIP") or ""),
                    })

            env_names = [e.get("name") for e in (c.get("env") or []) if isinstance(e, dict) and e.get("name")]
            safe_env_keys, _ = scrub_env_keys(env_names)
            run_as_non_root = sc.get("runAsNonRoot") if "runAsNonRoot" in sc else pod_sc.get("runAsNonRoot")
            run_as_user = sc.get("runAsUser") if "runAsUser" in sc else pod_sc.get("runAsUser")

            workloads.append({
                "namespace": str(meta.get("namespace") or "default"),
                "pod_name": str(meta.get("name") or ""),
                "container_name": cname,
                "image": str(c.get("image") or ""),
                "image_digest": digest,
                "state": c_state,
                "restart_count": int(cs.get("restartCount") or 0),
                "pod_ip": str(status.get("podIP") or ""),
                "network_mode": "host" if spec.get("hostNetwork") else "pod",
                "exposed_ports": ports,
                "security_flags": {
                    "privileged": bool(sc.get("privileged", False)),
                    "runAsNonRoot": run_as_non_root,
                    "runAsUser": run_as_user,
                    "readOnlyRootFilesystem": sc.get("readOnlyRootFilesystem"),
                    "allowPrivilegeEscalation": sc.get("allowPrivilegeEscalation"),
                    "hostNetwork": bool(spec.get("hostNetwork", False)),
                    "hostPID": bool(spec.get("hostPID", False)),
                    "hostIPC": bool(spec.get("hostIPC", False)),
                    "droppedCaps": list(caps.get("drop") or []),
                    "addedCaps": list(caps.get("add") or []),
                    "seccompProfile": str(((sc.get("seccompProfile") or pod_sc.get("seccompProfile") or {}).get("type")) or ""),
                },
                "env_keys": safe_env_keys,
            })
    return workloads


def _parse_proc_net_listeners(proc_path: str, proto: str) -> list[dict[str, Any]]:
    """Read listening sockets from /proc/net/{tcp,tcp6,udp,udp6} (zero privileges required)."""
    out: list[dict[str, Any]] = []
    if not os.path.exists(proc_path):
        return out
    seen: set[tuple[int, str]] = set()
    try:
        with open(proc_path, "r", encoding="utf-8") as fh:
            next(fh, None)  # header
            for line in fh:
                parts = line.split()
                if len(parts) < 4:
                    continue
                local_addr, state = parts[1], parts[3]
                if proto.startswith("tcp") and state != "0A":  # 0A = TCP_LISTEN
                    continue
                if ":" not in local_addr:
                    continue
                _, port_hex = local_addr.rsplit(":", 1)
                port = int(port_hex, 16)
                base_proto = "tcp" if proto.startswith("tcp") else "udp"
                if port > 0 and (port, base_proto) not in seen:
                    seen.add((port, base_proto))
                    out.append({"port": port, "host_port": 0, "proto": base_proto, "bind": "127.0.0.1"})
    except OSError:
        return out
    return out


def _probe_loopback_tls(target: str) -> dict[str, Any] | None:
    """Probe a loopback TLS endpoint (127.0.0.1:port) for certificate expiry & SANs (never private keys)."""
    if ":" not in target:
        return None
    host, port_s = target.rsplit(":", 1)
    host = host.strip("[] ")
    if host not in LOOPBACK_HOSTS:
        log.warning("Refusing non-loopback sidecar TLS probe target: %s", target)
        return None
    try:
        port = int(port_s)
    except ValueError:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=5.0) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                der = tls_sock.getpeercert(binary_form=True)
                cert = tls_sock.getpeercert() or {}
        sha256_hex = hashlib.sha256(der).hexdigest() if der else ""
        not_after = str(cert.get("notAfter") or "")
        days_left = None
        if not_after:
            try:
                exp = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
                days_left = (exp - dt.datetime.now(dt.timezone.utc)).days
            except ValueError:
                days_left = None
        sans = [v for k, v in (cert.get("subjectAltName") or ()) if k in ("DNS", "IP Address")]
        subj = ", ".join(f"{k}={v}" for rdn in (cert.get("subject") or ()) for k, v in rdn)
        iss = ", ".join(f"{k}={v}" for rdn in (cert.get("issuer") or ()) for k, v in rdn)
        return {
            "endpoint": f"{host}:{port}",
            "subject": subj,
            "issuer": iss,
            "not_after": not_after,
            "days_left": days_left,
            "sans": sans,
            "sha256": sha256_hex,
        }
    except Exception as exc:
        log.debug("Loopback TLS probe %s failed: %s", target, exc)
        return None


def _probe_loopback_health(target: str) -> dict[str, Any] | None:
    """Probe a loopback HTTP or TCP health endpoint (strictly loopback-only)."""
    parsed = urlparse(target.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        log.warning("Refusing non-loopback sidecar health probe target: %s", target)
        return None
    start = time.monotonic()
    if scheme == "tcp":
        port = parsed.port or 80
        try:
            with socket.create_connection((host, port), timeout=5.0):
                ms = int((time.monotonic() - start) * 1000)
                return {"target": target, "kind": "tcp", "healthy": True, "status_code": 0, "latency_ms": ms}
        except OSError:
            ms = int((time.monotonic() - start) * 1000)
            return {"target": target, "kind": "tcp", "healthy": False, "status_code": 0, "latency_ms": ms}
    elif scheme in ("http", "https"):
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        try:
            if scheme == "https":
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, context=ctx, timeout=5.0)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=5.0)
            try:
                conn.request("GET", path, headers={"Host": host})
                resp = conn.getresponse()
                resp.read(1024)
                ms = int((time.monotonic() - start) * 1000)
                return {"target": target, "kind": scheme, "healthy": 200 <= resp.status < 400, "status_code": resp.status, "latency_ms": ms}
            finally:
                conn.close()
        except Exception:
            ms = int((time.monotonic() - start) * 1000)
            return {"target": target, "kind": scheme, "healthy": False, "status_code": 0, "latency_ms": ms}
    return None


def collect_sidecar() -> list[dict[str, Any]]:
    """Collect sidecar telemetry in shared pod/task network namespace (zero host mounts or K8s API privileges)."""
    ports: list[dict[str, Any]] = []
    for pfile, proto in (("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6"), ("/proc/net/udp", "udp"), ("/proc/net/udp6", "udp6")):
        ports.extend(_parse_proc_net_listeners(pfile, proto))

    tls_certs: list[dict[str, Any]] = []
    for ep in [x.strip() for x in os.environ.get("MMIT_TLS_PROBES", "").split(",") if x.strip()]:
        res = _probe_loopback_tls(ep)
        if res:
            tls_certs.append(res)

    health_probes: list[dict[str, Any]] = []
    for hp in [x.strip() for x in os.environ.get("MMIT_HEALTH_PROBES", "").split(",") if x.strip()]:
        res = _probe_loopback_health(hp)
        if res:
            health_probes.append(res)

    safe_env_keys, _ = scrub_env_keys(dict(os.environ))
    uid = os.getuid() if hasattr(os, "getuid") else 65532

    return [{
        "namespace": os.environ.get("MMIT_POD_NAMESPACE", "default"),
        "pod_name": os.environ.get("MMIT_POD_NAME", socket.gethostname()),
        "container_name": os.environ.get("MMIT_APP_CONTAINER_NAME", socket.gethostname()),
        "image": os.environ.get("MMIT_APP_IMAGE", ""),
        "image_digest": os.environ.get("MMIT_APP_IMAGE_DIGEST", ""),
        "state": "running",
        "restart_count": 0,
        "pod_ip": os.environ.get("MMIT_POD_IP", ""),
        "network_mode": "sidecar",
        "exposed_ports": ports,
        "security_flags": {
            "privileged": False,
            "runAsNonRoot": uid != 0,
            "runAsUser": uid,
            "readOnlyRootFilesystem": True,
            "allowPrivilegeEscalation": False,
            "hostNetwork": False,
            "hostPID": False,
            "hostIPC": False,
            "droppedCaps": ["ALL"],
            "addedCaps": [],
        },
        "env_keys": safe_env_keys,
        "tls_certs": tls_certs,
        "health_probes": health_probes,
    }]


def build_payload(mode: str | None = None, runtime: str | None = None) -> dict[str, Any]:
    eff_mode = (mode or os.environ.get("MMIT_AGENT_MODE", "sidecar")).strip().lower()
    if eff_mode not in ("node", "sidecar"):
        raise ValueError(f"Unsupported MMIT_AGENT_MODE: {eff_mode}")

    eff_runtime = (runtime or os.environ.get("MMIT_RUNTIME", "")).strip().lower()
    cluster_name = os.environ.get("MMIT_CLUSTER_NAME", socket.gethostname()).strip()
    workloads: list[dict[str, Any]] = []

    if eff_mode == "node":
        sock_path = os.environ.get("MMIT_DOCKER_SOCKET", "/var/run/docker.sock")
        if eff_runtime == "k8s" or (not eff_runtime and os.environ.get("KUBERNETES_SERVICE_HOST")):
            eff_runtime = "k8s"
            workloads = collect_k8s_node()
        else:
            eff_runtime = eff_runtime or "docker"
            if os.path.exists(sock_path):
                workloads = collect_docker_node(sock_path)
            else:
                log.warning("Runtime socket %s not found; sending empty node check-in", sock_path)
    else:
        eff_runtime = eff_runtime or ("k8s" if os.environ.get("KUBERNETES_SERVICE_HOST") else "ecs")
        workloads = collect_sidecar()

    return {
        "mode": eff_mode,
        "runtime": eff_runtime,
        "cluster_name": cluster_name,
        "workloads": workloads,
    }


def post_checkin(base_url: str, token: str, payload: dict[str, Any], ca_bundle: str | None = None) -> dict[str, Any]:
    """Send check-in over outbound HTTPS (TCP 443) using X-Agent-Token."""
    parsed = urlparse(base_url.rstrip("/"))
    if parsed.scheme not in ("https", "http"):
        raise ValueError("MMIT_URL must start with https:// (or http:// for local testing)")
    host = parsed.hostname or ""
    if not host:
        raise ValueError("MMIT_URL missing hostname")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = (parsed.path.rstrip("/") or "") + "/api/v1/containers/checkin"
    body = json.dumps(payload).encode("utf-8")

    if parsed.scheme == "https":
        ctx = ssl.create_default_context(cafile=ca_bundle if ca_bundle else None)
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, context=ctx, timeout=20.0)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=20.0)

    try:
        conn.request(
            "POST",
            path,
            body=body,
            headers={
                "Content-Type": "application/json",
                "X-Agent-Token": token,
                "User-Agent": "mmit-container-agent/0.50",
            },
        )
        resp = conn.getresponse()
        raw = resp.read(65536)
        if resp.status >= 400:
            raise RuntimeError(f"MMIT check-in failed (HTTP {resp.status}): {raw.decode('utf-8', 'replace')[:256]}")
        return json.loads(raw.decode("utf-8"))
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MMIT Container & Kubernetes Agent (monitor-only)")
    parser.add_argument("--once", action="store_true", help="Collect and check in once, then exit")
    parser.add_argument("--dry-run", action="store_true", help="Print JSON payload to stdout without posting")
    parser.add_argument("--mode", choices=["node", "sidecar"], default=None)
    args = parser.parse_args(argv)

    interval = max(30, int(os.environ.get("MMIT_INTERVAL_SECONDS", "300")))
    mmit_url = os.environ.get("MMIT_URL", "").strip()
    token = os.environ.get("MMIT_AGENT_TOKEN", "").strip()
    ca_bundle = os.environ.get("MMIT_CA_BUNDLE", "").strip() or None

    while True:
        try:
            payload = build_payload(mode=args.mode)
            if args.dry_run:
                print(json.dumps(payload, indent=2))
                return 0
            if not mmit_url or not token:
                log.error("MMIT_URL and MMIT_AGENT_TOKEN are required unless --dry-run is set")
                return 2
            res = post_checkin(mmit_url, token, payload, ca_bundle=ca_bundle)
            log.info("Check-in complete: ingested=%s findings_open=%s mode=%s", res.get("ingested"), res.get("findings_open"), res.get("mode"))
        except Exception as exc:
            log.error("Check-in error: %s", exc)
            if args.once:
                return 1
        if args.once:
            return 0
        time.sleep(interval)


if __name__ == "__main__":
    sys.exit(main())
