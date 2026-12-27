"""Container & Kubernetes Agent (Node DaemonSet + Pod/Task Sidecar):
read-only container runtime / K8s workload inventory, local sidecar listening ports & TLS/health probes,
strict secret/env scrubbing, security-context compliance findings, tenant-scoped UI & /api/v1 API."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from .. import agents, security as sec
from ..db import conn, ex, now, q
from ..main import audit, render, require, user
from . import apiq, tenancy as ten

router = APIRouter()

VIEW_ROLES = ("Server", "Network", "ISSO", "Admin", "Auditor")
VALID_MODES = frozenset({"node", "sidecar"})
VALID_RUNTIMES = frozenset({"docker", "podman", "containerd", "k8s", "ecs"})
MAX_CHECKIN_BYTES = 512 * 1024  # 512 KiB hard bound per check-in
MAX_WORKLOADS_PER_CHECKIN = 500
MAX_LIST_ITEMS = 200
MAX_STR_LEN = 512

# Secret-like environment variable key patterns (always dropped; env values are NEVER stored)
SECRET_ENV_KEY_RE = re.compile(
    r"(?:^|_)(?:KEY|TOKEN|SECRET|PASS|PASSWD|PASSWORD|PWD|CREDENTIAL|CREDENTIALS|AUTH|"
    r"PRIVATE|APIKEY|API_KEY|ACCESS_KEY|SECRET_KEY|SESSION_TOKEN|BEARER|COOKIE|JWT|"
    r"CONNECTION_STRING|CONN_STR|DATABASE_URL|DB_URL|DSN|PEM|CERT_KEY|TLS_KEY|SSH_KEY|"
    r"SIGNING|ENCRYPTION|MASTER_KEY|WEBHOOK_SECRET|CLIENT_SECRET)(?:$|_)",
    re.I,
)
PRIVATE_KEY_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.I)
DANGEROUS_CAPS = frozenset({"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_OVERRIDE", "NET_RAW", "ALL"})

SCHEMA = """
CREATE TABLE IF NOT EXISTS container_workloads(
  id INTEGER PRIMARY KEY,
  tenant_id INTEGER,
  host_asset_id INTEGER,
  agent_id INTEGER,
  cluster_name TEXT NOT NULL DEFAULT '',
  mode TEXT NOT NULL DEFAULT 'node',
  runtime TEXT NOT NULL DEFAULT 'docker',
  namespace TEXT NOT NULL DEFAULT 'default',
  pod_name TEXT NOT NULL DEFAULT '',
  container_name TEXT NOT NULL DEFAULT '',
  image TEXT NOT NULL DEFAULT '',
  image_digest TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'running',
  restart_count INTEGER NOT NULL DEFAULT 0,
  pod_ip TEXT NOT NULL DEFAULT '',
  network_mode TEXT NOT NULL DEFAULT '',
  exposed_ports_json TEXT NOT NULL DEFAULT '[]',
  security_flags_json TEXT NOT NULL DEFAULT '{}',
  env_keys_json TEXT NOT NULL DEFAULT '[]',
  scrubbed_env_count INTEGER NOT NULL DEFAULT 0,
  health_probes_json TEXT NOT NULL DEFAULT '[]',
  tls_certs_json TEXT NOT NULL DEFAULT '[]',
  sbom_summary_json TEXT NOT NULL DEFAULT '{}',
  privileged INTEGER NOT NULL DEFAULT 0,
  run_as_root INTEGER NOT NULL DEFAULT 0,
  findings_count INTEGER NOT NULL DEFAULT 0,
  last_seen TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ctr_workloads_tenant ON container_workloads(tenant_id);
CREATE INDEX IF NOT EXISTS ix_ctr_workloads_host ON container_workloads(host_asset_id);
CREATE INDEX IF NOT EXISTS ix_ctr_workloads_ns ON container_workloads(namespace);
CREATE INDEX IF NOT EXISTS ix_ctr_workloads_priv ON container_workloads(privileged);

CREATE TABLE IF NOT EXISTS container_findings(
  id INTEGER PRIMARY KEY,
  tenant_id INTEGER,
  workload_id INTEGER NOT NULL,
  rule_id TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  remediation TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  detected_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ctr_findings_workload ON container_findings(workload_id);
CREATE INDEX IF NOT EXISTS ix_ctr_findings_tenant ON container_findings(tenant_id);

CREATE TABLE IF NOT EXISTS container_checkins(
  id INTEGER PRIMARY KEY,
  tenant_id INTEGER,
  host_asset_id INTEGER,
  agent_id INTEGER,
  cluster_name TEXT NOT NULL DEFAULT '',
  mode TEXT NOT NULL DEFAULT 'node',
  runtime TEXT NOT NULL DEFAULT 'docker',
  workloads_count INTEGER NOT NULL DEFAULT 0,
  findings_count INTEGER NOT NULL DEFAULT 0,
  scrubbed_env_count INTEGER NOT NULL DEFAULT 0,
  remote_ip TEXT NOT NULL DEFAULT '',
  ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ctr_checkins_tenant ON container_checkins(tenant_id);
"""

COLS_CONTAINER = [
    ("id", "Container workload ID", "int"),
    ("tenant_id", "Customer organization ID", "int"),
    ("host_asset_id", "Host asset ID", "int"),
    ("cluster_name", "Cluster or host group name", "text"),
    ("mode", "Agent deployment mode (node or sidecar)", "text"),
    ("runtime", "Container runtime (docker, podman, containerd, k8s, ecs)", "text"),
    ("namespace", "Kubernetes namespace or runtime group", "text"),
    ("pod_name", "Pod or task name", "text"),
    ("container_name", "Container name", "text"),
    ("image", "Container image reference", "text"),
    ("image_digest", "Immutable image SHA-256 digest", "text"),
    ("state", "Container runtime state", "text"),
    ("restart_count", "Container restart count", "int"),
    ("pod_ip", "Pod or container IP address", "text"),
    ("network_mode", "Container network mode", "text"),
    ("privileged", "Whether the container runs privileged", "bool"),
    ("run_as_root", "Whether the container may run as root", "bool"),
    ("findings_count", "Open security findings count", "int"),
    ("last_seen", "Last agent check-in timestamp (UTC)", "datetime"),
]

COLS_CONTAINER_DETAIL = COLS_CONTAINER + [
    ("exposed_ports", "Listening or exposed ports", "text"),
    ("security_flags", "Security context flags (non-root, read-only rootfs, capabilities)", "text"),
    ("env_keys", "Non-secret environment variable names (values never collected)", "text"),
    ("scrubbed_env_count", "Count of secret-like environment keys scrubbed", "int"),
    ("health_probes", "Sidecar local HTTP/TCP health probe results", "text"),
    ("tls_certs", "Local TLS certificate metadata (expiry and SANs, no private keys)", "text"),
    ("sbom_summary", "Host/image package and SBOM summary metadata", "text"),
    ("findings", "Open security context and posture findings", "text"),
]

COLS_CHECKIN_RESULT = [
    ("ok", "Check-in accepted", "bool"),
    ("mode", "Deployment mode", "text"),
    ("runtime", "Container runtime", "text"),
    ("cluster_name", "Cluster name", "text"),
    ("ingested", "Number of workloads upserted", "int"),
    ("findings_open", "Number of open findings generated", "int"),
    ("scrubbed_env_keys", "Count of secret-like env keys scrubbed", "int"),
]


def _s(val: Any, limit: int = MAX_STR_LEN) -> str:
    if val is None:
        return ""
    txt = str(val).strip()
    if PRIVATE_KEY_PEM_RE.search(txt):
        return "[REDACTED_PRIVATE_KEY]"
    return txt[:limit]


def _i(val: Any, default: int = 0, lo: int = 0, hi: int = 10_000_000) -> int:
    try:
        n = int(val)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def is_secret_env_key(key: str) -> bool:
    """Return True if an environment variable name looks like a secret, key, token, or password."""
    k = str(key or "").strip()
    if not k:
        return True
    return bool(SECRET_ENV_KEY_RE.search(k))


def scrub_env_metadata(raw_env: Any) -> tuple[list[str], int]:
    """Never retain env values. Accept either a dict {key: val} or list of keys (or 'KEY=VAL' strings),
    drop any secret-like keys, and return (sorted_safe_keys, scrubbed_secret_count)."""
    keys: list[str] = []
    if isinstance(raw_env, dict):
        keys = [str(k) for k in raw_env.keys()]
    elif isinstance(raw_env, (list, tuple, set)):
        for item in raw_env:
            s = str(item or "").strip()
            if "=" in s:
                s = s.split("=", 1)[0].strip()
            if s:
                keys.append(s)
    safe: set[str] = set()
    scrubbed = 0
    for k in keys[:MAX_LIST_ITEMS]:
        clean = re.sub(r"[^A-Za-z0-9_.-]", "", k.strip())[:128]
        if not clean:
            continue
        if is_secret_env_key(clean):
            scrubbed += 1
        else:
            safe.add(clean)
    return sorted(safe), scrubbed


def _scrub_ports(raw: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not isinstance(raw, list):
        return out
    for p in raw[:MAX_LIST_ITEMS]:
        if isinstance(p, dict):
            port = _i(p.get("port") or p.get("container_port") or p.get("containerPort"), 0, 0, 65535)
            host_port = _i(p.get("host_port") or p.get("hostPort"), 0, 0, 65535)
            proto = _s(p.get("proto") or p.get("protocol") or "tcp", 16).lower()
            if proto not in ("tcp", "udp", "sctp"):
                proto = "tcp"
            bind = _s(p.get("bind") or p.get("bind_addr") or p.get("host_ip") or "", 64)
            if port > 0:
                out.append({"port": port, "host_port": host_port, "proto": proto, "bind": bind})
        elif isinstance(p, int) and 0 < p <= 65535:
            out.append({"port": p, "host_port": 0, "proto": "tcp", "bind": ""})
    return out


def _scrub_security_flags(raw: Any, network_mode: str = "") -> dict[str, Any]:
    src = raw if isinstance(raw, dict) else {}
    dropped = src.get("droppedCaps") if isinstance(src.get("droppedCaps"), list) else src.get("dropped_caps")
    added = src.get("addedCaps") if isinstance(src.get("addedCaps"), list) else src.get("added_caps")
    dropped_list = sorted({_s(c, 32).upper() for c in (dropped or []) if _s(c, 32)})[:64]
    added_list = sorted({_s(c, 32).upper() for c in (added or []) if _s(c, 32)})[:64]

    def _opt_bool(keys: tuple[str, ...]) -> bool | None:
        for k in keys:
            if k in src and src[k] is not None:
                return bool(src[k])
        return None

    run_as_user = src.get("runAsUser") if "runAsUser" in src else src.get("run_as_user")
    try:
        run_as_user_int = int(run_as_user) if run_as_user is not None and str(run_as_user).strip() != "" else None
    except (TypeError, ValueError):
        run_as_user_int = None

    host_net = bool(src.get("hostNetwork") or src.get("host_network") or (network_mode.lower() == "host"))
    return {
        "privileged": bool(src.get("privileged", False)),
        "runAsNonRoot": _opt_bool(("runAsNonRoot", "run_as_non_root")),
        "runAsUser": run_as_user_int,
        "readOnlyRootFilesystem": _opt_bool(("readOnlyRootFilesystem", "read_only_root_filesystem")),
        "allowPrivilegeEscalation": _opt_bool(("allowPrivilegeEscalation", "allow_privilege_escalation")),
        "hostNetwork": host_net,
        "hostPID": bool(src.get("hostPID") or src.get("host_pid", False)),
        "hostIPC": bool(src.get("hostIPC") or src.get("host_ipc", False)),
        "droppedCaps": dropped_list,
        "addedCaps": added_list,
        "seccompProfile": _s(src.get("seccompProfile") or src.get("seccomp_profile") or "", 64),
    }


def _scrub_tls_certs(raw: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not isinstance(raw, list):
        return out
    for c in raw[:50]:
        if not isinstance(c, dict):
            continue
        sans_raw = c.get("sans") if isinstance(c.get("sans"), list) else []
        out.append({
            "endpoint": _s(c.get("endpoint") or "", 128),
            "subject": _s(c.get("subject") or "", 256),
            "issuer": _s(c.get("issuer") or "", 256),
            "not_after": _s(c.get("not_after") or "", 64),
            "days_left": _i(c.get("days_left"), 9999, -36500, 36500) if c.get("days_left") is not None else None,
            "sans": [_s(x, 128) for x in sans_raw[:32] if _s(x, 128)],
            "sha256": _s(c.get("sha256") or "", 128),
        })
    return out


def _scrub_health_probes(raw: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not isinstance(raw, list):
        return out
    for h in raw[:50]:
        if not isinstance(h, dict):
            continue
        out.append({
            "target": _s(h.get("target") or "", 128),
            "kind": _s(h.get("kind") or "tcp", 16).lower(),
            "healthy": bool(h.get("healthy", False)),
            "status_code": _i(h.get("status_code"), 0, 0, 999) if h.get("status_code") is not None else None,
            "latency_ms": _i(h.get("latency_ms"), 0, 0, 600000) if h.get("latency_ms") is not None else None,
        })
    return out


def _scrub_sbom_summary(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    return {
        "package_count": _i(raw.get("package_count"), 0, 0, 1_000_000),
        "os_family": _s(raw.get("os_family") or "", 64),
        "os_version": _s(raw.get("os_version") or "", 64),
        "format": _s(raw.get("format") or "", 32),
        "sha256": _s(raw.get("sha256") or "", 128),
    }


def evaluate_workload_findings(
    *,
    image: str,
    image_digest: str,
    restart_count: int,
    security_flags: dict[str, Any],
    tls_certs: list[dict[str, Any]],
) -> tuple[list[dict[str, str]], bool, bool]:
    """Evaluate security-context and runtime posture findings.
    Returns (findings_list, is_privileged, is_run_as_root)."""
    findings: list[dict[str, str]] = []
    is_priv = bool(security_flags.get("privileged"))
    run_as_non_root = security_flags.get("runAsNonRoot")
    run_as_user = security_flags.get("runAsUser")
    is_root = (run_as_non_root is False) or (run_as_user == 0)

    if is_priv:
        findings.append({
            "rule_id": "CTR_PRIVILEGED",
            "severity": "critical",
            "title": "Container running in privileged mode",
            "remediation": "Set securityContext.privileged to false and grant only minimal required Linux capabilities.",
        })
    if security_flags.get("hostNetwork"):
        findings.append({
            "rule_id": "CTR_HOST_NETWORK",
            "severity": "high",
            "title": "Container shares host network namespace",
            "remediation": "Disable hostNetwork / --network=host and expose only required container ports.",
        })
    if security_flags.get("hostPID"):
        findings.append({
            "rule_id": "CTR_HOST_PID",
            "severity": "high",
            "title": "Container shares host PID namespace",
            "remediation": "Disable hostPID so container processes cannot inspect or signal host processes.",
        })
    if security_flags.get("hostIPC"):
        findings.append({
            "rule_id": "CTR_HOST_IPC",
            "severity": "medium",
            "title": "Container shares host IPC namespace",
            "remediation": "Disable hostIPC to isolate shared memory segments from the host.",
        })
    if is_root:
        findings.append({
            "rule_id": "CTR_RUN_AS_ROOT",
            "severity": "high",
            "title": "Container runs as root (UID 0) or allows root execution",
            "remediation": "Set securityContext.runAsNonRoot to true and specify a non-zero UID such as 65532.",
        })
    if security_flags.get("allowPrivilegeEscalation") is True:
        findings.append({
            "rule_id": "CTR_PRIV_ESCALATION",
            "severity": "high",
            "title": "Privilege escalation is permitted inside container",
            "remediation": "Set securityContext.allowPrivilegeEscalation to false.",
        })
    if security_flags.get("readOnlyRootFilesystem") is False:
        findings.append({
            "rule_id": "CTR_WRITABLE_ROOTFS",
            "severity": "medium",
            "title": "Container root filesystem is writable",
            "remediation": "Set securityContext.readOnlyRootFilesystem to true and mount emptyDir/tmpfs for scratch paths.",
        })
    dropped = {c.upper() for c in (security_flags.get("droppedCaps") or [])}
    added = {c.upper() for c in (security_flags.get("addedCaps") or [])}
    if ("ALL" not in dropped) or (added & DANGEROUS_CAPS):
        findings.append({
            "rule_id": "CTR_CAPS_NOT_DROPPED",
            "severity": "medium",
            "title": "Linux capabilities are not fully dropped or elevated capabilities are added",
            "remediation": "Configure capabilities.drop: ['ALL'] and avoid adding privileged capabilities.",
        })
    if image and not (image_digest.startswith("sha256:") or "@sha256:" in image):
        findings.append({
            "rule_id": "CTR_MUTABLE_IMAGE_TAG",
            "severity": "low",
            "title": "Container image is not pinned to an immutable SHA-256 digest",
            "remediation": "Pin container images by sha256 digest so deployed artifacts are reproducible and verifiable.",
        })
    if restart_count >= 5:
        findings.append({
            "rule_id": "CTR_HIGH_RESTARTS",
            "severity": "medium",
            "title": f"Container has elevated restart count ({restart_count})",
            "remediation": "Inspect container logs and readiness/liveness probes to resolve crash-loop instability.",
        })
    for cert in tls_certs:
        days = cert.get("days_left")
        if days is None:
            continue
        ep = cert.get("endpoint") or cert.get("subject") or "local TLS endpoint"
        if days < 0:
            findings.append({
                "rule_id": "CTR_TLS_CERT_EXPIRED",
                "severity": "high",
                "title": f"Local TLS certificate expired ({ep})",
                "remediation": "Rotate the workload TLS certificate immediately and verify automated renewal.",
            })
        elif days <= 30:
            findings.append({
                "rule_id": "CTR_TLS_CERT_EXPIRING",
                "severity": "medium",
                "title": f"Local TLS certificate expires in {days} days ({ep})",
                "remediation": "Renew the workload TLS certificate before expiration.",
            })
    return findings, is_priv, is_root


def _q_one(sql: str, args: tuple[Any, ...] = ()) -> dict[str, Any] | None:
    rows = ten.q_raw(sql, args)
    return dict(rows[0]) if rows else None


def _auth_agent(x_agent_token: str | None) -> tuple[dict[str, Any], int | None]:
    """Authenticate an agent using X-Agent-Token and resolve its tenant_id from its asset."""
    tok = (x_agent_token or "").strip()
    if not tok:
        raise HTTPException(401, "Missing X-Agent-Token")
    row = _q_one("SELECT * FROM agents WHERE key_hash=? AND revoked=0", (agents.H(tok),))
    if not row:
        raise HTTPException(401, "Invalid or revoked agent token")
    tenant_id = None
    if row.get("asset_id"):
        a = _q_one("SELECT org_id FROM assets WHERE id=?", (row["asset_id"],))
        if a and a.get("org_id") is not None:
            tenant_id = int(a["org_id"])
    return dict(row), tenant_id


def _format_workload_row(r: dict[str, Any], *, include_detail: bool = False, findings: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": r["id"],
        "tenant_id": r["tenant_id"],
        "host_asset_id": r["host_asset_id"],
        "cluster_name": r["cluster_name"] or "",
        "mode": r["mode"] or "node",
        "runtime": r["runtime"] or "docker",
        "namespace": r["namespace"] or "default",
        "pod_name": r["pod_name"] or "",
        "container_name": r["container_name"] or "",
        "image": r["image"] or "",
        "image_digest": r["image_digest"] or "",
        "state": r["state"] or "unknown",
        "restart_count": int(r["restart_count"] or 0),
        "pod_ip": r["pod_ip"] or "",
        "network_mode": r["network_mode"] or "",
        "privileged": bool(r["privileged"]),
        "run_as_root": bool(r["run_as_root"]),
        "findings_count": int(r["findings_count"] or 0),
        "last_seen": r["last_seen"] or "",
    }
    if include_detail:
        def _j(s: str, default: Any) -> Any:
            try:
                return json.loads(s) if s else default
            except Exception:
                return default
        out["exposed_ports"] = _j(r.get("exposed_ports_json", "[]"), [])
        out["security_flags"] = _j(r.get("security_flags_json", "{}"), {})
        out["env_keys"] = _j(r.get("env_keys_json", "[]"), [])
        out["scrubbed_env_count"] = int(r.get("scrubbed_env_count") or 0)
        out["health_probes"] = _j(r.get("health_probes_json", "[]"), [])
        out["tls_certs"] = _j(r.get("tls_certs_json", "[]"), [])
        out["sbom_summary"] = _j(r.get("sbom_summary_json", "{}"), {})
        out["findings"] = findings if findings is not None else []
    return out


# ---------------------------------------------------------------- Agent Check-in API
@router.post("/api/v1/containers/checkin")
async def api_containers_checkin(
    request: Request,
    x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
):
    """Agent-authenticated (X-Agent-Token) telemetry check-in for Node DaemonSet and Sidecar modes."""
    ag, tenant_id = _auth_agent(x_agent_token)
    raw_body = await sec.read_body_limited(request, max_bytes=MAX_CHECKIN_BYTES)
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception:
        raise HTTPException(400, "Invalid JSON payload")
    if not isinstance(payload, dict):
        raise HTTPException(400, "Payload must be a JSON object")

    mode = _s(payload.get("mode") or "node", 16).lower()
    if mode not in VALID_MODES:
        raise HTTPException(422, f"Invalid mode: must be one of {sorted(VALID_MODES)}")
    runtime = _s(payload.get("runtime") or ("k8s" if mode == "node" else "ecs"), 16).lower()
    if runtime not in VALID_RUNTIMES:
        raise HTTPException(422, f"Invalid runtime: must be one of {sorted(VALID_RUNTIMES)}")

    cluster_name = _s(payload.get("cluster_name") or payload.get("cluster") or ag.get("hostname") or "", 128)
    workloads = payload.get("workloads")
    if workloads is None and mode == "sidecar":
        # Sidecar mode may send a single workload at top level
        workloads = [payload]
    if not isinstance(workloads, list):
        raise HTTPException(422, "workloads must be a JSON array")
    if len(workloads) > MAX_WORKLOADS_PER_CHECKIN:
        raise HTTPException(413, f"Too many workloads in a single check-in (max {MAX_WORKLOADS_PER_CHECKIN})")

    ts = now()
    remote_ip = request.client.host if request.client else ""
    ingested = 0
    total_findings = 0
    total_scrubbed = 0

    with conn() as c:
        c.execute("UPDATE agents SET last_seen=?, last_ip=? WHERE id=?", (ts, remote_ip, ag["id"]))
        for w in workloads:
            if not isinstance(w, dict):
                continue
            ns = _s(w.get("namespace") or "default", 128) or "default"
            pod_name = _s(w.get("pod_name") or w.get("pod") or "", 128)
            container_name = _s(w.get("container_name") or w.get("name") or pod_name or "workload", 128)
            image = _s(w.get("image") or "", 256)
            image_digest = _s(w.get("image_digest") or "", 128)
            if not image_digest and "@sha256:" in image:
                image_digest = "sha256:" + image.split("@sha256:", 1)[1][:64]
            state = _s(w.get("state") or "running", 32).lower()
            restart_count = _i(w.get("restart_count"), 0, 0, 1_000_000)
            pod_ip = _s(w.get("pod_ip") or w.get("ip") or "", 64)
            network_mode = _s(w.get("network_mode") or "", 32)

            ports = _scrub_ports(w.get("exposed_ports") or w.get("ports") or w.get("listening_ports") or [])
            sec_flags = _scrub_security_flags(w.get("security_flags") or w.get("security_context") or {}, network_mode)
            safe_env_keys, scrubbed_cnt = scrub_env_metadata(w.get("env") or w.get("env_keys") or [])
            tls_certs = _scrub_tls_certs(w.get("tls_certs") or [])
            health_probes = _scrub_health_probes(w.get("health_probes") or [])
            sbom_summary = _scrub_sbom_summary(w.get("sbom_summary") or payload.get("sbom_summary") or {})

            findings, is_priv, is_root = evaluate_workload_findings(
                image=image,
                image_digest=image_digest,
                restart_count=restart_count,
                security_flags=sec_flags,
                tls_certs=tls_certs,
            )

            existing = c.execute(
                """SELECT id FROM container_workloads
                   WHERE COALESCE(tenant_id,0)=COALESCE(?,0)
                     AND COALESCE(host_asset_id,0)=COALESCE(?,0)
                     AND mode=? AND runtime=? AND namespace=? AND pod_name=? AND container_name=?""",
                (tenant_id, ag.get("asset_id"), mode, runtime, ns, pod_name, container_name),
            ).fetchone()

            if existing:
                wid = existing["id"]
                c.execute(
                    """UPDATE container_workloads
                       SET agent_id=?, cluster_name=?, image=?, image_digest=?, state=?, restart_count=?,
                           pod_ip=?, network_mode=?, exposed_ports_json=?, security_flags_json=?,
                           env_keys_json=?, scrubbed_env_count=?, health_probes_json=?, tls_certs_json=?,
                           sbom_summary_json=?, privileged=?, run_as_root=?, findings_count=?,
                           last_seen=?, updated_at=?
                       WHERE id=?""",
                    (
                        ag["id"], cluster_name, image, image_digest, state, restart_count,
                        pod_ip, network_mode, json.dumps(ports), json.dumps(sec_flags),
                        json.dumps(safe_env_keys), scrubbed_cnt, json.dumps(health_probes), json.dumps(tls_certs),
                        json.dumps(sbom_summary), int(is_priv), int(is_root), len(findings),
                        ts, ts, wid,
                    ),
                )
                c.execute("DELETE FROM container_findings WHERE workload_id=?", (wid,))
            else:
                cur = c.execute(
                    """INSERT INTO container_workloads(
                         tenant_id, host_asset_id, agent_id, cluster_name, mode, runtime, namespace,
                         pod_name, container_name, image, image_digest, state, restart_count,
                         pod_ip, network_mode, exposed_ports_json, security_flags_json,
                         env_keys_json, scrubbed_env_count, health_probes_json, tls_certs_json,
                         sbom_summary_json, privileged, run_as_root, findings_count, last_seen, updated_at
                       ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        tenant_id, ag.get("asset_id"), ag["id"], cluster_name, mode, runtime, ns,
                        pod_name, container_name, image, image_digest, state, restart_count,
                        pod_ip, network_mode, json.dumps(ports), json.dumps(sec_flags),
                        json.dumps(safe_env_keys), scrubbed_cnt, json.dumps(health_probes), json.dumps(tls_certs),
                        json.dumps(sbom_summary), int(is_priv), int(is_root), len(findings), ts, ts,
                    ),
                )
                wid = cur.lastrowid

            for f in findings:
                c.execute(
                    """INSERT INTO container_findings(tenant_id, workload_id, rule_id, severity, title, remediation, status, detected_at)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (tenant_id, wid, f["rule_id"], f["severity"], f["title"], f["remediation"], "open", ts),
                )

            ingested += 1
            total_findings += len(findings)
            total_scrubbed += scrubbed_cnt

        c.execute(
            """INSERT INTO container_checkins(tenant_id, host_asset_id, agent_id, cluster_name, mode, runtime,
                 workloads_count, findings_count, scrubbed_env_count, remote_ip, ts)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (tenant_id, ag.get("asset_id"), ag["id"], cluster_name, mode, runtime, ingested, total_findings, total_scrubbed, remote_ip, ts),
        )

    audit({"username": f"agent:{ag['id']}"}, f"containers.checkin mode={mode} runtime={runtime} workloads={ingested} findings={total_findings}")
    return {
        "ok": True,
        "mode": mode,
        "runtime": runtime,
        "cluster_name": cluster_name,
        "ingested": ingested,
        "findings_open": total_findings,
        "scrubbed_env_keys": total_scrubbed,
    }


# ---------------------------------------------------------------- Read-Only Integrator API (/api/v1/containers)
@router.get("/api/v1/containers")
def api_list_containers(
    request: Request,
    cluster_name: str = "",
    namespace: str = "",
    mode: str = "",
    runtime: str = "",
    privileged: str = "",
    state: str = "",
):
    tok = apiq.authenticate(request, "assets:read")
    allowed = {int(x) for x in tok["allowed"]} if tok.get("allowed") else None
    org_id = int(tok["org_id"]) if tok.get("org_id") is not None else None

    rows = ten.q_raw("SELECT * FROM container_workloads ORDER BY id")
    c_flt = cluster_name.strip().lower()
    ns_flt = namespace.strip().lower()
    m_flt = mode.strip().lower()
    rt_flt = runtime.strip().lower()
    p_flt = privileged.strip().lower()
    st_flt = state.strip().lower()

    items: list[dict[str, Any]] = []
    for r in rows:
        tid = r["tenant_id"]
        if allowed is not None:
            if tid not in allowed:
                continue
        elif org_id is not None and tid != org_id:
            continue
        if c_flt and (r["cluster_name"] or "").lower() != c_flt:
            continue
        if ns_flt and (r["namespace"] or "").lower() != ns_flt:
            continue
        if m_flt in VALID_MODES and (r["mode"] or "").lower() != m_flt:
            continue
        if rt_flt in VALID_RUNTIMES and (r["runtime"] or "").lower() != rt_flt:
            continue
        if p_flt in ("1", "true", "yes") and not r["privileged"]:
            continue
        if p_flt in ("0", "false", "no") and r["privileged"]:
            continue
        if st_flt and (r["state"] or "").lower() != st_flt:
            continue
        items.append(_format_workload_row(dict(r)))
    return apiq.listing_py(request, tok, "containers", items, COLS_CONTAINER, tuple(c[0] for c in COLS_CONTAINER))


@router.get("/api/v1/containers/{cid}")
def api_get_container(cid: int, request: Request):
    tok = apiq.authenticate(request, "assets:read")
    row = _q_one("SELECT * FROM container_workloads WHERE id=?", (cid,))
    if not row:
        raise HTTPException(404, "Container workload not found")
    allowed = tok.get("allowed")
    if allowed:
        if row["tenant_id"] not in set(int(x) for x in allowed):
            raise HTTPException(404, "Container workload not found")
    elif tok.get("org_id") is not None and row["tenant_id"] != int(tok["org_id"]):
        raise HTTPException(404, "Container workload not found")

    f_rows = ten.q_raw(
        "SELECT id, rule_id, severity, title, remediation, status, detected_at FROM container_findings WHERE workload_id=? ORDER BY id",
        (cid,),
    )
    body = _format_workload_row(dict(row), include_detail=True, findings=[dict(x) for x in f_rows])
    etag = '"' + hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:32] + '"'
    if request.headers.get("if-none-match") == etag:
        return JSONResponse(status_code=304, content=None, headers={"ETag": etag})
    return JSONResponse(body, headers={"ETag": etag})


# ---------------------------------------------------------------- Web UI (/containers)
def _ui_tenant_allowed(u: dict[str, Any], tid: int | None) -> bool:
    """Return True if the signed-in user may view a workload belonging to tenant_id."""
    if ten.is_platform_admin_user(u["username"]):
        return True
    orgs = set(ten.view_orgs(u) or ())
    if not orgs:
        return tid is None
    return tid in orgs


@router.get("/containers", response_class=HTMLResponse)
def ui_containers(
    request: Request,
    u=Depends(user),
    cluster: str = "",
    namespace: str = "",
    mode: str = "",
    runtime: str = "",
    risk: str = "",
):
    require(u, *VIEW_ROLES)
    raw_all = ten.q_raw("SELECT * FROM container_workloads ORDER BY findings_count DESC, last_seen DESC")
    all_rows = [dict(r) for r in raw_all if _ui_tenant_allowed(u, r["tenant_id"])]
    raw_ck = ten.q_raw("SELECT * FROM container_checkins ORDER BY id DESC LIMIT 50")
    checkins = [dict(c) for c in raw_ck if _ui_tenant_allowed(u, c["tenant_id"])][:15]

    c_flt = cluster.strip()
    ns_flt = namespace.strip()
    m_flt = mode.strip().lower()
    rt_flt = runtime.strip().lower()
    filtered = []
    for r in all_rows:
        if c_flt and r["cluster_name"] != c_flt:
            continue
        if ns_flt and r["namespace"] != ns_flt:
            continue
        if m_flt in VALID_MODES and r["mode"] != m_flt:
            continue
        if rt_flt in VALID_RUNTIMES and r["runtime"] != rt_flt:
            continue
        if risk == "privileged" and not r["privileged"]:
            continue
        if risk == "root" and not r["run_as_root"]:
            continue
        if risk == "findings" and int(r["findings_count"] or 0) <= 0:
            continue
        filtered.append(r)

    workloads = [_format_workload_row(r, include_detail=True) for r in filtered[:500]]
    stats = {
        "total": len(all_rows),
        "running": sum(1 for r in all_rows if (r["state"] or "").lower() == "running"),
        "privileged": sum(1 for r in all_rows if r["privileged"]),
        "run_as_root": sum(1 for r in all_rows if r["run_as_root"]),
        "open_findings": sum(int(r["findings_count"] or 0) for r in all_rows),
        "node_count": sum(1 for r in all_rows if r["mode"] == "node"),
        "sidecar_count": sum(1 for r in all_rows if r["mode"] == "sidecar"),
    }
    clusters = sorted({r["cluster_name"] for r in all_rows if r["cluster_name"]})
    namespaces = sorted({r["namespace"] for r in all_rows if r["namespace"]})

    return render(
        request,
        "containers.html",
        u,
        workloads=workloads,
        stats=stats,
        clusters=clusters,
        namespaces=namespaces,
        checkins=checkins,
        filters={"cluster": cluster, "namespace": namespace, "mode": mode, "runtime": runtime, "risk": risk},
    )


@router.get("/containers/{cid}", response_class=HTMLResponse)
def ui_container_detail(cid: int, request: Request, u=Depends(user)):
    require(u, *VIEW_ROLES)
    row = _q_one("SELECT * FROM container_workloads WHERE id=?", (cid,))
    if not row or not _ui_tenant_allowed(u, row["tenant_id"]):
        raise HTTPException(404, "Container workload not found")
    f_rows = ten.q_raw(
        "SELECT id, rule_id, severity, title, remediation, status, detected_at FROM container_findings WHERE workload_id=? ORDER BY id",
        (cid,),
    )
    workload = _format_workload_row(dict(row), include_detail=True, findings=[dict(x) for x in f_rows])
    return render(request, "container_detail.html", u, w=workload)


# ── Pillar 93: Container Runtime Workload & Finding Security Auditor ──────────

def audit_container_workload_security(*, top_n: int = 25) -> dict:
    """Audit container_workloads, container_findings, and container_checkins for privileged/root workloads, open high/critical findings, and stale check-ins."""
    from datetime import datetime, timezone, timedelta
    now_dt = datetime.now(timezone.utc)
    stale_cut = (now_dt - timedelta(hours=24)).isoformat()
    try:
        workloads = [dict(r) for r in q("SELECT id, cluster_name, namespace, container_name, runtime, state, privileged, run_as_root, last_seen FROM container_workloads ORDER BY id DESC LIMIT 1000")]
    except Exception:
        workloads = []
    try:
        open_findings = [dict(r) for r in q("SELECT id, workload_id, rule_id, severity, title, status FROM container_findings WHERE lower(status)='open' ORDER BY id DESC LIMIT 1000")]
    except Exception:
        open_findings = []
    try:
        checkins = [dict(r) for r in q("SELECT id, cluster_name, runtime, ts FROM container_checkins ORDER BY id DESC LIMIT 500")]
    except Exception:
        checkins = []
    priv = [w for w in workloads if int(w.get("privileged") or 0) == 1]
    root_w = [w for w in workloads if int(w.get("run_as_root") or 0) == 1]
    high_crit = [f for f in open_findings if (f.get("severity") or "").lower() in ("critical", "high")]
    stale_chk = [c for c in checkins if (c.get("ts") or "") < stale_cut]
    findings = []
    for w in priv[:top_n]:
        findings.append({
            "severity": "critical",
            "category": "privileged_container_workload",
            "workload_id": w.get("id"),
            "detail": f"Container '{w.get('container_name') or w.get('id')}' ({w.get('runtime')}) runs in privileged mode.",
        })
    for f in high_crit[:top_n]:
        findings.append({
            "severity": (f.get("severity") or "high").lower(),
            "category": "open_container_security_finding",
            "finding_id": f.get("id"),
            "detail": f"Open {f.get('severity')} container finding {f.get('rule_id')}: {f.get('title')}.",
        })
    for w in root_w[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "root_container_workload",
            "workload_id": w.get("id"),
            "detail": f"Container '{w.get('container_name') or w.get('id')}' runs as root (UID 0).",
        })
    if stale_chk and len(stale_chk) == len(checkins):
        findings.append({
            "severity": "medium",
            "category": "stale_container_checkins",
            "detail": f"All {len(stale_chk)} recorded container agent check-ins are older than 24 hours.",
        })
    score = 100
    score -= min(40, len(priv) * 20)
    score -= min(30, len(high_crit) * 10)
    score -= min(20, len(root_w) * 5)
    score -= 10 if (stale_chk and len(stale_chk) == len(checkins)) else 0
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.container_workload_security.v1",
        "generated_at": now_dt.isoformat(),
        "score": score,
        "grade": grade,
        "summary": {
            "total_workloads": len(workloads),
            "privileged_workloads": len(priv),
            "root_workloads": len(root_w),
            "open_high_critical_findings": len(high_crit),
            "total_checkins": len(checkins),
            "stale_checkins": len(stale_chk),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/container-workload-security-audit")
def api_container_workload_security_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    ten.api_auth(request, "compliance:read")
    data = audit_container_workload_security(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Container Runtime Workload & Finding Security ({data['grade']} / {data['score']})",
            f"- Workloads: {sm['total_workloads']} | Privileged: {sm['privileged_workloads']} | Root: {sm['root_workloads']} | Open High/Crit Findings: {sm['open_high_critical_findings']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
ALPINE_SECDB_BASE = "https://secdb.alpinelinux.org"
import re as _alp_re
_ALPINE_REL_RE = _alp_re.compile(r"^v3\.\d{1,2}$")
_ALPINE_REPOS = frozenset({"main", "community"})
_ALPINE_MAX_BYTES = 4 * 1024 * 1024


def fetch_alpine_secdb(
    *,
    release: str = "v3.21",
    repo: str = "main",
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official Alpine Linux SecDB JSON (zero-key, SSRF-locked, 4 MiB max)."""
    import json as _json

    rel = (release or "v3.21").strip().lower()
    rp = (repo or "main").strip().lower()
    if not _ALPINE_REL_RE.match(rel):
        raise ValueError(f"Unsupported Alpine SecDB release: {release!r}")
    if rp not in _ALPINE_REPOS:
        raise ValueError(f"Unsupported Alpine SecDB repo: {repo!r}")
    url = f"{ALPINE_SECDB_BASE}/{rel}/{rp}.json"

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-AlpineSecDB/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _ALPINE_MAX_BYTES + 1]
        if len(body) > _ALPINE_MAX_BYTES:
            raise ValueError("Alpine SecDB response exceeded 4 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    by_pkg: dict[str, dict[str, list[str]]] = {}
    for entry in data.get("packages") or []:
        pkg = entry.get("pkg") if isinstance(entry, dict) else None
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name") or "").strip().lower()
        secfixes = pkg.get("secfixes") if isinstance(pkg.get("secfixes"), dict) else {}
        if name and secfixes:
            by_pkg[name] = {
                str(ver): [str(c).upper() for c in (cves or []) if str(c).strip()]
                for ver, cves in secfixes.items()
            }
    return {
        "source_url": url,
        "distro_version": str(data.get("distroversion") or rel),
        "repo": rp,
        "package_count": len(by_pkg),
        "by_pkg": by_pkg,
    }


def _apk_ver_tuple(ver: str) -> tuple:
    parts = []
    for tok in _alp_re.split(r"[._-]", str(ver or "")):
        if tok.isdigit():
            parts.append((0, int(tok)))
        elif tok.startswith("r") and tok[1:].isdigit():
            parts.append((0, int(tok[1:])))
        else:
            parts.append((1, tok.lower()))
    return tuple(parts)


def audit_alpine_container_packages(
    container_packages: list[dict],
    *,
    release: str = "v3.21",
    repo: str = "main",
    http_get=None,
) -> dict:
    """Audit Alpine container image package inventories against live Alpine SecDB secfixes."""
    secdb = fetch_alpine_secdb(release=release, repo=repo, http_get=http_get)
    by_pkg = secdb["by_pkg"]
    findings = []

    for row in container_packages or []:
        image = str(row.get("image") or "")
        name = str(row.get("package") or "").strip().lower()
        installed = str(row.get("version") or "").strip()
        fixes = by_pkg.get(name)
        if not fixes or not installed:
            continue
        inst_t = _apk_ver_tuple(installed)
        missing_cves: list[str] = []
        latest_fix = ""
        for fix_ver, cves in fixes.items():
            if inst_t < _apk_ver_tuple(fix_ver):
                missing_cves.extend(cves)
                if not latest_fix or _apk_ver_tuple(latest_fix) < _apk_ver_tuple(fix_ver):
                    latest_fix = fix_ver
        if missing_cves:
            uniq = sorted(set(missing_cves))
            findings.append({
                "severity": "critical" if len(uniq) >= 3 else "high",
                "image": image,
                "package": name,
                "installed_version": installed,
                "fixed_version": latest_fix,
                "cves": uniq,
                "cve_count": len(uniq),
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    score = max(0, 100 - crit * 25 - high * 15)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.alpine_secdb_audit.v1",
        "distro_version": secdb["distro_version"],
        "repo": secdb["repo"],
        "secdb_packages_indexed": secdb["package_count"],
        "vulnerable_packages": len(findings),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
ARTIFACTHUB_HELM_BASE = "https://artifacthub.io/api/v1/packages/helm"
_AH_SLUG_RE = _alp_re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_AH_MAX_BYTES = 1024 * 1024


def fetch_artifacthub_helm_package(
    repo_name: str,
    package_name: str,
    *,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch live CNCF Artifact Hub v1 Helm chart security & version metadata (zero-key, SSRF-locked, 1 MiB max)."""
    import json as _json

    rn = (repo_name or "").strip().lower()
    pn = (package_name or "").strip().lower()
    if not _AH_SLUG_RE.match(rn) or not _AH_SLUG_RE.match(pn) or ".." in rn or ".." in pn:
        raise ValueError(f"Invalid Artifact Hub Helm slug: {repo_name!r}/{package_name!r}")
    url = f"{ARTIFACTHUB_HELM_BASE}/{rn}/{pn}"

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-ArtifactHub/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _AH_MAX_BYTES + 1]
        if len(body) > _AH_MAX_BYTES:
            raise ValueError("Artifact Hub response exceeded 1 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    sec = data.get("security_report_summary") if isinstance(data.get("security_report_summary"), dict) else {}
    return {
        "source_url": url,
        "repo": rn,
        "package": pn,
        "latest_version": str(data.get("version") or ""),
        "app_version": str(data.get("app_version") or ""),
        "signed": bool(data.get("signed", False)),
        "deprecated": bool(data.get("deprecated", False)),
        "critical_cves": int(sec.get("critical") or 0),
        "high_cves": int(sec.get("high") or 0),
    }


def audit_k8s_helm_charts_artifacthub(deployed_charts: list[dict], *, http_get=None) -> dict:
    """Audit deployed Kubernetes Helm charts against live CNCF Artifact Hub for CVEs, deprecation, signing, and drift."""
    findings = []
    inspected = []

    for row in deployed_charts or []:
        cluster = str(row.get("cluster") or "")
        repo = str(row.get("repo") or "")
        chart = str(row.get("chart") or "")
        installed = str(row.get("installed_version") or "").strip().lstrip("v")
        pkg = fetch_artifacthub_helm_package(repo, chart, http_get=http_get)
        latest = pkg["latest_version"].lstrip("v")
        inspected.append({
            "cluster": cluster,
            "chart": f"{pkg['repo']}/{pkg['package']}",
            "installed_version": installed,
            "latest_version": latest,
            "signed": pkg["signed"],
            "critical_cves": pkg["critical_cves"],
            "high_cves": pkg["high_cves"],
        })
        if pkg["deprecated"]:
            findings.append({
                "severity": "critical",
                "type": "deprecated_helm_chart",
                "cluster": cluster,
                "chart": f"{pkg['repo']}/{pkg['package']}",
            })
        if pkg["critical_cves"] > 0 or pkg["high_cves"] > 0:
            findings.append({
                "severity": "critical" if pkg["critical_cves"] > 0 else "high",
                "type": "helm_chart_container_cves",
                "cluster": cluster,
                "chart": f"{pkg['repo']}/{pkg['package']}",
                "critical_cves": pkg["critical_cves"],
                "high_cves": pkg["high_cves"],
            })
        if not pkg["signed"]:
            findings.append({
                "severity": "medium",
                "type": "unsigned_helm_chart",
                "cluster": cluster,
                "chart": f"{pkg['repo']}/{pkg['package']}",
            })
        if installed and latest and installed != latest:
            findings.append({
                "severity": "medium",
                "type": "helm_chart_version_drift",
                "cluster": cluster,
                "chart": f"{pkg['repo']}/{pkg['package']}",
                "installed_version": installed,
                "latest_version": latest,
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 25 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.artifacthub_helm_audit.v1",
        "charts_audited": len(inspected),
        "score": score,
        "grade": grade,
        "charts": inspected,
        "findings": findings,
    }
K8S_STABLE_RELEASE_URL = "https://dl.k8s.io/release/stable.txt"
_K8S_STABLE_MAX_BYTES = 1024


def _parse_k8s_minor(ver: str) -> tuple[int, int, int] | None:
    import re as _re
    m = _re.search(r"v?(\d+)\.(\d+)(?:\.(\d+))?", str(ver or ""))
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def fetch_kubernetes_stable_release(*, http_get=None, timeout: int = 12) -> dict:
    """Fetch official CNCF Kubernetes current stable release tag from dl.k8s.io (zero-key, SSRF-locked, 1 KiB)."""
    if http_get is not None:
        raw = str(http_get(K8S_STABLE_RELEASE_URL)).strip()
    else:
        import httpx
        r = httpx.get(
            K8S_STABLE_RELEASE_URL,
            timeout=timeout,
            headers={"Accept": "text/plain", "User-Agent": "MMIT-K8sSkewAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _K8S_STABLE_MAX_BYTES + 1]
        if len(body) > _K8S_STABLE_MAX_BYTES:
            raise ValueError("Kubernetes stable.txt response exceeded 1 KiB safety limit")
        raw = body.decode("utf-8").strip()

    parsed = _parse_k8s_minor(raw)
    if not parsed:
        raise ValueError(f"Unexpected Kubernetes stable release format: {raw!r}")
    return {
        "source_url": K8S_STABLE_RELEASE_URL,
        "stable_version": raw,
        "major": parsed[0],
        "minor": parsed[1],
        "patch": parsed[2],
    }


def audit_kubernetes_cluster_version_skew(
    clusters: list[dict],
    *,
    max_support_minor_lag: int = 3,
    max_kubelet_skew: int = 3,
    http_get=None,
) -> dict:
    """Audit Kubernetes clusters against live CNCF stable release support window (n-3) & kubelet skew policy."""
    live = fetch_kubernetes_stable_release(http_get=http_get)
    cur_minor = live["minor"]
    findings = []

    for row in clusters or []:
        name = str(row.get("cluster") or "")
        cp_raw = str(row.get("control_plane_version") or "")
        kl_raw = str(row.get("kubelet_version") or cp_raw)
        cp = _parse_k8s_minor(cp_raw)
        kl = _parse_k8s_minor(kl_raw)
        if not cp or not kl:
            findings.append({
                "severity": "high",
                "type": "unparseable_k8s_version",
                "cluster": name,
                "control_plane_version": cp_raw,
                "kubelet_version": kl_raw,
            })
            continue
        lag = cur_minor - cp[1]
        if lag > int(max_support_minor_lag):
            findings.append({
                "severity": "critical",
                "type": "eol_k8s_control_plane_beyond_support_window",
                "cluster": name,
                "control_plane_version": cp_raw,
                "stable_version": live["stable_version"],
                "minor_lag": lag,
            })
        if kl[1] > cp[1]:
            findings.append({
                "severity": "critical",
                "type": "invalid_kubelet_newer_than_control_plane",
                "cluster": name,
                "control_plane_version": cp_raw,
                "kubelet_version": kl_raw,
            })
        elif (cp[1] - kl[1]) > int(max_kubelet_skew):
            findings.append({
                "severity": "high",
                "type": "unsupported_kubelet_version_skew",
                "cluster": name,
                "control_plane_version": cp_raw,
                "kubelet_version": kl_raw,
                "kubelet_skew": cp[1] - kl[1],
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    score = max(0, 100 - crit * 30 - high * 15)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.k8s_cluster_skew.v1",
        "stable_version": live["stable_version"],
        "clusters_audited": len(clusters or []),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
DOCKERHUB_OFFICIAL_REPOS = frozenset({
    "alpine", "debian", "ubuntu", "nginx", "postgres",
    "redis", "python", "node", "golang", "httpd",
})
_DOCKERHUB_MAX_BYTES = 512 * 1024


def fetch_dockerhub_official_image_tags(
    repo: str,
    *,
    page_size: int = 25,
    http_get=None,
    timeout: int = 12,
) -> dict:
    """Fetch official Docker Hub v2 library/* base-image tags & SHA-256 digests (zero-key, SSRF-locked, 512 KiB)."""
    import json as _json

    name = str(repo or "").strip().lower()
    if name not in DOCKERHUB_OFFICIAL_REPOS:
        raise ValueError(f"Unsupported official Docker Hub base image repo: {name!r}")
    ps = max(1, min(int(page_size), 50))
    url = f"https://hub.docker.com/v2/repositories/library/{name}/tags?page_size={ps}"

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-OCIBaseAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _DOCKERHUB_MAX_BYTES + 1]
        if len(body) > _DOCKERHUB_MAX_BYTES:
            raise ValueError("Docker Hub tags response exceeded 512 KiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    by_tag = {}
    for row in (data.get("results") or []):
        if not isinstance(row, dict):
            continue
        tname = str(row.get("name") or "").strip()
        if not tname:
            continue
        by_tag[tname] = {
            "name": tname,
            "digest": str(row.get("digest") or ""),
            "status": str(row.get("tag_status") or ""),
            "last_pushed": str(row.get("tag_last_pushed") or ""),
        }
    return {
        "repo": name,
        "source_url": url,
        "tag_count": int(data.get("count") or len(by_tag)),
        "by_tag": by_tag,
    }


def audit_container_base_image_digest_currency(
    workloads: list[dict],
    *,
    http_get=None,
) -> dict:
    """Audit container workloads for mutable :latest tags, missing SHA-256 pins, and stale base-image digest drift."""
    cache: dict[str, dict] = {}
    findings = []

    for row in workloads or []:
        svc = str(row.get("service") or "")
        repo = str(row.get("image_repo") or "").strip().lower()
        tag = str(row.get("tag") or "latest").strip()
        pinned = str(row.get("pinned_digest") or "").strip()

        if tag == "latest" and not pinned:
            findings.append({
                "severity": "critical",
                "type": "unpinned_mutable_latest_tag",
                "service": svc,
                "image_repo": repo,
                "tag": tag,
            })
            continue
        if repo not in DOCKERHUB_OFFICIAL_REPOS:
            continue
        if repo not in cache:
            cache[repo] = fetch_dockerhub_official_image_tags(repo, http_get=http_get)
        info = cache[repo]["by_tag"].get(tag)
        if not info:
            findings.append({
                "severity": "medium",
                "type": "tag_not_in_recent_official_releases",
                "service": svc,
                "image_repo": repo,
                "tag": tag,
            })
            continue
        if not pinned:
            findings.append({
                "severity": "high",
                "type": "missing_oci_sha256_digest_pin",
                "service": svc,
                "image_repo": repo,
                "tag": tag,
                "current_digest": info["digest"],
            })
        elif info["digest"] and pinned != info["digest"]:
            findings.append({
                "severity": "high",
                "type": "stale_base_image_digest_drift",
                "service": svc,
                "image_repo": repo,
                "tag": tag,
                "pinned_digest": pinned,
                "current_digest": info["digest"],
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    med = sum(1 for f in findings if f["severity"] == "medium")
    score = max(0, 100 - crit * 30 - high * 15 - med * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.oci_base_image_currency.v1",
        "workloads_audited": len(workloads or []),
        "repos_queried": sorted(cache.keys()),
        "score": score,
        "grade": grade,
        "findings": findings,
    }
