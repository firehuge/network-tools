#!/usr/bin/env bash
# MMIT Linux Agent Telemetry Collector & Approval-Gated Service Restarter
# Read-only telemetry collection (never reads private keys) + strictly validated systemctl restart.
set -euo pipefail

MMIT_SERVER="${MMIT_SERVER:-}"
MMIT_AGENT_KEY="${MMIT_AGENT_KEY:-}"
MMIT_CURL_FLAGS="${MMIT_CURL_FLAGS:-}"

readonly SERVICE_NAME_REGEX='^[A-Za-z0-9][A-Za-z0-9@._-]{0,127}$'
readonly DENYLIST_REGEX='^(sshd|ssh|sshd\.service|ssh\.service|systemd-journald|systemd-journald\.service|systemd-udevd|systemd-udevd\.service|systemd-logind|systemd-logind\.service|systemd-networkd|systemd-networkd\.service|dbus|dbus\.service|init|systemd|mmit-agent|mmit-agent\.service)$'

validate_service_name() {
  local svc="${1:-}"
  if [[ -z "$svc" || "$svc" == *".."* || "$svc" == *"/"* ]]; then
    return 1
  fi
  if [[ ! "$svc" =~ $SERVICE_NAME_REGEX ]]; then
    return 1
  fi
  if [[ "${svc,,}" =~ $DENYLIST_REGEX ]]; then
    return 2
  fi
  return 0
}

collect_telemetry() {
  # Read-only host telemetry collector emitting a single JSON object to stdout.
  python3 - <<'PY'
import glob
import json
import os
import re
import shutil
import subprocess

def run_cmd(argv, timeout=8):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
        return p.stdout or ""
    except Exception:
        return ""

def pid_to_unit(pid):
    if not pid:
        return ""
    try:
        with open(f"/proc/{pid}/cgroup", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                m = re.search(r"/([A-Za-z0-9@._-]+.service)", line)
                if m:
                    return m.group(1)
    except OSError:
        pass
    return ""

def collect_listeners():
    out = []
    if shutil.which("ss"):
        raw = run_cmd(["ss", "-H", "-tulnp"]) or run_cmd(["ss", "-H", "-tuln"])
        for line in raw.splitlines():
            parts = line.split()
            if len(parts) < 5:
                continue
            proto = parts[0].lower()
            state = parts[1]
            local = parts[4]
            if ":" not in local:
                continue
            addr, _, port_s = local.rpartition(":")
            addr = addr.strip("[]")
            try:
                port = int(port_s)
            except ValueError:
                continue
            pid = 0
            proc = ""
            rest = " ".join(parts[6:]) if len(parts) > 6 else ""
            m_proc = re.search(r'"([^"]+)"', rest)
            if m_proc:
                proc = m_proc.group(1)
            m_pid = re.search(r"pid=(d+)", rest)
            if m_pid:
                pid = int(m_pid.group(1))
            out.append({
                "proto": proto,
                "bind_addr": addr,
                "port": port,
                "pid": pid,
                "process_name": proc,
                "unit_name": pid_to_unit(pid),
                "state": state,
            })
    return out[:500]

def collect_nics():
    out = []
    if shutil.which("ip"):
        raw = run_cmd(["ip", "-j", "addr", "show"])
        if raw.strip().startswith("["):
            try:
                for it in json.loads(raw):
                    cidrs = []
                    for ai in it.get("addr_info") or []:
                        loc = ai.get("local")
                        plen = ai.get("prefixlen")
                        if loc and plen is not None:
                            cidrs.append(f"{loc}/{plen}")
                    out.append({
                        "iface": str(it.get("ifname") or ""),
                        "mac": str(it.get("address") or ""),
                        "state": str(it.get("operstate") or ""),
                        "cidrs": cidrs,
                        "mtu": int(it.get("mtu") or 0),
                        "speed": "",
                    })
            except Exception:
                pass
    return out[:128]

def collect_routes():
    out = []
    if shutil.which("ip"):
        raw = run_cmd(["ip", "-j", "route", "show"])
        if raw.strip().startswith("["):
            try:
                for rt in json.loads(raw):
                    out.append({
                        "destination": str(rt.get("dst") or ""),
                        "gateway": str(rt.get("gateway") or ""),
                        "iface": str(rt.get("dev") or ""),
                        "metric": int(rt.get("metric") or 0),
                        "proto": str(rt.get("protocol") or ""),
                        "scope": str(rt.get("scope") or ""),
                    })
            except Exception:
                pass
    return out[:256]

def collect_hygiene():
    findings = []
    try:
        with open("/etc/group", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) >= 4 and parts[0] in ("sudo", "wheel", "admin", "root"):
                    members = [m for m in parts[3].split(",") if m]
                    for m in members:
                        findings.append({
                            "kind": "admin_member",
                            "principal": m,
                            "detail": f"member of local group '{parts[0]}'",
                            "severity": "Info",
                            "fingerprint": "",
                        })
    except OSError:
        pass

    sudo_files = ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*"))
    for sf in sudo_files[:32]:
        try:
            with open(sf, "r", encoding="utf-8", errors="ignore") as f:
                for idx, line in enumerate(f, 1):
                    s = line.strip()
                    if not s or s.startswith("#") or s.startswith("Defaults"):
                        continue
                    if "NOPASSWD" in s:
                        principal = s.split()[0]
                        findings.append({
                            "kind": "sudoers_finding",
                            "principal": principal,
                            "detail": f"{sf}:{idx} grants NOPASSWD rule",
                            "severity": "High" if "ALL" in s else "Medium",
                            "fingerprint": "",
                        })
        except OSError:
            continue

    ak_paths = []
    if os.path.isfile("/root/.ssh/authorized_keys"):
        ak_paths.append(("root", "/root/.ssh/authorized_keys"))
    for p in sorted(glob.glob("/home/*/.ssh/authorized_keys")):
        user_name = os.path.basename(os.path.dirname(os.path.dirname(p)))
        ak_paths.append((user_name, p))
    for user_name, ak in ak_paths[:64]:
        try:
            with open(ak, "r", encoding="utf-8", errors="ignore") as f:
                key_types = []
                weak = False
                for line in f:
                    s = line.strip()
                    if not s or s.startswith("#") or "PRIVATE KEY" in s:
                        continue
                    parts = s.split()
                    ktype = next((tok for tok in parts if tok.startswith(("ssh-", "ecdsa-", "sk-"))), "unknown")
                    key_types.append(ktype)
                    if ktype in ("ssh-dss", "ssh-rsa-sha1"):
                        weak = True
                if key_types:
                    fp = ""
                    if shutil.which("ssh-keygen"):
                        fp_raw = run_cmd(["ssh-keygen", "-lf", ak])
                        first = fp_raw.splitlines()[0] if fp_raw.splitlines() else ""
                        m_fp = re.search(r"(SHA256:[A-Za-z0-9+/=]+)", first)
                        if m_fp:
                            fp = m_fp.group(1)
                    findings.append({
                        "kind": "ssh_authorized_keys",
                        "principal": user_name,
                        "detail": f"{len(key_types)} key(s) in {ak} ({', '.join(sorted(set(key_types)))})",
                        "severity": "High" if weak else "Info",
                        "fingerprint": fp,
                    })
        except OSError:
            continue
    return findings[:256]

def collect_local_certs():
    certs = []
    if not shutil.which("openssl"):
        return certs
    seen = set()
    for base in ("/etc/ssl/certs", "/etc/pki/tls/certs"):
        if not os.path.isdir(base):
            continue
        for fn in sorted(os.listdir(base)):
            if len(certs) >= 25:
                break
            if not fn.endswith((".crt", ".pem")):
                continue
            full = os.path.join(base, fn)
            if "/private/" in full or not os.path.isfile(full):
                continue
            real = os.path.realpath(full)
            if real in seen:
                continue
            seen.add(real)
            raw = run_cmd(["openssl", "x509", "-in", full, "-noout", "-subject", "-issuer", "-enddate", "-fingerprint", "-sha256"])
            if not raw:
                continue
            subj = iss = endd = fp = ""
            for ln in raw.splitlines():
                if ln.startswith("subject="):
                    subj = ln.split("=", 1)[1].strip()
                elif ln.startswith("issuer="):
                    iss = ln.split("=", 1)[1].strip()
                elif ln.startswith("notAfter="):
                    endd = ln.split("=", 1)[1].strip()
                elif "Fingerprint=" in ln:
                    fp = ln.split("=", 1)[1].strip().replace(":", "").lower()
            certs.append({
                "path": full,
                "subject": subj[:200],
                "issuer": iss[:200],
                "not_after": endd[:64],
                "sans": [],
                "sha256": fp[:64],
            })
    return certs

def collect_sbom():
    pkgs = []
    mgr = "unknown"
    if shutil.which("dpkg-query"):
        mgr = "dpkg"
        raw = run_cmd(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"])
        for ln in raw.splitlines():
            if "\t" in ln:
                n, v = ln.split("\t", 1)
                pkgs.append({"name": n.strip(), "version": v.strip()})
    elif shutil.which("rpm"):
        mgr = "rpm"
        raw = run_cmd(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"])
        for ln in raw.splitlines():
            if "\t" in ln:
                n, v = ln.split("\t", 1)
                pkgs.append({"name": n.strip(), "version": v.strip()})
    return {
        "pkg_manager": mgr,
        "pkg_count": len(pkgs),
        "top_packages": pkgs[:50],
    }

payload = {
    "platform": "linux",
    "listeners": collect_listeners(),
    "nics": collect_nics(),
    "routes": collect_routes(),
    "hygiene": collect_hygiene(),
    "local_certs": collect_local_certs(),
    "sbom": collect_sbom(),
}
print(json.dumps(payload))
PY
}

push_telemetry() {
  if [[ -z "$MMIT_SERVER" || -z "$MMIT_AGENT_KEY" ]]; then
    echo "MMIT_SERVER and MMIT_AGENT_KEY are required" >&2
    return 1
  fi
  local body
  body="$(collect_telemetry)"
  # shellcheck disable=SC2086
  curl -fsS $MMIT_CURL_FLAGS -X POST "${MMIT_SERVER%/}/api/agent/telemetry" \
    -H "X-Agent-Token: ${MMIT_AGENT_KEY}" \
    -H "Content-Type: application/json" \
    -d "$body"
}

poll_restarts() {
  if [[ -z "$MMIT_SERVER" || -z "$MMIT_AGENT_KEY" ]]; then
    echo "MMIT_SERVER and MMIT_AGENT_KEY are required" >&2
    return 1
  fi
  local resp
  # shellcheck disable=SC2086
  resp="$(curl -fsS $MMIT_CURL_FLAGS -H "X-Agent-Token: ${MMIT_AGENT_KEY}" "${MMIT_SERVER%/}/api/agent/service-restart/pending")"
  local jobs
  jobs="$(python3 -c 'import json,sys; d=json.loads(sys.stdin.read() or "{}"); [print(f"{j[\"job_id\"]}\t{j[\"service_name\"]}") for j in d.get("jobs") or []]' <<<"$resp")"
  [[ -z "$jobs" ]] && return 0

  while IFS=$'\t' read -r job_id svc; do
    [[ -z "$job_id" || -z "$svc" ]] && continue
    local pre_state="unknown" post_state="unknown" rc=0 out=""
    if ! validate_service_name "$svc"; then
      rc=126
      out="Refused invalid or denylisted service name"
    else
      pre_state="$(systemctl is-active -- "$svc" 2>/dev/null || true)"
      if out="$(systemctl restart -- "$svc" 2>&1)"; then
        rc=0
      else
        rc=$?
      fi
      post_state="$(systemctl is-active -- "$svc" 2>/dev/null || true)"
    fi
    local report
    report="$(python3 - "$job_id" "$pre_state" "$post_state" "$rc" "$out" <<'PY'
import json, sys
print(json.dumps({
    "job_id": int(sys.argv[1]),
    "pre_state": sys.argv[2],
    "post_state": sys.argv[3],
    "exit_code": int(sys.argv[4]),
    "output": sys.argv[5][:1500],
}))
PY
)"
    # shellcheck disable=SC2086
    curl -fsS $MMIT_CURL_FLAGS -X POST "${MMIT_SERVER%/}/api/agent/service-restart/report" \
      -H "X-Agent-Token: ${MMIT_AGENT_KEY}" \
      -H "Content-Type: application/json" \
      -d "$report" >/dev/null
  done <<<"$jobs"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  case "${1:-collect-telemetry}" in
    collect-telemetry|--collect-only) collect_telemetry ;;
    push-telemetry) push_telemetry ;;
    poll-restarts) poll_restarts ;;
    *)
      echo "Usage: $0 {collect-telemetry|push-telemetry|poll-restarts}" >&2
      exit 2
      ;;
  esac
fi
