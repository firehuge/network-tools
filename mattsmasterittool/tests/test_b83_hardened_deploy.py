"""Hardened runtime packaging: static checks that the deploy templates keep their hardening directives."""
import pathlib
import re
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]
UNIT = (ROOT / "deploy/systemd/mmit.service").read_text()
GUIDE = (ROOT / "deploy/systemd/README.md").read_text()
CFILE = (ROOT / "deploy/container/Containerfile").read_text()
COMPOSE = (ROOT / "deploy/container/compose.hardened.yml").read_text()
NGINX = (ROOT / "deploy/nginx/mmit-tls13.conf").read_text()
CADDY = (ROOT / "deploy/caddy/Caddyfile").read_text()
FILES = {
    "deploy/systemd/mmit.service": UNIT,
    "deploy/systemd/README.md": GUIDE,
    "deploy/container/Containerfile": CFILE,
    "deploy/container/compose.hardened.yml": COMPOSE,
    "deploy/nginx/mmit-tls13.conf": NGINX,
    "deploy/caddy/Caddyfile": CADDY,
}
passed = 0


def ok(cond, msg):
    global passed
    assert cond, msg
    passed += 1
    print("PASS", msg)


def directives(text):
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("[") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out.setdefault(k.strip(), []).append(v.strip())
    return out


d = directives(UNIT)
required = {
    "User": "mmit",
    "Group": "mmit",
    "UMask": "0077",
    "NoNewPrivileges": "yes",
    "PrivateTmp": "yes",
    "PrivateDevices": "yes",
    "PrivateUsers": "yes",
    "ProtectSystem": "strict",
    "ProtectHome": "yes",
    "ProtectKernelTunables": "yes",
    "ProtectKernelModules": "yes",
    "ProtectControlGroups": "yes",
    "ProtectClock": "yes",
    "ProtectHostname": "yes",
    "ProtectKernelLogs": "yes",
    "ProtectProc": "invisible",
    "ProcSubset": "all",
    "RestrictNamespaces": "yes",
    "RestrictRealtime": "yes",
    "RestrictSUIDSGID": "yes",
    "LockPersonality": "yes",
    "CapabilityBoundingSet": "",
    "AmbientCapabilities": "",
    "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
    "SystemCallArchitectures": "native",
    "SystemCallFilter": "@system-service",
    "ReadWritePaths": "/var/lib/mmit /var/log/mmit",
}
for key, val in required.items():
    ok(key in d and val in d[key], f"unit has {key}={val}")
ok(d.get("ProcSubset") == ["all"], "unit does not hide /proc/mounts with ProcSubset=pid")
ok("/proc/mounts" in GUIDE and "/sys/block" in GUIDE and "ProcSubset=all" in GUIDE, "guide explains why ProcSubset stays all")
ok("PrivateUsers" in GUIDE, "guide documents PrivateUsers")
execstart = d.get("ExecStart", [""])[0]
ok("--host 127.0.0.1 --port 8080" in execstart and "app.main:app" in execstart, "unit ExecStart matches the loopback runtime on port 8080")
ok("ITOPS_DB=/var/lib/mmit/itops.db" in d.get("Environment", []), "unit points ITOPS_DB at /var/lib/mmit")
ok(d.get("User") == ["mmit"] and "root" not in d.get("User", []), "unit does not run as root")
for needle in ("fips-mode-setup", "semanage fcontext", "restorecon", "systemd-analyze security mmit.service", "Rocky 9"):
    ok(needle in GUIDE, f"guide covers {needle}")

users = re.findall(r"(?m)^USER\s+(\S+)", CFILE)
ok(users and users[-1] in ("10001", "10001:10001", "mmit"), f"container final USER is non-root ({users[-1] if users else 'missing'})")
ok("--uid 10001" in CFILE and "--gid 10001" in CFILE, "container creates UID/GID 10001")
ok(re.search(r"(?m)^HEALTHCHECK\b", CFILE) and "/ha/health" in CFILE, "container HEALTHCHECK hits /ha/health")
ok("FROM python:3.12-slim AS build" in CFILE, "container is a multi-stage slim build")

ok(re.search(r"(?m)^\s+read_only:\s*true\s*$", COMPOSE), "compose sets read_only: true")
ok(re.search(r"(?m)^\s+cap_drop:\s*$\n\s+- ALL\s*$", COMPOSE), "compose drops all capabilities")
ok("no-new-privileges:true" in COMPOSE, "compose sets no-new-privileges")
ok(re.search(r"/tmp:[^\n]*noexec[^\n]*nosuid|/tmp:[^\n]*nosuid[^\n]*noexec", COMPOSE), "compose mounts /tmp as tmpfs noexec,nosuid")
ok("mmit-lib:/var/lib/mmit" in COMPOSE and "mmit-log:/var/log/mmit" in COMPOSE, "compose uses named volumes for state and logs")
ok('"127.0.0.1:8080:8080"' in COMPOSE, "compose publishes 8080 on loopback only")
ok(re.search(r'(?m)^\s+user:\s*"10001:10001"\s*$', COMPOSE), "compose runs as 10001:10001")
ok("/ha/health" in COMPOSE, "compose healthcheck hits /ha/health")

ok("ssl_protocols TLSv1.3 TLSv1.2;" in NGINX, "nginx allows TLS 1.3 and TLS 1.2 only")
ok("ssl_prefer_server_ciphers on;" in NGINX, "nginx prefers server ciphers")
ok("ECDHE-ECDSA-AES256-GCM-SHA384" in NGINX and "ECDHE-RSA-AES128-GCM-SHA256" in NGINX, "nginx TLS 1.2 fallback is ECDHE AES-GCM")
ok('Strict-Transport-Security "max-age=63072000; includeSubDomains"' in NGINX, "nginx sends HSTS for two years including subdomains")
for h in ("proxy_set_header Host $host;", "proxy_set_header X-Real-IP $remote_addr;", "proxy_set_header X-Forwarded-For $remote_addr;", "proxy_set_header X-Forwarded-Proto https;"):
    ok(h in NGINX, f"nginx sets {h}")
ok(re.search(r"client_max_body_size\s+\d+m;", NGINX), "nginx bounds client_max_body_size")
ok("ssl_client_certificate" in NGINX and "X-SSL-Client-Verify" in NGINX and "X-MMIT-Proxy-Key" in NGINX, "nginx has an mTLS client-certificate passthrough snippet")
ok("MMIT_TRUSTED_PROXY_CIDRS" in NGINX and "127.0.0.1:8080" in NGINX, "nginx documents the fail-closed trusted-proxy design and loopback upstream")

ok("protocols tls1.2 tls1.3" in CADDY, "caddy allows TLS 1.2 and TLS 1.3 only")
ok("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" in CADDY and "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" in CADDY, "caddy TLS 1.2 fallback is ECDHE AES-GCM")
ok('Strict-Transport-Security "max-age=63072000; includeSubDomains"' in CADDY, "caddy sends HSTS")
ok("reverse_proxy 127.0.0.1:8080" in CADDY, "caddy proxies to 127.0.0.1:8080")
ok("client_auth" in CADDY and "X-SSL-Client-Verify" in CADDY, "caddy has an mTLS client-certificate passthrough snippet")
ok("MMIT_TRUSTED_PROXY_CIDRS" in CADDY, "caddy documents the fail-closed trusted-proxy design")

insecure = [
    (r"privileged:\s*true", "privileged: true"),
    (r"TLSv1(\.0|\.1)?(?![0-9.])", "TLS 1.0 or TLS 1.1"),
    (r"unsafe-inline", "unsafe-inline"),
    (r"(?i)\b(RC4|3DES|DES-CBC|NULL-MD5|EXPORT|MD5)\b", "weak cipher"),
    (r"(?i)CBC", "CBC cipher"),
    (r"(?i)CHACHA", "ChaCha20"),
    (r"(?m)^\s*User=root\s*$", "User=root"),
    (r"(?m)^USER\s+root\s*$", "USER root"),
    (r'user:\s*["\']?(root|0)["\']?\s*$', "compose root user"),
]
for name, text in FILES.items():
    for pat, label in insecure:
        ok(not re.search(pat, text), f"{name} has no {label}")

sa = shutil.which("systemd-analyze")
if sa:
    p = subprocess.run([sa, "verify", str(ROOT / "deploy/systemd/mmit.service")], capture_output=True, text=True)
    noise = (p.stdout + p.stderr).strip()
    # This box is not booted with systemd, and /opt/mmit is not installed here.
    # Those two messages are environmental. Syntax errors and unknown directives are not.
    env_only = ("not executable", "not been booted with systemd", "Failed to connect to system scope bus", "Failed to create directory")
    def _other_unit_unreadable(ln):
        # systemd-analyze verify also loads every other installed unit; one that this user may not read
        # (e.g. "other.service: Failed to open /etc/systemd/system/other.service: Permission denied") says nothing about mmit.service.
        m = re.match(r"\s*(\S+\.(?:service|socket|timer|path|mount|target)): Failed to open .*: Permission denied\s*$", ln)
        return bool(m) and not m.group(1).startswith("mmit")
    bad = [ln for ln in noise.splitlines() if ln.strip() and not any(e in ln for e in env_only) and not _other_unit_unreadable(ln)]
    ok(not bad, "systemd-analyze verify finds no syntax errors in mmit.service" + (f": {bad}" if bad else ""))
else:
    print("SKIP systemd-analyze is not installed")

print(f"PASS b83 hardened deploy: {passed} checks")
