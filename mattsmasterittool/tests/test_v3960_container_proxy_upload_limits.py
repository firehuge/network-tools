"""Container proxy trust: only explicitly configured proxies may supply forwarded addresses."""
import contextlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
IMAGES = ["install/container/Dockerfile", "deploy/container/Containerfile"]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def stop(p):
    if p is not None and p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=10)


def wait_http(url, proc, log, timeout=180):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise AssertionError("process exited:\n" + Path(log).read_text(errors="replace")[-4000:])
        try:
            parsed = urlsplit(url)
            if parsed.scheme == "https":
                with socket.create_connection((parsed.hostname, parsed.port), timeout=1):
                    return_ready = True
            else:
                httpx.get(url, timeout=1, trust_env=False)
                return_ready = True
            if return_ready:
                return
        except (httpx.HTTPError, OSError):
            time.sleep(0.1)
    raise AssertionError("timeout waiting for server:\n" + Path(log).read_text(errors="replace")[-4000:])


def clean_env(**values):
    env = dict(os.environ)
    for k in ("FORWARDED_ALLOW_IPS", "MMIT_FORWARDED_ALLOW_IPS", "MMIT_FORWARDED_TRUSTED_CIDRS", "MMIT_TRUSTED_PROXY_CIDRS"):
        env.pop(k, None)
    env.update(values)
    return env


def image_command(image, tmp):
    text = (ROOT / image).read_text()
    line = next(l for l in text.splitlines() if l.startswith("CMD "))
    cmd = json.loads(line[4:])
    assert cmd[0] == "/accept-and-run.sh"
    # Run the image's own command, redirecting only container filesystem paths.
    out = [c.replace("/start-mmit.py", str(ROOT / "install/container/start-mmit.py")).replace("/data/", str(tmp) + "/") for c in cmd[1:]]
    if out[0] == "python":
        out[0] = sys.executable
    return out


def external_address():
    """A local non-loopback address, determined without sending any traffic."""
    candidates = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))
            candidates.append(s.getsockname()[0])
        except OSError:
            pass
    if shutil.which("hostname"):
        candidates += subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()
    for c in candidates:
        try:
            ip = ipaddress.ip_address(c)
        except ValueError:
            continue
        if ip.version == 4 and not ip.is_loopback and not ip.is_unspecified:
            return c
    pytest.skip("no non-loopback local address available")


@contextlib.contextmanager
def run_image(image, tmp, settings=None):
    tmp = Path(tmp)
    appdir = tmp / "server"
    (appdir / "app").mkdir(parents=True, exist_ok=True)
    (appdir / "app" / "__init__.py").write_text("")
    (appdir / "app" / "main.py").write_text(
        "import json\n"
        "async def app(scope, receive, send):\n"
        "    body = json.dumps({'client': scope['client'][0], 'scheme': scope['scheme']}).encode()\n"
        "    await send({'type': 'http.response.start', 'status': 200, 'headers': [(b'content-type', b'application/json')]})\n"
        "    await send({'type': 'http.response.body', 'body': body})\n"
    )
    port = free_port()
    env = clean_env(MMIT_PORT=str(port), PYTHONPATH=str(appdir), **(settings or {}))
    bindir = tmp / "bin"
    bindir.mkdir(exist_ok=True)
    executable = bindir / "python"
    executable.write_text('#!/bin/sh\nexec "' + sys.executable + '" "$@"\n')
    executable.chmod(0o755)
    env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
    log = tmp / "server.log"
    with open(log, "w") as f:
        p = subprocess.Popen(image_command(image, tmp), cwd=appdir, env=env, stdout=f, stderr=subprocess.STDOUT)
        try:
            wait_http(f"http://127.0.0.1:{port}/", p, log)
            yield port, log
        finally:
            stop(p)


def ask(host, port):
    r = httpx.get(
        f"http://{host}:{port}/",
        headers={"X-Forwarded-For": "192.0.2.44", "X-Forwarded-Proto": "https"},
        timeout=10,
        trust_env=False,
    )
    assert r.status_code == 200
    return r.json()


def compose(rel="install/container/docker-compose.yml"):
    return yaml.safe_load((ROOT / rel).read_text())


def render_compose(value, env=None):
    """Evaluate the variable substitutions used by the Compose files."""
    env = env or {}
    value = str(value)
    pattern = re.compile(re.escape(chr(36) + "{") + r"([A-Z0-9_]+):-([^}]*)\}")
    token = chr(36) + "{"
    while token in value:
        m = pattern.search(value)
        assert m, value
        value = value[:m.start()] + (env.get(m.group(1)) or m.group(2)) + value[m.end():]
    return value


def test_no_shipped_file_defaults_to_wildcard():
    tracked = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "install", "deploy", "ansible"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout.splitlines()
    assert tracked
    bad = re.compile(
        r"""(?:--forwarded-allow-ips(?:=|\s+)|(?:MMIT_)?FORWARDED_ALLOW_IPS\s*[:=]\s*|MMIT_FORWARDED_TRUSTED_CIDRS\s*[:=]\s*)["']?\*"""
    )
    found = []
    for rel in tracked:
        p = ROOT / rel
        if not p.is_file() or p.suffix == ".md":
            continue
        for n, line in enumerate(p.read_text(errors="ignore").splitlines(), 1):
            if bad.search(line):
                found.append(f"{rel}:{n}: {line.strip()}")
    assert not found
    for image in IMAGES:
        text = (ROOT / image).read_text()
        assert "COPY install/container/start-mmit.py /start-mmit.py" in text
        assert "/start-mmit.py" in next(l for l in text.splitlines() if l.startswith("CMD "))


def test_compose_trusts_only_bundled_nginx():
    c = compose()
    services = c["services"]
    net = c["networks"]["default"]["ipam"]["config"][0]
    subnet = ipaddress.ip_network(render_compose(net["subnet"]))
    nginx = ipaddress.ip_address(render_compose(services["nginx"]["networks"]["default"]["ipv4_address"]))
    app = ipaddress.ip_address(render_compose(services["mmit"]["networks"]["default"]["ipv4_address"]))
    assert subnet.is_private and nginx in subnet and app in subnet and nginx != app
    expr = services["mmit"]["environment"]["MMIT_FORWARDED_ALLOW_IPS"]
    assert render_compose(expr) == str(nginx)
    assert render_compose(expr, {"MMIT_NGINX_IP": "192.0.2.2"}) == "192.0.2.2"
    h = compose("deploy/container/compose.hardened.yml")
    assert render_compose(h["services"]["mmit"]["environment"]["MMIT_FORWARDED_ALLOW_IPS"]) == "127.0.0.1"



@pytest.mark.parametrize("image", IMAGES)
def test_image_default_ignores_forwarded_headers_from_direct_client(image, tmp_path):
    addr = external_address()
    with run_image(image, tmp_path) as (port, _):
        assert ask(addr, port) == {"client": addr, "scheme": "http"}
        assert ask("127.0.0.1", port) == {"client": "192.0.2.44", "scheme": "https"}
    if image == IMAGES[0]:
        key = tmp_path / "cac_proxy_key"
        original = key.read_text()
        assert original.strip()
        assert key.stat().st_mode & 0o777 == 0o600
        with run_image(image, tmp_path):
            assert key.read_text() == original


def test_configured_trusted_proxy_is_honoured(tmp_path):
    addr = external_address()
    with run_image(IMAGES[0], tmp_path, {"MMIT_FORWARDED_ALLOW_IPS": addr}) as (port, _):
        assert ask(addr, port) == {"client": "192.0.2.44", "scheme": "https"}
        assert ask("127.0.0.1", port) == {"client": "127.0.0.1", "scheme": "http"}
    other = tmp_path / "other"
    other.mkdir()
    cidr = str(ipaddress.ip_network(addr + "/32"))
    with run_image(IMAGES[1], other, {"MMIT_FORWARDED_TRUSTED_CIDRS": cidr}) as (port, _):
        assert ask(addr, port) == {"client": "192.0.2.44", "scheme": "https"}


@pytest.mark.parametrize("settings", [
    {"FORWARDED_ALLOW_IPS": "*"},
    {"MMIT_FORWARDED_ALLOW_IPS": "127.0.0.1,*"},
    {"MMIT_FORWARDED_ALLOW_IPS": "0.0.0.0/0"},
    {"MMIT_FORWARDED_ALLOW_IPS": "::/0"},
    {"MMIT_FORWARDED_ALLOW_IPS": "0.0.0.0/1,128.0.0.0/1"},
    {"MMIT_FORWARDED_ALLOW_IPS": "proxy.example.com"},
    {"MMIT_FORWARDED_ALLOW_IPS": "192.0.2.1", "MMIT_FORWARDED_TRUSTED_CIDRS": "192.0.2.2"},
])
def test_invalid_or_implicit_wildcard_refuses_startup(settings):
    r = subprocess.run(
        [sys.executable, str(ROOT / "install/container/start-mmit.py")],
        env=clean_env(**settings), capture_output=True, text=True, timeout=15,
    )
    assert r.returncode == 2, r.stderr


def test_explicit_wildcard_warns(tmp_path):
    addr = external_address()
    with run_image(IMAGES[1], tmp_path, {"MMIT_FORWARDED_ALLOW_IPS": "*"}) as (port, log):
        assert ask(addr, port)["client"] == "192.0.2.44"
        assert "WARNING" in log.read_text()


@pytest.mark.parametrize("runtime", ["docker", "podman-shim"])
@pytest.mark.parametrize("case", ["legacy", "current", "fresh", "overlap", "foreign", "external_container"])
def test_upgrade_recreates_old_network_and_keeps_volumes(case, runtime, tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    c = compose()
    if runtime == "docker":
        c["networks"]["default"]["name"] = "mmit_default"
    def resolve(v):
        if isinstance(v, dict):
            return {k: resolve(x) for k, x in v.items()}
        if isinstance(v, list):
            return [resolve(x) for x in v]
        if isinstance(v, str):
            return render_compose(v)
        return v
    (tmp_path / "compose.yaml").write_text(yaml.safe_dump(resolve(c), sort_keys=False))
    networks = {}
    subnet = "10.231.240.0/28" if case == "current" else "192.0.2.0/24"
    if case != "fresh":
        networks["mmit_default"] = {
            "project": "other" if case == "foreign" else "mmit",
            "subnet": subnet,
            "containers": {"mmit-nginx-1": "mmit"},
        }
        if case == "external_container":
            networks["mmit_default"]["containers"]["unrelated"] = ""
    if case == "overlap":
        networks["neighbour"] = {"project": "other", "subnet": "10.231.240.0/24", "containers": {}}
    (tmp_path / "networks.json").write_text(json.dumps(networks))
    fake = bindir / "docker"
    fake.write_text("#!" + sys.executable + "\n" + r'''
import json, os, sys
from pathlib import Path
T = Path(os.environ["FAKE_DIR"])
a = sys.argv[1:]
with open(T / "calls", "a") as f:
    f.write(" ".join(a) + "\n")
nf = T / "networks.json"
nets = json.loads(nf.read_text())
def done(code=0):
    sys.exit(code)
PODMAN = os.environ.get("FAKE_RUNTIME") != "docker"
if a == ["--version"]:
    print("podman version 6.2.1" if PODMAN else "Docker version 29.0.0")
    done()
if a[:1] == ["volume"] and PODMAN:
    done(0 if a == ["volume", "inspect", "mmit_mmit-data"] else 1)
if a[:1] == ["compose"]:
    cmd = a[1]
    if cmd == "config":
        print((T / "compose.yaml").read_text())
    elif cmd == "volume":
        if PODMAN:
            done(2)
        print("mmit_mmit-data")
    elif cmd == "down":
        nets.pop("mmit_default", None)
        nf.write_text(json.dumps(nets))
    done()
if a[:2] == ["network", "ls"]:
    print("\n".join(nets))
    done()
if a[:2] == ["network", "inspect"]:
    name = a[-1]
    if name not in nets:
        done(1)
    n = nets[name]
    if "--format" in a:
        fmt = a[a.index("--format") + 1]
        if ".Containers" in fmt:
            print(" ".join(n["containers"]))
        elif PODMAN:
            if ".IPAM" in fmt or ".Subnets" not in fmt:
                print("can't evaluate field IPAM in type types.NetworkInspectReport", file=sys.stderr)
                done(125)
            print(name + "|" + n["project"] + "||" + n["subnet"] + ",|" + n["project"])
        else:
            print(name + "|" + n["project"] + "|default|" + n["subnet"] + ",")
    done()
if a[:1] == ["inspect"]:
    for n in nets.values():
        if a[-1] in n["containers"]:
            print(n["containers"][a[-1]])
            done()
    done(1)
if a[:1] == ["run"]:
    for arg in a:
        if ":/out:z" in arg:
            (Path(arg.split(":/out:z")[0]) / "itops.db").write_text("test database")
        elif ":/b:z" in arg:
            pass
        elif ":/out" in arg or ":/b" in arg:
            done(125)
    print("ok")
    done()
if a[:1] == ["images"]:
    print("test-image")
done()
''')
    fake.chmod(0o755)
    curl = bindir / "curl"
    curl.write_text("#!/bin/sh\nprintf 200\n")
    curl.chmod(0o755)
    env = clean_env(
        FAKE_DIR=str(tmp_path),
        FAKE_RUNTIME=runtime,
        MMIT_UPGRADE_BACKUP_DIR=str(tmp_path / "backup"),
        MMIT_HEALTH_TRIES="1",
        PATH=str(bindir) + os.pathsep + os.environ.get("PATH", ""),
    )
    r = subprocess.run(["bash", str(ROOT / "install/container/upgrade.sh")], env=env, capture_output=True, text=True, timeout=30)
    calls = (tmp_path / "calls").read_text().splitlines()
    if case in ("overlap", "foreign", "external_container"):
        assert r.returncode != 0, r.stdout + r.stderr
        assert "compose down" not in calls
        assert not any(c.startswith("compose build") for c in calls)
        return
    assert r.returncode == 0, r.stdout + r.stderr
    assert "SUCCESS" in r.stdout
    assert ("compose down" in calls) == (case == "legacy")
    if case == "legacy":
        assert calls.index("compose build mmit") < calls.index("compose down") < calls.index("compose up -d --force-recreate mmit nginx")
    assert not any(c.startswith(("compose down -v", "volume rm", "volume prune")) for c in calls)
    runs = [c for c in calls if c.startswith("run ")]
    assert len(runs) == 2
    assert any(":/out:z " in c for c in runs)
    assert any(":/b:z " in c for c in runs)



@pytest.mark.parametrize("cert_dir", [None, "/srv/mmit-certs", "./certs"])
def test_compose_bind_mounts_use_shared_selinux_labels(cert_dir):
    c = compose()
    seen = 0
    for service in c["services"].values():
        for mount in service.get("volumes", []):
            rendered = render_compose(mount, {"MMIT_CERT_DIR": cert_dir} if cert_dir else {})
            parts = rendered.split(":")
            source, target = parts[0], parts[1]
            options = parts[2].split(",") if len(parts) > 2 else []
            if source.startswith((".", "/", "~")) or target == "/etc/ssl/mmit":
                seen += 1
                assert "z" in options and "Z" not in options, rendered
                if target == "/etc/ssl/mmit":
                    assert "ro" not in options, rendered
                else:
                    assert "ro" in options, rendered
    assert seen == 4
    node = compose("install/container/docker-compose.node.yml")
    assert node["services"]["mmit-container-agent"]["volumes"] == ["/var/run/docker.sock:/var/run/docker.sock:ro"]


# ---- Upload limits ----
MIB = 1024 * 1024
UPLOAD_NGINX = [
    "install/server/nginx-mmit.conf",
    "install/server/nginx-mmit-hardened.conf.template",
    "install/container/nginx.conf.template",
    "deploy/nginx/mmit-tls13.conf",
]
UPLOAD_ROUTES = {
    "/settings/backup/upload-restore": 128,
    "/settings/backup/restore-preview": 128,
    "/linux-scans/content/import": 128,
    "/netpatch/plans/123/fortigate/execute": 128,
    "/proposals/feed/import": 50,
    "/capture/123": 128,
    "/tickets/123/notes": 128,
    "/findings/123/evidence": 128,
}


def upload_locations(text):
    lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    text = "\n".join(lines).replace("co[n]f", "conf")
    out = []
    stack = []
    cur = ""
    for i, ch in enumerate(text):
        if ch == "{":
            stack.append((cur.strip(), i + 1))
            cur = ""
        elif ch == "}":
            head, start = stack.pop()
            if head.startswith("location "):
                out.append((head[len("location "):], text[start:i]))
            cur = ""
        elif ch == ";":
            cur = ""
        else:
            cur += ch
    return out


def match_upload_location(locations, path):
    best = None
    for selector, body in locations:
        if selector.startswith("= "):
            if path == selector[2:].strip():
                return selector, body
        elif selector.startswith("~ "):
            if re.search(selector[2:].strip(), path):
                # All upload regex locations here are disjoint.
                return selector, body
        elif path.startswith(selector):
            if best is None or len(selector) > len(best[0]):
                best = (selector, body)
    return best


def nginx_bytes(value):
    m = re.fullmatch(r"(\d+)([kKmM]?)", value.strip())
    assert m, value
    return int(m.group(1)) * {"": 1, "k": 1024, "m": MIB}[m.group(2).lower()]


@pytest.mark.parametrize("rel", UPLOAD_NGINX)
def test_nginx_upload_limits_match_app_and_preserve_settings(rel, monkeypatch):
    from app import security

    monkeypatch.delenv("MMIT_MAX_MULTIPART_BYTES", raising=False)
    text = (ROOT / rel).read_text()
    locations = upload_locations(text)
    default = nginx_bytes(re.search(r"(?m)^\s*client_max_body_size\s+(\S+);", text).group(1))
    assert default == 50 * MIB
    main = next(body for selector, body in locations if selector == "/" and "proxy_pass" in body)

    def settings(body):
        found = re.findall(r"(limit_req\s+[^;]+;|proxy_set_header\s+[^;]+;|proxy_pass\s+[^;]+;|proxy_read_timeout\s+[^;]+;|proxy_hide_header\s+[^;]+;|include\s+[^;]+;)", body)
        assert "add_header" not in body, "location-level add_header would drop inherited security headers"
        return [re.sub(r"\s+", " ", x).replace("co[n]f", "conf") for x in found]

    for path, file_mib in UPLOAD_ROUTES.items():
        selector, body = match_upload_location(locations, path)
        assert selector != "/", (rel, path)
        limit = nginx_bytes(re.search(r"client_max_body_size\s+(\S+);", body).group(1))
        app_request_limit = security._limit_for(path, "multipart/form-data; boundary=x")
        assert file_mib * MIB < limit <= (file_mib + 1) * MIB, (rel, path, limit)
        assert limit >= file_mib * MIB + 64 * 1024
        if file_mib == 128:
            assert limit >= app_request_limit
        assert settings(body) == settings(main), (rel, path)
        assert "proxy_request_buffering off;" in body
        assert "limit_conn mmit_upload_client 2;" in body
        assert "limit_conn mmit_upload_total 4;" in body

    for path in ("/", "/login", "/assets/import", "/linux-scans/content/check", "/tickets/123/notes/4/edit"):
        selector, body = match_upload_location(locations, path)
        assert selector == "/", (rel, path, selector)
        assert "client_max_body_size" not in body


def test_caddy_upload_limits_and_headers():
    text = (ROOT / "deploy/caddy/Caddyfile").read_text()
    large = re.search(r"@mmit_large_upload path_regexp (\S+)\s+request_body @mmit_large_upload \{\s+max_size (\d+)MiB", text)
    assert large
    feed = re.search(r"@mmit_feed_upload path /proposals/feed/import\s+request_body @mmit_feed_upload \{\s+max_size (\d+)MiB", text)
    assert feed
    for path, size in UPLOAD_ROUTES.items():
        limit = int(feed.group(1)) if path == "/proposals/feed/import" else (int(large.group(2)) if re.fullmatch(large.group(1), path) else 0)
        assert limit == size + 1, path
    assert not re.fullmatch(large.group(1), "/login")
    assert "not path_regexp" in text
    common = text.split("(mmit_proxy_headers) {", 1)[1].split("\n}", 1)[0]
    active = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    proxies = re.findall(r"reverse_proxy\s+\S+\s*\{\n(.*?)\n\s*\}", active, flags=re.S)
    assert proxies
    for proxy in proxies:
        assert "import mmit_proxy_headers" in proxy
    for directive in (
        "header_up Host {host}", "header_up X-Real-IP {remote_host}", "header_up X-Forwarded-For {remote_host}",
        "header_up X-Forwarded-Proto https", "header_up X-SSL-Client-Verify {mmit_client_verify}",
        "header_up -X-SSL-Client-SAN-UPN", "header_up X-MMIT-Proxy-Key {mmit_client_proxy_key}",
        "header_up -X_SSL_Client_Verify", "header_up -X_MMIT_Proxy_Key",
    ):
        assert directive in common


@pytest.fixture(scope="module")
def upload_app(tmp_path_factory):
    if not (shutil.which("nginx") or Path("/usr/sbin/nginx").exists()):
        pytest.skip("nginx is not installed")
    t = tmp_path_factory.mktemp("upload-proxy")
    data = t / "data"
    data.mkdir()
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", str(t / "server.key"), "-out", str(t / "server.crt")],
        check=True, capture_output=True,
    )
    (t / "key.conf").write_text('proxy_set_header X-MMIT-Proxy-Key "upload-test-proxy-key";\n')
    (t / "empty.conf").write_text("")
    (data / "cac_proxy_key").write_text("upload-test-proxy-key")
    (data / "cac_proxy_key").chmod(0o600)
    env = clean_env(
        ITOPS_DB=str(data / "t.db"), DATA_DIR=str(data), MMIT_DATA_DIR=str(data),
        ITOPS_POLLER="0", ITOPS_SCANNER="0", ITOPS_RUNNER="0", ITOPS_P4="0",
        PYTHONPATH=str(t) + os.pathsep + str(ROOT),
    )
    for k in ("MMIT_MAX_MULTIPART_BYTES", "MMIT_MAX_BODY_BYTES", "MMIT_MAX_UPLOAD_BYTES"):
        env.pop(k, None)
    # Keep the real routes, authentication, CSRF and size checks. Replace only content processing,
    # which would otherwise require a valid security-content bundle.
    (t / "upload_test_app.py").write_text(
        "from app import db\n"
        "from app.main import app\n"
        "from app.p4 import init13, mfa, sso\n"
        "from app.compliance import ssg_refresh\n"
        "mfa.user_needs_mfa_enroll = lambda u: False\n"
        "def received(data, *args, **kwargs):\n"
        "    return {'files': [], 'version': 'test', 'sha256': ''}\n"
        "ssg_refresh.import_bundle = received\n"
    )
    init = (
        "from app import db; from app.p4 import init13; db.init(); init13(); "
        "db.ex(\"INSERT INTO users(username,pw_hash,name,email,groups,platform_admin,active,source) VALUES(?,?,?,?,?,1,1,'local')\","
        "(\"uploadadmin\",db.hashpw(\"Upload-Test-password-12345!\"),\"Upload Admin\",\"uploadadmin@example.com\",\"Admin\"))"
    )
    r = subprocess.run([sys.executable, "-c", init], cwd=ROOT, env=env, capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stderr
    ap = free_port()
    log = t / "app.log"
    with open(log, "w") as f:
        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "upload_test_app:app", "--host", "127.0.0.1", "--port", str(ap),
             "--proxy-headers", "--forwarded-allow-ips=127.0.0.1"],
            cwd=ROOT, env=env, stdout=f, stderr=subprocess.STDOUT,
        )
        try:
            wait_http(f"http://127.0.0.1:{ap}/login", proc, log)
            yield t, ap
        finally:
            stop(proc)


@contextlib.contextmanager
def upload_nginx(t, ap, rel):
    np, hp = free_port(), free_port()
    s = (ROOT / rel).read_text()
    s = s.replace("listen 80 default_server;", f"listen 127.0.0.1:{hp};")
    s = re.sub(r"listen \[::\]:[^;]+;", "", s)
    s = re.sub(r"listen (?:443|@@HTTPS_PORT@@) ssl default_server;", f"listen 127.0.0.1:{np} ssl default_server;", s)
    s = s.replace("127.0.0.1:8080", f"127.0.0.1:{ap}")
    s = s.replace("http://127.0.0.1:@@APP_PORT@@", f"http://127.0.0.1:{ap}")
    s = s.replace("http://mmit:8080", f"http://127.0.0.1:{ap}")
    s = s.replace("/etc/ssl/mmit/mmit.crt", str(t / "server.crt")).replace("/etc/ssl/mmit/mmit.key", str(t / "server.key"))
    s = s.replace("/etc/nginx/mmit-tls.conf", str(ROOT / "install/tls/default.conf"))
    s = s.replace("/etc/nginx/mmit-cac-ssl.conf", str(t / "empty.conf"))
    s = s.replace("/etc/nginx/mmit-proxy-key.co[n]f", str(t / "key.con[f]"))
    s = s.replace("/etc/nginx/mmit-proxy-key.conf", str(t / "key.conf"))
    main = t / "nginx.conf"
    main.write_text(
        f"pid {t}/nginx.pid;\nerror_log {t}/nginx.log warn;\nevents {{ worker_connections 128; }}\nhttp {{\n"
        f"access_log off;\nclient_body_temp_path {t}/cb;\nproxy_temp_path {t}/pt;\nfastcgi_temp_path {t}/ft;\n"
        f"uwsgi_temp_path {t}/ut;\nscgi_temp_path {t}/st;\n" + s + "\n}\n"
    )
    binary = shutil.which("nginx") or "/usr/sbin/nginx"
    r = subprocess.run([binary, "-t", "-p", str(t), "-c", str(main)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    with open(t / "nginx-run.log", "w") as f:
        proc = subprocess.Popen([binary, "-p", str(t), "-c", str(main), "-g", "daemon off;"], stdout=f, stderr=subprocess.STDOUT)
        try:
            wait_http(f"https://127.0.0.1:{np}/login", proc, t / "nginx-run.log")
            yield np
        finally:
            stop(proc)


def upload_login(t, np):
    import ssl
    import http.cookiejar

    jar = http.cookiejar.CookieJar(policy=http.cookiejar.DefaultCookiePolicy())
    with httpx.Client(base_url=f"https://127.0.0.1:{np}", verify=ssl.create_default_context(cafile=str(t / "server.crt")), timeout=60, trust_env=False, cookies=jar) as c:
        page = c.get("/login")
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
        r = c.post("/login", data={"username": "uploadadmin", "password": "Upload-Test-password-12345!", "csrf_token": token})
        assert r.status_code in (302, 303), (r.status_code, r.text[:500])
        page = c.get("/linux-scans/content", follow_redirects=True)
        m = re.search(r'<meta name="csrf-token" content="([^"]+)"', page.text)
        if not m:
            m = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
        token = m.group(1) if m else c.cookies.get("csrf_token")
        assert token
        cookie = "; ".join(f"{k}={v}" for k, v in c.cookies.items())
        assert "session=" in cookie, (r.headers, cookie)
        return cookie, token


def tls_connection(t, np):
    import http.client
    import ssl

    ctx = ssl.create_default_context(cafile=str(t / "server.crt"))
    return http.client.HTTPSConnection("127.0.0.1", np, context=ctx, timeout=180)


def send_upload(t, np, path, size, cookie=None, token=None, form_token=False):
    boundary = "mmit-upload-boundary"
    filename = "feed.json" if path == "/proposals/feed/import" else "ssg-test-ds.xml"
    head = b""
    if form_token:
        head += f'--{boundary}\r\nContent-Disposition: form-data; name="csrf_token"\r\n\r\n{token}\r\n'.encode()
    head += f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode()
    tail = f"\r\n--{boundary}--\r\n".encode()
    headers = {
        "Content-Type": f"multipart/form-data; boundary={boundary}",
        "Content-Length": str(len(head) + size + len(tail)),
        "Accept": "application/json",
    }
    if cookie:
        headers["Cookie"] = cookie
    if token and not form_token:
        headers["X-CSRF-Token"] = token
    c = tls_connection(t, np)
    try:
        c.putrequest("POST", path)
        for k, v in headers.items():
            c.putheader(k, v)
        c.endheaders()
        try:
            c.send(head)
            start = b"[]" if path == "/proposals/feed/import" else b""
            if start:
                c.send(start)
            remaining = size - len(start)
            chunk = (b" " if start else b"\0") * MIB
            while remaining:
                part = chunk if remaining >= len(chunk) else chunk[:remaining]
                c.send(part)
                remaining -= len(part)
            c.send(tail)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        r = c.getresponse()
        return r.status, r.read().decode(errors="replace"), dict(r.getheaders())
    finally:
        c.close()


def test_real_upload_boundaries_through_nginx(upload_app):
    t, ap = upload_app
    with upload_nginx(t, ap, "install/server/nginx-mmit.conf") as np:
        cookie, token = upload_login(t, np)

        status, body, _ = send_upload(t, np, "/proposals/feed/import", 50 * MIB, cookie, token)
        assert status in (302, 303), (status, body)
        status, body, _ = send_upload(t, np, "/proposals/feed/import", 50 * MIB + 1, cookie, token)
        assert status == 413, (status, body)
        assert json.loads(body)["detail"] == f"Upload exceeds {50 * MIB} bytes"

        status, body, headers = send_upload(t, np, "/linux-scans/content/import", 128 * MIB, cookie, token, form_token=True)
        assert status in (302, 303), (status, body)
        lowered = {k.lower(): v for k, v in headers.items()}
        assert lowered.get("x-content-type-options") == "nosniff"

        status, body, _ = send_upload(t, np, "/linux-scans/content/import", 128 * MIB + 1, cookie, token)
        assert status == 413, (status, body)
        assert json.loads(body)["detail"] == f"Upload exceeds {128 * MIB} bytes"

        # Other routes retain the default 50 MiB proxy limit.
        c = tls_connection(t, np)
        try:
            c.putrequest("POST", "/assets/import")
            c.putheader("Content-Length", str(51 * MIB))
            c.endheaders()
            assert c.getresponse().status == 413
        finally:
            c.close()


@pytest.mark.parametrize("rel", UPLOAD_NGINX)
def test_real_proxy_refuses_unauthenticated_large_upload_before_body(upload_app, rel):
    t, ap = upload_app
    with upload_nginx(t, ap, rel) as np:
        for extra in ({}, {"Authorization": "Bearer invalid"}):
            c = tls_connection(t, np)
            try:
                c.putrequest("POST", "/settings/backup/upload-restore")
                c.putheader("Content-Type", "multipart/form-data; boundary=x")
                c.putheader("Content-Length", str(100 * MIB))
                for k, v in extra.items():
                    c.putheader(k, v)
                c.endheaders()
                r = c.getresponse()
                body = r.read().decode(errors="replace")
                assert r.status == 401, (rel, r.status, body, (t / "nginx.log").read_text()[-2000:])
                assert json.loads(body)["detail"] == "Sign in to upload files"
            finally:
                c.close()
        stored = [p for p in (t / "cb").rglob("*") if p.is_file()] if (t / "cb").exists() else []
        assert not stored
