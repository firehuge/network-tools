#!/usr/bin/env python3
"""Start the MMIT container. Forwarded headers are trusted only from explicitly listed proxies."""
import importlib.util
import ipaddress
import os
import sys

PRIMARY = "MMIT_FORWARDED_ALLOW_IPS"
ALIAS = "MMIT_FORWARDED_TRUSTED_CIDRS"


def fail(message):
    print("mmit: " + message, file=sys.stderr)
    raise SystemExit(2)


def normalize(raw, name, allow_wildcard):
    raw = raw.strip()
    if raw == "*":
        if allow_wildcard:
            return "*"
        fail(f"{name}=* is refused. To trust every peer, set {PRIMARY}=* explicitly.")
    if raw.lower() in ("none", "off", "false"):
        return ""
    result = []
    networks = []
    for item in raw.split(","):
        item = item.strip()
        if "*" in item:
            fail(f"{name}: a wildcard inside a list is refused. Use explicit IP addresses or CIDRs.")
        try:
            if "/" in item:
                net = ipaddress.ip_network(item, strict=True)
            else:
                ip = ipaddress.ip_address(item)
                if getattr(ip, "scope_id", None):
                    raise ValueError("scoped address")
                net = ipaddress.ip_network(str(ip))
        except ValueError:
            fail(f"{name}: invalid IP address or CIDR: {item!r}.")
        if net.prefixlen == 0:
            fail(f"{name}: {item} trusts every peer and is refused. To do that, set {PRIMARY}=* explicitly.")
        networks.append(net)
        value = str(net) if "/" in item else str(net.network_address)
        if value not in result:
            result.append(value)
    for version in (4, 6):
        grouped = [n for n in networks if n.version == version]
        if any(n.prefixlen == 0 for n in ipaddress.collapse_addresses(grouped)):
            fail(f"{name}: the list trusts every IPv{version} peer and is refused. To do that, set {PRIMARY}=* explicitly.")
    return ",".join(result)


def resolve(env):
    primary = env.get(PRIMARY, "")
    alias = env.get(ALIAS, "")
    if primary.strip():
        value = normalize(primary, PRIMARY, True)
        if alias.strip() and normalize(alias, ALIAS, True) != value:
            fail(f"{PRIMARY} and {ALIAS} disagree. Set only one of them.")
    elif alias.strip():
        value = normalize(alias, ALIAS, True)
    else:
        value = "127.0.0.1"
        legacy = env.get("FORWARDED_ALLOW_IPS", "")
        if legacy.strip():
            if "*" in legacy:
                fail(f"FORWARDED_ALLOW_IPS containing a wildcard is not an explicit MMIT setting and is refused. Set {PRIMARY} to the proxy's address.")
            print(f"mmit: ignoring FORWARDED_ALLOW_IPS; set {PRIMARY} to the proxy's address.", file=sys.stderr)

    if value == "*":
        print(
            f"mmit: WARNING: {PRIMARY if primary.strip() else ALIAS}=* trusts forwarded headers from every peer. "
            "Any client that can reach the application can fake its address. Set it to the proxy's address only.",
            file=sys.stderr,
        )
    if "/" in value:
        spec = importlib.util.find_spec("uvicorn")
        supported = False
        if spec and spec.origin:
            path = os.path.join(os.path.dirname(spec.origin), "middleware", "proxy_headers.py")
            try:
                with open(path, encoding="utf-8") as f:
                    supported = "ip_network" in f.read()
            except OSError:
                supported = False
        if not supported:
            fail("The installed uvicorn does not support CIDR ranges for trusted proxies. Use individual IP addresses or upgrade uvicorn (0.31 or newer).")
    return value


def main():
    if len(sys.argv) != 2:
        fail("usage: start-mmit.py LISTEN_ADDRESS")
    env = os.environ.copy()
    value = resolve(env)
    port = env.get("MMIT_PORT") or "8080"
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        fail("MMIT_PORT must be a TCP port between 1 and 65535.")
    # Keep the application-level resolver, when present, consistent with uvicorn.
    shared = value if value else "none"
    env["FORWARDED_ALLOW_IPS"] = shared
    if env.get(ALIAS, "").strip():
        env[ALIAS] = shared
    args = [
        sys.executable, "-m", "uvicorn", "app.main:app",
        "--host", sys.argv[1], "--port", port,
        "--no-server-header", "--proxy-headers",
        "--forwarded-allow-ips=" + shared,
    ]
    os.execvpe(sys.executable, args, env)


if __name__ == "__main__":
    main()
