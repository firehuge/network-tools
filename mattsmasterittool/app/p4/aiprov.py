"""Optional AI provider (B-23): one OpenAI-compatible chat-completions adapter and the egress guard.

Off by default. Nothing is sent anywhere unless a platform admin turns AI on and points it at a local server or a customer-chosen endpoint. The guard
resolves the host once, pins the connection to a resolved address (no DNS rebinding), refuses redirects, allows plain http only to loopback, and in the
default local_only mode refuses any address that is not loopback, link-local or private. The bearer token is read at call time from the environment
variable named by ai_key_ref and is never stored or shown."""
from __future__ import annotations
import os, json, time, socket, ssl, ipaddress, http.client
from dataclasses import dataclass
from urllib.parse import urlsplit
from ..db import q

DEFAULTS = {"ai_allow_hosts": "", "ai_base_url": "", "ai_ca_file": "", "ai_egress": "local_only", "ai_enabled": "off", "ai_golden_min_agreement": "0.85",
            "ai_key_ref": "", "ai_max_prompt_chars": "24000", "ai_max_runs_per_day": "200", "ai_model": "", "ai_org_operated_hosts": "", "ai_package_prompts": "off",
            "ai_killed": "off", "ai_kill_by": "", "ai_kill_reason": "", "ai_kill_ts": "",
            "ai_provider": "openai_compat", "ai_run_retention_days": "365", "ai_template_version": "v1", "ai_tenant_optin": "off", "ai_timeout_s": "120"}
_DOC = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]   # documentation ranges count as public
RESOLVER = None   # test hook: callable(host) -> [ip strings]
TRANSPORT = None  # test hook: callable(url, ip, body_bytes, headers, timeout_s) -> (status, text)

def cfg():
    rows = {r["k"]: r["v"] for r in q("SELECT k, v FROM settings WHERE k LIKE 'ai_%'")}
    return {k: (rows.get(k) or d) for k, d in DEFAULTS.items()}

def is_local(ip):
    a = ipaddress.ip_address(ip)
    if a.is_unspecified or a.is_multicast or any(a in n for n in _DOC): return False
    return a.is_loopback or a.is_link_local or a.is_private

def _resolve(host):
    if RESOLVER: return list(RESOLVER(host))
    try: ipaddress.ip_address(host); return [host]
    except ValueError: pass
    return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)})

def _hosts(s): return {h.strip().lower() for h in (s or "").split(",") if h.strip()}

@dataclass
class Egress:
    ok: bool; reason: str; host: str = ""; ip: str = ""; local: bool = False; licensed_ok: bool = False

def check_egress(url, c=None):
    """Decide whether MMIT may call url. Returns Egress(ok, reason, host, pinned ip, local, licensed_ok)."""
    c = c or cfg(); u = urlsplit(url or "")
    if u.scheme not in ("http", "https") or not u.hostname: return Egress(False, "the endpoint must be an http or https URL")
    host = u.hostname.lower()
    try: ips = _resolve(host)
    except OSError: return Egress(False, f"{host} does not resolve", host)
    if not ips: return Egress(False, f"{host} does not resolve", host)
    try: local = all(is_local(i) for i in ips)
    except ValueError: return Egress(False, "the resolver returned an invalid address", host)
    if u.scheme == "http" and not all(ipaddress.ip_address(i).is_loopback for i in ips): return Egress(False, "plain http is allowed only to this machine (loopback); use https", host)
    mode = c.get("ai_egress") or "local_only"
    if mode == "allowlist":
        if host not in _hosts(c.get("ai_allow_hosts")) and not local: return Egress(False, f"{host} is not in the allowed hosts list", host)
    elif not local: return Egress(False, f"{host} resolves to a public address and the policy is local only", host)
    return Egress(True, "allowed" + (" (local)" if local else " (allowlisted)"), host, ips[0], local, local or host in _hosts(c.get("ai_org_operated_hosts")))

class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, ip, port, timeout, context):
        super().__init__(host, port, timeout=timeout, context=context); self._ip = ip
    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)

def _post(url, ip, body, headers, timeout, cafile=""):
    if TRANSPORT: return TRANSPORT(url, ip, body, headers, timeout)
    u = urlsplit(url); port = u.port or (443 if u.scheme == "https" else 80); path = (u.path or "/") + (("?" + u.query) if u.query else "")
    if u.scheme == "https":
        ctx = ssl.create_default_context(cafile=cafile or None); cn = _PinnedHTTPS(u.hostname, ip, port, timeout, ctx)
    else: cn = http.client.HTTPConnection(ip, port, timeout=timeout)
    try:
        cn.request("POST", path, body=body, headers=dict(headers, Host=u.netloc)); r = cn.getresponse(); return r.status, r.read(4_000_000).decode("utf-8", "replace")
    finally: cn.close()

@dataclass
class ProviderResult:
    text: str; model: str; model_digest: str; tokens_in: int; tokens_out: int; latency_ms: int

class ProviderError(Exception): pass

class OpenAICompat:
    name = "openai_compat"
    def __init__(self, c=None): self.c = c or cfg()
    def complete(self, messages, *, json_schema=None, max_tokens=1200, timeout_s=None, temperature=0.0):
        c = self.c
        if c.get("ai_killed") == "on": raise ProviderError("AI review is halted by admin kill switch")
        base = (c["ai_base_url"] or "").rstrip("/"); url = base + "/chat/completions"
        eg = check_egress(url, c)
        if not eg.ok: raise ProviderError("egress refused: " + eg.reason)
        hdr = {"Content-Type": "application/json", "Accept": "application/json"}
        key = os.environ.get(c["ai_key_ref"]) if c.get("ai_key_ref") else None
        if key: hdr["Authorization"] = "Bearer " + key
        body = {"model": c["ai_model"] or "default", "messages": messages, "temperature": temperature, "max_tokens": max_tokens, "stream": False}
        if json_schema: body["response_format"] = {"type": "json_schema", "json_schema": {"name": "proposal", "strict": True, "schema": json_schema}}
        t0 = time.time(); to = int(timeout_s or c["ai_timeout_s"] or 120)
        try:
            st, txt = _post(url, eg.ip, json.dumps(body).encode(), hdr, to, c.get("ai_ca_file"))
            if st == 400 and json_schema:   # server does not accept response_format: retry once without it and rely on validation
                body.pop("response_format"); st, txt = _post(url, eg.ip, json.dumps(body).encode(), hdr, to, c.get("ai_ca_file"))
        except (OSError, http.client.HTTPException) as e: raise ProviderError(f"endpoint unreachable ({type(e).__name__})")
        if 300 <= st < 400: raise ProviderError("the endpoint answered with a redirect; redirects are not followed")
        if st != 200: raise ProviderError(f"the endpoint answered HTTP {st}")
        try:
            j = json.loads(txt); out = j["choices"][0]["message"]["content"]; use = j.get("usage") or {}
        except (ValueError, KeyError, IndexError, TypeError): raise ProviderError("the endpoint did not return a chat-completions response")
        return ProviderResult(out or "", j.get("model") or body["model"], str(j.get("system_fingerprint") or "unknown"), int(use.get("prompt_tokens") or 0),
                              int(use.get("completion_tokens") or 0), int((time.time() - t0) * 1000))

def provider(c=None):
    c = c or cfg()
    if c.get("ai_provider") != "openai_compat": raise ProviderError("unknown provider")
    return OpenAICompat(c)
