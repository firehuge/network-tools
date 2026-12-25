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


def audit_ai_egress_governance() -> dict:
    """NIST AI RMF 1.0, EO 14110, OMB M-24-10 & ISO/IEC 42001 AI Egress, Model Provenance & Guardrail Governance Auditor."""
    from datetime import datetime, timezone

    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    c = cfg()
    enabled = str(c.get("ai_enabled") or "off").lower() == "on"
    egress = str(c.get("ai_egress") or "local_only").lower()
    base_url = str(c.get("ai_base_url") or "").strip()
    allow_hosts = _hosts(c.get("ai_allow_hosts") or "")
    killed = str(c.get("ai_killed") or "off").lower() == "on"

    try:
        max_runs = int(c.get("ai_max_runs_per_day") or 200)
    except Exception:
        max_runs = 0
    try:
        retention_days = int(c.get("ai_run_retention_days") or 365)
    except Exception:
        retention_days = 0
    try:
        min_agree = float(c.get("ai_golden_min_agreement") or 0.85)
    except Exception:
        min_agree = 0.0

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    if enabled:
        u = urlsplit(base_url)
        host_l = (u.hostname or "").lower()
        is_loopback = host_l in ("127.0.0.1", "localhost", "::1")
        if u.scheme.lower() != "https" and not is_loopback:
            _add(
                "critical",
                "NIST SC-8 / AI RMF",
                "AI_EGRESS_INSECURE_HTTP",
                "settings:ai_base_url",
                f"AI provider endpoint '{base_url or '(empty)'}' uses non-HTTPS transport to a non-loopback host.",
                "Enforce https:// for all non-loopback AI provider endpoints with verified TLS certificates.",
            )
        if egress != "local_only" and not allow_hosts:
            _add(
                "critical",
                "NIST SC-7 / OMB M-24-10",
                "AI_EGRESS_UNRESTRICTED_PUBLIC",
                "settings:ai_egress",
                f"AI egress mode is '{egress}' with an empty ai_allow_hosts allowlist.",
                "Set ai_egress=local_only or pin explicit approved hostnames in ai_allow_hosts.",
            )
        if min_agree < 0.70:
            _add(
                "high",
                "NIST AI RMF MEASURE-2",
                "AI_GOLDEN_AGREEMENT_LOW",
                "settings:ai_golden_min_agreement",
                f"AI golden evaluation minimum agreement threshold ({min_agree:.2f}) is below 0.70.",
                "Raise ai_golden_min_agreement to at least 0.80 to prevent unverified model drift.",
            )
        if max_runs <= 0 or max_runs > 5000:
            _add(
                "medium",
                "NIST SC-5 / ISO 42001",
                "AI_QUOTA_UNBOUNDED",
                "settings:ai_max_runs_per_day",
                f"AI daily run budget ({max_runs}) is unbounded or exceeds 5000 runs/day.",
                "Set a bounded ai_max_runs_per_day quota (e.g., 200-1000) to prevent runaway API spend.",
            )
        if retention_days < 90:
            _add(
                "medium",
                "NIST AU-11 / EO 14110",
                "AI_AUDIT_RETENTION_SHORT",
                "settings:ai_run_retention_days",
                f"AI run provenance retention ({retention_days}d) is below the 90-day minimum.",
                "Set ai_run_retention_days to at least 365 days for auditability.",
            )
        if killed:
            _add(
                "low",
                "NIST AI RMF GOVERN-1",
                "AI_KILL_SWITCH_ACTIVE",
                "settings:ai_killed",
                "AI kill switch is active while ai_enabled is still on.",
                "Disable ai_enabled or clear ai_killed after incident review completes.",
            )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST AI RMF 1.0 (GOVERN / MAP / MEASURE / MANAGE)",
            "ISO/IEC 42001 AI Management System",
            "OMB M-24-10 & EO 14110 AI Safety Governance",
        ],
        "summary": {
            "score": score,
            "grade": grade,
            "ai_enabled": enabled,
            "ai_egress_mode": egress,
            "kill_switch_active": killed,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _ai_egress_governance_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# AI Egress, Model Provenance & Guardrail Governance Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **State:** ai_enabled={s['ai_enabled']}, egress={s['ai_egress_mode']}, kill_switch={s['kill_switch_active']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | AI RMF / SC-7 | CLEAN | aiprov | Zero AI egress, quota, retention, or guardrail findings |")
    return chr(10).join(lines) + chr(10)
