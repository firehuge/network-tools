"""Allowlisted READ-ONLY evidence collectors for Palo Alto / FortiGate.

Only ops present in MANUAL_PLANS allowlists may run. No shell eval of user input.
Never marks checklist Compliant — attaches redacted evidence and leaves human review.
"""
from __future__ import annotations
import json, time
from dataclasses import dataclass, asdict
from typing import Optional, Callable, Any
import httpx

from .catalog import MANUAL_PLANS
from .redact import redact_config

@dataclass
class CollectResult:
    plan_id: str
    op: str
    channel: str  # api | ssh | none
    status: str   # ok | auth_denied | timeout | error | unsupported | skipped_human
    http_status: Optional[int]
    body: str
    error: str
    ts: float
    human_decision_required: bool = True

    def sanitized(self):
        d = asdict(self)
        d["body"] = redact_config(d.get("body") or "")[:50000]
        d["error"] = redact_config(d.get("error") or "")[:500]
        return d

def _allowlist_index(vendor: str):
    """op -> allowlisted entry (must be unique across plans for a vendor)."""
    idx = {}
    for p in MANUAL_PLANS.get(vendor, []):
        for a in p.get("allowlisted") or []:
            op = a.get("op")
            if not op:
                continue
            if op in idx and idx[op] != a:
                raise RuntimeError(f"duplicate allowlisted op {op}")
            idx[op] = {**a, "plan_id": p["id"], "human_decision": p.get("human_decision", True), "mode": p["mode"]}
    return idx

def allowed_ops(vendor: str):
    return sorted(_allowlist_index(vendor).keys())

def _pan_api(base, key, cmd_xml, verify, transport=None, timeout=15):
    with httpx.Client(verify=verify, timeout=timeout, transport=transport) as c:
        # Prefer X-PAN-KEY; also accept key= query for older appliances
        r = c.get(f"{base}/api/", params={"type": "op", "cmd": cmd_xml, "key": key},
                  headers={"X-PAN-KEY": key})
        return r.status_code, r.text

def _fgt_api(base, key, path, method="GET", verify=False, transport=None, timeout=15, vdom=None):
    h = {"Authorization": f"Bearer {key}"}
    params = {"vdom": vdom} if vdom else {}
    with httpx.Client(verify=verify, timeout=timeout, transport=transport) as c:
        if method.upper() != "GET":
            raise RuntimeError("only GET allowlisted for Forti evidence")
        r = c.get(f"{base}{path}", headers=h, params=params)
        return r.status_code, r.text

def _ssh_exec(host, port, user, password, command, timeout=15):
    """Execute a single allowlisted show/get command over SSH (no shell metachar injection — command is constant)."""
    # Reject anything that looks like chaining — allowlist constants must be plain
    if any(x in command for x in (";", "|", "&", "`", "$(", "\n", "\r")):
        raise RuntimeError("refusing non-allowlisted SSH command shape")
    import paramiko
    cl = paramiko.SSHClient()
    from .. import sshpin; sshpin.apply(cl, host, port or 22)
    cl.connect(host, port=port or 22, username=user, password=password, timeout=min(timeout, 20),
               look_for_keys=False, allow_agent=False)
    try:
        from ..ssh_exec import exec_validated_ssh
        _, o, e = exec_validated_ssh(cl, command, timeout=timeout)
        out = o.read().decode(errors="replace")
        err = e.read().decode(errors="replace")
        return (out or err or "").strip()
    finally:
        cl.close()

def collect_op(vendor: str, op: str, *, host: str, port: int, method: str, cr: dict,
               verify_tls: bool = False, transport=None, ssh_exec: Optional[Callable] = None,
               timeout: float = 15.0) -> CollectResult:
    """Run one allowlisted op. transport/ssh_exec are test seams (mock)."""
    idx = _allowlist_index(vendor)
    if op not in idx:
        return CollectResult(plan_id="", op=op, channel="none", status="unsupported",
                             http_status=None, body="", error=f"op {op!r} not in allowlist", ts=time.time())
    entry = idx[op]
    plan_id = entry["plan_id"]
    if entry.get("mode") == "human":
        return CollectResult(plan_id=plan_id, op=op, channel="none", status="skipped_human",
                             http_status=None, body="", error="human/process plan — no device command",
                             ts=time.time())
    base = f"https://{host}:{port or 443}"
    key = cr.get("api_key") or cr.get("key") or cr.get("token") or ""
    try:
        if method == "api" and vendor == "paloalto" and entry.get("cmd_xml"):
            code, text = _pan_api(base, key, entry["cmd_xml"], verify_tls, transport=transport, timeout=timeout)
            st = "error"
            if code in (401, 403):
                st = "auth_denied"
            elif code == 200:
                if 'status="error"' in text or "status='error'" in text:
                    low = text.lower()
                    st = "auth_denied" if any(x in low for x in ("invalid", "unauthorized", "forbidden", "not authorized", "key")) else "error"
                elif 'status="success"' in text or "<result" in text or text.strip():
                    st = "ok"
            elif code >= 400:
                st = "error"
            return CollectResult(plan_id=plan_id, op=op, channel="api", status=st, http_status=code,
                                 body=text, error="" if st == "ok" else text[:300], ts=time.time())
        if method == "api" and vendor == "fortinet" and entry.get("api_path"):
            if (entry.get("method") or "GET").upper() != "GET":
                return CollectResult(plan_id=plan_id, op=op, channel="api", status="unsupported",
                                     http_status=None, body="", error="non-GET not allowlisted", ts=time.time())
            code, text = _fgt_api(base, key, entry["api_path"], "GET", verify_tls, transport=transport,
                                  timeout=timeout, vdom=cr.get("vdom"))
            st = "ok" if code == 200 else ("auth_denied" if code in (401, 403) else "error")
            return CollectResult(plan_id=plan_id, op=op, channel="api", status=st, http_status=code,
                                 body=text, error="" if st == "ok" else text[:300], ts=time.time())
        if method == "ssh" and entry.get("ssh"):
            runner = ssh_exec or _ssh_exec
            text = runner(host, port or 22, cr.get("username") or "", cr.get("password") or "", entry["ssh"], timeout=timeout)
            return CollectResult(plan_id=plan_id, op=op, channel="ssh", status="ok", http_status=None,
                                 body=text or "", error="", ts=time.time())
        return CollectResult(plan_id=plan_id, op=op, channel=method, status="unsupported",
                             http_status=None, body="", error=f"no {method} binding for op", ts=time.time())
    except httpx.TimeoutException as e:
        return CollectResult(plan_id=plan_id, op=op, channel=method, status="timeout",
                             http_status=None, body="", error=str(e)[:200], ts=time.time())
    except Exception as e:
        msg = f"{type(e).__name__}: {e}"
        st = "auth_denied" if any(x in msg.lower() for x in ("auth", "401", "403", "credential", "unauthorized")) else "error"
        if "timed out" in msg.lower() or "timeout" in msg.lower():
            st = "timeout"
        return CollectResult(plan_id=plan_id, op=op, channel=method, status=st,
                             http_status=None, body="", error=msg[:300], ts=time.time())

def collect_plan(vendor: str, plan_id: str, *, host: str, port: int, method: str, cr: dict,
                 verify_tls: bool = False, transport=None, ssh_exec=None, timeout: float = 15.0):
    plans = {p["id"]: p for p in MANUAL_PLANS.get(vendor, [])}
    p = plans.get(plan_id)
    if not p:
        return [CollectResult(plan_id=plan_id, op="", channel="none", status="unsupported",
                              http_status=None, body="", error="unknown plan", ts=time.time())]
    if p.get("mode") == "human" or not p.get("allowlisted"):
        return [CollectResult(plan_id=plan_id, op="", channel="none", status="skipped_human",
                              http_status=None, body="", error=p.get("why_manual") or "human only",
                              ts=time.time())]
    out = []
    for a in p["allowlisted"]:
        out.append(collect_op(vendor, a["op"], host=host, port=port, method=method, cr=cr,
                              verify_tls=verify_tls, transport=transport, ssh_exec=ssh_exec, timeout=timeout))
    return out

def collect_all_evidence(vendor: str, *, host: str, port: int, method: str, cr: dict,
                         verify_tls: bool = False, transport=None, ssh_exec=None, timeout: float = 15.0):
    """Run every evidence-mode plan for vendor (skips pure human plans)."""
    results = []
    for p in MANUAL_PLANS.get(vendor, []):
        if p.get("mode") == "human":
            results.append(CollectResult(plan_id=p["id"], op="", channel="none", status="skipped_human",
                                         http_status=None, body="", error=p.get("why_manual") or "",
                                         ts=time.time()))
            continue
        results.extend(collect_plan(vendor, p["id"], host=host, port=port, method=method, cr=cr,
                                    verify_tls=verify_tls, transport=transport, ssh_exec=ssh_exec, timeout=timeout))
    return results
