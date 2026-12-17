"""B-64 deterministic config-evidence extractor: rule registry, evaluation and the per-control evidence record (no AI).

Pipeline: stored backup or live pull -> cfgfacts.Doc (raw SHA-256, redaction, vendor parse with line numbers) -> rule function -> record
{control, asset, source_kind, artifact{id, sha256, redacted_sha256, collected_at}, rule_pack, profile, params_used, facts, verdict, reason, citations, method, ai, signoff}.
net_proofs.run_asset stores it in the shared evidence store (linux_evid_*, domain='network') as a PROPOSAL: the row stays needs-review until a person e-signs,
with the proposed verdict pre-filled. Verdicts: pass, fail, review (needs-review), na (not applicable), error (insufficient input, never scored as pass).

Organization lists (approved services, authorized flows, admin rosters, ...) are LISTS: a platform admin sets them on /network-evidence (setting net_list:<key>), or a
B-05 profile parameter of the same key supplies them. A rule that needs an unset list returns needs-review with what MMIT found. Nothing here hard-codes an
organization value, opens a socket or imports an AI module."""
from __future__ import annotations
import json, re
from .cfgfacts import Doc, Insufficient, facts as _facts, PARSER, sha

PACK = "b64-1"
LISTS = {   # key: label (alphabetical)
    "access_downlink_ports": "Switch ports that face access devices (root guard expected); also found by port description",
    "allocated_prefixes": "Prefixes allocated to each BGP customer (CE) peer",
    "approved_inbound_services": "Approved inbound services (ACL / AFM entries)",
    "approved_mgmt_services": "Approved management services (e.g. ssh, https, netconf)",
    "approved_services": "Approved device services and virtual-server profiles",
    "approved_services_ppsm": "Approved applications / services (PPSM list)",
    "approved_suites": "Approved IKE / IPsec / TLS algorithms",
    "authorized_audit_roles": "Login classes allowed to change logging",
    "authorized_egress_services": "Authorized outbound services",
    "authorized_flows": "Authorized inbound flows (rule names, or from>to:application)",
    "authorized_full_access_admins": "Administrator accounts allowed full access or CLI diagnostics (FortiGate)",
    "authorized_groups": "Authorized multicast groups",
    "authorized_log_roles": "Login classes allowed to read logs",
    "authorized_maintenance_roles": "Admin profiles allowed to perform maintenance (FortiGate)",
    "authorized_update_classes": "Login classes allowed to update software (maintenance)",
    "authorized_vpn_peers": "Authorized VPN peer addresses",
    "external_interfaces": "External (untrusted) interfaces; blank = by name or description",
    "external_zones": "External (untrusted) zones; blank = zones named untrust, outside, internet, external",
    "multicast_interfaces": "Interfaces allowed to run PIM",
    "noc_prefixes": "NOC / management source prefixes",
}
RULES = {}   # rule_id -> (vendors, fn)

def rule(rid, *vendors):
    def deco(fn):
        RULES[rid] = (vendors, fn); return fn
    return deco

def handles(rid, vendor): return rid in RULES and vendor in RULES[rid][0]

class Ctx:
    def __init__(self, doc, nums, lists, meta=None):
        self.doc, self._nums, self._lists, self.used, self.meta = doc, nums or {}, lists or {}, {}, meta
        self._facts = None
    def num(self, k, d):
        v = self._nums.get(k, d); self.used[k] = v; return v
    def lst(self, k):
        v = self._lists.get(k); self.used[k] = v; return v
    def facts(self, key=None):
        if self._facts is None: self._facts = _facts(self.doc)
        return [f for f in self._facts if key is None or f["fact"] == key]

def R(verdict, reason, found=(), lines=(), ctx=None):
    return {"verdict": verdict, "reason": reason, "facts": list(found), "lines": sorted({int(n) for n in lines if n}), "ctx": ctx}

def list_values(asset=None):
    """{key: sorted list or None}. Setting net_list:<key> first, then a B-05 profile parameter of that key."""
    from ..db import q
    out = {}
    try: from ..p4 import profiles as _pf
    except Exception: _pf = None
    for k in LISTS:
        raw = (q("SELECT v FROM settings WHERE k=?", (f"net_list:{k}",), one=True) or {}).get("v")
        vals = None
        if raw and raw.strip(): vals = sorted({x.strip() for x in re.split(r"[\n,]+", raw) if x.strip()}, key=str.lower)
        elif _pf:
            try:
                pv = _pf.param(asset, k, None)[0]
                if isinstance(pv, (list, tuple)) and pv: vals = sorted({str(x) for x in pv}, key=str.lower)
            except Exception: pass
        out[k] = vals
    return out

def evaluate(rid, doc, nums=None, lists=None, asset_id=None, profile=None, meta=None):
    """-> evidence record (dict). Never raises: a parser or rule failure is verdict 'error'.
    meta is MMIT's own capture history for the device ({now, pulls, versions, jobs, live_differs}); only rules about backups read it (FGFW-ND-000185)."""
    ctx = Ctx(doc, nums, lists, meta)
    try: res = RULES[rid][1](ctx)
    except Insufficient as e: res = R("error", f"insufficient input: {e}")
    except Exception as e: res = R("error", f"the rule could not read this configuration ({type(e).__name__}); not scored")
    cites = [c for c in (doc.cite(n) for n in res["lines"]) if c]
    prop = res["verdict"] if res["verdict"] in ("pass", "fail", "na") else None
    rec = {"control": rid, "asset": asset_id, "source_kind": doc.source_kind, "artifact": doc.artifact(), "rule_pack": PACK, "parser": PARSER, "profile": profile,
            "params_used": {k: ctx.used[k] for k in sorted(ctx.used)}, "facts": res["facts"], "verdict": res["verdict"], "reason": res["reason"], "citations": cites,
            "method": "deterministic", "ai": {"enabled": False}, "signoff": {"state": "proposed" if prop else "needs-review", "proposed_by": "rule:" + PACK, "proposed_verdict": prop}}
    if meta and res.get("ctx"): rec["context"] = res["ctx"]   # outside decision_key: the evaluation time must not ask for a new signature
    return rec

def dumps(rec): return json.dumps(rec, sort_keys=True, indent=1, ensure_ascii=False)

def excerpt(rec):
    """Numbered cited lines from the redacted artifact, for the evidence page and the checklist."""
    a = rec["artifact"]
    head = f"# {rec['control']}  verdict={rec['verdict']}  backup sha256={a['sha256']}  redacted sha256={a['redacted_sha256']}  collected {a['collected_at'] or 'live'}"
    body = [f"{c['line']:>6}: {c['text']}" for c in rec["citations"]] or ["(no matching configuration lines)"]
    return "\n".join([head] + body)

def parse(raw, vendor, **kw):
    """Doc, or None with the reason when the input cannot be parsed."""
    try: return Doc(raw, vendor, **kw), None
    except Insufficient as e: return None, str(e)

def _noline(x):
    if isinstance(x, dict): return {k: _noline(v) for k, v in x.items() if k != "line"}
    if isinstance(x, list): return [_noline(v) for v in x]
    return x

def decision_key(rec):
    """Hash of what a reviewer signs: verdict, reason, found values, cited line texts, limits/lists used and the rule pack.
    Line numbers and the backup hash are left out, so a backup whose only change is elsewhere does not ask for a new signature."""
    d = {k: rec.get(k) for k in ("control", "verdict", "reason", "params_used", "profile", "rule_pack")}
    d["facts"] = _noline(rec.get("facts")); d["cited"] = [c.get("text") for c in rec.get("citations") or []]
    return sha(dumps(d))

def show(found, n=12):
    """Short, alphabetical rendering of found values for a reason line."""
    vals = sorted({str(v) for v in found}, key=str.lower)
    return ", ".join(vals[:n]) + (f" (+{len(vals) - n} more)" if len(vals) > n else "") if vals else "none"

from . import b64_asa, b64_f5, b64_forti, b64_ios, b64_ios_sw, b64_junos, b64_junos_fw, b64_pan, b64_pan_ndm  # noqa: E402,F401  (registers the vendor rules)
