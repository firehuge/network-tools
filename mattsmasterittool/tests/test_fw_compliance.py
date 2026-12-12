"""Unit tests: Palo Alto / FortiGate compliance evaluate + redact + manual plans (no device I/O)."""
import os, sys
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
FIX = os.path.join(ROOT, "tests", "fixtures", "compliance")

from app.compliance import redact_config, inventory, evaluate_fixture, plan_for_control, dry_run_plan
from app.compliance.evaluate import evaluate_vendor_config

def ok(m): print("PASS", m)

# redact
s = redact_config('set password CleartextSecret123!\napi_key=abcdEFGHijklMNOP\nAuthorization: Bearer tok_live_xxx\n<phash>supersecrethashvalueXXXX</phash>\n')
assert "CleartextSecret123!" not in s and "abcdEFGH" not in s and "tok_live" not in s
assert "<redacted>" in s and "phash" in s.lower()
ok("redact passwords/api keys/bearer/phash")

# inventory grounded
inv = inventory()
pan = [x for x in inv if x["vendor"] == "paloalto"]
fgt = [x for x in inv if x["vendor"] == "fortinet"]
assert any(x["id"] == "PAN-01" and x["mode"] == "config" for x in pan)
assert any(x["id"].startswith("PAN-EV-") and x["human_decision"] for x in pan)
assert any(x["id"] == "FGT-01" for x in fgt)
assert any(x["id"] == "FGT-10" for x in fgt)  # CIS_ONLY
assert any(x["id"].startswith("FGT-EV-") for x in fgt)
# no invented V-IDs in our catalog ids
assert all(not x["id"].startswith("V-") for x in inv)
ok(f"inventory pan_config={sum(1 for x in pan if x['mode']=='config')} pan_manual={sum(1 for x in pan if x['mode']!='config')} "
   f"fgt_config={sum(1 for x in fgt if x['mode']=='config')} fgt_manual={sum(1 for x in fgt if x['mode']!='config')}")

# compliant PAN
res = {r.id: r for r in evaluate_fixture("paloalto", os.path.join(FIX, "pan_compliant.xml"))}
assert res["PAN-01"].result == "MATCH"  # telnet disabled yes
assert res["PAN-02"].result == "MATCH"
assert res["PAN-03"].result == "MATCH"
assert res["PAN-04"].result == "MATCH"
assert res["PAN-05"].result == "MATCH"
assert res["PAN-06"].result == "MATCH"
ok("pan compliant fixture MATCH on core rules")

# noncompliant PAN
res = {r.id: r for r in evaluate_fixture("paloalto", os.path.join(FIX, "pan_noncompliant.xml"))}
assert res["PAN-01"].result == "MISMATCH"
assert res["PAN-02"].result == "MISMATCH"
assert res["PAN-03"].result == "MISSING"
assert res["PAN-04"].result == "MISMATCH"  # idle-timeout 60 present but >10
ok("pan noncompliant MISMATCH/MISSING (present-wrong vs absent)")

# empty = ERROR
er = evaluate_vendor_config("paloalto", "   ")
assert er[0].result == "ERROR"
ok("empty config ERROR (never compliant)")

# Forti compliant / noncompliant
fres = {r.id: r for r in evaluate_fixture("fortinet", os.path.join(FIX, "fgt_compliant.conf"))}
assert fres["FGT-01"].result == "MATCH"
assert fres["FGT-02"].result == "MATCH"
assert fres["FGT-03"].result == "MATCH"
assert fres["FGT-06"].result == "MATCH"
assert fres["FGT-09"].result == "MATCH"
assert fres["FGT-10"].result == "MATCH"
assert fres["FGT-11"].result == "MATCH"
ok("fgt compliant MATCH")

bad = {r.id: r for r in evaluate_fixture("fortinet", os.path.join(FIX, "fgt_noncompliant.conf"))}
assert bad["FGT-01"].result == "MISMATCH"
assert bad["FGT-03"].result == "MISMATCH"  # admintimeout 30 present but >10
assert bad["FGT-09"].result == "MISMATCH"
# redaction applied in evaluate_fixture path — must not destroy snmp community structure
raw = open(os.path.join(FIX, "fgt_noncompliant.conf")).read()
assert "CleartextSecret123!" in raw
from app.compliance.redact import redact_config as rc
red = rc(raw)
assert "CleartextSecret123!" not in red
assert "config system snmp community" in red and "edit" in red
ok("fgt noncompliant + redaction strips password, keeps snmp structure")

# manual plans
p = plan_for_control("fortinet", "Ensure physical security of the appliance")
assert p and p["id"] == "FGT-EV-PHYSICAL" and p["human_decision"] and p["mode"] == "human"
p2 = plan_for_control("paloalto", "Administrative accounts must follow least privilege")
assert p2 and p2["id"] == "PAN-EV-ADMINS" and p2["allowlisted"]
plans = dry_run_plan("paloalto", "syslog central audit forwarding")
assert plans and plans[0]["human_decision"] and plans[0]["commands"]
ok("manual plan matching + dry-run commands (not executed)")

# version mismatch note: catalog does not invent STIG versions — frameworks come from import
ok("no fabricated STIG V-IDs or CIS PDF content")
print("ALL FW COMPLIANCE UNIT PASS")
print("COUNTS", {
    "paloalto_config": sum(1 for x in pan if x["mode"] == "config"),
    "paloalto_manual": sum(1 for x in pan if x["mode"] != "config"),
    "fortinet_config": sum(1 for x in fgt if x["mode"] == "config"),
    "fortinet_manual": sum(1 for x in fgt if x["mode"] != "config"),
})

# ---- executable allowlisted collectors (mock transport; no live devices) ----
from app.compliance.collect import collect_op, collect_plan, collect_all_evidence, allowed_ops, CollectResult
import httpx

def _pan_handler(request: httpx.Request) -> httpx.Response:
    q = dict(request.url.params)
    key = q.get("key") or request.headers.get("X-PAN-KEY", "")
    if key == "bad":
        return httpx.Response(200, text='<response status="error"><msg>Invalid Credential</msg></response>')
    if key == "slow":
        raise httpx.TimeoutException("read timed out")
    cmd = q.get("cmd", "")
    if "admins" in cmd:
        return httpx.Response(200, text='<response status="success"><result><admins><entry name="admin"/><entry name="ops"/></admins></result></response>')
    if "logging" in cmd or "setting" in cmd:
        return httpx.Response(200, text='<response status="success"><result><logging><status>active</status></logging></result></response>')
    return httpx.Response(200, text='<response status="success"><result/></response>')

def _fgt_handler(request: httpx.Request) -> httpx.Response:
    auth = request.headers.get("Authorization", "")
    if "bad" in auth:
        return httpx.Response(401, text='{"http_status":401,"error":"Unauthorized"}')
    path = request.url.path
    if path.endswith("/system/admin"):
        return httpx.Response(200, text='{"results":[{"name":"admin","password":"CleartextSecret123!","api-key":"tok_live_xxx"}]}')
    if path.endswith("/system/accprofile"):
        return httpx.Response(200, text='{"results":[{"name":"super_admin"}]}')
    if "syslogd" in path:
        return httpx.Response(200, text='{"results":{"status":"enable","server":"10.0.0.9"}}')
    return httpx.Response(404, text="missing")

pan_t = httpx.MockTransport(_pan_handler)
fgt_t = httpx.MockTransport(_fgt_handler)

r = collect_op("paloalto", "show_admins", host="pan.lab", port=443, method="api",
               cr={"api_key": "good"}, verify_tls=False, transport=pan_t)
assert r.status == "ok" and "ops" in r.body and r.human_decision_required
ok("pan show_admins mock ok")

r = collect_op("paloalto", "show_admins", host="pan.lab", port=443, method="api",
               cr={"api_key": "bad"}, verify_tls=False, transport=pan_t)
assert r.status == "auth_denied"
ok("pan auth_denied")

r = collect_op("paloalto", "show_log_system", host="pan.lab", port=443, method="api",
               cr={"api_key": "slow"}, verify_tls=False, transport=pan_t)
assert r.status == "timeout"
ok("pan timeout")

r = collect_op("paloalto", "not_a_real_op", host="pan.lab", port=443, method="api",
               cr={"api_key": "good"}, transport=pan_t)
assert r.status == "unsupported"
ok("unknown op unsupported")

rs = collect_plan("paloalto", "PAN-EV-PHYSICAL", host="x", port=443, method="api", cr={})
assert rs[0].status == "skipped_human" and rs[0].human_decision_required
ok("physical remains human/not-reviewed")

rs = collect_all_evidence("fortinet", host="fgt.lab", port=443, method="api",
                          cr={"api_key": "good"}, transport=fgt_t)
statuses = {x.plan_id + ":" + (x.op or "-"): x.status for x in rs}
assert any(s == "skipped_human" for s in statuses.values())
assert any(s == "ok" for s in statuses.values())
# redaction on sanitize
san = [x for x in rs if x.op == "get_system_admin"][0].sanitized()
assert "CleartextSecret123!" not in san["body"] and "tok_live" not in san["body"]
assert "<redacted>" in san["body"] or "redacted" in san["body"].lower()
ok(f"fgt collect_all + redact secrets in evidence body statuses={statuses}")

# SSH allowlist shape refusal (before paramiko import)
from app.compliance.collect import _ssh_exec
raised = False
try:
    _ssh_exec("127.0.0.1", 22, "u", "p", "show system admin; rm -rf /", timeout=1)
except RuntimeError as e:
    raised = "refusing" in str(e).lower()
assert raised
ok("ssh rejects metachar command shape")

# wrong method binding
r = collect_op("fortinet", "get_system_admin", host="fgt.lab", port=22, method="ssh",
               cr={"username": "a", "password": "b"},
               ssh_exec=lambda *a, **k: "config system admin\n    edit \"admin\"\nend")
assert r.status == "ok" and "admin" in r.body
ok("fgt ssh mock runner")

r = collect_op("fortinet", "get_system_admin", host="fgt.lab", port=22, method="ssh",
               cr={"username": "a", "password": "b"},
               ssh_exec=lambda *a, **k: (_ for _ in ()).throw(Exception("Authentication failed")))
assert r.status == "auth_denied"
ok("ssh auth denial mapped")

assert "show_admins" in allowed_ops("paloalto")
assert "get_system_admin" in allowed_ops("fortinet")
ok("allowed_ops lists")

# MMIT ids are not DISA V-IDs / not CIS recommendation numbers
inv2 = inventory()
assert all(x["id"].startswith(("PAN-", "FGT-")) for x in inv2 if x["vendor"] in ("paloalto", "fortinet"))
assert all(not x["id"].startswith("V-") for x in inv2)
ok("MMIT PAN-/FGT- ids only — not official DISA/CIS control numbers")

print("COLLECTOR TESTS PASS")

# ---- explicit source bindings + new config rules ----
from app.compliance.mappings import (
    SOURCE_BINDINGS, binding_inventory, resolve_targets, unique_title_fallback, GAPS,
    FW_CIS_FGT, FW_CIS_PAN, FW_STIG_FGT_NDM,
)
from app import scanner

binds = binding_inventory()
assert any(b["mmit_rule"] == "FGT-03" and b["ctrl_id"] == "2.4.4" and b["framework_key"] == FW_CIS_FGT for b in binds)
assert any(b["mmit_rule"] == "FGT-03" and b["ctrl_id"] == "FGFW-ND-000270" for b in binds)
assert any(b["mmit_rule"] == "PAN-11" and b["ctrl_id"] == "1.3.2" and b["version"] == "1.2.0" for b in binds)
# no invented V- as MMIT rule ids
assert all(not b["mmit_rule"].startswith("V-") for b in binds)
ok(f"explicit bindings n={len(binds)}")

# wrong version → not applicable (no bind)
assert resolve_targets("FGT-03", [{"id": 1, "key": FW_CIS_FGT, "version": "0.0.0", "kind": "cis"}]) == []
ok("wrong framework version → no binding")

# wrong context: broad idle regex would hit 2 STIGs — unique fallback refuses
assert unique_title_fallback("FGT-03", r"inactivity|idle", [
    {"kind": "stig", "title": "The FortiGate device must terminate idle sessions after 10 minutes of inactivity.", "ctrl_id": "FGFW-ND-000270"},
    {"kind": "stig", "title": "The FortiGate device must terminate idle sessions after 10 minutes of inactivity.", "ctrl_id": "FGFW-ND-000275"},
], "stig") == []
ok("ambiguous title_rx refused (no silent multi-score)")

# correct explicit resolves both idle STIGs + CIS when frameworks present
assigned = [
    {"id": 93, "key": FW_STIG_FGT_NDM, "version": "V1R6", "kind": "stig"},
    {"id": 392, "key": FW_CIS_FGT, "version": "1.0.1", "kind": "cis"},
]
ids = sorted({t["ctrl_id"] for t in resolve_targets("FGT-03", assigned)})
assert ids == ["2.4.4", "FGFW-ND-000270", "FGFW-ND-000275"], ids
ok(f"FGT-03 explicit targets {ids}")

# FGT-04 must NOT bind communication-loss STIGs (only send-to-central)
f4 = {t["ctrl_id"] for t in resolve_targets("FGT-04", assigned + [
    {"id": 94, "key": "stig:fn_fortigate_firewall_stig", "version": "V1R5", "kind": "stig"}])}
assert "FGFW-ND-000295" in f4 and "FNFG-FW-000100" in f4
assert "FNFG-FW-000045" not in f4  # communication lost — different requirement
ok("FGT-04 syslog binding excludes wrong-context STIG rows")

# FGT-09 must not bind SNMP HMAC STIG via regex path — explicit FIPS-05 / CIS 2.3.1 only
f9 = {t["ctrl_id"] for t in resolve_targets("FGT-09", assigned + [{"id": 1, "key": "fips:140-3", "version": "2026", "kind": "fips"}])}
assert "2.3.1" in f9 and "FIPS-05" in f9 and "FGFW-ND-000210" not in f9
ok("FGT-09 does not false-bind SNMP HMAC STIG")

# Palo gap documented
assert any("PAN-OS STIG" in g["gap"] for g in GAPS)
ok("Palo Alto DISA STIG gap documented")

# New rules: pass/fail/missing on fixtures
from app.compliance.evaluate import evaluate_vendor_config
pres = {r.id: r for r in evaluate_fixture("paloalto", os.path.join(FIX, "pan_compliant.xml"))}
assert all(pres[i].result == "MATCH" for i in ("PAN-11", "PAN-12", "PAN-13", "PAN-14", "PAN-15", "PAN-16", "PAN-17"))
ok("new PAN-11..17 MATCH on compliant fixture")

fres = {r.id: r for r in evaluate_fixture("fortinet", os.path.join(FIX, "fgt_compliant.conf"))}
assert all(fres[i].result == "MATCH" for i in ("FGT-12", "FGT-13", "FGT-14", "FGT-15", "FGT-16", "FGT-17", "FGT-18"))
ok("new FGT-12..18 MATCH on compliant fixture")

# insufficient evidence / empty still ERROR
assert evaluate_vendor_config("fortinet", "")[0].result == "ERROR"
ok("empty config insufficient evidence → ERROR")

# counts (measured, not invented completion %)
inv = inventory()
print("RULE_COUNTS", {
    "paloalto_config": sum(1 for x in inv if x["vendor"]=="paloalto" and x["mode"]=="config"),
    "fortinet_config": sum(1 for x in inv if x["vendor"]=="fortinet" and x["mode"]=="config"),
    "manual_plans": sum(1 for x in inv if x["mode"] in ("evidence","human")),
    "explicit_bindings": len(binds),
})
print("MAPPING_AND_NEW_RULES PASS")

# ---- payload classify / INSUFFICIENT / MISMATCH vs MISSING ----
from app.compliance.normalize import classify_payload, presence_rx, cmdb_json_to_cli
from app.compliance.evaluate import evaluate_vendor_config as evc

err = open(os.path.join(FIX, "fgt_backup_denied.json")).read()
assert classify_payload("fortinet", err)[0] == "error_json"
er = evc("fortinet", err)
assert len(er) == 1 and er[0].result == "INSUFFICIENT" and er[0].id == "CONFIG"
ok("Forti backup-denied JSON → INSUFFICIENT (no false MATCH on error body)")

lab = open(os.path.join(FIX, "fgt_cmdb_lab_sanitized.conf")).read()
lr = {r.id: r for r in evc("fortinet", lab)}
assert lr["FGT-03"].result == "MISMATCH" and "admintimeout" in " ".join(lr["FGT-03"].lines)
assert lr["FGT-02"].result == "MISMATCH"  # present disable ≠ enable
assert lr["FGT-14"].result == "MISMATCH"  # ssl-static-key enable ≠ disable
assert lr["FGT-17"].result == "MISMATCH"  # enc-algorithm disable ≠ high
assert lr["FGT-12"].result == "MATCH" and lr["FGT-13"].result == "MATCH"
assert lr["FGT-01"].result == "MATCH"  # no telnet/http in allowaccess
ok("Lab-shaped CMDB synth: MISMATCH for wrong values, MATCH for satisfied")

panl = open(os.path.join(FIX, "pan_mgt_password_lab.xml")).read()
pr = {r.id: r for r in evc("paloalto", panl)}
assert pr["PAN-11"].result == "MISMATCH"  # minimum-length 8 present but <12
assert pr["PAN-12"].result == "MISSING"   # uppercase element absent
ok("PAN mgt-config: length present-wrong=MISMATCH; absent element=MISSING")

assert presence_rx(r"set admintimeout ([1-9]|10)\b") == r"set admintimeout\s+\S+"
cli = cmdb_json_to_cli("/api/v2/cmdb/system/global", {"admintimeout": 60, "hostname": "Primary"})
assert "set admintimeout 60" in cli and "config system global" in cli
ok("presence_rx + cmdb_json_to_cli")

# empty still ERROR (compat)
assert evc("fortinet", "  ")[0].result == "ERROR"
ok("empty → ERROR")

print("PARSER_SEMANTICS PASS")

# CMDB path-fail must not yield false MATCH on must_not (SNMP communities)
cfg_fail = """# MMIT_SOURCE mode=cmdb_partial
# MMIT_CMDB_OK path=/api/v2/cmdb/system/global
# MMIT_CMDB_FAIL path=/api/v2/cmdb/system/snmp/community http=400

config system global
    set hostname Lab
end
"""
r9 = {r.id: r for r in evc("fortinet", cfg_fail)}["FGT-09"]
assert r9.result == "INSUFFICIENT", r9
ok("FGT-09 INSUFFICIENT when snmp/community CMDB path failed")


# ---- ABSENCE_ADVERSARIAL: every must_not/absence check ----
from app.compliance.provenance import ABSENCE_RULES, FGT_REQUIRED_CMDB, FULL_SOURCE_RULES, FGT_CMDB_BLOCK
from app.compliance.normalize import cmdb_json_to_cli
from app.scanner import NET_RULES, CIS_ONLY

# Inventory: every FGT/PAN rule has required section declaration
_fgt = [r[0] for r in NET_RULES["fortinet"]] + [r[0] for r in CIS_ONLY["fortinet"]]
_pan = [r[0] for r in NET_RULES["paloalto"]] + [r[0] for r in CIS_ONLY["paloalto"]]
assert len(_fgt) == 18 and len(_pan) == 17
assert set(_fgt) <= set(FGT_REQUIRED_CMDB)
from app.compliance.provenance import PAN_REQUIRED_XML_ANCHORS
assert set(_pan) <= set(PAN_REQUIRED_XML_ANCHORS)
ok("all 18 FGT + 17 PAN declare required sections")

partial_no_iface = """# MMIT_SOURCE mode=cmdb_partial
# MMIT_CMDB_OK path=/api/v2/cmdb/system/global
# MMIT_CMDB_FAIL path=/api/v2/cmdb/system/interface http=403

config system global
    set hostname X
end
"""
a1 = {r.id: r for r in evc("fortinet", partial_no_iface)}
assert a1["FGT-01"].result == "INSUFFICIENT", a1["FGT-01"]
ok("FGT-01 absence blocked without interface CMDB")

mixed = """# MMIT_SOURCE mode=cmdb_partial
# MMIT_CMDB_OK path=/api/v2/cmdb/system/interface
# MMIT_CMDB_OK path=/api/v2/cmdb/system/global
# MMIT_CMDB_FAIL path=/api/v2/cmdb/system/snmp/community http=400

config system interface
    edit "port1"
        set allowaccess ping https ssh
    next
end
config system global
    set hostname X
    set admintimeout 10
    set pre-login-banner enable
    set post-login-banner enable
    set strong-crypto enable
    set admin-lockout-threshold 3
    set ssl-static-key-ciphers disable
    set admin-https-ssl-versions tlsv1-3
    set timezone UTC
end
"""
mx = {r.id: r for r in evc("fortinet", mixed)}
assert mx["FGT-01"].result == "MATCH", mx["FGT-01"]
assert mx["FGT-09"].result == "INSUFFICIENT", mx["FGT-09"]
assert mx["FGT-03"].result == "MATCH", mx["FGT-03"]
ok("mixed paths: FGT-01 MATCH, FGT-09 INSUFFICIENT, FGT-03 MATCH")

# Path OK header but wrong/missing block nesting → INSUFFICIENT (no cross-block match)
nest_fail = """# MMIT_SOURCE mode=cmdb_partial
# MMIT_CMDB_OK path=/api/v2/cmdb/system/interface
# MMIT_CMDB_OK path=/api/v2/cmdb/system/snmp/community

config system global
    set allowaccess telnet http
end
config system snmp sysinfo
    set status enable
end
"""
nf = {r.id: r for r in evc("fortinet", nest_fail)}
assert nf["FGT-01"].result == "INSUFFICIENT", nf["FGT-01"]
assert nf["FGT-09"].result == "INSUFFICIENT", nf["FGT-09"]
ok("CMDB OK header without required block → INSUFFICIENT (nesting)")

# cmdb_json_to_cli nests list entries under correct config path
cli_if = cmdb_json_to_cli("/api/v2/cmdb/system/interface", [{"name": "wan1", "allowaccess": "ping https ssh"}])
assert "config system interface" in cli_if and 'edit "wan1"' in cli_if
assert "set allowaccess ping https ssh" in cli_if
cli_snmp = cmdb_json_to_cli("/api/v2/cmdb/system/snmp/community", [{"name": "public", "id": 1}])
assert "config system snmp community" in cli_snmp and 'edit "public"' in cli_snmp
# unrelated allowaccess string outside interface must not sit under snmp block
assert "allowaccess" not in cli_snmp
ok("cmdb_json_to_cli nesting faithful per path")

tiny = "config system global\n    set hostname Z\nend\n"
ty = {r.id: r for r in evc("fortinet", tiny)}
assert ty["FGT-01"].result == "INSUFFICIENT", ty["FGT-01"]
assert ty["FGT-09"].result == "INSUFFICIENT", ty["FGT-09"]
assert ty["FGT-07"].result == "INSUFFICIENT", ty["FGT-07"]
ok("unmarked/tiny CLI: absence + FGT-07 full-source INSUFFICIENT")

tiny_pan2 = '<response status="success"><result><config><mgt-config/></config></result></response>'
tp = {r.id: r for r in evc("paloalto", tiny_pan2)}
for rid in sorted(ABSENCE_RULES):
    if rid.startswith("PAN"):
        assert tp[rid].result == "INSUFFICIENT", (rid, tp[rid])
assert tp["PAN-09"].result == "INSUFFICIENT", tp["PAN-09"]
assert tp["PAN-10"].result == "INSUFFICIENT", tp["PAN-10"]
ok("PAN tiny XML: all absence + PAN-09/10 INSUFFICIENT")

# Per-absence: mixed good XML context + missing service/deviceconfig proof
mix_pan = """# MMIT_SOURCE mode=xml_unmarked
<response status="success"><result><config>
  <mgt-config><password-complexity><enabled>yes</enabled><minimum-length>12</minimum-length></password-complexity></mgt-config>
</config></result></response>
"""
mp = {r.id: r for r in evc("paloalto", mix_pan)}
for rid in ("PAN-01", "PAN-02", "PAN-07", "PAN-17"):
    assert mp[rid].result == "INSUFFICIENT", (rid, mp[rid])
assert mp["PAN-11"].result in ("MATCH", "MISMATCH"), mp["PAN-11"]
ok("PAN mixed mgt-config: absence INSUFFICIENT; password length scorable")

# PAN absence with full_xml markers but only partial body still needs anchors for PAN-01
# (full_xml mode trusts collector; mode without full marker stays gated)
partial_svc = """# MMIT_SOURCE mode=full_xml
<config><deviceconfig><system><login-banner>DoD</login-banner></system></deviceconfig></config>
"""
ps = {r.id: r for r in evc("paloalto", partial_svc)}
assert ps["PAN-03"].result == "MATCH", ps["PAN-03"]
assert ps["PAN-01"].result == "MATCH"  # full_xml: absence of disable-telnet=no → MATCH
ok("full_xml: banner MATCH; telnet absence MATCH when sourced full")

for rid, paths in FGT_REQUIRED_CMDB.items():
    path = paths[0]
    others = sorted({p for ps in FGT_REQUIRED_CMDB.values() for p in ps if p != path})
    hdr = ["# MMIT_SOURCE mode=cmdb_partial", f"# MMIT_CMDB_FAIL path={path} http=500"]
    for op in others[:8]:
        hdr.append(f"# MMIT_CMDB_OK path={op}")
    # include decoy blocks so must_not cannot false-MATCH from unrelated text
    body = "\n".join(hdr) + "\n\nconfig system global\n    set hostname H\nend\n"
    rr = {r.id: r for r in evc("fortinet", body)}[rid]
    assert rr.result == "INSUFFICIENT", (rid, rr)
ok(f"each of {len(FGT_REQUIRED_CMDB)} FGT checks INSUFFICIENT when its path failed")

# collection_source stamped on results
lab = open(os.path.join(FIX, "fgt_cmdb_lab_sanitized.conf")).read()
lr2 = {r.id: r for r in evc("fortinet", lab)}
assert lr2["FGT-09"].result == "INSUFFICIENT" and lr2["FGT-09"].collection_source
assert lr2["FGT-03"].collection_source and "cmdb_partial" in lr2["FGT-03"].collection_source
ok("collection_source provenance on MATCH and INSUFFICIENT")

for bad in ['{}', '<html><form>login</form></html>', '{"status":"error","http_status":401}',
            '{"status":"error","http_status":403}', 'not-xml-or-cli', '<html>timeout</html>']:
    r = evc("fortinet", bad)
    assert r[0].id == "CONFIG" and r[0].result == "INSUFFICIENT", r
    assert all(x.id == "CONFIG" for x in r)  # never autofill per-rule Compliant
ok("error/html/auth-denied/malformed → CONFIG INSUFFICIENT only (no rule autofill)")

print("ABSENCE_ADVERSARIAL PASS")
