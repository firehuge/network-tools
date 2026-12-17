"""B-64 Windows controls: one handler per control kind. A handler reads facts through the Ctx and returns R(verdict, reason, found, cites).

reg          registry values (reg export first, then the [Registry Values] of secedit)    audit      auditpol subcategories
policy       secedit [System Access] / [Kerberos Policy]                                  userright  secedit [Privilege Rights]
hand         one handler per check name (features, services, firewall, BitLocker, TPM, accounts, groups ...)
fact         an effective-state value read from Get-NetFirewallProfile / Get-MpPreference / Get-MpComputerStatus / laps
review       no automatic decision: the facts that exist are attached and a person decides
A value that was not collected is 'error' (insufficient), never 'fail' and never 'pass'."""
from __future__ import annotations
import datetime as dt, re
from . import parse as P, sids
from .bundle import Insufficient
from .core import handler, R, S, HANDLERS

def _n(s): return re.sub(r"\s+", " ", str(s)).strip().lower()

# ---------------------------------------------------------------- registry
def expect_text(q):
    if "any" in q: return " or ".join(str(x) for x in q["any"])
    if "min" in q: return f">= {q['min']}"
    if "max" in q: return f"<= {q['max']}" + (" and not 0" if q.get("nonzero") else "")
    if "kv" in q: return ", ".join(f"{a}={b}" for a, b in sorted(q["kv"].items()))
    if "prefix" in q: return f"text starting '{q['prefix'][:40]}...'"
    return f"'{q.get('str')}'"

def _num(v):
    if isinstance(v, bool): return int(v)
    if isinstance(v, int): return v
    try: return int(str(v).strip(), 0)
    except (TypeError, ValueError): return None

def value_ok(q, kind, val):
    if "kv" in q:
        have = {}
        for part in re.split(r"[,;]", str(val)):
            if "=" in part: a, _, b = part.partition("="); have[a.strip().lower()] = b.strip().lower()
        return all(have.get(a.lower()) == b.lower() for a, b in q["kv"].items())
    if "prefix" in q: return _n(val).startswith(_n(q["prefix"]))
    if "str" in q:
        if kind == "multi_sz": return sorted(_n(x) for x in val) == sorted(_n(x) for x in q["str"].split()) or _n(" ".join(val)) == _n(q["str"])
        return _n(val) == _n(q["str"])
    n = _num(val) if kind != "multi_sz" else None
    if n is None: return False
    if "any" in q: return n in q["any"]
    if "min" in q: return n >= q["min"]
    if "max" in q: return n <= q["max"] and not (q.get("nonzero") and n == 0)
    return False

def reg_lookup(ctx, hive, path, name):
    """-> (state, kind, value, file, line). state: found | absent | uncovered"""
    st, rv, f = ctx.reg.get(hive, path, name)
    if st == "found": return "found", rv.kind, rv.value, f, rv.line
    if st == "absent" or st == "uncovered":
        if hive == "HKLM" and ctx.inf:
            hit = ctx.inf_reg.get((P.norm_key("HKLM\\" + path).lower(), name.lower()))
            if hit: return "found", hit[0], hit[1], ctx.inf_path, hit[2]
        return st, None, None, None, None
    return st, None, None, None, None

def _check_reqs(ctx, reqs):
    verdicts, found, cites, msgs = [], [], [], []
    for q in reqs:
        label = f"{q['hive']}\\{q['path']}\\{q['name']}"
        st, kind, val, f, ln = reg_lookup(ctx, q["hive"], q["path"], q["name"])
        if st == "uncovered": verdicts.append("error"); msgs.append(f"{label} was not collected"); continue
        if st == "absent":
            found.append(S(label, None))
            if q["hive"] != "HKLM": verdicts.append("review"); msgs.append(f"{label} is not set for the collecting user (a per-user setting: other users are not covered)")
            elif q.get("absent_ok"): verdicts.append("pass"); msgs.append(f"{label} is not set (the default is compliant)")
            else: verdicts.append("fail"); msgs.append(f"{label} is not set (expected {expect_text(q)})")
            continue
        shown = val if not isinstance(val, list) else " ".join(val)
        found.append(S(label, shown, f, ln)); cites.append((f, ln))
        ok = value_ok(q, kind, val)
        if q["hive"] != "HKLM": verdicts.append("review" if ok else "fail"); msgs.append(f"{label} = {shown} for the collecting user only" if ok else f"{label} = {shown} (expected {expect_text(q)})")
        elif ok: verdicts.append("pass"); msgs.append(f"{label} = {shown}")
        else: verdicts.append("fail"); msgs.append(f"{label} = {shown} (expected {expect_text(q)})")
    return verdicts, found, cites, msgs

def _agg(verdicts, msgs, found, cites, ok_word="all values match"):
    if "error" in verdicts: v = "error"
    elif "fail" in verdicts: v = "fail"
    elif "review" in verdicts: v = "review"
    else: v = "pass"
    shown = [m for m, x in zip(msgs, verdicts) if x != "pass"] or msgs
    if v == "pass": reason = ok_word + ": " + "; ".join(msgs[:3]) + ("" if len(msgs) <= 3 else f" (+{len(msgs) - 3} more)")
    elif v == "error": reason = "insufficient input: " + "; ".join(m for m, x in zip(msgs, verdicts) if x == "error") + "; not scored"
    else: reason = "; ".join(shown[:4]) + ("" if len(shown) <= 4 else f" (+{len(shown) - 4} more)")
    return R(v, reason, found, cites)

@handler("reg")
def h_reg(ctx, cid, k, profile):
    reqs = k["spec"]["reqs"]; v, f, c, m = _check_reqs(ctx, reqs)
    if not ctx.reg.files and not ctx.inf: raise Insufficient("no registry export in this input")
    return _agg(v, m, f, c)

@handler("legal_text")
def h_legal_text(ctx, cid, k, profile):
    s = k["spec"]; q = {"hive": s["hive"], "path": s["path"], "name": s["name"], "prefix": s["prefix"]}
    v, f, c, m = _check_reqs(ctx, [q]); return _agg(v, m, f, c, "the required banner text is set")

@handler("legal_caption")
def h_legal_caption(ctx, cid, k, profile):
    s = k["spec"]; st, kind, val, f, ln = reg_lookup(ctx, s["hive"], s["path"], s["name"])
    if st == "uncovered": raise Insufficient(f"{s['name']} was not collected")
    if st == "absent": return R("fail", f"{s['name']} is not set", [S(s["name"], None)])
    ok = _n(val) in {_n(o) for o in s["options"]}
    if ok: return R("pass", f"banner title is '{val}'", [S(s["name"], val, f, ln)], [(f, ln)])
    return R("review", f"banner title '{val}' is not one of the benchmark titles; an organization-defined title needs a person to confirm it does not change the banner text", [S(s["name"], val, f, ln)], [(f, ln)])

# ---------------------------------------------------------------- audit policy
@handler("audit")
def h_audit(ctx, cid, k, profile):
    s = k["spec"]; ap = ctx.auditpol
    if not ap: raise Insufficient("auditpol.csv is not in this input")
    hit = ap.get(P.audit_key(s["subcategory"]))
    if not hit: raise Insufficient(f"auditpol output has no subcategory '{s['subcategory']}'")
    name, inc, ln = hit; path = ctx.b.first("auditpol").path
    have = {"success and failure": {"Success", "Failure"}, "success": {"Success"}, "failure": {"Failure"}}.get(_n(inc), set())
    miss = [x for x in s["need"] if x not in have]
    f = [S(s["category"] + " >> " + name, inc, path, ln)]
    return R("pass" if not miss else "fail", f"{name}: {inc}" + ("" if not miss else f"; {' and '.join(miss)} auditing is required"), f, [(path, ln)])

# ---------------------------------------------------------------- secedit policy and user rights
CIS_POLICY = {"LockoutBadCount": ("range", (1, 5)), "MaximumPasswordAge": ("<=", 365), "MinimumPasswordLength": (">=", 14), "PasswordHistorySize": (">=", 24), "LockoutDuration": (">=", 15)}

@handler("policy")
def h_policy(ctx, cid, k, profile):
    s = k["spec"]; inf = ctx.inf
    if inf is None: raise Insufficient("secedit.inf is not in this input")
    sec = s.get("section", "System Access")
    if not inf.has(sec): raise Insufficient(f"secedit.inf has no [{sec}] section")
    op, val = s["op"], s["value"]
    if profile.startswith("cis") and s["key"] in CIS_POLICY: op, val = CIS_POLICY[s["key"]]
    hit = inf.get(sec, s["key"]); path = ctx.inf_path
    if not hit: 
        if op == "renamed": return R("fail", f"{s['key']} is not set, so the built-in account keeps its default name", [S(s["key"], None)])
        return R("fail", f"{s['key']} is not defined in [{sec}] (the policy is not configured)", [S(s["key"], None)])
    key, v, ln = hit; c = [(path, ln)]
    if op == "renamed":
        cur = v.strip().strip('"'); ok = cur.lower() != str(val).lower()
        return R("pass" if ok else "fail", f"{key} = {cur}" + ("" if ok else " (still the default name)"), [S(key, cur, path, ln)], c)
    n = P.to_int(v)
    if n is None: return R("error", f"{key} = {v!r} is not a number; not scored", [S(key, v, path, ln)], c)
    if op == ">=": ok = n >= val or (s.get("zero_ok") and n == 0)
    elif op == "<=": ok = n <= val and not (s.get("nonzero") and n == 0)
    elif op == "range": ok = val[0] <= n <= val[1]
    else: ok = n == val
    want = {">=": f">= {val}" + (" (or 0)" if s.get("zero_ok") else ""), "<=": f"<= {val}" + (" and not 0" if s.get("nonzero") else ""), "range": f"{val[0]} to {val[1]}" if op == "range" else "", "==": str(val)}[op]
    return R("pass" if ok else "fail", f"{key} = {n}" + ("" if ok else f" (expected {want})"), [S(key, n, path, ln)], c)

def _principals(ctx, tokens):
    lp, names = ctx.local_prefix, ctx.local_names
    return {sids.key_of(t, lp, names): t for t in tokens}

def _dom(ctx): return ctx.domain_joined

@handler("userright")
def h_userright(ctx, cid, k, profile):
    s = k["spec"]; inf = ctx.inf
    if inf is None: raise Insufficient("secedit.inf is not in this input")
    if not inf.has("Privilege Rights"): raise Insufficient("secedit.inf has no [Privilege Rights] section (export with /areas USER_RIGHTS or the full policy)")
    hit = inf.get("Privilege Rights", s["right"]); path = ctx.inf_path
    toks = P.split_principals(hit[1]) if hit else []; ln = hit[2] if hit else None
    have = _principals(ctx, toks); lp, names = ctx.local_prefix, ctx.local_names
    shown = ", ".join(sids.label_of(x) for x in sorted(have)) or "no one"
    f = [S(s["right"], shown, path if hit else None, ln)]; c = [(path, ln)] if hit else []
    mode, dom = s["mode"], _dom(ctx)
    pk = lambda name: [sids.key_of(x.strip(), lp, names) for x in name.split("|")]
    if mode == "none":
        return R("pass" if not have else "fail", f"{s['right']}: {shown}" + ("" if not have else " (no accounts or groups may hold it)"), f, c)
    allowed_groups = [pk(p["name"]) for p in s["principals"]]
    allowed = {x for g in allowed_groups for x in g}
    if mode == "only":
        extra = sorted(x for x in have if x not in allowed)
        return R("pass" if not extra else "fail", f"{s['right']}: {shown}" + ("" if not extra else f"; not allowed: {', '.join(sids.label_of(x) for x in extra)}"), f, c)
    # include: required principals must be present
    req = [(p, pk(p["name"])) for p in s["principals"] if (not p.get("domain_only") or dom or dom is None)]
    if dom is False and s.get("nondomain") == "none": return R("pass" if not have else "fail", f"{s['right']}: {shown} (a non-domain system must define none)", f, c)
    miss = [p["name"] for p, ks in req if not any(x in have for x in ks)]
    if dom is None and any(p.get("domain_only") for p in s["principals"]): return R("error", "os.txt does not say whether the host is domain-joined; not scored", f, c)
    return R("pass" if not miss else "fail", f"{s['right']}: {shown}" + ("" if not miss else f"; missing: {', '.join(miss)}"), f, c)

@handler("orphan_sids")
def h_orphans(ctx, cid, k, profile):
    inf = ctx.inf
    if inf is None or not inf.has("Privilege Rights"): raise Insufficient("secedit.inf has no [Privilege Rights] section")
    lp = ctx.local_prefix; path = ctx.inf_path; unk, cites = [], []
    local_sids = {v for v in ctx.local_names.values()}
    for key, (name, v, ln) in sorted(inf.sections["privilege rights"].items()):
        for t in P.split_principals(v):
            m = sids.SID_RX.match(t)
            if m and sids.DOM_RX.match(m.group(1)):
                sid = m.group(1); kk = sids.key_of(t, lp)
                if kk.startswith("local:") and sid not in local_sids and int(kk[6:]) >= 1000: unk.append((name, sid)); cites.append((path, ln))
                elif kk.startswith("domain:") and int(kk[7:]) >= 1000: unk.append((name, sid)); cites.append((path, ln))
    if not unk: return R("pass", "every SID in [Privilege Rights] is a well-known group or a local account that exists", [S("unresolved SIDs", 0)])
    return R("review", f"{len(unk)} assignment(s) name SIDs this host cannot map to a local account: " + ", ".join(f"{a}:{b}" for a, b in unk[:5]) + "; a person confirms whether they are valid domain accounts", [S("unresolved SIDs", len(unk), path, None)], cites)

# ---------------------------------------------------------------- hand-coded checks
def _tbl(ctx, role, what):
    rows, path = ctx.table(role)
    if rows is None: raise Insufficient(f"{what} is not in this input")
    return rows, path

def _feature_on(state): return str(state).strip().lower() in ("enabled", "installed", "enablepending", "true")

@handler("hand")
def h_hand(ctx, cid, k, profile):
    s = k["spec"]; fn = HAND.get(s["check"])
    if fn is None: raise Insufficient("no handler for " + s["check"])
    return fn(ctx, s)

HAND = {}
def hand(name):
    def deco(fn): HAND[name] = fn; return fn
    return deco

@hand("feature_absent")
def c_feature(ctx, s):
    rows, path = _tbl(ctx, "features", "features.csv")
    want = {x.lower() for x in s["features"]}; hits = [r for r in rows if r.get("Name", "").lower() in want]
    on = [r for r in hits if _feature_on(r.get("State", ""))]
    f = [S(r["Name"], r.get("State"), path, r["_line"]) for r in hits] or [S("/".join(s["features"][:2]), "not listed")]
    c = [(path, r["_line"]) for r in hits]
    if on: return R("fail", "installed or enabled: " + ", ".join(r["Name"] for r in on), f, c)
    return R("pass", ("present but not enabled: " + ", ".join(f"{r['Name']} ({r.get('State')})" for r in hits)) if hits else "the feature is not present on this system", f, c)

@hand("service_disabled")
def c_service(ctx, s):
    rows, path = _tbl(ctx, "services", "services.csv")
    r = next((r for r in rows if r.get("Name", "").lower() == s["service"].lower()), None)
    if r is None: return R("pass", f"service {s['service']} is not installed", [S(s["service"], "not installed")])
    ok = r.get("StartMode", "").lower() == "disabled"
    return R("pass" if ok else "fail", f"{s['service']} start mode {r.get('StartMode')}, state {r.get('State')}", [S(s["service"], r.get("StartMode"), path, r["_line"])], [(path, r["_line"])])

def _fw_profiles(ctx):
    bl, path = ctx.blocks("firewall")
    if bl is None: raise Insufficient("firewall.txt (Get-NetFirewallProfile) is not in this input")
    return {b["name"][0].lower(): (b, path) for b in bl if "name" in b}, path

@hand("firewall_all_on")
def c_fw(ctx, s):
    prof, path = _fw_profiles(ctx); bad, f, c = [], [], []
    for n in ("domain", "private", "public"):
        if n not in prof: raise Insufficient(f"firewall.txt has no {n} profile")
        b, _ = prof[n]; en = b.get("enabled", ("", 0)); f.append(S(n + " enabled", en[0], path, en[1])); c.append((path, en[1]))
        if P.truthy(en[0]) is not True: bad.append(n)
    return R("pass" if not bad else "fail", "Windows Defender Firewall is on for the domain, private and public profiles" if not bad else "firewall is not enabled for: " + ", ".join(bad), f, c)

@hand("firewall_inbound")
def c_fw_in(ctx, s):
    rows, path = ctx.table("fwrules")
    if rows is None: raise Insufficient("firewall-rules.csv is not in this input")
    f = [S("inbound allow rules", len(rows), path, None)]
    if not rows: return R("pass", "no enabled inbound allow rules", f)
    return R("review", f"{len(rows)} enabled inbound allow rule(s) are attached; a person confirms each is an authorized remote-management exception", f, [(path, r["_line"]) for r in rows[:40]])

def _kv(ctx, role, what):
    bl, path = ctx.blocks(role)
    if not bl: raise Insufficient(f"{what} is not in this input")
    return bl[0], path

@hand("tpm_ready")
def c_tpm(ctx, s):
    b, path = _kv(ctx, "tpm", "tpm.txt")
    pr, rd = b.get("tpmpresent"), b.get("tpmready")
    if pr is None: raise Insufficient("tpm.txt has no TpmPresent")
    f = [S("TpmPresent", pr[0], path, pr[1])] + ([S("TpmReady", rd[0], path, rd[1])] if rd else []); c = [(path, pr[1])] + ([(path, rd[1])] if rd else [])
    if P.truthy(pr[0]) is not True: return R("fail", "no TPM is present", f, c)
    en = b.get("tpmenabled"); 
    if en: f.append(S("TpmEnabled", en[0], path, en[1])); c.append((path, en[1]))
    ok = rd and P.truthy(rd[0]) is True and (not en or P.truthy(en[0]) is not False)
    return R("pass" if ok else "fail", "the TPM is present, enabled and ready" if ok else "the TPM is present but not enabled and ready", f, c)

@hand("uefi")
def c_uefi(ctx, s):
    v = ctx.os.get("biosfirmwaretype")
    if not v: raise Insufficient("os.txt has no BiosFirmwareType")
    ok = v[0].strip().lower() == "uefi"
    return R("pass" if ok else "fail", f"firmware type {v[0]}", [S("BiosFirmwareType", v[0], ctx.os_path, v[1])], [(ctx.os_path, v[1])])

@hand("secure_boot")
def c_sb(ctx, s):
    b, path = _kv(ctx, "secureboot", "secureboot.txt")
    v = b.get("secureboot")
    if not v: raise Insufficient("secureboot.txt has no SecureBoot value")
    t = P.truthy(v[0]); f = [S("SecureBoot", v[0], path, v[1])]; c = [(path, v[1])]
    if t is True: return R("pass", "Secure Boot is enabled", f, c)
    return R("fail", "Secure Boot is " + ("disabled" if t is False else "not supported (legacy BIOS)"), f, c)

@hand("ntfs_volumes")
def c_ntfs(ctx, s):
    rows, path = _tbl(ctx, "volumes", "volumes.csv")
    fixed = [r for r in rows if r.get("DriveType", "Fixed").lower() == "fixed" and r.get("DriveLetter", "").strip()]
    if not fixed: raise Insufficient("volumes.csv lists no fixed volume with a drive letter")
    bad = [r for r in fixed if r.get("FileSystem", "").upper() not in ("NTFS", "REFS")]
    f = [S(r["DriveLetter"] + ":", r.get("FileSystem"), path, r["_line"]) for r in fixed]; c = [(path, r["_line"]) for r in fixed]
    return R("pass" if not bad else "fail", "every fixed volume is NTFS or ReFS" if not bad else "not NTFS/ReFS: " + ", ".join(f"{r['DriveLetter']}: {r.get('FileSystem') or 'unformatted'}" for r in bad), f, c)

@hand("bitlocker_all")
def c_bde(ctx, s):
    vols = None; path = None
    e = ctx.b.first("bde")
    if e: vols = ctx.b.cached("bde", lambda: P.parse_bde(e.text)); path = e.path
    if vols:
        data = [v for v in vols if "removable" not in v["kind"].lower() and "data" not in v["kind"].lower() or True]
        bad, f, c = [], [], []
        for v in data:
            prot = v.get("protection status", ""); conv = v.get("conversion status", "")
            f.append(S(v["mount"], f"{conv}; {prot}", path, v["lines"].get("protection status", v["line"]))); c.append((path, v["lines"].get("protection status", v["line"])))
            if "on" not in prot.lower().split() or not re.search(r"fully encrypted|encryption in progress|used space only encrypted", conv, re.I): bad.append(v["mount"])
        return R("pass" if not bad else "fail", "every volume is encrypted with protection on" if not bad else "not fully protected: " + ", ".join(bad), f, c)
    e = ctx.b.first("bitlocker")
    if not e: raise Insufficient("neither bitlocker-status.txt (manage-bde -status) nor bitlocker.txt (Get-BitLockerVolume) is in this input")
    vols = P.parse_bitlocker_ps(e.text) or []
    if not vols: raise Insufficient("bitlocker.txt lists no volume")
    bad = [v["mount"] for v in vols if _n(v["protection"][0]) not in ("on", "1")]
    return R("pass" if not bad else "fail", "every volume has BitLocker protection on" if not bad else "protection off: " + ", ".join(bad), [S(v["mount"], v["protection"][0], e.path, v["protection"][1]) for v in vols], [(e.path, v["protection"][1]) for v in vols])

@hand("os_edition")
def c_edition(ctx, s):
    ed, arch = ctx.os.get("editionid"), ctx.os.get("osarchitecture")
    if not ed: raise Insufficient("os.txt has no EditionID")
    if ctx.domain_joined is False: return R("na", "applies to domain-joined systems; this system is standalone", [S("EditionID", ed[0], ctx.os_path, ed[1])])
    ok = "enterprise" in ed[0].lower() and (not arch or "64" in arch[0])
    return R("pass" if ok else "fail", f"edition {ed[0]}" + (f", {arch[0]}" if arch else ""), [S("EditionID", ed[0], ctx.os_path, ed[1])], [(ctx.os_path, ed[1])])

@hand("servicing_level")
def c_servicing(ctx, s):
    b = ctx.os.get("buildnumber"); ubr = ctx.os.get("ubr"); ver = ctx.os.get("displayversion")
    if not b: raise Insufficient("os.txt has no BuildNumber")
    want = ctx.param("supported_build_min")
    full = b[0] + ("." + ubr[0] if ubr else ""); f = [S("build", full + (f" ({ver[0]})" if ver else ""), ctx.os_path, b[1])]; c = [(ctx.os_path, b[1])]
    if want is None: return R("review", f"build {full}; set the parameter supported_build_min (for example 22631.3880) to decide automatically", f, c)
    def key(x): return tuple(int(p) for p in re.findall(r"\d+", x)[:2] + ["0"] * 2)[:2]
    ok = key(full) >= key(str(want))
    return R("pass" if ok else "fail", f"build {full} against the minimum supported build {want}", f, c)

@hand("antivirus")
def c_av(ctx, s):
    b, path = _kv(ctx, "defender_status", "defender-status.txt")
    need = {k: b.get(k) for k in ("antivirusenabled", "realtimeprotectionenabled", "amserviceenabled")}
    f = [S(k, v[0], path, v[1]) for k, v in need.items() if v]; c = [(path, v[1]) for v in need.values() if v]
    if not need["antivirusenabled"]: raise Insufficient("defender-status.txt has no AntivirusEnabled")
    on = all(P.truthy(need[k][0]) is True for k in need if need[k])
    if not on: return R("review", "Windows Defender Antivirus is not fully active; a person confirms which antivirus product protects this system", f, c)
    age = b.get("antivirussignatureage"); mx = int(ctx.param("av_max_signature_age_days", 7))
    if age and P.to_int(age[0]) is not None:
        f.append(S("AntivirusSignatureAge", age[0], path, age[1])); c.append((path, age[1]))
        if P.to_int(age[0]) > mx: return R("fail", f"Defender is on but its signatures are {age[0]} days old (limit {mx})", f, c)
    return R("pass", "Windows Defender Antivirus and real-time protection are on" + (f"; signatures {age[0]} day(s) old" if age else ""), f, c)

def _users(ctx): return _tbl(ctx, "users", "local-users.csv")
def _enabled(rows): return [r for r in rows if P.truthy(r.get("Enabled", "")) is True]

@hand("accounts_pw_required")
def c_pwreq(ctx, s):
    rows, path = _users(ctx); en = _enabled(rows); bad = [r for r in en if P.truthy(r.get("PasswordRequired", "")) is False]
    return R("pass" if not bad else "fail", f"all {len(en)} enabled local account(s) require a password" if not bad else "no password required: " + ", ".join(r["Name"] for r in bad),
             [S(r["Name"], "PasswordRequired=" + r.get("PasswordRequired", ""), path, r["_line"]) for r in en], [(path, r["_line"]) for r in en])

@hand("accounts_pw_expire")
def c_pwexp(ctx, s):
    rows, path = _users(ctx); en = _enabled(rows); bad = [r for r in en if not r.get("PasswordExpires", "").strip()]
    return R("pass" if not bad else "fail", f"all {len(en)} enabled local account(s) have a password expiry" if not bad else "password never expires: " + ", ".join(r["Name"] for r in bad),
             [S(r["Name"], "PasswordExpires=" + (r.get("PasswordExpires") or "never"), path, r["_line"]) for r in en], [(path, r["_line"]) for r in en])

def _when(v):
    v = (v or "").strip()
    if not v: return None
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%Y-%m-%d"):
        try: return dt.datetime.strptime(v[:19], fmt)
        except ValueError: pass
    return None

def _now(ctx):
    c = ctx.collected_at
    if c is None: raise Insufficient("the input has no collection time (os.txt / collector.txt), so ages cannot be computed; the wall clock is never used")
    return c.replace(tzinfo=None)

@hand("admin_pw_age")
def c_adminage(ctx, s):
    rows, path = _users(ctx); now = _now(ctx)
    days = int(ctx.param("admin_password_max_days", s.get("days") or 60))
    adm = [r for r in rows if r.get("SID", "").endswith("-500") and P.truthy(r.get("Enabled", "")) is True]
    if not adm: return R("na", "there is no enabled built-in Administrator account", [])
    r = adm[0]; last = _when(r.get("PasswordLastSet")); ln = r["_line"]; f = [S(r["Name"] + " PasswordLastSet", r.get("PasswordLastSet"), path, ln)]
    if last is None: return R("fail", f"{r['Name']} has no password-last-set date", f, [(path, ln)])
    age = (now - last).days
    return R("pass" if age <= days else "fail", f"{r['Name']} password is {age} days old (limit {days})", f, [(path, ln)])

@hand("accounts_unused")
def c_unused(ctx, s):
    rows, path = _users(ctx); now = _now(ctx); days = int(ctx.param("unused_account_days", 35)); bad = []
    en = _enabled(rows)
    for r in en:
        ref = _when(r.get("LastLogon")) or _when(r.get("PasswordLastSet"))
        if ref is not None and (now - ref).days > days: bad.append(r)
    return R("pass" if not bad else "fail", f"every enabled local account was used or created within {days} days" if not bad else f"enabled but unused for more than {days} days: " + ", ".join(r["Name"] for r in bad),
             [S(r["Name"], "LastLogon=" + (r.get("LastLogon") or "never"), path, r["_line"]) for r in en], [(path, r["_line"]) for r in bad] or [(path, r["_line"]) for r in en])

BUILTIN_RID = ("-500", "-501", "-503", "-504")
@hand("no_local_users_on_domain")
def c_nolocal(ctx, s):
    rows, path = _users(ctx)
    if ctx.domain_joined is None: raise Insufficient("os.txt does not say whether the host is domain-joined")
    if not ctx.domain_joined: return R("na", "applies to systems in a domain; this system is standalone")
    bad = [r for r in _enabled(rows) if not r.get("SID", "").endswith(BUILTIN_RID)]
    return R("pass" if not bad else "fail", "no enabled local user besides the built-in accounts" if not bad else "enabled local user account(s): " + ", ".join(r["Name"] for r in bad),
             [S(r["Name"], "enabled", path, r["_line"]) for r in bad], [(path, r["_line"]) for r in bad])

@hand("group_roster")
def c_roster(ctx, s):
    rows, path = _tbl(ctx, "groups", "local-groups.csv")
    mem = [r for r in rows if r.get("Group", "").lower() == s["group"].lower()]
    names = [r.get("Member", "") for r in mem]; f = [S(s["group"], ", ".join(names) or "empty")]; c = [(path, r["_line"]) for r in mem]
    allowed = ctx.plist(s["param"])
    norm = lambda x: {x.lower(), re.sub(r"^[^\\]+\\", "", x.lower())}
    if allowed is None:
        if s["group"] == "Backup Operators" and not mem: return R("pass", "the Backup Operators group is empty", f, c)
        return R("review", f"{len(mem)} member(s) of {s['group']}: {', '.join(names) or 'none'}; set the parameter {s['param']} to decide automatically", f, c)
    extra = [x for x in names if not (norm(x) & allowed)]
    return R("pass" if not extra else "fail", f"{s['group']} members are all on the {s['param']} list" if not extra else f"not on the {s['param']} list: " + ", ".join(extra), f, c)

@hand("ntp_source")
def c_ntp(ctx, s):
    p = "SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters"
    t = reg_lookup(ctx, "HKLM", p, "Type"); n = reg_lookup(ctx, "HKLM", p, "NtpServer")
    if t[0] == "uncovered": raise Insufficient("the W32Time parameters key was not collected")
    f = [S("W32Time Type", t[2], t[3], t[4]), S("W32Time NtpServer", n[2], n[3], n[4])]; c = [(x[3], x[4]) for x in (t, n) if x[3]]
    ty = (t[2] or "").strip().lower()
    if ty == "nt5ds" and ctx.domain_joined and ctx.domain_role not in (4, 5): return R("pass", "the host takes time from the domain hierarchy (NT5DS)", f, c)
    servers = [re.sub(r",0x[0-9a-f]+$", "", x.strip().lower()) for x in (n[2] or "").split() if x.strip()]
    allowed = ctx.plist("approved_ntp_servers")
    if allowed is None: return R("review", f"time type {t[2] or 'unset'}, servers {', '.join(servers) or 'none'}; set the parameter approved_ntp_servers to decide automatically", f, c)
    bad = [x for x in servers if x not in allowed]
    return R("pass" if servers and not bad and ty in ("ntp", "allsync") else "fail", f"servers {', '.join(servers) or 'none'}, type {t[2]}" + (f"; not approved: {', '.join(bad)}" if bad else ""), f, c)

@hand("portproxy_none")
def c_portproxy(ctx, s):
    st, kind, val, f, ln = None, None, None, None, None
    path = "SYSTEM\\CurrentControlSet\\Services\\PortProxy"
    if not ctx.reg.covered(P.norm_key("HKLM\\" + path)): raise Insufficient("the PortProxy key was not collected")
    fp, e = ctx.reg.key_values("HKLM", path + "\\v4tov4\\tcp")
    subs = ctx.reg.subkeys("HKLM", path)
    vals = [(fpath, v) for fpath, keys, _ in ctx.reg.files for kk, e2 in keys.items() if kk.startswith(P.norm_key("HKLM\\" + path).lower()) for v in e2["values"].values()]
    if not vals: return R("pass", "no port proxy is configured", [S("PortProxy entries", 0)])
    return R("fail", f"{len(vals)} port proxy entr{'y' if len(vals) == 1 else 'ies'} configured", [S("PortProxy entries", len(vals), vals[0][0], vals[0][1].line)], [(a, v.line) for a, v in vals[:10]])

@hand("gpo_managed")
def c_gpo(ctx, s):
    e = ctx.b.first("gpresult")
    if not e: raise Insufficient("gpresult.xml is not in this input")
    root = ctx.b.cached("gpx", lambda: P.parse_xml("\n".join(e.text)))
    comp = next((n for n in root.kids if n.tag == "ComputerResults"), None) if root is not None else None
    if comp is None: raise Insufficient("gpresult.xml has no ComputerResults")
    gpos = [g for g in comp.kids if g.tag == "GPO" and g.ctext("Name") and g.ctext("Name").lower() != "local group policy"]
    f = [S("applied GPOs", ", ".join(g.ctext("Name") for g in gpos) or "none", e.path, comp.line)]
    if gpos: return R("pass", f"{len(gpos)} Group Policy object(s) apply to the computer", f, [(e.path, g.line) for g in gpos[:10]])
    return R("review", "no domain Group Policy object applies; a person confirms the approved MDM that manages this system (for example Intune)", f, [(e.path, comp.line)])

# ---------------------------------------------------------------- effective-state facts (MMIT extra controls)
def _factval(b):
    return b

@handler("fact")
def h_fact(ctx, cid, k, profile):
    s = k["spec"]; role, key = s["role"], s["key"].lower()
    bl, path = ctx.blocks(role)
    if bl is None: raise Insufficient(f"{path or role} is not in this input")
    if s.get("match"): bl = [b for b in bl if _n(b.get(s["match"][0], ("", 0))[0]) == _n(s["match"][1])]
    if not bl: raise Insufficient(f"{role}: no record for {s.get('match')}")
    v = bl[0].get(key)
    if v is None: raise Insufficient(f"{role} has no {s['key']}")
    raw, ln = v; op, want = s["op"], s["value"]
    if isinstance(want, bool): got = P.truthy(raw); ok = got is want
    elif isinstance(want, (int, float)): got = P.to_int(raw); ok = got is not None and ((op == "==" and got == want) or (op == ">=" and got >= want) or (op == "<=" and got <= want))
    else: got = raw; ok = _n(raw) in {_n(x) for x in (want if isinstance(want, list) else [want])}
    f = [S(s["key"], raw, path, ln)]
    return R("pass" if ok else "fail", f"{s['key']} = {raw}" + ("" if ok else f" (expected {op} {want})"), f, [(path, ln)])

@handler("review")
def h_review(ctx, cid, k, profile):
    return R("review", k["reason"], [S("topic", k.get("topic"))])


# ---------------------------------------------------------------- LAPS
LAPS_NEW = "SOFTWARE\\Microsoft\\Policies\\LAPS"
LAPS_CSP = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\LAPS\\Config"
LAPS_OLD = "SOFTWARE\\Policies\\Microsoft Services\\AdmPwd"

@hand("laps")
def c_laps(ctx, s):
    item = s["item"]
    look = lambda path, name: reg_lookup(ctx, "HKLM", path, name)
    for p in (LAPS_NEW, LAPS_OLD):
        if not ctx.reg.covered(P.norm_key("HKLM\\" + p)): raise Insufficient("the LAPS policy keys were not collected")
    def first(names):
        """(source, value, file, line) from Windows LAPS policy, then its CSP location, then legacy LAPS."""
        for path, name, tag in ((LAPS_NEW, names[0], "Windows LAPS policy"), (LAPS_CSP, names[0], "Windows LAPS (MDM)"), (LAPS_OLD, names[1], "legacy LAPS policy")):
            st, kind, val, f, ln = look(path, name)
            if st == "found": return tag, val, f, ln
        return None
    pol = {"enabled": (("BackupDirectory", "AdmPwdEnabled"), None), "length": (("PasswordLength", "PasswordLength"), 15), "age": (("PasswordAgeDays", "PasswordAgeDays"), 30), "complexity": (("PasswordComplexity", "PasswordComplexity"), 4)}[item]
    hit = first(pol[0])
    gp = []
    e = ctx.b.first("gpresult")
    if e:
        root = ctx.b.cached("gpx", lambda: P.parse_xml("\n".join(e.text)))
        gp = [(e.path, n.line) for n in (root.find_all("Policy") if root is not None else []) if re.search(r"password backup directory|local admin password|laps", n.ctext("Name"), re.I)][:3]
    if hit is None: return R("fail", "no LAPS policy is configured (neither Windows LAPS nor legacy LAPS)", [S("LAPS " + item, None)], gp)
    tag, val, f, ln = hit; n = _num(val); c = [(f, ln)] + gp; fnd = [S(f"LAPS {item} ({tag})", val, f, ln)]
    if item == "enabled":
        ok = (n in (1, 2)) if tag != "legacy LAPS policy" else n == 1
        return R("pass" if ok else "fail", f"{tag}: " + ("passwords are backed up" if ok else f"BackupDirectory/AdmPwdEnabled = {val}, so LAPS is off"), fnd, c)
    ok = n is not None and ((n <= pol[1]) if item == "age" else (n >= pol[1]))
    return R("pass" if ok else "fail", f"{tag}: {item} = {val} (expected {'<=' if item == 'age' else '>='} {pol[1]})", fnd, c)
