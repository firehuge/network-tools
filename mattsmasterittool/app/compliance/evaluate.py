"""Deterministic evaluation of vendor configs against scanner.NET_RULES / CIS_ONLY.

Result codes:
  MATCH        — pattern satisfied (only if collection provenance OK)
  MISMATCH     — setting present but value fails requirement
  MISSING      — required section collected; setting not found
  INSUFFICIENT — payload/section incomplete or unusable; never Compliant
  ERROR        — empty config (compat)
"""
from __future__ import annotations
import re
from dataclasses import dataclass, replace
from typing import Optional

from .normalize import classify_payload, normalize_for_eval, presence_rx
from .provenance import parse_source_header, rule_collection_ok, source_label, ABSENCE_RULES

@dataclass(frozen=True)
class Result:
    id: str
    title: str
    severity: str
    result: str
    expected: str
    lines: tuple
    stig_rx: Optional[str] = None
    fips: Optional[str] = None
    cis_only: bool = False
    source: str = "NET_RULES"
    payload_kind: Optional[str] = None
    collection_source: Optional[str] = None

def _lines(rx, cfg, limit=8):
    out = []
    if not rx or not cfg:
        return tuple()
    for m in re.finditer(rx, cfg, re.S | re.M | re.I):
        a = cfg.rfind("\n", 0, m.start()) + 1
        b = cfg.find("\n", m.end())
        out.append(cfg[a:b if b >= 0 else len(cfg)].strip()[:300])
        if len(out) >= limit:
            break
    return tuple(out)

def _eval_rule(rid, title, sev, must, mustnot, cfg, *, stig_rx=None, fips=None, cis_only=False,
               source="NET_RULES", payload_kind=None, collection_source=None):
    bad = _lines(mustnot, cfg) if mustnot else ()
    good = _lines(must, cfg) if must else ()
    if mustnot and bad:
        res, lines, exp = "MISMATCH", bad, f"must not match: {mustnot}"
    elif must and not good:
        prx = presence_rx(must)
        present = _lines(prx, cfg) if prx else ()
        if present:
            res, lines, exp = "MISMATCH", present, f"required: {must}"
        else:
            res, lines, exp = "MISSING", (), f"required: {must}"
    else:
        res, lines, exp = "MATCH", good, (f"required: {must}" if must else f"must not match: {mustnot}")
    return Result(id=rid, title=title, severity=sev, result=res, expected=exp, lines=lines,
                  stig_rx=stig_rx, fips=fips, cis_only=cis_only, source=source,
                  payload_kind=payload_kind, collection_source=collection_source)

def _resolve_profile_context(asset_id: Optional[int] = None, profile_id: Optional[str] = None) -> Optional[dict]:
    """Resolve an explicit profile_id or an asset's active assigned compliance profile (None if unassigned)."""
    try:
        from ..p4 import profiles as _prof
        if profile_id:
            return _prof.resolve(profile_id)
        if asset_id is not None:
            for kind, sid in _prof._chain(asset_id):
                asg = _prof.active(kind, sid)
                if asg:
                    return _prof.resolve(asg["profile_id"])
    except Exception:
        return None
    return None


def _pget(ctx: Optional[dict], key: str, default):
    if not ctx:
        return default
    entry = (ctx.get("params") or {}).get(key)
    return entry["value"] if isinstance(entry, dict) and "value" in entry else default


def _apply_profile_overrides(vendor: str, norm: str, results: list[Result], ctx: dict) -> list[Result]:
    """Apply profile-driven N-01 overrides (PAN-11 password length, PAN-03/FGT-02 banner text, FGT-08 lockout)."""
    from . import banner_check
    prof_id = ctx.get("id") or "profile"
    banner_ref = str(_pget(ctx, "login_banner_text_ref", "") or "")
    approved = banner_check.approved_banners(prof_id, banner_ref)
    out = []
    for r in results:
        if r.result == "INSUFFICIENT":
            out.append(r)
            continue
        if vendor == "paloalto" and r.id == "PAN-11":
            min_len = int(_pget(ctx, "password_min_length", 15))
            m = re.search(r"<minimum-length>\s*(\d+)\s*</minimum-length>", norm, re.I)
            title = f"Min password length >= {min_len} (profile {prof_id})"
            exp = f"minimum-length >= {min_len} (profile {prof_id})"
            if not m:
                out.append(replace(r, title=title, result="MISSING", expected=exp, lines=()))
            else:
                val = int(m.group(1))
                out.append(replace(
                    r,
                    title=title,
                    result="MATCH" if val >= min_len else "MISMATCH",
                    expected=exp,
                    lines=(f"<minimum-length>{val}</minimum-length>",),
                ))
            continue
        if vendor == "paloalto" and r.id == "PAN-03" and approved:
            btxt = banner_check.extract_pan_banner(norm)
            exp = f"approved banner text for profile {prof_id}"
            if btxt is None or not btxt.strip():
                out.append(replace(r, result="MISSING", expected=exp, lines=()))
            elif banner_check.banner_matches(btxt, approved):
                out.append(replace(r, result="MATCH", expected=exp, lines=(banner_check.normalize_banner(btxt)[:200],)))
            else:
                out.append(replace(
                    r,
                    result="MISMATCH",
                    expected=exp,
                    lines=(f"configured banner does not match profile {prof_id}: {banner_check.normalize_banner(btxt)[:160]}",),
                ))
            continue
        if vendor == "fortinet" and r.id == "FGT-02" and approved:
            enabled = bool(re.search(r"set\s+pre-login-banner\s+enable\b", norm, re.I))
            btxt = banner_check.extract_fgt_banner(norm)
            exp = f"pre-login-banner enable with approved banner text for profile {prof_id}"
            if not enabled:
                out.append(replace(r, result="MISSING" if "pre-login-banner" not in norm.lower() else "MISMATCH", expected=exp))
            elif banner_check.banner_matches(btxt, approved):
                out.append(replace(r, result="MATCH", expected=exp, lines=(banner_check.normalize_banner(btxt)[:200],)))
            else:
                why = (
                    f"pre-login-banner is enabled, but replacemsg text does not match profile {prof_id}"
                    if btxt else
                    f"pre-login-banner is enabled, but no approved replacemsg banner text is configured for profile {prof_id}"
                )
                out.append(replace(r, result="MISMATCH", expected=exp, lines=(why,)))
            continue
        if vendor == "fortinet" and r.id == "FGT-08":
            max_tries = int(_pget(ctx, "lockout_attempts", 3))
            min_dur = int(_pget(ctx, "lockout_seconds", 900))
            tm = re.search(r"set\s+admin-lockout-threshold\s+(\d+)\b", norm, re.I)
            dm = re.search(r"set\s+admin-lockout-duration\s+(\d+)\b", norm, re.I)
            title = f"Admin lockout threshold <= {max_tries} and duration >= {min_dur} seconds (profile {prof_id})"
            exp = f"admin-lockout-threshold <= {max_tries} and admin-lockout-duration >= {min_dur} (profile {prof_id})"
            if not tm and not dm:
                out.append(replace(r, title=title, result="MISSING", expected=exp, lines=()))
            else:
                t_val = int(tm.group(1)) if tm else None
                d_val = int(dm.group(1)) if dm else None
                ok_lock = (t_val is not None and 1 <= t_val <= max_tries) and (d_val is not None and d_val >= min_dur)
                found = tuple(x for x in (
                    f"set admin-lockout-threshold {t_val}" if t_val is not None else None,
                    f"set admin-lockout-duration {d_val}" if d_val is not None else None,
                ) if x)
                out.append(replace(r, title=title, result="MATCH" if ok_lock else "MISMATCH", expected=exp, lines=found))
            continue
        out.append(r)
    return out


def evaluate_vendor_config(vendor: str, cfg: str, *, asset_id: Optional[int] = None, profile_id: Optional[str] = None):
    """Per-rule provenance: incomplete collection → INSUFFICIENT (never false MATCH/MISSING)."""
    from .. import scanner
    kind, detail = classify_payload(vendor, cfg or "")
    if kind in ("empty", "error_json", "html", "unknown"):
        code = "ERROR" if kind == "empty" else "INSUFFICIENT"
        return [Result(id="CONFIG", title="Usable running config present", severity="CAT I",
                       result=code, expected=f"usable {vendor} config", lines=(detail,),
                       source="evaluate", payload_kind=kind, collection_source=kind)]
    norm, nkind, ndetail = normalize_for_eval(vendor, cfg)
    if not norm or nkind not in ("usable_cli", "usable_xml", "usable_cmdb_synth"):
        return [Result(id="CONFIG", title="Usable running config present", severity="CAT I",
                       result="INSUFFICIENT", expected=f"usable {vendor} config",
                       lines=(ndetail or detail,), source="evaluate", payload_kind=nkind or kind,
                       collection_source=nkind or kind)]

    if vendor == "paloalto" and "# MMIT_SOURCE" not in norm:
        if "<config" in norm and "<deviceconfig>" in norm and len(norm) > 5000:
            norm = "# MMIT_SOURCE mode=full_xml\n" + norm
    if vendor == "fortinet" and "# MMIT_SOURCE" not in norm:
        # Test fixtures / SSH full configs: mark full_cli when substantial multi-block
        if norm.count("config ") >= 3 and "config system" in norm:
            norm = "# MMIT_SOURCE mode=full_cli\n" + norm

    if vendor == "cisco" and "# MMIT_SOURCE" not in norm:
        # A whole `show running-config` (hostname ... final `end`) is a complete source; fragments stay unmarked.
        if re.search(r"(?m)^hostname \S", norm) and re.search(r"(?m)^end\s*\Z", norm.rstrip() + "\n"):
            norm = "# MMIT_SOURCE mode=full_cli\n" + norm

    header = parse_source_header(norm)
    out = []
    rules = []
    for rid, title, sev, must, mustnot, rx, fips in scanner.NET_RULES.get(vendor, []):
        rules.append((rid, title, sev, must, mustnot, dict(stig_rx=rx, fips=fips, source="NET_RULES")))
    for rid, title, sev, must, mustnot in scanner.CIS_ONLY.get(vendor, []):
        rules.append((rid, title, sev, must, mustnot, dict(cis_only=True, source="CIS_ONLY")))

    for rid, title, sev, must, mustnot, kw in rules:
        csrc = source_label(header, rid)
        ok, reason = rule_collection_ok(vendor, rid, header, norm)
        if not ok:
            out.append(Result(id=rid, title=title, severity=sev, result="INSUFFICIENT",
                              expected=(must or mustnot or ""), lines=(reason,),
                              stig_rx=kw.get("stig_rx"), fips=kw.get("fips"),
                              cis_only=kw.get("cis_only", False), source=kw.get("source", "NET_RULES"),
                              payload_kind=nkind, collection_source=csrc))
            continue
        r = _eval_rule(rid, title, sev, must, mustnot, norm, payload_kind=nkind,
                       collection_source=csrc, **kw)
        if rid in ABSENCE_RULES and r.result == "MATCH" and header.get("mode") not in ("full_cli", "full_xml", "full_api", "cmdb_partial"):
            r = replace(r, result="INSUFFICIENT",
                        lines=("absence MATCH blocked without full/CMDB provenance",))
        out.append(r)
    if vendor == "paloalto":
        out = _pan_followups(out, norm)
    ctx = _resolve_profile_context(asset_id=asset_id, profile_id=profile_id)
    if vendor == "cisco":
        from . import block_parser
        out = block_parser.eval_ios_block_rules(norm, out, max_exec_minutes=5)
    elif vendor == "f5":
        from . import block_parser, banner_check
        app_b = None
        if ctx:
            app_b = banner_check.approved_banners(ctx.get("id") or ctx.get("profile_id"), str(_pget(ctx, "login_banner_text_ref", "") or ""))
        out = block_parser.eval_f5_block_rules(norm, out, approved_banners=app_b or None)
    elif vendor == "fortinet":
        from . import block_parser
        out = block_parser.eval_fgt_block_rules(norm, out)
    elif vendor == "paloalto":
        from . import block_parser
        out = block_parser.eval_pan_block_rules(norm, out)
    elif vendor in ("juniper", "junos"):
        from . import block_parser
        out = block_parser.eval_junos_block_rules(norm, out)
    elif vendor == "pfsense":
        from . import block_parser
        out = block_parser.eval_pfsense_block_rules(norm, out)
    elif vendor == "ftd":
        from . import block_parser
        out = block_parser.eval_ftd_block_rules(norm, out)
    elif vendor == "mikrotik":
        from . import block_parser
        out = block_parser.eval_mikrotik_block_rules(norm, out)
    elif vendor == "vyos":
        from . import block_parser
        out = block_parser.eval_vyos_block_rules(norm, out)
    if ctx:
        out = _apply_profile_overrides(vendor, norm, out, ctx)
    return out

PAN_SHA1_KEX = ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1")

def pan_ssh_kex(cfg):
    """PAN-18: the SSH server profile bound to management (<deviceconfig><system><ssh><mgmt><server-profile>) whose kex list is
    non-empty and entirely SHA-1 -> MISMATCH. -> (result, lines)"""
    m = re.search(r"<ssh>(.*?)</ssh>", cfg, re.S)
    if not m: return "NA", ("no management SSH profile configured (PAN-OS defaults)",)
    blk = m.group(1)
    b = re.search(r"<mgmt>\s*<server-profile>\s*([^<\s]+)\s*</server-profile>", blk)
    if not b: return "NA", ("no management SSH server profile bound",)
    name = b.group(1)
    e = re.search(r'<entry name="' + re.escape(name) + r'">(.*?)</entry>', blk, re.S)
    kex = re.findall(r"<member>\s*([^<\s]+)\s*</member>", (re.search(r"<kex>(.*?)</kex>", e.group(1), re.S) or re.search("()", "")).group(1)) if e else []
    if not e or not kex: return "NA", (f"SSH profile {name}: no explicit key-exchange list (PAN-OS defaults)",)
    if all(k in PAN_SHA1_KEX for k in kex):
        return "MISMATCH", (f"SSH profile {name} offers only SHA-1 key exchange: {', '.join(kex)}",
                            "recommend ecdh-sha2-nistp256, ecdh-sha2-nistp384 or diffie-hellman-group14-sha256")
    return "MATCH", (f"SSH profile {name} key exchange: {', '.join(kex)}",)

def _pan_followups(out, norm):
    res = []
    for r in out:
        # PAN-09 from a stored backup: the running config never carries the FIPS-CC state, so MISSING would be a false finding.
        if r.id == "PAN-09" and r.result == "MISSING" and "# MMIT_SUPPLEMENT pan-operational-mode" not in norm \
                and not re.search(r"<operational-mode>|^\s*operational-mode:", norm, re.M):
            r = replace(r, result="REVIEW", lines=("FIPS state not in config; run a live pull",))
        res.append(r)
    st, lines = pan_ssh_kex(norm)
    res.append(Result(id="PAN-18", title="Management SSH key exchange is not SHA-1 only (use ecdh-sha2-nistp256/384 or diffie-hellman-group14-sha256)",
                      severity="CAT II", result=st, expected="management SSH profile offers a SHA-2 key exchange", lines=tuple(lines), source="NET_RULES"))
    return res
