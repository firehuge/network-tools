#!/usr/bin/env python3
"""Regenerate app/compliance/linuxcfg/benchmarks.json from OpenSCAP XCCDF results files (one per profile).

The file maps each SSG rule name to the benchmark ids it carries (DISA STIG RHEL 9 V-ID / SV id / SRG, CIS RHEL 9 section numbers - IDs only, no benchmark text),
the profiles that select it, and the profile-refined threshold variables (for example var_password_pam_minlen = 15 for the STIG, 14 for CIS).

  python3 scripts/gen_linuxcfg_benchmarks.py --stig stig-results.xml --cis-l1 cis_server_l1-results.xml --cis-l2 cis-results.xml

Needs no network. The output is deterministic (sorted keys)."""
import argparse, json, os, sys
import xml.etree.ElementTree as ET

OUT = os.path.join(os.path.dirname(__file__), "..", "app", "compliance", "linuxcfg", "benchmarks.json")
def local(t): return t.split("}")[-1]

def load(path):
    rules, results, setv = {}, {}, {}
    for _, el in ET.iterparse(path, events=("end",)):
        n = local(el.tag)
        if n == "Rule":
            rid = el.get("id").split("_rule_", 1)[-1]; refs = {}
            for c in el:
                if local(c.tag) == "reference": refs.setdefault(c.get("href"), set()).update(x.strip() for x in (c.text or "").split(",") if x.strip())
            vs = sorted({c.get("value-id").split("_value_", 1)[-1] for c in el.iter() if local(c.tag) == "check-export"})
            title = next(((c.text or "").strip() for c in el if local(c.tag) == "title"), "")
            rules[rid] = {"title": title, "refs": refs, "vars": vs}; el.clear()
        elif n == "rule-result":
            r = [c.text for c in el if local(c.tag) == "result"]; results[el.get("idref").split("_rule_", 1)[-1]] = r[0] if r else None; el.clear()
        elif n == "set-value": setv[el.get("idref").split("_value_", 1)[-1]] = (el.text or "").strip()
    return rules, results, setv

def main():
    ap = argparse.ArgumentParser()
    for k in ("stig", "cis-l1", "cis-l2"): ap.add_argument("--" + k, required=True)
    ap.add_argument("--out", default=OUT); a = ap.parse_args()
    prof = {"stig": a.stig, "cis_l1": getattr(a, "cis_l1"), "cis_l2": getattr(a, "cis_l2")}
    data = {p: load(f) for p, f in prof.items()}
    base = data["stig"][0]; out = {}
    for rid, r in base.items():
        sel = [p for p in prof if data[p][1].get(rid) not in (None, "notselected")]
        if not sel: continue
        refs = r["refs"]; g = lambda suffix=None, contains=None: sorted({x for h, s in refs.items() if (suffix and h.endswith(suffix)) or (contains and contains in h) for x in s})
        e = {"title": r["title"], "profiles": sel, "vid": g(suffix="#vulnerability_id"), "sv": g(suffix="srg-stig-tools/"), "srg": g(contains="operating-systems"), "cis": g(contains="cisecurity.org/benchmark")}
        vs = {p: {v: data[p][2][v] for v in r["vars"] if v in data[p][2] and v != "sshd_required"} for p in sel}
        if any(vs.values()): e["vars"] = {p: x for p, x in vs.items() if x}
        out[rid] = e
    meta = {"stig": "DISA STIG for Red Hat Enterprise Linux 9 (V-IDs via SCAP Security Guide content)", "cis": "CIS Red Hat Enterprise Linux 9 Benchmark (section numbers only)",
            "profiles": {"stig": "DISA STIG", "cis_l1": "CIS Level 1 Server", "cis_l2": "CIS Level 2 Server"}, "source": "scap-security-guide 0.1.83 XCCDF results"}
    json.dump({"_meta": meta, "rules": out}, open(a.out, "w", encoding="utf-8"), indent=0, sort_keys=True, ensure_ascii=False); print(len(out), "rules ->", a.out)

if __name__ == "__main__": main()
