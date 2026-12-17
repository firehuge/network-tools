"""Join CIS Microsoft Windows recommendation numbers to the wincfg controls and write scripts/cis_ids_wincfg.json.

Input: the text of a CIS Microsoft Windows benchmark PDF (pdftotext -layout). ONLY the section number, the (L1)/(L2) level and the registry value, audit subcategory,
policy or user-right name that identifies the setting are read; no benchmark title, description, rationale or remediation wording is kept or written.
The join keys are the registry values, audit subcategories, secedit keys and user rights of the controls that scripts/gen_wincfg_catalog.py derived from the open DISA data.

  python scripts/gen_wincfg_cis_ids.py --text cis.txt --catalog app/compliance/wincfg/catalog.json --label "CIS Microsoft Windows Server 2025 Stand-alone v1.0.0" """
import argparse, json, os, re, sys
sys.path.insert(0, os.path.dirname(__file__))
from gen_wincfg_catalog import RIGHTS

POLICY_NAMES = {"enforce password history": "PasswordHistorySize", "maximum password age": "MaximumPasswordAge", "minimum password age": "MinimumPasswordAge", "minimum password length": "MinimumPasswordLength",
                "password must meet complexity requirements": "PasswordComplexity", "store passwords using reversible encryption": "ClearTextPassword", "account lockout duration": "LockoutDuration",
                "account lockout threshold": "LockoutBadCount", "reset account lockout counter after": "ResetLockoutCount", "accounts: guest account status": "EnableGuestAccount",
                "accounts: rename administrator account": "NewAdministratorName", "accounts: rename guest account": "NewGuestName", "network access: allow anonymous sid/name translation": "LSAAnonymousNameLookup"}
HEAD = re.compile(r"^\s*(\d+(?:\.\d+)+)\s+\((L1|L2|BL|NG)\)\s+(.*)$")
REGLINE = re.compile(r"^\s*(HKLM|HKCU)\\([^:\n]+):([^\s].*?)\s*$")

def sections(text):
    out, cur = [], None
    for line in text.splitlines():
        m = HEAD.match(line)
        if m and not re.search(r"\.{4,}|\s\d+\s*$", m.group(3)):   # a table-of-contents line has dot leaders or a page number
            cur = {"id": m.group(1), "level": m.group(2), "head": m.group(3), "regs": []}; out.append(cur); continue
        if cur is not None:
            r = REGLINE.match(line)
            if r: cur["regs"].append((r.group(1), r.group(2).strip().strip("\\").lower(), r.group(3).strip().lower()))
    return out

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--text", required=True); ap.add_argument("--catalog", required=True); ap.add_argument("--label", required=True)
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "cis_ids_wincfg.json")); a = ap.parse_args()
    secs = [s for s in sections(open(a.text, encoding="utf-8", errors="replace").read()) if s["level"] in ("L1", "L2")]
    cat = json.load(open(a.catalog, encoding="utf-8")); out = {}
    reg_index = {}
    for cid, k in cat["controls"].items():
        if k["kind"] == "reg":
            for q in k["spec"]["reqs"]: reg_index.setdefault((q["hive"], q["path"].lower(), q["name"].lower()), set()).add(cid)
        elif k["kind"] in ("legal_text", "legal_caption"): reg_index.setdefault(("HKLM", k["spec"]["path"].lower(), k["spec"]["name"].lower()), set()).add(cid)
    def add(cid, s): out.setdefault(cid, {})[s["id"]] = s["level"]
    for s in secs:
        for key in s["regs"]:
            for cid in reg_index.get(key, ()): add(cid, s)
        m = re.search(r"'([^']+)'", s["head"]); name = m.group(1).lower() if m else ""
        if name in POLICY_NAMES:
            for cid, k in cat["controls"].items():
                if k["kind"] == "policy" and k["spec"]["key"] == POLICY_NAMES[name]: add(cid, s)
        if name.startswith("audit "):
            sub = name[6:]
            for cid, k in cat["controls"].items():
                if k["kind"] == "audit" and k["spec"]["subcategory"].lower().replace("audit ", "") == sub: add(cid, s)
        if name in RIGHTS and 2 <= int(s["id"].split(".")[0]) <= 2:
            for cid, k in cat["controls"].items():
                if k["kind"] == "userright" and k["spec"]["right"] == RIGHTS[name] and k.get("role") != "dc": add(cid, s)
    res = {"source": a.label + " (section ids and levels only)", "controls": {cid: [{"id": i, "level": l} for i, l in sorted(v.items(), key=lambda x: [int(p) for p in x[0].split(".")])] for cid, v in sorted(out.items())}}
    with open(a.out, "w", encoding="utf-8") as f: json.dump(res, f, indent=1, sort_keys=True); f.write("\n")
    print(len(secs), "L1/L2 recommendations read;", len(res["controls"]), "controls got CIS ids;", sum(1 for v in res["controls"].values() if any(x["level"] == "L1" for x in v)), "with an L1 id")

if __name__ == "__main__": main()
