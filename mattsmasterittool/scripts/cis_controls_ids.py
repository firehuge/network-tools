#!/usr/bin/env python3
"""Build app/p4/data/cis_controls_ids.json (safeguard ids and Implementation Group membership, nothing else) from a CSV you exported from your own CIS account.

CIS Controls text is licensed. This script copies ONLY the safeguard id (like 1.1) and which Implementation Groups it belongs to, so no title or description ever
reaches the repository or the file. Input CSV needs a header with: safeguard, ig1, ig2, ig3 (a cell is yes, 1, x or true). Other columns are ignored.
Usage: python3 scripts/cis_controls_ids.py my_cis_export.csv [--out app/p4/data/cis_controls_ids.json]
The roll-up works without this file (it then uses the ids found in your imported benchmarks and marks Implementation Groups unknown); you can also upload the same CSV
on the roll-up page (Upload mapping or identifiers)."""
import csv, json, re, sys, os
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app", "p4", "data", "cis_controls_ids.json")
yes = lambda v: str(v).strip().lower() in ("1", "x", "y", "yes", "true", "t")

def main(argv):
    if not argv or argv[0] in ("-h", "--help"): print(__doc__); return 2
    out = OUT
    if "--out" in argv: out = argv[argv.index("--out") + 1]
    sg = {}
    with open(argv[0], newline="", encoding="utf-8-sig") as fh:
        rd = csv.DictReader(fh); rd.fieldnames = [(h or "").strip().lower() for h in rd.fieldnames or []]
        if "safeguard" not in rd.fieldnames: print("The CSV needs a 'safeguard' column."); return 1
        for r in rd:
            k = (r.get("safeguard") or "").strip()
            if not re.fullmatch(r"\d{1,2}\.\d{1,2}", k): continue
            sg[k] = "".join(str(i) for i in (1, 2, 3) if yes(r.get(f"ig{i}", "")))
    key = lambda s: tuple(int(x) for x in s.split("."))
    doc = {"controls_version": "8.1", "source": "bundled_ids", "safeguards": {k: sg[k] for k in sorted(sg, key=key)}}
    os.makedirs(os.path.dirname(out), exist_ok=True); open(out, "w").write(json.dumps(doc, indent=1) + "\n")
    print(f"wrote {len(sg)} safeguard ids to {out}"); return 0

if __name__ == "__main__": sys.exit(main(sys.argv[1:]))
