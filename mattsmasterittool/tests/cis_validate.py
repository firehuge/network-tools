"""Validate the CIS PDF parser against YOUR OWN licensed benchmark PDFs (not shipped).  Prints counts only, never benchmark text.
Usage: python tests/cis_validate.py /path/to/cis-pdfs   -> exit 1 if any file's parsed count != its Appendix: Summary Table."""
import sys, os, glob
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import cisimport as ci
bad = 0
print(f"{'file':34} {'benchmark':52} {'ver':7} {'summary':>7} {'parsed':>6} {'auto':>5} {'man':>4} {'L1':>4} {'L2':>4} {'oth':>4}  desc/rat/aud/rem/def/ctl  notes")
for f in sorted(glob.glob(os.path.join(sys.argv[1], "*.pdf"))):
    p = ci.parse_upload(open(f, "rb").read(), os.path.basename(f))[0]; s = ci.stats(p["recs"], p["summary"]); body = [r for r in p["recs"] if not r.get("stub")]
    incomplete = [r["number"] for r in body if not (r["title"] and r["assessment"] and r["level"] and r["description"] and r["audit"] and r["remediation"])]
    okk = s["total"] == s["summary"] and not s["missing"] and not s["extra"] and not incomplete; bad += not okk
    print(f"{os.path.basename(f)[:34]:34} {p['name'][:52]:52} {p['version']:7} {s['summary']:7} {s['total']:6} {s['automated']:5} {s['manual']:4} {s['l1']:4} {s['l2']:4} {s['total']-s['l1']-s['l2']:4}  "
          f"{s['has_description']}/{s['has_rationale']}/{s['has_audit']}/{s['has_remediation']}/{s['has_default']}/{s['has_controls']}  {'OK' if okk else 'MISMATCH'} {len(p['notes'])} stub(s) {incomplete[:5]}")
sys.exit(1 if bad else 0)
