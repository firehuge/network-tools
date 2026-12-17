"""python -m app.compliance.linuxcfg <backup.tar[.gz] | directory> [--profile stig,cis_l1,cis_l2] [--json out.json] [--text] [--param key=value ...]

Reads a stored backup or an extracted directory (no host contact), evaluates the Linux controls and prints a summary, or the full records as JSON (--json) / a text report (--text)."""
import argparse, sys, json
from . import from_path, audit, summarize, dumps, excerpt, PROFILES, PROFILE_LABEL, Insufficient

def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m app.compliance.linuxcfg")
    ap.add_argument("path"); ap.add_argument("--profile", default="stig"); ap.add_argument("--json"); ap.add_argument("--text", action="store_true")
    ap.add_argument("--param", action="append", default=[], help="key=value organisation parameter")
    ap.add_argument("--only", help="comma separated control names")
    a = ap.parse_args(argv)
    profs = tuple(p.strip() for p in a.profile.split(",") if p.strip())
    bad = [p for p in profs if p not in PROFILES]
    if bad: print("unknown profile:", ", ".join(bad), "(choose from", ", ".join(PROFILES) + ")", file=sys.stderr); return 2
    params = dict(p.split("=", 1) for p in a.param if "=" in p)
    try: b = from_path(a.path)
    except (Insufficient, OSError) as e: print("insufficient input:", e, file=sys.stderr); return 2
    recs = audit(b, profs, params, only=set(a.only.split(",")) if a.only else None)
    if a.json: open(a.json, "w", encoding="utf-8").write(dumps(recs))
    if a.text:
        for r in recs: print(excerpt(r)); print()
    art = b.artifact(); print(f"input {art['name']} ({b.source_kind})  sha256 {art['sha256']}  redacted sha256 {art['redacted_sha256']}")
    for p, s in summarize(recs).items():
        print(f"{PROFILE_LABEL[p]}: {s['total']} controls  pass {s['pass']}  fail {s['fail']}  needs-review {s['review']}  not-applicable {s['na']}  error {s['error']}")
    return 0

if __name__ == "__main__": sys.exit(main())
