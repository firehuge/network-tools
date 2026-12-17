"""python -m app.compliance.wincfg <bundle.zip | tar | directory> [--profile stig,stig_fw,stig_av,cis_l1,cis_l2] [--platform win11|win10|win2022|win2019] [--json out.json] [--text] [--param key=value ...]

Reads a stored bundle or a directory of exports (no host contact), evaluates the Windows controls and prints a summary, or the full records as JSON (--json) / a text report (--text)."""
import argparse, sys
from . import from_path, audit, summarize, dumps, excerpt, PROFILES, STIG_PLATFORMS, profile_label, detect_platform, Insufficient

def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m app.compliance.wincfg")
    ap.add_argument("path"); ap.add_argument("--profile", default="stig"); ap.add_argument("--platform", choices=STIG_PLATFORMS); ap.add_argument("--json"); ap.add_argument("--text", action="store_true")
    ap.add_argument("--param", action="append", default=[], help="key=value organisation parameter: authorized_administrators, authorized_backup_operators, approved_ntp_servers, supported_build_min ...")
    ap.add_argument("--only", help="comma separated control ids")
    a = ap.parse_args(argv)
    profs = tuple(p.strip() for p in a.profile.split(",") if p.strip())
    bad = [p for p in profs if p not in PROFILES]
    if bad: print("unknown profile:", ", ".join(bad), "(choose from", ", ".join(PROFILES) + ")", file=sys.stderr); return 2
    params = dict(p.split("=", 1) for p in a.param if "=" in p)
    try: b = from_path(a.path)
    except (Insufficient, OSError) as e: print("insufficient input:", e, file=sys.stderr); return 2
    plat = a.platform or detect_platform(b)
    try: recs = audit(b, profs, params, only=set(a.only.split(",")) if a.only else None, platform=plat)
    except ValueError as e: print(e, file=sys.stderr); return 2
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh: fh.write(dumps(recs))
    if a.text:
        for r in recs: print(excerpt(r)); print()
    art = b.artifact(); print(f"input {art['name']} ({b.source_kind})  platform {plat or 'unknown'}  sha256 {art['sha256']}  redacted sha256 {art['redacted_sha256']}")
    from .core import platform_note
    if platform_note(b): print("note:", platform_note(b))
    for p, s in summarize(recs).items():
        print(f"{profile_label(p, plat)}: {s['total']} controls  pass {s['pass']}  fail {s['fail']}  needs-review {s['review']}  not-applicable {s['na']}  error {s['error']}")
    return 0

if __name__ == "__main__": sys.exit(main())
