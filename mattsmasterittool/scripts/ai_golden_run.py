"""Run one AI golden family against the configured endpoint and record the result (same as the button on /settings/ai).
Usage: python scripts/ai_golden_run.py --family linux|network|documents   (uses the app database from ITOPS_DB; makes model calls only to the configured endpoint)"""
import argparse, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--family", required=True, choices=["documents", "linux", "network"]); a = ap.parse_args()
    from app.db import q
    from app.p4 import aieval
    g = q("SELECT * FROM ai_golden_runs WHERE id=?", (aieval.golden_run(a.family, "cli"),), one=True)
    print(f"{a.family}: {g['agree']}/{g['cases']} agree, {g['citation_fail']} citation failures, model {g['model']}, template {g['template_version']}: {'PASS' if g['pass'] else 'NOT PASSED'}")
    return 0 if g["pass"] else 1

if __name__ == "__main__": sys.exit(main())
