"""Content fetch for installs/cron:  python -m app.content_cli [ssg] [nist] [stig] [--offline DIR]
CIS Benchmark import (your own licensed PDF/CSV/XLSX/ZIP):  python -m app.content_cli cis FILE [--product P] [--version V] [--device-type T] [--dry-run]
Each step is independent and non-fatal. Offline: drop scap-security-guide-*.zip, U_SRG-STIG_Library_*.zip and the
NIST OSCAL JSON files (same names as the download URLs) into DIR; otherwise distro SSG (/usr/share/xml/scap/ssg/content) is used."""
import os, sys, glob, shutil, json
from . import db, content

def log(m): print(f"[content] {m}", flush=True)

def ssg(off):
    try: log(f"SSG: {content.update_ssg(progress=log)}"); return
    except Exception as e: log(f"SSG online fetch failed: {e}")
    z = sorted(glob.glob(os.path.join(off or "", "scap-security-guide-*.zip")))
    if off and z: log(f"SSG offline: {content.update_ssg(open(z[-1], 'rb').read(), log)}"); return
    src = [f for f in glob.glob("/usr/share/xml/scap/ssg/content/ssg-*-ds.xml")]
    if src:
        d = os.path.join(db.DATA_DIR, "ssg"); os.makedirs(d, exist_ok=True)
        for f in src: shutil.copy(f, d)
        if not os.path.exists(os.path.join(d, ".version")): open(os.path.join(d, ".version"), "w").write("distro")
        log(f"SSG: copied {len(src)} distro datastreams")
    else: log("SSG: no content available — upload scap-security-guide-*.zip under Library")

def nist(off):
    files = {}
    if off:
        for k, u in content.URLS.items():
            p = os.path.join(off, os.path.basename(u))
            if os.path.exists(p): files[k] = p
    try:
        r = content.import_nist(log, files); log(f"NIST: {r}")
        log(f"CCI mappings: {content.import_cci(open(files['CCI'], 'rb').read() if 'CCI' in files else None)}")
        content.auto_assign()
    except Exception as e: log(f"NIST/CCI failed: {e} — upload the OSCAL files under Library")

def stig(off):
    z = sorted(glob.glob(os.path.join(off or "", "U_SRG-STIG_Library_*.zip"))) if off else []
    try:
        meta = None
        if z:
            path = z[-1]
            import hashlib
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for ch in iter(lambda: f.read(1 << 20), b""): h.update(ch)
            # Infer release label from filename U_SRG-STIG_Library_October_2026.zip
            import re as _re
            m = _re.search(r"U_SRG-STIG_Library_(.+?)\.zip$", os.path.basename(path), _re.I)
            meta = {
                "url": f"file://{os.path.abspath(path)}" if not off else f"https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/{os.path.basename(path)}",
                "sha256": h.hexdigest(),
                "release_label": (m.group(1).replace("_", " ") if m else ""),
            }
            # Prefer official URL when filename matches public library naming
            if m:
                meta["url"] = f"https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/{os.path.basename(path)}"
        else:
            path, meta = content.download_stig_library(progress=log)
        out, errs = content.import_stig_zip(
            open(path, "rb").read(), os.path.basename(path), None, log,
            source_url=(meta or {}).get("url"), content_sha256=(meta or {}).get("sha256"),
            release_label=(meta or {}).get("release_label"))
        log(f"STIG: {len(out)} benchmarks, {sum(n for _, n in out)} rules, {len(errs)} errors; sha256={(meta or {}).get('sha256','')[:16]}…")
        content.auto_assign()
    except Exception as e: log(f"STIG failed: {e}")

def cis(a):
    from . import cisimport as ci
    opt = lambda k: a[a.index(k) + 1] if k in a else ""
    f = a[1]; tok = ci.stage(open(f, "rb").read(), os.path.basename(f)); st = ci.load(tok)
    for i, p in enumerate(st["parts"]):
        if p["kind"] == "pdf":
            s = p["stats"]; log(f"{p['fname']}: {p['name']} v{p['version']} — {s['total']} recommendations (summary table {s['summary']}), "
                                f"{s['automated']} automated / {s['manual']} manual, L1 {s['l1']} / L2 {s['l2']}; missing {s['missing']}; {'; '.join(p['notes'])}")
        else: log(f"{p['fname']}: {p['kind']}")
    if "--dry-run" in a: ci.discard(tok); return
    ch = {i: {"product": opt("--product"), "version": opt("--version"), "device_type": opt("--device-type") or None} for i in range(len(st["parts"]))}
    for fid, key, n, c, s in ci.commit(tok, ch): log(f"imported {key} (framework #{fid}): {n} new, {c} updated, {s} unchanged")

if __name__ == "__main__":
    a = sys.argv[1:]; off = None
    if a and a[0] == "cis":
        from . import main  # noqa: F401
        db.init(); cis(a); sys.exit(0)
    if "--offline" in a: i = a.index("--offline"); off = a[i + 1]; del a[i:i + 2]
    from . import main  # noqa: F401  (full app import resolves seed-time imports)
    db.init()
    for step in (a or ["ssg", "nist"]): {"ssg": ssg, "nist": nist, "stig": stig}[step](off)
