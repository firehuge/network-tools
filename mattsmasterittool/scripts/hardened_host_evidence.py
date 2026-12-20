#!/usr/bin/env python3
"""Hardened host install evidence bundle (JSON + self-contained HTML).

Collects, into --evidence-out:
  * the applied hardened profile manifest (OS, kernel, MMIT version, service user, HTTPS port, TLS profile,
    SHA-256 of every rendered config)
  * systemd-analyze security for mmit.service (or a clearly labelled "not_available" / "dry_run" status)
  * a file permission audit of the MMIT folders
  * an OpenSCAP STIG profile scan when oscap and SSG content are installed; otherwise an honest status
    ("not_installed", "content_missing", "dry_run", "skipped") plus the exact command to run. Results are never invented.
  * a crosswalk from each applied setting to NIST 800-53 and STIG rule IDs (identifiers only, no benchmark text)

Read-only on the host: it only writes inside --evidence-out.
"""
import argparse
import datetime
import hashlib
import html
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
STIG_PROFILE = "xccdf_org.ssgproject.content_profile_stig"
SSG_DIRS = ("/usr/share/xml/scap/ssg/content", "/usr/share/scap-security-guide", "/opt/mmit/data/ssg")

# Applied setting -> control identifiers (IDs only).
CONTROLS = [
    ("dedicated non-root service account (nologin shell)", ["AC-6", "AC-6(1)"], ["RHEL-09-411030"]),
    ("systemd sandboxing drop-in (NoNewPrivileges, ProtectSystem=strict, empty capability set)", ["AC-6", "CM-7", "SI-7"], []),
    ("directory mode 0750 and file modes 0640 / 0600", ["AC-3", "AC-6"], ["RHEL-09-232045"]),
    ("TLS 1.2+ with FIPS / CNSA cipher profile on nginx", ["SC-8", "SC-8(1)", "SC-13"], ["RHEL-09-672035"]),
    ("HTTP security response headers (HSTS, nosniff, frame denial)", ["SC-8", "SC-18"], []),
    ("ASLR enabled (kernel.randomize_va_space=2)", ["SI-16"], ["RHEL-09-212010"]),
    ("ptrace restricted (kernel.yama.ptrace_scope=1)", ["AC-6", "SI-16"], ["RHEL-09-213020"]),
    ("kernel log and pointer restriction (dmesg_restrict, kptr_restrict)", ["AC-6", "SC-4"], ["RHEL-09-213025"]),
    ("reverse path filtering and TCP SYN cookies", ["SC-5", "SC-7"], ["RHEL-09-253035", "RHEL-09-253040"]),
    ("ICMP redirects and source routing not accepted", ["SC-7", "CM-6"], ["RHEL-09-253065", "RHEL-09-253070"]),
    ("auditd watches on MMIT data, config, TLS and service files", ["AU-2", "AU-3", "AU-12"], ["RHEL-09-654010", "RHEL-09-654015"]),
    ("firewall opens only the MMIT HTTPS port, only when already active", ["CM-7", "SC-7"], []),
]


def run(cmd, timeout=900):
    """Run a command without a shell; return (rc, stdout, stderr) or (None, '', reason)."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, "", str(e)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def mmit_version():
    try:
        with open(os.path.join(ROOT, "VERSION"), encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return "unknown"


def os_release(path="/etc/os-release"):
    info = {}
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                if "=" in line and not line.startswith("#"):
                    k, v = line.rstrip("\n").split("=", 1)
                    info[k] = v.strip().strip('"')
    except OSError:
        pass
    return info


def config_hashes(config_dir):
    out = []
    if config_dir and os.path.isdir(config_dir):
        for name in sorted(os.listdir(config_dir)):
            p = os.path.join(config_dir, name)
            if os.path.isfile(p):
                out.append({"file": name, "sha256": sha256(p), "bytes": os.path.getsize(p)})
    return out


def systemd_security(mode, unit="mmit.service"):
    exe = shutil.which("systemd-analyze")
    if mode == "dry_run":
        return {"status": "dry_run", "note": "service not installed or changed by a dry run; run "
                "'systemd-analyze security mmit.service' after the hardened install"}
    if not exe or not os.path.isdir("/run/systemd/system"):
        return {"status": "not_available", "note": "systemd is not running on this host"}
    rc, out, err = run([exe, "security", "--no-pager", unit], timeout=60)
    if rc != 0:
        return {"status": "error", "note": (err or out).strip()[:400]}
    checks, score, exposure = [], None, None
    for line in out.splitlines():
        m = re.match(r"^\s*([\u2713\u2717xX\u2714])\s+(\S+)\s+(.*?)\s{2,}(\S.*?)\s*$", line)
        if m:
            checks.append({"check": m.group(2), "ok": m.group(1) in ("\u2713", "\u2714"), "description": m.group(3).strip()})
        m2 = re.search(r"Overall exposure level for \S+:\s*([0-9.]+)\s*(\S+)?", line)
        if m2:
            score, exposure = float(m2.group(1)), (m2.group(2) or "")
    return {"status": "collected", "exposure_score": score, "exposure_level": exposure, "checks": checks,
            "checks_ok": sum(1 for c in checks if c["ok"]), "checks_total": len(checks)}


def _mode(path):
    try:
        st = os.lstat(path)
    except OSError:
        return None
    import pwd
    import grp
    try:
        owner = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        owner = str(st.st_uid)
    try:
        group = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        group = str(st.st_gid)
    return {"mode": format(stat.S_IMODE(st.st_mode), "04o"), "owner": owner, "group": group,
            "type": "dir" if stat.S_ISDIR(st.st_mode) else ("link" if stat.S_ISLNK(st.st_mode) else "file")}


def permission_audit(data_dir, mode):
    """Expected modes for MMIT paths. Missing paths are reported as 'absent' (normal for a dry run)."""
    targets = [("/opt/mmit", "0750", "dir"), (data_dir, "0750", "dir"), ("/etc/mmit", "0750", "dir"),
               ("/var/log/mmit", "0750", "dir"), ("/etc/ssl/mmit", None, "dir"),
               (os.path.join(data_dir, "itops.db"), "0640", "file"), ("/etc/mmit/hardened-profile.env", "0640", "file"),
               ("/etc/ssl/mmit/mmit.key", "0600", "file"), ("/etc/ssl/mmit/mmit.crt", "0644", "file"),
               ("/etc/systemd/system/mmit.service.d/10-mmit-hardened.conf", "0644", "file"),
               ("/etc/sysctl.d/99-mmit-stig.conf", "0644", "file")]
    rows = []
    for path, expected, _kind in targets:
        info = _mode(path)
        row = {"path": path, "expected_mode": expected}
        if info is None:
            row["status"] = "absent"
        else:
            row.update(info)
            if expected is None:
                row["status"] = "recorded"
            elif info["type"] == "link":
                row["status"] = "symlink"
            else:
                # compliant when no permission bit is set beyond the expected mode
                row["status"] = "ok" if int(info["mode"], 8) & ~int(expected, 8) == 0 else "too_open"
        rows.append(row)
    return {"mode": mode, "paths": rows,
            "too_open": sum(1 for r in rows if r["status"] == "too_open"),
            "absent": sum(1 for r in rows if r["status"] == "absent")}


def ssg_candidates(info):
    i = (info.get("ID") or "").lower()
    like = (info.get("ID_LIKE") or "").lower().split()
    major = (info.get("VERSION_ID") or "").split(".")[0]
    ver = (info.get("VERSION_ID") or "").replace(".", "")
    if i == "rocky" and major:
        return [f"ssg-rl{major}-ds.xml", f"ssg-rhel{major}-ds.xml"]
    if i in ("rhel", "almalinux", "centos", "ol") and major:
        return [f"ssg-rhel{major}-ds.xml"]
    if i == "ubuntu" and ver:
        return [f"ssg-ubuntu{ver}-ds.xml"]
    if i == "debian" and major:
        return [f"ssg-debian{major}-ds.xml"]
    if ("rhel" in like or "fedora" in like) and major:
        return [f"ssg-rhel{major}-ds.xml"]
    return []


def find_ssg(info, extra_dirs=()):
    for d in tuple(extra_dirs) + SSG_DIRS:
        for name in ssg_candidates(info):
            p = os.path.join(d, name)
            if os.path.isfile(p):
                return p
        if os.path.isdir(d):
            for sub in sorted(os.listdir(d), reverse=True):
                for name in ssg_candidates(info):
                    p = os.path.join(d, sub, name)
                    if os.path.isfile(p):
                        return p
    return None


def oscap_command(ds, out_dir):
    return ["oscap", "xccdf", "eval", "--profile", STIG_PROFILE,
            "--results-arf", os.path.join(out_dir, "openscap-arf.xml"),
            "--results", os.path.join(out_dir, "openscap-results.xml"),
            "--report", os.path.join(out_dir, "openscap-report.html"), ds or "<ssg-datastream>"]


def parse_xccdf_results(path):
    """Count <rule-result> outcomes in an XCCDF results or ARF file. Regex-based: no XML entity expansion."""
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    counts = {}
    rules = []
    for block in re.finditer(r"<(?:\w+:)?rule-result\b([^>]*)>(.*?)</(?:\w+:)?rule-result>", text, re.S):
        attrs, body = block.group(1), block.group(2)
        m = re.search(r"<(?:\w+:)?result(?:\s[^>]*)?>\s*([A-Za-z]+)\s*</(?:\w+:)?result>", body)
        if not m:
            continue
        res = m.group(1).lower()
        counts[res] = counts.get(res, 0) + 1
        idm = re.search(r'idref="([^"]+)"', attrs)
        sev = re.search(r'severity="([^"]+)"', attrs)
        rules.append({"rule": idm.group(1) if idm else "", "result": res, "severity": sev.group(1) if sev else ""})
    passed, failed = counts.get("pass", 0), counts.get("fail", 0)
    return {"counts": counts, "pass": passed, "fail": failed, "total_rule_results": sum(counts.values()),
            "pass_rate_pct": round(100.0 * passed / (passed + failed), 1) if passed + failed else None,
            "failed_rules": [r["rule"] for r in rules if r["result"] == "fail"]}


def openscap(mode, out_dir, info, skip=False, results_file=None, ssg_dirs=()):
    ds = find_ssg(info, ssg_dirs)
    cmd = oscap_command(ds, out_dir)
    base = {"profile": STIG_PROFILE, "datastream": ds, "command": " ".join(cmd)}
    if results_file:  # parse an existing results file (offline review); never runs a scan
        if not os.path.isfile(results_file):
            return dict(base, openscap_status="results_missing", summary=None)
        return dict(base, openscap_status="parsed_existing_results", results_file=results_file,
                    summary=parse_xccdf_results(results_file))
    if mode == "dry_run":
        return dict(base, openscap_status="dry_run", summary=None, note="no scan is run during a dry run")
    if skip:
        return dict(base, openscap_status="skipped", summary=None)
    if not shutil.which("oscap"):
        return dict(base, openscap_status="not_installed", summary=None,
                    note="install openscap-scanner (and scap-security-guide) and run the command above")
    if not ds:
        return dict(base, openscap_status="content_missing", summary=None,
                    note="no SCAP Security Guide datastream found for this OS")
    rc, out, err = run(cmd, timeout=3600)
    # oscap exit codes: 0 = all pass, 2 = at least one rule failed; anything else is an error
    res = os.path.join(out_dir, "openscap-results.xml")
    if rc not in (0, 2) or not os.path.isfile(res):
        return dict(base, openscap_status="error", exit_code=rc, summary=None, note=(err or out).strip()[:400])
    return dict(base, openscap_status="completed", exit_code=rc, summary=parse_xccdf_results(res),
                artifacts=[n for n in ("openscap-arf.xml", "openscap-results.xml", "openscap-report.html")
                           if os.path.isfile(os.path.join(out_dir, n))])


def render_html(rep):
    e = html.escape
    m = rep["manifest"]
    rows = "".join(f"<tr><td>{e(k)}</td><td>{e(str(v))}</td></tr>" for k, v in m.items() if k != "configs")
    cfgs = "".join(f"<tr><td>{e(c['file'])}</td><td><code>{e(c['sha256'])}</code></td><td>{c['bytes']}</td></tr>"
                   for c in m["configs"])
    sd = rep["systemd_security"]
    sdrows = "".join(f"<tr><td>{e(c['check'])}</td><td>{'yes' if c['ok'] else 'no'}</td><td>{e(c['description'])}</td></tr>"
                     for c in sd.get("checks", []))
    perms = "".join(f"<tr><td>{e(p['path'])}</td><td>{e(p.get('mode', '-'))}</td><td>{e(p.get('owner', '-'))}:"
                    f"{e(p.get('group', '-'))}</td><td>{e(p['expected_mode'] or '-')}</td><td>{e(p['status'])}</td></tr>"
                    for p in rep["permissions"]["paths"])
    osc = rep["openscap"]
    s = osc.get("summary")
    oscsum = (f"<p>Pass: {s['pass']} &middot; Fail: {s['fail']} &middot; Rule results: {s['total_rule_results']}</p>"
              f"<p>Counts: {e(json.dumps(s['counts'], sort_keys=True))}</p>") if s else \
        "<p>No scan results recorded. Nothing here is estimated.</p>"
    ctl = "".join(f"<tr><td>{e(c['setting'])}</td><td>{e(', '.join(c['nist_800_53']))}</td>"
                  f"<td>{e(', '.join(c['stig_ids']) or '-')}</td></tr>" for c in rep["controls"])
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>MMIT hardened host evidence</title>
<style>body{{font-family:system-ui,sans-serif;margin:2em;color:#222}}table{{border-collapse:collapse;margin:1em 0}}
td,th{{border:1px solid #bbb;padding:4px 8px;text-align:left}}code{{font-size:.9em}}</style></head><body>
<h1>MMIT hardened host evidence</h1>
<p>Generated {e(rep["generated_utc"])} &middot; mode: {e(rep["mode"])}</p>
<h2>Profile manifest</h2><table><tr><th>Field</th><th>Value</th></tr>{rows}</table>
<h3>Rendered configuration SHA-256</h3><table><tr><th>File</th><th>SHA-256</th><th>Bytes</th></tr>{cfgs}</table>
<h2>systemd-analyze security</h2><p>Status: {e(sd["status"])}{" &middot; exposure " + e(str(sd.get("exposure_score"))) + " " + e(str(sd.get("exposure_level") or "")) if sd.get("exposure_score") is not None else ""}</p>
<table><tr><th>Check</th><th>OK</th><th>Description</th></tr>{sdrows}</table>
<h2>File permission audit</h2><table><tr><th>Path</th><th>Mode</th><th>Owner</th><th>Expected</th><th>Status</th></tr>{perms}</table>
<h2>OpenSCAP</h2><p>Status: <b>{e(osc["openscap_status"])}</b> &middot; profile: {e(osc["profile"])}</p>{oscsum}
<p>Command: <code>{e(osc["command"])}</code></p>
<h2>Control crosswalk (identifiers only)</h2><table><tr><th>Applied setting</th><th>NIST SP 800-53</th><th>STIG rule ID</th></tr>{ctl}</table>
</body></html>
'''


def build(args):
    out = os.path.abspath(args.evidence_out)
    os.makedirs(out, exist_ok=True)
    info = os_release()
    manifest = {
        "os": args.os_pretty or info.get("PRETTY_NAME", "unknown"),
        "os_id": args.os_id or info.get("ID", "unknown"),
        "os_version": args.os_version or info.get("VERSION_ID", ""),
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "mmit_version": mmit_version(),
        "service_user": args.user,
        "https_port": args.port,
        "tls_profile": args.tls_profile,
        "data_dir": args.data_dir,
        "mode": args.mode,
        "configs": config_hashes(args.config_dir),
    }
    rep = {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": args.mode,
        "manifest": manifest,
        "systemd_security": systemd_security(args.mode),
        "permissions": permission_audit(args.data_dir, args.mode),
        "openscap": openscap(args.mode, out, info, skip=args.skip_openscap, results_file=args.oscap_results),
        "controls": [{"setting": s, "nist_800_53": n, "stig_ids": t} for s, n, t in CONTROLS],
    }
    with open(os.path.join(out, "hardened-host-evidence.json"), "w", encoding="utf-8") as f:
        json.dump(rep, f, indent=2, sort_keys=True)
        f.write("\n")
    with open(os.path.join(out, "hardened-host-evidence.html"), "w", encoding="utf-8") as f:
        f.write(render_html(rep))
    return rep


def main(argv=None):
    ap = argparse.ArgumentParser(description="MMIT hardened host evidence bundle")
    ap.add_argument("--evidence-out", required=True)
    ap.add_argument("--config-dir", default=None, help="folder of rendered configs to hash")
    ap.add_argument("--mode", choices=("dry_run", "applied"), default="applied")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--user", default="mmit")
    ap.add_argument("--tls-profile", default="fips")
    ap.add_argument("--data-dir", default="/opt/mmit/data")
    ap.add_argument("--os-id", default="")
    ap.add_argument("--os-version", default="")
    ap.add_argument("--os-pretty", default="")
    ap.add_argument("--skip-openscap", action="store_true")
    ap.add_argument("--oscap-results", default=None, help="parse an existing XCCDF / ARF results file instead of scanning")
    args = ap.parse_args(argv)
    rep = build(args)
    print(f"Evidence bundle: {os.path.abspath(args.evidence_out)}/hardened-host-evidence.json + .html "
          f"(openscap_status={rep['openscap']['openscap_status']}, systemd={rep['systemd_security']['status']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
