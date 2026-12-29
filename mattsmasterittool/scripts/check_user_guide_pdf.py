#!/usr/bin/env python3
"""Check the user guide PDF text with the same rules as public_guard.

The PDF is a release asset, not a tracked file, so public_guard cannot scan it
directly. This script extracts the text and applies the guard's own checks.
It does not change public_guard.

An identifier that already ships in the public MODULES list is allowed when the
flagged span lies inside that identifier. Any other hit fails the check.

Usage:
  python scripts/check_user_guide_pdf.py PDF [--modules PATH] [--guard PATH]
"""
import argparse
import ast
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_guard(guard_path):
    """Load public_guard without running its command-line entry point."""
    import importlib.util
    import tempfile
    src = Path(guard_path).read_text(encoding="utf-8")
    lines = src.splitlines()
    if not lines or lines[-1].strip() != "main()":
        raise SystemExit("public_guard.py does not end with main(); refusing to reuse it")
    tmp = tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8")
    try:
        tmp.write(chr(10).join(lines[:-1]) + chr(10))
        tmp.close()
        spec = importlib.util.spec_from_file_location("public_guard_lib", tmp.name)
        mod = importlib.util.module_from_spec(spec)
        cwd = os.getcwd()
        try:
            os.chdir(Path(guard_path).resolve().parent.parent)
            spec.loader.exec_module(mod)
        finally:
            os.chdir(cwd)
    finally:
        os.unlink(tmp.name)
    return mod.__dict__


def find_guard(explicit):
    if explicit:
        return Path(explicit)
    env = os.environ.get("MMIT_PUBLIC_GUARD", "").strip()
    if env:
        return Path(env)
    public_tree = os.environ.get("MMIT_PUBLIC_TREE", "").strip()
    candidates = []
    if public_tree:
        candidates.append(Path(public_tree).resolve().parent / "scripts" / "public_guard.py")
    candidates.append(ROOT.parent / "scripts" / "public_guard.py")
    candidates.append(Path("/workspace/nt-mmit-beta/scripts/public_guard.py"))
    for c in candidates:
        if c.is_file():
            return c
    raise SystemExit("public_guard.py not found; set MMIT_PUBLIC_GUARD")


def read_modules(path):
    src = Path(path).read_text(encoding="utf-8")
    for node in ast.parse(src).body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "MODULES" for t in node.targets):
            return list(ast.literal_eval(node.value))
    raise SystemExit("MODULES not found in " + str(path))


def extract_text(pdf):
    r = subprocess.run(["pdftotext", "-layout", str(pdf), "-"], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("could not extract PDF text")
    meta = subprocess.run(["pdfinfo", str(pdf)], capture_output=True, text=True)
    return r.stdout + "\n" + (meta.stdout or "")


def scan(ns, text, path_label):
    CFG = ns["CFG"]
    pats = ns["terms"]()
    problems = []
    allowed_terms = {t.lower() for q, ts in CFG["allow_terms_in_paths"].items() if path_label.startswith(q) for t in ts}
    priv_ok = any(path_label.startswith(p) for p in CFG["private_ok_paths"])
    skip_terms = any(path_label.startswith(q) for q in CFG["skip_terms_paths"])
    for ln, line in enumerate(text.split("\n"), 1):
        for m in ns["IP4"].finditer(line):
            try:
                ip = ns["ipaddress"].ip_address(m.group(0))
            except ValueError:
                continue
            s = m.group(0)
            if any(ip in d for d in ns["DOC"]) or ip.is_unspecified or ip.is_loopback or ip.is_multicast or s.startswith(("255.", "0.")) or ip in ns["ipaddress"].ip_network("100." + "64.0.0/10"):
                continue
            if s.startswith("192." + "168."):
                if s != "192." + "168.0.0" and not any(path_label.startswith(p) for p in CFG["allow_192_168_paths"]):
                    problems.append((ln, m.start(), m.end(), "192.168.x.x address"))
            elif ip.is_private:
                if not priv_ok:
                    problems.append((ln, m.start(), m.end(), "private address outside example paths"))
            elif s not in CFG["allow_public_ips"] and not any(path_label.startswith(q) for q in CFG["allow_public_ip_paths"]) and not re.search(r"\d+\.\d+\.\d+\.\d+/\d+|version|v\d|detail-version|\d+\.\d+\.\d+\.\d+-", line[max(0, m.start() - 12):m.end() + 12]):
                if not re.search(r"(?i)version|release|content|panos|pan-os|app-id|threat|build", line):
                    problems.append((ln, m.start(), m.end(), "public address outside documentation ranges"))
        for m in ns["SERIAL"].finditer(line):
            v = m.group(0)
            if not (re.search(r"(\d)\1{3,}", v) or "0123456789" in v or "1234567890" in v):
                problems.append((ln, m.start(), m.end(), "serial-like number"))
        for m in ([] if any(path_label.startswith(p) for p in CFG["allow_email_paths"]) else ns["EMAIL"].finditer(line)):
            dom = m.group(1).lower()
            if not (dom in ("example.com", "example.org", "example.net") or dom.endswith((".example.com", ".example.org", "noreply.github.com", ".test", ".invalid")) or m.group(0) in CFG["allow_emails"] or dom in ("github.com", "ssh.github.com", "host.example")):
                problems.append((ln, m.start(), m.end(), "e-mail address"))
        for p in ([] if skip_terms else pats):
            for m in p.finditer(line):
                if m.group(0).lower() not in allowed_terms:
                    problems.append((ln, m.start(), m.end(), "customer marker (private list)"))
    return problems


def inside_public_module(line, start, end, modules):
    for name in modules:
        pos = 0
        while True:
            i = line.find(name, pos)
            if i < 0:
                break
            if i <= start and end <= i + len(name):
                return True
            pos = i + 1
    return False


def main(argv=None):
    ap = argparse.ArgumentParser(description="Scan a user guide PDF with public_guard rules.")
    ap.add_argument("pdf")
    ap.add_argument("--modules", default="", help="app/p4/__init__.py whose MODULES list is the public list")
    ap.add_argument("--guard", default="", help="path to public_guard.py")
    args = ap.parse_args(argv)
    guard = find_guard(args.guard)
    ns = load_guard(guard)
    modules_path = Path(args.modules) if args.modules else ROOT / "app" / "p4" / "__init__.py"
    modules = read_modules(modules_path)
    text = extract_text(args.pdf)
    # Treat the PDF as a file under the public MMIT tree so the same path allowances apply.
    problems = scan(ns, text, "mattsmasterittool/mmit-user-guide.pdf")
    lines = text.split("\n")
    allowed = 0
    real = []
    for ln, start, end, why in problems:
        if inside_public_module(lines[ln - 1], start, end, modules):
            allowed += 1
        else:
            real.append((ln, why))
    print(f"user-guide PDF guard: {len(real)} finding(s), {allowed} allowed public module identifier(s)")
    for ln, why in real:
        print(f"user-guide PDF guard: line {ln}: {why}")
    return 1 if real else 0


if __name__ == "__main__":
    sys.exit(main())
