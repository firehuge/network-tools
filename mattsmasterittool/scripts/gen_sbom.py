#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 JSON SBOM for an MMIT release (offline, stdlib-only).

Usage:
  python3 scripts/gen_sbom.py --output dist/mmit-0.44.0-beta.1.cdx.json
  python3 scripts/gen_sbom.py --output sbom.json --version 0.44.0-beta.1 --git-sha abc1234 --dep-check
"""
import argparse
import datetime as dt
import hashlib
import importlib.metadata as ilm
import json
import os
import re
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REQ_FILE = ROOT / "install" / "requirements.txt"
FONT_LICENSE = ROOT / "app" / "static" / "fonts" / "DEJAVU-LICENSE.txt"

# Fallback declared licenses from THIRD_PARTY_LICENSES when built outside a venv.
KNOWN_LICENSES = {
    "acme": "Apache-2.0",
    "bcrypt": "Apache-2.0",
    "boto3": "Apache-2.0",
    "cryptography": "Apache-2.0 OR BSD-3-Clause",
    "cvss": "LGPL-3.0-or-later",
    "fastapi": "MIT",
    "httpx": "BSD-3-Clause",
    "itsdangerous": "BSD-3-Clause",
    "jinja2": "BSD-3-Clause",
    "josepy": "Apache-2.0",
    "jsonschema": "MIT",
    "ldap3": "LGPL-3.0-only",
    "lxml": "BSD-3-Clause",
    "openpyxl": "MIT",
    "paramiko": "LGPL-2.1-only",
    "pdfplumber": "MIT",
    "psycopg": "LGPL-3.0-only",
    "pyjwt": "MIT",
    "pyotp": "MIT",
    "pysnmp": "BSD-2-Clause",
    "python-multipart": "Apache-2.0",
    "pywinrm": "MIT",
    "pyyaml": "MIT",
    "reportlab": "BSD-3-Clause",
    "signxml": "Apache-2.0",
    "uvicorn": "BSD-3-Clause",
    "webauthn": "BSD-3-Clause",
}

REQ_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[([^\]]+)\])?\s*(.*)$")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _git(cmd: list[str], default: str) -> str:
    try:
        out = subprocess.check_output(["git", "-C", str(ROOT)] + cmd, stderr=subprocess.DEVNULL, text=True).strip()
        return out or default
    except Exception:
        return default


def parse_requirements(path: Path = REQ_FILE) -> list[dict]:
    items = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = REQ_RE.match(line)
        if not m:
            raise ValueError(f"Unparseable requirement line: {raw!r}")
        name, extras, spec = m.group(1), (m.group(2) or "").strip(), (m.group(3) or "").strip()
        items.append({"name": name, "norm": _norm(name), "extras": extras, "spec": spec})
    items.sort(key=lambda x: x["norm"])
    return items


def _installed_meta(name: str) -> tuple[str | None, str | None]:
    for cand in (name, _norm(name)):
        try:
            dist = ilm.distribution(cand)
            ver = dist.version
            lic = dist.metadata.get("License-Expression") or dist.metadata.get("License")
            if lic:
                lic = lic.splitlines()[0].strip()
                if len(lic) > 80 or lic.upper() == "UNKNOWN":
                    lic = None
            return ver, lic
        except ilm.PackageNotFoundError:
            continue
    return None, None


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_sbom(version: str, git_sha: str, build_date: str, req_file: Path = REQ_FILE) -> dict:
    reqs = parse_requirements(req_file)
    app_purl = f"pkg:github/firehuge/network-tools@mmit-v{version}"
    serial = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'https://github.com/firehuge/network-tools/releases/tag/mmit-v{version}#{git_sha}')}"
    ts = f"{build_date}T00:00:00Z" if re.fullmatch(r"\d{4}-\d{2}-\d{2}", build_date) else dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    components = []
    dep_refs = []

    for r in reqs:
        inst_ver, inst_lic = _installed_meta(r["name"])
        comp_ver = inst_ver or (r["spec"].lstrip(">=<~!= ") if r["spec"] else "unpinned")
        lic_id = KNOWN_LICENSES.get(r["norm"]) or inst_lic
        purl = f"pkg:pypi/{r['norm']}@{comp_ver}" if inst_ver else f"pkg:pypi/{r['norm']}"
        bom_ref = f"pkg:pypi/{r['norm']}@{comp_ver}"
        props = [{"name": "mmit:requirement_spec", "value": r["spec"] or "*"}]
        if r["extras"]:
            props.append({"name": "mmit:requirement_extras", "value": r["extras"]})
        props.append({"name": "mmit:version_source", "value": "installed_env" if inst_ver else "requirements_txt"})
        comp = {
            "type": "library",
            "bom-ref": bom_ref,
            "name": r["name"],
            "version": comp_ver,
            "scope": "required",
            "purl": purl,
            "properties": props,
        }
        if lic_id:
            if " OR " in lic_id or " AND " in lic_id:
                comp["licenses"] = [{"expression": lic_id}]
            else:
                comp["licenses"] = [{"license": {"id": lic_id}}]
        components.append(comp)
        dep_refs.append(bom_ref)

    if FONT_LICENSE.is_file():
        font_ref = "asset:font/dejavu-sans"
        components.append({
            "type": "file",
            "bom-ref": font_ref,
            "name": "DejaVu Sans (bundled PDF font)",
            "version": "2.37",
            "scope": "required",
            "hashes": [{"alg": "SHA-256", "content": _sha256_file(FONT_LICENSE)}],
            "licenses": [{"license": {"name": "Bitstream Vera / DejaVu"}}],
            "properties": [{"name": "mmit:license_file", "value": "app/static/fonts/DEJAVU-LICENSE.txt"}],
        })
        dep_refs.append(font_ref)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "mmit-gen-sbom",
                        "version": version,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": app_purl,
                "name": "mmit",
                "version": version,
                "purl": app_purl,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "properties": [
                    {"name": "mmit:git_sha", "value": git_sha},
                    {"name": "mmit:build_date", "value": build_date},
                ],
            },
        },
        "components": components,
        "dependencies": [
            {"ref": app_purl, "dependsOn": dep_refs},
            *[{"ref": ref, "dependsOn": []} for ref in dep_refs],
        ],
    }


def run_dep_check(req_file: Path = REQ_FILE) -> int:
    reqs = parse_requirements(req_file)
    missing_lic = [r["name"] for r in reqs if r["norm"] not in KNOWN_LICENSES and not _installed_meta(r["name"])[1]]
    if missing_lic:
        print(f"dep-check WARN: packages without mapped license metadata: {', '.join(missing_lic)}", file=sys.stderr)
    if os.environ.get("MMIT_SKIP_PIP_AUDIT") == "1" or os.environ.get("MMIT_OFFLINE") == "1":
        print(f"dep-check OK: {len(reqs)} requirements parsed (pip-audit skipped in offline mode)")
        return 0
    pip_audit = shutil.which("pip-audit")
    if not pip_audit:
        print(f"dep-check OK: {len(reqs)} requirements parsed (pip-audit not installed; install pip-audit for CVE scan)")
        return 0
    res = subprocess.run([pip_audit, "-r", str(req_file)], capture_output=True, text=True)
    if res.returncode != 0:
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        return res.returncode
    print(f"dep-check OK: {len(reqs)} requirements parsed and pip-audit clean")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Generate CycloneDX 1.5 SBOM for MMIT")
    p.add_argument("--output", "-o", required=True, help="Output .cdx.json path")
    p.add_argument("--version", default="", help="Override VERSION file")
    p.add_argument("--git-sha", default="", help="Override git short SHA")
    p.add_argument("--build-date", default="", help="Override build date (YYYY-MM-DD)")
    p.add_argument("--dep-check", action="store_true", help="Run dependency hygiene / optional pip-audit check")
    a = p.parse_args(argv)

    version = a.version.strip() or (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    git_sha = a.git_sha.strip() or _git(["rev-parse", "--short", "HEAD"], "unknown")
    build_date = a.build_date.strip() or _git(["log", "-1", "--format=%cs"], dt.date.today().isoformat())

    if a.dep_check:
        rc = run_dep_check()
        if rc != 0:
            return rc

    sbom = build_sbom(version, git_sha, build_date)
    out = Path(a.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out} ({len(sbom['components'])} components)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
