#!/usr/bin/env python3
"""Generated reference lists for the MMIT User Guide (Part V).

Reads the source code with `ast` (nothing is imported or run) and returns Markdown
tables that scripts/build_user_guide.py inserts into docs/user-guide/16-server-cloud-and-lifecycle-checks.md
at these markers:

    <!-- generated: server-checks -->
    <!-- generated: cloud-posture-checks -->
    <!-- generated: lifecycle-checks -->

Sources:
  * app/p4/patching.py and app/p4/sbom.py: top-level audit_* / compute_* functions
    (function name, first docstring line, severities used in findings).
  * app/p4/awsposture.py and app/p4/cloudposture.py: the _finding(...) calls of the
    AWS, Azure and GCP cloud posture pages (check ID, title, severity, control IDs).
  * app/p4/cloud_posture.py: the add("CP-...") rules of the multi-cloud posture evaluator.

Testing tier labels follow Appendix B: "Live device", "Public API", "Sandbox or
simulated" and "Not yet tested (logic only)". docs/TESTING-MATRIX.md is used when it
names the check. Otherwise a check that a test suite in tests/ exercises is "Sandbox or
simulated" (Moto-simulated AWS for the AWS auditors). A check with neither is
"Not yet tested (logic only)". A docstring that says "live" describes the data source,
not a test, so it is never used as a tier.

Host names inside descriptions are replaced by the service name so the guide stays free
of host names.
"""
import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MARKERS = {
    "<!-- generated: server-checks -->": "server",
    "<!-- generated: cloud-posture-checks -->": "cloud",
    "<!-- generated: lifecycle-checks -->": "lifecycle",
}
PART5_FILE = "16-server-cloud-and-lifecycle-checks.md"

HOST_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|org|net|io|gov|edu|mil|dev|app)\b", re.I)
HOST_NAMES = {
    "postgresql.org": "the PostgreSQL project", "proxy.golang.org": "the Go module proxy",
    "peps.python.org": "Python release-cycle data", "deps.dev": "dependency metadata service",
    "go.dev": "the Go project", "nodejs.org": "the Node.js project",
    "php.net": "the PHP project", "crates.io": "the Rust crate registry",
    "api.nuget.org": "the NuGet registry", "pub.dev": "Dart package registry",
    "kernel.org": "the Linux kernel project", "quay.io": "Quay", "ruby-lang.org": "the Ruby project",
}
SEV_ORDER = ["critical", "high", "medium", "low"]

TIER_SANDBOX = "Sandbox or simulated (Moto-simulated AWS)"
TIER_SIM = "Sandbox or simulated"
TIER_PUBLIC = "Public API"
TIER_LAB = "Live device"
TIER_NONE = "Not yet tested (logic only)"


def _read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def _functions(rel):
    src = _read(rel)
    out = []
    for node in ast.parse(src).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith(("audit_", "compute_")):
            seg = ast.get_source_segment(src, node) or ""
            doc = (ast.get_docstring(node) or "").strip().split("\n")[0].strip()
            sevs = [s for s in SEV_ORDER if re.search(r"['\"]severity['\"]\s*:\s*['\"]" + s + r"['\"]", seg)]
            out.append({"file": rel, "name": node.name, "doc": doc, "sevs": sevs, "src": seg})
    return out


def _clean(text):
    text = HOST_RE.sub(lambda m: HOST_NAMES.get(m.group(0).lower(), m.group(0).split(".")[-2]), text)
    text = text.replace("|", "/").replace("\n", " ")
    text = re.sub(r"\b(live|official) the ", r"\1 the ", text)
    text = text.replace("official the ", "the ").replace("live the ", "the ")
    text = re.sub(r"\s+", " ", text).strip()
    return text.rstrip(".")


def _matrix_rows():
    try:
        lines = _read("docs/TESTING-MATRIX.md").splitlines()
    except OSError:
        return []
    return [ln for ln in lines if ln.startswith("|")]


def _matrix_tier(text):
    t = text.lower()
    if "live-tested (real device" in t or "live lab" in t:
        return TIER_LAB
    if "live-tested" in t:
        return TIER_PUBLIC
    if "simulated" in t:
        return TIER_SIM
    if "inferred" in t:
        return TIER_NONE
    return None


def _tested_functions():
    """Function names that at least one test file in tests/ mentions."""
    found = set()
    tdir = ROOT / "tests"
    if not tdir.is_dir():
        return found
    blob = []
    for p in sorted(tdir.glob("*.py")):
        blob.append(p.read_text(encoding="utf-8", errors="replace"))
    text = "\n".join(blob)
    return set(re.findall(r"\b(?:audit|compute)_[a-z0-9_]+\b", text))


def tier_for_function(fn, rows, tested=None):
    for row in rows:
        if fn["name"] in row:
            t = _matrix_tier(row)
            if t:
                return t
    if tested is not None and fn["name"] in tested:
        if fn["name"].startswith("audit_aws") and "moto" in fn["src"].lower():
            return TIER_SANDBOX
        return TIER_SIM
    return TIER_NONE


def tier_for_page(needle, rows):
    for row in rows:
        if needle.lower() in row.lower():
            t = _matrix_tier(row)
            if t:
                if t == TIER_SIM and "moto" in row.lower():
                    return TIER_SANDBOX
                return t
    return TIER_NONE


def _is_lifecycle(name):
    return "lifecycle" in name or "_eol_" in name or name.endswith("_eol")


def _table(header, rows):
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return out


def _sev(sevs):
    return ", ".join(sevs) if sevs else "see result"


def collect():
    rows = _matrix_rows()
    tested = _tested_functions()
    fns = _functions("app/p4/patching.py") + _functions("app/p4/sbom.py")
    server, cloud, life = [], [], []
    for fn in fns:
        item = dict(fn, tier=tier_for_function(fn, rows, tested))
        if fn["name"].startswith("audit_aws"):
            cloud.append(item)
        elif _is_lifecycle(fn["name"]):
            life.append(item)
        else:
            server.append(item)
    return server, cloud, life, rows


def _fn_rows(items):
    rows = []
    for it in sorted(items, key=lambda x: x["name"]):
        rows.append([f"`{it['name']}`", _clean(it["doc"]) or "See the function in the source", _sev(it["sevs"]), it["tier"]])
    return rows


def server_checks_markdown():
    server, _cloud, _life, _rows = collect()
    lines = [f"This release has **{len(server)}** server checks in `app/p4/patching.py` and `app/p4/sbom.py`. "
             "The list is generated from the code when the PDF is built.", ""]
    lines += _table(["Check (function)", "What it checks", "Severities used", "Testing tier"], _fn_rows(server))
    return "\n".join(lines)


def _posture_checks(rel, prefix=None):
    src = _read(rel)
    found = {}
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "_finding":
            args = [a.value if isinstance(a, ast.Constant) else "" for a in node.args]
            if len(args) >= 6 and args[1] and (prefix is None or str(args[1]).startswith(prefix)):
                found.setdefault(args[1], (args[0], args[2], args[5], args[8] if len(args) > 8 else "", args[9] if len(args) > 9 else ""))
    return found


def _multicloud_rules():
    src = _read("app/p4/cloud_posture.py")
    found = {}
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "add" and len(node.args) >= 5:
            args = [a.value if isinstance(a, ast.Constant) else "" for a in node.args]
            if isinstance(args[0], str) and args[0].startswith("CP-"):
                found.setdefault(args[0], (args[1], args[2], args[4]))
    return found


def cloud_posture_markdown():
    _server, cloud, _life, rows = collect()
    aws_tier = tier_for_page("AWS Cloud Posture (IAM", rows)
    az_tier = tier_for_page("Azure Cloud Posture", rows)
    gcp_tier = tier_for_page("GCP Cloud Posture", rows)
    lines = []
    aws = _posture_checks("app/p4/awsposture.py")
    lines += [f"### AWS cloud posture page ({len(aws)} checks)", "",
              f"Page: `/cloud/aws/posture`. Testing tier: {aws_tier}.", ""]
    lines += _table(["Check ID", "Service", "Check", "Severity when failed", "Control IDs"],
                    [[f"`{k}`", v[0].upper(), _clean(v[1]), v[2], ", ".join(x for x in (v[3], v[4]) if x)] for k, v in sorted(aws.items())])
    az = _posture_checks("app/p4/cloudposture.py", "AZ-")
    lines += ["", f"### Azure cloud posture page ({len(az)} checks)", "",
              f"Page: `/cloud/azure/posture`. Testing tier: {az_tier}.", ""]
    lines += _table(["Check ID", "Area", "Check", "Severity when failed", "Control IDs"],
                    [[f"`{k}`", v[0], _clean(v[1]), v[2], ", ".join(x for x in (v[3], v[4]) if x)] for k, v in sorted(az.items())])
    gcp = _posture_checks("app/p4/cloudposture.py", "GCP-")
    lines += ["", f"### GCP cloud posture page ({len(gcp)} checks)", "",
              f"Page: `/cloud/gcp/posture`. Testing tier: {gcp_tier}.", ""]
    lines += _table(["Check ID", "Area", "Check", "Severity when failed", "Control IDs"],
                    [[f"`{k}`", v[0], _clean(v[1]), v[2], ", ".join(x for x in (v[3], v[4]) if x)] for k, v in sorted(gcp.items())])
    mc = _multicloud_rules()
    lines += ["", f"### Multi-cloud posture evaluator ({len(mc)} rules)", "",
              "Page: `/compliance/cloud-posture`. Rules run offline over the cloud inventory already stored in MMIT. "
              f"Testing tier: {TIER_NONE}.", ""]
    lines += _table(["Rule ID", "Control domain", "Severity when failed", "Control IDs"],
                    [[f"`{k}`", v[0].replace("_", " "), v[1], v[2]] for k, v in sorted(mc.items())])
    lines += ["", f"### AWS posture auditors in the server code ({len(cloud)} auditors)", "",
              "These auditors read AWS through boto3 clients. Each one is a Python function in `app/p4/patching.py` or "
              "`app/p4/sbom.py`; they have no page of their own in this beta. The list is generated from the code.", ""]
    lines += _table(["Auditor (function)", "What it checks", "Severities used", "Testing tier"], _fn_rows(cloud))
    return "\n".join(lines)


def lifecycle_markdown():
    _server, _cloud, life, rows = collect()
    radar = tier_for_page("End-of-Life (EoL) & OS/Firmware Lifecycle Risk Radar", rows)
    lines = [f"End-of-life risk radar page (`/assets/eol-radar`): testing tier {radar}.", "",
             f"This release has **{len(life)}** lifecycle auditors in `app/p4/patching.py` and `app/p4/sbom.py`. "
             "Each compares installed versions with public release and end-of-life data. They are Python functions with no page "
             "of their own in this beta. The list is generated from the code when the PDF is built.", ""]
    lines += _table(["Auditor (function)", "What it checks", "Severities used", "Testing tier"], _fn_rows(life))
    return "\n".join(lines)


def expand(text):
    """Replace generated markers in a Part V chapter."""
    for marker, kind in MARKERS.items():
        if marker in text:
            md = {"server": server_checks_markdown, "cloud": cloud_posture_markdown, "lifecycle": lifecycle_markdown}[kind]()
            text = text.replace(marker, md)
    return text


if __name__ == "__main__":
    server, cloud, life, _ = collect()
    print(f"server checks: {len(server)}  AWS auditors: {len(cloud)}  lifecycle auditors: {len(life)}")
