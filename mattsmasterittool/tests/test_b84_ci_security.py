"""B-84 CI AppSec, SBOM CVE gate, DAST and provenance: static regression checks.
Parses the security workflows (PyYAML when available, otherwise a small indentation parser for the subset used here),
checks the VEX document, the Bandit baseline/triage and the release VERSION parity gate. Offline."""
import json, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

def ok(m): print("PASS", m)

def _load_yaml(text):
    try:
        import yaml
        return yaml.safe_load(text), "PyYAML"
    except ImportError:
        return _mini_yaml(text), "stdlib fallback"

def _scalar(v):
    v = v.strip()
    if v.startswith("[") and v.endswith("]"):
        return [_scalar(x) for x in v[1:-1].split(",") if x.strip()]
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v

def _mini_yaml(text):
    """Parse mappings, nested mappings, '- item' lists and block scalars (| / >) with consistent indentation."""
    raw = text.splitlines()
    lines = []
    i = 0
    while i < len(raw):
        line = raw[i]
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1; continue
        indent = len(line) - len(line.lstrip())
        m = re.match(r"^(\s*(?:- )?)([^:#][^:]*?):\s*[|>][-+]?\s*(#.*)?$", line)
        if m:
            block = []
            i += 1
            while i < len(raw) and (not raw[i].strip() or len(raw[i]) - len(raw[i].lstrip()) > indent):
                block.append(raw[i].strip()); i += 1
            lines.append((indent, m.group(1) + m.group(2) + ": " + json.dumps("\n".join(block))))
            continue
        lines.append((indent, line.strip()))
        i += 1

    def parse(pos, indent):
        if lines[pos][1].startswith("- "):
            out = []
            while pos < len(lines) and lines[pos][0] == indent and lines[pos][1].startswith("- "):
                item = lines[pos][1][2:].strip()
                if re.match(r"^[^:]+:(\s|$)", item) and not item.startswith(("\"", "'")):
                    # list of mappings: treat '- key: value' as a mapping starting at indent + 2
                    sub = [(indent + 2, item)]
                    j = pos + 1
                    while j < len(lines) and lines[j][0] > indent:
                        sub.append(lines[j]); j += 1
                    saved = lines[pos:j]
                    lines[pos:j] = sub
                    val, _ = parse(pos, indent + 2)
                    lines[pos:j] = saved
                    out.append(val); pos = j
                else:
                    out.append(_scalar(item)); pos += 1
                    while pos < len(lines) and lines[pos][0] > indent:
                        pos += 1
            return out, pos
        out = {}
        while pos < len(lines) and lines[pos][0] == indent:
            key, _, val = lines[pos][1].partition(":")
            key = key.strip().strip("\"'")
            val = val.strip()
            pos += 1
            if val:
                out[key] = _scalar(val)
            elif pos < len(lines) and lines[pos][0] > indent:
                out[key], pos = parse(pos, lines[pos][0])
            elif pos < len(lines) and lines[pos][0] == indent and lines[pos][1].startswith("- "):
                out[key], pos = parse(pos, indent)
            else:
                out[key] = None
        return out, pos

    return parse(0, lines[0][0])[0] if lines else {}

def _triggers(doc):
    t = doc.get("on", doc.get(True))   # PyYAML 1.1 reads bare 'on' as boolean True
    return t if isinstance(t, dict) else {k: None for k in (t or [])}

def _steps(job):
    return job.get("steps") or []

def _text(job):
    return json.dumps(job)

# The reviewed workflow templates are parked in docs/security/workflows/ until the GitHub token has the
# `workflow` scope; copying/moving them into .github/workflows/ activates GitHub Actions.
WF = ROOT / "docs" / "security" / "workflows"
sec, how = _load_yaml((WF / "security.yml").read_text())
prov, _ = _load_yaml((WF / "release-provenance.yml").read_text())

# 1. triggers
tr = _triggers(sec)
assert "main" in (tr["push"] or {}).get("branches", []), tr
for k in ("pull_request", "schedule", "workflow_dispatch"):
    assert k in tr, (k, tr)
assert (tr["schedule"] or [{}])[0].get("cron"), tr
ok(f"security.yml triggers: push main, pull_request, weekly schedule, workflow_dispatch ({how})")

# 2. gates
jobs = sec["jobs"]
allt = json.dumps(sec) + json.dumps(prov)
for needle, label in (("bandit -r app scripts -ll -ii", "Bandit"), ("semgrep scan", "Semgrep"),
                      ("pip-audit", "pip-audit"), ("trivy sbom", "Trivy SBOM"), ("scripts/gen_sbom.py", "CycloneDX SBOM"),
                      ("docs/security/vex.json", "VEX"), ("zap-baseline.py", "OWASP ZAP baseline"),
                      ("actions/attest-build-provenance", "SLSA provenance"), ("actions/upload-artifact", "artifact upload")):
    assert needle in allt, f"missing gate: {label}"
assert "p/python" in allt and "p/owasp-top-ten" in allt
assert "--severity HIGH,CRITICAL" in allt and "--exit-code 1" in allt
assert {"sast", "sca", "dast"} <= set(jobs), list(jobs)
ok("all gates present: Bandit, Semgrep, pip-audit + Trivy SBOM (+VEX), ZAP baseline, attest-build-provenance")

# 3. least privilege
for name, doc in (("security.yml", sec), ("release-provenance.yml", prov)):
    text = (WF / name).read_text()
    assert "write-all" not in text, name
    top = doc.get("permissions")
    assert top == {"contents": "read"}, (name, top)
    for jn, job in doc["jobs"].items():
        p = job.get("permissions")
        assert isinstance(p, dict) and p.get("contents") == "read", (name, jn, p)
        extra = {k: v for k, v in p.items() if k != "contents"}
        if "attest-build-provenance" in _text(job):
            assert extra == {"id-token": "write", "attestations": "write"}, (jn, extra)
        else:
            assert not extra, (name, jn, extra)
        assert all(v in ("read", "write", "none") for v in p.values())
ok("least-privilege permissions: top-level contents: read, no write-all, id-token/attestations only on provenance")

# 4. VEX
vex_text = (ROOT / "docs" / "security" / "vex.json").read_text()
vex = json.loads(vex_text)
assert vex["@context"].startswith("https://openvex.dev/ns/v0.2.0"), vex["@context"]
for k in ("@id", "author", "timestamp", "version", "statements"):
    assert k in vex, k
assert isinstance(vex["statements"], list)
for st in vex["statements"]:
    assert st["status"] in ("not_affected", "affected", "fixed", "under_investigation"), st
    assert st.get("vulnerability") and st.get("products"), st
from public_scrub import find_terms
assert not find_terms(vex_text), "VEX contains forbidden terms"
assert not re.search(r"\b192\.168\.\d+\.\d+\b|\bRS-\d+\b", vex_text)
ok(f"docs/security/vex.json is valid OpenVEX v0.2.0 ({len(vex['statements'])} statements), scrubbed")

# 5. Bandit baseline and triage doc
base = json.loads((ROOT / "docs" / "security" / "bandit-baseline.json").read_text())
assert "results" in base
tri = (ROOT / "docs" / "security" / "bandit-suppressions.md").read_text()
for tid in sorted({r["test_id"] for r in base["results"]}):
    assert tid in tri, f"{tid} not triaged"
src = [p for d in ("app", "scripts") for p in (ROOT / d).rglob("*.py")]
assert not [p for p in src if re.search(r"#\s*nosec\b", p.read_text(errors="replace"))], "unexpected # nosec"
for p in list((ROOT / "agent").rglob("*.py")) + src:
    for n, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
        if "nosemgrep" in line:
            assert "bandit-suppressions.md" in line, (p, n)
ok(f"Bandit baseline ({len(base['results'])} reviewed findings) fully triaged; no # nosec; every nosemgrep documented")

# 6. release gate
b = (ROOT / "scripts" / "build_beta_release.sh").read_text()
for needle in ("app/meta.py", "README.md", "CHANGELOG.md", "scripts/gen_sbom.py", "VERSION=$(tr -d"):
    assert needle in b, needle
assert "--dep-check" in b
ok("build_beta_release.sh enforces VERSION parity (app/meta.py, README.md, CHANGELOG.md) and builds the CycloneDX SBOM")

# 7. ZAP rules
rules = (ROOT / ".zap" / "rules.tsv").read_text().splitlines()
for line in rules:
    if line.strip() and not line.startswith("#"):
        parts = line.split("\t")
        assert parts[0].isdigit() and parts[1] in ("IGNORE", "INFO", "WARN", "FAIL"), line
ok("ZAP rules.tsv entries are well formed")

# 8. parked templates
assert (WF / "security.yml").is_file() and (WF / "release-provenance.yml").is_file()
ok("workflow templates live in docs/security/workflows/ (copy/move into .github/workflows/ to activate once the token has the workflow scope)")

ver = (ROOT / "VERSION").read_text().strip()
assert ver == "18.7.0-beta.1", ver
ok("VERSION 18.7.0-beta.1 unchanged")
print("ALL B-84 CHECKS PASSED")
