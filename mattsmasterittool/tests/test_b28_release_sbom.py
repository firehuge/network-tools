"""B-28: Signed CycloneDX 1.5 release SBOM, dep-check, VEX template, security.txt, and Safe Harbor."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_b28_sbom_generation_signing_and_docs():
    tmp = Path(tempfile.mkdtemp(prefix="mmit-b28-", dir=os.environ.get("TMPDIR")))
    try:
        sbom_path = tmp / "mmit-0.44.0-beta.1.cdx.json"
        env = dict(os.environ, MMIT_OFFLINE="1")
        r = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "gen_sbom.py"),
             "--output", str(sbom_path),
             "--version", "0.44.0-beta.1",
             "--git-sha", "abc1234",
             "--build-date", "2026-12-18",
             "--dep-check"],
            capture_output=True, text=True, env=env,
        )
        assert r.returncode == 0, f"gen_sbom failed: {r.stdout}\n{r.stderr}"
        assert sbom_path.is_file()

        doc = json.loads(sbom_path.read_text(encoding="utf-8"))
        assert doc["bomFormat"] == "CycloneDX"
        assert doc["specVersion"] == "1.5"
        assert doc["serialNumber"].startswith("urn:uuid:")
        assert doc["metadata"]["component"]["name"] == "mmit"
        assert doc["metadata"]["component"]["version"] == "0.44.0-beta.1"
        assert doc["metadata"]["component"]["purl"] == "pkg:github/firehuge/network-tools@mmit-v0.44.0-beta.1"

        comps = doc["components"]
        py_comps = [c for c in comps if c["type"] == "library"]
        assert len(py_comps) >= 25
        # Alphabetical order of Python dependencies
        norms = [c["purl"].split("/")[1].split("@")[0] for c in py_comps]
        assert norms == sorted(norms), "Python components must be sorted alphabetically"
        assert all(c["purl"].startswith("pkg:pypi/") for c in py_comps)
        # Bundled DejaVu font present with SHA-256 hash
        font_comps = [c for c in comps if c["bom-ref"] == "asset:font/dejavu-sans"]
        assert len(font_comps) == 1 and len(font_comps[0]["hashes"][0]["content"]) == 64

        # Dependency graph links root component to every component
        root_dep = next(d for d in doc["dependencies"] if d["ref"] == doc["metadata"]["component"]["bom-ref"])
        assert len(root_dep["dependsOn"]) == len(comps)

        # Deterministic serialNumber across runs for same version + git_sha
        sbom_path2 = tmp / "mmit-0.44.0-beta.1-second.cdx.json"
        r2 = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "gen_sbom.py"),
             "--output", str(sbom_path2),
             "--version", "0.44.0-beta.1",
             "--git-sha", "abc1234",
             "--build-date", "2026-12-18"],
            capture_output=True, text=True, env=env,
        )
        assert r2.returncode == 0
        doc2 = json.loads(sbom_path2.read_text(encoding="utf-8"))
        assert doc2["serialNumber"] == doc["serialNumber"]

        # Ed25519 signing + verification + tamper rejection
        key_path = tmp / "test-ed25519.pem"
        pub_path = tmp / "test-ed25519.pub"
        kg = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "sign_sums.py"), "keygen", "--key", str(key_path)],
            capture_output=True, text=True,
        )
        assert kg.returncode == 0, kg.stderr
        pub_path.write_text(kg.stdout.strip() + "\n", encoding="utf-8")

        sg = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "sign_sums.py"), "sign", "--key", str(key_path), str(sbom_path)],
            capture_output=True, text=True,
        )
        assert sg.returncode == 0, sg.stderr
        sig_path = Path(str(sbom_path) + ".sig")
        assert sig_path.is_file()

        vf = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "sign_sums.py"), "verify", "--pubfile", str(pub_path), str(sbom_path), str(sig_path)],
            capture_output=True, text=True,
        )
        assert vf.returncode == 0, vf.stderr

        # Tampered SBOM must fail verification
        tampered = tmp / "tampered.cdx.json"
        tampered.write_text(sbom_path.read_text(encoding="utf-8") + " ", encoding="utf-8")
        vf_bad = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "sign_sums.py"), "verify", "--pubfile", str(pub_path), str(tampered), str(sig_path)],
            capture_output=True, text=True,
        )
        assert vf_bad.returncode != 0, "Tampered SBOM unexpectedly verified"

        # VEX template, security.txt (RFC 9116), and SECURITY.md Safe Harbor
        vex = json.loads((ROOT / "docs" / "security" / "VEX-TEMPLATE.cdx.json").read_text(encoding="utf-8"))
        assert vex["bomFormat"] == "CycloneDX" and vex["specVersion"] == "1.5"
        assert len(vex["vulnerabilities"]) >= 1 and vex["vulnerabilities"][0]["analysis"]["state"] == "not_affected"

        sec_txt = (ROOT / "docs" / "security" / "security.txt").read_text(encoding="utf-8")
        assert "Contact:" in sec_txt and "Expires:" in sec_txt and "Policy:" in sec_txt

        sec_md = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        assert "## Safe harbor" in sec_md and "## SBOM and release verification" in sec_md
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    test_b28_sbom_generation_signing_and_docs()
    print("PASS test_b28_release_sbom")
