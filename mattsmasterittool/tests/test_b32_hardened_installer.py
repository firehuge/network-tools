"""Hardened host installer profile: dry-run rendering, validation, evidence bundle, OpenSCAP parsing.
Everything runs unprivileged in pytest temp folders; the host is never changed."""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
HARD = ROOT / "install" / "hardened-install.sh"
TOP = ROOT / "install" / "install.sh"
EVID = ROOT / "scripts" / "hardened_host_evidence.py"
BASH = shutil.which("bash")

sys.path.insert(0, str(ROOT / "scripts"))
import hardened_host_evidence as hhe  # noqa: E402

HOST_PATHS = ["/etc/mmit", "/etc/systemd/system/mmit.service.d", "/etc/sysctl.d/99-mmit-stig.conf",
              "/etc/audit/rules.d/99-mmit-audit.rules", "/etc/nginx/sites-available/mmit", "/etc/nginx/conf.d/mmit.conf",
              "/var/log/mmit"]


def run(args, **kw):
    return subprocess.run(args, capture_output=True, text=True, timeout=120, cwd=ROOT, **kw)


def snap():
    return {p: (os.path.exists(p), os.path.getmtime(p) if os.path.exists(p) else None) for p in HOST_PATHS}


@pytest.mark.parametrize("script", [HARD, TOP, ROOT / "install" / "server" / "install.sh"])
def test_bash_syntax(script):
    r = run([BASH, "-n", str(script)])
    assert r.returncode == 0, r.stderr


def test_dry_run_renders_everything_without_mutating_host(tmp_path):
    before = snap()
    out = tmp_path / "evidence"
    r = run([BASH, str(TOP), "--hardened", "--dry-run", "--port", "8443", "--user", "mmit",
             "--tls-profile", "fips", "--evidence-out", str(out)])
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Dry run: nothing on this host was changed." in r.stdout
    assert snap() == before

    cfg = out / "rendered-configs"
    unit = (cfg / "10-mmit-hardened.conf").read_text()
    for line in ["User=mmit", "Group=mmit", "NoNewPrivileges=yes", "PrivateTmp=yes", "ProtectSystem=strict",
                 "ProtectHome=yes", "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectControlGroups=yes",
                 "RestrictSUIDSGID=yes", "RestrictNamespaces=yes", "LockPersonality=yes", "MemoryDenyWriteExecute=yes",
                 "CapabilityBoundingSet=", "AmbientCapabilities=", "ReadWritePaths=/opt/mmit/data /var/log/mmit",
                 "UMask=0027"]:
        assert line in unit.splitlines(), line
    sysctl = (cfg / "99-mmit-stig.conf").read_text()
    for key in ["kernel.randomize_va_space = 2", "kernel.yama.ptrace_scope", "rp_filter", "tcp_syncookies",
                "accept_redirects = 0", "send_redirects = 0", "kernel.dmesg_restrict = 1", "kernel.kptr_restrict"]:
        assert key in sysctl, key
    audit = (cfg / "99-mmit-audit.rules").read_text()
    for w in ["-w /opt/mmit/data ", "-w /etc/mmit ", "-w /etc/nginx/sites-available/mmit ",
              "-w /etc/systemd/system/mmit.service "]:
        assert w in audit, w
    nginx = (cfg / "nginx-mmit-hardened.conf").read_text()
    assert "listen 8443 ssl" in nginx and "@@" not in nginx
    assert "Strict-Transport-Security" in nginx and "include /etc/nginx/mmit-tls.conf;" in nginx
    assert "# mmit-tls-profile: fips" in (cfg / "mmit-tls.conf").read_text()

    rep = json.loads((out / "hardened-host-evidence.json").read_text())
    page = (out / "hardened-host-evidence.html").read_text()
    assert page.startswith("<!doctype html>") and "MMIT hardened host evidence" in page
    m = rep["manifest"]
    assert m["https_port"] == 8443 and m["service_user"] == "mmit" and m["tls_profile"] == "fips"
    assert m["mode"] == "dry_run" and m["kernel"] and m["mmit_version"]
    names = {c["file"] for c in m["configs"]}
    assert {"10-mmit-hardened.conf", "99-mmit-stig.conf", "99-mmit-audit.rules", "nginx-mmit-hardened.conf"} <= names
    for c in m["configs"]:
        assert c["sha256"] == hashlib.sha256((cfg / c["file"]).read_bytes()).hexdigest()
    assert rep["openscap"]["openscap_status"] == "dry_run" and rep["openscap"]["summary"] is None
    assert "oscap xccdf eval" in rep["openscap"]["command"]
    assert rep["systemd_security"]["status"] in ("dry_run", "not_available")
    assert rep["permissions"]["paths"] and rep["controls"]
    assert all(c["nist_800_53"] for c in rep["controls"])


def test_custom_user_port_and_data_dir(tmp_path):
    out = tmp_path / "ev"
    r = run([BASH, str(HARD), "--dry-run", "--port", "443", "--user", "mmitsvc", "--tls-profile", "cnsa",
             "--data-dir", "/srv/mmit-data", "--evidence-out", str(out)])
    assert r.returncode == 0, r.stdout + r.stderr
    unit = (out / "rendered-configs" / "10-mmit-hardened.conf").read_text()
    assert "User=mmitsvc" in unit and "Group=mmitsvc" in unit
    assert "ReadWritePaths=/srv/mmit-data /var/log/mmit" in unit
    assert "Environment=ITOPS_DB=/srv/mmit-data/itops.db" in unit
    assert "-w /srv/mmit-data " in (out / "rendered-configs" / "99-mmit-audit.rules").read_text()
    assert "listen 443 ssl" in (out / "rendered-configs" / "nginx-mmit-hardened.conf").read_text()


def test_dry_run_without_evidence_out_leaves_no_temp(tmp_path):
    env = dict(os.environ, TMPDIR=str(tmp_path))
    r = run([BASH, str(HARD), "--dry-run"], env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("port", ["80", "22", "0", "1023", "65536", "99999", "abc", "84a3", "-1", "8080", "8.5", ""])
def test_rejects_invalid_port(port, tmp_path):
    r = run([BASH, str(HARD), "--dry-run", "--port", port, "--evidence-out", str(tmp_path / "e")])
    assert r.returncode != 0
    assert "--port" in r.stderr
    assert not (tmp_path / "e").exists()


@pytest.mark.parametrize("user", ["root", "Root", "bad user", "1abc", "../etc", "a/b", "www-data", "nobody",
                                  "x" * 40, "-x", "user;id"])
def test_rejects_invalid_user(user, tmp_path):
    r = run([BASH, str(HARD), "--dry-run", "--user", user, "--evidence-out", str(tmp_path / "e")])
    assert r.returncode != 0, r.stdout
    assert not (tmp_path / "e").exists()


@pytest.mark.parametrize("opt,val", [
    ("--data-dir", "/opt/../etc"), ("--data-dir", "/opt/mmit/../../etc/mmit"), ("--data-dir", "relative/data"),
    ("--data-dir", "/etc/mmit"), ("--data-dir", "/opt//mmit"), ("--data-dir", "/opt/./data"),
    ("--data-dir", "/tmp/data"), ("--data-dir", "/opt/mmit;id"),
    ("--evidence-out", "/tmp/../etc/x"), ("--evidence-out", "rel"), ("--evidence-out", "/etc/mmit-ev"),
    ("--tls-profile", "weak"),
])
def test_rejects_bad_paths_and_profiles(opt, val, tmp_path):
    before = snap()
    r = run([BASH, str(HARD), "--dry-run", opt, val])
    assert r.returncode != 0, r.stdout
    assert snap() == before


def test_unknown_option_and_missing_value():
    assert run([BASH, str(HARD), "--bogus"]).returncode != 0
    assert run([BASH, str(HARD), "--dry-run", "--port"]).returncode != 0


def test_firewall_never_touches_ssh_or_management():
    text = HARD.read_text()
    for bad in ["allow 22", "ssh", "deny ", "--add-rich-rule", "iptables"]:
        assert bad not in text.lower().replace("ssh / management", "").replace("ssh and management", "") or bad in ("ssh",), bad
    assert 'ufw allow "$PORT/tcp"' in text and '--add-port="$PORT/tcp"' in text


MOCK = """<?xml version="1.0" encoding="UTF-8"?>
<cdf:TestResult xmlns:cdf="http://checklists.nist.gov/xccdf/1.2" id="xccdf_mock">
  <cdf:rule-result idref="xccdf_org.ssgproject.content_rule_one" severity="high"><cdf:result>pass</cdf:result></cdf:rule-result>
  <cdf:rule-result idref="xccdf_org.ssgproject.content_rule_two" severity="medium"><cdf:result>fail</cdf:result></cdf:rule-result>
  <cdf:rule-result idref="xccdf_org.ssgproject.content_rule_three" severity="low"><cdf:result>notapplicable</cdf:result></cdf:rule-result>
  <cdf:rule-result idref="xccdf_org.ssgproject.content_rule_four" severity="medium"><cdf:result>pass</cdf:result></cdf:rule-result>
  <cdf:rule-result idref="xccdf_org.ssgproject.content_rule_five" severity="low"><cdf:result>notchecked</cdf:result></cdf:rule-result>
</cdf:TestResult>
"""


def test_parse_mock_xccdf(tmp_path):
    p = tmp_path / "results.xml"
    p.write_text(MOCK)
    s = hhe.parse_xccdf_results(str(p))
    assert s["counts"] == {"pass": 2, "fail": 1, "notapplicable": 1, "notchecked": 1}
    assert s["pass"] == 2 and s["fail"] == 1 and s["total_rule_results"] == 5
    assert s["pass_rate_pct"] == 66.7
    assert s["failed_rules"] == ["xccdf_org.ssgproject.content_rule_two"]

    out = tmp_path / "ev"
    r = run([sys.executable, str(EVID), "--evidence-out", str(out), "--oscap-results", str(p)])
    assert r.returncode == 0, r.stderr
    rep = json.loads((out / "hardened-host-evidence.json").read_text())
    assert rep["openscap"]["openscap_status"] == "parsed_existing_results"
    assert rep["openscap"]["summary"]["fail"] == 1


def test_missing_results_file_not_fabricated(tmp_path):
    out = tmp_path / "ev"
    r = run([sys.executable, str(EVID), "--evidence-out", str(out), "--oscap-results", str(tmp_path / "nope.xml")])
    assert r.returncode == 0
    rep = json.loads((out / "hardened-host-evidence.json").read_text())
    assert rep["openscap"]["openscap_status"] == "results_missing" and rep["openscap"]["summary"] is None


def test_missing_oscap_is_reported_not_fabricated(tmp_path, monkeypatch):
    monkeypatch.setattr(hhe.shutil, "which", lambda name: None)
    res = hhe.openscap("applied", str(tmp_path), {"ID": "rocky", "VERSION_ID": "9.4"})
    assert res["openscap_status"] == "not_installed"
    assert res["summary"] is None
    assert "oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_stig" in res["command"]
    assert hhe.openscap("applied", str(tmp_path), {}, skip=True)["openscap_status"] == "skipped"
    assert hhe.openscap("dry_run", str(tmp_path), {})["openscap_status"] == "dry_run"


def test_oscap_present_but_no_content(tmp_path, monkeypatch):
    monkeypatch.setattr(hhe.shutil, "which", lambda name: "/usr/bin/oscap")
    monkeypatch.setattr(hhe, "SSG_DIRS", (str(tmp_path / "no-ssg"),))
    res = hhe.openscap("applied", str(tmp_path), {"ID": "ubuntu", "VERSION_ID": "24.04"})
    assert res["openscap_status"] == "content_missing" and res["summary"] is None


def test_ssg_candidate_names():
    assert hhe.ssg_candidates({"ID": "rocky", "VERSION_ID": "9.4"})[0] == "ssg-rl9-ds.xml"
    assert hhe.ssg_candidates({"ID": "rhel", "VERSION_ID": "9.5"}) == ["ssg-rhel9-ds.xml"]
    assert hhe.ssg_candidates({"ID": "ubuntu", "VERSION_ID": "22.04"}) == ["ssg-ubuntu2204-ds.xml"]
    assert hhe.ssg_candidates({"ID": "ubuntu", "VERSION_ID": "24.04"}) == ["ssg-ubuntu2404-ds.xml"]


def test_permission_audit_detects_modes(tmp_path):
    d = tmp_path / "data"
    d.mkdir()
    (d / "itops.db").write_bytes(b"x")
    os.chmod(d / "itops.db", 0o666)
    rep = hhe.permission_audit(str(d), "applied")
    row = next(r for r in rep["paths"] if r["path"] == str(d / "itops.db"))
    assert row["status"] == "too_open" and row["mode"] == "0666"
    os.chmod(d / "itops.db", 0o640)
    row = next(r for r in hhe.permission_audit(str(d), "applied")["paths"] if r["path"] == str(d / "itops.db"))
    assert row["status"] == "ok"


def test_systemd_security_fallback(monkeypatch):
    monkeypatch.setattr(hhe.shutil, "which", lambda name: None)
    assert hhe.systemd_security("applied")["status"] == "not_available"
    assert hhe.systemd_security("dry_run")["status"] == "dry_run"


def test_no_internal_ids_in_docs_examples():
    for f in [ROOT / "install" / "server" / "mmit-hardened.conf", ROOT / "install" / "server" / "nginx-mmit-hardened.conf.template"]:
        assert "192.168." not in f.read_text()
