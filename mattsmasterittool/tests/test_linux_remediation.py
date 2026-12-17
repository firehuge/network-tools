"""Unit tests: per-rule Linux remediation (LS-03) - splitting oscap output, risk gates, selected-set export. Synthetic fixtures plus (when present) the real Rocky 9 STIG results."""
import os, re, sys, glob, subprocess, tempfile
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db"))
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
import pytest, yaml
from app.compliance import linux_remediation as lr

FX = os.path.join(os.path.dirname(__file__), "fixtures")
YML = open(os.path.join(FX, "linux_fix_sample.yml")).read(); SH = open(os.path.join(FX, "linux_fix_sample.sh")).read()
RULES = ["package_aide_installed", "sshd_set_idle_timeout", "configure_crypto_policy", "kernel_module_foo_disabled", "bash_only_rule", "no_fix_rule"]

def fixrow(rule, an=None, ba=None):
    a = an if an is not None else lr.split_ansible(YML, RULES).get(rule, {}); b = ba if ba is not None else lr.split_bash(SH).get(rule, "")
    tags = a.get("tags", set()); meta = lr.classify(rule, tags, a.get("tasks", ""), b)
    return dict(rule=rule, ansible=a.get("tasks", ""), bash=b, vars_text="\n".join(a.get("vars", [])), notes=meta["notes"], **{k: meta[k] for k in ("gate", "disruption", "complexity", "reboot", "strategy")})

def test_split_ansible_by_rule_tag_and_shared_tasks():
    s = lr.split_ansible(YML, RULES)
    assert set(s) == {"package_aide_installed", "sshd_set_idle_timeout", "configure_crypto_policy", "kernel_module_foo_disabled"}
    assert "ClientAliveInterval" in s["sshd_set_idle_timeout"]["tasks"] and "aide" not in s["sshd_set_idle_timeout"]["tasks"]
    assert s["package_aide_installed"]["tasks"].count("- name:") == 3 and "Disable the foo kernel module" in s["package_aide_installed"]["tasks"]   # a task tagged with two rules is kept for both
    assert "Disable the foo kernel module" in s["kernel_module_foo_disabled"]["tasks"] and "Ensure aide" not in s["kernel_module_foo_disabled"]["tasks"]

def test_vars_trimmed_to_what_the_rule_uses():
    s = lr.split_ansible(YML, RULES)
    assert s["sshd_set_idle_timeout"]["vars"] == ["    sshd_idle_timeout_value: !!str 600"] and s["configure_crypto_policy"]["vars"] == ["    var_system_crypto_policy: !!str FIPS"]
    assert s["package_aide_installed"]["vars"] == []

def test_split_bash_sections():
    b = lr.split_bash(SH)
    assert set(b) == {"package_aide_installed", "sshd_set_idle_timeout", "configure_crypto_policy", "bash_only_rule"}
    assert "dnf install" in b["package_aide_installed"] and "ClientAliveInterval" not in b["package_aide_installed"]
    for t in b.values(): assert subprocess.run(["bash", "-n"], input=t, text=True, capture_output=True).returncode == 0

def test_classification_and_gates():
    g = {r: fixrow(r) for r in RULES}
    assert g["package_aide_installed"]["gate"] == "confirm"          # shares a task tagged high_disruption + reboot_required
    assert g["sshd_set_idle_timeout"]["gate"] == "confirm" and any("lock operators out" in n for n in g["sshd_set_idle_timeout"]["notes"])
    assert g["configure_crypto_policy"]["gate"] == "excluded" and "FIPS" in g["configure_crypto_policy"]["notes"][0]
    assert g["kernel_module_foo_disabled"]["gate"] == "confirm" and g["kernel_module_foo_disabled"]["reboot"] == "yes" and g["kernel_module_foo_disabled"]["disruption"] == "high"
    assert g["bash_only_rule"]["gate"] == "ok" and not g["bash_only_rule"]["ansible"]
    assert g["no_fix_rule"]["gate"] == "blocked"
    low = lr.classify("sysctl_foo", {"low_disruption", "no_reboot_needed", "low_complexity", "configure_strategy"}, "- name: x", "")
    assert low["gate"] == "ok" and low["disruption"] == "low" and low["reboot"] == "no"
    assert lr.classify("aide_use_fips_hashes", set(), "- name: aide hashes", "")["gate"] == "ok"   # name mentions fips but it does not change FIPS mode

def test_check_gate_matrix():
    ok, conf, exc, blk = (dict(gate=x) for x in ("ok", "confirm", "excluded", "blocked"))
    assert lr.check_gate(ok, False, set())[0] and not lr.check_gate(blk, True, {"disruptive", "crypto"})[0] and not lr.check_gate(None, True, set())[0]
    assert not lr.check_gate(conf, True, set())[0] and lr.check_gate(conf, False, {"disruptive"})[0]
    assert not lr.check_gate(exc, False, {"disruptive", "crypto"})[0]            # crypto/FIPS: administrator only
    assert not lr.check_gate(exc, True, {"disruptive"})[0] and not lr.check_gate(exc, True, {"crypto"})[0] and lr.check_gate(exc, True, {"disruptive", "crypto"})[0]

def test_export_contains_only_selected_rules():
    fn, t = lr.build_export([fixrow("sshd_set_idle_timeout")], "ansible", "tester", "host-a", ["no_fix_rule"])
    d = yaml.safe_load(t); assert fn.endswith(".yml") and d[0]["become"] is True
    assert [x["name"] for x in d[0]["tasks"]] == ["Set SSH idle timeout"] and "sshd_idle_timeout_value" in d[0]["vars"] and "var_system_crypto_policy" not in t
    assert "package_aide_installed" not in t and "SKIPPED" in t and "lock operators out" in t and "NOT applied by MMIT" in t
    fn, t = lr.build_export([fixrow("package_aide_installed"), fixrow("bash_only_rule")], "bash", "tester")
    assert fn.endswith(".sh") and "sshd_set_idle_timeout" not in t.replace("# MMIT remediation script for ONLY these rules: ", "") and "dnf install" in t and "bash-only fix" in t
    assert subprocess.run(["bash", "-n"], input=t, text=True, capture_output=True).returncode == 0

def test_curated_evidence_fixes_are_valid_yaml_and_warn():
    for rule in ("security_patches_up_to_date", "configured_firewalld_default_deny"):
        c = lr.CURATED[rule]; d = yaml.safe_load(lr._wrap(c["ansible"], [], "t", "o")); assert d[0]["tasks"] and c["gate"] == "confirm" and c["notes"]
        assert subprocess.run(["bash", "-n"], input=c["bash"], text=True, capture_output=True).returncode == 0
    assert "DROP" in lr.CURATED["configured_firewalld_default_deny"]["ansible"] and "ssh" in lr.CURATED["configured_firewalld_default_deny"]["ansible"]
    assert "crypto_policy_not_overridden" not in lr.CURATED          # never a generated crypto-policy fix

REAL = (sorted(glob.glob(os.environ.get("MMIT_SCAP_REAL_DIR", "/workspace/handoff/compliance/linux-openscap") + "/rocky9-*/rl9-stig-results.xml")) or [None])[0]
@pytest.mark.skipif(not REAL or subprocess.run(["which", "oscap"], capture_output=True).returncode != 0, reason="real Rocky results / oscap not available")
def test_real_stig_results_split_and_export(tmp_path):
    failed = re.findall(r'idref="xccdf_org.ssgproject.content_rule_(\w+)"[^>]*>\s*<result>fail<', open(REAL).read())
    a, b = str(tmp_path / "a.yml"), str(tmp_path / "b.sh")
    for kind, out in (("ansible", a), ("bash", b)): subprocess.run(["oscap", "xccdf", "generate", "fix", "--fix-type", kind, "--output", out, "--result-id", "", REAL], capture_output=True)
    an, ba = lr.split_ansible(open(a).read(), failed), lr.split_bash(open(b).read())
    assert len(failed) > 200 and len(ba) == len(set(failed)) and len(an) > 200            # every failed rule has its own bash section; most have Ansible tasks
    gates = {r: lr.classify(r, an.get(r, {}).get("tags", set()), an.get(r, {}).get("tasks", ""), ba.get(r, ""))["gate"] for r in set(failed)}
    assert gates["configure_crypto_policy"] == "excluded" and {r for r, g in gates.items() if g == "excluded"} >= {"configure_crypto_policy", "sysctl_crypto_fips_enabled"}
    pick = [r for r in ("package_aide_installed", "sshd_set_idle_timeout") if r in an]; rows = []
    for r in pick: rows.append(dict(rule=r, ansible=an[r]["tasks"], bash=ba[r], vars_text="\n".join(an[r]["vars"]), notes=[], gate="ok"))
    fn, t = lr.build_export(rows, "ansible", "tester"); d = yaml.safe_load(t)
    tags = {tg for task in d[0]["tasks"] for tg in task["tags"]}
    other = {r for r in an if r not in pick and r in tags}
    assert set(pick) <= tags and not other, other           # tasks shared between rules may carry a second rule tag, but no unrelated rule is pulled in
