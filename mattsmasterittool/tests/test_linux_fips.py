"""Unit tests: Linux FIPS posture plan (LS-04) - evaluator on the real EL9/EL10 captures plus synthetic FIPS-on / unreadable cases, read-only guard, DISA V-ID lookup."""
import os, re, sys, tempfile
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db"))
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
import pytest
from app.compliance import linux_evidence as le

FX = os.path.join(os.path.dirname(__file__), "fixtures")

def capture(name):
    secs = {}
    for m in re.finditer(r"@@@ (\S+) (\S+)\n(.*?)(?=@@@ |\Z)", open(os.path.join(FX, name)).read(), re.S):
        secs[m.group(2)] = (0, re.sub(r"__RC=\d+\s*$", "", m.group(3)))
    return secs

def synth(fe, cmdline="BOOT_IMAGE=/vmlinuz root=/dev/x ro", policy="DEFAULT", setup="absent"):
    return {"kernel": (0, f"fips_enabled={fe}\ncmdline={cmdline}\nkernel=6.1.0\nsystem_fips=cat: /etc/system-fips: No such file or directory\n"),
            "policy": (0, f"{policy}\nfips_mode_setup={setup}\n__SCANNED\n"), "openssl": (0, "OpenSSL 3.5\n")}

def test_fips_plan_is_separate_from_the_eleven_notchecked_plans_and_read_only():
    assert len(le.PLANS) == 11 and le.FIPS_RULE not in le.PLANS and le.FIPS_PLAN["id"] == "LNX-FIPS"
    for op, c in le.FIPS_PLAN["ops"]: le.assert_read_only(c)
    assert "fips-mode-setup --enable" not in " ".join(c for _, c in le.FIPS_PLAN["ops"]) and "/proc/sys/crypto/fips_enabled" in le.FIPS_PLAN["ops"][0][1]

@pytest.mark.parametrize("fx,setup", [("linux_fips_el9.txt", "present"), ("linux_fips_el10.txt", "absent")])
def test_real_captures_fips_off_fail(fx, setup):
    v, why = le._ev_fips(capture(fx), {})
    assert v == "fail" and "FIPS mode is OFF" in why and "fips_enabled = 0" in why and "crypto policy DEFAULT" in why and f"fips-mode-setup {setup}" in why and "has no fips=1" in why

def test_fips_on_passes_and_notes_inconsistencies():
    v, why = le._ev_fips(synth("1", "BOOT_IMAGE=/vmlinuz ro fips=1 boot=UUID=x", "FIPS"), {}); assert v == "pass" and "FIPS mode is ON" in why and "note" not in why
    v, why = le._ev_fips(synth("1", policy="DEFAULT"), {}); assert v == "pass" and "no fips=1" in why and "not FIPS" in why
    assert le._ev_fips(synth("1", "ro fips=10"), {})[1].count("no fips=1") == 2      # fips=10 is not fips=1

def test_unreadable_kernel_flag_is_review_not_pass():
    # a missing flag with no fips=1 on the command line is deterministically off (Ubuntu/Debian); no output at all stays review
    assert le._ev_fips(synth("cat: /proc/sys/crypto/fips_enabled: No such file or directory"), {})[0] == "fail"
    assert le._ev_fips({}, {})[0] == "review"
    assert le._ev_fips(synth(""), {})[0] == "review"

def test_fips_mode_setup_missing_does_not_matter():
    assert le._ev_fips(synth("0", setup="absent"), {})[0] == "fail" and le._ev_fips(synth("1", "ro fips=1", "FIPS", "absent"), {})[0] == "pass"

def test_fips_ids_from_rule_metadata():
    rules = {"xccdf_org.ssgproject.content_rule_sysctl_crypto_fips_enabled": {"stig": [], "stig_v": ["V-258230"]}, "xccdf_org.ssgproject.content_rule_enable_fips_mode": {"stig": ["RHEL-09-1"], "stig_v": []},
             "xccdf_org.ssgproject.content_rule_configure_crypto_policy": {"stig": [], "stig_v": ["V-258241"]}}
    assert le.fips_ids(rules) == ["RHEL-09-1", "V-258230"] and le.fips_ids(None) == []
