"""Unit tests: Linux evidence plans (LS-02) - evaluators against a real EL9 capture plus synthetic failures, the read-only guard, AI gating, SCE detection."""
import os, re, sys, tempfile
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db"))
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
import pytest
from app.compliance import linux_evidence as le

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "linux_evidence_el9.txt")
CTX = dict(approved_ports="", temp_rx="", ipsec_names=set())

def capture(fix=FIX):
    secs = {}
    for m in re.finditer(r"@@@ (\S+) (\S+)\n(.*?)(?=@@@ |\Z)", open(fix).read(), re.S):
        secs.setdefault(m.group(1), {})[m.group(2)] = (int(re.search(r"__RC=(\d+)\s*$", m.group(3)).group(1)), re.sub(r"__RC=\d+\s*$", "", m.group(3)))
    return secs

def ev(rule, o, **ctx): return le.PLANS[rule]["ev"](o, {**CTX, **ctx})
def one(op, text): return {op: (0, text)}

def test_eleven_rules_in_three_buckets():
    b = {}
    for p in le.PLANS.values(): b[p["bucket"]] = b.get(p["bucket"], 0) + 1
    assert len(le.PLANS) == 11 and b == {"auto": 8, "ai": 2, "manual": 1}

def test_real_capture_verdicts():
    got = {r: ev(r, o)[0] for r, o in capture().items()}
    assert got == {"crypto_policy_not_overridden": "pass", "ssh_keys_passphrase_protected": "pass", "security_patches_up_to_date": "fail", "accounts_user_home_paths_only": "pass",
                   "configured_firewalld_default_deny": "fail", "libreswan_approved_tunnels": "na", "sssd_has_trust_anchor": "na", "auditd_audispd_configure_sufficiently_large_partition": "pass",
                   "account_temp_expire_date": "review", "configure_firewalld_ports": "review", "encrypt_partitions": "attest"}

def test_el10_capture_firewall_ports_parse():
    o = capture(FIX.replace("el9", "el10")); v, why = ev("configure_firewalld_ports", o["configure_firewalld_ports"]); assert v == "review" and why.endswith("cockpit, dhcpv6-client, ssh")
    assert ev("configure_firewalld_ports", o["configure_firewalld_ports"], approved_ports="ssh cockpit dhcpv6-client")[0] == "pass"

def test_silent_failures_never_pass():
    assert ev("ssh_keys_passphrase_protected", one("keys", ""))[0] == "review" and ev("accounts_user_home_paths_only", one("paths", ""))[0] == "review"
    assert ev("libreswan_approved_tunnels", one("tunnels", ""))[0] == "review" and ev("sssd_has_trust_anchor", one("conf", ""))[0] == "review"
    assert ev("account_temp_expire_date", one("accounts", "== tmp1|temp\nchage: permission denied\n"), temp_rx="tmp")[0] == "review"

def test_collect_guard_and_privilege_probe():
    out = le.collect_rule("encrypt_partitions", lambda c: (_ for _ in ()).throw(OSError("boom")), None)
    assert all(v[0] == 255 and "collection error" in v[1] for v in out.values())
    assert le.priv_ok(lambda c: (0, "0\nPRIV_OK\n", ""), {"sudo": True}) and le.priv_ok(lambda c: (0, "0\n", ""), None) and not le.priv_ok(lambda c: (0, "1000\nsudo: a password is required\n", ""), {"sudo": True})

def test_every_command_is_read_only_and_sudo_is_optional():
    for r, p in le.PLANS.items():
        for op, c in p["ops"]:
            le.assert_read_only(le.build(c, {"sudo": True})); assert "sudo" not in le.build(c, None) and "@S@" not in le.build(c, None)
            assert "sudo -n " in le.build(c, {"sudo": True}) or "@S@" not in c

@pytest.mark.parametrize("bad", ["rm -rf /tmp/x", "echo x > /etc/passwd", "systemctl restart auditd", "dnf -y install foo", "firewall-cmd --add-port=22/tcp", "sed -i s/a/b/ f", "update-crypto-policies --set FIPS",
                                 "cat f >> /etc/hosts", "useradd evil", "apt-get upgrade -y"])
def test_guard_rejects_changes(bad):
    with pytest.raises(ValueError): le.assert_read_only(bad)

@pytest.mark.parametrize("good", ["apt-get -s upgrade", "dnf -q updateinfo list security 2>&1", "awk -F: '$3>=1000{print $1}' /etc/passwd", "ls /x 2>/dev/null"])
def test_guard_allows_reads(good): le.assert_read_only(good)

def test_crypto_override_and_mismatch():
    ok = "DEFAULT\nThe configured policy matches the generated policy"
    assert ev("crypto_policy_not_overridden", {"check": (0, ok), "backends": (0, "-rw-r--r--. nss.config\n-rw-r--r--. openssl.config\n")})[0] == "fail"
    assert ev("crypto_policy_not_overridden", {"check": (1, "The configured policy does NOT match"), "backends": (0, "")})[0] == "fail"
    assert ev("crypto_policy_not_overridden", {"check": (127, "bash: update-crypto-policies: command not found"), "backends": (0, "")})[0] == "review"

def test_ssh_keys():
    assert ev("ssh_keys_passphrase_protected", one("keys", "/home/u/.ssh/id_ed25519 NO_PASSPHRASE\n/root/.ssh/id_rsa PROTECTED_OR_UNREADABLE\n__SCANNED"))[0] == "fail"
    assert ev("ssh_keys_passphrase_protected", one("keys", "/root/.ssh/id_rsa PROTECTED_OR_UNREADABLE\n__SCANNED"))[0] == "pass"

def test_patches_clean_and_apt():
    assert ev("security_patches_up_to_date", one("pending", "__TOOL=dnf\n"))[0] == "pass"
    assert ev("security_patches_up_to_date", one("pending", "Inst libssl (1 security)\n__TOOL=apt"))[0] == "fail"
    assert ev("security_patches_up_to_date", one("pending", "__TOOL=none"))[0] == "review"

def test_path_with_working_directory():
    assert ev("accounts_user_home_paths_only", one("paths", "/home/u/.bashrc: export PATH=.:$PATH\n__SCANNED"))[0] == "fail"
    assert ev("accounts_user_home_paths_only", one("paths", "/home/u/.profile: PATH=$PATH::/opt/x\n__SCANNED"))[0] == "fail"
    assert ev("accounts_user_home_paths_only", one("paths", "/home/u/.profile: PATH=bin:$PATH\n__SCANNED"))[0] == "fail"
    assert ev("accounts_user_home_paths_only", one("paths", "/home/u/.profile: PATH=$HOME/bin:/usr/local/bin:$PATH\n__SCANNED"))[0] == "pass"

def test_firewalld_default_deny():
    f = lambda s, z, t: ev("configured_firewalld_default_deny", one("state", f"state={s}\nzone={z}\ntarget={t}"))[0]
    assert f("running", "public", "default") == "fail" and f("running", "public", "DROP") == "pass" and f("running", "drop", "") == "pass" and f("not running", "public", "default") == "fail"
    assert f("bash: firewall-cmd: command not found", "", "") == "review"

def test_firewall_ports_baseline():
    z = "state=running\nzone=public\nports=8480/tcp\nservices=cockpit ssh"
    assert ev("configure_firewalld_ports", one("zones", z))[0] == "review"
    assert ev("configure_firewalld_ports", one("zones", z), approved_ports="ssh, cockpit")[0] == "fail"
    assert ev("configure_firewalld_ports", one("zones", z), approved_ports="ssh,cockpit,8480/tcp")[0] == "pass"

def test_temp_accounts():
    t = "== svc_tmp|temp contractor\nAccount expires\t\t: never\n== alice|Alice\nAccount expires\t\t: never\n"
    assert ev("account_temp_expire_date", one("accounts", t))[0] == "review"
    assert ev("account_temp_expire_date", one("accounts", t), temp_rx="tmp|temp")[0] == "fail"
    assert ev("account_temp_expire_date", one("accounts", t.replace("never", "Jan 01, 2027", 1)), temp_rx="tmp|temp")[0] == "pass"
    assert ev("account_temp_expire_date", one("accounts", ""))[0] == "pass"

def test_libreswan_registry():
    t = "libreswan-4.9\nactive=active\nconn partner-a\nconn rogue\nconn %default\n"
    assert ev("libreswan_approved_tunnels", one("tunnels", t), ipsec_names={"partner-a"})[0] == "fail"
    assert ev("libreswan_approved_tunnels", one("tunnels", t), ipsec_names={"partner-a", "rogue"})[0] == "pass"
    assert ev("libreswan_approved_tunnels", one("tunnels", t), ipsec_names=None)[0] == "review"

def test_sssd():
    c = lambda body: ev("sssd_has_trust_anchor", one("conf", "sssd-2.9\nactive=active\n" + body))[0]
    assert c("/etc/sssd/sssd.conf:id_provider = ldap\n/etc/sssd/sssd.conf:ldap_tls_reqcert = never\n") == "fail"
    assert c("/etc/sssd/sssd.conf:id_provider = ldap\n") == "fail"
    assert c("/etc/sssd/sssd.conf:id_provider = ldap\n/etc/sssd/sssd.conf:ldap_tls_cacert = /etc/pki/ca.pem\n") == "pass"
    assert c("/etc/sssd/sssd.conf:id_provider = ad\n") == "review"

def test_audit_volume_small_and_forwarded():
    cap = capture()["auditd_audispd_configure_sufficiently_large_partition"]; vol = cap["volume"][1]
    small = (0, re.sub(r"(audit\.log )(\d+)", lambda m: m.group(1) + "9" + m.group(2), vol))
    assert ev("auditd_audispd_configure_sufficiently_large_partition", {"config": cap["config"], "volume": small})[0] == "fail"
    fwd = (0, vol.replace("remote=", "remote=/etc/audit/plugins.d/au-remote.conf"))
    assert ev("auditd_audispd_configure_sufficiently_large_partition", {"config": cap["config"], "volume": fwd})[0] == "pass"
    young = (0, re.sub(r"(audit.log \d+ )(\d+) \d+", lambda m: f"{m.group(1)}{m.group(2)} {m.group(2)}", vol))
    assert ev("auditd_audispd_configure_sufficiently_large_partition", {"config": cap["config"], "volume": young})[0] == "review"

def test_luks_all_encrypted():
    t = "luks_devices=1\nmount / /dev/mapper/rl-root xfs chain=crypt,part,disk,\nmount /home /dev/mapper/rl-home xfs chain=lvm,crypt,part,disk,\n"
    v, why = ev("encrypt_partitions", one("mounts", t)); assert v == "attest" and "all 2" in why     # manual rule: never auto-passes

def test_ai_is_off_by_default_and_never_final(monkeypatch):
    monkeypatch.setattr(le, "get_settings", lambda: dict(linux_ai_enabled="0", linux_ai_endpoint="http://127.0.0.1:1/v1/chat/completions", linux_ai_model="m", linux_approved_ports="", linux_temp_account_rx=""))
    assert le.ai_assess(None, "t", "r", {"a": (0, "x")}, post=lambda u, b: "{}") is None
    monkeypatch.setattr(le, "get_settings", lambda: dict(linux_ai_enabled="1", linux_ai_endpoint="ftp://x", linux_ai_model="", linux_approved_ports="", linux_temp_account_rx=""))
    assert le.ai_assess(None, "t", "r", {"a": (0, "x")}, post=lambda u, b: "{}") is None            # only http(s) endpoints
    monkeypatch.setattr(le, "get_settings", lambda: dict(linux_ai_enabled="1", linux_ai_endpoint="http://127.0.0.1:1/v1/chat/completions", linux_ai_model="m", linux_approved_ports="", linux_temp_account_rx=""))
    seen = {}
    def post(url, body): seen.update(url=url, body=body); return 'sure {"verdict":"pass","reasoning":"only the service account exists"}'
    assert le.ai_assess(None, "t", "r", {"a": (0, "x")}, post=post) == ("pass", "only the service account exists", "m") and seen["url"].startswith("http://127.0.0.1")
    assert le.ai_assess(None, "t", "r", {"a": (0, "x")}, post=lambda u, b: "not json")[0] == "unsure"
    def boom(u, b): raise OSError("down")
    assert le.ai_assess(None, "t", "r", {"a": (0, "x")}, post=boom)[0] == "unsure"

def test_sce_detection():
    assert le.sce_state(lambda c: (0, "OpenSCAP command line tool (oscap) 1.3.16\n==== Capabilities added by auto-loaded plugins ====\nSCE Version: 1.0 (from libopenscap_sce.so.33)", "")) == "present"
    assert le.sce_state(lambda c: (0, "OpenSCAP command line tool (oscap) 1.3.16\nSupported specifications:\nXCCDF Version: 1.2", "")) == "missing"
    assert le.sce_state(lambda c: (127, "", "bash: oscap: command not found")) == "unknown"
