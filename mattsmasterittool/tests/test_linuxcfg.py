"""B-64 Linux parsers: deterministic config evidence for sshd, sysctl, PAM, auditd, crypto-policies, login.defs, fstab, SELinux and systemd services.
Fixtures are synthetic (tests/fixtures/linuxcfg/tree.py), documentation addresses only. Every control has a pass fixture (the baseline tree) and a fail fixture (the baseline tree with one edit)."""
import copy, hashlib, io, json, os, re, socket, subprocess, sys, tarfile, tempfile
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db"))
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(os.path.dirname(__file__), "fixtures", "linuxcfg"))
import pytest
import tree as T
from app.compliance import linuxcfg as L
from app.compliance.linuxcfg import parse as P, bundle as BU

# ---------------------------------------------------------------- helpers
def mk(tr, tag="d"):
    root = tempfile.mkdtemp(dir=D); T.write_dir(tr, root); return L.from_dir(root)

def edit(tr=None, **kw):
    """copy of the tree with edits: {path: new text | None (delete) | callable}. Path keys use '|' for '/' in **kw is not possible, so call edits({...})."""
    raise NotImplementedError

def edits(spec, base=None):
    tr = copy.deepcopy(base or T.PASS_TREE)
    for path, op in spec.items():
        if op is None: tr.pop(path, None)
        elif callable(op): tr[path] = op(tr[path])
        elif isinstance(op, tuple) and op and op[0] == "link": tr[path] = op
        elif isinstance(op, tuple): old, new = op; assert old in tr[path], f"{old!r} not in {path}"; tr[path] = tr[path].replace(old, new, 1)
        else: tr[path] = op
    return tr

def sub(path, old, new): return {path: (old, new)}
CIS_TREE = edits(sub("/etc/ssh/sshd_config", "Banner /etc/issue\n", "Banner /etc/issue.net\n"))
def tree_for(profile): return CIS_TREE if profile.startswith("cis") else T.PASS_TREE

def run(tr, profile="stig", params=None, only=None):
    return {r["control"]: r for r in L.audit(mk(tr), (profile,), params, only=only)}

REVIEW_BASELINE = {"audit_rules_cron_execution", "auditd_audispd_configure_sufficiently_large_partition", "selinux_all_devicefiles_labeled", "sysctl_crypto_fips_enabled", "audit_rules_privileged_commands"}

# ---------------------------------------------------------------- the failing edit for every control
FAIL = {}   # control -> (spec, [profiles it is checked under, default all of the control's profiles])
def add(rule, spec, profiles=None): FAIL[rule] = (spec, profiles)

SSHD = "/etc/ssh/sshd_config"
for rule, (old, new) in {
    "sshd_disable_empty_passwords": ("PermitEmptyPasswords no", "PermitEmptyPasswords yes"), "sshd_disable_forwarding": ("DisableForwarding yes", "DisableForwarding no"),
    "sshd_disable_gssapi_auth": ("GSSAPIAuthentication no", "GSSAPIAuthentication yes"), "sshd_disable_kerb_auth": ("KerberosAuthentication no", "KerberosAuthentication yes"),
    "sshd_disable_rhosts": ("IgnoreRhosts yes", "IgnoreRhosts no"), "sshd_disable_root_login": ("PermitRootLogin no", "PermitRootLogin yes"),
    "sshd_disable_user_known_hosts": ("IgnoreUserKnownHosts yes", "IgnoreUserKnownHosts no"), "sshd_disable_x11_forwarding": ("X11Forwarding no", "X11Forwarding yes"),
    "sshd_do_not_permit_user_env": ("PermitUserEnvironment no", "PermitUserEnvironment yes"), "sshd_enable_pam": ("UsePAM yes", "UsePAM no"),
    "sshd_enable_pubkey_auth": ("PubkeyAuthentication yes", "PubkeyAuthentication no"), "sshd_enable_strictmodes": ("StrictModes yes", "StrictModes no"),
    "sshd_print_last_log": ("PrintLastLog yes", "PrintLastLog no"), "sshd_rekey_limit": ("RekeyLimit 512M 1h", "RekeyLimit 4G 1d"), "sshd_set_idle_timeout": ("ClientAliveInterval 300", "ClientAliveInterval 900"),
    "sshd_set_keepalive": ("ClientAliveCountMax 1", "ClientAliveCountMax 3"), "sshd_set_login_grace_time": ("LoginGraceTime 60", "LoginGraceTime 600"), "sshd_set_loglevel_verbose": ("LogLevel VERBOSE", "LogLevel INFO"),
    "sshd_set_max_auth_tries": ("MaxAuthTries 4", "MaxAuthTries 10"), "sshd_set_max_sessions": ("MaxSessions 10", "MaxSessions 50"), "sshd_set_maxstartups": ("MaxStartups 10:30:60", "MaxStartups 100:30:100"),
    "sshd_x11_use_localhost": ("X11UseLocalhost yes", "X11UseLocalhost no"), "sshd_limit_user_access": ("AllowGroups sshusers\n", ""),
    "sshd_enable_warning_banner": ("Banner /etc/issue\n", "Banner none\n")}.items():
    add(rule, sub(SSHD, old, new))
add("sshd_enable_warning_banner_net", {"/etc/ssh/sshd_config": ("Banner /etc/issue.net\n", "Banner none\n")})
add("sshd_include_crypto_policy", {"/etc/ssh/sshd_config.d/50-redhat.conf": "# none\n"})

def _sys_rule(key): return "sysctl_user_max_user_namespaces_no_remediation" if key == "user.max_user_namespaces" else "sysctl_" + key.replace(".", "_")
for line in T.SYSCTL_D.strip().split("\n"):
    k, v = [x.strip() for x in line.split("=", 1)]
    add(_sys_rule(k), sub("/etc/sysctl.d/99-hardening.conf", line, f"{k} = " + ("core" if k == "kernel.core_pattern" else "7")))

PW = "/etc/security/pwquality.conf"; FL = "/etc/security/faillock.conf"; SA = "/etc/pam.d/system-auth"; PA = "/etc/pam.d/password-auth"
for rule, (old, new) in {"minlen": ("minlen = 15", "minlen = 8"), "dcredit": ("dcredit = -1", "dcredit = 0"), "ucredit": ("ucredit = -1", "ucredit = 0"), "lcredit": ("lcredit = -1", "lcredit = 0"),
                         "ocredit": ("ocredit = -1", "ocredit = 0"), "difok": ("difok = 8", "difok = 1"), "maxrepeat": ("maxrepeat = 3", "maxrepeat = 9"), "maxclassrepeat": ("maxclassrepeat = 4", "maxclassrepeat = 9"),
                         "maxsequence": ("maxsequence = 3", "maxsequence = 9"), "minclass": ("minclass = 4", "minclass = 1"), "dictcheck": ("dictcheck = 1", "dictcheck = 0")}.items():
    add("accounts_password_pam_" + rule, sub(PW, old, new))
add("accounts_password_pam_pwquality_retry", sub(PW, "retry = 3", "retry = 9")); add("accounts_password_pam_enforce_root", sub(PW, "enforce_for_root\n", ""))
add("accounts_password_pam_pwquality_system_auth", sub(SA, "requisite                                    pam_pwquality.so", "optional                                     pam_pwquality.so"))
add("accounts_password_pam_pwquality_password_auth", sub(PA, "requisite                                    pam_pwquality.so", "optional                                     pam_pwquality.so"))
add("accounts_password_pam_pwhistory_remember_system_auth", sub(SA, "remember=24", "remember=2")); add("accounts_password_pam_pwhistory_remember_password_auth", sub(PA, "remember=24", "remember=2"))
add("accounts_password_pam_pwhistory_enforce_for_root", {"/etc/security/pwhistory.conf": "# none\n"})
add("accounts_password_pam_unix_rounds_system_auth", sub(SA, "rounds=100000", "rounds=10")); add("accounts_password_pam_unix_rounds_password_auth", sub(PA, "rounds=100000", "rounds=10"))
add("accounts_password_pam_unix_no_remember", sub(SA, "use_authtok rounds=100000", "use_authtok remember=5 rounds=100000"))
add("set_password_hashing_algorithm_systemauth", sub(SA, "pam_unix.so sha512", "pam_unix.so md5")); add("set_password_hashing_algorithm_passwordauth", sub(PA, "pam_unix.so sha512", "pam_unix.so md5"))
add("no_empty_passwords", sub(SA, "sufficient                                   pam_unix.so\n", "sufficient                                   pam_unix.so nullok\n"))
add("set_password_hashing_algorithm_libuserconf", sub("/etc/libuser.conf", "sha512", "md5"))
add("accounts_passwords_pam_faillock_deny", sub(FL, "deny = 3", "deny = 10")); add("accounts_passwords_pam_faillock_unlock_time", sub(FL, "unlock_time = 0", "unlock_time = 60"))
add("accounts_passwords_pam_faillock_interval", sub(FL, "fail_interval = 900", "fail_interval = 60")); add("accounts_passwords_pam_faillock_deny_root", sub(FL, "even_deny_root\n", ""))
add("accounts_passwords_pam_faillock_audit", sub(FL, "audit\n", "")); add("accounts_passwords_pam_faillock_dir", sub(FL, "dir = /var/log/faillock", "dir = /tmp/faillock"))
add("accounts_passwords_pam_faillock_even_deny_root_or_root_unlock_time", sub(FL, "even_deny_root\n", ""))
add("enable_authselect", {"/etc/authselect/authselect.conf": None})
add("use_pam_wheel_for_su", sub("/etc/pam.d/su", "auth        required    pam_wheel.so use_uid group=sugroup\n", "")); add("use_pam_wheel_group_for_su", sub("/etc/pam.d/su", "group=sugroup", "group=wheel"))

AU = "/etc/audit/auditd.conf"
for rule, (old, new) in {"auditd_data_disk_error_action_stig": ("disk_error_action = syslog", "disk_error_action = ignore"), "auditd_data_disk_error_action": ("disk_error_action = syslog", "disk_error_action = ignore"),
    "auditd_data_disk_full_action_stig": ("disk_full_action = halt", "disk_full_action = ignore"), "auditd_data_disk_full_action": ("disk_full_action = halt", "disk_full_action = ignore"),
    "auditd_data_retention_action_mail_acct": ("action_mail_acct = root", "action_mail_acct = nobody"), "auditd_data_retention_admin_space_left_action": ("admin_space_left_action = single", "admin_space_left_action = ignore"),
    "auditd_data_retention_admin_space_left_percentage": ("admin_space_left = 5%", "admin_space_left = 1%"), "auditd_data_retention_max_log_file": ("max_log_file = 8", "max_log_file = 1"),
    "auditd_data_retention_max_log_file_action": ("max_log_file_action = ROTATE", "max_log_file_action = IGNORE"), "auditd_data_retention_max_log_file_action_stig": ("max_log_file_action = ROTATE", "max_log_file_action = IGNORE"),
    "auditd_data_retention_space_left_action": ("space_left_action = email", "space_left_action = ignore"), "auditd_data_retention_space_left_percentage": ("space_left = 25%", "space_left = 5%"),
    "auditd_freq": ("freq = 100", "freq = 10"), "auditd_local_events": ("local_events = yes", "local_events = no"), "auditd_log_format": ("log_format = ENRICHED", "log_format = NOLOG"),
    "auditd_name_format": ("name_format = hostname", "name_format = none"), "auditd_overflow_action": ("overflow_action = syslog", "overflow_action = ignore"), "auditd_write_logs": ("write_logs = yes", "write_logs = no")}.items():
    add(rule, sub(AU, old, new))

LD = "/etc/login.defs"
for rule, (old, new) in {"accounts_maximum_age_login_defs": ("PASS_MAX_DAYS 180", "PASS_MAX_DAYS 99999"), "accounts_minimum_age_login_defs": ("PASS_MIN_DAYS 7", "PASS_MIN_DAYS 0"),
    "accounts_password_warn_age_login_defs": ("PASS_WARN_AGE 7", "PASS_WARN_AGE 0"), "accounts_umask_etc_login_defs": ("UMASK 077", "UMASK 022"), "set_password_hashing_algorithm_logindefs": ("ENCRYPT_METHOD SHA512", "ENCRYPT_METHOD MD5"),
    "accounts_logon_fail_delay": ("FAIL_DELAY 4", "FAIL_DELAY 1"), "accounts_have_homedir_login_defs": ("CREATE_HOME yes", "CREATE_HOME no")}.items(): add(rule, sub(LD, old, new))
add("accounts_umask_etc_bashrc", sub("/etc/bashrc", "umask 077", "umask 022")); add("accounts_umask_etc_profile", sub("/etc/profile", "umask 077", "umask 022")); add("accounts_umask_etc_csh_cshrc", sub("/etc/csh.cshrc", "umask 077", "umask 022"))
add("accounts_tmout", sub("/etc/profile", "TMOUT=600", "TMOUT=3600")); add("accounts_max_concurrent_login_sessions", {"/etc/security/limits.conf": "# none\n"})
add("coredump_disable_storage", sub("/etc/systemd/coredump.conf", "Storage=none", "Storage=external")); add("coredump_disable_backtraces", sub("/etc/systemd/coredump.conf", "ProcessSizeMax=0", "ProcessSizeMax=1G"))
add("selinux_state", sub("/etc/selinux/config", "SELINUX=enforcing", "SELINUX=permissive")); add("selinux_policytype", sub("/etc/selinux/config", "SELINUXTYPE=targeted", "SELINUXTYPE=mls"))
add("selinux_not_disabled", sub("/etc/default/grub", "quiet audit=1", "quiet selinux=0"))
add("configure_crypto_policy", {"/etc/crypto-policies/config": "LEGACY\n", "/etc/crypto-policies/state/current": "LEGACY\n"})
add("crypto_policy_not_overridden", {"/etc/crypto-policies/back-ends/openssl.config": "# hand edited\n"})
add("banner_etc_issue", {"/etc/issue": "Welcome to the server.\n"}); add("banner_etc_issue_cis", {"/etc/issue": "Kernel \\r on an \\m\n"}); add("banner_etc_issue_net_cis", {"/etc/issue.net": "Kernel \\r on an \\m\n"})
add("banner_etc_motd_cis", {"/etc/motd": "Running \\s \\v\n"})

FSTAB = "/etc/fstab"
def rm_opt(target, opt):
    """a fstab edit that removes one mount option from the line of one mount point"""
    def f(s):
        out = []
        for l in s.split("\n"):
            p = l.split()
            if len(p) > 3 and p[1] == target: l = l.replace("," + opt, "", 1) if ("," + opt) in l else l.replace(opt + ",", "", 1)
            out.append(l)
        return "\n".join(out)
    return f
for name, tgt in {"tmp": "/tmp", "var_tmp": "/var/tmp", "home": "/home", "var": "/var", "var_log": "/var/log", "var_log_audit": "/var/log/audit", "dev_shm": "/dev/shm", "boot": "/boot", "boot_efi": "/boot/efi"}.items():
    for opt in ("nodev", "nosuid", "noexec"):
        if f"mount_option_{name}_{opt}" in L.CONTROLS: add(f"mount_option_{name}_{opt}", {FSTAB: rm_opt(tgt, opt)})
for opt in ("nodev", "nosuid", "noexec"):
    add(f"mount_option_{opt}_remote_filesystems", {FSTAB: (lambda o: lambda s: s.replace("defaults,nodev,nosuid,noexec    0 0\n/dev/sr0", "defaults," + ",".join(x for x in ("nodev", "nosuid", "noexec") if x != o) + "    0 0\n/dev/sr0"))(opt)})
    add(f"mount_option_{opt}_removable_partitions", {FSTAB: (lambda o: lambda s: s.replace("noauto,nodev,nosuid,noexec", "noauto," + ",".join(x for x in ("nodev", "nosuid", "noexec") if x != o)))(opt)})
add("mount_option_nodev_nonroot_local_partitions", {FSTAB: lambda s: s.replace("/home           xfs   defaults,nodev,nosuid,noexec", "/home           xfs   defaults,nosuid,noexec")})

for rule, unit in {"service_auditd_enabled": "auditd.service", "service_chronyd_enabled": "chronyd.service", "service_crond_enabled": "crond.service", "service_firewalld_enabled": "firewalld.service",
                   "service_rsyslog_enabled": "rsyslog.service", "service_sshd_enabled": "sshd.service", "service_fapolicyd_enabled": "fapolicyd.service", "service_usbguard_enabled": "usbguard.service"}.items():
    add(rule, {f"/etc/systemd/system/multi-user.target.wants/{unit}": None})
add("service_pcscd_enabled", {"/etc/systemd/system/sockets.target.wants/pcscd.socket": None}); add("service_systemd-journald_enabled", {"/usr/lib/systemd/system/sysinit.target.wants/systemd-journald.service": None})
for rule, unit in {"service_autofs_disabled": "autofs.service", "service_avahi-daemon_disabled": "avahi-daemon.service", "service_bluetooth_disabled": "bluetooth.service", "service_cups_disabled": "cups.service",
                   "service_debug-shell_disabled": "debug-shell.service", "service_dnsmasq_disabled": "dnsmasq.service", "service_kdump_disabled": "kdump.service", "service_nfs_disabled": "nfs-server.service",
                   "service_nftables_disabled": "nftables.service", "service_rpcbind_disabled": "rpcbind.service"}.items():
    add(rule, {f"/etc/systemd/system/multi-user.target.wants/{unit}": ("link", f"/usr/lib/systemd/system/{unit}"), f"/etc/systemd/system/{unit}": None})

# ---- audit rules: drop the lines that provide the coverage
AR = "/etc/audit/rules.d/10-fixture.rules"
def drop(pattern): return {AR: lambda s: "\n".join(l for l in s.split("\n") if not re.search(pattern, l))}
for n in ("chmod", "fchmod", "fchmodat", "chown", "fchown", "fchownat", "lchown", "setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr", "fremovexattr", "umount2", "rename", "renameat", "rmdir",
          "unlink", "unlinkat", "creat", "ftruncate", "open", "open_by_handle_at", "openat", "truncate", "adjtimex", "settimeofday", "clock_settime"):
    grp = "dac_modification" if n not in ("rename", "renameat", "rmdir", "unlink", "unlinkat", "creat", "ftruncate", "open", "open_by_handle_at", "openat", "truncate", "adjtimex", "settimeofday", "clock_settime") else \
          ("file_deletion_events" if n in ("rename", "renameat", "rmdir", "unlink", "unlinkat") else ("unsuccessful_file_modification" if n in ("creat", "ftruncate", "open", "open_by_handle_at", "openat", "truncate") else "time"))
    add(f"audit_rules_{grp}_{n}", drop(rf"-S {n}\b"))
add("audit_rules_dac_modification_umount", drop(r"-S umount\b(?!2)"))
for n in ("init", "finit", "delete", "create", "query"): add(f"audit_rules_kernel_module_loading_{n}", drop(rf"-S {n}_module\b"))
add("audit_rules_media_export", drop(r"-S mount\b")); add("audit_rules_suid_privilege_function", drop(r"euid=0|egid=0")); add("audit_rules_suid_auid_privilege_function", drop(r"user_emulation"))
add("audit_rules_networkconfig_modification", drop(r"-S sethostname"))
for r_, p in {"chacl": "/usr/bin/chacl", "chcon": "/usr/bin/chcon", "semanage": "/usr/sbin/semanage", "setfacl": "/usr/bin/setfacl", "setfiles": "/usr/sbin/setfiles", "setsebool": "/usr/sbin/setsebool"}.items():
    add(f"audit_rules_execution_{r_}", drop(rf"path={p} "))
for r_, p in {"chage": "/usr/bin/chage", "chsh": "/usr/bin/chsh", "crontab": "/usr/bin/crontab", "gpasswd": "/usr/bin/gpasswd", "kmod": "/usr/bin/kmod", "mount": "/usr/bin/mount", "newgrp": "/usr/bin/newgrp",
              "pam_timestamp_check": "/usr/sbin/pam_timestamp_check", "passwd": "/usr/bin/passwd", "postdrop": "/usr/sbin/postdrop", "postqueue": "/usr/sbin/postqueue", "ssh_agent": "/usr/bin/ssh-agent",
              "ssh_keysign": "/usr/libexec/openssh/ssh-keysign", "su": "/usr/bin/su", "sudo": "/usr/bin/sudo", "sudoedit": "/usr/bin/sudoedit", "umount": "/usr/bin/umount", "unix_chkpwd": "/usr/sbin/unix_chkpwd",
              "unix_update": "/usr/sbin/unix_update", "useradd": "/usr/sbin/useradd", "userhelper": "/usr/sbin/userhelper", "usermod": "/usr/sbin/usermod"}.items():
    add(f"audit_rules_privileged_commands_{r_}", drop(rf"path={p} "))
for r_, p in {"usergroup_modification_group": "/etc/group", "usergroup_modification_gshadow": "/etc/gshadow", "usergroup_modification_nsswitch_conf": "/etc/nsswitch.conf", "usergroup_modification_opasswd": "/etc/security/opasswd",
              "usergroup_modification_pam_conf": "/etc/pam.conf", "usergroup_modification_pamd": "/etc/pam.d/", "usergroup_modification_passwd": "/etc/passwd", "usergroup_modification_shadow": "/etc/shadow",
              "sudoers": "/etc/sudoers", "sudoers_d": "/etc/sudoers.d/", "login_events_faillock": "/var/log/faillock", "login_events_lastlog": "/var/log/lastlog", "session_events_utmp": "/var/run/utmp",
              "session_events_wtmp": "/var/log/wtmp", "session_events_btmp": "/var/log/btmp", "mac_modification": "/etc/selinux/", "mac_modification_usr_share": "/usr/share/selinux/", "time_watch_localtime": "/etc/localtime",
              "networkconfig_modification_hostname_file": "/etc/hostname", "networkconfig_modification_network_scripts": "/etc/sysconfig/network-scripts/", "networkconfig_modification_networkmanager": "/etc/NetworkManager/",
              "sysadmin_actions": "/etc/sudoers.d/"}.items():
    add("audit_rules_" + r_, drop(rf"^-w {re.escape(p)} "))
add("audit_rules_immutable", {"/etc/audit/rules.d/99-finalize.rules": "-f 2\n-e 1\n"}); add("audit_rules_system_shutdown", {"/etc/audit/rules.d/99-finalize.rules": "-f 1\n-e 2\n"})

# ---------------------------------------------------------------- tests
def test_every_control_is_covered_by_a_fail_fixture_or_is_a_review_item():
    missing = sorted(set(L.CONTROLS) - set(FAIL) - REVIEW_BASELINE)
    assert not missing, missing
    assert not (set(FAIL) - set(L.CONTROLS)), sorted(set(FAIL) - set(L.CONTROLS))

@pytest.mark.parametrize("profile", L.PROFILES)
def test_baseline_tree_passes_everything_it_can(profile):
    recs = run(tree_for(profile), profile)
    assert recs, "no controls"
    bad = {c: (r["verdict"], r["reason"]) for c, r in recs.items() if r["verdict"] != "pass" and c not in REVIEW_BASELINE}
    assert not bad, bad
    for c in REVIEW_BASELINE & set(recs): assert recs[c]["verdict"] == "review" and recs[c]["signoff"]["proposed_verdict"] is None, c

def test_each_control_fails_on_its_fail_fixture_in_every_profile_it_belongs_to():
    bad = []
    for rule, (spec, profiles) in sorted(FAIL.items()):
        for p in (profiles or [p for p in L.PROFILES if rule in {c.rule for c in L.controls_for(p)}]):
            if p == "stig" and rule == "sshd_enable_warning_banner_net": continue
            base = tree_for(p)
            try: tr = edits(spec, base)
            except AssertionError as e: bad.append((rule, p, "edit did not apply: " + str(e)[:60])); continue
            r = run(tr, p, only={rule})[rule]
            expect = "fail"
            if r["verdict"] != expect: bad.append((rule, p, r["verdict"], r["reason"][:90]))
    assert not bad, bad[:8]

def test_cis_and_stig_thresholds_differ_by_profile():
    # unlock_time 0 passes the STIG and CIS; 1800 s passes only CIS (>= 900), minlen 14 passes CIS (14) but not the STIG (15)
    tr = edits({**sub(FL, "unlock_time = 0", "unlock_time = 1800"), **sub(PW, "minlen = 15", "minlen = 14")})
    s = run(tr, "stig"); c = run(tr, "cis_l1")
    assert s["accounts_passwords_pam_faillock_unlock_time"]["verdict"] == "fail" and c["accounts_passwords_pam_faillock_unlock_time"]["verdict"] == "pass"
    assert s["accounts_password_pam_minlen"]["verdict"] == "fail" and c["accounts_password_pam_minlen"]["params_used"]["var_password_pam_minlen"] in ("14", 14)
    assert c["accounts_password_pam_minlen"]["verdict"] == "pass"

def test_organization_parameter_overrides_the_profile_value():
    tr = edits(sub(PW, "minlen = 15", "minlen = 12"))
    assert run(tr, "stig")["accounts_password_pam_minlen"]["verdict"] == "fail"
    r = run(tr, "stig", params={"var_password_pam_minlen": 12})["accounts_password_pam_minlen"]
    assert r["verdict"] == "pass" and r["params_used"]["var_password_pam_minlen"] == 12

# ---- benchmark mapping
def test_benchmark_ids_and_counts():
    st = L.controls_for("stig"); l1 = L.controls_for("cis_l1"); l2 = L.controls_for("cis_l2")
    assert len(st) > 200 and len(l1) > 90 and len(l2) > 160
    r = run(T.PASS_TREE, "stig", only={"sshd_set_idle_timeout"})["sshd_set_idle_timeout"]
    assert r["benchmarks"]["stig"]["vuln_id"] == "V-257996" and r["benchmarks"]["cis"]["sections"] == ["5.1.9"] and r["profile_label"] == "DISA STIG RHEL 9"
    assert all(re.fullmatch(r"V-\d{6}", v) for c in st for v in [L.benchmarks_of(c.rule)["stig"]["vuln_id"]] if v)
    assert not [c.rule for c in st if not L.benchmarks_of(c.rule)["stig"]], "every STIG control carries its V-ID"
    assert not [c.rule for c in l1 + l2 if not L.benchmarks_of(c.rule)["cis"]], "every CIS control carries its section number"

# ---- parsers
def test_sshd_include_match_first_value_wins_and_conditional_override_is_review():
    tr = edits({SSHD: lambda s: s + "Match User deploy\n    PermitRootLogin yes\n", "/etc/ssh/sshd_config.d/10-first.conf": "PermitRootLogin yes\n"})
    d = P.parse_sshd(mk(tr)); e = d.effective("permitrootlogin")
    assert e.file == "/etc/ssh/sshd_config.d/10-first.conf" and e.value == ["yes"] and e.line == 1       # the Include sits at the top, and first value wins
    r = run(tr)["sshd_disable_root_login"]; assert r["verdict"] == "fail" and r["citations"][0]["line"] == 1
    tr2 = edits({SSHD: lambda s: s + "Match User deploy\n    PermitRootLogin yes\n"})
    r2 = run(tr2)["sshd_disable_root_login"]; assert r2["verdict"] == "review" and "Match" in r2["reason"] and len(r2["citations"]) == 2
    assert [e.line for e in P.parse_sshd(mk(tr2)).match_overrides("permitrootlogin")] == [e.line for e in P.parse_sshd(mk(tr2)).entries if e.key == "permitrootlogin" and e.scope][:1]

def test_sshd_default_is_used_when_the_keyword_is_absent_and_labelled():
    tr = edits({SSHD: lambda s: s.replace("PermitEmptyPasswords no\n", "")})
    r = run(tr)["sshd_disable_empty_passwords"]; assert r["verdict"] == "pass" and "OpenSSH default" in r["reason"] and r["citations"] == []
    tr = edits({SSHD: lambda s: s.replace("ClientAliveInterval 300\n", "")})
    assert run(tr)["sshd_set_idle_timeout"]["verdict"] == "fail"     # default 0 = no timeout

def test_sshd_unresolved_include_cannot_pass_blindly():
    tr = edits({SSHD: lambda s: "Include /etc/ssh/extra.d/*.conf\n" + s.split("\n", 1)[1]})
    r = run(tr)["sshd_disable_root_login"]
    assert r["verdict"] == "review" and "not in the input" in r["reason"]

def test_sshd_T_output_wins_over_the_file_and_is_cited():
    tr = dict(T.PASS_TREE); b = mk(tr)
    b.entries["cmd:sshd-T"] = BU.Entry("cmd:sshd-T", "file", b"permitrootlogin yes\nclientaliveinterval 300\n")
    r = [x for x in L.audit(b, ("stig",), only={"sshd_disable_root_login"})][0]
    assert r["verdict"] == "fail" and r["citations"][0]["file"] == "cmd:sshd-T" and r["citations"][0]["text"] == "permitrootlogin yes"

def test_sysctl_precedence_runtime_and_wildcards():
    tr = edits({"/etc/sysctl.d/99-late.conf": "net.ipv4.ip_forward = 1\n", "/usr/lib/sysctl.d/10-vendor.conf": "net.ipv4.ip_forward = 0\n"})
    r = run(tr)["sysctl_net_ipv4_ip_forward"] if "sysctl_net_ipv4_ip_forward" in run(tr) else None
    r = run(tr, "cis_l1")["sysctl_net_ipv4_ip_forward"]; assert r["verdict"] == "fail" and r["citations"][-1]["file"] == "/etc/sysctl.d/99-late.conf"
    tr = edits({"/etc/sysctl.conf": "net.ipv4.ip_forward = 1\n"})        # sysctl.conf is applied last
    assert run(tr, "cis_l1")["sysctl_net_ipv4_ip_forward"]["verdict"] == "fail"
    tr = edits({"/etc/sysctl.d/99-hardening.conf": lambda s: s.replace("net.ipv4.conf.all.rp_filter = 1", "net.ipv4.conf.*.rp_filter = 1")})
    assert run(tr)["sysctl_net_ipv4_conf_all_rp_filter"]["verdict"] == "pass"
    # a vendor file with the same name as an /etc file is masked
    tr = edits({"/usr/lib/sysctl.d/99-hardening.conf": "kernel.dmesg_restrict = 0\n"})
    assert run(tr)["sysctl_kernel_dmesg_restrict"]["verdict"] == "pass"

def test_sysctl_running_value_must_match_and_fips_is_runtime_only():
    b = mk(T.PASS_TREE); b.entries["cmd:sysctl-a"] = BU.Entry("cmd:sysctl-a", "file", b"kernel.dmesg_restrict = 0\ncrypto.fips_enabled = 1\nnet.ipv4.ip_forward = 0\n")
    got = {r["control"]: r for r in L.audit(b, ("stig",))}
    assert got["sysctl_kernel_dmesg_restrict"]["verdict"] == "fail" and "running value is 0" in got["sysctl_kernel_dmesg_restrict"]["reason"]
    assert got["sysctl_crypto_fips_enabled"]["verdict"] == "pass" and got["sysctl_crypto_fips_enabled"]["citations"][0]["file"] == "cmd:sysctl-a"
    b.entries["cmd:sysctl-a"] = BU.Entry("cmd:sysctl-a", "file", b"crypto.fips_enabled = 0\n"); b2 = L.audit(b, ("stig",), only={"sysctl_crypto_fips_enabled"})[0]; assert b2["verdict"] == "fail"
    only_runtime = mk({"/etc/sysctl.d/x.conf": "kernel.dmesg_restrict = 0\n"}); only_runtime.entries["cmd:sysctl-a"] = BU.Entry("cmd:sysctl-a", "file", b"kernel.dmesg_restrict = 1\n")
    assert L.audit(only_runtime, ("stig",), only={"sysctl_kernel_dmesg_restrict"})[0]["verdict"] == "fail"

def test_pam_arguments_override_conf_and_continuation_lines_parse():
    tr = edits(sub(SA, "pam_pwquality.so local_users_only", "pam_pwquality.so local_users_only \\\n    minlen=8"))
    r = run(tr)["accounts_password_pam_minlen"]; assert r["verdict"] == "fail" and "system-auth" in r["reason"] and "module argument" in r["reason"]
    pl = P.parse_pam_file(mk(tr), SA); q_ = [l for l in pl if l.module == "pam_pwquality.so"][0]; assert q_.arg("minlen") == "8" and q_.line == 9

def test_auditd_rules_need_auid_conditions_and_both_architectures_and_loaded_rules():
    tr = edits({AR: lambda s: s.replace("-a always,exit -F arch=b64 -S chmod -F auid>=1000 -F auid!=unset", "-a always,exit -F arch=b64 -S chmod")})
    r = run(tr)["audit_rules_dac_modification_chmod"]; assert r["verdict"] == "fail" and "chmod b64" in r["reason"]
    tr = edits({AR: lambda s: s.replace("-F auid>=1000 -F auid!=unset", "-F auid>=5000 -F auid!=unset")})       # auid floor above UID_MIN: users 1000-4999 are not covered
    assert run(tr)["audit_rules_dac_modification_fchown"]["verdict"] == "fail"
    b = mk(T.PASS_TREE); b.entries["cmd:auditctl-l"] = BU.Entry("cmd:auditctl-l", "file", b"-w /etc/passwd -p wa -k identity\n")
    got = {r["control"]: r for r in L.audit(b, ("stig",))}
    assert got["audit_rules_usergroup_modification_passwd"]["verdict"] == "pass" and got["audit_rules_usergroup_modification_shadow"]["verdict"] == "fail" and "not loaded" in got["audit_rules_usergroup_modification_shadow"]["reason"]
    tr = edits({"/etc/audit/rules.d/99-finalize.rules": "-f 2\n-e 2\n", "/etc/audit/rules.d/98-extra.rules": "-w /etc/x -p wa\n"})
    assert run(tr)["audit_rules_immutable"]["verdict"] == "pass"
    tr = edits({"/etc/audit/rules.d/99-finalize.rules": "-e 2\n", "/etc/audit/rules.d/999-late.rules": "-w /etc/x -p wa\n"})
    assert run(tr)["audit_rules_immutable"]["verdict"] == "fail"

def test_audit_rule_line_parser_handles_auditctl_l_and_rules_d_forms():
    a = P.parse_audit_rule_line("-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=-1 -F key=perm_mod", "f", 1)
    assert a.arch == "b64" and a.syscalls == ["chmod", "fchmod", "fchmodat"] and ("auid", "!=", "-1") in a.fields and a.key == "perm_mod"
    w = P.parse_audit_rule_line("-w /etc/passwd -p wa -k identity", "f", 2); assert w.kind == "watch" and w.perms == "wa" and w.path == "/etc/passwd"
    p = P.parse_audit_rule_line("-a always,exit -S all -F path=/usr/bin/su -F perm=x -F auid>=1000 -F auid!=4294967295 -k privileged", "f", 3); assert p.path == "/usr/bin/su" and p.perms == "x"
    assert P.parse_audit_rule_line("# comment", "f", 4) is None and P.parse_audit_rule_line("-e 2", "f", 5).ctrl == ("-e", "2")

def test_not_applicable_and_needs_review_fixtures():
    tr = edits({FSTAB: lambda s: "\n".join(l for l in s.split("\n") if not re.search(r"\s/home\s|nfs", l))})
    got = run(tr)
    assert got["mount_option_home_nodev"]["verdict"] == "na" and "not a separate filesystem" in got["mount_option_home_nodev"]["reason"]
    assert got["mount_option_nodev_remote_filesystems"]["verdict"] == "na" and got["mount_option_nodev_removable_partitions"]["verdict"] == "pass"
    tr = edits({FSTAB: lambda s: "\n".join(l for l in s.split("\n") if "/tmp " not in l and "/dev/shm" not in l)})
    assert run(tr)["mount_option_tmp_noexec"]["verdict"] == "fail"       # /tmp must be a separate partition and /dev/shm must be set
    tr = edits({FSTAB: lambda s: "\n".join(l for l in s.split("\n") if "/tmp " not in l), "/etc/systemd/system/local-fs.target.wants/tmp.mount": ("link", "/usr/lib/systemd/system/tmp.mount")})
    assert run(tr)["mount_option_tmp_noexec"]["verdict"] == "review"
    no_systemd = {k: v for k, v in T.PASS_TREE.items() if "systemd" not in k}
    assert run(no_systemd)["service_sshd_enabled"]["verdict"] == "review"
    # the judgement items carry their evidence
    got = run(T.PASS_TREE); r = got["auditd_audispd_configure_sufficiently_large_partition"]
    assert r["verdict"] == "review" and any(c["text"].startswith("max_log_file") for c in r["citations"]) and any("/var/log/audit" in c["text"] for c in r["citations"])
    assert run(T.PASS_TREE, "cis_l2")["audit_rules_privileged_commands"]["citations"]

def test_parser_failure_is_error_never_pass():
    tr = {k: v for k, v in T.PASS_TREE.items() if not k.startswith("/etc/ssh/")}
    r = run(tr)["sshd_disable_root_login"]; assert r["verdict"] == "error" and r["signoff"]["state"] == "needs-review" and r["signoff"]["proposed_verdict"] is None
    only_ssh = {k: v for k, v in T.PASS_TREE.items() if k.startswith("/etc/ssh/")}
    got = run(only_ssh); assert got["sshd_disable_root_login"]["verdict"] == "pass"
    assert all(r["verdict"] != "pass" for c, r in got.items() if c.startswith(("sysctl_", "accounts_password_pam", "audit_rules_", "auditd_data", "mount_option_tmp", "selinux_state", "configure_crypto")))
    with pytest.raises(L.Insufficient): L.from_dir(tempfile.mkdtemp(dir=D))
    with pytest.raises(L.Insufficient): L.from_tar(b"this is not a tar archive at all" * 40)
    ok = io.BytesIO(); T.write_tar(T.PASS_TREE, os.path.join(D, "ok.tar.gz")); data = open(os.path.join(D, "ok.tar.gz"), "rb").read()
    with pytest.raises(L.Insufficient): L.from_tar(data[: len(data) // 2])
    garbage = {"/etc/ssh/sshd_config": "\x00\x01 not = a config {{{\n", "/etc/audit/auditd.conf": "???\n", "/etc/fstab": "only two\n", "/etc/pam.d/system-auth": "broken line\n"}
    got = run(garbage); assert all(r["verdict"] in ("fail", "error", "review") for r in got.values() if r["control"].startswith(("sshd_", "auditd_data", "mount_option_tmp", "accounts_password_pam_minlen")))

# ---- the evidence record
def test_record_shape_hashes_and_citations_match_the_redacted_artifact():
    tr = edits({FSTAB: lambda s: s + "//192.0.2.20/share /mnt/smb cifs credentials=/root/c,password=hunter2seed,nodev 0 0\n"})
    b = mk(tr); recs = L.audit(b, L.PROFILES)
    assert recs and all(r["method"] == "deterministic" and r["ai"] == {"enabled": False} and r["rule_pack"] == L.PACK for r in recs)
    for r in recs:
        a = r["artifact"]; assert a["sha256"] == b.raw_sha and a["redacted_sha256"] == b.redacted_sha and len(a["sha256"]) == 64
        assert r["signoff"]["proposed_by"] == "rule:" + L.PACK and r["verdict_label"] in ("pass", "fail", "needs-review", "not-applicable", "error")
        assert r["signoff"]["state"] == ("proposed" if r["verdict"] in ("pass", "fail", "na") else "needs-review")
        for c in r["citations"]:
            if c["line"]:
                e = b.resolve(c["file"]) or b.entries[c["file"]]; assert e.text[c["line"] - 1] == c["text"], (r["control"], c)
                assert c["file_sha256"] == e.raw_sha
        for f in r["facts"]: assert {"scope", "value", "file", "lines", "file_sha256"} <= set(f)
    blob = L.dumps(recs); assert "hunter2seed" not in blob and "hunter2seed" not in "".join(t for e in b.entries.values() for t in (e.text or []))
    assert L.excerpt(recs[0]).startswith("# ") and "sha256=" in L.excerpt(recs[0])

def test_results_are_byte_identical_on_rerun_and_open_no_socket(monkeypatch):
    def boom(*a, **k): raise AssertionError("network used")
    monkeypatch.setattr(socket, "socket", boom); monkeypatch.setattr(socket, "create_connection", boom)
    d = tempfile.mkdtemp(dir=D); tarp = os.path.join(d, "b.tar.gz"); T.write_tar(T.PASS_TREE, tarp, prefix="host/")
    a = L.dumps(L.audit(L.from_tar(tarp, collected_at="2026-01-01T00:00:00"), L.PROFILES)); b = L.dumps(L.audit(L.from_tar(tarp, collected_at="2026-01-01T00:00:00"), L.PROFILES))
    assert a == b and len(a) > 100000

def test_tarball_directory_and_live_pull_agree_and_sha_is_the_input_hash(tmp_path):
    tarp = str(tmp_path / "b.tar.gz"); T.write_tar(T.PASS_TREE, tarp, prefix="hostbackup/")
    bt = L.from_tar(tarp); bd = mk(T.PASS_TREE)
    assert bt.raw_sha == hashlib.sha256(open(tarp, "rb").read()).hexdigest() and bt.source_kind == "backup"
    strip = lambda recs: [(r["control"], r["profile"], r["verdict"], r["reason"], [(f["file"], f["lines"]) for f in r["facts"]], [(c["file"], c["line"], c["text"]) for c in r["citations"]]) for r in recs]
    assert strip(L.audit(bt, L.PROFILES)) == strip(L.audit(bd, L.PROFILES))
    # a live pull: the framed stream of the same files and command output gives the same facts and verdicts
    stream = io.StringIO()
    for p, v in sorted(T.PASS_TREE.items()):
        if isinstance(v, tuple): stream.write(f"@@MMIT L {v[1]} {p}\n")
        else: stream.write(f"@@MMIT F {len(v.encode())} {p}\n{v}\n")
    stream.write("@@MMIT C 0 getenforce\n\n")
    bl = L.from_live(lambda cmd: (0, stream.getvalue(), ""), collected_at="2026-01-01T00:00:00")
    assert bl.source_kind == "live" and strip(L.audit(bl, L.PROFILES)) == strip(L.audit(bd, L.PROFILES))
    # historical re-audit: an older backup reports its own hash and time
    old = edits(sub(SSHD, "PermitRootLogin no", "PermitRootLogin yes")); op = str(tmp_path / "old.tar.gz"); T.write_tar(old, op)
    bo = L.from_tar(op, collected_at="2026-01-01T00:00:00", artifact_id="cfg_versions:1"); bn = L.from_tar(tarp, collected_at="2026-02-01T00:00:00", artifact_id="cfg_versions:2")
    ro = [r for r in L.audit(bo, ("stig",)) if r["control"] == "sshd_disable_root_login"][0]; rn = [r for r in L.audit(bn, ("stig",)) if r["control"] == "sshd_disable_root_login"][0]
    assert ro["verdict"] == "fail" and rn["verdict"] == "pass" and ro["artifact"]["sha256"] == bo.raw_sha != rn["artifact"]["sha256"] and ro["artifact"]["collected_at"] == "2026-01-01T00:00:00" and ro["artifact"]["id"] == "cfg_versions:1"

def test_live_command_is_one_read_only_line_and_survives_a_real_run():
    from app.compliance import linux_evidence as le
    cmd = L.live_command(); le.assert_read_only(cmd); le.assert_read_only(L.live_command("sudo -n "))
    assert "\n" not in cmd and "@@MMIT" in cmd
    out = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True, timeout=60)
    try: b = L.from_live(lambda c: (0, out.stdout, ""))
    except L.Insufficient: pytest.skip("this machine has none of the Linux config files")
    assert b.entries and all(p.startswith(("/", "cmd:")) for p in b.entries)
    L.audit(b, ("stig",))      # never raises on a real host

def test_redaction_keeps_line_numbers_and_hides_seeded_secrets():
    secrets = ["Zq9SeedPw1", "Zq9SeedTok2"]
    tr = edits({FSTAB: lambda s: s + "//192.0.2.20/x /mnt/x cifs password=Zq9SeedPw1,nodev 0 0\n", PW: lambda s: s + "# token = Zq9SeedTok2\n"})
    b = mk(tr); e = b.resolve(FSTAB); raw_lines = tr[FSTAB].rstrip("\n").split("\n")
    assert len(e.text) == len(raw_lines) and "Zq9SeedPw1" not in "".join(e.text) and "Zq9SeedTok2" not in "".join(b.resolve(PW).text)
    assert b.raw_sha != b.redacted_sha and b.resolve(FSTAB).raw_sha == hashlib.sha256(tr[FSTAB].encode()).hexdigest()
    blob = L.dumps(L.audit(b, L.PROFILES)); assert not [s for s in secrets if s in blob]

def test_no_ai_module_is_imported_and_the_web_app_is_not_loaded():
    code = ("import sys, tempfile; sys.path.insert(0, %r); sys.path.insert(0, %r)\n"
            "import tree as T\nfrom app.compliance import linuxcfg as L\n"
            "d = tempfile.mkdtemp(); T.write_dir(T.PASS_TREE, d); recs = L.audit(L.from_dir(d), L.PROFILES)\n"
            "bad = [m for m in sys.modules if m.split('.')[-1] in ('aieval', 'aiprov') or (m.startswith(('openai', 'anthropic', 'app.main', 'fastapi', 'torch', 'app.p4')) and m not in ('app.p4', 'app.p4.cfgredact'))]\n"   # the shared redactor (app.p4.cfgredact, stdlib + keyvault) is allowed; no other p4 module or router
            "assert not bad, bad\nassert all(r['ai'] == {'enabled': False} for r in recs)\nprint('ok', len(recs))\n") % (ROOT, os.path.join(os.path.dirname(__file__), "fixtures", "linuxcfg"))
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT, timeout=120)
    assert out.returncode == 0 and out.stdout.startswith("ok"), out.stderr[-400:]

def test_fixtures_and_rule_pack_use_documentation_addresses_only():
    ip = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
    files = [os.path.join(ROOT, "tests", "fixtures", "linuxcfg", "tree.py"), os.path.join(ROOT, "tests", "test_linuxcfg.py"), os.path.join(ROOT, "docs", "LINUX-CONFIG-EVIDENCE-B64.md")]
    for dp, _, fns in os.walk(os.path.join(ROOT, "app", "compliance", "linuxcfg")): files += [os.path.join(dp, f) for f in fns if f.endswith((".py", ".json"))]
    bad = []
    for f in files:
        if not os.path.exists(f): continue
        for m in ip.finditer(open(f, encoding="utf-8", errors="ignore").read()):
            a, b_, c, d = (int(x) for x in m.groups())
            if a > 255 or b_ > 255 or c > 255 or d > 255: continue
            if (a, b_, c) in ((192, 0, 2), (198, 51, 100), (203, 0, 113)) or m.group(0) in ("0.0.0.0", "127.0.0.1", "255.255.255.255") or a == 0: continue
            if a in (10, 192, 172) or a == 169: bad.append((os.path.basename(f), m.group(0)))
    assert not bad, bad

# ---- sign-off flow (needs the database)
def test_records_become_e_sign_proposals_and_only_a_person_can_sign():
    from app import db
    from app.compliance import linux_evidence as le
    from app.compliance.linuxcfg import store
    db.init()
    with db.conn() as c: c.executescript(le.SCHEMA)
    aid = db.ex("INSERT INTO assets(name,type) VALUES('fixture-host','server')")
    recs = L.audit(mk(edits(sub(SSHD, "PermitRootLogin no", "PermitRootLogin yes"))), ("stig",), only={"sshd_disable_root_login", "sshd_set_idle_timeout", "audit_rules_cron_execution"}, asset=aid)
    ids = store.store_records(aid, recs)
    rows = {r["rule"]: r for r in db.q("SELECT * FROM linux_evid_results WHERE asset_id=?", (aid,))}
    fail = rows["sshd_disable_root_login"]
    assert fail["verdict"] == "review" and fail["proposed_verdict"] == "fail" and fail["proposed_by"] == "rule:" + L.PACK and fail["reason"].startswith("Proposed FAIL (rule:b64-linux-1, sign to confirm)")
    assert json.loads(fail["ctrl_ids"]) == ["V-257985"] and le.effective(fail) == "review"           # nothing counts until a person signs
    assert rows["audit_rules_cron_execution"]["proposed_verdict"] is None and rows["audit_rules_cron_execution"]["reason"].startswith("Needs review")
    items = db.q("SELECT * FROM linux_evid_items WHERE result_id=?", (fail["id"],)); assert {i["op"] for i in items} == {"config-excerpt", "b64-record"} and all(len(i["sha256"]) == 64 for i in items)
    assert any(recs[0]["artifact"]["sha256"] in i["command"] for i in items)
    for who in ("rule:b64-linux-1", "linux-evidence"):
        with pytest.raises(ValueError): store.signoff(fail["id"], who, "pass", "x")
    with pytest.raises(ValueError): store.signoff(fail["id"], "alice", "pass", "")     # a note is required
    assert store.store_records(aid, recs) == ids                                          # idempotent: same evidence, same rows
    assert store.signoff(fail["id"], "alice", "fail", "confirmed") == "fail"
    again = L.audit(mk(edits(sub(SSHD, "PermitRootLogin no", "PermitRootLogin yes"))), ("stig",), only={"sshd_disable_root_login"}, asset=aid)
    r2 = db.q("SELECT * FROM linux_evid_results WHERE id=?", (store.store_record(aid, again[0]),), one=True); assert r2["signoff_by"] == "alice"      # identical evidence keeps the signature
    changed = L.audit(mk(edits(sub(SSHD, "PermitRootLogin no", "PermitRootLogin prohibit-password"))), ("stig",), only={"sshd_disable_root_login"}, asset=aid)
    r3 = db.q("SELECT * FROM linux_evid_results WHERE id=?", (store.store_record(aid, changed[0]),), one=True); assert r3["signoff_by"] is None and r3["id"] != fail["id"]      # changed evidence goes back to review

def test_command_line_prints_a_summary_and_json(tmp_path, capsys):
    from app.compliance.linuxcfg.__main__ import main
    d = str(tmp_path / "root"); T.write_dir(T.PASS_TREE, d); out = str(tmp_path / "o.json")
    assert main([d, "--profile", "stig,cis_l1", "--json", out]) == 0
    txt = capsys.readouterr().out; assert "DISA STIG RHEL 9: 223 controls" in txt and "sha256" in txt and len(json.load(open(out))) == 223 + 102
    assert main([str(tmp_path / "nothing")]) == 2 and main([d, "--profile", "bogus"]) == 2

if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q", "-x"]))
