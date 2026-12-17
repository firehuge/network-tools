"""Synthetic Linux host configuration for the B-64 Linux parser tests. Documentation addresses only (192.0.2.0/24), no real host, no secrets worth keeping.
PASS_TREE is a dict {absolute path: text | ('link', target)} that passes every control under the DISA STIG, CIS Level 1 and CIS Level 2 profiles."""

SSHD = """# fixture sshd_config
Include /etc/ssh/sshd_config.d/*.conf
Port 22
PermitRootLogin no
PermitEmptyPasswords no
PasswordAuthentication no
PubkeyAuthentication yes
UsePAM yes
StrictModes yes
IgnoreRhosts yes
HostbasedAuthentication no
IgnoreUserKnownHosts yes
X11Forwarding no
X11UseLocalhost yes
DisableForwarding yes
GSSAPIAuthentication no
KerberosAuthentication no
PermitUserEnvironment no
PrintLastLog yes
LogLevel VERBOSE
MaxAuthTries 4
MaxSessions 10
MaxStartups 10:30:60
LoginGraceTime 60
ClientAliveInterval 300
ClientAliveCountMax 1
RekeyLimit 512M 1h
Banner /etc/issue
AllowGroups sshusers
Subsystem sftp /usr/libexec/openssh/sftp-server
"""
SSHD_DROPIN = """# fixture drop-in: crypto policy include
Include /etc/crypto-policies/back-ends/opensshserver.config
"""

SYSCTL_D = """kernel.dmesg_restrict = 1
kernel.kexec_load_disabled = 1
kernel.kptr_restrict = 1
kernel.perf_event_paranoid = 2
kernel.randomize_va_space = 2
kernel.unprivileged_bpf_disabled = 1
kernel.yama.ptrace_scope = 1
kernel.core_pattern = |/bin/false
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
net.core.bpf_jit_harden = 2
user.max_user_namespaces = 0
net.ipv4.ip_forward = 0
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.all.forwarding = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.default.log_martians = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.default.accept_ra = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.default.accept_source_route = 0
"""

_PWQ_AUTH = """auth        required                                     pam_env.so
auth        required                                     pam_faildelay.so delay=2000000
auth        required                                     pam_faillock.so preauth silent
auth        sufficient                                   pam_unix.so
auth        [default=die]                                pam_faillock.so authfail
auth        required                                     pam_deny.so
account     required                                     pam_faillock.so
account     required                                     pam_unix.so
password    requisite                                    pam_pwquality.so local_users_only
password    requisite                                    pam_pwhistory.so remember=24 use_authtok
password    sufficient                                   pam_unix.so sha512 shadow use_authtok rounds=100000
password    required                                     pam_deny.so
session     required                                     pam_limits.so
session     required                                     pam_unix.so
"""
PAM_SU = """auth        sufficient  pam_rootok.so
auth        required    pam_wheel.so use_uid group=sugroup
auth        substack    system-auth
"""
PWQUALITY = """# fixture pwquality.conf
minlen = 15
dcredit = -1
ucredit = -1
lcredit = -1
ocredit = -1
difok = 8
maxrepeat = 3
maxclassrepeat = 4
maxsequence = 3
minclass = 4
dictcheck = 1
retry = 3
enforce_for_root
"""
FAILLOCK = """# fixture faillock.conf
deny = 3
fail_interval = 900
unlock_time = 0
even_deny_root
audit
dir = /var/log/faillock
"""
AUDITD = """log_file = /var/log/audit/audit.log
log_format = ENRICHED
flush = INCREMENTAL_ASYNC
freq = 100
max_log_file = 8
num_logs = 5
max_log_file_action = ROTATE
space_left = 25%
space_left_action = email
action_mail_acct = root
admin_space_left = 5%
admin_space_left_action = single
disk_full_action = halt
disk_error_action = syslog
write_logs = yes
local_events = yes
name_format = hostname
overflow_action = syslog
"""
LOGIN_DEFS = """MAIL_DIR /var/spool/mail
PASS_MAX_DAYS 180
PASS_MIN_DAYS 7
PASS_WARN_AGE 7
UID_MIN 1000
UMASK 077
ENCRYPT_METHOD SHA512
FAIL_DELAY 4
CREATE_HOME yes
"""
FSTAB = """# fixture fstab
/dev/mapper/vg-root   /               xfs   defaults                   0 0
UUID=0000-aaaa        /boot           xfs   defaults,nodev,nosuid      0 0
UUID=0000-bbbb        /boot/efi       vfat  umask=0077,nodev,nosuid,noexec  0 2
/dev/mapper/vg-home   /home           xfs   defaults,nodev,nosuid,noexec    0 0
/dev/mapper/vg-var    /var            xfs   defaults,nodev,nosuid           0 0
/dev/mapper/vg-log    /var/log        xfs   defaults,nodev,nosuid,noexec    0 0
/dev/mapper/vg-audit  /var/log/audit  xfs   defaults,nodev,nosuid,noexec    0 0
/dev/mapper/vg-tmp    /tmp            xfs   defaults,nodev,nosuid,noexec    0 0
/dev/mapper/vg-vtmp   /var/tmp        xfs   defaults,nodev,nosuid,noexec    0 0
tmpfs                 /dev/shm        tmpfs defaults,nodev,nosuid,noexec    0 0
192.0.2.10:/export    /mnt/share      nfs   defaults,nodev,nosuid,noexec    0 0
/dev/sr0              /media/cdrom    iso9660 noauto,nodev,nosuid,noexec    0 0
"""
SELINUX = "SELINUX=enforcing\nSELINUXTYPE=targeted\n"
GRUB = 'GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX="crashkernel=auto rhgb quiet audit=1"\n'
ISSUE = "I've read & consent to terms in IS user agreem't.\n"
OS_RELEASE = 'NAME="Example Linux"\nID="examplelinux"\nVERSION_ID="9.9"\n'
PROFILE_SH = "# fixture profile\numask 077\nTMOUT=600\nreadonly TMOUT\nexport TMOUT\n"
BASHRC = "# fixture bashrc\numask 077\n"
CSHRC = "umask 077\n"

def _audit():
    L = []
    w = lambda p, perm, k: L.append(f"-w {p} -p {perm} -k {k}")
    for p in ("/etc/group", "/etc/gshadow", "/etc/nsswitch.conf", "/etc/security/opasswd", "/etc/pam.conf", "/etc/pam.d/", "/etc/passwd", "/etc/shadow"): w(p, "wa", "identity")
    for p in ("/etc/sudoers", "/etc/sudoers.d/"): w(p, "wa", "scope")
    w("/var/log/faillock", "wa", "logins"); w("/var/log/lastlog", "wa", "logins")
    w("/var/run/utmp", "wa", "session"); w("/var/log/wtmp", "wa", "session"); w("/var/log/btmp", "wa", "session")
    w("/etc/selinux/", "wa", "MAC-policy"); w("/usr/share/selinux/", "wa", "MAC-policy"); w("/etc/localtime", "wa", "time-change")
    for p in ("/etc/issue", "/etc/issue.net", "/etc/hosts", "/etc/hostname", "/etc/sysconfig/network-scripts/", "/etc/NetworkManager/"): w(p, "wa", "system-locale")
    for a in ("b32", "b64"):
        au = "-F auid>=1000 -F auid!=unset"
        for s in ("chmod", "fchmod", "fchmodat", "chown", "fchown", "fchownat", "lchown", "setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr", "fremovexattr"):
            L.append(f"-a always,exit -F arch={a} -S {s} {au} -k perm_mod")
        L.append(f"-a always,exit -F arch={a} -S umount2 {au} -k perm_mod")
        for s in ("rename", "renameat", "rmdir", "unlink", "unlinkat"): L.append(f"-a always,exit -F arch={a} -S {s} {au} -k delete")
        for s in ("creat", "ftruncate", "open", "open_by_handle_at", "openat", "truncate"):
            for e in ("-EACCES", "-EPERM"): L.append(f"-a always,exit -F arch={a} -S {s} -F exit={e} {au} -k access")
        for s in ("init_module", "finit_module", "delete_module", "create_module", "query_module"): L.append(f"-a always,exit -F arch={a} -S {s} -k modules")
        for s in ("adjtimex", "settimeofday", "clock_settime"): L.append(f"-a always,exit -F arch={a} -S {s} -k time-change")
        L.append(f"-a always,exit -F arch={a} -S sethostname -S setdomainname -k system-locale")
        L.append(f"-a always,exit -F arch={a} -S mount {au} -k export")
        L.append(f"-a always,exit -F arch={a} -S execve -C uid!=euid -F euid=0 -k setuid")
        L.append(f"-a always,exit -F arch={a} -S execve -C gid!=egid -F egid=0 -k setgid")
        L.append(f"-a always,exit -F arch={a} -S execve -C euid!=uid -F auid!=unset -k user_emulation")
    L.append("-a always,exit -F arch=b32 -S umount -F auid>=1000 -F auid!=unset -k perm_mod")
    for p in ("/usr/bin/chacl", "/usr/bin/chcon", "/usr/sbin/semanage", "/usr/bin/setfacl", "/usr/sbin/setfiles", "/usr/sbin/setsebool", "/usr/bin/chage", "/usr/bin/chsh", "/usr/bin/crontab",
              "/usr/bin/gpasswd", "/usr/bin/kmod", "/usr/bin/mount", "/usr/bin/newgrp", "/usr/sbin/pam_timestamp_check", "/usr/bin/passwd", "/usr/sbin/postdrop", "/usr/sbin/postqueue",
              "/usr/bin/ssh-agent", "/usr/libexec/openssh/ssh-keysign", "/usr/bin/su", "/usr/bin/sudo", "/usr/bin/sudoedit", "/usr/bin/umount", "/usr/sbin/unix_chkpwd", "/usr/sbin/unix_update",
              "/usr/sbin/useradd", "/usr/sbin/userhelper", "/usr/sbin/usermod"):
        L.append(f"-a always,exit -F path={p} -F perm=x -F auid>=1000 -F auid!=unset -k privileged")
    return L

def build():
    t = {}
    f = lambda p, s: t.__setitem__(p, s)
    f("/etc/ssh/sshd_config", SSHD); f("/etc/ssh/sshd_config.d/50-redhat.conf", SSHD_DROPIN)
    f("/etc/crypto-policies/back-ends/opensshserver.config", ("link", "/usr/share/crypto-policies/FIPS/opensshserver.txt"))
    for n in ("openssh", "openssl", "gnutls", "libssh", "bind", "java", "krb5", "libreswan", "nss"):
        if n == "nss": f("/etc/crypto-policies/back-ends/nss.config", "# generated nss policy\n")
        else: f(f"/etc/crypto-policies/back-ends/{n}.config", ("link", f"/usr/share/crypto-policies/FIPS/{n}.txt"))
    f("/etc/crypto-policies/config", "# fixture\nFIPS\n"); f("/etc/crypto-policies/state/current", "FIPS\n")
    f("/etc/sysctl.d/99-hardening.conf", SYSCTL_D); f("/etc/sysctl.conf", "# fixture sysctl.conf (empty on purpose)\n")
    f("/etc/pam.d/system-auth", _PWQ_AUTH); f("/etc/pam.d/password-auth", _PWQ_AUTH); f("/etc/pam.d/su", PAM_SU)
    f("/etc/security/pwquality.conf", PWQUALITY); f("/etc/security/faillock.conf", FAILLOCK); f("/etc/security/pwhistory.conf", "enforce_for_root\n")
    f("/etc/security/limits.conf", "# fixture\n* hard maxlogins 10\n"); f("/etc/authselect/authselect.conf", "sssd\nwith-faillock\n")
    f("/etc/libuser.conf", "[defaults]\ncrypt_style = sha512\n")
    f("/etc/systemd/coredump.conf", "[Coredump]\nStorage=none\nProcessSizeMax=0\n")
    f("/etc/audit/auditd.conf", AUDITD)
    f("/etc/audit/rules.d/10-fixture.rules", "-D\n-b 8192\n" + "\n".join(_audit()) + "\n")
    f("/etc/audit/rules.d/99-finalize.rules", "-f 2\n-e 2\n")
    f("/etc/login.defs", LOGIN_DEFS); f("/etc/fstab", FSTAB); f("/etc/selinux/config", SELINUX)
    f("/etc/default/grub", GRUB); f("/etc/issue", ISSUE); f("/etc/issue.net", ISSUE); f("/etc/motd", "Welcome.\n"); f("/etc/os-release", OS_RELEASE)
    f("/etc/profile", PROFILE_SH); f("/etc/bashrc", BASHRC); f("/etc/csh.cshrc", CSHRC)
    for u in ("auditd", "chronyd", "crond", "firewalld", "rsyslog", "sshd", "fapolicyd", "usbguard"):
        f(f"/etc/systemd/system/multi-user.target.wants/{u}.service", ("link", f"/usr/lib/systemd/system/{u}.service"))
    f("/etc/systemd/system/sockets.target.wants/pcscd.socket", ("link", "/usr/lib/systemd/system/pcscd.socket"))
    f("/usr/lib/systemd/system/sysinit.target.wants/systemd-journald.service", ("link", "../systemd-journald.service"))
    f("/etc/systemd/system/debug-shell.service", ("link", "/dev/null"))
    f("/etc/systemd/system/kdump.service", ("link", "/dev/null"))
    return t

PASS_TREE = build()

def write_dir(tree, root):
    """Write a tree to a directory (links as symlinks) - used by the tests to create the directory form."""
    import os
    for p, v in tree.items():
        full = os.path.join(root, p.lstrip("/")); os.makedirs(os.path.dirname(full), exist_ok=True)
        if isinstance(v, tuple): os.symlink(v[1], full)
        else: open(full, "w", encoding="utf-8").write(v)

def write_tar(tree, path, prefix="", mode="w:gz"):
    import tarfile, io
    with tarfile.open(path, mode) as tf:
        for p in sorted(tree):
            v = tree[p]; ti = tarfile.TarInfo(prefix + p.lstrip("/")); ti.mtime = 0
            if isinstance(v, tuple): ti.type = tarfile.SYMTYPE; ti.linkname = v[1]; tf.addfile(ti)
            else: b = v.encode(); ti.size = len(b); tf.addfile(ti, io.BytesIO(b))
