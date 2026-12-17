"""Linux evidence plans (LS-02): read-only collection for the OpenSCAP rules that come back "notchecked".

Mirrors app/compliance/collect.py (vendor plan -> allowlisted read-only ops -> redacted raw output -> never auto-Compliant by guesswork) for Rocky/RHEL-family
hosts over the scan's existing SSH path (scanner.host_exec, vault credential, sudo when the credential has it).

Buckets:  auto    deterministic pass / fail / not-applicable computed from the collected output
          ai      deterministic when an approved baseline is configured; otherwise "needs review" with the evidence attached. An optional,
                  offline-first AI second opinion (local or customer-chosen chat-completions URL, off by default) is shown beside the evidence
                  and is never final: a person signs off
          manual  everything that can be collected is collected, then the item waits for a human attestation
Every command is a constant (nothing from the host or the user is ever interpolated) and must pass assert_read_only().
Raw output is stored as files (SHA-256 + timestamp per artifact, one manifest hash per rule) and the failing rules get it attached to their finding."""
from __future__ import annotations
import os, re, json, hashlib, datetime as dt
from .redact import redact_config
from ..db import q, ex, now, DATA_DIR

SCHEMA = """
CREATE TABLE IF NOT EXISTS linux_evid_results(id INTEGER PRIMARY KEY, asset_id INTEGER, job_id INTEGER, rule TEXT, plan_id TEXT, bucket TEXT, verdict TEXT, reason TEXT,
  ai_verdict TEXT, ai_reason TEXT, ai_model TEXT, ctrl_ids TEXT, fw_id INTEGER, title TEXT, severity TEXT, manifest_sha TEXT,
  signoff_by TEXT, signoff_ts TEXT, signoff_verdict TEXT, signoff_note TEXT, ts TEXT);
CREATE INDEX IF NOT EXISTS ix_lev_asset ON linux_evid_results(asset_id, rule);
CREATE TABLE IF NOT EXISTS linux_evid_items(id INTEGER PRIMARY KEY, result_id INTEGER, op TEXT, command TEXT, rc INTEGER, path TEXT, sha256 TEXT, size INTEGER, ts TEXT);
CREATE INDEX IF NOT EXISTS ix_levi_res ON linux_evid_items(result_id);
"""
EVID_ROOT = os.path.join(DATA_DIR, "evidence-linux")
VERDICTS = ("pass", "fail", "na", "review", "attest")   # review = needs a person; attest = manual rule, collected, awaiting attestation
STATUS = {"pass": "NotAFinding", "fail": "Open", "na": "Not_Applicable"}
SETTINGS = ("linux_ai_enabled", "linux_ai_endpoint", "linux_ai_model", "linux_approved_ports", "linux_temp_account_rx")
_BAD = re.compile(r"(^|[\s;|&(])(rm|mv|cp|dd|tee|touch|mkdir|chmod|chown|useradd|usermod|userdel|passwd|kill|reboot|shutdown|mount|umount|crontab|truncate|ln)\s|"
                  r"\b(systemctl\s+(start|stop|restart|enable|disable|mask|reload|daemon-reload)|(dnf|yum|rpm)\s+(-\w+\s+)*(install|remove|erase|update|upgrade|downgrade|-i|-U|-e)\b|(apt-get|apt)\s+(?!-s\b|--simulate)(-\w+\s+)*(install|remove|purge|upgrade|dist-upgrade|autoremove)\b|"
                  r"sed\s+-\w*i|firewall-cmd\s+.*--(add|remove|reload|set|runtime-to|complete|panic|change)|update-crypto-policies\s+--set|audit2allow|auditctl\s+-[aAdDeR])")
_REDIR = re.compile(r"(?<![=<-])>(?!=)>?\s*([^\s&|;)]*)")

def assert_read_only(cmd: str):
    if _BAD.search(cmd): raise ValueError(f"not read-only: {cmd[:80]}")
    for t in _REDIR.findall(cmd):
        if t not in ("/dev/null", "") and not re.fullmatch(r"&\d", t): raise ValueError(f"redirect to {t} is not read-only")
    if "\n" in cmd or "$(rm" in cmd: raise ValueError("multi-line commands are not allowed")

# ---------------- evaluators: (outputs {op: (rc, text)}, ctx) -> (verdict, reason) ----------------
def _txt(o, op): return (o.get(op) or (255, ""))[1]
def _missing(t): return bool(re.search(r"command not found|not found|No such file or directory|Unknown command", t[:300])) and len(t.strip()) < 400

def _ev_crypto(o, c):
    t = _txt(o, "check")
    if _missing(t): return "review", "update-crypto-policies is not available on this host"
    over = [l.split()[-1] for l in _txt(o, "backends").splitlines() if l.startswith("-") and l.split()[-1] != "nss.config"]
    if "matches the generated policy" not in t: return "fail", "update-crypto-policies --check: " + (t.strip().splitlines() or ["no output"])[-1][:200]
    if over: return "fail", "back-end files are regular files, not links to the policy: " + ", ".join(over)
    return "pass", "configured policy matches the generated policy and every back-end is a link into /usr/share/crypto-policies (nss.config is a file by design)"

def _ev_sshkeys(o, c):
    t = _txt(o, "keys")
    if "__SCANNED" not in t: return "review", "key scan did not complete (no shell output / insufficient privilege)"
    rows = [l.rsplit(" ", 1) for l in t.splitlines() if l.strip().endswith(("NO_PASSPHRASE", "PROTECTED_OR_UNREADABLE"))]
    bad = [p for p, s in rows if s == "NO_PASSPHRASE"]
    if bad: return "fail", f"{len(bad)} private key(s) load with an empty passphrase: " + ", ".join(bad)
    return "pass", f"{len(rows)} private key file(s) checked, none loads without a passphrase" if rows else "no user private keys (id_*) found under /root/.ssh or /home/*/.ssh"

def _ev_patches(o, c):
    t = _txt(o, "pending"); tool = (re.search(r"__TOOL=(\w+)", t) or [0, "none"])[1]
    if tool == "none": return "review", "neither dnf nor apt-get is available to list security updates"
    n = len([l for l in t.splitlines() if re.match(r"^[A-Z]{4}-\d{4}[:-]\d+\s", l)]) if tool == "dnf" else len([l for l in t.splitlines() if l.startswith("Inst")])
    if n == 0 and re.search(r"error|failed|cannot|could not", t, re.I): return "review", "package manager reported errors while listing security updates (repository unreachable?)"
    return ("pass", "no pending security updates") if n == 0 else ("fail", f"{n} pending security update(s) ({tool})")

def _ev_temp(o, c):
    t = _txt(o, "accounts"); accts = []; cur = None
    for l in t.splitlines():
        if l.startswith("== "): cur = {"user": l[3:].split("|")[0], "gecos": l[3:].split("|", 1)[-1], "exp": ""}; accts.append(cur)
        elif cur and "Account expires" in l: cur["exp"] = l.split(":", 1)[1].strip()
    if not accts: return "pass", "no local interactive accounts (UID 1000-59999) to expire"
    rx = (c.get("temp_rx") or "").strip()
    if rx:
        try: pat = re.compile(rx, re.I)
        except re.error: return "review", "approved temporary-account pattern is not a valid regex"
        tmp = [a for a in accts if pat.search(a["user"]) or pat.search(a["gecos"])]
        if any(not a["exp"] for a in tmp): return "review", "chage output unreadable for: " + ", ".join(a["user"] for a in tmp if not a["exp"])
        bad = [a["user"] for a in tmp if a["exp"].lower() == "never"]
        if bad: return "fail", "temporary account(s) without an expiration date: " + ", ".join(bad)
        return "pass", f"{len(tmp)} temporary account(s) (pattern '{rx}') all expire; {len(accts) - len(tmp)} other account(s)"
    return "review", f"{len(accts)} account(s) found, no temporary-account pattern configured: " + "; ".join(f"{a['user']} expires {a['exp'] or '?'}" for a in accts[:20])

def _ev_homepaths(o, c):
    if "__SCANNED" not in _txt(o, "paths"): return "review", "start-up file scan did not complete (no shell output / insufficient privilege)"
    bad, n = [], 0
    for l in _txt(o, "paths").splitlines():
        m = re.match(r"^([^:]+):\s*(?:export\s+)?PATH=(.*)$", l)
        if not m: continue
        n += 1; v = re.sub(r"\s+#.*$", "", m.group(2)).strip().strip("\"'"); ents = v.split(":")
        for e in ents:
            if e == "" or e in (".", "..") or e.startswith(("./", "../")) or re.match(r"^\$\{?PWD\b", e) or not e.startswith(("/", "$", "~")): bad.append(f"{m.group(1)}: '{e}'"); break
    if bad: return "fail", "PATH references the working directory or a relative path: " + "; ".join(bad[:8])
    return "pass", f"{n} PATH assignment(s) in shell start-up files, none with an empty, '.', or relative entry"

def _kv(t): return dict((m[0], m[1].strip()) for m in re.findall(r"^(\w+)=(.*)$", t, re.M))
def _ev_fwdeny(o, c):
    t = _txt(o, "state"); k = _kv(t)
    if _missing(t) and "state" not in k or "not found" in k.get("state", ""): return "review", "firewalld is not installed / firewall-cmd not available"
    if k.get("state") != "running": return "fail", f"firewalld is not running ({k.get('state', 'unknown')[:60]})"
    z, tg = k.get("zone", ""), k.get("target", "")
    if tg in ("DROP", "REJECT", "%%REJECT%%") or z == "drop": return "pass", f"default zone '{z}' has target {tg or 'DROP'} (deny by default)"
    return "fail", f"default zone '{z}' has target '{tg}' - not an explicit deny-all (DROP/REJECT); services are allowed by exception only if the target is DROP/REJECT"

def _ev_fwports(o, c):
    t = _txt(o, "zones"); k = _kv(t)
    if k.get("state") != "running": return "review", f"firewalld not running ({k.get('state', 'unknown')[:40]}) - nothing to compare"
    allow = {x.strip().lower() for x in re.split(r"[,\s]+", c.get("approved_ports") or "") if x.strip()}
    items = sorted({x for l in t.splitlines() if l.startswith(("ports=", "services=")) for x in l.split("=", 1)[1].split()})
    if not allow: return "review", "no approved ports/services baseline configured; opened: " + (", ".join(items) or "none")
    extra = [x for x in items if x.lower() not in allow]
    return ("fail", "opened but not in the approved baseline: " + ", ".join(extra)) if extra else ("pass", f"{len(items)} opened port/service(s), all in the approved baseline")

def _ev_libreswan(o, c):
    t = _txt(o, "tunnels")
    if not t.strip(): return "review", "no output from the host"
    if "is not installed" in t or _missing(t.splitlines()[0] if t else ""): return "na", "libreswan is not installed"
    names = sorted({m for m in re.findall(r"^\s*conn\s+(\S+)", t, re.M) if m != "%default"})
    if not names: return "pass", "libreswan installed, no tunnel (conn) definitions"
    reg = c.get("ipsec_names")
    if reg is None: return "review", "tunnels configured (" + ", ".join(names) + ") but MMIT has no IPsec registry to compare them with"
    extra = [n for n in names if n.lower() not in reg]
    return ("fail", "tunnel(s) not in the MMIT IPsec registry: " + ", ".join(extra)) if extra else ("pass", f"{len(names)} tunnel(s), all registered in MMIT")

def _ev_sssd(o, c):
    t = _txt(o, "conf")
    if not t.strip(): return "review", "no output from the host"
    if "is not installed" in t or _missing(t.splitlines()[0] if t else ""): return "na", "sssd is not installed"
    cfg = {}
    for m in re.findall(r"^[^:\n]+:\s*(\w+)\s*=\s*(.*)$", t, re.M): cfg.setdefault(m[0], []).append(m[1].strip())
    prov = {p.lower() for k in ("id_provider", "auth_provider") for p in cfg.get(k, [])}
    if not cfg.get("id_provider"): return "pass", "sssd installed, no identity domain configured"
    if "ldap" in prov:
        rq = (cfg.get("ldap_tls_reqcert") or ["demand"])[0].lower()
        if rq in ("never", "allow", "try"): return "fail", f"ldap_tls_reqcert = {rq} disables server certificate validation"
        if not (cfg.get("ldap_tls_cacert") or cfg.get("ldap_tls_cacertdir")): return "fail", "LDAP domain without ldap_tls_cacert / ldap_tls_cacertdir (no trust anchor configured)"
        return "pass", "LDAP domain with a configured CA (" + ", ".join(cfg.get("ldap_tls_cacert") or cfg.get("ldap_tls_cacertdir")) + f") and ldap_tls_reqcert = {rq}"
    return "review", "identity provider(s) " + ", ".join(sorted(prov)) + " rely on system trust / Kerberos; confirm the CA chain"

def _ev_audit(o, c):
    cfg = {m[0]: m[1].strip() for m in re.findall(r"^\s*(\w+)\s*=\s*(\S+)", _txt(o, "config"), re.M)}; t = _txt(o, "volume"); k = _kv(t)
    if not cfg: return "review", "/etc/audit/auditd.conf not readable"
    cap = int(cfg.get("max_log_file", "8") or 8) * int(cfg.get("num_logs", "5") or 5) * 1048576
    if k.get("remote", "").strip(): return "pass", "audit records are forwarded off-host (" + k["remote"].strip() + ")"
    m = re.search(r"^\S+\s+\d+\s+\d+\s+(\d+)\s+\d+%\s+(\S+)$", t, re.M); avail = int(m.group(1)) * 1024 if m else None
    files = [(l.split()[-3:]) for l in t.splitlines() if re.match(r"^/\S+\s+\d+\s+\d+\s+\d+$", l)]; now_ = int(k.get("now", "0") or 0)
    starts = [int(b) if int(b) > 0 else int(mt) for s, mt, b in files]
    if not files or not now_ or not starts or now_ - min(starts) < 3600 or avail is None: return "review", "not enough audit-log history to estimate a week of records (need >= 1 h)"
    daily = sum(int(s) for s, _, _ in files) / ((now_ - min(starts)) / 86400.0)
    need = 7 * daily; mb = lambda x: f"{x / 1048576:.1f} MB"
    why = f"retention {mb(cap)} ({cfg.get('num_logs', '5')} x {cfg.get('max_log_file', '8')} MB), ~{mb(daily)}/day => week ~{mb(need)}, free on the audit volume {mb(avail)}"
    if cap < need or avail < cap: return "fail", why + " - the volume or rotation limit cannot hold one week of records"
    return "pass", why

def _ev_luks(o, c):
    t = _txt(o, "mounts"); mnt = [l.split() for l in t.splitlines() if l.startswith("mount ")]; k = _kv(t)
    if not mnt: return "review", "no persistent block-device mounts could be read"
    plain = [m[1] for m in mnt if "crypt" not in m[4]]
    if not plain: return "attest", f"all {len(mnt)} persistent mount(s) sit on dm-crypt/LUKS ({k.get('luks_devices', '?')} LUKS device(s)): recommend attesting Compliant"
    return "attest", "not encrypted at the OS layer: " + ", ".join(plain[:10]) + " - if encryption is applied by the hypervisor / SAN / array, attach that evidence and attest; otherwise record Open"

PLANS = {
 "crypto_policy_not_overridden": dict(id="LNX-CRYPTO", bucket="auto", title="System crypto policy is not overridden", ev=_ev_crypto, ops=[
   ("check", "@S@update-crypto-policies --show 2>&1; @S@update-crypto-policies --check 2>&1 | head -5"),
   ("backends", "ls -l /etc/crypto-policies/back-ends/ 2>&1 | awk '{print $1,$9,$10,$11}'")]),
 "ssh_keys_passphrase_protected": dict(id="LNX-SSHKEY", bucket="auto", title="SSH private keys are passphrase protected", ev=_ev_sshkeys, ops=[
   ("keys", "@S@sh -c 'find /root/.ssh /home/*/.ssh -maxdepth 1 -type f -name \"id_*\" ! -name \"*.pub\" 2>/dev/null | while read k; do if ssh-keygen -y -P \"\" -f \"$k\" >/dev/null 2>&1; then echo \"$k NO_PASSPHRASE\"; else echo \"$k PROTECTED_OR_UNREADABLE\"; fi; done'; echo __SCANNED")]),
 "security_patches_up_to_date": dict(id="LNX-PATCH", bucket="auto", title="Security patches are current", ev=_ev_patches, ops=[
   ("pending", "if command -v dnf >/dev/null 2>&1; then dnf -q updateinfo list security 2>&1; echo __TOOL=dnf; elif command -v apt-get >/dev/null 2>&1; then apt-get -s upgrade 2>&1 | grep -i '^Inst.*security'; echo __TOOL=apt; else echo __TOOL=none; fi")]),
 "accounts_user_home_paths_only": dict(id="LNX-PATHS", bucket="auto", title="PATH in start-up files has no working-directory entries", ev=_ev_homepaths, ops=[
   ("paths", "@S@sh -c 'for f in /etc/profile /etc/profile.d/*.sh /etc/bashrc /root/.bash_profile /root/.bashrc /home/*/.bash_profile /home/*/.bashrc /home/*/.profile; do [ -f \"$f\" ] && grep -H -E \"^[[:space:]]*(export[[:space:]]+)?PATH=\" \"$f\"; done; true'; echo __SCANNED")]),
 "configured_firewalld_default_deny": dict(id="LNX-FWDENY", bucket="auto", title="firewalld default zone denies by default", ev=_ev_fwdeny, ops=[
   ("state", "echo \"state=$(@S@firewall-cmd --state 2>&1)\"; Z=$(@S@firewall-cmd --get-default-zone 2>&1); echo \"zone=$Z\"; echo \"target=$(@S@firewall-cmd --permanent --zone=$Z --get-target 2>&1)\"")]),
 "libreswan_approved_tunnels": dict(id="LNX-IPSEC", bucket="auto", title="libreswan tunnels are approved ones", ev=_ev_libreswan, ops=[
   ("tunnels", "rpm -q libreswan 2>&1; echo \"active=$(systemctl is-active ipsec 2>&1)\"; @S@sh -c \"grep -rh -E '^[[:space:]]*conn[[:space:]]' /etc/ipsec.conf /etc/ipsec.d 2>/dev/null; true\"")]),
 "sssd_has_trust_anchor": dict(id="LNX-SSSD", bucket="auto", title="sssd LDAP has a trust anchor", ev=_ev_sssd, ops=[
   ("conf", "rpm -q sssd 2>&1; echo \"active=$(systemctl is-active sssd 2>&1)\"; @S@sh -c \"grep -H -E '^[[:space:]]*(ldap_tls_cacert|ldap_tls_cacertdir|ldap_tls_reqcert|ldap_uri|id_provider|auth_provider)[[:space:]]*=' /etc/sssd/sssd.conf /etc/sssd/conf.d/*.conf 2>/dev/null; true\"")]),
 "auditd_audispd_configure_sufficiently_large_partition": dict(id="LNX-AUDITVOL", bucket="auto", title="Audit log volume holds a week of records", ev=_ev_audit, ops=[
   ("config", "@S@grep -E '^[[:space:]]*(log_file|max_log_file|num_logs|max_log_file_action|space_left|admin_space_left)[[:space:]]*=' /etc/audit/auditd.conf 2>&1"),
   ("volume", "D=$(@S@awk -F= '/^[[:space:]]*log_file/{gsub(/[[:space:]]/,\"\",$2);print $2}' /etc/audit/auditd.conf 2>/dev/null); [ -n \"$D\" ] || D=/var/log/audit/audit.log; echo \"logfile=$D\"; df -Pk \"$(dirname \"$D\")\" | tail -1; echo \"now=$(date +%s)\"; @S@sh -c 'stat -c \"%n %s %Y %W\" \"$0\"*' \"$D\"; echo \"remote=$(@S@ls /etc/audit/plugins.d/au-remote.conf /etc/audit/plugins.d/audisp-remote.conf 2>/dev/null | while read f; do @S@grep -l -E '^[[:space:]]*active[[:space:]]*=[[:space:]]*yes' \"$f\"; done | tr '\\n' ' ')\"")]),
 "account_temp_expire_date": dict(id="LNX-TEMPACCT", bucket="ai", title="Temporary accounts have an expiration date", ev=_ev_temp, ops=[
   ("accounts", "awk -F: '$3>=1000 && $3<60000 && $1!=\"nobody\"{print $1\"|\"$5}' /etc/passwd | while IFS='|' read u g; do echo \"== $u|$g\"; @S@chage -l \"$u\" 2>&1 | grep -E 'Account expires'; done")]),
 "configure_firewalld_ports": dict(id="LNX-FWPORTS", bucket="ai", title="firewalld opens only approved ports/services", ev=_ev_fwports, ops=[
   ("zones", "echo \"state=$(@S@firewall-cmd --state 2>&1)\"; for z in $(@S@firewall-cmd --get-active-zones 2>/dev/null | grep -v '^[[:space:]]' | awk '{print $1}'); do echo \"zone=$z\"; echo \"ports=$(@S@firewall-cmd --zone=$z --list-ports 2>&1)\"; echo \"services=$(@S@firewall-cmd --zone=$z --list-services 2>&1)\"; done")]),
 "encrypt_partitions": dict(id="LNX-LUKS", bucket="manual", title="Persistent partitions are encrypted", ev=_ev_luks, ops=[
   ("mounts", "echo \"luks_devices=$(@S@blkid -t TYPE=crypto_LUKS -o device 2>/dev/null | wc -l)\"; findmnt -rno SOURCE,TARGET,FSTYPE 2>/dev/null | while read s t f; do case \"$s\" in /dev/*) ;; *) continue;; esac; case \"$t\" in /boot|/boot/*) continue;; esac; s=$(echo \"$s\" | cut -d'[' -f1); echo \"mount $t $s $f chain=$(lsblk -srno TYPE \"$s\" 2>/dev/null | tr '\\n' ',')\"; done"),
   ("luks", "@S@blkid -t TYPE=crypto_LUKS 2>&1; lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINT 2>&1")]),
}

# ---------------- LS-04: Linux FIPS posture (runs on every Linux compliance scan, not only for notchecked rules) ----------------
FIPS_RULE = "fips_mode_enabled"
FIPS_SSG_RULES = ("sysctl_crypto_fips_enabled", "enable_fips_mode", "etc_system_fips_exists", "system_booted_in_fips_mode")   # FIPS-mode rules; configure_crypto_policy (policy FIPS) is a different control
FIPS_PLAN = dict(id="LNX-FIPS", bucket="auto", title="FIPS mode enabled on the Linux host", ops=[
  ("kernel", "echo \"fips_enabled=$(cat /proc/sys/crypto/fips_enabled 2>&1)\"; echo \"cmdline=$(cat /proc/cmdline 2>&1)\"; echo \"kernel=$(uname -r 2>&1)\"; echo \"system_fips=$(cat /etc/system-fips 2>&1)\""),
  ("policy", "update-crypto-policies --show 2>&1; echo \"fips_mode_setup=$(command -v fips-mode-setup >/dev/null 2>&1 && echo present || echo absent)\"; if command -v fips-mode-setup >/dev/null 2>&1; then fips-mode-setup --check 2>&1 | head -5; fi; echo __SCANNED"),
  ("openssl", "openssl version 2>&1; openssl list -providers 2>&1 | head -20")])
for _op, _c in FIPS_PLAN["ops"]: assert_read_only(_c)

def _ev_fips(o, c):
    k = _txt(o, "kernel"); p = _txt(o, "policy"); v = _kv(k)
    fe = v.get("fips_enabled", "").strip(); cmd = v.get("cmdline", ""); pol = next((l.strip() for l in p.splitlines() if l.strip() and not l.startswith(("fips_mode_setup=", "__"))), "")
    boot = "fips=1" in cmd.split(); setup = (re.search(r"^fips_mode_setup=(\w+)", p, re.M) or [0, "?"])[1]
    extra = f"crypto policy {pol or 'unknown'}, kernel cmdline {'has' if boot else 'has no'} fips=1, fips-mode-setup {setup}"
    if fe not in ("0", "1"): return "review", "/proc/sys/crypto/fips_enabled could not be read (" + (fe or "no output")[:80] + "); " + extra
    if fe == "1":
        warn = "" if boot else "; note: the kernel reports FIPS on but the boot command line has no fips=1"
        if pol and not pol.upper().startswith("FIPS"): warn += f"; note: crypto policy is {pol}, not FIPS"
        return "pass", "FIPS mode is ON: /proc/sys/crypto/fips_enabled = 1; " + extra + warn
    return "fail", "FIPS mode is OFF: /proc/sys/crypto/fips_enabled = 0 (authoritative kernel flag); " + extra + ". MMIT never enables FIPS: it needs an approved change and a reboot."
BUCKET_LABEL = {"auto": "Automated", "ai": "Needs a person to review (sign-off)", "b64": "Deterministic from config (proposed; human e-sign)", "manual": "Manual (attestation)"}
for _r, _p in PLANS.items():
    for _op, _c in _p["ops"]: assert_read_only(_c.replace("@S@", "sudo -n "))

def inventory():
    return [dict(rule=r, id=p["id"], title=p["title"], bucket=p["bucket"], ops=[o for o, _ in p["ops"]]) for r, p in sorted(PLANS.items())]

# ---------------- settings / context ----------------
def get_settings():
    return {k: (q("SELECT v FROM settings WHERE k=?", (k,), one=True) or {}).get("v") or "" for k in SETTINGS}

def _ctx():
    s = get_settings(); names = None
    try: names = {r["name"].lower() for r in q("SELECT name FROM ipsec_tunnels")}
    except Exception: pass
    return dict(approved_ports=s["linux_approved_ports"], temp_rx=s["linux_temp_account_rx"], ipsec_names=names)

# ---------------- optional AI second opinion ----------------
AI_POST = None   # test hook: callable(url, body) -> assistant text
AI_GATE = None   # set by app/p4/aieval.py: callable(plan_id, (fw_id, rule, ctrl_ids)) -> reason to skip, or None (ai_disabled, egress policy)
ITEM_HOOKS = []  # set by app/p4/evidence.py: callable(item_id, result_id, asset_id, op, command) after each artifact is stored (custody chain)

def ai_enabled():
    s = get_settings(); return s["linux_ai_enabled"] == "1" and s["linux_ai_endpoint"].startswith(("http://", "https://"))

def ai_assess(plan, title, reason, outs, post=None, ctrl=None):
    """Ask the configured chat-completions endpoint for a proposed verdict. Returns (verdict, reasoning, model) or None. Never raises, never final."""
    s = get_settings(); post = post or AI_POST
    if not ai_enabled(): return None
    if AI_GATE and AI_GATE(plan.get("id"), ctrl): return None
    ev = "\n".join(f"### {op}\n{txt[:3000]}" for op, (rc, txt) in outs.items())[:7000]
    msg = ("You are assisting a security compliance reviewer. Using ONLY the evidence below (already redacted), decide whether the control is met. "
           'Reply with JSON only: {"verdict":"pass|fail|unsure","reasoning":"<=80 words"}.\nControl: ' + title + "\nAutomated note: " + reason + "\n\n" + ev)
    body = {"model": s["linux_ai_model"] or "default", "temperature": 0, "messages": [{"role": "user", "content": msg}]}
    try:
        if post: txt = post(s["linux_ai_endpoint"], body)
        else:
            import urllib.request
            rq = urllib.request.Request(s["linux_ai_endpoint"], json.dumps(body).encode(), {"Content-Type": "application/json"})
            txt = json.loads(urllib.request.urlopen(rq, timeout=60).read())["choices"][0]["message"]["content"]
        m = re.search(r"\{.*\}", txt, re.S); j = json.loads(m.group(0)); v = str(j.get("verdict", "unsure")).lower()
        return (v if v in ("pass", "fail", "unsure") else "unsure"), redact_config(str(j.get("reasoning", "")))[:600], body["model"]
    except Exception as e:
        return "unsure", f"AI endpoint unavailable ({type(e).__name__}); evidence left for manual review", body["model"]

# ---------------- collection ----------------
def build(cmd, cred): return cmd.replace("@S@", "sudo -n " if cred and cred.get("sudo") else "")

def collect_rule(rule, runner, cred=None):
    """Run every op of one rule. runner(cmd) -> (rc, stdout, stderr). Returns {op: (rc, redacted text, command)}."""
    outs = {}
    for op, raw in (FIPS_PLAN if rule == FIPS_RULE else PLANS[rule])["ops"]:
        cmd = build(raw, cred)
        try:
            assert_read_only(cmd); rc, out, err = runner(cmd)
            txt = (out or "") + (("\n[stderr]\n" + err) if (err or "").strip() else "")
        except Exception as e: rc, txt = 255, f"collection error: {type(e).__name__}: {str(e)[:120]}"
        outs[op] = (rc, redact_config(txt), cmd)
    return outs

def _sha(b): return hashlib.sha256(b).hexdigest()

def manifest(outs):
    """The manifest hash save_items would store for these outputs (so callers can skip a result whose evidence did not change)."""
    return _sha("\n".join(f"{op}:{_sha(txt.encode())}" for op, (rc, txt, cmd) in outs.items()).encode())

def store_result(asset_id, job_id, rule, plan_id, bucket, verdict, reason, outs, meta, ai=None, domain="linux", proposal=None):
    """Insert one result row with its artifacts (files + SHA-256 + manifest) and carry a sign-off forward when the evidence is identical.
    outs: {op: (rc, text, command)}. Shared by the Linux plans and the network proofs (domain='network')."""
    rid = ex("INSERT INTO linux_evid_results(asset_id,job_id,rule,plan_id,bucket,verdict,reason,ai_verdict,ai_reason,ai_model,ctrl_ids,fw_id,title,severity,ts,domain) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
             (asset_id, job_id, rule, plan_id, bucket, verdict, reason, *(ai or (None, None, None)), json.dumps(meta.get("ctrl_ids") or []), meta.get("fw_id"), meta.get("title") or plan_id, meta.get("severity") or "Medium", now(), domain))
    man = save_items(rid, asset_id, job_id, rule, outs); ex("UPDATE linux_evid_results SET manifest_sha=? WHERE id=?", (man, rid))
    if bucket == "b64": ex("UPDATE linux_evid_results SET proposed_verdict=?, proposed_by=? WHERE id=?", (proposal, "rule:b64", rid))   # B-64: pre-filled, a person e-signs
    prev = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule=? AND id<? AND signoff_by IS NOT NULL AND manifest_sha=? ORDER BY id DESC LIMIT 1", (asset_id, rule, rid, man), one=True)
    if prev and prev.get("signoff_expires") is not None:   # identical evidence keeps the e-signature reference and the original expiry
        ex("UPDATE linux_evid_results SET signoff_esign_id=?, signoff_expires=?, signoff_state=? WHERE id=?", (prev.get("signoff_esign_id"), prev.get("signoff_expires"), prev.get("signoff_state"), rid))
    if prev: ex("UPDATE linux_evid_results SET signoff_by=?,signoff_ts=?,signoff_verdict=?,signoff_note=? WHERE id=?", (prev["signoff_by"], prev["signoff_ts"], prev["signoff_verdict"], "carried forward (identical evidence): " + (prev["signoff_note"] or ""), rid))
    return rid

def save_items(result_id, asset_id, job_id, rule, outs):
    d = os.path.join(EVID_ROOT, str(asset_id), f"job{job_id or 0}-{result_id}", rule); os.makedirs(d, exist_ok=True); shas = []
    for op, (rc, txt, cmd) in outs.items():
        b = txt.encode(); p = os.path.join(d, re.sub(r"[^\w.-]", "_", op) + ".txt"); open(p, "wb").write(b); shas.append(f"{op}:{_sha(b)}")
        iid = ex("INSERT INTO linux_evid_items(result_id,op,command,rc,path,sha256,size,ts) VALUES(?,?,?,?,?,?,?,?)", (result_id, op, cmd, rc, p, _sha(b), len(b), now()))
        for h in ITEM_HOOKS: h(iid, result_id, asset_id, op, cmd)
    return _sha("\n".join(shas).encode())

_DENIED = re.compile(r"sudo: (a password is required|a terminal is required|.*is not allowed)|Permission denied|Operation not permitted|you must be root", re.I)

def priv_ok(runner, cred):
    """True when privileged reads will work: running as root, or the credential's sudo works without a password."""
    try: rc, out, err = runner("id -u; " + build("@S@true 2>&1 && echo PRIV_OK", cred))
    except Exception: return False
    return (out or "").lstrip().startswith("0\n") or "PRIV_OK" in (out or "")

def run_rule(asset_id, job_id, rule, runner, cred, meta, ctx=None, post=None, priv=True):
    """Collect + evaluate + store one rule; returns the result row id. meta: title, severity, ctrl_ids, fw_id."""
    plan = FIPS_PLAN if rule == FIPS_RULE else PLANS[rule]; ctx = ctx or _ctx(); outs = collect_rule(rule, runner, cred)
    root = any("@S@" in c for _, c in plan["ops"]); err = [o for o, v in outs.items() if v[0] == 255 or _DENIED.search(v[1])]
    if root and not priv: verdict, reason = "review", "collected without root privilege (set sudo on the scan credential): evidence is incomplete, not a pass"
    elif err: verdict, reason = "review", "collection failed or was denied for: " + ", ".join(err)
    else:
        try: verdict, reason = (plan["ev"] if rule != FIPS_RULE else _ev_fips)({o: (v[0], v[1]) for o, v in outs.items()}, ctx)
        except Exception as e: verdict, reason = "review", f"evaluation error: {type(e).__name__}"
    ai = None
    if verdict == "review" and plan["bucket"] == "ai" and not (root and not priv) and not err: ai = ai_assess(plan, meta.get("title") or plan["title"], reason, {o: (v[0], v[1]) for o, v in outs.items()}, post, ctrl=(meta.get("fw_id"), rule, meta.get("ctrl_ids") or []))
    return store_result(asset_id, job_id, rule, plan["id"], plan["bucket"], verdict, reason, outs, meta, ai)

def effective(r):
    """The verdict that counts: a person's sign-off wins; otherwise the deterministic verdict (pass/fail/na), else review/attest."""
    return r.get("signoff_verdict") or r["verdict"]

def reset_scanner_status(asset_id):
    """B-64 owns some STIG rows (mappings.B64_OWNED_STIG). While the newest B-64 result for such a row is unsigned, a status that an earlier
    scanner run (source config-audit) left there goes back to Not_Reviewed. A person's manual status, and a signed B-64 verdict, are left alone."""
    from .mappings import B64_OWNED_STIG
    owned = {c for cs in B64_OWNED_STIG.values() for c in cs}
    n = 0
    for cid in sorted(owned):
        last = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule=? AND domain='network' ORDER BY id DESC LIMIT 1", (asset_id, cid), one=True)
        if not last or last["bucket"] != "b64" or last["signoff_by"] or effective(last) not in ("review", "attest"): continue
        for x in q("SELECT k.control_pk, k.status, k.source, k.who FROM checklist k JOIN fw_controls c ON c.id=k.control_pk JOIN frameworks f ON f.id=c.framework_id WHERE k.asset_id=? AND c.ctrl_id=? AND f.kind='stig'", (asset_id, cid)):
            if x["source"] == "auto" and x["who"] == "config-audit" and x["status"] != "Not_Reviewed":
                from .. import content
                content.set_status(asset_id, x["control_pk"], "Not_Reviewed", "network-evidence", "auto", details=f"NEEDS REVIEW - config evidence proposal for {cid} is not signed yet"); n += 1
    return n

def apply_result(rid, who="linux-evidence"):
    """Push the effective verdict into the checklist (SSG framework row + DISA STIG rows) and findings. Needs-review rows stay Not_Reviewed."""
    from .. import content, scanner, remed
    r = q("SELECT * FROM linux_evid_results WHERE id=?", (rid,), one=True)
    if not r: return None
    dom = r.get("domain") or "linux"; src = {"network": "network-evidence", "windows": "windows-evidence"}.get(dom, "linux-evidence"); label = {"network": "Network evidence", "windows": "Windows evidence"}.get(dom, "Linux evidence")
    v = effective(r); st = STATUS.get(v, "Not_Reviewed"); manual = bool(r["signoff_by"]); ids = json.loads(r["ctrl_ids"] or "[]"); who = r["signoff_by"] or who
    d = f"{label} {r['plan_id']} ({'signed off by ' + r['signoff_by'] if manual else v}): {(r['signoff_note'] or r['reason'] or '')[:300]} [manifest {str(r['manifest_sha'])[:12]}]"
    if v in ("review", "attest"): d = f"NEEDS {'ATTESTATION' if v == 'attest' else 'REVIEW'} - evidence attached ({r['plan_id']}): {r['reason'][:300]}"
    pk = (q("SELECT id FROM fw_controls WHERE framework_id=? AND ctrl_id=?", (r["fw_id"], r["rule"]), one=True) or {}).get("id") if r["fw_id"] else None
    if pk and not (v in ("review", "attest") and (q("SELECT status FROM checklist WHERE asset_id=? AND control_pk=?", (r["asset_id"], pk), one=True) or {}).get("status") not in (None, "Not_Reviewed")):
        content.set_status(r["asset_id"], pk, st, who, "manual" if manual else "auto", details=d)
    if ids and not (v in ("review", "attest")): content.auto_fill(r["asset_id"], [dict(ctrl_id=s, vuln_id=s, status=st, details=d, fw_kind="stig") for s in ids], who)
    if r["rule"] == FIPS_RULE and v in ("pass", "fail"): map_fips(r, st, d)
    f = q("SELECT id,status FROM findings WHERE fkey=?", (f"{r['asset_id']}|compliance|{src}|{r['rule']}|",), one=True)
    if v == "fail":
        from . import linux_remediation
        fips = r["rule"] == FIPS_RULE
        fid = scanner.upsert_finding(r["asset_id"], "compliance", src, r["rule"], (f"FIPS mode is not enabled on this Linux host (FIPS-01): {r['reason'][:300]}" if fips else f"{r['title']} [{r['plan_id']}]"), "High" if fips else r["severity"], r["job_id"] or 0,
                                     solution=("Enable FIPS mode only through an approved change (fips=1 on the kernel command line / fips-mode-setup --enable) with a reboot and a rollback plan; MMIT does not enable FIPS. Evidence attached." if fips else "See the collected evidence; remediate per the matching SSG/STIG rule."),
                                     evidence=r["reason"][:1000],
                                     remed=(None if dom != "linux" else linux_remediation.store_curated(r["asset_id"], r["job_id"] or 0, r["rule"])))
        note = f"{src} manifest {str(r['manifest_sha'])[:16]}"
        if not q("SELECT 1 FROM finding_evidence WHERE finding_id=? AND note=?", (fid, note), one=True):
            blob = "\n".join(f"### {i['op']}  (rc={i['rc']}, {i['ts']}, sha256={i['sha256']})\n$ {i['command']}\n" + open(i["path"], errors="replace").read() for i in q("SELECT * FROM linux_evid_items WHERE result_id=?", (rid,)))
            remed.add_evidence(fid, f"{r['rule']}-evidence.txt", blob.encode(), note, src)
    elif f and v in ("pass", "na") and f["status"] in ("Open", "Pending Verification"):
        ex("UPDATE findings SET status='Fixed', fixed_ts=?, status_note=? WHERE id=?", (now(), f"linux evidence: {v} ({'sign-off ' + r['signoff_by'] if manual else 're-check'})", f["id"]))
    return v

def signoff(rid, who, verdict, note):
    if verdict not in ("pass", "fail", "na"): raise ValueError("verdict must be pass, fail or na")
    if not (note or "").strip(): raise ValueError("a sign-off note is required")
    ex("UPDATE linux_evid_results SET signoff_by=?,signoff_ts=?,signoff_verdict=?,signoff_note=? WHERE id=?", (who, now(), verdict, note.strip()[:1000], rid)); return apply_result(rid)

# ---------------- scan integration ----------------
def sce_state(runner):
    """'present' / 'missing' / 'unknown' for the OpenSCAP SCE engine plugin (rules that need it come back notchecked without it)."""
    try: rc, out, err = runner("oscap --version 2>&1")
    except Exception: return "unknown"
    o = (out or "") + (err or "")
    return "present" if "SCE Version" in o else "missing" if "OpenSCAP" in o or "oscap" in o.lower() and "Capabilities" in o else "unknown"

def run_scan(job, a, cred, notchecked, runner, fw_id=None, ctrl_map=None):
    """notchecked: {rule_short: (title, severity, [stig ids])}. Collects every rule that has a plan; returns {verdict: count}."""
    ex_ = {}; rules = [r for r in sorted(notchecked) if r in PLANS]; ctx = _ctx(); priv = priv_ok(runner, cred) if rules else True
    if not priv and rules: job.log("  WARNING Linux evidence: no root/sudo on the scan credential - privileged evidence cannot be read, those rules are left as 'needs review'")
    for r in rules:
        t, sev, ids = notchecked[r]
        try:
            rid = run_rule(a["id"], job.id, r, runner, cred, dict(title=t, severity=sev, ctrl_ids=ids, fw_id=fw_id), ctx, priv=priv); v = apply_result(rid)
        except Exception as e: job.log(f"  linux evidence {r}: {type(e).__name__}: {str(e)[:120]}"); continue
        ex_[v] = ex_.get(v, 0) + 1; job.log(f"  evidence {PLANS[r]['id']} {r}: {effective(q('SELECT * FROM linux_evid_results WHERE id=?', (rid,), one=True))}")
    skipped = [r for r in notchecked if r not in PLANS]
    if skipped: job.log(f"  {len(skipped)} notchecked rule(s) have no Linux evidence plan: {', '.join(sorted(skipped)[:6])}{'...' if len(skipped) > 6 else ''}")
    return ex_

def mirror_result(asset_id, job_id, rule, fw_id):
    """A rule that is notchecked in several scanned profiles is collected once; copy the decided verdict into the other profiles' SSG checklist rows (LS-06)."""
    from .. import content
    r = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule=? AND job_id=? ORDER BY id DESC LIMIT 1", (asset_id, rule, job_id), one=True)
    if not r or not fw_id: return False
    v = effective(r); pk = (q("SELECT id FROM fw_controls WHERE framework_id=? AND ctrl_id=?", (fw_id, rule), one=True) or {}).get("id")
    if v not in STATUS or not pk: return False
    content.set_status(asset_id, pk, STATUS[v], r["signoff_by"] or "linux-evidence", "manual" if r["signoff_by"] else "auto", details=f"Linux evidence {r['plan_id']} ({v}) mirrored from another scanned profile [manifest {str(r['manifest_sha'])[:12]}]")
    return True

def map_fips(r, st, d):
    """FIPS-01 plus the FIPS-mode STIG rows (by rule name and by the rule's DISA V-ID) and NIST SC-13 rows, in the frameworks assigned to the asset."""
    from .. import content
    ids = json.loads(r["ctrl_ids"] or "[]")
    res = [dict(ctrl_id="FIPS-01", status=st, details=d)] + [dict(ctrl_id=x, status=st, details=d) for x in FIPS_SSG_RULES] + [dict(ctrl_id=s, vuln_id=s, status=st, details=d, fw_kind="stig") for s in ids]
    n = content.auto_fill(r["asset_id"], res, "linux-evidence")
    fws = [x["framework_id"] for x in q("SELECT x.framework_id FROM asset_frameworks x JOIN frameworks f ON f.id=x.framework_id WHERE x.asset_id=? AND f.kind='nist'", (r["asset_id"],))]
    for fw in fws:
        for c in q("SELECT id FROM fw_controls WHERE framework_id=? AND ctrl_id IN ('SC-13','sc-13')", (fw,)): content.set_status(r["asset_id"], c["id"], st, "linux-evidence", "auto", details=d); n += 1
    return n

def fips_ids(rules):
    """DISA V-IDs / STIG ids of the FIPS-mode SSG rules, from the datastream's rule metadata."""
    out = set()
    for rid, inf in (rules or {}).items():
        if rid.split("_rule_")[-1] in ("sysctl_crypto_fips_enabled", "enable_fips_mode"): out.update(inf.get("stig") or []); out.update(inf.get("stig_v") or [])
    return sorted(out)

def run_fips(job, a, cred, runner, fw_id=None, rules=None):
    """Collect + evaluate the FIPS posture of one Linux host. Returns (verdict, reason)."""
    try:
        rid = run_rule(a["id"], job.id, FIPS_RULE, runner, cred, dict(title=FIPS_PLAN["title"], severity="High", ctrl_ids=fips_ids(rules), fw_id=None))
        v = apply_result(rid); row = q("SELECT * FROM linux_evid_results WHERE id=?", (rid,), one=True)
    except Exception as e: job.log(f"  linux FIPS check failed: {type(e).__name__}: {str(e)[:120]}"); return "review", "FIPS check error"
    job.log(f"  FIPS posture {FIPS_PLAN['id']}: {effective(row)} - {row['reason'][:160]}")
    return effective(row), row["reason"]
