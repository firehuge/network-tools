"""Per-finding Linux remediation (LS-03).

oscap generates ONE playbook / script for every failed rule of a scan. This module splits that output per rule (Ansible tasks by their rule tag, bash by the BEGIN/END fix markers),
keeps the SSG risk marks (disruption, complexity, reboot, strategy), classifies each rule as ok / confirm / excluded / blocked, and builds a playbook or script for ONLY the selected findings.
Nothing here touches a host: it generates text and files. The existing change -> approval -> (Settings: Ansible live) path is the only way a fix runs, and it is gated here by admin + explicit confirm.

  blocked   no automated fix exists (SSG has none, or MMIT's curated fix is intentionally absent): cannot be exported as a fix or queued
  excluded  FIPS / crypto-policy changes: never generated into a fix by default; needs an admin AND the explicit "crypto" confirmation
  confirm   SSG marks it disruptive (medium/high) or reboot-needed, or it can lock the operator out (ssh, firewall, PAM, boot): needs the "disruptive" confirmation
  ok        low disruption, no reboot, not lock-out prone: still only runs after change approval
Evidence-plan findings (linux-evidence) get curated fixes where a safe one exists (security updates, firewalld default deny)."""
from __future__ import annotations
import os, re, json
from ..db import q, ex, now, DATA_DIR

SCHEMA = """
CREATE TABLE IF NOT EXISTS linux_fixes(id INTEGER PRIMARY KEY, asset_id INTEGER, job_id INTEGER, rule TEXT, origin TEXT, gate TEXT, disruption TEXT, complexity TEXT, reboot TEXT, strategy TEXT,
  notes TEXT, ansible TEXT, bash TEXT, playbook_path TEXT, vars_text TEXT, ts TEXT, UNIQUE(asset_id, rule));
"""
FIX_DIR = os.path.join(DATA_DIR, "scans", "linux-fixes")
CRYPTO_RX = re.compile(r"(^|_)enable_fips|fips_mode|sysctl_crypto_fips|crypto_polic", re.I)
CRYPTO_BODY = re.compile(r"update-crypto-policies|fips-mode-setup|fips=1|var_system_crypto_policy")
LOCKOUT_RX = re.compile(r"^(sshd_|firewalld|.*_pam_|accounts_passwords_pam|authselect|.*faillock|no_empty_passwords|disable_host_auth|selinux_state|grub2_|disable_ctrlaltdel|require_singleuser)")
TAG_RX = {"disruption": re.compile(r"^(low|medium|high|unknown)_disruption$"), "complexity": re.compile(r"^(low|medium|high|unknown)_complexity$"),
          "strategy": re.compile(r"^(\w+)_strategy$"), "severity": re.compile(r"^(low|medium|high|unknown)_severity$")}

# ---------------- splitting oscap output ----------------
def _task_blocks(text):
    """(header_lines, vars_lines, [task block text]) of an oscap-generated Ansible playbook."""
    lines = text.splitlines(); ti = next((i for i, l in enumerate(lines) if l.rstrip() == "  tasks:"), None)
    if ti is None: return [], [], []
    vi = next((i for i, l in enumerate(lines[:ti]) if l.rstrip() == "  vars:"), ti)
    blocks, cur = [], None
    for l in lines[ti + 1:]:
        if l.startswith("    - name:"): cur = [l]; blocks.append(cur)
        elif cur is not None: cur.append(l)
    return lines[:vi], lines[vi + 1:ti], ["\n".join(b).rstrip() + "\n" for b in blocks]

def block_tags(block):
    tags, on = [], False
    for l in block.splitlines():
        if l == "      tags:": on = True
        elif on and l.startswith("      - "): tags.append(l[8:].strip())
        elif on and not l.startswith("      "): on = False
    return tags

def split_ansible(text, rules):
    """{rule: {"tasks": text, "tags": set, "vars": [var lines]}} for the rule short names in rules. A task tagged with several rules is kept for each of them."""
    _, vlines, blocks = _task_blocks(text); rules = set(rules); out = {}
    vars_ = []   # [(name, [lines])]
    for l in vlines:
        m = re.match(r"^    ([\w.-]+):", l)
        if m: vars_.append((m.group(1), [l]))
        elif vars_ and l.strip(): vars_[-1][1].append(l)
    for b in blocks:
        tags = block_tags(b)
        for r in rules.intersection(tags):
            d = out.setdefault(r, {"tasks": "", "tags": set(), "vars": []}); d["tasks"] += b + "\n"; d["tags"].update(tags)
    for r, d in out.items():
        d["vars"] = [ln for n, ls in vars_ if re.search(r"\b" + re.escape(n) + r"\b", d["tasks"]) for ln in ls]
    return out

def split_bash(text):
    """{rule short name: fix section text} from an oscap bash remediation script."""
    out = {}
    for m in re.finditer(r"^# BEGIN fix \(\d+ / \d+\) for 'xccdf_org\.ssgproject\.content_rule_(\w+)'\n(.*?)^\) # END fix for '[^']*'\n?", text, re.S | re.M):
        out[m.group(1)] = f"# --- {m.group(1)} ---\n" + m.group(2).strip("\n") + "\n)\n"
    return out

# ---------------- risk classification ----------------
def classify(rule, tags, ansible, bash):
    meta = {k: next((m.group(1) for t in tags for m in [rx.match(t)] if m), "unknown") for k, rx in TAG_RX.items()}
    meta["reboot"] = "yes" if "reboot_required" in tags else "no" if "no_reboot_needed" in tags else "unknown"
    body = (ansible or "") + (bash or ""); notes = []
    if not (ansible or bash): return dict(meta, gate="blocked", notes=["No automated fix exists for this rule - remediate by hand or record a disposition."])
    if CRYPTO_RX.search(rule) or CRYPTO_BODY.search(body):
        return dict(meta, gate="excluded", notes=["Changes FIPS mode or the system crypto policy. MMIT never includes these in a fix by default: an administrator must tick 'include crypto/FIPS changes', and FIPS needs a reboot and can break SSH clients, TLS peers and Kerberos with weaker algorithms."])
    gate = "ok"
    if meta["disruption"] in ("medium", "high"): gate = "confirm"; notes.append(f"SSG marks this fix as {meta['disruption']} disruption (it can interrupt services or change behaviour users rely on).")
    if meta["reboot"] == "yes": gate = "confirm"; notes.append("SSG says a reboot is needed for the fix to take effect.")
    if LOCKOUT_RX.match(rule): gate = "confirm"; notes.append("Can lock operators out (SSH, firewall, PAM/authentication or boot settings): keep console access and a rollback ready.")
    if meta["complexity"] in ("medium", "high"): notes.append(f"{meta['complexity']} complexity: review the tasks before approving.")
    if meta["strategy"] in ("restrict", "disable", "unknown") and not notes: notes.append(f"Strategy: {meta['strategy']}.")
    return dict(meta, gate=gate, notes=notes)

# ---------------- curated fixes for the evidence-plan findings ----------------
def _task(rule, text): return text.rstrip("\n") + f"\n      tags:\n      - {rule}\n"
CURATED = {
 "security_patches_up_to_date": dict(disruption="medium", complexity="low", reboot="unknown", strategy="update", gate="confirm", notes=[
     "Installs every pending SECURITY update (dnf). Service restarts are likely and a new kernel/glibc needs a reboot to take effect - schedule a maintenance window and take a snapshot first.",
     "MMIT does not reboot the host; use the existing Schedule patch change if you need the reboot handled."],
   ansible=_task("security_patches_up_to_date", """    - name: Install pending security updates
      ansible.builtin.dnf:
        name: '*'
        security: true
        state: latest
      when: ansible_facts['pkg_mgr'] in ['dnf', 'dnf5', 'yum']"""),
   bash="# --- security_patches_up_to_date ---\n(\ndnf -y upgrade --security\n)\n"),
 "configured_firewalld_default_deny": dict(disruption="high", complexity="medium", reboot="no", strategy="restrict", gate="confirm", notes=[
     "Sets the default zone target to DROP. Anything not explicitly allowed in that zone stops working, including ICMP and any service opened only at runtime.",
     "The fix first re-adds the ssh service to the zone (port 22 only). If sshd listens on another port, or you reach the host through another zone, you can lock yourself out - verify the zone config with the preview and keep console access."],
   ansible=_task("configured_firewalld_default_deny", """    - name: Read the default firewalld zone
      ansible.builtin.command: firewall-cmd --get-default-zone
      register: mmit_fw_zone
      changed_when: false
      check_mode: false
    - name: Keep SSH reachable in the default zone
      ansible.builtin.command: firewall-cmd --permanent --zone={{ mmit_fw_zone.stdout }} --add-service=ssh
      changed_when: false
    - name: Make the default zone deny by default
      ansible.builtin.command: firewall-cmd --permanent --zone={{ mmit_fw_zone.stdout }} --set-target=DROP
      changed_when: true
    - name: Reload firewalld
      ansible.builtin.command: firewall-cmd --reload
      changed_when: true"""),
   bash="# --- configured_firewalld_default_deny ---\n(\nZ=$(firewall-cmd --get-default-zone)\nfirewall-cmd --permanent --zone=\"$Z\" --add-service=ssh\nfirewall-cmd --permanent --zone=\"$Z\" --set-target=DROP\nfirewall-cmd --reload\n)\n"),
}
for _r, _c in CURATED.items(): assert _r in _c["ansible"]

# ---------------- storage ----------------
def _wrap(rules_text, vars_lines, title, source_note):
    head = ["---", f"# {title}", f"# {source_note}", "# Generated by MMIT from OpenSCAP results. Review first; preview with: ansible-playbook --check --diff", "- hosts: all", "  become: true"]
    if vars_lines: head += ["  vars:"] + vars_lines
    return "\n".join(head) + "\n  tasks:\n" + rules_text

def save_fix(asset_id, job_id, rule, origin, ansible_tasks, bash, tags, vars_lines, meta=None):
    """Store one rule's fix and (when there are Ansible tasks) write its own playbook file. Returns the playbook path or None."""
    meta = meta or classify(rule, tags, ansible_tasks, bash); path = None
    if ansible_tasks:
        d = os.path.join(FIX_DIR, str(asset_id)); os.makedirs(d, exist_ok=True); path = os.path.join(d, f"{rule}.yml")
        open(path, "w").write(_wrap(ansible_tasks, vars_lines, f"Remediation for rule {rule}", f"Origin: {origin}; scan job #{job_id}"))
    ex("""INSERT INTO linux_fixes(asset_id,job_id,rule,origin,gate,disruption,complexity,reboot,strategy,notes,ansible,bash,playbook_path,vars_text,ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
          ON CONFLICT(asset_id,rule) DO UPDATE SET job_id=excluded.job_id, origin=excluded.origin, gate=excluded.gate, disruption=excluded.disruption, complexity=excluded.complexity, reboot=excluded.reboot,
          strategy=excluded.strategy, notes=excluded.notes, ansible=excluded.ansible, bash=excluded.bash, playbook_path=excluded.playbook_path, vars_text=excluded.vars_text, ts=excluded.ts""",
       (asset_id, job_id, rule, origin, meta["gate"], meta["disruption"], meta["complexity"], meta["reboot"], meta["strategy"], json.dumps(meta["notes"]), ansible_tasks or "", bash or "", path, "\n".join(vars_lines), now()))
    return path

def store_scan(asset_id, job_id, failed, ansible_text, bash_text):
    """failed: iterable of rule short names that failed in this scan. Returns {rule: playbook path or None}."""
    failed = list(failed); an = split_ansible(ansible_text or "", failed); ba = split_bash(bash_text or ""); out = {}
    for r in failed: out[r] = save_fix(asset_id, job_id, r, "ssg", an.get(r, {}).get("tasks", ""), ba.get(r, ""), an.get(r, {}).get("tags", set()), an.get(r, {}).get("vars", []))
    return out

def store_curated(asset_id, job_id, rule):
    """Curated fix for an evidence-plan finding, or a 'blocked' record. Returns the playbook path or None."""
    c = CURATED.get(rule)
    if not c: save_fix(asset_id, job_id, rule, "linux-evidence", "", "", [], [], dict(gate="blocked", disruption="unknown", complexity="unknown", reboot="unknown", strategy="unknown",
        notes=["MMIT has no safe automated fix for this evidence-plan rule (it needs a human decision: key passphrases, PATH edits, audit volume sizing, trust anchors, crypto policy)."])); return None
    return save_fix(asset_id, job_id, rule, "linux-evidence", c["ansible"], c["bash"], [rule], [], {k: c[k] for k in ("gate", "disruption", "complexity", "reboot", "strategy", "notes")})

def fix_for(asset_id, rule):
    r = q("SELECT * FROM linux_fixes WHERE asset_id=? AND rule=?", (asset_id, rule), one=True)
    if r: r["notes"] = json.loads(r["notes"] or "[]")
    return r

TAGS_RX = re.compile(r"^[ \t]+tags:\n(?:[ \t]+- .*\n?)+", re.M)
NO_FIX = "No automated fix is available for this rule in the SCAP Security Guide content - remediate it by hand, or record a disposition."

def fix_text(fx, ptitle="", limit=3500):
    """LS-09: readable fix for a finding from the stored per-rule fix: the SSG Ansible tasks (tags stripped; the shell script when there are none),
    with the profile's resolved variable values and the SSG risk notes. None when the rule has no automated fix (callers use NO_FIX + the rule description)."""
    if not fx: return None
    body = TAGS_RX.sub("", (fx.get("ansible") or "").strip() + "\n").strip(); kind = "Ansible tasks"
    if not body: body = (fx.get("bash") or "").strip(); kind = "shell script"
    if not body: return None
    vs = (fx.get("vars_text") or "").strip(); notes = fx.get("notes") or []
    parts = [f"Automated fix from the SCAP Security Guide ({kind}" + (f", values resolved for profile '{ptitle}'" if ptitle else "") + "). Review it first: MMIT applies nothing without an administrator's explicit confirmation.",
             f"Risk: disruption {fx.get('disruption') or 'unknown'}, complexity {fx.get('complexity') or 'unknown'}, reboot {fx.get('reboot') or 'unknown'}." + (" " + " ".join(notes) if notes else "")]
    if vs: parts.append("Variables:\n" + vs)
    parts.append(body)
    t = "\n\n".join(parts)
    return t if len(t) <= limit else t[:limit].rstrip() + "\n... (shortened - the full fix is on the finding's fix page)"

def fix_for_finding(f):
    return fix_for(f["asset_id"], f["ref"]) if f.get("source") in ("oscap", "linux-evidence") else None

# ---------------- gating + export ----------------
def check_gate(fix, is_admin, confirm):
    """(ok, message). confirm: set of strings from the form ('disruptive', 'crypto')."""
    if not fix or fix["gate"] == "blocked": return False, "no automated fix is available for this rule"
    if fix["gate"] == "excluded":
        if not is_admin: return False, "FIPS / crypto-policy fixes need an administrator"
        if "crypto" not in confirm: return False, "this fix changes FIPS / the crypto policy: tick 'include crypto/FIPS changes' to confirm"
    if fix["gate"] in ("confirm", "excluded") and "disruptive" not in confirm: return False, "this fix is disruptive or can lock you out: tick the disruption confirmation"
    return True, ""

def build_export(fixes, kind, who, asset_name="selected host", skipped=None):
    """Playbook (kind='ansible') or script (kind='bash') for exactly the given fix rows. Returns (filename, text)."""
    rules = [f["rule"] for f in fixes]; warn = []
    for f in fixes:
        for n in f["notes"]: warn.append(f"# [{f['rule']}] {n}")
    if skipped: warn.append("# SKIPPED (no automated fix, handle by hand): " + ", ".join(skipped))
    stamp = now().replace(" ", "_").replace(":", "")
    if kind == "bash":
        body = "".join(f["bash"] + "\n" for f in fixes)
        head = ["#!/usr/bin/env bash", "# MMIT remediation script for ONLY these rules: " + ", ".join(rules), f"# Prepared by {who} for {asset_name}. NOT applied by MMIT.",
                "# Read every section first. Run as root on the target, ideally in a maintenance window with console access:  sudo bash this-script.sh", *warn, "set -u", ""]
        return f"mmit-fix-{stamp}.sh", "\n".join(head) + "\n" + body
    vs, seen = [], set()
    for f in fixes:
        for ln in (f["vars_text"] or "").splitlines():
            m = re.match(r"^    ([\w.-]+):", ln)
            if m and m.group(1) in seen: continue
            if m: seen.add(m.group(1))
            vs.append(ln)
    tasks = "".join(f["ansible"] + "\n" for f in fixes if f["ansible"])
    t = _wrap(tasks, vs, "MMIT remediation for ONLY these rules: " + ", ".join(rules), f"Prepared by {who} for {asset_name}. NOT applied by MMIT.")
    return f"mmit-fix-{stamp}.yml", t.replace("- hosts: all", "\n".join(warn) + ("\n" if warn else "") + "- hosts: all", 1)

def selected_playbook_path(asset_id, fixes, who):
    """Write the combined playbook for an approved change (under the scans dir so the runner will accept it)."""
    d = os.path.join(FIX_DIR, str(asset_id), "sets"); os.makedirs(d, exist_ok=True)
    fn, text = build_export(fixes, "ansible", who); p = os.path.join(d, fn); open(p, "w").write(text); return p
