"""Background worker: runs Ansible jobs for APPROVED changes, cert auto-renew, finance renewal alerts."""
import os, json, shutil, subprocess, tempfile, threading, time, logging, datetime as dt
from .db import q, ex, now, DATA_DIR
from . import alerts
log = logging.getLogger("runner")
QUEUE = os.path.join(DATA_DIR, "ansible_queue")
PLAYBOOK_DIR = os.path.join(os.path.dirname(__file__), "..", "ansible", "playbooks")

def queue_job(change_id, playbook, job):
    os.makedirs(QUEUE, exist_ok=True)
    job = dict(job, playbook=playbook, change_id=change_id, ts=now())
    path = os.path.join(QUEUE, f"job_chg{change_id}_{int(time.time()*1000)}.json"); json.dump(job, open(path, "w"), indent=2)
    return ex("INSERT INTO ansible_jobs(change_id,job_path,playbook,status,ts) VALUES(?,?,?,?,?)", (change_id, path, playbook, "Queued", now()))

def ansible_bin():
    s = alerts.get_settings()
    return s.get("ansible_path") or shutil.which("ansible-playbook")

def queue_preview(change_id, playbook, job):
    """Check-mode (--check --diff) preview that may run BEFORE approval; never changes the target."""
    jid = queue_job(change_id, playbook, job); ex("UPDATE ansible_jobs SET status='Preview queued' WHERE id=?", (jid,)); return jid

def run_job(jid):
    j = q("SELECT * FROM ansible_jobs WHERE id=?", (jid,), one=True)
    preview = j["status"] == "Preview queued"
    chg = q("SELECT status FROM changes WHERE id=?", (j["change_id"],), one=True)
    if not preview and (not chg or chg["status"] not in ("Approved", "Scheduled", "Implemented")):
        return "Waiting for approval"
    live = alerts.get_settings().get("ansible_live") == "on" and not preview
    exe = ansible_bin()
    if not exe or not os.path.exists(exe):
        ex("UPDATE ansible_jobs SET status=?, output=?, finished=?, check_mode=? WHERE id=?",
           ("Ansible not installed", "ansible-playbook was not found on this server. Install it (sudo apt install ansible) or set Settings → Ansible path. Nothing was pushed.", now(), int(not live), jid))
        return "Ansible not installed"
    job = json.load(open(j["job_path"]))
    pbn = j["playbook"] if j["playbook"].endswith(".yml") else j["playbook"] + ".yml"
    scan_dir = os.path.realpath(os.path.join(DATA_DIR, "scans"))
    pb = os.path.realpath(pbn) if os.path.isabs(pbn) and os.path.realpath(pbn).startswith(scan_dir + os.sep) else os.path.join(PLAYBOOK_DIR, os.path.basename(pbn))
    host = job.get("ip") or job.get("host") or "localhost"
    with tempfile.TemporaryDirectory() as td:
        hv = [f"ansible_network_os={job['network_os']}"] if job.get("network_os") else []
        envx = {}
        if job.get("cred_id"):   # Credential Vault: user + key/password go to files/env, never argv or job JSON
            from .scanner import cred_get
            c = cred_get(int(job["cred_id"]))
            if c:
                hv.append(f"ansible_user={c['username']}")
                if c["kind"] == "ssh_key":
                    kf = os.path.join(td, "k"); open(kf, "w").write(c["secret"].strip() + "\n"); os.chmod(kf, 0o600); hv.append(f"ansible_ssh_private_key_file={kf}")
                elif c["kind"] == "winrm":
                    hv += ["ansible_connection=winrm", "ansible_winrm_transport=ntlm", "ansible_port=5986", "ansible_winrm_server_cert_validation=ignore"]; envx["MMIT_PW"] = c["secret"]
                else: envx["MMIT_PW"] = c["secret"]
                if envx.get("MMIT_PW"):
                    pv = os.path.join(td, "pw.yml"); open(pv, "w").write('ansible_password: "{{ lookup(\'env\', \'MMIT_PW\') }}"\nansible_become_password: "{{ lookup(\'env\', \'MMIT_PW\') }}"\n'); os.chmod(pv, 0o600)
        if host in ("localhost", "127.0.0.1"): hv.append("ansible_connection=local")
        inv = os.path.join(td, "inv.ini"); open(inv, "w").write(f"[targets]\n{host} {' '.join(hv)}\n")
        ev = os.path.join(td, "vars.json"); json.dump(job, open(ev, "w"))
        cmd = [exe, "-i", inv, pb, "-e", "@" + ev] + (["-e", "@" + os.path.join(td, "pw.yml")] if envx.get("MMIT_PW") else []) + ([] if live else ["--check", "--diff"])
        ex("UPDATE ansible_jobs SET status='Running', check_mode=? WHERE id=?", (int(not live), jid))
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=1800, env=dict(os.environ, ANSIBLE_HOST_KEY_CHECKING="False", **envx))
            out, st = (p.stdout + p.stderr)[-20000:], ("OK" if p.returncode == 0 else "Failed")
        except Exception as e: out, st = f"{type(e).__name__}: {e}", "Failed"
    out = "$ " + " ".join(cmd) + "\n" + out
    ex("UPDATE ansible_jobs SET status=?, output=?, finished=? WHERE id=?", (("Preview " if preview else "") + st + (" (dry-run --check)" if not live else ""), out, now(), jid))
    if not preview and live and st == "OK":
        from . import remed; remed.maybe_complete_change(j["change_id"])
    alerts.fire("ANSIBLE", "info" if st == "OK" else "warning", f"Ansible job #{jid} for change #{j['change_id']}: {st}{' (dry-run)' if not live else ''}")
    return st

def run_pending():
    for j in q("SELECT id FROM ansible_jobs WHERE status IN ('Preview queued','Queued') ORDER BY status='Queued', id"):
        try: run_job(j["id"])
        except Exception as e: log.exception("job %s: %s", j["id"], e)

def finance_alerts():
    try:
        from .p4 import milestones as _ms
        if _ms.covers("contract"): return   # milestone reminders (0.39) send contract renewals in the daily digest
    except Exception: pass
    for c in q("SELECT * FROM contracts WHERE renewal_date IS NOT NULL AND renewal_date!='' AND renewal_date <= date('now','+90 days')"):
        d = (dt.date.fromisoformat(c["renewal_date"]) - dt.date.today()).days
        alerts.fire("RENEWAL", "critical" if d < 30 else "warning", f"→ Finance: {c['kind']} '{c['name']}' ({c['vendor']}) renews {c['renewal_date']} ({d} days) ${c['cost'] or 0:,.0f}")

def sweep():
    from . import certs
    run_pending()
    for f in (certs.sweep, finance_alerts):   # the old report email sender was retired: see p4/repsched.py
        try: f()
        except Exception as e: log.exception("sweep: %s", e)

def start_background(interval=30):
    def loop():
        while True:
            try: sweep()
            except Exception as e: log.exception("runner failed: %s", e)
            time.sleep(interval)
    threading.Thread(target=loop, daemon=True).start()
