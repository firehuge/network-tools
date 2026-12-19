#!/usr/bin/env python3
"""MMIT host firewall controller (agent side). Stdlib only, Python 3.6+.

Standalone:
  hostfw_controller.py --status
  hostfw_controller.py --dry-run --apply-file desired.json
  hostfw_controller.py --apply-file desired.json [--key-file /etc/mmit-agent/agent.key] [--server https://mmit]
  hostfw_controller.py --remove-all
  hostfw_controller.py --inventory

Importable: mmit_agent.py calls sync(server, key, ctx) when MMIT_HOSTFW=1 (opt-in).

Safety:
  * Only the dedicated namespace is ever written: Linux 'table inet mmit_managed', macOS pf anchor 'mmit_managed',
    Windows Defender Firewall group 'MMIT-Managed'. Other tables, firewalld/ufw config, other Windows rules and the
    base pf.conf are only ever read.
  * monitor_only (server default): read-only inventory of the active backend, nothing is written.
  * managed: verify the HMAC signature, re-run the shared lockout guard, snapshot mmit_managed, apply, HTTPS health
    check back to MMIT, and roll back to the snapshot automatically if the health check fails (commit-confirm).
"""
import argparse
import json
import os
import platform
import shutil
import ssl
import subprocess
import sys
import http.client
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hostfw_guard as guard  # noqa: E402

RUN_TIMEOUT = 30


class ControllerError(Exception):
    pass


def run(argv, stdin=None, runner=None):
    """Run an argv list, never through a shell."""
    if runner is not None:
        return runner(list(argv), stdin)
    if not isinstance(argv, (list, tuple)) or not all(isinstance(a, str) for a in argv):
        raise ControllerError("commands must be argument lists")
    try:
        p = subprocess.run(list(argv), input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, timeout=RUN_TIMEOUT, shell=False)
    except FileNotFoundError:
        return 127, "", "%s: not found" % argv[0]
    except subprocess.TimeoutExpired:
        return 124, "", "%s: timed out" % argv[0]
    return p.returncode, p.stdout or "", p.stderr or ""


def _which(name):
    return shutil.which(name) is not None


def os_family():
    s = platform.system().lower()
    return {"linux": "linux", "windows": "windows", "darwin": "macos"}.get(s, s or "unknown")


# ------------------------------------------------------------------ backend detection (read-only)
def detect_backend(runner=None, family=None):
    fam = family or os_family()
    if fam == "windows":
        return "windows_defender"
    if fam == "macos":
        return "pf" if _which("pfctl") or runner else "none"
    if _which("nft") or runner is not None:
        rc, out, _ = run(["nft", "list", "tables"], runner=runner)
        if rc == 0:
            if _which("firewall-cmd"):
                rc2, st, _ = run(["firewall-cmd", "--state"], runner=runner)
                if rc2 == 0 and "running" in st:
                    return "firewalld"
            if _which("ufw"):
                rc3, st, _ = run(["ufw", "status"], runner=runner)
                if rc3 == 0 and "Status: active" in st:
                    return "ufw"
            return "nftables"
    if _which("firewall-cmd"):
        return "firewalld"
    if _which("ufw"):
        return "ufw"
    return "none"


def inventory(runner=None, family=None):
    """Read-only snapshot of the active host firewall. Never writes."""
    fam = family or os_family()
    backend = detect_backend(runner, fam)
    snap = {"backend": backend, "os_family": fam, "tables": [], "profiles": [], "rules": [], "default_policies": {}, "managed": {}}
    if fam == "linux":
        if _which("nft") or runner is not None:
            rc, out, _ = run(["nft", "list", "tables"], runner=runner)
            if rc == 0:
                snap["tables"] = [l.strip() for l in out.splitlines() if l.strip()][:200]
            rc, out, _ = run(["nft", "list", "ruleset"], runner=runner)
            if rc == 0:
                snap["rules"] = out.splitlines()[:2000]
            rc, out, _ = run(["nft", "list", "table", "inet", guard.LINUX_TABLE], runner=runner)
            snap["managed"] = {"namespace": "table inet " + guard.LINUX_TABLE, "present": rc == 0,
                               "rules": out.splitlines()[:500] if rc == 0 else []}
        if backend == "firewalld":
            rc, out, _ = run(["firewall-cmd", "--get-default-zone"], runner=runner)
            if rc == 0:
                snap["default_policies"]["firewalld_default_zone"] = out.strip()
        if backend == "ufw":
            rc, out, _ = run(["ufw", "status", "verbose"], runner=runner)
            if rc == 0:
                snap["default_policies"]["ufw"] = [l.strip() for l in out.splitlines() if l.lower().startswith("default")]
    elif fam == "windows":
        rc, out, _ = run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                          "Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | ConvertTo-Json -Compress"], runner=runner)
        if rc == 0 and out.strip():
            try:
                prof = json.loads(out)
                snap["profiles"] = prof if isinstance(prof, list) else [prof]
            except ValueError:
                snap["profiles"] = [out.strip()[:2000]]
        rc, out, _ = run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                          "Get-NetFirewallRule -Group '%s' -ErrorAction SilentlyContinue | Select-Object DisplayName,Direction,Action,Enabled | ConvertTo-Json -Compress" % guard.WINDOWS_GROUP], runner=runner)
        snap["managed"] = {"namespace": "group " + guard.WINDOWS_GROUP, "present": rc == 0 and bool(out.strip()),
                           "rules": out.splitlines()[:500] if rc == 0 else []}
    elif fam == "macos":
        rc, out, _ = run(["pfctl", "-s", "info"], runner=runner)
        snap["default_policies"]["pf"] = out.splitlines()[:5] if rc == 0 else []
        rc, out, _ = run(["pfctl", "-s", "rules"], runner=runner)
        snap["rules"] = out.splitlines()[:2000] if rc == 0 else []
        rc, out, _ = run(["pfctl", "-a", guard.PF_ANCHOR, "-s", "rules"], runner=runner)
        snap["managed"] = {"namespace": "anchor " + guard.PF_ANCHOR, "present": rc == 0 and bool(out.strip()),
                           "rules": out.splitlines()[:500] if rc == 0 else []}
    return snap


# ------------------------------------------------------------------ managed namespace snapshot / apply / rollback
class LinuxNft:
    name = "nftables"

    def __init__(self, runner=None):
        self.runner = runner

    def available(self):
        return self.runner is not None or _which("nft")

    def snapshot(self):
        rc, out, err = run(["nft", "list", "table", "inet", guard.LINUX_TABLE], runner=self.runner)
        if rc == 0:
            return {"present": True, "text": out}
        return {"present": False, "text": ""}

    def current_text(self):
        return self.snapshot()

    def apply(self, rules):
        # One atomic 'nft -f -' transaction replaces table inet mmit_managed (works whether or not it exists), so there
        # is no window between deleting the old table and adding the new rules. A failed transaction changes nothing.
        script = guard.nft_script(rules)
        rc, out, err = run(["nft", "-f", "-"], stdin=script, runner=self.runner)
        log = ["$ nft -f - (atomic replace of table inet %s) -> rc=%d%s" % (guard.LINUX_TABLE, rc, (" " + err.strip()) if err.strip() else "")]
        log += ["  " + l for l in script.splitlines()]
        if rc != 0:
            raise ControllerError("nft failed: %s" % (err.strip() or rc))
        return log

    def restore(self, snap):
        log = []
        cur = self.snapshot()
        if cur["present"]:
            rc, out, err = run(["nft", "delete", "table", "inet", guard.LINUX_TABLE], runner=self.runner)
            log.append("$ nft delete table inet %s -> rc=%d" % (guard.LINUX_TABLE, rc))
        if snap.get("present"):
            rc, out, err = run(["nft", "-f", "-"], stdin=snap.get("text") or "", runner=self.runner)
            log.append("$ nft -f - (restore snapshot) -> rc=%d%s" % (rc, (" " + err.strip()) if err.strip() else ""))
            if rc != 0:
                raise ControllerError("rollback failed: %s" % err.strip())
        return log

    def remove_all(self):
        return self.restore({"present": False})

    def live_rules_text(self):
        return self.snapshot()["text"]


class MacPf:
    name = "pf"

    def __init__(self, runner=None):
        self.runner = runner

    def available(self):
        return self.runner is not None or _which("pfctl")

    def snapshot(self):
        rc, out, _ = run(["pfctl", "-a", guard.PF_ANCHOR, "-s", "rules"], runner=self.runner)
        return {"present": rc == 0 and bool(out.strip()), "text": out if rc == 0 else ""}

    def apply(self, rules):
        text = "\n".join(guard.pf_rules(rules)) + "\n"
        rc, out, err = run(["pfctl", "-a", guard.PF_ANCHOR, "-f", "-"], stdin=text, runner=self.runner)
        if rc != 0:
            raise ControllerError("pfctl anchor load failed: %s" % err.strip())
        return ["$ pfctl -a %s -f - -> rc=%d" % (guard.PF_ANCHOR, rc)] + ["  " + l for l in text.splitlines()]

    def restore(self, snap):
        rc, out, err = run(["pfctl", "-a", guard.PF_ANCHOR, "-f", "-"], stdin=snap.get("text") or "", runner=self.runner)
        if rc != 0:
            raise ControllerError("pfctl anchor rollback failed: %s" % err.strip())
        return ["$ pfctl -a %s -f - (restore snapshot) -> rc=%d" % (guard.PF_ANCHOR, rc)]

    def remove_all(self):
        rc, out, err = run(["pfctl", "-a", guard.PF_ANCHOR, "-F", "rules"], runner=self.runner)
        return ["$ pfctl -a %s -F rules -> rc=%d" % (guard.PF_ANCHOR, rc)]

    def live_rules_text(self):
        return self.snapshot()["text"]


class WindowsDefender:
    """Generates and runs NetSecurity commands scoped to -Group 'MMIT-Managed' only."""
    name = "windows_defender"

    def __init__(self, runner=None):
        self.runner = runner

    def available(self):
        return self.runner is not None or os_family() == "windows"

    def snapshot(self):
        rc, out, _ = run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                          "Get-NetFirewallRule -Group '%s' -ErrorAction SilentlyContinue | ForEach-Object { $_.DisplayName + '|' + $_.Direction + '|' + $_.Action } " % guard.WINDOWS_GROUP], runner=self.runner)
        return {"present": rc == 0 and bool(out.strip()), "text": out if rc == 0 else ""}

    def apply(self, rules):
        log = []
        for cmd in guard.windows_commands(rules):
            rc, out, err = run(cmd, runner=self.runner)
            log.append("> %s -> rc=%d" % (cmd[-1], rc))
            if rc != 0:
                raise ControllerError("NetFirewallRule failed: %s" % err.strip())
        return log

    def restore(self, snap):
        # Remove only MMIT-Managed rules, then recreate the saved MMIT-Managed entries is not possible from names alone;
        # an empty saved group means remove all MMIT-Managed rules.
        rc, out, err = run(guard.windows_commands([])[0], runner=self.runner)
        return ["> remove MMIT-Managed rules -> rc=%d" % rc]

    def remove_all(self):
        return self.restore({"present": False})

    def live_rules_text(self):
        return self.snapshot()["text"]


def backend_for(family=None, runner=None):
    fam = family or os_family()
    if fam == "windows":
        return WindowsDefender(runner)
    if fam == "macos":
        return MacPf(runner)
    return LinuxNft(runner)


# ------------------------------------------------------------------ desired state
def load_desired(path):
    with open(path) as fh:
        return json.load(fh)


def verify_desired(desired, agent_key):
    if not isinstance(desired, dict):
        raise ControllerError("desired state must be an object")
    if not agent_key:
        raise ControllerError("agent key required to verify the desired-state signature")
    if not guard.verify(desired, desired.get("signature"), agent_key):
        raise ControllerError("desired-state signature is invalid; refusing to apply")
    return True


def desired_rules(desired, server_url=None):
    rules = desired.get("rules") or []
    out = []
    for r in rules:
        n = guard.normalize_rule(r, server_url)   # agent-side lockout guard before apply
        if not guard.is_expired(n.get("expires_at")):
            out.append(n)
    return out


def _checked_url(url):
    """Only http(s) URLs are opened (never file: or custom schemes)."""
    scheme = urllib.parse.urlsplit(url).scheme.lower()
    if scheme not in ("https", "http"):
        raise ControllerError("MMIT server URL must start with https:// or http://")
    return url


def https_health(server, ctx=None):
    if not server:
        return False, "no MMIT server configured for the health check"
    try:
        status, _body = http_request(_checked_url(server.rstrip("/") + "/health"), "GET", None, {"User-Agent": "mmit-hostfw"}, ctx, 15)
        return 200 <= status < 400, "HTTP %s" % status
    except urllib.error.HTTPError as e:
        return False, "HTTP %s" % e.code
    except Exception as e:
        return False, "%s: %s" % (type(e).__name__, e)


def commit_confirm(rules, backend, health_check):
    """Snapshot, apply, verify, roll back on failure."""
    snap = backend.snapshot()
    log = []
    try:
        log += backend.apply(rules)
    except ControllerError as e:
        log.append("apply failed: %s" % e)
        try:
            log += backend.restore(snap)
            log.append("rolled back to snapshot after failed apply")
        except ControllerError as e2:
            log.append("rollback failed: %s" % e2)
        return {"status": "failed", "rolled_back": True, "output": "\n".join(log)}
    ok, detail = health_check()
    log.append("health check: %s (%s)" % ("ok" if ok else "FAILED", detail))
    if not ok:
        try:
            log += backend.restore(snap)
            log.append("commit-confirm: verification failed, mmit_managed restored from snapshot")
        except ControllerError as e:
            log.append("rollback failed: %s" % e)
        return {"status": "rolled_back", "rolled_back": True, "output": "\n".join(log)}
    log.append("commit-confirm: verified, ruleset kept")
    return {"status": "applied", "rolled_back": False, "output": "\n".join(log)}


def apply_desired(desired, agent_key=None, server=None, runner=None, family=None, health_check=None,
                  dry_run=False, require_signature=True, ctx=None):
    mode = desired.get("mode") or guard.DEFAULT_MODE
    result = {"mode": mode, "enforce": bool(desired.get("enforce"))}
    if mode != "managed" or not desired.get("enforce"):
        result.update(status="monitor_only", output="host is in monitor_only mode: no firewall changes made",
                      inventory=inventory(runner, family))
        return result
    if require_signature:
        verify_desired(desired, agent_key)
    rules = desired_rules(desired, server)
    backend = backend_for(family, runner)
    result["planned_commands"] = guard.planned_commands(rules, family or os_family())
    result["ruleset_hash"] = guard.ruleset_hash(rules)
    result["rule_ids"] = [r.get("id") for r in rules if r.get("id") is not None]
    if dry_run:
        result.update(status="dry_run", output="dry run: nothing changed")
        return result
    if not backend.available():
        result.update(status="dry_run", output="nftables/pf not available on this host (firewalld/ufw are never edited): dry-run only",
                      fallback="dry_run")
        return result
    hc = health_check or (lambda: https_health(server, ctx))
    result.update(commit_confirm(rules, backend, hc))
    return result


# ------------------------------------------------------------------ MMIT sync (called by mmit_agent.py)
def _http(server, path, key, ctx, body=None, method="GET"):
    h = {"X-Agent-Token": key, "User-Agent": "mmit-hostfw", "Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    status, body = http_request(_checked_url(server.rstrip("/") + path), method, data, h, ctx, 20)
    if status >= 400:
        raise ControllerError("MMIT answered HTTP %s" % status)
    return json.loads(body.decode() or "{}")


def http_request(url, method, data, headers, ctx, timeout):
    """HTTP(S) request with http.client (no urllib urlopen). Returns (status, body bytes)."""
    parts = urllib.parse.urlsplit(_checked_url(url))
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=timeout,
                                           context=ctx or ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
    try:
        conn.request(method, target, body=data, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def sync(server, key, ctx=None, runner=None, family=None, health_check=None):
    desired = _http(server, "/api/agent/hostfw/desired", key, ctx)
    fam = family or os_family()
    inv = inventory(runner, fam)
    report = {"mode": desired.get("mode"), "backend": inv.get("backend"), "inventory": inv, "os_family": fam}
    if desired.get("mode") == "managed" and desired.get("enforce"):
        res = apply_desired(desired, agent_key=key, server=server, runner=runner, family=fam, health_check=health_check, ctx=ctx)
        backend = backend_for(fam, runner)
        live = backend.live_rules_text() if backend.available() else ""
        report.update(status=res.get("status"), output=res.get("output"), ruleset_hash=res.get("ruleset_hash"),
                      rule_ids=res.get("rule_ids") or [], rolled_back=bool(res.get("rolled_back")), live_rules=live[:20000])
    else:
        report.update(status="monitor_only", output="monitor_only: read-only inventory reported", ruleset_hash=None, rule_ids=[])
    return _http(server, "/api/agent/hostfw/report", key, ctx, body=report, method="POST")


def read_key(path):
    try:
        with open(path) as fh:
            return fh.read().strip()
    except OSError:
        return ""


def main(argv=None):
    p = argparse.ArgumentParser(description="MMIT host firewall controller")
    p.add_argument("--status", action="store_true")
    p.add_argument("--inventory", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--apply-file")
    p.add_argument("--remove-all", action="store_true")
    p.add_argument("--server", default=os.environ.get("MMIT_SERVER", ""))
    p.add_argument("--key-file", default="/etc/mmit-agent/agent.key")
    p.add_argument("--key", default="")
    p.add_argument("--sync", action="store_true", help="fetch desired state from MMIT, apply if managed, report")
    a = p.parse_args(argv)
    key = a.key or read_key(a.key_file)
    ctx = None   # default TLS verification against the system trust store
    if a.status or a.inventory:
        inv = inventory()
        print(json.dumps({"backend": inv.get("backend"), "os_family": inv.get("os_family"), "managed": inv.get("managed"),
                          "inventory": inv if a.inventory else None}, indent=1, default=str))
        return 0
    if a.remove_all:
        b = backend_for()
        print("\n".join(b.remove_all()))
        return 0
    if a.sync:
        if not (a.server and key):
            raise SystemExit("--sync needs --server and an agent key")
        print(json.dumps(sync(a.server, key, ctx), indent=1))
        return 0
    if a.apply_file:
        desired = load_desired(a.apply_file)
        try:
            res = apply_desired(desired, agent_key=key, server=a.server or desired.get("server_url"), dry_run=a.dry_run,
                                require_signature=not a.dry_run or bool(key), ctx=ctx)
        except (ControllerError, guard.GuardError) as e:
            print(json.dumps({"status": "refused", "error": str(e)}))
            return 2
        print(json.dumps(res, indent=1, default=str))
        return 0 if res.get("status") in ("applied", "dry_run", "monitor_only") else 1
    p.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
