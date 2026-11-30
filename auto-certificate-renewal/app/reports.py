"""Per-run reports and where they go.

A report is written for every scheduler run that did something and every Renew now. It holds only public
certificate facts: names, CA, old and new expiry, serial, SHA-256 / SHA-1 thumbprints and pass/fail. Private
keys, credentials and raw device output never go in (error text is passed through `redact`).

Sinks (all optional, all off by default):
  git   ACR_REPORT_GIT_DIR=<clone>  [ACR_REPORT_GIT_SUBDIR=acr-reports] [ACR_REPORT_GIT_PUSH=true]
        writes <subdir>/reports/YYYY/MM/DD/<run-id>.md + .json (YAML front matter), a monthly index
        <subdir>/reports/YYYY/MM/index.md and one history page per host <subdir>/hosts/<hostname>.md,
        then commits (and pushes if enabled)
  smtp  ACR_SMTP_ENABLED=true, ACR_SMTP_HOST/PORT/FROM/TO, STARTTLS required (port 587) or implicit TLS (465).
        Off by default; a test hook replaces the sender.
  file  always: <data>/reports/<run-id>.json
"""
import datetime as _dt
import hashlib
import json
import os
import re
import secrets
import smtplib
import ssl
import subprocess
from email.message import EmailMessage
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from .util import now

_SECRETISH = re.compile(r"(?i)(password|passwd|pwd|secret|token|key|authorization|pin)(\s*[=:]\s*|\"\s*:\s*\")([^\s\"',;]+)")
_PEM = re.compile(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", re.S)


def redact(text: str) -> str:
    text = _PEM.sub("[PEM removed]", text or "")
    return _SECRETISH.sub(lambda m: m.group(1) + m.group(2) + "***", text)[:600]


def cert_facts(pem: str | None) -> dict:
    if not pem:
        return {}
    c = x509.load_pem_x509_certificate(pem.encode() if isinstance(pem, str) else pem)
    der = c.public_bytes(Encoding.DER)
    return {"serial": format(c.serial_number, "x"), "not_after": c.not_valid_after_utc.isoformat(),
            "sha256": hashlib.sha256(der).hexdigest(), "sha1_thumbprint": hashlib.sha1(der).hexdigest().upper(),  # Windows thumbprint (identifier only)
            "issuer": c.issuer.rfc4514_string()}


class Reporting:
    """Mixin for Service."""

    def snapshot(self, tids=None) -> dict:
        rows = self.db.q("SELECT id, deployed_version FROM targets") if tids is None else \
            [self.db.q("SELECT id, deployed_version FROM targets WHERE id=?", (t,), one=True) for t in tids]
        return {r["id"]: r["deployed_version"] for r in rows if r}

    def _version_pem(self, vid):
        r = self.db.q("SELECT cert_pem FROM cert_versions WHERE id=?", (vid,), one=True) if vid else None
        return r and r["cert_pem"]

    def build_report(self, kind: str, actor: str, raw: dict, before: dict) -> dict:
        run_id = now().strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
        items = []
        touched = {d["target"]: d for d in raw.get("deployed", [])}
        for tid, dep in touched.items():
            t = self.db.q("SELECT t.*, c.name cert, c.common_name cn, i.name issuer, i.kind ikind, d.name device, d.host, d.kind dkind, di.identity "
                          "FROM targets t JOIN certificates c ON c.id=t.cert_id JOIN issuers i ON i.id=c.issuer_id JOIN devices d ON d.id=t.device_id "
                          "LEFT JOIN device_inventory di ON di.device_id=d.id WHERE t.id=?",
                          (tid,), one=True)
            if not t:
                continue
            ident = json.loads(t.get("identity") or "{}") if isinstance(t.get("identity"), str) else {}
            old, new = cert_facts(self._version_pem(before.get(tid))), cert_facts(self._version_pem(t["deployed_version"]))
            b = json.loads(t["binding"] or "{}")
            items.append({"target": tid, "certificate": t["cert"], "common_name": t["cn"], "ca": t["issuer"], "ca_kind": t["ikind"],
                          "device": t["device"], "hostname": ident.get("hostname") or t["device"], "device_kind": t["dkind"],
                          "binding": f"{b.get('type', '')} {b.get('name') or b.get('site') or ''}".strip(),
                          "result": "pass" if dep.get("status") == "ok" else ("skipped" if "dry" in str(dep.get("status")) else "fail"),
                          "status": dep.get("status"), "old_expiry": old.get("not_after"), "new_expiry": new.get("not_after"),
                          "old_serial": old.get("serial"), "new_serial": new.get("serial"),
                          "new_sha256": new.get("sha256"), "new_thumbprint_sha1": new.get("sha1_thumbprint")})
        issued = []
        for i in raw.get("issued", []):
            ref = i.get("cert")
            c = self.db.q("SELECT c.name, c.common_name, i.name issuer FROM certificates c JOIN issuers i ON i.id=c.issuer_id WHERE c.id=? OR c.name=?", (ref, ref), one=True)
            v = self.db.q("SELECT cert_pem FROM cert_versions WHERE id=?", (i.get("version"),), one=True)
            f = cert_facts(v and v["cert_pem"])
            issued.append({"certificate": c and c["name"], "common_name": c and c["common_name"], "ca": c and c["issuer"], "why": i.get("why", kind),
                           "serial": f.get("serial"), "expires": f.get("not_after"), "sha256": f.get("sha256")})
        errors = [redact(e.split("\nTraceback")[0]) for e in raw.get("errors", [])]
        ok = not errors and all(x["result"] != "fail" for x in items)
        return {"run_id": run_id, "kind": kind, "actor": actor, "time": now().isoformat(), "result": "pass" if ok else "fail",
                "acr_host": os.uname().nodename, "issued": issued, "deployments": items, "deferred": raw.get("deferred", []), "errors": errors}

    def publish_report(self, rep: dict) -> dict:
        out = {"file": None, "git": None, "smtp": None}
        d = Path(self.cfg.data_dir) / "reports"
        d.mkdir(exist_ok=True, mode=0o700)
        (d / f"{rep['run_id']}.json").write_text(json.dumps(rep, indent=2))
        out["file"] = str(d / f"{rep['run_id']}.json")
        if os.environ.get("ACR_REPORT_GIT_DIR"):
            try:
                out["git"] = GitSink(os.environ["ACR_REPORT_GIT_DIR"], os.environ.get("ACR_REPORT_GIT_SUBDIR", "acr-reports"),
                                     os.environ.get("ACR_REPORT_GIT_PUSH", "false").lower() == "true").write(rep)
            except Exception as e:
                out["git"] = f"error: {redact(str(e))}"
        if os.environ.get("ACR_SMTP_ENABLED", "false").lower() == "true":
            try:
                out["smtp"] = send_email(rep)
            except Exception as e:
                out["smtp"] = f"error: {redact(str(e))}"
        return out

    def report_run(self, kind, actor, raw, before):
        if not (raw.get("issued") or raw.get("deployed") or raw.get("errors")):
            return None
        rep = self.build_report(kind, actor, raw, before)
        rep["sinks"] = self.publish_report(rep)
        return rep


def to_markdown(rep: dict) -> str:
    fm = {"run_id": rep["run_id"], "time": rep["time"], "kind": rep["kind"], "result": rep["result"], "actor": rep["actor"],
          "hosts": sorted({d["hostname"] for d in rep["deployments"]}), "certificates": sorted({x["certificate"] for x in rep["issued"] + rep["deployments"] if x.get("certificate")})}
    lines = ["---"] + [f"{k}: {json.dumps(v)}" for k, v in fm.items()] + ["---", "", f"# ACR run {rep['run_id']} ({rep['result'].upper()})", "",
                                                                         f"{rep['kind']} by {rep['actor']} at {rep['time']}", ""]
    if rep["issued"]:
        lines += ["## Issued", "", "| Certificate | Name | CA | Serial | Expires |", "|---|---|---|---|---|"]
        lines += [f"| {i['certificate']} | {i['common_name']} | {i['ca']} | `{i['serial']}` | {(i['expires'] or '')[:10]} |" for i in rep["issued"]]
        lines.append("")
    if rep["deployments"]:
        lines += ["## Deployments", "", "| Result | Host | Binding | Certificate | CA | Old expiry | New expiry | New serial | SHA-256 |", "|---|---|---|---|---|---|---|---|---|"]
        lines += [f"| {d['result']} | {d['hostname']} | {d['binding']} | {d['certificate']} | {d['ca']} | {(d['old_expiry'] or '-')[:10]} | {(d['new_expiry'] or '-')[:10]} | `{d['new_serial']}` | `{(d['new_sha256'] or '')[:16]}…` |"
                  for d in rep["deployments"]]
        lines.append("")
    if rep["deferred"]:
        lines += ["## Waiting for a maintenance window", ""] + [f"- binding {x['target']}: next window {x['next_deploy']}" for x in rep["deferred"]] + [""]
    if rep["errors"]:
        lines += ["## Errors", ""] + [f"- {e}" for e in rep["errors"]] + [""]
    return "\n".join(lines)


class GitSink:
    def __init__(self, repo, subdir="acr-reports", push=False):
        self.repo, self.sub, self.push = Path(repo), subdir.strip("/"), push

    def _git(self, *a):
        return subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=ACR", "-c", "user.email=acr@localhost", *a],
                              capture_output=True, text=True, timeout=120, check=True).stdout

    def write(self, rep: dict) -> str:
        t = _dt.datetime.fromisoformat(rep["time"])
        base = self.repo / self.sub
        day = base / "reports" / f"{t:%Y}" / f"{t:%m}" / f"{t:%d}"
        day.mkdir(parents=True, exist_ok=True)
        (day / f"{rep['run_id']}.json").write_text(json.dumps({k: v for k, v in rep.items() if k != "sinks"}, indent=2))
        (day / f"{rep['run_id']}.md").write_text(to_markdown(rep))
        month = base / "reports" / f"{t:%Y}" / f"{t:%m}"
        idx = month / "index.md"
        head = f"# ACR runs {t:%Y-%m}\n\n| Time (UTC) | Run | Result | Kind | Issued | Deployed | Errors |\n|---|---|---|---|---|---|---|\n"
        body = idx.read_text().split("|---|---|---|---|---|---|---|\n", 1)[1] if idx.exists() else ""
        row = f"| {rep['time'][:16]} | [{rep['run_id']}]({t:%d}/{rep['run_id']}.md) | {rep['result']} | {rep['kind']} | {len(rep['issued'])} | {len(rep['deployments'])} | {len(rep['errors'])} |\n"
        idx.write_text(head + row + body)
        hosts = base / "hosts"
        hosts.mkdir(exist_ok=True)
        for d in rep["deployments"]:
            hp = hosts / (re.sub(r"[^A-Za-z0-9_.-]", "_", d["hostname"]) + ".md")
            if not hp.exists():
                hp.write_text(f"# {d['hostname']}\n\n| Time (UTC) | Result | Binding | Certificate | CA | New expiry | Serial | Run |\n|---|---|---|---|---|---|---|---|\n")
            with hp.open("a") as f:
                f.write(f"| {rep['time'][:16]} | {d['result']} | {d['binding']} | {d['certificate']} | {d['ca']} | {(d['new_expiry'] or '-')[:10]} | `{d['new_serial']}` | "
                        f"[{rep['run_id']}](../reports/{t:%Y}/{t:%m}/{t:%d}/{rep['run_id']}.md) |\n")
        self._git("add", "--", self.sub)
        self._git("commit", "-q", "-m", f"ACR report {rep['run_id']} ({rep['result']})", "--", self.sub)
        if self.push:
            branch = self._git("rev-parse", "--abbrev-ref", "HEAD").strip()
            if self._git("ls-remote", "--heads", "origin", branch).strip():
                self._git("pull", "-q", "--rebase", "origin", branch)
            self._git("push", "-q", "-u", "origin", f"HEAD:{branch}")
        return f"committed {self.sub}/reports/{t:%Y/%m/%d}/{rep['run_id']}.md" + (" and pushed" if self.push else "")


SENDER = None  # tests replace this; production uses smtplib


def send_email(rep: dict) -> str:
    host, port = os.environ["ACR_SMTP_HOST"], int(os.environ.get("ACR_SMTP_PORT", "587"))
    m = EmailMessage()
    m["From"], m["To"] = os.environ["ACR_SMTP_FROM"], os.environ["ACR_SMTP_TO"]
    m["Subject"] = f"[ACR] {rep['result'].upper()} {rep['kind']} {rep['run_id']}: {len(rep['issued'])} issued, {len(rep['deployments'])} deployed"
    m.set_content(to_markdown(rep))
    m.add_attachment(json.dumps({k: v for k, v in rep.items() if k != "sinks"}, indent=2).encode(), maintype="application", subtype="json", filename=f"{rep['run_id']}.json")
    if SENDER:
        return SENDER(m)
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if port == 465:
        s = smtplib.SMTP_SSL(host, port, context=ctx, timeout=30)
    else:
        s = smtplib.SMTP(host, port, timeout=30)
        s.starttls(context=ctx)  # STARTTLS is mandatory; plaintext SMTP is never used
    with s:
        if os.environ.get("ACR_SMTP_USER"):
            s.login(os.environ["ACR_SMTP_USER"], os.environ.get("ACR_SMTP_PASSWORD", ""))
        s.send_message(m)
    return f"sent to {m['To']}"
