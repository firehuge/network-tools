"""`acr web-cert ...`: manage ACR's own web UI certificate from the command line (same code as Settings > Web certificate).

  acr web-cert show                                   current certificate, policy findings, managed/auto-renew state, history
  acr web-cert issue --issuer NAME --name H [--name ...] [--key ec384] [--auto-renew]   get one from a configured source and install it
  acr web-cert import --cert FILE [--key FILE] [--password-stdin]                        PEM chain + key, or a PFX/PKCS#12 file
  acr web-cert csr --name H [--name ...] [--out FILE]   make a key + CSR for an outside CA;  acr web-cert csr --signed FILE   to finish
  acr web-cert selfsign --name H [--name ...] [--days N]  fallback self-signed certificate
  acr web-cert rollback                               put the previous certificate (.bak) back
  acr web-cert auto-renew on|off                      opt the managed web certificate in or out of the scheduler
The running server picks the new certificate up without a restart (it answers a small request file in the TLS directory).
"""
import json
import sys

from . import webcert
from .webcert import WebCertError

CMDS = ("web-cert",)


def add_parsers(sub):
    s = sub.add_parser("web-cert", help="ACR's own web UI certificate: show, issue, import, csr, selfsign, rollback").add_subparsers(dest="sub", required=True)
    s.add_parser("show")

    def names(a):
        a.add_argument("--name", action="append", default=[], help="host name or IP for the certificate (repeat or comma separate); first host name is the CN")
        a.add_argument("--key", default="ec384", choices=[k for k, _ in webcert.KEY_CHOICES], help="default ec384")
        a.add_argument("--key-exception", default="", help="written reason; required for rsa2048")
    a = s.add_parser("issue"); a.add_argument("--issuer", required=True); names(a); a.add_argument("--auto-renew", action="store_true")
    a.add_argument("--no-install", action="store_true", help="set up the managed certificate only; do not issue now")
    a = s.add_parser("import"); a.add_argument("--cert", required=True, help="PEM certificate chain (leaf first) or a PFX/P12 file"); a.add_argument("--key", help="PEM private key (not needed for a PFX)")
    a.add_argument("--password-stdin", action="store_true", help="PFX or key password on stdin (never as an argument)"); a.add_argument("--key-exception", default="")
    a = s.add_parser("csr"); names(a); a.add_argument("--out"); a.add_argument("--signed", help="finish: install the CA-signed certificate (PEM chain) for the waiting request")
    a = s.add_parser("selfsign"); names(a); a.add_argument("--days", type=int, default=webcert.SELF_SIGNED_DAYS)
    s.add_parser("rollback")
    a = s.add_parser("auto-renew"); a.add_argument("state", choices=["on", "off"])


def _names(args):
    return webcert.parse_names([n for chunk in args.name for n in chunk.replace(",", " ").split()])


def _read(path) -> bytes:
    with open(path, "rb") as f:
        data = f.read(webcert.MAX_UPLOAD + 1)
    if len(data) > webcert.MAX_UPLOAD:
        raise WebCertError(f"{path} is too large for a certificate or key")
    return data


def run(args, svc):
    try:
        return _run(args, svc)
    except (WebCertError, ValueError) as e:
        raise SystemExit(f"error: {e}")


def _run(args, svc):
    sub = args.sub
    if sub == "show":
        st = webcert.manage_status()
        m = webcert.managed(svc) if st["enabled"] else None
        return {"managed_here": st["enabled"], "why_not": st["reason"] or None, "current": webcert.current(st["paths"]) if st["enabled"] else None,
                "managed_certificate": m and {"name": m["cert"]["name"], "issuer": m["cert"]["issuer_name"], "cn": m["cert"]["common_name"], "auto_renew": m["autorenew"],
                                              "latest_version": m["version"] and m["version"]["id"]},
                "pending_csr": webcert.csr_pending(svc) and {k: v for k, v in webcert.csr_pending(svc).items() if k != "csr"}, "history": webcert.history(svc)[:5]}
    if sub == "issue":
        names = _names(args)
        row = svc.db.q("SELECT * FROM issuers WHERE name=? OR id=?", (args.issuer, args.issuer), one=True)
        if not row:
            raise WebCertError(f"no certificate source {args.issuer}")
        webcert.check_issuer_names(row["kind"], json.loads(row["settings"] or "{}"), names)
        webcert.ensure_managed(svc, row["name"], names, args.key, actor="cli", exception=args.key_exception, autorenew=True if args.auto_renew else None)
        if args.no_install:
            return {"managed": webcert.WEB_CERT, "installed": False}
        return webcert.issue_and_apply(svc, actor="cli")
    if sub == "import":
        data = _read(args.cert)
        pw = sys.stdin.readline().rstrip("\n") if args.password_stdin else None
        if data[:5] == b"-----":
            if not args.key:
                raise WebCertError("--key is required for a PEM certificate")
            cert, key = data, webcert.certs.key_pem(webcert.load_key(_read(args.key), pw.encode() if pw else None))
        else:
            cert, key = webcert.from_pfx(data, pw)
        res = webcert.apply(svc, cert, key, actor="cli", source="import", key_exception=bool(args.key_exception))
        return _out(res)
    if sub == "csr":
        if args.signed:
            return _out(webcert.csr_finish(svc, _read(args.signed), actor="cli"))
        if not args.name:
            raise WebCertError("give at least one --name")
        text = webcert.csr_create(svc, _names(args), args.key, actor="cli", exception=args.key_exception)
        if args.out:
            import os
            fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(text)
            return {"csr_written": args.out, "next": "send it to your CA, then: acr web-cert csr --signed signed.pem"}
        print(text)
        return {"next": "send the CSR to your CA, then: acr web-cert csr --signed signed.pem"}
    if sub == "selfsign":
        names = _names(args)
        cert, key = webcert.self_signed(names, args.key, args.days, args.key_exception)
        return _out(webcert.apply(svc, cert, key, actor="cli", source="selfsign", key_exception=bool(args.key_exception)))
    if sub == "rollback":
        return webcert.rollback(svc, actor="cli")
    webcert.set_autorenew(svc, args.state == "on", actor="cli")
    return {"auto_renew": args.state}


def _out(res):
    return {k: res[k] for k in ("ok", "from", "to", "verified", "reload", "note", "warnings") if k in res} | {"subject": res["info"]["subject"], "not_after": res["info"]["not_after"]}
