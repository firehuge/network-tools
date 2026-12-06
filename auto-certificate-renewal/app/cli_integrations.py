"""CLI for the optional integrations. Kept apart from cli.py; cli.py only registers these parsers and dispatches to run().

  acr smtp status|set|test            SMTP settings (password from stdin, never an argument) and a test email
  acr report send|schedule            email a certificate report now, or manage daily/weekly schedules (off by default)
  acr monitor api|token|allowlist     optional read-only monitoring API: on/off, scoped tokens (shown once), /metrics allowlist
  acr revcheck run|status|set|override  central OCSP/CRL revocation checking
"""
import json
import sys

from . import certdata

CMDS = ("smtp", "report", "monitor", "revcheck")


def _filter_args(a):
    a.add_argument("--within", type=int, help="expiring within N days")
    for k in ("status", "customer", "device-type", "manufacturer", "issuer", "key-type", "device", "revocation", "q"):
        a.add_argument(f"--{k}")
    a.add_argument("--fips", choices=["yes", "no"])


def _filters(args) -> dict:
    return certdata.parse_filters({k: getattr(args, k, None) for k in certdata.FILTER_KEYS})


def add_parsers(sub):
    s = sub.add_parser("smtp", help="SMTP settings for reports and alerts").add_subparsers(dest="sub", required=True)
    s.add_parser("status")
    a = s.add_parser("set")
    a.add_argument("--host"); a.add_argument("--port", type=int); a.add_argument("--security", choices=["starttls", "tls", "none"])
    a.add_argument("--username"); a.add_argument("--from", dest="from_addr"); a.add_argument("--to", help="default recipients, comma separated")
    a.add_argument("--password-stdin", action="store_true", help="read the password from stdin (it is never accepted as an argument)")
    a.add_argument("--clear-password", action="store_true"); a.add_argument("--no-verify-tls", action="store_true"); a.add_argument("--verify-tls", action="store_true")
    a.add_argument("--ca-file")
    a = s.add_parser("test"); a.add_argument("--to")

    r = sub.add_parser("report", help="email certificate reports").add_subparsers(dest="sub", required=True)
    a = r.add_parser("send"); _filter_args(a); a.add_argument("--to"); a.add_argument("--format", action="append", choices=["csv", "xlsx"])
    sc = r.add_parser("schedule").add_subparsers(dest="op", required=True)
    sc.add_parser("list")
    a = sc.add_parser("add"); a.add_argument("name"); a.add_argument("--frequency", choices=["daily", "weekly"], default="daily"); a.add_argument("--hour-utc", type=int, default=6)
    a.add_argument("--weekday", type=int, default=0, help="0 = Monday"); _filter_args(a); a.add_argument("--to"); a.add_argument("--format", action="append", choices=["csv", "xlsx"])
    a.add_argument("--enable", action="store_true", help="schedules are created off unless this is given")
    for n in ("enable", "disable", "delete"):
        sc.add_parser(n).add_argument("ref")

    m = sub.add_parser("monitor", help="optional read-only monitoring API").add_subparsers(dest="sub", required=True)
    a = m.add_parser("api"); a.add_argument("state", choices=["on", "off", "status"])
    t = m.add_parser("token").add_subparsers(dest="op", required=True)
    t.add_parser("list")
    a = t.add_parser("create"); a.add_argument("name"); a.add_argument("--scope", action="append", required=True, choices=["read:certs", "read:metrics"])
    a.add_argument("--days", type=int, default=90); a.add_argument("--allow-ip", action="append", default=[], help="source CIDR; repeatable")
    t.add_parser("revoke").add_argument("ref")
    m.add_parser("allowlist").add_argument("cidrs", nargs="*", help="/metrics source networks that need no token (none = clear)")

    v = sub.add_parser("revcheck", help="central OCSP/CRL revocation checks").add_subparsers(dest="sub", required=True)
    a = v.add_parser("run"); a.add_argument("--cert"); a.add_argument("--endpoints", action="store_true", help="also check what each device serves")
    v.add_parser("status")
    a = v.add_parser("set")
    for k in ("enabled", "endpoints", "alert", "auto-renew"):
        a.add_argument(f"--{k}", choices=["on", "off"])
    a.add_argument("--interval-hours", type=int); a.add_argument("--proxy"); a.add_argument("--alert-to")
    a = v.add_parser("override"); a.add_argument("issuer"); a.add_argument("--ocsp-url", default=""); a.add_argument("--crl-url", default="")


def run(args, svc):
    """Returns the JSON-able result (cli.py prints it). Raises SystemExit(2) with a message for bad input."""
    try:
        return _run(args, svc)
    except ValueError as e:
        raise SystemExit(f"error: {e}")


def _run(args, svc):
    if args.cmd == "smtp":
        from .mailer import Mailer
        mail = Mailer(svc)
        if args.sub == "status":
            return mail.config()
        if args.sub == "set":
            pw = sys.stdin.readline().rstrip("\n") if args.password_stdin else None
            return mail.save("cli", host=args.host, port=args.port, security=args.security, username=args.username, password=pw, clear_password=args.clear_password,
                             from_addr=args.from_addr, recipients=args.to, verify_tls=False if args.no_verify_tls else True if args.verify_tls else None, ca_file=args.ca_file)
        return mail.send_test("cli", args.to)
    if args.cmd == "report":
        from .certreport import Reports
        rep = Reports(svc)
        if args.sub == "send":
            return rep.send_now("cli", _filters(args), args.to, args.format or ["csv", "xlsx"])
        if args.op == "list":
            return rep.schedules()
        if args.op == "add":
            return {"id": rep.add_schedule("cli", args.name, args.frequency, args.hour_utc, args.weekday, _filters(args), args.to, args.format or ["csv", "xlsx"], args.enable)}
        if args.op == "delete":
            rep.delete_schedule("cli", args.ref)
        else:
            rep.set_schedule("cli", args.ref, args.op == "enable")
        return "ok"
    if args.cmd == "monitor":
        from .apitokens import Tokens
        tk = Tokens(svc)
        if args.sub == "api":
            if args.state != "status":
                tk.set_enabled("cli", args.state == "on")
            return {"enabled": tk.enabled(), "metrics_allowlist": tk.metrics_allowlist(), "rate_per_min": tk.rate_per_min()}
        if args.sub == "allowlist":
            return {"metrics_allowlist": tk.set_metrics_allowlist("cli", args.cidrs)}
        if args.op == "list":
            return tk.list()
        if args.op == "create":
            return tk.create("cli", args.name, args.scope, args.days, args.allow_ip)
        tk.revoke("cli", args.ref)
        return "ok"
    from .revcheck import RevCheck
    rc = RevCheck(svc)
    if args.sub == "status":
        return {"config": rc.config(), "results": [{k: r[k] for k in ("subject", "source", "status", "code", "method", "reason", "revoked_at", "url", "detail", "checked")} for r in rc.status_rows()]}
    if args.sub == "run":
        if args.cert:
            return rc.check_managed("cli", only=args.cert)
        if args.endpoints:
            return rc.check_endpoints("cli")
        return rc.run("cli")
    if args.sub == "override":
        return rc.set_override("cli", args.issuer, args.ocsp_url, args.crl_url)
    on = lambda v: None if v is None else v == "on"
    return rc.set_config("cli", enabled=on(args.enabled), interval_hours=args.interval_hours, proxy=args.proxy, check_endpoints=on(args.endpoints),
                         alert=on(args.alert), alert_recipients=args.alert_to, auto_renew=on(args.auto_renew))
