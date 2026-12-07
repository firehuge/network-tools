"""Command line: `python -m app.cli <command>`. Secrets (device creds, AWS keys) are read as JSON on stdin,
never from arguments, so they do not land in shell history or `ps` output."""
import argparse
import io
import os
import json
import sys

from . import audit, config
from .db import DB
from .service import Service
from .vault import Vault


def _stdin_json():
    data = sys.stdin.read().strip()
    return json.loads(data) if data else None


def _jarg(value: str):
    """JSON argument, or @path to read it from a file. Windows PowerShell 5.1 strips the double quotes inside native
    command arguments ('{"days":30}' arrives as {days:30}), so @file is the reliable form there."""
    if value.startswith("@"):
        with open(value[1:], encoding="utf-8-sig") as f:
            return json.loads(f.read())
    try:
        return json.loads(value)
    except json.JSONDecodeError as e:
        raise SystemExit(f"acr: invalid JSON argument ({e.msg}). On Windows PowerShell 5.1 put the JSON in a file and pass @file.json") from None


def _update(args):
    """Separate from the Service: it must work even if the vault or DB cannot be opened."""
    import time as _t
    from pathlib import Path
    from . import update as U, version
    if args.enable_gui_install or args.disable_gui_install or args.gui_install_status:
        from . import install_helper as H
        try:
            if args.enable_gui_install:
                return H.enable(args.instance, args.service_unit, args.health_url, args.from_dir)
            if args.disable_gui_install:
                return H.disable(args.instance)
            return H.status_cmd()
        except (H.HelperError, U.UpdateError) as e:
            print(f"GUI install helper: {e}"); return 2
    cfg = config.load()
    if getattr(args, "pre", False):
        os.environ["ACR_UPDATE_PRERELEASE"] = "true"
    kind = args.kind or U.detect_kind()
    cur = version.VERSION
    print(f"installed: {cur} ({kind})")
    stamp = _t.strftime("%Y%m%dT%H%M%S")
    work = Path(cfg.data_dir) / "updates" / stamp
    up = U.Updater(cfg, kind)
    try:
        if args.from_dir:
            new = up.verify_dir(Path(args.from_dir))
            rel_ver = new.version
        else:
            rels = U.list_releases()
            rel = U.latest(rels, cur, args.pin)
            if not rel:
                print("no release found"); return 0
            rel_ver = rel["version"]
        avail = U.newer(rel_ver, cur)
        print(f"latest: {rel_ver}" + ("  (update available)" if avail else "  (up to date)"))
        if avail and not args.from_dir:
            print((rel.get("notes") or "(no release notes)")[:4000] + f"\n{rel.get('url', '')}")
        if args.check_only:
            return 10 if avail else 0
        if kind == "container":
            print("container install: pull the new image tag and recreate the container (docs/UPDATING.md). Run `acr backup` first.")
            return 3
        if not avail and not args.allow_downgrade:
            return 0
        if kind in ("deb", "rpm", "source") and hasattr(os, "geteuid") and os.geteuid() != 0:
            print("run as root (sudo acr update)"); return 2
        if not args.from_dir:
            new = up.fetch_release(rel, work / "new")
        old = None
        if args.rollback_from:
            old = up.verify_dir(Path(args.rollback_from))
        elif not args.from_dir:
            prev = next((r for r in rels if U.parse_version(r["version"]) == U.parse_version(cur)), None)
            if prev:
                try:
                    old = up.fetch_release(prev, work / "old")
                except U.UpdateError as e:
                    print(f"warning: cannot fetch installed version {cur} for rollback: {e}")
        if old is None and not args.force:
            print("refusing: no verified copy of the installed version for a code rollback (use --rollback-from DIR, or --force)")
            return 2
        if not args.yes:
            if not (sys.stdin and sys.stdin.isatty()):
                print(f"Upgrade {cur} -> {new.version} needs confirmation: no terminal to ask on, re-run with --yes"); return 2
            try:
                answer = input(f"Upgrade {cur} -> {new.version} now? A backup is taken first. [y/N] ")
            except (EOFError, KeyboardInterrupt):
                answer = ""
            if answer.strip().lower() != "y":
                print("cancelled"); return 1
        r = up.apply(new, cur, old, work, allow_downgrade=args.allow_downgrade)
        print(json.dumps(r, indent=2))
        return 0 if r["status"] == "updated" else 1
    except U.T.OfflineError as e:
        print(U.T.offline_message(U.spec(), str(e))); return 2
    except U.UpdateError as e:
        print(f"update refused: {e}"); return 2


def main(argv=None):
    p = argparse.ArgumentParser(prog="acr")
    sub = p.add_subparsers(dest="cmd", required=True)
    from .cli_integrations import add_parsers as _integ_parsers
    _integ_parsers(sub)  # smtp / report / monitor / revcheck (optional integrations)
    from .cli_webcert import add_parsers as _webcert_parsers
    _webcert_parsers(sub)  # web-cert: ACR's own web UI certificate
    a = sub.add_parser("add-issuer"); a.add_argument("name"); a.add_argument("kind", choices=["acme", "adcs", "localca", "opensslca", "vault-pki", "aws-pca", "ejbca", "keyfactor", "digicert", "sectigo", "venafi-tpp"]); a.add_argument("--settings", default="{}"); a.add_argument("--secret-stdin", action="store_true")
    a = sub.add_parser("add-cert"); a.add_argument("name"); a.add_argument("issuer"); a.add_argument("cn"); a.add_argument("--san", action="append", default=[]); a.add_argument("--key", default="ec256", help="encryption level id (see `acr levels`)"); a.add_argument("--profile", default=""); a.add_argument("--key-exception", default=None, help="reason, required for the rsa2048 baseline level")
    a = sub.add_parser("add-device"); a.add_argument("name"); a.add_argument("kind"); a.add_argument("host"); a.add_argument("--port", type=int); a.add_argument("--settings", default="{}"); a.add_argument("--creds-stdin", action="store_true")
    a = sub.add_parser("set-creds"); a.add_argument("device")
    a = sub.add_parser("set-device-settings", help="merge JSON into a device's settings (null removes a key); --pem-file KEY=PATH reads a PEM into KEY")
    a.add_argument("device"); a.add_argument("--settings", default="{}"); a.add_argument("--pem-file", action="append", default=[])
    a = sub.add_parser("add-target"); a.add_argument("cert"); a.add_argument("device"); a.add_argument("--binding", default="{}"); a.add_argument("--live", action="store_true")
    a = sub.add_parser("issue"); a.add_argument("cert")
    a = sub.add_parser("deploy"); a.add_argument("target", type=int); a.add_argument("--live", action="store_true")
    a = sub.add_parser("inventory"); a.add_argument("device")
    a = sub.add_parser("preflight"); a.add_argument("device")
    a = sub.add_parser("update", help="check for / install a signed ACR release (never automatic)")
    a.add_argument("--check-only", action="store_true"); a.add_argument("--version", dest="pin", help="install this exact version")
    a.add_argument("--pre", action="store_true", help="include pre-releases (a beta install already does)")
    a.add_argument("--from", dest="from_dir", help="offline: directory with release.json, SHA256SUMS, SHA256SUMS.sig and the package")
    a.add_argument("--rollback-from", help="offline: directory with the currently installed release (for rollback)")
    a.add_argument("--yes", action="store_true", help="do not ask for confirmation"); a.add_argument("--allow-downgrade", action="store_true")
    a.add_argument("--force", action="store_true", help="continue without a verified copy of the installed version (no code rollback)")
    a.add_argument("--kind", choices=["deb", "rpm", "msi", "source", "checkout", "container"], help="override install-type detection")
    a.add_argument("--enable-gui-install", action="store_true", help="once, as root: turn on the GUI Install button (root helper, systemd)")
    a.add_argument("--disable-gui-install", action="store_true", help="as root: turn the GUI Install button off again")
    a.add_argument("--gui-install-status", action="store_true", help="show the GUI install helper state")
    a.add_argument("--instance", help="helper instance name (default: from the service unit)")
    a.add_argument("--service-unit", help="systemd unit that runs this ACR (default: acr.service, or detected for a checkout)")
    a.add_argument("--health-url", help="local /healthz URL (default: from the unit's ACR_PORT / ACR_TLS_CERT)")
    sub.add_parser("migrate", help="apply database migrations and check integrity (used by acr update)")
    sub.add_parser("run-once"); sub.add_parser("audit-verify"); sub.add_parser("list")
    a = sub.add_parser("check-issuer"); a.add_argument("issuer")
    a = sub.add_parser("dns-a"); a.add_argument("pairs", nargs="+", help="name=ip"); a.add_argument("--zone", default="")
    a = sub.add_parser("add-window", help="maintenance window; spec JSON (oneoff start/end or recurring days/start/duration_minutes/tz or cron)"); a.add_argument("name"); a.add_argument("spec")
    a = sub.add_parser("set-policy", help="scope global|group|device|cert|binding"); a.add_argument("scope"); a.add_argument("ref", nargs="?"); a.add_argument("policy", help='JSON, e.g. {"renew_before_days":20,"windows":["sun"]}')
    a = sub.add_parser("add-group"); a.add_argument("name"); a.add_argument("--rules", default="{}"); a.add_argument("--description", default="")
    a = sub.add_parser("group-add"); a.add_argument("group"); a.add_argument("--cert"); a.add_argument("--target", type=int)
    a = sub.add_parser("set-exposure"); a.add_argument("scope", choices=["cert", "binding"]); a.add_argument("ref"); a.add_argument("exposure", choices=["external", "internal", "auto"])
    a = sub.add_parser("schedule", help="bindings with next renewal/deploy"); a.add_argument("--exposure"); a.add_argument("--issuer-type"); a.add_argument("--group")
    sub.add_parser("refresh-exposure")
    a = sub.add_parser("renew-now", help="issue + deploy now, bypassing windows; needs --yes")
    a.add_argument("--cert", action="append", default=[]); a.add_argument("--target", type=int, action="append", default=[]); a.add_argument("--group"); a.add_argument("--yes", action="store_true")
    a = sub.add_parser("rbac", help="on|off (off = single admin, default)"); a.add_argument("state", choices=["on", "off"])
    a = sub.add_parser("approvals", help="on|off, or 'list'"); a.add_argument("state", choices=["on", "off", "list"])
    a = sub.add_parser("add-team"); a.add_argument("name")
    a = sub.add_parser("add-user", help="password on stdin"); a.add_argument("username"); a.add_argument("role"); a.add_argument("--team", action="append", default=[])
    a = sub.add_parser("set-user"); a.add_argument("username"); a.add_argument("--role"); a.add_argument("--team", action="append"); a.add_argument("--disable", action="store_true"); a.add_argument("--enable", action="store_true")
    a = sub.add_parser("passwd", help="set a user's password (on stdin)"); a.add_argument("username")
    a = sub.add_parser("delete-user", help="remove a user; needs --yes"); a.add_argument("username"); a.add_argument("--yes", action="store_true")
    a = sub.add_parser("set-owner"); a.add_argument("kind", choices=["cert", "device"]); a.add_argument("ref"); a.add_argument("team", nargs="?")
    a = sub.add_parser("decide", help="approve/reject/override a request as the local admin"); a.add_argument("id", type=int); a.add_argument("decision", choices=["approve", "reject", "override"]); a.add_argument("--note", default="")
    a = sub.add_parser("rollback", help="undo the last deploy of a target (rebind what was there before); needs --yes"); a.add_argument("target", type=int); a.add_argument("--yes", action="store_true")
    a = sub.add_parser("export", help="export a certificate (key formats: password on stdin, admin only, audited)"); a.add_argument("cert"); a.add_argument("--format", required=True); a.add_argument("--out", required=True); a.add_argument("--legacy", action="store_true"); a.add_argument("--version", type=int)
    a = sub.add_parser("export-all", help="encrypted archive of every stored private key (password on stdin, or --recipient; audited)")
    a.add_argument("--out", required=True); a.add_argument("--recipient", default="", help="X25519 public key (acr-backup-x25519:... text or file); omit to use a password on stdin")
    a.add_argument("--force", action="store_true")
    a = sub.add_parser("export-decrypt", help="decrypt an export-all archive offline (password on stdin, or --key for public-key mode)")
    a.add_argument("--in", dest="src", required=True); a.add_argument("--out", required=True)
    a.add_argument("--key", default="", help="X25519 private key PEM (public-key mode)")
    a.add_argument("--force", action="store_true")
    a = sub.add_parser("generate-csr", help="new key kept in ACR, CSR to --out"); a.add_argument("cert"); a.add_argument("--out", required=True)
    a = sub.add_parser("import-signed", help="store a certificate signed from generate-csr"); a.add_argument("cert"); a.add_argument("file")
    a = sub.add_parser("sign-csr", help="sign a device-generated CSR with the certificate's issuer"); a.add_argument("cert"); a.add_argument("csr"); a.add_argument("--out", required=True)
    sub.add_parser("keystore-status", help="key-storage mode, KEK id, how many secrets use each format")
    a = sub.add_parser("keystore-rewrap", help="re-encrypt every secret under the current KEK"); a.add_argument("--from-key-file", help="old software master key (KEK rotation or moving to pkcs11/tpm)")
    a = sub.add_parser("keystore-init", help="create the AES-256 KEK on a PKCS#11 token (ACR_PKCS11_* env)")
    a = sub.add_parser("backup-keygen", help="make the backup KEK (X25519); keep the private key OFF this host"); a.add_argument("--private-out", required=True)
    a = sub.add_parser("backup", help="encrypted DB + vault-key backup to the KEK public key"); a.add_argument("--recipient", default=os.environ.get("ACR_BACKUP_RECIPIENT", "")); a.add_argument("--out", default=os.environ.get("ACR_BACKUP_DIR", "")); a.add_argument("--keep", type=int, default=14); a.add_argument("--only", choices=["db", "key"])
    a = sub.add_parser("restore", help="decrypt + verify a backup into a data dir (needs the KEK private key)"); a.add_argument("--identity", required=True); a.add_argument("--db", required=True); a.add_argument("--key"); a.add_argument("--to", required=True); a.add_argument("--force", action="store_true")
    a = sub.add_parser("scan", help="TLS certificate discovery on allow-listed subnets (ACR_SCAN_ALLOW)"); a.add_argument("targets", nargs="+"); a.add_argument("--ports", default=""); a.add_argument("--sni", action="append", default=[]); a.add_argument("--rate", type=float, default=10.0); a.add_argument("--timeout", type=float, default=3.0)
    a = sub.add_parser("ct-check", help="Certificate Transparency (crt.sh) for a domain; lists certs ACR did not issue"); a.add_argument("domain")
    a = sub.add_parser("ct-ack", help="acknowledge an expected CT entry"); a.add_argument("id", type=int); a.add_argument("--note", required=True)
    a = sub.add_parser("revoke", help="revoke a certificate version at its CA; needs --yes"); a.add_argument("cert"); a.add_argument("--reason", default="unspecified"); a.add_argument("--version", type=int); a.add_argument("--mark-only", action="store_true"); a.add_argument("--yes", action="store_true")
    a = sub.add_parser("revocation-check", help="OCSP/CRL status of deployed (default) or latest versions"); a.add_argument("--latest", action="store_true")
    a = sub.add_parser("ha-status", help="this node's HA role and the peer/lease state")
    a = sub.add_parser("levels", help="encryption levels and which device types/versions take them"); a.add_argument("--kind", action="append", default=[]); a.add_argument("--version", default=""); a.add_argument("--fips", action="store_true"); a.add_argument("--json", action="store_true")
    a = sub.add_parser("level-test", help="issue one cert per level and deploy it to each device; prints a pass/fail matrix")
    a.add_argument("--issuer", required=True); a.add_argument("--device", action="append", required=True); a.add_argument("--levels", default="all", help="comma list or all")
    a.add_argument("--cn", default="level-test.lab.test"); a.add_argument("--san", action="append", default=[]); a.add_argument("--binding", default="{}"); a.add_argument("--live", action="store_true"); a.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    if args.cmd == "backup-keygen":
        from .backup import keygen
        print(keygen(args.private_out)); return 0
    if args.cmd == "restore":
        from .backup import restore
        print(json.dumps(restore(args.identity, args.db, args.key, args.to, args.force), indent=2)); return 0
    if args.cmd == "export-decrypt":
        from .export import ExportDenied, decrypt_export, write_export
        import zipfile
        blob = open(args.src, "rb").read()
        pw = "" if args.key else sys.stdin.readline().rstrip("\n")
        try:
            hd, zdata = decrypt_export(blob, pw, args.key)
        except ExportDenied as e:
            print(str(e), file=sys.stderr); return 2
        os.makedirs(args.out, mode=0o700, exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(zdata)) as z:
            # extract file-by-file so we can set 0600 and refuse path traversal
            for info in z.infolist():
                name = info.filename
                if name.endswith("/") or ".." in name.split("/") or name.startswith("/"):
                    continue
                dest = os.path.join(args.out, name)
                os.makedirs(os.path.dirname(dest) or args.out, mode=0o700, exist_ok=True)
                write_export(dest, z.read(info), args.force)
        print(json.dumps({"written": args.out, "header": {k: hd.get(k) for k in ("kind", "mode", "created", "count", "skipped", "recipient") if k in hd}})); return 0
    if args.cmd == "update":
        return _update(args)
    cfg = config.load()
    if args.cmd == "migrate":
        d = DB(cfg.db_path)  # opening the DB applies pending migrations (additive only)
        ok = d.q("PRAGMA integrity_check", one=True)
        res = list(ok.values())[0] if ok else "?"
        print(json.dumps({"db": str(cfg.db_path), "integrity": res}))
        return 0 if res == "ok" else 1
    if args.cmd == "backup":
        from .backup import backup
        rec = args.recipient
        if rec and os.path.exists(rec):
            rec = open(rec).read()
        if not rec or not args.out:
            raise SystemExit("set --recipient (public key text or file) and --out (or ACR_BACKUP_RECIPIENT / ACR_BACKUP_DIR)")
        files = backup(cfg, rec, args.out, args.keep, (args.only,) if args.only else ("db", "key"))
        print(json.dumps({"written": files})); return 0
    if args.cmd == "levels":
        from . import levels as L
        kinds = args.kind or ["panos", "f5", "fortigate", "sshfiles"]
        rows = L.matrix({k: {"kind": k, "version": args.version, "fips_cc": args.fips} for k in kinds})
        if args.json:
            print(json.dumps({"levels": {k: vars(v) for k, v in L.LEVELS.items()}, "matrix": rows}, indent=2)); return 0
        print(f"{'level':16} {'label':38} {'bits':>4} {'FIPS':5} {'CNSA':4} " + " ".join(f"{k:10}" for k in kinds))
        for r in rows:
            lv = L.LEVELS[r["level"]]
            print(f"{lv.id:16} {lv.label:38} {lv.security_bits:>4} {'yes' if lv.fips_approved else 'no':5} {lv.cnsa or '-':4} " + " ".join(f"{r[k][0]:10}" for k in kinds))
        print()
        for r in rows:
            for k in kinds:
                if r[k][0] != L.YES:
                    print(f"  {r['level']} on {k}: {r[k][1]}")
        return 0
    if args.cmd == "ha-status":
        from .ha import status
        print(json.dumps(status(cfg), indent=2)); return 0
    db = DB(cfg.db_path)
    svc = Service(db, Vault.from_settings(cfg), cfg)
    out = None
    from .cli_integrations import CMDS as _INTEG, run as _integ_run
    if args.cmd in _INTEG:
        print(json.dumps(_integ_run(args, svc), indent=2, default=str)); return 0
    if args.cmd == "web-cert":
        from .cli_webcert import run as _wc_run
        print(json.dumps(_wc_run(args, svc), indent=2, default=str)); return 0
    if args.cmd == "export-all":
        from .export import ExportDenied, Exporter, write_export
        ex, prin = Exporter(svc), svc.principal("cli")
        rec = args.recipient
        if rec and os.path.exists(rec):
            rec = open(rec).read()
        pw = "" if rec else sys.stdin.readline().rstrip("\n")
        try:
            fname, data, _, manifest = ex.export_all(prin, password=pw, recipient=rec)
        except ExportDenied as e:
            print(str(e), file=sys.stderr); return 2
        write_export(args.out, data, args.force)
        print(json.dumps({"written": args.out, "bytes": len(data), "count": manifest["count"], "skipped": manifest["skipped"]})); return 0
    if args.cmd in ("export", "generate-csr", "import-signed", "sign-csr"):
        import os as _os
        from .export import KEY_FORMATS, Exporter
        ex, p = Exporter(svc), svc.principal("cli")
        if args.cmd == "export":
            pw = sys.stdin.readline().rstrip("\n") if args.format in KEY_FORMATS else ""
            fname, data, _, warns = ex.export(p, args.cert, args.format, pw, args.legacy, args.version)
        elif args.cmd == "generate-csr":
            data, warns = ex.generate_csr(p, args.cert), []
        elif args.cmd == "sign-csr":
            leaf, chain = ex.sign_device_csr(p, args.cert, open(args.csr, "rb").read())
            data, warns = leaf.rstrip(b"\n") + b"\n" + chain, []
        else:
            print(json.dumps({"version": ex.import_signed(p, args.cert, open(args.file, "rb").read())})); return 0
        fd = _os.open(args.out, _os.O_WRONLY | _os.O_CREAT | _os.O_TRUNC, 0o600)
        with _os.fdopen(fd, "wb") as f:
            f.write(data)
        for w in warns:
            print("WARNING:", w, file=sys.stderr)
        print(json.dumps({"written": args.out, "bytes": len(data)})); return 0
    if args.cmd == "rollback":
        if not args.yes:
            print("refusing without --yes (this changes the device)"); return 2
        out = svc.rollback_target(args.target)
        print(json.dumps(out, indent=2)); return 0
    if args.cmd == "add-issuer":
        out = svc.add_issuer(args.name, args.kind, _jarg(args.settings), _stdin_json() if args.secret_stdin else None)
    elif args.cmd == "add-cert":
        out = svc.add_cert(args.name, args.issuer, args.cn, args.san, args.key, args.profile, key_exception=args.key_exception)
    elif args.cmd == "level-test":
        from .leveltest import level_test, render
        res = level_test(svc, args.issuer, args.device, [x.strip() for x in args.levels.split(",") if x.strip()], args.cn, args.san,
                         _jarg(args.binding), args.live, log=lambda m: print(m, file=sys.stderr))
        print(json.dumps(res, indent=2) if args.json else render(res)); return 0
    elif args.cmd == "add-device":
        out = svc.add_device(args.name, args.kind, args.host, args.port, _jarg(args.settings), _stdin_json() if args.creds_stdin else None)
    elif args.cmd == "set-device-settings":
        ch = _jarg(args.settings)
        for kv in args.pem_file:
            k, _, path = kv.partition("=")
            ch[k] = open(path).read()
        out = sorted(svc.set_device_settings(args.device, ch))
    elif args.cmd == "set-creds":
        svc.set_device_creds(args.device, _stdin_json()); out = "ok"
    elif args.cmd == "add-target":
        out = svc.add_target(args.cert, args.device, _jarg(args.binding), dry_run=not args.live)
    elif args.cmd == "issue":
        out = svc.issue(args.cert, actor="cli")
        if out:
            import json as _j
            r = db.q("SELECT steps FROM runs WHERE kind='issue' ORDER BY id DESC LIMIT 1", one=True)
            print("\n".join(_j.loads(r["steps"])))
    elif args.cmd == "deploy":
        r = svc.deploy(args.target, dry_run=not args.live, actor="cli")
        print("\n".join(r["steps"]))
        out = {k: v for k, v in r.items() if k != "steps"}
    elif args.cmd == "inventory":
        out = svc.inventory(args.device, actor="cli")
    elif args.cmd == "preflight":
        d = svc._device(args.device)
        out = svc.adapter(d, print).preflight()
    elif args.cmd == "run-once":
        from . import ha
        if not ha.scheduler_allowed():
            raise SystemExit("this node is an HA standby (ACR_HA_ROLE=standby): it does not issue or deploy")
        out = svc.run_once(actor="cli")
    elif args.cmd == "scan":
        from .discovery import scan
        out = scan(db, args.targets, [int(x) for x in args.ports.split(",") if x] or None, args.sni, args.rate, args.timeout, log=print)
        out["endpoints"] = [{k: e[k] for k in ("host", "port", "sni", "subject", "not_after", "managed_cert")} for e in out["endpoints"]]
        audit.record(db, "cli", "discovery.scan", ",".join(args.targets), {"probed": out["probed"], "found": out["found"]})
    elif args.cmd == "ct-check":
        from . import ct
        out = ct.check(db, args.domain)
    elif args.cmd == "ct-ack":
        from . import ct
        ct.ack(db, args.id, args.note); audit.record(db, "cli", "ct.ack", str(args.id), {"note": args.note}); out = {"acknowledged": args.id}
    elif args.cmd == "revoke":
        if not args.yes:
            raise SystemExit("revocation cannot be undone; add --yes")
        out = svc.revoke(args.cert, args.reason, args.version, args.mark_only)
    elif args.cmd == "revocation-check":
        from .revocation import check_managed
        out = [{k: r[k] for k in ("cert", "version", "status")} | {"checks": [f"{c['method']}:{c['status']}" for c in r["checks"]]} for r in check_managed(db, versions="latest" if args.latest else "deployed")]
    elif args.cmd == "audit-verify":
        out = audit.verify(db)
    elif args.cmd == "check-issuer":
        row = db.q("SELECT id FROM issuers WHERE name=?", (args.issuer,), one=True)
        out = svc.issuer_obj(row["id"]).check()
    elif args.cmd == "list":
        out = {"issuers": db.q("SELECT id,name,kind,settings FROM issuers"), "certs": db.q("SELECT id,name,common_name,sans FROM certificates"),
               "devices": db.q("SELECT id,name,kind,host,port,settings FROM devices"),
               "targets": db.q("SELECT id,cert_id,device_id,binding,dry_run,deployed_object,last_status,objects FROM targets")}
    elif args.cmd == "dns-a":
        from .dnsrecords import upsert_a
        pairs = dict(x.split("=", 1) for x in args.pairs)
        out = upsert_a(args.zone or cfg.route53_zone_id, pairs)
    elif args.cmd == "add-window":
        out = svc.add_window(args.name, _jarg(args.spec), actor="cli")
    elif args.cmd == "set-policy":
        svc.set_policy(args.scope, args.ref, _jarg(args.policy), actor="cli"); out = "ok"
    elif args.cmd == "add-group":
        out = svc.add_group(args.name, _jarg(args.rules), args.description, actor="cli")
    elif args.cmd == "group-add":
        svc.group_add_member(args.group, cert=args.cert, target=args.target, actor="cli"); out = "ok"
    elif args.cmd == "set-exposure":
        svc.set_exposure(args.scope, args.ref, None if args.exposure == "auto" else args.exposure, actor="cli"); out = "ok"
    elif args.cmd == "schedule":
        out = [{k: r[k] for k in ("target", "device", "binding", "binding_name", "cert", "exposure", "issuer_type", "groups", "expires", "renew_at", "next_deploy", "pending", "warnings")}
               for r in svc.schedule_overview(args.exposure, args.issuer_type, args.group)]
    elif args.cmd == "refresh-exposure":
        out = svc.refresh_exposure(actor="cli")
    elif args.cmd == "renew-now":
        out = svc.renew_now(certs=args.cert, targets=args.target, group=args.group, actor="cli", confirm=args.yes)
        if not args.yes:
            print("Not run. This would renew and deploy immediately, outside maintenance windows. Re-run with --yes to confirm.")
    elif args.cmd == "rbac":
        svc.set_setting("rbac", args.state); out = args.state
    elif args.cmd == "approvals":
        out = db.q("SELECT id,action,payload,team,requested_by,reason,status,decided_by,created FROM approvals ORDER BY id DESC LIMIT 50") if args.state == "list" else (svc.set_setting("approvals", args.state) or args.state)
    elif args.cmd == "add-team":
        out = svc.add_team(args.name)
    elif args.cmd == "add-user":
        out = svc.add_user(args.username, sys.stdin.readline().rstrip("\n"), args.role, args.team)
    elif args.cmd == "set-user":
        svc.set_user(args.username, role=args.role, teams=args.team, disabled=True if args.disable else (False if args.enable else None)); out = "ok"
    elif args.cmd == "passwd":
        svc.reset_password(args.username, sys.stdin.readline().rstrip("\n"), actor="cli"); out = "ok"
    elif args.cmd == "delete-user":
        if not args.yes:
            print("Not run. Re-run with --yes to delete the user.")
            return 0
        svc.delete_user(args.username, actor="cli"); out = "ok"
    elif args.cmd == "set-owner":
        svc.set_owner(args.kind, args.ref, args.team); out = "ok"
    elif args.cmd == "decide":
        out = svc.decide(svc.principal("cli"), args.id, args.decision != "reject", args.note, override=args.decision == "override")
    elif args.cmd == "keystore-status":
        from .vault import all_secret_columns
        out = {**svc.vault.describe(), "secrets": {}}
        for t, col in all_secret_columns(db):
            for r in db.q(f"SELECT substr({col},1,3) f, COUNT(*) n FROM {t} WHERE {col} IS NOT NULL GROUP BY f"):
                out["secrets"][f"{t}.{col}:{r['f']}"] = r["n"]
    elif args.cmd == "keystore-rewrap":
        from pathlib import Path
        from .vault import rewrap
        old = Vault(Path(args.from_key_file).read_bytes()) if args.from_key_file else svc.vault
        n = rewrap(db, old, svc.vault)
        audit.record(db, "cli", "keystore.rewrap", svc.vault.kek.kid, {"count": n, "mode": svc.vault.mode, "from": old.kek.kid})
        out = {"rewrapped": n, "kek_id": svc.vault.kek.kid}
    elif args.cmd == "keystore-init":
        pass  # os imported at module level
        from pathlib import Path
        from .vault import Pkcs11KEK
        pin = os.environ.get("ACR_PKCS11_PIN") or Path(os.environ["ACR_PKCS11_PIN_FILE"]).read_text().strip()
        Pkcs11KEK.create_key(os.environ["ACR_PKCS11_LIB"], os.environ["ACR_PKCS11_TOKEN"], os.environ.get("ACR_PKCS11_KEY", "acr-kek"), pin)
        audit.record(db, "cli", "keystore.init", os.environ["ACR_PKCS11_TOKEN"], {"key": os.environ.get("ACR_PKCS11_KEY", "acr-kek")})
        out = "created"
    print(json.dumps(out, indent=2, default=str))


if __name__ == "__main__":
    sys.exit(main())
