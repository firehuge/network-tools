"""Orchestration: issue -> deploy -> verify -> rollback, plus inventory and the renewal loop.

Deploy safety rules (in this order):
  1. Global ACR_DRY_RUN_ONLY or target.dry_run -> only print the plan.
  2. Import under a NEW name; never overwrite the certificate in use.
  3. Read the object back; stop if the fingerprint does not match.
  4. Bind + commit, then check the management path still answers and (if set) that the service presents
     the new leaf. Any failure -> rebind the previous certificate and commit (rollback).
  5. Keep the previous ACR object for manual rollback; delete only older ACR-created objects.
"""
import datetime as _dt
import json
import socket
import traceback

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import audit, certs, cryptopolicy, levels
from .adapters import AdapterError, get as get_adapter
from .issuers import IssuerError, PendingIssue, build as build_issuer
from .rbac import RBAC
from .reports import Reporting
from .scheduling import Scheduling
from .sources import Sources
from .util import now, now_iso, object_name, parse_iso


class Service(Scheduling, RBAC, Reporting, Sources):
    def __init__(self, db, vault, cfg):
        self.db, self.vault, self.cfg = db, vault, cfg

    # --- records ------------------------------------------------------------------------------
    def add_issuer(self, name, kind, settings=None, secret=None, actor="cli"):
        iid = self.db.ex("INSERT INTO issuers(name,kind,settings,secret_enc,created) VALUES(?,?,?,?,?)",
                         (name, kind, json.dumps(settings or {}), self.vault.seal_json(secret) if secret else None, now_iso()))
        audit.record(self.db, actor, "issuer.add", name, {"kind": kind, "settings": settings or {}})
        return iid

    def add_cert(self, name, issuer, common_name, sans=(), key_type="ec256", profile="", renew_before_days=None, actor="cli",
                 key_exception: str | None = None):
        warn = cryptopolicy.check_key_type(key_type, allow_exception=bool(key_exception))
        iss = self.db.q("SELECT id FROM issuers WHERE name=? OR id=?", (issuer, issuer), one=True)
        if not iss:
            raise ValueError(f"no issuer {issuer}")
        cid = self.db.ex("INSERT INTO certificates(name,issuer_id,common_name,sans,key_type,profile,renew_before_days,key_exception,created) VALUES(?,?,?,?,?,?,?,?,?)",
                         (name, iss["id"], common_name, json.dumps(list(sans)), key_type, profile, renew_before_days,
                          key_exception if warn else None, now_iso()))
        audit.record(self.db, actor, "cert.add", name, {"cn": common_name, "sans": list(sans), "issuer": issuer, "key": key_type,
                                                        **({"key_exception": key_exception, "policy_warning": warn} if warn else {})})
        return cid

    def add_device(self, name, kind, host, port=None, settings=None, creds=None, verify_tls=False, actor="cli"):
        get_adapter(kind)
        did = self.db.ex("INSERT INTO devices(name,kind,host,port,settings,creds_enc,verify_tls,created) VALUES(?,?,?,?,?,?,?,?)",
                         (name, kind, host, port, json.dumps(settings or {}), self.vault.seal_json(creds) if creds else None, int(verify_tls), now_iso()))
        audit.record(self.db, actor, "device.add", name, {"kind": kind, "host": host, "settings": settings or {}})
        return did

    def set_device_creds(self, device, creds, actor="cli"):
        d = self._device(device)
        self.db.ex("UPDATE devices SET creds_enc=? WHERE id=?", (self.vault.seal_json(creds), d["id"]))
        audit.record(self.db, actor, "device.creds", d["name"], {"fields": sorted(creds)})

    def set_device_settings(self, device, changes: dict, actor="cli"):
        """Merge keys into a device's settings (a None value removes the key). PEM values are audited by key name only."""
        d = self._device(device)
        cur = json.loads(d["settings"] or "{}")
        for k, v in changes.items():
            if v is None:
                cur.pop(k, None)
            else:
                cur[k] = v
        self.db.ex("UPDATE devices SET settings=? WHERE id=?", (json.dumps(cur), d["id"]))
        audit.record(self.db, actor, "device.settings", d["name"], {"keys": sorted(changes)})
        return cur

    def add_target(self, cert, device, binding=None, dry_run=True, actor="cli"):
        c, d = self._cert(cert), self._device(device)
        tid = self.db.ex("INSERT INTO targets(cert_id,device_id,binding,dry_run) VALUES(?,?,?,?)",
                         (c["id"], d["id"], json.dumps(binding or {}, sort_keys=True), int(dry_run)))
        audit.record(self.db, actor, "target.add", f"{c['name']} -> {d['name']}", {"binding": binding or {}, "dry_run": dry_run})
        return tid

    def _cert(self, ref):
        r = self.db.q("SELECT * FROM certificates WHERE name=? OR id=?", (ref, ref), one=True)
        if not r:
            raise ValueError(f"no certificate {ref}")
        return r

    def _device(self, ref):
        r = self.db.q("SELECT * FROM devices WHERE name=? OR id=?", (ref, ref), one=True)
        if not r:
            raise ValueError(f"no device {ref}")
        return r

    def issuer_obj(self, issuer_id):
        row = self.db.q("SELECT * FROM issuers WHERE id=?", (issuer_id,), one=True)
        secret = self.vault.open_json(row["secret_enc"]) if row["secret_enc"] else {}
        if row.get("enabled", 1) == 0:
            raise IssuerError(f"certificate source {row['name']} is turned off (Settings > Certificate sources)")
        settings = json.loads(row["settings"])
        injected = bool(settings.get("dns_account"))
        if injected:  # GUI DNS account: provider + secret come from dns_accounts, never copied into the issuer row
            try:
                settings, secret = self.resolve_dns_account(settings, secret)
            except ValueError as e:
                raise IssuerError(str(e)) from e

        def save(sec):
            if injected:
                sec = {k: v for k, v in sec.items() if k != "dns_secret"}
            self.db.ex("UPDATE issuers SET secret_enc=? WHERE id=?", (self.vault.seal_json(sec), issuer_id))
        return build_issuer(row["kind"], row["name"], settings, secret, self.cfg, save)

    def revoke(self, cert_ref, reason="unspecified", version_id=None, mark_only=False, actor="cli", log=print):
        """Revoke one version at its CA (or only record it with mark_only) and audit it. Re-issue + redeploy
        separately (`acr renew-now --cert ...`) so a compromised key is replaced on every binding."""
        from .revocation import REASONS
        if reason not in REASONS:
            raise ValueError(f"reason must be one of {', '.join(REASONS)}")
        c = self._cert(cert_ref)
        v = self.db.q("SELECT * FROM cert_versions WHERE id=? AND cert_id=?", (version_id, c["id"]), one=True) if version_id \
            else self.latest_version(c["id"])
        if not v:
            raise ValueError("no such version")
        if v["revoked_at"]:
            return {"version": v["id"], "already_revoked": v["revoked_at"]}
        if not mark_only:
            self.issuer_obj(c["issuer_id"]).revoke(v["cert_pem"].encode(), reason, log)
        now = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
        self.db.ex("UPDATE cert_versions SET revoked_at=?, revoke_reason=? WHERE id=?", (now, reason, v["id"]))
        deployed = [t["id"] for t in self.db.q("SELECT id FROM targets WHERE deployed_version=? AND enabled=1", (v["id"],))]
        audit.record(self.db, actor, "cert.revoked", c["name"], {"version": v["id"], "serial": v["serial"], "reason": reason,
                                                               "at_ca": not mark_only, "still_deployed_on": deployed})
        return {"version": v["id"], "serial": v["serial"], "revoked_at": now, "at_ca": not mark_only, "still_deployed_on": deployed,
                "next": "acr renew-now --cert %s --yes" % c["name"] if deployed else ""}

    def adapter(self, device_row, log):
        cls = get_adapter(device_row["kind"])
        creds = self.vault.open_json(device_row["creds_enc"]) if device_row["creds_enc"] else {}
        ad = cls(device_row["host"], device_row["port"], creds, json.loads(device_row["settings"]), bool(device_row["verify_tls"]), log)
        if hasattr(ad, "svc"):
            ad.svc = self  # the built-in 'acr-self' adapter (ACR's own web certificate) records history and audit through the service
        return ad

    # --- issuance -----------------------------------------------------------------------------
    def latest_version(self, cert_id):
        return self.db.q("SELECT * FROM cert_versions WHERE cert_id=? ORDER BY id DESC LIMIT 1", (cert_id,), one=True)

    def issue(self, cert_ref, actor="scheduler"):
        c = self._cert(cert_ref)
        steps = []
        log = lambda m: steps.append(m)
        run = self.db.ex("INSERT INTO runs(kind,cert_id,started,status) VALUES('issue',?,?,'running')", (c["id"], now_iso()))
        try:
            # a request that went 'pending' at the CA was made with this key: reuse it when collecting
            key = certs.load_key(self.vault.open(c["pending_key_enc"])) if c["pending_key_enc"] else certs.new_key(c["key_type"])
            names = [c["common_name"]] + [s for s in json.loads(c["sans"]) if s != c["common_name"]]
            csr = certs.make_csr(key, c["common_name"], names, level=c["key_type"])
            iss = self.issuer_obj(c["issuer_id"])
            out = iss.issue(csr, names, c["profile"], log=log)
            ci = certs.info(out.cert_pem)
            if not certs.key_matches(out.cert_pem, key):
                raise IssuerError("the CA returned a certificate whose public key does not match the request key")
            if c["pending_key_enc"]:
                self.db.ex("UPDATE certificates SET pending_key_enc=NULL WHERE id=?", (c["id"],))
            renew_at, ari_s, ari_e, next_check = iss.renewal_window(out.cert_pem + out.chain_pem, c["renew_before_days"])
            vid = self.db.ex("""INSERT INTO cert_versions(cert_id,serial,sha256,not_before,not_after,cert_pem,chain_pem,key_enc,
                                ari_start,ari_end,renew_at,ari_checked,issued) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                             (c["id"], ci.serial, ci.sha256, ci.not_before.isoformat(), ci.not_after.isoformat(), out.cert_pem.decode(),
                              out.chain_pem.decode(), self.vault.seal(certs.key_pem(key)), ari_s and ari_s.isoformat(),
                              ari_e and ari_e.isoformat(), renew_at.isoformat(), next_check and next_check.isoformat(), now_iso()))
            log(f"stored version {vid}: serial {ci.serial}, expires {ci.not_after:%Y-%m-%d %H:%M} UTC, renew at {renew_at:%Y-%m-%d %H:%M} UTC")
            self._finish(run, "ok", steps)
            audit.record(self.db, actor, "cert.issued", c["name"], {"version": vid, "serial": ci.serial, "sha256": ci.sha256,
                                                                   "not_after": ci.not_after.isoformat(), "issuer": iss.name})
            return vid
        except PendingIssue as e:
            if not c["pending_key_enc"]:
                self.db.ex("UPDATE certificates SET pending_key_enc=? WHERE id=?", (self.vault.seal(certs.key_pem(key)), c["id"]))
            self._finish(run, "pending", steps, str(e))
            audit.record(self.db, actor, "cert.pending", c["name"], {"request_id": e.request_id})
            return None
        except Exception as e:
            self._finish(run, "failed", steps, f"{type(e).__name__}: {e}")
            audit.record(self.db, actor, "cert.issue_failed", c["name"], {"error": f"{type(e).__name__}: {e}"[:500]})
            raise

    def _finish(self, run, status, steps, error=None):
        self.db.ex("UPDATE runs SET finished=?, status=?, steps=?, error=? WHERE id=?", (now_iso(), status, json.dumps(steps), error, run))

    def bundle(self, cert_row, version_row, when=None):
        name = object_name("acr", cert_row["name"], when or parse_iso(version_row["issued"]), version_row["id"])
        dev = (version_row["key_enc"] or "").startswith("device:")
        return certs.Bundle(name=name, cert_pem=version_row["cert_pem"].encode(), chain_pem=version_row["chain_pem"].encode(),
                            key_pem=b"" if dev else self.vault.open(version_row["key_enc"]), label=cert_row["name"])

    def _device_key_version(self, c, d, ad, log, actor):
        """Device-side key generation: the device makes the key + CSR, ACR's issuer signs it, the device
        imports the signed certificate onto its own key. The private key never leaves the device."""
        if not hasattr(ad, "device_csr"):
            raise AdapterError(f"{ad.cap.kind} does not support device-side key generation in ACR")
        names = [c["common_name"]] + [x for x in json.loads(c["sans"]) if x != c["common_name"]]
        last = self.db.q("SELECT max(id) m FROM cert_versions", one=True)["m"] or 0
        name = object_name("acr", c["name"], now(), last + 1)
        csr_pem = ad.device_csr(name, c["common_name"], names, c["key_type"])
        csr = x509.load_pem_x509_csr(csr_pem)
        log(f"device CSR for {name}: {csr.subject.rfc4514_string()} ({type(csr.public_key()).__name__})")
        iss = self.issuer_obj(c["issuer_id"])
        out = iss.issue(csr_pem, names, c["profile"], log=log)
        leaf = x509.load_pem_x509_certificate(out.cert_pem)
        pub = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if pub(leaf.public_key()) != pub(csr.public_key()):
            raise IssuerError("issued certificate does not carry the device's public key")
        ci = certs.info(out.cert_pem)
        renew_at, ari_s, ari_e, next_check = iss.renewal_window(out.cert_pem + out.chain_pem, c["renew_before_days"])
        vid = self.db.ex("""INSERT INTO cert_versions(cert_id,serial,sha256,not_before,not_after,cert_pem,chain_pem,key_enc,
                            ari_start,ari_end,renew_at,ari_checked,issued) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                         (c["id"], ci.serial, ci.sha256, ci.not_before.isoformat(), ci.not_after.isoformat(), out.cert_pem.decode(),
                          out.chain_pem.decode(), f"device:{d['name']}", ari_s and ari_s.isoformat(), ari_e and ari_e.isoformat(),
                          renew_at.isoformat(), next_check and next_check.isoformat(), now_iso()))
        audit.record(self.db, actor, "cert.issued", c["name"], {"version": vid, "serial": ci.serial, "sha256": ci.sha256, "key": f"device:{d['name']}",
                                                               "not_after": ci.not_after.isoformat(), "issuer": iss.name})
        b = certs.Bundle(name=name, cert_pem=out.cert_pem, chain_pem=out.chain_pem, key_pem=b"", label=c["name"])
        ad.install_signed(b)
        if not ad.installed_ok(b):
            raise AdapterError(f"read-back of {name} did not match the signed certificate")
        log(f"version {vid}: device-held key, signed cert installed as {name}")
        return self.db.q("SELECT * FROM cert_versions WHERE id=?", (vid,), one=True), b

    # --- deploy -------------------------------------------------------------------------------
    def deploy(self, target_id, dry_run=None, actor="scheduler"):
        t = self.db.q("SELECT * FROM targets WHERE id=?", (target_id,), one=True)
        c = self.db.q("SELECT * FROM certificates WHERE id=?", (t["cert_id"],), one=True)
        d = self.db.q("SELECT * FROM devices WHERE id=?", (t["device_id"],), one=True)
        v = self.latest_version(c["id"])
        binding = json.loads(t["binding"])
        device_key = binding.get("key_location") == "device"
        if not v and not device_key:
            raise ValueError(f"{c['name']} has no issued version yet")
        # the global dry-run switch protects customer devices; ACR's own web certificate is changed only by an explicit
        # admin action or the admin's opt-in to auto-renew on Settings > Web certificate, so it is exempt
        dry = bool(t["dry_run"] if dry_run is None else dry_run) or (self.cfg.dry_run_only and d["kind"] != "acr-self")
        steps = []
        log = lambda m: steps.append(f"{now():%H:%M:%S} {m}")
        run = self.db.ex("INSERT INTO runs(kind,target_id,cert_id,started,status,dry_run) VALUES('deploy',?,?,?,'running',?)",
                         (t["id"], c["id"], now_iso(), int(dry)))
        b = self.bundle(c, v) if v else certs.Bundle(name="(device key)", cert_pem=b"", chain_pem=b"", key_pem=b"", label=c["name"])
        ad = self.adapter(d, log)
        subject = f"{c['name']} -> {d['name']}"
        state = {"installed": False, "bound": False, "prev": None}
        try:
            ident = ad.preflight()
            log(f"preflight ok: {json.dumps(ident)}")
            self._level_gate(c, ad, ident, binding, dry, log)
            if dry:
                for s in ad.plan(b, binding):
                    log(f"PLAN {s}")
                self._finish(run, "dry-run", steps)
                self.db.ex("UPDATE targets SET last_status='dry-run', last_run=? WHERE id=?", (now_iso(), t["id"]))
                audit.record(self.db, actor, "deploy.dry_run", subject, {"version": v and v["id"], "object": b.name})
                return {"status": "dry-run", "steps": steps}
            if device_key:
                v, b = self._device_key_version(c, d, ad, log, actor)
                state["installed"] = True
            elif ad.installed_ok(b):  # idempotent: a previous run (or a run interrupted mid-way) already imported it
                log(f"{b.name} already installed and current")
            else:
                ad.install(b)
                state["installed"] = True
                if not ad.installed_ok(b):
                    raise AdapterError(f"read-back of {b.name} did not match the issued certificate")
                log(f"read-back ok: {b.name} sha256 {b.sha256[:16]}...")
            if binding.get("type") == "cert-references":  # swap every reference to the cert this target last deployed
                binding = {**binding, "_current": t["deployed_object"]}
            if binding.get("type"):
                state["prev"] = ad.bind(b.name, binding)
                state["bound"] = True
            ad.commit(f"ACR: {c['name']} version {v['id']} ({b.name})")
            self._mgmt_check(d, binding, log)
            ok = None
            if binding.get("type"):
                try:
                    ok = ad.bound_ok(b, binding)
                except OSError:
                    ok = False  # service still restarting; retried below
            if ok is False and ad.cap.kind != "simulated":  # services such as pfSense/FDM restart their web server after the swap
                import time as _t
                end = _t.time() + int(binding.get("verify_wait", 90))
                while ok is False and _t.time() < end:
                    _t.sleep(5)
                    try:
                        ok = ad.bound_ok(b, binding)
                    except OSError:
                        ok = False
            if ok is False:
                raise AdapterError("service does not present the new certificate after commit")
            if ok:
                log("verify ok: service presents the new leaf")
            objs = [o for o in json.loads(t["objects"]) if o != b.name] + [b.name]
            keep = int(binding.get("keep", 2))
            removed = 0
            # oldest first, but never the object this deploy replaced: it is what a manual rollback rebinds
            # (after a rollback the replaced object can be older than the others)
            for old in [o for o in objs[:-1] if o != state["prev"]]:
                if len(objs) <= keep:
                    break
                try:
                    ad.remove(old)
                    objs.remove(old)
                    removed += 1
                except Exception as e:
                    log(f"cleanup: could not remove {old}: {e}")
            if removed and ad.cap.kind in ("panos", "cisco-iosxe", "f5", "ftd"):
                try:
                    ad.commit(f"ACR: cleanup old {c['name']} objects")
                except Exception as e:
                    log(f"cleanup commit failed: {e}")
            if t["deployed_version"] != v["id"]:  # remember how to undo this deploy (manual rollback)
                self.db.ex("UPDATE targets SET prev_binding=?, prev_version=? WHERE id=?", (state["prev"], t["deployed_version"], t["id"]))
            self.db.ex("UPDATE targets SET deployed_version=?, deployed_object=?, last_status='ok', last_run=?, objects=? WHERE id=?",
                       (v["id"], b.name, now_iso(), json.dumps(objs), t["id"]))
            self._finish(run, "ok", steps)
            audit.record(self.db, actor, "deploy.ok", subject, {"version": v["id"], "object": b.name, "prev": state["prev"], "sha256": b.sha256})
            return {"status": "ok", "steps": steps, "object": b.name}
        except Exception as e:
            err = f"{type(e).__name__}: {e}"
            log(f"FAILED: {err}")
            rb = self._rollback(ad, b, binding, state, log)
            self._finish(run, "failed", steps, err)
            self.db.ex("UPDATE targets SET last_status=?, last_run=? WHERE id=?", (f"failed ({'rolled back' if rb else 'see run'})", now_iso(), t["id"]))
            audit.record(self.db, actor, "deploy.failed", subject, {"version": v and v["id"], "object": b.name, "error": err[:500], "rolled_back": rb})
            return {"status": "failed", "steps": steps, "error": err, "rolled_back": rb}
        finally:
            if hasattr(ad, "close"):
                try:
                    ad.close()
                except Exception:
                    pass

    @staticmethod
    def _level_gate(c, ad, ident, binding, dry, log):
        """Refuse (before any change) a certificate level the device is known not to take; warn on untested levels."""
        lvl = c["key_type"]
        if lvl not in levels.LEVELS:
            return
        bf = binding.get("browser_facing")
        if bf is None:
            bf = any(w in json.dumps(binding).lower() for w in ("mgmt", "management", "httpd", "gui", "portal"))
        st, why = levels.support(ad.cap.kind, lvl, {**(ident or {}), **({"fips_cc": True} if (ad.settings or {}).get("fips_cc") is True else {})}, bf)
        log(f"level {lvl} ({levels.get(lvl).label}) on {ad.cap.kind}: {st}: {why}")
        if st == levels.NO and not binding.get("force_level"):
            msg = f"level {lvl} cannot be used on this device: {why} (nothing was changed; set binding force_level to try anyway)"
            if dry:
                log("PLAN would refuse: " + msg)
            else:
                raise AdapterError(msg)

    def rollback_target(self, target_id, actor="cli") -> dict:
        """Manual rollback of the last successful deploy: rebind what was there before (previous ACR version or the
        device's original certificate/profile), commit, check management, and verify the served certificate."""
        t = self.db.q("SELECT * FROM targets WHERE id=?", (target_id,), one=True)
        if not t or not t["deployed_version"]:
            raise ValueError("target has no deployed version to roll back")
        d = self.db.q("SELECT * FROM devices WHERE id=?", (t["device_id"],), one=True)
        binding = json.loads(t["binding"])
        steps = []
        log = steps.append
        ad = self.adapter(d, log)
        if hasattr(ad, "rollback"):
            ad.rollback(t["prev_binding"], binding)
        elif t["prev_binding"]:
            ad.bind(t["prev_binding"], binding)
            ad.commit("ACR manual rollback")
        else:
            raise ValueError("nothing recorded to roll back to")
        self._mgmt_check(d, binding, log)
        served = None
        if binding.get("verify_port"):
            from .adapters.base import tls_leaf_sha256
            import time as _t
            cur = self.db.q("SELECT sha256 FROM cert_versions WHERE id=?", (t["deployed_version"],), one=True)["sha256"]
            for _ in range(18):  # management web servers restart after a profile change
                try:
                    served = tls_leaf_sha256(binding.get("verify_host", d["host"]), int(binding["verify_port"]), binding.get("sni"))
                    if served != cur:
                        break
                except OSError:
                    pass
                _t.sleep(5)
            if served == cur:
                raise AdapterError("rollback committed but the device still serves the rolled-back certificate")
            log(f"verify ok: device now serves {served[:16]}... (not the rolled-back version)")
        self.db.ex("UPDATE targets SET deployed_version=?, deployed_object=NULL, last_status='rolled back (manual)', last_run=?, prev_binding=NULL, prev_version=NULL WHERE id=?",
                   (t["prev_version"], now_iso(), target_id))
        audit.record(self.db, actor, "deploy.rollback", f"target {target_id}", {"from_version": t["deployed_version"], "to_version": t["prev_version"], "served_sha256": served})
        return {"status": "rolled back", "served_sha256": served, "steps": steps}

    def _rollback(self, ad, b, binding, state, log) -> bool:
        try:
            if state["bound"]:
                if hasattr(ad, "rollback"):
                    ad.rollback(state["prev"], binding)
                elif state["prev"]:
                    ad.bind(state["prev"], binding)
                    ad.commit(f"ACR rollback to {state['prev']}")
                log(f"rollback: rebound {state['prev']}")
            if state["installed"]:
                try:
                    ad.remove(b.name)
                    if not state["bound"]:
                        ad.commit("ACR rollback: remove unused import")
                    log(f"rollback: removed {b.name}")
                except Exception as e:
                    log(f"rollback: left {b.name} on device ({e})")
            return True
        except Exception as e:
            log(f"ROLLBACK FAILED: {type(e).__name__}: {e}")
            return False

    def _mgmt_check(self, d, binding, log):
        """After any change, the device's management address must still answer (in-band mgmt safety)."""
        host = binding.get("mgmt_check_host", d["host"])
        port = int(binding.get("mgmt_check_port", d["port"] or (22 if d["kind"] in ("vyos", "mikrotik", "cisco-iosxe", "ssh-files", "unifi", "nginx", "apache", "haproxy", "tomcat") else 443)))
        if d["kind"] == "simulated":
            return
        import time
        for attempt in range(6):
            try:
                with socket.create_connection((host, port), timeout=10):
                    log(f"mgmt check ok: {host}:{port} answers")
                    return
            except OSError:
                time.sleep(5)
        raise AdapterError(f"management {host}:{port} stopped answering after the change")

    # --- inventory ------------------------------------------------------------------------------
    def inventory(self, device_ref, actor="scheduler"):
        d = self._device(device_ref)
        msgs = []
        ad = self.adapter(d, msgs.append)
        try:
            ident = ad.preflight()
            rows = ad.inventory()
            managed = {o for t in self.db.q("SELECT objects FROM targets WHERE device_id=?", (d["id"],)) for o in json.loads(t["objects"])}
            for r in rows:
                r["managed_by_acr"] = r.get("name") in managed or str(r.get("name", "")).startswith("acr-")
                if r.get("pem"):
                    r["findings"] = cryptopolicy.assess_cert(r["pem"], public=None)
                    r.pop("pem", None)
                else:
                    r["findings"] = cryptopolicy.assess_fields(r.get("key", ""), r.get("sig", ""), r.get("not_after", ""))
            tls = []
            for t in self.db.q("SELECT binding FROM targets WHERE device_id=?", (d["id"],)):
                b = json.loads(t["binding"])
                if b.get("verify_port"):
                    try:
                        tls.append(cryptopolicy.probe_tls(b.get("verify_host", d["host"]), int(b["verify_port"]), b.get("sni")))
                    except Exception as e:
                        tls.append({"host": d["host"], "port": b["verify_port"], "issues": [f"probe failed: {e}"]})
            for p in json.loads(d["settings"]).get("tls_probe_ports", []):
                try:
                    tls.append(cryptopolicy.probe_tls(d["host"], int(p)))
                except Exception as e:
                    tls.append({"host": d["host"], "port": p, "issues": [f"probe failed: {e}"]})
            ident = {**ident, "tls": tls}
            for k, fn in (("bindings", "discover_bindings"), ("virtuals", "virtual_servers")):
                if hasattr(ad, fn):
                    try:
                        ident[k] = getattr(ad, fn)()
                    except Exception as e:
                        ident[k + "_error"] = f"{type(e).__name__}: {e}"[:300]
            self.db.ex("INSERT OR REPLACE INTO device_inventory(device_id,ts,rows,error,identity) VALUES(?,?,?,?,?)",
                       (d["id"], now_iso(), json.dumps(rows, default=str), None, json.dumps(ident)))
            audit.record(self.db, actor, "device.inventory", d["name"], {"certificates": len(rows)})
            return rows
        except Exception as e:
            self.db.ex("INSERT OR REPLACE INTO device_inventory(device_id,ts,rows,error,identity) VALUES(?,?,COALESCE((SELECT rows FROM device_inventory WHERE device_id=?),'[]'),?,'{}')",
                       (d["id"], now_iso(), d["id"], f"{type(e).__name__}: {e}"[:500]))
            raise
        finally:
            if hasattr(ad, "close"):
                ad.close()

    # --- scheduler ----------------------------------------------------------------------------
    def due(self):
        """Certificates whose renewal is due under their effective policy (any binding, or the cert itself)."""
        out = []
        for c in self.db.q("SELECT * FROM certificates WHERE enabled=1"):
            if c["name"] == "acr-web-ui" and self.setting("webcert.autorenew", "off") != "on":
                continue  # ACR's own web certificate renews only when the admin opted in (Settings > Web certificate)
            v = self.latest_version(c["id"])
            if not v:
                out.append((c, "never issued"))
                continue
            ts = self.db.q("SELECT * FROM targets WHERE cert_id=? AND enabled=1", (c["id"],))
            plans = [self.schedule_for(t) for t in ts]
            if plans:
                hit = next((p for p in plans if p["issue_now"]), None)
                if hit:
                    out.append((c, f"renewal time {hit['renew_at']} reached (renew-before from {hit['policy_source']['renew_before_days']})"))
            else:
                from . import policy as P
                e = P.resolve({"cert": self.get_policy("cert", c["id"]), "global": self.get_policy("global", 0)})
                ra = P.renew_time(parse_iso(v["not_after"]), e.values, parse_iso(v["renew_at"]) if v.get("ari_start") else None, parse_iso(v["renew_at"]))
                if now() >= ra:
                    out.append((c, f"renewal time {ra.isoformat()} reached"))
        return out

    def refresh_ari(self):
        for c in self.db.q("SELECT * FROM certificates WHERE enabled=1"):
            v = self.latest_version(c["id"])
            if not v or (v["ari_checked"] and parse_iso(v["ari_checked"]) > now()):
                continue
            iss = self.issuer_obj(c["issuer_id"])
            if iss.kind != "acme":
                continue
            renew_at, s, e, nc = iss.renewal_window((v["cert_pem"] + v["chain_pem"]).encode(), c["renew_before_days"])
            self.db.ex("UPDATE cert_versions SET renew_at=?, ari_start=?, ari_checked=? WHERE id=?",
                       (renew_at.isoformat(), s and s.isoformat(), nc and nc.isoformat(), v["id"]))

    def run_once(self, actor="scheduler"):
        before = self.snapshot()
        report = {"issued": [], "deployed": [], "errors": []}
        try:
            self.refresh_ari()
        except Exception as e:
            report["errors"].append(f"ARI refresh: {e}")
        for c, why in self.due():
            try:
                vid = self.issue(c["id"], actor)
                if vid:
                    report["issued"].append({"cert": c["name"], "version": vid, "why": why})
            except Exception as e:
                report["errors"].append(f"issue {c['name']}: {e}")
        for t in self.db.q("SELECT t.* FROM targets t JOIN certificates c ON c.id=t.cert_id WHERE t.enabled=1 AND c.enabled=1"):
            v = self.latest_version(t["cert_id"])
            if v and t["deployed_version"] != v["id"] and not t["dry_run"]:
                plan = self.schedule_for(t)
                if not plan["deploy_now"]:
                    report.setdefault("deferred", []).append({"target": t["id"], "next_deploy": plan["next_deploy"], "warnings": plan["warnings"]})
                    continue
                try:
                    r = self.deploy(t["id"], actor=actor)
                    report["deployed"].append({"target": t["id"], "status": r["status"]})
                except Exception as e:
                    report["errors"].append(f"deploy target {t['id']}: {e}\n{traceback.format_exc(limit=2)}")
        try:
            rep = self.report_run("scheduled", actor, report, before)
            if rep:
                report["report"] = rep["run_id"]
        except Exception as e:
            report.setdefault("warnings", []).append(f"report: {e}")
        return report
