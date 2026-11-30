"""Service-side scheduling: stores policies/windows/groups and turns them into per-binding plans."""
from __future__ import annotations

import json

from . import audit, policy as P
from .util import now, now_iso, parse_iso

SCOPES = ("global", "device", "cert", "binding", "group")


class Scheduling:
    """Mixin for Service (uses self.db, self.latest_version, self.issue, self.deploy)."""

    # --- records ---------------------------------------------------------------------------------
    def add_window(self, name, spec: dict, actor="cli"):
        P.occurrences(spec, now())  # validates
        wid = self.db.ex("INSERT INTO windows(name,spec,created) VALUES(?,?,?)", (name, json.dumps(spec), now_iso()))
        audit.record(self.db, actor, "window.add", name, spec)
        return wid

    def window_specs(self, ids):
        out = []
        for i in ids or []:
            r = self.db.q("SELECT * FROM windows WHERE id=? OR name=?", (i, str(i)), one=True)
            if r:
                out.append({**json.loads(r["spec"]), "id": r["id"], "name": r["name"]})
        return out

    def _scope_id(self, scope, ref):
        if scope == "global":
            return 0
        if scope == "device":
            return self._device(ref)["id"]
        if scope == "cert":
            return self._cert(ref)["id"]
        if scope == "group":
            return self._group(ref)["id"]
        if scope == "binding":
            return int(ref)
        raise ValueError(f"scope must be one of {SCOPES}")

    def set_policy(self, scope, ref, data: dict, actor="cli"):
        bad = set(data) - set(P.FIELDS)
        if bad:
            raise ValueError(f"unknown policy fields {sorted(bad)}; allowed {P.FIELDS}")
        if "windows" in data:
            data["windows"] = [w["id"] for w in self.window_specs(data["windows"])]
        sid = self._scope_id(scope, ref)
        self.db.ex("INSERT INTO policies(scope,scope_id,data) VALUES(?,?,?) ON CONFLICT(scope,scope_id) DO UPDATE SET data=excluded.data",
                   (scope, sid, json.dumps(data)))
        audit.record(self.db, actor, "policy.set", f"{scope}:{sid}", data)

    def get_policy(self, scope, sid) -> dict:
        r = self.db.q("SELECT data FROM policies WHERE scope=? AND scope_id=?", (scope, sid), one=True)
        return json.loads(r["data"]) if r else {}

    def add_group(self, name, rules=None, description="", actor="cli"):
        gid = self.db.ex("INSERT INTO cert_groups(name,description,rules,created) VALUES(?,?,?,?)",
                         (name, description, json.dumps(rules or {}), now_iso()))
        audit.record(self.db, actor, "group.add", name, {"rules": rules or {}})
        return gid

    def _group(self, ref):
        g = self.db.q("SELECT * FROM cert_groups WHERE name=? OR id=?", (ref, ref), one=True)
        if not g:
            raise ValueError(f"no group {ref}")
        return g

    def group_add_member(self, group, cert=None, target=None, actor="cli"):
        g = self._group(group)
        cid = self._cert(cert)["id"] if cert else None
        self.db.ex("INSERT INTO group_members(group_id,cert_id,target_id) VALUES(?,?,?)", (g["id"], cid, int(target) if target else None))
        audit.record(self.db, actor, "group.member.add", g["name"], {"cert": cert, "target": target})

    def set_exposure(self, kind, ref, exposure, actor="cli"):
        if exposure not in ("external", "internal", None):
            raise ValueError("exposure must be external or internal")
        if kind == "cert":
            self.db.ex("UPDATE certificates SET exposure=? WHERE id=?", (exposure, self._cert(ref)["id"]))
        else:
            self.db.ex("UPDATE targets SET exposure=? WHERE id=?", (exposure, int(ref)))
        audit.record(self.db, actor, "exposure.set", f"{kind}:{ref}", {"exposure": exposure})

    # --- derived views ---------------------------------------------------------------------------
    def _target_ctx(self, t):
        c = self.db.q("SELECT * FROM certificates WHERE id=?", (t["cert_id"],), one=True)
        d = self.db.q("SELECT * FROM devices WHERE id=?", (t["device_id"],), one=True)
        i = self.db.q("SELECT * FROM issuers WHERE id=?", (c["issuer_id"],), one=True)
        binding = json.loads(t["binding"] or "{}")
        names = [c["common_name"], *json.loads(c["sans"] or "[]")]
        auto = json.loads(t.get("exposure_auto") or "null") or dict(zip(("exposure", "reason"), P.suggest_exposure(binding, names)))
        exposure = t.get("exposure") or c.get("exposure") or auto["exposure"]
        item = {"device_kind": d["kind"], "issuer_type": P.issuer_type(i["kind"], json.loads(i["settings"] or "{}")),
                "exposure": exposure, "name": c["name"], "cn": c["common_name"],
                "tags": json.loads(c.get("tags") or "[]") + json.loads(t.get("tags") or "[]")}
        return c, d, i, binding, item, auto

    def groups_for(self, t, item=None) -> list[dict]:
        if item is None:
            item = self._target_ctx(t)[4]
        out = []
        for g in self.db.q("SELECT * FROM cert_groups"):
            manual = self.db.q("SELECT 1 FROM group_members WHERE group_id=? AND (cert_id=? OR target_id=?)", (g["id"], t["cert_id"], t["id"]), one=True)
            if manual or P.rule_matches(json.loads(g["rules"] or "{}"), item):
                out.append(g)
        return out

    def effective_policy(self, t, ctx=None):
        c, d, i, binding, item, auto = ctx or self._target_ctx(t)
        groups = self.groups_for(t, item)
        e = P.resolve({"binding": self.get_policy("binding", t["id"]), "cert": self.get_policy("cert", c["id"]),
                       "device": self.get_policy("device", d["id"]), "global": self.get_policy("global", 0)},
                      [(g["name"], self.get_policy("group", g["id"])) for g in groups])
        return e, groups

    def schedule_for(self, t, at=None):
        at = at or now()
        ctx = self._target_ctx(t)
        c, d, i, binding, item, auto = ctx
        e, groups = self.effective_policy(t, ctx)
        windows = self.window_specs(e.values["windows"])
        v = self.latest_version(c["id"])
        dep = self.db.q("SELECT not_after FROM cert_versions WHERE id=?", (t["deployed_version"],), one=True) if t["deployed_version"] else None
        pending = bool(v and t["deployed_version"] != v["id"])
        pl = P.plan(at, e.values, windows, latest_not_after=parse_iso(v["not_after"]) if v else None,
                    latest_ari_renew_at=parse_iso(v["renew_at"]) if (v and v.get("ari_start")) else None,
                    pending_version=pending, deployed_not_after=parse_iso(dep["not_after"]) if dep else None,
                    auto_renew_at=parse_iso(v["renew_at"]) if v else None)
        warns = list(pl.warnings) + [f"group conflict on {x['field']}: {x['groups']} (using most restrictive)" for x in e.conflicts]
        return {"target": t["id"], "cert": c["name"], "cn": c["common_name"], "device": d["name"], "device_kind": d["kind"],
                "binding": binding.get("type") or "(install only)", "binding_name": binding.get("name") or binding.get("site") or binding.get("host") or "",
                "exposure": item["exposure"], "exposure_source": "binding" if t.get("exposure") else ("cert" if c.get("exposure") else "auto"),
                "exposure_reason": auto.get("reason"), "issuer": i["name"], "issuer_type": item["issuer_type"],
                "groups": [g["name"] for g in groups], "policy": e.values, "policy_source": e.source,
                "windows": [w["name"] for w in windows], "renew_at": pl.renew_at and pl.renew_at.isoformat(),
                "issue_now": pl.issue_now, "deploy_now": pl.deploy_now, "pending": pending,
                "next_deploy": pl.next_deploy and pl.next_deploy.isoformat(), "warnings": warns,
                "deployed_object": t["deployed_object"], "last_status": t["last_status"], "last_run": t["last_run"],
                "expires": v and v["not_after"], "dry_run": bool(t["dry_run"])}

    def schedule_overview(self, exposure=None, issuer_type=None, group=None):
        rows = [self.schedule_for(t) for t in self.db.q("SELECT * FROM targets WHERE enabled=1 ORDER BY id")]
        if exposure:
            rows = [r for r in rows if r["exposure"] == exposure]
        if issuer_type:
            rows = [r for r in rows if r["issuer_type"] == issuer_type]
        if group:
            rows = [r for r in rows if group in r["groups"]]
        return rows

    def refresh_exposure(self, resolver=None, actor="scheduler"):
        """Auto-suggest exposure with public DNS (1.1.1.1/8.8.8.8); stored as a hint, manual values win."""
        if resolver is None:
            resolver = _public_resolver()
        n = 0
        for t in self.db.q("SELECT * FROM targets"):
            c = self.db.q("SELECT * FROM certificates WHERE id=?", (t["cert_id"],), one=True)
            exp, why = P.suggest_exposure(json.loads(t["binding"] or "{}"), [c["common_name"], *json.loads(c["sans"] or "[]")], resolver)
            self.db.ex("UPDATE targets SET exposure_auto=? WHERE id=?", (json.dumps({"exposure": exp, "reason": why}), t["id"]))
            n += 1
        return n

    # --- actions ---------------------------------------------------------------------------------
    def renew_now(self, certs=(), targets=(), group=None, actor="cli", confirm=False, deploy=True):
        """Issue now and deploy now, bypassing renew-before and maintenance windows. Requires confirm=True."""
        tids = {int(x) for x in targets}
        cids = {self._cert(x)["id"] for x in certs}
        if group:
            g = self._group(group)
            for t in self.db.q("SELECT * FROM targets WHERE enabled=1"):
                if any(x["id"] == g["id"] for x in self.groups_for(t)):
                    tids.add(t["id"])
        for tid in tids:
            cids.add(self.db.q("SELECT cert_id FROM targets WHERE id=?", (tid,), one=True)["cert_id"])
        for cid in list(cids):
            if not targets and not group:
                tids |= {t["id"] for t in self.db.q("SELECT id FROM targets WHERE cert_id=? AND enabled=1", (cid,))}
        scope = {"certs": sorted(cids), "targets": sorted(tids), "group": group}
        if not confirm:
            return {"status": "confirm-required", "would": scope}
        audit.record(self.db, actor, "renew_now.start", ",".join(map(str, sorted(cids))), scope)
        before = self.snapshot(sorted(tids)) if hasattr(self, "snapshot") else {}
        out = {"issued": [], "deployed": [], "errors": []}
        for cid in sorted(cids):
            try:
                out["issued"].append({"cert": cid, "version": self.issue(cid, actor)})
            except Exception as e:
                out["errors"].append(f"issue {cid}: {e}")
        if deploy:
            for tid in sorted(tids):
                t = self.db.q("SELECT * FROM targets WHERE id=?", (tid,), one=True)
                if t["dry_run"]:
                    out["deployed"].append({"target": tid, "status": "skipped (dry-run target)"})
                    continue
                try:
                    r = self.deploy(tid, actor=actor)
                    out["deployed"].append({"target": tid, "status": r["status"]})
                except Exception as e:
                    out["errors"].append(f"deploy {tid}: {e}")
        if hasattr(self, "report_run"):
            try:
                rep = self.report_run("renew-now", actor, out, before)
                if rep:
                    out["report"] = rep["run_id"]
            except Exception as e:
                out.setdefault("warnings", []).append(f"report: {e}")
        audit.record(self.db, actor, "renew_now.done", ",".join(map(str, sorted(cids))), out)
        return out


def _public_resolver():
    def res(name):
        import dns.resolver
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = ["1.1.1.1", "8.8.8.8"]
        r.lifetime = 4
        try:
            return [a.to_text() for a in r.resolve(name, "A")]
        except Exception:
            return []
    return res
