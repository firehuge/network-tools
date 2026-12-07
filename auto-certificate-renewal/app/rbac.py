"""Users, teams, ownership and an optional approval workflow.

Default is single-admin mode: RBAC is off, the one admin login can do everything, and nothing changes for
small installs. Turn it on with `acr rbac on` (or settings_kv rbac=on).

Roles (each user also belongs to zero or more teams; certificates and devices can have an owning team):
  viewer    read everything
  operator  renew now / deploy / edit bindings for resources owned by one of their teams
  approver  operator rights + approve or reject requests for their teams (never their own request)
  admin     everything, all teams; may override a pending request (with a reason; audited)

Approvals (setting approvals=on): an operator's renew-now or live deploy becomes a pending request; a
different approver of the owning team (or an admin) approves it, and then it runs. Everything is audited.
Passwords: PBKDF2-HMAC-SHA256, 600 000 iterations, 16-byte salt (NIST SP 800-132 / SP 800-63B).
"""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path

from . import audit
from .util import now_iso

ROLES = ("viewer", "operator", "approver", "admin")
RANK = {r: i for i, r in enumerate(ROLES)}
ACTIONS = {"read": "viewer", "renew_now": "operator", "deploy": "operator", "edit": "operator",
           "approve": "approver", "manage_users": "admin", "override": "admin", "settings": "admin"}
NEEDS_APPROVAL = ("renew_now", "deploy")
ITER = 600_000


class Forbidden(Exception):
    pass


def hash_pw(pw: str, salt: bytes | None = None, it: int = ITER) -> str:
    salt = salt or os.urandom(16)
    d = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, it)
    return f"pbkdf2-sha256${it}${base64.b64encode(salt).decode()}${base64.b64encode(d).decode()}"


def check_pw(pw: str, stored: str) -> bool:
    try:
        _, it, salt, d = stored.split("$")
        return hmac.compare_digest(hash_pw(pw, base64.b64decode(salt), int(it)).split("$")[3], d)
    except ValueError:
        return False


class RBAC:
    """Mixin for Service (needs self.db)."""

    # --- settings
    def setting(self, k, default="off"):
        r = self.db.q("SELECT v FROM settings_kv WHERE k=?", (k,), one=True)
        return r["v"] if r else default

    def set_setting(self, k, v, actor="cli"):
        self.db.ex("INSERT INTO settings_kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
        audit.record(self.db, actor, "settings.set", k, {"value": v})

    def rbac_on(self) -> bool:
        return self.setting("rbac") == "on"

    # --- users / teams
    def add_team(self, name, actor="cli"):
        tid = self.db.ex("INSERT INTO teams(name,created) VALUES(?,?)", (name, now_iso()))
        audit.record(self.db, actor, "team.add", name)
        return tid

    def add_user(self, username, password, role, teams=(), actor="cli"):
        if role not in ROLES:
            raise ValueError(f"role must be one of {ROLES}")
        if len(password) < 12:
            raise ValueError("password must be at least 12 characters")
        known = {t["name"] for t in self.db.q("SELECT name FROM teams")}
        if set(teams) - known:
            raise ValueError(f"unknown team(s): {sorted(set(teams) - known)}")
        uid = self.db.ex("INSERT INTO users(username,pw_hash,role,teams,created) VALUES(?,?,?,?,?)",
                         (username, hash_pw(password), role, json.dumps(list(teams)), now_iso()))
        audit.record(self.db, actor, "user.add", username, {"role": role, "teams": list(teams)})
        return uid

    def bootstrap_admin_available(self) -> bool:
        """True when the built-in ACR_ADMIN_USER file login can still succeed.

        When RBAC is on, that login (ACR_ADMIN_USER plus ACR_ADMIN_PASSWORD_FILE or
        initial_admin_password in the data directory) still works and is treated as
        admin, even if there is no matching row in the user list. This check never
        creates a password file and never logs the password.
        """
        cfg = getattr(self, "cfg", None)
        if cfg is None or not str(getattr(cfg, "admin_user", "") or "").strip():
            return False
        path = (getattr(cfg, "admin_password_file", None) or "").strip()
        if path and Path(path).is_file():
            try:
                return bool(Path(path).read_text().strip())
            except OSError:
                return False
        p = Path(cfg.data_dir) / "initial_admin_password"
        try:
            return p.is_file() and bool(p.read_text().strip())
        except OSError:
            return False

    def _known_teams(self):
        return {t["name"] for t in self.db.q("SELECT name FROM teams")}

    def _guard_last_admin(self, username, *, new_role=None, disabled=None, deleting=False):
        """Refuse to drop the last enabled DB admin while RBAC is on, unless the built-in login works."""
        if not self.rbac_on():
            return
        u = self.get_user(username)
        if not u or u["role"] != "admin" or u["disabled"]:
            return
        demote = new_role is not None and new_role != "admin"
        turning_off = disabled is not None and bool(int(disabled))
        if not (deleting or demote or turning_off):
            return
        others = self.db.q("SELECT username FROM users WHERE role='admin' AND disabled=0 AND username!=?", (username,))
        if others:
            return
        if self.bootstrap_admin_available():
            return
        raise ValueError("cannot remove or demote the last enabled admin while role-based access is on (the built-in admin login is not available)")

    def set_user(self, username, role=None, teams=None, disabled=None, actor="cli"):
        u = self.get_user(username)
        if not u:
            raise ValueError(f"no user {username}")
        if role is not None:
            if role not in ROLES:
                raise ValueError(f"role must be one of {ROLES}")
        if teams is not None:
            unknown = set(teams) - self._known_teams()
            if unknown:
                raise ValueError(f"unknown team(s): {sorted(unknown)}")
        self._guard_last_admin(username, new_role=role, disabled=disabled)
        if role is not None:
            self.db.ex("UPDATE users SET role=? WHERE id=?", (role, u["id"]))
        if teams is not None:
            self.db.ex("UPDATE users SET teams=? WHERE id=?", (json.dumps(list(teams)), u["id"]))
        if disabled is not None:
            self.db.ex("UPDATE users SET disabled=? WHERE id=?", (int(disabled), u["id"]))
        audit.record(self.db, actor, "user.update", username, {"role": role, "teams": teams, "disabled": disabled})

    def reset_password(self, username, password, actor="cli"):
        u = self.get_user(username)
        if not u:
            raise ValueError(f"no user {username}")
        if len(password) < 12:
            raise ValueError("password must be at least 12 characters")
        self.db.ex("UPDATE users SET pw_hash=? WHERE id=?", (hash_pw(password), u["id"]))
        audit.record(self.db, actor, "user.password_reset", username)

    def change_password(self, username, current, new, actor=None):
        u = self.get_user(username)
        if not u:
            raise ValueError("this login has no password in the user list")
        if not check_pw(current or "", u["pw_hash"]):
            raise ValueError("current password is incorrect")
        if len(new) < 12:
            raise ValueError("password must be at least 12 characters")
        self.db.ex("UPDATE users SET pw_hash=? WHERE id=?", (hash_pw(new), u["id"]))
        audit.record(self.db, actor or username, "user.password_change", username)

    def delete_user(self, username, actor="cli"):
        u = self.get_user(username)
        if not u:
            raise ValueError(f"no user {username}")
        self._guard_last_admin(username, deleting=True)
        self.db.ex("DELETE FROM users WHERE id=?", (u["id"],))
        audit.record(self.db, actor, "user.delete", username)

    def get_user(self, username):
        u = self.db.q("SELECT * FROM users WHERE username=?", (username,), one=True)
        if u:
            u["teams"] = json.loads(u["teams"])
        return u

    def authenticate(self, username, password):
        u = self.get_user(username)
        if not u or u["disabled"] or not check_pw(password, u["pw_hash"]):
            return None
        return u

    def set_owner(self, kind, ref, team, actor="cli"):
        table = {"cert": "certificates", "device": "devices"}[kind]
        if team and not self.db.q("SELECT 1 FROM teams WHERE name=?", (team,), one=True):
            raise ValueError(f"unknown team {team}")
        col = "id" if str(ref).isdigit() else "name"
        self.db.ex(f"UPDATE {table} SET team=? WHERE {col}=?", (team, ref))
        audit.record(self.db, actor, "owner.set", f"{kind}:{ref}", {"team": team})

    # --- decisions
    def principal(self, username):
        """dict(username, role, teams). With RBAC off every logged-in user / API token is admin."""
        if not self.rbac_on() or username in ("api", "cli", "scheduler"):
            return {"username": username, "role": "admin", "teams": []}
        u = self.get_user(username)
        if not u or u["disabled"]:
            # the bootstrap admin from the env/file login is still admin
            return {"username": username, "role": "admin" if username == getattr(self.cfg, "admin_user", "admin") else "viewer", "teams": []}
        return {"username": u["username"], "role": u["role"], "teams": u["teams"]}

    def teams_for_targets(self, target_ids):
        out = set()
        for tid in target_ids:
            r = self.db.q("SELECT c.team ct, d.team dt FROM targets t JOIN certificates c ON c.id=t.cert_id JOIN devices d ON d.id=t.device_id WHERE t.id=?", (tid,), one=True)
            if r:
                out.add(r["ct"] or r["dt"])
        return out

    def can(self, p, action, teams=()) -> bool:
        need = ACTIONS[action]
        if RANK[p["role"]] < RANK[need]:
            return False
        if p["role"] == "admin" or action == "read":
            return True
        owned = {t for t in teams if t}
        return not owned - set(p["teams"]) if owned else True  # unowned resources: any operator

    def require(self, p, action, teams=()):
        if not self.can(p, action, teams):
            audit.record(self.db, p["username"], "authz.denied", action, {"teams": sorted(t for t in teams if t)})
            raise Forbidden(f"{p['username']} ({p['role']}) may not {action} for team(s) {sorted(t for t in teams if t) or ['(unowned)']}")

    # --- approvals
    def needs_approval(self, p, action) -> bool:
        return self.rbac_on() and self.setting("approvals") == "on" and action in NEEDS_APPROVAL and p["role"] != "admin"

    def request(self, p, action, payload: dict, teams=(), reason=""):
        team = ",".join(sorted(t for t in teams if t)) or None
        aid = self.db.ex("INSERT INTO approvals(action,payload,team,requested_by,reason,created) VALUES(?,?,?,?,?,?)",
                         (action, json.dumps(payload), team, p["username"], reason, now_iso()))
        audit.record(self.db, p["username"], "approval.request", f"{action}#{aid}", {"payload": payload, "team": team, "reason": reason})
        return {"status": "pending-approval", "approval": aid}

    def decide(self, p, aid, approve: bool, note="", override=False):
        a = self.db.q("SELECT * FROM approvals WHERE id=?", (aid,), one=True)
        if not a or a["status"] != "pending":
            raise ValueError(f"approval {aid} is not pending")
        teams = set((a["team"] or "").split(",")) - {""}
        if override:
            self.require(p, "override")
            if not note.strip():
                raise ValueError("an override needs a reason")
        else:
            self.require(p, "approve", teams)
            if a["requested_by"] == p["username"]:
                raise Forbidden("you cannot approve your own request (two-person rule)")
        status = ("overridden" if override else "approved") if approve else "rejected"
        self.db.ex("UPDATE approvals SET status=?, decided_by=?, decision_note=?, decided=? WHERE id=?",
                   (status, p["username"], note, now_iso(), aid))
        audit.record(self.db, p["username"], f"approval.{status}", f"{a['action']}#{aid}", {"note": note, "requested_by": a["requested_by"]})
        result = None
        if approve:
            payload = json.loads(a["payload"])
            if a["action"] == "renew_now":
                result = self.renew_now(certs=payload.get("certs", []), targets=payload.get("targets", []), group=payload.get("group"),
                                        actor=f"{a['requested_by']} (approved by {p['username']})", confirm=True)
            elif a["action"] == "deploy":
                result = self.deploy(payload["target"], dry_run=False, actor=f"{a['requested_by']} (approved by {p['username']})")
            self.db.ex("UPDATE approvals SET result=? WHERE id=?", (json.dumps(result, default=str)[:20000], aid))
        return {"status": status, "result": result}

    # --- the one entry point the GUI/API/CLI use for Renew now
    def authorized_renew_now(self, username, certs=(), targets=(), group=None, confirm=False, reason=""):
        p = self.principal(username)
        preview = self.renew_now(certs=certs, targets=targets, group=group, actor=username, confirm=False)
        teams = self.teams_for_targets(preview["would"]["targets"])
        for cid in preview["would"]["certs"]:
            r = self.db.q("SELECT team FROM certificates WHERE id=?", (cid,), one=True)
            teams.add(r and r["team"])
        self.require(p, "renew_now", teams)
        if not confirm:
            return {**preview, "needs_approval": self.needs_approval(p, "renew_now")}
        if self.needs_approval(p, "renew_now"):
            return self.request(p, "renew_now", {"certs": list(certs), "targets": list(targets), "group": group}, teams, reason)
        return self.renew_now(certs=certs, targets=targets, group=group, actor=username, confirm=True)
