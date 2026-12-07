"""Bindings inventory, scheduling policies, maintenance windows, groups and Renew now (GUI + JSON API)."""
import json
from urllib.parse import quote

from fastapi import Body, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse


def register(app, svc, page, user, csrf_ok):
    from .rbac import Forbidden, ROLES

    def guard(u, action, teams=()):
        p = svc.principal(u)
        try:
            svc.require(p, action, teams)
        except Forbidden as e:
            raise HTTPException(403, str(e))
        return p

    # ---- approvals + users/teams
    @app.get("/approvals")
    def approvals_page(request: Request, u=Depends(user)):
        rows = svc.db.q("SELECT * FROM approvals ORDER BY id DESC LIMIT 200")
        return page(request, "approvals.html", rows=rows, me=svc.principal(u), msg=request.query_params.get("msg"))

    @app.post("/approvals/{aid}")
    def approvals_decide(request: Request, aid: int, csrf: str = Form(""), decision: str = Form(...), note: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        try:
            svc.decide(svc.principal(u), aid, decision in ("approve", "override"), note, override=decision == "override")
        except Forbidden as e:
            raise HTTPException(403, str(e))
        except ValueError as e:
            raise HTTPException(400, str(e))
        return RedirectResponse("/approvals", 303)

    @app.get("/users")
    def users_page(request: Request, u=Depends(user)):
        guard(u, "manage_users")
        users = [{**x, "teams": json.loads(x["teams"])} for x in svc.db.q("SELECT id,username,role,teams,disabled,created FROM users ORDER BY username")]
        return page(request, "users.html", users=users, teams=svc.db.q("SELECT * FROM teams ORDER BY name"), roles=ROLES,
                    rbac=svc.setting("rbac"), approvals=svc.setting("approvals"))

    def _teams(raw: str):
        return [t.strip() for t in (raw or "").split(",") if t.strip()]

    def _users_redir(msg=None, err=None):
        q = []
        if msg:
            q.append("msg=" + quote(msg, safe=""))
        if err:
            q.append("err=" + quote(str(err), safe=""))
        return RedirectResponse("/users" + (("?" + "&".join(q)) if q else ""), 303)

    @app.post("/users")
    def users_add(request: Request, csrf: str = Form(""), username: str = Form(...), password: str = Form(...), role: str = Form(...),
                  teams: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "manage_users")
        try:
            svc.add_user(username.strip(), password, role, _teams(teams), actor=u)
        except ValueError as e:
            return _users_redir(err=e)
        return _users_redir("saved")

    @app.post("/users/update")
    def users_update(request: Request, csrf: str = Form(""), username: str = Form(...), role: str = Form(...),
                     teams: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "manage_users")
        try:
            svc.set_user(username.strip(), role=role, teams=_teams(teams), actor=u)
        except ValueError as e:
            return _users_redir(err=e)
        return _users_redir("saved")

    @app.post("/users/password")
    def users_reset_password(request: Request, csrf: str = Form(""), username: str = Form(...), password: str = Form(...), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "manage_users")
        try:
            svc.reset_password(username.strip(), password, actor=u)
        except ValueError as e:
            return _users_redir(err=e)
        return _users_redir("password-reset")

    @app.post("/users/status")
    def users_status(request: Request, csrf: str = Form(""), username: str = Form(...), disabled: str = Form(...), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "manage_users")
        try:
            svc.set_user(username.strip(), disabled=disabled == "1", actor=u)
        except ValueError as e:
            return _users_redir(err=e)
        return _users_redir("saved")

    @app.post("/users/delete")
    def users_delete(request: Request, csrf: str = Form(""), username: str = Form(...), confirm: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "manage_users")
        name = username.strip()
        if confirm.strip() != name:
            return _users_redir(err="Type the username to confirm deletion.")
        try:
            svc.delete_user(name, actor=u)
        except ValueError as e:
            return _users_redir(err=e)
        return _users_redir("user-deleted")

    @app.post("/teams")
    def teams_add(request: Request, csrf: str = Form(""), name: str = Form(...), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "manage_users")
        svc.add_team(name.strip(), actor=u)
        return RedirectResponse("/users", 303)

    @app.post("/settings/access")
    def access_settings(request: Request, csrf: str = Form(""), rbac: str = Form("off"), approvals: str = Form("off"), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "settings")
        svc.set_setting("rbac", "on" if rbac == "on" else "off", actor=u)
        svc.set_setting("approvals", "on" if approvals == "on" else "off", actor=u)
        return RedirectResponse("/users", 303)

    def _filters(request):
        q = request.query_params
        return {k: (q.get(k) or None) for k in ("exposure", "issuer_type", "group")}

    @app.get("/bindings")
    def bindings_page(request: Request, u=Depends(user)):
        f = _filters(request)
        rows = svc.schedule_overview(**f)
        groups = [g["name"] for g in svc.db.q("SELECT name FROM cert_groups ORDER BY name")]
        return page(request, "bindings.html", rows=rows, f=f, groups=groups)

    @app.post("/renew-now")
    def renew_now_form(request: Request, csrf: str = Form(""), targets: list[str] = Form([]), group: str = Form(""),
                       confirm: str = Form(""), reason: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        tids = [int(t) for t in targets if t.strip()]
        if not tids and not group:
            raise HTTPException(400, "Select at least one binding or a group")
        try:
            if confirm != "yes":
                preview = svc.authorized_renew_now(u, targets=tids, group=group or None)
                rows = [r for r in svc.schedule_overview() if r["target"] in preview["would"]["targets"]]
                return page(request, "renew_confirm.html", rows=rows, targets=tids, group=group, would=preview["would"],
                            needs_approval=preview["needs_approval"])
            out = svc.authorized_renew_now(u, targets=tids, group=group or None, confirm=True, reason=reason)
        except Forbidden as e:
            raise HTTPException(403, str(e))
        if out.get("status") == "pending-approval":
            return RedirectResponse(f"/approvals?msg=request+{out['approval']}+waits+for+approval", 303)
        return page(request, "renew_result.html", out=out)

    @app.get("/policies")
    def policies_page(request: Request, u=Depends(user)):
        wins = [{**w, "spec": json.loads(w["spec"])} for w in svc.db.q("SELECT * FROM windows ORDER BY name")]
        groups = []
        for g in svc.db.q("SELECT * FROM cert_groups ORDER BY name"):
            members = svc.db.q("SELECT * FROM group_members WHERE group_id=?", (g["id"],))
            groups.append({**g, "rules": json.loads(g["rules"]), "policy": svc.get_policy("group", g["id"]), "members": members})
        pols = svc.db.q("SELECT * FROM policies ORDER BY scope, scope_id")
        return page(request, "policies.html", windows=wins, groups=groups, policies=[{**p, "data": json.loads(p["data"])} for p in pols],
                    global_policy=svc.get_policy("global", 0))

    def _json(s, what):
        try:
            return json.loads(s or "{}")
        except json.JSONDecodeError:
            raise HTTPException(400, f"{what} must be JSON")

    @app.post("/policies/window")
    def add_window(request: Request, csrf: str = Form(""), name: str = Form(...), spec: str = Form(...), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "edit")
        try:
            svc.add_window(name.strip(), _json(spec, "Window"), actor=u)
        except (ValueError, KeyError) as e:
            raise HTTPException(400, f"window: {e}")
        return RedirectResponse("/policies", 303)

    @app.post("/policies/group")
    def add_group(request: Request, csrf: str = Form(""), name: str = Form(...), rules: str = Form("{}"), description: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "edit")
        svc.add_group(name.strip(), _json(rules, "Rules"), description, actor=u)
        return RedirectResponse("/policies", 303)

    @app.post("/policies/member")
    def add_member(request: Request, csrf: str = Form(""), group: str = Form(...), cert: str = Form(""), target: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "edit")
        svc.group_add_member(group, cert=cert or None, target=target or None, actor=u)
        return RedirectResponse("/policies", 303)

    @app.post("/policies/set")
    def set_policy(request: Request, csrf: str = Form(""), scope: str = Form(...), ref: str = Form(""), data: str = Form("{}"), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "edit")
        try:
            svc.set_policy(scope, ref or None, _json(data, "Policy"), actor=u)
        except ValueError as e:
            raise HTTPException(400, str(e))
        return RedirectResponse("/policies", 303)

    @app.post("/bindings/{tid}/exposure")
    def set_exposure(request: Request, tid: int, csrf: str = Form(""), exposure: str = Form(""), u=Depends(user)):
        csrf_ok(request, csrf)
        guard(u, "edit")
        svc.set_exposure("binding", tid, exposure or None, actor=u)
        return RedirectResponse("/bindings", 303)

    # ---- JSON API
    @app.get("/api/bindings")
    def api_bindings(request: Request, u=Depends(user)):
        return svc.schedule_overview(**_filters(request))

    @app.post("/api/renew-now")
    def api_renew_now(body: dict = Body(...), u=Depends(user)):
        """{"certs": [...], "targets": [...], "group": "...", "confirm": true}; without confirm returns what would run."""
        try:
            return svc.authorized_renew_now(u, certs=body.get("certs") or [], targets=body.get("targets") or [], group=body.get("group"),
                                            confirm=bool(body.get("confirm")), reason=body.get("reason", ""))
        except Forbidden as e:
            raise HTTPException(403, str(e))

    @app.get("/api/windows")
    def api_windows(u=Depends(user)):
        return [{**w, "spec": json.loads(w["spec"])} for w in svc.db.q("SELECT * FROM windows")]

    @app.post("/api/windows")
    def api_add_window(body: dict = Body(...), u=Depends(user)):
        return {"id": svc.add_window(body["name"], body["spec"], actor=u)}

    @app.get("/api/groups")
    def api_groups(u=Depends(user)):
        return [{**g, "rules": json.loads(g["rules"]), "policy": svc.get_policy("group", g["id"])} for g in svc.db.q("SELECT * FROM cert_groups")]

    @app.post("/api/groups")
    def api_add_group(body: dict = Body(...), u=Depends(user)):
        gid = svc.add_group(body["name"], body.get("rules"), body.get("description", ""), actor=u)
        for c in body.get("certs", []):
            svc.group_add_member(gid, cert=c, actor=u)
        for t in body.get("targets", []):
            svc.group_add_member(gid, target=t, actor=u)
        if body.get("policy"):
            svc.set_policy("group", gid, body["policy"], actor=u)
        return {"id": gid}

    @app.put("/api/policies/{scope}")
    def api_set_policy(scope: str, body: dict = Body(...), u=Depends(user)):
        """body: {"ref": name-or-id (omit for global), "policy": {...}}"""
        svc.set_policy(scope, body.get("ref"), body.get("policy") or {}, actor=u)
        return {"ok": True}
