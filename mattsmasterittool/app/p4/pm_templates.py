"""Built-in IT project templates (generic, versioned; hours are starter estimates). Alphabetical. 1-click "Create project from template":
preview -> create. Each row: (ref, parent_ref, name, type, role, duration_workdays, est_hours, [pred refs], live_check, customer_visible).
Dates are auto-scheduled from finish-to-start predecessors starting at the chosen start date."""
import json, datetime as dt
from . import pm_sched as S

def P(ref, name, role="PM"): return (ref, None, name, "task", role, 0, 0, [], None, 0)
def T(ref, par, name, role, days, hrs, preds=(), live=None, cust=0, typ="task"): return (ref, par, name, typ, role, days, hrs, list(preds), live, cust)
def M(ref, par, name, preds, cust=1): return (ref, par, name, "milestone", "PM", 0, 0, list(preds), None, cust)
def G(ref, par, name, preds, live=None, cust=0): return (ref, par, name, "gate", "PM", 0, 0, list(preds), live, cust)

TEMPLATES = {
 "Contract Transition / Onboarding": {"description": "90-day transition of a new contract or customer: discovery, CMDB import, monitoring / agents, SLA setup, CAB and runbooks, go-live and acceptance.", "version": 1, "tasks": [
  P("1", "Kickoff and governance"), T("1.1", "1", "Customer kickoff meeting and contacts", "PM", 2, 8), T("1.2", "1", "Communication plan and governance cadence", "PM", 3, 6, ["1.1"]), G("1.3", "1", "Gate: kickoff complete", ["1.2"]),
  P("2", "Discovery and CMDB import", "Network"), T("2.1", "2", "Collect asset lists from the incumbent", "Network", 5, 16, ["1.3"]), T("2.2", "2", "Agent / agentless discovery", "Server", 5, 24, ["2.1"]),
  T("2.3", "2", "Import and reconcile the CMDB", "Network", 4, 16, ["2.2"], "cmdb_assets_in_scope"),
  P("3", "Access and credentials", "ISSO"), T("3.1", "3", "Admin / service accounts into the credential vault", "ISSO", 4, 12, ["1.3"]), T("3.2", "3", "SNMPv3 and API access", "Network", 3, 8, ["3.1"]),
  P("4", "Monitoring and agents", "Server"), T("4.1", "4", "Agent rollout (Linux / Windows)", "Server", 8, 32, ["2.3", "3.2"]), T("4.2", "4", "SNMP polling, alert routing and on-call", "Network", 5, 16, ["4.1"], "monitoring_online"),
  P("5", "Service setup", "PM"), T("5.1", "5", "Service catalogue and SLA policies", "PM", 4, 12, ["1.3"]), T("5.2", "5", "CAB roster, change models and KB runbooks", "PM", 6, 20, ["5.1"]),
  T("5.3", "5", "Security posture review (hardening baseline)", "ISSO", 6, 24, ["4.1"], "hardening_ok"),
  P("6", "Parallel run and go-live", "PM"), T("6.1", "6", "Parallel run with the incumbent", "Help Desk", 15, 40, ["4.2", "5.2", "5.3"]), G("6.2", "6", "Gate: ready for cutover", ["6.1"]),
  M("6.3", "6", "Day-1 go-live", ["6.2"]), T("6.4", "6", "Hypercare", "Help Desk", 10, 30, ["6.3"]),
  P("7", "Acceptance and closeout", "PM"), G("7.1", "7", "Customer acceptance sign-off", ["6.4"], "acceptance_signed", 1), T("7.2", "7", "Lessons learned and steady-state handoff", "PM", 3, 6, ["7.1"])]},
 "Data Center Decommission": {"description": "Retire a data center or room: inventory, migrate or retire workloads, drain traffic, power down, sanitize media, remove and close out contracts.", "version": 1, "tasks": [
  P("1", "Assess"), T("1.1", "1", "Inventory assets in the room (CMDB)", "Server", 5, 16, [], "cmdb_assets_in_scope"), T("1.2", "1", "Map application and circuit dependencies", "Network", 5, 20, ["1.1"]), G("1.3", "1", "Gate: decommission plan approved", ["1.2"]),
  P("2", "Migrate", "Server"), T("2.1", "2", "Migrate or retire workloads", "Server", 20, 80, ["1.3"]), T("2.2", "2", "Change request for each wave", "PM", 3, 6, ["1.3"], "change_approved"),
  P("3", "Shut down", "Network"), T("3.1", "3", "Drain traffic and confirm no flows", "Network", 5, 12, ["2.1", "2.2"]), T("3.2", "3", "Power down and remove equipment", "Server", 5, 24, ["3.1"]),
  T("3.3", "3", "Media sanitization and disposal log (NIST SP 800-88)", "ISSO", 5, 16, ["3.2"], "decom_clear"),
  P("4", "Close"), T("4.1", "4", "Cancel circuits, support and colocation contracts", "Finance", 3, 6, ["3.3"]), M("4.2", "4", "Facility closed", ["4.1"])]},
 "Firewall Refresh": {"description": "Replace end-of-life firewalls: sizing from Flows, BOM / PR / PO, lab staging, hardening, CAB change, cutover, validation and decommission / wipe of the old hardware.", "version": 1, "tasks": [
  P("1", "Initiate and assess"), T("1.1", "1", "Inventory firewalls to replace (CMDB)", "Network", 3, 8, [], "cmdb_assets_in_scope"), T("1.2", "1", "Capture throughput and sessions (Flows sizing)", "Network", 3, 8, ["1.1"]),
  T("1.3", "1", "Requirements and success criteria", "PM", 2, 6, ["1.1"]), G("1.4", "1", "Gate 1: scope approved", ["1.2", "1.3"], "cmdb_assets_in_scope"),
  P("2", "Design", "Network"), T("2.1", "2", "Architecture and HA design", "Network", 5, 24, ["1.4"]), T("2.2", "2", "As-is / to-be diagrams (Topology)", "Network", 3, 12, ["2.1"]),
  T("2.3", "2", "Security design review", "ISSO", 2, 8, ["2.2"]), G("2.4", "2", "Gate 2: design approved", ["2.3"], None, 1),
  P("3", "Procure (BOM / PR / PO)", "Finance"), T("3.1", "3", "Bill of materials and vendor quotes", "Network", 3, 6, ["2.4"]), T("3.2", "3", "Purchase request approval", "Finance", 3, 4, ["3.1"]),
  T("3.3", "3", "Purchase order and receiving", "Finance", 15, 8, ["3.2"], "po_received"), M("3.4", "3", "Hardware received", ["3.3"]),
  P("4", "Build and lab staging", "Network"), T("4.1", "4", "Rack, power and cabling", "Network", 2, 16, ["3.4"]), T("4.2", "4", "Convert and import configuration", "Network", 5, 24, ["4.1"]),
  T("4.3", "4", "Lab / staging test", "Network", 3, 16, ["4.2"]), T("4.4", "4", "Security hardening to baseline", "ISSO", 3, 16, ["4.3"], "hardening_ok"),
  T("4.5", "4", "Patch to target version", "Network", 1, 8, ["4.3"], "patch_ok"), G("4.6", "4", "Gate 3: ready to implement", ["4.4", "4.5"], "hardening_ok"),
  P("5", "Change and cutover", "Network"), T("5.1", "5", "Migration plan, runbook and backout", "Network", 3, 16, ["4.6"]), T("5.2", "5", "CAB change approved", "PM", 3, 4, ["5.1"], "change_approved"),
  M("5.3", "5", "Cutover", ["5.2"]), T("5.4", "5", "Validation and hypercare", "Network", 5, 24, ["5.3"]),
  P("6", "Accept"), G("6.1", "6", "Gate 4: customer acceptance", ["5.4"], "acceptance_signed", 1),
  P("7", "Decommission and close", "Network"), T("7.1", "7", "Decommission and wipe old hardware", "Network", 3, 12, ["6.1"], "decom_clear"),
  T("7.2", "7", "Update CMDB, cancel old support", "Finance", 2, 4, ["7.1"]), T("7.3", "7", "Lessons learned and closeout", "PM", 1, 4, ["7.2"])]},
 "OS / Network Patch Rollout": {"description": "Roll a patch baseline across servers or network devices in rings: pilot, CAB change, waves, verification and evidence.", "version": 1, "tasks": [
  P("1", "Plan"), T("1.1", "1", "Select target baseline and scope (CMDB)", "Server", 2, 6, [], "cmdb_assets_in_scope"), T("1.2", "1", "Backups and rollback plan", "Server", 2, 6, ["1.1"]),
  T("1.3", "1", "CAB change approved", "PM", 3, 4, ["1.2"], "change_approved"),
  P("2", "Roll out", "Server"), T("2.1", "2", "Pilot ring", "Server", 2, 8, ["1.3"]), G("2.2", "2", "Gate: pilot healthy", ["2.1"]), T("2.3", "2", "Wave 1", "Server", 3, 12, ["2.2"]),
  T("2.4", "2", "Wave 2", "Network", 3, 12, ["2.3"], "patch_ok"),
  P("3", "Verify"), T("3.1", "3", "Verification scan and evidence", "ISSO", 2, 6, ["2.4"]), M("3.2", "3", "Rollout complete", ["3.1"])]},
 "Server Migration": {"description": "Move servers to new hardware or platform: inventory and dependencies, capacity sizing, build, patch and harden, migration waves, acceptance and decommission.", "version": 1, "tasks": [
  P("1", "Assess"), T("1.1", "1", "Inventory and dependency map", "Server", 4, 16, [], "cmdb_assets_in_scope"), T("1.2", "1", "Capacity sizing from monitoring", "Server", 2, 8, ["1.1"]),
  P("2", "Procure and build", "Server"), T("2.1", "2", "Purchase request / order", "Finance", 10, 6, ["1.2"], "po_received"), T("2.2", "2", "Build, patch and harden", "Server", 5, 24, ["2.1"], "hardening_ok"),
  P("3", "Migrate", "Server"), T("3.1", "3", "Change request per wave", "PM", 3, 4, ["2.2"], "change_approved"), T("3.2", "3", "Migration waves", "Server", 10, 60, ["3.1"]),
  G("3.3", "3", "Customer acceptance", ["3.2"], "acceptance_signed", 1),
  P("4", "Decommission"), T("4.1", "4", "Decommission old servers", "Server", 3, 12, ["3.3"], "decom_clear")]},
}

def catalog():
    return [{"name": k, "description": v["description"], "version": v["version"], "n": len(v["tasks"]), "hours": sum(t[6] for t in v["tasks"])} for k, v in sorted(TEMPLATES.items(), key=lambda x: x[0].lower())]

def plan(name, start):
    """Auto-schedule the template from start (working days, finish-to-start). -> {tasks:[{ref,parent,name,type,role,start,finish,hours,preds,live,cust}], finish}"""
    rows = TEMPLATES[name]["tasks"]; by = {}; out = []
    s0 = S.add_workdays(start, 0)
    for ref, par, nm, typ, role, days, hrs, preds, live, cust in rows:
        if par is None and typ == "task" and days == 0: out.append({"ref": ref, "parent": None, "name": nm, "type": "task", "role": role, "summary": True, "preds": [], "hours": 0, "live": None, "cust": 0}); continue
        st = s0
        for pr in preds:
            f = by[pr]["finish_d"]; cand = S.add_workdays(f, 0 if by[pr]["type"] in ("milestone", "gate") else 1)
            st = max(st, cand)
        fin = S.add_workdays(st, max(days - 1, 0)) if days else st
        r = {"ref": ref, "parent": par, "name": nm, "type": typ, "role": role, "summary": False, "start": st.isoformat(), "finish": fin.isoformat(), "finish_d": fin, "hours": hrs, "preds": preds, "live": live, "cust": cust}
        by[ref] = r; out.append(r)
    for r in out:
        if r["summary"]:
            kids = [x for x in out if x.get("parent") == r["ref"]]
            r["start"] = min(k["start"] for k in kids); r["finish"] = max(k["finish"] for k in kids)
    return {"tasks": out, "finish": max(r["finish"] for r in out)}

def instantiate(c, name, pname, start, org_id, owner, who, kind="project", opp_id=None, description=None, budget=None):
    """Create project + tasks + FS deps + gates on connection c (caller's transaction). Returns project id."""
    pl = plan(name, start); now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    pid = c.execute("INSERT INTO projects(name, owner, start, finish, status, description, org_id, kind, phase, template, opp_id, budget_total, created, created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (pname, owner, start, pl["finish"], "Active", description or TEMPLATES[name]["description"], org_id, kind, "Planning", f"{name} v{TEMPLATES[name]['version']}", opp_id, budget, now, who)).lastrowid
    ids = {}
    for i, r in enumerate(pl["tasks"], 1):
        sort = int(r["ref"].split(".")[-1])
        ids[r["ref"]] = c.execute("INSERT INTO tasks(project_id, wbs, name, owner, start, finish, pct, est_hours, parent_id, sort, type, status, role, live_check, customer_visible) VALUES(?,?,?,?,?,?,0,?,?,?,?,?,?,?,?)",
                                  (pid, r["ref"], r["name"], None, r["start"], r["finish"], r["hours"], ids.get(r["parent"]), sort, r["type"], "To Do", r["role"], r["live"], r["cust"])).lastrowid
        if r["type"] == "gate":
            crit = [{"text": "Reviewed and approved by the accountable owner"}] + ([{"text": r["live"].replace("_", " "), "live": r["live"]}] if r["live"] else [])
            c.execute("INSERT INTO pm_gates(task_id, project_id, kind, criteria, customer_signoff) VALUES(?,?,?,?,?)", (ids[r["ref"]], pid, "acceptance" if r["cust"] and r["live"] == "acceptance_signed" else "stage", json.dumps(crit), 1 if (r["cust"] and r["live"] == "acceptance_signed") else 0))
    for r in pl["tasks"]:
        for pr in r["preds"]: c.execute("INSERT OR IGNORE INTO pm_deps(project_id, pred_id, succ_id, dep_type, lag_days) VALUES(?,?,?,'FS',0)", (pid, ids[pr], ids[r["ref"]]))
    c.execute("INSERT INTO pm_events(project_id, ts, actor, action, detail) VALUES(?,?,?,?,?)", (pid, now, who, "created from template", f"{name} v{TEMPLATES[name]['version']} ({len(pl['tasks'])} tasks)"))
    return pid
