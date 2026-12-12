"""Phase 3 schema: ticket notes/attachments/history, ticket<->change links, change affected items, form builder."""
from .db import conn
SCHEMA10 = """
CREATE TABLE IF NOT EXISTS ticket_changes(ticket_id INTEGER, change_id INTEGER, PRIMARY KEY(ticket_id, change_id));
CREATE TABLE IF NOT EXISTS ticket_attachments(id INTEGER PRIMARY KEY, ticket_id INTEGER, note_id INTEGER, fname TEXT, path TEXT, size INTEGER, mime TEXT, who TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS note_history(id INTEGER PRIMARY KEY, note_id INTEGER, old TEXT, who TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS change_items(change_id INTEGER, kind TEXT, ref_id INTEGER, label TEXT DEFAULT '', PRIMARY KEY(change_id, kind, ref_id, label));
CREATE TABLE IF NOT EXISTS applications(id INTEGER PRIMARY KEY, name TEXT UNIQUE, owner_group TEXT, roles TEXT, asset_ids TEXT, notes TEXT);
CREATE TABLE IF NOT EXISTS ticket_findings(ticket_id INTEGER, finding_id INTEGER, who TEXT, ts TEXT, PRIMARY KEY(ticket_id, finding_id));
CREATE TABLE IF NOT EXISTS change_findings(change_id INTEGER, finding_id INTEGER, who TEXT, ts TEXT, PRIMARY KEY(change_id, finding_id));
CREATE TABLE IF NOT EXISTS form_versions(id INTEGER PRIMARY KEY, catalog_id INTEGER, fields TEXT, who TEXT, ts TEXT);
"""
APPS = [("Active Directory / Entra ID", "Server", "User,Helpdesk Operator,Server Admin,Domain Admin"), ("Microsoft 365 / Exchange Online", "Server", "User,Mailbox Delegate,Exchange Admin"),
        ("VPN (GlobalProtect / AnyConnect)", "Network", "Remote User,Privileged Remote Admin"), ("VMware vCenter", "Server", "Read-Only,VM Operator,Administrator"),
        ("Proxmox VE", "Server", "PVEAuditor,PVEVMUser,PVEAdmin"), ("Splunk / SIEM", "ISSO", "User,Power User,Admin"), ("ACAS / Tenable", "ISSO", "Read-Only,Scan Operator,Admin"),
        ("Palo Alto Panorama", "Network", "Read-Only,Device Admin,Superuser"), ("Cisco ISE", "Network", "Helpdesk,Network Admin,Super Admin"), ("SharePoint / Teams", "Server", "Member,Owner,Site Collection Admin"),
        ("Database (SQL Server / Oracle / PostgreSQL)", "Server", "db_datareader,db_datawriter,DBA"), ("MMIT ITOps platform", "Admin", "Customer,PM,Server,Network,ISSO,Admin"),
        ("Jira / Confluence", "PM", "User,Project Admin,Site Admin"), ("Git / GitLab", "Server", "Reporter,Developer,Maintainer,Owner"), ("Backup (Veeam / Commvault)", "Server", "Restore Operator,Backup Admin")]
def init10():
    with conn() as c:
        c.executescript(SCHEMA10)
        cols = [r[1] for r in c.execute("PRAGMA table_info(ticket_notes)")]
        for k, t in (("visibility", "TEXT DEFAULT 'internal'"), ("edited", "TEXT"), ("kind", "TEXT DEFAULT 'note'")):
            if k not in cols: c.execute(f"ALTER TABLE ticket_notes ADD COLUMN {k} {t}")
        if "criticality" not in [r[1] for r in c.execute("PRAGMA table_info(assets)")]: c.execute("ALTER TABLE assets ADD COLUMN criticality TEXT")
        if not c.execute("SELECT 1 FROM applications LIMIT 1").fetchone():
            for n, g, roles in APPS: c.execute("INSERT OR IGNORE INTO applications(name, owner_group, roles) VALUES(?,?,?)", (n, g, roles))
        # migrate legacy single-link columns into the many-to-many table
        c.execute("INSERT OR IGNORE INTO ticket_changes(ticket_id, change_id) SELECT id, change_id FROM tickets WHERE change_id IS NOT NULL")
        c.execute("INSERT OR IGNORE INTO ticket_changes(ticket_id, change_id) SELECT ticket_id, id FROM changes WHERE ticket_id IS NOT NULL")
        c.execute("INSERT OR IGNORE INTO ticket_findings(ticket_id, finding_id, who, ts) SELECT ticket_id, id, 'migrated', ts FROM findings WHERE ticket_id IS NOT NULL")
        c.execute("INSERT OR IGNORE INTO change_findings(change_id, finding_id, who, ts) SELECT change_id, id, 'migrated', ts FROM findings WHERE change_id IS NOT NULL")

def ensure_ticket_cols():
    with conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(tickets)")]
        if "form_data" not in cols: c.execute("ALTER TABLE tickets ADD COLUMN form_data TEXT")
