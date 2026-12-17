"""Navigation registry (B-70, spec section 9.1): one row per page, the single source for the sidebar, hub tab bars,
Ctrl-K, breadcrumbs, Home tiles and the nav guard tests.

Shape (stable API; Lab - Firewall builds the Network & Servers and Security & Compliance hubs on it):

    Page(href, label, section, hub, roles=None, module=None, kind="page", parent=None, cross_link_from=(), badge=None, reason="")
    Hub(key, label, section, overview=False)

- section: one of SECTIONS keys ("itsm", "assets", "ops", "sec", "biz", "admin", plus "top" for the top bar: Reports and the user menu).
- hub: Hub.key. A hub is one sidebar entry that opens a tab bar over its pages; the tab order is the row order below (task order,
  first tab = the hub's landing page). 2 to 8 tabs; a hub with one visible tab shows as a plain link with no tab bar.
- label: the plain-language words used for the menu, the tab and the page title (spec section 7). No internal IDs, no acronyms
  outside the allow-list, no status words.
- roles: the same value nav.can_see() takes (None = every staff user, a tuple of groups, "platform", "tenant_admin"). It is what the
  menu shows; each page's own require() stays the authority. Only hrefs in GATED are also enforced by the server gate
  (rbac.gate): those rows carry exactly the groups the old NAV/EXTRA lists had, so B-70 changes no permission. Adding an href to
  GATED changes who may open it and needs a review.
- module: optional dotted module; the row is dropped when the module is not installed (public strip), so no dead tabs.
- kind: page | planned (label reserved, no page yet) | redirect | detail (parent required) | api | file | fragment | auth | mobile.
  Anything but "page" is never shown and needs a one-line reason (the hidden list).
- cross_link_from: other hub keys that show this page as a marked cross-link tab (spec 3.4). The page keeps one home: its hub.
- badge: optional small badge next to the title (for example "Beta"); never part of the label.

Rows whose href has no GET route are dropped too once main.py calls bind_routes() at start-up (planned pages, stripped modules).
Adding a page: add one Page row under its hub, in task order. Adding a hub: add one Hub row (section order) and its Page rows."""
from dataclasses import dataclass, field, replace as _dc_replace
import json, os
import importlib.util

SECTIONS = (("itsm", "Service Desk"), ("assets", "Assets"), ("ops", "Network & Servers"), ("sec", "Security & Compliance"),
            ("biz", "Business"), ("admin", "Admin"))
TOP = "top"   # Reports (top bar) and the user menu: not sidebar sections
KINDS = ("page", "planned", "redirect", "detail", "api", "file", "fragment", "auth", "mobile")
ACRONYMS = ("HR", "IP", "DNS", "DHCP", "API", "VPN", "CSV", "PDF",            # the spec's 8
            "MMIT", "SNMP", "CIS", "NIST", "CSF", "CMMC", "SPRS")            # ISO, ITIL, AI and ServiceNow are spelled out in labels

@dataclass(frozen=True)
class Hub:
    key: str
    label: str
    section: str
    overview: bool = False   # landing view (the first tab's URL) shows overview cards above the tab strip; never a tab, not counted

@dataclass(frozen=True)
class Page:
    href: str
    label: str
    section: str | None
    hub: str | None
    roles: object = None
    module: str | None = None
    kind: str = "page"
    parent: str | None = None
    cross_link_from: tuple = ()
    badge: str | None = None
    reason: str = ""
    help: str = ""   # one-line purpose under the page title (app/data/page_help_lines.json); filled at import, "" when none

HUBS = (
    Hub('tickets', 'Tickets', 'itsm'),
    Hub('incidents_problems', 'Incidents & problems', 'itsm'),
    Hub('changes', 'Changes', 'itsm'),
    Hub('knowledge', 'Knowledge', 'itsm'),
    Hub('on_call', 'On-call', 'itsm'),
    Hub('contacts_vendors', 'Contacts & vendors', 'itsm'),
    Hub('all_assets', 'All assets', 'assets'),
    Hub('lifecycle', 'Lifecycle', 'assets'),
    Hub('software_licenses', 'Software & licenses', 'assets'),
    Hub('cloud', 'Cloud', 'assets'),
    Hub('stock_property', 'Stock & property', 'assets'),
    Hub('certificates', 'Certificates', 'assets'),
    Hub('racks_power', 'Racks & power', 'assets'),
    Hub('monitoring', 'Monitoring', 'ops'),
    Hub('patching', 'Patching', 'ops'),
    Hub('backups_configs', 'Backups & configs', 'ops'),
    Hub('network_map', 'Network map', 'ops'),
    Hub('ip_addresses', 'IP addresses', 'ops'),
    Hub('logs', 'Logs', 'ops'),
    Hub('passwords_access', 'Passwords & access', 'ops'),
    Hub('automation', 'Automation', 'ops'),
    Hub('compliance', 'Overview', 'sec'),
    Hub('vulnerabilities', 'Vulnerabilities', 'sec'),
    Hub('scans_checks', 'Scans & checks', 'sec'),
    Hub('config_evidence', 'Config evidence', 'sec'),
    Hub('evidence_files', 'Evidence files', 'sec'),
    Hub('plans_action_items', 'Plans & action items', 'sec'),
    Hub('audits_reviews', 'Audits & reviews', 'sec'),
    Hub('contractor_security', 'Contractor security', 'sec'),
    Hub('opportunities', 'Opportunities', 'biz'),
    Hub('proposals_pricing', 'Proposals & pricing', 'biz'),
    Hub('contracts', 'Contracts', 'biz'),
    Hub('finance', 'Finance', 'biz'),
    Hub('purchasing', 'Purchasing', 'biz'),
    Hub('time', 'Time', 'biz'),
    Hub('projects', 'Projects', 'biz'),
    Hub('people', 'People & HR', 'biz'),
    Hub('users_access', 'Users & access', 'admin'),
    Hub('sign_in_security', 'Sign-in security', 'admin'),
    Hub('customers', 'Customers', 'admin'),
    Hub('connections', 'Connections', 'admin'),
    Hub('system', 'System', 'admin'),
    Hub('reports', 'Reports', 'top'),
    Hub('user_menu', 'User menu', 'top'),
)

PAGES = (
    # Tickets
    Page('/tickets', 'Tickets', 'itsm', 'tickets', roles=None),
    Page('/catalog', 'Request something', 'itsm', 'tickets', roles=None),
    Page('/services', 'Service list', 'itsm', 'tickets', roles=None),
    Page('/portal', 'Get help', 'itsm', 'tickets', roles=None),
    Page('/statuspage', 'Service status', 'itsm', 'tickets', roles=('Help Desk', 'Server', 'Network', 'ISSO')),
    # Incidents & problems
    Page('/problems', 'Problems', 'itsm', 'incidents_problems', roles=('ISSO', 'Server', 'Network', 'Help Desk', 'PM')),
    Page('/mir', 'Major incidents', 'itsm', 'incidents_problems', roles=('ISSO', 'Server', 'Network', 'Help Desk')),
    Page('/mir/settings', 'Major incident settings', 'itsm', 'incidents_problems', roles='platform'),
    # Changes
    Page('/changes', 'Changes', 'itsm', 'changes', roles=None),
    Page('/calendar', 'Change calendar', 'itsm', 'changes', roles=None),
    Page('/change/cab', 'Approval meeting', 'itsm', 'changes', roles=None),
    Page('/change/models', 'Standard changes', 'itsm', 'changes', roles=None),
    Page('/change/policy', 'Change rules', 'itsm', 'changes', roles=None),
    Page('/change/metrics', 'Change reports', 'itsm', 'changes', roles=None),
    # Knowledge
    Page('/kb', 'Knowledge base', 'itsm', 'knowledge', roles=None),
    # On-call
    Page('/oncall', 'On-call schedule', 'itsm', 'on_call', roles=None),
    # Contacts & vendors
    Page('/contacts', 'Customer contacts', 'itsm', 'contacts_vendors', roles=None),
    Page('/contacts/update', 'Update contacts', 'itsm', 'contacts_vendors', roles=None),
    Page('/vendors', 'Vendor cases', 'itsm', 'contacts_vendors', roles=None),
    Page('/cases/new', 'New vendor case', 'itsm', 'contacts_vendors', roles=('Auditor', 'Finance', 'HR', 'Help Desk', 'ISSO', 'Network', 'PM', 'Server')),
    # All assets
    Page('/assets', 'Assets', 'assets', 'all_assets', roles=None),
    # Lifecycle
    Page('/assets/lifecycle/eol', 'End of life', 'assets', 'lifecycle', roles=('Network', 'ISSO', 'Server', 'Finance')),
    Page('/assets/lifecycle/edge', 'Unsupported edge devices', 'assets', 'lifecycle', roles=('Network', 'ISSO', 'Server', 'Finance', 'Auditor', 'PM')),
    Page('/reminders', 'Renewals', 'assets', 'lifecycle', roles=('Network', 'ISSO', 'Server', 'Finance', 'Auditor', 'PM')),
    # Software & licenses
    Page('/software', 'Software', 'assets', 'software_licenses', roles=None),
    Page('/licenses', 'Licenses', 'assets', 'software_licenses', roles=('Finance', 'Server', 'Auditor', 'ISSO', 'PM')),
    # Cloud
    Page('/cloud', 'Cloud accounts and costs', 'assets', 'cloud', roles=None),
    # Stock & property
    Page('/stockroom', 'Stockroom', 'assets', 'stock_property', roles=('Finance', 'PM', 'Auditor', 'Network', 'Server', 'ISSO', 'Help Desk')),
    Page('/assets/lifecycle/property', 'Property register', 'assets', 'stock_property', roles=('Finance', 'Admin', 'PM', 'Auditor', 'Network', 'Server', 'ISSO')),
    # Certificates
    Page('/certs', 'Certificates', 'assets', 'certificates', roles=None),
    Page('/certauto', 'Certificate automation', 'assets', 'certificates', roles=('Network', 'Server', 'ISSO', 'Auditor')),
    Page('/certmon', 'Website certificates', 'assets', 'certificates', roles=('Auditor', 'Finance', 'HR', 'Help Desk', 'ISSO', 'Network', 'PM', 'Server')),
    # Racks & power
    Page('/dcim', 'Racks', 'assets', 'racks_power', roles=('Network', 'Server', 'ISSO', 'Help Desk')),
    Page('/dcim/library', 'Device models', 'assets', 'racks_power', roles=('Network', 'Server', 'ISSO', 'Help Desk')),
    Page('/dcim/pdus', 'Rack power', 'assets', 'racks_power', roles=('Network', 'Server', 'ISSO', 'Help Desk')),
    # Monitoring
    Page('/monitoring', 'Devices', 'ops', 'monitoring', roles=None),
    Page('/alerts', 'Alerts', 'ops', 'monitoring', roles=('Network', 'Server', 'ISSO', 'Help Desk', 'Auditor', 'PM', 'Finance')),
    Page('/alerts/routing', 'Alert routing', 'ops', 'monitoring', roles=('Network', 'Server', 'ISSO', 'Help Desk', 'Auditor', 'PM', 'Finance')),
    Page('/monitoring/thresholds', 'Alert thresholds', 'ops', 'monitoring', roles=('Network', 'Server', 'ISSO', 'Help Desk', 'Auditor', 'PM', 'Finance')),
    Page('/monitoring/maintenance', 'Maintenance windows', 'ops', 'monitoring', roles=('Network', 'Server', 'ISSO', 'Help Desk', 'Auditor', 'PM', 'Finance')),
    Page('/monitoring/traps', 'SNMP traps', 'ops', 'monitoring', roles=('Network', 'Server', 'ISSO', 'Help Desk', 'Auditor', 'PM', 'Finance')),
    Page('/noc', 'Wall display', 'ops', 'monitoring', roles=('Network', 'Server', 'ISSO', 'Help Desk', 'Auditor', 'PM', 'Finance')),
    Page('/health', 'Needs attention', 'ops', 'monitoring', roles=None),
    # Patching
    Page('/netpatch', 'Network devices', 'ops', 'patching', roles=('Network', 'ISSO', 'Server', 'Auditor', 'PM')),
    Page('/patching', 'Servers', 'ops', 'patching', roles=('Server', 'ISSO', 'Network', 'Auditor', 'PM')),
    # Backups & configs
    Page('/netcfg', 'Device configs', 'ops', 'backups_configs', roles=None),
    Page('/netcfg/exports', 'Config exports', 'ops', 'backups_configs', roles='platform'),
    Page('/netcfg/destinations', 'Backup destinations', 'ops', 'backups_configs', roles=('Network', 'ISSO')),
    Page('/backups', 'Backup jobs', 'ops', 'backups_configs', roles=('Server', 'Network', 'ISSO')),
    # Network map
    Page('/topology', 'Map', 'ops', 'network_map', roles=('Network', 'Server', 'ISSO')),
    Page('/ports', 'Switch ports', 'ops', 'network_map', roles=None),
    Page('/circuits', 'Circuits', 'ops', 'network_map', roles=None),
    Page('/ipsec', 'VPN tunnels', 'ops', 'network_map', roles=None),
    Page('/flows', 'Traffic', 'ops', 'network_map', roles=('Network', 'Server', 'ISSO')),
    # IP addresses
    Page('/ipam', 'Addresses', 'ops', 'ip_addresses', roles=None),
    Page('/ipam/dhcp', 'DHCP leases', 'ops', 'ip_addresses', roles=('Network', 'Server', 'ISSO', 'Help Desk', 'Auditor')),
    Page('/ipam/dns', 'DNS check', 'ops', 'ip_addresses', roles=('Network', 'Server', 'ISSO', 'Help Desk', 'Auditor')),
    # Logs
    Page('/logs', 'Log search', 'ops', 'logs', roles=None),
    Page('/logs/retention', 'Log retention', 'ops', 'logs', roles=('Auditor', 'ISSO', 'Network', 'Server')),
    # Passwords & access
    Page('/vault', 'Password vault', 'ops', 'passwords_access', roles=('ISSO', 'Server', 'Network')),
    Page('/pam', 'Admin access control', 'ops', 'passwords_access', roles=('Network', 'Server', 'ISSO')),
    Page('/pam/audit', 'Access history', 'ops', 'passwords_access', roles=('ISSO',)),
    # Automation
    Page('/jobs', 'Automation jobs', 'ops', 'automation', roles=None),
    # Overview
    Page('/compliance/hub', 'Overview', 'sec', 'compliance', roles=None),
    Page('/compliance', 'Device checks', 'sec', 'compliance', roles=None),
    Page('/compliance/workspace', 'Workspace', 'sec', 'compliance', roles=('ISSO', 'Auditor', 'Network', 'Server')),
    Page('/compliance/coverage', 'Coverage', 'sec', 'compliance', roles=('ISSO', 'Network', 'Server', 'Auditor')),
    Page('/frameworks', 'Frameworks', 'sec', 'compliance', roles=None),
    Page('/library', 'Control libraries', 'sec', 'compliance', roles=None),
    Page('/compliance/csf', 'NIST CSF', 'sec', 'compliance', roles=('ISSO', 'Auditor', 'Network', 'Server')),
    Page('/settings/profiles', 'Check profiles', 'sec', 'compliance', roles=('Auditor', 'ISSO', 'Network', 'Server', 'tenant_admin')),
    # Vulnerabilities
    Page('/vulns', 'Known vulnerabilities', 'sec', 'vulnerabilities', roles=None),
    Page('/posture/cve', 'Patch status', 'sec', 'vulnerabilities', roles=('Network', 'ISSO', 'Server', 'Finance', 'Auditor')),
    Page('/findings', 'Findings', 'sec', 'vulnerabilities', roles=None),
    Page('/vuln-due', 'Due dates', 'sec', 'vulnerabilities', roles=('Network', 'Server', 'ISSO', 'Auditor', 'PM', 'Finance', 'Help Desk')),
    Page('/isso', 'Fix queue', 'sec', 'vulnerabilities', roles=('ISSO', 'Server', 'Network')),
    Page('/fim', 'File changes', 'sec', 'vulnerabilities', roles=('ISSO', 'Server', 'Auditor')),
    # Scans & checks
    Page('/scans', 'Scans', 'sec', 'scans_checks', roles=None),
    Page('/scans/imports', 'Import scan results', 'sec', 'scans_checks', roles=None),
    Page('/vulnscan', 'Server scans', 'sec', 'scans_checks', roles=('Server', 'ISSO')),
    Page('/linux-scans', 'Linux scan profiles', 'sec', 'scans_checks', roles=('ISSO', 'Network', 'Server')),
    Page('/fwrules', 'Firewall rules', 'sec', 'scans_checks', roles=None),
    Page('/checklists/manual', 'Manual checks', 'sec', 'scans_checks', roles=('ISSO', 'Network', 'Server', 'Auditor', 'PM')),
    Page('/checklists/attestations', 'Check sign-offs', 'sec', 'scans_checks', roles=None),
    Page('/compliance/cis-controls', 'CIS Controls', 'sec', 'scans_checks', roles=('ISSO', 'Auditor', 'Network', 'Server')),
    # Config evidence
    Page('/network-evidence', 'Network devices', 'sec', 'config_evidence', roles=('ISSO', 'Network', 'Server')),
    Page('/linux-evidence', 'Linux servers', 'sec', 'config_evidence', roles=('ISSO', 'Server', 'Network')),
    Page('/windows-evidence', 'Windows computers', 'sec', 'config_evidence', roles=('ISSO', 'Server', 'Network'), module='app.compliance.wincfg'),
    Page('/evidence/stale', 'Out of date', 'sec', 'config_evidence', roles=('Auditor', 'ISSO', 'Network', 'Server')),
    Page('/linux-remediation', 'Linux fixes', 'sec', 'config_evidence', roles=('ISSO', 'Network', 'Server')),
    # Evidence files
    Page('/evidence-package', 'Audit package', 'sec', 'evidence_files', roles=('ISSO', 'Auditor')),
    Page('/approvals', 'Approvals & e-signatures', 'sec', 'evidence_files', roles=('ISSO', 'Auditor', 'Network', 'Server', 'Finance', 'PM')),
    Page('/ocr', 'Search evidence files', 'sec', 'evidence_files', roles=('Auditor', 'ISSO', 'Network', 'Server')),
    Page('/capture', 'Evidence requests', 'sec', 'evidence_files', roles=('Auditor', 'Finance', 'HR', 'Help Desk', 'ISSO', 'Network', 'PM', 'Server')),
    Page('/capture/plans', 'Request plans', 'sec', 'evidence_files', roles=('Auditor', 'Finance', 'HR', 'Help Desk', 'ISSO', 'Network', 'PM', 'Server')),
    Page('/approvals/verify', 'Verify a signature', 'sec', 'evidence_files', roles=('ISSO', 'Auditor')),
    # Plans & action items
    Page('/grc', 'Security plans', 'sec', 'plans_action_items', roles=('ISSO', 'Auditor')),
    Page('/compliance/poam', 'Action items', 'sec', 'plans_action_items', roles=None),
    Page('/poam', 'Old action tracker', 'sec', 'plans_action_items', roles=('ISSO', 'Network', 'Server', 'Finance')),
    Page('/compliance/capa', 'Corrective actions', 'sec', 'plans_action_items', roles=None),
    Page('/compliance/dr', 'Disaster recovery', 'sec', 'plans_action_items', roles=None),
    # Audits & reviews
    Page('/audit', 'Audit log', 'sec', 'audits_reviews', roles=('ISSO', 'Auditor')),
    Page('/compliance/calendar', 'Audit calendar', 'sec', 'audits_reviews', roles=None),
    Page('/compliance/access-reviews', 'Access reviews', 'sec', 'audits_reviews', roles=('ISSO', 'Auditor')),
    Page('/compliance/policies', 'Policies & training', 'sec', 'audits_reviews', roles=None),
    Page('/compliance/cdrl', 'Required deliverables', 'sec', 'audits_reviews', roles=('ISSO', 'Auditor', 'PM', 'Finance')),
    Page('/reports/iso', 'Service management evidence', 'sec', 'audits_reviews', roles=None, cross_link_from=('reports',)),
    Page('/reports/qbr', 'Quarterly report', 'sec', 'audits_reviews', roles=('ISSO', 'Auditor', 'PM', 'Finance'), cross_link_from=('reports',)),
    # Contractor security
    Page('/cmmc', 'CMMC assessments', 'sec', 'contractor_security', roles=('Auditor', 'Executive', 'ISSO')),
    Page('/sprs', 'SPRS score', 'sec', 'contractor_security', roles=('Auditor', 'Executive', 'ISSO')),
    Page('/conmon', 'Monthly monitoring', 'sec', 'contractor_security', roles=('ISSO', 'Auditor')),
    Page('/dfars/incidents', 'Cyber incident clock', 'sec', 'contractor_security', roles=('Auditor', 'ISSO')),
    Page('/dfars/fedramp', 'Cloud vendor check', 'sec', 'contractor_security', roles=('Auditor', 'ISSO')),
    Page('/sbom', 'Software & vendor risk', 'sec', 'contractor_security', roles=('Server', 'ISSO', 'Finance', 'Auditor', 'PM')),
    Page('/export-control', 'Export and clearances', 'sec', 'contractor_security', roles=('Auditor', 'FSO', 'ISSO', 'PM')),
    # Opportunities
    Page('/proposals', 'Pipeline', 'biz', 'opportunities', roles=('Finance', 'PM', 'Proposal', 'BD')),   # E-03: Proposal full, BD read-only (page checks in proposals._gate)
    Page('/proposals/capture', 'Opportunities', 'biz', 'opportunities', roles=('BD', 'Executive', 'Proposal')),
    Page('/proposals/feed', 'Opportunity feed', 'biz', 'opportunities', roles=('BD', 'Executive', 'Proposal')),
    Page('/proposals/searches', 'Saved searches', 'biz', 'opportunities', roles=('BD', 'Executive', 'Proposal')),
    Page('/proposals/vehicles', 'Contract vehicles', 'biz', 'opportunities', roles=('BD', 'Executive', 'Proposal'), cross_link_from=('contracts',)),
    Page('/proposals/forecasts/import', 'Import forecasts', 'biz', 'opportunities', roles=('BD', 'Executive', 'Proposal')),
    Page('/intel/recompetes', 'Market intel', 'biz', 'opportunities', roles=None, kind='planned', reason='planned module, page not built yet'),
    # Proposals & pricing
    Page('/proposals/{id}/shred', 'Proposal workspace', 'biz', 'proposals_pricing', roles=None, kind='planned', reason='planned module, page not built yet'),
    Page('/content', 'Content library', 'biz', 'proposals_pricing', roles=None, kind='planned', reason='planned module, page not built yet'),
    Page('/pricing/rates', 'Rates and pricing', 'biz', 'proposals_pricing', roles=None, kind='planned', reason='planned module, page not built yet'),
    Page('/teaming', 'Teaming', 'biz', 'proposals_pricing', roles=None, kind='planned', reason='planned module, page not built yet'),
    # Contracts
    Page('/contracts', 'Contracts', 'biz', 'contracts', roles=('Contracts', 'Executive', 'Finance', 'PM')),
    Page('/contracts/clauses', 'Clause library', 'biz', 'contracts', roles=('Contracts', 'Executive', 'Finance', 'PM')),
    Page('/contracts/vehicles', 'Contract vehicles', 'biz', 'contracts', roles=('Contracts', 'Executive', 'Finance', 'PM'), kind='redirect', reason='the register lives at /proposals/vehicles (one home)'),
    # Finance
    Page('/finance', 'Overview', 'biz', 'finance', roles=None),
    Page('/finance/budget', 'Budget', 'biz', 'finance', roles=('Executive', 'Finance')),
    Page('/finance/capital', 'Capital budget', 'biz', 'finance', roles=('Finance', 'Admin', 'PM', 'Auditor', 'Network', 'Server', 'ISSO')),
    Page('/finance/tbm', 'Cost by service', 'biz', 'finance', roles=('Finance', 'Admin', 'PM', 'Auditor', 'Network', 'Server', 'ISSO')),
    Page('/finance/rules', 'Approval rules', 'biz', 'finance', roles=('Executive', 'Finance')),
    Page('/finance/sb-goals', 'Small-business goals', 'biz', 'finance', roles=None, kind='planned', reason='planned module, page not built yet'),
    # Purchasing
    Page('/finance/procurement', 'Purchase requests', 'biz', 'purchasing', roles=('Finance', 'Admin', 'PM', 'Auditor', 'Network', 'Server', 'ISSO', 'Help Desk')),
    Page('/approvals/delegations', 'Approval delegations', 'biz', 'purchasing', roles=None),
    Page('/supply-chain', 'Supply-chain screening', 'biz', 'purchasing', roles=('Auditor', 'Contracts', 'Executive', 'FSO', 'ISSO', 'PM'), cross_link_from=('contractor_security',)),
    # Time
    Page('/time', 'My timesheet', 'biz', 'time', roles=None),
    Page('/time/approve', 'Approvals', 'biz', 'time', roles=('Finance', 'TimeApprover')),
    Page('/time/codes', 'Charge codes', 'biz', 'time', roles=('Finance',)),
    Page('/time/reports', 'Time reports', 'biz', 'time', roles=None),
    # Projects
    Page('/projects', 'Projects', 'biz', 'projects', roles=None),
    Page('/projects/templates', 'Templates', 'biz', 'projects', roles=None),
    # People & HR
    Page('/hr', 'HR requests', 'biz', 'people', roles=None),
    Page('/people', 'People directory', 'biz', 'people', roles=None),
    Page('/people/org-chart', 'Org chart', 'biz', 'people', roles=None),
    Page('/fso/people', 'Clearances', 'biz', 'people', roles=None, kind='planned', reason='planned module, page not built yet'),
    # Users & access
    Page('/admin/users', 'Users', 'admin', 'users_access', roles='tenant_admin'),
    Page('/settings/access', 'Roles and permissions', 'admin', 'users_access', roles='platform'),
    Page('/auditors', 'Auditor accounts', 'admin', 'users_access', roles='tenant_admin'),
    Page('/sysadmin/ad', 'Directory accounts', 'admin', 'users_access', roles='platform'),
    Page('/apitokens', 'API tokens', 'admin', 'users_access', roles=('Auditor', 'Finance', 'HR', 'Help Desk', 'ISSO', 'Network', 'PM', 'Server')),
    # Sign-in security
    Page('/settings/security', 'Sign-in rules', 'admin', 'sign_in_security', roles='platform'),
    Page('/settings/password-policy', 'Passwords', 'admin', 'sign_in_security', roles='platform'),
    Page('/settings/webauthn', 'Security keys', 'admin', 'sign_in_security', roles='platform'),
    Page('/settings/sessions', 'Sessions', 'admin', 'sign_in_security', roles='platform'),
    Page('/settings/sso', 'Single sign-on', 'admin', 'sign_in_security', roles='platform'),
    Page('/admin/crypto', 'Encryption', 'admin', 'sign_in_security', roles='platform'),
    # Customers
    Page('/orgs', 'Customers', 'admin', 'customers', roles='platform'),
    Page('/setup/customer', 'Customer set-up', 'admin', 'customers', roles='platform'),
    Page('/setup/assign', 'Assign records', 'admin', 'customers', roles='platform'),
    # Connections
    Page('/integrations/servicenow', 'External ticket sync', 'admin', 'connections', roles='tenant_admin'),
    Page('/apidocs', 'API guide', 'admin', 'connections', roles='platform'),
    Page('/ai/runs', 'Automated review runs', 'admin', 'connections', roles='platform', reason='only shown when the optional AI module is turned on'),
    # System
    Page('/settings', 'General settings', 'admin', 'system', roles='platform'),
    Page('/settings/backup', 'Backup and restore', 'admin', 'system', roles='platform'),
    Page('/settings/time', 'Clock and time zone', 'admin', 'system', roles='platform'),
    Page('/settings/lifecycle', 'Lifecycle rules', 'admin', 'system', roles='platform'),
    Page('/itsm/sla', 'Response-time targets', 'admin', 'system', roles='platform'),
    Page('/diagnostics', 'Diagnostics', 'admin', 'system', roles='platform'),
    Page('/setup/checklist', 'Set-up guide', 'admin', 'system', roles='platform'),
    # Reports
    Page('/reports', 'Report library', 'top', 'reports', roles=None),
    Page('/reports/schedules', 'Scheduled reports', 'top', 'reports', roles=None),
    Page('/reports/schedules/new', 'New schedule', 'top', 'reports', roles=None),
    Page('/reports/customer', 'Customer report', 'top', 'reports', roles='tenant_admin'),
    # User menu
    Page('/about', 'About MMIT', 'top', 'user_menu', roles=None),
    Page('/legal', 'Legal notice', 'top', 'user_menu', roles=None),
    Page('/settings/mfa', 'My sign-in security', 'top', 'user_menu', roles=None),
)

HIDDEN = (
    Page('/cmdb/sync', 'Sync sources', 'assets', None, roles='platform', kind='detail', parent='/assets', reason='opened from the Sync sources button on All assets (global admins)'),
    Page('/search', '/search', None, None, kind='page', reason='top-bar search results page'),
    Page('/agent/mmit_agent.py', '/agent/mmit_agent.py', None, None, kind='file', reason='file download'),
    Page('/certs-ca.pem', '/certs-ca.pem', None, None, kind='file', reason='file download'),
    Page('/ha/health', '/ha/health', None, None, kind='api', reason='health probe (API)'),
    Page('/ha/snapshot', '/ha/snapshot', None, None, kind='api', reason='API'),
    Page('/ha/status', '/ha/status', None, None, kind='api', reason='API'),
    Page('/forgot', '/forgot', None, None, kind='auth', reason='sign-in flow'),
    Page('/setup/first-admin', '/setup/first-admin', None, None, kind='auth', reason='first-run flow'),
    Page('/m/oncall', '/m/oncall', None, None, kind='mobile', reason='mobile view of On-call'),
    Page('/cmdb', '/cmdb', None, None, kind='redirect', reason='redirect to /assets'),
    Page('/sam', '/sam', None, None, kind='redirect', reason='redirect to /licenses'),
    Page('/approvals/pubkey.pem', '/approvals/pubkey.pem', None, None, kind='file', reason='file download'),
    Page('/about/update-status', '/about/update-status', None, None, kind='fragment', reason='fragment'),
    Page('/audit/head', '/audit/head', None, None, kind='fragment', reason='fragment/API'),
    Page('/audit/verify', '/audit/verify', None, None, kind='api', reason='action'),
    Page('/cloud/price', '/cloud/price', None, None, kind='fragment', reason='fragment'),
    Page('/library/tasks', '/library/tasks', None, None, kind='fragment', reason='fragment'),
    Page('/vulnscan/progress', '/vulnscan/progress', None, None, kind='fragment', reason='fragment'),
    Page('/ipam/dhcp/reservations', '/ipam/dhcp/reservations', None, None, kind='detail', parent='/ipam/dhcp', reason='child of DHCP leases'),
    # linked pages with no menu home (PAGE-HELP-LINES.md): known to the guard, never in menus; can_open follows the parent row
    Page('/monitoring/add', 'Add device', None, None, kind='detail', parent='/monitoring', reason='linked from /monitoring'),
    Page('/monitoring/snmp', 'Add SNMP devices', None, None, kind='detail', parent='/monitoring', reason='linked from /monitoring'),
    Page('/monitoring/agents', 'Server agents', None, None, kind='detail', parent='/monitoring', reason='linked from /monitoring'),
    Page('/tickets/new', 'New ticket', None, None, kind='detail', parent='/tickets', reason='linked from /tickets'),
    Page('/changes/new', 'New change', None, None, kind='detail', parent='/changes', reason='linked from /changes'),
    Page('/catalog/admin', 'Request form builder', None, None, kind='detail', parent='/catalog', reason='linked from /catalog'),
    Page('/kb/new', 'New article', None, None, kind='detail', parent='/kb', reason='linked from /kb'),
    Page('/hr/new', 'New HR request', None, None, kind='detail', parent='/hr', reason='linked from /hr'),
    Page('/contacts/new', 'New contact', None, None, kind='detail', parent='/contacts', reason='linked from /contacts'),
    Page('/contacts/roles', 'Contact roles', None, None, kind='detail', parent='/contacts', reason='linked from /contacts'),
    Page('/ipsec/new', 'New VPN tunnel', None, None, kind='detail', parent='/ipsec', reason='linked from /ipsec'),
    Page('/dcim/cables', 'Cables', None, None, kind='detail', parent='/dcim', reason='linked from /dcim'),
    Page('/dcim/power', 'Power circuits', None, None, kind='detail', parent='/dcim', reason='linked from /dcim'),
    Page('/dcim/reports', 'Rack capacity', None, None, kind='detail', parent='/dcim', reason='linked from /dcim'),
    Page('/settings/profiles/compare', 'Compare profiles', None, None, kind='detail', parent='/settings/profiles', reason='linked from /settings/profiles'),
    Page('/settings/profiles/deviations', 'Profile deviations', None, None, kind='detail', parent='/settings/profiles', reason='linked from /settings/profiles'),
    Page('/settings/profiles/drift', 'Profile drift', None, None, kind='detail', parent='/settings/profiles', reason='linked from /settings/profiles'),
    Page('/compliance/cis-controls/mapping', 'CIS Controls mapping', None, None, kind='detail', parent='/compliance/cis-controls', reason='linked from /compliance/cis-controls'),
    Page('/compliance/csf/import', 'Import CSF crosswalk', None, None, kind='detail', parent='/compliance/csf', reason='linked from /compliance/csf'),
    Page('/compliance/csf/profile', 'CSF profile', None, None, kind='detail', parent='/compliance/csf', reason='linked from /compliance/csf'),
    Page('/vuln-due/history', 'Due date history', None, None, kind='detail', parent='/vuln-due', reason='linked from /vuln-due'),
    Page('/export-control/people', 'U.S. person records', None, None, kind='detail', parent='/export-control', reason='linked from /export-control'),
    Page('/settings/ai', 'Automated review settings', None, None, kind='detail', parent='/settings', reason='linked from /settings'),
    Page('/reports/schedules/allowlist', 'Allowed report recipients', None, None, kind='detail', parent='/reports/schedules', reason='linked from /reports/schedules'),
    Page('/portal/deliverables', 'Contract deliverables', None, None, kind='detail', parent='/portal', reason='linked from /portal'),
    Page('/portal/projects', 'Project status', None, None, kind='detail', parent='/portal', reason='linked from /portal'),
    Page('/me/password', 'My password', None, None, kind='detail', parent='/settings/mfa', reason='opened from My sign-in security (own account)'),
    Page('/me/security-keys', 'My security keys', None, None, kind='detail', parent='/settings/mfa', reason='opened from My sign-in security (own account)'),
    Page('/me/sessions', 'My sessions', None, None, kind='detail', parent='/settings/mfa', reason='opened from My sign-in security (own account)'),
    Page('/me/timezone', 'My time zone', None, None, kind='detail', parent='/settings/mfa', reason='opened from My sign-in security (own account)'),
)

GATED = frozenset(['/about', '/admin/crypto', '/admin/users', '/alerts', '/alerts/routing', '/apidocs', '/approvals', '/approvals/verify', '/assets', '/assets/lifecycle/edge', '/assets/lifecycle/eol', '/assets/lifecycle/property', '/audit', '/auditors', '/backups', '/calendar', '/catalog', '/certauto', '/certs', '/change/cab', '/changes', '/checklists/attestations', '/checklists/manual', '/circuits', '/cloud', '/cmdb/sync', '/compliance', '/compliance/access-reviews', '/compliance/calendar', '/compliance/capa', '/compliance/cdrl', '/compliance/cis-controls', '/compliance/coverage', '/compliance/csf', '/compliance/dr', '/compliance/hub', '/compliance/poam', '/compliance/policies', '/compliance/workspace', '/conmon', '/contacts', '/contacts/update', '/dcim', '/dcim/library', '/dcim/pdus', '/diagnostics', '/evidence-package', '/fim', '/finance', '/finance/capital', '/finance/procurement', '/finance/tbm', '/findings', '/flows', '/frameworks', '/fwrules', '/grc', '/health', '/hr', '/integrations/servicenow', '/ipam', '/ipam/dhcp', '/ipam/dns', '/ipsec', '/isso', '/itsm/sla', '/jobs', '/kb', '/legal', '/library', '/licenses', '/linux-evidence', '/logs', '/mir', '/mir/settings', '/monitoring', '/monitoring/maintenance', '/monitoring/thresholds', '/monitoring/traps', '/netcfg', '/netcfg/destinations', '/netcfg/exports', '/netpatch', '/network-evidence', '/noc', '/oncall', '/orgs', '/pam', '/patching', '/people', '/people/org-chart', '/poam', '/portal', '/ports', '/posture/cve', '/problems', '/projects', '/projects/templates', '/proposals', '/reminders', '/reports', '/reports/customer', '/reports/iso', '/reports/qbr', '/reports/schedules', '/reports/schedules/new', '/sbom', '/scans', '/scans/imports', '/services', '/settings', '/settings/access', '/settings/backup', '/settings/password-policy', '/settings/profiles', '/settings/security', '/settings/sessions', '/settings/sso', '/settings/time', '/settings/webauthn', '/setup/assign', '/setup/checklist', '/setup/customer', '/software', '/statuspage', '/stockroom', '/tickets', '/topology', '/vault', '/vendors', '/vuln-due', '/vulns', '/vulnscan', '/windows-evidence'])


_ROUTES = None   # set of live GET paths once bind_routes() ran; None = unknown (unit tests without the app): keep every row

def bind_routes(paths):
    """Called once by main.py after every router is included: rows whose href is not a live GET route are dropped."""
    global _ROUTES
    _ROUTES = frozenset(paths)
    _cache.clear()

_cache = {}
def module_present(mod):
    if not mod: return True
    if mod not in _cache:
        try: _cache[mod] = importlib.util.find_spec(mod) is not None
        except (ImportError, ValueError): _cache[mod] = False
    return _cache[mod]

def is_live(p):
    """A menu page that exists in this build: kind page, module installed, route present (when routes are bound)."""
    return p.kind == "page" and module_present(p.module) and (_ROUTES is None or p.href in _ROUTES)

HUB_BY_KEY = {h.key: h for h in HUBS}
def _load_help():
    try:
        with open(os.path.join(os.path.dirname(__file__), "data", "page_help_lines.json"), encoding="utf-8") as f: d = json.load(f)
    except (OSError, ValueError): return {}
    return {k: (v.get("help") or "") for k, v in d.items() if isinstance(v, dict)}
_HELP = _load_help()
def _with_help(rows): return tuple(_dc_replace(p, help=p.help or _HELP.get(p.href, "")) for p in rows)
PAGES, HIDDEN = _with_help(PAGES), _with_help(HIDDEN)
_PARENT_ROLES = {p.href: p.roles for p in PAGES}
HIDDEN = tuple(_dc_replace(p, roles=_PARENT_ROLES.get(p.parent)) if p.kind == "detail" and p.roles is None and p.parent in _PARENT_ROLES else p for p in HIDDEN)

PAGE_BY_HREF = {p.href: p for p in PAGES + HIDDEN}

def hub(key):
    return HUB_BY_KEY.get(key)

def hubs(section=None):
    """Hubs in menu order, optionally for one section."""
    return [h for h in HUBS if section is None or h.section == section]

def pages(live=True):
    """Menu pages (kind page) in registry order; live=True drops planned, stripped and route-less rows."""
    return [p for p in PAGES if p.kind == "page" and (not live or is_live(p))]

def tabs(key, live=True):
    """[(Page, is_cross_link)] for one hub: its own pages in task order, then cross-link tabs (marked)."""
    own = [(p, False) for p in PAGES if p.hub == key and p.kind == "page" and (not live or is_live(p))]
    cross = [(p, True) for p in PAGES if key in p.cross_link_from and p.kind == "page" and (not live or is_live(p))]
    return own + cross

def page_for(path, live=True):
    """The menu page a path belongs to: exact href, else the longest href that is a path prefix (detail pages inherit the hub of
    their list page). None when the path has no home (top-level search, sign-in, API)."""
    path = (path or "/").split("?")[0]
    if path.startswith("/change/") and path not in PAGE_BY_HREF: path = "/changes/" + path[len("/change/"):]
    best = None
    for p in PAGES:
        if p.kind != "page" or (live and not is_live(p)): continue
        if path == p.href or path.startswith(p.href.rstrip("/") + "/"):
            if best is None or len(p.href) > len(best.href): best = p
    return best

def section_label(key):
    return dict(SECTIONS).get(key, "Reports" if key == TOP else key)

def problems():
    """Static checks the guard tests assert on (returns a list of strings; empty = clean)."""
    out = []; seen = set()
    for p in PAGES + HIDDEN:
        if p.href in seen: out.append(f"duplicate href {p.href}")
        seen.add(p.href)
        if p.kind not in KINDS: out.append(f"{p.href}: unknown kind {p.kind}")
        if p.kind != "page" and not p.reason: out.append(f"{p.href}: hidden row needs a reason")
        if p.kind == "detail" and not p.parent: out.append(f"{p.href}: detail row needs a parent")
    for p in PAGES:
        if p.hub not in HUB_BY_KEY: out.append(f"{p.href}: unknown hub {p.hub}")
        elif HUB_BY_KEY[p.hub].section != p.section: out.append(f"{p.href}: section {p.section} differs from its hub's")
        for x in p.cross_link_from:
            if x not in HUB_BY_KEY: out.append(f"{p.href}: unknown cross-link hub {x}")
    for h in HUBS:
        if h.section not in dict(SECTIONS) and h.section != TOP: out.append(f"hub {h.key}: unknown section {h.section}")
        n = len(tabs(h.key, live=False))
        if not any(p.hub == h.key for p in PAGES): out.append(f"hub {h.key} has no pages")
        if n > 8: out.append(f"hub {h.key} has {n} tabs (max 8)")
    for s, _l in SECTIONS:
        if len(hubs(s)) > 8: out.append(f"section {s} has {len(hubs(s))} hubs (max 8)")
    return out
