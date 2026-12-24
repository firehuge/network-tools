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
            "MMIT", "SNMP", "CIS", "NIST", "CSF", "CMMC", "SPRS",
            "POA")   # POA&M (plan of action and milestones): the approved Compliance tab "Exceptions & POA&M"            # ISO, ITIL, AI and ServiceNow are spelled out in labels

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
    Hub('firewalls', 'Firewalls', 'ops'),
    Hub('logs', 'Logs', 'ops'),
    Hub('passwords_access', 'Passwords & access', 'ops'),
    Hub('automation', 'Automation', 'ops'),
    Hub('compliance', 'Compliance', 'sec'),
    Hub('vulnerabilities', 'Vulnerabilities', 'sec'),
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
    Page('/service-map', 'Service dependencies', 'itsm', 'changes', roles=('Network', 'Server', 'ISSO', 'Admin', 'Auditor', 'PM', 'Help Desk')),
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
    Page('/certmon/expiring', 'Expiring soon', 'assets', 'certificates', roles=('Auditor', 'Finance', 'HR', 'Help Desk', 'ISSO', 'Network', 'PM', 'Server')),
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
    Page('/health', 'Needs attention', 'ops', 'monitoring', roles=None),
    Page('/fim', 'File changes', 'ops', 'monitoring', roles=('ISSO', 'Server', 'Auditor')),
    # Patching
    Page('/netpatch', 'Network devices', 'ops', 'patching', roles=('Network', 'ISSO', 'Server', 'Auditor', 'PM')),
    Page('/patching', 'Servers', 'ops', 'patching', roles=('Server', 'ISSO', 'Network', 'Auditor', 'PM')),
    # Backups & configs
    Page('/netcfg', 'Device configs', 'ops', 'backups_configs', roles=None),
    Page('/netcfg/changes', 'Config changes', 'ops', 'backups_configs', roles=('Auditor', 'ISSO', 'Network')),
    Page('/netcfg/exports', 'Config exports', 'ops', 'backups_configs', roles='platform'),
    Page('/netcfg/destinations', 'Backup destinations', 'ops', 'backups_configs', roles=('Network', 'ISSO')),
    Page('/backups', 'Backup jobs', 'ops', 'backups_configs', roles=('Server', 'Network', 'ISSO')),
    # Network map
    Page('/topology', 'Map', 'ops', 'network_map', roles=('Network', 'Server', 'ISSO')),
    Page('/ports', 'Switch ports', 'ops', 'network_map', roles=None),
    Page('/circuits', 'Circuits', 'ops', 'network_map', roles=None),
    Page('/ipsec', 'VPN tunnels', 'ops', 'network_map', roles=None),
    Page('/flows', 'Traffic', 'ops', 'network_map', roles=('Network', 'Server', 'ISSO')),
    Page('/ipam', 'IP addresses', 'ops', 'network_map', roles=None),
    Page('/ipam/dhcp', 'DHCP leases', 'ops', 'network_map', roles=('Network', 'Server', 'ISSO', 'Help Desk', 'Auditor')),
    Page('/ipam/dns', 'DNS check', 'ops', 'network_map', roles=('Network', 'Server', 'ISSO', 'Help Desk', 'Auditor')),
    # Firewalls
    Page('/fwrules', 'Firewall rules', 'ops', 'firewalls', roles=None),
    # Logs
    Page('/logs', 'Log search', 'ops', 'logs', roles=None),
    Page('/logs/retention', 'Log retention', 'ops', 'logs', roles=('Auditor', 'ISSO', 'Network', 'Server')),
    # Passwords & access
    Page('/vault', 'Password vault', 'ops', 'passwords_access', roles=('ISSO', 'Server', 'Network')),
    Page('/pam', 'Admin access control', 'ops', 'passwords_access', roles=('Network', 'Server', 'ISSO')),
    Page('/pam/audit', 'Access history', 'ops', 'passwords_access', roles=('ISSO',)),
    # Automation
    Page('/jobs', 'Automation jobs', 'ops', 'automation', roles=None),
    Page('/agent-telemetry', 'Agent telemetry', 'ops', 'automation', roles=('Network', 'Server', 'ISSO', 'Auditor')),
    Page('/service-restarter', 'Service restarter', 'ops', 'automation', roles=('Server', 'Network', 'ISSO', 'Auditor')),
    Page('/agent-scripts', 'Script runner', 'ops', 'automation', roles=('Server', 'Network', 'ISSO', 'Auditor')),
    # Compliance (6 tabs, Compliance phase 2)
    Page('/compliance/hub', 'Overview', 'sec', 'compliance', roles=None),
    Page('/compliance/findings', 'Findings', 'sec', 'compliance', roles=None),
    Page('/compliance/devices', 'Devices', 'sec', 'compliance', roles=None),
    Page('/compliance/controls', 'Controls', 'sec', 'compliance', roles=None),
    Page('/compliance/exceptions', 'Exceptions & POA&M', 'sec', 'compliance', roles=None),
    Page('/compliance/scans', 'Scans & imports', 'sec', 'compliance', roles=None),
    Page('/library', 'Control libraries', 'sec', 'compliance', roles=None),
    # Vulnerabilities (one merged page, 2 views)
    Page('/vulnerabilities', 'By vulnerability', 'sec', 'vulnerabilities', roles=None),
    Page('/vulnerabilities/by-device', 'By device', 'sec', 'vulnerabilities', roles=None),
    # Evidence files
    Page('/approvals', 'Approvals & e-signatures', 'sec', 'evidence_files', roles=('ISSO', 'Auditor', 'Network', 'Server', 'Finance', 'PM')),
    Page('/ocr', 'Search evidence files', 'sec', 'evidence_files', roles=('Auditor', 'ISSO', 'Network', 'Server')),
    Page('/capture', 'Evidence requests', 'sec', 'evidence_files', roles=('Auditor', 'Finance', 'HR', 'Help Desk', 'ISSO', 'Network', 'PM', 'Server')),
    Page('/capture/plans', 'Request plans', 'sec', 'evidence_files', roles=('Auditor', 'Finance', 'HR', 'Help Desk', 'ISSO', 'Network', 'PM', 'Server')),
    Page('/approvals/verify', 'Verify a signature', 'sec', 'evidence_files', roles=('ISSO', 'Auditor')),
    # Plans & action items
    Page('/grc', 'Security plans', 'sec', 'plans_action_items', roles=('ISSO', 'Auditor')),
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
    Page('/business/opportunity-radar', 'Opportunity radar', 'biz', 'opportunities', roles=('BD', 'Executive', 'Finance', 'PM', 'Proposal')),
    Page('/proposals/searches', 'Saved searches', 'biz', 'opportunities', roles=('BD', 'Executive', 'Proposal')),
    Page('/proposals/vehicles', 'Contract vehicles', 'biz', 'opportunities', roles=('BD', 'Executive', 'Proposal'), cross_link_from=('contracts',)),
    Page('/proposals/forecasts/import', 'Import forecasts', 'biz', 'opportunities', roles=('BD', 'Executive', 'Proposal')),
    Page('/intel/recompetes', 'Market intel', 'biz', 'opportunities', roles=('BD', 'Executive', 'Proposal')),
    # Proposals & pricing
    Page('/proposals/content', 'Content library', 'biz', 'proposals_pricing', roles=('Proposal', 'BD', 'PM', 'Executive')),
    Page('/library/past-performance', 'Past performance', 'biz', 'proposals_pricing', roles=('Proposal', 'BD', 'PM', 'Executive')),
    Page('/library/resumes', 'Resumes', 'biz', 'proposals_pricing', roles=('Proposal', 'BD', 'PM', 'Executive')),
    Page('/pricing/rates', 'Rates and pricing', 'biz', 'proposals_pricing', roles=('Pricing', 'Executive')),
    Page('/pricing/lcats', 'Labor categories', 'biz', 'proposals_pricing', roles=('Pricing', 'Executive')),
    Page('/pricing/per-diem', 'Travel & per diem', 'biz', 'proposals_pricing', roles=('Pricing', 'Executive')),
    Page('/pricing/escalation', 'Escalation & calendar', 'biz', 'proposals_pricing', roles=('Pricing', 'Executive')),
    Page('/teaming', 'Teaming', 'biz', 'proposals_pricing', roles=('Contracts', 'Pricing', 'Executive', 'BD', 'Proposal')),
    # Contracts
    Page('/contracts', 'Contracts', 'biz', 'contracts', roles=('Contracts', 'Executive', 'Finance', 'PM')),
    Page('/contracts/clauses', 'Clause library', 'biz', 'contracts', roles=('Contracts', 'Executive', 'Finance', 'PM')),
    Page('/contracts/ecfr', 'Federal regulations', 'biz', 'contracts', roles=('Contracts', 'Executive', 'Finance', 'PM')),
    Page('/contracts/vehicles', 'Contract vehicles', 'biz', 'contracts', roles=('Contracts', 'Executive', 'Finance', 'PM'), kind='redirect', reason='the register lives at /proposals/vehicles (one home)'),
    # Finance
    Page('/exec', 'Executive dashboard', 'biz', 'finance', roles=('Executive',)),
    Page('/executive/posture', 'Executive posture', 'biz', 'finance', roles=('Executive', 'ISSO', 'Auditor')),
    Page('/portfolio', 'Portfolio rollup', 'biz', 'finance', roles=('Executive',)),
    Page('/finance', 'Overview', 'biz', 'finance', roles=None),
    Page('/finance/budget', 'Budget', 'biz', 'finance', roles=('Executive', 'Finance')),
    Page('/finance/capital', 'Capital budget', 'biz', 'finance', roles=('Finance', 'Admin', 'PM', 'Auditor', 'Network', 'Server', 'ISSO')),
    Page('/finance/tbm', 'Cost by service', 'biz', 'finance', roles=('Finance', 'Admin', 'PM', 'Auditor', 'Network', 'Server', 'ISSO')),
    Page('/finance/rules', 'Approval rules', 'biz', 'finance', roles=('Executive', 'Finance')),
    Page('/finance/sb-goals', 'Small-business goals', 'biz', 'finance', roles=None, kind='planned', reason='planned module, page not built yet'),
    # Purchasing
    Page('/finance/procurement', 'Purchase requests', 'biz', 'purchasing', roles=('Finance', 'Admin', 'PM', 'Auditor', 'Network', 'Server', 'ISSO', 'Help Desk')),
    Page('/approvals/delegations', 'Approval delegations', 'biz', 'purchasing', roles='staff'),
    Page('/supply-chain', 'Supply-chain screening', 'biz', 'purchasing', roles=('Auditor', 'Contracts', 'Executive', 'FSO', 'ISSO', 'PM'), cross_link_from=('contractor_security',)),
    # Time
    Page('/time', 'My timesheet', 'biz', 'time', roles='staff'),
    Page('/time/approve', 'Approvals', 'biz', 'time', roles=('Finance', 'TimeApprover')),
    Page('/time/codes', 'Charge codes', 'biz', 'time', roles=('Finance',)),
    Page('/time/reports', 'Time reports', 'biz', 'time', roles='staff'),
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
    Page('/apitokens', 'API keys', 'admin', 'users_access', roles=('Auditor', 'Finance', 'HR', 'Help Desk', 'ISSO', 'Network', 'PM', 'Server')),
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
    Page('/integrations/jira-pagerduty', 'Jira & pager duty', 'admin', 'connections', roles='tenant_admin'),
    Page('/integrations/chatops-itsm', 'Chat & incident sync', 'admin', 'connections', roles='tenant_admin'),
    Page('/integrations/device-sources', 'Device sources', 'admin', 'connections', roles='tenant_admin'),
    Page('/integrations/enterprise', 'Enterprise connectors', 'admin', 'connections', roles='tenant_admin'),
    Page('/integrations/itential', 'Itential automation', 'admin', 'connections', roles='tenant_admin'),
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
    Page('/admin/ui-gallery', 'Component gallery', 'admin', 'system', roles='platform'),
    # Reports
    Page('/reports', 'Report library', 'top', 'reports', roles=None),
    Page('/reports/schedules', 'Scheduled reports', 'top', 'reports', roles=None),
    Page('/reports/schedules/new', 'New schedule', 'top', 'reports', roles=None),
    Page('/reports/customer', 'Customer report', 'top', 'reports', roles='tenant_admin'),
    # User menu
    Page('/about', 'About MMIT', 'top', 'user_menu', roles=None),
    Page('/legal', 'Legal notice', 'top', 'user_menu', roles=None),
    Page('/persona', 'Role dashboard', 'top', 'user_menu', roles='staff'),
    Page('/settings/mfa', 'My sign-in security', 'top', 'user_menu', roles=None),
)

HIDDEN = (
    Page('/security/threat-intel', 'Threat-intel IP reputation', None, None, roles=('ISSO', 'Network', 'Server', 'Auditor'), kind='detail', parent='/compliance/findings', reason='Opt-in AbuseIPDB v2 and AlienVault OTX public IP reputation enrichment linked from Findings'),
    Page('/exec/board-pack/{pack_id}', 'Board pack', None, None, roles=('Executive',), kind='detail', parent='/exec', reason='Quarterly printable board pack snapshot opened from Executive dashboard'),
    Page('/persona/{persona}', 'Role view', None, None, roles='staff', kind='detail', parent='/persona', reason='Role-specific persona dashboard tiles opened from Role dashboard'),
    Page('/intel', 'Market intel', None, None, roles=('BD', 'Executive', 'Proposal', 'Contracts'), kind='detail', parent='/intel/recompetes', reason='Redirects to Market intel recompete radar (/intel/recompetes)'),
    Page('/intel/agency/{code}', 'Agency intel', None, None, roles=('BD', 'Executive', 'Proposal'), kind='detail', parent='/intel/recompetes', reason='Agency spend and incumbent detail linked from Market intel'),
    Page('/intel/entity/{uei}', 'Entity profile', None, None, roles=('BD', 'Executive', 'Proposal', 'Contracts'), kind='detail', parent='/intel/recompetes', reason='Competitor and teaming partner profile linked from Market intel and contracts'),
    Page('/pathtrace', 'Path tracing', None, None, roles=('Network', 'Server', 'ISSO', 'Admin', 'Auditor', 'PM', 'Help Desk'), kind='detail', parent='/service-map', reason='End-to-end application path tracing and single-point-of-failure check, linked from Service dependency map and Firewall rules'),
    Page('/compliance', 'Device checks', None, None, roles=None, kind='detail', parent='/compliance/devices', reason='Compliance phase 2: linked from /compliance/devices (More in this area); keeps its own roles'),
    Page('/compliance/workspace', 'Workspace', None, None, roles=('ISSO', 'Auditor', 'Network', 'Server'), kind='detail', parent='/compliance/hub', reason='Compliance phase 2: linked from /compliance/hub (More in this area); keeps its own roles'),
    Page('/compliance/coverage', 'Coverage', None, None, roles=('ISSO', 'Network', 'Server', 'Auditor'), kind='detail', parent='/compliance/controls', reason='Compliance phase 2: linked from /compliance/controls (More in this area); keeps its own roles'),
    Page('/frameworks', 'Frameworks', None, None, roles=None, kind='detail', parent='/compliance/controls', reason='Compliance phase 2: linked from /compliance/controls (More in this area); keeps its own roles'),
    Page('/compliance/csf', 'NIST CSF', None, None, roles=('ISSO', 'Auditor', 'Network', 'Server'), kind='detail', parent='/compliance/controls', reason='Compliance phase 2: linked from /compliance/controls (More in this area); keeps its own roles'),
    Page('/compliance/audit-windows', 'Auditor assessments', None, None, roles=('ISSO', 'Auditor'), kind='detail', parent='/compliance/controls', reason='Time-bounded read-only auditor assessment windows and provided-by-client checklist, linked from the compliance workspace'),
    Page('/compliance/crosswalks', 'Framework crosswalks', None, None, roles=('ISSO', 'Auditor', 'Network', 'Server'), kind='detail', parent='/compliance/controls', reason='Compliance crosswalks (SOC 2, ISO 27001, HIPAA, PCI-DSS 4.0) linked from compliance workspace'),
    Page('/compliance/overlays', 'Compliance overlays', None, None, roles=('ISSO', 'Auditor', 'Network', 'Server'), kind='detail', parent='/compliance/controls', reason='FedRAMP Rev 5 and DoD IL4/IL5 OSCAL 1.2.3 overlays linked from compliance workspace'),
    Page('/settings/profiles', 'Check profiles', None, None, roles=('Auditor', 'ISSO', 'Network', 'Server', 'tenant_admin'), kind='detail', parent='/compliance/scans', reason='Compliance phase 2: linked from /compliance/scans (More in this area); keeps its own roles'),
    Page('/findings', 'Findings', None, None, roles=None, kind='detail', parent='/compliance/findings', reason='Compliance phase 2: linked from /compliance/findings (More in this area); keeps its own roles'),
    Page('/vuln-due', 'Due dates', None, None, roles=('Network', 'Server', 'ISSO', 'Auditor', 'PM', 'Finance', 'Help Desk'), kind='detail', parent='/compliance/findings', reason='Compliance phase 2: linked from /compliance/findings (More in this area); keeps its own roles'),
    Page('/isso', 'Fix queue', None, None, roles=('ISSO', 'Server', 'Network'), kind='detail', parent='/compliance/findings', reason='Compliance phase 2: linked from /compliance/findings (More in this area); keeps its own roles'),
    Page('/scans', 'Scans', None, None, roles=None, kind='detail', parent='/compliance/scans', reason='Compliance phase 2: linked from /compliance/scans (More in this area); keeps its own roles'),
    Page('/scans/imports', 'Import scan results', None, None, roles=None, kind='detail', parent='/compliance/scans', reason='Compliance phase 2: linked from /compliance/scans (More in this area); keeps its own roles'),
    Page('/vulnscan', 'Server scans', None, None, roles=('Server', 'ISSO'), kind='detail', parent='/compliance/scans', reason='Compliance phase 2: linked from /compliance/scans (More in this area); keeps its own roles'),
    Page('/linux-scans', 'Linux scan profiles', None, None, roles=('ISSO', 'Network', 'Server'), kind='detail', parent='/compliance/scans', reason='Compliance phase 2: linked from /compliance/scans (More in this area); keeps its own roles'),
    Page('/checklists/manual', 'Manual checks', None, None, roles=('ISSO', 'Network', 'Server', 'Auditor', 'PM'), kind='detail', parent='/compliance/findings', reason='Compliance phase 2: linked from /compliance/findings (More in this area); keeps its own roles'),
    Page('/checklists/attestations', 'Check sign-offs', None, None, roles=None, kind='detail', parent='/compliance/exceptions', reason='Compliance phase 2: linked from /compliance/exceptions (More in this area); keeps its own roles'),
    Page('/compliance/cis-controls', 'CIS Controls', None, None, roles=('ISSO', 'Auditor', 'Network', 'Server'), kind='detail', parent='/compliance/controls', reason='Compliance phase 2: linked from /compliance/controls (More in this area); keeps its own roles'),
    Page('/network-evidence', 'Network devices', None, None, roles=('ISSO', 'Network', 'Server'), kind='detail', parent='/compliance/devices', reason='Compliance phase 2: linked from /compliance/devices (More in this area); keeps its own roles'),
    Page('/linux-evidence', 'Linux servers', None, None, roles=('ISSO', 'Server', 'Network'), kind='detail', parent='/compliance/devices', reason='Compliance phase 2: linked from /compliance/devices (More in this area); keeps its own roles'),
    Page('/windows-evidence', 'Windows computers', None, None, roles=('ISSO', 'Server', 'Network'), module='app.compliance.wincfg', kind='detail', parent='/compliance/devices', reason='Compliance phase 2: linked from /compliance/devices (More in this area); keeps its own roles'),
    Page('/evidence/stale', 'Out of date', None, None, roles=('Auditor', 'ISSO', 'Network', 'Server'), kind='detail', parent='/compliance/hub', reason='Compliance phase 2: linked from /compliance/hub (More in this area); keeps its own roles'),
    Page('/compliance/crypto-inventory', 'Crypto inventory', None, None, roles=('ISSO', 'Auditor', 'Server', 'Network'), kind='detail', parent='/compliance/hub', reason='Compliance cryptographic algorithm inventory and FIPS runtime posture; linked from /compliance/hub and /admin/crypto'),
    Page('/compliance/agency-checklists', 'Agency checklists', None, None, roles=('ISSO', 'Auditor', 'Server', 'Network'), kind='detail', parent='/compliance/hub', reason='Import-only SCSEM and custom agency checklists; linked from /compliance/hub and /compliance/scans'),
    Page('/compliance/itil-iso20k', 'Service management mapping', None, None, roles=('ISSO', 'Auditor', 'Server', 'Network'), kind='detail', parent='/compliance/controls', reason='ITIL 4 practice mapping and ISO/IEC 20000-1 clause drill-down with auditor exports; linked from /compliance/controls'),
    Page('/backups/restore-tests', 'Backup restore tests', None, None, roles=('ISSO', 'Auditor', 'Server'), kind='detail', parent='/settings/backup', reason='Non-destructive backup restore verification (CP-9); linked from /settings/backup'),
    Page('/integrations/hub', 'Integrations hub', None, None, roles='tenant_admin', kind='detail', parent='/integrations/servicenow', reason='Unified connector health, status, and one-click test hub across all MMIT integrations; linked from Connections pages'),
    Page('/integrations/mcp', 'MCP hub', None, None, roles='tenant_admin', kind='detail', parent='/integrations/servicenow', reason='BYO MCP connector and optional token-scoped read-only MMIT MCP endpoint; linked from Connections pages'),
    Page('/compliance/cloud-posture', 'Cloud posture', None, None, roles=('ISSO', 'Auditor', 'Server', 'Network'), kind='detail', parent='/compliance/controls', reason='Deterministic read-only multi-cloud posture evaluator across AWS, Azure, and GCP inventory; linked from /compliance/controls'),
    Page('/compliance/auto-evidence', 'Auto-evidence pipeline', None, None, roles=('ISSO', 'Auditor', 'Server', 'Network'), kind='detail', parent='/compliance/controls', reason='Automatic SHA-256 compliance evidence pipeline (CM-3, SI-2, CP-9) from governed operational workflows; linked from /compliance/controls'),
    Page('/compliance/conmon', 'Continuous monitoring', None, None, roles=('ISSO', 'Auditor', 'Server', 'Network'), kind='detail', parent='/compliance/controls', reason='FedRAMP / NIST SP 800-53 CA-7 monthly continuous monitoring readiness rollup and exports; linked from /compliance/controls'),
    Page('/compliance/audit-bundle', 'Assessor audit bundle', None, None, roles=('ISSO', 'Auditor', 'Server', 'Network'), kind='detail', parent='/compliance/controls', reason='One-click org-scoped assessor audit bundle ZIP with SHA256SUMS and optional Ed25519 signature; linked from /compliance/controls and /compliance/conmon'),
    Page('/linux-remediation', 'Linux fixes', None, None, roles=('ISSO', 'Network', 'Server'), kind='detail', parent='/compliance/findings', reason='Compliance phase 2: linked from /compliance/findings (More in this area); keeps its own roles'),
    Page('/compliance/poam', 'Action items', None, None, roles=None, kind='detail', parent='/compliance/exceptions', reason='Compliance phase 2: linked from /compliance/exceptions (More in this area); keeps its own roles'),
    Page('/poam', 'Old action tracker', None, None, roles=('ISSO', 'Network', 'Server', 'Finance'), kind='detail', parent='/compliance/exceptions', reason='Compliance phase 2: linked from /compliance/exceptions (More in this area); keeps its own roles'),
    Page('/compliance/capa', 'Corrective actions', None, None, roles=None, kind='detail', parent='/compliance/exceptions', reason='Compliance phase 2: linked from /compliance/exceptions (More in this area); keeps its own roles'),
    Page('/noc', 'Wall display', None, None, roles=('Network', 'Server', 'ISSO', 'Help Desk', 'Auditor', 'PM', 'Finance'), kind='detail', parent='/monitoring', reason='opened from Devices and Alerts (Wall display button); keeps its own roles'),
    Page('/vulns', '/vulns', None, None, roles=None, kind='redirect', reason='Compliance phase 2: redirect to /vulnerabilities (same guard first)'),
    Page('/posture/cve', 'Patch status report', None, None, roles=('Network', 'ISSO', 'Server', 'Finance', 'Auditor'), kind='redirect', reason='Compliance phase 2: bare URL redirects to /vulnerabilities/by-device after its own role check; ?org= stays the per-customer report'),
    Page('/evidence-package', '/evidence-package', None, None, roles=('ISSO', 'Auditor'), kind='redirect', reason='Compliance phase 2: redirect to /compliance/export (ISSO and Auditor only); downloads stay'),
    Page('/compliance/export', 'Export auditor package', None, None, roles=('ISSO', 'Auditor'), kind='detail', parent='/compliance/hub', reason='Export button on Overview and Controls (ISSO and Auditor only), not a tab'),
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
    Page('/containers', 'Containers and Kubernetes', None, None, roles=('Server', 'Network', 'ISSO', 'Auditor'), kind='detail', parent='/cloud', reason='linked from Cloud accounts and costs'),
    Page('/containers/{cid}', 'Container workload detail', None, None, roles=('Server', 'Network', 'ISSO', 'Auditor'), kind='detail', parent='/containers', reason='container workload detail view'),
    Page('/evidence/vault', 'Evidence vault', None, None, roles=('Server', 'Network', 'ISSO', 'Auditor'), kind='detail', parent='/ocr', reason='Uploaded screenshots, PDFs and text artifacts with SHA-256 chain of custody and local text extraction'),
    Page('/evidence/class-c', 'Guided manual capture', None, None, roles=('ISSO', 'Auditor', 'Server', 'Network'), kind='detail', parent='/capture', reason='Guided manual-control evidence capture with review cadence and renewal reminders'),
    Page('/evidence/oscal-diff', 'Assessment results diff', None, None, roles=('ISSO', 'Auditor', 'Server', 'Network'), kind='detail', parent='/compliance/export', reason='Control-by-control diff of two OSCAL assessment-results JSON documents'),
    Page('/evidence/oscal-diff/{did}', 'Assessment results diff detail', None, None, roles=('ISSO', 'Auditor', 'Server', 'Network'), kind='detail', parent='/evidence/oscal-diff', reason='Detailed OSCAL assessment-results diff view'),
    Page('/reports/builder', 'Custom report builder', None, None, kind='detail', parent='/reports', reason='Build ad-hoc allowlisted reports with safe joins, calculated columns, saved views, and exports'),
    Page('/reports/builder/{rid}', 'Saved custom report', None, None, kind='detail', parent='/reports/builder', reason='Open, preview, export, schedule, or edit a saved custom report'),
    Page('/tickets/new', 'New ticket', None, None, kind='detail', parent='/tickets', reason='linked from /tickets'),
    Page('/changes/new', 'New change', None, None, kind='detail', parent='/changes', reason='linked from /changes'),
    Page('/catalog/admin', 'Request form builder', None, None, kind='detail', parent='/catalog', reason='linked from /catalog'),
    Page('/catalog/{cid}', 'Request', None, None, kind='detail', parent='/catalog', reason='linked from /catalog'),
    Page('/host-firewall', 'Host firewall', None, None, kind='detail', parent='/fwrules', reason='linked from Firewall rules and the Service Catalog'),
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
    Page('/firewall/exposure-audit', 'Exposure cross-check', None, None, kind='detail', parent='/fwrules', reason='linked from Firewall rules'),
    Page('/compliance/pia-register', 'Privacy assessments', None, None, roles=('ISSO', 'Auditor'), kind='detail', parent='/compliance/access-reviews', reason='Org-scoped Privacy Impact Assessment and PII/CUI data inventory register (NIST PT-2 / RA-8) with separation of duties, annual review expiry alerts, encryption gap detection, POA&M promotion, and SHA-256 evidence; linked from /compliance/access-reviews'),
    Page('/compliance/risk-waivers', 'Risk waivers', None, None, roles=('ISSO', 'Auditor'), kind='detail', parent='/compliance/access-reviews', reason='Org-scoped policy exception, risk waiver, and compensating control register (NIST PM-9 / CA-5) with separation of duties, hard expiry alerts, POA&M promotion, and SHA-256 evidence; linked from /compliance/access-reviews'),
    Page('/compliance/ssp-workbench', 'Security plan workbench', None, None, roles=('ISSO', 'Auditor'), kind='detail', parent='/compliance/access-reviews', reason='Org-scoped System Security Plan control narrative and inheritance workbench (NIST PL-2 / FedRAMP) with versioned statements, live evidence/POA&M linkage, and offline OSCAL 1.2.3 / Markdown / PDF / CSV exports; linked from /compliance/access-reviews'),
    Page('/security/access-reviews', 'Privileged access reviews', None, None, roles=('ISSO', 'Auditor'), kind='detail', parent='/compliance/access-reviews', reason='Periodic org-scoped privileged access review and entitlement campaigns covering MMIT users, API PATs, and directory/SSO roles with separation of duties and NIST AC-2(3)/AC-6 evidence; linked from /compliance/access-reviews'),
    Page('/security/ir-runbooks', 'Incident runbooks & tabletops', None, None, roles=('ISSO', 'Auditor', 'Server', 'Network'), kind='detail', parent='/dfars/incidents', reason='NIST IR-3/IR-4 incident response runbooks, step-by-step execution checklists, DFARS 72h clock, and tabletop AAR evidence; linked from /dfars/incidents'),
    Page('/security/kev-priority', 'Known exploited vulns', None, None, roles=('Server', 'ISSO', 'Auditor', 'Network'), kind='detail', parent='/vulnerabilities', reason='Offline-first CISA KEV risk-based vulnerability prioritization and ConMon POA&M promotion; linked from /vulnerabilities'),
    Page('/assets/eol-radar', 'End-of-life risk radar', None, None, roles=('Server', 'ISSO', 'Auditor', 'Network', 'Finance'), kind='detail', parent='/assets', reason='Offline-first EoL and OS/firmware lifecycle risk radar with ConMon POA&M promotion; linked from /assets'),
    Page('/network/rule-hygiene', 'Rule hygiene', None, None, roles=('Network', 'ISSO', 'Auditor', 'Server'), kind='detail', parent='/fwrules', reason='Cross-vendor firewall rule hygiene analyzer (PAN-OS, FortiGate, Junos, pfSense, Cisco FTD); linked from /fwrules'),
    Page('/network/intel', 'Network intelligence', None, None, roles=('Network', 'ISSO', 'Auditor', 'Server'), kind='detail', parent='/fwrules', reason='Offline-first BGP RPKI, RDAP, PeeringDB, IPinfo, and AWS/GCP/Cloudflare egress prefix workbench; linked from /network/rule-hygiene'),
    Page('/network/remediation-plan', 'Remediation plans', None, None, roles=('Network', 'ISSO', 'Auditor', 'Server'), kind='detail', parent='/fwrules', reason='Vendor-native firewall remediation and atomic rollback plan generator (F5, FortiGate, IOS-XE, Junos, PAN-OS, pfSense); linked from /network/rule-hygiene'),
    Page('/network/policy-diff', 'Policy diff', None, None, roles=('Network', 'ISSO', 'Auditor', 'Server'), kind='detail', parent='/fwrules', reason='Firewall policy diff and pre-flight change impact simulator (PAN-OS, FortiGate, Junos, pfSense, Cisco FTD); linked from /fwrules and /network/rule-hygiene'),
    Page('/network/segmentation-matrix', 'Segmentation matrix', None, None, roles=('Network', 'ISSO', 'Auditor', 'Server'), kind='detail', parent='/fwrules', reason='Org-defined zone-pair segmentation and zero-trust matrix audited against PAN-OS, FortiGate, Junos, pfSense, and FTD rulebases with SC-7 evidence emission; linked from /fwrules'),
    Page('/network/nat-route-audit', 'Route and translation audit', None, None, roles=('Network', 'ISSO', 'Auditor', 'Server'), kind='detail', parent='/fwrules', reason='Cross-vendor NAT, static route, default-route leakage, and asymmetric return-route hygiene audit across PAN-OS, FortiGate, Junos, pfSense, and Cisco IOS-XE/FTD; linked from /fwrules'),
    Page('/network/vpn-audit', 'Tunnel and remote access audit', None, None, roles=('Network', 'ISSO', 'Auditor', 'Server'), kind='detail', parent='/fwrules', reason='Cross-vendor IPsec, GlobalProtect, SSL-VPN, OpenVPN, and remote-access posture audit (NIST SC-8 / AC-17) across PAN-OS, FortiGate, Junos, pfSense, and Cisco IOS-XE/FTD; linked from /fwrules'),
    Page('/network/routing-audit', 'Routing and control plane audit', None, None, roles=('Network', 'ISSO', 'Auditor', 'Server'), kind='detail', parent='/fwrules', reason='Routing-protocol and control-plane hardening audit (BGP GTSM, max-prefix, prefix/RPKI, peer auth, OSPF passive/auth, CoPP, edge uRPF) across Cisco IOS-XE, Junos, PAN-OS, FortiGate, VyOS, and MikroTik; linked from /fwrules'),
    Page('/security/cert-radar', 'Certificate radar', None, None, roles=('Network', 'ISSO', 'Auditor', 'Server'), kind='detail', parent='/certs', reason='Certificate and TLS lifecycle / weak-cipher monitor correlating local PEM, PAN-OS, FortiGate, Junos PKI, and F5 BIG-IP certs and SSL profiles; linked from /certs'),
    Page('/compliance/vendor-risk', 'Vendor risk', None, None, roles=('ISSO', 'Auditor', 'Server', 'Network', 'PM', 'Contracts', 'Finance'), kind='detail', parent='/compliance', reason='Third-party vendor risk and TPRM assessment tracker (NIST SR-6 / SA-9) with attestation expiry alerts, POA&M promotion, and SHA-256 evidence; linked from /compliance and /compliance/hub'),
    Page('/compliance/dr-exercises', 'Disaster recovery exercises', None, None, roles=('ISSO', 'Auditor', 'Server', 'Network', 'PM', 'Contracts', 'Finance'), kind='detail', parent='/compliance', reason='Business Continuity and DR Exercise / RTO-RPO Tracker (NIST CP-4 / ISO 22301) with CP-9 backup restore linkage, POA&M promotion, and SHA-256 evidence; linked from /compliance'),
    Page('/compliance/security-training', 'Security training', None, None, roles=('ISSO', 'Auditor', 'Server', 'Network', 'PM', 'Contracts', 'Finance'), kind='detail', parent='/compliance', reason='Security Awareness and Role-Based Training Tracker (NIST AT-2 / AT-3) with expiry buckets, bounded CSV roster import, POA&M promotion, and SHA-256 evidence; linked from /compliance'),
    Page('/compliance/config-baselines', 'Configuration baselines', None, None, roles=('ISSO', 'Auditor', 'Server', 'Network', 'PM', 'Contracts', 'Finance'), kind='detail', parent='/compliance', reason='Configuration Baseline Drift and Golden-Image Attestation (NIST CM-2 / CM-6) with cfg_versions drift detection, acknowledgement, POA&M promotion, and SHA-256 evidence; linked from /compliance'),
    Page('/portal/deliverables', 'Contract deliverables', None, None, kind='detail', parent='/portal', reason='linked from /portal'),
    Page('/portal/projects', 'Project status', None, None, kind='detail', parent='/portal', reason='linked from /portal'),
    Page('/me/password', 'My password', None, None, kind='detail', parent='/settings/mfa', reason='opened from My sign-in security (own account)'),
    Page('/me/security-keys', 'My security keys', None, None, kind='detail', parent='/settings/mfa', reason='opened from My sign-in security (own account)'),
    Page('/me/sessions', 'My sessions', None, None, kind='detail', parent='/settings/mfa', reason='opened from My sign-in security (own account)'),
    Page('/me/timezone', 'My time zone', None, None, kind='detail', parent='/settings/mfa', reason='opened from My sign-in security (own account)'),
    Page('/pricing/treasury', 'Treasury benchmarks', None, None, roles=('Pricing', 'Executive'), kind='detail', parent='/pricing/rates', reason='US Treasury Fiscal Data CAS 414 FCCM & Prompt Payment Act calculator linked from Rates and pricing'),
)

GATED = frozenset(['/about', '/admin/crypto', '/admin/ui-gallery', '/admin/users', '/agent-scripts', '/agent-telemetry', '/alerts', '/alerts/routing', '/apidocs', '/approvals', '/approvals/verify', '/assets', '/assets/eol-radar', '/assets/lifecycle/edge', '/assets/lifecycle/eol', '/assets/lifecycle/property', '/audit', '/auditors', '/backups', '/backups/restore-tests', '/business/opportunity-radar', '/calendar', '/catalog', '/certauto', '/certs', '/change/cab', '/changes', '/checklists/attestations', '/checklists/manual', '/circuits', '/cloud', '/cmdb/sync', '/compliance', '/compliance/access-reviews', '/compliance/agency-checklists', '/compliance/audit-bundle', '/compliance/audit-windows', '/compliance/auto-evidence', '/compliance/calendar', '/compliance/capa', '/compliance/cdrl', '/compliance/cis-controls', '/compliance/cloud-posture', '/compliance/config-baselines', '/compliance/conmon', '/compliance/coverage', '/compliance/crosswalks', '/compliance/crypto-inventory', '/compliance/csf', '/compliance/dr', '/compliance/dr-exercises', '/compliance/hub', '/compliance/itil-iso20k', '/compliance/overlays', '/compliance/pia-register', '/compliance/poam', '/compliance/policies', '/compliance/risk-waivers', '/compliance/security-training', '/compliance/ssp-workbench', '/compliance/vendor-risk', '/compliance/workspace', '/conmon', '/contacts', '/contacts/update', '/containers', '/dcim', '/dcim/library', '/dcim/pdus', '/diagnostics', '/evidence-package', '/evidence/class-c', '/evidence/oscal-diff', '/evidence/vault', '/fim', '/finance', '/finance/capital', '/finance/procurement', '/finance/tbm', '/findings', '/flows', '/frameworks', '/fwrules', '/grc', '/health', '/hr', '/integrations/enterprise', '/integrations/hub', '/integrations/itential', '/integrations/jira-pagerduty', '/integrations/servicenow', '/ipam', '/ipam/dhcp', '/ipam/dns', '/ipsec', '/isso', '/itsm/sla', '/jobs', '/kb', '/legal', '/library', '/library/past-performance', '/library/resumes', '/licenses', '/linux-evidence', '/logs', '/mir', '/mir/settings', '/monitoring', '/monitoring/maintenance', '/monitoring/thresholds', '/monitoring/traps', '/netcfg', '/netcfg/destinations', '/netcfg/exports', '/netpatch', '/network-evidence', '/network/intel', '/network/nat-route-audit', '/network/policy-diff', '/network/remediation-plan', '/network/routing-audit', '/network/rule-hygiene', '/network/segmentation-matrix', '/network/vpn-audit', '/noc', '/oncall', '/orgs', '/pam', '/patching', '/people', '/people/org-chart', '/poam', '/portal', '/portfolio', '/ports', '/posture/cve', '/problems', '/projects', '/projects/templates', '/proposals', '/reminders', '/reports', '/reports/builder', '/reports/customer', '/reports/iso', '/reports/qbr', '/reports/schedules', '/reports/schedules/new', '/sbom', '/scans', '/scans/imports', '/security/access-reviews', '/security/cert-radar', '/security/ir-runbooks', '/security/kev-priority', '/service-restarter', '/services', '/settings', '/settings/access', '/settings/backup', '/settings/password-policy', '/settings/profiles', '/settings/security', '/settings/sessions', '/settings/sso', '/settings/time', '/settings/webauthn', '/setup/assign', '/setup/checklist', '/setup/customer', '/software', '/statuspage', '/stockroom', '/tickets', '/topology', '/vault', '/vendors', '/vuln-due', '/vulns', '/vulnscan', '/windows-evidence'])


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
_PARENT_ROLES = {p.href: p.roles for p in PAGES + HIDDEN}   # a detail under a detail inherits through it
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
    # A detail row (kind detail, parent set) is more specific than a list page that merely prefixes it: the page opens under its
    # parent's tab (Compliance phase 2: for example /linux-evidence under Compliance > Devices, /vulnscan under Scans & imports).
    det = None
    for d in HIDDEN:
        if d.kind == "detail" and d.parent and (path == d.href or path.startswith(d.href.rstrip("/") + "/")) and module_present(d.module) \
                and (not live or _ROUTES is None or d.href in _ROUTES):
            if det is None or len(d.href) > len(det.href): det = d
    if det is not None and (best is None or len(det.href) > len(best.href)) and det.parent != path:
        par = page_for(det.parent, live)
        if par is not None: best = par
    return best

def detail_for(path, live=True):
    """The detail row (kind detail, parent set) that path is or sits under, when it opens under its parent's tab; else None."""
    path = (path or "/").split("?")[0]; det = None
    for d in HIDDEN:
        if d.kind == "detail" and d.parent and (path == d.href or path.startswith(d.href.rstrip("/") + "/")) and module_present(d.module) \
                and (not live or _ROUTES is None or d.href in _ROUTES):
            if det is None or len(d.href) > len(det.href): det = d
    if det is None or det.href.startswith(det.parent.rstrip("/") + "/"): return None   # natural children already read right
    pg, par = page_for(path, live), page_for(det.parent, live)
    return det if pg is not None and par is not None and pg.href == par.href else None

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
