"""E-06 Contracts v2 (BETA): vehicles -> contracts / task orders -> CLINs, funding by modification only, burn and run-out, options, subcontracts
with flowdown checks, a FAR / DFARS clause library (eCFR text cached by date, plus a "deviation in force" layer), CPARS and alerts.

* fin_customer_contracts (created by the proposals Won wizard) gains vehicle, parent task-order link, contract number, agency, type, ceiling,
  period of performance, CO / COR, small-business plan flag, prime / sub, export and CUI flags and an assigned PM. The migration copies the
  Won wizard's start / end / value into pop_start / pop_end / ceiling, so nothing is lost.
* Funding only changes through k_mods (append-only): a database trigger refuses any k_clins.funded value that is not the sum of the funding mods.
* Burn per CLIN and month = labor (E-07 timesheet hours on charge codes mapped to the CLIN x the CLIN rate, when E-07 is installed) + ODC / other
  entries (k_burn) + received POs charged to the CLIN (E-11, when fin_requests.clin_id exists). Run-out = funded remaining / 3-month average burn.
* Alerts (k_alerts, idempotent keys): 75 % of funding used, run-out within the notification lead time (default 60 days), CPARS rebuttal window
  open. Option exercise-by dates and CPARS rebuttal deadlines also feed the milestone reminder engine (kinds k_option, k_cpars).
* Clause library: codified text from the eCFR versioner API (title 48) on demand, cached per date with SHA-256; class deviations are entered by
  Contracts staff with their acquisition.gov reference and shown over the codified text. No AI; nothing needs the network except a text fetch.
Customer-side accounts get 403 (they keep seeing only their CDRLs in the portal)."""
import datetime as dt, hashlib, http.client, json, re, ssl, urllib.error, urllib.parse, urllib.request
from pydantic import BaseModel, Field
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse, JSONResponse
from ..db import q, ex, now, conn
from ..main import user, render, audit
from ..main_p2 import go, setting
from . import entroles as R, apiq, tenancy as ten
from .apiq import ApiError

router = APIRouter()
ECFR = "https://www.ecfr.gov"
CONTRACT_TYPES = ["", "BPA", "CPAF", "CPFF", "FFP", "IDIQ", "LH", "T&M"]
CLIN_TYPES = ["FFP", "T&M", "LH", "cost", "ODC"]
MOD_KINDS = ["Administrative", "Funding", "Scope", "Option exercise", "Bilateral"]
OPTION_STATUS = ["Pending", "Exercised", "Not exercised"]
CLAUSE_SOURCES = ["FAR", "DFARS", "Agency", "Deviation"]
TRANSITION_PHASES = ["Day 1-30", "Day 31-60", "Day 61-90"]
TRANSITION_STATUS = ["Open", "In Progress", "Blocked", "Complete"]
TRANSITION_TEMPLATE = [
    ("Day 1-30", "Post-Award Kickoff & COR Governance Charter"),
    ("Day 1-30", "Key Personnel Onboarding & Letters of Commitment"),
    ("Day 1-30", "Security Clearances, CAC / PIV Badging & Facility Access"),
    ("Day 1-30", "Incumbent Staff Capture & Badge-Flip Offers"),
    ("Day 31-60", "Government-Furnished Property (GFP) & Asset Handover Inventory"),
    ("Day 31-60", "SOP, Runbook & Architecture Knowledge Transfer"),
    ("Day 31-60", "Access Provisioning, Monitoring & Service-Desk Cutover Dry Run"),
    ("Day 61-90", "Initial Operating Capability (IOC) Operational Readiness Review"),
    ("Day 61-90", "Full Operating Capability (FOC) & Day-1 Cutover Sign-Off"),
    ("Day 61-90", "First Monthly Status Report (MSR) & CDRL Baseline Delivery"),
]
TABS = [("overview", "Overview"), ("clins", "CLINs and funding"), ("mods", "Mods"), ("options", "Options"), ("deliverables", "Deliverables"),
        ("subs", "Subcontracts"), ("clauses", "Clauses"), ("cpars", "CPARS"), ("evm", "EVM (EIA-748)"), ("transition", "Transition-In")]

from pydantic import BaseModel

class ContractEvmIn(BaseModel):
    period: str
    bac: float | None = None
    pv: float = 0.0
    ev: float = 0.0
    ac: float = 0.0
    note: str = ""

class ContractTransitionIn(BaseModel):
    seed_template: bool = False
    phase: str = "Day 1-30"
    milestone: str = ""
    owner: str = ""
    due: str = ""
    status: str = "Open"
    evidence: str = ""

COLS_EVM = [
    ("id", "EVM period record ID", "int"),
    ("contract_id", "Contract ID", "int"),
    ("period", "Reporting period (YYYY-MM)", "text"),
    ("bac", "Budget at Completion (BAC)", "num"),
    ("pv", "Planned Value (PV / BCWS)", "num"),
    ("ev", "Earned Value (EV / BCWP)", "num"),
    ("ac", "Actual Cost (AC / ACWP)", "num"),
    ("cv", "Cost Variance (EV - AC)", "num"),
    ("sv", "Schedule Variance (EV - PV)", "num"),
    ("cpi", "Cost Performance Index (EV / AC)", "num"),
    ("spi", "Schedule Performance Index (EV / PV)", "num"),
    ("eac", "Estimate at Completion (BAC / CPI)", "num"),
    ("etc", "Estimate to Complete (EAC - AC)", "num"),
    ("vac", "Variance at Completion (BAC - EAC)", "num"),
    ("tcpi", "To-Complete Performance Index", "num"),
    ("status", "RAG health status (green, yellow, red)", "text"),
    ("note", "Period narrative note", "text"),
]
COLS_TRANSITION = [
    ("id", "Transition milestone ID", "int"),
    ("contract_id", "Contract ID", "int"),
    ("phase", "Mobilization phase (Day 1-30, Day 31-60, Day 61-90)", "text"),
    ("milestone", "Transition-in milestone title", "text"),
    ("owner", "Assigned owner", "text"),
    ("due", "Target due date (YYYY-MM-DD)", "text"),
    ("status", "Milestone status (Open, In Progress, Blocked, Complete)", "text"),
    ("evidence", "Verification evidence or artifact reference", "text"),
]
SCHEMA = """
CREATE TABLE IF NOT EXISTS k_clins(id INTEGER PRIMARY KEY, contract_id INTEGER NOT NULL, clin TEXT NOT NULL, slin TEXT, description TEXT, type TEXT, period TEXT DEFAULT 'Base',
  ceiling REAL DEFAULT 0, funded REAL DEFAULT 0, unit TEXT, rate REAL, charge_code_id INTEGER, UNIQUE(contract_id, clin));
CREATE TABLE IF NOT EXISTS k_mods(id INTEGER PRIMARY KEY, contract_id INTEGER NOT NULL, mod_no TEXT NOT NULL, kind TEXT, effective TEXT, description TEXT, funding_delta TEXT DEFAULT '{}',
  option_id INTEGER, doc_ref TEXT, doc_sha256 TEXT, who TEXT, ts TEXT, UNIQUE(contract_id, mod_no));
CREATE TABLE IF NOT EXISTS k_options(id INTEGER PRIMARY KEY, contract_id INTEGER NOT NULL, period TEXT, start TEXT, end TEXT, value REAL, exercise_by TEXT, status TEXT DEFAULT 'Pending');
CREATE TABLE IF NOT EXISTS k_subs(id INTEGER PRIMARY KEY, contract_id INTEGER NOT NULL, sub_uei TEXT, sub_name TEXT, value REAL, sb_type TEXT, flowdowns TEXT DEFAULT '[]', status TEXT DEFAULT 'Active');
CREATE TABLE IF NOT EXISTS k_clauses(id INTEGER PRIMARY KEY, number TEXT NOT NULL, title TEXT, source TEXT DEFAULT 'FAR', ecfr_ref TEXT, deviation_ref TEXT, deviation_text TEXT, effective TEXT,
  text_ref TEXT, obligations TEXT DEFAULT '[]', flowdown_required INTEGER DEFAULT 0, UNIQUE(number, source));
CREATE TABLE IF NOT EXISTS k_contract_clauses(contract_id INTEGER NOT NULL, clause_id INTEGER NOT NULL, fill_ins TEXT, date_in_contract TEXT, PRIMARY KEY(contract_id, clause_id));
CREATE TABLE IF NOT EXISTS k_clause_text(number TEXT NOT NULL, as_of TEXT NOT NULL, text TEXT, sha256 TEXT, url TEXT, fetched_ts TEXT, PRIMARY KEY(number, as_of));
CREATE TABLE IF NOT EXISTS k_cpars(id INTEGER PRIMARY KEY, contract_id INTEGER NOT NULL, period TEXT, due TEXT, interim_or_final TEXT, notice_date TEXT, ratings TEXT DEFAULT '{}',
  narrative_ref TEXT, rebuttal_deadline TEXT, status TEXT DEFAULT 'Open');
CREATE TABLE IF NOT EXISTS k_burn(id INTEGER PRIMARY KEY, contract_id INTEGER NOT NULL, clin_id INTEGER NOT NULL, month TEXT NOT NULL, source TEXT DEFAULT 'ODC', amount REAL, note TEXT, who TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS k_alerts(id INTEGER PRIMARY KEY, key TEXT UNIQUE NOT NULL, contract_id INTEGER, clin_id INTEGER, kind TEXT, text TEXT, ts TEXT, ack_by TEXT);
CREATE TABLE IF NOT EXISTS k_evm(id INTEGER PRIMARY KEY, contract_id INTEGER NOT NULL, period TEXT NOT NULL, bac REAL DEFAULT 0, pv REAL DEFAULT 0, ev REAL DEFAULT 0, ac REAL DEFAULT 0, note TEXT, who TEXT, ts TEXT, UNIQUE(contract_id, period));
CREATE TABLE IF NOT EXISTS k_transition(id INTEGER PRIMARY KEY, contract_id INTEGER NOT NULL, phase TEXT NOT NULL, milestone TEXT NOT NULL, owner TEXT, due TEXT, status TEXT DEFAULT 'Open', evidence TEXT, updated_by TEXT, updated_ts TEXT);
CREATE TABLE IF NOT EXISTS k_past_perf(
    id INTEGER PRIMARY KEY,
    org_id INTEGER NOT NULL DEFAULT 1,
    contract_number TEXT NOT NULL,
    title TEXT NOT NULL,
    customer_agency TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'Prime',
    naics TEXT NOT NULL DEFAULT '541512',
    contract_type TEXT NOT NULL DEFAULT 'FFP',
    total_value REAL NOT NULL DEFAULT 0,
    pop_start TEXT,
    pop_end TEXT,
    cpars_quality TEXT NOT NULL DEFAULT 'Very Good',
    cpars_schedule TEXT NOT NULL DEFAULT 'Very Good',
    cpars_cost TEXT NOT NULL DEFAULT 'Very Good',
    cpars_management TEXT NOT NULL DEFAULT 'Very Good',
    capabilities TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    cor_name TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_ts TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_k_past_perf_org ON k_past_perf(org_id, naics);
CREATE TABLE IF NOT EXISTS k_ecfr_titles(
    title_num INTEGER PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    latest_amended_on TEXT NOT NULL DEFAULT '',
    latest_issue_date TEXT NOT NULL DEFAULT '',
    up_to_date_as_of TEXT NOT NULL DEFAULT '',
    chapter_count INTEGER NOT NULL DEFAULT 0,
    part_count INTEGER NOT NULL DEFAULT 0,
    fetched_ts TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'www.ecfr.gov'
);
CREATE TABLE IF NOT EXISTS k_ecfr_parts(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title_num INTEGER NOT NULL,
    chapter_id TEXT NOT NULL DEFAULT '',
    chapter_label TEXT NOT NULL DEFAULT '',
    part_id TEXT NOT NULL,
    part_label TEXT NOT NULL DEFAULT '',
    section_count INTEGER NOT NULL DEFAULT 0,
    regulatory_family TEXT NOT NULL DEFAULT '',
    is_key_govcon INTEGER NOT NULL DEFAULT 0,
    fetched_ts TEXT NOT NULL DEFAULT '',
    UNIQUE(title_num, chapter_id, part_id)
);
CREATE INDEX IF NOT EXISTS ix_k_ecfr_parts_title ON k_ecfr_parts(title_num, regulatory_family, is_key_govcon);

CREATE TABLE IF NOT EXISTS k_fedreg_rules(
    document_number TEXT PRIMARY KEY,
    doc_type TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    publication_date TEXT NOT NULL DEFAULT '',
    agencies_json TEXT NOT NULL DEFAULT '[]',
    abstract TEXT NOT NULL DEFAULT '',
    html_url TEXT NOT NULL DEFAULT '',
    cfr_references_json TEXT NOT NULL DEFAULT '[]',
    search_term TEXT NOT NULL DEFAULT '',
    fetched_ts TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_k_fedreg_pub ON k_fedreg_rules(publication_date DESC, doc_type);
"""
K_COLS = [("vehicle_id", "INTEGER"), ("parent_id", "INTEGER"), ("contract_no", "TEXT"), ("agency_path", "TEXT"), ("contract_type", "TEXT"), ("ceiling", "REAL"),
          ("pop_start", "TEXT"), ("pop_end", "TEXT"), ("co_name", "TEXT"), ("cor_name", "TEXT"), ("sb_plan_required", "INTEGER DEFAULT 0"), ("prime_or_sub", "TEXT DEFAULT 'prime'"),
          ("export_flag", "INTEGER DEFAULT 0"), ("cui_flag", "INTEGER DEFAULT 0"), ("pm_owner", "TEXT")]
INTERNAL = ("k_clins", "k_mods", "k_options", "k_subs", "k_clauses", "k_contract_clauses", "k_clause_text", "k_cpars", "k_burn", "k_alerts", "k_evm", "k_transition", "k_past_perf", "k_ecfr_titles", "k_ecfr_parts", "k_fedreg_rules")
try:
    from . import tenancy as _ten
    for _t in INTERNAL: _ten.EXTRA_TABLE_RULES[_t] = "in_scope(-1)"   # contract structure, funding and burn: provider staff only
    _ten.MODULE_ACCESS.setdefault("/contracts", "system_only")
except Exception: pass


def _cols(t):
    try: return {r["name"] for r in q(f"PRAGMA table_info({t})")}
    except Exception: return set()


def _date(s):
    s = (s or "").strip()
    if not s: return None
    try: return dt.date.fromisoformat(s[:10]).isoformat()
    except ValueError: raise HTTPException(400, "Dates must be YYYY-MM-DD")


def _num(s, d=None):
    s = str(s if s is not None else "").replace("$", "").replace(",", "").strip()
    if not s: return d
    try: return float(s)
    except ValueError: raise HTTPException(400, "Amounts must be numbers")


def _money(v): return "$" + f"{(v or 0):,.0f}"


# ---------------- milestone sources ----------------
def _option_items():
    out = []
    for o in q("SELECT o.*, c.name, c.org_id FROM k_options o JOIN fin_customer_contracts c ON c.id=o.contract_id WHERE o.status='Pending' AND o.exercise_by IS NOT NULL AND o.exercise_by!=''"):
        out.append((o["id"], None, dt.date.fromisoformat(o["exercise_by"][:10]), f"Option {o['period']} on contract '{o['name']}' exercise deadline"))
    return out


def _cpars_items():
    out = []
    for p in q("SELECT p.*, c.name FROM k_cpars p JOIN fin_customer_contracts c ON c.id=p.contract_id WHERE p.status='Open' AND p.rebuttal_deadline IS NOT NULL"):
        out.append((p["id"], None, dt.date.fromisoformat(p["rebuttal_deadline"][:10]), f"CPARS rebuttal for '{p['name']}' ({p['period']})"))
    return out


try:
    from . import milestones as _ms
    _ms.KINDS.setdefault("k_option", ("Contract options (exercise by)", 1)); _ms.SOURCES["k_option"] = _option_items
    _ms.KINDS.setdefault("k_cpars", ("CPARS rebuttal deadlines", 1)); _ms.SOURCES["k_cpars"] = _cpars_items
except Exception: pass


GFP_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_gfp_property (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    contract_id INTEGER,
    asset_id INTEGER,
    property_tag TEXT NOT NULL,
    iuid TEXT DEFAULT '',
    serial_number TEXT DEFAULT '',
    property_type TEXT NOT NULL DEFAULT 'GFP',
    description TEXT NOT NULL,
    unit_value REAL NOT NULL DEFAULT 0.0,
    custodian TEXT DEFAULT '',
    location TEXT DEFAULT '',
    condition_code TEXT DEFAULT 'A',
    last_inventory_ts TEXT DEFAULT '',
    ltdd_status TEXT DEFAULT 'none',
    disposition_status TEXT DEFAULT 'active',
    notes TEXT DEFAULT '',
    created_ts TEXT DEFAULT (datetime('now'))
);
"""

SB_PLAN_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_sb_subcontracting_plans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    contract_id INTEGER NOT NULL,
    plan_type TEXT NOT NULL DEFAULT 'individual',
    reporting_period TEXT NOT NULL DEFAULT 'FY2026-H2',
    total_subcontract_dollars REAL NOT NULL DEFAULT 0.0,
    sb_goal_pct REAL NOT NULL DEFAULT 23.0,
    sb_actual_dollars REAL NOT NULL DEFAULT 0.0,
    sdb_goal_pct REAL NOT NULL DEFAULT 5.0,
    sdb_actual_dollars REAL NOT NULL DEFAULT 0.0,
    wosb_goal_pct REAL NOT NULL DEFAULT 5.0,
    wosb_actual_dollars REAL NOT NULL DEFAULT 0.0,
    hubzone_goal_pct REAL NOT NULL DEFAULT 3.0,
    hubzone_actual_dollars REAL NOT NULL DEFAULT 0.0,
    sdvosb_goal_pct REAL NOT NULL DEFAULT 3.0,
    sdvosb_actual_dollars REAL NOT NULL DEFAULT 0.0,
    esrs_isr_status TEXT NOT NULL DEFAULT 'submitted',
    esrs_ssr_status TEXT NOT NULL DEFAULT 'submitted',
    good_faith_effort_documented INTEGER NOT NULL DEFAULT 1,
    sblo_name TEXT DEFAULT '',
    last_sba_review_ts TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    created_ts TEXT DEFAULT (datetime('now'))
);
"""


LABOR_CLEARANCE_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_labor_clearance_roster (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    contract_id INTEGER NOT NULL,
    lcat_name TEXT NOT NULL,
    role_label TEXT DEFAULT '',
    is_key_personnel INTEGER NOT NULL DEFAULT 0,
    slot_status TEXT NOT NULL DEFAULT 'filled',
    required_clearance TEXT NOT NULL DEFAULT 'none',
    held_clearance TEXT NOT NULL DEFAULT 'none',
    clearance_expiry_ts TEXT DEFAULT '',
    sca_applicable INTEGER NOT NULL DEFAULT 0,
    wd_number TEXT DEFAULT '',
    wd_min_hourly_rate REAL NOT NULL DEFAULT 0.0,
    actual_hourly_rate REAL NOT NULL DEFAULT 0.0,
    wd_min_hw_fringe REAL NOT NULL DEFAULT 0.0,
    actual_hw_fringe REAL NOT NULL DEFAULT 0.0,
    annual_hours REAL NOT NULL DEFAULT 1920.0,
    billable_hourly_rate REAL NOT NULL DEFAULT 0.0,
    notes TEXT DEFAULT '',
    created_ts TEXT DEFAULT (datetime('now'))
);
"""


EXPORT_FOCI_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_export_foci_controls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    contract_id INTEGER NOT NULL,
    export_regime TEXT NOT NULL DEFAULT 'NONE',
    usml_or_eccn TEXT DEFAULT '',
    tcp_in_place INTEGER NOT NULL DEFAULT 0,
    export_license_id TEXT DEFAULT '',
    export_license_expiry_ts TEXT DEFAULT '',
    unscreened_foreign_access INTEGER NOT NULL DEFAULT 0,
    handles_cui_cdi INTEGER NOT NULL DEFAULT 0,
    cui_enclave_fedramp_mod INTEGER NOT NULL DEFAULT 0,
    sprs_score INTEGER DEFAULT NULL,
    sprs_assessed_ts TEXT DEFAULT '',
    dibnet_ready INTEGER NOT NULL DEFAULT 0,
    foreign_ownership_pct REAL NOT NULL DEFAULT 0.0,
    foci_mitigation_type TEXT NOT NULL DEFAULT 'none',
    foci_last_review_ts TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    created_ts TEXT DEFAULT (datetime('now'))
);
"""


CAS_ICS_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_cas_ics_filings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    fiscal_year TEXT NOT NULL,
    segment_name TEXT NOT NULL,
    cas_tier TEXT NOT NULL DEFAULT 'modified',
    ds1_status TEXT NOT NULL DEFAULT 'adequate',
    ds1_last_updated_ts TEXT DEFAULT '',
    ics_due_ts TEXT DEFAULT '',
    ics_status TEXT NOT NULL DEFAULT 'submitted',
    pbr_indirect_rate_pct REAL NOT NULL DEFAULT 0.0,
    actual_indirect_rate_pct REAL NOT NULL DEFAULT 0.0,
    unallowable_segregated INTEGER NOT NULL DEFAULT 1,
    unallowable_flagged_dollars REAL NOT NULL DEFAULT 0.0,
    exec_comp_cap_breach INTEGER NOT NULL DEFAULT 0,
    questioned_costs_dollars REAL NOT NULL DEFAULT 0.0,
    cas_noncompliance_open INTEGER NOT NULL DEFAULT 0,
    notes TEXT DEFAULT '',
    created_ts TEXT DEFAULT (datetime('now'))
);
"""


ETHICS_COMPLIANCE_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_ethics_compliance_controls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    business_unit TEXT NOT NULL,
    code_of_ethics_current INTEGER NOT NULL DEFAULT 1,
    code_last_reviewed_ts TEXT DEFAULT '',
    training_assigned_count INTEGER NOT NULL DEFAULT 0,
    training_completed_count INTEGER NOT NULL DEFAULT 0,
    hotline_verified INTEGER NOT NULL DEFAULT 1,
    oig_disclosure_status TEXT NOT NULL DEFAULT 'none',
    credible_evidence_days_open INTEGER NOT NULL DEFAULT 0,
    sam_screened_count INTEGER NOT NULL DEFAULT 0,
    sam_total_entities INTEGER NOT NULL DEFAULT 0,
    sam_active_exclusions INTEGER NOT NULL DEFAULT 0,
    anti_kickback_certified INTEGER NOT NULL DEFAULT 1,
    byrd_lobbying_certified INTEGER NOT NULL DEFAULT 1,
    overpayment_unrefunded_dollars REAL NOT NULL DEFAULT 0.0,
    notes TEXT DEFAULT '',
    created_ts TEXT DEFAULT (datetime('now'))
);
"""


IP_DATA_RIGHTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_ip_data_rights (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    contract_id INTEGER NOT NULL,
    asset_name TEXT NOT NULL,
    ip_category TEXT NOT NULL DEFAULT 'computer_software',
    asserted_rights TEXT NOT NULL DEFAULT 'restricted',
    preaward_7017_filed INTEGER NOT NULL DEFAULT 1,
    marking_legend_verified INTEGER NOT NULL DEFAULT 1,
    private_expense_documented INTEGER NOT NULL DEFAULT 1,
    copyleft_oss_conflict INTEGER NOT NULL DEFAULT 0,
    challenge_status TEXT NOT NULL DEFAULT 'none',
    challenge_due_ts TEXT DEFAULT '',
    sbir_expiry_ts TEXT DEFAULT '',
    estimated_ip_value_dollars REAL NOT NULL DEFAULT 0.0,
    notes TEXT DEFAULT '',
    created_ts TEXT DEFAULT (datetime('now'))
);
"""


SUPPLY_ORIGIN_889_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_supply_origin_889 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    contract_id INTEGER NOT NULL,
    item_sku TEXT NOT NULL,
    item_name TEXT NOT NULL,
    manufacturer TEXT DEFAULT '',
    country_of_origin TEXT NOT NULL DEFAULT 'US',
    taa_applicable INTEGER NOT NULL DEFAULT 1,
    taa_waiver_approved INTEGER NOT NULL DEFAULT 0,
    baa_applicable INTEGER NOT NULL DEFAULT 0,
    domestic_content_pct REAL NOT NULL DEFAULT 100.0,
    baa_waiver_approved INTEGER NOT NULL DEFAULT 0,
    ndaa_889_part_a_hit INTEGER NOT NULL DEFAULT 0,
    ndaa_889_part_b_hit INTEGER NOT NULL DEFAULT 0,
    ndaa_889_attestation_ts TEXT DEFAULT '',
    specialty_metals_applicable INTEGER NOT NULL DEFAULT 0,
    specialty_metals_compliant INTEGER NOT NULL DEFAULT 1,
    order_value_dollars REAL NOT NULL DEFAULT 0.0,
    notes TEXT DEFAULT '',
    created_ts TEXT DEFAULT (datetime('now'))
);
"""


CLOSEOUT_CLAIMS_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_contract_closeout_pkg (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    contract_id INTEGER NOT NULL,
    contract_type TEXT NOT NULL DEFAULT 'FFP',
    physical_complete_ts TEXT DEFAULT '',
    closeout_status TEXT NOT NULL DEFAULT 'in_closeout',
    release_of_claims_signed INTEGER NOT NULL DEFAULT 0,
    final_patent_dd882_filed INTEGER NOT NULL DEFAULT 0,
    final_property_cleared INTEGER NOT NULL DEFAULT 0,
    final_voucher_submitted INTEGER NOT NULL DEFAULT 0,
    final_rates_settled INTEGER NOT NULL DEFAULT 0,
    quick_closeout_eligible INTEGER NOT NULL DEFAULT 0,
    fee_holdback_dollars REAL NOT NULL DEFAULT 0.0,
    open_rea_cda_claim_dollars REAL NOT NULL DEFAULT 0.0,
    notes TEXT DEFAULT '',
    created_ts TEXT DEFAULT (datetime('now'))
);
"""


CYBER_INCIDENT_SLA_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_cyber_incident_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    contract_id INTEGER,
    incident_code TEXT NOT NULL,
    title TEXT NOT NULL,
    regime TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    cui_involved INTEGER NOT NULL DEFAULT 0,
    ransomware_payment_made INTEGER NOT NULL DEFAULT 0,
    material_determination TEXT NOT NULL DEFAULT 'PENDING',
    detected_at TEXT NOT NULL,
    dibnet_reported_at TEXT,
    dibnet_medium_assurance_cert_valid INTEGER NOT NULL DEFAULT 1,
    forensic_media_preserved_days INTEGER NOT NULL DEFAULT 0,
    dc3_malware_submitted INTEGER NOT NULL DEFAULT 0,
    malware_isolated INTEGER NOT NULL DEFAULT 0,
    cisa_reported_at TEXT,
    sec_8k_filed_at TEXT,
    materiality_decided_at TEXT,
    subcontractor_flowdown_notified INTEGER NOT NULL DEFAULT 1,
    affected_records_count INTEGER NOT NULL DEFAULT 0,
    estimated_exposure_usd REAL NOT NULL DEFAULT 0,
    notes TEXT,
    created_at TEXT,
    UNIQUE (org_id, incident_code)
);
"""


AI_GOVERNANCE_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_ai_governance_systems (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    contract_id INTEGER,
    system_code TEXT NOT NULL,
    system_name TEXT NOT NULL,
    model_provider TEXT NOT NULL,
    risk_tier TEXT NOT NULL,
    approval_status TEXT NOT NULL DEFAULT 'APPROVED',
    processes_cui_or_pii INTEGER NOT NULL DEFAULT 0,
    zero_data_retention_enforced INTEGER NOT NULL DEFAULT 1,
    ai_impact_assessment_done INTEGER NOT NULL DEFAULT 1,
    human_oversight_enabled INTEGER NOT NULL DEFAULT 1,
    bias_drift_eval_passed INTEGER NOT NULL DEFAULT 1,
    last_red_team_date TEXT,
    model_card_published INTEGER NOT NULL DEFAULT 1,
    omb_inventory_registered INTEGER NOT NULL DEFAULT 1,
    annual_spend_usd REAL NOT NULL DEFAULT 0.0,
    notes TEXT,
    created_at TEXT,
    UNIQUE (org_id, system_code)
);
"""


def migrate():
    with conn() as c:
        c.executescript(SCHEMA)
        c.executescript(BCP_COOP_SCHEMA)
        c.executescript(MA_NOVATION_LEGAL_HOLD_SCHEMA)
        c.executescript(AI_GOVERNANCE_SCHEMA)
        c.executescript(PRIVACY_DATA_GOVERNANCE_SCHEMA)
        c.executescript(CYBER_INCIDENT_SLA_SCHEMA)
        c.executescript(DCAA_TIMEKEEPING_SCHEMA)
        c.executescript(VENDOR_TPRM_SCHEMA)
        c.executescript(FINOPS_CLOUD_COST_SCHEMA)
        c.executescript(CLOSEOUT_CLAIMS_SCHEMA)
        c.executescript(SUPPLY_ORIGIN_889_SCHEMA)
        c.executescript(IP_DATA_RIGHTS_SCHEMA)
        c.executescript(ETHICS_COMPLIANCE_SCHEMA)
        c.executescript(CAS_ICS_SCHEMA)
        c.executescript(EXPORT_FOCI_SCHEMA)
        c.executescript(LABOR_CLEARANCE_SCHEMA)
        c.executescript(SB_PLAN_SCHEMA)
        c.executescript(GFP_SCHEMA)
        c.executescript(ESG_SUSTAINABILITY_SCHEMA)
        c.executescript(SAM_LICENSE_ENTITLEMENT_SCHEMA)
        c.executescript(CYBER_INSURANCE_POLICY_SCHEMA)
        c.executescript(SBOM_ATTESTATION_SCHEMA)
        c.executescript(NISPOM_FCL_FACILITY_SCHEMA)
        c.executescript(INSIDER_THREAT_SCHEMA)
        c.executescript(SCRM_FLOWDOWN_SCHEMA)
        c.executescript(SOVEREIGN_CLOUD_ENCLAVE_SCHEMA)
        c.executescript(TECH_DEBT_SCHEMA)
        c.executescript(WORKFORCE_8140_SCHEMA)
        c.executescript(ZERO_TRUST_SCHEMA)
        c.executescript(SECTION508_VPAT_SCHEMA)
        c.executescript(GSA_PRC_SCHEMA)
        c.executescript(NARA_FOIA_SCHEMA)
        c.execute("CREATE TABLE IF NOT EXISTS fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, opp_id INTEGER, name TEXT, kind TEXT, start TEXT, end_date TEXT, value REAL, status TEXT DEFAULT 'Active', notes TEXT, created TEXT)")
        have = {r[1] for r in c.execute("PRAGMA table_info(fin_customer_contracts)").fetchall()}
        for col, decl in K_COLS:
            if col not in have: c.execute(f"ALTER TABLE fin_customer_contracts ADD COLUMN {col} {decl}")
        c.execute("UPDATE fin_customer_contracts SET pop_start=start WHERE pop_start IS NULL AND start IS NOT NULL")
        c.execute("UPDATE fin_customer_contracts SET pop_end=end_date WHERE pop_end IS NULL AND end_date IS NOT NULL")
        c.execute("UPDATE fin_customer_contracts SET ceiling=value WHERE ceiling IS NULL AND value IS NOT NULL")
        cd = {r[1] for r in c.execute("PRAGMA table_info(cmp_cdrl)").fetchall()}
        if cd:
            if "contract_id" not in cd: c.execute("ALTER TABLE cmp_cdrl ADD COLUMN contract_id INTEGER")
            if "clin_id" not in cd: c.execute("ALTER TABLE cmp_cdrl ADD COLUMN clin_id INTEGER")
        for t in ("k_mods",):
            c.execute(f"CREATE TRIGGER IF NOT EXISTS {t}_no_upd BEFORE UPDATE ON {t} BEGIN SELECT RAISE(ABORT, '{t} is append-only'); END")
            c.execute(f"CREATE TRIGGER IF NOT EXISTS {t}_no_del BEFORE DELETE ON {t} BEGIN SELECT RAISE(ABORT, '{t} is append-only'); END")
        # funded may only ever equal the sum of the funding mods for that CLIN (direct edits refused by the database)
        c.execute("""CREATE TRIGGER IF NOT EXISTS k_clins_funded_by_mods BEFORE UPDATE OF funded ON k_clins
            WHEN NEW.funded IS NOT (SELECT ROUND(COALESCE(SUM(CAST(json_extract(m.funding_delta, '$."' || OLD.clin || '"') AS REAL)), 0), 2) FROM k_mods m WHERE m.contract_id=OLD.contract_id)
            BEGIN SELECT RAISE(ABORT, 'funded changes only through a funding modification'); END""")
        c.execute("""CREATE TRIGGER IF NOT EXISTS k_clins_funded_insert BEFORE INSERT ON k_clins WHEN COALESCE(NEW.funded, 0) != 0
            BEGIN SELECT RAISE(ABORT, 'a new CLIN starts unfunded; add a funding modification'); END""")
        c.execute("INSERT OR IGNORE INTO settings(k, v) VALUES('k_runout_days', '60')")


# ---------------- access ----------------
def _gate(u):
    if not (R.has_role(u, "Contracts", "Executive") or R.has_role(u, "Finance", "PM")):
        raise HTTPException(403, "Contracts is internal-only (Contracts, Finance, PM and Executive staff).")


def can_write(u): return R.has_role(u, "Contracts")
def can_fund(u): return R.has_role(u, "Contracts", "Finance")


def visible(u, k):
    """Contracts / Finance / Executive (and global admins) see every contract; a PM sees the contracts assigned to them."""
    if R.has_role(u, "Contracts", "Executive", "Finance"): return True
    return R.has_role(u, "PM") and k.get("pm_owner") == u["username"]


def _contract(u, kid, write=None):
    k = q("SELECT * FROM fin_customer_contracts WHERE id=?", (kid,), one=True)
    if not k or not visible(u, k): raise HTTPException(404, "Contract not found")
    if write == "contracts" and not can_write(u): raise HTTPException(403, f"Needs the {R.label('Contracts')} role")
    if write == "funding" and not can_fund(u): raise HTTPException(403, "Needs the Contracts or Finance role")
    return k


# ---------------- funding, burn, run-out ----------------
def funded_by_mods(kid, clin):
    r = q("""SELECT ROUND(COALESCE(SUM(CAST(json_extract(funding_delta, '$."' || ? || '"') AS REAL)), 0), 2) s FROM k_mods WHERE contract_id=?""", (clin, kid), one=True)
    return float(r["s"] or 0)


def add_mod(u, kid, mod_no, kind, effective, description, deltas=None, option_id=None, doc_ref="", doc_sha256=""):
    """Append a modification. deltas {clin: amount}. Funding mods update CLIN funded (the only path); an Option exercise mod exercises its option."""
    if kind not in MOD_KINDS: raise HTTPException(400, "Unknown modification kind")
    deltas = {str(k): round(float(v), 2) for k, v in (deltas or {}).items() if float(v or 0)}
    clins = {c["clin"]: c for c in q("SELECT * FROM k_clins WHERE contract_id=?", (kid,))}
    for k in deltas:
        if k not in clins: raise HTTPException(400, f"CLIN {k} is not on this contract")
    if deltas and kind not in ("Funding", "Option exercise", "Bilateral"): raise HTTPException(400, "Only Funding, Option exercise or Bilateral mods change funding")
    if q("SELECT 1 FROM k_mods WHERE contract_id=? AND mod_no=?", (kid, mod_no), one=True): raise HTTPException(409, f"Mod {mod_no} already exists")
    with conn() as c:
        mid = c.execute("INSERT INTO k_mods(contract_id, mod_no, kind, effective, description, funding_delta, option_id, doc_ref, doc_sha256, who, ts) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                        (kid, mod_no[:40], kind, effective, (description or "")[:2000], json.dumps(deltas, sort_keys=True), option_id, doc_ref[:300], doc_sha256[:64], u["username"], now())).lastrowid
        for k in deltas:
            tot = c.execute("""SELECT ROUND(COALESCE(SUM(CAST(json_extract(funding_delta, '$."' || ? || '"') AS REAL)), 0), 2) FROM k_mods WHERE contract_id=?""", (k, kid)).fetchone()[0]
            if tot < -0.005: raise HTTPException(400, f"CLIN {k} funding can't go below zero")
            if clins[k]["ceiling"] and tot > clins[k]["ceiling"] + 0.005: raise HTTPException(400, f"CLIN {k} funding would exceed its ceiling {_money(clins[k]['ceiling'])}")
            c.execute("UPDATE k_clins SET funded=? WHERE id=?", (tot, clins[k]["id"]))
        if kind == "Option exercise" and option_id:
            c.execute("UPDATE k_options SET status='Exercised' WHERE id=? AND contract_id=?", (option_id, kid))
    audit(u, f"contract #{kid} mod {mod_no} ({kind}) {json.dumps(deltas)}")
    return mid


def _month(d): return str(d)[:7]


def burn_rows(kid, clin_id=None):
    """-> {(clin_id, 'YYYY-MM'): {'labor', 'odc', 'po'}}"""
    out = {}
    def add(cid, m, k, v):
        if v: out.setdefault((cid, m), {"labor": 0.0, "odc": 0.0, "po": 0.0})[k] += float(v)
    clins = {c["id"]: c for c in q("SELECT * FROM k_clins WHERE contract_id=?", (kid,)) if clin_id in (None, c["id"])}
    for b in q("SELECT clin_id, month, source, amount FROM k_burn WHERE contract_id=?", (kid,)):
        if b["clin_id"] in clins: add(b["clin_id"], b["month"], "labor" if b["source"] == "Labor" else "po" if b["source"] == "PO" else "odc", b["amount"])
    if "clin_id" in _cols("charge_codes") and _cols("ts_entries"):   # E-07 timesheets (labor hours x CLIN rate)
        for r in q("SELECT c.clin_id, substr(e.day,1,7) m, SUM(e.hours) h FROM ts_entries e JOIN charge_codes c ON c.id=e.code_id WHERE c.clin_id IS NOT NULL GROUP BY c.clin_id, m"):
            if r["clin_id"] in clins: add(r["clin_id"], r["m"], "labor", (r["h"] or 0) * float(clins[r["clin_id"]]["rate"] or 0))
    if "clin_id" in _cols("fin_requests"):   # E-11 received POs charged to the CLIN
        for r in q("SELECT r.clin_id, substr(COALESCE(o.received_date, o.issued_date),1,7) m, SUM(o.total) t FROM fin_orders o JOIN fin_requests r ON r.id=o.request_id "
                   "WHERE r.clin_id IS NOT NULL AND o.status IN ('Received','Closed','Partially received') GROUP BY r.clin_id, m"):
            if r["clin_id"] in clins and r["m"]: add(r["clin_id"], r["m"], "po", r["t"])
    return out


def clin_status(kid, today=None):
    today = today or dt.date.today(); rows = burn_rows(kid); out = []
    for c in q("SELECT * FROM k_clins WHERE contract_id=? ORDER BY clin, slin", (kid,)):
        months = sorted({m for (cid, m) in rows if cid == c["id"]})
        used = sum(sum(rows[(c["id"], m)].values()) for m in months)
        last3 = [m for m in months if m < _month(today)][-3:]
        avg = sum(sum(rows[(c["id"], m)].values()) for m in last3) / 3 if last3 else 0
        remaining = round((c["funded"] or 0) - used, 2)
        runout = (today + dt.timedelta(days=int(remaining / avg * 30.4375))).isoformat() if avg > 0 and remaining > 0 else (today.isoformat() if remaining <= 0 and used else None)
        out.append({**c, "used": round(used, 2), "remaining": remaining, "avg3": round(avg, 2), "runout": runout,
                    "pct": round(100 * used / c["funded"], 1) if c["funded"] else 0, "months": {m: rows[(c["id"], m)] for m in months}})
    return out


def _alert(c, key, kid, cid, kind, text):
    return c.execute("INSERT OR IGNORE INTO k_alerts(key, contract_id, clin_id, kind, text, ts) VALUES(?,?,?,?,?,?)", (key, kid, cid, kind, text[:500], now())).rowcount


def check_alerts(today=None):
    """Idempotent: each alert key fires once. -> new alert count."""
    today = today or dt.date.today(); new = 0
    try: lead = int(setting("k_runout_days", "60"))
    except ValueError: lead = 60
    for k in q("SELECT id, name FROM fin_customer_contracts"):
        with conn() as c:
            for s in clin_status(k["id"], today):
                if s["funded"] and s["used"] >= 0.75 * s["funded"]:
                    new += _alert(c, f"funded75:{s['id']}:{s['funded']}", k["id"], s["id"], "Funding 75%", f"{k['name']} CLIN {s['clin']}: {s['pct']}% of funding used ({_money(s['used'])} of {_money(s['funded'])})")
                if s["runout"] and s["runout"] <= (today + dt.timedelta(days=lead)).isoformat():
                    new += _alert(c, f"runout:{s['id']}:{s['funded']}", k["id"], s["id"], "Run-out", f"{k['name']} CLIN {s['clin']}: funding runs out about {s['runout']} (within {lead} days)")
            for o in c.execute("SELECT * FROM k_options WHERE contract_id=? AND status='Pending' AND exercise_by IS NOT NULL", (k["id"],)).fetchall():
                dl = (dt.date.fromisoformat(o["exercise_by"][:10]) - today).days
                for w in (30, 60, 90):
                    if 0 <= dl <= w: new += _alert(c, f"option{w}:{o['id']}", k["id"], None, "Option", f"{k['name']} option {o['period']}: exercise by {o['exercise_by']} ({dl} days)"); break
            for p in c.execute("SELECT * FROM k_cpars WHERE contract_id=? AND status='Open' AND rebuttal_deadline IS NOT NULL", (k["id"],)).fetchall():
                if today.isoformat() <= p["rebuttal_deadline"]:
                    new += _alert(c, f"cpars:{p['id']}", k["id"], None, "CPARS", f"{k['name']} CPARS {p['period']}: rebuttal window open until {p['rebuttal_deadline']}")
    return new


_last = {"day": None}
def tick():
    d = dt.date.today().isoformat()
    if _last["day"] != d: _last["day"] = d; check_alerts()


# ---------------- subcontracts, CPARS, clauses ----------------
def flowdown_gaps(kid, sub):
    req = {r["clause_id"]: r["number"] for r in q("SELECT cc.clause_id, k.number FROM k_contract_clauses cc JOIN k_clauses k ON k.id=cc.clause_id WHERE cc.contract_id=? AND k.flowdown_required=1", (kid,))}
    try: have = {int(x) for x in json.loads(sub.get("flowdowns") or "[]")}
    except (ValueError, TypeError): have = set()
    return sorted(n for i, n in req.items() if i not in have)


def add_cpars(u, kid, period, interim_or_final, notice_date, due=""):
    nd = dt.date.fromisoformat(notice_date[:10])
    pid = ex("INSERT INTO k_cpars(contract_id, period, due, interim_or_final, notice_date, rebuttal_deadline, status) VALUES(?,?,?,?,?,?, 'Open')",
             (kid, period[:40], due or None, interim_or_final if interim_or_final in ("Interim", "Final") else "Interim", nd.isoformat(), (nd + dt.timedelta(days=14)).isoformat()))
    audit(u, f"contract #{kid} CPARS {period} notice {nd} (rebuttal by {(nd + dt.timedelta(days=14)).isoformat()})")
    return pid


def _http_get(url, timeout=30):
    if not url.startswith("https://"): raise ValueError("https:// required")
    req = urllib.request.Request(url, headers={"User-Agent": "MMIT clause library", "Accept": "application/xml"})
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler())
    with opener.open(req, timeout=timeout) as r: return r.status, r.read(5 * 1024 * 1024)


def _strip_xml(x):
    x = re.sub(r"(?s)<(HEAD|head)>(.*?)</(HEAD|head)>", r"\2\n", x)
    x = re.sub(r"</(P|p|FP|HD)>", "\n", x); x = re.sub(r"<[^>]+>", "", x)
    import html; return re.sub(r"\n{3,}", "\n\n", html.unescape(x)).strip()


def clause_text(number, as_of=None, fetch=True):
    """Codified text of a 48 CFR section (e.g. 52.204-21) as of a date: cache first, else the eCFR versioner API. -> row or None."""
    as_of = as_of or dt.date.today().isoformat()
    r = q("SELECT * FROM k_clause_text WHERE number=? AND as_of=?", (number, as_of), one=True)
    if r or not fetch: return r
    if not re.match(r"^\d{1,2}\.\d{3}(-\d{1,4})?$", number): raise HTTPException(400, "Clause numbers look like 52.204-21")
    url = f"{setting('k_ecfr_base', ECFR).rstrip('/')}/api/versioner/v1/full/{as_of}/title-48.xml?" + urllib.parse.urlencode({"section": number})
    code, body = _http_get(url)
    if code != 200: raise HTTPException(502, f"eCFR returned HTTP {code}")
    txt = _strip_xml(body.decode("utf-8", errors="replace"))
    ex("INSERT OR REPLACE INTO k_clause_text(number, as_of, text, sha256, url, fetched_ts) VALUES(?,?,?,?,?,?)", (number, as_of, txt, hashlib.sha256(body).hexdigest(), url, now()))
    return q("SELECT * FROM k_clause_text WHERE number=? AND as_of=?", (number, as_of), one=True)


def effective_text(clause_id, as_of=None):
    """-> {'text', 'source'}: a deviation in force shows over the codified text, labeled with its reference."""
    k = q("SELECT * FROM k_clauses WHERE id=?", (clause_id,), one=True)
    if not k: return None
    if (k.get("deviation_text") or "").strip(): return {"text": k["deviation_text"], "source": f"Deviation in force: {k.get('deviation_ref') or 'no reference'}"}
    t = clause_text(k["number"], as_of, fetch=False) or q("SELECT * FROM k_clause_text WHERE number=? ORDER BY as_of DESC LIMIT 1", (k["number"],), one=True)
    return {"text": (t or {}).get("text") or "", "source": f"eCFR 48 CFR {k['number']} as of {(t or {}).get('as_of', '-')}" if t else "Not fetched yet"}



def compute_evm(bac: float, pv: float, ev: float, ac: float) -> dict:
    """Pure ANSI/EIA-748 Earned Value Management metrics."""
    bac = float(bac or 0.0)
    pv = float(pv or 0.0)
    ev = float(ev or 0.0)
    ac = float(ac or 0.0)
    cv = round(ev - ac, 2)
    sv = round(ev - pv, 2)
    cpi = round(ev / ac, 3) if ac > 0 else (1.0 if ev == 0 else 0.0)
    spi = round(ev / pv, 3) if pv > 0 else (1.0 if ev == 0 else 0.0)
    eac = round(bac / cpi, 2) if (bac > 0 and cpi > 0) else round(ac, 2)
    etc = round(max(eac - ac, 0.0), 2)
    vac = round(bac - eac, 2) if bac > 0 else 0.0
    denom = bac - ac
    tcpi = round((bac - ev) / denom, 3) if denom > 0 else 0.0
    worst = min(cpi, spi)
    status = "green" if worst >= 1.0 else ("yellow" if worst >= 0.90 else "red")
    return {"bac": round(bac, 2), "pv": round(pv, 2), "ev": round(ev, 2), "ac": round(ac, 2),
            "cv": cv, "sv": sv, "cpi": cpi, "spi": spi, "eac": eac, "etc": etc, "vac": vac, "tcpi": tcpi, "status": status}


def list_evm_periods(kid: int) -> list[dict]:
    out = []
    for r in ten.q_raw("SELECT * FROM k_evm WHERE contract_id=? ORDER BY period DESC, id DESC", (kid,)):
        m = compute_evm(r["bac"], r["pv"], r["ev"], r["ac"])
        out.append({"id": r["id"], "contract_id": r["contract_id"], "period": r["period"], **m, "note": r.get("note") or "", "who": r.get("who") or "", "ts": r.get("ts") or ""})
    return out


def list_transition_items(kid: int) -> list[dict]:
    return [dict(r) for r in ten.q_raw("SELECT * FROM k_transition WHERE contract_id=? ORDER BY phase, id", (kid,))]

# ---------------- pages ----------------
def _render(request, u, title, sections, msg="", tabs=None, cards=None, subtitle=""):
    return render(request, "ent_page.html", u, title=title, sections=sections, msg=msg, tabs=tabs or [], cards=cards or [], subtitle=subtitle, beta=True)


TOP = [("/contracts", "Contracts"), ("/contracts/clauses", "Clause library"), ("/contracts/ecfr", "Federal regulations"), ("/contracts/vehicles", "Contract vehicles")]


@router.get("/contracts", response_class=HTMLResponse)
def contracts(request: Request, status: str = "", msg: str = "", u=Depends(user)):
    _gate(u)
    ks = [k for k in q("SELECT * FROM fin_customer_contracts ORDER BY COALESCE(pop_end, end_date, '9999'), id") if visible(u, k) and (not status or k.get("status") == status)]
    rows = []; backlog = 0.0
    for k in ks:
        cs = clin_status(k["id"]); funded = sum(c["funded"] or 0 for c in cs); used = sum(c["used"] for c in cs)
        bl = (k.get("ceiling") or k.get("value") or 0) - used; backlog += max(bl, 0)
        rows.append([{"href": f"/contracts/{k['id']}", "text": k.get("contract_no") or f"#{k['id']}"}, k["name"], k.get("contract_type") or k.get("kind") or "", k.get("agency_path") or "",
                     f"{k.get('pop_start') or ''} - {k.get('pop_end') or ''}", _money(k.get("ceiling") or k.get("value")), _money(funded), _money(used), _money(bl), k.get("pm_owner") or "", k.get("status") or ""])
    al = q("SELECT * FROM k_alerts WHERE ack_by IS NULL ORDER BY id DESC LIMIT 20")
    al = [a for a in al if any(k["id"] == a["contract_id"] for k in ks)]
    secs = [{"h": "Contracts and task orders", "table": {"cols": ["Contract", "Name", "Type", "Agency", "Period of performance", "Ceiling", "Funded", "Burned", "Backlog", "PM", "Status"], "rows": rows,
             "empty": {"title": "No contracts yet.", "why": "Contracts track money, deadlines and deliverables. A won opportunity creates one; a Contracts user can add one with the form below."}}}]
    if al: secs.append({"h": "Open alerts", "table": {"cols": ["When", "Kind", "Alert"], "rows": [[a["ts"], {"text": a["kind"], "pill": "yellow"}, a["text"]] for a in al]}})
    if can_write(u):
        secs[0]["forms"] = [{"action": "/contracts/new", "title": "Add a contract or task order", "button": "Add", "fields": [
            {"name": "name", "label": "Name", "required": True}, {"name": "contract_no", "label": "Contract no.", "size": 14},
            {"name": "contract_type", "label": "Type", "type": "select", "options": CONTRACT_TYPES, "value": "FFP"}, {"name": "parent_id", "label": "Parent IDIQ/BPA id", "size": 4},
            {"name": "ceiling", "label": "Ceiling", "size": 10}, {"name": "pop_start", "label": "PoP start", "type": "date"}, {"name": "pop_end", "label": "PoP end", "type": "date"}]}]
    return _render(request, u, "Contracts", secs, msg, [(h, l, h == "/contracts") for h, l in TOP], [{"label": "Contracts", "value": len(ks)}, {"label": "Backlog (ceiling - burned)", "value": _money(backlog), "tone": "green"},
                                                                                                        {"label": "Open alerts", "value": len(al), "tone": "yellow" if al else "grey"}])


@router.post("/contracts/new")
def contract_new(u=Depends(user), name: str = Form(...), contract_no: str = Form(""), contract_type: str = Form(""), parent_id: str = Form(""), ceiling: str = Form(""),
                 pop_start: str = Form(""), pop_end: str = Form("")):
    _gate(u)
    if not can_write(u): raise HTTPException(403, f"Needs the {R.label('Contracts')} role")
    pid = int(parent_id) if parent_id.strip().isdigit() and q("SELECT 1 FROM fin_customer_contracts WHERE id=?", (int(parent_id),), one=True) else None
    kid = ex("INSERT INTO fin_customer_contracts(name, kind, start, end_date, value, status, created, contract_no, contract_type, parent_id, ceiling, pop_start, pop_end) VALUES(?,?,?,?,?, 'Active',?,?,?,?,?,?,?)",
             (name.strip()[:200], contract_type or "Contract", _date(pop_start), _date(pop_end), _num(ceiling, 0), now(), contract_no[:60], contract_type if contract_type in CONTRACT_TYPES else "", pid, _num(ceiling, 0), _date(pop_start), _date(pop_end)))
    audit(u, f"contract #{kid} {name.strip()[:60]} created"); return go(f"/contracts/{kid}", "Contract created")


@router.get("/contracts/{kid:int}", response_class=HTMLResponse)
def contract_view(request: Request, kid: int, tab: str = "overview", msg: str = "", u=Depends(user)):
    _gate(u); k = _contract(u, kid); tab = tab if tab in dict(TABS) else "overview"
    cw, cf = can_write(u), can_fund(u); secs = []
    cs = clin_status(kid)
    if tab == "overview":
        rows = [[lbl, k.get(f) if k.get(f) is not None else ""] for f, lbl in (("contract_no", "Contract no."), ("name", "Name"), ("contract_type", "Type"), ("agency_path", "Agency"), ("ceiling", "Ceiling"),
                ("pop_start", "PoP start"), ("pop_end", "PoP end"), ("co_name", "Contracting officer"), ("cor_name", "COR"), ("prime_or_sub", "Prime / sub"), ("vehicle_id", "Vehicle id"),
                ("parent_id", "Parent contract"), ("sb_plan_required", "Small-business plan required"), ("export_flag", "Export controlled"), ("cui_flag", "CUI"), ("pm_owner", "Assigned PM"), ("opp_id", "From opportunity"))]
        secs.append({"h": "Overview", "table": {"cols": ["Field", "Value"], "rows": rows}, "forms": [{"action": f"/contracts/{kid}/edit", "title": "Edit", "button": "Save", "fields": [
            {"name": "contract_no", "label": "Contract no.", "value": k.get("contract_no") or "", "size": 14}, {"name": "agency_path", "label": "Agency", "value": k.get("agency_path") or "", "size": 20},
            {"name": "contract_type", "label": "Type", "type": "select", "options": CONTRACT_TYPES, "value": k.get("contract_type") or ""},
            {"name": "ceiling", "label": "Ceiling", "value": k.get("ceiling") or "", "size": 10}, {"name": "pop_start", "label": "PoP start", "type": "date", "value": k.get("pop_start") or ""},
            {"name": "pop_end", "label": "PoP end", "type": "date", "value": k.get("pop_end") or ""}, {"name": "co_name", "label": "CO", "value": k.get("co_name") or "", "size": 12},
            {"name": "cor_name", "label": "COR", "value": k.get("cor_name") or "", "size": 12}, {"name": "pm_owner", "label": "Assigned PM (username)", "value": k.get("pm_owner") or "", "size": 12},
            {"name": "prime_or_sub", "label": "Prime / sub", "type": "select", "options": ["prime", "sub"], "value": k.get("prime_or_sub") or "prime"},
            {"name": "sb_plan_required", "label": "SB plan", "type": "checkbox", "value": k.get("sb_plan_required")}, {"name": "export_flag", "label": "Export", "type": "checkbox", "value": k.get("export_flag")},
            {"name": "cui_flag", "label": "CUI", "type": "checkbox", "value": k.get("cui_flag")}]}] if cw else []})
    elif tab == "clins":
        rows = [[c["clin"], c.get("slin") or "", c.get("description") or "", c.get("type") or "", c.get("period") or "", _money(c["ceiling"]), _money(c["funded"]), _money(c["used"]), _money(c["remaining"]),
                 f"{c['pct']}%", _money(c["avg3"]), c["runout"] or "-", c.get("rate") or ""] for c in cs]
        burn = [[c["clin"], m, _money(v["labor"]), _money(v["odc"]), _money(v["po"]), _money(sum(v.values()))] for c in cs for m, v in c["months"].items()]
        forms = []
        if cw: forms.append({"action": f"/contracts/{kid}/clins", "title": "Add a CLIN (starts unfunded)", "button": "Add", "fields": [
            {"name": "clin", "label": "CLIN", "size": 6, "required": True}, {"name": "slin", "label": "SLIN", "size": 6}, {"name": "description", "label": "Description", "size": 20},
            {"name": "type", "label": "Type", "type": "select", "options": CLIN_TYPES, "value": "T&M"}, {"name": "period", "label": "Period", "value": "Base", "size": 10},
            {"name": "ceiling", "label": "Ceiling", "size": 10}, {"name": "rate", "label": "Rate (T&M / LH)", "size": 6}, {"name": "charge_code_id", "label": "Charge code id", "size": 4}]})
        if cf: forms.append({"action": f"/contracts/{kid}/burn", "title": "Record ODC / other burn", "button": "Record", "secondary": True, "fields": [
            {"name": "clin", "label": "CLIN", "type": "select", "options": [c["clin"] for c in cs], "value": cs[0]["clin"] if cs else ""}, {"name": "month", "label": "Month (YYYY-MM)", "size": 7},
            {"name": "source", "label": "Kind", "type": "select", "options": ["ODC", "Labor", "PO", "Other"], "value": "ODC"}, {"name": "amount", "label": "Amount", "size": 10}, {"name": "note", "label": "Note", "size": 20}]})
        secs += [{"h": "CLINs and funding", "note": "Funded changes only through a funding modification (Mods tab). Run-out = funded remaining / average burn of the last 3 full months.",
                  "table": {"cols": ["CLIN", "SLIN", "Description", "Type", "Period", "Ceiling", "Funded", "Burned", "Remaining", "Used", "3-mo avg burn", "Run-out", "Rate"], "rows": rows}, "forms": forms},
                 {"h": "Burn by month", "table": {"cols": ["CLIN", "Month", "Labor", "ODC / other", "POs", "Total"], "rows": burn, "empty": "No burn recorded yet."}}]
    elif tab == "mods":
        rows = [[m["mod_no"], m["kind"], m.get("effective") or "", m.get("description") or "", ", ".join(f"{k2}: {_money(v)}" for k2, v in json.loads(m["funding_delta"] or "{}").items()), m.get("doc_ref") or "", m["who"], m["ts"]]
                for m in q("SELECT * FROM k_mods WHERE contract_id=? ORDER BY id", (kid,))]
        secs.append({"h": "Modifications (append-only)", "table": {"cols": ["Mod", "Kind", "Effective", "Description", "Funding change", "Document", "By", "When"], "rows": rows},
                     "forms": [{"action": f"/contracts/{kid}/mods", "title": "Add a modification", "button": "Add mod", "fields": [
                         {"name": "mod_no", "label": "Mod no.", "size": 8, "required": True}, {"name": "kind", "label": "Kind", "type": "select", "options": MOD_KINDS, "value": "Funding"},
                         {"name": "effective", "label": "Effective", "type": "date"}, {"name": "description", "label": "Description", "size": 20},
                         {"name": "funding", "label": "Funding change (CLIN=amount, ...)", "size": 24}, {"name": "option_id", "label": "Option id (exercise)", "size": 4},
                         {"name": "doc_ref", "label": "Document ref", "size": 14}]}] if cf else []})
    elif tab == "options":
        rows = [[o["id"], o["period"], o.get("start") or "", o.get("end") or "", _money(o.get("value")), o.get("exercise_by") or "", o["status"]] for o in q("SELECT * FROM k_options WHERE contract_id=? ORDER BY start, id", (kid,))]
        secs.append({"h": "Options", "note": "Exercise an option with an 'Option exercise' modification. Exercise-by dates feed the reminder engine (90 / 60 / 30 days).",
                     "table": {"cols": ["Id", "Period", "Start", "End", "Value", "Exercise by", "Status"], "rows": rows}, "forms": [{"action": f"/contracts/{kid}/options", "title": "Add an option", "button": "Add", "fields": [
                         {"name": "period", "label": "Period", "value": "Option 1", "size": 10}, {"name": "start", "label": "Start", "type": "date"}, {"name": "end", "label": "End", "type": "date"},
                         {"name": "value", "label": "Value", "size": 10}, {"name": "exercise_by", "label": "Exercise by", "type": "date"}]}] if cw else []})
    elif tab == "deliverables":
        rows = []
        if "contract_id" in _cols("cmp_cdrl"):
            rows = [[d["cdrl_no"], d["title"], d.get("frequency") or "", d.get("due_date") or "", d.get("status") or "", d.get("owner") or ""] for d in q("SELECT * FROM cmp_cdrl WHERE contract_id=? ORDER BY due_date", (kid,))]
        secs.append({"h": "Deliverables (CDRLs)", "note": "CDRLs live in the Compliance hub; link one here by its id.", "table": {"cols": ["CDRL", "Title", "Frequency", "Due", "Status", "Owner"], "rows": rows},
                     "forms": [{"action": f"/contracts/{kid}/cdrl", "title": "Link a CDRL", "button": "Link", "fields": [{"name": "cdrl_id", "label": "CDRL id", "size": 5}, {"name": "clin", "label": "CLIN", "size": 6}]}]})
    elif tab == "subs":
        rows = []
        for s in q("SELECT * FROM k_subs WHERE contract_id=? ORDER BY id", (kid,)):
            gaps = flowdown_gaps(kid, s)
            rows.append([s["id"], s.get("sub_name") or "", s.get("sub_uei") or "", _money(s.get("value")), s.get("sb_type") or "", {"text": "Missing: " + ", ".join(gaps), "pill": "red"} if gaps else {"text": "Complete", "pill": "green"}, s["status"]])
        secs.append({"h": "Subcontracts", "note": "Every clause on this contract marked 'flowdown required' must be listed on each subcontract.", "table": {"cols": ["Id", "Subcontractor", "UEI", "Value", "SB type", "Flowdowns", "Status"], "rows": rows},
                     "forms": [{"action": f"/contracts/{kid}/subs", "title": "Add a subcontract", "button": "Add", "fields": [
                         {"name": "sub_name", "label": "Name", "size": 16}, {"name": "sub_uei", "label": "UEI", "size": 12}, {"name": "value", "label": "Value", "size": 10},
                         {"name": "sb_type", "label": "SB type", "size": 8}, {"name": "flowdowns", "label": "Flowed-down clause numbers", "size": 24}]}] if cw else []})
    elif tab == "clauses":
        rows = [[c["number"], c.get("title") or "", c["source"], "yes" if c["flowdown_required"] else "", c.get("deviation_ref") or "", c.get("fill_ins") or ""]
                for c in q("SELECT k.*, cc.fill_ins FROM k_contract_clauses cc JOIN k_clauses k ON k.id=cc.clause_id WHERE cc.contract_id=? ORDER BY k.number", (kid,))]
        secs.append({"h": "Clauses in this contract", "table": {"cols": ["Number", "Title", "Source", "Flowdown", "Deviation", "Fill-ins"], "rows": rows},
                     "forms": [{"action": f"/contracts/{kid}/clauses", "title": "Add from the library", "button": "Add", "fields": [{"name": "number", "label": "Clause number", "size": 12}, {"name": "fill_ins", "label": "Fill-ins", "size": 20}]}] if cw else []})
    elif tab == "cpars":
        rows = [[p["period"], p.get("interim_or_final") or "", p.get("notice_date") or "", p.get("rebuttal_deadline") or "", p["status"]] for p in q("SELECT * FROM k_cpars WHERE contract_id=? ORDER BY id", (kid,))]
        secs.append({"h": "CPARS", "note": "A notice opens a 14-day rebuttal window with a reminder.", "table": {"cols": ["Period", "Interim / final", "Notice", "Rebuttal deadline", "Status"], "rows": rows},
                     "forms": [{"action": f"/contracts/{kid}/cpars", "title": "Record a CPARS notice", "button": "Record", "fields": [
                         {"name": "period", "label": "Period", "size": 10}, {"name": "interim_or_final", "label": "Kind", "type": "select", "options": ["Interim", "Final"], "value": "Interim"},
                         {"name": "notice_date", "label": "Notice date", "type": "date"}]}] if cw else []})
    elif tab == "evm":
        periods = list_evm_periods(kid)
        rows = [[p["period"], _money(p["bac"]), _money(p["pv"]), _money(p["ev"]), _money(p["ac"]),
                 _money(p["cv"]), _money(p["sv"]),
                 {"text": f"{p['cpi']:.2f}", "pill": "green" if p["cpi"] >= 1.0 else ("yellow" if p["cpi"] >= 0.90 else "red")},
                 {"text": f"{p['spi']:.2f}", "pill": "green" if p["spi"] >= 1.0 else ("yellow" if p["spi"] >= 0.90 else "red")},
                 _money(p["eac"]), _money(p["etc"]), _money(p["vac"]), f"{p['tcpi']:.2f}", p["note"]] for p in periods]
        secs.append({"h": "Earned Value Management (ANSI/EIA-748 / FAR 52.234-4)",
                     "note": "Track cumulative Planned Value (BCWS/PV), Earned Value (BCWP/EV), and Actual Cost (ACWP/AC) against Budget at Completion (BAC). CPI/SPI >= 1.00 green, 0.90-0.99 yellow, < 0.90 red.",
                     "table": {"cols": ["Period", "BAC", "PV (BCWS)", "EV (BCWP)", "AC (ACWP)", "CV", "SV", "CPI", "SPI", "EAC", "ETC", "VAC", "TCPI", "Note"], "rows": rows,
                               "empty": "No EVM periods recorded yet. Add a monthly reporting period below (e.g. 2026-12)."},
                     "forms": [{"action": f"/contracts/{kid}/evm", "title": "Record or update an EVM period", "button": "Save period", "fields": [
                         {"name": "period", "label": "Period (YYYY-MM)", "size": 10, "required": True},
                         {"name": "bac", "label": "BAC ($)", "size": 10, "value": str(int(k.get("ceiling") or k.get("value") or 0))},
                         {"name": "pv", "label": "PV / BCWS ($)", "size": 10, "required": True},
                         {"name": "ev", "label": "EV / BCWP ($)", "size": 10, "required": True},
                         {"name": "ac", "label": "AC / ACWP ($)", "size": 10, "required": True},
                         {"name": "note", "label": "Variance narrative", "size": 28}]}] if cw else []})
    elif tab == "transition":
        items = list_transition_items(kid)
        done = sum(1 for i in items if i.get("status") == "Complete")
        pct = int(round((done / len(items)) * 100)) if items else 0
        rows = [[i["id"], i["phase"], i["milestone"], i.get("owner") or "", i.get("due") or "",
                 {"text": i["status"], "pill": "green" if i["status"] == "Complete" else ("red" if i["status"] == "Blocked" else ("yellow" if i["status"] == "In Progress" else ""))},
                 i.get("evidence") or ""] for i in items]
        t_forms = []
        if cw:
            t_forms.append({"action": f"/contracts/{kid}/transition", "title": "Add a transition-in milestone", "button": "Add milestone", "fields": [
                {"name": "phase", "label": "Phase", "type": "select", "options": TRANSITION_PHASES, "value": "Day 1-30"},
                {"name": "milestone", "label": "Milestone", "size": 28, "required": True},
                {"name": "owner", "label": "Owner", "size": 14},
                {"name": "due", "label": "Due date", "type": "date"},
                {"name": "status", "label": "Status", "type": "select", "options": TRANSITION_STATUS, "value": "Open"},
                {"name": "evidence", "label": "Evidence / notes", "size": 24}]})
            if not items:
                t_forms.append({"action": f"/contracts/{kid}/transition/seed", "title": "Load Tier-1 Federal 30/60/90-Day Mobilization Checklist", "button": "Seed 10-step checklist", "secondary": True, "fields": []})
        secs.append({"h": f"Post-Award Transition-In & Day-1 Readiness ({done}/{len(items)} complete — {pct}%)",
                     "note": "Structured 30/60/90-day mobilization checklist covering kickoff, key personnel, clearances/CAC/PIV, incumbent badge-flip, GFP transfer, SOP handover, and IOC/FOC sign-off.",
                     "table": {"cols": ["Id", "Phase", "Milestone", "Owner", "Due", "Status", "Evidence"], "rows": rows,
                               "empty": "No transition-in milestones yet. Click 'Seed 10-step checklist' below to load the standard 30/60/90-day federal mobilization plan."},
                     "forms": t_forms})
    return _render(request, u, f"{k.get('contract_no') or '#' + str(kid)} {k['name']}", secs, msg, [(f"/contracts/{kid}?tab={t}", l, t == tab) for t, l in TABS],
                   [{"label": "Funded", "value": _money(sum(c["funded"] or 0 for c in cs))}, {"label": "Burned", "value": _money(sum(c["used"] for c in cs))},
                    {"label": "Earliest run-out", "value": min([c["runout"] for c in cs if c["runout"]] or ["-"]), "tone": "yellow"}])


@router.post("/contracts/{kid:int}/edit")
def contract_edit(kid: int, u=Depends(user), contract_no: str = Form(""), agency_path: str = Form(""), contract_type: str = Form(""), ceiling: str = Form(""), pop_start: str = Form(""),
                  pop_end: str = Form(""), co_name: str = Form(""), cor_name: str = Form(""), pm_owner: str = Form(""), prime_or_sub: str = Form("prime"), sb_plan_required: str = Form(""),
                  export_flag: str = Form(""), cui_flag: str = Form("")):
    _gate(u); _contract(u, kid, "contracts")
    ex("UPDATE fin_customer_contracts SET contract_no=?, agency_path=?, contract_type=?, ceiling=?, pop_start=?, pop_end=?, co_name=?, cor_name=?, pm_owner=?, prime_or_sub=?, sb_plan_required=?, export_flag=?, cui_flag=? WHERE id=?",
       (contract_no[:60], agency_path[:300], contract_type if contract_type in CONTRACT_TYPES else "", _num(ceiling), _date(pop_start), _date(pop_end), co_name[:120], cor_name[:120], pm_owner.strip()[:80] or None,
        "sub" if prime_or_sub == "sub" else "prime", 1 if sb_plan_required else 0, 1 if export_flag else 0, 1 if cui_flag else 0, kid))
    audit(u, f"contract #{kid} updated"); return go(f"/contracts/{kid}", "Saved")


@router.post("/contracts/{kid:int}/clins")
def clin_add(kid: int, u=Depends(user), clin: str = Form(...), slin: str = Form(""), description: str = Form(""), type: str = Form("T&M"), period: str = Form("Base"),
             ceiling: str = Form(""), rate: str = Form(""), charge_code_id: str = Form("")):
    _gate(u); _contract(u, kid, "contracts")
    if not re.match(r"^[A-Za-z0-9]{1,8}$", clin.strip()): return go(f"/contracts/{kid}?tab=clins", "CLIN numbers are 1-8 letters or digits")
    if q("SELECT 1 FROM k_clins WHERE contract_id=? AND clin=?", (kid, clin.strip()), one=True): return go(f"/contracts/{kid}?tab=clins", "That CLIN already exists")
    ex("INSERT INTO k_clins(contract_id, clin, slin, description, type, period, ceiling, rate, charge_code_id) VALUES(?,?,?,?,?,?,?,?,?)",
       (kid, clin.strip(), slin[:10], description[:300], type if type in CLIN_TYPES else "T&M", period[:20] or "Base", _num(ceiling, 0), _num(rate), int(charge_code_id) if charge_code_id.strip().isdigit() else None))
    if charge_code_id.strip().isdigit() and "clin_id" in _cols("charge_codes"):
        cid = q("SELECT id FROM k_clins WHERE contract_id=? AND clin=?", (kid, clin.strip()), one=True)["id"]
        ex("UPDATE charge_codes SET clin_id=?, contract_id=? WHERE id=?", (cid, kid, int(charge_code_id)))
    audit(u, f"contract #{kid} CLIN {clin.strip()} added"); return go(f"/contracts/{kid}?tab=clins", "CLIN added (unfunded until a funding mod)")


def parse_funding(text):
    out = {}
    for part in re.split(r"[,;\n]+", text or ""):
        if not part.strip(): continue
        if "=" not in part: raise HTTPException(400, "Funding changes look like 0001=100000, 0002=-5000")
        k, v = part.split("=", 1); out[k.strip()] = _num(v, 0)
    return out


@router.post("/contracts/{kid:int}/mods")
def mod_add(kid: int, u=Depends(user), mod_no: str = Form(...), kind: str = Form("Funding"), effective: str = Form(""), description: str = Form(""), funding: str = Form(""),
            option_id: str = Form(""), doc_ref: str = Form("")):
    _gate(u); _contract(u, kid, "funding")
    if not mod_no.strip(): return go(f"/contracts/{kid}?tab=mods", "A mod number is required")
    oid = int(option_id) if option_id.strip().isdigit() else None
    if kind == "Option exercise" and not (oid and q("SELECT 1 FROM k_options WHERE id=? AND contract_id=? AND status='Pending'", (oid, kid), one=True)): return go(f"/contracts/{kid}?tab=mods", "Pick a pending option of this contract")
    add_mod(u, kid, mod_no.strip(), kind, _date(effective) or dt.date.today().isoformat(), description, parse_funding(funding), oid, doc_ref)
    return go(f"/contracts/{kid}?tab=mods", f"Mod {mod_no.strip()} recorded")


@router.post("/contracts/{kid:int}/burn")
def burn_add(kid: int, u=Depends(user), clin: str = Form(...), month: str = Form(...), source: str = Form("ODC"), amount: str = Form(...), note: str = Form("")):
    _gate(u); _contract(u, kid, "funding")
    c = q("SELECT id FROM k_clins WHERE contract_id=? AND clin=?", (kid, clin), one=True)
    if not c or not re.match(r"^\d{4}-\d{2}$", month.strip()): return go(f"/contracts/{kid}?tab=clins", "Pick a CLIN and a month as YYYY-MM")
    ex("INSERT INTO k_burn(contract_id, clin_id, month, source, amount, note, who, ts) VALUES(?,?,?,?,?,?,?,?)", (kid, c["id"], month.strip(), source if source in ("ODC", "Labor", "PO", "Other") else "ODC", _num(amount, 0), note[:300], u["username"], now()))
    audit(u, f"contract #{kid} burn {clin} {month} {amount}"); return go(f"/contracts/{kid}?tab=clins", "Burn recorded")


@router.post("/contracts/{kid:int}/options")
def option_add(kid: int, u=Depends(user), period: str = Form("Option 1"), start: str = Form(""), end: str = Form(""), value: str = Form(""), exercise_by: str = Form("")):
    _gate(u); _contract(u, kid, "contracts")
    ex("INSERT INTO k_options(contract_id, period, start, end, value, exercise_by, status) VALUES(?,?,?,?,?,?, 'Pending')", (kid, period[:20], _date(start), _date(end), _num(value, 0), _date(exercise_by)))
    audit(u, f"contract #{kid} option {period} added"); return go(f"/contracts/{kid}?tab=options", "Option added")


@router.post("/contracts/{kid:int}/subs")
def sub_add(kid: int, u=Depends(user), sub_name: str = Form(""), sub_uei: str = Form(""), value: str = Form(""), sb_type: str = Form(""), flowdowns: str = Form("")):
    _gate(u); _contract(u, kid, "contracts")
    ids = [r["id"] for n in re.split(r"[,\s]+", flowdowns) if n.strip() for r in q("SELECT id FROM k_clauses WHERE number=?", (n.strip(),))]
    sid = ex("INSERT INTO k_subs(contract_id, sub_uei, sub_name, value, sb_type, flowdowns) VALUES(?,?,?,?,?,?)", (kid, sub_uei[:20], sub_name[:200], _num(value, 0), sb_type[:20], json.dumps(sorted(set(ids)))))
    gaps = flowdown_gaps(kid, q("SELECT * FROM k_subs WHERE id=?", (sid,), one=True))
    audit(u, f"contract #{kid} subcontract #{sid} added"); return go(f"/contracts/{kid}?tab=subs", ("Flagged: missing flowdown " + ", ".join(gaps)) if gaps else "Subcontract added")


@router.post("/contracts/{kid:int}/clauses")
def contract_clause(kid: int, u=Depends(user), number: str = Form(...), fill_ins: str = Form("")):
    _gate(u); _contract(u, kid, "contracts")
    c = q("SELECT id FROM k_clauses WHERE number=? ORDER BY CASE source WHEN 'Deviation' THEN 0 ELSE 1 END LIMIT 1", (number.strip(),), one=True)
    if not c: return go(f"/contracts/{kid}?tab=clauses", "Add the clause to the library first")
    ex("INSERT OR REPLACE INTO k_contract_clauses(contract_id, clause_id, fill_ins, date_in_contract) VALUES(?,?,?,?)", (kid, c["id"], fill_ins[:500], dt.date.today().isoformat()))
    audit(u, f"contract #{kid} clause {number.strip()} added"); return go(f"/contracts/{kid}?tab=clauses", "Clause added")


@router.post("/contracts/{kid:int}/cpars")
def cpars_add(kid: int, u=Depends(user), period: str = Form(...), interim_or_final: str = Form("Interim"), notice_date: str = Form(...)):
    _gate(u); _contract(u, kid, "contracts")
    add_cpars(u, kid, period, interim_or_final, _date(notice_date) or dt.date.today().isoformat()); check_alerts()
    return go(f"/contracts/{kid}?tab=cpars", "CPARS notice recorded; rebuttal deadline set 14 days out")


@router.post("/contracts/{kid:int}/cdrl")
def cdrl_link(kid: int, u=Depends(user), cdrl_id: str = Form(...), clin: str = Form("")):
    _gate(u); k = _contract(u, kid)
    if not (can_write(u) or (R.has_role(u, "PM") and k.get("pm_owner") == u["username"])): raise HTTPException(403, "Contracts staff or the assigned PM")
    if "contract_id" not in _cols("cmp_cdrl") or not cdrl_id.strip().isdigit(): return go(f"/contracts/{kid}?tab=deliverables", "Unknown CDRL")
    c = q("SELECT id FROM k_clins WHERE contract_id=? AND clin=?", (kid, clin.strip()), one=True) if clin.strip() else None
    ex("UPDATE cmp_cdrl SET contract_id=?, clin_id=? WHERE id=?", (kid, (c or {}).get("id"), int(cdrl_id)))
    audit(u, f"contract #{kid} CDRL #{cdrl_id} linked"); return go(f"/contracts/{kid}?tab=deliverables", "CDRL linked")


@router.get("/contracts/clauses", response_class=HTMLResponse)
def clauses(request: Request, show: int = 0, msg: str = "", u=Depends(user)):
    _gate(u)
    rows = [[c["id"], c["number"], c.get("title") or "", c["source"], c.get("effective") or "", c.get("deviation_ref") or "", "yes" if c["flowdown_required"] else "",
             {"href": f"/contracts/clauses?show={c['id']}", "text": "Text"}] for c in q("SELECT * FROM k_clauses ORDER BY number, source")]
    secs = [{"h": "Clause library", "note": "Codified FAR / DFARS text comes from the eCFR (title 48) on demand and is cached by date. Class deviations are not in the eCFR: enter them with their acquisition.gov reference; they show over the codified text.",
             "table": {"cols": ["Id", "Number", "Title", "Source", "Effective", "Deviation", "Flowdown", ""], "rows": rows}}]
    if show:
        t = effective_text(show)
        if t: secs.append({"h": f"Clause text ({t['source']})", "table": {"cols": ["Text"], "rows": [[t["text"][:20000] or "(not fetched yet)"]]}})
    if can_write(u):
        secs[0]["forms"] = [{"action": "/contracts/clauses", "title": "Add or update a clause", "button": "Save", "fields": [
            {"name": "number", "label": "Number", "size": 12, "required": True}, {"name": "title", "label": "Title", "size": 24}, {"name": "source", "label": "Source", "type": "select", "options": CLAUSE_SOURCES, "value": "FAR"},
            {"name": "effective", "label": "Effective", "type": "date"}, {"name": "deviation_ref", "label": "Deviation ref", "size": 16}, {"name": "deviation_text", "label": "Deviation text", "type": "textarea", "rows": 2},
            {"name": "flowdown_required", "label": "Flowdown required", "type": "checkbox"}]},
            {"action": "/contracts/clauses/fetch", "title": "Fetch codified text from the eCFR", "button": "Fetch", "secondary": True, "fields": [{"name": "number", "label": "Number", "size": 12}, {"name": "as_of", "label": "As of", "type": "date"}]}]
    return _render(request, u, "Clause library", secs, msg, [(h, l, h == "/contracts/clauses") for h, l in TOP])


@router.post("/contracts/clauses")
def clause_save(u=Depends(user), number: str = Form(...), title: str = Form(""), source: str = Form("FAR"), effective: str = Form(""), deviation_ref: str = Form(""), deviation_text: str = Form(""), flowdown_required: str = Form("")):
    _gate(u)
    if not can_write(u): raise HTTPException(403, f"Needs the {R.label('Contracts')} role")
    if not re.match(r"^[A-Za-z0-9.\-]{3,30}$", number.strip()): return go("/contracts/clauses", "Clause numbers look like 52.204-21")
    src = source if source in CLAUSE_SOURCES else "FAR"
    ex("""INSERT INTO k_clauses(number, title, source, ecfr_ref, deviation_ref, deviation_text, effective, flowdown_required) VALUES(?,?,?,?,?,?,?,?)
          ON CONFLICT(number, source) DO UPDATE SET title=excluded.title, deviation_ref=excluded.deviation_ref, deviation_text=excluded.deviation_text, effective=excluded.effective, flowdown_required=excluded.flowdown_required""",
       (number.strip(), title[:300], src, f"48 CFR {number.strip()}" if src in ("FAR", "DFARS") else None, deviation_ref[:200] or None, deviation_text[:20000] or None, _date(effective), 1 if flowdown_required else 0))
    audit(u, f"clause {number.strip()} ({src}) saved"); return go("/contracts/clauses", "Clause saved")


@router.post("/contracts/clauses/fetch")
def clause_fetch(u=Depends(user), number: str = Form(...), as_of: str = Form("")):
    _gate(u)
    if not can_write(u): raise HTTPException(403, f"Needs the {R.label('Contracts')} role")
    try: r = clause_text(number.strip(), _date(as_of))
    except (OSError, urllib.error.URLError) as e: return go("/contracts/clauses", f"eCFR fetch failed: {str(e)[:150]} (import text offline by adding a Deviation / Agency entry)")
    audit(u, f"clause {number.strip()} text fetched from eCFR as of {r['as_of']} (sha256 {r['sha256'][:12]})")
    return go("/contracts/clauses", f"Fetched {number.strip()} as of {r['as_of']}")


@router.get("/contracts/vehicles", response_class=HTMLResponse)
def vehicles(request: Request, u=Depends(user)):
    _gate(u)
    from .. import nav as _nav   # B-70 item 5: one register, homed in Opportunities; people who can open it go there
    if _nav.can_open(u, "/proposals/vehicles"):
        from fastapi.responses import RedirectResponse as _RR
        return _RR("/proposals/vehicles", 303)
    rows = []
    if _cols("bd_vehicles"):
        for v in q("SELECT * FROM bd_vehicles ORDER BY lower(name)"):
            ks = [k for k in q("SELECT * FROM fin_customer_contracts WHERE vehicle_id=?", (v["id"],)) if visible(u, k)]
            rows.append([v["name"], v.get("kind") or "", v.get("role") or "", v.get("contract_no") or "", _money(v.get("ceiling")), v.get("ordering_end") or "", len(ks)])
    return _render(request, u, "Contract vehicles", [{"h": "Vehicles and their task orders", "note": "The vehicle register is kept under Business > Opportunities > Contract vehicles; this read-only view lists each vehicle's task orders.",
                   "table": {"cols": ["Vehicle", "Kind", "Our role", "Contract no.", "Ceiling", "Ordering ends", "Task orders"], "rows": rows, "empty": "No contract vehicles yet. Ask a business development user to add one under Opportunities > Contract vehicles."}}],
                   tabs=[(h, l, h == "/contracts/vehicles") for h, l in TOP])


@router.post("/contracts/{kid:int}/evm")
def evm_save(kid: int, u=Depends(user), period: str = Form(...), bac: str = Form("0"), pv: str = Form("0"), ev: str = Form("0"), ac: str = Form("0"), note: str = Form("")):
    _gate(u); _contract(u, kid, "contracts")
    per = period.strip()[:20]
    if not re.match(r"^[0-9]{4}-[0-9]{2}(?:-[0-9]{2})?$", per):
        return go(f"/contracts/{kid}?tab=evm", "Period must be YYYY-MM (or YYYY-MM-DD)")
    ex("""INSERT INTO k_evm(contract_id, period, bac, pv, ev, ac, note, who, ts) VALUES(?,?,?,?,?,?,?,?,?)
          ON CONFLICT(contract_id, period) DO UPDATE SET bac=excluded.bac, pv=excluded.pv, ev=excluded.ev, ac=excluded.ac, note=excluded.note, who=excluded.who, ts=excluded.ts""",
       (kid, per, _num(bac, 0.0), _num(pv, 0.0), _num(ev, 0.0), _num(ac, 0.0), note[:500], u["username"], now()))
    audit(u, f"contract #{kid} EVM period {per} saved")
    return go(f"/contracts/{kid}?tab=evm", f"EVM period {per} saved")


@router.post("/contracts/{kid:int}/transition")
def transition_add(kid: int, u=Depends(user), phase: str = Form("Day 1-30"), milestone: str = Form(...), owner: str = Form(""), due: str = Form(""), status: str = Form("Open"), evidence: str = Form("")):
    _gate(u); _contract(u, kid, "contracts")
    ph = phase if phase in TRANSITION_PHASES else "Day 1-30"
    st = status if status in TRANSITION_STATUS else "Open"
    ms = milestone.strip()[:240]
    if not ms:
        return go(f"/contracts/{kid}?tab=transition", "Milestone text is required")
    ex("INSERT INTO k_transition(contract_id, phase, milestone, owner, due, status, evidence, updated_by, updated_ts) VALUES(?,?,?,?,?,?,?,?,?)",
       (kid, ph, ms, owner.strip()[:80], _date(due), st, evidence.strip()[:400], u["username"], now()))
    audit(u, f"contract #{kid} transition milestone added ({ph})")
    return go(f"/contracts/{kid}?tab=transition", "Transition milestone added")


@router.post("/contracts/{kid:int}/transition/seed")
def transition_seed(kid: int, u=Depends(user)):
    _gate(u); _contract(u, kid, "contracts")
    existing = ten.q_raw("SELECT COUNT(*) AS n FROM k_transition WHERE contract_id=?", (kid,))[0]["n"]
    if existing:
        return go(f"/contracts/{kid}?tab=transition", "Checklist already populated")
    for ph, ms in TRANSITION_TEMPLATE:
        ex("INSERT INTO k_transition(contract_id, phase, milestone, owner, due, status, evidence, updated_by, updated_ts) VALUES(?,?,?,?,?,?,?,?,?)",
           (kid, ph, ms, "", None, "Open", "", u["username"], now()))
    audit(u, f"contract #{kid} transition-in 30/60/90 checklist seeded")
    return go(f"/contracts/{kid}?tab=transition", "Seeded 10-step 30/60/90-day transition-in checklist")


@router.post("/contracts/{kid:int}/transition/{tid:int}/status")
def transition_status(kid: int, tid: int, u=Depends(user), status: str = Form(...), evidence: str = Form("")):
    _gate(u); _contract(u, kid, "contracts")
    st = status if status in TRANSITION_STATUS else "Open"
    row = q("SELECT id FROM k_transition WHERE id=? AND contract_id=?", (tid, kid), one=True)
    if not row:
        raise HTTPException(404, "Transition milestone not found")
    ex("UPDATE k_transition SET status=?, evidence=COALESCE(NULLIF(?, ''), evidence), updated_by=?, updated_ts=? WHERE id=?",
       (st, evidence.strip()[:400], u["username"], now(), tid))
    audit(u, f"contract #{kid} transition milestone #{tid} -> {st}")
    return go(f"/contracts/{kid}?tab=transition", f"Milestone marked {st}")


def _api_contract_lookup(tok, kid: int):
    orgs = apiq.allowed_orgs(tok)
    if not orgs:
        raise ApiError(403, "forbidden", "Token has no organization access")
    k = q("SELECT * FROM fin_customer_contracts WHERE id=?", (kid,), one=True)
    if not k:
        raise ApiError(404, "not_found", f"Contract #{kid} not found")
    if k.get("org_id") is not None and orgs != "all" and k["org_id"] not in orgs:
        raise ApiError(403, "forbidden", "Contract outside token organization scope")
    return k


@router.get("/api/v1/contracts/{kid}/evm")
def api_contract_evm_list(request: Request, kid: int):
    tok = apiq.authenticate(request, "compliance:read")
    _api_contract_lookup(tok, kid)
    items = list_evm_periods(kid)
    return apiq.listing_py(request, tok, "contract_evm", items, COLS_EVM, tuple(c[0] for c in COLS_EVM))


@router.post("/api/v1/contracts/{kid}/evm")
async def api_contract_evm_save(request: Request, kid: int):
    tok = apiq.authenticate(request, "compliance:write")
    k = _api_contract_lookup(tok, kid)
    try:
        body = await request.json()
    except Exception:
        raise ApiError(400, "invalid_json", "Expected JSON body")
    per = str(body.get("period") or "").strip()[:20]
    if not re.match(r"^[0-9]{4}-[0-9]{2}(?:-[0-9]{2})?$", per):
        raise ApiError(400, "invalid_parameter", "period must be YYYY-MM or YYYY-MM-DD")
    bac = float(body.get("bac") if body.get("bac") is not None else (k.get("ceiling") or k.get("value") or 0.0))
    pv = float(body.get("pv") or 0.0)
    ev = float(body.get("ev") or 0.0)
    ac = float(body.get("ac") or 0.0)
    note = str(body.get("note") or "")[:500]
    who = tok.get("name") or tok.get("username") or "api"
    ex("""INSERT INTO k_evm(contract_id, period, bac, pv, ev, ac, note, who, ts) VALUES(?,?,?,?,?,?,?,?,?)
          ON CONFLICT(contract_id, period) DO UPDATE SET bac=excluded.bac, pv=excluded.pv, ev=excluded.ev, ac=excluded.ac, note=excluded.note, who=excluded.who, ts=excluded.ts""",
       (kid, per, bac, pv, ev, ac, note, who, now()))
    rows = ten.q_raw("SELECT * FROM k_evm WHERE contract_id=? AND period=?", (kid, per)); row = rows[0] if rows else None
    m = compute_evm(row["bac"], row["pv"], row["ev"], row["ac"])
    return JSONResponse({"id": row["id"], "contract_id": kid, "period": per, **m, "note": note}, status_code=201)


@router.get("/api/v1/contracts/{kid}/transition")
def api_contract_transition_list(request: Request, kid: int):
    tok = apiq.authenticate(request, "compliance:read")
    _api_contract_lookup(tok, kid)
    items = list_transition_items(kid)
    return apiq.listing_py(request, tok, "contract_transition", items, COLS_TRANSITION, tuple(c[0] for c in COLS_TRANSITION))


@router.post("/api/v1/contracts/{kid}/transition")
async def api_contract_transition_create(request: Request, kid: int):
    tok = apiq.authenticate(request, "compliance:write")
    _api_contract_lookup(tok, kid)
    try:
        body = await request.json()
    except Exception:
        raise ApiError(400, "invalid_json", "Expected JSON body")
    who = tok.get("name") or tok.get("username") or "api"
    if body.get("seed_template"):
        existing = q("SELECT COUNT(*) AS n FROM k_transition WHERE contract_id=?", (kid,), one=True)["n"]
        if not existing:
            for ph, ms in TRANSITION_TEMPLATE:
                ex("INSERT INTO k_transition(contract_id, phase, milestone, owner, due, status, evidence, updated_by, updated_ts) VALUES(?,?,?,?,?,?,?,?,?)",
                   (kid, ph, ms, "", None, "Open", "", who, now()))
        items = list_transition_items(kid)
        return JSONResponse({"contract_id": kid, "seeded": existing == 0, "total": len(items), "items": items}, status_code=201)
    ms = str(body.get("milestone") or "").strip()[:240]
    if not ms:
        raise ApiError(400, "invalid_parameter", "milestone is required (or pass seed_template: true)")
    ph = body.get("phase") if body.get("phase") in TRANSITION_PHASES else "Day 1-30"
    st = body.get("status") if body.get("status") in TRANSITION_STATUS else "Open"
    due = _date(body.get("due") or "") if body.get("due") else None
    ex("INSERT INTO k_transition(contract_id, phase, milestone, owner, due, status, evidence, updated_by, updated_ts) VALUES(?,?,?,?,?,?,?,?,?)",
       (kid, ph, ms, str(body.get("owner") or "")[:80], due, st, str(body.get("evidence") or "")[:400], who, now()))
    row = ten.q_raw("SELECT * FROM k_transition WHERE contract_id=? ORDER BY id DESC LIMIT 1", (kid,))[0]
    return JSONResponse(dict(row), status_code=201)


# ---------------------------------------------------------------------------
# Past Performance & CPARS Reference Library + FAR 15.305 Matcher (v0.72)
# ---------------------------------------------------------------------------
CPARS_RATINGS = ("Exceptional", "Very Good", "Satisfactory", "Marginal", "Unsatisfactory", "N/A")
CPARS_SCORE = {"Exceptional": 5.0, "Very Good": 4.0, "Satisfactory": 3.0, "Marginal": 2.0, "Unsatisfactory": 1.0}
PP_ROLES = ("Prime", "Subcontractor")
PP_CONTRACT_TYPES = ("FFP", "T&M", "CPFF", "IDIQ", "BPA", "Hybrid")

COLS_PAST_PERF = [
    ("id", "Past performance citation ID", "int"),
    ("org_id", "Organization ID", "int"),
    ("contract_number", "Contract or task order number", "text"),
    ("title", "Program or contract title", "text"),
    ("customer_agency", "Customer agency or enterprise", "text"),
    ("role", "Prime or Subcontractor", "text"),
    ("naics", "6-digit NAICS code", "text"),
    ("contract_type", "Contract type (FFP, T&M, CPFF, IDIQ)", "text"),
    ("total_value", "Total contract ceiling/value (USD)", "num"),
    ("pop_start", "Period of performance start (YYYY-MM-DD)", "text"),
    ("pop_end", "Period of performance end (YYYY-MM-DD)", "text"),
    ("cpars_quality", "CPARS Quality rating", "text"),
    ("cpars_schedule", "CPARS Schedule rating", "text"),
    ("cpars_cost", "CPARS Cost Control rating", "text"),
    ("cpars_management", "CPARS Management rating", "text"),
    ("capabilities", "Comma-separated capability tags", "text"),
    ("cor_name", "COR / customer reference contact", "text"),
    ("created_by", "Created by", "text"),
    ("created_ts", "Created timestamp", "text"),
]


class ContractPastPerfIn(BaseModel):
    contract_number: str = Field(..., min_length=1, max_length=80)
    title: str = Field(..., min_length=1, max_length=160)
    customer_agency: str = Field("", max_length=120)
    role: str = Field("Prime", max_length=24)
    naics: str = Field("541512", max_length=10)
    contract_type: str = Field("FFP", max_length=20)
    total_value: float = Field(0.0, ge=0.0)
    pop_start: str = Field("", max_length=20)
    pop_end: str = Field("", max_length=20)
    cpars_quality: str = Field("Very Good", max_length=24)
    cpars_schedule: str = Field("Very Good", max_length=24)
    cpars_cost: str = Field("Very Good", max_length=24)
    cpars_management: str = Field("Very Good", max_length=24)
    capabilities: str = Field("", max_length=300)
    summary: str = Field("", max_length=800)
    cor_name: str = Field("", max_length=120)


def _cpars_confidence(rec: dict) -> tuple[str, float]:
    vals = [CPARS_SCORE[rec.get(k, "")] for k in ("cpars_quality", "cpars_schedule", "cpars_cost", "cpars_management") if rec.get(k) in CPARS_SCORE]
    if not vals:
        return "Neutral / Unknown", 0.0
    avg = round(sum(vals) / len(vals), 2)
    if avg >= 4.0:
        return "Substantial Confidence", avg
    if avg >= 3.0:
        return "Satisfactory Confidence", avg
    return "Limited Confidence", avg


def score_past_perf(
    rec: dict,
    target_naics: str = "",
    target_value: float = 0.0,
    target_tags: str = "",
    recency_years: int = 5,
    today: dt.date | None = None,
) -> dict:
    """Deterministic FAR 15.305 Past Performance Recency, Relevance & CPARS Confidence scorer."""
    ref_day = today or dt.date.today()
    recency_pts = 15
    pop_end_s = (rec.get("pop_end") or "").strip()
    if pop_end_s:
        try:
            end_d = dt.date.fromisoformat(pop_end_s[:10])
            age_yrs = (ref_day - end_d).days / 365.25
            if age_yrs <= 0 or age_yrs <= min(3, recency_years):
                recency_pts = 25
            elif age_yrs <= recency_years:
                recency_pts = 20
            elif age_yrs <= recency_years + 2:
                recency_pts = 10
            else:
                recency_pts = 0
        except ValueError:
            recency_pts = 10

    t_naics = re.sub(r"[^0-9]", "", str(target_naics or ""))
    r_naics = re.sub(r"[^0-9]", "", str(rec.get("naics") or ""))
    if not t_naics:
        naics_pts = 20
    elif t_naics == r_naics and len(t_naics) >= 6:
        naics_pts = 30
    elif len(t_naics) >= 4 and r_naics[:4] == t_naics[:4]:
        naics_pts = 18
    elif len(t_naics) >= 2 and r_naics[:2] == t_naics[:2]:
        naics_pts = 8
    else:
        naics_pts = 0

    val = float(rec.get("total_value") or 0.0)
    t_val = float(target_value or 0.0)
    if t_val <= 0:
        mag_pts = 15
    else:
        ratio = val / t_val
        if ratio >= 0.5:
            mag_pts = 20
        elif ratio >= 0.25:
            mag_pts = 12
        elif ratio >= 0.10:
            mag_pts = 6
        else:
            mag_pts = 0

    req_tags = [t.strip().lower() for t in re.split(r"[,;]+", str(target_tags or "")) if t.strip()]
    have_blob = (str(rec.get("capabilities") or "") + " " + str(rec.get("title") or "") + " " + str(rec.get("summary") or "")).lower()
    if not req_tags:
        cap_pts = 20 if rec.get("role") == "Prime" else 15
        matched_tags = []
    else:
        matched_tags = [t for t in req_tags if t in have_blob]
        base_cap = round((len(matched_tags) / len(req_tags)) * 20)
        prime_bonus = 5 if (rec.get("role") == "Prime" and matched_tags) else 0
        cap_pts = min(25, base_cap + prime_bonus)

    total = recency_pts + naics_pts + mag_pts + cap_pts
    if total >= 80:
        relevance = "Very Relevant"
    elif total >= 60:
        relevance = "Relevant"
    elif total >= 40:
        relevance = "Somewhat Relevant"
    else:
        relevance = "Not Relevant"

    confidence, cpars_avg = _cpars_confidence(rec)
    return {
        "score": total,
        "relevance": relevance,
        "cpars_confidence": confidence,
        "cpars_avg": cpars_avg,
        "recency_pts": recency_pts,
        "naics_pts": naics_pts,
        "magnitude_pts": mag_pts,
        "capability_pts": cap_pts,
        "matched_tags": matched_tags,
    }


def _list_past_perf(org_ids: set[int] | None = None) -> list[dict]:
    rows = ten.q_raw("SELECT * FROM k_past_perf ORDER BY total_value DESC, id DESC")
    if org_ids is not None:
        rows = [r for r in rows if int(r.get("org_id") or 0) in org_ids]
    return [dict(r) for r in rows]


@router.get("/contracts/past-performance", response_class=HTMLResponse)
def past_perf_page(
    request: Request,
    naics: str = "",
    value: str = "",
    tags: str = "",
    recency_years: str = "5",
    msg: str = "",
    u=Depends(user),
):
    from ..main import render
    rows = _list_past_perf(None)
    t_val = 0.0
    try:
        t_val = float(str(value).replace(",", "").replace("$", "")) if value else 0.0
    except ValueError:
        t_val = 0.0
    rec_yrs = int(recency_years) if str(recency_years).isdigit() else 5
    has_query = bool(naics.strip() or t_val > 0 or tags.strip())
    enriched = [{**r, **score_past_perf(r, target_naics=naics, target_value=t_val, target_tags=tags, recency_years=rec_yrs)} for r in rows]
    if has_query:
        enriched.sort(key=lambda x: (-x["score"], -x["cpars_avg"], -float(x["total_value"] or 0)))

    return render(
        request,
        "kcontracts_past_perf.html",
        u,
        citations=enriched,
        naics=naics,
        value=value,
        tags=tags,
        recency_years=rec_yrs,
        has_query=has_query,
        total_citations=len(enriched),
        prime_count=sum(1 for r in enriched if r["role"] == "Prime"),
        substantial_count=sum(1 for r in enriched if r["cpars_confidence"] == "Substantial Confidence"),
        total_val=sum(float(r.get("total_value") or 0.0) for r in enriched),
        cpars_ratings=CPARS_RATINGS,
        pp_roles=PP_ROLES,
        pp_types=PP_CONTRACT_TYPES,
        msg=msg,
    )


@router.post("/contracts/past-performance")
def past_perf_add(
    u=Depends(user),
    contract_number: str = Form(...),
    title: str = Form(...),
    customer_agency: str = Form(""),
    role: str = Form("Prime"),
    naics: str = Form("541512"),
    contract_type: str = Form("FFP"),
    total_value: str = Form("0"),
    pop_start: str = Form(""),
    pop_end: str = Form(""),
    cpars_quality: str = Form("Very Good"),
    cpars_schedule: str = Form("Very Good"),
    cpars_cost: str = Form("Very Good"),
    cpars_management: str = Form("Very Good"),
    capabilities: str = Form(""),
    summary: str = Form(""),
    cor_name: str = Form(""),
):
    from ..main import audit
    try:
        val = max(0.0, float(str(total_value).replace(",", "").replace("$", "") or 0.0))
    except ValueError:
        val = 0.0
    o = ten.q_raw("SELECT id FROM orgs ORDER BY id LIMIT 1")
    oid = int(o[0]["id"]) if o else 1
    cid = ex(
        """INSERT INTO k_past_perf
           (org_id, contract_number, title, customer_agency, role, naics, contract_type, total_value,
            pop_start, pop_end, cpars_quality, cpars_schedule, cpars_cost, cpars_management,
            capabilities, summary, cor_name, created_by, created_ts)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            oid,
            contract_number.strip()[:80],
            title.strip()[:160],
            customer_agency.strip()[:120],
            role if role in PP_ROLES else "Prime",
            re.sub(r"[^0-9]", "", naics)[:6] or "541512",
            contract_type if contract_type in PP_CONTRACT_TYPES else "FFP",
            val,
            _date(pop_start) if pop_start else None,
            _date(pop_end) if pop_end else None,
            cpars_quality if cpars_quality in CPARS_RATINGS else "Very Good",
            cpars_schedule if cpars_schedule in CPARS_RATINGS else "Very Good",
            cpars_cost if cpars_cost in CPARS_RATINGS else "Very Good",
            cpars_management if cpars_management in CPARS_RATINGS else "Very Good",
            capabilities.strip()[:300],
            summary.strip()[:800],
            cor_name.strip()[:120],
            u["username"],
            now(),
        ),
    )
    audit(u, f"past_perf_add:{cid} {contract_number.strip()}")
    return go("/contracts/past-performance", f"Added past performance citation {contract_number.strip()}")


@router.get("/contracts/past-performance/export.csv")
def past_perf_export_csv(
    naics: str = "",
    value: str = "",
    tags: str = "",
    recency_years: str = "5",
    u=Depends(user),
):
    from .. import csvsafe
    import csv, io
    from fastapi.responses import Response
    rows = _list_past_perf(None)
    t_val = 0.0
    try:
        t_val = float(str(value).replace(",", "").replace("$", "")) if value else 0.0
    except ValueError:
        t_val = 0.0
    rec_yrs = int(recency_years) if str(recency_years).isdigit() else 5
    enriched = [{**r, **score_past_perf(r, naics, t_val, tags, rec_yrs)} for r in rows]
    enriched.sort(key=lambda x: (-x["score"], -x["cpars_avg"]))
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([csvsafe.safe_cell(x) for x in (
        "Contract Number", "Title", "Customer Agency", "Role", "NAICS", "Type",
        "Total Value (USD)", "PoP Start", "PoP End", "Quality", "Schedule", "Cost", "Management",
        "FAR 15.305 Score", "Relevance", "CPARS Confidence", "Capabilities", "COR Reference",
    )])
    for r in enriched:
        w.writerow([csvsafe.safe_cell(x) for x in (
            r["contract_number"], r["title"], r["customer_agency"], r["role"], r["naics"], r["contract_type"],
            r["total_value"], r["pop_start"] or "", r["pop_end"] or "",
            r["cpars_quality"], r["cpars_schedule"], r["cpars_cost"], r["cpars_management"],
            r["score"], r["relevance"], r["cpars_confidence"], r["capabilities"], r["cor_name"],
        )])
    return Response(
        buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-volume3-past-performance.csv"'},
    )


@router.get("/api/v1/contracts/past-performance")
def api_past_perf_list(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = {int(tok["org_id"])} if tok.get("org_id") is not None else None
    rows = _list_past_perf(allowed)
    return apiq.listing_py(request, tok, "past_performance", rows, COLS_PAST_PERF, tuple(c[0] for c in COLS_PAST_PERF))


@router.post("/api/v1/contracts/past-performance")
async def api_past_perf_create(request: Request):
    tok = apiq.authenticate(request, "compliance:write")
    try:
        body = await request.json()
    except Exception:
        raise ApiError(400, "invalid_json", "Expected JSON body")
    cnum = str(body.get("contract_number") or "").strip()[:80]
    title = str(body.get("title") or "").strip()[:160]
    if not cnum or not title:
        raise ApiError(400, "invalid_parameter", "contract_number and title are required")
    oid = int(tok.get("org_id") or 1)
    who = tok.get("name") or tok.get("username") or "api"
    cid = ex(
        """INSERT INTO k_past_perf
           (org_id, contract_number, title, customer_agency, role, naics, contract_type, total_value,
            pop_start, pop_end, cpars_quality, cpars_schedule, cpars_cost, cpars_management,
            capabilities, summary, cor_name, created_by, created_ts)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            oid,
            cnum,
            title,
            str(body.get("customer_agency") or "")[:120],
            body.get("role") if body.get("role") in PP_ROLES else "Prime",
            re.sub(r"[^0-9]", "", str(body.get("naics") or "541512"))[:6] or "541512",
            body.get("contract_type") if body.get("contract_type") in PP_CONTRACT_TYPES else "FFP",
            max(0.0, float(body.get("total_value") or 0.0)),
            _date(body.get("pop_start") or "") if body.get("pop_start") else None,
            _date(body.get("pop_end") or "") if body.get("pop_end") else None,
            body.get("cpars_quality") if body.get("cpars_quality") in CPARS_RATINGS else "Very Good",
            body.get("cpars_schedule") if body.get("cpars_schedule") in CPARS_RATINGS else "Very Good",
            body.get("cpars_cost") if body.get("cpars_cost") in CPARS_RATINGS else "Very Good",
            body.get("cpars_management") if body.get("cpars_management") in CPARS_RATINGS else "Very Good",
            str(body.get("capabilities") or "")[:300],
            str(body.get("summary") or "")[:800],
            str(body.get("cor_name") or "")[:120],
            who,
            now(),
        ),
    )
    row = dict(ten.q_raw("SELECT * FROM k_past_perf WHERE id=?", (cid,))[0])
    return JSONResponse(row, status_code=201)


@router.get("/api/v1/contracts/past-performance/match")
def api_past_perf_match(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = {int(tok["org_id"])} if tok.get("org_id") is not None else None
    p = request.query_params
    naics = str(p.get("naics") or "")
    try:
        t_val = float(p.get("value") or 0.0)
    except ValueError:
        t_val = 0.0
    tags = str(p.get("tags") or "")
    rec_yrs = int(p.get("recency_years")) if str(p.get("recency_years") or "").isdigit() else 5
    rows = _list_past_perf(allowed)
    matches = [{**r, **score_past_perf(r, naics, t_val, tags, rec_yrs)} for r in rows]
    matches.sort(key=lambda x: (-x["score"], -x["cpars_avg"]))
    return JSONResponse({
        "query": {"naics": naics, "value": t_val, "tags": tags, "recency_years": rec_yrs},
        "total": len(matches),
        "matches": matches,
    })


# --- v0.79 Live eCFR Title 48 (FAR/DFARS) & Title 32 (CMMC/DoD) Regulatory Tracker ---
ECFR_HOST = "www.ecfr.gov"
ECFR_MAX_BYTES = 6 * 1024 * 1024  # 6 MiB streaming cap (Title 48 ~3.9 MiB, Title 32 ~1.2 MiB)
ECFR_TRACKED_TITLES = (48, 32)
ECFR_KEY_PARTS = {
    (48, "1"): ("FAR", "Federal Acquisition Regulations System"),
    (48, "15"): ("FAR", "Contracting by Negotiation (Source Selection & Debriefing)"),
    (48, "31"): ("FAR", "Contract Cost Principles & Procedures (DCAA / CAS)"),
    (48, "32"): ("FAR", "Contract Financing & Prompt Payment Act"),
    (48, "42"): ("FAR", "Contract Administration & Audit Services (CPARS / EVM)"),
    (48, "52"): ("FAR", "Solicitation Provisions & Contract Clauses"),
    (48, "204"): ("DFARS", "Administrative & Information Matters (Cyber / Safeguarding)"),
    (48, "215"): ("DFARS", "Contracting by Negotiation (DoD Cost/Pricing)"),
    (48, "252"): ("DFARS", "DoD Solicitation Provisions & Contract Clauses"),
    (32, "117"): ("NISPOM (32 CFR 117)", "National Industrial Security Program Operating Manual"),
    (32, "170"): ("CMMC (32 CFR 170)", "Cybersecurity Maturity Model Certification Program"),
    (32, "236"): ("DIB CS (32 CFR 236)", "DoD Defense Industrial Base Cybersecurity Activities"),
    (32, "2002"): ("CUI (32 CFR 2002)", "Controlled Unclassified Information"),
}


def _ecfr_https_get_json(path: str, timeout: int = 20) -> dict:
    """Strict allow-listed HTTPS GET to www.ecfr.gov (no redirects, 6 MiB streaming cap)."""
    if not path.startswith("/api/versioner/v1/"):
        raise ValueError("Invalid eCFR versioner API path")
    ctx = ssl.create_default_context()
    hc = http.client.HTTPSConnection(ECFR_HOST, 443, timeout=timeout, context=ctx)
    try:
        hc.request(
            "GET",
            path,
            headers={
                "Host": ECFR_HOST,
                "User-Agent": "MMIT-eCFR-Client/0.79",
                "Accept": "application/json",
            },
        )
        resp = hc.getresponse()
        if resp.status != 200:
            raise OSError(f"eCFR HTTP {resp.status} for {path}")
        chunks = []
        total = 0
        while True:
            buf = resp.read(65536)
            if not buf:
                break
            total += len(buf)
            if total > ECFR_MAX_BYTES:
                raise OSError(f"eCFR response exceeded {ECFR_MAX_BYTES} byte cap")
            chunks.append(buf)
        return json.loads(b"".join(chunks).decode("utf-8"))
    finally:
        hc.close()


def _classify_ecfr_part(title_num: int, chapter_id: str, part_id: str) -> tuple[str, int]:
    """Return (regulatory_family, is_key_govcon) for a CFR part."""
    key = (int(title_num), str(part_id).strip())
    if key in ECFR_KEY_PARTS:
        return ECFR_KEY_PARTS[key][0], 1
    if int(title_num) == 48:
        cid = str(chapter_id).strip()
        if cid == "1":
            return "FAR", 0
        if cid == "2":
            return "DFARS", 0
        return "Agency FAR Supp", 0
    if int(title_num) == 32:
        return "DoD / National Defense", 0
    return f"Title {title_num}", 0


def parse_ecfr_structure(title_num: int, structure: dict) -> tuple[int, list[dict]]:
    """Walk eCFR versioner structure JSON and return (chapter_count, part_rows)."""
    chapters = structure.get("children") or []
    parts: list[dict] = []

    def _count_sections(node: dict) -> int:
        cnt = 1 if node.get("type") == "section" else 0
        for child in node.get("children") or []:
            cnt += _count_sections(child)
        return cnt

    def _walk(node: dict, ch_id: str, ch_label: str) -> None:
        ntype = node.get("type")
        if ntype == "chapter":
            ch_id = str(node.get("identifier") or "")[:32]
            ch_label = str(node.get("label_description") or node.get("label") or "")[:200]
        if ntype == "part":
            pid = str(node.get("identifier") or "").strip()[:32]
            plab = str(node.get("label_description") or node.get("label") or "").strip()[:260]
            if pid and "[Reserved]" not in plab:
                fam, is_key = _classify_ecfr_part(title_num, ch_id, pid)
                parts.append({
                    "title_num": int(title_num),
                    "chapter_id": ch_id,
                    "chapter_label": ch_label,
                    "part_id": pid,
                    "part_label": plab,
                    "section_count": _count_sections(node),
                    "regulatory_family": fam,
                    "is_key_govcon": is_key,
                })
            return
        for child in node.get("children") or []:
            _walk(child, ch_id, ch_label)

    for ch in chapters:
        _walk(ch, "", "")
    return len(chapters), parts


def sync_ecfr_titles(titles: tuple[int, ...] = ECFR_TRACKED_TITLES) -> dict:
    """Live-sync Title 48 (FAR/DFARS) and Title 32 (CMMC/DoD) metadata + structure from www.ecfr.gov."""
    meta = _ecfr_https_get_json("/api/versioner/v1/titles.json")
    by_num = {int(t["number"]): t for t in (meta.get("titles") or []) if t.get("number") is not None}
    ts = now()
    synced_titles = []
    total_parts = 0
    for tnum in titles:
        tinfo = by_num.get(int(tnum))
        if not tinfo:
            continue
        as_of = str(tinfo.get("up_to_date_as_of") or tinfo.get("latest_issue_date") or "")[:10]
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", as_of):
            continue
        struct = _ecfr_https_get_json(f"/api/versioner/v1/structure/{as_of}/title-{int(tnum)}.json")
        ch_cnt, parts = parse_ecfr_structure(int(tnum), struct)
        with conn() as c:
            c.execute(
                """INSERT INTO k_ecfr_titles
                   (title_num, name, latest_amended_on, latest_issue_date, up_to_date_as_of,
                    chapter_count, part_count, fetched_ts, source)
                   VALUES (?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(title_num) DO UPDATE SET
                    name=excluded.name,
                    latest_amended_on=excluded.latest_amended_on,
                    latest_issue_date=excluded.latest_issue_date,
                    up_to_date_as_of=excluded.up_to_date_as_of,
                    chapter_count=excluded.chapter_count,
                    part_count=excluded.part_count,
                    fetched_ts=excluded.fetched_ts,
                    source=excluded.source""",
                (
                    int(tnum),
                    str(tinfo.get("name") or f"Title {tnum}")[:200],
                    str(tinfo.get("latest_amended_on") or "")[:10],
                    str(tinfo.get("latest_issue_date") or "")[:10],
                    as_of,
                    ch_cnt,
                    len(parts),
                    ts,
                    ECFR_HOST,
                ),
            )
            c.execute("DELETE FROM k_ecfr_parts WHERE title_num=?", (int(tnum),))
            for pr in parts:
                c.execute(
                    """INSERT OR REPLACE INTO k_ecfr_parts
                       (title_num, chapter_id, chapter_label, part_id, part_label,
                        section_count, regulatory_family, is_key_govcon, fetched_ts)
                       VALUES (?,?,?,?,?,?,?,?,?)""",
                    (
                        pr["title_num"],
                        pr["chapter_id"],
                        pr["chapter_label"],
                        pr["part_id"],
                        pr["part_label"],
                        pr["section_count"],
                        pr["regulatory_family"],
                        pr["is_key_govcon"],
                        ts,
                    ),
                )
        total_parts += len(parts)
        synced_titles.append({
            "title_num": int(tnum),
            "name": tinfo.get("name"),
            "latest_amended_on": tinfo.get("latest_amended_on"),
            "up_to_date_as_of": as_of,
            "chapter_count": ch_cnt,
            "part_count": len(parts),
        })
    return {"synced_titles": synced_titles, "total_parts": total_parts, "fetched_ts": ts, "source": ECFR_HOST}


def _ecfr_clause_counts() -> dict[str, int]:
    """Count local k_clauses entries mapped by leading CFR part prefix (e.g. '52', '252')."""
    counts: dict[str, int] = {}
    for row in q("SELECT number FROM k_clauses"):
        m = re.match(r"^(\d+)\.", str(row.get("number") or "").strip())
        if m:
            p = m.group(1)
            counts[p] = counts.get(p, 0) + 1
    return counts


def ecfr_snapshot(title: int | None = None, family: str = "", query: str = "", key_only: bool = False, limit: int = 200) -> dict:
    """Return cached eCFR Title 48 / Title 32 metadata, summary, key parts, and filtered parts."""
    titles = [dict(r) for r in q("SELECT * FROM k_ecfr_titles ORDER BY title_num DESC")]
    sql = "SELECT * FROM k_ecfr_parts WHERE 1=1"
    args: list = []
    if title in (32, 48):
        sql += " AND title_num=?"
        args.append(int(title))
    if family:
        fl = family.strip().lower()
        if fl in ("far", "dfars"):
            sql += " AND lower(regulatory_family) = ?"
            args.append(fl)
        else:
            sql += " AND lower(regulatory_family) LIKE ?"
            args.append(f"%{fl}%")
    if query:
        like = f"%{query.strip().lower()}%"
        sql += " AND (lower(part_id) LIKE ? OR lower(part_label) LIKE ? OR lower(chapter_label) LIKE ?)"
        args.extend([like, like, like])
    if key_only:
        sql += " AND is_key_govcon=1"
    sql += " ORDER BY is_key_govcon DESC, title_num DESC, CAST(part_id AS INTEGER), part_id LIMIT ?"
    args.append(max(1, min(int(limit), 500)))
    clause_map = _ecfr_clause_counts()
    parts = []
    for r in q(sql, tuple(args)):
        d = dict(r)
        d["local_clause_count"] = clause_map.get(str(d["part_id"]), 0)
        d["ecfr_url"] = f"https://www.ecfr.gov/current/title-{d['title_num']}/part-{d['part_id']}"
        parts.append(d)
    key_parts = [dict(r, local_clause_count=clause_map.get(str(r["part_id"]), 0))
                 for r in q("SELECT * FROM k_ecfr_parts WHERE is_key_govcon=1 ORDER BY title_num DESC, CAST(part_id AS INTEGER)")]
    total_indexed = (q("SELECT COUNT(*) c FROM k_ecfr_parts", one=True) or {}).get("c", 0)
    total_clauses = (q("SELECT COUNT(*) c FROM k_clauses", one=True) or {}).get("c", 0)
    return {
        "titles": titles,
        "summary": {
            "titles_tracked": len(titles),
            "parts_indexed": total_indexed,
            "key_parts_count": len(key_parts),
            "local_clauses_count": total_clauses,
        },
        "key_parts": key_parts,
        "parts": parts,
        "source": ECFR_HOST,
        "cached": bool(titles),
    }


@router.get("/contracts/ecfr", response_class=HTMLResponse)
def contracts_ecfr_page(
    request: Request,
    title: str = "",
    family: str = "",
    q_text: str = "",
    key_only: str = "",
    msg: str = "",
    u=Depends(user),
):
    _gate(u)
    t_num = int(title) if title in ("32", "48") else None
    snap = ecfr_snapshot(
        title=t_num,
        family=family,
        query=q_text,
        key_only=(key_only == "1"),
        limit=200,
    )
    return render(
        request,
        "kcontracts_ecfr.html",
        u=u,
        msg=msg,
        title_filter=title,
        family_filter=family,
        q_filter=q_text,
        key_only=(key_only == "1"),
        snap=snap,
        can_sync=can_write(u),
        tabs=[(h, l, h == "/contracts/ecfr") for h, l in TOP],
    )


@router.post("/contracts/ecfr/sync")
def contracts_ecfr_sync(u=Depends(user)):
    _gate(u)
    if not can_write(u):
        raise HTTPException(403, f"Needs the {R.label('Contracts')} role")
    try:
        res = sync_ecfr_titles()
    except (OSError, ValueError) as exc:
        return go("/contracts/ecfr", f"eCFR sync failed: {str(exc)[:140]}")
    audit(u, f"ecfr_sync titles={len(res['synced_titles'])} parts={res['total_parts']}")
    return go("/contracts/ecfr", f"Synced {len(res['synced_titles'])} eCFR titles ({res['total_parts']} parts)")


@router.get("/contracts/ecfr/export.csv")
def contracts_ecfr_export_csv(
    title: str = "",
    family: str = "",
    q_text: str = "",
    key_only: str = "",
    u=Depends(user),
):
    _gate(u)
    import csv, io
    from fastapi.responses import Response
    from .. import csvsafe
    t_num = int(title) if title in ("32", "48") else None
    snap = ecfr_snapshot(title=t_num, family=family, query=q_text, key_only=(key_only == "1"), limit=500)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([csvsafe.safe_cell(x) for x in (
        "CFR Title", "Chapter", "Part", "Regulatory Family", "Part Title",
        "Sections", "Key GovCon/Cyber", "Local Clause Library Matches", "eCFR URL", "Fetched",
    )])
    for r in snap["parts"]:
        w.writerow([csvsafe.safe_cell(x) for x in (
            f"Title {r['title_num']}",
            f"Ch {r['chapter_id']} - {r['chapter_label']}",
            f"Part {r['part_id']}",
            r["regulatory_family"],
            r["part_label"],
            r["section_count"],
            "Yes" if r["is_key_govcon"] else "No",
            r["local_clause_count"],
            r["ecfr_url"],
            r["fetched_ts"],
        )])
    return Response(
        buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-ecfr-far-cmmc.csv"'},
    )


@router.get("/api/v1/contracts/ecfr")
def api_contracts_ecfr(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    p = request.query_params
    t_str = str(p.get("title") or "").strip()
    t_num = int(t_str) if t_str in ("32", "48") else None
    family = str(p.get("family") or "").strip()[:60]
    query = str(p.get("q") or "").strip()[:120]
    key_only = str(p.get("key_only") or "").strip() in ("1", "true", "yes")
    refresh = str(p.get("refresh") or "").strip() in ("1", "true", "yes")
    if refresh:
        try:
            sync_ecfr_titles((t_num,) if t_num else ECFR_TRACKED_TITLES)
        except (OSError, ValueError) as exc:
            raise ApiError(502, "upstream_error", f"eCFR sync failed: {str(exc)[:140]}")
    snap = ecfr_snapshot(title=t_num, family=family, query=query, key_only=key_only, limit=200)
    return JSONResponse(snap)


# ── v0.81: Live Federal Register FAR/DFARS/CMMC Rule Watch & 1-Click Proposal/BOE Evidence Pack ──

FEDREG_HOST = "www.federalregister.gov"
FEDREG_MAX_BYTES = 2 * 1024 * 1024


def _fedreg_https_get_json(path: str, timeout: int = 20) -> dict:
    """Strict pinned HTTPS GET to www.federalregister.gov (no redirects, 2 MiB cap)."""
    import http.client
    if not path.startswith("/api/v1/"):
        raise ValueError("invalid Federal Register API path")
    c = http.client.HTTPSConnection(FEDREG_HOST, timeout=timeout)
    try:
        c.request(
            "GET",
            path,
            headers={
                "User-Agent": "MMIT-GovCon-Intel/0.81",
                "Accept": "application/json",
            },
        )
        r = c.getresponse()
        if r.status != 200:
            raise ValueError(f"Federal Register HTTP {r.status}")
        raw = r.read(FEDREG_MAX_BYTES + 1)
        if len(raw) > FEDREG_MAX_BYTES:
            raise ValueError("Federal Register payload exceeded 2 MiB cap")
        data = json.loads(raw.decode("utf-8", "replace"))
        if not isinstance(data, dict):
            raise ValueError("Federal Register response was not a JSON object")
        return data
    finally:
        c.close()


def sync_federal_register_rules(term: str = "FAR DFARS CMMC", limit: int = 25) -> dict:
    """Sync live Federal Register FAR/DFARS/CMMC/NIST rules & notices into k_fedreg_rules."""
    clean_term = (term or "FAR DFARS CMMC").strip()[:120]
    per_page = max(1, min(int(limit or 25), 50))
    qs = urllib.parse.urlencode({
        "per_page": per_page,
        "order": "newest",
        "conditions[term]": clean_term,
    })
    data = _fedreg_https_get_json(f"/api/v1/documents.json?{qs}")
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    results = data.get("results") or []
    synced = 0
    with conn() as c:
        for doc in results:
            dnum = str(doc.get("document_number") or "").strip()[:40]
            if not dnum:
                continue
            agencies = [
                str(a.get("name") or a.get("raw_name") or "").strip()[:120]
                for a in (doc.get("agencies") or [])
                if isinstance(a, dict)
            ]
            cfrs = [
                f"{x.get('title')} CFR {x.get('part')}"
                for x in (doc.get("cfr_references") or [])
                if isinstance(x, dict) and x.get("title")
            ]
            c.execute(
                """INSERT INTO k_fedreg_rules
                   (document_number, doc_type, title, publication_date, agencies_json,
                    abstract, html_url, cfr_references_json, search_term, fetched_ts)
                   VALUES(?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(document_number) DO UPDATE SET
                    doc_type=excluded.doc_type,
                    title=excluded.title,
                    publication_date=excluded.publication_date,
                    agencies_json=excluded.agencies_json,
                    abstract=excluded.abstract,
                    html_url=excluded.html_url,
                    cfr_references_json=excluded.cfr_references_json,
                    search_term=excluded.search_term,
                    fetched_ts=excluded.fetched_ts""",
                (
                    dnum,
                    str(doc.get("type") or "")[:40],
                    str(doc.get("title") or "")[:300],
                    str(doc.get("publication_date") or "")[:20],
                    json.dumps(agencies),
                    str(doc.get("abstract") or "")[:1200],
                    str(doc.get("html_url") or "")[:300],
                    json.dumps(cfrs),
                    clean_term,
                    now,
                ),
            )
            synced += 1
    return {"synced": synced, "total_matching": int(data.get("count") or synced), "term": clean_term, "fetched_ts": now, "source": FEDREG_HOST}


def federal_register_snapshot(doc_type: str = "", query: str = "", limit: int = 50) -> dict:
    sql = "SELECT * FROM k_fedreg_rules WHERE 1=1"
    args: list = []
    if doc_type:
        sql += " AND LOWER(doc_type)=LOWER(?)"
        args.append(doc_type.strip()[:40])
    if query:
        like = f"%{query.strip()[:120]}%"
        sql += " AND (title LIKE ? OR abstract LIKE ? OR document_number LIKE ?)"
        args.extend([like, like, like])
    sql += " ORDER BY publication_date DESC, document_number DESC LIMIT ?"
    args.append(max(1, min(int(limit or 50), 200)))
    rows = []
    for r in q(sql, tuple(args)):
        d = dict(r)
        try:
            d["agencies"] = json.loads(d.pop("agencies_json") or "[]")
        except Exception:
            d["agencies"] = []
        try:
            d["cfr_references"] = json.loads(d.pop("cfr_references_json") or "[]")
        except Exception:
            d["cfr_references"] = []
        rows.append(d)
    total = (q("SELECT COUNT(*) c FROM k_fedreg_rules", one=True) or {}).get("c", 0)
    return {"rules": rows, "count": len(rows), "total_cached": total, "source": FEDREG_HOST}


def _safe_count_sql(sql: str, args: tuple = ()) -> int:
    try:
        row = q(sql, args, one=True)
        return int((row or {}).get("c") or 0)
    except Exception:
        return 0


def _safe_rows(sql: str, args: tuple = ()) -> list[dict]:
    try:
        return [dict(r) for r in q(sql, args)]
    except Exception:
        return []


def build_proposal_boe_evidence_pack(opp_id: int | None = None) -> dict:
    """Build a 1-click Red-Team / DCAA Proposal & BOE Evidence Pack across MMIT GovCon tables."""
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    opp_row = None
    if opp_id is not None:
        rows = _safe_rows("SELECT id, number, name, customer_name, opp_type, stage, value, pwin, close_date FROM bd_opps WHERE id=?", (int(opp_id),))
        opp_row = rows[0] if rows else None

    if opp_row:
        reqs_total = _safe_count_sql("SELECT COUNT(*) c FROM bd_requirements WHERE opp_id=?", (int(opp_id),))
        reqs_done = _safe_count_sql("SELECT COUNT(*) c FROM bd_requirements WHERE opp_id=? AND LOWER(COALESCE(response_status,'')) IN ('complete','completed','reviewed','final','done')", (int(opp_id),))
        models = _safe_rows("SELECT id, name, contract_type, target_margin_pct, status FROM price_models WHERE opp_id=? ORDER BY id DESC LIMIT 10", (int(opp_id),))
    else:
        reqs_total = _safe_count_sql("SELECT COUNT(*) c FROM bd_requirements")
        reqs_done = _safe_count_sql("SELECT COUNT(*) c FROM bd_requirements WHERE LOWER(COALESCE(response_status,'')) IN ('complete','completed','reviewed','final','done')")
        models = _safe_rows("SELECT id, name, contract_type, target_margin_pct, status FROM price_models ORDER BY id DESC LIMIT 10")

    opps_active = _safe_count_sql("SELECT COUNT(*) c FROM bd_opps")
    lcats_count = _safe_count_sql("SELECT COUNT(*) c FROM price_lcats")
    bls_cpi_rows = _safe_count_sql("SELECT COUNT(*) c FROM price_bls_cpi_cache")
    treasury_rows = _safe_count_sql("SELECT COUNT(*) c FROM price_treasury_rates_cache")
    holidays_rows = _safe_count_sql("SELECT COUNT(*) c FROM price_fed_holidays_cache")
    teaming_rows = _safe_count_sql("SELECT COUNT(*) c FROM teaming")
    past_perf_rows = _safe_count_sql("SELECT COUNT(*) c FROM k_past_perf")
    cpars_rows = _safe_count_sql("SELECT COUNT(*) c FROM k_cpars")
    evm_rows = _safe_count_sql("SELECT COUNT(*) c FROM k_evm")
    ecfr_titles = _safe_rows("SELECT title_num, title_name, up_to_date_as_of, latest_amended_on, part_count FROM k_ecfr_titles ORDER BY title_num DESC")
    ecfr_parts_count = _safe_count_sql("SELECT COUNT(*) c FROM k_ecfr_parts")
    fedreg_count = _safe_count_sql("SELECT COUNT(*) c FROM k_fedreg_rules")
    fedreg_recent = _safe_rows("SELECT document_number, doc_type, publication_date, title, html_url FROM k_fedreg_rules ORDER BY publication_date DESC LIMIT 5")

    checks = [
        {"id": "capture_opps", "domain": "Capture & Compliance", "label": "Active capture pipeline populated", "passed": opps_active > 0, "evidence": f"{opps_active} opportunities"},
        {"id": "compliance_matrix", "domain": "Capture & Compliance", "label": "RFP compliance matrix shredded", "passed": reqs_total > 0, "evidence": f"{reqs_done}/{reqs_total} requirements complete"},
        {"id": "boe_models", "domain": "Pricing & BOE", "label": "Structured BOE / pricing models present", "passed": len(models) > 0, "evidence": f"{len(models)} pricing models, {lcats_count} LCATs"},
        {"id": "bls_escalation", "domain": "Pricing & BOE", "label": "BLS CPI-U escalation benchmarks cached", "passed": bls_cpi_rows > 0, "evidence": f"{bls_cpi_rows} CPI-U series points"},
        {"id": "treasury_cas414", "domain": "Pricing & BOE", "label": "US Treasury CAS 414 FCCM & Prompt Pay rates cached", "passed": treasury_rows > 0, "evidence": f"{treasury_rows} Treasury rate periods"},
        {"id": "past_perf_cpars", "domain": "Past Performance", "label": "Past performance & CPARS substantiation available", "passed": (past_perf_rows + cpars_rows) > 0, "evidence": f"{past_perf_rows} past-perf refs, {cpars_rows} CPARS, {evm_rows} EVM snapshots"},
        {"id": "ecfr_currency", "domain": "Regulatory Currency", "label": "eCFR Title 48 FAR/DFARS & Title 32 CMMC synced", "passed": len(ecfr_titles) > 0 and ecfr_parts_count > 0, "evidence": f"{len(ecfr_titles)} CFR titles, {ecfr_parts_count} active parts"},
        {"id": "fedreg_watch", "domain": "Regulatory Currency", "label": "Federal Register FAR/DFARS/CMMC rule watch active", "passed": fedreg_count > 0, "evidence": f"{fedreg_count} cached Federal Register notices/rules"},
    ]
    passed_count = sum(1 for ch in checks if ch["passed"])
    score = round((passed_count / len(checks)) * 100, 1)
    gaps = [ch["label"] for ch in checks if not ch["passed"]]

    return {
        "generated_at": now,
        "scope": "opportunity" if opp_row else "enterprise_portfolio",
        "opportunity": opp_row,
        "readiness_score": score,
        "checks_passed": passed_count,
        "checks_total": len(checks),
        "gaps": gaps,
        "checks": checks,
        "summary": {
            "opportunities": opps_active,
            "requirements_total": reqs_total,
            "requirements_complete": reqs_done,
            "pricing_models": len(models),
            "lcats": lcats_count,
            "teaming_partners": teaming_rows,
            "bls_cpi_points": bls_cpi_rows,
            "treasury_rate_periods": treasury_rows,
            "federal_holidays_cached": holidays_rows,
            "past_performance_records": past_perf_rows,
            "cpars_records": cpars_rows,
            "evm_snapshots": evm_rows,
            "ecfr_titles": len(ecfr_titles),
            "ecfr_parts": ecfr_parts_count,
            "federal_register_rules": fedreg_count,
        },
        "pricing_models": models,
        "ecfr_titles": ecfr_titles,
        "recent_federal_register": fedreg_recent,
    }


def render_proposal_boe_markdown(pack: dict) -> str:
    opp = pack.get("opportunity")
    hdr = f"# Proposal & BOE Evidence Pack — {opp['number']} {opp['name']}" if opp else "# Enterprise Proposal & BOE Evidence Pack"
    lines = [
        hdr,
        f"- Generated: {pack['generated_at']}",
        f"- Red-Team / DCAA Readiness Score: **{pack['readiness_score']}%** ({pack['checks_passed']}/{pack['checks_total']} checks passed)",
        "",
        "## Evidence Checklist",
    ]
    for ch in pack["checks"]:
        mark = "PASS" if ch["passed"] else "GAP"
        lines.append(f"- [{mark}] **{ch['domain']}** — {ch['label']} ({ch['evidence']})")
    if pack["gaps"]:
        lines.extend(["", "## Actionable Gaps Before Submission"])
        for g in pack["gaps"]:
            lines.append(f"- {g}")
    if pack["recent_federal_register"]:
        lines.extend(["", "## Latest Federal Register FAR/DFARS/CMMC Watch"])
        for r in pack["recent_federal_register"]:
            lines.append(f"- `{r['document_number']}` ({r['publication_date']}, {r['doc_type']}): {r['title']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/federal-register")
def api_contracts_federal_register(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    doc_type = str(p.get("type") or "").strip()[:40]
    query = str(p.get("q") or "").strip()[:120]
    term = str(p.get("term") or "FAR DFARS CMMC").strip()[:120]
    refresh = str(p.get("refresh") or "").strip() in ("1", "true", "yes")
    try:
        limit = max(1, min(int(p.get("limit") or 50), 200))
    except ValueError:
        limit = 50
    if refresh:
        try:
            sync_federal_register_rules(term=term, limit=min(limit, 50))
        except (OSError, ValueError) as exc:
            raise ApiError(502, "upstream_error", f"Federal Register sync failed: {str(exc)[:140]}")
    return JSONResponse(federal_register_snapshot(doc_type=doc_type, query=query, limit=limit))


@router.get("/api/v1/contracts/proposal-boe-pack")
def api_contracts_proposal_boe_pack(request: Request):
    apiq.authenticate(request, "proposals:read")
    p = request.query_params
    opp_raw = str(p.get("opp_id") or "").strip()
    opp_id = int(opp_raw) if opp_raw.isdigit() else None
    fmt = str(p.get("format") or "json").strip().lower()
    pack = build_proposal_boe_evidence_pack(opp_id=opp_id)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_proposal_boe_markdown(pack),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-proposal-boe-evidence-pack.md"'},
        )
    return JSONResponse(pack)


# ── v0.82: Contract-Cliff & Renewal Risk Radar + Unified CISO/CFO/Capture Executive Scorecard ──

def _parse_iso_date(s: str | None) -> dt.date | None:
    if not s:
        return None
    raw = str(s).strip()[:10]
    try:
        return dt.date.fromisoformat(raw)
    except ValueError:
        return None


def _risk_tier(days_left: int) -> str:
    if days_left <= 30:
        return "critical"
    if days_left <= 90:
        return "high"
    return "medium"


def build_renewal_cliff_radar(days: int = 180) -> dict:
    """Scan active contracts and pending option years for upcoming renewal-cliff & recompete risk."""
    horizon = max(7, min(int(days or 180), 730))
    today = dt.datetime.now(dt.timezone.utc).date()
    cutoff = today + dt.timedelta(days=horizon)

    contracts = _safe_rows(
        "SELECT id, name, kind, start, end_date, value, status, opp_id FROM fin_customer_contracts ORDER BY end_date ASC"
    )
    options = _safe_rows(
        "SELECT id, contract_id, period, start, end, value, exercise_by, status FROM k_options ORDER BY exercise_by ASC"
    )
    open_opp_ids = {
        int(r["id"])
        for r in _safe_rows("SELECT id FROM bd_opps WHERE LOWER(COALESCE(stage,'')) NOT IN ('won','lost','closed','no-bid')")
        if r.get("id") is not None
    }

    expiring_contracts = []
    buckets = {"30d": 0.0, "60d": 0.0, "90d": 0.0, "180d": 0.0, "beyond_180d": 0.0}
    total_active_value = 0.0
    recompete_gaps = []

    for c in contracts:
        status = str(c.get("status") or "Active").lower()
        val = float(c.get("value") or 0.0)
        if status in ("active", "open", "awarded", "in progress", ""):
            total_active_value += val
        end_d = _parse_iso_date(c.get("end_date"))
        if not end_d or end_d < today - dt.timedelta(days=30):
            continue
        days_left = (end_d - today).days
        if end_d <= cutoff:
            tier = _risk_tier(days_left)
            linked_opp = c.get("opp_id")
            has_recompete = (int(linked_opp) in open_opp_ids) if linked_opp else False
            item = {
                "contract_id": c["id"],
                "name": c.get("name") or f"Contract #{c['id']}",
                "kind": c.get("kind") or "",
                "end_date": end_d.isoformat(),
                "days_left": days_left,
                "value": round(val, 2),
                "risk_tier": tier,
                "has_active_recompete": has_recompete,
            }
            expiring_contracts.append(item)
            if not has_recompete and days_left <= 180:
                recompete_gaps.append(item)
            if days_left <= 30:
                buckets["30d"] += val
            elif days_left <= 60:
                buckets["60d"] += val
            elif days_left <= 90:
                buckets["90d"] += val
            elif days_left <= 180:
                buckets["180d"] += val
            else:
                buckets["beyond_180d"] += val

    pending_options = []
    for o in options:
        if str(o.get("status") or "Pending").lower() in ("exercised", "closed", "lapsed", "cancelled"):
            continue
        ex_d = _parse_iso_date(o.get("exercise_by") or o.get("end"))
        if not ex_d or ex_d < today - dt.timedelta(days=14) or ex_d > cutoff:
            continue
        d_left = (ex_d - today).days
        pending_options.append({
            "option_id": o["id"],
            "contract_id": o["contract_id"],
            "period": o.get("period") or "",
            "exercise_by": ex_d.isoformat(),
            "days_left": d_left,
            "value": round(float(o.get("value") or 0.0), 2),
            "risk_tier": _risk_tier(d_left),
        })

    expiring_contracts.sort(key=lambda x: x["days_left"])
    pending_options.sort(key=lambda x: x["days_left"])
    revenue_at_risk = round(sum(x["value"] for x in expiring_contracts), 2)
    options_at_risk = round(sum(x["value"] for x in pending_options), 2)

    return {
        "as_of": today.isoformat(),
        "horizon_days": horizon,
        "total_active_contract_value": round(total_active_value, 2),
        "revenue_at_risk": revenue_at_risk,
        "options_value_at_risk": options_at_risk,
        "buckets": {k: round(v, 2) for k, v in buckets.items()},
        "expiring_contracts_count": len(expiring_contracts),
        "pending_options_count": len(pending_options),
        "recompete_gaps_count": len(recompete_gaps),
        "expiring_contracts": expiring_contracts[:50],
        "pending_options": pending_options[:50],
        "recompete_gaps": recompete_gaps[:25],
    }


def _letter_grade(score: float) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def build_govcon_exec_scorecard(days: int = 180) -> dict:
    """Unified CISO / CFO / Capture Executive Scorecard across MMIT."""
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    cliff = build_renewal_cliff_radar(days=days)
    boe = build_proposal_boe_evidence_pack()

    # Pipeline & weighted Pwin
    opp_rows = _safe_rows("SELECT value, pwin, stage FROM bd_opps")
    pipeline_value = 0.0
    weighted_pipeline = 0.0
    for r in opp_rows:
        st = str(r.get("stage") or "").lower()
        if st in ("lost", "no-bid", "closed"):
            continue
        v = float(r.get("value") or 0.0)
        pw = float(r.get("pwin") or 0.0)
        if pw > 1.0:
            pw = pw / 100.0
        pipeline_value += v
        weighted_pipeline += v * max(0.0, min(pw, 1.0))

    # Intel & Cyber counters
    edgar_count = _safe_count_sql("SELECT COUNT(*) c FROM intel_sec_edgar_cache")
    agencies_count = _safe_count_sql("SELECT COUNT(*) c FROM intel_toptier_agencies_cache")
    fx_count = _safe_count_sql("SELECT COUNT(*) c FROM intel_fx_rates_cache")
    oscal_controls = _safe_count_sql("SELECT COUNT(*) c FROM nist_oscal_baseline_controls")
    linux_adv = _safe_count_sql("SELECT COUNT(*) c FROM sbom_linux_advisories")
    kev_count = _safe_count_sql("SELECT COUNT(*) c FROM cisa_kev")
    poam_open = _safe_count_sql("SELECT COUNT(*) c FROM poam WHERE LOWER(COALESCE(status,'')) NOT IN ('closed','completed','mitigated')")

    # Pillar scores (0-100)
    cfo_checks = [
        cliff["total_active_contract_value"] > 0,
        boe["summary"]["pricing_models"] > 0,
        boe["summary"]["bls_cpi_points"] > 0,
        boe["summary"]["treasury_rate_periods"] > 0,
        fx_count > 0,
    ]
    cfo_score = round((sum(1 for x in cfo_checks if x) / len(cfo_checks)) * 100, 1)

    capture_checks = [
        len(opp_rows) > 0,
        boe["readiness_score"] >= 50.0,
        boe["summary"]["ecfr_parts"] > 0,
        boe["summary"]["federal_register_rules"] > 0,
        (edgar_count + agencies_count) > 0,
    ]
    capture_score = round((sum(1 for x in capture_checks if x) / len(capture_checks)) * 100, 1)

    ciso_checks = [
        oscal_controls > 0,
        linux_adv > 0,
        kev_count > 0,
        poam_open == 0 or oscal_controls > 0,
    ]
    ciso_score = round((sum(1 for x in ciso_checks if x) / len(ciso_checks)) * 100, 1)

    overall = round((cfo_score + capture_score + ciso_score) / 3.0, 1)
    return {
        "generated_at": now,
        "overall_score": overall,
        "overall_grade": _letter_grade(overall),
        "pillars": {
            "cfo": {
                "score": cfo_score,
                "grade": _letter_grade(cfo_score),
                "active_contract_value": cliff["total_active_contract_value"],
                "revenue_at_risk": cliff["revenue_at_risk"],
                "options_value_at_risk": cliff["options_value_at_risk"],
                "recompete_gaps": cliff["recompete_gaps_count"],
                "pricing_models": boe["summary"]["pricing_models"],
                "bls_cpi_points": boe["summary"]["bls_cpi_points"],
                "treasury_rate_periods": boe["summary"]["treasury_rate_periods"],
                "fx_rates_cached": fx_count,
            },
            "capture": {
                "score": capture_score,
                "grade": _letter_grade(capture_score),
                "opportunities": len(opp_rows),
                "pipeline_value": round(pipeline_value, 2),
                "weighted_pipeline_value": round(weighted_pipeline, 2),
                "proposal_boe_readiness_score": boe["readiness_score"],
                "ecfr_parts": boe["summary"]["ecfr_parts"],
                "federal_register_rules": boe["summary"]["federal_register_rules"],
                "sec_edgar_dossiers": edgar_count,
                "usaspending_agencies": agencies_count,
            },
            "ciso": {
                "score": ciso_score,
                "grade": _letter_grade(ciso_score),
                "nist_oscal_baseline_controls": oscal_controls,
                "linux_advisories_cached": linux_adv,
                "cisa_kev_cached": kev_count,
                "open_poams": poam_open,
            },
        },
        "renewal_cliff_summary": {
            "horizon_days": cliff["horizon_days"],
            "expiring_contracts_count": cliff["expiring_contracts_count"],
            "pending_options_count": cliff["pending_options_count"],
            "recompete_gaps_count": cliff["recompete_gaps_count"],
            "buckets": cliff["buckets"],
        },
    }


def render_govcon_exec_markdown(sc: dict) -> str:
    p = sc["pillars"]
    lines = [
        f"# Enterprise GovCon Executive Scorecard — Grade {sc['overall_grade']} ({sc['overall_score']}%)",
        f"- Generated: {sc['generated_at']}",
        "",
        f"## CFO Pillar — Grade {p['cfo']['grade']} ({p['cfo']['score']}%)",
        f"- Active Contract Backlog: ${p['cfo']['active_contract_value']:,.2f}",
        f"- Revenue at Risk ({sc['renewal_cliff_summary']['horizon_days']}d): ${p['cfo']['revenue_at_risk']:,.2f} ({p['cfo']['recompete_gaps']} recompete gaps)",
        f"- Pricing/BOE Backing: {p['cfo']['pricing_models']} models, {p['cfo']['bls_cpi_points']} BLS CPI points, {p['cfo']['treasury_rate_periods']} Treasury CAS 414 periods, {p['cfo']['fx_rates_cached']} FX rates",
        "",
        f"## Capture & BD Pillar — Grade {p['capture']['grade']} ({p['capture']['score']}%)",
        f"- Active Pipeline: ${p['capture']['pipeline_value']:,.2f} (Weighted Pwin: ${p['capture']['weighted_pipeline_value']:,.2f} across {p['capture']['opportunities']} opps)",
        f"- Proposal/BOE Readiness: {p['capture']['proposal_boe_readiness_score']}%",
        f"- Regulatory & Market Intel: {p['capture']['ecfr_parts']} eCFR parts, {p['capture']['federal_register_rules']} Federal Register rules, {p['capture']['sec_edgar_dossiers']} EDGAR dossiers, {p['capture']['usaspending_agencies']} agencies",
        "",
        f"## CISO & Cyber Pillar — Grade {p['ciso']['grade']} ({p['ciso']['score']}%)",
        f"- NIST SP 800-53 Rev 5 OSCAL Baseline Controls: {p['ciso']['nist_oscal_baseline_controls']}",
        f"- Threat & Advisory Feeds: {p['ciso']['linux_advisories_cached']} Linux/OSS advisories, {p['ciso']['cisa_kev_cached']} CISA KEV items, {p['ciso']['open_poams']} open POA&Ms",
    ]
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/renewal-cliff")
def api_contracts_renewal_cliff(request: Request):
    apiq.authenticate(request, "proposals:read")
    p = request.query_params
    try:
        days = int(p.get("days") or 180)
    except ValueError:
        days = 180
    return JSONResponse(build_renewal_cliff_radar(days=days))


@router.get("/api/v1/exec/govcon-scorecard")
def api_exec_govcon_scorecard(request: Request):
    apiq.authenticate(request, "exec:read")
    p = request.query_params
    try:
        days = int(p.get("days") or 180)
    except ValueError:
        days = 180
    fmt = str(p.get("format") or "json").strip().lower()
    sc = build_govcon_exec_scorecard(days=days)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_govcon_exec_markdown(sc),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-govcon-exec-scorecard.md"'},
        )
    return JSONResponse(sc)


# ── v0.83: Subcontractor FAR/DFARS/CMMC Flowdown & FAR 52.219-9 Small-Business Subcontracting Audit ──

MANDATORY_CYBER_FLOWDOWNS = (
    "FAR 52.204-21",
    "FAR 52.204-25",
    "DFARS 252.204-7012",
    "DFARS 252.204-7021",
)

# Statutory federal small-business subcontracting plan benchmark percentages (FAR 52.219-9 / SBA)
SB_STATUTORY_GOALS_PCT = {
    "SB": 23.0,
    "SDB": 5.0,
    "WOSB": 5.0,
    "HUBZone": 3.0,
    "SDVOSB": 5.0,
}


def _norm_sb_cats(sb_type: str) -> set[str]:
    t = (sb_type or "").upper()
    cats: set[str] = set()
    if any(k in t for k in ("SMALL", "SB", "8(A)", "SDB", "WOSB", "EDWOSB", "HUBZONE", "SDVOSB", "VOSB")):
        if "LARGE" not in t and "OTHER THAN" not in t:
            cats.add("SB")
    if "SDB" in t or "8(A)" in t:
        cats.add("SDB")
    if "WOSB" in t or "EDWOSB" in t or "WOMEN" in t:
        cats.add("WOSB")
    if "HUBZONE" in t:
        cats.add("HUBZone")
    if "SDVOSB" in t or "SERVICE-DISABLED" in t:
        cats.add("SDVOSB")
    return cats


def build_subcontractor_flowdown_audit(contract_id: int | None = None) -> dict:
    """DCMA CPSR / SBA FAR 52.219-9 subcontractor flowdown & small-business goal audit."""
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    if contract_id is not None:
        subs = _safe_rows(
            "SELECT id, contract_id, sub_uei, sub_name, value, sb_type, flowdowns, status FROM k_subs WHERE contract_id=? ORDER BY value DESC",
            (int(contract_id),),
        )
    else:
        subs = _safe_rows(
            "SELECT id, contract_id, sub_uei, sub_name, value, sb_type, flowdowns, status FROM k_subs ORDER BY value DESC"
        )

    total_sub_value = 0.0
    sb_totals = {k: 0.0 for k in SB_STATUTORY_GOALS_PCT}
    audited_subs = []
    findings = []
    compliant_count = 0

    for s in subs:
        if str(s.get("status") or "Active").lower() in ("closed", "terminated", "inactive"):
            continue
        val = float(s.get("value") or 0.0)
        total_sub_value += val
        cats = _norm_sb_cats(str(s.get("sb_type") or ""))
        for cat in cats:
            if cat in sb_totals:
                sb_totals[cat] += val
        try:
            raw_fd = json.loads(s.get("flowdowns") or "[]")
            fd_list = [str(x).strip() for x in raw_fd] if isinstance(raw_fd, list) else []
        except Exception:
            fd_list = []
        fd_upper = {x.upper() for x in fd_list}
        missing = [cl for cl in MANDATORY_CYBER_FLOWDOWNS if cl.upper() not in fd_upper]
        uei = str(s.get("sub_uei") or "").strip()
        uei_valid = len(uei) == 12 and uei.isalnum()
        sub_ok = (len(missing) == 0) and uei_valid
        if sub_ok:
            compliant_count += 1
        else:
            if not uei_valid:
                findings.append({"severity": "high", "sub_name": s.get("sub_name") or f"Sub #{s['id']}", "issue": "Missing or invalid 12-character SAM.gov UEI"})
            if missing:
                findings.append({"severity": "high" if "DFARS 252.204-7012" in missing or "DFARS 252.204-7021" in missing else "medium", "sub_name": s.get("sub_name") or f"Sub #{s['id']}", "issue": f"Missing mandatory flowdowns: {', '.join(missing)}"})
        audited_subs.append({
            "id": s["id"],
            "contract_id": s["contract_id"],
            "sub_name": s.get("sub_name") or f"Sub #{s['id']}",
            "sub_uei": uei,
            "uei_valid": uei_valid,
            "value": round(val, 2),
            "sb_type": s.get("sb_type") or "Other Than Small",
            "sb_categories": sorted(cats),
            "flowdowns_present": fd_list,
            "flowdowns_missing": missing,
            "compliant": sub_ok,
        })

    sb_goals = []
    goals_met = 0
    for cat, target_pct in SB_STATUTORY_GOALS_PCT.items():
        actual_val = round(sb_totals[cat], 2)
        actual_pct = round((actual_val / total_sub_value) * 100.0, 1) if total_sub_value > 0 else 0.0
        met = actual_pct >= target_pct
        if met:
            goals_met += 1
        sb_goals.append({
            "category": cat,
            "target_pct": target_pct,
            "actual_pct": actual_pct,
            "actual_value": actual_val,
            "met": met,
            "delta_pct": round(actual_pct - target_pct, 1),
        })

    active_n = len(audited_subs)
    flowdown_pct = round((compliant_count / active_n) * 100.0, 1) if active_n > 0 else 0.0
    sb_goal_pct = round((goals_met / len(SB_STATUTORY_GOALS_PCT)) * 100.0, 1)
    cpsr_score = round((flowdown_pct * 0.65) + (sb_goal_pct * 0.35), 1)

    return {
        "generated_at": now,
        "contract_id": contract_id,
        "active_subcontractors": active_n,
        "compliant_subcontractors": compliant_count,
        "total_subcontract_value": round(total_sub_value, 2),
        "flowdown_compliance_pct": flowdown_pct,
        "sb_goals_met": goals_met,
        "sb_goals_total": len(SB_STATUTORY_GOALS_PCT),
        "cpsr_readiness_score": cpsr_score,
        "cpsr_grade": _letter_grade(cpsr_score),
        "mandatory_flowdowns": list(MANDATORY_CYBER_FLOWDOWNS),
        "sb_goals": sb_goals,
        "findings": findings[:50],
        "subcontractors": audited_subs[:100],
    }


def render_subcontractor_audit_markdown(rep: dict) -> str:
    lines = [
        f"# Subcontractor Flowdown & FAR 52.219-9 Small-Business Audit — Grade {rep['cpsr_grade']} ({rep['cpsr_readiness_score']}%)",
        f"- Generated: {rep['generated_at']}",
        f"- Active Subcontractors: {rep['active_subcontractors']} ({rep['compliant_subcontractors']} fully compliant, ${rep['total_subcontract_value']:,.2f} total value)",
        "",
        "## FAR 52.219-9 Small-Business Subcontracting Goals",
    ]
    for g in rep["sb_goals"]:
        mark = "MET" if g["met"] else "SHORTFALL"
        lines.append(f"- [{mark}] **{g['category']}**: {g['actual_pct']}% vs {g['target_pct']}% target (${g['actual_value']:,.2f})")
    if rep["findings"]:
        lines.extend(["", "## CPSR Flowdown & UEI Findings"])
        for f in rep["findings"]:
            lines.append(f"- [{f['severity'].upper()}] **{f['sub_name']}**: {f['issue']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/subcontractor-audit")
def api_contracts_subcontractor_audit(request: Request):
    apiq.authenticate(request, "proposals:read")
    p = request.query_params
    cid_raw = str(p.get("contract_id") or "").strip()
    cid = int(cid_raw) if cid_raw.isdigit() else None
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_subcontractor_flowdown_audit(contract_id=cid)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_subcontractor_audit_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-subcontractor-cpsr-audit.md"'},
        )
    return JSONResponse(rep)


# ── v0.84: DCAA Provisional Indirect Rate, EIA-748 EVM Variance & FAR 52.232-22 CLIN Funding Auditor ──

def _safe_float(v, default: float = 0.0) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def build_evm_dcaa_audit(contract_id: int | None = None, wrap_ceiling: float = 2.8) -> dict:
    """Audit DCAA provisional indirect wrap rates, EIA-748 EVM CPI/SPI health, and FAR 52.232-22 CLIN funding."""
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    ceiling_cap = max(1.2, min(float(wrap_ceiling or 2.8), 5.0))

    rates = _safe_rows("SELECT id, name, pool, fringe_pct, overhead_pct, ga_pct FROM price_rates ORDER BY id ASC")
    if contract_id is not None:
        evm_rows = _safe_rows(
            "SELECT id, contract_id, period, bac, pv, ev, ac, note FROM k_evm WHERE contract_id=? ORDER BY period DESC",
            (int(contract_id),),
        )
        clin_rows = _safe_rows(
            "SELECT id, contract_id, clin, description, type, period, ceiling, funded FROM k_clins WHERE contract_id=? ORDER BY clin ASC",
            (int(contract_id),),
        )
    else:
        evm_rows = _safe_rows("SELECT id, contract_id, period, bac, pv, ev, ac, note FROM k_evm ORDER BY period DESC LIMIT 100")
        clin_rows = _safe_rows("SELECT id, contract_id, clin, description, type, period, ceiling, funded FROM k_clins ORDER BY contract_id ASC, clin ASC LIMIT 200")

    findings = []

    # 1. DCAA Indirect Rate & Wrap-Rate audit
    audited_rates = []
    rates_ok = 0
    for r in rates:
        fr = _safe_float(r.get("fringe_pct"))
        oh = _safe_float(r.get("overhead_pct"))
        ga = _safe_float(r.get("ga_pct"))
        # Normalize percentages entered as 30.0 vs 0.30
        fr_d = fr / 100.0 if fr > 1.0 else fr
        oh_d = oh / 100.0 if oh > 1.0 else oh
        ga_d = ga / 100.0 if ga > 1.0 else ga
        wrap = round((1.0 + fr_d) * (1.0 + oh_d) * (1.0 + ga_d), 4)
        ok = (wrap >= 1.0) and (wrap <= ceiling_cap)
        if ok:
            rates_ok += 1
        else:
            findings.append({
                "domain": "DCAA Indirect Rates",
                "severity": "high",
                "subject": r.get("name") or f"Rate #{r['id']}",
                "issue": f"Effective wrap multiplier {wrap}x exceeds threshold {ceiling_cap}x",
            })
        audited_rates.append({
            "id": r["id"],
            "name": r.get("name") or "",
            "pool": r.get("pool") or "onsite",
            "fringe_pct": round(fr_d * 100.0, 2),
            "overhead_pct": round(oh_d * 100.0, 2),
            "ga_pct": round(ga_d * 100.0, 2),
            "wrap_multiplier": wrap,
            "compliant": ok,
        })

    # 2. EIA-748 EVM CPI/SPI Variance audit
    audited_evm = []
    evm_healthy = 0
    for e in evm_rows:
        bac = _safe_float(e.get("bac"))
        pv = _safe_float(e.get("pv"))
        ev = _safe_float(e.get("ev"))
        ac = _safe_float(e.get("ac"))
        cpi = round(ev / ac, 3) if ac > 0 else 1.0
        spi = round(ev / pv, 3) if pv > 0 else 1.0
        cv = round(ev - ac, 2)
        sv = round(ev - pv, 2)
        eac = round(bac / cpi, 2) if (bac > 0 and cpi > 0) else round(bac, 2)
        vac = round(bac - eac, 2)
        status = "green" if (cpi >= 0.95 and spi >= 0.95) else ("yellow" if (cpi >= 0.90 and spi >= 0.90) else "red")
        if status != "red":
            evm_healthy += 1
        else:
            findings.append({
                "domain": "EIA-748 EVM",
                "severity": "high",
                "subject": f"Contract #{e['contract_id']} ({e.get('period')})",
                "issue": f"CPI={cpi} / SPI={spi} below 0.90 federal threshold (CV=${cv:,.2f}, SV=${sv:,.2f})",
            })
        audited_evm.append({
            "contract_id": e["contract_id"],
            "period": e.get("period") or "",
            "bac": round(bac, 2),
            "pv": round(pv, 2),
            "ev": round(ev, 2),
            "ac": round(ac, 2),
            "cpi": cpi,
            "spi": spi,
            "cv": cv,
            "sv": sv,
            "eac": eac,
            "vac": vac,
            "status": status,
        })

    # 3. FAR 52.232-22 Limitation of Funds (75% CLIN Funding Alert)
    audited_clins = []
    lof_alerts = 0
    total_ceiling = 0.0
    total_funded = 0.0
    for cl in clin_rows:
        ceil_v = _safe_float(cl.get("ceiling"))
        fund_v = _safe_float(cl.get("funded"))
        total_ceiling += ceil_v
        total_funded += fund_v
        funded_pct = round((fund_v / ceil_v) * 100.0, 1) if ceil_v > 0 else 0.0
        lof_alert = (ceil_v > 0) and (funded_pct >= 75.0)
        if lof_alert:
            lof_alerts += 1
            findings.append({
                "domain": "FAR 52.232-22 Limitation of Funds",
                "severity": "medium" if funded_pct < 90.0 else "high",
                "subject": f"Contract #{cl['contract_id']} CLIN {cl.get('clin')}",
                "issue": f"CLIN funded at {funded_pct}% of ceiling (${fund_v:,.2f} / ${ceil_v:,.2f}) — review 75% CO notification",
            })
        audited_clins.append({
            "contract_id": cl["contract_id"],
            "clin": cl.get("clin") or "",
            "description": cl.get("description") or "",
            "type": cl.get("type") or "",
            "period": cl.get("period") or "Base",
            "ceiling": round(ceil_v, 2),
            "funded": round(fund_v, 2),
            "funded_pct": funded_pct,
            "far_52_232_22_alert": lof_alert,
        })

    # Composite DCAA / EVM Audit Score (0-100)
    rate_score = round((rates_ok / len(audited_rates)) * 100.0, 1) if audited_rates else 50.0
    evm_score = round((evm_healthy / len(audited_evm)) * 100.0, 1) if audited_evm else 50.0
    clin_score = round(((len(audited_clins) - lof_alerts) / len(audited_clins)) * 100.0, 1) if audited_clins else 50.0
    overall = round((rate_score * 0.35) + (evm_score * 0.40) + (clin_score * 0.25), 1)

    return {
        "generated_at": now,
        "contract_id": contract_id,
        "wrap_ceiling": ceiling_cap,
        "dcaa_evm_score": overall,
        "dcaa_evm_grade": _letter_grade(overall),
        "summary": {
            "rate_pools_audited": len(audited_rates),
            "rate_pools_compliant": rates_ok,
            "evm_snapshots_audited": len(audited_evm),
            "evm_healthy": evm_healthy,
            "clins_audited": len(audited_clins),
            "far_52_232_22_alerts": lof_alerts,
            "total_clin_ceiling": round(total_ceiling, 2),
            "total_clin_funded": round(total_funded, 2),
        },
        "findings": findings[:50],
        "indirect_rates": audited_rates[:50],
        "evm_snapshots": audited_evm[:50],
        "clins": audited_clins[:100],
    }


def render_evm_dcaa_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# DCAA Indirect Rate, EIA-748 EVM & CLIN Funding Audit — Grade {rep['dcaa_evm_grade']} ({rep['dcaa_evm_score']}%)",
        f"- Generated: {rep['generated_at']}",
        f"- Indirect Rate Pools: {s['rate_pools_compliant']}/{s['rate_pools_audited']} within {rep['wrap_ceiling']}x wrap ceiling",
        f"- EIA-748 EVM Snapshots: {s['evm_healthy']}/{s['evm_snapshots_audited']} healthy (CPI/SPI >= 0.90)",
        f"- CLIN Funding (FAR 52.232-22): ${s['total_clin_funded']:,.2f} funded / ${s['total_clin_ceiling']:,.2f} ceiling ({s['far_52_232_22_alerts']} >=75% alerts)",
    ]
    if rep["findings"]:
        lines.extend(["", "## Audit Findings"])
        for f in rep["findings"]:
            lines.append(f"- [{f['severity'].upper()}] **{f['domain']}** ({f['subject']}): {f['issue']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/evm-dcaa-audit")
def api_contracts_evm_dcaa_audit(request: Request):
    apiq.authenticate(request, "proposals:read")
    p = request.query_params
    cid_raw = str(p.get("contract_id") or "").strip()
    cid = int(cid_raw) if cid_raw.isdigit() else None
    try:
        wrap_cap = float(p.get("wrap_ceiling") or 2.8)
    except ValueError:
        wrap_cap = 2.8
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_evm_dcaa_audit(contract_id=cid, wrap_ceiling=wrap_cap)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_evm_dcaa_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-dcaa-evm-audit.md"'},
        )
    return JSONResponse(rep)


# ── v0.85: FAR 15.305 Past Performance / CPARS Proposal Narrative Pack & Vendor Ticket Diagnostics ──

_CPARS_WEIGHTS = {
    "exceptional": 5.0,
    "very good": 4.0,
    "satisfactory": 3.0,
    "marginal": 2.0,
    "unsatisfactory": 1.0,
}

_VENDOR_SLA_HOURS = {
    "sev1": 4, "critical": 4, "p1": 4, "1": 4,
    "sev2": 12, "high": 12, "p2": 12, "2": 12,
    "sev3": 48, "medium": 48, "p3": 48, "3": 48,
    "sev4": 120, "low": 120, "p4": 120, "4": 120,
}


def _cpars_num(rating: str | None) -> float:
    return _CPARS_WEIGHTS.get((rating or "").strip().lower(), 3.0)


def build_cpars_past_perf_narratives(naics: str = "", min_value: float = 0.0, limit: int = 20) -> dict:
    """Generate FAR 15.305 Past Performance & CPARS Volume narratives + open CPARS rebuttal alerts."""
    now = dt.datetime.now(dt.timezone.utc)
    today = now.date()
    rows = _safe_rows(
        "SELECT id, contract_number, title, customer_agency, role, naics, contract_type, total_value, "
        "pop_start, pop_end, cpars_quality, cpars_schedule, cpars_cost, cpars_management, capabilities, summary, cor_name "
        "FROM k_past_perf ORDER BY total_value DESC"
    )
    open_cpars = _safe_rows(
        "SELECT id, contract_id, period, due, interim_or_final, rebuttal_deadline, status FROM k_cpars "
        "WHERE LOWER(COALESCE(status,'Open')) NOT IN ('closed','finalized','complete') ORDER BY due ASC"
    )

    naics_f = (naics or "").strip()[:12]
    narratives = []
    for r in rows:
        val = _safe_float(r.get("total_value"))
        if val < float(min_value or 0.0):
            continue
        if naics_f and naics_f not in str(r.get("naics") or ""):
            continue
        q_s = _cpars_num(r.get("cpars_quality"))
        sc_s = _cpars_num(r.get("cpars_schedule"))
        co_s = _cpars_num(r.get("cpars_cost"))
        mg_s = _cpars_num(r.get("cpars_management"))
        avg_cpars = round((q_s + sc_s + co_s + mg_s) / 4.0, 2)
        pop_end_d = _parse_iso_date(r.get("pop_end"))
        recent = True if (not pop_end_d or (today - pop_end_d).days <= 1095) else False
        relevance = "Very Relevant" if (recent and avg_cpars >= 4.0 and val >= 1000000.0) else ("Relevant" if recent else "Historical (>3 yrs)")
        narrative = (
            f"{r.get('role') or 'Prime'} on {r.get('contract_number')} ({r.get('title')}) for {r.get('customer_agency') or 'Federal Customer'} "
            f"[NAICS {r.get('naics') or '541512'}, {r.get('contract_type') or 'FFP'}, ${val:,.0f}, PoP {r.get('pop_start') or 'N/A'} to {r.get('pop_end') or 'Present'}]. "
            f"CPARS: Quality={r.get('cpars_quality')}, Schedule={r.get('cpars_schedule')}, Cost={r.get('cpars_cost')}, Management={r.get('cpars_management')} (avg {avg_cpars}/5.0). "
            f"{(r.get('summary') or '').strip()}"
        ).strip()
        narratives.append({
            "id": r["id"],
            "contract_number": r.get("contract_number") or "",
            "title": r.get("title") or "",
            "customer_agency": r.get("customer_agency") or "",
            "role": r.get("role") or "Prime",
            "naics": r.get("naics") or "",
            "contract_type": r.get("contract_type") or "",
            "total_value": round(val, 2),
            "pop_start": r.get("pop_start") or "",
            "pop_end": r.get("pop_end") or "",
            "recent_3yr": recent,
            "avg_cpars_score": avg_cpars,
            "far_15_305_relevance": relevance,
            "cor_name": r.get("cor_name") or "",
            "narrative": narrative,
        })

    narratives.sort(key=lambda x: (x["recent_3yr"], x["avg_cpars_score"], x["total_value"]), reverse=True)
    lim = max(1, min(int(limit or 20), 100))
    rebuttal_alerts = []
    for cp in open_cpars:
        rb = _parse_iso_date(cp.get("rebuttal_deadline") or cp.get("due"))
        d_left = (rb - today).days if rb else 999
        if d_left <= 30:
            rebuttal_alerts.append({
                "cpars_id": cp["id"],
                "contract_id": cp["contract_id"],
                "period": cp.get("period") or "",
                "rebuttal_deadline": cp.get("rebuttal_deadline") or cp.get("due") or "",
                "days_left": d_left,
                "status": cp.get("status") or "Open",
            })

    avg_portfolio = round(sum(x["avg_cpars_score"] for x in narratives) / len(narratives), 2) if narratives else 0.0
    return {
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "filter_naics": naics_f,
        "count": len(narratives[:lim]),
        "total_matching": len(narratives),
        "portfolio_avg_cpars": avg_portfolio,
        "open_cpars_rebuttal_alerts": rebuttal_alerts,
        "narratives": narratives[:lim],
    }


def render_cpars_narratives_markdown(rep: dict) -> str:
    lines = [
        f"# FAR 15.305 Past Performance & CPARS Volume Pack (Avg {rep['portfolio_avg_cpars']}/5.0)",
        f"- Generated: {rep['generated_at']} | Matching References: {rep['total_matching']}",
        "",
    ]
    for n in rep["narratives"]:
        lines.append(f"## {n['contract_number']} — {n['title']} ({n['far_15_305_relevance']})")
        lines.append(n["narrative"])
        lines.append("")
    if rep["open_cpars_rebuttal_alerts"]:
        lines.append("## Open CPARS Rebuttal / Due Alerts (<=30d)")
        for a in rep["open_cpars_rebuttal_alerts"]:
            lines.append(f"- Contract #{a['contract_id']} ({a['period']}): deadline {a['rebuttal_deadline']} ({a['days_left']}d left)")
    return "\n".join(lines) + "\n"


def _parse_iso_dt(s: str | None) -> dt.datetime | None:
    if not s:
        return None
    raw = str(s).strip().replace("T", " ").replace("Z", "")[:19]
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return dt.datetime.strptime(raw[:len(fmt) + 2 if "%Y" in fmt else len(fmt)], fmt).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    return None


def build_vendor_ticket_diagnostics(vendor_name: str = "") -> dict:
    """Correlate vendor_cases, vendors, entitlements, and tickets for SLA breaches & RMA diagnostics."""
    now = dt.datetime.now(dt.timezone.utc)
    today = now.date()
    vendors = {int(v["id"]): v for v in _safe_rows("SELECT id, name, portal_url, phone, email FROM vendors")}
    ents_by_asset = {}
    for e in _safe_rows("SELECT id, vendor_id, asset_id, serial, level, expires FROM entitlements"):
        if e.get("asset_id") is not None:
            ents_by_asset.setdefault(int(e["asset_id"]), []).append(e)
    cases = _safe_rows(
        "SELECT id, vendor_id, ticket_id, asset_id, case_no, rma_no, contact, severity, status, summary, created, updated "
        "FROM vendor_cases ORDER BY id DESC LIMIT 200"
    )

    vf = (vendor_name or "").strip().lower()
    open_cases = []
    sla_breaches = []
    entitlement_gaps = []
    by_vendor: dict[str, dict] = {}
    rma_active = 0

    for vc in cases:
        vinfo = vendors.get(int(vc["vendor_id"])) if vc.get("vendor_id") is not None else None
        vname = (vinfo or {}).get("name") or f"Vendor #{vc.get('vendor_id') or 0}"
        if vf and vf not in vname.lower():
            continue
        st = str(vc.get("status") or "Open")
        is_closed = st.lower() in ("closed", "resolved", "cancelled", "complete")
        sev = str(vc.get("severity") or "Medium").strip()
        sla_h = _VENDOR_SLA_HOURS.get(sev.lower(), 48)
        cr_dt = _parse_iso_dt(vc.get("created") or vc.get("updated"))
        age_h = round(max(0.0, (now - cr_dt).total_seconds() / 3600.0), 1) if cr_dt else 0.0
        breached = (not is_closed) and (age_h > sla_h)

        # Entitlement check on affected asset
        ent_status = "unknown"
        if vc.get("asset_id") is not None:
            a_ents = ents_by_asset.get(int(vc["asset_id"]), [])
            if not a_ents:
                ent_status = "missing"
            else:
                valid = False
                for e in a_ents:
                    ex = _parse_iso_date(e.get("expires"))
                    if not ex or ex >= today:
                        valid = True
                        break
                ent_status = "active" if valid else "expired"

        st_bucket = by_vendor.setdefault(vname, {"vendor": vname, "total_cases": 0, "open_cases": 0, "sla_breaches": 0, "rmas": 0})
        st_bucket["total_cases"] += 1
        if vc.get("rma_no"):
            st_bucket["rmas"] += 1
            if not is_closed:
                rma_active += 1
        if not is_closed:
            st_bucket["open_cases"] += 1
            item = {
                "case_id": vc["id"],
                "case_no": vc.get("case_no") or "",
                "rma_no": vc.get("rma_no") or "",
                "vendor": vname,
                "ticket_id": vc.get("ticket_id"),
                "asset_id": vc.get("asset_id"),
                "severity": sev,
                "status": st,
                "age_hours": age_h,
                "sla_target_hours": sla_h,
                "sla_breached": breached,
                "entitlement_status": ent_status,
                "summary": (vc.get("summary") or "")[:200],
            }
            open_cases.append(item)
            if breached:
                st_bucket["sla_breaches"] += 1
                sla_breaches.append(item)
            if ent_status in ("expired", "missing"):
                entitlement_gaps.append(item)

    open_cases.sort(key=lambda x: (x["sla_breached"], x["age_hours"]), reverse=True)
    health_score = round(((len(open_cases) - len(sla_breaches)) / len(open_cases)) * 100.0, 1) if open_cases else 100.0

    return {
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "vendor_filter": vendor_name,
        "sla_health_score": health_score,
        "sla_health_grade": _letter_grade(health_score),
        "summary": {
            "open_cases": len(open_cases),
            "sla_breaches": len(sla_breaches),
            "active_rmas": rma_active,
            "entitlement_gaps": len(entitlement_gaps),
            "vendors_tracked": len(by_vendor),
        },
        "vendor_scorecard": sorted(by_vendor.values(), key=lambda x: (x["sla_breaches"], x["open_cases"]), reverse=True),
        "sla_breaches": sla_breaches[:50],
        "entitlement_gaps": entitlement_gaps[:50],
        "open_cases": open_cases[:100],
    }


def render_vendor_diag_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Vendor Ticket Diagnostics & SLA Escalation Matrix — Grade {rep['sla_health_grade']} ({rep['sla_health_score']}%)",
        f"- Generated: {rep['generated_at']}",
        f"- Open Cases: {s['open_cases']} | SLA Breaches: {s['sla_breaches']} | Active RMAs: {s['active_rmas']} | Entitlement Gaps: {s['entitlement_gaps']}",
        "",
        "## Vendor Scorecard",
    ]
    for v in rep["vendor_scorecard"]:
        lines.append(f"- **{v['vendor']}**: {v['open_cases']} open / {v['total_cases']} total, {v['sla_breaches']} SLA breaches, {v['rmas']} RMAs")
    if rep["sla_breaches"]:
        lines.extend(["", "## Escalation Queue (SLA Breached)"])
        for b in rep["sla_breaches"]:
            lines.append(f"- `{b['case_no'] or b['case_id']}` ({b['vendor']}, {b['severity']}): {b['age_hours']}h vs {b['sla_target_hours']}h SLA — {b['summary']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/cpars-narratives")
def api_contracts_cpars_narratives(request: Request):
    apiq.authenticate(request, "proposals:read")
    p = request.query_params
    naics = str(p.get("naics") or "").strip()[:12]
    try:
        min_val = float(p.get("min_value") or 0.0)
    except ValueError:
        min_val = 0.0
    try:
        limit = int(p.get("limit") or 20)
    except ValueError:
        limit = 20
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_cpars_past_perf_narratives(naics=naics, min_value=min_val, limit=limit)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_cpars_narratives_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-cpars-past-performance.md"'},
        )
    return JSONResponse(rep)


@router.get("/api/v1/ops/vendor-ticket-diagnostics")
def api_ops_vendor_ticket_diagnostics(request: Request):
    apiq.authenticate(request, "tickets:read")
    p = request.query_params
    vname = str(p.get("vendor") or "").strip()[:80]
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_vendor_ticket_diagnostics(vendor_name=vname)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_vendor_diag_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-vendor-ticket-diagnostics.md"'},
        )
    return JSONResponse(rep)


# ── v0.87: Teaming Agreement, FAR 52.219-14 Workshare & FAR 9.5 OCI Compliance Auditor ──

def build_teaming_oci_audit(opp_id: int | None = None) -> dict:
    """Audit teaming agreements for FAR 52.219-14 workshare limits, SAM UEI/exclusion currency, and expiry/OCI risk."""
    now = dt.datetime.now(dt.timezone.utc)
    today = now.date()
    if opp_id is not None:
        rows = _safe_rows(
            "SELECT id, partner_uei, partner_name, opp_id, kind, role, workshare_pct, sb_category, exclusivity, "
            "signed_date, expires, doc_ref, doc_sha256, status, exclusion_checked_ts FROM teaming WHERE opp_id=? ORDER BY id ASC",
            (int(opp_id),),
        )
    else:
        rows = _safe_rows(
            "SELECT id, partner_uei, partner_name, opp_id, kind, role, workshare_pct, sb_category, exclusivity, "
            "signed_date, expires, doc_ref, doc_sha256, status, exclusion_checked_ts FROM teaming ORDER BY opp_id ASC, id ASC LIMIT 200"
        )

    findings = []
    audited = []
    compliant_n = 0
    sub_workshare_by_opp: dict[int, float] = {}
    excl_by_partner: dict[str, set[int]] = {}

    for r in rows:
        st = str(r.get("status") or "Active").strip()
        if st.lower() in ("expired", "terminated", "inactive", "cancelled"):
            continue
        pname = r.get("partner_name") or f"Partner #{r['id']}"
        uei = str(r.get("partner_uei") or "").strip()
        uei_ok = len(uei) == 12 and uei.isalnum()
        ws = _safe_float(r.get("workshare_pct"))
        oid = int(r["opp_id"]) if r.get("opp_id") is not None else 0
        role = str(r.get("role") or "Sub").strip()
        if role.lower() != "prime":
            sub_workshare_by_opp[oid] = round(sub_workshare_by_opp.get(oid, 0.0) + ws, 2)

        excl = str(r.get("exclusivity") or "Non-exclusive").strip()
        if excl.lower().startswith("exclusive") and oid:
            excl_by_partner.setdefault(pname.lower(), set()).add(oid)

        ex_chk = _parse_iso_date(r.get("exclusion_checked_ts"))
        excl_ok = bool(ex_chk and (today - ex_chk).days <= 90)
        signed_ok = bool(str(r.get("signed_date") or "").strip())
        exp_d = _parse_iso_date(r.get("expires"))
        days_to_exp = (exp_d - today).days if exp_d else None
        expiring_soon = (days_to_exp is not None) and (days_to_exp <= 60)

        row_issues = []
        if not uei_ok:
            row_issues.append("Missing or invalid 12-char SAM.gov UEI")
        if not excl_ok:
            row_issues.append("SAM.gov exclusion check missing or stale (>90d)")
        if not signed_ok:
            row_issues.append("Teaming agreement unsigned (missing signed_date)")
        if expiring_soon:
            row_issues.append(f"Teaming agreement expires in {days_to_exp}d ({r.get('expires')})")

        ok = len(row_issues) == 0
        if ok:
            compliant_n += 1
        else:
            for iss in row_issues:
                findings.append({
                    "domain": "Teaming Hygiene",
                    "severity": "high" if ("UEI" in iss or "exclusion" in iss) else "medium",
                    "subject": pname,
                    "opp_id": oid or None,
                    "issue": iss,
                })

        audited.append({
            "id": r["id"],
            "opp_id": oid or None,
            "partner_name": pname,
            "partner_uei": uei,
            "uei_valid": uei_ok,
            "role": role,
            "workshare_pct": round(ws, 2),
            "sb_category": r.get("sb_category") or "",
            "exclusivity": excl,
            "signed_date": r.get("signed_date") or "",
            "expires": r.get("expires") or "",
            "days_to_expiry": days_to_exp,
            "exclusion_check_current": excl_ok,
            "compliant": ok,
        })

    # FAR 52.219-14 Limitations on Subcontracting (50% cap)
    workshare_alerts = []
    for oid, total_sub_ws in sub_workshare_by_opp.items():
        if total_sub_ws > 50.0:
            alert = {
                "opp_id": oid or None,
                "total_sub_workshare_pct": total_sub_ws,
                "far_52_219_14_limit_pct": 50.0,
            }
            workshare_alerts.append(alert)
            findings.append({
                "domain": "FAR 52.219-14 Workshare",
                "severity": "high",
                "subject": f"Opportunity #{oid}" if oid else "Unassigned Opportunity",
                "opp_id": oid or None,
                "issue": f"Subcontractor workshare totals {total_sub_ws}% (>50% FAR 52.219-14 limit)",
            })

    # FAR 9.5 Exclusive-Teaming Overlap / OCI check
    oci_alerts = []
    for pname_l, oids in excl_by_partner.items():
        if len(oids) > 1:
            oci_alerts.append({"partner": pname_l, "opp_ids": sorted(oids)})
            findings.append({
                "domain": "FAR 9.5 OCI / Exclusivity",
                "severity": "medium",
                "subject": pname_l,
                "opp_id": None,
                "issue": f"Exclusive teaming partner spans {len(oids)} opportunities ({sorted(oids)}) — verify FAR 9.5 OCI mitigation",
            })

    active_n = len(audited)
    base_pct = (compliant_n / active_n) * 100.0 if active_n > 0 else 100.0
    penalty = min(40.0, (len(workshare_alerts) * 15.0) + (len(oci_alerts) * 10.0))
    score = round(max(0.0, base_pct - penalty), 1)

    return {
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "opp_id": opp_id,
        "teaming_score": score,
        "teaming_grade": _letter_grade(score),
        "summary": {
            "active_agreements": active_n,
            "compliant_agreements": compliant_n,
            "workshare_alerts": len(workshare_alerts),
            "oci_exclusivity_alerts": len(oci_alerts),
            "findings_count": len(findings),
        },
        "workshare_alerts": workshare_alerts,
        "oci_alerts": oci_alerts,
        "findings": findings[:50],
        "agreements": audited[:100],
    }


def render_teaming_oci_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Teaming Agreement, FAR 52.219-14 Workshare & FAR 9.5 OCI Audit — Grade {rep['teaming_grade']} ({rep['teaming_score']}%)",
        f"- Generated: {rep['generated_at']}",
        f"- Active Agreements: {s['compliant_agreements']}/{s['active_agreements']} compliant | Workshare Alerts: {s['workshare_alerts']} | OCI Alerts: {s['oci_exclusivity_alerts']}",
    ]
    if rep["findings"]:
        lines.extend(["", "## Compliance & OCI Findings"])
        for f in rep["findings"]:
            lines.append(f"- [{f['severity'].upper()}] **{f['domain']}** ({f['subject']}): {f['issue']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/teaming-oci-audit")
def api_contracts_teaming_oci_audit(request: Request):
    apiq.authenticate(request, "proposals:read")
    p = request.query_params
    oid_raw = str(p.get("opp_id") or "").strip()
    oid = int(oid_raw) if oid_raw.isdigit() else None
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_teaming_oci_audit(opp_id=oid)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_teaming_oci_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-teaming-oci-audit.md"'},
        )
    return JSONResponse(rep)


# --- v0.79 Live eCFR Title 48 (FAR/DFARS) & Title 32 (CMMC/DoD) Regulatory Tracker ---
ECFR_HOST = "www.ecfr.gov"
ECFR_MAX_BYTES = 6 * 1024 * 1024  # 6 MiB streaming cap (Title 48 ~3.9 MiB, Title 32 ~1.2 MiB)
ECFR_TRACKED_TITLES = (48, 32)
ECFR_KEY_PARTS = {
    (48, "1"): ("FAR", "Federal Acquisition Regulations System"),
    (48, "15"): ("FAR", "Contracting by Negotiation (Source Selection & Debriefing)"),
    (48, "31"): ("FAR", "Contract Cost Principles & Procedures (DCAA / CAS)"),
    (48, "32"): ("FAR", "Contract Financing & Prompt Payment Act"),
    (48, "42"): ("FAR", "Contract Administration & Audit Services (CPARS / EVM)"),
    (48, "52"): ("FAR", "Solicitation Provisions & Contract Clauses"),
    (48, "204"): ("DFARS", "Administrative & Information Matters (Cyber / Safeguarding)"),
    (48, "215"): ("DFARS", "Contracting by Negotiation (DoD Cost/Pricing)"),
    (48, "252"): ("DFARS", "DoD Solicitation Provisions & Contract Clauses"),
    (32, "117"): ("NISPOM (32 CFR 117)", "National Industrial Security Program Operating Manual"),
    (32, "170"): ("CMMC (32 CFR 170)", "Cybersecurity Maturity Model Certification Program"),
    (32, "236"): ("DIB CS (32 CFR 236)", "DoD Defense Industrial Base Cybersecurity Activities"),
    (32, "2002"): ("CUI (32 CFR 2002)", "Controlled Unclassified Information"),
}


def _ecfr_https_get_json(path: str, timeout: int = 20) -> dict:
    """Strict allow-listed HTTPS GET to www.ecfr.gov (no redirects, 6 MiB streaming cap)."""
    if not path.startswith("/api/versioner/v1/"):
        raise ValueError("Invalid eCFR versioner API path")
    ctx = ssl.create_default_context()
    hc = http.client.HTTPSConnection(ECFR_HOST, 443, timeout=timeout, context=ctx)
    try:
        hc.request(
            "GET",
            path,
            headers={
                "Host": ECFR_HOST,
                "User-Agent": "MMIT-eCFR-Client/0.79",
                "Accept": "application/json",
            },
        )
        resp = hc.getresponse()
        if resp.status != 200:
            raise OSError(f"eCFR HTTP {resp.status} for {path}")
        chunks = []
        total = 0
        while True:
            buf = resp.read(65536)
            if not buf:
                break
            total += len(buf)
            if total > ECFR_MAX_BYTES:
                raise OSError(f"eCFR response exceeded {ECFR_MAX_BYTES} byte cap")
            chunks.append(buf)
        return json.loads(b"".join(chunks).decode("utf-8"))
    finally:
        hc.close()


def _classify_ecfr_part(title_num: int, chapter_id: str, part_id: str) -> tuple[str, int]:
    """Return (regulatory_family, is_key_govcon) for a CFR part."""
    key = (int(title_num), str(part_id).strip())
    if key in ECFR_KEY_PARTS:
        return ECFR_KEY_PARTS[key][0], 1
    if int(title_num) == 48:
        cid = str(chapter_id).strip()
        if cid == "1":
            return "FAR", 0
        if cid == "2":
            return "DFARS", 0
        return "Agency FAR Supp", 0
    if int(title_num) == 32:
        return "DoD / National Defense", 0
    return f"Title {title_num}", 0


def parse_ecfr_structure(title_num: int, structure: dict) -> tuple[int, list[dict]]:
    """Walk eCFR versioner structure JSON and return (chapter_count, part_rows)."""
    chapters = structure.get("children") or []
    parts: list[dict] = []

    def _count_sections(node: dict) -> int:
        cnt = 1 if node.get("type") == "section" else 0
        for child in node.get("children") or []:
            cnt += _count_sections(child)
        return cnt

    def _walk(node: dict, ch_id: str, ch_label: str) -> None:
        ntype = node.get("type")
        if ntype == "chapter":
            ch_id = str(node.get("identifier") or "")[:32]
            ch_label = str(node.get("label_description") or node.get("label") or "")[:200]
        if ntype == "part":
            pid = str(node.get("identifier") or "").strip()[:32]
            plab = str(node.get("label_description") or node.get("label") or "").strip()[:260]
            if pid and "[Reserved]" not in plab:
                fam, is_key = _classify_ecfr_part(title_num, ch_id, pid)
                parts.append({
                    "title_num": int(title_num),
                    "chapter_id": ch_id,
                    "chapter_label": ch_label,
                    "part_id": pid,
                    "part_label": plab,
                    "section_count": _count_sections(node),
                    "regulatory_family": fam,
                    "is_key_govcon": is_key,
                })
            return
        for child in node.get("children") or []:
            _walk(child, ch_id, ch_label)

    for ch in chapters:
        _walk(ch, "", "")
    return len(chapters), parts


def sync_ecfr_titles(titles: tuple[int, ...] = ECFR_TRACKED_TITLES) -> dict:
    """Live-sync Title 48 (FAR/DFARS) and Title 32 (CMMC/DoD) metadata + structure from www.ecfr.gov."""
    meta = _ecfr_https_get_json("/api/versioner/v1/titles.json")
    by_num = {int(t["number"]): t for t in (meta.get("titles") or []) if t.get("number") is not None}
    ts = now()
    synced_titles = []
    total_parts = 0
    for tnum in titles:
        tinfo = by_num.get(int(tnum))
        if not tinfo:
            continue
        as_of = str(tinfo.get("up_to_date_as_of") or tinfo.get("latest_issue_date") or "")[:10]
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", as_of):
            continue
        struct = _ecfr_https_get_json(f"/api/versioner/v1/structure/{as_of}/title-{int(tnum)}.json")
        ch_cnt, parts = parse_ecfr_structure(int(tnum), struct)
        with conn() as c:
            c.execute(
                """INSERT INTO k_ecfr_titles
                   (title_num, name, latest_amended_on, latest_issue_date, up_to_date_as_of,
                    chapter_count, part_count, fetched_ts, source)
                   VALUES (?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(title_num) DO UPDATE SET
                    name=excluded.name,
                    latest_amended_on=excluded.latest_amended_on,
                    latest_issue_date=excluded.latest_issue_date,
                    up_to_date_as_of=excluded.up_to_date_as_of,
                    chapter_count=excluded.chapter_count,
                    part_count=excluded.part_count,
                    fetched_ts=excluded.fetched_ts,
                    source=excluded.source""",
                (
                    int(tnum),
                    str(tinfo.get("name") or f"Title {tnum}")[:200],
                    str(tinfo.get("latest_amended_on") or "")[:10],
                    str(tinfo.get("latest_issue_date") or "")[:10],
                    as_of,
                    ch_cnt,
                    len(parts),
                    ts,
                    ECFR_HOST,
                ),
            )
            c.execute("DELETE FROM k_ecfr_parts WHERE title_num=?", (int(tnum),))
            for pr in parts:
                c.execute(
                    """INSERT OR REPLACE INTO k_ecfr_parts
                       (title_num, chapter_id, chapter_label, part_id, part_label,
                        section_count, regulatory_family, is_key_govcon, fetched_ts)
                       VALUES (?,?,?,?,?,?,?,?,?)""",
                    (
                        pr["title_num"],
                        pr["chapter_id"],
                        pr["chapter_label"],
                        pr["part_id"],
                        pr["part_label"],
                        pr["section_count"],
                        pr["regulatory_family"],
                        pr["is_key_govcon"],
                        ts,
                    ),
                )
        total_parts += len(parts)
        synced_titles.append({
            "title_num": int(tnum),
            "name": tinfo.get("name"),
            "latest_amended_on": tinfo.get("latest_amended_on"),
            "up_to_date_as_of": as_of,
            "chapter_count": ch_cnt,
            "part_count": len(parts),
        })
    return {"synced_titles": synced_titles, "total_parts": total_parts, "fetched_ts": ts, "source": ECFR_HOST}


def _ecfr_clause_counts() -> dict[str, int]:
    """Count local k_clauses entries mapped by leading CFR part prefix (e.g. '52', '252')."""
    counts: dict[str, int] = {}
    for row in q("SELECT number FROM k_clauses"):
        m = re.match(r"^(\d+)\.", str(row.get("number") or "").strip())
        if m:
            p = m.group(1)
            counts[p] = counts.get(p, 0) + 1
    return counts


def ecfr_snapshot(title: int | None = None, family: str = "", query: str = "", key_only: bool = False, limit: int = 200) -> dict:
    """Return cached eCFR Title 48 / Title 32 metadata, summary, key parts, and filtered parts."""
    titles = [dict(r) for r in q("SELECT * FROM k_ecfr_titles ORDER BY title_num DESC")]
    sql = "SELECT * FROM k_ecfr_parts WHERE 1=1"
    args: list = []
    if title in (32, 48):
        sql += " AND title_num=?"
        args.append(int(title))
    if family:
        fl = family.strip().lower()
        if fl in ("far", "dfars"):
            sql += " AND lower(regulatory_family) = ?"
            args.append(fl)
        else:
            sql += " AND lower(regulatory_family) LIKE ?"
            args.append(f"%{fl}%")
    if query:
        like = f"%{query.strip().lower()}%"
        sql += " AND (lower(part_id) LIKE ? OR lower(part_label) LIKE ? OR lower(chapter_label) LIKE ?)"
        args.extend([like, like, like])
    if key_only:
        sql += " AND is_key_govcon=1"
    sql += " ORDER BY is_key_govcon DESC, title_num DESC, CAST(part_id AS INTEGER), part_id LIMIT ?"
    args.append(max(1, min(int(limit), 500)))
    clause_map = _ecfr_clause_counts()
    parts = []
    for r in q(sql, tuple(args)):
        d = dict(r)
        d["local_clause_count"] = clause_map.get(str(d["part_id"]), 0)
        d["ecfr_url"] = f"https://www.ecfr.gov/current/title-{d['title_num']}/part-{d['part_id']}"
        parts.append(d)
    key_parts = [dict(r, local_clause_count=clause_map.get(str(r["part_id"]), 0))
                 for r in q("SELECT * FROM k_ecfr_parts WHERE is_key_govcon=1 ORDER BY title_num DESC, CAST(part_id AS INTEGER)")]
    total_indexed = (q("SELECT COUNT(*) c FROM k_ecfr_parts", one=True) or {}).get("c", 0)
    total_clauses = (q("SELECT COUNT(*) c FROM k_clauses", one=True) or {}).get("c", 0)
    return {
        "titles": titles,
        "summary": {
            "titles_tracked": len(titles),
            "parts_indexed": total_indexed,
            "key_parts_count": len(key_parts),
            "local_clauses_count": total_clauses,
        },
        "key_parts": key_parts,
        "parts": parts,
        "source": ECFR_HOST,
        "cached": bool(titles),
    }


@router.get("/contracts/ecfr", response_class=HTMLResponse)
def contracts_ecfr_page(
    request: Request,
    title: str = "",
    family: str = "",
    q_text: str = "",
    key_only: str = "",
    msg: str = "",
    u=Depends(user),
):
    _gate(u)
    t_num = int(title) if title in ("32", "48") else None
    snap = ecfr_snapshot(
        title=t_num,
        family=family,
        query=q_text,
        key_only=(key_only == "1"),
        limit=200,
    )
    return render(
        request,
        "kcontracts_ecfr.html",
        u=u,
        msg=msg,
        title_filter=title,
        family_filter=family,
        q_filter=q_text,
        key_only=(key_only == "1"),
        snap=snap,
        can_sync=can_write(u),
        tabs=[(h, l, h == "/contracts/ecfr") for h, l in TOP],
    )


@router.post("/contracts/ecfr/sync")
def contracts_ecfr_sync(u=Depends(user)):
    _gate(u)
    if not can_write(u):
        raise HTTPException(403, f"Needs the {R.label('Contracts')} role")
    try:
        res = sync_ecfr_titles()
    except (OSError, ValueError) as exc:
        return go("/contracts/ecfr", f"eCFR sync failed: {str(exc)[:140]}")
    audit(u, f"ecfr_sync titles={len(res['synced_titles'])} parts={res['total_parts']}")
    return go("/contracts/ecfr", f"Synced {len(res['synced_titles'])} eCFR titles ({res['total_parts']} parts)")


@router.get("/contracts/ecfr/export.csv")
def contracts_ecfr_export_csv(
    title: str = "",
    family: str = "",
    q_text: str = "",
    key_only: str = "",
    u=Depends(user),
):
    _gate(u)
    import csv, io
    from fastapi.responses import Response
    from .. import csvsafe
    t_num = int(title) if title in ("32", "48") else None
    snap = ecfr_snapshot(title=t_num, family=family, query=q_text, key_only=(key_only == "1"), limit=500)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([csvsafe.safe_cell(x) for x in (
        "CFR Title", "Chapter", "Part", "Regulatory Family", "Part Title",
        "Sections", "Key GovCon/Cyber", "Local Clause Library Matches", "eCFR URL", "Fetched",
    )])
    for r in snap["parts"]:
        w.writerow([csvsafe.safe_cell(x) for x in (
            f"Title {r['title_num']}",
            f"Ch {r['chapter_id']} - {r['chapter_label']}",
            f"Part {r['part_id']}",
            r["regulatory_family"],
            r["part_label"],
            r["section_count"],
            "Yes" if r["is_key_govcon"] else "No",
            r["local_clause_count"],
            r["ecfr_url"],
            r["fetched_ts"],
        )])
    return Response(
        buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-ecfr-far-cmmc.csv"'},
    )


@router.get("/api/v1/contracts/ecfr")
def api_contracts_ecfr(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    p = request.query_params
    t_str = str(p.get("title") or "").strip()
    t_num = int(t_str) if t_str in ("32", "48") else None
    family = str(p.get("family") or "").strip()[:60]
    query = str(p.get("q") or "").strip()[:120]
    key_only = str(p.get("key_only") or "").strip() in ("1", "true", "yes")
    refresh = str(p.get("refresh") or "").strip() in ("1", "true", "yes")
    if refresh:
        try:
            sync_ecfr_titles((t_num,) if t_num else ECFR_TRACKED_TITLES)
        except (OSError, ValueError) as exc:
            raise ApiError(502, "upstream_error", f"eCFR sync failed: {str(exc)[:140]}")
    snap = ecfr_snapshot(title=t_num, family=family, query=query, key_only=key_only, limit=200)
    return JSONResponse(snap)


# ── v0.81: Live Federal Register FAR/DFARS/CMMC Rule Watch & 1-Click Proposal/BOE Evidence Pack ──

FEDREG_HOST = "www.federalregister.gov"
FEDREG_MAX_BYTES = 2 * 1024 * 1024


def _fedreg_https_get_json(path: str, timeout: int = 20) -> dict:
    """Strict pinned HTTPS GET to www.federalregister.gov (no redirects, 2 MiB cap)."""
    import http.client
    if not path.startswith("/api/v1/"):
        raise ValueError("invalid Federal Register API path")
    c = http.client.HTTPSConnection(FEDREG_HOST, timeout=timeout)
    try:
        c.request(
            "GET",
            path,
            headers={
                "User-Agent": "MMIT-GovCon-Intel/0.81",
                "Accept": "application/json",
            },
        )
        r = c.getresponse()
        if r.status != 200:
            raise ValueError(f"Federal Register HTTP {r.status}")
        raw = r.read(FEDREG_MAX_BYTES + 1)
        if len(raw) > FEDREG_MAX_BYTES:
            raise ValueError("Federal Register payload exceeded 2 MiB cap")
        data = json.loads(raw.decode("utf-8", "replace"))
        if not isinstance(data, dict):
            raise ValueError("Federal Register response was not a JSON object")
        return data
    finally:
        c.close()


def sync_federal_register_rules(term: str = "FAR DFARS CMMC", limit: int = 25) -> dict:
    """Sync live Federal Register FAR/DFARS/CMMC/NIST rules & notices into k_fedreg_rules."""
    clean_term = (term or "FAR DFARS CMMC").strip()[:120]
    per_page = max(1, min(int(limit or 25), 50))
    qs = urllib.parse.urlencode({
        "per_page": per_page,
        "order": "newest",
        "conditions[term]": clean_term,
    })
    data = _fedreg_https_get_json(f"/api/v1/documents.json?{qs}")
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    results = data.get("results") or []
    synced = 0
    with conn() as c:
        for doc in results:
            dnum = str(doc.get("document_number") or "").strip()[:40]
            if not dnum:
                continue
            agencies = [
                str(a.get("name") or a.get("raw_name") or "").strip()[:120]
                for a in (doc.get("agencies") or [])
                if isinstance(a, dict)
            ]
            cfrs = [
                f"{x.get('title')} CFR {x.get('part')}"
                for x in (doc.get("cfr_references") or [])
                if isinstance(x, dict) and x.get("title")
            ]
            c.execute(
                """INSERT INTO k_fedreg_rules
                   (document_number, doc_type, title, publication_date, agencies_json,
                    abstract, html_url, cfr_references_json, search_term, fetched_ts)
                   VALUES(?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(document_number) DO UPDATE SET
                    doc_type=excluded.doc_type,
                    title=excluded.title,
                    publication_date=excluded.publication_date,
                    agencies_json=excluded.agencies_json,
                    abstract=excluded.abstract,
                    html_url=excluded.html_url,
                    cfr_references_json=excluded.cfr_references_json,
                    search_term=excluded.search_term,
                    fetched_ts=excluded.fetched_ts""",
                (
                    dnum,
                    str(doc.get("type") or "")[:40],
                    str(doc.get("title") or "")[:300],
                    str(doc.get("publication_date") or "")[:20],
                    json.dumps(agencies),
                    str(doc.get("abstract") or "")[:1200],
                    str(doc.get("html_url") or "")[:300],
                    json.dumps(cfrs),
                    clean_term,
                    now,
                ),
            )
            synced += 1
    return {"synced": synced, "total_matching": int(data.get("count") or synced), "term": clean_term, "fetched_ts": now, "source": FEDREG_HOST}


def federal_register_snapshot(doc_type: str = "", query: str = "", limit: int = 50) -> dict:
    sql = "SELECT * FROM k_fedreg_rules WHERE 1=1"
    args: list = []
    if doc_type:
        sql += " AND LOWER(doc_type)=LOWER(?)"
        args.append(doc_type.strip()[:40])
    if query:
        like = f"%{query.strip()[:120]}%"
        sql += " AND (title LIKE ? OR abstract LIKE ? OR document_number LIKE ?)"
        args.extend([like, like, like])
    sql += " ORDER BY publication_date DESC, document_number DESC LIMIT ?"
    args.append(max(1, min(int(limit or 50), 200)))
    rows = []
    for r in q(sql, tuple(args)):
        d = dict(r)
        try:
            d["agencies"] = json.loads(d.pop("agencies_json") or "[]")
        except Exception:
            d["agencies"] = []
        try:
            d["cfr_references"] = json.loads(d.pop("cfr_references_json") or "[]")
        except Exception:
            d["cfr_references"] = []
        rows.append(d)
    total = (q("SELECT COUNT(*) c FROM k_fedreg_rules", one=True) or {}).get("c", 0)
    return {"rules": rows, "count": len(rows), "total_cached": total, "source": FEDREG_HOST}


def _safe_count_sql(sql: str, args: tuple = ()) -> int:
    try:
        row = q(sql, args, one=True)
        return int((row or {}).get("c") or 0)
    except Exception:
        return 0


def _safe_rows(sql: str, args: tuple = ()) -> list[dict]:
    try:
        return [dict(r) for r in q(sql, args)]
    except Exception:
        return []


def build_proposal_boe_evidence_pack(opp_id: int | None = None) -> dict:
    """Build a 1-click Red-Team / DCAA Proposal & BOE Evidence Pack across MMIT GovCon tables."""
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    opp_row = None
    if opp_id is not None:
        rows = _safe_rows("SELECT id, number, name, customer_name, opp_type, stage, value, pwin, close_date FROM bd_opps WHERE id=?", (int(opp_id),))
        opp_row = rows[0] if rows else None

    if opp_row:
        reqs_total = _safe_count_sql("SELECT COUNT(*) c FROM bd_requirements WHERE opp_id=?", (int(opp_id),))
        reqs_done = _safe_count_sql("SELECT COUNT(*) c FROM bd_requirements WHERE opp_id=? AND LOWER(COALESCE(response_status,'')) IN ('complete','completed','reviewed','final','done')", (int(opp_id),))
        models = _safe_rows("SELECT id, name, contract_type, target_margin_pct, status FROM price_models WHERE opp_id=? ORDER BY id DESC LIMIT 10", (int(opp_id),))
    else:
        reqs_total = _safe_count_sql("SELECT COUNT(*) c FROM bd_requirements")
        reqs_done = _safe_count_sql("SELECT COUNT(*) c FROM bd_requirements WHERE LOWER(COALESCE(response_status,'')) IN ('complete','completed','reviewed','final','done')")
        models = _safe_rows("SELECT id, name, contract_type, target_margin_pct, status FROM price_models ORDER BY id DESC LIMIT 10")

    opps_active = _safe_count_sql("SELECT COUNT(*) c FROM bd_opps")
    lcats_count = _safe_count_sql("SELECT COUNT(*) c FROM price_lcats")
    bls_cpi_rows = _safe_count_sql("SELECT COUNT(*) c FROM price_bls_cpi_cache")
    treasury_rows = _safe_count_sql("SELECT COUNT(*) c FROM price_treasury_rates_cache")
    holidays_rows = _safe_count_sql("SELECT COUNT(*) c FROM price_fed_holidays_cache")
    teaming_rows = _safe_count_sql("SELECT COUNT(*) c FROM teaming")
    past_perf_rows = _safe_count_sql("SELECT COUNT(*) c FROM k_past_perf")
    cpars_rows = _safe_count_sql("SELECT COUNT(*) c FROM k_cpars")
    evm_rows = _safe_count_sql("SELECT COUNT(*) c FROM k_evm")
    ecfr_titles = _safe_rows("SELECT title_num, title_name, up_to_date_as_of, latest_amended_on, part_count FROM k_ecfr_titles ORDER BY title_num DESC")
    ecfr_parts_count = _safe_count_sql("SELECT COUNT(*) c FROM k_ecfr_parts")
    fedreg_count = _safe_count_sql("SELECT COUNT(*) c FROM k_fedreg_rules")
    fedreg_recent = _safe_rows("SELECT document_number, doc_type, publication_date, title, html_url FROM k_fedreg_rules ORDER BY publication_date DESC LIMIT 5")

    checks = [
        {"id": "capture_opps", "domain": "Capture & Compliance", "label": "Active capture pipeline populated", "passed": opps_active > 0, "evidence": f"{opps_active} opportunities"},
        {"id": "compliance_matrix", "domain": "Capture & Compliance", "label": "RFP compliance matrix shredded", "passed": reqs_total > 0, "evidence": f"{reqs_done}/{reqs_total} requirements complete"},
        {"id": "boe_models", "domain": "Pricing & BOE", "label": "Structured BOE / pricing models present", "passed": len(models) > 0, "evidence": f"{len(models)} pricing models, {lcats_count} LCATs"},
        {"id": "bls_escalation", "domain": "Pricing & BOE", "label": "BLS CPI-U escalation benchmarks cached", "passed": bls_cpi_rows > 0, "evidence": f"{bls_cpi_rows} CPI-U series points"},
        {"id": "treasury_cas414", "domain": "Pricing & BOE", "label": "US Treasury CAS 414 FCCM & Prompt Pay rates cached", "passed": treasury_rows > 0, "evidence": f"{treasury_rows} Treasury rate periods"},
        {"id": "past_perf_cpars", "domain": "Past Performance", "label": "Past performance & CPARS substantiation available", "passed": (past_perf_rows + cpars_rows) > 0, "evidence": f"{past_perf_rows} past-perf refs, {cpars_rows} CPARS, {evm_rows} EVM snapshots"},
        {"id": "ecfr_currency", "domain": "Regulatory Currency", "label": "eCFR Title 48 FAR/DFARS & Title 32 CMMC synced", "passed": len(ecfr_titles) > 0 and ecfr_parts_count > 0, "evidence": f"{len(ecfr_titles)} CFR titles, {ecfr_parts_count} active parts"},
        {"id": "fedreg_watch", "domain": "Regulatory Currency", "label": "Federal Register FAR/DFARS/CMMC rule watch active", "passed": fedreg_count > 0, "evidence": f"{fedreg_count} cached Federal Register notices/rules"},
    ]
    passed_count = sum(1 for ch in checks if ch["passed"])
    score = round((passed_count / len(checks)) * 100, 1)
    gaps = [ch["label"] for ch in checks if not ch["passed"]]

    return {
        "generated_at": now,
        "scope": "opportunity" if opp_row else "enterprise_portfolio",
        "opportunity": opp_row,
        "readiness_score": score,
        "checks_passed": passed_count,
        "checks_total": len(checks),
        "gaps": gaps,
        "checks": checks,
        "summary": {
            "opportunities": opps_active,
            "requirements_total": reqs_total,
            "requirements_complete": reqs_done,
            "pricing_models": len(models),
            "lcats": lcats_count,
            "teaming_partners": teaming_rows,
            "bls_cpi_points": bls_cpi_rows,
            "treasury_rate_periods": treasury_rows,
            "federal_holidays_cached": holidays_rows,
            "past_performance_records": past_perf_rows,
            "cpars_records": cpars_rows,
            "evm_snapshots": evm_rows,
            "ecfr_titles": len(ecfr_titles),
            "ecfr_parts": ecfr_parts_count,
            "federal_register_rules": fedreg_count,
        },
        "pricing_models": models,
        "ecfr_titles": ecfr_titles,
        "recent_federal_register": fedreg_recent,
    }


def render_proposal_boe_markdown(pack: dict) -> str:
    opp = pack.get("opportunity")
    hdr = f"# Proposal & BOE Evidence Pack — {opp['number']} {opp['name']}" if opp else "# Enterprise Proposal & BOE Evidence Pack"
    lines = [
        hdr,
        f"- Generated: {pack['generated_at']}",
        f"- Red-Team / DCAA Readiness Score: **{pack['readiness_score']}%** ({pack['checks_passed']}/{pack['checks_total']} checks passed)",
        "",
        "## Evidence Checklist",
    ]
    for ch in pack["checks"]:
        mark = "PASS" if ch["passed"] else "GAP"
        lines.append(f"- [{mark}] **{ch['domain']}** — {ch['label']} ({ch['evidence']})")
    if pack["gaps"]:
        lines.extend(["", "## Actionable Gaps Before Submission"])
        for g in pack["gaps"]:
            lines.append(f"- {g}")
    if pack["recent_federal_register"]:
        lines.extend(["", "## Latest Federal Register FAR/DFARS/CMMC Watch"])
        for r in pack["recent_federal_register"]:
            lines.append(f"- `{r['document_number']}` ({r['publication_date']}, {r['doc_type']}): {r['title']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/federal-register")
def api_contracts_federal_register(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    doc_type = str(p.get("type") or "").strip()[:40]
    query = str(p.get("q") or "").strip()[:120]
    term = str(p.get("term") or "FAR DFARS CMMC").strip()[:120]
    refresh = str(p.get("refresh") or "").strip() in ("1", "true", "yes")
    try:
        limit = max(1, min(int(p.get("limit") or 50), 200))
    except ValueError:
        limit = 50
    if refresh:
        try:
            sync_federal_register_rules(term=term, limit=min(limit, 50))
        except (OSError, ValueError) as exc:
            raise ApiError(502, "upstream_error", f"Federal Register sync failed: {str(exc)[:140]}")
    return JSONResponse(federal_register_snapshot(doc_type=doc_type, query=query, limit=limit))


@router.get("/api/v1/contracts/proposal-boe-pack")
def api_contracts_proposal_boe_pack(request: Request):
    apiq.authenticate(request, "proposals:read")
    p = request.query_params
    opp_raw = str(p.get("opp_id") or "").strip()
    opp_id = int(opp_raw) if opp_raw.isdigit() else None
    fmt = str(p.get("format") or "json").strip().lower()
    pack = build_proposal_boe_evidence_pack(opp_id=opp_id)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_proposal_boe_markdown(pack),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-proposal-boe-evidence-pack.md"'},
        )
    return JSONResponse(pack)


# ── v0.82: Contract-Cliff & Renewal Risk Radar + Unified CISO/CFO/Capture Executive Scorecard ──

def _parse_iso_date(s: str | None) -> dt.date | None:
    if not s:
        return None
    raw = str(s).strip()[:10]
    try:
        return dt.date.fromisoformat(raw)
    except ValueError:
        return None


def _risk_tier(days_left: int) -> str:
    if days_left <= 30:
        return "critical"
    if days_left <= 90:
        return "high"
    return "medium"


def build_renewal_cliff_radar(days: int = 180) -> dict:
    """Scan active contracts and pending option years for upcoming renewal-cliff & recompete risk."""
    horizon = max(7, min(int(days or 180), 730))
    today = dt.datetime.now(dt.timezone.utc).date()
    cutoff = today + dt.timedelta(days=horizon)

    contracts = _safe_rows(
        "SELECT id, name, kind, start, end_date, value, status, opp_id FROM fin_customer_contracts ORDER BY end_date ASC"
    )
    options = _safe_rows(
        "SELECT id, contract_id, period, start, end, value, exercise_by, status FROM k_options ORDER BY exercise_by ASC"
    )
    open_opp_ids = {
        int(r["id"])
        for r in _safe_rows("SELECT id FROM bd_opps WHERE LOWER(COALESCE(stage,'')) NOT IN ('won','lost','closed','no-bid')")
        if r.get("id") is not None
    }

    expiring_contracts = []
    buckets = {"30d": 0.0, "60d": 0.0, "90d": 0.0, "180d": 0.0, "beyond_180d": 0.0}
    total_active_value = 0.0
    recompete_gaps = []

    for c in contracts:
        status = str(c.get("status") or "Active").lower()
        val = float(c.get("value") or 0.0)
        if status in ("active", "open", "awarded", "in progress", ""):
            total_active_value += val
        end_d = _parse_iso_date(c.get("end_date"))
        if not end_d or end_d < today - dt.timedelta(days=30):
            continue
        days_left = (end_d - today).days
        if end_d <= cutoff:
            tier = _risk_tier(days_left)
            linked_opp = c.get("opp_id")
            has_recompete = (int(linked_opp) in open_opp_ids) if linked_opp else False
            item = {
                "contract_id": c["id"],
                "name": c.get("name") or f"Contract #{c['id']}",
                "kind": c.get("kind") or "",
                "end_date": end_d.isoformat(),
                "days_left": days_left,
                "value": round(val, 2),
                "risk_tier": tier,
                "has_active_recompete": has_recompete,
            }
            expiring_contracts.append(item)
            if not has_recompete and days_left <= 180:
                recompete_gaps.append(item)
            if days_left <= 30:
                buckets["30d"] += val
            elif days_left <= 60:
                buckets["60d"] += val
            elif days_left <= 90:
                buckets["90d"] += val
            elif days_left <= 180:
                buckets["180d"] += val
            else:
                buckets["beyond_180d"] += val

    pending_options = []
    for o in options:
        if str(o.get("status") or "Pending").lower() in ("exercised", "closed", "lapsed", "cancelled"):
            continue
        ex_d = _parse_iso_date(o.get("exercise_by") or o.get("end"))
        if not ex_d or ex_d < today - dt.timedelta(days=14) or ex_d > cutoff:
            continue
        d_left = (ex_d - today).days
        pending_options.append({
            "option_id": o["id"],
            "contract_id": o["contract_id"],
            "period": o.get("period") or "",
            "exercise_by": ex_d.isoformat(),
            "days_left": d_left,
            "value": round(float(o.get("value") or 0.0), 2),
            "risk_tier": _risk_tier(d_left),
        })

    expiring_contracts.sort(key=lambda x: x["days_left"])
    pending_options.sort(key=lambda x: x["days_left"])
    revenue_at_risk = round(sum(x["value"] for x in expiring_contracts), 2)
    options_at_risk = round(sum(x["value"] for x in pending_options), 2)

    return {
        "as_of": today.isoformat(),
        "horizon_days": horizon,
        "total_active_contract_value": round(total_active_value, 2),
        "revenue_at_risk": revenue_at_risk,
        "options_value_at_risk": options_at_risk,
        "buckets": {k: round(v, 2) for k, v in buckets.items()},
        "expiring_contracts_count": len(expiring_contracts),
        "pending_options_count": len(pending_options),
        "recompete_gaps_count": len(recompete_gaps),
        "expiring_contracts": expiring_contracts[:50],
        "pending_options": pending_options[:50],
        "recompete_gaps": recompete_gaps[:25],
    }


def _letter_grade(score: float) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def build_govcon_exec_scorecard(days: int = 180) -> dict:
    """Unified CISO / CFO / Capture Executive Scorecard across MMIT."""
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    cliff = build_renewal_cliff_radar(days=days)
    boe = build_proposal_boe_evidence_pack()

    # Pipeline & weighted Pwin
    opp_rows = _safe_rows("SELECT value, pwin, stage FROM bd_opps")
    pipeline_value = 0.0
    weighted_pipeline = 0.0
    for r in opp_rows:
        st = str(r.get("stage") or "").lower()
        if st in ("lost", "no-bid", "closed"):
            continue
        v = float(r.get("value") or 0.0)
        pw = float(r.get("pwin") or 0.0)
        if pw > 1.0:
            pw = pw / 100.0
        pipeline_value += v
        weighted_pipeline += v * max(0.0, min(pw, 1.0))

    # Intel & Cyber counters
    edgar_count = _safe_count_sql("SELECT COUNT(*) c FROM intel_sec_edgar_cache")
    agencies_count = _safe_count_sql("SELECT COUNT(*) c FROM intel_toptier_agencies_cache")
    fx_count = _safe_count_sql("SELECT COUNT(*) c FROM intel_fx_rates_cache")
    oscal_controls = _safe_count_sql("SELECT COUNT(*) c FROM nist_oscal_baseline_controls")
    linux_adv = _safe_count_sql("SELECT COUNT(*) c FROM sbom_linux_advisories")
    kev_count = _safe_count_sql("SELECT COUNT(*) c FROM cisa_kev")
    poam_open = _safe_count_sql("SELECT COUNT(*) c FROM poam WHERE LOWER(COALESCE(status,'')) NOT IN ('closed','completed','mitigated')")

    # Pillar scores (0-100)
    cfo_checks = [
        cliff["total_active_contract_value"] > 0,
        boe["summary"]["pricing_models"] > 0,
        boe["summary"]["bls_cpi_points"] > 0,
        boe["summary"]["treasury_rate_periods"] > 0,
        fx_count > 0,
    ]
    cfo_score = round((sum(1 for x in cfo_checks if x) / len(cfo_checks)) * 100, 1)

    capture_checks = [
        len(opp_rows) > 0,
        boe["readiness_score"] >= 50.0,
        boe["summary"]["ecfr_parts"] > 0,
        boe["summary"]["federal_register_rules"] > 0,
        (edgar_count + agencies_count) > 0,
    ]
    capture_score = round((sum(1 for x in capture_checks if x) / len(capture_checks)) * 100, 1)

    ciso_checks = [
        oscal_controls > 0,
        linux_adv > 0,
        kev_count > 0,
        poam_open == 0 or oscal_controls > 0,
    ]
    ciso_score = round((sum(1 for x in ciso_checks if x) / len(ciso_checks)) * 100, 1)

    overall = round((cfo_score + capture_score + ciso_score) / 3.0, 1)
    return {
        "generated_at": now,
        "overall_score": overall,
        "overall_grade": _letter_grade(overall),
        "pillars": {
            "cfo": {
                "score": cfo_score,
                "grade": _letter_grade(cfo_score),
                "active_contract_value": cliff["total_active_contract_value"],
                "revenue_at_risk": cliff["revenue_at_risk"],
                "options_value_at_risk": cliff["options_value_at_risk"],
                "recompete_gaps": cliff["recompete_gaps_count"],
                "pricing_models": boe["summary"]["pricing_models"],
                "bls_cpi_points": boe["summary"]["bls_cpi_points"],
                "treasury_rate_periods": boe["summary"]["treasury_rate_periods"],
                "fx_rates_cached": fx_count,
            },
            "capture": {
                "score": capture_score,
                "grade": _letter_grade(capture_score),
                "opportunities": len(opp_rows),
                "pipeline_value": round(pipeline_value, 2),
                "weighted_pipeline_value": round(weighted_pipeline, 2),
                "proposal_boe_readiness_score": boe["readiness_score"],
                "ecfr_parts": boe["summary"]["ecfr_parts"],
                "federal_register_rules": boe["summary"]["federal_register_rules"],
                "sec_edgar_dossiers": edgar_count,
                "usaspending_agencies": agencies_count,
            },
            "ciso": {
                "score": ciso_score,
                "grade": _letter_grade(ciso_score),
                "nist_oscal_baseline_controls": oscal_controls,
                "linux_advisories_cached": linux_adv,
                "cisa_kev_cached": kev_count,
                "open_poams": poam_open,
            },
        },
        "renewal_cliff_summary": {
            "horizon_days": cliff["horizon_days"],
            "expiring_contracts_count": cliff["expiring_contracts_count"],
            "pending_options_count": cliff["pending_options_count"],
            "recompete_gaps_count": cliff["recompete_gaps_count"],
            "buckets": cliff["buckets"],
        },
    }


def render_govcon_exec_markdown(sc: dict) -> str:
    p = sc["pillars"]
    lines = [
        f"# Enterprise GovCon Executive Scorecard — Grade {sc['overall_grade']} ({sc['overall_score']}%)",
        f"- Generated: {sc['generated_at']}",
        "",
        f"## CFO Pillar — Grade {p['cfo']['grade']} ({p['cfo']['score']}%)",
        f"- Active Contract Backlog: ${p['cfo']['active_contract_value']:,.2f}",
        f"- Revenue at Risk ({sc['renewal_cliff_summary']['horizon_days']}d): ${p['cfo']['revenue_at_risk']:,.2f} ({p['cfo']['recompete_gaps']} recompete gaps)",
        f"- Pricing/BOE Backing: {p['cfo']['pricing_models']} models, {p['cfo']['bls_cpi_points']} BLS CPI points, {p['cfo']['treasury_rate_periods']} Treasury CAS 414 periods, {p['cfo']['fx_rates_cached']} FX rates",
        "",
        f"## Capture & BD Pillar — Grade {p['capture']['grade']} ({p['capture']['score']}%)",
        f"- Active Pipeline: ${p['capture']['pipeline_value']:,.2f} (Weighted Pwin: ${p['capture']['weighted_pipeline_value']:,.2f} across {p['capture']['opportunities']} opps)",
        f"- Proposal/BOE Readiness: {p['capture']['proposal_boe_readiness_score']}%",
        f"- Regulatory & Market Intel: {p['capture']['ecfr_parts']} eCFR parts, {p['capture']['federal_register_rules']} Federal Register rules, {p['capture']['sec_edgar_dossiers']} EDGAR dossiers, {p['capture']['usaspending_agencies']} agencies",
        "",
        f"## CISO & Cyber Pillar — Grade {p['ciso']['grade']} ({p['ciso']['score']}%)",
        f"- NIST SP 800-53 Rev 5 OSCAL Baseline Controls: {p['ciso']['nist_oscal_baseline_controls']}",
        f"- Threat & Advisory Feeds: {p['ciso']['linux_advisories_cached']} Linux/OSS advisories, {p['ciso']['cisa_kev_cached']} CISA KEV items, {p['ciso']['open_poams']} open POA&Ms",
    ]
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/renewal-cliff")
def api_contracts_renewal_cliff(request: Request):
    apiq.authenticate(request, "proposals:read")
    p = request.query_params
    try:
        days = int(p.get("days") or 180)
    except ValueError:
        days = 180
    return JSONResponse(build_renewal_cliff_radar(days=days))


@router.get("/api/v1/exec/govcon-scorecard")
def api_exec_govcon_scorecard(request: Request):
    apiq.authenticate(request, "exec:read")
    p = request.query_params
    try:
        days = int(p.get("days") or 180)
    except ValueError:
        days = 180
    fmt = str(p.get("format") or "json").strip().lower()
    sc = build_govcon_exec_scorecard(days=days)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_govcon_exec_markdown(sc),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-govcon-exec-scorecard.md"'},
        )
    return JSONResponse(sc)


# ── v0.83: Subcontractor FAR/DFARS/CMMC Flowdown & FAR 52.219-9 Small-Business Subcontracting Audit ──

MANDATORY_CYBER_FLOWDOWNS = (
    "FAR 52.204-21",
    "FAR 52.204-25",
    "DFARS 252.204-7012",
    "DFARS 252.204-7021",
)

# Statutory federal small-business subcontracting plan benchmark percentages (FAR 52.219-9 / SBA)
SB_STATUTORY_GOALS_PCT = {
    "SB": 23.0,
    "SDB": 5.0,
    "WOSB": 5.0,
    "HUBZone": 3.0,
    "SDVOSB": 5.0,
}


def _norm_sb_cats(sb_type: str) -> set[str]:
    t = (sb_type or "").upper()
    cats: set[str] = set()
    if any(k in t for k in ("SMALL", "SB", "8(A)", "SDB", "WOSB", "EDWOSB", "HUBZONE", "SDVOSB", "VOSB")):
        if "LARGE" not in t and "OTHER THAN" not in t:
            cats.add("SB")
    if "SDB" in t or "8(A)" in t:
        cats.add("SDB")
    if "WOSB" in t or "EDWOSB" in t or "WOMEN" in t:
        cats.add("WOSB")
    if "HUBZONE" in t:
        cats.add("HUBZone")
    if "SDVOSB" in t or "SERVICE-DISABLED" in t:
        cats.add("SDVOSB")
    return cats


def build_subcontractor_flowdown_audit(contract_id: int | None = None) -> dict:
    """DCMA CPSR / SBA FAR 52.219-9 subcontractor flowdown & small-business goal audit."""
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    if contract_id is not None:
        subs = _safe_rows(
            "SELECT id, contract_id, sub_uei, sub_name, value, sb_type, flowdowns, status FROM k_subs WHERE contract_id=? ORDER BY value DESC",
            (int(contract_id),),
        )
    else:
        subs = _safe_rows(
            "SELECT id, contract_id, sub_uei, sub_name, value, sb_type, flowdowns, status FROM k_subs ORDER BY value DESC"
        )

    total_sub_value = 0.0
    sb_totals = {k: 0.0 for k in SB_STATUTORY_GOALS_PCT}
    audited_subs = []
    findings = []
    compliant_count = 0

    for s in subs:
        if str(s.get("status") or "Active").lower() in ("closed", "terminated", "inactive"):
            continue
        val = float(s.get("value") or 0.0)
        total_sub_value += val
        cats = _norm_sb_cats(str(s.get("sb_type") or ""))
        for cat in cats:
            if cat in sb_totals:
                sb_totals[cat] += val
        try:
            raw_fd = json.loads(s.get("flowdowns") or "[]")
            fd_list = [str(x).strip() for x in raw_fd] if isinstance(raw_fd, list) else []
        except Exception:
            fd_list = []
        fd_upper = {x.upper() for x in fd_list}
        missing = [cl for cl in MANDATORY_CYBER_FLOWDOWNS if cl.upper() not in fd_upper]
        uei = str(s.get("sub_uei") or "").strip()
        uei_valid = len(uei) == 12 and uei.isalnum()
        sub_ok = (len(missing) == 0) and uei_valid
        if sub_ok:
            compliant_count += 1
        else:
            if not uei_valid:
                findings.append({"severity": "high", "sub_name": s.get("sub_name") or f"Sub #{s['id']}", "issue": "Missing or invalid 12-character SAM.gov UEI"})
            if missing:
                findings.append({"severity": "high" if "DFARS 252.204-7012" in missing or "DFARS 252.204-7021" in missing else "medium", "sub_name": s.get("sub_name") or f"Sub #{s['id']}", "issue": f"Missing mandatory flowdowns: {', '.join(missing)}"})
        audited_subs.append({
            "id": s["id"],
            "contract_id": s["contract_id"],
            "sub_name": s.get("sub_name") or f"Sub #{s['id']}",
            "sub_uei": uei,
            "uei_valid": uei_valid,
            "value": round(val, 2),
            "sb_type": s.get("sb_type") or "Other Than Small",
            "sb_categories": sorted(cats),
            "flowdowns_present": fd_list,
            "flowdowns_missing": missing,
            "compliant": sub_ok,
        })

    sb_goals = []
    goals_met = 0
    for cat, target_pct in SB_STATUTORY_GOALS_PCT.items():
        actual_val = round(sb_totals[cat], 2)
        actual_pct = round((actual_val / total_sub_value) * 100.0, 1) if total_sub_value > 0 else 0.0
        met = actual_pct >= target_pct
        if met:
            goals_met += 1
        sb_goals.append({
            "category": cat,
            "target_pct": target_pct,
            "actual_pct": actual_pct,
            "actual_value": actual_val,
            "met": met,
            "delta_pct": round(actual_pct - target_pct, 1),
        })

    active_n = len(audited_subs)
    flowdown_pct = round((compliant_count / active_n) * 100.0, 1) if active_n > 0 else 0.0
    sb_goal_pct = round((goals_met / len(SB_STATUTORY_GOALS_PCT)) * 100.0, 1)
    cpsr_score = round((flowdown_pct * 0.65) + (sb_goal_pct * 0.35), 1)

    return {
        "generated_at": now,
        "contract_id": contract_id,
        "active_subcontractors": active_n,
        "compliant_subcontractors": compliant_count,
        "total_subcontract_value": round(total_sub_value, 2),
        "flowdown_compliance_pct": flowdown_pct,
        "sb_goals_met": goals_met,
        "sb_goals_total": len(SB_STATUTORY_GOALS_PCT),
        "cpsr_readiness_score": cpsr_score,
        "cpsr_grade": _letter_grade(cpsr_score),
        "mandatory_flowdowns": list(MANDATORY_CYBER_FLOWDOWNS),
        "sb_goals": sb_goals,
        "findings": findings[:50],
        "subcontractors": audited_subs[:100],
    }


def render_subcontractor_audit_markdown(rep: dict) -> str:
    lines = [
        f"# Subcontractor Flowdown & FAR 52.219-9 Small-Business Audit — Grade {rep['cpsr_grade']} ({rep['cpsr_readiness_score']}%)",
        f"- Generated: {rep['generated_at']}",
        f"- Active Subcontractors: {rep['active_subcontractors']} ({rep['compliant_subcontractors']} fully compliant, ${rep['total_subcontract_value']:,.2f} total value)",
        "",
        "## FAR 52.219-9 Small-Business Subcontracting Goals",
    ]
    for g in rep["sb_goals"]:
        mark = "MET" if g["met"] else "SHORTFALL"
        lines.append(f"- [{mark}] **{g['category']}**: {g['actual_pct']}% vs {g['target_pct']}% target (${g['actual_value']:,.2f})")
    if rep["findings"]:
        lines.extend(["", "## CPSR Flowdown & UEI Findings"])
        for f in rep["findings"]:
            lines.append(f"- [{f['severity'].upper()}] **{f['sub_name']}**: {f['issue']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/subcontractor-audit")
def api_contracts_subcontractor_audit(request: Request):
    apiq.authenticate(request, "proposals:read")
    p = request.query_params
    cid_raw = str(p.get("contract_id") or "").strip()
    cid = int(cid_raw) if cid_raw.isdigit() else None
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_subcontractor_flowdown_audit(contract_id=cid)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_subcontractor_audit_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-subcontractor-cpsr-audit.md"'},
        )
    return JSONResponse(rep)


# ── v0.84: DCAA Provisional Indirect Rate, EIA-748 EVM Variance & FAR 52.232-22 CLIN Funding Auditor ──

def _safe_float(v, default: float = 0.0) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def build_evm_dcaa_audit(contract_id: int | None = None, wrap_ceiling: float = 2.8) -> dict:
    """Audit DCAA provisional indirect wrap rates, EIA-748 EVM CPI/SPI health, and FAR 52.232-22 CLIN funding."""
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    ceiling_cap = max(1.2, min(float(wrap_ceiling or 2.8), 5.0))

    rates = _safe_rows("SELECT id, name, pool, fringe_pct, overhead_pct, ga_pct FROM price_rates ORDER BY id ASC")
    if contract_id is not None:
        evm_rows = _safe_rows(
            "SELECT id, contract_id, period, bac, pv, ev, ac, note FROM k_evm WHERE contract_id=? ORDER BY period DESC",
            (int(contract_id),),
        )
        clin_rows = _safe_rows(
            "SELECT id, contract_id, clin, description, type, period, ceiling, funded FROM k_clins WHERE contract_id=? ORDER BY clin ASC",
            (int(contract_id),),
        )
    else:
        evm_rows = _safe_rows("SELECT id, contract_id, period, bac, pv, ev, ac, note FROM k_evm ORDER BY period DESC LIMIT 100")
        clin_rows = _safe_rows("SELECT id, contract_id, clin, description, type, period, ceiling, funded FROM k_clins ORDER BY contract_id ASC, clin ASC LIMIT 200")

    findings = []

    # 1. DCAA Indirect Rate & Wrap-Rate audit
    audited_rates = []
    rates_ok = 0
    for r in rates:
        fr = _safe_float(r.get("fringe_pct"))
        oh = _safe_float(r.get("overhead_pct"))
        ga = _safe_float(r.get("ga_pct"))
        # Normalize percentages entered as 30.0 vs 0.30
        fr_d = fr / 100.0 if fr > 1.0 else fr
        oh_d = oh / 100.0 if oh > 1.0 else oh
        ga_d = ga / 100.0 if ga > 1.0 else ga
        wrap = round((1.0 + fr_d) * (1.0 + oh_d) * (1.0 + ga_d), 4)
        ok = (wrap >= 1.0) and (wrap <= ceiling_cap)
        if ok:
            rates_ok += 1
        else:
            findings.append({
                "domain": "DCAA Indirect Rates",
                "severity": "high",
                "subject": r.get("name") or f"Rate #{r['id']}",
                "issue": f"Effective wrap multiplier {wrap}x exceeds threshold {ceiling_cap}x",
            })
        audited_rates.append({
            "id": r["id"],
            "name": r.get("name") or "",
            "pool": r.get("pool") or "onsite",
            "fringe_pct": round(fr_d * 100.0, 2),
            "overhead_pct": round(oh_d * 100.0, 2),
            "ga_pct": round(ga_d * 100.0, 2),
            "wrap_multiplier": wrap,
            "compliant": ok,
        })

    # 2. EIA-748 EVM CPI/SPI Variance audit
    audited_evm = []
    evm_healthy = 0
    for e in evm_rows:
        bac = _safe_float(e.get("bac"))
        pv = _safe_float(e.get("pv"))
        ev = _safe_float(e.get("ev"))
        ac = _safe_float(e.get("ac"))
        cpi = round(ev / ac, 3) if ac > 0 else 1.0
        spi = round(ev / pv, 3) if pv > 0 else 1.0
        cv = round(ev - ac, 2)
        sv = round(ev - pv, 2)
        eac = round(bac / cpi, 2) if (bac > 0 and cpi > 0) else round(bac, 2)
        vac = round(bac - eac, 2)
        status = "green" if (cpi >= 0.95 and spi >= 0.95) else ("yellow" if (cpi >= 0.90 and spi >= 0.90) else "red")
        if status != "red":
            evm_healthy += 1
        else:
            findings.append({
                "domain": "EIA-748 EVM",
                "severity": "high",
                "subject": f"Contract #{e['contract_id']} ({e.get('period')})",
                "issue": f"CPI={cpi} / SPI={spi} below 0.90 federal threshold (CV=${cv:,.2f}, SV=${sv:,.2f})",
            })
        audited_evm.append({
            "contract_id": e["contract_id"],
            "period": e.get("period") or "",
            "bac": round(bac, 2),
            "pv": round(pv, 2),
            "ev": round(ev, 2),
            "ac": round(ac, 2),
            "cpi": cpi,
            "spi": spi,
            "cv": cv,
            "sv": sv,
            "eac": eac,
            "vac": vac,
            "status": status,
        })

    # 3. FAR 52.232-22 Limitation of Funds (75% CLIN Funding Alert)
    audited_clins = []
    lof_alerts = 0
    total_ceiling = 0.0
    total_funded = 0.0
    for cl in clin_rows:
        ceil_v = _safe_float(cl.get("ceiling"))
        fund_v = _safe_float(cl.get("funded"))
        total_ceiling += ceil_v
        total_funded += fund_v
        funded_pct = round((fund_v / ceil_v) * 100.0, 1) if ceil_v > 0 else 0.0
        lof_alert = (ceil_v > 0) and (funded_pct >= 75.0)
        if lof_alert:
            lof_alerts += 1
            findings.append({
                "domain": "FAR 52.232-22 Limitation of Funds",
                "severity": "medium" if funded_pct < 90.0 else "high",
                "subject": f"Contract #{cl['contract_id']} CLIN {cl.get('clin')}",
                "issue": f"CLIN funded at {funded_pct}% of ceiling (${fund_v:,.2f} / ${ceil_v:,.2f}) — review 75% CO notification",
            })
        audited_clins.append({
            "contract_id": cl["contract_id"],
            "clin": cl.get("clin") or "",
            "description": cl.get("description") or "",
            "type": cl.get("type") or "",
            "period": cl.get("period") or "Base",
            "ceiling": round(ceil_v, 2),
            "funded": round(fund_v, 2),
            "funded_pct": funded_pct,
            "far_52_232_22_alert": lof_alert,
        })

    # Composite DCAA / EVM Audit Score (0-100)
    rate_score = round((rates_ok / len(audited_rates)) * 100.0, 1) if audited_rates else 50.0
    evm_score = round((evm_healthy / len(audited_evm)) * 100.0, 1) if audited_evm else 50.0
    clin_score = round(((len(audited_clins) - lof_alerts) / len(audited_clins)) * 100.0, 1) if audited_clins else 50.0
    overall = round((rate_score * 0.35) + (evm_score * 0.40) + (clin_score * 0.25), 1)

    return {
        "generated_at": now,
        "contract_id": contract_id,
        "wrap_ceiling": ceiling_cap,
        "dcaa_evm_score": overall,
        "dcaa_evm_grade": _letter_grade(overall),
        "summary": {
            "rate_pools_audited": len(audited_rates),
            "rate_pools_compliant": rates_ok,
            "evm_snapshots_audited": len(audited_evm),
            "evm_healthy": evm_healthy,
            "clins_audited": len(audited_clins),
            "far_52_232_22_alerts": lof_alerts,
            "total_clin_ceiling": round(total_ceiling, 2),
            "total_clin_funded": round(total_funded, 2),
        },
        "findings": findings[:50],
        "indirect_rates": audited_rates[:50],
        "evm_snapshots": audited_evm[:50],
        "clins": audited_clins[:100],
    }


def render_evm_dcaa_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# DCAA Indirect Rate, EIA-748 EVM & CLIN Funding Audit — Grade {rep['dcaa_evm_grade']} ({rep['dcaa_evm_score']}%)",
        f"- Generated: {rep['generated_at']}",
        f"- Indirect Rate Pools: {s['rate_pools_compliant']}/{s['rate_pools_audited']} within {rep['wrap_ceiling']}x wrap ceiling",
        f"- EIA-748 EVM Snapshots: {s['evm_healthy']}/{s['evm_snapshots_audited']} healthy (CPI/SPI >= 0.90)",
        f"- CLIN Funding (FAR 52.232-22): ${s['total_clin_funded']:,.2f} funded / ${s['total_clin_ceiling']:,.2f} ceiling ({s['far_52_232_22_alerts']} >=75% alerts)",
    ]
    if rep["findings"]:
        lines.extend(["", "## Audit Findings"])
        for f in rep["findings"]:
            lines.append(f"- [{f['severity'].upper()}] **{f['domain']}** ({f['subject']}): {f['issue']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/evm-dcaa-audit")
def api_contracts_evm_dcaa_audit(request: Request):
    apiq.authenticate(request, "proposals:read")
    p = request.query_params
    cid_raw = str(p.get("contract_id") or "").strip()
    cid = int(cid_raw) if cid_raw.isdigit() else None
    try:
        wrap_cap = float(p.get("wrap_ceiling") or 2.8)
    except ValueError:
        wrap_cap = 2.8
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_evm_dcaa_audit(contract_id=cid, wrap_ceiling=wrap_cap)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_evm_dcaa_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-dcaa-evm-audit.md"'},
        )
    return JSONResponse(rep)


# ── v0.85: FAR 15.305 Past Performance / CPARS Proposal Narrative Pack & Vendor Ticket Diagnostics ──

_CPARS_WEIGHTS = {
    "exceptional": 5.0,
    "very good": 4.0,
    "satisfactory": 3.0,
    "marginal": 2.0,
    "unsatisfactory": 1.0,
}

_VENDOR_SLA_HOURS = {
    "sev1": 4, "critical": 4, "p1": 4, "1": 4,
    "sev2": 12, "high": 12, "p2": 12, "2": 12,
    "sev3": 48, "medium": 48, "p3": 48, "3": 48,
    "sev4": 120, "low": 120, "p4": 120, "4": 120,
}


def _cpars_num(rating: str | None) -> float:
    return _CPARS_WEIGHTS.get((rating or "").strip().lower(), 3.0)


def build_cpars_past_perf_narratives(naics: str = "", min_value: float = 0.0, limit: int = 20) -> dict:
    """Generate FAR 15.305 Past Performance & CPARS Volume narratives + open CPARS rebuttal alerts."""
    now = dt.datetime.now(dt.timezone.utc)
    today = now.date()
    rows = _safe_rows(
        "SELECT id, contract_number, title, customer_agency, role, naics, contract_type, total_value, "
        "pop_start, pop_end, cpars_quality, cpars_schedule, cpars_cost, cpars_management, capabilities, summary, cor_name "
        "FROM k_past_perf ORDER BY total_value DESC"
    )
    open_cpars = _safe_rows(
        "SELECT id, contract_id, period, due, interim_or_final, rebuttal_deadline, status FROM k_cpars "
        "WHERE LOWER(COALESCE(status,'Open')) NOT IN ('closed','finalized','complete') ORDER BY due ASC"
    )

    naics_f = (naics or "").strip()[:12]
    narratives = []
    for r in rows:
        val = _safe_float(r.get("total_value"))
        if val < float(min_value or 0.0):
            continue
        if naics_f and naics_f not in str(r.get("naics") or ""):
            continue
        q_s = _cpars_num(r.get("cpars_quality"))
        sc_s = _cpars_num(r.get("cpars_schedule"))
        co_s = _cpars_num(r.get("cpars_cost"))
        mg_s = _cpars_num(r.get("cpars_management"))
        avg_cpars = round((q_s + sc_s + co_s + mg_s) / 4.0, 2)
        pop_end_d = _parse_iso_date(r.get("pop_end"))
        recent = True if (not pop_end_d or (today - pop_end_d).days <= 1095) else False
        relevance = "Very Relevant" if (recent and avg_cpars >= 4.0 and val >= 1000000.0) else ("Relevant" if recent else "Historical (>3 yrs)")
        narrative = (
            f"{r.get('role') or 'Prime'} on {r.get('contract_number')} ({r.get('title')}) for {r.get('customer_agency') or 'Federal Customer'} "
            f"[NAICS {r.get('naics') or '541512'}, {r.get('contract_type') or 'FFP'}, ${val:,.0f}, PoP {r.get('pop_start') or 'N/A'} to {r.get('pop_end') or 'Present'}]. "
            f"CPARS: Quality={r.get('cpars_quality')}, Schedule={r.get('cpars_schedule')}, Cost={r.get('cpars_cost')}, Management={r.get('cpars_management')} (avg {avg_cpars}/5.0). "
            f"{(r.get('summary') or '').strip()}"
        ).strip()
        narratives.append({
            "id": r["id"],
            "contract_number": r.get("contract_number") or "",
            "title": r.get("title") or "",
            "customer_agency": r.get("customer_agency") or "",
            "role": r.get("role") or "Prime",
            "naics": r.get("naics") or "",
            "contract_type": r.get("contract_type") or "",
            "total_value": round(val, 2),
            "pop_start": r.get("pop_start") or "",
            "pop_end": r.get("pop_end") or "",
            "recent_3yr": recent,
            "avg_cpars_score": avg_cpars,
            "far_15_305_relevance": relevance,
            "cor_name": r.get("cor_name") or "",
            "narrative": narrative,
        })

    narratives.sort(key=lambda x: (x["recent_3yr"], x["avg_cpars_score"], x["total_value"]), reverse=True)
    lim = max(1, min(int(limit or 20), 100))
    rebuttal_alerts = []
    for cp in open_cpars:
        rb = _parse_iso_date(cp.get("rebuttal_deadline") or cp.get("due"))
        d_left = (rb - today).days if rb else 999
        if d_left <= 30:
            rebuttal_alerts.append({
                "cpars_id": cp["id"],
                "contract_id": cp["contract_id"],
                "period": cp.get("period") or "",
                "rebuttal_deadline": cp.get("rebuttal_deadline") or cp.get("due") or "",
                "days_left": d_left,
                "status": cp.get("status") or "Open",
            })

    avg_portfolio = round(sum(x["avg_cpars_score"] for x in narratives) / len(narratives), 2) if narratives else 0.0
    return {
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "filter_naics": naics_f,
        "count": len(narratives[:lim]),
        "total_matching": len(narratives),
        "portfolio_avg_cpars": avg_portfolio,
        "open_cpars_rebuttal_alerts": rebuttal_alerts,
        "narratives": narratives[:lim],
    }


def render_cpars_narratives_markdown(rep: dict) -> str:
    lines = [
        f"# FAR 15.305 Past Performance & CPARS Volume Pack (Avg {rep['portfolio_avg_cpars']}/5.0)",
        f"- Generated: {rep['generated_at']} | Matching References: {rep['total_matching']}",
        "",
    ]
    for n in rep["narratives"]:
        lines.append(f"## {n['contract_number']} — {n['title']} ({n['far_15_305_relevance']})")
        lines.append(n["narrative"])
        lines.append("")
    if rep["open_cpars_rebuttal_alerts"]:
        lines.append("## Open CPARS Rebuttal / Due Alerts (<=30d)")
        for a in rep["open_cpars_rebuttal_alerts"]:
            lines.append(f"- Contract #{a['contract_id']} ({a['period']}): deadline {a['rebuttal_deadline']} ({a['days_left']}d left)")
    return "\n".join(lines) + "\n"


def _parse_iso_dt(s: str | None) -> dt.datetime | None:
    if not s:
        return None
    raw = str(s).strip().replace("T", " ").replace("Z", "")[:19]
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return dt.datetime.strptime(raw[:len(fmt) + 2 if "%Y" in fmt else len(fmt)], fmt).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    return None


def build_vendor_ticket_diagnostics(vendor_name: str = "") -> dict:
    """Correlate vendor_cases, vendors, entitlements, and tickets for SLA breaches & RMA diagnostics."""
    now = dt.datetime.now(dt.timezone.utc)
    today = now.date()
    vendors = {int(v["id"]): v for v in _safe_rows("SELECT id, name, portal_url, phone, email FROM vendors")}
    ents_by_asset = {}
    for e in _safe_rows("SELECT id, vendor_id, asset_id, serial, level, expires FROM entitlements"):
        if e.get("asset_id") is not None:
            ents_by_asset.setdefault(int(e["asset_id"]), []).append(e)
    cases = _safe_rows(
        "SELECT id, vendor_id, ticket_id, asset_id, case_no, rma_no, contact, severity, status, summary, created, updated "
        "FROM vendor_cases ORDER BY id DESC LIMIT 200"
    )

    vf = (vendor_name or "").strip().lower()
    open_cases = []
    sla_breaches = []
    entitlement_gaps = []
    by_vendor: dict[str, dict] = {}
    rma_active = 0

    for vc in cases:
        vinfo = vendors.get(int(vc["vendor_id"])) if vc.get("vendor_id") is not None else None
        vname = (vinfo or {}).get("name") or f"Vendor #{vc.get('vendor_id') or 0}"
        if vf and vf not in vname.lower():
            continue
        st = str(vc.get("status") or "Open")
        is_closed = st.lower() in ("closed", "resolved", "cancelled", "complete")
        sev = str(vc.get("severity") or "Medium").strip()
        sla_h = _VENDOR_SLA_HOURS.get(sev.lower(), 48)
        cr_dt = _parse_iso_dt(vc.get("created") or vc.get("updated"))
        age_h = round(max(0.0, (now - cr_dt).total_seconds() / 3600.0), 1) if cr_dt else 0.0
        breached = (not is_closed) and (age_h > sla_h)

        # Entitlement check on affected asset
        ent_status = "unknown"
        if vc.get("asset_id") is not None:
            a_ents = ents_by_asset.get(int(vc["asset_id"]), [])
            if not a_ents:
                ent_status = "missing"
            else:
                valid = False
                for e in a_ents:
                    ex = _parse_iso_date(e.get("expires"))
                    if not ex or ex >= today:
                        valid = True
                        break
                ent_status = "active" if valid else "expired"

        st_bucket = by_vendor.setdefault(vname, {"vendor": vname, "total_cases": 0, "open_cases": 0, "sla_breaches": 0, "rmas": 0})
        st_bucket["total_cases"] += 1
        if vc.get("rma_no"):
            st_bucket["rmas"] += 1
            if not is_closed:
                rma_active += 1
        if not is_closed:
            st_bucket["open_cases"] += 1
            item = {
                "case_id": vc["id"],
                "case_no": vc.get("case_no") or "",
                "rma_no": vc.get("rma_no") or "",
                "vendor": vname,
                "ticket_id": vc.get("ticket_id"),
                "asset_id": vc.get("asset_id"),
                "severity": sev,
                "status": st,
                "age_hours": age_h,
                "sla_target_hours": sla_h,
                "sla_breached": breached,
                "entitlement_status": ent_status,
                "summary": (vc.get("summary") or "")[:200],
            }
            open_cases.append(item)
            if breached:
                st_bucket["sla_breaches"] += 1
                sla_breaches.append(item)
            if ent_status in ("expired", "missing"):
                entitlement_gaps.append(item)

    open_cases.sort(key=lambda x: (x["sla_breached"], x["age_hours"]), reverse=True)
    health_score = round(((len(open_cases) - len(sla_breaches)) / len(open_cases)) * 100.0, 1) if open_cases else 100.0

    return {
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "vendor_filter": vendor_name,
        "sla_health_score": health_score,
        "sla_health_grade": _letter_grade(health_score),
        "summary": {
            "open_cases": len(open_cases),
            "sla_breaches": len(sla_breaches),
            "active_rmas": rma_active,
            "entitlement_gaps": len(entitlement_gaps),
            "vendors_tracked": len(by_vendor),
        },
        "vendor_scorecard": sorted(by_vendor.values(), key=lambda x: (x["sla_breaches"], x["open_cases"]), reverse=True),
        "sla_breaches": sla_breaches[:50],
        "entitlement_gaps": entitlement_gaps[:50],
        "open_cases": open_cases[:100],
    }


def render_vendor_diag_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Vendor Ticket Diagnostics & SLA Escalation Matrix — Grade {rep['sla_health_grade']} ({rep['sla_health_score']}%)",
        f"- Generated: {rep['generated_at']}",
        f"- Open Cases: {s['open_cases']} | SLA Breaches: {s['sla_breaches']} | Active RMAs: {s['active_rmas']} | Entitlement Gaps: {s['entitlement_gaps']}",
        "",
        "## Vendor Scorecard",
    ]
    for v in rep["vendor_scorecard"]:
        lines.append(f"- **{v['vendor']}**: {v['open_cases']} open / {v['total_cases']} total, {v['sla_breaches']} SLA breaches, {v['rmas']} RMAs")
    if rep["sla_breaches"]:
        lines.extend(["", "## Escalation Queue (SLA Breached)"])
        for b in rep["sla_breaches"]:
            lines.append(f"- `{b['case_no'] or b['case_id']}` ({b['vendor']}, {b['severity']}): {b['age_hours']}h vs {b['sla_target_hours']}h SLA — {b['summary']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/cpars-narratives")
def api_contracts_cpars_narratives(request: Request):
    apiq.authenticate(request, "proposals:read")
    p = request.query_params
    naics = str(p.get("naics") or "").strip()[:12]
    try:
        min_val = float(p.get("min_value") or 0.0)
    except ValueError:
        min_val = 0.0
    try:
        limit = int(p.get("limit") or 20)
    except ValueError:
        limit = 20
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_cpars_past_perf_narratives(naics=naics, min_value=min_val, limit=limit)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_cpars_narratives_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-cpars-past-performance.md"'},
        )
    return JSONResponse(rep)


@router.get("/api/v1/ops/vendor-ticket-diagnostics")
def api_ops_vendor_ticket_diagnostics(request: Request):
    apiq.authenticate(request, "tickets:read")
    p = request.query_params
    vname = str(p.get("vendor") or "").strip()[:80]
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_vendor_ticket_diagnostics(vendor_name=vname)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_vendor_diag_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-vendor-ticket-diagnostics.md"'},
        )
    return JSONResponse(rep)


# ── v0.88: Enterprise Bid/No-Bid Gate Scorecard, Win-Rate & B&P Capture ROI Analytics ──

def build_capture_roi_audit(agency: str = "") -> dict:
    """Compute GovCon B&P ROI, win rate (count & dollars), PTW price variance, and active gate-review gaps."""
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    ag_f = (agency or "").strip().lower()

    wl_rows = _safe_rows(
        "SELECT id, opp_id, opp_number, title, customer_agency, outcome, primary_reason, "
        "our_price, winning_price, bp_cost, winner_name, debrief_type, debrief_date FROM bd_win_loss ORDER BY id DESC"
    )
    opp_rows = _safe_rows(
        "SELECT id, number, name, customer_name, stage, est_value, p_win, due_ts FROM bd_opps ORDER BY est_value DESC"
    )
    scored_opps = {
        int(r["opp_id"])
        for r in _safe_rows("SELECT DISTINCT opp_id FROM bd_scores")
        if r.get("opp_id") is not None
    }

    won_n = 0
    lost_n = 0
    won_val = 0.0
    lost_val = 0.0
    total_bp = 0.0
    ptw_deltas = []
    loss_reasons: dict[str, int] = {}
    by_agency: dict[str, dict] = {}

    for r in wl_rows:
        ag = str(r.get("customer_agency") or "Unspecified").strip()
        if ag_f and ag_f not in ag.lower():
            continue
        out = str(r.get("outcome") or "").strip().lower()
        our_p = _safe_float(r.get("our_price"))
        win_p = _safe_float(r.get("winning_price"))
        bp = _safe_float(r.get("bp_cost"))
        total_bp += bp
        ab = by_agency.setdefault(ag, {"agency": ag, "won": 0, "lost": 0, "won_value": 0.0, "bp_cost": 0.0})
        ab["bp_cost"] = round(ab["bp_cost"] + bp, 2)
        if out == "won":
            won_n += 1
            won_val += our_p or win_p
            ab["won"] += 1
            ab["won_value"] = round(ab["won_value"] + (our_p or win_p), 2)
        elif out == "lost":
            lost_n += 1
            lost_val += our_p or win_p
            ab["lost"] += 1
            rsn = str(r.get("primary_reason") or "Other").strip()
            loss_reasons[rsn] = loss_reasons.get(rsn, 0) + 1
        if our_p > 0 and win_p > 0:
            ptw_deltas.append(round(((our_p - win_p) / win_p) * 100.0, 2))

    decided = won_n + lost_n
    win_rate_count = round((won_n / decided) * 100.0, 1) if decided > 0 else 0.0
    win_rate_dollars = round((won_val / (won_val + lost_val)) * 100.0, 1) if (won_val + lost_val) > 0 else 0.0
    bp_roi_multiple = round(won_val / total_bp, 1) if total_bp > 0 else 0.0
    avg_ptw_delta = round(sum(ptw_deltas) / len(ptw_deltas), 2) if ptw_deltas else 0.0

    # Active pipeline Bid/No-Bid gate hygiene
    gate_gaps = []
    active_opps = 0
    for o in opp_rows:
        st = str(o.get("stage") or "").lower()
        if st in ("won", "lost", "closed", "no-bid"):
            continue
        cname = str(o.get("customer_name") or "")
        if ag_f and ag_f not in cname.lower():
            continue
        active_opps += 1
        val = _safe_float(o.get("est_value"))
        pw = _safe_float(o.get("p_win"))
        pw_pct = pw * 100.0 if 0 < pw <= 1.0 else pw
        oid = int(o["id"])
        issues = []
        if val >= 1000000.0 and oid not in scored_opps:
            issues.append("High-value opportunity (>=$1M) missing Bid/No-Bid gate scorecard")
        if val >= 1000000.0 and pw_pct < 30.0:
            issues.append(f"Low Pwin ({pw_pct:.0f}%) on >=$1M bid — review B&P burn / No-Bid gate")
        if issues:
            gate_gaps.append({
                "opp_id": oid,
                "number": o.get("number") or "",
                "name": o.get("name") or f"Opp #{oid}",
                "customer_name": cname,
                "value": round(val, 2),
                "pwin_pct": round(pw_pct, 1),
                "issues": issues,
            })

    # Composite Capture Effectiveness Score (0-100)
    score_parts = [
        min(100.0, win_rate_count * 2.0),  # 50%+ federal win rate = 100
        min(100.0, bp_roi_multiple * 2.5),  # 40x B&P ROI = 100
        100.0 if active_opps == 0 else max(0.0, ((active_opps - len(gate_gaps)) / active_opps) * 100.0),
    ]
    capture_roi_score = round(sum(score_parts) / len(score_parts), 1)

    return {
        "generated_at": now,
        "agency_filter": agency,
        "capture_roi_score": capture_roi_score,
        "capture_roi_grade": _letter_grade(capture_roi_score),
        "summary": {
            "decided_bids": decided,
            "won_count": won_n,
            "lost_count": lost_n,
            "win_rate_count_pct": win_rate_count,
            "win_rate_dollars_pct": win_rate_dollars,
            "won_value": round(won_val, 2),
            "lost_value": round(lost_val, 2),
            "total_bp_cost": round(total_bp, 2),
            "bp_roi_multiple": bp_roi_multiple,
            "avg_ptw_variance_pct": avg_ptw_delta,
            "active_opportunities": active_opps,
            "gate_review_gaps": len(gate_gaps),
        },
        "top_loss_reasons": sorted(
            [{"reason": k, "count": v} for k, v in loss_reasons.items()],
            key=lambda x: x["count"],
            reverse=True,
        ),
        "agency_breakdown": sorted(by_agency.values(), key=lambda x: x["won_value"], reverse=True),
        "gate_gaps": gate_gaps[:50],
    }


def render_capture_roi_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Enterprise Capture ROI, Win/Loss & Bid-Gate Audit — Grade {rep['capture_roi_grade']} ({rep['capture_roi_score']}%)",
        f"- Generated: {rep['generated_at']}",
        f"- Win Rate: **{s['win_rate_count_pct']}%** by count ({s['won_count']}W / {s['lost_count']}L) | **{s['win_rate_dollars_pct']}%** by dollar value (${s['won_value']:,.2f} won)",
        f"- B&P Capture ROI: **{s['bp_roi_multiple']}x** (${s['total_bp_cost']:,.2f} B&P invested) | Avg PTW Variance: {s['avg_ptw_variance_pct']}%",
        f"- Active Pipeline Gate Hygiene: {s['gate_review_gaps']} gate gaps across {s['active_opportunities']} active opportunities",
    ]
    if rep["top_loss_reasons"]:
        lines.extend(["", "## Top Loss Reasons (FAR 15.506 Debriefs)"])
        for lr in rep["top_loss_reasons"]:
            lines.append(f"- **{lr['reason']}**: {lr['count']}")
    if rep["gate_gaps"]:
        lines.extend(["", "## Bid/No-Bid Gate Review Alerts"])
        for g in rep["gate_gaps"]:
            lines.append(f"- `{g['number'] or g['opp_id']}` **{g['name']}** (${g['value']:,.0f}, Pwin {g['pwin_pct']}%): {'; '.join(g['issues'])}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/proposals/capture-roi-audit")
def api_proposals_capture_roi_audit(request: Request):
    apiq.authenticate(request, "proposals:read")
    p = request.query_params
    ag = str(p.get("agency") or "").strip()[:80]
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_capture_roi_audit(agency=ag)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_capture_roi_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-capture-roi-audit.md"'},
        )
    return JSONResponse(rep)


# ── v0.89: GWAC/IDIQ/GSA Vehicle Ceiling Auditor & Enterprise TCO/ROI Consolidation Proof-Pack ──

def build_vehicle_ceiling_audit(threshold_pct: float = 85.0) -> dict:
    """Audit GWAC/IDIQ/GSA MAS contract vehicle ceilings, funded burn %, headroom, and pending option exercise windows."""
    now = dt.datetime.now(dt.timezone.utc)
    now_s = now.strftime("%Y-%m-%d %H:%M:%S UTC")
    today = now.date()
    warn_pct = max(50.0, min(95.0, float(threshold_pct)))

    contracts = _safe_rows(
        "SELECT id, org_id, name, kind, start, end_date, value, status FROM fin_customer_contracts ORDER BY value DESC"
    )
    clins = _safe_rows("SELECT contract_id, clin, ceiling, funded FROM k_clins")
    options = _safe_rows("SELECT contract_id, option_year, status, exercise_by, value FROM k_options WHERE status='Pending'")

    clin_by_k: dict[int, list[dict]] = {}
    for cl in clins:
        clin_by_k.setdefault(int(cl["contract_id"]), []).append(cl)
    opt_by_k: dict[int, list[dict]] = {}
    for op in options:
        opt_by_k.setdefault(int(op["contract_id"]), []).append(op)

    vehicles = []
    alerts = []
    total_ceiling = 0.0
    total_funded = 0.0
    at_risk = 0

    for c in contracts:
        cid = int(c["id"])
        st = str(c.get("status") or "Active").strip()
        if st.lower() in ("closed", "terminated", "expired"):
            continue
        k_clins = clin_by_k.get(cid, [])
        ceil_val = sum(_safe_float(x.get("ceiling")) for x in k_clins) or _safe_float(c.get("value"))
        fund_val = sum(_safe_float(x.get("funded")) for x in k_clins)
        headroom = max(0.0, ceil_val - fund_val)
        util_pct = round((fund_val / ceil_val) * 100.0, 1) if ceil_val > 0 else 0.0
        total_ceiling += ceil_val
        total_funded += fund_val

        # Option deadlines <= 90d
        soon_opts = []
        for op in opt_by_k.get(cid, []):
            ex = str(op.get("exercise_by") or "")[:10]
            try:
                d_ex = dt.date.fromisoformat(ex)
                days_left = (d_ex - today).days
                if days_left <= 90:
                    soon_opts.append({"option_year": op.get("option_year"), "exercise_by": ex, "days_left": days_left})
            except Exception:
                pass

        severity = "ok"
        reasons = []
        if util_pct >= warn_pct:
            severity = "critical"
            reasons.append(f"Ceiling utilization {util_pct}% >= {warn_pct:.0f}% (mod/ceiling increase required)")
        elif util_pct >= max(50.0, warn_pct - 15.0):
            severity = "warning"
            reasons.append(f"Ceiling utilization {util_pct}% approaching threshold")
        if soon_opts:
            if severity == "ok":
                severity = "warning"
            reasons.append(f"{len(soon_opts)} pending option(s) due within 90 days")

        if severity != "ok":
            at_risk += 1
            alerts.append({"contract_id": cid, "name": c.get("name") or f"Contract #{cid}", "severity": severity, "reasons": reasons})

        vehicles.append({
            "contract_id": cid,
            "name": c.get("name") or f"Contract #{cid}",
            "kind": c.get("kind") or "IDIQ",
            "status": st,
            "ceiling": round(ceil_val, 2),
            "funded": round(fund_val, 2),
            "headroom": round(headroom, 2),
            "utilization_pct": util_pct,
            "clin_count": len(k_clins),
            "pending_options_90d": soon_opts,
            "severity": severity,
        })

    overall_util = round((total_funded / total_ceiling) * 100.0, 1) if total_ceiling > 0 else 0.0
    health_score = 100.0 if not vehicles else round(max(0.0, ((len(vehicles) - at_risk) / len(vehicles)) * 100.0), 1)
    return {
        "generated_at": now_s,
        "threshold_pct": warn_pct,
        "vehicle_health_score": health_score,
        "vehicle_health_grade": _letter_grade(health_score),
        "summary": {
            "active_vehicles": len(vehicles),
            "at_risk_vehicles": at_risk,
            "total_ceiling": round(total_ceiling, 2),
            "total_funded": round(total_funded, 2),
            "total_headroom": round(max(0.0, total_ceiling - total_funded), 2),
            "overall_utilization_pct": overall_util,
        },
        "alerts": alerts[:50],
        "vehicles": vehicles[:100],
    }


def render_vehicle_ceiling_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# GWAC / IDIQ / GSA Vehicle Ceiling & Headroom Audit — Grade {rep['vehicle_health_grade']} ({rep['vehicle_health_score']}%)",
        f"- Generated: {rep['generated_at']}",
        f"- Active Vehicles: **{s['active_vehicles']}** ({s['at_risk_vehicles']} at risk) | Overall Utilization: **{s['overall_utilization_pct']}%**",
        f"- Portfolio Ceiling: **${s['total_ceiling']:,.2f}** | Funded: **${s['total_funded']:,.2f}** | Remaining Headroom: **${s['total_headroom']:,.2f}**",
    ]
    if rep["alerts"]:
        lines.extend(["", "## Action Required"])
        for a in rep["alerts"]:
            lines.append(f"- **[{a['severity'].upper()}] {a['name']}**: {'; '.join(a['reasons'])}")
    return "\n".join(lines) + "\n"


_TCO_COUNT_SQL = {
    "assets": "SELECT COUNT(*) AS n FROM assets",
    "fin_customer_contracts": "SELECT COUNT(*) AS n FROM fin_customer_contracts",
    "bd_opps": "SELECT COUNT(*) AS n FROM bd_opps",
    "certs": "SELECT COUNT(*) AS n FROM certs",
}


def _table_count(tbl: str) -> int:
    sql = _TCO_COUNT_SQL.get(tbl)
    if not sql:
        return 0
    rows = _safe_rows(sql)
    return int(rows[0]["n"]) if rows else 0


def build_enterprise_tco_pack(seats: int = 25, firewalls: int = 10, servers: int = 50) -> dict:
    """Quantify annual tool-consolidation TCO & ROI replacing point tools with MMIT, backed by live instance inventory."""
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    live_assets = _table_count("assets")
    live_contracts = _table_count("fin_customer_contracts")
    live_opps = _table_count("bd_opps")
    live_certs = _table_count("certs")
    live_fws = max(int(firewalls), 1)
    live_srvs = max(int(servers), live_assets, 1)
    live_seats = max(int(seats), 1)

    # Conservative US enterprise/GovCon market reference ranges (USD/year)
    replaced_tools = [
        {"category": "Multi-Vendor Firewall Policy & HA/Compliance Auditor", "typical_annual_usd": round(live_fws * 1800.0, 2), "basis": f"{live_fws} firewalls x $1,800/yr"},
        {"category": "PKI & TLS Certificate Lifecycle / Auto-Renewal Platform", "typical_annual_usd": round(max(live_certs, 25) * 120.0 + 6000.0, 2), "basis": f"{max(live_certs, 25)} certs + base automation"},
        {"category": "CMMC L2 / FedRAMP / NIST 800-53 OSCAL GRC & POA&M Suite", "typical_annual_usd": 36000.0, "basis": "Mid-market federal GRC seat/tenant license"},
        {"category": "Enterprise CMDB, DCIM, Patch-SLA & Drift Management", "typical_annual_usd": round(live_srvs * 180.0, 2), "basis": f"{live_srvs} managed endpoints x $180/yr"},
        {"category": "GovCon Capture, Proposal BOE, EVM & CPARS Platform", "typical_annual_usd": round(live_seats * 1200.0, 2), "basis": f"{live_seats} BD/PM/finance users x $1,200/yr"},
        {"category": "Syslog/SIEM Telemetry & Threat-Intel EDL Aggregator", "typical_annual_usd": 18000.0, "basis": "Entry enterprise ingest & EDL feed bundle"},
    ]
    legacy_total = round(sum(t["typical_annual_usd"] for t in replaced_tools), 2)
    mmit_annual = round(max(12000.0, live_seats * 300.0), 2)
    annual_savings = round(max(0.0, legacy_total - mmit_annual), 2)
    savings_pct = round((annual_savings / legacy_total) * 100.0, 1) if legacy_total > 0 else 0.0
    payback_months = round((mmit_annual / (annual_savings / 12.0)), 1) if annual_savings > 0 else 0.0

    return {
        "generated_at": now_s,
        "sizing_inputs": {"seats": live_seats, "firewalls": live_fws, "servers_or_assets": live_srvs},
        "live_instance_proof": {
            "tracked_assets": live_assets,
            "tracked_contracts": live_contracts,
            "tracked_opportunities": live_opps,
            "tracked_certificates": live_certs,
            "offline_first_no_cdn": True,
            "federal_frameworks": ["NIST SP 800-53 Rev 5", "CMMC 2.0 Level 2", "FedRAMP", "FAR/DFARS", "EIA-748 EVM", "OMB M-21-31", "CISA BOD 23-02"],
        },
        "summary": {
            "legacy_point_tools_annual_usd": legacy_total,
            "mmit_consolidated_annual_usd": mmit_annual,
            "estimated_annual_savings_usd": annual_savings,
            "three_year_savings_usd": round(annual_savings * 3.0, 2),
            "cost_reduction_pct": savings_pct,
            "estimated_payback_months": payback_months,
            "tools_consolidated": len(replaced_tools),
        },
        "replaced_tool_breakdown": replaced_tools,
    }


def render_enterprise_tco_markdown(rep: dict) -> str:
    s = rep["summary"]
    p = rep["live_instance_proof"]
    lines = [
        f"# MMIT Enterprise Tool-Consolidation TCO & ROI Proof Pack",
        f"- Generated: {rep['generated_at']}",
        f"- Legacy Point-Tool Stack ({s['tools_consolidated']} tools): **${s['legacy_point_tools_annual_usd']:,.2f}/yr**",
        f"- Consolidated MMIT Annual Estimate: **${s['mmit_consolidated_annual_usd']:,.2f}/yr**",
        f"- **Estimated Annual Savings: ${s['estimated_annual_savings_usd']:,.2f}/yr ({s['cost_reduction_pct']}% reduction) | 3-Year Savings: ${s['three_year_savings_usd']:,.2f}**",
        f"- Live Instance Proof: {p['tracked_assets']} assets, {p['tracked_contracts']} contracts, {p['tracked_opportunities']} capture opps, {p['tracked_certificates']} certs",
        "",
        "## Replaced Point-Tool Breakdown",
    ]
    for t in rep["replaced_tool_breakdown"]:
        lines.append(f"- **{t['category']}**: ${t['typical_annual_usd']:,.2f}/yr ({t['basis']})")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/vehicle-ceiling-audit")
def api_contracts_vehicle_ceiling_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    try:
        thr = float(p.get("threshold_pct") or 85.0)
    except Exception:
        thr = 85.0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_vehicle_ceiling_audit(threshold_pct=thr)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_vehicle_ceiling_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-vehicle-ceiling-audit.md"'},
        )
    return JSONResponse(rep)


@router.get("/api/v1/exec/enterprise-tco-pack")
def api_exec_enterprise_tco_pack(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    def _gi(k: str, d: int) -> int:
        try:
            return max(1, min(100000, int(p.get(k) or d)))
        except Exception:
            return d
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_enterprise_tco_pack(seats=_gi("seats", 25), firewalls=_gi("firewalls", 10), servers=_gi("servers", 50))
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_enterprise_tco_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-enterprise-tco-pack.md"'},
        )
    return JSONResponse(rep)


# ── v0.90: Unified 1-Click Executive Buyer & Audit Readiness Dossier ──

def build_buyer_readiness_dossier(seats: int = 25, firewalls: int = 10, servers: int = 50) -> dict:
    """Aggregate GovCon scorecard, capture ROI, vehicle ceilings, teaming/OCI, and enterprise TCO into one C-suite dossier."""
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    scorecard = build_govcon_exec_scorecard()
    capture = build_capture_roi_audit()
    vehicles = build_vehicle_ceiling_audit()
    teaming = build_teaming_oci_audit()
    tco = build_enterprise_tco_pack(seats=seats, firewalls=firewalls, servers=servers)

    scores = [
        _safe_float(scorecard.get("overall_score")),
        _safe_float(capture.get("capture_roi_score")),
        _safe_float(vehicles.get("vehicle_health_score")),
        _safe_float(teaming.get("teaming_compliance_score")),
    ]
    composite = round(sum(scores) / len(scores), 1) if scores else 0.0

    return {
        "generated_at": now_s,
        "release_baseline": "0.90.0-beta.1",
        "overall_readiness_score": composite,
        "overall_readiness_grade": _letter_grade(composite),
        "pillars": {
            "govcon_exec_scorecard": {
                "score": scorecard.get("overall_score"),
                "grade": scorecard.get("overall_grade"),
                "summary": scorecard.get("summary", {}),
            },
            "capture_roi": {
                "score": capture.get("capture_roi_score"),
                "grade": capture.get("capture_roi_grade"),
                "summary": capture.get("summary", {}),
            },
            "vehicle_ceilings": {
                "score": vehicles.get("vehicle_health_score"),
                "grade": vehicles.get("vehicle_health_grade"),
                "summary": vehicles.get("summary", {}),
            },
            "teaming_oci": {
                "score": teaming.get("teaming_compliance_score"),
                "grade": teaming.get("teaming_compliance_grade"),
                "summary": teaming.get("summary", {}),
            },
            "enterprise_tco": {
                "summary": tco.get("summary", {}),
                "live_instance_proof": tco.get("live_instance_proof", {}),
            },
        },
        "standards_coverage": [
            "NIST SP 800-53 Rev 5 (LOW/MODERATE/HIGH OSCAL)",
            "CMMC 2.0 Level 2 & FedRAMP SSP/POA&M",
            "FAR / DFARS / eCFR Title 48 & Federal Register Watch",
            "DCAA Provisional Indirect Rates & EIA-748 EVM",
            "DCMA CPSR Subcontractor Flowdown & FAR 9.5 OCI",
            "FAR 15.305 CPARS & FAR 15.506 Win/Loss Debriefs",
            "NIST SP 800-52r2 PKI/TLS, SP 800-190 Containers, SP 800-34 HA/DR, OMB M-21-31 SIEM, CISA BOD 23-02",
        ],
    }


def render_buyer_readiness_markdown(d: dict) -> str:
    p = d["pillars"]
    tco_s = p["enterprise_tco"]["summary"]
    cap_s = p["capture_roi"]["summary"]
    veh_s = p["vehicle_ceilings"]["summary"]
    lines = [
        f"# MMIT {d['release_baseline']} — Executive Buyer & Audit Readiness Dossier",
        f"- Generated: {d['generated_at']}",
        f"- **Composite Enterprise Readiness: Grade {d['overall_readiness_grade']} ({d['overall_readiness_score']}%)**",
        "",
        "## Pillar Scorecard",
        f"- **GovCon Executive Scorecard**: Grade {p['govcon_exec_scorecard']['grade']} ({p['govcon_exec_scorecard']['score']}%)",
        f"- **Capture ROI & Bid-Gate Discipline**: Grade {p['capture_roi']['grade']} ({p['capture_roi']['score']}%) — Win Rate {cap_s.get('win_rate_count_pct', 0)}%, B&P ROI {cap_s.get('bp_roi_multiple', 0)}x",
        f"- **GWAC / IDIQ Vehicle Ceiling Health**: Grade {p['vehicle_ceilings']['grade']} ({p['vehicle_ceilings']['score']}%) — {veh_s.get('active_vehicles', 0)} active vehicles, ${veh_s.get('total_headroom', 0):,.2f} headroom",
        f"- **Teaming & FAR 9.5 OCI Compliance**: Grade {p['teaming_oci']['grade']} ({p['teaming_oci']['score']}%)",
        f"- **Tool-Consolidation TCO Savings**: **${tco_s.get('estimated_annual_savings_usd', 0):,.2f}/yr** ({tco_s.get('cost_reduction_pct', 0)}% reduction, ${tco_s.get('three_year_savings_usd', 0):,.2f} 3-year savings)",
        "",
        "## Federal & Enterprise Standards Coverage",
    ]
    for st in d["standards_coverage"]:
        lines.append(f"- {st}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/exec/buyer-readiness-dossier")
def api_exec_buyer_readiness_dossier(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    def _gi(k: str, d: int) -> int:
        try:
            return max(1, min(100000, int(p.get(k) or d)))
        except Exception:
            return d
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_buyer_readiness_dossier(seats=_gi("seats", 25), firewalls=_gi("firewalls", 10), servers=_gi("servers", 50))
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_buyer_readiness_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-v090-buyer-readiness-dossier.md"'},
        )
    return JSONResponse(rep)


# ── v0.91: Contract Transition-In/Out Milestone, Evidence & FAR/DFARS Clause Flowdown Auditor ──

def build_transition_clause_audit(contract_id: int = 0) -> dict:
    """Audit contract transition-in/out milestones (overdue, missing evidence), unack alerts, and mandatory FAR/DFARS clause flowdowns."""
    now = dt.datetime.now(dt.timezone.utc)
    now_s = now.strftime("%Y-%m-%d %H:%M:%S UTC")
    today = now.date()

    k_rows = _safe_rows("SELECT id, name, status FROM fin_customer_contracts")
    k_map = {int(r["id"]): str(r.get("name") or f"Contract #{r['id']}") for r in k_rows}

    t_rows = _safe_rows(
        "SELECT id, contract_id, phase, milestone, owner, due, status, evidence FROM k_transition ORDER BY due ASC, id ASC"
    )
    a_rows = _safe_rows("SELECT id, contract_id, kind, text, ts FROM k_alerts WHERE ack_by IS NULL ORDER BY id DESC")
    c_rows = _safe_rows(
        "SELECT cc.contract_id, k.number, k.title FROM k_contract_clauses cc JOIN k_clauses k ON k.id=cc.clause_id WHERE k.flowdown_required=1"
    )
    s_rows = _safe_rows("SELECT id, contract_id, sub_name, flowdowns, status FROM k_subs WHERE status='Active'")

    if contract_id > 0:
        t_rows = [r for r in t_rows if int(r["contract_id"]) == contract_id]
        a_rows = [r for r in a_rows if int(r.get("contract_id") or 0) == contract_id]
        c_rows = [r for r in c_rows if int(r["contract_id"]) == contract_id]
        s_rows = [r for r in s_rows if int(r["contract_id"]) == contract_id]

    total_ms = len(t_rows)
    completed = 0
    overdue = []
    due_soon = []
    missing_evidence = []

    for r in t_rows:
        st = str(r.get("status") or "Open").strip().lower()
        cid = int(r["contract_id"])
        cname = k_map.get(cid, f"Contract #{cid}")
        ev = str(r.get("evidence") or "").strip()
        due_s = str(r.get("due") or "")[:10]
        if st in ("done", "complete", "completed", "closed"):
            completed += 1
            if not ev:
                missing_evidence.append({
                    "id": int(r["id"]),
                    "contract_id": cid,
                    "contract_name": cname,
                    "phase": r.get("phase") or "",
                    "milestone": r.get("milestone") or "",
                    "issue": "Completed transition milestone missing documentary evidence link/note",
                })
            continue
        try:
            d_due = dt.date.fromisoformat(due_s)
            delta = (d_due - today).days
            if delta < 0:
                overdue.append({
                    "id": int(r["id"]),
                    "contract_id": cid,
                    "contract_name": cname,
                    "phase": r.get("phase") or "",
                    "milestone": r.get("milestone") or "",
                    "owner": r.get("owner") or "Unassigned",
                    "due": due_s,
                    "days_overdue": abs(delta),
                })
            elif delta <= 14:
                due_soon.append({
                    "id": int(r["id"]),
                    "contract_id": cid,
                    "contract_name": cname,
                    "phase": r.get("phase") or "",
                    "milestone": r.get("milestone") or "",
                    "due": due_s,
                    "days_left": delta,
                })
        except Exception:
            pass

    # Mandatory clause flowdown gap check
    req_by_k: dict[int, set[str]] = {}
    for cr in c_rows:
        req_by_k.setdefault(int(cr["contract_id"]), set()).add(str(cr["number"]))

    flowdown_gaps = []
    for sr in s_rows:
        cid = int(sr["contract_id"])
        req = req_by_k.get(cid, set())
        if not req:
            continue
        raw_fd = str(sr.get("flowdowns") or "[]")
        try:
            present = {str(x) for x in json.loads(raw_fd)}
        except Exception:
            present = set()
        missing = sorted(req - present)
        if missing:
            flowdown_gaps.append({
                "contract_id": cid,
                "contract_name": k_map.get(cid, f"Contract #{cid}"),
                "sub_name": sr.get("sub_name") or f"Sub #{sr['id']}",
                "missing_clauses": missing,
            })

    # Score (0-100)
    penalties = len(overdue) * 15.0 + len(missing_evidence) * 8.0 + len(flowdown_gaps) * 12.0 + min(20.0, len(a_rows) * 2.0)
    readiness_score = round(max(0.0, 100.0 - penalties), 1)

    return {
        "generated_at": now_s,
        "contract_id_filter": contract_id,
        "transition_readiness_score": readiness_score,
        "transition_readiness_grade": _letter_grade(readiness_score),
        "summary": {
            "total_milestones": total_ms,
            "completed_milestones": completed,
            "overdue_milestones": len(overdue),
            "due_within_14d": len(due_soon),
            "missing_evidence_count": len(missing_evidence),
            "mandatory_clause_flowdown_gaps": len(flowdown_gaps),
            "unacknowledged_alerts": len(a_rows),
        },
        "overdue": overdue[:50],
        "due_soon_14d": due_soon[:50],
        "missing_evidence": missing_evidence[:50],
        "flowdown_gaps": flowdown_gaps[:50],
    }


def render_transition_clause_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Contract Transition-In/Out & FAR/DFARS Clause Flowdown Audit — Grade {rep['transition_readiness_grade']} ({rep['transition_readiness_score']}%)",
        f"- Generated: {rep['generated_at']}",
        f"- Milestones: **{s['completed_milestones']}/{s['total_milestones']}** complete | **{s['overdue_milestones']}** overdue | **{s['due_within_14d']}** due within 14d | **{s['missing_evidence_count']}** missing evidence",
        f"- Mandatory Clause Flowdown Gaps: **{s['mandatory_clause_flowdown_gaps']}** | Unacknowledged Contract Alerts: **{s['unacknowledged_alerts']}**",
    ]
    if rep["overdue"]:
        lines.extend(["", "## Overdue Transition Milestones"])
        for o in rep["overdue"]:
            lines.append(f"- **{o['contract_name']}** [{o['phase']}] {o['milestone']} — due `{o['due']}` ({o['days_overdue']}d overdue, owner: {o['owner']})")
    if rep["flowdown_gaps"]:
        lines.extend(["", "## Subcontractor Mandatory Clause Flowdown Gaps"])
        for g in rep["flowdown_gaps"]:
            lines.append(f"- **{g['contract_name']}** -> `{g['sub_name']}` missing: {', '.join(g['missing_clauses'])}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/transition-clause-audit")
def api_contracts_transition_clause_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    try:
        cid = max(0, int(p.get("contract_id") or 0))
    except Exception:
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_transition_clause_audit(contract_id=cid)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_transition_clause_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-transition-clause-audit.md"'},
        )
    return JSONResponse(rep)


# ── v0.92: RFP Section L/M Compliance Matrix & GAO Bid-Protest Risk Auditor ──

def build_rfp_compliance_matrix_audit(opp_id: int = 0) -> dict:
    """Audit active proposal RFP Section L/M compliance matrices (bd_requirements) & pricing completeness (bd_pricing) for disqualification risk."""
    now = dt.datetime.now(dt.timezone.utc)
    now_s = now.strftime("%Y-%m-%d %H:%M:%S UTC")
    today = now.date()

    opps = _safe_rows(
        "SELECT id, number, name, customer_name, stage, est_value, due_ts FROM bd_opps ORDER BY est_value DESC"
    )
    reqs = _safe_rows(
        "SELECT id, opp_id, ref, text, req_type, response_status, owner, response FROM bd_requirements ORDER BY opp_id, sort, id"
    )
    prices = _safe_rows("SELECT id, opp_id, category, qty, unit_cost FROM bd_pricing")

    req_by_opp: dict[int, list[dict]] = {}
    for r in reqs:
        req_by_opp.setdefault(int(r["opp_id"]), []).append(r)
    price_by_opp: dict[int, list[dict]] = {}
    for pr in prices:
        price_by_opp.setdefault(int(pr["opp_id"]), []).append(pr)

    audited = []
    critical_risks = []
    total_must = 0
    total_must_done = 0

    for o in opps:
        oid = int(o["id"])
        if opp_id > 0 and oid != opp_id:
            continue
        st = str(o.get("stage") or "").strip().lower()
        if opp_id == 0 and st in ("won", "lost", "closed", "no-bid"):
            continue
        o_reqs = req_by_opp.get(oid, [])
        o_prices = price_by_opp.get(oid, [])
        must_reqs = [r for r in o_reqs if str(r.get("req_type") or "Must").strip().lower() in ("must", "shall", "mandatory")]
        done_statuses = ("complete", "completed", "done", "reviewed", "final", "approved")
        must_done = [
            r for r in must_reqs
            if str(r.get("response_status") or "").strip().lower() in done_statuses and str(r.get("response") or "").strip()
        ]
        unassigned = [r for r in must_reqs if not str(r.get("owner") or "").strip()]
        zero_price = [p for p in o_prices if _safe_float(p.get("unit_cost")) <= 0]

        total_must += len(must_reqs)
        total_must_done += len(must_done)
        rate_pct = round((len(must_done) / len(must_reqs)) * 100.0, 1) if must_reqs else 0.0

        days_to_due = None
        due_s = str(o.get("due_ts") or "")[:10]
        try:
            days_to_due = (dt.date.fromisoformat(due_s) - today).days
        except Exception:
            pass

        issues = []
        if not o_reqs:
            issues.append("No Section L/M compliance matrix shredded yet")
        elif rate_pct < 90.0:
            issues.append(f"Mandatory requirement coverage {rate_pct}% ({len(must_done)}/{len(must_reqs)} complete)")
        if unassigned:
            issues.append(f"{len(unassigned)} mandatory requirement(s) missing an owner")
        if not o_prices:
            issues.append("No BOE / pricing lines entered")
        elif zero_price:
            issues.append(f"{len(zero_price)} pricing line(s) have $0 unit cost")

        risk = "low"
        if (days_to_due is not None and days_to_due <= 14 and rate_pct < 90.0) or (not o_reqs and _safe_float(o.get("est_value")) >= 1000000.0):
            risk = "critical"
        elif issues:
            risk = "medium"

        entry = {
            "opp_id": oid,
            "number": o.get("number") or "",
            "name": o.get("name") or f"Opp #{oid}",
            "customer_name": o.get("customer_name") or "",
            "stage": o.get("stage") or "",
            "est_value": round(_safe_float(o.get("est_value")), 2),
            "due_date": due_s,
            "days_to_due": days_to_due,
            "total_requirements": len(o_reqs),
            "mandatory_count": len(must_reqs),
            "mandatory_complete": len(must_done),
            "mandatory_coverage_pct": rate_pct,
            "unassigned_mandatory": len(unassigned),
            "pricing_lines": len(o_prices),
            "zero_cost_pricing_lines": len(zero_price),
            "disqualification_risk": risk,
            "issues": issues,
        }
        audited.append(entry)
        if risk == "critical":
            critical_risks.append(entry)

    overall_rate = round((total_must_done / total_must) * 100.0, 1) if total_must > 0 else 100.0
    score = round(max(0.0, overall_rate - len(critical_risks) * 10.0), 1)
    return {
        "generated_at": now_s,
        "opp_id_filter": opp_id,
        "compliance_matrix_score": score,
        "compliance_matrix_grade": _letter_grade(score),
        "summary": {
            "active_proposals_audited": len(audited),
            "critical_disqualification_risks": len(critical_risks),
            "total_mandatory_requirements": total_must,
            "completed_mandatory_requirements": total_must_done,
            "overall_mandatory_coverage_pct": overall_rate,
        },
        "critical_risks": critical_risks[:25],
        "proposals": audited[:50],
    }


def render_rfp_compliance_matrix_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# RFP Section L/M Compliance Matrix & Bid-Protest Risk Audit — Grade {rep['compliance_matrix_grade']} ({rep['compliance_matrix_score']}%)",
        f"- Generated: {rep['generated_at']}",
        f"- Proposals Audited: **{s['active_proposals_audited']}** | Critical Disqualification Risks: **{s['critical_disqualification_risks']}**",
        f"- Mandatory Requirement Coverage: **{s['overall_mandatory_coverage_pct']}%** ({s['completed_mandatory_requirements']}/{s['total_mandatory_requirements']} complete)",
    ]
    if rep["critical_risks"]:
        lines.extend(["", "## Critical Red-Team / Disqualification Risks"])
        for c in rep["critical_risks"]:
            lines.append(f"- `{c['number'] or c['opp_id']}` **{c['name']}** (due `{c['due_date'] or 'TBD'}`, coverage {c['mandatory_coverage_pct']}%): {'; '.join(c['issues'])}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/proposals/compliance-matrix-audit")
def api_proposals_compliance_matrix_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    try:
        oid = max(0, int(p.get("opp_id") or 0))
    except Exception:
        oid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_rfp_compliance_matrix_audit(opp_id=oid)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_rfp_compliance_matrix_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-rfp-compliance-matrix-audit.md"'},
        )
    return JSONResponse(rep)

# ── v0.93: DCAA Monthly CLIN Burn-Rate, Funding-Runway & FAR 52.232-22 LoF Forecaster ──

def build_burn_runway_forecast(contract_id: int = 0) -> dict:
    """Forecast CLIN monthly burn rate, remaining funding runway (months), and FAR 52.232-22 75%/60-day LoF notification alerts."""
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    k_rows = _safe_rows("SELECT id, name, status FROM fin_customer_contracts")
    k_map = {int(r["id"]): str(r.get("name") or f"Contract #{r['id']}") for r in k_rows}
    clins = _safe_rows("SELECT id, contract_id, clin, description, ceiling, funded FROM k_clins ORDER BY contract_id, clin")
    burns = _safe_rows("SELECT contract_id, clin_id, month, amount FROM k_burn ORDER BY month ASC")

    burn_by_clin: dict[int, dict[str, float]] = {}
    for b in burns:
        cid = int(b["clin_id"])
        mo = str(b.get("month") or "")[:7]
        if not mo:
            continue
        m_map = burn_by_clin.setdefault(cid, {})
        m_map[mo] = round(m_map.get(mo, 0.0) + _safe_float(b.get("amount")), 2)

    items = []
    lof_alerts = []
    total_funded = 0.0
    total_burned = 0.0

    for cl in clins:
        kid = int(cl["contract_id"])
        if contract_id > 0 and kid != contract_id:
            continue
        clid = int(cl["id"])
        funded = _safe_float(cl.get("funded"))
        ceiling = _safe_float(cl.get("ceiling"))
        m_map = burn_by_clin.get(clid, {})
        burned = round(sum(m_map.values()), 2)
        remaining = round(max(0.0, funded - burned), 2)
        burn_pct = round((burned / funded) * 100.0, 1) if funded > 0 else 0.0
        months_active = len(m_map)
        avg_monthly = round(burned / months_active, 2) if months_active > 0 else 0.0
        runway_months = round(remaining / avg_monthly, 1) if avg_monthly > 0 else (99.9 if remaining > 0 else 0.0)

        total_funded += funded
        total_burned += burned

        reasons = []
        severity = "ok"
        if funded > 0 and burn_pct >= 75.0:
            severity = "critical"
            reasons.append(f"FAR 52.232-22 LoF trigger: {burn_pct}% of funded allotment expended (>=75%)")
        if avg_monthly > 0 and runway_months < 2.0:
            severity = "critical"
            reasons.append(f"Funding exhaustion in {runway_months} months (<60-day CO notice window)")
        elif avg_monthly > 0 and runway_months < 3.5:
            if severity == "ok":
                severity = "warning"
            reasons.append(f"Approaching CO funding notice window ({runway_months} months runway)")

        entry = {
            "clin_id": clid,
            "contract_id": kid,
            "contract_name": k_map.get(kid, f"Contract #{kid}"),
            "clin": cl.get("clin") or "",
            "description": cl.get("description") or "",
            "ceiling": round(ceiling, 2),
            "funded": round(funded, 2),
            "total_burned": burned,
            "remaining_funded": remaining,
            "funded_burn_pct": burn_pct,
            "avg_monthly_burn": avg_monthly,
            "runway_months": runway_months,
            "severity": severity,
            "reasons": reasons,
        }
        items.append(entry)
        if severity != "ok":
            lof_alerts.append(entry)

    crit_n = sum(1 for x in lof_alerts if x["severity"] == "critical")
    health = 100.0 if not items else round(max(0.0, ((len(items) - crit_n) / len(items)) * 100.0), 1)
    return {
        "generated_at": now_s,
        "contract_id_filter": contract_id,
        "funding_runway_score": health,
        "funding_runway_grade": _letter_grade(health),
        "summary": {
            "clins_analyzed": len(items),
            "critical_lof_notices": crit_n,
            "warning_clins": sum(1 for x in lof_alerts if x["severity"] == "warning"),
            "total_funded": round(total_funded, 2),
            "total_burned": round(total_burned, 2),
            "total_remaining_funded": round(max(0.0, total_funded - total_burned), 2),
        },
        "lof_alerts": lof_alerts[:50],
        "clins": items[:100],
    }


def render_burn_runway_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# DCAA Monthly Burn-Rate & FAR 52.232-22 Funding Runway Forecast — Grade {rep['funding_runway_grade']} ({rep['funding_runway_score']}%)",
        f"- Generated: {rep['generated_at']}",
        f"- CLINs Analyzed: **{s['clins_analyzed']}** | Critical FAR 52.232-22 Notices: **{s['critical_lof_notices']}** | Warnings: **{s['warning_clins']}**",
        f"- Portfolio Funded: **${s['total_funded']:,.2f}** | Burned: **${s['total_burned']:,.2f}** | Remaining: **${s['total_remaining_funded']:,.2f}**",
    ]
    if rep["lof_alerts"]:
        lines.extend(["", "## FAR 52.232-22 Limitation-of-Funds Alerts"])
        for a in rep["lof_alerts"]:
            lines.append(f"- **[{a['severity'].upper()}] {a['contract_name']} CLIN `{a['clin']}`**: {a['funded_burn_pct']}% burned, {a['runway_months']} mo runway — {'; '.join(a['reasons'])}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/burn-runway-forecast")
def api_contracts_burn_runway_forecast(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    try:
        cid = max(0, int(p.get("contract_id") or 0))
    except Exception:
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_burn_runway_forecast(contract_id=cid)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_burn_runway_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-burn-runway-forecast.md"'},
        )
    return JSONResponse(rep)

def build_wrap_rate_pricing_audit(opp_id: int = 0) -> dict:
    """Audit proposal BOE pricing lines (bd_pricing) for effective wrap/markup, TINA excessive ODC markup, low-margin labor, and est_value variance."""
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    opps = _safe_rows("SELECT id, number, name, customer_name, stage, est_value FROM bd_opps ORDER BY est_value DESC")
    lines = _safe_rows("SELECT id, opp_id, category, description, qty, unit_cost, markup_pct, source FROM bd_pricing")

    by_opp: dict[int, list[dict]] = {}
    for ln in lines:
        by_opp.setdefault(int(ln["opp_id"]), []).append(ln)

    results = []
    flagged = []
    total_direct = 0.0
    total_bid = 0.0

    for o in opps:
        oid = int(o["id"])
        if opp_id > 0 and oid != opp_id:
            continue
        o_lines = by_opp.get(oid, [])
        if not o_lines:
            continue
        direct_sum = 0.0
        bid_sum = 0.0
        issues = []
        tina_flags = 0
        low_margin_flags = 0

        for ln in o_lines:
            qty = _safe_float(ln.get("qty")) or 1.0
            uc = _safe_float(ln.get("unit_cost"))
            mk = _safe_float(ln.get("markup_pct"))
            cat = str(ln.get("category") or "Labor").strip().lower()
            ext_direct = qty * uc
            ext_bid = ext_direct * (1.0 + mk / 100.0)
            direct_sum += ext_direct
            bid_sum += ext_bid

            if cat in ("odc", "materials", "hardware", "subcontract", "travel") and mk > 45.0:
                tina_flags += 1
            if cat == "labor" and uc > 0 and mk < 5.0:
                low_margin_flags += 1

        total_direct += direct_sum
        total_bid += bid_sum
        eff_markup = round(((bid_sum - direct_sum) / direct_sum) * 100.0, 1) if direct_sum > 0 else 0.0
        gross_margin = round(((bid_sum - direct_sum) / bid_sum) * 100.0, 1) if bid_sum > 0 else 0.0
        est_v = _safe_float(o.get("est_value"))
        val_var = round(((bid_sum - est_v) / est_v) * 100.0, 1) if est_v > 0 else 0.0

        if tina_flags:
            issues.append(f"{tina_flags} ODC/material line(s) exceed 45% markup (FAR 15.403-4 TINA / DCAA scrutiny risk)")
        if low_margin_flags:
            issues.append(f"{low_margin_flags} labor line(s) below 5% fee/markup floor (margin erosion risk)")
        if est_v > 0 and abs(val_var) > 25.0:
            issues.append(f"BOE total (${bid_sum:,.0f}) deviates {val_var:+.1f}% from pipeline est_value (${est_v:,.0f})")

        severity = "critical" if tina_flags else ("warning" if issues else "ok")
        entry = {
            "opp_id": oid,
            "number": o.get("number") or "",
            "name": o.get("name") or f"Opp #{oid}",
            "customer_name": o.get("customer_name") or "",
            "line_count": len(o_lines),
            "direct_cost": round(direct_sum, 2),
            "total_bid_price": round(bid_sum, 2),
            "effective_markup_pct": eff_markup,
            "gross_margin_pct": gross_margin,
            "est_value": round(est_v, 2),
            "boe_vs_est_variance_pct": val_var,
            "severity": severity,
            "issues": issues,
        }
        results.append(entry)
        if issues:
            flagged.append(entry)

    score = 100.0 if not results else round(max(0.0, ((len(results) - len(flagged)) / len(results)) * 100.0), 1)
    return {
        "generated_at": now_s,
        "opp_id_filter": opp_id,
        "pricing_integrity_score": score,
        "pricing_integrity_grade": _letter_grade(score),
        "summary": {
            "priced_proposals": len(results),
            "flagged_proposals": len(flagged),
            "portfolio_direct_cost": round(total_direct, 2),
            "portfolio_bid_price": round(total_bid, 2),
            "portfolio_effective_markup_pct": round(((total_bid - total_direct) / total_direct) * 100.0, 1) if total_direct > 0 else 0.0,
        },
        "flagged": flagged[:50],
        "proposals": results[:50],
    }


def render_wrap_rate_pricing_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# DCAA Wrap-Rate, Margin & FAR 15.403-4 TINA Pricing Audit — Grade {rep['pricing_integrity_grade']} ({rep['pricing_integrity_score']}%)",
        f"- Generated: {rep['generated_at']}",
        f"- Priced Proposals: **{s['priced_proposals']}** ({s['flagged_proposals']} flagged) | Portfolio Markup: **{s['portfolio_effective_markup_pct']}%**",
        f"- Portfolio Direct Cost: **${s['portfolio_direct_cost']:,.2f}** | Total Bid Price: **${s['portfolio_bid_price']:,.2f}**",
    ]
    if rep["flagged"]:
        lines.extend(["", "## Flagged Pricing & TINA Alerts"])
        for f in rep["flagged"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['name']}** (${f['total_bid_price']:,.0f}, markup {f['effective_markup_pct']}%): {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/wrap-rate-pricing-audit")
def api_contracts_wrap_rate_pricing_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    try:
        oid = max(0, int(p.get("opp_id") or 0))
    except Exception:
        oid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_wrap_rate_pricing_audit(opp_id=oid)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_wrap_rate_pricing_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-wrap-rate-pricing-audit.md"'},
        )
    return JSONResponse(rep)

def build_board_risk_register(limit: int = 25) -> dict:
    """Synthesize live CRITICAL/HIGH/MEDIUM risks across FAR 52.232-22 burn, vehicle ceilings, RFP compliance, transition/flowdowns & teaming/OCI."""
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    cap = max(5, min(100, int(limit)))

    burn = build_burn_runway_forecast()
    veh = build_vehicle_ceiling_audit()
    rfp = build_rfp_compliance_matrix_audit()
    trans = build_transition_clause_audit()
    team = build_teaming_oci_audit()

    risks = []
    for a in burn.get("lof_alerts", []):
        risks.append({
            "severity": "CRITICAL" if a.get("severity") == "critical" else "HIGH",
            "domain": "Contract Funding (FAR 52.232-22)",
            "subject": f"{a.get('contract_name', '')} CLIN {a.get('clin', '')}".strip(),
            "detail": "; ".join(a.get("reasons") or []),
            "remediation": "Submit Contracting Officer Limitation-of-Funds notice and request incremental funding mod.",
        })
    for a in veh.get("alerts", []):
        risks.append({
            "severity": "CRITICAL" if a.get("severity") == "critical" else "MEDIUM",
            "domain": "Vehicle Ceiling & Options",
            "subject": a.get("name") or "",
            "detail": "; ".join(a.get("reasons") or []),
            "remediation": "Initiate ceiling modification or option-year exercise coordination with CO.",
        })
    for c in rfp.get("critical_risks", []):
        risks.append({
            "severity": "CRITICAL",
            "domain": "Proposal / GAO Protest Risk",
            "subject": c.get("name") or "",
            "detail": "; ".join(c.get("issues") or []),
            "remediation": "Assign owners and close mandatory Section L/M requirements before Red Team review.",
        })
    for o in trans.get("overdue", []):
        risks.append({
            "severity": "HIGH",
            "domain": "Contract Transition / CDRL",
            "subject": f"{o.get('contract_name', '')} — {o.get('milestone', '')}",
            "detail": f"Overdue by {o.get('days_overdue', 0)} days (due {o.get('due', '')})",
            "remediation": "Escalate to Program Manager and upload completion evidence for COR sign-off.",
        })
    for g in trans.get("flowdown_gaps", []):
        risks.append({
            "severity": "HIGH",
            "domain": "FAR/DFARS Subcontractor Flowdown",
            "subject": f"{g.get('contract_name', '')} -> {g.get('sub_name', '')}",
            "detail": f"Missing mandatory clauses: {', '.join(g.get('missing_clauses') or [])}",
            "remediation": "Execute subcontract modification incorporating mandatory cyber/FAR flowdown clauses.",
        })
    for f in team.get("findings", []):
        risks.append({
            "severity": "CRITICAL" if str(f.get("severity") or "").lower() == "critical" else "HIGH",
            "domain": "Teaming & FAR 9.5 OCI",
            "subject": f.get("partner_name") or f.get("title") or "Teaming Finding",
            "detail": f.get("message") or f.get("issue") or "",
            "remediation": "Review FAR 52.219-14 workshare limits, SAM.gov UEI status, or OCI mitigation plan.",
        })

    rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    risks.sort(key=lambda x: (rank.get(x["severity"], 9), x["domain"], x["subject"]))

    crit_n = sum(1 for r in risks if r["severity"] == "CRITICAL")
    high_n = sum(1 for r in risks if r["severity"] == "HIGH")
    med_n = sum(1 for r in risks if r["severity"] == "MEDIUM")
    score = round(max(0.0, 100.0 - crit_n * 12.0 - high_n * 6.0 - med_n * 3.0), 1)

    return {
        "generated_at": now_s,
        "enterprise_risk_score": score,
        "enterprise_risk_grade": _letter_grade(score),
        "summary": {
            "total_open_risks": len(risks),
            "critical_count": crit_n,
            "high_count": high_n,
            "medium_count": med_n,
            "domains_monitored": 6,
        },
        "risks": risks[:cap],
    }


def render_board_risk_register_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Enterprise & GovCon Board Risk Register — Grade {rep['enterprise_risk_grade']} ({rep['enterprise_risk_score']}%)",
        f"- Generated: {rep['generated_at']}",
        f"- Open Risks: **{s['total_open_risks']}** (**{s['critical_count']} CRITICAL**, **{s['high_count']} HIGH**, **{s['medium_count']} MEDIUM**) across {s['domains_monitored']} domains",
    ]
    if rep["risks"]:
        lines.extend(["", "## Prioritized Executive Action Items"])
        for r in rep["risks"]:
            lines.append(f"- **[{r['severity']}] {r['domain']} — {r['subject']}**: {r['detail']} *(Action: {r['remediation']})*")
    else:
        lines.extend(["", "No open CRITICAL, HIGH, or MEDIUM GovCon/enterprise risks detected."])
    return "\n".join(lines) + "\n"


@router.get("/api/v1/exec/board-risk-register")
def api_exec_board_risk_register(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    try:
        lim = max(5, min(100, int(p.get("limit") or 25)))
    except Exception:
        lim = 25
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_board_risk_register(limit=lim)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_board_risk_register_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-board-risk-register.md"'},
        )
    return JSONResponse(rep)

# ── v0.96: DFARS 252.245-7003 / FAR Part 45 GFP & CAP Accountability, IUID & DCMA PMSA Readiness Auditor ──


GFP_REFERENCES = [
    {"citation": "FAR 52.245-1", "title": "Government Property", "relevance": "Contractor property management system: records, custodianship, physical inventory, and loss/theft/damage/destruction reporting"},
    {"citation": "DFARS 252.245-7003", "title": "Contractor Property Management System Administration", "relevance": "DCMA Property Management System Analysis (PMSA) of the contractor property system"},
    {"citation": "DFARS 252.211-7003", "title": "Item Unique Identification and Valuation", "relevance": "IUID marking for Government-furnished and qualifying delivered items (unit acquisition cost >= $5,000)"},
    {"citation": "DFARS 252.242-7005", "title": "Contractor Business Systems", "relevance": "Payment withholding when a contractor business system, including the property management system, has significant deficiencies"},
    {"citation": "FAR 45.6", "title": "Reporting, Reutilization, and Disposal", "relevance": "Plant clearance and disposition of excess Government property (PCARSS) at contract completion"},
]

_GFP_ACTIVE = ("active", "excess_pcarss_pending")


def ensure_gfp_table() -> None:
    try:
        with conn() as c:
            c.executescript(GFP_SCHEMA)
    except Exception:
        pass


def _gfp_parse_ts(s):
    s = str(s or "").strip()
    if not s:
        return None
    try:
        return dt.date.fromisoformat(s[:10])
    except ValueError:
        return None


def build_gfp_property_audit(contract_id: int = 0, inventory_max_age_days: int = 365) -> dict:
    """Audit GFP/CAP/GFE/GFM accountability for DFARS 252.245-7003 DCMA PMSA readiness."""
    ensure_gfp_table()
    now = dt.datetime.now(dt.timezone.utc)
    now_s = now.strftime("%Y-%m-%d %H:%M:%S UTC")
    today = now.date()
    max_age = max(1, int(inventory_max_age_days or 365))

    items = _safe_rows(
        "SELECT id, org_id, contract_id, asset_id, property_tag, iuid, serial_number, property_type, description, unit_value, "
        "custodian, location, condition_code, last_inventory_ts, ltdd_status, disposition_status, notes FROM k_gfp_property ORDER BY contract_id, id"
    )
    contracts = _safe_rows("SELECT id, name, contract_no, status, pop_end, end_date FROM fin_customer_contracts")
    cmap = {int(r["id"]): r for r in contracts}
    asset_ids = {int(r["id"]) for r in _safe_rows("SELECT id FROM assets")}

    if contract_id > 0:
        items = [r for r in items if int(r.get("contract_id") or 0) == contract_id]

    findings: list[dict] = []

    def add(item, severity, code, detail, clause):
        cid = int(item.get("contract_id") or 0)
        c = cmap.get(cid) or {}
        findings.append({
            "severity": severity,
            "code": code,
            "item_id": int(item["id"]),
            "property_tag": str(item.get("property_tag") or ""),
            "property_type": str(item.get("property_type") or "GFP"),
            "description": str(item.get("description") or ""),
            "contract_id": cid or None,
            "contract_name": str(c.get("name") or (f"Contract #{cid}" if cid else "Unassigned")),
            "detail": detail,
            "clause": clause,
        })

    total_value = 0.0
    active_count = 0
    itam_linked = 0
    itam_matched = 0
    by_type: dict[str, int] = {}
    by_contract: dict[int, dict] = {}

    for it in items:
        val = _safe_float(it.get("unit_value"))
        total_value += val
        ptype = str(it.get("property_type") or "GFP").strip().upper() or "GFP"
        by_type[ptype] = by_type.get(ptype, 0) + 1
        disp = str(it.get("disposition_status") or "active").strip().lower()
        cond = str(it.get("condition_code") or "A").strip().upper()
        ltdd = str(it.get("ltdd_status") or "none").strip().lower()
        in_custody = disp in _GFP_ACTIVE
        if in_custody:
            active_count += 1
        cid = int(it.get("contract_id") or 0)
        c = cmap.get(cid) or {}
        bc = by_contract.setdefault(cid, {
            "contract_id": cid or None,
            "contract_no": str(c.get("contract_no") or ""),
            "contract_name": str(c.get("name") or (f"Contract #{cid}" if cid else "Unassigned")),
            "contract_status": str(c.get("status") or ""),
            "pop_end": str(c.get("pop_end") or c.get("end_date") or "")[:10],
            "items": 0, "active_items": 0, "total_value": 0.0, "itam_linked": 0,
            "critical": 0, "high": 0, "medium": 0,
        })
        bc["items"] += 1
        bc["total_value"] += val
        if in_custody:
            bc["active_items"] += 1

        aid = it.get("asset_id")
        try:
            aid_i = int(aid) if aid is not None and str(aid).strip() != "" else 0
        except (TypeError, ValueError):
            aid_i = 0
        if aid_i > 0:
            itam_linked += 1
            bc["itam_linked"] += 1
            if aid_i in asset_ids:
                itam_matched += 1

        # a) IUID
        if val >= 5000.0 and not str(it.get("iuid") or "").strip():
            add(it, "HIGH", "missing_iuid", f"Unit value ${val:,.2f} >= $5,000 but no IUID recorded", "DFARS 252.211-7003")

        # b) Annual physical inventory
        if in_custody:
            inv = _gfp_parse_ts(it.get("last_inventory_ts"))
            if inv is None:
                add(it, "HIGH", "overdue_physical_inventory", "No valid last physical inventory date recorded", "FAR 52.245-1(f)(1)(iv)")
            else:
                age = (today - inv).days
                if age > max_age:
                    add(it, "HIGH", "overdue_physical_inventory", f"Last physical inventory {inv.isoformat()} is {age} days old (limit {max_age})", "FAR 52.245-1(f)(1)(iv)")

        # c) LTDD
        if (cond == "L" or ltdd == "open") and ltdd not in ("reported_dcma", "resolved"):
            add(it, "CRITICAL", "unreported_ltdd", f"Lost/theft/damage/destruction not reported to the Property Administrator (condition {cond}, LTDD status {ltdd})", "FAR 52.245-1(f)(1)(vi)")

        # d) Custody & location
        if in_custody:
            missing = [k for k in ("custodian", "location") if not str(it.get(k) or "").strip()]
            if missing:
                add(it, "MEDIUM", "missing_custody_record", "Missing " + " and ".join(missing) + " on property record", "FAR 52.245-1(f)(1)(iii)")

        # e) Closeout / plant clearance
        if in_custody and cid and c:
            st = str(c.get("status") or "").strip().lower()
            reason = ""
            if st in ("closed", "complete", "completed", "closeout", "closed-out"):
                reason = f"contract status is {c.get('status')}"
            else:
                pe = _gfp_parse_ts(c.get("pop_end") or c.get("end_date"))
                if pe is not None:
                    days_left = (pe - today).days
                    if days_left < 0:
                        reason = f"period of performance ended {abs(days_left)} days ago ({pe.isoformat()})"
                    elif days_left <= 90:
                        reason = f"period of performance ends in {days_left} days ({pe.isoformat()})"
            if reason:
                add(it, "HIGH", "closeout_disposition_overdue", f"Item still {disp} but {reason}; submit plant clearance / PCARSS disposition", "FAR 45.6")

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["contract_id"] or 0, f["item_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    for f in findings:
        bc = by_contract.get(int(f["contract_id"] or 0))
        if bc is not None:
            bc[f["severity"].lower()] += 1

    score = max(0.0, min(100.0, 100.0 - 20.0 * crit - 10.0 * high - 4.0 * med))
    score = round(score, 1)
    if crit > 0 or score < 60:
        status, exposure = "withholding_risk", 10
    elif high > 0 or score < 90:
        status, exposure = "deficiency_risk", 5
    else:
        status, exposure = "compliant", 0

    plan_text = {
        "unreported_ltdd": "Report each open loss, theft, damage or destruction case to the Property Administrator / DCMA immediately and document the investigation outcome.",
        "missing_iuid": "Assign and mark IUID (UII) on every GFP/CAP item with unit acquisition cost of $5,000 or more and register it in the IUID Registry.",
        "overdue_physical_inventory": "Complete the physical inventory of active Government property, reconcile to the property records, and record the inventory date.",
        "closeout_disposition_overdue": "Submit plant clearance inventory schedules in PCARSS for excess property on contracts at or near completion and record disposition.",
        "missing_custody_record": "Record the responsible custodian and physical location for every active property item.",
    }
    remediation = []
    for code in ("unreported_ltdd", "missing_iuid", "overdue_physical_inventory", "closeout_disposition_overdue", "missing_custody_record"):
        hits = [f for f in findings if f["code"] == code]
        if hits:
            remediation.append({
                "priority": len(remediation) + 1,
                "code": code,
                "severity": hits[0]["severity"],
                "affected_items": len(hits),
                "property_tags": [h["property_tag"] for h in hits][:25],
                "action": plan_text[code],
                "clause": hits[0]["clause"],
            })

    contracts_out = []
    for bc in sorted(by_contract.values(), key=lambda x: (x["contract_id"] or 0)):
        bc["total_value"] = round(bc["total_value"], 2)
        contracts_out.append(bc)

    return {
        "generated_at": now_s,
        "contract_id_filter": contract_id or None,
        "inventory_max_age_days": max_age,
        "pmsa_score": score,
        "grade": _letter_grade(score),
        "pmsa_status": status,
        "dfars_withholding_exposure_pct": exposure,
        "summary": {
            "total_items": len(items),
            "active_items": active_count,
            "total_acquisition_value": round(total_value, 2),
            "by_property_type": by_type,
            "contracts_with_property": len([k for k in by_contract if k]),
            "itam_linked_count": itam_linked,
            "itam_matched_assets": itam_matched,
            "findings_total": len(findings),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
            "missing_iuid": sum(1 for f in findings if f["code"] == "missing_iuid"),
            "overdue_physical_inventory": sum(1 for f in findings if f["code"] == "overdue_physical_inventory"),
            "unreported_ltdd": crit and sum(1 for f in findings if f["code"] == "unreported_ltdd") or 0,
            "missing_custody_record": sum(1 for f in findings if f["code"] == "missing_custody_record"),
            "closeout_disposition_overdue": sum(1 for f in findings if f["code"] == "closeout_disposition_overdue"),
        },
        "by_contract": contracts_out,
        "findings": findings[:200],
        "remediation_plan": remediation,
        "references": GFP_REFERENCES,
    }


def render_gfp_property_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# DCMA PMSA Audit Readiness Report — GFP/CAP Property Accountability — Grade {rep['grade']} ({rep['pmsa_score']}%)",
        f"- Generated: {rep['generated_at']}",
        f"- PMSA Status: **{rep['pmsa_status']}** | DFARS 252.242-7005 Withholding Exposure: **{rep['dfars_withholding_exposure_pct']}%**",
        f"- Property Items: **{s['total_items']}** ({s['active_items']} active) | Acquisition Value: **${s['total_acquisition_value']:,.2f}** | ITAM-Linked: **{s['itam_linked_count']}**",
        f"- Findings: **{s['critical_findings']}** critical | **{s['high_findings']}** high | **{s['medium_findings']}** medium | Inventory age limit: {rep['inventory_max_age_days']} days",
        "",
        "## DFARS 252.242-7005 Withholding Exposure",
        f"Status **{rep['pmsa_status']}** implies up to **{rep['dfars_withholding_exposure_pct']}%** payment withholding if DCMA finds significant property management system deficiencies.",
    ]
    if rep["by_contract"]:
        lines.extend(["", "## Contract Breakdown", "", "| Contract | Status | PoP End | Items | Active | Value | ITAM | Crit | High | Med |", "|---|---|---|---:|---:|---:|---:|---:|---:|---:|"])
        for b in rep["by_contract"]:
            lines.append(f"| {b['contract_name']} | {b['contract_status'] or '-'} | {b['pop_end'] or '-'} | {b['items']} | {b['active_items']} | ${b['total_value']:,.2f} | {b['itam_linked']} | {b['critical']} | {b['high']} | {b['medium']} |")
    lines.extend(["", "## Findings"])
    if rep["findings"]:
        lines.extend(["", "| Severity | Code | Tag | Contract | Detail | Clause |", "|---|---|---|---|---|---|"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {f['property_tag']} | {f['contract_name']} | {f['detail']} | {f['clause']} |")
    else:
        lines.append("No findings. Property records meet the audited PMSA checks.")
    lines.extend(["", "## Prioritized Remediation Steps"])
    if rep["remediation_plan"]:
        for r in rep["remediation_plan"]:
            lines.append(f"{r['priority']}. **[{r['severity']}] {r['code']}** ({r['affected_items']} item(s), {r['clause']}): {r['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References"])
    for r in rep["references"]:
        lines.append(f"- **{r['citation']}** — {r['title']}: {r['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/gfp-property-audit")
def api_contracts_gfp_property_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    try:
        cid = max(0, int(p.get("contract_id") or 0))
    except Exception:
        cid = 0
    try:
        max_age = max(1, min(36500, int(p.get("inventory_max_age_days") or 365)))
    except Exception:
        max_age = 365
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_gfp_property_audit(contract_id=cid, inventory_max_age_days=max_age)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_gfp_property_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-gfp-property-audit.md"'},
        )
    return JSONResponse(rep)

SB_CATEGORIES = (
    ("SB", "Small Business", "sb"),
    ("SDB", "Small Disadvantaged Business", "sdb"),
    ("WOSB", "Women-Owned Small Business", "wosb"),
    ("HUBZone", "HUBZone Small Business", "hubzone"),
    ("SDVOSB", "Service-Disabled Veteran-Owned Small Business", "sdvosb"),
)


SB_REFERENCES = [
    {"citation": "FAR Part 19", "title": "Small Business Programs", "relevance": "Policy for small business subcontracting plans and socioeconomic participation goals"},
    {"citation": "FAR 52.219-9", "title": "Small Business Subcontracting Plan", "relevance": "Plan content, goals for SB/SDB/WOSB/HUBZone/SDVOSB, and (l) ISR/SSR reporting in eSRS"},
    {"citation": "FAR 52.219-16", "title": "Liquidated Damages - Subcontracting Plan", "relevance": "Liquidated damages equal to the shortfall when the contractor fails to make a good faith effort"},
    {"citation": "13 CFR 125.3", "title": "Subcontracting assistance", "relevance": "SBA subcontracting program requirements, good faith effort, and compliance reviews"},
    {"citation": "eSRS ISR/SSR", "title": "Electronic Subcontracting Reporting System", "relevance": "Individual Subcontract Report (ISR) and Summary Subcontract Report (SSR) filing status"},
]


_SB_DELINQUENT = ("overdue", "rejected")


def ensure_sb_plan_table() -> None:
    try:
        with conn() as c:
            c.executescript(SB_PLAN_SCHEMA)
    except Exception:
        pass


def _sb_cpars_forecast(grade: str) -> str:
    return {"A": "Exceptional", "B": "Very Good", "C": "Satisfactory", "D": "Marginal"}.get(grade, "Unsatisfactory")


def build_sb_subcontracting_audit(contract_id: int = 0, shortfall_warn_pct: float = 2.0) -> dict:
    """Audit FAR 52.219-9 small business subcontracting plans: socioeconomic goal variance, eSRS ISR/SSR timeliness, SBLO, and FAR 52.219-16 exposure."""
    ensure_sb_plan_table()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    try:
        warn = float(shortfall_warn_pct)
    except (TypeError, ValueError):
        warn = 2.0
    if warn < 0:
        warn = 0.0

    plans = _safe_rows(
        "SELECT id, org_id, contract_id, plan_type, reporting_period, total_subcontract_dollars, "
        "sb_goal_pct, sb_actual_dollars, sdb_goal_pct, sdb_actual_dollars, wosb_goal_pct, wosb_actual_dollars, "
        "hubzone_goal_pct, hubzone_actual_dollars, sdvosb_goal_pct, sdvosb_actual_dollars, "
        "esrs_isr_status, esrs_ssr_status, good_faith_effort_documented, sblo_name, last_sba_review_ts, notes "
        "FROM k_sb_subcontracting_plans ORDER BY contract_id, id"
    )
    contracts = _safe_rows("SELECT id, name, contract_no, status, ceiling, value FROM fin_customer_contracts")
    cmap = {int(r["id"]): r for r in contracts}
    if contract_id > 0:
        plans = [p for p in plans if int(p.get("contract_id") or 0) == contract_id]

    findings: list[dict] = []

    def cinfo(cid):
        c = cmap.get(cid) or {}
        ceil = c.get("ceiling") if c.get("ceiling") is not None else c.get("value")
        return {
            "contract_no": str(c.get("contract_no") or ""),
            "contract_name": str(c.get("name") or (f"Contract #{cid}" if cid else "Unassigned")),
            "contract_ceiling": round(_safe_float(ceil), 2),
        }

    def add(p, severity, code, detail, clause, category=None):
        cid = int(p.get("contract_id") or 0)
        f = {
            "severity": severity,
            "code": code,
            "plan_id": int(p["id"]),
            "contract_id": cid or None,
            "reporting_period": str(p.get("reporting_period") or ""),
            "category": category,
            "detail": detail,
            "clause": clause,
        }
        f.update(cinfo(cid))
        findings.append(f)

    cat_tot = {k: {"goal_weighted": 0.0, "actual_dollars": 0.0, "shortfall_dollars": 0.0, "plans_below_goal": 0} for k, _, _ in SB_CATEGORIES}
    total_sub = 0.0
    ld_exposure = 0.0
    by_contract: dict[int, dict] = {}
    plans_out = []

    for p in plans:
        cid = int(p.get("contract_id") or 0)
        total = max(0.0, _safe_float(p.get("total_subcontract_dollars")))
        total_sub += total
        try:
            gfe = int(p.get("good_faith_effort_documented") if p.get("good_faith_effort_documented") is not None else 1)
        except (TypeError, ValueError):
            gfe = 1
        ci = cinfo(cid)
        bc = by_contract.setdefault(cid, {
            "contract_id": cid or None, **ci, "plans": 0, "total_subcontract_dollars": 0.0,
            "sb_actual_dollars": 0.0, "liquidated_damages_exposure_dollars": 0.0,
            "critical": 0, "high": 0, "medium": 0,
        })
        bc["plans"] += 1
        bc["total_subcontract_dollars"] += total

        cats = {}
        plan_ld = 0.0
        for key, label, col in SB_CATEGORIES:
            goal = _safe_float(p.get(f"{col}_goal_pct"))
            actual = max(0.0, _safe_float(p.get(f"{col}_actual_dollars")))
            actual_pct = (actual / total) * 100.0 if total > 0 else 0.0
            variance = actual_pct - goal
            shortfall = max(0.0, (goal / 100.0) * total - actual)
            below = goal - actual_pct
            cats[key] = {
                "goal_pct": round(goal, 2),
                "actual_dollars": round(actual, 2),
                "actual_pct": round(actual_pct, 2),
                "variance_pct": round(variance, 2),
                "dollar_shortfall": round(shortfall, 2),
            }
            ct = cat_tot[key]
            ct["goal_weighted"] += goal * total
            ct["actual_dollars"] += actual
            ct["shortfall_dollars"] += shortfall
            if key == "SB":
                bc["sb_actual_dollars"] += actual
            if below > 1e-9:
                ct["plans_below_goal"] += 1
                if below > warn + 1e-9:
                    if gfe == 0:
                        add(p, "CRITICAL", "far_52_219_16_liquidated_damages_risk",
                            f"{label} ({key}) at {actual_pct:.2f}% vs {goal:.2f}% goal ({below:.2f} pts below) with no documented good faith effort; shortfall ${shortfall:,.2f}",
                            "FAR 52.219-16", key)
                    else:
                        add(p, "HIGH", "socioeconomic_goal_shortfall",
                            f"{label} ({key}) at {actual_pct:.2f}% vs {goal:.2f}% goal ({below:.2f} pts below); good faith effort documented; shortfall ${shortfall:,.2f}",
                            "FAR 52.219-9", key)
                else:
                    add(p, "MEDIUM", "socioeconomic_goal_watch",
                        f"{label} ({key}) at {actual_pct:.2f}% vs {goal:.2f}% goal ({below:.2f} pts below, within {warn:.2f} pt tolerance); shortfall ${shortfall:,.2f}",
                        "FAR 52.219-9", key)
            if gfe == 0 and shortfall > 0:
                plan_ld += shortfall
        ld_exposure += plan_ld
        bc["liquidated_damages_exposure_dollars"] += plan_ld

        for rep_name, field in (("ISR", "esrs_isr_status"), ("SSR", "esrs_ssr_status")):
            st = str(p.get(field) or "").strip().lower()
            if st in _SB_DELINQUENT:
                add(p, "HIGH", "esrs_filing_delinquent", f"eSRS {rep_name} status is {st} for {p.get('reporting_period') or 'reporting period'}", "FAR 52.219-9(l)")
            elif st == "draft":
                add(p, "MEDIUM", "esrs_filing_pending", f"eSRS {rep_name} is still in draft for {p.get('reporting_period') or 'reporting period'}", "FAR 52.219-9(l)")

        if not str(p.get("sblo_name") or "").strip():
            add(p, "MEDIUM", "missing_sblo_assignment", "No Small Business Liaison Officer (SBLO) assigned to administer the subcontracting plan", "FAR 52.219-9(e)")

        plans_out.append({
            "plan_id": int(p["id"]),
            "contract_id": cid or None,
            **ci,
            "plan_type": str(p.get("plan_type") or "individual"),
            "reporting_period": str(p.get("reporting_period") or ""),
            "total_subcontract_dollars": round(total, 2),
            "good_faith_effort_documented": gfe,
            "esrs_isr_status": str(p.get("esrs_isr_status") or ""),
            "esrs_ssr_status": str(p.get("esrs_ssr_status") or ""),
            "sblo_assigned": bool(str(p.get("sblo_name") or "").strip()),
            "liquidated_damages_exposure_dollars": round(plan_ld, 2),
            "categories": cats,
        })

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["contract_id"] or 0, f["plan_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    for f in findings:
        bc = by_contract.get(int(f["contract_id"] or 0))
        if bc is not None:
            bc[f["severity"].lower()] += 1

    score = round(max(0.0, min(100.0, 100.0 - 20.0 * crit - 10.0 * high - 4.0 * med)), 1)
    grade = _letter_grade(score)
    forecast = _sb_cpars_forecast(grade)

    categories = {}
    for key, label, _ in SB_CATEGORIES:
        ct = cat_tot[key]
        act = round((ct["actual_dollars"] / total_sub) * 100.0, 2) if total_sub > 0 else 0.0
        goal = round(ct["goal_weighted"] / total_sub, 2) if total_sub > 0 else 0.0
        categories[key] = {
            "label": label,
            "actual_dollars": round(ct["actual_dollars"], 2),
            "weighted_actual_pct": act,
            "weighted_goal_pct": goal,
            "variance_pct": round(act - goal, 2),
            "dollar_shortfall": round(ct["shortfall_dollars"], 2),
            "plans_below_goal": ct["plans_below_goal"],
        }

    plan_text = {
        "far_52_219_16_liquidated_damages_risk": "Document and substantiate good faith efforts (outreach, sources-sought notices, mentor-protege support) for each missed goal and brief the Contracting Officer before liquidated damages are assessed.",
        "socioeconomic_goal_shortfall": "Increase awards to the missed socioeconomic category, record outreach evidence, and update the plan corrective actions with the SBLO.",
        "socioeconomic_goal_watch": "Monitor the category through the next reporting period and line up qualified small business sources to close the gap.",
        "esrs_filing_delinquent": "Complete or correct the overdue or rejected eSRS ISR/SSR and resubmit for Contracting Officer acceptance.",
        "esrs_filing_pending": "Finalize and submit the draft eSRS ISR/SSR before the reporting deadline.",
        "missing_sblo_assignment": "Assign a Small Business Liaison Officer responsible for plan administration and eSRS reporting.",
    }
    remediation = []
    for code in ("far_52_219_16_liquidated_damages_risk", "esrs_filing_delinquent", "socioeconomic_goal_shortfall", "socioeconomic_goal_watch", "esrs_filing_pending", "missing_sblo_assignment"):
        hits = [f for f in findings if f["code"] == code]
        if hits:
            remediation.append({
                "priority": len(remediation) + 1,
                "code": code,
                "severity": hits[0]["severity"],
                "affected_findings": len(hits),
                "contract_ids": sorted({h["contract_id"] for h in hits if h["contract_id"]}),
                "action": plan_text[code],
                "clause": hits[0]["clause"],
            })

    contracts_out = []
    for bc in sorted(by_contract.values(), key=lambda x: (x["contract_id"] or 0)):
        bc["total_subcontract_dollars"] = round(bc["total_subcontract_dollars"], 2)
        bc["sb_actual_dollars"] = round(bc["sb_actual_dollars"], 2)
        bc["sb_actual_pct"] = round((bc["sb_actual_dollars"] / bc["total_subcontract_dollars"]) * 100.0, 2) if bc["total_subcontract_dollars"] > 0 else 0.0
        bc["liquidated_damages_exposure_dollars"] = round(bc["liquidated_damages_exposure_dollars"], 2)
        contracts_out.append(bc)

    return {
        "generated_at": now_s,
        "contract_id_filter": contract_id or None,
        "shortfall_warn_pct": warn,
        "sb_compliance_score": score,
        "grade": grade,
        "cpars_sb_rating_forecast": forecast,
        "liquidated_damages_exposure_dollars": round(ld_exposure, 2),
        "summary": {
            "plans_audited": len(plans),
            "contracts_with_plans": len([k for k in by_contract if k]),
            "total_subcontract_dollars": round(total_sub, 2),
            "categories": categories,
            "portfolio_sb_actual_pct": categories["SB"]["weighted_actual_pct"],
            "portfolio_sb_goal_pct": categories["SB"]["weighted_goal_pct"],
            "liquidated_damages_exposure_dollars": round(ld_exposure, 2),
            "sb_compliance_score": score,
            "grade": grade,
            "cpars_sb_rating_forecast": forecast,
            "findings_total": len(findings),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "by_contract": contracts_out,
        "plans": plans_out,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": SB_REFERENCES,
    }


def render_sb_subcontracting_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# SBA Small Business Subcontracting & CPARS Readiness Report — Grade {rep['grade']} ({rep['sb_compliance_score']}/100)",
        f"- Generated: {rep['generated_at']}",
        f"- CPARS Small Business Rating Forecast: **{rep['cpars_sb_rating_forecast']}**",
        f"- Plans Audited: **{s['plans_audited']}** across **{s['contracts_with_plans']}** contract(s) | Total Subcontract Dollars: **${s['total_subcontract_dollars']:,.2f}**",
        f"- Findings: **{s['critical_findings']}** critical | **{s['high_findings']}** high | **{s['medium_findings']}** medium | Shortfall tolerance: {rep['shortfall_warn_pct']:.2f} pts",
        "",
        "## Portfolio Socioeconomic Goals",
        "",
        "| Category | Actual $ | Weighted Actual % | Weighted Goal % | Variance (pts) | Dollar Shortfall | Plans Below Goal |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for key, _, _ in SB_CATEGORIES:
        c = s["categories"][key]
        lines.append(f"| {key} | ${c['actual_dollars']:,.2f} | {c['weighted_actual_pct']:.2f}% | {c['weighted_goal_pct']:.2f}% | {c['variance_pct']:+.2f} | ${c['dollar_shortfall']:,.2f} | {c['plans_below_goal']} |")
    lines.extend([
        "",
        "## FAR 52.219-16 Liquidated Damages Exposure",
        f"Estimated exposure: **${rep['liquidated_damages_exposure_dollars']:,.2f}** (dollar shortfalls on plans with no documented good faith effort).",
    ])
    if rep["by_contract"]:
        lines.extend(["", "## Contract Breakdown", "", "| Contract | Number | Ceiling | Plans | Subcontract $ | SB Actual % | LD Exposure | Crit | High | Med |", "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"])
        for b in rep["by_contract"]:
            lines.append(f"| {b['contract_name']} | {b['contract_no'] or '-'} | ${b['contract_ceiling']:,.2f} | {b['plans']} | ${b['total_subcontract_dollars']:,.2f} | {b['sb_actual_pct']:.2f}% | ${b['liquidated_damages_exposure_dollars']:,.2f} | {b['critical']} | {b['high']} | {b['medium']} |")
    lines.extend(["", "## Findings"])
    if rep["findings"]:
        lines.extend(["", "| Severity | Code | Contract | Category | Detail | Clause |", "|---|---|---|---|---|---|"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {f['contract_name']} | {f['category'] or '-'} | {f['detail']} | {f['clause']} |")
    else:
        lines.append("No findings. Subcontracting plans meet the audited FAR Part 19 checks.")
    lines.extend(["", "## Remediation Checklist"])
    if rep["remediation_plan"]:
        for r in rep["remediation_plan"]:
            lines.append(f"- [ ] {r['priority']}. **[{r['severity']}] {r['code']}** ({r['affected_findings']} finding(s), {r['clause']}): {r['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References"])
    for r in rep["references"]:
        lines.append(f"- **{r['citation']}** — {r['title']}: {r['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/small-business-plan-audit")
def api_contracts_small_business_plan_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    try:
        cid = max(0, int(p.get("contract_id") or 0))
    except Exception:
        cid = 0
    try:
        warn = float(p.get("shortfall_warn_pct") if p.get("shortfall_warn_pct") not in (None, "") else 2.0)
    except Exception:
        warn = 2.0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_sb_subcontracting_audit(contract_id=cid, shortfall_warn_pct=warn)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_sb_subcontracting_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-small-business-plan-audit.md"'},
        )
    return JSONResponse(rep)

CLEARANCE_TIERS = {
    "none": 0.0,
    "pending": 0.0,
    "public_trust": 1.0,
    "interim_secret": 1.5,
    "secret": 2.0,
    "top_secret": 3.0,
    "ts_sci": 4.0,
}


LABOR_CLEARANCE_REFERENCES = [
    {"citation": "FAR 52.222-41", "title": "Service Contract Labor Standards", "relevance": "Service employees must be paid at least the DOL wage determination minimum wage and fringe benefits"},
    {"citation": "29 CFR Part 4", "title": "Labor Standards for Federal Service Contracts", "relevance": "DOL rules implementing the Service Contract Act, wage determinations, and H&W fringe benefit floors"},
    {"citation": "NISPOM 32 CFR Part 117", "title": "National Industrial Security Program Operating Manual", "relevance": "Contractor facility (FCL) and personnel (PCL) clearance requirements for access to classified information"},
    {"citation": "DCSA FCL/PCL", "title": "Defense Counterintelligence and Security Agency facility and personnel clearance", "relevance": "Clearance eligibility, interim clearances, periodic reinvestigation, and clearance pipeline status"},
    {"citation": "Contract Clause H Key Personnel", "title": "Section H key personnel clause", "relevance": "Named key personnel must remain filled; substitutions require Contracting Officer approval and vacancies affect CPARS management ratings"},
]


_LC_REMEDIATION = {
    "key_personnel_vacant": ("Fill the vacant key personnel position with a qualified, cleared candidate and notify the Contracting Officer with the proposed resume and start date.", "Contract Clause H Key Personnel"),
    "key_personnel_unapproved_substitution": ("Submit the substitution request and resume to the Contracting Officer for written approval, or restore the approved key person.", "Contract Clause H Key Personnel"),
    "clearance_level_mismatch": ("Remove the individual's access to classified work until the required clearance is granted, and submit or upgrade the personnel clearance request through the FSO.", "NISPOM 32 CFR Part 117"),
    "clearance_expired": ("Suspend classified access, initiate reinvestigation or renewal with DCSA, and document the lapse for the FSO.", "DCSA FCL/PCL"),
    "clearance_expiring_soon": ("Start the periodic reinvestigation or renewal package before the clearance expires and track it with the FSO.", "DCSA FCL/PCL"),
    "clearance_pipeline_bottleneck": ("Expedite the pending clearance investigation (interim clearance where eligible), or assign an already-cleared alternate so billable work can start.", "DCSA FCL/PCL"),
    "sca_base_wage_underpayment": ("Raise the base hourly wage to at least the DOL wage determination minimum and compute and pay back wages for the underpaid hours.", "FAR 52.222-41"),
    "sca_hw_fringe_underpayment": ("Raise health and welfare fringe payments (or cash in lieu) to the wage determination fringe floor and pay the fringe shortfall retroactively.", "29 CFR Part 4"),
}


_LC_ORDER = list(_LC_REMEDIATION)


def ensure_labor_clearance_table() -> None:
    try:
        with conn() as c:
            c.executescript(LABOR_CLEARANCE_SCHEMA)
    except Exception:
        pass


def _lc_tier(v) -> float:
    return CLEARANCE_TIERS.get(str(v or "none").strip().lower(), 0.0)


def _lc_date(v):
    s = str(v or "").strip()
    if not s:
        return None
    try:
        return dt.date.fromisoformat(s[:10])
    except ValueError:
        return None


def _lc_int(v, default=0) -> int:
    try:
        return int(v if v is not None else default)
    except (TypeError, ValueError):
        return default


def build_labor_clearance_audit(contract_id: int = 0, clearance_warn_days: int = 90) -> dict:
    """Audit labor roster slots for key personnel vacancies/substitutions, NISPOM/DCSA clearance gaps, and SCA wage determination underpayment."""
    ensure_labor_clearance_table()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    today = dt.date.today()
    warn = _lc_int(clearance_warn_days, 90)
    if warn < 0:
        warn = 0
    cid_filter = _lc_int(contract_id, 0)

    rows = _safe_rows(
        "SELECT id, org_id, contract_id, lcat_name, role_label, is_key_personnel, slot_status, required_clearance, held_clearance, "
        "clearance_expiry_ts, sca_applicable, wd_number, wd_min_hourly_rate, actual_hourly_rate, wd_min_hw_fringe, actual_hw_fringe, "
        "annual_hours, billable_hourly_rate, notes FROM k_labor_clearance_roster ORDER BY contract_id, id"
    )
    contracts = _safe_rows("SELECT id, name, contract_no, status FROM fin_customer_contracts")
    cmap = {int(c["id"]): c for c in contracts}
    if cid_filter > 0:
        rows = [r for r in rows if _lc_int(r.get("contract_id")) == cid_filter]

    def cinfo(cid):
        c = cmap.get(cid) or {}
        return {
            "contract_no": str(c.get("contract_no") or ""),
            "contract_name": str(c.get("name") or (f"Contract #{cid}" if cid else "Unassigned")),
        }

    findings: list[dict] = []
    roster = []
    by_contract: dict[int, dict] = {}
    dol_total = 0.0
    blocked_total = 0.0
    key_total = 0
    key_filled = 0
    clr_required = 0
    clr_ready = 0
    sca_slots = 0

    for r in rows:
        rid = int(r["id"])
        cid = _lc_int(r.get("contract_id"))
        ci = cinfo(cid)
        lcat = str(r.get("lcat_name") or f"Slot #{rid}")
        role = str(r.get("role_label") or "").strip()
        label = f"{lcat} ({role})" if role else lcat
        key = 1 if _lc_int(r.get("is_key_personnel")) == 1 else 0
        status = str(r.get("slot_status") or "filled").strip().lower()
        req = str(r.get("required_clearance") or "none").strip().lower()
        held = str(r.get("held_clearance") or "none").strip().lower()
        req_t = _lc_tier(req)
        held_t = _lc_tier(held)
        sca = 1 if _lc_int(r.get("sca_applicable")) == 1 else 0
        hours = _safe_float(r.get("annual_hours"), 1920.0)
        if hours <= 0:
            hours = 1920.0
        wd_rate = _safe_float(r.get("wd_min_hourly_rate"))
        act_rate = _safe_float(r.get("actual_hourly_rate"))
        wd_hw = _safe_float(r.get("wd_min_hw_fringe"))
        act_hw = _safe_float(r.get("actual_hw_fringe"))
        bill = _safe_float(r.get("billable_hourly_rate"))
        exp_d = _lc_date(r.get("clearance_expiry_ts"))
        days_to_exp = (exp_d - today).days if exp_d else None

        bc = by_contract.setdefault(cid, {
            "contract_id": cid or None, **ci, "slots": 0, "key_personnel_slots": 0, "key_personnel_filled": 0,
            "sca_slots": 0, "dol_backpay_exposure_dollars": 0.0, "monthly_blocked_revenue_dollars": 0.0,
            "critical": 0, "high": 0, "medium": 0,
        })
        bc["slots"] += 1
        slot_findings = []

        def add(severity, code, detail, clause, amount=0.0):
            f = {
                "severity": severity, "code": code, "roster_id": rid, "contract_id": cid or None,
                "lcat_name": lcat, "role_label": role, "slot_status": status,
                "detail": detail, "clause": clause, "exposure_dollars": round(amount, 2),
            }
            f.update(ci)
            findings.append(f)
            slot_findings.append(code)

        if key:
            key_total += 1
            bc["key_personnel_slots"] += 1
            if status == "filled":
                key_filled += 1
                bc["key_personnel_filled"] += 1
            elif status == "vacant":
                add("CRITICAL", "key_personnel_vacant", f"Key personnel position {label} is vacant", "Contract Clause H Key Personnel")
            elif status == "unapproved_sub":
                add("HIGH", "key_personnel_unapproved_substitution", f"Key personnel position {label} is filled by a substitute without Contracting Officer approval", "Contract Clause H Key Personnel")

        if status in ("filled", "unapproved_sub") and held_t < req_t:
            add("CRITICAL", "clearance_level_mismatch",
                f"{label} holds {held} clearance but {req} is required", "NISPOM 32 CFR Part 117")

        blocked = 0.0
        if req_t > 0 and (status == "onboarding" or held == "pending"):
            blocked = bill * (hours / 12.0)
            blocked_total += blocked
            bc["monthly_blocked_revenue_dollars"] += blocked
            add("MEDIUM", "clearance_pipeline_bottleneck",
                f"{label} is awaiting {req} clearance (status {status}, held {held}); about ${blocked:,.2f}/month of billable revenue is blocked",
                "DCSA FCL/PCL", blocked)

        expired = False
        if req_t > 0 and days_to_exp is not None:
            if days_to_exp < 0:
                expired = True
                add("CRITICAL", "clearance_expired", f"{label} {held} clearance expired {abs(days_to_exp)} day(s) ago ({exp_d.isoformat()})", "DCSA FCL/PCL")
            elif days_to_exp <= warn:
                add("HIGH", "clearance_expiring_soon", f"{label} {held} clearance expires in {days_to_exp} day(s) ({exp_d.isoformat()}), within the {warn}-day warning window", "DCSA FCL/PCL")

        wage_exp = 0.0
        hw_exp = 0.0
        if sca:
            sca_slots += 1
            bc["sca_slots"] += 1
            wd = str(r.get("wd_number") or "").strip() or "applicable WD"
            if act_rate < wd_rate:
                wage_exp = (wd_rate - act_rate) * hours
                add("CRITICAL", "sca_base_wage_underpayment",
                    f"{label} paid ${act_rate:,.2f}/hr vs {wd} minimum ${wd_rate:,.2f}/hr; annualized back-pay exposure ${wage_exp:,.2f}",
                    "FAR 52.222-41", wage_exp)
            if act_hw < wd_hw:
                hw_exp = (wd_hw - act_hw) * hours
                add("HIGH", "sca_hw_fringe_underpayment",
                    f"{label} H&W fringe ${act_hw:,.2f}/hr vs {wd} minimum ${wd_hw:,.2f}/hr; annualized fringe back-pay exposure ${hw_exp:,.2f}",
                    "29 CFR Part 4", hw_exp)
        dol_total += wage_exp + hw_exp
        bc["dol_backpay_exposure_dollars"] += wage_exp + hw_exp

        ready = None
        if req_t > 0:
            clr_required += 1
            ready = status == "filled" and held != "pending" and held_t >= req_t and not expired
            if ready:
                clr_ready += 1

        roster.append({
            "roster_id": rid, "contract_id": cid or None, **ci,
            "lcat_name": lcat, "role_label": role,
            "is_key_personnel": key, "slot_status": status,
            "required_clearance": req, "held_clearance": held,
            "required_tier": req_t, "held_tier": held_t,
            "clearance_expiry": exp_d.isoformat() if exp_d else "",
            "days_to_clearance_expiry": days_to_exp,
            "clearance_ready": ready,
            "sca_applicable": sca, "wd_number": str(r.get("wd_number") or ""),
            "wd_min_hourly_rate": round(wd_rate, 2), "actual_hourly_rate": round(act_rate, 2),
            "wd_min_hw_fringe": round(wd_hw, 2), "actual_hw_fringe": round(act_hw, 2),
            "annual_hours": round(hours, 2), "billable_hourly_rate": round(bill, 2),
            "dol_backpay_exposure_dollars": round(wage_exp + hw_exp, 2),
            "monthly_blocked_revenue_dollars": round(blocked, 2),
            "finding_codes": slot_findings,
        })

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["contract_id"] or 0, f["roster_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    for f in findings:
        bc = by_contract.get(_lc_int(f["contract_id"]))
        if bc is not None:
            bc[f["severity"].lower()] += 1

    score = round(max(0.0, min(100.0, 100.0 - 20.0 * crit - 10.0 * high - 4.0 * med)), 1)
    grade = _letter_grade(score)
    fill_rate = round(key_filled / key_total * 100.0, 1) if key_total else 100.0
    ready_pct = round(clr_ready / clr_required * 100.0, 1) if clr_required else 100.0

    remediation = []
    for code in _LC_ORDER:
        hits = [f for f in findings if f["code"] == code]
        if hits:
            action, clause = _LC_REMEDIATION[code]
            remediation.append({
                "priority": 0, "code": code, "severity": hits[0]["severity"],
                "affected_findings": len(hits),
                "contract_ids": sorted({h["contract_id"] for h in hits if h["contract_id"]}),
                "exposure_dollars": round(sum(h["exposure_dollars"] for h in hits), 2),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    contracts_out = []
    for bc in sorted(by_contract.values(), key=lambda x: (x["contract_id"] or 0)):
        bc["dol_backpay_exposure_dollars"] = round(bc["dol_backpay_exposure_dollars"], 2)
        bc["monthly_blocked_revenue_dollars"] = round(bc["monthly_blocked_revenue_dollars"], 2)
        bc["key_personnel_fill_rate_pct"] = round(bc["key_personnel_filled"] / bc["key_personnel_slots"] * 100.0, 1) if bc["key_personnel_slots"] else 100.0
        contracts_out.append(bc)

    return {
        "generated_at": now_s,
        "contract_id_filter": cid_filter or None,
        "clearance_warn_days": warn,
        "labor_compliance_score": score,
        "grade": grade,
        "dol_backpay_exposure_dollars": round(dol_total, 2),
        "monthly_blocked_revenue_dollars": round(blocked_total, 2),
        "key_personnel_fill_rate_pct": fill_rate,
        "clearance_ready_pct": ready_pct,
        "summary": {
            "roster_slots": len(rows),
            "contracts_with_roster": len([k for k in by_contract if k]),
            "key_personnel_slots": key_total,
            "key_personnel_filled": key_filled,
            "key_personnel_fill_rate_pct": fill_rate,
            "clearance_required_slots": clr_required,
            "clearance_ready_slots": clr_ready,
            "clearance_ready_pct": ready_pct,
            "sca_slots": sca_slots,
            "dol_backpay_exposure_dollars": round(dol_total, 2),
            "monthly_blocked_revenue_dollars": round(blocked_total, 2),
            "labor_compliance_score": score,
            "grade": grade,
            "findings_total": len(findings),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "by_contract": contracts_out,
        "roster": roster,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": LABOR_CLEARANCE_REFERENCES,
    }


def render_labor_clearance_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Labor, Clearance & Key Personnel Compliance Report — Grade {rep['grade']} ({rep['labor_compliance_score']}/100)",
        f"- Generated: {rep['generated_at']}",
        f"- Roster Slots: **{s['roster_slots']}** across **{s['contracts_with_roster']}** contract(s) | SCA slots: **{s['sca_slots']}**",
        f"- Key Personnel Fill Rate: **{rep['key_personnel_fill_rate_pct']}%** ({s['key_personnel_filled']}/{s['key_personnel_slots']}) | Clearance Ready: **{rep['clearance_ready_pct']}%** ({s['clearance_ready_slots']}/{s['clearance_required_slots']})",
        f"- DOL Back-Pay Exposure: **${rep['dol_backpay_exposure_dollars']:,.2f}** | Monthly Blocked Revenue: **${rep['monthly_blocked_revenue_dollars']:,.2f}**",
        f"- Findings: **{s['critical_findings']}** critical | **{s['high_findings']}** high | **{s['medium_findings']}** medium | Clearance warning window: {rep['clearance_warn_days']} days",
    ]
    if rep["by_contract"]:
        lines.extend(["", "## Contract Breakdown", "", "| Contract | Name | Slots | Key Fill % | DOL Back-Pay | Blocked Revenue / mo | Critical | High | Medium |", "|---|---|---|---|---|---|---|---|---|"])
        for b in rep["by_contract"]:
            lines.append(f"| {b['contract_no'] or b['contract_id'] or '-'} | {b['contract_name']} | {b['slots']} | {b['key_personnel_fill_rate_pct']}% | ${b['dol_backpay_exposure_dollars']:,.2f} | ${b['monthly_blocked_revenue_dollars']:,.2f} | {b['critical']} | {b['high']} | {b['medium']} |")
    if rep["roster"]:
        lines.extend(["", "## Labor Roster", "", "| LCAT | Contract | Key | Status | Required | Held | Expiry | SCA WD | Findings |", "|---|---|---|---|---|---|---|---|---|"])
        for x in rep["roster"]:
            lines.append(f"| {x['lcat_name']} | {x['contract_no'] or x['contract_id'] or '-'} | {'Yes' if x['is_key_personnel'] else 'No'} | {x['slot_status']} | {x['required_clearance']} | {x['held_clearance']} | {x['clearance_expiry'] or '-'} | {x['wd_number'] or '-'} | {', '.join(x['finding_codes']) or 'none'} |")
    lines.extend(["", "## Findings"])
    if rep["findings"]:
        lines.extend(["", "| Severity | Code | Contract | LCAT | Detail | Clause |", "|---|---|---|---|---|---|"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {f['contract_name']} | {f['lcat_name']} | {f['detail']} | {f['clause']} |")
    else:
        lines.append("No findings. Labor roster slots meet the audited key personnel, clearance, and SCA checks.")
    lines.extend(["", "## Remediation Checklist"])
    if rep["remediation_plan"]:
        for x in rep["remediation_plan"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References"])
    for x in rep["references"]:
        lines.append(f"- **{x['citation']}** — {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/labor-clearance-audit")
def api_contracts_labor_clearance_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    try:
        cid = max(0, int(p.get("contract_id") or 0))
    except Exception:
        cid = 0
    try:
        warn = int(p.get("clearance_warn_days") if p.get("clearance_warn_days") not in (None, "") else 90)
    except Exception:
        warn = 90
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_labor_clearance_audit(contract_id=cid, clearance_warn_days=warn)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_labor_clearance_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-labor-clearance-audit.md"'},
        )
    return JSONResponse(rep)

EXPORT_FOCI_REFERENCES = [
    {"citation": "ITAR 22 CFR 120-130", "title": "International Traffic in Arms Regulations", "relevance": "USML defense articles, technical data, export licenses, and Technology Control Plans for foreign person access"},
    {"citation": "EAR 15 CFR 730-774", "title": "Export Administration Regulations", "relevance": "ECCN dual-use items, deemed exports to foreign nationals, and license requirements"},
    {"citation": "DFARS 252.204-7012", "title": "Safeguarding CUI and Cyber Incident Reporting", "relevance": "Adequate security for CUI/CDI, FedRAMP Moderate equivalent cloud services, and 72-hour incident reporting via DIBNet"},
    {"citation": "DFARS 252.204-7019 / 7020", "title": "NIST SP 800-171 DoD Assessment Requirements", "relevance": "Current NIST SP 800-171 assessment score posted in SPRS (within 3 years)"},
    {"citation": "DFARS 252.204-7021", "title": "Cybersecurity Maturity Model Certification Requirements", "relevance": "CMMC level requirements tied to CUI handling"},
    {"citation": "NIST SP 800-171", "title": "Protecting Controlled Unclassified Information in Nonfederal Systems", "relevance": "110-requirement baseline scored in SPRS (maximum 110)"},
    {"citation": "NISPOM 32 CFR 117.11", "title": "Foreign Ownership, Control, or Influence (DCSA FOCI)", "relevance": "FOCI reporting and mitigation instruments (board resolution, SCA, SSA, proxy agreement, voting trust) with annual review"},
]


_EXPORT_CONTROLLED = ("ITAR", "EAR", "BOTH")


_FOCI_MITIGATIONS = ("board_resolution", "sca", "ssa", "proxy", "voting_trust")


_EXPORT_FOCI_ACTIONS = {
    "missing_technology_control_plan": ("Implement and approve a Technology Control Plan restricting export-controlled technical data to authorized, screened personnel.", "ITAR 22 CFR 120-130 / EAR 15 CFR 730-774"),
    "unscreened_foreign_national_access": ("Suspend foreign national access to export-controlled data until screening, licensing, or an approved TCP authorization is complete.", "ITAR 22 CFR 120-130 / EAR 15 CFR 734"),
    "export_license_expired": ("Stop exports under the expired authorization and obtain a renewed or replacement DDTC/BIS license or applicable exemption.", "ITAR 22 CFR 123 / EAR 15 CFR 748"),
    "export_license_expiring_soon": ("Start the export license renewal or extension with DDTC/BIS before the current authorization expires.", "ITAR 22 CFR 123 / EAR 15 CFR 748"),
    "cui_enclave_not_fedramp_equivalent": ("Move CUI/CDI to a FedRAMP Moderate authorized or equivalent cloud enclave and document the equivalency evidence.", "DFARS 252.204-7012"),
    "sprs_score_critical_or_missing": ("Complete a NIST SP 800-171 DoD assessment, post the score in SPRS, and open POA&M items for unmet requirements.", "DFARS 252.204-7019 / 7020"),
    "sprs_score_below_threshold": ("Close POA&M items to raise the SPRS score to the target threshold and repost the updated assessment.", "DFARS 252.204-7020 / NIST SP 800-171"),
    "sprs_assessment_stale": ("Perform a new NIST SP 800-171 assessment and post the current score and date in SPRS (assessments must be within 3 years).", "DFARS 252.204-7019"),
    "dibnet_72h_reporting_unverified": ("Verify DIBNet portal access, medium assurance certificates, and the 72-hour cyber incident reporting procedure.", "DFARS 252.204-7012(c)"),
    "foci_unmitigated_foreign_interest": ("Report the foreign ownership to DCSA and negotiate a FOCI mitigation instrument before classified or export-controlled work proceeds.", "NISPOM 32 CFR 117.11"),
    "foci_annual_review_overdue": ("Complete the annual FOCI mitigation compliance review and submit the report to DCSA.", "NISPOM 32 CFR 117.11"),
}


def ensure_export_foci_table() -> None:
    try:
        with conn() as c:
            c.executescript(EXPORT_FOCI_SCHEMA)
    except Exception:
        pass


def _ef_int(v, default: int = 0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _ef_risk_level(crit: int, high: int, med: int) -> str:
    if crit > 0:
        return "Severe \u2014 Stop-Work / Debarment Risk"
    if high > 0 or med > 0:
        return "Elevated"
    return "Low"


def build_export_foci_audit(contract_id: int = 0, license_warn_days: int = 90, sprs_min_score: int = 80) -> dict:
    """Audit ITAR/EAR export controls (TCP, licenses, foreign national access), DFARS CUI enclave/SPRS/DIBNet readiness, and DCSA FOCI mitigation."""
    ensure_export_foci_table()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    today = dt.datetime.now(dt.timezone.utc).date()
    warn_days = max(0, _ef_int(license_warn_days, 90))
    sprs_min = _ef_int(sprs_min_score, 80)
    cid_filter = max(0, _ef_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, org_id, contract_id, export_regime, usml_or_eccn, tcp_in_place, export_license_id, export_license_expiry_ts, "
        "unscreened_foreign_access, handles_cui_cdi, cui_enclave_fedramp_mod, sprs_score, sprs_assessed_ts, dibnet_ready, "
        "foreign_ownership_pct, foci_mitigation_type, foci_last_review_ts, notes "
        "FROM k_export_foci_controls ORDER BY contract_id, id"
    )
    contracts = _safe_rows("SELECT id, name, contract_no, status FROM fin_customer_contracts")
    cmap = {int(r["id"]): r for r in contracts}
    if cid_filter > 0:
        rows = [r for r in rows if _ef_int(r.get("contract_id"), 0) == cid_filter]

    findings: list[dict] = []
    controls: list[dict] = []
    by_contract: dict[int, dict] = {}

    def cinfo(cid):
        c = cmap.get(cid) or {}
        return {
            "contract_no": str(c.get("contract_no") or ""),
            "contract_name": str(c.get("name") or (f"Contract #{cid}" if cid else "Unassigned")),
        }

    def add(r, severity, code, detail, clause):
        cid = _ef_int(r.get("contract_id"), 0)
        f = {
            "severity": severity,
            "code": code,
            "control_id": int(r["id"]),
            "contract_id": cid or None,
            "detail": detail,
            "clause": clause,
        }
        f.update(cinfo(cid))
        findings.append(f)

    export_total = export_tcp = 0
    cui_total = cui_ready = 0
    sprs_vals: list[int] = []

    for r in rows:
        cid = _ef_int(r.get("contract_id"), 0)
        regime = str(r.get("export_regime") or "NONE").strip().upper() or "NONE"
        controlled = regime in _EXPORT_CONTROLLED
        tcp = _ef_int(r.get("tcp_in_place"), 0)
        unscreened = _ef_int(r.get("unscreened_foreign_access"), 0)
        lic_id = str(r.get("export_license_id") or "").strip()
        lic_exp = _parse_iso_date(r.get("export_license_expiry_ts"))
        lic_days = (lic_exp - today).days if lic_exp else None
        cui = _ef_int(r.get("handles_cui_cdi"), 0)
        enclave = _ef_int(r.get("cui_enclave_fedramp_mod"), 0)
        raw_sprs = r.get("sprs_score")
        sprs = None
        if raw_sprs is not None and str(raw_sprs).strip() != "":
            try:
                sprs = int(float(raw_sprs))
            except (TypeError, ValueError):
                sprs = None
        assessed = _parse_iso_date(r.get("sprs_assessed_ts"))
        dibnet = _ef_int(r.get("dibnet_ready"), 0)
        fown = _safe_float(r.get("foreign_ownership_pct"), 0.0)
        mitig = str(r.get("foci_mitigation_type") or "none").strip().lower() or "none"
        review = _parse_iso_date(r.get("foci_last_review_ts"))

        # a) ITAR / EAR export control
        if controlled:
            export_total += 1
            if tcp == 1:
                export_tcp += 1
            else:
                add(r, "CRITICAL", "missing_technology_control_plan", f"{regime}-controlled contract has no Technology Control Plan (TCP) in place", "ITAR 22 CFR 120-130 / EAR 15 CFR 730-774")
            if unscreened == 1:
                add(r, "CRITICAL", "unscreened_foreign_national_access", f"Unscreened foreign national access to {regime}-controlled technical data", "ITAR 22 CFR 120-130 / EAR 15 CFR 734")
            if lic_days is not None:
                label = f"Export license {lic_id}" if lic_id else "Export license"
                if lic_days < 0:
                    add(r, "CRITICAL", "export_license_expired", f"{label} expired {abs(lic_days)} day(s) ago ({lic_exp.isoformat()})", "ITAR 22 CFR 123 / EAR 15 CFR 748")
                elif lic_days <= warn_days:
                    add(r, "HIGH", "export_license_expiring_soon", f"{label} expires in {lic_days} day(s) ({lic_exp.isoformat()}), within the {warn_days}-day warning window", "ITAR 22 CFR 123 / EAR 15 CFR 748")

        # b) DFARS CUI enclave & SPRS
        if cui == 1:
            cui_total += 1
            if enclave == 1:
                cui_ready += 1
            else:
                add(r, "CRITICAL", "cui_enclave_not_fedramp_equivalent", "Contract handles CUI/CDI but the enclave is not FedRAMP Moderate authorized or equivalent", "DFARS 252.204-7012")
            if sprs is None or sprs < 70:
                add(r, "CRITICAL", "sprs_score_critical_or_missing", "SPRS NIST SP 800-171 score is missing" if sprs is None else f"SPRS NIST SP 800-171 score {sprs} is below 70", "DFARS 252.204-7019 / 7020")
            elif sprs < sprs_min:
                add(r, "HIGH", "sprs_score_below_threshold", f"SPRS NIST SP 800-171 score {sprs} is below the target threshold of {sprs_min}", "DFARS 252.204-7020 / NIST SP 800-171")
            if sprs is not None:
                sprs_vals.append(sprs)
            if assessed is None:
                add(r, "HIGH", "sprs_assessment_stale", "SPRS assessment date is missing or unparseable", "DFARS 252.204-7019")
            elif (today - assessed).days > 1095:
                add(r, "HIGH", "sprs_assessment_stale", f"SPRS assessment dated {assessed.isoformat()} is {(today - assessed).days} days old (older than 3 years)", "DFARS 252.204-7019")
            if dibnet == 0:
                add(r, "MEDIUM", "dibnet_72h_reporting_unverified", "DIBNet 72-hour cyber incident reporting readiness is not verified", "DFARS 252.204-7012(c)")

        # c) DCSA FOCI
        if fown >= 5.0 and mitig == "none":
            add(r, "CRITICAL", "foci_unmitigated_foreign_interest", f"Foreign ownership {fown:.1f}% is at or above 5% with no FOCI mitigation instrument", "NISPOM 32 CFR 117.11")
        if mitig != "none":
            if review is None:
                add(r, "HIGH", "foci_annual_review_overdue", f"FOCI mitigation ({mitig}) has no recorded annual review date", "NISPOM 32 CFR 117.11")
            elif (today - review).days > 365:
                add(r, "HIGH", "foci_annual_review_overdue", f"FOCI mitigation ({mitig}) last reviewed {review.isoformat()} ({(today - review).days} days ago; annual review overdue)", "NISPOM 32 CFR 117.11")

        ci = cinfo(cid)
        bc = by_contract.setdefault(cid, {
            "contract_id": cid or None, **ci, "controls": 0, "export_regimes": [], "handles_cui_cdi": False,
            "max_foreign_ownership_pct": 0.0, "critical": 0, "high": 0, "medium": 0,
        })
        bc["controls"] += 1
        if regime not in bc["export_regimes"]:
            bc["export_regimes"].append(regime)
        bc["handles_cui_cdi"] = bc["handles_cui_cdi"] or cui == 1
        bc["max_foreign_ownership_pct"] = max(bc["max_foreign_ownership_pct"], round(fown, 2))

        controls.append({
            "control_id": int(r["id"]),
            "contract_id": cid or None,
            **ci,
            "export_regime": regime,
            "usml_or_eccn": str(r.get("usml_or_eccn") or ""),
            "tcp_in_place": tcp,
            "export_license_id": lic_id,
            "export_license_expiry": lic_exp.isoformat() if lic_exp else "",
            "license_days_remaining": lic_days,
            "unscreened_foreign_access": unscreened,
            "handles_cui_cdi": cui,
            "cui_enclave_fedramp_mod": enclave,
            "sprs_score": sprs,
            "sprs_assessed": assessed.isoformat() if assessed else "",
            "dibnet_ready": dibnet,
            "foreign_ownership_pct": round(fown, 2),
            "foci_mitigation_type": mitig,
            "foci_last_review": review.isoformat() if review else "",
            "notes": str(r.get("notes") or ""),
        })

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["contract_id"] or 0, f["control_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    for f in findings:
        bc = by_contract.get(int(f["contract_id"] or 0))
        if bc is not None:
            bc[f["severity"].lower()] += 1

    score = round(max(0.0, min(100.0, 100.0 - 20.0 * crit - 10.0 * high - 4.0 * med)), 1)
    grade = _letter_grade(score)
    risk = _ef_risk_level(crit, high, med)
    cui_pct = round(cui_ready / cui_total * 100.0, 1) if cui_total else 100.0
    tcp_pct = round(export_tcp / export_total * 100.0, 1) if export_total else 100.0
    avg_sprs = round(sum(sprs_vals) / len(sprs_vals), 1) if sprs_vals else None

    remediation = []
    for code, (action, clause) in _EXPORT_FOCI_ACTIONS.items():
        hits = [f for f in findings if f["code"] == code]
        if hits:
            remediation.append({
                "priority": len(remediation) + 1,
                "code": code,
                "severity": hits[0]["severity"],
                "affected_findings": len(hits),
                "contract_ids": sorted({h["contract_id"] for h in hits if h["contract_id"]}),
                "action": action,
                "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    contracts_out = []
    for bc in sorted(by_contract.values(), key=lambda x: (x["contract_id"] or 0)):
        bc["risk_level"] = _ef_risk_level(bc["critical"], bc["high"], bc["medium"])
        contracts_out.append(bc)

    return {
        "generated_at": now_s,
        "contract_id_filter": cid_filter or None,
        "license_warn_days": warn_days,
        "sprs_min_score": sprs_min,
        "export_foci_score": score,
        "grade": grade,
        "ddtc_dcsa_risk_level": risk,
        "cui_enclave_ready_pct": cui_pct,
        "tcp_ready_pct": tcp_pct,
        "average_sprs_score": avg_sprs,
        "summary": {
            "controls_audited": len(rows),
            "contracts_audited": len([k for k in by_contract if k]),
            "export_controlled_controls": export_total,
            "cui_controls": cui_total,
            "export_foci_score": score,
            "grade": grade,
            "ddtc_dcsa_risk_level": risk,
            "cui_enclave_ready_pct": cui_pct,
            "tcp_ready_pct": tcp_pct,
            "average_sprs_score": avg_sprs,
            "findings_total": len(findings),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "by_contract": contracts_out,
        "controls": controls,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": EXPORT_FOCI_REFERENCES,
    }


def render_export_foci_markdown(rep: dict) -> str:
    s = rep["summary"]
    avg = "n/a" if rep["average_sprs_score"] is None else f"{rep['average_sprs_score']:.1f}"
    lines = [
        f"# Executive ITAR/EAR, DFARS CUI/SPRS & DCSA FOCI Audit Report \u2014 Grade {rep['grade']} ({rep['export_foci_score']}/100)",
        f"- Generated: {rep['generated_at']}",
        f"- DDTC / DCSA Risk Level: **{rep['ddtc_dcsa_risk_level']}**",
        f"- Controls Audited: **{s['controls_audited']}** across **{s['contracts_audited']}** contract(s) | Export-controlled: **{s['export_controlled_controls']}** | CUI/CDI: **{s['cui_controls']}**",
        f"- TCP Ready: **{rep['tcp_ready_pct']:.1f}%** | CUI Enclave FedRAMP Moderate Ready: **{rep['cui_enclave_ready_pct']:.1f}%** | Average SPRS Score: **{avg}**",
        f"- Findings: **{s['critical_findings']}** critical | **{s['high_findings']}** high | **{s['medium_findings']}** medium | License warning window: {rep['license_warn_days']} days | SPRS target: {rep['sprs_min_score']}",
    ]
    if rep["by_contract"]:
        lines.extend(["", "## Contract Breakdown", "", "| Contract | Number | Controls | Regimes | CUI | Max Foreign Ownership % | Risk | Crit | High | Med |", "|---|---|---:|---|---|---:|---|---:|---:|---:|"])
        for b in rep["by_contract"]:
            lines.append(f"| {b['contract_name']} | {b['contract_no'] or '-'} | {b['controls']} | {', '.join(b['export_regimes'])} | {'Yes' if b['handles_cui_cdi'] else 'No'} | {b['max_foreign_ownership_pct']:.1f}% | {b['risk_level']} | {b['critical']} | {b['high']} | {b['medium']} |")
    if rep["controls"]:
        lines.extend(["", "## Export, CUI & FOCI Controls", "", "| Contract | Regime | USML/ECCN | TCP | License Expiry | CUI | FedRAMP Mod | SPRS | DIBNet | Foreign Own % | FOCI Mitigation |", "|---|---|---|---|---|---|---|---:|---|---:|---|"])
        for c in rep["controls"]:
            lines.append(
                f"| {c['contract_name']} | {c['export_regime']} | {c['usml_or_eccn'] or '-'} | {'Yes' if c['tcp_in_place'] else 'No'} | {c['export_license_expiry'] or '-'} | "
                f"{'Yes' if c['handles_cui_cdi'] else 'No'} | {'Yes' if c['cui_enclave_fedramp_mod'] else 'No'} | {c['sprs_score'] if c['sprs_score'] is not None else '-'} | "
                f"{'Yes' if c['dibnet_ready'] else 'No'} | {c['foreign_ownership_pct']:.1f}% | {c['foci_mitigation_type']} |"
            )
    lines.extend(["", "## Findings"])
    if rep["findings"]:
        lines.extend(["", "| Severity | Code | Contract | Detail | Clause |", "|---|---|---|---|---|"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {f['contract_name']} | {f['detail']} | {f['clause']} |")
    else:
        lines.append("No findings. Export control, CUI/SPRS, and FOCI records meet the audited checks.")
    lines.extend(["", "## Remediation Checklist"])
    if rep["remediation_plan"]:
        for r in rep["remediation_plan"]:
            lines.append(f"- [ ] {r['priority']}. **[{r['severity']}] {r['code']}** ({r['affected_findings']} finding(s), {r['clause']}): {r['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References"])
    for r in rep["references"]:
        lines.append(f"- **{r['citation']}** \u2014 {r['title']}: {r['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/export-foci-audit")
def api_contracts_export_foci_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    try:
        cid = max(0, int(p.get("contract_id") or 0))
    except Exception:
        cid = 0
    try:
        warn = int(p.get("license_warn_days") if p.get("license_warn_days") not in (None, "") else 90)
    except Exception:
        warn = 90
    try:
        smin = int(p.get("sprs_min_score") if p.get("sprs_min_score") not in (None, "") else 80)
    except Exception:
        smin = 80
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_export_foci_audit(contract_id=cid, license_warn_days=warn, sprs_min_score=smin)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_export_foci_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-export-foci-audit.md"'},
        )
    return JSONResponse(rep)

CAS_ICS_REFERENCES = [
    {"citation": "FAR Part 30", "title": "Cost Accounting Standards Administration", "relevance": "CAS applicability (exempt, modified, full), Disclosure Statement (CASB DS-1) submission and adequacy, and CAS noncompliance cost-impact adjustments"},
    {"citation": "CAS 401 / 402 / 405 / 418", "title": "Consistency in estimating, accumulating and reporting costs; consistency in allocating costs; accounting for unallowable costs; allocation of direct and indirect costs", "relevance": "Core CAS standards governing indirect cost pools, consistent allocation, and identification and exclusion of expressly unallowable costs"},
    {"citation": "FAR 52.216-7", "title": "Allowable Cost and Payment", "relevance": "Requires the annual incurred cost submission (ICS) within six months after fiscal year end, adequate for DCAA audit"},
    {"citation": "FAR 31.205", "title": "Selected Costs", "relevance": "Cost principles for allowability, including FAR 31.205-6 compensation and the statutory executive compensation ceiling"},
    {"citation": "FAR 42.704", "title": "Billing Rates", "relevance": "Provisional billing rates should approximate anticipated final rates; significant variance can trigger a unilateral rate revision or payment withholding"},
    {"citation": "DFARS 252.242-7006", "title": "Accounting System Administration", "relevance": "Requires an adequate accounting system that identifies and segregates unallowable costs and supports incurred cost submissions"},
]


_CAS_REMEDIATION = {
    "ics_delinquent_or_rejected": ("Submit (or correct and resubmit) the FAR 52.216-7 incurred cost submission with all required schedules and the adequacy checklist, and notify the Contracting Officer and DCAA.", "FAR 52.216-7"),
    "ics_past_due": ("Finalize and submit the overdue incurred cost submission immediately to avoid unilateral rate determination or payment withholding.", "FAR 52.216-7"),
    "ics_due_soon": ("Complete the incurred cost proposal schedules and adequacy checklist before the six-month FAR 52.216-7 due date.", "FAR 52.216-7"),
    "ds1_missing_or_inadequate": ("Prepare or revise the CASB DS-1 Disclosure Statement and submit it to the cognizant Federal agency official / CFAO for an adequacy determination.", "FAR Part 30"),
    "cas_noncompliance_cost_impact_open": ("Prepare the CAS noncompliance cost-impact proposal, agree the adjustment with the CFAO, and close the noncompliance notice.", "FAR Part 30"),
    "ds1_pending_dcaa_review": ("Follow up with DCAA / CFAO on the pending DS-1 adequacy review and respond promptly to any adequacy questions.", "FAR Part 30"),
    "cas_405_unallowables_not_segregated": ("Identify and segregate expressly unallowable costs in the accounting system and exclude them from billings and incurred cost claims.", "CAS 401 / 402 / 405 / 418"),
    "far_31_205_6_exec_comp_cap_breach": ("Cap executive compensation at the applicable statutory ceiling and remove the excess from claimed indirect costs.", "FAR 31.205"),
    "pbr_indirect_rate_variance": ("Request a provisional billing rate revision under FAR 42.704 so billed rates approximate anticipated actual rates, and reconcile over- and under-billings.", "FAR 42.704"),
    "dcaa_questioned_costs_open": ("Resolve open DCAA questioned costs (support, negotiate, or concede) and adjust billings for conceded amounts.", "DFARS 252.242-7006"),
}


_CAS_ORDER = list(_CAS_REMEDIATION)


def ensure_cas_ics_table() -> None:
    try:
        with conn() as c:
            c.executescript(CAS_ICS_SCHEMA)
    except Exception:
        pass


def _cas_date(v):
    s = str(v or "").strip()
    if not s:
        return None
    try:
        return dt.date.fromisoformat(s[:10])
    except ValueError:
        return None


def _cas_int(v, default=0) -> int:
    try:
        return int(v if v is not None else default)
    except (TypeError, ValueError):
        return default


def build_cas_ics_audit(fiscal_year: str = "", pbr_variance_warn_pct: float = 3.0) -> dict:
    """Audit FAR Part 30 CAS / DS-1 compliance, FAR 52.216-7 incurred cost submission readiness, unallowable segregation, PBR variance and questioned costs."""
    ensure_cas_ics_table()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    today = dt.date.today()
    try:
        warn = float(pbr_variance_warn_pct)
    except (TypeError, ValueError):
        warn = 3.0
    if warn != warn or warn < 0:
        warn = 3.0
    fy_filter = str(fiscal_year or "").strip()

    rows = _safe_rows(
        "SELECT id, org_id, fiscal_year, segment_name, cas_tier, ds1_status, ds1_last_updated_ts, ics_due_ts, ics_status, "
        "pbr_indirect_rate_pct, actual_indirect_rate_pct, unallowable_segregated, unallowable_flagged_dollars, exec_comp_cap_breach, "
        "questioned_costs_dollars, cas_noncompliance_open, notes FROM k_cas_ics_filings ORDER BY fiscal_year, segment_name, id"
    )
    if fy_filter:
        rows = [r for r in rows if str(r.get("fiscal_year") or "").strip().lower() == fy_filter.lower()]

    findings: list[dict] = []
    filings = []
    by_segment: dict[str, dict] = {}
    questioned_total = 0.0
    unallow_total = 0.0
    ics_on_time = 0
    ds1_ok = 0

    for r in rows:
        fid = int(r["id"])
        fy = str(r.get("fiscal_year") or "").strip()
        seg = str(r.get("segment_name") or f"Filing #{fid}").strip()
        tier = str(r.get("cas_tier") or "modified").strip().lower()
        ds1 = str(r.get("ds1_status") or "adequate").strip().lower()
        ics = str(r.get("ics_status") or "submitted").strip().lower()
        due_d = _cas_date(r.get("ics_due_ts"))
        days_to_due = (due_d - today).days if due_d else None
        pbr = _safe_float(r.get("pbr_indirect_rate_pct"))
        actual = _safe_float(r.get("actual_indirect_rate_pct"))
        variance = round(actual - pbr, 2)
        seg_ok = 1 if _cas_int(r.get("unallowable_segregated"), 1) == 1 else 0
        unallow = _safe_float(r.get("unallowable_flagged_dollars"))
        exec_breach = 1 if _cas_int(r.get("exec_comp_cap_breach")) == 1 else 0
        questioned = _safe_float(r.get("questioned_costs_dollars"))
        noncomp = 1 if _cas_int(r.get("cas_noncompliance_open")) == 1 else 0

        bs = by_segment.setdefault(seg, {
            "segment_name": seg, "filings": 0, "fiscal_years": [], "questioned_costs_dollars": 0.0,
            "unallowable_flagged_dollars": 0.0, "critical": 0, "high": 0, "medium": 0,
        })
        bs["filings"] += 1
        if fy and fy not in bs["fiscal_years"]:
            bs["fiscal_years"].append(fy)
        bs["questioned_costs_dollars"] += questioned
        bs["unallowable_flagged_dollars"] += unallow
        questioned_total += questioned
        unallow_total += unallow
        row_findings = []

        def add(severity, code, detail, clause, amount=0.0):
            findings.append({
                "severity": severity, "code": code, "filing_id": fid, "fiscal_year": fy, "segment_name": seg,
                "cas_tier": tier, "detail": detail, "clause": clause, "exposure_dollars": round(amount, 2),
            })
            row_findings.append(code)

        label = f"{seg} {fy}".strip()
        on_time = True
        if ics in ("overdue", "rejected"):
            on_time = False
            add("CRITICAL", "ics_delinquent_or_rejected", f"{label}: incurred cost submission is {ics}", "FAR 52.216-7")
        elif ics == "in_progress" and days_to_due is not None:
            if days_to_due < 0:
                on_time = False
                add("CRITICAL", "ics_past_due", f"{label}: incurred cost submission still in progress {abs(days_to_due)} day(s) after its due date ({due_d.isoformat()})", "FAR 52.216-7")
            elif days_to_due <= 45:
                add("HIGH", "ics_due_soon", f"{label}: incurred cost submission in progress and due in {days_to_due} day(s) ({due_d.isoformat()})", "FAR 52.216-7")
        if on_time:
            ics_on_time += 1

        if tier == "full" and ds1 in ("missing", "inadequate"):
            add("CRITICAL", "ds1_missing_or_inadequate", f"{label}: full CAS segment DS-1 Disclosure Statement is {ds1}", "FAR Part 30")
        if noncomp:
            add("CRITICAL", "cas_noncompliance_cost_impact_open", f"{label}: open CAS noncompliance notice with unresolved cost impact", "FAR Part 30")
        if tier == "full" and ds1 == "pending_review":
            add("MEDIUM", "ds1_pending_dcaa_review", f"{label}: DS-1 Disclosure Statement pending DCAA / CFAO adequacy review", "FAR Part 30")
        ds1_compliant = ds1 in ("adequate", "not_required")
        if ds1_compliant:
            ds1_ok += 1

        if not seg_ok:
            add("CRITICAL", "cas_405_unallowables_not_segregated", f"{label}: expressly unallowable costs are not identified and segregated (${unallow:,.2f} flagged)", "CAS 401 / 402 / 405 / 418", unallow)
        if exec_breach:
            add("HIGH", "far_31_205_6_exec_comp_cap_breach", f"{label}: executive compensation exceeds the FAR 31.205-6 statutory ceiling", "FAR 31.205")

        if abs(variance) > warn:
            add("HIGH", "pbr_indirect_rate_variance", f"{label}: actual indirect rate {actual:.2f}% vs provisional billing rate {pbr:.2f}% (variance {variance:+.2f} pts, threshold {warn:.2f})", "FAR 42.704")

        if questioned > 0:
            add("HIGH", "dcaa_questioned_costs_open", f"{label}: ${questioned:,.2f} of DCAA questioned costs remain open", "DFARS 252.242-7006", questioned)

        filings.append({
            "filing_id": fid, "fiscal_year": fy, "segment_name": seg, "cas_tier": tier,
            "ds1_status": ds1, "ds1_last_updated": str(r.get("ds1_last_updated_ts") or ""), "ds1_compliant": ds1_compliant,
            "ics_status": ics, "ics_due": due_d.isoformat() if due_d else "", "days_to_ics_due": days_to_due, "ics_on_time": on_time,
            "pbr_indirect_rate_pct": round(pbr, 2), "actual_indirect_rate_pct": round(actual, 2), "pbr_variance_pct": variance,
            "unallowable_segregated": seg_ok, "unallowable_flagged_dollars": round(unallow, 2),
            "exec_comp_cap_breach": exec_breach, "questioned_costs_dollars": round(questioned, 2),
            "cas_noncompliance_open": noncomp, "finding_codes": row_findings,
        })

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["segment_name"], f["fiscal_year"], f["filing_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    for f in findings:
        bs = by_segment.get(f["segment_name"])
        if bs is not None:
            bs[f["severity"].lower()] += 1

    score = round(max(0.0, min(100.0, 100.0 - 20.0 * crit - 10.0 * high - 4.0 * med)), 1)
    grade = _letter_grade(score)
    if crit:
        risk = "High — Unilateral Rate / Withholding Risk"
    elif high or med:
        risk = "Elevated"
    else:
        risk = "Low"
    n = len(rows)
    ics_pct = round(ics_on_time / n * 100.0, 1) if n else 100.0
    ds1_pct = round(ds1_ok / n * 100.0, 1) if n else 100.0

    remediation = []
    for cde in _CAS_ORDER:
        hits = [f for f in findings if f["code"] == cde]
        if hits:
            action, clause = _CAS_REMEDIATION[cde]
            remediation.append({
                "priority": 0, "code": cde, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "segments": sorted({h["segment_name"] for h in hits}),
                "exposure_dollars": round(sum(h["exposure_dollars"] for h in hits), 2),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    segs_out = []
    for bs in sorted(by_segment.values(), key=lambda x: x["segment_name"]):
        bs["questioned_costs_dollars"] = round(bs["questioned_costs_dollars"], 2)
        bs["unallowable_flagged_dollars"] = round(bs["unallowable_flagged_dollars"], 2)
        segs_out.append(bs)

    return {
        "generated_at": now_s,
        "fiscal_year_filter": fy_filter or None,
        "pbr_variance_warn_pct": warn,
        "cas_ics_score": score,
        "grade": grade,
        "dcaa_audit_risk_level": risk,
        "total_questioned_costs_dollars": round(questioned_total, 2),
        "total_unallowable_flagged_dollars": round(unallow_total, 2),
        "ics_on_time_pct": ics_pct,
        "ds1_compliant_pct": ds1_pct,
        "summary": {
            "filings": n,
            "segments": len(by_segment),
            "fiscal_years": sorted({str(r.get("fiscal_year") or "") for r in rows if r.get("fiscal_year")}),
            "ics_on_time_filings": ics_on_time,
            "ics_on_time_pct": ics_pct,
            "ds1_compliant_filings": ds1_ok,
            "ds1_compliant_pct": ds1_pct,
            "total_questioned_costs_dollars": round(questioned_total, 2),
            "total_unallowable_flagged_dollars": round(unallow_total, 2),
            "cas_ics_score": score,
            "grade": grade,
            "dcaa_audit_risk_level": risk,
            "findings_total": len(findings),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "by_segment": segs_out,
        "filings": filings,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": CAS_ICS_REFERENCES,
    }


def render_cas_ics_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# CAS, DS-1 & DCAA Incurred Cost Submission Readiness Report — Grade {rep['grade']} ({rep['cas_ics_score']}/100)",
        f"- Generated: {rep['generated_at']}",
        f"- Filings: **{s['filings']}** across **{s['segments']}** segment(s) | Fiscal years: {', '.join(s['fiscal_years']) or '-'}" + (f" | Filter: {rep['fiscal_year_filter']}" if rep.get("fiscal_year_filter") else ""),
        f"- DCAA Audit Risk: **{rep['dcaa_audit_risk_level']}**",
        f"- ICS On Time: **{rep['ics_on_time_pct']}%** ({s['ics_on_time_filings']}/{s['filings']}) | DS-1 Compliant: **{rep['ds1_compliant_pct']}%** ({s['ds1_compliant_filings']}/{s['filings']})",
        f"- Questioned Costs: **${rep['total_questioned_costs_dollars']:,.2f}** | Unallowable Costs Flagged: **${rep['total_unallowable_flagged_dollars']:,.2f}**",
        f"- Findings: **{s['critical_findings']}** critical | **{s['high_findings']}** high | **{s['medium_findings']}** medium | PBR variance warning: {rep['pbr_variance_warn_pct']} pts",
    ]
    if rep["by_segment"]:
        lines.extend(["", "## Segment Breakdown", "", "| Segment | Fiscal Years | Filings | Questioned Costs | Unallowable Flagged | Critical | High | Medium |", "|---|---|---|---|---|---|---|---|"])
        for b in rep["by_segment"]:
            lines.append(f"| {b['segment_name']} | {', '.join(b['fiscal_years']) or '-'} | {b['filings']} | ${b['questioned_costs_dollars']:,.2f} | ${b['unallowable_flagged_dollars']:,.2f} | {b['critical']} | {b['high']} | {b['medium']} |")
    if rep["filings"]:
        lines.extend(["", "## Filings", "", "| FY | Segment | CAS Tier | DS-1 | ICS | ICS Due | PBR % | Actual % | Variance | Questioned | Findings |", "|---|---|---|---|---|---|---|---|---|---|---|"])
        for x in rep["filings"]:
            lines.append(f"| {x['fiscal_year']} | {x['segment_name']} | {x['cas_tier']} | {x['ds1_status']} | {x['ics_status']} | {x['ics_due'] or '-'} | {x['pbr_indirect_rate_pct']} | {x['actual_indirect_rate_pct']} | {x['pbr_variance_pct']:+.2f} | ${x['questioned_costs_dollars']:,.2f} | {', '.join(x['finding_codes']) or 'none'} |")
    lines.extend(["", "## Findings"])
    if rep["findings"]:
        lines.extend(["", "| Severity | Code | FY | Segment | Detail | Clause |", "|---|---|---|---|---|---|"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {f['fiscal_year']} | {f['segment_name']} | {f['detail']} | {f['clause']} |")
    else:
        lines.append("No findings. CAS, DS-1 and incurred cost submissions meet the audited checks.")
    lines.extend(["", "## Remediation Checklist"])
    if rep["remediation_plan"]:
        for x in rep["remediation_plan"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References"])
    for x in rep["references"]:
        lines.append(f"- **{x['citation']}** — {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/cas-ics-audit")
def api_contracts_cas_ics_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    fy = str(p.get("fiscal_year") or "").strip()
    try:
        warn = float(p.get("pbr_variance_warn_pct") if p.get("pbr_variance_warn_pct") not in (None, "") else 3.0)
    except Exception:
        warn = 3.0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_cas_ics_audit(fiscal_year=fy, pbr_variance_warn_pct=warn)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_cas_ics_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-cas-ics-audit.md"'},
        )
    return JSONResponse(rep)

ETHICS_REFERENCES = [
    {"citation": "FAR 52.203-13", "title": "Contractor Code of Business Ethics and Conduct", "relevance": "Written code of business ethics, ethics and compliance training, internal control system, ethics hotline, and timely disclosure to the OIG and Contracting Officer"},
    {"citation": "FAR 9.4 Suspension & Debarment", "title": "Debarment, Suspension, and Ineligibility", "relevance": "Causes for suspension or debarment, including knowing failure to timely disclose credible evidence of fraud, false claims, or significant overpayment"},
    {"citation": "31 USC 3729 False Claims Act", "title": "False Claims Act", "relevance": "Civil liability for knowingly presenting false claims or knowingly concealing or improperly avoiding an obligation to pay the Government"},
    {"citation": "FAR 52.209-6 SAM Exclusions", "title": "Protecting the Government's Interest When Subcontracting with Contractors Debarred, Suspended, or Proposed for Debarment", "relevance": "Screen principals and subcontractors in SAM.gov and do not subcontract with excluded parties"},
    {"citation": "FAR 52.203-7 Anti-Kickback", "title": "Anti-Kickback Procedures", "relevance": "Prohibition on kickbacks, reasonable procedures to detect and prevent them, and reporting suspected violations"},
    {"citation": "FAR 52.203-12 Byrd Anti-Lobbying", "title": "Limitation on Payments to Influence Certain Federal Transactions", "relevance": "Certification that no appropriated funds were used for lobbying, with disclosure of lobbying paid from other funds"},
]


_ETHICS_ACTIONS = {
    "oig_mandatory_disclosure_overdue": ("Make the mandatory disclosure to the agency OIG and Contracting Officer now, preserve evidence, and document the investigation and corrective action.", "FAR 52.203-13(b)(3) / FAR 9.4"),
    "sam_active_exclusion_detected": ("Stop new awards and subcontracting with the excluded party, notify the Contracting Officer, and replace the excluded tier-2 vendor.", "FAR 52.209-6 / FAR 9.4"),
    "ethics_training_critical_gap": ("Launch a mandatory make-up cycle for annual ethics and False Claims Act training and track completion until it reaches the target.", "FAR 52.203-13(c)"),
    "code_of_ethics_outdated": ("Review, approve, and reissue the written contractor code of business ethics and conduct, and record the review date.", "FAR 52.203-13(b)(1)"),
    "ethics_hotline_unverified": ("Verify the ethics and compliance hotline is posted, reachable, and monitored, and record the verification.", "FAR 52.203-13(b)(2)"),
    "ethics_training_below_target": ("Assign outstanding annual ethics and False Claims Act training and follow up until completion meets the target.", "FAR 52.203-13(c)"),
    "significant_overpayment_unrefunded": ("Quantify the significant overpayment, refund it to the Government promptly, and include it in the OIG disclosure where credible evidence exists.", "FAR 52.203-13(b)(3) / 31 USC 3729"),
    "sam_screening_incomplete": ("Screen every remaining principal and subcontractor in SAM.gov before award or subcontract and retain the screening record.", "FAR 52.209-6"),
    "anti_kickback_certification_missing": ("Complete the anti-kickback certification and confirm reasonable procedures to prevent and detect kickbacks are in place.", "FAR 52.203-7"),
    "byrd_lobbying_certification_missing": ("Obtain and file the Byrd Anti-Lobbying certification (and SF-LLL disclosure if applicable) for the affected business unit.", "FAR 52.203-12"),
}


_ETHICS_ORDER = list(_ETHICS_ACTIONS)


def ensure_ethics_compliance_table() -> None:
    try:
        with conn() as c:
            c.executescript(ETHICS_COMPLIANCE_SCHEMA)
    except Exception:
        pass


def _eth_int(v, default: int = 0) -> int:
    try:
        return int(v if v is not None else default)
    except (TypeError, ValueError):
        return default


def _eth_debarment_risk(crit: int, high: int, med: int) -> str:
    if crit > 0:
        return "Severe \u2014 FAR 9.4 Suspension/Debarment Risk"
    if high > 0 or med > 0:
        return "Elevated"
    return "Low"


def build_ethics_disclosure_audit(business_unit: str = "", training_min_pct: float = 95.0) -> dict:
    """Audit FAR 52.203-13 ethics program controls, OIG mandatory disclosure, overpayments, SAM exclusion screening, and anti-kickback / Byrd certifications by business unit."""
    ensure_ethics_compliance_table()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    try:
        tmin = float(training_min_pct if training_min_pct not in (None, "") else 95.0)
    except (TypeError, ValueError):
        tmin = 95.0
    tmin = max(0.0, min(100.0, tmin))
    bu_filter = str(business_unit or "").strip()

    rows = _safe_rows(
        "SELECT id, org_id, business_unit, code_of_ethics_current, code_last_reviewed_ts, training_assigned_count, training_completed_count, "
        "hotline_verified, oig_disclosure_status, credible_evidence_days_open, sam_screened_count, sam_total_entities, sam_active_exclusions, "
        "anti_kickback_certified, byrd_lobbying_certified, overpayment_unrefunded_dollars, notes FROM k_ethics_compliance_controls ORDER BY business_unit, id"
    )
    if bu_filter:
        rows = [r for r in rows if str(r.get("business_unit") or "").strip().lower() == bu_filter.lower()]

    findings: list[dict] = []
    controls = []
    by_unit: dict[str, dict] = {}
    assigned_total = completed_total = 0
    sam_screened_total = sam_entities_total = 0
    exclusions_total = 0
    overpay_total = 0.0

    for r in rows:
        rid = int(r["id"])
        unit = str(r.get("business_unit") or "").strip() or f"Record #{rid}"
        code_ok = _eth_int(r.get("code_of_ethics_current"), 1) != 0
        hotline_ok = _eth_int(r.get("hotline_verified"), 1) != 0
        assigned = max(0, _eth_int(r.get("training_assigned_count")))
        completed = max(0, _eth_int(r.get("training_completed_count")))
        tpct = round((completed / assigned) * 100.0, 2) if assigned > 0 else 100.0
        oig = str(r.get("oig_disclosure_status") or "none").strip().lower()
        days_open = max(0, _eth_int(r.get("credible_evidence_days_open")))
        screened = max(0, _eth_int(r.get("sam_screened_count")))
        entities = max(0, _eth_int(r.get("sam_total_entities")))
        exclusions = max(0, _eth_int(r.get("sam_active_exclusions")))
        ak_ok = _eth_int(r.get("anti_kickback_certified"), 1) != 0
        byrd_ok = _eth_int(r.get("byrd_lobbying_certified"), 1) != 0
        overpay = max(0.0, _safe_float(r.get("overpayment_unrefunded_dollars")))

        assigned_total += assigned
        completed_total += min(completed, assigned) if assigned > 0 else 0
        sam_screened_total += min(screened, entities)
        sam_entities_total += entities
        exclusions_total += exclusions
        overpay_total += overpay

        bu = by_unit.setdefault(unit.lower(), {
            "business_unit": unit, "records": 0, "training_assigned": 0, "training_completed": 0,
            "sam_screened": 0, "sam_total_entities": 0, "sam_active_exclusions": 0,
            "unrefunded_overpayments_dollars": 0.0, "critical": 0, "high": 0, "medium": 0,
        })
        bu["records"] += 1
        bu["training_assigned"] += assigned
        bu["training_completed"] += completed
        bu["sam_screened"] += screened
        bu["sam_total_entities"] += entities
        bu["sam_active_exclusions"] += exclusions
        bu["unrefunded_overpayments_dollars"] += overpay
        rec_findings = []

        def add(severity, code, detail, clause, amount=0.0):
            findings.append({
                "severity": severity, "code": code, "control_id": rid, "business_unit": unit,
                "detail": detail, "clause": clause, "exposure_dollars": round(amount, 2),
            })
            rec_findings.append(code)

        if not code_ok:
            add("HIGH", "code_of_ethics_outdated",
                f"{unit}: written contractor code of business ethics and conduct is not current (last reviewed {str(r.get('code_last_reviewed_ts') or '').strip() or 'never'})",
                "FAR 52.203-13(b)(1)")
        if not hotline_ok:
            add("HIGH", "ethics_hotline_unverified",
                f"{unit}: ethics and compliance hotline posting and monitoring not verified",
                "FAR 52.203-13(b)(2)")
        if assigned > 0 and tpct < 85.0:
            add("CRITICAL", "ethics_training_critical_gap",
                f"{unit}: annual ethics and False Claims Act training completion {tpct}% ({completed}/{assigned}) is below 85%",
                "FAR 52.203-13(c)")
        elif assigned > 0 and tpct < tmin:
            add("HIGH", "ethics_training_below_target",
                f"{unit}: annual ethics and False Claims Act training completion {tpct}% ({completed}/{assigned}) is below the {tmin}% target",
                "FAR 52.203-13(c)")
        if oig == "open_unreported":
            add("CRITICAL", "oig_mandatory_disclosure_overdue",
                f"{unit}: credible evidence of a violation has been open {days_open} day(s) without disclosure to the OIG and Contracting Officer",
                "FAR 52.203-13(b)(3) / FAR 9.4")
        if overpay > 0:
            add("HIGH", "significant_overpayment_unrefunded",
                f"{unit}: significant overpayment of ${overpay:,.2f} has not been refunded to the Government",
                "FAR 52.203-13(b)(3) / 31 USC 3729", overpay)
        if exclusions > 0:
            add("CRITICAL", "sam_active_exclusion_detected",
                f"{unit}: {exclusions} active SAM.gov suspension/debarment exclusion(s) detected among screened entities",
                "FAR 52.209-6 / FAR 9.4")
        if entities > 0 and screened < entities:
            add("HIGH", "sam_screening_incomplete",
                f"{unit}: {entities - screened} of {entities} principals/subcontractors not screened in SAM.gov ({screened}/{entities} screened)",
                "FAR 52.209-6")
        if not ak_ok:
            add("HIGH", "anti_kickback_certification_missing",
                f"{unit}: FAR 52.203-7 anti-kickback certification missing",
                "FAR 52.203-7")
        if not byrd_ok:
            add("MEDIUM", "byrd_lobbying_certification_missing",
                f"{unit}: FAR 52.203-12 Byrd Anti-Lobbying certification missing",
                "FAR 52.203-12")

        controls.append({
            "control_id": rid, "business_unit": unit,
            "code_of_ethics_current": 1 if code_ok else 0,
            "code_last_reviewed": str(r.get("code_last_reviewed_ts") or "").strip(),
            "training_assigned_count": assigned, "training_completed_count": completed, "training_pct": tpct,
            "hotline_verified": 1 if hotline_ok else 0,
            "oig_disclosure_status": oig, "credible_evidence_days_open": days_open,
            "sam_screened_count": screened, "sam_total_entities": entities,
            "sam_screening_pct": round(screened / entities * 100.0, 2) if entities > 0 else 100.0,
            "sam_active_exclusions": exclusions,
            "anti_kickback_certified": 1 if ak_ok else 0,
            "byrd_lobbying_certified": 1 if byrd_ok else 0,
            "overpayment_unrefunded_dollars": round(overpay, 2),
            "notes": str(r.get("notes") or ""),
            "finding_codes": rec_findings,
        })

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["business_unit"].lower(), f["control_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    for f in findings:
        by_unit[f["business_unit"].lower()][f["severity"].lower()] += 1

    score = round(max(0.0, min(100.0, 100.0 - 20.0 * crit - 10.0 * high - 4.0 * med)), 1)
    grade = _letter_grade(score)
    risk = _eth_debarment_risk(crit, high, med)
    portfolio_training = round(completed_total / assigned_total * 100.0, 2) if assigned_total > 0 else 100.0
    sam_pct = round(sam_screened_total / sam_entities_total * 100.0, 2) if sam_entities_total > 0 else 100.0

    remediation = []
    for code in _ETHICS_ORDER:
        hits = [f for f in findings if f["code"] == code]
        if hits:
            action, clause = _ETHICS_ACTIONS[code]
            remediation.append({
                "priority": 0, "code": code, "severity": hits[0]["severity"],
                "affected_findings": len(hits),
                "business_units": sorted({h["business_unit"] for h in hits}),
                "exposure_dollars": round(sum(h["exposure_dollars"] for h in hits), 2),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    units_out = []
    for bu in sorted(by_unit.values(), key=lambda x: x["business_unit"].lower()):
        bu["training_pct"] = round(bu["training_completed"] / bu["training_assigned"] * 100.0, 2) if bu["training_assigned"] > 0 else 100.0
        bu["sam_screening_pct"] = round(min(bu["sam_screened"], bu["sam_total_entities"]) / bu["sam_total_entities"] * 100.0, 2) if bu["sam_total_entities"] > 0 else 100.0
        bu["unrefunded_overpayments_dollars"] = round(bu["unrefunded_overpayments_dollars"], 2)
        bu["unit_score"] = round(max(0.0, min(100.0, 100.0 - 20.0 * bu["critical"] - 10.0 * bu["high"] - 4.0 * bu["medium"])), 1)
        bu["grade"] = _letter_grade(bu["unit_score"])
        bu["debarment_risk_level"] = _eth_debarment_risk(bu["critical"], bu["high"], bu["medium"])
        units_out.append(bu)

    return {
        "generated_at": now_s,
        "business_unit_filter": bu_filter or None,
        "training_min_pct": tmin,
        "ethics_compliance_score": score,
        "grade": grade,
        "debarment_risk_level": risk,
        "portfolio_training_pct": portfolio_training,
        "sam_screening_pct": sam_pct,
        "total_active_exclusions": exclusions_total,
        "total_unrefunded_overpayments_dollars": round(overpay_total, 2),
        "summary": {
            "controls_audited": len(rows),
            "business_units": len(by_unit),
            "training_assigned": assigned_total,
            "training_completed": completed_total,
            "portfolio_training_pct": portfolio_training,
            "training_min_pct": tmin,
            "sam_screened_entities": sam_screened_total,
            "sam_total_entities": sam_entities_total,
            "sam_screening_pct": sam_pct,
            "total_active_exclusions": exclusions_total,
            "total_unrefunded_overpayments_dollars": round(overpay_total, 2),
            "ethics_compliance_score": score,
            "grade": grade,
            "debarment_risk_level": risk,
            "findings_total": len(findings),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "by_unit": units_out,
        "controls": controls,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": ETHICS_REFERENCES,
    }


def render_ethics_disclosure_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Executive Business Ethics, OIG Mandatory Disclosure & Debarment Readiness Report \u2014 Grade {rep['grade']} ({rep['ethics_compliance_score']}/100)",
        f"- Generated: {rep['generated_at']}",
        f"- Debarment Risk Level: **{rep['debarment_risk_level']}**",
        f"- Control Records: **{s['controls_audited']}** across **{s['business_units']}** business unit(s)" + (f" (filter: {rep['business_unit_filter']})" if rep.get("business_unit_filter") else ""),
        f"- Portfolio Ethics Training: **{rep['portfolio_training_pct']}%** ({s['training_completed']}/{s['training_assigned']}, target {rep['training_min_pct']}%) | SAM Screening: **{rep['sam_screening_pct']}%** ({s['sam_screened_entities']}/{s['sam_total_entities']})",
        f"- Active SAM Exclusions: **{rep['total_active_exclusions']}** | Unrefunded Overpayments: **${rep['total_unrefunded_overpayments_dollars']:,.2f}**",
        f"- Findings: **{s['critical_findings']}** critical | **{s['high_findings']}** high | **{s['medium_findings']}** medium",
    ]
    if rep["by_unit"]:
        lines.extend(["", "## Business Unit Breakdown", "", "| Business Unit | Score | Grade | Risk | Training % | SAM Screened % | Active Exclusions | Unrefunded Overpayments | Critical | High | Medium |", "|---|---|---|---|---|---|---|---|---|---|---|"])
        for b in rep["by_unit"]:
            lines.append(f"| {b['business_unit']} | {b['unit_score']} | {b['grade']} | {b['debarment_risk_level']} | {b['training_pct']}% | {b['sam_screening_pct']}% | {b['sam_active_exclusions']} | ${b['unrefunded_overpayments_dollars']:,.2f} | {b['critical']} | {b['high']} | {b['medium']} |")
    if rep["controls"]:
        lines.extend(["", "## Ethics Control Records", "", "| Business Unit | Code Current | Hotline | Training % | OIG Status | Days Open | SAM Screened | Exclusions | Anti-Kickback | Byrd | Findings |", "|---|---|---|---|---|---|---|---|---|---|---|"])
        for x in rep["controls"]:
            yn = lambda v: "Yes" if v else "No"
            lines.append(f"| {x['business_unit']} | {yn(x['code_of_ethics_current'])} | {yn(x['hotline_verified'])} | {x['training_pct']}% | {x['oig_disclosure_status']} | {x['credible_evidence_days_open']} | {x['sam_screened_count']}/{x['sam_total_entities']} | {x['sam_active_exclusions']} | {yn(x['anti_kickback_certified'])} | {yn(x['byrd_lobbying_certified'])} | {', '.join(x['finding_codes']) or 'none'} |")
    lines.extend(["", "## Findings"])
    if rep["findings"]:
        lines.extend(["", "| Severity | Code | Business Unit | Detail | Clause |", "|---|---|---|---|---|"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {f['business_unit']} | {f['detail']} | {f['clause']} |")
    else:
        lines.append("No findings. Business ethics, OIG disclosure, SAM screening, and certification records meet the audited checks.")
    lines.extend(["", "## Remediation Checklist"])
    if rep["remediation_plan"]:
        for x in rep["remediation_plan"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References"])
    for x in rep["references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/ethics-mandatory-disclosure-audit")
def api_contracts_ethics_disclosure_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    bu = str(p.get("business_unit") or "").strip()
    raw_min = p.get("training_min_pct")
    try:
        tmin = float(raw_min) if raw_min not in (None, "") else 95.0
    except (TypeError, ValueError):
        tmin = 95.0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_ethics_disclosure_audit(business_unit=bu, training_min_pct=tmin)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_ethics_disclosure_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-ethics-mandatory-disclosure-audit.md"'},
        )
    return JSONResponse(rep)

IP_DATA_RIGHTS_REFERENCES = [
    {"citation": "FAR 52.227-14", "title": "Rights in Data - General", "relevance": "Unlimited, limited and restricted rights in data delivered under civilian agency contracts, and restrictive legends"},
    {"citation": "DFARS 252.227-7013", "title": "Rights in Technical Data - Other Than Commercial Products and Commercial Services", "relevance": "Unlimited, government purpose, limited and restricted rights in noncommercial technical data; marking requirements at 7013(f)"},
    {"citation": "DFARS 252.227-7014", "title": "Rights in Other Than Commercial Computer Software and Other Than Commercial Computer Software Documentation", "relevance": "Unlimited, government purpose and restricted rights in noncommercial computer software; marking requirements at 7014(f)"},
    {"citation": "DFARS 252.227-7017", "title": "Identification and Assertion of Use, Release, or Disclosure Restrictions", "relevance": "Pre-award identification and assertion of restrictions on technical data and computer software"},
    {"citation": "DFARS 252.227-7018", "title": "Rights in Other Than Commercial Technical Data and Computer Software - Small Business Innovation Research (SBIR) Program", "relevance": "SBIR data rights protection period and government rights after the protection period expires"},
    {"citation": "DFARS 252.227-7037", "title": "Validation of Restrictive Markings on Technical Data", "relevance": "Government challenge of restrictive markings; contractor written response due within 60 days"},
]


def ensure_ip_data_rights_table() -> None:
    try:
        with conn() as c:
            c.executescript(IP_DATA_RIGHTS_SCHEMA)
    except Exception:
        pass


def _ip_int(v, default: int = 0) -> int:
    try:
        return int(v if v is not None else default)
    except (TypeError, ValueError):
        return default


def _ip_date(v):
    s = str(v or "").strip()
    if not s:
        return None
    try:
        return dt.date.fromisoformat(s[:10])
    except ValueError:
        return None


_IP_REMEDIATION = {
    "missing_preaward_7017_assertion": ("Add the asset to the DFARS 252.227-7017 identification and assertion list (or submit a post-award assertion with justification) before delivery.", "DFARS 252.227-7017"),
    "missing_restrictive_marking_legend": ("Apply and verify the correct restrictive legend on every delivered copy of the technical data or computer software.", "DFARS 252.227-7013(f) / 7014(f)"),
    "open_dfars_7037_rights_challenge": ("Prepare and submit the written justification of the restrictive marking within the 60-day DFARS 252.227-7037 response window.", "DFARS 252.227-7037"),
    "missing_private_expense_evidence": ("Assemble the private-expense development ledger (funding source, cost records) supporting the limited, restricted or commercial rights assertion.", "DFARS 252.227-7013 / 7014"),
    "copyleft_oss_ip_contamination": ("Replace or isolate the copyleft open-source component, or re-baseline the rights assertion, so delivered software is not subject to copyleft obligations.", "DFARS 252.227-7014"),
    "sbir_protection_expired": ("Confirm the SBIR protection period end date and mark deliverables for the government rights that apply after expiry.", "DFARS 252.227-7018"),
    "sbir_protection_expiring_soon": ("Plan SBIR data protection close-out: confirm extension eligibility, update markings, and brief the program office before expiry.", "DFARS 252.227-7018"),
}


_IP_ORDER = list(_IP_REMEDIATION)


def build_data_rights_ip_audit(contract_id: int = 0, sbir_warn_days: int = 180) -> dict:
    """Audit FAR 52.227 / DFARS 252.227 IP and technical data rights: pre-award assertions, restrictive markings, private-expense evidence, copyleft conflicts, 7037 challenges and SBIR protection expiry."""
    ensure_ip_data_rights_table()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    today = dt.date.today()
    warn_days = _ip_int(sbir_warn_days, 180)
    if warn_days < 0:
        warn_days = 180
    cid_filter = max(0, _ip_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, org_id, contract_id, asset_name, ip_category, asserted_rights, preaward_7017_filed, marking_legend_verified, "
        "private_expense_documented, copyleft_oss_conflict, challenge_status, challenge_due_ts, sbir_expiry_ts, "
        "estimated_ip_value_dollars, notes FROM k_ip_data_rights ORDER BY contract_id, id"
    )
    cmap = {int(r["id"]): r for r in _safe_rows("SELECT id, name, contract_no, status FROM fin_customer_contracts")}
    if cid_filter > 0:
        rows = [r for r in rows if _ip_int(r.get("contract_id"), 0) == cid_filter]

    def cinfo(cid):
        c = cmap.get(cid) or {}
        return {
            "contract_no": str(c.get("contract_no") or ""),
            "contract_name": str(c.get("name") or (f"Contract #{cid}" if cid else "Unassigned")),
        }

    findings: list[dict] = []
    assets: list[dict] = []
    by_contract: dict[int, dict] = {}
    total_value = 0.0
    at_risk_ids: set[int] = set()
    marking_ok = 0
    preaward_ok = 0

    for r in rows:
        aid = int(r["id"])
        cid = _ip_int(r.get("contract_id"), 0)
        name = str(r.get("asset_name") or f"Asset #{aid}").strip()
        cat = str(r.get("ip_category") or "computer_software").strip().lower()
        rights = str(r.get("asserted_rights") or "restricted").strip().lower()
        pre = 1 if _ip_int(r.get("preaward_7017_filed"), 1) == 1 else 0
        mark = 1 if _ip_int(r.get("marking_legend_verified"), 1) == 1 else 0
        priv = 1 if _ip_int(r.get("private_expense_documented"), 1) == 1 else 0
        copyleft = 1 if _ip_int(r.get("copyleft_oss_conflict"), 0) == 1 else 0
        chal = str(r.get("challenge_status") or "none").strip().lower()
        chal_due = _ip_date(r.get("challenge_due_ts"))
        sbir_exp = _ip_date(r.get("sbir_expiry_ts"))
        value = _safe_float(r.get("estimated_ip_value_dollars"))
        ci = cinfo(cid)
        row_codes: list[str] = []
        row_sev: list[str] = []

        def add(severity, code, detail, clause):
            f = {"severity": severity, "code": code, "asset_id": aid, "asset_name": name, "contract_id": cid or None,
                 "asserted_rights": rights, "ip_category": cat, "detail": detail, "clause": clause,
                 "ip_value_dollars": round(value, 2)}
            f.update(ci)
            findings.append(f)
            row_codes.append(code)
            row_sev.append(severity)

        restricted_assertion = rights != "unlimited"
        if restricted_assertion and pre == 0:
            add("CRITICAL", "missing_preaward_7017_assertion", f"{name}: {rights} rights asserted but no DFARS 252.227-7017 pre-award assertion is on file", "DFARS 252.227-7017")
        if restricted_assertion and mark == 0:
            add("CRITICAL", "missing_restrictive_marking_legend", f"{name}: {rights} rights asserted but the restrictive marking legend is not verified", "DFARS 252.227-7013(f) / 7014(f)")
        if rights in ("limited", "restricted", "commercial") and priv == 0:
            add("HIGH", "missing_private_expense_evidence", f"{name}: {rights} rights asserted without documented private-expense development evidence", "DFARS 252.227-7013 / 7014")
        if restricted_assertion and copyleft == 1:
            add("HIGH", "copyleft_oss_ip_contamination", f"{name}: copyleft open-source license conflict inside an asset asserted as {rights}", "DFARS 252.227-7014")
        if chal == "open_challenge":
            due_txt = ""
            if chal_due is not None:
                dd = (chal_due - today).days
                due_txt = f"; response due {chal_due.isoformat()} ({dd} day(s) remaining)" if dd >= 0 else f"; response was due {chal_due.isoformat()} ({abs(dd)} day(s) ago)"
            add("CRITICAL", "open_dfars_7037_rights_challenge", f"{name}: open government challenge to restrictive markings under DFARS 252.227-7037{due_txt}", "DFARS 252.227-7037")
        sbir_days = None
        if rights == "sbir" and sbir_exp is not None:
            sbir_days = (sbir_exp - today).days
            if sbir_days < 0:
                add("HIGH", "sbir_protection_expired", f"{name}: SBIR data rights protection expired {abs(sbir_days)} day(s) ago ({sbir_exp.isoformat()})", "DFARS 252.227-7018")
            elif sbir_days <= warn_days:
                add("MEDIUM", "sbir_protection_expiring_soon", f"{name}: SBIR data rights protection expires in {sbir_days} day(s) ({sbir_exp.isoformat()}), within the {warn_days}-day warning window", "DFARS 252.227-7018")

        total_value += value
        if any(s in ("CRITICAL", "HIGH") for s in row_sev):
            at_risk_ids.add(aid)
        m_ok = (not restricted_assertion) or mark == 1
        p_ok = (not restricted_assertion) or pre == 1
        marking_ok += 1 if m_ok else 0
        preaward_ok += 1 if p_ok else 0

        bc = by_contract.setdefault(cid, {
            "contract_id": cid or None, **ci, "assets": 0, "ip_portfolio_value_dollars": 0.0, "ip_value_at_risk_dollars": 0.0,
            "asserted_rights": [], "critical": 0, "high": 0, "medium": 0,
        })
        bc["assets"] += 1
        bc["ip_portfolio_value_dollars"] += value
        if aid in at_risk_ids:
            bc["ip_value_at_risk_dollars"] += value
        if rights not in bc["asserted_rights"]:
            bc["asserted_rights"].append(rights)
        for s in row_sev:
            bc[s.lower()] += 1

        assets.append({
            "asset_id": aid, "contract_id": cid or None, **ci, "asset_name": name, "ip_category": cat, "asserted_rights": rights,
            "preaward_7017_filed": pre, "marking_legend_verified": mark, "private_expense_documented": priv,
            "copyleft_oss_conflict": copyleft, "challenge_status": chal,
            "challenge_due": chal_due.isoformat() if chal_due else "",
            "challenge_days_remaining": (chal_due - today).days if chal_due else None,
            "sbir_expiry": sbir_exp.isoformat() if sbir_exp else "", "sbir_days_remaining": sbir_days,
            "estimated_ip_value_dollars": round(value, 2), "at_risk": aid in at_risk_ids,
            "marking_compliant": m_ok, "preaward_7017_compliant": p_ok, "finding_codes": row_codes,
        })

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["asset_name"], f["asset_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    score = round(max(0.0, min(100.0, 100.0 - 20.0 * crit - 10.0 * high - 4.0 * med)), 1)
    grade = _letter_grade(score)
    if crit:
        risk = "Critical \u2014 Unlimited Rights Forfeiture Risk"
    elif high or med:
        risk = "Elevated"
    else:
        risk = "Low"
    n = len(rows)
    value_at_risk = round(sum(_safe_float(r.get("estimated_ip_value_dollars")) for r in rows if int(r["id"]) in at_risk_ids), 2)
    marking_pct = round(marking_ok / n * 100.0, 1) if n else 100.0
    preaward_pct = round(preaward_ok / n * 100.0, 1) if n else 100.0

    remediation = []
    for cde in _IP_ORDER:
        hits = [f for f in findings if f["code"] == cde]
        if hits:
            action, clause = _IP_REMEDIATION[cde]
            remediation.append({
                "priority": 0, "code": cde, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "assets": sorted({h["asset_name"] for h in hits}),
                "ip_value_dollars": round(sum({h["asset_id"]: h["ip_value_dollars"] for h in hits}.values()), 2),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    contracts_out = []
    for bc in sorted(by_contract.values(), key=lambda x: (x["contract_id"] or 0)):
        bc["ip_portfolio_value_dollars"] = round(bc["ip_portfolio_value_dollars"], 2)
        bc["ip_value_at_risk_dollars"] = round(bc["ip_value_at_risk_dollars"], 2)
        contracts_out.append(bc)

    return {
        "generated_at": now_s,
        "contract_id_filter": cid_filter or None,
        "sbir_warn_days": warn_days,
        "ip_protection_score": score,
        "grade": grade,
        "ip_forfeiture_risk_level": risk,
        "total_ip_portfolio_value_dollars": round(total_value, 2),
        "ip_value_at_risk_dollars": value_at_risk,
        "marking_compliant_pct": marking_pct,
        "preaward_7017_pct": preaward_pct,
        "summary": {
            "assets_audited": n,
            "contracts_audited": len(by_contract),
            "assets_at_risk": len(at_risk_ids),
            "total_ip_portfolio_value_dollars": round(total_value, 2),
            "ip_value_at_risk_dollars": value_at_risk,
            "marking_compliant_pct": marking_pct,
            "preaward_7017_pct": preaward_pct,
            "ip_protection_score": score,
            "grade": grade,
            "ip_forfeiture_risk_level": risk,
            "findings_total": len(findings),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "by_contract": contracts_out,
        "assets": assets,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": IP_DATA_RIGHTS_REFERENCES,
    }


def render_data_rights_ip_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Executive IP & Technical Data Rights Protection Report \u2014 Grade {rep['grade']} ({rep['ip_protection_score']}/100)",
        f"- Generated: {rep['generated_at']}",
        f"- IP Forfeiture Risk Level: **{rep['ip_forfeiture_risk_level']}**",
        f"- Assets Audited: **{s['assets_audited']}** across **{s['contracts_audited']}** contract(s) | Assets at Risk: **{s['assets_at_risk']}**",
        f"- IP Portfolio Value: **${rep['total_ip_portfolio_value_dollars']:,.2f}** | IP Value at Risk: **${rep['ip_value_at_risk_dollars']:,.2f}**",
        f"- Marking Legend Compliant: **{rep['marking_compliant_pct']:.1f}%** | Pre-Award 7017 Assertion Compliant: **{rep['preaward_7017_pct']:.1f}%**",
        f"- Findings: **{s['critical_findings']}** critical | **{s['high_findings']}** high | **{s['medium_findings']}** medium | SBIR warning window: {rep['sbir_warn_days']} days",
    ]
    if rep["by_contract"]:
        lines.extend(["", "## Contract Breakdown", "", "| Contract | Number | Assets | Rights Asserted | Portfolio Value | Value at Risk | Crit | High | Med |", "|---|---|---:|---|---:|---:|---:|---:|---:|"])
        for b in rep["by_contract"]:
            lines.append(f"| {b['contract_name']} | {b['contract_no'] or '-'} | {b['assets']} | {', '.join(b['asserted_rights'])} | ${b['ip_portfolio_value_dollars']:,.2f} | ${b['ip_value_at_risk_dollars']:,.2f} | {b['critical']} | {b['high']} | {b['medium']} |")
    if rep["assets"]:
        lines.extend(["", "## IP Asset Register", "", "| Asset | Contract | Category | Asserted Rights | 7017 Filed | Legend Verified | Private Expense | Copyleft | Challenge | SBIR Expiry | Value |", "|---|---|---|---|---|---|---|---|---|---|---:|"])
        for a in rep["assets"]:
            yn = lambda v: "Yes" if v else "No"
            lines.append(
                f"| {a['asset_name']} | {a['contract_name']} | {a['ip_category']} | {a['asserted_rights']} | {yn(a['preaward_7017_filed'])} | {yn(a['marking_legend_verified'])} | "
                f"{yn(a['private_expense_documented'])} | {yn(a['copyleft_oss_conflict'])} | {a['challenge_status']} | {a['sbir_expiry'] or '-'} | ${a['estimated_ip_value_dollars']:,.2f} |"
            )
    lines.extend(["", "## Findings"])
    if rep["findings"]:
        lines.extend(["", "| Severity | Code | Asset | Contract | Detail | Clause |", "|---|---|---|---|---|---|"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {f['asset_name']} | {f['contract_name']} | {f['detail']} | {f['clause']} |")
    else:
        lines.append("No findings. IP and technical data rights records meet the audited checks.")
    lines.extend(["", "## Remediation Checklist"])
    if rep["remediation_plan"]:
        for x in rep["remediation_plan"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References"])
    for x in rep["references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/data-rights-ip-audit")
def api_contracts_data_rights_ip_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    try:
        cid = int(p.get("contract_id") or 0)
    except Exception:
        cid = 0
    try:
        warn = int(p.get("sbir_warn_days") if p.get("sbir_warn_days") not in (None, "") else 180)
    except Exception:
        warn = 180
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_data_rights_ip_audit(contract_id=cid, sbir_warn_days=warn)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_data_rights_ip_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-data-rights-ip-audit.md"'},
        )
    return JSONResponse(rep)

TAA_DESIGNATED_COUNTRIES = frozenset({
    "US", "CA", "MX", "GB", "DE", "FR", "JP", "KR", "TW", "AU", "NZ", "IL", "NL", "SE", "NO", "FI", "DK", "IT", "ES", "PL",
    "CZ", "IE", "CH", "SG", "BE", "AT", "PT", "EE", "LV", "LT", "LU", "GR", "HU", "RO", "BG", "HR", "SI", "SK", "CY", "MT",
    "IS", "LI", "UA", "MD", "ME", "AM", "CL", "CO", "CR", "DO", "SV", "GT", "HN", "NI", "PA", "PE", "MA", "OM", "BH", "HK",
    "AW",
})


TAA_NON_DESIGNATED_EXAMPLES = frozenset({"CN", "IN", "RU", "VN", "TH", "ID", "MY", "BR", "PK", "BY", "IR", "KP"})


NDAA_889_ATTESTATION_MAX_AGE_DAYS = 365


SUPPLY_ORIGIN_REMEDIATION = {
    "ndaa_889_part_a_prohibited_delivery": ("Remove and replace the prohibited telecommunications equipment or services before delivery, quarantine the affected stock, and notify the Contracting Officer.", "FAR 52.204-25(b)(1) / NDAA FY2019 Section 889(a)(1)(A)"),
    "ndaa_889_part_b_enterprise_use": ("Stop enterprise use of the prohibited equipment, system or service, replace it with a compliant alternative, and update the Section 889 representation.", "FAR 52.204-25(b)(2) / NDAA FY2019 Section 889(a)(1)(B)"),
    "ndaa_889_attestation_stale": ("Obtain a current supplier Section 889 representation (annual) and record the attestation date on the item.", "FAR 52.204-24 / FAR 52.204-26"),
    "taa_non_designated_origin": ("Source the item from a TAA-designated country, obtain an approved TAA waiver or nonavailability determination, or remove it from the offer.", "FAR 52.225-5 / FAR 25.4"),
    "baa_domestic_content_shortfall": ("Raise domestic component content above the Buy American threshold, qualify the item as a domestic end product, or obtain an approved BAA waiver.", "FAR 52.225-1 / FAR 25.1"),
    "specialty_metals_noncompliant": ("Procure specialty metals melted or produced in the United States or a qualifying country and retain mill certificates.", "DFARS 252.225-7009 / DFARS 252.225-7012"),
}


_SUPPLY_ORIGIN_ORDER = list(SUPPLY_ORIGIN_REMEDIATION)


SUPPLY_ORIGIN_REFERENCES = [
    {"citation": "FAR 52.204-25 NDAA Section 889", "title": "Prohibition on Contracting for Certain Telecommunications and Video Surveillance Services or Equipment", "relevance": "Prohibits delivering (Part A) or using (Part B) prohibited telecommunications and video surveillance equipment or services from restricted sources"},
    {"citation": "FAR 52.225-5 TAA", "title": "Trade Agreements", "relevance": "End products must be U.S.-made or substantially transformed in a designated country unless a waiver applies"},
    {"citation": "FAR 52.225-1 Buy American Act", "title": "Buy American - Supplies", "relevance": "Domestic end products must meet the domestic component content threshold unless a waiver applies"},
    {"citation": "DFARS 252.225-7009 Specialty Metals", "title": "Restriction on Acquisition of Certain Articles Containing Specialty Metals", "relevance": "Specialty metals in listed articles must be melted or produced in the United States or a qualifying country (see also the Berry Amendment, DFARS 252.225-7012)"},
    {"citation": "31 USC 3729 False Claims Act", "title": "False Claims Act", "relevance": "False country-of-origin or Section 889 certifications can create treble-damages liability"},
]


def ensure_supply_origin_889_table() -> None:
    try:
        with conn() as c:
            c.executescript(SUPPLY_ORIGIN_889_SCHEMA)
    except Exception:
        pass


def _so_int(v, default: int = 0) -> int:
    try:
        return int(v if v is not None else default)
    except (TypeError, ValueError):
        return default


def _so_risk_level(crit: int, high: int, med: int) -> str:
    if crit > 0:
        return "Critical \u2014 FCA / Award-Block Risk"
    if high > 0 or med > 0:
        return "Elevated"
    return "Low"


def build_supply_origin_889_audit(contract_id: int = 0, baa_min_domestic_pct: float = 65.0) -> dict:
    """Audit Buy American Act, Trade Agreements Act, NDAA Section 889 and specialty metals supply-chain origin compliance per delivered item."""
    ensure_supply_origin_889_table()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    today = dt.date.today()
    try:
        bmin = float(baa_min_domestic_pct if baa_min_domestic_pct not in (None, "") else 65.0)
    except (TypeError, ValueError):
        bmin = 65.0
    if bmin != bmin:
        bmin = 65.0
    bmin = max(0.0, min(100.0, bmin))
    cid_filter = max(0, _so_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, org_id, contract_id, item_sku, item_name, manufacturer, country_of_origin, taa_applicable, taa_waiver_approved, "
        "baa_applicable, domestic_content_pct, baa_waiver_approved, ndaa_889_part_a_hit, ndaa_889_part_b_hit, ndaa_889_attestation_ts, "
        "specialty_metals_applicable, specialty_metals_compliant, order_value_dollars, notes "
        "FROM k_supply_origin_889 ORDER BY contract_id, item_sku, id"
    )
    contracts = _safe_rows("SELECT id, name, contract_no, status FROM fin_customer_contracts")
    cmap = {int(r["id"]): r for r in contracts}
    if cid_filter > 0:
        rows = [r for r in rows if _so_int(r.get("contract_id"), 0) == cid_filter]

    def cinfo(cid):
        c = cmap.get(cid) or {}
        return {
            "contract_no": str(c.get("contract_no") or ""),
            "contract_name": str(c.get("name") or (f"Contract #{cid}" if cid else "Unassigned")),
        }

    findings: list[dict] = []
    items: list[dict] = []
    by_contract: dict[int, dict] = {}
    total_value = 0.0
    noncompliant_value = 0.0
    taa_total = taa_ok = 0
    clean_889 = 0

    for r in rows:
        iid = int(r["id"])
        cid = _so_int(r.get("contract_id"), 0)
        sku = str(r.get("item_sku") or "").strip()
        name = str(r.get("item_name") or "").strip() or sku or f"Item #{iid}"
        country = str(r.get("country_of_origin") or "").strip().upper()
        taa_app = _so_int(r.get("taa_applicable"), 1) == 1
        taa_waiver = _so_int(r.get("taa_waiver_approved"), 0) == 1
        baa_app = _so_int(r.get("baa_applicable"), 0) == 1
        baa_waiver = _so_int(r.get("baa_waiver_approved"), 0) == 1
        domestic = _safe_float(r.get("domestic_content_pct"), 100.0)
        part_a = _so_int(r.get("ndaa_889_part_a_hit"), 0) == 1
        part_b = _so_int(r.get("ndaa_889_part_b_hit"), 0) == 1
        att_raw = str(r.get("ndaa_889_attestation_ts") or "").strip()
        att = _parse_iso_date(att_raw)
        att_age = (today - att).days if att else None
        sm_app = _so_int(r.get("specialty_metals_applicable"), 0) == 1
        sm_ok = _so_int(r.get("specialty_metals_compliant"), 1) == 1
        value = max(0.0, _safe_float(r.get("order_value_dollars"), 0.0))
        label = f"{sku} {name}".strip()
        info = cinfo(cid)
        row_findings: list[dict] = []

        def add(severity, code, detail, clause, amount=value):
            f = {
                "severity": severity, "code": code, "item_id": iid, "item_sku": sku, "item_name": name,
                "contract_id": cid or None, "detail": detail, "clause": clause, "exposure_dollars": round(amount, 2),
            }
            f.update(info)
            findings.append(f)
            row_findings.append(f)

        if part_a:
            add("CRITICAL", "ndaa_889_part_a_prohibited_delivery",
                f"{label}: prohibited telecommunications or video surveillance equipment or services flagged for delivery under the contract (NDAA Section 889 Part A)",
                "FAR 52.204-25(b)(1)")
        if part_b:
            add("CRITICAL", "ndaa_889_part_b_enterprise_use",
                f"{label}: prohibited telecommunications or video surveillance equipment or services flagged for enterprise use (NDAA Section 889 Part B)",
                "FAR 52.204-25(b)(2)")
        if att is None:
            add("HIGH", "ndaa_889_attestation_stale",
                f"{label}: NDAA Section 889 supplier representation is missing or unparseable",
                "FAR 52.204-24 / FAR 52.204-26")
        elif att_age is not None and att_age > NDAA_889_ATTESTATION_MAX_AGE_DAYS:
            add("HIGH", "ndaa_889_attestation_stale",
                f"{label}: NDAA Section 889 supplier representation dated {att.isoformat()} is {att_age} days old (older than {NDAA_889_ATTESTATION_MAX_AGE_DAYS} days)",
                "FAR 52.204-24 / FAR 52.204-26")

        taa_designated = country in TAA_DESIGNATED_COUNTRIES
        taa_violation = taa_app and not taa_designated and not taa_waiver
        if taa_app:
            taa_total += 1
            if not taa_violation:
                taa_ok += 1
        if taa_violation:
            add("CRITICAL", "taa_non_designated_origin",
                f"{label}: country of origin {country or 'unknown'} is not a TAA-designated country and no TAA waiver is approved",
                "FAR 52.225-5")

        baa_shortfall = baa_app and domestic < bmin and not baa_waiver
        if baa_shortfall:
            add("HIGH", "baa_domestic_content_shortfall",
                f"{label}: domestic content {domestic:.1f}% is below the Buy American threshold of {bmin:.1f}% and no BAA waiver is approved",
                "FAR 52.225-1")

        if sm_app and not sm_ok:
            add("HIGH", "specialty_metals_noncompliant",
                f"{label}: specialty metals are not melted or produced in the United States or a qualifying country",
                "DFARS 252.225-7009")

        if not (part_a or part_b):
            clean_889 += 1
        total_value += value
        bad = any(f["severity"] in ("CRITICAL", "HIGH") for f in row_findings)
        if bad:
            noncompliant_value += value

        bc = by_contract.setdefault(cid, {
            "contract_id": cid or None, **info, "items": 0, "order_value_dollars": 0.0,
            "noncompliant_order_value_dollars": 0.0, "critical": 0, "high": 0, "medium": 0,
        })
        bc["items"] += 1
        bc["order_value_dollars"] += value
        if bad:
            bc["noncompliant_order_value_dollars"] += value
        for f in row_findings:
            bc[f["severity"].lower()] += 1

        items.append({
            "item_id": iid, "contract_id": cid or None, **info,
            "item_sku": sku, "item_name": name, "manufacturer": str(r.get("manufacturer") or ""),
            "country_of_origin": country, "taa_designated_country": taa_designated,
            "taa_applicable": 1 if taa_app else 0, "taa_waiver_approved": 1 if taa_waiver else 0,
            "taa_compliant": not taa_violation,
            "baa_applicable": 1 if baa_app else 0, "domestic_content_pct": round(domestic, 2),
            "baa_waiver_approved": 1 if baa_waiver else 0, "baa_compliant": not baa_shortfall,
            "ndaa_889_part_a_hit": 1 if part_a else 0, "ndaa_889_part_b_hit": 1 if part_b else 0,
            "ndaa_889_attestation": att.isoformat() if att else att_raw,
            "ndaa_889_attestation_age_days": att_age,
            "specialty_metals_applicable": 1 if sm_app else 0, "specialty_metals_compliant": 1 if sm_ok else 0,
            "order_value_dollars": round(value, 2),
            "noncompliant": bad,
            "notes": str(r.get("notes") or ""),
            "finding_codes": [f["code"] for f in row_findings],
        })

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["contract_no"] or "", f["item_sku"], f["item_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")

    score = round(max(0.0, min(100.0, 100.0 - 20.0 * crit - 10.0 * high - 4.0 * med)), 1)
    grade = _letter_grade(score)
    risk = _so_risk_level(crit, high, med)
    n = len(rows)
    taa_pct = round(taa_ok / taa_total * 100.0, 2) if taa_total else 100.0
    clean_pct = round(clean_889 / n * 100.0, 2) if n else 100.0
    treble = round(noncompliant_value * 3.0, 2)

    remediation = []
    for code in _SUPPLY_ORIGIN_ORDER:
        hits = [f for f in findings if f["code"] == code]
        if hits:
            action, clause = SUPPLY_ORIGIN_REMEDIATION[code]
            remediation.append({
                "priority": 0, "code": code, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "items": sorted({h["item_sku"] or h["item_name"] for h in hits}),
                "exposure_dollars": round(sum(h["exposure_dollars"] for h in hits), 2),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    contracts_out = []
    for bc in sorted(by_contract.values(), key=lambda x: (x["contract_no"] or "", x["contract_name"])):
        bc["order_value_dollars"] = round(bc["order_value_dollars"], 2)
        bc["noncompliant_order_value_dollars"] = round(bc["noncompliant_order_value_dollars"], 2)
        bc["fca_treble_exposure_dollars"] = round(bc["noncompliant_order_value_dollars"] * 3.0, 2)
        bc["contract_score"] = round(max(0.0, min(100.0, 100.0 - 20.0 * bc["critical"] - 10.0 * bc["high"] - 4.0 * bc["medium"])), 1)
        bc["grade"] = _letter_grade(bc["contract_score"])
        bc["procurement_risk_level"] = _so_risk_level(bc["critical"], bc["high"], bc["medium"])
        contracts_out.append(bc)

    return {
        "generated_at": now_s,
        "contract_id_filter": cid_filter or None,
        "baa_min_domestic_pct": bmin,
        "supply_origin_score": score,
        "grade": grade,
        "procurement_risk_level": risk,
        "total_order_value_dollars": round(total_value, 2),
        "noncompliant_order_value_dollars": round(noncompliant_value, 2),
        "fca_treble_exposure_dollars": treble,
        "taa_compliant_pct": taa_pct,
        "ndaa_889_clean_pct": clean_pct,
        "summary": {
            "items_audited": n,
            "contracts": len(by_contract),
            "taa_applicable_items": taa_total,
            "taa_compliant_items": taa_ok,
            "taa_compliant_pct": taa_pct,
            "ndaa_889_clean_items": clean_889,
            "ndaa_889_clean_pct": clean_pct,
            "baa_min_domestic_pct": bmin,
            "total_order_value_dollars": round(total_value, 2),
            "noncompliant_order_value_dollars": round(noncompliant_value, 2),
            "fca_treble_exposure_dollars": treble,
            "supply_origin_score": score,
            "grade": grade,
            "procurement_risk_level": risk,
            "findings_total": len(findings),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "by_contract": contracts_out,
        "items": items,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": SUPPLY_ORIGIN_REFERENCES,
    }


def render_supply_origin_889_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Executive BAA, TAA & NDAA Section 889 Supply-Chain Origin Audit Report \u2014 Grade {rep['grade']} ({rep['supply_origin_score']}/100)",
        f"- Generated: {rep['generated_at']}",
        f"- Procurement Risk Level: **{rep['procurement_risk_level']}**",
        f"- Items: **{s['items_audited']}** across **{s['contracts']}** contract(s)" + (f" (contract filter: {rep['contract_id_filter']})" if rep.get("contract_id_filter") else ""),
        f"- TAA Compliant: **{rep['taa_compliant_pct']}%** ({s['taa_compliant_items']}/{s['taa_applicable_items']} TAA-applicable items) | NDAA Section 889 Clean: **{rep['ndaa_889_clean_pct']}%** ({s['ndaa_889_clean_items']}/{s['items_audited']})",
        f"- Total Order Value: **${rep['total_order_value_dollars']:,.2f}** | Noncompliant Order Value: **${rep['noncompliant_order_value_dollars']:,.2f}** | FCA Treble-Damages Exposure: **${rep['fca_treble_exposure_dollars']:,.2f}**",
        f"- Findings: **{s['critical_findings']}** critical | **{s['high_findings']}** high | **{s['medium_findings']}** medium | BAA domestic content minimum: {rep['baa_min_domestic_pct']}%",
    ]
    if rep["by_contract"]:
        lines.extend(["", "## Contract Breakdown", "", "| Contract | Title | Items | Order Value | Noncompliant Value | FCA Treble Exposure | Critical | High | Medium | Score | Grade |", "|---|---|---|---|---|---|---|---|---|---|---|"])
        for b in rep["by_contract"]:
            lines.append(f"| {b['contract_no'] or '-'} | {b['contract_name']} | {b['items']} | ${b['order_value_dollars']:,.2f} | ${b['noncompliant_order_value_dollars']:,.2f} | ${b['fca_treble_exposure_dollars']:,.2f} | {b['critical']} | {b['high']} | {b['medium']} | {b['contract_score']} | {b['grade']} |")
    if rep["items"]:
        lines.extend(["", "## Supply Items", "", "| SKU | Item | Contract | Origin | TAA | BAA Domestic % | 889 Part A | 889 Part B | 889 Attestation | Specialty Metals | Order Value | Findings |", "|---|---|---|---|---|---|---|---|---|---|---|---|"])
        for x in rep["items"]:
            sm = "n/a" if not x["specialty_metals_applicable"] else ("compliant" if x["specialty_metals_compliant"] else "noncompliant")
            lines.append(
                f"| {x['item_sku']} | {x['item_name']} | {x['contract_no'] or x['contract_name']} | {x['country_of_origin'] or '-'} | "
                f"{'n/a' if not x['taa_applicable'] else ('compliant' if x['taa_compliant'] else 'noncompliant')} | "
                f"{x['domestic_content_pct'] if x['baa_applicable'] else 'n/a'} | {x['ndaa_889_part_a_hit']} | {x['ndaa_889_part_b_hit']} | "
                f"{x['ndaa_889_attestation'] or 'missing'} | {sm} | ${x['order_value_dollars']:,.2f} | {', '.join(x['finding_codes']) or 'none'} |"
            )
    lines.extend(["", "## Findings"])
    if rep["findings"]:
        lines.extend(["", "| Severity | Code | SKU | Item | Contract | Detail | Clause |", "|---|---|---|---|---|---|---|"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {f['item_sku']} | {f['item_name']} | {f['contract_no'] or f['contract_name']} | {f['detail']} | {f['clause']} |")
    else:
        lines.append("No findings. Supply items meet the audited Buy American, TAA, NDAA Section 889 and specialty metals checks.")
    lines.extend(["", "## Remediation Checklist"])
    if rep["remediation_plan"]:
        for x in rep["remediation_plan"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References"])
    for x in rep["references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/supply-origin-889-audit")
def api_contracts_supply_origin_889_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    raw_min = p.get("baa_min_domestic_pct")
    try:
        bmin = float(raw_min) if raw_min not in (None, "") else 65.0
    except (TypeError, ValueError):
        bmin = 65.0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_supply_origin_889_audit(contract_id=cid, baa_min_domestic_pct=bmin)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_supply_origin_889_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-supply-origin-889-audit.md"'},
        )
    return JSONResponse(rep)

CLOSEOUT_WINDOWS = {"FFP": 180, "TM": 600, "COST_PLUS": 1095}


CLOSEOUT_CLAIMS_REFERENCES = [
    {"citation": "FAR 4.804-1", "title": "Closeout by the Office Administering the Contract", "relevance": "Closeout time standards from physical completion: 6 months (180 days) for fixed-price, 20 months (600 days) for time-and-materials and labor-hour, 36 months (1,095 days) for cost-reimbursement contracts"},
    {"citation": "FAR 52.216-7(h)", "title": "Allowable Cost and Payment - Final Payment (Release of Claims)", "relevance": "Final payment is conditioned on the contractor executing and delivering a release of claims"},
    {"citation": "FAR 42.708", "title": "Quick-Closeout Procedure", "relevance": "Contracting officer may close cost-reimbursement, time-and-materials and labor-hour contracts before final indirect rates are settled when the unsettled amounts are immaterial"},
    {"citation": "FAR 45.6", "title": "Reporting, Reutilization, and Disposal (Government Property)", "relevance": "Final property inventory and plant clearance must be completed before contract closeout"},
    {"citation": "FAR 33.2", "title": "Disputes and Appeals (Contract Disputes Act)", "relevance": "Open requests for equitable adjustment and CDA claims must be resolved before final closeout"},
    {"citation": "DD Form 882", "title": "Report of Inventions and Subcontracts", "relevance": "Final patent / invention report required at contract completion"},
    {"citation": "DD Form 1594", "title": "Contract Completion Statement", "relevance": "Administrative closeout completion statement issued once all closeout actions are done"},
]


def ensure_closeout_claims_table() -> None:
    try:
        with conn() as c:
            c.executescript(CLOSEOUT_CLAIMS_SCHEMA)
    except Exception:
        pass


def _co_int(v, default: int = 0) -> int:
    try:
        return int(v if v is not None else default)
    except (TypeError, ValueError):
        return default


def _co_date(v):
    s = str(v or "").strip()
    if not s:
        return None
    try:
        return dt.date.fromisoformat(s[:10])
    except ValueError:
        return None


def _co_type(v) -> str:
    s = str(v or "").strip().upper().replace("&", "").replace("-", "_").replace(" ", "_").replace("/", "_")
    while "__" in s:
        s = s.replace("__", "_")
    if s in ("TM", "T_M", "TIME_AND_MATERIALS", "TIME_MATERIALS", "LH", "LABOR_HOUR"):
        return "TM"
    if s in ("COST_PLUS", "COSTPLUS", "COST", "CPFF", "CPAF", "CPIF", "COST_REIMBURSEMENT"):
        return "COST_PLUS"
    if s in ("FFP", "FIRM_FIXED_PRICE", "FIXED_PRICE", "FP"):
        return "FFP"
    return s or "FFP"


_CO_REMEDIATION = {
    "open_rea_cda_dispute_blocking_closeout": ("Negotiate and settle the open REA / CDA claim (or obtain a final decision and document the appeal status) so the contract can proceed to closeout.", "FAR 33.2"),
    "far_4_804_closeout_overdue": ("Escalate the overdue closeout to the contracting officer and contract administration office; complete the remaining closeout checklist and issue the DD Form 1594 completion statement.", "FAR 4.804-1"),
    "missing_release_of_claims": ("Prepare, execute and deliver the contractor release of claims required for final payment.", "FAR 52.216-7(h)"),
    "missing_final_property_clearance": ("Submit the final government property inventory and complete plant clearance so the property administrator can issue clearance.", "FAR 45.6"),
    "final_voucher_missing_holdback_trapped": ("Prepare and submit the final voucher / final invoice with the release of claims to bill and reclaim the held-back fee.", "FAR 52.216-7(h)"),
    "final_indirect_rates_unsettled": ("Submit or settle final indirect cost rate proposals with DCAA / the cognizant contracting officer, or evaluate FAR 42.708 quick-closeout eligibility.", "FAR 42.708"),
    "quick_closeout_opportunity_unclaimed": ("Request FAR 42.708 quick-closeout using negotiated quick-closeout rates so the contract can close before final indirect rates are settled and the held-back fee can be billed.", "FAR 42.708"),
    "missing_dd882_patent_report": ("File the final DD Form 882 Report of Inventions and Subcontracts with the contracting officer.", "DD Form 882"),
}


_CO_ORDER = list(_CO_REMEDIATION)


def build_closeout_claims_audit(contract_id: int = 0, contract_type: str = "") -> dict:
    """Audit FAR 4.804 contract closeout: statutory closeout windows, release of claims, DD-882, property clearance, final voucher and fee holdback, final indirect rates / FAR 42.708 quick-closeout, and open REA / CDA disputes."""
    ensure_closeout_claims_table()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    today = dt.date.today()
    cid_filter = max(0, _co_int(contract_id, 0))
    type_filter = _co_type(contract_type) if str(contract_type or "").strip() else ""

    rows = _safe_rows(
        "SELECT id, org_id, contract_id, contract_type, physical_complete_ts, closeout_status, release_of_claims_signed, "
        "final_patent_dd882_filed, final_property_cleared, final_voucher_submitted, final_rates_settled, quick_closeout_eligible, "
        "fee_holdback_dollars, open_rea_cda_claim_dollars, notes FROM k_contract_closeout_pkg ORDER BY contract_id, id"
    )
    cmap = {int(r["id"]): r for r in _safe_rows("SELECT id, name, contract_no, status FROM fin_customer_contracts")}
    if cid_filter > 0:
        rows = [r for r in rows if _co_int(r.get("contract_id"), 0) == cid_filter]
    if type_filter:
        rows = [r for r in rows if _co_type(r.get("contract_type")) == type_filter]

    def cinfo(cid):
        c = cmap.get(cid) or {}
        return {
            "contract_no": str(c.get("contract_no") or ""),
            "contract_name": str(c.get("name") or (f"Contract #{cid}" if cid else "Unassigned")),
        }

    findings: list[dict] = []
    packages: list[dict] = []
    by_contract: dict[int, dict] = {}
    trapped = 0.0
    open_claims = 0.0
    unlockable = 0.0
    overdue_count = 0
    closed_count = 0

    for r in rows:
        pid = int(r["id"])
        cid = _co_int(r.get("contract_id"), 0)
        ctype = _co_type(r.get("contract_type"))
        window = CLOSEOUT_WINDOWS.get(ctype, 180)
        status = str(r.get("closeout_status") or "in_closeout").strip().lower()
        is_closed = status == "closed"
        pc = _co_date(r.get("physical_complete_ts"))
        elapsed = (today - pc).days if pc is not None else None
        rel = 1 if _co_int(r.get("release_of_claims_signed"), 0) == 1 else 0
        pat = 1 if _co_int(r.get("final_patent_dd882_filed"), 0) == 1 else 0
        prop = 1 if _co_int(r.get("final_property_cleared"), 0) == 1 else 0
        vouch = 1 if _co_int(r.get("final_voucher_submitted"), 0) == 1 else 0
        rates = 1 if _co_int(r.get("final_rates_settled"), 0) == 1 else 0
        quick = 1 if _co_int(r.get("quick_closeout_eligible"), 0) == 1 else 0
        hold = _safe_float(r.get("fee_holdback_dollars"))
        rea = _safe_float(r.get("open_rea_cda_claim_dollars"))
        ci = cinfo(cid)
        label = ci["contract_no"] or ci["contract_name"]
        row_codes: list[str] = []
        row_sev: list[str] = []

        def add(severity, code, detail, clause):
            f = {"severity": severity, "code": code, "package_id": pid, "contract_id": cid or None,
                 "contract_type": ctype, "closeout_status": status, "detail": detail, "clause": clause,
                 "fee_holdback_dollars": round(hold, 2), "open_rea_cda_claim_dollars": round(rea, 2)}
            f.update(ci)
            findings.append(f)
            row_codes.append(code)
            row_sev.append(severity)

        overdue = False
        days_over = None
        if not is_closed and elapsed is not None and elapsed > window:
            overdue = True
            days_over = elapsed - window
            add("CRITICAL", "far_4_804_closeout_overdue",
                f"{label}: {ctype} closeout is {elapsed} day(s) past physical completion, exceeding the FAR 4.804-1 {window}-day window by {days_over} day(s)",
                "FAR 4.804-1")
        if not is_closed and rel == 0:
            add("HIGH", "missing_release_of_claims", f"{label}: contractor release of claims is not signed", "FAR 52.216-7(h)")
        if not is_closed and pat == 0:
            add("MEDIUM", "missing_dd882_patent_report", f"{label}: final DD Form 882 Report of Inventions and Subcontracts is not filed", "DD Form 882")
        if not is_closed and prop == 0:
            add("HIGH", "missing_final_property_clearance", f"{label}: final government property clearance is not complete", "FAR 45.6")
        if not is_closed and ctype in ("TM", "COST_PLUS") and rates == 0:
            if quick == 1:
                add("MEDIUM", "quick_closeout_opportunity_unclaimed",
                    f"{label}: final indirect rates are unsettled but the contract is eligible for FAR 42.708 quick-closeout; ${hold:,.2f} fee holdback can be unlocked",
                    "FAR 42.708")
            else:
                add("HIGH", "final_indirect_rates_unsettled", f"{label}: final indirect cost rates are unsettled and the contract is not marked quick-closeout eligible", "FAR 42.708")
        if not is_closed and vouch == 0 and hold > 0:
            add("HIGH", "final_voucher_missing_holdback_trapped", f"{label}: final voucher is not submitted; ${hold:,.2f} fee holdback remains trapped", "FAR 52.216-7(h)")
        if rea > 0 or status == "disputed":
            amt = f" of ${rea:,.2f}" if rea > 0 else ""
            add("CRITICAL", "open_rea_cda_dispute_blocking_closeout", f"{label}: open REA / CDA dispute{amt} is blocking closeout", "FAR 33.2")

        if overdue:
            overdue_count += 1
        if is_closed:
            closed_count += 1
        else:
            trapped += hold
            if quick == 1 and rates == 0:
                unlockable += hold
        open_claims += rea

        bc = by_contract.setdefault(cid, {
            "contract_id": cid or None, **ci, "packages": 0, "contract_types": [], "closed_packages": 0,
            "trapped_holdback_dollars": 0.0, "open_rea_cda_dollars": 0.0, "quick_closeout_unlockable_dollars": 0.0,
            "overdue_closeouts": 0, "critical": 0, "high": 0, "medium": 0,
        })
        bc["packages"] += 1
        if ctype not in bc["contract_types"]:
            bc["contract_types"].append(ctype)
        if is_closed:
            bc["closed_packages"] += 1
        else:
            bc["trapped_holdback_dollars"] += hold
            if quick == 1 and rates == 0:
                bc["quick_closeout_unlockable_dollars"] += hold
        bc["open_rea_cda_dollars"] += rea
        if overdue:
            bc["overdue_closeouts"] += 1
        for s in row_sev:
            bc[s.lower()] += 1

        packages.append({
            "package_id": pid, "contract_id": cid or None, **ci, "contract_type": ctype,
            "physical_complete": pc.isoformat() if pc else "", "days_since_physical_completion": elapsed,
            "closeout_window_days": window,
            "closeout_due": (pc + dt.timedelta(days=window)).isoformat() if pc else "",
            "days_overdue": days_over, "overdue": overdue, "closeout_status": status,
            "release_of_claims_signed": rel, "final_patent_dd882_filed": pat, "final_property_cleared": prop,
            "final_voucher_submitted": vouch, "final_rates_settled": rates, "quick_closeout_eligible": quick,
            "fee_holdback_dollars": round(hold, 2), "open_rea_cda_claim_dollars": round(rea, 2),
            "notes": str(r.get("notes") or ""), "finding_codes": row_codes,
        })

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["contract_name"], f["package_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    score = round(max(0.0, min(100.0, 100.0 - 20.0 * crit - 10.0 * high - 4.0 * med)), 1)
    grade = _letter_grade(score)
    if crit:
        risk = "Critical \u2014 Overdue / Disputed Closeout"
    elif high or med:
        risk = "Elevated"
    else:
        risk = "Low"
    n = len(rows)
    trapped = round(trapped, 2)
    open_claims = round(open_claims, 2)
    unlockable = round(unlockable, 2)

    remediation = []
    for cde in _CO_ORDER:
        hits = [f for f in findings if f["code"] == cde]
        if hits:
            action, clause = _CO_REMEDIATION[cde]
            remediation.append({
                "priority": 0, "code": cde, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "contracts": sorted({h["contract_name"] for h in hits}),
                "fee_holdback_dollars": round(sum({h["package_id"]: h["fee_holdback_dollars"] for h in hits}.values()), 2),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    contracts_out = []
    for bc in sorted(by_contract.values(), key=lambda x: (x["contract_id"] or 0)):
        for k in ("trapped_holdback_dollars", "open_rea_cda_dollars", "quick_closeout_unlockable_dollars"):
            bc[k] = round(bc[k], 2)
        contracts_out.append(bc)

    return {
        "generated_at": now_s,
        "contract_id_filter": cid_filter or None,
        "contract_type_filter": type_filter or None,
        "closeout_windows_days": dict(CLOSEOUT_WINDOWS),
        "closeout_readiness_score": score,
        "grade": grade,
        "closeout_risk_level": risk,
        "total_trapped_holdback_dollars": trapped,
        "total_open_rea_cda_dollars": open_claims,
        "overdue_closeout_count": overdue_count,
        "quick_closeout_unlockable_dollars": unlockable,
        "summary": {
            "packages_audited": n,
            "contracts_audited": len(by_contract),
            "closed_packages": closed_count,
            "open_packages": n - closed_count,
            "overdue_closeout_count": overdue_count,
            "total_trapped_holdback_dollars": trapped,
            "total_open_rea_cda_dollars": open_claims,
            "quick_closeout_unlockable_dollars": unlockable,
            "closeout_readiness_score": score,
            "grade": grade,
            "closeout_risk_level": risk,
            "findings_total": len(findings),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "by_contract": contracts_out,
        "packages": packages,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": CLOSEOUT_CLAIMS_REFERENCES,
    }


def render_closeout_claims_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Executive Contract Closeout, Holdback Reclaim & Claims Report \u2014 Grade {rep['grade']} ({rep['closeout_readiness_score']}/100)",
        f"- Generated: {rep['generated_at']}",
        f"- Closeout Risk Level: **{rep['closeout_risk_level']}**",
        f"- Packages Audited: {s['packages_audited']} across {s['contracts_audited']} contract(s) ({s['closed_packages']} closed, {s['open_packages']} open)",
        f"- Overdue Closeouts (FAR 4.804-1): {rep['overdue_closeout_count']}",
        f"- Trapped Fee Holdback: **${rep['total_trapped_holdback_dollars']:,.2f}**",
        f"- Quick-Closeout Unlockable Holdback (FAR 42.708): **${rep['quick_closeout_unlockable_dollars']:,.2f}**",
        f"- Open REA / CDA Claims: **${rep['total_open_rea_cda_dollars']:,.2f}**",
        f"- Findings: {s['critical_findings']} critical, {s['high_findings']} high, {s['medium_findings']} medium",
    ]
    if rep.get("contract_id_filter"):
        lines.append(f"- Contract Filter: {rep['contract_id_filter']}")
    if rep.get("contract_type_filter"):
        lines.append(f"- Contract Type Filter: {rep['contract_type_filter']}")
    if rep["by_contract"]:
        lines.extend(["", "## Closeout by Contract", "", "| Contract | Types | Packages | Closed | Overdue | Trapped Holdback | Quick-Closeout Unlockable | Open REA / CDA | Critical | High | Medium |", "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"])
        for b in rep["by_contract"]:
            lines.append(
                f"| {b['contract_no'] or b['contract_name']} | {', '.join(b['contract_types'])} | {b['packages']} | {b['closed_packages']} | {b['overdue_closeouts']} | "
                f"${b['trapped_holdback_dollars']:,.2f} | ${b['quick_closeout_unlockable_dollars']:,.2f} | ${b['open_rea_cda_dollars']:,.2f} | {b['critical']} | {b['high']} | {b['medium']} |"
            )
    if rep["packages"]:
        yn = lambda v: "Yes" if v else "No"
        lines.extend(["", "## Closeout Package Register", "", "| Contract | Type | Status | Physical Complete | Window (days) | Days Elapsed | Release of Claims | DD-882 | Property Cleared | Final Voucher | Rates Settled | Quick-Closeout Eligible | Holdback | Open REA / CDA |", "|---|---|---|---|---:|---:|---|---|---|---|---|---|---:|---:|"])
        for p in rep["packages"]:
            lines.append(
                f"| {p['contract_no'] or p['contract_name']} | {p['contract_type']} | {p['closeout_status']} | {p['physical_complete'] or '-'} | {p['closeout_window_days']} | "
                f"{p['days_since_physical_completion'] if p['days_since_physical_completion'] is not None else '-'} | {yn(p['release_of_claims_signed'])} | {yn(p['final_patent_dd882_filed'])} | "
                f"{yn(p['final_property_cleared'])} | {yn(p['final_voucher_submitted'])} | {yn(p['final_rates_settled'])} | {yn(p['quick_closeout_eligible'])} | "
                f"${p['fee_holdback_dollars']:,.2f} | ${p['open_rea_cda_claim_dollars']:,.2f} |"
            )
    lines.extend(["", "## Findings"])
    if rep["findings"]:
        lines.extend(["", "| Severity | Code | Contract | Type | Detail | Clause |", "|---|---|---|---|---|---|"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {f['contract_no'] or f['contract_name']} | {f['contract_type']} | {f['detail']} | {f['clause']} |")
    else:
        lines.append("No findings. Contract closeout packages meet the audited checks.")
    lines.extend(["", "## Remediation Checklist"])
    if rep["remediation_plan"]:
        for x in rep["remediation_plan"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References"])
    for x in rep["references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/closeout-claims-audit")
def api_contracts_closeout_claims_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    try:
        cid = int(p.get("contract_id") or 0)
    except Exception:
        cid = 0
    ctype = str(p.get("contract_type") or "").strip()
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_closeout_claims_audit(contract_id=cid, contract_type=ctype)
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_closeout_claims_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-closeout-claims-audit.md"'},
        )
    return JSONResponse(rep)

CYBER_INCIDENT_REGIMES = ("DFARS_7012", "CIRCIA", "SEC_8K", "PII_PHI")


CYBER_INCIDENT_STATUSES = ("OPEN", "CONTAINED", "CLOSED")


DFARS_DIBNET_SLA_HOURS = 72.0


DFARS_FORENSIC_MEDIA_MIN_DAYS = 90


CIRCIA_RANSOMWARE_SLA_HOURS = 24.0


CIRCIA_INCIDENT_SLA_HOURS = 72.0


SEC_8K_SLA_BUSINESS_DAYS = 4


SEC_8K_MATERIALITY_STALL_HOURS = 96.0


CYBER_INCIDENT_REMEDIATION = {
    "dfars_7012_72h_dibnet_sla_breached": ("Report the cyber incident to DoD through DIBNet immediately and document the late-report rationale with the contracting officer", "DFARS 252.204-7012(c)"),
    "circia_24h_ransomware_payment_sla_breached": ("Report the ransomware payment to CISA immediately (24-hour CIRCIA ransomware payment window)", "CIRCIA 6 U.S.C. 681b"),
    "sec_8k_item_105_4bd_sla_breached": ("File SEC Form 8-K Item 1.05 immediately with incident nature, scope, timing and material impact, and consult disclosure counsel", "SEC Form 8-K Item 1.05"),
    "dibnet_medium_assurance_cert_invalid": ("Obtain or renew a DoD-approved Medium Assurance Certificate for the DIBNet reporting point of contact", "DFARS 252.204-7012(d)"),
    "dfars_90d_forensic_media_preservation_gap": ("Preserve affected images and packet capture for at least 90 days from submission of the cyber incident report", "DFARS 252.204-7012(e)"),
    "dc3_malware_submission_missing": ("Submit isolated malicious software to the DoD Cyber Crime Center (DC3) per the contracting officer instructions", "DFARS 252.204-7012(d)"),
    "circia_72h_cisa_incident_sla_breached": ("Submit the CIRCIA substantial cyber incident report to CISA immediately (72-hour window)", "CIRCIA 6 U.S.C. 681b"),
    "sec_8k_materiality_determination_stalled": ("Complete and document the materiality determination without unreasonable delay", "SEC Form 8-K Item 1.05"),
    "subcontractor_flowdown_notification_missing": ("Notify affected subcontractors and confirm DFARS 252.204-7012 flowdown obligations are in place", "DFARS 252.204-7012(m)"),
}


_CYBER_INCIDENT_ORDER = list(CYBER_INCIDENT_REMEDIATION)


_CYBER_INCIDENT_SLA_CODES = {
    "dfars_7012_72h_dibnet_sla_breached", "circia_24h_ransomware_payment_sla_breached",
    "circia_72h_cisa_incident_sla_breached", "sec_8k_item_105_4bd_sla_breached",
}


CYBER_INCIDENT_REFERENCES = [
    {"citation": "DFARS 252.204-7012", "title": "Safeguarding of Unclassified Controlled Technical Information / Cyber Incident Reporting", "relevance": "Report cyber incidents affecting CUI to DoD via DIBNet within 72 hours, hold a valid Medium Assurance Certificate, preserve forensic media for 90 days, submit malware to DC3, and flow the clause down to subcontractors"},
    {"citation": "CIRCIA 6 U.S.C. 681b", "title": "Cyber Incident Reporting for Critical Infrastructure Act of 2022", "relevance": "Report substantial cyber incidents to CISA within 72 hours and ransomware payments within 24 hours"},
    {"citation": "SEC Release 33-11216 Form 8-K Item 1.05", "title": "Cybersecurity Risk Management, Strategy, Governance, and Incident Disclosure", "relevance": "Disclose a material cybersecurity incident on Form 8-K within four business days of determining it is material"},
    {"citation": "NIST SP 800-61r3", "title": "Incident Response Recommendations and Considerations for Cybersecurity Risk Management", "relevance": "Prepare, detect, respond and restore practices that support timely incident reporting and evidence preservation"},
]


def ensure_cyber_incident_sla_table() -> None:
    try:
        with conn() as c:
            c.executescript(CYBER_INCIDENT_SLA_SCHEMA)
    except Exception:
        pass


def _ci_int(v, default: int = 0) -> int:
    try:
        return int(v if v is not None and v != "" else default)
    except (TypeError, ValueError):
        return default


def _ci_parse_ts(v) -> dt.datetime | None:
    """Parse YYYY-MM-DD, YYYY-MM-DDTHH:MM[:SS] or space-separated timestamps into a naive local datetime."""
    s = str(v or "").strip()
    if not s:
        return None
    s = s.replace(" ", "T", 1) if " " in s and "T" not in s else s
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        if len(s) == 10:
            d0 = dt.date.fromisoformat(s)
            return dt.datetime(d0.year, d0.month, d0.day)
        x = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if x.tzinfo is not None:
        x = x.astimezone().replace(tzinfo=None)
    return x


def _ci_hours(start: dt.datetime | None, end: dt.datetime | None) -> float | None:
    if start is None or end is None:
        return None
    return (end - start).total_seconds() / 3600.0


def _business_days_between(start_dt, end_dt) -> int:
    """Count Monday-Friday days strictly after the start date up to and including the end date."""
    if start_dt is None or end_dt is None:
        return 0
    start = start_dt.date() if isinstance(start_dt, dt.datetime) else start_dt
    end = end_dt.date() if isinstance(end_dt, dt.datetime) else end_dt
    if end <= start:
        return 0
    n = 0
    d0 = start + dt.timedelta(days=1)
    while d0 <= end:
        if d0.weekday() < 5:
            n += 1
        d0 += dt.timedelta(days=1)
    return n


def _ci_risk_level(crit: int, high: int, med: int) -> str:
    if crit > 0:
        return "Critical \u2014 Reporting SLA Breach"
    if high > 0 or med > 0:
        return "Elevated"
    return "Low"


def build_cyber_incident_sla_audit(contract_id: int = 0, regime: str = "", status: str = "") -> dict:
    """Audit cyber incident reporting SLAs: DFARS 252.204-7012 72-hour DIBNet, CIRCIA 72-hour incident and 24-hour ransomware payment, SEC Form 8-K Item 1.05 four-business-day materiality disclosure, and breach notification flowdown."""
    ensure_cyber_incident_sla_table()
    now_dt = dt.datetime.now()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    cid_filter = max(0, _ci_int(contract_id, 0))
    regime_filter = str(regime or "").strip().upper()
    if regime_filter not in CYBER_INCIDENT_REGIMES:
        regime_filter = ""
    status_filter = str(status or "").strip().upper()
    if status_filter not in CYBER_INCIDENT_STATUSES:
        status_filter = ""

    rows = _safe_rows(
        "SELECT id, org_id, contract_id, incident_code, title, regime, severity, status, cui_involved, ransomware_payment_made, "
        "material_determination, detected_at, dibnet_reported_at, dibnet_medium_assurance_cert_valid, forensic_media_preserved_days, "
        "dc3_malware_submitted, malware_isolated, cisa_reported_at, sec_8k_filed_at, materiality_decided_at, "
        "subcontractor_flowdown_notified, affected_records_count, estimated_exposure_usd, notes "
        "FROM k_cyber_incident_reports ORDER BY detected_at, incident_code, id"
    )
    contracts = _safe_rows("SELECT id, name, contract_no, status FROM fin_customer_contracts")
    cmap = {int(r["id"]): r for r in contracts}
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if regime_filter:
        rows = [r for r in rows if str(r.get("regime") or "").strip().upper() == regime_filter]
    if status_filter:
        rows = [r for r in rows if str(r.get("status") or "OPEN").strip().upper() == status_filter]

    def cinfo(cid):
        if not cid:
            return {"contract_no": "", "contract_name": "Enterprise (no contract)"}
        c = cmap.get(cid) or {}
        return {"contract_no": str(c.get("contract_no") or ""), "contract_name": str(c.get("name") or f"Contract #{cid}")}

    findings: list[dict] = []
    incidents: list[dict] = []
    by_regime: dict[str, dict] = {}
    by_contract: dict[int, dict] = {}
    open_n = cui_n = 0
    exposure_total = 0.0

    for r in rows:
        iid = int(r["id"])
        cid = _ci_int(r.get("contract_id"), 0)
        code_s = str(r.get("incident_code") or "").strip()
        title = str(r.get("title") or "").strip() or code_s or f"Incident #{iid}"
        reg = str(r.get("regime") or "").strip().upper()
        sev = str(r.get("severity") or "").strip().upper()
        st = str(r.get("status") or "OPEN").strip().upper()
        cui = _ci_int(r.get("cui_involved"), 0) == 1
        ransom = _ci_int(r.get("ransomware_payment_made"), 0) == 1
        mat = str(r.get("material_determination") or "PENDING").strip().upper()
        det = _ci_parse_ts(r.get("detected_at"))
        dib = _ci_parse_ts(r.get("dibnet_reported_at"))
        cert_ok = _ci_int(r.get("dibnet_medium_assurance_cert_valid"), 1) == 1
        media_days = _ci_int(r.get("forensic_media_preserved_days"), 0)
        dc3 = _ci_int(r.get("dc3_malware_submitted"), 0) == 1
        malware = _ci_int(r.get("malware_isolated"), 0) == 1
        cisa = _ci_parse_ts(r.get("cisa_reported_at"))
        filed = _ci_parse_ts(r.get("sec_8k_filed_at"))
        decided = _ci_parse_ts(r.get("materiality_decided_at"))
        flow_ok = _ci_int(r.get("subcontractor_flowdown_notified"), 1) == 1
        records = max(0, _ci_int(r.get("affected_records_count"), 0))
        exposure = max(0.0, _safe_float(r.get("estimated_exposure_usd"), 0.0))
        info = cinfo(cid)
        label = f"{code_s} {title}".strip()
        dfars_span = reg == "DFARS_7012" or cui
        row_findings: list[dict] = []

        def add(severity, fcode, detail, clause):
            f = {
                "severity": severity, "code": fcode, "incident_id": iid, "incident_code": code_s, "title": title,
                "regime": reg, "status": st, "contract_id": cid or None, "detail": detail, "clause": clause,
                "estimated_exposure_usd": round(exposure, 2),
            }
            f.update(info)
            findings.append(f)
            row_findings.append(f)

        if dfars_span and det is not None:
            if dib is None:
                elapsed = _ci_hours(det, now_dt)
                if elapsed is not None and elapsed > DFARS_DIBNET_SLA_HOURS:
                    add("CRITICAL", "dfars_7012_72h_dibnet_sla_breached",
                        f"{label}: not reported to DIBNet {elapsed:.1f} hours after detection (72-hour DFARS 252.204-7012 window)",
                        "DFARS 252.204-7012(c)")
            else:
                took = _ci_hours(det, dib)
                if took is not None and took > DFARS_DIBNET_SLA_HOURS:
                    add("CRITICAL", "dfars_7012_72h_dibnet_sla_breached",
                        f"{label}: reported to DIBNet {took:.1f} hours after detection (72-hour DFARS 252.204-7012 window)",
                        "DFARS 252.204-7012(c)")
        if dfars_span and not cert_ok:
            add("HIGH", "dibnet_medium_assurance_cert_invalid",
                f"{label}: DIBNet Medium Assurance Certificate is missing or invalid, so the incident cannot be submitted to DIBNet",
                "DFARS 252.204-7012(d)")
        if dfars_span and media_days < DFARS_FORENSIC_MEDIA_MIN_DAYS:
            add("HIGH", "dfars_90d_forensic_media_preservation_gap",
                f"{label}: forensic media preserved for {media_days} days (DFARS 252.204-7012 requires at least 90 days)",
                "DFARS 252.204-7012(e)")
        if reg == "DFARS_7012" and malware and not dc3:
            add("HIGH", "dc3_malware_submission_missing",
                f"{label}: malicious software was isolated but not submitted to DC3",
                "DFARS 252.204-7012(d)")

        if ransom and det is not None:
            if cisa is None:
                elapsed = _ci_hours(det, now_dt)
                if elapsed is not None and elapsed > CIRCIA_RANSOMWARE_SLA_HOURS:
                    add("CRITICAL", "circia_24h_ransomware_payment_sla_breached",
                        f"{label}: ransomware payment not reported to CISA {elapsed:.1f} hours after detection (24-hour CIRCIA window)",
                        "CIRCIA 6 U.S.C. 681b")
            else:
                took = _ci_hours(det, cisa)
                if took is not None and took > CIRCIA_RANSOMWARE_SLA_HOURS:
                    add("CRITICAL", "circia_24h_ransomware_payment_sla_breached",
                        f"{label}: ransomware payment reported to CISA {took:.1f} hours after detection (24-hour CIRCIA window)",
                        "CIRCIA 6 U.S.C. 681b")
        if reg == "CIRCIA" and not ransom and det is not None:
            if cisa is None:
                elapsed = _ci_hours(det, now_dt)
                if elapsed is not None and elapsed > CIRCIA_INCIDENT_SLA_HOURS:
                    add("HIGH", "circia_72h_cisa_incident_sla_breached",
                        f"{label}: substantial cyber incident not reported to CISA {elapsed:.1f} hours after detection (72-hour CIRCIA window)",
                        "CIRCIA 6 U.S.C. 681b")
            else:
                took = _ci_hours(det, cisa)
                if took is not None and took > CIRCIA_INCIDENT_SLA_HOURS:
                    add("HIGH", "circia_72h_cisa_incident_sla_breached",
                        f"{label}: substantial cyber incident reported to CISA {took:.1f} hours after detection (72-hour CIRCIA window)",
                        "CIRCIA 6 U.S.C. 681b")

        if reg == "SEC_8K" and mat == "MATERIAL":
            clock = decided or det
            if clock is not None:
                bd = _business_days_between(clock, filed or now_dt)
                if bd > SEC_8K_SLA_BUSINESS_DAYS:
                    state = "filed" if filed else "still unfiled"
                    add("CRITICAL", "sec_8k_item_105_4bd_sla_breached",
                        f"{label}: Form 8-K Item 1.05 {state} {bd} business days after the materiality determination (four-business-day SEC window)",
                        "SEC Form 8-K Item 1.05")
        if reg == "SEC_8K" and mat == "PENDING" and det is not None:
            elapsed = _ci_hours(det, now_dt)
            if elapsed is not None and elapsed > SEC_8K_MATERIALITY_STALL_HOURS:
                add("HIGH", "sec_8k_materiality_determination_stalled",
                    f"{label}: materiality determination still pending {elapsed:.1f} hours after detection (review expected within 96 hours)",
                    "SEC Form 8-K Item 1.05")
        if cid and not flow_ok:
            add("MEDIUM", "subcontractor_flowdown_notification_missing",
                f"{label}: subcontractors on the contract were not notified of the incident or flowdown obligations",
                "DFARS 252.204-7012(m)")

        if st != "CLOSED":
            open_n += 1
        if cui:
            cui_n += 1
        exposure_total += exposure
        sla_hits = sum(1 for f in row_findings if f["code"] in _CYBER_INCIDENT_SLA_CODES)

        br = by_regime.setdefault(reg or "UNKNOWN", {
            "regime": reg or "UNKNOWN", "incidents": 0, "open_incidents": 0, "cui_incidents": 0, "sla_breaches_count": 0,
            "estimated_exposure_usd": 0.0, "critical": 0, "high": 0, "medium": 0, "low": 0,
        })
        bc = by_contract.setdefault(cid, {
            "contract_id": cid or None, **info, "incidents": 0, "open_incidents": 0, "cui_incidents": 0, "sla_breaches_count": 0,
            "estimated_exposure_usd": 0.0, "critical": 0, "high": 0, "medium": 0, "low": 0,
        })
        for grp in (br, bc):
            grp["incidents"] += 1
            grp["open_incidents"] += 0 if st == "CLOSED" else 1
            grp["cui_incidents"] += 1 if cui else 0
            grp["sla_breaches_count"] += sla_hits
            grp["estimated_exposure_usd"] += exposure
            for f in row_findings:
                k = f["severity"].lower()
                if k in grp:
                    grp[k] += 1

        incidents.append({
            "incident_id": iid, "org_id": _ci_int(r.get("org_id"), 0), "contract_id": cid or None, **info,
            "incident_code": code_s, "title": title, "regime": reg, "severity": sev, "status": st,
            "cui_involved": 1 if cui else 0, "ransomware_payment_made": 1 if ransom else 0,
            "material_determination": mat,
            "detected_at": str(r.get("detected_at") or ""),
            "hours_since_detection": round(_ci_hours(det, now_dt), 2) if det is not None else None,
            "dibnet_reported_at": str(r.get("dibnet_reported_at") or "") or None,
            "dibnet_medium_assurance_cert_valid": 1 if cert_ok else 0,
            "forensic_media_preserved_days": media_days,
            "dc3_malware_submitted": 1 if dc3 else 0, "malware_isolated": 1 if malware else 0,
            "cisa_reported_at": str(r.get("cisa_reported_at") or "") or None,
            "sec_8k_filed_at": str(r.get("sec_8k_filed_at") or "") or None,
            "materiality_decided_at": str(r.get("materiality_decided_at") or "") or None,
            "subcontractor_flowdown_notified": 1 if flow_ok else 0,
            "affected_records_count": records, "estimated_exposure_usd": round(exposure, 2),
            "notes": str(r.get("notes") or ""),
            "sla_breached": sla_hits > 0,
            "finding_codes": [f["code"] for f in row_findings],
        })

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["incident_code"], f["incident_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    low = sum(1 for f in findings if f["severity"] == "LOW")
    sla_breaches = sum(1 for f in findings if f["code"] in _CYBER_INCIDENT_SLA_CODES)
    score = round(max(0.0, min(100.0, 100.0 - 20.0 * crit - 10.0 * high - 4.0 * med - 1.0 * low)), 1)
    grade = _letter_grade(score)
    risk = _ci_risk_level(crit, high, med)

    remediation = []
    for fcode in _CYBER_INCIDENT_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = CYBER_INCIDENT_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "incidents": sorted({h["incident_code"] or h["title"] for h in hits}),
                "estimated_exposure_usd": round(sum(h["estimated_exposure_usd"] for h in hits), 2),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    def finish(groups, key):
        out = []
        for g in sorted(groups.values(), key=key):
            g["estimated_exposure_usd"] = round(g["estimated_exposure_usd"], 2)
            g["score"] = round(max(0.0, min(100.0, 100.0 - 20.0 * g["critical"] - 10.0 * g["high"] - 4.0 * g["medium"] - 1.0 * g["low"])), 1)
            g["grade"] = _letter_grade(g["score"])
            out.append(g)
        return out

    return {
        "generated_at": now_s,
        "contract_id_filter": cid_filter or None,
        "regime_filter": regime_filter or None,
        "status_filter": status_filter or None,
        "summary": {
            "total_incidents": len(rows),
            "open_incidents": open_n,
            "cui_incidents": cui_n,
            "sla_breaches_count": sla_breaches,
            "total_estimated_exposure_usd": round(exposure_total, 2),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
            "low_findings": low,
            "score": score,
            "grade": grade,
            "risk_level": risk,
        },
        "by_regime": finish(by_regime, lambda g: g["regime"]),
        "by_contract": finish(by_contract, lambda g: (g["contract_no"] or "", g["contract_name"])),
        "incidents": incidents,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": CYBER_INCIDENT_REFERENCES,
    }


def _ci_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def render_cyber_incident_sla_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Executive Cyber Incident Reporting & Regulatory SLA Audit \u2014 Grade {s['grade']} ({s['score']}/100)",
        "",
        f"Generated: {rep['generated_at']}",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Total incidents | {s['total_incidents']} |",
        f"| Open incidents | {s['open_incidents']} |",
        f"| CUI incidents | {s['cui_incidents']} |",
        f"| SLA breaches | {s['sla_breaches_count']} |",
        f"| Total estimated exposure (USD) | {s['total_estimated_exposure_usd']:,.2f} |",
        f"| Critical / High / Medium / Low findings | {s['critical_findings']} / {s['high_findings']} / {s['medium_findings']} / {s['low_findings']} |",
        f"| Score | {s['score']} ({s['grade']}) |",
        f"| Risk level | {s['risk_level']} |",
        "",
        "## By Regime",
        "",
        "| Regime | Incidents | Open | SLA breaches | Exposure (USD) | Critical | High | Medium |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for g in rep["by_regime"]:
        lines.append(f"| {g['regime']} | {g['incidents']} | {g['open_incidents']} | {g['sla_breaches_count']} | {g['estimated_exposure_usd']:,.2f} | {g['critical']} | {g['high']} | {g['medium']} |")
    if not rep["by_regime"]:
        lines.append("| \u2014 | 0 | 0 | 0 | 0.00 | 0 | 0 | 0 |")
    lines.extend(["", "## By Contract", "",
                  "| Contract | Incidents | Open | SLA breaches | Exposure (USD) | Score | Grade |",
                  "| --- | --- | --- | --- | --- | --- | --- |"])
    for g in rep["by_contract"]:
        lines.append(f"| {_ci_md(g['contract_no'] or g['contract_name'])} | {g['incidents']} | {g['open_incidents']} | {g['sla_breaches_count']} | {g['estimated_exposure_usd']:,.2f} | {g['score']} | {g['grade']} |")
    lines.extend(["", "## Incidents", "",
                  "| Incident | Title | Regime | Status | Detected | Exposure (USD) | Findings |",
                  "| --- | --- | --- | --- | --- | --- | --- |"])
    for i in rep["incidents"]:
        lines.append(f"| {_ci_md(i['incident_code'])} | {_ci_md(i['title'])} | {i['regime']} | {i['status']} | {_ci_md(i['detected_at'])} | {i['estimated_exposure_usd']:,.2f} | {_ci_md(', '.join(i['finding_codes']) or 'None')} |")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.extend(["| Severity | Code | Incident | Contract | Detail | Clause |", "| --- | --- | --- | --- | --- | --- |"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_ci_md(f['incident_code'])} | {_ci_md(f['contract_no'] or f['contract_name'])} | {_ci_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Cyber incident reports meet the audited DFARS 252.204-7012, CIRCIA, SEC Form 8-K Item 1.05 and breach notification SLA checks.")
    lines.extend(["", "## Remediation Checklist", ""])
    if rep["remediation_plan"]:
        for x in rep["remediation_plan"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References", ""])
    for x in rep["references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/cyber-incident-sla-audit")
def api_contracts_cyber_incident_sla_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_cyber_incident_sla_audit(contract_id=cid, regime=p.get("regime") or "", status=p.get("status") or "")
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_cyber_incident_sla_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-cyber-incident-sla-audit.md"'},
        )
    return JSONResponse(rep)



# ── v2.40: DCAA Timekeeping, Labor Distribution, Floor-Check & Uncompensated Overtime (FAR 52.237-10) Compliance Auditor ──

DCAA_TIMEKEEPING_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_dcaa_timekeeping_audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    contract_id INTEGER,
    record_code TEXT NOT NULL,
    employee_code TEXT NOT NULL,
    labor_category TEXT NOT NULL,
    charge_type TEXT NOT NULL,
    pay_period TEXT NOT NULL,
    hours_recorded REAL NOT NULL DEFAULT 40.0,
    uncompensated_ot_hours REAL NOT NULL DEFAULT 0.0,
    daily_entry_compliant INTEGER NOT NULL DEFAULT 1,
    prefilled_or_future_entry INTEGER NOT NULL DEFAULT 0,
    supervisor_approved INTEGER NOT NULL DEFAULT 1,
    adjustment_count INTEGER NOT NULL DEFAULT 0,
    adjustment_reason_logged INTEGER NOT NULL DEFAULT 1,
    lcat_qualified INTEGER NOT NULL DEFAULT 1,
    floor_check_passed INTEGER NOT NULL DEFAULT 1,
    billed_rate_usd REAL NOT NULL DEFAULT 0.0,
    questioned_cost_usd REAL NOT NULL DEFAULT 0.0,
    audit_status TEXT NOT NULL DEFAULT 'PASS',
    notes TEXT,
    created_at TEXT,
    UNIQUE (org_id, record_code)
);
"""

DCAA_CHARGE_TYPES = ("DIRECT", "INDIRECT", "B_AND_P", "IRAD")

DCAA_AUDIT_STATUSES = ("PASS", "EXCEPTION", "PENDING")

DCAA_OT_DILUTION_THRESHOLD = 0.10

DCAA_STANDARD_HOURS = 40.0

DCAA_TIMEKEEPING_REMEDIATION = {
    "dcaa_prefilled_future_timecard": ("Disable timecard pre-fill and future-dated entry in the timekeeping system, retrain the employee, and correct the affected timecard with employee and supervisor sign-off", "DCAA Contract Audit Manual 5-909"),
    "dcaa_floor_check_failure": ("Investigate the floor-check mismatch, correct the labor charge to the work actually performed, and document the floor-check follow-up", "DCAA Contract Audit Manual 5-909"),
    "lcat_qualification_mismatch": ("Verify the employee's education and experience against the contract labor category minimums, reclassify or credit the billed labor, and assess False Claims Act exposure", "FAR 31.201-2"),
    "unlogged_timecard_adjustment": ("Record the reason for every timecard correction and obtain employee and supervisor re-signoff on each adjusted timecard", "DCAA Contract Audit Manual 5-909"),
    "daily_time_entry_noncompliant": ("Require daily time entry by the employee and stop end-of-week or end-of-month batch entry", "DCAA Contract Audit Manual 5-909"),
    "supervisor_approval_missing": ("Obtain supervisor approval of the timecard before labor is billed or distributed", "DCAA Contract Audit Manual 5-909"),
    "questioned_labor_cost_exposure": ("Issue a credit memo or cost reclassification for the questioned labor cost and retain the supporting documentation", "FAR 31.201-2"),
    "far_52_237_10_uncompensated_ot_dilution": ("Apply total-time accounting, review the effective hourly rate for uncompensated overtime dilution, and adjust proposed or billed rates as required", "FAR 52.237-10"),
}

_DCAA_TIMEKEEPING_ORDER = list(DCAA_TIMEKEEPING_REMEDIATION)

DCAA_TIMEKEEPING_REFERENCES = [
    {"citation": "DCAA Contract Audit Manual Ch. 5-909", "title": "Labor System Internal Controls (Timekeeping)", "relevance": "Employees record time daily, timecards are not pre-filled or completed in advance, corrections carry a documented reason with employee and supervisor sign-off, supervisors approve timecards, and unannounced floor checks confirm labor charges"},
    {"citation": "FAR 52.237-10", "title": "Identification of Uncompensated Overtime", "relevance": "Offerors identify uncompensated overtime hours and the methodology used; material uncompensated overtime dilutes the effective hourly rate and calls for total-time accounting review"},
    {"citation": "FAR 31.201-2", "title": "Determining Allowability", "relevance": "A cost is allowable only when reasonable, allocable, compliant with CAS or GAAP, the contract terms and the FAR limitations; unsupported or misqualified labor is questioned"},
    {"citation": "CAS 418", "title": "Allocation of Direct and Indirect Costs", "relevance": "Direct and indirect labor must be consistently classified and allocated to final cost objectives and indirect cost pools"},
]


def ensure_dcaa_timekeeping_table() -> None:
    try:
        with conn() as c:
            c.executescript(DCAA_TIMEKEEPING_SCHEMA)
    except Exception:
        pass


def _tk_int(v, default: int = 0) -> int:
    try:
        return int(v if v is not None and v != "" else default)
    except (TypeError, ValueError):
        return default


def _tk_risk_level(crit: int, high: int, med: int) -> str:
    if crit > 0:
        return "Critical \u2014 DCAA Timekeeping System Deficiency"
    if high > 0 or med > 0:
        return "Elevated"
    return "Low"


def build_dcaa_timekeeping_audit(contract_id: int = 0, charge_type: str = "", audit_status: str = "") -> dict:
    """Audit DCAA timekeeping records: pre-filled or future timecards, floor-check failures, labor category qualification, unlogged adjustments, daily entry, supervisor approval, questioned labor cost and FAR 52.237-10 uncompensated overtime dilution."""
    ensure_dcaa_timekeeping_table()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    cid_filter = max(0, _tk_int(contract_id, 0))
    charge_filter = str(charge_type or "").strip().upper().replace("&", "_AND_").replace("-", "_").replace(" ", "_")
    if charge_filter in ("BP", "B_P", "BANDP"):
        charge_filter = "B_AND_P"
    if charge_filter not in DCAA_CHARGE_TYPES:
        charge_filter = ""
    status_filter = str(audit_status or "").strip().upper()
    if status_filter not in DCAA_AUDIT_STATUSES:
        status_filter = ""

    rows = _safe_rows(
        "SELECT id, org_id, contract_id, record_code, employee_code, labor_category, charge_type, pay_period, hours_recorded, "
        "uncompensated_ot_hours, daily_entry_compliant, prefilled_or_future_entry, supervisor_approved, adjustment_count, "
        "adjustment_reason_logged, lcat_qualified, floor_check_passed, billed_rate_usd, questioned_cost_usd, audit_status, notes "
        "FROM k_dcaa_timekeeping_audits ORDER BY pay_period, record_code, id"
    )
    contracts = _safe_rows("SELECT id, name, contract_no, status FROM fin_customer_contracts")
    cmap = {int(r["id"]): r for r in contracts}
    if cid_filter > 0:
        rows = [r for r in rows if _tk_int(r.get("contract_id"), 0) == cid_filter]
    if charge_filter:
        rows = [r for r in rows if str(r.get("charge_type") or "").strip().upper() == charge_filter]
    if status_filter:
        rows = [r for r in rows if str(r.get("audit_status") or "PASS").strip().upper() == status_filter]

    def cinfo(cid, charge):
        if not cid:
            return {"contract_no": "", "contract_name": "Indirect pool (no contract)" if charge == "INDIRECT" else "No contract"}
        c = cmap.get(cid) or {}
        return {"contract_no": str(c.get("contract_no") or ""), "contract_name": str(c.get("name") or f"Contract #{cid}")}

    findings: list[dict] = []
    records: list[dict] = []
    by_charge: dict[str, dict] = {}
    by_contract: dict[int, dict] = {}
    direct_n = exception_n = floor_pass_n = 0
    hours_total = uot_total = questioned_total = 0.0

    for r in rows:
        rid = int(r["id"])
        cid = _tk_int(r.get("contract_id"), 0)
        code_s = str(r.get("record_code") or "").strip()
        emp = str(r.get("employee_code") or "").strip()
        lcat = str(r.get("labor_category") or "").strip()
        charge = str(r.get("charge_type") or "").strip().upper()
        period = str(r.get("pay_period") or "").strip()
        hours = max(0.0, _safe_float(r.get("hours_recorded"), 40.0))
        uot = max(0.0, _safe_float(r.get("uncompensated_ot_hours"), 0.0))
        daily_ok = _tk_int(r.get("daily_entry_compliant"), 1) == 1
        prefilled = _tk_int(r.get("prefilled_or_future_entry"), 0) == 1
        sup_ok = _tk_int(r.get("supervisor_approved"), 1) == 1
        adj = max(0, _tk_int(r.get("adjustment_count"), 0))
        adj_logged = _tk_int(r.get("adjustment_reason_logged"), 1) == 1
        lcat_ok = _tk_int(r.get("lcat_qualified"), 1) == 1
        floor_ok = _tk_int(r.get("floor_check_passed"), 1) == 1
        rate = max(0.0, _safe_float(r.get("billed_rate_usd"), 0.0))
        questioned = max(0.0, _safe_float(r.get("questioned_cost_usd"), 0.0))
        st = str(r.get("audit_status") or "PASS").strip().upper()
        info = cinfo(cid, charge)
        label = f"{code_s} {emp} ({lcat}, {period})".strip()
        dilution = (uot / hours) if hours > 0 else 0.0
        row_findings: list[dict] = []

        def add(severity, fcode, detail, clause):
            f = {
                "severity": severity, "code": fcode, "record_id": rid, "record_code": code_s, "employee_code": emp,
                "labor_category": lcat, "charge_type": charge, "pay_period": period, "audit_status": st,
                "contract_id": cid or None, "detail": detail, "clause": clause,
                "questioned_cost_usd": round(questioned, 2),
            }
            f.update(info)
            findings.append(f)
            row_findings.append(f)

        if prefilled:
            add("CRITICAL", "dcaa_prefilled_future_timecard",
                f"{label}: timecard was pre-filled or completed for future dates, an automatic DCAA timekeeping system deficiency",
                "DCAA Contract Audit Manual 5-909")
        if not floor_ok:
            add("CRITICAL", "dcaa_floor_check_failure",
                f"{label}: unannounced DCAA floor check failed (employee interview or charge-code mismatch)",
                "DCAA Contract Audit Manual 5-909")
        if charge == "DIRECT" and not lcat_ok:
            add("CRITICAL", "lcat_qualification_mismatch",
                f"{label}: employee education or experience does not meet the contract labor category minimums on direct billing (False Claims Act and unallowable direct labor risk)",
                "FAR 31.201-2")
        if adj > 0 and not adj_logged:
            add("HIGH", "unlogged_timecard_adjustment",
                f"{label}: {adj} timecard adjustment(s) without a logged reason or employee and supervisor re-signoff",
                "DCAA Contract Audit Manual 5-909")
        if not daily_ok:
            add("HIGH", "daily_time_entry_noncompliant",
                f"{label}: time was not entered daily (end-of-week or end-of-month batch entry)",
                "DCAA Contract Audit Manual 5-909")
        if not sup_ok:
            add("HIGH", "supervisor_approval_missing",
                f"{label}: timecard lacks supervisor approval",
                "DCAA Contract Audit Manual 5-909")
        if questioned > 0:
            add("HIGH", "questioned_labor_cost_exposure",
                f"{label}: questioned labor cost of {questioned:,.2f} USD requires a credit memo or cost reclassification",
                "FAR 31.201-2")
        if uot > 0 and hours > DCAA_STANDARD_HOURS and dilution >= DCAA_OT_DILUTION_THRESHOLD:
            add("MEDIUM", "far_52_237_10_uncompensated_ot_dilution",
                f"{label}: {uot:g} uncompensated overtime hours out of {hours:g} recorded ({dilution * 100:.1f}% dilution) triggers FAR 52.237-10 effective-rate adjustment and total-time accounting review",
                "FAR 52.237-10")

        if charge == "DIRECT":
            direct_n += 1
        if st == "EXCEPTION":
            exception_n += 1
        if floor_ok:
            floor_pass_n += 1
        hours_total += hours
        uot_total += uot
        questioned_total += questioned

        bch = by_charge.setdefault(charge or "UNKNOWN", {
            "charge_type": charge or "UNKNOWN", "records": 0, "exception_records": 0, "floor_checks_passed": 0,
            "hours_recorded": 0.0, "uncompensated_ot_hours": 0.0, "questioned_cost_usd": 0.0,
            "critical": 0, "high": 0, "medium": 0, "low": 0,
        })
        bc = by_contract.setdefault(cid, {
            "contract_id": cid or None, **info, "records": 0, "exception_records": 0, "floor_checks_passed": 0,
            "hours_recorded": 0.0, "uncompensated_ot_hours": 0.0, "questioned_cost_usd": 0.0,
            "critical": 0, "high": 0, "medium": 0, "low": 0,
        })
        for grp in (bch, bc):
            grp["records"] += 1
            grp["exception_records"] += 1 if st == "EXCEPTION" else 0
            grp["floor_checks_passed"] += 1 if floor_ok else 0
            grp["hours_recorded"] += hours
            grp["uncompensated_ot_hours"] += uot
            grp["questioned_cost_usd"] += questioned
            for f in row_findings:
                k = f["severity"].lower()
                if k in grp:
                    grp[k] += 1

        records.append({
            "record_id": rid, "org_id": _tk_int(r.get("org_id"), 0), "contract_id": cid or None, **info,
            "record_code": code_s, "employee_code": emp, "labor_category": lcat, "charge_type": charge,
            "pay_period": period, "hours_recorded": round(hours, 2), "uncompensated_ot_hours": round(uot, 2),
            "uncompensated_ot_dilution_pct": round(dilution * 100.0, 1),
            "daily_entry_compliant": 1 if daily_ok else 0, "prefilled_or_future_entry": 1 if prefilled else 0,
            "supervisor_approved": 1 if sup_ok else 0, "adjustment_count": adj,
            "adjustment_reason_logged": 1 if adj_logged else 0, "lcat_qualified": 1 if lcat_ok else 0,
            "floor_check_passed": 1 if floor_ok else 0, "billed_rate_usd": round(rate, 2),
            "questioned_cost_usd": round(questioned, 2), "audit_status": st, "notes": str(r.get("notes") or ""),
            "finding_codes": [f["code"] for f in row_findings],
        })

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["record_code"], f["record_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    low = sum(1 for f in findings if f["severity"] == "LOW")
    score = round(max(0.0, min(100.0, 100.0 - 20.0 * crit - 10.0 * high - 4.0 * med - 1.0 * low)), 1)
    grade = _letter_grade(score)
    risk = _tk_risk_level(crit, high, med)
    total = len(rows)
    floor_rate = round(100.0 * floor_pass_n / total, 1) if total else 100.0

    remediation = []
    for fcode in _DCAA_TIMEKEEPING_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = DCAA_TIMEKEEPING_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "records": sorted({h["record_code"] or h["employee_code"] for h in hits}),
                "questioned_cost_usd": round(sum(h["questioned_cost_usd"] for h in hits), 2),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    def finish(groups, key):
        out = []
        for g in sorted(groups.values(), key=key):
            g["hours_recorded"] = round(g["hours_recorded"], 2)
            g["uncompensated_ot_hours"] = round(g["uncompensated_ot_hours"], 2)
            g["questioned_cost_usd"] = round(g["questioned_cost_usd"], 2)
            g["floor_check_pass_rate_pct"] = round(100.0 * g["floor_checks_passed"] / g["records"], 1) if g["records"] else 100.0
            g["score"] = round(max(0.0, min(100.0, 100.0 - 20.0 * g["critical"] - 10.0 * g["high"] - 4.0 * g["medium"] - 1.0 * g["low"])), 1)
            g["grade"] = _letter_grade(g["score"])
            out.append(g)
        return out

    return {
        "generated_at": now_s,
        "contract_id_filter": cid_filter or None,
        "charge_type_filter": charge_filter or None,
        "audit_status_filter": status_filter or None,
        "summary": {
            "total_records": total,
            "direct_records": direct_n,
            "exception_records": exception_n,
            "floor_check_pass_rate_pct": floor_rate,
            "total_hours_recorded": round(hours_total, 2),
            "total_uncompensated_ot_hours": round(uot_total, 2),
            "total_questioned_cost_usd": round(questioned_total, 2),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
            "low_findings": low,
            "score": score,
            "grade": grade,
            "risk_level": risk,
        },
        "by_contract": finish(by_contract, lambda g: (g["contract_no"] or "", g["contract_name"])),
        "by_charge_type": finish(by_charge, lambda g: g["charge_type"]),
        "records": records,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": DCAA_TIMEKEEPING_REFERENCES,
    }


def _tk_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def render_dcaa_timekeeping_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Executive DCAA Timekeeping, Labor Distribution & Floor-Check Audit \u2014 Grade {s['grade']} ({s['score']}/100)",
        "",
        f"Generated: {rep['generated_at']}",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Total records | {s['total_records']} |",
        f"| Direct records | {s['direct_records']} |",
        f"| Exception records | {s['exception_records']} |",
        f"| Floor-check pass rate | {s['floor_check_pass_rate_pct']}% |",
        f"| Total hours recorded | {s['total_hours_recorded']:,.2f} |",
        f"| Total uncompensated overtime hours | {s['total_uncompensated_ot_hours']:,.2f} |",
        f"| Total questioned cost (USD) | {s['total_questioned_cost_usd']:,.2f} |",
        f"| Critical / High / Medium / Low findings | {s['critical_findings']} / {s['high_findings']} / {s['medium_findings']} / {s['low_findings']} |",
        f"| Score | {s['score']} ({s['grade']}) |",
        f"| Risk level | {s['risk_level']} |",
        "",
        "## By Contract",
        "",
        "| Contract | Records | Exceptions | Floor-check pass rate | Hours | Uncompensated OT | Questioned cost (USD) | Score | Grade |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for g in rep["by_contract"]:
        lines.append(f"| {_tk_md(g['contract_no'] or g['contract_name'])} | {g['records']} | {g['exception_records']} | {g['floor_check_pass_rate_pct']}% | {g['hours_recorded']:,.2f} | {g['uncompensated_ot_hours']:,.2f} | {g['questioned_cost_usd']:,.2f} | {g['score']} | {g['grade']} |")
    lines.extend(["", "## By Charge Type", "",
                  "| Charge type | Records | Exceptions | Floor-check pass rate | Hours | Uncompensated OT | Questioned cost (USD) | Score | Grade |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"])
    for g in rep["by_charge_type"]:
        lines.append(f"| {_tk_md(g['charge_type'])} | {g['records']} | {g['exception_records']} | {g['floor_check_pass_rate_pct']}% | {g['hours_recorded']:,.2f} | {g['uncompensated_ot_hours']:,.2f} | {g['questioned_cost_usd']:,.2f} | {g['score']} | {g['grade']} |")
    lines.extend(["", "## Timekeeping Records", "",
                  "| Record | Employee | Labor category | Charge type | Pay period | Hours | Uncomp. OT | Status | Questioned cost (USD) | Findings |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"])
    for i in rep["records"]:
        lines.append(f"| {_tk_md(i['record_code'])} | {_tk_md(i['employee_code'])} | {_tk_md(i['labor_category'])} | {i['charge_type']} | {_tk_md(i['pay_period'])} | {i['hours_recorded']:,.2f} | {i['uncompensated_ot_hours']:,.2f} | {i['audit_status']} | {i['questioned_cost_usd']:,.2f} | {_tk_md(', '.join(i['finding_codes']) or 'None')} |")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.extend(["| Severity | Code | Record | Employee | Contract | Detail | Clause |", "| --- | --- | --- | --- | --- | --- | --- |"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_tk_md(f['record_code'])} | {_tk_md(f['employee_code'])} | {_tk_md(f['contract_no'] or f['contract_name'])} | {_tk_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Timekeeping records meet the audited DCAA Contract Audit Manual 5-909 and FAR 52.237-10 checks.")
    lines.extend(["", "## Remediation Checklist", ""])
    if rep["remediation_plan"]:
        for x in rep["remediation_plan"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References", ""])
    for x in rep["references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/dcaa-timekeeping-audit")
def api_contracts_dcaa_timekeeping_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_dcaa_timekeeping_audit(contract_id=cid, charge_type=p.get("charge_type") or "", audit_status=p.get("audit_status") or "")
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_dcaa_timekeeping_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-dcaa-timekeeping-audit.md"'},
        )
    return JSONResponse(rep)


VENDOR_TPRM_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_vendor_tprm_assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    contract_id INTEGER,
    vendor_code TEXT NOT NULL,
    vendor_name TEXT NOT NULL,
    tier TEXT NOT NULL,
    service_category TEXT NOT NULL,
    annual_spend_usd REAL NOT NULL DEFAULT 0.0,
    federal_workload INTEGER NOT NULL DEFAULT 0,
    soc2_type2_end_date TEXT,
    soc2_opinion TEXT NOT NULL DEFAULT 'UNQUALIFIED',
    bridge_letter_signed INTEGER NOT NULL DEFAULT 1,
    cuec_mapped INTEGER NOT NULL DEFAULT 1,
    fedramp_or_iso_status TEXT NOT NULL DEFAULT 'ISO_27001',
    cyber_insurance_limit_usd REAL NOT NULL DEFAULT 0.0,
    subprocessor_count INTEGER NOT NULL DEFAULT 0,
    single_source_spof INTEGER NOT NULL DEFAULT 0,
    open_critical_findings INTEGER NOT NULL DEFAULT 0,
    oldest_finding_age_days INTEGER NOT NULL DEFAULT 0,
    dpa_baa_signed INTEGER NOT NULL DEFAULT 1,
    notes TEXT,
    created_at TEXT,
    UNIQUE (org_id, vendor_code)
);
"""

VENDOR_TPRM_TIERS = ("TIER_1_CRITICAL", "TIER_2_HIGH", "TIER_3_STANDARD")
VENDOR_TPRM_SOC2_MAX_AGE_DAYS = 365
VENDOR_TPRM_BRIDGE_AFTER_DAYS = 90
VENDOR_TPRM_CRITICAL_FINDING_MAX_AGE_DAYS = 30
VENDOR_TPRM_TIER1_MIN_INSURANCE_USD = 5000000.0
VENDOR_TPRM_SUBPROCESSOR_CONCENTRATION = 15

VENDOR_TPRM_REFERENCES = [
    {"citation": "NIST SP 800-161r1", "title": "Cybersecurity Supply Chain Risk Management Practices for Systems and Organizations", "relevance": "Assess, respond to and monitor supplier risk across the system life cycle, including fourth-party and concentration risk"},
    {"citation": "AICPA Trust Services Criteria", "title": "SOC 2 Type II Reporting on Controls at a Service Organization", "relevance": "Obtain a current SOC 2 Type II report with an unqualified opinion, a bridge letter for the gap period, and map Complementary User Entity Controls"},
    {"citation": "FedRAMP Rev 5", "title": "Federal Risk and Authorization Management Program Authorization", "relevance": "Cloud services hosting federal workloads must hold a FedRAMP Moderate or High authorization"},
    {"citation": "ISO/IEC 27036", "title": "Information Security for Supplier Relationships", "relevance": "Define supplier security requirements, agreements such as DPAs, and ongoing supplier assurance"},
]

VENDOR_TPRM_REMEDIATION = {
    "soc2_type2_missing_or_expired": ("Obtain a current SOC 2 Type II report (period end within the last 365 days) from the Tier-1 or Tier-2 vendor", "AICPA Trust Services Criteria SOC 2 Type II"),
    "soc2_qualified_or_adverse_opinion": ("Review the qualified or adverse SOC 2 opinion, obtain the vendor remediation plan and reassess residual risk", "AICPA Trust Services Criteria SOC 2 Type II"),
    "soc2_bridge_letter_missing": ("Request a signed bridge letter spanning the period from the SOC 2 Type II report end date to today", "AICPA Trust Services Criteria SOC 2 Type II"),
    "federal_workload_lacks_fedramp": ("Move the federal workload to a FedRAMP Moderate or High authorized service or require the vendor to obtain authorization", "FedRAMP Rev 5"),
    "vendor_open_critical_findings_overdue": ("Require closure or a dated remediation plan for vendor critical findings open longer than 30 days", "NIST SP 800-161r1"),
    "cyber_insurance_underinsured": ("Raise the Tier-1 vendor cyber insurance policy limit to at least the greater of $5,000,000 or twice annual spend", "ISO/IEC 27036"),
    "dpa_baa_agreement_missing": ("Execute the Data Processing Agreement or Business Associate Agreement with the vendor", "ISO/IEC 27036"),
    "cuec_controls_unmapped": ("Map and verify the Complementary User Entity Controls listed in the vendor SOC 2 report", "AICPA Trust Services Criteria SOC 2 Type II"),
    "fourth_party_spof_concentration": ("Qualify a fallback vendor for the single-source service and review fourth-party sub-processor concentration", "NIST SP 800-161r1"),
}
VENDOR_TPRM_ORDER = list(VENDOR_TPRM_REMEDIATION)


def ensure_vendor_tprm_table() -> None:
    try:
        with conn() as c:
            c.executescript(VENDOR_TPRM_SCHEMA)
    except Exception:
        pass


def _vt_date(v):
    s = str(v or "").strip()
    if len(s) < 10:
        return None
    try:
        return dt.date.fromisoformat(s[:10])
    except ValueError:
        return None


def _vt_bool_filter(v) -> int | None:
    s = str(v if v is not None else "").strip().lower()
    if s in ("1", "true", "yes"):
        return 1
    if s in ("0", "false", "no"):
        return 0
    return None


def _vt_risk_level(crit: int, high: int, med: int) -> str:
    if crit > 0:
        return "Critical \u2014 Vendor Assurance Gap"
    if high > 0 or med > 0:
        return "Elevated"
    return "Low"


def build_vendor_tprm_soc2_audit(contract_id: int = 0, tier: str = "", federal_workload=None) -> dict:
    """Audit vendor third-party risk: SOC 2 Type II currency and opinion, bridge letters, CUECs, FedRAMP authorization for federal workloads, cyber insurance limits, DPA/BAA execution, overdue critical findings and fourth-party concentration."""
    ensure_vendor_tprm_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    cid_filter = max(0, _ci_int(contract_id, 0))
    tier_filter = str(tier or "").strip().upper()
    if tier_filter not in VENDOR_TPRM_TIERS:
        tier_filter = ""
    fed_filter = _vt_bool_filter(federal_workload)

    rows = _safe_rows(
        "SELECT id, org_id, contract_id, vendor_code, vendor_name, tier, service_category, annual_spend_usd, federal_workload, "
        "soc2_type2_end_date, soc2_opinion, bridge_letter_signed, cuec_mapped, fedramp_or_iso_status, cyber_insurance_limit_usd, "
        "subprocessor_count, single_source_spof, open_critical_findings, oldest_finding_age_days, dpa_baa_signed, notes "
        "FROM k_vendor_tprm_assessments ORDER BY vendor_code, id"
    )
    contracts = _safe_rows("SELECT id, name, contract_no, status FROM fin_customer_contracts")
    cmap = {int(r["id"]): r for r in contracts}
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if tier_filter:
        rows = [r for r in rows if str(r.get("tier") or "").strip().upper() == tier_filter]
    if fed_filter is not None:
        rows = [r for r in rows if (1 if _ci_int(r.get("federal_workload"), 0) == 1 else 0) == fed_filter]

    def cinfo(cid):
        if not cid:
            return {"contract_no": "", "contract_name": "Enterprise-wide (no contract)"}
        c = cmap.get(cid) or {}
        return {"contract_no": str(c.get("contract_no") or ""), "contract_name": str(c.get("name") or f"Contract #{cid}")}

    findings: list[dict] = []
    vendors: list[dict] = []
    by_tier: dict[str, dict] = {}
    by_contract: dict[int, dict] = {}
    tier1_n = fed_n = soc2_ok_n = open_crit_total = 0
    spend_total = at_risk_spend = 0.0

    for r in rows:
        vid = int(r["id"])
        cid = _ci_int(r.get("contract_id"), 0)
        vcode = str(r.get("vendor_code") or "").strip()
        vname = str(r.get("vendor_name") or "").strip() or vcode or f"Vendor #{vid}"
        vtier = str(r.get("tier") or "").strip().upper()
        cat = str(r.get("service_category") or "").strip().upper()
        spend = max(0.0, _safe_float(r.get("annual_spend_usd"), 0.0))
        fed = _ci_int(r.get("federal_workload"), 0) == 1
        end_raw = str(r.get("soc2_type2_end_date") or "").strip()
        end = _vt_date(end_raw)
        age = (today - end).days if end is not None else None
        opinion = str(r.get("soc2_opinion") or "UNQUALIFIED").strip().upper()
        bridge = _ci_int(r.get("bridge_letter_signed"), 1) == 1
        cuec = _ci_int(r.get("cuec_mapped"), 1) == 1
        auth = str(r.get("fedramp_or_iso_status") or "ISO_27001").strip().upper()
        ins = max(0.0, _safe_float(r.get("cyber_insurance_limit_usd"), 0.0))
        subs = max(0, _ci_int(r.get("subprocessor_count"), 0))
        spof = _ci_int(r.get("single_source_spof"), 0) == 1
        open_crit = max(0, _ci_int(r.get("open_critical_findings"), 0))
        oldest = max(0, _ci_int(r.get("oldest_finding_age_days"), 0))
        dpa = _ci_int(r.get("dpa_baa_signed"), 1) == 1
        info = cinfo(cid)
        label = f"{vcode} {vname}".strip()
        elevated_tier = vtier in ("TIER_1_CRITICAL", "TIER_2_HIGH")
        row_findings: list[dict] = []

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "vendor_id": vid, "vendor_code": vcode, "vendor_name": vname,
                "tier": vtier, "service_category": cat, "contract_id": cid or None, "detail": detail,
                "clause": VENDOR_TPRM_REMEDIATION[fcode][1], "annual_spend_usd": round(spend, 2),
            }
            f.update(info)
            findings.append(f)
            row_findings.append(f)

        soc2_stale = opinion == "MISSING" or end is None or age > VENDOR_TPRM_SOC2_MAX_AGE_DAYS
        if elevated_tier and soc2_stale:
            if opinion == "MISSING":
                why = "no SOC 2 Type II report on file"
            elif end is None:
                why = "SOC 2 Type II period end date is missing or invalid"
            else:
                why = f"SOC 2 Type II period ended {age} days ago (older than 365 days)"
            add("CRITICAL", "soc2_type2_missing_or_expired", f"{label}: {why}")
        if opinion in ("QUALIFIED", "ADVERSE"):
            add("CRITICAL", "soc2_qualified_or_adverse_opinion", f"{label}: SOC 2 Type II opinion is {opinion}")
        bridge_gap = end is not None and VENDOR_TPRM_BRIDGE_AFTER_DAYS < age <= VENDOR_TPRM_SOC2_MAX_AGE_DAYS and not bridge
        if bridge_gap:
            add("HIGH", "soc2_bridge_letter_missing",
                f"{label}: SOC 2 Type II period ended {age} days ago and no signed bridge letter spans the gap period")
        if fed and auth not in ("FEDRAMP_HIGH", "FEDRAMP_MODERATE"):
            add("CRITICAL", "federal_workload_lacks_fedramp",
                f"{label}: hosts a federal workload with authorization status {auth or 'NONE'} (FedRAMP Moderate or High required)")
        if open_crit > 0 and oldest > VENDOR_TPRM_CRITICAL_FINDING_MAX_AGE_DAYS:
            add("CRITICAL", "vendor_open_critical_findings_overdue",
                f"{label}: {open_crit} open critical finding(s), oldest open {oldest} days (limit 30 days)")
        required_ins = max(VENDOR_TPRM_TIER1_MIN_INSURANCE_USD, spend * 2.0)
        if vtier == "TIER_1_CRITICAL" and ins < required_ins:
            add("HIGH", "cyber_insurance_underinsured",
                f"{label}: cyber insurance policy limit {ins:,.2f} USD is below the required {required_ins:,.2f} USD")
        if not dpa:
            add("HIGH", "dpa_baa_agreement_missing", f"{label}: Data Processing Agreement / Business Associate Agreement not signed")
        if elevated_tier and not cuec:
            add("MEDIUM", "cuec_controls_unmapped", f"{label}: Complementary User Entity Controls from the SOC 2 report are not mapped and verified")
        if vtier == "TIER_1_CRITICAL" and (spof or subs >= VENDOR_TPRM_SUBPROCESSOR_CONCENTRATION):
            bits = []
            if spof:
                bits.append("single-source service with no fallback vendor")
            if subs >= VENDOR_TPRM_SUBPROCESSOR_CONCENTRATION:
                bits.append(f"{subs} fourth-party sub-processors")
            add("MEDIUM", "fourth_party_spof_concentration", f"{label}: " + "; ".join(bits))

        soc2_compliant = opinion == "UNQUALIFIED" and end is not None and age <= VENDOR_TPRM_SOC2_MAX_AGE_DAYS and not bridge_gap
        if soc2_compliant:
            soc2_ok_n += 1
        if vtier == "TIER_1_CRITICAL":
            tier1_n += 1
        if fed:
            fed_n += 1
        spend_total += spend
        if row_findings:
            at_risk_spend += spend
        open_crit_total += open_crit

        bt = by_tier.setdefault(vtier or "UNKNOWN", {
            "tier": vtier or "UNKNOWN", "vendors": 0, "federal_workload_vendors": 0, "at_risk_vendors": 0,
            "annual_spend_usd": 0.0, "at_risk_spend_usd": 0.0, "critical": 0, "high": 0, "medium": 0, "low": 0,
        })
        bc = by_contract.setdefault(cid, {
            "contract_id": cid or None, **info, "vendors": 0, "federal_workload_vendors": 0, "at_risk_vendors": 0,
            "annual_spend_usd": 0.0, "at_risk_spend_usd": 0.0, "critical": 0, "high": 0, "medium": 0, "low": 0,
        })
        for grp in (bt, bc):
            grp["vendors"] += 1
            grp["federal_workload_vendors"] += 1 if fed else 0
            grp["at_risk_vendors"] += 1 if row_findings else 0
            grp["annual_spend_usd"] += spend
            grp["at_risk_spend_usd"] += spend if row_findings else 0.0
            for f in row_findings:
                k = f["severity"].lower()
                if k in grp:
                    grp[k] += 1

        vendors.append({
            "vendor_id": vid, "org_id": _ci_int(r.get("org_id"), 0), "contract_id": cid or None, **info,
            "vendor_code": vcode, "vendor_name": vname, "tier": vtier, "service_category": cat,
            "annual_spend_usd": round(spend, 2), "federal_workload": 1 if fed else 0,
            "soc2_type2_end_date": end_raw or None, "soc2_type2_age_days": age, "soc2_opinion": opinion,
            "bridge_letter_signed": 1 if bridge else 0, "cuec_mapped": 1 if cuec else 0,
            "fedramp_or_iso_status": auth, "cyber_insurance_limit_usd": round(ins, 2),
            "subprocessor_count": subs, "single_source_spof": 1 if spof else 0,
            "open_critical_findings": open_crit, "oldest_finding_age_days": oldest,
            "dpa_baa_signed": 1 if dpa else 0, "notes": str(r.get("notes") or ""),
            "soc2_compliant": soc2_compliant, "at_risk": bool(row_findings),
            "finding_codes": [f["code"] for f in row_findings],
        })

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["vendor_code"], f["vendor_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    low = sum(1 for f in findings if f["severity"] == "LOW")
    score = round(max(0.0, min(100.0, 100.0 - 20.0 * crit - 10.0 * high - 4.0 * med - 1.0 * low)), 1)
    grade = _letter_grade(score)
    total = len(rows)
    pct = round(100.0 * soc2_ok_n / total, 1) if total else 100.0

    remediation = []
    for fcode in VENDOR_TPRM_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = VENDOR_TPRM_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "vendors": sorted({h["vendor_code"] or h["vendor_name"] for h in hits}),
                "annual_spend_usd": round(sum(h["annual_spend_usd"] for h in hits), 2),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    def finish(groups, key):
        out = []
        for g in sorted(groups.values(), key=key):
            g["annual_spend_usd"] = round(g["annual_spend_usd"], 2)
            g["at_risk_spend_usd"] = round(g["at_risk_spend_usd"], 2)
            g["score"] = round(max(0.0, min(100.0, 100.0 - 20.0 * g["critical"] - 10.0 * g["high"] - 4.0 * g["medium"] - 1.0 * g["low"])), 1)
            g["grade"] = _letter_grade(g["score"])
            out.append(g)
        return out

    tier_rank = {t: i for i, t in enumerate(VENDOR_TPRM_TIERS)}
    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "contract_id_filter": cid_filter or None,
        "tier_filter": tier_filter or None,
        "federal_workload_filter": fed_filter,
        "summary": {
            "total_vendors": total,
            "tier1_critical_count": tier1_n,
            "federal_workload_count": fed_n,
            "total_annual_spend_usd": round(spend_total, 2),
            "at_risk_spend_usd": round(at_risk_spend, 2),
            "soc2_compliant_pct": pct,
            "open_critical_vendor_findings": open_crit_total,
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
            "low_findings": low,
            "score": score,
            "grade": grade,
            "risk_level": _vt_risk_level(crit, high, med),
        },
        "by_tier": finish(by_tier, lambda g: (tier_rank.get(g["tier"], 9), g["tier"])),
        "by_contract": finish(by_contract, lambda g: (g["contract_id"] is None, g["contract_no"] or "", g["contract_name"])),
        "vendors": vendors,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": VENDOR_TPRM_REFERENCES,
    }


def _vt_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def render_vendor_tprm_soc2_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive Vendor TPRM, SOC 2 Type II & Fourth-Party Risk Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        f"**Grade {s['grade']} ({s['score']}/100) \u2014 Risk level: {s['risk_level']}**",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Total vendors | {s['total_vendors']} |",
        f"| Tier-1 critical vendors | {s['tier1_critical_count']} |",
        f"| Federal workload vendors | {s['federal_workload_count']} |",
        f"| Total annual spend (USD) | {s['total_annual_spend_usd']:,.2f} |",
        f"| At-risk spend (USD) | {s['at_risk_spend_usd']:,.2f} |",
        f"| SOC 2 compliant vendors (%) | {s['soc2_compliant_pct']} |",
        f"| Open critical vendor findings | {s['open_critical_vendor_findings']} |",
        f"| Critical / High / Medium / Low findings | {s['critical_findings']} / {s['high_findings']} / {s['medium_findings']} / {s['low_findings']} |",
        f"| Score | {s['score']} ({s['grade']}) |",
        f"| Risk level | {s['risk_level']} |",
        "",
        "## By Tier",
        "",
        "| Tier | Vendors | At risk | Annual spend (USD) | At-risk spend (USD) | Critical | High | Medium | Score | Grade |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for g in rep["by_tier"]:
        lines.append(f"| {g['tier']} | {g['vendors']} | {g['at_risk_vendors']} | {g['annual_spend_usd']:,.2f} | {g['at_risk_spend_usd']:,.2f} | {g['critical']} | {g['high']} | {g['medium']} | {g['score']} | {g['grade']} |")
    if not rep["by_tier"]:
        lines.append("| \u2014 | 0 | 0 | 0.00 | 0.00 | 0 | 0 | 0 | 100.0 | A |")
    lines.extend(["", "## By Contract", "",
                  "| Contract | Vendors | At risk | Annual spend (USD) | At-risk spend (USD) | Score | Grade |",
                  "| --- | --- | --- | --- | --- | --- | --- |"])
    for g in rep["by_contract"]:
        lines.append(f"| {_vt_md(g['contract_no'] or g['contract_name'])} | {g['vendors']} | {g['at_risk_vendors']} | {g['annual_spend_usd']:,.2f} | {g['at_risk_spend_usd']:,.2f} | {g['score']} | {g['grade']} |")
    if not rep["by_contract"]:
        lines.append("| \u2014 | 0 | 0 | 0.00 | 0.00 | 100.0 | A |")
    lines.extend(["", "## Vendors", "",
                  "| Vendor | Name | Tier | Category | Contract | Annual spend (USD) | Federal | SOC 2 end | Opinion | Authorization | Findings |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"])
    for v in rep["vendors"]:
        lines.append(
            f"| {_vt_md(v['vendor_code'])} | {_vt_md(v['vendor_name'])} | {v['tier']} | {v['service_category']} | {_vt_md(v['contract_no'] or v['contract_name'])} | "
            f"{v['annual_spend_usd']:,.2f} | {'Yes' if v['federal_workload'] else 'No'} | {_vt_md(v['soc2_type2_end_date'] or 'None')} | {v['soc2_opinion']} | "
            f"{v['fedramp_or_iso_status']} | {_vt_md(', '.join(v['finding_codes']) or 'None')} |"
        )
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.extend(["| Severity | Code | Vendor | Contract | Detail | Reference |", "| --- | --- | --- | --- | --- | --- |"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_vt_md(f['vendor_code'])} | {_vt_md(f['contract_no'] or f['contract_name'])} | {_vt_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Vendor assessments meet the audited SOC 2 Type II, bridge letter, CUEC, FedRAMP, cyber insurance, DPA/BAA and fourth-party checks.")
    lines.extend(["", "## Remediation Checklist", ""])
    if rep["remediation_plan"]:
        for x in rep["remediation_plan"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References", ""])
    for x in rep["references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/vendor-tprm-soc2-audit")
def api_contracts_vendor_tprm_soc2_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_vendor_tprm_soc2_audit(contract_id=cid, tier=p.get("tier") or "", federal_workload=p.get("federal_workload"))
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_vendor_tprm_soc2_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-vendor-tprm-soc2-audit.md"'},
        )
    return JSONResponse(rep)



FINOPS_CLOUD_COST_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_finops_cloud_budgets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    contract_id INTEGER,
    account_code TEXT NOT NULL,
    account_name TEXT NOT NULL,
    provider TEXT NOT NULL,
    environment TEXT NOT NULL,
    billing_period TEXT NOT NULL,
    monthly_budget_usd REAL NOT NULL DEFAULT 0.0,
    actual_spend_usd REAL NOT NULL DEFAULT 0.0,
    forecast_eom_usd REAL NOT NULL DEFAULT 0.0,
    untagged_spend_pct REAL NOT NULL DEFAULT 0.0,
    commitment_utilization_pct REAL NOT NULL DEFAULT 100.0,
    idle_waste_usd REAL NOT NULL DEFAULT 0.0,
    rightsizing_savings_usd REAL NOT NULL DEFAULT 0.0,
    anomaly_spike_pct REAL NOT NULL DEFAULT 0.0,
    focus_schema_compliant INTEGER NOT NULL DEFAULT 1,
    clin_chargeback_reconciled INTEGER NOT NULL DEFAULT 1,
    notes TEXT,
    created_at TEXT,
    UNIQUE (org_id, account_code)
);
"""

FINOPS_PROVIDERS = ("AWS", "AZURE", "GCP", "OCI", "MULTI_CLOUD")
FINOPS_ENVIRONMENTS = ("PROD", "GOVCLOUD", "STAGING", "DEV")
FINOPS_BUDGET_OVERRUN_FACTOR = 1.10
FINOPS_UNTAGGED_MAX_PCT = 5.0
FINOPS_COMMITMENT_MIN_PCT = 80.0
FINOPS_IDLE_WASTE_MIN_USD = 2500.0
FINOPS_IDLE_WASTE_MIN_RATIO = 0.10
FINOPS_ANOMALY_MIN_PCT = 25.0
FINOPS_RIGHTSIZING_MIN_USD = 1500.0

FINOPS_REFERENCES = [
    {"citation": "FinOps Foundation Framework v2", "title": "FinOps Framework: Inform, Optimize and Operate", "relevance": "Budgeting, forecasting, allocation tagging, commitment management, workload optimization and anomaly management practices"},
    {"citation": "FinOps Open Cost and Usage Specification FOCUS 1.0", "title": "FOCUS 1.0 Billing Data Specification", "relevance": "Normalize billing exports across providers and require allocation metadata so untagged spend stays within the 5% threshold"},
    {"citation": "OMB Cloud Smart / FITARA", "title": "Federal Cloud Smart Strategy and IT Acquisition Reform", "relevance": "Federal agencies manage cloud spend, utilization and savings through accountable cloud governance"},
    {"citation": "FAR 31.201-2", "title": "Determining Allowability of Costs", "relevance": "Direct cloud costs charged to a contract must be allocable to the billable CLIN and supported by adequate records in the DCAA cost pool"},
]

FINOPS_REMEDIATION = {
    "budget_overrun_critical": ("Freeze non-essential spend on the account, review the overrun with the budget owner and reset or re-approve the monthly budget", "FinOps Foundation Framework v2"),
    "budget_forecast_breach": ("Re-forecast end-of-month spend, apply savings actions before month end and notify the budget owner of the projected breach", "FinOps Foundation Framework v2"),
    "focus_allocation_tagging_gap": ("Enforce mandatory FOCUS allocation tags (cost center, owner, environment, contract) and backfill untagged resources", "FinOps Open Cost and Usage Specification FOCUS 1.0"),
    "commitment_utilization_under_target": ("Rebalance or exchange under-used Reserved Instances, Savings Plans or committed use discounts to reach at least 80% utilization", "FinOps Foundation Framework v2"),
    "idle_unattached_waste_high": ("Delete or snapshot-and-remove unattached volumes, zombie snapshots, idle NAT gateways and load balancers, and stopped-but-billed databases", "OMB Cloud Smart / FITARA"),
    "clin_chargeback_unreconciled": ("Map direct cloud spend to the billable contract CLIN and reconcile it to the DCAA cost pool", "FAR 31.201-2"),
    "unit_cost_anomaly_spike": ("Investigate the unexplained spend spike, identify the driving service and record the root cause and corrective action", "FinOps Foundation Framework v2"),
    "rightsizing_or_focus_schema_gap": ("Apply rightsizing recommendations for over-provisioned compute and storage and enable the FOCUS 1.0 billing export", "FinOps Open Cost and Usage Specification FOCUS 1.0"),
}
FINOPS_ORDER = list(FINOPS_REMEDIATION)


def ensure_finops_cloud_cost_table() -> None:
    try:
        with conn() as c:
            c.executescript(FINOPS_CLOUD_COST_SCHEMA)
    except Exception:
        pass


def _fo_risk_level(crit: int, high: int, med: int) -> str:
    if crit > 0:
        return "Critical \u2014 Cloud Budget Overrun"
    if high > 0 or med > 0:
        return "Elevated"
    return "Low"


def _fo_norm(v, allowed) -> str:
    s = str(v or "").strip().upper().replace("-", "_").replace(" ", "_")
    return s if s in allowed else ""


def build_finops_cloud_cost_audit(contract_id: int = 0, provider: str = "", environment: str = "") -> dict:
    """Audit cloud accounts for budget overruns, forecast breaches, FOCUS allocation tagging gaps, commitment utilization, idle waste, CLIN chargeback reconciliation, spend anomalies and rightsizing or FOCUS export gaps."""
    ensure_finops_cloud_cost_table()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    cid_filter = max(0, _ci_int(contract_id, 0))
    prov_filter = _fo_norm(provider, FINOPS_PROVIDERS)
    env_filter = _fo_norm(environment, FINOPS_ENVIRONMENTS)

    rows = _safe_rows(
        "SELECT id, org_id, contract_id, account_code, account_name, provider, environment, billing_period, monthly_budget_usd, "
        "actual_spend_usd, forecast_eom_usd, untagged_spend_pct, commitment_utilization_pct, idle_waste_usd, rightsizing_savings_usd, "
        "anomaly_spike_pct, focus_schema_compliant, clin_chargeback_reconciled, notes "
        "FROM k_finops_cloud_budgets ORDER BY account_code, id"
    )
    contracts = _safe_rows("SELECT id, name, contract_no, status FROM fin_customer_contracts")
    cmap = {int(r["id"]): r for r in contracts}
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if prov_filter:
        rows = [r for r in rows if str(r.get("provider") or "").strip().upper() == prov_filter]
    if env_filter:
        rows = [r for r in rows if str(r.get("environment") or "").strip().upper() == env_filter]

    def cinfo(cid):
        if not cid:
            return {"contract_no": "", "contract_name": "Enterprise shared (no contract)"}
        c = cmap.get(cid) or {}
        return {"contract_no": str(c.get("contract_no") or ""), "contract_name": str(c.get("name") or f"Contract #{cid}")}

    findings: list[dict] = []
    accounts: list[dict] = []
    by_provider: dict[str, dict] = {}
    by_contract: dict[int, dict] = {}
    budget_total = actual_total = forecast_total = idle_total = right_total = 0.0
    untagged_sum = commit_sum = 0.0

    for r in rows:
        aid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid is not None else 0
        code = str(r.get("account_code") or "").strip()
        name = str(r.get("account_name") or "").strip() or code or f"Account #{aid}"
        prov = str(r.get("provider") or "").strip().upper()
        env = str(r.get("environment") or "").strip().upper()
        period = str(r.get("billing_period") or "").strip()
        budget = max(0.0, _safe_float(r.get("monthly_budget_usd"), 0.0))
        actual = max(0.0, _safe_float(r.get("actual_spend_usd"), 0.0))
        forecast = max(0.0, _safe_float(r.get("forecast_eom_usd"), 0.0))
        untagged = max(0.0, _safe_float(r.get("untagged_spend_pct"), 0.0))
        commit = max(0.0, _safe_float(r.get("commitment_utilization_pct"), 100.0))
        idle = max(0.0, _safe_float(r.get("idle_waste_usd"), 0.0))
        right = max(0.0, _safe_float(r.get("rightsizing_savings_usd"), 0.0))
        anomaly = max(0.0, _safe_float(r.get("anomaly_spike_pct"), 0.0))
        focus_ok = _ci_int(r.get("focus_schema_compliant"), 1) == 1
        clin_ok = _ci_int(r.get("clin_chargeback_reconciled"), 1) == 1
        info = cinfo(cid)
        label = f"{code} {name}".strip()
        row_findings: list[dict] = []

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "account_id": aid, "account_code": code, "account_name": name,
                "provider": prov, "environment": env, "billing_period": period, "contract_id": cid or None,
                "detail": detail, "clause": FINOPS_REMEDIATION[fcode][1], "actual_spend_usd": round(actual, 2),
            }
            f.update(info)
            findings.append(f)
            row_findings.append(f)

        overrun = budget > 0 and actual > budget * FINOPS_BUDGET_OVERRUN_FACTOR
        if overrun:
            add("CRITICAL", "budget_overrun_critical",
                f"{label}: actual spend {actual:,.2f} USD exceeds 110% of the {budget:,.2f} USD monthly budget")
        if budget > 0 and forecast > budget and not overrun:
            add("HIGH", "budget_forecast_breach",
                f"{label}: end-of-month forecast {forecast:,.2f} USD exceeds the {budget:,.2f} USD monthly budget")
        if untagged > FINOPS_UNTAGGED_MAX_PCT:
            add("HIGH", "focus_allocation_tagging_gap",
                f"{label}: {untagged:.1f}% of spend lacks FOCUS allocation tags (threshold 5%)")
        if commit < FINOPS_COMMITMENT_MIN_PCT:
            add("HIGH", "commitment_utilization_under_target",
                f"{label}: RI/Savings Plan/CUD commitment utilization {commit:.1f}% is below the 80% target")
        idle_ratio = (idle / actual) if actual > 0 else 0.0
        if idle >= FINOPS_IDLE_WASTE_MIN_USD or (actual > 0 and idle_ratio >= FINOPS_IDLE_WASTE_MIN_RATIO):
            add("HIGH", "idle_unattached_waste_high",
                f"{label}: idle or unattached resource waste {idle:,.2f} USD ({idle_ratio * 100.0:.1f}% of actual spend)")
        if cid and not clin_ok:
            add("HIGH", "clin_chargeback_unreconciled",
                f"{label}: direct cloud spend is not reconciled to a billable contract CLIN / DCAA cost pool")
        if anomaly >= FINOPS_ANOMALY_MIN_PCT:
            add("MEDIUM", "unit_cost_anomaly_spike",
                f"{label}: unexplained spend spike of {anomaly:.1f}% (threshold 25%)")
        if right >= FINOPS_RIGHTSIZING_MIN_USD or not focus_ok:
            bits = []
            if right >= FINOPS_RIGHTSIZING_MIN_USD:
                bits.append(f"rightsizing savings opportunity {right:,.2f} USD")
            if not focus_ok:
                bits.append("FOCUS 1.0 billing export not enabled")
            add("MEDIUM", "rightsizing_or_focus_schema_gap", f"{label}: " + "; ".join(bits))

        budget_total += budget
        actual_total += actual
        forecast_total += forecast
        idle_total += idle
        right_total += right
        untagged_sum += untagged
        commit_sum += commit

        bp = by_provider.setdefault(prov or "UNKNOWN", {
            "provider": prov or "UNKNOWN", "accounts": 0, "at_risk_accounts": 0, "monthly_budget_usd": 0.0,
            "actual_spend_usd": 0.0, "forecast_eom_usd": 0.0, "idle_waste_usd": 0.0, "rightsizing_savings_usd": 0.0,
            "reclaimable_savings_usd": 0.0, "critical": 0, "high": 0, "medium": 0, "low": 0,
        })
        bc = by_contract.setdefault(cid, {
            "contract_id": cid or None, **info, "accounts": 0, "at_risk_accounts": 0, "monthly_budget_usd": 0.0,
            "actual_spend_usd": 0.0, "forecast_eom_usd": 0.0, "idle_waste_usd": 0.0, "rightsizing_savings_usd": 0.0,
            "reclaimable_savings_usd": 0.0, "critical": 0, "high": 0, "medium": 0, "low": 0,
        })
        for grp in (bp, bc):
            grp["accounts"] += 1
            grp["at_risk_accounts"] += 1 if row_findings else 0
            grp["monthly_budget_usd"] += budget
            grp["actual_spend_usd"] += actual
            grp["forecast_eom_usd"] += forecast
            grp["idle_waste_usd"] += idle
            grp["rightsizing_savings_usd"] += right
            grp["reclaimable_savings_usd"] += idle + right
            for f in row_findings:
                k = f["severity"].lower()
                if k in grp:
                    grp[k] += 1

        accounts.append({
            "account_id": aid, "org_id": _ci_int(r.get("org_id"), 0), "contract_id": cid or None, **info,
            "account_code": code, "account_name": name, "provider": prov, "environment": env, "billing_period": period,
            "monthly_budget_usd": round(budget, 2), "actual_spend_usd": round(actual, 2), "forecast_eom_usd": round(forecast, 2),
            "budget_variance_usd": round(actual - budget, 2), "untagged_spend_pct": round(untagged, 2),
            "commitment_utilization_pct": round(commit, 2), "idle_waste_usd": round(idle, 2),
            "idle_waste_pct": round(idle_ratio * 100.0, 1), "rightsizing_savings_usd": round(right, 2),
            "reclaimable_savings_usd": round(idle + right, 2), "anomaly_spike_pct": round(anomaly, 2),
            "focus_schema_compliant": 1 if focus_ok else 0, "clin_chargeback_reconciled": 1 if clin_ok else 0,
            "notes": str(r.get("notes") or ""), "at_risk": bool(row_findings),
            "finding_codes": [f["code"] for f in row_findings],
        })

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["account_code"], f["account_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    low = sum(1 for f in findings if f["severity"] == "LOW")
    score = round(max(0.0, min(100.0, 100.0 - 20.0 * crit - 10.0 * high - 4.0 * med - 1.0 * low)), 1)
    grade = _letter_grade(score)
    total = len(rows)
    reclaim = idle_total + right_total
    reclaim_pct = round(100.0 * reclaim / actual_total, 1) if actual_total > 0 else 0.0

    remediation = []
    for fcode in FINOPS_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = FINOPS_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "accounts": sorted({h["account_code"] or h["account_name"] for h in hits}),
                "actual_spend_usd": round(sum(h["actual_spend_usd"] for h in hits), 2),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    def finish(groups, key):
        out = []
        for g in sorted(groups.values(), key=key):
            for k in ("monthly_budget_usd", "actual_spend_usd", "forecast_eom_usd", "idle_waste_usd", "rightsizing_savings_usd", "reclaimable_savings_usd"):
                g[k] = round(g[k], 2)
            g["budget_variance_usd"] = round(g["actual_spend_usd"] - g["monthly_budget_usd"], 2)
            g["score"] = round(max(0.0, min(100.0, 100.0 - 20.0 * g["critical"] - 10.0 * g["high"] - 4.0 * g["medium"] - 1.0 * g["low"])), 1)
            g["grade"] = _letter_grade(g["score"])
            out.append(g)
        return out

    prov_rank = {p: i for i, p in enumerate(FINOPS_PROVIDERS)}
    return {
        "generated_at": now_s,
        "contract_id_filter": cid_filter or None,
        "provider_filter": prov_filter or None,
        "environment_filter": env_filter or None,
        "summary": {
            "total_accounts": total,
            "total_monthly_budget_usd": round(budget_total, 2),
            "total_actual_spend_usd": round(actual_total, 2),
            "total_forecast_eom_usd": round(forecast_total, 2),
            "budget_variance_usd": round(actual_total - budget_total, 2),
            "total_idle_waste_usd": round(idle_total, 2),
            "total_rightsizing_savings_usd": round(right_total, 2),
            "total_reclaimable_savings_usd": round(reclaim, 2),
            "reclaimable_savings_pct": reclaim_pct,
            "avg_untagged_spend_pct": round(untagged_sum / total, 1) if total else 0.0,
            "avg_commitment_utilization_pct": round(commit_sum / total, 1) if total else 100.0,
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
            "low_findings": low,
            "score": score,
            "grade": grade,
            "risk_level": _fo_risk_level(crit, high, med),
        },
        "by_provider": finish(by_provider, lambda g: (prov_rank.get(g["provider"], 9), g["provider"])),
        "by_contract": finish(by_contract, lambda g: (g["contract_id"] is None, g["contract_no"] or "", g["contract_name"])),
        "accounts": accounts,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": FINOPS_REFERENCES,
    }


def _fo_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def render_finops_cloud_cost_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive FinOps FOCUS Cloud-Cost, Commitment & CLIN Chargeback Audit",
        "",
        f"Generated: {rep['generated_at']}",
        "",
        f"**Grade {s['grade']} ({s['score']}/100) \u2014 Risk level: {s['risk_level']}**",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Total cloud accounts | {s['total_accounts']} |",
        f"| Total monthly budget (USD) | {s['total_monthly_budget_usd']:,.2f} |",
        f"| Total actual spend (USD) | {s['total_actual_spend_usd']:,.2f} |",
        f"| Total end-of-month forecast (USD) | {s['total_forecast_eom_usd']:,.2f} |",
        f"| Budget variance, actual minus budget (USD) | {s['budget_variance_usd']:,.2f} |",
        f"| Total idle waste (USD) | {s['total_idle_waste_usd']:,.2f} |",
        f"| Total rightsizing savings (USD) | {s['total_rightsizing_savings_usd']:,.2f} |",
        f"| Total reclaimable savings (USD) | {s['total_reclaimable_savings_usd']:,.2f} |",
        f"| Reclaimable savings (% of actual spend) | {s['reclaimable_savings_pct']} |",
        f"| Average untagged spend (%) | {s['avg_untagged_spend_pct']} |",
        f"| Average commitment utilization (%) | {s['avg_commitment_utilization_pct']} |",
        f"| Critical / High / Medium / Low findings | {s['critical_findings']} / {s['high_findings']} / {s['medium_findings']} / {s['low_findings']} |",
        f"| Score | {s['score']} ({s['grade']}) |",
        f"| Risk level | {s['risk_level']} |",
        "",
        "## By Provider",
        "",
        "| Provider | Accounts | At risk | Budget (USD) | Actual (USD) | Forecast (USD) | Reclaimable (USD) | Critical | High | Medium | Score | Grade |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for g in rep["by_provider"]:
        lines.append(f"| {g['provider']} | {g['accounts']} | {g['at_risk_accounts']} | {g['monthly_budget_usd']:,.2f} | {g['actual_spend_usd']:,.2f} | {g['forecast_eom_usd']:,.2f} | {g['reclaimable_savings_usd']:,.2f} | {g['critical']} | {g['high']} | {g['medium']} | {g['score']} | {g['grade']} |")
    if not rep["by_provider"]:
        lines.append("| \u2014 | 0 | 0 | 0.00 | 0.00 | 0.00 | 0.00 | 0 | 0 | 0 | 100.0 | A |")
    lines.extend(["", "## By Contract", "",
                  "| Contract | Accounts | At risk | Budget (USD) | Actual (USD) | Reclaimable (USD) | Score | Grade |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- |"])
    for g in rep["by_contract"]:
        lines.append(f"| {_fo_md(g['contract_no'] or g['contract_name'])} | {g['accounts']} | {g['at_risk_accounts']} | {g['monthly_budget_usd']:,.2f} | {g['actual_spend_usd']:,.2f} | {g['reclaimable_savings_usd']:,.2f} | {g['score']} | {g['grade']} |")
    if not rep["by_contract"]:
        lines.append("| \u2014 | 0 | 0 | 0.00 | 0.00 | 0.00 | 100.0 | A |")
    lines.extend(["", "## Cloud Accounts", "",
                  "| Account | Name | Provider | Environment | Period | Contract | Budget (USD) | Actual (USD) | Forecast (USD) | Untagged % | Commitment % | Idle waste (USD) | Rightsizing (USD) | Findings |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"])
    for a in rep["accounts"]:
        lines.append(
            f"| {_fo_md(a['account_code'])} | {_fo_md(a['account_name'])} | {a['provider']} | {a['environment']} | {_fo_md(a['billing_period'])} | {_fo_md(a['contract_no'] or a['contract_name'])} | "
            f"{a['monthly_budget_usd']:,.2f} | {a['actual_spend_usd']:,.2f} | {a['forecast_eom_usd']:,.2f} | {a['untagged_spend_pct']} | {a['commitment_utilization_pct']} | "
            f"{a['idle_waste_usd']:,.2f} | {a['rightsizing_savings_usd']:,.2f} | {_fo_md(', '.join(a['finding_codes']) or 'None')} |"
        )
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.extend(["| Severity | Code | Account | Contract | Detail | Reference |", "| --- | --- | --- | --- | --- | --- |"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_fo_md(f['account_code'])} | {_fo_md(f['contract_no'] or f['contract_name'])} | {_fo_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Cloud accounts meet the audited budget, forecast, FOCUS tagging, commitment utilization, idle waste, CLIN chargeback, anomaly and rightsizing checks.")
    lines.extend(["", "## Remediation Checklist", ""])
    if rep["remediation_plan"]:
        for x in rep["remediation_plan"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References", ""])
    for x in rep["references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/finops-cloud-cost-audit")
def api_contracts_finops_cloud_cost_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_finops_cloud_cost_audit(contract_id=cid, provider=p.get("provider") or "", environment=p.get("environment") or "")
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_finops_cloud_cost_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-finops-cloud-cost-audit.md"'},
        )
    return JSONResponse(rep)

AI_GOV_RISK_TIERS = ("SAFETY_IMPACTING", "RIGHTS_IMPACTING", "HIGH_IMPACT", "LIMITED", "MINIMAL")


AI_GOV_APPROVAL_STATUSES = ("APPROVED", "CONDITIONAL", "SHADOW_UNAPPROVED", "RETIRED")


AI_GOV_HIGH_RISK_TIERS = ("SAFETY_IMPACTING", "RIGHTS_IMPACTING", "HIGH_IMPACT")


AI_GOV_RIGHTS_SAFETY_TIERS = ("SAFETY_IMPACTING", "RIGHTS_IMPACTING")


AI_GOV_RED_TEAM_MAX_AGE_DAYS = 180


AI_GOV_REFERENCES = [
    {"citation": "NIST AI RMF 1.0 (NIST AI 100-1)", "title": "Artificial Intelligence Risk Management Framework", "relevance": "Govern, map, measure and manage AI risks across the AI life cycle, including bias, drift, adversarial testing and human oversight"},
    {"citation": "OMB Memorandum M-24-10", "title": "Advancing Governance, Innovation, and Risk Management for Agency Use of Artificial Intelligence", "relevance": "Complete AI impact assessments and minimum risk-management practices for safety-impacting and rights-impacting AI, and register AI use cases in the agency AI use-case inventory"},
    {"citation": "ISO/IEC 42001", "title": "Artificial Intelligence Management System", "relevance": "Establish, maintain and continually improve an AI management system with documented AI system information, risk treatment and supplier controls"},
    {"citation": "DoD Responsible AI Implementation Pathway", "title": "Department of Defense Responsible Artificial Intelligence Strategy and Implementation Pathway", "relevance": "Operationalize responsible, equitable, traceable, reliable and governable AI with red-teaming, human judgment and AI bill-of-materials provenance"},
]


AI_GOV_REMEDIATION = {
    "cui_pii_training_exposure_critical": ("Enforce zero data retention (or move to a self-hosted or authorized enclave model) for every AI system that processes CUI or PII", "OMB Memorandum M-24-10"),
    "shadow_ai_unapproved_deployment": ("Block or formally review the unsanctioned shadow-AI deployment, then approve, condition or retire it through the AI governance board", "ISO/IEC 42001"),
    "omb_m24_10_ai_impact_assessment_missing": ("Complete and approve the AI impact assessment for the safety-impacting, rights-impacting or high-impact AI use case", "OMB Memorandum M-24-10"),
    "human_oversight_override_missing": ("Enable human-in-the-loop review with override and fallback for the safety-impacting or rights-impacting AI system", "NIST AI RMF 1.0 (NIST AI 100-1)"),
    "red_team_adversarial_test_overdue": ("Schedule and complete adversarial red-team testing at least every 180 days for the high-risk AI system", "DoD Responsible AI Implementation Pathway"),
    "bias_drift_evaluation_failed": ("Remediate the failed bias or drift evaluation, retrain or constrain the model and re-run the evaluation before continued use", "NIST AI RMF 1.0 (NIST AI 100-1)"),
    "model_card_aibom_missing": ("Publish the model card and AI bill of materials (AI-BOM) documenting provenance, intended use and limitations", "ISO/IEC 42001"),
    "omb_ai_inventory_unregistered": ("Register the contract AI use case in the agency AI use-case inventory required by OMB M-24-10", "OMB Memorandum M-24-10"),
}


AI_GOV_ORDER = list(AI_GOV_REMEDIATION)


def ensure_ai_governance_table() -> None:
    try:
        with conn() as c:
            c.executescript(AI_GOVERNANCE_SCHEMA)
    except Exception:
        pass


def _ag_risk_level(crit: int, high: int, med: int) -> str:
    if crit > 0:
        return "Critical \u2014 AI Governance Gap"
    if high > 0 or med > 0:
        return "Elevated"
    return "Low"


def build_ai_governance_rmf_audit(contract_id: int = 0, risk_tier: str = "", approval_status: str = "") -> dict:
    """Audit enterprise and GovCon AI systems against NIST AI RMF 1.0, OMB M-24-10 impact assessments and AI inventory, ISO/IEC 42001, CUI/PII zero data retention, human oversight, red-team cadence, bias/drift evaluation, model cards and shadow-AI approval."""
    ensure_ai_governance_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    cid_filter = max(0, _ci_int(contract_id, 0))
    tier_filter = str(risk_tier or "").strip().upper()
    if tier_filter not in AI_GOV_RISK_TIERS:
        tier_filter = ""
    status_filter = str(approval_status or "").strip().upper()
    if status_filter not in AI_GOV_APPROVAL_STATUSES:
        status_filter = ""

    rows = _safe_rows(
        "SELECT id, org_id, contract_id, system_code, system_name, model_provider, risk_tier, approval_status, processes_cui_or_pii, "
        "zero_data_retention_enforced, ai_impact_assessment_done, human_oversight_enabled, bias_drift_eval_passed, last_red_team_date, "
        "model_card_published, omb_inventory_registered, annual_spend_usd, notes "
        "FROM k_ai_governance_systems ORDER BY system_code, id"
    )
    contracts = _safe_rows("SELECT id, name, contract_no, status FROM fin_customer_contracts")
    cmap = {int(r["id"]): r for r in contracts}
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if tier_filter:
        rows = [r for r in rows if str(r.get("risk_tier") or "").strip().upper() == tier_filter]
    if status_filter:
        rows = [r for r in rows if str(r.get("approval_status") or "APPROVED").strip().upper() == status_filter]

    def cinfo(cid):
        if not cid:
            return {"contract_no": "", "contract_name": "Enterprise-wide (no contract)"}
        c = cmap.get(cid) or {}
        return {"contract_no": str(c.get("contract_no") or ""), "contract_name": str(c.get("name") or f"Contract #{cid}")}

    findings: list[dict] = []
    systems: list[dict] = []
    by_tier: dict[str, dict] = {}
    by_contract: dict[int, dict] = {}
    active_n = high_risk_n = shadow_n = cui_n = retired_n = 0
    aia_active_n = aia_done_n = 0
    spend_total = 0.0

    for r in rows:
        sid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid not in (None, "") else 0
        code = str(r.get("system_code") or "").strip()
        name = str(r.get("system_name") or "").strip() or code or f"AI system #{sid}"
        provider = str(r.get("model_provider") or "").strip().upper()
        tier = str(r.get("risk_tier") or "").strip().upper()
        status = str(r.get("approval_status") or "APPROVED").strip().upper()
        cui = _ci_int(r.get("processes_cui_or_pii"), 0) == 1
        zdr = _ci_int(r.get("zero_data_retention_enforced"), 1) == 1
        aia = _ci_int(r.get("ai_impact_assessment_done"), 1) == 1
        hitl = _ci_int(r.get("human_oversight_enabled"), 1) == 1
        bias = _ci_int(r.get("bias_drift_eval_passed"), 1) == 1
        rt_raw = str(r.get("last_red_team_date") or "").strip()
        rt = _vt_date(rt_raw)
        rt_age = (today - rt).days if rt is not None else None
        card = _ci_int(r.get("model_card_published"), 1) == 1
        inv = _ci_int(r.get("omb_inventory_registered"), 1) == 1
        spend = max(0.0, _safe_float(r.get("annual_spend_usd"), 0.0))
        retired = status == "RETIRED"
        info = cinfo(cid)
        label = f"{code} {name}".strip()
        row_findings: list[dict] = []

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "system_id": sid, "system_code": code, "system_name": name,
                "model_provider": provider, "risk_tier": tier, "approval_status": status,
                "contract_id": cid or None, "detail": detail,
                "clause": AI_GOV_REMEDIATION[fcode][1], "annual_spend_usd": round(spend, 2),
            }
            f.update(info)
            findings.append(f)
            row_findings.append(f)

        if not retired:
            if cui and not zdr:
                add("CRITICAL", "cui_pii_training_exposure_critical",
                    f"{label}: processes CUI or PII without zero data retention enforced (exposed to external model retention or training)")
            if status == "SHADOW_UNAPPROVED":
                add("CRITICAL", "shadow_ai_unapproved_deployment", f"{label}: shadow-AI deployment is not approved by the AI governance board")
            if tier in AI_GOV_HIGH_RISK_TIERS and not aia:
                add("CRITICAL", "omb_m24_10_ai_impact_assessment_missing",
                    f"{label}: {tier} AI system has no completed AI impact assessment")
            if tier in AI_GOV_RIGHTS_SAFETY_TIERS and not hitl:
                add("HIGH", "human_oversight_override_missing",
                    f"{label}: {tier} AI system has no human-in-the-loop oversight, override or fallback")
            if tier in AI_GOV_HIGH_RISK_TIERS and (rt is None or rt_age > AI_GOV_RED_TEAM_MAX_AGE_DAYS):
                why = "no valid red-team test date on record" if rt is None else f"last red-team test was {rt_age} days ago (limit 180 days)"
                add("HIGH", "red_team_adversarial_test_overdue", f"{label}: {why}")
            if not bias:
                add("HIGH", "bias_drift_evaluation_failed", f"{label}: bias or model drift evaluation did not pass")
            if not card:
                add("MEDIUM", "model_card_aibom_missing", f"{label}: model card / AI bill of materials (AI-BOM) is not published")
            if cid and not inv:
                add("MEDIUM", "omb_ai_inventory_unregistered", f"{label}: contract AI use case is not registered in the OMB M-24-10 AI use-case inventory")

        if retired:
            retired_n += 1
        else:
            active_n += 1
            aia_active_n += 1
            if aia:
                aia_done_n += 1
            if tier in AI_GOV_HIGH_RISK_TIERS:
                high_risk_n += 1
            if status == "SHADOW_UNAPPROVED":
                shadow_n += 1
            if cui:
                cui_n += 1
        spend_total += spend

        bt = by_tier.setdefault(tier or "UNKNOWN", {
            "risk_tier": tier or "UNKNOWN", "systems": 0, "active_systems": 0, "shadow_ai_systems": 0, "cui_pii_systems": 0,
            "systems_with_findings": 0, "annual_spend_usd": 0.0, "critical": 0, "high": 0, "medium": 0, "low": 0,
        })
        bc = by_contract.setdefault(cid, {
            "contract_id": cid or None, **info, "systems": 0, "active_systems": 0, "shadow_ai_systems": 0, "cui_pii_systems": 0,
            "systems_with_findings": 0, "annual_spend_usd": 0.0, "critical": 0, "high": 0, "medium": 0, "low": 0,
        })
        for grp in (bt, bc):
            grp["systems"] += 1
            grp["active_systems"] += 0 if retired else 1
            grp["shadow_ai_systems"] += 1 if (not retired and status == "SHADOW_UNAPPROVED") else 0
            grp["cui_pii_systems"] += 1 if (not retired and cui) else 0
            grp["systems_with_findings"] += 1 if row_findings else 0
            grp["annual_spend_usd"] += spend
            for f in row_findings:
                k = f["severity"].lower()
                if k in grp:
                    grp[k] += 1

        systems.append({
            "system_id": sid, "org_id": _ci_int(r.get("org_id"), 0), "contract_id": cid or None, **info,
            "system_code": code, "system_name": name, "model_provider": provider, "risk_tier": tier, "approval_status": status,
            "processes_cui_or_pii": 1 if cui else 0, "zero_data_retention_enforced": 1 if zdr else 0,
            "ai_impact_assessment_done": 1 if aia else 0, "human_oversight_enabled": 1 if hitl else 0,
            "bias_drift_eval_passed": 1 if bias else 0, "last_red_team_date": rt_raw or None, "red_team_age_days": rt_age,
            "model_card_published": 1 if card else 0, "omb_inventory_registered": 1 if inv else 0,
            "annual_spend_usd": round(spend, 2), "notes": str(r.get("notes") or ""),
            "retired": retired, "has_findings": bool(row_findings),
            "finding_codes": [f["code"] for f in row_findings],
        })

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["system_code"], f["system_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    low = sum(1 for f in findings if f["severity"] == "LOW")
    score = round(max(0.0, min(100.0, 100.0 - 20.0 * crit - 10.0 * high - 4.0 * med - 1.0 * low)), 1)
    grade = _letter_grade(score)
    aia_pct = round(100.0 * aia_done_n / aia_active_n, 1) if aia_active_n else 100.0

    remediation = []
    for fcode in AI_GOV_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = AI_GOV_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "systems": sorted({h["system_code"] or h["system_name"] for h in hits}),
                "annual_spend_usd": round(sum(h["annual_spend_usd"] for h in hits), 2),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    def finish(groups, key):
        out = []
        for g in sorted(groups.values(), key=key):
            g["annual_spend_usd"] = round(g["annual_spend_usd"], 2)
            g["score"] = round(max(0.0, min(100.0, 100.0 - 20.0 * g["critical"] - 10.0 * g["high"] - 4.0 * g["medium"] - 1.0 * g["low"])), 1)
            g["grade"] = _letter_grade(g["score"])
            out.append(g)
        return out

    tier_rank = {t: i for i, t in enumerate(AI_GOV_RISK_TIERS)}
    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "contract_id_filter": cid_filter or None,
        "risk_tier_filter": tier_filter or None,
        "approval_status_filter": status_filter or None,
        "summary": {
            "total_systems": len(rows),
            "active_systems": active_n,
            "retired_systems": retired_n,
            "high_risk_systems": high_risk_n,
            "shadow_ai_count": shadow_n,
            "cui_pii_systems": cui_n,
            "total_annual_spend_usd": round(spend_total, 2),
            "aia_compliant_pct": aia_pct,
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
            "low_findings": low,
            "score": score,
            "grade": grade,
            "risk_level": _ag_risk_level(crit, high, med),
        },
        "by_risk_tier": finish(by_tier, lambda g: (tier_rank.get(g["risk_tier"], 9), g["risk_tier"])),
        "by_contract": finish(by_contract, lambda g: (g["contract_id"] is None, g["contract_no"] or "", g["contract_name"])),
        "systems": systems,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": AI_GOV_REFERENCES,
    }


def _ag_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def render_ai_governance_rmf_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive AI Governance, NIST AI RMF & OMB M-24-10 Compliance Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        f"**Grade {s['grade']} ({s['score']}/100) \u2014 Risk level: {s['risk_level']}**",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Total AI systems | {s['total_systems']} |",
        f"| Active AI systems | {s['active_systems']} |",
        f"| Retired AI systems | {s['retired_systems']} |",
        f"| High-risk active AI systems | {s['high_risk_systems']} |",
        f"| Shadow-AI (unapproved) systems | {s['shadow_ai_count']} |",
        f"| Active systems processing CUI or PII | {s['cui_pii_systems']} |",
        f"| Total annual spend (USD) | {s['total_annual_spend_usd']:,.2f} |",
        f"| Active systems with AI impact assessment (%) | {s['aia_compliant_pct']} |",
        f"| Critical / High / Medium / Low findings | {s['critical_findings']} / {s['high_findings']} / {s['medium_findings']} / {s['low_findings']} |",
        f"| Score | {s['score']} ({s['grade']}) |",
        f"| Risk level | {s['risk_level']} |",
        "",
        "## By Risk Tier",
        "",
        "| Risk tier | Systems | Active | Shadow AI | Systems with findings | Annual spend (USD) | Critical | High | Medium | Score | Grade |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for g in rep["by_risk_tier"]:
        lines.append(f"| {g['risk_tier']} | {g['systems']} | {g['active_systems']} | {g['shadow_ai_systems']} | {g['systems_with_findings']} | {g['annual_spend_usd']:,.2f} | {g['critical']} | {g['high']} | {g['medium']} | {g['score']} | {g['grade']} |")
    if not rep["by_risk_tier"]:
        lines.append("| \u2014 | 0 | 0 | 0 | 0 | 0.00 | 0 | 0 | 0 | 100.0 | A |")
    lines.extend(["", "## By Contract", "",
                  "| Contract | Systems | Active | Systems with findings | Annual spend (USD) | Critical | High | Medium | Score | Grade |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"])
    for g in rep["by_contract"]:
        lines.append(f"| {_ag_md(g['contract_no'] or g['contract_name'])} | {g['systems']} | {g['active_systems']} | {g['systems_with_findings']} | {g['annual_spend_usd']:,.2f} | {g['critical']} | {g['high']} | {g['medium']} | {g['score']} | {g['grade']} |")
    if not rep["by_contract"]:
        lines.append("| \u2014 | 0 | 0 | 0 | 0.00 | 0 | 0 | 0 | 100.0 | A |")
    lines.extend(["", "## AI Systems", "",
                  "| System | Name | Provider | Risk tier | Approval | Contract | CUI/PII | Zero retention | AIA | HITL | Bias/drift | Last red team | Model card | OMB inventory | Annual spend (USD) |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"])
    for x in rep["systems"]:
        lines.append(
            f"| {_ag_md(x['system_code'])} | {_ag_md(x['system_name'])} | {x['model_provider']} | {x['risk_tier']} | {x['approval_status']} | "
            f"{_ag_md(x['contract_no'] or x['contract_name'])} | {x['processes_cui_or_pii']} | {x['zero_data_retention_enforced']} | "
            f"{x['ai_impact_assessment_done']} | {x['human_oversight_enabled']} | {x['bias_drift_eval_passed']} | {x['last_red_team_date'] or '\u2014'} | "
            f"{x['model_card_published']} | {x['omb_inventory_registered']} | {x['annual_spend_usd']:,.2f} |"
        )
    if not rep["systems"]:
        lines.append("| \u2014 | No AI systems recorded | | | | | | | | | | | | | 0.00 |")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.extend(["| Severity | Code | System | Contract | Detail | Reference |", "| --- | --- | --- | --- | --- | --- |"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_ag_md(f['system_code'])} | {_ag_md(f['contract_no'] or f['contract_name'])} | {_ag_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. AI systems meet the audited NIST AI RMF, OMB M-24-10, ISO/IEC 42001, zero data retention, human oversight, red-team, bias/drift, model card and shadow-AI checks.")
    lines.extend(["", "## Remediation Checklist", ""])
    if rep["remediation_plan"]:
        for x in rep["remediation_plan"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References", ""])
    for x in rep["references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/ai-governance-rmf-audit")
def api_contracts_ai_governance_rmf_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_ai_governance_rmf_audit(contract_id=cid, risk_tier=p.get("risk_tier") or "", approval_status=p.get("approval_status") or "")
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_ai_governance_rmf_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-ai-governance-rmf-audit.md"'},
        )
    return JSONResponse(rep)



PRIVACY_DATA_GOVERNANCE_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_privacy_data_systems (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL DEFAULT 1,
    contract_id INTEGER,
    system_code TEXT NOT NULL UNIQUE,
    system_name TEXT NOT NULL,
    business_unit TEXT,
    contract_ref TEXT,
    data_classification TEXT NOT NULL DEFAULT 'COMMERCIAL_PII',
    data_subject_count INTEGER NOT NULL DEFAULT 0,
    primary_region TEXT,
    residency_compliant INTEGER NOT NULL DEFAULT 1,
    cross_border_transfer INTEGER NOT NULL DEFAULT 0,
    transfer_mechanism TEXT NOT NULL DEFAULT 'US_SOVEREIGN_ONLY',
    pia_required INTEGER NOT NULL DEFAULT 0,
    pia_status TEXT NOT NULL DEFAULT 'not_required',
    pia_review_due TEXT,
    sorn_required INTEGER NOT NULL DEFAULT 0,
    sorn_id TEXT,
    sorn_status TEXT NOT NULL DEFAULT 'not_required',
    hipaa_baa_required INTEGER NOT NULL DEFAULT 0,
    hipaa_baa_signed INTEGER NOT NULL DEFAULT 0,
    gdpr_ropa_current INTEGER NOT NULL DEFAULT 1,
    dsar_avg_days REAL NOT NULL DEFAULT 0.0,
    dsar_sla_days INTEGER NOT NULL DEFAULT 45,
    retention_schedule_enforced INTEGER NOT NULL DEFAULT 1,
    auto_purge_enabled INTEGER NOT NULL DEFAULT 1,
    encryption_at_rest INTEGER NOT NULL DEFAULT 1,
    dpo_owner TEXT,
    notes TEXT,
    updated_ts TEXT
);
"""

PRIVACY_CLASSIFICATIONS = ("CUI_PII", "HIPAA_PHI", "GDPR_SPECIAL", "COMMERCIAL_PII", "FEDERAL_SORN")
PRIVACY_PIA_STATUSES = ("approved", "expired", "missing", "not_required")
PRIVACY_SORN_STATUSES = ("published", "pending", "missing", "not_required")
PRIVACY_RISK_GRADES = ("PASS", "WARN", "FAIL")
PRIVACY_APPROVED_TRANSFER_MECHANISMS = ("US_SOVEREIGN_ONLY", "EU_SCC_2021", "DPF_CERTIFIED", "UK_IDTA", "ADEQUACY_DECISION", "BCR_APPROVED")
PRIVACY_EU_REGIONS = ("EU", "EEA", "UK", "EU-WEST", "EU-CENTRAL", "EUROPE")
PRIVACY_DSAR_DEFAULT_SLA_DAYS = 45

PRIVACY_REFERENCES = [
    {"citation": "OMB Memorandum M-03-22", "title": "OMB Guidance for Implementing the Privacy Provisions of the E-Government Act of 2002", "relevance": "Privacy Impact Assessments are required before developing or procuring IT systems that collect, maintain or disseminate personally identifiable information, and are reviewed periodically"},
    {"citation": "Privacy Act of 1974 (5 U.S.C. 552a)", "title": "Privacy Act System of Records Notices", "relevance": "Federal systems of records retrieved by personal identifier must have a published System of Records Notice (SORN) before operation"},
    {"citation": "NIST Privacy Framework 1.0 / SP 800-53 PT-2, PT-3, PM-25", "title": "NIST Privacy Framework and Privacy Controls", "relevance": "Authority to process, purpose specification, data minimization, retention limits and privacy program governance"},
    {"citation": "HIPAA Privacy and Security Rules (45 CFR Parts 160 and 164)", "title": "Business Associate Agreements and PHI Safeguards", "relevance": "Business associates handling protected health information need a signed BAA and encryption safeguards for PHI at rest"},
    {"citation": "GDPR Article 30 and Article 46", "title": "Records of Processing Activities and Safeguards for Cross-Border Transfers", "relevance": "Maintain a current record of processing activities and transfer personal data outside the EEA only under an approved mechanism such as Standard Contractual Clauses"},
    {"citation": "CCPA / CPRA", "title": "California Consumer Privacy Act Data Subject Request Timelines", "relevance": "Verifiable consumer requests must be answered within 45 days"},
    {"citation": "NIST SP 800-53 SI-12 / MP-6", "title": "Information Management, Retention and Media Sanitization", "relevance": "Enforce retention schedules and automatically purge personal data that has passed its retention period"},
]

PRIVACY_REMEDIATION = {
    "pia_missing": ("Complete and obtain approval of the Privacy Impact Assessment before further collection or processing of personally identifiable information", "OMB Memorandum M-03-22"),
    "sorn_missing": ("Draft, clear and publish the System of Records Notice in the Federal Register before retrieving records by personal identifier", "Privacy Act of 1974 (5 U.S.C. 552a)"),
    "hipaa_baa_missing": ("Execute a HIPAA Business Associate Agreement with every party that creates, receives, maintains or transmits PHI, or suspend PHI processing", "HIPAA Privacy and Security Rules (45 CFR Parts 160 and 164)"),
    "cross_border_transfer_unapproved": ("Suspend the cross-border transfer or put an approved transfer mechanism in place (EU Standard Contractual Clauses 2021, Data Privacy Framework certification or an adequacy decision)", "GDPR Article 46"),
    "pia_expired": ("Re-review and renew the expired or overdue Privacy Impact Assessment and record the next review due date", "OMB Memorandum M-03-22"),
    "sorn_pending": ("Finish the pending System of Records Notice review and publish it; restrict retrieval by personal identifier until publication", "Privacy Act of 1974 (5 U.S.C. 552a)"),
    "data_residency_noncompliant": ("Relocate the data set to an approved sovereign region or document an approved residency exception with the data protection officer", "NIST Privacy Framework 1.0 / SP 800-53 PT-2, PT-3, PM-25"),
    "phi_encryption_at_rest_missing": ("Enable encryption at rest for the PHI data store and record the key management approach as a HIPAA Security Rule safeguard", "HIPAA Privacy and Security Rules (45 CFR Parts 160 and 164)"),
    "gdpr_ropa_not_current": ("Update the Article 30 record of processing activities with current purposes, categories, recipients, transfers and retention periods", "GDPR Article 30 and Article 46"),
    "dsar_sla_breach": ("Clear the data subject request backlog and add intake triage so average response time returns within the 45-day CCPA/CPRA SLA", "CCPA / CPRA"),
    "encryption_at_rest_missing": ("Enable encryption at rest for the personal data store", "NIST Privacy Framework 1.0 / SP 800-53 PT-2, PT-3, PM-25"),
    "retention_schedule_not_enforced": ("Adopt and enforce a records retention schedule that limits personal data to the minimum needed for the stated purpose", "NIST SP 800-53 SI-12 / MP-6"),
    "auto_purge_disabled": ("Enable automated purge or anonymization of personal data once its retention period ends", "NIST SP 800-53 SI-12 / MP-6"),
}

PRIVACY_ORDER = list(PRIVACY_REMEDIATION)
PRIVACY_WEIGHTS = {"CRITICAL": 25.0, "HIGH": 12.0, "MEDIUM": 5.0, "LOW": 2.0}


def ensure_privacy_data_governance_table() -> None:
    try:
        with conn() as c:
            c.executescript(PRIVACY_DATA_GOVERNANCE_SCHEMA)
    except Exception:
        pass


def _pd_flag(v, default: int = 0) -> bool:
    if v is None or v == "":
        return bool(default)
    return _ci_int(v, default) == 1


def _pd_grade(score: float, crit: int, high: int, med: int) -> str:
    if crit > 0 or score < 60.0:
        return "FAIL"
    if high > 0 or med > 0 or score < 85.0:
        return "WARN"
    return "PASS"


def _pd_risk_level(crit: int, high: int, med: int) -> str:
    if crit > 0:
        return "Critical \u2014 Privacy Compliance Gap"
    if high > 0 or med > 0:
        return "Elevated"
    return "Low"


def build_privacy_data_governance_audit(classification: str = "", status: str = "", residency_only=None, contract_id: int = 0) -> dict:
    """Audit enterprise and GovCon data systems for privacy and data governance: OMB M-03-22 PIAs, Privacy Act SORNs, NIST Privacy Framework, HIPAA BAAs and PHI safeguards, GDPR Art. 30 RoPA and Art. 46 transfers, CCPA/CPRA DSAR SLAs, data residency, retention and auto-purge."""
    ensure_privacy_data_governance_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    cls_filter = str(classification or "").strip().upper()
    if cls_filter not in PRIVACY_CLASSIFICATIONS:
        cls_filter = ""
    status_raw = str(status or "").strip()
    status_filter = ""
    if status_raw.upper() in PRIVACY_RISK_GRADES:
        status_filter = status_raw.upper()
    elif status_raw.lower() in PRIVACY_PIA_STATUSES or status_raw.lower() in PRIVACY_SORN_STATUSES:
        status_filter = status_raw.lower()
    residency_filter = _vt_bool_filter(residency_only) == 1
    cid_filter = max(0, _ci_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, org_id, contract_id, system_code, system_name, business_unit, contract_ref, data_classification, data_subject_count, "
        "primary_region, residency_compliant, cross_border_transfer, transfer_mechanism, pia_required, pia_status, pia_review_due, "
        "sorn_required, sorn_id, sorn_status, hipaa_baa_required, hipaa_baa_signed, gdpr_ropa_current, dsar_avg_days, dsar_sla_days, "
        "retention_schedule_enforced, auto_purge_enabled, encryption_at_rest, dpo_owner, notes, updated_ts "
        "FROM k_privacy_data_systems ORDER BY system_code, id"
    )
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if cls_filter:
        rows = [r for r in rows if str(r.get("data_classification") or "").strip().upper() == cls_filter]
    if residency_filter:
        rows = [r for r in rows if not _pd_flag(r.get("residency_compliant"), 1)]

    findings: list[dict] = []
    systems: list[dict] = []
    by_cls: dict[str, dict] = {}
    subjects_total = 0
    pia_gap_systems: set = set()
    sorn_gap_systems: set = set()
    baa_missing_systems: set = set()
    xb_unapproved_systems: set = set()
    dsar_breach_systems: set = set()
    retention_gap_systems: set = set()

    for r in rows:
        sid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid not in (None, "") else 0
        code = str(r.get("system_code") or "").strip()
        name = str(r.get("system_name") or "").strip() or code or f"Data system #{sid}"
        bu = str(r.get("business_unit") or "").strip()
        cref = str(r.get("contract_ref") or "").strip()
        cls = str(r.get("data_classification") or "").strip().upper()
        subjects = max(0, _ci_int(r.get("data_subject_count"), 0))
        region = str(r.get("primary_region") or "").strip().upper()
        residency_ok = _pd_flag(r.get("residency_compliant"), 1)
        xborder = _pd_flag(r.get("cross_border_transfer"), 0)
        mech = str(r.get("transfer_mechanism") or "").strip().upper()
        pia_req = _pd_flag(r.get("pia_required"), 0)
        pia_status = str(r.get("pia_status") or "not_required").strip().lower()
        pia_due_raw = str(r.get("pia_review_due") or "").strip()
        pia_due = _vt_date(pia_due_raw)
        pia_overdue = pia_due is not None and pia_due < today
        sorn_req = _pd_flag(r.get("sorn_required"), 0)
        sorn_id = str(r.get("sorn_id") or "").strip()
        sorn_status = str(r.get("sorn_status") or "not_required").strip().lower()
        baa_req = _pd_flag(r.get("hipaa_baa_required"), 0) or cls == "HIPAA_PHI"
        baa_signed = _pd_flag(r.get("hipaa_baa_signed"), 0)
        ropa_ok = _pd_flag(r.get("gdpr_ropa_current"), 1)
        dsar_avg = max(0.0, _safe_float(r.get("dsar_avg_days"), 0.0))
        dsar_sla = _ci_int(r.get("dsar_sla_days"), PRIVACY_DSAR_DEFAULT_SLA_DAYS)
        if dsar_sla <= 0:
            dsar_sla = PRIVACY_DSAR_DEFAULT_SLA_DAYS
        retention_ok = _pd_flag(r.get("retention_schedule_enforced"), 1)
        purge_ok = _pd_flag(r.get("auto_purge_enabled"), 1)
        enc_ok = _pd_flag(r.get("encryption_at_rest"), 1)
        dpo = str(r.get("dpo_owner") or "").strip()
        label = f"{code} {name}".strip()
        row_findings: list[dict] = []

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "system_id": sid, "system_code": code, "system_name": name,
                "business_unit": bu, "contract_ref": cref, "contract_id": cid or None, "data_classification": cls,
                "data_subject_count": subjects, "detail": detail, "clause": PRIVACY_REMEDIATION[fcode][1],
            }
            findings.append(f)
            row_findings.append(f)

        if pia_req and pia_status == "missing":
            add("CRITICAL", "pia_missing", f"{label}: Privacy Impact Assessment is required but missing")
            pia_gap_systems.add(sid)
        elif pia_req and (pia_status == "expired" or pia_overdue):
            why = "PIA status is expired" if pia_status == "expired" else f"PIA review was due {pia_due.isoformat()} (before {today.isoformat()})"
            add("HIGH", "pia_expired", f"{label}: {why}")
            pia_gap_systems.add(sid)

        if sorn_req and sorn_status == "missing":
            add("CRITICAL", "sorn_missing", f"{label}: system of records requires a SORN but none is published")
            sorn_gap_systems.add(sid)
        elif sorn_req and sorn_status == "pending":
            add("HIGH", "sorn_pending", f"{label}: required SORN{(' ' + sorn_id) if sorn_id else ''} is still pending publication")
            sorn_gap_systems.add(sid)

        if baa_req and not baa_signed:
            add("CRITICAL", "hipaa_baa_missing", f"{label}: HIPAA PHI is handled without a signed Business Associate Agreement")
            baa_missing_systems.add(sid)

        xb_bad = xborder and mech not in PRIVACY_APPROVED_TRANSFER_MECHANISMS
        if xb_bad:
            add("CRITICAL", "cross_border_transfer_unapproved",
                f"{label}: cross-border transfer uses no approved mechanism ({mech or 'NONE'})")
            xb_unapproved_systems.add(sid)

        if not residency_ok:
            add("HIGH", "data_residency_noncompliant", f"{label}: data residency in region {region or 'UNKNOWN'} is not compliant")

        if cls == "HIPAA_PHI" and not enc_ok:
            add("HIGH", "phi_encryption_at_rest_missing", f"{label}: PHI is stored without encryption at rest")
        elif not enc_ok:
            add("MEDIUM", "encryption_at_rest_missing", f"{label}: personal data is stored without encryption at rest")

        gdpr_scope = cls == "GDPR_SPECIAL" or region in PRIVACY_EU_REGIONS or region.startswith("EU")
        if gdpr_scope and not ropa_ok:
            add("HIGH", "gdpr_ropa_not_current", f"{label}: GDPR Article 30 record of processing activities is not current")

        if dsar_avg > dsar_sla:
            add("HIGH", "dsar_sla_breach", f"{label}: average DSAR response {dsar_avg:g} days exceeds the {dsar_sla}-day SLA")
            dsar_breach_systems.add(sid)

        if not retention_ok:
            add("MEDIUM", "retention_schedule_not_enforced", f"{label}: no records retention schedule is enforced for personal data")
            retention_gap_systems.add(sid)
        if not purge_ok:
            add("MEDIUM", "auto_purge_disabled", f"{label}: automated purge of expired personal data is disabled")
            retention_gap_systems.add(sid)

        crit = sum(1 for f in row_findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in row_findings if f["severity"] == "HIGH")
        med = sum(1 for f in row_findings if f["severity"] == "MEDIUM")
        low = sum(1 for f in row_findings if f["severity"] == "LOW")
        sys_score = round(max(0.0, 100.0 - sum(PRIVACY_WEIGHTS.get(f["severity"], 0.0) for f in row_findings)), 1)
        sys_grade = _pd_grade(sys_score, crit, high, med)
        subjects_total += subjects

        bc = by_cls.setdefault(cls or "UNKNOWN", {
            "data_classification": cls or "UNKNOWN", "systems": 0, "data_subjects": 0, "systems_with_findings": 0,
            "critical": 0, "high": 0, "medium": 0, "low": 0, "_score_sum": 0.0,
        })
        bc["systems"] += 1
        bc["data_subjects"] += subjects
        bc["systems_with_findings"] += 1 if row_findings else 0
        bc["critical"] += crit
        bc["high"] += high
        bc["medium"] += med
        bc["low"] += low
        bc["_score_sum"] += sys_score

        systems.append({
            "system_id": sid, "org_id": _ci_int(r.get("org_id"), 0), "contract_id": cid or None,
            "system_code": code, "system_name": name, "business_unit": bu, "contract_ref": cref,
            "data_classification": cls, "data_subject_count": subjects, "primary_region": region,
            "residency_compliant": 1 if residency_ok else 0, "cross_border_transfer": 1 if xborder else 0,
            "transfer_mechanism": mech, "pia_required": 1 if pia_req else 0, "pia_status": pia_status,
            "pia_review_due": pia_due_raw or None, "pia_review_overdue": pia_overdue,
            "sorn_required": 1 if sorn_req else 0, "sorn_id": sorn_id or None, "sorn_status": sorn_status,
            "hipaa_baa_required": 1 if baa_req else 0, "hipaa_baa_signed": 1 if baa_signed else 0,
            "gdpr_ropa_current": 1 if ropa_ok else 0, "dsar_avg_days": round(dsar_avg, 1), "dsar_sla_days": dsar_sla,
            "retention_schedule_enforced": 1 if retention_ok else 0, "auto_purge_enabled": 1 if purge_ok else 0,
            "encryption_at_rest": 1 if enc_ok else 0, "dpo_owner": dpo, "notes": str(r.get("notes") or ""),
            "updated_ts": str(r.get("updated_ts") or "") or None,
            "critical_findings": crit, "high_findings": high, "medium_findings": med,
            "compliance_score": sys_score, "risk_grade": sys_grade,
            "has_findings": bool(row_findings), "finding_codes": [f["code"] for f in row_findings],
        })

    if status_filter:
        if status_filter in PRIVACY_RISK_GRADES:
            keep = {x["system_id"] for x in systems if x["risk_grade"] == status_filter}
        else:
            keep = {x["system_id"] for x in systems if x["pia_status"] == status_filter or x["sorn_status"] == status_filter}
        systems = [x for x in systems if x["system_id"] in keep]
        findings = [f for f in findings if f["system_id"] in keep]
        subjects_total = sum(x["data_subject_count"] for x in systems)
        pia_gap_systems &= keep
        sorn_gap_systems &= keep
        baa_missing_systems &= keep
        xb_unapproved_systems &= keep
        dsar_breach_systems &= keep
        retention_gap_systems &= keep
        by_cls = {}
        for x in systems:
            bc = by_cls.setdefault(x["data_classification"] or "UNKNOWN", {
                "data_classification": x["data_classification"] or "UNKNOWN", "systems": 0, "data_subjects": 0, "systems_with_findings": 0,
                "critical": 0, "high": 0, "medium": 0, "low": 0, "_score_sum": 0.0,
            })
            bc["systems"] += 1
            bc["data_subjects"] += x["data_subject_count"]
            bc["systems_with_findings"] += 1 if x["has_findings"] else 0
            bc["critical"] += x["critical_findings"]
            bc["high"] += x["high_findings"]
            bc["medium"] += x["medium_findings"]
            bc["_score_sum"] += x["compliance_score"]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["system_code"], f["system_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    low = sum(1 for f in findings if f["severity"] == "LOW")
    portfolio = round(sum(x["compliance_score"] for x in systems) / len(systems), 1) if systems else 100.0
    grade = _pd_grade(portfolio, crit, high, med)
    grades = {g: sum(1 for x in systems if x["risk_grade"] == g) for g in PRIVACY_RISK_GRADES}

    remediation = []
    for fcode in PRIVACY_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = PRIVACY_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "systems": sorted({h["system_code"] or h["system_name"] for h in hits}),
                "affected_data_subjects": sum(h["data_subject_count"] for h in hits),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    cls_rank = {t: i for i, t in enumerate(PRIVACY_CLASSIFICATIONS)}
    by_classification = []
    for g in sorted(by_cls.values(), key=lambda g: (cls_rank.get(g["data_classification"], 9), g["data_classification"])):
        g["score"] = round(g.pop("_score_sum") / g["systems"], 1) if g["systems"] else 100.0
        g["risk_grade"] = _pd_grade(g["score"], g["critical"], g["high"], g["medium"])
        by_classification.append(g)

    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "contract_id_filter": cid_filter or None,
        "classification_filter": cls_filter or None,
        "status_filter": status_filter or None,
        "residency_only_filter": residency_filter,
        "summary": {
            "total_systems": len(systems),
            "total_data_subjects": subjects_total,
            "pia_gaps": len(pia_gap_systems),
            "sorn_gaps": len(sorn_gap_systems),
            "missing_hipaa_baas": len(baa_missing_systems),
            "unapproved_cross_border_transfers": len(xb_unapproved_systems),
            "dsar_sla_breaches": len(dsar_breach_systems),
            "retention_purge_gaps": len(retention_gap_systems),
            "systems_passing": grades["PASS"],
            "systems_warning": grades["WARN"],
            "systems_failing": grades["FAIL"],
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
            "low_findings": low,
            "overall_portfolio_score": portfolio,
            "score": portfolio,
            "risk_grade": grade,
            "risk_level": _pd_risk_level(crit, high, med),
        },
        "by_classification": by_classification,
        "systems": systems,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": PRIVACY_REFERENCES,
    }


def _pd_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def render_privacy_data_governance_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive Privacy, Data Governance & Cross-Border Residency Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        f"**Risk grade {s['risk_grade']} ({s['overall_portfolio_score']}/100) \u2014 Risk level: {s['risk_level']}**",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Total data systems | {s['total_systems']} |",
        f"| Total data subjects | {s['total_data_subjects']:,} |",
        f"| Systems with PIA gaps | {s['pia_gaps']} |",
        f"| Systems with SORN gaps | {s['sorn_gaps']} |",
        f"| Missing HIPAA BAAs | {s['missing_hipaa_baas']} |",
        f"| Unapproved cross-border transfers | {s['unapproved_cross_border_transfers']} |",
        f"| DSAR SLA breaches | {s['dsar_sla_breaches']} |",
        f"| Retention / auto-purge gaps | {s['retention_purge_gaps']} |",
        f"| Systems PASS / WARN / FAIL | {s['systems_passing']} / {s['systems_warning']} / {s['systems_failing']} |",
        f"| Critical / High / Medium findings | {s['critical_findings']} / {s['high_findings']} / {s['medium_findings']} |",
        f"| Overall portfolio score | {s['overall_portfolio_score']} ({s['risk_grade']}) |",
        "",
        "## By Data Classification",
        "",
        "| Classification | Systems | Data Subjects | With Findings | Critical | High | Medium | Score | Grade |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for g in rep["by_classification"]:
        lines.append(
            f"| {g['data_classification']} | {g['systems']} | {g['data_subjects']:,} | {g['systems_with_findings']} | "
            f"{g['critical']} | {g['high']} | {g['medium']} | {g['score']} | {g['risk_grade']} |"
        )
    if not rep["by_classification"]:
        lines.append("| \u2014 | 0 | 0 | 0 | 0 | 0 | 0 | 100.0 | PASS |")
    lines.extend([
        "",
        "## Data Systems",
        "",
        "| System | Name | Business Unit | Classification | Subjects | Region | Residency OK | Cross-Border | Mechanism | PIA | PIA Due | SORN | BAA Req/Signed | RoPA | DSAR Avg/SLA | Retention | Purge | Encrypted | Score | Grade |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ])
    for x in rep["systems"]:
        lines.append(
            f"| {_pd_md(x['system_code'])} | {_pd_md(x['system_name'])} | {_pd_md(x['business_unit'])} | {x['data_classification']} | {x['data_subject_count']:,} | "
            f"{x['primary_region'] or '\u2014'} | {x['residency_compliant']} | {x['cross_border_transfer']} | {x['transfer_mechanism'] or '\u2014'} | "
            f"{x['pia_status']} | {x['pia_review_due'] or '\u2014'} | {x['sorn_status']} | {x['hipaa_baa_required']}/{x['hipaa_baa_signed']} | "
            f"{x['gdpr_ropa_current']} | {x['dsar_avg_days']:g}/{x['dsar_sla_days']} | {x['retention_schedule_enforced']} | {x['auto_purge_enabled']} | "
            f"{x['encryption_at_rest']} | {x['compliance_score']} | {x['risk_grade']} |"
        )
    if not rep["systems"]:
        lines.append("| \u2014 | No data systems recorded | | | 0 | | | | | | | | | | | | | | 100.0 | PASS |")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.extend(["| Severity | Code | System | Classification | Detail | Reference |", "| --- | --- | --- | --- | --- | --- |"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_pd_md(f['system_code'])} | {f['data_classification']} | {_pd_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Data systems meet the audited PIA, SORN, HIPAA BAA, GDPR transfer and RoPA, CCPA/CPRA DSAR, residency, retention and auto-purge checks.")
    lines.extend(["", "## Remediation Checklist", ""])
    if rep["remediation_plan"]:
        for x in rep["remediation_plan"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References", ""])
    for x in rep["references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/privacy-data-governance-audit")
def api_contracts_privacy_data_governance_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_privacy_data_governance_audit(
        classification=p.get("classification") or "", status=p.get("status") or "",
        residency_only=p.get("residency_only"), contract_id=cid,
    )
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_privacy_data_governance_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-privacy-data-governance-audit.md"'},
        )
    return JSONResponse(rep)

BCP_COOP_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_bcp_coop_plans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL DEFAULT 1,
    contract_id INTEGER,
    plan_code TEXT NOT NULL UNIQUE,
    plan_name TEXT NOT NULL,
    business_unit TEXT,
    contract_ref TEXT,
    framework_tier TEXT NOT NULL DEFAULT 'ENTERPRISE_STD',
    mef_tier TEXT NOT NULL DEFAULT 'TIER_3_SUPPORT',
    bia_current INTEGER NOT NULL DEFAULT 1,
    bia_review_due TEXT,
    target_rto_hours REAL NOT NULL DEFAULT 0.0,
    tested_rto_hours REAL NOT NULL DEFAULT 0.0,
    target_rpo_hours REAL NOT NULL DEFAULT 0.0,
    tested_rpo_hours REAL NOT NULL DEFAULT 0.0,
    last_exercise_date TEXT,
    exercise_type TEXT NOT NULL DEFAULT 'none',
    exercise_passed INTEGER NOT NULL DEFAULT 0,
    alternate_site_ready INTEGER NOT NULL DEFAULT 0,
    succession_order_defined INTEGER NOT NULL DEFAULT 0,
    comms_tree_tested INTEGER NOT NULL DEFAULT 0,
    vendor_sla_aligned INTEGER NOT NULL DEFAULT 0,
    crisis_owner TEXT,
    notes TEXT,
    updated_ts TEXT
);
"""

BCP_FRAMEWORK_TIERS = ("FEMA_COOP_MEF", "ISO_22301", "DORA_CRITICAL", "NIST_800_34_HIGH", "ENTERPRISE_STD")


BCP_MEF_TIERS = ("TIER_1_MEF", "TIER_2_CRITICAL", "TIER_3_SUPPORT")


BCP_EXERCISE_TYPES = ("full_failover", "tabletop", "walkthrough", "none")


BCP_RISK_GRADES = ("PASS", "WARN", "FAIL")


BCP_EXERCISE_MAX_AGE_DAYS = 365


BCP_REFERENCES = [
    {"citation": "ISO 22301:2019", "title": "Security and resilience \u2014 Business continuity management systems \u2014 Requirements", "relevance": "Business impact analysis, continuity strategies, alternate sites, exercises and continual improvement of continuity plans"},
    {"citation": "NIST SP 800-34 Rev. 1", "title": "Contingency Planning Guide for Federal Information Systems", "relevance": "Business impact analysis, resumption priorities, RTO and RPO targets, alternate processing sites and annual contingency plan testing"},
    {"citation": "FEMA Federal Continuity Directive 1 (FCD-1)", "title": "Federal Executive Branch National Continuity Program and Requirements", "relevance": "Continuity of Operations (COOP) plans, Mission-Essential Functions (MEF), orders of succession, alternate sites and annual exercises"},
    {"citation": "FEMA Federal Continuity Directive 2 (FCD-2)", "title": "Federal Executive Branch Mission Essential Functions and Candidate Primary Mission Essential Functions", "relevance": "Identification and tiering of mission-essential functions that must continue or resume within 12 hours"},
    {"citation": "DORA (Regulation (EU) 2022/2554) Articles 11-12", "title": "Digital Operational Resilience Act ICT business continuity and response and resumption plans", "relevance": "ICT business continuity policy, response and resumption plans, RTO and RPO objectives, testing of continuity plans and alignment of third-party provider arrangements"},
]


BCP_REMEDIATION = {
    "tier1_mef_rto_breach": ("Re-engineer the Tier-1 MEF failover path, pre-stage alternate-site capacity and re-test until the tested RTO meets the MEF resumption target", "FEMA Federal Continuity Directive 1 (FCD-1)"),
    "tier1_mef_exercise_missing_or_failed": ("Schedule and pass a full failover exercise for the Tier-1 MEF plan and record corrective actions for every failed objective", "FEMA Federal Continuity Directive 1 (FCD-1)"),
    "tier1_mef_alternate_site_not_ready": ("Stand up and validate a ready alternate site for the Tier-1 MEF, including staffing, connectivity and data synchronization", "FEMA Federal Continuity Directive 2 (FCD-2)"),
    "rto_breach": ("Tune failover automation and runbook steps so the tested RTO returns within the target RTO", "NIST SP 800-34 Rev. 1"),
    "rpo_breach": ("Increase replication or backup frequency so the tested RPO returns within the target RPO", "NIST SP 800-34 Rev. 1"),
    "exercise_overdue": ("Run a continuity exercise (full failover, tabletop or walkthrough) and record the date; exercises are required at least annually", "ISO 22301:2019"),
    "bia_missing_or_overdue": ("Complete or refresh the business impact analysis and set the next BIA review due date", "NIST SP 800-34 Rev. 1"),
    "succession_order_missing": ("Define and approve the order of succession and delegations of authority for the mission-essential or critical function", "FEMA Federal Continuity Directive 1 (FCD-1)"),
    "vendor_sla_unaligned": ("Renegotiate vendor and third-party SLAs so provider resumption commitments meet the plan RTO and RPO", "DORA (Regulation (EU) 2022/2554) Articles 11-12"),
    "comms_tree_untested": ("Test the crisis communications tree and notification cascade and record the result", "ISO 22301:2019"),
    "alternate_site_not_ready_non_tier1": ("Prepare and validate the alternate site or alternate processing arrangement for the plan", "NIST SP 800-34 Rev. 1"),
    "tier1_mef_tabletop_only": ("Supplement the tabletop or walkthrough with a full failover exercise for the Tier-1 MEF plan", "FEMA Federal Continuity Directive 1 (FCD-1)"),
}


BCP_ORDER = list(BCP_REMEDIATION)


BCP_WEIGHTS = {"CRITICAL": 25.0, "HIGH": 12.0, "MEDIUM": 5.0, "LOW": 2.0}


def ensure_bcp_coop_table() -> None:
    try:
        with conn() as c:
            c.executescript(BCP_COOP_SCHEMA)
    except Exception:
        pass


def _bcp_flag(v, default: int = 0) -> bool:
    if v is None or v == "":
        return bool(default)
    return _ci_int(v, default) == 1


def _bcp_grade(score: float, crit: int, high: int, med: int) -> str:
    if crit > 0 or score < 60.0:
        return "FAIL"
    if high > 0 or med > 0 or score < 85.0:
        return "WARN"
    return "PASS"


def _bcp_risk_level(crit: int, high: int, med: int) -> str:
    if crit > 0:
        return "Critical \u2014 Mission-Essential Continuity Gap"
    if high > 0 or med > 0:
        return "Elevated"
    return "Low"


def build_bcp_coop_resilience_audit(framework_tier: str = "", mef_tier: str = "", status: str = "", sla_breach_only=None, contract_id: int = 0) -> dict:
    """Audit enterprise and GovCon continuity plans for business continuity, COOP, tabletop and failover exercises and mission-essential function resilience: ISO 22301, NIST SP 800-34 contingency planning, FEMA FCD-1 Federal COOP / MEF and DORA operational resilience."""
    ensure_bcp_coop_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    fw_filter = str(framework_tier or "").strip().upper().replace("-", "_").replace(" ", "_")
    if fw_filter not in BCP_FRAMEWORK_TIERS:
        fw_filter = ""
    mef_filter = str(mef_tier or "").strip().upper().replace("-", "_").replace(" ", "_")
    if mef_filter not in BCP_MEF_TIERS:
        mef_filter = ""
    status_filter = str(status or "").strip().upper()
    if status_filter not in BCP_RISK_GRADES:
        status_filter = ""
    sla_filter = _vt_bool_filter(sla_breach_only) == 1
    cid_filter = max(0, _ci_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, org_id, contract_id, plan_code, plan_name, business_unit, contract_ref, framework_tier, mef_tier, bia_current, "
        "bia_review_due, target_rto_hours, tested_rto_hours, target_rpo_hours, tested_rpo_hours, last_exercise_date, exercise_type, "
        "exercise_passed, alternate_site_ready, succession_order_defined, comms_tree_tested, vendor_sla_aligned, crisis_owner, notes, updated_ts "
        "FROM k_bcp_coop_plans ORDER BY plan_code, id"
    )
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if fw_filter:
        rows = [r for r in rows if str(r.get("framework_tier") or "").strip().upper() == fw_filter]
    if mef_filter:
        rows = [r for r in rows if str(r.get("mef_tier") or "").strip().upper() == mef_filter]

    findings: list[dict] = []
    plans: list[dict] = []

    for r in rows:
        pid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid is not None else 0
        code = str(r.get("plan_code") or "").strip()
        name = str(r.get("plan_name") or "").strip() or code or f"Plan #{pid}"
        bu = str(r.get("business_unit") or "").strip()
        cref = str(r.get("contract_ref") or "").strip()
        fw = str(r.get("framework_tier") or "").strip().upper()
        mef = str(r.get("mef_tier") or "").strip().upper()
        tier1 = mef == "TIER_1_MEF"
        mef_or_critical = mef in ("TIER_1_MEF", "TIER_2_CRITICAL")
        bia_ok = _bcp_flag(r.get("bia_current"), 1)
        bia_due_raw = str(r.get("bia_review_due") or "").strip()
        bia_due = _vt_date(bia_due_raw)
        bia_overdue = bia_due is not None and bia_due < today
        t_rto = max(0.0, _safe_float(r.get("target_rto_hours"), 0.0))
        x_rto = max(0.0, _safe_float(r.get("tested_rto_hours"), 0.0))
        t_rpo = max(0.0, _safe_float(r.get("target_rpo_hours"), 0.0))
        x_rpo = max(0.0, _safe_float(r.get("tested_rpo_hours"), 0.0))
        rto_breach = x_rto > t_rto
        rpo_breach = x_rpo > t_rpo
        ex_raw = str(r.get("last_exercise_date") or "").strip()
        ex_date = _vt_date(ex_raw)
        ex_age = (today - ex_date).days if ex_date is not None else None
        ex_type = str(r.get("exercise_type") or "none").strip().lower()
        ex_passed = _bcp_flag(r.get("exercise_passed"), 0)
        alt_ok = _bcp_flag(r.get("alternate_site_ready"), 0)
        succ_ok = _bcp_flag(r.get("succession_order_defined"), 0)
        comms_ok = _bcp_flag(r.get("comms_tree_tested"), 0)
        vendor_ok = _bcp_flag(r.get("vendor_sla_aligned"), 0)
        label = f"{code} {name}".strip()
        row_findings: list[dict] = []

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "plan_id": pid, "plan_code": code, "plan_name": name,
                "business_unit": bu, "contract_ref": cref, "contract_id": cid or None, "framework_tier": fw, "mef_tier": mef,
                "detail": detail, "clause": BCP_REMEDIATION[fcode][1],
            }
            findings.append(f)
            row_findings.append(f)

        if tier1 and rto_breach:
            add("CRITICAL", "tier1_mef_rto_breach",
                f"{label}: Tier-1 MEF tested RTO {x_rto:g} h exceeds the target RTO {t_rto:g} h")
        tier1_ex_gap = tier1 and (ex_type == "none" or not ex_passed)
        if tier1_ex_gap:
            why = "no continuity exercise has been run" if ex_type == "none" else f"the latest {ex_type} exercise did not pass"
            add("CRITICAL", "tier1_mef_exercise_missing_or_failed", f"{label}: Tier-1 MEF plan \u2014 {why}")
        if tier1 and not alt_ok:
            add("CRITICAL", "tier1_mef_alternate_site_not_ready", f"{label}: Tier-1 MEF alternate site is not ready")

        if rto_breach and not tier1:
            add("HIGH", "rto_breach", f"{label}: tested RTO {x_rto:g} h exceeds the target RTO {t_rto:g} h")
        if rpo_breach:
            add("HIGH", "rpo_breach", f"{label}: tested RPO {x_rpo:g} h exceeds the target RPO {t_rpo:g} h")
        ex_stale = ex_age is None or ex_age > BCP_EXERCISE_MAX_AGE_DAYS
        if ex_stale and not (tier1_ex_gap and ex_type == "none"):
            why = "no exercise date is recorded" if ex_age is None else f"last exercise {ex_raw} is {ex_age} days old (limit 365)"
            add("HIGH", "exercise_overdue", f"{label}: continuity exercise overdue \u2014 {why}")
        ex_failed = ex_type == "none" or not ex_passed
        if not bia_ok or bia_overdue:
            why = "business impact analysis is not current" if not bia_ok else f"BIA review was due {bia_due.isoformat()} (before {today.isoformat()})"
            add("HIGH", "bia_missing_or_overdue", f"{label}: {why}")
        if mef_or_critical and not succ_ok:
            add("HIGH", "succession_order_missing", f"{label}: order of succession is not defined for a {mef} plan")
        if not vendor_ok:
            add("HIGH", "vendor_sla_unaligned", f"{label}: vendor / third-party SLAs are not aligned with the plan RTO and RPO")

        if not comms_ok:
            add("MEDIUM", "comms_tree_untested", f"{label}: crisis communications tree has not been tested")
        if not tier1 and not alt_ok:
            add("MEDIUM", "alternate_site_not_ready_non_tier1", f"{label}: alternate site is not ready")
        if tier1 and ex_type in ("tabletop", "walkthrough"):
            add("MEDIUM", "tier1_mef_tabletop_only", f"{label}: Tier-1 MEF plan has only a {ex_type} exercise, no full failover")

        crit = sum(1 for f in row_findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in row_findings if f["severity"] == "HIGH")
        med = sum(1 for f in row_findings if f["severity"] == "MEDIUM")
        low = sum(1 for f in row_findings if f["severity"] == "LOW")
        plan_score = round(max(0.0, 100.0 - sum(BCP_WEIGHTS.get(f["severity"], 0.0) for f in row_findings)), 1)
        plan_grade = _bcp_grade(plan_score, crit, high, med)

        plans.append({
            "plan_id": pid, "org_id": _ci_int(r.get("org_id"), 0), "contract_id": cid or None,
            "plan_code": code, "plan_name": name, "business_unit": bu, "contract_ref": cref,
            "framework_tier": fw, "mef_tier": mef,
            "bia_current": 1 if bia_ok else 0, "bia_review_due": bia_due_raw or None, "bia_review_overdue": bia_overdue,
            "target_rto_hours": round(t_rto, 2), "tested_rto_hours": round(x_rto, 2), "rto_breach": rto_breach,
            "target_rpo_hours": round(t_rpo, 2), "tested_rpo_hours": round(x_rpo, 2), "rpo_breach": rpo_breach,
            "sla_breach": rto_breach or rpo_breach,
            "last_exercise_date": ex_raw or None, "exercise_age_days": ex_age,
            "exercise_overdue": ex_stale, "exercise_type": ex_type, "exercise_passed": 1 if ex_passed else 0,
            "exercise_failed_or_missing": ex_failed,
            "alternate_site_ready": 1 if alt_ok else 0, "succession_order_defined": 1 if succ_ok else 0,
            "comms_tree_tested": 1 if comms_ok else 0, "vendor_sla_aligned": 1 if vendor_ok else 0,
            "crisis_owner": str(r.get("crisis_owner") or "").strip(), "notes": str(r.get("notes") or ""),
            "updated_ts": str(r.get("updated_ts") or "") or None,
            "critical_findings": crit, "high_findings": high, "medium_findings": med,
            "compliance_score": plan_score, "risk_grade": plan_grade,
            "has_findings": bool(row_findings), "finding_codes": [f["code"] for f in row_findings],
        })

    if sla_filter:
        plans = [x for x in plans if x["sla_breach"]]
    if status_filter:
        plans = [x for x in plans if x["risk_grade"] == status_filter]
    keep = {x["plan_id"] for x in plans}
    findings = [f for f in findings if f["plan_id"] in keep]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["plan_code"], f["plan_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    low = sum(1 for f in findings if f["severity"] == "LOW")
    portfolio = round(sum(x["compliance_score"] for x in plans) / len(plans), 1) if plans else 100.0
    grade = _bcp_grade(portfolio, crit, high, med)
    grades = {g: sum(1 for x in plans if x["risk_grade"] == g) for g in BCP_RISK_GRADES}

    remediation = []
    for fcode in BCP_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = BCP_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "plans": sorted({h["plan_code"] or h["plan_name"] for h in hits}),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    by_fw: dict[str, dict] = {}
    by_mef: dict[str, dict] = {}
    for x in plans:
        for groups, key, val in ((by_fw, "framework_tier", x["framework_tier"] or "UNKNOWN"), (by_mef, "mef_tier", x["mef_tier"] or "UNKNOWN")):
            g = groups.setdefault(val, {key: val, "plans": 0, "plans_with_findings": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "_score_sum": 0.0})
            g["plans"] += 1
            g["plans_with_findings"] += 1 if x["has_findings"] else 0
            g["critical"] += x["critical_findings"]
            g["high"] += x["high_findings"]
            g["medium"] += x["medium_findings"]
            g["_score_sum"] += x["compliance_score"]

    def finish(groups, rank_list, key):
        rank = {t: i for i, t in enumerate(rank_list)}
        out = []
        for g in sorted(groups.values(), key=lambda g: (rank.get(g[key], 9), g[key])):
            g["score"] = round(g.pop("_score_sum") / g["plans"], 1) if g["plans"] else 100.0
            g["risk_grade"] = _bcp_grade(g["score"], g["critical"], g["high"], g["medium"])
            out.append(g)
        return out

    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "contract_id_filter": cid_filter or None,
        "framework_tier_filter": fw_filter or None,
        "mef_tier_filter": mef_filter or None,
        "status_filter": status_filter or None,
        "sla_breach_only_filter": sla_filter,
        "summary": {
            "total_plans": len(plans),
            "tier1_mef_plans": sum(1 for x in plans if x["mef_tier"] == "TIER_1_MEF"),
            "rto_breaches": sum(1 for x in plans if x["rto_breach"]),
            "rpo_breaches": sum(1 for x in plans if x["rpo_breach"]),
            "overdue_or_failed_exercises": sum(1 for x in plans if x["exercise_overdue"] or x["exercise_failed_or_missing"]),
            "bia_gaps": sum(1 for x in plans if not x["bia_current"] or x["bia_review_overdue"]),
            "alternate_site_gaps": sum(1 for x in plans if not x["alternate_site_ready"]),
            "vendor_sla_gaps": sum(1 for x in plans if not x["vendor_sla_aligned"]),
            "plans_passing": grades["PASS"],
            "plans_warning": grades["WARN"],
            "plans_failing": grades["FAIL"],
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
            "low_findings": low,
            "overall_portfolio_resilience_score": portfolio,
            "score": portfolio,
            "risk_grade": grade,
            "risk_level": _bcp_risk_level(crit, high, med),
        },
        "by_framework_tier": finish(by_fw, BCP_FRAMEWORK_TIERS, "framework_tier"),
        "by_mef_tier": finish(by_mef, BCP_MEF_TIERS, "mef_tier"),
        "plans": plans,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": BCP_REFERENCES,
    }


def _bcp_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def render_bcp_coop_resilience_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive Business Continuity, COOP, Exercise & Mission-Essential Function Resilience Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        f"**Risk grade {s['risk_grade']} ({s['overall_portfolio_resilience_score']}/100) \u2014 Risk level: {s['risk_level']}**",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Total continuity plans | {s['total_plans']} |",
        f"| Tier-1 MEF plans | {s['tier1_mef_plans']} |",
        f"| RTO breaches | {s['rto_breaches']} |",
        f"| RPO breaches | {s['rpo_breaches']} |",
        f"| Overdue or failed exercises | {s['overdue_or_failed_exercises']} |",
        f"| BIA gaps | {s['bia_gaps']} |",
        f"| Alternate-site gaps | {s['alternate_site_gaps']} |",
        f"| Vendor SLA gaps | {s['vendor_sla_gaps']} |",
        f"| Plans PASS / WARN / FAIL | {s['plans_passing']} / {s['plans_warning']} / {s['plans_failing']} |",
        f"| Critical / High / Medium findings | {s['critical_findings']} / {s['high_findings']} / {s['medium_findings']} |",
        f"| Overall portfolio resilience score | {s['overall_portfolio_resilience_score']} ({s['risk_grade']}) |",
        "",
        "## By Framework Tier",
        "",
        "| Framework | Plans | With Findings | Critical | High | Medium | Score | Grade |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for g in rep["by_framework_tier"]:
        lines.append(f"| {g['framework_tier']} | {g['plans']} | {g['plans_with_findings']} | {g['critical']} | {g['high']} | {g['medium']} | {g['score']} | {g['risk_grade']} |")
    if not rep["by_framework_tier"]:
        lines.append("| \u2014 | 0 | 0 | 0 | 0 | 0 | 100.0 | PASS |")
    lines.extend(["", "## By MEF Tier", "",
                  "| MEF Tier | Plans | With Findings | Critical | High | Medium | Score | Grade |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- |"])
    for g in rep["by_mef_tier"]:
        lines.append(f"| {g['mef_tier']} | {g['plans']} | {g['plans_with_findings']} | {g['critical']} | {g['high']} | {g['medium']} | {g['score']} | {g['risk_grade']} |")
    if not rep["by_mef_tier"]:
        lines.append("| \u2014 | 0 | 0 | 0 | 0 | 0 | 100.0 | PASS |")
    lines.extend([
        "",
        "## Continuity Plans",
        "",
        "| Plan | Name | Business Unit | Framework | MEF Tier | BIA Current | BIA Due | RTO Target/Tested | RPO Target/Tested | Last Exercise | Exercise Type | Passed | Alt Site | Succession | Comms Tree | Vendor SLA | Score | Grade |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ])
    for x in rep["plans"]:
        lines.append(
            f"| {_bcp_md(x['plan_code'])} | {_bcp_md(x['plan_name'])} | {_bcp_md(x['business_unit'])} | {x['framework_tier']} | {x['mef_tier']} | "
            f"{x['bia_current']} | {x['bia_review_due'] or '\u2014'} | {x['target_rto_hours']:g}/{x['tested_rto_hours']:g} | "
            f"{x['target_rpo_hours']:g}/{x['tested_rpo_hours']:g} | {x['last_exercise_date'] or '\u2014'} | {x['exercise_type']} | {x['exercise_passed']} | "
            f"{x['alternate_site_ready']} | {x['succession_order_defined']} | {x['comms_tree_tested']} | {x['vendor_sla_aligned']} | "
            f"{x['compliance_score']} | {x['risk_grade']} |"
        )
    if not rep["plans"]:
        lines.append("| \u2014 | No continuity plans recorded | | | | | | | | | | | | | | | 100.0 | PASS |")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.extend(["| Severity | Code | Plan | MEF Tier | Detail | Reference |", "| --- | --- | --- | --- | --- | --- |"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_bcp_md(f['plan_code'])} | {f['mef_tier']} | {_bcp_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Continuity plans meet the audited BIA, RTO, RPO, exercise, alternate-site, succession, communications tree and vendor SLA checks.")
    lines.extend(["", "## Remediation Checklist", ""])
    if rep["remediation_plan"]:
        for x in rep["remediation_plan"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References", ""])
    for x in rep["references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/bcp-coop-resilience-audit")
def api_contracts_bcp_coop_resilience_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_bcp_coop_resilience_audit(
        framework_tier=p.get("framework_tier") or "", mef_tier=p.get("mef_tier") or "",
        status=p.get("status") or "", sla_breach_only=p.get("sla_breach_only"), contract_id=cid,
    )
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_bcp_coop_resilience_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-bcp-coop-resilience-audit.md"'},
        )
    return JSONResponse(rep)



MA_NOVATION_LEGAL_HOLD_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_ma_novation_legal_holds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL DEFAULT 1,
    contract_id INTEGER,
    matter_code TEXT NOT NULL UNIQUE,
    matter_name TEXT NOT NULL,
    matter_type TEXT NOT NULL DEFAULT 'FAR_42_1204_NOVATION',
    business_unit TEXT,
    contract_ref TEXT,
    counterparty_role TEXT NOT NULL DEFAULT 'INTERNAL',
    novation_pkg_complete INTEGER NOT NULL DEFAULT 0,
    co_consent_status TEXT NOT NULL DEFAULT 'not_applicable',
    oci_firewall_verified INTEGER NOT NULL DEFAULT 0,
    legal_hold_issued INTEGER NOT NULL DEFAULT 0,
    custodians_total INTEGER NOT NULL DEFAULT 0,
    custodians_acked INTEGER NOT NULL DEFAULT 0,
    auto_delete_suspended INTEGER NOT NULL DEFAULT 0,
    preservation_due_date TEXT,
    collection_sla_days INTEGER NOT NULL DEFAULT 15,
    actual_collection_days INTEGER,
    spoliation_risk_flag INTEGER NOT NULL DEFAULT 0,
    counsel_owner TEXT,
    notes TEXT,
    updated_ts TEXT
);
"""

MA_MATTER_TYPES = ("FAR_42_1204_NOVATION", "CHANGE_OF_NAME", "DIVESTITURE_CARVEOUT", "FRCP_37E_LEGAL_HOLD", "REGULATORY_SUBPOENA")


MA_COUNTERPARTY_ROLES = ("TRANSFEROR", "TRANSFEREE", "LITIGANT", "REGULATOR", "INTERNAL")


MA_CO_CONSENT_STATUSES = ("approved", "submitted", "missing", "not_applicable")


MA_NOVATION_TYPES = ("FAR_42_1204_NOVATION", "CHANGE_OF_NAME")


MA_MA_DIVESTITURE_TYPES = ("FAR_42_1204_NOVATION", "CHANGE_OF_NAME", "DIVESTITURE_CARVEOUT")


MA_RISK_GRADES = ("PASS", "WARN", "FAIL")


MA_WEIGHTS = {"CRITICAL": 25.0, "HIGH": 12.0, "MEDIUM": 5.0, "LOW": 2.0}


MA_REFERENCES = [
    {"citation": "FAR 42.1204", "title": "Applicability of novation agreements and change-of-name agreements", "relevance": "Novation and change-of-name agreement packages, transferor and transferee documents, and Contracting Officer consent before the Government recognizes a successor in interest"},
    {"citation": "FAR Subpart 42.12", "title": "Novation and Change-of-Name Agreements", "relevance": "Submission, evaluation and execution of novation and change-of-name agreements when contracts are transferred or the contractor is renamed"},
    {"citation": "FAR Subpart 9.5", "title": "Organizational and Consultant Conflicts of Interest", "relevance": "OCI firewall and mitigation transition when an acquisition, merger or divestiture changes the competitive position of the contractor"},
    {"citation": "FRCP Rule 37(e)", "title": "Failure to Preserve Electronically Stored Information", "relevance": "Duty to preserve ESI when litigation is reasonably anticipated, suspension of routine auto-deletion, and sanctions for spoliation"},
    {"citation": "Sedona Conference Commentary on Legal Holds", "title": "The Sedona Conference Commentary on Legal Holds, Second Edition: The Trigger & The Process", "relevance": "Timely legal hold issuance, custodian identification and acknowledgement, preservation notices and documented hold release"},
]


MA_REMEDIATION = {
    "spoliation_risk": ("Escalate to counsel immediately, image and quarantine the affected ESI sources, suspend routine deletion and document the preservation steps taken", "FRCP Rule 37(e)"),
    "legal_hold_auto_delete_active": ("Suspend auto-delete, retention purge and mailbox expiry jobs for every custodian and system under the active legal hold and record the suspension evidence", "FRCP Rule 37(e)"),
    "novation_co_consent_missing": ("Prepare and submit the FAR 42.1204 novation package to the Contracting Officer and obtain written consent before recognizing the successor", "FAR 42.1204"),
    "oci_firewall_not_verified": ("Verify and document the OCI firewall and mitigation plan for the acquisition, merger or divestiture transition", "FAR Subpart 9.5"),
    "novation_package_incomplete": ("Complete the novation or change-of-name agreement package, including transferor and transferee documents, and submit it to the Contracting Officer", "FAR 42.1204"),
    "custodian_ack_incomplete": ("Re-issue the legal hold notice and follow up until every identified custodian has acknowledged the preservation duty", "Sedona Conference Commentary on Legal Holds"),
    "collection_sla_breach": ("Prioritize the outstanding litigation collection, assign additional reviewers and bring collection within the collection SLA", "FRCP Rule 37(e)"),
    "preservation_overdue_incomplete": ("Complete the overdue preservation and collection steps before the matter proceeds and record the completion date", "Sedona Conference Commentary on Legal Holds"),
    "co_consent_pending": ("Track the submitted novation or change-of-name request with the Contracting Officer until written approval is recorded", "FAR 42.1204"),
    "counsel_owner_missing": ("Assign a named counsel owner accountable for the matter, its legal hold and its novation or litigation timeline", "Sedona Conference Commentary on Legal Holds"),
}


MA_ORDER = list(MA_REMEDIATION)


def ensure_ma_novation_legal_hold_table() -> None:
    try:
        with conn() as c:
            c.executescript(MA_NOVATION_LEGAL_HOLD_SCHEMA)
    except Exception:
        pass


def _ma_grade(score: float, crit: int, high: int, med: int) -> str:
    if crit > 0 or score < 60.0:
        return "FAIL"
    if high > 0 or med > 0 or score < 85.0:
        return "WARN"
    return "PASS"


def _ma_risk_level(crit: int, high: int, med: int) -> str:
    if crit > 0:
        return "Critical \u2014 Novation, OCI or Spoliation Exposure"
    if high > 0 or med > 0:
        return "Elevated"
    return "Low"


def build_ma_novation_legal_hold_audit(matter_type: str = "", status: str = "", spoliation_only=None, contract_id: int = 0) -> dict:
    """Audit enterprise and GovCon M&A / novation (FAR 42.1204), divestiture, legal hold (FRCP 37(e)) and litigation ePreservation readiness."""
    ensure_ma_novation_legal_hold_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    type_filter = str(matter_type or "").strip().upper().replace("-", "_").replace(" ", "_")
    if type_filter not in MA_MATTER_TYPES:
        type_filter = ""
    status_filter = str(status or "").strip().upper()
    if status_filter not in MA_RISK_GRADES:
        status_filter = ""
    spol_filter = _vt_bool_filter(spoliation_only) == 1
    cid_filter = max(0, _ci_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, org_id, contract_id, matter_code, matter_name, matter_type, business_unit, contract_ref, counterparty_role, "
        "novation_pkg_complete, co_consent_status, oci_firewall_verified, legal_hold_issued, custodians_total, custodians_acked, "
        "auto_delete_suspended, preservation_due_date, collection_sla_days, actual_collection_days, spoliation_risk_flag, "
        "counsel_owner, notes, updated_ts FROM k_ma_novation_legal_holds ORDER BY matter_code, id"
    )
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if type_filter:
        rows = [r for r in rows if str(r.get("matter_type") or "").strip().upper() == type_filter]

    findings: list[dict] = []
    matters: list[dict] = []

    for r in rows:
        mid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid is not None else 0
        code = str(r.get("matter_code") or "").strip()
        name = str(r.get("matter_name") or "").strip() or code or f"Matter #{mid}"
        mtype = str(r.get("matter_type") or "").strip().upper()
        bu = str(r.get("business_unit") or "").strip()
        cref = str(r.get("contract_ref") or "").strip()
        role = str(r.get("counterparty_role") or "").strip().upper()
        pkg_ok = _bcp_flag(r.get("novation_pkg_complete"), 0)
        co_status = str(r.get("co_consent_status") or "not_applicable").strip().lower()
        oci_ok = _bcp_flag(r.get("oci_firewall_verified"), 0)
        hold_on = _bcp_flag(r.get("legal_hold_issued"), 0)
        cust_total = max(0, _ci_int(r.get("custodians_total"), 0))
        cust_acked = max(0, _ci_int(r.get("custodians_acked"), 0))
        auto_susp = _bcp_flag(r.get("auto_delete_suspended"), 0)
        due_raw = str(r.get("preservation_due_date") or "").strip()
        due = _vt_date(due_raw)
        sla_days = _ci_int(r.get("collection_sla_days"), 15) if r.get("collection_sla_days") not in (None, "") else 15
        raw_actual = r.get("actual_collection_days")
        actual_days = _ci_int(raw_actual, 0) if raw_actual not in (None, "") else None
        spol = _bcp_flag(r.get("spoliation_risk_flag"), 0)
        counsel = str(r.get("counsel_owner") or "").strip()
        label = f"{code} {name}".strip()
        row_findings: list[dict] = []

        ack_gap = cust_acked < cust_total
        sla_breach = actual_days is not None and actual_days > sla_days
        hold_delete_gap = hold_on and not auto_susp
        due_overdue = due is not None and due < today
        incomplete = ack_gap or (hold_on and not auto_susp) or actual_days is None or (not hold_on and mtype in ("FRCP_37E_LEGAL_HOLD", "REGULATORY_SUBPOENA"))
        overdue_incomplete = due_overdue and incomplete
        spoliation_alert = spol or hold_delete_gap

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "matter_id": mid, "matter_code": code, "matter_name": name,
                "matter_type": mtype, "business_unit": bu, "contract_ref": cref, "contract_id": cid or None,
                "detail": detail, "clause": MA_REMEDIATION[fcode][1],
            }
            findings.append(f)
            row_findings.append(f)

        if spol:
            add("CRITICAL", "spoliation_risk", f"{label}: spoliation risk flag is set for preserved ESI")
        if hold_delete_gap:
            add("CRITICAL", "legal_hold_auto_delete_active", f"{label}: legal hold is active but automatic deletion is not suspended")
        if mtype == "FAR_42_1204_NOVATION" and co_status == "missing":
            add("CRITICAL", "novation_co_consent_missing", f"{label}: FAR 42.1204 novation has no Contracting Officer consent on file")
        if mtype in MA_MA_DIVESTITURE_TYPES and not oci_ok:
            add("CRITICAL", "oci_firewall_not_verified", f"{label}: OCI firewall transition is not verified for a {mtype} matter")

        if mtype in MA_NOVATION_TYPES and not pkg_ok:
            add("HIGH", "novation_package_incomplete", f"{label}: novation or change-of-name agreement package is incomplete")
        if ack_gap:
            add("HIGH", "custodian_ack_incomplete", f"{label}: {cust_acked} of {cust_total} custodians have acknowledged the legal hold")
        if sla_breach:
            add("HIGH", "collection_sla_breach", f"{label}: litigation collection took {actual_days} days against a {sla_days}-day SLA")
        if overdue_incomplete:
            add("HIGH", "preservation_overdue_incomplete",
                f"{label}: preservation due date {due.isoformat()} is before {today.isoformat()} and the hold or collection is incomplete")

        if co_status == "submitted":
            add("MEDIUM", "co_consent_pending", f"{label}: Contracting Officer consent is submitted and awaiting approval")
        if not counsel:
            add("MEDIUM", "counsel_owner_missing", f"{label}: no counsel owner is assigned")

        crit = sum(1 for f in row_findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in row_findings if f["severity"] == "HIGH")
        med = sum(1 for f in row_findings if f["severity"] == "MEDIUM")
        low = sum(1 for f in row_findings if f["severity"] == "LOW")
        score = round(max(0.0, 100.0 - sum(MA_WEIGHTS.get(f["severity"], 0.0) for f in row_findings)), 1)
        grade = _ma_grade(score, crit, high, med)
        ack_rate = round(100.0 * min(cust_acked, cust_total) / cust_total, 1) if cust_total else 100.0

        matters.append({
            "matter_id": mid, "org_id": _ci_int(r.get("org_id"), 0), "contract_id": cid or None,
            "matter_code": code, "matter_name": name, "matter_type": mtype, "business_unit": bu, "contract_ref": cref,
            "counterparty_role": role,
            "novation_pkg_complete": 1 if pkg_ok else 0, "co_consent_status": co_status,
            "oci_firewall_verified": 1 if oci_ok else 0, "legal_hold_issued": 1 if hold_on else 0,
            "custodians_total": cust_total, "custodians_acked": cust_acked, "custodian_ack_rate_pct": ack_rate,
            "unacknowledged_custodians": max(0, cust_total - cust_acked),
            "auto_delete_suspended": 1 if auto_susp else 0,
            "preservation_due_date": due_raw or None, "preservation_overdue": due_overdue,
            "collection_sla_days": sla_days, "actual_collection_days": actual_days, "collection_sla_breach": sla_breach,
            "spoliation_risk_flag": 1 if spol else 0, "spoliation_alert": spoliation_alert,
            "counsel_owner": counsel, "notes": str(r.get("notes") or ""),
            "updated_ts": str(r.get("updated_ts") or "") or None,
            "critical_findings": crit, "high_findings": high, "medium_findings": med,
            "compliance_score": score, "risk_grade": grade,
            "has_findings": bool(row_findings), "finding_codes": [f["code"] for f in row_findings],
        })

    if spol_filter:
        matters = [x for x in matters if x["spoliation_alert"]]
    if status_filter:
        matters = [x for x in matters if x["risk_grade"] == status_filter]
    keep = {x["matter_id"] for x in matters}
    findings = [f for f in findings if f["matter_id"] in keep]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["matter_code"], f["matter_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    low = sum(1 for f in findings if f["severity"] == "LOW")
    portfolio = round(sum(x["compliance_score"] for x in matters) / len(matters), 1) if matters else 100.0
    grade = _ma_grade(portfolio, crit, high, med)
    grades = {g: sum(1 for x in matters if x["risk_grade"] == g) for g in MA_RISK_GRADES}

    remediation = []
    for fcode in MA_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = MA_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "matters": sorted({h["matter_code"] or h["matter_name"] for h in hits}),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    by_type: dict[str, dict] = {}
    for x in matters:
        val = x["matter_type"] or "UNKNOWN"
        g = by_type.setdefault(val, {"matter_type": val, "matters": 0, "matters_with_findings": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "_score_sum": 0.0})
        g["matters"] += 1
        g["matters_with_findings"] += 1 if x["has_findings"] else 0
        g["critical"] += x["critical_findings"]
        g["high"] += x["high_findings"]
        g["medium"] += x["medium_findings"]
        g["_score_sum"] += x["compliance_score"]
    rank = {t: i for i, t in enumerate(MA_MATTER_TYPES)}
    by_type_out = []
    for g in sorted(by_type.values(), key=lambda g: (rank.get(g["matter_type"], 9), g["matter_type"])):
        g["score"] = round(g.pop("_score_sum") / g["matters"], 1) if g["matters"] else 100.0
        g["risk_grade"] = _ma_grade(g["score"], g["critical"], g["high"], g["medium"])
        by_type_out.append(g)

    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "contract_id_filter": cid_filter or None,
        "matter_type_filter": type_filter or None,
        "status_filter": status_filter or None,
        "spoliation_only_filter": spol_filter,
        "summary": {
            "total_matters": len(matters),
            "novation_gaps": sum(1 for x in matters if "novation_package_incomplete" in x["finding_codes"] or "novation_co_consent_missing" in x["finding_codes"]),
            "oci_firewall_gaps": sum(1 for x in matters if "oci_firewall_not_verified" in x["finding_codes"]),
            "spoliation_alerts": sum(1 for x in matters if x["spoliation_alert"]),
            "unacknowledged_custodians": sum(x["unacknowledged_custodians"] for x in matters),
            "collection_sla_breaches": sum(1 for x in matters if x["collection_sla_breach"]),
            "matters_passing": grades["PASS"],
            "matters_warning": grades["WARN"],
            "matters_failing": grades["FAIL"],
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
            "low_findings": low,
            "overall_portfolio_readiness_score": portfolio,
            "score": portfolio,
            "risk_grade": grade,
            "risk_level": _ma_risk_level(crit, high, med),
        },
        "by_matter_type": by_type_out,
        "matters": matters,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": MA_REFERENCES,
    }


def _ma_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def render_ma_novation_legal_hold_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive M&A / Novation, Divestiture, Legal Hold & Litigation ePreservation Readiness Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        f"**Risk grade {s['risk_grade']} ({s['overall_portfolio_readiness_score']}/100) \u2014 Risk level: {s['risk_level']}**",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Total matters | {s['total_matters']} |",
        f"| Novation gaps | {s['novation_gaps']} |",
        f"| OCI firewall gaps | {s['oci_firewall_gaps']} |",
        f"| Spoliation alerts | {s['spoliation_alerts']} |",
        f"| Unacknowledged custodians | {s['unacknowledged_custodians']} |",
        f"| Collection SLA breaches | {s['collection_sla_breaches']} |",
        f"| Matters PASS / WARN / FAIL | {s['matters_passing']} / {s['matters_warning']} / {s['matters_failing']} |",
        f"| Critical / High / Medium findings | {s['critical_findings']} / {s['high_findings']} / {s['medium_findings']} |",
        f"| Overall portfolio readiness score | {s['overall_portfolio_readiness_score']} ({s['risk_grade']}) |",
        "",
        "## By Matter Type",
        "",
        "| Matter Type | Matters | With Findings | Critical | High | Medium | Score | Grade |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for g in rep["by_matter_type"]:
        lines.append(f"| {g['matter_type']} | {g['matters']} | {g['matters_with_findings']} | {g['critical']} | {g['high']} | {g['medium']} | {g['score']} | {g['risk_grade']} |")
    if not rep["by_matter_type"]:
        lines.append("| \u2014 | 0 | 0 | 0 | 0 | 0 | 100.0 | PASS |")
    lines.extend([
        "",
        "## Matters",
        "",
        "| Matter | Name | Type | Role | Novation Pkg | CO Consent | OCI Firewall | Legal Hold | Custodians Acked/Total | Auto-Delete Suspended | Preservation Due | Collection Days/SLA | Spoliation | Counsel | Score | Grade |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ])
    for x in rep["matters"]:
        actual = x["actual_collection_days"] if x["actual_collection_days"] is not None else "\u2014"
        lines.append(
            f"| {_ma_md(x['matter_code'])} | {_ma_md(x['matter_name'])} | {x['matter_type']} | {x['counterparty_role']} | "
            f"{x['novation_pkg_complete']} | {x['co_consent_status']} | {x['oci_firewall_verified']} | {x['legal_hold_issued']} | "
            f"{x['custodians_acked']}/{x['custodians_total']} | {x['auto_delete_suspended']} | {x['preservation_due_date'] or '\u2014'} | "
            f"{actual}/{x['collection_sla_days']} | {x['spoliation_risk_flag']} | {_ma_md(x['counsel_owner']) or '\u2014'} | "
            f"{x['compliance_score']} | {x['risk_grade']} |"
        )
    if not rep["matters"]:
        lines.append("| \u2014 | No matters recorded | | | | | | | | | | | | | 100.0 | PASS |")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.extend(["| Severity | Code | Matter | Type | Detail | Reference |", "| --- | --- | --- | --- | --- | --- |"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_ma_md(f['matter_code'])} | {f['matter_type']} | {_ma_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Matters meet the audited novation, OCI firewall, legal hold, custodian acknowledgement, preservation and collection SLA checks.")
    lines.extend(["", "## Remediation Checklist", ""])
    if rep["remediation_plan"]:
        for x in rep["remediation_plan"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References", ""])
    for x in rep["references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/ma-novation-legal-hold-audit")
def api_contracts_ma_novation_legal_hold_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_ma_novation_legal_hold_audit(
        matter_type=p.get("matter_type") or "", status=p.get("status") or "",
        spoliation_only=p.get("spoliation_only"), contract_id=cid,
    )
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_ma_novation_legal_hold_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-ma-novation-legal-hold-audit.md"'},
        )
    return JSONResponse(rep)


ESG_SUSTAINABILITY_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_esg_sustainability_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL DEFAULT 1,
    contract_id INTEGER,
    program_code TEXT NOT NULL UNIQUE,
    program_name TEXT NOT NULL,
    business_unit TEXT,
    contract_ref TEXT,
    reporting_regime TEXT NOT NULL DEFAULT 'ENTERPRISE_VOLUNTARY',
    reporting_year INTEGER NOT NULL DEFAULT 0,
    scope1_tco2e REAL NOT NULL DEFAULT 0.0,
    scope2_tco2e REAL NOT NULL DEFAULT 0.0,
    scope3_tco2e REAL NOT NULL DEFAULT 0.0,
    scope3_tracked INTEGER NOT NULL DEFAULT 0,
    emission_target_tco2e REAL NOT NULL DEFAULT 0.0,
    renewable_energy_pct REAL NOT NULL DEFAULT 0.0,
    datacenter_pue REAL NOT NULL DEFAULT 0.0,
    epeat_compliant_pct REAL NOT NULL DEFAULT 0.0,
    far23_clause_applicable INTEGER NOT NULL DEFAULT 0,
    third_party_assured INTEGER NOT NULL DEFAULT 0,
    assurance_due_date TEXT,
    supplier_disclosure_pct REAL NOT NULL DEFAULT 0.0,
    ewaste_certified_disposal INTEGER NOT NULL DEFAULT 0,
    sustainability_owner TEXT,
    notes TEXT,
    updated_ts TEXT
);
"""


ESG_REGIMES = ("EO_14057_FEDERAL", "CSRD_ESRS_E1", "ISSB_IFRS_S2", "SEC_CLIMATE", "ENTERPRISE_VOLUNTARY")


ESG_SCOPE3_REGIMES = ("CSRD_ESRS_E1", "ISSB_IFRS_S2", "EO_14057_FEDERAL")


ESG_REGULATED_REGIMES = ("EO_14057_FEDERAL", "CSRD_ESRS_E1", "ISSB_IFRS_S2", "SEC_CLIMATE")


ESG_RISK_GRADES = ("PASS", "WARN", "FAIL")


ESG_EPEAT_MIN_PCT = 95.0


ESG_REFERENCES = [
    {"citation": "FAR Part 23", "title": "Federal Acquisition Regulation Part 23 \u2014 Environment, Sustainable Products and Services", "relevance": "Acquisition of sustainable products and services, including EPEAT-registered electronic products, and environmentally preferable purchasing"},
    {"citation": "EPEAT (IEEE 1680 family)", "title": "Electronic Product Environmental Assessment Tool registry", "relevance": "Federal electronics procurement target of at least 95% EPEAT-registered products and certified end-of-life electronics recycling"},
    {"citation": "Executive Order 14057", "title": "Catalyzing Clean Energy Industries and Jobs Through Federal Sustainability", "relevance": "Federal net-zero emissions, carbon-free electricity, Scope 1/2/3 accounting and efficient data centers"},
    {"citation": "EO 14057 Implementing Instructions / Federal Data Center Optimization", "title": "Federal data-center efficiency targets", "relevance": "Data-center Power Usage Effectiveness (PUE) target of 1.4 or lower"},
    {"citation": "GHG Protocol Corporate Standard", "title": "Greenhouse Gas Protocol: A Corporate Accounting and Reporting Standard", "relevance": "Scope 1 direct emissions, Scope 2 purchased-energy emissions and Scope 3 value-chain emissions inventory"},
    {"citation": "CSRD / ESRS E1", "title": "Corporate Sustainability Reporting Directive, European Sustainability Reporting Standard E1 Climate Change", "relevance": "Climate disclosures for Scope 1, 2 and 3 emissions, transition plans, targets and third-party assurance"},
    {"citation": "ISSB IFRS S2", "title": "Climate-related Disclosures", "relevance": "Disclosure of absolute gross Scope 1, Scope 2 and Scope 3 greenhouse gas emissions and climate targets"},
    {"citation": "SEC Climate-Related Disclosures", "title": "SEC rules on climate-related disclosures for investors", "relevance": "Disclosure of material Scope 1 and Scope 2 emissions and assurance for accelerated filers"},
]


ESG_REMEDIATION = {
    "far23_epeat_below_95": ("Replace non-EPEAT electronics purchases with EPEAT-registered products until at least 95% of procured electronics are EPEAT compliant", "FAR Part 23"),
    "far23_ewaste_uncertified": ("Route end-of-life electronics through a certified e-waste recycler (for example R2 or e-Stewards) and retain the certificates of disposal", "FAR Part 23"),
    "emissions_exceed_target_over_20pct": ("Launch an emissions reduction plan for the program and re-baseline operations so total Scope 1/2/3 emissions return within 20% of the target", "GHG Protocol Corporate Standard"),
    "scope3_not_tracked": ("Build a Scope 3 value-chain inventory (purchased goods, business travel, upstream and downstream transport) and record it in the annual GHG inventory", "CSRD / ESRS E1"),
    "assurance_missing_or_overdue": ("Engage an independent assurance provider and complete third-party assurance of the sustainability disclosure before the due date", "CSRD / ESRS E1"),
    "datacenter_pue_above_1_5": ("Improve cooling, airflow containment and server utilization to bring data-center PUE to 1.5 or lower, targeting 1.4 or lower", "EO 14057 Implementing Instructions / Federal Data Center Optimization"),
    "emissions_exceed_target": ("Identify the largest emission sources and apply efficiency, renewable procurement or offsets so total emissions return within the target", "GHG Protocol Corporate Standard"),
    "renewable_energy_below_50pct": ("Increase renewable electricity procurement (PPAs, green tariffs or renewable energy certificates) to at least 50% of consumption", "Executive Order 14057"),
    "supplier_disclosure_below_60pct": ("Require key suppliers to disclose their greenhouse gas emissions and raise supplier disclosure to at least 60%", "ISSB IFRS S2"),
    "datacenter_pue_above_1_35": ("Tune cooling set-points and consolidate underused racks to bring data-center PUE to 1.35 or lower", "EO 14057 Implementing Instructions / Federal Data Center Optimization"),
}


ESG_ORDER = list(ESG_REMEDIATION)


ESG_WEIGHTS = {"CRITICAL": 25.0, "HIGH": 12.0, "MEDIUM": 5.0, "LOW": 2.0}


def ensure_esg_sustainability_table() -> None:
    try:
        with conn() as c:
            c.executescript(ESG_SUSTAINABILITY_SCHEMA)
    except Exception:
        pass


def _esg_flag(v, default: int = 0) -> bool:
    if v is None or v == "":
        return bool(default)
    return _ci_int(v, default) == 1


def _esg_grade(score: float, crit: int, high: int, med: int) -> str:
    if crit > 0 or score < 60.0:
        return "FAIL"
    if high > 0 or med > 0 or score < 85.0:
        return "WARN"
    return "PASS"


def _esg_risk_level(crit: int, high: int, med: int) -> str:
    if crit > 0:
        return "Critical \u2014 Sustainability or Green-Procurement Gap"
    if high > 0 or med > 0:
        return "Elevated"
    return "Low"


def build_esg_sustainability_audit(reporting_regime: str = "", status: str = "", far23_only=None, contract_id: int = 0) -> dict:
    """Audit enterprise and federal sustainability programs for GHG carbon accounting (Scope 1/2/3), CSRD ESRS E1 / ISSB IFRS S2 disclosure and assurance, EO 14057 federal sustainability and data-center PUE, and FAR Part 23 EPEAT green-IT procurement."""
    ensure_esg_sustainability_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    regime_filter = str(reporting_regime or "").strip().upper().replace("-", "_").replace(" ", "_")
    if regime_filter not in ESG_REGIMES:
        regime_filter = ""
    status_filter = str(status or "").strip().upper()
    if status_filter not in ESG_RISK_GRADES:
        status_filter = ""
    far23_filter = _vt_bool_filter(far23_only) == 1
    cid_filter = max(0, _ci_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, org_id, contract_id, program_code, program_name, business_unit, contract_ref, reporting_regime, reporting_year, "
        "scope1_tco2e, scope2_tco2e, scope3_tco2e, scope3_tracked, emission_target_tco2e, renewable_energy_pct, datacenter_pue, "
        "epeat_compliant_pct, far23_clause_applicable, third_party_assured, assurance_due_date, supplier_disclosure_pct, "
        "ewaste_certified_disposal, sustainability_owner, notes, updated_ts "
        "FROM k_esg_sustainability_records ORDER BY program_code, id"
    )
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if regime_filter:
        rows = [r for r in rows if str(r.get("reporting_regime") or "").strip().upper() == regime_filter]
    if far23_filter:
        rows = [r for r in rows if _esg_flag(r.get("far23_clause_applicable"), 0)]

    findings: list[dict] = []
    programs: list[dict] = []

    for r in rows:
        pid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid is not None else 0
        code = str(r.get("program_code") or "").strip()
        name = str(r.get("program_name") or "").strip() or code or f"Program #{pid}"
        bu = str(r.get("business_unit") or "").strip()
        cref = str(r.get("contract_ref") or "").strip()
        regime = str(r.get("reporting_regime") or "").strip().upper()
        year = _ci_int(r.get("reporting_year"), 0)
        s1 = max(0.0, _safe_float(r.get("scope1_tco2e"), 0.0))
        s2 = max(0.0, _safe_float(r.get("scope2_tco2e"), 0.0))
        s3 = max(0.0, _safe_float(r.get("scope3_tco2e"), 0.0))
        total = s1 + s2 + s3
        s3_tracked = _esg_flag(r.get("scope3_tracked"), 0)
        target = max(0.0, _safe_float(r.get("emission_target_tco2e"), 0.0))
        renewable = _safe_float(r.get("renewable_energy_pct"), 0.0)
        pue = max(0.0, _safe_float(r.get("datacenter_pue"), 0.0))
        epeat = _safe_float(r.get("epeat_compliant_pct"), 0.0)
        far23 = _esg_flag(r.get("far23_clause_applicable"), 0)
        assured = _esg_flag(r.get("third_party_assured"), 0)
        due_raw = str(r.get("assurance_due_date") or "").strip()
        due = _vt_date(due_raw)
        overdue = due is not None and due < today
        supplier = _safe_float(r.get("supplier_disclosure_pct"), 0.0)
        ewaste_ok = _esg_flag(r.get("ewaste_certified_disposal"), 0)
        regulated = regime in ESG_REGULATED_REGIMES
        has_target = target > 0.0
        over_20 = has_target and total > target * 1.2
        over_target = has_target and total > target and not over_20
        variance_pct = round((total - target) / target * 100.0, 1) if has_target else None
        label = f"{code} {name}".strip()
        row_findings: list[dict] = []

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "program_id": pid, "program_code": code, "program_name": name,
                "business_unit": bu, "contract_ref": cref, "contract_id": cid or None, "reporting_regime": regime,
                "detail": detail, "clause": ESG_REMEDIATION[fcode][1],
            }
            findings.append(f)
            row_findings.append(f)

        if far23 and epeat < ESG_EPEAT_MIN_PCT:
            add("CRITICAL", "far23_epeat_below_95",
                f"{label}: FAR Part 23 applies and only {epeat:g}% of procured electronics are EPEAT compliant (minimum 95%)")
        if far23 and not ewaste_ok:
            add("CRITICAL", "far23_ewaste_uncertified",
                f"{label}: FAR Part 23 applies and end-of-life electronics are not disposed of through a certified e-waste recycler")
        if over_20:
            add("CRITICAL", "emissions_exceed_target_over_20pct",
                f"{label}: total Scope 1/2/3 emissions {total:g} tCO2e exceed the target {target:g} tCO2e by {variance_pct:g}% (more than 20%)")

        if not s3_tracked and regime in ESG_SCOPE3_REGIMES:
            add("HIGH", "scope3_not_tracked", f"{label}: Scope 3 value-chain emissions are not tracked under {regime}")
        if regulated and (not assured or overdue):
            why = []
            if not assured:
                why.append("disclosure is not third-party assured")
            if overdue:
                why.append(f"assurance was due {due.isoformat()} (before {today.isoformat()})")
            add("HIGH", "assurance_missing_or_overdue", f"{label}: {regime} \u2014 " + "; ".join(why))
        if pue > 1.5:
            add("HIGH", "datacenter_pue_above_1_5", f"{label}: data-center PUE {pue:g} exceeds 1.5")
        if over_target:
            add("HIGH", "emissions_exceed_target",
                f"{label}: total Scope 1/2/3 emissions {total:g} tCO2e exceed the target {target:g} tCO2e by {variance_pct:g}% (within 20%)")

        if renewable < 50.0:
            add("MEDIUM", "renewable_energy_below_50pct", f"{label}: renewable energy share {renewable:g}% is below 50%")
        if supplier < 60.0:
            add("MEDIUM", "supplier_disclosure_below_60pct", f"{label}: supplier emissions disclosure {supplier:g}% is below 60%")
        if 1.35 < pue <= 1.5:
            add("MEDIUM", "datacenter_pue_above_1_35", f"{label}: data-center PUE {pue:g} is above 1.35 (and at most 1.5)")

        crit = sum(1 for f in row_findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in row_findings if f["severity"] == "HIGH")
        med = sum(1 for f in row_findings if f["severity"] == "MEDIUM")
        prog_score = round(max(0.0, 100.0 - sum(ESG_WEIGHTS.get(f["severity"], 0.0) for f in row_findings)), 1)
        prog_grade = _esg_grade(prog_score, crit, high, med)

        programs.append({
            "program_id": pid, "org_id": _ci_int(r.get("org_id"), 0), "contract_id": cid or None,
            "program_code": code, "program_name": name, "business_unit": bu, "contract_ref": cref,
            "reporting_regime": regime, "reporting_year": year,
            "scope1_tco2e": round(s1, 2), "scope2_tco2e": round(s2, 2), "scope3_tco2e": round(s3, 2),
            "total_tco2e": round(total, 2), "scope3_tracked": 1 if s3_tracked else 0,
            "emission_target_tco2e": round(target, 2), "emissions_variance_pct": variance_pct,
            "emissions_exceed_target": bool(has_target and total > target), "emissions_exceed_target_over_20pct": over_20,
            "renewable_energy_pct": round(renewable, 2), "datacenter_pue": round(pue, 3),
            "pue_breach": pue > 1.5,
            "epeat_compliant_pct": round(epeat, 2), "far23_clause_applicable": 1 if far23 else 0,
            "far23_epeat_gap": bool(far23 and epeat < ESG_EPEAT_MIN_PCT),
            "third_party_assured": 1 if assured else 0, "assurance_due_date": due_raw or None, "assurance_overdue": overdue,
            "assurance_gap": bool(regulated and (not assured or overdue)),
            "supplier_disclosure_pct": round(supplier, 2), "ewaste_certified_disposal": 1 if ewaste_ok else 0,
            "sustainability_owner": str(r.get("sustainability_owner") or "").strip(), "notes": str(r.get("notes") or ""),
            "updated_ts": str(r.get("updated_ts") or "") or None,
            "critical_findings": crit, "high_findings": high, "medium_findings": med,
            "compliance_score": prog_score, "risk_grade": prog_grade,
            "has_findings": bool(row_findings), "finding_codes": [f["code"] for f in row_findings],
        })

    if status_filter:
        programs = [x for x in programs if x["risk_grade"] == status_filter]
    keep = {x["program_id"] for x in programs}
    findings = [f for f in findings if f["program_id"] in keep]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["program_code"], f["program_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    low = sum(1 for f in findings if f["severity"] == "LOW")
    overall = round(sum(x["compliance_score"] for x in programs) / len(programs), 1) if programs else 100.0
    grade = _esg_grade(overall, crit, high, med)
    grades = {g: sum(1 for x in programs if x["risk_grade"] == g) for g in ESG_RISK_GRADES}
    avg_renew = round(sum(x["renewable_energy_pct"] for x in programs) / len(programs), 1) if programs else 0.0

    remediation = []
    for fcode in ESG_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = ESG_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "programs": sorted({h["program_code"] or h["program_name"] for h in hits}),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    by_regime: dict[str, dict] = {}
    for x in programs:
        val = x["reporting_regime"] or "UNKNOWN"
        g = by_regime.setdefault(val, {"reporting_regime": val, "programs": 0, "programs_with_findings": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "_score_sum": 0.0, "total_tco2e": 0.0})
        g["programs"] += 1
        g["programs_with_findings"] += 1 if x["has_findings"] else 0
        g["critical"] += x["critical_findings"]
        g["high"] += x["high_findings"]
        g["medium"] += x["medium_findings"]
        g["_score_sum"] += x["compliance_score"]
        g["total_tco2e"] += x["total_tco2e"]
    regime_rows = []
    for val in list(ESG_REGIMES) + sorted(k for k in by_regime if k not in ESG_REGIMES):
        g = by_regime.get(val)
        if not g:
            continue
        sc = round(g.pop("_score_sum") / g["programs"], 1)
        g["total_tco2e"] = round(g["total_tco2e"], 2)
        g["score"] = sc
        g["risk_grade"] = _esg_grade(sc, g["critical"], g["high"], g["medium"])
        regime_rows.append(g)

    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "contract_id_filter": cid_filter or None,
        "reporting_regime_filter": regime_filter or None,
        "status_filter": status_filter or None,
        "far23_only_filter": far23_filter,
        "summary": {
            "total_programs": len(programs),
            "far23_programs": sum(1 for x in programs if x["far23_clause_applicable"] == 1),
            "total_scope1_tco2e": round(sum(x["scope1_tco2e"] for x in programs), 2),
            "total_scope2_tco2e": round(sum(x["scope2_tco2e"] for x in programs), 2),
            "total_scope3_tco2e": round(sum(x["scope3_tco2e"] for x in programs), 2),
            "total_tco2e": round(sum(x["total_tco2e"] for x in programs), 2),
            "far23_epeat_gaps": sum(1 for x in programs if x["far23_epeat_gap"]),
            "pue_breaches": sum(1 for x in programs if x["pue_breach"]),
            "missing_scope3_tracking": sum(1 for x in programs if x["scope3_tracked"] == 0),
            "unassured_or_overdue_disclosures": sum(1 for x in programs if x["assurance_gap"]),
            "uncertified_ewaste_flags": sum(1 for x in programs if x["ewaste_certified_disposal"] == 0),
            "average_renewable_energy_pct": avg_renew,
            "programs_passing": grades["PASS"],
            "programs_warning": grades["WARN"],
            "programs_failing": grades["FAIL"],
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
            "low_findings": low,
            "overall_sustainability_score": overall,
            "score": overall,
            "risk_grade": grade,
            "risk_level": _esg_risk_level(crit, high, med),
        },
        "by_reporting_regime": regime_rows,
        "programs": programs,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": ESG_REFERENCES,
    }


def _esg_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def render_esg_sustainability_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive Sustainability, GHG Carbon Accounting (Scope 1/2/3), CSRD/ISSB & FAR Part 23 EPEAT Green-IT Procurement Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        f"**Risk grade {s['risk_grade']} ({s['overall_sustainability_score']}/100) \u2014 Risk level: {s['risk_level']}**",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Total programs | {s['total_programs']} |",
        f"| FAR Part 23 programs | {s['far23_programs']} |",
        f"| Scope 1 emissions (tCO2e) | {s['total_scope1_tco2e']:g} |",
        f"| Scope 2 emissions (tCO2e) | {s['total_scope2_tco2e']:g} |",
        f"| Scope 3 emissions (tCO2e) | {s['total_scope3_tco2e']:g} |",
        f"| Total emissions (tCO2e) | {s['total_tco2e']:g} |",
        f"| FAR 23 EPEAT gaps | {s['far23_epeat_gaps']} |",
        f"| Data-center PUE breaches (> 1.5) | {s['pue_breaches']} |",
        f"| Missing Scope 3 tracking | {s['missing_scope3_tracking']} |",
        f"| Unassured or overdue disclosures | {s['unassured_or_overdue_disclosures']} |",
        f"| Uncertified e-waste flags | {s['uncertified_ewaste_flags']} |",
        f"| Average renewable energy % | {s['average_renewable_energy_pct']} |",
        f"| Programs PASS / WARN / FAIL | {s['programs_passing']} / {s['programs_warning']} / {s['programs_failing']} |",
        f"| Critical / High / Medium findings | {s['critical_findings']} / {s['high_findings']} / {s['medium_findings']} |",
        f"| Overall sustainability score | {s['overall_sustainability_score']} ({s['risk_grade']}) |",
        "",
        "## By Reporting Regime",
        "",
        "| Regime | Programs | With Findings | Total tCO2e | Critical | High | Medium | Score | Grade |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for g in rep["by_reporting_regime"]:
        lines.append(f"| {g['reporting_regime']} | {g['programs']} | {g['programs_with_findings']} | {g['total_tco2e']:g} | {g['critical']} | {g['high']} | {g['medium']} | {g['score']} | {g['risk_grade']} |")
    if not rep["by_reporting_regime"]:
        lines.append("| \u2014 | 0 | 0 | 0 | 0 | 0 | 0 | 100.0 | PASS |")
    lines.extend([
        "",
        "## Sustainability Programs",
        "",
        "| Program | Name | Business Unit | Regime | Year | Scope 1 | Scope 2 | Scope 3 | Total | Target | Scope 3 Tracked | Renewable % | PUE | EPEAT % | FAR 23 | Assured | Assurance Due | Supplier % | Certified E-Waste | Score | Grade |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ])
    for x in rep["programs"]:
        lines.append(
            f"| {_esg_md(x['program_code'])} | {_esg_md(x['program_name'])} | {_esg_md(x['business_unit'])} | {x['reporting_regime']} | {x['reporting_year']} | "
            f"{x['scope1_tco2e']:g} | {x['scope2_tco2e']:g} | {x['scope3_tco2e']:g} | {x['total_tco2e']:g} | {x['emission_target_tco2e']:g} | {x['scope3_tracked']} | "
            f"{x['renewable_energy_pct']:g} | {x['datacenter_pue']:g} | {x['epeat_compliant_pct']:g} | {x['far23_clause_applicable']} | {x['third_party_assured']} | "
            f"{x['assurance_due_date'] or chr(8212)} | {x['supplier_disclosure_pct']:g} | {x['ewaste_certified_disposal']} | {x['compliance_score']} | {x['risk_grade']} |"
        )
    if not rep["programs"]:
        lines.append("| \u2014 | No sustainability programs recorded | | | | | | | | | | | | | | | | | | 100.0 | PASS |")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.extend(["| Severity | Code | Program | Regime | Detail | Reference |", "| --- | --- | --- | --- | --- | --- |"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_esg_md(f['program_code'])} | {f['reporting_regime']} | {_esg_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Sustainability programs meet the audited GHG inventory, target, assurance, supplier disclosure, renewable energy, PUE, EPEAT and e-waste checks.")
    lines.extend(["", "## Remediation Checklist", ""])
    if rep["remediation_plan"]:
        for x in rep["remediation_plan"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References", ""])
    for x in rep["references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/esg-sustainability-audit")
def api_contracts_esg_sustainability_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_esg_sustainability_audit(
        reporting_regime=p.get("reporting_regime") or "", status=p.get("status") or "",
        far23_only=p.get("far23_only"), contract_id=cid,
    )
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_esg_sustainability_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-esg-sustainability-audit.md"'},
        )
    return JSONResponse(rep)


SAM_LICENSE_ENTITLEMENT_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_sam_license_entitlements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL DEFAULT 1,
    contract_id INTEGER,
    entitlement_code TEXT NOT NULL UNIQUE,
    vendor_name TEXT NOT NULL,
    product_suite TEXT,
    business_unit TEXT,
    contract_ref TEXT,
    license_metric TEXT NOT NULL DEFAULT 'PER_USER',
    entitled_units INTEGER NOT NULL DEFAULT 0,
    deployed_units INTEGER NOT NULL DEFAULT 0,
    active_90d_units INTEGER NOT NULL DEFAULT 0,
    unit_annual_cost_usd REAL NOT NULL DEFAULT 0,
    trueup_penalty_multiplier REAL NOT NULL DEFAULT 1.25,
    ea_renewal_date TEXT,
    vendor_audit_notice INTEGER NOT NULL DEFAULT 0,
    copyleft_risk_flag INTEGER NOT NULL DEFAULT 0,
    federal_esi_compliant INTEGER NOT NULL DEFAULT 0,
    sbom_license_verified INTEGER NOT NULL DEFAULT 0,
    sam_owner TEXT,
    notes TEXT,
    updated_ts TEXT
);
"""


SAM_LICENSE_METRICS = ("PER_USER", "PER_CORE", "CONCURRENT", "SITE_EA", "OPEN_SOURCE")


SAM_RISK_GRADES = ("PASS", "WARN", "FAIL")


SAM_WEIGHTS = {"CRITICAL": 25.0, "HIGH": 12.0, "MEDIUM": 5.0, "LOW": 2.0}


SAM_TRUEUP_CRITICAL_USD = 100000.0


SAM_SHELFWARE_UTIL_PCT = 65.0


SAM_SHELFWARE_FILTER_UTIL_PCT = 75.0


SAM_REFERENCES = [
    {"citation": "ISO/IEC 19770-1", "title": "Information technology - IT asset management - Part 1: IT asset management systems - Requirements", "relevance": "Software asset management processes for license entitlement records, deployment reconciliation, true-up and optimization of unused licenses"},
    {"citation": "OMB M-16-12", "title": "Category Management Policy 16-1: Improving the Acquisition and Management of Common Information Technology: Software Licensing", "relevance": "Federal software license inventory, enterprise license consolidation, tracking of usage against entitlements and reduction of unused licenses"},
    {"citation": "DoD ESI / GSA SmartBUY", "title": "DoD Enterprise Software Initiative and GSA SmartBUY software purchasing programs", "relevance": "Use of enterprise software agreements and blanket purchase agreements for commercial software, with compliant license metrics and renewal planning"},
    {"citation": "SPDX / OpenChain ISO/IEC 5230", "title": "Software Package Data Exchange and ISO/IEC 5230 OpenChain Specification for open source license compliance", "relevance": "SBOM license identification, open-source license obligations and governance of copyleft (GPL/AGPL) components in distributed proprietary software"},
]


SAM_REMEDIATION = {
    "overdeployed_vendor_audit_notice": ("Engage counsel and the SAM owner, reconcile deployment evidence against entitlements, and prepare the true-up response before the vendor audit deadline", "ISO/IEC 19770-1"),
    "copyleft_risk_unapproved": ("Quarantine the unapproved GPL/AGPL component, obtain open-source review board approval or replace it, and record the license obligation decision", "SPDX / OpenChain ISO/IEC 5230"),
    "overdeployed_trueup_exposure_critical": ("Reconcile the over-deployment, negotiate a true-up or license reallocation, and budget the exposure of $100,000 or more before the next renewal", "OMB M-16-12"),
    "overdeployed_units": ("Reconcile deployed units against entitled units and purchase, reallocate or uninstall licenses to remove the over-deployment", "ISO/IEC 19770-1"),
    "federal_esi_not_compliant": ("Move the entitlement to a DoD ESI or GSA SmartBUY agreement or document the approved exception", "DoD ESI / GSA SmartBUY"),
    "ea_renewal_expired_or_within_60d": ("Start renewal or renegotiation now, using usage data to right-size the entitlement before the agreement expires", "OMB M-16-12"),
    "sbom_license_not_verified": ("Generate or refresh the SBOM, verify each component license with SPDX identifiers and record the verification", "SPDX / OpenChain ISO/IEC 5230"),
    "shelfware_low_utilization": ("Reclaim idle seats or cores that were not active in the last 90 days and reduce the entitlement at renewal", "ISO/IEC 19770-1"),
    "ea_renewal_within_120d": ("Schedule the renewal review and collect 90-day usage data to size the renewal", "OMB M-16-12"),
}


SAM_ORDER = list(SAM_REMEDIATION)


def ensure_sam_license_entitlement_table() -> None:
    try:
        with conn() as c:
            c.executescript(SAM_LICENSE_ENTITLEMENT_SCHEMA)
    except Exception:
        pass


def _sam_float(v, default: float = 0.0) -> float:
    try:
        return float(v if v is not None and v != "" else default)
    except (TypeError, ValueError):
        return default


def _sam_grade(score: float, crit: int, high: int, med: int) -> str:
    if crit > 0 or score < 60.0:
        return "FAIL"
    if high > 0 or med > 0 or score < 85.0:
        return "WARN"
    return "PASS"


def _sam_risk_level(crit: int, high: int, med: int) -> str:
    if crit > 0:
        return "Critical \u2014 License True-Up, Vendor Audit or Copyleft Exposure"
    if high > 0 or med > 0:
        return "Elevated"
    return "Low"


def build_sam_license_trueup_audit(license_metric: str = "", status: str = "", trueup_only=None, shelfware_only=None, contract_id: int = 0) -> dict:
    """Audit enterprise and GovCon software asset management, license true-up exposure, shelfware reclamation and open-source copyleft risk."""
    ensure_sam_license_entitlement_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    metric_filter = str(license_metric or "").strip().upper().replace("-", "_").replace(" ", "_")
    if metric_filter not in SAM_LICENSE_METRICS:
        metric_filter = ""
    status_filter = str(status or "").strip().upper()
    if status_filter not in SAM_RISK_GRADES:
        status_filter = ""
    trueup_filter = _vt_bool_filter(trueup_only) == 1
    shelf_filter = _vt_bool_filter(shelfware_only) == 1
    cid_filter = max(0, _ci_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, org_id, contract_id, entitlement_code, vendor_name, product_suite, business_unit, contract_ref, license_metric, "
        "entitled_units, deployed_units, active_90d_units, unit_annual_cost_usd, trueup_penalty_multiplier, ea_renewal_date, "
        "vendor_audit_notice, copyleft_risk_flag, federal_esi_compliant, sbom_license_verified, sam_owner, notes, updated_ts "
        "FROM k_sam_license_entitlements ORDER BY entitlement_code, id"
    )
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if metric_filter:
        rows = [r for r in rows if str(r.get("license_metric") or "").strip().upper() == metric_filter]

    findings: list[dict] = []
    ents: list[dict] = []

    for r in rows:
        eid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid is not None else 0
        code = str(r.get("entitlement_code") or "").strip()
        vendor = str(r.get("vendor_name") or "").strip()
        suite = str(r.get("product_suite") or "").strip()
        bu = str(r.get("business_unit") or "").strip()
        cref = str(r.get("contract_ref") or "").strip()
        metric = str(r.get("license_metric") or "").strip().upper()
        entitled = max(0, _ci_int(r.get("entitled_units"), 0))
        deployed = max(0, _ci_int(r.get("deployed_units"), 0))
        active = max(0, _ci_int(r.get("active_90d_units"), 0))
        unit_cost = max(0.0, _sam_float(r.get("unit_annual_cost_usd"), 0.0))
        raw_mult = r.get("trueup_penalty_multiplier")
        mult = _sam_float(raw_mult, 1.25) if raw_mult not in (None, "") else 1.25
        renewal_raw = str(r.get("ea_renewal_date") or "").strip()
        renewal = _vt_date(renewal_raw)
        audit_notice = _bcp_flag(r.get("vendor_audit_notice"), 0)
        copyleft = _bcp_flag(r.get("copyleft_risk_flag"), 0)
        esi_ok = _bcp_flag(r.get("federal_esi_compliant"), 0)
        sbom_ok = _bcp_flag(r.get("sbom_license_verified"), 0)
        owner = str(r.get("sam_owner") or "").strip()
        label = f"{code} {vendor} {suite}".strip()
        row_findings: list[dict] = []

        overdeployed = max(0, deployed - entitled)
        trueup_exposure = round(overdeployed * unit_cost * mult, 2)
        if deployed <= entitled:
            idle_units = max(0, entitled - active)
        else:
            idle_units = max(0, deployed - active)
        # reclaimable_savings_usd = round(max(0, entitled_units - active_90d_units) * unit_annual_cost_usd, 2):
        # idle deployed seats plus the unused entitled buffer, which sums to entitled minus active.
        reclaimable = round(max(0, entitled - active) * unit_cost, 2)
        annual_spend = round(entitled * unit_cost, 2)
        utilization = round((active / entitled) * 100.0, 1) if entitled > 0 else 0.0
        days_to_renewal = (renewal - today).days if renewal is not None else None
        renewal_urgent = days_to_renewal is not None and days_to_renewal <= 60
        renewal_soon = days_to_renewal is not None and 61 <= days_to_renewal <= 120
        shelfware_candidate = (entitled - active) > 0 and utilization < SAM_SHELFWARE_FILTER_UTIL_PCT
        shelfware_waste = entitled > 0 and utilization < SAM_SHELFWARE_UTIL_PCT

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "entitlement_id": eid, "entitlement_code": code,
                "vendor_name": vendor, "product_suite": suite, "license_metric": metric, "business_unit": bu,
                "contract_ref": cref, "contract_id": cid or None, "detail": detail, "clause": SAM_REMEDIATION[fcode][1],
            }
            findings.append(f)
            row_findings.append(f)

        if overdeployed > 0 and audit_notice:
            add("CRITICAL", "overdeployed_vendor_audit_notice",
                f"{label}: {overdeployed} unit(s) over-deployed while a vendor audit notice is active (true-up exposure ${trueup_exposure:,.2f})")
        if copyleft:
            add("CRITICAL", "copyleft_risk_unapproved", f"{label}: unapproved GPL/AGPL copyleft component flagged in proprietary code")
        if overdeployed > 0 and trueup_exposure >= SAM_TRUEUP_CRITICAL_USD:
            add("CRITICAL", "overdeployed_trueup_exposure_critical",
                f"{label}: {overdeployed} unit(s) over-deployed with true-up exposure ${trueup_exposure:,.2f} at or above $100,000")

        if overdeployed > 0:
            add("HIGH", "overdeployed_units", f"{label}: {deployed} deployed unit(s) exceed {entitled} entitled unit(s) by {overdeployed}")
        if not esi_ok:
            add("HIGH", "federal_esi_not_compliant", f"{label}: entitlement is not compliant with DoD ESI / GSA SmartBUY purchasing")
        if renewal_urgent:
            if days_to_renewal < 0:
                add("HIGH", "ea_renewal_expired_or_within_60d", f"{label}: enterprise agreement renewal date {renewal.isoformat()} has expired")
            else:
                add("HIGH", "ea_renewal_expired_or_within_60d", f"{label}: enterprise agreement renewal date {renewal.isoformat()} is within 60 days ({days_to_renewal} day(s))")
        if not sbom_ok:
            add("HIGH", "sbom_license_not_verified", f"{label}: SBOM license verification is not recorded")

        if shelfware_waste:
            add("MEDIUM", "shelfware_low_utilization",
                f"{label}: 90-day utilization {utilization}% is below 65% ({max(0, entitled - active)} idle entitled unit(s), reclaimable ${reclaimable:,.2f})")
        if renewal_soon:
            add("MEDIUM", "ea_renewal_within_120d", f"{label}: enterprise agreement renewal date {renewal.isoformat()} is within 61-120 days ({days_to_renewal} day(s))")

        crit = sum(1 for f in row_findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in row_findings if f["severity"] == "HIGH")
        med = sum(1 for f in row_findings if f["severity"] == "MEDIUM")
        low = sum(1 for f in row_findings if f["severity"] == "LOW")
        score = round(max(0.0, 100.0 - sum(SAM_WEIGHTS.get(f["severity"], 0.0) for f in row_findings)), 1)
        grade = _sam_grade(score, crit, high, med)

        ents.append({
            "entitlement_id": eid, "org_id": _ci_int(r.get("org_id"), 0), "contract_id": cid or None,
            "entitlement_code": code, "vendor_name": vendor, "product_suite": suite, "business_unit": bu, "contract_ref": cref,
            "license_metric": metric,
            "entitled_units": entitled, "deployed_units": deployed, "active_90d_units": active,
            "unit_annual_cost_usd": round(unit_cost, 2), "trueup_penalty_multiplier": mult,
            "annual_spend_usd": annual_spend,
            "overdeployed_units": overdeployed, "trueup_exposure_usd": trueup_exposure,
            "idle_shelfware_units": idle_units, "reclaimable_savings_usd": reclaimable,
            "utilization_pct": utilization, "shelfware_candidate": shelfware_candidate,
            "ea_renewal_date": renewal_raw or None, "days_to_renewal": days_to_renewal,
            "renewal_within_60d": renewal_urgent,
            "vendor_audit_notice": 1 if audit_notice else 0, "copyleft_risk_flag": 1 if copyleft else 0,
            "federal_esi_compliant": 1 if esi_ok else 0, "sbom_license_verified": 1 if sbom_ok else 0,
            "sam_owner": owner, "notes": str(r.get("notes") or ""),
            "updated_ts": str(r.get("updated_ts") or "") or None,
            "critical_findings": crit, "high_findings": high, "medium_findings": med, "low_findings": low,
            "compliance_score": score, "risk_grade": grade,
            "has_findings": bool(row_findings), "finding_codes": [f["code"] for f in row_findings],
        })

    if trueup_filter:
        ents = [x for x in ents if x["deployed_units"] > x["entitled_units"]]
    if shelf_filter:
        ents = [x for x in ents if x["shelfware_candidate"]]
    if status_filter:
        ents = [x for x in ents if x["risk_grade"] == status_filter]
    keep = {x["entitlement_id"] for x in ents}
    findings = [f for f in findings if f["entitlement_id"] in keep]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["entitlement_code"], f["entitlement_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    low = sum(1 for f in findings if f["severity"] == "LOW")
    overall = round(sum(x["compliance_score"] for x in ents) / len(ents), 1) if ents else 100.0
    grade = _sam_grade(overall, crit, high, med)
    grades = {g: sum(1 for x in ents if x["risk_grade"] == g) for g in SAM_RISK_GRADES}

    remediation = []
    for fcode in SAM_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = SAM_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "entitlements": sorted({h["entitlement_code"] or h["vendor_name"] for h in hits}),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    by_metric: dict[str, dict] = {}
    for x in ents:
        val = x["license_metric"] or "UNKNOWN"
        g = by_metric.setdefault(val, {"license_metric": val, "entitlements": 0, "entitlements_with_findings": 0, "annual_spend_usd": 0.0,
                                       "trueup_exposure_usd": 0.0, "reclaimable_savings_usd": 0.0, "critical": 0, "high": 0, "medium": 0, "_score_sum": 0.0})
        g["entitlements"] += 1
        g["entitlements_with_findings"] += 1 if x["has_findings"] else 0
        g["annual_spend_usd"] += x["annual_spend_usd"]
        g["trueup_exposure_usd"] += x["trueup_exposure_usd"]
        g["reclaimable_savings_usd"] += x["reclaimable_savings_usd"]
        g["critical"] += x["critical_findings"]
        g["high"] += x["high_findings"]
        g["medium"] += x["medium_findings"]
        g["_score_sum"] += x["compliance_score"]
    rank = {t: i for i, t in enumerate(SAM_LICENSE_METRICS)}
    by_metric_out = []
    for g in sorted(by_metric.values(), key=lambda g: (rank.get(g["license_metric"], 9), g["license_metric"])):
        g["score"] = round(g.pop("_score_sum") / g["entitlements"], 1) if g["entitlements"] else 100.0
        g["risk_grade"] = _sam_grade(g["score"], g["critical"], g["high"], g["medium"])
        for k in ("annual_spend_usd", "trueup_exposure_usd", "reclaimable_savings_usd"):
            g[k] = round(g[k], 2)
        by_metric_out.append(g)

    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "contract_id_filter": cid_filter or None,
        "license_metric_filter": metric_filter or None,
        "status_filter": status_filter or None,
        "trueup_only_filter": trueup_filter,
        "shelfware_only_filter": shelf_filter,
        "summary": {
            "total_entitlements": len(ents),
            "total_annual_spend_usd": round(sum(x["annual_spend_usd"] for x in ents), 2),
            "total_overdeployed_count": sum(1 for x in ents if x["overdeployed_units"] > 0),
            "total_overdeployed_units": sum(x["overdeployed_units"] for x in ents),
            "total_trueup_exposure_usd": round(sum(x["trueup_exposure_usd"] for x in ents), 2),
            "total_reclaimable_shelfware_savings_usd": round(sum(x["reclaimable_savings_usd"] for x in ents), 2),
            "active_vendor_audit_notices": sum(1 for x in ents if x["vendor_audit_notice"]),
            "copyleft_risk_count": sum(1 for x in ents if x["copyleft_risk_flag"]),
            "approaching_renewals_60d": sum(1 for x in ents if x["renewal_within_60d"]),
            "entitlements_passing": grades["PASS"],
            "entitlements_warning": grades["WARN"],
            "entitlements_failing": grades["FAIL"],
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
            "low_findings": low,
            "overall_sam_score": overall,
            "score": overall,
            "risk_grade": grade,
            "risk_level": _sam_risk_level(crit, high, med),
        },
        "by_license_metric": by_metric_out,
        "entitlements": ents,
        "findings": findings[:300],
        "remediation_plan": remediation,
        "references": SAM_REFERENCES,
        "calculation_notes": {
            "overdeployed_units": "max(0, deployed_units - entitled_units)",
            "trueup_exposure_usd": "round(overdeployed_units * unit_annual_cost_usd * trueup_penalty_multiplier, 2)",
            "idle_shelfware_units": "max(0, entitled_units - active_90d_units) when deployed_units <= entitled_units, otherwise max(0, deployed_units - active_90d_units)",
            "reclaimable_savings_usd": "round(max(0, entitled_units - active_90d_units) * unit_annual_cost_usd, 2)",
            "utilization_pct": "round(active_90d_units / entitled_units * 100, 1) when entitled_units > 0, otherwise 0.0",
            "annual_spend_usd": "round(entitled_units * unit_annual_cost_usd, 2)",
        },
    }


def _sam_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def render_sam_license_trueup_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive Software Asset Management, License True-Up, Shelfware Reclamation & Open-Source Copyleft Risk Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        f"**Risk grade {s['risk_grade']} ({s['overall_sam_score']}/100) \u2014 Risk level: {s['risk_level']}**",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Total entitlements | {s['total_entitlements']} |",
        f"| Total annual spend (USD) | {s['total_annual_spend_usd']:,.2f} |",
        f"| Over-deployed entitlements | {s['total_overdeployed_count']} |",
        f"| Over-deployed units | {s['total_overdeployed_units']} |",
        f"| Total true-up exposure (USD) | {s['total_trueup_exposure_usd']:,.2f} |",
        f"| Total reclaimable shelfware savings (USD) | {s['total_reclaimable_shelfware_savings_usd']:,.2f} |",
        f"| Active vendor audit notices | {s['active_vendor_audit_notices']} |",
        f"| Copyleft risk count | {s['copyleft_risk_count']} |",
        f"| Renewals expired or within 60 days | {s['approaching_renewals_60d']} |",
        f"| Entitlements PASS / WARN / FAIL | {s['entitlements_passing']} / {s['entitlements_warning']} / {s['entitlements_failing']} |",
        f"| Critical / High / Medium findings | {s['critical_findings']} / {s['high_findings']} / {s['medium_findings']} |",
        f"| Overall SAM score | {s['overall_sam_score']} ({s['risk_grade']}) |",
        "",
        "## By License Metric",
        "",
        "| License Metric | Entitlements | With Findings | Annual Spend (USD) | True-Up Exposure (USD) | Reclaimable (USD) | Critical | High | Medium | Score | Grade |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for g in rep["by_license_metric"]:
        lines.append(
            f"| {g['license_metric']} | {g['entitlements']} | {g['entitlements_with_findings']} | {g['annual_spend_usd']:,.2f} | "
            f"{g['trueup_exposure_usd']:,.2f} | {g['reclaimable_savings_usd']:,.2f} | {g['critical']} | {g['high']} | {g['medium']} | {g['score']} | {g['risk_grade']} |"
        )
    if not rep["by_license_metric"]:
        lines.append("| \u2014 | 0 | 0 | 0.00 | 0.00 | 0.00 | 0 | 0 | 0 | 100.0 | PASS |")
    lines.extend([
        "",
        "## Entitlements",
        "",
        "| Entitlement | Vendor | Product Suite | Metric | Entitled | Deployed | Active 90d | Utilization % | Over-Deployed | True-Up Exposure (USD) | Idle Shelfware | Reclaimable (USD) | Renewal | Audit Notice | Copyleft | ESI | SBOM | Score | Grade |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ])
    for x in rep["entitlements"]:
        lines.append(
            f"| {_sam_md(x['entitlement_code'])} | {_sam_md(x['vendor_name'])} | {_sam_md(x['product_suite'])} | {x['license_metric']} | "
            f"{x['entitled_units']} | {x['deployed_units']} | {x['active_90d_units']} | {x['utilization_pct']} | {x['overdeployed_units']} | "
            f"{x['trueup_exposure_usd']:,.2f} | {x['idle_shelfware_units']} | {x['reclaimable_savings_usd']:,.2f} | {x['ea_renewal_date'] or '\u2014'} | "
            f"{x['vendor_audit_notice']} | {x['copyleft_risk_flag']} | {x['federal_esi_compliant']} | {x['sbom_license_verified']} | "
            f"{x['compliance_score']} | {x['risk_grade']} |"
        )
    if not rep["entitlements"]:
        lines.append("| \u2014 | No entitlements recorded | | | | | | | | | | | | | | | | 100.0 | PASS |")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.extend(["| Severity | Code | Entitlement | Metric | Detail | Reference |", "| --- | --- | --- | --- | --- | --- |"])
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_sam_md(f['entitlement_code'])} | {f['license_metric']} | {_sam_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Entitlements meet the audited deployment, true-up, renewal, ESI, SBOM and utilization checks.")
    lines.extend(["", "## Remediation Checklist", ""])
    if rep["remediation_plan"]:
        for x in rep["remediation_plan"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## References", ""])
    for x in rep["references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/sam-license-trueup-audit")
def api_contracts_sam_license_trueup_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_sam_license_trueup_audit(
        license_metric=p.get("license_metric") or "", status=p.get("status") or "",
        trueup_only=p.get("trueup_only"), shelfware_only=p.get("shelfware_only"), contract_id=cid,
    )
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_sam_license_trueup_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-sam-license-trueup-audit.md"'},
        )
    return JSONResponse(rep)


CYBER_INSURANCE_POLICY_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_cyber_insurance_policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_code TEXT UNIQUE NOT NULL,
    carrier_name TEXT NOT NULL,
    policy_tier TEXT NOT NULL,
    contract_id INTEGER,
    annual_premium_usd REAL NOT NULL DEFAULT 0.0,
    aggregate_limit_usd REAL NOT NULL DEFAULT 0.0,
    ransomware_sublimit_usd REAL NOT NULL DEFAULT 0.0,
    retention_deductible_usd REAL NOT NULL DEFAULT 0.0,
    contractual_liability_cap_usd REAL NOT NULL DEFAULT 0.0,
    mfa_warranty_met INTEGER NOT NULL DEFAULT 1,
    edr_warranty_met INTEGER NOT NULL DEFAULT 1,
    immutable_backup_warranty_met INTEGER NOT NULL DEFAULT 1,
    war_exclusion_carveout_verified INTEGER NOT NULL DEFAULT 1,
    far_52_228_5_coi_on_file INTEGER NOT NULL DEFAULT 1,
    breach_notice_sla_hours INTEGER NOT NULL DEFAULT 72,
    renewal_date TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""


CYBER_INS_TIERS = ("primary_cyber", "excess_cyber", "tech_eo", "defense_special_risk", "incident_retainer", "saas_indemnity_pool")


CYBER_INS_STATUSES = ("active", "expiring", "lapsed", "under_review")


CYBER_INS_GRADES = ("PASS", "WARN", "FAIL")


CYBER_INS_GAP_CRITICAL_USD = 2000000.0


CYBER_INS_RANSOM_MIN_PCT = 25.0


CYBER_INS_REFERENCES = [
    {"citation": "FAR 52.228-5 Insurance \u2014 Work on a Government Installation", "title": "Insurance - Work on a Government Installation", "relevance": "Contractor insurance requirements and certificates of insurance on file before work begins on a Government installation"},
    {"citation": "DFARS 252.204-7012 Cyber Incident Reporting", "title": "Safeguarding Defense Information and Cyber Incident Reporting", "relevance": "Safeguarding obligations and rapid reporting of cyber incidents affecting defense information on contractor systems"},
    {"citation": "CIRCIA 72-Hour Cyber Incident Notification", "title": "Cyber Incident Reporting for Critical Infrastructure Act of 2022", "relevance": "Notification of substantial cyber incidents within 72 hours and ransomware payments within 24 hours"},
    {"citation": "NIST CSF 2.0 GV.RM-05 Risk Transfer", "title": "The NIST Cybersecurity Framework (CSF) 2.0 - Govern, Risk Management Strategy", "relevance": "Lines of communication for risk transfer, including cyber insurance, are established and agreed across the organization"},
]


CYBER_INS_REMEDIATION = {
    "policy_lapsed_or_expired": ("Bind replacement or renewed cyber insurance immediately and confirm continuity of the insured period with the broker", "NIST CSF 2.0 GV.RM-05 Risk Transfer"),
    "underwriting_warranty_drift": ("Restore the MFA, EDR and immutable backup controls attested in the underwriting warranty and document evidence for the carrier before the next claim", "NIST CSF 2.0 GV.RM-05 Risk Transfer"),
    "uninsured_gap_critical": ("Raise the aggregate limit or negotiate a lower contractual liability cap so the uninsured gap falls below $2,000,000", "NIST CSF 2.0 GV.RM-05 Risk Transfer"),
    "uninsured_gap": ("Close the gap between the contractual liability cap and the aggregate policy limit through an excess layer or a cap renegotiation", "NIST CSF 2.0 GV.RM-05 Risk Transfer"),
    "war_exclusion_carveout_unverified": ("Obtain and verify the war and cyber-operation exclusion carve-out endorsement from the carrier", "NIST CSF 2.0 GV.RM-05 Risk Transfer"),
    "far_coi_missing": ("Obtain the certificate of insurance required by FAR 52.228-5 and place it on file with the Contracting Officer", "FAR 52.228-5 Insurance \u2014 Work on a Government Installation"),
    "renewal_within_45d": ("Start the renewal submission now, refresh the security control attestations and bind before the renewal date", "NIST CSF 2.0 GV.RM-05 Risk Transfer"),
    "ransomware_sublimit_low": ("Negotiate a ransomware sublimit of at least 25% of the aggregate limit or add a dedicated extortion layer", "DFARS 252.204-7012 Cyber Incident Reporting"),
    "breach_notice_sla_over_72h": ("Amend the breach notice window to 72 hours or less to align with CIRCIA and DFARS incident reporting timelines", "CIRCIA 72-Hour Cyber Incident Notification"),
    "renewal_within_90d": ("Schedule the renewal review and gather updated underwriting questionnaire evidence", "NIST CSF 2.0 GV.RM-05 Risk Transfer"),
}


CYBER_INS_ORDER = list(CYBER_INS_REMEDIATION)


def ensure_cyber_insurance_policy_table() -> None:
    try:
        with conn() as c:
            c.executescript(CYBER_INSURANCE_POLICY_SCHEMA)
    except Exception:
        pass


def _ci_ins_float(v, default: float = 0.0) -> float:
    try:
        return float(v if v is not None and v != "" else default)
    except (TypeError, ValueError):
        return default


def _ci_ins_grade(score: float, crit: int, high: int) -> str:
    if crit > 0 or score < 60.0:
        return "FAIL"
    if score < 85.0 or high > 0:
        return "WARN"
    return "PASS"


def _ci_ins_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def build_cyber_insurance_liability_audit(policy_tier: str = "", status: str = "", warranty_drift_only=None, uninsured_gap_only=None, contract_id: int = 0) -> dict:
    """Audit enterprise and GovCon cyber insurance policies, contractual liability caps and underwriting warranty attestations."""
    ensure_cyber_insurance_policy_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    tier_filter = str(policy_tier or "").strip().lower().replace("-", "_").replace(" ", "_")
    if tier_filter not in CYBER_INS_TIERS:
        tier_filter = ""
    status_filter = str(status or "").strip().lower().replace("-", "_").replace(" ", "_")
    if status_filter not in CYBER_INS_STATUSES:
        status_filter = ""
    drift_filter = _vt_bool_filter(warranty_drift_only) == 1
    gap_filter = _vt_bool_filter(uninsured_gap_only) == 1
    cid_filter = max(0, _ci_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, policy_code, carrier_name, policy_tier, contract_id, annual_premium_usd, aggregate_limit_usd, "
        "ransomware_sublimit_usd, retention_deductible_usd, contractual_liability_cap_usd, mfa_warranty_met, "
        "edr_warranty_met, immutable_backup_warranty_met, war_exclusion_carveout_verified, far_52_228_5_coi_on_file, "
        "breach_notice_sla_hours, renewal_date, status, notes, created_at, updated_at "
        "FROM k_cyber_insurance_policies ORDER BY policy_code, id"
    )
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if tier_filter:
        rows = [r for r in rows if str(r.get("policy_tier") or "").strip().lower() == tier_filter]
    if status_filter:
        rows = [r for r in rows if str(r.get("status") or "").strip().lower() == status_filter]

    findings: list[dict] = []
    policies: list[dict] = []

    for r in rows:
        pid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid is not None else 0
        code = str(r.get("policy_code") or "").strip()
        carrier = str(r.get("carrier_name") or "").strip()
        tier = str(r.get("policy_tier") or "").strip().lower()
        st = str(r.get("status") or "").strip().lower()
        premium = max(0.0, _ci_ins_float(r.get("annual_premium_usd"), 0.0))
        agg = max(0.0, _ci_ins_float(r.get("aggregate_limit_usd"), 0.0))
        ransom = max(0.0, _ci_ins_float(r.get("ransomware_sublimit_usd"), 0.0))
        retention = max(0.0, _ci_ins_float(r.get("retention_deductible_usd"), 0.0))
        cap = max(0.0, _ci_ins_float(r.get("contractual_liability_cap_usd"), 0.0))
        mfa_ok = _bcp_flag(r.get("mfa_warranty_met"), 1)
        edr_ok = _bcp_flag(r.get("edr_warranty_met"), 1)
        backup_ok = _bcp_flag(r.get("immutable_backup_warranty_met"), 1)
        war_ok = _bcp_flag(r.get("war_exclusion_carveout_verified"), 1)
        coi_ok = _bcp_flag(r.get("far_52_228_5_coi_on_file"), 1)
        notice_h = _ci_int(r.get("breach_notice_sla_hours"), 72)
        renewal_raw = str(r.get("renewal_date") or "").strip()
        renewal = _vt_date(renewal_raw)
        label = f"{code} {carrier}".strip()
        row_findings: list[dict] = []

        gap = round(max(0.0, cap - agg), 2)
        ransom_ratio = round((ransom / agg) * 100.0, 2) if agg > 0 else 0.0
        days_to_renewal = (renewal - today).days if renewal is not None else None
        drift = (0 if mfa_ok else 1) + (0 if edr_ok else 1) + (0 if backup_ok else 1)

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "policy_id": pid, "policy_code": code, "carrier_name": carrier,
                "policy_tier": tier, "status": st, "contract_id": cid or None, "detail": detail,
                "clause": CYBER_INS_REMEDIATION[fcode][1],
            }
            findings.append(f)
            row_findings.append(f)

        if st == "lapsed" or (days_to_renewal is not None and days_to_renewal < 0):
            if st == "lapsed":
                add("CRITICAL", "policy_lapsed_or_expired", f"{label}: policy status is lapsed")
            else:
                add("CRITICAL", "policy_lapsed_or_expired", f"{label}: renewal date {renewal.isoformat()} passed {abs(days_to_renewal)} day(s) ago")
        if drift > 0:
            missing = [n for n, ok in (("MFA", mfa_ok), ("EDR", edr_ok), ("immutable backup", backup_ok)) if not ok]
            add("CRITICAL", "underwriting_warranty_drift", f"{label}: {drift} underwriting warranty attestation(s) not met ({', '.join(missing)})")
        if gap >= CYBER_INS_GAP_CRITICAL_USD:
            add("CRITICAL", "uninsured_gap_critical", f"{label}: contractual liability cap ${cap:,.2f} exceeds aggregate limit ${agg:,.2f} by ${gap:,.2f}")

        if 0 < gap < CYBER_INS_GAP_CRITICAL_USD:
            add("HIGH", "uninsured_gap", f"{label}: contractual liability cap ${cap:,.2f} exceeds aggregate limit ${agg:,.2f} by ${gap:,.2f}")
        if not war_ok:
            add("HIGH", "war_exclusion_carveout_unverified", f"{label}: war exclusion carve-out endorsement is not verified")
        if not coi_ok:
            add("HIGH", "far_coi_missing", f"{label}: FAR 52.228-5 certificate of insurance is not on file")
        if days_to_renewal is not None and 0 <= days_to_renewal <= 45:
            add("HIGH", "renewal_within_45d", f"{label}: renewal date {renewal.isoformat()} is within 45 days ({days_to_renewal} day(s))")

        if agg > 0 and ransom_ratio < CYBER_INS_RANSOM_MIN_PCT:
            add("MEDIUM", "ransomware_sublimit_low", f"{label}: ransomware sublimit ${ransom:,.2f} is {ransom_ratio}% of the aggregate limit, below 25%")
        if notice_h > 72:
            add("MEDIUM", "breach_notice_sla_over_72h", f"{label}: breach notice window of {notice_h} hours exceeds 72 hours")
        if days_to_renewal is not None and 46 <= days_to_renewal <= 90:
            add("MEDIUM", "renewal_within_90d", f"{label}: renewal date {renewal.isoformat()} is within 46-90 days ({days_to_renewal} day(s))")

        crit = sum(1 for f in row_findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in row_findings if f["severity"] == "HIGH")
        med = sum(1 for f in row_findings if f["severity"] == "MEDIUM")
        score = round(max(0.0, 100.0 - 25.0 * crit - 12.0 * high - 5.0 * med), 1)
        grade = _ci_ins_grade(score, crit, high)

        policies.append({
            "policy_id": pid, "contract_id": cid or None, "policy_code": code, "carrier_name": carrier,
            "policy_tier": tier, "status": st,
            "annual_premium_usd": round(premium, 2), "aggregate_limit_usd": round(agg, 2),
            "ransomware_sublimit_usd": round(ransom, 2), "retention_deductible_usd": round(retention, 2),
            "contractual_liability_cap_usd": round(cap, 2),
            "uninsured_gap_usd": gap, "ransomware_ratio_pct": ransom_ratio,
            "mfa_warranty_met": 1 if mfa_ok else 0, "edr_warranty_met": 1 if edr_ok else 0,
            "immutable_backup_warranty_met": 1 if backup_ok else 0, "warranty_drift_count": drift,
            "war_exclusion_carveout_verified": 1 if war_ok else 0, "far_52_228_5_coi_on_file": 1 if coi_ok else 0,
            "breach_notice_sla_hours": notice_h,
            "renewal_date": renewal_raw or None, "days_to_renewal": days_to_renewal,
            "notes": str(r.get("notes") or ""),
            "created_at": str(r.get("created_at") or "") or None, "updated_at": str(r.get("updated_at") or "") or None,
            "critical_findings": crit, "high_findings": high, "medium_findings": med,
            "compliance_score": score, "risk_grade": grade,
            "has_findings": bool(row_findings), "finding_codes": [f["code"] for f in row_findings],
        })

    if drift_filter:
        policies = [x for x in policies if x["warranty_drift_count"] > 0]
    if gap_filter:
        policies = [x for x in policies if x["uninsured_gap_usd"] > 0]
    keep = {x["policy_id"] for x in policies}
    findings = [f for f in findings if f["policy_id"] in keep]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["policy_code"], f["policy_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    average = round(sum(x["compliance_score"] for x in policies) / len(policies), 1) if policies else 100.0
    overall = _ci_ins_grade(average, crit, high)

    remediation = []
    for fcode in CYBER_INS_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = CYBER_INS_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "policies": sorted({h["policy_code"] or h["carrier_name"] for h in hits}),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "contract_id_filter": cid_filter or None,
        "policy_tier_filter": tier_filter or None,
        "status_filter": status_filter or None,
        "warranty_drift_only_filter": drift_filter,
        "uninsured_gap_only_filter": gap_filter,
        "summary": {
            "total_policies": len(policies),
            "pass_count": sum(1 for x in policies if x["risk_grade"] == "PASS"),
            "warn_count": sum(1 for x in policies if x["risk_grade"] == "WARN"),
            "fail_count": sum(1 for x in policies if x["risk_grade"] == "FAIL"),
            "overall_grade": overall,
            "average_score": average,
            "total_annual_premium_usd": round(sum(x["annual_premium_usd"] for x in policies), 2),
            "total_aggregate_limit_usd": round(sum(x["aggregate_limit_usd"] for x in policies), 2),
            "total_contractual_cap_usd": round(sum(x["contractual_liability_cap_usd"] for x in policies), 2),
            "total_uninsured_gap_usd": round(sum(x["uninsured_gap_usd"] for x in policies), 2),
            "warranty_drift_policies": sum(1 for x in policies if x["warranty_drift_count"] > 0),
            "expiring_within_45d": sum(1 for x in policies if x["days_to_renewal"] is not None and 0 <= x["days_to_renewal"] <= 45),
            "missing_far_coi_count": sum(1 for x in policies if not x["far_52_228_5_coi_on_file"]),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": sum(1 for f in findings if f["severity"] == "MEDIUM"),
        },
        "policies": policies,
        "findings": findings,
        "prioritized_remediation": remediation,
        "standards_references": [dict(x) for x in CYBER_INS_REFERENCES],
        "calculation_notes": [
            "uninsured_gap_usd = max(0, contractual_liability_cap_usd - aggregate_limit_usd)",
            "ransomware_ratio_pct = ransomware_sublimit_usd / aggregate_limit_usd * 100 when aggregate_limit_usd > 0, else 0",
            "warranty_drift_count = unmet MFA, EDR and immutable backup underwriting warranty attestations",
            "score = max(0, 100 - 25 * critical - 12 * high - 5 * medium); FAIL if any critical or score < 60, WARN if score < 85 or any high, else PASS",
        ],
    }


def render_cyber_insurance_liability_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive Cyber Insurance, Contractual Liability Cap & Underwriting Warranty Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        "## Summary",
        "",
        f"- Overall grade: **{s['overall_grade']}** (average score {s['average_score']})",
        f"- Policies audited: {s['total_policies']} (PASS {s['pass_count']}, WARN {s['warn_count']}, FAIL {s['fail_count']})",
        f"- Total annual premium: {_money(s['total_annual_premium_usd'])}",
        f"- Total aggregate limit: {_money(s['total_aggregate_limit_usd'])}",
        f"- Total contractual liability cap: {_money(s['total_contractual_cap_usd'])}",
        f"- Total uninsured gap: {_money(s['total_uninsured_gap_usd'])}",
        f"- Policies with underwriting warranty drift: {s['warranty_drift_policies']}",
        f"- Policies renewing within 45 days: {s['expiring_within_45d']}",
        f"- Policies missing the FAR 52.228-5 certificate of insurance: {s['missing_far_coi_count']}",
        "",
        "## Policies",
        "",
    ]
    if rep["policies"]:
        lines.append("| Policy | Carrier | Tier | Status | Aggregate Limit | Liability Cap | Uninsured Gap | Ransomware % | Warranty Drift | Days to Renewal | Score | Grade |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|")
        for x in rep["policies"]:
            d = x["days_to_renewal"] if x["days_to_renewal"] is not None else "n/a"
            lines.append(
                f"| {_ci_ins_md(x['policy_code'])} | {_ci_ins_md(x['carrier_name'])} | {x['policy_tier']} | {x['status']} | "
                f"{_money(x['aggregate_limit_usd'])} | {_money(x['contractual_liability_cap_usd'])} | {_money(x['uninsured_gap_usd'])} | "
                f"{x['ransomware_ratio_pct']} | {x['warranty_drift_count']} | {d} | {x['compliance_score']} | {x['risk_grade']} |"
            )
    else:
        lines.append("No policies matched the selected filters.")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.append("| Severity | Code | Policy | Tier | Detail | Reference |")
        lines.append("|---|---|---|---|---|---|")
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_ci_ins_md(f['policy_code'])} | {f['policy_tier']} | {_ci_ins_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Policies meet the audited limit, warranty, exclusion, certificate, notice and renewal checks.")
    lines.extend(["", "## Prioritized Remediation", ""])
    if rep["prioritized_remediation"]:
        for x in rep["prioritized_remediation"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## Standards References", ""])
    for x in rep["standards_references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/cyber-insurance-liability-audit")
def api_contracts_cyber_insurance_liability_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_cyber_insurance_liability_audit(
        policy_tier=p.get("policy_tier") or "", status=p.get("status") or "",
        warranty_drift_only=p.get("warranty_drift_only"), uninsured_gap_only=p.get("uninsured_gap_only"), contract_id=cid,
    )
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_cyber_insurance_liability_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-cyber-insurance-liability-audit.md"'},
        )
    return JSONResponse(rep)


SBOM_ATTESTATION_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_sbom_software_attestations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    artifact_code TEXT UNIQUE NOT NULL,
    product_name TEXT NOT NULL,
    vendor_name TEXT NOT NULL,
    release_version TEXT NOT NULL,
    contract_id INTEGER,
    sbom_format TEXT NOT NULL DEFAULT 'cyclonedx_1_5',
    sbom_generated_date TEXT,
    component_count INTEGER NOT NULL DEFAULT 0,
    kev_vuln_count INTEGER NOT NULL DEFAULT 0,
    critical_cve_count INTEGER NOT NULL DEFAULT 0,
    high_cve_count INTEGER NOT NULL DEFAULT 0,
    vex_statement_present INTEGER NOT NULL DEFAULT 1,
    eo14028_attestation_signed INTEGER NOT NULL DEFAULT 1,
    eo14028_attestation_expiry TEXT,
    slsa_provenance_level INTEGER NOT NULL DEFAULT 2,
    artifact_signature_verified INTEGER NOT NULL DEFAULT 1,
    ssdf_poam_open_count INTEGER NOT NULL DEFAULT 0,
    deployment_tier TEXT NOT NULL DEFAULT 'production',
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""


SBOM_FORMATS = ("cyclonedx_1_5", "spdx_2_3", "none")


SBOM_DEPLOYMENT_TIERS = ("mission_critical", "production", "internal", "staging")


SBOM_STATUSES = ("active", "remediation", "blocked", "retired")


SBOM_STALE_DAYS = 90


SBOM_ATTESTATION_EXPIRY_WINDOW_DAYS = 45


SBOM_REFERENCES = [
    {"citation": "EO 14028 Section 4 Enhancing Software Supply Chain Security", "title": "Executive Order 14028 on Improving the Nation's Cybersecurity, Section 4", "relevance": "Secure software development practices, software bill of materials and artifact integrity for software sold to the Federal Government"},
    {"citation": "OMB M-22-18 & M-23-16 Software Self-Attestation", "title": "Enhancing the Security of the Software Supply Chain through Secure Software Development Practices", "relevance": "Producer self-attestation to secure software development practices, retained artifacts such as SBOMs, and agency collection of attestations or POA&M"},
    {"citation": "NIST SP 800-218 Secure Software Development Framework (SSDF)", "title": "Secure Software Development Framework (SSDF) Version 1.1", "relevance": "Practices for protecting software, producing well-secured software, responding to vulnerabilities and maintaining provenance and integrity"},
    {"citation": "NTIA / CISA Minimum Elements for an SBOM (CycloneDX / SPDX)", "title": "The Minimum Elements For a Software Bill of Materials (SBOM)", "relevance": "Machine-readable SBOM formats (CycloneDX, SPDX), component inventory, freshness, known vulnerabilities and VEX exploitability statements"},
]


SBOM_REMEDIATION = {
    "kev_vulnerability_present": ("Isolate or patch the affected release, remediate every CISA KEV vulnerability and publish an updated SBOM and VEX statement", "CISA Known Exploited Vulnerabilities Catalog"),
    "missing_machine_readable_sbom": ("Generate a current machine-readable SBOM in CycloneDX 1.5 or SPDX 2.3 with the NTIA minimum elements and record its generation date", "NTIA / CISA Minimum Elements for an SBOM (CycloneDX / SPDX)"),
    "eo14028_attestation_missing_or_expired": ("Complete and sign the EO 14028 / OMB M-22-18 software producer self-attestation, or renew the expired attestation, and retain the supporting artifacts", "OMB M-22-18 & M-23-16 Software Self-Attestation"),
    "artifact_signature_unverified": ("Sign the release artifact with the approved signing key, verify the signature and provenance before deployment and record the verification", "EO 14028 Section 4 Enhancing Software Supply Chain Security"),
    "unpatched_critical_cves": ("Patch or upgrade the third-party dependencies with Critical CVEs, or document a VEX justification, and regenerate the SBOM", "NIST SP 800-218 Secure Software Development Framework (SSDF)"),
    "stale_sbom": ("Regenerate the SBOM for the deployed release so it is no more than 90 days old", "NTIA / CISA Minimum Elements for an SBOM (CycloneDX / SPDX)"),
    "slsa_provenance_below_level_2": ("Move the build to a hosted build platform with signed provenance to reach SLSA build provenance Level 2 or higher", "NIST SP 800-218 Secure Software Development Framework (SSDF)"),
    "eo14028_attestation_expiring_within_45d": ("Start the EO 14028 self-attestation renewal now and re-sign before the current attestation expires", "OMB M-22-18 & M-23-16 Software Self-Attestation"),
    "missing_vex_statement": ("Publish a VEX statement that records the exploitability status of known vulnerabilities in the release", "NTIA / CISA Minimum Elements for an SBOM (CycloneDX / SPDX)"),
    "elevated_high_cve_backlog": ("Work down the backlog of 5 or more High CVEs in third-party dependencies and track each item to closure", "NIST SP 800-218 Secure Software Development Framework (SSDF)"),
    "open_ssdf_poam": ("Close the open NIST SP 800-218 SSDF POA&M items or update their milestones and evidence", "OMB M-22-18 & M-23-16 Software Self-Attestation"),
}


SBOM_ORDER = list(SBOM_REMEDIATION)


def ensure_sbom_software_attestation_table() -> None:
    try:
        with conn() as c:
            c.executescript(SBOM_ATTESTATION_SCHEMA)
    except Exception:
        pass


def _sbom_grade(score: float, crit: int, high: int) -> str:
    if crit > 0 or score < 60.0:
        return "FAIL"
    if score < 85.0 or high > 0:
        return "WARN"
    return "PASS"


def _sbom_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def build_sbom_eo14028_assurance_audit(deployment_tier: str = "", status: str = "", sbom_format: str = "", kev_only=None, unattested_only=None, contract_id: int = 0) -> dict:
    """Audit enterprise and GovCon software supply-chain SBOMs, EO 14028 / OMB M-22-18 / M-23-16 self-attestations and NIST SSDF software assurance."""
    ensure_sbom_software_attestation_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    tier_filter = str(deployment_tier or "").strip().lower().replace("-", "_").replace(" ", "_")
    if tier_filter not in SBOM_DEPLOYMENT_TIERS:
        tier_filter = ""
    status_filter = str(status or "").strip().lower().replace("-", "_").replace(" ", "_")
    if status_filter not in SBOM_STATUSES:
        status_filter = ""
    format_filter = str(sbom_format or "").strip().lower().replace("-", "_").replace(" ", "_").replace(".", "_")
    if format_filter not in SBOM_FORMATS:
        format_filter = ""
    kev_filter = _vt_bool_filter(kev_only) == 1
    unattested_filter = _vt_bool_filter(unattested_only) == 1
    cid_filter = max(0, _ci_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, artifact_code, product_name, vendor_name, release_version, contract_id, sbom_format, sbom_generated_date, "
        "component_count, kev_vuln_count, critical_cve_count, high_cve_count, vex_statement_present, eo14028_attestation_signed, "
        "eo14028_attestation_expiry, slsa_provenance_level, artifact_signature_verified, ssdf_poam_open_count, deployment_tier, "
        "status, notes, created_at, updated_at FROM k_sbom_software_attestations ORDER BY artifact_code, id"
    )
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if tier_filter:
        rows = [r for r in rows if str(r.get("deployment_tier") or "").strip().lower() == tier_filter]
    if status_filter:
        rows = [r for r in rows if str(r.get("status") or "").strip().lower() == status_filter]
    if format_filter:
        rows = [r for r in rows if str(r.get("sbom_format") or "").strip().lower() == format_filter]

    findings: list[dict] = []
    artifacts: list[dict] = []

    for r in rows:
        aid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid is not None else 0
        code = str(r.get("artifact_code") or "").strip()
        product = str(r.get("product_name") or "").strip()
        vendor = str(r.get("vendor_name") or "").strip()
        version = str(r.get("release_version") or "").strip()
        fmt_sbom = str(r.get("sbom_format") or "").strip().lower()
        tier = str(r.get("deployment_tier") or "").strip().lower()
        st = str(r.get("status") or "").strip().lower()
        components = max(0, _ci_int(r.get("component_count"), 0))
        kev = max(0, _ci_int(r.get("kev_vuln_count"), 0))
        crit_cve = max(0, _ci_int(r.get("critical_cve_count"), 0))
        high_cve = max(0, _ci_int(r.get("high_cve_count"), 0))
        vex_ok = _bcp_flag(r.get("vex_statement_present"), 1)
        signed = _bcp_flag(r.get("eo14028_attestation_signed"), 1)
        slsa = _ci_int(r.get("slsa_provenance_level"), 2)
        sig_ok = _bcp_flag(r.get("artifact_signature_verified"), 1)
        poam = max(0, _ci_int(r.get("ssdf_poam_open_count"), 0))
        gen_raw = str(r.get("sbom_generated_date") or "").strip()
        gen = _vt_date(gen_raw)
        exp_raw = str(r.get("eo14028_attestation_expiry") or "").strip()
        exp = _vt_date(exp_raw)
        label = f"{code} {product}".strip()
        row_findings: list[dict] = []

        sbom_age_days = (today - gen).days if gen is not None else None
        days_to_expiry = (exp - today).days if exp is not None else None
        missing_sbom = fmt_sbom == "none" or sbom_age_days is None
        expired = days_to_expiry is not None and days_to_expiry < 0
        unattested = (not signed) or expired
        stale = sbom_age_days is not None and sbom_age_days > SBOM_STALE_DAYS

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "artifact_id": aid, "artifact_code": code, "product_name": product,
                "vendor_name": vendor, "release_version": version, "deployment_tier": tier, "status": st,
                "contract_id": cid or None, "detail": detail, "clause": SBOM_REMEDIATION[fcode][1],
            }
            findings.append(f)
            row_findings.append(f)

        if kev > 0:
            add("CRITICAL", "kev_vulnerability_present", f"{label}: {kev} active CISA KEV vulnerability(ies) in the software supply chain")
        if missing_sbom:
            if fmt_sbom == "none":
                add("CRITICAL", "missing_machine_readable_sbom", f"{label}: no machine-readable CycloneDX/SPDX SBOM is recorded")
            else:
                add("CRITICAL", "missing_machine_readable_sbom", f"{label}: SBOM generation date is missing or invalid")
        if unattested:
            if not signed:
                add("CRITICAL", "eo14028_attestation_missing_or_expired", f"{label}: EO 14028 / OMB M-22-18 CISA self-attestation is not signed")
            else:
                add("CRITICAL", "eo14028_attestation_missing_or_expired", f"{label}: EO 14028 / OMB M-22-18 CISA self-attestation expired on {exp.isoformat()} ({abs(days_to_expiry)} day(s) ago)")
        if not sig_ok:
            add("CRITICAL", "artifact_signature_unverified", f"{label}: cryptographic release signature is unverified")

        if crit_cve > 0:
            add("HIGH", "unpatched_critical_cves", f"{label}: {crit_cve} unpatched Critical CVE(s) in third-party dependencies")
        if stale:
            add("HIGH", "stale_sbom", f"{label}: SBOM generated {gen.isoformat()} is {sbom_age_days} days old, older than 90 days")
        if slsa < 2:
            add("HIGH", "slsa_provenance_below_level_2", f"{label}: SLSA build provenance level {slsa} is below Level 2")
        if days_to_expiry is not None and 0 <= days_to_expiry <= SBOM_ATTESTATION_EXPIRY_WINDOW_DAYS:
            add("HIGH", "eo14028_attestation_expiring_within_45d", f"{label}: EO 14028 self-attestation expires on {exp.isoformat()} within 45 days ({days_to_expiry} day(s))")

        if not vex_ok:
            add("MEDIUM", "missing_vex_statement", f"{label}: VEX exploitability assessment is missing")
        if high_cve >= 5:
            add("MEDIUM", "elevated_high_cve_backlog", f"{label}: elevated backlog of {high_cve} High CVE(s)")
        if poam > 0:
            add("MEDIUM", "open_ssdf_poam", f"{label}: {poam} open NIST SP 800-218 SSDF POA&M item(s)")

        crit = sum(1 for f in row_findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in row_findings if f["severity"] == "HIGH")
        med = sum(1 for f in row_findings if f["severity"] == "MEDIUM")
        score = round(max(0.0, 100.0 - 25.0 * crit - 12.0 * high - 5.0 * med), 1)
        grade = _sbom_grade(score, crit, high)

        artifacts.append({
            "artifact_id": aid, "contract_id": cid or None, "artifact_code": code, "product_name": product,
            "vendor_name": vendor, "release_version": version, "deployment_tier": tier, "status": st,
            "sbom_format": fmt_sbom, "sbom_generated_date": gen_raw or None, "sbom_age_days": sbom_age_days,
            "component_count": components, "kev_vuln_count": kev, "critical_cve_count": crit_cve, "high_cve_count": high_cve,
            "vex_statement_present": 1 if vex_ok else 0,
            "eo14028_attestation_signed": 1 if signed else 0,
            "eo14028_attestation_expiry": exp_raw or None, "days_to_attestation_expiry": days_to_expiry,
            "slsa_provenance_level": slsa, "artifact_signature_verified": 1 if sig_ok else 0,
            "ssdf_poam_open_count": poam,
            "missing_sbom": missing_sbom, "unattested": unattested, "stale_sbom": stale,
            "notes": str(r.get("notes") or ""),
            "created_at": str(r.get("created_at") or "") or None, "updated_at": str(r.get("updated_at") or "") or None,
            "critical_findings": crit, "high_findings": high, "medium_findings": med,
            "compliance_score": score, "risk_grade": grade,
            "has_findings": bool(row_findings), "finding_codes": [f["code"] for f in row_findings],
        })

    if kev_filter:
        artifacts = [x for x in artifacts if x["kev_vuln_count"] > 0]
    if unattested_filter:
        artifacts = [x for x in artifacts if x["unattested"]]
    keep = {x["artifact_id"] for x in artifacts}
    findings = [f for f in findings if f["artifact_id"] in keep]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["artifact_code"], f["artifact_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    average = round(sum(x["compliance_score"] for x in artifacts) / len(artifacts), 1) if artifacts else 100.0
    overall = _sbom_grade(average, crit, high)

    remediation = []
    for fcode in SBOM_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = SBOM_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "artifacts": sorted({h["artifact_code"] or h["product_name"] for h in hits}),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "filters": {
            "deployment_tier": tier_filter or None,
            "status": status_filter or None,
            "sbom_format": format_filter or None,
            "kev_only": kev_filter,
            "unattested_only": unattested_filter,
            "contract_id": cid_filter or None,
        },
        "summary": {
            "total_artifacts": len(artifacts),
            "pass_count": sum(1 for x in artifacts if x["risk_grade"] == "PASS"),
            "warn_count": sum(1 for x in artifacts if x["risk_grade"] == "WARN"),
            "fail_count": sum(1 for x in artifacts if x["risk_grade"] == "FAIL"),
            "overall_grade": overall,
            "average_score": average,
            "total_components": sum(x["component_count"] for x in artifacts),
            "total_kev_vulns": sum(x["kev_vuln_count"] for x in artifacts),
            "total_critical_cves": sum(x["critical_cve_count"] for x in artifacts),
            "total_high_cves": sum(x["high_cve_count"] for x in artifacts),
            "missing_sbom_count": sum(1 for x in artifacts if x["missing_sbom"]),
            "unattested_count": sum(1 for x in artifacts if x["unattested"]),
            "unsigned_count": sum(1 for x in artifacts if not x["artifact_signature_verified"]),
            "stale_sbom_count": sum(1 for x in artifacts if x["stale_sbom"]),
            "open_ssdf_poam_total": sum(x["ssdf_poam_open_count"] for x in artifacts),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "artifacts": artifacts,
        "findings": findings,
        "prioritized_remediation": remediation,
        "calculation_notes": [
            "sbom_age_days = local date.today() - sbom_generated_date, or null when the date is missing or invalid",
            "days_to_attestation_expiry = eo14028_attestation_expiry - local date.today(), or null when the date is missing or invalid",
            "missing SBOM = sbom_format is none or sbom_age_days is null; stale SBOM = sbom_age_days > 90",
            "unattested = EO 14028 self-attestation not signed or days_to_attestation_expiry < 0",
            "score = max(0, 100 - 25 * critical - 12 * high - 5 * medium); FAIL if any critical or score < 60, WARN if score < 85 or any high, else PASS",
            "overall_grade applies the same grade rule to average_score and the findings across the filtered artifacts",
        ],
        "standards_references": [dict(x) for x in SBOM_REFERENCES],
    }


def render_sbom_eo14028_assurance_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive SBOM, EO 14028 Self-Attestation & NIST SSDF Software Assurance Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        "## Summary",
        "",
        f"- Overall grade: **{s['overall_grade']}** (average score {s['average_score']})",
        f"- Artifacts audited: {s['total_artifacts']} (PASS {s['pass_count']}, WARN {s['warn_count']}, FAIL {s['fail_count']})",
        f"- Findings: Critical {s['critical_findings']}, High {s['high_findings']}, Medium {s['medium_findings']}",
        f"- Total SBOM components: {s['total_components']}",
        f"- Active CISA KEV vulnerabilities: {s['total_kev_vulns']}",
        f"- Critical CVEs: {s['total_critical_cves']}; High CVEs: {s['total_high_cves']}",
        f"- Artifacts missing a machine-readable SBOM: {s['missing_sbom_count']}",
        f"- Artifacts with a missing or expired EO 14028 self-attestation: {s['unattested_count']}",
        f"- Artifacts with an unverified release signature: {s['unsigned_count']}",
        f"- Artifacts with a stale SBOM (older than 90 days): {s['stale_sbom_count']}",
        f"- Open NIST SSDF POA&M items: {s['open_ssdf_poam_total']}",
        "",
        "## Artifacts",
        "",
    ]
    if rep["artifacts"]:
        lines.append("| Artifact | Product | Vendor | Version | Tier | Status | SBOM Format | SBOM Age (days) | KEV | Critical CVEs | High CVEs | SLSA | Days to Attestation Expiry | Score | Grade |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for x in rep["artifacts"]:
            age = x["sbom_age_days"] if x["sbom_age_days"] is not None else "n/a"
            dte = x["days_to_attestation_expiry"] if x["days_to_attestation_expiry"] is not None else "n/a"
            lines.append(
                f"| {_sbom_md(x['artifact_code'])} | {_sbom_md(x['product_name'])} | {_sbom_md(x['vendor_name'])} | {_sbom_md(x['release_version'])} | "
                f"{x['deployment_tier']} | {x['status']} | {x['sbom_format']} | {age} | {x['kev_vuln_count']} | {x['critical_cve_count']} | "
                f"{x['high_cve_count']} | {x['slsa_provenance_level']} | {dte} | {x['compliance_score']} | {x['risk_grade']} |"
            )
    else:
        lines.append("No artifacts matched the selected filters.")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.append("| Severity | Code | Artifact | Tier | Detail | Reference |")
        lines.append("|---|---|---|---|---|---|")
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_sbom_md(f['artifact_code'])} | {f['deployment_tier']} | {_sbom_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Artifacts meet the audited SBOM, KEV, self-attestation, signature, provenance, VEX and SSDF checks.")
    lines.extend(["", "## Prioritized Remediation", ""])
    if rep["prioritized_remediation"]:
        for x in rep["prioritized_remediation"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## Standards References", ""])
    for x in rep["standards_references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/sbom-eo14028-assurance-audit")
def api_contracts_sbom_eo14028_assurance_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_sbom_eo14028_assurance_audit(
        deployment_tier=p.get("deployment_tier") or "", status=p.get("status") or "", sbom_format=p.get("sbom_format") or "",
        kev_only=p.get("kev_only"), unattested_only=p.get("unattested_only"), contract_id=cid,
    )
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_sbom_eo14028_assurance_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-sbom-eo14028-assurance-audit.md"'},
        )
    return JSONResponse(rep)



NISPOM_FCL_FACILITY_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_nispom_fcl_facilities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    facility_code TEXT UNIQUE NOT NULL,
    facility_name TEXT NOT NULL,
    cage_code TEXT NOT NULL,
    facility_type TEXT NOT NULL,
    clearance_level TEXT NOT NULL,
    contract_id INTEGER,
    fcl_status TEXT NOT NULL DEFAULT 'active',
    fso_certified INTEGER NOT NULL DEFAULT 1,
    kmp_vetted_complete INTEGER NOT NULL DEFAULT 1,
    last_dcsa_sva_date TEXT,
    dcsa_sva_rating TEXT NOT NULL DEFAULT 'satisfactory',
    ul2050_alarm_certified INTEGER NOT NULL DEFAULT 1,
    icd705_accreditation_expiry TEXT,
    last_badge_reconciliation_date TEXT,
    terminated_badge_overdue_count INTEGER NOT NULL DEFAULT 0,
    unescorted_visitor_exceptions INTEGER NOT NULL DEFAULT 0,
    nsa_epl_media_destruction_verified INTEGER NOT NULL DEFAULT 1,
    annual_security_briefing_pct REAL NOT NULL DEFAULT 100.0,
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""


NISPOM_FACILITY_TYPES = ("hq_fcl_campus", "scif_annex", "datacenter", "classified_lab", "field_office", "commercial_ops")


NISPOM_CLEARANCE_LEVELS = ("top_secret_sci", "top_secret", "secret", "confidential", "unclassified_dc")


NISPOM_FACILITY_STATUSES = ("active", "remediation", "restricted", "decommissioned")


NISPOM_CLASSIFIED_LEVELS = ("top_secret_sci", "top_secret", "secret")


NISPOM_FCL_AT_RISK_STATUSES = ("suspended", "invalidation_pending")


NISPOM_REFERENCES = [
    {"citation": "32 CFR Part 117 NISPOM Facility Clearance & Safeguarding", "title": "National Industrial Security Program Operating Manual", "relevance": "Facility clearance eligibility, key management personnel, security reviews, classified safeguarding and security education for cleared contractors"},
    {"citation": "ICD 705 Sensitive Compartmented Information Facilities (SCIF)", "title": "Intelligence Community Directive 705 - Sensitive Compartmented Information Facilities", "relevance": "Physical and technical security standards and accreditation of facilities that store, process or discuss SCI"},
    {"citation": "ISO/IEC 27001 Annex A.7 Physical Security Controls", "title": "ISO/IEC 27001:2022 Annex A.7 Physical Controls", "relevance": "Physical security perimeters, entry controls, securing offices and protecting equipment against physical and environmental threats"},
    {"citation": "SOC 2 CC6.4 Physical Access Restrictions", "title": "AICPA Trust Services Criteria CC6.4", "relevance": "The entity restricts physical access to facilities and protected information assets to authorized personnel"},
]


NISPOM_REMEDIATION = {
    "fcl_suspended_or_unsatisfactory": ("Engage the cognizant security agency to resolve the facility clearance suspension, pending invalidation or Unsatisfactory security vulnerability assessment rating and submit a corrective action plan", "32 CFR Part 117 NISPOM Facility Clearance & Safeguarding"),
    "terminated_badge_not_revoked_24h": ("Revoke every badge held by terminated personnel immediately, disable the associated physical access credentials and document the 24-hour revocation SLA", "SOC 2 CC6.4 Physical Access Restrictions"),
    "icd705_accreditation_expired": ("Suspend SCI operations in the affected space or obtain a documented waiver, then complete ICD 705 re-accreditation with the accrediting official", "ICD 705 Sensitive Compartmented Information Facilities (SCIF)"),
    "ul2050_alarm_cert_missing": ("Install or recertify the UL 2050 intrusion detection alarm system for the classified facility and retain the certificate", "32 CFR Part 117 NISPOM Facility Clearance & Safeguarding"),
    "dcsa_sva_marginal": ("Close the deficiencies cited in the Marginal DCSA security vulnerability assessment and request a follow-up review", "32 CFR Part 117 NISPOM Facility Clearance & Safeguarding"),
    "fso_or_kmp_vetting_incomplete": ("Complete Facility Security Officer certification and vet all Key Management Personnel, then update the key management personnel list", "32 CFR Part 117 NISPOM Facility Clearance & Safeguarding"),
    "unescorted_visitor_exceptions": ("Investigate unescorted visitor access log exceptions, escort or remove the visitors and retrain reception and escort staff", "ISO/IEC 27001 Annex A.7 Physical Security Controls"),
    "icd705_accreditation_expiring_60d": ("Schedule the ICD 705 SCIF re-accreditation inspection before the current accreditation expires", "ICD 705 Sensitive Compartmented Information Facilities (SCIF)"),
    "badge_reconciliation_overdue": ("Perform the quarterly physical badge reconciliation now and reconcile active badges against the current personnel roster", "SOC 2 CC6.4 Physical Access Restrictions"),
    "nsa_epl_media_destruction_unverified": ("Verify that classified media destruction uses NSA/CSS Evaluated Products List equipment or approved destruction services and retain the audit record", "32 CFR Part 117 NISPOM Facility Clearance & Safeguarding"),
    "annual_security_briefing_below_95": ("Complete overdue annual NISPOM security briefings until completion reaches at least 95% of cleared personnel", "32 CFR Part 117 NISPOM Facility Clearance & Safeguarding"),
    "dcsa_sva_older_than_12_months": ("Request or prepare for the next DCSA security vulnerability assessment and complete the annual self-inspection", "32 CFR Part 117 NISPOM Facility Clearance & Safeguarding"),
}


NISPOM_ORDER = list(NISPOM_REMEDIATION)


def ensure_nispom_fcl_facility_table() -> None:
    try:
        with conn() as c:
            c.executescript(NISPOM_FCL_FACILITY_SCHEMA)
    except Exception:
        pass


def _nispom_grade(score: float, crit: int, high: int) -> str:
    if crit > 0 or score < 60.0:
        return "FAIL"
    if score < 85.0 or high > 0:
        return "WARN"
    return "PASS"


def _nispom_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def _nispom_norm(v) -> str:
    return str(v or "").strip().lower().replace("-", "_").replace(" ", "_")


def build_nispom_fcl_physical_audit(facility_type: str = "", clearance_level: str = "", status: str = "", fcl_risk_only=None, badge_exception_only=None, contract_id: int = 0) -> dict:
    """Audit enterprise and GovCon physical security, NISPOM facility clearances, ICD 705 SCIF accreditation and badge access."""
    ensure_nispom_fcl_facility_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    type_filter = _nispom_norm(facility_type)
    if type_filter not in NISPOM_FACILITY_TYPES:
        type_filter = ""
    level_filter = _nispom_norm(clearance_level)
    if level_filter not in NISPOM_CLEARANCE_LEVELS:
        level_filter = ""
    status_filter = _nispom_norm(status)
    if status_filter not in NISPOM_FACILITY_STATUSES:
        status_filter = ""
    fcl_filter = _vt_bool_filter(fcl_risk_only) == 1
    badge_filter = _vt_bool_filter(badge_exception_only) == 1
    cid_filter = max(0, _ci_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, facility_code, facility_name, cage_code, facility_type, clearance_level, contract_id, fcl_status, "
        "fso_certified, kmp_vetted_complete, last_dcsa_sva_date, dcsa_sva_rating, ul2050_alarm_certified, "
        "icd705_accreditation_expiry, last_badge_reconciliation_date, terminated_badge_overdue_count, "
        "unescorted_visitor_exceptions, nsa_epl_media_destruction_verified, annual_security_briefing_pct, "
        "status, notes, created_at, updated_at "
        "FROM k_nispom_fcl_facilities ORDER BY facility_code, id"
    )
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if type_filter:
        rows = [r for r in rows if _nispom_norm(r.get("facility_type")) == type_filter]
    if level_filter:
        rows = [r for r in rows if _nispom_norm(r.get("clearance_level")) == level_filter]
    if status_filter:
        rows = [r for r in rows if _nispom_norm(r.get("status")) == status_filter]

    findings: list[dict] = []
    facilities: list[dict] = []

    for r in rows:
        fid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid is not None else 0
        code = str(r.get("facility_code") or "").strip()
        name = str(r.get("facility_name") or "").strip()
        ftype = _nispom_norm(r.get("facility_type"))
        level = _nispom_norm(r.get("clearance_level"))
        fcl = _nispom_norm(r.get("fcl_status")) or "active"
        rating = _nispom_norm(r.get("dcsa_sva_rating")) or "satisfactory"
        st = _nispom_norm(r.get("status")) or "active"
        fso_ok = _bcp_flag(r.get("fso_certified"), 1)
        kmp_ok = _bcp_flag(r.get("kmp_vetted_complete"), 1)
        ul_ok = _bcp_flag(r.get("ul2050_alarm_certified"), 1)
        epl_ok = _bcp_flag(r.get("nsa_epl_media_destruction_verified"), 1)
        term_badges = max(0, _ci_int(r.get("terminated_badge_overdue_count"), 0))
        visitors = max(0, _ci_int(r.get("unescorted_visitor_exceptions"), 0))
        try:
            briefing = float(r.get("annual_security_briefing_pct") if r.get("annual_security_briefing_pct") not in (None, "") else 100.0)
        except (TypeError, ValueError):
            briefing = 100.0
        sva_raw = str(r.get("last_dcsa_sva_date") or "").strip()
        sva_date = _vt_date(sva_raw)
        icd_raw = str(r.get("icd705_accreditation_expiry") or "").strip()
        icd_date = _vt_date(icd_raw)
        badge_raw = str(r.get("last_badge_reconciliation_date") or "").strip()
        badge_date = _vt_date(badge_raw)
        days_since_sva = (today - sva_date).days if sva_date is not None else None
        days_to_icd = (icd_date - today).days if icd_date is not None else None
        days_since_badge = (today - badge_date).days if badge_date is not None else None
        label = f"{code} {name}".strip()
        row_findings: list[dict] = []

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "facility_id": fid, "facility_code": code, "facility_name": name,
                "facility_type": ftype, "clearance_level": level, "status": st, "contract_id": cid or None, "detail": detail,
                "clause": NISPOM_REMEDIATION[fcode][1],
            }
            findings.append(f)
            row_findings.append(f)

        fcl_at_risk = fcl in NISPOM_FCL_AT_RISK_STATUSES or rating == "unsatisfactory"
        if fcl_at_risk:
            if fcl in NISPOM_FCL_AT_RISK_STATUSES:
                add("CRITICAL", "fcl_suspended_or_unsatisfactory", f"{label}: facility clearance status is {fcl}")
            else:
                add("CRITICAL", "fcl_suspended_or_unsatisfactory", f"{label}: DCSA security vulnerability assessment rating is unsatisfactory")
        if term_badges > 0:
            add("CRITICAL", "terminated_badge_not_revoked_24h", f"{label}: {term_badges} terminated personnel physical badge(s) not revoked within the 24-hour SLA")
        if days_to_icd is not None and days_to_icd < 0:
            add("CRITICAL", "icd705_accreditation_expired", f"{label}: ICD 705 SCIF accreditation expired {abs(days_to_icd)} day(s) ago on {icd_date.isoformat()}")
        if level in NISPOM_CLASSIFIED_LEVELS and not ul_ok:
            add("CRITICAL", "ul2050_alarm_cert_missing", f"{label}: UL 2050 intrusion detection alarm certification is missing for a {level} facility")

        if rating == "marginal":
            add("HIGH", "dcsa_sva_marginal", f"{label}: DCSA security vulnerability assessment rating is marginal")
        if not fso_ok or not kmp_ok:
            gaps = [n for n, ok in (("FSO certification", fso_ok), ("Key Management Personnel vetting", kmp_ok)) if not ok]
            add("HIGH", "fso_or_kmp_vetting_incomplete", f"{label}: {' and '.join(gaps)} incomplete")
        if visitors > 0:
            add("HIGH", "unescorted_visitor_exceptions", f"{label}: {visitors} unescorted visitor access log exception(s) detected")
        if days_to_icd is not None and 0 <= days_to_icd <= 60:
            add("HIGH", "icd705_accreditation_expiring_60d", f"{label}: ICD 705 SCIF accreditation expires in {days_to_icd} day(s) on {icd_date.isoformat()}")
        badge_overdue = days_since_badge is None or days_since_badge > 90
        if badge_overdue:
            if days_since_badge is None:
                add("HIGH", "badge_reconciliation_overdue", f"{label}: quarterly physical badge reconciliation date is missing")
            else:
                add("HIGH", "badge_reconciliation_overdue", f"{label}: last physical badge reconciliation was {days_since_badge} day(s) ago, beyond the 90-day quarterly cycle")

        if not epl_ok:
            add("MEDIUM", "nsa_epl_media_destruction_unverified", f"{label}: NSA/CSS Evaluated Products List media destruction audit is unverified")
        if briefing < 95.0:
            add("MEDIUM", "annual_security_briefing_below_95", f"{label}: annual NISPOM security briefing completion is {round(briefing, 1)}%, below 95%")
        if days_since_sva is not None and days_since_sva > 365:
            add("MEDIUM", "dcsa_sva_older_than_12_months", f"{label}: last DCSA security vulnerability assessment was {days_since_sva} day(s) ago, older than 12 months")

        crit = sum(1 for f in row_findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in row_findings if f["severity"] == "HIGH")
        med = sum(1 for f in row_findings if f["severity"] == "MEDIUM")
        score = round(max(0.0, 100.0 - 25.0 * crit - 12.0 * high - 5.0 * med), 1)
        grade = _nispom_grade(score, crit, high)
        badge_exception = term_badges > 0 or visitors > 0 or badge_overdue

        facilities.append({
            "facility_id": fid, "contract_id": cid or None, "facility_code": code, "facility_name": name,
            "cage_code": str(r.get("cage_code") or "").strip(), "facility_type": ftype, "clearance_level": level,
            "fcl_status": fcl, "fso_certified": 1 if fso_ok else 0, "kmp_vetted_complete": 1 if kmp_ok else 0,
            "last_dcsa_sva_date": sva_raw or None, "days_since_sva": days_since_sva, "dcsa_sva_rating": rating,
            "ul2050_alarm_certified": 1 if ul_ok else 0,
            "icd705_accreditation_expiry": icd_raw or None, "days_to_icd705_expiry": days_to_icd,
            "last_badge_reconciliation_date": badge_raw or None, "days_since_badge_reconciliation": days_since_badge,
            "badge_reconciliation_overdue": badge_overdue,
            "terminated_badge_overdue_count": term_badges, "unescorted_visitor_exceptions": visitors,
            "nsa_epl_media_destruction_verified": 1 if epl_ok else 0, "annual_security_briefing_pct": round(briefing, 1),
            "status": st, "fcl_at_risk": fcl_at_risk, "badge_exception": badge_exception,
            "notes": str(r.get("notes") or ""),
            "created_at": str(r.get("created_at") or "") or None, "updated_at": str(r.get("updated_at") or "") or None,
            "critical_findings": crit, "high_findings": high, "medium_findings": med,
            "compliance_score": score, "risk_grade": grade,
            "has_findings": bool(row_findings), "finding_codes": [f["code"] for f in row_findings],
        })

    if fcl_filter:
        facilities = [x for x in facilities if x["fcl_at_risk"]]
    if badge_filter:
        facilities = [x for x in facilities if x["badge_exception"]]
    keep = {x["facility_id"] for x in facilities}
    findings = [f for f in findings if f["facility_id"] in keep]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["facility_code"], f["facility_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    average = round(sum(x["compliance_score"] for x in facilities) / len(facilities), 1) if facilities else 100.0
    overall = _nispom_grade(average, crit, high)
    avg_brief = round(sum(x["annual_security_briefing_pct"] for x in facilities) / len(facilities), 1) if facilities else 100.0

    remediation = []
    for fcode in NISPOM_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = NISPOM_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "facilities": sorted({h["facility_code"] or h["facility_name"] for h in hits}),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "contract_id_filter": cid_filter or None,
        "facility_type_filter": type_filter or None,
        "clearance_level_filter": level_filter or None,
        "status_filter": status_filter or None,
        "fcl_risk_only_filter": fcl_filter,
        "badge_exception_only_filter": badge_filter,
        "filters": {
            "facility_type": type_filter or None,
            "clearance_level": level_filter or None,
            "status": status_filter or None,
            "fcl_risk_only": fcl_filter,
            "badge_exception_only": badge_filter,
            "contract_id": cid_filter or None,
        },
        "summary": {
            "total_facilities": len(facilities),
            "pass_count": sum(1 for x in facilities if x["risk_grade"] == "PASS"),
            "warn_count": sum(1 for x in facilities if x["risk_grade"] == "WARN"),
            "fail_count": sum(1 for x in facilities if x["risk_grade"] == "FAIL"),
            "overall_grade": overall,
            "average_score": average,
            "fcl_at_risk_count": sum(1 for x in facilities if x["fcl_at_risk"]),
            "terminated_badge_overdue_total": sum(x["terminated_badge_overdue_count"] for x in facilities),
            "unescorted_visitor_exceptions_total": sum(x["unescorted_visitor_exceptions"] for x in facilities),
            "expired_or_expiring_scif_count": sum(1 for x in facilities if x["days_to_icd705_expiry"] is not None and x["days_to_icd705_expiry"] <= 60),
            "badge_reconciliation_overdue_count": sum(1 for x in facilities if x["badge_reconciliation_overdue"]),
            "average_briefing_pct": avg_brief,
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": sum(1 for f in findings if f["severity"] == "MEDIUM"),
        },
        "facilities": facilities,
        "findings": findings,
        "prioritized_remediation": remediation,
        "standards_references": [dict(x) for x in NISPOM_REFERENCES],
        "calculation_notes": [
            "days_since_sva = local date today minus last_dcsa_sva_date; None when the date is missing or invalid",
            "days_to_icd705_expiry = icd705_accreditation_expiry minus local date today; None when the date is missing or invalid (non-SCIF facilities)",
            "days_since_badge_reconciliation = local date today minus last_badge_reconciliation_date; None when the date is missing or invalid, which counts as overdue",
            "fcl_at_risk = fcl_status is suspended or invalidation_pending, or dcsa_sva_rating is unsatisfactory",
            "badge_exception = terminated badges overdue, unescorted visitor exceptions, or badge reconciliation overdue",
            "score = max(0, 100 - 25 * critical - 12 * high - 5 * medium); FAIL if any critical or score < 60, WARN if score < 85 or any high, else PASS",
        ],
    }


def render_nispom_fcl_physical_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive Physical Security, NISPOM Facility Clearance, ICD 705 SCIF & Badge-Access Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        "## Summary",
        "",
        f"- Overall grade: **{s['overall_grade']}** (average score {s['average_score']})",
        f"- Facilities audited: {s['total_facilities']} (PASS {s['pass_count']}, WARN {s['warn_count']}, FAIL {s['fail_count']})",
        f"- Facilities with facility clearance at risk: {s['fcl_at_risk_count']}",
        f"- Terminated personnel badges not revoked within 24 hours: {s['terminated_badge_overdue_total']}",
        f"- Unescorted visitor access log exceptions: {s['unescorted_visitor_exceptions_total']}",
        f"- SCIF accreditations expired or expiring within 60 days: {s['expired_or_expiring_scif_count']}",
        f"- Facilities with quarterly badge reconciliation overdue: {s['badge_reconciliation_overdue_count']}",
        f"- Average annual security briefing completion: {s['average_briefing_pct']}%",
        "",
        "## Facilities",
        "",
    ]
    if rep["facilities"]:
        lines.append("| Facility | Name | Type | Clearance | FCL Status | SVA Rating | Days to ICD 705 Expiry | Days Since Badge Reconciliation | Terminated Badges Overdue | Visitor Exceptions | Briefing % | Score | Grade |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for x in rep["facilities"]:
            di = x["days_to_icd705_expiry"] if x["days_to_icd705_expiry"] is not None else "n/a"
            db_ = x["days_since_badge_reconciliation"] if x["days_since_badge_reconciliation"] is not None else "n/a"
            lines.append(
                f"| {_nispom_md(x['facility_code'])} | {_nispom_md(x['facility_name'])} | {x['facility_type']} | {x['clearance_level']} | "
                f"{x['fcl_status']} | {x['dcsa_sva_rating']} | {di} | {db_} | {x['terminated_badge_overdue_count']} | "
                f"{x['unescorted_visitor_exceptions']} | {x['annual_security_briefing_pct']} | {x['compliance_score']} | {x['risk_grade']} |"
            )
    else:
        lines.append("No facilities matched the selected filters.")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.append("| Severity | Code | Facility | Type | Detail | Reference |")
        lines.append("|---|---|---|---|---|---|")
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_nispom_md(f['facility_code'])} | {f['facility_type']} | {_nispom_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Facilities meet the audited clearance, safeguarding, SCIF accreditation, alarm, badge and briefing checks.")
    lines.extend(["", "## Prioritized Remediation", ""])
    if rep["prioritized_remediation"]:
        for x in rep["prioritized_remediation"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## Standards References", ""])
    for x in rep["standards_references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/nispom-fcl-physical-audit")
def api_contracts_nispom_fcl_physical_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_nispom_fcl_physical_audit(
        facility_type=p.get("facility_type") or "", clearance_level=p.get("clearance_level") or "", status=p.get("status") or "",
        fcl_risk_only=p.get("fcl_risk_only"), badge_exception_only=p.get("badge_exception_only"), contract_id=cid,
    )
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_nispom_fcl_physical_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-nispom-fcl-physical-audit.md"'},
        )
    return JSONResponse(rep)


INSIDER_THREAT_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_insider_threat_programs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_code TEXT UNIQUE NOT NULL,
    unit_name TEXT NOT NULL,
    program_tier TEXT NOT NULL,
    contract_id INTEGER,
    itpso_appointed INTEGER NOT NULL DEFAULT 1,
    total_cleared_or_priv_staff INTEGER NOT NULL DEFAULT 0,
    cv_enrolled_count INTEGER NOT NULL DEFAULT 0,
    pam_session_recorded_pct REAL NOT NULL DEFAULT 100.0,
    breakglass_unreviewed_count INTEGER NOT NULL DEFAULT 0,
    sead3_overdue_reports INTEGER NOT NULL DEFAULT 0,
    offboarding_revocation_sla_breaches INTEGER NOT NULL DEFAULT 0,
    dlp_high_alerts_open INTEGER NOT NULL DEFAULT 0,
    dlp_triage_sla_hours REAL NOT NULL DEFAULT 8.0,
    annual_itp_training_pct REAL NOT NULL DEFAULT 100.0,
    last_self_inspection_date TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""


ITV_TIERS = ("cleared_defense", "critical_infra", "enterprise_it", "finance_erp", "rd_engineering", "cloud_ops")


ITV_STATUSES = ("active", "remediation", "escalated", "archived")


ITV_CV_CRITICAL_FLOOR = 85.0


ITV_CV_TARGET = 98.0


ITV_PAM_MIN_PCT = 95.0


ITV_TRAINING_MIN_PCT = 95.0


ITV_DLP_BACKLOG = 3


ITV_DLP_TRIAGE_MAX_HOURS = 24.0


ITV_SELF_INSPECTION_MAX_DAYS = 365


ITV_REFERENCES = [
    {"citation": "32 CFR Part 117.12 NISPOM Insider Threat Program", "title": "National Industrial Security Program Operating Manual, Insider Threat Program", "relevance": "Appointment of an Insider Threat Program Senior Official, insider threat awareness training, self-inspections and reporting of insider threat matters"},
    {"citation": "EO 13587 Structural Reforms to Improve the Security of Classified Networks", "title": "Executive Order 13587 on Structural Reforms to Improve the Security of Classified Networks and the Responsible Sharing and Safeguarding of Classified Information", "relevance": "Insider threat detection and prevention programs, monitoring of user activity on classified networks and protection against unauthorized disclosure"},
    {"citation": "SEAD 3 & SEAD 4 Reporting Requirements and Adjudicative Guidelines", "title": "Security Executive Agent Directive 3 Reporting Requirements for Personnel with Access to Classified Information and Directive 4 National Security Adjudicative Guidelines", "relevance": "Reporting of foreign travel, foreign contacts and adverse information, and continuous evaluation of eligibility for access to classified information"},
    {"citation": "NIST SP 800-53 PS-3 / PS-4 / AC-6 Personnel Security & Least Privilege", "title": "Security and Privacy Controls for Information Systems and Organizations", "relevance": "Personnel screening (PS-3), personnel termination and access revocation (PS-4) and least privilege with review of privileged sessions (AC-6)"},
]


ITV_REMEDIATION = {
    "offboarding_revocation_sla_breach": ("Revoke all privileged and cleared access for terminated personnel within the 4-hour offboarding SLA, confirm revocation in the identity and PAM systems and record the evidence", "NIST SP 800-53 PS-3 / PS-4 / AC-6 Personnel Security & Least Privilege"),
    "itpso_not_appointed": ("Appoint an Insider Threat Program Senior Official in writing and register the appointment with the cognizant security office", "32 CFR Part 117.12 NISPOM Insider Threat Program"),
    "breakglass_sessions_unreviewed": ("Review every privileged break-glass account session, document the justification and approver and close the review backlog", "NIST SP 800-53 PS-3 / PS-4 / AC-6 Personnel Security & Least Privilege"),
    "cv_enrollment_below_critical_floor": ("Enroll the remaining cleared and privileged personnel in Trusted Workforce 2.0 Continuous Vetting to restore enrollment to at least the 85% critical floor", "SEAD 3 & SEAD 4 Reporting Requirements and Adjudicative Guidelines"),
    "sead3_reports_overdue": ("Collect and submit the overdue SEAD 3 foreign travel, foreign contact and adverse-information reports and remind personnel of reporting duties", "SEAD 3 & SEAD 4 Reporting Requirements and Adjudicative Guidelines"),
    "pam_session_recording_below_95": ("Route privileged sessions through the Privileged Access Management platform with session recording enabled until at least 95% of sessions are recorded", "EO 13587 Structural Reforms to Improve the Security of Classified Networks"),
    "dlp_high_alert_backlog_or_triage_sla": ("Triage and close the open high-severity DLP exfiltration alerts and restore the DLP triage SLA to 24 hours or less", "EO 13587 Structural Reforms to Improve the Security of Classified Networks"),
    "cv_enrollment_below_target": ("Complete Trusted Workforce 2.0 Continuous Vetting enrollment for the remaining cleared and privileged personnel to reach the 98% target", "SEAD 3 & SEAD 4 Reporting Requirements and Adjudicative Guidelines"),
    "annual_itp_training_below_95": ("Complete annual Insider Threat Program awareness training for the remaining personnel until completion reaches at least 95%", "32 CFR Part 117.12 NISPOM Insider Threat Program"),
    "self_inspection_overdue": ("Perform the annual Insider Threat Program self-inspection and record its completion date", "32 CFR Part 117.12 NISPOM Insider Threat Program"),
    "dlp_high_alerts_open": ("Investigate and close the open high-severity DLP alerts awaiting closure", "EO 13587 Structural Reforms to Improve the Security of Classified Networks"),
}


ITV_ORDER = list(ITV_REMEDIATION)


def ensure_insider_threat_program_table() -> None:
    try:
        with conn() as c:
            c.executescript(INSIDER_THREAT_SCHEMA)
    except Exception:
        pass


def _itv_grade(score: float, crit: int, high: int) -> str:
    if crit > 0 or score < 60.0:
        return "FAIL"
    if score < 85.0 or high > 0:
        return "WARN"
    return "PASS"


def _itv_float(v, default: float) -> float:
    try:
        return float(v if v is not None and v != "" else default)
    except (TypeError, ValueError):
        return default


def _itv_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def build_insider_threat_vetting_audit(program_tier: str = "", status: str = "", sla_breach_only=None, vetting_gap_only=None, contract_id: int = 0) -> dict:
    """Audit enterprise and GovCon insider threat programs, Trusted Workforce 2.0 Continuous Vetting (SEAD 3/4) and privileged offboarding."""
    ensure_insider_threat_program_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    tier_filter = str(program_tier or "").strip().lower().replace("-", "_").replace(" ", "_")
    if tier_filter not in ITV_TIERS:
        tier_filter = ""
    status_filter = str(status or "").strip().lower().replace("-", "_").replace(" ", "_")
    if status_filter not in ITV_STATUSES:
        status_filter = ""
    sla_filter = _vt_bool_filter(sla_breach_only) == 1
    gap_filter = _vt_bool_filter(vetting_gap_only) == 1
    cid_filter = max(0, _ci_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, program_code, unit_name, program_tier, contract_id, itpso_appointed, total_cleared_or_priv_staff, "
        "cv_enrolled_count, pam_session_recorded_pct, breakglass_unreviewed_count, sead3_overdue_reports, "
        "offboarding_revocation_sla_breaches, dlp_high_alerts_open, dlp_triage_sla_hours, annual_itp_training_pct, "
        "last_self_inspection_date, status, notes, created_at, updated_at FROM k_insider_threat_programs ORDER BY program_code, id"
    )
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if tier_filter:
        rows = [r for r in rows if str(r.get("program_tier") or "").strip().lower() == tier_filter]
    if status_filter:
        rows = [r for r in rows if str(r.get("status") or "").strip().lower() == status_filter]

    findings: list[dict] = []
    programs: list[dict] = []

    for r in rows:
        pid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid is not None else 0
        code = str(r.get("program_code") or "").strip()
        unit = str(r.get("unit_name") or "").strip()
        tier = str(r.get("program_tier") or "").strip().lower()
        st = str(r.get("status") or "").strip().lower()
        itpso = _bcp_flag(r.get("itpso_appointed"), 1)
        staff = max(0, _ci_int(r.get("total_cleared_or_priv_staff"), 0))
        enrolled = max(0, _ci_int(r.get("cv_enrolled_count"), 0))
        pam_pct = _itv_float(r.get("pam_session_recorded_pct"), 100.0)
        breakglass = max(0, _ci_int(r.get("breakglass_unreviewed_count"), 0))
        sead3 = max(0, _ci_int(r.get("sead3_overdue_reports"), 0))
        offboard = max(0, _ci_int(r.get("offboarding_revocation_sla_breaches"), 0))
        dlp_open = max(0, _ci_int(r.get("dlp_high_alerts_open"), 0))
        dlp_hours = _itv_float(r.get("dlp_triage_sla_hours"), 8.0)
        training = _itv_float(r.get("annual_itp_training_pct"), 100.0)
        insp_raw = str(r.get("last_self_inspection_date") or "").strip()
        insp = _vt_date(insp_raw)
        label = f"{code} {unit}".strip()
        row_findings: list[dict] = []

        cv_pct = round((enrolled / staff) * 100.0, 2) if staff > 0 else 100.0
        days_since = (today - insp).days if insp is not None else None

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "program_id": pid, "program_code": code, "unit_name": unit,
                "program_tier": tier, "status": st, "contract_id": cid or None, "detail": detail,
                "clause": ITV_REMEDIATION[fcode][1],
            }
            findings.append(f)
            row_findings.append(f)

        if offboard > 0:
            add("CRITICAL", "offboarding_revocation_sla_breach", f"{label}: {offboard} terminated privileged account(s) not revoked within the 4-hour offboarding SLA")
        if not itpso:
            add("CRITICAL", "itpso_not_appointed", f"{label}: Insider Threat Program Senior Official is not appointed per 32 CFR 117.12")
        if breakglass > 0:
            add("CRITICAL", "breakglass_sessions_unreviewed", f"{label}: {breakglass} unreviewed privileged break-glass account session(s)")
        if staff > 0 and cv_pct < ITV_CV_CRITICAL_FLOOR:
            add("CRITICAL", "cv_enrollment_below_critical_floor", f"{label}: Trusted Workforce 2.0 Continuous Vetting enrollment {cv_pct}% is below the 85% critical floor")

        if sead3 > 0:
            add("HIGH", "sead3_reports_overdue", f"{label}: {sead3} overdue SEAD 3 foreign travel, foreign contact or adverse-information report(s)")
        if pam_pct < ITV_PAM_MIN_PCT:
            add("HIGH", "pam_session_recording_below_95", f"{label}: Privileged Access Management session recording {pam_pct}% is below 95%")
        if dlp_open >= ITV_DLP_BACKLOG or dlp_hours > ITV_DLP_TRIAGE_MAX_HOURS:
            add("HIGH", "dlp_high_alert_backlog_or_triage_sla", f"{label}: {dlp_open} open high-severity DLP exfiltration alert(s) with a {dlp_hours}-hour triage SLA (backlog of 3 or more, or triage SLA above 24 hours)")
        if staff > 0 and ITV_CV_CRITICAL_FLOOR <= cv_pct < ITV_CV_TARGET:
            add("HIGH", "cv_enrollment_below_target", f"{label}: Trusted Workforce 2.0 Continuous Vetting enrollment {cv_pct}% is below the 98% target")

        if training < ITV_TRAINING_MIN_PCT:
            add("MEDIUM", "annual_itp_training_below_95", f"{label}: annual Insider Threat Program awareness training {training}% is below 95%")
        if days_since is None or days_since > ITV_SELF_INSPECTION_MAX_DAYS:
            if days_since is None:
                add("MEDIUM", "self_inspection_overdue", f"{label}: annual Insider Threat self-inspection date is missing or invalid")
            else:
                add("MEDIUM", "self_inspection_overdue", f"{label}: last Insider Threat self-inspection was {days_since} days ago, more than 365 days")
        if 0 < dlp_open < ITV_DLP_BACKLOG:
            add("MEDIUM", "dlp_high_alerts_open", f"{label}: {dlp_open} open high-severity DLP alert(s) awaiting closure")

        crit = sum(1 for f in row_findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in row_findings if f["severity"] == "HIGH")
        med = sum(1 for f in row_findings if f["severity"] == "MEDIUM")
        score = round(max(0.0, 100.0 - 25.0 * crit - 12.0 * high - 5.0 * med), 1)
        grade = _itv_grade(score, crit, high)

        programs.append({
            "program_id": pid, "contract_id": cid or None, "program_code": code, "unit_name": unit,
            "program_tier": tier, "status": st,
            "itpso_appointed": 1 if itpso else 0,
            "total_cleared_or_priv_staff": staff, "cv_enrolled_count": enrolled, "cv_enrollment_pct": cv_pct,
            "pam_session_recorded_pct": pam_pct, "breakglass_unreviewed_count": breakglass,
            "sead3_overdue_reports": sead3, "offboarding_revocation_sla_breaches": offboard,
            "dlp_high_alerts_open": dlp_open, "dlp_triage_sla_hours": dlp_hours,
            "annual_itp_training_pct": training,
            "last_self_inspection_date": insp_raw or None, "days_since_self_inspection": days_since,
            "sla_breach": offboard > 0 or dlp_hours > ITV_DLP_TRIAGE_MAX_HOURS,
            "vetting_gap": staff > 0 and cv_pct < ITV_CV_TARGET,
            "notes": str(r.get("notes") or ""),
            "created_at": str(r.get("created_at") or "") or None, "updated_at": str(r.get("updated_at") or "") or None,
            "critical_findings": crit, "high_findings": high, "medium_findings": med,
            "compliance_score": score, "risk_grade": grade,
            "has_findings": bool(row_findings), "finding_codes": [f["code"] for f in row_findings],
        })

    if sla_filter:
        programs = [x for x in programs if x["sla_breach"]]
    if gap_filter:
        programs = [x for x in programs if x["vetting_gap"]]
    keep = {x["program_id"] for x in programs}
    findings = [f for f in findings if f["program_id"] in keep]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["program_code"], f["program_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    average = round(sum(x["compliance_score"] for x in programs) / len(programs), 1) if programs else 100.0
    overall = _itv_grade(average, crit, high)

    remediation = []
    for fcode in ITV_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = ITV_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "programs": sorted({h["program_code"] or h["unit_name"] for h in hits}),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    total_staff = sum(x["total_cleared_or_priv_staff"] for x in programs)
    total_enrolled = sum(x["cv_enrolled_count"] for x in programs)
    fleet_pct = round((total_enrolled / total_staff) * 100.0, 2) if total_staff > 0 else 100.0

    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "filters": {
            "program_tier": tier_filter or None,
            "status": status_filter or None,
            "sla_breach_only": sla_filter,
            "vetting_gap_only": gap_filter,
            "contract_id": cid_filter or None,
        },
        "summary": {
            "total_programs": len(programs),
            "pass_count": sum(1 for x in programs if x["risk_grade"] == "PASS"),
            "warn_count": sum(1 for x in programs if x["risk_grade"] == "WARN"),
            "fail_count": sum(1 for x in programs if x["risk_grade"] == "FAIL"),
            "overall_grade": overall,
            "average_score": average,
            "total_cleared_or_priv_staff": total_staff,
            "total_cv_enrolled": total_enrolled,
            "fleet_cv_enrollment_pct": fleet_pct,
            "offboarding_breaches_total": sum(x["offboarding_revocation_sla_breaches"] for x in programs),
            "breakglass_unreviewed_total": sum(x["breakglass_unreviewed_count"] for x in programs),
            "sead3_overdue_total": sum(x["sead3_overdue_reports"] for x in programs),
            "dlp_high_alerts_total": sum(x["dlp_high_alerts_open"] for x in programs),
            "missing_itpso_count": sum(1 for x in programs if not x["itpso_appointed"]),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "programs": programs,
        "findings": findings,
        "prioritized_remediation": remediation,
        "calculation_notes": [
            "cv_enrollment_pct = round(cv_enrolled_count / total_cleared_or_priv_staff * 100, 2), or 100.0 when total_cleared_or_priv_staff is 0",
            "days_since_self_inspection = local date.today() - last_self_inspection_date, or null when the date is missing or invalid",
            "fleet_cv_enrollment_pct = round(total_cv_enrolled / total_cleared_or_priv_staff * 100, 2) across the filtered programs, or 100.0 when the staff total is 0",
            "sla_breach_only keeps programs with offboarding revocation SLA breaches or a DLP triage SLA above 24 hours; vetting_gap_only keeps programs with Continuous Vetting enrollment below the 98% target",
            "score = max(0, 100 - 25 * critical - 12 * high - 5 * medium); FAIL if any critical or score < 60, WARN if score < 85 or any high, else PASS",
            "overall_grade applies the same grade rule to average_score and the findings across the filtered programs",
        ],
        "standards_references": [dict(x) for x in ITV_REFERENCES],
    }


def render_insider_threat_vetting_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive Insider Threat Program, Trusted Workforce 2.0 Continuous Vetting & Privileged Offboarding Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        "## Summary",
        "",
        f"- Overall grade: **{s['overall_grade']}** (average score {s['average_score']})",
        f"- Programs audited: {s['total_programs']} (PASS {s['pass_count']}, WARN {s['warn_count']}, FAIL {s['fail_count']})",
        f"- Findings: Critical {s['critical_findings']}, High {s['high_findings']}, Medium {s['medium_findings']}",
        f"- Cleared or privileged staff: {s['total_cleared_or_priv_staff']}; enrolled in Continuous Vetting: {s['total_cv_enrolled']} ({s['fleet_cv_enrollment_pct']}%)",
        f"- Offboarding revocation SLA breaches: {s['offboarding_breaches_total']}",
        f"- Unreviewed break-glass sessions: {s['breakglass_unreviewed_total']}",
        f"- Overdue SEAD 3 reports: {s['sead3_overdue_total']}",
        f"- Open high-severity DLP alerts: {s['dlp_high_alerts_total']}",
        f"- Programs without an appointed Insider Threat Program Senior Official: {s['missing_itpso_count']}",
        "",
        "## Programs",
        "",
    ]
    if rep["programs"]:
        lines.append("| Program | Unit | Tier | Status | ITPSO | Staff | CV Enrolled | CV % | PAM % | Break-Glass | SEAD 3 | Offboarding | DLP Open | DLP SLA (h) | Training % | Inspection Age (d) | Score | Grade |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for x in rep["programs"]:
            age = x["days_since_self_inspection"] if x["days_since_self_inspection"] is not None else "n/a"
            lines.append(
                f"| {_itv_md(x['program_code'])} | {_itv_md(x['unit_name'])} | {x['program_tier']} | {x['status']} | "
                f"{'yes' if x['itpso_appointed'] else 'no'} | {x['total_cleared_or_priv_staff']} | {x['cv_enrolled_count']} | "
                f"{x['cv_enrollment_pct']} | {x['pam_session_recorded_pct']} | {x['breakglass_unreviewed_count']} | "
                f"{x['sead3_overdue_reports']} | {x['offboarding_revocation_sla_breaches']} | {x['dlp_high_alerts_open']} | "
                f"{x['dlp_triage_sla_hours']} | {x['annual_itp_training_pct']} | {age} | {x['compliance_score']} | {x['risk_grade']} |"
            )
    else:
        lines.append("No programs matched the selected filters.")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.append("| Severity | Code | Program | Tier | Detail | Reference |")
        lines.append("|---|---|---|---|---|---|")
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_itv_md(f['program_code'])} | {f['program_tier']} | {_itv_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Programs meet the audited insider threat, Continuous Vetting, SEAD 3, PAM, break-glass, offboarding, DLP and training checks.")
    lines.extend(["", "## Prioritized Remediation", ""])
    if rep["prioritized_remediation"]:
        for x in rep["prioritized_remediation"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## Standards References", ""])
    for x in rep["standards_references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/insider-threat-vetting-audit")
def api_contracts_insider_threat_vetting_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_insider_threat_vetting_audit(
        program_tier=p.get("program_tier") or "", status=p.get("status") or "",
        sla_breach_only=p.get("sla_breach_only"), vetting_gap_only=p.get("vetting_gap_only"), contract_id=cid,
    )
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_insider_threat_vetting_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-insider-threat-vetting-audit.md"'},
        )
    return JSONResponse(rep)



SCRM_FLOWDOWN_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_scrm_subcontractor_flowdowns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sub_code TEXT UNIQUE NOT NULL,
    supplier_name TEXT NOT NULL,
    cage_code TEXT NOT NULL,
    supplier_tier TEXT NOT NULL,
    contract_id INTEGER,
    annual_subcontract_usd REAL NOT NULL DEFAULT 0.0,
    handles_cui INTEGER NOT NULL DEFAULT 1,
    dfars_7012_flowdown_signed INTEGER NOT NULL DEFAULT 1,
    sprs_score INTEGER,
    sprs_assessment_date TEXT,
    cmmc_target_level INTEGER NOT NULL DEFAULT 2,
    ndaa_889_rep_current INTEGER NOT NULL DEFAULT 1,
    foci_risk_flag INTEGER NOT NULL DEFAULT 0,
    single_source_critical INTEGER NOT NULL DEFAULT 0,
    subtier_visibility_verified INTEGER NOT NULL DEFAULT 1,
    open_scrm_poam_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""


SCRM_TIERS = ("tier1_critical", "tier1_standard", "tier2_component", "cloud_subprocessor", "managed_service")


SCRM_STATUSES = ("active", "remediation", "suspended", "offboarding")


SCRM_SPRS_FLOOR = 88


SCRM_SPRS_TARGET = 100


SCRM_SPRS_VALID_DAYS = 1095


SCRM_REFERENCES = [
    {"citation": "NIST SP 800-161 Rev. 1 Cybersecurity Supply Chain Risk Management (C-SCRM)", "title": "Cybersecurity Supply Chain Risk Management Practices for Systems and Organizations", "relevance": "Enterprise supply-chain risk assessment, supplier criticality, single-source concentration, sub-tier visibility, foreign ownership risk and SCRM plan of action and milestones"},
    {"citation": "DFARS 252.204-7012 / 7019 / 7020 Subcontractor Flow-Down & SPRS", "title": "Safeguarding Defense Information and Cyber Incident Reporting, Notice of NIST SP 800-171 DoD Assessment Requirements and NIST SP 800-171 DoD Assessment Requirements", "relevance": "Flow-down of safeguarding and incident reporting duties to subcontractors that handle CUI, and a current NIST SP 800-171 assessment score posted in SPRS within the 3-year validity window"},
    {"citation": "NDAA Section 889 Part B Telecommunications Prohibition", "title": "Section 889 of the FY2019 National Defense Authorization Act, Part B prohibition on use of certain telecommunications and video surveillance equipment or services", "relevance": "Current supplier representations that prohibited telecommunications and video surveillance equipment or services are not used"},
    {"citation": "FAR 52.204-21 Basic Safeguarding of Contractor Information Systems", "title": "Basic Safeguarding of Contractor Information Systems", "relevance": "Basic safeguarding requirements flowed down to subcontractors whose information systems process, store or transmit federal contract information"},
]


SCRM_REMEDIATION = {
    "missing_dfars_7012_flowdown": ("Execute the DFARS 252.204-7012 safeguarding and cyber incident reporting flow-down clause with the CUI subcontractor and retain the signed modification", "DFARS 252.204-7012 / 7019 / 7020 Subcontractor Flow-Down & SPRS"),
    "ndaa_889_rep_not_current": ("Obtain a current NDAA Section 889 Part B representation from the supplier confirming no use of prohibited telecommunications or video surveillance equipment or services", "NDAA Section 889 Part B Telecommunications Prohibition"),
    "foci_supply_chain_risk": ("Assess the foreign ownership, control or influence risk, apply mitigation such as a supply-chain exclusion or alternative sourcing, and document the SCRM decision", "NIST SP 800-161 Rev. 1 Cybersecurity Supply Chain Risk Management (C-SCRM)"),
    "sprs_missing_or_below_floor": ("Require the CUI subcontractor to post a current NIST SP 800-171 assessment score of at least 88 in SPRS, or restrict CUI access until the score is posted", "DFARS 252.204-7012 / 7019 / 7020 Subcontractor Flow-Down & SPRS"),
    "sprs_assessment_stale": ("Require the CUI subcontractor to complete a new NIST SP 800-171 assessment and refresh its SPRS posting within the 3-year validity window", "DFARS 252.204-7012 / 7019 / 7020 Subcontractor Flow-Down & SPRS"),
    "subtier_visibility_unverified": ("Collect the Tier-2 and sub-tier supply-chain bill of materials and verify component provenance with the supplier", "NIST SP 800-161 Rev. 1 Cybersecurity Supply Chain Risk Management (C-SCRM)"),
    "single_source_open_scrm_poam": ("Close the open SCRM POA&M items for the single-source critical supplier and qualify an alternate source", "NIST SP 800-161 Rev. 1 Cybersecurity Supply Chain Risk Management (C-SCRM)"),
    "subcontractor_suspended": ("Keep the suspended subcontractor out of CUI and critical supply paths until compliance remediation is verified and reinstatement is approved", "FAR 52.204-21 Basic Safeguarding of Contractor Information Systems"),
    "open_scrm_poam_items": ("Track and close the open NIST SP 800-161 SCRM POA&M items with the supplier against their scheduled completion dates", "NIST SP 800-161 Rev. 1 Cybersecurity Supply Chain Risk Management (C-SCRM)"),
    "single_source_concentration": ("Prepare a dual-source plan for the single-source critical supplier to reduce supply-chain concentration risk", "NIST SP 800-161 Rev. 1 Cybersecurity Supply Chain Risk Management (C-SCRM)"),
    "sprs_below_target": ("Work with the CUI subcontractor to close remaining NIST SP 800-171 gaps and raise its SPRS score to the 100 target", "DFARS 252.204-7012 / 7019 / 7020 Subcontractor Flow-Down & SPRS"),
}


SCRM_ORDER = list(SCRM_REMEDIATION)


def ensure_scrm_subcontractor_flowdown_table() -> None:
    try:
        with conn() as c:
            c.executescript(SCRM_FLOWDOWN_SCHEMA)
    except Exception:
        pass


def _scrm_grade(score: float, crit: int, high: int) -> str:
    if crit > 0 or score < 60.0:
        return "FAIL"
    if score < 85.0 or high > 0:
        return "WARN"
    return "PASS"


def _scrm_float(v, default: float) -> float:
    try:
        return float(v if v is not None and v != "" else default)
    except (TypeError, ValueError):
        return default


def _scrm_score(v):
    if v is None or v == "":
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _scrm_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def build_scrm_subcontractor_flowdown_audit(supplier_tier: str = "", status: str = "", cui_only=None, flowdown_gap_only=None, foci_only=None, contract_id: int = 0) -> dict:
    """Audit enterprise and GovCon supply-chain SCRM, subcontractor DFARS 252.204-7012/7019/7020 flow-down, CMMC SPRS and NDAA 889 supplier assurance."""
    ensure_scrm_subcontractor_flowdown_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    tier_filter = str(supplier_tier or "").strip().lower().replace("-", "_").replace(" ", "_")
    if tier_filter not in SCRM_TIERS:
        tier_filter = ""
    status_filter = str(status or "").strip().lower().replace("-", "_").replace(" ", "_")
    if status_filter not in SCRM_STATUSES:
        status_filter = ""
    cui_filter = _vt_bool_filter(cui_only) == 1
    gap_filter = _vt_bool_filter(flowdown_gap_only) == 1
    foci_filter = _vt_bool_filter(foci_only) == 1
    cid_filter = max(0, _ci_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, sub_code, supplier_name, cage_code, supplier_tier, contract_id, annual_subcontract_usd, handles_cui, "
        "dfars_7012_flowdown_signed, sprs_score, sprs_assessment_date, cmmc_target_level, ndaa_889_rep_current, foci_risk_flag, "
        "single_source_critical, subtier_visibility_verified, open_scrm_poam_count, status, notes, created_at, updated_at "
        "FROM k_scrm_subcontractor_flowdowns ORDER BY sub_code, id"
    )
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if tier_filter:
        rows = [r for r in rows if str(r.get("supplier_tier") or "").strip().lower() == tier_filter]
    if status_filter:
        rows = [r for r in rows if str(r.get("status") or "").strip().lower() == status_filter]

    findings: list[dict] = []
    suppliers: list[dict] = []

    for r in rows:
        sid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid is not None else 0
        code = str(r.get("sub_code") or "").strip()
        name = str(r.get("supplier_name") or "").strip()
        tier = str(r.get("supplier_tier") or "").strip().lower()
        st = str(r.get("status") or "").strip().lower()
        spend = max(0.0, _scrm_float(r.get("annual_subcontract_usd"), 0.0))
        cui = _bcp_flag(r.get("handles_cui"), 1)
        flowdown = _bcp_flag(r.get("dfars_7012_flowdown_signed"), 1)
        sprs = _scrm_score(r.get("sprs_score"))
        sprs_raw = str(r.get("sprs_assessment_date") or "").strip()
        sprs_date = _vt_date(sprs_raw)
        cmmc = _ci_int(r.get("cmmc_target_level"), 2)
        ndaa = _bcp_flag(r.get("ndaa_889_rep_current"), 1)
        foci = _bcp_flag(r.get("foci_risk_flag"), 0)
        single = _bcp_flag(r.get("single_source_critical"), 0)
        subtier = _bcp_flag(r.get("subtier_visibility_verified"), 1)
        poam = max(0, _ci_int(r.get("open_scrm_poam_count"), 0))
        label = f"{code} {name}".strip()
        row_findings: list[dict] = []

        sprs_age = (today - sprs_date).days if sprs_date is not None else None
        flowdown_gap = cui and not flowdown
        sprs_below_floor = cui and (sprs is None or sprs < SCRM_SPRS_FLOOR)

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "supplier_id": sid, "sub_code": code, "supplier_name": name,
                "supplier_tier": tier, "status": st, "contract_id": cid or None, "detail": detail,
                "clause": SCRM_REMEDIATION[fcode][1],
            }
            findings.append(f)
            row_findings.append(f)

        if flowdown_gap:
            add("CRITICAL", "missing_dfars_7012_flowdown", f"{label}: CUI subcontractor is missing a signed DFARS 252.204-7012 flow-down clause")
        if not ndaa:
            add("CRITICAL", "ndaa_889_rep_not_current", f"{label}: NDAA Section 889 Part B prohibited telecom/surveillance representation is expired or missing")
        if foci:
            add("CRITICAL", "foci_supply_chain_risk", f"{label}: unmitigated Foreign Ownership, Control, or Influence (FOCI) supply-chain risk")
        if sprs_below_floor:
            if sprs is None:
                add("CRITICAL", "sprs_missing_or_below_floor", f"{label}: CUI subcontractor has no SPRS score posted (conditional CMMC floor is 88)")
            else:
                add("CRITICAL", "sprs_missing_or_below_floor", f"{label}: CUI subcontractor SPRS score {sprs} is below the 88 conditional CMMC floor")

        if cui and (sprs_age is None or sprs_age > SCRM_SPRS_VALID_DAYS):
            if sprs_age is None:
                add("HIGH", "sprs_assessment_stale", f"{label}: SPRS assessment date is missing or invalid, so the 3-year DFARS 252.204-7019 validity window cannot be confirmed")
            else:
                add("HIGH", "sprs_assessment_stale", f"{label}: SPRS assessment is {sprs_age} days old, older than the 3-year (1095-day) DFARS 252.204-7019 validity window")
        if not subtier:
            add("HIGH", "subtier_visibility_unverified", f"{label}: Tier-2 / sub-tier supply-chain bill-of-materials visibility is unverified")
        if single and poam > 0:
            add("HIGH", "single_source_open_scrm_poam", f"{label}: single-source critical supplier carries {poam} unresolved SCRM POA&M item(s)")
        if st == "suspended":
            add("HIGH", "subcontractor_suspended", f"{label}: subcontractor is currently suspended pending compliance remediation")

        if poam > 0:
            add("MEDIUM", "open_scrm_poam_items", f"{label}: {poam} open NIST SP 800-161 SCRM POA&M item(s) awaiting closure")
        if single:
            add("MEDIUM", "single_source_concentration", f"{label}: single-source critical supplier concentration risk; a dual-source plan is advised")
        if cui and sprs is not None and SCRM_SPRS_FLOOR <= sprs < SCRM_SPRS_TARGET:
            add("MEDIUM", "sprs_below_target", f"{label}: CUI subcontractor SPRS score {sprs} is below the 100 target")

        crit = sum(1 for f in row_findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in row_findings if f["severity"] == "HIGH")
        med = sum(1 for f in row_findings if f["severity"] == "MEDIUM")
        score = round(max(0.0, 100.0 - 25.0 * crit - 12.0 * high - 5.0 * med), 1)
        grade = _scrm_grade(score, crit, high)

        suppliers.append({
            "supplier_id": sid, "contract_id": cid or None, "sub_code": code, "supplier_name": name,
            "cage_code": str(r.get("cage_code") or "").strip(), "supplier_tier": tier, "status": st,
            "annual_subcontract_usd": round(spend, 2),
            "handles_cui": 1 if cui else 0, "dfars_7012_flowdown_signed": 1 if flowdown else 0,
            "sprs_score": sprs, "sprs_assessment_date": sprs_raw or None, "sprs_age_days": sprs_age,
            "cmmc_target_level": cmmc,
            "ndaa_889_rep_current": 1 if ndaa else 0, "foci_risk_flag": 1 if foci else 0,
            "single_source_critical": 1 if single else 0, "subtier_visibility_verified": 1 if subtier else 0,
            "open_scrm_poam_count": poam,
            "flowdown_gap": bool(flowdown_gap), "sprs_below_floor": bool(sprs_below_floor),
            "notes": str(r.get("notes") or ""),
            "created_at": str(r.get("created_at") or "") or None, "updated_at": str(r.get("updated_at") or "") or None,
            "critical_findings": crit, "high_findings": high, "medium_findings": med,
            "compliance_score": score, "risk_grade": grade,
            "has_findings": bool(row_findings), "finding_codes": [f["code"] for f in row_findings],
        })

    if cui_filter:
        suppliers = [x for x in suppliers if x["handles_cui"]]
    if gap_filter:
        suppliers = [x for x in suppliers if x["flowdown_gap"]]
    if foci_filter:
        suppliers = [x for x in suppliers if x["foci_risk_flag"]]
    keep = {x["supplier_id"] for x in suppliers}
    findings = [f for f in findings if f["supplier_id"] in keep]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["sub_code"], f["supplier_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    average = round(sum(x["compliance_score"] for x in suppliers) / len(suppliers), 1) if suppliers else 100.0
    overall = _scrm_grade(average, crit, high)

    remediation = []
    for fcode in SCRM_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = SCRM_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "suppliers": sorted({h["sub_code"] or h["supplier_name"] for h in hits}),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "filters": {
            "supplier_tier": tier_filter or None,
            "status": status_filter or None,
            "cui_only": cui_filter,
            "flowdown_gap_only": gap_filter,
            "foci_only": foci_filter,
            "contract_id": cid_filter or None,
        },
        "summary": {
            "total_suppliers": len(suppliers),
            "pass_count": sum(1 for x in suppliers if x["risk_grade"] == "PASS"),
            "warn_count": sum(1 for x in suppliers if x["risk_grade"] == "WARN"),
            "fail_count": sum(1 for x in suppliers if x["risk_grade"] == "FAIL"),
            "overall_grade": overall,
            "average_score": average,
            "total_subcontract_spend_usd": round(sum(x["annual_subcontract_usd"] for x in suppliers), 2),
            "cui_supplier_count": sum(1 for x in suppliers if x["handles_cui"]),
            "missing_dfars_flowdown_count": sum(1 for x in suppliers if x["flowdown_gap"]),
            "ndaa_889_noncompliant_count": sum(1 for x in suppliers if not x["ndaa_889_rep_current"]),
            "foci_flagged_count": sum(1 for x in suppliers if x["foci_risk_flag"]),
            "sprs_below_floor_count": sum(1 for x in suppliers if x["sprs_below_floor"]),
            "single_source_critical_count": sum(1 for x in suppliers if x["single_source_critical"]),
            "open_scrm_poam_total": sum(x["open_scrm_poam_count"] for x in suppliers),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "suppliers": suppliers,
        "findings": findings,
        "prioritized_remediation": remediation,
        "calculation_notes": [
            "sprs_age_days = local date.today() - sprs_assessment_date, or null when the date is missing or invalid",
            "cui_only keeps suppliers with handles_cui set; flowdown_gap_only keeps CUI suppliers without a signed DFARS 252.204-7012 flow-down; foci_only keeps suppliers with foci_risk_flag set",
            "missing_dfars_flowdown_count counts CUI suppliers without a signed DFARS 252.204-7012 flow-down; sprs_below_floor_count counts CUI suppliers with no SPRS score or a score below 88",
            "score = max(0, 100 - 25 * critical - 12 * high - 5 * medium); FAIL if any critical or score < 60, WARN if score < 85 or any high, else PASS",
            "overall_grade applies the same grade rule to average_score and the findings across the filtered suppliers",
        ],
        "standards_references": [dict(x) for x in SCRM_REFERENCES],
    }


def render_scrm_subcontractor_flowdown_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive Supply-Chain SCRM, Subcontractor DFARS Flow-Down, CMMC SPRS & NDAA 889 Supplier Assurance Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        "## Summary",
        "",
        f"- Overall grade: **{s['overall_grade']}** (average score {s['average_score']})",
        f"- Suppliers audited: {s['total_suppliers']} (PASS {s['pass_count']}, WARN {s['warn_count']}, FAIL {s['fail_count']})",
        f"- Findings: Critical {s['critical_findings']}, High {s['high_findings']}, Medium {s['medium_findings']}",
        f"- Annual subcontract spend: {s['total_subcontract_spend_usd']}",
        f"- CUI suppliers: {s['cui_supplier_count']}; missing DFARS 252.204-7012 flow-down: {s['missing_dfars_flowdown_count']}",
        f"- NDAA 889 non-compliant suppliers: {s['ndaa_889_noncompliant_count']}",
        f"- FOCI-flagged suppliers: {s['foci_flagged_count']}",
        f"- CUI suppliers with SPRS missing or below 88: {s['sprs_below_floor_count']}",
        f"- Single-source critical suppliers: {s['single_source_critical_count']}",
        f"- Open SCRM POA&M items: {s['open_scrm_poam_total']}",
        "",
        "## Suppliers",
        "",
    ]
    if rep["suppliers"]:
        lines.append("| Supplier | Name | CAGE | Tier | Status | Spend (USD) | CUI | DFARS 7012 | SPRS | SPRS Age (d) | CMMC Target | NDAA 889 | FOCI | Single Source | Sub-Tier | Open POA&M | Score | Grade |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for x in rep["suppliers"]:
            age = x["sprs_age_days"] if x["sprs_age_days"] is not None else "n/a"
            sprs = x["sprs_score"] if x["sprs_score"] is not None else "n/a"
            lines.append(
                f"| {_scrm_md(x['sub_code'])} | {_scrm_md(x['supplier_name'])} | {_scrm_md(x['cage_code'])} | {x['supplier_tier']} | {x['status']} | "
                f"{x['annual_subcontract_usd']} | {'yes' if x['handles_cui'] else 'no'} | {'signed' if x['dfars_7012_flowdown_signed'] else 'missing'} | "
                f"{sprs} | {age} | {x['cmmc_target_level']} | {'current' if x['ndaa_889_rep_current'] else 'expired'} | "
                f"{'flagged' if x['foci_risk_flag'] else 'no'} | {'yes' if x['single_source_critical'] else 'no'} | "
                f"{'verified' if x['subtier_visibility_verified'] else 'unverified'} | {x['open_scrm_poam_count']} | {x['compliance_score']} | {x['risk_grade']} |"
            )
    else:
        lines.append("No suppliers matched the selected filters.")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.append("| Severity | Code | Supplier | Tier | Detail | Reference |")
        lines.append("|---|---|---|---|---|---|")
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_scrm_md(f['sub_code'])} | {f['supplier_tier']} | {_scrm_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Suppliers meet the audited DFARS flow-down, SPRS, NDAA 889, FOCI, sub-tier visibility and SCRM POA&M checks.")
    lines.extend(["", "## Prioritized Remediation", ""])
    if rep["prioritized_remediation"]:
        for x in rep["prioritized_remediation"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## Standards References", ""])
    for x in rep["standards_references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/scrm-subcontractor-flowdown-audit")
def api_contracts_scrm_subcontractor_flowdown_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_scrm_subcontractor_flowdown_audit(
        supplier_tier=p.get("supplier_tier") or "", status=p.get("status") or "",
        cui_only=p.get("cui_only"), flowdown_gap_only=p.get("flowdown_gap_only"), foci_only=p.get("foci_only"), contract_id=cid,
    )
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_scrm_subcontractor_flowdown_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-scrm-subcontractor-flowdown-audit.md"'},
        )
    return JSONResponse(rep)


SOVEREIGN_CLOUD_ENCLAVE_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_sovereign_cloud_enclaves (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    enclave_code TEXT UNIQUE NOT NULL,
    enclave_name TEXT NOT NULL,
    cloud_provider TEXT NOT NULL,
    region_code TEXT NOT NULL,
    impact_level TEXT NOT NULL,
    contract_id INTEGER,
    handles_itar_tdp INTEGER NOT NULL DEFAULT 0,
    sovereign_partition_verified INTEGER NOT NULL DEFAULT 1,
    us_person_admin_only INTEGER NOT NULL DEFAULT 1,
    byok_fips140_3_hsm INTEGER NOT NULL DEFAULT 1,
    dod_cap_egress_enforced INTEGER NOT NULL DEFAULT 1,
    unapproved_cross_region_flows INTEGER NOT NULL DEFAULT 0,
    pa_ato_expiry_date TEXT,
    last_pentest_date TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""


SCB_PROVIDERS = ("aws_govcloud", "azure_gov", "gcp_assured", "oci_gov", "eu_sovereign", "commercial_cloud")


SCB_IMPACTS = ("dod_il6", "dod_il5", "dod_il4", "fedramp_high", "fedramp_moderate", "eu_sovereign")


SCB_STATUSES = ("active", "remediation", "quarantined", "decommissioned")


SCB_HIGH_IMPACT = ("dod_il6", "dod_il5", "dod_il4", "fedramp_high")


SCB_DOD_IMPACT = ("dod_il6", "dod_il5", "dod_il4")


SCB_ATO_EXPIRING_DAYS = 60


SCB_ATO_APPROACHING_DAYS = 120


SCB_PENTEST_MAX_DAYS = 365


SCB_REFERENCES = [
    {"citation": "DoD Cloud Computing Security Requirements Guide (CC SRG) IL4\u2013IL6", "title": "Department of Defense Cloud Computing Security Requirements Guide", "relevance": "Impact Level 4 to 6 boundary requirements, sovereign and dedicated infrastructure, US-person administration, Cloud Access Point egress mediation and annual assessment"},
    {"citation": "FedRAMP High Baseline & Boundary Protection (NIST SC-7)", "title": "FedRAMP High Baseline and NIST SP 800-53 SC-7 Boundary Protection", "relevance": "Authorization boundary protection, controlled external connections, continuous monitoring and authorization expiry for high-impact federal workloads"},
    {"citation": "ITAR 22 CFR Part 120\u2013130 US-Person Technical Data Controls", "title": "International Traffic in Arms Regulations, 22 CFR Parts 120 through 130", "relevance": "Technical data and defense services may only be accessed by authorized US persons, including cloud administrators and support personnel"},
    {"citation": "FIPS 140-3 Level 3 Customer-Managed HSM Key Custody", "title": "FIPS 140-3 Security Requirements for Cryptographic Modules", "relevance": "Customer-managed keys (BYOK/HYOK) held in FIPS 140-3 Level 3 validated hardware security modules under customer custody"},
]


SCB_REMEDIATION = {
    "high_impact_outside_sovereign_partition": ("Relocate the high-impact or ITAR workload into a verified sovereign cloud partition (government or assured region) and record the partition verification", "DoD Cloud Computing Security Requirements Guide (CC SRG) IL4\u2013IL6"),
    "non_us_person_admin_access": ("Restrict administrative and support access on the ITAR or IL4\u2013IL6 enclave to verified US persons and remove non-US-person administrator roles", "ITAR 22 CFR Part 120\u2013130 US-Person Technical Data Controls"),
    "unapproved_cross_region_flows": ("Block the unapproved cross-region or non-sovereign egress data flows, route remaining egress through the approved boundary and document any approved exceptions", "FedRAMP High Baseline & Boundary Protection (NIST SC-7)"),
    "ato_expired": ("Renew the expired DoD CC SRG Provisional Authorization or FedRAMP ATO, or move the workload to an authorized enclave before further processing", "DoD Cloud Computing Security Requirements Guide (CC SRG) IL4\u2013IL6"),
    "missing_byok_fips140_3_hsm": ("Move customer-managed encryption keys into a FIPS 140-3 Level 3 HSM under customer custody (BYOK/HYOK) and record the key custody evidence", "FIPS 140-3 Level 3 Customer-Managed HSM Key Custody"),
    "dod_cap_egress_not_enforced": ("Enforce DoD Cloud Access Point (CAP/BCAP) boundary egress mediation for the IL4\u2013IL6 enclave and verify that direct internet egress is blocked", "DoD Cloud Computing Security Requirements Guide (CC SRG) IL4\u2013IL6"),
    "ato_expiring_within_60_days": ("Start the Provisional Authorization or ATO renewal package now so the authorization is renewed before it expires within 60 days", "FedRAMP High Baseline & Boundary Protection (NIST SC-7)"),
    "annual_pentest_overdue": ("Schedule and complete the annual FedRAMP / DoD SRG enclave penetration test and record the completion date", "FedRAMP High Baseline & Boundary Protection (NIST SC-7)"),
    "ato_renewal_within_120_days": ("Plan the Provisional Authorization or ATO renewal package ahead of the expiry date, which is within 120 days", "FedRAMP High Baseline & Boundary Protection (NIST SC-7)"),
    "enclave_in_boundary_remediation": ("Track the active boundary remediation plan to closure and return the enclave to active status with evidence", "FedRAMP High Baseline & Boundary Protection (NIST SC-7)"),
}


SCB_ORDER = list(SCB_REMEDIATION)


def ensure_sovereign_cloud_enclave_table() -> None:
    try:
        with conn() as c:
            c.executescript(SOVEREIGN_CLOUD_ENCLAVE_SCHEMA)
    except Exception:
        pass


def _scb_grade(score: float, crit: int, high: int) -> str:
    if crit > 0 or score < 60.0:
        return "FAIL"
    if score < 85.0 or high > 0:
        return "WARN"
    return "PASS"


def _scb_norm(v) -> str:
    return str(v or "").strip().lower().replace("-", "_").replace(" ", "_")


def _scb_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def build_sovereign_cloud_il5_boundary_audit(cloud_provider: str = "", impact_level: str = "", status: str = "", itar_only=None, boundary_drift_only=None, contract_id: int = 0) -> dict:
    """Audit sovereign cloud data residency, FedRAMP High / DoD IL4-IL6 boundaries, BYOK/FIPS HSM key custody and ITAR geo-fencing."""
    ensure_sovereign_cloud_enclave_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    provider_filter = _scb_norm(cloud_provider)
    if provider_filter not in SCB_PROVIDERS:
        provider_filter = ""
    impact_filter = _scb_norm(impact_level)
    if impact_filter not in SCB_IMPACTS:
        impact_filter = ""
    status_filter = _scb_norm(status)
    if status_filter not in SCB_STATUSES:
        status_filter = ""
    itar_filter = _vt_bool_filter(itar_only) == 1
    drift_filter = _vt_bool_filter(boundary_drift_only) == 1
    cid_filter = max(0, _ci_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, enclave_code, enclave_name, cloud_provider, region_code, impact_level, contract_id, handles_itar_tdp, "
        "sovereign_partition_verified, us_person_admin_only, byok_fips140_3_hsm, dod_cap_egress_enforced, "
        "unapproved_cross_region_flows, pa_ato_expiry_date, last_pentest_date, status, notes, created_at, updated_at "
        "FROM k_sovereign_cloud_enclaves ORDER BY enclave_code, id"
    )
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if provider_filter:
        rows = [r for r in rows if _scb_norm(r.get("cloud_provider")) == provider_filter]
    if impact_filter:
        rows = [r for r in rows if _scb_norm(r.get("impact_level")) == impact_filter]
    if status_filter:
        rows = [r for r in rows if _scb_norm(r.get("status")) == status_filter]

    findings: list[dict] = []
    enclaves: list[dict] = []

    for r in rows:
        eid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid is not None else 0
        code = str(r.get("enclave_code") or "").strip()
        name = str(r.get("enclave_name") or "").strip()
        provider = _scb_norm(r.get("cloud_provider"))
        region = str(r.get("region_code") or "").strip()
        impact = _scb_norm(r.get("impact_level"))
        st = _scb_norm(r.get("status")) or "active"
        itar = _bcp_flag(r.get("handles_itar_tdp"), 0)
        partition = _bcp_flag(r.get("sovereign_partition_verified"), 1)
        us_admin = _bcp_flag(r.get("us_person_admin_only"), 1)
        byok = _bcp_flag(r.get("byok_fips140_3_hsm"), 1)
        cap = _bcp_flag(r.get("dod_cap_egress_enforced"), 1)
        flows = max(0, _ci_int(r.get("unapproved_cross_region_flows"), 0))
        ato_raw = str(r.get("pa_ato_expiry_date") or "").strip()
        ato = _vt_date(ato_raw)
        pentest_raw = str(r.get("last_pentest_date") or "").strip()
        pentest = _vt_date(pentest_raw)
        label = f"{code} {name}".strip()
        row_findings: list[dict] = []

        days_to_ato = (ato - today).days if ato is not None else None
        days_since_pentest = (today - pentest).days if pentest is not None else None
        high_or_itar = impact in SCB_HIGH_IMPACT or itar
        dod_or_itar = impact in SCB_DOD_IMPACT or itar
        partition_drift = (not partition) or provider == "commercial_cloud"
        non_us_admin_drift = not us_admin
        boundary_drift = (high_or_itar and partition_drift) or (dod_or_itar and non_us_admin_drift) or flows > 0 or (not partition)

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "enclave_id": eid, "enclave_code": code, "enclave_name": name,
                "cloud_provider": provider, "impact_level": impact, "status": st, "contract_id": cid or None,
                "detail": detail, "clause": SCB_REMEDIATION[fcode][1],
            }
            findings.append(f)
            row_findings.append(f)

        if high_or_itar and partition_drift:
            add("CRITICAL", "high_impact_outside_sovereign_partition", f"{label}: high-impact or ITAR workload placed outside a verified sovereign cloud partition (provider {provider or 'unknown'}, partition verified {'yes' if partition else 'no'})")
        if dod_or_itar and non_us_admin_drift:
            add("CRITICAL", "non_us_person_admin_access", f"{label}: non-US-person administrative access permitted on an ITAR or IL4\u2013IL6 enclave")
        if flows > 0:
            add("CRITICAL", "unapproved_cross_region_flows", f"{label}: {flows} unapproved cross-region or non-sovereign egress data flow(s) detected")
        if days_to_ato is not None and days_to_ato < 0:
            add("CRITICAL", "ato_expired", f"{label}: DoD CC SRG Provisional Authorization / FedRAMP ATO expired {-days_to_ato} day(s) ago")

        if not byok:
            add("HIGH", "missing_byok_fips140_3_hsm", f"{label}: customer-managed FIPS 140-3 Level 3 HSM BYOK/HYOK key custody missing")
        if impact in SCB_DOD_IMPACT and not cap:
            add("HIGH", "dod_cap_egress_not_enforced", f"{label}: DoD Cloud Access Point / BCAP boundary egress mediation not enforced")
        if days_to_ato is not None and 0 <= days_to_ato <= SCB_ATO_EXPIRING_DAYS:
            add("HIGH", "ato_expiring_within_60_days", f"{label}: Provisional Authorization / ATO expiring in {days_to_ato} day(s), within 60 days")
        if days_since_pentest is None or days_since_pentest > SCB_PENTEST_MAX_DAYS:
            if days_since_pentest is None:
                add("HIGH", "annual_pentest_overdue", f"{label}: annual FedRAMP / DoD SRG enclave penetration test date is missing or invalid")
            else:
                add("HIGH", "annual_pentest_overdue", f"{label}: last enclave penetration test was {days_since_pentest} days ago, annual test overdue by more than 365 days")

        if days_to_ato is not None and SCB_ATO_EXPIRING_DAYS < days_to_ato <= SCB_ATO_APPROACHING_DAYS:
            add("MEDIUM", "ato_renewal_within_120_days", f"{label}: Provisional Authorization / ATO renewal approaching in {days_to_ato} day(s), within 120 days")
        if st == "remediation":
            add("MEDIUM", "enclave_in_boundary_remediation", f"{label}: enclave currently in active boundary remediation")

        crit = sum(1 for f in row_findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in row_findings if f["severity"] == "HIGH")
        med = sum(1 for f in row_findings if f["severity"] == "MEDIUM")
        score = round(max(0.0, 100.0 - 25.0 * crit - 12.0 * high - 5.0 * med), 1)
        grade = _scb_grade(score, crit, high)

        enclaves.append({
            "enclave_id": eid, "contract_id": cid or None, "enclave_code": code, "enclave_name": name,
            "cloud_provider": provider, "region_code": region, "impact_level": impact, "status": st,
            "handles_itar_tdp": 1 if itar else 0,
            "sovereign_partition_verified": 1 if partition else 0,
            "us_person_admin_only": 1 if us_admin else 0,
            "byok_fips140_3_hsm": 1 if byok else 0,
            "dod_cap_egress_enforced": 1 if cap else 0,
            "unapproved_cross_region_flows": flows,
            "pa_ato_expiry_date": ato_raw or None, "days_to_ato_expiry": days_to_ato,
            "last_pentest_date": pentest_raw or None, "days_since_pentest": days_since_pentest,
            "sovereign_partition_drift": partition_drift,
            "non_us_admin_drift": non_us_admin_drift,
            "boundary_drift": boundary_drift,
            "notes": str(r.get("notes") or ""),
            "created_at": str(r.get("created_at") or "") or None, "updated_at": str(r.get("updated_at") or "") or None,
            "critical_findings": crit, "high_findings": high, "medium_findings": med,
            "compliance_score": score, "risk_grade": grade,
            "has_findings": bool(row_findings), "finding_codes": [f["code"] for f in row_findings],
        })

    if itar_filter:
        enclaves = [x for x in enclaves if x["handles_itar_tdp"]]
    if drift_filter:
        enclaves = [x for x in enclaves if x["boundary_drift"]]
    keep = {x["enclave_id"] for x in enclaves}
    findings = [f for f in findings if f["enclave_id"] in keep]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["enclave_code"], f["enclave_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    average = round(sum(x["compliance_score"] for x in enclaves) / len(enclaves), 1) if enclaves else 100.0
    overall = _scb_grade(average, crit, high)

    remediation = []
    for fcode in SCB_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = SCB_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "enclaves": sorted({h["enclave_code"] or h["enclave_name"] for h in hits}),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "filters": {
            "cloud_provider": provider_filter or None,
            "impact_level": impact_filter or None,
            "status": status_filter or None,
            "itar_only": itar_filter,
            "boundary_drift_only": drift_filter,
            "contract_id": cid_filter or None,
        },
        "summary": {
            "total_enclaves": len(enclaves),
            "pass_count": sum(1 for x in enclaves if x["risk_grade"] == "PASS"),
            "warn_count": sum(1 for x in enclaves if x["risk_grade"] == "WARN"),
            "fail_count": sum(1 for x in enclaves if x["risk_grade"] == "FAIL"),
            "overall_grade": overall,
            "average_score": average,
            "itar_enclave_count": sum(1 for x in enclaves if x["handles_itar_tdp"]),
            "sovereign_partition_drift_count": sum(1 for x in enclaves if x["sovereign_partition_drift"]),
            "non_us_admin_drift_count": sum(1 for x in enclaves if x["non_us_admin_drift"]),
            "unapproved_egress_flows_total": sum(x["unapproved_cross_region_flows"] for x in enclaves),
            "missing_byok_hsm_count": sum(1 for x in enclaves if not x["byok_fips140_3_hsm"]),
            "expired_or_expiring_ato_count": sum(1 for x in enclaves if x["days_to_ato_expiry"] is not None and x["days_to_ato_expiry"] <= SCB_ATO_EXPIRING_DAYS),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "enclaves": enclaves,
        "findings": findings,
        "prioritized_remediation": remediation,
        "calculation_notes": [
            "days_to_ato_expiry = pa_ato_expiry_date - local date.today(), or null when the date is missing or invalid",
            "days_since_pentest = local date.today() - last_pentest_date, or null when the date is missing or invalid",
            "sovereign_partition_drift is true when sovereign_partition_verified is false or cloud_provider is commercial_cloud; non_us_admin_drift is true when us_person_admin_only is false",
            "boundary_drift_only keeps enclaves where a high-impact or ITAR workload sits outside a verified sovereign partition, an ITAR or IL4-IL6 enclave allows non-US-person administrators, unapproved cross-region flows are above 0, or the sovereign partition is not verified",
            "itar_only keeps enclaves with handles_itar_tdp set",
            "expired_or_expiring_ato_count counts enclaves whose authorization is expired or expires within 60 days",
            "score = max(0, 100 - 25 * critical - 12 * high - 5 * medium); FAIL if any critical or score < 60, WARN if score < 85 or any high, else PASS",
            "overall_grade applies the same grade rule to average_score and the findings across the filtered enclaves",
        ],
        "standards_references": [dict(x) for x in SCB_REFERENCES],
    }


def render_sovereign_cloud_il5_boundary_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive Sovereign Cloud Data-Residency, FedRAMP High / DoD IL4\u2013IL6 Boundary, BYOK/FIPS HSM & ITAR Geo-Fencing Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        "## Summary",
        "",
        f"- Overall grade: **{s['overall_grade']}** (average score {s['average_score']})",
        f"- Enclaves audited: {s['total_enclaves']} (PASS {s['pass_count']}, WARN {s['warn_count']}, FAIL {s['fail_count']})",
        f"- Findings: Critical {s['critical_findings']}, High {s['high_findings']}, Medium {s['medium_findings']}",
        f"- ITAR technical data enclaves: {s['itar_enclave_count']}",
        f"- Sovereign partition drift: {s['sovereign_partition_drift_count']}",
        f"- Non-US-person administrator drift: {s['non_us_admin_drift_count']}",
        f"- Unapproved cross-region egress flows: {s['unapproved_egress_flows_total']}",
        f"- Enclaves missing BYOK FIPS 140-3 HSM key custody: {s['missing_byok_hsm_count']}",
        f"- Expired or expiring (within 60 days) authorizations: {s['expired_or_expiring_ato_count']}",
        "",
        "## Enclaves",
        "",
    ]
    if rep["enclaves"]:
        lines.append("| Enclave | Name | Provider | Region | Impact | Status | ITAR | Partition | US-person admin | BYOK HSM | DoD CAP | Cross-region flows | Days to ATO | Days since pentest | Score | Grade |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for x in rep["enclaves"]:
            ato = x["days_to_ato_expiry"] if x["days_to_ato_expiry"] is not None else "n/a"
            pt = x["days_since_pentest"] if x["days_since_pentest"] is not None else "n/a"
            lines.append(
                f"| {_scb_md(x['enclave_code'])} | {_scb_md(x['enclave_name'])} | {x['cloud_provider']} | {_scb_md(x['region_code'])} | {x['impact_level']} | {x['status']} | "
                f"{'yes' if x['handles_itar_tdp'] else 'no'} | {'yes' if x['sovereign_partition_verified'] else 'no'} | {'yes' if x['us_person_admin_only'] else 'no'} | "
                f"{'yes' if x['byok_fips140_3_hsm'] else 'no'} | {'yes' if x['dod_cap_egress_enforced'] else 'no'} | {x['unapproved_cross_region_flows']} | "
                f"{ato} | {pt} | {x['compliance_score']} | {x['risk_grade']} |"
            )
    else:
        lines.append("No enclaves matched the selected filters.")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.append("| Severity | Code | Enclave | Impact | Detail | Reference |")
        lines.append("|---|---|---|---|---|---|")
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_scb_md(f['enclave_code'])} | {f['impact_level']} | {_scb_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Enclaves meet the audited sovereign partition, US-person administration, egress, authorization, BYOK HSM, DoD CAP and penetration test checks.")
    lines.extend(["", "## Prioritized Remediation", ""])
    if rep["prioritized_remediation"]:
        for x in rep["prioritized_remediation"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## Standards References", ""])
    for x in rep["standards_references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/sovereign-cloud-il5-boundary-audit")
def api_contracts_sovereign_cloud_il5_boundary_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_sovereign_cloud_il5_boundary_audit(
        cloud_provider=p.get("cloud_provider") or "", impact_level=p.get("impact_level") or "", status=p.get("status") or "",
        itar_only=p.get("itar_only"), boundary_drift_only=p.get("boundary_drift_only"), contract_id=cid,
    )
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_sovereign_cloud_il5_boundary_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-sovereign-cloud-il5-boundary-audit.md"'},
        )
    return JSONResponse(rep)




TECH_DEBT_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_tech_debt_modernization_apps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_code TEXT UNIQUE NOT NULL,
    app_name TEXT NOT NULL,
    business_unit TEXT NOT NULL,
    app_tier TEXT NOT NULL,
    contract_id INTEGER,
    runtime_stack TEXT NOT NULL,
    eos_date TEXT,
    security_patches_available INTEGER NOT NULL DEFAULT 1,
    annual_ktlo_spend_usd REAL NOT NULL DEFAULT 0.0,
    annual_modernization_spend_usd REAL NOT NULL DEFAULT 0.0,
    estimated_replatform_cost_usd REAL NOT NULL DEFAULT 0.0,
    projected_annual_savings_usd REAL NOT NULL DEFAULT 0.0,
    release_cadence_days INTEGER NOT NULL DEFAULT 30,
    sme_bus_factor INTEGER NOT NULL DEFAULT 3,
    runbook_documented INTEGER NOT NULL DEFAULT 1,
    retirement_plan_approved INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""


TECH_DEBT_TIERS = ("mission_critical", "tier1_erp", "public_portal", "internal_ops", "legacy_mainframe", "analytics_platform")


TECH_DEBT_CRITICAL_TIERS = ("mission_critical", "tier1_erp", "legacy_mainframe")


TECH_DEBT_STATUSES = ("active", "modernizing", "retiring", "decommissioned")


TECH_DEBT_EOS_NEAR_DAYS = 180


TECH_DEBT_EOS_YEAR_DAYS = 365


TECH_DEBT_CADENCE_LIMIT_DAYS = 180


TECH_DEBT_KTLO_RATIO_LIMIT = 80.0


TECH_DEBT_KTLO_SPEND_FLOOR = 250000.0


TECH_DEBT_REFERENCES = [
    {"citation": "FITARA \u2014 Federal IT Acquisition Reform Act Incremental Delivery", "title": "Federal Information Technology Acquisition Reform Act incremental development and delivery expectations", "relevance": "Incremental delivery of IT investments, with releases no more than 180 days apart, and agency CIO oversight of IT portfolio spend"},
    {"citation": "OMB Circular A-11 Capital Planning & Investment Control (CPIC)", "title": "Preparation, Submission, and Execution of the Budget, Capital Programming Guide", "relevance": "Capital planning for IT investments, the balance of operations and maintenance (keep-the-lights-on) spend against development, modernization and enhancement spend"},
    {"citation": "CISA BOD 26-02 / NIST SA-22 Unsupported System Components", "title": "Mitigating Risk From End-of-Support Edge Devices and NIST SP 800-53 SA-22 unsupported system components", "relevance": "Unsupported components that no longer receive security patches must be replaced, retired or placed under an approved mitigation plan"},
    {"citation": "Technology Modernization Fund (TMF) Legacy Modernization ROI", "title": "Technology Modernization Fund investment criteria for legacy IT modernization", "relevance": "Business case for replatforming legacy applications, including estimated replatform cost, projected annual savings and payback period"},
]


TECH_DEBT_REMEDIATION = {
    "unsupported_stack_no_security_patches": ("Replace, replatform or isolate the application running on an unsupported stack that receives no security patches, and apply compensating controls until it is retired", "CISA BOD 26-02 / NIST SA-22 Unsupported System Components"),
    "eos_passed_no_retirement_plan": ("Approve a retirement or replatform plan with funded milestones for the application that is past its End-of-Support date", "CISA BOD 26-02 / NIST SA-22 Unsupported System Components"),
    "critical_bus_factor_runbook_missing": ("Cross-train at least one additional maintainer and document the operational and rebuild runbooks for the mission-critical application", "OMB Circular A-11 Capital Planning & Investment Control (CPIC)"),
    "eos_passed_decommission_pending": ("Execute the approved retirement plan and complete decommission of the application that is past its End-of-Support date", "CISA BOD 26-02 / NIST SA-22 Unsupported System Components"),
    "eos_within_180_no_retirement_plan": ("Approve a retirement or replatform plan before the End-of-Support date, which falls within 180 days", "CISA BOD 26-02 / NIST SA-22 Unsupported System Components"),
    "excessive_ktlo_ratio": ("Rebalance the IT budget from keep-the-lights-on maintenance toward modernization and build a modernization business case for capital planning review", "OMB Circular A-11 Capital Planning & Investment Control (CPIC)"),
    "fitara_release_cadence_breach": ("Shorten the release cadence to 180 days or less to meet the FITARA incremental delivery expectation", "FITARA \u2014 Federal IT Acquisition Reform Act Incremental Delivery"),
    "bus_factor_one": ("Reduce key-person maintainer concentration by cross-training or assigning a second qualified maintainer", "OMB Circular A-11 Capital Planning & Investment Control (CPIC)"),
    "runbook_missing": ("Document the operational and rebuild runbooks for the application", "OMB Circular A-11 Capital Planning & Investment Control (CPIC)"),
    "eos_within_12_months": ("Plan the End-of-Support transition and budget the replatform or retirement within the next capital planning cycle", "Technology Modernization Fund (TMF) Legacy Modernization ROI"),
}


TECH_DEBT_ORDER = list(TECH_DEBT_REMEDIATION)


def ensure_tech_debt_modernization_table() -> None:
    try:
        with conn() as c:
            c.executescript(TECH_DEBT_SCHEMA)
    except Exception:
        pass


def _tech_debt_grade(score: float, crit: int, high: int) -> str:
    if crit > 0 or score < 60.0:
        return "FAIL"
    if score < 85.0 or high > 0:
        return "WARN"
    return "PASS"


def _tech_debt_float(v, default: float) -> float:
    try:
        return float(v if v is not None and v != "" else default)
    except (TypeError, ValueError):
        return default


def _tech_debt_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def build_tech_debt_fitara_modernization_audit(app_tier: str = "", status: str = "", eos_only=None, high_ktlo_only=None, contract_id: int = 0) -> dict:
    """Audit enterprise and federal technical debt, legacy End-of-Support application retirement and FITARA / OMB A-11 modernization capital planning."""
    ensure_tech_debt_modernization_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    tier_filter = str(app_tier or "").strip().lower().replace("-", "_").replace(" ", "_")
    if tier_filter not in TECH_DEBT_TIERS:
        tier_filter = ""
    status_filter = str(status or "").strip().lower().replace("-", "_").replace(" ", "_")
    if status_filter not in TECH_DEBT_STATUSES:
        status_filter = ""
    eos_filter = _vt_bool_filter(eos_only) == 1
    ktlo_filter = _vt_bool_filter(high_ktlo_only) == 1
    cid_filter = max(0, _ci_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, app_code, app_name, business_unit, app_tier, contract_id, runtime_stack, eos_date, security_patches_available, "
        "annual_ktlo_spend_usd, annual_modernization_spend_usd, estimated_replatform_cost_usd, projected_annual_savings_usd, "
        "release_cadence_days, sme_bus_factor, runbook_documented, retirement_plan_approved, status, notes, created_at, updated_at "
        "FROM k_tech_debt_modernization_apps ORDER BY app_code, id"
    )
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if tier_filter:
        rows = [r for r in rows if str(r.get("app_tier") or "").strip().lower() == tier_filter]
    if status_filter:
        rows = [r for r in rows if str(r.get("status") or "").strip().lower() == status_filter]

    findings: list[dict] = []
    apps: list[dict] = []

    for r in rows:
        aid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid is not None else 0
        code = str(r.get("app_code") or "").strip()
        name = str(r.get("app_name") or "").strip()
        tier = str(r.get("app_tier") or "").strip().lower()
        st = str(r.get("status") or "").strip().lower()
        eos_raw = str(r.get("eos_date") or "").strip()
        eos = _vt_date(eos_raw)
        days_to_eos = (eos - today).days if eos is not None else None
        patches = _bcp_flag(r.get("security_patches_available"), 1)
        ktlo = max(0.0, _tech_debt_float(r.get("annual_ktlo_spend_usd"), 0.0))
        modern = max(0.0, _tech_debt_float(r.get("annual_modernization_spend_usd"), 0.0))
        replatform = max(0.0, _tech_debt_float(r.get("estimated_replatform_cost_usd"), 0.0))
        savings = max(0.0, _tech_debt_float(r.get("projected_annual_savings_usd"), 0.0))
        cadence = max(0, _ci_int(r.get("release_cadence_days"), 30))
        bus = max(0, _ci_int(r.get("sme_bus_factor"), 3))
        runbook = _bcp_flag(r.get("runbook_documented"), 1)
        plan = _bcp_flag(r.get("retirement_plan_approved"), 0)
        total = round(ktlo + modern, 2)
        ratio = round((ktlo / total) * 100.0, 2) if total > 0 else 0.0
        payback = round((replatform / savings) * 12.0, 1) if savings > 0 else None
        label = f"{code} {name}".strip()
        row_findings: list[dict] = []
        eos_overdue = days_to_eos is not None and days_to_eos < 0
        high_ktlo = ratio >= TECH_DEBT_KTLO_RATIO_LIMIT and total >= TECH_DEBT_KTLO_SPEND_FLOOR

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "app_id": aid, "app_code": code, "app_name": name,
                "app_tier": tier, "status": st, "contract_id": cid or None, "detail": detail,
                "clause": TECH_DEBT_REMEDIATION[fcode][1],
            }
            findings.append(f)
            row_findings.append(f)

        if not patches:
            add("CRITICAL", "unsupported_stack_no_security_patches", f"{label}: application running on unsupported stack with zero security patches available")
        if eos_overdue and not plan:
            add("CRITICAL", "eos_passed_no_retirement_plan", f"{label}: past End-of-Support date by {abs(days_to_eos)} day(s) with no approved retirement or replatform plan")
        if tier in TECH_DEBT_CRITICAL_TIERS and bus <= 1 and not runbook:
            add("CRITICAL", "critical_bus_factor_runbook_missing", f"{label}: mission-critical application with bus-factor {bus} and missing operational runbooks")

        if eos_overdue and plan:
            add("HIGH", "eos_passed_decommission_pending", f"{label}: past End-of-Support date by {abs(days_to_eos)} day(s); retirement plan approved but decommission still pending")
        if days_to_eos is not None and 0 <= days_to_eos <= TECH_DEBT_EOS_NEAR_DAYS and not plan:
            add("HIGH", "eos_within_180_no_retirement_plan", f"{label}: End-of-Support approaching in {days_to_eos} day(s), within 180 days, without an approved retirement plan")
        if high_ktlo:
            add("HIGH", "excessive_ktlo_ratio", f"{label}: keep-the-lights-on maintenance is {ratio}% of IT spend ({round(total, 2)} USD), at or above the 80% FITARA / OMB A-11 red flag")
        if cadence > TECH_DEBT_CADENCE_LIMIT_DAYS:
            add("HIGH", "fitara_release_cadence_breach", f"{label}: release cadence of {cadence} days exceeds the 180-day FITARA incremental delivery threshold")

        if bus <= 1:
            add("MEDIUM", "bus_factor_one", f"{label}: key-person maintainer concentration risk with bus factor {bus}")
        if not runbook:
            add("MEDIUM", "runbook_missing", f"{label}: operational and rebuild runbook documentation missing")
        if days_to_eos is not None and TECH_DEBT_EOS_NEAR_DAYS < days_to_eos <= TECH_DEBT_EOS_YEAR_DAYS:
            add("MEDIUM", "eos_within_12_months", f"{label}: End-of-Support approaching in {days_to_eos} day(s), within 12 months")

        crit = sum(1 for f in row_findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in row_findings if f["severity"] == "HIGH")
        med = sum(1 for f in row_findings if f["severity"] == "MEDIUM")
        score = round(max(0.0, 100.0 - 25.0 * crit - 12.0 * high - 5.0 * med), 1)
        grade = _tech_debt_grade(score, crit, high)

        apps.append({
            "app_id": aid, "contract_id": cid or None, "app_code": code, "app_name": name,
            "business_unit": str(r.get("business_unit") or "").strip(), "app_tier": tier, "status": st,
            "runtime_stack": str(r.get("runtime_stack") or "").strip(),
            "eos_date": eos_raw or None, "days_to_eos": days_to_eos,
            "security_patches_available": 1 if patches else 0,
            "annual_ktlo_spend_usd": round(ktlo, 2), "annual_modernization_spend_usd": round(modern, 2),
            "total_it_spend_usd": total, "ktlo_ratio_pct": ratio,
            "estimated_replatform_cost_usd": round(replatform, 2), "projected_annual_savings_usd": round(savings, 2),
            "payback_months": payback,
            "release_cadence_days": cadence, "sme_bus_factor": bus,
            "runbook_documented": 1 if runbook else 0, "retirement_plan_approved": 1 if plan else 0,
            "eos_overdue": bool(eos_overdue), "high_ktlo": bool(high_ktlo),
            "fitara_cadence_breach": bool(cadence > TECH_DEBT_CADENCE_LIMIT_DAYS),
            "notes": str(r.get("notes") or ""),
            "created_at": str(r.get("created_at") or "") or None, "updated_at": str(r.get("updated_at") or "") or None,
            "critical_findings": crit, "high_findings": high, "medium_findings": med,
            "modernization_score": score, "risk_grade": grade,
            "has_findings": bool(row_findings), "finding_codes": [f["code"] for f in row_findings],
        })

    if eos_filter:
        apps = [x for x in apps if x["days_to_eos"] is not None and x["days_to_eos"] <= TECH_DEBT_EOS_YEAR_DAYS]
    if ktlo_filter:
        apps = [x for x in apps if x["high_ktlo"]]
    keep = {x["app_id"] for x in apps}
    findings = [f for f in findings if f["app_id"] in keep]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["app_code"], f["app_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    average = round(sum(x["modernization_score"] for x in apps) / len(apps), 1) if apps else 100.0
    overall = _tech_debt_grade(average, crit, high)

    remediation = []
    for fcode in TECH_DEBT_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = TECH_DEBT_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "apps": sorted({h["app_code"] or h["app_name"] for h in hits}),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    total_ktlo = round(sum(x["annual_ktlo_spend_usd"] for x in apps), 2)
    total_modern = round(sum(x["annual_modernization_spend_usd"] for x in apps), 2)
    portfolio_total = round(total_ktlo + total_modern, 2)
    portfolio_ratio = round((total_ktlo / portfolio_total) * 100.0, 2) if portfolio_total > 0 else 0.0

    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "filters": {
            "app_tier": tier_filter or None,
            "status": status_filter or None,
            "eos_only": eos_filter,
            "high_ktlo_only": ktlo_filter,
            "contract_id": cid_filter or None,
        },
        "summary": {
            "total_apps": len(apps),
            "pass_count": sum(1 for x in apps if x["risk_grade"] == "PASS"),
            "warn_count": sum(1 for x in apps if x["risk_grade"] == "WARN"),
            "fail_count": sum(1 for x in apps if x["risk_grade"] == "FAIL"),
            "overall_grade": overall,
            "average_score": average,
            "total_ktlo_spend_usd": total_ktlo,
            "total_modernization_spend_usd": total_modern,
            "portfolio_ktlo_ratio_pct": portfolio_ratio,
            "total_replatform_cost_usd": round(sum(x["estimated_replatform_cost_usd"] for x in apps), 2),
            "total_projected_annual_savings_usd": round(sum(x["projected_annual_savings_usd"] for x in apps), 2),
            "eos_overdue_count": sum(1 for x in apps if x["eos_overdue"]),
            "unpatched_stack_count": sum(1 for x in apps if not x["security_patches_available"]),
            "fitara_cadence_breach_count": sum(1 for x in apps if x["fitara_cadence_breach"]),
            "bus_factor_one_count": sum(1 for x in apps if x["sme_bus_factor"] <= 1),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "apps": apps,
        "findings": findings,
        "prioritized_remediation": remediation,
        "calculation_notes": [
            "days_to_eos = eos_date - local date.today(), or null when eos_date is missing or invalid; negative means past End-of-Support",
            "total_it_spend_usd = annual_ktlo_spend_usd + annual_modernization_spend_usd; ktlo_ratio_pct = annual_ktlo_spend_usd / total_it_spend_usd * 100, or 0 when total IT spend is 0",
            "payback_months = estimated_replatform_cost_usd / projected_annual_savings_usd * 12, or null when projected annual savings is 0",
            "eos_only keeps applications past End-of-Support or reaching End-of-Support within 365 days; high_ktlo_only keeps applications with a keep-the-lights-on ratio of at least 80% and total IT spend of at least 250,000 USD",
            "portfolio_ktlo_ratio_pct = total keep-the-lights-on spend / total IT spend across the filtered applications",
            "score = max(0, 100 - 25 * critical - 12 * high - 5 * medium); FAIL if any critical or score < 60, WARN if score < 85 or any high, else PASS",
            "overall_grade applies the same grade rule to average_score and the findings across the filtered applications",
        ],
        "standards_references": [dict(x) for x in TECH_DEBT_REFERENCES],
    }


def render_tech_debt_fitara_modernization_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive Technical Debt, Legacy End-of-Support Retirement & FITARA / OMB A-11 Modernization Capital-Planning Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        "## Summary",
        "",
        f"- Overall grade: **{s['overall_grade']}** (average score {s['average_score']})",
        f"- Applications audited: {s['total_apps']} (PASS {s['pass_count']}, WARN {s['warn_count']}, FAIL {s['fail_count']})",
        f"- Findings: Critical {s['critical_findings']}, High {s['high_findings']}, Medium {s['medium_findings']}",
        f"- Annual keep-the-lights-on spend: {s['total_ktlo_spend_usd']} USD; annual modernization spend: {s['total_modernization_spend_usd']} USD",
        f"- Portfolio keep-the-lights-on ratio: {s['portfolio_ktlo_ratio_pct']}%",
        f"- Estimated replatform cost: {s['total_replatform_cost_usd']} USD; projected annual savings: {s['total_projected_annual_savings_usd']} USD",
        f"- Past End-of-Support: {s['eos_overdue_count']}; unsupported stacks with no security patches: {s['unpatched_stack_count']}",
        f"- FITARA release cadence breaches (> 180 days): {s['fitara_cadence_breach_count']}",
        f"- Applications with bus factor <= 1: {s['bus_factor_one_count']}",
        "",
        "## Applications",
        "",
    ]
    if rep["apps"]:
        lines.append("| Application | Name | Business Unit | Tier | Status | EoS Date | Days to EoS | Patches | KTLO (USD) | Modernization (USD) | KTLO % | Payback (mo) | Cadence (d) | Bus Factor | Runbook | Retirement Plan | Score | Grade |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for x in rep["apps"]:
            days = x["days_to_eos"] if x["days_to_eos"] is not None else "n/a"
            pay = x["payback_months"] if x["payback_months"] is not None else "n/a"
            lines.append(
                f"| {_tech_debt_md(x['app_code'])} | {_tech_debt_md(x['app_name'])} | {_tech_debt_md(x['business_unit'])} | {x['app_tier']} | {x['status']} | "
                f"{x['eos_date'] or 'n/a'} | {days} | {'yes' if x['security_patches_available'] else 'none'} | "
                f"{x['annual_ktlo_spend_usd']} | {x['annual_modernization_spend_usd']} | {x['ktlo_ratio_pct']} | {pay} | "
                f"{x['release_cadence_days']} | {x['sme_bus_factor']} | {'yes' if x['runbook_documented'] else 'missing'} | "
                f"{'approved' if x['retirement_plan_approved'] else 'none'} | {x['modernization_score']} | {x['risk_grade']} |"
            )
    else:
        lines.append("No applications matched the selected filters.")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.append("| Severity | Code | Application | Tier | Detail | Reference |")
        lines.append("|---|---|---|---|---|---|")
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_tech_debt_md(f['app_code'])} | {f['app_tier']} | {_tech_debt_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Applications meet the audited End-of-Support, security patch, keep-the-lights-on spend, FITARA release cadence, bus factor and runbook checks.")
    lines.extend(["", "## Prioritized Remediation", ""])
    if rep["prioritized_remediation"]:
        for x in rep["prioritized_remediation"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## Standards References", ""])
    for x in rep["standards_references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/tech-debt-fitara-modernization-audit")
def api_contracts_tech_debt_fitara_modernization_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_tech_debt_fitara_modernization_audit(
        app_tier=p.get("app_tier") or "", status=p.get("status") or "",
        eos_only=p.get("eos_only"), high_ktlo_only=p.get("high_ktlo_only"), contract_id=cid,
    )
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_tech_debt_fitara_modernization_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-tech-debt-fitara-modernization-audit.md"'},
        )
    return JSONResponse(rep)


WORKFORCE_8140_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_workforce_8140_assignments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assignment_code TEXT UNIQUE NOT NULL,
    role_title TEXT NOT NULL,
    personnel_handle TEXT NOT NULL,
    work_role_code TEXT NOT NULL,
    proficiency_level TEXT NOT NULL,
    contract_id INTEGER,
    is_key_personnel INTEGER NOT NULL DEFAULT 0,
    co_substitution_approved INTEGER NOT NULL DEFAULT 1,
    required_cert_name TEXT NOT NULL,
    cert_held INTEGER NOT NULL DEFAULT 1,
    cert_expiry_date TEXT,
    cpe_credits_completed INTEGER NOT NULL DEFAULT 40,
    cpe_credits_required INTEGER NOT NULL DEFAULT 40,
    backup_bench_count INTEGER NOT NULL DEFAULT 2,
    monthly_billable_value_usd REAL NOT NULL DEFAULT 0.0,
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""


WF8_LEVELS = ("basic", "intermediate", "advanced", "iat_ii", "iat_iii", "iam_iii")


WF8_STATUSES = ("active", "vacant", "substitution_pending", "transitioning")


WF8_VACANT_STATES = ("vacant", "substitution_pending")


WF8_EXPIRING_DAYS = 60


WF8_RENEWAL_DAYS = 120


WF8_CPE_WINDOW_DAYS = 90


WF8_REFERENCES = [
    {"citation": "DoD Directive 8140.01 / DoDM 8140.03 Cyberspace Workforce Qualification & Management", "title": "DoD Cyberspace Workforce Management and Qualification Program", "relevance": "Qualification requirements, foundational and residential training, and continuing professional development for personnel in DoD cyber work roles"},
    {"citation": "NIST SP 800-181r1 NICE Workforce Framework for Cybersecurity", "title": "Workforce Framework for Cybersecurity (NICE Framework)", "relevance": "Common taxonomy of cyber work roles, tasks, knowledge and skills used to map personnel qualifications to assigned work roles"},
    {"citation": "FAR / Agency Key-Personnel Substitution & Notice Clauses", "title": "Contract Key Personnel clauses and substitution approval requirements", "relevance": "Named Key Personnel must be maintained or replaced only with prior written Contracting Officer approval, with prompt notice of vacancy or substitution"},
    {"citation": "DCAA Labor Qualification & Unallowable Billing Prevention", "title": "DCAA Contract Audit Manual labor qualification and billing review guidance", "relevance": "Labor billed for personnel who do not meet contract qualification requirements may be questioned or disallowed"},
]


WF8_REMEDIATION = {
    "required_cert_not_held": ("Assign a qualified person who holds the required DoD 8140 / baseline credential, or obtain and record the credential before further billing", "DoD Directive 8140.01 / DoDM 8140.03 Cyberspace Workforce Qualification & Management"),
    "required_cert_expired": ("Renew the expired required credential immediately and review billed labor for possible disallowance until the credential is current", "DCAA Labor Qualification & Unallowable Billing Prevention"),
    "key_personnel_substitution_unapproved": ("Notify the Contracting Officer and obtain written approval for the Key Personnel vacancy or substitution before the replacement performs", "FAR / Agency Key-Personnel Substitution & Notice Clauses"),
    "cert_expiring_within_60_days": ("Start the credential renewal now so the required credential is renewed before it expires within 60 days", "DoD Directive 8140.01 / DoDM 8140.03 Cyberspace Workforce Qualification & Management"),
    "key_personnel_zero_backup_bench": ("Identify, qualify and clear at least one backup for the Key Personnel role to remove the single-point attrition risk", "FAR / Agency Key-Personnel Substitution & Notice Clauses"),
    "cpe_deficit_near_renewal": ("Complete the outstanding continuing education CPE credits before the credential renewal due within 90 days", "DoD Directive 8140.01 / DoDM 8140.03 Cyberspace Workforce Qualification & Management"),
    "cert_expiring_within_120_days": ("Schedule the credential renewal ahead of the expiry date, which is within 120 days", "DoD Directive 8140.01 / DoDM 8140.03 Cyberspace Workforce Qualification & Management"),
    "cpe_credits_behind_target": ("Plan and complete the remaining annual continuing education CPE credits to reach the required target", "NIST SP 800-181r1 NICE Workforce Framework for Cybersecurity"),
    "work_role_zero_backup_bench": ("Identify at least one qualified backup for the cyber work role and record the bench assignment", "NIST SP 800-181r1 NICE Workforce Framework for Cybersecurity"),
}


WF8_ORDER = list(WF8_REMEDIATION)


def ensure_workforce_8140_assignment_table() -> None:
    try:
        with conn() as c:
            c.executescript(WORKFORCE_8140_SCHEMA)
    except Exception:
        pass


def _wf8_grade(score: float, crit: int, high: int) -> str:
    if crit > 0 or score < 60.0:
        return "FAIL"
    if score < 85.0 or high > 0:
        return "WARN"
    return "PASS"


def _wf8_norm(v) -> str:
    return str(v or "").strip().lower().replace("-", "_").replace(" ", "_")


def _wf8_float(v, default: float) -> float:
    try:
        return float(v if v is not None and v != "" else default)
    except (TypeError, ValueError):
        return default


def _wf8_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def build_workforce_8140_key_personnel_audit(proficiency_level: str = "", status: str = "", key_personnel_only=None, noncompliant_only=None, contract_id: int = 0) -> dict:
    """Audit DoD 8140 / NICE cyber-workforce certification compliance and contract Key Personnel bench readiness."""
    ensure_workforce_8140_assignment_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    level_filter = _wf8_norm(proficiency_level)
    if level_filter not in WF8_LEVELS:
        level_filter = ""
    status_filter = _wf8_norm(status)
    if status_filter not in WF8_STATUSES:
        status_filter = ""
    key_filter = _vt_bool_filter(key_personnel_only) == 1
    noncompliant_filter = _vt_bool_filter(noncompliant_only) == 1
    cid_filter = max(0, _ci_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, assignment_code, role_title, personnel_handle, work_role_code, proficiency_level, contract_id, "
        "is_key_personnel, co_substitution_approved, required_cert_name, cert_held, cert_expiry_date, "
        "cpe_credits_completed, cpe_credits_required, backup_bench_count, monthly_billable_value_usd, status, notes, "
        "created_at, updated_at FROM k_workforce_8140_assignments ORDER BY assignment_code, id"
    )
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if level_filter:
        rows = [r for r in rows if _wf8_norm(r.get("proficiency_level")) == level_filter]
    if status_filter:
        rows = [r for r in rows if _wf8_norm(r.get("status")) == status_filter]

    findings: list[dict] = []
    assignments: list[dict] = []

    for r in rows:
        aid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid is not None else 0
        code = str(r.get("assignment_code") or "").strip()
        title = str(r.get("role_title") or "").strip()
        handle = str(r.get("personnel_handle") or "").strip()
        role = str(r.get("work_role_code") or "").strip()
        level = _wf8_norm(r.get("proficiency_level"))
        st = _wf8_norm(r.get("status")) or "active"
        key = _bcp_flag(r.get("is_key_personnel"), 0)
        co_ok = _bcp_flag(r.get("co_substitution_approved"), 1)
        cert_name = str(r.get("required_cert_name") or "").strip()
        held = _bcp_flag(r.get("cert_held"), 1)
        exp_raw = str(r.get("cert_expiry_date") or "").strip()
        exp = _vt_date(exp_raw)
        days = (exp - today).days if exp is not None else None
        cpe_done = _ci_int(r.get("cpe_credits_completed"), 40)
        cpe_req = _ci_int(r.get("cpe_credits_required"), 40)
        cpe_deficit = max(0, cpe_req - cpe_done)
        bench = max(0, _ci_int(r.get("backup_bench_count"), 2))
        monthly = max(0.0, _wf8_float(r.get("monthly_billable_value_usd"), 0.0))
        label = f"{code} {title}".strip()
        row_findings: list[dict] = []
        near_renewal = days is not None and 0 <= days <= WF8_CPE_WINDOW_DAYS
        unapproved_sub = bool(key and st in WF8_VACANT_STATES and not co_ok)

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "assignment_id": aid, "assignment_code": code, "role_title": title,
                "personnel_handle": handle, "work_role_code": role, "proficiency_level": level, "status": st,
                "contract_id": cid or None, "detail": detail, "clause": WF8_REMEDIATION[fcode][1],
            }
            findings.append(f)
            row_findings.append(f)

        if not held:
            add("CRITICAL", "required_cert_not_held", f"{label} ({handle}): assigned personnel lacks the required DoD 8140 / baseline qualification credential {cert_name or 'required credential'}")
        if days is not None and days < 0:
            add("CRITICAL", "required_cert_expired", f"{label} ({handle}): required DoD 8140 / baseline credential {cert_name or 'required credential'} expired {-days} day(s) ago, immediate billable-rate disallowance risk")
        if unapproved_sub:
            add("CRITICAL", "key_personnel_substitution_unapproved", f"{label}: contract Key Personnel slot is {st} without Contracting Officer written approval")

        if days is not None and 0 <= days <= WF8_EXPIRING_DAYS:
            add("HIGH", "cert_expiring_within_60_days", f"{label} ({handle}): required credential {cert_name} expires in {days} day(s), within 60 days, renewal window urgent")
        if key and bench == 0:
            add("HIGH", "key_personnel_zero_backup_bench", f"{label}: Key Personnel role has zero qualified backup bench, single-point attrition risk")
        if cpe_deficit > 0 and near_renewal:
            add("HIGH", "cpe_deficit_near_renewal", f"{label} ({handle}): continuing education CPE deficit of {cpe_deficit} credit(s) within 90 days of credential renewal")

        if days is not None and WF8_EXPIRING_DAYS < days <= WF8_RENEWAL_DAYS:
            add("MEDIUM", "cert_expiring_within_120_days", f"{label} ({handle}): required credential {cert_name} expires in {days} day(s), within 120 days, schedule renewal")
        if cpe_deficit > 0 and not near_renewal:
            add("MEDIUM", "cpe_credits_behind_target", f"{label} ({handle}): annual continuing education CPE credits behind target by {cpe_deficit} credit(s)")
        if not key and bench == 0:
            add("MEDIUM", "work_role_zero_backup_bench", f"{label}: no qualified backup bench identified for cyber work role {role or 'unknown'}")

        crit = sum(1 for f in row_findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in row_findings if f["severity"] == "HIGH")
        med = sum(1 for f in row_findings if f["severity"] == "MEDIUM")
        score = round(max(0.0, 100.0 - 25.0 * crit - 12.0 * high - 5.0 * med), 1)
        grade = _wf8_grade(score, crit, high)
        at_risk = round(monthly, 2) if crit > 0 else 0.0

        assignments.append({
            "assignment_id": aid, "contract_id": cid or None, "assignment_code": code, "role_title": title,
            "personnel_handle": handle, "work_role_code": role, "proficiency_level": level, "status": st,
            "is_key_personnel": 1 if key else 0, "co_substitution_approved": 1 if co_ok else 0,
            "required_cert_name": cert_name, "cert_held": 1 if held else 0,
            "cert_expiry_date": exp_raw or None, "days_to_cert_expiry": days,
            "cpe_credits_completed": cpe_done, "cpe_credits_required": cpe_req, "cpe_deficit": cpe_deficit,
            "backup_bench_count": bench, "monthly_billable_value_usd": round(monthly, 2),
            "revenue_at_risk_usd": at_risk,
            "unapproved_key_substitution": unapproved_sub,
            "notes": str(r.get("notes") or ""),
            "created_at": str(r.get("created_at") or "") or None, "updated_at": str(r.get("updated_at") or "") or None,
            "critical_findings": crit, "high_findings": high, "medium_findings": med,
            "readiness_score": score, "risk_grade": grade,
            "has_findings": bool(row_findings), "finding_codes": [f["code"] for f in row_findings],
        })

    if key_filter:
        assignments = [x for x in assignments if x["is_key_personnel"]]
    if noncompliant_filter:
        assignments = [x for x in assignments if x["risk_grade"] != "PASS"]
    keep = {x["assignment_id"] for x in assignments}
    findings = [f for f in findings if f["assignment_id"] in keep]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["assignment_code"], f["assignment_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    average = round(sum(x["readiness_score"] for x in assignments) / len(assignments), 1) if assignments else 100.0
    overall = _wf8_grade(average, crit, high)

    remediation = []
    for fcode in WF8_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = WF8_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "assignments": sorted({h["assignment_code"] or h["role_title"] for h in hits}),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "filters": {
            "proficiency_level": level_filter or None,
            "status": status_filter or None,
            "key_personnel_only": key_filter,
            "noncompliant_only": noncompliant_filter,
            "contract_id": cid_filter or None,
        },
        "summary": {
            "total_assignments": len(assignments),
            "pass_count": sum(1 for x in assignments if x["risk_grade"] == "PASS"),
            "warn_count": sum(1 for x in assignments if x["risk_grade"] == "WARN"),
            "fail_count": sum(1 for x in assignments if x["risk_grade"] == "FAIL"),
            "overall_grade": overall,
            "average_score": average,
            "key_personnel_count": sum(1 for x in assignments if x["is_key_personnel"]),
            "unapproved_key_sub_count": sum(1 for x in assignments if x["unapproved_key_substitution"]),
            "expired_or_missing_cert_count": sum(1 for x in assignments if not x["cert_held"] or (x["days_to_cert_expiry"] is not None and x["days_to_cert_expiry"] < 0)),
            "expiring_60d_count": sum(1 for x in assignments if x["days_to_cert_expiry"] is not None and 0 <= x["days_to_cert_expiry"] <= WF8_EXPIRING_DAYS),
            "zero_bench_count": sum(1 for x in assignments if x["backup_bench_count"] == 0),
            "total_monthly_billable_usd": round(sum(x["monthly_billable_value_usd"] for x in assignments), 2),
            "monthly_revenue_at_risk_usd": round(sum(x["revenue_at_risk_usd"] for x in assignments), 2),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "assignments": assignments,
        "findings": findings,
        "prioritized_remediation": remediation,
        "calculation_notes": [
            "days_to_cert_expiry = cert_expiry_date - local date.today(), or null when the date is missing or invalid",
            "cpe_deficit = max(0, cpe_credits_required - cpe_credits_completed)",
            "monthly_billable_value_usd is clamped to a minimum of 0.0",
            "revenue_at_risk_usd = monthly_billable_value_usd when the assignment has any Critical finding, else 0.0",
            "unapproved_key_substitution is true when a Key Personnel slot is vacant or substitution_pending without Contracting Officer written approval",
            "key_personnel_only keeps assignments with is_key_personnel set",
            "noncompliant_only keeps assignments whose risk_grade is WARN or FAIL",
            "readiness_score = max(0, 100 - 25 * critical - 12 * high - 5 * medium); FAIL if any critical or score < 60, WARN if score < 85 or any high, else PASS",
            "overall_grade applies the same grade rule to average_score and the findings across the filtered assignments",
        ],
        "standards_references": [dict(x) for x in WF8_REFERENCES],
    }


def render_workforce_8140_key_personnel_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive DoD 8140 / NICE Cyber-Workforce Certification Compliance & Contract Key-Personnel Bench Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        "## Summary",
        "",
        f"- Overall grade: **{s['overall_grade']}** (average score {s['average_score']})",
        f"- Assignments audited: {s['total_assignments']} (PASS {s['pass_count']}, WARN {s['warn_count']}, FAIL {s['fail_count']})",
        f"- Findings: Critical {s['critical_findings']}, High {s['high_findings']}, Medium {s['medium_findings']}",
        f"- Key Personnel assignments: {s['key_personnel_count']}",
        f"- Unapproved Key Personnel vacancies or substitutions: {s['unapproved_key_sub_count']}",
        f"- Expired or missing required credentials: {s['expired_or_missing_cert_count']}",
        f"- Credentials expiring within 60 days: {s['expiring_60d_count']}",
        f"- Assignments with zero backup bench: {s['zero_bench_count']}",
        f"- Total monthly billable value: ${s['total_monthly_billable_usd']:,.2f}",
        f"- Monthly revenue at risk: ${s['monthly_revenue_at_risk_usd']:,.2f}",
        "",
        "## Assignments",
        "",
    ]
    if rep["assignments"]:
        lines.append("| Assignment | Role | Handle | Work role | Level | Status | Key | CO approved | Credential | Held | Days to expiry | CPE deficit | Bench | Monthly USD | At risk USD | Score | Grade |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for x in rep["assignments"]:
            d = x["days_to_cert_expiry"] if x["days_to_cert_expiry"] is not None else "n/a"
            lines.append(
                f"| {_wf8_md(x['assignment_code'])} | {_wf8_md(x['role_title'])} | {_wf8_md(x['personnel_handle'])} | {_wf8_md(x['work_role_code'])} | "
                f"{x['proficiency_level']} | {x['status']} | {'yes' if x['is_key_personnel'] else 'no'} | {'yes' if x['co_substitution_approved'] else 'no'} | "
                f"{_wf8_md(x['required_cert_name'])} | {'yes' if x['cert_held'] else 'no'} | {d} | {x['cpe_deficit']} | {x['backup_bench_count']} | "
                f"{x['monthly_billable_value_usd']:,.2f} | {x['revenue_at_risk_usd']:,.2f} | {x['readiness_score']} | {x['risk_grade']} |"
            )
    else:
        lines.append("No assignments matched the selected filters.")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.append("| Severity | Code | Assignment | Status | Detail | Reference |")
        lines.append("|---|---|---|---|---|---|")
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_wf8_md(f['assignment_code'])} | {f['status']} | {_wf8_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Assignments meet the audited DoD 8140 credential, expiry, CPE, Key Personnel approval and backup bench checks.")
    lines.extend(["", "## Prioritized Remediation", ""])
    if rep["prioritized_remediation"]:
        for x in rep["prioritized_remediation"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## Standards References", ""])
    for x in rep["standards_references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/workforce-8140-key-personnel-audit")
def api_contracts_workforce_8140_key_personnel_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_workforce_8140_key_personnel_audit(
        proficiency_level=p.get("proficiency_level") or "", status=p.get("status") or "",
        key_personnel_only=p.get("key_personnel_only"), noncompliant_only=p.get("noncompliant_only"), contract_id=cid,
    )
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_workforce_8140_key_personnel_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-workforce-8140-key-personnel-audit.md"'},
        )
    return JSONResponse(rep)


ZERO_TRUST_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_zero_trust_governance_programs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_code TEXT UNIQUE NOT NULL,
    program_name TEXT NOT NULL,
    business_unit TEXT NOT NULL,
    framework_profile TEXT NOT NULL,
    contract_id INTEGER,
    identity_stage TEXT NOT NULL DEFAULT 'initial',
    devices_stage TEXT NOT NULL DEFAULT 'initial',
    networks_stage TEXT NOT NULL DEFAULT 'initial',
    apps_workloads_stage TEXT NOT NULL DEFAULT 'initial',
    data_stage TEXT NOT NULL DEFAULT 'initial',
    phishing_resistant_mfa_pct REAL NOT NULL DEFAULT 0.0,
    edr_enrolled_pct REAL NOT NULL DEFAULT 0.0,
    encrypted_east_west_pct REAL NOT NULL DEFAULT 0.0,
    target_deadline_date TEXT,
    funded_budget_usd REAL NOT NULL DEFAULT 0.0,
    required_budget_usd REAL NOT NULL DEFAULT 0.0,
    open_zt_poam_items INTEGER NOT NULL DEFAULT 0,
    executive_sponsor_assigned INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""


ZERO_TRUST_PROFILES = ("omb_m2209", "dod_zt_fy27", "cisa_ztmm_2_0", "enterprise_zt")


ZERO_TRUST_STATUSES = ("active", "remediating", "at_risk", "certified")


ZERO_TRUST_PILLARS = ("identity_stage", "devices_stage", "networks_stage", "apps_workloads_stage", "data_stage")


ZERO_TRUST_STAGE_VALUES = {"traditional": 1, "initial": 2, "advanced": 3, "optimal": 4}


ZERO_TRUST_MFA_MANDATE_PCT = 75.0


ZERO_TRUST_MFA_TARGET_PCT = 95.0


ZERO_TRUST_EDR_BASELINE_PCT = 90.0


ZERO_TRUST_EAST_WEST_BASELINE_PCT = 80.0


ZERO_TRUST_BUDGET_GAP_LIMIT_USD = 250000.0


ZERO_TRUST_POAM_BACKLOG_LIMIT = 10


ZERO_TRUST_ADVANCED_MATURITY = 3.0


ZERO_TRUST_REFERENCES = [
    {"citation": "OMB M-22-09 Moving the U.S. Government Toward Zero Trust Cybersecurity Principles", "title": "Office of Management and Budget Memorandum M-22-09 Zero Trust strategy", "relevance": "Phishing-resistant multi-factor authentication for staff and applications, encrypted internal traffic, and agency Zero Trust implementation plans with milestones"},
    {"citation": "CISA Zero Trust Maturity Model (ZTMM) v2.0 Five-Pillar Framework", "title": "Cybersecurity and Infrastructure Security Agency Zero Trust Maturity Model version 2.0", "relevance": "Maturity stages Traditional, Initial, Advanced and Optimal across the Identity, Devices, Networks, Applications and Workloads, and Data pillars"},
    {"citation": "DoD Zero Trust Strategy & FY2027 Target Level Implementation Plan", "title": "Department of Defense Zero Trust Strategy and Target Level Zero Trust capabilities", "relevance": "Target Level Zero Trust capabilities planned for fiscal year 2027, including identity, device, network, application and data controls with funded execution plans"},
    {"citation": "NIST SP 800-207 Zero Trust Architecture", "title": "National Institute of Standards and Technology Special Publication 800-207 Zero Trust Architecture", "relevance": "Zero Trust tenets for continuous verification of identity, device posture and per-session access, with encryption of internal communications"},
]


ZERO_TRUST_REMEDIATION = {
    "phishing_resistant_mfa_below_mandate": ("Deploy phishing-resistant multi-factor authentication (FIDO2, PIV or WebAuthn) to at least 75% of users to meet the OMB M-22-09 and EO 14028 mandate", "OMB M-22-09 Moving the U.S. Government Toward Zero Trust Cybersecurity Principles"),
    "multiple_pillars_traditional": ("Move the Zero Trust pillars stuck at the Traditional stage to at least Initial maturity with a funded pillar roadmap", "CISA Zero Trust Maturity Model (ZTMM) v2.0 Five-Pillar Framework"),
    "deadline_passed_below_advanced": ("Re-baseline the missed Zero Trust target milestone, escalate to the executive sponsor and fund the work needed to reach Advanced maturity", "DoD Zero Trust Strategy & FY2027 Target Level Implementation Plan"),
    "phishing_resistant_mfa_below_target": ("Extend phishing-resistant multi-factor authentication to at least 95% of users to reach the enterprise target", "OMB M-22-09 Moving the U.S. Government Toward Zero Trust Cybersecurity Principles"),
    "edr_enrollment_below_baseline": ("Enroll at least 90% of managed endpoints in active endpoint detection and response with continuous device posture checks", "NIST SP 800-207 Zero Trust Architecture"),
    "east_west_encryption_below_baseline": ("Encrypt at least 80% of internal east-west service traffic, for example with mutual TLS, to limit lateral movement", "OMB M-22-09 Moving the U.S. Government Toward Zero Trust Cybersecurity Principles"),
    "zt_budget_gap_unfunded": ("Secure funding or reprioritize the budget to close the Zero Trust modernization funding gap of 250,000 USD or more", "DoD Zero Trust Strategy & FY2027 Target Level Implementation Plan"),
    "single_pillar_traditional": ("Raise the remaining Traditional-stage Zero Trust pillar to at least Initial maturity", "CISA Zero Trust Maturity Model (ZTMM) v2.0 Five-Pillar Framework"),
    "executive_sponsor_missing": ("Assign a named CIO or CISO executive sponsor accountable for Zero Trust governance", "OMB M-22-09 Moving the U.S. Government Toward Zero Trust Cybersecurity Principles"),
    "zt_poam_backlog_elevated": ("Reduce the open Zero Trust POA&M backlog below 10 items with owners and closure dates", "DoD Zero Trust Strategy & FY2027 Target Level Implementation Plan"),
}


ZERO_TRUST_ORDER = list(ZERO_TRUST_REMEDIATION)


def ensure_zero_trust_governance_table() -> None:
    try:
        with conn() as c:
            c.executescript(ZERO_TRUST_SCHEMA)
    except Exception:
        pass


def _zero_trust_grade(score: float, crit: int, high: int) -> str:
    if crit > 0 or score < 60.0:
        return "FAIL"
    if score < 85.0 or high > 0:
        return "WARN"
    return "PASS"


def _zero_trust_float(v, default: float) -> float:
    try:
        return float(v if v is not None and v != "" else default)
    except (TypeError, ValueError):
        return default


def _zero_trust_pct(v) -> float:
    return round(min(100.0, max(0.0, _zero_trust_float(v, 0.0))), 2)


def _zero_trust_stage(v) -> str:
    s = str(v or "").strip().lower().replace("-", "_").replace(" ", "_")
    return s if s in ZERO_TRUST_STAGE_VALUES else "traditional"


def _zero_trust_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def build_zero_trust_m2209_governance_audit(framework_profile: str = "", status: str = "", at_risk_only=None, funding_gap_only=None, contract_id: int = 0) -> dict:
    """Audit enterprise and federal Zero Trust Architecture governance and pillar maturity against OMB M-22-09, CISA ZTMM 2.0 and the DoD Zero Trust FY2027 target."""
    ensure_zero_trust_governance_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    profile_filter = str(framework_profile or "").strip().lower().replace("-", "_").replace(" ", "_")
    if profile_filter not in ZERO_TRUST_PROFILES:
        profile_filter = ""
    status_filter = str(status or "").strip().lower().replace("-", "_").replace(" ", "_")
    if status_filter not in ZERO_TRUST_STATUSES:
        status_filter = ""
    risk_filter = _vt_bool_filter(at_risk_only) == 1
    gap_filter = _vt_bool_filter(funding_gap_only) == 1
    cid_filter = max(0, _ci_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, program_code, program_name, business_unit, framework_profile, contract_id, identity_stage, devices_stage, "
        "networks_stage, apps_workloads_stage, data_stage, phishing_resistant_mfa_pct, edr_enrolled_pct, encrypted_east_west_pct, "
        "target_deadline_date, funded_budget_usd, required_budget_usd, open_zt_poam_items, executive_sponsor_assigned, status, notes, "
        "created_at, updated_at FROM k_zero_trust_governance_programs ORDER BY program_code, id"
    )
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if profile_filter:
        rows = [r for r in rows if str(r.get("framework_profile") or "").strip().lower() == profile_filter]
    if status_filter:
        rows = [r for r in rows if str(r.get("status") or "").strip().lower() == status_filter]

    findings: list[dict] = []
    programs: list[dict] = []

    for r in rows:
        pid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid is not None else 0
        code = str(r.get("program_code") or "").strip()
        name = str(r.get("program_name") or "").strip()
        profile = str(r.get("framework_profile") or "").strip().lower()
        st = str(r.get("status") or "").strip().lower()
        stages = {p: _zero_trust_stage(r.get(p)) for p in ZERO_TRUST_PILLARS}
        nums = [ZERO_TRUST_STAGE_VALUES[stages[p]] for p in ZERO_TRUST_PILLARS]
        maturity = round(sum(nums) / 5.0, 2)
        traditional = sum(1 for p in ZERO_TRUST_PILLARS if stages[p] == "traditional")
        mfa = _zero_trust_pct(r.get("phishing_resistant_mfa_pct"))
        edr = _zero_trust_pct(r.get("edr_enrolled_pct"))
        east_west = _zero_trust_pct(r.get("encrypted_east_west_pct"))
        deadline_raw = str(r.get("target_deadline_date") or "").strip()
        deadline = _vt_date(deadline_raw)
        days_to_deadline = (deadline - today).days if deadline is not None else None
        funded = round(max(0.0, _zero_trust_float(r.get("funded_budget_usd"), 0.0)), 2)
        required = round(max(0.0, _zero_trust_float(r.get("required_budget_usd"), 0.0)), 2)
        gap = round(max(0.0, required - funded), 2)
        poam = max(0, _ci_int(r.get("open_zt_poam_items"), 0))
        sponsor = _bcp_flag(r.get("executive_sponsor_assigned"), 1)
        label = f"{code} {name}".strip()
        row_findings: list[dict] = []
        overdue = days_to_deadline is not None and days_to_deadline < 0

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "program_id": pid, "program_code": code, "program_name": name,
                "framework_profile": profile, "status": st, "contract_id": cid or None, "detail": detail,
                "clause": ZERO_TRUST_REMEDIATION[fcode][1],
            }
            findings.append(f)
            row_findings.append(f)

        if mfa < ZERO_TRUST_MFA_MANDATE_PCT:
            add("CRITICAL", "phishing_resistant_mfa_below_mandate", f"{label}: phishing-resistant MFA (FIDO2/PIV/WebAuthn) adoption at {mfa}%, below the 75% OMB M-22-09 / EO 14028 mandate")
        if traditional >= 2:
            add("CRITICAL", "multiple_pillars_traditional", f"{label}: {traditional} CISA ZTMM 2.0 pillars are still at the Traditional maturity stage")
        if overdue and maturity < ZERO_TRUST_ADVANCED_MATURITY:
            add("CRITICAL", "deadline_passed_below_advanced", f"{label}: Zero Trust target deadline passed {abs(days_to_deadline)} day(s) ago with average pillar maturity {maturity}, below Advanced 3.0")

        if ZERO_TRUST_MFA_MANDATE_PCT <= mfa < ZERO_TRUST_MFA_TARGET_PCT:
            add("HIGH", "phishing_resistant_mfa_below_target", f"{label}: phishing-resistant MFA adoption at {mfa}%, below the 95% enterprise target")
        if edr < ZERO_TRUST_EDR_BASELINE_PCT:
            add("HIGH", "edr_enrollment_below_baseline", f"{label}: managed endpoint EDR enrollment at {edr}%, below the 90% visibility baseline")
        if east_west < ZERO_TRUST_EAST_WEST_BASELINE_PCT:
            add("HIGH", "east_west_encryption_below_baseline", f"{label}: east-west internal traffic encryption at {east_west}%, below 80%, leaving lateral movement exposure")
        if gap >= ZERO_TRUST_BUDGET_GAP_LIMIT_USD:
            add("HIGH", "zt_budget_gap_unfunded", f"{label}: unfunded Zero Trust modernization budget gap of {gap} USD, at or above 250,000 USD")

        if traditional == 1:
            add("MEDIUM", "single_pillar_traditional", f"{label}: one CISA ZTMM 2.0 pillar remains at the Traditional maturity stage")
        if not sponsor:
            add("MEDIUM", "executive_sponsor_missing", f"{label}: no named CIO/CISO executive sponsor assigned for Zero Trust governance")
        if poam >= ZERO_TRUST_POAM_BACKLOG_LIMIT:
            add("MEDIUM", "zt_poam_backlog_elevated", f"{label}: elevated Zero Trust POA&M backlog with {poam} open items, at or above 10")

        crit = sum(1 for f in row_findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in row_findings if f["severity"] == "HIGH")
        med = sum(1 for f in row_findings if f["severity"] == "MEDIUM")
        score = round(max(0.0, 100.0 - 25.0 * crit - 12.0 * high - 5.0 * med), 1)
        grade = _zero_trust_grade(score, crit, high)

        programs.append({
            "program_id": pid, "contract_id": cid or None, "program_code": code, "program_name": name,
            "business_unit": str(r.get("business_unit") or "").strip(), "framework_profile": profile, "status": st,
            "identity_stage": stages["identity_stage"], "devices_stage": stages["devices_stage"],
            "networks_stage": stages["networks_stage"], "apps_workloads_stage": stages["apps_workloads_stage"],
            "data_stage": stages["data_stage"],
            "pillar_maturity_avg": maturity, "traditional_pillar_count": traditional,
            "phishing_resistant_mfa_pct": mfa, "edr_enrolled_pct": edr, "encrypted_east_west_pct": east_west,
            "target_deadline_date": deadline_raw or None, "days_to_deadline": days_to_deadline,
            "deadline_overdue": bool(overdue),
            "funded_budget_usd": funded, "required_budget_usd": required, "budget_gap_usd": gap,
            "open_zt_poam_items": poam, "executive_sponsor_assigned": 1 if sponsor else 0,
            "mfa_mandate_breach": bool(mfa < ZERO_TRUST_MFA_MANDATE_PCT),
            "at_risk": bool(st == "at_risk" or grade == "FAIL"),
            "notes": str(r.get("notes") or ""),
            "created_at": str(r.get("created_at") or "") or None, "updated_at": str(r.get("updated_at") or "") or None,
            "critical_findings": crit, "high_findings": high, "medium_findings": med,
            "zt_readiness_score": score, "risk_grade": grade,
            "has_findings": bool(row_findings), "finding_codes": [f["code"] for f in row_findings],
        })

    if risk_filter:
        programs = [x for x in programs if x["at_risk"]]
    if gap_filter:
        programs = [x for x in programs if x["budget_gap_usd"] > 0]
    keep = {x["program_id"] for x in programs}
    findings = [f for f in findings if f["program_id"] in keep]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["program_code"], f["program_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    n = len(programs)
    average = round(sum(x["zt_readiness_score"] for x in programs) / n, 1) if n else 100.0
    overall = _zero_trust_grade(average, crit, high)

    def avg(key):
        return round(sum(x[key] for x in programs) / n, 2) if n else 0.0

    remediation = []
    for fcode in ZERO_TRUST_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = ZERO_TRUST_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "programs": sorted({h["program_code"] or h["program_name"] for h in hits}),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "filters": {
            "framework_profile": profile_filter or None,
            "status": status_filter or None,
            "at_risk_only": risk_filter,
            "funding_gap_only": gap_filter,
            "contract_id": cid_filter or None,
        },
        "summary": {
            "total_programs": n,
            "pass_count": sum(1 for x in programs if x["risk_grade"] == "PASS"),
            "warn_count": sum(1 for x in programs if x["risk_grade"] == "WARN"),
            "fail_count": sum(1 for x in programs if x["risk_grade"] == "FAIL"),
            "overall_grade": overall,
            "average_score": average,
            "average_pillar_maturity": avg("pillar_maturity_avg"),
            "avg_phishing_resistant_mfa_pct": avg("phishing_resistant_mfa_pct"),
            "avg_edr_enrolled_pct": avg("edr_enrolled_pct"),
            "avg_encrypted_east_west_pct": avg("encrypted_east_west_pct"),
            "total_funded_budget_usd": round(sum(x["funded_budget_usd"] for x in programs), 2),
            "total_required_budget_usd": round(sum(x["required_budget_usd"] for x in programs), 2),
            "total_budget_gap_usd": round(sum(x["budget_gap_usd"] for x in programs), 2),
            "total_open_zt_poam_items": sum(x["open_zt_poam_items"] for x in programs),
            "mfa_breach_count": sum(1 for x in programs if x["mfa_mandate_breach"]),
            "overdue_deadline_count": sum(1 for x in programs if x["deadline_overdue"]),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "programs": programs,
        "findings": findings,
        "prioritized_remediation": remediation,
        "calculation_notes": [
            "pillar stage numeric mapping: traditional=1, initial=2, advanced=3, optimal=4; unknown or missing stages count as traditional (1)",
            "pillar_maturity_avg = (identity + devices + networks + apps_workloads + data) / 5, rounded to 2 decimals; traditional_pillar_count = pillars at the traditional stage",
            "budget_gap_usd = max(0, required_budget_usd - funded_budget_usd); negative budget values are treated as 0",
            "days_to_deadline = target_deadline_date - local date.today(), or null when target_deadline_date is missing or invalid; negative means the deadline has passed",
            "phishing_resistant_mfa_pct, edr_enrolled_pct and encrypted_east_west_pct are clamped to the range 0 to 100",
            "at_risk_only keeps programs with status at_risk or grade FAIL; funding_gap_only keeps programs with budget_gap_usd above 0",
            "zt_readiness_score = max(0, 100 - 25 * critical - 12 * high - 5 * medium); FAIL if any critical or score < 60, WARN if score < 85 or any high, else PASS",
            "overall_grade applies the same grade rule to average_score and the findings across the filtered programs",
        ],
        "standards_references": [dict(x) for x in ZERO_TRUST_REFERENCES],
    }


def render_zero_trust_m2209_governance_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive Zero Trust Architecture (OMB M-22-09 / CISA ZTMM 2.0 / DoD Zero Trust FY27) Governance & Pillar Maturity Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        "## Summary",
        "",
        f"- Overall grade: **{s['overall_grade']}** (average score {s['average_score']})",
        f"- Programs audited: {s['total_programs']} (PASS {s['pass_count']}, WARN {s['warn_count']}, FAIL {s['fail_count']})",
        f"- Findings: Critical {s['critical_findings']}, High {s['high_findings']}, Medium {s['medium_findings']}",
        f"- Average pillar maturity: {s['average_pillar_maturity']} (1 Traditional to 4 Optimal)",
        f"- Average phishing-resistant MFA adoption: {s['avg_phishing_resistant_mfa_pct']}%; average EDR enrollment: {s['avg_edr_enrolled_pct']}%; average east-west encryption: {s['avg_encrypted_east_west_pct']}%",
        f"- Funded budget: {s['total_funded_budget_usd']} USD; required budget: {s['total_required_budget_usd']} USD; budget gap: {s['total_budget_gap_usd']} USD",
        f"- Open Zero Trust POA&M items: {s['total_open_zt_poam_items']}",
        f"- Programs below the 75% phishing-resistant MFA mandate: {s['mfa_breach_count']}; programs past the target deadline: {s['overdue_deadline_count']}",
        "",
        "## Programs",
        "",
    ]
    if rep["programs"]:
        lines.append("| Program | Name | Business Unit | Profile | Status | Identity | Devices | Networks | Apps/Workloads | Data | Maturity | MFA % | EDR % | East-West % | Deadline | Days to Deadline | Budget Gap (USD) | POA&M | Sponsor | Score | Grade |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for x in rep["programs"]:
            days = x["days_to_deadline"] if x["days_to_deadline"] is not None else "n/a"
            lines.append(
                f"| {_zero_trust_md(x['program_code'])} | {_zero_trust_md(x['program_name'])} | {_zero_trust_md(x['business_unit'])} | {x['framework_profile']} | {x['status']} | "
                f"{x['identity_stage']} | {x['devices_stage']} | {x['networks_stage']} | {x['apps_workloads_stage']} | {x['data_stage']} | "
                f"{x['pillar_maturity_avg']} | {x['phishing_resistant_mfa_pct']} | {x['edr_enrolled_pct']} | {x['encrypted_east_west_pct']} | "
                f"{x['target_deadline_date'] or 'n/a'} | {days} | {x['budget_gap_usd']} | {x['open_zt_poam_items']} | "
                f"{'yes' if x['executive_sponsor_assigned'] else 'missing'} | {x['zt_readiness_score']} | {x['risk_grade']} |"
            )
    else:
        lines.append("No programs matched the selected filters.")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.append("| Severity | Code | Program | Profile | Detail | Reference |")
        lines.append("|---|---|---|---|---|---|")
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_zero_trust_md(f['program_code'])} | {f['framework_profile']} | {_zero_trust_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Programs meet the audited phishing-resistant MFA, pillar maturity, deadline, EDR enrollment, east-west encryption, funding, executive sponsorship and POA&M checks.")
    lines.extend(["", "## Prioritized Remediation", ""])
    if rep["prioritized_remediation"]:
        for x in rep["prioritized_remediation"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## Standards References", ""])
    for x in rep["standards_references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/zero-trust-m2209-governance-audit")
def api_contracts_zero_trust_m2209_governance_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_zero_trust_m2209_governance_audit(
        framework_profile=p.get("framework_profile") or "", status=p.get("status") or "",
        at_risk_only=p.get("at_risk_only"), funding_gap_only=p.get("funding_gap_only"), contract_id=cid,
    )
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_zero_trust_m2209_governance_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-zero-trust-m2209-governance-audit.md"'},
        )
    return JSONResponse(rep)



SECTION508_VPAT_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_section508_vpat_products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_code TEXT UNIQUE NOT NULL,
    product_name TEXT NOT NULL,
    business_unit TEXT NOT NULL,
    product_channel TEXT NOT NULL,
    contract_id INTEGER,
    vpat_version TEXT NOT NULL DEFAULT 'VPAT 2.5 Rev 508',
    acr_published INTEGER NOT NULL DEFAULT 1,
    acr_last_tested_date TEXT,
    wcag_target_level TEXT NOT NULL DEFAULT 'WCAG 2.2 AA',
    critical_a11y_defects INTEGER NOT NULL DEFAULT 0,
    serious_a11y_defects INTEGER NOT NULL DEFAULT 0,
    automated_scan_pass_pct REAL NOT NULL DEFAULT 100.0,
    manual_screen_reader_tested INTEGER NOT NULL DEFAULT 1,
    keyboard_only_navigable INTEGER NOT NULL DEFAULT 1,
    remediation_roadmap_approved INTEGER NOT NULL DEFAULT 1,
    far_39203_exception_approved INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""


SECTION508_CHANNELS = ("public_web", "federal_portal", "mobile_app", "saas_console", "desktop_client", "document_kit")


SECTION508_STATUSES = ("active", "remediating", "blocked", "certified")


SECTION508_STALE_DAYS = 365


SECTION508_RENEWAL_WINDOW_DAYS = 270


SECTION508_SCAN_MIN_PCT = 90.0


SECTION508_SERIOUS_ELEVATED = 5


SECTION508_REFERENCES = [
    {"citation": "Revised Section 508 \u2014 36 CFR Part 1194 ICT Accessibility Standards", "title": "Architectural and Transportation Barriers Compliance Board (Access Board) Revised Section 508 Standards", "relevance": "Federal agencies must ensure information and communication technology they develop, procure, maintain or use is accessible to people with disabilities, applying WCAG 2.0 Level A and AA success criteria"},
    {"citation": "W3C Web Content Accessibility Guidelines (WCAG) 2.2 Level AA", "title": "World Wide Web Consortium Web Content Accessibility Guidelines 2.2", "relevance": "Testable success criteria for perceivable, operable, understandable and robust content, including keyboard access, no keyboard trap, focus visibility and contrast minimum"},
    {"citation": "FAR Subpart 39.2 (FAR 39.203) Electronic & Information Technology Accessibility", "title": "Federal Acquisition Regulation Subpart 39.2 acquisition of information and communication technology", "relevance": "Contracting officers must identify applicable accessibility standards and require offerors to document conformance, unless a documented exception such as undue burden or fundamental alteration applies"},
    {"citation": "ITI VPAT 2.5 & DHS Trusted Tester v5 Accessibility Conformance Reporting", "title": "Information Technology Industry Council Voluntary Product Accessibility Template 2.5 and DHS Trusted Tester process", "relevance": "Standard Accessibility Conformance Report formats and a repeatable manual test process for documenting how ICT conforms to Section 508 and WCAG"},
]


SECTION508_REMEDIATION = {
    "missing_published_acr": ("Publish a current VPAT 2.5 Accessibility Conformance Report for the product so it can be evaluated for FAR 39.203 procurement", "FAR Subpart 39.2 (FAR 39.203) Electronic & Information Technology Accessibility"),
    "critical_a11y_defects_open": ("Fix the open critical Level A, keyboard-trap or screen-reader blocker defects and re-test before the next solicitation", "Revised Section 508 \u2014 36 CFR Part 1194 ICT Accessibility Standards"),
    "keyboard_only_navigation_failed": ("Make every function operable by keyboard alone and remove keyboard traps (WCAG 2.1.1 and 2.1.2)", "W3C Web Content Accessibility Guidelines (WCAG) 2.2 Level AA"),
    "serious_a11y_defects_elevated": ("Remediate the elevated serious Level AA contrast, focus and ARIA defects (5 or more) with a prioritized sprint plan", "W3C Web Content Accessibility Guidelines (WCAG) 2.2 Level AA"),
    "acr_test_evidence_stale": ("Re-test the product and refresh the ACR / VPAT test evidence, which is missing or older than 365 days", "ITI VPAT 2.5 & DHS Trusted Tester v5 Accessibility Conformance Reporting"),
    "automated_scan_below_threshold": ("Raise the automated WCAG 2.2 AA scan pass rate to at least 90% and confirm fixes with manual testing", "W3C Web Content Accessibility Guidelines (WCAG) 2.2 Level AA"),
    "manual_screen_reader_test_missing": ("Complete and record manual assistive-technology testing with JAWS, NVDA or VoiceOver", "ITI VPAT 2.5 & DHS Trusted Tester v5 Accessibility Conformance Reporting"),
    "serious_a11y_defects_open": ("Schedule sprint remediation for the open serious Level AA accessibility defects", "W3C Web Content Accessibility Guidelines (WCAG) 2.2 Level AA"),
    "acr_retest_approaching": ("Schedule the annual ACR / VPAT re-test before the 365-day renewal window closes", "ITI VPAT 2.5 & DHS Trusted Tester v5 Accessibility Conformance Reporting"),
    "remediation_roadmap_missing": ("Approve a remediation roadmap with owners and dates for the open accessibility defects", "Revised Section 508 \u2014 36 CFR Part 1194 ICT Accessibility Standards"),
}


SECTION508_ORDER = list(SECTION508_REMEDIATION)


def ensure_section508_vpat_table() -> None:
    try:
        with conn() as c:
            c.executescript(SECTION508_VPAT_SCHEMA)
    except Exception:
        pass


def _section508_grade(score: float, crit: int, high: int) -> str:
    if crit > 0 or score < 60.0:
        return "FAIL"
    if score < 85.0 or high > 0:
        return "WARN"
    return "PASS"


def _section508_norm(v) -> str:
    return str(v or "").strip().lower().replace("-", "_").replace(" ", "_")


def _section508_float(v, default: float) -> float:
    try:
        return float(v if v is not None and v != "" else default)
    except (TypeError, ValueError):
        return default


def _section508_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def build_section508_vpat_accessibility_audit(product_channel: str = "", status: str = "", noncompliant_only=None, missing_acr_only=None, contract_id: int = 0) -> dict:
    """Audit enterprise and federal ICT products for Section 508, WCAG 2.2 AA and VPAT 2.5 / ACR procurement readiness."""
    ensure_section508_vpat_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    channel_filter = _section508_norm(product_channel)
    if channel_filter not in SECTION508_CHANNELS:
        channel_filter = ""
    status_filter = _section508_norm(status)
    if status_filter not in SECTION508_STATUSES:
        status_filter = ""
    noncompliant_filter = _vt_bool_filter(noncompliant_only) == 1
    missing_filter = _vt_bool_filter(missing_acr_only) == 1
    cid_filter = max(0, _ci_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, product_code, product_name, business_unit, product_channel, contract_id, vpat_version, acr_published, "
        "acr_last_tested_date, wcag_target_level, critical_a11y_defects, serious_a11y_defects, automated_scan_pass_pct, "
        "manual_screen_reader_tested, keyboard_only_navigable, remediation_roadmap_approved, far_39203_exception_approved, "
        "status, notes, created_at, updated_at FROM k_section508_vpat_products ORDER BY product_code, id"
    )
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if channel_filter:
        rows = [r for r in rows if _section508_norm(r.get("product_channel")) == channel_filter]
    if status_filter:
        rows = [r for r in rows if _section508_norm(r.get("status")) == status_filter]

    findings: list[dict] = []
    products: list[dict] = []

    for r in rows:
        pid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid is not None else 0
        code = str(r.get("product_code") or "").strip()
        name = str(r.get("product_name") or "").strip()
        channel = _section508_norm(r.get("product_channel"))
        st = _section508_norm(r.get("status"))
        acr_pub = _bcp_flag(r.get("acr_published"), 1)
        exception = _bcp_flag(r.get("far_39203_exception_approved"), 0)
        tested_raw = str(r.get("acr_last_tested_date") or "").strip()
        tested = _vt_date(tested_raw)
        days_since = (today - tested).days if tested is not None else None
        crit_def = max(0, _ci_int(r.get("critical_a11y_defects"), 0))
        serious_def = max(0, _ci_int(r.get("serious_a11y_defects"), 0))
        scan = round(min(100.0, max(0.0, _section508_float(r.get("automated_scan_pass_pct"), 100.0))), 2)
        sr_tested = _bcp_flag(r.get("manual_screen_reader_tested"), 1)
        keyboard = _bcp_flag(r.get("keyboard_only_navigable"), 1)
        roadmap = _bcp_flag(r.get("remediation_roadmap_approved"), 1)
        label = f"{code} {name}".strip()
        row_findings: list[dict] = []

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "product_id": pid, "product_code": code, "product_name": name,
                "product_channel": channel, "status": st, "contract_id": cid or None, "detail": detail,
                "clause": SECTION508_REMEDIATION[fcode][1],
            }
            findings.append(f)
            row_findings.append(f)

        if not acr_pub and not exception:
            add("CRITICAL", "missing_published_acr", f"{label}: no published VPAT / Accessibility Conformance Report on file, which blocks a FAR 39.203 federal procurement award")
        if crit_def > 0:
            add("CRITICAL", "critical_a11y_defects_open", f"{label}: {crit_def} open critical Level A / screen-reader blocker accessibility defect(s)")
        if not keyboard:
            add("CRITICAL", "keyboard_only_navigation_failed", f"{label}: product fails keyboard-only navigation (WCAG 2.1.1 / 2.1.2 keyboard-trap failure)")

        if serious_def >= SECTION508_SERIOUS_ELEVATED:
            add("HIGH", "serious_a11y_defects_elevated", f"{label}: elevated serious Level AA accessibility defects ({serious_def}, at or above 5)")
        if days_since is None or days_since > SECTION508_STALE_DAYS:
            age = "missing or invalid" if days_since is None else f"{days_since} days old"
            add("HIGH", "acr_test_evidence_stale", f"{label}: ACR / VPAT test evidence is {age}, missing or older than 365 days")
        if scan < SECTION508_SCAN_MIN_PCT:
            add("HIGH", "automated_scan_below_threshold", f"{label}: automated WCAG 2.2 AA scan pass rate {scan}%, below the 90% threshold")
        if not sr_tested:
            add("HIGH", "manual_screen_reader_test_missing", f"{label}: no manual assistive-technology screen-reader verification on file")

        if 1 <= serious_def < SECTION508_SERIOUS_ELEVATED:
            add("MEDIUM", "serious_a11y_defects_open", f"{label}: {serious_def} open serious Level AA accessibility defect(s) requiring sprint remediation")
        if days_since is not None and SECTION508_RENEWAL_WINDOW_DAYS < days_since <= SECTION508_STALE_DAYS:
            add("MEDIUM", "acr_retest_approaching", f"{label}: ACR / VPAT test evidence is {days_since} days old; annual re-test approaching the 365-day renewal window")
        if (crit_def > 0 or serious_def > 0) and not roadmap:
            add("MEDIUM", "remediation_roadmap_missing", f"{label}: open accessibility defects without an approved remediation roadmap")

        crit = sum(1 for f in row_findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in row_findings if f["severity"] == "HIGH")
        med = sum(1 for f in row_findings if f["severity"] == "MEDIUM")
        score = round(max(0.0, 100.0 - 25.0 * crit - 12.0 * high - 5.0 * med), 1)
        grade = _section508_grade(score, crit, high)

        products.append({
            "product_id": pid, "contract_id": cid or None, "product_code": code, "product_name": name,
            "business_unit": str(r.get("business_unit") or "").strip(), "product_channel": channel, "status": st,
            "vpat_version": str(r.get("vpat_version") or "").strip(),
            "wcag_target_level": str(r.get("wcag_target_level") or "").strip(),
            "acr_published": 1 if acr_pub else 0,
            "acr_last_tested_date": tested_raw or None, "days_since_acr_test": days_since,
            "acr_test_stale": bool(days_since is None or days_since > SECTION508_STALE_DAYS),
            "critical_a11y_defects": crit_def, "serious_a11y_defects": serious_def,
            "automated_scan_pass_pct": scan,
            "manual_screen_reader_tested": 1 if sr_tested else 0,
            "keyboard_only_navigable": 1 if keyboard else 0,
            "remediation_roadmap_approved": 1 if roadmap else 0,
            "far_39203_exception_approved": 1 if exception else 0,
            "missing_acr": bool(not acr_pub),
            "notes": str(r.get("notes") or ""),
            "created_at": str(r.get("created_at") or "") or None, "updated_at": str(r.get("updated_at") or "") or None,
            "critical_findings": crit, "high_findings": high, "medium_findings": med,
            "a11y_readiness_score": score, "risk_grade": grade,
            "has_findings": bool(row_findings), "finding_codes": [f["code"] for f in row_findings],
        })

    if noncompliant_filter:
        products = [x for x in products if x["risk_grade"] != "PASS"]
    if missing_filter:
        products = [x for x in products if x["missing_acr"]]
    keep = {x["product_id"] for x in products}
    findings = [f for f in findings if f["product_id"] in keep]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["product_code"], f["product_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    n = len(products)
    average = round(sum(x["a11y_readiness_score"] for x in products) / n, 1) if n else 100.0
    overall = _section508_grade(average, crit, high)

    remediation = []
    for fcode in SECTION508_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = SECTION508_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "products": sorted({h["product_code"] or h["product_name"] for h in hits}),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "filters": {
            "product_channel": channel_filter or None,
            "status": status_filter or None,
            "noncompliant_only": noncompliant_filter,
            "missing_acr_only": missing_filter,
            "contract_id": cid_filter or None,
        },
        "summary": {
            "total_products": n,
            "pass_count": sum(1 for x in products if x["risk_grade"] == "PASS"),
            "warn_count": sum(1 for x in products if x["risk_grade"] == "WARN"),
            "fail_count": sum(1 for x in products if x["risk_grade"] == "FAIL"),
            "overall_grade": overall,
            "average_score": average,
            "missing_acr_count": sum(1 for x in products if x["missing_acr"]),
            "stale_acr_count": sum(1 for x in products if x["acr_test_stale"]),
            "total_critical_defects": sum(x["critical_a11y_defects"] for x in products),
            "total_serious_defects": sum(x["serious_a11y_defects"] for x in products),
            "keyboard_failure_count": sum(1 for x in products if not x["keyboard_only_navigable"]),
            "untested_screen_reader_count": sum(1 for x in products if not x["manual_screen_reader_tested"]),
            "avg_automated_scan_pass_pct": round(sum(x["automated_scan_pass_pct"] for x in products) / n, 2) if n else 0.0,
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "products": products,
        "findings": findings,
        "prioritized_remediation": remediation,
        "calculation_notes": [
            "days_since_acr_test = local date.today() - acr_last_tested_date, or null when acr_last_tested_date is missing or invalid",
            "automated_scan_pass_pct is clamped to the range 0 to 100; negative critical and serious defect counts are treated as 0",
            "a missing published ACR is Critical unless a documented FAR 39.203 exception is approved; the exception is reported per product and does not change the technical accessibility findings",
            "ACR / VPAT test evidence is stale when missing or older than 365 days; evidence older than 270 days and up to 365 days is in the annual re-test window (Medium)",
            "noncompliant_only keeps products whose grade is not PASS; missing_acr_only keeps products without a published ACR",
            "a11y_readiness_score = max(0, 100 - 25 * critical - 12 * high - 5 * medium); FAIL if any critical or score < 60, WARN if score < 85 or any high, else PASS",
            "overall_grade applies the same grade rule to average_score and the findings across the filtered products",
        ],
        "standards_references": [dict(x) for x in SECTION508_REFERENCES],
    }


def render_section508_vpat_accessibility_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive Section 508 (36 CFR Part 1194), WCAG 2.2 AA & VPAT 2.5 / ACR Procurement Accessibility Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        "## Summary",
        "",
        f"- Overall grade: **{s['overall_grade']}** (average score {s['average_score']})",
        f"- Products audited: {s['total_products']} (PASS {s['pass_count']}, WARN {s['warn_count']}, FAIL {s['fail_count']})",
        f"- Findings: Critical {s['critical_findings']}, High {s['high_findings']}, Medium {s['medium_findings']}",
        f"- Products missing a published ACR: {s['missing_acr_count']}; products with stale or missing ACR test evidence: {s['stale_acr_count']}",
        f"- Open critical defects: {s['total_critical_defects']}; open serious defects: {s['total_serious_defects']}",
        f"- Keyboard-only navigation failures: {s['keyboard_failure_count']}; products without manual screen-reader testing: {s['untested_screen_reader_count']}",
        f"- Average automated WCAG 2.2 AA scan pass rate: {s['avg_automated_scan_pass_pct']}%",
        "",
        "## Products",
        "",
    ]
    if rep["products"]:
        lines.append("| Product | Name | Business Unit | Channel | Status | VPAT | ACR Published | FAR 39.203 Exception | Last Tested | Days Since Test | Critical Defects | Serious Defects | Scan % | Screen Reader Tested | Keyboard Only | Roadmap Approved | Score | Grade |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for x in rep["products"]:
            days = x["days_since_acr_test"] if x["days_since_acr_test"] is not None else "n/a"
            lines.append(
                f"| {_section508_md(x['product_code'])} | {_section508_md(x['product_name'])} | {_section508_md(x['business_unit'])} | {x['product_channel']} | {x['status']} | "
                f"{_section508_md(x['vpat_version'])} | {'yes' if x['acr_published'] else 'no'} | {'yes' if x['far_39203_exception_approved'] else 'no'} | "
                f"{x['acr_last_tested_date'] or 'n/a'} | {days} | {x['critical_a11y_defects']} | {x['serious_a11y_defects']} | {x['automated_scan_pass_pct']} | "
                f"{'yes' if x['manual_screen_reader_tested'] else 'no'} | {'yes' if x['keyboard_only_navigable'] else 'no'} | "
                f"{'yes' if x['remediation_roadmap_approved'] else 'no'} | {x['a11y_readiness_score']} | {x['risk_grade']} |"
            )
    else:
        lines.append("No products matched the selected filters.")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.append("| Severity | Code | Product | Channel | Detail | Reference |")
        lines.append("|---|---|---|---|---|---|")
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_section508_md(f['product_code'])} | {f['product_channel']} | {_section508_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Products meet the audited ACR publication, defect, keyboard navigation, test freshness, automated scan and manual screen-reader checks.")
    lines.extend(["", "## Prioritized Remediation", ""])
    if rep["prioritized_remediation"]:
        for x in rep["prioritized_remediation"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## Standards References", ""])
    for x in rep["standards_references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/section508-vpat-accessibility-audit")
def api_contracts_section508_vpat_accessibility_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_section508_vpat_accessibility_audit(
        product_channel=p.get("product_channel") or "", status=p.get("status") or "",
        noncompliant_only=p.get("noncompliant_only"), missing_acr_only=p.get("missing_acr_only"), contract_id=cid,
    )
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_section508_vpat_accessibility_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-section508-vpat-accessibility-audit.md"'},
        )
    return JSONResponse(rep)


GSA_PRC_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_gsa_prc_pricing_schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    schedule_code TEXT UNIQUE NOT NULL,
    schedule_name TEXT NOT NULL,
    business_unit TEXT NOT NULL,
    vehicle_type TEXT NOT NULL,
    contract_id INTEGER,
    tdr_enrolled INTEGER NOT NULL DEFAULT 0,
    gsa_net_discount_pct REAL NOT NULL DEFAULT 15.0,
    boa_tracking_discount_pct REAL NOT NULL DEFAULT 15.0,
    max_commercial_discount_pct REAL NOT NULL DEFAULT 12.0,
    annual_schedule_sales_usd REAL NOT NULL DEFAULT 0.0,
    iff_remitted_pct REAL NOT NULL DEFAULT 0.75,
    iff_days_past_due INTEGER NOT NULL DEFAULT 0,
    csp_last_certified_date TEXT,
    gsa_advantage_catalog_synced INTEGER NOT NULL DEFAULT 1,
    epa_mod_pending_days INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""


GSA_PRC_VEHICLES = ("gsa_mas_it", "gsa_mas_prof_svcs", "nasa_sewp", "commercial_mfn", "state_cooperative", "cloud_marketplace")


GSA_PRC_STATUSES = ("active", "remediating", "audit_hold", "certified")


GSA_PRC_IFF_RATE_PCT = 0.75


GSA_PRC_IFF_DELINQUENT_DAYS = 30


GSA_PRC_CSP_STALE_DAYS = 365


GSA_PRC_CSP_RENEWAL_DAYS = 270


GSA_PRC_EPA_PENDING_DAYS = 90


GSA_PRC_HEADROOM_PCT = 1.0


GSA_PRC_REF_PRC = "GSAR 552.238-81 Price Reductions Clause (PRC) & Basis of Award Monitoring"


GSA_PRC_REF_IFF = "GSAR 552.238-80 Industrial Funding Fee (0.75% IFF) & Quarterly Sales Reporting"


GSA_PRC_REF_TDR = "GSA Transactional Data Reporting (TDR) & Commercial Sales Practice (CSP-1) Governance"


GSA_PRC_REF_FCA = "False Claims Act (31 U.S.C. 3729) Pricing Integrity & Commercial MFN Guardrails"


GSA_PRC_REFERENCES = [
    {"citation": GSA_PRC_REF_PRC, "title": "GSA Regulation 552.238-81 Price Reductions", "relevance": "When a contractor grants a non-exempt commercial customer a discount greater than the Basis of Award tracking customer discount, the government price must be reduced for the balance of the contract and retroactive rebates may be owed"},
    {"citation": GSA_PRC_REF_IFF, "title": "GSA Regulation 552.238-80 Industrial Funding Fee and Sales Reporting", "relevance": "GSA MAS contractors remit the 0.75% Industrial Funding Fee on reported schedule sales each quarter; late or short remittances can lead to suspension or referral"},
    {"citation": GSA_PRC_REF_TDR, "title": "GSA Transactional Data Reporting and Commercial Sales Practices disclosure", "relevance": "TDR-enrolled schedules report line-item transaction data instead of traditional PRC and CSP tracking, while commercial most-favored-customer commitments and the IFF still apply"},
    {"citation": GSA_PRC_REF_FCA, "title": "False Claims Act, 31 U.S.C. 3729", "relevance": "Inaccurate commercial pricing disclosures or failure to honor price reduction obligations can create False Claims Act liability"},
]


GSA_PRC_REMEDIATION = {
    "prc_triggered": ("Notify the GSA Contracting Officer of the Basis of Award discount disturbance, reduce the government price to restore the price relationship and compute the retroactive rebate owed", GSA_PRC_REF_PRC),
    "iff_remittance_delinquent_over_30d": ("Remit the overdue quarterly Industrial Funding Fee immediately and document the payment to avoid schedule suspension or OIG referral", GSA_PRC_REF_IFF),
    "iff_remitted_below_statutory_rate": ("Reconcile reported schedule sales and remit the shortfall so the Industrial Funding Fee equals the mandatory 0.75% rate", GSA_PRC_REF_IFF),
    "catalog_out_of_sync": ("Resubmit the approved price list through eMod, SIP or FCP so the published catalog matches the latest approved schedule modification", GSA_PRC_REF_PRC),
    "csp_certification_missing_or_stale": ("Prepare and certify a current Commercial Sales Practices (CSP-1) disclosure and record the certification date", GSA_PRC_REF_TDR),
    "iff_remittance_past_due_1_to_30d": ("Remit the past-due quarterly Industrial Funding Fee within the grace window and confirm the quarterly sales report was accepted", GSA_PRC_REF_IFF),
    "gsa_net_discount_trails_boa": ("Restore the government / most-favored-customer net discount to at least the Basis of Award tracking customer discount", GSA_PRC_REF_FCA),
    "epa_mod_pending_over_90d": ("Follow up with the Contracting Officer on the pending Economic Price Adjustment modification and model the margin impact of the delay", GSA_PRC_REF_PRC),
    "csp_recertification_approaching": ("Schedule the annual Commercial Sales Practices disclosure recertification before the 365-day window closes", GSA_PRC_REF_TDR),
    "prc_headroom_within_1pct": ("Tighten commercial discount approvals so non-exempt commercial discounts stay more than 1.0% below the Basis of Award PRC trigger threshold", GSA_PRC_REF_FCA),
}


GSA_PRC_ORDER = list(GSA_PRC_REMEDIATION)


def ensure_gsa_prc_pricing_table() -> None:
    try:
        with conn() as c:
            c.executescript(GSA_PRC_SCHEMA)
    except Exception:
        pass


def _gsa_prc_grade(score: float, crit: int, high: int) -> str:
    if crit > 0 or score < 60.0:
        return "FAIL"
    if score < 85.0 or high > 0:
        return "WARN"
    return "PASS"


def _gsa_prc_float(v, default: float) -> float:
    try:
        return float(v if v is not None and v != "" else default)
    except (TypeError, ValueError):
        return default


def _gsa_prc_pct(v, default: float = 0.0) -> float:
    return round(min(100.0, max(0.0, _gsa_prc_float(v, default))), 2)


def _gsa_prc_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def build_gsa_prc_mfc_pricing_audit(vehicle_type: str = "", status: str = "", prc_breach_only=None, iff_delinquent_only=None, contract_id: int = 0) -> dict:
    """Audit GSA MAS Price Reductions Clause, most-favored-customer, Industrial Funding Fee and Commercial Sales Practice compliance per pricing schedule."""
    ensure_gsa_prc_pricing_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    vehicle_filter = str(vehicle_type or "").strip().lower().replace("-", "_").replace(" ", "_")
    if vehicle_filter not in GSA_PRC_VEHICLES:
        vehicle_filter = ""
    status_filter = str(status or "").strip().lower().replace("-", "_").replace(" ", "_")
    if status_filter not in GSA_PRC_STATUSES:
        status_filter = ""
    prc_filter = _vt_bool_filter(prc_breach_only) == 1
    iff_filter = _vt_bool_filter(iff_delinquent_only) == 1
    cid_filter = max(0, _ci_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, schedule_code, schedule_name, business_unit, vehicle_type, contract_id, tdr_enrolled, "
        "gsa_net_discount_pct, boa_tracking_discount_pct, max_commercial_discount_pct, annual_schedule_sales_usd, "
        "iff_remitted_pct, iff_days_past_due, csp_last_certified_date, gsa_advantage_catalog_synced, epa_mod_pending_days, "
        "status, notes, created_at, updated_at FROM k_gsa_prc_pricing_schedules ORDER BY schedule_code, id"
    )
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if vehicle_filter:
        rows = [r for r in rows if str(r.get("vehicle_type") or "").strip().lower() == vehicle_filter]
    if status_filter:
        rows = [r for r in rows if str(r.get("status") or "").strip().lower() == status_filter]

    findings: list[dict] = []
    schedules: list[dict] = []

    for r in rows:
        sid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid is not None else 0
        code = str(r.get("schedule_code") or "").strip()
        name = str(r.get("schedule_name") or "").strip()
        vehicle = str(r.get("vehicle_type") or "").strip().lower()
        st = str(r.get("status") or "").strip().lower()
        is_mas = vehicle.startswith("gsa_mas")
        tdr = _bcp_flag(r.get("tdr_enrolled"), 0)
        gsa_net = _gsa_prc_pct(r.get("gsa_net_discount_pct"), 15.0)
        boa = _gsa_prc_pct(r.get("boa_tracking_discount_pct"), 15.0)
        commercial = _gsa_prc_pct(r.get("max_commercial_discount_pct"), 12.0)
        sales = round(max(0.0, _gsa_prc_float(r.get("annual_schedule_sales_usd"), 0.0)), 2)
        iff_pct = _gsa_prc_pct(r.get("iff_remitted_pct"), GSA_PRC_IFF_RATE_PCT)
        iff_days = max(0, _ci_int(r.get("iff_days_past_due"), 0))
        synced = _bcp_flag(r.get("gsa_advantage_catalog_synced"), 1)
        epa_days = max(0, _ci_int(r.get("epa_mod_pending_days"), 0))
        csp_raw = str(r.get("csp_last_certified_date") or "").strip()
        csp_date = _vt_date(csp_raw)
        days_since_csp = (today - csp_date).days if csp_date is not None else None
        overage = round(max(0.0, commercial - boa), 2)
        prc_triggered = (not tdr) and (commercial > boa)
        clawback = round(sales * (overage / 100.0), 2) if prc_triggered else 0.0
        expected_iff = round(sales * 0.0075, 2) if is_mas else 0.0
        headroom = round(boa - commercial, 2)
        stale_csp = (not tdr) and (days_since_csp is None or days_since_csp > GSA_PRC_CSP_STALE_DAYS)
        label = f"{code} {name}".strip()
        row_findings: list[dict] = []

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "schedule_id": sid, "schedule_code": code, "schedule_name": name,
                "vehicle_type": vehicle, "status": st, "contract_id": cid or None, "detail": detail,
                "clause": GSA_PRC_REMEDIATION[fcode][1],
            }
            findings.append(f)
            row_findings.append(f)

        if prc_triggered:
            add("CRITICAL", "prc_triggered", f"{label}: highest non-exempt commercial discount {commercial}% exceeds the Basis of Award tracking discount {boa}% by {overage}%; GSAR 552.238-81 Price Reductions Clause / MFN breach with estimated retroactive rebate exposure of {clawback} USD")
        if is_mas and iff_days > GSA_PRC_IFF_DELINQUENT_DAYS:
            add("CRITICAL", "iff_remittance_delinquent_over_30d", f"{label}: GSA Industrial Funding Fee quarterly remittance is {iff_days} days delinquent, beyond 30 days, with suspension or OIG referral risk")
        if is_mas and iff_pct < GSA_PRC_IFF_RATE_PCT:
            add("CRITICAL", "iff_remitted_below_statutory_rate", f"{label}: GSA Industrial Funding Fee remitted at {iff_pct}%, below the mandatory 0.75% statutory rate")

        if not synced:
            add("HIGH", "catalog_out_of_sync", f"{label}: published catalog / eMod price list is out of sync with the approved schedule modification, creating overbilling risk")
        if stale_csp:
            age = f"{days_since_csp} days old" if days_since_csp is not None else "missing or invalid"
            add("HIGH", "csp_certification_missing_or_stale", f"{label}: Commercial Sales Practice disclosure certification is {age}, missing or stale beyond 365 days")
        if is_mas and 1 <= iff_days <= GSA_PRC_IFF_DELINQUENT_DAYS:
            add("HIGH", "iff_remittance_past_due_1_to_30d", f"{label}: GSA Industrial Funding Fee remittance is {iff_days} day(s) past due")
        if gsa_net < boa:
            add("HIGH", "gsa_net_discount_trails_boa", f"{label}: government / MFC net discount {gsa_net}% trails the Basis of Award tracking baseline {boa}%")

        if epa_days > GSA_PRC_EPA_PENDING_DAYS:
            add("MEDIUM", "epa_mod_pending_over_90d", f"{label}: Economic Price Adjustment modification pending {epa_days} days, beyond 90 days, with margin compression risk")
        if (not tdr) and days_since_csp is not None and GSA_PRC_CSP_RENEWAL_DAYS < days_since_csp <= GSA_PRC_CSP_STALE_DAYS:
            add("MEDIUM", "csp_recertification_approaching", f"{label}: Commercial Sales Practice disclosure certified {days_since_csp} days ago, approaching the 365-day annual recertification window")
        if (not prc_triggered) and (not tdr) and headroom <= GSA_PRC_HEADROOM_PCT:
            add("MEDIUM", "prc_headroom_within_1pct", f"{label}: commercial discount headroom of {headroom}% is within 1.0% of the Basis of Award PRC trigger threshold")

        crit = sum(1 for f in row_findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in row_findings if f["severity"] == "HIGH")
        med = sum(1 for f in row_findings if f["severity"] == "MEDIUM")
        score = round(max(0.0, 100.0 - 25.0 * crit - 12.0 * high - 5.0 * med), 1)
        grade = _gsa_prc_grade(score, crit, high)

        schedules.append({
            "schedule_id": sid, "contract_id": cid or None, "schedule_code": code, "schedule_name": name,
            "business_unit": str(r.get("business_unit") or "").strip(), "vehicle_type": vehicle, "status": st,
            "tdr_enrolled": 1 if tdr else 0,
            "gsa_net_discount_pct": gsa_net, "boa_tracking_discount_pct": boa, "max_commercial_discount_pct": commercial,
            "discount_overage_pct": overage, "discount_headroom_pct": headroom, "prc_triggered": bool(prc_triggered),
            "annual_schedule_sales_usd": sales, "estimated_prc_clawback_usd": clawback,
            "iff_remitted_pct": iff_pct, "iff_days_past_due": iff_days, "expected_iff_usd": expected_iff,
            "iff_delinquent": bool(is_mas and iff_days > 0),
            "csp_last_certified_date": csp_raw or None, "days_since_csp_cert": days_since_csp, "csp_stale": bool(stale_csp),
            "gsa_advantage_catalog_synced": 1 if synced else 0, "epa_mod_pending_days": epa_days,
            "notes": str(r.get("notes") or ""),
            "created_at": str(r.get("created_at") or "") or None, "updated_at": str(r.get("updated_at") or "") or None,
            "critical_findings": crit, "high_findings": high, "medium_findings": med,
            "pricing_compliance_score": score, "risk_grade": grade,
            "has_findings": bool(row_findings), "finding_codes": [f["code"] for f in row_findings],
        })

    if prc_filter:
        schedules = [x for x in schedules if x["prc_triggered"]]
    if iff_filter:
        schedules = [x for x in schedules if x["iff_delinquent"]]
    keep = {x["schedule_id"] for x in schedules}
    findings = [f for f in findings if f["schedule_id"] in keep]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["schedule_code"], f["schedule_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    n = len(schedules)
    average = round(sum(x["pricing_compliance_score"] for x in schedules) / n, 1) if n else 100.0
    overall = _gsa_prc_grade(average, crit, high)

    remediation = []
    for fcode in GSA_PRC_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = GSA_PRC_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "schedules": sorted({h["schedule_code"] or h["schedule_name"] for h in hits}),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "filters": {
            "vehicle_type": vehicle_filter or None,
            "status": status_filter or None,
            "prc_breach_only": prc_filter,
            "iff_delinquent_only": iff_filter,
            "contract_id": cid_filter or None,
        },
        "summary": {
            "total_schedules": n,
            "pass_count": sum(1 for x in schedules if x["risk_grade"] == "PASS"),
            "warn_count": sum(1 for x in schedules if x["risk_grade"] == "WARN"),
            "fail_count": sum(1 for x in schedules if x["risk_grade"] == "FAIL"),
            "overall_grade": overall,
            "average_score": average,
            "prc_breach_count": sum(1 for x in schedules if x["prc_triggered"]),
            "iff_delinquent_count": sum(1 for x in schedules if x["iff_delinquent"]),
            "catalog_out_of_sync_count": sum(1 for x in schedules if not x["gsa_advantage_catalog_synced"]),
            "stale_csp_count": sum(1 for x in schedules if x["csp_stale"]),
            "tdr_enrolled_count": sum(1 for x in schedules if x["tdr_enrolled"]),
            "total_annual_schedule_sales_usd": round(sum(x["annual_schedule_sales_usd"] for x in schedules), 2),
            "total_estimated_prc_clawback_usd": round(sum(x["estimated_prc_clawback_usd"] for x in schedules), 2),
            "total_expected_iff_usd": round(sum(x["expected_iff_usd"] for x in schedules), 2),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "schedules": schedules,
        "findings": findings,
        "prioritized_remediation": remediation,
        "calculation_notes": [
            "discount percentages and iff_remitted_pct are clamped to the range 0 to 100; negative annual sales, IFF days past due and EPA pending days are treated as 0",
            "discount_overage_pct = round(max(0, max_commercial_discount_pct - boa_tracking_discount_pct), 2); discount_headroom_pct = boa_tracking_discount_pct - max_commercial_discount_pct",
            "prc_triggered = not tdr_enrolled and max_commercial_discount_pct > boa_tracking_discount_pct; TDR-enrolled schedules are exempt from traditional PRC tracking",
            "estimated_prc_clawback_usd = round(annual_schedule_sales_usd * discount_overage_pct / 100, 2) when prc_triggered, else 0",
            "expected_iff_usd = round(annual_schedule_sales_usd * 0.0075, 2) for gsa_mas_* vehicle types, else 0",
            "days_since_csp_cert = local date.today() - csp_last_certified_date, or null when the date is missing or invalid",
            "prc_breach_only keeps schedules with prc_triggered; iff_delinquent_only keeps gsa_mas_* schedules with iff_days_past_due above 0",
            "pricing_compliance_score = max(0, 100 - 25 * critical - 12 * high - 5 * medium); FAIL if any critical or score < 60, WARN if score < 85 or any high, else PASS",
            "overall_grade applies the same grade rule to average_score and the findings across the filtered schedules",
        ],
        "standards_references": [dict(x) for x in GSA_PRC_REFERENCES],
    }


def render_gsa_prc_mfc_pricing_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive GSA MAS Price Reductions Clause (GSAR 552.238-81 / PRC), Most-Favored-Customer (MFC), IFF & TDR Commercial Sales Practice Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        "## Summary",
        "",
        f"- Overall grade: **{s['overall_grade']}** (average score {s['average_score']})",
        f"- Schedules audited: {s['total_schedules']} (PASS {s['pass_count']}, WARN {s['warn_count']}, FAIL {s['fail_count']})",
        f"- Findings: Critical {s['critical_findings']}, High {s['high_findings']}, Medium {s['medium_findings']}",
        f"- PRC / MFN breaches: {s['prc_breach_count']}; estimated PRC clawback exposure: {s['total_estimated_prc_clawback_usd']} USD",
        f"- IFF delinquent schedules: {s['iff_delinquent_count']}; expected IFF at 0.75%: {s['total_expected_iff_usd']} USD",
        f"- Catalog out of sync: {s['catalog_out_of_sync_count']}; stale or missing CSP certifications: {s['stale_csp_count']}; TDR-enrolled schedules: {s['tdr_enrolled_count']}",
        f"- Total annual schedule sales: {s['total_annual_schedule_sales_usd']} USD",
        "",
        "## Schedules",
        "",
    ]
    if rep["schedules"]:
        lines.append("| Schedule | Name | Business Unit | Vehicle | Status | TDR | Gov Net % | BoA % | Max Commercial % | Overage % | PRC Triggered | Annual Sales (USD) | Est. Clawback (USD) | IFF % | IFF Days Past Due | Expected IFF (USD) | CSP Certified | Days Since CSP | Catalog Synced | EPA Pending Days | Score | Grade |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for x in rep["schedules"]:
            days = x["days_since_csp_cert"] if x["days_since_csp_cert"] is not None else "n/a"
            lines.append(
                f"| {_gsa_prc_md(x['schedule_code'])} | {_gsa_prc_md(x['schedule_name'])} | {_gsa_prc_md(x['business_unit'])} | {x['vehicle_type']} | {x['status']} | "
                f"{'yes' if x['tdr_enrolled'] else 'no'} | {x['gsa_net_discount_pct']} | {x['boa_tracking_discount_pct']} | {x['max_commercial_discount_pct']} | "
                f"{x['discount_overage_pct']} | {'yes' if x['prc_triggered'] else 'no'} | {x['annual_schedule_sales_usd']} | {x['estimated_prc_clawback_usd']} | "
                f"{x['iff_remitted_pct']} | {x['iff_days_past_due']} | {x['expected_iff_usd']} | {x['csp_last_certified_date'] or 'n/a'} | {days} | "
                f"{'yes' if x['gsa_advantage_catalog_synced'] else 'no'} | {x['epa_mod_pending_days']} | {x['pricing_compliance_score']} | {x['risk_grade']} |"
            )
    else:
        lines.append("No schedules matched the selected filters.")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.append("| Severity | Code | Schedule | Vehicle | Detail | Reference |")
        lines.append("|---|---|---|---|---|---|")
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_gsa_prc_md(f['schedule_code'])} | {f['vehicle_type']} | {_gsa_prc_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Schedules meet the audited Price Reductions Clause, most-favored-customer discount, Industrial Funding Fee, catalog sync, CSP certification and EPA modification checks.")
    lines.extend(["", "## Prioritized Remediation", ""])
    if rep["prioritized_remediation"]:
        for x in rep["prioritized_remediation"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## Standards References", ""])
    for x in rep["standards_references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/gsa-prc-mfc-pricing-audit")
def api_contracts_gsa_prc_mfc_pricing_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_gsa_prc_mfc_pricing_audit(
        vehicle_type=p.get("vehicle_type") or "", status=p.get("status") or "",
        prc_breach_only=p.get("prc_breach_only"), iff_delinquent_only=p.get("iff_delinquent_only"), contract_id=cid,
    )
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_gsa_prc_mfc_pricing_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-gsa-prc-mfc-pricing-audit.md"'},
        )
    return JSONResponse(rep)



NARA_FOIA_SCHEMA = """
CREATE TABLE IF NOT EXISTS k_nara_foia_record_schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    schedule_code TEXT UNIQUE NOT NULL,
    repository_name TEXT NOT NULL,
    business_unit TEXT NOT NULL,
    regime_type TEXT NOT NULL,
    contract_id INTEGER,
    electronic_managed_pct REAL NOT NULL DEFAULT 100.0,
    worm_immutable_enabled INTEGER NOT NULL DEFAULT 1,
    retention_years INTEGER NOT NULL DEFAULT 7,
    required_retention_years INTEGER NOT NULL DEFAULT 7,
    metadata_schema_compliant INTEGER NOT NULL DEFAULT 1,
    legal_hold_override_verified INTEGER NOT NULL DEFAULT 1,
    overdue_disposition_items INTEGER NOT NULL DEFAULT 0,
    open_foia_dsr_requests INTEGER NOT NULL DEFAULT 0,
    overdue_foia_dsr_requests INTEGER NOT NULL DEFAULT 0,
    avg_response_days REAL NOT NULL DEFAULT 10.0,
    last_audit_date TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""


NARA_FOIA_REGIMES = (
    "nara_m2307_federal", "nara_capstone_email", "sec_17a4_worm",
    "hipaa_clinical_records", "gdpr_dsr_enterprise", "contract_files_far4703",
)


NARA_FOIA_WORM_REGIMES = ("nara_m2307_federal", "nara_capstone_email", "sec_17a4_worm")


NARA_FOIA_STATUSES = ("active", "remediating", "at_risk", "certified")


NARA_FOIA_ELECTRONIC_MIN_PCT = 95.0


NARA_FOIA_RESPONSE_TARGET_DAYS = 20.0


NARA_FOIA_SEVERE_BACKLOG = 5


NARA_FOIA_OVER_RETENTION_LIMIT = 1000


NARA_FOIA_AUDIT_STALE_DAYS = 365


NARA_FOIA_REFERENCES = [
    {"citation": "OMB / NARA M-23-07 Transition to Electronic Records Mandate", "title": "OMB Memorandum M-23-07 Update to Transition to Electronic Records", "relevance": "Federal agencies must manage, preserve and transfer permanent and temporary records in electronic formats, ending paper-based recordkeeping for federal records"},
    {"citation": "36 CFR Part 1236 Electronic Records Management & NARA Capstone GRS 6.1", "title": "NARA electronic records management regulations and the Capstone approach for email records", "relevance": "Electronic records must carry required transfer metadata, remain authentic and reliable, and email of designated officials is retained under the Capstone General Records Schedule"},
    {"citation": "Freedom of Information Act (5 U.S.C. 552) 20-Business-Day Response SLA", "title": "Freedom of Information Act statutory response deadline and privacy data subject request timelines", "relevance": "FOIA requests must be answered within 20 business days, and data subject requests under privacy laws such as GDPR Article 12 within one month, so overdue backlogs are a statutory compliance risk"},
    {"citation": "SEC Rule 17a-4(f) / FINRA 4511 WORM Immutability & FAR 4.703 Contractor Records Retention", "title": "Broker-dealer electronic recordkeeping, books and records retention, and federal contractor records retention", "relevance": "Broker-dealer records must be preserved in a non-rewriteable, non-erasable format or with an audit trail, and contractor records must be retained for the periods in FAR 4.703 and be available for audit"},
]


NARA_FOIA_REMEDIATION = {
    "retention_period_below_minimum": ("Extend the configured retention period to at least the statutory or contract minimum so records are not destroyed prematurely", "SEC Rule 17a-4(f) / FINRA 4511 WORM Immutability & FAR 4.703 Contractor Records Retention"),
    "worm_immutability_disabled_regulated": ("Enable Write-Once-Read-Many / Object-Lock immutability on the regulated federal or SEC 17a-4 records repository and verify it with a deletion test", "SEC Rule 17a-4(f) / FINRA 4511 WORM Immutability & FAR 4.703 Contractor Records Retention"),
    "legal_hold_override_unverified": ("Verify and test that automatic disposition pauses whenever a legal hold is active, and document the test result", "36 CFR Part 1236 Electronic Records Management & NARA Capstone GRS 6.1"),
    "foia_dsr_backlog_severe": ("Stand up a surge response team to clear the severe FOIA / DSR backlog of 5 or more overdue requests and report progress to the records officer", "Freedom of Information Act (5 U.S.C. 552) 20-Business-Day Response SLA"),
    "foia_dsr_requests_overdue": ("Prioritize and close the overdue FOIA / DSR requests that are past the 20-business-day / 30-day statutory response deadline", "Freedom of Information Act (5 U.S.C. 552) 20-Business-Day Response SLA"),
    "electronic_records_below_threshold": ("Digitize or ingest the remaining paper records so at least 95% of records are managed electronically under the M-23-07 mandate", "OMB / NARA M-23-07 Transition to Electronic Records Mandate"),
    "transfer_metadata_schema_missing": ("Add the required 36 CFR 1236 / NARA transfer metadata fields to the repository and validate them on ingest", "36 CFR Part 1236 Electronic Records Management & NARA Capstone GRS 6.1"),
    "avg_response_time_exceeds_target": ("Reduce the average FOIA / DSR fulfillment time to 20 days or less through triage, search automation and staffing", "Freedom of Information Act (5 U.S.C. 552) 20-Business-Day Response SLA"),
    "over_retention_backlog_elevated": ("Review and dispose of the expired records held past retention without a legal hold (more than 1,000 items) to shrink breach and litigation exposure", "36 CFR Part 1236 Electronic Records Management & NARA Capstone GRS 6.1"),
    "records_audit_missing_or_stale": ("Perform and record the annual records-schedule disposition audit, which is missing or older than 365 days", "OMB / NARA M-23-07 Transition to Electronic Records Mandate"),
    "worm_immutability_disabled_commercial": ("Enable WORM / Object-Lock immutability on the commercial or contract records repository", "SEC Rule 17a-4(f) / FINRA 4511 WORM Immutability & FAR 4.703 Contractor Records Retention"),
}


NARA_FOIA_ORDER = list(NARA_FOIA_REMEDIATION)


def ensure_nara_foia_records_table() -> None:
    try:
        with conn() as c:
            c.executescript(NARA_FOIA_SCHEMA)
    except Exception:
        pass


def _nara_foia_grade(score: float, crit: int, high: int) -> str:
    if crit > 0 or score < 60.0:
        return "FAIL"
    if score < 85.0 or high > 0:
        return "WARN"
    return "PASS"


def _nara_foia_norm(v) -> str:
    return str(v or "").strip().lower().replace("-", "_").replace(" ", "_")


def _nara_foia_float(v, default: float) -> float:
    try:
        return float(v if v is not None and v != "" else default)
    except (TypeError, ValueError):
        return default


def _nara_foia_md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def build_nara_foia_records_governance_audit(regime_type: str = "", status: str = "", overdue_foia_only=None, worm_gap_only=None, contract_id: int = 0) -> dict:
    """Audit enterprise and federal records schedules for NARA M-23-07, 36 CFR 1236, SEC 17a-4 WORM retention and FOIA / DSR response SLAs."""
    ensure_nara_foia_records_table()
    today = dt.date.today()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    regime_filter = _nara_foia_norm(regime_type)
    if regime_filter not in NARA_FOIA_REGIMES:
        regime_filter = ""
    status_filter = _nara_foia_norm(status)
    if status_filter not in NARA_FOIA_STATUSES:
        status_filter = ""
    overdue_filter = _vt_bool_filter(overdue_foia_only) == 1
    worm_filter = _vt_bool_filter(worm_gap_only) == 1
    cid_filter = max(0, _ci_int(contract_id, 0))

    rows = _safe_rows(
        "SELECT id, schedule_code, repository_name, business_unit, regime_type, contract_id, electronic_managed_pct, "
        "worm_immutable_enabled, retention_years, required_retention_years, metadata_schema_compliant, "
        "legal_hold_override_verified, overdue_disposition_items, open_foia_dsr_requests, overdue_foia_dsr_requests, "
        "avg_response_days, last_audit_date, status, notes, created_at, updated_at "
        "FROM k_nara_foia_record_schedules ORDER BY schedule_code, id"
    )
    if cid_filter > 0:
        rows = [r for r in rows if _ci_int(r.get("contract_id"), 0) == cid_filter]
    if regime_filter:
        rows = [r for r in rows if _nara_foia_norm(r.get("regime_type")) == regime_filter]
    if status_filter:
        rows = [r for r in rows if _nara_foia_norm(r.get("status")) == status_filter]

    findings: list[dict] = []
    schedules: list[dict] = []

    for r in rows:
        sid = int(r["id"])
        raw_cid = r.get("contract_id")
        cid = _ci_int(raw_cid, 0) if raw_cid is not None else 0
        code = str(r.get("schedule_code") or "").strip()
        name = str(r.get("repository_name") or "").strip()
        regime = _nara_foia_norm(r.get("regime_type"))
        st = _nara_foia_norm(r.get("status"))
        electronic = round(min(100.0, max(0.0, _nara_foia_float(r.get("electronic_managed_pct"), 100.0))), 2)
        worm = _bcp_flag(r.get("worm_immutable_enabled"), 1)
        retention = max(0, _ci_int(r.get("retention_years"), 7))
        required = max(0, _ci_int(r.get("required_retention_years"), 7))
        shortfall = max(0, required - retention)
        metadata_ok = _bcp_flag(r.get("metadata_schema_compliant"), 1)
        hold_ok = _bcp_flag(r.get("legal_hold_override_verified"), 1)
        over_disp = max(0, _ci_int(r.get("overdue_disposition_items"), 0))
        open_req = max(0, _ci_int(r.get("open_foia_dsr_requests"), 0))
        overdue_req = max(0, _ci_int(r.get("overdue_foia_dsr_requests"), 0))
        avg_days = round(max(0.0, _nara_foia_float(r.get("avg_response_days"), 10.0)), 2)
        audit_raw = str(r.get("last_audit_date") or "").strip()
        audited = _vt_date(audit_raw)
        days_since = max(0, (today - audited).days) if audited is not None else None
        regulated = regime in NARA_FOIA_WORM_REGIMES
        label = f"{code} {name}".strip()
        row_findings: list[dict] = []

        def add(severity, fcode, detail):
            f = {
                "severity": severity, "code": fcode, "schedule_id": sid, "schedule_code": code, "repository_name": name,
                "regime_type": regime, "status": st, "contract_id": cid or None, "detail": detail,
                "clause": NARA_FOIA_REMEDIATION[fcode][1],
            }
            findings.append(f)
            row_findings.append(f)

        if shortfall > 0:
            add("CRITICAL", "retention_period_below_minimum", f"{label}: configured retention {retention} year(s) is shorter than the statutory/contract minimum of {required} year(s) (shortfall {shortfall}) \u2014 premature destruction violation")
        if not worm and regulated:
            add("CRITICAL", "worm_immutability_disabled_regulated", f"{label}: WORM / Object-Lock immutability disabled on regulated federal or SEC 17a-4 records repository ({regime})")
        if not hold_ok:
            add("CRITICAL", "legal_hold_override_unverified", f"{label}: auto-disposition legal-hold pause not verified \u2014 spoliation sanction risk")
        if overdue_req >= NARA_FOIA_SEVERE_BACKLOG:
            add("CRITICAL", "foia_dsr_backlog_severe", f"{label}: severe statutory FOIA / DSR backlog of {overdue_req} overdue request(s) past the 20-business-day / 30-day SLA")

        if 1 <= overdue_req < NARA_FOIA_SEVERE_BACKLOG:
            add("HIGH", "foia_dsr_requests_overdue", f"{label}: {overdue_req} overdue FOIA / DSR request(s) past the statutory response deadline")
        if electronic < NARA_FOIA_ELECTRONIC_MIN_PCT:
            add("HIGH", "electronic_records_below_threshold", f"{label}: electronic records management at {electronic}%, below 95% \u2014 NARA M-23-07 paperless mandate gap")
        if not metadata_ok:
            add("HIGH", "transfer_metadata_schema_missing", f"{label}: missing 36 CFR 1236 / NARA transfer metadata schema")
        if avg_days > NARA_FOIA_RESPONSE_TARGET_DAYS:
            add("HIGH", "avg_response_time_exceeds_target", f"{label}: average FOIA / DSR fulfillment time {avg_days} days exceeds the 20-day target SLA")

        if over_disp > NARA_FOIA_OVER_RETENTION_LIMIT:
            add("MEDIUM", "over_retention_backlog_elevated", f"{label}: over-retention backlog of {over_disp} expired record(s) without legal hold \u2014 unnecessary breach and litigation surface")
        if days_since is None or days_since > NARA_FOIA_AUDIT_STALE_DAYS:
            age = "missing or invalid" if days_since is None else f"{days_since} days old"
            add("MEDIUM", "records_audit_missing_or_stale", f"{label}: annual records-schedule disposition audit is {age}, missing or older than 365 days")
        if not worm and not regulated:
            add("MEDIUM", "worm_immutability_disabled_commercial", f"{label}: WORM immutability not enabled on commercial/contract records repository ({regime or 'unspecified'})")

        crit = sum(1 for f in row_findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in row_findings if f["severity"] == "HIGH")
        med = sum(1 for f in row_findings if f["severity"] == "MEDIUM")
        score = round(max(0.0, 100.0 - 25.0 * crit - 12.0 * high - 5.0 * med), 1)
        grade = _nara_foia_grade(score, crit, high)

        schedules.append({
            "schedule_id": sid, "contract_id": cid or None, "schedule_code": code, "repository_name": name,
            "business_unit": str(r.get("business_unit") or "").strip(), "regime_type": regime, "status": st,
            "electronic_managed_pct": electronic,
            "worm_immutable_enabled": 1 if worm else 0,
            "worm_gap": bool(not worm),
            "retention_years": retention, "required_retention_years": required,
            "retention_shortfall_years": shortfall,
            "metadata_schema_compliant": 1 if metadata_ok else 0,
            "legal_hold_override_verified": 1 if hold_ok else 0,
            "overdue_disposition_items": over_disp,
            "open_foia_dsr_requests": open_req,
            "overdue_foia_dsr_requests": overdue_req,
            "avg_response_days": avg_days,
            "last_audit_date": audit_raw or None, "days_since_audit": days_since,
            "audit_stale": bool(days_since is None or days_since > NARA_FOIA_AUDIT_STALE_DAYS),
            "notes": str(r.get("notes") or ""),
            "created_at": str(r.get("created_at") or "") or None, "updated_at": str(r.get("updated_at") or "") or None,
            "critical_findings": crit, "high_findings": high, "medium_findings": med,
            "records_compliance_score": score, "risk_grade": grade,
            "has_findings": bool(row_findings), "finding_codes": [f["code"] for f in row_findings],
        })

    if overdue_filter:
        schedules = [x for x in schedules if x["overdue_foia_dsr_requests"] > 0]
    if worm_filter:
        schedules = [x for x in schedules if x["worm_gap"]]
    keep = {x["schedule_id"] for x in schedules}
    findings = [f for f in findings if f["schedule_id"] in keep]

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["schedule_code"], f["schedule_id"]))
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    n = len(schedules)
    average = round(sum(x["records_compliance_score"] for x in schedules) / n, 1) if n else 100.0
    overall = _nara_foia_grade(average, crit, high)

    remediation = []
    for fcode in NARA_FOIA_ORDER:
        hits = [f for f in findings if f["code"] == fcode]
        if hits:
            action, clause = NARA_FOIA_REMEDIATION[fcode]
            remediation.append({
                "priority": 0, "code": fcode, "severity": hits[0]["severity"], "affected_findings": len(hits),
                "schedules": sorted({h["schedule_code"] or h["repository_name"] for h in hits}),
                "action": action, "clause": clause,
            })
    remediation.sort(key=lambda x: order.get(x["severity"], 9))
    for i, x in enumerate(remediation, 1):
        x["priority"] = i

    return {
        "generated_at": now_s,
        "as_of_date": today.isoformat(),
        "filters": {
            "regime_type": regime_filter or None,
            "status": status_filter or None,
            "overdue_foia_only": overdue_filter,
            "worm_gap_only": worm_filter,
            "contract_id": cid_filter or None,
        },
        "summary": {
            "total_schedules": n,
            "pass_count": sum(1 for x in schedules if x["risk_grade"] == "PASS"),
            "warn_count": sum(1 for x in schedules if x["risk_grade"] == "WARN"),
            "fail_count": sum(1 for x in schedules if x["risk_grade"] == "FAIL"),
            "overall_grade": overall,
            "average_score": average,
            "avg_electronic_managed_pct": round(sum(x["electronic_managed_pct"] for x in schedules) / n, 2) if n else 0.0,
            "worm_gap_count": sum(1 for x in schedules if x["worm_gap"]),
            "retention_shortfall_count": sum(1 for x in schedules if x["retention_shortfall_years"] > 0),
            "legal_hold_unverified_count": sum(1 for x in schedules if not x["legal_hold_override_verified"]),
            "total_open_foia_dsr": sum(x["open_foia_dsr_requests"] for x in schedules),
            "total_overdue_foia_dsr": sum(x["overdue_foia_dsr_requests"] for x in schedules),
            "total_overdue_disposition_items": sum(x["overdue_disposition_items"] for x in schedules),
            "critical_findings": crit,
            "high_findings": high,
            "medium_findings": med,
        },
        "schedules": schedules,
        "findings": findings,
        "prioritized_remediation": remediation,
        "calculation_notes": [
            "days_since_audit = local date.today() - last_audit_date, or null when last_audit_date is missing or invalid",
            "electronic_managed_pct is clamped to the range 0 to 100; negative counts, retention years, response days and days since audit are treated as 0",
            "retention_shortfall_years = max(0, required_retention_years - retention_years)",
            "WORM / Object-Lock disabled is Critical for nara_m2307_federal, nara_capstone_email and sec_17a4_worm repositories, and Medium for other regimes",
            "overdue FOIA / DSR requests are Critical at 5 or more and High at 1 to 4; the annual records audit is stale when missing or older than 365 days",
            "overdue_foia_only keeps schedules with overdue FOIA / DSR requests; worm_gap_only keeps schedules without WORM immutability",
            "records_compliance_score = max(0, 100 - 25 * critical - 12 * high - 5 * medium); FAIL if any critical or score < 60, WARN if score < 85 or any high, else PASS",
            "overall_grade applies the same grade rule to average_score and the findings across the filtered schedules",
        ],
        "standards_references": [dict(x) for x in NARA_FOIA_REFERENCES],
    }


def render_nara_foia_records_governance_markdown(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        "# Executive Records Management, NARA M-23-07 / 36 CFR 1236, SEC 17a-4 WORM Retention & FOIA / DSR Response SLA Audit",
        "",
        f"Generated: {rep['generated_at']} (as of {rep['as_of_date']})",
        "",
        "## Summary",
        "",
        f"- Overall grade: **{s['overall_grade']}** (average score {s['average_score']})",
        f"- Schedules audited: {s['total_schedules']} (PASS {s['pass_count']}, WARN {s['warn_count']}, FAIL {s['fail_count']})",
        f"- Findings: Critical {s['critical_findings']}, High {s['high_findings']}, Medium {s['medium_findings']}",
        f"- Average electronic records managed: {s['avg_electronic_managed_pct']}%",
        f"- WORM immutability gaps: {s['worm_gap_count']}; retention shortfalls: {s['retention_shortfall_count']}; legal-hold pause unverified: {s['legal_hold_unverified_count']}",
        f"- Open FOIA / DSR requests: {s['total_open_foia_dsr']}; overdue FOIA / DSR requests: {s['total_overdue_foia_dsr']}",
        f"- Overdue disposition items (over-retention): {s['total_overdue_disposition_items']}",
        "",
        "## Schedules",
        "",
    ]
    if rep["schedules"]:
        lines.append("| Schedule | Repository | Business Unit | Regime | Status | Electronic % | WORM | Retention (req) | Shortfall | Metadata | Legal Hold | Over-Retention | Open FOIA/DSR | Overdue FOIA/DSR | Avg Response Days | Last Audit | Days Since Audit | Score | Grade |")
        lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for x in rep["schedules"]:
            days = x["days_since_audit"] if x["days_since_audit"] is not None else "n/a"
            lines.append(
                f"| {_nara_foia_md(x['schedule_code'])} | {_nara_foia_md(x['repository_name'])} | {_nara_foia_md(x['business_unit'])} | {x['regime_type']} | {x['status']} | "
                f"{x['electronic_managed_pct']} | {'yes' if x['worm_immutable_enabled'] else 'no'} | {x['retention_years']} ({x['required_retention_years']}) | {x['retention_shortfall_years']} | "
                f"{'yes' if x['metadata_schema_compliant'] else 'no'} | {'yes' if x['legal_hold_override_verified'] else 'no'} | {x['overdue_disposition_items']} | "
                f"{x['open_foia_dsr_requests']} | {x['overdue_foia_dsr_requests']} | {x['avg_response_days']} | {x['last_audit_date'] or 'n/a'} | {days} | "
                f"{x['records_compliance_score']} | {x['risk_grade']} |"
            )
    else:
        lines.append("No schedules matched the selected filters.")
    lines.extend(["", "## Findings", ""])
    if rep["findings"]:
        lines.append("| Severity | Code | Schedule | Regime | Detail | Reference |")
        lines.append("|---|---|---|---|---|---|")
        for f in rep["findings"]:
            lines.append(f"| {f['severity']} | {f['code']} | {_nara_foia_md(f['schedule_code'])} | {f['regime_type']} | {_nara_foia_md(f['detail'])} | {f['clause']} |")
    else:
        lines.append("No findings. Schedules meet the audited retention, WORM immutability, legal-hold, electronic records, metadata, disposition and FOIA / DSR response checks.")
    lines.extend(["", "## Prioritized Remediation", ""])
    if rep["prioritized_remediation"]:
        for x in rep["prioritized_remediation"]:
            lines.append(f"- [ ] {x['priority']}. **[{x['severity']}] {x['code']}** ({x['affected_findings']} finding(s), {x['clause']}): {x['action']}")
    else:
        lines.append("No remediation required.")
    lines.extend(["", "## Standards References", ""])
    for x in rep["standards_references"]:
        lines.append(f"- **{x['citation']}** \u2014 {x['title']}: {x['relevance']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/contracts/nara-foia-records-governance-audit")
def api_contracts_nara_foia_records_governance_audit(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    raw_cid = p.get("contract_id")
    try:
        cid = int(raw_cid) if raw_cid not in (None, "") else 0
    except (TypeError, ValueError):
        cid = 0
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_nara_foia_records_governance_audit(
        regime_type=p.get("regime_type") or "", status=p.get("status") or "",
        overdue_foia_only=p.get("overdue_foia_only"), worm_gap_only=p.get("worm_gap_only"), contract_id=cid,
    )
    if fmt in ("md", "markdown"):
        from fastapi.responses import Response
        return Response(
            render_nara_foia_records_governance_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-nara-foia-records-governance-audit.md"'},
        )
    return JSONResponse(rep)
