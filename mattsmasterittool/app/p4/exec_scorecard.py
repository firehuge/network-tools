"""v1.0.0-beta.1 Unified Enterprise & GovCon Go-Live Certification Pack & Executive Evidence Manifest.

GET /api/v1/exec/enterprise-certification-pack (scope compliance:read) rolls the org's live SQLite data up into
8 Executive & Regulatory Readiness Pillars, an overall certification score / grade / tier, an attestation manifest of
verifiable evidence endpoints and regulatory frameworks, blockers, and executive next actions. JSON by default;
?format=md or ?format=markdown returns a board-ready Markdown pack. Every table read is guarded, so a fresh or
partially migrated database returns a valid report instead of an error.
"""
import datetime as dt

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

from ..db import q
from . import apiq

router = APIRouter()

RELEASE_MILESTONE = "1.0.0-beta.1"
DEFAULT_ORG_LABEL = "MMIT Enterprise"
BT = chr(96)

PILLAR_WEIGHTS = {
    "govcon_financial_dcaa": 0.15,
    "dcma_business_systems_property": 0.125,
    "sba_small_business": 0.10,
    "capture_proposal_protest": 0.125,
    "cyber_cmmc_nist": 0.15,
    "network_zero_trust_edge": 0.125,
    "resilience_dr_incident_sla": 0.125,
    "enterprise_tco_board_governance": 0.10,
}

ATTESTATION_MANIFEST = [
    {"endpoint": "GET /api/v1/contracts/evm-dcaa-audit", "domain": "DCAA indirect rates, EIA-748 EVM & FAR 52.232-22 CLIN funding", "frameworks": ["DCAA", "EIA-748", "FAR 52.232-22"]},
    {"endpoint": "GET /api/v1/contracts/burn-runway-forecast", "domain": "CLIN burn runway & Limitation of Funds", "frameworks": ["FAR 52.232-22", "DCAA"]},
    {"endpoint": "GET /api/v1/contracts/wrap-rate-pricing-audit", "domain": "Indirect wrap-rate, labor margin & TINA pricing sanity", "frameworks": ["FAR Part 15", "FAR 15.403-4"]},
    {"endpoint": "GET /api/v1/contracts/gfp-property-audit", "domain": "GFP/CAP accountability, IUID & DCMA PMSA readiness", "frameworks": ["FAR Part 45", "DFARS 252.245-7003", "DFARS 252.211-7003", "DFARS 252.242-7005"]},
    {"endpoint": "GET /api/v1/contracts/subcontractor-audit", "domain": "DCMA CPSR subcontractor flowdowns", "frameworks": ["FAR Part 44", "DFARS 252.204-7012"]},
    {"endpoint": "GET /api/v1/contracts/transition-clause-audit", "domain": "Transition-in/out milestones & clause flowdowns", "frameworks": ["FAR Part 42", "DFARS 252.204-7012"]},
    {"endpoint": "GET /api/v1/contracts/small-business-plan-audit", "domain": "Small business subcontracting plan ISR/SSR goals", "frameworks": ["FAR Part 19", "FAR 52.219-9", "FAR 52.219-16"]},
    {"endpoint": "GET /api/v1/proposals/compliance-matrix-audit", "domain": "RFP Section L/M compliance matrix & GAO protest risk", "frameworks": ["FAR Part 15", "GAO 4 CFR 21"]},
    {"endpoint": "GET /api/v1/contracts/teaming-oci-audit", "domain": "Teaming agreements, workshare & OCI", "frameworks": ["FAR 9.5", "FAR 52.219-14"]},
    {"endpoint": "GET /api/v1/proposals/capture-roi-audit", "domain": "Bid/No-Bid gate & B&P capture ROI", "frameworks": ["FAR 15.506"]},
    {"endpoint": "GET /api/v1/sbom/crypto-posture-audit", "domain": "Cryptographic & encryption-at-rest posture", "frameworks": ["NIST SP 800-53 SC-12/SC-13/SC-28", "FIPS 140-3", "CMMC 2.0"]},
    {"endpoint": "GET /api/v1/sbom/os-hardening-baseline-audit", "domain": "Server OS hardening baseline & attack surface", "frameworks": ["NIST SP 800-53 CM-2/CM-6/CM-7", "CIS v8"]},
    {"endpoint": "GET /api/v1/compliance/access-review-policy-audit", "domain": "Access reviews, policy governance & CAPA", "frameworks": ["NIST SP 800-53 AC-2(3)/CA-5/PL-1", "SOC 2 CC6.2", "ISO 27001"]},
    {"endpoint": "GET /api/v1/compliance/audit-log-retention-audit", "domain": "Audit-log integrity & retention", "frameworks": ["NIST SP 800-53 AU-2/AU-11", "OMB M-21-31"]},
    {"endpoint": "GET /api/v1/sbom/vendor-scrm-audit", "domain": "Vendor supply-chain risk", "frameworks": ["NIST SP 800-161"]},
    {"endpoint": "GET /api/v1/sbom/container-compliance-audit", "domain": "Container supply-chain compliance", "frameworks": ["NIST SP 800-190"]},
    {"endpoint": "POST /api/v1/network/ddos-protection/audit", "domain": "Firewall DDoS & flood protection", "frameworks": ["NIST SP 800-53 SC-5", "CISA"]},
    {"endpoint": "POST /api/v1/network/sdwan-edge/audit", "domain": "SD-WAN, SASE & cloud edge", "frameworks": ["NIST SP 800-207", "CISA Cloud TRA"]},
    {"endpoint": "POST /api/v1/network/waf-api/audit", "domain": "WAF, reverse proxy & OWASP API security", "frameworks": ["PCI-DSS 4.0 Req 6.4.2", "NIST SP 800-53 SI-10"]},
    {"endpoint": "POST /api/v1/network/ztna-remote-access/audit", "domain": "ZTNA & remote-access VPN", "frameworks": ["NIST SP 800-207", "CISA ZTMM", "OMB M-22-09"]},
    {"endpoint": "POST /api/v1/network/cloud-vpc-sg/audit", "domain": "Multi-cloud VPC, security group, NACL & NSG posture", "frameworks": ["CIS Cloud Benchmarks", "NIST SP 800-53 SC-7"]},
    {"endpoint": "GET /api/v1/compliance/dr-readiness-audit", "domain": "DR plans, exercises & RTO/RPO readiness", "frameworks": ["NIST SP 800-53 CP-2/CP-4/CP-10", "ISO 22301", "SOC 2 A1.3"]},
    {"endpoint": "GET /api/v1/exec/board-risk-register", "domain": "Cross-domain board risk register", "frameworks": ["Board governance"]},
    {"endpoint": "GET /api/v1/exec/enterprise-tco-pack", "domain": "Tool-consolidation TCO & ROI", "frameworks": ["FinOps / TBM"]},
    {"endpoint": "GET /api/v1/exec/buyer-readiness-dossier", "domain": "Executive buyer & audit readiness dossier", "frameworks": ["NIST SP 800-171", "CMMC 2.0"]},
]

FRAMEWORKS = [
    "FAR Part 15", "FAR Part 19", "FAR Part 45", "DFARS 252.242-7005", "DFARS 252.245-7003", "DCAA", "EIA-748",
    "NIST SP 800-53", "NIST SP 800-161", "NIST SP 800-171", "NIST SP 800-190", "NIST SP 800-207", "CMMC 2.0",
    "CIS v8", "PCI-DSS 4.0", "SOC 2", "ISO 27001", "ISO 22301",
]


def _rows(sql, args=()):
    try:
        return [dict(r) for r in q(sql, args)]
    except Exception:
        return []


def _f(v):
    try:
        return float(v or 0)
    except (TypeError, ValueError):
        return 0.0


def _s(v):
    return str(v or "").strip().lower()


def _date(v):
    s = str(v or "").strip()[:10]
    if not s:
        return None
    try:
        return dt.date.fromisoformat(s)
    except ValueError:
        return None


_DONE = ("done", "complete", "completed", "closed", "resolved", "verified", "accepted", "pass", "passed", "success", "ok")
_SUBMITTED = ("submitted", "accepted", "filed", "complete", "completed", "approved")


def _clamp(x):
    return int(max(0, min(100, round(x))))


def _status(score, evidence, blockers):
    if blockers or score < 60:
        return "critical_blocker"
    if evidence == 0 or score < 85:
        return "remediation_required"
    return "certified_ready"


def _pillar(pid, name, score, evidence, metric, issues, blockers, frameworks):
    score = _clamp(score)
    return {
        "id": pid,
        "name": name,
        "score": score,
        "status": _status(score, evidence, blockers),
        "evidence_count": int(evidence),
        "key_metric": metric,
        "issues": issues,
        "blockers": blockers,
        "weight": PILLAR_WEIGHTS[pid],
        "frameworks": frameworks,
    }


def _grade(score):
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _tier(score):
    if score >= 85:
        return "Audit-Ready Enterprise"
    if score >= 70:
        return "Conditional Go-Live"
    return "Remediation Required"


def pillar_financial(today):
    contracts = _rows("SELECT id, name, status FROM fin_customer_contracts")
    clins = _rows("SELECT id, contract_id, funded, ceiling FROM k_clins")
    burn = _rows("SELECT clin_id, amount FROM k_burn")
    evm = _rows("SELECT contract_id, period, pv, ev, ac FROM k_evm ORDER BY period")
    burned = {}
    for b in burn:
        burned[b.get("clin_id")] = burned.get(b.get("clin_id"), 0.0) + _f(b.get("amount"))
    funded_total = sum(_f(c.get("funded")) for c in clins)
    burn_total = sum(burned.values())
    hot = 0
    exhausted = 0
    for c in clins:
        f = _f(c.get("funded"))
        if f > 0:
            pct = burned.get(c.get("id"), 0.0) / f
            if pct >= 1.0:
                exhausted += 1
            elif pct >= 0.75:
                hot += 1
    unfunded = sum(1 for c in clins if _f(c.get("funded")) <= 0 and _f(c.get("ceiling")) > 0)
    latest = {}
    for e in evm:
        latest[e.get("contract_id")] = e
    cpi_bad = spi_bad = 0
    for e in latest.values():
        ac, ev, pv = _f(e.get("ac")), _f(e.get("ev")), _f(e.get("pv"))
        if ac > 0 and ev / ac < 0.9:
            cpi_bad += 1
        if pv > 0 and ev / pv < 0.9:
            spi_bad += 1
    evidence = len(contracts) + len(clins) + len(burn) + len(evm)
    score = 100 - 20 * exhausted - 8 * hot - 3 * unfunded - 10 * cpi_bad - 6 * spi_bad
    if evidence == 0:
        score = 70
    issues, blockers = [], []
    if exhausted:
        blockers.append(f"{exhausted} CLIN(s) have burned 100% or more of funded value (FAR 52.232-22 Limitation of Funds)")
    if hot:
        issues.append(f"{hot} CLIN(s) at or above 75% of funding consumed")
    if unfunded:
        issues.append(f"{unfunded} CLIN(s) with ceiling but no funding recorded")
    if cpi_bad:
        issues.append(f"{cpi_bad} contract(s) with latest EIA-748 CPI below 0.90")
    if spi_bad:
        issues.append(f"{spi_bad} contract(s) with latest EIA-748 SPI below 0.90")
    if evidence == 0:
        issues.append("No contracts, CLINs, burn or EVM records yet; load contract financials to certify DCAA controls")
    used = round(burn_total / funded_total * 100.0, 1) if funded_total > 0 else 0.0
    metric = f"{len(contracts)} contracts, {len(clins)} CLINs, {used}% of funded value burned, {len(latest)} contracts with EVM"
    return _pillar("govcon_financial_dcaa", "GovCon Financial & DCAA Controls", score, evidence, metric, issues, blockers,
                   ["DCAA", "EIA-748", "FAR Part 15", "FAR 52.232-22"])


def pillar_property(today):
    gfp = _rows("SELECT id, iuid, custodian, unit_value, last_inventory_ts, ltdd_status, disposition_status FROM k_gfp_property")
    subs = _rows("SELECT id, flowdowns, status FROM k_subs")
    trans = _rows("SELECT id, due, status, evidence FROM k_transition")
    missing_iuid = missing_cust = stale_inv = ltdd_open = 0
    active = 0
    for g in gfp:
        if _s(g.get("disposition_status")) in ("disposed", "returned", "transferred", "closed"):
            continue
        active += 1
        if not str(g.get("iuid") or "").strip() and _f(g.get("unit_value")) >= 5000:
            missing_iuid += 1
        if not str(g.get("custodian") or "").strip():
            missing_cust += 1
        d = _date(g.get("last_inventory_ts"))
        if d is None or (today - d).days > 365:
            stale_inv += 1
        if _s(g.get("ltdd_status")) in ("open", "reported", "pending", "loss", "lost", "damaged", "destroyed"):
            ltdd_open += 1
    flow_gap = sum(1 for s in subs if _s(s.get("status")) in ("", "active") and not str(s.get("flowdowns") or "").strip())
    overdue = 0
    for t in trans:
        d = _date(t.get("due"))
        if _s(t.get("status")) not in _DONE and d is not None and d < today:
            overdue += 1
    evidence = len(gfp) + len(subs) + len(trans)
    score = 100 - 10 * missing_iuid - 6 * missing_cust - 5 * stale_inv - 15 * ltdd_open - 6 * flow_gap - 5 * overdue
    if evidence == 0:
        score = 70
    issues, blockers = [], []
    if ltdd_open:
        blockers.append(f"{ltdd_open} GFP/CAP item(s) with open loss, theft, damage or destruction (LTDD) cases")
    if missing_iuid:
        issues.append(f"{missing_iuid} active GFP item(s) valued >= $5,000 without an IUID (DFARS 252.211-7003)")
    if missing_cust:
        issues.append(f"{missing_cust} active GFP item(s) without an assigned custodian")
    if stale_inv:
        issues.append(f"{stale_inv} active GFP item(s) with no physical inventory in the last 365 days")
    if flow_gap:
        issues.append(f"{flow_gap} active subcontract(s) without recorded clause flowdowns (DCMA CPSR)")
    if overdue:
        issues.append(f"{overdue} transition milestone(s) overdue")
    if evidence == 0:
        issues.append("No GFP, subcontract or transition records yet; load the property register for DCMA PMSA readiness")
    metric = f"{active} active GFP/CAP items, {len(subs)} subcontracts, {len(trans)} transition milestones"
    return _pillar("dcma_business_systems_property", "DCMA Business Systems & Property (PMSA/CPSR)", score, evidence, metric,
                   issues, blockers, ["FAR Part 45", "DFARS 252.245-7003", "DFARS 252.242-7005"])


def pillar_small_business(today):
    plans = _rows(
        "SELECT id, total_subcontract_dollars, sb_goal_pct, sb_actual_dollars, sdb_goal_pct, sdb_actual_dollars, "
        "wosb_goal_pct, wosb_actual_dollars, hubzone_goal_pct, hubzone_actual_dollars, sdvosb_goal_pct, sdvosb_actual_dollars, "
        "esrs_isr_status, esrs_ssr_status, good_faith_effort_documented FROM k_sb_subcontracting_plans"
    )
    missed = 0
    late = 0
    ld_exposure = 0
    for p in plans:
        total = _f(p.get("total_subcontract_dollars"))
        plan_missed = False
        for cat in ("sb", "sdb", "wosb", "hubzone", "sdvosb"):
            goal = _f(p.get(cat + "_goal_pct"))
            actual = (_f(p.get(cat + "_actual_dollars")) / total * 100.0) if total > 0 else 0.0
            if goal > 0 and actual + 1e-9 < goal:
                missed += 1
                plan_missed = True
        for k in ("esrs_isr_status", "esrs_ssr_status"):
            st = _s(p.get(k))
            if st and st not in _SUBMITTED:
                late += 1
        if plan_missed and not int(_f(p.get("good_faith_effort_documented"))):
            ld_exposure += 1
    evidence = len(plans)
    score = 100 - 6 * missed - 8 * late - 15 * ld_exposure
    if evidence == 0:
        score = 70
    issues, blockers = [], []
    if ld_exposure:
        blockers.append(f"{ld_exposure} subcontracting plan(s) missed goals without documented good-faith effort (FAR 52.219-16 liquidated damages)")
    if missed:
        issues.append(f"{missed} socioeconomic goal(s) below the plan target")
    if late:
        issues.append(f"{late} eSRS ISR/SSR report(s) not submitted or accepted")
    if evidence == 0:
        issues.append("No small business subcontracting plans recorded yet")
    metric = f"{len(plans)} subcontracting plans, {missed} missed goals, {late} outstanding eSRS reports"
    return _pillar("sba_small_business", "SBA Small Business & Socioeconomic Compliance", score, evidence, metric, issues,
                   blockers, ["FAR Part 19", "FAR 52.219-9", "FAR 52.219-16"])


_MANDATORY = ("mandatory", "must", "shall", "m", "required")


def pillar_capture(today):
    opps = _rows("SELECT id, stage, decision FROM bd_opps")
    reqs = _rows("SELECT id, req_type, response_status, owner FROM bd_requirements")
    team = _rows("SELECT id, expires, status, exclusion_checked_ts FROM teaming")
    wl = _rows("SELECT id, outcome FROM bd_win_loss")
    mandatory_open = unowned = 0
    for r in reqs:
        if _s(r.get("response_status")) not in _DONE and _s(r.get("req_type")) in _MANDATORY:
            mandatory_open += 1
            if not str(r.get("owner") or "").strip():
                unowned += 1
    expired = unchecked = 0
    for t in team:
        if _s(t.get("status")) in ("terminated", "expired", "closed", "inactive"):
            continue
        d = _date(t.get("expires"))
        if d is not None and d < today:
            expired += 1
        if not str(t.get("exclusion_checked_ts") or "").strip():
            unchecked += 1
    wins = sum(1 for w in wl if _s(w.get("outcome")) in ("won", "win"))
    decided = sum(1 for w in wl if _s(w.get("outcome")) in ("won", "win", "lost", "loss"))
    evidence = len(opps) + len(reqs) + len(team) + len(wl)
    mand_total = sum(1 for r in reqs if _s(r.get("req_type")) in _MANDATORY)
    score = 100.0
    if mand_total:
        score -= 40.0 * mandatory_open / mand_total
    score -= 5 * unowned + 8 * expired + 3 * unchecked
    if evidence == 0:
        score = 70
    issues, blockers = [], []
    if mandatory_open and mand_total and mandatory_open / mand_total > 0.5:
        blockers.append(f"{mandatory_open} of {mand_total} mandatory RFP requirements still open (GAO protest / non-compliance risk)")
    elif mandatory_open:
        issues.append(f"{mandatory_open} mandatory RFP requirement(s) still open")
    if unowned:
        issues.append(f"{unowned} open mandatory requirement(s) without an owner")
    if expired:
        issues.append(f"{expired} teaming agreement(s) past expiry")
    if unchecked:
        issues.append(f"{unchecked} teaming partner(s) without a SAM exclusion check")
    if evidence == 0:
        issues.append("No opportunities, RFP requirements, teaming or win/loss records yet")
    wr = round(wins / decided * 100.0, 1) if decided else 0.0
    metric = f"{len(opps)} opportunities, {mandatory_open}/{mand_total} mandatory requirements open, win rate {wr}%"
    return _pillar("capture_proposal_protest", "Capture, Proposal & Bid-Protest Governance", score, evidence, metric, issues,
                   blockers, ["FAR Part 15", "FAR 9.5", "GAO 4 CFR 21"])


def pillar_cyber(today):
    assets = _rows("SELECT id FROM assets")
    findings = _rows("SELECT id, severity, status FROM findings")
    poam = _rows("SELECT id, status, scheduled_completion FROM poam_items") + _rows("SELECT id, status, scheduled_completion FROM cmp_poam")
    scans = _rows("SELECT id, score FROM linux_scan_history") + _rows("SELECT id FROM vs_runs")
    crypto = _rows("SELECT id, status, failed FROM crypto_rotations")
    agent_certs = _rows("SELECT id, days_left FROM agent_local_certs")
    certs = _rows("SELECT id, not_after FROM certs")
    vault = _rows("SELECT id, rotation_due FROM vault_creds")
    harden = _rows("SELECT id, status FROM harden_runs")
    drift = _rows("SELECT id, status FROM profile_drift")
    reviews = _rows("SELECT id, status, due_date FROM access_review_campaigns") + _rows("SELECT id, status, due_date FROM cmp_ar_campaigns")
    policies = _rows("SELECT id, active FROM cmp_policies")
    capa = _rows("SELECT id, status, due_date FROM cmp_capa")

    open_crit = open_high = 0
    for f in findings:
        if _s(f.get("status")) in _DONE or _s(f.get("status")) in ("false_positive", "risk_accepted"):
            continue
        sev = _s(f.get("severity"))
        if sev in ("critical", "crit"):
            open_crit += 1
        elif sev == "high":
            open_high += 1

    def overdue(rows, key):
        n = 0
        for r in rows:
            d = _date(r.get(key))
            if _s(r.get("status")) not in _DONE and d is not None and d < today:
                n += 1
        return n

    poam_overdue = overdue(poam, "scheduled_completion")
    reviews_overdue = overdue(reviews, "due_date")
    capa_overdue = overdue(capa, "due_date")
    crypto_failed = sum(1 for c in crypto if _s(c.get("status")) in ("failed", "error") or _f(c.get("failed")) > 0)
    expired_certs = sum(1 for c in agent_certs if c.get("days_left") is not None and _f(c.get("days_left")) < 0)
    expired_certs += sum(1 for c in certs if (_date(c.get("not_after")) or today) < today)
    vault_due = sum(1 for v in vault if (_date(v.get("rotation_due")) or today) < today)
    harden_failed = sum(1 for h in harden if _s(h.get("status")) in ("failed", "error"))
    drift_open = sum(1 for d in drift if _s(d.get("status")) not in ("compliant", "match", "ok", "resolved", "closed", "fixed"))
    evidence = (len(assets) + len(findings) + len(poam) + len(scans) + len(crypto) + len(agent_certs) + len(certs) + len(vault)
                + len(harden) + len(drift) + len(reviews) + len(capa))
    score = (100 - 12 * open_crit - 4 * open_high - 5 * poam_overdue - 10 * crypto_failed - 4 * expired_certs
             - 3 * vault_due - 5 * harden_failed - 1 * drift_open - 6 * reviews_overdue - 4 * capa_overdue)
    if evidence == 0:
        score = 70
    issues, blockers = [], []
    if open_crit:
        blockers.append(f"{open_crit} open critical security finding(s)")
    if open_high:
        issues.append(f"{open_high} open high-severity finding(s)")
    if poam_overdue:
        issues.append(f"{poam_overdue} POA&M item(s) past scheduled completion")
    if crypto_failed:
        issues.append(f"{crypto_failed} failed key-vault rotation(s)")
    if expired_certs:
        issues.append(f"{expired_certs} expired certificate(s)")
    if vault_due:
        issues.append(f"{vault_due} vault credential(s) past rotation due date")
    if harden_failed:
        issues.append(f"{harden_failed} failed hardening run(s)")
    if drift_open:
        issues.append(f"{drift_open} configuration profile drift item(s)")
    if reviews_overdue:
        issues.append(f"{reviews_overdue} access review campaign(s) overdue")
    if capa_overdue:
        issues.append(f"{capa_overdue} CAPA item(s) overdue")
    if evidence == 0:
        issues.append("No assets, scans, findings or governance records yet")
    metric = (f"{len(assets)} assets, {open_crit} critical / {open_high} high open findings, {len(poam)} POA&M items, "
              f"{len(reviews)} access review campaigns, {len(policies)} policies")
    return _pillar("cyber_cmmc_nist", "Cybersecurity, CMMC L2 & NIST 800-53 Posture", score, evidence, metric, issues, blockers,
                   ["NIST SP 800-53", "NIST SP 800-171", "CMMC 2.0", "FIPS 140-3", "CIS v8"])


def pillar_network(today):
    fw_assets = [a for a in _rows("SELECT id, type FROM assets")
                 if any(k in _s(a.get("type")) for k in ("firewall", "fw", "palo", "forti"))]
    analyses = _rows("SELECT id FROM fw_analyses")
    retrievals = _rows("SELECT id, status FROM fw_retrievals")
    seg = _rows("SELECT id, violations_count FROM seg_matrix_audits")
    cloud = (_rows("SELECT id, status, severity FROM cloud_posture_findings")
             + _rows("SELECT id, status, severity FROM aws_posture_findings")
             + _rows("SELECT id, status, severity FROM cloud_inv_posture_findings"))
    tunnels = _rows("SELECT id, status FROM ipsec_tunnels")
    exposed = _rows("SELECT id FROM assets WHERE public_exposed=1")
    failed_ret = sum(1 for r in retrievals if _s(r.get("status")) in ("failed", "error"))
    seg_viol = sum(int(_f(s.get("violations_count"))) for s in seg)
    cloud_fail_crit = cloud_fail = 0
    for c in cloud:
        if _s(c.get("status")) in ("fail", "failed", "non_compliant", "open", "alarm"):
            cloud_fail += 1
            if _s(c.get("severity")) in ("critical", "high"):
                cloud_fail_crit += 1
    tunnels_down = sum(1 for t in tunnels if _s(t.get("status")) in ("down", "failed"))
    evidence = len(fw_assets) + len(analyses) + len(retrievals) + len(seg) + len(cloud) + len(tunnels)
    score = (100 - 3 * failed_ret - 2 * seg_viol - 6 * cloud_fail_crit - 2 * (cloud_fail - cloud_fail_crit)
             - 5 * tunnels_down - 5 * len(exposed))
    if evidence == 0:
        score = 70
    issues, blockers = [], []
    if cloud_fail_crit >= 5:
        blockers.append(f"{cloud_fail_crit} critical/high cloud posture check(s) failing")
    elif cloud_fail:
        issues.append(f"{cloud_fail} cloud posture check(s) failing ({cloud_fail_crit} critical/high)")
    if exposed:
        issues.append(f"{len(exposed)} asset(s) marked publicly exposed")
    if seg_viol:
        issues.append(f"{seg_viol} segmentation matrix violation(s)")
    if failed_ret:
        issues.append(f"{failed_ret} failed firewall config retrieval(s)")
    if tunnels_down:
        issues.append(f"{tunnels_down} IPsec tunnel(s) down")
    if evidence == 0:
        issues.append("No firewall, segmentation, cloud posture or VPN records yet")
    metric = (f"{len(fw_assets)} firewall assets, {len(analyses)} policy analyses, {len(cloud)} cloud posture checks, "
              f"{len(seg)} segmentation audits")
    return _pillar("network_zero_trust_edge", "Network, Firewall & Zero-Trust Edge Defense", score, evidence, metric, issues,
                   blockers, ["NIST SP 800-53 SC-7", "NIST SP 800-207", "PCI-DSS 4.0", "CIS v8"])


def pillar_resilience(today):
    targets = _rows("SELECT id, status FROM dr_service_targets")
    exercises = _rows("SELECT id, sla_status, outcome FROM dr_exercises")
    plans = _rows("SELECT id, review_days, last_reviewed FROM cmp_dr_plans")
    tests = _rows("SELECT id, result FROM cmp_dr_tests")
    backups = _rows("SELECT id, status FROM backup_runs")
    restores = _rows("SELECT id, status, integrity_ok FROM backup_restore_tests")
    tickets = _rows("SELECT id, status, due, closed, resolved_ts FROM tickets")
    dfars = _rows("SELECT id, status, report_due_ts, reported_ts FROM dfars_incidents")
    ir = _rows("SELECT id, status FROM ir_exercises")

    ex_fail = sum(1 for e in exercises if _s(e.get("sla_status")) in ("breach", "breached", "fail", "failed", "missed")
                  or _s(e.get("outcome")) in ("fail", "failed", "failure"))
    test_fail = sum(1 for t in tests if _s(t.get("result")) in ("fail", "failed", "failure"))
    stale_plans = 0
    for p in plans:
        d = _date(p.get("last_reviewed"))
        rd = int(_f(p.get("review_days")) or 365)
        if d is None or (today - d).days > rd:
            stale_plans += 1
    backup_fail = sum(1 for b in backups if _s(b.get("status")) in ("failed", "error", "fail"))
    restore_fail = sum(1 for r in restores if _s(r.get("status")) in ("failed", "error", "fail")
                       or (r.get("integrity_ok") is not None and not int(_f(r.get("integrity_ok")))))
    sla_breach = 0
    for t in tickets:
        d = _date(t.get("due"))
        if d is None:
            continue
        closed = _date(t.get("closed")) or _date(t.get("resolved_ts"))
        if closed is not None:
            if closed > d:
                sla_breach += 1
        elif _s(t.get("status")) not in _DONE and d < today:
            sla_breach += 1
    dfars_late = 0
    for d in dfars:
        due = _date(d.get("report_due_ts"))
        if not str(d.get("reported_ts") or "").strip() and due is not None and due < today and _s(d.get("status")) not in _DONE:
            dfars_late += 1
    evidence = (len(targets) + len(exercises) + len(plans) + len(tests) + len(backups) + len(restores) + len(tickets)
                + len(dfars) + len(ir))
    score = (100 - 12 * ex_fail - 10 * test_fail - 4 * stale_plans - 4 * backup_fail - 10 * restore_fail
             - 3 * sla_breach - 20 * dfars_late)
    if evidence == 0:
        score = 70
    issues, blockers = [], []
    if dfars_late:
        blockers.append(f"{dfars_late} DFARS 252.204-7012 cyber incident report(s) past the 72-hour deadline")
    if ex_fail:
        issues.append(f"{ex_fail} DR exercise(s) missed RTO/RPO targets or failed")
    if test_fail:
        issues.append(f"{test_fail} DR plan test(s) failed")
    if stale_plans:
        issues.append(f"{stale_plans} DR plan(s) overdue for review")
    if backup_fail:
        issues.append(f"{backup_fail} failed backup run(s)")
    if restore_fail:
        issues.append(f"{restore_fail} failed or integrity-broken backup restore test(s)")
    if sla_breach:
        issues.append(f"{sla_breach} ticket(s) past SLA due date")
    if evidence == 0:
        issues.append("No DR, backup or incident records yet")
    metric = (f"{len(targets) + len(plans)} DR targets/plans, {len(exercises) + len(tests)} DR exercises/tests, "
              f"{len(backups)} backup runs, {sla_breach} SLA breaches")
    return _pillar("resilience_dr_incident_sla", "Resilience, Backup RTO/RPO & Incident SLA", score, evidence, metric, issues,
                   blockers, ["NIST SP 800-53 CP-2/CP-4/CP-10", "ISO 22301", "SOC 2 A1.3", "DFARS 252.204-7012"])


def pillar_governance(other_pillars):
    roi = _rows("SELECT id FROM exec_roi_scenarios")
    packs = _rows("SELECT id FROM exec_board_packs")
    qbr = _rows("SELECT id FROM cmp_qbr_snapshots")
    evidence = len(roi) + len(packs) + len(qbr)
    weak = [p for p in other_pillars if p["status"] != "certified_ready"]
    crit = [p for p in other_pillars if p["status"] == "critical_blocker"]
    avg = sum(p["score"] for p in other_pillars) / len(other_pillars) if other_pillars else 70.0
    score = avg - 3 * len(weak) + (5 if evidence else 0)
    if not crit and evidence == 0:
        # Missing board artifacts alone is a remediation item, not a critical go-live blocker.
        score = max(score, 60)
    issues, blockers = [], []
    if crit:
        blockers.append(f"{len(crit)} readiness pillar(s) carry critical blockers for the board")
    if weak:
        issues.append(f"{len(weak)} of {len(other_pillars)} readiness pillars are not yet certified ready")
    if evidence == 0:
        issues.append("No saved ROI scenarios, board packs or QBR snapshots yet")
    metric = f"{len(roi)} ROI scenarios, {len(packs)} board packs, {len(qbr)} QBR snapshots, {len(weak)} pillars needing remediation"
    return _pillar("enterprise_tco_board_governance", "Enterprise TCO Consolidation & Board Governance", score, evidence, metric,
                   issues, blockers, ["FinOps / TBM", "Board governance", "SOC 2"])


def build_enterprise_certification_pack(org_label=None):
    now = dt.datetime.now(dt.timezone.utc)
    today = now.date()
    label = " ".join(str(org_label or "").split())[:120] or DEFAULT_ORG_LABEL
    pillars = [
        pillar_financial(today),
        pillar_property(today),
        pillar_small_business(today),
        pillar_capture(today),
        pillar_cyber(today),
        pillar_network(today),
        pillar_resilience(today),
    ]
    pillars.append(pillar_governance(pillars))
    wsum = sum(p["weight"] for p in pillars) or 1.0
    score = _clamp(sum(p["score"] * p["weight"] for p in pillars) / wsum)
    blockers = []
    for p in pillars:
        for b in p["blockers"]:
            blockers.append({"pillar": p["name"], "detail": b})
        if p["status"] == "critical_blocker" and not p["blockers"]:
            blockers.append({"pillar": p["name"], "detail": f"Pillar score {p['score']} is below 60"})
    actions = []
    for p in sorted(pillars, key=lambda x: x["score"]):
        if p["status"] == "certified_ready":
            continue
        detail = (p["blockers"] + p["issues"] + ["Collect evidence for this pillar"])[0]
        actions.append({"pillar": p["name"], "priority": "P1" if p["status"] == "critical_blocker" else "P2", "action": detail})
    if not actions:
        actions.append({"pillar": "All pillars", "priority": "P3",
                        "action": "Maintain continuous monitoring and refresh evidence before the next board review"})
    counts = {s: sum(1 for p in pillars if p["status"] == s) for s in ("certified_ready", "remediation_required", "critical_blocker")}
    return {
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "release_milestone": RELEASE_MILESTONE,
        "org_label": label,
        "certification_score": score,
        "grade": _grade(score),
        "certification_tier": _tier(score),
        "summary": {
            "pillars_total": len(pillars),
            "certified_ready": counts["certified_ready"],
            "remediation_required": counts["remediation_required"],
            "critical_blocker": counts["critical_blocker"],
            "evidence_total": sum(p["evidence_count"] for p in pillars),
            "blockers_total": len(blockers),
        },
        "pillars": pillars,
        "attestation_manifest": ATTESTATION_MANIFEST,
        "frameworks": FRAMEWORKS,
        "blockers": blockers,
        "executive_next_actions": actions,
    }


def _md(v):
    return str(v).replace("|", "/").replace("\n", " ")


def render_certification_pack_markdown(rep):
    s = rep["summary"]
    lines = [
        f"# MMIT {rep['release_milestone']} Enterprise & GovCon Certification Pack",
        "",
        f"**Organization:** {_md(rep['org_label'])}  ",
        f"**Generated:** {rep['generated_at']}  ",
        f"**Certification Score:** {rep['certification_score']}/100 (Grade {rep['grade']})  ",
        f"**Certification Tier:** {rep['certification_tier']}",
        "",
        f"Pillars: {s['pillars_total']} | Certified ready: {s['certified_ready']} | Remediation required: {s['remediation_required']} | "
        f"Critical blockers: {s['critical_blocker']} | Evidence records: {s['evidence_total']}",
        "",
        "## Readiness Pillar Scorecard",
        "",
        "| # | Pillar | Score | Status | Evidence | Key Metric |",
        "|---|---|---|---|---|---|",
    ]
    for i, p in enumerate(rep["pillars"], 1):
        lines.append(f"| {i} | {_md(p['name'])} | {p['score']} | {p['status']} | {p['evidence_count']} | {_md(p['key_metric'])} |")
    lines += ["", "## Attestation Manifest", "", "| Evidence Endpoint | Domain | Frameworks |", "|---|---|---|"]
    for a in rep["attestation_manifest"]:
        lines.append(f"| {BT}{a['endpoint']}{BT} | {_md(a['domain'])} | {_md(', '.join(a['frameworks']))} |")
    lines += ["", "**Regulatory frameworks:** " + ", ".join(rep["frameworks"]), "", "## Blockers", ""]
    if rep["blockers"]:
        for b in rep["blockers"]:
            lines.append(f"- **{_md(b['pillar'])}:** {_md(b['detail'])}")
    else:
        lines.append("- No critical blockers detected.")
    lines += ["", "## Executive Next Actions", ""]
    for a in rep["executive_next_actions"]:
        lines.append(f"- **[{a['priority']}] {_md(a['pillar'])}:** {_md(a['action'])}")
    lines += [
        "",
        "## Executive Sign-Off",
        "",
        "| Role | Name | Signature | Date |",
        "|---|---|---|---|",
        "| Chief Executive Officer | | | |",
        "| Chief Financial Officer | | | |",
        "| Chief Information Security Officer | | | |",
        "| Contracts / Compliance Officer | | | |",
        "",
        f"_Generated by MMIT {rep['release_milestone']} from live instance data. Scores are readiness indicators, not a third-party certification._",
    ]
    return "\n".join(lines) + "\n"


@router.get("/api/v1/exec/enterprise-certification-pack")
def api_exec_enterprise_certification_pack(request: Request):
    apiq.authenticate(request, "compliance:read")
    p = request.query_params
    fmt = str(p.get("format") or "json").strip().lower()
    rep = build_enterprise_certification_pack(org_label=p.get("org_label"))
    if fmt in ("md", "markdown"):
        return Response(
            render_certification_pack_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-1.0.0-beta.1-enterprise-certification-pack.md"'},
        )
    return JSONResponse(rep)
