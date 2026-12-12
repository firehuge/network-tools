"""Firewall compliance helpers (Palo Alto PAN-OS, Fortinet FortiGate).

MMIT rule ids (PAN-*/FGT-*) are internal config-check identifiers mapped to
*imported* STIG/CIS control titles via regex — they are NOT official DISA V-IDs
or CIS recommendation numbers. No CIS PDFs are shipped.

Manual evidence plans may run allowlisted READ-ONLY collectors; they never
auto-mark Compliant.
"""
from .redact import redact_config
from .catalog import inventory, evaluate_fixture, plan_for_control, dry_run_plan, MANUAL_PLANS
from .evaluate import evaluate_vendor_config, Result
from .collect import collect_op, collect_plan, collect_all_evidence, allowed_ops, CollectResult
from .normalize import classify_payload, assemble_forti_cmdb
from .mappings import SOURCE_BINDINGS, binding_inventory, resolve_targets, GAPS

__all__ = [
    "redact_config", "inventory", "evaluate_fixture", "plan_for_control",
    "dry_run_plan", "MANUAL_PLANS", "evaluate_vendor_config", "Result",
    "collect_op", "collect_plan", "collect_all_evidence", "allowed_ops", "CollectResult",
    "SOURCE_BINDINGS", "binding_inventory", "resolve_targets", "GAPS", "classify_payload", "assemble_forti_cmdb",
]
