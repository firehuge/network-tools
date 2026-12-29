
"""Detect module-level definitions that silently replace an earlier definition."""
import ast
from collections import defaultdict
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

# Existing redefinitions that are intentional transformations or reviewed and retained.
ALLOWED = {
    ("app/p4/kcontracts.py", "CIRCIA_INCIDENT_SLA_HOURS"): (3, "72.0 and 72 are numerically equal"),
    **{
        ("app/p4/grc.py", name): (2, "Reviewed server audit redefinition; detection is equivalent or retained")
        for name in (
            "audit_server_ops_agent_revoked_or_rotate_pending",
            "api_server_ops_agent_revoked_or_rotate_pending_audit",
            "audit_server_ops_ticket_major_no_commander_or_sla",
            "api_server_ops_ticket_major_no_commander_or_sla_audit",
            "audit_server_ops_evidence_vault_unverified_or_no_sha256",
            "api_server_ops_evidence_vault_unverified_or_no_sha256_audit",
            "audit_server_ops_evidence_vault_ocr_failed",
            "api_server_ops_evidence_vault_ocr_failed_audit",
            "audit_server_ops_ipam_dns_audit_mismatch",
            "api_server_ops_ipam_dns_audit_mismatch_audit",
            "audit_server_ops_catalog_sensitive_no_change_gate",
            "api_server_ops_catalog_sensitive_no_change_gate_audit",
        )
    },
}


def _targets(node):
    if isinstance(node, ast.Name):
        yield node.id
    elif isinstance(node, (ast.Tuple, ast.List)):
        for item in node.elts:
            yield from _targets(item)
    elif isinstance(node, ast.Starred):
        yield from _targets(node.value)


def _is_overload(node):
    for dec in getattr(node, "decorator_list", []):
        name = dec.id if isinstance(dec, ast.Name) else dec.attr if isinstance(dec, ast.Attribute) else ""
        if name == "overload":
            return True
    return False


def find_duplicates(source, rel):
    """Only unconditional module-level statements count; conditional fallbacks are ignored."""
    tree = ast.parse(source, filename=rel)
    seen = defaultdict(list)
    for node in tree.body:
        names = []
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if not _is_overload(node):
                names = [node.name]
        elif isinstance(node, ast.Assign):
            names = [name for target in node.targets for name in _targets(target)]
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            names = list(_targets(node.target))
        for name in names:
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and seen[name]:
                loaded = {n.id for n in ast.walk(node.value) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
                local_targets = {
                    n.id
                    for n in ast.walk(node.value)
                    if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
                }
                if name in loaded and name not in local_targets:
                    # The new value is derived from, and preserves, the previous value.
                    continue
            seen[name].append(node)

    duplicates = {}
    for name, nodes in seen.items():
        if len(nodes) < 2:
            continue
        first = ast.dump(nodes[0], include_attributes=False)
        if all(ast.dump(n, include_attributes=False) == first for n in nodes[1:]):
            # Exact copies do not change which implementation runs.
            continue
        duplicates[name] = [n.lineno for n in nodes]
    return duplicates


def scan_app():
    found = {}
    for path in sorted((ROOT / "app").rglob("*.py")):
        rel = path.relative_to(ROOT).as_posix()
        for name, lines in find_duplicates(path.read_bytes(), rel).items():
            found[(rel, name)] = lines
    return found


def test_app_has_no_new_silent_redefinitions():
    found = scan_app()
    problems = []
    for key, lines in sorted(found.items()):
        allowed = ALLOWED.get(key)
        if allowed is None or len(lines) > allowed[0]:
            problems.append(f"{key[0]}: {key[1]} redefined at lines {', '.join(map(str, lines))}")
    assert not problems, "Silent module-level redefinitions:\n" + "\n".join(problems)
    stale = sorted(set(ALLOWED) - set(found))
    assert not stale, f"Remove allow-list entries that no longer apply: {stale}"


@pytest.mark.parametrize("source,expected", [
    ("def f(): return 1\ndef f(): return 2\n", {"f": [1, 2]}),
    ("async def f(): pass\ndef f(): pass\n", {"f": [1, 2]}),
    ("class C: pass\nclass C:\n x = 1\n", {"C": [1, 2]}),
    ("X = 1\nX = 2\n", {"X": [1, 2]}),
    ("X: int = 1\nX = 2\n", {"X": [1, 2]}),
    ("X = 1\nif True:\n X = 2\nelse:\n X = 3\n", {}),
    ("try:\n X = 1\nexcept ImportError:\n X = 2\n", {}),
    ("from typing import overload\n@overload\ndef f(x: int): ...\n@overload\ndef f(x: str): ...\ndef f(x): return x\n", {}),
    ("X = [1]\nX += [2]\nX = X + [3]\n", {}),
    ("def f():\n X = 1\n X = 2\n X = 3\n", {}),
])
def test_duplicate_detector(source, expected):
    assert find_duplicates(source, "example.py") == expected
