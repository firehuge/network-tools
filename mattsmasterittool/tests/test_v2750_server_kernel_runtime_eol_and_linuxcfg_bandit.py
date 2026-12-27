"""v2750: Enterprise server runtime/DB/middleware EOL slugs, kernel.org LTS tracker, and linuxcfg Bandit G2 gate."""
import json
import subprocess
from pathlib import Path

from app.compliance.linuxcfg import ctl_audit, ctl_sys2
from app.p4 import lifecycle

ROOT = Path(__file__).resolve().parent.parent
TARGETS = [
    "app/p4/lifecycle.py",
    "app/compliance/linuxcfg/ctl_sys2.py",
    "app/compliance/linuxcfg/ctl_audit.py",
]


def test_v2750_runtime_db_middleware_eol_slugs_and_cycles():
    cases = [
        ("CNCF", "Kubernetes 1.31.2", "kubernetes", "1.31"),
        ("Docker", "Docker Engine 27.3.1", "docker-engine", "27.3"),
        ("PostgreSQL", "PostgreSQL 16.4", "postgresql", "16"),
        ("Oracle", "MySQL 8.4.3", "mysql", "8.4"),
        ("MariaDB", "MariaDB 11.4.3", "mariadb", "11.4"),
        ("Redis", "Redis 7.4.1", "redis", "7.4"),
        ("NGINX", "NGINX 1.26.2", "nginx", "1.26"),
        ("Apache", "Apache HTTP 2.4.62", "apache", "2.4"),
        ("OpenSSL", "OpenSSL 3.0.15", "openssl", "3.0"),
        ("Node", "Node.js 22.11.0", "nodejs", "22"),
        ("PSF", "Python 3.12.7", "python", "3.12"),
        ("Eclipse", "OpenJDK 21.0.5", "openjdk", "21"),
    ]
    for vendor, ver, want_slug, want_cycle in cases:
        slug = lifecycle._guess_eol_product(vendor, ver)
        assert slug == want_slug, f"{vendor}/{ver} -> {slug}"
        cycle = lifecycle._parse_os_cycle(ver, product=slug)
        assert cycle == want_cycle, f"{slug}/{ver} -> {cycle}"


def test_v2750_kernel_org_lts_audit_offline_fixture():
    fixture = {
        "latest_stable": {"version": "6.18.2"},
        "releases": [
            {"version": "6.18.2", "moniker": "stable", "iseol": False, "released": {"isodate": "2026-12-10"}},
            {"version": "6.12.8", "moniker": "longterm", "iseol": False, "released": {"isodate": "2026-12-01"}},
            {"version": "6.6.64", "moniker": "longterm", "iseol": False, "released": {"isodate": "2026-11-28"}},
            {"version": "5.4.270", "moniker": "longterm", "iseol": True, "released": {"isodate": "2025-12-01"}},
        ],
    }
    res = lifecycle.audit_kernel_lts_compliance(
        kernels=[
            {"asset_id": 1, "name": "srv-ok.example.test", "kernel": "Linux 6.12.8-generic"},
            {"asset_id": 2, "name": "srv-eol.example.test", "kernel": "Linux 5.4.270-lts"},
            {"asset_id": 3, "name": "srv-nonlts.example.test", "kernel": "Linux 6.9.4-custom"},
        ],
        http_get=lambda url: json.dumps(fixture),
    )
    assert res["schema"] == "mmit.server.kernel_lts_lifecycle.v1"
    assert res["evaluated_hosts"] == 3
    assert res["findings_count"] == 2
    sevs = {f["name"]: f["severity"] for f in res["findings"]}
    assert sevs == {"srv-eol.example.test": "high", "srv-nonlts.example.test": "medium"}
    assert res["score"] == 77 and res["grade"] == "C"


def test_v2750_linuxcfg_ctl_audit_and_bandit_zero():
    assert ctl_audit.find_syscall([], "chmod", "b64", 1000, True, predicate=lambda r: True) is None
    assert hasattr(ctl_sys2, "mount_rule")
    bandit_bin = Path("/workspace/b84-work/scanvenv/bin/bandit")
    if bandit_bin.exists():
        proc = subprocess.run(
            [str(bandit_bin), "-q", "-ll", "-f", "json", *TARGETS],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        data = json.loads(proc.stdout or "{}")
        assert len(data.get("results") or []) == 0, f"Bandit findings: {data.get('results')}"
    for rel in TARGETS:
        src = (ROOT / rel).read_text()
        assert "# nosec" not in src and "#nosec" not in src, f"nosec in {rel}"
