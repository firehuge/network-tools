"""v3280: Live zero-key Debian Sources suite-currency server auditor tests."""
from __future__ import annotations

import json
import httpx
import pytest

from app.p4 import patching


def test_debian_sources_rejects_invalid_package():
    with pytest.raises(ValueError):
        patching.fetch_debian_sources_package_suites("../etc/passwd")
    with pytest.raises(ValueError):
        patching.fetch_debian_sources_package_suites("bad pkg!")


def test_fetch_debian_sources_parses_suites(monkeypatch):
    class _Resp:
        content = json.dumps({
            "package": "openssl",
            "versions": [
                {"version": "3.5.9-1~deb13u1", "suites": ["trixie", "sid"]},
                {"version": "3.0.20-1~deb12u2", "suites": ["bookworm"]},
            ],
        }).encode("utf-8")

        def raise_for_status(self):
            return None

    monkeypatch.setattr(httpx, "get", lambda *a, **kw: _Resp())
    meta = patching.fetch_debian_sources_package_suites("openssl")
    assert meta["schema"] == "mmit.server.debian_sources_package.v1"
    assert meta["package"] == "openssl"
    assert meta["suite_latest"]["trixie"] == "3.5.9-1~deb13u1"
    assert meta["suite_latest"]["bookworm"] == "3.0.20-1~deb12u2"


def test_audit_debian_server_packages_suite_currency():
    snaps = {
        "openssl": {
            "suite_latest": {
                "trixie": "3.5.9-1~deb13u1",
                "bookworm": "3.0.20-1~deb12u2",
            }
        },
    }
    installed = [
        {"host": "192.0.2.80", "package": "openssl", "suite": "bookworm", "installed_version": "3.0.20-1~deb12u2"},
        {"host": "192.0.2.81", "package": "openssl", "suite": "bookworm", "installed_version": "3.0.14-1~deb12u1"},
        {"host": "192.0.2.82", "package": "openssl", "suite": "trixie", "installed_version": "1.1.1w-0+deb11u1"},
        {"host": "192.0.2.83", "package": "openssl", "suite": "buster", "installed_version": "1.1.1n-0+deb10u3"},
    ]
    res = patching.audit_debian_server_packages_suite_currency(installed, snaps)
    assert res["schema"] == "mmit.server.debian_sources_currency.v1"
    assert res["packages_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert "debian_suite_security_or_point_lag" in types
    assert "major_debian_suite_package_drift" in types
    assert "debian_suite_package_missing_or_eol" in types
    assert res["score"] < 100
