"""Regression tests for v2660 Bandit G2 static-SQL cleanup in licenses.py and oncall.py."""
from __future__ import annotations

import pytest
from fastapi import HTTPException
from app.p4 import oncall


def test_v2660_oncall_row_allowlist_rejects_unknown_table():
    with pytest.raises(HTTPException) as exc:
        oncall._row("users", 1)
    assert exc.value.status_code == 404


def test_v2660_oncall_row_sql_static_allowlist():
    assert set(oncall._ROW_SQL) == {"oncall_schedules", "oncall_overrides", "esc_policies", "pages"}
