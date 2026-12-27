"""Regression tests for v2670 Bandit G2 static-SQL cleanup in app/p4/itsm.py and app/p4/kb.py."""
from __future__ import annotations

import sqlite3
from app.p4 import itsm, kb


def test_v2670_kb_kind_allowlists_match_kinds():
    assert set(kb._KIND_EXISTS_SQL) == set(kb.KINDS)
    assert set(kb._KIND_LABEL_SQL) == set(kb.KINDS)


def test_v2670_itsm_triggers_valid_sqlite_ddl():
    con = sqlite3.connect(":memory:")
    con.executescript("""
        CREATE TABLE tickets(id INTEGER PRIMARY KEY, ticket_key TEXT, ticket_type TEXT, catalog_id INTEGER,
            sla_policy TEXT, created TEXT, status TEXT, priority TEXT, assignee TEXT, group_name TEXT,
            impact TEXT, urgency TEXT, incident_commander TEXT, major INTEGER, requester TEXT, updated_by TEXT,
            response_due TEXT, due TEXT, responded_ts TEXT, resolved_ts TEXT, sla_pause_start TEXT, sla_paused_secs INTEGER);
        CREATE TABLE ticket_notes(id INTEGER PRIMARY KEY, ticket_id INTEGER, author TEXT, kind TEXT, visibility TEXT);
        CREATE TABLE changes(id INTEGER PRIMARY KEY, change_key TEXT, requester TEXT, status TEXT,
            change_type TEXT, risk TEXT, start TEXT, end TEXT, maint_window_id INTEGER);
        CREATE TABLE itsm_seq(prefix TEXT PRIMARY KEY, n INTEGER);
        CREATE TABLE itsm_events(id INTEGER PRIMARY KEY, kind TEXT, ref_id INTEGER, ts TEXT, actor TEXT, field TEXT, old TEXT, new TEXT);
        CREATE TABLE sla_policies(name TEXT, priority TEXT, response_min INTEGER, resolve_min INTEGER);
        CREATE TABLE war_room_events(id INTEGER PRIMARY KEY);
    """)
    for stmt in itsm.TRIGGERS:
        con.execute(stmt)
    trigs = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
    assert {"itsm_ticket_ins", "itsm_ticket_prio", "itsm_ticket_log", "itsm_change_ins", "itsm_change_log"}.issubset(trigs)
    con.close()
