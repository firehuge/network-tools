import sqlite3

import pytest

from app import audit


def test_chain_and_append_only(svc):
    for i in range(5):
        audit.record(svc.db, "t", "x", str(i), {"i": i})
    assert audit.verify(svc.db) == {"ok": True, "rows": 5, "head": svc.db.q("SELECT hash FROM audit ORDER BY id DESC LIMIT 1", one=True)["hash"]}
    with pytest.raises(sqlite3.IntegrityError):
        svc.db.ex("UPDATE audit SET actor='evil' WHERE id=2")
    with pytest.raises(sqlite3.IntegrityError):
        svc.db.ex("DELETE FROM audit WHERE id=2")
    svc.db.ex("DROP TRIGGER audit_no_update")
    svc.db.ex("UPDATE audit SET detail='{\"i\": 9}' WHERE id=3")
    v = audit.verify(svc.db)
    assert v["ok"] is False and v["broken_at"] == 3
