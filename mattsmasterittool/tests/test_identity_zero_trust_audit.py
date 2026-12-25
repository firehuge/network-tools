import os
import tempfile
import time


def test_identity_zero_trust_audit(monkeypatch):
    with tempfile.TemporaryDirectory(prefix="mmit-ztid-") as td:
        db_file = os.path.join(td, "itops.db")
        import app.db as db_mod
        import app.main  # noqa: F401
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setattr(db_mod, "DB_PATH", db_file)
        db_mod.init()
        from app.p4 import init13, grc
        init13()

        db_mod.ex("INSERT INTO users(username, pw_hash, name, email, groups, source) VALUES('admin1', 'x', 'Admin One', 'a1@example.org', 'Admin', 'local')")
        db_mod.ex("INSERT INTO users(username, pw_hash, name, email, groups, source) VALUES('admin2', 'x', 'Admin Two', 'a2@example.org', 'ISSO', 'local')")
        db_mod.ex("INSERT INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES('tok1', 'cli1', 1, 'compliance:write', ?)", (time.time() + 200 * 86400,))

        rep = grc.audit_identity_zero_trust(max_token_days=90)
        s = rep["summary"]
        assert s["privileged_users"] >= 2
        assert s["local_privileged_users"] >= 2
        assert s["long_lived_tokens"] == 1
        codes = {f["code"] for f in rep["findings"]}
        assert "LOCAL_PRIVILEGED_ACCOUNTS" in codes
        assert "LONG_LIVED_API_TOKENS" in codes

        md = grc._identity_zero_trust_markdown(rep)
        assert "Zero Trust Identity" in md
        assert "LONG_LIVED_API_TOKENS" in md
