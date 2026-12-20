"""B-37: Itential Automation Platform integration tests (simulated, off by default)."""
from __future__ import annotations
import json, os, pathlib, secrets, sys, tempfile, time
import pytest
from fastapi.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DATA", str(tmp_path))
    monkeypatch.setenv("MMIT_ALLOW_TEST_HTTP_WEBHOOKS", "1")
    import app.db as db
    monkeypatch.setattr(db, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "itops.db"))
    import app.main as main_mod
    from app.p4 import itential, tenancy as ten
    db.init(); db.init2(); db.init3(); db.init4()
    from app.p4 import init13
    init13()
    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name, ts) VALUES(1, 'OrgA', ?)", (db.now(),))
        c.execute("INSERT OR IGNORE INTO orgs(id, name, ts) VALUES(2, 'OrgB', ?)", (db.now(),))
        c.execute(
            "INSERT INTO changes(title, status, risk, requester, org_id) VALUES(?,?,?,?,?)",
            ("Deploy firewall rule", "Approved", "Medium", "alice", 1),
        )
        chg_approved = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute(
            "INSERT INTO changes(title, status, risk, requester, org_id) VALUES(?,?,?,?,?)",
            ("Draft change", "Draft", "Low", "alice", 1),
        )
        chg_draft = c.execute("SELECT last_insert_rowid()").fetchone()[0]
    # Mint Bearer tokens for Org 1 and Org 2
    tok1 = "mmit_test_" + secrets.token_hex(16)
    tok2 = "mmit_test_" + secrets.token_hex(16)
    import hashlib
    with db.conn() as c:
        for tok, cid, oid in [
            (tok1, "cli-org1", 1),
            (tok2, "cli-org2", 2),
        ]:
            th = hashlib.sha256(tok.encode()).hexdigest()
            c.execute(
                "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts, disabled) VALUES(?,?,?,?,?,?,?,0)",
                (oid, cid, cid, "x", "changes:read changes:write events:write", "test", db.now()),
            )
            c.execute(
                "INSERT INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
                (th, cid, oid, "changes:read changes:write events:write", time.time() + 3600),
            )
    return {
        "client": TestClient(main_mod.app),
        "itential": itential,
        "ten": ten,
        "db": db,
        "chg_approved": chg_approved,
        "chg_draft": chg_draft,
        "tok1": tok1,
        "tok2": tok2,
    }


def test_off_by_default_makes_no_outbound_call(env):
    it = env["itential"]
    cfg = it.get_config(1)
    assert cfg["enabled"] is False
    called = []
    run = it.trigger_on_change_approved(
        env["chg_approved"],
        actor="tester",
        http_post=lambda *a, **kw: called.append(a),
    )
    assert run["status"] == "skipped_disabled"
    assert called == []


def test_ssrf_url_rejected_on_save(env):
    it = env["itential"]
    with pytest.raises(ValueError):
        it.save_config(1, enabled=True, base_url="http://169.254.169.254", actor="admin")


def test_outbound_signed_triggers_on_approved_change_and_failed_compliance(env, monkeypatch):
    it = env["itential"]
    ten = env["ten"]
    # Stub DNS resolution to a public documentation IP (198.51.100.10) for SSRF guard
    monkeypatch.setattr(ten, "_resolve_webhook_target", lambda url: (url, "198.51.100.10"))

    cfg, gen = it.save_config(
        1,
        enabled=True,
        base_url="https://itential.example.com",
        actor="admin",
    )
    assert cfg["enabled"] is True
    assert cfg["has_outbound_secret"] is True
    assert cfg["has_inbound_secret"] is True
    assert "outbound_secret" in gen and "inbound_secret" in gen

    sent = []

    class FakeResp:
        status_code = 202
        def json(self):
            return {"job_id": "iap-job-9001"}

    def fake_post(url, *, content, headers, timeout):
        sent.append((url, content, headers))
        return FakeResp()

    r1 = it.trigger_on_change_approved(env["chg_approved"], actor="alice", http_post=fake_post)
    assert r1["status"] == "dispatched"
    assert r1["http_code"] == 202
    assert r1["job_id"] == "iap-job-9001"
    assert sent[0][0] == "https://itential.example.com/operations-manager/triggers/endpoint/mmit-change"
    assert sent[0][2]["X-MMIT-Event"] == "change.approved"
    assert sent[0][2]["X-MMIT-Signature"].startswith("t=")

    r2 = it.trigger_on_compliance_failed(
        1, "STIG-V-12345", "SSH root login enabled", "set system services ssh root-login allow",
        severity="high", actor="scanner", http_post=fake_post,
    )
    assert r2["status"] == "dispatched"
    assert sent[1][0] == "https://itential.example.com/operations-manager/triggers/endpoint/mmit-compliance"
    assert sent[1][2]["X-MMIT-Event"] == "compliance.failed"


def test_inbound_hmac_callback_attaches_evidence_and_rejects_bad_or_replayed_sigs(env, monkeypatch):
    it = env["itential"]
    ten = env["ten"]
    cli = env["client"]
    monkeypatch.setattr(ten, "_resolve_webhook_target", lambda url: (url, "198.51.100.10"))

    _, gen = it.save_config(1, enabled=True, base_url="https://itential.example.com", actor="admin")
    in_sec = gen["inbound_secret"]

    payload = {
        "job_id": "iap-job-777",
        "status": "pass",
        "summary": "Verified firewall rule deployment",
        "details": "Applied policy cleanly; pre-shared-key secret123 masked",
        "change_id": env["chg_approved"],
        "workflow_name": "deploy-fw-rule",
    }
    raw = json.dumps(payload).encode("utf-8")
    good_sig = ten.sign_body(in_sec, raw)

    # 1. Missing signature -> 401
    r_miss = cli.post(
        "/api/v1/integrations/itential/callback",
        content=raw,
        headers={
            "Authorization": f"Bearer {env['tok1']}",
            "Content-Type": "application/json",
            "Idempotency-Key": "itential-cb-miss-001",
        },
    )
    assert r_miss.status_code == 401

    # 2. Bad signature -> 401
    r_bad = cli.post(
        "/api/v1/integrations/itential/callback",
        content=raw,
        headers={
            "Authorization": f"Bearer {env['tok1']}",
            "Content-Type": "application/json",
            "Idempotency-Key": "itential-cb-bad-001",
            "X-MMIT-Signature": f"t={int(time.time())},v1={'0'*64}",
        },
    )
    assert r_bad.status_code == 401

    # 3. Expired signature -> 401
    old_sig = ten.sign_body(in_sec, raw, t=int(time.time()) - 900)
    r_exp = cli.post(
        "/api/v1/integrations/itential/callback",
        content=raw,
        headers={
            "Authorization": f"Bearer {env['tok1']}",
            "Content-Type": "application/json",
            "Idempotency-Key": "itential-cb-exp-001",
            "X-MMIT-Signature": old_sig,
        },
    )
    assert r_exp.status_code == 401

    # 4. Valid HMAC signature -> 201 and attaches evidence to change_notes!
    r_ok = cli.post(
        "/api/v1/integrations/itential/callback",
        content=raw,
        headers={
            "Authorization": f"Bearer {env['tok1']}",
            "Content-Type": "application/json",
            "Idempotency-Key": "itential-cb-ok-0001",
            "X-MMIT-Signature": good_sig,
        },
    )
    assert r_ok.status_code == 201, r_ok.text
    body = r_ok.json()
    assert body["direction"] == "inbound"
    assert body["status"] == "pass"
    assert body["evidence_note_id"] is not None

    note = env["db"].q("SELECT * FROM change_notes WHERE id=?", (body["evidence_note_id"],), one=True)
    assert note is not None
    assert note["kind"] == "evidence"
    assert "iap-job-777" in note["note"]

    # 5. Replayed signature with a different Idempotency-Key -> 409
    r_rep = cli.post(
        "/api/v1/integrations/itential/callback",
        content=raw,
        headers={
            "Authorization": f"Bearer {env['tok1']}",
            "Content-Type": "application/json",
            "Idempotency-Key": "cb-replay-2",
            "X-MMIT-Signature": good_sig,
        },
    )
    assert r_rep.status_code == 409

    # 6. Cross-tenant isolation: Org 2 cannot read Org 1 config or runs
    r_cfg2 = cli.get(
        "/api/v1/integrations/itential/config?org_id=1",
        headers={"Authorization": f"Bearer {env['tok2']}"},
    )
    assert r_cfg2.status_code == 404
    r_runs2 = cli.get(
        "/api/v1/integrations/itential/runs",
        headers={"Authorization": f"Bearer {env['tok2']}"},
    )
    assert r_runs2.status_code == 200
    assert r_runs2.json()["items"] == []


def test_api_trigger_rejects_unapproved_change(env):
    cli = env["client"]
    r = cli.post(
        "/api/v1/integrations/itential/trigger",
        json={"trigger_type": "change.approved", "change_id": env["chg_draft"]},
        headers={
            "Authorization": f"Bearer {env['tok1']}",
            "Idempotency-Key": "itential-trig-draft-001",
        },
    )
    assert r.status_code == 409


def test_template_has_no_inline_styles_or_unnonced_scripts():
    html = (ROOT / "app/templates/itential.html").read_text(encoding="utf-8")
    assert 'style="' not in html
    assert "<script" not in html
