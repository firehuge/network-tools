"""HA /ha/snapshot is Bearer-token authenticated (not browser session)."""
import hashlib, secrets
from unittest import mock

def ok(m): print("PASS", m)

# Unit: _tok_ok compare_digest gate
from app.p4 import selfbackup as sb

tok = secrets.token_urlsafe(32)
h = hashlib.sha256(tok.encode()).hexdigest()

with mock.patch.object(sb, "setting", side_effect=lambda k, d="": h if k == "ha_token_hash" else d):
    assert sb._tok_ok("") is False
    assert sb._tok_ok("Bearer ") is False
    assert sb._tok_ok("Bearer wrong") is False
    assert sb._tok_ok("Bearer " + tok) is True
    ok("_tok_ok accepts only matching Bearer token")

with mock.patch.object(sb, "setting", return_value=""):
    assert sb._tok_ok("Bearer " + tok) is False
    ok("_tok_ok fails closed when ha_token_hash unset")

print("HA_SNAPSHOT_AUTH UNIT PASS")
