"""Regression tests for v2650 Bandit G2 High/Medium hardening (sshcli pre-auth pin + pan_keygen verify)."""
from __future__ import annotations

import base64
import hashlib
import inspect
import pytest
import paramiko

from app.agentless import pan_keygen
from app.certauto.acr.adapters.sshcli import HostKeyMismatch, _PinHostKeyPolicy


def test_v2650_sshcli_pin_policy_accepts_matching_key():
    key = paramiko.RSAKey.generate(1024)
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
    pol = _PinHostKeyPolicy(fp)
    pol.missing_host_key(None, "192.0.2.10", key)
    assert pol.seen_sha256 == fp


def test_v2650_sshcli_pin_policy_rejects_mismatch_pre_auth():
    key = paramiko.RSAKey.generate(1024)
    pol = _PinHostKeyPolicy("SHA256:expected_different_fingerprint")
    with pytest.raises(HostKeyMismatch):
        pol.missing_host_key(None, "192.0.2.10", key)


def test_v2650_pan_keygen_accepts_verify_parameter():
    sig = inspect.signature(pan_keygen)
    assert "verify" in sig.parameters
    assert sig.parameters["verify"].default is False
