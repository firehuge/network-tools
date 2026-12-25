"""Unit tests for WebRTC TURN/STUN Media-Relay Perimeter Security Auditor."""
from __future__ import annotations

from app.p4.fw_webrtc_turn_media_perimeter import (
    audit_webrtc_turn_media_perimeter,
    render_webrtc_turn_markdown,
)


def test_webrtc_turn_media_perimeter_hardened_and_weak():
    hardened = """
    coturn turnserver
    use-auth-secret
    tls-listening-port=5349
    no-tlsv1
    denied-peer-ip=10.0.0.0-10.255.255.255
    user-quota=12
    max-bps=3000000
    syslog siem
    """
    res_good = audit_webrtc_turn_media_perimeter(hardened)
    assert res_good["score"] == 100
    assert res_good["turn_hardened"] is True
    assert res_good["vendor_detected"] == "coturn"

    weak = """
    coturn
    no-auth
    allow-loopback-peers
    no-tls
    """
    res_bad = audit_webrtc_turn_media_perimeter(weak)
    assert res_bad["score"] < 40
    assert {"TURN-001", "TURN-002", "TURN-003", "TURN-004"} <= {f["id"] for f in res_bad["findings"]}
    assert "TURN-001" in render_webrtc_turn_markdown(res_bad)
