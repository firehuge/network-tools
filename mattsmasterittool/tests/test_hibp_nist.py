import pytest


def test_hibp_k_anonymity_and_allowlist():
    import app.main  # noqa: F401
    from app.p4 import threat_intel as ti

    with pytest.raises(ValueError):
        ti.fetch_hibp_range("ZZZZZ")
    with pytest.raises(ValueError):
        ti.fetch_hibp_range("5BAA6", base_url="https://172.16.0.10")

    breached = ti.check_password_breached(
        "password",
        fetcher=lambda pfx: {"1E4C9B93F3F0682250B6CF8331B7EE68FD8": 9545824} if pfx == "5BAA6" else {},
    )
    assert breached["breached"] is True
    assert breached["breach_count"] == 9545824
    assert breached["nist_800_63b_compliant"] is False

    clean = ti.check_password_breached("Correct-Horse-Battery-Staple-99!", fetcher=lambda pfx: {})
    assert clean["breached"] is False
    assert clean["nist_800_63b_compliant"] is True
