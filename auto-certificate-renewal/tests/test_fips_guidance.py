from app.fips_guidance import guidance, is_fips


def test_guidance_covers_vendor_steps():
    pan = " ".join(guidance("panos"))
    for w in ("PKCS#8", "Panorama must also be in FIPS-CC", "service-restart", "resets the device", "extra_ca_pem", "before FIPS-CC was enabled"):
        assert w in pan
    assert "Basic Constraints" in " ".join(guidance("fortigate"))


def test_is_fips_setting_overrides_detection():
    assert is_fips({"fips_cc": True}, {}) and not is_fips({"fips_cc": True}, {"fips_cc": False}) and not is_fips({}, {})
