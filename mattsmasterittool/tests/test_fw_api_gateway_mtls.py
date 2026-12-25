"""Unit tests for API Gateway, Service-Ingress mTLS & OAuth2/JWT Auditor."""
import pytest
from app.p4 import fw_api_gateway_mtls as APIGW


def test_api_gateway_hardened_and_weak():
    good = APIGW.audit_api_gateway_mtls(
        "ssl_protocols TLSv1.3;\n"
        "ssl_verify_client on;\n"
        "auth_jwt \"API\" token=$http_authorization;\n"
        "jwks_uri https://idp.example.org/.well-known/jwks.json;\n"
        "limit_req_zone $binary_remote_addr zone=api:10m rate=20r/s;\n"
        "client_max_body_size 1m;\n"
        "proxy_ssl_verify on;\n"
        "access_log syslog:server=203.0.113.50:514 json_siem;\n"
    )
    assert good["vendor"] == "nginx_ingress"
    assert good["api_gw_score"] == 100
    assert good["api_gw_grade"] == "A"
    assert good["nist_800_204b_ready"] is True

    bad = APIGW.audit_api_gateway_mtls(
        "ssl_protocols TLSv1.0;\n"
        "ssl_verify_client off;\n"
        "auth_type: none\n"
        "Access-Control-Allow-Origin: *\n"
        "Access-Control-Allow-Credentials: true\n"
    )
    assert bad["nist_800_204b_ready"] is False
    assert bad["api_gw_score"] == 0
    assert bad["api_gw_grade"] == "F"
    md = APIGW.render_api_gateway_mtls_markdown(bad)
    assert "800-204B" in md
    assert "client_mtls_and_modern_tls" in md


def test_api_gateway_empty_raises():
    with pytest.raises(ValueError):
        APIGW.audit_api_gateway_mtls(" ")
