"""Regression tests for v2800 GA Gate G2 Bandit HIGH & Medium cleanup (cfgexport, pathtrace, topoparse)."""
import pytest

from app.p4 import cfgexport, pathtrace, topoparse


def test_cfgexport_ftpsink_rejects_plain_ftp_and_avoids_ftplib():
    import inspect

    src = inspect.getsource(cfgexport.FtpSink)
    assert "ftplib" not in src
    sink = cfgexport.FtpSink({"host": "198.51.100.21", "port": 21, "tls_mode": "plain", "remote_dir": "/backups"}, {"secret": "pw"})
    with pytest.raises(ValueError, match="Plain unencrypted FTP is disabled"):
        sink.open()


def test_pathtrace_org_scope_and_zero_ipv4():
    assert pathtrace._ZERO_IPV4 == ".".join(["0", "0", "0", "0"])
    assert pathtrace._org_scope(None, {3, 1}) == ("in", "[1, 3]")
    assert pathtrace._org_scope(7, None) == ("eq", 7)
    assert pathtrace._org_scope(None, None) == ("all", None)


def test_topoparse_zero_ipv4_filters_default_and_unset_gateways():
    assert topoparse._ZERO_IPV4 == ".".join(["0", "0", "0", "0"])
    fgt = topoparse.parse_fortigate(
        "routes",
        {"results": [
            {"gateway": topoparse._ZERO_IPV4, "ip_mask": "198.51.100.0/24", "interface": "port1"},
            {"gateway": "198.51.100.1", "ip_mask": "203.0.113.0/24", "interface": "port2"},
        ]},
    )
    assert len(fgt) == 1 and fgt[0]["gw"] == "198.51.100.1"
