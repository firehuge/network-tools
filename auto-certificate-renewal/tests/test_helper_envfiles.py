"""`systemctl show` prints one EnvironmentFiles= line per file; all of them must be read."""
import subprocess

from app import install_helper as ih


def _fake_run(stdout):
    def run(*a, **k):
        return subprocess.CompletedProcess(a[0] if a else [], 0, stdout=stdout, stderr="")
    return run


def test_multiple_environment_files_are_all_kept(tmp_path):
    envf = tmp_path / "acr.env"
    envf.write_text("ACR_BIND=0.0.0.0\nACR_PORT=8443\nACR_TLS_CERT=/var/lib/acr/tls/fullchain.pem\n")
    build = tmp_path / "build.env"
    build.write_text("ACR_BUILD_DATE=2026-12-07\nACR_GIT_SHA=abc1234\n")
    out = (f"User=acr\nEnvironment=\nEnvironmentFiles={envf} (ignore_errors=no)\n"
           f"EnvironmentFiles={build} (ignore_errors=no)\nLoadState=loaded\n")
    props = ih._unit_props("acr.service", _fake_run(out))
    env = ih._env_from_unit(props)
    assert env.get("ACR_TLS_CERT") == "/var/lib/acr/tls/fullchain.pem"
    assert env.get("ACR_BUILD_DATE") == "2026-12-07"
    assert props["User"] == "acr"


def test_single_environment_file_still_works(tmp_path):
    envf = tmp_path / "acr.env"
    envf.write_text("ACR_PORT=9443\n")
    out = f"EnvironmentFiles={envf} (ignore_errors=no)\n"
    assert ih._env_from_unit(ih._unit_props("acr.service", _fake_run(out))).get("ACR_PORT") == "9443"
