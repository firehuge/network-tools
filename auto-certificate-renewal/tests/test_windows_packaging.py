"""Static checks for the Windows MSI + installer (bugs found live on Windows Server 2025 with 0.3.0-beta.7)."""
import json
import pathlib
import re

import pytest

from app import cli

ROOT = pathlib.Path(__file__).resolve().parents[1]
WXS = (ROOT / "packaging/windows/acr.wxs").read_text()
PS1 = (ROOT / "deploy/windows/install.ps1").read_text()


def test_install_ps1_does_not_require_git():
    # beta.7 aborted on hosts without git.exe (CommandNotFoundException under ErrorActionPreference=Stop)
    assert "BUILD_INFO" in PS1
    assert "Get-Command git -ErrorAction SilentlyContinue" in PS1
    for line in PS1.splitlines():
        if re.search(r"\(git -C ", line):
            assert "if (-not" in line or line.strip().startswith("if ("), line


def test_uninstall_removes_task_process_firewall_and_registry():
    block = PS1.split("if ($Uninstall) {", 1)[1].split("\n}\n", 1)[0]
    for needle in ("Unregister-ScheduledTask", "Stop-Process", "Remove-NetFirewallRule", "Remove-Item -Recurse -Force $Prefix",
                   "refusing to remove", "$RegKey"):
        assert needle in block, needle


def test_msi_runs_uninstall_and_replaces_same_version_betas():
    assert 'AllowSameVersionUpgrades="yes"' in WXS
    assert re.search(r'Id="AcrUninstall"[^>]*Execute="deferred"[^>]*Impersonate="no"[^>]*Return="ignore"', WXS, re.S)
    assert 'After="InstallInitialize">REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE' in WXS
    assert "-Uninstall -Purge" in WXS and 'PURGE="1"' in WXS
    assert "network-tools/tree/main/auto-certificate-renewal" in WXS  # Get the latest version link in Apps & features


def test_json_arg_accepts_file(tmp_path):
    f = tmp_path / "s.json"
    f.write_text('\ufeff{"days": 30, "ca_name": "Test CA"}', encoding="utf-8")  # PowerShell 5.1 Set-Content -Encoding utf8 adds a BOM
    assert cli._jarg("@" + str(f)) == {"days": 30, "ca_name": "Test CA"}
    assert cli._jarg('{"a": 1}') == {"a": 1}
    with pytest.raises(SystemExit) as e:
        cli._jarg("{days:30}")  # what PowerShell 5.1 delivers for '{"days":30}'
    assert "@file.json" in str(e.value)
    json.dumps(cli._jarg("[]"))


def test_install_ps1_python_path_with_spaces_is_not_split():
    # lab find: -Python "C:\Program Files\Python312\python.exe" was split at the space and Python was "not found"
    assert "Test-Path -LiteralPath $c -PathType Leaf" in PS1
    assert "& $exe @arg -c" in PS1 and "& $exe $arg -c" not in PS1


def test_install_ps1_stops_the_running_server_before_upgrading():
    # lab find: re-running install.ps1 left the old server running, so the old version kept answering
    i = PS1.index('Remove-Item -Recurse -Force "$Prefix\\app"')
    before = PS1[:i]
    assert "Stop-ScheduledTask $Task" in before and "-m app\\.main" in before
    kill = [l for l in before.splitlines() if "Where-Object" in l and "-m app" in l and "main" in l]
    assert kill and all("cli" not in l for l in kill)  # never kills the CLI that runs `acr update`
