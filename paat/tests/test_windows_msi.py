# SPDX-License-Identifier: Apache-2.0
"""Windows MSI packaging (packaging/build-msi.sh, packaging/windows/paat.wxs, deploy/windows/install.ps1).

No Windows needed: syntax and promised pieces always; a real wixl build when msitools is installed.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from panlab import __build_date__, __version__

ROOT = Path(__file__).parent.parent
PS1 = ROOT / "deploy" / "windows" / "install.ps1"
WXS = ROOT / "packaging" / "windows" / "paat.wxs"
BUILD = ROOT / "packaging" / "build-msi.sh"
UPGRADE_CODE = "ADF42320-4953-437B-A5DE-B426BB36702A"  # must never change: it links MSI upgrades


def test_wxs_is_valid_and_keeps_the_upgrade_code():
    root = ET.parse(WXS).getroot()
    ns = {"w": "http://schemas.microsoft.com/wix/2006/wi"}
    prod = root.find("w:Product", ns)
    assert prod.get("UpgradeCode") == UPGRADE_CODE
    assert root.find(".//w:MajorUpgrade", ns) is not None
    assert root.find(".//w:Package", ns).get("InstallScope") == "perMachine"
    text = WXS.read_text()
    assert "network-tools/tree/main/paat" in text
    assert root.find(".//w:MajorUpgrade", ns).get("AllowSameVersionUpgrades") == "yes"
    # msiexec /x cleans up the runtime itself (task, processes, firewall rule, code); PURGE=1 also data; never on upgrade
    assert "install.ps1&quot; -Uninstall" in text or "install.ps1\" -Uninstall" in text
    conds = [c.text for c in root.findall(".//w:InstallExecuteSequence/w:Custom", ns)]
    assert any("NOT UPGRADINGPRODUCTCODE" in (c or "") and 'NOT PURGE="1"' in (c or "") for c in conds)
    assert any('PURGE="1"' in (c or "") and "NOT PURGE" not in (c or "") for c in conds)


def test_build_script_syntax_and_signing_hooks():
    assert BUILD.stat().st_mode & 0o111
    subprocess.run(["bash", "-n", str(BUILD)], check=True)
    text = BUILD.read_text()
    for word in ("wixl", "osslsigncode", "PAAT_MSI_PFX", "PAAT_MSI_PFX_PASSFILE", "-readpass", "-h sha256", "BUILD_INFO"):
        assert word in text
    # lab-only content is never packaged
    archive = text.split("for p in ", 1)[1].split("; do", 1)[0]
    for bad in ("customers/lab", "customers/vm-lab", "docs/setup-log", " lab ", "ansible", "scripts", " customers "):
        assert bad not in archive, bad


def test_install_ps1_promises():
    text = PS1.read_text()
    for word in ("-Uninstall", "-Purge", "LOCAL SERVICE", "Register-ScheduledTask", "/healthz", "--password-stdin",
                 "--password-file", "icacls", "New-NetFirewallRule", "Remove-NetFirewallRule", "Wheelhouse",
                 "PAAT_TLS_CERT", "Stop-PaatProcesses", "HKLM:\\SOFTWARE\\PAAT", "refusing to remove"):
        assert word in text, word
    assert not re.search(r"--password\s+\$", text)  # never a password on a command line
    assert "Invoke-WebRequest" not in text  # the installer never downloads anything itself
    # PowerShell names are case-insensitive: a local $admin would overwrite the -Admin parameter (lab bug, 2026-12-05)
    params = {m.lower() for m in re.findall(r"\[(?:string|int|switch)\]\$(\w+)", text)}
    assigned = {m.lower() for m in re.findall(r"^\s*\$(\w+)\s*=", text, re.M)}
    assert not (params & assigned), params & assigned
    # native stderr (pip/setuptools warnings) must not stop the script under 'Stop' (lab bug, 2026-12-05)
    assert "function Invoke-Native" in text and "2>$null" not in text
    assert not re.search(r"^\s*& \$(?:vpy|py)\b", text, re.M)


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh not installed")
def test_install_ps1_parses():
    cmd = ("$e=$null;[System.Management.Automation.Language.Parser]::ParseFile('%s',[ref]$null,[ref]$e)|Out-Null;"
           "if($e){$e|%%{$_.Message};exit 1}" % PS1)
    subprocess.run(["pwsh", "-NoProfile", "-c", cmd], check=True)


@pytest.mark.skipif(not (shutil.which("wixl") and shutil.which("msiinfo")), reason="msitools not installed")
def test_wixl_build(tmp_path):
    if subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True).returncode:
        pytest.skip("not a git checkout")
    subprocess.run(["bash", str(BUILD), str(tmp_path)], check=True, capture_output=True,
                   env={"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": str(tmp_path)})
    msi = tmp_path / f"paat-{__version__}-x64.msi"
    assert msi.is_file()
    files = subprocess.run(["msiinfo", "export", str(msi), "File"], capture_output=True, text=True, check=True).stdout
    assert "install.ps1" in files and "BUILD_INFO" in files and "app.py" in files
    props = subprocess.run(["msiinfo", "export", str(msi), "Property"], capture_output=True, text=True, check=True).stdout
    assert f"ProductVersion\t{__version__.split('-')[0]}" in props
    assert UPGRADE_CODE in props
    assert f"Version {__version__}, build {__build_date__}" in props  # Apps "comments" show full version + build date
    ca = subprocess.run(["msiinfo", "export", str(msi), "CustomAction"], capture_output=True, text=True, check=True).stdout
    assert "-Uninstall -Purge" in ca and "powershell.exe" in ca
    assert __build_date__
