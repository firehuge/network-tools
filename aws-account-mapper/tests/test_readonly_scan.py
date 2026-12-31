#!/usr/bin/env python3
"""Static read-only scan of all collector scripts + PowerShell credential parser tests."""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

MUTATING_VERBS = re.compile(
    r"\b(create|delete|modify|update|put|associate|disassociate|attach|detach|"
    r"authorize|revoke|allocate|release|replace|terminate|start|stop|reboot|"
    r"run-instances|accept|reject|enable|disable|register|deregister|tag-resources|"
    r"untag-resources|import|export-client|reset|restore|promote|apply|publish)-",
    re.IGNORECASE,
)

ALLOWED_PREFIXES = ("describe-", "list-", "get-", "search-transit-gateway-routes")


def scan_file(path: Path):
    text = path.read_text(encoding="utf-8")
    errors = []
    # 1. Check all allowlisted entries are strictly read-only
    for m in re.finditer(r'"([a-z0-9-]+):([a-z0-9-]+)"', text):
        svc, op = m.group(1), m.group(2)
        if svc in ("sts", "iam", "organizations", "ec2", "elbv2", "directconnect", "network-firewall", "ram", "route53resolver"):
            if not op.startswith(ALLOWED_PREFIXES):
                errors.append(f"{path.name}: non-readonly operation in allowlist: {svc}:{op}")

    # 2. Check no mutating AWS CLI verbs appear anywhere in non-comment lines
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if MUTATING_VERBS.search(stripped):
            # Allow benign PowerShell cmdlets like Start-Process, Start-Sleep, Stop, New-Item
            if not re.search(r"\b(Start-Process|Start-Sleep|Start-Aws|Stop\(\)|UpdateToken|Enable-|Disable-|Import-Module|Export-ModuleMember|ConvertFrom-|ConvertTo-)\b", stripped):
                errors.append(f"{path.name}:{lineno}: possible mutating verb: {stripped[:120]}")

    # 3. Ensure no raw 'aws <service> <op>' outside the guarded wrapper
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if re.search(r"(^|[;&|\s])aws\s+(ec2|iam|sts|elbv2|directconnect|ram|network-firewall|organizations|route53resolver)\s+", stripped):
            errors.append(f"{path.name}:{lineno}: raw aws CLI call outside guarded wrapper: {stripped[:120]}")

    return errors


def test_ps_cred_parser():
    pwsh = "/tmp/pwsh/pwsh"
    core = ROOT / "collector" / "AwsCollectorCore.psm1"
    ps_script = f'''
Import-Module "{core}" -Force

# 1. Bash export with double quotes & CRLF
$b1 = "export AWS_ACCESS_KEY_ID=`"ASIAFAKEKEY000000001`"`r`nexport AWS_SECRET_ACCESS_KEY=`"FakeSecretValue0000000000000000000001`"`r`nexport AWS_SESSION_TOKEN=`"FakeSessionTokenAAA111`"`r`n"
$r1 = ConvertFrom-AwsPortalCredentialBlock -RawText $b1
if ($r1.accessKeyId -ne "ASIAFAKEKEY000000001" -or $r1.secretAccessKey -ne "FakeSecretValue0000000000000000000001" -or $r1.sessionToken -ne "FakeSessionTokenAAA111" -or $r1.warnings.Count -ne 0) {{
    throw "Bash export parse failed"
}}

# 2. PowerShell $Env: with single quotes & extra spaces
$b2 = "  `$Env:AWS_ACCESS_KEY_ID = 'ASIAFAKEKEY000000002'  `n  `$Env:AWS_SECRET_ACCESS_KEY = 'FakeSecretValue0000000000000000000002' `n  `$Env:AWS_SESSION_TOKEN = 'FakeSessionTokenBBB222' "
$r2 = ConvertFrom-AwsPortalCredentialBlock -RawText $b2
if ($r2.accessKeyId -ne "ASIAFAKEKEY000000002" -or $r2.sessionToken -ne "FakeSessionTokenBBB222" -or $r2.format -ne "powershell") {{
    throw "PowerShell Env parse failed"
}}

# 3. INI credentials file block
$b3 = "[111111111111_ReadOnlyAccess]`r`naws_access_key_id=ASIAFAKEKEY000000003`r`naws_secret_access_key=FakeSecretValue0000000000000000000003`r`naws_session_token=FakeSessionTokenCCC333"
$r3 = ConvertFrom-AwsPortalCredentialBlock -RawText $b3
if ($r3.accessKeyId -ne "ASIAFAKEKEY000000003" -or $r3.profileHint -ne "111111111111_ReadOnlyAccess" -or $r3.format -ne "ini") {{
    throw "INI parse failed"
}}

# 4. Missing session token warning for ASIA key
$b4 = "export AWS_ACCESS_KEY_ID=ASIAFAKEKEY000000004`nexport AWS_SECRET_ACCESS_KEY=FakeSecretValue0000000000000000000004"
$r4 = ConvertFrom-AwsPortalCredentialBlock -RawText $b4
if ($r4.warnings.Count -lt 1 -or ($r4.warnings -join " ") -notmatch "Session Token") {{
    throw "Expected missing session token warning"
}}

# 5. Plain 3-line paste
$b5 = "ASIAFAKEKEY000000005`nFakeSecretValue0000000000000000000005`nFakeSessionTokenEEE555"
$r5 = ConvertFrom-AwsPortalCredentialBlock -RawText $b5
if ($r5.accessKeyId -ne "ASIAFAKEKEY000000005" -or $r5.sessionToken -ne "FakeSessionTokenEEE555" -or $r5.format -ne "plain") {{
    throw "Plain 3-line parse failed"
}}

# 6. Refusal of non-allowlisted mutating operation
$refused = $false
try {{
    Invoke-AwsReadOnly -Service "ec2" -Operation "terminate-instances" -Region "us-gov-west-1" | Out-Null
}} catch {{
    if ($_.Exception.Message -match "Refused non-allowlisted operation") {{ $refused = $true }}
}}
if (-not $refused) {{ throw "Expected Invoke-AwsReadOnly to refuse terminate-instances!" }}

Write-Host "OK: PowerShell credential parser (5 formats) + read-only refusal test passed."
'''
    proc = subprocess.run([pwsh, "-NoProfile", "-Command", ps_script], capture_output=True, text=True)
    if proc.returncode != 0:
        print(proc.stdout)
        print(proc.stderr, file=sys.stderr)
        sys.exit(1)
    print(proc.stdout.strip())


def main():
    targets = [
        ROOT / "collector" / "collect-aws.sh",
        ROOT / "collector" / "AwsCollectorCore.psm1",
        ROOT / "collector" / "Collect-Aws.ps1",
        ROOT / "Start-AwsAccountMapper.ps1",
    ]
    all_errors = []
    for t in targets:
        all_errors.extend(scan_file(t))
    if all_errors:
        print("READ-ONLY SCAN FAILED:", file=sys.stderr)
        for e in all_errors:
            print("  -", e, file=sys.stderr)
        sys.exit(1)
    print(f"OK: Read-only static scan passed on {len(targets)} scripts.")
    test_ps_cred_parser()


if __name__ == "__main__":
    main()
