"""Host firewall hardening follow-ups: atomic nft transaction with loopback/established baseline accepts,
Windows agent desired-state HMAC verification, outbound -RemotePort, and no stray direction expression."""
import json
import os
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "agent"))
import hostfw_guard as guard  # noqa: E402
import hostfw_controller as ctl  # noqa: E402

PS1 = open(os.path.join(ROOT, "agent", "mmit-agent.ps1"), encoding="utf-8").read()
PWSH = shutil.which("pwsh") or shutil.which("powershell")


def _rules():
    a = guard.normalize_rule(dict(direction="inbound", action="deny", protocol="tcp", port="8443", remote_cidr="any"))
    a["id"] = 3
    b = guard.normalize_rule(dict(direction="outbound", action="allow", protocol="udp", port="53,5353", remote_cidr="192.0.2.0/24"))
    b["id"] = 4
    return [a, b]


def _chain(script, name):
    body = script.split("chain %s {" % name, 1)[1]
    return [l.strip() for l in body.split("}", 1)[0].splitlines() if l.strip()]


def test_nft_script_is_single_atomic_replace_with_baseline_first():
    s = guard.nft_script(_rules())
    lines = s.splitlines()
    assert lines[0] == "table inet mmit_managed"
    assert lines[1] == "delete table inet mmit_managed"
    assert lines[2] == "table inet mmit_managed {"
    assert "flush" not in s and "table inet filter" not in s
    inp, out = _chain(s, "input"), _chain(s, "output")
    assert inp[0].startswith("type filter hook input")
    assert inp[1:3] == ['iifname "lo" accept', "ct state established,related accept"]
    assert inp[3] == 'tcp dport 8443 drop comment "mmit-3"'
    assert out[0].startswith("type filter hook output")
    assert out[1:3] == ['oifname "lo" accept', "ct state established,related accept"]
    assert out[3].startswith("ip daddr 192.0.2.0/24 udp dport")
    assert _chain(guard.nft_script([]), "input")[1:3] == ['iifname "lo" accept', "ct state established,related accept"]


class _Recorder:
    def __init__(self, present):
        self.present, self.calls = present, []

    def __call__(self, argv, stdin=None):
        self.calls.append((list(argv), stdin))
        if argv[1:3] == ["list", "table"]:
            return (0, "table inet mmit_managed {\n}\n", "") if self.present else (1, "", "No such file or directory")
        if argv[1:3] == ["-f", "-"]:
            self.present = True
            return 0, "", ""
        raise AssertionError("unexpected nft command %r" % (argv,))


@pytest.mark.parametrize("present", [False, True])
def test_linux_apply_uses_one_nft_f_transaction(present):
    rec = _Recorder(present)
    log = ctl.LinuxNft(rec).apply(_rules())
    writes = [(a, s) for a, s in rec.calls if a[1:3] != ["list", "table"]]
    assert len(writes) == 1 and writes[0][0] == ["nft", "-f", "-"], writes
    script = writes[0][1]
    assert script == guard.nft_script(_rules())
    assert 'iifname "lo" accept' in script and 'oifname "lo" accept' in script
    assert script.count("ct state established,related accept") == 2
    assert not any(a[1] in ("add", "delete") for a, _ in rec.calls)
    assert "nft -f -" in log[0]


def test_linux_apply_failure_raises():
    def runner(argv, stdin=None):
        if argv[1:3] == ["list", "table"]:
            return 1, "", "missing"
        return 1, "", "Error: syntax error"
    with pytest.raises(ctl.ControllerError):
        ctl.LinuxNft(runner).apply(_rules())


def test_any_deny_is_still_accepted_by_guard_and_loopback_deny_refused():
    n = guard.normalize_rule(dict(direction="inbound", action="deny", protocol="tcp", port="8443", remote_cidr="any"))
    assert n["remote_cidr"] == "any"
    assert guard._touches_loopback("any") is False
    with pytest.raises(guard.GuardError):
        guard.normalize_rule(dict(direction="inbound", action="deny", protocol="tcp", port="8443", remote_cidr="127.0.0.1"))


def test_windows_commands_use_remote_port_for_outbound():
    cmds = [c[-1] for c in guard.windows_commands(_rules())]
    inbound = [c for c in cmds if "-Direction Inbound" in c][0]
    outbound = [c for c in cmds if "-Direction Outbound" in c][0]
    assert "-LocalPort 8443" in inbound and "-RemotePort" not in inbound
    assert "-RemotePort 53,5353" in outbound and "-LocalPort" not in outbound


def test_powershell_agent_verifies_signature_and_outbound_remote_port():
    assert "function Test-MmitHostFwSignature" in PS1
    assert "HMACSHA256" in PS1 and "-bxor" in PS1
    invoke = PS1.split("function Invoke-MmitHostFw", 1)[1]
    check = invoke.index("Test-MmitHostFwSignature $raw $key")
    assert check < invoke.index("Remove-NetFirewallRule"), "signature must be verified before any MMIT-Managed rule is removed"
    assert "signature is missing or invalid; refusing to apply" in invoke
    assert '{"Inbound"; "Outbound"}' not in PS1
    out_lines = [l for l in PS1.splitlines() if "New-NetFirewallRule" in l and "-RemotePort" in l]
    assert out_lines and all("-LocalPort" not in l for l in out_lines)
    assert 'if ($dir -eq "Outbound")' in PS1


def _sig_functions():
    start = PS1.index("# ---- Signed desired-state verification")
    end = PS1.index("function Get-MmitHostFwInventory")
    return PS1[start:end]


@pytest.mark.skipif(not PWSH, reason="PowerShell (pwsh) not installed")
def test_powershell_signature_matches_python(tmp_path):
    rules = _rules()
    rules[0]["description"] = 'quote " back\\\\slash \u00e9 <>&/'
    payload = {"asset_id": 1, "mode": "managed", "enforce": True, "rules": rules, "ruleset_hash": guard.ruleset_hash(rules),
               "server_url": "https://mmit.example.org", "guardrails": guard.GUARDRAIL_METADATA,
               "generated_at": "2026-12-19 10:00:00", "signature_alg": "HMAC-SHA256"}
    payload["signature"] = guard.sign(payload, "agk_test")
    raw = json.dumps(payload)
    (tmp_path / "good.json").write_text(raw)
    bad = json.loads(raw); bad["rules"][0]["port"] = "8444"
    (tmp_path / "bad.json").write_text(json.dumps(bad))
    (tmp_path / "nosig.json").write_text(json.dumps({k: v for k, v in payload.items() if k != "signature"}))
    (tmp_path / "sig.ps1").write_text(_sig_functions())
    d = str(tmp_path)
    (tmp_path / "run.ps1").write_text(
        ". '%s/sig.ps1'\n" % d
        + "foreach ($f in 'good','bad','nosig') { Write-Output ($f + '=' + (Test-MmitHostFwSignature ([IO.File]::ReadAllText('%s/' + $f + '.json')) 'agk_test')) }\n" % d
        + "Write-Output ('wrongkey=' + (Test-MmitHostFwSignature ([IO.File]::ReadAllText('%s/good.json')) 'other'))\n" % d)
    p = subprocess.run([PWSH, "-NoProfile", "-File", str(tmp_path / "run.ps1")], capture_output=True, text=True, timeout=120)
    out = p.stdout
    assert "good=True" in out and "bad=False" in out and "nosig=False" in out and "wrongkey=False" in out, (out, p.stderr)
