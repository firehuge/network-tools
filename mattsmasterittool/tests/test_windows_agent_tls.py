"""Windows agent/installer: -Insecure uses a compiled certificate policy (works under WinRM/RMM/scheduled runs, where a
scriptblock ServerCertificateValidationCallback fails with 'no Runspace'), allows TLS 1.3 when available, stays ASCII."""
import os, re
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for f in ("agent/install-windows.ps1", "agent/mmit-agent.ps1", "app/p4/fim.py"):
    s = open(os.path.join(R, f), encoding="utf-8").read()
    assert "ServerCertificateValidationCallback = { $true }" not in s and "ServerCertificateValidationCallback = {$true}" not in s, f
    assert "ICertificatePolicy" in s and "CertificatePolicy = New-Object MmitTrustAll" in s, f
    if f.endswith(".ps1"):
        assert "Tls13" in s and "catch" in s, f
        s.encode("ascii")
        print("PASS", f)
v = re.search(r'\$Version = "([\d.]+)"', open(os.path.join(R, "agent/mmit-agent.ps1")).read()).group(1)
assert tuple(map(int, v.split("."))) >= (2, 0, 2), v
print("ALL WINDOWS AGENT TLS PASS")
