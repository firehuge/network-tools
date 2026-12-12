"""WinRM over HTTPS with a pinned listener certificate (shared by the IIS adapter and the AD CS issuer)."""
import base64
import re

from .adapters.base import tls_leaf_sha256


class WinRMError(Exception):
    pass


def pinned_session(host: str, port: int, pin: str, username: str, password: str):
    """Open an NTLM session only after the listener presents the pinned SHA-256 certificate."""
    import winrm
    pin = (pin or "").lower().replace(":", "")
    got = tls_leaf_sha256(host, port)
    if not pin:
        raise WinRMError(f"set winrm_cert_sha256 to pin the WinRM listener (it presents {got})")
    if got != pin:
        raise WinRMError(f"WinRM listener certificate changed (pinned {pin[:16]}..., got {got[:16]}...); refusing to send credentials")
    return winrm.Session(f"https://{host}:{port}/wsman", auth=(username, password), transport="ntlm",
                         server_cert_validation="ignore", message_encryption="auto", read_timeout_sec=120, operation_timeout_sec=110)


def run(session, script: str, what="PowerShell") -> str:
    full = "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'\n" + script + "\nexit 0"
    r = session.run_ps(full)
    out = r.std_out.decode(errors="replace").strip()
    if r.status_code != 0:
        raw = r.std_err.decode(errors="replace")
        err = " ".join(re.findall(r'<S S="Error">(.*?)</S>', raw)).replace("_x000D__x000A_", " ")
        if not err and not out:
            err = re.sub(r"<[^>]+>|#< CLIXML", " ", raw).strip()
        raise WinRMError(f"{what}: {(err or out)[:400]}")
    return out


# powershell -encodedcommand runs through a cmd.exe-sized command line (8191 chars). The script is UTF-16LE
# base64-encoded (x2.67), so data bigger than a few KB (an ML-DSA CSR is ~10 KB) must be sent in pieces.
CHUNK = 1500


def put_file(session, path_expr: str, data: bytes, what="upload") -> None:
    """Write data to a remote file (path_expr is a PowerShell expression) in pieces that fit the command line."""
    b = base64.b64encode(data).decode()
    run(session, f"[IO.File]::WriteAllBytes({path_expr}, [byte[]]@())", what)
    for i in range(0, len(b), CHUNK):
        run(session, f"$f=[IO.File]::Open({path_expr}, 'Append'); $x=[Convert]::FromBase64String('{b[i:i + CHUNK]}'); "
                     f"$f.Write($x, 0, $x.Length); $f.Close()", what)


def ps_quote(s: str) -> str:
    return "'" + str(s).replace("'", "''") + "'"


class JeaClient:
    """PowerShell Remoting (PSRP) to a JEA endpoint. JEA sessions are NoLanguage, so we can only call the
    endpoint's visible functions with parameters; secrets go as PSCredential (SecureString, key-exchanged)."""

    def __init__(self, host: str, port: int, pin: str, username: str, password: str, configuration: str):
        pin = (pin or "").lower().replace(":", "")
        got = tls_leaf_sha256(host, port)
        if not pin:
            raise WinRMError(f"set winrm_cert_sha256 to pin the WinRM listener (it presents {got})")
        if got != pin:
            raise WinRMError(f"WinRM listener certificate changed (pinned {pin[:16]}..., got {got[:16]}...); refusing to send credentials")
        from pypsrp.powershell import RunspacePool
        from pypsrp.wsman import WSMan
        self._wsman = WSMan(host, port=port, username=username, password=password, ssl=True, cert_validation=False,
                            auth="ntlm", encryption="auto", read_timeout=120, operation_timeout=110)
        self.configuration = configuration
        self._pool = RunspacePool(self._wsman, configuration_name=configuration)
        self._pool.open()
        self._keys = False

    def call(self, cmd: str, secret: str | None = None, **params) -> str:
        from pypsrp.powershell import PowerShell
        ps = PowerShell(self._pool)
        ps.add_cmdlet(cmd)
        if secret is not None:
            from pypsrp.complex_objects import PSCredential
            if not self._keys:
                self._pool.exchange_keys(); self._keys = True
            ps.add_parameter("Secret", PSCredential(username="acr", password=secret))
        for k, v in params.items():
            ps.add_parameter(k, v)
        out = ps.invoke()
        if ps.had_errors:
            msg = "; ".join(str(e) for e in ps.streams.error)[:400]
            raise WinRMError(f"JEA {self.configuration} {cmd}: {msg}")
        return "\n".join("" if o is None else str(o) for o in out).strip()

    def close(self):
        try:
            self._pool.close()
        except Exception:
            pass
