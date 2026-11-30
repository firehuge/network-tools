"""WinRM over HTTPS with a pinned listener certificate (shared by the IIS adapter and the AD CS issuer)."""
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
        err = " ".join(re.findall(r'<S S="Error">(.*?)</S>', r.std_err.decode(errors="replace"))).replace("_x000D__x000A_", " ")
        raise WinRMError(f"{what}: {(err or out)[:400]}")
    return out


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
