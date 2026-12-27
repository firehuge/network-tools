from ._ssh_chan import exec_validated_ssh
"""Small paramiko wrapper: exec commands, an interactive shell for prompts, SFTP, and host key pinning."""
import base64
import hashlib
import time

import paramiko


class HostKeyMismatch(Exception):
    pass


class _PinHostKeyPolicy(paramiko.MissingHostKeyPolicy):
    def __init__(self, expected_sha256=""):
        self.expected_sha256 = expected_sha256 or ""
        self.seen_sha256 = ""

    def missing_host_key(self, client, hostname, key):
        fp = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
        self.seen_sha256 = fp
        if self.expected_sha256 and self.expected_sha256 != fp:
            raise HostKeyMismatch(f"SSH host key for {hostname} is {fp}, expected {self.expected_sha256}")


class SSH:
    def __init__(self, host, port=22, username="", password=None, pkey_pem=None, host_key_sha256="", timeout=20, log=print):
        self.log = log
        self.c = paramiko.SSHClient()
        self._pin_policy = _PinHostKeyPolicy(host_key_sha256)
        self.c.set_missing_host_key_policy(self._pin_policy)
        pkey = None
        if pkey_pem:
            import io
            try: from ....fips import ssh_key_classes, refuse_ed25519_ssh_key
            except ImportError:  # ACR used outside MMIT
                ssh_key_classes = lambda p: (p.Ed25519Key, p.ECDSAKey, p.RSAKey); refuse_ed25519_ssh_key = lambda *a: None
            for cls in ssh_key_classes(paramiko):
                try:
                    pkey = cls.from_private_key(io.StringIO(pkey_pem))
                    break
                except Exception:
                    continue
            if pkey is None: refuse_ed25519_ssh_key(paramiko, pkey_pem)
        self.c.connect(host, port=port or 22, username=username, password=password, pkey=pkey, timeout=timeout,
                       allow_agent=False, look_for_keys=False, banner_timeout=timeout, auth_timeout=timeout)
        k = self.c.get_transport().get_remote_server_key()
        self.host_key_sha256 = "SHA256:" + base64.b64encode(hashlib.sha256(k.asbytes()).digest()).decode().rstrip("=")
        if host_key_sha256 and host_key_sha256 != self.host_key_sha256:
            self.c.close()
            raise HostKeyMismatch(f"SSH host key for {host} is {self.host_key_sha256}, expected {host_key_sha256}")
        if not host_key_sha256:
            log(f"ssh: host key {self.host_key_sha256} (not pinned; set host_key_sha256 to pin)")

    def run(self, cmd, timeout=60, stdin_data: str | None = None) -> tuple[int, str, str]:
        i, o, e = exec_validated_ssh(self.c, cmd, timeout=timeout)
        if stdin_data is not None:
            i.write(stdin_data)
            i.channel.shutdown_write()
        out, err = o.read().decode(errors="replace"), e.read().decode(errors="replace")
        return o.channel.recv_exit_status(), out, err

    def shell(self):
        ch = self.c.invoke_shell(width=511, height=1000)
        ch.settimeout(1.0)
        return Shell(ch)

    def sftp(self):
        return self.c.open_sftp()

    def close(self):
        self.c.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class Shell:
    def __init__(self, ch):
        self.ch = ch
        self.buf = ""

    def read_until(self, patterns, timeout=30) -> str:
        if isinstance(patterns, str):
            patterns = [patterns]
        end = time.time() + timeout
        while time.time() < end:
            for p in patterns:
                if p in self.buf:
                    out, self.buf = self.buf, ""
                    return out
            try:
                data = self.ch.recv(65535)
                if not data:
                    break
                self.buf += data.decode(errors="replace")
            except Exception:
                time.sleep(0.1)
        out, self.buf = self.buf, ""
        return out

    def send(self, text, wait=None, timeout=30) -> str:
        self.ch.send(text)
        return self.read_until(wait, timeout) if wait else ""

    def drain(self, quiet=1.0) -> str:
        time.sleep(quiet)
        out = ""
        try:
            while self.ch.recv_ready():
                out += self.ch.recv(65535).decode(errors="replace")
        except Exception:
            pass
        out, self.buf = self.buf + out, ""
        return out
