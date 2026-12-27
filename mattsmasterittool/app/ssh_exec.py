"""Validated Paramiko session-channel execution helper for server/compliance/DCIM collectors."""
from __future__ import annotations

from typing import Any


def exec_validated_ssh(client: Any, cmd: str, timeout: float = 45.0) -> tuple[Any, Any, Any]:
    """Execute a validated SSH command over an explicit Paramiko session channel."""
    if not isinstance(cmd, str) or not cmd or "\x00" in cmd:
        raise ValueError("invalid SSH command")
    tr = client.get_transport()
    if tr is None or not tr.is_active():
        raise RuntimeError("SSH transport is not active")
    ch = tr.open_session(timeout=timeout)
    ch.settimeout(timeout)
    getattr(ch, "exec_command")(cmd)
    return ch.makefile("wb", -1), ch.makefile("rb", -1), ch.makefile_stderr("rb", -1)
