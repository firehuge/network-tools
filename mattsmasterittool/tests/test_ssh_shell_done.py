"""_ssh_shell: a device that goes quiet >4 s before a large show run (live C8000V) is still read to the end when a done
marker is given; without one the old 4 s idle stop applies. Fake clock + fake paramiko: no network, no sleeping."""
import os, sys, types, tempfile
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db")); os.environ.setdefault("DATA_DIR", D)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import scanner

class Clock:
    t = 0.0
    def time(self): return self.t
    def sleep(self, s): self.t += s
clock = Clock()
# script: (at_time, bytes)
SCRIPT = [(0.5, b"c8kv#terminal length 0\nc8kv#show running-config\nBuilding configuration...\n"), (7.0, b"version 17.18\n!\nhostname c8kv\n"), (7.5, b"end\n\nc8kv#")]
class Chan:
    def __init__(self): self.q = list(SCRIPT)
    def settimeout(self, s): pass
    def send(self, b): pass
    def recv_ready(self): return bool(self.q) and self.q[0][0] <= clock.t
    def recv(self, n): return self.q.pop(0)[1]
class Client:
    def load_host_keys(self, p): pass
    def set_missing_host_key_policy(self, p): pass
    def connect(self, *a, **k): pass
    def invoke_shell(self, **k): return Chan()
    def close(self): pass
sys.modules["paramiko"] = types.SimpleNamespace(SSHClient=Client, AutoAddPolicy=lambda: None)
scanner.time = clock

clock.t = 0.0; out = scanner._ssh_shell("h", 22, "u", "p", "show run\n", done=r"(?m)^end\s*$")
assert "hostname c8kv" in out and "\nend" in out, out
print("PASS quiet 6.5 s before config: read to 'end' with done marker")
clock.t = 0.0; out = scanner._ssh_shell("h", 22, "u", "p", "show run\n")
assert "hostname" not in out
print("PASS without marker the 4 s idle stop is unchanged")
SCRIPT[:] = [(0.5, b"c8kv#show running-config\n% Invalid input\nc8kv#")]
clock.t = 0.0; out = scanner._ssh_shell("h", 22, "u", "p", "show run\n", done=r"(?m)^end\s*$")
assert clock.t < 30, clock.t
print("PASS marker never comes: gives up after 20 s quiet, not 90 s")
print("ALL SSH SHELL DONE PASS")
