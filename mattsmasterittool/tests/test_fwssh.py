"""FortiGate interactive SSH state machine (fake channel + fake clock; no network)."""
import os, sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from app.p4 import fwssh as W
def ok(m): print("PASS", m)
CFG = "#config-version=FGT40F-7.2.5\nconfig firewall policy\n    edit 1\n        set name \"x\"\n        set comments \"FGT # not a prompt\"\n    next\nend\n"
class Clock:
    def __init__(s): s.t = 0.0
    def __call__(s): return s.t
    def sleep(s, d): s.t += d
class Chan:
    """script: initial chunks; react: {sent_text: [chunks]} consumed in order. Chunks become readable one per poll."""
    def __init__(s, initial, react): s.q = list(initial); s.react = {k: list(v) for k, v in react.items()}; s.sent = []
    def recv_ready(s): return bool(s.q)
    def recv(s, n): return s.q.pop(0).encode()
    def send(s, x):
        s.sent.append(x)
        for k in list(s.react):
            if x == k and s.react[k]: s.q += s.react[k].pop(0) if isinstance(s.react[k][0], list) else [s.react[k].pop(0)]
def go(ch, accept=False):
    c = Clock(); return W.run(ch, "show full-configuration\n", accept, clock=c, sleep=c.sleep)
CMD = "show full-configuration\n"
BANNER = ["Authorized use only.\r\n", "Monitored system.\r\n(Press 'a' ", "to accept):"]
# 1) fragmented banner + opt-in -> accept once, then prompt, then command
ch = Chan(BANNER, {"a": [["\r\nFGT40F # "]], CMD: [["show full-configuration\r\n", CFG[:60], CFG[60:], "FGT40F # "]]})
out = go(ch, True); assert ch.sent == ["a", CMD] and "config firewall policy" in out and out.rstrip().endswith("end") and "FGT40F #" not in out.splitlines()[-1]; ok("fragmented banner accepted once with 'a', command only after CLI prompt, full config")
# 2) opt-in off -> refused, nothing sent
ch = Chan(BANNER, {}); 
try: go(ch, False); raise AssertionError
except W.SessionError as e: assert e.outcome == "not_configured" and "Accept FortiGate login banner" in str(e) and ch.sent == []; ok("banner with opt-in off -> actionable refusal, nothing sent")
# 3) unknown prompt -> fail, nothing sent
ch = Chan(["Do you want to continue? (y/n) "], {})
try: go(ch, True); raise AssertionError
except W.SessionError as e: assert "unrecognised prompt" in str(e) and ch.sent == []; ok("unknown prompt (y/n) -> refused, no blind answer")
# 4) banner repeated after acceptance -> stop (repeat limit)
ch = Chan(BANNER, {"a": [["\r\n(Press 'a' to accept):"]]})
try: go(ch, True); raise AssertionError
except W.SessionError as e: assert "repeated" in str(e) and ch.sent == ["a"]; ok("banner repeat -> stopped after one answer")
# 5) silent device -> timeout
ch = Chan([], {})
try: go(ch, True); raise AssertionError
except W.SessionError as e: assert e.outcome == "timeout" and ch.sent == []; ok("no output -> timeout, nothing sent")
# 6) pager advanced with space, no --More-- in output
ch = Chan(["FGT # "], {CMD: [[CMD.replace("\n", "\r\n"), CFG[:70], "--More-- "]], " ": [[CFG[70:], "FGT # "]]})
out = go(ch); assert ch.sent == [CMD, " "] and "--More--" not in out and "config firewall policy" in out and out.rstrip().endswith("end"); ok("--More-- pager advanced transiently with space; clean complete output")
# 7) output stalls mid-config -> incomplete refused
ch = Chan(["FGT # "], {CMD: [[CFG[:50]]]})
try: go(ch); raise AssertionError
except W.SessionError as e: assert e.outcome == "timeout" and "incomplete" in str(e); ok("stall mid-config -> incomplete, refused")
# 8) prompt-like text inside output followed by more data is not treated as end
ch = Chan(["FGT # "], {CMD: [["config system global\n    set post-login-banner enable\nFGT # ", "    set hostname FGT\nend\n" + CFG, "FGT # "]]})
out = go(ch); assert "set hostname FGT" in out and "config firewall policy" in out; ok("prompt-like text inside output does not end the read early")
# 9) login asked again -> denied
ch = Chan(["Password: "], {})
try: go(ch, True); raise AssertionError
except W.SessionError as e: assert e.outcome == "denied"; ok("password re-prompt -> denied, nothing sent")
# 10) VDOM-style prompt recognised
ch = Chan(["FGT (global) # "], {CMD: [["\r\n" + CFG, "FGT (global) # "]]}); assert "config firewall policy" in go(ch); ok("VDOM prompt 'FGT (global) #' recognised")
print("ALL FWSSH UNIT PASS")
