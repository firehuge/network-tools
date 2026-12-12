"""Bounded interactive SSH session for FortiGate read-only config pulls.

State machine: connect -> (optional, opt-in) accept the FortiGate login-banner prompt "(Press 'a' to accept):" ONCE ->
CLI prompt ready -> send the one allow-listed read-only command -> advance "--More--" pager with a space (session-only,
bounded) -> CLI prompt returns -> output.  Nothing is sent before the CLI prompt is recognised; any other prompt or a
silent stall fails with a safe message. Host-key handling is unchanged (scanner's shared known_hosts behaviour).
Banner text evidence: FortiOS shows "(Press 'a' to accept):" after a pre/post-login banner (rancid-discuss 2018-10,
paramiko#2034, netmiko#988/#2775).
"""
import re, time

ACCEPT_RX = re.compile(r"\(Press 'a' to accept\):\s*$", re.I)
PROMPT_RX = re.compile(r"(?:^|\n)[A-Za-z0-9_.\-]{1,64}(?: \([A-Za-z0-9_.\-]{1,64}\))? [#$] ?$")
MORE_RX = re.compile(r"--\s*More\s*--\s*$", re.I)
PASSWORD_RX = re.compile(r"(?:password|login|username)\s*:\s*$", re.I)
MAX_PAGES, IDLE, PROMPT_WAIT, TOTAL = 20000, 10.0, 30.0, 280.0  # live lab FortiGate: ~1.4 MB full-configuration took ~107 s

class SessionError(Exception):
    def __init__(self, outcome, msg): super().__init__(msg); self.outcome = outcome

def _tail(buf, n=60): return re.sub(r"[^\x20-\x7e]", " ", buf[-n:]).strip()

def run(chan, command, accept_banner=False, clock=time.monotonic, sleep=time.sleep):
    """chan: object with send(str), recv_ready(), recv(n). Returns command output (without echo/prompt)."""
    buf, accepted, t0 = "", 0, clock()
    def pump(limit):
        nonlocal buf
        got, last = False, clock()
        while clock() - last < limit:
            if clock() - t0 > TOTAL: raise SessionError("timeout", f"SSH session exceeded {int(TOTAL)}s")
            if chan.recv_ready():
                d = chan.recv(65535); buf += d.decode("utf-8", "replace") if isinstance(d, bytes) else d
                got, last = True, clock(); return True
            sleep(0.05)
        return got
    # --- phase 1: reach the CLI prompt ---
    while True:
        if not pump(PROMPT_WAIT if not buf else IDLE):
            if PROMPT_RX.search(buf): break
            raise SessionError("timeout" if not buf else "invalid", "no CLI prompt from device" if not buf else f"unrecognised prompt from device: '{_tail(buf)}' — nothing was sent")
        if ACCEPT_RX.search(buf):
            if not accept_banner: raise SessionError("not_configured", "device shows a login banner that must be accepted ('Press a to accept') — enable 'Accept FortiGate login banner' on this connection")
            if accepted: raise SessionError("invalid", "login banner prompt repeated after acceptance — stopped (no repeated answers)")
            accepted += 1; chan.send("a"); buf = ""; continue
        if PASSWORD_RX.search(buf): raise SessionError("denied", "device asked for login/password again — credentials not accepted for SSH")
        if PROMPT_RX.search(buf): 
            # confirm the prompt is final (no more data arriving) before sending anything
            if not pump(0.6): break
            continue
    prompt = PROMPT_RX.search(buf).group(0).strip()
    # --- phase 2: one allow-listed command, page through, wait for prompt ---
    buf = ""; chan.send(command if command.endswith("\n") else command + "\n"); pages = 0; out = ""
    while True:
        if not pump(IDLE):
            raise SessionError("timeout", "device stopped sending before the configuration finished — incomplete output refused")
        if MORE_RX.search(buf):
            pages += 1
            if pages > MAX_PAGES: raise SessionError("invalid", "too many pager pages — stopped")
            out += MORE_RX.sub("", buf); buf = ""; chan.send(" "); continue
        if buf.rstrip().endswith(prompt) and (out + buf).count("\n") >= 1:
            if pump(0.6): continue          # more data → the prompt-like text was inside the output
            out += buf; break
    out = out.replace("\r", "")
    lines = out.split("\n")
    if lines and command.strip() in lines[0]: lines = lines[1:]          # command echo
    while lines and (not lines[-1].strip() or lines[-1].strip() == prompt): lines.pop()
    return "\n".join(re.sub(r"^\s{20,}\r?", "", l) for l in lines) + "\n"

def open_and_run(host, port, user, pw, command, accept_banner=False):
    """Real transport: same paramiko connection/host-key behaviour as scanner._ssh_shell (unchanged)."""
    import os, paramiko
    from ..scanner import DATA_DIR
    cl = paramiko.SSHClient(); kh = os.path.join(DATA_DIR, "known_hosts")
    if os.path.exists(kh): cl.load_host_keys(kh)
    cl.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    cl.connect(host, port=port, username=user, password=pw, timeout=15, allow_agent=False, look_for_keys=False)
    try:
        ch = cl.invoke_shell(width=250); ch.settimeout(30)
        return run(ch, command, accept_banner)
    finally: cl.close()
