"""A tiny local SMTP sink for tests (no external service, no aiosmtpd): accepts mail on 127.0.0.1, keeps the messages in memory. Not for production use."""
import socketserver, threading, email
from email import policy

class _H(socketserver.StreamRequestHandler):
    def handle(self):
        sink = self.server.sink; w = lambda s: (self.wfile.write((s + "\r\n").encode()), self.wfile.flush())
        w("220 sink ESMTP"); frm = None; to = []
        while True:
            line = self.rfile.readline()
            if not line: return
            cmd = line.decode("latin-1").strip(); u = cmd.upper()
            if u.startswith("EHLO") or u.startswith("HELO"): w("250 sink")
            elif u.startswith("MAIL FROM"): frm = cmd[10:].strip(); to = []; w("250 ok")
            elif u.startswith("RCPT TO"):
                a = cmd[8:].strip().strip("<>").lower()
                if sink.refuse and a in sink.refuse: w("550 no such user")
                else: to.append(a); w("250 ok")
            elif u == "DATA":
                w("354 go"); buf = []
                while True:
                    l = self.rfile.readline()
                    if l in (b".\r\n", b".\n", b""): break
                    buf.append(l[1:] if l.startswith(b"..") else l)
                msg = email.message_from_bytes(b"".join(buf), policy=policy.default)
                sink.messages.append(dict(mail_from=frm, rcpt=list(to), msg=msg)); w("250 queued")
            elif u == "RSET": w("250 ok")
            elif u == "QUIT": w("221 bye"); return
            else: w("502 not implemented")

class Sink:
    def __init__(self, refuse=()):
        self.messages = []; self.refuse = set(refuse)
        self.srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _H); self.srv.daemon_threads = True; self.srv.sink = self
        self.port = self.srv.server_address[1]; self.t = threading.Thread(target=self.srv.serve_forever, daemon=True); self.t.start()
    def stop(self): self.srv.shutdown(); self.srv.server_close()
    def attachments(self, i=-1):
        return [(p.get_filename(), p.get_payload(decode=True)) for p in self.messages[i]["msg"].iter_attachments()]
