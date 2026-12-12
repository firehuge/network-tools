"""Unit test: Palo Alto keygen helper against a mocked PAN-OS endpoint. Usage: python3 tests/test_pan_keygen.py"""
import sys, os, httpx; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.agentless import pan_keygen
def handler(req):
    assert req.method == "POST" and req.url.params["type"] == "keygen" and req.headers["content-type"].startswith("application/x-www-form-urlencoded")
    body = dict(x.split("=") for x in req.content.decode().split("&"))
    if body == {"user": "svc-mmit", "password": "good"}: return httpx.Response(200, text="<response status='success'><result><key>LUFRPT1abc==</key></result></response>")
    return httpx.Response(403, text="<response status='error' code='403'><result><msg>Invalid Credential</msg></result></response>")
t = httpx.MockTransport(handler)
assert pan_keygen("https://10.1.1.1/", "svc-mmit", "good", t) == "LUFRPT1abc=="; print("PASS key parsed")
try: pan_keygen("10.1.1.1", "svc-mmit", "bad", t); raise SystemExit("FAIL")
except ValueError as e: assert "Invalid Credential" in str(e) and "bad" not in str(e); print("PASS auth error shown, password not echoed")
def down(req): raise httpx.ConnectError("refused")
try: pan_keygen("10.1.1.1", "u", "p", httpx.MockTransport(down)); raise SystemExit("FAIL")
except ValueError as e: assert "Can't reach" in str(e); print("PASS unreachable")
try: pan_keygen("", "u", "p", t); raise SystemExit("FAIL")
except ValueError: print("PASS missing fields")
print("ALL KEYGEN PASS")
