"""Open-redirect guard: off-site Location headers become '/', same-site ones and identity-provider hand-offs are untouched."""
import os, sys, asyncio
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app import security as sec

def test_classifier():
    ext = ["https://evil.example/x", "//evil.example", "/\\evil.example", "\\\\evil.example", "javascript:alert(1)", "data:text/html,x", "http://evil.example@good.test.evil.example/"]
    for l in ext: assert sec._is_external_location(l, "mmit.test"), l
    for l in ["/tickets", "tickets?msg=a", "https://mmit.test/tickets", "http://MMIT.test/x", "?msg=ok", "/a//b"]:
        assert not sec._is_external_location(l, "mmit.test"), l

def _run(path, location):
    out = []
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 303, "headers": [(b"location", location.encode())]})
        await send({"type": "http.response.body", "body": b""})
    async def send(m): out.append(m)
    scope = {"type": "http", "path": path, "headers": [(b"host", b"mmit.test")]}
    asyncio.run(sec.RedirectGuardMiddleware(app)(scope, None, send))
    return dict(out[0]["headers"])[b"location"].decode()

def test_middleware():
    assert _run("/tickets/bulk", "https://evil.example/") == "/"
    assert _run("/tickets/bulk", "//evil.example") == "/"
    assert _run("/tickets/bulk", "/tickets?msg=ok") == "/tickets?msg=ok"
    assert _run("/sso/oidc/login", "https://idp.example/authorize?x=1") == "https://idp.example/authorize?x=1"

if __name__ == "__main__":
    test_classifier(); test_middleware(); print("REDIRECT GUARD OK")
