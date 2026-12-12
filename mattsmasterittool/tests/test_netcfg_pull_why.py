"""Failed config pulls say why in plain words (found on a fresh install: FortiGate read-only API token -> raw 403)."""
import os, sys, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
td = tempfile.mkdtemp(prefix="mmit-pullwhy-"); os.environ["ITOPS_DB"] = os.path.join(td, "itops.db")
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
import httpx
import app.main  # noqa: F401
from app.p4.netcfg import _pull_why
req = httpx.Request("GET", "https://192.0.2.1/api/v2/monitor/system/config/backup")
e403 = httpx.HTTPStatusError("Client error '403 Forbidden'", request=req, response=httpx.Response(403, request=req))
m = _pull_why(e403); assert "refused to hand over its config (HTTP 403)" in m and "SSH" in m and "HTTPStatusError" in m, m; print("PASS 403 explained, raw error kept")
m = _pull_why(httpx.ConnectError("boom", request=req)); assert m.startswith("couldn't reach the device"), m; print("PASS unreachable explained")
m = _pull_why(ValueError("odd")); assert m == "ValueError: odd", m; print("PASS other errors unchanged")
print("ALL PASS test_netcfg_pull_why")
