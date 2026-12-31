#!/usr/bin/env python3
"""Headless Chrome E2E test: Offline mode, Path tracer, Exports, XSS, 50-acct/500-VPC scale, and Live PowerShell Launcher mode."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
import boto3
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
HTML_PATH = ROOT / "aws-account-mapper.html"
SCREENS_DIR = Path(__file__).resolve().parent / "output"
SCREENS_DIR.mkdir(parents=True, exist_ok=True)
CHROME = "/usr/bin/google-chrome"
VENV_BIN = Path("/tmp/aws-mapper-venv/bin")
PWSH = "/tmp/pwsh/pwsh"

FAKE_AK = "ASIAFAKEKEYBROWSER99"
FAKE_SK = "FakeSecretKeyBrowserZeroLeakTest777777"
FAKE_ST = "FakeSessionTokenBrowserZeroLeakTest66666"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def raw_http(port, req_bytes):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(req_bytes)
        chunks = []
        while True:
            d = s.recv(4096)
            if not d:
                break
            chunks.append(d)
    raw = b"".join(chunks).decode("utf-8", errors="replace")
    hdrs, _, body = raw.partition("\r\n\r\n")
    status_line = hdrs.splitlines()[0] if hdrs else ""
    code = int(status_line.split()[1]) if len(status_line.split()) >= 2 else 0
    return code, hdrs, body


def make_scale_fixture(num_accounts=50, vpcs_per_acct=10):
    bundles = []
    for a in range(num_accounts):
        acct_id = f"{100000000000 + a}"
        vpcs = []
        subs = []
        for v in range(vpcs_per_acct):
            vid = f"vpc-s{a:03d}v{v:02d}"
            vpcs.append({
                "VpcId": vid,
                "CidrBlock": f"10.{(a * 4 + v // 4) % 250}.{(v * 16) % 250}.0/20",
                "State": "available",
                "OwnerId": acct_id,
                "Tags": [{"Key": "Name", "Value": f"acct{a}-vpc{v}"}],
            })
            subs.append({
                "SubnetId": f"subnet-s{a:03d}v{v:02d}",
                "VpcId": vid,
                "CidrBlock": f"10.{(a * 4 + v // 4) % 250}.{(v * 16) % 250}.0/24",
                "AvailabilityZone": "us-gov-west-1a",
                "OwnerId": acct_id,
                "State": "available",
                "Tags": [{"Key": "Name", "Value": f"sub-{a}-{v}"}],
            })
        bundles.append({
            "schema": "aws-account-mapper-bundle/v1",
            "toolVersion": "0.1.0-beta",
            "accountId": acct_id,
            "accountAlias": f"scale-acct-{a:02d}",
            "partition": "aws-us-gov",
            "collectedAt": "2026-12-31T16:00:00Z",
            "regions": ["us-gov-west-1"],
            "global": {},
            "regional": {"us-gov-west-1": {"ec2": {"describe-vpcs": {"Vpcs": vpcs}, "describe-subnets": {"Subnets": subs}}}},
            "manifest": [],
        })
    return bundles


def run_offline_tests(browser):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()

    console_errors = []
    page_errors = []
    net_requests = []

    page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: page_errors.append(str(e)))
    page.on("request", lambda r: net_requests.append(r.url) if not r.url.startswith(("file://", "blob:", "data:")) else None)

    page.goto(HTML_PATH.as_uri(), wait_until="domcontentloaded")
    page.wait_for_timeout(300)

    # Collect tab must be hidden in standalone offline mode
    assert not page.is_visible("#tab-btn-collect"), "Collect tab should be hidden in offline file mode"
    assert page.text_content("#mode-badge").strip() == "Offline Viewer"

    # Load MSP + GovCloud Demo
    page.click("#btn-load-demo")
    page.wait_for_timeout(400)
    assert page.locator("#canvas-wrap svg").count() == 1
    svg_text = page.locator("#canvas-wrap svg").text_content()
    assert "msp-network-hub-gov" in svg_text
    assert "customer-alpha-gov" in svg_text
    assert "customer-gamma-commercial" in svg_text
    assert "Referenced, not loaded" in svg_text
    assert "555555555555" in svg_text

    # 1. High Level view (default for multi-account)
    page.screenshot(path=str(SCREENS_DIR / "01-view-high-level.png"))

    # Verify NVA detection + negative test case via JS model
    nva_check = page.evaluate("""() => {
      const m = window.MapperParser.buildModel(window.EMBEDDED_MSP_DEMO);
      return {
        nvaIds: Array.from(m.nvas.keys()).sort(),
        betaActive: m.nvas.get("i-0333pavm1a000001") ? m.nvas.get("i-0333pavm1a000001").haRole : "",
        betaStandby: m.nvas.get("i-0333pavm1b000002") ? m.nvas.get("i-0333pavm1b000002").haRole : "",
        hubGwlbPattern: m.nvas.get("i-0111pavm1a000001") ? m.nvas.get("i-0111pavm1a000001").haPattern : "",
        webFlagged: m.nvas.has("i-0333web000000003"),
      };
    }""")
    assert nva_check["nvaIds"] == ["i-0111pavm1a000001", "i-0111pavm1b000002", "i-0333pavm1a000001", "i-0333pavm1b000002"], f"NVA mismatch: {nva_check}"
    assert "Active" in nva_check["betaActive"] and "Standby" in nva_check["betaStandby"], f"HA roles mismatch: {nva_check}"
    assert "Active/Active" in nva_check["hubGwlbPattern"], f"GWLB pattern mismatch: {nva_check}"
    assert nva_check["webFlagged"] is False, "Negative test failed: ordinary web server was wrongly flagged as an NVA!"
    print("OK [NVA Detection]: 4 VM-Series NVAs detected (GWLB active/active + Beta active/passive), negative web-server test passed.")

    # 2. All Assets view
    page.click('button[data-view="all-assets"]')
    page.wait_for_timeout(300)
    page.screenshot(path=str(SCREENS_DIR / "02-view-all-assets.png"))

    # 3. Per VPC view (Beta VPC with active/passive VM-Series HA pair + external stubs)
    page.select_option("#flt-vpc", "vpc-0333beta00000001")
    page.click('button[data-view="per-vpc"]')
    page.wait_for_timeout(300)
    assert "Palo Alto VM-Series" in page.locator("#canvas-wrap svg").text_content()
    page.screenshot(path=str(SCREENS_DIR / "03-view-per-vpc.png"))

    # 4. Route Tables view (Beta VPC: NVA next-hop, blackhole, overrides; plus TGW route tables)
    page.click('button[data-tab="routetables"]')
    page.wait_for_timeout(250)
    rt_txt = page.text_content("#routetables-container")
    assert page.locator("#routetables-container .route-tag-blackhole").inner_text() == "blackhole" and "Palo Alto VM-Series" in rt_txt and "Overrides" in rt_txt
    page.screenshot(path=str(SCREENS_DIR / "04-view-route-tables.png"))
    page.select_option("#flt-vpc", "tgw-0111hub0000000001")
    page.wait_for_timeout(200)
    assert "tgw-rtb-spokes-to-inspection" in page.text_content("#routetables-container")

    # 5. Security Groups view (Beta VPC: SG-to-SG graph, 0.0.0.0/0, All ports open, Unused SG)
    page.select_option("#flt-vpc", "vpc-0333beta00000001")
    page.click('button[data-tab="secgroups"]')
    page.wait_for_timeout(250)
    sg_txt = page.text_content("#secgroups-container")
    assert "0.0.0.0/0 or ::/0 inbound" in sg_txt and "Unused SG" in sg_txt and "All ports open" in sg_txt
    page.screenshot(path=str(SCREENS_DIR / "05-view-security-groups.png"))

    # Back button works
    page.click("#btn-nav-back")
    page.wait_for_timeout(150)
    page.click('button[data-view="high-level"]')
    page.wait_for_timeout(200)

    # Click a VPC to open Inspector
    page.locator("#canvas-wrap svg text", has_text="alpha-prod-vpc").first.click()
    page.wait_for_timeout(200)
    assert page.is_visible("#inspector")
    assert "vpc-0222alpha0000001" in page.text_content("#inspector-body")
    page.click("#btn-close-inspector")

    # Tables tab
    page.click('button[data-tab="tables"]')
    page.wait_for_timeout(200)
    assert "hub-inspection-vpc" in page.text_content("#tables-container")
    page.click('#table-subtabs button[data-subtab="tgw"]')
    page.wait_for_timeout(200)
    assert "Cross-Account" in page.text_content("#tables-container")
    page.screenshot(path=str(SCREENS_DIR / "02-tables-tgw.png"))

    # Paths tab: 3 route traces
    page.click('button[data-tab="paths"]')
    page.wait_for_timeout(200)

    # Case 1: Alpha private subnet -> Beta (10.30.10.5) via VPC Peering
    page.select_option("#path-src-vpc", "vpc-0222alpha0000001")
    page.select_option("#path-src-subnet", "subnet-0222priv1a")
    page.fill("#path-dst-cidr", "10.30.10.5")
    page.click("#btn-trace-path")
    page.wait_for_timeout(150)
    p1 = page.text_content("#path-results")
    assert "pcx-0222to0333" in p1 and "Delivered locally in beta-workloads-vpc" in p1, f"Path 1 unexpected: {p1}"

    # Case 2: Alpha private subnet -> On-Prem (172.16.5.10) via TGW -> Inspection VPC -> GWLB -> TGW -> DX GW
    page.fill("#path-dst-cidr", "172.16.5.10")
    page.click("#btn-trace-path")
    page.wait_for_timeout(150)
    p2 = page.text_content("#path-results")
    assert "tgw-0111hub0000000001" in p2 and "GWLB" in p2 and "dxgw-0111hub0001" in p2, f"Path 2 unexpected: {p2}"
    # Case 4: Beta private subnet -> 10.90.1.5 via Palo Alto VM-Series NVA ENI next-hop
    page.select_option("#path-src-vpc", "vpc-0333beta00000001")
    page.select_option("#path-src-subnet", "subnet-0333priv1a")
    page.fill("#path-dst-cidr", "10.90.1.5")
    page.click("#btn-trace-path")
    page.wait_for_timeout(150)
    p4 = page.text_content("#path-results")
    assert "Inspected by Palo Alto VM-Series (likely), i-0333pavm1a000001" in p4 and "i-0333pavm1b000002" in p4 and "Cannot inspect internal routing" in p4, f"Path 4 unexpected: {p4}"
    page.screenshot(path=str(SCREENS_DIR / "06-view-paths.png"))

    # Case 3: Gamma Commercial -> Unloaded account 555555555555 (10.50.1.5)
    page.select_option("#path-src-vpc", "vpc-0444gamma0000001")
    page.select_option("#path-src-subnet", "subnet-0444priv1a")
    page.fill("#path-dst-cidr", "10.50.1.5")
    page.click("#btn-trace-path")
    page.wait_for_timeout(150)
    p3 = page.text_content("#path-results")
    assert "pcx-0444to0555" in p3 and "555555555555" in p3 and "not loaded" in p3, f"Path 3 unexpected: {p3}"

    # Validate exports directly via JS API (draw.io XML, CSV, Redacted bundle)
    exp = page.evaluate("""() => {
      const m = window.MapperParser.buildModel(window.EMBEDDED_MSP_DEMO);
      const l = window.MapperLayout.computeLayout(m, {});
      return {
        drawio: window.MapperExports.buildDrawioXml(l),
        csv: window.MapperExports.buildCsvInventory(m),
        redacted: JSON.stringify(window.MapperExports.redactBundles(window.EMBEDDED_MSP_DEMO)),
      };
    }""")
    root_xml = ET.fromstring(exp["drawio"])
    assert root_xml.tag == "mxfile"
    assert "mxgraph.aws4.group_account" in exp["drawio"]
    assert "mxgraph.aws4.transit_gateway" in exp["drawio"]
    assert "VPC,msp-network-hub-gov (111111111111),us-gov-west-1" in exp["csv"], "CSV account column should be Name (number)"
    assert "111111111111" not in exp["redacted"] and "ACCT-001" in exp["redacted"]

    # Load real moto GovCloud ZIP bundle & raw CLI JSON
    if Path("/tmp/moto-govcloud-bundle.zip").exists():
        page.click("#btn-clear-all")
        page.set_input_files("#file-input", "/tmp/moto-govcloud-bundle.zip")
        page.wait_for_timeout(400)
        assert "moto-hub-us-gov-west-1" in page.locator("#canvas-wrap svg").text_content()

    # Hostile XSS test + raw CLI JSON upload
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        xss_raw = {
            "Vpcs": [{
                "VpcId": "vpc-xss001",
                "CidrBlock": "10.99.0.0/16",
                "State": "available",
                "OwnerId": "999999999999",
                "Tags": [{"Key": "Name", "Value": '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>'}],
            }]
        }
        json.dump(xss_raw, tf)
        xss_path = tf.name
    try:
        page.set_input_files("#file-input", xss_path)
        page.wait_for_timeout(300)
        assert page.evaluate("() => window.__xss === undefined"), "XSS triggered!"
    finally:
        os.unlink(xss_path)

    # Large scale performance test: 50 accounts, 500 VPCs
    scale_data = make_scale_fixture(50, 10)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as sf:
        json.dump(scale_data, sf)
        scale_path = sf.name
    try:
        page.click("#btn-clear-all")
        t0 = time.time()
        page.set_input_files("#file-input", scale_path)
        page.wait_for_function("() => document.querySelector('#summary-strip') && document.querySelector('#summary-strip').textContent.includes('500')", timeout=15000)
        elapsed = time.time() - t0
        print(f"OK [Scale 50 accts / 500 VPCs]: loaded & rendered in {elapsed:.2f}s")
        assert elapsed < 10.0
    finally:
        os.unlink(scale_path)

    assert len(console_errors) == 0, f"Console errors: {console_errors}"
    assert len(page_errors) == 0, f"Page errors: {page_errors}"
    assert len(net_requests) == 0, f"External network requests made: {net_requests}"
    print("OK [Offline E2E]: 0 console errors, 0 page errors, 0 external network requests, paths/exports/XSS/scale passed.")
    ctx.close()


def ps51_wrap(v):
    """Emulate Windows PowerShell 5.1 serializing arrays as {"value": [...], "Count": n}."""
    if isinstance(v, list):
        return {"value": [ps51_wrap(x) for x in v], "Count": len(v)}
    if isinstance(v, dict):
        return {k: ps51_wrap(x) for k, x in v.items()}
    return v


def make_zip(name, obj):
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, json.dumps(obj))
    return buf.getvalue()


def run_compatibility_and_theme_tests(browser):
    src = json.loads((ROOT / "samples" / "msp-demo" / "222222222222-customer-alpha.json").read_text(encoding="utf-8"))
    bad = ps51_wrap(src)
    bad["regions"] = src["regions"][0]
    bad["manifest"] = src["manifest"][0]

    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, color_scheme="dark")
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto(HTML_PATH.as_uri(), wait_until="domcontentloaded")

    # Wrapped PS 5.1 data produces the same full model as normal data.
    single = json.loads(json.dumps(src))
    single["manifest"] = [src["manifest"][0]]
    same = page.evaluate("""([bad, good, single]) => {
      const ser = m => JSON.stringify(m, (k, v) => v instanceof Map ? [...v.entries()] : v instanceof Set ? [...v] : v);
      const a = ser(MapperParser.buildModel(MapperParser.mergeBundles([], bad)));
      const b = ser(MapperParser.buildModel(MapperParser.mergeBundles([], single)));
      // Also emulate single-item lists unrolled into one object.
      const unrolled = JSON.parse(JSON.stringify(single));
      const reg = unrolled.regions[0];
      unrolled.regions = reg;
      const vpcs = unrolled.regional[reg].ec2["describe-vpcs"];
      vpcs.Vpcs = vpcs.Vpcs[0];
      const expected = JSON.parse(JSON.stringify(single));
      expected.regional[reg].ec2["describe-vpcs"].Vpcs = [expected.regional[reg].ec2["describe-vpcs"].Vpcs[0]];
      const c = ser(MapperParser.buildModel([unrolled]));
      const d = ser(MapperParser.buildModel([expected]));
      return {wrapped: a === b, single: c === d, vpcs: MapperParser.buildModel([bad]).vpcs.size};
    }""", [bad, src, single])
    assert same["wrapped"] and same["single"] and same["vpcs"] > 0, f"PS 5.1 normalization mismatch: {same}"

    full_wrapped = ps51_wrap(src)
    full_wrapped["regions"] = src["regions"][0]
    raw = {"Vpcs": ps51_wrap([{"VpcId": "vpc-raw001", "CidrBlock": "10.96.0.0/16", "OwnerId": "222222222222",
                              "Tags": [{"Key": "Name", "Value": "raw-wrapped-vpc"}]}])}
    uploads = [
        ("wrapped.json", json.dumps(full_wrapped).encode()),
        ("wrapped.zip", make_zip("wrapped.json", full_wrapped)),
        ("single-redacted.json", json.dumps({"schema": "aws-account-mapper-redacted/v1", "bundles": full_wrapped}).encode()),
        ("raw.json", json.dumps(raw).encode()),
        ("raw.zip", make_zip("raw.json", raw)),
    ]
    for name, data in uploads:
        page.click("#btn-clear-all")
        page.set_input_files("#file-input", {"name": name, "mimeType": "application/zip" if name.endswith(".zip") else "application/json", "buffer": data})
        page.wait_for_function("() => document.querySelector('#canvas-wrap svg') && document.querySelector('#view-diagram').classList.contains('active') && document.querySelector('#load-feedback').textContent.includes('Loaded ')")
        expected = "raw-wrapped-vpc" if name.startswith("raw") else "customer-alpha-gov"
        page.wait_for_function("(t) => document.querySelector('#canvas-wrap svg').textContent.includes(t)", arg=expected, timeout=10000)
        fb = page.text_content("#load-feedback")
        assert "failed" not in fb.lower(), f"{name}: {fb}"
        page.evaluate("() => { document.querySelector('#load-feedback').textContent = ''; document.querySelector('#view-diagram').classList.remove('active'); }")

    theme = "() => document.documentElement.getAttribute('data-theme')"
    assert page.evaluate(theme) == "dark", "Should default to the operating system's dark preference"
    for tab in ["diagram", "routetables", "secgroups", "paths", "tables", "load", "exports"]:
        page.click(f'.nav-tabs button[data-tab="{tab}"] >> nth=0')
        assert page.is_visible("header #btn-theme"), f"Theme toggle hidden on {tab}"
    page.click("#btn-theme")
    assert page.evaluate(theme) == "light"
    page.reload(wait_until="domcontentloaded")
    assert page.evaluate(theme) == "light", "file:// mode did not remember the theme"
    assert page.text_content("#btn-theme") == "Dark Mode"
    assert not errors, f"Compatibility test page errors: {errors}"
    ctx.close()

    blocked = browser.new_context(viewport={"width": 1440, "height": 900}, color_scheme="light")
    blocked.add_init_script("""Object.defineProperty(window, 'localStorage', {get() { throw new Error('storage blocked'); }});""")
    bp = blocked.new_page()
    berrs = []
    bp.on("pageerror", lambda e: berrs.append(str(e)))
    bp.goto(HTML_PATH.as_uri(), wait_until="domcontentloaded")
    assert bp.evaluate(theme) == "light"
    bp.click("#btn-theme")
    assert bp.evaluate(theme) == "dark"
    assert not berrs, f"Blocked storage caused errors: {berrs}"
    blocked.close()
    print("OK [PS 5.1 Compatibility + Theme]: wrapped and single-item bundles, JSON/ZIP/raw uploads, OS default, persistence, and blocked storage passed.")


def run_launcher_tests(browser):
    moto_port = free_port()
    moto_url = f"http://127.0.0.1:{moto_port}"
    moto = subprocess.Popen(
        [str(VENV_BIN / "moto_server"), "-H", "127.0.0.1", "-p", str(moto_port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    launcher = None
    ready_file = Path(tempfile.gettempdir()) / f"aws-mapper-ready-{os.getpid()}.json"
    if ready_file.exists():
        ready_file.unlink()
    try:
        assert wait_port(moto_port), "moto_server failed to start"
        # Seed a GovCloud VPC in moto
        ec2 = boto3.client("ec2", endpoint_url=moto_url, region_name="us-gov-west-1",
                           aws_access_key_id=FAKE_AK, aws_secret_access_key=FAKE_SK, aws_session_token=FAKE_ST)
        v = ec2.create_vpc(CidrBlock="10.77.0.0/16")["Vpc"]["VpcId"]
        ec2.create_tags(Resources=[v], Tags=[{"Key": "Name", "Value": "launcher-gov-vpc"}])

        env = os.environ.copy()
        env["PATH"] = f"{VENV_BIN}:{env.get('PATH', '')}"
        launcher = subprocess.Popen(
            [
                PWSH, "-NoProfile", "-File", str(ROOT / "Start-AwsAccountMapper.ps1"),
                "-NoBrowser",
                "-IdleTimeoutSeconds", "120",
                "-EndpointUrl", moto_url,
                "-ReadyFile", str(ready_file),
            ],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )

        deadline = time.time() + 15
        while time.time() < deadline and not ready_file.exists():
            time.sleep(0.2)
        assert ready_file.exists(), "Launcher did not write ReadyFile"
        info = json.loads(ready_file.read_text(encoding="utf-8"))
        lport = info["port"]
        token = info["token"]

        # 1. Verify loopback-only listener via ss
        ss_out = subprocess.check_output(["ss", "-tln"], text=True)
        port_lines = [l for l in ss_out.splitlines() if f":{lport} " in l or l.endswith(f":{lport}")]
        assert port_lines and all("127.0.0.1:" in l for l in port_lines), f"Non-loopback listener detected: {port_lines}"

        # 2. Security header & rejection checks
        c_notok, _, _ = raw_http(lport, f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{lport}\r\n\r\n".encode())
        assert c_notok == 403, f"Expected 403 for missing token on /, got {c_notok}"

        c_api_notok, _, _ = raw_http(lport, f"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{lport}\r\n\r\n".encode())
        assert c_api_notok == 403, f"Expected 403 for missing X-Session-Token, got {c_api_notok}"

        c_badhost, _, _ = raw_http(lport, f"GET /?token={token} HTTP/1.1\r\nHost: evil.example:{lport}\r\n\r\n".encode())
        assert c_badhost == 403, f"Expected 403 for DNS-rebinding Host header, got {c_badhost}"

        c_badorigin, hdr_bo, _ = raw_http(lport, f"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{lport}\r\nOrigin: https://evil.example\r\nX-Session-Token: {token}\r\n\r\n".encode())
        assert c_badorigin == 403, f"Expected 403 for cross-origin Origin header, got {c_badorigin}"
        assert "access-control-allow-origin" not in hdr_bo.lower()

        c_ok, hdr_ok, _ = raw_http(lport, f"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{lport}\r\nX-Session-Token: {token}\r\n\r\n".encode())
        assert c_ok == 200
        assert "cache-control: no-store" in hdr_ok.lower()
        assert "content-security-policy:" in hdr_ok.lower()
        print(f"OK [Launcher Security]: loopback-only 127.0.0.1:{lport}, token/Host/Origin 403s, no CORS, CSP+no-store verified.")

        # 3. Drive full browser workflow through Launcher -> Collect -> Diagram
        ctx = browser.new_context(viewport={"width": 1440, "height": 900})
        page = ctx.new_page()
        console_errors = []
        page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)

        page.goto(info["url"], wait_until="domcontentloaded")
        page.wait_for_selector("#tab-btn-collect", state="visible", timeout=10000)

        # Verify token was stripped from URL bar!
        assert page.evaluate("() => window.location.search") == "", "Token was not stripped from URL!"

        # Defaults: collect every supported data type in every region of the partition.
        checked_regions = "() => Array.from(document.querySelectorAll('input[name=collect-region]:checked')).map(c => c.value)"
        for cid in ["#collect-inc-sg", "#collect-inc-inst", "#collect-inc-res"]:
            assert page.is_checked(cid), f"{cid} should be checked by default"
        assert page.evaluate(checked_regions) == ["us-gov-west-1", "us-gov-east-1"]
        page.check('input[name="collect-partition"][value="aws"]')
        assert page.is_checked("#collect-all-regions")
        page.uncheck('input[name="collect-region"][value="eu-west-1"]')
        assert not page.is_checked("#collect-all-regions")
        page.check('input[name="collect-partition"][value="aws-us-gov"]')
        assert not page.is_checked("#collect-all-regions")

        # Theme toggle is on the collect screen and persists in launcher mode.
        assert page.is_visible("#view-collect") and page.is_visible("header #btn-theme")
        page.emulate_media(color_scheme="light")
        if page.evaluate("() => document.documentElement.getAttribute('data-theme')") != "light":
            page.click("#btn-theme")
        page.screenshot(path=str(SCREENS_DIR / "collect-light.png"))
        page.click("#btn-theme")
        assert page.evaluate("() => document.documentElement.getAttribute('data-theme')") == "dark"
        assert page.evaluate("() => localStorage.getItem('aws-account-mapper-theme')") == "dark"
        page.screenshot(path=str(SCREENS_DIR / "collect-dark.png"))
        page.click("#btn-theme")

        # Paste IAM Identity Center bash export block
        portal_block = (
            f'export AWS_ACCESS_KEY_ID="{FAKE_AK}"\n'
            f'export AWS_SECRET_ACCESS_KEY="{FAKE_SK}"\n'
            f'export AWS_SESSION_TOKEN="{FAKE_ST}"\n'
        )
        page.fill("#collect-cred-block", portal_block)
        page.wait_for_timeout(200)
        parse_msg = page.text_content("#cred-parse-status")
        assert "Access Key ID: detected" in parse_msg and FAKE_SK not in parse_msg

        page.click("#btn-test-conn")
        page.wait_for_function("() => document.querySelector('#collect-feedback').textContent.includes('Connected!')", timeout=15000)
        page.screenshot(path=str(SCREENS_DIR / "07-launcher-collect.png"))

        # Collect a single region, and serve that result in Windows PowerShell 5.1 style.
        page.uncheck('input[name="collect-region"][value="us-gov-east-1"]')
        captured = {}

        def serve_wrapped_result(route):
            response = route.fetch()
            data = response.json()
            captured["result"] = data
            bundle = data.get("bundle") or {}
            legacy = ps51_wrap(bundle)
            if isinstance(bundle.get("regions"), list) and len(bundle["regions"]) == 1:
                legacy["regions"] = bundle["regions"][0]
            route.fulfill(status=response.status, content_type="application/json",
                          body=json.dumps({"ok": data.get("ok"), "bundle": legacy}))

        page.route("**/api/collect/result", serve_wrapped_result)
        page.click("#btn-start-collect")
        # Wait until collection finishes and auto-switches to diagram with launcher-gov-vpc
        page.wait_for_function(
            "() => document.querySelector('#canvas-wrap svg') && document.querySelector('#canvas-wrap svg').textContent.includes('launcher-gov-vpc')",
            timeout=90000,
        )
        launcher_bundle = captured["result"]["bundle"]
        assert launcher_bundle["regions"] == ["us-gov-west-1"], launcher_bundle["regions"]
        assert isinstance(launcher_bundle["manifest"], list)
        lreg = launcher_bundle["regional"]["us-gov-west-1"]
        assert isinstance(lreg["ec2"]["describe-vpcs"]["Vpcs"], list)
        assert "describe-security-groups" in lreg["ec2"] and "describe-instances" in lreg["ec2"]
        assert any(m["service"] == "route53resolver" for m in launcher_bundle["manifest"])
        page.unroute("**/api/collect/result")
        assert "Lost connection" not in page.text_content("#collect-feedback")
        print("OK [Single-region launcher]: result arrays verified and PS 5.1-style result rendered.")

        # Verify pasted credentials cleared from textarea and absent from DOM/logs
        assert page.input_value("#collect-cred-block") == ""
        body_text = page.text_content("body")
        assert FAKE_SK not in body_text and FAKE_ST not in body_text

        # Click Stop Local Server
        page.click("#btn-stop-server")
        launcher.wait(timeout=10)
        assert launcher.returncode == 0
        assert len(console_errors) == 0, f"Launcher console errors: {console_errors}"
        print("OK [Launcher E2E]: token stripped, Test Connection + live Collect against moto GovCloud + auto-diagram + zero cred leak + clean shutdown passed.")
        ctx.close()

        # 4. Verify Idle Timeout shutdown (2 seconds)
        t0 = time.time()
        idle_proc = subprocess.Popen(
            [PWSH, "-NoProfile", "-File", str(ROOT / "Start-AwsAccountMapper.ps1"), "-NoBrowser", "-IdleTimeoutSeconds", "2"],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        idle_proc.wait(timeout=12)
        assert idle_proc.returncode == 0
        print(f"OK [Launcher Idle Timeout]: exited cleanly in {time.time() - t0:.1f}s.")
    finally:
        if launcher and launcher.poll() is None:
            launcher.terminate()
            launcher.wait(timeout=5)
        if ready_file.exists():
            ready_file.unlink()
        moto.terminate()
        moto.wait(timeout=5)


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME, headless=True, args=["--no-sandbox"])
        try:
            run_offline_tests(browser)
            run_compatibility_and_theme_tests(browser)
            run_launcher_tests(browser)
        finally:
            browser.close()


if __name__ == "__main__":
    main()
