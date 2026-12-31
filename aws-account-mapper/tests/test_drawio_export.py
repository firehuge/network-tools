#!/usr/bin/env python3
"""draw.io export regression: current view is exported with full content, TGW vs attachment icons differ,
shared TGW is drawn once, export-everything has one page per view."""
import xml.etree.ElementTree as ET
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
HTML = ROOT / "aws-account-mapper.html"
CHROME = "/usr/bin/google-chrome"
REG = ROOT / "samples" / "regression"


def download(page, selector):
    with page.expect_download(timeout=15000) as d:
        page.click(selector)
    path = d.value.path()
    return Path(path).read_text(encoding="utf-8")


def cells(xml):
    root = ET.fromstring(xml)  # also asserts well-formed XML
    return list(root.iter("mxCell"))


def styles(xml):
    return " ".join(c.get("style") or "" for c in cells(xml))


def values(xml):
    return " ".join(c.get("value") or "" for c in cells(xml))


def open_view(page, view):
    page.evaluate("""(v) => { const b=[...document.querySelectorAll('[data-view]')].find(x=>x.getAttribute('data-view')===v && x.getAttribute('data-tab')==='diagram'); if(b) b.click(); }""", view)
    page.wait_for_timeout(400)
    page.click('button[data-tab="exports"]')
    page.wait_for_timeout(200)


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME, headless=True, args=["--no-sandbox"])
        page = browser.new_page(viewport={"width": 1800, "height": 1100}, accept_downloads=True)
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(HTML.as_uri(), wait_until="domcontentloaded")
        page.click("#btn-load-demo")
        page.wait_for_timeout(600)

        open_view(page, "all-assets")
        xml = download(page, "#btn-exp-drawio")
        st, val = styles(xml), values(xml)
        assert "group_security_group" in st and "us-gov-west-1a" in val, "all-assets drawio missing subnets"
        for needle in ("transit_gateway", "ec2"):
            assert needle in st or needle in val.lower(), "all-assets drawio missing " + needle
        assert "transit_gateway_attachment" in st, "TGW attachment icon missing"
        assert "resIcon=mxgraph.aws4.transit_gateway;" in st or "transit_gateway;" in st, "TGW icon missing"
        assert any(k in st for k in ("application_load_balancer", "network_load_balancer", "gateway_load_balancer")), "load balancer icon missing"
        print("OK [all-assets drawio]: subnets, TGW, TGW attachments, EC2 and load balancers exported.")

        open_view(page, "per-vpc")
        xml = download(page, "#btn-exp-drawio")
        st, val = styles(xml), values(xml)
        assert "group_security_group" in st and "us-gov-west-1a" in val, "per-vpc drawio missing subnets"
        assert 'InstanceId="i-0111pavm1a000001"' in xml and 'InstanceId="i-0111pavm1b000002"' in xml, "per-vpc drawio missing individual EC2 instances"
        assert len(cells(xml)) >= 18, "per-vpc drawio looks empty"
        print("OK [per-vpc drawio]: nested content exported (%d cells)." % len(cells(xml)))

        page.click('button[data-tab="exports"]')
        xml = download(page, "#btn-exp-drawio-all")
        root = ET.fromstring(xml)
        pages = root.findall("diagram")
        names = [d.get("name") for d in pages]
        assert len(pages) >= 3 and any("High" in (n or "") for n in names), names
        print("OK [export everything]: %d pages: %s" % (len(pages), ", ".join(names)))

        # Shared TGW fixture: one TGW icon, spoke not labelled hub
        page.goto(HTML.as_uri(), wait_until="domcontentloaded")
        page.set_input_files("#file-input", [str(REG / "shared-tgw-hub.json"), str(REG / "shared-tgw-spoke.json")])
        page.wait_for_timeout(700)
        open_view(page, "high-level")
        xml = download(page, "#btn-exp-drawio")
        tgw_icons = sum(1 for c in cells(xml) if "resIcon=mxgraph.aws4.transit_gateway;" in (c.get("style") or "") or "shape=mxgraph.aws4.transit_gateway;" in (c.get("style") or ""))
        assert tgw_icons == 1, "shared TGW drawn %d times" % tgw_icons
        print("OK [shared TGW]: transit gateway drawn once.")
        assert 'AccountId="111111111111"' in xml and "<object " in xml, "custom data properties missing"
        print("OK [data]: shapes carry custom data properties.")
        assert not errors, errors
        browser.close()
    print("ALL DRAWIO EXPORT TESTS PASSED")


if __name__ == "__main__":
    main()
