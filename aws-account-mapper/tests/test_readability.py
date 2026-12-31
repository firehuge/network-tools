"""Readable route targets, initial zoom and scrolling in detail views (0.3.3)."""
import copy
import csv
import io
import json
import os
import xml.etree.ElementTree as ET
from pathlib import Path

from playwright.sync_api import sync_playwright
from test_layout_geometry import CHECK_JS

ROOT = Path(__file__).resolve().parent.parent
HTML = ROOT / "aws-account-mapper.html"
FIXTURE = ROOT / "samples" / "regression" / "internal-gwlb-readable-routes.json"
OUT = os.environ.get("MAPPER_RENDER_DIR")

EXPECTED = [
    ("core-to-inspection-gwlbe (GWLB endpoint)", "vpce-0501mggwlbe01"),
    ("gov-central-tgw (TGW)", "tgw-0501hub000000001"),
    ("ngfw-nat-az1 (NAT)", "nat-0501fw000000001"),
    ("shared-igw (IGW)", "igw-0501shared0001"),
    ("core-to-shared (peering)", "pcx-0501peer01"),
    ("ngfw-fw-az1 (firewall ENI)", "eni-0501fw000000001"),
    ("ngfw-fw-az3 (firewall ENI)", "eni-0501second0003"),
    ("ngfw-fw-az2 (firewall instance)", "i-0501ngfw000000002"),
    ("management-s3 (VPC endpoint)", "vpce-0501mgs3"),
]


def shot(page, name):
    if OUT:
        Path(OUT).mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(Path(OUT) / name))


def view_state(page):
    return page.evaluate("""() => {
      const m = document.getElementById('diagram-viewport').getScreenCTM();
      const wrap = document.getElementById('canvas-wrap');
      const w = wrap.getBoundingClientRect();
      const svg = document.querySelector('#canvas-wrap > svg').getBoundingClientRect();
      const L = window._lastLayout;
      return {
        zoom: m.a, tx: m.e - svg.x, ty: m.f - svg.y,
        svgOffset: [svg.x-w.x, svg.y-w.y], svgSize: [svg.width, svg.height],
        wrapSize: [wrap.clientWidth, wrap.clientHeight],
        scroll: [wrap.scrollLeft, wrap.scrollTop],
        fit: document.getElementById('btn-zoom-fit').textContent,
        width: L.width, height: L.height
      };
    }""")


def main():
    bundle = json.loads(FIXTURE.read_text())
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        page = browser.new_page(viewport={"width": 1366, "height": 900})
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.add_init_script("""window.addEventListener("DOMContentLoaded", () => {
          const orig = window.MapperLayout.computeLayout;
          window.MapperLayout.computeLayout = function(...a) { const r = orig.apply(this, a); window._lastLayout = r; return r; };
        });""")
        page.goto(HTML.as_uri())
        page.set_input_files("#file-input", [str(FIXTURE)])
        page.wait_for_timeout(400)

        page.click('button[data-view="all-assets"]')
        page.wait_for_timeout(200)
        for action in ("initial", "fit"):
            if action == "fit":
                page.click("#btn-zoom-out")
                page.click("#btn-zoom-out")
                smaller = view_state(page)
                assert smaller["zoom"] < 1.0, smaller
                page.click("#btn-zoom-fit")
            st = view_state(page)
            assert st["fit"] == "Fit (overview)", st
            sizes = page.evaluate("""() => {
              const v = document.querySelector('#canvas-wrap [data-kind="vpc"]');
              return [...v.querySelectorAll('text')].filter(t => {
                const k = t.parentElement.getAttribute('data-kind');
                return (k === 'resource' || k === 'subnet' || k === 'vpc');
              }).map(t => parseFloat(t.getAttribute('font-size')));
            }""")
            assert sizes and min(sizes) * st["zoom"] >= 10.9, (action, st, min(sizes))
            pos = page.evaluate("""() => {
              const v = [...document.querySelectorAll('#canvas-wrap [data-kind="vpc"]')][0].getBoundingClientRect();
              const w = document.getElementById('canvas-wrap').getBoundingClientRect();
              return {x: v.x-w.x, y: v.y-w.y};
            }""")
            assert 0 <= pos["x"] < 120 and 0 <= pos["y"] < 80, (action, pos, st)

        # Scrolling with the wheel and native scrollbars keeps the SVG pinned to the canvas.
        before = view_state(page)
        box = page.locator("#canvas-wrap").bounding_box()
        page.mouse.move(box["x"] + 300, box["y"] + 250)
        page.mouse.wheel(0, 240)
        page.wait_for_timeout(150)
        after = view_state(page)
        assert abs(after["zoom"] - before["zoom"]) < 0.001 and after["ty"] < before["ty"] - 100, (before, after)
        page.evaluate("() => { const w=document.getElementById('canvas-wrap'); w.scrollLeft=120; w.scrollTop=400; }")
        page.wait_for_timeout(150)
        scrolled = view_state(page)
        assert abs(scrolled["tx"] + 120) < 2 and abs(scrolled["ty"] + 400) < 2, scrolled
        assert abs(scrolled["svgOffset"][0]) < 3 and abs(scrolled["svgOffset"][1]) < 3, scrolled

        page.keyboard.down("Control")
        page.mouse.wheel(0, 200)
        page.keyboard.up("Control")
        page.wait_for_timeout(150)
        assert view_state(page)["zoom"] < scrolled["zoom"], "Ctrl + wheel must allow zooming out"
        page.click("#btn-zoom-fit")
        assert view_state(page)["zoom"] >= 1.1 - 0.001

        page.select_option("#flt-vpc", "vpc-0501mgmt0000002")
        page.click('button[data-view="per-vpc"]')
        page.wait_for_timeout(200)
        st = view_state(page)
        assert st["zoom"] >= 1.1 - 0.001 and st["fit"] == "Fit (overview)", st
        note = page.locator('[data-id="rtnote:vpc-0501mgmt0000002"]')
        panel = note.evaluate("""n => {
          const text = n.querySelector.bind(n);
          const lines=[...n.querySelectorAll(':scope > text')].map(t=>{
            const c=t.cloneNode(true); c.querySelectorAll('title').forEach(x=>x.remove());
            return {text:c.textContent, title:(t.querySelector('title')||{}).textContent||'', width:t.getBBox().width, x:t.getBBox().x};
          });
          return {lines,width:+n.querySelector('rect').getAttribute('width')};
        }""")
        panel_text = "\n".join(l["text"] for l in panel["lines"])
        for label, rid in EXPECTED:
            assert label in panel_text and rid in panel_text, (label, rid, panel_text)
        for needle in ("corporate-networks", "tgw-0501cross0000001 (TGW)", "pcx-0501deleted (peering)", "[inspected]", "[blackhole]"):
            assert needle in panel_text, (needle, panel_text)
        for l in panel["lines"]:
            assert l["x"] + l["width"] <= panel["width"] - 4, ("Route panel text overflow", l, panel["width"])
        shot(page, "per-vpc-routes-1366.png")

        page.click('button[data-tab="routetables"]')
        page.wait_for_timeout(150)
        rt = page.locator("#routetables-container")
        rt_text = rt.inner_text()
        for label, rid in EXPECTED:
            assert label in rt_text and rid in rt_text, ("routes", label, rid, rt_text)
        assert "corporate-networks" in rt_text
        flags = rt.locator(".route-tag").all_inner_texts()
        assert flags.count("inspected") == 4, flags
        assert flags.count("blackhole") == 1, flags
        shot(page, "route-tables-1366.png")

        page.click('button[data-tab="tables"]')
        page.click('[data-subtab="routes"]')
        page.fill("#table-search", "corporate-networks")
        table = page.locator("#tables-container").inner_text()
        assert "gov-central-tgw (TGW)" in table and "pl-0501corp01" in table, table
        page.fill("#table-search", "tgw-0501cross0000001")
        assert "tgw-0501cross0000001 (TGW)" in page.locator("#tables-container").inner_text()
        page.fill("#table-search", "")
        table = page.locator("#tables-container").inner_text()
        for label, rid in EXPECTED:
            assert label in table and rid in table, ("table", label, rid)

        result = page.evaluate("""(b) => {
          const m = window.MapperParser.buildModel([b]);
          const l = window.MapperLayout.computeLayout(m, {viewMode:'per-vpc', selectedVpcId:'vpc-0501mgmt0000002'});
          const R = window.MapperRoutes;
          const local = R.resolve({DestinationCidrBlock:'10.0.0.0/16', GatewayId:'local'}, m);
          const unknownPl = R.destination({DestinationPrefixListId:'pl-unknown'}, m);
          const ipv6 = R.destination({DestinationIpv6CidrBlock:'2001:db8::/32'}, m);
          return {csv: window.MapperExports.buildCsvInventory(m), xml: window.MapperExports.buildDrawioXml(l), local, unknownPl, ipv6};
        }""", bundle)
        rows = list(csv.reader(io.StringIO(result["csv"])))
        assert all(len(r) == len(rows[0]) for r in rows)
        reader = list(csv.DictReader(io.StringIO(result["csv"])))
        routes = [r for r in reader if r["ResourceType"] == "Route"]
        for label, rid in EXPECTED:
            assert any(r["ParentOrTarget"] == label and r["TargetId"] == rid for r in routes), ("csv", label, rid)
        assert any(r["Destination"] == "corporate-networks" and r["DestinationId"] == "pl-0501corp01" for r in routes)
        assert sum("inspected" in (r["Flags"] or "") for r in routes) == 4
        assert sum("blackhole" in (r["Flags"] or "") for r in routes) == 1

        xml = ET.fromstring(result["xml"])
        panels = [o for o in xml.iter("object") if o.get("Type") == "VPC Route Tables"]
        assert len(panels) == 1
        label = panels[0].get("label")
        for name, rid in EXPECTED:
            assert name in label and rid in label, ("drawio", name, rid)
            assert rid in panels[0].get("Routes"), ("drawio data", rid)
        assert "corporate-networks" in label and "[inspected]" in label and "[blackhole]" in label
        assert result["local"]["label"] == "local"
        assert result["unknownPl"]["label"] == "pl-unknown (prefix list)"
        assert result["ipv6"]["label"] == "2001:db8::/32"

        # Same-account connection across regions stays inside the account.
        multi = copy.deepcopy(bundle)
        west = multi["regional"]["us-gov-west-1"]
        east = copy.deepcopy(west)
        shared = "vpc-0501shared00001"
        for op, payload in list(west["ec2"].items()):
            if not isinstance(payload, dict):
                continue
            for key, items in list(payload.items()):
                if not isinstance(items, list):
                    continue
                moving = [x for x in items if isinstance(x, dict) and (x.get("VpcId") == shared or any(
                    a.get("VpcId") == shared for a in x.get("Attachments", []) if isinstance(a, dict)))]
                east["ec2"][op][key] = moving
                west["ec2"][op][key] = [x for x in items if x not in moving]
        east["elbv2"] = {}
        multi["regional"]["us-gov-east-1"] = east
        res = page.evaluate("""(args) => {
          const m = window.MapperParser.buildModel([args.b]);
          window.MapperLayout.computeLayout(m, {viewMode:'all-assets'});
          const L = window._lastLayout;
          const placements = [];
          for (const a of L.nodes) for (const r of a.children || []) for (const v of r.children || [])
            if (v.kind === 'vpc') placements.push([r.id, v.id]);
          return {placements, gwlb:L.edges.filter(e=>e.kind==='gwlb').length};
        }""", {"b": multi})
        check = page.evaluate(CHECK_JS, "all-assets")
        assert res["gwlb"] == 2, res
        assert any(v == shared and r.endswith("us-gov-east-1") for r, v in res["placements"]), res
        assert not check["containment"] and not check["crossings"] and not check["labelOverlaps"], check

        page.click('button[data-view="high-level"]')
        assert page.locator("#btn-zoom-fit").inner_text() == "Fit"
        assert not errors, errors
        browser.close()
    print("ALL READABILITY TESTS PASSED")


if __name__ == "__main__":
    main()
