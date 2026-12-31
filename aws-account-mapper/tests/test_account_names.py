#!/usr/bin/env python3
"""Account names: Organizations names + IAM alias in the model, 'Name (number)' display,
filter/search by name or number, user labels (localStorage), CSV mapping import/export, redaction."""
import copy
import json
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
HTML = ROOT / "aws-account-mapper.html"
CHROME = "/usr/bin/google-chrome"
DEMO = ROOT / "samples" / "msp-demo"


def bundles():
    bs = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(DEMO.glob("*.json"))]
    hub = next(b for b in bs if b["accountId"] == "111111111111")
    hub.setdefault("global", {})["organizations"] = {
        "describe-account": {"Account": {"Id": "111111111111", "Name": "Org Hub Name", "Status": "ACTIVE"}},
        "list-accounts": {"Accounts": [
            {"Id": "111111111111", "Name": "Org Hub Name"},
            {"Id": "222222222222", "Name": "Org Alpha Name"},
            {"Id": "555555555555", "Name": "Org Referenced Name"},
        ]},
    }
    hub["friendlyName"] = "Portal Hub"
    return bs


def main():
    bs = bundles()
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=CHROME, headless=True, args=["--no-sandbox"])
        page = browser.new_page(viewport={"width": 1600, "height": 1000})
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(HTML.as_uri(), wait_until="domcontentloaded")
        res = page.evaluate("""(bs) => {
          const m = window.MapperParser.buildModel(bs);
          const out = {};
          for (const a of m.accounts.values()) out[a.accountId] = { name: a.name, src: a.nameSource, label: window.MapperAccounts.label(a) };
          const red = window.MapperExports.redactBundles(bs);
          out.redacted = JSON.stringify(red);
          return out;
        }""", bs)
        assert res["111111111111"]["name"] == "Portal Hub" and res["111111111111"]["src"] == "friendly", res["111111111111"]
        assert res["222222222222"]["name"] == "Org Alpha Name", res["222222222222"]
        assert res["333333333333"]["name"] == "customer-beta-gov" and res["333333333333"]["src"] == "alias", res["333333333333"]
        assert res.get("555555555555", {}).get("label") == "Org Referenced Name (555555555555)", res.get("555555555555")
        assert res["222222222222"]["label"] == "Org Alpha Name (222222222222)"
        for leak in ("Org Hub Name", "Org Alpha Name", "Org Referenced Name", "Portal Hub", "111111111111", "555555555555"):
            assert leak not in res["redacted"], "redacted export leaked " + leak
        print("OK [model]: friendly > Organizations name > alias; referenced account named from list-accounts; redaction hides names and numbers.")

        # Load into the page
        page.evaluate("""(bs) => {
          let cur = [];
          for (const b of bs) cur = window.MapperParser.mergeBundles(cur, b);
          window.__testLoad = cur;
        }""", bs)
        tmp = Path("/tmp/account-names-bundles.json")
        tmp.write_text(json.dumps(bs), encoding="utf-8")
        page.set_input_files("#file-input", str(tmp))
        page.wait_for_timeout(600)
        opts = page.locator("#flt-account option").all_text_contents()
        assert any(o == "Org Alpha Name (222222222222)" for o in opts), opts
        svg = page.locator("#canvas-wrap svg").text_content()
        assert "Portal Hub (111111111111)" in svg, "high level missing Name (number)"
        assert "Org Referenced Name (555555555555)" in svg, "referenced tile missing name"

        def matched_accounts(q):
            page.fill("#flt-search", q)
            page.wait_for_timeout(250)
            return page.evaluate("""() => Array.from(document.querySelectorAll('#canvas-wrap svg [data-unmatched], #canvas-wrap svg .unmatched')).length""")

        # Search highlighting: compare dimmed nodes for name vs number
        page.evaluate("""(bs) => {}""", bs)
        def dim_state(q):
            page.fill("#flt-search", q)
            page.wait_for_timeout(300)
            return page.evaluate("""(BS) => {
              const lay = window.MapperLayout.computeLayout(window.MapperParser.buildModel(BS), { viewMode: 'high-level', filter: document.getElementById('flt-search').value });
              const acc = [];
              const walk = (n) => { if (n.kind === 'account' || n.kind === 'acctile') acc.push([n.accountId, n.matched]); (n.children || []).forEach(walk); };
              (lay.nodes || []).forEach(walk);
              return acc;
            }""", bs)
        by_name = dict(dim_state("org alpha"))
        by_num = dict(dim_state("222222222222"))
        assert by_name.get("222222222222") is True and by_num.get("222222222222") is True, (by_name, by_num)
        assert by_name.get("111111111111") is False and by_num.get("111111111111") is False, (by_name, by_num)
        print("OK [search]: global search matches account name or number.")

        # Account filter narrows to the chosen account; label shows name
        page.fill("#flt-search", "")
        page.select_option("#flt-account", "222222222222")
        page.wait_for_timeout(300)
        svg = page.locator("#canvas-wrap svg").text_content()
        assert "Org Alpha Name (222222222222)" in svg and "Portal Hub (111111111111)" not in svg
        page.select_option("#flt-account", "")
        page.wait_for_timeout(300)

        # Tables
        page.click('button[data-tab=tables]')
        page.wait_for_timeout(300)
        ttxt = page.locator("#tables-container").text_content() if page.locator("#tables-container").count() else page.content()
        assert "Org Alpha Name (222222222222)" in ttxt, "tables missing Name (number)"
        csv = page.evaluate("(bs) => window.MapperExports.buildCsvInventory(window.MapperParser.buildModel(bs))", bs)
        assert "Org Alpha Name (222222222222)" in csv
        print("OK [display]: filter options, diagram, tables and CSV show Name (number).")

        # User label + persistence
        page.click("#btn-account-names")
        page.fill('#account-names-list input[data-account-id="555555555555"]', "Partner Network")
        page.locator('#account-names-list input[data-account-id="555555555555"]').dispatch_event("change")
        page.wait_for_timeout(300)
        lab = page.evaluate("() => window.MapperAccounts.label('555555555555')")
        assert lab == "Partner Network (555555555555)", lab
        page.reload(wait_until="domcontentloaded")
        page.set_input_files("#file-input", str(tmp))
        page.wait_for_timeout(600)
        lab = page.evaluate("() => window.MapperAccounts.label('555555555555')")
        assert lab == "Partner Network (555555555555)", "label not persisted: " + lab
        by_label = dict(dim_state("partner"))
        assert by_label.get("555555555555") is True, by_label
        mapping = page.evaluate("(bs) => window.MapperAccounts.exportCsv(window.MapperParser.buildModel(bs))", bs)
        assert "555555555555,Partner Network" in mapping, mapping
        n = page.evaluate("() => window.MapperAccounts.importCsv('account_id,name\\n333333333333,\"Beta, Renamed\"\\n900000000777,Imported Only\\n')")
        assert n == 2
        assert page.evaluate("() => window.MapperAccounts.label('333333333333')") == "Beta, Renamed (333333333333)"
        print("OK [labels]: rename saved in localStorage, searchable, CSV mapping export/import works.")

        # Friendly name detection from pasted portal block
        det = page.evaluate("""() => [
          detectAccountName('', 'hub-core (111111111111)\\nexport AWS_ACCESS_KEY_ID="x"'),
          detectAccountName('', '# Account name: spoke-prod\\n[default]'),
          detectAccountName('Typed Name', 'hub (111111111111)'),
          detectAccountName('', 'export AWS_ACCESS_KEY_ID="x"')
        ]""")
        assert det == ["hub-core", "spoke-prod", "Typed Name", ""], det
        print("OK [paste]: account name picked up from pasted block or typed field.")
        assert not errors, errors
        browser.close()
    print("ALL ACCOUNT NAME TESTS PASSED")


if __name__ == "__main__":
    main()
