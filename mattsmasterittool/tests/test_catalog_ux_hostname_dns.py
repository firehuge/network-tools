"""Service Store UX: target server labels 'hostname (IP)' and the dynamic DNS Change Request zone picker."""
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
TD = tempfile.mkdtemp(prefix="mmit-catalog-ux-")
os.environ["ITOPS_DB"] = os.path.join(TD, "itops.db")
os.environ["MMIT_E2E"] = "1"
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"
PASSED = 0


def ok(msg):
    global PASSED
    PASSED += 1
    print("PASS", msg)


class Form(dict):
    def getlist(self, k):
        v = self.get(k, [])
        return v if isinstance(v, list) else [v]


def main():
    from app import db
    from app.db import ex, q
    db.init()
    from app import forms as fm
    from app.p4 import tenancy as ten
    from app.p4 import catfulfill_server as cfs

    oa = ex("INSERT INTO orgs(name,ts) VALUES('Catalog Org A',?)", (db.now(),))
    ob = ex("INSERT INTO orgs(name,ts) VALUES('Catalog Org B',?)", (db.now(),))

    def asset(name, ip, org, typ="Linux Server", site="Site A"):
        return ex("INSERT INTO assets(name,type,ip,site,org_id) VALUES(?,?,?,?,?)", (name, typ, ip, site, org))

    a1 = asset("web-cmdb", "192.0.2.11", oa)                       # reported hostname differs from CMDB name
    a2 = asset("db01", "192.0.2.12", oa)                           # name == reported hostname
    a3 = asset("192.0.2.13", "192.0.2.13", oa)                     # name is the IP
    a4 = asset("noip-host", "", oa)                                # missing IP
    a5 = asset("other-org", "192.0.2.21", ob)
    for aid, host in ((a1, "web01.corp.example.internal"), (a2, "db01"), (a3, "ipnamed.corp.example.internal")):
        ex("INSERT INTO agents(asset_id,hostname,last_seen,revoked) VALUES(?,?,?,0)", (aid, host, db.now()))

    opts = dict(fm.source_options("assets", ["Server", "Linux", "Windows"]))
    assert opts[str(a1)] == "web-cmdb — web01.corp.example.internal (192.0.2.11) — Linux Server · Site A", opts[str(a1)]
    ok("target server: CMDB name kept in front when it differs from the reported hostname")
    assert opts[str(a2)] == "db01 (192.0.2.12) — Linux Server · Site A", opts[str(a2)]
    ok("target server: hostname (IP) without repeating the name when name == hostname")
    assert opts[str(a3)] == "ipnamed.corp.example.internal (192.0.2.13) — Linux Server · Site A", opts[str(a3)]
    ok("target server: IP-only CMDB name is not duplicated")
    assert opts[str(a4)] == "noip-host — Linux Server · Site A", opts[str(a4)]
    ok("target server: missing IP falls back to hostname — type · site")
    assert fm.asset_label({"id": 9, "name": "", "ip": "192.0.2.30", "type": "", "site": ""}) == "192.0.2.30"
    ok("target server: missing hostname and name fall back to the IP")

    orig = ten.current
    ten.current = lambda: {"allowed": {oa}, "roles": {oa: "operator"}, "admin_orgs": set(), "deny": False}
    try:
        scoped = dict(fm.source_options("assets", ["Server", "Linux", "Windows"]))
    finally:
        ten.current = orig
    assert str(a1) in scoped and str(a5) not in scoped, scoped
    ok("target server: a scoped tenant user never sees another organization's servers")

    # DNS zones
    cfs.add_dns_zone(None, "internal", "corp.example.internal")
    cfs.add_dns_zone(None, "cloudflare", "example.org")
    cfs.add_dns_zone(None, "route53", "public.example.org")
    cfs.add_dns_zone(ob, "cloudflare", "orgb.example.org")
    ex("INSERT OR REPLACE INTO settings(k,v) VALUES('ipam_dns_domain','ad.corp.example.internal')")
    ex("INSERT OR REPLACE INTO settings(k,v) VALUES('ldap_base_dn','DC=ldap,DC=corp,DC=example,DC=internal')")
    z = fm.source_options("dns_zones")
    groups = {}
    for o in z:
        groups.setdefault(o[2], []).append(o[0])
    assert "corp.example.internal" in groups["Private / AD Domains"], groups
    assert {"ad.corp.example.internal", "ldap.corp.example.internal"} <= set(groups["Private / AD Domains"]), groups
    ok("DNS picker: Private / AD Domains lists internal zones, the IPAM DNS domain and the LDAP/AD domain")
    assert {"example.org", "public.example.org", "orgb.example.org"} <= set(groups["Public Domains (Cloudflare / Route 53)"]), groups
    ok("DNS picker: Public Domains lists Cloudflare and Route 53 zones")
    assert z[-1][0] == fm.DNS_OTHER and z[-1][1] == "Other (enter domain manually)"
    order = [o[2] for o in z]
    assert order == sorted(order, key=[fm.DNS_PRIVATE_GROUP, fm.DNS_PUBLIC_GROUP, fm.DNS_MANUAL_GROUP].index)
    ok("DNS picker: manual 'Other (enter domain manually)' is always the last choice, groups are contiguous")

    ten.current = lambda: {"allowed": {oa}, "roles": {oa: "operator"}, "admin_orgs": set(), "deny": False}
    try:
        zs = fm.source_options("dns_zones")
    finally:
        ten.current = orig
    vals = {o[0] for o in zs}
    assert "orgb.example.org" not in vals and "ldap.corp.example.internal" not in vals and fm.DNS_OTHER in vals, vals
    ok("DNS picker: scoped tenant user does not see another org's zones or global directory domains, and keeps the manual choice")

    fields = fm.DEFAULTS["DNS Change Request"]
    names = [f["name"] for f in fields]
    zf = next(f for f in fields if f["name"] == "zone")
    cf = next(f for f in fields if f["name"] == "custom_zone")
    assert zf["type"] == "dropdown" and zf["source"] == "dns_zones"
    assert cf["show_if"] == {"field": "zone", "in": [fm.DNS_OTHER]} and names.index("custom_zone") > names.index("zone")
    assert not fm.validate_definition(fields)
    ok("DNS Change Request default form uses the dynamic dns_zones dropdown plus a conditional manual domain field")

    base = {"scope": "Public DNS (Cloudflare)", "record_type": "A", "record_name": "app", "record_value": "192.0.2.10",
            "ttl": "300", "justification": "needed"}
    data, errs = fm.parse(fields, Form(dict(base, zone="example.org")))
    assert not errs and data["zone"] == "example.org" and "custom_zone" not in data, (data, errs)
    ok("submission: a picked zone validates and the hidden manual field is dropped")
    data, errs = fm.parse(fields, Form(dict(base, zone=fm.DNS_OTHER, custom_zone="new.example.org")))
    assert not errs and data["custom_zone"] == "new.example.org", (data, errs)
    text = fm.to_text(fields, data)
    assert "Other (enter domain manually)" in text and "new.example.org" in text, text
    ok("submission: manual domain is accepted and shown in the ticket text")
    data, errs = fm.parse(fields, Form(dict(base, zone=fm.DNS_OTHER)))
    assert "custom_zone" in errs, errs
    ok("submission: choosing Other without typing a domain is rejected")
    data, errs = fm.parse(fields, Form(dict(base, zone="not-listed.example.org")))
    assert "zone" in errs, errs
    ok("submission: a zone that is not offered is rejected")

    plan, verrs = cfs.validate_dns({"org_id": None, "data": {"scope": "Public DNS (Cloudflare)", "zone": fm.DNS_OTHER,
                                                              "custom_zone": "example.org", "record_type": "A", "record_name": "app",
                                                              "record_value": "192.0.2.10", "ttl": "300"}})
    assert not any("Other" in e for e in verrs), verrs
    ok("fulfillment: a manual domain is resolved from custom_zone instead of the Other marker")

    # legacy upgrade
    legacy = [dict(f) for f in fields if f["name"] != "custom_zone"]
    for f in legacy:
        if f["name"] == "zone":
            f["type"] = "text"; f.pop("source", None); f.pop("help", None); f["placeholder"] = "example.org"
    cid = q("SELECT id FROM catalog WHERE name='DNS Change Request'", one=True)
    if not cid:
        cid = ex("INSERT INTO catalog(name,fields) VALUES('DNS Change Request',?)", (json.dumps(legacy),))["x"] if False else None
    row = q("SELECT id, fields FROM catalog WHERE name='DNS Change Request'", one=True)
    assert row, "DNS Change Request catalog row missing"
    ex("UPDATE catalog SET fields=? WHERE id=?", (json.dumps(legacy), row["id"]))
    fm.upgrade_dns_form()
    got = json.loads(q("SELECT fields FROM catalog WHERE id=?", (row["id"],), one=True)["fields"])
    assert got == fields, got
    nver = q("SELECT COUNT(*) n FROM form_versions WHERE catalog_id=?", (row["id"],), one=True)["n"]
    fm.upgrade_dns_form()
    assert json.loads(q("SELECT fields FROM catalog WHERE id=?", (row["id"],), one=True)["fields"]) == fields
    assert q("SELECT COUNT(*) n FROM form_versions WHERE catalog_id=?", (row["id"],), one=True)["n"] == nver
    ok("upgrade: an untouched legacy DNS Change Request row gets the picker, and a second run changes nothing")

    custom = [dict(f) for f in legacy] + [{"name": "extra_note", "label": "Extra note", "type": "text"}]
    ex("UPDATE catalog SET fields=? WHERE id=?", (json.dumps(custom), row["id"]))
    fm.upgrade_dns_form()
    assert json.loads(q("SELECT fields FROM catalog WHERE id=?", (row["id"],), one=True)["fields"]) == custom
    ok("upgrade: an admin-edited DNS Change Request form is left alone")

    # empty zones still offer manual entry
    ex("DELETE FROM catfulfill_dns_zones")
    ex("DELETE FROM settings WHERE k IN ('ipam_dns_domain','ldap_base_dn')")
    empty = fm.source_options("dns_zones")
    assert empty == [(fm.DNS_OTHER, fm.DNS_OTHER_LABEL, fm.DNS_MANUAL_GROUP)], empty
    ok("DNS picker: with no zones configured, the manual fallback is still offered")

    # hygiene
    bad = []
    for p in [ROOT / "app" / "templates" / n for n in ("catalog.html", "catalog_item.html", "change.html", "_fields.html")]:
        t = p.read_text(errors="replace")
        if re.search(r"\sstyle=|\sonclick=", t):
            bad.append(p.name + " inline")
        if re.search(r"\bB-\d+\b", t):
            bad.append(p.name + " internal id")
    assert not bad, bad
    ok("templates: no inline style/onclick and no internal IDs")
    mods = (ROOT / "app" / "p4" / "__init__.py").read_text()
    m = re.search(r"MODULES\s*=\s*\[(.*?)\]", mods, re.S)
    last = re.findall(r'"([^"]+)"', m.group(1))[-1]
    assert last == "servicenow", last
    ok("servicenow stays last in MODULES")
    http_checks(db, ex, q, fm)

    print(f"CATALOG UX ALL OK ({PASSED} checks)")


def http_checks(db, ex, q, fm):
    """Dedicated request page, legacy ?open= links, and fulfillment details on the change page."""
    from fastapi.testclient import TestClient
    from app.main import app
    import re as _re
    pw = _re.search(r"password: (\S+)", Path(os.environ["ITOPS_DB"]).parent.joinpath("initial_admin_password.txt").read_text()).group(1)
    with TestClient(app) as c:
        c.get("/login")
        r = c.post("/login", data={"username": "admin", "password": pw, "csrf_token": c.cookies.get("csrf_token") or ""}, follow_redirects=False)
        assert r.status_code in (302, 303), r.status_code
        row = q("SELECT id FROM catalog WHERE name='DNS Change Request'", one=True)
        cid = row["id"]
        ex("UPDATE catalog SET fields=? WHERE id=?", (json.dumps(fm.DEFAULTS["DNS Change Request"]), cid))
        lst = c.get("/catalog")
        assert lst.status_code == 200 and f'href="/catalog/{cid}"' in lst.text, lst.status_code
        tiles = lst.text.split('class="tiles')[1].split("<script")[0]
        assert "<details" not in tiles and "<summary" not in tiles
        ok("catalog list: tiles link to /catalog/{id} and no longer expand inline")
        page = c.get(f"/catalog/{cid}")
        assert page.status_code == 200 and "Back to Request something" in page.text and 'name="title"' in page.text, page.status_code
        assert 'name="custom_zone"' in page.text and "Other (enter domain manually)" in page.text
        ok("GET /catalog/{id}: dedicated request page renders the full form and the back link")
        old = c.get(f"/catalog?open={cid}", follow_redirects=False)
        assert old.status_code in (302, 303) and old.headers["location"].endswith(f"/catalog/{cid}"), (old.status_code, old.headers.get("location"))
        assert c.get(f"/catalog?open={cid}").status_code == 200
        ok("/catalog?open={id}: old links redirect to the dedicated request page")
        assert c.get("/catalog/admin").status_code == 200 and c.get(f"/catalog/admin/{cid}").status_code == 200
        ok("/catalog/admin and /catalog/admin/{id} still work")
        assert c.get("/catalog/999999").status_code == 404
        ok("GET /catalog/{id}: unknown item is 404")
        sch = c.get(f"/catalog/asset-schema?item_id={cid}&asset_id=1")
        assert sch.status_code != 422, (sch.status_code, sch.text[:200])
        ok("GET /catalog/asset-schema is not swallowed by /catalog/{id}")
        from app import nav_registry as nr
        det = nr.PAGE_BY_HREF.get("/catalog/{cid}")
        assert det is not None and det.kind == "detail" and det.parent == "/catalog", det
        ok("nav registry: /catalog/{cid} is registered as a detail page of /catalog")
        bad = c.post(f"/catalog/{cid}/order", data={"title": "", "scope": "Public DNS (Cloudflare)", "zone": fm.DNS_OTHER,
                                                    "record_type": "A", "record_name": "app", "record_value": "192.0.2.10",
                                                    "ttl": "300", "justification": "x", "csrf_token": c.cookies.get("csrf_token") or ""})
        assert bad.status_code == 422 and "Back to Request something" in bad.text, bad.status_code
        ok("validation errors re-render the dedicated request page")

        chg = ex("INSERT INTO changes(title,description,change_type,risk,requester,status) VALUES('Catalog UX fulfillment','d','Normal','Medium','admin','Approved')")
        ex("INSERT INTO catalog_fulfillments(catalog_id,change_id,handler_key,status,preview_json,output_json,created_ts,finished_ts) VALUES(?,?,?,?,?,?,?,?)",
           (cid, chg, "dns_change", "succeeded",
            json.dumps({"commands": ["planned-zone-diff example.org A app 192.0.2.10"], "diff": "+ app A 192.0.2.10"}),
            json.dumps({"results": [{"stdout": "executed-output-ok"}]}), db.now(), db.now()))
        cr = c.get(f"/changes/{chg}")
        assert cr.status_code == 200, cr.status_code
        sect = cr.text.split('id="catalog-fulfillment"')[1].split("</div>{% endblock %}")[0] if 'id="catalog-fulfillment"' in cr.text else ""
        assert 'id="catalog-fulfillment"' in cr.text
        assert "Planned commands / diff" in cr.text and "planned-zone-diff" in cr.text and "+ app A 192.0.2.10" in cr.text
        ok("change page: planned commands / diff from the fulfillment preview are shown")
        assert "Automation / device output" in cr.text and "executed-output-ok" in cr.text
        ok("change page: executed automation output is shown")
        block = cr.text.split('id="catalog-fulfillment"')[1][:4000]
        assert "<details" in block and "<pre>" in block and " style=" not in block and " onclick=" not in block
        ok("change page: fulfillment details use CSP-safe details/pre")


def fx_marker(t):
    return "{{ fx.script" if "{{ fx.script" in t else "<script"



if __name__ == "__main__":
    try:
        main()
    finally:
        shutil.rmtree(TD, ignore_errors=True)
