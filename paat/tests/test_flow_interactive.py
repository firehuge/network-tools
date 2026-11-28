# SPDX-License-Identifier: Apache-2.0
"""FlowMapper interactive analysis on /flow (round 2): clickable alternate paths, the public-space / circuit map
(suggestions, accept, accept all, remove), and "Trace this rule". Synthetic configs only (copied from FlowMapper samples)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from panlab import flowmapper as fm  # noqa: E402
from panlab.customers import load_profile  # noqa: E402
from panlab.uploads import store  # noqa: E402

FX = Path(__file__).resolve().parent / "fixtures"
DMZ = FX / "synthetic-fm4-panorama-dmz-mpls-core.xml"  # two firewalls fit the next hop after fw-dmz
CIRC = FX / "synthetic-fm4-fw-multi-circuit.xml"  # one edge firewall, two ISPs, public NAT and a provider static
ALT_FLOW = "172.18.10.50 -> 10.60.5.20 tcp/22"
INBOUND = "203.0.113.200 -> 198.51.100.10 tcp/443"


def _cf(p):
    return [fm.ConfigFile(path=p, name=p.name)]


def test_engine_alternates_and_path_pin():
    row = fm.run_trace(_cf(DMZ), ALT_FLOW)["rows"][0]
    alts = row["pathStatus"]["alternates"]
    assert [h["device"] for h in row["hops"]] == ["fw-dmz", "fw-site1"] and row["pathIndex"] == 0
    assert alts and alts[0]["kind"] == "path" and alts[0]["devices"] == ["fw-dmz", "fw-site2"]
    assert all(a["why"] and a["offered"] and a["differs"] for a in alts)
    pinned = fm.run_trace(_cf(DMZ), ALT_FLOW, pins={"1": {"pathIndex": alts[0]["index"]}})["rows"][0]
    assert [h["device"] for h in pinned["hops"]] == ["fw-dmz", "fw-site2"] and pinned["pins"]["pathIndex"] == alts[0]["index"]


def test_engine_public_space_and_rules():
    ps = fm.run_public_space(_cf(CIRC), [])
    assert ps["suggestionCount"] >= 3 and any(s["source"] == "static" and s["prefix"] == "198.51.100.0/27" for s in ps["suggestions"])
    assert len(ps["acceptAll"]) == ps["suggestionCount"] and ps["conflicts"] == []
    # a mapped prefix no longer shows as a suggestion
    covered = fm.run_public_space(_cf(CIRC), [{"prefix": "198.51.100.0/27", "device": "fw-edge-2isp", "iface": "ethernet1/2"}])
    assert all(not s["prefix"].startswith("198.51.100.") or s["prefix"] == "198.51.100.70/32" for s in covered["suggestions"])
    row = fm.run_trace(_cf(CIRC), INBOUND, circuits=[{"prefix": "198.51.100.0/27", "circuit": "ISP-B", "device": "fw-edge-2isp", "iface": "ethernet1/2"}])["rows"][0]
    assert row["circuit"]["source"] == "map" and row["circuit"]["circuit"] == "ISP-B" and row["circuit"]["iface"] == "ethernet1/2"
    rules = fm.run_rules(_cf(CIRC))
    assert rules["total"] == 3 and {"in-web-b", "in-app-a", "trust-out"} == {u["name"] for u in rules["rules"]}
    assert fm.run_rules(_cf(CIRC), "web")["matched"] == 1
    tr = fm.run_trace(_cf(CIRC), "", rule={"scope": "vsys1", "name": "in-web-b"})["rows"][0]
    v = tr["ruleTrace"]
    assert v["rule"] == "in-web-b" and v["places"] == ["fw-edge-2isp"] and v["src"] and v["dst"]
    assert isinstance(v["pass"], bool) and v["category"]
    with pytest.raises(fm.FlowMapperError):
        fm.run_trace(_cf(CIRC), "", rule={"scope": "vsys1", "name": "no-such-rule"})
    # a rule on a firewall the scope hides (a Lab site, say) is traced with every firewall, and says so
    hidden = fm.run_trace(_cf(CIRC), "", rule={"scope": "vsys1", "name": "in-web-b"}, scope="sites=no-such-site")["rows"][0]["ruleTrace"]
    assert hidden["allSites"] is True and hidden["places"] == ["fw-edge-2isp"]
    assert v["allSites"] is False


@pytest.fixture
def client(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from panlab.web import auth
    from panlab.web.app import app

    monkeypatch.setenv("PANLAB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("PANLAB_USERS_FILE", str(tmp_path / "users.yaml"))
    monkeypatch.setenv("PANLAB_SESSION_KEY_FILE", str(tmp_path / "session.key"))
    monkeypatch.setenv("PANLAB_USER_AUDIT_FILE", str(tmp_path / "ua.jsonl"))
    auth.add_user("viewer1", "viewer", "pw-viewer-12345", tmp_path / "users.yaml")
    c = TestClient(app)
    r = c.post("/login", data={"username": "viewer1", "password": "pw-viewer-12345"}, follow_redirects=False)
    assert r.status_code == 303
    return c


def _stem_of(text: str) -> str:
    return text.split("/flow/example-pano/")[1].split("/")[0].split("'")[0]


def _trace(client, path, fcr):
    prof = load_profile("example-pano")
    bid = store(prof, path.read_bytes(), path.name, uploaded_by="viewer1")["id"]
    r = client.post("/flow", data={"customer": "example-pano", "backups": bid, "fcr": fcr})
    assert r.status_code == 200, r.text[:400]
    return prof, r.text, _stem_of(r.text)


def test_web_clickable_alternates(client):
    prof, page, stem = _trace(client, DMZ, ALT_FLOW)
    assert "Other possible paths" in page and "class='alt' data-kind='path'" in page and "fw-dmz &gt; fw-site2" in page
    res = json.loads((prof.data_dir("flowtraces") / f"{stem}.json").read_text())["result"]
    idx = res["rows"][0]["pathStatus"]["alternates"][0]["index"]
    r = client.post(f"/flow/example-pano/{stem}/alt", data={"row": 1, "kind": "path", "index": idx}, follow_redirects=False)
    assert r.status_code == 303
    new_stem = r.headers["location"].split("/")[3].split("#")[0]
    shown = client.get(f"/flow/example-pano/{new_stem}").text
    saved = json.loads((prof.data_dir("flowtraces") / f"{new_stem}.json").read_text())
    assert [h["device"] for h in saved["result"]["rows"][0]["hops"]] == ["fw-dmz", "fw-site2"]
    assert f"Alternative path {idx}" in shown and "Back to the routing path" in shown
    back = client.post(f"/flow/example-pano/{new_stem}/alt", data={"row": 1, "kind": "routing"}, follow_redirects=False)
    again = json.loads((prof.data_dir("flowtraces") / f"{back.headers['location'].split('/')[3].split('#')[0]}.json").read_text())
    assert [h["device"] for h in again["result"]["rows"][0]["hops"]] == ["fw-dmz", "fw-site1"]
    # only offered alternatives can be traced
    assert client.post(f"/flow/example-pano/{stem}/alt", data={"row": 1, "kind": "path", "index": 9}).status_code == 400
    assert client.post(f"/flow/example-pano/{stem}/alt", data={"row": 1, "kind": "branch", "key": "x", "device": "y"}).status_code == 400
    assert client.post(f"/flow/example-pano/{stem}/alt", data={"row": 5, "kind": "routing"}).status_code == 400


def test_web_public_space_map(client):
    prof, page, stem = _trace(client, CIRC, INBOUND)
    assert "Public-space map" in page and "Entered at <b>fw-edge-2isp ethernet1/2</b> from the provider static route" in page
    ps = client.get(f"/flow/example-pano/{stem}/public-space").text
    assert "Suggestions from the configuration" in ps and "198.51.100.0/27" in ps and "Accept all (5)" in ps and "No entries yet" in ps
    # accept one suggestion (the provider static), as the Accept button posts it
    r = client.post(f"/flow/example-pano/{stem}/circuits", data={"action": "add", "prefix": "198.51.100.0/27", "device": "fw-edge-2isp",
                                                                 "iface": "ethernet1/2", "circuit": "ISP-B"}, follow_redirects=False)
    assert r.status_code == 303 and "public-space?msg=" in r.headers["location"]
    saved = json.loads((prof.data_dir("flowtraces") / "circuits.json").read_text())
    assert saved == [{"prefix": "198.51.100.0/27", "circuit": "ISP-B", "device": "fw-edge-2isp", "iface": "ethernet1/2", "zone": None}]
    assert oct((prof.data_dir("flowtraces") / "circuits.json").stat().st_mode & 0o777) == "0o600"
    ps = client.get(r.headers["location"]).text
    assert "Added 198.51.100.0/27 on fw-edge-2isp" in ps and "Accept all (3)" in ps  # the /27 and the NAT /32 inside it drop out
    # re-trace uses the map
    rt = client.post(f"/flow/example-pano/{stem}/retrace", follow_redirects=False)
    shown = client.get(rt.headers["location"]).text
    assert "from the public-space map: 198.51.100.0/27 on circuit ISP-B" in shown and "1 public-space map entry used" in shown
    # accept all, then remove one; bad input is refused
    client.post(f"/flow/example-pano/{stem}/circuits", data={"action": "accept-all"})
    assert len(json.loads((prof.data_dir("flowtraces") / "circuits.json").read_text())) == 4
    assert "None: the map covers every public prefix" in client.get(f"/flow/example-pano/{stem}/public-space").text
    client.post(f"/flow/example-pano/{stem}/circuits", data={"action": "delete", "prefix": "198.51.100.0/27", "device": "fw-edge-2isp"})
    assert len(json.loads((prof.data_dir("flowtraces") / "circuits.json").read_text())) == 3
    assert client.post(f"/flow/example-pano/{stem}/circuits", data={"action": "add", "prefix": "not-a-prefix", "device": "fw"}).status_code == 400
    assert client.post(f"/flow/example-pano/{stem}/circuits", data={"action": "nope"}).status_code == 400
    # the trace form lists the saved map, with remove
    form = client.get("/flow?customer=example-pano").text
    assert "id='flow-circuits'" in form
    client.post("/flow/example-pano/circuits/delete", data={"prefix": "203.0.113.0/29", "device": "fw-edge-2isp"})
    assert len(json.loads((prof.data_dir("flowtraces") / "circuits.json").read_text())) == 2
    # the environment diagram draws the map's circuits
    assert client.get(f"/flow/example-pano/{stem}/diagram/site").status_code == 200


def test_web_trace_this_rule(client):
    prof, page, stem = _trace(client, CIRC, INBOUND)
    rules = client.get(f"/flow/example-pano/{stem}/rules").text
    assert "id='rules-table'" in rules and "in-web-b" in rules and "trust-out" in rules and "3 of 3 rule(s)" in rules
    assert "1 of 3 rule(s)" in client.get(f"/flow/example-pano/{stem}/rules?q=web").text
    r = client.post(f"/flow/example-pano/{stem}/trace-rule", data={"scope": "vsys1", "name": "in-web-b"}, follow_redirects=False)
    assert r.status_code == 303
    new_stem = r.headers["location"].split("/")[3]
    shown = client.get(r.headers["location"]).text
    assert "id='rule-verdict'" in shown and "Rule in-web-b" in shown and "Representative flow" in shown
    saved = json.loads((prof.data_dir("flowtraces") / f"{new_stem}.json").read_text())
    assert saved["rule_trace"] == {"scope": "vsys1", "name": "in-web-b"} and saved["fcr_text"].startswith("Source,Destination,Protocol,Port\n")
    # re-running a rule trace (scope change, pins, map) keeps the verdict
    rt = client.post(f"/flow/example-pano/{new_stem}/retrace", follow_redirects=False)
    assert "id='rule-verdict'" in client.get(rt.headers["location"]).text
    bad = client.post(f"/flow/example-pano/{stem}/trace-rule", data={"scope": "vsys1", "name": "no-such-rule"}, follow_redirects=False)
    assert bad.status_code == 303 and "/rules?msg=" in bad.headers["location"]
    assert "id='rule-msg'" in (page := client.get(bad.headers["location"]).text) and "Cannot trace rule no-such-rule: rule not found" in page
