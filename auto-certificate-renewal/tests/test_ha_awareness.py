"""PAN-OS HA and BIG-IP config-sync awareness (simulated: the lab has no HA pairs)."""
import json
import xml.etree.ElementTree as ET

import httpx
import pytest

from app.adapters.base import AdapterError
from app.adapters.f5 import BigIP
from app.adapters.panos import PanOS

INFO = "<response status='success'><result><system><hostname>fw1</hostname><model>PA-440</model><serial>1</serial><sw-version>11.1</sw-version></system></result></response>"


def ha_xml(local, peer, sync):
    return (f"<response status='success'><result><enabled>yes</enabled><group><mode>Active-Passive</mode><running-sync>{sync}</running-sync>"
            f"<running-sync-enabled>yes</running-sync-enabled><local-info><state>{local}</state></local-info>"
            f"<peer-info><state>{peer}</state><serial-num>2</serial-num></peer-info></group></result></response>")


def pan(responses, settings=None):
    ad = PanOS("fw", creds={"api_key": "k"}, settings=settings or {}, log=lambda m: None)
    calls = []

    def op(cmd):
        calls.append(cmd)
        for k, v in responses.items():
            if k in cmd:
                return ET.fromstring(v() if callable(v) else v)
        return ET.fromstring("<response status='success'><result/></response>")
    ad._op = op
    return ad, calls


def test_panos_refuses_passive_member():
    ad, _ = pan({"<system>": INFO, "high-availability><state": ha_xml("passive", "active", "synchronized")})
    with pytest.raises(AdapterError, match="passive member"):
        ad.preflight()
    ad2, _ = pan({"<system>": INFO, "high-availability><state": ha_xml("active", "passive", "synchronized")})
    assert ad2.preflight()["ha"]["local"] == "active"


def test_panos_standalone_is_unchanged():
    ad, _ = pan({"<system>": INFO, "high-availability><state": "<response status='success'><result><enabled>no</enabled></result></response>"})
    assert ad.preflight()["ha"] == {"enabled": False}


def test_panos_ha_sync_pushes_when_peer_lags(monkeypatch):
    import app.adapters.panos as P
    clock = {"t": 0.0}
    monkeypatch.setattr(P.time, "time", lambda: clock["t"])
    monkeypatch.setattr(P.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s))
    state = {"sync": "not synchronized"}
    ad, calls = pan({"high-availability><state": lambda: ha_xml("active", "passive", state["sync"]),
                     "sync-to-remote": lambda: (state.__setitem__("sync", "synchronized"), "<response status='success'><result/></response>")[1]})
    ha = ad.ha_sync(timeout=180)
    assert ha["running_sync"] == "synchronized" and any("sync-to-remote" in c for c in calls)


def test_panorama_push_includes_ha_peer():
    devs = ("<response status='success'><result><devices><entry name='1'><serial>1</serial><ha><state>active</state><peer><serial>2</serial></peer></ha></entry>"
            "<entry name='3'><serial>3</serial></entry></devices></result></response>")
    ad, _ = pan({"<devices><all>": devs}, {"template": "T", "devices": ["1", "3"]})
    assert ad.ha_push_serials(["1", "3"]) == ["1", "3", "2"]
    ad2, _ = pan({"<devices><all>": devs}, {"ha_include_peers": False})
    assert ad2.ha_push_serials(["1"]) == ["1"]


def f5(failover, sync, groups, posts):
    def h(req):
        p = req.url.path
        if req.method == "POST":
            posts.append((p, json.loads(req.content)))
            if p == "/mgmt/tm/cm":
                sync[0] = "In Sync"
            return httpx.Response(200, json={})
        if p == "/mgmt/tm/sys/version":
            return httpx.Response(200, json={"entries": {"x": {"nestedStats": {"entries": {"Version": {"description": "17.1"}, "Product": {"description": "BIG-IP"}}}}}})
        if p == "/mgmt/tm/sys/global-settings":
            return httpx.Response(200, json={"hostname": "bigip1"})
        if p == "/mgmt/tm/cm/failover-status":
            return httpx.Response(200, json={"entries": {"x": {"nestedStats": {"entries": {"status": {"description": failover}}}}}})
        if p == "/mgmt/tm/cm/sync-status":
            return httpx.Response(200, json={"entries": {"x": {"nestedStats": {"entries": {"status": {"description": sync[0]}}}}}})
        if p == "/mgmt/tm/cm/device-group":
            return httpx.Response(200, json={"items": groups})
        return httpx.Response(404, json={})
    ad = BigIP("f5", creds={}, settings={}, log=lambda m: None)
    ad._cl = httpx.Client(base_url="https://f5", transport=httpx.MockTransport(h))
    return ad


def test_f5_standby_refused_and_sync_after_save(monkeypatch):
    import app.adapters.f5 as F
    monkeypatch.setattr(F.time, "sleep", lambda s: None)
    dg = [{"name": "device_trust_group", "type": "sync-only"}, {"name": "dg-failover", "type": "sync-failover", "autoSync": "disabled"}]
    posts = []
    with pytest.raises(AdapterError, match="STANDBY"):
        f5("STANDBY", ["In Sync"], dg, posts).preflight()
    ad = f5("ACTIVE", ["Changes Pending"], dg, posts)
    assert ad.preflight()["ha"]["groups"] == [{"name": "dg-failover", "type": "sync-failover", "auto_sync": False}]
    ad.commit()
    assert ("/mgmt/tm/cm", {"command": "run", "utilCmdArgs": "config-sync to-group dg-failover"}) in posts


def test_f5_standalone_no_sync():
    posts = []
    ad = f5("ACTIVE", ["Standalone"], [{"name": "device_trust_group", "type": "sync-only"}], posts)
    assert ad.preflight()["ha"]["groups"] == []
    ad.commit()
    assert all(p != "/mgmt/tm/cm" for p, _ in posts)
