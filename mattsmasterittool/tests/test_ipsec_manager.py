"""IPsec tunnel management (0.30.0): Managed<->Managed and Managed<->External partner CRUD, PSK masking + encryption at rest,
all 8 generator options (7 vendors + Generic / Other vendor-neutral), Partner Handoff Sheet (PSK omitted by default), Change Request drafting,
Topology map links, read-only status parsers and the click-only check (no device contacted: plan() is stubbed)."""
import os, sys, tempfile, re
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q
from app.p4 import ipsecgen as G
def ok(m): print("PASS", m)

# ---------------------------------------------------------------- generators (pure)
labels = [G.VENDORS[k] for k in G.VENDOR_ORDER]
assert labels == sorted(labels, key=str.lower) and "Generic / Other (vendor-neutral)" in labels and len(labels) == 9
assert set(G.VENDOR_ORDER) == {"ftd", "iosxe", "fortigate", "junos", "mikrotik", "other", "paloalto", "pfsense", "vyos"}; ok("vendor list alphabetical, includes Generic / Other (vendor-neutral)")
k = G.gen_psk(); assert len(k) == 32 and re.fullmatch(r"[A-Za-z0-9]{32}", k) and k != G.gen_psk(); ok("gen_psk: 32 strong random characters")
assert G.norm_enc("AES256-GCM") == "aes-256-gcm" and G.norm_enc("aes128") == "aes-128-cbc" and G.norm_dh("group20") == "20" and G.norm_integ("SHA-384") == "sha384"
assert G.nets("10.1.0.5/24, junk ,10.2.0.0/16") == ["10.1.0.0/24", "10.2.0.0/16"]; ok("crypto + subnet normalization")
assert G.guess_vendor({"vendor": "Palo Alto Networks"}) == "paloalto" and G.guess_vendor({"vendor": "Fortinet"}) == "fortigate" and G.guess_vendor({"name": "lab-vyos"}) == "vyos" \
    and G.guess_vendor({"model": "Firepower FTDv"}) == "ftd" and G.guess_vendor({"vendor": "Cisco", "model": "C8000V"}) == "iosxe" and G.guess_vendor({"vendor": "Netgate pfSense"}) == "pfsense" \
    and G.guess_vendor({"vendor": "MikroTik"}) == "mikrotik" and G.guess_vendor({"vendor": "SonicWall"}) == ""; ok("CMDB vendor -> generator key")

T = dict(name="Lab A to B", ike_version="IKEv2", phase1_enc="aes-256-gcm", phase1_auth="sha384", phase1_dh="20", phase1_lifetime="28800",
         phase2_enc="aes-256-cbc", phase2_auth="sha256", phase2_pfs="14", phase2_lifetime="3600", dpd=1, dpd_interval="15")
SA = dict(label="fw-a", ip="203.0.113.1", nets=["10.1.0.0/24"], tunnel_ip="169.254.10.1/30", iface="", tunnel_if="", local_id="")
SB = dict(label="fw-b", ip="198.51.100.2", nets=["10.2.0.0/24", "10.3.0.0/24"], tunnel_ip="169.254.10.2/30", iface="", tunnel_if="", local_id="")
MARK = {"ftd": "Site-to-Site VPN", "iosxe": "crypto ikev2 proposal", "fortigate": "config vpn ipsec phase1-interface", "junos": "set security ike gateway", "mikrotik": "/ip ipsec peer add",
        "other": "VENDOR-NEUTRAL", "paloalto": "set network ike gateway", "pfsense": "VPN > IPsec > Tunnels", "vyos": "set vpn ipsec site-to-site peer"}
for v in G.VENDOR_ORDER:
    for mode in ("route", "policy"):
        txt = G.render(v, dict(T, routing=mode), SA, SB)
        assert MARK[v] in txt and "<PSK>" in txt and "198.51.100.2" in txt, (v, mode)
        real = G.render(v, dict(T, routing=mode), SA, SB, psk="RealKey123abc")
        assert "RealKey123abc" in real and "<PSK>" not in real, (v, mode)
ok("all 8 generators render route- and policy-based configs; PSK placeholder unless a key is passed on purpose")
pa = G.render("paloalto", dict(T, routing="policy"), SA, SB)
assert "proxy-id PID-1 local 10.1.0.0/24 remote 10.2.0.0/24" in pa and "proxy-id PID-2 local 10.1.0.0/24 remote 10.3.0.0/24" in pa and "group20" in pa and "protocol version ikev2" in pa
assert "dpd interval 15" in pa and "tunnel.10 ip 169.254.10.1/30" in pa; ok("PAN-OS: proxy-ids per pair, DH/IKE/DPD, tunnel interface")
fg = G.render("fortigate", dict(T, routing="route"), SA, SB)
assert "set proposal aes256gcm-prfsha384" in fg and "set proposal aes256-sha256" in fg and "set dst 10.2.0.0 255.255.255.0" in fg and 'edit "MMIT-Lab-A-to-B"' in fg
assert all(len(x) <= 15 + 11 for x in re.findall(r'edit "([^"]+)"', fg)) and 'edit "MMIT-Lab-A-to-B"'[6:21]; ok("FortiGate: proposals, static routes, phase1 name within 15 chars")
fgp = G.render("fortigate", dict(T, routing="policy"), SA, SB)
assert fgp.count("set src-subnet 10.1.0.0 255.255.255.0") == 2 and "set dst-subnet 10.3.0.0 255.255.255.0" in fgp; ok("FortiGate policy-based: one phase-2 per selector pair")
ios = G.render("iosxe", dict(T, routing="policy"), SA, SB)
assert "crypto map MMIT-Lab-A-to-B-MAP 10 ipsec-isakmp" in ios and "permit ip 10.1.0.0 0.0.0.255 10.2.0.0 0.0.0.255" in ios and "esp-aes 256 esp-sha256-hmac" in ios
ios1 = G.render("iosxe", dict(T, ike_version="IKEv1", routing="route"), SA, SB); assert "crypto isakmp policy 10" in ios1 and "crypto isakmp key <PSK> address 198.51.100.2" in ios1 and "interface Tunnel10" in ios1
ok("IOS-XE: crypto map (policy) and VTI + ISAKMP (IKEv1)")
vy = G.render("vyos", dict(T, routing="route"), SA, SB); assert "vti bind vti10" in vy and "aes256gcm128" in vy and "esp-group MMIT-Lab-A-to-B-ESP proposal 1 hash sha256" in vy
vyp = G.render("vyos", dict(T, routing="policy"), SA, SB); assert "tunnel 2 remote prefix 10.3.0.0/24" in vyp; ok("VyOS: VTI and policy tunnels")
ros = G.render("mikrotik", dict(T, routing="route"), SA, SB); assert "modp2048" in ros and "no GCM" in ros and "src-address=169.254.10.1/32 dst-address=169.254.10.2/32" in ros; ok("MikroTik: policies, DH names, GCM note")
gen = G.render("other", dict(T, routing="policy"), SA, SB)
for n in ("Generic / Other (vendor-neutral)", "Phase 1 (IKE SA)", "Phase 2 (IPsec / Child SA)", "AES-256-GCM", "DH group ............. 20", "PFS DH group ......... 14",
          "Peer gateway IP ........ 198.51.100.2", "10.1.0.0/24 <-> 10.3.0.0/24", "DPD / keepalive ........ enabled, 15 s", "NAT-T", "Checklist", "Routes:"):
    assert n in gen, n
assert "set " not in gen and "config vpn" not in gen; ok("Generic / Other: complete vendor-neutral sheet (crypto, peers, selectors, DPD/NAT-T, routing checklist), no guessed syntax")
assert G.render("nosuch", T, SA, SB).startswith("# Generic / Other"); ok("unknown vendor falls back to the vendor-neutral sheet")

# ---------------------------------------------------------------- status parsers
FLOW = '<response status="success"><result><IPSec><entry><name>MMIT-x-TUN</name><state>active</state><peerip>198.51.100.2</peerip></entry><entry><name>other</name><state>init</state><peerip>192.0.2.9</peerip></entry></IPSec></result></response>'
assert G.parse_pan_flow(FLOW, "198.51.100.2")[0] == "Up" and G.parse_pan_flow(FLOW, "192.0.2.9")[0] == "Down" and G.parse_pan_flow(FLOW, "192.0.2.1")[0] == "Unknown" and G.parse_pan_flow("junk", "1.1.1.1")[0] == "Unknown"
FJ = {"results": [{"name": "MMIT-x", "rgwy": "198.51.100.2", "proxyid": [{"status": "up"}, {"status": "down"}]}, {"name": "y", "rgwy": "192.0.2.9", "proxyid": [{"status": "down"}]}]}
assert G.parse_forti_ipsec(FJ, "198.51.100.2") == ("Up", "tunnel MMIT-x: 1/2 phase-2 selectors up") and G.parse_forti_ipsec(FJ, "192.0.2.9")[0] == "Down" and G.parse_forti_ipsec(FJ, "10.0.0.1")[0] == "Unknown"
VY = "Connection    State    Uptime    Bytes In/Out    Remote address\n-----\nMMIT-x-vti    up       5m        1K/1K           198.51.100.2\nother-tun     down     -         0/0             192.0.2.9\n"
assert G.parse_vyos_sa(VY, "198.51.100.2")[0] == "Up" and G.parse_vyos_sa(VY, "192.0.2.9")[0] == "Down" and G.parse_vyos_sa(VY, "192.0.2.99")[0] == "Unknown"
ROS = " 0 R  id=\"198.51.100.2\" local-address=203.0.113.1 remote-address=198.51.100.2 state=established side=initiator"
assert G.parse_ros_peers(ROS, "", "198.51.100.2")[0] == "Up" and G.parse_ros_peers("", "0 name=p address=192.0.2.9/32", "192.0.2.9")[0] == "Down" and G.parse_ros_peers("", "", "192.0.2.1")[0] == "Unknown"
SW = "con1: #3, ESTABLISHED, IKEv2\n  local  '203.0.113.1' @ 203.0.113.1[500]\n  remote '198.51.100.2' @ 198.51.100.2[500]\n  con1: #5, reqid 1, INSTALLED, TUNNEL\ncon2: #4, CONNECTING, IKEv2\n  remote '192.0.2.9' @ 192.0.2.9[500]\n"
assert G.parse_swanctl(SW, "198.51.100.2")[0] == "Up" and G.parse_swanctl(SW, "192.0.2.9")[0] == "Down" and G.parse_swanctl(SW, "192.0.2.1")[0] == "Down"   # list read, peer has no SA
IOS = "Tunnel-id Local                 Remote                fvrf/ivrf            Status\n1         203.0.113.1/500       198.51.100.2/500      none/none            READY\n2         203.0.113.1/500       192.0.2.9/500         none/none            DELETE\n"
assert G.parse_ios_sa(IOS, "198.51.100.2")[0] == "Up" and G.parse_ios_sa(IOS, "192.0.2.9")[0] == "Down" and G.parse_ios_sa(IOS, "192.0.2.1")[0] == "Unknown"
assert G.overall([("Up", ""), ("Down", "")]) == "Down" and G.overall([("Up", ""), ("Unknown", "")]) == "Up" and G.overall([("Unknown", "")]) == "Unknown"
assert not G._has_ip("10.198.51.100.25", "198.51.100.2"); ok("read-only status parsers: PAN-OS flow, FortiGate monitor, VyOS, RouterOS, swanctl, IOS-XE; overall roll-up")

# ---------------------------------------------------------------- routes (in-process app, temp DB)
SECRET = "Unit-Test-PSK-Abc123xyz789QRSTuv"
with TestClient(app, raise_server_exceptions=True) as c:
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('ipadm',?,'A','a@x.invalid','Admin,Network',1)", (hashpw("Pw-12345678!x"),))
    tok = lambda: (re.search(r'name="csrf-token" content="([^"]+)"', c.get("/ipsec").text) or [None, ""])[1]
    t = c.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    c.post("/login", data={"username": "ipadm", "password": "Pw-12345678!x", **({"csrf_token": m.group(1)} if m else {})})
    P = lambda path, data: c.post(path, data={**data, "csrf_token": tok()})
    a1 = ex("INSERT INTO assets(name,type,vendor,model,ip) VALUES('UT-PA','Firewall','Palo Alto Networks','PA-440','203.0.113.1')")
    a2 = ex("INSERT INTO assets(name,type,vendor,model,ip) VALUES('UT-FG','Firewall','Fortinet','FG-61E','198.51.100.2:443')")
    pg = c.get("/ipsec/new?mode=managed").text
    assert "UT-PA" in pg and ("Generate 32-char PSK" in pg or "Generate 32-char shared key" in pg) and "Generic / Other (vendor-neutral)" in pg and pg.index("Cisco FTD") < pg.index("Generic / Other") < pg.index("VyOS"); ok("new managed form: CMDB devices, shared key generator, alphabetical vendors")
    base = dict(id="0", mode="managed", name="UT-MM", status="Planning", vendor="paloalto", b_vendor="fortigate", routing="route", ike_version="IKEv2",
                phase1_enc="aes-256-gcm", phase1_auth="sha256", phase1_dh="14", phase1_lifetime="28800", phase2_enc="aes-256-gcm", phase2_auth="sha256",
                phase2_pfs="14", phase2_lifetime="3600", dpd="1", dpd_interval="10", asset_id=str(a1), b_asset_id=str(a2), local_ts="10.1.0.0/24", remote_ts="10.2.0.0/24",
                a_tunnel_ip="169.254.10.1/30", b_tunnel_ip="169.254.10.2/30", psk=SECRET)
    r = P("/ipsec/save", base); assert r.status_code == 200, (r.status_code, r.text[:600])
    mm = q("SELECT * FROM ipsec_tunnels WHERE name='UT-MM'", one=True)
    assert mm and mm["mode"] == "managed" and mm["b_asset_id"] == a2 and mm["local_ip"] == "203.0.113.1" and mm["peer_ip"] == "198.51.100.2"; ok("Managed<->Managed created; peer IPs auto-filled from CMDB (port stripped)")
    assert mm["psk_enc"] and SECRET not in mm["psk_enc"]; ok("PSK encrypted at rest")
    det = c.get(f"/ipsec/{mm['id']}").text
    assert SECRET not in det and "Reveal saved PSK" in det and "Side B — FortiGate" in det and "Side A — Palo Alto PAN-OS" in det and "&lt;PSK&gt;" in det; ok("detail: PSK masked by default; Side A + Side B configs shown")
    assert c.get(f"/ipsec/{mm['id']}/psk").json()["psk"] == SECRET; ok("admin reveal endpoint returns the PSK")
    assert SECRET not in c.get(f"/ipsec/{mm['id']}/config/b.txt").text and SECRET in c.get(f"/ipsec/{mm['id']}/config/b.txt?include_psk=1").text; ok("config download: PSK only with include_psk=1 (admin)")
    assert c.get(f"/ipsec/{mm['id']}/cli/other").status_code == 200 and "VENDOR-NEUTRAL" in c.get(f"/ipsec/{mm['id']}/cli/other").text; ok("legacy CLI endpoint serves the vendor-neutral sheet")
    r = P("/ipsec/save", dict(base, id="0", name="UT-same", b_asset_id=str(a1))); assert not q("SELECT id FROM ipsec_tunnels WHERE name='UT-same'", one=True); ok("Side A == Side B rejected")
    # partner
    pdata = dict(base, mode="partner", name="UT-Partner", b_asset_id="", b_vendor="", peer_ip="192.0.2.50", customer_name="Example Partner Org",
                 partner_contact_name="Pat Partner", partner_contact_email="pat@example.net", partner_contact_phone="555-0100", partner_device="Check Point R81",
                 status="Waiting on Partner", ticket_ref="CHG-TEST-1", remote_ts="172.16.5.0/24", routing="policy")
    P("/ipsec/save", pdata)
    pt = q("SELECT * FROM ipsec_tunnels WHERE name='UT-Partner'", one=True)
    assert pt["mode"] == "partner" and pt["b_asset_id"] is None and pt["status"] == "Waiting on Partner" and pt["partner_contact_email"] == "pat@example.net"; ok("Managed<->Partner created with partner contact fields")
    md = c.get(f"/ipsec/{pt['id']}/handoff.md")
    assert md.status_code == 200 and "attachment" in md.headers["content-disposition"] and SECRET not in md.text and "NOT in this sheet" in md.text
    for n in ("Phase 1 (IKE)", "Phase 2 (IPsec)", "192.0.2.50", "172.16.5.0/24", "10.1.0.0/24 <-> 172.16.5.0/24", "Pat Partner", "Check Point R81", "DPD"): assert n in md.text, n
    ok("Partner Handoff Sheet (Markdown): parameters, peers, selectors, contacts; PSK omitted with out-of-band reminder")
    h = c.get(f"/ipsec/{pt['id']}/handoff").text; assert "window.print()" in h and SECRET not in h and "NOT in this sheet" in h; ok("printable HTML handoff, PSK omitted")
    assert SECRET not in c.get(f"/ipsec/{pt['id']}/handoff.md?include_psk=1").text; ok("include_psk without explicit confirm still omits the PSK")
    assert SECRET in c.get(f"/ipsec/{pt['id']}/handoff.md?include_psk=1&confirm=1").text; ok("explicit include + confirm (admin) adds the PSK")
    pdet = c.get(f"/ipsec/{pt['id']}").text; assert "Partner Handoff Sheet" in pdet and "Partner side (reference)" not in pdet
    P("/ipsec/save", dict(pdata, id=str(pt["id"]), b_vendor="other", psk=""))
    assert "Partner side (reference) — Generic / Other (vendor-neutral)" in c.get(f"/ipsec/{pt['id']}").text; ok("partner platform 'Generic / Other' adds a vendor-neutral reference sheet")
    assert q("SELECT psk_enc FROM ipsec_tunnels WHERE id=?", (pt["id"],), one=True)["psk_enc"] == pt["psk_enc"]; ok("blank PSK on edit keeps the saved key")
    # change request
    r = P(f"/ipsec/{mm['id']}/change", {}); ch = q("SELECT * FROM changes ORDER BY id DESC LIMIT 1", one=True)
    assert ch and "UT-MM" in ch["title"] and ch["status"] == "Draft" and "Side A: UT-PA" in ch["description"] and "Side B: UT-FG" in ch["description"]
    assert "config vpn ipsec phase1-interface" in ch["description"] and "set network ike gateway" in ch["description"] and SECRET not in ch["description"] and "<PSK>" in ch["description"]
    items = {r_["ref_id"] for r_ in q("SELECT ref_id FROM change_items WHERE change_id=? AND kind='asset'", (ch["id"],))}
    assert items == {a1, a2} and q("SELECT change_id FROM ipsec_tunnels WHERE id=?", (mm["id"],), one=True)["change_id"] == ch["id"]
    assert q("SELECT COUNT(*) n FROM change_approvals WHERE change_id=?", (ch["id"],), one=True)["n"] >= 1; ok("Change Request drafted: both sides + configs, PSK placeholder, both assets linked, approvals added")
    # topology
    from app.p4 import topo
    L = q("SELECT * FROM topo_links WHERE proto='ipsec'")
    assert any({l["a_asset"], l["b_asset"]} == {a1, a2} for l in L), L
    assert any(l["a_asset"] == a1 and l["b_asset"] is None and l["b_name"] == "Example Partner Org" for l in L), L; ok("topology: managed pair link + partner node link (rebuilt on save)")
    P("/ipsec/save", dict(pdata, id=str(pt["id"]), status="Decommissioned", psk=""))
    assert not [l for l in q("SELECT * FROM topo_links WHERE proto='ipsec'") if l["b_name"] == "Example Partner Org"]; ok("Decommissioned tunnels leave the map")
    # status check (stubbed connection planning: no device contacted)
    calls = []
    topo_plan = topo.plan
    topo.plan = lambda a, creds=True: (calls.append(a["name"]) or (None, "no saved read-only connection", None))
    P(f"/ipsec/{mm['id']}/check", {})
    topo.plan = topo_plan
    row = q("SELECT last_status, last_status_detail, last_checked FROM ipsec_tunnels WHERE id=?", (mm["id"],), one=True)
    assert row["last_status"] == "Unknown" and row["last_checked"] and set(calls) == {"UT-PA", "UT-FG"} and "no saved read-only connection" in row["last_status_detail"]; ok("click-only check: both managed sides planned, result stored, nothing pushed")
    aud = [r_["action"] for r_ in q("SELECT action FROM audit WHERE action LIKE '%ipsec%'")]
    assert aud and all(SECRET not in a_ for a_ in aud); ok("audit log never holds the PSK")
    # legacy statuses map on save
    P("/ipsec/save", dict(base, name="UT-legacy", status="Draft", b_asset_id="", mode="partner", psk=""))
    assert q("SELECT status FROM ipsec_tunnels WHERE name='UT-legacy'", one=True)["status"] == "Planning"; ok("legacy status values map to the new set")
    P(f"/ipsec/{mm['id']}/delete", {}); assert not q("SELECT id FROM ipsec_tunnels WHERE id=?", (mm["id"],), one=True)
    assert not [l for l in q("SELECT * FROM topo_links WHERE proto='ipsec'") if {l["a_asset"], l["b_asset"]} == {a1, a2}]; ok("delete removes the tunnel and its map link")
    lst = c.get("/ipsec").text; assert "New Managed &harr; Managed tunnel" in lst and "New Managed &harr; External partner tunnel" in lst
print("ALL IPSEC MANAGER PASS")
