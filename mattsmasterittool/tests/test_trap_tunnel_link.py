"""/monitoring/traps tunnel links: a tunnel trap links only to the tunnel it names (exact name, or a PAN-OS gateway name the
trap receiver explicitly mapped to that tunnel). It never falls back to another tunnel on the same firewall. RFC 5737 addresses."""
import os, sys, tempfile, pathlib
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4", "ITOPS_TRAPS"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
_c = TestClient(app); _c.__enter__()
from app.db import ex, q
from app.p4.ipsec import trap_tunnel_matches
def ok(m): print("PASS", m)
ADM = {"username": "admin", "is_platform_admin": True, "group_list": ["Admin"]}

fw = ex("INSERT INTO assets(name, ip, type, status, org_id) VALUES('trap-fw','192.0.2.80','Firewall','up',1)")
other = ex("INSERT INTO assets(name, ip, type, status, org_id) VALUES('trap-fw2','192.0.2.81','Firewall','up',1)")
t_fips = ex("INSERT INTO ipsec_tunnels(org_id, asset_id, name, status, peer_ip, mode) VALUES(1,?,'ITM-FIPS','Active','198.51.100.6','partner')", (fw,))
t_other = ex("INSERT INTO ipsec_tunnels(org_id, asset_id, name, status, peer_ip, mode) VALUES(1,?,'OTHER-TUN','Active','198.51.100.7','partner')", (other,))

def trap(summary, aid=fw, vb=""):
    return ex("INSERT INTO snmp_traps(ts, asset_id, src_ip, trap_oid, name, family, state, severity, summary, varbinds) VALUES(datetime('now'),?,?,?,?,?,?,?,?,?)",
              (aid, "192.0.2.80", "1.3.6.1.4.1.25461.2.1.3.2.0.1747", "pan", "ipsec", "problem", "critical", summary, vb))

gw = trap("IPsec tunnel down: MMIT-JNP-GW")
named = trap("IPsec tunnel down: ITM-FIPS")
prefix = trap("IPsec tunnel down: ITM-FIPS-2")
ip_only = trap("IPsec SA deleted for peer 198.51.100.6")
rows = q("SELECT * FROM snmp_traps ORDER BY id")
m = trap_tunnel_matches(ADM, rows)
assert gw not in m, m; ok("a trap naming MMIT-JNP-GW (not in the IPsec inventory) gets no tunnel link, not the firewall's ITM-FIPS")
assert m.get(named) == (t_fips, "ITM-FIPS"), m; ok("a trap naming ITM-FIPS links to ITM-FIPS")
assert prefix not in m, m; ok("ITM-FIPS-2 is not an exact match for ITM-FIPS")
assert ip_only not in m, m; ok("a peer IP alone is not a tunnel-name match")

# explicit PAN-OS mapping: gateway name paired with the tunnel name by the trap receiver
ex("CREATE TABLE IF NOT EXISTS snmp_trap_pan_alias(asset_id INTEGER, name TEXT, canon TEXT, PRIMARY KEY(asset_id, name))")
ex("INSERT INTO snmp_trap_pan_alias(asset_id, name, canon) VALUES(?,?,?)", (fw, "ITM-FIPS", "MAPPED-GW"))
gw2 = trap("IPsec key delete: MAPPED-GW")
m = trap_tunnel_matches(ADM, q("SELECT * FROM snmp_traps ORDER BY id"))
assert m.get(gw2) == (t_fips, "ITM-FIPS"), m; ok("an explicitly mapped gateway name (MAPPED-GW -> ITM-FIPS) links to ITM-FIPS")
ex("INSERT INTO snmp_trap_pan_alias(asset_id, name, canon) VALUES(?,?,?)", (fw, "MMIT-JNP-TUN", "MMIT-JNP-GW"))
m = trap_tunnel_matches(ADM, q("SELECT * FROM snmp_traps ORDER BY id"))
assert gw not in m, m; ok("a gateway mapped only to a tunnel that is not in the inventory still gets no link")

# two tunnels on the firewall: still only exact
t2 = ex("INSERT INTO ipsec_tunnels(org_id, asset_id, name, status, peer_ip, mode) VALUES(1,?,'MMIT-JNP-TUN','Active','198.51.100.8','partner')", (fw,))
m = trap_tunnel_matches(ADM, q("SELECT * FROM snmp_traps ORDER BY id"))
assert m.get(gw) == (t2, "MMIT-JNP-TUN"), m; ok("once MMIT-JNP-TUN is listed and MMIT-JNP-GW is mapped to it, the gateway trap links to MMIT-JNP-TUN")

# page
from app.p4 import snmptraps
assert "tunnel not in IPsec inventory" in open(ROOT / "app/templates/snmp_traps.html").read(); ok("template shows the neutral note when there is no match")
print("ALL TRAP TUNNEL LINK PASS")
