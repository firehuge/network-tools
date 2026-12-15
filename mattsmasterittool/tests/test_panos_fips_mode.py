"""PAN-09 FIPS-CC detection from show system info operational-mode (live PA-VM 11.1.6-h7 in FIPS-CC: the running config has no fips element).
Fixtures are synthetic, documentation addresses only (192.0.2.0/24)."""
import os, sys, tempfile
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.compliance.evaluate import evaluate_vendor_config
from app.p4 import panos

def ok(m): print("PASS", m)
def res(cfg): return {r.id: r.result for r in evaluate_vendor_config("paloalto", cfg)}

CFG = ('<response status="success"><result><config version="11.1.0"><devices><entry name="localhost.localdomain"><deviceconfig><system>'
       '<hostname>fw-doc</hostname><ip-address>192.0.2.10</ip-address>'
       '<service><disable-telnet>yes</disable-telnet><disable-http>yes</disable-http></service>'
       '<login-banner>Authorized use only</login-banner>'
       '<ssh><profiles><mgmt-profiles><server-profiles><entry name="Strong_SSH_Encryption"><kex><member>diffie-hellman-group14-sha1</member></kex>'
       '</entry></server-profiles></mgmt-profiles></profiles></ssh>'
       '</system></deviceconfig><vsys><entry name="vsys1"/></vsys></entry></devices>'
       '<shared><ssl-tls-service-profile><entry name="acr-test-fips"><certificate>doc-cert</certificate></entry>'
       '<entry name="acr-test-fips-prod"><certificate>doc-cert2</certificate></entry></ssl-tls-service-profile></shared>'
       '</config></result></response>\n' + "<!-- pad -->" * 600)
INFO_FIPS = '<response status="success"><result><system><hostname>fw-doc</hostname><ip-address>192.0.2.10</ip-address><serial>000000000000</serial><sw-version>11.1.6-h7</sw-version><operational-mode>fips-cc</operational-mode></system></result></response>'
INFO_NORMAL = INFO_FIPS.replace("fips-cc", "normal")
CLI_FIPS = "hostname: fw-doc\nip-address: 192.0.2.10\nsw-version: 11.1.6-h7\noperational-mode: fips-cc\n"

assert res(CFG)["PAN-09"] == "REVIEW"; ok("running config alone has no FIPS-CC marker: REVIEW, not MISSING (profile names containing 'fips' do not count)")
assert panos.operational_mode(INFO_FIPS) == "fips-cc" and panos.operational_mode(INFO_NORMAL) == "normal"; ok("operational-mode read from API XML")
assert panos.operational_mode(CLI_FIPS) == "fips-cc"; ok("operational-mode read from CLI 'show system info'")
assert panos.operational_mode("<response status='error'/>") == "" and panos.fips_supplement("") == ""; ok("unknown mode adds no supplement")
assert res(CFG + panos.fips_supplement(INFO_FIPS))["PAN-09"] == "MATCH"; ok("FIPS-CC box: PAN-09 MATCH once show system info is appended")
assert res(CFG + panos.fips_supplement(CLI_FIPS))["PAN-09"] == "MATCH"; ok("CLI show system info appended: PAN-09 MATCH")
assert res(CFG + panos.fips_supplement(INFO_NORMAL))["PAN-09"] == "MISSING"; ok("normal mode: PAN-09 stays MISSING")
assert res(CFG + "\noperational-mode: normal\n")["PAN-09"] == "MISSING"; ok("CLI normal mode is not a pass")
r = res(CFG + panos.fips_supplement(INFO_FIPS)); assert r["PAN-01"] == "MATCH" and r["PAN-02"] == "MATCH"; ok("other PAN rules unchanged by the supplement")
print("ALL PASS")
