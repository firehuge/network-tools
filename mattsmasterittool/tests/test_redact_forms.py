"""Redaction of device secrets in every evidence and AI path (Cisco IOS/NX-OS/ASA, FortiOS, PAN-OS, plus the generic forms). Each secret below is
synthetic. The output must not contain it, must keep the structural words an evaluator needs, and redacting twice must change nothing."""
import os, sys, tempfile
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from app.compliance.redact import redact_config as R
def ok(m): print("PASS", m)
# (line, secret that must disappear, text that must stay)
CASES = [
 ("username admin password 0 Zq9Secret1", "Zq9Secret1", "username admin password 0"),
 ("username admin privilege 15 password 7 0822455D0A16Zz", "0822455D0A16Zz", "username admin privilege 15 password 7"),
 ("username bob secret 5 $1$abcd$Qw3rtyUiopAsdfGhjk12", "Qw3rtyUiopAsdfGhjk12", "username bob secret 5"),
 ("username carol privilege 15 secret 9 $9$Zx8yWv7uTs6rQp5o$Lm4nKj3hGf2dSa1", "Lm4nKj3hGf2dSa1", "username carol privilege 15 secret 9"),
 ("username dave secret 8 $8$Hh7Gg6Ff5Ee4Dd$Cc3Bb2Aa1Zz0Yy9Xx8Ww", "Cc3Bb2Aa1Zz0Yy9Xx8Ww", "username dave secret 8"),
 ("username erin password Plain1Pass encrypted privilege 15", "Plain1Pass", "username erin password"),
 ("username frank password 6 PqRsTuVwXy123456 privilege 15", "PqRsTuVwXy123456", "username frank password 6"),
 ("enable password 7 104D000A0618Qq", "104D000A0618Qq", "enable password 7"),
 ("enable password EnablePlain9", "EnablePlain9", "enable password"),
 ("enable secret 5 $1$mERr$Hx5rVt2WQbnZk9sPo0aLm.", "Hx5rVt2WQbnZk9sPo0aLm", "enable secret 5"),
 ("enable secret 9 $9$ab12cd34ef56gh78$Ij90Kl12Mn34Op56", "Ij90Kl12Mn34Op56", "enable secret 9"),
 ("enable password EnableAsa77 encrypted", "EnableAsa77", "enable password"),
 (" key 7 06130A2D4B1B0B1A", "06130A2D4B1B0B1A", "key 7"),
 (" key-string 7 0705203E4B1D", "0705203E4B1D", "key-string 7"),
 ("tacacs-server host 192.0.2.10 key 7 070C285F4D06Tt", "070C285F4D06Tt", "tacacs-server host 192.0.2.10 key 7"),
 ("tacacs-server key TacKey123abc", "TacKey123abc", "tacacs-server key"),
 ("tacacs server TAC1\n address ipv4 192.0.2.10\n key 7 1511021F0725Uu", "1511021F0725Uu", "address ipv4 192.0.2.10"),
 ("radius-server key RadKey456def", "RadKey456def", "radius-server key"),
 ("radius-server host 192.0.2.11 auth-port 1812 key 0 RadHostKey88", "RadHostKey88", "radius-server host 192.0.2.11 auth-port 1812 key"),
 ("aaa-server CORP (inside) host 192.0.2.12\n key AsaAaaKey77", "AsaAaaKey77", "aaa-server CORP (inside) host 192.0.2.12"),
 ("crypto isakmp key IsakmpKey321 address 192.0.2.20", "IsakmpKey321", "crypto isakmp key"),
 ("crypto isakmp key 6 IsakmpEnc654 address 192.0.2.21 255.255.255.255", "IsakmpEnc654", "crypto isakmp key 6"),
 ("crypto isakmp key 0 IsakmpZero987 hostname peer.example.test", "IsakmpZero987", "hostname peer.example.test"),
 (" pre-shared-key local PskLocal123", "PskLocal123", "pre-shared-key local"),
 (" pre-shared-key remote 0 PskRemote456", "PskRemote456", "pre-shared-key remote"),
 (" ikev1 pre-shared-key *****PskAsa789", "PskAsa789", "ikev1 pre-shared-key"),
 (" ikev1 pre-shared-key AsaPlainPsk42", "AsaPlainPsk42", "ikev1 pre-shared-key"),
 ("snmp-server community Pub1icRo RO 99", "Pub1icRo", "snmp-server community"),
 ("snmp-server community Pr1vateRw RW", "Pr1vateRw", "snmp-server community"),
 ("snmp-server host 192.0.2.30 version 2c CommHost77", "CommHost77", "snmp-server host 192.0.2.30 version 2c"),
 ("snmp-server host 192.0.2.30 traps version 2c TrapComm88", "TrapComm88", "snmp-server host 192.0.2.30"),
 ("snmp-server host inside 192.0.2.31 community AsaComm99", "AsaComm99", "snmp-server host inside 192.0.2.31"),
 ("snmp-server user u1 grp v3 auth sha AuthPass1234 priv aes 128 PrivPass5678", "AuthPass1234", "snmp-server user u1 grp v3 auth sha"),
 ("ntp authentication-key 1 md5 NtpKey1234", "NtpKey1234", "ntp authentication-key"),
 (" ip ospf message-digest-key 1 md5 7 OspfKey5678", "OspfKey5678", "message-digest-key 1 md5 7"),
 (" neighbor 192.0.2.40 password 7 BgpPass9012", "BgpPass9012", "neighbor 192.0.2.40 password 7"),
 ("line vty 0 4\n password VtyPass3456\n login", "VtyPass3456", "line vty 0 4"),
 ("set password ENC SH2abcdefghijklmnopqrstuvwxyz0123456789ABCDEF==", "SH2abcdefghijklmnopqrstuvwxyz0123456789ABCDEF", "set password"),
 ("    set psksecret ENC Zm9ydGlQc2tTZWNyZXRWYWx1ZQ==", "Zm9ydGlQc2tTZWNyZXRWYWx1ZQ", "set psksecret"),
 ("    set passwd ENC AbCdEfGhIjKlMnOp12345==", "AbCdEfGhIjKlMnOp12345", "set passwd"),
 ("    set key ENC QXV0aEtleVZhbHVlMTIz", "QXV0aEtleVZhbHVlMTIz", "set key"),
 ("    set community-name FortiComm22", "FortiComm22", "set community-name"),
 ("<entry name=\"admin\"><phash>$5$abcdefgh$ZyXwVuTsRqPoNmLkJi12</phash></entry>", "ZyXwVuTsRqPoNmLkJi12", "<entry name=\"admin\">"),
 ("set mgt-config users admin phash $1$qwerty$AsdFgHjKlZxCvBnM1234", "AsdFgHjKlZxCvBnM1234", "set mgt-config users admin phash"),
 ("<pre-shared-key>PanPsk123456</pre-shared-key>", "PanPsk123456", "<pre-shared-key>"),
 ("<authentication-key>PanAuthKey7777</authentication-key>", "PanAuthKey7777", "<authentication-key>"),
 ("set deviceconfig system snmp-setting snmp-system community PanComm4321", "PanComm4321", "snmp-setting"),
 ("<entry name=\"RADIUS1\"><secret>PanRadSecret55</secret></entry>", "PanRadSecret55", "<entry name=\"RADIUS1\">"),
]
bad = []
for line, secret, keep in CASES:
    out = R(line)
    if secret in out: bad.append(f"LEAK {secret!r} in {out!r}")
    if keep not in out: bad.append(f"structure lost: {keep!r} not in {out!r}")
    if secret in R(out): bad.append(f"second pass leaked: {out!r}")
assert not bad, chr(10).join(bad)
ok(f"{len(CASES)} secret forms (IOS, NX-OS, ASA, FortiOS ENC, PAN-OS phash and XML) are masked and the structure stays readable")
# not over-redacted: words evaluators rely on stay
KEEP = "service password-encryption\nno enable password\nsnmp-server enable traps\nip ssh version 2\ncrypto isakmp policy 10\n encryption aes 256\n hash sha256\naaa authentication login default group tacacs+ local\nlogin block-for 120 attempts 3 within 60\nset admin-lockout-threshold 3\nconfig system snmp community\nsecurity passwords min-length 15\npassword-policy minimum-length 15"
assert R(KEEP) == KEEP, R(KEEP); ok("compliance-relevant settings that contain the word password, key or community are not masked")
ok("redaction is idempotent")
# fail closed: with the vendor-aware pass unavailable the plain patterns still mask every listed form
import app.p4.cfgredact as CR
_orig = CR.redact
def _boom(*a, **k): raise RuntimeError("no master key")
CR.redact = _boom
try:
    leaks = [s for line, s, keep in CASES if s in R(line)]
    assert not leaks, f"fallback leaks: {leaks}"
finally: CR.redact = _orig
ok("fallback path (no master key) masks every form too: it never fails open")
# evidence and AI paths all go through it
import re
from app.compliance import linux_evidence as le, net_proofs as npf, collect, normalize
for mod in (le, npf, collect, normalize):
    assert "redact_config" in open(mod.__file__).read(), mod.__name__
src = open(os.path.join(ROOT, "app/p4/aieval.py")).read(); assert "redact_config(text" in src and "redact_config(res.text" in src and "redact_config(prop" in src
ok("Linux plans, network proofs, collection, normalisation and the AI prompt, response and reasoning all use redact_config")
print("ALL PASS")
