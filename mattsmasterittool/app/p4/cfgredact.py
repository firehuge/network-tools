"""Vendor-aware redaction of device configuration text (NIST IA-5(1)(h), SC-28, AC-6).

Stored backups keep the raw text (restore, drift and hardening checks need it). Everything shown, downloaded, diffed or exported goes through
redact() by default; the raw text is for administrators only (see netcfg.raw_allowed) and every raw read is audited.

A redacted value becomes <redacted:xxxxxx>, where xxxxxx is a keyed HMAC of the secret (key derived from the instance master key). Two lines with the
same secret show the same marker and a changed secret shows a different one, so diffs still tell the reader a secret changed without revealing it,
and a guessed community string or password cannot be confirmed from the marker without the instance key."""
import hmac, hashlib, os, re

_KEY = None
def _key():
    """HMAC key for redaction markers. Pinned in the key directory (keyvault.redaction_key) so a master-key rotation does not change markers."""
    global _KEY
    if _KEY is None:
        from .. import keyvault
        _KEY = keyvault.redaction_key()
    return _KEY

def _mark(v):
    v = (v or "").strip().strip('"').strip("'")
    if v.startswith("<redacted:"): return v
    return "<redacted:" + hmac.new(_key(), v.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:6] + ">"

_S = r"[ \t]+"                     # same-line whitespace only
_PAM = r"(?!(?:required|requisite|sufficient|optional|include|substack)(?:[ \t]|$)|\[)"   # "password requisite pam_pwquality.so" (Linux PAM): the control word is syntax, not a secret (B-64 Linux)
_VAL = r"(?![\[\]{};]+(?:[ \t\r\n]|$))(\"[^\"\n]*\"|'[^'\n]*'|\S+)"   # a value of only brackets/braces/semicolons is syntax, not a secret (Junos "[ tacplus password ]")
_I = re.I | re.M
_WPA_VAL = r"(\"[^\"\n]*\"|'[^'\n]*'|(?:(?!<redacted:)\S)+)"   # quoted value, or an unquoted one up to whitespace (a marker already there is kept as is)
# (pattern, group index that holds the secret); group 1 is the kept prefix
_LINE = [
    # --- PEM private keys (multi-line)
    (re.compile(r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)(.*?)(-----END [A-Z0-9 ]*PRIVATE KEY-----)", re.S), "pem"),
    # --- Cisco IOS / NX-OS / ASA / Arista: secret|password [level n] [0|5|7|8|9] value, enable, username, line, ppp, ospf, bgp neighbor, etc.
    (re.compile(r"(\b(?:enable" + _S + r")?(?:secret|password)" + _S + r"(?:level" + _S + r"\d+" + _S + r")?(?:ENC" + _S + r")?(?:\d" + _S + r")?)" + _PAM + _VAL, _I), 2),   # _PAM: not a Linux PAM stack line
    (re.compile(r"(\b(?:key-string|authentication-key|message-digest-key" + _S + r"\d+" + _S + r"md5|ntp" + _S + r"authentication-key" + _S + r"\d+" + _S + r"md5|isakmp" + _S + r"key|(?:radius|tacacs)(?:-server)?(?:" + _S + r"host" + _S + r"\S+)?" + _S + r"key)" + _S + r"(?:\d" + _S + r")?)" + _VAL, _I), 2),
    (re.compile(r"(\bsnmp(?:-server)?" + _S + r"community" + _S + r"(?:[067]" + _S + r")?)" + _VAL, _I), 2),   # optional encryption type 0/6/7 before the string
    (re.compile(r"(\bsnmp-server" + _S + r"user" + _S + r"\S+" + _S + r"\S+" + _S + r"(?:v3" + _S + r")?(?:auth" + _S + r"\S+" + _S + r"))" + _VAL, _I), 2),
    (re.compile(r"(\bpriv" + _S + r"(?:\S+" + _S + r")?(?:\d+" + _S + r")?)" + _VAL, _I), 2),
    (re.compile(r"(\b(?:authentication|encryption)-(?:password|key)" + _S + r")" + _VAL, _I), 2),
    # --- Cisco named TACACS/RADIUS server blocks: an indented key line
    (re.compile(r"(^[ \t]+key" + _S + r"(?:\d" + _S + r")?)(?!\d+\s*$)" + _VAL, _I), 2),   # 'key 1' inside a key chain is an id, not a secret
    # --- Junos / VyOS / F5 tmsh: encrypted-password "..", authentication-key, secret, ascii-text/hexadecimal, pre-shared-secret, passphrase, community-name, ...
    (re.compile(r"(\b(?:encrypted-password|plaintext-password|authentication-key|auth-password-encrypted|priv-password-encrypted|auth-password|privacy-password|shared-secret|pre-shared-secret|passphrase|community-name|prv-key|ascii-text|hexadecimal)" + _S + r")" + _VAL, _I), 2),
    # --- FortiGate: set password|passwd|psksecret|secret|key|... [ENC] value
    (re.compile(r"(^[ \t]*set" + _S + r"(?:password|passwd|psksecret|secret|key|auth-pwd|priv-pwd|auth-password|priv-password|sso-password|ppk-secret|token|passphrase|private-key|api-key|ldap-password|server-secret|radius-secret|certificate-key|psk|pre-shared-key|community-name|authentication-key)" + _S + r"(?:ENC" + _S + r")?)" + _VAL, _I), 2),
    # --- pre-shared-key (Junos 'pre-shared-key ascii-text X', Palo Alto set-form 'pre-shared-key key X', Cisco keyring 'pre-shared-key X')
    (re.compile(r"(\bpre-shared-key" + _S + r"(?:(?:ascii-text|hexadecimal|key|local|remote)" + _S + r")?(?:\d" + _S + r")?)" + _VAL, _I), 2),
    # --- Palo Alto set-form and XML
    (re.compile(r"(\b(?:phash|auth-password|priv-password|shared-secret|community-string)" + _S + r")" + _VAL, _I), 2),
    (re.compile(r"(<(?:phash|password|passwd|secret|key|pre-shared-key|private-key|passphrase|community|community-string|auth-password|priv-password|api-key|ssh-key|shared-secret|bcrypt-hash|md5-hash|sha512-hash|passwordhash|prv|rocommunity|rwcommunity|authkey|privkey|psk)(?![\w-])[^>]*>)([^<]+)(</)", _I | re.S), 2),
    # --- MikroTik key=value
    (re.compile(r"(\b(?:password|secret|preshared-key|authentication-password|encryption-password|private-key-passphrase|passphrase|auth-key|priv-key|key)=)" + _VAL, _I), 2),
    # --- generic key=value / key: value
    (re.compile(r"(\b(?:password|passwd|secret|api[_-]?key|token|psk|private[_-]?key)\s*[:=]\s*)" + _VAL, _I), 2),
    # --- wpa_supplicant / hostapd / NetworkManager key files: wpa_passphrase=.., wpa_psk=.., psk=.. (quoted or unquoted; 'psk' alone is already covered above)
    (re.compile(r"((?<![\w-])(?:wpa[_-]?passphrase|wpa[_-]?psk|psk)[ \t]*=[ \t]*)" + _WPA_VAL, _I), 2),
]
# crypt-style hashes and Junos $9$ anywhere on a line
_HASH = re.compile(r"\$(?:1|2[aby]?|5|6|8|9|y)\$[^\s\"';<>]+")

def _sub(rx, kind, text):
    if kind == "pem": return rx.sub(lambda m: m.group(1) + " " + _mark(m.group(2)) + " " + m.group(3), text)
    return rx.sub(lambda m: m.group(1) + _mark(m.group(kind)) + (m.group(3) if m.lastindex and m.lastindex >= 3 else ""), text)

def redact(text, vendor=None):
    """Return text with secrets replaced by markers. Idempotent (a marker is not re-redacted)."""
    if not text: return text or ""
    out = text
    for rx, kind in _LINE:
        out = _sub(rx, kind, out)
    out = _HASH.sub(lambda m: _mark(m.group(0)), out)
    out = _contexts(out)
    out = _cert_hex(out)
    return out

def _already(v): return v.startswith("<redacted:")

_CERT_HDR = re.compile(r"^\s*certificate\s+(?:self-signed\s+|ca\s+|rollover\s+)?[0-9A-Fa-f]+\s*$|^\s*(?:certificate|hexdata)\s*$", re.I)
_HEXLINE = re.compile(r"^(\s*)([0-9A-Fa-f]{2,}(?:\s+[0-9A-Fa-f]{2,})*)(\s*(?:quit)?\s*)$")

def _cert_hex(text):
    """IOS 'crypto pki certificate chain' blocks: the hex lines between 'certificate ...' and 'quit' become one marker."""
    res, mode = [], False
    for line in text.split("\n"):
        st = line.strip()
        if mode:
            if st.lower() == "quit" or (st and not re.fullmatch(r"[0-9A-Fa-f\s]+(?:quit)?", st)):
                mode = False
                res.append(line); continue
            m = _HEXLINE.match(line)
            if m and not st.lower().startswith("<redacted"):
                res.append(m.group(1) + _mark(m.group(2)) + (" quit" if st.lower().endswith("quit") else "")); continue
            res.append(line); continue
        res.append(line)
        if _CERT_HDR.match(line): mode = True
    return "\n".join(res)

def _contexts(text):
    """Stateful rules where the secret is a bare name: FortiGate 'config system snmp community' blocks, Junos 'snmp { community X {', RouterOS '/snmp community'."""
    res, mode, ind = [], None, 0
    for line in text.split("\n"):
        s = line.strip(); cur = len(line) - len(line.lstrip())
        if mode == "forti":
            if s == "end" and cur <= ind: mode = None
            else:
                m = re.match(r"^(\s*set\s+name\s+)(\"[^\"]*\"|\S+)\s*$", line, re.I)
                if m and not _already(m.group(2).strip('"')): line = m.group(1) + _mark(m.group(2))
        elif mode == "junos":
            if s.startswith("}") and cur <= ind: mode = None
            else:
                m = re.match(r"^(\s*community\s+)(\"[^\"]*\"|[^\s{;]+)(\s*[{;].*)$", line)
                if m and not _already(m.group(2).strip('"')): line = m.group(1) + _mark(m.group(2)) + m.group(3)
        elif mode == "ros":
            if s.startswith("/"): mode = None
            else:
                line = re.sub(r"(\bname=)(\"[^\"]*\"|\S+)", lambda m: m.group(1) + (m.group(2) if _already(m.group(2)) else _mark(m.group(2))), line, count=1)
        if mode is None:
            if re.match(r"^\s*config\s+system\s+snmp\s+community\s*$", line, re.I): mode, ind = "forti", cur
            elif re.match(r"^\s*snmp\s*\{\s*$", line): mode, ind = "junos", cur
            elif re.match(r"^/snmp\s+community\s*$", line, re.I): mode = "ros"
            else:
                # Junos / VyOS set-form: set snmp community <name> ...
                line = re.sub(r"(\bsnmp\s+community\s+)(\"[^\"]*\"|'[^']*'|[^\s{;]+)", lambda m: m.group(1) + (m.group(2) if _already(m.group(2)) else _mark(m.group(2))), line, flags=re.I)
        res.append(line)
    return "\n".join(res)
