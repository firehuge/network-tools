"""Vendor IPsec config generators for MMIT IPsec tunnels (0.30.0). Pure functions: no DB, no network.

Syntax follows the lab-proven patterns of the standalone IPSEC-Tunnel-Maker (kept as its own repo); MMIT renders a
smaller, form-driven subset. Output is copy-only: MMIT never pushes tunnel config to a device.
A side is a dict: label, vendor, ip (outside/peer IP), iface (outside interface), tunnel_if, tunnel_ip (CIDR, e.g. 169.254.10.1/30),
nets (list of CIDRs behind this side), local_id. The tunnel dict t carries the shared crypto/mode fields."""
import ipaddress, re, secrets, string
from ..safe_xml import safe_fromstring

# Alphabetical by label (what the dropdowns show). 'other' = vendor-neutral sheet for untested platforms.
VENDORS = {
    "ftd": "Cisco FTD",
    "iosxe": "Cisco IOS-XE",
    "fortigate": "FortiGate",
    "junos": "Juniper Junos (SRX / vSRX)",
    "other": "Generic / Other (vendor-neutral)",
    "mikrotik": "MikroTik",
    "paloalto": "Palo Alto PAN-OS",
    "pfsense": "pfSense",
    "vyos": "VyOS",
}
VENDOR_ORDER = sorted(VENDORS, key=lambda k: VENDORS[k].lower())
ENCS = ("aes-128-cbc", "aes-128-gcm", "aes-256-cbc", "aes-256-gcm")
INTEGS = ("sha256", "sha384", "sha512")
DHS = ("14", "15", "16", "19", "20", "21")
MODES = ("policy", "route")
MODE_LABEL = {"policy": "Policy-based (traffic selectors)", "route": "Route-based (tunnel interface)"}
PSK_PLACEHOLDER = "<PSK>"
DEFAULT_IFACE = {"ftd": "outside", "iosxe": "GigabitEthernet1", "fortigate": "wan1", "junos": "ge-0/0/0.0", "mikrotik": "ether1", "other": "outside",
                 "paloalto": "ethernet1/1", "pfsense": "WAN", "vyos": "eth0"}
DEFAULT_TUN = {"ftd": "Tunnel1", "iosxe": "Tunnel10", "fortigate": "", "junos": "st0.0", "mikrotik": "", "other": "tunnel interface",
               "paloalto": "tunnel.10", "pfsense": "ipsec1", "vyos": "vti10"}


def gen_psk(n=32):
    """Strong random pre-shared key (letters + digits; no characters that need quoting on any CLI)."""
    al = string.ascii_letters + string.digits
    while True:
        k = "".join(secrets.choice(al) for _ in range(n))
        if any(c.islower() for c in k) and any(c.isupper() for c in k) and any(c.isdigit() for c in k): return k


def guess_vendor(asset):
    """Map a CMDB asset (vendor/model/name/os) to a generator key, '' when unknown."""
    s = " ".join(str((asset or {}).get(k) or "") for k in ("vendor", "model", "os_version", "name")).lower()
    for keys, v in ((("palo alto", "paloalto", "pan-os", "pa-"), "paloalto"), (("forti",), "fortigate"),
                    (("ftd", "firepower", "threat defense"), "ftd"), (("vyos",), "vyos"), (("mikrotik", "routeros", "chr"), "mikrotik"),
                    (("juniper", "junos", "srx", "vsrx"), "junos"), (("pfsense", "netgate"), "pfsense"), (("cisco", "ios-xe", "iosxe", "catalyst", "isr", "asr"), "iosxe")):
        if any(k in s for k in keys): return v
    return ""


def norm_enc(e, default="aes-256-gcm"):
    e = (e or "").strip().lower().replace("_", "-")
    if e in ENCS: return e
    m = re.match(r"aes-?(128|256)-?(gcm|cbc)?", e)
    if m: return f"aes-{m.group(1)}-{m.group(2) or 'cbc'}"
    return default


def norm_integ(i, default="sha256"):
    i = (i or "").strip().lower().replace("-", "")
    return i if i in INTEGS else default


def norm_dh(g, default="14"):
    g = re.sub(r"\D", "", str(g or ""))
    return g if g in DHS else default


def norm_life(v, default):
    try:
        n = int(str(v).strip())
        return n if 120 <= n <= 604800 else default
    except (TypeError, ValueError): return default


def is_gcm(e): return "gcm" in e
def bits(e): return 256 if "256" in e else 128


def crypto(t):
    """Normalized crypto for tunnel t -> dict (GCM ESP has no separate integrity)."""
    c = dict(p1_enc=norm_enc(t.get("phase1_enc")), p1_integ=norm_integ(t.get("phase1_auth")), p1_dh=norm_dh(t.get("phase1_dh")),
             p1_life=norm_life(t.get("phase1_lifetime"), 28800), p2_enc=norm_enc(t.get("phase2_enc")), p2_integ=norm_integ(t.get("phase2_auth")),
             p2_pfs=norm_dh(t.get("phase2_pfs")), p2_life=norm_life(t.get("phase2_lifetime"), 3600))
    c["ikev"] = 1 if str(t.get("ike_version") or "").upper().endswith("1") else 2
    c["dpd"] = str(t.get("dpd") if t.get("dpd") is not None else "1") not in ("0", "", "False", "false", "off")
    c["dpd_int"] = max(2, min(300, int(re.sub(r"\D", "", str(t.get("dpd_interval") or "")) or 10)))
    c["mode"] = t.get("routing") if t.get("routing") in MODES else "route"
    return c



def _auth(t, side, peer):
    """Normalize IKE auth settings: 'psk' (default) or 'certificate' (lab/internal CA, never DC)."""
    m = (t.get("auth_method") or "psk").strip().lower()
    is_cert = m in ("cert", "certificate", "rsa-sig", "rsa-signatures", "pki")
    ca = (t.get("ca_profile") or side.get("ca_profile") or "MMIT-LAB-CA").strip()
    lcert = (side.get("local_cert") or t.get("local_cert") or f"{safe(side.get('label') or 'local', 20)}-ike-cert").strip()
    pdn = (peer.get("cert_dn") or t.get("peer_cert_dn") or "").strip()
    return {"method": "certificate" if is_cert else "psk", "is_cert": is_cert, "ca_profile": ca, "local_cert": lcert, "peer_dn": pdn}


def nets(v):
    """'10.1.0.0/16, 10.2.0.0/24' -> ['10.1.0.0/16', '10.2.0.0/24'] (host bits cleared; junk dropped)."""
    out = []
    for x in re.split(r"[\s,;]+", v or "") if isinstance(v, str) else (v or []):
        try: n = str(ipaddress.ip_network(x.strip(), strict=False))
        except ValueError: continue
        if n not in out: out.append(n)
    return out


def _cidr(s):
    try: return ipaddress.ip_interface((s or "").strip())
    except ValueError: return None


def _mask(n): return str(ipaddress.ip_network(n, strict=False).netmask)
def _net(n): return str(ipaddress.ip_network(n, strict=False).network_address)
def _wc(n): return str(ipaddress.ip_network(n, strict=False).hostmask)
def _ip(s): return (s or "").split("/")[0].strip()


def safe(s, n=24):
    return (re.sub(r"[^A-Za-z0-9_-]+", "-", (s or "tunnel").strip()).strip("-") or "tunnel")[:n]


def stem(t): return "MMIT-" + safe(t.get("name"), 24)


def _pairs(side, peer):
    a = side.get("nets") or []
    b = peer.get("nets") or []
    return [(x, y) for x in a for y in b]


def _life_pan(s): return ("hours", s // 3600) if s % 3600 == 0 else ("minutes", s // 60) if s % 60 == 0 else ("seconds", s)


def header(t, side, peer, vendor, comment="#"):
    return [f"{comment} {VENDORS.get(vendor, vendor)} - IPsec tunnel '{t.get('name')}' side {side.get('label') or '?'} -> {peer.get('label') or peer.get('ip') or '?'}",
            f"{comment} Generated by MMIT (copy-only; not pushed by MMIT). Review before applying; take a config backup first."]


# ---------------------------------------------------------------- Palo Alto PAN-OS
def render_paloalto(t, side, peer, psk):
    c, s = crypto(t), stem(t)
    tif = side.get("tunnel_if") or DEFAULT_TUN["paloalto"]
    gw, tun, ikp, ipp = f"{s}-GW", f"{s}-TUN", f"{s}-IKE", f"{s}-IPSEC"
    pi = _ip(peer.get("ip")) or "PEER_IP"
    L = header(t, side, peer, "paloalto") + ["# Paste in configure mode (single vsys / virtual router 'default'; on PAN-OS 11+ Advanced Routing use the logical-router equivalent)."]
    S = lambda x: L.append("set " + x)
    S(f"network ike crypto-profiles ike-crypto-profiles {ikp} dh-group group{c['p1_dh']}")
    S(f"network ike crypto-profiles ike-crypto-profiles {ikp} encryption {c['p1_enc']}")
    S(f"network ike crypto-profiles ike-crypto-profiles {ikp} hash {'non-auth' if is_gcm(c['p1_enc']) and c['ikev'] == 2 else c['p1_integ']}")
    u, n = _life_pan(c["p1_life"]); S(f"network ike crypto-profiles ike-crypto-profiles {ikp} lifetime {u} {n}")
    S(f"network ike crypto-profiles ipsec-crypto-profiles {ipp} esp encryption {c['p2_enc']}")
    S(f"network ike crypto-profiles ipsec-crypto-profiles {ipp} esp authentication {'none' if is_gcm(c['p2_enc']) else c['p2_integ']}")
    S(f"network ike crypto-profiles ipsec-crypto-profiles {ipp} dh-group group{c['p2_pfs']}")
    u, n = _life_pan(c["p2_life"]); S(f"network ike crypto-profiles ipsec-crypto-profiles {ipp} lifetime {u} {n}")
    tip = _cidr(side.get("tunnel_ip"))
    S(f"network interface tunnel units {tif}" + (f" ip {tip.with_prefixlen}" if tip else ""))
    S(f"network virtual-router default interface {tif}")
    S(f"zone {s[:31]}-VPN network layer3 {tif}")
    au = _auth(t, side, peer)
    if au["is_cert"]:
        S(f"network ike gateway {gw} authentication certificate local-certificate certificate-format-hash-and-url no")
        S(f"network ike gateway {gw} authentication certificate local-certificate name {au['local_cert']}")
        S(f"network ike gateway {gw} authentication certificate certificate-profile {au['ca_profile']}")
        if au["peer_dn"]:
            S(f"network ike gateway {gw} peer-id type dn id \"{au['peer_dn']}\"")
    else:
        S(f"network ike gateway {gw} authentication pre-shared-key key {psk}")
    S(f"network ike gateway {gw} protocol version {'ikev2' if c['ikev'] == 2 else 'ikev1'}")
    if c["ikev"] == 2:
        S(f"network ike gateway {gw} protocol ikev2 ike-crypto-profile {ikp}")
        S(f"network ike gateway {gw} protocol ikev2 dpd enable {'yes' if c['dpd'] else 'no'}")
        if c["dpd"]: S(f"network ike gateway {gw} protocol ikev2 dpd interval {c['dpd_int']}")
    else:
        S(f"network ike gateway {gw} protocol ikev1 ike-crypto-profile {ikp}")
        S(f"network ike gateway {gw} protocol ikev1 exchange-mode main")
        S(f"network ike gateway {gw} protocol ikev1 dpd enable {'yes' if c['dpd'] else 'no'}")
    S(f"network ike gateway {gw} protocol-common nat-traversal enable yes")
    S(f"network ike gateway {gw} local-address interface {side.get('iface') or DEFAULT_IFACE['paloalto']}")
    S(f"network ike gateway {gw} peer-address ip {pi}")
    S(f"network ike gateway {gw} local-id type ipaddr id {side.get('local_id') or _ip(side.get('ip')) or 'LOCAL_IP'}")
    S(f"network ike gateway {gw} peer-id type ipaddr id {peer.get('local_id') or pi}")
    S(f"network tunnel ipsec {tun} auto-key ike-gateway {gw}")
    S(f"network tunnel ipsec {tun} auto-key ipsec-crypto-profile {ipp}")
    S(f"network tunnel ipsec {tun} tunnel-interface {tif}")
    if c["mode"] == "policy":
        for i, (a, b) in enumerate(_pairs(side, peer), 1):
            S(f"network tunnel ipsec {tun} auto-key proxy-id PID-{i} local {a} remote {b} protocol any")
    ptip = _cidr(peer.get("tunnel_ip"))
    for i, b in enumerate(peer.get("nets") or [], 1):
        S(f"network virtual-router default routing-table ip static-route {s[:24]}-R{i} destination {b} interface {tif}" + (f" nexthop ip-address {ptip.ip}" if ptip and c["mode"] == "route" else ""))
    L.append(f"# Security policies: allow {', '.join(side.get('nets') or ['local nets'])} <-> {', '.join(peer.get('nets') or ['remote nets'])} between your LAN zone and {s[:31]}-VPN; allow IKE/ESP (udp 500/4500) from {pi} to the outside interface.")
    L.append("# Then: commit (Panorama-managed: put this in the template / device group and push from Panorama).")
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- FortiGate
def render_fortigate(t, side, peer, psk):
    c, s = crypto(t), stem(t)
    tun = (side.get("tunnel_if") or s)[:15]   # FortiOS phase1-interface names are limited to 15 characters
    p1 = f"aes{bits(c['p1_enc'])}gcm-prf{c['p1_integ']}" if is_gcm(c["p1_enc"]) else f"aes{bits(c['p1_enc'])}-{c['p1_integ']}"
    p2 = f"aes{bits(c['p2_enc'])}gcm" if is_gcm(c["p2_enc"]) else f"aes{bits(c['p2_enc'])}-{c['p2_integ']}"
    pi = _ip(peer.get("ip")) or "PEER_IP"
    L = header(t, side, peer, "fortigate") + [
        "config vpn ipsec phase1-interface", f'    edit "{tun}"', f'        set interface "{side.get("iface") or DEFAULT_IFACE["fortigate"]}"',
        f"        set ike-version {c['ikev']}"] + ([f"        set local-gw {_ip(side.get('ip'))}"] if _ip(side.get("ip")) else []) + [
        "        set peertype any", "        set net-device disable", f"        set proposal {p1}", f"        set dhgrp {c['p1_dh']}",
        f"        set keylife {c['p1_life']}", "        set nattraversal enable", f"        set dpd {'on-idle' if c['dpd'] else 'disable'}"] + (
        [f"        set dpd-retryinterval {c['dpd_int']}"] if c["dpd"] else []) + [
        f"        set remote-gw {pi}"] + (
        ['        set authmethod signature', f'        set certificate "{_auth(t, side, peer)["local_cert"]}"',
         f'        set peer "{_auth(t, side, peer)["ca_profile"]}"'] if _auth(t, side, peer)["is_cert"]
        else [f"        set psksecret {psk}"]) + ["    next", "end", "config vpn ipsec phase2-interface"]
    pairs = _pairs(side, peer) if c["mode"] == "policy" else []
    for i, sel in enumerate(pairs or [None], 1):
        nm = tun if len(pairs) <= 1 else f"{tun[:12]}-{i}"
        L += [f'    edit "{nm}"', f'        set phase1name "{tun}"', f"        set proposal {p2}", "        set pfs enable", f"        set dhgrp {c['p2_pfs']}",
              f"        set keylifeseconds {c['p2_life']}", "        set auto-negotiate enable"]
        if sel: L += [f"        set src-subnet {_net(sel[0])} {_mask(sel[0])}", f"        set dst-subnet {_net(sel[1])} {_mask(sel[1])}"]
        L.append("    next")
    L.append("end")
    tip, ptip = _cidr(side.get("tunnel_ip")), _cidr(peer.get("tunnel_ip"))
    if tip:
        L += ["config system interface", f'    edit "{tun}"', f"        set ip {tip.ip} 255.255.255.255"] + (
            [f"        set remote-ip {ptip.ip} {tip.netmask}"] if ptip else []) + ["        set allowaccess ping", "    next", "end"]
    if peer.get("nets"):
        L.append("config router static")
        for b in peer["nets"]: L += ["    edit 0", f"        set dst {_net(b)} {_mask(b)}", f'        set device "{tun}"', f'        set comment "{s}"', "    next"]
        L.append("end")
    L.append(f"# Firewall policies: add LAN -> {tun} and {tun} -> LAN policies for {', '.join(side.get('nets') or ['local nets'])} <-> {', '.join(peer.get('nets') or ['remote nets'])} (NAT disabled).")
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- Cisco IOS-XE
def render_iosxe(t, side, peer, psk):
    c, s = crypto(t), stem(t)
    pi, li = _ip(peer.get("ip")) or "PEER_IP", _ip(side.get("ip")) or "LOCAL_IP"
    iface = side.get("iface") or DEFAULT_IFACE["iosxe"]
    ike_enc = {"aes-256-gcm": "aes-gcm-256", "aes-128-gcm": "aes-gcm-128", "aes-256-cbc": "aes-cbc-256", "aes-128-cbc": "aes-cbc-128"}[c["p1_enc"]]
    esp = f"esp-gcm {bits(c['p2_enc'])}" if is_gcm(c["p2_enc"]) else f"esp-aes {bits(c['p2_enc'])} esp-{c['p2_integ']}-hmac"
    L = [f"! {x[2:]}" for x in header(t, side, peer, "iosxe")] + ["configure terminal"]
    if c["ikev"] == 2:
        au = _auth(t, side, peer)
        dpd_line = [f" dpd {c['dpd_int']} 3 on-demand"] if c["dpd"] else []
        if au["is_cert"]:
            L += [f"crypto ikev2 proposal {s}-PROP", f" encryption {ike_enc}", f" {'prf' if is_gcm(c['p1_enc']) else 'integrity'} {c['p1_integ']}", f" group {c['p1_dh']}", "!",
                  f"crypto ikev2 policy {s}-POL", f" match address local {li}", f" proposal {s}-PROP", "!",
                  f"! Pre-requisite: enroll PKI trustpoint {au['ca_profile']} against the lab CA (never AD/DC) with cert {au['local_cert']}.",
                  f"crypto ikev2 profile {s}-PROF",
                  (f" match identity remote any" if not au["peer_dn"] else f" match certificate {au['ca_profile']}-MAP"),
                  " identity local dn", " authentication remote rsa-sig", " authentication local rsa-sig",
                  f" pki trustpoint {au['ca_profile']}", f" lifetime {c['p1_life']}"] + dpd_line + ["!"]
        else:
            L += [f"crypto ikev2 proposal {s}-PROP", f" encryption {ike_enc}", f" {'prf' if is_gcm(c['p1_enc']) else 'integrity'} {c['p1_integ']}", f" group {c['p1_dh']}", "!",
                  f"crypto ikev2 policy {s}-POL", f" match address local {li}", f" proposal {s}-PROP", "!",
                  f"crypto ikev2 keyring {s}-KR", f" peer {s}-PEER", f"  address {pi}", f"  pre-shared-key {psk}", " !", "!",
                  f"crypto ikev2 profile {s}-PROF", f" match identity remote address {pi} 255.255.255.255", f" identity local address {li}",
                  " authentication remote pre-share", " authentication local pre-share", f" keyring local {s}-KR", f" lifetime {c['p1_life']}"] + dpd_line + ["!"]
    else:
        enc1 = f"aes {bits(c['p1_enc'])}"
        L += ["! IKEv1 (ISAKMP) cannot use GCM for Phase 1; AES-CBC with the chosen hash is rendered." if is_gcm(c["p1_enc"]) else "!",
              f"crypto isakmp policy 10", f" encryption {enc1}", f" hash {c['p1_integ']}", " authentication pre-share", f" group {c['p1_dh']}", f" lifetime {c['p1_life']}", "!",
              f"crypto isakmp key {psk} address {pi}"] + ([f"crypto isakmp keepalive {c['dpd_int']} 3 on-demand"] if c["dpd"] else []) + ["!"]
    L += [f"crypto ipsec transform-set {s}-TS {esp}", " mode tunnel", "!"]
    prof_line = [f" set ikev2-profile {s}-PROF"] if c["ikev"] == 2 else []
    if c["mode"] == "route":
        tun = side.get("tunnel_if") or DEFAULT_TUN["iosxe"]
        tip, ptip = _cidr(side.get("tunnel_ip")), _cidr(peer.get("tunnel_ip"))
        L += [f"crypto ipsec profile {s}-IPSEC", f" set transform-set {s}-TS", *prof_line, f" set pfs group{c['p2_pfs']}",
              f" set security-association lifetime seconds {c['p2_life']}", "!", f"interface {tun}", f" description {s} to {peer.get('label') or pi}"] + (
              [f" ip address {tip.ip} {tip.netmask}"] if tip else [" ip unnumbered " + iface]) + [
              f" tunnel source {iface}", " tunnel mode ipsec ipv4", f" tunnel destination {pi}", f" tunnel protection ipsec profile {s}-IPSEC", " no shutdown", "!"]
        for b in peer.get("nets") or []: L.append(f"ip route {_net(b)} {_mask(b)} {tun}" + (f" {ptip.ip}" if ptip else "") + f" name {s}")
    else:
        L.append(f"ip access-list extended {s}-ACL")
        for a, b in _pairs(side, peer): L.append(f" permit ip {_net(a)} {_wc(a)} {_net(b)} {_wc(b)}")
        L += ["!", f"crypto map {s}-MAP 10 ipsec-isakmp", f" set peer {pi}", f" set transform-set {s}-TS", *prof_line, f" set pfs group{c['p2_pfs']}",
              f" set security-association lifetime seconds {c['p2_life']}", f" match address {s}-ACL", "!", f"interface {iface}", f" crypto map {s}-MAP", "!",
              "! NAT exemption: deny these networks at the top of your 'ip nat inside source' ACL."]
    L += ["end", "! Save with 'write memory' after verifying (show crypto ikev2 sa / show crypto session)."]
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- VyOS
def render_vyos(t, side, peer, psk):
    c, s = crypto(t), stem(t)
    ve = {"aes-256-gcm": "aes256gcm128", "aes-128-gcm": "aes128gcm128", "aes-256-cbc": "aes256", "aes-128-cbc": "aes128"}
    pi, li = _ip(peer.get("ip")) or "PEER_IP", _ip(side.get("ip")) or "LOCAL_IP"
    ike, esp, ps = f"{s}-IKE", f"{s}-ESP", f"{s}-PSK"
    L = header(t, side, peer, "vyos") + ["configure"]
    S = lambda x: L.append("set " + x)
    S(f"vpn ipsec ike-group {ike} key-exchange ikev{c['ikev']}"); S(f"vpn ipsec ike-group {ike} lifetime {c['p1_life']}")
    S(f"vpn ipsec ike-group {ike} proposal 1 encryption {ve[c['p1_enc']]}"); S(f"vpn ipsec ike-group {ike} proposal 1 hash {c['p1_integ']}")
    S(f"vpn ipsec ike-group {ike} proposal 1 dh-group {c['p1_dh']}")
    if c["dpd"]:
        S(f"vpn ipsec ike-group {ike} dead-peer-detection action restart"); S(f"vpn ipsec ike-group {ike} dead-peer-detection interval {c['dpd_int']}")
        S(f"vpn ipsec ike-group {ike} dead-peer-detection timeout {c['dpd_int'] * 3}")
    S(f"vpn ipsec esp-group {esp} mode tunnel"); S(f"vpn ipsec esp-group {esp} lifetime {c['p2_life']}"); S(f"vpn ipsec esp-group {esp} pfs dh-group{c['p2_pfs']}")
    S(f"vpn ipsec esp-group {esp} proposal 1 encryption {ve[c['p2_enc']]}")
    if not is_gcm(c["p2_enc"]): S(f"vpn ipsec esp-group {esp} proposal 1 hash {c['p2_integ']}")
    S(f"vpn ipsec authentication psk {ps} id '{li}'"); S(f"vpn ipsec authentication psk {ps} id '{pi}'"); S(f"vpn ipsec authentication psk {ps} secret '{psk}'")
    S(f"vpn ipsec interface {side.get('iface') or DEFAULT_IFACE['vyos']}")
    P = f"vpn ipsec site-to-site peer {s}"
    S(f"{P} authentication mode pre-shared-secret"); S(f"{P} authentication local-id '{li}'"); S(f"{P} authentication remote-id '{pi}'")
    S(f"{P} connection-type initiate"); S(f"{P} ike-group {ike}"); S(f"{P} default-esp-group {esp}")
    S(f"{P} local-address '{li}'"); S(f"{P} remote-address '{pi}'")
    if c["mode"] == "route":
        vti = side.get("tunnel_if") or DEFAULT_TUN["vyos"]
        tip, ptip = _cidr(side.get("tunnel_ip")), _cidr(peer.get("tunnel_ip"))
        if tip: S(f"interfaces vti {vti} address '{tip.with_prefixlen}'")
        S(f"interfaces vti {vti} description '{s}'"); S(f"{P} vti bind {vti}"); S(f"{P} vti esp-group {esp}")
        for b in peer.get("nets") or []:
            S(f"protocols static route {b} next-hop {ptip.ip} interface {vti}" if ptip else f"protocols static route {b} interface {vti}")
    else:
        for i, (a, b) in enumerate(_pairs(side, peer), 1):
            S(f"{P} tunnel {i} local prefix {a}"); S(f"{P} tunnel {i} remote prefix {b}"); S(f"{P} tunnel {i} esp-group {esp}")
    L += ["commit", "save", "# Use 'commit-confirm 5' first if you manage this router over the same path."]
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- MikroTik RouterOS 7
EMPTY = '""'
ROS_DH = {"14": "modp2048", "15": "modp3072", "16": "modp4096", "19": "ecp256", "20": "ecp384", "21": "ecp521"}
def _ros_life(s): return f"{s // 3600}h" if s % 3600 == 0 else f"{s // 60}m" if s % 60 == 0 else f"{s}s"


def render_mikrotik(t, side, peer, psk):
    c, s = crypto(t), stem(t)
    pi, li = _ip(peer.get("ip")) or "PEER_IP", _ip(side.get("ip")) or "LOCAL_IP"
    ike_enc = f"aes-{bits(c['p1_enc'])}"
    L = header(t, side, peer, "mikrotik") + ["# RouterOS has no route-based IPsec interface: traffic is matched by IPsec policies (one per local/remote network pair)."]
    if is_gcm(c["p1_enc"]): L.append(f"# RouterOS IKE profiles have no GCM: Phase 1 uses {ike_enc} (CBC) with {c['p1_integ']}; make the peer match.")
    cm = f'comment="{s}"'
    L += [f"/ip ipsec profile add name={s}-PROF enc-algorithm={ike_enc} hash-algorithm={c['p1_integ']} dh-group={ROS_DH[c['p1_dh']]} lifetime={_ros_life(c['p1_life'])} nat-traversal=yes"
          + (f" dpd-interval={c['dpd_int']}s dpd-maximum-failures=3" if c["dpd"] else " dpd-interval=disable-dpd"),
          f"/ip ipsec peer add name={s}-PEER address={pi}/32 local-address={li} exchange-mode={'ike2' if c['ikev'] == 2 else 'main'} profile={s}-PROF send-initial-contact=yes {cm}",
          f'/ip ipsec identity add peer={s}-PEER auth-method=pre-shared-key secret="{psk}" my-id=address:{li} remote-id=address:{pi} generate-policy=no {cm}',
          f"/ip ipsec proposal add name={s}-PROP enc-algorithms={c['p2_enc']} auth-algorithms={EMPTY if is_gcm(c['p2_enc']) else c['p2_integ']} pfs-group={ROS_DH[c['p2_pfs']]} lifetime={_ros_life(c['p2_life'])}"]
    src, dst = list(side.get("nets") or []), list(peer.get("nets") or [])
    tip, ptip = _cidr(side.get("tunnel_ip")), _cidr(peer.get("tunnel_ip"))
    if c["mode"] == "route" and tip and ptip:
        L += [f'/interface bridge add name={s[:15]} {cm}', f"/ip address add address={tip.ip}/32 interface={s[:15]} {cm}"]
        src.insert(0, f"{tip.ip}/32"); dst.insert(0, f"{ptip.ip}/32")
    for a in src:
        for b in dst: L.append(f"/ip ipsec policy add peer={s}-PEER tunnel=yes src-address={a} dst-address={b} proposal={s}-PROP action=encrypt level=unique {cm}")
    for b in peer.get("nets") or []: L.append(f"/ip route add dst-address={b} gateway={pi} {cm}")
    L += [f"/ip firewall filter add chain=input protocol=udp dst-port=500,4500 src-address={pi} action=accept {cm}",
          f"/ip firewall filter add chain=input protocol=ipsec-esp src-address={pi} action=accept {cm}",
          f"/ip firewall nat add chain=srcnat action=accept ipsec-policy=out,ipsec {cm}",
          "# Move the accept rules above any drop / masquerade rules (/ip firewall filter move ...)."]
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- pfSense (GUI steps; no config CLI)
def render_pfsense(t, side, peer, psk):
    c, s = crypto(t), stem(t)
    pi = _ip(peer.get("ip")) or "PEER_IP"
    tip, ptip = _cidr(side.get("tunnel_ip")), _cidr(peer.get("tunnel_ip"))
    enc = lambda e: f"AES{bits(e)}-GCM (128-bit ICV)" if is_gcm(e) else f"AES {bits(e)} bits"
    L = header(t, side, peer, "pfsense") + ["# pfSense keeps IPsec in config.xml and has no configuration CLI: follow these GUI steps (VPN > IPsec).", "",
         "1. VPN > IPsec > Tunnels > Add P1",
         f"   Key Exchange version: IKEv{c['ikev']}; Internet Protocol: IPv4; Interface: {side.get('iface') or DEFAULT_IFACE['pfsense']}; Remote Gateway: {pi}",
         (f"   Authentication: Mutual RSA; My Certificate: {_auth(t, side, peer)['local_cert']}; Peer Certificate Authority: {_auth(t, side, peer)['ca_profile']}; My identifier: Distinguished name; Peer identifier: " + (_auth(t, side, peer)["peer_dn"] or "Distinguished name")
          if _auth(t, side, peer)["is_cert"]
          else f"   Authentication: Mutual PSK; My identifier: My IP address; Peer identifier: Peer IP address; Pre-Shared Key: {psk}"),
         f"   Phase 1 proposal: Encryption {enc(c['p1_enc'])}; Hash {c['p1_integ'].upper()}; PRF {c['p1_integ'].upper()}; DH group {c['p1_dh']}; Lifetime {c['p1_life']}",
         f"   NAT Traversal: Auto; Dead Peer Detection: {'enabled, delay ' + str(c['dpd_int']) + ' s, 5 failures' if c['dpd'] else 'disabled'}; Description: {s}", ""]
    if c["mode"] == "route":
        L += ["2. Show Phase 2 Entries > Add P2", f"   Mode: Routed (VTI); Local Address: {tip.ip if tip else 'TUNNEL_IP'}/{tip.network.prefixlen if tip else 30}; Remote Address: {ptip.ip if ptip else 'PEER_TUNNEL_IP'}",
              f"   Protocol ESP; Encryption {enc(c['p2_enc'])}; Hash {'(none, GCM)' if is_gcm(c['p2_enc']) else c['p2_integ'].upper()}; PFS key group {c['p2_pfs']}; Lifetime {c['p2_life']}", "",
              "3. Interfaces > Assignments: add the 'IPsec VTI' port for this tunnel, enable it (no IP config needed).",
              "4. System > Routing > Gateways: add a gateway on the VTI interface pointing at the peer tunnel address" + (f" {ptip.ip}" if ptip else "") + ".",
              "5. System > Routing > Static Routes: " + (", ".join(f"{b} via that gateway" for b in peer.get("nets") or []) or "add the remote networks via that gateway") + "."]
    else:
        for i, (a, b) in enumerate(_pairs(side, peer) or [("LOCAL_NET", "REMOTE_NET")], 2):
            L += [f"{i}. Show Phase 2 Entries > Add P2", f"   Mode: Tunnel IPv4; Local Network: {a}; Remote Network: {b}",
                  f"   Protocol ESP; Encryption {enc(c['p2_enc'])}; Hash {'(none, GCM)' if is_gcm(c['p2_enc']) else c['p2_integ'].upper()}; PFS key group {c['p2_pfs']}; Lifetime {c['p2_life']}"]
    L += ["", f"Firewall: Firewall > Rules > WAN allow UDP 500/4500 and ESP from {pi}; Firewall > Rules > IPsec (or the VTI tab) allow {', '.join(peer.get('nets') or ['remote nets'])} -> {', '.join(side.get('nets') or ['local nets'])}.",
          "Apply changes, then Status > IPsec > Connect."]
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- Cisco FTD (FDM GUI steps)
def render_ftd(t, side, peer, psk):
    c, s = crypto(t), stem(t)
    pi = _ip(peer.get("ip")) or "PEER_IP"
    fe = {"aes-256-gcm": "AES_GCM256", "aes-128-gcm": "AES_GCM", "aes-256-cbc": "AES256", "aes-128-cbc": "AES"}
    tip, ptip = _cidr(side.get("tunnel_ip")), _cidr(peer.get("tunnel_ip"))
    L = header(t, side, peer, "ftd") + ["# FTD (FDM-managed) has no configuration CLI: use these FDM steps (FMC-managed: the same objects under Devices > VPN > Site To Site).",
         "# Licence pre-step: Smart License registered with Export-Controlled Features, otherwise FDM refuses AES / SHA-2 / DH 14+.", "",
         f"1. Objects > IKE Policies > IKEv{c['ikev']} > + '{s}-IKE': Encryption {fe[c['p1_enc']]}; Integrity {'NULL' if is_gcm(c['p1_enc']) else c['p1_integ'].upper()}; PRF {c['p1_integ'].upper()}; DH group {c['p1_dh']}; Lifetime {c['p1_life']}",
         f"2. Objects > IPSec Proposals > IKEv{c['ikev']} > + '{s}-IPSEC': Encryption {fe[c['p2_enc']]}; Integrity {'NULL' if is_gcm(c['p2_enc']) else c['p2_integ'].upper()}"]
    if c["mode"] == "route":
        L += [f"3. Device > Interfaces > Virtual Tunnel Interfaces > +: Name {s}-vti; Tunnel ID 1; Tunnel source {side.get('iface') or DEFAULT_IFACE['ftd']}; IP {tip.with_prefixlen if tip else 'TUNNEL_IP/30'}",
              f"4. Device > Site-to-Site VPN > +: Name {s}; Type Route Based (VTI); Local VPN access interface {s}-vti; Remote IP {pi}; IKE policy {s}-IKE; IPSec proposal {s}-IPSEC; PSK {psk}; PFS group {c['p2_pfs']}; Lifetime {c['p2_life']}",
              "5. Device > Routing > Static Routing > +: " + (", ".join(peer.get("nets") or []) or "remote networks") + f" via {s}-vti" + (f" gateway {ptip.ip}" if ptip else "")]
    else:
        L += [f"3. Device > Site-to-Site VPN > +: Name {s}; Type Policy Based; Local network {', '.join(side.get('nets') or ['LOCAL_NET'])}; Remote IP {pi}; Remote network {', '.join(peer.get('nets') or ['REMOTE_NET'])}; IKE policy {s}-IKE; IPSec proposal {s}-IPSEC; PSK {psk}; PFS group {c['p2_pfs']}; Lifetime {c['p2_life']}",
              "4. NAT exempt: tick 'NAT Exempt' on the connection profile (inside interface)."]
    L += ["6. Policies > Access Control: allow the protected networks both ways; then Deploy.", "# Verify on the FTD CLI: show crypto ikev2 sa / show crypto ipsec sa peer " + pi]
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- Generic / Other (vendor-neutral)
def render_other(t, side, peer, psk):
    """Vendor-neutral configuration sheet for platforms MMIT has not tested (Check Point, SonicWall, Meraki, cloud VPN gateways, ...).
    It lists every agreed parameter instead of guessing a device syntax."""
    c, s = crypto(t), stem(t)
    tip, ptip = _cidr(side.get("tunnel_ip")), _cidr(peer.get("tunnel_ip"))
    L = [f"# Generic / Other (vendor-neutral) IPsec configuration sheet - tunnel '{t.get('name')}'",
         "# VENDOR-NEUTRAL: MMIT has not tested this platform and does not guess its syntax. Enter these values in the device's own",
         "# IPsec / site-to-site VPN screens (Check Point, SonicWall, Meraki, Ubiquiti, AWS / Azure / GCP VPN gateways, ...).", "",
         f"This device ............ {side.get('label') or '-'}",
         f"Peer device ............ {peer.get('label') or '-'}",
         f"Tunnel type ............ {MODE_LABEL[c['mode']]}",
         f"IKE version ............ IKEv{c['ikev']}",
         f"Local gateway IP ....... {_ip(side.get('ip')) or '-'} (outside interface {side.get('iface') or '-'})",
         f"Peer gateway IP ........ {_ip(peer.get('ip')) or '-'}",
         f"Local IKE ID ........... {side.get('local_id') or _ip(side.get('ip')) or '-'} (IP address)",
         f"Peer IKE ID ............ {peer.get('local_id') or _ip(peer.get('ip')) or '-'} (IP address)",
         (f"Authentication ......... X.509 certificate (RSA-SIG): local cert {_auth(t, side, peer)['local_cert']}, CA profile {_auth(t, side, peer)['ca_profile']}" + (f", peer DN {_auth(t, side, peer)['peer_dn']}" if _auth(t, side, peer)["peer_dn"] else "")
          if _auth(t, side, peer)["is_cert"]
          else f"Authentication ......... Pre-shared key: {psk}"), "",
         "Phase 1 (IKE SA)",
         f"  Encryption ........... {c['p1_enc'].upper()}",
         f"  Integrity / PRF ...... {c['p1_integ'].upper()}" + (" (PRF only with GCM)" if is_gcm(c["p1_enc"]) else ""),
         f"  DH group ............. {c['p1_dh']}",
         f"  Lifetime ............. {c['p1_life']} s", "",
         "Phase 2 (IPsec / Child SA)",
         "  Protocol ............. ESP, tunnel mode",
         f"  Encryption ........... {c['p2_enc'].upper()}",
         f"  Integrity ............ {'none (GCM is authenticated)' if is_gcm(c['p2_enc']) else c['p2_integ'].upper()}",
         f"  PFS DH group ......... {c['p2_pfs']}",
         f"  Lifetime ............. {c['p2_life']} s", "",
         f"DPD / keepalive ........ {'enabled, ' + str(c['dpd_int']) + ' s interval' if c['dpd'] else 'disabled'}",
         "NAT-T .................. enabled (UDP 4500 when NAT is detected)", ""]
    if c["mode"] == "route":
        L += [f"Tunnel interface ....... {side.get('tunnel_if') or '-'} {tip.with_prefixlen if tip else '(no address)'}",
              f"Peer tunnel address .... {ptip.ip if ptip else '-'}",
              "Traffic selectors ...... 0.0.0.0/0 <-> 0.0.0.0/0 (route-based; routing decides what enters the tunnel)"]
    else:
        L.append("Traffic selectors (local <-> remote):")
        L += [f"  {a} <-> {b}" for a, b in _pairs(side, peer)] or ["  (none entered)"]
    L += [f"Local networks ......... {', '.join(side.get('nets') or []) or '-'}",
          f"Remote networks ........ {', '.join(peer.get('nets') or []) or '-'}", "",
          "Checklist",
          f"  [ ] Allow UDP 500, UDP 4500 and ESP (IP 50) from {_ip(peer.get('ip')) or 'the peer'} to the outside interface",
          "  [ ] Routes: " + (", ".join(f"{b} via the tunnel" for b in peer.get("nets") or []) or "remote networks via the tunnel"),
          "  [ ] Security / access rules for the protected networks in both directions",
          "  [ ] NAT exemption (no-NAT) for local <-> remote networks",
          "  [ ] Both sides use the same proposals, lifetimes, PFS group and identities",
          "  [ ] Bring the tunnel up from one side and confirm Phase 1 and Phase 2 SAs, then test traffic"]
    return "\n".join(L) + "\n"




# ---------------------------------------------------------------- Juniper Junos (SRX / vSRX)
def render_junos(t, side, peer, psk):
    """Junos SRX / vSRX set-syntax IPsec config (supports PSK and X.509 certificate-based IKE via lab/internal CA)."""
    c, s = crypto(t), stem(t)
    au = _auth(t, side, peer)
    pi, li = _ip(peer.get("ip")) or "PEER_IP", _ip(side.get("ip")) or "LOCAL_IP"
    ext_if = side.get("iface") or DEFAULT_IFACE["junos"]
    tif = side.get("tunnel_if") or DEFAULT_TUN["junos"]
    ike_prop, ike_pol, ike_gw = f"{s}-IKE-PROP", f"{s}-IKE-POL", f"{s}-GW"
    ips_prop, ips_pol, vpn = f"{s}-IPSEC-PROP", f"{s}-IPSEC-POL", f"{s}-VPN"
    j_dh = {"14": "group14", "15": "group15", "16": "group16", "19": "group19", "20": "group20", "21": "group21"}.get(c["p1_dh"], "group14")
    j_pfs = {"14": "group14", "15": "group15", "16": "group16", "19": "group19", "20": "group20", "21": "group21"}.get(c["p2_pfs"], "group14")
    j_enc = {"aes-256-gcm": "aes-256-cbc", "aes-128-gcm": "aes-128-cbc", "aes-256-cbc": "aes-256-cbc", "aes-128-cbc": "aes-128-cbc"}[c["p1_enc"]]
    j_p2_enc = {"aes-256-gcm": "aes-256-gcm", "aes-128-gcm": "aes-128-gcm", "aes-256-cbc": "aes-256-cbc", "aes-128-cbc": "aes-128-cbc"}[c["p2_enc"]]
    j_auth = {"sha256": "sha-256", "sha384": "sha-384", "sha512": "sha-512"}.get(c["p1_integ"], "sha-256")
    j_p2_auth = {"sha256": "hmac-sha-256-128", "sha384": "hmac-sha-384-192", "sha512": "hmac-sha-512-256"}.get(c["p2_integ"], "hmac-sha-256-128")
    L = header(t, side, peer, "junos") + ["# Paste in 'configure' mode, review with 'show | compare', test with 'commit confirmed 5', then 'commit'."]
    S = lambda x: L.append("set " + x)
    if au["is_cert"]:
        L.append(f"# Lab CA prerequisite (never use AD/DC): load CA + local cert first via operational mode:")
        L.append(f"#   request security pki ca-certificate load ca-profile {au['ca_profile']} filename /var/tmp/{au['ca_profile']}.pem")
        L.append(f"#   request security pki local-certificate load certificate-id {au['local_cert']} filename /var/tmp/{au['local_cert']}.pem key /var/tmp/{au['local_cert']}.key")
        S(f"security pki ca-profile {au['ca_profile']} ca-identity {au['ca_profile']}")
        S(f"security pki ca-profile {au['ca_profile']} revocation-check disable")
    S(f"security ike proposal {ike_prop} authentication-method {'rsa-signatures' if au['is_cert'] else 'pre-shared-keys'}")
    S(f"security ike proposal {ike_prop} dh-group {j_dh}")
    S(f"security ike proposal {ike_prop} authentication-algorithm {j_auth}")
    S(f"security ike proposal {ike_prop} encryption-algorithm {j_enc}")
    S(f"security ike proposal {ike_prop} lifetime-seconds {c['p1_life']}")
    S(f"security ike policy {ike_pol} mode main")
    S(f"security ike policy {ike_pol} proposals {ike_prop}")
    if au["is_cert"]:
        S(f"security ike policy {ike_pol} certificate local-certificate {au['local_cert']}")
    else:
        S(f"security ike policy {ike_pol} pre-shared-key ascii-text {psk}")
    S(f"security ike gateway {ike_gw} ike-policy {ike_pol}")
    S(f"security ike gateway {ike_gw} address {pi}")
    S(f"security ike gateway {ike_gw} external-interface {ext_if}")
    S(f"security ike gateway {ike_gw} version {'v2-only' if c['ikev'] == 2 else 'v1-only'}")
    if au["is_cert"]:
        if au["peer_dn"]:
            S(f'security ike gateway {ike_gw} remote-identity distinguished-name container "{au["peer_dn"]}"')
        else:
            S(f"security ike gateway {ike_gw} remote-identity inet {peer.get('local_id') or pi}")
        S(f"security ike gateway {ike_gw} local-identity distinguished-name")
    else:
        S(f"security ike gateway {ike_gw} local-identity inet {side.get('local_id') or li}")
        S(f"security ike gateway {ike_gw} remote-identity inet {peer.get('local_id') or pi}")
    if c["dpd"]:
        S(f"security ike gateway {ike_gw} dead-peer-detection optimized")
        S(f"security ike gateway {ike_gw} dead-peer-detection interval {c['dpd_int']}")
        S(f"security ike gateway {ike_gw} dead-peer-detection threshold 5")
    S(f"security ipsec proposal {ips_prop} protocol esp")
    S(f"security ipsec proposal {ips_prop} encryption-algorithm {j_p2_enc}")
    if not is_gcm(c["p2_enc"]):
        S(f"security ipsec proposal {ips_prop} authentication-algorithm {j_p2_auth}")
    S(f"security ipsec proposal {ips_prop} lifetime-seconds {c['p2_life']}")
    S(f"security ipsec policy {ips_pol} perfect-forward-secrecy keys {j_pfs}")
    S(f"security ipsec policy {ips_pol} proposals {ips_prop}")
    S(f"security ipsec vpn {vpn} bind-interface {tif}")
    S(f"security ipsec vpn {vpn} ike gateway {ike_gw}")
    S(f"security ipsec vpn {vpn} ike ipsec-policy {ips_pol}")
    S(f"security ipsec vpn {vpn} establish-tunnels immediately")
    if c["mode"] == "policy":
        for i, (a, b) in enumerate(_pairs(side, peer), 1):
            S(f"security ipsec vpn {vpn} traffic-selector TS-{i} local-ip {a}")
            S(f"security ipsec vpn {vpn} traffic-selector TS-{i} remote-ip {b}")
    tip, ptip = _cidr(side.get("tunnel_ip")), _cidr(peer.get("tunnel_ip"))
    unit = tif.split(".")[-1] if "." in tif else "0"
    if tip:
        S(f"interfaces st0 unit {unit} family inet address {tip.with_prefixlen}")
    else:
        S(f"interfaces st0 unit {unit} family inet")
    S(f"security zones security-zone vpn interfaces {tif}")
    for b in peer.get("nets") or []:
        S(f"routing-options static route {b} next-hop {ptip.ip if ptip and c['mode'] == 'route' else tif}")
    L.append(f"# Security policies: allow {', '.join(side.get('nets') or ['local nets'])} <-> {', '.join(peer.get('nets') or ['remote nets'])} between trust and vpn zones; allow ike on {ext_if}.")
    L.append("# Verify: show security ike security-associations | show security ipsec security-associations")
    return "\n".join(L) + "\n"


RENDER = {"ftd": render_ftd, "iosxe": render_iosxe, "fortigate": render_fortigate, "junos": render_junos, "mikrotik": render_mikrotik, "other": render_other,
          "paloalto": render_paloalto, "pfsense": render_pfsense, "vyos": render_vyos}


def render(vendor, t, side, peer, psk=None):
    """Config text for one side. psk None -> placeholder (never a real key unless the caller passes it on purpose)."""
    fn = RENDER.get(vendor) or render_other
    return fn(t, side, peer, psk or PSK_PLACEHOLDER)


# ---------------------------------------------------------------- read-only status parsers -> ("Up" | "Down" | "Unknown", detail)
def _has_ip(txt, ip): return bool(ip) and re.search(r"(?<![\d.])" + re.escape(ip) + r"(?![\d])", txt or "") is not None


def parse_pan_flow(xml, peer_ip, names=()):
    """PAN-OS <show><vpn><flow></flow></vpn></show>: an IPsec entry per configured tunnel, state active|init."""
    import xml.etree.ElementTree as ET
    try: root = safe_fromstring(xml or "")
    except ET.ParseError: return "Unknown", "device answer was not XML"
    for e in root.iter("entry"):
        nm, peer, st = (e.findtext("name") or ""), (e.findtext("peerip") or e.findtext("peer-ip") or ""), (e.findtext("state") or "").lower()
        if not st: continue
        if (peer_ip and peer.split(":")[0] == peer_ip) or (nm and nm in names):
            return ("Up" if st == "active" else "Down"), f"tunnel {nm or '?'} state {st} (peer {peer or '?'})"
    return "Unknown", f"no tunnel to {peer_ip or '?'} configured on the device"


def parse_forti_ipsec(js, peer_ip, names=()):
    """FortiGate GET /api/v2/monitor/vpn/ipsec: results [{name, rgwy, proxyid: [{status}]}]."""
    res = (js or {}).get("results") if isinstance(js, dict) else js
    for r in res or []:
        if (peer_ip and r.get("rgwy") == peer_ip) or (r.get("name") in names):
            sts = [str(p.get("status") or "").lower() for p in (r.get("proxyid") or [])]
            up = sum(1 for x in sts if x == "up")
            return ("Up" if up else "Down"), f"tunnel {r.get('name')}: {up}/{len(sts)} phase-2 selectors up"
    return "Unknown", f"no tunnel to {peer_ip or '?'} configured on the device"


def parse_vyos_sa(txt, peer_ip):
    """VyOS 'show vpn ipsec sa': one row per child SA with State up/down and Remote address."""
    rows = [l for l in (txt or "").splitlines() if _has_ip(l, peer_ip)]
    if not rows: return "Unknown", f"no SA row for {peer_ip or '?'}"
    up = [l for l in rows if re.search(r"\bup\b", l.lower())]
    return ("Up" if up else "Down"), f"{len(up)}/{len(rows)} SA rows up"


def parse_ros_peers(active_txt, peers_txt, peer_ip):
    """RouterOS '/ip ipsec active-peers print detail' (+ '/ip ipsec peer print terse' to tell configured-but-down from unknown)."""
    blocks = re.split(r"\n\s*(?=\d+\s)", "\n" + (active_txt or ""))
    for b in blocks:
        if _has_ip(b, peer_ip):
            st = (re.search(r"state=(\S+)", b) or [None, "?"])[1]
            return ("Up" if st == "established" else "Down"), f"active peer state {st}"
    if _has_ip(peers_txt or "", peer_ip): return "Down", "peer configured, no active IKE session"
    return "Unknown", f"no peer {peer_ip or '?'} configured on the device"


SWANCTL_DENIED = re.compile(r"permission denied|connecting to '[^']*vici' failed|EACCES|Operation not permitted|not permitted to", re.I)
PFSENSE_PERM_MSG = ("permission denied: this SSH account cannot read strongSwan's control socket (charon.vici), so the SA list could not be read. "
                    "Tunnel state is unknown, not down. Use an account allowed to run swanctl (admin, or sudo for 'swanctl --list-sas'), or check Status > IPsec in the GUI.")

# pfSense SSH accounts often get tcsh (or the console menu) as their shell: a bare "2>&1" is not valid there, so stderr (the
# permission error) was lost and the empty output read as "no SA" (a false Down for tunnel monitoring). Run through /bin/sh with
# the full path; sudo is an optional pfSense package, so the fallback says when it is missing instead of failing silently.
PFSENSE_SWANCTL = "sh -c '/usr/local/sbin/swanctl --list-sas 2>&1'"
PFSENSE_SWANCTL_SUDO = "sh -c 'if command -v sudo >/dev/null 2>&1; then sudo -n /usr/local/sbin/swanctl --list-sas 2>&1; else echo MMIT_NO_SUDO; fi'"
SWANCTL_NO_OUTPUT = "no output from swanctl (strongSwan may not be running, or this account cannot run it). Tunnel state is unknown, not down."

def swanctl_denied(txt):
    return bool(SWANCTL_DENIED.search(txt or ""))


def parse_swanctl(txt, peer_ip):
    """pfSense / strongSwan 'swanctl --list-sas': IKE SA lines '... ESTABLISHED ... remote ... @ IP' with child 'INSTALLED' lines."""
    t = txt or ""
    if not t.strip():
        return "Unknown", SWANCTL_NO_OUTPUT
    if SWANCTL_DENIED.search(t):
        return "Unknown", PFSENSE_PERM_MSG
    blocks = re.split(r"\n(?=\S)", t)
    for b in blocks:
        if _has_ip(b, peer_ip):
            if "ESTABLISHED" in b and "INSTALLED" in b: return "Up", "IKE SA established, child SA installed"
            return "Down", "IKE SA present but not established / no child SA"
    return "Down", f"no SA to {peer_ip or '?'}: the SA list was read and this peer has no IKE SA"



def parse_ios_sa(txt, peer_ip):
    """IOS-XE / FTD 'show crypto ikev2 sa' (READY) or 'show crypto isakmp sa' (QM_IDLE)."""
    rows = [l for l in (txt or "").splitlines() if _has_ip(l, peer_ip)]
    if not rows: return "Unknown", f"no IKE SA for {peer_ip or '?'}"
    if any(("READY" in l) or ("QM_IDLE" in l) for l in rows): return "Up", "IKE SA ready"
    return "Down", "IKE SA present but not ready: " + rows[0].strip()[:80]


# ---- Juniper Junos (SRX / vSRX) read-only status. Commands run over SSH (or NETCONF with the same RPC names); '| display xml' is the
# same reply NETCONF returns (get-ike-security-associations-information / get-security-associations-information), so one parser covers both.
# Plain-text 'show' output is parsed too, as a fallback. All three commands are 'show' only.
JUNOS_IKE = "show security ike security-associations | display xml | no-more"
JUNOS_IPSEC = "show security ipsec security-associations | display xml | no-more"
JUNOS_GW = "show configuration security ike | display set | match address | no-more"   # 'set security ike gateway <name> address <ip>' lines
JUNOS_CMDS = (JUNOS_IKE, JUNOS_IPSEC, JUNOS_GW)
_JX = re.compile(r"<rpc-reply\b.*?</rpc-reply>", re.S)
_JERR = re.compile(r"(?im)^\s*(error:|syntax error|permission denied|.*unknown command|.*not authorized)")
_IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"


def _junos_xml(txt):
    """The <rpc-reply> element of a Junos reply (SSH '| display xml' or NETCONF), tags without namespaces; None when there is none."""
    import xml.etree.ElementTree as ET
    m = _JX.search(txt or "")
    if not m: return None
    try: root = safe_fromstring(m.group(0))
    except ET.ParseError: return None
    for e in root.iter(): e.tag = e.tag.rsplit("}", 1)[-1]
    return root


def junos_ike_rows(txt):
    """IKE SAs as [(state, remote_ip)]; [] = read, none present; None = the output could not be read."""
    root = _junos_xml(txt)
    if root is not None:
        info = next((e for e in root.iter() if e.tag == "ike-security-associations-information"), None)
        if info is None: return None
        return [((e.findtext("ike-sa-state") or "").strip().upper(), (e.findtext("ike-sa-remote-address") or "").strip())
                for e in info.iter("ike-security-associations") if e.findtext("ike-sa-remote-address")]
    t = txt or ""
    if _JERR.search(t) or not t.strip(): return None
    rows = [(m.group(1).upper(), m.group(2)) for m in re.finditer(rf"(?m)^\s*\d+\s+(UP|DOWN)\b.*?\s({_IPV4})\s*$", t, re.I)]
    return rows if rows or "Remote Address" in t else None


def junos_ipsec_rows(txt):
    """IPsec (ESP/AH) SAs as [(tunnel_index, remote_gateway)], one per direction; [] = read, none present; None = unreadable."""
    root = _junos_xml(txt)
    if root is not None:
        info = next((e for e in root.iter() if e.tag == "ipsec-security-associations-information"), None)
        if info is None: return None
        return [((e.findtext("sa-tunnel-index") or "").strip(), (e.findtext("sa-remote-gateway") or "").strip())
                for blk in info.iter("ipsec-security-associations-block") if (blk.findtext("sa-block-state") or "").strip().lower() == "up"
                for e in blk.iter("ipsec-security-associations") if e.findtext("sa-remote-gateway")]
    t = txt or ""
    if _JERR.search(t) or not t.strip(): return None
    rows = []
    for ln in t.splitlines():
        tk = ln.split()
        if len(tk) >= 3 and tk[0][0] in "<>" and tk[0][1:].isdigit() and re.fullmatch(_IPV4, tk[-1]): rows.append((tk[0][1:], tk[-1]))
    return rows if rows or "Total active tunnels" in t else None


def junos_gateways(txt):
    """Peer addresses of the configured IKE gateways, from 'set security ike gateway <name> address <ip>' lines."""
    return set(re.findall(rf"(?m)^set security ike gateway \S+ address ({_IPV4})\s*$", txt or ""))


def parse_junos_sa(ike_out, ipsec_out, cfg_out, peer_ip):
    """Junos SRX / vSRX tunnel status for one peer address. Up = an IKE SA is UP and an IPsec SA is installed for the peer (a duplicate
    IKE SA after a simultaneous initiate or rekey still counts as one Up tunnel); Down = SA lists were read and the peer has no usable SA
    (IKE up without IPsec SA, IKE not UP, or no SA for a configured gateway); Unknown = output unreadable, or no IKE gateway to this peer."""
    ike, sas = junos_ike_rows(ike_out), junos_ipsec_rows(ipsec_out)
    if ike is None and sas is None:
        err = next((l.strip() for l in ((ike_out or "") + "\n" + (ipsec_out or "")).splitlines() if _JERR.search(l)), "")
        return "Unknown", ("device refused or could not run the SA commands: " + err[:120]) if err else "no readable output from the device (SA state unknown, not down)"
    ike, sas = ike or [], sas or []
    states = [s for s, r in ike if r == peer_ip]
    up = [s for s in states if s == "UP"]
    tun = sorted({i for i, r in sas if r == peer_ip})
    if up and tun: return "Up", f"IKE SA up ({len(up)} IKE SA{'s' if len(up) != 1 else ''}), IPsec SA installed (tunnel index {', '.join(tun)})"
    if tun: return "Up", f"IPsec SA installed (tunnel index {', '.join(tun)}); no IKE SA listed"
    if up: return "Down", "IKE SA up but no IPsec SA installed for this peer"
    if states: return "Down", "IKE SA present but not UP (" + ", ".join(sorted(set(states))) + ")"
    gws = junos_gateways(cfg_out)
    if gws and peer_ip not in gws: return "Unknown", f"no IKE gateway to {peer_ip or '?'} configured on the device"
    return "Down", f"no SA to {peer_ip or '?'}: the SA lists were read and this peer has none"


def overall(results):
    """Per-side results [(status, detail)] -> one status: Down wins, then Up, else Unknown."""
    sts = [r[0] for r in results]
    if "Down" in sts: return "Down"
    if "Up" in sts: return "Up"
    return "Unknown"
