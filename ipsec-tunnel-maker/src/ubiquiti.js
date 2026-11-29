/* IPSEC Tunnel Maker: Ubiquiti renderers.
 * UniFi Gateway (UDM / UDM-Pro / UDM-SE, UXG, UCG) in UniFi Network 8.x / 9.x: GUI steps for manual
 * site-to-site IPsec (route-based VTI or policy-based), static routes in the GUI, and BGP by uploading
 * an FRR config under Settings > Routing > BGP. EdgeRouter (EdgeOS): `set vpn ipsec ...`, VTI and BGP.
 * Installs itself through ITM.registerVendor. Pure functions, no network, no storage, PSK placeholder only.
 * Built from Ubiquiti's public documentation (URLs in docs/VENDORS.md). Simulated only; none of this
 * output has been applied to a live UniFi gateway or EdgeRouter (see docs/TESTING.md). */
(function (root, install) {
  if (typeof module === "object" && module.exports) module.exports = install;
  else if (root.ITM) install(root.ITM);
})(typeof self !== "undefined" ? self : this, function install(ITM) {
  "use strict";
  if (ITM.__ubiquitiInstalled) return ITM;
  ITM.__ubiquitiInstalled = true;
  const { parseCidr, effectiveCrypto, bgpInfo, PSK_PLACEHOLDER, ENC, isIkev1 } = ITM;
  const names = ITM.names;
  const isGcm = (e) => /gcm/.test(e);
  const ipOnly = (s) => { const c = parseCidr(s); return c ? c.addr : ""; };
  const num = (s, d) => { const x = String(s || "").match(/(\d+)\s*$/); return x ? +x[1] : d; };
  const ALLDH = [14, 15, 16, 19, 20, 21];
  const CBC = ["aes-256-cbc", "aes-128-cbc"];
  const maskOf = (len) => { const n = (~((1 << (32 - len)) - 1)) >>> 0; return [24, 16, 8, 0].map((s) => (n >>> s) & 255).join("."); };
  const uiEnc = (e) => (/256/.test(e) ? "AES-256" : "AES-128");
  const uiHash = (h) => ({ sha256: "SHA256", sha384: "SHA384", sha512: "SHA512" })[h] || String(h || "").toUpperCase();

  function ctx(m, i, opts) {
    const side = m.sides[i], peer = m.sides[1 - i];
    const eff = effectiveCrypto(m), n = names(m, side);
    return {
      side, peer, eff, n, psk: (opts && opts.psk) || PSK_PLACEHOLDER,
      und: parseCidr(side.underlayIp) || parseCidr("0.0.0.0/32"), tip: parseCidr(side.tunnelIp) || parseCidr("0.0.0.0/30"),
      ptip: parseCidr(peer.tunnelIp) || parseCidr("0.0.0.0/30"), peerIp: ipOnly(peer.underlayIp),
      localNets: (side.localNets || []).map(parseCidr).filter(Boolean), remoteNets: (peer.localNets || []).map(parseCidr).filter(Boolean),
      full: !m.existingTunnel, bg: bgpInfo(m, i), stat: m.routing.type === "static", nat: !!m.natExempt,
      lb: side.testLoopback && side.testLoopback.ip ? parseCidr(side.testLoopback.ip) : null,
      plb: peer.testLoopback && peer.testLoopback.ip ? parseCidr(peer.testLoopback.ip) : null,
      pb: !!side.policyBased,
    };
  }

  function frrConf(c) {
    const id = c.bg.rid, as = c.bg.as, peer = c.bg.peerIp, pas = c.bg.peerAs, desc = c.n.stem;
    const nets = (c.bg.advertise ? c.bg.nets : []).map((p) => `network ${p.addr} mask ${maskOf(p.len)}`);
    const plist = (c.bg.advertise ? c.bg.nets : []).map((p, i) => `ip prefix-list ADVERTISE_SPECIFIC seq ${(i + 1) * 5} permit ${p.cidr}`);
    return [
      `router bgp ${as}`,
      `bgp router-id ${id}`,
      `!`,
      ...nets.map((x) => `${x}`),
      nets.length ? `!` : "",
      `neighbor ${peer} remote-as ${pas}`,
      `neighbor ${peer} description ${desc}`,
      `!`,
      `address-family ipv4`,
      `neighbor ${peer} activate`,
      `neighbor ${peer} soft-reconfiguration inbound`,
      `neighbor ${peer} route-map ACCEPT_ROUTES in`,
      ...(c.bg.advertise ? [`neighbor ${peer} route-map ADVERTISED_ROUTES out`] : []),
      `exit-address-family`,
      `!`,
      `exit`,
      `!`,
      `route-map ACCEPT_ROUTES permit 10`,
      `match ip address prefix-list ACCEPT_ALL`,
      `exit`,
      `!`,
      ...(c.bg.advertise ? [`route-map ADVERTISED_ROUTES permit 10`, `match ip address prefix-list ADVERTISE_SPECIFIC`, `exit`, `!`] : []),
      `ip prefix-list ACCEPT_ALL seq 5 permit any`,
      ...plist,
      "",
    ].filter((x) => x !== "").join("\n");
  }

  // ================================================================ UniFi Gateway (Network 8.x / 9.x)
  function vtiUnifi(side) { return /^(vti)?\d+$/i.test(side.tunnelIf || "") ? "vti" + num(side.tunnelIf, 64) : "vti64"; }
  function renderUnifi(m, i, opts) {
    const c = ctx(m, i, opts), { side, eff, n } = c;
    const vti = vtiUnifi(side), wan = side.underlayIf || "WAN1";
    const ikeLine = `Key Exchange Version ${isIkev1(m) ? "IKEv1" : "IKEv2"}, IKE Encryption ${uiEnc(eff.ike.enc)}, Hash ${uiHash(eff.ike.integ)}, DH Group ${eff.ike.dh}, IKE Lifetime ${eff.ike.life}`;
    const espLine = `ESP Encryption ${uiEnc(eff.esp.enc)}, Hash ${isGcm(eff.esp.enc) ? "(none, AEAD)" : uiHash(eff.esp.integ)}, ESP DH Group ${eff.esp.pfs}, ESP Lifetime ${eff.esp.life}, Perfect Forward Secrecy On`;
    const method = c.pb ? "Policy Based" : "Route Based";
    const remoteNets = c.stat && !c.pb ? c.remoteNets.map((p) => p.cidr).join(", ") : (c.pb ? c.remoteNets.map((p) => p.cidr).join(", ") : "None");
    const localNets = c.localNets.map((p) => p.cidr).join(", ");
    const cli = [
      `# UniFi Network has no configuration CLI for Site-to-Site IPsec. Follow the GUI tab (Settings > VPN > Site-to-Site VPN). SSH commands in the Verify tab are for state only.`,
      `# AES-GCM is not a Site-to-Site VPN option in the UniFi Network UI (the tool stays on AES-CBC). Do not edit /etc/ipsec.d by hand: the controller overwrites it.`,
      c.full ? `# --- Interface: GUI only (VPN Type IPsec, Name ${n.stem}, VPN Method ${method}${c.pb ? "" : `, Tunnel IP ${c.tip.addr}/${c.tip.len}`}). Manual IPsec VTI interfaces are assigned automatically, starting at vti64 (this design uses ${vti}). Local IP: select ${wan} (or enter ${c.und.addr}). Remote IP / Hostname: ${c.peerIp}.` : `# Tunnel already exists: routing only.`,
      c.full ? `# --- IKE (phase 1): GUI only (Advanced > Manual: ${ikeLine}). Pre-shared Key ${c.psk}. Local Authentication ID Auto (set to the public IP if this gateway is behind NAT). Remote Authentication ID Auto.` : "",
      c.full ? `# --- IPsec (phase 2): GUI only (${espLine}). ${c.pb ? `Traffic selectors are the local and remote networks (${localNets} <-> ${c.remoteNets.map((p) => p.cidr).join(", ")}) and must match the peer exactly.` : "Traffic selectors 0.0.0.0/0 (route-based VTI)."}` : "",
      c.stat ? `# --- Static routes: GUI only (Remote Networks: ${remoteNets}${c.pb ? "" : ", which UniFi turns into static routes via the VTI"}; or Settings > Policy Table / Routing > Create New > Static Route, destination ${c.remoteNets.map((p) => p.cidr).join(", ")}, next hop the VPN / ${vti}).` : "",
      c.bg ? `# --- BGP: leave Remote Networks set to None. Upload the FRR file below at Settings > Routing > BGP (UniFi OS 4.1.13+ on a supported gateway; prefix lists and route-maps must come after the router bgp block).` : "",
      c.bg ? frrConf(c) : "",
      c.full ? `# --- Security policy: GUI only (Settings > Policy Table / Policy Engine, or Settings > Security > Firewall). UniFi creates allow rules for the Site-to-Site VPN automatically; add a more specific Internal-to-VPN (Network 9 zones) policy if you have tightened the defaults${c.bg ? "; allow TCP 179 (BGP) on the VTI / Gateway zone if the BGP session does not establish" : ""}.` : "",
      `# --- NAT exemption: ${c.nat ? `GUI only (Settings > Policy Table > NAT: exclude ${localNets} -> ${c.remoteNets.map((p) => p.cidr).join(", ")} from masquerade / source NAT, outbound the VPN / ${vti}).` : "not requested. UniFi typically does not source-NAT site-to-site VPN traffic; if a masquerade rule covers the WAN, add an exemption for the remote networks."}`,
    ].filter(Boolean).join("\n");
    const gui = [
      c.full ? `[Interface] UniFi Network (8.x / 9.x): Settings > VPN > Site-to-Site VPN > Create New. VPN Type: IPsec. Name: ${n.stem}. Pre-shared Key: paste ${c.psk} (replace the generated key). Local IP: select ${wan} (preferred) or enter ${c.und.addr}. Remote IP / Hostname: ${c.peerIp}. VPN Method: ${method}.${c.pb ? "" : ` Enable a Tunnel IP and set ${c.tip.addr}/${c.tip.len}.`} Remote Networks: ${c.bg ? "None (BGP will install the prefixes)" : remoteNets || "None"}.${c.pb ? ` Restrict Local Networks to ${localNets} (UniFi otherwise shares every local network; the selectors must match the peer exactly).` : ""}` : `[Interface] The IPsec VPN ${n.stem} is already present; change only routing below.`,
      c.full ? `[IKE] Same form, Advanced: Manual. ${ikeLine}. Local Authentication ID: Auto (or the public IP if this gateway is behind NAT). Remote Authentication ID: Auto. MTU: Auto.` : "",
      c.full ? `[IPsec] Same Advanced > Manual block. ${espLine}. Route-based and policy-based cannot be mixed with the peer; both ends must use ${method.toLowerCase()}.` : "",
      c.stat ? `[Static routes] Remote Networks on the VPN form (${remoteNets}) creates the routes automatically. To add or change them later: Settings > Policy Table (Network 9) or Settings > Routing (Network 8) > Create New > Static Route. Destination: each of ${c.remoteNets.map((p) => p.cidr).join(", ")}. Type: Interface / VPN, interface ${vti} (or next hop ${c.ptip.addr}).` : "",
      c.bg ? `[BGP] Settings > Routing > BGP (some builds: Settings > Policy Table > BGP). Create a text file with the FRR configuration from the CLI tab (router bgp ${c.bg.as}, neighbor ${c.bg.peerIp} remote-as ${c.bg.peerAs}, networks ${c.bg.nets.map((p) => p.cidr).join(", ") || "(none advertised)"}; route-maps and prefix lists after exit). Upload the .conf and apply. Requires UniFi OS 4.1.13+ on UDM-Pro, UDM-SE, UDM-Pro-Max, UDM Beast, UCG-Fiber / Max / Ultra / Industrial, UXG-Enterprise, UDW, EFG or EF-Core (firmware minimums in the UniFi BGP help article). The original UDM and some UXG models have no BGP.` : "",
      c.full ? `[Security policy] Settings > Policy Table / Policy Engine (Network 9 zone firewall: Internal, External, Gateway, VPN) or Settings > Security > Firewall (Network 8). UniFi creates allow rules for this VPN automatically. If you have tightened the defaults, allow ${localNets} <-> ${c.remoteNets.map((p) => p.cidr).join(", ")} between Internal and VPN${c.bg ? ", and TCP 179 between ${c.tip.addr} and ${c.ptip.addr}" : ""}.` : "",
      `[NAT exemption] ${c.nat ? `Settings > Policy Table > NAT (or Traffic / NAT rules): add an exemption so ${localNets} -> ${c.remoteNets.map((p) => p.cidr).join(", ")} is not masqueraded, outbound the VPN / ${vti}.` : "Not requested. Add a masquerade exemption for the remote networks if a WAN source-NAT rule would otherwise rewrite VPN traffic."}`,
      `[Verify] Settings > VPN > Site-to-Site VPN: ${n.stem} Status Online (or Connected). Settings > Routing: remote prefixes via ${vti}${c.bg ? "; Settings > Routing > BGP: the neighbor Established" : ""}. Optional SSH on the gateway (state only): ipsec statusall ; swanctl --list-sas ; ip addr show ${vti} ; ip route${c.bg ? ` ; vtysh -c 'show bgp summary' ; vtysh -c 'show ip bgp'` : ""}. Ping between two LAN clients rather than to the gateway itself. Troubleshooting: Settings > System > Logs (VPN / IPsec); tcpdump or journalctl on the gateway for UDP 500/4500 and ESP to ${c.peerIp}.`,
    ].filter(Boolean);
    const verify = [
      `# UniFi Network GUI: Settings > VPN > Site-to-Site VPN, ${n.stem} should be Online.`,
      `# Optional SSH (state only; the controller owns the IPsec config):`,
      `ipsec statusall`,
      `swanctl --list-sas`,
      c.pb ? `# Policy-based: no VTI. ip xfrm state ; ip xfrm policy` : `ip addr show ${vti}`,
      c.bg ? `vtysh -c 'show bgp summary'` : `ip route | grep -E '${c.remoteNets.map((p) => p.cidr.replace(/\./g, "\\.")).join("|")}|${vti}'`,
      c.bg ? `vtysh -c 'show ip bgp'` : `ip route`,
      `ping -I ${c.tip.addr} -c 5 ${c.ptip.addr}`,
      `# Troubleshooting: ping between two LAN clients (not to/from the gateway). journalctl -u strongswan -f  (or: tail the IPsec log). tcpdump -ni $(ip -o link | awk -v w='${wan}' 'tolower($0)~tolower(w){print $2}' | tr -d ':') host ${c.peerIp} and \\( udp port 500 or udp port 4500 or esp \\).`,
    ].join("\n");
    const rollback = [
      `# UniFi Network GUI, in this order:`,
      c.bg ? `1. Settings > Routing > BGP: remove or replace the uploaded FRR configuration so neighbor ${c.bg.peerIp} is gone.` : `1. Settings > Policy Table / Routing: delete any extra static routes you added for ${c.remoteNets.map((p) => p.cidr).join(", ")}.`,
      `2. Settings > VPN > Site-to-Site VPN: delete ${n.stem} (this also removes the automatic routes and VPN firewall rules).`,
      c.nat ? `3. Settings > Policy Table > NAT: delete the masquerade exemption for this tunnel.` : `3. Remove any extra firewall or NAT rules you added only for this tunnel.`,
    ].join("\n");
    return {
      title: `${side.label} (UniFi Gateway, UniFi Network 8.x / 9.x)`,
      cli, gui, api: `# UniFi Network has no supported configuration API for Site-to-Site IPsec or for BGP (BGP is a file upload at Settings > Routing > BGP). Apply the GUI tab. Do not rely on unofficial site-settings JSON: the controller can overwrite it.`,
      verify, rollback,
      notes: [
        "UniFi Gateway output is built from the UniFi Site-to-Site IPsec and BGP help articles and is simulated only (no UniFi gateway in the lab).",
        "The Site-to-Site VPN UI offers AES-128 and AES-256 (CBC); AES-GCM is not a UI option, so this tool keeps IKE and ESP on AES-CBC.",
        "UniFi has no FIPS mode and no official CIS benchmark.",
      ],
    };
  }

  // ================================================================ EdgeRouter (EdgeOS)
  const ER = {
    enc: (e) => ({ "aes-256-gcm": "aes256gcm128", "aes-128-gcm": "aes128gcm128", "aes-256-cbc": "aes256", "aes-128-cbc": "aes128" })[e],
    hash: (h) => ({ sha256: "sha2_256", sha384: "sha2_384", sha512: "sha2_512" })[h] || h,
  };
  function vtiEr(side) { return "vti" + num(side.tunnelIf, 0); }
  function renderEdgerouter(m, i, opts) {
    const c = ctx(m, i, opts), { side, eff, n } = c;
    const vti = vtiEr(side), wan = side.underlayIf || "eth0";
    const ike = `${n.stem}-IKE`, esp = `${n.stem}-ESP`;
    const L = [], S = (x) => L.push(`set ${x}`), H = (t) => L.push(`# --- ${t}`);
    if (c.full) {
      H("IPsec firewall / NAT exclude and (route-based) VTI");
      S(`vpn ipsec auto-firewall-nat-exclude enable`);
      if (m.natT) S(`vpn ipsec nat-traversal enable`);
      if (!c.pb) {
        S(`interfaces vti ${vti} address ${c.tip.addr}/${c.tip.len}`);
        S(`interfaces vti ${vti} description "${n.stem} to ${c.peer.label || c.peerIp}"`);
        S(`firewall options mss-clamp interface-type vti`);
        S(`firewall options mss-clamp mss 1350`);
      }
      if (c.lb) S(`interfaces loopback lo address ${c.lb.addr}/32`);
      H("IKE (phase 1)");
      S(`vpn ipsec ike-group ${ike} key-exchange ${isIkev1(m) ? "ikev1" : "ikev2"}`);
      S(`vpn ipsec ike-group ${ike} lifetime ${eff.ike.life}`);
      S(`vpn ipsec ike-group ${ike} proposal 1 encryption ${ER.enc(eff.ike.enc)}`);
      S(`vpn ipsec ike-group ${ike} proposal 1 hash ${ER.hash(eff.ike.integ)}`);
      S(`vpn ipsec ike-group ${ike} proposal 1 dh-group ${eff.ike.dh}`);
      if (m.dpd) {
        S(`vpn ipsec ike-group ${ike} dead-peer-detection action restart`);
        S(`vpn ipsec ike-group ${ike} dead-peer-detection interval 10`);
        S(`vpn ipsec ike-group ${ike} dead-peer-detection timeout 30`);
      }
      H("IPsec (phase 2)");
      S(`vpn ipsec esp-group ${esp} lifetime ${eff.esp.life}`);
      S(`vpn ipsec esp-group ${esp} pfs dh-group${eff.esp.pfs}`);
      S(`vpn ipsec esp-group ${esp} proposal 1 encryption ${ER.enc(eff.esp.enc)}`);
      if (!isGcm(eff.esp.enc)) S(`vpn ipsec esp-group ${esp} proposal 1 hash ${ER.hash(eff.esp.integ)}`);
      H("Site-to-site peer");
      S(`vpn ipsec site-to-site peer ${c.peerIp} authentication mode pre-shared-secret`);
      S(`vpn ipsec site-to-site peer ${c.peerIp} authentication pre-shared-secret "${c.psk}"`);
      S(`vpn ipsec site-to-site peer ${c.peerIp} authentication id ${c.und.addr}`);
      S(`vpn ipsec site-to-site peer ${c.peerIp} authentication remote-id ${c.peerIp}`);
      S(`vpn ipsec site-to-site peer ${c.peerIp} connection-type initiate`);
      S(`vpn ipsec site-to-site peer ${c.peerIp} description "${n.stem}"`);
      S(`vpn ipsec site-to-site peer ${c.peerIp} local-address ${c.und.addr}`);
      S(`vpn ipsec site-to-site peer ${c.peerIp} ike-group ${ike}`);
      if (c.pb) {
        c.localNets.forEach((loc, k) => c.remoteNets.forEach((rem, j) => {
          const t = k * c.remoteNets.length + j + 1;
          S(`vpn ipsec site-to-site peer ${c.peerIp} tunnel ${t} local prefix ${loc.cidr}`);
          S(`vpn ipsec site-to-site peer ${c.peerIp} tunnel ${t} remote prefix ${rem.cidr}`);
          S(`vpn ipsec site-to-site peer ${c.peerIp} tunnel ${t} esp-group ${esp}`);
        }));
      } else {
        S(`vpn ipsec site-to-site peer ${c.peerIp} vti bind ${vti}`);
        S(`vpn ipsec site-to-site peer ${c.peerIp} vti esp-group ${esp}`);
      }
    }
    if (c.stat) {
      H("Static routes");
      c.remoteNets.forEach((p) => {
        if (c.pb) S(`protocols static route ${p.cidr} next-hop ${c.peerIp}`);
        else S(`protocols static interface-route ${p.cidr} next-hop-interface ${vti}`);
        if (side.blackhole !== false) S(`protocols static route ${p.cidr} blackhole distance 254`);
      });
    }
    if (c.bg) {
      H("BGP (eBGP over the VTI)");
      S(`protocols bgp ${c.bg.as} parameters router-id ${c.bg.rid}`);
      S(`protocols bgp ${c.bg.as} neighbor ${c.bg.peerIp} remote-as ${c.bg.peerAs}`);
      S(`protocols bgp ${c.bg.as} neighbor ${c.bg.peerIp} description "${n.stem}"`);
      S(`protocols bgp ${c.bg.as} neighbor ${c.bg.peerIp} soft-reconfiguration inbound`);
      S(`protocols bgp ${c.bg.as} neighbor ${c.bg.peerIp} update-source ${c.tip.addr}`);
      if (c.bg.advertise) {
        c.bg.nets.forEach((p) => {
          S(`protocols static route ${p.cidr} blackhole`);
          S(`protocols bgp ${c.bg.as} network ${p.cidr}`);
        });
      }
    }
    if (c.full) {
      H("Security policy / NAT exemption");
      L.push(`# auto-firewall-nat-exclude already allows IKE (UDP 500/4500) and ESP from the peer and excludes IPsec from NAT.`);
      L.push(`# If the WAN_LOCAL / WAN_IN policy is drop-by-default and that feature is off, add accept rules for udp 500,4500 and esp from ${c.peerIp}${c.bg ? ", and tcp 179 from " + c.bg.peerIp : ""}.`);
      L.push(c.nat
        ? `# NAT exemption: requested. auto-firewall-nat-exclude covers the IPsec selectors; for VTI traffic also exclude ${c.localNets.map((p) => p.cidr).join(", ")} -> ${c.remoteNets.map((p) => p.cidr).join(", ")} from any masquerade on ${c.pb ? wan : vti} (source-NAT rule 'exclude', or a higher-priority accept).`
        : `# NAT exemption: not requested. If a masquerade rule on ${wan} covers these networks, add an exclude rule for traffic to ${c.remoteNets.map((p) => p.cidr).join(", ")}.`);
    }
    const verify = [
      `show vpn ike sa`,
      `show vpn ipsec sa`,
      c.pb ? `show vpn ipsec status` : `show interfaces vti ${vti}`,
      c.bg ? `show ip bgp summary` : `show ip route`,
      c.bg ? `show ip bgp` : `show ip route static`,
      `ping ${c.ptip.addr} source-address ${c.tip.addr} count 5`,
      `# Troubleshooting: show log | match ipsec ; sudo swanctl --list-sas ; sudo tcpdump -ni ${wan} host ${c.peerIp} and \\( udp port 500 or udp port 4500 or esp \\).`,
    ].join("\n");
    const rollback = [
      "configure",
      ...(c.bg ? [`delete protocols bgp ${c.bg.as} neighbor ${c.bg.peerIp}`, ...(c.bg.advertise ? c.bg.nets.map((p) => `delete protocols bgp ${c.bg.as} network ${p.cidr}`) : []), ...(c.bg.advertise ? c.bg.nets.map((p) => `delete protocols static route ${p.cidr}`) : [])] : []),
      ...c.remoteNets.flatMap((p) => c.pb
        ? [`delete protocols static route ${p.cidr}`]
        : [`delete protocols static interface-route ${p.cidr}`, `delete protocols static route ${p.cidr}`]),
      `delete vpn ipsec site-to-site peer ${c.peerIp}`,
      `delete vpn ipsec ike-group ${ike}`,
      `delete vpn ipsec esp-group ${esp}`,
      ...(c.pb ? [] : [`delete interfaces vti ${vti}`]),
      ...(c.lb ? [`delete interfaces loopback lo address ${c.lb.addr}/32`] : []),
      "commit ; save",
    ].join("\n");
    const gui = [
      c.full ? `[Interface] EdgeOS GUI (Config Tree or Dashboard > CLI): add ${c.pb ? "no VTI (policy-based selectors on the peer)" : `interfaces vti ${vti} address ${c.tip.addr}/${c.tip.len}`}. WAN / underlay is ${wan} (${c.und.addr}). VPN > IPsec (or Config Tree > vpn > ipsec): enable auto-firewall-nat-exclude.${m.natT ? " Enable NAT traversal." : ""}` : `[Interface] The IPsec peer already exists; change only routing below.`,
      c.full ? `[IKE] Config Tree > vpn > ipsec > ike-group ${ike} (or the CLI tab): key-exchange ${isIkev1(m) ? "ikev1" : "ikev2"}, lifetime ${eff.ike.life}, proposal 1 encryption ${ER.enc(eff.ike.enc)}, hash ${ER.hash(eff.ike.integ)}, dh-group ${eff.ike.dh}${m.dpd ? ", dead-peer-detection action restart interval 10 timeout 30" : ""}. Site-to-site peer ${c.peerIp}: authentication pre-shared-secret ${c.psk}, local-address ${c.und.addr}, ike-group ${ike}, id ${c.und.addr}, remote-id ${c.peerIp}.` : "",
      c.full ? `[IPsec] Config Tree > vpn > ipsec > esp-group ${esp}: lifetime ${eff.esp.life}, pfs dh-group${eff.esp.pfs}, proposal 1 encryption ${ER.enc(eff.esp.enc)}${isGcm(eff.esp.enc) ? "" : ", hash " + ER.hash(eff.esp.integ)}. ${c.pb ? `Peer ${c.peerIp} > tunnel N: local/remote prefix pairs ${c.localNets.map((p) => p.cidr).join(", ")} <-> ${c.remoteNets.map((p) => p.cidr).join(", ")}, esp-group ${esp}.` : `Peer ${c.peerIp} > vti bind ${vti}, vti esp-group ${esp}.`}` : "",
      c.stat ? `[Static routes] Routing > Static Routes (or Config Tree > protocols > static): ${c.remoteNets.map((p) => c.pb ? `${p.cidr} next-hop ${c.peerIp}` : `${p.cidr} next-hop-interface ${vti}`).join("; ")}${side.blackhole !== false ? `; blackhole distance 254 for the same prefixes.` : ""}` : "",
      c.bg ? `[BGP] Routing > BGP (or Config Tree > protocols > bgp ${c.bg.as}): parameters router-id ${c.bg.rid}; neighbor ${c.bg.peerIp} remote-as ${c.bg.peerAs}, soft-reconfiguration inbound, update-source ${c.tip.addr}${c.bg.advertise ? `; network ${c.bg.nets.map((p) => p.cidr).join(", ")} (with a local blackhole / connected route so the network statement has a match)` : ""}.` : "",
      c.full ? `[Security policy] auto-firewall-nat-exclude enable already allows IKE/ESP from ${c.peerIp} and excludes IPsec from NAT. If WAN_LOCAL is drop-by-default and that feature is off, add accept rules for UDP 500/4500 and ESP from the peer${c.bg ? ", and TCP 179 from the BGP neighbor" : ""}.` : "",
      `[NAT exemption] ${c.nat ? `Requested: rely on auto-firewall-nat-exclude, and if a masquerade rule still matches VTI / policy traffic, add a higher-priority exclude for ${c.localNets.map((p) => p.cidr).join(", ")} -> ${c.remoteNets.map((p) => p.cidr).join(", ")}.` : "Not requested. Add an exclude if a masquerade rule on the WAN would rewrite VPN traffic."}`,
      `[Verify] Tools > CLI (or SSH operational mode): show vpn ike sa ; show vpn ipsec sa${c.pb ? "" : ` ; show interfaces vti ${vti}`}${c.bg ? " ; show ip bgp summary" : " ; show ip route"}. Commit with "commit ; save" (use commit-confirm if you manage the router over this path).`,
    ].filter(Boolean);
    return {
      title: `${side.label} (Ubiquiti EdgeRouter, EdgeOS)`,
      cli: ["configure", ...L, "commit ; save"].join("\n"),
      gui, api: `# EdgeOS has no first-party configuration API for IPsec. Apply the CLI tab (or Config Tree).`,
      verify, rollback,
      notes: [
        "EdgeRouter output is built from the EdgeOS route-based and policy-based IPsec documentation and is simulated only (no EdgeRouter in the lab).",
        "EdgeOS offers AES-GCM (aes128gcm128 / aes256gcm128) as well as AES-CBC. Classic EdgeOS BGP uses 'set protocols bgp <asn> ...' (not the VyOS 1.4 system-as form).",
        "EdgeOS has no FIPS mode and no official CIS benchmark.",
      ],
    };
  }

  const CAPS = {
    "unifi-network": {
      label: "UniFi Gateway, UniFi Network 8.x / 9.x (UDM / UXG / UCG)", vendor: "unifi",
      ikeEnc: CBC, espEnc: CBC, dh: ALLDH,
      note: "The UniFi Network Site-to-Site VPN UI offers AES-128 and AES-256 (CBC) with SHA-2 and DH 14-21; AES-GCM is not a UI option, so this tool keeps IKE and ESP on AES-CBC. Route-based (VTI, default) or policy-based. BGP is an FRR file upload (UniFi OS 4.1.13+ on supported models) and needs a Tunnel IP with Remote Networks set to None.",
      interop: { ikeLife: [300, 86400], espLife: [300, 86400], ts: "any|policy", bgp: "route-based VTI, FRR upload, supported models only" },
    },
    "edgeos": {
      label: "Ubiquiti EdgeRouter, EdgeOS (current firmware)", vendor: "edgerouter",
      ikeEnc: ENC, espEnc: ENC, dh: ALLDH,
      note: "EdgeOS IKE/ESP proposals include AES-CBC and AES-GCM (aes128gcm128 / aes256gcm128), SHA2-256/384/512 and DH 14-21. Route-based VTI or policy-based tunnels. BGP uses the classic 'set protocols bgp <asn>' syntax.",
      interop: { ikeLife: [120, 86400], espLife: [120, 86400], ts: "any|policy", bgp: "VTI only" },
    },
  };
  const TERMS = {
    ike: { unifi: "Settings > VPN > Site-to-Site VPN > Advanced (Manual) IKE", edgerouter: "vpn ipsec ike-group + site-to-site peer" },
    esp: { unifi: "Settings > VPN > Site-to-Site VPN > Advanced (Manual) ESP", edgerouter: "vpn ipsec esp-group + vti / tunnel" },
    pfs: { unifi: "Perfect Forward Secrecy + ESP DH Group", edgerouter: "esp-group pfs dh-groupN" },
    selectors: { unifi: "Remote / Local Networks (policy-based) or 0.0.0.0/0 on the VTI (route-based)", edgerouter: "tunnel N local/remote prefix (policy-based) or any/any on a VTI" },
    tunnelIf: { unifi: "Manual IPsec VTI (assigned automatically, vti64+)", edgerouter: "interfaces vti vtiN" },
    underlay: { unifi: "Local IP (WAN interface or address)", edgerouter: "site-to-site peer local-address + WAN interface" },
    zone: { unifi: "Policy Engine / zone firewall (Internal, External, Gateway, VPN)", edgerouter: "auto-firewall-nat-exclude + WAN_LOCAL / WAN_IN rules" },
    dpd: { unifi: "Dead peer detection (on by default; not a separate Site-to-Site field)", edgerouter: "ike-group dead-peer-detection" },
    vr: { unifi: "Main routing table (Policy Table / Routing)", edgerouter: "Main routing table (protocols static / bgp)" },
    gui: { unifi: "Settings > VPN > Site-to-Site VPN; Settings > Policy Table / Routing (static routes, BGP upload); Settings > Policy Engine / Security > Firewall", edgerouter: "Config Tree or CLI: vpn ipsec; interfaces vti; protocols static / bgp; firewall" },
    bgp: { unifi: "Settings > Routing > BGP (upload an FRR .conf)", edgerouter: "set protocols bgp <asn> neighbor / network" },
    nat: { unifi: "Policy Table > NAT masquerade exemption", edgerouter: "auto-firewall-nat-exclude + source-NAT exclude" },
  };
  const VENDORS = [["unifi", "UniFi Gateway (UDM / UXG / UCG)"], ["edgerouter", "Ubiquiti EdgeRouter (EdgeOS)"]];
  const DEFAULTS = { unifi: "unifi-network", edgerouter: "edgeos" };
  const PLACEHOLDERS = { unifi: { underlayIf: "WAN1", tunnelIf: "vti64 (assigned automatically, starting at vti64)" }, edgerouter: { underlayIf: "eth0", tunnelIf: "vti0" } };
  const LABELS = Object.fromEntries(VENDORS);
  const BGP_MODELS = "UDM-Pro, UDM-SE, UDM-Pro-Max, UDM Beast, UCG-Fiber, UCG-Max, UCG-Ultra, UCG-Industrial, UXG-Enterprise, UDW, EFG or EF-Core";

  function check(m, add) {
    m.sides.forEach((s, i) => {
      const tag = s.label || "Side " + (i + 1);
      if (s.vendor === "unifi") {
        if (!s.policyBased && s.tunnelIf && !/^(vti)?\d+$/i.test(s.tunnelIf)) add("warn", "unifi-vti", `${tag}: UniFi manual IPsec VTI names are vtiN (assigned automatically, starting at vti64); rendering ${vtiUnifi(s)}.`);
        if (s.policyBased && m.routing.type === "bgp") add("error", "unifi-bgp-policy", `${tag}: BGP over the tunnel needs a route-based VPN with a Tunnel IP; a policy-based UniFi tunnel has no VTI to peer on.`, "Set VPN Method to Route Based and assign a Tunnel IP; leave Remote Networks set to None.");
        if (s.policyBased) add("info", "unifi-policy-based", `${tag}: policy-based IPsec: the local and remote networks must match the peer exactly; the peer must use the mirrored selectors / proxy IDs.`);
        if (m.routing.type === "bgp") add("info", "unifi-bgp", `${tag}: UniFi BGP is an FRR file upload at Settings > Routing > BGP. It needs UniFi OS 4.1.13+ on ${BGP_MODELS}. The original UDM and some UXG models have no BGP. Leave Remote Networks set to None.`);
        add("info", "unifi-gui", `${tag}: UniFi Site-to-Site IPsec is configured in UniFi Network (Settings > VPN); there is no configuration CLI.`);
        add("info", "sim-only", `${tag}: ${LABELS.unifi} output is simulated only (built from vendor documentation, not run on a live device); see docs/TESTING.md.`);
      }
      if (s.vendor === "edgerouter") {
        if (!s.policyBased && !/^(vti)?\d+$/i.test(s.tunnelIf || "")) add("error", "er-vti", `${tag}: EdgeRouter tunnel interface must be vtiN (or just the number).`);
        if (s.policyBased && m.routing.type === "bgp") add("error", "er-bgp-policy", `${tag}: BGP over the tunnel needs a VTI; a policy-based EdgeOS tunnel has no tunnel addresses to peer on.`, "Use route-based (VTI) on the EdgeRouter.");
        if (s.policyBased) add("info", "er-policy-based", `${tag}: policy-based IPsec: the local/remote prefixes must match the peer exactly; the peer must use the mirrored selectors / proxy IDs.`);
        add("info", "sim-only", `${tag}: ${LABELS.edgerouter} output is simulated only (built from vendor documentation, not run on a live device); see docs/TESTING.md.`);
      }
    });
    if (m.profile === "fips") m.sides.forEach((s) => {
      if (s.vendor === "unifi" || s.vendor === "edgerouter") add("warn", "fips-no-mode", `${s.label}: ${LABELS[s.vendor]} has no FIPS-CC mode; the algorithms are aligned only. Check the vendor's CMVP certificate for your release before claiming FIPS.`);
    });
  }

  ITM.registerVendor({
    renderers: { unifi: renderUnifi, edgerouter: renderEdgerouter },
    caps: CAPS, defaultCaps: DEFAULTS, terms: TERMS, vendors: VENDORS, placeholders: PLACEHOLDERS,
    check, policyBased: ["unifi", "edgerouter"],
  });
  Object.assign(ITM, { renderUnifi, renderEdgerouter });
  return ITM;
});
