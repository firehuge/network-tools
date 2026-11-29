/* IPSEC Tunnel Maker: F5 BIG-IP renderer (TMOS 15.1 / 16.1 / 17.1, LTM licence; BGP needs the Routing Bundle).
 * Route-based IPsec on BIG-IP is "interface mode": an IPsec policy (mode interface), a 0.0.0.0/0 traffic selector,
 * an IPsec tunnel profile, a tunnel object (local/remote underlay addresses) that behaves like a VLAN, a self IP on the
 * tunnel, and an IKEv2 peer that references the traffic selector. Routing is TMOS static routes or ZebOS BGP (imish)
 * after dynamic routing is enabled on the route domain. Pure functions, no network, no storage, PSK placeholder only.
 * Lab-tested on BIG-IP VE 17.1.2.2 (docs/TESTING.md). */
(function (root, install) {
  if (typeof module === "object" && module.exports) module.exports = install;
  else if (root.ITM) install(root.ITM);
})(typeof self !== "undefined" ? self : this, function install(ITM) {
  "use strict";
  if (ITM.__bigipInstalled) return ITM;
  ITM.__bigipInstalled = true;
  const { parseCidr, effectiveCrypto, bgpInfo, PSK_PLACEHOLDER, ENC, isIkev1 } = ITM;
  const names = ITM.names;
  const isGcm = (e) => /gcm/.test(e);
  const ipOnly = (s) => { const c = parseCidr(s); return c ? c.addr : ""; };

  // BIG-IP algorithm vocabulary (tmsh / iControl REST values, checked against the 17.1.2.2 schema).
  const F5 = {
    p1enc: (e) => ({ "aes-256-gcm": "aes-gcm256", "aes-128-gcm": "aes-gcm128", "aes-256-cbc": "aes256", "aes-128-cbc": "aes128" })[e],
    p2enc: (e) => ({ "aes-256-gcm": "aes-gcm256", "aes-128-gcm": "aes-gcm128", "aes-256-cbc": "aes256", "aes-128-cbc": "aes128" })[e],
    p2auth: (esp) => (isGcm(esp.enc) ? F5.p2enc(esp.enc) : esp.integ),
    dh: (g) => ({ 14: "modp2048", 15: "modp3072", 16: "modp4096", 19: "ecp256", 20: "ecp384", 21: "ecp521" })[g],
    min: (sec) => Math.max(1, Math.round(sec / 60)),
    gui: { "aes-gcm256": "AES-GCM256", "aes-gcm128": "AES-GCM128", aes256: "AES256", aes128: "AES128", sha256: "SHA-256", sha384: "SHA-384", sha512: "SHA-512",
      modp2048: "MODP2048", modp3072: "MODP3072", modp4096: "MODP4096", ecp256: "ECP256", ecp384: "ECP384", ecp521: "ECP521" },
  };
  const G = (v) => F5.gui[v] || v;

  function ctx(m, i, opts) {
    const side = m.sides[i], peer = m.sides[1 - i];
    const eff = effectiveCrypto(m), n = names(m, side);
    const rd = +side.routeDomain || 0, pct = rd ? `%${rd}` : "";
    const tun = String(side.tunnelIf || n.stem).replace(/[^A-Za-z0-9_.-]/g, "-").slice(0, 31);
    return {
      side, peer, eff, n, rd, pct, tun, psk: (opts && opts.psk) || PSK_PLACEHOLDER,
      und: parseCidr(side.underlayIp) || parseCidr("0.0.0.0/32"), tip: parseCidr(side.tunnelIp) || parseCidr("0.0.0.0/30"),
      ptip: parseCidr(peer.tunnelIp) || parseCidr("0.0.0.0/30"), peerIp: ipOnly(peer.underlayIp),
      localNets: (side.localNets || []).map(parseCidr).filter(Boolean), remoteNets: (peer.localNets || []).map(parseCidr).filter(Boolean),
      full: !m.existingTunnel, bg: bgpInfo(m, i), stat: m.routing.type === "static",
      lb: side.testLoopback && side.testLoopback.ip ? parseCidr(side.testLoopback.ip) : null,
      plb: peer.testLoopback && peer.testLoopback.ip ? parseCidr(peer.testLoopback.ip) : null,
      lanVlan: side.lanIf || "internal", wanVlan: side.underlayIf || "external", wanSelf: side.underlaySelf || "",
      ros: peer.vendor === "routeros",
    };
  }

  function renderBigip(m, i, opts) {
    const c = ctx(m, i, opts), { side, eff, n, pct, tun } = c;
    const P2 = `${n.stem}-P2`, TS = `${n.stem}-TS`, PROF = `${n.stem}-PROF`, PEER = `${n.stem}-PEER`, SELF = `${n.stem}-SELF`;
    const lbVlan = side.testLoopback && side.testLoopback.name ? side.testLoopback.name : `${n.stem}-LO`;
    const lbSelf = `${lbVlan}-SELF`;
    const p1 = { enc: F5.p1enc(eff.ike.enc), hash: eff.ike.integ, prf: eff.ike.integ, dh: F5.dh(eff.ike.dh), life: F5.min(eff.ike.life) };
    const p2 = { enc: F5.p2enc(eff.esp.enc), auth: F5.p2auth(eff.esp), pfs: [14, 15, 16].includes(+eff.esp.pfs) ? F5.dh(eff.esp.pfs) : "none", life: F5.min(eff.esp.life) };
    const tunSvc = c.bg ? "replace-all-with { tcp:179 }" : "none";
    const L = [], T = (x) => L.push(`tmsh ${x}`), H = (t) => L.push(`# --- ${t}`);
    const fwdName = (k, dir) => `${n.stem}-FWD-${dir}${k + 1}`;
    L.push(`# Run from bash on the BIG-IP (or drop the leading "tmsh " inside tmsh). Object names: ${n.stem}-*. Partition /Common${c.rd ? `, route domain ${c.rd}` : ""}.`);
    if (c.full) {
      H("Underlay: the self IP that owns " + c.und.addr + " must accept IKE (UDP 500/4500) and ESP (IP protocol 50)");
      if (c.wanSelf) T(`modify net self ${c.wanSelf} allow-service add { udp:500 udp:4500 50:0 }`);
      else L.push(`# tmsh modify net self <self IP on VLAN ${c.wanVlan} with ${c.und.addr}> allow-service add { udp:500 udp:4500 50:0 }`);
      H("IPsec policy (phase 2), interface mode = route-based. IKEv2 rekeys the child SA with the IKE peer's DH group (PFS " + p1.dh + ")");
      T(`create net ipsec ipsec-policy ${P2} protocol esp mode interface ike-phase2-encrypt-algorithm ${p2.enc} ike-phase2-auth-algorithm ${p2.auth} ike-phase2-perfect-forward-secrecy ${p2.pfs} ike-phase2-lifetime ${p2.life}`);
      H("Traffic selector 0.0.0.0/0 <-> 0.0.0.0/0 (routing decides what enters the tunnel)");
      T(`create net ipsec traffic-selector ${TS} source-address 0.0.0.0/0${pct} destination-address 0.0.0.0/0${pct} ipsec-policy ${P2}`);
      H("IPsec tunnel profile and tunnel interface");
      T(`create net tunnels ipsec ${PROF} defaults-from ipsec traffic-selector ${TS}`);
      T(`create net tunnels tunnel ${tun} profile ${PROF} local-address ${c.und.addr}${pct} remote-address ${c.peerIp}${pct} mtu 1400 description "${n.stem} to ${c.peer.label || c.peerIp}"`);
      H(isIkev1(m) ? "IKE peer (phase 1), IKEv1 main mode, pre-shared key, IDs = underlay addresses" : "IKE peer (phase 1), IKEv2 only, pre-shared key, IDs = underlay addresses");
      T(`create net ipsec ike-peer ${PEER} remote-address ${c.peerIp}${pct} version replace-all-with { ${isIkev1(m) ? "v1" : "v2"} } my-id-type address my-id-value ${c.und.addr} peers-id-type address peers-id-value ${c.peerIp} phase1-auth-method pre-shared-key preshared-key "${c.psk}" phase1-encrypt-algorithm ${p1.enc} phase1-hash-algorithm ${p1.hash} prf ${p1.prf} phase1-perfect-forward-secrecy ${p1.dh} lifetime ${p1.life} dpd-delay ${m.dpd ? 30 : 0} nat-traversal ${m.natT ? "on" : "off"}${side.passive || c.ros ? " passive true" : ""} traffic-selector replace-all-with { ${TS} }`);
      if (c.rd) T(`modify net route-domain ${c.rd} vlans add { ${tun} }`);
      H("Tunnel self IP (the /30 inside the tunnel)");
      T(`create net self ${SELF} address ${c.tip.addr}${pct}/${c.tip.len} vlan ${tun} allow-service ${tunSvc} traffic-group traffic-group-local-only`);
      if (c.lb) {
        H("Test loopback: BIG-IP has no loopback interface; a self IP on a VLAN with no members answers ping");
        T(`create net vlan ${lbVlan} description "${n.stem} test loopback"`);
        if (c.rd) T(`modify net route-domain ${c.rd} vlans add { ${lbVlan} }`);
        T(`create net self ${lbSelf} address ${c.lb.addr}${pct}/${c.lb.len === 32 ? 24 : c.lb.len} vlan ${lbVlan} allow-service none traffic-group traffic-group-local-only`);
      }
    }
    if (c.stat) {
      H("Static routes: interface mode needs an interface route to the tunnel (a gateway route works only for routes learned over the tunnel by BGP)");
      c.remoteNets.forEach((p, k) => T(`create net route ${n.rt(k)} network ${p.addr}${pct}/${p.len} interface ${tun}`));
    }
    if (c.bg) {
      H("BGP (ZebOS): enable dynamic routing on the route domain, then configure in imish");
      if (!c.full) L.push(`# Switching an existing static tunnel to BGP: delete the old static routes first (tmsh delete net route ${n.rt(0)} ...).`);
      if (!c.full) T(`modify net self ${SELF} allow-service replace-all-with { tcp:179 }`);
      T(`modify net route-domain ${c.rd} routing-protocol add { BGP }`);
      L.push(`imish${c.rd ? ` -r ${c.rd}` : ""} <<'ITM_IMISH'`, `enable`, `configure terminal`, `router bgp ${c.bg.as}`, ` bgp router-id ${c.bg.rid}`,
        ` neighbor ${c.bg.peerIp} remote-as ${c.bg.peerAs}`, ` neighbor ${c.bg.peerIp} description ${n.stem}`, ` neighbor ${c.bg.peerIp} update-source ${c.tip.addr}`,
        ` neighbor ${c.bg.peerIp} soft-reconfiguration inbound`,
        ...(c.bg.advertise ? [` address-family ipv4 unicast`, ...c.bg.nets.map((p) => `  network ${p.cidr}`), ` exit-address-family`] : []),
        `end`, `write memory`, `ITM_IMISH`);
      if (c.bg.advertise) L.push(`# The network statements need a route in the BIG-IP routing table: a connected self IP (as for the test loopback) or a TMOS static route to the LAN next hop.`);
    }
    if (c.full) {
      H("Forwarding (transit traffic between the LAN VLAN and the tunnel). BIG-IP without AFM forwards only through virtual servers");
      c.remoteNets.forEach((p, k) => T(`create ltm virtual ${fwdName(k, "OUT")} destination ${p.addr}${pct}:any mask ${maskOf(p.len)} ip-forward profiles replace-all-with { fastL4 } vlans-enabled vlans replace-all-with { ${c.lanVlan} } source ${(c.localNets[0] || p).cidr} translate-address disabled translate-port disabled`));
      c.localNets.forEach((p, k) => T(`create ltm virtual ${fwdName(k, "IN")} destination ${p.addr}${pct}:any mask ${maskOf(p.len)} ip-forward profiles replace-all-with { fastL4 } vlans-enabled vlans replace-all-with { ${tun} } source ${(c.remoteNets[0] || p).cidr} translate-address disabled translate-port disabled`));
      L.push(`# With AFM provisioned, also allow ${c.localNets.map((p) => p.cidr).join(", ")} <-> ${c.remoteNets.map((p) => p.cidr).join(", ")} in the network firewall policy (route domain or global context).`);
      L.push(m.natExempt ? `# NAT exemption: the forwarding virtual servers above translate nothing (translate-address disabled, no SNAT pool); keep any SNAT/automap off these virtuals.`
        : `# NAT exemption: not requested. BIG-IP does not SNAT forwarded traffic unless a virtual server or SNAT object says so; keep "Source Address Translation: None" on these virtuals.`);
      H("TCP MSS over the tunnel (optional): use a fastL4 profile with MSS override, e.g. tmsh create ltm profile fastl4 " + n.stem + "-FL4 defaults-from fastL4 mss-override 1360");
      T(`save sys config`);
    }
    const ping = c.lb && c.plb ? `ping -c 5 -I ${c.lb.addr} ${c.plb.addr}` : `ping -c 5 ${c.ptip.addr}`;
    const verify = [`tmsh show sys failover   # must be active: a forced_offline/standby unit drops IKE silently`, `tmsh show net ipsec ike-sa peer-ip ${c.peerIp}`, `tmsh show net ipsec ipsec-sa`, `tmsh show net tunnels tunnel ${tun}`, `tmsh list net route one-line | grep ${n.stem}`,
      ...(c.bg ? [`imish${c.rd ? ` -r ${c.rd}` : ""} -e "show ip bgp summary"`, `imish${c.rd ? ` -r ${c.rd}` : ""} -e "show ip route bgp"`] : []),
      `${ping}${c.rd ? `   (route domain ${c.rd}: rdexec ${c.rd} ping ...)` : ""}`,
      `# IKE problems: /var/log/ipsec.log (tmsh modify net ipsec ike-daemon ikedaemon log-level debug2 only while troubleshooting, then back to info).`];
    const gui = [
      `[Underlay] Network > Self IPs > (the self IP with ${c.und.addr} on VLAN ${c.wanVlan}): Port Lockdown Allow Custom: UDP 500, UDP 4500, Protocol 50 (ESP). Update.`,
      `[IPsec] Network > IPsec > IPsec Policies > Create: Name ${P2}; IPsec Protocol ESP; Mode Interface; IKE Phase 2 Authentication Algorithm ${G(p2.auth)}; Encryption Algorithm ${G(p2.enc)}; Perfect Forward Secrecy ${p2.pfs === "none" ? "None (IKEv2 uses the IKE peer group " + G(p1.dh) + ")" : G(p2.pfs)}; Lifetime ${p2.life} minutes. Finished.`,
      `[Selectors] Network > IPsec > Traffic Selectors > Create: Name ${TS}; Source IP Address 0.0.0.0/0; Destination IP Address 0.0.0.0/0; Direction Both; Action Protect; IPsec Policy Name ${P2}. Finished.`,
      `[Interface] Network > Tunnels > Profiles > IPsec > Create: Name ${PROF}; Parent Profile ipsec; Traffic Selector ${TS}. Then Network > Tunnels > Tunnel List > Create: Name ${tun}; Profile ${PROF}; Local Address ${c.und.addr}; Remote Address Specify ${c.peerIp}; MTU 1400. Network > Self IPs > Create: Name ${SELF}; IP Address ${c.tip.addr}; Netmask ${maskOf(c.tip.len)}; VLAN/Tunnel ${tun}; Port Lockdown ${c.bg ? "Allow Custom TCP 179" : "Allow None"}; Traffic Group traffic-group-local-only.`,
      `[IKE] Network > IPsec > IKE Peers > Create: Name ${PEER}; Remote Address ${c.peerIp}; State Enabled; Version ${isIkev1(m) ? "IKEv1 only" : "IKEv2 only"}; Authentication Method Preshared Key (paste the PSK); Encryption Algorithm ${G(p1.enc)}; Authentication (Hash) Algorithm ${G(p1.hash)}; Pseudo-Random Function ${G(p1.prf)}; Perfect Forward Secrecy ${G(p1.dh)}; Lifetime ${p1.life} minutes; My Identifier Type Address ${c.und.addr}; Peer's Identifier Type Address ${c.peerIp}; NAT Traversal ${m.natT || c.ros ? "On" : "Off"}; Dead Peer Detection Interval ${m.dpd ? "30" : "0 (off)"}${side.passive ? "; Passive On" : ""}; Traffic Selector: move ${TS} to Selected. Finished.`,
      ...(c.lb ? [`[Test loopback] Network > VLANs > Create ${lbVlan} with no interfaces; Network > Self IPs > Create ${lbSelf} ${c.lb.addr}/${c.lb.len === 32 ? 24 : c.lb.len} on VLAN ${lbVlan}, Port Lockdown Allow None.`] : []),
      ...(c.stat ? [`[Static routes] Network > Routes > Add (one per network): ${c.remoteNets.map((p, k) => `Name ${n.rt(k)}, Destination ${p.addr}, Netmask ${maskOf(p.len)}, Resource Use VLAN/Tunnel, VLAN/Tunnel ${tun}`).join("; ")}.`] : []),
      ...(c.bg ? [`[BGP] Network > Route Domains > ${c.rd} > Dynamic Routing Protocols: move BGP to Enabled. Update. BGP itself has no GUI: open the BIG-IP shell, run imish${c.rd ? ` -r ${c.rd}` : ""} and paste the "router bgp ${c.bg.as}" block from the CLI tab (neighbor ${c.bg.peerIp} remote-as ${c.bg.peerAs}${c.bg.advertise ? `, network ${c.bg.nets.map((p) => p.cidr).join(", ")}` : ""}), then write memory.`] : []),
      `[Security policy] Local Traffic > Virtual Servers > Create (Type Forwarding (IP)), one per direction: ${c.remoteNets.map((p, k) => `${fwdName(k, "OUT")} destination ${p.cidr}, VLAN ${c.lanVlan}`).concat(c.localNets.map((p, k) => `${fwdName(k, "IN")} destination ${p.cidr}, VLAN ${tun}`)).join("; ")}; Protocol All, Profile fastL4, Source Address Translation None. With AFM: Security > Network Firewall > Active Rules, allow the same networks.`,
      `[NAT exemption] ${m.natExempt ? "" : "(Not requested.) "}Keep Source Address Translation None on the forwarding virtual servers and do not attach a SNAT pool to traffic for ${c.remoteNets.map((p) => p.cidr).join(", ")}.`,
      `[Verify] Network > IPsec > IPsec Security Associations (and IKE Security Associations): both SAs listed for ${c.peerIp}. Network > Tunnels > Tunnel List > ${tun}: status. Network > Routes: ${c.bg ? "BGP routes (imish show ip route bgp)" : "static routes active"}. Statistics > Module Statistics > Network > IPsec. System > Configuration > Save (or tmsh save sys config).`,
    ];
    const rest = (method, path, body) => `${method} /mgmt/tm/${path}${body ? "\n" + JSON.stringify(body) : ""}`;
    const api = [`# iControl REST (Basic auth or X-F5-Auth-Token, https://<mgmt>/mgmt/tm/...). One call per block, in order:`];
    if (c.full) api.push(
      rest("POST", "net/ipsec/ipsec-policy", { name: P2, protocol: "esp", mode: "interface", ikePhase2EncryptAlgorithm: p2.enc, ikePhase2AuthAlgorithm: p2.auth, ikePhase2PerfectForwardSecrecy: p2.pfs, ikePhase2Lifetime: p2.life }),
      rest("POST", "net/ipsec/traffic-selector", { name: TS, sourceAddress: `0.0.0.0/0${pct}`, destinationAddress: `0.0.0.0/0${pct}`, ipsecPolicy: P2 }),
      rest("POST", "net/tunnels/ipsec", { name: PROF, defaultsFrom: "/Common/ipsec", trafficSelector: TS }),
      rest("POST", "net/tunnels/tunnel", { name: tun, profile: PROF, localAddress: c.und.addr + pct, remoteAddress: c.peerIp + pct, mtu: 1400 }),
      rest("POST", "net/ipsec/ike-peer", { name: PEER, remoteAddress: c.peerIp + pct, version: [isIkev1(m) ? "v1" : "v2"], myIdType: "address", myIdValue: c.und.addr, peersIdType: "address", peersIdValue: c.peerIp,
        phase1AuthMethod: "pre-shared-key", presharedKey: c.psk, phase1EncryptAlgorithm: p1.enc, phase1HashAlgorithm: p1.hash, prf: p1.prf, phase1PerfectForwardSecrecy: p1.dh, lifetime: p1.life,
        dpdDelay: m.dpd ? 30 : 0, natTraversal: m.natT || c.ros ? "on" : "off", trafficSelector: [TS] }),
      rest("POST", "net/self", { name: SELF, address: `${c.tip.addr}${pct}/${c.tip.len}`, vlan: tun, allowService: c.bg ? ["tcp:179"] : "none", trafficGroup: "traffic-group-local-only" }));
    if (c.stat) c.remoteNets.forEach((p, k) => api.push(rest("POST", "net/route", { name: n.rt(k), network: `${p.addr}${pct}/${p.len}`, interface: `/Common/${tun}` })));
    if (c.bg) api.push(rest("PATCH", `net/route-domain/~Common~${c.rd}`, { routingProtocol: ["BGP"] }), `# BGP: POST /mgmt/tm/util/bash {"command":"run","utilCmdArgs":"-c 'imish -e \\"...\\"'"} or use tmsh net routing bgp (TMOS 14.1+); the imish block is in the CLI tab.`);
    api.push(rest("POST", "sys/config", { command: "save" }));
    const rollback = [`# Reverse order. Run from bash on the BIG-IP.`];
    if (c.bg) rollback.push(`imish${c.rd ? ` -r ${c.rd}` : ""} -e "configure terminal" -e "router bgp ${c.bg.as}" -e "no neighbor ${c.bg.peerIp}"${c.bg.advertise ? c.bg.nets.map((p) => ` -e "no network ${p.cidr}"`).join("") : ""} -e "end" -e "write memory"`,
      `# (only if no other BGP neighbor remains: tmsh modify net route-domain ${c.rd} routing-protocol delete { BGP })`);
    if (c.stat) c.remoteNets.forEach((p, k) => rollback.push(`tmsh delete net route ${n.rt(k)}`));
    if (c.full) {
      c.remoteNets.forEach((p, k) => rollback.push(`tmsh delete ltm virtual ${fwdName(k, "OUT")}`));
      c.localNets.forEach((p, k) => rollback.push(`tmsh delete ltm virtual ${fwdName(k, "IN")}`));
      if (c.lb) rollback.push(`tmsh delete net self ${lbSelf}`, `tmsh delete net vlan ${lbVlan}`);
      rollback.push(`tmsh delete net self ${SELF}`, `tmsh delete net ipsec ike-peer ${PEER}`, `tmsh delete net tunnels tunnel ${tun}`, `tmsh delete net tunnels ipsec ${PROF}`,
        `tmsh delete net ipsec traffic-selector ${TS}`, `tmsh delete net ipsec ipsec-policy ${P2}`,
        c.wanSelf ? `# (if no other IPsec peer uses it) tmsh modify net self ${c.wanSelf} allow-service delete { udp:500 udp:4500 50:0 }` : `# (if no other IPsec peer uses it) remove UDP 500/4500 and protocol 50 from the underlay self IP's port lockdown`);
    }
    rollback.push(`tmsh save sys config`);
    const notes = [`F5 BIG-IP interface-mode IPsec (TMOS 17.1). With IKEv2 the child SA PFS group comes from the IKE peer (phase1-perfect-forward-secrecy ${p1.dh}); the IPsec policy PFS field takes MODP groups only and is ignored for IKEv2${p2.pfs === "none" ? ", so it is left at none" : ""}.`,
      `Lifetimes are in minutes on BIG-IP (phase 1 ${p1.life}, phase 2 ${p2.life}).`];
    return { title: `${side.label} (F5 BIG-IP)`, cli: L.join("\n"), gui, api: api.join("\n\n"), verify: verify.join("\n"), rollback: rollback.join("\n"), notes };
  }
  function maskOf(len) { const v = len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0; return [24, 16, 8, 0].map((s) => (v >>> s) & 255).join("."); }

  // interop: lifetime ranges in seconds, traffic selectors, BGP.
  const CBC = ["aes-256-cbc", "aes-128-cbc"]; // lab, 17.1.2.2: AES-GCM IKE SA -> NO_PROPOSAL_CHOSEN (strongSwan); AES-GCM ESP not decrypted by FortiOS
  const CAPS = {
    "bigip-17": { label: "F5 BIG-IP 15.1 / 16.1 / 17.1 (interface-mode IPsec)", vendor: "bigip", ikeEnc: CBC, espEnc: CBC, dh: [14, 15, 16, 19, 20, 21],
      note: "Phase 1 uses AES-CBC with SHA-2: the tmsh schema accepts aes-gcm for the IKE peer, but in lab testing on 17.1.2.2 an AES-GCM IKE SA failed with NO_PROPOSAL_CHOSEN against strongSwan (VyOS), and AES-GCM ESP from the BIG-IP was received but never decrypted by FortiOS 7.x (VyOS accepted it). ITM therefore uses AES-CBC + SHA-2 for both phases on any tunnel with a BIG-IP end. With IKEv2 the child SA PFS group is the IKE peer's DH group (the IPsec policy PFS field lists MODP only and is ignored), so PFS must equal the IKE DH group. Route-based = IPsec policy mode interface + 0.0.0.0/0 traffic selector + tunnel object. BGP needs the Routing Bundle licence and dynamic routing enabled on the route domain.",
      interop: { ikeLife: [60, 86400 * 365], espLife: [60, 86400 * 365], ts: "any", bgp: "yes (ZebOS, Routing Bundle)" } },
    "bigip-fips": { label: "F5 BIG-IP FIPS platform / VE with FIPS licence", vendor: "bigip", ikeEnc: CBC, espEnc: CBC, dh: [14, 15, 16, 19, 20, 21],
      note: "Use a BIG-IP platform or VE edition with a FIPS 140 validated module for your release (check the CMVP certificate); algorithms as bigip-17.",
      interop: { ikeLife: [60, 86400 * 365], espLife: [60, 86400 * 365], ts: "any", bgp: "yes (ZebOS, Routing Bundle)" } },
  };
  const TERMS = {
    ike: { bigip: "IKE Peer (net ipsec ike-peer, IKEv2)" }, esp: { bigip: "IPsec Policy (net ipsec ipsec-policy, mode interface)" },
    pfs: { bigip: "IPsec Policy: Perfect Forward Secrecy (MODP groups only)" }, selectors: { bigip: "Traffic Selector (0.0.0.0/0 for interface mode)" },
    tunnelIf: { bigip: "Tunnel (net tunnels tunnel, IPsec profile) + self IP" }, underlay: { bigip: "Tunnel local address (a self IP, Port Lockdown UDP 500/4500 + ESP)" },
    zone: { bigip: "Forwarding virtual servers (AFM network firewall if provisioned)" }, dpd: { bigip: "IKE Peer DPD Interval (dpd-delay)" },
    vr: { bigip: "Route domain (0 by default)" }, gui: { bigip: "Network > IPsec / Tunnels / Self IPs / Routes / Route Domains; Local Traffic > Virtual Servers" },
    bgp: { bigip: "imish (ZebOS) router bgp, after Route Domain > Dynamic Routing Protocols BGP" }, nat: { bigip: "Forwarding virtual server with Source Address Translation None" },
  };
  function check(m, add) {
    m.sides.forEach((s, i) => {
      if (s.vendor !== "bigip") return;
      const tag = s.label || "Side " + (i + 1);
      if (/[^A-Za-z0-9_.-]/.test(s.tunnelIf || "")) add("warn", "f5-name", `${tag}: BIG-IP object names take letters, digits, dot, dash and underscore; "${s.tunnelIf}" is rendered with dashes.`);
      if (!s.underlaySelf) add("info", "f5-lockdown", `${tag}: give the underlay self IP name (field "underlaySelf") to render its Port Lockdown change (UDP 500/4500 + ESP); otherwise the CLI shows a placeholder line.`);
      if (m.routing.type === "bgp") add("info", "f5-bgp", `${tag}: BGP on BIG-IP needs the Routing Bundle licence (tmsh show sys license) and dynamic routing enabled on route domain ${+s.routeDomain || 0}; BGP is configured in imish.`);
      const eff = effectiveCrypto(m);
      if (+eff.esp.pfs !== +eff.ike.dh) add("warn", "f5-pfs", `${tag}: with IKEv2 BIG-IP rekeys child SAs with the IKE DH group (${eff.ike.dh}), not the PFS group ${eff.esp.pfs}; the peer's PFS group must be ${eff.ike.dh} or rekeys fail.`, "Set PFS = IKE DH group.");
      if (m.sides[1 - i].vendor === "routeros") {
        add("warn", "f5-ros", `${tag}: BIG-IP <-> RouterOS remains a lab FAIL even with NAT-T off and the BIG-IP as the responder (RouterOS initiates the narrow traffic selectors). On 17.1.2.2 / RouterOS 7.24 IKE and four child SAs install, but RouterOS still floats IKE to UDP 4500 with NAT-T off and no NAT, BIG-IP keeps the IKE SA on 4500, and data-plane pings fail both ways (100% loss). When BIG-IP initiates on UDP 500, RouterOS logs "identity not found" for the BIG-IP address.`, "Leave NAT-T off unless a real NAT sits between the peers. Do not rely on this pair on these versions.");
        if (m.natT) add("warn", "f5-ros-natt", `${tag}: NAT-T is on. For a BIG-IP <-> RouterOS pair leave it off unless there is a real NAT: RouterOS may float IKE to UDP 4500, and BIG-IP then UDP-encapsulates ESP.`);
      }
    });
  }

  ITM.registerVendor({ renderers: { bigip: renderBigip }, caps: CAPS, defaultCaps: { bigip: "bigip-17" }, terms: TERMS, vendors: [["bigip", "F5 BIG-IP (TMOS 15.1+)"]],
    placeholders: { bigip: { underlayIf: "external (VLAN of the underlay self IP)", tunnelIf: "ITM-TUN (tunnel object name)" } }, check });
  Object.assign(ITM, { renderBigip, F5 });
  return ITM;
});
