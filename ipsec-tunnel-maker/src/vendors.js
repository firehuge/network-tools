/* IPSEC Tunnel Maker: additional on-prem vendor renderers (phase 4).
 * Juniper SRX (Junos), Cisco ASA / ASAv, Check Point (Gaia + SmartConsole), Sophos Firewall (SFOS), SonicWall (SonicOS 7),
 * Forcepoint NGFW (SMC), Barracuda CloudGen Firewall, and the full Cisco FTD renderer (FDM + FMC + both REST APIs).
 * Installs itself into the core through ITM.registerVendor. Pure functions, no network, no storage, PSK placeholder only.
 * Every renderer is built from the vendor's public documentation (URLs in docs/VENDORS.md); none of these vendors
 * has been run live in the lab (see docs/TESTING.md). */
(function (root, install) {
  if (typeof module === "object" && module.exports) module.exports = install;
  else if (root.ITM) install(root.ITM);
})(typeof self !== "undefined" ? self : this, function install(ITM) {
  "use strict";
  if (ITM.__vendorsInstalled) return ITM;
  ITM.__vendorsInstalled = true;
  const { parseCidr, effectiveCrypto, bgpInfo, PSK_PLACEHOLDER } = ITM;
  const names = ITM.names;
  const ENC = ITM.ENC;
  const isGcm = (e) => /gcm/.test(e);
  const bits = (e) => (/256/.test(e) ? 256 : 128);
  const ipOnly = (s) => { const c = parseCidr(s); return c ? c.addr : ""; };
  const num = (s, d) => { const x = String(s || "").match(/(\d+)\s*$/); return x ? +x[1] : d; };
  const ALLDH = [14, 15, 16, 19, 20, 21];
  const xesc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

  // Common view of one side of the tunnel.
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
      lan: side.zoneLan || "trust",
    };
  }
  const natNote = (c, how) => (c.nat ? how : `NAT exemption: not requested for this tunnel. Add it (${how.replace(/^NAT exemption: /, "")}) when a source NAT / PAT rule covers ${c.localNets.map((p) => p.cidr).join(", ")} -> ${c.remoteNets.map((p) => p.cidr).join(", ")}.`);
  const R = {}; // renderers, filled by the parts below

  // ================================================================ Juniper SRX (Junos OS 21.4+ / 22.x / 23.x), route-based st0
  const JUN = {
    enc: (e) => e,
    ikeAuth: (h) => ({ sha256: "sha-256", sha384: "sha-384", sha512: "sha-512" })[h],
    espAuth: (h) => ({ sha256: "hmac-sha-256-128", sha384: "hmac-sha-384", sha512: "hmac-sha-512" })[h],
  };
  R.junos = function renderJunos(m, i, opts) {
    const c = ctx(m, i, opts), { side, eff, n } = c;
    const unit = num(side.tunnelIf, 10), st = `st0.${unit}`;
    const ext = /\.\d+$/.test(side.underlayIf || "") ? side.underlayIf : `${side.underlayIf || "ge-0/0/0"}.0`;
    const wan = side.zoneWan || "untrust", vpnz = n.zoneVpn, lan = c.lan;
    const P1 = `${n.stem}-IKE-P`, IP1 = `${n.stem}-IKE-POL`, GW = n.gw, P2 = `${n.stem}-ESP-P`, IP2 = `${n.stem}-ESP-POL`, VPN = n.stem;
    const L = [], S = (x) => L.push(`set ${x}`), H = (t) => L.push(`# --- ${t}`);
    if (c.full) {
      H("Interfaces and zones");
      S(`interfaces st0 unit ${unit} family inet address ${c.tip.addr}/${c.tip.len}`);
      S(`interfaces st0 unit ${unit} description "${n.stem} to ${c.peer.label || c.peerIp}"`);
      if (c.lb && side.testLoopback.name) { S(`interfaces lo0 unit 0 family inet address ${c.lb.addr}/32`); S(`security zones security-zone ${lan} interfaces lo0.0 host-inbound-traffic system-services ping`); }
      S(`security zones security-zone ${vpnz} interfaces ${st} host-inbound-traffic system-services ping`);
      if (c.bg) S(`security zones security-zone ${vpnz} interfaces ${st} host-inbound-traffic protocols bgp`);
      S(`security zones security-zone ${wan} interfaces ${ext} host-inbound-traffic system-services ike`);
      H("IKE (phase 1)");
      S(`security ike proposal ${P1} authentication-method pre-shared-keys`);
      S(`security ike proposal ${P1} dh-group group${eff.ike.dh}`);
      S(`security ike proposal ${P1} authentication-algorithm ${JUN.ikeAuth(eff.ike.integ)}`);
      S(`security ike proposal ${P1} encryption-algorithm ${JUN.enc(eff.ike.enc)}`);
      S(`security ike proposal ${P1} lifetime-seconds ${eff.ike.life}`);
      S(`security ike policy ${IP1} proposals ${P1}`);
      S(`security ike policy ${IP1} pre-shared-key ascii-text "${c.psk}"`);
      S(`security ike gateway ${GW} ike-policy ${IP1}`);
      S(`security ike gateway ${GW} address ${c.peerIp}`);
      S(`security ike gateway ${GW} external-interface ${ext}`);
      S(`security ike gateway ${GW} local-address ${c.und.addr}`);
      S(`security ike gateway ${GW} local-identity inet ${c.und.addr}`);
      S(`security ike gateway ${GW} remote-identity inet ${c.peerIp}`);
      S(`security ike gateway ${GW} version v2-only`);
      if (m.dpd) S(`security ike gateway ${GW} dead-peer-detection probe-idle-tunnel interval 10 threshold 3`);
      if (!m.natT) S(`security ike gateway ${GW} no-nat-traversal`);
      H("IPsec (phase 2), bound to the st0 unit: traffic selectors stay 0.0.0.0/0 (route-based)");
      S(`security ipsec proposal ${P2} protocol esp`);
      S(`security ipsec proposal ${P2} encryption-algorithm ${JUN.enc(eff.esp.enc)}`);
      if (!isGcm(eff.esp.enc)) S(`security ipsec proposal ${P2} authentication-algorithm ${JUN.espAuth(eff.esp.integ)}`);
      S(`security ipsec proposal ${P2} lifetime-seconds ${eff.esp.life}`);
      S(`security ipsec policy ${IP2} perfect-forward-secrecy keys group${eff.esp.pfs}`);
      S(`security ipsec policy ${IP2} proposals ${P2}`);
      S(`security ipsec vpn ${VPN} bind-interface ${st}`);
      S(`security ipsec vpn ${VPN} ike gateway ${GW}`);
      S(`security ipsec vpn ${VPN} ike ipsec-policy ${IP2}`);
      S(`security ipsec vpn ${VPN} establish-tunnels immediately`);
      S(`security flow tcp-mss ipsec-vpn mss 1350`);
    }
    if (c.stat) {
      H("Static routes (st0 goes down with its SAs, so the route is withdrawn when the tunnel is down)");
      c.remoteNets.forEach((p) => S(`routing-options static route ${p.cidr} next-hop ${st}`));
    }
    if (!c.full && c.bg) L.push(`# Switching an existing static tunnel to BGP: first "delete routing-options static route <net>" for ${c.remoteNets.map((p) => p.cidr).join(", ")} (static preference 5 beats BGP 170).`);
    if (c.bg) {
      H("BGP (eBGP over the st0 unit; Junos exports nothing to eBGP without an export policy)");
      if (!c.full) S(`security zones security-zone ${vpnz} interfaces ${st} host-inbound-traffic protocols bgp`);
      if (c.bg.advertise) c.bg.nets.forEach((p) => S(`routing-options static route ${p.cidr} discard`));
      S(`routing-options autonomous-system ${c.bg.as}`);
      S(`routing-options router-id ${c.bg.rid}`);
      c.bg.nets.forEach((p) => S(`policy-options policy-statement ${n.stem}-EXPORT term nets from route-filter ${p.cidr} exact`));
      S(`policy-options policy-statement ${n.stem}-EXPORT term nets then accept`);
      S(`policy-options policy-statement ${n.stem}-EXPORT term rest then reject`);
      S(`protocols bgp group ${n.stem} type external`);
      S(`protocols bgp group ${n.stem} local-address ${c.tip.addr}`);
      S(`protocols bgp group ${n.stem} peer-as ${c.bg.peerAs}`);
      if (c.bg.advertise) S(`protocols bgp group ${n.stem} export ${n.stem}-EXPORT`);
      S(`protocols bgp group ${n.stem} neighbor ${c.bg.peerIp}`);
    }
    if (c.full) {
      H("Security policies (address book + both directions)");
      c.localNets.forEach((p, k) => S(`security address-book global address ${n.addrL(k)} ${p.cidr}`));
      c.remoteNets.forEach((p, k) => S(`security address-book global address ${n.addrR(k)} ${p.cidr}`));
      const la = c.localNets.length ? c.localNets.map((_, k) => n.addrL(k)).join(" ") : "any", ra = c.remoteNets.length ? c.remoteNets.map((_, k) => n.addrR(k)).join(" ") : "any";
      const pol = (f, t, nm, s, d) => { const b = `security policies from-zone ${f} to-zone ${t} policy ${nm}`; S(`${b} match source-address [ ${s} ]`); S(`${b} match destination-address [ ${d} ]`); S(`${b} match application any`); S(`${b} then permit`); S(`${b} then log session-close`); };
      pol(lan, vpnz, n.polOut, la, ra); pol(vpnz, lan, n.polIn, ra, la);
      H("NAT exemption");
      if (c.nat) {
        const rs = `security nat source rule-set ${n.stem}-NONAT`;
        S(`${rs} from zone ${lan}`); S(`${rs} to zone ${vpnz}`);
        S(`${rs} rule no-nat match source-address [ ${c.localNets.map((p) => p.cidr).join(" ") || "0.0.0.0/0"} ]`);
        S(`${rs} rule no-nat match destination-address [ ${c.remoteNets.map((p) => p.cidr).join(" ") || "0.0.0.0/0"} ]`);
        S(`${rs} rule no-nat then source-nat off`);
        L.push(`# Junos picks the most specific rule-set context (zone-to-zone beats interface/any); if another rule set also matches ${lan} -> ${vpnz}, order it with "insert security nat source rule-set ${n.stem}-NONAT before <rule-set>".`);
      } else L.push(`# NAT exemption: not requested. A ${lan} -> ${wan} source NAT rule never matches traffic routed into ${st} (zone ${vpnz}); add "source-nat off" only if a rule set targets zone ${vpnz} or uses to-interface/any.`);
    }
    const ping = c.lb && c.plb ? `ping ${c.plb.addr} source ${c.lb.addr} count 5` : `ping ${c.ptip.addr} source ${c.tip.addr} count 5`;
    const verify = [`show security ike security-associations ${c.peerIp} detail`, `show security ipsec security-associations vpn-name ${VPN}`, `show security ipsec statistics`, `show interfaces ${st} terse`,
      ...(c.bg ? [`show bgp summary`, `show bgp neighbor ${c.bg.peerIp}`, `show route receive-protocol bgp ${c.bg.peerIp}`, `show route advertising-protocol bgp ${c.bg.peerIp}`] : [`show route ${c.remoteNets[0] ? c.remoteNets[0].cidr : "0.0.0.0/0"} exact`]),
      ping,
      `# Troubleshooting: set security ike traceoptions file ${n.stem}-ike size 1m ; set security ike traceoptions flag all ; set security ike traceoptions gateway-filter local-address ${c.und.addr} remote-address ${c.peerIp} ; commit ; show log ${n.stem}-ike (delete security ike traceoptions afterwards).`,
      `# Policy hits / drops: show security flow session destination-prefix ${c.remoteNets[0] ? c.remoteNets[0].cidr : c.ptip.cidr} ; show security policies hit-count`];
    const rollback = [`delete security ipsec vpn ${VPN}`, `delete security ipsec policy ${IP2}`, `delete security ipsec proposal ${P2}`, `delete security ike gateway ${GW}`, `delete security ike policy ${IP1}`, `delete security ike proposal ${P1}`,
      `delete security policies from-zone ${lan} to-zone ${vpnz} policy ${n.polOut}`, `delete security policies from-zone ${vpnz} to-zone ${lan} policy ${n.polIn}`,
      ...c.localNets.map((_, k) => `delete security address-book global address ${n.addrL(k)}`), ...c.remoteNets.map((_, k) => `delete security address-book global address ${n.addrR(k)}`),
      ...c.remoteNets.map((p) => `delete routing-options static route ${p.cidr}`),
      ...(c.bg ? [`delete protocols bgp group ${n.stem}`, `delete policy-options policy-statement ${n.stem}-EXPORT`, ...c.bg.nets.map((p) => `delete routing-options static route ${p.cidr}`)] : []),
      ...(c.nat ? [`delete security nat source rule-set ${n.stem}-NONAT`] : []),
      `delete security zones security-zone ${vpnz} interfaces ${st}`, `delete interfaces st0 unit ${unit}`];
    const ike = `${eff.ike.enc}, ${isGcm(eff.ike.enc) ? "PRF/authentication" : "authentication"} ${JUN.ikeAuth(eff.ike.integ)}, DH group${eff.ike.dh}, lifetime ${eff.ike.life} s`;
    const gui = [
      `[Interface] J-Web: Network > Connectivity > Interfaces > st0 > Add logical unit ${unit}: IPv4 ${c.tip.addr}/${c.tip.len}, description ${n.stem}. Then Security Policies & Objects > Zones/Screens > Add zone "${vpnz}" with ${st} (Host inbound: ping${c.bg ? ", protocol BGP" : ""}); zone ${wan} must allow system service IKE on ${ext}.`,
      `[IKE] Network > VPN > IPsec VPN > Create VPN > Site to Site (J-Web wizard), or in the IKE (Phase I) settings: Proposal ${P1} (Pre-shared keys, ${ike}); Policy ${IP1}; Gateway ${GW}: remote ${c.peerIp}, external interface ${ext}, local identity IP ${c.und.addr}, remote identity IP ${c.peerIp}, IKE version v2-only, DPD${m.dpd ? " on (probe idle tunnel, 10 s x 3)" : " off"}, NAT-T ${m.natT ? "on" : "off"}.`,
      `[IPsec] IPsec (Phase II) settings: Proposal ${P2} (ESP, ${eff.esp.enc}${isGcm(eff.esp.enc) ? "" : ", " + JUN.espAuth(eff.esp.integ)}, lifetime ${eff.esp.life} s); Policy ${IP2} with PFS group${eff.esp.pfs}; VPN ${VPN}: gateway ${GW}, bind to tunnel interface ${st}, Establish tunnels immediately. Leave Proxy ID / traffic selectors empty (0.0.0.0/0).`,
      ...(c.stat ? [`[Static routes] Network > Routing > Static Routing > Add: ${c.remoteNets.map((p) => p.cidr).join(", ")} next-hop interface ${st}.`] : []),
      ...(c.bg ? [`[BGP] Network > Routing > BGP: Global: AS ${c.bg.as}, router ID ${c.bg.rid}; Add group ${n.stem} (External, peer AS ${c.bg.peerAs}, local address ${c.tip.addr}) with neighbor ${c.bg.peerIp}; export policy ${n.stem}-EXPORT (Network > Routing > Policies) accepting ${c.bg.nets.map((p) => p.cidr).join(", ")} exact, plus discard routes for them. J-Web BGP pages vary by release; the CLI tab is authoritative.`] : []),
      `[Security policy] Security Policies & Objects > Global Address Book: ${c.localNets.map((p, k) => n.addrL(k) + " " + p.cidr).concat(c.remoteNets.map((p, k) => n.addrR(k) + " " + p.cidr)).join(", ")}. Security Policies > Add: ${n.polOut} (${lan} -> ${vpnz}) and ${n.polIn} (${vpnz} -> ${lan}), application any, action permit, log at session close.`,
      `[NAT exemption] ${natNote(c, `NAT exemption: Network > NAT > Source NAT > Add rule set ${n.stem}-NONAT from zone ${lan} to zone ${vpnz}, rule no-nat matching the protected networks, action Off; order it above other matching rule sets.`)}`,
      `[Commit] Commit > "Commit check", then "commit confirmed 5" from the CLI if you manage the SRX over the same path, then "commit".`,
      `[Verify] Monitor > Network > IPsec VPN (IKE and IPsec SAs); Monitor > Routing > Route Information${c.bg ? " / BGP" : ""}.`,
    ];
    const api = [`# Junos has no per-object REST API for this; load the CLI tab as one candidate configuration over NETCONF (or the Junos REST API /rpc/load-configuration).`,
      `<rpc><lock><target><candidate/></target></lock></rpc>`, `<rpc><load-configuration action="set" format="text"><configuration-set>`, `  (paste the "set" lines from the CLI tab, without the # comments)`,
      `</configuration-set></load-configuration></rpc>`, `<rpc><commit-configuration><check/></commit-configuration></rpc>`, `<rpc><commit-configuration><confirmed/><confirm-timeout>5</confirm-timeout></commit-configuration></rpc>`,
      `<rpc><commit-configuration/></rpc>`, `<rpc><unlock><target><candidate/></target></unlock></rpc>`];
    return { title: `${side.label} (Juniper SRX, Junos)`, cli: ["configure", ...L, "commit check", "commit confirmed 5", "commit"].join("\n"), gui, api: api.join("\n"), verify: verify.join("\n"),
      rollback: ["configure", ...rollback, "commit"].join("\n"), notes: ["Juniper SRX output is built from the Junos route-based VPN documentation and is simulated only (no SRX in the lab). Commit with 'commit confirmed' first."] };
  };

  // ================================================================ Cisco ASA / ASAv 9.16+ (VTI route-based or crypto map policy-based)
  const ASA = {
    enc: (e) => ({ "aes-256-gcm": "aes-gcm-256", "aes-128-gcm": "aes-gcm", "aes-256-cbc": "aes-256", "aes-128-cbc": "aes" })[e],
    espInt: (h) => ({ sha256: "sha-256", sha384: "sha-384", sha512: "sha-512", none: "null" })[h],
  };
  R.asa = function renderAsa(m, i, opts) {
    const c = ctx(m, i, opts), { side, eff, n } = c;
    const pb = !!side.policyBased, tnum = num(side.tunnelIf, 10), tif = `Tunnel${tnum}`, nameif = `vti${tnum}`;
    const out = side.underlayIf || "outside", inside = side.lanIf || "inside";
    const prio = side.ikePriority || 10, PROP = `${n.stem}-PROP`, PROF = `${n.stem}-PROF`, GP = `${n.stem}-GP`, CMAP = side.cryptoMap || "CMAP-OUTSIDE", seq = side.cryptoMapSeq || 10;
    const L = [], H = (t) => L.push(`! --- ${t}`);
    const objL = (k) => `${n.stem}-L${k + 1}`, objR = (k) => `${n.stem}-R${k + 1}`;
    const natIf = pb ? out : nameif;
    const natLine = `nat (${inside},${natIf}) 1 source static ${n.stem}-LOCAL ${n.stem}-LOCAL destination static ${n.stem}-REMOTE ${n.stem}-REMOTE no-proxy-arp route-lookup`;
    if (c.full) {
      H("Objects (protected networks)");
      c.localNets.forEach((p, k) => L.push(`object network ${objL(k)}`, ` subnet ${p.netAddr} ${p.mask}`));
      c.remoteNets.forEach((p, k) => L.push(`object network ${objR(k)}`, ` subnet ${p.netAddr} ${p.mask}`));
      L.push(`object-group network ${n.stem}-LOCAL`, ...c.localNets.map((_, k) => ` network-object object ${objL(k)}`));
      L.push(`object-group network ${n.stem}-REMOTE`, ...c.remoteNets.map((_, k) => ` network-object object ${objR(k)}`));
      if (c.lb && side.testLoopback.name) L.push(`! Test loopback: the ASA has no data-plane loopback; put ${c.lb.addr} on a sub-interface of ${inside} or a host behind it.`);
      H("IKE (phase 1): IKEv2 policy (global, tried by priority)");
      L.push(`crypto ikev2 policy ${prio}`, ` encryption ${ASA.enc(eff.ike.enc)}`, ` integrity ${isGcm(eff.ike.enc) ? "null" : eff.ike.integ}`, ` group ${eff.ike.dh}`, ` prf ${eff.ike.integ}`, ` lifetime seconds ${eff.ike.life}`);
      L.push(`crypto ikev2 enable ${out}`);
      H("IPsec (phase 2): IKEv2 IPsec proposal" + (pb ? " + crypto map (policy-based)" : " + IPsec profile"));
      L.push(`crypto ipsec ikev2 ipsec-proposal ${PROP}`, ` protocol esp encryption ${ASA.enc(eff.esp.enc)}`, ` protocol esp integrity ${ASA.espInt(eff.esp.integ)}`);
      if (!pb) {
        L.push(`crypto ipsec profile ${PROF}`, ` set ikev2 ipsec-proposal ${PROP}`, ` set pfs group${eff.esp.pfs}`, ` set security-association lifetime seconds ${eff.esp.life}`);
        H("Interface: static VTI");
        L.push(`interface ${tif}`, ` nameif ${nameif}`, ` ip address ${c.tip.addr} ${c.tip.mask}`, ` tunnel source interface ${out}`, ` tunnel destination ${c.peerIp}`, ` tunnel mode ipsec ipv4`, ` tunnel protection ipsec profile ${PROF}`, ` no shutdown`);
      } else {
        L.push(`access-list ${n.stem}-CRYPTO extended permit ip object-group ${n.stem}-LOCAL object-group ${n.stem}-REMOTE`);
        L.push(`crypto map ${CMAP} ${seq} match address ${n.stem}-CRYPTO`, `crypto map ${CMAP} ${seq} set peer ${c.peerIp}`, `crypto map ${CMAP} ${seq} set ikev2 ipsec-proposal ${PROP}`,
          `crypto map ${CMAP} ${seq} set pfs group${eff.esp.pfs}`, `crypto map ${CMAP} ${seq} set security-association lifetime seconds ${eff.esp.life}`,
          `! Only if ${out} has no crypto map yet (an interface takes one map; otherwise add this sequence to the existing map name):`, `crypto map ${CMAP} interface ${out}`);
        H(`Interface: none (policy-based; the crypto map on ${out} selects traffic by ACL)`);
      }
      L.push(`group-policy ${GP} internal`, `group-policy ${GP} attributes`, ` vpn-tunnel-protocol ikev2`);
      L.push(`tunnel-group ${c.peerIp} type ipsec-l2l`, `tunnel-group ${c.peerIp} general-attributes`, ` default-group-policy ${GP}`, `tunnel-group ${c.peerIp} ipsec-attributes`,
        ` ikev2 remote-authentication pre-shared-key ${c.psk}`, ` ikev2 local-authentication pre-shared-key ${c.psk}`, m.dpd ? ` isakmp keepalive threshold 10 retry 2` : ` isakmp keepalive disable`);
    }
    if (c.stat) {
      H("Static routes");
      if (pb) L.push(`! Policy-based: the crypto ACL selects traffic; the remote networks only need a route out ${out} (normally the default route).`);
      else c.remoteNets.forEach((p) => L.push(`route ${nameif} ${p.netAddr} ${p.mask} ${c.ptip.addr} 1`));
    }
    if (!c.full && c.bg) L.push(`! Switching an existing static tunnel to BGP: first "no route ${nameif} <net> <mask> ${c.ptip.addr}" for each remote network (static distance 1 beats eBGP 20).`);
    if (c.bg) {
      H("BGP over the VTI (ASA 9.8(1)+)");
      if (c.bg.advertise) c.bg.nets.forEach((p) => L.push(`route Null0 ${p.netAddr} ${p.mask} 254`));
      L.push(`router bgp ${c.bg.as}`, ` bgp log-neighbor-changes`, ` bgp router-id ${c.bg.rid}`, ` address-family ipv4 unicast`, `  neighbor ${c.bg.peerIp} remote-as ${c.bg.peerAs}`, `  neighbor ${c.bg.peerIp} description ${n.stem}`, `  neighbor ${c.bg.peerIp} activate`,
        ...(c.bg.advertise ? c.bg.nets.map((p) => `  network ${p.netAddr} mask ${p.mask}`) : []), ` exit-address-family`);
    }
    if (c.full) {
      H("Security policy");
      if (pb) L.push(`! Decrypted traffic bypasses interface ACLs while "sysopt connection permit-vpn" is on (the default). To filter it, disable that and permit ${n.stem}-REMOTE -> ${n.stem}-LOCAL in the ${out} ACL.`,
        `access-list ${n.stem}-IN extended permit ip object-group ${n.stem}-LOCAL object-group ${n.stem}-REMOTE`, `! Add the line above to the ACL already bound to ${inside} if that ACL is restrictive.`);
      else L.push(`access-list ${n.stem}-VTI-IN extended permit ip object-group ${n.stem}-REMOTE object-group ${n.stem}-LOCAL`, ...(c.bg ? [`access-list ${n.stem}-VTI-IN extended permit tcp host ${c.bg.peerIp} host ${c.tip.addr} eq bgp`] : []),
        `access-list ${n.stem}-VTI-IN extended permit icmp any any`, `access-group ${n.stem}-VTI-IN in interface ${nameif}`,
        `! Traffic from ${inside} to ${nameif} follows the security levels (VTI default 0) or the ACL bound to ${inside}; permit ${n.stem}-LOCAL -> ${n.stem}-REMOTE there if that ACL is restrictive.`);
      H("NAT exemption (identity twice NAT)");
      if (c.nat || pb) L.push(natLine);
      else L.push(`! NAT exemption: not requested. Add when a dynamic PAT rule covers these networks: ${natLine}`);
    }
    const t1 = (p, d) => (p ? p.addr.replace(/\.0$/, ".10") : d);
    const verify = [`show crypto ikev2 sa detail`, `show crypto ipsec sa peer ${c.peerIp}`, `show vpn-sessiondb detail l2l filter ipaddress ${c.peerIp}`, pb ? `show crypto map` : `show interface ${tif}`,
      ...(c.bg ? [`show bgp summary`, `show bgp neighbors ${c.bg.peerIp} routes`, `show route bgp`] : [`show route ${natIf}`]),
      c.lb && c.plb ? `ping ${inside} ${c.plb.addr}` : `ping ${pb ? inside : nameif} ${pb ? t1(c.remoteNets[0], c.ptip.addr) : c.ptip.addr}`,
      `packet-tracer input ${inside} icmp ${t1(c.localNets[0], c.tip.addr)} 8 0 ${t1(c.remoteNets[0], c.ptip.addr)} detailed`,
      `# Troubleshooting: debug crypto condition peer ${c.peerIp} ; debug crypto ikev2 protocol 127 ; debug crypto ikev2 platform 127 ; undebug all afterwards. Syslog 750001-750003 / 751xxx show IKEv2 failures.`];
    const rollback = [`clear configure crypto ikev2 policy ${prio}`, ...(pb ? [`no crypto map ${CMAP} ${seq}`, `clear configure access-list ${n.stem}-CRYPTO`] : [`no interface ${tif}`, `no crypto ipsec profile ${PROF}`]),
      `no crypto ipsec ikev2 ipsec-proposal ${PROP}`, `clear configure tunnel-group ${c.peerIp}`, `clear configure group-policy ${GP}`,
      ...(pb ? [] : c.remoteNets.map((p) => `no route ${nameif} ${p.netAddr} ${p.mask} ${c.ptip.addr} 1`)),
      ...(c.bg ? [`router bgp ${c.bg.as}`, ` address-family ipv4 unicast`, `  no neighbor ${c.bg.peerIp}`, ...c.bg.nets.map((p) => `  no network ${p.netAddr} mask ${p.mask}`), ` exit-address-family`, ...c.bg.nets.map((p) => `no route Null0 ${p.netAddr} ${p.mask} 254`)] : []),
      `no ${natLine}`, `clear configure access-list ${n.stem}-VTI-IN`, `clear configure access-list ${n.stem}-IN`, `no object-group network ${n.stem}-LOCAL`, `no object-group network ${n.stem}-REMOTE`,
      ...c.localNets.map((_, k) => `no object network ${objL(k)}`), ...c.remoteNets.map((_, k) => `no object network ${objR(k)}`), `! crypto ikev2 enable ${out} stays (other tunnels may use it).`];
    const gui = [
      `[Interface] ASDM: ${pb ? `Policy-based: no tunnel interface; the crypto map on ${out} is created by the connection profile below.` : `Configuration > Device Setup > Interface Settings > Interfaces > Add > VTI Interface: Tunnel ID ${tnum}, Interface name ${nameif}, IP ${c.tip.addr} / ${c.tip.mask}; Advanced: Destination IP ${c.peerIp}, Source interface ${out}, IPsec profile ${PROF}.`}`,
      `[IKE] Configuration > Site-to-Site VPN > Advanced > IKE Policies > IKEv2 Policies > Add: Priority ${prio}, Encryption ${ASA.enc(eff.ike.enc)}, Integrity hash ${isGcm(eff.ike.enc) ? "null" : eff.ike.integ}, PRF ${eff.ike.integ}, D-H group ${eff.ike.dh}, Lifetime ${eff.ike.life} s. Configuration > Site-to-Site VPN > Connection Profiles: Access Interfaces, enable IKEv2 on ${out}.`,
      `[IPsec] Configuration > Site-to-Site VPN > Advanced > IPsec Proposals (Transform Sets) > IKEv2 IPsec Proposals > Add ${PROP}: ESP encryption ${ASA.enc(eff.esp.enc)}, integrity ${ASA.espInt(eff.esp.integ)}. ${pb ? `Connection Profiles > Add: Peer IP ${c.peerIp}, interface ${out}, IKEv2 only, local and remote pre-shared keys, Protected networks local ${c.localNets.map((p) => p.cidr).join(", ")} remote ${c.remoteNets.map((p) => p.cidr).join(", ")}; IPsec proposal ${PROP}; Advanced > Crypto Map Entry: PFS group ${eff.esp.pfs}, lifetime ${eff.esp.life} s.` : `Advanced > IPsec Proposals > IPsec Profile > Add ${PROF}: IKEv2 proposal ${PROP}, PFS group ${eff.esp.pfs}, lifetime ${eff.esp.life} s. Connection Profiles > Add: Peer IP ${c.peerIp}, IKEv2, local and remote pre-shared keys.`}`,
      ...(c.stat ? [`[Static routes] ${pb ? `Not needed for policy-based (the default route via ${out} carries the encrypted traffic).` : `Configuration > Device Setup > Routing > Static Routes > Add: interface ${nameif}, networks ${c.remoteNets.map((p) => p.cidr).join(", ")}, gateway ${c.ptip.addr}, metric 1.`}`] : []),
      ...(c.bg ? [`[BGP] Configuration > Device Setup > Routing > BGP > General: Enable BGP, AS ${c.bg.as}, Router ID ${c.bg.rid}; IPv4 Family > Neighbor > Add ${c.bg.peerIp}, remote AS ${c.bg.peerAs}, activate; Networks > Add ${c.bg.nets.map((p) => p.cidr).join(", ")} (with Null0 static routes, metric 254, as anchors).`] : []),
      `[Security policy] Configuration > Firewall > Access Rules: ${pb ? `decrypted traffic is permitted by "sysopt connection permit-vpn" (Site-to-Site VPN > Advanced > System Options: Enable inbound IPsec sessions to bypass interface access lists); add ${n.stem}-LOCAL -> ${n.stem}-REMOTE on ${inside} if that ACL is restrictive.` : `Add on ${nameif} (incoming): ${n.stem}-REMOTE -> ${n.stem}-LOCAL any${c.bg ? ", TCP 179 from " + c.bg.peerIp : ""}, ICMP; and on ${inside} if restrictive.`}`,
      `[NAT exemption] ${c.nat || pb ? "" : "(Not requested; needed when PAT covers these networks.) "}Configuration > Firewall > NAT Rules > Add NAT Rule Before "Network Object" NAT Rules: source interface ${inside}, destination ${natIf}, original source ${n.stem}-LOCAL, original destination ${n.stem}-REMOTE, translated = original (static), Disable Proxy ARP, Lookup route table.`,
      `[Verify] Monitoring > VPN > VPN Statistics > Sessions (Site-to-Site); Tools > Packet Tracer; Monitoring > Routing > Routes${c.bg ? " / BGP Neighbors" : ""}. Apply, then File > Save Running Configuration to Flash.`,
    ];
    return { title: `${side.label} (Cisco ASA, ${pb ? "crypto map" : "VTI"})`, cli: ["configure terminal", ...L, "end", "write memory"].join("\n"), gui, api: "", verify: verify.join("\n"),
      rollback: ["configure terminal", ...rollback, "end", "write memory"].join("\n"),
      notes: [`Cisco ASA output (${pb ? "policy-based crypto map" : "route-based VTI"}) is built from the ASA 9.x VPN CLI guide and is simulated only. VTI needs 9.7(1)+, IKEv2 VTI and BGP over VTI 9.8(1)+. ASAv needs the Strong Encryption (export-controlled) entitlement for AES. The ASA REST API is end-of-life; use the CLI or ASDM.`] };
  };

  // ================================================================ Cisco FTD: full renderer (FDM GUI + FDM REST from core, plus FMC GUI + FMC REST)
  R.ftd = function renderFtdFull(m, i, opts) {
    const base = ITM.renderFtdCore(m, i, opts);
    const c = ctx(m, i, opts), { side, eff, n } = c;
    const tid = num(side.tunnelIf, 1), dev = side.fmcDevice || "<FTD device name in FMC>", inZ = side.zoneLan || "inside_zone";
    const F = ITM.FTD;
    const gui = base.gui.map((g) => `FDM: ${g}`);
    gui.push(
      `FMC: [Licence] System > Licenses > Smart Licenses: register the FMC with Export-Controlled Functionality enabled (strong crypto for VPN).`,
      `FMC: [IKE] Objects > Object Management > VPN > IKEv2 Policy > Add: ${n.ikeCp}, Priority 1, Encryption ${F.enc(eff.ike.enc)}, Integrity ${isGcm(eff.ike.enc) ? "NULL" : F.integ(eff.ike.integ)}, PRF ${F.integ(eff.ike.integ)}, DH group ${eff.ike.dh}, Lifetime ${eff.ike.life} s.`,
      `FMC: [IPsec] Objects > Object Management > VPN > IKEv2 IPsec Proposal > Add: ${n.ipsecCp}, ESP encryption ${F.enc(eff.esp.enc)}, ESP hash ${F.integ(eff.esp.integ)}.`,
      `FMC: [Interface] Devices > Device Management > edit ${dev} > Interfaces > Add Interfaces > Virtual Tunnel Interface: Name ${n.stem}-vti, Tunnel type Static, Security zone ${n.zoneVpn}, Tunnel ID ${tid}, Tunnel source ${side.underlayIf}, IPv4 ${c.tip.addr}/${c.tip.len}, IPsec tunnel mode IPv4. Save.`,
      `FMC: [VPN] Devices > VPN > Site To Site > + Site to Site VPN: Topology name ${n.stem}, Route Based (VTI), Point to Point, IKE version 2. Node A: Device ${dev}, Virtual Tunnel Interface ${n.stem}-vti. Node B: Device Extranet, name ${c.peer.label || "peer"}, Endpoint IP ${c.peerIp}. IKE tab: Policies ${n.ikeCp}, Authentication Pre-shared Manual Key (paste the PSK). IPsec tab: Proposals ${n.ipsecCp}, Enable Perfect Forward Secrecy, Modulus group ${eff.esp.pfs}, Lifetime ${eff.esp.life} s. Save.`,
      ...(c.stat ? [`FMC: [Static routes] Devices > Device Management > ${dev} > Routing > Static Route > Add: interface ${n.stem}-vti, networks ${c.remoteNets.map((p) => p.cidr).join(", ")} (network objects), gateway ${c.ptip.addr}.`] : []),
      ...(c.bg ? [`FMC: [BGP] Devices > Device Management > ${dev} > Routing > General Settings > BGP: Enable, AS ${c.bg.as}, Router ID manual ${c.bg.rid}; Routing > BGP > IPv4: Enable, Neighbor > Add ${c.bg.peerIp} remote AS ${c.bg.peerAs}, Enable address; Networks > Add ${c.bg.nets.map((p) => p.cidr).join(", ")} (needs matching routes, e.g. Null0 static routes). Access Control must allow TCP 179 from ${n.zoneVpn}.`] : []),
      `FMC: [Security policy] Policies > Access Control > edit the policy assigned to ${dev} > Add Rule x2: ${inZ} -> ${n.zoneVpn} and back, networks ${c.localNets.map((p) => p.cidr).join(", ")} <-> ${c.remoteNets.map((p) => p.cidr).join(", ")}, action Allow, log at end of connection.`,
      `FMC: [NAT exemption] ${c.nat ? "" : "(Not requested; needed when a dynamic PAT rule covers these networks.) "}Devices > NAT > edit the FTD NAT policy > Add Rule: Manual NAT, Static, source interface ${inZ}, destination ${n.zoneVpn}, original = translated source (local networks) and destination (remote networks), Do not proxy ARP, Perform route lookup; place above any dynamic PAT.`,
      `FMC: [Deploy] Deploy > Deployment > select ${dev} > Deploy. [Verify] Overview > Dashboards > Site to Site VPN; Devices > VPN > Troubleshooting.`);
    const fmc = (p, body, verb) => `${verb || "POST"} /api/fmc_config/v1/domain/{domainUUID}/${p}\n${JSON.stringify(body, null, 2)}`;
    const fmcApi = [
      `# ---- FMC REST API (Secure Firewall Management Center 7.2+). Token: POST /api/fmc_platform/v1/auth/generatetoken (Basic auth) -> X-auth-access-token header.`,
      `# Replace {name,type} references with {id,type,name} from the POST/GET responses. Field names: FMC API Explorer (https://<fmc>/api/api-explorer).`,
      fmc("object/ikev2policies", { type: "Ikev2Policy", name: n.ikeCp, priority: 1, lifetimeInSeconds: eff.ike.life, encryptionAlgorithms: [F.enc(eff.ike.enc)],
        integrityAlgorithms: [isGcm(eff.ike.enc) ? "NULL" : F.integ(eff.ike.integ)], prfIntegrityAlgorithms: [F.integ(eff.ike.integ)], diffieHellmanGroups: [eff.ike.dh] }),
      fmc("object/ikev2ipsecproposals", { type: "IKEv2IPsecProposal", name: n.ipsecCp, encryptionAlgorithms: [F.enc(eff.esp.enc)], integrityAlgorithms: [F.integ(eff.esp.integ)] }),
      fmc("devices/devicerecords/{deviceUUID}/virtualtunnelinterfaces", { type: "VTIInterface", name: `${n.stem}-vti`, tunnelType: "STATIC", tunnelId: tid, tunnelSource: { name: side.underlayIf, type: "PhysicalInterface" },
        ipv4: { static: { address: c.tip.addr, netmask: String(c.tip.len) } }, ipsecMode: "ipv4", securityZone: { name: n.zoneVpn, type: "SecurityZone" }, enabled: true }),
      fmc("policy/ftds2svpns", { type: "FTDS2SVpn", name: n.stem, topologyType: "POINT_TO_POINT", routeBased: true, ikeV2Enabled: true, ikeV1Enabled: false }),
      fmc("policy/ftds2svpns/{vpnUUID}/endpoints", { type: "EndPoint", name: dev, peerType: "PEER", extranet: false, device: { id: "{deviceUUID}", type: "Device" }, tunnelSourceInterface: { name: `${n.stem}-vti`, type: "VTIInterface" } }),
      fmc("policy/ftds2svpns/{vpnUUID}/endpoints", { type: "EndPoint", name: c.peer.label || "peer", peerType: "PEER", extranet: true, extranetInfo: { name: c.peer.label || "peer", ipAddress: c.peerIp, isDynamicIP: false } }),
      fmc("policy/ftds2svpns/{vpnUUID}/ikesettings/{ikeSettingsUUID}", { type: "IkeSetting", ikeV2Settings: { policies: [{ name: n.ikeCp, type: "Ikev2Policy" }], authenticationType: "MANUAL_PRE_SHARED_KEY", manualPreSharedKey: c.psk, enforceHexBasedPreSharedKeyOnly: false } }, "PUT"),
      fmc("policy/ftds2svpns/{vpnUUID}/ipsecsettings/{ipsecSettingsUUID}", { type: "IPSecSetting", cryptoMapType: "STATIC", ikeV2Mode: "TUNNEL", ikeV2IpsecProposal: [{ name: n.ipsecCp, type: "IKEv2IPsecProposal" }],
        perfectForwardSecrecy: { enabled: true, modulusGroup: eff.esp.pfs }, lifetimeSeconds: eff.esp.life }, "PUT"),
      ...(c.stat ? c.remoteNets.map((p) => fmc("devices/devicerecords/{deviceUUID}/routing/ipv4staticroutes", { type: "IPv4StaticRoute", interfaceName: `${n.stem}-vti`, selectedNetworks: [{ name: `${n.stem}-R-${p.netAddr}`, type: "Network" }], gateway: { literal: { type: "Host", value: c.ptip.addr } }, metricValue: 1 })) : []),
      ...(c.bg ? [`# BGP: PUT .../devices/devicerecords/{deviceUUID}/routing/bgpgeneralsettings (asNumber ${c.bg.as}, routerId ${c.bg.rid}), then POST .../routing/bgp with addressFamilyIPv4 neighbours [${c.bg.peerIp} remoteAs ${c.bg.peerAs}] and networks; check the field names in the API Explorer for your FMC release.`] : []),
      `# Access Control: POST policy/accesspolicies/{acpUUID}/accessrules ; NAT: POST policy/ftdnatpolicies/{natUUID}/manualnatrules ; deploy: POST deployment/deploymentrequests.`,
    ];
    const t1 = (p, d) => (p ? p.addr.replace(/\.0$/, ".10") : d);
    const verify = base.verify.split("\n").concat([`show crypto ikev2 stats`, `packet-tracer input inside icmp ${t1(c.localNets[0], c.tip.addr)} 8 0 ${t1(c.remoteNets[0], c.ptip.addr)} detailed`,
      `# FMC: Devices > VPN > Troubleshooting (debug logs); Devices > Device Management > Troubleshoot > Packet Tracer / Capture w/Trace.`]);
    const cli = [`# FTD has no configuration CLI under FDM or FMC: every change goes through the manager (GUI steps or REST bodies).`,
      `# For reference, this is the ASA-style configuration the manager deploys (compare with "show running-config" on the FTD CLI after Deploy):`,
      `! --- Interface`, `interface Tunnel${tid}`, ` nameif ${n.stem}-vti`, ` ip address ${c.tip.addr} ${c.tip.mask}`, ` tunnel source interface ${side.underlayIf}`, ` tunnel destination ${c.peerIp}`, ` tunnel mode ipsec ipv4`, ` tunnel protection ipsec profile <generated by the manager>`,
      `! --- IKE`, `crypto ikev2 policy 1`, ` encryption ${ASA.enc(eff.ike.enc)}`, ` integrity ${isGcm(eff.ike.enc) ? "null" : eff.ike.integ}`, ` prf ${eff.ike.integ}`, ` group ${eff.ike.dh}`, ` lifetime seconds ${eff.ike.life}`,
      `! --- IPsec`, `crypto ipsec ikev2 ipsec-proposal ${n.ipsecCp}`, ` protocol esp encryption ${ASA.enc(eff.esp.enc)}`, ` protocol esp integrity ${ASA.espInt(eff.esp.integ)}`,
      ...(c.stat ? [`! --- Static routes`, ...c.remoteNets.map((p) => `route ${n.stem}-vti ${p.netAddr} ${p.mask} ${c.ptip.addr} 1`)] : []),
      ...(c.bg ? [`! --- BGP`, `router bgp ${c.bg.as}`, ` bgp router-id ${c.bg.rid}`, ` address-family ipv4 unicast`, `  neighbor ${c.bg.peerIp} remote-as ${c.bg.peerAs}`, `  neighbor ${c.bg.peerIp} activate`, ...c.bg.nets.map((p) => `  network ${p.netAddr} mask ${p.mask}`)] : []),
      `! --- Security policy: Access Control rules (Snort inspection), not interface ACLs`, `! --- NAT exemption: ${c.nat ? "manual identity NAT rule (Policies > NAT / Devices > NAT)" : "not requested"}`].join("\n");
    return Object.assign({}, base, { title: `${side.label} (Cisco FTD, FDM or FMC)`, gui, cli, api: [`# ---- FDM REST API (device manager, 7.x)`, base.api, ...fmcApi].join("\n\n"), verify: verify.join("\n"),
      rollback: "FDM: " + base.rollback + `\nFMC, in reverse order:\n1. Policies > Access Control: delete ${n.polOut} / ${n.polIn}; Devices > NAT: delete the identity NAT rule.\n2. Device > Routing: delete the static routes / BGP neighbour ${c.ptip.addr}.\n3. Devices > VPN > Site To Site: delete topology ${n.stem}; delete VTI ${n.stem}-vti.\n4. Objects > VPN: delete IKEv2 IPsec proposal ${n.ipsecCp} and IKEv2 policy ${n.ikeCp}; Deploy.`,
      notes: ["Cisco FTD output covers FDM (local manager) and FMC, rendered from the FDM 7.4 and FMC 7.2+ API documentation; lab FTDv 7.4.2 unregistered BASE (compliant=false): AES/AES-GCM IKEv2 policies are flagged cryptoRestricted=true, but a live AES-GCM-256 tunnel to a C8000V came up after deploy; a custom DES policy is rejected because strong encryption is enabled. Route-based VTI needs FTD 6.7+, BGP over VTI 7.0+."] });
  };

  // ================================================================ Check Point (Gaia R81.10+ gateway, SmartConsole / Management API)
  const CP = {
    p1enc: (e) => ({ "aes-256-cbc": "aes-256", "aes-128-cbc": "aes-128" })[e] || "aes-256",
    p2enc: (e) => ({ "aes-256-gcm": "aes-gcm-256", "aes-128-gcm": "aes-gcm-128", "aes-256-cbc": "aes-256", "aes-128-cbc": "aes-128" })[e],
  };
  R.checkpoint = function renderCheckpoint(m, i, opts) {
    const c = ctx(m, i, opts), { side, eff, n } = c;
    const vt = num(side.tunnelIf, 10), vif = `vpnt${vt}`, gw = side.gatewayObject || "<gateway object>", peerObj = `${n.stem}-PEER`, comm = `${n.stem}-COMM`, pkg = side.policyPackage || "Standard", layer = side.accessLayer || "Network";
    const L = [], H = (t) => L.push(`# --- ${t}`), MC = (x) => L.push(`mgmt_cli ${x} -s id.txt`);
    L.push(`# Part 1: Management Server (expert mode, or any host with mgmt_cli). Management API 1.8+ (R81.10+) for add interoperable-device.`, `mgmt_cli login user <admin> > id.txt`);
    if (c.full) {
      H("Objects: protected networks, empty VPN domain (forces route-based), interoperable device");
      c.localNets.forEach((p, k) => MC(`add network name "${n.addrL(k)}" subnet "${p.netAddr}" mask-length ${p.len}`));
      c.remoteNets.forEach((p, k) => MC(`add network name "${n.addrR(k)}" subnet "${p.netAddr}" mask-length ${p.len}`));
      MC(`add group name "${n.stem}-EMPTY"`);
      MC(`add interoperable-device name "${peerObj}" ip-address "${c.peerIp}" vpn-settings.vpn-domain-type "manual" vpn-settings.vpn-domain "${n.stem}-EMPTY"`);
      H("IKE (phase 1) + IPsec (phase 2): star community, IKEv2 only, custom suite, one tunnel per gateway pair (universal 0.0.0.0/0 selectors)");
      MC(`add vpn-community-star name "${comm}" center-gateways.1 "${gw}" satellite-gateways.1 "${peerObj}" encryption-method "ikev2 only" encryption-suite "custom" ` +
        `ike-phase-1.encryption-algorithm "${CP.p1enc(eff.ike.enc)}" ike-phase-1.data-integrity "${eff.ike.integ}" ike-phase-1.diffie-hellman-group "group-${eff.ike.dh}" ike-phase-1.ike-p1-rekey-time ${Math.round(eff.ike.life / 60)} ike-phase-1.ike-p1-rekey-time-unit "minutes" ` +
        `ike-phase-2.encryption-algorithm "${CP.p2enc(eff.esp.enc)}" ike-phase-2.data-integrity "${isGcm(eff.esp.enc) ? "sha256" : eff.esp.integ}" ike-phase-2.ike-p2-use-pfs true ike-phase-2.ike-p2-pfs-dh-grp "group-${eff.esp.pfs}" ike-phase-2.ike-p2-rekey-time ${eff.esp.life} ike-phase-2.ike-p2-rekey-time-unit "seconds" ` +
        `tunnel-granularity "universal" use-shared-secret true shared-secrets.1.external-gateway "${peerObj}" shared-secrets.1.shared-secret "${c.psk}"`);
      if (isGcm(eff.esp.enc)) L.push(`# Phase 2 AES-GCM carries its own integrity; Check Point still requires a data-integrity value in the suite, it is not negotiated.`);
      H("Security policy (access rules matching the community)");
      const la = c.localNets.map((_, k) => n.addrL(k)), ra = c.remoteNets.map((_, k) => n.addrR(k));
      const lst = (k, a) => a.map((x, j) => `${k}.${j + 1} "${x}"`).join(" ") || `${k} "Any"`;
      MC(`add access-rule layer "${layer}" position top name "${n.polOut}" ${lst("source", la)} ${lst("destination", ra)} vpn.1 "${comm}" action "Accept" track.type "Log"`);
      MC(`add access-rule layer "${layer}" position top name "${n.polIn}" ${lst("source", ra)} ${lst("destination", la)} vpn.1 "${comm}" action "Accept" track.type "Log"`);
      if (c.bg) MC(`add access-rule layer "${layer}" position top name "${n.stem}-bgp" source "Any" destination "${gw}" service.1 "BGP" vpn.1 "${comm}" action "Accept" track.type "Log"`);
      H("NAT exemption");
      if (c.nat) c.localNets.forEach((p, k) => c.remoteNets.forEach((q, j) => MC(`add nat-rule package "${pkg}" position top original-source "${n.addrL(k)}" original-destination "${n.addrR(j)}" method "static" comments "${n.stem} no-NAT (translated = original)"`)));
      else L.push(`# NAT exemption: not requested. Automatic Hide NAT on ${c.localNets.map((p) => p.cidr).join(", ")} would also apply to VPN traffic; add a manual "translated = Original" NAT rule above it if so.`);
      MC(`publish`);
      MC(`install-policy policy-package "${pkg}" access true threat-prevention false targets.1 "${gw}"`);
    }
    L.push(``, `# Part 2: Gateway, Gaia clish (type "clish" in expert mode); "save config" at the end.`);
    if (c.full) {
      H("Interface: numbered VTI bound to the interoperable device (peer = exact SmartConsole object name)");
      L.push(`add vpn tunnel ${vt} type numbered local ${c.tip.addr} remote ${c.ptip.addr} peer ${peerObj}`, `set interface ${vif} state on`, `set interface ${vif} mtu 1400`);
      if (c.lb && side.testLoopback.name) L.push(`add interface loopback ipv4-address ${c.lb.addr} mask-length 32`);
      L.push(`# Then SmartConsole: gateway object > Network Management > Get Interfaces With Topology (so ${vif} appears), and install policy again.`);
    }
    if (c.stat) { H("Static routes"); c.remoteNets.forEach((p) => L.push(`set static-route ${p.cidr} nexthop gateway address ${c.ptip.addr} on`)); }
    if (!c.full && c.bg) L.push(`# Switching an existing static tunnel to BGP: first "set static-route <net> off" for ${c.remoteNets.map((p) => p.cidr).join(", ")}.`);
    if (c.bg) {
      H("BGP (Gaia accepts no BGP routes until an inbound route filter allows them)");
      if (c.bg.advertise) c.bg.nets.forEach((p) => L.push(`set static-route ${p.cidr} nexthop blackhole on`));
      L.push(`set as ${c.bg.as}`, `set router-id ${c.bg.rid}`, `set bgp external remote-as ${c.bg.peerAs} on`, `set bgp external remote-as ${c.bg.peerAs} local-address ${c.tip.addr}`, `set bgp external remote-as ${c.bg.peerAs} peer ${c.bg.peerIp} on`,
        `set inbound-route-filter bgp-policy 512 based-on-as as ${c.bg.peerAs} on`, `set inbound-route-filter bgp-policy 512 accept-all-ipv4`,
        ...(c.bg.advertise ? c.bg.nets.map((p) => `set route-redistribution to bgp-as ${c.bg.peerAs} from static-route ${p.cidr} on`) : []));
    }
    L.push(`save config`);
    const verify = [`vpn tu tlist -p ${c.peerIp}`, `show interface ${vif}`, `cpstat vpn -f all`, ...(c.bg ? [`show bgp summary`, `show bgp peer ${c.bg.peerIp} detailed`, `show route bgp`] : [`show route static`]),
      `ping -I ${c.tip.addr} ${c.ptip.addr}`, `# Troubleshooting (expert mode): vpn debug trunc ; vpn debug ikeon ; reproduce ; vpn debug ikeoff ; open $FWDIR/log/ike.elg in IKEView, read $FWDIR/log/vpnd.elg ; fw ctl zdebug + drop | grep ${c.peerIp}`,
      `# SmartConsole: Logs & Monitor, filter "blade:VPN ${c.peerIp}" (IKE failures show as "Key Install" / encryption failure entries).`];
    const rollback = [`# Gaia clish:`, ...(c.bg ? [`set bgp external remote-as ${c.bg.peerAs} peer ${c.bg.peerIp} off`, `set inbound-route-filter bgp-policy 512 off`, ...c.bg.nets.map((p) => `set route-redistribution to bgp-as ${c.bg.peerAs} from static-route ${p.cidr} off`), ...c.bg.nets.map((p) => `set static-route ${p.cidr} off`)] : []),
      ...c.remoteNets.map((p) => `set static-route ${p.cidr} off`), `delete vpn tunnel ${vt}`, `save config`,
      `# Management (mgmt_cli ... -s id.txt): delete access-rule layer "${layer}" name "${n.polOut}" ; delete access-rule layer "${layer}" name "${n.polIn}"${c.bg ? ` ; delete access-rule layer "${layer}" name "${n.stem}-bgp"` : ""} ; delete the NAT rules commented "${n.stem} no-NAT" ; delete vpn-community-star name "${comm}" ; delete interoperable-device name "${peerObj}" ; delete group name "${n.stem}-EMPTY" ; delete the ${n.stem}-L*/R* networks ; publish ; install-policy.`];
    const gui = [
      `[Interface] Gaia Portal (https://<gateway>): Network Management > Network Interfaces > Add > VPN Tunnel: VPN Tunnel ID ${vt}, Peer ${peerObj} (exact object name), Type Numbered, Local address ${c.tip.addr}, Remote address ${c.ptip.addr}. Then SmartConsole > Gateways & Servers > ${gw} > Network Management > Get Interfaces With Topology.`,
      `[IKE] SmartConsole: Objects > New > More > Network Object > More > Interoperable Device "${peerObj}", IPv4 ${c.peerIp}; Topology > VPN Domain: Manually defined = empty group ${n.stem}-EMPTY (forces route-based). Objects > Object Explorer > New > VPN Community > Star "${comm}": center ${gw}, satellite ${peerObj}; Encryption: IKEv2 only, Custom Encryption Suite > Phase 1: ${CP.p1enc(eff.ike.enc).toUpperCase()}, ${eff.ike.integ.toUpperCase()}, Diffie-Hellman group ${eff.ike.dh}; Advanced: Renegotiate IKE SAs every ${Math.round(eff.ike.life / 60)} minutes. Shared Secret: Use only Shared Secret, paste the PSK for ${peerObj}.`,
      `[IPsec] Same community > Encryption > Phase 2: ${CP.p2enc(eff.esp.enc).toUpperCase()}${isGcm(eff.esp.enc) ? "" : ", " + eff.esp.integ.toUpperCase()}; Advanced: Use Perfect Forward Secrecy, group ${eff.esp.pfs}; Renegotiate IPsec SAs every ${eff.esp.life} seconds. Tunnel Management: Set Permanent Tunnels; VPN Tunnel Sharing: One VPN tunnel per Gateway pair. Global Properties > VPN > Advanced: Enable VPN Directional Match in VPN Column.`,
      ...(c.stat ? [`[Static routes] Gaia Portal: Network Management > IPv4 Static Routes > Add: ${c.remoteNets.map((p) => p.cidr).join(", ")}, Next Hop Type Normal, gateway ${c.ptip.addr}.`] : []),
      ...(c.bg ? [`[BGP] Gaia Portal: Advanced Routing > BGP: Router ID ${c.bg.rid}, Local AS ${c.bg.as}; Peer Groups > Add: Peer AS ${c.bg.peerAs}, External, Local address ${c.tip.addr}; Add Peer ${c.bg.peerIp}. Advanced Routing > Inbound Route Filters > Add BGP Policy (Based on AS) ${c.bg.peerAs}: Accept. Advanced Routing > Route Redistribution > Add Redistribution From Static Route ${c.bg.nets.map((p) => p.cidr).join(", ")} (blackhole anchors) to BGP AS ${c.bg.peerAs}.`] : []),
      `[Security policy] SmartConsole > Security Policies > Access Control > Policy: add ${n.polOut} (${c.localNets.map((p) => p.cidr).join(", ")} -> ${c.remoteNets.map((p) => p.cidr).join(", ")}) and ${n.polIn} (reverse), VPN column = ${comm}${c.bg ? ", plus BGP (TCP 179) to " + gw : ""}, Accept, Log. Publish and Install Policy.`,
      `[NAT exemption] ${c.nat ? "" : "(Not requested.) "}SmartConsole > Security Policies > Access Control > NAT: Add a manual rule above automatic Hide NAT: Original Source = local networks, Original Destination = remote networks, Translated = Original. Install Policy.`,
      `[Verify] SmartConsole > Logs & Monitor (blade VPN); gateway expert mode "vpn tu" > List IKE SAs / IPsec SAs; Gaia Portal > Advanced Routing > Monitoring.`,
    ];
    return { title: `${side.label} (Check Point, Gaia + SmartConsole)`, cli: L.join("\n"), gui,
      api: `# Management API over HTTPS (R81.10+): every mgmt_cli line in the CLI tab is one call, dotted keys become nested JSON, e.g.\nPOST https://<mgmt>/web_api/login {"user":"<admin>","password":"(from your vault)"} -> sid\nPOST https://<mgmt>/web_api/add-vpn-community-star  (header X-chkp-sid)\nPOST https://<mgmt>/web_api/publish\nPOST https://<mgmt>/web_api/install-policy\n# Gaia side (VTI, routes, BGP): Gaia REST API https://<gateway>/gaia_api/ (add-vpn-tunnel, set-static-route, BGP calls) or clish as in the CLI tab.`,
      verify: verify.join("\n"), rollback: rollback.join("\n"),
      notes: ["Check Point output is built from the Check Point Site to Site VPN admin guide, Gaia clish reference, sk123602 and the Management API reference; simulated only. Phase 1 has no AES-GCM in the Management API (aes-256 / aes-128 CBC), so a GCM profile steps phase 1 down to AES-CBC."] };
  };

  // ================================================================ Sophos Firewall (SFOS 19.5 / 20 / 21), route-based xfrm
  R.sophos = function renderSophos(m, i, opts) {
    const c = ctx(m, i, opts), { side, eff, n } = c;
    const xf = `xfrm${num(side.tunnelIf, 1)}`, port = side.underlayIf || "PortB", prof = `${n.stem}-PROFILE`, lanZ = side.zoneLan || "LAN";
    const ikeAlg = `AES${bits(eff.ike.enc)} / ${eff.ike.integ.toUpperCase()}`;
    const espAlg = isGcm(eff.esp.enc) ? `AES${bits(eff.esp.enc)}GCM` : `AES${bits(eff.esp.enc)} / ${eff.esp.integ.toUpperCase()}`;
    const xml = (op, body) => `POST https://<firewall>:4444/webconsole/APIController  (form field reqxml=)\n<Request APIVersion="2000.1"><Login><Username>api-admin</Username><Password>(from your vault)</Password></Login>\n<Set operation="${op}">${body}</Set></Request>`;
    const gui = [
      `[IKE] Sophos Firewall web admin: Profiles > IPsec profiles > Add "${prof}": Key exchange IKEv2, Authentication mode Main mode; Phase 1: Key life ${eff.ike.life} s, DH group ${eff.ike.dh}, Encryption ${`AES${bits(eff.ike.enc)}`}, Authentication ${eff.ike.integ.toUpperCase()}; Dead Peer Detection ${m.dpd ? "on (check 30 s, wait 120 s, Re-initiate)" : "off"}.`,
      `[IPsec] Same profile, Phase 2: PFS group ${eff.esp.pfs}, Key life ${eff.esp.life} s, Encryption/Authentication ${espAlg}. Site-to-site VPN > IPsec > Add: Name ${n.stem}, Connection type Tunnel interface, Gateway type Initiate the connection, IP version IPv4, Profile ${prof}, Authentication type Preshared key (paste twice), Listening interface ${port} (${c.und.addr}), Gateway address ${c.peerIp}, Local ID type IP address ${c.und.addr}, Remote ID type IP address ${c.peerIp}, Local and Remote subnet Any (route-based any-to-any). Save, then click the Connection button to activate.`,
      `[Interface] Network > Interfaces > click the blue bar of ${port} > ${xf} (created for ${n.stem}) > IPv4 configuration: ${c.tip.addr} / ${c.tip.mask}. Save. Administration > Device access: allow Ping${c.bg ? " and Dynamic routing" : ""} for the VPN zone.`,
      ...(c.stat ? [`[Static routes] Routing > Static routes > IPv4 unicast route > Add (one per network): Destination ${c.remoteNets.map((p) => p.cidr).join(", ")}, Gateway ${c.ptip.addr}, Interface ${xf}, Distance 0.`] : []),
      ...(c.bg ? [`[BGP] Routing > BGP > Global configuration: Router ID Manual ${c.bg.rid}, Local AS ${c.bg.as}, Apply; Neighbors > Add: IPv4 ${c.bg.peerIp}, Remote AS ${c.bg.peerAs}; Networks > Add: ${c.bg.nets.map((p) => p.cidr).join(", ")}. (The console BGP shell, menu 3 > 3, is equivalent; see the CLI tab.)`] : []),
      `[Security policy] Rules and policies > Firewall rules > Add firewall rule x2: ${n.polOut} source zone ${lanZ} networks ${c.localNets.map((p) => p.cidr).join(", ")} -> destination zone VPN networks ${c.remoteNets.map((p) => p.cidr).join(", ")}; ${n.polIn} the reverse; Services Any${c.bg ? " (or at least BGP TCP 179)" : ""}, Action Accept, Log firewall traffic.`,
      `[NAT exemption] ${natNote(c, `NAT exemption: Rules and policies > NAT rules > Add NAT rule above the default SNAT/masquerade rule: Original source ${c.localNets.map((p) => p.cidr).join(", ")}, Original destination ${c.remoteNets.map((p) => p.cidr).join(", ")}, Translated source Original, Outbound interface ${xf}.`)}`,
      `[Verify] Site-to-site VPN > IPsec (Connection status green); Monitor & analyze > Diagnostics > Packet capture / Connection list; Log viewer > IPsec.`,
    ];
    const cli = [
      `# Sophos Firewall has no CLI for IPsec objects, firewall rules or interfaces: use the GUI steps (or the XML API tab).`,
      `# --- Interface: GUI only (Network > Interfaces > ${xf}: ${c.tip.addr}/${c.tip.len}).`,
      `# --- IKE (phase 1) / IPsec (phase 2): GUI only (Profiles > IPsec profiles "${prof}": IKEv2 ${ikeAlg} DH${eff.ike.dh} ${eff.ike.life}s; ESP ${espAlg} PFS ${eff.esp.pfs} ${eff.esp.life}s).`,
      ...(c.stat ? [`# --- Static routes: GUI only (Routing > Static routes: ${c.remoteNets.map((p) => p.cidr).join(", ")} via ${c.ptip.addr} interface ${xf}).`] : []),
      ...(c.bg ? [`# --- BGP: console menu 3 (Route configuration) > 3 (Configure BGP), then:`, `enable`, `configure terminal`, `router bgp ${c.bg.as}`, ` bgp router-id ${c.bg.rid}`, ` neighbor ${c.bg.peerIp} remote-as ${c.bg.peerAs}`,
        ` neighbor ${c.bg.peerIp} activate`, ...(c.bg.advertise ? c.bg.nets.map((p) => ` network ${p.cidr}`) : []), `end`, `write`,
        `# Sophos docs: if the neighbour stays "Active", look for "no bgp default ipv4-unicast" and add "neighbor ${c.bg.peerIp} activate".`] : []),
      `# --- Security policy: GUI only (Rules and policies > Firewall rules ${n.polOut} / ${n.polIn}).`,
      `# --- NAT exemption: ${c.nat ? `GUI only (NAT rule, translated source Original, outbound ${xf}).` : "not requested."}`,
    ].join("\n");
    const api = [`# Sophos Firewall XML API (Backup & firmware > API: enable it and allow this client IP). Read one existing object first (<Get><VPNProfile/></Get>, <Get><VPNIPSecConnection/></Get>) and copy its exact tag set for your SFOS version; the bodies below show the values to set.`,
      xml("add", `<VPNProfile><Name>${prof}</Name><KeyExchange>IKEv2</KeyExchange><Phase1><KeyLife>${eff.ike.life}</KeyLife><DHGroup>${eff.ike.dh}</DHGroup><EncryptionAlgorithm1>AES${bits(eff.ike.enc)}</EncryptionAlgorithm1><AuthenticationAlgorithm1>${eff.ike.integ.toUpperCase()}</AuthenticationAlgorithm1></Phase1><Phase2><PFSGroup>${eff.esp.pfs}</PFSGroup><KeyLife>${eff.esp.life}</KeyLife><EncryptionAlgorithm1>${isGcm(eff.esp.enc) ? `AES${bits(eff.esp.enc)}GCM` : `AES${bits(eff.esp.enc)}`}</EncryptionAlgorithm1><AuthenticationAlgorithm1>${isGcm(eff.esp.enc) ? "None" : eff.esp.integ.toUpperCase()}</AuthenticationAlgorithm1></Phase2></VPNProfile>`),
      xml("add", `<VPNIPSecConnection><Configuration><Name>${n.stem}</Name><ConnectionType>TunnelInterface</ConnectionType><Policy>${prof}</Policy><ActionOnVPNRestart>Initiate</ActionOnVPNRestart><AuthenticationType>PresharedKey</AuthenticationType><PresharedKey>${xesc(c.psk)}</PresharedKey><ListeningInterface>${port}</ListeningInterface><RemoteHost>${c.peerIp}</RemoteHost><LocalIDType>IP Address</LocalIDType><LocalID>${c.und.addr}</LocalID><RemoteIDType>IP Address</RemoteIDType><RemoteID>${c.peerIp}</RemoteID><LocalSubnet>Any</LocalSubnet><RemoteNetwork>Any</RemoteNetwork></Configuration></VPNIPSecConnection>`),
      `# Activate: <Set operation="update"><VPNIPSecConnection><Active><Name>${n.stem}</Name></Active></VPNIPSecConnection></Set>. The xfrm IP address, routes, BGP, firewall and NAT rules are set in the GUI.`];
    const verify = [`# Advanced shell (console menu 5 > 3):`, `ipsec statusall ${n.stem}`, `ip -s xfrm state`, `ip addr show ${xf}`, c.bg ? `# BGP console (menu 3 > 3): show ip bgp summary ; show ip bgp neighbors ${c.bg.peerIp} received-routes` : `ip route show | grep ${xf}`,
      `ip route show`, `ping -I ${c.tip.addr} -c 5 ${c.ptip.addr}`, `# Troubleshooting: tail -f /log/strongswan.log ; tcpdump -ni ${port} host ${c.peerIp} and \\( udp port 500 or udp port 4500 or esp \\) ; GUI Log viewer > IPsec.`];
    const rollback = [`GUI, in this order: deactivate and delete IPsec connection ${n.stem} (removes ${xf}); delete static routes via ${xf}${c.bg ? `; BGP neighbour ${c.bg.peerIp} and networks (console: router bgp ${c.bg.as} / no neighbor ${c.bg.peerIp} / write)` : ""};`,
      `delete firewall rules ${n.polOut} and ${n.polIn}${c.nat ? " and the no-NAT rule" : ""};`, `delete IPsec profile ${prof};`, `remove Dynamic routing / Ping for the VPN zone in Device access if nothing else uses it.`].join("\n");
    return { title: `${side.label} (Sophos Firewall, SFOS)`, cli, gui, api: api.join("\n\n"), verify: verify.join("\n"), rollback,
      notes: ["Sophos Firewall output is built from the SFOS 20 route-based VPN, BGP and XML API documentation and is simulated only. SFOS has no configuration CLI for VPN objects; the GUI steps are the primary output."] };
  };

  // ================================================================ SonicWall (SonicOS 7.x): Tunnel Interface VPN policy + numbered VPN tunnel interface
  const SW = {
    ikeEnc: (e) => ({ "aes-256-cbc": "aes-256", "aes-128-cbc": "aes-128" })[e] || "aes-256",
    auth: (h) => ({ sha256: "sha-256", sha384: "sha-384", sha512: "sha-512" })[h],
    espEnc: (e) => ({ "aes-256-gcm": "aes-gcm16-256", "aes-128-gcm": "aes-gcm16-128", "aes-256-cbc": "aes-256", "aes-128-cbc": "aes-128" })[e],
  };
  const swName = (s) => String(s).replace(/[^A-Za-z0-9_.]/g, "_");
  R.sonicwall = function renderSonicwall(m, i, opts) {
    const c = ctx(m, i, opts), { side, eff, n } = c;
    const pol = swName(`${n.stem}_VPN`), ti = swName(side.tunnelIf && !/^\d+$/.test(side.tunnelIf) ? side.tunnelIf : `${n.stem}_TI`), wan = side.underlayIf || "X1", lanZ = side.zoneLan || "LAN";
    const ao = (pre, k) => swName(`${n.stem}_${pre}${k + 1}`), grpL = swName(`${n.stem}_LOCAL`), grpR = swName(`${n.stem}_REMOTE`);
    const L = [], H = (t) => L.push(`! --- ${t}`);
    if (c.full) {
      H("Address objects and groups");
      c.localNets.forEach((p, k) => L.push(`address-object ipv4 ${ao("L", k)} network ${p.netAddr} ${p.mask} zone ${lanZ}`));
      c.remoteNets.forEach((p, k) => L.push(`address-object ipv4 ${ao("R", k)} network ${p.netAddr} ${p.mask} zone VPN`));
      L.push(`address-group ipv4 ${grpL}`, ...c.localNets.map((_, k) => ` address-object ipv4 ${ao("L", k)}`), ` exit`, `address-group ipv4 ${grpR}`, ...c.remoteNets.map((_, k) => ` address-object ipv4 ${ao("R", k)}`), ` exit`);
      H("IKE (phase 1) + IPsec (phase 2): VPN policy of type Tunnel Interface (selectors any/any)");
      L.push(`vpn policy tunnel-interface ${pol}`, ` gateway primary ${c.peerIp}`, ` bound-to interface ${wan}`, ` auth-method shared-secret`, `  shared-secret ${c.psk}`, `  ike-id local ip ${c.und.addr}`, `  ike-id peer ip ${c.peerIp}`, `  exit`,
        ` proposal ike exchange ikev2`, ` proposal ike dh-group ${eff.ike.dh}`, ` proposal ike encryption ${SW.ikeEnc(eff.ike.enc)}`, ` proposal ike authentication ${SW.auth(eff.ike.integ)}`, ` proposal ike lifetime ${eff.ike.life}`,
        ` proposal ipsec protocol esp`, ` proposal ipsec encryption ${SW.espEnc(eff.esp.enc)}`, ` proposal ipsec authentication ${isGcm(eff.esp.enc) ? "none" : SW.auth(eff.esp.integ)}`,
        ` proposal ipsec perfect-forward-secrecy dh-group ${eff.esp.pfs}`, ` proposal ipsec lifetime ${eff.esp.life}`, ...(m.dpd ? [` keep-alive`] : []), ` enable`, ` commit`, ` exit`);
      H(`Interface: numbered VPN tunnel interface (GUI: Network > System > Interfaces > Add Interface > VPN Tunnel Interface). CLI form; confirm with "tunnel-interface vpn ?" on your firmware`);
      L.push(`tunnel-interface vpn ${ti}`, ` policy ${pol}`, ` ip ${c.tip.addr} netmask ${c.tip.mask}`, ` management ping`, ` commit`, ` exit`);
    }
    if (c.stat) {
      H("Static routes: route policies out the tunnel interface (GUI: Policy > Rules and Policies > Routing Rules)");
      c.remoteNets.forEach((p, k) => L.push(`route-policy ipv4 interface ${ti} metric 1 source any destination name ${ao("R", k)} service any gateway host ${c.ptip.addr} name ${swName(`${n.stem}_RT${k + 1}`)}`));
    }
    if (c.bg) {
      H("BGP (needs Network > System > Dynamic Routing > Routing Mode = Advanced Routing, BGP enabled; then the ARS CLI)");
      L.push(`routing`, `bgp`, `configure terminal`, `router bgp ${c.bg.as}`, `bgp router-id ${c.bg.rid}`, `neighbor ${c.bg.peerIp} remote-as ${c.bg.peerAs}`, `neighbor ${c.bg.peerIp} update-source ${c.tip.addr}`,
        `neighbor ${c.bg.peerIp} soft-reconfiguration inbound`, ...(c.bg.advertise ? c.bg.nets.map((p) => `network ${p.cidr}`) : []), `end`, `write`, `exit`, `exit`);
    }
    if (c.full) {
      H("Security policy (GUI: Policy > Rules and Policies > Security Rules; classic-mode access rules shown)");
      L.push(`access-rule ipv4 from ${lanZ} to VPN action allow source address group-or-object ${grpL} service any destination address group-or-object ${grpR} name ${swName(n.polOut)}`,
        `access-rule ipv4 from VPN to ${lanZ} action allow source address group-or-object ${grpR} service any destination address group-or-object ${grpL} name ${swName(n.polIn)}`);
      H("NAT exemption");
      if (c.nat) L.push(`nat-policy inbound any outbound ${ti} source ${grpL} translated-source original destination ${grpR} translated-destination original service any translated-service original name ${swName(n.stem + "_NONAT")}`);
      else L.push(`! NAT exemption: not requested. The default LAN -> WAN NAT policies do not match traffic leaving a VPN tunnel interface; add an "Original" NAT policy only if a custom policy with outbound Any covers these networks.`);
      L.push(`commit`);
    }
    const verify = [`show vpn policy ${pol}`, `show vpn tunnels ipsec`, `show vpn tunnels ike`, `show interface ${ti}`, ...(c.bg ? [`routing`, `bgp`, `show ip bgp summary`, `show ip bgp neighbors ${c.bg.peerIp} received-routes`, `exit`, `exit`] : [`show route-policies`]),
      `# Troubleshooting: Monitor > Logs > System Logs (category VPN / IKE), Monitor > Tools & Monitors > Packet Monitor (filter ${c.peerIp}); Network > IPSec VPN > Rules and Settings > Active Tunnels.`];
    const rollback = [`configure`, ...(c.bg ? [`routing`, `bgp`, `configure terminal`, `router bgp ${c.bg.as}`, `no neighbor ${c.bg.peerIp}`, ...c.bg.nets.map((p) => `no network ${p.cidr}`), `end`, `write`, `exit`, `exit`] : []),
      ...c.remoteNets.map((p, k) => `no route-policy ipv4 name ${swName(`${n.stem}_RT${k + 1}`)}`), `no access-rule ipv4 name ${swName(n.polOut)}`, `no access-rule ipv4 name ${swName(n.polIn)}`,
      ...(c.nat ? [`no nat-policy name ${swName(n.stem + "_NONAT")}`] : []), `no tunnel-interface vpn ${ti}`, `no vpn policy tunnel-interface ${pol}`, `no address-group ipv4 ${grpL}`, `no address-group ipv4 ${grpR}`,
      ...c.localNets.map((_, k) => `no address-object ipv4 ${ao("L", k)}`), ...c.remoteNets.map((_, k) => `no address-object ipv4 ${ao("R", k)}`), `commit`, `end`];
    const gui = [
      `[IKE] SonicOS 7: Network > IPSec VPN > Rules and Settings > Policies > Add: Policy type Tunnel Interface, Authentication method IKE using Preshared Secret, Name ${pol}, IPsec primary gateway ${c.peerIp}, Shared secret (paste twice), Local IKE ID IPv4 ${c.und.addr}, Peer IKE ID IPv4 ${c.peerIp}. Proposals tab > IKE (Phase 1): Exchange IKEv2 Mode, DH group ${eff.ike.dh}, Encryption ${SW.ikeEnc(eff.ike.enc).toUpperCase()}, Authentication ${SW.auth(eff.ike.integ).toUpperCase()}, Life time ${eff.ike.life} s.`,
      `[IPsec] Proposals tab > Ipsec (Phase 2): Protocol ESP, Encryption ${SW.espEnc(eff.esp.enc).toUpperCase()}${isGcm(eff.esp.enc) ? "" : ", Authentication " + SW.auth(eff.esp.integ).toUpperCase()}, Enable Perfect Forward Secrecy, DH group ${eff.esp.pfs}, Life time ${eff.esp.life} s. Advanced tab: ${m.dpd ? "Enable Keep Alive, " : ""}VPN Policy bound to ${wan}; do not tick "Allow Advanced Routing" (that is for unnumbered tunnels).`,
      `[Interface] Network > System > Interfaces > Add Interface > VPN Tunnel Interface: VPN policy ${pol}, Name ${ti} (letters, digits, dot, underscore only), IP ${c.tip.addr}, Subnet mask ${c.tip.mask}, Management: Ping. (Zone is VPN and cannot change.)`,
      ...(c.stat ? [`[Static routes] Policy > Rules and Policies > Routing Rules > Add (one per network): Source Any, Destination ${c.remoteNets.map((p) => p.cidr).join(", ")} (address objects in zone VPN), Service Any, Interface ${ti}, Gateway ${c.ptip.addr}, Metric 1.`] : []),
      ...(c.bg ? [`[BGP] Network > System > Dynamic Routing: Routing Mode Advanced Routing, BGP Enabled (configure through CLI). Then the CLI tab "routing > bgp" block: router bgp ${c.bg.as}, neighbor ${c.bg.peerIp} remote-as ${c.bg.peerAs}, network ${c.bg.nets.map((p) => p.cidr).join(", ")}.`] : []),
      `[Security policy] Policy > Rules and Policies > Security Rules (Access Rules in classic mode) > Add: ${lanZ} -> VPN ${grpL} -> ${grpR} Allow, and VPN -> ${lanZ} reverse.`,
      `[NAT exemption] ${natNote(c, `NAT exemption: Policy > Rules and Policies > NAT Rules > Add: Original source ${grpL}, Translated source Original, Original destination ${grpR}, Translated destination Original, Outbound interface ${ti}.`)}`,
      `[Verify] Network > IPSec VPN > Rules and Settings > Active Tunnels; Monitor > Logs > System Logs; Network > System > Dynamic Routing > BGP status.`,
    ];
    return { title: `${side.label} (SonicWall, SonicOS 7)`, cli: ["configure", ...L, "end"].join("\n"), gui,
      api: `# SonicOS API (Device > Settings > Administration > SonicOS API; Basic/Digest or CHAP auth): POST /api/sonicos/auth, then e.g. POST /api/sonicos/vpn/policies/ipv4 (tunnel-interface policy), POST /api/sonicos/address-objects/ipv4, POST /api/sonicos/route-policies/ipv4, POST /api/sonicos/config/pending (commit).\n# Take the exact JSON shape from the on-box API explorer (Swagger) for your firmware; the values to set are the ones in the CLI tab.`,
      verify: verify.join("\n"), rollback: rollback.join("\n"),
      notes: ["SonicWall output is built from the SonicOS 7 IPsec VPN and System administration guides and the SonicOS CLI reference; simulated only. The tunnel-interface, route-policy and access-rule CLI forms vary between SonicOS 7.0 and 7.1: the GUI steps are authoritative. IKE phase 1 uses AES-CBC in this tool."] };
  };

  // ================================================================ Forcepoint NGFW (SMC 7.x): route-based VPN tunnel to an External VPN Gateway
  R.forcepoint = function renderForcepoint(m, i, opts) {
    const c = ctx(m, i, opts), { side, eff, n } = c;
    const tif = Math.max(1000, num(side.tunnelIf, 1000)), eng = side.engineName || "<NGFW Engine>", ext = `${n.stem}-EXT-GW`, prof = `${n.stem}-VPN-PROFILE`;
    const encName = (e) => ({ "aes-256-gcm": "AES-GCM-256", "aes-128-gcm": "AES-GCM-128", "aes-256-cbc": "AES-256", "aes-128-cbc": "AES-128" })[e];
    const sha = (h) => "SHA2-" + h.replace("sha", "");
    const gui = [
      `[Interface] Management Client: Configuration > NGFW > NGFW Engines > right-click ${eng} > Edit Single Firewall > Interfaces > Add > Tunnel Interface: Tunnel Interface ID ${tif}; then add IPv4 address ${c.tip.addr}/${c.tip.len} to it. Save.`,
      `[IKE] Configuration > SD-WAN > Other Elements > Profiles > VPN Profiles > New VPN Profile "${prof}": IKE SA tab: Version IKEv2, Cipher ${encName(eff.ike.enc)}, Message digest ${sha(eff.ike.integ)}, Diffie-Hellman group ${eff.ike.dh}, Lifetime ${Math.round(eff.ike.life / 60)} min, Authentication Pre-Shared Key. Configuration > SD-WAN > VPN Gateways > New External VPN Gateway "${ext}": Endpoints tab: IP ${c.peerIp} (Phase-1 ID: IP address); Sites tab: ${c.remoteNets.map((p) => p.cidr).join(", ")} (documentation only; route-based traffic follows routing).`,
      `[IPsec] Same VPN Profile, IPsec SA tab: IPsec type ESP, Cipher ${encName(eff.esp.enc)}${isGcm(eff.esp.enc) ? "" : ", Message digest " + sha(eff.esp.integ)}, Compression off, PFS Diffie-Hellman group ${eff.esp.pfs}, Lifetime ${Math.round(eff.esp.life / 60)} min, IPsec tunnel mode. Configuration > SD-WAN > Route-Based VPN Tunnels > New Route-Based VPN Tunnel "${n.stem}": Tunnel Type VPN, Encryption Tunnel Mode, VPN Profile ${prof}, Pre-shared key (paste); Local: ${eng}, Interface ${tif}; Remote: ${ext}. OK, Save.`,
      ...(c.stat ? [`[Static routes] Engine Editor > Routing > Static Routes (SMC 7.x): add ${c.remoteNets.map((p) => p.cidr).join(", ")} (Network elements) via Tunnel Interface ${tif}, next hop ${c.ptip.addr}. Save and Refresh Policy.`] : []),
      ...(c.bg ? [`[BGP] Engine Editor > Routing > Dynamic Routing > BGP: Enabled, Autonomous System element AS ${c.bg.as}, Router ID ${c.bg.rid}, Announced Networks ${c.bg.nets.map((p) => p.cidr).join(", ")}. Engine Editor > Routing: right-click Tunnel Interface ${tif} > Add BGP Peering, then right-click it > Add External BGP Peer: IP ${c.bg.peerIp}, AS element ${c.bg.peerAs}. An Access rule must allow BGP (TCP 179) from ${c.bg.peerIp} to ${c.tip.addr}.`] : []),
      `[Security policy] Configuration > Policy > Firewall Policy > edit the policy of ${eng} > Access rules: ${n.polOut} source ${c.localNets.map((p) => p.cidr).join(", ")} -> destination ${c.remoteNets.map((p) => p.cidr).join(", ")}, Allow; ${n.polIn} the reverse${c.bg ? "; plus the BGP rule" : ""}. Route-based VPN traffic needs no "Use VPN" action.`,
      `[NAT exemption] ${natNote(c, `NAT exemption: same Firewall Policy > NAT tab: add a rule above any dynamic source NAT with source ${c.localNets.map((p) => p.cidr).join(", ")}, destination ${c.remoteNets.map((p) => p.cidr).join(", ")}, no translation.`)}`,
      `[Install] Right-click ${eng} > Refresh Policy (or Install Policy).`,
      `[Verify] Home > right-click ${eng} > Monitoring > VPN SAs; Monitoring > Routing${c.bg ? " (BGP peers and learned routes)" : ""}; Logs view filtered on the VPN facility and ${c.peerIp}.`,
    ];
    const cli = [
      `# Forcepoint NGFW is configured only from the SMC (Management Client, SMC API or smc-python); the engine CLI is for diagnostics.`,
      `# The same configuration with smc-python (https://github.com/Forcepoint/fp-NGFW-SMC-python) against the SMC API:`,
      `from smc import session`, `from smc.core.engine import Engine`, `from smc.vpn.elements import ExternalGateway, VPNProfile`, `from smc.vpn.route import RouteVPN, TunnelEndpoint`, `from smc.elements.network import Network`,
      `session.login(url="https://<smc>:8082", api_key="<from your vault>")`,
      `# --- Interface: tunnel interface ${tif} with ${c.tip.addr}/${c.tip.len}`,
      `engine = Engine("${eng}")`, `engine.tunnel_interface.add_layer3_interface(interface_id=${tif}, address="${c.tip.addr}", network_value="${c.tip.cidr}")`,
      `# --- IKE / IPsec: VPN Profile ${prof} (IKEv2 ${eff.ike.enc} ${eff.ike.integ} DH${eff.ike.dh} ${eff.ike.life}s; ESP ${eff.esp.enc} PFS ${eff.esp.pfs} ${eff.esp.life}s): create it in the Management Client (not every VPN Profile field is exposed in smc-python).`,
      `gw = ExternalGateway.create("${ext}")`, `gw.external_endpoint.create(name="${n.stem}-EP", address="${c.peerIp}")`,
      ...c.remoteNets.map((p, k) => `Network.create(name="${n.addrR(k)}", ipv4_network="${p.cidr}")`),
      `gw.vpn_site.create(name="${n.stem}-SITE", site_element=[${c.remoteNets.map((_, k) => `Network("${n.addrR(k)}")`).join(", ")}])`,
      `local_ep = TunnelEndpoint.create_ipsec_endpoint(engine.vpn.internal_gateway, engine.tunnel_interface.get(${tif}))`, `remote_ep = TunnelEndpoint.create_ipsec_endpoint(gw)`,
      `RouteVPN.create_ipsec_tunnel(name="${n.stem}", preshared_key="${c.psk}", local_endpoint=local_ep, remote_endpoint=remote_ep, vpn_profile=VPNProfile("${prof}"))`,
      ...(c.stat ? [`# --- Static routes: ${c.remoteNets.map((p) => p.cidr).join(", ")} via tunnel interface ${tif} (next hop ${c.ptip.addr}); add in Engine Editor > Routing or with engine.routing (smc.routing) for your SMC version.`] : []),
      ...(c.bg ? [`# --- BGP: enable BGP on the engine (AS ${c.bg.as}, router ID ${c.bg.rid}, announced ${c.bg.nets.map((p) => p.cidr).join(", ")}) and add External BGP Peer ${c.bg.peerIp} AS ${c.bg.peerAs} under tunnel interface ${tif} (smc.routing.bgp: AutonomousSystem, ExternalBGPPeer, BGPPeering; the API shape differs between SMC 6.x and 7.x dynamic routing).`] : []),
      `# --- Security policy: FirewallPolicy("<policy>").fw_ipv4_access_rules.create(name="${n.polOut}", sources=[local], destinations=[remote], action="allow") and the reverse ${n.polIn}.`,
      `# --- NAT exemption: ${c.nat ? `FirewallPolicy("<policy>").fw_ipv4_nat_rules.create(name="${n.stem}-nonat", sources=[local], destinations=[remote]) placed first (no translation).` : "not requested."}`,
      `engine.refresh()`,
    ].join("\n");
    const verify = [`# SMC: Monitoring > VPN SAs; Monitoring > Routing; Logs (VPN facility).`, `# Engine CLI (SSH/console as root):`, `sg-ipsec -d`, `ip -s xfrm state`, `ip route show`,
      ...(c.bg ? [`vtysh -c "show ip bgp summary"`, `vtysh -c "show ip route bgp"`] : [`ip route get ${c.remoteNets[0] ? c.remoteNets[0].addr : c.ptip.addr}`]),
      `ping -I ${c.tip.addr} -c 5 ${c.ptip.addr}`, `# Troubleshooting: SMC Logs with IKE / IPsec situations; right-click engine > Options > Diagnostics: enable IPsec diagnostics, reproduce, read the logs, then disable.`];
    const rollback = [`# Management Client, in this order:`, `1. Delete Route-Based VPN Tunnel ${n.stem}.`, c.bg ? `2. Delete the BGP peering / External BGP Peer under tunnel interface ${tif} (disable BGP if it was added only for this tunnel).` : `2. Delete the static routes via tunnel interface ${tif}.`,
      `3. Delete access rules ${n.polOut} / ${n.polIn}${c.nat ? " and the no-NAT rule" : ""}.`, `4. Delete tunnel interface ${tif}; delete External VPN Gateway ${ext} and VPN Profile ${prof}.`, `5. Refresh Policy on the engine.`].join("\n");
    return { title: `${side.label} (Forcepoint NGFW, SMC)`, cli, gui,
      api: `# SMC REST API (port 8082; API client key from Configuration > Administration > Access Rights > API Clients):\nPOST /<api-version>/login {"authenticationkey":"(from your vault)"}\nPOST /<api-version>/elements/external_gateway {"name":"${ext}"}\nPOST /<api-version>/elements/external_gateway/<id>/external_endpoint {"name":"${n.stem}-EP","address":"${c.peerIp}"}\nPOST /<api-version>/elements/rbvpn_tunnel  (route-based VPN tunnel: preshared_key, vpn_profile_ref, tunnel_side_a/b)\n# Exact JSON: GET /<api-version>/api (entry points) or use smc-python as in the CLI tab.`,
      verify: verify.join("\n"), rollback, notes: ["Forcepoint NGFW output is built from the Forcepoint NGFW 7.x product guide (route-based VPN, external gateways, BGP peering) and smc-python; simulated only. All configuration happens in the SMC; the engine CLI is diagnostics only."] };
  };

  // ================================================================ Barracuda CloudGen Firewall (8.x / 9.x): IKEv2 site-to-site with VPN next-hop interface vpnrN
  R.barracuda = function renderBarracuda(m, i, opts) {
    const c = ctx(m, i, opts), { side, eff, n } = c;
    const idx = num(side.tunnelIf, 10), vpnr = `vpnr${idx}`, wanIp = c.und.addr;
    const encN = (e) => ({ "aes-256-gcm": "AES256-GCM", "aes-128-gcm": "AES128-GCM", "aes-256-cbc": "AES256", "aes-128-cbc": "AES128" })[e];
    const hashN = (h) => ({ sha256: "SHA256", sha384: "SHA384", sha512: "SHA512" })[h];
    const dhN = (g) => ({ 14: "Group 14 (MODP2048)", 15: "Group 15 (MODP3072)", 16: "Group 16 (MODP4096)", 19: "Group 19 (ECP256)", 20: "Group 20 (ECP384)", 21: "Group 21 (ECP521)" })[g];
    const gui = [
      `[Interface] Firewall Admin: CONFIGURATION > Configuration Tree > Box > Network > Lock > VPN Next Hop Interface Configuration (Advanced view) > + : VPN Interface Index ${idx}, MTU 1398, IP Addresses ${c.tip.addr}/${c.tip.len}. Then IP Configuration > Shared IPs > + ${c.tip.addr} on interface ${vpnr}, Ping from Remote yes. Send Changes > Activate.`,
      `[IKE] CONFIGURATION > Configuration Tree > Box > Assigned Services > VPN-Service > Site to Site > IPsec IKEv2 Tunnels > Lock > right-click New IKEv2 Tunnel: Name ${n.stem}, Initiates Tunnel Yes; Phase 1: Encryption ${encN(eff.ike.enc)}, Hash ${hashN(eff.ike.integ)}, DH group ${dhN(eff.ike.dh)}, Lifetime ${eff.ike.life} s; Authentication Pre-shared key (paste), Local ID ${wanIp}, Remote ID ${c.peerIp}; Dead Peer Detection ${m.dpd ? "on" : "off"}.`,
      `[IPsec] Same tunnel, Phase 2: Encryption ${encN(eff.esp.enc)}${isGcm(eff.esp.enc) ? "" : ", Hash " + hashN(eff.esp.integ)}, DH group (PFS) ${dhN(eff.esp.pfs)}, Lifetime ${eff.esp.life} s. Network Settings > Advanced: One VPN Tunnel per Subnet Pair off, Universal Traffic Selectors on (0.0.0.0/0), Next Hop Routing ${c.ptip.addr}, Interface Index ${idx}. Local Gateway ${wanIp}, Local Network ${c.tip.addr}; Remote Gateway ${c.peerIp}, Remote Network ${c.ptip.addr}. OK > Send Changes > Activate.`,
      ...(c.stat ? [`[Static routes] Box > Network > Routing > IPv4 Routing Table > + (one per network): Target ${c.remoteNets.map((p) => p.cidr).join(", ")}, Route Type gateway, Gateway ${c.ptip.addr}, Trust Level Trusted. Send Changes > Activate (network activation Failsafe).`] : []),
      ...(c.bg ? [`[BGP] Box > Network > Advanced Routing: routes for ${c.bg.nets.map((p) => p.cidr).join(", ")} with Advertise Route yes (or BGP Router Setup > Networks). Box > Assigned Services > OSPF-RIP-BGP-Service > OSPF/RIP/BGP Settings: Run BGP Router yes, Operations Mode advertise-learn, Router ID ${c.bg.rid}; BGP Router Setup: AS Number ${c.bg.as}; Neighbor Setup IPv4 > + : Neighbor ${c.bg.peerIp}, BGP Routing Protocol Usage yes, AS Number ${c.bg.peerAs}, Update Source Interface, Update Source Interface ${vpnr}. Send Changes > Activate.`] : []),
      `[Security policy] CONFIGURATION > Configuration Tree > Box > Assigned Services > Firewall > Forwarding Rules > Lock > + Pass rules: ${n.polOut} source ${c.localNets.map((p) => p.cidr).join(", ")} -> destination ${c.remoteNets.map((p) => p.cidr).join(", ")} and ${n.polIn} the reverse${c.bg ? "; Host Firewall Rules (Inbound): allow BGP TCP 179 from " + c.bg.peerIp : ""}. Send Changes > Activate.`,
      `[NAT exemption] ${c.nat ? "" : "(Not requested.) "}Set the connection object "No SNAT" (Original Source IP) on the ${n.polOut} Pass rule and place it above any Dynamic-NAT rule matching these networks; CGF has no separate NAT table.`,
      `[Verify] Firewall Admin: VPN tab > Site-to-Site (tunnel ${n.stem} active); FIREWALL > Live (sessions via ${vpnr}); CONTROL > Network (${vpnr} with ${c.tip.addr})${c.bg ? "; OSPF/RIP/BGP monitor (neighbor Established)" : ""}; LOGS > Box > VPN.`,
    ];
    const cli = [
      `# Barracuda CloudGen Firewall has no configuration CLI for VPN, routing or firewall rules: configure in Firewall Admin (GUI steps) or the Control Center / REST API.`,
      `# Configuration summary (what to set in the config tree):`,
      `# --- Interface: Box > Network > VPN Next Hop Interface ${vpnr} (index ${idx}) ${c.tip.addr}/${c.tip.len}, MTU 1398; shared IP ${c.tip.addr}.`,
      `# --- IKE (phase 1): VPN-Service > Site to Site > IPsec IKEv2 Tunnels > ${n.stem}: ${encN(eff.ike.enc)} / ${hashN(eff.ike.integ)} / ${dhN(eff.ike.dh)} / ${eff.ike.life}s, PSK, IDs ${wanIp} <-> ${c.peerIp}.`,
      `# --- IPsec (phase 2): ${encN(eff.esp.enc)}${isGcm(eff.esp.enc) ? "" : " / " + hashN(eff.esp.integ)} / PFS ${dhN(eff.esp.pfs)} / ${eff.esp.life}s; Universal Traffic Selectors; Next Hop Routing ${c.ptip.addr}, Interface Index ${idx}.`,
      ...(c.stat ? [`# --- Static routes: ${c.remoteNets.map((p) => `${p.cidr} gateway ${c.ptip.addr}`).join("; ")}.`] : []),
      ...(c.bg ? [`# --- BGP: OSPF-RIP-BGP-Service: AS ${c.bg.as}, router ID ${c.bg.rid}, neighbor ${c.bg.peerIp} remote AS ${c.bg.peerAs} update-source ${vpnr}, networks ${c.bg.nets.map((p) => p.cidr).join(", ")}.`] : []),
      `# --- Security policy: forwarding Pass rules ${n.polOut} / ${n.polIn}.`,
      `# --- NAT exemption: ${c.nat ? "connection object No SNAT (Original Source) on the Pass rule." : "not requested (use No SNAT if a Dynamic NAT rule matches)."}`,
    ].join("\n");
    const verify = [`# Box shell (SSH as root):`, `ip addr show ${vpnr}`, `ip route show | grep -E "${vpnr}|${c.ptip.addr}"`, `ping -I ${c.tip.addr} -c 5 ${c.ptip.addr}`,
      c.bg ? `# BGP: Firewall Admin OSPF/RIP/BGP monitor: neighbor ${c.bg.peerIp} Established, learned routes` : `# Routes: Firewall Admin > CONTROL > Network (routing table)`,
      `# IKE / IPsec state: Firewall Admin > VPN > Site-to-Site (status, last access); right-click the tunnel > Initiate / Terminate`, `# Troubleshooting: LOGS > Box > VPN service log (proposal mismatch, authentication failure); FIREWALL > Live / History for rule matches; tcpdump -ni any host ${c.peerIp}`];
    return { title: `${side.label} (Barracuda CloudGen Firewall)`, cli, gui,
      api: `# Barracuda CloudGen Firewall REST API (8.x+; enable Box > Infrastructure Services > REST API Service, default https://<box>:8443):\n# GET /rest/config/v1/... to read an existing IKEv2 tunnel under the VPN service, then POST/PUT the same JSON shape for ${n.stem}. Values: as in the GUI tab.`,
      verify: verify.join("\n"), rollback: [`# Firewall Admin: Lock each node, change, Send Changes > Activate:`, `1. VPN-Service > Site to Site: delete IKEv2 tunnel ${n.stem}.`, `2. Box > Network: delete the routes to ${c.remoteNets.map((p) => p.cidr).join(", ")}${c.bg ? `; OSPF-RIP-BGP-Service: delete BGP neighbor ${c.bg.peerIp}` : ""}.`, `3. Forwarding Rules: delete ${n.polOut} / ${n.polIn}.`, `4. Box > Network: delete VPN next hop interface ${vpnr} and its shared IP; Send Changes > Activate.`].join("\n"),
      notes: ["Barracuda CloudGen Firewall output is built from the CGF 9.x / 10 Campus documentation (IKEv2 site-to-site, routed VPN next-hop interfaces, BGP over IKEv2 to Azure/AWS); simulated only. Configuration is GUI-only (Firewall Admin)."] };
  };

  // ================================================================ capability tables, terminology, pre-checks, registration
  // interop: lifetime ranges in seconds (from vendor docs), traffic-selector style, BGP support; read by tools/interop and docs.
  const CAPS = {
    "junos-srx": { label: "Juniper SRX, Junos 21.4+ (normal mode)", vendor: "junos", ikeEnc: ENC, espEnc: ENC, dh: ALLDH,
      note: "Junos IKEv2 accepts AES-GCM in phase 1; the IKE proposal's authentication-algorithm is then used as the PRF. st0 units are route-based (proxy identity 0.0.0.0/0).",
      interop: { ikeLife: [180, 86400], espLife: [180, 86400], ts: "any", bgp: "yes" } },
    "junos-fips": { label: "Juniper SRX in FIPS mode (Junos FIPS / CC evaluated release)", vendor: "junos", ikeEnc: ENC, espEnc: ENC, dh: [14, 15, 16, 19, 20, 21],
      note: "Junos FIPS mode allows AES-CBC/GCM and DH 14-21 (IKEv2 required with AES-GCM). The 24.4 Common Criteria evaluated configuration pairs pre-shared keys with SHA-256 and DH 14/15/16 (DH 19-21 with RSA/ECDSA certificates) and ESP with hmac-sha-256-128 or hmac-sha-512: follow it if you need the CC configuration.",
      interop: { ikeLife: [180, 86400], espLife: [180, 86400], ts: "any", bgp: "yes" } },
    "asa-9": { label: "Cisco ASA / ASAv 9.16+ (Strong Encryption licence)", vendor: "asa", ikeEnc: ENC, espEnc: ENC, dh: ALLDH,
      note: "ASAv needs the Strong Encryption (export-controlled) entitlement before AES works. VTI needs 9.7(1)+, IKEv2 VTI and BGP over VTI 9.8(1)+.",
      interop: { ikeLife: [120, 2147483647], espLife: [120, 2147483647], ts: "any|policy", bgp: "VTI only" } },
    "asa-fips": { label: "Cisco ASA in FIPS mode (fips enable)", vendor: "asa", ikeEnc: ENC, espEnc: ENC, dh: [14, 15, 16, 19, 20, 21],
      note: "'fips enable' then reload; use the CMVP-validated ASA/ASAv release.", interop: { ikeLife: [120, 2147483647], espLife: [120, 2147483647], ts: "any|policy", bgp: "VTI only" } },
    "checkpoint-r81": { label: "Check Point Gaia R81.10+ (Quantum / CloudGuard)", vendor: "checkpoint", ikeEnc: ["aes-256-cbc", "aes-128-cbc"], espEnc: ENC, dh: [14, 15, 16, 19, 20],
      note: "Check Point IKE phase 1 offers AES-CBC only (Management API: aes-256 / aes-128); AES-GCM is phase 2 only. DH 21 is not offered. Route-based VTI needs an empty VPN domain and one tunnel per gateway pair.",
      interop: { ikeLife: [600, 86400], espLife: [120, 86400], ts: "any", bgp: "yes" } },
    "sophos-sfos": { label: "Sophos Firewall SFOS 19.5+ (route-based xfrm)", vendor: "sophos", ikeEnc: ["aes-256-cbc", "aes-128-cbc"], espEnc: ENC, dh: ALLDH,
      note: "This tool keeps SFOS IKE phase 1 on AES-CBC + SHA-2 (AES-GCM is used for phase 2). Route-based any-to-any needs local and remote subnet Any and an IP on the xfrm interface.",
      interop: { ikeLife: [300, 86400], espLife: [300, 86400], ts: "any", bgp: "yes" } },
    "sonicos-7": { label: "SonicWall SonicOS 7.x (Gen 7 TZ / NSa / NSv)", vendor: "sonicwall", ikeEnc: ["aes-256-cbc", "aes-128-cbc"], espEnc: ENC, dh: [14, 19, 20, 21],
      note: "SonicOS IKE proposals use AES-CBC + SHA-2 in this tool; ESP AES-GCM is AESGCM16. DH 15/16 are not used. BGP needs Advanced Routing mode and the ARS CLI.",
      interop: { ikeLife: [120, 86400], espLife: [120, 86400], ts: "any", bgp: "numbered tunnel interface, Advanced Routing" } },
    "forcepoint-7": { label: "Forcepoint NGFW 7.x (SMC 7.x)", vendor: "forcepoint", ikeEnc: ENC, espEnc: ENC, dh: ALLDH,
      note: "Route-based VPN tunnel (type VPN) to an External VPN Gateway; tunnel interface IDs start at 1000. BGP through engine dynamic routing.",
      interop: { ikeLife: [60, 86400], espLife: [60, 86400], ts: "any", bgp: "yes" } },
    "barracuda-cgf": { label: "Barracuda CloudGen Firewall 8.x / 9.x", vendor: "barracuda", ikeEnc: ENC, espEnc: ENC, dh: ALLDH,
      note: "IKEv2 site-to-site with Universal Traffic Selectors and a VPN next-hop interface (vpnrN) for routing and BGP.",
      interop: { ikeLife: [300, 86400], espLife: [300, 86400], ts: "any", bgp: "yes" } },
  };
  const TERMS = {
    ike: { junos: "IKE proposal + IKE policy + IKE gateway", asa: "crypto ikev2 policy + tunnel-group (ipsec-l2l)", checkpoint: "VPN Community > Encryption > Phase 1 (+ Interoperable Device)", sophos: "IPsec profile > Phase 1 (+ IPsec connection)", sonicwall: "VPN Policy > Proposals > IKE (Phase 1)", forcepoint: "VPN Profile > IKE SA (+ External VPN Gateway)", barracuda: "IKEv2 Tunnel > Phase 1" },
    esp: { junos: "IPsec proposal + IPsec policy + IPsec VPN", asa: "crypto ipsec ikev2 ipsec-proposal + ipsec profile (or crypto map)", checkpoint: "VPN Community > Encryption > Phase 2", sophos: "IPsec profile > Phase 2", sonicwall: "VPN Policy > Proposals > Ipsec (Phase 2)", forcepoint: "VPN Profile > IPsec SA (+ Route-Based VPN Tunnel)", barracuda: "IKEv2 Tunnel > Phase 2" },
    pfs: { junos: "ipsec policy perfect-forward-secrecy keys groupN", asa: "ipsec profile / crypto map: set pfs groupN", checkpoint: "Phase 2: Use Perfect Forward Secrecy (DH group)", sophos: "Phase 2 PFS group", sonicwall: "Enable Perfect Forward Secrecy + DH group", forcepoint: "IPsec SA: PFS Diffie-Hellman group", barracuda: "Phase 2 DH group" },
    selectors: { junos: "Proxy identity (0.0.0.0/0 on st0) / traffic-selector", asa: "Crypto ACL (crypto map) or any/any (VTI)", checkpoint: "VPN domain (empty group) + tunnel granularity universal", sophos: "Local / Remote subnet (Any for route-based)", sonicwall: "Tunnel Interface policy: any/any (Site to Site: Local/Remote Networks)", forcepoint: "Sites on the External VPN Gateway (not used for route-based)", barracuda: "Universal Traffic Selectors / Local and Remote Networks" },
    tunnelIf: { junos: "st0.N (secure tunnel interface unit)", asa: "interface TunnelN (VTI, nameif)", checkpoint: "VPN Tunnel Interface vpntN (numbered VTI)", sophos: "xfrmN interface", sonicwall: "VPN Tunnel Interface (numbered)", forcepoint: "Tunnel Interface (ID 1000+)", barracuda: "VPN Next Hop Interface vpnrN" },
    underlay: { junos: "IKE gateway external-interface + local-address", asa: "tunnel source interface / crypto ikev2 enable <if>", checkpoint: "Gateway external interface / Link Selection", sophos: "Listening interface", sonicwall: "VPN Policy bound to (X1 ...)", forcepoint: "Gateway endpoint (Internal VPN Gateway)", barracuda: "Local Gateway (box IP)" },
    zone: { junos: "Security zone (st0 unit in a zone)", asa: "nameif security level + interface ACL", checkpoint: "Access rule VPN column (community, directional match)", sophos: "Zone VPN in firewall rules", sonicwall: "Zone VPN in security/access rules", forcepoint: "Access rules in the Firewall Policy", barracuda: "Forwarding rules (Pass)" },
    dpd: { junos: "dead-peer-detection (probe-idle-tunnel)", asa: "isakmp keepalive (tunnel-group)", checkpoint: "Permanent Tunnels / DPD", sophos: "Dead Peer Detection (IPsec profile)", sonicwall: "Keep Alive", forcepoint: "DPD (VPN Profile)", barracuda: "Dead Peer Detection" },
    vr: { junos: "routing-instance (inet.0 by default)", asa: "Global routing table (virtual routers 9.17+)", checkpoint: "Gaia routing table (Advanced Routing)", sophos: "Routing table (main)", sonicwall: "Routing (Advanced Routing / ARS)", forcepoint: "Engine routing (Routing view)", barracuda: "Main routing table" },
    gui: { fortigate: "VPN > IPsec Tunnels; Network > Static Routes / BGP; Policy & Objects > Firewall Policy", panos: "Network > IKE Gateways / IPSec Tunnels / Virtual Routers; Policies > Security / NAT", ftd: "FDM: Device > Site-to-Site VPN; FMC: Devices > VPN > Site To Site", iosxe: "CLI first (WebUI: Configuration > Security > VPN)", routeros: "WinBox/WebFig: IP > IPsec; IP > Routes; Routing > BGP", vyos: "CLI only (configure mode)", pfsense: "VPN > IPsec; Interfaces > Assignments; System > Routing",
      junos: "J-Web: Network > VPN > IPsec VPN; Network > Routing; Security Policies & Objects", asa: "ASDM: Configuration > Site-to-Site VPN; Device Setup > Interface Settings / Routing; Firewall > Access Rules / NAT Rules", checkpoint: "SmartConsole: Interoperable Device, VPN Communities, Access Control; Gaia Portal: Network Interfaces > VPN Tunnel, Advanced Routing", sophos: "Site-to-site VPN > IPsec; Profiles > IPsec profiles; Network > Interfaces (xfrm); Routing", sonicwall: "Network > IPSec VPN > Rules and Settings; Network > System > Interfaces; Policy > Rules and Policies", forcepoint: "Configuration > SD-WAN (VPN Profiles, VPN Gateways, Route-Based VPN Tunnels); Engine Editor > Interfaces / Routing", barracuda: "Configuration Tree > Box > Assigned Services > VPN-Service > Site to Site; Box > Network; OSPF-RIP-BGP-Service" },
    bgp: { fortigate: "config router bgp / Network > BGP", panos: "Virtual Router > BGP (Peer Group, Redistribution)", ftd: "Routing > BGP (FDM / FMC)", iosxe: "router bgp", routeros: "/routing bgp instance + connection", vyos: "protocols bgp", pfsense: "FRR package > BGP",
      junos: "protocols bgp group (type external) + export policy", asa: "router bgp > address-family ipv4 unicast", checkpoint: "Gaia: bgp external remote-as + inbound-route-filter + route-redistribution", sophos: "Routing > BGP (or console BGP shell)", sonicwall: "Advanced Routing: ARS CLI routing > bgp", forcepoint: "Dynamic Routing > BGP + BGP Peering / External BGP Peer", barracuda: "OSPF-RIP-BGP-Service > BGP Router Setup / Neighbor Setup" },
    nat: { fortigate: "Firewall policy with NAT disabled", panos: "NAT rule (no translation)", ftd: "Manual identity NAT", iosxe: "ip nat ACL deny / route-map", routeros: "srcnat action=accept", vyos: "nat source rule exclude", pfsense: "Outbound NAT 'Do not NAT'",
      junos: "security nat source rule ... then source-nat off", asa: "twice NAT: nat (in,out) source static ... destination static ... no-proxy-arp route-lookup", checkpoint: "Manual NAT rule, Translated = Original", sophos: "NAT rule with Translated source Original", sonicwall: "NAT policy with Translated source Original", forcepoint: "NAT rule with no translation", barracuda: "Pass rule with connection object No SNAT" },
  };
  const VENDORS = [["junos", "Juniper SRX (Junos)"], ["asa", "Cisco ASA / ASAv"], ["checkpoint", "Check Point (Gaia)"], ["sophos", "Sophos Firewall (SFOS)"], ["sonicwall", "SonicWall (SonicOS 7)"], ["forcepoint", "Forcepoint NGFW (SMC)"], ["barracuda", "Barracuda CloudGen Firewall"]];
  const DEFAULTS = { junos: "junos-srx", asa: "asa-9", checkpoint: "checkpoint-r81", sophos: "sophos-sfos", sonicwall: "sonicos-7", forcepoint: "forcepoint-7", barracuda: "barracuda-cgf" };
  const PLACEHOLDERS = {
    junos: { underlayIf: "ge-0/0/0.0", tunnelIf: "st0.10" }, asa: { underlayIf: "outside", tunnelIf: "Tunnel10" }, checkpoint: { underlayIf: "eth1", tunnelIf: "vpnt10 (VTI ID 1-99)" },
    sophos: { underlayIf: "PortB", tunnelIf: "xfrm1" }, sonicwall: { underlayIf: "X1", tunnelIf: "ITM_TI (no hyphens)" }, forcepoint: { underlayIf: "Interface 0", tunnelIf: "1000 (tunnel interface ID)" }, barracuda: { underlayIf: "port1", tunnelIf: "vpnr10" },
  };
  const LABELS = Object.fromEntries(VENDORS);
  const NEW = Object.keys(DEFAULTS);

  function check(m, add) {
    m.sides.forEach((s, i) => {
      const tag = s.label || "Side " + (i + 1);
      if (s.vendor === "junos") {
        if (!/^(st0\.)?\d+$/.test(s.tunnelIf || "")) add("error", "junos-st0", `${tag}: Junos tunnel interface must be st0.N (or just the unit number).`);
        add("info", "junos-commit", `${tag}: use "commit check" and "commit confirmed 5" when you manage the SRX over the same path.`);
      }
      if (s.vendor === "asa") {
        if (!s.policyBased && !/^(Tunnel)?\d+$/i.test(s.tunnelIf || "")) add("error", "asa-tunnel", `${tag}: ASA tunnel interface must be TunnelN (or just the number).`);
        if (s.policyBased && m.routing.type === "bgp") add("error", "asa-bgp-policy", `${tag}: BGP over the tunnel needs a VTI; a crypto-map (policy-based) ASA tunnel has no tunnel addresses to peer on.`, "Use route-based (VTI) on the ASA (9.8(1)+).");
        if (s.policyBased) add("info", "asa-policy-based", `${tag}: policy-based crypto map: the selectors are the protected networks; the peer must use the mirrored proxy IDs / selectors.`);
        add("warn", "asa-licence", `${tag}: confirm the ASA/ASAv has the Strong Encryption (export-controlled) entitlement; without it IKEv2 with AES fails.`);
      }
      if (s.vendor === "checkpoint") {
        if (!/^(vpnt)?\d{1,2}$/i.test(s.tunnelIf || "")) add("error", "cp-vti", `${tag}: Check Point VTI must be vpntN with N 1-99 (or just the number).`);
        add("info", "cp-route-based", `${tag}: Check Point route-based VPN needs an empty VPN domain, "One VPN tunnel per Gateway pair", and "Get Interfaces" after adding the VTI; otherwise the domain-based VPN takes precedence.`);
      }
      if (s.vendor === "sophos") {
        if (!/^(xfrm)?\d+$/i.test(s.tunnelIf || "")) add("error", "sophos-xfrm", `${tag}: Sophos tunnel interface is xfrmN (created by the IPsec connection).`);
        add("info", "sophos-gui", `${tag}: Sophos Firewall has no CLI for IPsec objects; follow the GUI steps (the API tab shows the XML API equivalents).`);
      }
      if (s.vendor === "sonicwall") {
        if (/[^A-Za-z0-9_.]/.test(s.tunnelIf || "")) add("warn", "sw-name", `${tag}: SonicWall interface names allow letters, digits, dot and underscore only; "${s.tunnelIf}" is rendered as "${swName(s.tunnelIf)}".`);
        if (m.routing.type === "bgp") add("info", "sw-bgp", `${tag}: SonicOS BGP runs only in Advanced Routing mode, over a numbered VPN tunnel interface, configured in the ARS CLI.`);
      }
      if (s.vendor === "forcepoint") {
        if (!/^\d+$/.test(String(s.tunnelIf || "")) || +s.tunnelIf < 1000) add("warn", "fp-tunnel-id", `${tag}: Forcepoint tunnel interface IDs are numbers from 1000 up; rendering ${Math.max(1000, num(s.tunnelIf, 1000))}.`);
        add("info", "fp-smc", `${tag}: Forcepoint engines are configured only from the SMC; refresh the policy after the change.`);
      }
      if (s.vendor === "barracuda") {
        if (!/^(vpnr)?\d+$/i.test(s.tunnelIf || "")) add("error", "cgf-vpnr", `${tag}: Barracuda VPN next-hop interface must be vpnrN (or just the index).`);
        add("info", "cgf-gui", `${tag}: Barracuda CloudGen Firewall is configured in Firewall Admin (Lock, change, Send Changes, Activate); there is no configuration CLI.`);
      }
      if (NEW.includes(s.vendor)) add("info", "sim-only", `${tag}: ${LABELS[s.vendor]} output is simulated only (built from vendor documentation, not run on a live device); see docs/TESTING.md.`);
    });
    if (m.profile === "fips") m.sides.forEach((s) => { if (s.vendor === "sophos" || s.vendor === "barracuda") add("warn", "fips-no-mode", `${s.label}: ${LABELS[s.vendor]} has no FIPS-CC capability in this tool; check the vendor's CMVP certificate for your release before claiming FIPS.`); });
  }

  ITM.registerVendor({ renderers: R, caps: CAPS, defaultCaps: DEFAULTS, terms: TERMS, vendors: VENDORS, placeholders: PLACEHOLDERS, check, policyBased: ["asa"] });
  ITM.renderFtdFull = R.ftd;
  Object.assign(ITM, { renderJunos: R.junos, renderAsa: R.asa, renderCheckpoint: R.checkpoint, renderSophos: R.sophos, renderSonicwall: R.sonicwall, renderForcepoint: R.forcepoint, renderBarracuda: R.barracuda });
  return ITM;
});
