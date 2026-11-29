/* IPSEC Tunnel Maker: Palo Alto management modes (phase 4).
 * Standalone firewall (core renderPan), Panorama-managed (core renderPan + template/device-group targeting, variables,
 * override notes, commit-then-push) and Strata Cloud Manager-managed (folders/snippets, SCM GUI, SCM config API, push).
 * Installs itself into the core through ITM.registerVendor. Pure functions, PSK placeholder only.
 * Sources: docs/VENDORS.md (Panorama admin guide, pan.dev SCM config API). */
(function (root, install) {
  if (typeof module === "object" && module.exports) module.exports = install;
  else if (root.ITM) install(root.ITM);
})(typeof self !== "undefined" ? self : this, function install(ITM) {
  "use strict";
  if (ITM.__panMgmtInstalled) return ITM;
  ITM.__panMgmtInstalled = true;
  const { parseCidr, effectiveCrypto, bgpInfo, PSK_PLACEHOLDER, renderPan, names } = ITM;
  const ipOnly = (s) => { const c = parseCidr(s); return c ? c.addr : ""; };
  const isGcm = (e) => /gcm/.test(e);
  const MODES = [["standalone", "Standalone firewall", "panos"], ["panorama", "Panorama-managed", "panorama"], ["scm", "Strata Cloud Manager-managed", "scm"]];
  const modeOf = (s) => (s.vendor === "scm" ? "scm" : s.vendor === "panorama" ? "panorama" : "standalone");
  const verCmp = (a, b) => { const x = String(a).split(/[.\-h]/).map((n) => parseInt(n, 10) || 0), y = String(b).split(/[.\-h]/).map((n) => parseInt(n, 10) || 0); for (let k = 0; k < 3; k++) { if ((x[k] || 0) !== (y[k] || 0)) return (x[k] || 0) - (y[k] || 0); } return 0; };
  const tvar = (s) => "$" + String(s).toLowerCase().replace(/[^a-z0-9_-]/g, "-");

  // ---------------------------------------------------------------- Panorama-managed: core output + targeting, variables, overrides, push
  function renderPanorama(m, i, opts) {
    const r = renderPan(m, i, opts);
    const side = m.sides[i], peer = m.sides[1 - i];
    const tpl = side.template || "TPL", ts = side.templateStack || "TS", dg = side.deviceGroup || "DG", serial = side.deviceSerial || "<firewall serial>";
    const v = { tun: tvar(`${m.name}-tun-ip`), und: tvar(`${m.name}-local-ip`), peer: tvar(`${m.name}-peer-ip`) };
    const vars = [
      `# Optional: per-firewall values as template-stack variables (one template serving several firewalls). Then use ${v.tun} / ${v.und} / ${v.peer}`,
      `# in the tunnel interface IP, IKE gateway local IP and peer address instead of literals:`,
      `# set template-stack ${ts} variable ${v.tun} type ip-netmask ${side.tunnelIp}`,
      `# set template-stack ${ts} variable ${v.und} type ip-netmask ${side.underlayIp}`,
      `# set template-stack ${ts} variable ${v.peer} type ip-netmask ${ipOnly(peer.underlayIp)}`,
      `# set template-stack ${ts} devices ${serial} variable ${v.tun} type ip-netmask ${side.tunnelIp}   (device-specific value)`,
    ];
    const pre = [`# Panorama-managed firewall: run these on PANORAMA (not on the firewall).`,
      `# Network/device objects go to template "${tpl}" (member of template stack "${ts}"), rules to device group "${dg}" pre-rulebase.`,
      `# Pre-checks: Panorama software >= firewall software; ${serial} is in template stack ${ts} AND device group ${dg} (Panorama > Managed Devices > Summary);`,
      `# zone ${side.zoneLan || "trust"}, interface ${side.underlayIf} and virtual router ${side.vr || "default"} exist in template ${tpl} (or another template of ${ts}).`];
    const cli = r.cli.split("\n");
    const ci = cli.indexOf("configure");
    cli.splice(ci + 1, 0, ...pre);
    const commitAt = cli.indexOf("commit");
    cli.splice(commitAt, 0, ...vars,
      `# Commit to Panorama first, then push the template stack and the device group to the firewall:`);
    const gui = r.gui.slice();
    const last = gui.length - 1;
    gui.splice(last, 0,
      `Panorama > Templates > Manage (Variables column) of template stack ${ts} (optional): add ${v.tun} (IP Netmask ${side.tunnelIp}), ${v.und} (${side.underlayIp}), ${v.peer} (${ipOnly(peer.underlayIp)}); for one firewall, Panorama > Managed Devices > Summary > Edit (Variables column) of ${serial} > select the variable > Override. Use the variables in the tunnel interface, IKE gateway local IP and peer address. When you push the device group, Edit Selections > Include Device and Network Templates.`,
      `Overrides: a value set in the template shows a template icon on the firewall; a local override on the firewall wins over the template until you "Revert" it. Prefer template-stack variables to local overrides so Panorama stays the source of truth.`);
    gui[gui.length - 1] = `Commit > Commit to Panorama. Then Commit > Push to Devices > Edit Selections: Device Groups ${dg} and Templates ${ts} (select firewall ${serial}), keep "Merge with Device Candidate Config", Push. Check Panorama > Managed Devices > Summary shows Template and Device Group "In sync". (Or Commit > Commit and Push in one step.)`;
    const api = r.api.split("\n");
    api.push(`# Push job status: type=op&cmd=<show><jobs><all></all></jobs></show> (on Panorama); per-device: type=op&cmd=<show><devices><connected></connected></devices></show>`);
    const verify = r.verify + `\n# On Panorama: show devices connected ; show templates ; show devicegroups name ${dg} ; show jobs all\n# Push failures: Panorama > Managed Devices > Summary > Last Commit State, or Tasks (bottom right)`;
    const notes = [...(r.notes || []), `Panorama-managed: configure on Panorama, commit to Panorama, then push the template stack ${ts} and device group ${dg}.`];
    return Object.assign({}, r, { title: `${side.label} (PAN-OS via Panorama: template ${tpl}, stack ${ts}, DG ${dg})`, cli: cli.join("\n"), gui, api: api.join("\n"), verify, notes });
  }

  // ---------------------------------------------------------------- Strata Cloud Manager-managed (folders / snippets)
  const SCM_BASE = "https://api.strata.paloaltonetworks.com";
  function renderScm(m, i, opts) {
    const side = m.sides[i], peer = m.sides[1 - i];
    const eff = effectiveCrypto(m), n = names(m, side), bg = bgpInfo(m, i);
    const where = side.snippet ? { snippet: side.snippet } : { folder: side.folder || "All Firewalls" };
    const whereTxt = side.snippet ? `snippet "${side.snippet}" (associated with folder ${side.folder || "<folder>"})` : `folder "${side.folder || "All Firewalls"}"`;
    const pushFolder = side.folder || "All Firewalls";
    const tip = parseCidr(side.tunnelIp) || parseCidr("0.0.0.0/30"), und = parseCidr(side.underlayIp) || parseCidr("0.0.0.0/32");
    const lr = side.vr || "default";
    const lan = side.zoneLan || "trust";
    const psk = (opts && opts.psk) || PSK_PLACEHOLDER;
    const life = (s) => (s % 3600 === 0 ? { hours: s / 3600 } : { seconds: s });
    const bodies = [
      ["POST", "/config/network/v1/ike-crypto-profiles", { name: n.ikeCp, ...where, encryption: [eff.ike.enc], hash: [isGcm(eff.ike.enc) ? "non-auth" : eff.ike.integ], dh_group: [`group${eff.ike.dh}`], lifetime: life(eff.ike.life) }],
      ["POST", "/config/network/v1/ipsec-crypto-profiles", { name: n.ipsecCp, ...where, esp: { encryption: [eff.esp.enc], authentication: [isGcm(eff.esp.enc) ? "none" : eff.esp.integ] }, dh_group: `group${eff.esp.pfs}`, lifetime: life(eff.esp.life) }],
      ["POST", "/config/network/v1/tunnel-interfaces", { name: side.tunnelIf, ...where, ip: [{ name: `${tip.addr}/${tip.len}` }], interface_management_profile: n.mgmtProfile }],
      ["POST", "/config/network/v1/zones", { name: n.zoneVpn, ...where, network: { layer3: [side.tunnelIf] } }],
      ["POST", "/config/network/v1/ike-gateways", { name: n.gw, ...where, authentication: { pre_shared_key: { key: psk } }, peer_address: { ip: ipOnly(peer.underlayIp) }, local_address: { interface: side.underlayIf, ip: `${und.addr}/${und.len}` },
        protocol: { version: "ikev2", ikev2: { ike_crypto_profile: n.ikeCp, dpd: { enable: !!m.dpd } } }, protocol_common: { nat_traversal: { enable: !!m.natT } } }],
      ["POST", "/config/network/v1/ipsec-tunnels", { name: n.tun, ...where, tunnel_interface: side.tunnelIf, anti_replay: true, auto_key: { ike_gateway: [{ name: n.gw }], ipsec_crypto_profile: n.ipsecCp } }],
      ["PUT", `/config/network/v1/logical-routers/{id of "${lr}"}`, { name: lr, ...where, vrf: [{ name: "default", interface: [side.tunnelIf],
        ...(m.routing.type === "static" ? { routing_table: { ip: { static_route: (peer.localNets || []).map((c, k) => ({ name: n.rt(k), destination: parseCidr(c).cidr, interface: side.tunnelIf, nexthop: { ip_address: ipOnly(peer.tunnelIp) } })) } } } : {}),
        ...(bg ? { bgp: { enable: true, router_id: bg.rid, local_as: String(bg.as), install_route: true,
          peer_group: [{ name: `${n.stem}-PG`, type: { ebgp: {} }, peer: [{ name: `${n.stem}-P1`, enable: true, peer_as: String(bg.peerAs), local_address: { interface: side.tunnelIf, ip: `${tip.addr}/${tip.len}` }, peer_address: { ip: bg.peerIp } }] }],
          ...(bg.advertise ? { network: bg.nets.map((p) => ({ name: p.cidr })) } : {}) } } : {}) }] }],
      ["POST", "/config/security/v1/security-rules?position=pre", { name: n.polOut, ...where, from: [lan], to: [n.zoneVpn], source: side.localNets || [], destination: peer.localNets || [], source_user: ["any"], application: ["any"], service: ["application-default"], category: ["any"], action: "allow" }],
      ["POST", "/config/security/v1/security-rules?position=pre", { name: n.polIn, ...where, from: [n.zoneVpn], to: [lan], source: peer.localNets || [], destination: side.localNets || [], source_user: ["any"], application: ["any"], service: ["application-default"], category: ["any"], action: "allow" }],
      ...(m.natExempt ? [["POST", "/config/network/v1/nat-rules?position=pre", { name: `${n.stem}-nonat`, ...where, from: [lan], to: [n.zoneVpn], source: side.localNets || [], destination: peer.localNets || [], service: "any" }]] : []),
      ["POST", "/config/operations/v1/config-versions/candidate:push", { folders: [pushFolder], description: `ITM ${m.name}` }],
    ];
    const api = [
      `# Strata Cloud Manager configuration API (${SCM_BASE}). Token: POST https://auth.apps.paloaltonetworks.com/oauth2/access_token`,
      `#   grant_type=client_credentials, scope=tsg_id:<TSG ID>, basic auth with a service account client ID / secret (keep it out of files and git).`,
      `# Each object names exactly one container (folder, snippet or device). GET the collection first and PUT instead of POST when the object exists;`,
      `# field names follow pan.dev "NGFW network / security" APIs; check them against your tenant's API version before running.`,
      ...bodies.map(([mth, p, b]) => `${mth} ${p}\n${JSON.stringify(b)}`),
      `GET /config/operations/v1/jobs/{job_id}   (repeat until status FIN and result OK)`,
    ].join("\n");
    const gui = [
      `Scope: Strata Cloud Manager > Manage > Configuration > NGFW and Prisma Access; choose ${whereTxt} in the configuration scope (top left). Objects created in a parent folder are inherited by child folders and their firewalls.`,
      `Device Settings > Network Profiles > Interface Management > Add "${n.mgmtProfile}" with only Ping (skip if it exists).`,
      `Device Settings > Interfaces > Tunnel > Add ${side.tunnelIf}: IPv4 ${tip.addr}/${tip.len}; Interface Management profile ${n.mgmtProfile}; Logical router ${lr}; Zone ${n.zoneVpn}.`,
      `Device Settings > Zones > Add "${n.zoneVpn}" (Layer3) with ${side.tunnelIf}.`,
      `Device Settings > IPSec Tunnels > IKE Crypto Profiles > Add "${n.ikeCp}": Encryption ${eff.ike.enc}; Authentication ${isGcm(eff.ike.enc) ? "non-auth" : eff.ike.integ}; DH group group${eff.ike.dh}; Lifetime ${eff.ike.life} s.`,
      `Device Settings > IPSec Tunnels > IPSec Crypto Profiles > Add "${n.ipsecCp}": ESP ${eff.esp.enc}; Authentication ${isGcm(eff.esp.enc) ? "none" : eff.esp.integ}; DH group group${eff.esp.pfs}; Lifetime ${eff.esp.life} s.`,
      `Device Settings > IPSec Tunnels > IKE Gateways > Add "${n.gw}": IKEv2 only; Interface ${side.underlayIf}, Local IP ${und.addr}/${und.len}; Peer IP ${ipOnly(peer.underlayIp)}; Pre-shared key (paste twice); IKE crypto ${n.ikeCp}; NAT-T ${m.natT ? "on" : "off"}; Liveness check ${m.dpd ? "on" : "off"}.`,
      `Device Settings > IPSec Tunnels > Add "${n.tun}": Tunnel interface ${side.tunnelIf}; IKE gateway ${n.gw}; IPSec crypto ${n.ipsecCp}; no Proxy IDs (route-based).`,
      ...(m.routing.type === "static" ? [`Device Settings > Routing > Logical Routers > ${lr} > Static routes: ${(peer.localNets || []).map((c, k) => `${n.rt(k)} ${parseCidr(c).cidr}`).join(", ")} via ${side.tunnelIf} next hop ${ipOnly(peer.tunnelIp)}.`] : []),
      ...(bg ? [`Device Settings > Routing > Logical Routers > ${lr} > BGP: Enable; Router ID ${bg.rid}; Local AS ${bg.as}; Peer group "${n.stem}-PG" (eBGP) with peer "${n.stem}-P1": Peer AS ${bg.peerAs}, Local address ${side.tunnelIf} ${tip.addr}/${tip.len}, Peer address ${bg.peerIp}.${bg.advertise ? ` Network: ${bg.nets.map((p) => p.cidr).join(", ")}.` : ""}`] : []),
      `Security Services > Security Policy > Add pre-rules "${n.polOut}" (${lan} -> ${n.zoneVpn}) and "${n.polIn}" (${n.zoneVpn} -> ${lan}) for the protected networks, action Allow.`,
      `Network Policies > NAT > Add pre-rule "${n.stem}-nonat" (${lan} -> ${n.zoneVpn}), source ${(side.localNets || []).join(", ")}, destination ${(peer.localNets || []).join(", ")}, no translation${m.natExempt ? "" : " (only if a source NAT rule would match)"}.`,
      `Push Config (top right) > select ${pushFolder} (and the target firewall${side.deviceSerial ? " " + side.deviceSerial : "s"}) > Push. Watch Operations > Jobs until the push completes.`,
    ];
    const ref = renderPan(m, i, opts).cli.split("\n").filter((l) => /^set /.test(l));
    const cli = [`# Strata Cloud Manager-managed firewall: configure in SCM ${whereTxt}, then Push Config. Local CLI changes on the firewall`,
      `# are replaced by the next SCM push. Equivalent standalone PAN-OS set commands, for review only (do not paste on the firewall):`,
      `# Routing: SCM uses logical routers (Advanced Routing Engine): "set network logical-router ${lr} vrf default ..." on the device.`,
      ...ref.map((l) => "# " + l), `# Push: SCM GUI Push Config, or POST /config/operations/v1/config-versions/candidate:push (API tab).`].join("\n");
    const verify = [`# On the firewall (operational commands work on SCM-managed firewalls):`, `show vpn ike-sa gateway ${n.gw}`, `show vpn ipsec-sa tunnel ${n.tun}`, `test vpn ike-sa gateway ${n.gw}`, `test vpn ipsec-sa tunnel ${n.tun}`,
      ...(bg ? [`show advanced-routing bgp peer status logical-router ${lr}`, `show advanced-routing route logical-router ${lr} type bgp`] : [`show advanced-routing route logical-router ${lr} type static`]),
      `less mp-log ikemgr.log`, `# In SCM: Operations > Jobs (push result); Monitor > IPSec tunnels / Incidents; troubleshoot with the firewall's Device > Troubleshooting or the CLI above`].join("\n");
    const rollback = [`# Strata Cloud Manager: delete in reverse order in ${whereTxt}, then Push Config:`, `security rules ${n.polOut}, ${n.polIn}${m.natExempt ? `; NAT rule ${n.stem}-nonat` : ""}`,
      `logical router ${lr}: ${bg ? `BGP peer group ${n.stem}-PG` : `static routes ${(peer.localNets || []).map((_, k) => n.rt(k)).join(", ")}`}`,
      `IPSec tunnel ${n.tun}; IKE gateway ${n.gw}; crypto profiles ${n.ipsecCp}, ${n.ikeCp}; zone ${n.zoneVpn}; tunnel interface ${side.tunnelIf}`,
      `API: DELETE /config/network/v1/ipsec-tunnels/{id} (same for ike-gateways, ipsec-crypto-profiles, ike-crypto-profiles, zones, tunnel-interfaces), then candidate:push`,
      `# Or Manage > Configuration > Config Versions: load the previous version and push it.`].join("\n");
    return { title: `${side.label} (PAN-OS via Strata Cloud Manager: ${whereTxt.replace(/"/g, "")})`, cli, gui, api, verify, rollback,
      notes: [`Strata Cloud Manager-managed: the candidate lives in SCM (${whereTxt}); nothing is applied until Push Config.`] };
  }

  // ---------------------------------------------------------------- pre-checks
  function check(m, add, x) {
    const imps = (x && x.ctx && x.ctx.imports) || [];
    m.sides.forEach((s, idx) => {
      const tag = s.label;
      if (s.vendor === "panorama") {
        if (s.panoramaVersion && s.osVersion && verCmp(s.panoramaVersion, s.osVersion) < 0) {
          // Panorama 10.2.7+ may manage a later patch of the same release train; an older train is never supported.
          const train = (v) => String(v).split(".").slice(0, 2).join(".");
          if (train(s.panoramaVersion) === train(s.osVersion) && verCmp(s.panoramaVersion, "10.2.7") >= 0) add("warn", "pano-version", `${tag}: firewall PAN-OS ${s.osVersion} is a later patch than Panorama ${s.panoramaVersion}; supported within one release train from 10.2.7, but Panorama does not know that patch's new features. Best practice: Panorama on the same or a later version.`);
          else add("error", "pano-version", `${tag}: Panorama ${s.panoramaVersion} is older than the firewall's PAN-OS ${s.osVersion}; Panorama must run the same or a later release than the firewalls it manages.`, "Upgrade Panorama first.");
        }
        else if (!s.panoramaVersion || !s.osVersion) add("info", "pano-version", `${tag}: check Panorama runs the same or a later PAN-OS release than the firewall (enter both versions to have this checked).`);
        const pano = imps.filter((p) => p.kind === "panorama" && (p.side === undefined || p.side === idx));
        if (!pano.length) add("info", "pano-membership", `${tag}: confirm the firewall${s.deviceSerial ? " " + s.deviceSerial : ""} is in template stack ${s.templateStack || "?"} and device group ${s.deviceGroup || "?"} (Panorama > Managed Devices > Summary). Import the Panorama XML to check this, and the zones / virtual routers, automatically.`);
        pano.forEach((p) => {
          if (p.version && s.osVersion && verCmp(p.version, s.osVersion) < 0) add("error", "pano-version-import", `${tag}: imported Panorama config is version ${p.version}, older than the firewall's ${s.osVersion}.`);
          const st = (p.templateStacks || []).find((t) => t.name === s.templateStack);
          if (s.templateStack && !st) add("error", "pano-stack-missing", `${tag}: template stack "${s.templateStack}" is not in the imported Panorama config.`);
          if (st && s.template && !(st.templates || []).includes(s.template)) add("error", "pano-template-not-in-stack", `${tag}: template "${s.template}" is not a member of template stack "${s.templateStack}"; the firewall never receives it.`, `Add it under Panorama > Templates > ${s.templateStack}.`);
          if (s.deviceGroup && !(p.deviceGroups || []).includes(s.deviceGroup)) add("error", "pano-dg-missing", `${tag}: device group "${s.deviceGroup}" is not in the imported Panorama config.`);
          if (s.deviceSerial && st && st.devices && !st.devices.includes(s.deviceSerial)) add("error", "pano-device-not-in-stack", `${tag}: firewall ${s.deviceSerial} is not assigned to template stack "${s.templateStack}".`);
          const dgDev = (p.deviceGroupDevices || {})[s.deviceGroup];
          if (s.deviceSerial && dgDev && !dgDev.includes(s.deviceSerial)) add("error", "pano-device-not-in-dg", `${tag}: firewall ${s.deviceSerial} is not in device group "${s.deviceGroup}".`);
          const tpls = (p.templates || []).filter((t) => (st ? st.templates || [] : [s.template]).includes(t.name));
          if (tpls.length) {
            const vrs = tpls.flatMap((t) => (t.vrs || []).map((v) => v.name || v)), zones = tpls.flatMap((t) => (t.zones || []).map((z) => z.name || z)), ifs = tpls.flatMap((t) => (t.interfaces || []).map((f) => f.name || f));
            if (!vrs.includes(s.vr || "default")) add("error", "pano-vr-missing", `${tag}: virtual router "${s.vr || "default"}" is not defined in template ${st ? "stack " + s.templateStack : s.template}.`);
            if (!zones.includes(s.zoneLan || "trust")) add("warn", "pano-zone-missing", `${tag}: LAN zone "${s.zoneLan || "trust"}" is not defined in the template(s); the security rules will not commit on the firewall.`);
            if (ifs.length && !ifs.includes(s.underlayIf)) add("warn", "pano-if-missing", `${tag}: underlay interface ${s.underlayIf} is not configured in the template(s).`);
          }
        });
        add("info", "pano-push", `${tag}: a Panorama commit changes nothing on the firewall until you push the template stack and the device group.`);
      }
      if (s.vendor === "scm") {
        if (!/^tunnel\.\d+$/.test(s.tunnelIf || "")) add("error", "pan-tunnel", `${tag}: PAN-OS tunnel interface must look like tunnel.N.`);
        if (!s.folder && !s.snippet) add("warn", "scm-scope", `${tag}: no SCM folder or snippet given; rendering folder "All Firewalls" (applies to every firewall). Pick the firewall's own folder.`);
        if (s.osVersion && verCmp(s.osVersion, "10.2.3") < 0) add("error", "scm-version", `${tag}: Strata Cloud Manager manages NGFWs on PAN-OS 10.2.3 and later; ${s.osVersion} is too old.`);
        add("info", "scm-routing", `${tag}: SCM configures routing on logical routers (Advanced Routing Engine); confirm Advanced Routing is enabled on the firewall, or the routes and BGP do not apply.`);
        add("info", "scm-push", `${tag}: SCM changes stay in the candidate configuration until Push Config; local firewall CLI changes are overwritten by the next push.`);
        add("info", "sim-only", `${tag}: Strata Cloud Manager output is simulated only (built from pan.dev / SCM docs, not pushed from a live tenant); see docs/TESTING.md.`);
      }
    });
  }

  const SCM_TERMS = { vr: "Logical router (Advanced Routing Engine)", zone: "Security zone (defined in the SCM folder or snippet)", tunnelIf: "tunnel.N (Device Settings > Interfaces > Tunnel)",
    gui: "SCM: Manage > Configuration > NGFW and Prisma Access > Device Settings (IPSec Tunnels, Interfaces, Routing); Security Services > Security Policy", bgp: "Logical Router > BGP (Advanced Routing Engine)", nat: "NAT pre-rule with no translation" };
  const scmTerms = {};
  for (const [k, t] of Object.entries(ITM.TERMS)) scmTerms[k] = { scm: SCM_TERMS[k] || t.panos };
  for (const k of Object.keys(SCM_TERMS)) scmTerms[k] = { scm: SCM_TERMS[k] };
  ITM.registerVendor({ renderers: { panorama: renderPanorama, scm: renderScm }, defaultCaps: { scm: "panos-11" }, vendors: [["scm", "Palo Alto via Strata Cloud Manager"]],
    placeholders: { scm: { underlayIf: "ethernet1/1", tunnelIf: "tunnel.10" } }, check,
    terms: scmTerms });
  Object.assign(ITM, { PAN_MODES: MODES, panModeOf: modeOf, renderPanorama, renderScm, panVerCmp: verCmp });
  return ITM;
});
