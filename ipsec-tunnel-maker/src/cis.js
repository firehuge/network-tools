/* IPSEC Tunnel Maker: CIS benchmark alignment for the Best practice profile (Level 1 / Level 2).
 * CIS benchmarks are device-hardening baselines; none of the cited ones prescribes IPsec algorithms. This module maps the
 * benchmark recommendations that touch a site-to-site tunnel (the PSK, the tunnel's firewall rules, logging, threat profiles,
 * post-quantum IKEv2) to each side's vendor, says whether this tool's output already meets them, and prints the commands to
 * meet the rest. FIPS 140-3 stays a separate profile. Item numbers and levels are cited per benchmark version (see docs/CIS.md).
 * Pure functions only. */
(function (root, install) {
  if (typeof module === "object" && module.exports) module.exports = install;
  else install(root.ITM);
})(typeof self !== "undefined" ? self : this, function install(ITM) {
  "use strict";
  if (ITM.CIS_BENCHMARKS) return ITM;
  const prevRenderAll = ITM.renderAll, prevPrecheck = ITM.precheck;
  const CIS_LEVELS = { off: "Off", l1: "CIS Level 1", l2: "CIS Level 2 (includes Level 1)" };
  const T = "https://www.tenable.com/audits/";
  // Why the Best practice crypto is what it is (cited in the CIS tab, the docs and the workbook).
  const GCM_FINDING = [
    "AES-GCM vs AES-CBC + SHA-2: ESP (phase 2) uses AES-256-GCM. RFC 8221 makes ENCR_AES_GCM_16 a MUST for ESP (it was SHOULD+ in RFC 7321), and NIST SP 800-77r1 recommends AEAD for ESP.",
    "IKE (phase 1) uses AES-256-GCM only where both ends support it, otherwise AES-256-CBC with HMAC-SHA-384 (PRF SHA-384). RFC 8247 keeps ENCR_AES_CBC as the IKEv2 MUST and ENCR_AES_GCM_16 as SHOULD (\"the slightly more secure AEAD method\"); both are acceptable, GCM is preferred when available.",
    "DH group 20 (ECP-384) and SHA-384 follow NSA CNSA (CNSSP 15) sizes; PFS uses the IKE group (SP 800-77r1).",
    "CIS benchmarks for FortiGate, PAN-OS and IOS XE do not prescribe IPsec algorithms, so the crypto is the same at Level 1 and Level 2; the levels differ in device and rule hardening below.",
  ];
  const GCM_SOURCES = ["https://www.rfc-editor.org/rfc/rfc8221", "https://www.rfc-editor.org/rfc/rfc8247", "https://csrc.nist.gov/pubs/sp/800/77/r1/final", "https://www.cnss.gov/CNSS/issuances/Policies.cfm"];

  // Benchmarks per vendor. items: [id, level, title, status, detail, cli(n, side, m) or null, source]
  // status: "met" (this output already does it), "action" (do this on the device), "deviation" (this output deliberately differs; fix after testing).
  const B = {
    fortigate: {
      name: "CIS FortiGate 7.4.x Benchmark v1.0.1", url: "https://www.cisecurity.org/benchmark/fortinet",
      note: "Item numbers and levels from v1.0.1 (Tenable audits " + T + "CIS_FortiGate_7.4.x_v1.0.1_L1 and _L2); v1.0.2 is current, check for renumbering.",
      items: [
        ["2.2.1", 1, "Ensure 'Password Policy' is enabled (it also covers IPsec pre-shared keys, minimum 14 characters)", "action",
          "The password policy applies to admin passwords and IPsec PSKs. The tool's generated PSK is 40 characters.",
          () => ["config system password-policy", "    set status enable", "    set apply-to admin-password ipsec-preshared-key", "    set minimum-length 14", "end"], T + "items/CIS_FortiGate_7.4.x_v1.0.1_L1.audit:83a4b4c860d1fca32db075b157670fa9"],
        ["3.2", 1, "Ensure that policies do not use \"ALL\" as Service", "deviation",
          "The tunnel policies here use service ALL so the tunnel can be brought up and pinged. After testing, set the services the sites actually need.",
          (n) => ["config firewall policy", `    edit <id of ${n.polOut}>`, "        set service <SERVICES> \"PING\"", "    next", `    edit <id of ${n.polIn}>`, "        set service <SERVICES> \"PING\"", "    next", "end"], T + "CIS_FortiGate_7.4.x_v1.0.1_L1"],
        ["3.4", 1, "Ensure logging is enabled on all firewall policies", "action", "Log all sessions on both tunnel policies.",
          (n) => ["config firewall policy", `    edit <id of ${n.polOut}>`, "        set logtraffic all", "    next", `    edit <id of ${n.polIn}>`, "        set logtraffic all", "    next", "end"], T + "CIS_FortiGate_7.4.x_v1.0.1_L1"],
        ["4.1.2", 1, "Apply IPS Security Profile to Policies", "action", "Inspect tunnel traffic with an IPS sensor (and 4.5.4 Application Control).",
          (n) => ["config firewall policy", `    edit <id of ${n.polOut}>`, "        set utm-status enable", "        set ips-sensor \"default\"", "        set application-list \"default\"", "    next", `    edit <id of ${n.polIn}>`, "        set utm-status enable", "        set ips-sensor \"default\"", "        set application-list \"default\"", "    next", "end"], T + "CIS_FortiGate_7.4.x_v1.0.1_L1"],
        ["4.5.4", 1, "Apply Application Control Security Profile to Policies", "action", "Included in the 4.1.2 commands.", null, T + "CIS_FortiGate_7.4.x_v1.0.1_L1"],
        ["2.1.9", 2, "Enable Global Strong Encryption (strong-crypto)", "action",
          "strong-crypto governs HTTPS/SSH/TLS management ciphers, not IPsec proposals. On the lab FortiGate 61E (7.4) it also limited phase 1 to AES-256-CBC: pick the \"strong-crypto\" capability for this side so the tool steps IKE down to AES-256-CBC/SHA-384.",
          () => ["config system global", "    set strong-crypto enable", "end"], "https://www.tenable.com/audits/items/CIS_Fortigate_7.0.x_v1.4.0_L2.audit:2f86c8cddbbdf5384add9b37df3682c2"],
        ["4.2.2", 2, "Apply Antivirus Security Profile to Policies", "action", "Add an antivirus profile to both tunnel policies.",
          (n) => ["config firewall policy", `    edit <id of ${n.polOut}>`, "        set av-profile \"default\"", "    next", `    edit <id of ${n.polIn}>`, "        set av-profile \"default\"", "    next", "end"], T + "CIS_FortiGate_7.4.x_v1.0.1_L2"],
        ["7.1.1", 2, "Enable Event Logging (includes VPN events)", "action", "Tunnel up/down and IKE negotiation events are VPN events.",
          () => ["config log eventfilter", "    set event enable", "    set vpn enable", "end"], T + "CIS_FortiGate_7.4.x_v1.0.1_L2"],
      ],
    },
    panos: {
      name: "CIS Palo Alto Firewall 11 Benchmark v1.2.0", url: "https://www.cisecurity.org/benchmark/palo_alto_networks",
      note: "Item numbers from v1.2.0 (Tenable audits " + T + "CIS_Palo_Alto_Firewall_11_Benchmark_v1.2.0_L1 and _L2); v1.2.1 is current.",
      items: [
        ["7.2", 1, "Ensure 'Service setting of ANY' in a security policy allowing traffic does not exist", "deviation",
          "The tunnel rules here use application any / service any so the tunnel can be tested. After testing, name the applications and use service application-default.",
          (n, s) => [`${pre(s)} security rules ${n.polOut} application [ <APPLICATIONS> ping ]`, `${pre(s)} security rules ${n.polOut} service application-default`, `${pre(s)} security rules ${n.polIn} application [ <APPLICATIONS> ping ]`, `${pre(s)} security rules ${n.polIn} service application-default`], T + "CIS_Palo_Alto_Firewall_10_Benchmark_v1.2.0_L1/changelog/1.1"],
        ["6.7", 1, "Ensure a secure Vulnerability Protection Profile is applied to all security rules allowing traffic", "action", "Attach the security profiles (6.2 antivirus, 6.7 vulnerability, 5.2 WildFire) to both tunnel rules, for example with a profile group.",
          (n, s) => [`${pre(s)} security rules ${n.polOut} profile-setting group <PROFILE-GROUP>`, `${pre(s)} security rules ${n.polIn} profile-setting group <PROFILE-GROUP>`], T + "CIS_Palo_Alto_Firewall_11_Benchmark_v1.2.0_L1"],
        ["6.2", 1, "Ensure a secure antivirus profile is applied to all relevant security policies", "action", "Covered by the profile group in 6.7.", null, T + "CIS_Palo_Alto_Firewall_11_Benchmark_v1.2.0_L1"],
        ["1.7.1", 2, "Enabling Post-Quantum (PQ) on IKEv2 VPNs (RFC 8784 PPK)", "action",
          "PAN-OS 11.1+: Network > Network Profiles > IKE Gateways > Advanced Options > IKEv2 > PQ PPK: enable, add an active KeyID + secret (exchanged out of band). Negotiation mode Mandatory only if the peer supports RFC 8784, otherwise Preferred. The tool does not render PPKs (they are secrets).",
          null, T + "CIS_Palo_Alto_Firewall_11_Benchmark_v1.2.0_L2"],
      ],
    },
    iosxe: {
      name: "CIS Cisco IOS XE 17.x Benchmark v2.2.1", url: "https://www.cisecurity.org/benchmark/cisco",
      note: "The benchmark covers the management and control planes; it has no IPsec algorithm items. Since 17.11.1a IOS XE also refuses DES/3DES/MD5/DH 1, 2, 5 for IPsec (Cisco FN72510).",
      items: [
        ["1.4.2", 1, "Enable 'service password-encryption'", "action",
          "service password-encryption (type 7) does not protect the IKEv2 keyring PSK; add a master key and AES (type 6) encryption so the PSK is stored encrypted.",
          () => ["service password-encryption", "key config-key password-encrypt", "! (enter a master key of 8+ characters when prompted)", "password encryption aes"], T + "CIS_Cisco_IOS_XE_17.x_v2.2.1_L1"],
        ["2.2.1", 1, "Set 'logging enable'", "action", "The CIS title is 'logging enable' (ASA wording). On IOS XE 17.18.05 that command is rejected; use 'logging on' (and logging buffered) so IKE/IPsec events stay in the log. Lab: logging was already on (buffer/console debugging, trap informational).", () => ["logging on", "logging buffered"], T + "CIS_Cisco_IOS_XE_17.x_v2.2.1_L1"],
        ["3.2.2", 2, "Set inbound 'ip access-group' on the External Interface", "action",
          "If you add an inbound ACL to the underlay interface, it must still permit IKE (UDP 500, 4500) and ESP from the peer.",
          (n, s, m, peer) => [`ip access-list extended ${n.stem}-UNDERLAY-IN`, ` permit udp host ${peer} any eq isakmp`, ` permit udp host ${peer} any eq non500-isakmp`, ` permit esp host ${peer} any`, " ! ... your other permitted traffic, then deny ip any any log", `interface ${s.underlayIf || "<WAN>"}`, ` ip access-group ${n.stem}-UNDERLAY-IN in`], T + "CIS_Cisco_IOS_XE_17.x_v2.2.1_L2"],
      ],
    },
  };
  B.panorama = B.panos; B.scm = B.panos;
  // Vendors with a CIS benchmark that this tool does not map item by item yet, and vendors with none (cisecurity.org, 29 Nov 2026).
  const OTHER = {
    junos: ["CIS Juniper OS Benchmark v2.1.0", "https://www.cisecurity.org/benchmark/juniper"],
    asa: ["CIS Cisco Firewall (ASA) Benchmark v4.1.0", "https://www.cisecurity.org/benchmark/cisco"],
    ftd: ["CIS Cisco Firepower Threat Defense Benchmark v1.0.0", "https://www.cisecurity.org/benchmark/cisco"],
    checkpoint: ["CIS Check Point Firewall Benchmark v1.1.1", "https://www.cisecurity.org/benchmark/checkpoint_firewall"],
    sophos: ["CIS Sophos Firewall v21 / v22 Benchmark v1.0.0", "https://www.cisecurity.org/benchmark/sophos"],
    pfsense: ["CIS pfSense Firewall Benchmark v1.1.1", "https://www.cisecurity.org/benchmark/pfsense"],
    bigip: ["CIS F5 Networks Benchmark v1.0.0", "https://www.cisecurity.org/benchmark/f5"],
  };
  const NONE = ["routeros", "vyos", "sonicwall", "forcepoint", "barracuda", "unifi", "edgerouter"];
  const pre = (s) => (s.vendor === "panorama" ? `set device-group ${s.deviceGroup || "DG"} pre-rulebase` : s.vendor === "scm" ? `# SCM: Manage > Configuration > Security Policy, rule` : s.multiVsys ? `set vsys ${s.vsys || "vsys1"} rulebase` : "set rulebase");
  const ipOnly = (x) => { const c = ITM.parseCidr(x); return c ? c.addr : "<PEER-IP>"; };

  const cisActive = (m) => m && m.profile === "best-practice" && (m.cis === "l1" || m.cis === "l2");
  // One report per side: { benchmark, url, note, items: [{ id, level, title, status, detail, cli, source }] }
  function cisReport(m, i) {
    m = ITM.applySiteNames(m);
    const s = m.sides[i], peer = m.sides[1 - i], max = m.cis === "l2" ? 2 : 1;
    if (s.vendor === "cloud") return { benchmark: "Cloud provider (no CIS benchmark item covers the managed VPN gateway's IPsec settings)", url: "https://www.cisecurity.org/cis-benchmarks", note: "CIS cloud foundations benchmarks cover accounts, logging and networking, not site-to-site VPN algorithms. The provider-side crypto is the selected profile, as close as the provider allows.", items: [] };
    const b = B[s.vendor];
    if (!b) {
      const o = OTHER[s.vendor];
      return { benchmark: o ? o[0] : "No CIS benchmark published for this vendor", url: o ? o[1] : "https://www.cisecurity.org/cis-benchmarks", items: [],
        note: o ? "CIS publishes a benchmark for this platform, but this tool does not map its items yet. The same Level 1 themes apply to the tunnel: restrict the services in the tunnel rules after testing, log both rules, apply threat-prevention profiles, use a 32+ character PSK and keep it encrypted at rest."
          : NONE.includes(s.vendor) ? "None found on cisecurity.org (29 Nov 2026). Apply the same Level 1 themes: restrict the tunnel rules' services after testing, log them, use a 32+ character PSK." : "" };
    }
    const n = ITM.names(m, s), peerIp = ipOnly(peer.underlayIp);
    return { benchmark: b.name, url: b.url, note: b.note, items: b.items.filter((x) => x[1] <= max).map(([id, level, title, status, detail, cli, source]) => ({ id, level, title, status, detail, cli: cli ? cli(n, s, m, peerIp) : [], source })) };
  }
  function cisText(m, i) {
    const r = cisReport(m, i), c = ["iosxe", "asa"].includes(m.sides[i].vendor) ? "!" : "#";
    const L = [`${c} ${CIS_LEVELS[m.cis]}: ${r.benchmark}`, `${c} ${r.url}`];
    if (r.note) L.push(`${c} ${r.note}`);
    L.push(`${c}`, ...GCM_FINDING.map((x) => `${c} ${x}`), `${c}`);
    for (const x of r.items) {
      L.push(`${c} [L${x.level}] ${x.id} ${x.title}: ${x.status === "met" ? "met by this output" : x.status === "deviation" ? "this output differs on purpose (tunnel bring-up); fix after testing" : "do this on the device"}`, `${c}   ${x.detail}`, `${c}   source: ${x.source}`);
      if (x.cli.length) L.push(...x.cli);
      L.push("");
    }
    return L.join("\n");
  }
  function cisChecks(m, ctx) {
    if (!cisActive(m)) return m && (m.cis === "l1" || m.cis === "l2") && m.profile !== "best-practice" ? [{ level: "info", code: "cis-profile", msg: "CIS alignment applies to the Best practice profile; FIPS 140-3 aligned and Custom are separate standards, so the CIS tab is hidden.", fix: "" }] : [];
    const out = [];
    if (ctx && ctx.pskLength > 0 && ctx.pskLength < 14) out.push({ level: "error", code: "cis-psk", msg: "CIS FortiGate 2.2.1 (L1): the password policy requires PSKs of at least 14 characters.", fix: "Generate a 40-character PSK." });
    const vs = m.sides.map((s) => s.vendor);
    if (vs.some((v) => B[v])) out.push({ level: "info", code: "cis-rules", msg: `${CIS_LEVELS[m.cis]}: the tunnel rules allow any service so the tunnel can be tested; the CIS tab lists the benchmark items (FortiGate 3.2, PAN-OS 7.2) and the commands to narrow and log them afterwards.`, fix: "" });
    if (m.cis === "l2" && vs.some((v) => ["panos", "panorama", "scm"].includes(v))) out.push({ level: "info", code: "cis-pq", msg: "CIS PAN-OS 1.7.1 (L2): enable an RFC 8784 post-quantum PPK on the IKEv2 gateway (PAN-OS 11.1+); Mandatory only when the peer supports RFC 8784.", fix: "" });
    return out;
  }
  ITM.renderAll = (m, opts) => {
    const r = prevRenderAll(m, opts);
    if (cisActive(m)) r.sides.forEach((s, i) => { s.cis = cisText(m, i); });
    r.checks = (r.checks || []).concat(cisChecks(m, opts && opts.ctx));
    return r;
  };
  ITM.precheck = (m, ctx) => prevPrecheck(m, ctx).concat(cisChecks(m, ctx));
  Object.assign(ITM, { CIS_LEVELS, CIS_BENCHMARKS: B, CIS_OTHER: OTHER, CIS_NONE: NONE, GCM_FINDING, GCM_SOURCES, cisReport, cisText, cisActive });
  return ITM;
});
