// Writes the synthetic phase-4 fixtures (tests/fixtures/sim-*.json): one FortiGate <-> vendor pair per new vendor and
// Palo Alto management mode. Documentation addresses only (RFC 5737 underlay, 169.254/16 tunnels, 10/8 LANs).
// Run: node tools/make-sim-fixtures.mjs
import fs from "node:fs";
const forti = (k) => ({ vendor: "fortigate", label: "Sim FortiGate", caps: "fortigate-74", underlayIf: "port1", underlayIp: `203.0.113.${4 * k + 1}/30`,
  tunnelIf: `SIM-T${k}`, tunnelIp: `169.254.${100 + k}.1/30`, localNets: [`10.${100 + k}.1.0/24`], vdom: "root", lanIf: "port2", blackhole: true });
const SIDE = {
  junos: { vendor: "junos", label: "Sim SRX", caps: "junos-srx", underlayIf: "ge-0/0/0.0", tunnelIf: "st0.10", zoneLan: "trust" },
  asa: { vendor: "asa", label: "Sim ASAv", caps: "asa-9", underlayIf: "outside", tunnelIf: "Tunnel10", zoneLan: "inside" },
  "asa-policy": { vendor: "asa", label: "Sim ASAv crypto map", caps: "asa-9", underlayIf: "outside", tunnelIf: "Tunnel10", zoneLan: "inside", policyBased: true },
  ftd: { vendor: "ftd", label: "Sim FTD", caps: "ftd-licensed", underlayIf: "outside", tunnelIf: "10", zoneLan: "inside_zone", zoneVpn: "VPN" },
  checkpoint: { vendor: "checkpoint", label: "Sim Check Point", caps: "checkpoint-r81", underlayIf: "eth1", tunnelIf: "10" },
  sophos: { vendor: "sophos", label: "Sim Sophos", caps: "sophos-sfos", underlayIf: "PortB", tunnelIf: "xfrm1", zoneLan: "LAN" },
  sonicwall: { vendor: "sonicwall", label: "Sim SonicWall", caps: "sonicos-7", underlayIf: "X1", tunnelIf: "SIM_TI", zoneLan: "LAN" },
  forcepoint: { vendor: "forcepoint", label: "Sim Forcepoint", caps: "forcepoint-7", underlayIf: "Interface 0", tunnelIf: "1000" },
  barracuda: { vendor: "barracuda", label: "Sim Barracuda", caps: "barracuda-cgf", underlayIf: "port1", tunnelIf: "vpnr10" },
  "pan-standalone": { vendor: "panos", label: "Sim PA standalone", caps: "panos-11", underlayIf: "ethernet1/1", tunnelIf: "tunnel.10", zoneLan: "trust", vr: "default", vsys: "vsys1", mgmtProfile: "ITM-PING" },
  "pan-panorama": { vendor: "panorama", label: "Sim PA via Panorama", caps: "panos-11", underlayIf: "ethernet1/1", tunnelIf: "tunnel.10", zoneLan: "untrust", vr: "VR-EDGE", vsys: "vsys1", mgmtProfile: "ITM-PING",
    template: "TPL-NET", templateStack: "TS-EDGE", deviceGroup: "DG-EDGE", deviceSerial: "000000000001", panoramaVersion: "11.1.6", osVersion: "11.1.4" },
  "pan-scm": { vendor: "scm", label: "Sim PA via SCM", caps: "panos-11", underlayIf: "ethernet1/1", tunnelIf: "tunnel.10", zoneLan: "trust", vr: "default", mgmtProfile: "ITM-PING", folder: "Branch-East", osVersion: "11.1.4" },
};
let k = 0;
for (const [key, s] of Object.entries(SIDE)) {
  k++;
  const policy = !!s.policyBased; // policy-based peers need mirrored selectors: pair with a PAN-OS firewall that sets proxy IDs; static only
  for (const routing of policy ? ["static"] : ["static", "bgp"]) {
    const a = policy ? { vendor: "panos", label: "Sim PA proxy-ID", caps: "panos-11", underlayIf: "ethernet1/1", underlayIp: `203.0.113.${4 * k + 1}/30`, tunnelIf: "tunnel.20", tunnelIp: `169.254.${100 + k}.1/30`,
      localNets: [`10.${100 + k}.1.0/24`], zoneLan: "trust", vr: "default", vsys: "vsys1", mgmtProfile: "ITM-PING", proxyIds: [{ name: "P1", local: `10.${100 + k}.1.0/24`, remote: `10.${100 + k}.2.0/24` }] } : forti(k), b = { ...s, underlayIp: `203.0.113.${4 * k + 2}/30`, tunnelIp: `169.254.${100 + k}.2/30`, localNets: [`10.${100 + k}.2.0/24`] };
    const m = { _comment: `SYNTHETIC (simulated only): ${a.label.replace("Sim ", "")} <-> ${s.label}, ${routing}. Documentation addresses only.`, version: 1, name: `SIM-${key.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 8)}`,
      profile: "best-practice", natT: false, dpd: true, mgmtNets: ["192.0.2.0/24"], natExempt: false, existingTunnel: false,
      routing: { type: routing, bgp: { asA: 65001, asB: 65100 + k, advertise: true } }, sides: [a, b] };
    fs.writeFileSync(new URL(`../tests/fixtures/sim-${key}${routing === "bgp" ? "-bgp" : ""}.json`, import.meta.url), JSON.stringify(m, null, 2) + "\n");
  }
}
console.log("wrote", k * 2, "fixtures");
